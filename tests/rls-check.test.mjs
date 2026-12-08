import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { rlsCheck, splitSql } from '../skills/shipsafe/scripts/rls-check.mjs';

const SCRIPT = fileURLToPath(new URL('../skills/shipsafe/scripts/rls-check.mjs', import.meta.url));
const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function project(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-rls-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return root;
}

const run = (sql) => rlsCheck(project({ 'supabase/migrations/001.sql': sql }));
const leadsOf = (r, kind) => r.leads.filter((l) => l.kind === kind);

test('splitSql: comments, $$ and $tag$ bodies, quoted strings do not split statements', () => {
  const sql = [
    '-- leading comment; with semicolon',
    'create table a (id int); /* block; comment */',
    "insert into a values ('x;y');",
    'create function f() returns void as $$ begin perform 1; perform 2; end; $$ language plpgsql;',
    'create function g() returns void as $body$ select 1; $body$ language sql;',
    'create table "we;ird" (id int);',
  ].join('\n');
  const st = splitSql(sql);
  assert.equal(st.length, 5);
  assert.match(st[0].norm, /^create table a/);
  assert.match(st[2].norm, /\$\$ BODY \$\$ language plpgsql$/);
  assert.equal(st[2].bodies.length, 1);
  assert.match(st[2].bodies[0], /perform 2;/);
  assert.match(st[4].norm, /"we;ird"/);
});

test('rls-not-enabled: positive, and negative once enabled in a later file', () => {
  const r = run('CREATE TABLE IF NOT EXISTS public.profiles (\n  id uuid primary key\n);\ncreate table private.internal (id int);');
  const l = leadsOf(r, 'rls-not-enabled');
  assert.equal(l.length, 1);
  assert.equal(l[0].line, 1);
  assert.match(l[0].detail, /profiles/);

  const r2 = rlsCheck(project({
    'supabase/migrations/001_create.sql': 'create table "public"."Notes" (id int);',
    'supabase/migrations/002_rls.sql': 'alter table public."Notes" enable row level security;\ncreate policy "own" on "Notes" for select using (auth.uid() = owner);',
  }));
  assert.deepEqual(leadsOf(r2, 'rls-not-enabled'), []);
  assert.equal(r2.tables[0].name, 'Notes');
  assert.equal(r2.tables[0].rlsEnabled, true);

  const r3 = run('create table t (id int);\nalter table t enable row level security;\nalter table t disable row level security;');
  assert.equal(leadsOf(r3, 'rls-not-enabled').length, 1);

  const r4 = run('create table t (id int);\ndrop table if exists t;');
  assert.deepEqual(r4.leads, []);
});

test('rls-enabled-no-policies: positive and negative (policy later dropped counts)', () => {
  const r = run('create table t (id int);\nalter table t enable row level security;');
  assert.equal(leadsOf(r, 'rls-enabled-no-policies').length, 1);

  const r2 = run('create table t (id int);\nalter table t enable row level security;\ncreate policy p on t for select using (auth.uid() = id);');
  assert.deepEqual(leadsOf(r2, 'rls-enabled-no-policies'), []);

  const r3 = run('create table t (id int);\nalter table t enable row level security;\ncreate policy p on t for select using (auth.uid() = id);\ndrop policy if exists p on t;');
  assert.equal(leadsOf(r3, 'rls-enabled-no-policies').length, 1);
});

test('policy-unconditional: multi-line policy with quoted name; negative with a row predicate', () => {
  const sql = [
    'create table posts (id int, user_id uuid);',
    'alter table posts enable row level security;',
    'create policy "Anyone can read posts"',
    '  on public.posts',
    '  as permissive',
    '  for select',
    '  to anon, authenticated',
    '  using ( true );',
    'create policy "Own rows" on posts for delete to authenticated using ((select auth.uid()) = user_id);',
  ].join('\n');
  const r = run(sql);
  const l = leadsOf(r, 'policy-unconditional');
  assert.equal(l.length, 1);
  assert.equal(l[0].line, 3);
  assert.match(l[0].detail, /Anyone can read posts/);
  assert.match(l[0].detail, /FOR SELECT TO anon, authenticated USING \(true\)/);
  const pol = r.tables[0].policies[0];
  assert.deepEqual([pol.command, pol.roles, pol.using, pol.withCheck], ['SELECT', ['anon', 'authenticated'], 'true', null]);

  const wc = run('create policy ins on t for insert with check (true);');
  assert.match(leadsOf(wc, 'policy-unconditional')[0].detail, /WITH CHECK \(true\)/);
});

test('policy-signed-in-only: positive forms and negative with a row predicate', () => {
  const r = run([
    "create policy a on t for select using (auth.role() = 'authenticated');",
    'create policy b on t for delete using ( auth.uid() IS NOT NULL );',
    'create policy c on t for select using (auth.uid() is not null and owner = auth.uid());',
  ].join('\n'));
  const l = leadsOf(r, 'policy-signed-in-only');
  assert.deepEqual(l.map((x) => x.line), [1, 2]);
});

test('an owner-scoped UPDATE policy with no WITH CHECK is not a lead, a looser WITH CHECK is', () => {
  const r = run([
    'alter table t enable row level security;',
    'create policy u on t for update using (auth.uid() = user_id);',
    'create policy a on t using (auth.uid() = user_id);',
    'create policy loose on t for update using (auth.uid() = user_id) with check (true);',
  ].join('\n'));
  assert.deepEqual(r.leads.map((x) => [x.kind, x.line]), [['policy-unconditional', 4]]);
});

test('insert-check-not-bound: positive and negative', () => {
  const r = run([
    'create policy i1 on t for insert to authenticated with check (org_id is not null);',
    'create policy i2 on t for insert with check (auth.uid() = user_id);',
    "create policy i3 on t for insert with check ((auth.jwt() ->> 'sub')::uuid = user_id);",
  ].join('\n'));
  const l = leadsOf(r, 'insert-check-not-bound');
  assert.equal(l.length, 1);
  assert.equal(l[0].line, 1);
});

test('definer leads: no search_path, not revoked from public, granted to anon, takes user id', () => {
  const sql = [
    'create or replace function public.delete_user(target_user uuid)',
    'returns void',
    'language plpgsql',
    'security definer',
    'as $$',
    'begin',
    '  -- auth.uid() is mentioned only in a comment',
    '  delete from profiles where id = target_user; -- semicolon inside body',
    'end;',
    '$$;',
    'grant execute on function public.delete_user(uuid) to anon;',
  ].join('\n');
  const r = run(sql);
  assert.equal(r.functions.length, 1);
  assert.equal(r.functions[0].securityDefiner, true);
  assert.equal(r.functions[0].searchPathSet, false);
  assert.deepEqual(r.functions[0].grants, ['grant execute to anon']);
  assert.equal(leadsOf(r, 'definer-no-search-path').length, 1);
  const g = leadsOf(r, 'definer-granted-to-anon');
  assert.equal(g.length, 1);
  assert.match(g[0].detail, /granted to anon/);
  const u = leadsOf(r, 'definer-takes-user-id');
  assert.equal(u.length, 1);
  assert.match(u[0].detail, /target_user/);

  const r2 = run('create function f(p_user_id uuid) returns int language sql security definer as $$ select 1 $$;');
  assert.match(leadsOf(r2, 'definer-granted-to-anon')[0].detail, /execute not revoked from public/);

  const safe = run([
    "create function public.is_owner(p_user_id uuid) returns boolean language sql security definer set search_path = '' as $fn$",
    '  select p_user_id = auth.uid();',
    '$fn$;',
    'revoke execute on function public.is_owner(uuid) from public, anon;',
    'grant execute on function public.is_owner(uuid) to authenticated;',
  ].join('\n'));
  assert.deepEqual(safe.leads, []);

  const invoker = run('create function f(target uuid) returns void language sql as $$ delete from t where id = target; $$;');
  assert.deepEqual(invoker.leads, []);
});

test('definer: alter function set search_path and default privilege revoke count', () => {
  const r = rlsCheck(project({
    'db/001.sql': 'alter default privileges in schema public revoke execute on functions from public;\ncreate function f() returns void language sql security definer as $$ select 1 $$;',
    'db/002.sql': 'alter function public.f() set search_path = public;',
  }));
  assert.deepEqual(r.leads, []);
});

test('grant-all-to-anon: positive and negative', () => {
  const r = run([
    'create table t (id int);',
    'alter table t enable row level security;',
    'create policy p on t for select using (auth.uid() = id);',
    'grant all on table public.t to anon;',
    'grant select on t to anon;',
    'grant usage on schema public to anon;',
  ].join('\n'));
  const l = leadsOf(r, 'grant-all-to-anon');
  assert.equal(l.length, 1);
  assert.equal(l[0].line, 4);

  const r2 = run('grant insert, update on all tables in schema public to anon, authenticated;');
  assert.equal(leadsOf(r2, 'grant-all-to-anon').length, 1);

  const r3 = run('grant select, insert on t to authenticated;');
  assert.deepEqual(leadsOf(r3, 'grant-all-to-anon'), []);
});

test('comments hide statements; case-insensitive keywords', () => {
  const r = run('/* create table hidden (id int); */\n-- create table hidden2 (id int);\nCREATE TABLE Shown (ID INT);\nALTER TABLE SHOWN ENABLE ROW LEVEL SECURITY;');
  assert.deepEqual(r.tables.map((t) => t.name), ['shown']);
  assert.equal(r.tables[0].line, 3);
  assert.equal(r.tables[0].rlsEnabled, true);
});

test('CLI: human and JSON output, usage errors', () => {
  const root = project({ 'schema.sql': 'create table t (id int);' });
  const human = spawnSync(process.execPath, [SCRIPT, root], { encoding: 'utf8' });
  assert.equal(human.status, 0);
  assert.match(human.stdout, /^schema\.sql:1 {2}rls-not-enabled {2}/m);
  const json = spawnSync(process.execPath, [SCRIPT, root, '--json'], { encoding: 'utf8' });
  assert.equal(json.status, 0);
  assert.equal(JSON.parse(json.stdout).leads[0].kind, 'rls-not-enabled');
  assert.equal(spawnSync(process.execPath, [SCRIPT, '--json'], { encoding: 'utf8' }).status, 2);
});
