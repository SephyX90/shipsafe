#!/usr/bin/env node
// rls-check: Postgres / Supabase SQL leads (RLS, policies, security definer functions, grants).
// Regex-level parsing over comment-stripped, dollar-quote-aware statements. Not a SQL parser.
import path from 'node:path';
import { walk, readText, lineIndex, leadLine, runCli } from './lib.mjs';

const IDENT = '(?:"(?:[^"]|"")+"|[A-Za-z_][\\w$]*)';
const QNAME = `${IDENT}(?:\\s*\\.\\s*${IDENT})?`;

/**
 * Split SQL text into statements. Comments are blanked (offsets preserved);
 * `;` inside strings, quoted identifiers and $tag$ bodies does not split.
 * Returns [{ offset, norm, bodies }] where norm has bodies masked and whitespace collapsed.
 */
export function splitSql(text) {
  const n = text.length;
  const chars = text.split('');
  const bodies = [];
  const ranges = [];
  let stmtStart = 0;
  let i = 0;
  while (i < n) {
    const c = text[i];
    const d = text[i + 1];
    if (c === '-' && d === '-') {
      while (i < n && text[i] !== '\n') { chars[i] = ' '; i++; }
      continue;
    }
    if (c === '/' && d === '*') {
      let depth = 0;
      while (i < n) {
        if (text[i] === '/' && text[i + 1] === '*') { depth++; chars[i] = ' '; chars[i + 1] = ' '; i += 2; continue; }
        if (text[i] === '*' && text[i + 1] === '/') {
          depth--; chars[i] = ' '; chars[i + 1] = ' '; i += 2;
          if (depth === 0) break;
          continue;
        }
        if (text[i] !== '\n') chars[i] = ' ';
        i++;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      i++;
      while (i < n) {
        if (text[i] === c) {
          if (text[i + 1] === c) { i += 2; continue; }
          break;
        }
        i++;
      }
      i++;
      continue;
    }
    if (c === '$' && !(i > 0 && /[\w$]/.test(text[i - 1]))) {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(text.slice(i, i + 80));
      if (m) {
        const tag = m[0];
        const bodyStart = i + tag.length;
        const end = text.indexOf(tag, bodyStart);
        const bodyEnd = end === -1 ? n : end;
        bodies.push([bodyStart, bodyEnd]);
        i = end === -1 ? n : end + tag.length;
        continue;
      }
    }
    if (c === ';') { ranges.push([stmtStart, i]); stmtStart = i + 1; }
    i++;
  }
  if (stmtStart < n) ranges.push([stmtStart, n]);

  const out = [];
  let b = 0;
  for (const [s, e] of ranges) {
    const own = [];
    while (b < bodies.length && bodies[b][0] < e) { if (bodies[b][0] >= s) own.push(bodies[b]); b++; }
    let masked = '';
    let pos = s;
    for (const [bs, be] of own) {
      masked += chars.slice(pos, bs).join('') + ' BODY ';
      pos = be;
    }
    masked += chars.slice(pos, e).join('');
    const firstNonWs = masked.search(/\S/);
    if (firstNonWs === -1) continue;
    out.push({
      offset: s + chars.slice(s, e).join('').search(/\S/),
      norm: masked.replace(/\s+/g, ' ').trim(),
      bodies: own.map(([bs, be]) => text.slice(bs, be)),
    });
  }
  return out;
}

function unquote(id) {
  if (id.startsWith('"')) return id.slice(1, -1).replace(/""/g, '"');
  return id.toLowerCase();
}

export function parseQName(s) {
  const parts = [...s.matchAll(new RegExp(IDENT, 'g'))].map((m) => unquote(m[0]));
  if (parts.length >= 2) return { schema: parts[0], name: parts[1] };
  return { schema: null, name: parts[0] };
}

function keyOf(q) {
  return `${q.schema || 'public'}.${q.name}`;
}

function display(q) {
  return q.schema && q.schema !== 'public' ? `${q.schema}.${q.name}` : q.name;
}

/** Find the balanced parenthesised group starting at s[open] === '('. */
function balanced(s, open) {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (c === "'" || c === '"') {
      i++;
      while (i < s.length) {
        if (s[i] === c) { if (s[i + 1] === c) { i += 2; continue; } break; }
        i++;
      }
      continue;
    }
    if (c === '(') depth++;
    else if (c === ')') {
      depth--;
      if (depth === 0) return { inner: s.slice(open + 1, i), end: i + 1 };
    }
  }
  return { inner: s.slice(open + 1), end: s.length };
}

function splitTopLevel(s) {
  const parts = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < s.length && !(s[j] === c && s[j + 1] !== c)) { if (s[j] === c) j++; j++; }
      cur += s.slice(i, j + 1);
      i = j;
      continue;
    }
    if (c === '(') depth++;
    if (c === ')') depth--;
    if (c === ',' && depth === 0) { parts.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function parseRoles(s) {
  return splitTopLevel(s).map((r) => unquote(r.replace(/^group\s+/i, '').trim())).filter(Boolean);
}

function parsePolicyClauses(rest) {
  const out = { as: null, command: null, roles: null, using: null, withCheck: null };
  let r = rest.trim();
  let m;
  if ((m = /^as\s+(permissive|restrictive)\b\s*/i.exec(r))) { out.as = m[1].toLowerCase(); r = r.slice(m[0].length); }
  if ((m = /^for\s+(all|select|insert|update|delete)\b\s*/i.exec(r))) { out.command = m[1].toUpperCase(); r = r.slice(m[0].length); }
  if ((m = /^to\s+(.+?)(?=\s+using\s*\(|\s+with\s+check\s*\(|$)\s*/i.exec(r))) { out.roles = parseRoles(m[1]); r = r.slice(m[0].length); }
  if ((m = /^using\s*\(/i.exec(r))) {
    const g = balanced(r, m[0].length - 1);
    out.using = g.inner.trim();
    r = r.slice(g.end).trim();
  }
  if ((m = /^with\s+check\s*\(/i.exec(r))) {
    const g = balanced(r, m[0].length - 1);
    out.withCheck = g.inner.trim();
  }
  return out;
}

function wrappedWhole(s) {
  if (!s.startsWith('(')) return false;
  return balanced(s, 0).end === s.length;
}

export function normExpr(e) {
  if (e == null) return null;
  let s = e.replace(/\s+/g, ' ').trim().toLowerCase();
  s = s.replace(/\s*\(\s*/g, '(').replace(/\s*\)/g, ')');
  s = s.replace(/\(select (auth\.\w+\(\))\)/g, '$1');
  while (wrappedWhole(s)) s = s.slice(1, -1).trim();
  return s;
}

const SIGNED_IN_ONLY = [
  /^auth\.role\(\) ?= ?'authenticated'$/,
  /^'authenticated' ?= ?auth\.role\(\)$/,
  /^auth\.uid\(\) is not null$/,
  /^\(?auth\.jwt\(\) ?->> ?'role'\)? ?= ?'authenticated'$/,
];

function isSignedInOnly(expr) {
  const s = normExpr(expr);
  return s != null && SIGNED_IN_ONLY.some((re) => re.test(s));
}

const mentionsAuth = (s) => /auth\s*\.\s*(?:uid|jwt)\s*\(/i.test(s || '');

function short(s, max = 120) {
  const t = String(s).replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max)}…` : t;
}

function parseParams(argText) {
  return splitTopLevel(argText).map((p) => {
    let t = p.replace(/\s+(?:default\s+|=\s*).*$/i, '').trim().split(/\s+/);
    if (/^(?:in|out|inout|variadic)$/i.test(t[0])) t = t.slice(1);
    if (t.length >= 2) return { name: unquote(t[0]), type: t.slice(1).join(' ').toLowerCase() };
    return { name: '', type: (t[0] || '').toLowerCase() };
  });
}

export function rlsCheck(root) {
  const files = walk(root).filter((f) => f.rel.toLowerCase().endsWith('.sql'));
  const tables = new Map();
  const functions = new Map();
  const fnPriv = new Map();
  const tableGrantLeads = new Map();
  const defaults = { revokePublic: false, grantAnon: false };
  const extraLeads = [];

  const privOf = (key) => {
    if (!fnPriv.has(key)) fnPriv.set(key, { anon: false, publicGranted: false, revokedPublic: defaults.revokePublic, grants: [] });
    return fnPriv.get(key);
  };
  const ensureTable = (q, file, line) => {
    const key = keyOf(q);
    if (!tables.has(key)) tables.set(key, { q, name: display(q), file, line, rlsEnabled: null, created: false, policies: [] });
    return tables.get(key);
  };
  const applyFnPriv = (key, verb, privs, roles, label) => {
    if (!/\b(?:execute|all)\b/i.test(privs)) return;
    const p = privOf(key);
    for (const role of roles) {
      p.grants.push(`${verb} ${label} ${verb === 'grant' ? 'to' : 'from'} ${role}`);
      if (verb === 'grant') {
        if (role === 'anon') p.anon = true;
        if (role === 'public') { p.publicGranted = true; p.revokedPublic = false; }
      } else {
        if (role === 'anon') p.anon = false;
        if (role === 'public') { p.publicGranted = false; p.revokedPublic = true; }
      }
    }
  };

  for (const f of files) {
    const text = readText(f.abs);
    if (text == null) continue;
    const li = lineIndex(text);
    for (const st of splitSql(text)) {
      const s = st.norm;
      const line = li(st.offset);
      let m;

      if ((m = new RegExp(`^create\\s+(?:(?:global|local)\\s+)?(?:(unlogged|temp|temporary)\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?(${QNAME})`, 'i').exec(s))) {
        if (m[1] && /^temp/i.test(m[1])) continue;
        const q = parseQName(m[2]);
        const key = keyOf(q);
        const t = tables.get(key);
        if (!t) tables.set(key, { q, name: display(q), file: f.rel, line, rlsEnabled: false, created: true, policies: [] });
        else if (!t.created) Object.assign(t, { file: f.rel, line, created: true, rlsEnabled: t.rlsEnabled ?? false });
        continue;
      }

      if ((m = new RegExp(`^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${QNAME})\\s*(.*)$`, 'i').exec(s))) {
        const q = parseQName(m[1]);
        const rest = m[2];
        if (/\benable\s+row\s+level\s+security\b/i.test(rest)) ensureTable(q, f.rel, line).rlsEnabled = true;
        if (/\bdisable\s+row\s+level\s+security\b/i.test(rest)) ensureTable(q, f.rel, line).rlsEnabled = false;
        const rn = new RegExp(`^rename\\s+to\\s+(${IDENT})`, 'i').exec(rest);
        if (rn && tables.has(keyOf(q))) {
          const t = tables.get(keyOf(q));
          tables.delete(keyOf(q));
          const nq = { schema: q.schema, name: unquote(rn[1]) };
          t.q = nq;
          t.name = display(nq);
          tables.set(keyOf(nq), t);
        }
        continue;
      }

      if ((m = /^drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$/i.exec(s))) {
        for (const part of splitTopLevel(m[1])) tables.delete(keyOf(parseQName(part)));
        continue;
      }

      if ((m = new RegExp(`^create\\s+policy\\s+(${IDENT})\\s+on\\s+(${QNAME})\\s*(.*)$`, 'i').exec(s))) {
        const t = ensureTable(parseQName(m[2]), f.rel, line);
        const c = parsePolicyClauses(m[3]);
        const name = unquote(m[1]);
        t.policies = t.policies.filter((p) => p.name !== name);
        t.policies.push({
          name,
          command: c.command || 'ALL',
          roles: c.roles || ['public'],
          using: c.using,
          withCheck: c.withCheck,
          file: f.rel,
          line,
        });
        continue;
      }

      if ((m = new RegExp(`^alter\\s+policy\\s+(${IDENT})\\s+on\\s+(${QNAME})\\s*(.*)$`, 'i').exec(s))) {
        const t = tables.get(keyOf(parseQName(m[2])));
        const p = t && t.policies.find((x) => x.name === unquote(m[1]));
        if (!p) continue;
        const rn = new RegExp(`^rename\\s+to\\s+(${IDENT})`, 'i').exec(m[3]);
        if (rn) { p.name = unquote(rn[1]); continue; }
        const c = parsePolicyClauses(m[3]);
        if (c.roles) p.roles = c.roles;
        if (c.using != null) p.using = c.using;
        if (c.withCheck != null) p.withCheck = c.withCheck;
        p.file = f.rel;
        p.line = line;
        continue;
      }

      if ((m = new RegExp(`^drop\\s+policy\\s+(?:if\\s+exists\\s+)?(${IDENT})\\s+on\\s+(${QNAME})`, 'i').exec(s))) {
        const t = tables.get(keyOf(parseQName(m[2])));
        if (t) t.policies = t.policies.filter((p) => p.name !== unquote(m[1]));
        continue;
      }

      if ((m = new RegExp(`^create\\s+(?:or\\s+replace\\s+)?(?:function|procedure)\\s+(${QNAME})\\s*\\(`, 'i').exec(s))) {
        const q = parseQName(m[1]);
        const key = keyOf(q);
        const g = balanced(s, m[0].length - 1);
        const rest = s.slice(g.end);
        const body = (st.bodies.length ? st.bodies.join('\n') : rest).replace(/--[^\n]*/g, '');
        const prev = functions.get(key);
        privOf(key);
        functions.set(key, {
          q,
          name: display(q),
          file: f.rel,
          line,
          securityDefiner: /\bsecurity\s+definer\b/i.test(rest),
          searchPathSet: /\bset\s+search_path\b/i.test(rest),
          params: parseParams(g.inner),
          bodyMentionsAuth: mentionsAuth(body),
        });
        if (defaults.grantAnon && !prev) privOf(key).anon = true;
        continue;
      }

      if ((m = new RegExp(`^alter\\s+(?:function|procedure|routine)\\s+(${QNAME})\\s*(\\((?:[^()]|\\([^()]*\\))*\\))?\\s*(.*)$`, 'i').exec(s))) {
        const fn = functions.get(keyOf(parseQName(m[1])));
        if (!fn) continue;
        const rest = m[3];
        if (/\bsecurity\s+definer\b/i.test(rest)) fn.securityDefiner = true;
        if (/\bsecurity\s+invoker\b/i.test(rest)) fn.securityDefiner = false;
        if (/\bset\s+search_path\b/i.test(rest)) fn.searchPathSet = true;
        if (/\breset\s+(?:search_path|all)\b/i.test(rest)) fn.searchPathSet = false;
        continue;
      }

      if ((m = new RegExp(`^drop\\s+(?:function|procedure|routine)\\s+(?:if\\s+exists\\s+)?(.+?)(?:\\s+(?:cascade|restrict))?$`, 'i').exec(s))) {
        for (const part of splitTopLevel(m[1])) {
          const nm = new RegExp(`^${QNAME}`).exec(part.trim());
          if (nm) { const k = keyOf(parseQName(nm[0])); functions.delete(k); fnPriv.delete(k); }
        }
        continue;
      }

      if ((m = /^alter\s+default\s+privileges\b.*?\b(grant|revoke)\s+(.+?)\s+on\s+(functions|routines|tables)\s+(to|from)\s+(.+?)(?:\s+with\s+grant\s+option)?(?:\s+(?:cascade|restrict))?$/i.exec(s))) {
        const verb = m[1].toLowerCase();
        const roles = parseRoles(m[5]);
        if (/^(?:functions|routines)$/i.test(m[3]) && /\b(?:execute|all)\b/i.test(m[2])) {
          if (verb === 'revoke' && roles.includes('public')) defaults.revokePublic = true;
          if (verb === 'grant' && roles.includes('public')) defaults.revokePublic = false;
          if (roles.includes('anon')) defaults.grantAnon = verb === 'grant';
        } else if (/^tables$/i.test(m[3]) && verb === 'grant' && (roles.includes('anon') || roles.includes('public')) && /\b(?:all|insert|update|delete|truncate)\b/i.test(m[2])) {
          extraLeads.push({ kind: 'grant-all-to-anon', file: f.rel, line, detail: `default privileges: grant ${short(m[2].toLowerCase(), 60)} on future tables to ${roles.join(', ')}` });
        }
        continue;
      }

      if ((m = /^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(.+?)\s+on\s+(.+?)\s+(to|from)\s+(.+?)(?:\s+with\s+grant\s+option)?(?:\s+granted\s+by\s+\S+)?(?:\s+(?:cascade|restrict))?$/i.exec(s))) {
        const verb = m[1].toLowerCase();
        const privs = m[2].toLowerCase().replace(/\s+privileges\b/, '');
        const target = m[3];
        const roles = parseRoles(m[5]);
        let tm;
        if ((tm = /^all\s+(?:functions|routines|procedures)\s+in\s+schema\s+(.+)$/i.exec(target))) {
          if (parseRoles(tm[1]).includes('public')) {
            for (const [key, fn] of functions) if (!fn.q.schema || fn.q.schema === 'public') applyFnPriv(key, verb, privs, roles, `${privs} (all functions)`);
          }
        } else if ((tm = /^(?:function|procedure|routine)s?\s+(.+)$/i.exec(target))) {
          for (const part of splitTopLevel(tm[1])) {
            const nm = new RegExp(`^${QNAME}`).exec(part.trim());
            if (nm) applyFnPriv(keyOf(parseQName(nm[0])), verb, privs, roles, privs);
          }
        } else if (/^(?:schema|sequence|all\s+sequences|database|type|domain|language|foreign|large|tablespace|parameter)\b/i.test(target)) {
          // not relevant
        } else {
          const all = /^all\s+tables\s+in\s+schema\s+(.+)$/i.exec(target);
          const keys = all
            ? (parseRoles(all[1]).includes('public') ? ['*'] : [])
            : splitTopLevel(target.replace(/^table\s+/i, '')).map((p) => keyOf(parseQName(p)));
          const writes = /\b(?:all|insert|update|delete|truncate)\b/.test(privs);
          const hitsAnon = roles.includes('anon') || roles.includes('public');
          for (const key of keys) {
            if (verb === 'grant' && writes && hitsAnon) {
              tableGrantLeads.set(key, {
                kind: 'grant-all-to-anon',
                file: f.rel,
                line,
                detail: `grant ${short(privs, 60)} on ${all ? 'all tables in schema public' : key.replace(/^public\./, '')} to ${roles.join(', ')}`,
              });
            } else if (verb === 'revoke' && hitsAnon && /\ball\b/.test(privs)) {
              tableGrantLeads.delete(key);
            }
          }
        }
        continue;
      }
    }
  }

  // Leads.
  const leads = [...extraLeads, ...tableGrantLeads.values()];
  const outTables = [];
  for (const t of tables.values()) {
    outTables.push({
      name: t.name,
      file: t.file,
      line: t.line,
      rlsEnabled: t.rlsEnabled,
      created: t.created,
      policies: t.policies.map(({ name, command, roles, using, withCheck, file, line }) => ({ name, command, roles, using, withCheck, file, line })),
    });
    const isPublic = !t.q.schema || t.q.schema === 'public';
    if (t.created && isPublic && !t.rlsEnabled) {
      leads.push({ kind: 'rls-not-enabled', file: t.file, line: t.line, detail: `table ${t.name} is created but row level security is never enabled` });
    } else if (t.created && isPublic && t.rlsEnabled && t.policies.length === 0) {
      leads.push({ kind: 'rls-enabled-no-policies', file: t.file, line: t.line, detail: `table ${t.name} has RLS enabled and no policies: anon/authenticated are denied (informational, low priority)` });
    }
    for (const p of t.policies) {
      const head = `policy "${p.name}" on ${t.name}: FOR ${p.command} TO ${p.roles.join(', ')}`;
      const u = normExpr(p.using);
      const w = normExpr(p.withCheck);
      const unconditional = u === 'true' || w === 'true';
      if (unconditional) {
        const parts = [];
        if (u === 'true') parts.push('USING (true)');
        if (w === 'true') parts.push('WITH CHECK (true)');
        leads.push({ kind: 'policy-unconditional', file: p.file, line: p.line, detail: `${head} ${parts.join(' ')}` });
      }
      const signedIn = [];
      if (isSignedInOnly(p.using)) signedIn.push(`USING (${short(p.using, 80)})`);
      if (isSignedInOnly(p.withCheck)) signedIn.push(`WITH CHECK (${short(p.withCheck, 80)})`);
      if (signedIn.length) {
        leads.push({ kind: 'policy-signed-in-only', file: p.file, line: p.line, detail: `${head} ${signedIn.join(' ')} checks only that the caller is signed in, no row predicate` });
      }
      // An UPDATE or ALL policy with USING and no WITH CHECK is not a lead:
      // Postgres applies the USING expression to the new row as well.
      if (p.command === 'INSERT' && w !== 'true' && !isSignedInOnly(p.withCheck) && !mentionsAuth(p.withCheck)) {
        leads.push({
          kind: 'insert-check-not-bound',
          file: p.file,
          line: p.line,
          detail: p.withCheck == null
            ? `${head} has no WITH CHECK`
            : `${head} WITH CHECK (${short(p.withCheck, 80)}) does not reference auth.uid() or auth.jwt()`,
        });
      }
    }
  }

  const outFunctions = [];
  for (const [key, fn] of functions) {
    const p = privOf(key);
    outFunctions.push({ name: fn.name, file: fn.file, line: fn.line, securityDefiner: fn.securityDefiner, searchPathSet: fn.searchPathSet, grants: p.grants });
    if (!fn.securityDefiner) continue;
    const sig = `function ${fn.name}(${fn.params.map((x) => `${x.name ? `${x.name} ` : ''}${x.type}`).join(', ')})`;
    if (!fn.searchPathSet) {
      leads.push({ kind: 'definer-no-search-path', file: fn.file, line: fn.line, detail: `${sig} is security definer with no SET search_path` });
    }
    if (p.anon || p.publicGranted) {
      const who = [p.anon && 'anon', p.publicGranted && 'public'].filter(Boolean).join(', ');
      leads.push({ kind: 'definer-granted-to-anon', file: fn.file, line: fn.line, detail: `${sig} is security definer and execute is granted to ${who}` });
    } else if (!p.revokedPublic) {
      leads.push({ kind: 'definer-granted-to-anon', file: fn.file, line: fn.line, detail: `${sig} is security definer and execute not revoked from public` });
    }
    const userParams = fn.params.filter((x) => /^uuid\b/.test(x.type) && /(user|uid|owner|target)/i.test(x.name));
    if (userParams.length && !fn.bodyMentionsAuth) {
      leads.push({ kind: 'definer-takes-user-id', file: fn.file, line: fn.line, detail: `${sig} takes ${userParams.map((x) => x.name).join(', ')} (uuid) and its body never references auth.uid()` });
    }
  }

  leads.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  return { tables: outTables, functions: outFunctions, leads };
}

export function toLines(result) {
  const lines = [`${result.tables.length} tables, ${result.functions.length} functions, ${result.leads.length} leads`];
  for (const l of result.leads) lines.push(leadLine(l));
  return lines;
}

runCli(import.meta.url, path.basename(new URL(import.meta.url).pathname), rlsCheck, toLines);
