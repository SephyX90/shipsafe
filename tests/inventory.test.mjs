import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { inventory, patternCoversApi } from '../skills/shipsafe/scripts/inventory.mjs';
import { walk, redact } from '../skills/shipsafe/scripts/lib.mjs';

const SCRIPT = fileURLToPath(new URL('../skills/shipsafe/scripts/inventory.mjs', import.meta.url));
const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function project(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-inv-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return root;
}

const kinds = (r, kind) => r.entryPoints.filter((e) => e.kind === kind);

test('walker skips build/vendor dirs, large and binary files, returns POSIX paths', () => {
  const root = project({
    'src/a/b.ts': 'x',
    'node_modules/pkg/index.js': 'x',
    '.git/config': 'x',
    '.next/server.js': 'x',
    'dist/a.js': 'x', 'build/a.js': 'x', 'out/a.js': 'x', 'coverage/a.js': 'x',
    '.vercel/a.json': 'x', '.turbo/a': 'x', '.firebase/a': 'x',
    'nested/node_modules/x.js': 'x',
  });
  fs.writeFileSync(path.join(root, 'big.js'), 'a'.repeat(1024 * 1024 + 10));
  fs.writeFileSync(path.join(root, 'blob.dat'), Buffer.from([1, 2, 0, 3, 4]));
  fs.writeFileSync(path.join(root, 'logo.png'), 'not really png');
  const rels = walk(root).map((f) => f.rel);
  assert.deepEqual(rels, ['src/a/b.ts']);
});

test('redact shows four characters then an ellipsis', () => {
  assert.equal(redact('sk_live_abcdef'), 'sk_l…');
});

test('stacks from root and nested package.json and from files', () => {
  const root = project({
    'package.json': JSON.stringify({ dependencies: { next: '14', '@supabase/ssr': '1', 'next-auth': '5' }, devDependencies: { prisma: '5' } }),
    'functions/package.json': JSON.stringify({ dependencies: { 'firebase-functions': '4', stripe: '1', express: '4' } }),
  });
  assert.deepEqual(inventory(root).stacks, ['nextjs', 'supabase', 'prisma', 'authjs', 'firebase', 'stripe', 'express']);

  const r2 = project({
    'db/001.sql': 'create policy p on t using (auth.uid() = user_id);',
    'prisma/schema.prisma': 'model User { id Int @id }',
    'firestore.rules': "rules_version = '2';",
  });
  assert.deepEqual(inventory(r2).stacks, ['supabase', 'prisma', 'firebase']);

  const r3 = project({ 'supabase/config.toml': 'x', 'package.json': JSON.stringify({ dependencies: { '@auth/core': '1' } }) });
  assert.deepEqual(inventory(r3).stacks, ['supabase', 'authjs']);

  const none = project({ 'package.json': JSON.stringify({ dependencies: { react: '18' } }), 'node_modules/next/package.json': JSON.stringify({ dependencies: { next: '1' } }) });
  assert.deepEqual(inventory(none).stacks, []);
});

test('route: one entry per exported method with URL path', () => {
  const root = project({
    'src/app/(marketing)/api/users/[id]/route.ts': [
      "import x from 'y';",
      'export async function GET(req) { return x; }',
      '',
      'export const POST = async (req) => x;',
    ].join('\n'),
    'app/route.js': 'const handler = () => 1;\nexport { handler as DELETE };',
    'app/page.tsx': 'export async function GET() {}',
    'lib/route.ts': 'export async function GET() {}',
  });
  const r = kinds(inventory(root), 'route');
  assert.deepEqual(r.map((e) => [e.file, e.line, e.detail]), [
    ['app/route.js', 2, 'DELETE /'],
    ['src/app/(marketing)/api/users/[id]/route.ts', 2, 'GET /api/users/[id]'],
    ['src/app/(marketing)/api/users/[id]/route.ts', 4, 'POST /api/users/[id]'],
  ]);
});

test('api-page: files under pages/api only', () => {
  const root = project({
    'pages/api/hello.ts': 'export default function h() {}',
    'src/pages/api/users/index.js': 'export default function h() {}',
    'pages/index.tsx': 'export default function P() {}',
  });
  const r = kinds(inventory(root), 'api-page');
  assert.deepEqual(r.map((e) => [e.file, e.detail]), [
    ['pages/api/hello.ts', '/api/hello'],
    ['src/pages/api/users/index.js', '/api/users'],
  ]);
});

test('server-action: file-level directive exports and inline directives', () => {
  const root = project({
    'app/actions.ts': [
      '// actions',
      "'use server'",
      "import { db } from './db';",
      'export async function deletePost(id) { await db.delete(id); }',
      'export const updatePost = async (id) => {};',
      'async function helper() {}',
    ].join('\n'),
    'app/page.tsx': [
      'export default function Page() {',
      '  async function save(formData) {',
      '    "use server";',
      '    await db.save(formData);',
      '  }',
      '  return null;',
      '}',
    ].join('\n'),
    'app/plain.ts': 'export async function notAnAction() {}\nconst s = "use server is a phrase";',
  });
  const r = kinds(inventory(root), 'server-action');
  assert.deepEqual(r.map((e) => [e.file, e.line, e.detail]), [
    ['app/actions.ts', 4, 'deletePost'],
    ['app/actions.ts', 5, 'updatePost'],
    ['app/page.tsx', 3, "save (inline 'use server')"],
  ]);
});

test('middleware: matcher text, missing matcher, and the /api note', () => {
  const arr = project({
    'middleware.ts': "export function middleware() {}\nexport const config = {\n  matcher: ['/dashboard/:path*', '/account'],\n};",
  });
  const r1 = inventory(arr);
  const m1 = kinds(r1, 'middleware');
  assert.equal(m1.length, 1);
  assert.equal(m1[0].line, 3);
  assert.match(m1[0].detail, /\/dashboard\/:path\*/);
  assert.equal(r1.notes.length, 1);
  assert.match(r1.notes[0], /appears not to include \/api/);

  const neg = project({
    'src/middleware.ts': "export const config = { matcher: '/((?!api|_next/static|_next/image|favicon.ico).*)' };",
  });
  const r2 = inventory(neg);
  assert.equal(kinds(r2, 'middleware')[0].file, 'src/middleware.ts');
  assert.equal(r2.notes.length, 1);

  const covers = project({
    'middleware.js': "export const config = { matcher: ['/((?!_next/static|_next/image).*)'] };",
  });
  assert.deepEqual(inventory(covers).notes, []);

  const withApi = project({ 'middleware.ts': "export const config = { matcher: ['/dashboard/:path*', '/api/:path*'] };" });
  assert.deepEqual(inventory(withApi).notes, []);

  const none = project({ 'middleware.ts': 'export function middleware(req) { return null; }' });
  const r3 = inventory(none);
  assert.equal(kinds(r3, 'middleware')[0].detail, 'no matcher (runs on all paths)');
  assert.deepEqual(r3.notes, []);

  const notMw = project({ 'lib/utils/middleware.ts': "export const config = { matcher: ['/x'] };" });
  assert.deepEqual(kinds(inventory(notMw), 'middleware'), []);
});

test('patternCoversApi heuristic', () => {
  assert.equal(patternCoversApi('/api/:path*'), true);
  assert.equal(patternCoversApi('/:path*'), true);
  assert.equal(patternCoversApi('/((?!api|_next).*)'), false);
  assert.equal(patternCoversApi('/((?!_next).*)'), true);
  assert.equal(patternCoversApi('/dashboard'), false);
});

test('express-route: router/app calls with a path literal', () => {
  const root = project({
    'server/index.js': "const express = require('express');\nconst app = express();\napp.get('/users/:id', h);\nrouter.post(\"/login\", h);\nconst m = new Map(); m.get('key');",
  });
  const r = kinds(inventory(root), 'express-route');
  assert.deepEqual(r.map((e) => [e.line, e.detail]), [[3, 'GET /users/:id (app)'], [4, 'POST /login (router)']]);

  const neg = project({ 'a.js': "app.get('/x', h);" });
  assert.deepEqual(kinds(inventory(neg), 'express-route'), []);
});

test('function: Firebase v1 and v2 triggers', () => {
  const root = project({
    'functions/src/index.ts': [
      "import { onCall, onRequest } from 'firebase-functions/v2/https';",
      "import { onDocumentCreated } from 'firebase-functions/v2/firestore';",
      "import * as functions from 'firebase-functions';",
      'export const addAdmin = onCall(async (req) => {});',
      "export const onUser = onDocumentCreated('users/{id}', async () => {});",
      'exports.api = functions.https.onRequest(app);',
      "exports.legacy = functions.region('europe-west1').firestore.document('a/{b}').onCreate(() => {});",
      'const notExported = onCall(() => {});',
    ].join('\n'),
  });
  const r = kinds(inventory(root), 'function');
  assert.deepEqual(r.map((e) => [e.line, e.detail]), [
    [4, 'onCall addAdmin'],
    [5, 'onDocumentCreated onUser'],
    [6, 'https.onRequest api'],
    [7, "region('europe-west1').firestore.document('a/{b}').onCreate legacy"],
  ]);

  const neg = project({ 'src/ui.ts': 'export const handler = onClick(() => {});' });
  assert.deepEqual(kinds(inventory(neg), 'function'), []);
});

test('rules: match blocks and RTDB rules', () => {
  const root = project({
    'firestore.rules': [
      "rules_version = '2';",
      'service cloud.firestore {',
      '  match /databases/{database}/documents {',
      '    // match /commented/{x} {',
      '    match /users/{uid} {',
      '      allow read: if true;',
      '    }',
      '  }',
      '}',
    ].join('\n'),
    'database.rules.json': '{\n  "rules": {\n    ".read": false,\n    "users": {\n      "$uid": {\n        ".write": "auth.uid === $uid"\n      }\n    }\n  }\n}',
  });
  const r = kinds(inventory(root), 'rules');
  assert.deepEqual(r.map((e) => [e.file, e.line, e.detail]), [
    ['database.rules.json', 3, 'database.rules.json: / .read = false'],
    ['database.rules.json', 6, 'database.rules.json: /users/$uid .write = "auth.uid === $uid"'],
    ['firestore.rules', 3, 'firestore.rules: match /databases/{database}/documents'],
    ['firestore.rules', 5, 'firestore.rules: match /users/{uid}'],
  ]);
  const neg = project({ 'rules.txt': 'match /x {' });
  assert.deepEqual(kinds(inventory(neg), 'rules'), []);
});

test('sql: counts per file', () => {
  const root = project({
    'supabase/migrations/001_init.sql': 'create table a (id int);\nCREATE TABLE IF NOT EXISTS b (id int);\n-- create table c\ncreate policy p on a using (true);\ncreate or replace function f() returns int as $$ select 1 $$ language sql;',
  });
  const r = kinds(inventory(root), 'sql');
  assert.deepEqual(r.map((e) => e.detail), ['2 create table, 1 create policy, 1 create function']);
  assert.deepEqual(kinds(inventory(project({ 'a.ts': 'x' })), 'sql'), []);
});

test('client-component: "use client" files referencing env', () => {
  const root = project({
    'components/Map.tsx': '"use client";\nconst k = process.env.NEXT_PUBLIC_MAP_KEY;\nconst s = process.env.SECRET_THING;',
    'components/Plain.tsx': '"use client";\nexport default function P() { return null; }',
    'lib/server.ts': 'const s = process.env.SECRET_THING;',
  });
  const r = kinds(inventory(root), 'client-component');
  assert.deepEqual(r.map((e) => [e.file, e.line, e.detail]), [['components/Map.tsx', 2, 'NEXT_PUBLIC_MAP_KEY, SECRET_THING']]);
});

test('publicEnv: prefixed vars, de-duplicated by name+file', () => {
  const root = project({
    'src/a.ts': 'process.env.NEXT_PUBLIC_URL; process.env.NEXT_PUBLIC_URL;\nimport.meta.env.VITE_API;\nprocess.env.REACT_APP_X;\nimport.meta.env.PUBLIC_SITE;\nconst PUBLIC_CONSTANT = 1;\nprocess.env.SECRET;',
    'src/b.ts': 'process.env.NEXT_PUBLIC_URL',
    '.env.example': 'NEXT_PUBLIC_SUPABASE_URL=\nSECRET=1',
    'README.md': 'set NEXT_PUBLIC_DOCS',
  });
  const r = inventory(root).publicEnv;
  assert.deepEqual(r.map((p) => `${p.file}:${p.line}:${p.name}`), [
    '.env.example:1:NEXT_PUBLIC_SUPABASE_URL',
    'src/a.ts:1:NEXT_PUBLIC_URL',
    'src/a.ts:2:VITE_API',
    'src/a.ts:3:REACT_APP_X',
    'src/a.ts:4:PUBLIC_SITE',
    'src/b.ts:1:NEXT_PUBLIC_URL',
  ]);
});

test('CLI: human and JSON output, usage errors', () => {
  const root = project({
    'package.json': JSON.stringify({ dependencies: { next: '14' } }),
    'app/api/x/route.ts': 'export async function GET() {}',
  });
  const human = spawnSync(process.execPath, [SCRIPT, root], { encoding: 'utf8' });
  assert.equal(human.status, 0);
  assert.match(human.stdout, /^stacks: nextjs/m);
  assert.match(human.stdout, /^app\/api\/x\/route\.ts:1 {2}route {2}GET \/api\/x$/m);
  const json = spawnSync(process.execPath, [SCRIPT, root, '--json'], { encoding: 'utf8' });
  assert.equal(json.status, 0);
  assert.deepEqual(JSON.parse(json.stdout).stacks, ['nextjs']);
  assert.equal(spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' }).status, 2);
  assert.equal(spawnSync(process.execPath, [SCRIPT, path.join(root, 'nope')], { encoding: 'utf8' }).status, 2);
});

test('CLI caps human output at 200 lines', () => {
  const files = { 'package.json': '{}' };
  const body = Array.from({ length: 250 }, (_, i) => `router.get('/r${i}', h);`).join('\n');
  files['server.js'] = `const express = require('express');\n${body}`;
  const out = spawnSync(process.execPath, [SCRIPT, project(files)], { encoding: 'utf8' }).stdout.trim().split('\n');
  assert.equal(out.length, 201);
  assert.match(out[200], /^… and 51 more/);
});
