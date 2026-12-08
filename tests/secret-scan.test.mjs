import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { secretScan, isPlaceholder } from '../skills/shipsafe/scripts/secret-scan.mjs';

const SCRIPT = fileURLToPath(new URL('../skills/shipsafe/scripts/secret-scan.mjs', import.meta.url));
const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function project(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-sec-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return root;
}

// Synthetic, non-functional credential-shaped values, assembled at runtime.
const j = (...p) => p.join('');
const STRIPE_LIVE = j('sk_', 'live_', '51Hq8wQ2eZvKYlo2Cabc123XYZ');
const STRIPE_TEST = j('sk_', 'test_', '4eC39HqLyjWDarjtT1zdp7dc');
const STRIPE_RK = j('rk_', 'live_', 'Zx9Yw8Vu7Ts6Rq5Po4Nm');
const WHSEC = j('whsec_', 'MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw');
const AWS = j('AKIA', 'IOSFODNN7EXAMPLQ');
const GHP = j('ghp_', 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A');
const GHPAT = j('github_pat_', '11ABCDEFG0123456789_abcdefghijklmnop');
const SLACK = j('xoxb-', '123456789012-abcdefghij');
const SENDGRID = j('SG.', 'ngeVfQFYQlKU0ufo8x5d1A', '.', 'TwL2iGABf9DHoTf-09kqeF8tAmbihYzrnopKc-1s5cr');
const RESEND = j('re_', 'c1tpEyD8_NKFusih9vKVQknRAQfmFcWCv');
const OPENAI = j('sk-', 'proj-', 'Ab12Cd34Ef56Gh78Ij90Kl12');
const PK = j('pk_', 'live_', '51Hq8wQ2eZvKYlo2Cxyz');
const FIREBASE = j('AIza', 'SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY');
function jwt(payload) {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b({ alg: 'HS256', typ: 'JWT' })}.${b(payload)}.${j('Sfl', 'KxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c')}`;
}

const scan = (files) => secretScan(project(files)).leads;
const ofKind = (leads, kind) => leads.filter((l) => l.kind === kind);

test('provider-key: known shapes, redacted to four characters', () => {
  const values = [STRIPE_LIVE, STRIPE_TEST, STRIPE_RK, WHSEC, AWS, GHP, GHPAT, SLACK, SENDGRID, RESEND, OPENAI];
  const src = values.map((v, i) => `const k${i} = "${v}";`).join('\n') + '\n-----BEGIN RSA PRIVATE KEY-----\n';
  const leads = scan({ 'src/keys.ts': src });
  const pk = ofKind(leads, 'provider-key');
  assert.equal(pk.length, values.length + 1);
  for (const [i, v] of values.entries()) {
    const l = pk.find((x) => x.line === i + 1);
    assert.ok(l, `no lead for line ${i + 1}`);
    assert.ok(l.detail.includes(`${v.slice(0, 4)}…`));
    assert.ok(!l.detail.includes(v.slice(0, 8)), `value leaked in: ${l.detail}`);
  }
  assert.match(pk[pk.length - 1].detail, /private key block/);
  // hardcoded-secret is not duplicated for a value already reported as a provider key
  assert.deepEqual(ofKind(leads, 'hardcoded-secret'), []);
});

test('provider-key negatives: ordinary identifiers and prose', () => {
  const leads = scan({
    'src/a.ts': 'const task-list = 1;\nconst re_render_component_now = true;\nconst risk-assessment-for-this-thing = 2;\nconst s = "sk_live_";',
  });
  assert.deepEqual(leads, []);
});

test('JWTs: service_role, anon, other', () => {
  const leads = scan({
    'a.ts': `const a = "${jwt({ iss: 'supabase', role: 'service_role' })}";\nconst b = "${jwt({ iss: 'supabase', role: 'anon' })}";\nconst c = "${jwt({ sub: '123' })}";`,
  });
  const sr = ofKind(leads, 'supabase-service-role-jwt');
  assert.equal(sr.length, 1);
  assert.equal(sr[0].line, 1);
  assert.match(sr[0].detail, /eyJh…/);
  const anon = ofKind(leads, 'public-by-design');
  assert.equal(anon.length, 1);
  assert.match(anon[0].detail, /anon keys are public/);
  assert.equal(ofKind(leads, 'provider-key').length, 1);
});

test('public-by-design: Stripe publishable key and Firebase web config', () => {
  const leads = scan({
    'src/firebase.ts': `const firebaseConfig = {\n  apiKey: "${FIREBASE}",\n  authDomain: "demo.firebaseapp.com",\n  projectId: "demo",\n};\nconst stripe = "${PK}";`,
    'src/maps.ts': `const mapsKey = "${FIREBASE}";`,
  });
  const pub = ofKind(leads, 'public-by-design');
  assert.deepEqual(pub.map((l) => [l.file, l.line]), [['src/firebase.ts', 2], ['src/firebase.ts', 6]]);
  assert.ok(pub.every((l) => /not a secret/.test(l.detail)));
  // A Google key outside a Firebase config is a provider-key lead, not public-by-design.
  const maps = leads.filter((l) => l.file === 'src/maps.ts');
  assert.deepEqual(maps.map((l) => l.kind), ['provider-key']);
  assert.deepEqual(ofKind(leads, 'hardcoded-secret'), []);
});

test('hardcoded-secret: positive and placeholder negatives', () => {
  const leads = scan({
    'src/config.ts': [
      'const JWT_SECRET = "s3cr3t-value-1234567";',
      'const config = { apiKey: \'Zq81hdjK2Lmw9xPq\' };',
      '"password": "Tr0ub4dor&3xyz"',
      'const API_KEY = "your-api-key-here-123";',
      'const token = "xxxxxxxxxxxxxxxxxxxx";',
      'const secret = "aaaaaaaaaaaaaaaaaaa";',
      'const password = "short";',
      'const authToken = process.env.AUTH_TOKEN;',
      'const passwordLabel = "Enter your password";',
      'const tokenUrl = "https://oauth2.example.org/token";',
      'const secretName = "STRIPE_SECRET_KEY";',
      'if (token === "abcdefghijklmnopq") {}',
      'const author = "JaneDoeTheAuthor";',
      'const SECRET = "<replace-me-please>";',
      'const apiKey = "TODO_fill_this_in_later";',
      'const auth_secret = "changeme-changeme";',
    ].join('\n'),
  });
  const hs = ofKind(leads, 'hardcoded-secret');
  assert.deepEqual(hs.map((l) => l.line), [1, 2, 3]);
  assert.equal(hs[0].detail, 'JWT_SECRET = s3cr… (20 chars)');
  assert.ok(placeholdersOk());
});

function placeholdersOk() {
  return ['your-key', 'example123', 'changeme', 'REPLACE_ME', 'placeholder', 'xxxx1234', '<key>', 'abc...', 'todo', 'process.env.X', 'zzzzzz', '']
    .every(isPlaceholder) && !isPlaceholder('Zq81hdjK2Lmw9xPq');
}

test('fallback-secret: env var with a literal fallback', () => {
  const leads = scan({
    'src/auth.ts': [
      'const secret = process.env.JWT_SECRET || "dev-secret-123";',
      "const key = import.meta.env.VITE_API_KEY ?? 'fallbackkey';",
      'const port = process.env.PORT || "3000";',
      'const s2 = process.env.SESSION_SECRET || "";',
      'const s3 = process.env["NEXTAUTH_SECRET"] || `x`;',
      'const base = process.env.NEXTAUTH_URL ?? "http://localhost:3000";',
    ].join('\n'),
  });
  const fb = ofKind(leads, 'fallback-secret');
  assert.deepEqual(fb.map((l) => l.line), [1, 2, 5]);
  assert.match(fb[0].detail, /JWT_SECRET \|\| literal dev-… \(14 chars\)/);
  assert.deepEqual(ofKind(leads, 'hardcoded-secret'), []);
});

test('public-env-secret-name: code, .env.example; negatives', () => {
  const leads = scan({
    'src/admin.ts': 'const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\nconst k2 = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\nconst u = process.env.NEXT_PUBLIC_SUPABASE_URL;',
    '.env.example': `VITE_ADMIN_EMAIL=\nREACT_APP_GITHUB_TOKEN=\nPUBLIC_DB_PASSWORD=\nNEXT_PUBLIC_ANON_KEY=\nSTRIPE_SECRET_KEY=${STRIPE_LIVE}\nJWT_SECRET=realvalue123456789`,
  });
  const pe = ofKind(leads, 'public-env-secret-name');
  assert.deepEqual(pe.map((l) => `${l.file}:${l.line}`), ['.env.example:1', '.env.example:2', '.env.example:3', 'src/admin.ts:1']);
  // .env.example yields only public-env-secret-name leads
  assert.ok(leads.filter((l) => l.file === '.env.example').every((l) => l.kind === 'public-env-secret-name'));
});

test('env-file-committed: real values vs placeholders and templates', () => {
  const leads = scan({
    '.env': '# comment\nDATABASE_URL=postgres://u:pw@host/db\nEMPTY=\n',
    '.env.local': 'API_KEY=your-api-key\nSECRET=changeme\n',
    '.env.production': `STRIPE_SECRET_KEY="${STRIPE_LIVE}"\n`,
    '.env.sample': 'SECRET=realvalue123456789\n',
    '.env.template': 'SECRET=realvalue123456789\n',
  });
  const ef = ofKind(leads, 'env-file-committed');
  assert.deepEqual(ef.map((l) => [l.file, l.line]), [['.env', 2], ['.env.production', 1]]);
  assert.match(ef[0].detail, /DATABASE_URL/);
  assert.ok(!ef[0].detail.includes('postgres'));
  // the provider key inside .env.production is still reported, redacted
  assert.equal(ofKind(leads, 'provider-key').filter((l) => l.file === '.env.production').length, 1);
  assert.deepEqual(leads.filter((l) => l.file.startsWith('.env.sample') || l.file.startsWith('.env.template')), []);
});

test('skips lockfiles, minified files, images and skip-listed directories', () => {
  const leads = scan({
    'package-lock.json': `{"x": "${STRIPE_LIVE}"}`,
    'yarn.lock': STRIPE_LIVE,
    'public/app.js': `var a="${STRIPE_LIVE}";${'x'.repeat(2100)}`,
    'public/logo.svg': `<svg>${STRIPE_LIVE}</svg>`,
    'node_modules/pkg/index.js': `const k = "${STRIPE_LIVE}";`,
    'dist/out.js': `const k = "${STRIPE_LIVE}";`,
  });
  assert.deepEqual(leads, []);
});

test('CLI: human and JSON output never print the full value; usage errors', () => {
  const root = project({ 'src/a.ts': `const k = "${STRIPE_LIVE}";` });
  const human = spawnSync(process.execPath, [SCRIPT, root], { encoding: 'utf8' });
  assert.equal(human.status, 0);
  assert.match(human.stdout, /^src\/a\.ts:1 {2}provider-key {2}Stripe secret key \(live\) sk_l…$/m);
  assert.ok(!human.stdout.includes(STRIPE_LIVE.slice(0, 6)));
  const json = spawnSync(process.execPath, [SCRIPT, root, '--json'], { encoding: 'utf8' });
  assert.equal(json.status, 0);
  assert.ok(!json.stdout.includes(STRIPE_LIVE.slice(0, 6)));
  assert.equal(JSON.parse(json.stdout).leads.length, 1);
  assert.equal(spawnSync(process.execPath, [SCRIPT, root, 'extra'], { encoding: 'utf8' }).status, 2);
  const empty = spawnSync(process.execPath, [SCRIPT, project({ 'a.txt': 'hello' })], { encoding: 'utf8' });
  assert.equal(empty.stdout.trim(), 'no leads');
});
