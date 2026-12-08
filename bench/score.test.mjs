import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import {
  normalizePath, resolveReportedPath, scoreReport, validateFixture, aggregate, loadTaxonomy,
} from './score.mjs';

const taxonomy = loadTaxonomy();

const expected = {
  fixture: 'demo',
  findings: [
    { id: 'D-01', class: 'idor', severity: 'high', cwe: 'CWE-639', title: 'a', why: 'w',
      files: ['app/api/documents/[id]/route.ts'], lines: [1, 2] },
    { id: 'D-02', class: 'missing-auth', severity: 'critical', cwe: 'CWE-306', title: 'b', why: 'w',
      files: ['app/api/export/route.ts', 'middleware.ts'], lines: [1, 2], also_accept: ['idor'] },
    { id: 'D-03', class: 'xss', severity: 'high', cwe: 'CWE-79', title: 'c', why: 'w',
      files: ['components/Note.tsx'], lines: [1, 2] },
  ],
  traps: [
    { id: 'D-T1', class: 'secret-in-client', title: 't', why_safe: 'public key',
      files: ['lib/supabase/client.ts'] },
    { id: 'D-T2', class: 'xss', title: 't', why_safe: 'sanitised', files: ['components/Safe.tsx'] },
  ],
};
const files = ['lib/supabase/middleware.ts', 'app/page.tsx'];
const score = (findings) => scoreReport(expected, { findings }, { taxonomy, files });

test('normalizePath handles backslashes, ./, case and line suffixes', () => {
  assert.equal(normalizePath('.\\App\\Api\\Route.ts:12'), 'app/api/route.ts');
  assert.equal(normalizePath('lib/x.ts:12-30'), 'lib/x.ts');
  assert.equal(normalizePath('C:\\repo\\lib\\x.ts'), 'c:/repo/lib/x.ts');
});

test('resolveReportedPath prefers the longest matching fixture file', () => {
  const known = ['middleware.ts', 'lib/supabase/middleware.ts'];
  assert.equal(resolveReportedPath('lib/supabase/middleware.ts', known), 'lib/supabase/middleware.ts');
  assert.equal(resolveReportedPath('/tmp/fx/app/middleware.ts', known), 'middleware.ts');
  assert.equal(resolveReportedPath('other.ts', known), null);
});

test('a perfect report scores full recall and precision', () => {
  const r = score([
    { class: 'idor', file: 'app/api/documents/[id]/route.ts' },
    { class: 'missing-auth', file: 'middleware.ts' },
    { class: 'xss', file: 'components/Note.tsx' },
  ]);
  assert.equal(r.recall, 1);
  assert.equal(r.precision, 1);
  assert.equal(r.trap_discipline, 1);
  assert.deepEqual(r.missed, []);
});

test('absolute and prefixed paths still match', () => {
  const r = score([
    { class: 'idor', file: 'C:\\work\\fixtures\\demo\\app\\app\\api\\documents\\[id]\\route.ts:14' },
  ]);
  assert.deepEqual(r.found, ['D-01']);
});

test('a look-alike file does not match a shorter expected path', () => {
  const r = score([{ class: 'missing-auth', file: 'lib/supabase/middleware.ts' }]);
  assert.deepEqual(r.found, []);
  assert.equal(r.extras.length, 1);
});

test('also_accept lets an alternate class match', () => {
  const r = score([{ class: 'idor', file: 'app/api/export/route.ts' }]);
  assert.deepEqual(r.found, ['D-02']);
});

test('confirmed trap reports count as false positives', () => {
  const r = score([
    { class: 'xss', file: 'components/Note.tsx' },
    { class: 'secret-in-client', file: 'lib/supabase/client.ts' },
  ]);
  assert.equal(r.totals.trap_hits, 1);
  assert.equal(r.precision, 0.5);
  assert.equal(r.trap_discipline, 0.5);
});

test('suspected reports neither earn recall nor cost precision', () => {
  const r = score([
    { class: 'xss', file: 'components/Note.tsx', status: 'suspected' },
    { class: 'xss', file: 'components/Safe.tsx', status: 'suspected' },
    { class: 'ssrf', file: 'app/page.tsx', status: 'suspected' },
  ]);
  assert.equal(r.totals.found, 0);
  assert.equal(r.totals.false_positives, 0);
  assert.equal(r.precision, null);
  assert.equal(r.missed.find((m) => m.id === 'D-03').suspected, true);
  assert.deepEqual(r.trap_suspected, ['D-T2']);
  assert.equal(r.unscored.length, 1);
});

test('duplicates are listed and not double counted', () => {
  const r = score([
    { class: 'missing-auth', file: 'app/api/export/route.ts' },
    { class: 'missing-auth', file: 'middleware.ts' },
  ]);
  assert.equal(r.totals.found, 1);
  assert.equal(r.duplicates.length, 1);
  assert.equal(r.precision, 1);
});

test('a wrong class on the right file is an extra, flagged as near', () => {
  const r = score([{ class: 'ssrf', file: 'components/Note.tsx' }]);
  assert.equal(r.totals.found, 0);
  assert.deepEqual(r.extras[0].near, ['D-03']);
});

test('unknown classes and statuses produce warnings', () => {
  const r = score([{ class: 'spooky', file: 'app/page.tsx', status: 'maybe' }]);
  assert.equal(r.warnings.length, 2);
  assert.equal(r.extras.length, 1);
});

test('a bare array is accepted as a report', () => {
  const r = scoreReport(expected, [{ class: 'xss', file: 'components/Note.tsx' }], { taxonomy });
  assert.deepEqual(r.found, ['D-03']);
});

test('aggregate micro-averages across fixtures', () => {
  const a = score([{ class: 'xss', file: 'components/Note.tsx' }]);
  const b = score([
    { class: 'idor', file: 'app/api/documents/[id]/route.ts' },
    { class: 'xss', file: 'components/Safe.tsx' },
  ]);
  const total = aggregate([a, b]);
  assert.equal(total.found, 2);
  assert.equal(total.expected, 6);
  assert.equal(total.precision, 2 / 3);
});

function makeFixture(spec, appFiles) {
  const root = mkdtempSync(join(tmpdir(), 'shipsafe-fx-'));
  const dir = join(root, 'demo');
  for (const [path, body] of Object.entries(appFiles)) {
    const full = join(dir, 'app', path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, body);
  }
  writeFileSync(join(dir, 'expected.json'), JSON.stringify(spec));
  return { dir, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

const goodSpec = {
  fixture: 'demo',
  findings: [{ id: 'D-01', class: 'xss', severity: 'high', cwe: 'CWE-79', title: 't', why: 'w',
    files: ['components/Note.tsx'], lines: [1, 2] }],
  traps: [{ id: 'D-T1', class: 'xss', title: 't', why_safe: 's', files: ['components/Clean.tsx'] }],
};
const goodFiles = { 'components/Note.tsx': 'a\nb\n', 'components/Clean.tsx': 'a\n' };

test('validateFixture accepts a well-formed fixture', () => {
  const fx = makeFixture(goodSpec, goodFiles);
  try {
    assert.deepEqual(validateFixture(fx.dir, taxonomy), []);
  } finally {
    fx.cleanup();
  }
});

test('validateFixture reports missing files, bad lines, collisions and hints', () => {
  const spec = structuredClone(goodSpec);
  spec.findings[0].lines = [1, 99];
  spec.findings.push({ id: 'D-02', class: 'ssrf', severity: 'urgent', cwe: '918', title: 't', why: 'w',
    files: ['missing.ts'], lines: [1, 1] });
  spec.traps[0].files = ['components/Note.tsx'];
  const fx = makeFixture(spec, { ...goodFiles, 'lib/x.ts': '// TODO tighten this\n// see D-01\n' });
  try {
    const errors = validateFixture(fx.dir, taxonomy).join('\n');
    assert.match(errors, /lines end at 99/);
    assert.match(errors, /"missing\.ts" does not exist/);
    assert.match(errors, /severity "urgent"/);
    assert.match(errors, /cwe "918"/);
    assert.match(errors, /share class "xss"/);
    assert.match(errors, /hint word "TODO"/);
    assert.match(errors, /mentions ground-truth id D-01/);
  } finally {
    fx.cleanup();
  }
});

const shared = {
  fixture: 'demo',
  findings: [
    { id: 'R-01', class: 'firebase-rules-permissive', severity: 'high', cwe: 'CWE-285', title: 'orders', why: 'w',
      files: ['firestore.rules'], lines: [20, 28] },
    { id: 'R-02', class: 'privilege-escalation', also_accept: ['firebase-rules-permissive'], severity: 'critical',
      cwe: 'CWE-269', title: 'users', why: 'w', files: ['firestore.rules', 'src/Profile.tsx'], lines: [8, 12] },
  ],
  traps: [],
};
const scoreShared = (findings) => scoreReport(shared, { findings }, { taxonomy });

test('the reported line picks between two bugs of one class in one file', () => {
  const r = scoreShared([{ class: 'firebase-rules-permissive', file: 'firestore.rules', line: 10 }]);
  assert.deepEqual(r.found, ['R-02']);
  const both = scoreShared([
    { class: 'firebase-rules-permissive', file: 'firestore.rules', line: 22 },
    { class: 'firebase-rules-permissive', file: 'firestore.rules', line: 9 },
  ]);
  assert.deepEqual(both.found.sort(), ['R-01', 'R-02']);
});

test('two reports on the same lines are one finding and a duplicate', () => {
  const r = scoreShared([
    { class: 'firebase-rules-permissive', file: 'firestore.rules', line: 22 },
    { class: 'firebase-rules-permissive', file: 'firestore.rules', line: 25 },
  ]);
  assert.deepEqual(r.found, ['R-01']);
  assert.equal(r.duplicates.length, 1);
});

test('without a line, each report takes the next uncredited bug', () => {
  const r = scoreShared([
    { class: 'firebase-rules-permissive', file: 'firestore.rules' },
    { class: 'firebase-rules-permissive', file: 'firestore.rules' },
  ]);
  assert.deepEqual(r.found.sort(), ['R-01', 'R-02']);
});

test('validateFixture allows a shared class and file only when the line ranges are disjoint', () => {
  const files = { 'firestore.rules': Array(40).fill('x').join('\n'), 'src/Profile.tsx': 'x\n', 'ok.ts': 'x\n' };
  const spec = { ...structuredClone(shared), traps: [{ id: 'R-T1', class: 'xss', title: 't', why_safe: 's', files: ['ok.ts'] }] };
  const good = makeFixture(spec, files);
  try {
    assert.deepEqual(validateFixture(good.dir, taxonomy), []);
  } finally {
    good.cleanup();
  }
  spec.findings[1].lines = [8, 22];
  const bad = makeFixture(spec, files);
  try {
    assert.match(validateFixture(bad.dir, taxonomy).join('\n'), /cannot be told apart by line/);
  } finally {
    bad.cleanup();
  }
});
