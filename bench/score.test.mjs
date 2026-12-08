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
