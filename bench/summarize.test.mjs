import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, basename } from 'node:path';
import { stats, summarize } from './summarize.mjs';

test('stats gives mean, range and sample standard deviation', () => {
  const s = stats([57, 61, 61, 60, 61]);
  assert.equal(s.n, 5);
  assert.equal(s.mean, 60);
  assert.equal(s.min, 57);
  assert.equal(s.max, 61);
  assert.ok(Math.abs(s.sd - Math.sqrt(3)) < 1e-9);
});

test('stats of one value has no standard deviation, of none has nothing', () => {
  assert.deepEqual(stats([4]), { n: 1, mean: 4, min: 4, max: 4, sd: null });
  assert.deepEqual(stats([]), { n: 0, mean: null, min: null, max: null, sd: null });
});

test('summarize groups run-N directories per auditor, in numeric order', () => {
  const root = mkdtempSync(join(tmpdir(), 'summarize-'));
  try {
    for (const d of ['a/run-1', 'a/run-2', 'a/run-10', 'a/notes', 'b/run-1', 'empty']) {
      mkdirSync(join(root, d), { recursive: true });
    }
    writeFileSync(join(root, 'README.txt'), 'not an auditor');

    // A stand-in scorer: found depends on the run, so order and grouping are visible.
    const fake = (dir) => {
      const run = Number(basename(dir).slice(4));
      const totals = { expected: 10, found: 10 - run, traps: 4, trap_hits: run === 2 ? 1 : 0, extras: run };
      return {
        results: [{
          fixture: 'demo',
          totals,
          missed: Array.from({ length: run }, (_, i) => ({ id: `D-${i + 1}` })),
          trap_hits: run === 2 ? [{ id: 'D-T1' }] : [],
        }],
        total: { fixtures: 1, found: totals.found, expected: 10, trap_hits: totals.trap_hits, traps: 4, extras: run },
      };
    };

    const out = summarize(root, fake);
    assert.deepEqual(out.map((a) => a.auditor), ['a', 'b']);
    const a = out[0];
    assert.deepEqual(a.runs.map((r) => r.run), ['run-1', 'run-2', 'run-10']);
    assert.deepEqual(a.runs.map((r) => r.found), [9, 8, 0]);
    assert.equal(a.found.n, 3);
    assert.equal(a.found.min, 0);
    assert.equal(a.found.max, 9);
    assert.deepEqual(a.missed['D-1'], 3);
    assert.deepEqual(a.missed['D-2'], 2);
    assert.deepEqual(a.trap_hit_ids, { 'D-T1': 1 });
    assert.equal(a.fixtures.length, 1);
    assert.equal(a.fixtures[0].fixture, 'demo');
    assert.equal(a.fixtures[0].expected, 10);
    assert.equal(a.fixtures[0].found.n, 3);
    assert.equal(out[1].found.sd, null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('summarize skips runs with no scored fixture', () => {
  const root = mkdtempSync(join(tmpdir(), 'summarize-'));
  try {
    mkdirSync(join(root, 'a/run-1'), { recursive: true });
    assert.deepEqual(summarize(root, () => ({ results: [], total: {} })), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
