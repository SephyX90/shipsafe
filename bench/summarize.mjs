#!/usr/bin/env node
// Summarises repeated benchmark runs.
//
//   node bench/summarize.mjs bench/runs/2026-12-08 [--json]
//
// Layout expected under the given directory:
//
//   <auditor>/run-1/<fixture>.json
//   <auditor>/run-2/<fixture>.json
//   ...
//
// Each run directory is scored with score.mjs. Only runs that cover the same
// fixtures are comparable, so the fixture count is printed for every run.

import { readdirSync, statSync, existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';

const SCORE = join(dirname(fileURLToPath(import.meta.url)), 'score.mjs');

const isDir = (p) => existsSync(p) && statSync(p).isDirectory();

export function scoreRun(dir) {
  const out = spawnSync(process.execPath, [SCORE, '--reports', dir, '--json'], { encoding: 'utf8' });
  if (out.status !== 0) throw new Error(`score.mjs failed for ${dir}: ${out.stderr}`);
  return JSON.parse(out.stdout);
}

export function stats(values) {
  if (!values.length) return { n: 0, mean: null, min: null, max: null, sd: null };
  const n = values.length;
  const mean = values.reduce((a, b) => a + b, 0) / n;
  const sd = n > 1 ? Math.sqrt(values.reduce((a, v) => a + (v - mean) ** 2, 0) / (n - 1)) : null;
  return { n, mean, min: Math.min(...values), max: Math.max(...values), sd };
}

export function summarize(root, score = scoreRun) {
  const auditors = [];
  for (const name of readdirSync(root).sort()) {
    const dir = join(root, name);
    if (!isDir(dir)) continue;
    const runDirs = readdirSync(dir)
      .filter((d) => /^run-\d+$/.test(d) && isDir(join(dir, d)))
      .sort((a, b) => Number(a.slice(4)) - Number(b.slice(4)));
    if (!runDirs.length) continue;

    const runs = [];
    const missed = new Map();
    const trapHits = new Map();
    const perFixture = new Map();
    for (const run of runDirs) {
      const scored = score(join(dir, run));
      if (!scored.results.length) continue;
      runs.push({ run, ...scored.total });
      for (const r of scored.results) {
        for (const m of r.missed) missed.set(m.id, (missed.get(m.id) ?? 0) + 1);
        for (const t of r.trap_hits) trapHits.set(t.id, (trapHits.get(t.id) ?? 0) + 1);
        if (!perFixture.has(r.fixture)) perFixture.set(r.fixture, []);
        perFixture.get(r.fixture).push(r.totals);
      }
    }
    if (!runs.length) continue;
    auditors.push({
      auditor: name,
      runs,
      found: stats(runs.map((r) => r.found)),
      extras: stats(runs.map((r) => r.extras)),
      trap_hits: stats(runs.map((r) => r.trap_hits)),
      fixtures: [...perFixture].sort((a, b) => a[0].localeCompare(b[0])).map(([fixture, t]) => ({
        fixture,
        expected: t[0].expected,
        traps: t[0].traps,
        found: stats(t.map((x) => x.found)),
        extras: stats(t.map((x) => x.extras)),
        trap_hits: stats(t.map((x) => x.trap_hits)),
      })),
      missed: Object.fromEntries([...missed].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))),
      trap_hit_ids: Object.fromEntries([...trapHits].sort((a, b) => b[1] - a[1])),
    });
  }
  return auditors;
}

const fmt = (s, digits = 1) =>
  s.n === 0 ? '-' : `${s.mean.toFixed(digits)} (${s.min}–${s.max}${s.sd === null ? '' : `, sd ${s.sd.toFixed(1)}`})`;

function main(argv) {
  const json = argv.includes('--json');
  const dirArg = argv.find((a) => !a.startsWith('--'));
  if (!dirArg) {
    console.error('usage: summarize.mjs <runs directory> [--json]');
    return 2;
  }
  const result = summarize(resolve(dirArg));
  if (json) {
    console.log(JSON.stringify(result, null, 2));
    return 0;
  }
  for (const a of result) {
    console.log(`${a.auditor}: ${a.runs.length} run(s)`);
    for (const r of a.runs) {
      console.log(
        `  ${r.run}: ${r.fixtures} fixture(s), found ${r.found}/${r.expected}, extras ${r.extras}, ` +
          `traps avoided ${r.traps - r.trap_hits}/${r.traps}`,
      );
    }
    console.log(`  found     mean ${fmt(a.found)}`);
    console.log(`  extras    mean ${fmt(a.extras)}`);
    console.log(`  trap hits mean ${fmt(a.trap_hits)}`);
    for (const f of a.fixtures) {
      console.log(
        `  ${f.fixture} (n=${f.found.n}): found ${fmt(f.found)} of ${f.expected}, extras ${fmt(f.extras)}, ` +
          `trap hits ${fmt(f.trap_hits)} of ${f.traps}`,
      );
    }
    const missed = Object.entries(a.missed);
    if (missed.length) console.log(`  missed    ${missed.map(([id, n]) => `${id}×${n}`).join(' ')}`);
    const hits = Object.entries(a.trap_hit_ids);
    if (hits.length) console.log(`  trap hits ${hits.map(([id, n]) => `${id}×${n}`).join(' ')}`);
  }
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2));
}
