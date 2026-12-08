#!/usr/bin/env node
// Scores an audit report against a fixture's ground truth, and validates
// fixtures. No dependencies; Node 18 or later.
//
//   node bench/score.mjs --validate
//   node bench/score.mjs --fixture next-supabase --report out/next-supabase.json
//   node bench/score.mjs --reports out/            (one <fixture>.json per fixture)
//
// Add --json for machine-readable output.

import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { dirname, join, resolve, basename, extname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIXTURES = join(ROOT, 'fixtures');

const TEXT_EXT = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.sql', '.md', '.rules',
  '.prisma', '.env', '.example', '.yml', '.yaml', '.toml', '.css', '.html', '.txt', '',
]);

// Words that label code as a planted bug. A fixture that contains one gives
// the answer away, so validation fails on it.
const HINT = /\b(vuln\w*|insecure\w*|planted|exploit\w*|fixme|todo|hack(?:y|ed|s)?)\b/i;

export function loadTaxonomy(path = join(ROOT, 'skills', 'shipsafe', 'taxonomy.json')) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

export function normalizePath(p) {
  return String(p ?? '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/:\d+(?:[-:]\d+)?$/, '') // "file.ts:12" or "file.ts:12-30"
    .replace(/\/+/g, '/')
    .replace(/^\.\//, '')
    .toLowerCase();
}

// Maps whatever path a report used (relative, absolute, prefixed with the
// fixture directory) onto one real file of the fixture. The longest file path
// the reported path ends with wins, so "lib/supabase/middleware.ts" is never
// mistaken for "middleware.ts".
export function resolveReportedPath(reported, knownFiles) {
  const r = normalizePath(reported);
  if (!r) return null;
  let best = null;
  for (const file of knownFiles) {
    const f = normalizePath(file);
    if (r === f || r.endsWith('/' + f)) {
      if (best === null || f.length > best.length) best = f;
    }
  }
  return best;
}

function knownFilesOf(expected, extra = []) {
  const set = new Set(extra.map(normalizePath));
  for (const e of [...(expected.findings ?? []), ...(expected.traps ?? [])]) {
    for (const f of e.files ?? []) set.add(normalizePath(f));
  }
  return [...set];
}

function buildIndex(expected) {
  const index = new Map();
  const add = (key, value) => {
    if (!index.has(key)) index.set(key, []);
    index.get(key).push(value);
  };
  for (const f of expected.findings ?? []) {
    for (const cls of new Set([f.class, ...(f.also_accept ?? [])])) {
      for (const file of f.files ?? []) {
        add(`${cls}|${normalizePath(file)}`, { kind: 'finding', entry: f });
      }
    }
  }
  for (const t of expected.traps ?? []) {
    for (const file of t.files ?? []) {
      add(`${t.class}|${normalizePath(file)}`, { kind: 'trap', entry: t });
    }
  }
  return index;
}

// How far a reported line is from a finding's line range. The range only
// describes the finding's first file.
function lineDistance(entry, file, line) {
  if (!Number.isInteger(line) || normalizePath(entry.files?.[0]) !== file) return Infinity;
  const [first, last] = entry.lines ?? [];
  if (!Number.isInteger(first) || !Number.isInteger(last)) return Infinity;
  if (line < first) return first - line;
  if (line > last) return line - last;
  return 0;
}

// Several planted bugs can share a class and a file (two policies in one
// migration, two blocks in one rules file). The reported line picks between
// them; with no usable line, the first one not yet credited is taken.
function pickCandidate(candidates, file, line, found) {
  if (candidates.length === 1) return candidates[0];
  const ranked = candidates
    .map((c) => ({ c, d: lineDistance(c.entry, file, line) }))
    .sort((a, b) => a.d - b.d);
  if (ranked[0].d !== Infinity) return ranked[0].c;
  return candidates.find((c) => !found.has(c.entry.id)) ?? candidates[0];
}

// A report is `{ "findings": [...] }` or a bare array. Each entry needs
// `class` and `file`; `status` defaults to "confirmed".
export function scoreReport(expected, report, { taxonomy = loadTaxonomy(), files = [] } = {}) {
  const entries = Array.isArray(report) ? report : report?.findings;
  if (!Array.isArray(entries)) throw new Error('report has no "findings" array');

  const known = knownFilesOf(expected, files);
  const index = buildIndex(expected);
  const findingFiles = new Map();
  for (const f of expected.findings ?? []) {
    for (const file of f.files ?? []) {
      const key = normalizePath(file);
      if (!findingFiles.has(key)) findingFiles.set(key, []);
      findingFiles.get(key).push(f.id);
    }
  }

  const found = new Map();
  const suspected = new Map();
  const trapHits = new Map();
  const trapSuspected = new Map();
  const duplicates = [];
  const extras = [];
  const unscored = [];
  const warnings = [];

  entries.forEach((raw, i) => {
    const cls = String(raw?.class ?? '').trim().toLowerCase();
    let status = String(raw?.status ?? 'confirmed').trim().toLowerCase();
    const label = raw?.title ?? `entry ${i + 1}`;
    if (!taxonomy.statuses.includes(status)) {
      warnings.push(`"${label}": unknown status "${raw?.status}", treated as confirmed`);
      status = 'confirmed';
    }
    if (!(cls in taxonomy.classes)) {
      warnings.push(`"${label}": class "${raw?.class}" is not in the taxonomy`);
    }
    const file = resolveReportedPath(raw?.file, known);
    if (raw?.file && file === null) {
      warnings.push(`"${label}": file "${raw.file}" is not a file of this fixture`);
    }
    const item = { title: label, class: cls, file: file ?? normalizePath(raw?.file), status };
    const candidates = file === null ? undefined : index.get(`${cls}|${file}`);
    const hit = candidates && pickCandidate(candidates, file, Number(raw?.line), found);
    const confirmed = status === 'confirmed';

    if (hit?.kind === 'finding') {
      const id = hit.entry.id;
      if (!confirmed) {
        if (!suspected.has(id)) suspected.set(id, item);
      } else if (found.has(id)) {
        duplicates.push({ ...item, id });
      } else {
        found.set(id, item);
      }
    } else if (hit?.kind === 'trap') {
      const id = hit.entry.id;
      (confirmed ? trapHits : trapSuspected).set(id, item);
    } else if (confirmed) {
      const near = file === null ? [] : (findingFiles.get(file) ?? []);
      extras.push(near.length ? { ...item, near } : item);
    } else {
      unscored.push(item);
    }
  });

  const findings = expected.findings ?? [];
  const traps = expected.traps ?? [];
  const missed = findings.filter((f) => !found.has(f.id));
  const falsePositives = trapHits.size + extras.length;
  const bySeverity = {};
  for (const sev of taxonomy.severities) {
    const all = findings.filter((f) => f.severity === sev);
    if (all.length) {
      bySeverity[sev] = { found: all.filter((f) => found.has(f.id)).length, total: all.length };
    }
  }
  const recall = findings.length ? found.size / findings.length : null;
  const precision = found.size + falsePositives ? found.size / (found.size + falsePositives) : null;
  const f1 = recall && precision ? (2 * recall * precision) / (recall + precision) : recall === null || precision === null ? null : 0;

  return {
    fixture: expected.fixture,
    totals: {
      expected: findings.length,
      found: found.size,
      traps: traps.length,
      trap_hits: trapHits.size,
      extras: extras.length,
      false_positives: falsePositives,
    },
    recall,
    precision,
    f1,
    trap_discipline: traps.length ? (traps.length - trapHits.size) / traps.length : null,
    by_severity: bySeverity,
    found: [...found.keys()],
    missed: missed.map((f) => ({
      id: f.id, class: f.class, severity: f.severity, file: f.files[0],
      suspected: suspected.has(f.id),
    })),
    trap_hits: [...trapHits].map(([id, item]) => ({ id, ...item })),
    trap_suspected: [...trapSuspected.keys()],
    extras,
    duplicates,
    unscored,
    warnings,
  };
}

export function listFiles(dir, base = dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.git') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) listFiles(full, base, out);
    else out.push(full.slice(base.length + 1).replace(/\\/g, '/'));
  }
  return out;
}

function isText(file) {
  const name = basename(file);
  return TEXT_EXT.has(extname(name).toLowerCase()) || name.startsWith('.env');
}

// Checks one fixture directory against the rules in fixtures/README.md.
export function validateFixture(dir, taxonomy = loadTaxonomy()) {
  const errors = [];
  const name = basename(dir);
  const appDir = join(dir, 'app');
  const expectedPath = join(dir, 'expected.json');
  if (!existsSync(expectedPath)) return [`${name}: expected.json is missing`];
  if (!existsSync(appDir)) return [`${name}: app/ is missing`];

  let expected;
  try {
    expected = JSON.parse(readFileSync(expectedPath, 'utf8'));
  } catch (err) {
    return [`${name}: expected.json does not parse: ${err.message}`];
  }

  const err = (msg) => errors.push(`${name}: ${msg}`);
  if (expected.fixture !== name) err(`"fixture" is "${expected.fixture}", directory is "${name}"`);
  if (!Array.isArray(expected.findings) || !expected.findings.length) err('no findings');
  if (!Array.isArray(expected.traps) || !expected.traps.length) err('no traps');

  const files = listFiles(appDir);
  const fileSet = new Set(files.map(normalizePath));
  const ids = new Set();
  const pairs = new Map();
  const claim = (cls, file, entry, kind) => {
    const key = `${cls}|${normalizePath(file)}`;
    const id = entry.id ?? '(no id)';
    for (const other of pairs.get(key) ?? []) {
      const separable =
        kind === 'finding' && other.kind === 'finding' &&
        normalizePath(entry.files[0]) === normalizePath(file) &&
        normalizePath(other.entry.files[0]) === normalizePath(file) &&
        Array.isArray(entry.lines) && Array.isArray(other.entry.lines) &&
        (entry.lines[1] < other.entry.lines[0] || other.entry.lines[1] < entry.lines[0]);
      if (!separable) {
        err(`${id} and ${other.entry.id} share class "${cls}" and file "${file}" and cannot be told apart by line`);
      }
    }
    if (!pairs.has(key)) pairs.set(key, []);
    pairs.get(key).push({ entry, kind });
  };
  const common = (e, kind) => {
    const id = e.id ?? '(no id)';
    if (!e.id) err(`a ${kind} has no id`);
    else if (ids.has(e.id)) err(`duplicate id ${e.id}`);
    ids.add(e.id);
    if (!(e.class in taxonomy.classes)) err(`${id}: class "${e.class}" is not in the taxonomy`);
    if (!e.title) err(`${id}: no title`);
    if (!Array.isArray(e.files) || !e.files.length) {
      err(`${id}: no files`);
      return id;
    }
    for (const f of e.files) {
      if (!fileSet.has(normalizePath(f))) err(`${id}: file "${f}" does not exist under app/`);
    }
    return id;
  };

  for (const f of expected.findings ?? []) {
    const id = common(f, 'finding');
    if (!taxonomy.severities.includes(f.severity)) err(`${id}: severity "${f.severity}" is not valid`);
    if (!/^CWE-\d+$/.test(f.cwe ?? '')) err(`${id}: cwe "${f.cwe}" is not of the form CWE-123`);
    if (!f.why) err(`${id}: no "why"`);
    for (const cls of f.also_accept ?? []) {
      if (!(cls in taxonomy.classes)) err(`${id}: also_accept class "${cls}" is not in the taxonomy`);
    }
    for (const cls of new Set([f.class, ...(f.also_accept ?? [])])) {
      for (const file of f.files ?? []) claim(cls, file, f, 'finding');
    }
    const [first, last] = Array.isArray(f.lines) ? f.lines : [];
    if (!Number.isInteger(first) || !Number.isInteger(last) || first < 1 || last < first) {
      err(`${id}: "lines" must be [first, last]`);
    } else if (f.files?.[0] && fileSet.has(normalizePath(f.files[0]))) {
      const real = files.find((x) => normalizePath(x) === normalizePath(f.files[0]));
      const count = readFileSync(join(appDir, real), 'utf8').split('\n').length;
      if (last > count) err(`${id}: lines end at ${last} but ${f.files[0]} has ${count} lines`);
    }
  }
  for (const t of expected.traps ?? []) {
    const id = common(t, 'trap');
    if (!t.why_safe) err(`${id}: no "why_safe"`);
    for (const file of t.files ?? []) claim(t.class, file, t, 'trap');
  }

  for (const file of files.filter(isText)) {
    const text = readFileSync(join(appDir, file), 'utf8');
    text.split('\n').forEach((line, i) => {
      const hint = line.match(HINT);
      if (hint) err(`app/${file}:${i + 1} contains the hint word "${hint[0]}"`);
      for (const id of ids) {
        if (id && line.includes(id)) err(`app/${file}:${i + 1} mentions ground-truth id ${id}`);
      }
    });
  }
  return errors;
}

export function fixtureDirs(root = FIXTURES) {
  if (!existsSync(root)) return [];
  return readdirSync(root)
    .map((n) => join(root, n))
    .filter((d) => statSync(d).isDirectory() && existsSync(join(d, 'expected.json')));
}

function scoreFixture(dir, reportPath, taxonomy) {
  const expected = JSON.parse(readFileSync(join(dir, 'expected.json'), 'utf8'));
  const report = JSON.parse(readFileSync(reportPath, 'utf8'));
  const appDir = join(dir, 'app');
  const files = existsSync(appDir) ? listFiles(appDir) : [];
  return scoreReport(expected, report, { taxonomy, files });
}

const pct = (x) => (x === null ? 'n/a' : `${(x * 100).toFixed(1)}%`);

function printResult(r) {
  const t = r.totals;
  console.log(
    `${r.fixture}: found ${t.found}/${t.expected} (recall ${pct(r.recall)}), ` +
      `precision ${pct(r.precision)}, traps avoided ${t.traps - t.trap_hits}/${t.traps}`,
  );
  for (const m of r.missed) {
    console.log(`  missed    ${m.id}  ${m.severity}  ${m.class}  ${m.file}${m.suspected ? '  (reported as suspected)' : ''}`);
  }
  for (const h of r.trap_hits) console.log(`  trap hit  ${h.id}  ${h.class}  ${h.file}`);
  for (const e of r.extras) {
    console.log(`  extra     ${e.class}  ${e.file}${e.near ? `  (same file as ${e.near.join(', ')})` : ''}  "${e.title}"`);
  }
  for (const d of r.duplicates) console.log(`  duplicate ${d.id}  ${d.file}`);
  for (const w of r.warnings) console.log(`  warning   ${w}`);
}

export function aggregate(results) {
  const sum = (k) => results.reduce((n, r) => n + r.totals[k], 0);
  const found = sum('found');
  const expected = sum('expected');
  const fp = sum('false_positives');
  const traps = sum('traps');
  return {
    fixtures: results.length,
    found,
    expected,
    recall: expected ? found / expected : null,
    precision: found + fp ? found / (found + fp) : null,
    trap_hits: sum('trap_hits'),
    traps,
    extras: sum('extras'),
  };
}

function main(argv) {
  const args = { json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') args.json = true;
    else if (a === '--validate') args.validate = true;
    else if (a === '--fixture') args.fixture = argv[++i];
    else if (a === '--report') args.report = argv[++i];
    else if (a === '--reports') args.reports = argv[++i];
    else {
      console.error(`unknown argument: ${a}`);
      return 2;
    }
  }
  const taxonomy = loadTaxonomy();

  if (args.validate) {
    const dirs = fixtureDirs();
    const errors = dirs.flatMap((d) => validateFixture(d, taxonomy));
    if (args.json) console.log(JSON.stringify({ fixtures: dirs.map((d) => basename(d)), errors }, null, 2));
    else {
      for (const e of errors) console.log(e);
      console.log(`${dirs.length} fixture(s) checked, ${errors.length} problem(s)`);
    }
    return errors.length ? 1 : 0;
  }

  if (args.fixture && args.report) {
    const dir = existsSync(join(FIXTURES, args.fixture)) ? join(FIXTURES, args.fixture) : resolve(args.fixture);
    const result = scoreFixture(dir, resolve(args.report), taxonomy);
    if (args.json) console.log(JSON.stringify(result, null, 2));
    else printResult(result);
    return 0;
  }

  if (args.reports) {
    const dir = resolve(args.reports);
    const results = [];
    for (const fx of fixtureDirs()) {
      const reportPath = join(dir, `${basename(fx)}.json`);
      if (existsSync(reportPath)) results.push(scoreFixture(fx, reportPath, taxonomy));
      else if (!args.json) console.log(`${basename(fx)}: no report at ${reportPath}`);
    }
    const total = aggregate(results);
    if (args.json) console.log(JSON.stringify({ results, total }, null, 2));
    else {
      results.forEach(printResult);
      console.log(
        `total: found ${total.found}/${total.expected} (recall ${pct(total.recall)}), ` +
          `precision ${pct(total.precision)}, traps avoided ${total.traps - total.trap_hits}/${total.traps}`,
      );
    }
    return 0;
  }

  console.error('usage: score.mjs --validate | --fixture <name> --report <file> | --reports <dir>  [--json]');
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2));
}
