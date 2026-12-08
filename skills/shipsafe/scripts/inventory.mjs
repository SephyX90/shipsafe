#!/usr/bin/env node
// Inventory: which stacks a project uses and where its entry points are.
// Produces leads for the agent to read; it never decides anything is a bug.
import path from 'node:path';
import { walk, readText, basename, lineIndex, CODE_EXT, leadLine, runCli } from './lib.mjs';

const STACK_ORDER = ['nextjs', 'supabase', 'prisma', 'authjs', 'firebase', 'stripe', 'express'];

function stackForDep(name) {
  if (name === 'next') return 'nextjs';
  if (name === '@supabase/supabase-js' || name === '@supabase/ssr') return 'supabase';
  if (name === 'prisma' || name === '@prisma/client') return 'prisma';
  if (name === 'next-auth' || name.startsWith('@auth/')) return 'authjs';
  if (name === 'firebase' || name === 'firebase-admin' || name === 'firebase-functions') return 'firebase';
  if (name === 'stripe' || name === '@stripe/stripe-js') return 'stripe';
  if (name === 'express') return 'express';
  return null;
}

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const PUBLIC_ENV_RE = /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]+\b/g;
// Bare PUBLIC_ (SvelteKit/Astro) is only counted after `env.` / `env["`, or
// anywhere in a file that imports from `$env/.../public`.
const PUBLIC_PREFIX_RE = /(?:env\.|env\[\s*['"`])(PUBLIC_[A-Z0-9_]+)\b/g;
const PUBLIC_BARE_RE = /\b(PUBLIC_[A-Z0-9_]+)\b/g;

/** Replace // and /* *\/ comments with spaces (keeps offsets), leaving strings alone. */
function blankJsComments(text) {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    const d = text[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && text[i] !== '\n') { out += ' '; i++; }
    } else if (c === '/' && d === '*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end === -1 ? n : end + 2;
      out += text.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
    } else if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < n && text[j] !== c) {
        if (text[j] === '\\') j++;
        else if (c !== '`' && text[j] === '\n') break;
        j++;
      }
      out += text.slice(i, j + 1);
      i = j + 1;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

export function fileDirective(text) {
  const m = text.replace(/^﻿/, '').match(/^(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*(['"])use (server|client)\1/);
  return m ? m[2] : null;
}

function routeUrl(rel) {
  const segs = rel.split('/');
  if (segs[0] === 'src') segs.shift();
  const idx = segs.indexOf('app');
  if (idx < 0) return null;
  const parts = segs.slice(idx + 1, -1).filter((s) => !/^\(.*\)$/.test(s) && !s.startsWith('@'));
  return `/${parts.join('/')}`;
}

function apiPageUrl(rel) {
  const segs = rel.split('/');
  for (let i = 0; i < segs.length - 1; i++) {
    if (segs[i] === 'pages' && segs[i + 1] === 'api') {
      let url = `/${segs.slice(i + 1).join('/')}`.replace(CODE_EXT, '');
      url = url.replace(/\/index$/, '');
      return url;
    }
  }
  return null;
}

function routeMethods(text) {
  const found = [];
  const li = lineIndex(text);
  const seen = new Set();
  const add = (m, off) => { if (!seen.has(m)) { seen.add(m); found.push({ method: m, line: li(off) }); } };
  const m1 = /export\s+(?:async\s+)?function\s*\*?\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g;
  const m2 = /export\s+(?:const|let|var)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g;
  const m3 = /export\s*\{([^}]*)\}/g;
  let m;
  while ((m = m1.exec(text))) add(m[1], m.index);
  while ((m = m2.exec(text))) add(m[1], m.index);
  while ((m = m3.exec(text))) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split(/\s+as\s+/).pop().trim();
      if (HTTP_METHODS.includes(name)) add(name, m.index);
    }
  }
  return found.sort((a, b) => a.line - b.line);
}

function serverActionExports(text) {
  const li = lineIndex(text);
  const out = [];
  const seen = new Set();
  const add = (name, off) => { if (!seen.has(name)) { seen.add(name); out.push({ name, line: li(off) }); } };
  let m;
  const fnRe = /export\s+(default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\(/g;
  while ((m = fnRe.exec(text))) add(m[2] || 'default', m.index);
  const constRe = /export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g;
  while ((m = constRe.exec(text))) add(m[1], m.index);
  const listRe = /export\s*\{([^}]*)\}/g;
  while ((m = listRe.exec(text))) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split(/\s+as\s+/).pop().trim();
      if (name) add(name, m.index);
    }
  }
  const defRe = /export\s+default\s+(?!async\b|function\b)([A-Za-z_$][\w$]*)/g;
  while ((m = defRe.exec(text))) add(m[1], m.index);
  return out.sort((a, b) => a.line - b.line);
}

function inlineServerActions(text) {
  const li = lineIndex(text);
  const out = [];
  const re = /^[ \t]*(['"])use server\1/gm;
  let m;
  while ((m = re.exec(text))) {
    const before = text.slice(Math.max(0, m.index - 400), m.index);
    const cands = [...before.matchAll(/(?:function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*async\b|([A-Za-z_$][\w$]*)\s*[:=]\s*async\b|async\s+([A-Za-z_$][\w$]*)\s*\()/g)];
    const last = cands[cands.length - 1];
    const name = last ? (last[1] || last[2] || last[3] || last[4]) : 'anonymous';
    out.push({ name, line: li(m.index) });
  }
  return out;
}

/** Extract the text of the `matcher` value in a middleware config, or null. */
export function extractMatcher(text) {
  const clean = blankJsComments(text);
  const m = /\bmatcher\s*:\s*/.exec(clean);
  if (!m) return null;
  let i = m.index + m[0].length;
  const start = i;
  const c = clean[i];
  if (c === '"' || c === "'" || c === '`') {
    let j = i + 1;
    while (j < clean.length && clean[j] !== c) { if (clean[j] === '\\') j++; j++; }
    return clean.slice(start, j + 1);
  }
  if (c === '[') {
    let depth = 0;
    for (; i < clean.length; i++) {
      const ch = clean[i];
      if (ch === '"' || ch === "'" || ch === '`') {
        let j = i + 1;
        while (j < clean.length && clean[j] !== ch) { if (clean[j] === '\\') j++; j++; }
        i = j;
      } else if (ch === '[' || ch === '{') depth++;
      else if (ch === ']' || ch === '}') { depth--; if (depth === 0) return clean.slice(start, i + 1); }
    }
    return clean.slice(start);
  }
  const end = clean.slice(i).search(/[,}\n]/);
  return clean.slice(start, end === -1 ? undefined : i + end).trim();
}

export function matcherPatterns(matcherText) {
  const lits = [];
  const src = /\bsource\s*:/.test(matcherText)
    ? [...matcherText.matchAll(/\bsource\s*:\s*(['"`])((?:\\.|(?!\1)[^\\])*)\1/g)].map((x) => x[2])
    : [...matcherText.matchAll(/(['"`])((?:\\.|(?!\1)[^\\])*)\1/g)].map((x) => x[2]);
  for (const s of src) lits.push(s.replace(/\\\\/g, '\\'));
  return lits;
}

/** Heuristic: can this Next matcher pattern match a path starting with /api? */
export function patternCoversApi(p) {
  const la = p.match(/\(\?!([^)]*)\)/);
  if (la) {
    const alts = la[1].split('|').map((s) => s.trim().replace(/^\\?\//, ''));
    const excludesApi = alts.some((a) => /^api(?:\/|\\b|\$)?$/.test(a));
    return !excludesApi;
  }
  if (/^\/api(?:\/|$|\(|:|\*)/.test(p)) return true;
  if (/^\/(?::|\(|\.\*|\*)/.test(p)) return true;
  return false;
}

function rulesMatches(text, fileLabel) {
  const clean = blankJsComments(text);
  const li = lineIndex(text);
  const out = [];
  const re = /\bmatch\s+(\/\S*)\s*\{/g;
  let m;
  while ((m = re.exec(clean))) out.push({ line: li(m.index), detail: `${fileLabel}: match ${m[1].trim()}` });
  return out;
}

function tokenizeJson(text) {
  const toks = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '/' && text[i + 1] === '/') { while (i < n && text[i] !== '\n') i++; continue; }
    if (c === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e === -1 ? n : e + 2; continue; }
    if (c === '"') {
      let j = i + 1;
      let v = '';
      while (j < n && text[j] !== '"') { if (text[j] === '\\') { v += text[j + 1]; j += 2; } else { v += text[j]; j++; } }
      toks.push({ t: 'str', v, pos: i });
      i = j + 1;
      continue;
    }
    if ('{}[]:,'.includes(c)) { toks.push({ t: 'punc', v: c, pos: i }); i++; continue; }
    let j = i;
    while (j < n && !/[\s{}[\]:,"]/.test(text[j])) j++;
    toks.push({ t: 'word', v: text.slice(i, j), pos: i });
    i = j === i ? i + 1 : j;
  }
  return toks;
}

/** Realtime Database rules: one entry per .read/.write rule with its path. */
export function rtdbRules(text) {
  const li = lineIndex(text);
  const toks = tokenizeJson(text);
  const out = [];
  const stack = [];
  for (let i = 0; i < toks.length; i++) {
    const tk = toks[i];
    const top = stack[stack.length - 1];
    if (tk.t === 'punc') {
      if (tk.v === '{') {
        const p = top ? (top.key != null ? [...top.path, top.key] : top.path) : [];
        stack.push({ path: p, key: null, keyPos: 0 });
      } else if (tk.v === '}') {
        stack.pop();
        const t2 = stack[stack.length - 1];
        if (t2) t2.key = null;
      } else if (tk.v === ',' && top) {
        top.key = null;
      }
      continue;
    }
    if (!top) continue;
    if (top.key == null && tk.t === 'str' && toks[i + 1] && toks[i + 1].v === ':') {
      top.key = tk.v;
      top.keyPos = tk.pos;
      continue;
    }
    if (top.key === '.read' || top.key === '.write') {
      const p = top.path.filter((k, idx) => !(idx === 0 && k === 'rules'));
      out.push({ line: li(top.keyPos), detail: `database.rules.json: /${p.join('/')} ${top.key} = ${tk.t === 'str' ? JSON.stringify(tk.v) : tk.v}` });
    }
  }
  return out;
}

function firebaseFunctions(text) {
  const li = lineIndex(text);
  const out = [];
  const re = /(?:export\s+const\s+([A-Za-z_$][\w$]*)|(?:module\.)?exports\.([A-Za-z_$][\w$]*))\s*=\s*((?:[A-Za-z_$][\w$]*(?:\s*\((?:[^()]|\([^()]*\))*\))?\s*\.\s*)*)(on[A-Z]\w*|before[A-Z]\w*)\s*\(/g;
  let m;
  while ((m = re.exec(text))) {
    const name = m[1] || m[2];
    const chain = m[3].replace(/\s+/g, '').replace(/^functions\./, '');
    out.push({ line: li(m.index), detail: `${chain}${m[4]} ${name}` });
  }
  return out;
}

function expressRoutes(text) {
  const li = lineIndex(text);
  const out = [];
  const re = /\b(app|router|server|api|routes?|[A-Za-z_$][\w$]*Router)\s*\.\s*(get|post|put|patch|delete|all|use|options|head)\s*\(\s*(['"`])([^'"`\n]*)\3/g;
  let m;
  while ((m = re.exec(text))) out.push({ line: li(m.index), detail: `${m[2].toUpperCase()} ${m[4]} (${m[1]})` });
  return out;
}

function sqlCounts(text) {
  const t = text.replace(/--[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '').toLowerCase();
  const c = (re) => (t.match(re) || []).length;
  return {
    tables: c(/\bcreate\s+(?:(?:unlogged|temp|temporary)\s+)?table\b/g),
    policies: c(/\bcreate\s+policy\b/g),
    functions: c(/\bcreate\s+(?:or\s+replace\s+)?function\b/g),
  };
}

function envRefs(text) {
  const names = [];
  const li = lineIndex(text);
  const re = /\b(?:process\.env|import\.meta\.env)(?:\.([A-Za-z_][\w]*)|\[\s*['"`]([A-Za-z_][\w]*)['"`]\s*\])/g;
  let m;
  let first = null;
  while ((m = re.exec(text))) {
    const n = m[1] || m[2];
    if (first === null) first = li(m.index);
    if (!names.includes(n)) names.push(n);
  }
  return { names, line: first };
}

function isEnvFile(name) {
  return /^\.env(?:\..+)?$/.test(name);
}

export function inventory(root) {
  const files = walk(root);
  const stacks = new Set();
  const entryPoints = [];
  const publicEnv = [];
  const notes = [];
  const pkgDirs = new Set();
  const texts = new Map();
  const get = (f) => {
    if (!texts.has(f.rel)) texts.set(f.rel, readText(f.abs) ?? '');
    return texts.get(f.rel);
  };

  // Pass 1: stacks.
  for (const f of files) {
    const name = basename(f.rel);
    const dir = f.rel.includes('/') ? f.rel.slice(0, f.rel.lastIndexOf('/')) : '';
    if (name === 'package.json') {
      pkgDirs.add(dir);
      try {
        const pkg = JSON.parse(get(f));
        for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
          for (const dep of Object.keys((pkg && pkg[field]) || {})) {
            const s = stackForDep(dep);
            if (s) stacks.add(s);
          }
        }
      } catch { /* malformed package.json: ignore */ }
    }
    if (f.rel.split('/').slice(0, -1).includes('supabase')) stacks.add('supabase');
    if (name.toLowerCase().endsWith('.sql') && /auth\.uid\s*\(\s*\)/i.test(get(f))) stacks.add('supabase');
    if (name === 'schema.prisma') stacks.add('prisma');
    if (['firestore.rules', 'storage.rules', 'database.rules.json', 'firebase.json'].includes(name)) stacks.add('firebase');
  }

  // Pass 2: entry points and env references.
  for (const f of files) {
    const name = basename(f.rel);
    const dir = f.rel.includes('/') ? f.rel.slice(0, f.rel.lastIndexOf('/')) : '';
    const isCode = CODE_EXT.test(name);
    const add = (kind, line, detail) => entryPoints.push({ kind, file: f.rel, line, detail });

    if (name === 'firestore.rules' || name === 'storage.rules') {
      for (const r of rulesMatches(get(f), name)) add('rules', r.line, r.detail);
      continue;
    }
    if (name === 'database.rules.json') {
      for (const r of rtdbRules(get(f))) add('rules', r.line, r.detail);
      continue;
    }
    if (name.toLowerCase().endsWith('.sql')) {
      const c = sqlCounts(get(f));
      add('sql', 1, `${c.tables} create table, ${c.policies} create policy, ${c.functions} create function`);
      continue;
    }

    if (isEnvFile(name)) {
      const text = get(f);
      const li = lineIndex(text);
      const seen = new Set();
      for (const m of text.matchAll(/^[ \t]*(?:export\s+)?((?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]+)\s*=/gm)) {
        if (!seen.has(m[1])) { seen.add(m[1]); publicEnv.push({ name: m[1], file: f.rel, line: li(m.index) }); }
      }
      continue;
    }

    if (!isCode) continue;
    const text = get(f);
    const li = lineIndex(text);

    // public env references
    const seen = new Set();
    const pushEnv = (n, off) => { if (!seen.has(n)) { seen.add(n); publicEnv.push({ name: n, file: f.rel, line: li(off) }); } };
    for (const m of text.matchAll(PUBLIC_ENV_RE)) pushEnv(m[0], m.index);
    const bare = /\$env\/(?:static|dynamic)\/public/.test(text);
    for (const m of text.matchAll(bare ? PUBLIC_BARE_RE : PUBLIC_PREFIX_RE)) pushEnv(m[1], m.index + m[0].lastIndexOf(m[1]));

    if (/^route\.(?:ts|js|tsx|jsx|mjs)$/.test(name)) {
      const url = routeUrl(f.rel);
      if (url !== null) for (const r of routeMethods(text)) add('route', r.line, `${r.method} ${url}`);
    }
    const apiUrl = apiPageUrl(f.rel);
    if (apiUrl) add('api-page', 1, apiUrl);

    const directive = fileDirective(text);
    if (directive === 'server') {
      for (const s of serverActionExports(text)) add('server-action', s.line, s.name);
    } else {
      for (const s of inlineServerActions(text)) add('server-action', s.line, `${s.name} (inline 'use server')`);
    }
    if (directive === 'client') {
      const refs = envRefs(text);
      if (refs.names.length) add('client-component', refs.line, refs.names.join(', '));
    }

    if (/^(?:middleware|proxy)\.(?:ts|js|mjs)$/.test(name)) {
      const parent = dir.includes('/') ? dir.slice(0, dir.lastIndexOf('/')) : '';
      const atRoot = dir === '' || dir === 'src' || pkgDirs.has(dir) || (basename(dir) === 'src' && pkgDirs.has(parent));
      if (atRoot && (name.startsWith('middleware') || /export\s+(?:default|async\s+function\s+proxy|function\s+proxy|const\s+config)/.test(text))) {
        const matcher = extractMatcher(text);
        if (matcher) {
          const mm = /\bmatcher\s*:/.exec(text);
          add('middleware', mm ? li(mm.index) : 1, `matcher: ${matcher.replace(/\s+/g, ' ')}`);
          const pats = matcherPatterns(matcher);
          if (pats.length && !pats.some(patternCoversApi)) {
            notes.push(`middleware matcher in ${f.rel} appears not to include /api paths; API routes must enforce auth themselves`);
          }
        } else {
          add('middleware', 1, 'no matcher (runs on all paths)');
        }
      }
    }

    if (/\bexpress\b/.test(text) || stacks.has('express')) {
      for (const r of expressRoutes(text)) add('express-route', r.line, r.detail);
    }
    if (/firebase-functions/.test(text) || stacks.has('firebase')) {
      for (const r of firebaseFunctions(text)) add('function', r.line, r.detail);
    }
  }

  return {
    stacks: STACK_ORDER.filter((s) => stacks.has(s)),
    entryPoints,
    publicEnv,
    notes,
  };
}

export function toLines(result) {
  const lines = [`stacks: ${result.stacks.length ? result.stacks.join(', ') : '(none detected)'}`];
  for (const n of result.notes) lines.push(`note: ${n}`);
  for (const e of result.entryPoints) lines.push(leadLine(e));
  for (const p of result.publicEnv) lines.push(`${p.file}:${p.line}  public-env  ${p.name}`);
  return lines;
}

runCli(import.meta.url, path.basename(new URL(import.meta.url).pathname), inventory, toLines);
