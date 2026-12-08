// Shared helpers for the shipsafe scripts. Read-only, no dependencies.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', 'out', 'coverage',
  '.vercel', '.turbo', '.firebase',
]);

export const MAX_FILE_BYTES = 1024 * 1024;

const BINARY_EXT = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'ico', 'bmp', 'tif', 'tiff', 'heic', 'psd',
  'pdf', 'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'jar', 'war',
  'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'mov', 'avi', 'webm', 'wav', 'ogg', 'flac',
  'exe', 'dll', 'so', 'dylib', 'bin', 'class', 'o', 'a', 'wasm', 'pyc', 'sqlite', 'db', 'lockb',
]);

function looksBinary(abs) {
  let fd;
  try {
    fd = fs.openSync(abs, 'r');
    const buf = Buffer.alloc(8000);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
    return false;
  } catch {
    return true;
  } finally {
    if (fd !== undefined) try { fs.closeSync(fd); } catch { /* ignore */ }
  }
}

/**
 * Recursively list the text files of a project.
 * Returns [{ rel, abs, size }] sorted by rel; rel uses forward slashes.
 * Skips SKIP_DIRS, symlinks, files over 1 MB and binary files.
 */
export function walk(root) {
  const absRoot = path.resolve(root);
  const out = [];
  const stack = [''];
  while (stack.length) {
    const relDir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(relDir ? path.join(absRoot, ...relDir.split('/')) : absRoot, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const rel = relDir ? `${relDir}/${e.name}` : e.name;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(rel);
        continue;
      }
      if (!e.isFile()) continue;
      const abs = path.join(absRoot, ...rel.split('/'));
      let size;
      try { size = fs.statSync(abs).size; } catch { continue; }
      if (size > MAX_FILE_BYTES) continue;
      const ext = e.name.includes('.') ? e.name.split('.').pop().toLowerCase() : '';
      if (BINARY_EXT.has(ext)) continue;
      if (looksBinary(abs)) continue;
      out.push({ rel, abs, size });
    }
  }
  out.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return out;
}

export function readText(abs) {
  try {
    return fs.readFileSync(abs, 'utf8').replace(/^﻿/, '');
  } catch {
    return null;
  }
}

export function basename(rel) {
  return rel.slice(rel.lastIndexOf('/') + 1);
}

/** Returns a function mapping a character offset to a 1-based line number. */
export function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** Never print a credential: first four characters, then an ellipsis. */
export function redact(value) {
  return `${String(value).slice(0, 4)}…`;
}

export const CODE_EXT = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;

export function leadLine(item) {
  return `${item.file}:${item.line}  ${item.kind}  ${item.detail}`;
}

export function formatLines(lines, cap = 200) {
  if (lines.length <= cap) return lines.join('\n');
  return [...lines.slice(0, cap), `… and ${lines.length - cap} more (use --json for the full list)`].join('\n');
}

export function isMain(metaUrl) {
  if (!process.argv[1]) return false;
  const argvUrl = pathToFileURL(path.resolve(process.argv[1])).href;
  if (metaUrl === argvUrl) return true;
  return process.platform === 'win32' && decodeURIComponent(metaUrl).toLowerCase() === decodeURIComponent(argvUrl).toLowerCase();
}

/**
 * Standard CLI entry: `node <script> <projectRoot> [--json]`.
 * Exit 0 on success (leads or not), 2 on bad usage.
 */
export function runCli(metaUrl, name, run, toLines) {
  if (!isMain(metaUrl)) return;
  const usage = `usage: node ${name} <projectRoot> [--json]\n`;
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const pos = args.filter((a) => a !== '--json');
  if (pos.length !== 1 || pos[0].startsWith('-')) {
    process.stderr.write(usage);
    process.exitCode = 2;
    return;
  }
  const root = path.resolve(pos[0]);
  let st;
  try { st = fs.statSync(root); } catch { st = null; }
  if (!st || !st.isDirectory()) {
    process.stderr.write(`not a directory: ${pos[0]}\n${usage}`);
    process.exitCode = 2;
    return;
  }
  const result = run(root);
  if (json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const lines = toLines(result);
    process.stdout.write(`${lines.length ? formatLines(lines) : 'no leads'}\n`);
  }
}
