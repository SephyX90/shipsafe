#!/usr/bin/env node
// secret-scan: credential-shaped strings and risky env usage. Every value it prints is redacted.
import path from 'node:path';
import { walk, readText, basename, redact, leadLine, runCli } from './lib.mjs';

const LOCKFILES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock',
  'Cargo.lock', 'poetry.lock', 'Gemfile.lock', 'composer.lock', 'go.sum', 'Pipfile.lock', 'uv.lock',
]);
const SKIP_EXT = /\.(?:svg|ico|png|jpe?g|gif|webp|avif|bmp|map)$/i;

export const SECRET_NAME_RE = /(secret|token|api[_-]?key|apikey|password|passwd|private[_-]?key|auth)/i;
// Names that match SECRET_NAME_RE but describe something other than a credential value.
const NOT_SECRET_NAME_RE = /(?:url|uri|endpoint|domain|path|route|redirect|callback|type|mode|method|provider|label|message|text|title|placeholder|hint|name|id|length|header|field|column|prefix|suffix|format|regex|pattern|version|count|ttl|expiry|expires|enabled|required|key_?name|env|var)$/i;
const PUBLIC_PREFIX = /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]+\b/g;
const RISKY_PUBLIC = /(SECRET|SERVICE_ROLE|PRIVATE|ADMIN)|(_TOKEN|_PASSWORD)$/;

const ENV_COMMITTED = /^\.env(?:\.(?:local|production|development|staging|test))?(?:\.local)?$/;
const ENV_TEMPLATE = /^\.env(?:\.[\w-]+)?\.(?:example|sample|template)$/;

export function isPlaceholder(v) {
  const s = String(v).trim();
  if (!s) return true;
  const l = s.toLowerCase();
  if (/(your|example|changeme|replace|placeholder|xxxx|<|\.\.\.|todo)/.test(l)) return true;
  if (l.startsWith('process.env')) return true;
  if (/^(.)\1*$/.test(s)) return true;
  return false;
}

function secretName(name) {
  if (!SECRET_NAME_RE.test(name)) return false;
  if (/author(?!iz)/i.test(name)) return false;
  if (NOT_SECRET_NAME_RE.test(name)) return false;
  return true;
}

function decodeJwtPayload(seg) {
  try {
    const b64 = seg.replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

const PROVIDER = [
  { re: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}/g, label: (v) => `Stripe ${v.startsWith('rk') ? 'restricted' : 'secret'} key (${v.includes('_live_') ? 'live' : 'test'})` },
  { re: /\bwhsec_[0-9A-Za-z+/=]{16,}/g, label: () => 'Stripe webhook signing secret' },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, label: () => 'AWS access key ID' },
  { re: /\bghp_[0-9A-Za-z]{30,}\b/g, label: () => 'GitHub personal access token' },
  { re: /\bgithub_pat_[0-9A-Za-z_]{22,}/g, label: () => 'GitHub fine-grained token' },
  { re: /\bxox[abpr]-[0-9A-Za-z-]{10,}/g, label: () => 'Slack token' },
  { re: /\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}/g, label: () => 'SendGrid API key' },
  { re: /\bre_[0-9A-Za-z_]{20,}\b/g, label: () => 'Resend API key', ok: (v) => /\d/.test(v) && /[A-Z]/.test(v) && /[a-z]/.test(v.slice(3)) },
  { re: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/g, label: (v) => (v.startsWith('sk-ant-') ? 'Anthropic API key' : 'OpenAI-style API key'), ok: (v) => /\d/.test(v) },
];

function scanProviderKeys(line, emit) {
  const values = [];
  for (const p of PROVIDER) {
    for (const m of line.matchAll(p.re)) {
      if (p.ok && !p.ok(m[0])) continue;
      values.push(m[0]);
      emit('provider-key', `${p.label(m[0])} ${redact(m[0])}`);
    }
  }
  if (/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/.test(line)) {
    values.push('-----BEGIN');
    emit('provider-key', 'private key block (BEGIN … PRIVATE KEY)');
  }
  for (const m of line.matchAll(/\beyJ[A-Za-z0-9_-]{5,}\.(eyJ[A-Za-z0-9_-]{5,})\.[A-Za-z0-9_-]{5,}/g)) {
    values.push(m[0]);
    const payload = decodeJwtPayload(m[1]);
    const role = payload && typeof payload === 'object' ? payload.role : undefined;
    if (role === 'service_role') emit('supabase-service-role-jwt', `JWT with role service_role (Supabase service key, bypasses RLS) ${redact(m[0])}`);
    else if (role === 'anon') emit('public-by-design', `JWT with role anon (Supabase anon key; anon keys are public by design, not a secret) ${redact(m[0])}`);
    else emit('provider-key', `JWT${role ? ` (role ${role})` : ''} ${redact(m[0])}`);
  }
  for (const m of line.matchAll(/\bpk_(?:live|test)_[0-9A-Za-z]{10,}/g)) {
    values.push(m[0]);
    emit('public-by-design', `Stripe publishable key ${redact(m[0])} (public by design, not a secret)`);
  }
  return values;
}

function scanFirebaseKeys(lines, idx, emit) {
  const out = [];
  for (const m of lines[idx].matchAll(/\bAIza[0-9A-Za-z_-]{35}\b/g)) {
    out.push(m[0]);
    const win = lines.slice(Math.max(0, idx - 12), idx + 13).join('\n');
    if (/\b(?:authDomain|projectId)\b|AUTH_DOMAIN|PROJECT_ID/.test(win)) {
      emit('public-by-design', `Firebase web apiKey ${redact(m[0])} in a config with authDomain/projectId (public by design, not a secret; security comes from rules)`);
    } else {
      emit('provider-key', `Google API key ${redact(m[0])} (not inside a Firebase web config; check its API restrictions)`);
    }
  }
  return out;
}

const ASSIGN_RE = /(["'`]?)([A-Za-z_$][\w$-]*)\1\s*(?::|=(?![=>]))\s*(["'`])([^"'`\n]*)\3/g;
const FALLBACK_RE = /\b(?:process\.env|import\.meta\.env)(?:\.([A-Za-z_]\w*)|\[\s*["'`]([A-Za-z_]\w*)["'`]\s*\])\s*(\|\||\?\?)\s*(["'`])([^"'`\n]*)\4/g;

export function secretScan(root) {
  const leads = [];
  for (const f of walk(root)) {
    const name = basename(f.rel);
    if (LOCKFILES.has(name) || SKIP_EXT.test(name) || /\.min\.(?:js|css|mjs)$/i.test(name)) continue;
    const text = readText(f.abs);
    if (text == null) continue;
    const lines = text.split(/\r?\n/);
    if (lines.some((l) => l.length > 2000)) continue;

    const template = ENV_TEMPLATE.test(name);
    const committedEnv = ENV_COMMITTED.test(name);
    const seenPublic = new Set();
    const envNames = [];
    let envFirstLine = 0;

    lines.forEach((line, i) => {
      const lineNo = i + 1;
      const emit = (kind, detail) => leads.push({ kind, file: f.rel, line: lineNo, detail });

      for (const m of line.matchAll(PUBLIC_PREFIX)) {
        if (RISKY_PUBLIC.test(m[0]) && !seenPublic.has(m[0])) {
          seenPublic.add(m[0]);
          emit('public-env-secret-name', `${m[0]} has a public prefix, so its value is shipped to the browser, but its name suggests a secret`);
        }
      }
      if (template) return;

      const found = new Set([...scanProviderKeys(line, emit), ...scanFirebaseKeys(lines, i, emit)]);
      const coveredByKey = (v) => [...found].some((k) => v.includes(k) || k.includes(v));

      if (committedEnv) {
        const em = /^\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*)$/.exec(line);
        if (em) {
          let v = em[2].trim();
          if (/^["']/.test(v)) v = v.slice(1, v.indexOf(v[0], 1) === -1 ? undefined : v.indexOf(v[0], 1));
          else v = v.replace(/\s+#.*$/, '');
          if (!isPlaceholder(v)) {
            if (!envFirstLine) envFirstLine = lineNo;
            envNames.push(em[1]);
          }
        }
        return;
      }

      for (const m of line.matchAll(FALLBACK_RE)) {
        const envName = m[1] || m[2];
        const lit = m[5];
        // A plain web address (no user:password@) is a default base URL, not a credential.
        const plainUrl = /^https?:\/\/[^@\s]*$/i.test(lit);
        if (SECRET_NAME_RE.test(envName) && !plainUrl) {
          if (lit.length) emit('fallback-secret', `${envName} ${m[3]} literal ${redact(lit)} (${lit.length} chars): the literal is used when the env var is unset`);
        }
      }

      for (const m of line.matchAll(ASSIGN_RE)) {
        const key = m[2];
        const val = m[4];
        if (!secretName(key)) continue;
        if (val.length < 12 || /\s/.test(val) || val.includes('${')) continue;
        if (isPlaceholder(val)) continue;
        if (/^(?:https?:)?\/\//i.test(val) || val.startsWith('/')) continue;
        if (/^[A-Z][A-Z0-9_]*$/.test(val)) continue; // an env var name, not a value
        if (coveredByKey(val)) continue;
        // Skip the right-hand side of `process.env.X || "..."` (reported as fallback-secret).
        const before = line.slice(0, m.index + m[0].length - val.length - 2);
        if (/(?:\|\||\?\?)\s*$/.test(before)) continue;
        emit('hardcoded-secret', `${key} = ${redact(val)} (${val.length} chars)`);
      }
    });

    if (committedEnv && envNames.length) {
      const shown = envNames.slice(0, 10).join(', ') + (envNames.length > 10 ? `, … +${envNames.length - 10}` : '');
      leads.push({ kind: 'env-file-committed', file: f.rel, line: envFirstLine, detail: `${name} contains ${envNames.length} non-placeholder value(s): ${shown} (check whether it is tracked by git)` });
    }
  }
  return { leads };
}

export function toLines(result) {
  return result.leads.map(leadLine);
}

runCli(import.meta.url, path.basename(new URL(import.meta.url).pathname), secretScan, toLines);
