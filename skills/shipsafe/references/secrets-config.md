# Secrets and configuration

Load when scanning source, config, env files, client bundles, CORS setup, logging and error handling for credentials and their exposure.

**Redaction rule.** Never print a credential value in a report, lead or snippet. Show the first four characters, then `…` (for example `sk_l…`), plus file and line. This applies to test keys too.

## Checks

### Credential or signing secret hard-coded in source
**Class:** secret-in-repo. **Usual severity:** critical (live provider keys, database URLs with passwords, private keys), high (signing secrets).
**Where to look:** string literals assigned to names matching `secret|token|key|password|passwd|apikey|private|credential|dsn|connectionString`; known prefixes (`sk_live_`, `rk_live_`, `sb_secret_`, `-----BEGIN` `PRIVATE KEY`, `postgres://user:pass@`, `mongodb+srv://user:pass@`); fallbacks `process.env.X || "..."`, `process.env.X ?? "..."`, `os.getenv("X", "...")`; `jwt.sign(`, `jwtVerify(`, `secret:` in session/cookie config; committed `config/*.json|yaml`, `docker-compose.yml`, `Dockerfile` `ENV`/`ARG`, CI files.
**Finding when:** a real-looking credential is present as a literal in a tracked file, or a signing/encryption secret has a literal fallback that will be used whenever the env var is missing (anyone who reads the repo can then forge sessions or tokens).
**Not a finding when:** the value is read from the environment or a secret manager with no literal fallback (or the app throws on startup when it is missing); the literal is an obvious placeholder (`changeme`, `your-key-here`, `xxx`, empty string) in an example/doc file; or the key is public by design (see last section). A test-mode key (`sk_test_`, `rk_test_`) inside test fixtures is `low`, not `critical`; report it only if it also appears in runtime code.
**Fix:** remove the literal, `const secret = process.env.JWT_SECRET; if (!secret) throw new Error("JWT_SECRET missing");`, and rotate the exposed value: it stays in git history.

### Server-only credential shipped to the browser
**Class:** secret-in-client. **Usual severity:** critical.
**Where to look:** `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `PUBLIC_` variables in `.env*`, `next.config.*` `env:` block, `vite.config.*` `define:`, `envPrefix:`; server keys imported in files with `"use client"`, under `src/components`, `pages/` client code, or any module bundled for the browser; built output in `dist/`, `build/`, `.next/static/` if committed.
**Finding when:** a value that grants server-side power (secret/restricted API keys, Supabase `service_role`/`sb_secret_` key, database URL, OpenAI/LLM keys, webhook signing secrets, SMTP passwords, admin tokens) is given a public prefix or otherwise referenced from client code. These prefixes are inlined into the JavaScript bundle at build time, so anyone can read them.
**Not a finding when:** the public-prefixed value is public by design (see last section), or the client only calls your own server route that holds the secret.
**Fix:** drop the public prefix, move the call into a server route or server action, and rotate the key.

### Committed `.env` file with real values
**Class:** secret-in-repo. **Usual severity:** critical when it holds live credentials.
**Where to look:** `.env`, `.env.local`, `.env.production`, `.env.*.local` present in the repo; `.gitignore` lacking `.env*`/`*.local`. If git metadata is available, check whether the file is tracked rather than just present on disk.
**Finding when:** a tracked env file contains non-placeholder values for secrets.
**Not a finding when:** the file is `.env.example`/`.env.sample`/`.env.template` with placeholders; the file exists locally but is ignored and untracked; it contains only public-by-design values; or it is a `.env.test` with test-only values (Next.js expects `.env.test` to be committed; judge the values, not the name).
**Fix:** untrack it, add `.env*` (except the example) to `.gitignore`, rotate every value it held.

### CORS reflects any origin with credentials
**Class:** cors-misconfig. **Usual severity:** high.
**Where to look:** `cors({ origin: true, credentials: true })`, `origin: (o, cb) => cb(null, true)`, `res.setHeader("Access-Control-Allow-Origin", req.headers.origin)`, `Access-Control-Allow-Credentials: true`, framework CORS config in `next.config.*`, `vercel.json`, server middleware; allowlist checks using `includes(`, `endsWith(`, `startsWith(` or unanchored regex.
**Finding when:** credentials are allowed and the allowed origin is copied from the request `Origin` header without an exact-match allowlist (or matched loosely enough that an unrelated domain passes), on routes that return or change user data.
**Not a finding when:** `Access-Control-Allow-Origin: *` without credentials on public, non-user-specific data (browsers refuse `*` with credentials); or origins are compared by exact match to a fixed list. Missing `Vary: Origin` on a reflected allowlist is a caching bug, not this class.
**Fix:** `cors({ origin: ["https://app.example.com"], credentials: true })`.

### Secrets in logs or error responses
**Class:** info-exposure. **Usual severity:** medium (high when tokens or passwords reach a response).
**Where to look:** `console.log(`/`logger.*(` with `req.headers`, `req.body` on login/signup/reset routes, `process.env`, `config`, `token`, `password`, `authorization`; error handlers returning `err.stack`, `err.message` from DB drivers, `JSON.stringify(err)`, or debug pages enabled in production.
**Finding when:** a password, token, API key, session id, connection string or the whole env/config object is written to logs, or a production error response includes stack traces, SQL, connection strings or secret values.
**Not a finding when:** fields are masked or omitted before logging; detailed errors are gated to development (`NODE_ENV !== "production"`) and the production path returns a generic message.
**Fix:** log an allowlist of fields; return `{ error: "Internal error" }` and keep details server-side.

## Public by design (not findings)

- Stripe publishable keys `pk_live_`/`pk_test_` are meant for client code. Stripe `sk_` and `rk_` keys are not.
- Supabase publishable key (`sb_publishable_`) and legacy `anon` key are meant for the browser; their safety depends on row-level security (audit RLS instead). `sb_secret_` and `service_role` are server-only. Legacy keys are long JWTs starting `eyJ`; tell `anon` from `service_role` by the variable name and where it is used, and if unclear mark it `suspected` rather than guess.
- Firebase web config `apiKey` is safe in client code when the key is restricted to Firebase APIs and data is protected by Security Rules; a key also enabled for other APIs (for example Gemini) is not.
- Analytics or site ids (the Next.js docs use `NEXT_PUBLIC_ANALYTICS_ID` as the example of a public value) are identifiers, not credentials.

## Sources
- https://cwe.mitre.org/data/definitions/798.html — hard-coded credentials
- https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html — no secrets in code, images or logs; git history persists; revoke and rotate on leak
- https://nextjs.org/docs/app/guides/environment-variables — `NEXT_PUBLIC_` inlined into the browser bundle; `.env` should not be committed; `.env.test` committed
- https://vite.dev/guide/env-and-mode — `VITE_` variables exposed to client; `*.local` ignored
- https://create-react-app.dev/docs/adding-custom-environment-variables/ — `REACT_APP_` embedded in the build; no secrets
- https://docs.astro.build/en/guides/environment-variables/ — only `PUBLIC_` reaches client code
- https://docs.stripe.com/keys — key prefixes; only publishable keys are safe to expose
- https://supabase.com/docs/guides/api/api-keys — publishable/anon vs secret/service_role
- https://firebase.google.com/docs/projects/api-keys — Firebase API keys in code, restrictions and exceptions
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin — `*` not allowed with credentials; allowlist and `Vary: Origin`
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Credentials — credentialed cross-origin requests
- https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html — exact-match origin allowlists, never `*` with credentials
- https://github.com/expressjs/cors — `origin: true` reflects the request origin; `credentials: true` sends Allow-Credentials
- https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html — data that must not be logged
- https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html — generic error responses, details server-side
