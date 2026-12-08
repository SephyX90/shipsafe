# Auth.js / NextAuth

Load when the project depends on `next-auth` (v4 or v5) or `@auth/*`, or has `auth.ts`, `authOptions`, or `app/api/auth/[...nextauth]`.

## Checks

### Hard-coded or fallback auth secret
**Class:** secret-in-repo. **Usual severity:** critical
**Where to look:** `auth.ts`, `lib/auth.ts`, `[...nextauth]/route.ts`, `authOptions`; grep `secret:`, `NEXTAUTH_SECRET`, `AUTH_SECRET`, `?? "`, `|| "`; committed `.env`, `.env.production`, `docker-compose*.yml`.
**Finding when:** `secret` is a string literal, or the env read has a literal fallback (`process.env.AUTH_SECRET ?? "dev-secret"`), or a real-looking value is committed. The secret encrypts the session JWT and signs cookies (v4 also hashes email verification tokens with it), so anyone holding it can mint a valid session cookie for any user with any claims, such as `role: "admin"`.
**Not a finding when:** the secret is read only from env with no fallback (v4 throws in production when it is missing; v5 requires `AUTH_SECRET`); the literal sits only in `.env.example` as a placeholder or in test config.
**Fix:** remove the fallback, rotate the secret (`npx auth secret`), set it in the host's env.

### Middleware/proxy is the only protection
**Class:** missing-auth. **Usual severity:** high
**Where to look:** `middleware.ts` / `proxy.ts` (`export { default } from "next-auth/middleware"`, `export { auth as middleware }`, `export { auth as proxy }`), its `config.matcher`, the `authorized` callback; then every `app/api/**/route.ts`, `pages/api/**`, and `"use server"` file.
**Finding when:** a route handler or server action that reads or changes protected data never calls `auth()` / `getServerSession(...)` / `getToken(...)` (or a helper wrapping them) itself, AND either the matcher does not cover it (common: matcher lists only page paths like `/dashboard/:path*`, or a negative lookahead excluding `api`), or the code relies on the middleware alone. Auth.js docs say not to rely on the proxy exclusively and to verify the session close to data access.
**Not a finding when:** the handler calls `auth()` (or is wrapped as `auth((req) => …)` and checks `req.auth`) and returns 401 without a session; the route is intentionally public (health, auth endpoints, public reads, signed webhooks).
**Fix:** `const session = await auth(); if (!session?.user) return new Response(null, { status: 401 })` in each handler, or a shared `requireUser()` helper.

### Authorization taken from the client instead of the session
**Class:** idor. **Usual severity:** high
**Where to look:** handlers reading `body.userId`, `body.orgId`, `body.role`, `searchParams.get("userId")`, `headers.get("x-user-id")` after an `auth()` call; client components sending `session.user.id` in a fetch body.
**Finding when:** the session is checked but the identity, tenant or role used to scope or authorise the action comes from the request (a role/admin flag: use privilege-escalation).
**Not a finding when:** ids come from `session.user.id` / a server-side membership lookup; a client-supplied id is compared to the session (or an ownership lookup) before use.
**Fix:** derive `userId`/`orgId`/`role` from `await auth()` and the database.

### `jwt` / `session` callback copies unvalidated data into the token
**Class:** privilege-escalation. **Usual severity:** high
**Where to look:** `callbacks: { jwt(...)`, `trigger === "update"`, `session` argument of `jwt`, `useSession().update(` / `unstable_update(` calls; `profile` fields copied into `token`.
**Finding when:** on `trigger === "update"` the callback merges the client-sent `session` into the token (`return { ...token, ...session }`, `token.role = session.role`) without validating it, so a user can set their own role/orgId via `update()`; or authorisation claims are copied from an identity-provider `profile` field the user can edit (display name, unverified email).
**Not a finding when:** the update branch accepts only harmless fields (e.g. `name`) after validation, or re-reads role/org from the database; the role is loaded from the database on sign-in. Auth.js docs say the update data comes from the client and should be validated.
**Fix:** `if (trigger === "update") token.name = z.string().max(80).parse(session.name)`; load role from the DB.

### Weak password check in the Credentials provider
**Class:** weak-auth. **Usual severity:** high
**Where to look:** `Credentials({ authorize(...) })` / `CredentialsProvider`; grep `password ===`, `password ==`, `createHash(`, `md5`, `sha1`, `sha256` near login or signup code.
**Finding when:** passwords are stored or compared in plaintext, or hashed with a fast unsalted digest (MD5/SHA-*); or `authorize` returns a user without checking the password at all (e.g. looks up by email only).
**Not a finding when:** `bcrypt.compare`, `argon2.verify`, or `crypto.scrypt` against a stored hash. Auth.js leaves hashing and rate limiting to the app; missing rate limiting on `authorize` is at most `suspected` guidance, not a confirmed finding. Report enumeration only if responses differ explicitly (e.g. "no such user" vs "wrong password").
**Fix:** hash with argon2id/bcrypt on signup; `await bcrypt.compare(input, user.passwordHash)` in `authorize`.

### Custom JWT handling beside Auth.js
**Class:** jwt-misuse. **Usual severity:** critical
**Where to look:** `jsonwebtoken` / `jose` imports; `jwt.decode(`, `jwt.verify(`, `ignoreExpiration`, `algorithms:`, custom `encode`/`decode` in `jwt:` options, `Bearer` parsing in API routes.
**Finding when:** claims are trusted after `jwt.decode` (no signature check); `verify` is called with `algorithms` that include `none` or mix HMAC and public-key algorithms with a key that could be either; `ignoreExpiration: true`, or tokens are signed without `expiresIn`/`exp`; overriding Auth.js `encode`/`decode` with an unsigned or unverified format.
**Not a finding when:** `jwt.verify(token, key, { algorithms: ["HS256"] })` (or one fixed asymmetric algorithm) with the secret from env and `exp` set on signing; or the app uses Auth.js `auth()` only.
**Fix:** use `verify` with a pinned algorithm list; sign with `expiresIn`.

### Predictable or long-lived reset, verification or invite tokens
**Class:** insecure-reset-flow. **Usual severity:** high
**Where to look:** custom routes `reset-password`, `forgot`, `verify`, `invite`; models `PasswordResetToken`, `Invite`, `VerificationToken`; grep `Math.random`, `Date.now()` used as token, `randomBytes`, `expires`.
**Finding when:** token comes from `Math.random`/timestamps/sequential ids (critical if it alone grants a password change); or there is no expiry column/check; or the token row is not deleted/marked used after success (medium); or it is stored in plaintext (low on its own).
**Not a finding when:** `crypto.randomBytes(32)` (or another CSPRNG), stored hashed, `expires` checked, deleted on use. Auth.js's own email provider tokens are handled by the library.
**Fix:** `const t = randomBytes(32).toString("hex")`, store `sha256(t)` with `expiresAt`, delete on use.

### Cookie security overridden
**Class:** weak-auth. **Usual severity:** low
**Where to look:** `useSecureCookies:`, `cookies: {` in the Auth.js config.
**Finding when:** `useSecureCookies: false` in production config, or custom `cookies` options that drop `httpOnly` or `secure` for the session token. Docs mark both as advanced options and call `useSecureCookies: false` in production a session-hijacking risk.
**Not a finding when:** defaults are kept, or the override applies only to development.
**Fix:** delete the override.

## Sources
- https://authjs.dev/getting-started/deployment — `AUTH_SECRET` required, generation, used to encode the JWT.
- https://authjs.dev/getting-started/migrating-to-v5 — `AUTH_` env names, `auth()` replaces `getServerSession`, proxy/middleware with matcher.
- https://authjs.dev/getting-started/session-management/protecting — do not rely on the proxy exclusively; check the session near data access.
- https://authjs.dev/getting-started/authentication/credentials — app must add hashing and rate limiting; validate credentials server-side.
- https://authjs.dev/reference/core — `jwt` callback `trigger`, client update data must be validated; `cookies`/`useSecureCookies` advanced options.
- https://next-auth.js.org/configuration/options — v4 secret uses, production error, JWE default, cookie warnings.
- https://next-auth.js.org/configuration/nextjs — v4 `getServerSession` in API routes, middleware `matcher`.
- https://github.com/auth0/node-jsonwebtoken — `decode` does not verify; `algorithms`, `ignoreExpiration`.
- https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html — reject `none`, pin algorithms.
- https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html — CSPRNG, expiry, single use.
- https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html — argon2id/scrypt/bcrypt; fast hashes unsuitable.
