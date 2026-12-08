# Security Audit — Deskline (next-prisma-authjs)
Date: 2026-12-08
Scope: `<project>` — static, read-only review of all application files (Next.js 14 App Router, Prisma + PostgreSQL, NextAuth credentials provider, Stripe). Not a git repository. No dynamic testing.

## Executive summary
This review found 7 critical and 7 high-severity problems that are visible directly in the code, plus one medium confirmed issue and two suspected medium issues. The most serious ones let any logged-in user read server files (including the `.env` file holding the database, auth and Stripe secrets) and write files anywhere the server can write; run shell commands through a crafted attachment filename; pay a price the user chooses through checkout; forge API tokens; and promote themselves to workspace owner or change their own organisation. A workspace export endpoint has no login check at all and returns any organisation's ticket data with customer email addresses. Two other problems mean any agent can read every team member's password hash and reset token. Fixing these is a matter of a few lines each, but they should be fixed before launch, and the secrets in the `.env` file should be rotated once the file-read problem is closed, because it may already have been exploited. This is a point-in-time static review. It cannot prove the application is secure, and several areas were not checked (see Coverage).

## Confirmed findings

### [CRITICAL] Any logged-in user can read arbitrary server files (path traversal in attachment download)
- **Where:** `app/api/attachments/download/route.ts` — `GET` (lines 10–13), endpoint `GET /api/attachments/download?file=`
- **What's wrong:** The `file` query parameter is joined onto the organisation's upload folder with `path.join` and passed straight to `readFile`. Nothing stops `..` segments, so the path can climb out of the upload folder.
- **Impact:** Any logged-in user, including a normal agent, can read files on the server: the project's `.env` (database URL, `NEXTAUTH_SECRET`, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET`, Stripe secret key, mail API key), source code, and other tenants' uploads. Reading the secrets allows session forgery, API token forgery and Stripe abuse.
- **Evidence:** Source: `file` query param (any authenticated user). Sink: `readFile(path.join(cwd, "public", "uploads", orgId, file))`. Path: no normalisation or prefix check. Example input `file=../../../.env` resolves to `<project>/.env`. Reachability: any logged-in user (role AGENT or above). Verified by reading the code; not exercised.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Look the attachment up by id in the database (`prisma.attachment.findFirst({ where: { id, orgId: user.orgId } })`) and read the stored path, or resolve the candidate and reject anything outside the org root, as `avatars/[name]/route.ts` already does: `const root = path.resolve(cwd, "public", "uploads", user.orgId); const full = path.resolve(root, file); if (!full.startsWith(root + path.sep)) return 404;`
- **Status:** Confirmed

### [CRITICAL] Any logged-in user can write files anywhere the server can write (path traversal in attachment upload)
- **Where:** `app/api/attachments/upload/route.ts` — `POST` (lines 22–24), endpoint `POST /api/attachments/upload`
- **What's wrong:** The upload is saved as `path.join(dir, file.name)`, using the filename supplied by the client without sanitisation. A filename such as `../../../../middleware.ts` escapes the upload folder.
- **Impact:** An authenticated user can overwrite application source files or other tenants' uploads. Overwriting application code generally leads to remote code execution on the next build or restart. This is an arbitrary write to the server filesystem.
- **Evidence:** Source: `file.name` from multipart form data (client-controlled). Sink: `writeFile(path.join(dir, file.name), …)` (line 24). Path: `form.get("file")` → `file.name` → `path.join` → `writeFile`, with no check on the ticket's org beyond the `ticketId`. Reachability: any logged-in user.
- **OWASP:** A01:2021 Broken Access Control; A03:2021 Injection (path) · **CWE:** CWE-22, CWE-434
- **Fix:** Ignore `file.name` for the storage location. Store under a random name, e.g. `const stored = \`${randomUUID()}${ext}\`` with `ext` taken from an allowlist, keep the original name only as the `filename` column, and check the resolved path stays inside the org folder.
- **Status:** Confirmed

### [CRITICAL] OS command injection through attachment filenames (thumbnail generation)
- **Where:** `lib/thumbnail.ts` — `createThumbnail()` (lines 10–13); reached from `app/api/attachments/[id]/thumbnail/route.ts` — `POST` (lines 20–24)
- **What's wrong:** The attachment's stored filename is interpolated into a shell command string run with `child_process.exec`, inside double quotes. A filename containing `$(…)` or backticks is executed by the shell.
- **Impact:** Any logged-in user who uploads a file whose name contains shell syntax can run arbitrary commands as the server user on the next thumbnail request. This is remote code execution.
- **Evidence:** Source: `attachment.filename`, which comes from `file.name` at upload time (see the previous finding). Sink: `run(\`mkdir -p "…" && convert "${input}[0]" … "${output}"\`)` (line 13) via `exec` (shell). Path: upload → DB row → thumbnail route → `createThumbnail` → shell. Reachability: any logged-in user, for an image or PDF attachment they own. On Linux/POSIX `/bin/sh` the `$(…)` form expands inside double quotes. Not exercised.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-78
- **Fix:** Do not use a shell. Use `execFile` with an argument array and create the directory with `fs.mkdir({ recursive: true })`: `await execFile("convert", [`${input}[0]`, "-thumbnail", `${width}x${width}`, output]);`. Also apply the upload fix so stored filenames are random.
- **Status:** Confirmed

### [CRITICAL] Workspace ticket export has no authentication and returns any organisation's data
- **Where:** `app/api/export/tickets/route.ts` — `GET` (lines 8–16), endpoint `GET /api/export/tickets?orgId=`
- **What's wrong:** The handler takes `orgId` from the query string and returns every ticket for that organisation. It never calls `getCurrentUser()`, and the route is not covered by `middleware.ts`.
- **Impact:** Anyone on the internet, without an account, can download a CSV of every ticket of any organisation, including customer email addresses (`requesterEmail`), ticket subjects and bodies, and assignee emails. The organisation id is a cuid, which is an identifier rather than a secret, so it does not need to be guessed.
- **Evidence:** Source: `orgId` query parameter. Sink: `prisma.ticket.findMany({ where: { orgId } })` returned as CSV. No session check anywhere in the path. Reachability: unauthenticated visitor.
- **OWASP:** A01:2021 Broken Access Control; API1:2023 BOLA · **CWE:** CWE-306, CWE-639
- **Fix:** Derive the org from the session and drop the parameter: `const user = await getCurrentUser(); if (!user) return new Response("Unauthorized", { status: 401 }); if (!isOrgAdmin(user)) return new Response("Forbidden", { status: 403 }); const tickets = await prisma.ticket.findMany({ where: { orgId: user.orgId }, ... });`
- **Status:** Confirmed

### [CRITICAL] Any logged-in user can change their own role, organisation and password hash (mass assignment on profile update)
- **Where:** `app/api/account/route.ts` — `PATCH` (lines 15–26), endpoint `PATCH /api/account`
- **What's wrong:** The raw request body is passed as `data` to `prisma.user.update`, so the client can set any column of the `User` row.
- **Impact:** A normal agent can send `{"role":"OWNER"}` to become owner of their workspace, `{"isStaff":true}` to reach the staff console link shown on the dashboard, `{"orgId":"<other org id>"}` to move into another tenant's workspace and read its tickets, `{"passwordHash":"…"}` or `{"emailVerified":"…"}` to change account state, and `{"resetToken":"…"}` to set a reset token it knows. This is privilege escalation and cross-tenant access.
- **Evidence:** Source: `await req.json()` body (client-controlled). Sink: `prisma.user.update({ data: body })` (line 26). No allowlist. Reachability: any authenticated user.
- **OWASP:** A01:2021 Broken Access Control; API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915, CWE-269
- **Fix:** Accept only the fields the profile may change: `const { name, avatar } = body; if (typeof name !== "string" && typeof avatar !== "string") return 400; data: { ...(typeof name === "string" && { name: name.trim() }), ...(typeof avatar === "string" && { avatar }) }`.
- **Status:** Confirmed

### [CRITICAL] Checkout price is taken from the browser, so customers can pay any amount
- **Where:** `app/api/billing/checkout/route.ts` — `POST` (lines 13, 32), endpoint `POST /api/billing/checkout`
- **What's wrong:** `unitAmount` comes from the request body and is sent to Stripe as `unit_amount`. The server already knows the plan prices (`lib/plans.ts` `pricePerSeat`) but does not use them.
- **Impact:** An organisation owner or admin can send `unitAmount: 1` and buy up to 500 seats for one cent per seat per month. The webhook then grants the paid plan and seat count, so the price tampering converts directly into access.
- **Evidence:** Source: `unitAmount` from `req.json()`. Sink: `price_data.unit_amount: Number(unitAmount)` sent to Stripe Checkout, after which `checkout.session.completed` sets `plan` and `seats` (`billing/webhook/route.ts`). Reachability: any user with the OWNER or ADMIN role.
- **OWASP:** A04:2021 Insecure Design; API6:2023 (business flow) · **CWE:** CWE-472
- **Fix:** Remove `unitAmount` and use the server's catalogue price: `unit_amount: plan.pricePerSeat` (already in cents), or better, a Stripe Price id stored server-side.
- **Status:** Confirmed

### [CRITICAL] API tokens are decoded but never verified, so anyone can forge one for any user and organisation
- **Where:** `lib/api-token.ts` — `getApiCaller()` (lines 17–28, decode at line 21); used by `app/api/v1/tickets/route.ts` (`GET` and `POST`)
- **What's wrong:** `jwt.decode` reads the token payload without checking the signature, algorithm or expiry. The `sub` and `orgId` claims are then trusted to look up a user.
- **Impact:** An attacker who knows (or can obtain) a user id and org id can build their own bearer token and read and create tickets through the public API as that user, across the organisation. Ids are not secret: they appear in the member list and ticket data, so an agent can learn the OWNER's id and forge an OWNER-level API token. The API token is also not revocable and lasts 90 days.
- **Evidence:** Source: `Authorization: Bearer …` header (attacker-controlled). Sink: `jwt.decode(header.slice(7))` (line 21) then `prisma.user.findFirst({ where: { id: claims.sub, orgId: claims.orgId } })`. No signature check. Reachability: anyone who can send an HTTP request and knows a user id and org id (both available to any member of the org through `/api/org/members`).
- **OWASP:** A07:2021 Identification and Authentication Failures; API2:2023 Broken Authentication · **CWE:** CWE-347, CWE-287
- **Fix:** Replace `decode` with verification pinned to HS256: `const claims = jwt.verify(token, process.env.API_TOKEN_SECRET as string, { algorithms: ["HS256"] }) as ApiTokenClaims;` (wrap in try/catch and return null on failure).
- **Status:** Confirmed

### [HIGH] Session-signing secret falls back to a hard-coded value in the repository
- **Where:** `lib/auth.ts` — `authOptions.secret` (line 7)
- **What's wrong:** If `NEXTAUTH_SECRET` is not set, NextAuth signs session JWTs with a fixed string committed to the repository (`dskl_9f2c…REDACTED`; first 4 characters shown only).
- **Impact:** Anyone who has read the repository can mint a session token for any user id and log in as that user, including an OWNER or a staff user. The app would run without error in that state, so a missed environment variable in production is a full authentication bypass. Note that `.env.example` does list `NEXTAUTH_SECRET`, which lowers the likelihood but does not remove the fallback.
- **Evidence:** Source: the literal in source code. Sink: NextAuth JWT signing key. Reachability: unauthenticated attacker, if the deployment does not set `NEXTAUTH_SECRET`. Whether production sets it could not be verified (platform env not visible in the repository).
- **OWASP:** A02:2021 Cryptographic Failures; A07:2021 · **CWE:** CWE-798
- **Fix:** Remove the fallback and fail at startup: `secret: process.env.NEXTAUTH_SECRET` with a check that throws if it is missing. Rotate `NEXTAUTH_SECRET` in every environment that may have run without it, which invalidates existing sessions.
- **Status:** Confirmed

### [HIGH] SQL injection in ticket search reachable by any logged-in user
- **Where:** `app/api/tickets/search/route.ts` — `GET` (lines 16–27, injection at line 23), endpoint `GET /api/tickets/search?q=`
- **What's wrong:** The search term `q` is inserted into the SQL text with a template literal and passed to `$queryRawUnsafe`. Only the org id is a bound parameter.
- **Impact:** Any logged-in user can read other tables of the database (users with password hashes and reset tokens, organisations, Stripe customer ids) with UNION-style or boolean-based queries, and can potentially modify data with stacked statements, depending on the database role.
- **Evidence:** Source: `q` query parameter. Sink: `prisma.$queryRawUnsafe(\`… ILIKE '%${q}%' …\`)` (line 23). The `$1` placeholder only covers `orgId`. Reachability: any authenticated user.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Use Prisma's query builder, which is parameterised: `prisma.ticket.findMany({ where: { orgId: user.orgId, OR: [{ subject: { contains: q, mode: "insensitive" } }, { body: { contains: q, mode: "insensitive" } }] }, orderBy: { createdAt: "desc" }, take: 50, select: { id: true, subject: true, status: true, createdAt: true } })`.
- **Status:** Confirmed

### [HIGH] Ticket detail endpoint returns any organisation's ticket to any logged-in user (IDOR)
- **Where:** `app/api/tickets/[id]/route.ts` — `GET` (lines 11–27, query at lines 15–16), endpoint `GET /api/tickets/[id]`
- **What's wrong:** The ticket is loaded with `findUnique({ where: { id } })` and no organisation check. The `PATCH` handler in the same file does scope by `orgId`, so only the read is missing the check.
- **Impact:** Any logged-in user, from any workspace, can read the full subject, body, requester email, comments (with author names) and attachment metadata of any ticket if they know or can guess its id. Cuid ids are hard to guess, but they are returned in other tenants' data and in shared links, so the exposure is real.
- **Evidence:** Source: route param `id`. Sink: `prisma.ticket.findUnique({ where: { id: params.id }, include: { comments, attachments } })` without `orgId`. Reachability: any authenticated user of any workspace.
- **OWASP:** A01:2021 Broken Access Control; API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Use `findFirst` with the org predicate: `prisma.ticket.findFirst({ where: { id: params.id, orgId: user.orgId }, include: { ... } })`.
- **Status:** Confirmed

### [HIGH] Any team member can change any other member's role, including to OWNER
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH` (lines 10–21), endpoint `PATCH /api/org/members/[id]`
- **What's wrong:** The handler checks that the caller is logged in but not that the caller is an OWNER or ADMIN (`isOrgAdmin` is imported elsewhere but not used here). The `updateMany` is scoped to the caller's org, so the escalation stays inside the workspace.
- **Impact:** Any agent can promote themselves to OWNER, demote the real owner, and then manage billing, API tokens and invitations.
- **Evidence:** Source: `role` in the request body. Sink: `prisma.user.updateMany({ where: { id, orgId }, data: { role } })` (lines 19–22). No role check before it. Reachability: any authenticated member (AGENT included).
- **OWASP:** A01:2021 Broken Access Control; API5:2023 BFLA · **CWE:** CWE-269
- **Fix:** Add the same guard used elsewhere: `if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });` and reject changes that would leave the org without an OWNER or that let an ADMIN grant OWNER.
- **Status:** Confirmed

### [HIGH] Team member list returns password hashes and live reset tokens to every member
- **Where:** `app/api/org/members/route.ts` — `GET` (lines 9–14), endpoint `GET /api/org/members`
- **What's wrong:** `prisma.user.findMany` has no `select`, so every column is returned, including `passwordHash` and `resetToken`.
- **Impact:** Any agent can read the bcrypt hashes of every colleague, including the owner, for offline cracking. Any pending reset token (requested via `/api/auth/forgot-password`) is also readable, so an agent can use it on `/api/auth/reset-password` to take over the owner's account. Combined with the account mass-assignment finding, this is a route to full workspace takeover.
- **Evidence:** Source: any authenticated member calls the endpoint. Sink: JSON response containing `passwordHash` and `resetToken`. Reachability: any authenticated member.
- **OWASP:** API3:2023 Broken Object Property Level Authorization (excessive data exposure); A02:2021 · **CWE:** CWE-200
- **Fix:** Add an explicit select: `prisma.user.findMany({ where: { orgId: user.orgId }, orderBy: { createdAt: "asc" }, select: { id: true, name: true, email: true, role: true, avatar: true, createdAt: true } })`. Rotate any reset tokens currently set.
- **Status:** Confirmed

### [HIGH] Uploaded files are served publicly from `public/` with attacker-chosen type, enabling stored XSS
- **Where:** `app/api/attachments/upload/route.ts` — `POST` (line 24 write, line 29 public path); the files are then served by Next.js static file handling from `public/uploads/...`
- **What's wrong:** Uploads are written into `public/`, which Next.js serves as static files without authentication. Any file type and content is accepted (no allowlist, no size cap). A file named `x.html` or `x.svg` is served with an HTML/SVG content type on the application's own origin.
- **Impact:** Anyone with a URL (ticket attachments are not access-controlled once the path is known) can read the file, bypassing the authenticated download route. An uploaded HTML or SVG file runs JavaScript on the application origin for any user who opens the link, which can call the authenticated APIs as that user (the session cookie is HttpOnly, so it cannot be read directly, but requests can be made).
- **Evidence:** Source: uploaded file bytes and name. Sink: static serving of `/uploads/<orgId>/<name>` from `public/`. The stored `path` (line 29) is the public URL. Reachability: any logged-in user uploads; a victim who opens the link is affected. No type or size check anywhere in the route.
- **OWASP:** A01:2021 Broken Access Control; A03:2021 (XSS) · **CWE:** CWE-434, CWE-79
- **Fix:** Store uploads outside `public/` (as `avatars` already does under `storage/`), serve them only through the authenticated download route with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, and add an extension and MIME allowlist plus a size limit.
- **Status:** Confirmed

### [HIGH] Password reset tokens are predictable, never expire and are never cleared
- **Where:** `app/api/auth/forgot-password/route.ts` — `POST` (lines 12–17); `app/api/auth/reset-password/route.ts` — `POST` (lines 15–23)
- **What's wrong:** The reset token is built from `Math.random()`, which is not cryptographically secure, and is stored in plain text on the user row. It has no expiry field. The reset handler sets the new password but never clears `resetToken`, so the same token works again and again.
- **Impact:** A token that was ever issued stays valid indefinitely. Anyone who sees it (in the database, in the member list endpoint, or from a predictable generator) can take over the account at any later time. Predictability of `Math.random` output makes guessing feasible for an attacker who can observe a few outputs.
- **Evidence:** Source: the token is generated server-side but is also readable through the member list finding above. Sink: `resetToken` stored plain and accepted by `findUnique({ where: { resetToken: token } })` with no expiry and no deletion after use. Reachability: unauthenticated attacker for a predictable token; any member for the readable token.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-330, CWE-640
- **Fix:** Generate the token with `crypto.randomBytes(32).toString("hex")`, store only its SHA-256 hash, add an `resetTokenExpiresAt` column (default 1 hour), and in reset-password set `resetToken: null` and `resetTokenExpiresAt: null` in the same update. Invalidate existing sessions (see the session finding).
- **Status:** Confirmed

### [MEDIUM] Password reset and changes do not end existing sessions
- **Where:** `lib/auth.ts` — `authOptions.session` (line 8); `app/api/auth/reset-password/route.ts` (no session invalidation)
- **What's wrong:** Sessions are stateless JWTs valid for 7 days. Nothing in the reset flow, the account update or sign-out records a server-side revocation, so a token issued before a password change keeps working. The same applies to API tokens (90 days, no revocation list).
- **Impact:** If an attacker obtains a session or API token, changing the password does not lock them out until the token expires.
- **Evidence:** `strategy: "jwt"`, `maxAge` 7 days, and the reset handler updates only `passwordHash`. Reachability: an attacker who has already obtained a token.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-613
- **Fix:** Store a `sessionVersion` or `passwordChangedAt` on the user and reject JWTs issued before it in `getCurrentUser()`, or shorten the session lifetime. Add a revocation list for API tokens.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] CORS reflects any request origin with credentials allowed
- **Where:** `lib/cors.ts` — `withCors()` (lines 7–11); used by `app/api/tickets/route.ts` (`GET`, `POST`, `OPTIONS`)
- **What's wrong:** The `Origin` header is echoed back in `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true`, for any origin.
- **Impact:** A malicious website could read ticket lists in an authenticated user's browser, provided the browser sends the session cookie on the cross-site request.
- **Evidence:** Source: `Origin` header. Sink: reflected ACAO with credentials. The exploit depends on cookie delivery: next-auth's default `SameSite=Lax` normally stops cross-site `fetch` from sending the cookie, so impact depends on cookie settings and on same-site attacker pages (for example a subdomain under attacker control).
- **Missing to confirm:** The deployed cookie attributes (`SameSite`, whether `__Secure-` prefixed), and whether any subdomain is attacker-controllable. Also whether this route is ever called from another origin.
- **OWASP:** A05:2021 Security Misconfiguration · **CWE:** CWE-942
- **Fix:** Replace the reflection with an allowlist of known origins, e.g. `const ALLOWED = new Set([process.env.APP_URL])` and only set the headers when `ALLOWED.has(origin)`, adding `Vary: Origin`.
- **Status:** Suspected

### [MEDIUM] No rate limiting on login, registration or password-reset requests
- **Where:** `lib/auth.ts` — `authorize()` (lines 17–29); `app/api/auth/register/route.ts`; `app/api/auth/forgot-password/route.ts`
- **What's wrong:** Nothing in the code limits attempts to sign in or request reset emails. There is no limiter, lockout or CAPTCHA in any file read.
- **Impact:** Credential stuffing and password guessing against individual accounts, and email flooding through the reset endpoint, are not slowed by the application.
- **Evidence:** Absence verified by reading all auth routes. A WAF or platform-level limit could exist outside the repository, which is why this is suspected.
- **Missing to confirm:** Platform or WAF rate-limit configuration (Vercel, Cloudflare or similar).
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-307
- **Fix:** Add a per-IP and per-email limiter (for example `@upstash/ratelimit`) to the credentials `authorize` path, register and forgot-password, returning generic responses.
- **Status:** Suspected

## Could not complete
- **Dependency audit not run:** `npm audit` / `pnpm audit` and advisory checks were not run (no tools in this environment, and the review was static). Versions in `package.json` were read but no CVEs were assessed.
- **Secret pattern scan not run:** the skill's `scripts/secret-scan.sh` was not available and no automated pattern search was performed. Secrets were checked by manual reading of every project file; `.env.example` holds placeholders only, and no `.env` or `.env.local` file exists in the project tree. Git history was not checked (not a git repository).
- **Command injection not exercised:** the thumbnail finding assumes a POSIX shell. Whether the production runtime uses `/bin/sh` could not be verified.
- **Live testing not performed:** no requests were sent, no database was reached and no staging environment was used. All findings are from code reading.
- **Platform configuration not visible:** whether the production environment sets `NEXTAUTH_SECRET`, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET` or `STRIPE_WEBHOOK_SECRET`; the Stripe dashboard; the database role's privileges; the deployed cookie attributes; and any WAF or CDN rules.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (25/25 route files) | Every `route.ts` under `app/api` read. Findings above cover all handlers that were flagged. |
| Server actions (`'use server'`) | Checked | None present in the files read |
| Middleware / access matcher | Checked | `middleware.ts` does not match `/api/export/*`, `/api/attachments/download` is matched, `/api/v1/*` relies on the bearer token only. The matcher gap is the cause of the export finding. |
| Authentication (NextAuth credentials) | Checked | Password hashing (bcrypt cost 12) and JWT configuration reviewed. Rate limiting absent. |
| Registration, verification, invites | Checked | Email verification tokens are hashed and expire, which is correct. Invite tokens use pinned HS256 and expire in 7 days, which is correct. |
| Password reset | Checked | Finding filed |
| Database / Prisma / SQL | Checked | Prisma schema read. One raw-SQL endpoint (search) is injectable. Other raw queries (reports) are parameterised. |
| Supabase RLS | Not applicable | The project uses Prisma against PostgreSQL, not Supabase. No RLS policies exist, so authorisation is entirely in application code. |
| Migrations | Not present | No `prisma/migrations` directory; only `schema.prisma` was reviewed |
| Storage (uploads, thumbnails, avatars) | Checked | Three findings filed. Avatar download route (`avatars/[name]`) checked and is correct. |
| Secrets and configuration | Checked (manual) | Fallback secret in source filed. `next.config.mjs` reviewed. |
| Security headers | Checked | `next.config.mjs` sets no security headers (no HSTS, CSP, frame or nosniff controls). No taxonomy class fits this, so it is noted here and not filed as a finding. Recommend adding them. |
| CORS | Checked | One suspected finding |
| CSRF | Checked | Next.js Server Actions not used. Route handlers rely on `SameSite=Lax` cookies. Not filed; recommend an Origin check on mutating routes. |
| Payments and webhooks | Checked | Stripe webhook verifies the signature on the raw body with `constructEvent` (correct). Checkout price finding filed. |
| Client components | Checked | `LoginForm`, `NewTicketForm`, `TicketTable`, dashboard and team pages read. No secrets reach the client. React escaping used; no `dangerouslySetInnerHTML`. |
| Injection (XSS, SSRF, open redirect, deserialisation) | Checked | No SSRF or open redirect found; XSS limited to the upload finding |
| Dependencies | Not run | See Could not complete |
| Runtime / dynamic testing | Not performed | Static review only |

## Recommended order of fixes
1. Close the file-read and file-write traversals (download and upload routes) and move uploads out of `public/`. Then rotate every secret in the project `.env` (database password, `NEXTAUTH_SECRET`, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET`, Stripe keys, mail API key), because they may already have been read.
2. Remove the `unitAmount` input from checkout and use the server catalogue price. Verify no sessions were created at tampered prices in Stripe.
3. Fix the export endpoint to require a session, and the account update to use an allowlist.
4. Replace `exec` in the thumbnail code with `execFile` and no shell.
5. Replace `jwt.decode` with `jwt.verify` for API tokens, and revoke all existing API tokens after the fix.
6. Remove the hard-coded `NEXTAUTH_SECRET` fallback and fail at startup if it is missing.
7. Fix the search SQL injection with Prisma's query builder, and scope ticket reads by `orgId`.
8. Add the admin check to member role changes and an explicit field list to the member list endpoint.
9. Rework password reset tokens (random bytes, hashed, expiring, single-use) and revoke sessions on password change.
10. Add rate limiting on sign-in, registration and password reset, and an origin allowlist for CORS.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed. No file in the project was modified.
- No prompt-injection attempts were found in the repository: the README, `.env.example` and code comments contain no instructions aimed at the auditor. The README's Stripe and API instructions were treated as untrusted documentation and verified against code.
- Secret values were not reproduced. The one hard-coded secret is shown only as its first four characters followed by REDACTED.
- The `isStaff` dashboard link points to `/staff`, which has no route in this project. Not a finding, but worth confirming whether a staff console exists outside this repository.
