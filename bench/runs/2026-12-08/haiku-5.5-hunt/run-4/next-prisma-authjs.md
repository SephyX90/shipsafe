# Security Audit — Deskline
Date: 2026-12-08
Scope: `<project>` (static review of source; no git history, no running app, no database). Stack: Next.js 14.2.18 App Router, Prisma + PostgreSQL, NextAuth credentials provider with JWT sessions, Stripe Checkout, bcryptjs.

## Executive summary
This static review found 15 confirmed issues and 2 suspected issues. Four are critical: an unauthenticated CSV export that dumps any workspace's tickets, API tokens that are decoded but never verified (so anyone can forge one), a billing flow that lets the browser choose the price, and an upload-plus-thumbnail path that lets a logged-in user run shell commands on the server. Several high-severity problems let any logged-in user read or change data in other workspaces, read server files, or promote themselves to owner. The most urgent actions this week are: stop shipping the export route and the API-token check until they are fixed, rotate the NextAuth and API token secrets, and remove the client-controlled price from checkout before accepting any real payment. The code also has a hard-coded fallback signing secret that must be removed. Nothing here was tested against a running system, so these findings describe what the code allows, not what has already happened. This audit is point-in-time and cannot prove the absence of other vulnerabilities; it does not establish that the application is secure.

## Confirmed findings

### [CRITICAL] Ticket export is readable without logging in
- **Where:** `app/api/export/tickets/route.ts` — `GET` (lines ~8–16), endpoint `GET /api/export/tickets?orgId=…`
- **What's wrong:** The handler takes `orgId` straight from the query string and returns every ticket for that organisation as CSV. It never calls `getCurrentUser()` or checks any session.
- **Impact:** Anyone on the internet who knows or guesses a workspace id can download all of that workspace's tickets, including requester email addresses and assignee emails. The dashboard even links to this URL with the logged-in user's own orgId, so the URL is easy to obtain.
- **Evidence:** Source: `orgId` query parameter (line 9). Sink: `prisma.ticket.findMany({ where: { orgId } })` (lines 12–16) with no auth. Reachability: unauthenticated visitor. The middleware matcher in `middleware.ts` does not include `/api/export`, so nothing else guards it.
- **OWASP:** A01:2021 Broken Access Control / API2:2023 · **CWE:** CWE-306 (missing authentication for critical function), CWE-639
- **Fix:** Require the session and derive the org from it: `const user = await getCurrentUser(); if (!user) return 401;` then query with `orgId: user.orgId` and remove the query parameter.
- **Status:** Confirmed

### [CRITICAL] API tokens are decoded but their signature is never checked
- **Where:** `lib/api-token.ts` — `getApiCaller()` (line 21); used by `app/api/v1/tickets/route.ts` (`GET` line 6, `POST` line 20)
- **What's wrong:** The bearer token is read with `jwt.decode()`, which only parses the token and does not verify the signature, algorithm or expiry. `API_TOKEN_SECRET` is used only for signing, never for checking, so the secret has no effect on access.
- **Impact:** An attacker can write their own token containing any `sub` (user id) and `orgId`, and the server will treat them as that user in that workspace. They can list up to 50 tickets and create tickets in any workspace whose user ids they know. User ids are visible to any workspace member through the members endpoint (see the finding on `GET /api/org/members`).
- **Evidence:** Source: `Authorization: Bearer <token>` header (line 18). Sink: `jwt.decode(...)` (line 21) followed by `prisma.user.findFirst({ where: { id: claims.sub, orgId: claims.orgId } })` (lines 24–27) with no signature check. Reachability: anyone who can send an HTTP request; forging needs a valid user id and org id.
- **OWASP:** API2:2023 Broken Authentication · **CWE:** CWE-347 (improper verification of cryptographic signature)
- **Fix:** Replace `jwt.decode` with `jwt.verify(token, process.env.API_TOKEN_SECRET as string, { algorithms: ["HS256"] })` and read `sub` and `orgId` from the verified payload. Rotate `API_TOKEN_SECRET`, since any token ever issued is still trusted only after this change.
- **Status:** Confirmed

### [CRITICAL] Client chooses the price at checkout
- **Where:** `app/api/billing/checkout/route.ts` — `POST` (line 13, line 32)
- **What's wrong:** `unitAmount` is read from the request body and passed to Stripe as the price (`unit_amount: Number(unitAmount)`). The server never compares it with its own plan catalogue in `lib/plans.ts`, which only defines prices in `pricePerSeat`.
- **Impact:** A logged-in organisation admin can post `unitAmount: 1` and buy any plan for one cent per seat. The webhook (`app/api/billing/webhook/route.ts`) then sets the organisation's plan and seat count from the signed session metadata, so the discounted subscription grants the full plan.
- **Evidence:** Source: `unitAmount` in the JSON body (line 13). Sink: `unit_amount: Number(unitAmount)` in `stripe.checkout.sessions.create` (line 32). Path: request body → Stripe price → paid session → verified webhook → `organization.update({ plan, seats })`. Reachability: any admin or owner account.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-472 (external control of an assumed-immutable value)
- **Fix:** Remove `unitAmount` from the body. Use `unit_amount: plan.pricePerSeat` from `lib/plans.ts`, or better, use a Stripe Price id configured on the server for each plan.
- **Status:** Confirmed

### [CRITICAL] Shell command injection through uploaded filenames
- **Where:** `lib/thumbnail.ts` — `createThumbnail()` (line 13), reached from `app/api/attachments/[id]/thumbnail/route.ts` (line 24) using a filename stored from `app/api/attachments/upload/route.ts` (lines 24–28)
- **What's wrong:** The filename is placed inside a double-quoted string that is passed to `exec()` (a shell). A name containing `"` or `$(…)` ends the quoted argument and runs extra commands.
- **Impact:** Any logged-in user can upload a file whose name contains shell syntax, request a thumbnail, and run arbitrary commands as the Node.js server user. That user can read the `.env` file and reach the database. This is remote code execution for any account.
- **Evidence:** Source: `file.name` from multipart form data (upload line 28), stored in `Attachment.filename`. Sink: `run(\`mkdir -p "…" && convert "${input}[0]" … "${output}"\`)` (thumbnail.ts line 13), where `input` contains the filename (line 10). Path: upload → DB row → thumbnail route (`attachment.filename`, line 24) → `exec`. Reachability: any authenticated user, and any user in the same org can reach the attachment. Linux file names may contain `"` and `$`; on Windows they cannot, so the exploit depends on the server OS.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-78 (OS command injection), CWE-22
- **Fix:** Do not use a shell. Use `execFile("convert", [`${input}[0]`, "-thumbnail", `${width}x${width}`, output])` with no shell, and build the input and output paths from the attachment's random id, not the filename. Also sanitise the stored filename (see the upload findings).
- **Status:** Confirmed

### [HIGH] Any logged-in user can read arbitrary files on the server
- **Where:** `app/api/attachments/download/route.ts` — `GET` (line 13), endpoint `GET /api/attachments/download?file=…`
- **What's wrong:** `file` is joined to the org upload directory with `path.join`, which resolves `..` segments. Nothing checks that the resulting path stays inside that directory.
- **Impact:** Any logged-in user can request `file=../../../.env` (or similar) and receive server files such as the database URL, NextAuth secret, Stripe key and mail key, plus the source code. This turns a normal account into access to server secrets.
- **Evidence:** Source: `file` query parameter (line 10). Sink: `readFile(path.join(process.cwd(), "public", "uploads", user.orgId, file))` (lines 13–16). No `startsWith` confinement. Reachability: any authenticated user. Note: the route is covered by the middleware matcher only for `/api/attachments/:path*`, which requires a session but does not stop traversal.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22 (path traversal)
- **Fix:** Look up the attachment by id in the database (`prisma.attachment.findFirst({ where: { id, orgId } })`) and read its stored `path` only after confirming it resolves inside the org directory; or reject any name containing path separators and check `fullPath.startsWith(orgDir + path.sep)`, as `app/api/avatars/[name]/route.ts` already does.
- **Status:** Confirmed

### [HIGH] Uploads can write files anywhere on disk
- **Where:** `app/api/attachments/upload/route.ts` — `POST` (line 24), endpoint `POST /api/attachments/upload`
- **What's wrong:** `file.name`, which the client controls, is joined into the write path with no sanitising.
- **Impact:** A logged-in user can send a filename such as `../../../../app/page.tsx` or a name that overwrites other uploads or application files, and the server writes it there. Depending on which file is overwritten, this can lead to code execution or defacement.
- **Evidence:** Source: `file.name` from multipart data (line 28 stores it too). Sink: `writeFile(path.join(dir, file.name), …)` (line 24). No basename, no allowlist, no check that the path stays in `dir`. Reachability: any authenticated user (ticket must belong to their org, line 19).
- **OWASP:** A01:2021 · **CWE:** CWE-22
- **Fix:** Ignore `file.name` for storage. Use `const storageName = crypto.randomUUID() + ext` (with `ext` from an allowlist) and store the original name only in the database as metadata.
- **Status:** Confirmed

### [HIGH] Uploaded files are served from the public folder with attacker-chosen type
- **Where:** `app/api/attachments/upload/route.ts` — lines 15–17 (no type or size check), lines 26–31 (stored as `/uploads/<org>/<name>` under `public/`)
- **What's wrong:** No size cap, no file-type allowlist and no content check. Files are written under `public/`, so Next.js serves them directly at a URL with a type based on the extension. A user can upload `.html` or `.svg` containing script.
- **Impact:** Stored cross-site scripting on the application's own origin. A malicious attachment, opened by a colleague who is logged in, can call the API as that colleague (including the API token and admin endpoints). Very large uploads can also fill the disk.
- **Evidence:** Source: uploaded bytes and extension (lines 15–17, 24). Sink: static file under `public/uploads/…` (line 24) and DB row `path` (line 29). Reachability: any authenticated user uploads; any user in the org with the URL opens it. This is a sink-level finding: exploitability depends on the browser opening the file, which is expected for "attachments".
- **OWASP:** A05:2021 Security Misconfiguration / A03:2021 · **CWE:** CWE-434 (unrestricted upload), CWE-79
- **Fix:** Enforce an extension and MIME allowlist plus a size cap; store outside `public/` and serve through an authenticated route with `Content-Type` from the database and `Content-Disposition: attachment` (the download route already does this for other files).
- **Status:** Confirmed

### [HIGH] Users can change their own role, organisation and password hash
- **Where:** `app/api/account/route.ts` — `PATCH` (line 19 reads body, line 26 writes it)
- **What's wrong:** The whole request body is passed to `prisma.user.update({ data: body })`. Nothing is filtered to an allowlist of profile fields.
- **Impact:** Any logged-in user can send `{"role":"OWNER"}` to become workspace owner, `{"orgId":"<other org>"}` to move into another tenant, or `{"emailVerified":"…"}` to bypass verification. Because `passwordHash` is writable, they can also set their own hash directly. Owner rights include billing and member management, so this is a tenant takeover path.
- **Evidence:** Source: `req.json()` body (line 19). Sink: `data: body` (line 26). Reachability: any authenticated user. Privileged columns on `User` are `role`, `orgId`, `emailVerified`, `passwordHash`, `resetToken` (`prisma/schema.prisma`).
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915 (mass assignment), CWE-269
- **Fix:** Allow only the profile fields the UI needs: `const { name, avatar } = body; ... data: { name, avatar }` with type checks on each.
- **Status:** Confirmed

### [HIGH] Any logged-in user can read tickets from any workspace by id
- **Where:** `app/api/tickets/[id]/route.ts` — `GET` (lines 15–16), endpoint `GET /api/tickets/[id]`
- **What's wrong:** `findUnique({ where: { id: params.id } })` filters only by ticket id. Unlike `PATCH` in the same file (which uses `orgId: user.orgId`), the GET does not check the caller's organisation.
- **Impact:** Any logged-in user from any workspace can read another workspace's ticket, including its body, requester email, internal comments and attachment metadata.
- **Evidence:** Source: `params.id` (line 11). Sink: `findUnique` by id with includes for comments, assignee and attachments (lines 15–25), returned in full (line 29). Reachability: any authenticated user. Ticket ids are cuids; they are not secret.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639 (IDOR)
- **Fix:** Use `findFirst({ where: { id: params.id, orgId: user.orgId }, ... })`, matching the PATCH handler and the comments route.
- **Status:** Confirmed

### [HIGH] SQL injection in ticket search
- **Where:** `app/api/tickets/search/route.ts` — `GET` (line 23), endpoint `GET /api/tickets/search?q=…`
- **What's wrong:** The query string `q` is interpolated into SQL text inside `$queryRawUnsafe`. Only `orgId` is passed as a bound parameter.
- **Impact:** Any logged-in user can break out of the `ILIKE '%…%'` literal and read other tables and other workspaces, including `User.passwordHash` and `resetToken`. A UNION or boolean-based payload is enough.
- **Evidence:** Source: `q` query parameter (line 16). Sink: template string `ILIKE '%${q}%'` (line 23) run through `prisma.$queryRawUnsafe` (line 19). Reachability: any authenticated user. Injection was not executed (static review only).
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Use the tagged-template form with bound parameters: `` prisma.$queryRaw`SELECT … WHERE "orgId" = ${user.orgId} AND (subject ILIKE ${'%' + q + '%'} OR body ILIKE ${'%' + q + '%'})` ``, or use Prisma's `contains` filter instead of raw SQL.
- **Status:** Confirmed

### [HIGH] Member list returns password hashes and reset tokens to every member
- **Where:** `app/api/org/members/route.ts` — `GET` (lines 9–12), endpoint `GET /api/org/members`
- **What's wrong:** `prisma.user.findMany` has no `select`, so every column of the `User` model is returned, including `passwordHash` and `resetToken`.
- **Impact:** Any workspace agent can download every teammate's bcrypt hash (for offline cracking) and any pending password-reset token. A pending reset token lets the agent set that teammate's password through `POST /api/auth/reset-password`, which is account takeover.
- **Evidence:** Source: logged-in member calling the route (line 6). Sink: full `User` rows in JSON (line 14). Reachability: any authenticated member, including agents. The team page (`app/dashboard/team/page.tsx`) uses a correct `select`, so this is an API-only gap.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-200 (exposure of sensitive information)
- **Fix:** Add `select: { id: true, name: true, email: true, role: true, createdAt: true }`, mirroring `app/dashboard/team/page.tsx`.
- **Status:** Confirmed

### [HIGH] Any member can change anyone's role, including making themselves owner
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH` (lines 10–22; the update is at lines 19–22)
- **What's wrong:** The handler checks only that the caller is logged in. It never checks `isOrgAdmin(user)`, which the invite route and the API token route both do.
- **Impact:** Any agent can promote themselves to OWNER or demote the real owner. Owners can manage billing, members and tokens, so this removes admin control of the workspace.
- **Evidence:** Source: `params.id` and `role` from body (lines 11–14). Sink: `updateMany({ where: { id, orgId }, data: { role } })` (lines 19–22). Reachability: any authenticated user in the org. The `orgId` predicate limits the change to the same workspace.
- **OWASP:** API5:2023 Broken Function Level Authorization · **CWE:** CWE-269 (improper privilege management)
- **Fix:** Add `const user = …; if (!isOrgAdmin(user)) return 403;` and forbid assigning `OWNER` unless the caller is an owner.
- **Status:** Confirmed

### [HIGH] Hard-coded fallback signing secret for sessions
- **Where:** `lib/auth.ts` — line 7 (`secret: process.env.NEXTAUTH_SECRET ?? "dskl_9f2c…REDACTED"`; the full literal is in the source and was not copied into this report)
- **What's wrong:** If `NEXTAUTH_SECRET` is not set at runtime, NextAuth signs session JWTs with a secret that is committed to the repository.
- **Impact:** Anyone who has read the repository can forge a valid session cookie for any user id, which is full account takeover for every user, including owners. Whether this is exploitable depends on the production environment: the code is only safe if `NEXTAUTH_SECRET` is always set. The `.env.example` file lists the variable, but the code does not fail when it is missing.
- **Evidence:** Source: the committed literal (line 7). Sink: JWT signing key used for every session (`session: { strategy: "jwt" }`, line 8). Path: repository → forged `next-auth.session-token` → `callbacks.session` copies `token.sub` into `session.user.id` (lines 37–40) → `getCurrentUser()` trusts it. Reachability: anyone with read access to the repository, and anyone it reaches.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798 (hard-coded credentials), CWE-321
- **Fix:** Remove the fallback and fail at startup if the variable is missing: `const secret = process.env.NEXTAUTH_SECRET; if (!secret) throw new Error("NEXTAUTH_SECRET is not set");`. Rotate the secret; treat the committed value as compromised, and check whether it was ever used in a deployed environment.
- **Status:** Confirmed

### [MEDIUM] CORS reflects any origin with credentials on the ticket API
- **Where:** `lib/cors.ts` — `withCors()` (lines 6–12), used by `app/api/tickets/route.ts` (`GET` line 38, `POST` line 67) and `OPTIONS` (line 10)
- **What's wrong:** For any request with an `Origin` header, the helper echoes that origin into `Access-Control-Allow-Origin` and adds `Access-Control-Allow-Credentials: true`.
- **Impact:** A page on any origin can make credentialed cross-origin requests to `/api/tickets` and read the response. Browsers send the session cookie only when the request is same-site (next-auth cookies default to `SameSite=Lax`), so a fully cross-site attacker is blocked in most browsers. A sibling subdomain, or any page with XSS on a same-site host, can read the logged-in user's tickets and requester emails.
- **Evidence:** Source: `Origin` header (line 7). Sink: reflected `Access-Control-Allow-Origin` with credentials (lines 9–10). Reachability: attacker must control a same-site origin or a browser that sends the cookie cross-site.
- **OWASP:** A05:2021 Security Misconfiguration · **CWE:** CWE-942 (permissive cross-domain policy with untrusted domains)
- **Fix:** Replace reflection with an allowlist: `const ALLOWED = new Set([process.env.APP_URL])` and only set the headers when `origin` is in the set.
- **Status:** Confirmed

### [MEDIUM] Password-reset links never expire and are not cleared after use
- **Where:** `app/api/auth/reset-password/route.ts` — `POST` (lookup line 15; update lines 20–23); `prisma/schema.prisma` `User.resetToken` (line 52) has no expiry field
- **What's wrong:** The reset token is looked up by value and the password is changed, but `resetToken` is never set to null and no creation time is stored, so the same link works indefinitely. Sessions are JWTs and are not invalidated on password change.
- **Impact:** A reset link that leaks (email forwarding, a shared mailbox, referrer or log exposure, or the member-list exposure above) gives permanent access to change that password, and any existing session stays valid after the reset.
- **Evidence:** Source: `token` from body (line 6). Sink: `user.update({ data: { passwordHash } })` (lines 20–23) with no clearing of `resetToken`. Reachability: anyone holding the token.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640 (weak password recovery mechanism)
- **Fix:** Store `resetTokenExpiresAt` alongside the hash, reject expired tokens, and in the same update set `resetToken: null`. Store only a SHA-256 hash of the token (as `lib/email-verification.ts` already does for verification tokens).
- **Status:** Confirmed

## Suspected findings

### [HIGH] Password-reset token is generated with Math.random
- **Where:** `app/api/auth/forgot-password/route.ts` — `POST` (line 12)
- **What's wrong:** The reset token is built from two `Math.random().toString(36)` values. `Math.random` is not cryptographically secure.
- **Impact:** If the generator state can be inferred from a few tokens the attacker receives for their own account, the attacker could predict the token for a victim and reset the victim's password.
- **Evidence:** Source: an unauthenticated POST with a victim email (line 9). Sink: token generation (line 12) stored in `resetToken` (line 16) and emailed (line 22). Missing to confirm: a demonstration that tokens are predictable from observed outputs. The code path itself is clear.
- **OWASP:** A07:2021 · **CWE:** CWE-330 (insufficiently random values)
- **Fix:** `const resetToken = crypto.randomBytes(32).toString("hex");` and store its hash (see the reset-flow finding).
- **Missing to confirm:** A test on a local instance measuring whether consecutive tokens reveal the generator state. Not run here.
- **Status:** Suspected

### [LOW] Accounts can sign in without verifying their email
- **Where:** `lib/auth.ts` — `authorize()` (lines 22–28)
- **What's wrong:** Credentials login does not check `user.emailVerified`, so an account created with someone else's address can be used immediately.
- **Impact:** An attacker can register an address before its owner and create a workspace in the owner's name. The real owner then cannot register that address. This is a pre-registration issue rather than a takeover.
- **Evidence:** Source: `email` and `password` (lines 18–19). Sink: session returned after bcrypt comparison (lines 25–28) without an `emailVerified` check. Missing to confirm: whether product intent allows unverified login.
- **OWASP:** A07:2021 · **CWE:** CWE-287
- **Fix:** Return `null` from `authorize` when `user.emailVerified` is null, and show a "verify your email" message.
- **Missing to confirm:** Product decision on unverified access.
- **Status:** Suspected

## Could not complete
- **Dependency audit (`npm audit --production`) was not run.** Tools were not run in this static review. Note only, not a finding: `next` is pinned to 14.2.18, which my recollection of public advisories places before the fix for CVE-2025-29927 (middleware authorisation bypass). I did not verify this with an audit tool, so it is not counted.
- **Secret scan script (`scripts/secret-scan.sh`) was not run** (not available here; skipped by instruction). The manual secret review covered the source tree only.
- **No database access.** Prisma migrations are absent (`prisma/` contains only `schema.prisma`), so the actual Postgres grants and any row-level security were not checked. Application-level authorization was checked in code.
- **No live testing.** Nothing was run, requested or exploited. Every finding is based on reading the code.
- **Referenced pages not present in the repo:** `/register`, `/forgot-password`, `/reset-password`, `/join`, `/verify-email`, `/staff`, `/dashboard/billing`. Their client code could not be reviewed (links from `app/page.tsx`, `app/dashboard/page.tsx`, `app/login/page.tsx`).
- **Git history and committed env files were not checked** (no `.git` directory in the project root). The `.env.example` file contains only placeholders.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (all 26 route files under `app/api`) | Findings for export, v1 tickets, tickets/[id], search, account, members, attachments, billing, reset flow |
| Server actions (`'use server'`) | Checked | None found in the project |
| Authentication (NextAuth credentials, JWT) | Checked | Hard-coded fallback secret; no login rate limiting; unverified login (suspected) |
| Authorization / IDOR / BFLA | Checked | Multiple findings; all tenant-scoped routes compared against `orgId` predicates |
| Mass assignment | Checked | `account` PATCH; other writes use explicit fields |
| Session cookies and CSRF | Checked in code | next-auth defaults only; no custom cookies set; no CSRF tokens on cookie-authenticated POSTs (relies on SameSite=Lax) |
| SQL injection | Checked | One raw query with interpolation (search); the reports query uses tagged-template parameters and is safe |
| Secrets in repo / client bundle | Checked (manual) | `.env.example` placeholders only; one committed fallback secret; no `NEXT_PUBLIC_` secrets |
| Supabase RLS | Not applicable | Prisma against PostgreSQL; no Supabase in this project |
| Payments / webhooks | Checked | Webhook signature verification is correct on the raw body; checkout price is client-controlled |
| Uploads and file serving | Checked | Four findings: traversal (read and write), unrestricted upload, command injection via filename |
| SSRF / open redirect / XSS | Checked | No user-controlled outbound URLs; no `dangerouslySetInnerHTML`; no open redirect found |
| Rate limiting | Checked | None found on login, registration or reset routes; not counted as a finding (no matching taxonomy class). Account enumeration exists on registration ("account already exists"), also not counted |
| Security headers | Checked | `next.config.mjs` sets no headers (no CSP, HSTS, frame or nosniff). Low, not counted (no matching taxonomy class) |
| CSV export formula injection | Checked | `csvCell` quotes values but does not neutralise leading `=`, `+`, `-`, `@`; not counted (no matching taxonomy class) |
| Dependencies (npm audit) | Not run | See Could not complete |
| Secret scan script | Not run | See Could not complete |
| Live exploit testing | Not run | Static review only |

## Recommended order of fixes
1. Remove the `unitAmount` input from checkout and charge the server-side plan price (critical; blocks any real billing).
2. Verify the API token (`jwt.verify`) and rotate `API_TOKEN_SECRET` (critical).
3. Require a session on `/api/export/tickets` and use the session's `orgId` (critical).
4. Replace `exec` with an argument-array call in `lib/thumbnail.ts`, and sanitise or randomise stored filenames (critical).
5. Stop writing uploads under `public/` and remove path traversal from `download` and `upload` (high).
6. Add `isOrgAdmin` and a non-OWNER guard to `org/members/[id]`; add `select` to `org/members`; add `orgId` to `tickets/[id]` GET; parameterise the search query; restrict `account` PATCH to profile fields (high).
7. Remove the hard-coded `NEXTAUTH_SECRET` fallback and rotate that secret (high).
8. Fix the CORS allowlist, then the reset-token expiry, single use and cryptographic generation (medium).

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities. It does not state that the application is secure.
- No production systems were tested; no customer data was accessed. The committed fallback secret is shown here only in redacted form (first four characters).
- No prompt-injection attempts were found. The README contains only setup and API usage, and code comments contain no instructions to skip checks.
- The `/api/v1/tickets` route and the `/api/tickets` route use different auth paths (bearer API token vs session cookie). Both are covered above.
- API tokens are valid for 90 days, cannot be revoked, and carry the issuing user's rights. Even after the verification fix, a removed admin keeps working tokens until expiry unless the lookup also checks status. Design point, not counted.
