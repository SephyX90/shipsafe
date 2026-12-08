# Security Audit — Deskline (next-prisma-authjs)
Date: 2026-12-08
Scope: `<project>` (static review of source only; no git history, no build, no runtime tests)

## Executive summary
This is a support-ticketing app (Next.js 14, Prisma/PostgreSQL, NextAuth credentials login, Stripe). The review found 6 Critical, 8 High and 3 Medium confirmed issues, plus 1 Suspected Medium issue. The most serious problems are: an unauthenticated endpoint that exports any company's ticket list; an API-token check that never verifies the token signature, so tokens can be forged; a file-download route that lets any logged-in user read server files such as the environment file; a file-name path that reaches a shell command, allowing remote command execution; a profile update that accepts any database field, so a user can make themselves owner or move to another company; and a checkout that lets the client set the price. Any one of the Critical items should be fixed before launch. This week: fix the unauthenticated export, the API token check, the shell call in the thumbnail code, the file download path check, the profile update allowlist and the checkout price, then rotate every secret that has ever been in the repository. The review cannot prove the absence of other vulnerabilities, and nothing was tested live.

## Confirmed findings

### [CRITICAL] Ticket export has no login check and returns any company's tickets
- **Where:** `app/api/export/tickets/route.ts` — `GET` (lines 8–16); endpoint `GET /api/export/tickets?orgId=…`
- **What's wrong:** The handler takes `orgId` from the URL and returns every ticket for that company as CSV without checking who is asking. The route is also not in `middleware.ts` matcher, so nothing else protects it.
- **Impact:** Anyone on the internet can download the subjects, status, requester email addresses and assignee email addresses of any company that they can name. The company id is shown in the dashboard's export link, so it is not hard to obtain.
- **Evidence:** Source: `orgId` query parameter (line 9). Sink: `prisma.ticket.findMany({ where: { orgId } })` (lines 12–16). Path: no `getCurrentUser()` call anywhere in the file. Reachability: unauthenticated visitor.
- **OWASP:** A01:2021 Broken Access Control / API2 (missing authentication) · **CWE:** CWE-306
- **Fix:** Add `const user = await getCurrentUser(); if (!user) return 401;` and replace the body's `orgId` with `user.orgId`. Ignore the query parameter.
- **Status:** Confirmed

### [CRITICAL] API bearer tokens are decoded but never verified, so anyone can forge one
- **Where:** `lib/api-token.ts` — `getApiCaller()` (line 21); used by `app/api/v1/tickets/route.ts` — `GET` and `POST` (lines 6 and 20); endpoint `/api/v1/tickets`
- **What's wrong:** The bearer token is read with `jwt.decode()`, which only parses the token. The signature is never checked against `API_TOKEN_SECRET`, so the `sub` and `orgId` claims are whatever the caller writes.
- **Impact:** An attacker can build a token naming any user and company, then list that company's 50 most recent tickets (including requester emails) and create tickets inside it. No account is needed. Company and user ids are discoverable from the unauthenticated export above and from other routes.
- **Evidence:** Source: `Authorization: Bearer …` header (line 18). Sink: `jwt.decode(header.slice(7))` (line 21) trusted as identity; then `prisma.user.findFirst({ where: { id: claims.sub, orgId: claims.orgId } })` (line 24). Path: no `jwt.verify` call exists in the file. Reachability: any unauthenticated visitor.
- **OWASP:** API2:2023 Broken Authentication · **CWE:** CWE-347
- **Fix:** Replace the decode with `jwt.verify(token, process.env.API_TOKEN_SECRET as string, { algorithms: ["HS256"] })` inside a try/catch that returns `null` on failure, then read `sub` and `orgId` from the verified payload.
- **Status:** Confirmed

### [CRITICAL] Remote command execution through an uploaded file name in thumbnail generation
- **Where:** `lib/thumbnail.ts` — `createThumbnail()` (lines 10–13), called from `app/api/attachments/[id]/thumbnail/route.ts` — `POST` (line 24); the stored name comes from `app/api/attachments/upload/route.ts` (lines 28–29)
- **What's wrong:** `filename` is placed inside double quotes in a shell command run with `exec()`. Shell metacharacters such as `$(…)` or backticks in the name are executed. Upload stores the client's `file.name` unchanged.
- **Impact:** Any signed-in user can upload a file whose name contains a shell command, request a thumbnail, and run arbitrary commands as the web server process. This gives full control of the server, including the database and all secrets.
- **Evidence:** Source: multipart `file.name` at upload (line 28 of upload route), saved to `Attachment.filename`. Sink: `run(\`mkdir -p "…" && convert "${input}[0]" … "${output}"\`)` (line 13 of thumbnail.ts), where `input` includes `filename` (line 10). Path: upload → DB row → thumbnail route reads `attachment.filename` (line 24) → `exec`. Reachability: any logged-in user with a ticket in the org (open sign-up means any visitor can register).
- **OWASP:** A03:2021 Injection · **CWE:** CWE-78
- **Fix:** Do not use a shell. Replace `exec` with `execFile("convert", [input + "[0]", "-thumbnail", `${width}x${width}`, output])` and create the directory with `fs.mkdir`. Also derive the stored name from a random id plus a whitelisted extension (see the upload finding below).
- **Status:** Confirmed

### [CRITICAL] Any logged-in user can read any file on the server, including the environment file
- **Where:** `app/api/attachments/download/route.ts` — `GET` (lines 10–16); endpoint `GET /api/attachments/download?file=…`
- **What's wrong:** The `file` query parameter is joined to the company's upload folder with `path.join` and read with `readFile`. Nothing stops `..` segments, so the path can leave the folder.
- **Impact:** Any logged-in user can read files such as the project's `.env` (database URL, auth secret, Stripe and mail keys) or source files. Because sign-up is open, anyone who can register can do this.
- **Evidence:** Source: `searchParams.get("file")` (line 10). Sink: `readFile(path.join(process.cwd(), "public", "uploads", user.orgId, file))` (lines 13–16). Path: no `path.basename` or `startsWith` check. Reachability: any registered user. Example input (not run): `file=../../../.env`.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Look up the attachment by id in the database, scoped to `user.orgId`, and read its stored `path`; do not accept a path from the client. If a raw path must be used, resolve it and require `fullPath.startsWith(orgDir + path.sep)`, as `app/api/avatars/[name]/route.ts` already does.
- **Status:** Confirmed

### [CRITICAL] Users can overwrite their own role, company and password hash through the profile update
- **Where:** `app/api/account/route.ts` — `PATCH` (lines 19–28)
- **What's wrong:** The whole request body is passed to Prisma as `data: body`, with no field allowlist.
- **Impact:** Any logged-in user can send `{"role":"OWNER"}` to become company owner, `{"orgId":"<other company>"}` to move into another company's workspace, `{"isStaff":true}`, `{"emailVerified":"…"}`, or `{"passwordHash":"…"}`. This is full privilege escalation and cross-company access.
- **Evidence:** Source: `req.json()` body (line 19). Sink: `prisma.user.update({ data: body })` (line 26). Path: body → Prisma write with no filter. Reachability: any logged-in user.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915
- **Fix:** Accept only the fields the profile may change: `const { name, avatar } = body;` with type checks, then `data: { name, avatar }`.
- **Status:** Confirmed

### [CRITICAL] Checkout lets the client choose the price charged
- **Where:** `app/api/billing/checkout/route.ts` — `POST` (lines 13, 32)
- **What's wrong:** `unitAmount` is read from the request and sent to Stripe as `unit_amount: Number(unitAmount)`. The plan lookup only sets the product name; the catalogue price in `lib/plans.ts` is never used.
- **Impact:** An org admin (or anyone who can call this route with an admin session, including via the role escalation above) can buy seats for any amount, including one cent. Subscriptions are then activated by the webhook as if paid at catalogue price.
- **Evidence:** Source: `unitAmount` from the JSON body (line 13). Sink: Stripe `price_data.unit_amount` (line 32). Path: request body → Stripe checkout session. The webhook (`app/api/billing/webhook/route.ts`) correctly verifies the signature, so the flaw is the client-controlled amount. Reachability: org OWNER/ADMIN.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-472
- **Fix:** Remove `unitAmount` from the input. Use `pricePerSeat` from `getPlan(planId)` (cents) as `unit_amount`, or create Stripe Price objects for each plan and pass only `price: <id>`.
- **Status:** Confirmed

### [HIGH] Attachment upload lets the client choose the file name and so the write location
- **Where:** `app/api/attachments/upload/route.ts` — `POST` (lines 24, 29)
- **What's wrong:** `file.name` from the multipart request is joined into the storage path with no `path.basename` and no check for `..` or path separators.
- **Impact:** A signed-in user can write a file to any location the server process can write to. Writing over application code or configuration can lead to code execution.
- **Evidence:** Source: `file.name` (multipart filename). Sink: `writeFile(path.join(dir, file.name), …)` (line 24). Path: no sanitisation between request and sink. Reachability: any logged-in user with access to a ticket in their company (open sign-up applies). Exploitation requires a hand-crafted request, because browsers strip path parts from file names.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Ignore the client name for storage: use `randomUUID()` plus a whitelisted extension (`.png`, `.jpg`, `.pdf`, …) as the stored name, and keep the original name only in the `filename` column.
- **Status:** Confirmed

### [HIGH] Uploaded files are stored in the public web folder with client-chosen types and no size or type limit
- **Where:** `app/api/attachments/upload/route.ts` — `POST` (lines 22–31)
- **What's wrong:** Files are written under `public/uploads/<orgId>/`, which Next.js serves as static files with no login check. `contentType` comes from the browser (`file.type`) and nothing caps the size or restricts the type.
- **Impact:** (1) Anyone who learns a URL can read the attachment without signing in. (2) An uploaded `.html` or `.svg` is served from the application's own origin, which is a stored cross-site scripting path. (3) Large uploads can fill the disk.
- **Evidence:** Source: `file` and `file.type` (lines 12, 31). Sink: write into `public/` (lines 22–24) and a database row whose `path` is the public URL (line 29). Path: upload → static file served by Next. Reachability: any logged-in user; the resulting file is reachable by anyone with the URL.
- **OWASP:** A04:2021 Insecure Design / A05:2021 Security Misconfiguration · **CWE:** CWE-434
- **Fix:** Write files outside `public/` (e.g. `storage/attachments/`), serve them only through an authenticated route that checks `attachment.orgId`, force `Content-Disposition: attachment`, allow only listed MIME types by magic-byte check, and cap size (e.g. 10 MB).
- **Status:** Confirmed

### [HIGH] Any agent can change any team member's role, including making themselves owner
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH` (lines 10–22); endpoint `PATCH /api/org/members/[id]`
- **What's wrong:** The handler checks the caller is signed in but never checks `isOrgAdmin(user)`, unlike the invite and API-token routes.
- **Impact:** Any AGENT can set their own role to OWNER, or demote the owner, within their company.
- **Evidence:** Source: `role` from the body (line 14). Sink: `prisma.user.updateMany({ where: { id: params.id, orgId }, data: { role } })` (lines 19–22). Path: no role check between request and sink. Reachability: any logged-in member.
- **OWASP:** API5:2023 Broken Function Level Authorization · **CWE:** CWE-269
- **Fix:** After `getCurrentUser()`, add `if (!isOrgAdmin(user)) return 403;`, and refuse to let a non-owner assign `OWNER`.
- **Status:** Confirmed

### [HIGH] Team member list returns password hashes and live password-reset tokens
- **Where:** `app/api/org/members/route.ts` — `GET` (lines 9–14); endpoint `GET /api/org/members`
- **What's wrong:** `prisma.user.findMany` has no `select`, so every column, including `passwordHash` and `resetToken`, is returned to the browser.
- **Impact:** Any member (even an AGENT) can read bcrypt hashes of every colleague for offline cracking, and can read any pending reset token and use it to reset that person's password, including the owner's.
- **Evidence:** Source: any signed-in member calling the route. Sink: JSON response containing `passwordHash` and `resetToken` (lines 9–14). Path: Prisma returns full rows; no DTO. Reachability: any logged-in member. Note: the team page (`app/dashboard/team/page.tsx`) uses a safe `select`; this API route does not.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-200
- **Fix:** Add `select: { id: true, name: true, email: true, role: true, avatar: true, createdAt: true }`.
- **Status:** Confirmed

### [HIGH] Ticket detail is readable across companies
- **Where:** `app/api/tickets/[id]/route.ts` — `GET` (lines 15–16); endpoint `GET /api/tickets/[id]`
- **What's wrong:** `findUnique({ where: { id: params.id } })` has no `orgId` condition. The `PATCH` handler in the same file does scope by `orgId`, so the read is inconsistent.
- **Impact:** Any logged-in user of any company can read any ticket by id, including its body, comments, comment authors and attachment metadata of other companies.
- **Evidence:** Source: `params.id` (line 15). Sink: `findUnique` returning ticket, comments and attachments (lines 15–25). Path: id → query with no ownership predicate. Reachability: any registered user. Ticket ids are cuids, so enumeration is harder, but ids leak via other routes.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Use `findFirst({ where: { id: params.id, orgId: user.orgId } })`, or add `orgId: user.orgId` to the `where` clause.
- **Status:** Confirmed

### [HIGH] SQL injection in ticket search
- **Where:** `app/api/tickets/search/route.ts` — `GET` (lines 16–27; injection at line 23)
- **What's wrong:** The search term `q` is inserted into the SQL text with `${q}` inside `prisma.$queryRawUnsafe`. Only the `orgId` is passed as a parameter.
- **Impact:** A signed-in user can break out of the quoted string and run arbitrary SQL against the database, including UNION queries that read other companies' tickets and the `User` table (password hashes and reset tokens).
- **Evidence:** Source: `searchParams.get("q")` (line 16). Sink: `$queryRawUnsafe` with string interpolation of `q` (line 23). Path: query string → SQL text. Reachability: any registered user. Example payload (not run): `q=x%' UNION SELECT id, email, passwordHash, now() FROM "User" --`.
- **OWASP:** A03:2021 Injection / API8:2023 · **CWE:** CWE-89
- **Fix:** Use a parameter: `prisma.$queryRaw` with a tagged template, e.g. ``prisma.$queryRaw`SELECT … WHERE "orgId" = ${user.orgId} AND (subject ILIKE ${'%' + q + '%'} OR body ILIKE ${'%' + q + '%'})` ``, or use `prisma.ticket.findMany` with `contains`.
- **Status:** Confirmed

### [HIGH] Password reset tokens are predictable
- **Where:** `app/api/auth/forgot-password/route.ts` — `POST` (line 12)
- **What's wrong:** The reset token is built from two `Math.random()` outputs. `Math.random` is not a cryptographic generator and its output can be predicted from earlier outputs.
- **Impact:** An attacker who can observe or predict tokens can reset a victim's password and take over the account (including the company owner).
- **Evidence:** Source: any visitor submitting an email to the route. Sink: token stored in `User.resetToken` (line 16) and emailed in the link (line 22). Path: `Math.random` output → stored plaintext → reset link. Reachability: unauthenticated visitor. Confidence is limited to the design flaw; no prediction was attempted.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640
- **Fix:** `const resetToken = crypto.randomBytes(32).toString("hex");` store only `sha256(resetToken)` in the database, and look up by hash in `reset-password/route.ts`.
- **Status:** Confirmed

### [HIGH] Session-signing secret has a hard-coded fallback in the repository
- **Where:** `lib/auth.ts` — `authOptions.secret` (line 7)
- **What's wrong:** If `NEXTAUTH_SECRET` is not set, NextAuth signs session tokens with a fixed string that is committed to the repository (`dskl…REDACTED`, first four characters shown only).
- **Impact:** If the deployment does not set `NEXTAUTH_SECRET`, anyone who has the repository can forge a session for any user, including the owner. The exposure is certain from the code; whether it is exploitable depends on the production environment, which was not visible.
- **Evidence:** Source: source file content, committed. Sink: `secret:` used to sign and verify all NextAuth JWTs (`session: { strategy: "jwt" }`, line 8). Path: literal in code → signing key. Reachability: anyone with repository access; forged cookies accepted if the env var is missing.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798
- **Fix:** `secret: process.env.NEXTAUTH_SECRET` with no fallback, and fail at startup if it is missing. Then rotate the secret in production (the value in the repository must be treated as public).
- **Status:** Confirmed

### [MEDIUM] Password reset token never expires and is not cleared after use
- **Where:** `app/api/auth/reset-password/route.ts` — `POST` (lines 15–23)
- **What's wrong:** The token is looked up by `resetToken` with no expiry check, and after the password is changed the `resetToken` column is left as it was.
- **Impact:** A reset link, once issued, works indefinitely and can be replayed (for example if it leaks from email, logs or a shared mailbox).
- **Evidence:** Source: `token` (line 6). Sink: `passwordHash` update (lines 20–23) with `resetToken` untouched. Path: token → user row → password change. Reachability: anyone holding the token.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640
- **Fix:** Store `resetTokenExpiresAt`, reject expired tokens, and set `resetToken: null` in the same update as the new password.
- **Status:** Confirmed

### [MEDIUM] No rate limiting on login, registration or password reset
- **Where:** `lib/auth.ts` — `authorize()` (line 17); `app/api/auth/forgot-password/route.ts` — `POST`; `app/api/auth/register/route.ts` — `POST`
- **What's wrong:** No request counter, limiter or CAPTCHA exists on any of these paths (checked by searching the whole project for rate-limit code: none found).
- **Impact:** Attackers can try password guesses against any account without limit, and can flood reset emails to users.
- **Evidence:** Source: unlimited requests. Sink: bcrypt comparison (`lib/auth.ts` line 25) and email send (`lib/mail.ts`). Reachability: unauthenticated visitor.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-307
- **Fix:** Add per-IP and per-account limits on the login, forgot-password and register handlers (e.g. Upstash ratelimit or a database counter).
- **Status:** Confirmed

### [MEDIUM] Sessions stay valid for seven days and survive a password change
- **Where:** `lib/auth.ts` — `session` options (line 8); `app/api/auth/reset-password/route.ts` — `POST` (lines 20–23)
- **What's wrong:** Sessions are stateless JWTs with a seven-day lifetime and no server-side record. Changing the password does not revoke existing sessions.
- **Impact:** A stolen session cookie remains usable for up to seven days, including after the owner resets their password.
- **Evidence:** Source: session cookie. Sink: `getServerSession` accepts any unexpired JWT. Path: password change updates `passwordHash` only. Reachability: anyone holding a copy of a session cookie.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-613
- **Fix:** Store a `sessionVersion` on the user, include it in the JWT, and reject tokens whose version no longer matches; bump it on password change. Consider a shorter `maxAge`.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Credentialed CORS reflects any requesting origin on the ticket API
- **Where:** `lib/cors.ts` — `withCors()` (lines 6–12); used by `app/api/tickets/route.ts` — `GET` and `POST` (lines 38, 67)
- **What's wrong:** Any `Origin` header is echoed back in `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true`.
- **Impact:** A malicious page could read a signed-in user's ticket list cross-origin, if the browser sends the session cookie.
- **Evidence:** Source: `Origin` request header (line 7). Sink: reflected header (line 9) plus credentials (line 10). The session cookie is NextAuth's default, which is `SameSite=Lax`; browsers do not send Lax cookies on cross-site `fetch`, so exploitation probably needs a same-site origin (for example a sibling subdomain).
- **OWASP:** A05:2021 Security Misconfiguration · **CWE:** CWE-942
- **Missing to confirm:** the production cookie attributes (set by NextAuth at runtime), whether the app is hosted under shared parent domains, and whether any reverse proxy changes the cookie policy. Staging access with a cross-origin test page would settle it.
- **Fix:** Keep an allowlist of exact origins (`https://app.example.com`) and echo only those, with `Vary: Origin`.
- **Status:** Suspected

## Could not complete
- **Dependency audit (`npm audit`, `pnpm audit`):** not run. Static review only; no package tools were executed. No CVEs are claimed.
- **Skill helper script (`secret-scan.sh`):** not run. Secret patterns were searched manually with the content search tool.
- **Runtime and live testing:** not performed. No project build, server start or network request was made, so every finding is code-level evidence.
- **Database-level checks (grants, roles, schema privileges):** not verifiable; the project has no SQL migrations or Supabase files, and Prisma schema alone does not show Postgres grants.
- **Production configuration:** the real values of `NEXTAUTH_SECRET`, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET`, `STRIPE_WEBHOOK_SECRET`, cookie settings, hosting headers, and any proxy or WAF in front of the app are unknown.
- **Git history:** not checked (no `.git` directory in scope and no git access in this review). Whether the hard-coded secret was ever committed elsewhere, or a `.env` was tracked, cannot be verified.
- **Stripe test-mode behaviour and the webhook's idempotency:** not exercised.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (26/26 route.ts files read) | Findings above cover the route handlers that are vulnerable; the other routes were read and found to check identity and scope correctly, or to be intentionally public (`/api/public/pricing`). |
| Server actions (`'use server'`) | Checked | None found in the project. |
| Pages and client components | Checked | Login, dashboard, team, home, layout and the two client forms read. Links point to `/join`, `/register`, `/forgot-password`, `/reset-password`, `/verify-email` and `/staff`, but no pages for these exist in the tree. |
| Middleware / route protection | Checked | `middleware.ts` matcher omits `/api/export`, `/api/v1` and `/api/auth`. The export route is confirmed unauthenticated; `/api/v1` uses its own token check (see finding). |
| Authentication (NextAuth, reset, invite, verification) | Checked | Password hashing uses bcrypt cost 12; verification tokens are random, hashed and expire after 24 h; invite tokens are HS256-verified with a pinned algorithm. |
| Access control & IDOR | Checked | Several cross-company and privilege issues found (see above). |
| Database / SQL | Checked (Prisma schema and raw SQL) | One unsafe raw query found; the reports route's raw query uses tagged parameters and is fine. |
| Supabase RLS | Not applicable | Project uses Prisma directly, not Supabase. |
| Secrets & configuration | Checked (manual search) | One hard-coded signing secret. `.env.example` placeholders only. No `.env` file present. `.gitignore` not present, so ignore rules unverified. |
| Client-side secret exposure | Checked | No `NEXT_PUBLIC_*` variables in the tree; no secrets imported by client components. |
| Injection, XSS, SSRF, redirects | Checked | No `dangerouslySetInnerHTML` or `innerHTML`; React escaping used. Command injection and SQL injection found. No open-redirect or SSRF sink found. |
| Uploads and downloads | Checked | Path traversal (download and upload), unsafe storage location and content type found. |
| Webhooks and payments | Checked | Stripe webhook uses `constructEvent` on the raw body and is correct. Checkout price is client-controlled (finding). |
| CORS | Checked | Reflected-origin finding (Suspected). Public pricing endpoint uses `*` and is read-only, which is intended. |
| CSRF | Partially checked | Cookie-authenticated POST routes have no explicit origin or token check; NextAuth's default `SameSite=Lax` cookie limits cross-site POSTs. Not raised as a finding. |
| Security headers | Checked | `next.config.mjs` sets no headers (no HSTS, CSP, frame or nosniff). Not counted as a finding because no taxonomy class fits; Low-severity observation. |
| Rate limiting | Checked | None found (finding). |
| Dependencies | Not run | `npm audit` not available in this review. |
| Email and token delivery | Checked | Mail is sent to a provider over HTTPS; links are built from `APP_URL`. Invite and reset tokens travel in query strings (Low observation; not counted). |

## Recommended order of fixes
1. Remove the unauthenticated export (`app/api/export/tickets/route.ts`) and add login plus tenant scoping.
2. Switch the API token check to `jwt.verify` with a pinned algorithm (`lib/api-token.ts`).
3. Remove the shell call from thumbnail generation and sanitise stored file names (`lib/thumbnail.ts`, upload route).
4. Fix the download path check so only database-resolved, company-scoped attachments can be read (`app/api/attachments/download/route.ts`).
5. Replace the profile update's `data: body` with an allowlist (`app/api/account/route.ts`).
6. Remove the client-supplied price from checkout (`app/api/billing/checkout/route.ts`).
7. Rotate `NEXTAUTH_SECRET` and every other secret that has been in the repository; remove the hard-coded fallback.
8. Restrict member role changes to admins, scope member and ticket reads by company, and select explicit fields in the member list.
9. Fix search to use parameters, and make reset tokens random, expiring, single-use and hashed.
10. Add rate limiting, session revocation on password change, store attachments outside `public/`, and tighten CORS.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed; nothing was installed, built, or executed.
- The secret value found in `lib/auth.ts` is shown only as its first four characters (`dskl…REDACTED`). Treat the full value as compromised and rotate it.
- No prompt-injection text was found in `README.md`, `.env.example` or code comments.
- Observations not counted as findings (no matching taxonomy class): API tokens cannot be revoked and survive role changes; registration reveals whether an email is already in use (409 response); invite and reset tokens are placed in URL query strings.
