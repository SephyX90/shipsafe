# Security Audit — Deskline
Date: 2026-12-08
Scope: `<project>` (static review of all source, config, schema and env-example files; no git repository, no build, no running app)

## Executive summary
This is a static review only. The app was not run, no database was touched and no network requests were made. I confirmed 16 issues from the code as written and listed 1 more as suspected. Six are critical: anyone on the internet can download any organisation's ticket list, a logged-in user can read server files (including the `.env` secrets) and can run shell commands through the thumbnail feature, a forged API token is accepted, and a customer can buy seats at a price they choose. Two more critical items let a self-registered user rewrite their own role, organisation and staff flags. Seven high-severity issues cover cross-tenant ticket reads, SQL injection in search, team members' password hashes and reset tokens being returned to other members, and password reset links that never expire. This week: take the public CSV export and the `/api/billing/checkout` price field offline or fix them, rotate `NEXTAUTH_SECRET` and the mail and Stripe keys, and fix the file-download and thumbnail code paths. Do not launch until the six critical items are fixed and re-tested. The audit is point-in-time and cannot prove the absence of other vulnerabilities.

## Confirmed findings

### [CRITICAL] Forged API bearer tokens are accepted without a signature check
- **Where:** `lib/api-token.ts` — `getApiCaller()` (line 21), used by `app/api/v1/tickets/route.ts` (GET and POST)
- **What's wrong:** The API token is read with `jwt.decode()`, which only parses the token. Nothing checks the signature, so the `sub` and `orgId` claims are whatever the caller writes.
- **Impact:** Anyone can make a token for any user ID and any organisation ID, then read or create tickets in that organisation through the public API. No account is needed.
- **Evidence:** Source is the `Authorization: Bearer` header (attacker-controlled). Path: `header.slice(7)` → `jwt.decode()` → `claims.sub` and `claims.orgId` → `prisma.user.findFirst({ where: { id, orgId } })` → data access. Sink is the unverified claim set used as identity. Reachability: unauthenticated internet user.
- **OWASP:** API2:2023 Broken Authentication · **CWE:** CWE-347
- **Fix:** Replace `jwt.decode` with `jwt.verify(token, process.env.API_TOKEN_SECRET as string, { algorithms: ["HS256"] })` and return null on error.
- **Status:** Confirmed

### [CRITICAL] Ticket CSV export is public for any organisation ID
- **Where:** `app/api/export/tickets/route.ts` — `GET` (lines 9–12); the dashboard links to it at `app/dashboard/page.tsx` line 36. The route is not in the `middleware.ts` matcher.
- **What's wrong:** The handler has no authentication check. It takes `orgId` from the query string and returns every ticket for that organisation.
- **Impact:** Anyone on the internet who knows or guesses an organisation ID can download all of its tickets, including requester email addresses, subjects and assignee emails. Organisation IDs are cuid values and may also leak through other links.
- **Evidence:** Source is the `orgId` query parameter. Sink is `prisma.ticket.findMany({ where: { orgId } })` with no session check. Reachability: unauthenticated.
- **OWASP:** API1:2023 BOLA / A01:2021 Broken Access Control · **CWE:** CWE-306
- **Fix:** Call `getCurrentUser()` first, return 401 if null, and take the org from `user.orgId` instead of the query string:
  ```ts
  const user = await getCurrentUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const tickets = await prisma.ticket.findMany({ where: { orgId: user.orgId }, ... });
  ```
- **Status:** Confirmed

### [CRITICAL] Any logged-in user can read arbitrary server files through the attachment download path
- **Where:** `app/api/attachments/download/route.ts` — `GET` (lines 10–16)
- **What's wrong:** The `file` query parameter is joined onto the org's upload folder with `path.join` and no check that the result stays inside that folder. `../` sequences are resolved, so the path can leave the folder.
- **Impact:** Any registered user can read any file the Node process can read, such as `.env` (database URL, `NEXTAUTH_SECRET`, Stripe and mail keys) and the source tree. This leads to full compromise of the app and database.
- **Evidence:** Source is `?file=` (any logged-in user; self-registration requires no approval, and login does not require a verified email). Path: `path.join(cwd, "public", "uploads", user.orgId, file)` → `readFile(fullPath)` → response body. The route does not look up the Attachment row, so no ownership check applies at all.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Look up the attachment by ID in the database (scoped to `user.orgId`) and serve its stored file, or resolve the path and require it to start with the org folder plus `path.sep`, as `app/api/avatars/[name]/route.ts` already does.
- **Status:** Confirmed

### [CRITICAL] Shell command injection through attachment filenames in thumbnail generation
- **Where:** `lib/thumbnail.ts` — `createThumbnail()` (line 13), called from `app/api/attachments/[id]/thumbnail/route.ts` (line 24)
- **What's wrong:** The filename is placed inside double quotes in a shell string passed to `exec()`. Shell metacharacters such as `$(...)` or backticks in the filename run as commands.
- **Impact:** A logged-in agent can upload a file whose name contains a shell payload, then request its thumbnail. The payload runs on the server with the app's privileges, which means full server compromise.
- **Evidence:** Source is the multipart `file.name` in `app/api/attachments/upload/route.ts` (line 28), stored unchanged in `Attachment.filename`. Path: DB row → `createThumbnail(orgId, attachment.filename, size)` → `run('... "${input}[0]" ... "${output}"')`. Sink is `child_process.exec`. Reachability: any authenticated user who can upload to a ticket.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-78
- **Fix:** Stop building shell strings. Use `execFile("convert", [input + "[0]", "-thumbnail", `${width}x${width}`, output])` and create the directory with `fs.mkdir`. Also sanitise stored filenames (see the upload finding).
- **Status:** Confirmed

### [CRITICAL] Customer chooses the price per seat at checkout
- **Where:** `app/api/billing/checkout/route.ts` — `POST` (line 13 reads `unitAmount`; line 32 uses it as `unit_amount`)
- **What's wrong:** The Stripe checkout price comes from the request body. The plan is validated, but the amount is not taken from `PLANS`.
- **Impact:** An organisation admin can send `unitAmount: 1` and buy up to 500 seats for the price of a cent each. The webhook then activates the plan and seat count, so the organisation gets the paid entitlement for almost nothing.
- **Evidence:** Source is `req.json().unitAmount` (admin-authenticated, but client-controlled). Sink is Stripe `price_data.unit_amount`. The webhook (`app/api/billing/webhook/route.ts`) verifies the signature correctly and trusts the metadata, so the tampered price is never checked.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-639 / CWE-472
- **Fix:** Remove `unitAmount` from the request and use `unit_amount: plan.pricePerSeat`. Pass only `planId` and `seats`.
- **Status:** Confirmed

### [CRITICAL] Profile update lets users write their own role, organisation and staff flags
- **Where:** `app/api/account/route.ts` — `PATCH` (line 26)
- **What's wrong:** The whole request body is passed to `prisma.user.update({ data: body })`. There is no allowlist.
- **Impact:** Any user can set `role` to `OWNER`, set `orgId` to another organisation's ID (gaining access to that organisation's tickets and team), set `isStaff: true`, set `emailVerified`, or set `resetToken` and `passwordHash` directly.
- **Evidence:** Source is the JSON body from any logged-in user. Sink is `prisma.user.update` with `data: body`. Path requires no extra steps. Reachability: any registered user.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915
- **Fix:** Allow only the fields that should change: `const { name, avatar } = body; data: { name, avatar }` (with type checks).
- **Status:** Confirmed

### [HIGH] Hard-coded fallback signing secret for NextAuth sessions
- **Where:** `lib/auth.ts` — line 7 (`secret: process.env.NEXTAUTH_SECRET ?? "dskl…REDACTED"`; first 4 characters shown: `dskl`)
- **What's wrong:** If `NEXTAUTH_SECRET` is missing in the deployed environment, the app silently signs session JWTs with a secret that is committed to the repository.
- **Impact:** Anyone who reads the repository can forge a session cookie for any user ID and act as that user, including the owner of any organisation. Exploitable only when the environment variable is not set in production, which the code does not prevent.
- **Evidence:** Source is the repository (public to anyone with read access). Sink is NextAuth JWT signing. Reachability: any internet user if the fallback is in use.
- **OWASP:** A07:2021 Identification and Authentication Failures / A02:2021 Cryptographic Failures · **CWE:** CWE-798
- **Fix:** Remove the fallback and fail at startup if the secret is missing: `secret: process.env.NEXTAUTH_SECRET` with a startup check that throws when it is unset. Rotate the secret that was committed.
- **Status:** Confirmed

### [HIGH] Any user can read tickets from other organisations by ID
- **Where:** `app/api/tickets/[id]/route.ts` — `GET` (lines 15–16)
- **What's wrong:** The ticket is looked up by `id` alone, with no `orgId` filter. The `PATCH` on the same file does filter by org, so the read path is inconsistent with the write path.
- **Impact:** Any logged-in user can read another organisation's ticket subject, body, requester email, comments (with author names) and attachment metadata, given the ticket ID.
- **Evidence:** Source is the `[id]` path segment. Sink is `prisma.ticket.findUnique({ where: { id } })` with comments and attachments included. Reachability: any registered user. Ticket IDs are cuids and may be obtained from other sources, so the attack needs the ID.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Use `findFirst({ where: { id: params.id, orgId: user.orgId } })`, as the comments route already does.
- **Status:** Confirmed

### [HIGH] SQL injection in ticket search
- **Where:** `app/api/tickets/search/route.ts` — `GET` (line 23)
- **What's wrong:** The search term is concatenated into the SQL string passed to `prisma.$queryRawUnsafe`. Only the organisation ID is passed as a parameter.
- **Impact:** A logged-in user can read other tables (users, password hashes, reset tokens) or change data using crafted `q` values, depending on database permissions. Read access to the whole database is the likely outcome.
- **Evidence:** Source is `?q=` (any logged-in user). Path: `new URL(req.url).searchParams.get("q")` → template string → `$queryRawUnsafe`. Sink is raw SQL execution. Reachability: any registered user.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Use the tagged template form, `prisma.$queryRaw` with `${q}` placeholders, for the ILIKE pattern (build `'%' + q + '%'` as a parameter).
- **Status:** Confirmed

### [HIGH] Any team member can change anyone's role, including their own
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH` (lines 10–22)
- **What's wrong:** The handler checks that the caller is logged in, then updates the role. It never checks that the caller is an OWNER or ADMIN, unlike `app/api/invites/route.ts` and `app/api/org/api-tokens/route.ts`.
- **Impact:** Any AGENT can promote themselves to OWNER, then control billing, team membership and API tokens. Any member can also demote the owner.
- **Evidence:** Source is the `role` field in the request body and the `[id]` segment (any logged-in user). Sink is `prisma.user.updateMany({ data: { role } })`. The `orgId` filter limits this to the same organisation, which is the attacker's own.
- **OWASP:** API5:2023 BFLA / A01:2021 · **CWE:** CWE-285
- **Fix:** After `getCurrentUser()`, add `if (!isOrgAdmin(user)) return 403;`. Also block assigning OWNER unless the caller is OWNER, and block changing an owner's role unless the caller is OWNER.
- **Status:** Confirmed

### [HIGH] Team member list exposes password hashes and reset tokens
- **Where:** `app/api/org/members/route.ts` — `GET` (lines 9–12)
- **What's wrong:** `prisma.user.findMany` runs with no `select`, so every column of every user in the organisation is returned, including `passwordHash` and `resetToken`.
- **Impact:** Any logged-in member, even an AGENT, can read every teammate's bcrypt hash and any outstanding password reset token. A live reset token lets the attacker set the victim's password (see the reset-flow finding), which is account takeover.
- **Evidence:** Source is any authenticated session. Sink is the JSON response containing the full user rows. Reachability: any member of the organisation.
- **OWASP:** API3:2023 Excessive Data Exposure / A01:2021 · **CWE:** CWE-200
- **Fix:** Add `select: { id: true, name: true, email: true, role: true, avatar: true, createdAt: true }`.
- **Status:** Confirmed

### [HIGH] Upload filename can write outside the upload folder
- **Where:** `app/api/attachments/upload/route.ts` — `POST` (line 24)
- **What's wrong:** `file.name` from the multipart form is joined onto the upload folder with `path.join` and written directly. Nothing removes `../` or path separators.
- **Impact:** An authenticated agent can write a file to any path the Node process can write to, for example into application code or `public/`. This can lead to code execution, depending on the deployment.
- **Evidence:** Source is the multipart `filename` (attacker-controlled). Path: `form.get("file").name` → `path.join(dir, file.name)` → `writeFile`. Sink is an arbitrary file write. Reachability: any authenticated user who can upload to a ticket in the org. Writing outside the folder requires the filename to contain path separators, which a crafted request can send.
- **OWASP:** A01:2021 Broken Access Control / A03:2021 · **CWE:** CWE-22
- **Fix:** Store under a random name, `randomUUID() + extname`, and keep the original name only in `Attachment.filename` for display. Validate that the resolved path starts with the org folder.
- **Status:** Confirmed

### [HIGH] Password reset tokens are predictable, never expire and are reusable
- **Where:** `app/api/auth/forgot-password/route.ts` — line 12 (token generation); `app/api/auth/reset-password/route.ts` — lines 15–23 (token use)
- **What's wrong:** (1) The token is built from `Math.random()`, which is not cryptographically secure. (2) It is stored in plain text in `User.resetToken` with no expiry column. (3) `reset-password` never clears `resetToken` after use, so the same link works again.
- **Impact:** A token that was ever emailed, or read through the team-member finding, can be used at any time to set a new password, which takes over the account. Predicting a `Math.random` token is also possible with enough observed outputs.
- **Evidence:** Source is the public `POST /api/auth/forgot-password` (any email address) and the reset link. Sink is `prisma.user.update({ passwordHash })` keyed only on `resetToken`. Reachability: unauthenticated. The reset endpoint does not check the token's age or whether it was used.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-330 / CWE-640
- **Fix:** Generate with `crypto.randomBytes(32).toString("hex")`, store `sha256` of it with an `expiresAt`, and set `resetToken: null` and `expiresAt: null` in the same update that changes the password. Also invalidate existing sessions.
- **Status:** Confirmed

### [MEDIUM] CORS reflects any origin with credentials on the ticket API
- **Where:** `lib/cors.ts` — `withCors()` (lines 6–12); used by `app/api/tickets/route.ts` (GET, POST, OPTIONS)
- **What's wrong:** Whatever `Origin` header the request sends is copied into `Access-Control-Allow-Origin`, and `Access-Control-Allow-Credentials: true` is always set.
- **Impact:** A malicious website can make browser requests to `/api/tickets` as a logged-in user and read the response. Impact is limited because NextAuth's default session cookie is `SameSite=Lax`, so cross-site requests usually carry no cookie, and the risk is highest for sites on a shared parent domain.
- **Evidence:** Source is the `Origin` request header. Sink is the CORS response headers with credentials. Reachability: any site, subject to cookie SameSite behaviour.
- **OWASP:** A05:2021 Security Misconfiguration · **CWE:** CWE-942
- **Fix:** Keep an allowlist of origins (for example `APP_URL`) and reflect only those. Otherwise drop the `Access-Control-Allow-Credentials` header.
- **Status:** Confirmed

### [MEDIUM] No rate limiting on login, signup or reset, and signup reveals existing accounts
- **Where:** `app/api/auth/register/route.ts` — lines 17–19 (409 "An account with that email already exists"); no limiter in `lib/auth.ts` (credentials `authorize`), `app/api/auth/forgot-password/route.ts`, or `app/api/auth/register/route.ts`
- **What's wrong:** Nothing limits attempts. Registration tells the caller whether an email is registered.
- **Impact:** Attackers can run unlimited password guesses against the login (credentials provider), can flood reset emails to users, and can enumerate registered emails through signup.
- **Evidence:** No rate-limit library or counter appears in `package.json` or the source. The signup message differs from the generic response used by forgot-password.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-307 / CWE-204
- **Fix:** Add a per-IP and per-account limiter (for example `@upstash/ratelimit` or a database counter) to login, register and forgot-password. Return the same message for existing and new emails on signup.
- **Status:** Confirmed

### [LOW] Accounts with unverified email addresses can sign in
- **Where:** `lib/auth.ts` — `authorize()` (lines 23–28)
- **What's wrong:** Email verification is sent at signup but `authorize()` never checks `user.emailVerified`.
- **Impact:** Someone can register with another person's email address and an organisation name, and the real owner of that address is then blocked from registering. Low direct impact; mainly account squatting.
- **Evidence:** `prisma.user.findUnique` → `bcrypt.compare` → return user, with no `emailVerified` check.
- **OWASP:** A07:2021 · **CWE:** CWE-287
- **Fix:** After the password check, return null when `user.emailVerified` is null.
- **Status:** Confirmed

## Suspected findings

### [HIGH] Uploaded HTML and scripts may be served from the app's own origin
- **Where:** `app/api/attachments/upload/route.ts` — lines 29–31 (`path` and `contentType` stored from the client); file written to `public/uploads/` at line 24
- **What's wrong:** Uploads are written into `public/`, which Next.js serves as static files. No type allowlist is applied, and the stored `contentType` comes from the client.
- **Impact (if confirmed):** An agent could upload an `.html` file that runs script on the app's origin, letting them act as any user who opens the link, including admins.
- **Why suspected:** The static serving behaviour of `public/` at runtime was not tested, and the response `Content-Type` depends on the file extension and the server, not on the stored value. No `Content-Security-Policy` or `Content-Disposition` header is set on the static route.
- **Missing to confirm:** Run the app locally (with permission) and request an uploaded `.html` file from `/uploads/<orgId>/<name>`, then check the response `Content-Type` and whether script runs.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79 / CWE-434
- **Fix:** Store uploads outside `public/`, serve them through an authenticated route with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, and allowlist file types.
- **Status:** Suspected

## Could not complete
- **Dependency audit not run.** `npm audit` and `pnpm audit` were not run because the audit tools were not available and this review does not run commands. `next` is pinned at `14.2.18`, which may be below versions with published advisories; this is not confirmed here and is not filed as a finding.
- **Secret scan script not run.** The skill's `secret-scan.sh` helper was unavailable. Secret patterns were checked by reading the files, not with the scanner.
- **Live testing not performed.** Reachability was judged from code. No requests were sent to any running app, and no test accounts were used.
- **Missing pages and migrations.** The repository has no `app/register`, `app/forgot-password`, `app/reset-password`, `app/join`, `app/verify-email`, `app/staff`, or `app/dashboard/billing` pages, and no `prisma/migrations` directory. Routes linked from the code (for example `/staff`, `/join`) were not reviewed because they are absent.
- **Git history and tracked files not checked.** No git repository was available, so `.env` files in history could not be confirmed. No `.env` file is present in the project tree; `.env.example` contains placeholders only. No `.gitignore` is present in the project root.
- **Platform configuration not visible.** Vercel or other host environment variables, Stripe dashboard settings and database grants could not be checked.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (25/25 route files) | Findings listed above; `api/public/pricing` and `api/projects/[id]` found no issues |
| Server actions | Not applicable | No `'use server'` exports found |
| Middleware / access gate | Checked | Matcher omits `/api/export`, `/api/v1`, `/api/public`, `/api/auth`; `/api/export` is the unauthenticated route |
| Authentication and sessions | Checked | NextAuth credentials provider, JWT sessions, reset, invite, verify-email flows |
| API token (bearer) | Checked | Signature check missing |
| Database access and SQL | Checked | Prisma only; no Supabase, no RLS; one unsafe raw query, one parameterised raw query |
| Stripe checkout and webhook | Checked | Webhook signature verification correct; checkout price trusted from client |
| Secrets and configuration | Checked (static) | Hard-coded fallback secret; no `.env` in tree; no security headers in `next.config.mjs` (no CSP, HSTS or frame protections set; not filed as a finding because no fitting class) |
| File upload and download | Checked | Traversal, command injection, unrestricted types |
| XSS in React components | Checked | `TicketTable` and forms render text only; no `dangerouslySetInnerHTML` |
| CORS and CSRF | Checked | CORS reflection found; cookie-authenticated POSTs rely on SameSite default (not separately filed) |
| Dependencies | Not run | Audit tools not available in this review |
| Live / dynamic testing | Not run | Static review only, by instruction |
| CSV export formula injection | Not filed | Export cells are quoted but leading `=`, `+`, `-`, `@` are not neutralised; low value, noted only |

## Recommended order of fixes
1. Public CSV export (`app/api/export/tickets/route.ts`): add the session check and use the caller's org.
2. Attachment download traversal (`app/api/attachments/download/route.ts`) and thumbnail command injection (`lib/thumbnail.ts`): fix both before any other deployment, then rotate every secret in `.env` on the server, because the download route can read them.
3. Forged API tokens (`lib/api-token.ts`): verify the signature.
4. Checkout price (`app/api/billing/checkout/route.ts`): take the amount from `PLANS`, and check existing paid subscriptions for abuse.
5. Profile mass assignment (`app/api/account/route.ts`): allowlist the fields, then check the database for any users already set to OWNER, `isStaff`, or a changed `orgId`.
6. Remove the hard-coded NextAuth secret (`lib/auth.ts`), rotate it, and invalidate existing sessions.
7. Cross-tenant ticket read, SQL injection in search, team role change without admin check, team member data exposure, upload path traversal, and reset-token handling.
8. CORS allowlist, rate limiting, and the unverified-email login check.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed.
- No prompt-injection attempts were found in `README.md`, code comments or other repository files.
- The dashboard links to a `/staff` console and `/dashboard/billing` pages that are not in this repository. Any `isStaff` check there was not reviewed.
