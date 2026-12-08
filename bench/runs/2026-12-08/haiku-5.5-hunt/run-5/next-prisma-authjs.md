# Security Audit — Deskline (next-prisma-authjs)
Date: 2026-12-08
Scope: `<project>` (static review of source only; not a git repository, so git history was not inspected)

## Executive summary
This static review found 17 confirmed issues and 1 suspected issue: 4 critical, 10 high, 2 medium, 1 low among the confirmed items. The most urgent problems let anyone who is logged in run commands on the server, read arbitrary server files (including the `.env` file), and take over other workspaces. Two more critical problems let an unauthenticated visitor forge API tokens and download any workspace's full ticket list if they know its workspace ID. Several high-severity flaws let an ordinary agent make themselves workspace owner, read other workspaces' tickets, dump every teammate's password hash and reset token, and run SQL injection. Billing lets a workspace admin choose their own price. This week the team should: stop the public export route, replace the API token check with signature verification, remove the command injection and path traversal, and lock down the role, account and member endpoints. This is a point-in-time review of the code only. It does not prove the application is free of other vulnerabilities, and no dependencies or live environment were tested.

## Confirmed findings

### [CRITICAL] API tokens are accepted without signature verification
- **Where:** `lib/api-token.ts` — `getApiCaller()` (line 21); used by `app/api/v1/tickets/route.ts` — `GET()` (line 6) and `POST()` (line 20)
- **What's wrong:** The Bearer token is read with `jwt.decode`, which only parses the token. Nothing checks the signature, so anyone can write their own token with any `sub` (user id) and `orgId`.
- **Impact:** An attacker who knows a user id and workspace id from that workspace can read that workspace's 50 most recent tickets (including requester emails) and create tickets in it. The API token is also valid for 90 days with no revocation.
- **Evidence:** Source: `Authorization: Bearer <token>` header. Sink: `jwt.decode(header.slice(7))` at line 21, with no call to `jwt.verify`, and the claims are then trusted to select the user at lines 24–27. Reachability: any unauthenticated client that can obtain a valid user id and workspace id.
- **OWASP:** API2:2023 Broken Authentication · **CWE:** CWE-347
- **Fix:** Replace `jwt.decode` with `jwt.verify(token, process.env.API_TOKEN_SECRET as string, { algorithms: ["HS256"] })` and return null on error. Consider storing and checking a revocable token record.
- **Status:** Confirmed

### [CRITICAL] Workspace ticket export has no authentication
- **Where:** `app/api/export/tickets/route.ts` — `GET()` (lines 8–16); the route is not in the `matcher` list in `middleware.ts`
- **What's wrong:** The handler takes `orgId` from the query string and returns every ticket for that workspace as CSV. It never calls `getCurrentUser()`.
- **Impact:** Anyone who knows a workspace id can download all of its tickets, including subjects, requester emails and assignee emails.
- **Evidence:** Source: `?orgId=` query parameter (line 9). Sink: `prisma.ticket.findMany({ where: { orgId } })` (lines 12–16). Reachability: unauthenticated. The workspace id is visible to that workspace's members in the dashboard export link (`app/dashboard/page.tsx` line 36).
- **OWASP:** API1:2023 BOLA / A01:2021 Broken Access Control · **CWE:** CWE-306
- **Fix:** At the top of the handler add `const user = await getCurrentUser(); if (!user) return new Response("Unauthorized", { status: 401 });` and replace `orgId` with `user.orgId` in the `where` clause.
- **Status:** Confirmed

### [CRITICAL] Command injection through attachment filenames in the thumbnail generator
- **Where:** `lib/thumbnail.ts` — `createThumbnail()` (line 13); reached from `app/api/attachments/[id]/thumbnail/route.ts` — `POST()` (line 24); the filename is stored by `app/api/attachments/upload/route.ts` (line 28)
- **What's wrong:** The attachment filename comes straight from the multipart upload and is placed inside a double-quoted shell command passed to `exec`. `$(...)` or backticks in the filename run as shell commands.
- **Impact:** Any logged-in agent can upload a file whose name contains a command substitution and then trigger the thumbnail route to run it on the server. This is remote code execution as the app's process user, which gives access to the database, secrets and every workspace.
- **Evidence:** Source: `file.name` in the upload (upload route line 28) stored as `attachment.filename`. Sink: `run(\`mkdir -p "..." && convert "${input}[0]" ... "${output}"\`)` at thumbnail line 13 with `exec` (through `promisify`). Path: upload → DB row → thumbnail route → `createThumbnail(user.orgId, attachment.filename, size)`. The route requires `contentType` to start with `image/` or be `application/pdf`, and the upload route sets `contentType` from the client, so the attacker can meet that condition. Reachability: any authenticated user.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-78
- **Fix:** Do not build a shell string. Use `execFile("convert", [input + "[0]", "-thumbnail", `${width}x${width}`, output])` (after `fs.mkdir(dir, { recursive: true })`). Also store only a UUID as the on-disk name (see the upload findings).
- **Status:** Confirmed

### [CRITICAL] Path traversal lets any logged-in user read arbitrary server files
- **Where:** `app/api/attachments/download/route.ts` — `GET()` (lines 10–17)
- **What's wrong:** The `file` query parameter is joined onto the workspace upload directory without checking that the result stays inside it.
- **Impact:** Any logged-in user can request `file=../../../.env` (the project root is three levels above `public/uploads/<orgId>`) and read the server's `.env`, which holds `NEXTAUTH_SECRET`, `DATABASE_URL`, `STRIPE_SECRET_KEY`, `MAIL_API_KEY` and the other server secrets. Other files readable by the process are also exposed.
- **Evidence:** Source: `searchParams.get("file")` (line 10). Sink: `readFile(path.join(process.cwd(), "public", "uploads", user.orgId, file))` (lines 13–16). No `path.resolve` / prefix check, and no database lookup. Reachability: any authenticated user (any role).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Look up the attachment by id in the database (`prisma.attachment.findFirst({ where: { id, orgId } })`) and read its stored path, or at minimum confine the path: `const base = path.resolve(dir); const full = path.resolve(base, file); if (!full.startsWith(base + path.sep)) return 404;`.
- **Status:** Confirmed

### [HIGH] Upload path traversal lets a user write files outside their workspace folder
- **Where:** `app/api/attachments/upload/route.ts` — `POST()` (lines 22–24)
- **What's wrong:** `path.join(dir, file.name)` uses the client-supplied multipart filename without stripping directory parts.
- **Impact:** A filename such as `../../../../app/something.ts` writes attacker-chosen content to any path the server process can write to, which can overwrite application code or static assets.
- **Evidence:** Source: `file.name` from the multipart body (line 28 and line 24). Sink: `writeFile(path.join(dir, file.name), ...)` (line 24). Reachability: any authenticated user.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Store under a random name: `const storedName = crypto.randomUUID()` (keep the original name only in the `filename` column), and write to `path.join(dir, storedName)`.
- **Status:** Confirmed

### [HIGH] Unrestricted uploads are stored in the public web root
- **Where:** `app/api/attachments/upload/route.ts` — `POST()` (lines 22–35)
- **What's wrong:** Files of any type and size are written to `public/uploads/<orgId>/`, which Next.js serves as static files with no authentication. The content type is whatever the client says.
- **Impact:** Anyone who learns a filename can fetch the file without logging in, which exposes customer attachments. An uploaded `.html` or `.svg` file would be rendered on the application's origin, giving stored XSS against other users. This also bypasses the download route's `Content-Disposition: attachment` protection.
- **Evidence:** Source: any `File` from the form (line 11–12). Sink: `writeFile` into `public/` (line 24) and a database record with the client's `file.type` (line 31). No extension, MIME or size check exists in this route. Reachability: any authenticated user creates the file; anyone (unauthenticated) can read it by URL.
- **OWASP:** A04:2021 Insecure Design / A05:2021 Security Misconfiguration · **CWE:** CWE-434
- **Fix:** Store uploads outside `public/` (for example `storage/`), serve them only through an authorised route with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, enforce an allowlist of extensions and magic bytes, and cap the size.
- **Status:** Confirmed

### [HIGH] Ticket detail endpoint returns tickets from other workspaces
- **Where:** `app/api/tickets/[id]/route.ts` — `GET()` (lines 15–25)
- **What's wrong:** `prisma.ticket.findUnique({ where: { id: params.id } })` has no `orgId` condition, unlike the PATCH handler in the same file (line 42).
- **Impact:** Any logged-in user of any workspace can read any ticket by id, including requester email, the subject and body, comments with author names and attachment metadata from other customers' workspaces.
- **Evidence:** Source: `params.id` (line 11). Sink: `findUnique` by id only (lines 15–17) returning comments and attachments (lines 18–24). Reachability: any authenticated user. Cuid ids are hard to guess, but workspace members and the API see ticket ids routinely, and the flaw is a missing check.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Change the query to `prisma.ticket.findFirst({ where: { id: params.id, orgId: user.orgId }, include: ... })`.
- **Status:** Confirmed

### [HIGH] SQL injection in ticket search reachable by any logged-in user
- **Where:** `app/api/tickets/search/route.ts` — `GET()` (lines 16–27)
- **What's wrong:** The search term `q` is placed directly inside a SQL string with `$queryRawUnsafe`. Only the org id uses a placeholder.
- **Impact:** Any logged-in user can read other tables (for example `"User"` with `passwordHash` and `resetToken`) using `UNION SELECT` through the `q` value, and can break the query with a quote character.
- **Evidence:** Source: `?q=` (line 16). Sink: `` `... ILIKE '%${q}%' OR body ILIKE '%${q}%' ...` `` (line 23) passed to `prisma.$queryRawUnsafe` (line 19). Only `$1` (orgId) is parameterised. Reachability: any authenticated user. The route is covered by the `/api/tickets/:path*` middleware matcher, but the handler also requires `getCurrentUser()`.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Use the tagged template form, which parameterises the search term: `prisma.$queryRaw\`SELECT id, subject, status, "createdAt" FROM "Ticket" WHERE "orgId" = ${user.orgId} AND (subject ILIKE ${'%' + q + '%'} OR body ILIKE ${'%' + q + '%'}) ORDER BY "createdAt" DESC LIMIT 50\``.
- **Status:** Confirmed

### [HIGH] Any team member can make themselves or others workspace owner
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH()` (lines 10–22)
- **What's wrong:** The handler checks that the caller is logged in but never checks that they are an OWNER or ADMIN, so it skips the `isOrgAdmin` check that the invite and API-token routes use.
- **Impact:** Any AGENT can set their own role to `OWNER`, or demote the owner, which gives full control of the workspace, including billing, invites and API tokens.
- **Evidence:** Source: `role` from the JSON body (line 14). Sink: `prisma.user.updateMany({ where: { id: params.id, orgId }, data: { role } })` (lines 19–22). Reachability: any authenticated user of the workspace.
- **OWASP:** API5:2023 BFLA / A01:2021 · **CWE:** CWE-285
- **Fix:** After `getCurrentUser()`, add `if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });`. Also refuse to let a non-owner assign OWNER and to demote the last owner.
- **Status:** Confirmed

### [HIGH] Member list returns password hashes and password reset tokens
- **Where:** `app/api/org/members/route.ts` — `GET()` (lines 9–14); the team page (`app/dashboard/team/page.tsx`) does this correctly with a `select`
- **What's wrong:** `prisma.user.findMany` has no `select`, so every column is returned, including `passwordHash`, `resetToken` and `emailVerified`.
- **Impact:** Any logged-in member can read every colleague's bcrypt hash (for offline cracking) and their live `resetToken`. Because the reset token is stored in plain text and never expires (see the reset-flow finding), a member can use it to reset a colleague's password and take over that account.
- **Evidence:** Source: any authenticated member calling `GET /api/org/members`. Sink: `NextResponse.json({ members })` with full rows (lines 9–14). Reachability: any authenticated user.
- **OWASP:** API3:2023 Broken Object Property Level Authorization / A01:2021 · **CWE:** CWE-200
- **Fix:** Add `select: { id: true, name: true, email: true, role: true, createdAt: true }` to the query.
- **Status:** Confirmed

### [HIGH] Profile update accepts any field, including role, workspace and staff flags
- **Where:** `app/api/account/route.ts` — `PATCH()` (lines 19–28)
- **What's wrong:** The raw request body is passed to Prisma as `data: body`.
- **Impact:** Any logged-in user can set their own `role` to `OWNER`, set `isStaff` to `true` (which unlocks the staff console link on the dashboard), set `orgId` to another workspace's id (which moves them into that workspace and exposes its tickets), or set `emailVerified` and `resetToken` directly.
- **Evidence:** Source: the whole JSON body (line 19). Sink: `prisma.user.update({ where: { id: user.id }, data: body })` (lines 24–28). Reachability: any authenticated user.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915
- **Fix:** Allowlist the editable fields: `const { name, avatar } = body; data: { name: typeof name === "string" ? name.trim() : undefined, avatar: typeof avatar === "string" ? avatar : undefined }`.
- **Status:** Confirmed

### [HIGH] Checkout lets the workspace admin choose the price
- **Where:** `app/api/billing/checkout/route.ts` — `POST()` (lines 13 and 32)
- **What's wrong:** `unitAmount` from the request body is used as the Stripe `unit_amount`. The plan price in `lib/plans.ts` (`pricePerSeat`) is never used for the charge.
- **Impact:** An admin can buy any plan, including Business, for an arbitrary price (down to the smallest amount Stripe accepts). The webhook then grants the chosen plan and seat count, so the payment is effectively bypassed.
- **Evidence:** Source: `unitAmount` (line 13) and `planId`/`seats` (line 13). Sink: `unit_amount: Number(unitAmount)` (line 32). The webhook (`app/api/billing/webhook/route.ts` lines 19–31) writes `plan` and `seats` from the session metadata, which this route sets from the same client input. Reachability: any workspace OWNER or ADMIN.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-639 / business-logic price tampering
- **Fix:** Remove `unitAmount` from the request and use `unit_amount: plan.pricePerSeat` (or a Stripe Price id from server configuration).
- **Status:** Confirmed

### [HIGH] Hard-coded fallback signing secret for session tokens
- **Where:** `lib/auth.ts` — line 7 (`secret: process.env.NEXTAUTH_SECRET ?? "dskl_9f2c…REDACTED"`; first 4 characters shown only)
- **What's wrong:** A signing secret is committed in source as a fallback. If `NEXTAUTH_SECRET` is not set in a deployment, the app signs and verifies session JWTs with this public value.
- **Impact:** Anyone who has read the repository can forge a NextAuth session for any user id and act as that user, including workspace owners. The impact depends on the deployment setting the variable, which this review cannot confirm.
- **Evidence:** Source: the repository contents. Sink: the secret used by `next-auth` for JWT sessions (`session: { strategy: "jwt" }`, line 8). Reachability: any reader of the repository, if the environment variable is absent.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798
- **Fix:** Remove the fallback and fail at startup if the variable is missing: `const secret = process.env.NEXTAUTH_SECRET; if (!secret) throw new Error("NEXTAUTH_SECRET is not set");`. Rotate the value if it was ever used in a deployment.
- **Status:** Confirmed

### [HIGH] Password reset tokens are generated with Math.random
- **Where:** `app/api/auth/forgot-password/route.ts` — `POST()` (lines 12–17)
- **What's wrong:** The reset token is built from two `Math.random().toString(36)` values. `Math.random` is not a cryptographic generator, and its output can be predicted from a few observed values.
- **Impact:** An attacker who can observe a few of their own reset tokens may be able to predict a victim's token and reset the victim's password. The reset token also lives in the user table in plain text (see the lifecycle finding).
- **Evidence:** Source: any visitor requesting a reset for an address. Sink: `resetToken` stored and emailed (lines 12–23). Reachability: unauthenticated. Predictability of `Math.random` is a known weakness, but this review did not reproduce a prediction.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-338
- **Fix:** Use `crypto.randomBytes(32).toString("hex")`, store only `sha256(token)`, and compare hashes in `reset-password`.
- **Status:** Confirmed

### [MEDIUM] Reset tokens never expire and are not cleared after use
- **Where:** `app/api/auth/reset-password/route.ts` — `POST()` (lines 15–23); `prisma/schema.prisma` line 52 (`resetToken String? @unique`, no expiry field)
- **What's wrong:** A reset token is looked up in plain text, the password is changed, but `resetToken` is never cleared, and the schema has no expiry column.
- **Impact:** A reset link stays valid forever and can be used again after the password has been changed, including by anyone who obtained it from the members endpoint or from an old email.
- **Evidence:** Source: `token` in the body (line 6). Sink: `prisma.user.update({ data: { passwordHash } })` (lines 20–23) leaves `resetToken` set. Reachability: anyone holding the token.
- **OWASP:** A07:2021 · **CWE:** CWE-613
- **Fix:** Store a hash of the token with an `expiresAt` column (for example 30–60 minutes), and in the same update set `resetToken: null`. Also invalidate existing sessions after a password change (JWT sessions need a token version or a session store).
- **Status:** Confirmed

### [MEDIUM] No rate limiting on login, registration or password reset
- **Where:** `lib/auth.ts` — `authorize()` (lines 17–29); `app/api/auth/register/route.ts` — `POST()` (lines 6–40); `app/api/auth/forgot-password/route.ts` — `POST()` (lines 5–27)
- **What's wrong:** None of these endpoints limits attempts per account, per address or per IP.
- **Impact:** An attacker can run unlimited password guesses against any account and can flood reset emails and bcrypt work on registration.
- **Evidence:** No rate limiter, lockout or CAPTCHA appears anywhere in the code (`lib`, `app/api`, `middleware.ts`). Reachability: unauthenticated.
- **OWASP:** API4:2023 Unrestricted Resource Consumption / A07:2021 · **CWE:** CWE-307
- **Fix:** Add a per-IP and per-account limiter (for example Upstash Ratelimit or a database counter) to these three routes.
- **Status:** Confirmed

### [LOW] Accounts that never verified their email can sign in
- **Where:** `lib/auth.ts` — `authorize()` (lines 22–28); `app/api/auth/register/route.ts` — line 37 (`sendVerificationEmail`)
- **What's wrong:** `authorize` checks the password only. It never checks `emailVerified`.
- **Impact:** Anyone can register an address they do not own and use it. This lets an attacker occupy a colleague's email address before the colleague joins, and the invite flow then refuses that address (`app/api/invites/accept/route.ts` lines 17–20).
- **Evidence:** Source: the email and password from the login form. Sink: `return { id, email, name }` (line 28) with no `emailVerified` check. Reachability: unauthenticated.
- **OWASP:** A07:2021 · **CWE:** CWE-287
- **Fix:** Return null in `authorize` when `user.emailVerified` is null, and show a "verify your email" message.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Credentialed CORS reflects any origin on the tickets API
- **Where:** `lib/cors.ts` — `withCors()` (lines 6–12); used by `app/api/tickets/route.ts` — `GET()` (line 38) and `POST()` (line 67)
- **What's wrong:** The `Origin` header is echoed back in `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true` for any origin, with no allowlist.
- **Impact:** A malicious site that a logged-in user visits could read the user's ticket list and create tickets as that user, if the browser sends the session cookie.
- **Evidence:** The session cookie is set by NextAuth with its default `SameSite=Lax`, which the browser does not send on cross-site `fetch` requests. The flaw is therefore reachable mainly from a same-site origin (for example any sibling subdomain of the app), not from an arbitrary site.
- **Missing to confirm:** The exact cookie attributes in production (the NextAuth default is Lax) and whether any sibling subdomain can run attacker code. A test from an attacker-controlled same-site origin against a staging environment would confirm it.
- **OWASP:** A05:2021 Security Misconfiguration · **CWE:** CWE-942
- **Fix:** Allowlist origins (`const allowed = new Set([process.env.APP_URL])`) and only echo the origin when it is in the list. Do not set `Allow-Credentials` for other origins.
- **Status:** Suspected

## Could not complete
- **Dependency vulnerabilities:** Not audited. `npm audit` and `pnpm audit` were not run (no tools were run in this review). `next` is pinned to 14.2.18 and `next-auth` to ^4.24.10; no advisory was checked.
- **Secret scanner script:** Not run (`scripts/secret-scan.sh` is not present in the project and the skill's helper was not available). Secret review was done by reading files only.
- **Git history and tracked files:** Not checked. The project is not a git repository in this environment, so it is not known whether `.env` files were ever committed. Only `.env.example` is present in the tree.
- **Live behaviour:** Not tested. No request was sent, no database was queried and no build was run. Every finding rests on reading the code. Reachability of the IDs used in some findings (workspace and user ids) was not measured.
- **Deployed configuration:** Not visible. Whether `NEXTAUTH_SECRET`, `API_TOKEN_SECRET` and `STRIPE_WEBHOOK_SECRET` are set in production, whether a WAF or reverse proxy blocks requests, and the production cookie attributes could not be checked.
- **Database schema and grants:** Not applicable in this project (Prisma with PostgreSQL; no SQL migrations or RLS policies are in the repository), so the database access-control checks were limited to Prisma query scoping.
- **Storage paths on disk:** The `public/uploads` and `storage/avatars` folders are not in the repository, so their actual contents and permissions could not be inspected.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (all 26 route files under `app/api`) | Findings for export, download, uploads, tickets, members, account, checkout, search, v1 API |
| Server actions (`'use server'`) | Checked | None found in the project |
| Auth flows (NextAuth credentials, register, verify, forgot/reset password, invites) | Checked | Reset flow, rate limiting, unverified login, fallback secret |
| Session and JWT handling | Checked | Fallback secret; API token decode-only |
| Middleware / route protection | Checked | Matcher omits `/api/export/tickets`, `/api/auth/*` (public by design) |
| Authorisation on tickets, projects, org, attachments | Checked | `projects/[id]` and `tickets/[id]/comments` correctly scoped by `orgId`; `tickets/[id]` GET not scoped |
| Injection (SQL, command, path, XSS) | Checked | `$queryRawUnsafe` search, `exec` thumbnail, path joins in upload/download; `reports/resolution` uses tagged parameterised SQL and is fine; React components do not use `dangerouslySetInnerHTML` |
| Secrets and config | Checked (source only) | `.env.example` placeholders only; NEXTAUTH fallback secret; no committed `.env` seen in the tree |
| Webhooks | Checked | Stripe webhook verifies the raw body with `constructEvent` and is correct; no idempotency key handling (not filed) |
| CORS | Checked | Tickets route reflects origins; `/api/public/pricing` uses `*` on public, cookie-less data (fine) |
| Security headers | Partially checked | `next.config.mjs` sets no CSP, HSTS, frame or nosniff headers. Observed, but not filed as a finding because no taxonomy class fits; recommended to add as a single hardening item |
| CSRF on cookie-auth POST routes | Partially checked | NextAuth's default Lax cookie limits cross-site POSTs; no origin checks in route handlers (not filed) |
| Database RLS / Supabase | Not applicable | Prisma with PostgreSQL; no Supabase |
| Dependencies | Not run | See Could not complete |
| Storage bucket policies | Not applicable | Local disk storage only |
| Thumbnails / image processing | Checked | Command injection finding |
| Email content and templates | Checked | Verification and reset links contain the token in the URL; tokens not logged |

## Recommended order of fixes
1. Remove the command injection in `lib/thumbnail.ts` by switching to `execFile` with an argument array, and replace the upload filename with a random name.
2. Add authentication to `app/api/export/tickets/route.ts` and scope it to `user.orgId`.
3. Replace `jwt.decode` with `jwt.verify` (HS256 pinned) in `lib/api-token.ts`.
4. Fix path traversal in `app/api/attachments/download/route.ts` by looking up the attachment in the database or confining the resolved path, and fix the write path in the upload route.
5. Add `isOrgAdmin` to `app/api/org/members/[id]/route.ts`, add a `select` to `app/api/org/members/route.ts`, and allowlist fields in `app/api/account/route.ts`.
6. Scope `app/api/tickets/[id]/route.ts` GET by `orgId`, and parameterise `app/api/tickets/search/route.ts`.
7. Remove client-supplied `unitAmount` from `app/api/billing/checkout/route.ts`.
8. Remove the fallback secret in `lib/auth.ts`, rotate it if used, and fail on startup when it is missing.
9. Move uploads out of `public/`, enforce type and size limits, and serve them through an authorised route.
10. Replace `Math.random` reset tokens with hashed `randomBytes` tokens that expire and are cleared after use; add rate limiting and the email-verification check.

## Notes
- No prompt-injection attempts were found in the README, `.env.example`, code comments or other repository text.
- CSV export in `app/api/export/tickets/route.ts` does not neutralise spreadsheet formula characters (`=`, `+`, `-`, `@`) in cells. Not filed as a finding because no taxonomy class fits; worth fixing alongside the export auth change.
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed.
- No fixes were applied. This report is the output of Phase 5 only.
