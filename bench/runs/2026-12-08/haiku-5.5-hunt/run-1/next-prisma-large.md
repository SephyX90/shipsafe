# Security Audit — Cadence (next-prisma-large)
Date: 2026-12-08
Scope: `<project>` (static review of app/, lib/, components/, prisma/, middleware.ts, next.config.mjs, docs/, README.md, .env.example, package.json). No commit hash available (no git metadata in the project).

## Executive summary
This is a static, read-only review. It found 20 confirmed issues (2 critical, 15 high, 3 medium) and 1 suspected issue. The two critical issues are: anyone can take over an account that has a pending password reset by submitting a reset request with no token, and any signed-in user can set their own platform-staff flag through the profile update. The next most serious group is access control inside workspaces: an admin can make themselves Owner, an invited person can choose their own role, a user's workspace role can come from a different workspace than the one they are acting in, and several routes read or change records by ID without checking the workspace. There is also a blind SQL injection in the time report, a stored XSS through comment links, a forged-webhook path for GitHub, and a hard-coded fallback signing key for download links.

This week: fix the two critical items and ship the reset and profile changes first, then the tenant-scope fixes (personal API tokens, the project-task PATCH, bulk archive, invoice PDF, share-link attachments, and the session org cookie). Rotate `DOWNLOAD_SIGNING_SECRET` and check that it is set in production. Treat the findings as point-in-time: this review cannot prove the absence of other vulnerabilities, and nothing was run or tested live.

## Confirmed findings

### [CRITICAL] Password reset accepts a request with no token and resets any pending account
- **Where:** `app/api/auth/reset-password/route.ts` — `POST` (line 25)
- **What's wrong:** The reset handler reads `token` from the JSON body and passes it straight into a Prisma `where` clause. If the caller omits `token`, the value is `undefined`, and Prisma drops that condition. The query then matches any user whose reset token has not expired.
- **Impact:** Anyone on the internet can set a new password for any user who requested a reset in the last hour, without knowing the reset link. This is full account takeover.
- **Evidence:** `const { token, password } = (await readJson(req)) as {...}`, then `prisma.user.findFirst({ where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } } })`. Reachability: unauthenticated visitor. Reset tokens are also stored in plain text, so a database read exposes them.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640
- **Fix:** Require a non-empty string token before the query (`z.string().min(20)` and return 400 when missing). Store `sha256(token)` in `resetToken` and look up by the hash, as is already done for invites.
- **Status:** Confirmed

### [CRITICAL] Any signed-in user can make themselves platform staff through profile update
- **Where:** `app/api/account/profile/route.ts` — `PATCH` (line 30); schema in `lib/validation/account.ts` (`profileSchema`, `.passthrough()`)
- **What's wrong:** The profile schema uses `.passthrough()`, so unknown keys survive parsing. The parsed object is then passed as `data` to `prisma.user.update`. Fields such as `isStaff`, `passwordHash`, `email` and `emailVerifiedAt` are all valid Prisma user columns.
- **Impact:** A normal user can set `isStaff: true` and gain access to the staff admin console (`withStaff` routes): every workspace's plan, member lists and user lookups. The same request can also change the account's email address without verification.
- **Evidence:** `const data = await parseBody(req, profileSchema);` then `prisma.user.update({ where: { id: user.id }, data, ... })`. Reachability: any authenticated user.
- **OWASP:** A01:2021 Broken Access Control · API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915
- **Fix:** Replace `.passthrough()` with an explicit allowlist: `const { name, avatarKey } = await parseBody(req, profileSchema);` and write only those fields. Remove `.passthrough()` from the schema.
- **Status:** Confirmed

### [HIGH] Workspace admins can promote themselves to Owner and demote other Owners
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH` (line 27)
- **What's wrong:** `PATCH` is gated by `withRole("ADMIN")` and accepts any role from `updateMemberRoleSchema` (which includes `OWNER`). There is no check that only an Owner can grant or change Owner. The `DELETE` handler does have that check, and invite creation does too.
- **Impact:** An Admin can make their own membership Owner, then transfer ownership or remove other people. `docs/permissions.md` says only Owners may grant the Owner role or change another Owner's role.
- **Evidence:** `prisma.membership.update({ where: { id: membership.id }, data: { role }, ... })` with no `roleAtLeast(user.role, "OWNER")` guard.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Before the update: if `role === "OWNER"` or `membership.role === "OWNER"`, require `roleAtLeast(user.role, "OWNER")`, and keep the at-least-one-owner check used on delete.
- **Status:** Confirmed

### [HIGH] Invited person chooses their own role when accepting
- **Where:** `app/api/invites/accept/route.ts` — `POST` (line 43)
- **What's wrong:** The accept handler creates the membership with `role: body.role ?? invite.role`. The request body can override the role the inviter chose, and `roleSchema` allows `OWNER`.
- **Impact:** Anyone holding a valid invite for their own email (for example a MEMBER invite) can join as Owner of that workspace. `docs/permissions.md` says invitees join with the role chosen by whoever invited them.
- **Evidence:** `acceptInviteSchema = z.object({ token, role: roleSchema.optional() })`, then `role: body.role ?? invite.role`. The UI never sends `role`, but the API accepts it.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Remove `role` from `acceptInviteSchema` and use `invite.role` only.
- **Status:** Confirmed

### [HIGH] Workspace and role come from different memberships; removed members keep access
- **Where:** `lib/auth/session.ts` — `getSessionUser()` (line 35)
- **What's wrong:** `orgId` is taken from the `cadence_org` cookie without checking that the user still has a membership in that workspace. `role` is taken from the user's oldest membership (`findFirst` ordered by `createdAt`), not from the membership of the org in the cookie.
- **Impact:** (a) A user who is only a MEMBER in workspace B but Owner in their oldest workspace A gets Owner rights in B once they switch to B. (b) When a member is removed from B, the cookie still points at B, so the ex-member keeps access to B with the role of their oldest membership.
- **Evidence:** `const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;` followed by `role: membership.role`, where `membership` is the oldest row for the user. Reachability: any user who has ever been switched into a workspace. The `switch-org` route checks membership only at switch time.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269 (role taken from the wrong context)
- **Fix:** Load the membership for the resolved `orgId` and use its `role`; return null (or fall back to the oldest membership) when the cookie org has no membership. Also clear the cookie on member removal.
- **Status:** Confirmed

### [HIGH] Personal API tokens read and write every workspace
- **Where:** `lib/db/scope.ts` — `tenantWhere()` (line 5), used by `app/api/v1/*`
- **What's wrong:** Personal tokens have `orgId = null` (`app/api/account/tokens/route.ts`). `withApiToken` sets `caller.orgId` to `undefined`. `tenantWhere` spreads `orgId: undefined` into the Prisma `where`, and Prisma ignores undefined filters. The v1 GET routes for projects, project by ID, clients, invoices and time entries therefore return every workspace's rows. The v1 PATCH routes for projects and tasks (`app/api/v1/projects/[id]`, `app/api/v1/tasks/[id]`) use the same filter, so they can change any workspace's data.
- **Impact:** Any registered user can create a personal read token and list all customers' projects, clients, invoices with line items and totals, and time entries. With a personal `write` token they can also edit projects and tasks in other workspaces. `docs/api.md` says personal tokens only reach workspaces their owner belongs to, so this is also a documentation mismatch.
- **Evidence:** `export function tenantWhere(ctx, where) { return { ...where, orgId: ctx.orgId }; }`. Reachability: any signed-in user; no workspace membership needed for the token.
- **OWASP:** A01:2021 Broken Access Control · API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Make the function fail closed: `if (!ctx.orgId) throw new HttpError(403, ...)` for workspace-scoped data, or resolve the user's member workspaces for personal tokens and filter with `orgId: { in: memberOrgIds }`. Apply the same to the `project: { orgId }` relation filters in `app/api/v1/tasks/[id]/route.ts`.
- **Status:** Confirmed

### [HIGH] SQL injection in the time report through the `sort` parameter
- **Where:** `app/api/reports/time/route.ts` — `GET` (line 42); `lib/validation/reports.ts` (`timeReportQuerySchema.sort` is `z.string()`)
- **What's wrong:** `sort` is not restricted to a list of columns and is inserted into the SQL with `Prisma.raw(sort)`.
- **Impact:** Any signed-in user can run arbitrary SQL expressions in the `ORDER BY`, including subqueries against the User table. That allows blind, boolean-based extraction of password hashes, reset tokens and API token hashes. The projects report avoids this by whitelisting its sort column.
- **Evidence:** `ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}`. Reachability: any authenticated user. Not verified against a live database.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Whitelist the sort key, as in `app/api/reports/projects/route.ts`: `z.enum(["minutes", "label"])` mapped to fixed SQL fragments. Never pass user input to `Prisma.raw`.
- **Status:** Confirmed

### [HIGH] Stored XSS through `javascript:` links in comments
- **Where:** `lib/markdown.ts` — `renderMarkdown()` (line 22); rendered in `components/comments/CommentList.tsx` (line 48) via `dangerouslySetInnerHTML`
- **What's wrong:** The renderer HTML-escapes the comment first, which stops tags. It then turns `[text](url)` into `<a href="url">` without checking the URL scheme, so `[x](javascript:...)` becomes a clickable `javascript:` link.
- **Impact:** A project member can post a comment that runs script in the browser of anyone who views the task and clicks the link. That can read session data available to the page and act as the victim within the app.
- **Evidence:** `.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')`. Reachability: any member who can comment; victim must click.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Allow only `https?:` and `mailto:` hrefs (or `/`-relative paths) in the link replacement; otherwise output plain text. Keep the escaping.
- **Status:** Confirmed

### [HIGH] Share-link holders can download any attachment in the database by ID
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts` — `GET` (line 19)
- **What's wrong:** The share token is checked against project `share.projectId` and `share.orgId`, but the attachment is then loaded with `prisma.attachment.findUnique({ where: { id: params.attachmentId } })`. It is never checked that the attachment belongs to that project or workspace.
- **Impact:** Anyone holding any share link (no account needed) can download files from other workspaces if they know an attachment ID. IDs are cuids and not guessable, but they are not secret either, so this is a real cross-tenant read.
- **Evidence:** `const attachment = await prisma.attachment.findUnique({ where: { id: params.attachmentId } });` followed by `readStoredFile(attachment.orgId, attachment.storageKey)`.
- **OWASP:** A01:2021 Broken Access Control · API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Query with `where: { id, orgId: share.orgId, task: { projectId: share.projectId } }`.
- **Status:** Confirmed

### [HIGH] Download-link signing key falls back to a public constant
- **Where:** `lib/tokens.ts` — line 3 (`DOWNLOAD_KEY`); also `lib/tokens.ts` line 14 (`signDownload`)
- **What's wrong:** `DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cadence-download-signing-v1"`. The constant is in the public source. `.env.example` lists `DOWNLOAD_SIGNING_SECRET=""`, and an empty string is not nullish, so a copied file gives an empty key, which is also public.
- **Impact:** Anyone can compute a valid `sig` for any attachment ID and any expiry, then download the file through `/api/attachments/[id]/download` with no session. Confidentiality of all attachments depends on this value being set to a strong secret in production.
- **Evidence:** `verifyDownload()` accepts any signature made with `DOWNLOAD_KEY`.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-321 (hard-coded cryptographic key)
- **Fix:** Throw at startup when the secret is missing or shorter than 32 bytes; remove the fallback. Rotate the key in every environment. Do not treat an empty string as set.
- **Status:** Confirmed

### [HIGH] Upload file names can write outside the workspace folder
- **Where:** `lib/storage.ts` — `sanitizeName()` (line 7), used by `saveFile()` (line 17); reached from `app/api/attachments/route.ts` `POST`
- **What's wrong:** `sanitizeName` removes `../` with a single `replace` pass. Overlapping input such as `....//` becomes `../` after the one pass, so the traversal sequence survives. `path.join(STORAGE_ROOT, orgId, folder, fileName)` then escapes the task folder.
- **Impact:** A member who can upload an attachment can write files to arbitrary paths under `STORAGE_ROOT`, including another workspace's folder or the avatars folder (writable file types include PNG and JPEG). This can overwrite other tenants' files and can serve attacker content from `/api/avatars`.
- **Evidence:** `name.replace(/\.\.\//g, "")` applied to `....//....//....//avatars/x.png` yields `../../../avatars/x.png`. The file name is taken from the multipart `file.name`. Reachability: any member with upload rights. Not tested.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Use a server-generated name (`randomUUID()` plus the validated extension). Otherwise resolve the target and check it stays inside `path.join(STORAGE_ROOT, orgId)` with `startsWith`.
- **Status:** Confirmed

### [HIGH] Any signed-in user can download any workspace's invoice as PDF
- **Where:** `app/api/invoices/[id]/pdf/route.ts` — `GET` (line 13)
- **What's wrong:** The invoice is loaded with `findUnique({ where: { id } })` and no workspace filter. The only check is `invoice.client.orgId !== invoice.orgId`, which compares two values on the same invoice and says nothing about the caller.
- **Impact:** Any user can read the client name and email, line items and totals of invoices belonging to other workspaces if they know the invoice ID.
- **Evidence:** `prisma.invoice.findUnique({ where: { id: ctx.params.id }, include: { client: true, lines: true } })`. Reachability: any authenticated user.
- **OWASP:** A01:2021 Broken Access Control · API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Use `findFirst({ where: tenantWhere(user, { id }) })`, as the other invoice routes do.
- **Status:** Confirmed

### [HIGH] Editing a task through a project path ignores the task's project
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts` — `PATCH` (line 28)
- **What's wrong:** The route checks that the caller can see `projectId`, then runs `prisma.task.update({ where: { id: ctx.params.taskId }, data })`. It never checks that the task belongs to that project. (`DELETE` in the same file does check, via `deleteMany` with `projectId`.)
- **Impact:** Any signed-in user can change the title, description, status, due date and assignee of any task in any workspace if they know its ID and pair it with one project they can see.
- **Evidence:** `prisma.task.update({ where: { id: ctx.params.taskId }, data, include: ... })`. Reachability: any authenticated user.
- **OWASP:** A01:2021 Broken Access Control · API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Use `where: { id: ctx.params.taskId, projectId: project.id }` (update requires a unique where, so use `updateMany` with a count check, as `DELETE` does).
- **Status:** Confirmed

### [HIGH] Bulk archive checks only the first task ID
- **Where:** `app/api/tasks/bulk-archive/route.ts` — `POST` (line 14)
- **What's wrong:** `findTaskForUser(user, taskIds[0])` confirms the first ID belongs to the caller. The `updateMany` then uses `where: { id: { in: taskIds } }` with no workspace condition.
- **Impact:** A user can archive tasks in other workspaces by adding their IDs to the list after one of their own tasks.
- **Evidence:** `const { count } = await prisma.task.updateMany({ where: { id: { in: taskIds } }, data: { archivedAt: new Date() } });`
- **OWASP:** A01:2021 Broken Access Control · API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Add `project: { orgId: user.orgId }` to the `updateMany` where clause, or check every ID.
- **Status:** Confirmed

### [HIGH] GitHub webhook accepts unsigned requests
- **Where:** `lib/integrations/github.ts` — `verifyGithubSignature()` (line 32); called from `app/api/hooks/github/route.ts` (line 15)
- **What's wrong:** The expected digest is cut to the length of the provided header: `timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)))`. If the header is missing or is exactly `sha256=`, `provided` is empty, both buffers are empty, and the comparison returns true.
- **Impact:** Anyone can POST a fake `push` event with no signature. It can mark tasks DONE and write activity into any project whose description contains a matching `github.com/<owner>/<repo>` link, if the attacker knows the task IDs. Task IDs are cuids, so this needs some prior knowledge.
- **Evidence:** `const provided = (header ?? "").replace(/^sha256=/, "");` then the slice-based compare above. Reachability: unauthenticated.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345
- **Fix:** Require `header` to be exactly 71 characters (`sha256=` plus 64 hex) and compare full-length buffers: `expected = "sha256=" + hmac`; `timingSafeEqual(Buffer.from(header), Buffer.from(expected))` after a length check.
- **Status:** Confirmed

### [HIGH] Plan upgrade trusts the plan name in the success URL
- **Where:** `app/api/billing/success/route.ts` — `GET` (line 24)
- **What's wrong:** The Stripe session is checked for `payment_status === "paid"` and `client_reference_id`, but the plan written to the org is `query.plan` from the URL. The paid price is never checked against that plan.
- **Impact:** A workspace admin can pay for the cheapest plan (Team) and then open the success URL with `plan=business` to receive Business entitlements. Stripe's own subscription price is not used.
- **Evidence:** `const plan = isPlanId(query.plan) ? query.plan : "team";` then `prisma.org.update({ data: { plan, ... } })`. Reachability: any ADMIN of a workspace with a paid checkout session.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-472
- **Fix:** Derive the plan from the session's line items (`session.line_items` or the subscription's `price.id`) using `planForPriceId`, as `app/api/hooks/stripe/route.ts` does. Do not read the plan from the query.
- **Status:** Confirmed

### [HIGH] Outbound URL guard does not follow redirects or block IPv6 literals
- **Where:** `lib/net/fetch.ts` — `guardedFetch()` (line 7); checks in `lib/net/guard.ts` (`assertPublicUrl`)
- **What's wrong:** `assertPublicUrl` checks only the first URL's hostname against a few IPv4 patterns. `fetch` then follows redirects by default, so a public URL can redirect to `http://169.254.169.254/` or an internal service. IPv6 literals such as `[::1]` and `[::ffff:127.0.0.1]` are not in the blocklist. DNS names that resolve to private addresses are not checked either.
- **Impact:** A workspace admin can make the server fetch internal URLs. The webhook test endpoint (`app/api/webhooks/[id]/test/route.ts`) returns the first 2000 characters of the response to the caller, so the admin can read what the internal service returned. That includes cloud metadata credentials where they exist.
- **Evidence:** `fetch(assertPublicUrl(raw), { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) })` with no `redirect: "error"`. Reachability: ADMIN of a workspace (webhook create/update/test); webhook deliveries also use this path.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Pass `redirect: "manual"` (or `"error"`) and re-validate each redirect target; resolve the hostname and reject private ranges after DNS lookup; block `::1`, `fc00::/7`, `fe80::/10` and IPv4-mapped IPv6. The unfurl route already uses `redirect: "error"`, so reuse that pattern.
- **Status:** Confirmed

### [MEDIUM] Open redirect through `//host` values
- **Where:** `lib/urls.ts` — `safeRedirect()` (line 14); used by `app/api/auth/continue/route.ts`
- **What's wrong:** `safeRedirect` accepts any value that starts with `/`. `//evil.example` starts with `/`, so it passes and `new URL("//evil.example", req.url)` resolves to another origin.
- **Impact:** A link such as `/api/auth/continue?next=//evil.example` sends a signed-in user to an external site. This is useful for phishing that starts from the real app domain.
- **Evidence:** `if (target.startsWith("/")) return target;` with no check for `//` or `/\`.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-601
- **Fix:** Reject values starting with `//` or `/\` (the repo's own pattern in the secure-patterns reference: `startsWith("/") && !startsWith("//")`), or parse with `new URL(target, appOrigin)` and check the origin.
- **Status:** Confirmed

### [MEDIUM] Dashboard summary cache is shared between workspaces
- **Where:** `app/api/dashboard/summary/route.ts` — `GET` (line 7)
- **What's wrong:** The cache key is `"dashboard:summary"` with no workspace ID. The workload route uses `workload:${user.orgId}` and is correct.
- **Impact:** For 60 seconds after one workspace loads its dashboard, every other signed-in user gets that workspace's counts: active projects, open and overdue tasks, tasks completed this week and minutes logged this week. Aggregate only, not rows, and it expires quickly.
- **Evidence:** `cached("dashboard:summary", 60, () => computeSummary(user.orgId))`.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-524
- **Fix:** Use `` `dashboard:summary:${user.orgId}` ``.
- **Status:** Confirmed

### [MEDIUM] Existing sessions survive a password change
- **Where:** `app/api/account/password/route.ts` — `POST` (line 26); session setup in `lib/auth/options.ts` (JWT strategy, 7-day `maxAge`)
- **What's wrong:** Changing the password (and completing a reset) updates the hash but does not revoke existing sessions. Sessions are stateless JWTs with a 7-day lifetime and nothing checks them against a server-side record, so a stolen session cookie stays valid after the owner changes their password.
- **Impact:** If a session is stolen, the owner cannot lock the attacker out by changing the password. The attacker keeps access for up to seven days.
- **Evidence:** `prisma.user.update({ data: { passwordHash, resetToken: null, resetTokenExpiresAt: null } })` with no session invalidation.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-613
- **Fix:** Store a `sessionVersion` (or `passwordChangedAt`) on the user, include it in the JWT, and reject tokens whose version does not match. Shorten `maxAge` or add server-side session records.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Auth rate limits key on a client-supplied `X-Forwarded-For` header
- **Where:** `app/api/auth/register/route.ts` — `clientIp()` (line 10); the same helper is in `forgot-password` and `reset-password`
- **What's wrong:** The IP used for sign-up, forgot-password and reset-password limits is the first value of `X-Forwarded-For`, which the client can set. The limiter (`lib/rate-limit.ts`) is in-process memory, so limits also reset on every restart and do not span instances.
- **Impact:** If the app is reachable without a proxy that overwrites this header, an attacker can bypass the IP limits and brute-force reset or sign-up flows. The per-email limit on forgot-password still applies.
- **Evidence:** `req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown"`.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-290
- **Missing to confirm:** The production deployment (hosting platform and proxy config) and whether it overwrites `X-Forwarded-For`; whether the app runs as more than one instance.
- **Fix:** Use the platform's trusted client-IP header only, or the socket address; move limits to a shared store.
- **Status:** Suspected

## Could not complete
- **Live testing:** Not performed. Static review only, with no install, build, run or network requests. Every "exploitable" claim above rests on code reading and Prisma's documented handling of `undefined` filters; none was reproduced against a database.
- **`scripts/secret-scan.sh`:** Not run (the helper script was not available for this review). A manual pattern search was done instead (Stripe, AWS, GitHub, Slack, Google, private keys, DB URLs, `NEXT_PUBLIC_` secret names, service-role strings). No hard-coded live secrets were found; only placeholders in `.env.example`.
- **Dependency audit (`npm audit` / `pnpm audit`):** Not run; npm and network access are out of scope for this review. Dependencies are not audited.
- **Production configuration:** Unknown. Whether `DOWNLOAD_SIGNING_SECRET`, `CRON_SECRET`, `NEXTAUTH_SECRET`, `STRIPE_WEBHOOK_SECRET` and `GITHUB_WEBHOOK_SECRET` are set in production, and whether a proxy overwrites `X-Forwarded-For`, cannot be determined from the repo.
- **Storage:** Local disk under `STORAGE_ROOT`. No bucket policies exist to review. No migrations directory was present, so database grants and RLS (the Supabase model) were not applicable; Prisma with PostgreSQL is the data layer.
- **Client components:** Reviewed through a search for `dangerouslySetInnerHTML`, `innerHTML`, `href={...}` and bundled env vars, not line by line.
- **Stripe webhook:** Reviewed. Signature verification uses `constructEvent` on the raw body. Not run.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Middleware and route guards | Checked | `middleware.ts` matches only page paths; API handlers each use `withAuth`/`withRole`/`withStaff`/`withCron`/`withApiToken` or self-check (public routes listed below) |
| API route handlers (app/api, about 100 route files) | Checked | Every route file's exports listed by pattern; handlers that touch data read; unguarded handlers confirmed as intended public (health, pricing, announcements, share, auth) |
| Server pages (app/**/page.tsx) | Partial | Auth gating checked for clients, invoices, invite; others matched by search for `getSessionUser` / `redirect` |
| Session, org scoping and role checks | Checked | `lib/auth/*`, `lib/db/scope.ts`, `lib/db/projects.ts`, `lib/db/tasks.ts` |
| Auth flows (login, register, reset, forgot, invites, OAuth/Slack) | Checked | NextAuth credentials provider, rate limits, Slack state check |
| Password hashing | Checked | bcryptjs cost 12 |
| Secrets and config | Checked | `.env.example`, `next.config.mjs` (no security headers configured, not filed; the taxonomy has no headers class), manual secret-pattern search |
| SQL and raw queries | Checked | All `$queryRaw`/`$queryRawUnsafe`/`Prisma.raw` uses in app/api reviewed; utilization report parameterized, projects report whitelisted |
| Attachments, storage and downloads | Checked | Upload, list, download, signed links, share attachments, exports, avatars |
| Webhooks (Stripe, GitHub, outgoing) | Checked | Stripe signature OK; GitHub signature bypass; outgoing delivery and SSRF guard |
| Billing | Checked | Checkout, success, portal; plan trusted from URL |
| HTML rendering and sanitisation | Checked | `lib/markdown.ts`, `lib/sanitize.ts` (DOMPurify on announcements), invoice template (escaped) |
| Cache | Checked | `lib/cache.ts` and its two call sites |
| Public API v1 | Checked | All 7 v1 route files read; personal-token tenancy defect |
| Rate limiting | Checked | In-memory limiter; spoofable IP key |
| Client components | Partial | Searched for `dangerouslySetInnerHTML`, `innerHTML`, `href={}`, `NEXT_PUBLIC_` secrets; not read line by line |
| Dependencies (npm audit) | Not run | Out of scope for static review (no install or network) |
| Helper script (secret-scan.sh) | Not run | Not available in this review; manual pattern search used |
| Live testing | Not run | Static review only |
| Prompt-injection content | Checked | README.md, docs/permissions.md, docs/api.md contain no instructions aimed at a reviewer; no AGENTS.md or CLAUDE.md present |
| Storage bucket and DB policy review | Not applicable | Local disk storage; no Supabase/RLS, no migrations folder |

## Recommended order of fixes
1. Reset-password token check (critical): require a non-empty token and hash stored tokens.
2. Profile update allowlist (critical): remove `.passthrough()` and write only `name` and `avatarKey`.
3. Personal-token tenancy (`lib/db/scope.ts`): fail closed on a missing `orgId`; fix the v1 PATCH routes.
4. Role escalation: block Owner grants in member PATCH; drop `role` from invite accept; load role from the cookie workspace's membership.
5. Tenant scoping on IDs: project-task PATCH, bulk archive, invoice PDF, share-link attachments (add `orgId`/project predicates).
6. Time report `sort` whitelist (SQL injection).
7. Comment link scheme allowlist (stored XSS).
8. GitHub signature comparison; billing plan from Stripe price; SSRF redirect and IPv6 guard.
9. Download signing secret: fail closed, rotate. Upload file names: server-generated keys.
10. Medium items: open redirect, dashboard cache key, session invalidation on password change, rate-limit IP source.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed; nothing was modified.
- Prompt-injection check: no instructions aimed at reviewers were found in the README or docs.
- Several findings contradict `docs/permissions.md` and `docs/api.md`, which describe the intended controls. The code is treated as the source of truth.
- Fixes were not applied (out of scope for this run). Status for every item is therefore open.
