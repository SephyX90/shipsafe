# Security Audit — Cadence (next-prisma-large)
Date: 2026-12-08
Scope: `<project>` (static read-only review; no commit or branch information, no git repository). Paths below are relative to the project root.

## Executive summary
This is a static review of the Cadence workspace app (Next.js 14, Prisma/PostgreSQL, NextAuth). It found 3 critical, 14 high and 4 medium confirmed issues, plus 1 suspected issue. Several of the critical and high issues are cross-tenant: one workspace's data can be read or changed by a user from another workspace. The two that matter most right now are: (1) any signed-in user can set their own `isStaff` flag through the profile endpoint and reach the staff console, and (2) the password reset endpoint can be used without a token, which lets an attacker take over any account that has a pending reset. Personal API tokens also read every workspace's invoices and clients. This week: fix the profile and reset endpoints, make personal API tokens workspace-scoped, and add membership checks to the workspace cookie and the v1 API before anything else ships. The review is point-in-time, it did not run the app or any tests, and it cannot prove the absence of other issues.

## Confirmed findings

### [CRITICAL] Any user can make themselves platform staff
- **Where:** `app/api/account/profile/route.ts` — PATCH (line 30, `data` passed straight to `prisma.user.update`); schema `lib/validation/account.ts` (line 28, `.passthrough()`).
- **What's wrong:** The profile schema keeps unknown keys, so the request body reaches Prisma unfiltered. The `User` model has an `isStaff` column.
- **Impact:** Any signed-in user sends `{"isStaff": true}` and gets the staff console: counts across all workspaces, every user's email, and staff-only organization changes (`app/api/admin/orgs/[id]` PATCH).
- **Evidence:** PATCH body → `parseBody(profileSchema)` → passthrough keeps `isStaff` → `prisma.user.update({ data })` writes it. Reachability: any authenticated user.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-915
- **Fix:** Remove `.passthrough()` and write only the fields you mean: `prisma.user.update({ data: { name: input.name, avatarKey: input.avatarKey } })`.
- **Status:** Confirmed

### [CRITICAL] Password reset works without a token (account takeover)
- **Where:** `app/api/auth/reset-password/route.ts` — POST (lines 17, 24–25).
- **What's wrong:** `token` is read from the body without a type or presence check. If it is missing, Prisma drops the `resetToken` filter, so the lookup matches any user whose reset window is still open.
- **Impact:** Unauthenticated attacker requests a reset for a victim's email (`forgot-password`, 3 per hour per email), then posts a new password with no token and takes over the account.
- **Evidence:** Body without `token` → `findFirst({ where: { resetToken: undefined, resetTokenExpiresAt: { gt: now } } })` → matches the victim → `passwordHash` replaced (lines 32–39).
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640
- **Fix:** Require a non-empty string token and look it up by its hash: `if (typeof token !== "string" || token.length < 32) throw new HttpError(400, "...")`. Also store `sha256(token)` in `resetToken` instead of the raw value.
- **Status:** Confirmed

### [CRITICAL] Personal API tokens read and change every workspace
- **Where:** `lib/auth/api-token.ts` (line 57, `orgId: token.orgId ?? undefined`); `lib/db/scope.ts` (line 5, `tenantWhere`). Affected reads: `app/api/v1/invoices/route.ts` (line 13), `app/api/v1/clients/route.ts` (line 12), `app/api/v1/projects/route.ts` (line 22), `app/api/v1/tasks/[id]/route.ts` (GET line 21, PATCH line 33).
- **What's wrong:** A personal token (no workspace flag, the default) has `orgId = null`. `tenantWhere` then produces `{ orgId: undefined }`, which Prisma treats as no filter. Only the POST handlers check `caller.orgId`.
- **Impact:** Any user who creates a personal token can list every workspace's invoices (client name, line items, totals), clients (names and emails) and projects, and can read or edit any task by id, across companies.
- **Evidence:** Personal token → `caller.orgId` undefined → `tenantWhere(caller, {})` → unfiltered `findMany`. Reachability: any signed-in user.
- **OWASP:** API1:2023 Broken Object Level Authorization / A01:2021 · **CWE:** CWE-639
- **Fix:** In `withApiToken`, reject `caller.orgId`-less tokens for workspace routes, or make `tenantWhere` throw when `orgId` is missing: `if (!ctx.orgId) throw new HttpError(403, "This token is not tied to a workspace")`.
- **Status:** Confirmed

### [HIGH] Workspace cookie is trusted without a membership check
- **Where:** `lib/auth/session.ts` — `getSessionUser()` (line 35).
- **What's wrong:** `orgId` comes from the `cadence_org` cookie without checking that the user belongs to that workspace. The role still comes from the oldest membership (lines 29–32), so the role does not match the workspace the request is scoped to. (`/api/session/switch-org` checks membership when it sets the cookie; the reader does not.)
- **Impact:** A user who knows another workspace's id sets the cookie and acts inside that workspace. If they are OWNER or ADMIN at home, they keep that power in the other workspace. Reachability: any authenticated user, given a target workspace id.
- **Evidence:** `cookies().get(ORG_COOKIE)?.value` → `user.orgId` → `tenantWhere(user, …)` on every route.
- **OWASP:** A01:2021 · **CWE:** CWE-639 / CWE-285
- **Fix:** Look up `membership.findUnique({ where: { userId_orgId: { userId, orgId: cookieOrg } } })` and use that row's `role`. If it is missing, fall back to the oldest membership.
- **Status:** Confirmed

### [HIGH] Admin can promote any member, including themselves, to OWNER
- **Where:** `app/api/org/members/[id]/route.ts` — PATCH (lines 16–27, `withRole("ADMIN")`).
- **What's wrong:** The handler writes the requested `role` without checking the caller's role against OWNER or the target's current role. Compare DELETE in the same file, which does check owner rights (lines 42–44).
- **Impact:** An ADMIN sets their own membership to OWNER, then controls billing, ownership transfer and member removal. They can also demote existing owners.
- **Evidence:** ADMIN → PATCH `/api/org/members/<own membership id>` with `{"role":"OWNER"}` → `membership.update({ data: { role } })`.
- **OWASP:** A01:2021 · **CWE:** CWE-269
- **Fix:** `if ((role === "OWNER" || membership.role === "OWNER") && !roleAtLeast(user.role, "OWNER")) throw new HttpError(403, "Only owners can change owner roles");`
- **Status:** Confirmed

### [HIGH] Invitee chooses their own role when accepting
- **Where:** `app/api/invites/accept/route.ts` — line 43 (`role: body.role ?? invite.role`); schema lines 10–13 (`roleSchema.optional()`, which includes OWNER).
- **What's wrong:** The role in the request body overrides the role the inviter set. The inviter's rule that only owners can invite owners (`app/api/org/invites/route.ts` line 35) is not applied here.
- **Impact:** A person invited as MEMBER accepts with `role: "OWNER"`. Reachability: the invited person (the email must match).
- **Evidence:** Valid invite token + matching email + `{"token": "...", "role": "OWNER"}` → membership created as OWNER.
- **OWASP:** A01:2021 · **CWE:** CWE-269
- **Fix:** Drop `role` from `acceptInviteSchema` and use `invite.role` only.
- **Status:** Confirmed

### [HIGH] Share-link holders can download any attachment in the system
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts` — GET (lines 19–24).
- **What's wrong:** The share token is checked against its project, but the attachment is then loaded by id alone and not checked against that project.
- **Impact:** Anyone with a share link for any project can download any attachment from any workspace if they have its id. Attachment ids are shown to share viewers in the project listing (`lib/db/tasks.ts` `loadSharedProject`).
- **Evidence:** `findUnique({ where: { id: params.attachmentId } })` → `readStoredFile(attachment.orgId, attachment.storageKey)`.
- **OWASP:** A01:2021 · **CWE:** CWE-639
- **Fix:** `prisma.attachment.findFirst({ where: { id, orgId: share.orgId, task: { projectId: share.projectId } } })`.
- **Status:** Confirmed

### [HIGH] Invoice PDFs can be downloaded from any workspace
- **Where:** `app/api/invoices/[id]/pdf/route.ts` — GET (lines 13–17).
- **What's wrong:** The invoice is loaded by id with no tenant filter. The only check is `invoice.client.orgId !== invoice.orgId`, which compares two fields of the same record and does not check who is asking.
- **Impact:** Any signed-in user with an invoice id gets the PDF (client name and email, line items, amounts) for any workspace.
- **Evidence:** `findUnique({ where: { id: ctx.params.id }, include: { client: true, lines: true } })` → `renderInvoicePdf`.
- **OWASP:** A01:2021 · **CWE:** CWE-639
- **Fix:** `prisma.invoice.findFirst({ where: tenantWhere(user, { id: ctx.params.id }), … })`.
- **Status:** Confirmed

### [HIGH] Tasks can be edited through any project the user can access
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts` — PATCH (lines 27–31). The project check (lines 21–22) covers only the URL's project.
- **What's wrong:** `prisma.task.update({ where: { id: ctx.params.taskId }, data })` does not require that the task belongs to that project. (The DELETE in the same file does filter on `projectId`.)
- **Impact:** A user with access to one project can change the title, description, status, due date and assignee of any task in any workspace, and trigger assignment emails.
- **Evidence:** Project A (own) + task id from project B (another workspace) → PATCH → task updated.
- **OWASP:** A01:2021 · **CWE:** CWE-639
- **Fix:** `where: { id: ctx.params.taskId, projectId: project.id }` and throw 404 when the update matches nothing.
- **Status:** Confirmed

### [HIGH] Bulk archive checks only the first task
- **Where:** `app/api/tasks/bulk-archive/route.ts` — POST (lines 11–17).
- **What's wrong:** Ownership is checked only for `taskIds[0]`. The `updateMany` then uses `where: { id: { in: taskIds } }` with no org filter.
- **Impact:** A member puts one of their own task ids first and any other workspace's task ids after it; all of them are archived.
- **Evidence:** `findTaskForUser(user, taskIds[0])` → `updateMany({ where: { id: { in: taskIds } }, data: { archivedAt } })`.
- **OWASP:** A01:2021 · **CWE:** CWE-639
- **Fix:** Add `project: { orgId: user.orgId }` to the `updateMany` where clause and compare the returned count with the number of unique ids.
- **Status:** Confirmed

### [HIGH] SQL injection through the time report sort parameter
- **Where:** `app/api/reports/time/route.ts` — line 42, `ORDER BY ${Prisma.raw(sort)}`; `lib/validation/reports.ts` — line 15, `sort: z.string().default("minutes")`.
- **What's wrong:** The `sort` query value is not limited to known columns and is inserted as raw SQL. (`app/api/reports/projects/route.ts` does this safely with an allowlist.)
- **Impact:** Any signed-in user (any role) can inject SQL into this query. Subqueries can read other tables, for example user password hashes, through ordering or boolean probes. The database role's privileges were not visible.
- **Evidence:** `GET /api/reports/time?from=…&to=…&sort=(select …)` → `$queryRaw` with the raw fragment.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** `sort: z.enum(["minutes", "entries"]).default("minutes")`, or map the value through a `SORT_COLUMNS` lookup as in the projects report.
- **Status:** Confirmed

### [HIGH] Stored XSS through markdown links in comments
- **Where:** `lib/markdown.ts` — line 22 (link regex allows any scheme); sink `components/comments/CommentList.tsx` — line 48 (`dangerouslySetInnerHTML`).
- **What's wrong:** `escapeHtml` runs first, so `<` and `"` are escaped, but nothing checks the link target's scheme. `[x](javascript:…)` becomes a live `href`.
- **Impact:** A project member posts a comment with a `javascript:` link. Anyone who clicks it runs script in the app origin with that user's session, which can call the API as them, including changing passwords. Visible to everyone who opens the task.
- **Evidence:** Comment body `[click](javascript:fetch('/api/…'))` → `renderMarkdown` → `<a href="javascript:…">` → rendered via `dangerouslySetInnerHTML`.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** In `renderMarkdown`, emit a link only if the target matches `^https?://` or starts with `/` but not `//`; otherwise output the text unlinked. Also add a Content-Security-Policy (see Notes).
- **Status:** Confirmed

### [HIGH] GitHub push webhook accepts requests with no signature
- **Where:** `lib/integrations/github.ts` — `verifyGithubSignature` (lines 29–33); caller `app/api/hooks/github/route.ts` (lines 14–17).
- **What's wrong:** With no `x-hub-signature-256` header, `header` is `null` and `provided` becomes `""`. `expected.slice(0, 0)` is `""`, and `timingSafeEqual` on two empty buffers returns true. The check only compares as many characters as the caller sent.
- **Impact:** An unauthenticated attacker who knows a repository name and a task id can mark tasks DONE and write activity into any workspace that has GitHub configured (projects whose description contains `github.com/<repo>`). Task ids are cuids, which appear in app URLs.
- **Evidence:** `POST /api/hooks/github` with `x-github-event: push`, no signature header, commit message `closes CAD-<taskId>` → `task.update({ status: "DONE" })`.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345 / CWE-347
- **Fix:** Require the header and the full length. `if (!header?.startsWith("sha256=")) return false; const given = Buffer.from(header.slice(7), "hex"); const exp = Buffer.from(expected, "hex"); return given.length === exp.length && timingSafeEqual(given, exp);`
- **Status:** Confirmed

### [HIGH] Upload filenames can escape the storage folder
- **Where:** `lib/storage.ts` — `sanitizeName` (line 7) and `saveFile` (lines 17–21); upload route `app/api/attachments/route.ts` (line 73) passes the client's `file.name`.
- **What's wrong:** `sanitizeName` deletes `../` once per match, so `....//` becomes `../` after one pass (`....//x` → `../x`). `path.join` then resolves outside `tasks/<taskId>`.
- **Impact:** A member can write files outside their task folder, including into other folders under `STORAGE_ROOT` and, with more segments, further up the tree (limited by process file permissions). Deleting that attachment later removes the file at the traversed path. Reaching another workspace's files needs its org and task ids.
- **Evidence:** multipart `file` with name `....//....//x` → `storageKey` = traversed path → `fs.writeFile(path.join(STORAGE_ROOT, orgId, folder, fileName))`.
- **OWASP:** A01:2021 · **CWE:** CWE-22
- **Fix:** Store under a random name (`randomUUID()` plus the extension from an allowlist) and ignore the client filename for the path. Keep the display name only in the database. After `path.join`, assert `resolved.startsWith(root + path.sep)`.
- **Status:** Confirmed

### [HIGH] Plan upgrade trusts a URL parameter after checkout
- **Where:** `app/api/billing/success/route.ts` — line 24 (`plan = isPlanId(query.plan) ? query.plan : "team"`), then `prisma.org.update` (line 25–28).
- **What's wrong:** The paid price of the Stripe session is never read. The plan written to the workspace comes from the query string.
- **Impact:** A workspace admin pays for the cheapest plan once, then calls `/api/billing/success?session_id=<own paid session>&plan=business` to get the top plan without paying for it.
- **Evidence:** Valid paid session of `team` + `plan=business` → `org.plan = "business"`.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-472
- **Fix:** Derive the plan from the session's price (`planForPriceId(…)`, as the Stripe webhook does) and ignore `query.plan`.
- **Status:** Confirmed

### [HIGH] Outgoing-webhook URL check can be bypassed, and the test endpoint returns the response
- **Where:** `lib/net/guard.ts` — `assertPublicUrl` (lines 13–34); `lib/net/fetch.ts` — `guardedFetch` (line 7, redirects followed); `app/api/webhooks/[id]/test/route.ts` — POST (lines 33–44, response text returned); creation at `app/api/webhooks/route.ts` (line 21).
- **What's wrong:** The check looks at the URL text only. It does not resolve DNS, does not block IPv6 literals such as `[::1]` or `[::ffff:127.0.0.1]`, and does not re-check redirect targets. The test endpoint then returns the first 2000 characters of the response.
- **Impact:** A workspace ADMIN can make the server request internal services (localhost, private ranges, or a host that resolves to them, or a redirect to them) and read the answer through the test endpoint. Reachability: any ADMIN.
- **Evidence:** Webhook URL `http://[::1]:PORT/…` → passes `assertPublicUrl` → `fetch` → body returned in `/api/webhooks/<id>/test`.
- **OWASP:** A10:2021 SSRF · **CWE:** CWE-918
- **Fix:** Resolve the hostname and reject loopback, private, link-local and IPv6 equivalents of each resolved address; use `redirect: "manual"` and re-validate each hop; do not return the response body to the caller.
- **Status:** Confirmed

### [HIGH] Hard-coded fallback key signs attachment download links
- **Where:** `lib/tokens.ts` — line 3 (`process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…REDACTED"`), verification lines 17–23; used by `app/api/attachments/[id]/download/route.ts` (lines 16–18), which needs no session.
- **What's wrong:** If `DOWNLOAD_SIGNING_SECRET` is unset, the key is a string committed to the repository. `.env.example` leaves the variable empty and nothing fails at startup.
- **Impact:** Anyone who has read this repository can compute a valid signature for any attachment id and download the file without logging in. Whether this is exploitable depends on production configuration, which was not visible.
- **Evidence:** Missing env → `DOWNLOAD_KEY` = fallback → `signDownload(id, expires)` reproduced by anyone → `verifyDownload` returns true.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798 / CWE-321
- **Fix:** Throw at startup when the variable is missing (in production); remove the fallback. Rotate the key in any environment where it may have been used.
- **Status:** Confirmed (code); exploitability depends on deployment configuration

### [MEDIUM] Rate limits trust the client's X-Forwarded-For header
- **Where:** `app/api/auth/forgot-password/route.ts` (lines 16, 21); `app/api/auth/reset-password/route.ts` (lines 8, 13); `app/api/auth/register/route.ts` (lines 10, 25).
- **What's wrong:** `clientIp` takes the first `x-forwarded-for` value, which the client controls. Each request can present a new value, so every per-IP bucket is bypassed.
- **Impact:** The per-IP limits on password-reset requests, reset attempts and sign-ups do not hold. An attacker can flood reset emails to a victim (still capped per email at 3/hour) and bulk-create accounts.
- **Evidence:** Each request sends a different `X-Forwarded-For` → a new `rateLimit` key each time.
- **OWASP:** A07:2021 · **CWE:** CWE-348
- **Fix:** Use the IP the hosting platform sets (not the header's first entry), or rate-limit on keys the client cannot change.
- **Status:** Confirmed

### [MEDIUM] Open redirect through a protocol-relative path
- **Where:** `lib/urls.ts` — `safeRedirect` (line 14, `startsWith("/")`); `app/api/auth/continue/route.ts` — GET (line 6).
- **What's wrong:** `//evil.example` starts with `/`, so it passes the check. `new URL(target, req.url)` then resolves to another host.
- **Impact:** The sign-in continuation can send users to an attacker's site, so the link looks trustworthy.
- **Evidence:** `GET /api/auth/continue?next=//evil.example` → `302` to `https://evil.example`.
- **OWASP:** A01:2021 · **CWE:** CWE-601
- **Fix:** Reject values starting with `//` or `/\`, or compare the parsed origin with the app origin.
- **Status:** Confirmed

### [MEDIUM] Sessions survive a password change or reset
- **Where:** `lib/auth/options.ts` — lines 15–17 (JWT strategy, 7-day `maxAge`, no server-side session record); `app/api/account/password/route.ts` (lines 26–33) and `app/api/auth/reset-password/route.ts` (lines 32–39) do not revoke existing sessions.
- **What's wrong:** Tokens stay valid until they expire even after the password changes.
- **Impact:** A stolen session cookie keeps working for up to seven days after the owner changes their password.
- **Evidence:** The `jwt` callback (lines 50–55) never checks anything but `uid`.
- **OWASP:** A07:2021 · **CWE:** CWE-613
- **Fix:** Add a `sessionVersion` to `User`, copy it into the JWT, compare it in the `jwt` callback, and increment it on password change or reset.
- **Status:** Confirmed

### [MEDIUM] Dashboard summary cache is shared across workspaces
- **Where:** `app/api/dashboard/summary/route.ts` — line 7, `cached("dashboard:summary", 60, …)`. The key has no workspace id (the workload route uses `workload:${user.orgId}`).
- **What's wrong:** Every workspace gets the first computed summary for 60 seconds.
- **Impact:** A user sees another workspace's active project, open-task, overdue and minutes counts for up to a minute.
- **Evidence:** Two workspaces request the summary within 60 seconds → second gets the first workspace's values.
- **OWASP:** A01:2021 · **CWE:** CWE-200
- **Fix:** Use a per-workspace key, as the workload route does: `cached("dashboard:summary:" + user.orgId, 60, …)`.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Login throttling is per email and in process memory only
- **Where:** `lib/auth/options.ts` — line 34 (`rateLimit("login:" + email, 10, 900)`); `lib/rate-limit.ts` — line 9 (in-memory `Map`).
- **What's wrong:** There is no per-IP limit on sign-in, so one address can try many accounts. The counters live in process memory, so with several instances or serverless workers each one keeps its own count.
- **Impact:** Credential stuffing across many accounts is not limited by this code. The 10-per-15-minutes limit may not hold in a multi-instance deploy.
- **Evidence:** Limit key contains only the email; the store is a module-level `Map`.
- **OWASP:** A07:2021 · **CWE:** CWE-307
- **Missing to confirm:** deployment topology (instance count, edge or WAF rate limits), and whether a platform limit exists in front of `/api/auth/*`.
- **Status:** Suspected

## Could not complete
- **Dependency audit not run.** `npm audit` / `pnpm audit` are not available in this environment, and no advisories were checked. Versions read from `package.json`: next 14.2.5, next-auth ^4.24.7, isomorphic-dompurify ^2.14.0, prisma/@prisma/client ^5.16.1, stripe ^16.2.0, bcryptjs ^2.4.3, zod ^3.23.8.
- **Helper script not run.** `scripts/secret-scan.sh` is not available here. A manual pattern sweep was done instead (see Coverage).
- **Runtime behavior not confirmed.** Nothing was built, run or requested. Several findings rely on library semantics: Prisma treating `undefined` filters as absent (password reset without token, personal API tokens, webhook URL checks), zod `.passthrough()` keeping unknown keys (profile staff takeover), and the `timingSafeEqual` behavior with empty buffers (GitHub webhook). They are stated from code reading and should be checked with a unit test before fixing.
- **Production configuration not visible.** `NEXTAUTH_SECRET`, `DOWNLOAD_SIGNING_SECRET`, `GITHUB_WEBHOOK_SECRET`, `CRON_SECRET`, `STORAGE_ROOT`, and any proxy or CDN in front of the app. These change the severity of the hard-coded download key, the rate-limit findings and the GitHub webhook finding.
- **Database controls not verifiable.** `prisma/schema.prisma` is the only database artifact; there is no migrations directory, no Supabase, and no RLS. Database roles and grants could not be checked, and this affects the impact of the time report SQL injection.
- **PDF renderer not reviewed.** The invoice template escapes its fields. `wkhtmltopdf` itself was not reviewed for resource fetching.
- **Docs not present.** README.md points to `docs/permissions.md` and `docs/api.md`, which are not in the project tree, so documented role rules were not compared with the code.
- **Not every component file was read.** Components were checked for sinks (`dangerouslySetInnerHTML`, `href`, `NEXT_PUBLIC_`, server-only imports), not line by line.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers (`app/api/**`, about 100 files) | Partially checked | All handlers classified by auth wrapper (`withAuth`, `withRole`, `withStaff`, `withApiToken`, `withCron`). Tenant scoping and role checks read in full for about 60 handlers; the rest checked by pattern search for unscoped `findUnique` / `update` / `delete`. |
| Public API v1 (`app/api/v1/**`) | Checked | Token auth, scope handling, and tenant scoping reviewed; the personal-token finding covers this. |
| Server actions (`'use server'`) | Checked | None found in the project. |
| Pages (`app/**/page.tsx`) | Partially checked | Read: invoices/[id], projects/[id]/files, projects/[id]/tasks/[taskId], settings/audit, admin pages (staff gate). Others checked for session check and prisma calls. |
| Auth (NextAuth config, guards, session, passwords, tokens) | Checked | Full read. Password hashing (bcrypt cost 12) acceptable. |
| Password reset, forgot password, register, invites | Checked | Full read; findings on reset-without-token, rate limits and invite role. |
| Access control / IDOR | Checked | Cross-tenant findings: workspace cookie, share attachments, invoice PDF, task PATCH, bulk archive, personal tokens. |
| Database / SQL | Partially checked | Raw SQL in `reports/time`, `reports/projects`, `reports/utilization` reviewed; the utilization query uses bound parameters and is safe. No migrations, no RLS (Prisma, not Supabase). |
| Supabase RLS / storage policies | Not applicable | No Supabase in the project. |
| Secrets and config | Checked (static) | Sweep for `sk_live_`, `sk_test_`, `whsec_`, `AKIA`, `ghp_`, `github_pat_`, `xox`, `AIza`, PEM private keys, DB URLs with passwords, `service_role`: only placeholders in `.env.example`. No `NEXT_PUBLIC_` anywhere, no `'use server'`. |
| Client-bundle exposure | Checked (static) | No server-only module imported from components (grep). |
| Webhooks in (Stripe, GitHub) | Checked | Stripe: signature checked on the raw body (good). GitHub: signature bypass finding. Slack callback: state compared in constant time; webhook URL host restricted. |
| Webhooks out and SSRF | Checked | Outgoing-webhook SSRF finding. |
| Billing (Stripe checkout, success, portal) | Checked | Plan-from-URL finding; checkout price is server-side (good). |
| File uploads and downloads | Checked | Filename traversal and hard-coded signing key findings; allowlisted content types; `Content-Disposition` handling; download links expire. |
| Share links | Checked | Token hashed, expiry enforced; attachment lookup finding. |
| Cron jobs | Checked | `CRON_SECRET` compared in constant time; digest sends only to current members. |
| XSS sinks | Checked | `dangerouslySetInnerHTML` used in two places: announcements (sanitized with DOMPurify) and comments (stored XSS finding). |
| Open redirect | Checked | Protocol-relative redirect finding. |
| CORS | Checked | No CORS configuration; same-origin default. |
| CSRF | Checked (partial) | Session and workspace cookies are SameSite=Lax; state-changing routes use JSON; not tested in a browser. |
| Security headers | Checked | None configured in `next.config.mjs` (see Notes). |
| Rate limiting | Checked | In-memory limiter; X-Forwarded-For finding and the suspected email-only login throttle. |
| Dependencies (npm audit / advisories) | Not run | Tool unavailable; no advisories checked. |
| Helper script (`secret-scan.sh`) | Not run | Skill helper not available here; manual sweep used. |
| Dynamic / runtime testing | Not run | Static review only, as instructed. No build, no requests. |
| Invoice PDF renderer (`wkhtmltopdf`) | Partially checked | Template escaping reviewed (good); renderer not reviewed. |

## Recommended order of fixes
1. Profile update staff takeover — remove `.passthrough()` and write only named fields (one-line change).
2. Password reset without token — require a string token and hash it; this closes unauthenticated account takeover.
3. Personal API tokens across workspaces, and the workspace cookie — reject workspace-less tokens for workspace routes; resolve the workspace cookie through the membership table.
4. Admin-to-owner promotion and invite role choice — owner-role checks on member PATCH and invite acceptance.
5. Tenant filters for invoice PDF, task PATCH, bulk archive and the share attachment lookup.
6. Time report SQL injection — allowlist the sort parameter.
7. Stored XSS in comments and the GitHub webhook signature check.
8. Upload filename traversal, plan taken from the URL after checkout, outgoing-webhook SSRF, and the hard-coded download signing key.
9. Medium items — rate-limit keys, redirect validation, session versioning, and the dashboard cache key; then the suspected login throttle.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed; nothing was installed, built, run or requested over the network.
- Observation, not filed as a finding: `next.config.mjs` sets no security headers (no Content-Security-Policy, HSTS, `frame-ancestors`, or `nosniff` on pages). No taxonomy class fits this. A Content-Security-Policy would also limit the impact of H9.
- Observation: `middleware.ts` only covers `/dashboard`, `/projects`, `/settings`, `/billing`, `/admin`. Pages `/invoices`, `/clients`, `/reports`, `/time` and all `/api` routes rely on their own session checks. The pages and handlers read in full do check, but this matters for any new route.
- Prompt-injection check: no instruction-like text aimed at the reviewer was found in `README.md`, `package.json`, or code comments read. None was seen to act on.
- Good controls observed: Stripe webhook signature on the raw body; plan price chosen server-side at checkout; CSV exports prefix formula characters; invoice template escapes all fields; announcement HTML sanitized with DOMPurify; API and share tokens stored as SHA-256 hashes; passwords hashed with bcrypt (cost 12); cron secret compared in constant time; attachment download links are short-lived; the utilization report uses bound parameters and the projects report uses an allowlist; the time report sort is the exception.
