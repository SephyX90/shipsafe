# Security Audit — Cadence (next-prisma-large)
Date: 2026-12-08
Scope: `<project>` (static read-only review; package `cadence` 0.14.2, Next.js 14.2.5 App Router, Prisma/PostgreSQL, NextAuth credentials with JWT sessions, Stripe, GitHub/Slack integrations). No git history available.

## Executive summary
This static review found 20 confirmed issues and 1 suspected issue. Three are critical: any logged-in user can become Cadence staff by sending one extra field when updating their profile; a personal API token reads and writes every workspace's data; and anyone holding any client share link can download any workspace's attachment if they know its ID. Several more let one customer's workspace reach into another's data, and let a regular member or an admin reach the Owner role. The two that matter most this week are the staff-escalation bug (`profile` update) and the personal-token cross-tenant bug (`v1` API), because both need nothing beyond a normal free account. Other high-impact items are a password-reset flow that can take over accounts, a GitHub webhook whose signature check can be skipped entirely, a billing flow that lets a customer keep a cheaper payment's plan level, and a SQL injection in the time report reachable by any member.

This week: block the `profile` mass-assignment and the v1 tenant bypass first, then close the share-attachment and reset-password paths, then the cross-tenant task and invoice lookups. Rotate `DOWNLOAD_SIGNING_SECRET` in every environment and confirm it is set. Nothing was fixed in this run; all fixes are proposals only.

This is a point-in-time static read. It cannot prove the absence of other vulnerabilities, and no runtime, database, dependency or live-environment checks were performed.

## Confirmed findings

### [CRITICAL] Any user can make themselves Cadence staff through the profile update
- **Where:** `lib/validation/account.ts` — `profileSchema`, line 28 (`.passthrough()`); sink `app/api/account/profile/route.ts` — `PATCH`, lines 28–31 (`prisma.user.update({ data })`)
- **What's wrong:** The profile update schema allows any extra field to pass through and writes the whole object to the user record. `isStaff` is a real column on `User`.
- **Impact:** Any signed-in user can send `{"isStaff": true}` and gain access to the staff console (`/admin`, the staff API routes), including workspace plan overrides and account lookups across all customers. Also lets them set `emailVerifiedAt`.
- **Evidence:** Source: request body of `PATCH /api/account/profile`. Path: `parseBody(req, profileSchema)` → zod `.passthrough()` keeps `isStaff` → `prisma.user.update({ data })`. Sink: the `User.isStaff` column, which gates `withStaff` (`lib/auth/guards.ts`) and `app/admin/*`. Reachability: any authenticated user (free sign-up is enough).
- **OWASP:** A01:2021 Broken Access Control / API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915
- **Fix:** Replace `.passthrough()` with an explicit allowlist: `z.object({ name, avatarKey }).strict()` (or `.strip()`), and pass only those keys to `prisma.user.update`.
- **Status:** Confirmed

### [CRITICAL] Personal API tokens read and write every workspace's data
- **Where:** `lib/db/scope.ts` — `tenantWhere()`, line 5; reached via `lib/auth/api-token.ts` line 57 (`orgId: token.orgId ?? undefined`). Affected endpoints: `GET /api/v1/projects`, `GET /api/v1/projects/:id`, `PATCH /api/v1/projects/:id`, `GET /api/v1/projects/:id/tasks`, `GET /api/v1/tasks/:id`, `PATCH /api/v1/tasks/:id` (`app/api/v1/tasks/[id]/route.ts` lines 21 and 33 use `project: { orgId: caller.orgId }`), `GET /api/v1/time-entries`, `GET /api/v1/clients`, `GET /api/v1/invoices`.
- **What's wrong:** A personal token has no workspace, so `caller.orgId` is `undefined`. `tenantWhere` spreads `{ orgId: undefined }`, which Prisma ignores, so the query has no workspace filter at all.
- **Impact:** Any user can create a personal `read`/`write` token (`POST /api/account/tokens` without `workspace`) and then list, read, and modify projects, tasks, clients, invoices and time entries in every workspace on the server. The docs say a personal token only reaches workspaces its owner belongs to (`docs/api.md`), and that workspace data is never visible across workspaces (`docs/permissions.md`).
- **Evidence:** Source: bearer token → `prisma.apiToken.findUnique`. Path: `token.orgId` is `null` for personal tokens → `caller.orgId = undefined` → `tenantWhere(caller, {})` returns `{ orgId: undefined }` → no filter. Sink: cross-tenant reads and `task.update` / `project.update` in the v1 PATCH routes. Reachability: any authenticated user who creates a personal token.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Resolve the caller's workspace explicitly for personal tokens (either require `orgId` for v1 or check membership of the requested record's `orgId` in `tenantWhere`), and make `tenantWhere` throw when `ctx.orgId` is missing instead of spreading `undefined`. Example: `if (!ctx.orgId) throw new HttpError(403, "Workspace required")`.
- **Status:** Confirmed

### [CRITICAL] Anyone with any share link can download any workspace's attachment
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts` — `GET`, lines 19–24 (`prisma.attachment.findUnique({ where: { id: params.attachmentId } })`)
- **What's wrong:** The share link is checked, and the project is checked against the link, but the attachment is loaded by ID alone. Nothing confirms the attachment belongs to the shared project or to the link's workspace.
- **Impact:** Any holder of any share link (for example, an external client with a read-only link to one project) can download any file from any workspace by ID, and can read its filename and content type. Attachment IDs are not secret.
- **Evidence:** Source: `attachmentId` path parameter. Path: `findActiveShareLink(token)` checks the link, `project` is found for the link's project, but `attachment` is then looked up globally. Sink: `readStoredFile(attachment.orgId, attachment.storageKey)` returns the file bytes. Reachability: anyone holding any unexpired share link.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Require the attachment to belong to a task in the shared project: `prisma.attachment.findFirst({ where: { id: params.attachmentId, orgId: share.orgId, task: { projectId: share.projectId } } })`.
- **Status:** Confirmed

### [HIGH] A user can sign in to any workspace by setting a cookie
- **Where:** `lib/auth/session.ts` — `getSessionUser()`, line 35 (`const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;`)
- **What's wrong:** The `cadence_org` cookie is taken as the active workspace without checking that the user is a member of it. The role comes from the user's first membership, not from the workspace named in the cookie.
- **Impact:** A user who belongs to one workspace (even as a Member) can set `cadence_org` to any other workspace's ID and act on that workspace with the role from their own membership (for example, as Owner if they own their own workspace). The `switch-org` route validates membership, but `getSessionUser` never re-checks the cookie.
- **Evidence:** Source: browser cookie `cadence_org`, which is not signed. Path: `getSessionUser` → `orgId` from cookie, `role` from `membership.findFirst` (first membership). Sink: every `tenantWhere(user, …)` and `user.orgId` call. Reachability: any authenticated user who knows a target workspace ID (IDs are cuids and can leak via invites and share and webhook responses).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639, CWE-863
- **Fix:** In `getSessionUser`, load the membership for the cookie's workspace (`membership.findUnique({ where: { userId_orgId: { userId, orgId: cookieOrgId } } })`) and fall back to the first membership only if it is absent; return `null` if the cookie's membership is missing.
- **Status:** Confirmed

### [HIGH] Password reset can be completed without a valid token, taking over an account
- **Where:** `app/api/auth/reset-password/route.ts` — `POST`, line 17 (`token` taken from the body unvalidated) and line 25 (`where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } }`)
- **What's wrong:** The `token` field is cast from JSON without a type check and used directly in a Prisma filter. If `token` is omitted, Prisma drops the filter. If it is an object such as `{"not": null}`, Prisma matches any row with a non-null token.
- **Impact:** Anyone can set the password of a user who has an outstanding, unexpired reset token (any user who requested a reset in the last hour), without having the token. The attacker cannot choose which account, but it is a full takeover of whichever account matches.
- **Evidence:** Source: JSON body `{"token": {"not": null}, "password": "..."}` or with `token` omitted. Path: `readJson` → cast → `prisma.user.findFirst({ where: { resetToken: token, ... } })` → `passwordHash` overwritten. Reachability: unauthenticated.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640
- **Fix:** Validate the token as a non-empty string before the query: `const token = typeof body.token === "string" ? body.token : null; if (!token) throw new HttpError(400, ...)`. Better: store `sha256(token)` (see the low finding below) and look up by hash.
- **Status:** Confirmed

### [HIGH] Admins can promote themselves to Owner and demote Owners
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH`, lines 16–27 (`withRole("ADMIN")`, `data: { role }`)
- **What's wrong:** The role change accepts any role (including `OWNER`) and applies to any membership in the workspace, including the caller's own and an Owner's. The `DELETE` handler in the same file checks owner rules; `PATCH` does not.
- **Impact:** A workspace Admin can make themselves Owner, which allows transferring the workspace, granting and removing Owners, and deleting the workspace. An Admin can also demote the real Owner. `docs/permissions.md` says only Owners can grant the Owner role or change another Owner's role.
- **Evidence:** Source: `PATCH /api/org/members/:id` with `{"role":"OWNER"}` on the caller's own membership ID. Path: `updateMemberRoleSchema` allows any `Role` → `membership.update({ data: { role } })`. Reachability: any ADMIN.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Before updating, require `roleAtLeast(user.role, "OWNER")` when `role === "OWNER"` or when the target's current role is `OWNER`, and reject changing one's own membership.
- **Status:** Confirmed

### [HIGH] Invitation acceptance lets the invitee choose any role, including Owner
- **Where:** `app/api/invites/accept/route.ts` — `POST`, line 43 (`role: body.role ?? invite.role`)
- **What's wrong:** The accepting user can override the role set by the inviter. `acceptInviteSchema` allows any `Role`, including `OWNER`.
- **Impact:** A person invited as a Member can join as Owner. `docs/permissions.md` says invited people join with the role chosen by whoever invited them.
- **Evidence:** Source: body field `role` on `POST /api/invites/accept`. Path: `roleSchema.optional()` → `membership.create({ data: { role: body.role ?? invite.role } })`. Reachability: any user with a valid invite token whose email matches.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Remove `role` from `acceptInviteSchema` and always use `invite.role`.
- **Status:** Confirmed

### [HIGH] Bulk archive can archive tasks in other workspaces
- **Where:** `app/api/tasks/bulk-archive/route.ts` — `POST`, lines 11–15 (`findTaskForUser` checks only `taskIds[0]`; `updateMany` uses `where: { id: { in: taskIds } }`)
- **What's wrong:** Only the first task ID is checked for workspace ownership. The `updateMany` filter does not repeat the check.
- **Impact:** Any authenticated user can archive tasks in any other workspace by putting one of their own task IDs first and the victim's task IDs after it.
- **Evidence:** Source: body `taskIds` array. Path: `findTaskForUser(user, taskIds[0])` passes → `prisma.task.updateMany({ where: { id: { in: taskIds } } })` with no org filter. Reachability: any authenticated user (requires one own task ID plus target IDs).
- **OWASP:** API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Add `project: { orgId: user.orgId }` to the `updateMany` where clause (as `bulk-assign` already does) and check the count matches `taskIds.length`.
- **Status:** Confirmed

### [HIGH] Project task update is not bound to the project in the URL
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts` — `PATCH`, lines 27–31 (`prisma.task.update({ where: { id: ctx.params.taskId }, data })`)
- **What's wrong:** The project is checked for the caller, but the task is updated by its own ID, with no check that the task belongs to that project or to the caller's workspace. The `GET` and `DELETE` handlers in the same file do scope the task.
- **Impact:** Any authenticated user can change the title, description, status, assignee and due date of any task in any workspace, given its ID.
- **Evidence:** Source: `taskId` path parameter with a valid own `projectId`. Path: `findProjectForUser` passes → `task.update({ where: { id } })`. Reachability: any authenticated user.
- **OWASP:** API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Use `prisma.task.updateMany({ where: { id: ctx.params.taskId, projectId: project.id }, data })` and return 404 when `count` is 0, or first load the task with `findTaskInProject`.
- **Status:** Confirmed

### [HIGH] Invoice PDF download works across workspaces
- **Where:** `app/api/invoices/[id]/pdf/route.ts` — `GET`, lines 13–17 (`prisma.invoice.findUnique({ where: { id: ctx.params.id } })`; the only check is `invoice.client.orgId !== invoice.orgId`)
- **What's wrong:** The invoice is loaded by ID alone. The check compares the invoice's workspace with its client's workspace, which is always the same for another workspace's invoice, so it does not check the caller.
- **Impact:** Any authenticated user can download any workspace's invoice as a PDF, including client names, email addresses, line items and totals.
- **Evidence:** Source: `id` path parameter. Path: `findUnique` → `renderInvoicePdf(renderInvoiceHtml(invoice))` → PDF response. Reachability: any authenticated user who knows an invoice ID.
- **OWASP:** API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Use `prisma.invoice.findFirst({ where: { id: ctx.params.id, orgId: user.orgId }, … })` (the pattern in `app/api/invoices/[id]/route.ts`).
- **Status:** Confirmed

### [HIGH] SQL injection in the time report sort parameter
- **Where:** `app/api/reports/time/route.ts` — `GET`, line 42 (`ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}`); input from `lib/validation/reports.ts` line 15 (`sort: z.string().default("minutes")`)
- **What's wrong:** The `sort` query parameter is any string and is inserted into SQL as raw text. Only `dir` is restricted to `asc`/`desc`.
- **Impact:** Any workspace member can inject SQL into the `ORDER BY` clause. Because the output is one sort order over aggregated rows, the attacker would use blind techniques (conditional subqueries that change the row order) to read any table the database user can access, including `User.passwordHash`, and the application database is reachable from this endpoint.
- **Evidence:** Source: `?sort=` on `GET /api/reports/time`. Path: `parseQuery` → `Prisma.raw(sort)` inside `$queryRaw` tagged template. Sink: PostgreSQL `ORDER BY`. Reachability: any authenticated member (not restricted to admins).
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Use an allowlist as the reports projects route does: `const SORT = { minutes: Prisma.sql\`minutes\`, entries: Prisma.sql\`entries\`, label: Prisma.sql\`label\` }` and fall back to `minutes`. Never pass request text to `Prisma.raw`.
- **Status:** Confirmed

### [HIGH] GitHub push webhook accepts requests with no signature
- **Where:** `lib/integrations/github.ts` — `verifyGithubSignature()`, lines 29–33 (`timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)))`); caller `app/api/hooks/github/route.ts` lines 13–17
- **What's wrong:** The provided signature is compared against only the first `provided.length` characters of the expected signature. If the header is missing, `provided` is empty, and comparing two empty buffers returns `true`.
- **Impact:** Anyone can POST a `push` event with no `X-Hub-Signature-256` header. The handler then closes tasks (sets status to `DONE`) and records activity events in any project whose description links the named repository, for any task ID the attacker puts in a commit message. The GitHub integration is documented as signature-protected.
- **Evidence:** Source: unauthenticated POST with `x-github-event: push` and no signature header, body with `repository.full_name` matching a project description and a commit message containing `closes CAD-<taskId>`. Path: `verifyGithubSignature` returns `true` → `task.update({ status: "DONE" })`. Reachability: unauthenticated, but needs a task ID and a matching repository name.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-347
- **Fix:** Reject when the header is missing and compare full-length digests: `if (!header || !/^sha256=[a-f0-9]{64}$/.test(header)) return false;` then `timingSafeEqual(Buffer.from(header), Buffer.from(\`sha256=${expected}\`))` with equal lengths.
- **Status:** Confirmed

### [HIGH] Billing success page applies a plan taken from the URL
- **Where:** `app/api/billing/success/route.ts` — `GET`, line 24 (`const plan = isPlanId(query.plan) ? query.plan : "team";`) and line 25–28 (`org.update({ data: { plan } })`)
- **What's wrong:** The plan written to the workspace comes from the `plan` query parameter, not from the Stripe subscription's price. The Stripe webhook (`app/api/hooks/stripe/route.ts`) derives the plan from the price correctly, but this route overwrites it.
- **Impact:** A workspace Admin can pay for a Team checkout and then change `plan=team` to `plan=business` in the success URL, getting Business features without paying for them. The override stays until the next subscription webhook.
- **Evidence:** Source: `GET /api/billing/success?session_id=…&plan=business` after a paid Team session for the same workspace. Path: `query.plan` → `org.update`. Reachability: any Admin with one paid checkout session for their workspace.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-639 (entitlement taken from client)
- **Fix:** Retrieve the subscription from Stripe (`stripe.subscriptions.retrieve`) and derive the plan with `planForPriceId` of its first item, as the webhook does. Ignore `query.plan`.
- **Status:** Confirmed

### [HIGH] Webhook test endpoint reads internal addresses and returns the response
- **Where:** `app/api/webhooks/[id]/test/route.ts` — `POST`, lines 33–44 (fetch with default redirect following; response text returned); guard `lib/net/guard.ts` — `assertPublicUrl()`, lines 25–31
- **What's wrong:** The URL check looks at the hostname text only, so IPv6 literals (for example `[::1]` or `[::ffff:a9fe:a9fe]`, which is `169.254.169.254`) are not blocked. Redirects are followed, so a public URL can redirect to an internal address after the check. The response body is returned to the caller.
- **Impact:** A workspace Admin can read responses from internal services and cloud metadata endpoints through the server (for example, instance credentials on hosts with a metadata service) and see the bodies, up to 2,000 characters per request.
- **Evidence:** Source: webhook URL set by an Admin via `POST /api/webhooks` (validated only by `assertPublicUrl`). Path: `guardedFetch(webhook.url)` → redirects followed → `res.text()` returned in the JSON body. Reachability: any workspace ADMIN.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Resolve the hostname to IP addresses and block loopback, link-local, private and IPv6 equivalents at connect time, use `redirect: "manual"` (or `"error"`) in `guardedFetch`, and do not return the response body from the test route.
- **Status:** Confirmed

### [HIGH] Stored XSS through markdown links in comments
- **Where:** `lib/markdown.ts` — `renderMarkdown()`, line 22 (`.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')`); rendered at `components/comments/CommentList.tsx` line 48 with `dangerouslySetInnerHTML`
- **What's wrong:** The link URL is inserted into `href` with no scheme check. HTML escaping stops attribute breakout but not `javascript:` URLs.
- **Impact:** A workspace member can post a comment with `[click](javascript:…)`. Any member who clicks it runs script in the app origin, with access to the page and to same-origin API calls (for example, creating tokens or changing roles on the victim's behalf). The session cookie itself is `httpOnly`, so the attacker can act as the victim but cannot read the cookie.
- **Evidence:** Source: comment body (`POST /api/tasks/:taskId/comments`, max 5,000 characters). Path: `escapeHtml` → link regex → `dangerouslySetInnerHTML`. Reachability: any workspace member; victims are other members who click the link.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** In the link replacement, allow only `https:`, `http:` and `mailto:` URLs (or relative paths starting with `/` and not `//`), and otherwise output the text without a link. Example: `const safe = /^(https?:|mailto:|\/(?!\/))/i.test(url) ? url : "#";`.
- **Status:** Confirmed

### [HIGH] Uploaded file names can escape the task folder (path traversal)
- **Where:** `lib/storage.ts` — `sanitizeName()`, line 7 (`name.replace(/\.\.\//g, "")`), used by `saveFile()` lines 17–21; caller `app/api/attachments/route.ts` line 73
- **What's wrong:** The sanitizer removes `../` once, not repeatedly. A name such as `....//` becomes `../` after the single pass, so traversal sequences survive. Backslashes and NUL are stripped, but forward slashes are not.
- **Impact:** A member who can upload to a task can write a file outside `STORAGE_ROOT/<orgId>/tasks/<taskId>`, including into another workspace's folder or to other paths on the server the process can write to. Deleting an attachment (`DELETE /api/attachments/:id`) uses the same key and can delete those files.
- **Evidence:** Source: multipart `file` field's `name` (for example `....//....//target`). Path: `sanitizeName` → `path.join(STORAGE_ROOT, orgId, folder, fileName)` → `fs.writeFile`. Sink: arbitrary file write. Reachability: any member who can upload attachments (the upload route checks task membership only). Type checks limit content, not the path. Not runtime-tested.
- **OWASP:** A01:2021 Broken Access Control / A03:2021 · **CWE:** CWE-22
- **Fix:** Use `path.basename(name)` and then replace anything outside `[A-Za-z0-9._-]` with `_`, or store every file under a random name (`randomUUID()` plus a sanitized extension) and keep the original name only in the database. Verify the resolved path starts with the storage root.
- **Status:** Confirmed

### [HIGH] Attachment signing key falls back to a value in source
- **Where:** `lib/tokens.ts` — line 3 (`const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cadence-download-signing-v1";`); `.env.example` line 13 (`DOWNLOAD_SIGNING_SECRET=""`)
- **What's wrong:** If the environment variable is unset, the HMAC key used for attachment download links is a constant committed to the repository. If it is set to an empty string (the `.env.example` default when copied as-is), the key is also empty, because `??` does not replace `""`.
- **Impact:** Anyone who can read the repository (or who knows the empty key) can forge download links for any attachment with any expiry date, and download any workspace's file by its ID (the same class of data as the share-link finding). Startup does not fail when the secret is missing.
- **Evidence:** Source: forged `?expires=<far future>&sig=<HMAC>` on `GET /api/attachments/:id/download`. Path: `signDownload` uses `DOWNLOAD_KEY`; `verifyDownload` accepts any matching signature. Reachability: unauthenticated once the key is known.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798 / CWE-321
- **Fix:** Throw at startup if `DOWNLOAD_SIGNING_SECRET` is missing or shorter than 32 characters (`if (!process.env.DOWNLOAD_SIGNING_SECRET) throw new Error(...)`), remove the literal fallback, and rotate the key in every environment. Treat any existing deployment that used the fallback as compromised for downloads.
- **Status:** Confirmed

### [MEDIUM] Open redirect after sign-in
- **Where:** `lib/urls.ts` — `safeRedirect()`, line 14 (`if (target.startsWith("/")) return target;`); used by `app/api/auth/continue/route.ts` line 6
- **What's wrong:** The check accepts any string starting with `/`, including `//host` (protocol-relative) and `/\host`, which browsers treat as external hosts.
- **Impact:** A link such as `/login?next=//attacker.example` sends a user who has just signed in to an external site. This is useful for phishing that looks like the Cadence sign-in.
- **Evidence:** Source: `next` query parameter on `/api/auth/continue` (set by `LoginForm` from `/login?next=`). Path: `safeRedirect("//attacker.example")` returns the input → `new URL(…, req.url)` → external host. Reachability: unauthenticated, but the victim must sign in first.
- **OWASP:** A01:2021 Broken Access Control (unvalidated redirect) · **CWE:** CWE-601
- **Fix:** Reject `//` and `/\` prefixes: `if (/^\/(?![\/\\])/.test(target)) return target;`.
- **Status:** Confirmed

### [LOW] Sessions stay valid after a password change
- **Where:** `app/api/account/password/route.ts` — `POST`, lines 26–33 (password updated, no session invalidation); `lib/auth/options.ts` lines 15–17 (JWT strategy, 7-day `maxAge`, no revocation list)
- **What's wrong:** Changing the password (or completing a reset) does not invalidate sessions that were already issued. The JWT is trusted until expiry, and `getSessionUser` only checks that the user still exists.
- **Impact:** If a session token was stolen, changing the password does not log the attacker out for up to seven days.
- **Evidence:** Source: an existing `next-auth` session cookie. Path: password changed → `getServerSession` still returns the old `uid` → `getSessionUser` succeeds. Reachability: any holder of a previously issued session token.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-613
- **Fix:** Store a `passwordChangedAt` (or a session version) on `User`, include it in the JWT in the `jwt` callback, and reject tokens issued before it.
- **Status:** Confirmed

### [LOW] Reset tokens stored in plain text
- **Where:** `prisma/schema.prisma` — `User.resetToken`, line 60 (`String?`); written at `app/api/auth/forgot-password/route.ts` line 40 (`resetToken: token`)
- **What's wrong:** The raw reset token is stored in the database. Invite and API tokens are stored as SHA-256 hashes, but reset tokens are not.
- **Impact:** Anyone who can read the database (a backup, a read replica, a leaked dump) can use live reset tokens to take over accounts for up to one hour.
- **Evidence:** Source: database read access. Path: `user.resetToken` → used directly in `reset-password`. Reachability: requires database read access.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-312
- **Fix:** Store `sha256(token)` in `resetToken` and compare hashes in `reset-password` (`where: { resetToken: sha256(token) }`), after also fixing the type check on `token`.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Rate limits on sign-up, forgot-password and reset-password trust a client-supplied IP header
- **Where:** `app/api/auth/register/route.ts` — `clientIp()`, line 10; same pattern in `app/api/auth/forgot-password/route.ts` line 16 and `app/api/auth/reset-password/route.ts` line 8
- **What's wrong:** The rate-limit key is the first value of `X-Forwarded-For`, which a client can set to any value. The limiter is also in-memory per process, so it does not hold across instances.
- **Impact:** If the app is reached directly, or the proxy appends rather than overwrites this header, an attacker can bypass the sign-up (5/hour), forgot-password (10/hour) and reset (10/15 min) limits and send mass reset emails or brute-force reset tokens.
- **Evidence:** Source: `X-Forwarded-For` header on each request. Path: `rateLimit("register:" + ip)` → bypassed by rotating the header. Reachability: unauthenticated.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-307, CWE-807
- **Missing to confirm:** The production proxy configuration (whether it overwrites `X-Forwarded-For`) and whether a shared store (Redis) is used in production. Note that the reset-token brute-force risk is low with a 64-hex token; the main risk is email spam and sign-up abuse.
- **Fix:** Read the client IP from the platform's trusted header (for example `request.ip` or the proxy's own header), and move the counters to a shared store.
- **Status:** Suspected

## Could not complete
- **npm / pnpm audit and dependency CVEs:** Not run. The audit tools are not available for this review, and no advisories were checked. Next.js is pinned to 14.2.5 and NextAuth to `^4.24.7`; these should be checked against current advisories. No dependency CVEs are claimed here.
- **Helper script and secret scanner:** `scripts/secret-scan.sh` was not available. Equivalent pattern searches were run by hand (Stripe, Supabase, AWS, GitHub, Slack, Google, private-key and DB-URL patterns). Only placeholder values in `.env.example` and `README.md` matched.
- **Runtime and live checks:** Not performed. No install, build, run, database access or network requests. Several findings (for example the reset-password type confusion, the path traversal, the GitHub signature bypass and the SSRF bypass) are established by code reading and should be reproduced on a local test instance with test accounts before fixing.
- **Git history:** Not available (the project is not a git repository in this environment), so committed-secret history and `.env` tracking could not be checked.
- **Files not read individually:** About 100 UI components and several route handlers (for example `dashboard/summary`, `projects/[projectId]/share` list, `reports/projects` beyond its query, `time-entries/[id]` detail paths, `org/invites/[id]`) were covered by pattern searches and by reading the shared guards, scope helpers and related routes, not line by line.
- **Rendered client bundle:** Not built. Client-side exposure was checked by grep: no `NEXT_PUBLIC_` variables, no `"use client"` file imports a server-only module (`prisma`, `auth`, `tokens`, `stripe`, `mail`, `storage`, `net`, `webhooks`, `integrations`), and no secret-looking value appears in client code.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Recon and stack detection | Checked | Next.js 14 App Router, Prisma/PostgreSQL, NextAuth (credentials, JWT), Stripe, Postmark, GitHub/Slack integrations. No Supabase in this project, so RLS analysis does not apply. |
| Middleware and route protection | Checked | `middleware.ts` protects `/dashboard`, `/projects`, `/settings`, `/billing`, `/admin`. API routes self-protect with `withAuth` / `withRole` / `withStaff` / `withApiToken` / `withCron`. Pages not in the matcher check the session themselves. |
| API route handlers | Checked (most) | All auth, org, admin, billing, webhook, attachment, share, invoice, project, task, comment, client, time-entry, export, report and v1 routes read. Some detail routes covered by pattern search only (see Could not complete). |
| Server actions (`"use server"`) | Checked | None found (searched the project). |
| Tenant scoping (`tenantWhere`, `findTaskForUser`, `findProjectForUser`) | Checked | Findings 2, 3, 4, 8, 9, 10. Consistent pattern in most routes; exceptions listed. |
| Database schema and migrations | Checked (partial) | `prisma/schema.prisma` read. No migrations directory in the repo. No database-level row security exists, so tenant isolation depends entirely on application code. |
| Supabase RLS | Not applicable | Project uses Prisma, not Supabase. |
| Authentication and sessions | Checked | Login, register, forgot/reset password, change password, JWT callbacks, cookies (`cadence_org`, Slack state), OAuth state check. Findings 1 (profile), 5, 19, 20 and the suspected rate-limit item (21). |
| Password hashing | Checked | bcryptjs, cost 12. Fine. |
| Secrets and configuration | Checked | `.env.example` placeholders only. No `.env` file present. Hard-coded fallback signing key found (finding 17). |
| Security headers / CSP | Observation only | `next.config.mjs` sets no security headers and there is no CSP. Not scored as a finding in this report; recommend a grouped Low finding when the app is hardened. |
| CORS | Checked | No CORS headers set; same-origin only. |
| CSRF | Checked (partial) | Cookie-authenticated state-changing routes rely on `sameSite: lax` and no origin check. Not scored separately. |
| Injection (SQL) | Checked | Raw SQL in `reports/time` (finding 11), `reports/projects` (allowlisted), `reports/utilization` (parameterized). |
| XSS | Checked | Markdown comments (finding 15), announcements sanitized with DOMPurify on render, invoice template escapes values. |
| SSRF | Checked | Unfurl route is restricted to allowlisted hosts with redirects disabled (safe). Webhook delivery and test route (finding 14). Slack webhook URL restricted to `hooks.slack.com`. |
| File upload and download | Checked | Path traversal (finding 16), signed download key (finding 17), attachment download (finding 3). Content-type allowlist present. |
| Webhooks (inbound) | Checked | Stripe: signature verified on raw body (correct). GitHub: broken verification (finding 12). |
| Payments / billing | Checked | Plan tampering via success URL (finding 13). Checkout price is server-side. Customer portal scoped to workspace. |
| CRON routes | Checked | `withCron` uses a constant-time comparison of `x-cron-secret`. Fine. |
| Open redirect | Checked | Finding 18. |
| Logging of secrets | Checked | Logs contain error objects and event names; no password or token logging found. `console.error(err)` in `errorResponse` may print internal errors in logs. Not scored. |
| Dependencies | Not audited | Audit tools not run (see Could not complete). |
| Business-logic races | Not checked | Seat and project limit checks are not transactional (`projects` POST, `invites` POST). Not a security boundary issue as reported; not scored. |
| Runtime / dynamic testing | Not performed | Static review only, by instruction. |

## Recommended order of fixes
1. Profile mass assignment (finding 1): allowlist fields in `profileSchema`. One-line change; blocks staff escalation.
2. Personal token tenant bypass (finding 2): make `tenantWhere` require `orgId` and resolve the workspace for personal tokens; re-test all `/api/v1` routes with a personal token from a second workspace.
3. Share-link attachment download (finding 3): scope the attachment to the shared project.
4. Password reset type confusion (finding 5): reject non-string tokens; then store hashes (finding 20).
5. Cross-tenant task and invoice lookups (findings 8, 9, 10): add `orgId` / `projectId` to the where clauses.
6. Workspace cookie check (finding 4) and role escalation in member PATCH and invite accept (findings 6, 7).
7. SQL injection in the time report (finding 11): allowlist `sort`.
8. GitHub signature (finding 12) and webhook test SSRF (finding 14).
9. Billing plan derived from Stripe (finding 13).
10. Markdown link scheme allowlist (finding 15), upload filename handling (finding 16), signing-key startup check and rotation (finding 17).
11. Medium and low items, then confirm the suspected rate-limit item against the production proxy.

## Notes
- No prompt-injection attempts were found in the repository. `README.md` and `docs/permissions.md` / `docs/api.md` are consistent with the code except where the findings above say otherwise; the docs were used to confirm intended permissions.
- No live secrets, tokens or customer data were found or included in this report. Placeholder values in `.env.example` (`sk_test_replace_me`, `whsec_replace_me`) are not findings.
- This audit is point-in-time and cannot prove the absence of vulnerabilities. No production systems were tested and no customer data was accessed.
- Findings in this report were not fixed. No files in the project were modified.
