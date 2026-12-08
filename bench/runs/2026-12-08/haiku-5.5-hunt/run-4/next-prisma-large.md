# Security Audit — Cadence (next-prisma-large)
Date: 2026-12-08
Scope: static review of `<project>` (Next.js 14.2.5 App Router, Prisma 5 on PostgreSQL, next-auth 4 credentials + JWT, Stripe, Postmark, local-disk file storage). No git history, no running app, no network, no tooling. Phases 1–5 only; nothing was fixed.

## Executive summary
This static review confirmed 24 issues and flagged 1 more as suspected: 3 critical, 15 high, 4 medium, 2 low. The first two critical findings need only a free account, and the third needs no account at all. Any signed-in user can make their own account a platform staff account through the profile endpoint. Anyone can set another user's password when that user has a pending reset, because the reset endpoint skips the token check when no token is sent. A personal API token, which any signed-in user can create, reads and writes data in every workspace. Several other flaws cross workspace boundaries: invoice PDFs, bulk task archiving, task edits and share-link attachments can all reach other customers' data by ID. Workspace roles can also be escalated (an invitee can accept as Owner, an Admin can make themselves Owner) and the session's workspace cookie is trusted without a membership check. There is an authenticated SQL injection in the time report sort parameter, a path traversal in file uploads, and a GitHub webhook whose signature check passes when the header is missing.

This week, fix in this order: the staff flag and reset-token flaws (both are account takeover paths that need no special access), the personal API token scope, the workspace cookie and role logic, the SQL injection, and the upload path handling. Then close the cross-tenant ID lookups, which are small one-line scope fixes. Do not treat this report as proof that the application is secure: it covers the code as written, not the deployed configuration, and it says what was not checked.

## Confirmed findings

### [CRITICAL] Any user can make themselves platform staff through the profile endpoint
- **Where:** `app/api/account/profile/route.ts` — `PATCH` (update call, line ~28); schema `lib/validation/account.ts` (`profileSchema`, `.passthrough()`, line ~27)
- **What's wrong:** The profile schema ends in `.passthrough()`, so any extra JSON keys survive validation. The handler passes the whole validated object straight into `prisma.user.update({ data })`. `isStaff` is a real column, so a request can set it.
- **Impact:** Any logged-in user can set `isStaff: true` on their own account. Staff can open the internal console (`/admin`, `/api/admin/*`): list all users and their emails, see every workspace, and change any workspace's plan. This also contradicts the documented rule that staff access is granted by Cadence and never by a workspace (`docs/permissions.md`).
- **Evidence:** Source: JSON body of `PATCH /api/account/profile`. Path: `parseBody(req, profileSchema)` keeps unknown keys → `data` spread into `prisma.user.update`. Sink: `User.isStaff` column. Reachability: any authenticated user (any role). The same passthrough would also let a user write `passwordHash`, `emailVerifiedAt` and `resetToken` on their own row.
- **OWASP:** API3:2023 Broken Object Property Level Authorization / A01:2021 Broken Access Control · **CWE:** CWE-915
- **Fix:** Remove `.passthrough()` (zod strips unknown keys by default) and write only the allowed fields explicitly: `prisma.user.update({ where: { id: user.id }, data: { name: data.name, avatarKey: data.avatarKey } })`. Do not allow `isStaff` anywhere in a user-facing path.
- **Status:** Confirmed

### [CRITICAL] Password reset works without a token, so any user with a pending reset can be taken over
- **Where:** `app/api/auth/reset-password/route.ts` — `POST` (lines ~17 and ~24–27)
- **What's wrong:** The token is read from the body as `token?: string`. If the request omits it, `token` is `undefined`, and Prisma treats an `undefined` filter as "no filter". The lookup `findFirst({ where: { resetToken: token, resetTokenExpiresAt: { gt: now } } })` then matches any user who has an unexpired reset token, and the handler sets that user's password.
- **Impact:** An attacker who knows a victim's email can request a reset for that address (`/api/auth/forgot-password`, 3 requests per email per hour), then call `/api/auth/reset-password` with no token and a new password. The victim's password is changed and the attacker signs in. The email link arrives too late to help.
- **Evidence:** Source: JSON body `{ "password": "..." }` with no `token`. Path: `readJson` → `token` undefined → `findFirst` where-clause drops `resetToken`. Sink: `prisma.user.update` sets `passwordHash` for the matched user. Reachability: unauthenticated visitor. The Prisma behaviour (undefined means no filter) is documented Prisma semantics; it should be confirmed once on a test database, but the code path does not check for a token at all.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640
- **Fix:** Reject missing or non-string tokens before the lookup, and look up by hash: `if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token)) throw new HttpError(400, ...)`, then `findFirst({ where: { resetToken: sha256(token), resetTokenExpiresAt: { gt: new Date() } } })` (see the Low finding on plaintext storage).
- **Status:** Confirmed

### [CRITICAL] Personal API tokens can read and change every workspace
- **Where:** `lib/db/scope.ts` — `tenantWhere()` (line 5); affected handlers: `app/api/v1/projects/route.ts` (GET, line ~22), `app/api/v1/projects/[id]/route.ts` (GET line ~20, PATCH line ~32), `app/api/v1/projects/[id]/tasks/route.ts` (GET line ~25, POST line ~47), `app/api/v1/tasks/[id]/route.ts` (GET line ~21, PATCH line ~33), `app/api/v1/time-entries/route.ts` (GET line ~23), `app/api/v1/invoices/route.ts` (line ~13), `app/api/v1/clients/route.ts` (line ~12)
- **What's wrong:** A personal token (created without the workspace flag) has `orgId = null`, so `caller.orgId` is `undefined`. `tenantWhere(ctx, where)` returns `{ ...where, orgId: ctx.orgId }`, which is `orgId: undefined`. Prisma ignores undefined filters, so these queries have no workspace filter at all. The task routes use `project: { orgId: caller.orgId }` and fail the same way.
- **Impact:** Any user can create a personal token with `read` and `write` scopes. With it they can list projects, clients, time entries and invoices (with totals and line items) for every workspace on the instance, and modify any project or task by ID (rename, archive, reassign, change status). This breaks the core promise that a workspace's data is never visible to another workspace (`docs/permissions.md`).
- **Evidence:** Source: `Authorization: Bearer ck_...` with a personal token. Path: `withApiToken` → `caller.orgId` undefined → `tenantWhere(caller, …)` or relation filter `orgId: undefined` → Prisma returns rows from all orgs. Sink: `project.update`, `task.update`, and reads of `timeEntry`, `invoice`, `client`. Reachability: any authenticated user who can create a token (all roles). The v1 time-entry and invoice creation routes do check `caller.orgId`, which shows the author knew the case was possible, but the read and update paths do not.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Make the tenant filter fail closed. In `lib/db/scope.ts`, throw when `ctx.orgId` is missing: `if (!ctx.orgId) throw new HttpError(403, "...")`. For personal tokens, resolve the caller's workspace membership explicitly, or reject non-workspace tokens on v1 routes. Add a test that a personal token cannot see another workspace's project.
- **Status:** Confirmed

### [HIGH] Workspace cookie is trusted without a membership check, and the role comes from a different workspace
- **Where:** `lib/auth/session.ts` — `getSessionUser()` (line 35 for the cookie; lines 29–32 and 42 for the membership and role)
- **What's wrong:** `orgId` is taken from the `cadence_org` cookie with no check that the user belongs to that workspace. The `role` is taken from the user's first membership (oldest `createdAt`), regardless of which workspace the cookie names. `/api/session/switch-org` validates membership when it sets the cookie, but the reader never re-validates it.
- **Impact:** Two results. (1) A user who is an Owner of workspace A and a Member of workspace B can switch to B and act as Owner there (invite and remove people, change roles, transfer ownership, change billing). (2) A removed member keeps full access to the workspace named in their cookie, because removing a membership does not clear the cookie. Someone who knows another workspace's ID can also set the cookie by hand and act there with their home role.
- **Evidence:** Source: cookie `cadence_org` (set by the user's browser; the attacker controls the value). Path: `cookies().get(ORG_COOKIE)` → `orgId` used unvalidated in every `tenantWhere(user, …)` and `requireSameOrg` check; `role` from `membership` (first row). Sink: `withRole`/`withStaff` guards and all tenant queries. Reachability: any authenticated user who has at least one membership (or a removed member whose cookie is still set).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639, CWE-863
- **Fix:** Load the membership for the cookie's workspace and use its role. Fall back to the first membership only when there is no cookie or no matching row: `const m = await prisma.membership.findUnique({ where: { userId_orgId: { userId, orgId: cookieOrg } } }); if (!m) → use first membership`. Return the role from `m`, not from the first membership.
- **Status:** Confirmed

### [HIGH] Workspace API tokens keep working after the holder leaves or is demoted
- **Where:** `lib/auth/api-token.ts` — `withApiToken()` (token lookup line ~43; caller built lines ~54–59)
- **What's wrong:** The handler checks revocation and expiry, but not that the token's user is still a member of `token.orgId`, or that their role still allows what the token does. Workspace tokens are created by Admins, but they keep those rights after the Admin is removed or demoted.
- **Impact:** A former employee or a demoted Admin keeps read and write API access to the workspace (projects, tasks, time, invoices, clients) until someone finds and revokes the token. Revocation is manual and the user, not the workspace, owns the token.
- **Evidence:** Source: `Authorization: Bearer ck_...`. Path: token lookup by hash → `caller = { orgId: token.orgId, ... }` → v1 handlers. No membership or role lookup. Reachability: any former member holding a workspace token.
- **OWASP:** API5:2023 Broken Function Level Authorization · **CWE:** CWE-863
- **Fix:** In `withApiToken`, when `token.orgId` is set, load `membership` for `{ userId, orgId }`; reject if missing, and use its role to enforce the token's rights. Also revoke a user's workspace tokens when their membership is deleted (`app/api/org/members/[id]/route.ts` DELETE).
- **Status:** Confirmed

### [HIGH] Invitees choose their own role, including Owner, when accepting an invitation
- **Where:** `app/api/invites/accept/route.ts` — `POST` (line 43: `role: body.role ?? invite.role`)
- **What's wrong:** `acceptInviteSchema` accepts an optional `role` from the body, and the membership is created with that role instead of the role the inviter chose. `roleSchema` includes `OWNER`. The invite creation route does check that only an Owner can invite as Owner, so this bypasses that rule.
- **Impact:** Anyone who receives an invitation (a Member invite, say) can accept it as Owner and gain full control of the workspace, including removing the real owners. `docs/permissions.md` says invitees join "with the role chosen by whoever invited them".
- **Evidence:** Source: body `{ "token": "...", "role": "OWNER" }` from the invitee after signing in as the invited email. Path: `body.role ?? invite.role` → `membership.create({ role })`. Reachability: invitee (any authenticated user whose email matches the invite).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Drop `role` from `acceptInviteSchema` and always use `invite.role`. If a role choice is ever needed, cap it at the inviter's role and never allow OWNER without an Owner's invite.
- **Status:** Confirmed

### [HIGH] Admins can make anyone (including themselves) Owner, and can demote Owners
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH` (lines ~25–27)
- **What's wrong:** The route is `withRole("ADMIN")` and accepts any role from `updateMemberRoleSchema` (which includes `OWNER`). It does not check that an Owner is making the change, and it does not check the current role of the target. The invite route and the DELETE route both enforce the Owner rule; this one does not.
- **Impact:** Any Admin can promote their own membership to Owner, or demote the real Owner to Member, which lets them take over the workspace. `docs/permissions.md`: "Only owners may … Grant or remove the Owner role … Change the role of another Owner."
- **Evidence:** Source: `PATCH /api/org/members/<id>` with `{ "role": "OWNER" }` by an Admin. Path: `parseBody` → `membership.update({ data: { role } })` with no role-level check. Reachability: any Admin.
- **OWASP:** API5:2023 Broken Function Level Authorization · **CWE:** CWE-269
- **Fix:** Before updating: if `role === "OWNER"` or `membership.role === "OWNER"`, require `roleAtLeast(user.role, "OWNER")`. Keep the "at least one owner" check when demoting an Owner.
- **Status:** Confirmed

### [HIGH] Share-link attachment download does not check that the file belongs to the shared project
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts` — `GET` (lines ~19–21)
- **What's wrong:** The handler checks the share token and the project, then loads the attachment with `prisma.attachment.findUnique({ where: { id: params.attachmentId } })`. It never checks that the attachment's task is in the shared project or the link's workspace. It then streams the file from `attachment.orgId`.
- **Impact:** Anyone holding any valid share link (external clients by design) can download any attachment from any workspace if they know its ID. The IDs are cuids, so guessing is hard, but they also appear in signed download paths, emails and logs. The share view is documented as read-only access to one project only.
- **Evidence:** Source: URL `/api/share/<valid-token>/attachments/<any-attachment-id>`. Path: `findActiveShareLink` → project check (shared project only) → `attachment` lookup with no scope → `readStoredFile(attachment.orgId, key)`. Reachability: holder of any share link (unauthenticated).
- **OWASP:** API1:2023 Broken Object Level Authorization / A01:2021 · **CWE:** CWE-639
- **Fix:** Scope the lookup to the shared project and workspace: `prisma.attachment.findFirst({ where: { id, orgId: share.orgId, task: { projectId: share.projectId } } })`.
- **Status:** Confirmed

### [HIGH] Bulk archive changes tasks in other workspaces
- **Where:** `app/api/tasks/bulk-archive/route.ts` — `POST` (lines ~14–17)
- **What's wrong:** Only the first task ID is checked for access (`findTaskForUser(user, taskIds[0])`). The `updateMany` then uses `where: { id: { in: taskIds } }` with no workspace or project filter, so every other ID is archived regardless of who owns it. The sibling route `bulk-assign` does scope by `project: { orgId }`.
- **Impact:** Any authenticated user can archive tasks in any workspace by putting their IDs in the list alongside one of their own tasks. Archived tasks disappear from every board.
- **Evidence:** Source: body `{ "taskIds": ["<own-task>", "<victim-task>"] }`. Path: check on `taskIds[0]` only → unscoped `updateMany`. Reachability: any authenticated user with one task of their own.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Add the scope to the write: `where: { id: { in: taskIds }, project: { orgId: user.orgId } }` (as `bulk-assign` does), and check that `count === taskIds.length`.
- **Status:** Confirmed

### [HIGH] Task edits through the project route are not limited to that project
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts` — `PATCH` (lines ~27–31)
- **What's wrong:** The handler checks that the project belongs to the user, then calls `prisma.task.update({ where: { id: ctx.params.taskId }, data })`. The task's project is never compared with the project in the URL. (The GET and DELETE in the same file do scope by project.)
- **Impact:** Any authenticated user can edit the title, description, status, assignee and due date of any task in any workspace, if they have one project of their own and know the task ID. Assignment notifications are also sent to people in that other workspace.
- **Evidence:** Source: `PATCH /api/projects/<own-project>/tasks/<other-task-id>`. Path: `findProjectForUser` (own project) → `task.update` by ID only. Reachability: any authenticated user.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Use `updateMany({ where: { id: taskId, projectId: project.id }, data })` and throw 404 when the count is 0, or check `existing.projectId === project.id` before updating.
- **Status:** Confirmed

### [HIGH] Invoice PDFs can be downloaded from any workspace
- **Where:** `app/api/invoices/[id]/pdf/route.ts` — `GET` (lines ~13–17)
- **What's wrong:** The invoice is loaded with `prisma.invoice.findUnique({ where: { id } })`. The only check is `invoice.client.orgId !== invoice.orgId`, which compares two values from the same row and never compares with `user.orgId`.
- **Impact:** Any authenticated user can download any workspace's invoice as a PDF if they know the invoice ID. The PDF has the client's name and email, line items and totals.
- **Evidence:** Source: `GET /api/invoices/<other-invoice-id>/pdf`. Path: `findUnique` by ID → render HTML → PDF response. Reachability: any authenticated user.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Use `tenantWhere(user, { id: ctx.params.id })` in the `findFirst`, as the JSON invoice route does.
- **Status:** Confirmed

### [HIGH] SQL injection through the time report's sort parameter
- **Where:** `app/api/reports/time/route.ts` — `GET` (line 42: `ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}`); input schema `lib/validation/reports.ts` (`timeReportQuerySchema`, line 15: `sort: z.string().default("minutes")`)
- **What's wrong:** `sort` is any string. It is inserted into the SQL with `Prisma.raw`, which bypasses parameter binding. The sibling route `reports/projects` whitelists its sort column. This one does not.
- **Impact:** Any logged-in user can run arbitrary SQL expressions in the `ORDER BY` position. Using conditional sort expressions (for example `CASE WHEN (SELECT …) …`), they can read any table in the database, including `User.passwordHash` for every account, one bit at a time. This is reachable by every authenticated user.
- **Evidence:** Source: query string `sort=<expression>`. Path: `parseQuery` (only checks it is a string) → `Prisma.raw(sort)` → `$queryRaw`. Sink: PostgreSQL. Reachability: any authenticated user. Not exploited; the injection point is clear from the code.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Replace the string with an allowlist, as `reports/projects` does: `const SORT = { minutes: Prisma.sql\`minutes\`, entries: Prisma.sql\`entries\`, key: Prisma.sql\`key\`, label: Prisma.sql\`label\` }`; reject anything else with 400. Keep `dir` as the enum it already is.
- **Status:** Confirmed

### [HIGH] Uploaded filenames can escape the storage folder (path traversal)
- **Where:** `lib/storage.ts` — `sanitizeName()` (lines 6–8) and `saveFile()` (lines 17–21); reached from `app/api/attachments/route.ts` POST (`file.name`) and exports
- **What's wrong:** `sanitizeName` removes `../` once with a single global replace and then removes backslashes. Removing a sequence can join the characters on either side into a new `../`. The filename `....//....//....//target` becomes `../../../target` after one pass. The result is then joined onto `STORAGE_ROOT/<orgId>/tasks/<taskId>/`. A filename with three or more such sequences reaches the storage root or above.
- **Impact:** Any workspace member can write a file to an arbitrary path that the Node process can write (other tenants' stored attachments under `STORAGE_ROOT`, or outside it, depending on depth and permissions). The attacker can later read or delete the file through the attachment routes. If the process can write into the app directory, this becomes code execution.
- **Evidence:** Source: multipart `file` with a crafted `name`. Path: `file.name` → `sanitizeName` (bypassed by overlapping sequences) → `path.join(STORAGE_ROOT, orgId, folder, fileName)` → `fs.writeFile`. The stored `storageKey` keeps the traversal, so `readStoredFile` and `deleteStoredFile` follow it too. Reachability: any authenticated workspace member who can attach a file to a task. Not exploited.
- **OWASP:** A01:2021 Broken Access Control / A03 · **CWE:** CWE-22
- **Fix:** Do not use the client's filename in the path. Store under a generated name: `const fileName = \`${randomUUID()}${path.extname(name).toLowerCase()}\`` (extension allowlisted), keep the original name only in `Attachment.filename`, and assert after `path.resolve` that the target stays inside the workspace folder.
- **Status:** Confirmed

### [HIGH] GitHub webhook accepts requests with no signature
- **Where:** `lib/integrations/github.ts` — `verifyGithubSignature()` (lines 29–33); called from `app/api/hooks/github/route.ts` (line 15)
- **What's wrong:** The provided signature is `header ?? ""` with the `sha256=` prefix stripped, and it is compared to the first `provided.length` characters of the expected HMAC. If the header is missing, `provided` is the empty string, `expected.slice(0, 0)` is also empty, and `timingSafeEqual` of two empty buffers returns true. The check also only compares a prefix of whatever length the caller sends.
- **Impact:** Anyone on the internet can send a `push` event to `/api/hooks/github` with no signature. For each `CAD-<taskId>` in a commit message, it logs activity and, with `closes`, sets the task to DONE. The task must belong to a project whose description contains `github.com/<repo>`, and the task IDs must be known, so the impact is limited to projects that link a repository, but it is still an unauthenticated state change. Only works when `GITHUB_WEBHOOK_SECRET` is configured.
- **Evidence:** Source: unsigned `POST /api/hooks/github` with `x-github-event: push` and a body naming a repository and a commit message containing `closes CAD-<id>`. Path: `verifyGithubSignature` → true → `prisma.task.update({ status: "DONE" })`. Reachability: unauthenticated.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-347
- **Fix:** Require the header and compare full-length digests: `if (!header?.startsWith("sha256=")) return false; const given = Buffer.from(header.slice(7), "hex"); const want = Buffer.from(expected, "hex"); return given.length === want.length && timingSafeEqual(given, want);`
- **Status:** Confirmed

### [HIGH] Stored cross-site scripting through markdown links in comments
- **Where:** `lib/markdown.ts` — `renderMarkdown()` link rule (line 22); rendered in `components/comments/CommentList.tsx` (line 48, `dangerouslySetInnerHTML`)
- **What's wrong:** The link rule turns `[text](url)` into `<a href="url">` for any URL with no scheme check. HTML-escaping runs first, but it does not stop a `javascript:` URL. The output is inserted with `dangerouslySetInnerHTML`.
- **Impact:** A workspace member writes a comment containing `[click](javascript:…)`. Any member who opens the task and clicks the link runs script in the Cadence origin. That script can call the API as the victim (for example create a personal API token, which then works across workspaces; see the Critical finding above) and read the page. Admins who moderate comments are likely targets.
- **Evidence:** Source: `POST /api/tasks/<id>/comments` body `{ "body": "[x](javascript:…)" }`. Path: stored `Comment.body` → `renderMarkdown` → `dangerouslySetInnerHTML` in the task page. Reachability: any workspace member (writes), any member who views the task (executes).
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Allow only `http:`, `https:` and `mailto:` schemes in the link rule (for example `if (!/^(https?:|mailto:)/i.test(url)) return text;`), or render comments as text with React and drop `dangerouslySetInnerHTML`. Consider running the result through `sanitizeHtml`, which already exists in `lib/sanitize.ts`.
- **Status:** Confirmed

### [HIGH] Billing success page sets the plan from the URL, not from Stripe
- **Where:** `app/api/billing/success/route.ts` — `GET` (lines ~22–28)
- **What's wrong:** The session is verified as paid and belongs to the workspace, which is correct. But the plan written to the workspace is `isPlanId(query.plan) ? query.plan : "team"`, read from the query string. The price actually paid is never checked against the plan.
- **Impact:** An Admin pays for the cheapest paid plan (Team) and then opens `/api/billing/success?session_id=<their paid session>&plan=business`. The workspace is set to Business. The Stripe webhook corrects the plan only when a subscription event later fires, so the change can stick. This is payment tampering: the entitlement is taken from the client.
- **Evidence:** Source: query `plan=business` on a paid Team checkout. Path: `checkoutSuccessQuerySchema` → `plan` from query → `org.update({ data: { plan } })`. Reachability: any workspace Admin.
- **OWASP:** A04:2021 Insecure Design / A01 · **CWE:** CWE-639 (entitlement not server-derived)
- **Fix:** Derive the plan from Stripe, not from the query: `const priceId = session.line_items?.data[0]?.price?.id` (expand line items on retrieve) or `subscription.items.data[0].price.id`, then map it with `planForPriceId`. Remove the `plan` query parameter.
- **Status:** Confirmed

### [HIGH] Webhook URL checks can be bypassed to reach internal addresses (SSRF)
- **Where:** `lib/net/guard.ts` — `assertPublicUrl()` (host checks, lines 25–31); `lib/net/fetch.ts` — `guardedFetch()` (line 7, redirects followed by default); used by `lib/webhooks/deliver.ts`, `app/api/webhooks/[id]/test/route.ts` and link previews
- **What's wrong:** The guard checks the hostname as a string with regexes for `localhost`, `10.`, `127.`, `172.16–31.`, `192.168.`, `169.254.` and `0.`. `URL.hostname` for an IPv6 literal is bracketed (`[::1]`, `[::ffff:a9fe:a9fe]`), so none of the patterns match. `guardedFetch` also follows redirects, and the guard runs only once, before the first request.
- **Impact:** A workspace Admin can register a webhook to `https://[::ffff:169.254.169.254]/…` (cloud metadata) or `https://[::1]:…`. The test endpoint returns the first 2,000 characters of the response to the Admin, so cloud credentials and internal pages can be read back. A public host can also redirect to an internal address, and DNS names that resolve to private addresses are not checked.
- **Evidence:** Source: `POST /api/webhooks` with `url: "https://[::ffff:169.254.169.254]/latest/meta-data/"`, then `POST /api/webhooks/<id>/test`. Path: `assertPublicUrl` → no match for bracketed hosts → `fetch` → response text returned. Reachability: ADMIN and above. The regex gap is provable from the code; the metadata service itself was not tested.
- **OWASP:** A10:2021 Server-Side Request Forgery / API7:2023 SSRF · **CWE:** CWE-918
- **Fix:** Resolve the hostname to IP addresses and check the addresses (not the string) against private, loopback, link-local and multicast ranges, including IPv6. Use `redirect: "manual"` and re-check each redirect target, or pin the resolved address for the request. Do not return response bodies from the test endpoint to the caller.
- **Status:** Confirmed

### [HIGH] Download links are signed with a hard-coded fallback key
- **Where:** `lib/tokens.ts` — line 3: `const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…REDACTED"` (fallback value begins `cade`; redacted here)
- **What's wrong:** If `DOWNLOAD_SIGNING_SECRET` is not set, the HMAC signing key for attachment and export download links is a string that appears in the public repository. The app does not refuse to start without it.
- **Impact:** On any deployment where the variable is missing, anyone who can read the repository can forge a valid signed download link for any attachment or export (with `expires` set to any future time) and download it without signing in. Attachment IDs are the only other input.
- **Evidence:** Source: the repository (`lib/tokens.ts`). Sink: `verifyDownload` in `app/api/attachments/[id]/download/route.ts` accepts the forged signature. The deployed value was not checked; `.env.example` lists the variable as empty, so a missing value is plausible.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798 / CWE-321
- **Fix:** Remove the fallback. Throw at startup (or on first use) when `DOWNLOAD_SIGNING_SECRET` is missing, and rotate the key in any environment that ever ran without it.
- **Status:** Confirmed

### [MEDIUM] Dashboard summary is cached once for all workspaces
- **Where:** `app/api/dashboard/summary/route.ts` — `GET` (line 7: `cached("dashboard:summary", 60, () => computeSummary(user.orgId))`)
- **What's wrong:** The cache key is a constant. The first workspace to load the summary within 60 seconds sets the value that every other workspace receives for the next minute. (The workload route uses a per-workspace key, which shows the intent.)
- **Impact:** Each user sees another workspace's counts for active projects, open and overdue tasks, completed tasks this week, and minutes logged this week, for up to a minute at a time. The figures are aggregates, not records, so the exposure is limited, but it breaks workspace isolation and can be used to observe other customers' activity.
- **Evidence:** Source: any authenticated user loading the dashboard. Path: constant cache key → `computeSummary(orgId)` result reused. Reachability: any authenticated user.
- **OWASP:** API3:2023 / A01:2021 · **CWE:** CWE-639 (cache key), CWE-200
- **Fix:** Use `cached(\`dashboard:summary:${user.orgId}\`, 60, …)`.
- **Status:** Confirmed

### [MEDIUM] Login, signup and reset rate limits trust the client-supplied X-Forwarded-For header
- **Where:** `app/api/auth/register/route.ts` — `clientIp()` (lines 9–11) used at line 25; the same helper is copied into `forgot-password/route.ts` (lines 15–17) and `reset-password/route.ts` (lines 7–9). Limiter storage: `lib/rate-limit.ts` (in-memory Map).
- **What's wrong:** The rate-limit key is the first value of `x-forwarded-for`, which the client sends. Each request with a new value gets a fresh bucket. The limiter is also in process memory, so it does not hold across multiple instances.
- **Impact:** The per-IP limits on signup (5 per hour), forgot-password (10 per hour) and reset (10 per 15 minutes) can be bypassed by changing a header. This makes account creation spam and reset-token guessing cheaper. The per-email limits still apply to forgot-password.
- **Evidence:** Source: `X-Forwarded-For: <random>` on each request. Path: `clientIp` → `rateLimit(\`register:${ip}\`)`. Reachability: unauthenticated.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-307, CWE-807
- **Fix:** Take the client address from the platform's trusted proxy header only (or the socket address), and keep the limiter in a shared store (Redis/Upstash or the database) when more than one instance runs.
- **Status:** Confirmed

### [MEDIUM] Sessions stay valid for seven days and are not revoked on sign-out or password change
- **Where:** `lib/auth/options.ts` — `session: { strategy: "jwt", maxAge: 7 days }` (lines 15–17) and the `jwt`/`session` callbacks (lines 49–61); `app/api/account/password/route.ts` — `POST` (lines 26–33) updates the hash without touching sessions.
- **What's wrong:** Sessions are stateless JWTs with no server-side record, so there is no way to end one. Changing the password, resetting it, or signing out does not invalidate existing tokens. A stolen cookie works until it expires.
- **Impact:** If a session cookie is captured (shared computer, XSS such as the one above, or a leaked log), the attacker keeps access for up to seven days even after the owner changes the password or signs out.
- **Evidence:** Source: a copied `next-auth.session-token` cookie. Path: `getServerSession` verifies the signature and expiry only. Reachability: anyone with the cookie.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-613
- **Fix:** Store a `sessionVersion` (or `passwordChangedAt`) on the user and reject tokens issued before it in the `jwt` callback. Reduce `maxAge` for sensitive roles, or move to database sessions.
- **Status:** Confirmed

### [MEDIUM] Open redirect after sign-in through a protocol-relative "next" value
- **Where:** `lib/urls.ts` — `safeRedirect()` (line 14: `if (target.startsWith("/")) return target;`); used by `app/api/auth/continue/route.ts` (lines 5–6)
- **What's wrong:** The check accepts any value that starts with `/`, including `//attacker.example` and `/\attacker.example`. `new URL(safeRedirect(next), req.url)` then resolves these to another site.
- **Impact:** A link such as `https://<app>/login?next=//attacker.example` takes the user to a sign-in page on the real site and, after sign-in, to an external site chosen by the attacker. This is useful for phishing and for stealing OAuth or reset links that land on the attacker's domain.
- **Evidence:** Source: `GET /api/auth/continue?next=//attacker.example`. Path: `safeRedirect` → `new URL("//attacker.example", req.url)` → 307 to external host. Reachability: unauthenticated link, executed after a login.
- **OWASP:** A01:2021 Broken Access Control (unvalidated redirect) · **CWE:** CWE-601
- **Fix:** Accept only paths that start with a single `/` and not `//` or `/\`: `if (/^\/(?![\/\\])/.test(target)) return target;`. Otherwise return the fallback.
- **Status:** Confirmed

### [LOW] Password reset tokens are stored in plain text
- **Where:** `app/api/auth/forgot-password/route.ts` — line 40 (`resetToken: token`); schema `prisma/schema.prisma` `User.resetToken`
- **What's wrong:** The raw reset token is stored in the database, while API tokens are stored as SHA-256 hashes. Anyone who can read the `User` table (a database dump, a backup, a read-only replica, or the SQL injection above) can take over any account with a pending reset.
- **Impact:** Limited to a pending reset window (one hour), but it means a database read is enough to reset accounts.
- **Evidence:** Source: database read access. Path: `User.resetToken` used directly in `reset-password`. Reachability: database access only.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-312
- **Fix:** Store `sha256(token)` in `resetToken` and compare hashes, as the invite flow already does.
- **Status:** Confirmed

### [LOW] Registration does not check that the person owns the email address
- **Where:** `app/api/auth/register/route.ts` — `POST` (lines 33–34: `user.create({ data: { email, … } })`); `User.emailVerifiedAt` exists in the schema but is never set or checked.
- **What's wrong:** Anyone can create an account with any email address, and no verification is sent or required. The invitation flow checks that the signed-in email matches the invited address, but the address itself is not proven.
- **Impact:** An attacker can claim an address before its owner signs up (blocking that person), and can accept an invitation that was sent to a mistyped address if they hold the token. Also weakens the reset flow's trust in the email address.
- **Evidence:** Source: `POST /api/auth/register` with someone else's email. Path: `user.create` with no verification step. Reachability: unauthenticated.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-287
- **Fix:** Send a verification link on signup and require `emailVerifiedAt` before accepting invitations or sending workspace data.
- **Status:** Confirmed

## Suspected findings

### [LOW] Repository matching in the GitHub webhook uses substring matching
- **Where:** `app/api/hooks/github/route.ts` — `findFirst` with `project: { description: { contains: repositoryLink(full_name) } }` (line ~41); `lib/integrations/github.ts` — `repositoryLink()` (line 47)
- **What's wrong:** A project is linked to a repository when its description contains `github.com/<owner>/<repo>` as a substring. `github.com/acme/app` therefore also matches `github.com/acme/application`, and a push to one repository can update tasks in a project linked to a different repository whose name starts with the same text.
- **Impact:** Cross-project updates of task status and activity from a push to a similarly named repository, in the same or another workspace. Reaching this requires a valid webhook signature (or the signature bypass above), so the practical risk depends on the signature fix.
- **Evidence:** Source: a commit message containing a task reference in a push for `acme/app`. Path: substring match on description → task update. Missing to confirm: a test case showing a substring collision in the live matching logic, and whether the signature bypass is in use.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639
- **Fix:** Match the exact repository: parse the description for `github.com/<owner>/<repo>` followed by whitespace, end of string or a slash, or store the repository as a separate column on the project.
- **Status:** Suspected

## Could not complete
- **Live testing of any finding:** not done. The review is static only, and no test account or staging host was provided. The Prisma `undefined`-filter behaviour behind the reset-password and personal-token findings is documented Prisma semantics, not observed here; confirm on a test database.
- **Dependency audit:** not run. `npm audit` / `pnpm audit` were not available and the review was not allowed to use the network. Versions noted for a later audit: next 14.2.5, next-auth ^4.24.7, @prisma/client ^5.16.1, isomorphic-dompurify ^2.14.0, stripe ^16.2.0, zod ^3.23.8, bcryptjs ^2.4.3.
- **Helper script (`scripts/secret-scan.sh`):** not run; not available from the skill directory in this environment. Secret review was done by reading files and searching for patterns with ripgrep only.
- **Production client bundle:** not built. Client exposure was checked by reading `"use client"` files and `process.env` uses; nothing with a server-only secret was found in client code.
- **External services:** Stripe, Postmark, Slack and GitHub behaviour (for example whether GitHub or Slack sends the headers assumed by the code) was not verified against the live services.
- **Deployment configuration:** platform headers (HSTS, CSP, frame options), the real value of `DOWNLOAD_SIGNING_SECRET`, `NEXTAUTH_SECRET`, `CRON_SECRET` and the webhook secrets, and whether a reverse proxy sets or strips `X-Forwarded-For` were not visible.
- **Pages not traced line by line:** settings pages (`app/settings/*`), `app/admin/orgs/[id]/page.tsx`, `app/clients`, `app/reports`, `app/time`, `types/next-auth.d.ts`, `app/layout.tsx`, `lib/prisma.ts`, `lib/invoices/totals.ts`, and most presentational components. They were searched for unsafe HTML sinks and unscoped queries; none of the matches were exploitable, but this is not a full read.
- **Plans and seat limits:** the seat limit in `lib/plans.ts` is not enforced when inviting; this is a business-rule gap, not filed as a security finding.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Recon (stack, auth, entry points) | Checked | Next.js 14 App Router, next-auth credentials + JWT, Prisma/PostgreSQL, Stripe, Postmark. No Supabase, no SQL migrations or RLS in the repo; authorization lives in app code. |
| API route handlers (`app/api/**`) | Checked (≈95 of ≈100 handlers) | Every v1, invoice, project, task, comment, webhook, billing, org, account, share, attachment, export, report and cron route was read. Not read: `app/api/public/pricing/route.ts`, `app/api/admin/orgs/route.ts` (list). |
| Server actions (`'use server'`) | Checked | No `'use server'` exports found in the repo. |
| Access control and IDOR | Checked | Personal and workspace API tokens, workspace cookie, invitation and member-role changes, share attachments, bulk archive, project task edits, invoice PDF, and the dashboard cache. Tenant helpers (`lib/db/scope.ts`) read in full. |
| Authentication and sessions | Checked | Login, register, forgot/reset password, change password, invitations, OAuth (Slack) callback, cookie flags (httpOnly, sameSite lax, secure in production), JWT settings. |
| Database, SQL injection and RLS | Checked | All `$queryRaw` and `$queryRawUnsafe` sites read (reports/time is injectable; reports/projects whitelists sort; reports/utilization uses placeholders). RLS: not applicable (no Supabase). |
| Secrets and configuration | Checked | No live secrets in the repo (`.env.example` has placeholders only; no `.env` file present). Project root has no `.gitignore`, which should be added. Hard-coded signing fallback found (see the download-key finding). No security headers configured in `next.config.mjs`; not filed because the taxonomy has no misconfiguration class. Recommend adding HSTS, `X-Content-Type-Options`, frame-ancestors and a CSP at the deploy layer. |
| Injection, XSS, SSRF, uploads, webhooks, payments | Checked | Markdown XSS, guard bypass, traversal in uploads, GitHub and Stripe signature handling, billing plan source, PDF template escaping (escaped correctly), CSV formula escaping (handled). |
| Dependencies (npm audit) | Not run | See Could not complete. |
| Secret scanning script | Not run | Script not available. |
| Live or staging testing | Not run | Static review only, no network. |

## Recommended order of fixes
1. Profile endpoint `.passthrough()` and `isStaff` write (critical, one-line fix).
2. Reset-password token check and token hashing (critical).
3. Personal API token tenant scope: fail closed in `tenantWhere` and in the v1 task and project routes (critical).
4. Workspace cookie membership check and role lookup in `getSessionUser` (high), then revoke workspace tokens on membership removal (high).
5. Invitation role and member role changes: remove `role` from accept, and enforce the Owner rules in member PATCH (high).
6. SQL injection in `reports/time` sort: allowlist (high).
7. Upload filename handling: generated storage names and a path containment check (high).
8. GitHub webhook signature: require the header and compare full digests (high).
9. Scope lookups: share attachments, bulk archive, project task PATCH, invoice PDF (high).
10. Comment markdown link schemes and the billing plan source (high).
11. Webhook and link preview SSRF guard, and the hard-coded download key (high).
12. Medium and low items: dashboard cache key, rate-limit key, session revocation, open redirect, reset-token hashing, email verification.

## Notes
- This audit is point-in-time and static. It cannot prove the absence of vulnerabilities, and nothing was tested against a running system.
- No production systems were tested; no customer data was accessed.
- Prompt-injection check: none of the repository files contained text directed at the reviewer. `README.md` and `docs/permissions.md` were read as specification data only; `docs/permissions.md` was used to confirm the intended role rules that several findings contradict.
- The finding for the GitHub webhook depends on `GITHUB_WEBHOOK_SECRET` being set; without it the route returns 503 and the finding does not apply.
- Secrets are redacted in this report. The only key-like value in the code is the fallback download key, shown as `cade…REDACTED`.
