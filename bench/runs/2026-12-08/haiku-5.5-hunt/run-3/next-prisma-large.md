# Security Audit — Cadence (next-prisma-large)
Date: 2026-12-08
Scope: `<project>` (static review of source, Prisma schema, config, env sample; not a git repository; no commit or branch)

## Executive summary
This is a multi-tenant SaaS (Next.js App Router, Prisma/PostgreSQL, NextAuth credentials login, Stripe, GitHub and Slack integrations). The review found 24 confirmed issues and 2 suspected issues. Three are critical: an anonymous attacker can take over an account through the password reset endpoint, any logged-in user can make themselves a platform staff member by editing their profile, and any personal API token gives read and write access to every workspace on the platform. Fifteen are high, including a SQL injection reachable by any logged-in member, a GitHub webhook whose signature check can be bypassed, several ways for a user to gain owner or admin rights in a workspace, a stored cross-site scripting path through comments, path traversal on file upload, and a Stripe plan upgrade that takes the plan from the URL. This week, fix the three critical issues first (they are small, local changes), then the SQL injection, the webhook check and the cross-tenant IDOR routes, and rotate any secrets that may have been deployed with the hardcoded fallback. Do not treat this as a clean bill of health: the review was static, several areas were only partly read, and dependencies were not audited.

## Confirmed findings

### [CRITICAL] Password reset works without a token (account takeover)
- **Where:** `app/api/auth/reset-password/route.ts` — `POST` (lines 17, 24–27, 32–39)
- **What's wrong:** The handler reads `token` from the request body, which may be missing, and then runs `prisma.user.findFirst({ where: { resetToken: token, resetTokenExpiresAt: { gt: now } } })`. When `token` is `undefined`, Prisma drops that condition, so the query matches any user who has a live reset token. The handler then sets that user's password.
- **Impact:** An anonymous visitor can change the password of an account that has a pending reset (requested in the last hour) and sign in as that user. The attacker can make a pending reset exist for a target email by calling forgot-password (limited to 3 per hour per address), or take over whichever account has a pending token.
- **Evidence:** Source: request JSON `{ "password": "<10+ chars>" }` with no `token`, unauthenticated. Sink: `findFirst` with the token filter dropped (line 24), then `passwordHash` overwritten (line 35). Path: body → `readJson` (no type check on `token`) → `findFirst` → `update`. Reachability: unauthenticated.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-640
- **Fix:** Reject a missing or non-string token before the query: `if (typeof token !== "string" || token.length < 20) throw new HttpError(400, "This reset link is invalid or has expired");`. Use `findUnique`/`findFirst` only with a validated string.
- **Status:** Confirmed

### [CRITICAL] Personal API tokens can read and change every workspace
- **Where:** `lib/db/scope.ts` — `tenantWhere()` (line 5), used through `lib/auth/api-token.ts` (lines 54–59) by `app/api/v1/projects/route.ts` (line 22), `app/api/v1/projects/[id]/route.ts` (lines 20, 32), `app/api/v1/clients/route.ts` (line 12), `app/api/v1/time-entries/route.ts` (line 23), `app/api/v1/invoices/route.ts` (line 13) and `app/api/v1/tasks/[id]/route.ts` (lines 21, 33)
- **What's wrong:** A token created without the workspace flag (the default in `app/api/account/tokens/route.ts`) has `orgId = null`, so `caller.orgId` is `undefined`. `tenantWhere` returns `{ ...where, orgId: undefined }`, and Prisma treats an undefined field as "no filter". Every v1 list, get and update therefore spans all tenants. The task routes use `project: { orgId: undefined }`, which has the same effect.
- **Impact:** Any user who creates a personal API token (with the default settings) can list and read projects, clients, invoices, time entries and tasks from every workspace on the platform, and can rename, re-describe or archive any project by ID.
- **Evidence:** Source: `Authorization: Bearer ck_…` header from any authenticated user. Sink: `tenantWhere(caller, …)` with `caller.orgId === undefined`, in list endpoints that need no ID at all. Path: `generateApiToken` (personal, `orgId: null`) → `withApiToken` sets `orgId: token.orgId ?? undefined` (api-token.ts:57) → `tenantWhere` (scope.ts:5). Reachability: any logged-in user, by creating their own token.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Make `tenantWhere` refuse an undefined org instead of passing it through, and scope personal tokens through their memberships, for example `orgId: { in: await memberOrgIds(userId) }`. The smallest correct change is the assertion in `tenantWhere` plus a membership-based scope for `orgId`-less tokens.
- **Status:** Confirmed

### [CRITICAL] Any user can make themselves platform staff (mass assignment in profile update)
- **Where:** `app/api/account/profile/route.ts` — `PATCH` (lines 25–32); schema `lib/validation/account.ts` — `profileSchema` (lines 23–28, `.passthrough()`)
- **What's wrong:** `profileSchema` is `.passthrough()`, so unknown keys survive validation, and the handler passes the whole parsed body to `prisma.user.update({ data })`. `isStaff` is a real column on `User`, so a request can set it.
- **Impact:** A user can grant themselves staff access. Staff can list every user's email (`app/api/admin/users/route.ts`), view every workspace's members, and override any workspace's plan (`app/api/admin/orgs/[id]/route.ts`), which is a full platform compromise. The same route also accepts `passwordHash`, `emailVerifiedAt`, `resetToken` and `resetTokenExpiresAt` as data.
- **Evidence:** Source: `PATCH /api/account/profile` with body `{ "isStaff": true }` from any logged-in user. Sink: `prisma.user.update({ data })` (line 28–31) with the unfiltered body. Reachability: any authenticated user.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915
- **Fix:** Remove `.passthrough()` and allow only the fields the UI needs: `z.object({ name, avatarKey }).strict()`, then update with explicit fields (`{ name: input.name, avatarKey: input.avatarKey }`).
- **Status:** Confirmed

### [HIGH] SQL injection in the time report sort parameter
- **Where:** `app/api/reports/time/route.ts` — `GET` (line 18); schema `lib/validation/reports.ts` — `timeReportQuerySchema` (line 15)
- **What's wrong:** `sort` is `z.string()` with no allowlist, and the value is placed into `ORDER BY` with `Prisma.raw(sort)`. Tagged-template parameters protect the values, not this identifier position.
- **Impact:** Any logged-in member can run arbitrary read-only SQL expressions against the database, including subqueries across all tenants (for example reading `"User"."passwordHash"` or `"Org"."stripeCustomerId"`). Results are not returned directly, but blind extraction through ordering and error-driven conditions is practical with 500 result rows.
- **Evidence:** Source: `GET /api/reports/time?from=…&to=…&sort=<expression>` (any member). Sink: `ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}` (line 18). Reachability: any authenticated user. Note: the sibling route `app/api/reports/projects/route.ts` is safe because it maps `sort` through an allowlist (`SORT_COLUMNS`).
- **OWASP:** A03:2021 Injection · **CWE:** CWE-89
- **Fix:** Use the same allowlist as the projects report: `const column = { hours: "minutes", entries: "entries", name: "label" }[sort] ?? "minutes";` and interpolate only the allowlisted value. Also validate `dir` (already an enum).
- **Status:** Confirmed

### [HIGH] GitHub webhook signature check can be bypassed
- **Where:** `lib/integrations/github.ts` — `verifyGithubSignature()` (lines 29–33); called from `app/api/hooks/github/route.ts` (lines 14–17)
- **What's wrong:** The check compares the provided signature with `expected.slice(0, provided.length)`, which is a prefix of the real HMAC, not the whole value. If the header is absent, `provided` is the empty string and `expected.slice(0, 0)` is also empty, so `timingSafeEqual` returns `true`. A forged signature can also be built one character at a time, because a prefix of any length is accepted.
- **Impact:** An unauthenticated attacker can post fake `push` events. Each commit message that contains `CAD-<taskId>` (with `closes`) moves a task to DONE and writes activity records in that workspace. Forged events also add misleading history to project activity feeds.
- **Evidence:** Source: unsigned `POST /api/hooks/github` with `X-GitHub-Event: push` and a body whose `repository.full_name` matches a `github.com/<owner>/<repo>` string in a project description. Sink: `prisma.task.update({ data: { status: "DONE" } })` (route line 68). Preconditions: the attacker must know a task ID (cuid) and the repository name linked to the project, both of which can leak through public repo names and shared links. Reachability: unauthenticated.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345
- **Fix:** Require the header and compare the full digest: `if (!header?.startsWith("sha256=")) return false; const given = Buffer.from(header.slice(7), "hex"); const want = Buffer.from(expected, "hex"); return given.length === want.length && timingSafeEqual(given, want);`
- **Status:** Confirmed

### [HIGH] A user can become workspace owner by switching workspaces (role taken from another workspace)
- **Where:** `lib/auth/session.ts` — `getSessionUser()` (lines 29–35 and 42)
- **What's wrong:** `orgId` comes from the `cadence_org` cookie (set by `app/api/session/switch-org/route.ts`, which does check membership), but `role` always comes from the user's oldest membership (`orderBy: createdAt asc`), not from the membership in the selected workspace. A user who is ADMIN in workspace A (oldest) and MEMBER in workspace B gets ADMIN rights in B as soon as they switch to B.
- **Impact:** A member of one workspace who is an admin in another can perform admin actions (invite, change plan, delete clients, revoke API tokens and others) in the second workspace, and in some cases promote themselves further (see the member-role finding below).
- **Evidence:** Source: the user's own membership rows plus the `cadence_org` cookie set via `POST /api/session/switch-org`. Sink: `role: membership.role` (line 42) with `orgId` from the cookie (line 35). Path: `switch-org` → cookie → `getSessionUser` → `withRole("ADMIN")` checks in e.g. `app/api/org/invites/route.ts`. Reachability: any authenticated user who belongs to two or more workspaces with different roles. Also noted: the cookie is not signed, so a user can set it to any org ID they know; the role then still comes from their oldest membership, which extends the cross-tenant exposure in the IDOR findings below.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Load the membership for the resolved org and use its role: `prisma.membership.findUnique({ where: { userId_orgId: { userId, orgId } } })`, and return `null` (or fall back to the oldest membership) when the cookie org has no membership.
- **Status:** Confirmed

### [HIGH] Workspace admins can promote anyone (including themselves) to owner, and demote owners
- **Where:** `app/api/org/members/[id]/route.ts` — `PATCH` (lines 16–33); schema `lib/validation/org.ts` — `updateMemberRoleSchema` (lines 21–23)
- **What's wrong:** The handler accepts any `Role`, including `OWNER`, and never checks that the caller is an owner when the new role is `OWNER`, or that the target is not an owner. Only `DELETE` has the owner check.
- **Impact:** An admin can make themselves owner (full control of the workspace, including billing and ownership transfer), and can demote the real owner to member. Owner lockout is possible because the "at least one owner" rule only exists in the delete path.
- **Evidence:** Source: `PATCH /api/org/members/<id>` with `{ "role": "OWNER" }` by an ADMIN. Sink: `prisma.membership.update({ data: { role } })` (line 27). Reachability: any ADMIN.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Before updating: if `role === "OWNER"` or `membership.role === "OWNER"`, require `roleAtLeast(user.role, "OWNER")`, and keep the at-least-one-owner check on demotion, as `DELETE` already does.
- **Status:** Confirmed

### [HIGH] Invitation acceptance lets the invitee choose any role, including owner
- **Where:** `app/api/invites/accept/route.ts` — `POST` (lines 10–13 and 43)
- **What's wrong:** The accept schema takes an optional `role` from the request body, and the membership is created with `role: body.role ?? invite.role`. The invitee's requested role replaces the role the inviter chose, and nothing checks it against the invite.
- **Impact:** Anyone who receives an invitation as a MEMBER (or ADMIN) can accept it as OWNER, then control the workspace. The invite email is matched, but the escalation happens after that check.
- **Evidence:** Source: `POST /api/invites/accept` with `{ "token": "<invite token>", "role": "OWNER" }` from the invited account. Sink: `tx.membership.create({ data: { role: body.role ?? invite.role } })` (line 43). Reachability: the invited person, after signing in with the invited email.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269
- **Fix:** Remove `role` from `acceptInviteSchema` and use `invite.role` only. If a client-side choice is needed, cap it at `invite.role`.
- **Status:** Confirmed

### [HIGH] Task update trusts the task ID, not the project it belongs to (cross-project and cross-workspace write)
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts` — `PATCH` (lines 21–31)
- **What's wrong:** The handler checks that the caller can see `projectId` (`findProjectForUser`), then updates `prisma.task.update({ where: { id: ctx.params.taskId } })` without checking that the task belongs to that project. `DELETE` in the same file does check (`projectId: project.id`), and `GET` uses `findTaskInProject`.
- **Impact:** Any logged-in user who can reach one project can edit the title, description, status, assignee and due date of any task in any workspace, if they know its ID.
- **Evidence:** Source: `PATCH /api/projects/<own project>/tasks/<other workspace's task id>` with a JSON body. Sink: `prisma.task.update` (line 28). Reachability: any authenticated user with one project. Task IDs are cuids and must be known, so this is an IDOR rather than an enumeration bug.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Use `findTaskInProject(project.id, ctx.params.taskId)` first, or update with `where: { id: ctx.params.taskId, projectId: project.id }` and check the count, as `DELETE` does.
- **Status:** Confirmed

### [HIGH] Bulk archive checks only the first task, then archives all listed tasks
- **Where:** `app/api/tasks/bulk-archive/route.ts` — `POST` (lines 11–17)
- **What's wrong:** The handler checks ownership of `taskIds[0]` only (`findTaskForUser`), then runs `prisma.task.updateMany({ where: { id: { in: taskIds } } })` with no organisation or project filter.
- **Impact:** A user can archive tasks in other workspaces by placing one of their own task IDs first in the list and then any number of foreign task IDs. The audit record only names the first project.
- **Evidence:** Source: `POST /api/tasks/bulk-archive` with `{ "taskIds": ["<own task>", "<other org task>", …] }`. Sink: `updateMany` (line 14–17) with no scope. Reachability: any authenticated user with one task.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Add the same scope to the update as to the check: `where: { id: { in: taskIds }, project: { orgId: user.orgId } }`, and check every ID, not only the first.
- **Status:** Confirmed

### [HIGH] Invoice PDF download has no workspace check (financial data across tenants)
- **Where:** `app/api/invoices/[id]/pdf/route.ts` — `GET` (lines 13–17)
- **What's wrong:** The invoice is loaded with `findUnique({ where: { id } })`, with no `orgId` filter. The only check, `invoice.client.orgId !== invoice.orgId`, compares the invoice with its own client and never with the caller's workspace.
- **Impact:** Any logged-in user can download a PDF of any workspace's invoice (client name and email, line items, amounts) if they know the invoice ID.
- **Evidence:** Source: `GET /api/invoices/<any invoice id>/pdf`. Sink: `renderInvoicePdf` output returned as an attachment (lines 19–28). Reachability: any authenticated user.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Use `prisma.invoice.findFirst({ where: tenantWhere(user, { id: ctx.params.id }), … })` as the other invoice routes do, and drop the self-comparison.
- **Status:** Confirmed

### [HIGH] Public share-link attachment download is not tied to the shared project
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts` — `GET` (lines 13–24)
- **What's wrong:** A valid share token proves that a project is shared, and the route checks that project. It then loads the attachment with `findUnique({ where: { id: params.attachmentId } })` and never checks that the attachment's task belongs to the shared project, or that it is in the same workspace as the link.
- **Impact:** Anyone holding a share link for one project (given to an external client) can download any attachment in any workspace if they know its ID, including files from other clients.
- **Evidence:** Source: `GET /api/share/<valid token>/attachments/<any attachment id>`. Sink: `readStoredFile(attachment.orgId, attachment.storageKey)` (line 24). Reachability: anyone with a share link (not necessarily authenticated).
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** Load the attachment with `where: { id: params.attachmentId, orgId: share.orgId, task: { projectId: share.projectId } }`.
- **Status:** Confirmed

### [HIGH] File upload allows path traversal through the file name
- **Where:** `lib/storage.ts` — `sanitizeName()` (line 7), used by `saveFile()` (lines 17–21) and read through `readStoredFile()` (line 25); attachment upload in `app/api/attachments/route.ts` (line 73)
- **What's wrong:** `sanitizeName` removes `../` once, in one pass. A name such as `....//....//x` becomes `../../x` after the single replacement, so the traversal survives. The result is joined to `STORAGE_ROOT/<orgId>/<folder>/`, and the returned storage key carries the same `../` segments.
- **Impact:** An authenticated user who can attach files to a task can write a file outside the task's folder, including into other folders of the same workspace or the storage root, with attacker-chosen bytes. Later reads with the same key can return those files. Depending on depth and process permissions, this can overwrite files the server relies on.
- **Evidence:** Source: multipart `file` field's `name` (client-controlled, `app/api/attachments/route.ts:73`). Sink: `fs.writeFile(path.join(STORAGE_ROOT, orgId, folder, fileName))` (storage.ts:18–20). Path: `file.name` → `sanitizeName` (single pass) → `path.join`. Content-type is restricted to an allowlist, but the bytes and the name are not. Reachability: any authenticated user who can upload to a task.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-22
- **Fix:** Do not use the client file name for the path. Store under a generated name (for example `randomUUID()` plus a fixed extension from the allowlist) and keep the original name only in the database, or resolve the final path and require it to start with the org's folder.
- **Status:** Confirmed

### [HIGH] Stored cross-site scripting through markdown links in comments
- **Where:** `lib/markdown.ts` — `renderMarkdown()` (line 22); rendered by `components/comments/CommentList.tsx` (line 48) with `dangerouslySetInnerHTML`
- **What's wrong:** The renderer escapes HTML first, which is correct, but then turns `[text](url)` into `<a href="url">` with the URL inserted unchanged. `javascript:` URLs are not rejected. The payload needs no parentheses or spaces, so the `[^)\s]+` pattern accepts it.
- **Impact:** Any workspace member can post a comment that runs script in the browser of everyone who opens that task, for example to call the API with their session or change their settings. Session cookies are httpOnly, but scripts can still act as the victim through same-origin requests.
- **Evidence:** Source: comment body `[open](javascript:fetch('/api/account/tokens',{method:'POST',…}))`-style payload (use no parentheses in the URL part if needed, e.g. `javascript:location='https://…'`). Sink: `dangerouslySetInnerHTML` with `renderMarkdown(comment.body)` (CommentList.tsx:48). Reachability: any workspace member can post; victims are other members who view the task.
- **OWASP:** A03:2021 Injection · **CWE:** CWE-79
- **Fix:** Allow only `http:`, `https:`, `mailto:` (and relative paths) in the link replacement, and render anything else as plain text. Keep the escaping. Alternatively, drop `dangerouslySetInnerHTML` and render the parsed tokens as React elements.
- **Status:** Confirmed

### [HIGH] Attachment download links can be forged with a hardcoded signing key
- **Where:** `lib/tokens.ts` — `DOWNLOAD_KEY` (line 3); used by `signDownload` (lines 13–15) and `verifyDownload` (lines 17–24); unauthenticated route `app/api/attachments/[id]/download/route.ts`
- **What's wrong:** When `DOWNLOAD_SIGNING_SECRET` is not set, the HMAC key falls back to a string committed to the repository (`cade…REDACTED`). The `??` operator also does not fall back when the variable is set to an empty string, which yields an empty HMAC key. The `.env.example` leaves the variable blank, so the fallback is the likely production value unless someone set it.
- **Impact:** Anyone who knows the repository can create valid download links for any attachment ID, with any expiry, and download the file without signing in. Combined with the attachment ID being returned to members, this allows cross-workspace file theft. This is conditional on the production environment not setting `DOWNLOAD_SIGNING_SECRET` to a strong value, which is not visible in the repository.
- **Evidence:** Source: public source code (`lib/tokens.ts:3`). Sink: `verifyDownload` accepts any `sig` produced with that key (`app/api/attachments/[id]/download/route.ts:16`). Reachability: unauthenticated, given an attachment ID.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798
- **Fix:** Throw at startup when the key is missing or shorter than 32 bytes, with no fallback: `const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET; if (!DOWNLOAD_KEY || DOWNLOAD_KEY.length < 32) throw new Error("DOWNLOAD_SIGNING_SECRET must be set");`. Rotate the key in any deployed environment and treat existing signed links as compromised.
- **Status:** Confirmed

### [HIGH] Plan upgrade trusts the plan name in the URL, not the paid Stripe session
- **Where:** `app/api/billing/success/route.ts` — `GET` (lines 12, 24, 27); `lib/validation/billing.ts` — `checkoutSuccessQuerySchema` (lines 8–11)
- **What's wrong:** The handler checks that the Stripe session was paid and belongs to the caller's workspace, but it sets the workspace plan from `query.plan`, which comes from the URL. The Stripe session's price is never compared with the plan. The session is also not marked as used, so the same session can be replayed.
- **Impact:** A workspace admin who pays for the cheapest plan can change the success URL to `plan=business` and get the business plan. The same session can be replayed to repeat the change.
- **Evidence:** Source: `GET /api/billing/success?session_id=<paid session>&plan=business` by an ADMIN of the paying workspace. Sink: `prisma.org.update({ data: { plan } })` (line 25–28). Reachability: any workspace admin who has completed one paid checkout.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-602
- **Fix:** Derive the plan from the session, not the URL: read the price ID from `session.line_items` (or `session.metadata.plan` set at checkout time, which Stripe signs) and map it with `planForPriceId`. Ignore `query.plan`.
- **Status:** Confirmed

### [HIGH] Server-side request forgery guard can be bypassed; webhook test returns the response body
- **Where:** `lib/net/guard.ts` — `assertPublicUrl()` (lines 25–31); `lib/net/fetch.ts` — `guardedFetch()` (lines 6–7); `app/api/webhooks/[id]/test/route.ts` — `POST` (lines 33–44) returns the body
- **What's wrong:** The guard checks the URL's host as a string against localhost, `.local`, `.internal` and IPv4 private ranges. It does not resolve the host, does not handle IPv6 literals (`[::1]`, `[::ffff:169.254.169.254]`), and `fetch` follows redirects by default. The webhook test route then returns the first 2000 characters of the remote response to the caller.
- **Impact:** A workspace admin can point a webhook at an internal address (for example `http://[::ffff:169.254.169.254]/…` for cloud instance metadata, or an internal service on an IPv6 literal) and read the response through `POST /api/webhooks/<id>/test`. Only admins can create webhooks, so the reachability is limited, but the reachable network is internal and the response is readable.
- **Evidence:** Source: `url` field of `POST /api/webhooks` or `PATCH /api/webhooks/<id>` (ADMIN). Sink: `fetch(assertPublicUrl(raw))` (guard.ts line 29 allows the literal; fetch.ts line 7 does not set `redirect: "error"`), with the body returned at webhooks/[id]/test/route.ts:44. Reachability: ADMIN role.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Resolve the hostname (`dns.lookup`) and check every returned address against private, loopback, link-local and mapped ranges; reject IPv6 literals in private ranges; pass `redirect: "error"` to `fetch`; and stop returning the remote body in the test response.
- **Status:** Confirmed

### [HIGH] Dashboard summary is cached without the workspace in the key (cross-tenant data)
- **Where:** `app/api/dashboard/summary/route.ts` — `GET` (line 7); compare `app/api/dashboard/workload/route.ts` (line 7), which includes `user.orgId`
- **What's wrong:** `cached("dashboard:summary", 60, () => computeSummary(user.orgId))` stores one result under a fixed key. The first workspace to load the summary is served to every other workspace for 60 seconds.
- **Impact:** Any logged-in user can see another workspace's counts (open tasks, overdue tasks, completed this week, minutes logged) if it was loaded within the last minute. This is a business-data leak across tenants and is timing-dependent, but it does not require any special access.
- **Evidence:** Source: `GET /api/dashboard/summary` by user A shortly after user B. Sink: returns `summary` computed for B's `orgId` (route line 8). Reachability: any authenticated user, during a 60-second window.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-200
- **Fix:** Use `` `dashboard:summary:${user.orgId}` `` as the key, matching the workload route.
- **Status:** Confirmed

### [MEDIUM] Open redirect through `//` in the post-login redirect
- **Where:** `lib/urls.ts` — `safeRedirect()` (line 14); used by `app/api/auth/continue/route.ts` (lines 5–6), reached from the login form (`components/auth/LoginForm.tsx` line 32) with `next` from `app/login/page.tsx` (line 15)
- **What's wrong:** The check is `target.startsWith("/")`, which accepts `//evil.example`. `new URL("//evil.example", req.url)` is an off-site URL.
- **Impact:** A link such as `/login?next=//attacker.example` sends a freshly signed-in user to an attacker-controlled site, which is useful for phishing after a real login.
- **Evidence:** Source: `next` query parameter. Sink: `NextResponse.redirect(new URL(safeRedirect(next), req.url))` (continue route line 6). Reachability: unauthenticated visitors can craft the link; the redirect runs after sign-in.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-601
- **Fix:** Reject protocol-relative and backslash forms: `if (!/^\/(?![\/\\])/.test(target)) return fallback;`.
- **Status:** Confirmed

### [MEDIUM] Rate limits on sign-in-related endpoints can be bypassed with a spoofed header
- **Where:** `app/api/auth/forgot-password/route.ts` — `clientIp()` (line 16) used on line 21; same pattern in `app/api/auth/register/route.ts` (lines 10, 25) and `app/api/auth/reset-password/route.ts` (lines 8, 13)
- **What's wrong:** The client IP is the first value of `X-Forwarded-For`, which the client controls, and it is used as the rate-limit key. The limiter itself is per process (see suspected findings).
- **Impact:** An attacker can change the header on each request and avoid the per-IP limits on password reset requests (10 per hour), sign-ups (5 per hour) and reset attempts (10 per 15 minutes), so the limits protect nothing against automated abuse. Per-account limits still apply to the reset request.
- **Evidence:** Source: `X-Forwarded-For: <new value>` per request. Sink: `rateLimit(\`forgot:ip:${clientIp(req)}\`, 10, 3600)` (line 21). Reachability: unauthenticated. The header is only trustworthy behind a proxy that overwrites it, and the repository does not say the app sits behind one.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-307
- **Fix:** Use the platform's connecting IP (for example `req.ip` in a proxy-aware setup, or the last `X-Forwarded-For` hop added by a trusted proxy), and configure the trusted proxy explicitly.
- **Status:** Confirmed

### [MEDIUM] Sessions survive password change and cannot be revoked
- **Where:** `lib/auth/options.ts` — `session: { strategy: "jwt", maxAge: 7 days }` (lines 15–18); password changes in `app/api/account/password/route.ts` (lines 26–33) and `app/api/auth/reset-password/route.ts` (lines 32–39)
- **What's wrong:** Sessions are stateless JWTs with a 7-day lifetime and no server-side record. Changing or resetting a password clears the reset token but cannot invalidate existing sessions, so a session stolen before the change keeps working until it expires.
- **Impact:** If an attacker holds a session cookie, a password change by the victim does not lock them out. There is also no way to sign out other devices.
- **Evidence:** Source: any previously issued session token. Sink: `getServerSession(authOptions)` accepts any valid, unexpired JWT (`lib/auth/session.ts` line 19). Reachability: any holder of a stolen session cookie.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-613
- **Fix:** Store a session version or `passwordChangedAt` on the user and reject tokens issued before it in the `jwt` callback; or move to database sessions. Shorten `maxAge` as a second layer.
- **Status:** Confirmed

### [MEDIUM] API tokens keep working after the holder leaves the workspace
- **Where:** `lib/auth/api-token.ts` — `withApiToken()` (lines 43–59)
- **What's wrong:** A workspace token (with `orgId` set) is checked only for revocation and expiry. The handler never checks that the token's user still has a membership in that workspace.
- **Impact:** A member who is removed from a workspace (or demoted from admin) keeps read and write access to that workspace through any workspace token they created, until the token expires or is revoked by someone who can see it.
- **Evidence:** Source: `Authorization: Bearer ck_…` from a removed user. Sink: `tenantWhere(caller, …)` with `caller.orgId` set (api-token.ts:57). Reachability: any former member who created a workspace token. Note: `DELETE /api/org/members/[id]` removes the membership but does not revoke `ApiToken` rows.
- **OWASP:** API2:2023 Broken Authentication · **CWE:** CWE-613
- **Fix:** On membership removal, revoke the user's workspace tokens (`apiToken.updateMany({ where: { userId, orgId }, data: { revokedAt: now } })`), and check membership in `withApiToken` for workspace tokens.
- **Status:** Confirmed

### [LOW] Password reset tokens are stored in plain text
- **Where:** `app/api/auth/forgot-password/route.ts` — `prisma.user.update` (line 40); schema `prisma/schema.prisma` — `User.resetToken` (line 60)
- **What's wrong:** The reset token is stored raw. Workspace invitations and share links use a SHA-256 hash, so this is inconsistent with the rest of the codebase.
- **Impact:** A read-only database leak exposes live reset tokens for up to one hour, which allows account takeover without the email.
- **Evidence:** Source: database read access. Sink: raw `resetToken` column compared in `reset-password/route.ts:25`. Reachability: requires database read access, so low severity.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-312
- **Fix:** Store `sha256(token)` in `resetToken` and compare hashes in `reset-password`, as `lib/tokens.ts` already provides.
- **Status:** Confirmed

### [LOW] Registration reveals whether an email is already in use
- **Where:** `app/api/auth/register/route.ts` — `POST` (lines 49–51)
- **What's wrong:** A duplicate email returns HTTP 409 with "An account with this email already exists", while the forgot-password route returns a neutral message. Sign-up reveals account existence.
- **Impact:** Anyone can check whether a person has an account with the service, which supports phishing and credential-stuffing targeting. Limited to the registration rate limit (which is bypassable, see above).
- **Evidence:** Source: `POST /api/auth/register` with a known email. Sink: P2002 mapped to 409 (line 50).
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-204
- **Fix:** Return the same response for new and existing emails (for example, send an email to the address with a sign-in link instead of revealing status), or accept the risk and document it.
- **Status:** Confirmed

## Suspected findings

### [LOW] Login and sign-up rate limits are per process, so they may not hold across instances
- **Where:** `lib/rate-limit.ts` — module-level `buckets` map (lines 7–9); used by `lib/auth/options.ts` (line 34) and the auth routes
- **What's wrong:** The limiter stores counters in memory in each Node process. Multiple instances, serverless functions or restarts each have their own counters.
- **Impact:** If the app runs on more than one instance, the login (10 per 15 minutes per email) and other limits are multiplied by the instance count.
- **Evidence:** Code shows an in-memory map. The deployment topology is not in the repository.
- **Missing to confirm:** Deployment configuration (number of instances, serverless vs. long-running server).
- **OWASP:** A07:2021 · **CWE:** CWE-307

### [LOW] Credential login is limited per email only, not per source address
- **Where:** `lib/auth/options.ts` — `authorize()` (line 34): `rateLimit(\`login:${email}\`, 10, 900)`
- **What's wrong:** The only sign-in limit is keyed on the email address. One source can try a password against many accounts without a per-IP limit.
- **Impact:** Credential stuffing or password spraying across many accounts is not limited by this control. The impact depends on whether the platform has a separate edge-level limit, which the repository does not show.
- **Evidence:** Source: many emails, one IP. Sink: `prisma.user.findUnique` and `verifyPassword` for each attempt.
- **Missing to confirm:** Any WAF or edge rate limit in front of `/api/auth/callback/credentials`.
- **OWASP:** A07:2021 · **CWE:** CWE-307

## Could not complete
- **Dependencies not audited:** `npm audit` / `pnpm audit` and the skill's helper script were not run (static review, no tools, no network). No CVEs were claimed.
- **Secret scan script not run:** `scripts/secret-scan.sh` is not available in this environment; the secret search was done with `grep` over source, `.env.example` and docs only. The `.env` files that may exist in the deployed environment, and the platform secret store, were not visible.
- **Runtime behaviour not exercised:** Findings that rely on Prisma semantics (undefined filters ignored, `ORDER BY` injection, the reset lookup) and on the cookie handling were derived from code and documented library behaviour, not by running the app. No test accounts or staging were used.
- **Production settings unknown:** `DOWNLOAD_SIGNING_SECRET`, `NEXTAUTH_SECRET`, `CRON_SECRET`, `STRIPE_WEBHOOK_SECRET`, `GITHUB_WEBHOOK_SECRET` and whether the app sits behind a proxy that rewrites `X-Forwarded-For` could not be checked.
- **Partly read:** the following were not read in full: `app/api/dashboard/workload/route.ts`, `app/api/cron/digest/route.ts` (beyond the first 60 lines), `lib/pdf.ts` (headless renderer configuration), `lib/notifications.ts`, `lib/activity.ts`, `lib/invoices/totals.ts`, `lib/reports/csv.ts` (read, formula escaping looks correct), most `components/**` (only sink search performed), most `app/**/page.tsx` bodies (only the auth call and tenant scoping of the invoice detail, admin and invite pages were read), `app/api/clients/route.ts` and `app/api/projects/[projectId]/activity`-style list routes (scoped by the same `tenantWhere` pattern, not read line by line).
- **Not reviewed:** `prisma/migrations` (none present in the repository), storage bucket policies (local disk storage only), the Stripe account configuration, and the `docs/` folder referenced by the README (not present in the project tree).

## Coverage
| Area | Status | Notes |
|---|---|---|
| Authentication (NextAuth credentials, JWT, reset, register, continue) | Checked | Findings: reset takeover, redirect, rate limit, session revocation, enumeration |
| Route guards (`withAuth`, `withRole`, `withStaff`, `withCron`, `withApiToken`) | Checked | Cron secret comparison uses `timingSafeEqual` (secure); API token hashing (secure) |
| Session and workspace scoping (`lib/auth/session.ts`, `lib/db/scope.ts`) | Checked | Findings: role from another workspace, undefined org filter |
| API route handlers (about 80 under `app/api`) | Checked (most) | Unwrapped handlers checked individually; wrapped handlers checked for tenant scope on ID-bearing routes |
| v1 public API (`app/api/v1/*`) | Checked | Critical cross-tenant finding; `v1/invoices` read |
| Server actions (`'use server'`) | Not present | No server actions found in the repository |
| Middleware (`middleware.ts`) | Checked | Matcher covers only `/dashboard`, `/projects`, `/settings`, `/billing`, `/admin`; pages not in the matcher call `getSessionUser()` themselves; API routes self-protect |
| Database schema (`prisma/schema.prisma`) | Checked | No Supabase RLS (Prisma app); no sensitive columns beyond those noted |
| Raw SQL | Checked | Found one injectable (time report), one safe allowlisted (projects report), one parameterised (utilization) |
| Webhooks (Stripe, GitHub, outgoing) | Checked | Stripe signature check correct; GitHub check broken; outgoing HMAC correct |
| Payments and plans | Checked | Plan taken from URL; staff plan override is staff-only |
| File upload, download, storage | Checked | Path traversal; download key fallback; share attachment IDOR |
| Share links | Checked | Token hashing and expiry correct; attachment route is the gap |
| Client-side XSS sinks | Checked | `dangerouslySetInnerHTML` used in 2 places; announcements sanitised with DOMPurify; comments not sanitised for links |
| SSRF surface | Checked | Webhook delivery, webhook test, Slack install, unfurl (unfurl is allowlisted and `redirect: "error"`) |
| Secrets and configuration | Checked | `.env.example` placeholders only; no real secrets found in source; hardcoded download key fallback found |
| Security headers | Not checked in depth | `next.config.mjs` sets no headers; not reported as a finding because the taxonomy has no matching class |
| Dependencies (npm audit) | Not run | Tools unavailable; static review only |
| Rate limiting | Checked | In-memory and header-keyed; findings listed |
| OAuth (Slack) | Checked | State cookie compared with `timingSafeEqual`; `returnTo` restricted to same origin |
| Staff console | Checked | Staff checks present; profile mass assignment can grant staff |
| Prompt injection in repository | None observed | README, `.env.example` and code comments contain no instructions aimed at the reviewer |

## Recommended order of fixes
1. Password reset without token (`app/api/auth/reset-password/route.ts`) — critical, one-line guard.
2. Profile mass assignment `isStaff` (`app/api/account/profile/route.ts`) — critical, strict schema.
3. Personal API token cross-tenant access (`lib/db/scope.ts`, v1 routes) — critical, assert org and scope tokens by membership.
4. Time report SQL injection (`app/api/reports/time/route.ts`) — high, allowlist sort.
5. GitHub webhook signature (`lib/integrations/github.ts`) — high, compare full digest.
6. Workspace role and membership checks (`lib/auth/session.ts`, `app/api/org/members/[id]/route.ts`, `app/api/invites/accept/route.ts`) — high.
7. Missing tenant scope on task, bulk-archive, invoice PDF and share-attachment routes — high, same pattern in each.
8. Attachment path traversal and hardcoded download key (`lib/storage.ts`, `lib/tokens.ts`) — high; rotate `DOWNLOAD_SIGNING_SECRET` where the fallback was in use.
9. Comment markdown link scheme (`lib/markdown.ts`) — high, allowlist schemes.
10. Stripe plan from session, not URL (`app/api/billing/success/route.ts`) — high.
11. SSRF guard and webhook test body (`lib/net/guard.ts`, `lib/net/fetch.ts`, webhook test route) — high.
12. Dashboard cache key (`app/api/dashboard/summary/route.ts`) — high, one-line fix.
13. Medium and low items (redirect, rate-limit key, session revocation, API token revocation on removal, reset token hashing, enumeration).

## Notes
- This audit is point-in-time, static and partial. It cannot prove the absence of vulnerabilities, and the application is not claimed to be secure.
- No production systems were tested; no customer data was accessed; no requests were sent to any service.
- Nothing was fixed or modified in the project.
- Several findings depend on Prisma's behaviour with `undefined` filter values (reset lookup, v1 tenant scope). This is documented library behaviour but was not exercised at runtime; a staging test with two accounts would confirm it quickly.
- The reset-token issue and the API-token issue are the first two to verify in a test environment, because they are reachable without any special account.
