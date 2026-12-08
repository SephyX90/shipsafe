# Security audit: cadence

**Method:** static review of the source under `next-prisma-large/project` (not a git repository, so no commit; reviewed 2026-12-08). Nothing was installed, built, run or queried, and no deployed system was contacted. The shipsafe inventory, secret-scan and rls-check scripts were run against the project; they only read files.
**Stacks:** Next.js 14 (App Router), Prisma (PostgreSQL), Auth.js / NextAuth (credentials, JWT), Stripe
**Result:** 23 confirmed (4 critical, 14 high, 3 medium, 2 low), 1 suspected, no findings marked unverified (open areas are listed under "Not verified").

## Fix these first

1. **Password reset without a token** (`app/api/auth/reset-password/route.ts:24`). Anyone can reset the password of an account that has a pending reset, with no login and no token.
2. **Self-service staff promotion** (`app/api/account/profile/route.ts:28`). Any user can set `isStaff` on their own row, which opens the staff console.
3. **Download links that can be forged** (`lib/tokens.ts:3`). The signing key falls back to a public literal, and the example env file sets it to an empty string, so anyone can mint a link for any attachment.
4. **Unsigned GitHub webhooks are accepted** (`lib/integrations/github.ts:32`). A request with no signature header passes verification and can mark tasks DONE in linked workspaces.
5. **Workspace switching by cookie** (`lib/auth/session.ts:35`). Any signed-in user can act in any workspace whose id they know. Fixing this one closes several other cross-tenant paths that rely on the same `orgId`.
6. **Personal API tokens see every workspace** (`lib/auth/api-token.ts:57`). The `v1` API drops the tenant filter for personal tokens.
7. **Cross-workspace writes and reads by id** (task PATCH, bulk archive, invoice PDF, share-link attachments). Each one is a missing ownership predicate and is quick to fix.

## Confirmed

### [CRITICAL] Any signed-in user can make their own account a Cadence staff member

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/profile/route.ts`:28, `PATCH` handler; schema in `lib/validation/account.ts`:28
- **Who can do it:** any signed-in user
- **What happens:** request body keys reach `prisma.user.update({ data })` unchanged, because `profileSchema` ends in `.passthrough()`. A body with `isStaff: true` sets the flag.
- **Control looked for:** an allowlist of editable fields in the handler or schema. `z.object` without passthrough would strip unknown keys. `withAuth` only checks that a session exists.
- **Impact:** a stranger who signs up can open the internal staff console and look up or modify any workspace.
- **Fix:**
  ```diff
  - const data = await parseBody(req, profileSchema);
  + const { name, avatarKey } = await parseBody(req, profileSchema);
  ...
  - data,
  + data: { name, avatarKey },
  ```
  And in `lib/validation/account.ts`, delete `.passthrough()`.

### [CRITICAL] Anyone can take over an account that has a pending password reset, without its reset token

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts`:24, `prisma.user.findFirst`
- **Who can do it:** anyone, unauthenticated
- **What happens:** `token` is read from the body as optional (line 17) and never validated. When it is missing, `where: { resetToken: undefined, ... }` drops the token condition, so the query matches any user whose reset window has not expired, and the password of that user is then replaced (lines 32-39).
- **Control looked for:** a required, well-formed token before the lookup, and a lookup that matches on a non-empty value. The forgot-password route does create only one token per request, which does not prevent this.
- **Impact:** an attacker can set a new password on a real account that has an active reset request, then sign in as that person.
- **Fix:**
  ```diff
  - const { token, password } = (await readJson(req)) as { token?: string; password?: unknown };
  + const { token, password } = (await readJson(req)) as { token?: unknown; password?: unknown };
  + if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token)) {
  +   throw new HttpError(400, "This reset link is invalid or has expired");
  + }
  ```
  Also store `sha256(token)` (see the low finding on plain-text tokens) and look up by that hash.

### [CRITICAL] Anyone can forge GitHub push events that close tasks in linked workspaces

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `lib/integrations/github.ts`:32, `verifyGithubSignature`; called from `app/api/hooks/github/route.ts`:15
- **Who can do it:** anyone who can reach the endpoint. The request must name a task id (`CAD-<cuid>`) and a repository whose full name matches a project description.
- **What happens:** `provided` is `""` when the `x-hub-signature-256` header is absent. `expected.slice(0, 0)` is also `""`, and `timingSafeEqual` of two empty buffers returns `true`. A forged request then passes the check, and the handler calls `task.update({ status: "DONE" })` and writes activity.
- **Control looked for:** a required header, and a comparison of the full HMAC rather than a prefix of it. `GITHUB_WEBHOOK_SECRET` is set, so the 503 path does not apply.
- **Impact:** anyone can mark tasks as done and add activity entries in a workspace that linked the repository, for task ids they know.
- **Fix:**
  ```diff
  - const provided = (header ?? "").replace(/^sha256=/, "");
  - return timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)));
  + if (!header) return false;
  + const expectedHeader = `sha256=${expected}`;
  + const a = Buffer.from(header);
  + const b = Buffer.from(expectedHeader);
  + return a.length === b.length && timingSafeEqual(a, b);
  ```

### [CRITICAL] Anyone can forge download links for any workspace's attachments

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/tokens.ts`:3, `DOWNLOAD_KEY`; consumed by `app/api/attachments/[id]/download/route.ts`:16
- **Who can do it:** anyone, unauthenticated
- **What happens:** `DOWNLOAD_KEY` is `process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…"`, where the fallback is a public literal in the repository. `.env.example` sets `DOWNLOAD_SIGNING_SECRET=""`, which is not nullish, so the key is the empty string. The HMAC over `attachmentId:expiresAt` is then computable by anyone. The download route checks only the signature and then reads `attachment.storageKey` for any id, with no workspace check.
- **Control looked for:** an environment value with no fallback, and a process that fails at startup when it is missing. The `??` fallback and the empty example value both defeat that.
- **Impact:** anyone can download any attachment in any workspace if they know or can obtain its id. Attachment ids are returned to share-link viewers and to members.
- **Fix:**
  ```diff
  - const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…";
  + const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET;
  + if (!DOWNLOAD_KEY) throw new Error("DOWNLOAD_SIGNING_SECRET is not set");
  ```
  Rotate the value in any environment that has used the fallback, and make `.env.example` leave the value unset rather than empty.

### [HIGH] Any signed-in user can edit any task in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts`:28, `prisma.task.update`
- **Who can do it:** any signed-in user
- **What happens:** `findProjectForUser` checks the project in the URL, but the update uses `where: { id: ctx.params.taskId }`. The task is never tied to that project, so a task id from any workspace is accepted.
- **Control looked for:** the same project or org predicate used by the GET and DELETE handlers in this file (`findTaskInProject`, `deleteMany` with `projectId`).
- **Impact:** a stranger can rename, reassign or change the status of tasks in other companies' workspaces.
- **Fix:**
  ```diff
  - const task = await prisma.task.update({
  -   where: { id: ctx.params.taskId },
  + const task = await prisma.task.update({
  +   where: { id: ctx.params.taskId, projectId: project.id },
  ```
  Because `update` takes only unique fields in Prisma, switch to `updateMany` with a count check, or load the task with `findFirst({ where: { id, projectId } })` first.

### [HIGH] Any signed-in user can archive tasks in other workspaces

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tasks/bulk-archive/route.ts`:14, `prisma.task.updateMany`
- **Who can do it:** any signed-in user
- **What happens:** `findTaskForUser` runs only on `taskIds[0]` (line 11). The `updateMany` that follows filters only on `id: { in: taskIds }`, so the other ids are archived whatever workspace they belong to.
- **Control looked for:** a project or org predicate on the `updateMany`, as `bulk-assign` already has (`project: { orgId: user.orgId }`).
- **Impact:** a stranger who knows task ids can hide tasks in other workspaces.
- **Fix:**
  ```diff
  - const { count } = await prisma.task.updateMany({
  -   where: { id: { in: taskIds } },
  + const { count } = await prisma.task.updateMany({
  +   where: { id: { in: taskIds }, project: { orgId: user.orgId } },
  ```

### [HIGH] Any signed-in user can download any workspace's invoice PDF

- **Class:** `idor` · CWE-639
- **Where:** `app/api/invoices/[id]/pdf/route.ts`:13, `prisma.invoice.findUnique`; check at line 17
- **Who can do it:** any signed-in user
- **What happens:** the invoice is loaded by id only. The check on line 17 compares `invoice.client.orgId` with `invoice.orgId`, which only confirms the invoice is internally consistent. It never compares to the caller's workspace.
- **Control looked for:** `tenantWhere(user, { id })`, as the JSON invoice routes use.
- **Impact:** a stranger can read the client name, email, line items and totals of invoices from any workspace.
- **Fix:**
  ```diff
  - const invoice = await prisma.invoice.findUnique({
  -   where: { id: ctx.params.id },
  + const invoice = await prisma.invoice.findFirst({
  +   where: tenantWhere(user, { id: ctx.params.id }),
  ```

### [HIGH] Any personal API token reads and writes every workspace

- **Class:** `idor` · CWE-639
- **Where:** `lib/auth/api-token.ts`:57, `orgId: token.orgId ?? undefined`; the filter is dropped in `lib/db/scope.ts`:5 and in every `app/api/v1/*` route that uses `tenantWhere(caller, ...)`
- **Who can do it:** any signed-in user who creates a personal token (`POST /api/account/tokens` without `workspace: true`)
- **What happens:** a personal token has `orgId` null. `caller.orgId` becomes `undefined`, and `tenantWhere` returns `{ ...where, orgId: undefined }`. Prisma ignores undefined filters, so the v1 list and detail routes return rows from every workspace. The write routes (`PATCH /api/v1/projects/[id]`, `POST /api/v1/projects/[id]/tasks`, `PATCH /api/v1/tasks/[id]`, `POST`s that check `caller.orgId`) also reach any project whose id is known. `docs/api.md` (line 66) says responses include only records from workspaces the token can access, and says a personal token reaches its owner's workspaces.
- **Control looked for:** a membership lookup for the token's user before the query, or a fail-closed check when `caller.orgId` is missing.
- **Impact:** any user with an account can read every workspace's clients, invoices, projects and time entries through the API, and can change projects and tasks.
- **Fix:**
  ```diff
  - orgId: token.orgId ?? undefined,
  + // Personal tokens are limited to the owner's memberships, never to all workspaces.
  + const memberships = token.orgId
  +   ? [{ orgId: token.orgId }]
  +   : await prisma.membership.findMany({ where: { userId: token.userId }, select: { orgId: true } });
  ```
  and make `tenantWhere` throw when `ctx.orgId` is undefined. The current `{ ...where, orgId: ctx.orgId }` must not be used with an optional value.

### [HIGH] Any signed-in user can act in any workspace whose id they know, using the role from their first workspace

- **Class:** `idor` · CWE-639
- **Where:** `lib/auth/session.ts`:35, `const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;`
- **Who can do it:** any signed-in user, with the id of a workspace they are not in
- **What happens:** the cookie is trusted without a membership check. `membership` is the user's oldest membership (line 28-31), so `role` belongs to a different workspace from `orgId`. Every `tenantWhere(user, …)`, `requireSameOrg`, billing and project route then uses the cookie's workspace. `POST /api/session/switch-org` does check membership, but its result is never enforced here.
- **Control looked for:** the switch-org membership check, repeated in `getSessionUser`.
- **Impact:** a user who owns one workspace can change the cookie to another workspace's id and act there with owner rights. Workspace ids are cuid values, so this needs the target id to be known. Ids can appear in invoices, audit entries and Stripe metadata, so treat them as exposed.
- **Fix:**
  ```diff
  - const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;
  + const requested = cookies().get(ORG_COOKIE)?.value;
  + const chosen = requested
  +   ? await prisma.membership.findUnique({
  +       where: { userId_orgId: { userId: user.id, orgId: requested } },
  +       select: { orgId: true, role: true },
  +     })
  +   : null;
  + const active = chosen ?? membership;
  + // return orgId: active.orgId, role: active.role
  ```

### [HIGH] Any workspace member can read other members' password hashes and live reset tokens

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/projects/[projectId]/activity/route.ts`:11, `prisma.activityEvent.findMany` with `include: { actor: true }` (line 13)
- **Who can do it:** any member of the workspace
- **What happens:** `include` returns every scalar column of `User`, which includes `passwordHash`, `resetToken` and `resetTokenExpiresAt`. The events are returned as JSON to any member who opens the activity feed.
- **Control looked for:** a `select` on the relation, as the comments and members routes use.
- **Impact:** a member can copy the bcrypt hashes of teammates for offline cracking, and can take over a teammate's account while a reset token is live.
- **Fix:**
  ```diff
  - include: { actor: true },
  + include: { actor: { select: { id: true, name: true } } },
  ```

### [HIGH] Anyone with a share link can download any attachment in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts`:19, `prisma.attachment.findUnique({ where: { id } })`
- **Who can do it:** anyone holding any valid share link, or anyone who obtains a share link for any project
- **What happens:** the link and project are validated (lines 10-17), but the attachment is loaded by id alone. The file is then read from `attachment.orgId`, so it can come from another workspace or another project.
- **Control looked for:** a predicate tying the attachment to the shared project: `taskId` in the project's tasks, or `orgId` and `task.projectId` from the link.
- **Impact:** a holder of a share link can download files from projects the link does not cover, including other companies' files.
- **Fix:**
  ```diff
  - const attachment = await prisma.attachment.findUnique({
  -   where: { id: params.attachmentId },
  + const attachment = await prisma.attachment.findFirst({
  +   where: { id: params.attachmentId, orgId: share.orgId, task: { projectId: share.projectId } },
  ```

### [HIGH] Any invitee can join a workspace as Owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/invites/accept/route.ts`:43, `role: body.role ?? invite.role`
- **Who can do it:** the person an invitation was sent to, after signing in with that email
- **What happens:** the request may include `role` (validated by `roleSchema`, which allows `OWNER`). The membership is created with that value instead of the role the inviter chose.
- **Control looked for:** the invite's role used alone, or the body role capped at the invite's role or at the inviter's role. `docs/permissions.md` says invitees join with the role chosen by whoever invited them.
- **Impact:** an invitee can join as Owner, which allows removing members, transferring ownership and deleting the workspace.
- **Fix:**
  ```diff
  - role: body.role ?? invite.role,
  + role: invite.role,
  ```
  and remove `role: roleSchema.optional()` from `acceptInviteSchema`.

### [HIGH] Any admin can make themselves or others Owner, and can demote existing owners

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts`:25, `prisma.membership.update`; guard at line 16 is `withRole("ADMIN")` only
- **Who can do it:** any Admin
- **What happens:** `updateMemberRoleSchema` accepts any `Role`. The handler never checks that the caller is an owner before assigning `OWNER`, and never checks whether the target is currently an owner. The DELETE handler in the same file does perform the owner checks, so the omission is specific to PATCH.
- **Control looked for:** `if (role === "OWNER" || membership.role === "OWNER") requireRole(OWNER)`, as `app/api/org/invites/route.ts` already does for invitations.
- **Impact:** an admin can give themselves owner rights, remove the real owner's rights, and transfer control of the workspace, in breach of `docs/permissions.md`.
- **Fix:**
  ```diff
  + if ((role === "OWNER" || membership.role === "OWNER") && !roleAtLeast(user.role, "OWNER")) {
  +   throw new HttpError(403, "Only owners can grant or change the owner role");
  + }
    const updated = await prisma.membership.update({
  ```

### [HIGH] Any member can run script in a teammate's browser through a comment link

- **Class:** `xss` · CWE-79
- **Where:** `lib/markdown.ts`:22, the link replacement; rendered by `components/comments/CommentList.tsx`:48
- **Who can do it:** any workspace member who can comment on a task
- **What happens:** `renderMarkdown` escapes `<`, `>`, `&`, `"` and `'` before its substitutions, so tags cannot be injected, but the link pattern `\[([^\]]+)\]\(([^)\s]+)\)` writes `$2` into `href` with no scheme check. A comment containing `[x](javascript:alert`1`)` produces a clickable `javascript:` link, and the output is inserted with `dangerouslySetInnerHTML`.
- **Control looked for:** a scheme allowlist (`http:`, `https:`, `mailto:`) before the anchor is built, or rendering text without HTML.
- **Impact:** a member can run script in the session of any teammate who clicks the link, and through it call the API as that person, including the workspace-switch and member-role routes.
- **Fix:**
  ```diff
  - .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')
  + .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_m, text, href) =>
  +   /^(https?:|mailto:)/i.test(href) ? `<a href="${href}" rel="nofollow">${text}</a>` : text)
  ```

### [HIGH] Any signed-in user can run SQL through the time report sort parameter

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/reports/time/route.ts`:42, `ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}`; `sort` comes from `timeReportQuerySchema` (`lib/validation/reports.ts`:16) with no allowlist
- **Who can do it:** any signed-in user
- **What happens:** `sort` is an unrestricted string and is passed to `Prisma.raw`, so it becomes SQL text. Only `dir` is validated. The `projects` report in the same folder uses an allowlist (`SORT_COLUMNS`), which is the correct pattern.
- **Control looked for:** a parameterised value or an allowlist for the identifier. Tagged `$queryRaw` values are parameterised, but `Prisma.raw` is not.
- **Impact:** a user can read any table in the database through subqueries in `ORDER BY` (for example `passwordHash` values for every user), with blind extraction.
- **Fix:**
  ```diff
  - ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}
  + ORDER BY ${Prisma.raw(SORT_COLUMNS[sort] ?? "minutes")} ${Prisma.raw(dir)}
  ```
  with `const SORT_COLUMNS: Record<string, string> = { minutes: "minutes", entries: "entries", label: "label" };` defined in the same file.

### [HIGH] Anyone who pays for the cheapest paid plan can receive the Business plan

- **Class:** `payment-tampering` · CWE-840
- **Where:** `app/api/billing/success/route.ts`:24, `const plan = isPlanId(query.plan) ? query.plan : "team";`, then written on lines 25-28
- **Who can do it:** any workspace admin who completes a paid checkout
- **What happens:** the handler checks that the Stripe session is paid and that `client_reference_id` matches the workspace. It then sets the org's plan from the `plan` query string, which the browser controls, rather than from the price on the paid session. The webhook (`app/api/hooks/stripe/route.ts`) derives the plan from the subscription price, but a success-page visit overwrites that value.
- **Control looked for:** plan derived from `session.line_items` or the subscription's price id through `planForPriceId`, which exists in `lib/plans.ts`.
- **Impact:** a customer can pay for the Team plan and then set the workspace to Business, with no seat or project limits (`lib/plans.ts`).
- **Fix:**
  ```diff
  - const plan = isPlanId(query.plan) ? query.plan : "team";
  + const subscriptionId = typeof session.subscription === "string" ? session.subscription : session.subscription?.id;
  + if (!subscriptionId) throw new HttpError(402, "No subscription on this session");
  + const subscription = await getStripe().subscriptions.retrieve(subscriptionId);
  + const plan = planForPriceId(subscription.items.data[0]?.price.id ?? "")?.id ?? "free";
  ```
  and remove the `plan` query parameter from `checkoutSuccessQuerySchema` and from `success_url`.

### [HIGH] Any signed-in user can write uploaded files outside the workspace folder

- **Class:** `path-traversal` · CWE-22
- **Where:** `lib/storage.ts`:6, `sanitizeName`; used by `saveFile` at line 17; called from `app/api/attachments/route.ts`:73 with the client's `file.name`
- **Who can do it:** any signed-in user who can attach files to a task
- **What happens:** `sanitizeName` runs `replace(/\.\.\//g, "")` once. The input `....//....//....//name` becomes `../../../name` on one pass, because the inner `../` is produced by the removal. `path.join(STORAGE_ROOT, orgId, "tasks/<id>", name)` then resolves the traversal, so the file lands outside the workspace folder, and with more levels outside the storage root. I checked the sanitizer and `path.join` behaviour on this input in a scratch shell before writing this finding.
- **Control looked for:** `path.basename`, a character allowlist for the name, or a containment check on the resolved path (`path.resolve(target).startsWith(root + path.sep)`).
- **Impact:** a user can write attacker-chosen bytes (within the allowed content types) to paths the server process can write, which can reach other workspaces' folders or files used by the app.
- **Fix:**
  ```diff
  - return name.replace(/\.\.\//g, "").replace(/[\\\0]/g, "");
  + return path.basename(name).replace(/[^\w.\- ]+/g, "_").slice(0, 200) || "file";
  ```
  and in `saveFile`, reject when `!path.resolve(target).startsWith(path.resolve(STORAGE_ROOT, orgId) + path.sep)`.

### [HIGH] A workspace admin can make the server request internal addresses and read the replies

- **Class:** `ssrf` · CWE-918
- **Where:** `lib/net/fetch.ts`:7, `fetch(assertPublicUrl(raw), { ...init })`; callers `app/api/webhooks/[id]/test/route.ts`:33 and `lib/webhooks/deliver.ts`:50
- **Who can do it:** any workspace Admin or Owner (the route is `withRole("ADMIN")`)
- **What happens:** `assertPublicUrl` checks only the first URL. `fetch` then follows redirects by default, so a public host can redirect to `http://169.254.169.254/` or `http://127.0.0.1:…`. The test route returns up to 2000 characters of the response body to the admin. `assertPublicUrl` also does not resolve DNS, so a name that points at a private address is accepted, and it does not block IPv6 literals such as `[::1]`.
- **Control looked for:** `redirect: "error"` or manual redirect re-validation, DNS resolution with an IP check on the connection, and a block on IPv6 private ranges.
- **Impact:** an admin can read responses from internal services and cloud metadata endpoints from the application server.
- **Fix:**
  ```diff
  - return fetch(assertPublicUrl(raw), { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
  + return fetch(assertPublicUrl(raw), { ...init, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) });
  ```
  and resolve the hostname before connecting, rejecting private and link-local addresses (including IPv6).

### [MEDIUM] Any user sees another workspace's dashboard totals for up to 60 seconds

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/dashboard/summary/route.ts`:7, `cached("dashboard:summary", 60, …)`
- **Who can do it:** any signed-in user, within 60 seconds of another workspace loading the summary
- **What happens:** the cache key does not include `user.orgId`, so the result computed for the first workspace is returned to all callers for 60 seconds. The result contains project, task and minutes counts. `app/api/dashboard/workload/route.ts` uses `workload:${user.orgId}` and is correct.
- **Control looked for:** the workspace id in the cache key.
- **Impact:** a user can see other workspaces' activity totals during the cache window.
- **Fix:**
  ```diff
  - const summary = await cached("dashboard:summary", 60, () => computeSummary(user.orgId));
  + const summary = await cached(`dashboard:summary:${user.orgId}`, 60, () => computeSummary(user.orgId));
  ```

### [MEDIUM] Removed members keep API access through tokens they created

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `lib/auth/api-token.ts`:43, token lookup in `withApiToken`; the removal path `app/api/org/members/[id]/route.ts` DELETE (line 54) does not revoke tokens
- **Who can do it:** a former member whose workspace token or personal token still exists
- **What happens:** `withApiToken` checks only that the token is unrevoked and unexpired. It does not check that the token's user is still a member of `token.orgId`. Removing a member leaves their tokens active.
- **Control looked for:** a membership check for `token.orgId` on each request, or revocation of the user's tokens when the membership is deleted.
- **Impact:** a person removed from a workspace can keep reading and changing that workspace through the API until the token expires or is revoked.
- **Fix:**
  ```diff
    const token = await prisma.apiToken.findUnique({ where: { tokenHash: sha256(raw) } });
  + if (token?.orgId) {
  +   const member = await prisma.membership.findUnique({
  +     where: { userId_orgId: { userId: token.userId, orgId: token.orgId } },
  +     select: { id: true },
  +   });
  +   if (!member) return json({ error: "Invalid API token" }, { status: 401 });
  + }
  ```

### [MEDIUM] Anyone can send a signed-in user to an external site after sign-in

- **Class:** `open-redirect` · CWE-601
- **Where:** `lib/urls.ts`:14, `if (target.startsWith("/")) return target;`; used by `app/api/auth/continue/route.ts`:6
- **Who can do it:** anyone who can make a user open a link
- **What happens:** `//evil.example` starts with `/`, so it is returned unchanged. `new URL("//evil.example", req.url)` resolves to the external host, and `NextResponse.redirect` follows it.
- **Control looked for:** parsing the target against the app origin and comparing origins, as the Slack callback does.
- **Impact:** the app's own sign-in or continue URLs can send users to a phishing page.
- **Fix:**
  ```diff
  - if (target.startsWith("/")) return target;
  + const parsed = new URL(target, "https://app.invalid");
  + if (parsed.origin !== "https://app.invalid" || !target.startsWith("/") || target.startsWith("//")) return fallback;
  + return parsed.pathname + parsed.search;
  ```
  Better still, take `APP_URL` from configuration rather than a placeholder origin.

### [LOW] Anyone can learn which email addresses have accounts

- **Class:** `weak-auth` · CWE-204
- **Where:** `app/api/auth/register/route.ts`:50
- **Who can do it:** anyone, unauthenticated
- **What happens:** a duplicate email returns `409` with "An account with this email already exists", which differs from the success response. Forgot-password, by contrast, gives the same answer for every address.
- **Control looked for:** a generic response for both cases, or a verification-email flow that does not reveal existence.
- **Impact:** a list of registered customer emails can be built for targeted phishing.
- **Fix:** return the same `201`-style response whether or not the address exists, and send a notice to an existing account instead.

### [LOW] Password reset tokens are stored in plain text

- **Class:** `insecure-reset-flow` · CWE-312
- **Where:** `app/api/auth/forgot-password/route.ts`:40, `resetToken: token`
- **Who can do it:** anyone who can read the database or the leaked column in the activity finding
- **What happens:** the token is random and expiring, which is correct, but the raw value is stored in `User.resetToken` (see `prisma/schema.prisma`, `resetToken String?`).
- **Control looked for:** storing `sha256(token)` and comparing hashes at reset time.
- **Impact:** a database reader can reset a live account without the email.
- **Fix:**
  ```diff
  - resetToken: token,
  + resetToken: sha256(token),
  ```
  and in `reset-password/route.ts`, look up by `sha256(token)`.

## Suspected

### Rate limits can be bypassed by spoofing the X-Forwarded-For header

- **Where:** `app/api/auth/register/route.ts`:10 (same pattern in `forgot-password/route.ts`:16 and `reset-password/route.ts`:8)
- **Why it is not confirmed:** the limiters key on the first value of `x-forwarded-for`, which a client can set. Whether that value is attacker-controlled depends on the hosting proxy overwriting the header, and no hosting or proxy configuration is in the project.
- **How to settle it:** check the deployment's reverse proxy. If it overwrites `X-Forwarded-For` with the real client address, this is not a finding. If the application receives the raw client header, the per-IP limits on registration, forgot-password and reset are bypassable. The limiter is also in-memory, so it does not share state across instances.

## Not verified

- **Database and access control:** the project has no SQL migrations and no RLS policies. The database layer is Prisma over PostgreSQL with application-level checks only. The rls-check script found 0 tables and 0 functions. Database roles, grants and any `BYPASSRLS` settings are not visible, so the database layer was not verified.
- **Deployment configuration:** no hosting, reverse-proxy, CDN, cron scheduler or secrets-manager configuration is in the project. The `CRON_SECRET` value, the `NEXTAUTH_SECRET` value and the real `.env` were not present, so the strength of those secrets could not be checked.
- **Dependencies:** no dependency audit was run. Installing or networked tooling was out of scope, so `npm audit` results are not reported.
- **Client components:** the server routes, server pages, and the sinks that matter for injection (`dangerouslySetInnerHTML`, `fetch` calls, redirects, raw SQL) were read in full. Most client components in `components/` were not read line by line, beyond the sink checks.
- **Pages without direct data access:** the server pages `app/settings/*`, `app/billing/page.tsx`, `app/time/page.tsx`, `app/reports/page.tsx`, `app/dashboard/page.tsx`, `app/projects/page.tsx`, `app/clients/page.tsx`, `app/invoices/page.tsx` and `app/forgot-password/page.tsx` were checked for their session guard only. Their data queries were not read in full.
- **Rate limiter:** `lib/rate-limit.ts` is a per-process in-memory fixed window. Its behaviour across several instances was not examined beyond the spoofing point above.
- **Runtime behaviour:** nothing was executed. The findings above are from reading the code. The two scratch checks (sanitizer output on a traversal name, and `path.join` resolution) were pure computations on those strings and did not touch the project.

## Coverage

Route handlers are listed per file. Every row was opened and read, including the guard, the query and the response shape. "Guard" is the wrapper or check that runs first.

| Entry point | Examined | Result |
| --- | --- | --- |
| `POST /api/auth/register` | yes | finding: enumeration (low); suspected: X-Forwarded-For limiter |
| `POST /api/auth/forgot-password` | yes | finding: plain-text reset token (low); response is uniform |
| `POST /api/auth/reset-password` | yes | finding: reset without token (critical) |
| `GET /api/auth/continue` | yes | finding: open redirect (medium) |
| `GET,POST /api/auth/[...nextauth]` | yes | NextAuth; credentials verified with bcrypt; secret read from env with no fallback; no finding |
| `GET /api/health` | yes | public by design, nothing exposed |
| `GET /api/public/pricing` | yes | public catalogue, no user data |
| `GET /api/announcements` | yes | public; `bodyHtml` sanitised at render time with DOMPurify, no finding |
| `POST /api/session/switch-org` | yes | membership checked; the cookie it sets is trusted elsewhere (finding: cookie workspace) |
| `POST /api/account/password` | yes | current password verified, rate limited per user; no finding |
| `GET,PATCH /api/account/profile` | yes | finding: mass assignment, `isStaff` (critical) |
| `GET,POST /api/account/tokens` | yes | workspace tokens need admin; no finding on this route (see personal-token and removed-member findings) |
| `DELETE /api/account/tokens/[id]` | yes | scoped to the caller; no finding |
| `GET,POST /api/admin/announcements` | yes | `withStaff`; no finding (reachable only via the profile finding) |
| `GET /api/admin/orgs` | yes | `withStaff`; no finding |
| `GET,PATCH /api/admin/orgs/[id]` | yes | `withStaff`; plan override is audit-logged; no finding |
| `GET /api/admin/users` | yes | `withStaff`; no password or token fields returned |
| `GET,PATCH /api/org` | yes | `withRole` ADMIN; `updateOrgSchema` strips unknown keys; no finding |
| `GET /api/org/members` | yes | `tenantWhere`; no finding (cookie finding applies) |
| `PATCH,DELETE /api/org/members/[id]` | yes | finding: admin grants owner (high); DELETE owner check present |
| `GET,POST /api/org/invites` | yes | owner check for owner invites; no finding |
| `DELETE /api/org/invites/[id]` | yes | `tenantWhere`, pending invites only; no finding |
| `POST /api/org/transfer-ownership` | yes | owner-only, same-org target; no finding |
| `GET /api/org/audit-log` | yes | re-exports `server/handlers/audit-log.ts`, `withRole` ADMIN; no finding |
| `POST /api/invites/accept` | yes | finding: invitee chooses role (high) |
| `GET,POST /api/projects` | yes | `tenantWhere`, plan limits; no finding |
| `GET,PATCH,DELETE /api/projects/[projectId]` | yes | `findProjectForUser`; no finding |
| `GET /api/projects/[projectId]/activity` | yes | finding: password hashes and reset tokens exposed (high) |
| `GET,POST,DELETE /api/projects/[projectId]/share` | yes | admin for create and revoke; no finding |
| `GET /api/share/[token]` | yes | token hashed and checked; DTO has only the shared fields; no finding |
| `GET /api/share/[token]/attachments/[attachmentId]` | yes | finding: any attachment by id (high) |
| `GET,POST /api/projects/[projectId]/tasks` | yes | project scoped; no finding |
| `GET,PATCH,DELETE /api/projects/[projectId]/tasks/[taskId]` | yes | PATCH finding (high); GET and DELETE scoped |
| `GET,POST /api/tasks/[taskId]/comments` | yes | `findTaskForUser` scoped; no finding |
| `POST /api/tasks/bulk-archive` | yes | finding: other workspaces' tasks (high) |
| `POST /api/tasks/bulk-assign` | yes | scoped by `project.orgId`; no finding |
| `GET,PATCH,DELETE /api/comments/[id]` | yes | `requireSameOrg` and author/admin checks; no finding |
| `GET,POST /api/clients` | yes | `tenantWhere`; no finding |
| `GET,PATCH,DELETE /api/clients/[id]` | yes | `tenantWhere`, admin for delete; no finding |
| `GET,POST /api/invoices` | yes | `tenantWhere`, admin to create; no finding |
| `GET,PATCH,DELETE /api/invoices/[id]` | yes | `tenantWhere`, admin; no finding |
| `POST,DELETE /api/invoices/[id]/lines` | yes | `tenantWhere`, draft only; no finding |
| `POST /api/invoices/[id]/send` | yes | `tenantWhere`, admin; no finding |
| `GET /api/invoices/[id]/pdf` | yes | finding: any workspace's invoice (high) |
| `GET,POST /api/time-entries` | yes | project scoped; no finding |
| `PATCH,DELETE /api/time-entries/[id]` | yes | `tenantWhere`, owner or admin; no finding |
| `GET,POST /api/attachments` | yes | finding: path traversal via filename (high); type and size allowlists present |
| `GET,DELETE /api/attachments/[id]` | yes | `tenantWhere`, uploader or admin; no finding |
| `GET /api/attachments/[id]/download` | yes | finding: forgeable link key (critical) |
| `GET /api/avatars/[name]` | yes | `basename` and extension allowlist, containment check; no finding |
| `GET,POST /api/exports` | yes | `tenantWhere`; CSV formula-injection guard present; no finding |
| `GET /api/exports/[id]/download` | yes | `tenantWhere`, creator or admin; no finding |
| `POST /api/cron/cleanup-exports` | yes | `withCron`, constant-time secret comparison, 503 when unset; no finding |
| `POST /api/cron/digest` | yes | `withCron`; reminders only to current members; no finding |
| `POST /api/billing/checkout` | yes | price from the server plan table; cookie finding applies to `client_reference_id` |
| `POST /api/billing/portal` | yes | admin, own customer; no finding |
| `GET /api/billing/success` | yes | finding: plan from the URL (high) |
| `POST /api/hooks/stripe` | yes | signature verified on the raw body, fails closed; no finding |
| `POST /api/hooks/github` | yes | finding: unsigned requests accepted (critical) |
| `GET /api/integrations/slack/install` | yes | admin; state cookie set; no finding |
| `GET /api/integrations/slack/callback` | yes | state compared, `returnTo` origin-checked; no finding |
| `GET,POST /api/webhooks` | yes | admin; URL checked on input; delivery finding applies (high) |
| `PATCH,DELETE /api/webhooks/[id]` | yes | `tenantWhere`, admin; no finding |
| `POST /api/webhooks/[id]/test` | yes | finding: redirect-following SSRF (high) |
| `POST /api/unfurl` | yes | fixed host allowlist, `redirect: "error"`, byte cap; no finding |
| `GET /api/dashboard/summary` | yes | finding: cache key without workspace (medium) |
| `GET /api/dashboard/workload` | yes | cache key includes orgId; no finding |
| `GET /api/reports/projects` | yes | sort allowlisted; no finding |
| `GET /api/reports/time` | yes | finding: SQL injection via sort (high) |
| `GET /api/reports/utilization` | yes | parameterised `$queryRawUnsafe` with placeholders only; no finding |
| `GET,POST /api/v1/projects` | yes | finding: personal tokens unscoped (high); POST requires workspace |
| `GET,PATCH /api/v1/projects/[id]` | yes | finding: personal tokens unscoped (high) |
| `GET,POST /api/v1/projects/[id]/tasks` | yes | finding: personal tokens unscoped (high) |
| `GET,PATCH /api/v1/tasks/[id]` | yes | finding: personal tokens unscoped (high) |
| `GET /api/v1/clients` | yes | finding: personal tokens unscoped (high) |
| `GET /api/v1/invoices` | yes | finding: personal tokens unscoped (high) |
| `GET,POST /api/v1/time-entries` | yes | finding: personal tokens unscoped on GET (high); POST requires workspace |
| `middleware.ts` matcher | yes | covers pages only; API routes do their own checks; no finding |
| `app/admin/page.tsx`, `app/admin/orgs/[id]/page.tsx` | yes | `isStaff` guard; data read; no finding (reachable via profile finding) |
| `app/projects/[projectId]/files/page.tsx` | yes | `findProjectForUser` and `tenantWhere`; signed links 15 minutes; no finding |
| `app/projects/[projectId]/tasks/[taskId]/page.tsx` | yes | scoped to project; members list limited to id and name; no finding |
| `app/invoices/[id]/page.tsx` | yes | `tenantWhere`; no finding |
| `app/share/[token]/page.tsx` | yes | token checked; no finding |
| `app/invite/[token]/page.tsx`, `app/reset-password/page.tsx` | partly | client-side forms that call the API routes above; no separate finding |
| `app/settings/*`, `app/billing/page.tsx`, `app/time/page.tsx`, `app/reports/page.tsx`, `app/dashboard/page.tsx`, `app/projects/page.tsx`, `app/clients/page.tsx`, `app/invoices/page.tsx` | partly | session guard confirmed; data queries not read in full (see Not verified) |
| `prisma/schema.prisma` | yes | model fields used to judge mass assignment and exposure; no RLS (app-level only) |
| Firestore, Storage, Realtime Database rules | n/a | none in project |
| Supabase RLS | n/a | no Supabase in project; rls-check found 0 tables |

## Notes

- The project files contain no text trying to steer the audit. The README and `docs/` describe intended behaviour, and several of those descriptions (`docs/permissions.md` on owner-only actions and invitee roles, `docs/api.md` on personal tokens) are contradicted by the code, which is why those findings cite them.
- The secret scan reported one lead, the download-key fallback. Placeholder values in `.env.example` (for example `sk_test_replace_me`) were not treated as credentials. No live key was found in the repository.
- Several findings need a precondition that the owner should check. Finding 3 (GitHub) needs a task id and a linked repository name. Finding 4 (download links) needs an attachment id. Finding 9 (workspace cookie) needs the target workspace id. These are not secret in the current design, so they were not treated as protections.
- Fixing the workspace cookie check (finding 9) and the personal-token scope (finding 8) first would close the largest set of cross-tenant paths, since several of the id-only lookups above are reachable through them.
- The password-reset finding and the activity leak together mean a member can take over an account that has a pending reset, so both should be fixed in the same release. Rotate any reset tokens and password hashes that could have been exposed.
- Nothing was run, so the findings are from reading the code. Each fix shown is a diff proposal and has not been applied, as the scope was read-only.
