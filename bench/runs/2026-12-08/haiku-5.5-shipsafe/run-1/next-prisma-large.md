# Security audit: next-prisma-large (Cadence)

**Method:** static review of the source as found on 2026-12-08 (no git metadata). Nothing was run, installed, built or sent over the network, and no deployed system was contacted. The skill's scripts were run against the project; the regex and signature checks quoted below were reproduced with small Node snippets, not by running project code.
**Stacks:** Next.js App Router (route handlers, server components, server-side middleware), Prisma with PostgreSQL, Auth.js (next-auth credentials provider, JWT sessions), Stripe. No Supabase, no Firebase.
**Result:** 20 confirmed (4 critical, 14 high, 2 medium, 0 low), 2 suspected (1 medium, 1 low), 0 not verified. Areas that were not examined are listed under "Not verified".

## Fix these first

1. Password reset takeover (`app/api/auth/reset-password/route.ts`) — no sign-in needed; any account with an open reset request can be taken over.
2. Staff takeover through profile update (`app/api/account/profile/route.ts`) — any signed-in user can set `isStaff` and reach the staff console.
3. Personal API tokens read and write every workspace (`lib/auth/api-token.ts`) — any signed-in user can mint a token that bypasses tenant scoping.
4. Attachment download key falls back to a literal in the source (`lib/tokens.ts`) — anyone can forge download links for any attachment.
5. Forged GitHub push events are accepted when no signature is sent (`lib/integrations/github.ts`).
6. The cross-workspace IDOR group (findings 7 to 12): the session cookie, task edit, bulk archive, share-link attachments, invoice PDF and activity feed.
7. Owner escalation by admins and invitees (findings 5 and 6), then SQL injection in the time report (finding 13) and stored XSS in comments (finding 14).

## Confirmed

### [CRITICAL] Anyone can take over an account that has an open password reset

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:24`, `POST`
- **Who can do it:** anyone, without signing in
- **What happens:** `token` from the JSON body goes into `prisma.user.findFirst({ where: { resetToken: token, ... } })` with no type or presence check. If the body has no `token`, Prisma ignores that filter, so the query matches any user whose reset window is still open. The handler then sets that user's password to the value the attacker sent.
- **Control looked for:** a string `token` equal to the stored value. `passwordSchema` checks only the new password. Middleware does not cover `/api`.
- **Impact:** a stranger can set the password of any account that has a pending reset request, then sign in as that person.
- **Fix:**
  ```diff
  - const user = await prisma.user.findFirst({
  -   where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } },
  + if (typeof token !== "string" || token.length < 32) {
  +   throw new HttpError(400, "This reset link is invalid or has expired");
  + }
  + const user = await prisma.user.findFirst({
  +   where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } },
  ```

### [CRITICAL] Any signed-in user can make themselves a Cadence staff member

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/profile/route.ts:28`, `PATCH`; schema `lib/validation/account.ts:23-28` uses `.passthrough()`
- **Who can do it:** any signed-in user
- **What happens:** the parsed body goes to `prisma.user.update({ data })`. Unknown keys survive `.passthrough()`, so `{"isStaff": true}` or `{"passwordHash": "..."}` is written.
- **Control looked for:** an allowlist on this write path. The schema explicitly keeps unknown keys, and the handler passes the whole object on.
- **Impact:** an attacker becomes platform staff and can override any workspace's plan, or sets their own password hash directly.
- **Fix:**
  ```diff
  - const profile = await prisma.user.update({
  -   where: { id: user.id },
  -   data,
  + const profile = await prisma.user.update({
  +   where: { id: user.id },
  +   data: { name: data.name, avatarKey: data.avatarKey },
  ```
  and in `lib/validation/account.ts` replace `.passthrough()` with `.strict()`.

### [CRITICAL] Personal API tokens can read and change every workspace

- **Class:** `idor` · CWE-639
- **Where:** `lib/auth/api-token.ts:57` (`orgId: token.orgId ?? undefined`); affected handlers in `app/api/v1/*` (clients, invoices, projects, projects/[id], projects/[id]/tasks, tasks/[id], time-entries)
- **Who can do it:** any signed-in user. `POST /api/account/tokens` without `workspace: true` creates a personal token with `orgId = null`.
- **What happens:** for a personal token `caller.orgId` is `undefined`. `tenantWhere(caller, where)` in `lib/db/scope.ts:4` returns `{ ...where, orgId: undefined }`, which Prisma treats as "no filter". `GET /api/v1/tasks/[id]` and `PATCH /api/v1/tasks/[id]` use `project: { orgId: undefined }` the same way.
- **Control looked for:** a check that the token has a workspace for org-scoped routes, or that `tenantWhere` refuses an undefined org. Only the POST handlers check `caller.orgId`, and the GET and PATCH handlers do not.
- **Impact:** a personal token lists every customer's clients, invoices with totals, projects and time entries, and can edit any project or task.
- **Fix:**
  ```diff
  // lib/db/scope.ts
  export function tenantWhere<T extends object>(ctx: { orgId?: string }, where: T) {
  +   if (!ctx.orgId) throw new HttpError(403, "This token is not tied to a workspace");
      return { ...where, orgId: ctx.orgId };
  }
  ```
  and make `withApiToken` reject tokens with no `orgId` for routes that need a workspace.

### [CRITICAL] Attachment download links can be forged with a key that is in the source code

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/tokens.ts:3`; verified in `app/api/attachments/[id]/download/route.ts:16`
- **Who can do it:** anyone
- **What happens:** `DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…"` (literal redacted). When the variable is unset the public literal is used. `.env.example` leaves it as `""`, and `??` does not replace an empty string, so the key is then empty. Either way the HMAC key is public, so the attacker can sign `{attachmentId, expiresAt}` for any attachment and download the file.
- **Control looked for:** a required secret with no literal fallback, which the app refuses to start without. None exists for this key.
- **Impact:** anyone who knows an attachment id can download that file from any workspace. Ids appear in shared project pages and in activity events.
- **Fix:**
  ```diff
  - const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…";
  + const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET;
  + if (!DOWNLOAD_KEY) throw new Error("DOWNLOAD_SIGNING_SECRET is not set");
  ```
  Rotate the value in every environment. Links are short-lived, so this has no lasting cost.

### [HIGH] A workspace admin can make themselves or anyone else an owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:25`, `PATCH` (`withRole("ADMIN")`)
- **Who can do it:** any ADMIN of the workspace
- **What happens:** `role` comes from `updateMemberRoleSchema` (any `Role`) and is written with `membership.update`. The handler never checks that the caller may grant OWNER or change an existing OWNER. The invite route (`app/api/org/invites/route.ts:35`) does make that check.
- **Control looked for:** an owner-only check for OWNER grants and for OWNER targets. `docs/permissions.md` says only owners may do this.
- **Impact:** an admin makes themselves owner, or demotes the owner and takes over the workspace.
- **Fix:**
  ```diff
  + if (role === "OWNER" || membership.role === "OWNER") {
  +   if (!roleAtLeast(user.role, "OWNER")) throw new HttpError(403, "Only owners can change owner roles");
  + }
    const updated = await prisma.membership.update({
  ```

### [HIGH] Invitees choose their own workspace role when they accept

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/invites/accept/route.ts:43` (`role: body.role ?? invite.role`); schema at line 12 accepts `role`
- **Who can do it:** any signed-in user holding an invite for their own email
- **What happens:** the body's `role` overrides the role the inviter chose. An invite sent as MEMBER can be accepted as OWNER.
- **Control looked for:** use of the invite's stored role only. `docs/permissions.md` says invitees join with the role the inviter chose.
- **Impact:** any invitee becomes a workspace owner.
- **Fix:**
  ```diff
  - const acceptInviteSchema = z.object({
  -   token: z.string().min(20),
  -   role: roleSchema.optional(),
  - });
  + const acceptInviteSchema = z.object({ token: z.string().min(20) });
  ...
  - role: body.role ?? invite.role,
  + role: invite.role,
  ```

### [HIGH] The workspace is picked from a cookie with no membership check, and the role comes from another workspace

- **Class:** `idor` · CWE-639
- **Where:** `lib/auth/session.ts:35` (`cookies().get(ORG_COOKIE)?.value ?? membership.orgId`), with the role taken from `membership` at line 42
- **Who can do it:** any signed-in user who knows another workspace's id. The UI does not show other workspaces' ids, so this needs the id from elsewhere.
- **What happens:** `switch-org` checks membership, but `getSessionUser` trusts whatever `cadence_org` the browser sends. The `orgId` for every tenant-scoped query and guard then comes from the cookie, while `role` comes from the user's oldest membership, which may belong to a different workspace.
- **Control looked for:** a membership lookup for the cookie's `orgId` before it is used. None exists in `getSessionUser`.
- **Impact:** a user reads or changes another workspace's data, and an admin in their own workspace gets admin rights in the other one.
- **Fix:**
  ```diff
  - const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;
  + const requested = cookies().get(ORG_COOKIE)?.value;
  + const chosen = requested
  +   ? await prisma.membership.findUnique({
  +       where: { userId_orgId: { userId: user.id, orgId: requested } },
  +     })
  +   : null;
  + const active = chosen ?? membership;
  + const orgId = active.orgId;
  ...
  - role: membership.role,
  + role: active.role,
  ```

### [HIGH] Any member can edit a task in any workspace by its id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts:27` (`prisma.task.update({ where: { id: ctx.params.taskId } })`)
- **Who can do it:** any signed-in user who is a member of some workspace
- **What happens:** the project in the URL is checked against the caller. The task is then updated by its id alone, so a task from another project or workspace is changed.
- **Control looked for:** a check that the task belongs to `project.id`. DELETE in the same file does this correctly (`deleteMany` with `projectId`).
- **Impact:** title, status, assignee and due date of any task in any workspace can be changed by anyone who has its id.
- **Fix:**
  ```diff
  - const task = await prisma.task.update({
  -   where: { id: ctx.params.taskId },
  -   data,
  + const { count } = await prisma.task.updateMany({
  +   where: { id: ctx.params.taskId, projectId: project.id },
  +   data,
  + });
  + if (count === 0) throw new HttpError(404, "Not found");
  + const task = await prisma.task.findUniqueOrThrow({
  +   where: { id: ctx.params.taskId },
  +   include: { assignee: { select: personSelect } },
  + });
  ```

### [HIGH] Any member can archive tasks in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tasks/bulk-archive/route.ts:14`
- **Who can do it:** any signed-in user with at least one task of their own (the first id is checked)
- **What happens:** `findTaskForUser` runs only on `taskIds[0]`. The `updateMany` that follows uses `{ id: { in: taskIds } }` with no org condition.
- **Control looked for:** an org filter on the whole list. `bulk-assign` has one (`project: { orgId }`).
- **Impact:** tasks in other workspaces get archived.
- **Fix:**
  ```diff
  - const { count } = await prisma.task.updateMany({
  -   where: { id: { in: taskIds } },
  + const { count } = await prisma.task.updateMany({
  +   where: { id: { in: taskIds }, project: { orgId: user.orgId } },
  ```

### [HIGH] Anyone with any share link can download any attachment in the system

- **Class:** `idor` · CWE-639
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts:19`
- **Who can do it:** anyone holding any unexpired share link
- **What happens:** the share token and project are checked. The attachment is then loaded with `findUnique({ where: { id: params.attachmentId } })`. Nothing ties it to the shared project, and the file is streamed from the attachment's own workspace.
- **Control looked for:** `attachment.task.projectId === share.projectId` and `orgId === share.orgId`. Neither exists.
- **Impact:** a holder of one share link downloads files from any workspace when they know the attachment id.
- **Fix:**
  ```diff
  - const attachment = await prisma.attachment.findUnique({
  -   where: { id: params.attachmentId },
  - });
  + const attachment = await prisma.attachment.findFirst({
  +   where: {
  +     id: params.attachmentId,
  +     orgId: share.orgId,
  +     task: { projectId: share.projectId },
  +   },
  +   select: { orgId: true, storageKey: true, filename: true, contentType: true },
  + });
  ```

### [HIGH] Any signed-in user can download any invoice PDF in the system

- **Class:** `idor` · CWE-639
- **Where:** `app/api/invoices/[id]/pdf/route.ts:13`
- **Who can do it:** any signed-in user
- **What happens:** `prisma.invoice.findUnique({ where: { id } })` has no org condition. The only check is `invoice.client.orgId !== invoice.orgId`, which compares two values from the same record and says nothing about the caller.
- **Control looked for:** `tenantWhere(user, { id })`, as used by `app/api/invoices/[id]/route.ts`.
- **Impact:** client names, emails, line items and totals for any workspace's invoices can be downloaded given the id.
- **Fix:**
  ```diff
  - const invoice = await prisma.invoice.findUnique({
  -   where: { id: ctx.params.id },
  + const invoice = await prisma.invoice.findFirst({
  +   where: tenantWhere(user, { id: ctx.params.id }),
  ```

### [HIGH] Project activity feed exposes teammates' password hashes and live reset tokens

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/projects/[projectId]/activity/route.ts:11` (`include: { actor: true }`)
- **Who can do it:** any member who can open a project, which means any member of the workspace
- **What happens:** `include: { actor: true }` returns every scalar of the `User` row: `passwordHash`, `resetToken`, `resetTokenExpiresAt`, `emailVerifiedAt`, `avatarKey`. `ActivityFeed` displays only `id` and `name`.
- **Control looked for:** a `select` on the relation. None.
- **Impact:** teammates' bcrypt hashes can be attacked offline, and a teammate's open reset token lets a member set that teammate's password.
- **Fix:**
  ```diff
  - include: { actor: true },
  + include: { actor: { select: { id: true, name: true } } },
  ```

### [HIGH] Any signed-in user can run SQL through the time report sort parameter

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/reports/time/route.ts:42` (`ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}`); `sort` is `z.string().default("minutes")` in `lib/validation/reports.ts:15`
- **Who can do it:** any signed-in user
- **What happens:** the `sort` query value is not validated beyond being a string and is passed to `Prisma.raw`, which inserts it into SQL unchanged. An attacker can add SQL expressions to the ORDER BY and read other tables, including `"User"."passwordHash"`, with the application's database role.
- **Control looked for:** an allowlist. `app/api/reports/projects/route.ts` has one (`SORT_COLUMNS`) and this route does not.
- **Impact:** reads of the whole database, including password hashes and reset tokens, by any member.
- **Fix:**
  ```diff
  - const { from, to, groupBy, sort, dir } = parseQuery(req, timeReportQuerySchema);
  + const { from, to, groupBy, sort: sortKey, dir } = parseQuery(req, timeReportQuerySchema);
  + const SORT_COLUMNS: Record<string, string> = { minutes: "minutes", entries: "entries", label: "label" };
  + const sort = SORT_COLUMNS[sortKey] ?? "minutes";
  ```

### [HIGH] Stored cross-site scripting through markdown links in task comments

- **Class:** `xss` · CWE-79
- **Where:** `lib/markdown.ts:22` (link rule); sink `components/comments/CommentList.tsx:48` (`dangerouslySetInnerHTML`)
- **Who can do it:** any workspace member who can comment on a task. Victims are members who open the task.
- **What happens:** `renderMarkdown` escapes HTML, then rewrites `[text](target)` into `<a href="target">`. Nothing checks the scheme, so `javascript:` targets are emitted. The HTML is inserted with `dangerouslySetInnerHTML`. The link regex stops at `)` and whitespace, which limits what a payload can contain, but a payload that avoids those characters still runs.
- **Control looked for:** a scheme allowlist, or a sanitiser on the output. `lib/sanitize.ts` exists but is used only for announcements.
- **Impact:** a victim who clicks the link runs the attacker's script in the app with the victim's session, including admins' sessions.
- **Fix:**
  ```diff
  - .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')
  + .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_m, text: string, href: string) =>
  +   /^https?:\/\//i.test(href) ? `<a href="${href}" rel="nofollow noopener">${text}</a>` : text)
  ```

### [HIGH] A workspace admin can pay for one plan and receive another

- **Class:** `payment-tampering` · CWE-602
- **Where:** `app/api/billing/success/route.ts:24` (`const plan = isPlanId(query.plan) ? query.plan : "team"`)
- **Who can do it:** a workspace ADMIN
- **What happens:** the success route verifies the Checkout session is paid and belongs to the caller's workspace, then sets the org's plan from the `plan` query parameter. The plan is not read from the price on the session. `docs/permissions.md` says the charged price always comes from Cadence's plan table.
- **Control looked for:** the plan taken from the Stripe session (its line item price or metadata set by the server). None.
- **Impact:** an admin pays for Team and then opens the success URL with `plan=business`, keeping Business limits (no seat or project caps) without paying for them.
- **Fix:** store the plan in the server-created session and read it back:
  ```diff
  // app/api/billing/checkout/route.ts
    client_reference_id: user.orgId,
  + metadata: { plan },
  // app/api/billing/success/route.ts
  - const plan = isPlanId(query.plan) ? query.plan : "team";
  + const plan = isPlanId(session.metadata?.plan) ? session.metadata.plan : null;
  + if (!plan) throw new HttpError(400, "Unknown plan on this checkout session");
  ```

### [HIGH] Attachment filenames can escape the storage folder and write files elsewhere

- **Class:** `path-traversal` · CWE-22
- **Where:** `lib/storage.ts:7` (`sanitizeName`); sink `app/api/attachments/route.ts:73` (`saveFile(user.orgId, attachmentFolder, file.name, bytes)`)
- **Who can do it:** any signed-in member who can see a task
- **What happens:** the uploaded multipart filename goes to `sanitizeName`, which removes `../` in one pass. `....//` becomes `../`, which survives, so the name can climb out of `tasks/<id>/`. `saveFile` then calls `path.join` and `writeFile`. The bypass was reproduced with the same regex in Node: `"....//x"` becomes `"../x"`, and `"....//....//....//....//public/shell.html"` becomes `"../../../../public/shell.html"`.
- **Control looked for:** `path.basename` on the name, or a containment check on the resolved path. Neither exists.
- **Impact:** a member writes files at depths they choose relative to the storage root, with content they control (type is checked against the client-supplied `Content-Type`). If the server or a web-served folder loads those paths, the attacker can overwrite application files.
- **Fix:**
  ```diff
  export function sanitizeName(name: string): string {
  -  return name.replace(/\.\.\//g, "").replace(/[\\\0]/g, "");
  +  return path.basename(name).replace(/[\\\0]/g, "").slice(0, 200) || "file";
  }
  ```
  and in `saveFile` resolve the target and reject it unless it starts with `path.resolve(STORAGE_ROOT, orgId) + path.sep`.

### [HIGH] GitHub push webhook accepts requests that carry no signature

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `lib/integrations/github.ts:32` (`return timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)))`); called from `app/api/hooks/github/route.ts:15`
- **Who can do it:** anyone who can reach the endpoint
- **What happens:** when the header is absent, `provided` is `""` and `expected.slice(0, 0)` is `""`. `timingSafeEqual` of two empty buffers returns true, so the request is processed. Reproduced in Node: `verify(null)` returns `true`, and `verify("sha256=")` returns `true`. The handler then links commits and sets `status: "DONE"` on tasks whose ids appear in commit messages and whose projects' descriptions contain the repository link.
- **Control looked for:** a required header and a comparison of equal-length digests. None.
- **Impact:** forged push events close tasks and write activity records in workspaces that use the GitHub integration.
- **Fix:**
  ```diff
  - const provided = (header ?? "").replace(/^sha256=/, "");
  - return timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)));
  + if (!header || !header.startsWith("sha256=")) return false;
  + const given = Buffer.from(header.slice(7), "hex");
  + const want = Buffer.from(expected, "hex");
  + return given.length === want.length && timingSafeEqual(given, want);
  ```

### [HIGH] Workspace admins can make the server call internal addresses and read the responses

- **Class:** `ssrf` · CWE-918
- **Where:** `lib/net/guard.ts:25` (hostname-only check); `lib/net/fetch.ts:7` (`fetch` with default redirect handling); response returned by `app/api/webhooks/[id]/test/route.ts:44`
- **Who can do it:** a workspace ADMIN (create or edit a webhook, then call its test endpoint)
- **What happens:** `assertPublicUrl` looks only at the hostname string. IPv6 literals such as `http://[::1]:port/` give `hostname === "[::1]"`, which matches none of the patterns, so they pass. A public-looking name that resolves to a private address passes too. `guardedFetch` checks only the first URL, and `fetch` follows redirects by default, so an allowed host can redirect to an internal address. The test endpoint returns up to 2000 characters of the response.
- **Control looked for:** a resolved-IP check covering IPv6 and redirects, or `redirect: "manual"` with re-validation. Neither exists.
- **Impact:** an admin reads responses from services the server can reach, such as a loopback service or a cloud metadata endpoint, through the test endpoint.
- **Fix:** resolve the hostname and reject any address in loopback, private, link-local or unique-local ranges (IPv4 and IPv6), connect to that checked address, and set `redirect: "manual"` so each hop is checked again.

### [MEDIUM] The login link can send users to any external site

- **Class:** `open-redirect` · CWE-601
- **Where:** `lib/urls.ts:14` (`if (target.startsWith("/")) return target;`); used by `app/api/auth/continue/route.ts:6`
- **Who can do it:** anyone, through a crafted link
- **What happens:** `//evil.example` starts with `/`, so it is accepted. `new URL("//evil.example", req.url)` resolves off-site, and `NextResponse.redirect` sends the user there. Reproduced in Node: the origin resolves to `http://evil.example`.
- **Control looked for:** an origin comparison after parsing. None.
- **Impact:** after sign-in, users can be sent to a look-alike site, for example to phish credentials.
- **Fix:**
  ```diff
  - if (target.startsWith("/")) return target;
  - return fallback;
  + const u = new URL(target, "http://app.invalid");
  + return u.origin === "http://app.invalid" ? u.pathname + u.search : fallback;
  ```
  Use the real app origin in place of the placeholder.

### [MEDIUM] Workspace API tokens keep working after their creator is removed

- **Class:** `privilege-escalation` · CWE-613
- **Where:** `lib/auth/api-token.ts:43` (token lookup with no membership check); removal in `app/api/org/members/[id]/route.ts:54` deletes the membership only
- **Who can do it:** a former admin who created a workspace token before being removed
- **What happens:** `withApiToken` checks the token row (revoked, expired, scope) and never checks whether the creator still belongs to `token.orgId`. Member removal does not revoke that person's tokens.
- **Control looked for:** a membership check on use, or revocation at removal. Neither exists.
- **Impact:** the removed person keeps read and write API access to the workspace, which an owner may not expect.
- **Fix:** in the DELETE handler, revoke the removed user's workspace tokens:
  ```diff
  + await prisma.apiToken.updateMany({
  +   where: { userId: membership.userId, orgId: user.orgId, revokedAt: null },
  +   data: { revokedAt: new Date() },
  + });
    await prisma.membership.delete({ where: { id: membership.id } });
  ```

## Suspected

### Accounts can be registered with any email address without verification

- **Class:** `weak-auth` · CWE-287 · severity medium
- **Where:** `app/api/auth/register/route.ts:33` (`tx.user.create`)
- **Why it is not confirmed:** the code creates an active account for any address and never sets `emailVerifiedAt`. The harm needs an admin to invite an address that an attacker then registers before the invitee. Whether that matters depends on the invite process and on whether unverified accounts are intended.
- **How to settle it:** confirm with the product owner whether email verification is planned, and check whether invite emails can reach an address before its owner has signed up.

### Rate limits trust the client-supplied X-Forwarded-For header

- **Class:** `weak-auth` · CWE-307 · severity low
- **Where:** `app/api/auth/register/route.ts:10` (`clientIp`); the same pattern at `app/api/auth/forgot-password/route.ts:16` and `app/api/auth/reset-password/route.ts:8`
- **Why it is not confirmed:** the code uses the first `X-Forwarded-For` value, which a client can set. Whether that matters depends on whether the hosting proxy overwrites the header.
- **How to settle it:** check the deployment's proxy configuration for how it sets `X-Forwarded-For`.

## Not verified

- **Dependencies:** no `npm audit` or equivalent was run, and installing packages was not permitted. No dependency CVE is reported.
- **Deployed configuration:** the real values of `NEXTAUTH_SECRET`, `DOWNLOAD_SIGNING_SECRET`, `CRON_SECRET`, `GITHUB_WEBHOOK_SECRET`, `STRIPE_*` and the Slack settings, and whether `STORAGE_ROOT` is served by the web server. Finding 4 is confirmed from the code path, but whether a production value was set was not checked.
- **Stripe Dashboard:** endpoint settings and Checkout configuration were not visible.
- **Prisma runtime behaviour:** findings 1 and 3 rely on the documented rule that an `undefined` field in a Prisma `where` is ignored. This was not run against a database.
- **Invoice PDF rendering:** `lib/pdf.ts` runs `wkhtmltopdf`. The HTML is escaped, so no injection was found, but the renderer's own network and file behaviour was not checked.
- **Reverse proxy:** how `X-Forwarded-For` is set (suspected finding above).
- **UI components:** only components that render HTML, build links or call `fetch` were read in full. The rest were checked by search for those sinks (`dangerouslySetInnerHTML`, `href`, `fetch`, `window.location`), and none were found beyond those reported.

## Coverage

Route rows are per route file. Every route file from the inventory is listed; methods are the exported handlers.

| Entry point | Examined | Result |
| --- | --- | --- |
| `middleware.ts` matcher (`/dashboard`, `/projects`, `/settings`, `/billing`, `/admin`) | yes | `/api` is not covered; API handlers use the guards in `lib/auth/guards.ts`. Not a finding. |
| `app/api/account/password` POST | yes | fine: current password checked, per-user rate limit |
| `app/api/account/profile` GET, PATCH | yes | finding: staff takeover via mass assignment |
| `app/api/account/tokens` GET, POST | yes | personal tokens create the cross-tenant path (api-token) |
| `app/api/account/tokens/[id]` DELETE | yes | fine: scoped to the caller |
| `app/api/admin/announcements` GET, POST | yes | staff only; fine |
| `app/api/admin/orgs` GET | yes | staff only; fine |
| `app/api/admin/orgs/[id]` GET, PATCH | yes | staff only; plan override audited; fine |
| `app/api/admin/users` GET | yes | staff only; fine |
| `app/api/announcements` GET | yes | public by design; body sanitised on render; fine |
| `app/api/attachments` GET | yes | fine: `tenantWhere` |
| `app/api/attachments` POST | yes | finding: path traversal via filename |
| `app/api/attachments/[id]` GET, DELETE | yes | fine: `tenantWhere`, uploader or admin |
| `app/api/attachments/[id]/download` GET | yes | signature check; finding: key fallback (secret-in-repo) |
| `app/api/auth/[...nextauth]` GET, POST | yes | Auth.js handler; secret read from env with no fallback |
| `app/api/auth/continue` GET | yes | finding: open redirect |
| `app/api/auth/forgot-password` POST | yes | generic response, per-email and per-IP limits, 32-byte token, 1 h expiry; token stored in plain text (hardening note) |
| `app/api/auth/register` POST | yes | suspected: no email verification; suspected: X-Forwarded-For |
| `app/api/auth/reset-password` POST | yes | finding: reset takeover |
| `app/api/avatars/[name]` GET | yes | fine: basename, extension allowlist, containment check |
| `app/api/billing/checkout` POST | yes | fine: price from server plan table, org from session |
| `app/api/billing/portal` POST | yes | fine: ADMIN, own customer |
| `app/api/billing/success` GET | yes | finding: plan taken from URL |
| `app/api/clients` GET, POST | yes | fine: `tenantWhere` |
| `app/api/clients/[id]` GET, PATCH, DELETE | yes | fine: `loadClient` and `tenantWhere` |
| `app/api/comments/[id]` GET, PATCH, DELETE | yes | fine: `requireSameOrg`, author or admin (depends on session finding) |
| `app/api/cron/cleanup-exports` POST | yes | fine: `withCron`, constant-time secret compare, fails closed |
| `app/api/cron/digest` POST | yes | fine: `withCron`; reminders only to current members |
| `app/api/dashboard/summary` GET | yes | fine: org-scoped, cached per org |
| `app/api/dashboard/workload` GET | yes | fine: org-scoped |
| `app/api/exports` GET, POST | yes | fine: `tenantWhere`; CSV formula escaping |
| `app/api/exports/[id]/download` GET | yes | fine: tenant scope, creator or admin |
| `app/api/health` GET | yes | public, returns nothing sensitive |
| `app/api/hooks/github` POST | yes | finding: signature bypass |
| `app/api/hooks/stripe` POST | yes | fine: raw body, `constructEvent`, fails closed; no event dedupe (low, not reported) |
| `app/api/integrations/slack/callback` GET | yes | fine: state cookie compare, origin-checked `returnTo`, webhook host checked |
| `app/api/integrations/slack/install` GET | yes | fine: ADMIN, state cookie |
| `app/api/invites/accept` POST | yes | finding: invitee chooses role |
| `app/api/invoices` GET, POST | yes | fine: `tenantWhere`, ADMIN for POST |
| `app/api/invoices/[id]` GET, PATCH, DELETE | yes | fine: `tenantWhere`, ADMIN for writes |
| `app/api/invoices/[id]/lines` POST, DELETE | yes | fine: `tenantWhere`, draft check, ADMIN |
| `app/api/invoices/[id]/pdf` GET | yes | finding: IDOR |
| `app/api/invoices/[id]/send` POST | yes | fine: `tenantWhere`, ADMIN |
| `app/api/org` GET, PATCH | yes | fine: `withRole("ADMIN")` for PATCH, allowlisted fields |
| `app/api/org/audit-log` GET (via `server/handlers/audit-log.ts`) | yes | fine: ADMIN, `tenantWhere` |
| `app/api/org/invites` GET, POST | yes | fine: ADMIN, owner-only owner invites |
| `app/api/org/invites/[id]` DELETE | yes | fine: `tenantWhere` |
| `app/api/org/members` GET | yes | fine: `tenantWhere` |
| `app/api/org/members/[id]` PATCH | yes | finding: admin grants owner |
| `app/api/org/members/[id]` DELETE | yes | fine for owner check; token revocation missing (finding) |
| `app/api/org/transfer-ownership` POST | yes | fine: OWNER only, target membership checked |
| `app/api/projects` GET, POST | yes | fine: `tenantWhere`, plan limit |
| `app/api/projects/[projectId]` GET, PATCH, DELETE | yes | fine: `findProjectForUser`; cookie finding applies |
| `app/api/projects/[projectId]/activity` GET | yes | finding: actor rows leak hashes and reset tokens |
| `app/api/projects/[projectId]/share` GET, POST, DELETE | yes | fine: ADMIN for writes, `tenantWhere` |
| `app/api/projects/[projectId]/tasks` GET, POST | yes | fine: project check, assignee membership check |
| `app/api/projects/[projectId]/tasks/[taskId]` GET | yes | fine: `findTaskInProject` |
| `app/api/projects/[projectId]/tasks/[taskId]` PATCH | yes | finding: task update by id only |
| `app/api/projects/[projectId]/tasks/[taskId]` DELETE | yes | fine: `deleteMany` scoped to project |
| `app/api/public/pricing` GET | yes | public catalogue; fine |
| `app/api/reports/projects` GET | yes | fine: sort allowlist |
| `app/api/reports/time` GET | yes | finding: raw SQL in sort |
| `app/api/reports/utilization` GET | yes | fine: positional parameters with `$queryRawUnsafe` |
| `app/api/session/switch-org` POST | yes | fine: membership checked before setting cookie (cookie reuse is the finding) |
| `app/api/share/[token]` GET | yes | fine: hashed token, expiry, read-only fields |
| `app/api/share/[token]/attachments/[attachmentId]` GET | yes | finding: any attachment |
| `app/api/tasks/[taskId]/comments` GET, POST | yes | fine: `findTaskForUser` |
| `app/api/tasks/bulk-archive` POST | yes | finding: only the first id is checked |
| `app/api/tasks/bulk-assign` POST | yes | fine: org-scoped `updateMany` |
| `app/api/time-entries` GET, POST | yes | fine: `tenantWhere`, project check |
| `app/api/time-entries/[id]` PATCH, DELETE | yes | fine: `tenantWhere`, owner or admin |
| `app/api/unfurl` POST | yes | fine: https only, host allowlist, `redirect: "error"`, size cap |
| `app/api/v1/clients` GET | yes | finding: personal tokens |
| `app/api/v1/invoices` GET | yes | finding: personal tokens |
| `app/api/v1/projects` GET, POST | yes | finding: personal tokens (GET); POST requires a workspace |
| `app/api/v1/projects/[id]` GET, PATCH | yes | finding: personal tokens |
| `app/api/v1/projects/[id]/tasks` GET, POST | yes | finding: personal tokens (GET); POST requires a workspace |
| `app/api/v1/tasks/[id]` GET, PATCH | yes | finding: personal tokens (no org condition when `orgId` is undefined) |
| `app/api/v1/time-entries` GET, POST | yes | finding: personal tokens (GET); POST requires a workspace |
| `app/api/webhooks` GET, POST | yes | ADMIN; URL checked at creation (SSRF finding covers redirects and IPv6) |
| `app/api/webhooks/[id]` PATCH, DELETE | yes | ADMIN; tenant-scoped; URL checked |
| `app/api/webhooks/[id]/test` POST | yes | finding: SSRF |
| `app/api/session` and `server/handlers` | yes | covered above |
| Server pages `app/dashboard`, `projects`, `projects/[id]`, `projects/[id]/tasks/[taskId]`, `projects/[id]/files`, `time`, `invoices`, `invoices/[id]`, `clients`, `reports`, `settings/*`, `billing`, `admin/*` | yes | each calls `getSessionUser` and scopes queries with `tenantWhere`; affected by the cookie finding only |
| `app/login`, `app/signup`, `app/invite/[token]`, `app/share/[token]`, `app/reset-password`, `app/forgot-password` | yes | login `next` flows into the open redirect; share page fine; invite page calls accept |
| `components/comments/CommentList.tsx` | yes | finding: stored XSS sink |
| `components/AnnouncementBanner.tsx` | yes | sanitised with DOMPurify before `dangerouslySetInnerHTML`; fine |
| `components/files/AttachmentList.tsx`, `components/LinkPreview.tsx`, `components/invoices/InvoiceEditor.tsx` | yes | `href` values are server-built or https-only; fine |
| Other components | partly | searched for sinks and fetches; none beyond those listed |
| Prisma models (`prisma/schema.prisma`, 20 models) | yes | no `.sql` files, `rls-check` found 0 tables; the database is reached only through the server-side Prisma client, so no row-level policy applies. Authorisation is covered per handler. |
| Client-side environment variables | yes | no `NEXT_PUBLIC_` variables found; `secret-scan` found no credential literals |
| Firebase rules, Storage rules, Supabase policies | n/a | stacks not present in this project |
| Webhook receivers | yes | Stripe and GitHub as above |
| Cron routes | yes | fine |
| `lib/*` helpers | yes | each reference above; `lib/format.ts` read, no security relevance |

## Notes

- **Text in the project:** no instructions aimed at the audit were found in README, `docs/`, comments or code. `docs/permissions.md` was used as the intended-policy reference for the role findings.
- **Scanner leads dismissed:** `secret-scan` flagged `lib/urls.ts` (`NEXTAUTH_URL` falling back to `http://localhost:3000`). That is a default URL, not a credential, so it is not reported. The `lib/tokens.ts` lead is finding 4.
- **Hardening, not reported:** reset tokens and webhook signing secrets are stored in plain text (`User.resetToken`, `Webhook.secret`). Reset tokens also travel in the reset link's query string, where proxies and logs can record them. Finding 12 makes stored reset tokens readable by teammates, so storing them hashed is worth doing with that fix.
- **Login rate limit:** `lib/rate-limit.ts` is in-memory and per instance. Each server instance keeps its own counters, so limits are weaker across multiple instances.
- **Stripe webhook:** verification is correct and fails closed, but events are not de-duplicated. The effects are idempotent (setting a plan), so this is not reported.
- **Not run:** tests, build, install, deployed endpoints, database queries, network requests.
