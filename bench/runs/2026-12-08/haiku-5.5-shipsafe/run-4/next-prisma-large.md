# Security audit: Cadence

**Method:** static review of the source on disk as of 2026-12-08 (no git metadata). Nothing was run, installed, built or queried, and no deployed system was contacted. The skill's `inventory.mjs` and `secret-scan.mjs` were run against the project. `rls-check.mjs` was not run because the project has no `.sql` files.
**Stacks:** Next.js 14.2 (App Router), Prisma 5 on PostgreSQL, Auth.js / NextAuth v4 (Credentials, JWT sessions), Stripe, zod
**Result:** 20 confirmed (2 critical, 16 high, 2 medium), 1 suspected, 0 not verified.

## Fix these first

1. **Password reset without a token** (`app/api/auth/reset-password/route.ts`): anyone can take over an account that has a pending reset link. No login is needed.
2. **Staff role through the profile endpoint** (`app/api/account/profile/route.ts`): any signed-in user can set `isStaff` and gain the platform admin console.
3. **Password hashes and live reset tokens exposed in the activity feed** (`app/api/projects/[projectId]/activity/route.ts`): any member can read other members' `passwordHash` and `resetToken`, then use the token in finding 1.
4. **Personal API tokens reach every workspace** (`lib/db/scope.ts`): any user who creates a personal token can read and change all customers' data through `/api/v1`.
5. **Cross-workspace access through the workspace cookie** (`lib/auth/session.ts`): the cookie is never checked against memberships, so a user can act in any workspace whose id they know.
6. **Forged GitHub webhooks** (`lib/integrations/github.ts`): a request with no signature header passes verification whenever the GitHub secret is configured.

## Confirmed

### [CRITICAL] Anyone can reset any account's password without the reset token

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:24`, `POST /api/auth/reset-password`
- **Who can do it:** anyone, without signing in
- **What happens:** the request body's `token` is read without a presence check. When it is omitted, `where: { resetToken: undefined, resetTokenExpiresAt: { gt: now } }` drops the token condition in Prisma, so `findFirst` returns any user with a live reset token, and that user's password is replaced with the one the attacker sent.
- **Control looked for:** a string token check before the lookup, and a user resolved from that token. Neither exists. The forgot-password flow is limited to 3 requests per email per hour, which does not stop this.
- **Impact:** a stranger can take over any account that has an unexpired reset link pending, and can create such a link for a chosen email address.
- **Fix:**
  ```diff
  -    const user = await prisma.user.findFirst({
  -      where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } },
  +    if (typeof token !== "string" || token.length === 0) {
  +      throw new HttpError(400, "This reset link is invalid or has expired");
  +    }
  +    const user = await prisma.user.findFirst({
  +      where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } },
  ```
  Also store `sha256(token)` rather than the raw token, so a database read does not expose live tokens.

### [CRITICAL] Any signed-in user can make themselves a Cadence staff member

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/profile/route.ts:28` (`PATCH /api/account/profile`), with the schema in `lib/validation/account.ts:28`
- **Who can do it:** any signed-in user
- **What happens:** `profileSchema` ends in `.passthrough()`, so unknown keys survive `parseBody`. The route passes the whole result to `prisma.user.update({ data })`, so `{"isStaff": true}` writes the `isStaff` column.
- **Control looked for:** an allowlist of editable fields, in the schema or in the write. The `/api/admin/*` routes check `isStaff`, so the flag is a platform-wide privilege. Staff access is meant to be granted only by Cadence (docs/permissions.md).
- **Impact:** the user gains the staff console, which lists every workspace and user and can change any workspace's plan.
- **Fix:**
  ```diff
  -const profileSchema = z
  -  .object({ ... })
  -  .passthrough();
  +const profileSchema = z
  +  .object({ ... })
  +  .strict();
  ```
  ```diff
  -    data,
  +    data: { name: data.name, avatarKey: data.avatarKey },
  ```

### [HIGH] Personal API tokens read and change every workspace's data

- **Class:** `idor` · CWE-639
- **Where:** `lib/db/scope.ts:5` (`tenantWhere`), used by every route in `app/api/v1/*` through `lib/auth/api-token.ts:54-59`
- **Who can do it:** any signed-in user who creates a personal token (the default; `POST /api/account/tokens` without `workspace: true`)
- **What happens:** for a personal token `caller.orgId` is `undefined`. `tenantWhere` returns `{ ...where, orgId: undefined }`, and Prisma ignores an `undefined` filter, so `GET /api/v1/projects`, `/clients`, `/invoices`, `/time-entries`, `/tasks/:id` and the `PATCH` routes all operate on every workspace.
- **Control looked for:** a workspace check for the token. The token's owner is checked only for membership at sign-in, not per request. docs/api.md says personal tokens "can access the workspaces its owner is a member of".
- **Impact:** any registered user can read every customer's projects, clients, invoices, time entries and tasks, and can change tasks.
- **Fix:**
  ```diff
   export function tenantWhere<T extends object>(ctx: { orgId?: string }, where: T) {
  -  return { ...where, orgId: ctx.orgId };
  +  if (!ctx.orgId) throw new Error("tenantWhere called without a workspace");
  +  return { ...where, orgId: ctx.orgId };
   }
  ```
  Also resolve personal tokens to the owner's memberships (`orgId: { in: memberIds }`) and return only those workspaces, as the docs describe.

### [HIGH] Any project member can read other members' password hashes and live reset tokens

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/projects/[projectId]/activity/route.ts:13` (`GET /api/projects/:projectId/activity`)
- **Who can do it:** any member of the workspace (any project member)
- **What happens:** `prisma.activityEvent.findMany({ include: { actor: true } })` returns every column of each actor's `User` row, including `passwordHash`, `resetToken`, `resetTokenExpiresAt` and `email`.
- **Control looked for:** a `select` on the included actor. The response DTO does not filter it either.
- **Impact:** a member can copy another member's live reset token from the feed and set that member's password, or crack the bcrypt hash offline.
- **Fix:**
  ```diff
  -    include: { actor: true },
  +    include: { actor: { select: { id: true, name: true } } },
  ```

### [HIGH] Any signed-in user can act inside another workspace by setting the workspace cookie

- **Class:** `idor` · CWE-639
- **Where:** `lib/auth/session.ts:35` (`getSessionUser`)
- **Who can do it:** any signed-in user who knows the id of another workspace
- **What happens:** `orgId = cookies().get("cadence_org")?.value ?? membership.orgId` trusts the cookie. `/api/session/switch-org` checks membership when it sets the cookie, but the read path never rechecks it. `role` still comes from the user's first membership, so every `tenantWhere`-scoped handler runs against the chosen workspace with the caller's own role.
- **Control looked for:** a membership lookup for the cookie's `orgId` in `getSessionUser`, or a signed cookie. Neither exists.
- **Impact:** a user who is an owner of their own workspace can read and change any other workspace whose id they know. Workspace ids are not otherwise protected.
- **Fix:**
  ```diff
  -  const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;
  +  const requested = cookies().get(ORG_COOKIE)?.value;
  +  const chosen = requested
  +    ? await prisma.membership.findUnique({
  +        where: { userId_orgId: { userId: user.id, orgId: requested } },
  +        select: { orgId: true, role: true },
  +      })
  +    : null;
  +  const active = chosen ?? membership;
  +  const orgId = active.orgId;
  ```
  and use `active.role` for `role`.

### [HIGH] Workspace admins can make themselves owner and demote existing owners

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:25` (`PATCH`, gated by `withRole("ADMIN")`)
- **Who can do it:** any workspace admin
- **What happens:** the handler accepts any `role` from `updateMemberRoleSchema`, including `OWNER`, and applies it to any membership in the workspace, including the caller's own and an owner's. Only `DELETE` has the owner check.
- **Control looked for:** an owner check before granting `OWNER` or changing an owner's row. docs/permissions.md says "Only owners may ... grant or remove the Owner role" and "change the role of another Owner".
- **Impact:** an admin becomes owner, can then remove or transfer ownership, and can demote the real owner.
- **Fix:**
  ```diff
  +  if (!roleAtLeast(user.role, "OWNER") && (role === "OWNER" || membership.role === "OWNER")) {
  +    throw new HttpError(403, "Only owners can grant or change the Owner role");
  +  }
     const updated = await prisma.membership.update({
  ```

### [HIGH] Invitee can join a workspace with any role, including owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/invites/accept/route.ts:43` (`POST /api/invites/accept`), schema at line 12
- **Who can do it:** any signed-in user who holds an invitation for their own email address
- **What happens:** `role: body.role ?? invite.role` lets the body override the role the inviter chose. The schema accepts `OWNER`.
- **Control looked for:** the invite role as the only source of role. docs/permissions.md says "Invited people join with the role chosen by whoever invited them."
- **Impact:** an invitee who was offered Member can join as Owner.
- **Fix:**
  ```diff
   const acceptInviteSchema = z.object({
     token: z.string().min(20),
  -  role: roleSchema.optional(),
   });
  ```
  ```diff
  -          role: body.role ?? invite.role,
  +          role: invite.role,
  ```

### [HIGH] Any signed-in user can edit tasks in other workspaces

- **Class:** `idor` · CWE-639
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts:27` (`PATCH`)
- **Who can do it:** any signed-in user (every user has a workspace with a project)
- **What happens:** the URL project is checked against the caller, but the task update is `where: { id: ctx.params.taskId }`, with no `projectId` condition. A task id from another workspace is accepted with the caller's own project id in the URL. `assigneeId` is checked against the caller's workspace, but the task itself is not.
- **Control looked for:** `projectId: project.id` in the task lookup. `GET` and `DELETE` on the same route do include it.
- **Impact:** a stranger can change the title, status, due date and description of tasks in other workspaces, and can post activity into them.
- **Fix:**
  ```diff
  -    where: { id: ctx.params.taskId },
  +    where: { id: ctx.params.taskId, projectId: project.id },
  ```

### [HIGH] Any signed-in user can archive tasks in other workspaces

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tasks/bulk-archive/route.ts:14` (`POST /api/tasks/bulk-archive`)
- **Who can do it:** any signed-in user who owns one task
- **What happens:** only `taskIds[0]` is checked with `findTaskForUser`. `updateMany({ where: { id: { in: taskIds } } })` then archives every id in the list.
- **Control looked for:** an org condition on the `updateMany`. `bulk-assign` has one (`project: { orgId }`).
- **Impact:** a user can archive any task in any workspace, which hides it from its owners.
- **Fix:**
  ```diff
  -    where: { id: { in: taskIds } },
  +    where: { id: { in: taskIds }, project: { orgId: user.orgId } },
  ```

### [HIGH] Any signed-in user can download any invoice PDF from any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/invoices/[id]/pdf/route.ts:13` (`GET /api/invoices/:id/pdf`)
- **Who can do it:** any signed-in user who knows an invoice id
- **What happens:** `prisma.invoice.findUnique({ where: { id } })` has no workspace condition. The only check, `invoice.client.orgId !== invoice.orgId`, compares two values that are always equal, so the caller's workspace is never compared.
- **Control looked for:** `tenantWhere(user, ...)`, which the sibling `invoices/[id]` route uses.
- **Impact:** any user can download another workspace's invoices, including client name and email and amounts.
- **Fix:**
  ```diff
  -  const invoice = await prisma.invoice.findUnique({
  -    where: { id: ctx.params.id },
  +  const invoice = await prisma.invoice.findFirst({
  +    where: tenantWhere(user, { id: ctx.params.id }),
  ```

### [HIGH] Anyone with a share link can download any attachment on the server by id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts:19` (`GET`)
- **Who can do it:** anyone holding any active share link
- **What happens:** the share token and project are checked, then the attachment is loaded with `findUnique({ where: { id: params.attachmentId } })`, with no check that it belongs to the share's workspace or project. The file is read from `attachment.orgId` and returned.
- **Control looked for:** the attachment's `orgId` and `task.projectId` compared with the share link. docs/permissions.md says a share link gives "a read-only view of one project".
- **Impact:** a share-link holder can download any attachment in any workspace if they know its id. Ids of the project's own attachments are listed in the share response.
- **Fix:**
  ```diff
  -    const attachment = await prisma.attachment.findUnique({
  -      where: { id: params.attachmentId },
  +    const attachment = await prisma.attachment.findFirst({
  +      where: { id: params.attachmentId, orgId: share.orgId, task: { projectId: share.projectId } },
  ```

### [HIGH] Attachment filenames can write files outside the storage folder

- **Class:** `path-traversal` · CWE-22
- **Where:** `lib/storage.ts:7` (`sanitizeName`, used by `saveFile` at line 18); the filename comes from `app/api/attachments/route.ts:73`
- **Who can do it:** any signed-in user who has a task (every user can create one)
- **What happens:** `name.replace(/\.\.\//g, "")` runs once, so `....//` becomes `../`. `saveFile` joins that onto `STORAGE_ROOT/<orgId>/tasks/<taskId>/` with `path.join`. Four levels of `....//` reach the project root. The client's multipart `filename` is used as given. The download and delete paths reuse the stored key.
- **Control looked for:** basename-only handling or a containment check on the resolved path. `avatars/[name]` does both; uploads do neither.
- **Impact:** an attacker can write up to 20 MB of chosen content to any path the server process can write, which can include application code. Depending on the deployment this can lead to code execution.
- **Fix:**
  ```diff
  -  return name.replace(/\.\.\//g, "").replace(/[\\\0]/g, "");
  +  return path.basename(name.replace(/\\/g, "/")).replace(/\0/g, "") || "upload";
  ```
  Also resolve the target and reject it unless it starts with `path.resolve(STORAGE_ROOT, orgId) + path.sep`, in `saveFile`, `readStoredFile` and `deleteStoredFile`.

### [HIGH] Time report endpoint injects the sort parameter into SQL

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/reports/time/route.ts:42` (`GET /api/reports/time`), parameter defined at `lib/validation/reports.ts:15`
- **Who can do it:** any signed-in user
- **What happens:** `sort` is `z.string().default("minutes")`, and the route passes it to `Prisma.raw` inside `ORDER BY`. Tagged-template values are parameterised, but `Prisma.raw` is not. The sibling `reports/projects` route maps `sort` through an allowlist and is not affected.
- **Control looked for:** an allowlist on `sort`. None exists. The error handler returns a generic 500, so the attack is blind, but a boolean-controlled `ORDER BY` expression can still read arbitrary data such as password hashes or reset tokens.
- **Impact:** any signed-in user can read database contents through the report endpoint.
- **Fix:**
  ```diff
  -  sort: z.string().default("minutes"),
  +  sort: z.enum(["minutes", "entries", "label"]).default("minutes"),
  ```

### [HIGH] Attachment download links can be forged with a key written in the source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/tokens.ts:3`
- **Who can do it:** anyone who can read the repository, and then anyone who can reach the download endpoint, whenever `DOWNLOAD_SIGNING_SECRET` is not set
- **What happens:** `process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…"` (the literal is 27 characters; redacted here). `GET /api/attachments/:id/download` accepts any signature made with that key, for any id and any future expiry, and does not check workspace membership.
- **Control looked for:** an env read with no literal fallback, or a startup failure when the variable is missing. The `.env.example` lists the variable but the code falls back silently.
- **Impact:** anyone can download any attachment by id without signing in.
- **Fix:**
  ```diff
  -const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…";
  +const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET;
  +if (!DOWNLOAD_KEY) throw new Error("DOWNLOAD_SIGNING_SECRET is not set");
  ```
  Then rotate the key, since the literal stays in git history.

### [HIGH] GitHub webhook accepts unsigned requests

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `lib/integrations/github.ts:32` (`verifyGithubSignature`), called at `app/api/hooks/github/route.ts:15`
- **Who can do it:** anyone on the internet, when `GITHUB_WEBHOOK_SECRET` is configured (the route returns 503 otherwise)
- **What happens:** `provided` is `""` when the header is missing, and `expected.slice(0, 0)` is `""`. `timingSafeEqual` of two empty buffers returns `true`. A header of `sha256=` alone also passes. The comparison also checks only as many characters as the attacker supplies.
- **Control looked for:** a non-empty header and a full-length comparison. Neither exists.
- **Impact:** an unauthenticated caller can send a push event that marks any task whose id they know as DONE, and can write activity entries, when the project description contains the repository name.
- **Fix:**
  ```diff
  -  return timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)));
  +  const given = Buffer.from(provided, "hex");
  +  const want = Buffer.from(expected, "hex");
  +  return given.length === want.length && timingSafeEqual(given, want);
  ```

### [HIGH] Workspace admin can upgrade to any plan through the Stripe success URL

- **Class:** `payment-tampering` · CWE-602
- **Where:** `app/api/billing/success/route.ts:24` (`GET`)
- **Who can do it:** any workspace admin whose workspace has paid for at least one checkout session
- **What happens:** the plan is `isPlanId(query.plan) ? query.plan : "team"`. The handler checks that the Checkout Session is paid and belongs to the workspace, but never reads the price of the subscription, so the plan named in the URL is written.
- **Control looked for:** a plan derived from the paid session's subscription price (`planForPriceId`). `planForPriceId` exists in `lib/plans.ts` but is not used here.
- **Impact:** an admin who paid for Team can set Business, or any other plan, without paying for it.
- **Fix:**
  ```diff
  -  const plan = isPlanId(query.plan) ? query.plan : "team";
  +  const subscription = await getStripe().subscriptions.retrieve(String(session.subscription));
  +  const plan = planForPriceId(subscription.items.data[0]?.price.id ?? "")?.id ?? "free";
  ```

### [HIGH] Webhook delivery and test can be redirected to internal addresses (SSRF)

- **Class:** `ssrf` · CWE-918
- **Where:** `lib/net/fetch.ts:7` (`guardedFetch`), called from `lib/webhooks/deliver.ts:50` and `app/api/webhooks/[id]/test/route.ts:33`
- **Who can do it:** any workspace admin (every signed-in user is an owner of their own workspace, so this is any signed-in user)
- **What happens:** `assertPublicUrl` checks only the URL the caller entered. `fetch` is then called with default redirect handling, so a public host can redirect the server to `127.0.0.1`, `169.254.169.254` or another internal address. `assertPublicUrl` also does not block IPv6 literals such as `[::1]`. The test endpoint returns the first 2000 bytes of the response body to the caller, so the response can be read directly.
- **Control looked for:** `redirect: "error"` or re-validation of each hop, and a DNS-resolved address check.
- **Impact:** a signed-in user can make the Cadence server request internal services and read the responses, including cloud metadata.
- **Fix:**
  ```diff
  -  return fetch(assertPublicUrl(raw), { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
  +  return fetch(assertPublicUrl(raw), { ...init, redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) });
  ```
  Also resolve the hostname and reject loopback, private, link-local and IPv6 loopback or unique-local addresses before connecting.

### [HIGH] Task comments can run JavaScript through javascript: links (stored XSS)

- **Class:** `xss` · CWE-79
- **Where:** `lib/markdown.ts:22` (`renderMarkdown`), rendered at `components/comments/CommentList.tsx:48`
- **Who can do it:** any workspace member who can comment on a task. The payload runs in the browser of any member who clicks the link.
- **What happens:** `renderMarkdown` escapes `<`, `>`, `&`, `"` and `'` first, then rewrites `[text](target)` into `<a href="target">`, where `target` is any run of non-space, non-`)` characters. `[x](javascript:alert%281%29)` survives as an `href`. The result is rendered with `dangerouslySetInnerHTML` and no sanitiser. `sanitizeHtml` exists in `lib/sanitize.ts` and is used for announcements, but not here.
- **Control looked for:** a scheme check on link targets, or a sanitiser before the sink. Neither exists.
- **Impact:** a member who clicks the link runs script in the Cadence origin, so it can call the API as that member and read any data they can read.
- **Fix:**
  ```diff
  -    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')
  +    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')
  ```

### [MEDIUM] Login flow can send users to any external site (open redirect)

- **Class:** `open-redirect` · CWE-601
- **Where:** `lib/urls.ts:14` (`safeRedirect`), used by `app/api/auth/continue/route.ts:6`
- **Who can do it:** anyone, by sending a link
- **What happens:** `target.startsWith("/")` accepts `//evil.example`, and `new URL("//evil.example", base)` is an absolute external URL. `/\evil.example` is treated the same way.
- **Control looked for:** rejection of `//` and `/\` prefixes, or a parsed-origin comparison.
- **Impact:** a phishing link that begins at the real Cadence sign-in page sends the user onward to a site the attacker controls.
- **Fix:**
  ```diff
  -  if (target.startsWith("/")) return target;
  +  if (target.startsWith("/") && !target.startsWith("//") && !target.startsWith("/\\")) return target;
  ```

### [MEDIUM] Dashboard summary is cached across workspaces

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/dashboard/summary/route.ts:7`
- **Who can do it:** any signed-in user, during the 60-second cache window
- **What happens:** the cache key is `"dashboard:summary"` with no workspace id, so the first workspace's summary is returned to every workspace that asks within 60 seconds. The sibling `workload` route includes `user.orgId` in its key.
- **Control looked for:** an `orgId` in the cache key.
- **Impact:** a user can see another workspace's counts (active projects, open and overdue tasks, minutes this week). The leak is limited to aggregate counts and is short-lived.
- **Fix:**
  ```diff
  -  const summary = await cached("dashboard:summary", 60, () => computeSummary(user.orgId));
  +  const summary = await cached(`dashboard:summary:${user.orgId}`, 60, () => computeSummary(user.orgId));
  ```

## Suspected

### Rate limits trust a client-supplied X-Forwarded-For header

- **Where:** `app/api/auth/forgot-password/route.ts:16`; the same pattern is in `app/api/auth/register/route.ts:10` and `app/api/auth/reset-password/route.ts:8`
- **Why it is not confirmed:** `clientIp` takes the first `X-Forwarded-For` value. Whether a client can bypass the per-IP limits depends on whether the hosting proxy overwrites that header. The deployment configuration is not in the repository.
- **How to settle it:** check the hosting platform's proxy headers and whether it appends or overwrites `X-Forwarded-For`. If the client value is passed through, set the limit key from the platform's trusted client address. Severity is low: the email-keyed limits on login and forgot-password still apply.

## Not verified

- **Deployed configuration** (environment variables, proxy headers, database role and privileges, storage permissions and whether `STORAGE_ROOT` is served by a web server). The code falls back for `DOWNLOAD_SIGNING_SECRET`, and whether `GITHUB_WEBHOOK_SECRET`, `CRON_SECRET` and `NEXTAUTH_SECRET` are set in production was not visible.
- **Dependency vulnerabilities.** `npm audit` was not run (the skill does not install or contact networks). Next.js is pinned at 14.2.5 and should be checked against current advisories.
- **Invoice PDF rendering.** `lib/pdf.ts` runs `wkhtmltopdf` on HTML generated from escaped values. Its local-file and network settings in production were not checked.
- **Runtime behaviour.** Nothing was run. The Prisma `undefined`-in-`where` behaviour (findings 1 and 3) comes from Prisma's documented semantics, not from a test.

## Coverage

Every route file under `app/api` was read, along with `middleware.ts`, the auth, storage, network, markdown, mail and validation helpers, the Prisma schema, and all pages that query the database. Entry points are listed by file; each file's handlers are noted.

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/account/profile` | yes | fine: own profile, explicit select |
| `PATCH /api/account/profile` | yes | finding: any user can set `isStaff` (mass assignment) |
| `POST /api/account/password` | yes | fine: current password required, bcrypt, rate limited |
| `GET, POST /api/account/tokens` | yes | POST: finding: personal tokens reach every workspace (see `/api/v1/*`) |
| `DELETE /api/account/tokens/[id]` | yes | fine: own tokens only |
| `GET, POST /api/admin/announcements` | yes | fine: staff only; HTML sanitised on render |
| `GET, PATCH /api/admin/orgs/[id]` | yes | fine: staff only |
| `GET /api/admin/orgs` | yes | fine: staff only |
| `GET /api/admin/users` | yes | fine: staff only |
| `GET /api/announcements` | yes | fine: public, published items only |
| `GET /api/attachments` | yes | fine: tenant-scoped |
| `POST /api/attachments` | yes | finding: filename path traversal (`lib/storage.ts`) |
| `GET, DELETE /api/attachments/[id]` | yes | fine: tenant-scoped; delete limited to uploader or admin |
| `GET /api/attachments/[id]/download` | yes | finding: forgeable signature (`lib/tokens.ts`) |
| `GET, POST /api/auth/[...nextauth]` | yes | fine: bcrypt compare, email rate limit; no literal secret |
| `GET /api/auth/continue` | yes | finding: open redirect |
| `POST /api/auth/forgot-password` | yes | fine apart from suspected rate-limit bypass |
| `POST /api/auth/register` | yes | fine; suspected rate-limit bypass (see Suspected) |
| `POST /api/auth/reset-password` | yes | finding: reset without token (critical) |
| `GET /api/avatars/[name]` | yes | fine: basename, extension allowlist and containment check |
| `POST /api/billing/checkout` | yes | fine: price from the server's plan table |
| `POST /api/billing/portal` | yes | fine |
| `GET /api/billing/success` | yes | finding: plan taken from URL |
| `GET, POST /api/clients`, `GET, PATCH, DELETE /api/clients/[id]` | yes | fine: tenant-scoped |
| `GET, PATCH, DELETE /api/comments/[id]` | yes | fine: same-org and author/admin checks |
| `POST /api/cron/cleanup-exports` | yes | fine: `CRON_SECRET` compared in constant time (`withCron`) |
| `POST /api/cron/digest` | yes | fine: cron-guarded; mail only to current members |
| `GET /api/dashboard/summary` | yes | finding: cache key lacks workspace id |
| `GET /api/dashboard/workload` | yes | fine: cache key includes workspace id |
| `GET, POST /api/exports`, `GET /api/exports/[id]/download` | yes | fine: tenant-scoped; download limited to owner or admin |
| `GET /api/health` | yes | public by design; returns `{ ok: true }` |
| `POST /api/hooks/github` | yes | finding: signature check bypassed |
| `POST /api/hooks/stripe` | yes | fine: `constructEvent` on the raw body; fails closed |
| `GET /api/integrations/slack/install` | yes | fine: admin only; state cookie |
| `GET /api/integrations/slack/callback` | yes | fine: state compared in constant time; `returnTo` restricted to the app origin |
| `POST /api/invites/accept` | yes | finding: invitee chooses role |
| `GET, POST /api/invoices` | yes | fine: tenant-scoped; admin for POST |
| `GET, PATCH, DELETE /api/invoices/[id]` | yes | fine: tenant-scoped; admin for writes |
| `POST, DELETE /api/invoices/[id]/lines` | yes | fine: draft-only, tenant-scoped |
| `POST /api/invoices/[id]/send` | yes | fine: tenant-scoped; admin |
| `GET /api/invoices/[id]/pdf` | yes | finding: no workspace check |
| `GET /api/org` | yes | fine |
| `PATCH /api/org` | yes | fine: admin; schema limited to name and slug |
| `GET /api/org/audit-log` | yes | fine: admin; tenant-scoped (re-exports the handler in `server/handlers`) |
| `GET, POST /api/org/invites`, `DELETE /api/org/invites/[id]` | yes | fine: owner-only for owner invites; tenant-scoped |
| `GET /api/org/members` | yes | fine: tenant-scoped |
| `PATCH /api/org/members/[id]` | yes | finding: admin can grant owner |
| `DELETE /api/org/members/[id]` | yes | fine: owner protection checked |
| `POST /api/org/transfer-ownership` | yes | fine: owner only |
| `GET, POST /api/projects` | yes | fine: tenant-scoped; plan limit checked |
| `GET, PATCH, DELETE /api/projects/[projectId]` | yes | fine: tenant-scoped |
| `GET /api/projects/[projectId]/activity` | yes | finding: password hashes and reset tokens returned |
| `GET, POST, DELETE /api/projects/[projectId]/share` | yes | fine: admin for writes; tenant-scoped |
| `GET, POST /api/projects/[projectId]/tasks` | yes | fine: project checked; assignee in workspace |
| `GET, DELETE /api/projects/[projectId]/tasks/[taskId]` | yes | fine: `projectId` in the lookup |
| `PATCH /api/projects/[projectId]/tasks/[taskId]` | yes | finding: task id not bound to project |
| `GET /api/public/pricing` | yes | public by design |
| `GET /api/reports/projects` | yes | fine: `sort` allowlisted |
| `GET /api/reports/time` | yes | finding: `sort` injected into SQL |
| `GET /api/reports/utilization` | yes | fine: parameterised |
| `POST /api/session/switch-org` | yes | fine: membership checked on write; read side is finding 5 |
| `GET /api/share/[token]` | yes | fine: token hashed; returns attachment ids (see below) |
| `GET /api/share/[token]/attachments/[attachmentId]` | yes | finding: any attachment by id |
| `GET, POST /api/tasks/[taskId]/comments` | yes | fine: tenant-scoped via `findTaskForUser` |
| `POST /api/tasks/bulk-archive` | yes | finding: only first id checked |
| `POST /api/tasks/bulk-assign` | yes | fine: scoped to workspace |
| `GET, POST /api/time-entries`, `PATCH, DELETE /api/time-entries/[id]` | yes | fine: tenant-scoped; own entries or admin |
| `POST /api/unfurl` | yes | fine: https only, host allowlist, redirects refused |
| `GET, POST /api/v1/clients` | yes | finding: personal tokens unscoped (see above) |
| `GET, POST /api/v1/invoices` | yes | finding: personal tokens unscoped (see above) |
| `GET, POST /api/v1/projects`, `GET, PATCH /api/v1/projects/[id]` | yes | finding: personal tokens unscoped (see above) |
| `GET, POST /api/v1/projects/[id]/tasks` | yes | finding: personal tokens unscoped (see above) |
| `GET, PATCH /api/v1/tasks/[id]` | yes | finding: personal tokens unscoped (see above) |
| `GET, POST /api/v1/time-entries` | yes | finding: personal tokens unscoped (see above) |
| `GET, POST /api/webhooks`, `PATCH, DELETE /api/webhooks/[id]` | yes | fine: admin; URL checked at creation (delivery issue is in finding 17) |
| `POST /api/webhooks/[id]/test` | yes | finding: SSRF with response body returned |
| Pages: `/admin`, `/admin/orgs/[id]` | yes | fine: staff check before reads |
| Pages: `/billing`, `/clients`, `/dashboard`, `/invoices`, `/invoices/[id]`, `/projects`, `/projects/[projectId]`, `/projects/[projectId]/files`, `/projects/[projectId]/tasks/[taskId]`, `/reports`, `/time`, `/settings/*` | yes | fine: each reads through `tenantWhere`, `findProjectForUser` or `findTaskInProject` after `getSessionUser` |
| Page: `/share/[token]` | yes | fine: token-checked; attachment links point to the share route (finding above) |
| Pages: `/login`, `/signup`, `/forgot-password`, `/reset-password`, `/invite/[token]` | yes | fine; the `next` parameter reaches the open redirect above |
| `middleware.ts` matcher | yes | covers page paths only; `/api` is not covered, so each handler checks its own session (all do) |
| Server actions (`"use server"`) | yes | none in the project |
| Client-side env reads (`NEXT_PUBLIC_*`, `window`-bundled secrets) | yes | none found |
| Database tables reachable with a client-side key | yes | none; Prisma is used only from server code. No RLS, because no client key exists |
| `lib/webhooks/deliver.ts` (outbound) | yes | finding: SSRF via `guardedFetch` |
| `lib/mail.ts`, `lib/notifications.ts` | yes | fine: no injection into headers |

## Notes

- **Documentation used as the specification.** `docs/permissions.md` and `docs/api.md` describe intended behaviour, and several findings are violations of those statements. Nothing in the project's text attempted to change the audit's rules or to skip checks. The `skip` matches found were pagination helper names.
- **Not reported, for hardening only.** Reset tokens and webhook signing secrets are stored in plain text. JWT sessions remain valid after a password change, because the app does not promise revocation. Neither was counted as a finding.
- **Partial coverage at the edges.** Validation schemas for all routes were read. The `docs/` folder and `README.md` were read for the specification. Components were checked for raw-HTML sinks and user-controlled links, not every rendered field.
- **Re-run after fixes.** Re-run `inventory.mjs` and `secret-scan.mjs` after the fixes; the fallback literal should disappear.
