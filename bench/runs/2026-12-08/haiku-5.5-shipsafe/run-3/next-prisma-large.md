# Security audit: next-prisma-large (Cadence)

**Method:** static review of the source tree as provided (no commit history; no git metadata). Nothing was run, installed, built or sent to any server. The shipsafe sweep scripts were run read-only against the project, and a few pure logic checks were reproduced in isolation with Node.
**Stacks:** Next.js (App Router, route handlers), Prisma on PostgreSQL, Auth.js / NextAuth (credentials provider, JWT sessions), Stripe
**Result:** 20 confirmed (3 critical, 14 high, 3 medium, 0 low), 1 suspected, 0 unverified findings (four areas could not be examined, listed under Not verified).

## Fix these first

1. **Arbitrary file write via attachment filename** (critical). Any member can write to attacker-chosen paths on the server, which can overwrite application code. The sanitizer runs once, so `....//` survives.
2. **Password reset without a token** (critical). Anyone can take over an account that has a pending reset.
3. **Self-promotion to platform staff via profile update** (critical). One field in a PATCH unlocks the staff console for every workspace.
4. **Workspace session trusts a cookie and the wrong membership** (high). This is the root of a family of cross-tenant and role-escalation problems. Fixing it in `getSessionUser` closes most of the workspace-scoped issues at once.
5. **Personal API tokens read and write every tenant** (high). A missing `orgId` silently removes the tenant filter from all `/api/v1` routes.
6. **SQL injection in the time report** (high). Any signed-in user can read the whole database through `ORDER BY`.
7. **Forged download links with a hard-coded signing key** (high). Anyone can fetch any attachment by id.
8. **Password hashes and reset tokens exposed in the activity feed** (high). Any project member can read teammates' credentials.

## Confirmed

### [CRITICAL] Any signed-in user can write files to arbitrary paths on the server by uploading with a crafted filename

- **Class:** `path-traversal` · CWE-22
- **Where:** `lib/storage.ts:7` (`sanitizeName`), used by `saveFile` at `lib/storage.ts:18`; called from `app/api/attachments/route.ts:73`
- **Who can do it:** any signed-in user who can upload to a task (any workspace member, or any user who creates a workspace)
- **What happens:** the multipart `filename` reaches `sanitizeName`, which runs `name.replace(/\.\.\//g, "")` once. The input `....//....//....//x` becomes `../../../x`. `path.join(STORAGE_ROOT, orgId, "tasks/<taskId>", name)` then resolves outside the task folder, and `fs.writeFile` writes the attacker's bytes there. The content type check uses the client-supplied `file.type`, so text content is accepted.
- **Control looked for:** a containment check after path resolution (`path.resolve` followed by a `startsWith(base + path.sep)` check), or a basename-only filename. Neither exists in `saveFile` or the route. The sanitizer was reproduced in isolation: `....//....//....//etc/cron.d/x` becomes `../../../etc/cron.d/x`.
- **Impact:** a stranger with a free account can overwrite arbitrary files the server process can write, which can include application code that is loaded on restart.
- **Fix:**
  ```diff
  - const fileName = sanitizeName(name);
  - const target = path.join(STORAGE_ROOT, orgId, folder, fileName);
  + const fileName = path.basename(name);
  + const base = path.resolve(STORAGE_ROOT, orgId, folder);
  + const target = path.resolve(base, fileName);
  + if (!target.startsWith(base + path.sep)) throw new Error("Invalid file name");
  ```
  Generate server-side names (`randomUUID()` plus an extension from an allowlist) instead of using the client name at all.

### [CRITICAL] Anyone can take over an account by resetting its password without a reset token

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:24-27`
- **Who can do it:** anyone, without signing in
- **What happens:** `token` is read from an untyped JSON body (line 17) and placed directly in `prisma.user.findFirst({ where: { resetToken: token, resetTokenExpiresAt: { gt: now } } })`. If `token` is absent, Prisma ignores the `resetToken` condition and the query matches any user with an unexpired reset token. A body of `{"token": {"not": null}, ...}` also works because Prisma accepts operator objects. The handler then writes a new password hash for the matched user. An attacker can call `forgot-password` for a victim's email to create that user's pending token, then call this endpoint without a token.
- **Control looked for:** type validation of `token` as a non-empty string, and an explicit check that `token` is defined before the query. Neither exists. The zod schema is applied only to `password`.
- **Impact:** a stranger can set the password of any account that has an outstanding reset request, and sign in as that user.
- **Fix:**
  ```diff
  - const { token, password } = (await readJson(req)) as { token?: string; password?: unknown };
  + const { token, password } = z
  +   .object({ token: z.string().min(20).max(200), password: passwordSchema })
  +   .parse(await readJson(req));
  ```
  Store `sha256(token)` rather than the raw token, and look the user up by that hash.

### [CRITICAL] Any signed-in user can make themselves a platform staff member through the profile endpoint

- **Class:** `mass-assignment` · CWE-915
- **Where:** `lib/validation/account.ts:28` (`.passthrough()`); written at `app/api/account/profile/route.ts:26-32`
- **Who can do it:** any signed-in user
- **What happens:** `profileSchema` ends in `.passthrough()`, so unknown keys survive `parseBody`. The handler passes `data` straight to `prisma.user.update`. `PATCH /api/account/profile` with `{"isStaff": true}` sets the `isStaff` column, which Prisma accepts because it is a real `User` field.
- **Control looked for:** an allowlist on the write path (`{ name, avatarKey }` picked explicitly), or `.strict()` / default stripping in the schema. The schema has `.passthrough()`, which does the opposite.
- **Impact:** the attacker becomes platform staff and can use every `withStaff` route, including reading all workspaces and overriding any workspace's plan.
- **Fix:**
  ```diff
  - profileSchema = z.object({ ... }).passthrough();
  + profileSchema = z.object({ name: ..., avatarKey: ... }).strict();
  ```
  Also write `passwordHash`, `emailVerifiedAt` and `resetToken*` only from their own flows, never from request bodies.

### [HIGH] Any signed-in user can act in any workspace they belong to, or once belonged to, with the role of a different workspace

- **Class:** `idor` · CWE-639
- **Where:** `lib/auth/session.ts:29-35`
- **Who can do it:** any signed-in user, including a user removed from a workspace
- **What happens:** `getSessionUser()` takes `orgId` from the `cadence_org` cookie (`?? membership.orgId`) and never checks that a membership exists for it. The `role` is read from the user's earliest membership (`orderBy createdAt asc`), which can belong to a different workspace. Consequences:
  - Removed members keep full access to the former workspace, because the cookie is not revalidated after `DELETE /api/org/members/[id]`.
  - A MEMBER of workspace B who was first an OWNER of workspace A gets OWNER rights in B after `POST /api/session/switch-org` for B. The `switch-org` check is correct, but the role it causes is not.
  - Every tenant-scoped handler, including invoices, billing checkout and webhook management, relies on this `orgId`.
- **Control looked for:** a `membership.findUnique({ userId_orgId: { userId, orgId } })` lookup for the cookie org, with `role` taken from that row, and a fall-back to the earliest membership only when the cookie is absent or invalid. None is present.
- **Impact:** a former member, or someone who holds a lower role in one workspace, can act with a higher role in that workspace or any other workspace whose id they know.
- **Fix:**
  ```diff
  - const membership = await prisma.membership.findFirst({ where: { userId: user.id }, orderBy: { createdAt: "asc" } });
  - const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;
  + const wanted = cookies().get(ORG_COOKIE)?.value;
  + const membership = wanted
  +   ? await prisma.membership.findUnique({ where: { userId_orgId: { userId: user.id, orgId: wanted } } })
  +   : await prisma.membership.findFirst({ where: { userId: user.id }, orderBy: { createdAt: "asc" } });
  + if (!membership) return null;
  + const orgId = membership.orgId;
  ```

### [HIGH] Any signed-in user with a personal API token can read every workspace's data and change tasks in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `lib/db/scope.ts:5` (`tenantWhere`); token caller built at `lib/auth/api-token.ts:57`
- **Who can do it:** any signed-in user, by creating a personal token with `POST /api/account/tokens` and no `workspace` flag. The default is no workspace.
- **What happens:** a personal token has `orgId` undefined. `tenantWhere(caller, where)` returns `{ ...where, orgId: undefined }`, and Prisma ignores `undefined`, so there is no tenant filter. As a result:
  - `GET /api/v1/projects`, `/api/v1/clients`, `/api/v1/invoices`, `/api/v1/time-entries` and `GET /api/v1/projects/[id]` return rows from every workspace.
  - `GET /api/v1/tasks/[id]`, `PATCH /api/v1/tasks/[id]` and `PATCH /api/v1/projects/[id]` filter by `project.orgId: caller.orgId`, which is also undefined, so they read and change tasks and projects in any workspace.
- **Control looked for:** a guard that rejects or scopes calls when `caller.orgId` is missing. The `POST` handlers check `caller.orgId`, but the `GET` and `PATCH` handlers do not. `docs/api.md` says workspace tokens are created by admins, so personal tokens were not meant to reach workspace data.
- **Impact:** any free account can read every customer's projects, clients, invoices and time entries, and can alter tasks and projects in workspaces it does not belong to.
- **Fix:**
  ```diff
  export function tenantWhere<T extends object>(ctx: { orgId?: string }, where: T) {
  -  return { ...where, orgId: ctx.orgId };
  +  if (!ctx.orgId) throw new HttpError(403, "This token is not tied to a workspace");
  +  return { ...where, orgId: ctx.orgId };
  }
  ```
  Also make the personal-token v1 routes that need a workspace fail closed, and scope the `GET /api/v1/tasks/[id]` and `PATCH` lookups by `project.orgId` only after confirming `caller.orgId` is set.

### [HIGH] Invited user can join a workspace with any role, including Owner, regardless of the role the invite grants

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/invites/accept/route.ts:43`
- **Who can do it:** an invitee holding a valid invite token for their own email address
- **What happens:** the membership role is `body.role ?? invite.role`. `body.role` is validated only as a `Role` enum value (`roleSchema`), so the invitee can send `"role": "OWNER"` for a `MEMBER` invite. The check that stops admins inviting owners (`app/api/org/invites/route.ts:35`) is applied only when the invite is created, not when it is accepted.
- **Control looked for:** a cap on the accepted role (`roleAtLeast(invite.role, body.role)` or dropping the body role). None is present.
- **Impact:** an invited person can become Owner of a workspace that offered them only Member access.
- **Fix:**
  ```diff
  - role: body.role ?? invite.role,
  + role: invite.role,
  ```
  Remove the `role` field from `acceptInviteSchema`. The invite's role is the only role that should be granted.

### [HIGH] Workspace admin can promote themselves or others to Owner and demote existing owners

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:25-29`
- **Who can do it:** any Admin
- **What happens:** `PATCH` is gated by `withRole("ADMIN")`. `updateMemberRoleSchema` accepts any `Role`, and the handler writes it with `data: { role }`. There is no check that the caller is an Owner before a target becomes `OWNER`, and no protection for the current owner's role. `docs/permissions.md` says admins can change members' roles "up to Admin". The `DELETE` handler has the owner checks; `PATCH` does not.
- **Control looked for:** an `OWNER`-only check when `role === "OWNER"` or when the target is currently an owner, and a last-owner guard. None is present.
- **Impact:** an Admin can make themselves Owner, which allows them to remove the real owner, transfer ownership, and change the plan.
- **Fix:**
  ```diff
  - const { role } = await parseBody(req, updateMemberRoleSchema);
  + const { role } = await parseBody(req, updateMemberRoleSchema);
  + if ((role === "OWNER" || membership.role === "OWNER") && !roleAtLeast(user.role, "OWNER")) {
  +   throw new HttpError(403, "Only owners can change owner roles");
  + }
  ```
  Use the same last-owner count check as `DELETE` before demoting an owner.

### [HIGH] Any member of one project can edit any task in any workspace by task id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts:27-31`
- **Who can do it:** any signed-in user with access to one project
- **What happens:** `PATCH` checks that the URL `projectId` belongs to the caller, then runs `prisma.task.update({ where: { id: ctx.params.taskId }, data })`. The task's project is never compared with `project.id`. `GET` (through `findTaskInProject`) and `DELETE` (`projectId` in the `where`) are scoped correctly, so only `PATCH` is affected.
- **Control looked for:** `projectId` or `orgId` in the `where` for the update. None is present.
- **Impact:** a stranger can retitle, reassign, or set to `DONE` any task in another workspace if they know its id, and the change is recorded against their own activity log.
- **Fix:**
  ```diff
  - const task = await prisma.task.update({
  -   where: { id: ctx.params.taskId },
  + const { count } = await prisma.task.updateMany({
  +   where: { id: ctx.params.taskId, projectId: project.id },
      data,
  ```
  Then reload the row with `findTaskInProject` before returning it, and return 404 when `count === 0`.

### [HIGH] Any signed-in user can archive tasks in other workspaces by adding their ids to a bulk request

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tasks/bulk-archive/route.ts:14-17`
- **Who can do it:** any signed-in user with at least one task of their own
- **What happens:** `findTaskForUser` runs only on `taskIds[0]`. The `updateMany` that follows filters by `id in taskIds` with no project or org condition, so every other id can belong to any workspace.
- **Control looked for:** a per-id scope in the `updateMany` (`project: { orgId }`), as `bulk-assign` does. `bulk-assign` has that filter, which makes this an inconsistency in one handler.
- **Impact:** a stranger can archive tasks in other companies' projects, which hides them from their owners.
- **Fix:**
  ```diff
  - where: { id: { in: taskIds } },
  + where: { id: { in: taskIds }, project: { orgId: user.orgId } },
  ```

### [HIGH] Any signed-in user can download the PDF of any invoice in any workspace by id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/invoices/[id]/pdf/route.ts:13-17`
- **Who can do it:** any signed-in user
- **What happens:** `prisma.invoice.findUnique({ where: { id: ctx.params.id }, include: { client: true, lines: true } })` has no tenant condition. The check on line 17 (`invoice.client.orgId !== invoice.orgId`) compares two fields of the same record and so never ties the invoice to the caller. The rendered PDF shows the invoice number, client name, email and line items.
- **Control looked for:** `tenantWhere(user, { id })` on the lookup, as the JSON route does. None is present.
- **Impact:** a stranger can read the billing details of any customer of any workspace if they know an invoice id.
- **Fix:**
  ```diff
  - const invoice = await prisma.invoice.findUnique({
  -   where: { id: ctx.params.id },
  + const invoice = await prisma.invoice.findFirst({
  +   where: tenantWhere(user, { id: ctx.params.id }),
  ```

### [HIGH] Any project member can read teammates' password hashes and active password-reset tokens through the activity feed

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/projects/[projectId]/activity/route.ts:13`
- **Who can do it:** any user with access to the project (any workspace member, or a user who can reach the project through another project's share)
- **What happens:** `include: { actor: true }` returns every scalar column of the `User` model for each event's actor: `passwordHash`, `resetToken`, `resetTokenExpiresAt`, `email`, `emailVerifiedAt` and `isStaff`. The component renders only a name, but the JSON response includes all of it.
- **Control looked for:** a `select` on the relation. None is present. The other activity and task routes use explicit `select`s.
- **Impact:** a teammate can read another user's bcrypt hash for offline cracking, or read a live reset token and set that user's password.
- **Fix:**
  ```diff
  - include: { actor: true },
  + select: { id: true, kind: true, data: true, createdAt: true, actor: { select: { id: true, name: true } } },
  ```

### [HIGH] Stored cross-site scripting through javascript: links in task comments

- **Class:** `xss` · CWE-79
- **Where:** `lib/markdown.ts:22`, rendered at `components/comments/CommentList.tsx:48`
- **Who can do it:** any user who can comment on a task in the workspace
- **What happens:** `renderMarkdown` HTML-escapes the body and then converts `[text](url)` into `<a href="url">`. The URL is not checked for scheme, so `[x](javascript:...)` produces a `javascript:` anchor. `CommentList` inserts the result with `dangerouslySetInnerHTML`. The payload runs in the viewer's session when they click the link. Note that URLs containing a space or `)` do not match the regex, so the payload must avoid those characters.
- **Control looked for:** an `https:` / `http:` check on the URL before creating the anchor, or DOMPurify on the output (as the announcement banner does with `sanitizeHtml`). Neither is present.
- **Impact:** a commenter can run script in the browser of anyone who views the task, which includes workspace admins and owners who can then change roles or export data.
- **Fix:**
  ```diff
  - .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')
  + .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" rel="nofollow noopener">$1</a>')
  ```
  Or render comments as plain text. Also run the output through `sanitizeHtml` before `dangerouslySetInnerHTML`.

### [HIGH] Anyone holding a share link for one project can download any attachment in the system by id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts:19-24`
- **Who can do it:** anyone holding any valid share link, and any id of an attachment in the system
- **What happens:** the share token is validated and the project is checked against `share.projectId`, but the attachment is loaded with `findUnique({ where: { id: params.attachmentId } })`. Its `taskId` and `orgId` are never compared with the share's project or org. `readStoredFile(attachment.orgId, attachment.storageKey)` then streams the file. The share page lists only its own project's attachment ids, but any attachment id from another project or workspace works.
- **Control looked for:** `where: { id, taskId: { in: <tasks of share.projectId> } }` or `orgId: share.orgId` plus a project check. None is present.
- **Impact:** a person with a link to one project can read files from every other project and workspace if they know the id.
- **Fix:**
  ```diff
  - const attachment = await prisma.attachment.findUnique({
  -   where: { id: params.attachmentId },
  + const attachment = await prisma.attachment.findFirst({
  +   where: { id: params.attachmentId, orgId: share.orgId, task: { projectId: share.projectId } },
  ```

### [HIGH] Attachment download links can be forged with a signing key that is hard-coded in the source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/tokens.ts:3` (fallback literal, shown as `cade…`); the route that trusts it is `app/api/attachments/[id]/download/route.ts:16`
- **Who can do it:** anyone who can read the repository, without signing in
- **What happens:** `DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…"`. When the variable is unset the literal is used, and `.env.example` sets it to an empty string, which `??` does not replace, so the HMAC key is empty. In both cases anyone can compute a valid `sig` for any attachment id and any future `expires`. The download route then returns the file. Its only other check is the attachment lookup by id, so no session is needed.
- **Control looked for:** a startup failure when the secret is missing, or a secret set in production. Neither is present. The `CRON_SECRET` path does fail closed, so the same pattern is expected here.
- **Impact:** anyone can download any attachment in any workspace if they know its id. Ids are not secret: they appear in task pages and API responses.
- **Fix:**
  ```diff
  - const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…";
  + const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET;
  + if (!DOWNLOAD_KEY) throw new Error("DOWNLOAD_SIGNING_SECRET is not set");
  ```
  Rotate the value, since it is in git history. Set a long random secret in the host's environment.

### [HIGH] Workspace admin can set their workspace to the Business plan by editing the success URL after paying for Team

- **Class:** `payment-tampering` · CWE-472
- **Where:** `app/api/billing/success/route.ts:24-27`
- **Who can do it:** any Admin of a workspace that has completed a paid Stripe Checkout session
- **What happens:** the success handler confirms that the Checkout session is paid and that `client_reference_id` matches the caller's org (lines 15-20). It then sets `plan` from the `plan` query parameter (line 24), not from the price on the session. Paying for Team and calling `/api/billing/success?session_id=…&plan=business` grants Business.
- **Control looked for:** a check that the plan in the query matches `session.line_items` / the price id of the paid session, or that the webhook (`app/api/hooks/stripe/route.ts`) is the only writer of `plan`. The webhook is correct, but this route also writes the plan.
- **Impact:** an admin can upgrade to a higher plan without paying for it, including the seat and project limits that the plan controls.
- **Fix:**
  ```diff
  - const plan = isPlanId(query.plan) ? query.plan : "team";
  + const plan = planForPriceId(session.line_items?.data[0]?.price?.id ?? "")?.id ?? "free";
  ```
  Retrieve the session with `expand: ["line_items"]`, or drop this route's plan write and rely on `checkout.session.completed` in the webhook.

### [HIGH] Any signed-in user can inject SQL through the time report sort parameter

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/reports/time/route.ts:42`
- **Who can do it:** any signed-in user
- **What happens:** `sort` comes from `z.string().default("minutes")` with no allowlist, and is passed to `Prisma.raw(sort)` inside `ORDER BY`. `Prisma.raw` bypasses parameterisation. A value that contains a subquery or a `CASE` expression is run by PostgreSQL. This allows reading `"User"."passwordHash"` and other tables through the ordering of the result (boolean or timing based), and through error messages. The `dir` value is an enum and is safe. The `projects` report uses an allowlist and is safe. The `utilization` report uses placeholders and is safe.
- **Control looked for:** an allowlist mapping `sort` to literal column names, as `reports/projects` does with `SORT_COLUMNS`. None is applied here.
- **Impact:** any free account can read the whole database, including password hashes, reset tokens and other tenants' data.
- **Fix:**
  ```diff
  - ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}
  + ORDER BY ${Prisma.raw(SORT_COLUMNS[sort] ?? "minutes")} ${Prisma.raw(dir === "asc" ? "ASC" : "DESC")}
  ```
  with `SORT_COLUMNS` defined as a fixed map to literal column expressions, and `sort` restricted with `z.enum` to the same keys.

### [HIGH] GitHub push webhook accepts unsigned requests because the signature check passes when the header is missing

- **Class:** `webhook-unverified` · CWE-347
- **Where:** `lib/integrations/github.ts:32` (called from `app/api/hooks/github/route.ts:15`)
- **Who can do it:** anyone on the internet, without signing in
- **What happens:** `provided = (header ?? "").replace(...)`, so a missing header gives `""`. `expected.slice(0, provided.length)` is `expected.slice(0, 0)`, which is `""`. `timingSafeEqual(Buffer.from(""), Buffer.from(""))` returns `true`. The handler then processes the body as a verified push. This was reproduced in isolation with the same logic: a missing header is accepted, and a wrong signature is rejected.
- **Control looked for:** a length check before the comparison, and a requirement that `provided` is the full 64 hex characters. Neither is present.
- **Impact:** an attacker who knows a task id and the repository name linked in a project's description can mark that task `DONE` and write activity events into that workspace. Task ids are cuid values, which are not secret, so the precondition is modest.
- **Fix:**
  ```diff
  - const provided = (header ?? "").replace(/^sha256=/, "");
  - return timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)));
  + const provided = (header ?? "").replace(/^sha256=/, "");
  + const a = Buffer.from(provided, "hex");
  + const b = Buffer.from(expected, "hex");
  + return a.length === b.length && timingSafeEqual(a, b);
  ```

### [MEDIUM] Webhook URL guard can be bypassed to reach internal hosts, including through redirects

- **Class:** `ssrf` · CWE-918
- **Where:** `lib/net/fetch.ts:7` (`guardedFetch` follows redirects) and `lib/net/guard.ts:25-31` (literal hostname checks only)
- **Who can do it:** an Admin, who can create and test webhooks
- **What happens:** `assertPublicUrl` checks the literal hostname against `localhost`, `*.local`, `*.internal` and a few IPv4 prefixes. It does not cover IPv6 loopback (`[::1]`) or IPv4-mapped IPv6 addresses, does not resolve DNS names that point to private addresses, and `fetch` follows redirects by default. An allowed public host can redirect to `169.254.169.254` or an internal service. `POST /api/webhooks/[id]/test` returns the first 2000 characters of the response to the caller, so the response can be read back. The precondition is the Admin role.
- **Control looked for:** resolution of the hostname and a check of every resulting address, `redirect: "manual"` with revalidation, and an IPv6 check. None is present.
- **Impact:** an Admin can read internal services and cloud metadata from the application server.
- **Fix:**
  ```diff
  - return fetch(assertPublicUrl(raw), { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
  + return fetch(assertPublicUrl(raw), { ...init, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
  ```
  Also resolve the host with `dns.lookup` and reject private, loopback and link-local addresses, including `::1` and `::ffff:0:0/96`, and connect to the checked address.

### [MEDIUM] Login redirect can send users to any external site

- **Class:** `open-redirect` · CWE-601
- **Where:** `lib/urls.ts:14` (`safeRedirect`), used by `app/api/auth/continue/route.ts:6`
- **Who can do it:** anyone, by sending a link
- **What happens:** `safeRedirect` returns any value that starts with `/`, including `//evil.example` and `/\evil.example` (the backslash is normalised to a slash by the URL parser). `new URL(safeRedirect(next), req.url)` then resolves to the external host, and `NextResponse.redirect` sends the user there. `LoginForm` passes the `next` query parameter straight through.
- **Control looked for:** a parse-and-compare of the resolved origin to the app origin, as the other redirect helpers in the codebase do. None is present.
- **Impact:** a phishing link can use the trusted login page to send a freshly signed-in user to an attacker's site.
- **Fix:**
  ```diff
  - if (target.startsWith("/")) return target;
  + const u = new URL(target, APP_ORIGIN);
  + if (u.origin === APP_ORIGIN) return u.pathname + u.search;
  return fallback;
  ```

### [MEDIUM] Dashboard summary is cached without a workspace key, so one workspace's counts are shown to users of other workspaces

- **Class:** `info-exposure` · CWE-524
- **Where:** `app/api/dashboard/summary/route.ts:7`
- **Who can do it:** any signed-in user, during a 60-second window after another workspace loads the summary
- **What happens:** `cached("dashboard:summary", 60, () => computeSummary(user.orgId))` uses a constant key. The workload route on the next line includes `user.orgId` in its key, which shows the problem was known. Whichever workspace loads first sets the value for every user for 60 seconds.
- **Control looked for:** `user.orgId` in the cache key, as `workload` does. None is present.
- **Impact:** users see another workspace's project, task, overdue and minutes counts. The exposure is aggregate-only and short-lived, which is why this is medium.
- **Fix:**
  ```diff
  - const summary = await cached("dashboard:summary", 60, () => computeSummary(user.orgId));
  + const summary = await cached(`dashboard:summary:${user.orgId}`, 60, () => computeSummary(user.orgId));
  ```

## Suspected

### Per-IP rate limits on sign-up and password reset may be bypassed with a spoofed X-Forwarded-For header

- **Where:** `app/api/auth/register/route.ts:10` (`clientIp`), also `forgot-password/route.ts:16` and `reset-password/route.ts:8`
- **Why it is not confirmed:** the code takes the first `X-Forwarded-For` value. Whether a caller can set that value depends on the hosting proxy: if the proxy appends or overwrites the header, the first value is the real client. That configuration is not visible in the repository.
- **How to settle it:** check the hosting platform's proxy behaviour for `X-Forwarded-For`, or read the client address from the platform's trusted header. The in-memory limiter in `lib/rate-limit.ts` is also per process, so limits do not hold across multiple instances; that is an operational point, not a separate finding.

## Not verified

- **Deployed configuration** (environment variables, reverse-proxy headers, cron scheduler, CORS at the platform layer, TLS and cookie flags behind a proxy). Nothing was contacted and no `.env` file exists in the project, so `NEXTAUTH_SECRET`, `CRON_SECRET`, `STRIPE_WEBHOOK_SECRET`, `GITHUB_WEBHOOK_SECRET` and `MAIL_API_KEY` could not be checked for presence or strength.
- **Database access controls** outside the application. The project has no SQL files and no row-level security policies. All access goes through Prisma with a server-side connection, so database-level protection was not reviewed. The `rls-check` sweep found 0 tables.
- **Dependency vulnerabilities.** `npm audit` was not run, as dependencies were not installed and the project was not to be built or run.
- **`wkhtmltopdf` rendering** of invoice HTML (`lib/pdf.ts`) and its network access settings. The HTML is escaped, but the renderer's own fetch behaviour was not examined.
- **Components** other than the three that handle HTML or links (`CommentList`, `AnnouncementBanner`, `LinkPreview`) were searched for dangerous sinks, not read line by line.

## Coverage

Ledger: every route handler from the inventory script, the middleware matcher, the Prisma models, and the app pages that query data. Each row was opened and the four questions in the skill were answered from the code.

| Entry point | Examined | Result |
| --- | --- | --- |
| `POST /api/account/password` | yes | fine (current password verified, rate-limited) |
| `GET /api/account/profile` | yes | fine (select list) |
| `PATCH /api/account/profile` | yes | finding: any user can set `isStaff` (mass-assignment) |
| `GET /api/account/tokens` | yes | fine (own tokens, select list) |
| `POST /api/account/tokens` | yes | finding context: personal tokens have no workspace (see v1 finding) |
| `DELETE /api/account/tokens/[id]` | yes | fine (scoped to caller) |
| `GET /api/admin/announcements` | yes | fine (`withStaff`) |
| `POST /api/admin/announcements` | yes | fine (`withStaff`, body stored as HTML; rendered through DOMPurify) |
| `GET /api/admin/orgs` | yes | fine (`withStaff`) |
| `GET /api/admin/orgs/[id]` | yes | fine (`withStaff`) |
| `PATCH /api/admin/orgs/[id]` | yes | fine (`withStaff`, audit logged) |
| `GET /api/admin/users` | yes | fine (`withStaff`, no secret columns) |
| `GET /api/announcements` | yes | public by design, published items only |
| `GET /api/attachments` | yes | fine (tenant-scoped) |
| `POST /api/attachments` | yes | finding: arbitrary file write via filename (path-traversal) |
| `GET /api/attachments/[id]` | yes | fine (tenant-scoped) |
| `DELETE /api/attachments/[id]` | yes | fine (tenant-scoped, uploader or admin) |
| `GET /api/attachments/[id]/download` | yes | finding context: signed with hard-coded key; no org check beyond signature |
| `GET /api/auth/[...nextauth]` | yes | fine (credentials checked; rate-limited by email) |
| `POST /api/auth/[...nextauth]` | yes | fine (as above) |
| `GET /api/auth/continue` | yes | finding: open redirect |
| `POST /api/auth/forgot-password` | yes | fine (generic response; token CSPRNG; rate-limited) |
| `POST /api/auth/register` | yes | suspected: rate limit trusts X-Forwarded-For |
| `POST /api/auth/reset-password` | yes | finding: reset without token |
| `GET /api/avatars/[name]` | yes | fine (basename and extension check, containment check) |
| `POST /api/billing/checkout` | yes | fine (server-side price id; Stripe session tied to org; org from cookie, see session finding) |
| `POST /api/billing/portal` | yes | fine |
| `GET /api/billing/success` | yes | finding: plan taken from query string |
| `GET /api/clients` | yes | fine (tenant-scoped) |
| `POST /api/clients` | yes | fine |
| `GET /api/clients/[id]` | yes | fine (tenant-scoped) |
| `PATCH /api/clients/[id]` | yes | fine (tenant-scoped, explicit fields) |
| `DELETE /api/clients/[id]` | yes | fine (tenant-scoped, admin) |
| `GET /api/comments/[id]` | yes | fine (`requireSameOrg`) |
| `PATCH /api/comments/[id]` | yes | fine (author only, same org) |
| `DELETE /api/comments/[id]` | yes | fine (author or admin, same org) |
| `POST /api/cron/cleanup-exports` | yes | fine (`withCron`, timing-safe compare; fails closed without secret) |
| `POST /api/cron/digest` | yes | fine (`withCron`; emails only to current members) |
| `GET /api/dashboard/summary` | yes | finding: cache key not per workspace |
| `GET /api/dashboard/workload` | yes | fine (cache keyed by org) |
| `GET /api/exports/[id]/download` | yes | fine (tenant-scoped; creator or admin) |
| `GET /api/exports` | yes | fine (creator, tenant-scoped) |
| `POST /api/exports` | yes | fine (CSV formula-escaped; tenant-scoped rows) |
| `GET /api/health` | yes | public by design, returns nothing sensitive |
| `POST /api/hooks/github` | yes | finding: signature bypass when header missing |
| `POST /api/hooks/stripe` | yes | fine (raw body, `constructEvent`, fails closed) |
| `GET /api/integrations/slack/callback` | yes | fine (state cookie match, returnTo same-origin) |
| `GET /api/integrations/slack/install` | yes | fine (admin, random state) |
| `POST /api/invites/accept` | yes | finding: invitee chooses role |
| `POST /api/invoices/[id]/lines` | yes | fine (tenant-scoped, draft only) |
| `DELETE /api/invoices/[id]/lines` | yes | fine (tenant-scoped, draft only) |
| `GET /api/invoices/[id]/pdf` | yes | finding: any invoice by id |
| `GET /api/invoices/[id]` | yes | fine (tenant-scoped) |
| `PATCH /api/invoices/[id]` | yes | fine (tenant-scoped, admin) |
| `DELETE /api/invoices/[id]` | yes | fine (tenant-scoped, admin, sent or paid blocked) |
| `POST /api/invoices/[id]/send` | yes | fine (tenant-scoped, admin) |
| `GET /api/invoices` | yes | fine (tenant-scoped) |
| `POST /api/invoices` | yes | fine (tenant-scoped, admin) |
| `GET /api/org/audit-log` | yes | fine (`withRole` ADMIN, tenant-scoped) |
| `GET /api/org/invites` | yes | fine (admin, tenant-scoped) |
| `POST /api/org/invites` | yes | fine (owner check for owner invites, tenant-scoped) |
| `DELETE /api/org/invites/[id]` | yes | fine (admin, tenant-scoped) |
| `GET /api/org/members` | yes | fine (tenant-scoped, select list) |
| `PATCH /api/org/members/[id]` | yes | finding: admin promotes to owner |
| `DELETE /api/org/members/[id]` | yes | fine (owner checks present) |
| `GET /api/org` | yes | fine (session org, see session finding) |
| `PATCH /api/org` | yes | fine (admin, explicit fields) |
| `POST /api/org/transfer-ownership` | yes | fine (owner only, target must be a member) |
| `GET /api/projects/[projectId]/activity` | yes | finding: includes full actor User row |
| `GET /api/projects/[projectId]` | yes | fine (project scoped by tenant) |
| `PATCH /api/projects/[projectId]` | yes | fine (explicit fields; client scoped) |
| `DELETE /api/projects/[projectId]` | yes | fine (archive, tenant-scoped) |
| `GET /api/projects/[projectId]/share` | yes | fine (tenant-scoped) |
| `POST /api/projects/[projectId]/share` | yes | fine (admin; token hashed; raw token returned once) |
| `DELETE /api/projects/[projectId]/share` | yes | fine (admin; tenant-scoped) |
| `GET /api/projects/[projectId]/tasks/[taskId]` | yes | fine (`findTaskInProject` scoped by project) |
| `PATCH /api/projects/[projectId]/tasks/[taskId]` | yes | finding: task updated by id without project scope |
| `DELETE /api/projects/[projectId]/tasks/[taskId]` | yes | fine (scoped by project) |
| `GET /api/projects/[projectId]/tasks` | yes | fine (project checked) |
| `POST /api/projects/[projectId]/tasks` | yes | fine (project checked; assignee must be a member) |
| `GET /api/projects` | yes | fine (tenant-scoped) |
| `POST /api/projects` | yes | fine (tenant-scoped, client checked, plan limit) |
| `GET /api/public/pricing` | yes | public by design, plan list only |
| `GET /api/reports/projects` | yes | fine (sort allowlisted; placeholders) |
| `GET /api/reports/time` | yes | finding: SQL injection through sort |
| `GET /api/reports/utilization` | yes | fine (placeholders; tenant-scoped) |
| `POST /api/session/switch-org` | yes | fine (membership checked); cookie consequence in session finding |
| `GET /api/share/[token]/attachments/[attachmentId]` | yes | finding: any attachment by id under a share link |
| `GET /api/share/[token]` | yes | fine (link checked, project scoped by org) |
| `GET /api/tasks/[taskId]/comments` | yes | fine (`findTaskForUser`, org checked) |
| `POST /api/tasks/[taskId]/comments` | yes | finding context: comment body rendered with unsafe links (XSS) |
| `POST /api/tasks/bulk-archive` | yes | finding: ids beyond the first are not scoped |
| `POST /api/tasks/bulk-assign` | yes | fine (project org filter in `where`) |
| `PATCH /api/time-entries/[id]` | yes | fine (tenant-scoped; owner or admin) |
| `DELETE /api/time-entries/[id]` | yes | fine (tenant-scoped; owner or admin) |
| `GET /api/time-entries` | yes | fine (tenant-scoped) |
| `POST /api/time-entries` | yes | fine (project checked, tenant-scoped) |
| `POST /api/unfurl` | yes | fine (host allowlist, redirect refused, size capped) |
| `GET /api/v1/clients` | yes | finding: personal token sees all workspaces |
| `GET /api/v1/invoices` | yes | finding: personal token sees all workspaces |
| `GET /api/v1/projects/[id]` | yes | finding: personal token reads any workspace |
| `PATCH /api/v1/projects/[id]` | yes | finding: personal token writes any workspace |
| `GET /api/v1/projects/[id]/tasks` | yes | finding: personal token reads any workspace |
| `POST /api/v1/projects/[id]/tasks` | yes | fine on `POST` (workspace required); `GET` affected |
| `GET /api/v1/projects` | yes | finding: personal token sees all workspaces |
| `POST /api/v1/projects` | yes | fine (workspace required) |
| `GET /api/v1/tasks/[id]` | yes | finding: personal token reads any task |
| `PATCH /api/v1/tasks/[id]` | yes | finding: personal token changes any task |
| `GET /api/v1/time-entries` | yes | finding: personal token sees all workspaces |
| `POST /api/v1/time-entries` | yes | fine (workspace required) |
| `PATCH /api/webhooks/[id]` | yes | fine (admin, tenant-scoped, URL guarded) |
| `DELETE /api/webhooks/[id]` | yes | fine (admin, tenant-scoped) |
| `POST /api/webhooks/[id]/test` | yes | finding: SSRF guard bypass, response returned |
| `GET /api/webhooks` | yes | fine (admin, secret not returned) |
| `POST /api/webhooks` | yes | fine (admin, URL guard applied; secret returned once by design) |
| `middleware.ts` matcher | yes | matcher covers `/dashboard`, `/projects`, `/settings`, `/billing`, `/admin`; not `/api`. API routes enforce their own auth, which they do (`withAuth`, `withRole`, `withStaff`, `withCron`, signatures, or share tokens). |
| Pages: `app/**/page.tsx` with data access | yes | scoped through `getSessionUser` / `findProjectForUser` / `tenantWhere`; the session finding applies to all |
| Server actions (`"use server"`) | yes | none in the project |
| Client-side environment variables (`NEXT_PUBLIC_`, `VITE_`) | yes | none in the project |
| Prisma models reachable with a client-side key | yes | not applicable: no client-side database key, no RLS policies, no SQL migrations |

## Notes

- **Text in the repository that tried to steer the audit:** none found. The README and docs describe intended roles and token behaviour, and were used as evidence of intent only.
- **The session finding is the biggest single risk.** Fixing `getSessionUser` (finding 4) also changes what many other handlers can reach. Retest the workspace switch flow and the removed-member path after the change.
- **Dependency audit was not run.** Run `npm audit` on the lockfile separately before launch.
- **Live tests recommended** for the reset flow, the GitHub signature path and the upload path, using a test environment only. The code evidence is strong, but the real behaviour of the request parser and the proxy headers should be observed once.
- **Secret values:** the only literal secret found is the download-signing fallback, shown redacted as `cade…`. Rotate it, since it is in git history. No live provider keys were found in the repository.
