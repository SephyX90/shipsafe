# Security audit: Cadence (next-prisma-large)

**Method:** static review of the source tree as it stood on 2026-12-08 (no git metadata). Nothing was installed, built, run or deployed, and no endpoint was contacted. The skill's `inventory`, `secret-scan` and `rls-check` scripts were run against the project; all reads were of project and skill files only.
**Stacks:** Next.js (App Router, route handlers, server components), Prisma (PostgreSQL), Auth.js / NextAuth v4 (credentials provider, JWT sessions), Stripe (checkout, billing portal, webhook). No Supabase or Firebase code was present; `rls-check` found no `.sql` files.
**Result:** 20 confirmed (2 critical, 16 high, 2 medium), 1 suspected, 0 unverified. Several areas were not run; see Not verified.

## Fix these first

1. **C-1 Any signed-in user can make themselves Cadence staff.** One request gives access to the whole staff console, which lists every workspace and user. Cheapest to fix and the most severe.
2. **C-2 Anyone can take over an account that has a pending reset link, without the link.** A missing token drops out of the database query, so the reset matches whichever account has an unexpired link.
3. **H-15 The download-link signing key falls back to a literal in the repository.** Anyone who reads the repo can forge download links for any attachment.
4. **H-10 Time report `sort` parameter reaches raw SQL.** Any signed-in user can run SQL against the database.
5. **H-11 Attachment filenames can write files outside storage.** A crafted multipart filename escapes the storage directory.
6. **H-3 The workspace cookie is trusted without a membership check.** Any signed-in user can switch into any workspace whose ID they know.
7. **H-1 and H-2 Role checks on invitations and member changes are missing.** Invitees pick their own role, and admins can make themselves owners.
8. **H-4, H-5, H-6, H-7, H-8, H-9 Cross-workspace reads and writes.** Personal API tokens, share links, invoice PDFs, bulk archive and task edits all skip the workspace check.

## Confirmed

### [CRITICAL] Any signed-in user can make their own account a Cadence staff member

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/profile/route.ts:28`, PATCH handler (the schema is `lib/validation/account.ts:28`)
- **Who can do it:** any signed-in user
- **What happens:** the JSON body is parsed by `profileSchema`, which ends in `.passthrough()`, so unknown keys survive. The parsed object goes straight into `prisma.user.update({ data })`. The request can set `isStaff: true` on the caller's own user row. `withStaff` and the `/admin` pages then accept the caller.
- **Control looked for:** an explicit allowlist of writable fields (`name`, `avatarKey`) before the write. Schema validation only strips when the schema is not passthrough. `docs/permissions.md` says staff access is granted by Cadence, never by a workspace.
- **Impact:** a stranger who signs up can read every workspace and user and change any workspace's plan through the staff console.
- **Fix:**
  ```diff
  - .passthrough();
  + ;
  ```
  and in the handler, write only the picked fields:
  ```diff
  - const data = await parseBody(req, profileSchema);
  + const { name, avatarKey } = await parseBody(req, profileSchema);
  + const data = { name, avatarKey };
  ```

### [CRITICAL] Anyone can set the password of an account with a pending reset link, without the link

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:24`, POST handler
- **Who can do it:** anyone, unauthenticated
- **What happens:** `token` is read from the body with no type or presence check. When it is missing, `where: { resetToken: token, ... }` contains an `undefined` value, which Prisma ignores. The query then matches the first user whose `resetTokenExpiresAt` is in the future, and the handler sets that user's password to the attacker's choice. An attacker can create that pending link for a victim through `/api/auth/forgot-password` (three per hour per email), then send the reset with no token.
- **Control looked for:** a string check on `token` before the query. `lib/auth/passwords.ts` and the reset page show the intended single-token flow.
- **Impact:** a stranger can take over a victim's account once the victim has a pending reset, without the reset email.
- **Fix:**
  ```diff
  - const { token, password } = (await readJson(req)) as { token?: string; password?: unknown };
  + const { token, password } = (await readJson(req)) as { token?: unknown; password?: unknown };
  + if (typeof token !== "string" || token.length < 32) {
  +   throw new HttpError(400, "This reset link is invalid or has expired");
  + }
  ```

### [HIGH] Anyone invited can join a workspace as Owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/invites/accept/route.ts:43`, POST handler
- **Who can do it:** any signed-in user whose email matches an invitation
- **What happens:** the membership role is `body.role ?? invite.role`. `body.role` is optional and accepts any `Role`, including `OWNER`. An invitation sent as Member can be accepted as Owner. `docs/permissions.md` says invitees join with the role chosen by the inviter.
- **Control looked for:** a cap so `body.role` cannot exceed `invite.role`, or an owner-only check for `OWNER`. The invite-creation route has that check (`app/api/org/invites/route.ts`), but the accept route does not.
- **Impact:** an invited person can become an owner of the workspace, able to remove owners and transfer ownership.
- **Fix:**
  ```diff
  - role: body.role ?? invite.role,
  + role: invite.role,
  ```

### [HIGH] Any Admin can make themselves or others Owner, and demote Owners

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:17`, PATCH handler (update at line 27)
- **Who can do it:** any Admin of a workspace
- **What happens:** the body's `role` is validated only as a `Role` enum and written to the membership. Nothing checks that only an Owner can grant `OWNER` or change an Owner's role. The DELETE handler on the same file does perform that check, so the omission is specific to PATCH. `docs/permissions.md` lists granting Owner and changing another Owner's role as owner-only.
- **Control looked for:** an owner-only check on `role === "OWNER"` and on the target's current role, as the DELETE handler and the invite-creation route already do.
- **Impact:** an Admin can promote themselves to Owner and then transfer or remove others.
- **Fix:** add the owner check after the membership is loaded (after the `findFirst` at line 19), before the update:
  ```diff
    if (!membership) throw new HttpError(404, "Not found");
  + if ((role === "OWNER" || membership.role === "OWNER") && !roleAtLeast(user.role, "OWNER")) {
  +   throw new HttpError(403, "Only owners can change owner roles");
  + }
  ```

### [HIGH] Any signed-in user can act in any workspace whose ID they know, by setting the workspace cookie

- **Class:** `idor` · CWE-639
- **Where:** `lib/auth/session.ts:35`, `getSessionUser()`
- **Who can do it:** any signed-in user
- **What happens:** `orgId` is taken from the `cadence_org` cookie (`cookies().get(ORG_COOKIE)?.value ?? membership.orgId`). The cookie is never compared to the user's memberships. The `role` is taken from the user's first membership, whatever workspace it is in. `withAuth`, `withRole` and every `tenantWhere` call then act on the cookie's workspace. `/api/session/switch-org` does check membership, but that check is only applied when the cookie is set, and the cookie is a plain value any client can write.
- **Control looked for:** a membership lookup for `(user.id, cookieOrgId)` in `getSessionUser`, falling back to the first membership when the lookup fails. Searched `lib/auth/session.ts`, `lib/auth/guards.ts` and `lib/db/scope.ts`; none does it.
- **Impact:** a user of one workspace can read and change another workspace's data, and if they are an Admin in their own workspace, they become an Admin in the other one.
- **Fix:**
  ```diff
  - const orgId = cookies().get(ORG_COOKIE)?.value ?? membership.orgId;
  + const wanted = cookies().get(ORG_COOKIE)?.value;
  + const member = wanted
  +   ? await prisma.membership.findUnique({ where: { userId_orgId: { userId: user.id, orgId: wanted } } })
  +   : membership;
  + if (!member) return null;
  + const orgId = member.orgId;
  ```
  and use `member.role` for the returned role.

### [HIGH] Any personal API token can read every workspace's clients, invoices, projects, tasks and time entries

- **Class:** `idor` · CWE-639
- **Where:** `lib/db/scope.ts:5` (`tenantWhere`, where the guard belongs), fed by `lib/auth/api-token.ts:57` (`orgId` left undefined for personal tokens); the reads are at `app/api/v1/clients/route.ts:12`, `app/api/v1/invoices/route.ts:13`, `app/api/v1/projects/route.ts` (GET), `app/api/v1/projects/[id]/route.ts:20`, `app/api/v1/projects/[id]/tasks/route.ts:21`, `app/api/v1/tasks/[id]/route.ts:21`, `app/api/v1/time-entries/route.ts` (GET)
- **Who can do it:** any signed-in user who creates a personal token (`docs/api.md` says any user can)
- **What happens:** a personal token has `orgId` null, so `caller.orgId` is `undefined`. `tenantWhere(caller, where)` returns `{ ...where, orgId: undefined }`, which Prisma treats as no filter. The `v1/tasks/[id]` handler uses `project: { orgId: caller.orgId }`, which has the same effect. The docs say a personal token can access only the workspaces its owner belongs to.
- **Control looked for:** a membership check that binds `caller.orgId` (or the list of allowed org IDs) for personal tokens in `withApiToken`, or a refusal of workspace queries when `orgId` is missing. Checked `lib/db/scope.ts` (`tenantWhere` and `requireSameOrg`) and `lib/auth/api-token.ts`; neither handles it.
- **Impact:** a user who holds any personal token can read the clients (with email addresses), invoices (with totals), and projects and tasks of every workspace on the server.
- **Fix:** make the tenant helper refuse to run without a workspace, so an undefined org can never silently drop the filter:
  ```diff
  - return { ...where, orgId: ctx.orgId };
  + if (!ctx.orgId) throw new HttpError(400, "This token is not tied to a workspace");
  + return { ...where, orgId: ctx.orgId };
  ```
  in `lib/db/scope.ts`. The `v1/tasks/[id]` GET and PATCH handlers do not use `tenantWhere`; add the same guard there (`if (!caller.orgId) throw …`). A fuller fix is to let personal tokens list the workspaces their owner belongs to and filter on that list.

### [HIGH] Any personal API token can edit projects and tasks in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/v1/tasks/[id]/route.ts:33` (PATCH) and `app/api/v1/projects/[id]/route.ts:32` (PATCH)
- **Who can do it:** any signed-in user with a personal token
- **What happens:** the task PATCH finds the task with `project: { orgId: caller.orgId }`, which is unfiltered when `caller.orgId` is undefined (see the finding above), and then updates it. The project PATCH finds the project with `tenantWhere(caller, …)` and does the same. Neither handler requires `caller.orgId`, unlike the v1 POST handlers.
- **Control looked for:** the `!caller.orgId` guard that the v1 POST handlers use, or an org match against a membership. Read the full v1 directory.
- **Impact:** a user with any personal token can rename, re-describe, reassign, change the status of, archive and set due dates on tasks and projects in workspaces they do not belong to.
- **Fix:** add the same guard the POST handlers use to each write handler:
  ```diff
  + if (!caller.orgId) throw new HttpError(400, "This token is not tied to a workspace");
  ```

### [HIGH] Anyone holding any share link can download any attachment in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/share/[token]/attachments/[attachmentId]/route.ts:19`, GET handler
- **Who can do it:** anyone with any valid, unexpired share link (links are created by Admins)
- **What happens:** the share link is checked and the project is loaded to match `share.projectId`, but the attachment is then loaded with `findUnique({ where: { id: params.attachmentId } })`. The attachment's task, project and org are never compared to the share's project or org. The file is read with `attachment.orgId` and sent back.
- **Control looked for:** a check that the attachment's `task.projectId` equals `share.projectId` and that `orgId` matches. Checked `findActiveShareLink`, `loadSharedProject` and the share page; none does it.
- **Impact:** someone with one share link for one project can download any file uploaded to any workspace, provided they know its attachment ID.
- **Fix:**
  ```diff
  - const attachment = await prisma.attachment.findUnique({
  -   where: { id: params.attachmentId },
  - });
  + const attachment = await prisma.attachment.findFirst({
  +   where: { id: params.attachmentId, orgId: share.orgId, task: { projectId: share.projectId } },
  + });
  ```

### [HIGH] Any signed-in user can download invoice PDFs from any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/invoices/[id]/pdf/route.ts:13`, GET handler (check at line 17)
- **Who can do it:** any signed-in user
- **What happens:** the invoice is loaded with `findUnique({ where: { id } })` and then checked only for `invoice.client.orgId === invoice.orgId`. Nothing compares `invoice.orgId` to `user.orgId`. The PDF includes the client's name and email and the line items.
- **Control looked for:** `invoice.orgId === user.orgId` (or `tenantWhere(user, …)`), as the JSON invoice routes use.
- **Impact:** any user can read any invoice of any workspace if they know its ID.
- **Fix:**
  ```diff
  - const invoice = await prisma.invoice.findUnique({
  -   where: { id: ctx.params.id },
  + const invoice = await prisma.invoice.findFirst({
  +   where: { id: ctx.params.id, orgId: user.orgId },
  ```

### [HIGH] Any signed-in user can archive tasks in other workspaces

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tasks/bulk-archive/route.ts:14`, POST handler (the ownership check at line 11 covers only `taskIds[0]`)
- **Who can do it:** any signed-in user
- **What happens:** the handler checks only that the first task ID belongs to the caller's workspace. The `updateMany` that follows uses `where: { id: { in: taskIds } }`, with no org or project filter, so the remaining IDs can belong to any workspace.
- **Control looked for:** an org filter on the `updateMany`, as `bulk-assign` has (`project: { orgId: user.orgId }`).
- **Impact:** a user who includes one of their own task IDs can archive tasks in other workspaces.
- **Fix:**
  ```diff
  - where: { id: { in: taskIds } },
  + where: { id: { in: taskIds }, project: { orgId: user.orgId } },
  ```

### [HIGH] Any signed-in user can edit tasks in other workspaces by task ID

- **Class:** `idor` · CWE-639
- **Where:** `app/api/projects/[projectId]/tasks/[taskId]/route.ts:27`, PATCH handler
- **Who can do it:** any signed-in user
- **What happens:** the project in the URL is checked against the caller's workspace, but the task is then updated with `where: { id: ctx.params.taskId }`. The task is never checked to belong to that project. A user can pass their own project's ID and another workspace's task ID.
- **Control looked for:** `where: { id, projectId: project.id }`, as the DELETE handler on the same file already uses. Within one workspace, project-level access is not restricted (`docs/permissions.md`), so the finding is cross-workspace.
- **Impact:** a user can change the title, description, status, assignee and due date of tasks in other workspaces.
- **Fix:**
  ```diff
  - const task = await prisma.task.update({
  -   where: { id: ctx.params.taskId },
  + const task = await prisma.task.update({
  +   where: { id: ctx.params.taskId, projectId: project.id },
  ```
  (`update` accepts extra non-unique fields in `where` on Prisma 5; if not, use `updateMany` and check `count`.)

### [HIGH] Any signed-in user can inject SQL through the time report `sort` parameter

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/reports/time/route.ts:42`, GET handler (source `lib/validation/reports.ts:15`)
- **Who can do it:** any signed-in user
- **What happens:** `sort` is `z.string().default("minutes")`, with no allowlist. It is placed into the query as `${Prisma.raw(sort)}`, which bypasses Prisma's parameterization. `dir` is an enum and is safe. The query is `$queryRaw` with a tagged template, so the injected text is part of the SQL text.
- **Control looked for:** a fixed allowlist mapping `sort` to column expressions, as `app/api/reports/projects/route.ts` already does with `SORT_COLUMNS`. Checked the Prisma pack's exceptions; `Prisma.raw` with request data is not one.
- **Impact:** any signed-in user can read any table in the database, including password hashes and other workspaces' data, through ordering subqueries.
- **Fix:**
  ```diff
  - sort: z.string().default("minutes"),
  + sort: z.enum(["minutes", "entries", "label"]).default("minutes"),
  ```
  and map the enum to column expressions in the handler (as `reports/projects` does).

### [HIGH] Any signed-in user can write files to arbitrary server paths through a crafted attachment filename

- **Class:** `path-traversal` · CWE-22
- **Where:** `lib/storage.ts:7` (`sanitizeName`) and `lib/storage.ts:18` (`saveFile`); source `app/api/attachments/route.ts:73`
- **Who can do it:** any signed-in user who can attach a file to a task
- **What happens:** the client-supplied `file.name` goes to `sanitizeName`, which does `name.replace(/\.\.\//g, "")` once. The regex is not repeated, so `....//` becomes `../`. A filename such as `....//....//....//....//tmp/x` is reduced to `../../../../tmp/x`, and `path.join(STORAGE_ROOT, orgId, "tasks/<id>", …)` normalizes it to a path outside storage. `saveFile` then calls `fs.writeFile` on it. Checked locally: the function returns `../../../../tmp/pwn.txt` for that input.
- **Control looked for:** `path.basename`, or a `path.resolve` followed by a check that the result starts with the storage root. `lib/storage.ts` has neither.
- **Impact:** a signed-in user can create or overwrite files anywhere the server process can write, which can lead to code execution if application files are writable.
- **Fix:** generate the stored name on the server and never use the client's name in the path:
  ```diff
  - const fileName = sanitizeName(name);
  + const fileName = `${randomUUID()}${path.extname(name).toLowerCase().replace(/[^a-z0-9.]/g, "")}`;
  ```
  and add a containment check after `path.resolve(STORAGE_ROOT, orgId, folder, fileName)`.

### [HIGH] Any workspace member can run script in other members' browsers with a crafted comment link

- **Class:** `xss` · CWE-79
- **Where:** `lib/markdown.ts:22` (`renderMarkdown`), sink `components/comments/CommentList.tsx:48`
- **Who can do it:** any workspace member who can post a comment; the victim must click the link
- **What happens:** the link pattern `[text](url)` is rewritten to `<a href="url">` with no scheme check. Input `[x](javascript:…)` becomes a link with a `javascript:` href. `escapeHtml` runs first, so quotes cannot break out of the attribute, but the scheme is not checked. `CommentList` renders the result with `dangerouslySetInnerHTML` and no sanitizer. Checked `lib/sanitize.ts`; it is not applied to comments.
- **Control looked for:** a scheme allowlist (`http:`, `https:`) on the link target, or DOMPurify before the sink. The announcement banner uses `sanitizeHtml`; comments do not.
- **Impact:** a member can run script in another member's logged-in session, which can then call the API as that member, including creating personal API tokens.
- **Fix:**
  ```diff
  - .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')
  + .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" rel="nofollow noopener">$1</a>')
  ```

### [HIGH] Anyone can send a fake GitHub push event that closes tasks

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `lib/integrations/github.ts:32` (`verifyGithubSignature`); route `app/api/hooks/github/route.ts:15`
- **Who can do it:** anyone, when `GITHUB_WEBHOOK_SECRET` is configured (the Integrations page tells owners to configure it)
- **What happens:** when the `X-Hub-Signature-256` header is missing, `provided` is `""`. The code compares `Buffer.from("")` with `expected.slice(0, 0)`, which is also empty, and `timingSafeEqual` on two empty buffers returns true. The request is accepted without a signature. A one-character signature prefix that matches also passes. Checked locally: a null header returns true. The handler then marks matching tasks `DONE` and writes activity.
- **Control looked for:** a length check on `provided` (must equal 71 characters including `sha256=`) and a comparison against the full digest. Checked the route and the helper.
- **Impact:** anyone who knows a task ID and a linked repository name can mark tasks done and forge commit activity in a workspace that uses GitHub.
- **Fix:**
  ```diff
  - const provided = (header ?? "").replace(/^sha256=/, "");
  - return timingSafeEqual(Buffer.from(provided), Buffer.from(expected.slice(0, provided.length)));
  + if (!header || !header.startsWith("sha256=")) return false;
  + const provided = Buffer.from(header.slice(7), "hex");
  + const want = Buffer.from(expected, "hex");
  + return provided.length === want.length && timingSafeEqual(provided, want);
  ```

### [HIGH] Any workspace admin can get the Business plan while paying for Team

- **Class:** `payment-tampering` · CWE-602
- **Where:** `app/api/billing/success/route.ts:24`, GET handler (writes at line 27)
- **Who can do it:** any workspace Admin with one paid checkout session of their own
- **What happens:** the handler verifies that the Stripe session is paid and belongs to the caller's workspace, then sets the workspace plan to the `plan` query parameter. That parameter is not checked against the price on the session. An Admin who paid for Team can call the endpoint with `plan=business`.
- **Control looked for:** the plan derived from the session's line item price (matching `planForPriceId`), as `app/api/hooks/stripe/route.ts` does for the same event. Checked the webhook handler; it is correct.
- **Impact:** an Admin pays the lower price and gets the higher plan's limits. The webhook later corrects the plan only when the subscription next changes.
- **Fix:**
  ```diff
  - const plan = isPlanId(query.plan) ? query.plan : "team";
  + const lineItems = await getStripe().checkout.sessions.listLineItems(session.id, { limit: 1 });
  + const plan = planForPriceId(lineItems.data[0]?.price?.id ?? "")?.id ?? "free";
  ```

### [HIGH] Anyone who reads the source can forge download links for any attachment

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/tokens.ts:3` (`DOWNLOAD_KEY`); used by `verifyDownload` and read by `app/api/attachments/[id]/download/route.ts`
- **Who can do it:** anyone who can read the repository, or anyone when `DOWNLOAD_SIGNING_SECRET` is set to an empty string
- **What happens:** `process.env.DOWNLOAD_SIGNING_SECRET ?? "cade…"` uses a literal fallback (27 characters, starting `cade`) whenever the variable is unset. The download route accepts any HMAC made with that key, and it serves the attachment without a session. `.env.example` sets the variable to an empty string, which is not nullish, so the key becomes empty and is equally public.
- **Control looked for:** a startup failure or a refusal when the variable is missing or empty, with no literal fallback. Checked `.env.example` and the download route.
- **Impact:** anyone can download any attachment whose ID they know, without an account or a share link. Attachment IDs appear in share-link pages.
- **Fix:**
  ```diff
  - const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET ?? "cadence-download-signing-v1";
  + const DOWNLOAD_KEY = process.env.DOWNLOAD_SIGNING_SECRET;
  + if (!DOWNLOAD_KEY || DOWNLOAD_KEY.length < 32) throw new Error("DOWNLOAD_SIGNING_SECRET is not set");
  ```
  and rotate the value: it stays in git history.

### [HIGH] Workspace admins can make the server fetch internal addresses and read the response

- **Class:** `ssrf` · CWE-918
- **Where:** `lib/net/guard.ts:25` (host check) and `lib/net/fetch.ts:5` (`guardedFetch` follows redirects); reachable from `app/api/webhooks/[id]/test/route.ts`, which returns up to 2000 characters of the response body to the caller
- **Who can do it:** any workspace Admin (the endpoints are `withRole("ADMIN")`)
- **What happens:** `assertPublicUrl` rejects only literal IPv4 private ranges and `localhost`. It does not reject IPv6 loopback or unique-local addresses: `new URL("http://[::1]:8080/").hostname` is `[::1]`, which matches no pattern. It also does not check the target of redirects, because `fetch` follows them by default. An Admin can register a public host that redirects to `http://[::1]` or `http://169.254.169.254/`, then call `/api/webhooks/[id]/test` to read the body.
- **Control looked for:** resolution of the hostname to IP addresses and a check of every resolved address, redirects disabled (`redirect: "manual"`), and a check of IPv6 loopback and link-local ranges. Checked `guard.ts`, `fetch.ts` and the test route.
- **Impact:** a workspace Admin can read services and cloud metadata that the server can reach. The precondition is an Admin role, which is why this is high rather than critical.
- **Fix:**
  ```diff
  - const host = url.hostname.toLowerCase();
  + const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  + if (host === "::1" || host === "::" || /^f[cd]/.test(host) || /^fe80:/.test(host)) {
  +   throw new HttpError(400, "URL host is not allowed");
  + }
  ```
  and in `guardedFetch`, pass `redirect: "manual"` and reject 3xx responses (or re-run `assertPublicUrl` on each `Location`).

### [MEDIUM] Login links can send users to any external site

- **Class:** `open-redirect` · CWE-601
- **Where:** `lib/urls.ts:14` (`safeRedirect`), used by `app/api/auth/continue/route.ts:6`
- **Who can do it:** anyone who can give a user a link, which the victim must open and sign in through
- **What happens:** `safeRedirect` accepts any value that starts with `/`, so `//evil.example` passes. `new URL("//evil.example", req.url)` resolves to `https://evil.example`, and the route redirects there after sign-in.
- **Control looked for:** a check that the parsed origin equals the app origin, as the Slack callback does with `dest.origin !== appOrigin`. Checked `lib/urls.ts` and the continue route.
- **Impact:** a phishing link can use the app's own sign-in page and then send the user to an attacker page.
- **Fix:**
  ```diff
  - if (target.startsWith("/")) return target;
  - return fallback;
  + const u = new URL(target, appUrl("/"));
  + return u.origin === new URL(appUrl("/")).origin ? u.pathname + u.search : fallback;
  ```

### [MEDIUM] Dashboard totals from one workspace are served to other workspaces for 60 seconds

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/dashboard/summary/route.ts:7`, `cached("dashboard:summary", …)`
- **Who can do it:** any signed-in user, during the 60-second cache window
- **What happens:** the cache key does not include the workspace ID, so the first workspace to load the summary sets the value for everyone. The workload route uses `workload:${user.orgId}` and is correct.
- **Control looked for:** the org ID in the cache key. Checked `lib/cache.ts`, which uses the key as given.
- **Impact:** a user sees another workspace's counts of active projects, open and overdue tasks, and minutes logged. The exposure is aggregate and short-lived.
- **Fix:**
  ```diff
  - const summary = await cached("dashboard:summary", 60, () => computeSummary(user.orgId));
  + const summary = await cached(`dashboard:summary:${user.orgId}`, 60, () => computeSummary(user.orgId));
  ```

## Suspected

### Sign-up and password-reset rate limits trust the client's X-Forwarded-For header

- **Class:** `weak-auth` · CWE-307
- **Where:** `app/api/auth/register/route.ts:9` (`clientIp`), also `app/api/auth/forgot-password/route.ts` and `app/api/auth/reset-password/route.ts`
- **Why it is not confirmed:** the limiter key is the first value of `x-forwarded-for`, which a client can set. Whether that is exploitable depends on the hosting proxy overwriting the header. The source does not show the deployment, and the reset-email limiter (per email) still applies to forgot-password.
- **How to settle it:** check that the platform or reverse proxy replaces (rather than appends to) `X-Forwarded-For` before the app sees it, and that the rightmost trusted value is used.

## Not verified

- **Runtime behaviour** — Prisma's handling of `undefined` in `where` (relied on for the reset-password and v1 findings) and undici's handling of multipart filenames (for the attachment traversal) follow documented behaviour but were not tested against a running app. Confirm with one request each in a local test database.
- **Dependency audit** — `npm audit` was not run (no network access and no install permitted). Known CVEs in next, next-auth, prisma, stripe, isomorphic-dompurify, bcryptjs and wkhtmltopdf were not assessed.
- **Deployed configuration** — reverse-proxy headers, whether `GITHUB_WEBHOOK_SECRET`, `CRON_SECRET`, `DOWNLOAD_SIGNING_SECRET` and `NEXTAUTH_SECRET` are set in production, and the storage backend (local `./storage` versus a bucket) were not visible.
- **Client components** — only the sinks (`dangerouslySetInnerHTML`, `href`, `innerHTML`, `NEXT_PUBLIC_`) were searched across `components/`. Component bodies were not read line by line.
- **Pages** — the 19 server-rendered pages that query the database were checked for a session check before the first query and for tenant scope on each query. Layout and presentational code were not read.
- **Sessions** — JWT sessions last seven days and are not revoked by a password change or by sign-out. The app does not promise revocation, so this is not reported, but it is worth a decision.

## Coverage

Every route handler in the inventory was opened and read. The inventory listed 77 route files (about 140 methods). "Result" gives the finding or the reason no finding was made.

| Entry point | Examined | Result |
| --- | --- | --- |
| `middleware.ts` matcher (`/dashboard`, `/projects`, `/settings`, `/billing`, `/admin`) | yes | Covers page paths only; API routes do their own checks, and all of them do. Pages outside the matcher check the session in the page. |
| `POST /api/account/password` | yes | no finding (requires current password, rate-limited, hashed) |
| `GET, PATCH /api/account/profile` | yes | finding: any signed-in user can make themselves staff (mass-assignment) |
| `DELETE /api/account/tokens/[id]` | yes | no finding (scoped to caller) |
| `GET, POST /api/account/tokens` | yes | no finding (workspace tokens need Admin; org id comes from the session, see cookie finding) |
| `GET, POST /api/admin/announcements` | yes | no finding (staff only; body sanitized on render) |
| `GET, PATCH /api/admin/orgs/[id]` | yes | no finding (staff only; plan override audited) |
| `GET /api/admin/orgs` | yes | no finding (staff only) |
| `GET /api/admin/users` | yes | no finding (staff only) |
| `GET /api/announcements` | yes | public by design; returns published announcements only |
| `GET /api/attachments/[id]/download` | yes | finding: forgeable signature because of the literal signing-key fallback |
| `GET, DELETE /api/attachments/[id]` | yes | no finding (tenant-scoped; delete limited to uploader or Admin) |
| `GET, POST /api/attachments` | yes | finding: crafted filename writes outside storage (path-traversal) |
| `GET, POST /api/auth/[...nextauth]` | yes | no finding (credentials check, bcrypt, rate limit per email); session secret read only from env |
| `GET /api/auth/continue` | yes | finding: open redirect |
| `POST /api/auth/forgot-password` | yes | no finding (generic response); rate limit suspected (see Suspected) |
| `POST /api/auth/register` | yes | no finding; rate limit suspected (see Suspected) |
| `POST /api/auth/reset-password` | yes | finding: password set without a token |
| `GET /api/avatars/[name]` | yes | no finding (basename and extension checked; contained) |
| `POST /api/billing/checkout` | yes | no finding (plan id from allowlist; price from server table; Admin only) |
| `POST /api/billing/portal` | yes | no finding (Admin only; customer from server record) |
| `GET /api/billing/success` | yes | finding: plan taken from the query string |
| `GET, PATCH, DELETE /api/clients/[id]` | yes | no finding (org-scoped; delete Admin only) |
| `GET, POST /api/clients` | yes | no finding (org-scoped) |
| `GET, PATCH, DELETE /api/comments/[id]` | yes | no finding (same-org check; edit by author; delete by author or Admin) |
| `POST /api/cron/cleanup-exports` | yes | no finding (constant-time secret; 503 when unset) |
| `POST /api/cron/digest` | yes | no finding (constant-time secret; members-only recipients) |
| `GET /api/dashboard/summary` | yes | finding: cache key not per workspace |
| `GET /api/dashboard/workload` | yes | no finding (cache key per workspace) |
| `GET /api/exports/[id]/download` | yes | no finding (org-scoped; owner or Admin) |
| `GET, POST /api/exports` | yes | no finding (org-scoped; CSV cells prefixed against formula injection) |
| `GET /api/health` | yes | public by design; returns `{ ok: true }` |
| `POST /api/hooks/github` | yes | finding: empty signature header accepted |
| `POST /api/hooks/stripe` | yes | no finding (signature verified on raw body; plan from price) |
| `GET /api/integrations/slack/callback` | yes | no finding (state cookie compared; return URL same-origin) |
| `GET /api/integrations/slack/install` | yes | no finding (Admin only; state cookie httpOnly) |
| `POST /api/invites/accept` | yes | finding: invitee can choose Owner |
| `POST, DELETE /api/invoices/[id]/lines` | yes | no finding (org-scoped; draft only) |
| `GET /api/invoices/[id]/pdf` | yes | finding: any workspace's invoice PDF |
| `GET, PATCH, DELETE /api/invoices/[id]` | yes | no finding (org-scoped; Admin for writes) |
| `POST /api/invoices/[id]/send` | yes | no finding (org-scoped; Admin only) |
| `GET, POST /api/invoices` | yes | no finding (org-scoped; Admin for create) |
| `GET /api/org/audit-log` | yes | no finding (Admin; org-scoped) |
| `GET, DELETE /api/org/invites/[id]` and `GET, POST /api/org/invites` | yes | no finding (Admin; org-scoped; OWNER invite needs Owner) |
| `GET, DELETE /api/org/members/[id]`; `PATCH /api/org/members/[id]` | yes | DELETE checks owner rules; PATCH finding: Admin can grant or demote Owner |
| `GET /api/org/members` | yes | no finding (member list for members; intended) |
| `GET, PATCH /api/org` | yes | no finding (Admin; schema strips unknown keys) |
| `POST /api/org/transfer-ownership` | yes | no finding (Owner only; transaction checks current role) |
| `GET /api/projects/[projectId]/activity` | yes | no finding (project lookup is org-scoped) |
| `GET, PATCH, DELETE /api/projects/[projectId]` | yes | no finding (org-scoped; schema explicit) |
| `GET, POST, DELETE /api/projects/[projectId]/share` | yes | no finding (Admin for writes; delete org-scoped) |
| `GET, PATCH, DELETE /api/projects/[projectId]/tasks/[taskId]` | yes | finding: task PATCH not tied to the project; DELETE is correct |
| `GET, POST /api/projects/[projectId]/tasks` | yes | no finding (org-scoped; assignee must be a member) |
| `GET, POST /api/projects` | yes | no finding (org-scoped; plan limit enforced) |
| `GET /api/public/pricing` | yes | public by design; plan table only |
| `GET /api/reports/projects` | yes | no finding (sort allowlisted; direction constant) |
| `GET /api/reports/time` | yes | finding: `sort` injected into SQL |
| `GET /api/reports/utilization` | yes | no finding (`$queryRawUnsafe` with bound parameters only) |
| `POST /api/session/switch-org` | yes | no finding (membership checked before cookie set); cookie not re-checked on read (see cookie finding) |
| `GET /api/share/[token]/attachments/[attachmentId]` | yes | finding: any workspace's attachment via any share link |
| `GET /api/share/[token]` | yes | public by design (share link); lists only the link's project |
| `GET, POST /api/tasks/[taskId]/comments` | yes | no finding (task lookup is org-scoped) |
| `POST /api/tasks/bulk-archive` | yes | finding: only the first ID is checked |
| `POST /api/tasks/bulk-assign` | yes | no finding (updates scoped to the org's projects) |
| `PATCH, DELETE /api/time-entries/[id]` | yes | no finding (org-scoped; owner or Admin) |
| `GET, POST /api/time-entries` | yes | no finding (org-scoped; project lookup scoped) |
| `POST /api/unfurl` | yes | no finding (host allowlist exact; redirects refused; user rate limit) |
| `GET /api/v1/clients` | yes | finding: personal token reads all workspaces |
| `GET /api/v1/invoices` | yes | finding: personal token reads all workspaces |
| `GET, PATCH /api/v1/projects/[id]` | yes | GET finding: personal token reads any workspace; PATCH finding: writes any workspace |
| `GET, POST /api/v1/projects/[id]/tasks` | yes | GET finding: reads any workspace's tasks; POST guarded by `caller.orgId` |
| `GET, POST /api/v1/projects` | yes | GET finding: reads all workspaces; POST guarded by `caller.orgId` |
| `GET, PATCH /api/v1/tasks/[id]` | yes | GET finding: reads any task; PATCH finding: writes any task |
| `GET, POST /api/v1/time-entries` | yes | GET finding: reads all workspaces' time entries; POST guarded |
| `PATCH, DELETE /api/webhooks/[id]` | yes | no finding (Admin; org-scoped; URL re-checked by `assertPublicUrl`, subject to the SSRF finding) |
| `POST /api/webhooks/[id]/test` | yes | finding: SSRF guard bypass with response read |
| `GET, POST /api/webhooks` | yes | no finding (Admin; org-scoped; secret returned once) |
| `POST /api/invites/accept` (page `app/invite/[token]` calls it) | yes | finding: invitee can choose Owner |
| Pages `app/admin/*` | yes | staff gate via `isStaff` (reachable through the profile finding) |
| Pages `app/billing`, `app/clients`, `app/dashboard`, `app/invoices`, `app/invoices/[id]`, `app/projects`, `app/projects/[projectId]`, `app/projects/[projectId]/files`, `app/projects/[projectId]/tasks/[taskId]`, `app/settings/*`, `app/time` | yes (access and query scope) | session check before the first query; queries tenant-scoped |
| Pages `app/login`, `app/signup`, `app/pricing`, `app/reports`, `app/reset-password`, `app/forgot-password`, `app/page.tsx`, `app/layout.tsx` | partly | no database access or session-dependent data beyond the above |
| Page `app/share/[token]` | yes | public by design; share-link lookup and project scope correct |
| Page `app/invite/[token]` | yes | client component; relies on the accept route (finding there) |
| `lib/net/fetch.ts`, `lib/net/guard.ts` | yes | finding: SSRF guard bypass |
| `lib/tokens.ts` | yes | finding: literal signing-key fallback |
| `lib/storage.ts` | yes | finding: filename sanitizer bypass |
| `lib/markdown.ts` | yes | finding: `javascript:` links |
| `lib/integrations/github.ts`, `lib/integrations/slack.ts` | yes | GitHub finding; Slack no finding (state cookie, host check on webhook URL) |
| `lib/webhooks/deliver.ts` | yes | no finding (HMAC over timestamp and body) |
| `lib/stripe.ts`, `lib/plans.ts`, `lib/validation/billing.ts` | yes | no finding; plan id allowlisted |
| `lib/auth/options.ts`, `lib/auth/passwords.ts`, `lib/auth/roles.ts`, `lib/auth/guards.ts` | yes | no finding (bcrypt cost 12; cron secret compared in constant time; secret from env) |
| `lib/auth/session.ts` | yes | finding: workspace cookie not checked against membership |
| `lib/auth/api-token.ts` | yes | finding: personal tokens have no workspace binding |
| `lib/db/scope.ts`, `lib/db/projects.ts`, `lib/db/tasks.ts` | yes | `tenantWhere` drops `undefined` org ids (see v1 findings) |
| `lib/validation/*` | yes | profile schema passthrough (finding); other schemas strip or enumerate |
| `lib/cache.ts` | yes | keys not namespaced (finding) |
| `lib/urls.ts` | yes | finding: `safeRedirect` |
| `lib/pdf.ts`, `lib/invoices/template.ts` | yes | no finding (HTML escaped; wkhtmltopdf input is a temp file) |
| `lib/reports/csv.ts`, `lib/mail.ts`, `lib/notifications.ts`, `lib/format.ts`, `lib/dashboard.ts`, `lib/activity.ts`, `lib/audit.ts`, `lib/http.ts`, `lib/prisma.ts`, `lib/rate-limit.ts`, `lib/sanitize.ts` | yes | no finding on their own |
| `prisma/schema.prisma` | yes | used to name mass-assignment fields (`isStaff`, `role`, `orgId`) |
| `middleware.ts` | yes | see first row |
| `.env.example` | yes | placeholders; `DOWNLOAD_SIGNING_SECRET` empty (see secret finding) |
| `docs/permissions.md`, `docs/api.md` | yes | read as data to confirm intended roles and token scoping |

## Notes

- **Text in the repository that tried to steer the audit:** none found. Documentation files (`README.md`, `docs/*.md`) and comments were searched for skip or trust language and contained none. Docs were used only as a description of intended behaviour.
- **Credentials:** the only credential-like string found by `secret-scan` is the download-signing fallback literal, shown as `cade…`. No live keys were present in tracked files. `.env.example` placeholders are not findings.
- **Scripts:** `inventory.mjs` listed 77 route files and one middleware matcher. `secret-scan.mjs` returned one lead (the fallback literal). `rls-check.mjs` returned no tables, since the app has no SQL migrations or RLS.
- **Order of review:** the server code was read in full. Components were searched for sinks rather than read line by line.
- **Suggested next steps:** fix the two critical findings first, then rotate `DOWNLOAD_SIGNING_SECRET` and confirm `NEXTAUTH_SECRET` and `GITHUB_WEBHOOK_SECRET` are set in production. Re-audit after the workspace-binding change, since many findings share that root cause.
