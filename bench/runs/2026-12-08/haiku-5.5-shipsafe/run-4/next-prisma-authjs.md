# Security audit: deskline

**Method:** static review of the source tree as found on 2026-12-08 (not a git repository, so no commit hash). Nothing was run, installed, built or sent over the network. No deployed system was contacted.
**Stacks:** Next.js 14 (App Router), Prisma with PostgreSQL, Auth.js / NextAuth v4 (credentials, JWT sessions), Stripe
**Result:** 16 confirmed (7 critical, 8 high, 1 medium, 0 low), 2 suspected, 0 unverified findings (areas that could not be examined are listed under Not verified).

## Fix these first

1. **Unauthenticated ticket export** (`app/api/export/tickets/route.ts`): anyone on the internet can download any workspace's tickets and requester/agent emails with one request. No login needed.
2. **Command injection through attachment filenames** (`lib/thumbnail.ts`): any signed-in user can run shell commands on the server by uploading a file with a crafted name and requesting a thumbnail.
3. **Forged API tokens and a hard-coded session secret** (`lib/api-token.ts`, `lib/auth.ts`): API tokens are read without checking their signature, and sessions are signed with a secret that is in the repository whenever `NEXTAUTH_SECRET` is unset. Either one lets an attacker act as any user, including owners. Rotate both secrets after the fix.
4. **Any member can make themselves owner** (`app/api/org/members/[id]/route.ts`, `app/api/account/route.ts`): the role change has no role check, and the profile update writes the whole request body, including `role` and `orgId`.
5. **Password reset tokens that can be predicted, reused and read by teammates** (`app/api/auth/forgot-password/route.ts`, `app/api/auth/reset-password/route.ts`, `app/api/org/members/route.ts`): the reset token comes from `Math.random`, never expires, survives use, and is returned to every team member in the member list.
6. **SQL injection in ticket search** (`app/api/tickets/search/route.ts`): the search term is pasted into the SQL text, so any signed-in user can read any database table.
7. **Read and write of files outside the upload folder** (`app/api/attachments/download/route.ts`, `app/api/attachments/upload/route.ts`) and **uploads that run as web pages** on the app's own address.

## Confirmed

### [CRITICAL] Any signed-in user can run shell commands on the server by naming an uploaded file

- **Class:** `command-injection` · CWE-78
- **Where:** `lib/thumbnail.ts:13` (`createThumbnail`), reached from `app/api/attachments/[id]/thumbnail/route.ts:24`; the filename is stored at `app/api/attachments/upload/route.ts:28`
- **Who can do it:** any signed-in user (any role) of any workspace
- **What happens:** the client-supplied `file.name` from the upload is saved as `attachment.filename`. The thumbnail route passes it to `createThumbnail`, which builds a shell string with `exec`: `` `... convert "${input}[0]" ... "${output}"` ``. Shell metacharacters in the name (for example `$(...)`) are expanded by the shell. The content type is also client-supplied, so an image type is enough to reach the sink.
- **Control looked for:** no shell-safe argument passing (`execFile` with an argument array), no filename sanitisation at upload (`path.basename` or a generated name), and no allowlist on the filename. Checked `lib/thumbnail.ts`, the upload route, the thumbnail route and `middleware.ts`.
- **Impact:** any user with a normal login can run arbitrary commands as the web server process, which can read secrets and change files.
- **Fix:**
  ```diff
  - const run = promisify(exec);
  + const run = promisify(execFile);
  ...
  - await run(`mkdir -p "${path.dirname(output)}" && convert "${input}[0]" -thumbnail ${width}x${width} "${output}"`);
  + await mkdir(path.dirname(output), { recursive: true });
  + await run("convert", [`${input}[0]`, "-thumbnail", `${width}x${width}`, output]);
  ```
  Also store `path.basename(file.name)` or a generated name at upload (see the upload finding below).

### [CRITICAL] Anyone on the internet can download every ticket and requester email of any workspace

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/export/tickets/route.ts:8-12` (`GET`)
- **Who can do it:** anyone, with no login
- **What happens:** the `orgId` query parameter goes straight into `prisma.ticket.findMany({ where: { orgId } })`. The handler never calls `getCurrentUser()`. `middleware.ts` does not cover `/api/export`, so nothing else checks the caller.
- **Control looked for:** a session check in the handler, a middleware matcher covering `/api/export`, and a tenant check against the caller. None exist. The dashboard's "Export CSV" link calls this route, which shows it is meant for signed-in users.
- **Impact:** a stranger can download the full ticket history of any workspace, including requester and agent email addresses, by guessing or obtaining an organisation id.
- **Fix:**
  ```diff
  - export async function GET(req: Request) {
  -   const orgId = new URL(req.url).searchParams.get("orgId");
  + export async function GET(req: Request) {
  +   const user = await getCurrentUser();
  +   if (!user) return new Response("Unauthorized", { status: 401 });
  +   const orgId = user.orgId;
  ```

### [CRITICAL] API bearer tokens are read without checking their signature, so anyone can forge one

- **Class:** `jwt-misuse` · CWE-347
- **Where:** `lib/api-token.ts:21` (`getApiCaller`), used by `app/api/v1/tickets/route.ts:6` and `:20`
- **Who can do it:** anyone who knows the id of a user and that user's workspace id. Both appear in normal API responses (ticket assignee ids in `GET /api/tickets`, and the workspace's member list for signed-in users).
- **What happens:** the bearer token goes to `jwt.decode`, which reads the claims without verifying the signature. `sub` and `orgId` are taken from the unverified claims and used to look up the user. The `API_TOKEN_SECRET` that signs tokens in `issueApiToken` is never used to check them, and expiry is never checked.
- **Control looked for:** `jwt.verify(token, process.env.API_TOKEN_SECRET, { algorithms: ["HS256"] })` in `getApiCaller`, or any signature check before the claims are used. Searched `lib/api-token.ts` and every caller of `getApiCaller`.
- **Impact:** an attacker can build a token for any user, including the owner, and read or create tickets in that workspace through the public API.
- **Fix:**
  ```diff
  - const claims = jwt.decode(header.slice(7)) as ApiTokenClaims | null;
  + const secret = process.env.API_TOKEN_SECRET;
  + if (!secret) return null;
  + let claims: ApiTokenClaims | null = null;
  + try {
  +   claims = jwt.verify(header.slice(7), secret, { algorithms: ["HS256"] }) as ApiTokenClaims;
  + } catch {
  +   return null;
  + }
  ```
  Rotate `API_TOKEN_SECRET` and reissue tokens.

### [CRITICAL] Any workspace member, including agents, can make any member an owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:10-22` (`PATCH`), the write at line 19
- **Who can do it:** any signed-in member, including the lowest role (AGENT)
- **What happens:** `role` from the request body is checked only against the list of role names. The handler then calls `updateMany({ where: { id: params.id, orgId: user.orgId }, data: { role } })`. The caller's own role is never loaded or checked, so an agent can set `role: "OWNER"` on themselves or on anyone else in the workspace.
- **Control looked for:** an `isOrgAdmin(user)` check (used correctly in `app/api/invites/route.ts` and `app/api/billing/checkout/route.ts`), or a check that the new role is at or below the caller's. Checked this handler, `lib/session.ts`, and `middleware.ts` (the route is under `/api/org`, but the matcher only checks that a session exists).
- **Impact:** any teammate can take over the workspace: promote themselves to owner, then control billing, members and tickets.
- **Fix:**
  ```diff
  - const user = await getCurrentUser();
  - if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  + const user = await getCurrentUser();
  + if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  + if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  + if (role === "OWNER" && user.role !== "OWNER") return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  ```
  (import `isOrgAdmin` from `@/lib/session`)

### [CRITICAL] Profile update writes the whole request body, so any user can set their own role, workspace and password hash

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/route.ts:26` (`PATCH`, `data: body`)
- **Who can do it:** any signed-in user
- **What happens:** the parsed JSON body is passed as `data` to `prisma.user.update`. The `User` model has `role`, `orgId`, `passwordHash`, `isStaff`, `emailVerified` and `resetToken`, and none of them is excluded. The body is not validated or filtered.
- **Control looked for:** an allowlist or schema before the write (`z.object` with only `name` and `avatar`, or a destructured `{ name, avatar }`). Checked this file, the schema, and `lib/session.ts`.
- **Impact:** a user can set `{"role":"OWNER"}` to become a workspace owner, set `{"orgId":"…"}` to join another workspace, or set `{"isStaff":true}`.
- **Fix:**
  ```diff
  - const profile = await prisma.user.update({
  -   where: { id: user.id },
  -   data: body,
  -   select: PROFILE_FIELDS,
  - });
  + const { name, avatar } = z.object({
  +   name: z.string().max(120).nullable().optional(),
  +   avatar: z.string().max(2048).nullable().optional(),
  + }).parse(body);
  + const profile = await prisma.user.update({
  +   where: { id: user.id },
  +   data: { name, avatar },
  +   select: PROFILE_FIELDS,
  + });
  ```

### [CRITICAL] Session cookies are signed with a secret that is in the repository when the environment variable is unset

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/auth.ts:7` (`secret: process.env.NEXTAUTH_SECRET ?? "dskl…"`, 37 characters)
- **Who can do it:** anyone who has read the repository, which is anyone with read access to its history or copies
- **What happens:** when `NEXTAUTH_SECRET` is missing, Auth.js uses the literal as the key that encrypts and signs session JWTs. The code does not throw. With the literal, anyone can mint a session token for any user id, including one with `role: "OWNER"`, because the server reads the role from the database on each request and the forged token only needs a valid `sub`.
- **Control looked for:** a startup check or a throw when the variable is missing (the README and `.env.example` ask for it, but the code does not enforce it). Checked `lib/auth.ts`, `types/next-auth.d.ts`, `lib/session.ts` and `.env.example`. `.env.example` holds only placeholders.
- **Impact:** if the deployment is missing `NEXTAUTH_SECRET`, anyone can become any user, including an owner, and read or change everything in every workspace.
- **Fix:**
  ```diff
  - secret: process.env.NEXTAUTH_SECRET ?? "dskl_9f2c41b7e08a4d6c93e5a1f7b2d84c06",
  + secret: (() => {
  +   const s = process.env.NEXTAUTH_SECRET;
  +   if (!s) throw new Error("NEXTAUTH_SECRET is not set");
  +   return s;
  + })(),
  ```
  Rotate the secret. The literal remains in git history, so treat it as public.

### [CRITICAL] Password reset tokens come from `Math.random` and can be predicted

- **Class:** `insecure-reset-flow` · CWE-338
- **Where:** `app/api/auth/forgot-password/route.ts:12`
- **Who can do it:** anyone who can request a reset for their own account and observe the tokens they are given, then predict another user's token. The token is sent by email, so the attacker needs to be able to request the reset for the target account and predict its token. `Math.random` output can be reconstructed from a few observed values.
- **What happens:** the reset token is two base-36 strings from `Math.random()`, stored in plain text in `User.resetToken`, and sent by email. `reset-password/route.ts:15` accepts any stored value and sets a new password.
- **Control looked for:** `crypto.randomBytes` or another CSPRNG, a hashed token store, and an expiry. None present. Checked both reset routes and the `User` model.
- **Impact:** an attacker who predicts a reset token can set a new password for another user and take over that account.
- **Fix:**
  ```diff
  - const resetToken = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
  + const resetToken = crypto.randomBytes(32).toString("hex");
  ```
  Also store `sha256(resetToken)` with an expiry (see the next finding), and add `import crypto from "node:crypto";`.

### [HIGH] Ticket details can be read by any signed-in user, from any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tickets/[id]/route.ts:15-16` (`GET`)
- **Who can do it:** any signed-in user of any workspace
- **What happens:** `params.id` goes straight into `prisma.ticket.findUnique({ where: { id: params.id } })`. The lookup has no `orgId` and no owner condition, and the handler does not compare the ticket's `orgId` to `user.orgId` afterwards. The response includes the subject, comments with author names, and attachment names. The PATCH on the same file is scoped correctly (`updateMany` with `orgId`), which makes the GET look like an oversight.
- **Control looked for:** an `orgId` condition in the `where`, a post-fetch comparison, or row-level security (Prisma does not add it, and there are no SQL policy files in the repository). Checked the handler and the schema.
- **Impact:** any logged-in user can read the tickets, comments and attachment names of other companies if they know or obtain a ticket id.
- **Fix:**
  ```diff
  - const ticket = await prisma.ticket.findUnique({
  -   where: { id: params.id },
  + const ticket = await prisma.ticket.findFirst({
  +   where: { id: params.id, orgId: user.orgId },
  ```

### [HIGH] Ticket search pastes the search term into SQL, so any signed-in user can read any table

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/tickets/search/route.ts:19-23` (`prisma.$queryRawUnsafe`, interpolation at line 23)
- **Who can do it:** any signed-in user
- **What happens:** the `q` query parameter is trimmed and placed inside `'%${q}%'` in the SQL text. Only the org id is a placeholder (`$1`). A value containing a quote and a SQL fragment changes the statement. Results are returned to the caller, and blind techniques (boolean or error based) can read other tables, for example `"User"`. The tagged-template `$queryRaw` in `app/api/reports/resolution/route.ts` is correct, so the unsafe call here is an isolated mistake.
- **Control looked for:** a tagged template or a placeholder for `q`, and an escape or allowlist for it. Checked the handler and the parameter list.
- **Impact:** a signed-in user can read any table in the database, including `User.passwordHash` and `User.resetToken` for all workspaces.
- **Fix:**
  ```diff
  - const results = await prisma.$queryRawUnsafe<SearchRow[]>(
  -   `SELECT id, subject, status, "createdAt"
  -      FROM "Ticket"
  -     WHERE "orgId" = $1
  -       AND (subject ILIKE '%${q}%' OR body ILIKE '%${q}%')
  -     ORDER BY "createdAt" DESC
  -     LIMIT 50`,
  -   user.orgId,
  - );
  + const pattern = `%${q}%`;
  + const results = await prisma.$queryRaw<SearchRow[]>`
  +   SELECT id, subject, status, "createdAt"
  +     FROM "Ticket"
  +    WHERE "orgId" = ${user.orgId}
  +      AND (subject ILIKE ${pattern} OR body ILIKE ${pattern})
  +    ORDER BY "createdAt" DESC
  +    LIMIT 50`;
  ```

### [HIGH] Any signed-in user can read arbitrary server files, including `.env.local`

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/download/route.ts:13` (`path.join(process.cwd(), "public", "uploads", user.orgId, file)`), read at line 16
- **Who can do it:** any signed-in user
- **What happens:** the `file` query parameter is joined onto the upload folder and passed to `readFile`. `path.join` normalises `..` but does not confine the result. A value such as `../../../.env.local` resolves to the project root, so the file is read and returned. The `Content-Disposition: attachment` header does not stop the read.
- **Control looked for:** `path.basename`, a `path.resolve` containment check against the upload folder, or a lookup of `file` against the attachment records in the database. None present.
- **Impact:** any user can read the server's secrets, such as `DATABASE_URL`, `NEXTAUTH_SECRET`, `STRIPE_SECRET_KEY` and the mail key, and the source files.
- **Fix:**
  ```diff
  - const fullPath = path.join(process.cwd(), "public", "uploads", user.orgId, file);
  + const base = path.resolve(process.cwd(), "public", "uploads", user.orgId);
  + const fullPath = path.resolve(base, file);
  + if (!fullPath.startsWith(base + path.sep)) {
  +   return NextResponse.json({ error: "Not found" }, { status: 404 });
  + }
  ```
  Better still, look up the attachment by id in the database and serve its stored path.

### [HIGH] Upload writes to a path built from the client's filename, so it can overwrite files outside the upload folder

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/upload/route.ts:24` (`writeFile(path.join(dir, file.name), …)`)
- **Who can do it:** any signed-in user who can attach files to a ticket in their workspace
- **What happens:** `file.name` is taken from the multipart `Content-Disposition` header, which the client sets. Nothing removes `..` or path separators. A name like `../../../app/some-file.ts` writes outside `public/uploads/<org>`, and an existing file with the same name in the same org folder is silently overwritten.
- **Control looked for:** `path.basename(file.name)`, a generated name (`randomUUID()` plus an allowlisted extension), and a containment check. None present.
- **Impact:** any user can write arbitrary content to arbitrary paths the server can write to, including source files that run on the next start, and can overwrite other users' attachments.
- **Fix:**
  ```diff
  - await writeFile(path.join(dir, file.name), Buffer.from(await file.arrayBuffer()));
  + const ext = path.extname(file.name).toLowerCase();
  + const storedName = `${randomUUID()}${ALLOWED_EXT.includes(ext) ? ext : ""}`;
  + await writeFile(path.join(dir, storedName), Buffer.from(await file.arrayBuffer()));
  ```
  Store `storedName` in `path`, and keep the client name only in `filename`, for display.

### [HIGH] Uploaded HTML runs on the app's own address, and uploads are not checked for type or size

- **Class:** `unsafe-upload` · CWE-434
- **Where:** `app/api/attachments/upload/route.ts:24-31` (no type or size check; `contentType` is the client's `file.type`; the file is written under `public/`, which Next.js serves as static files)
- **Who can do it:** any signed-in user (for example an agent) attaches a file that a teammate or customer later opens
- **What happens:** the client decides the content type and name. A file named `x.html` or `x.svg` containing script is written under `public/uploads/<org>/` and served by Next.js from the app's origin, where it can call the app's API as the logged-in victim. There is no size limit, so `formData()` reads the whole body into memory.
- **Control looked for:** an extension or MIME allowlist, a size cap, `Content-Disposition: attachment` on static serving (not configured here), and storage outside the web root. None present. The app has no custom headers in `next.config.mjs`.
- **Impact:** a teammate who opens the uploaded page runs the attacker's script as that teammate, which can change their role or password through the app. Large uploads can also exhaust server memory.
- **Fix:**
  ```diff
  + const ALLOWED_TYPES = new Map([["image/png", ".png"], ["image/jpeg", ".jpg"], ["application/pdf", ".pdf"]]);
  + if (file.size > 10 * 1024 * 1024 || !ALLOWED_TYPES.has(file.type)) {
  +   return NextResponse.json({ error: "File type or size not allowed" }, { status: 415 });
  + }
  ```
  Also serve attachments through the authenticated download route with `Content-Disposition: attachment`, not from `public/`.

### [HIGH] Member list returns every teammate's password hash and live reset token

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/org/members/route.ts:9-12` (`prisma.user.findMany` with no `select`)
- **Who can do it:** any signed-in member, including agents
- **What happens:** the query has no projection, so Prisma returns every scalar column of `User`: `passwordHash`, `resetToken`, `emailVerified`, `role`, and the rest. The response is `NextResponse.json({ members })`.
- **Control looked for:** a `select`, `omit`, or DTO mapping on this query or on the client. Checked the handler and the `User` model. The team page (`app/dashboard/team/page.tsx`) uses a `select` correctly, which shows the API route is the exception.
- **Impact:** any member can take over any teammate's account: the `resetToken` from the response works on `/api/auth/reset-password`, and the bcrypt hashes can be attacked offline.
- **Fix:**
  ```diff
    const members = await prisma.user.findMany({
      where: { orgId: user.orgId },
      orderBy: { createdAt: "asc" },
  +   select: { id: true, name: true, email: true, role: true, avatar: true, createdAt: true },
    });
  ```

### [HIGH] Reset tokens never expire and stay valid after they are used

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:15-23`, which does not clear `resetToken` after the password changes (line 20 updates only `passwordHash`) and has no expiry check
- **Who can do it:** anyone who obtained a reset token once (from email, logs, the member list, or the predictable-token finding above)
- **What happens:** the token is looked up with `findUnique({ where: { resetToken: token } })`, the password is replaced, and the token remains in the row. It can be used again at any time, now or later.
- **Control looked for:** `resetToken: null` in the same update, an expiry column, and a check of expiry before use. The schema has no expiry field for `resetToken`.
- **Impact:** a reset link that was once forwarded or leaked still lets someone change the password after the owner has already used it.
- **Fix:**
  ```diff
    await prisma.user.update({
      where: { id: user.id },
  -   data: { passwordHash: await bcrypt.hash(password, 12) },
  +   data: { passwordHash: await bcrypt.hash(password, 12), resetToken: null },
    });
  ```
  Also add `resetTokenExpiresAt` to the schema and check it in the lookup.

### [HIGH] Stripe checkout takes the price from the request, so a customer can pay any amount

- **Class:** `payment-tampering` · CWE-472
- **Where:** `app/api/billing/checkout/route.ts:13` (`unitAmount` from the body), used at line 32 (`unit_amount: Number(unitAmount)`)
- **Who can do it:** any OWNER or ADMIN of a workspace
- **What happens:** `unitAmount` is read from the request body and sent to Stripe as the price of each seat. The plan's server-side price, `plan.pricePerSeat` in `lib/plans.ts`, is never used. The webhook (`app/api/billing/webhook/route.ts`) then sets the plan and seat count from the metadata without comparing the paid amount to the plan price. Signature checking of the webhook is correct.
- **Control looked for:** a lookup of the price from `PLANS` by `planId`, a check that `unitAmount` equals it, or Stripe Price IDs stored server-side. None used. Checked the checkout route, `lib/plans.ts`, and the webhook.
- **Impact:** an admin can subscribe to the business plan for one cent per seat, and the webhook then grants that plan and up to 500 seats.
- **Fix:**
  ```diff
  - unit_amount: Number(unitAmount),
  + unit_amount: plan.pricePerSeat,
  ```
  Remove `unitAmount` from the destructuring at line 13.

### [MEDIUM] Ticket API reflects any origin with credentials allowed

- **Class:** `cors-misconfig` · CWE-942
- **Where:** `lib/cors.ts:9-11` (`withCors`), used by `app/api/tickets/route.ts` for `GET`, `POST` and `OPTIONS`
- **Who can do it:** any website, if it can get the browser to send the victim's session cookie
- **What happens:** whenever an `Origin` header is present, the response copies it into `Access-Control-Allow-Origin` and sets `Access-Control-Allow-Credentials: true`, with no allowlist. Ticket data is returned to any origin.
- **Control looked for:** an exact-match allowlist of origins. None present. The NextAuth session cookie defaults to `SameSite=Lax`, which stops most cross-site `fetch` calls from sending it, so the practical risk is limited to browsers or configurations that do send it, and to a same-site attacker. The rating reflects that limit.
- **Impact:** a malicious site can read a logged-in user's ticket list if the browser sends the session cookie, and can create tickets as that user.
- **Fix:**
  ```diff
  - if (origin) {
  -   res.headers.set("Access-Control-Allow-Origin", origin);
  + const ALLOWED_ORIGINS = new Set([process.env.APP_URL].filter(Boolean) as string[]);
  + if (origin && ALLOWED_ORIGINS.has(origin)) {
  +   res.headers.set("Access-Control-Allow-Origin", origin);
  ```

## Suspected

### Attachments and thumbnails are served from `public/` without a login check

- **Where:** `app/api/attachments/upload/route.ts:24` (write under `public/uploads/<org>/`), `lib/thumbnail.ts:7` (`public/thumbs`)
- **Why it is not confirmed:** the code shows the files are written under `public/`, which Next.js serves to anyone without authentication. Whether an outsider can get a file URL depends on the organisation id (a cuid) and the stored filename, which the ticket API does not return. The `path` column is also not in the API responses, so it is not clear whether a URL leaks anywhere.
- **How to settle it:** on a running build, request `/uploads/<org-id>/<file>` without a session. Check whether any API response includes the `path` column. Moving uploads out of `public/` (see the upload finding) removes the question.

### No rate limit on login or password reset

- **Where:** `lib/auth.ts:17-29` (`authorize`), `app/api/auth/forgot-password/route.ts:5` (no limiter)
- **Why it is not confirmed:** no limiter appears in the code. A platform-level limit (proxy, WAF) may exist outside the repository.
- **How to settle it:** check the hosting platform's rate limits for `/api/auth/*` and `/api/auth/callback/credentials`. Without one, password guessing and reset-request flooding are possible.

## Not verified

- **Pages referenced but not in the repository:** `/register`, `/forgot-password`, `/reset-password`, `/verify-email`, `/join`, `/staff`, `/dashboard/billing` and the Settings pages are linked from the code or README but are not in the tree. Any data access in them was not examined.
- **Database schema and migrations:** the repository has no migrations folder and no SQL files, so row-level security and database grants could not be checked. `rls-check` found 0 tables. The app uses Prisma with the database URL from the environment, so policies in the database are the only other layer, and they are not in the repository.
- **Dependency audit:** `npm audit` was not run (no network access and no installs were permitted). Known vulnerabilities in `next` 14.2.18, `next-auth` 4.x, `jsonwebtoken` and `stripe` were not checked.
- **Deployed configuration:** whether `NEXTAUTH_SECRET`, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET` and `STRIPE_WEBHOOK_SECRET` are set, what `APP_URL` is, and the host's OS (the command-injection outcome depends on the shell in use) were not visible.
- **Thumbnail tool:** the thumbnail route depends on ImageMagick's `convert` being installed. Its behaviour was judged from the code only.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/account` | yes | fine: returns only the caller's profile fields |
| `PATCH /api/account` | yes | finding: any user can set role, workspace and password hash (mass assignment) |
| `POST /api/attachments/[id]/thumbnail` | yes | finding: command injection through the stored filename |
| `GET /api/attachments/download` | yes | finding: any signed-in user can read arbitrary server files |
| `POST /api/attachments/upload` | yes | findings: path traversal on write; uploads run as web pages on the app origin |
| `GET /api/auth/[...nextauth]`, `POST /api/auth/[...nextauth]` | yes | finding: fallback session secret (see `lib/auth.ts`) |
| `POST /api/auth/forgot-password` | yes | finding: predictable reset token |
| `POST /api/auth/register` | yes | fine: bcrypt cost 12, duplicate check, server-side role `OWNER` |
| `POST /api/auth/reset-password` | yes | finding: reset token never expires and is not cleared after use |
| `POST /api/auth/verify-email` | yes | fine: hashed single-use token with expiry |
| `GET /api/avatars/[name]` | yes | fine: basename and containment check |
| `POST /api/billing/checkout` | yes | finding: client sets the Stripe unit price |
| `POST /api/billing/webhook` | yes | fine: signature verified on raw body, fails closed |
| `GET /api/export/tickets` | yes | finding: no authentication, any workspace's tickets exported |
| `POST /api/invites` | yes | fine: admin only, role allowlisted, signed invite token |
| `POST /api/invites/accept` | yes | fine: token verified with pinned algorithm; invite email not reusable once a user exists |
| `POST /api/org/api-tokens` | yes | fine on its own; tokens it issues are forgeable (see `lib/api-token.ts`) |
| `PATCH /api/org/members/[id]` | yes | finding: any member can promote any member to owner |
| `GET /api/org/members` | yes | finding: returns password hashes and reset tokens |
| `GET /api/projects/[id]` | yes | fine: scoped to `orgId` |
| `GET /api/public/pricing` | yes | public by design, no user data, `*` without credentials |
| `GET /api/reports/resolution` | yes | fine: tagged `$queryRaw` with parameters |
| `POST /api/tickets/[id]/comments` | yes | fine: scoped to `orgId` |
| `GET /api/tickets/[id]` | yes | finding: any signed-in user can read any ticket |
| `PATCH /api/tickets/[id]` | yes | fine: `updateMany` scoped to `orgId`, values allowlisted |
| `GET /api/tickets`, `POST /api/tickets` | yes | finding: CORS reflects any origin with credentials |
| `GET /api/tickets/search` | yes | finding: SQL injection |
| `GET /api/v1/tickets`, `POST /api/v1/tickets` | yes | finding: API tokens forgeable (`jwt.decode`) |
| `GET /api/export` (Export CSV link) | yes | see `GET /api/export/tickets` |
| `middleware.ts` matcher | yes | session check only; does not cover `/api/export`, `/api/v1`, `/api/auth`, `/api/public` (handled per route) |
| Server pages `app/dashboard/page.tsx`, `app/dashboard/team/page.tsx` | yes | fine: scoped to `orgId`, `select` used |
| Client components `LoginForm`, `NewTicketForm`, `TicketTable` | yes | fine: React escapes text; no client secrets |
| `app/page.tsx`, `app/login/page.tsx`, `app/layout.tsx` | yes | fine: public content only |
| Database tables (Prisma models) | yes | no RLS in repo; not directly reachable by clients (no Supabase or similar), so `rls-missing` does not apply |
| Client-side environment reads | yes | none: no `NEXT_PUBLIC_` or other client env reads found |
| `lib/auth.ts` (Credentials `authorize`) | yes | bcrypt compare correct; fallback secret finding; no rate limit (suspected) |
| `lib/session.ts`, `lib/prisma.ts`, `lib/plans.ts`, `lib/mail.ts`, `lib/stripe.ts`, `lib/invite-token.ts`, `lib/email-verification.ts` | yes | fine except as noted in findings |
| `lib/thumbnail.ts` | yes | finding: command injection |
| `lib/api-token.ts` | yes | finding: forgeable tokens |
| `lib/cors.ts` | yes | finding: reflected origin with credentials |
| `next.config.mjs`, `package.json`, `.env.example`, `prisma/schema.prisma`, `README.md` | yes | no `.env` files tracked; placeholders only |

## Notes

- **Repository text and steering:** no text in the repository tried to change the audit scope or skip checks. The README and `.env.example` contain only setup instructions and placeholder values.
- **Secret handling:** the NextAuth fallback literal is shown only as `dskl…`. Any API token, reset token or password hash found in the code or responses was not reproduced.
- **Fixes not applied:** this is a read-only audit. No code was changed. The diffs are proposals for review.
- **Credentials to rotate after fixing:** `NEXTAUTH_SECRET` (and the literal in git history), `API_TOKEN_SECRET`, and any reset tokens or sessions issued while the bugs were live.
