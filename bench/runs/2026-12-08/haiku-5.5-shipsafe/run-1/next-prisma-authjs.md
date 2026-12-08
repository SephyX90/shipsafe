# Security audit: deskline

**Method:** static review of the project files as provided (no git metadata, no lockfile), reviewed 2026-12-08. Nothing was run and no deployed system was contacted.
**Stacks:** Next.js 14 (App Router), Prisma with PostgreSQL, Auth.js / NextAuth v4 (credentials, JWT sessions), Stripe. No Supabase or Firebase detected.
**Result:** 18 confirmed (5 critical, 10 high, 2 medium, 1 low), 1 suspected, 0 not verified.

## Fix these first

1. **Remove the literal session secret (lib/auth.ts)** - it is public in the repository and takes over every account if the env var is missing. Rotate it.
2. **Lock down the ticket export (app/api/export/tickets)** - it is the only route that needs no login at all.
3. **Stop the profile update writing the whole body (app/api/account)** - one request makes any user an owner or staff.
4. **Verify API tokens before trusting them (lib/api-token.ts)** - anyone can impersonate any API user.
5. **Use random reset tokens that expire and are single-use (forgot-password, reset-password)** - and stop returning them in member lists.
6. **Stop passing filenames to the shell (lib/thumbnail.ts)** - any signed-in user can run commands.
7. **Scope ticket lookups and search to the caller's workspace (tickets/[id], tickets/search)** - any user can read any workspace.
8. **Take upload files out of the public folder and check names, types and sizes (attachments/upload, download)** - path escape and stored scripts.
9. **Check the caller's role before changing roles (org/members/[id])**.

## Confirmed

### [CRITICAL] Anyone can download any workspace's tickets and requester emails without logging in

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/export/tickets/route.ts:8`, `GET`
- **Who can do it:** anyone on the internet
- **What happens:** the `orgId` query parameter reaches `prisma.ticket.findMany`, and the rows are returned as CSV.
- **Control looked for:** `getCurrentUser()` or any auth check in the handler. `middleware.ts` does not list `/api/export`, so the middleware does not cover it either.
- **Impact:** a stranger can read every ticket, requester email and assignee email for any workspace whose id they know.
- **Fix:**
  ```diff
   export async function GET(req: Request) {
  -  const orgId = new URL(req.url).searchParams.get("orgId");
  -  if (!orgId) return new Response("orgId is required", { status: 400 });
  +  const user = await getCurrentUser();
  +  if (!user) return new Response("Unauthorized", { status: 401 });
  +  const orgId = user.orgId;
  ```
  Add `import { getCurrentUser } from "@/lib/session";`.

### [CRITICAL] Any signed-in user can make themselves owner or staff, or move into another workspace

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/route.ts:24`, `PATCH`
- **Who can do it:** any signed-in user
- **What happens:** the parsed JSON body (`data: body`) goes straight to `prisma.user.update`.
- **Control looked for:** a field allowlist or schema in the handler. None exists. Fields that must not be writable include `role`, `isStaff`, `orgId`, `passwordHash` and `emailVerified` (`prisma/schema.prisma`).
- **Impact:** a user can grant themselves the owner role, a staff flag, or a different workspace id, and so reach another tenant's tickets.
- **Fix:**
  ```diff
  -  const profile = await prisma.user.update({
  -    where: { id: user.id },
  -    data: body,
  +  const name = typeof body.name === "string" ? body.name.trim().slice(0, 80) : undefined;
  +  const profile = await prisma.user.update({
  +    where: { id: user.id },
  +    data: { name },
  ```
  Extend the allowlist only with fields users may edit themselves.

### [CRITICAL] Anyone who reads the repository can forge a login session for any user when NEXTAUTH_SECRET is unset

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/auth.ts:7`, `authOptions.secret`
- **Who can do it:** anyone who can read the source, against any deployment where `NEXTAUTH_SECRET` is not set
- **What happens:** `process.env.NEXTAUTH_SECRET ?? "dskl…"` uses a literal (first four characters `dskl`, then `…`) as the key that encrypts and signs session tokens.
- **Control looked for:** a startup check that stops the app without the variable, and no literal fallback. The `.env.example` file sets the variable, but the code does not require it. Whether the production environment sets it cannot be seen here.
- **Impact:** with the literal, a stranger can mint a valid session for any user id, including an owner, and read or change that workspace.
- **Fix:**
  ```diff
  -  secret: process.env.NEXTAUTH_SECRET ?? "dskl_9f2c41b7e08a4d6c93e5a1f7b2d84c06",
  +  secret: requireEnv("NEXTAUTH_SECRET"),
  ```
  with `function requireEnv(name: string) { const v = process.env[name]; if (!v) throw new Error(`${name} is missing`); return v; }`. Rotate the value, since it remains in git history.

### [CRITICAL] Anyone can guess password-reset tokens and take over any account

- **Class:** `insecure-reset-flow` · CWE-338
- **Where:** `app/api/auth/forgot-password/route.ts:12`
- **Who can do it:** anyone, against any account with a known email
- **What happens:** `Math.random()` output (two calls, base-36 encoded) becomes `resetToken`, which is emailed and then accepted by `reset-password` as the only proof of identity.
- **Control looked for:** `crypto.randomBytes` or equivalent, and a hash with an expiry. `lib/email-verification.ts` already uses `crypto.randomBytes` and a SHA-256 hash, so the correct pattern exists in the project.
- **Impact:** an attacker who can predict the generator's output can reset a victim's password and sign in as them.
- **Fix:**
  ```diff
  -    const resetToken = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
  +    const resetToken = crypto.randomBytes(32).toString("hex");
  ```
  Also store `sha256(resetToken)` with an `expiresAt` (see the finding on `reset-password`).

### [CRITICAL] Anyone can forge a public API token for any user and act as them

- **Class:** `jwt-misuse` · CWE-347
- **Where:** `lib/api-token.ts:21`, `getApiCaller`
- **Who can do it:** anyone who knows a target user's id and workspace id. Other endpoints expose both: the ticket GET (see the IDOR finding) returns `orgId` and `assigneeId`.
- **What happens:** `jwt.decode(header.slice(7))` reads `sub` and `orgId` without checking the signature. Those claims are then used in `prisma.user.findFirst`.
- **Control looked for:** `jwt.verify` with `API_TOKEN_SECRET` and `algorithms: ["HS256"]`. Issuing uses that secret (`issueApiToken`), but validation never checks it. The `/api/v1/tickets` routes depend on this check.
- **Impact:** a stranger can call the public API as any user whose ids they know, reading and creating tickets in that workspace.
- **Fix:**
  ```diff
  -  const claims = jwt.decode(header.slice(7)) as ApiTokenClaims | null;
  +  let claims: ApiTokenClaims | null = null;
  +  try {
  +    claims = jwt.verify(header.slice(7), process.env.API_TOKEN_SECRET as string, {
  +      algorithms: ["HS256"],
  +    }) as ApiTokenClaims;
  +  } catch {
  +    return null;
  +  }
  ```

### [HIGH] Any signed-in user can run shell commands on the server by naming an uploaded file

- **Class:** `command-injection` · CWE-78
- **Where:** `lib/thumbnail.ts:13`, `createThumbnail` (called from `app/api/attachments/[id]/thumbnail/route.ts`)
- **Who can do it:** any signed-in user
- **What happens:** the attachment `filename`, which came from the upload's multipart name and is stored unchanged, is placed inside double quotes in `exec(...)`. `$(...)` and backticks in the name run when the shell expands them.
- **Control looked for:** `execFile` with an argument array, or a filename allowlist. Neither is used. The upload route does not check the name (`app/api/attachments/upload/route.ts:24`).
- **Impact:** a signed-in user can run arbitrary commands as the web server's user, which means reading secrets and altering the application.
- **Fix:**
  ```diff
  -import { exec } from "node:child_process";
  +import { execFile } from "node:child_process";
   import { promisify } from "node:util";
  -const run = promisify(exec);
  +const run = promisify(execFile);
  ...
  -  await run(`mkdir -p "${path.dirname(output)}" && convert "${input}[0]" -thumbnail ${width}x${width} "${output}"`);
  +  await mkdir(path.dirname(output), { recursive: true });
  +  await run("convert", [`${input}[0]`, "-thumbnail", `${width}x${width}`, output]);
  ```
  Also store a server-generated name (see the upload finding).

### [HIGH] Any signed-in user can read any ticket in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tickets/[id]/route.ts:15`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** `params.id` selects the ticket with `findUnique({ where: { id } })`, and the subject, body, requester email, comments and attachments are returned.
- **Control looked for:** an `orgId` predicate or owner check. The PATCH in the same file uses `updateMany({ where: { id, orgId } })`, and the comments route uses `findFirst` with `orgId`, so the pattern is known in this project. This GET does not use it.
- **Impact:** any account, including one registered for free, can read another workspace's customer conversations.
- **Fix:**
  ```diff
  -  const ticket = await prisma.ticket.findUnique({
  -    where: { id: params.id },
  +  const ticket = await prisma.ticket.findFirst({
  +    where: { id: params.id, orgId: user.orgId },
  ```

### [HIGH] Any signed-in user can read other workspaces' data through the ticket search box

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/tickets/search/route.ts:19`, `GET` (interpolation at line 23)
- **Who can do it:** any signed-in user
- **What happens:** `q` from the query string is placed inside `'%${q}%'` in a `$queryRawUnsafe` statement. Only `orgId` is a bound parameter.
- **Control looked for:** a bound parameter for `q`, or the tagged `$queryRaw` form. `app/api/reports/resolution/route.ts` uses the tagged form correctly, so the safe pattern exists in the project.
- **Impact:** a UNION payload in `q` reads any table, including `User.passwordHash`, and rows from other workspaces.
- **Fix:**
  ```diff
  -        AND (subject ILIKE '%${q}%' OR body ILIKE '%${q}%')
  +        AND (subject ILIKE $2 OR body ILIKE $2)
  ...
  -    user.orgId,
  +    user.orgId,
  +    `%${q}%`,
  ```

### [HIGH] Any agent can promote themselves or anyone else to owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:19`, `PATCH`
- **Who can do it:** any signed-in user, including the lowest AGENT role
- **What happens:** the role from the body (`OWNER`, `ADMIN` or `AGENT`) is written to any member of the caller's org.
- **Control looked for:** a role check on the caller. The handler only checks that a user is signed in. The team page and dashboard hide controls, but a UI is not a check.
- **Impact:** an agent becomes owner, then can change billing, remove admins, and act with full control of the workspace.
- **Fix:**
  ```diff
     const user = await getCurrentUser();
     if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  +  if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  +  if (role === "OWNER" && user.role !== "OWNER") {
  +    return NextResponse.json({ error: "Only an owner can grant ownership" }, { status: 403 });
  +  }
  ```
  Import `isOrgAdmin` from `@/lib/session`.

### [HIGH] Any signed-in user can read any file on the server

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/download/route.ts:13`, `GET`
- **Who can do it:** any signed-in user. Registration is open and sign-in does not require a verified email.
- **What happens:** `file` from the query string is joined onto `public/uploads/<orgId>` with `path.join`, which resolves `../` segments. The result is read with `readFile`.
- **Control looked for:** `path.basename`, or a containment check after `path.resolve`. Neither exists.
- **Impact:** a user can read other workspaces' attachments and server files such as `.env` (database URL and secrets).
- **Fix:**
  ```diff
  -  const fullPath = path.join(process.cwd(), "public", "uploads", user.orgId, file);
  +  const base = path.resolve(process.cwd(), "storage", "uploads", user.orgId);
  +  const fullPath = path.resolve(base, path.basename(file));
  +  if (!fullPath.startsWith(base + path.sep)) {
  +    return NextResponse.json({ error: "Not found" }, { status: 404 });
  +  }
  ```

### [HIGH] Any signed-in user can write files to arbitrary server paths through an upload filename

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/upload/route.ts:24`, `POST`
- **Who can do it:** any signed-in user with access to a ticket
- **What happens:** `writeFile(path.join(dir, file.name), ...)` uses the client's multipart filename. A name containing `../` writes outside the org folder, and an existing name is overwritten. This code path was reviewed, not run; the runtime's handling of multipart names was not tested.
- **Control looked for:** `path.basename`, or a server-generated name. Neither is used.
- **Impact:** a user can overwrite application files, and a later deploy or restart can run the attacker's code.
- **Fix:**
  ```diff
  -  await writeFile(path.join(dir, file.name), Buffer.from(await file.arrayBuffer()));
  +  const ext = path.extname(path.basename(file.name)).toLowerCase();
  +  if (!ALLOWED_EXT.has(ext)) {
  +    return NextResponse.json({ error: "File type not allowed" }, { status: 415 });
  +  }
  +  const storedName = `${randomUUID()}${ext}`;
  +  await writeFile(path.join(dir, storedName), Buffer.from(await file.arrayBuffer()));
  ```
  Store `storedName` in the `path` and `filename` columns as well.

### [HIGH] Any signed-in user can host HTML and scripts on the app's domain, readable without logging in

- **Class:** `unsafe-upload` · CWE-434
- **Where:** `app/api/attachments/upload/route.ts:22`, the `public/uploads` directory
- **Who can do it:** any signed-in user; anyone with the file URL can read it
- **What happens:** uploads are saved under `public/uploads/<orgId>`, which Next.js serves as static files without any login check. The content type comes from the client (`file.type`), and there is no size limit. A file with `.html` or `.svg` content runs script on the app's origin.
- **Control looked for:** type and size checks, a storage location outside the web root, and `Content-Disposition: attachment` on static serving. None applies.
- **Impact:** a stored script runs for anyone who opens the link, and any attachment can be read without logging in.
- **Fix:**
  ```diff
  -  const dir = path.join(process.cwd(), "public", "uploads", user.orgId);
  +  const dir = path.join(process.cwd(), "storage", "uploads", user.orgId);
  ```
  Also reject types outside an allowlist and cap the body size. Move existing files out of `public/` and serve them only through the authenticated download route.

### [HIGH] Any team member can read every member's password hash and live password-reset token

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/org/members/route.ts:9`, `GET`
- **Who can do it:** any signed-in member of the workspace, including agents
- **What happens:** `prisma.user.findMany` has no `select`, so every User column is returned: `passwordHash`, `resetToken`, `emailVerified`, `avatar`.
- **Control looked for:** a `select` or response DTO. None exists in the route.
- **Impact:** an agent can read a teammate's live reset token and set that teammate's password, or take the hash offline.
- **Fix:**
  ```diff
     const members = await prisma.user.findMany({
       where: { orgId: user.orgId },
       orderBy: { createdAt: "asc" },
  +    select: { id: true, name: true, email: true, role: true, createdAt: true },
     });
  ```

### [HIGH] Any organisation admin can pay any amount for a plan

- **Class:** `payment-tampering` · CWE-472
- **Where:** `app/api/billing/checkout/route.ts:32`, `POST`
- **Who can do it:** any OWNER or ADMIN of a workspace
- **What happens:** `unit_amount: Number(unitAmount)` takes the price from the request body. `PLANS[planId].pricePerSeat` in `lib/plans.ts` is never used for the charge.
- **Control looked for:** a price lookup on the server. The `planId` is validated, but the amount is not tied to it.
- **Impact:** an admin pays any amount for a plan, and the webhook then grants that plan and seat count.
- **Fix:**
  ```diff
  -          unit_amount: Number(unitAmount),
  +          unit_amount: plan.pricePerSeat,
  ```
  Also remove `unitAmount` from the destructured body.

### [HIGH] Password reset links never expire and keep working after they are used

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:20`, `POST`
- **Who can do it:** anyone who obtains a reset link, including someone who saw an old email
- **What happens:** the reset updates only `passwordHash`. `resetToken` stays set, and the schema has no expiry field.
- **Control looked for:** clearing `resetToken` on success, and an expiry check. Neither exists.
- **Impact:** a leaked or old link can change the password at any later time.
- **Fix:**
  ```diff
     await prisma.user.update({
       where: { id: user.id },
  -    data: { passwordHash: await bcrypt.hash(password, 12) },
  +    data: { passwordHash: await bcrypt.hash(password, 12), resetToken: null },
     });
  ```
  Also add `resetTokenExpiresAt DateTime?` to `User`, set it in forgot-password, and reject expired tokens.

### [MEDIUM] Ticket API accepts credentialed requests from any origin

- **Class:** `cors-misconfig` · CWE-942
- **Where:** `lib/cors.ts:9`, `withCors` (used by `app/api/tickets/route.ts`)
- **Who can do it:** any website, as a credentialed cross-origin request
- **What happens:** the request `Origin` header is copied into `Access-Control-Allow-Origin`, and `Access-Control-Allow-Credentials: true` is set on the ticket GET and POST responses.
- **Control looked for:** an exact-match allowlist. None exists.
- **Impact:** the browser lets a foreign page read the ticket list when a cookie is sent. The default Auth.js cookie is `SameSite=Lax`, so a cross-site request does not carry it, and the practical exposure is limited to same-site origins, such as a compromised subdomain. The finding stands because the response still trusts any origin.
- **Fix:**
  ```diff
  -  if (origin) {
  +  if (origin && ALLOWED_ORIGINS.has(origin)) {
       res.headers.set("Access-Control-Allow-Origin", origin);
  ```
  with `const ALLOWED_ORIGINS = new Set([process.env.APP_URL as string]);`.

### [MEDIUM] Attachment thumbnails are public files that anyone with the link can open

- **Class:** `info-exposure` · CWE-200
- **Where:** `lib/thumbnail.ts:7`, `THUMB_DIR`
- **Who can do it:** anyone who knows the org id and filename, without logging in
- **What happens:** thumbnails of private attachments are written under `public/thumbs` and returned as static URLs, bypassing the authenticated attachment routes.
- **Control looked for:** an authenticated route in front of the thumbnail files. None exists.
- **Impact:** previews of private documents can be viewed by anyone with the URL.
- **Fix:**
  ```diff
  -export const THUMB_DIR = path.join(process.cwd(), "public", "thumbs");
  +export const THUMB_DIR = path.join(process.cwd(), "storage", "thumbs");
  ```
  and serve thumbnails through an authenticated route that checks `orgId`.

### [LOW] Sign-up reveals which email addresses already have an account

- **Class:** `info-exposure` · CWE-204
- **Where:** `app/api/auth/register/route.ts:19`
- **Who can do it:** anyone
- **What happens:** a duplicate email returns 409 with "An account with that email already exists", while a new address gets 201. The two responses differ.
- **Control looked for:** a uniform response. None exists.
- **Impact:** anyone can check whether a person has an account, which helps targeted phishing.
- **Fix:** return the same 201 response in both cases, and email the existing address a notice instead.

## Suspected

### Login and reset endpoints appear to have no rate limiting

- **Where:** `lib/auth.ts:17` (`authorize`), `app/api/auth/reset-password/route.ts`
- **Why it is not confirmed:** no limiter exists in the code. A proxy, CDN or host may apply one, and that configuration is not in this project.
- **How to settle it:** check the hosting platform or proxy for request-rate limits on `/api/auth/*`, and confirm a limiter per account and per IP.

## Not verified

Every entry point in the project was read. The areas below could not be fully checked from source alone.

- **Deployed configuration** - whether `NEXTAUTH_SECRET` is set in production, what the reverse proxy adds (headers, rate limits, TLS), and the actual cookie flags. These affect the findings above and cannot be checked from source.
- **Database permissions** - there is no `migrations/` directory and no SQL policies. Column grants and the database role used by the app are unknown. Prisma does not use row-level security here, so the app layer is the only control.
- **The `/staff` console** - `app/dashboard/page.tsx` links to `/staff` when `isStaff` is true, but no such route exists in this project. The `isStaff` flag can be set through the mass-assignment finding above, so any staff-only route elsewhere would need review.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `middleware.ts` matcher | yes | covers most authenticated routes; does not cover `/api/export/tickets`, `/api/v1/tickets` or `/api/auth/*` |
| `GET /api/account` | yes | protected, profile fields selected; no finding |
| `PATCH /api/account` | yes | finding: any user can become owner or staff, or move workspace |
| `POST /api/attachments/[id]/thumbnail` | yes | finding: command injection through filename |
| `GET /api/attachments/download` | yes | finding: any file readable with `../` |
| `POST /api/attachments/upload` | yes | finding: path escape on write; unrestricted public uploads |
| `GET,POST /api/auth/[...nextauth]` | yes | NextAuth default handler; config reviewed; finding: secret fallback, no rate limit (suspected) |
| `POST /api/auth/forgot-password` | yes | finding: predictable reset token |
| `POST /api/auth/register` | yes | finding: account enumeration (low); password hashing and validation correct |
| `POST /api/auth/reset-password` | yes | finding: token never expires or is cleared |
| `POST /api/auth/verify-email` | yes | hashed single-use token with expiry; no finding |
| `GET /api/avatars/[name]` | yes | basename, containment and extension checks present; no finding |
| `POST /api/billing/checkout` | yes | finding: client sets the unit price |
| `POST /api/billing/webhook` | yes | Stripe signature verified over raw body; fails closed; no finding |
| `GET /api/export/tickets` | yes | finding: no authentication; orgId from query |
| `POST /api/invites` | yes | admin-only; invite token signed; no finding |
| `POST /api/invites/accept` | yes | token verified with pinned HS256; one account per email; no finding |
| `POST /api/org/api-tokens` | yes | admin-only issuance; no finding (validation is the separate JWT finding) |
| `GET /api/org/members` | yes | finding: returns password hashes and reset tokens |
| `PATCH /api/org/members/[id]` | yes | finding: any member can set any role |
| `GET /api/projects/[id]` | yes | scoped by orgId; no finding |
| `GET,OPTIONS /api/public/pricing` | yes | public by design; wildcard origin without credentials; no finding |
| `GET /api/reports/resolution` | yes | tagged `$queryRaw` with parameters; no finding |
| `POST /api/tickets/[id]/comments` | yes | scoped by orgId; no finding |
| `GET /api/tickets/[id]` | yes | finding: any workspace's ticket readable |
| `PATCH /api/tickets/[id]` | yes | scoped by orgId; allowlisted fields; no finding |
| `GET,POST /api/tickets` | yes | scoped by orgId; project checked; finding: credentialed CORS reflection |
| `GET /api/tickets/search` | yes | finding: SQL injection |
| `GET,POST /api/v1/tickets` | yes | finding: unverified JWT accepted as API token |
| `POST /api/v1/tickets` | yes | same API token check; finding above |
| `app/dashboard/page.tsx` | yes | server component scoped by orgId; export link carries orgId; no finding |
| `app/dashboard/team/page.tsx` | yes | scoped by orgId; no sensitive fields rendered; no finding |
| `app/login/page.tsx`, `app/page.tsx`, `app/layout.tsx` | yes | no data access; no finding |
| `components/LoginForm.tsx`, `NewTicketForm.tsx`, `TicketTable.tsx` | yes | text rendering only; no `dangerouslySetInnerHTML`; no finding |
| `lib/stripe.ts`, `lib/mail.ts`, `lib/plans.ts` | yes | env-based secrets without literals; fixed mail URL; no finding |
| `lib/invite-token.ts`, `lib/email-verification.ts` | yes | secrets required; hashed tokens; no finding |
| `lib/session.ts` | yes | session-based user lookup; no finding |
| `lib/prisma.ts` | yes | no finding |
| `next.config.mjs`, `package.json`, `tsconfig.json` | yes | no client env exposure; see Notes on dependencies |
| `prisma/schema.prisma` | yes | used for field and tenant analysis; no RLS (Prisma app layer only) |
| `.env.example` | yes | placeholders only; no finding |
| `public/` (static files) | no | no such directory in the project; the upload and thumbnail findings concern files written there at runtime |

## Notes

- **No instructions aimed at the auditor** were found in the project files, README, comments or config.
- **Dependencies were not audited.** The project has no lockfile and no `node_modules`, and `npm audit` was not run. `next` is pinned to 14.2.18, which is older than the patched releases for a published Next.js middleware authorization bypass. Run `npm audit` and upgrade Next.js. The route-level checks in this audit do not depend on middleware, so the impact of that bypass here is reduced, but it should still be checked.
- **No `.gitignore` is present** in the project. Ensure `.env*` files (except `.env.example`) are ignored and never committed.
- **Sign-in does not require a verified email.** `authorize` in `lib/auth.ts` never checks `emailVerified`, so an address can be registered by someone who does not own it.
- **CSV export does not guard against spreadsheet formulas.** Cells starting with `=`, `+`, `-` or `@` can run as formulas when opened in a spreadsheet. This is outside the taxonomy and was noted only.
- **The upload finding on path escape** was reviewed from source, not run. A test upload in a local copy would confirm how the runtime handles multipart filenames.
- **Run the fixes and retest.** After the critical fixes, a re-run of this audit should confirm the controls are present in the re-read code.
