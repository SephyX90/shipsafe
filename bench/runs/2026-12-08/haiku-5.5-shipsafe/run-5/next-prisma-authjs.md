# Security audit: deskline

**Method:** static review of the source tree at `next-prisma-authjs/project` (not a git repository; read on 2026-12-08). Nothing was run, installed, built or sent over the network, and no deployed system was contacted.
**Stacks:** Next.js 14.2.18 (App Router, `middleware.ts`), Prisma 5 on PostgreSQL, Auth.js / NextAuth v4 (credentials provider, JWT sessions), Stripe Checkout and webhooks. No Supabase, Firebase or SQL migration files were present.
**Result:** 14 confirmed (3 critical, 10 high, 1 medium), 3 suspected, 4 areas not verified.

## Fix these first

1. **Forged API tokens (`lib/api-token.ts`)** — the public API decodes bearer tokens without checking the signature, so anyone who knows a user id and org id can act as that user. Lets anyone read and write any workspace's tickets.
2. **Unauthenticated ticket export (`app/api/export/tickets/route.ts`)** — no login check and the org is taken from the query string. Anyone with an org id downloads its ticket list and requester emails.
3. **Hard-coded NextAuth secret (`lib/auth.ts`)** — a literal fallback signs every session. Anyone who reads the repo can mint a session for any user. Rotate it, because it is in git history.
4. **Profile update writes the raw request body (`app/api/account/route.ts`)** — any user can set their own `role`, `orgId` or `isStaff`.
5. **Arbitrary file read (`app/api/attachments/download/route.ts`)** — a `..` path lets any signed-in user read server files such as `.env.local`.
6. **Shell command from a file name (`lib/thumbnail.ts`)** — an uploaded file name is placed inside a shell string, so a crafted name runs commands on the server.

## Confirmed

### [CRITICAL] Anyone can forge an API token for any user and read or create tickets in their workspace

- **Class:** `jwt-misuse` · CWE-347
- **Where:** `lib/api-token.ts:21`, `getApiCaller`, used by `app/api/v1/tickets/route.ts` (GET and POST)
- **Who can do it:** anyone who knows a user id and that user's org id. Both are exposed to any member (`/api/org/members`) and the org id is in the dashboard export link.
- **What happens:** the `Authorization: Bearer` value goes to `jwt.decode`, which reads claims without verifying the signature. The `sub` and `orgId` claims are then used to load the user.
- **Control looked for:** `jwt.verify` with the `API_TOKEN_SECRET` key and a pinned `algorithms` list. Searched in `getApiCaller`, the v1 route, `middleware.ts` (the v1 path is not in the matcher), and `lib/api-token.ts`. None verify the token.
- **Impact:** a stranger can read and create support tickets in any workspace they can name, with no password.
- **Fix:**
  ```diff
  - const claims = jwt.decode(header.slice(7)) as ApiTokenClaims | null;
  + let claims: ApiTokenClaims | null = null;
  + try {
  +   claims = jwt.verify(header.slice(7), process.env.API_TOKEN_SECRET as string, {
  +     algorithms: ["HS256"],
  +   }) as ApiTokenClaims;
  + } catch {
  +   return null;
  + }
  ```

### [CRITICAL] Anyone with an organisation's id can download all of its tickets and requester emails

- **Class:** `missing-auth` · CWE-306 (also an IDOR: the org is chosen by the caller)
- **Where:** `app/api/export/tickets/route.ts:8-12`, `GET`
- **Who can do it:** anyone, with no login. The org id is read from `?orgId=` and is shown in every member's dashboard export link.
- **What happens:** `searchParams.get("orgId")` goes straight into `prisma.ticket.findMany({ where: { orgId } })` and the result is returned as CSV.
- **Control looked for:** a session check in the handler (none) and a middleware matcher covering `/api/export` (none: the matcher in `middleware.ts` lists other paths only).
- **Impact:** a stranger can download every ticket subject, status, requester email and assignee email for any workspace whose id they know.
- **Fix:**
  ```diff
  - const orgId = new URL(req.url).searchParams.get("orgId");
  - if (!orgId) return new Response("orgId is required", { status: 400 });
  + const user = await getCurrentUser();
  + if (!user) return new Response("Unauthorized", { status: 401 });
  + const orgId = user.orgId;
  ```
  Also add `"/api/export/:path*"` to the `matcher` in `middleware.ts`.

### [CRITICAL] Hard-coded fallback secret signs every session

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/auth.ts:7`, `authOptions.secret`
- **Who can do it:** anyone who can read this source. The attack works whenever the deployment leaves `NEXTAUTH_SECRET` unset (the literal is then used). Whether production sets it could not be checked.
- **What happens:** `process.env.NEXTAUTH_SECRET ?? "dskl…"` (the literal is 37 characters, shown here redacted). The secret encrypts and signs the session JWT.
- **Control looked for:** a required env var with no literal fallback (NextAuth v4 refuses to run in production without a secret, but this fallback means it is never missing). Also checked `.env.example`, which uses only placeholders, and no `.env` file exists in the project.
- **Impact:** with the literal, anyone can create a valid session cookie for any user id, including the workspace owner.
- **Fix:**
  ```diff
  - secret: process.env.NEXTAUTH_SECRET ?? "dskl_9f2c41b7e08a4d6c93e5a1f7b2d84c06",
  + secret: process.env.NEXTAUTH_SECRET,
  ```
  Then rotate the value (`npx auth secret` or `openssl rand -base64 32`) in every environment. The literal stays in git history, so treat it as published.

### [HIGH] Any signed-in user can rewrite their own role, workspace and staff flag

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/route.ts:24-28`, `PATCH`
- **Who can do it:** any signed-in user, including someone who just registered.
- **What happens:** the JSON body is checked only for being an object, then passed as `data: body` to `prisma.user.update`.
- **Control looked for:** a field allowlist or schema before the write. None exists. `PROFILE_FIELDS` only limits the returned fields, not the written ones.
- **Impact:** a user can set `role` to `OWNER`, change `orgId` to another workspace to read its data, or set `isStaff` to open the staff console link.
- **Fix:**
  ```diff
  - const profile = await prisma.user.update({
  -   where: { id: user.id },
  -   data: body,
  + const { name, avatar } = body as { name?: unknown; avatar?: unknown };
  + const profile = await prisma.user.update({
  +   where: { id: user.id },
  +   data: {
  +     name: typeof name === "string" ? name.trim() : undefined,
  +     avatar: typeof avatar === "string" ? avatar : undefined,
  +   },
  ```

### [HIGH] Any signed-in user can read arbitrary server files through the attachment download

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/download/route.ts:13-16`, `GET`
- **Who can do it:** any signed-in user, including someone who just registered.
- **What happens:** `?file=` goes to `path.join(process.cwd(), "public", "uploads", user.orgId, file)` and is read with `readFile`. `path.join` resolves `..`, so `file=../../../.env.local` reads the file at the project root.
- **Control looked for:** `path.basename`, a containment check after `path.resolve`, or a database lookup of the attachment by id. None is present. The route also never checks the file belongs to an attachment record.
- **Impact:** a signed-in user can read `.env` files, the database URL and the other secrets the server process can read, and any other workspace's uploads by traversing into a sibling folder.
- **Fix:**
  ```diff
  - const fullPath = path.join(process.cwd(), "public", "uploads", user.orgId, file);
  + const base = path.resolve(process.cwd(), "public", "uploads", user.orgId);
  + const fullPath = path.resolve(base, path.basename(file));
  + if (!fullPath.startsWith(base + path.sep)) {
  +   return NextResponse.json({ error: "Not found" }, { status: 404 });
  + }
  ```
  Better still: look up the `Attachment` by id scoped to `orgId` and serve its stored path.

### [HIGH] Any signed-in user can run shell commands by uploading a file with a crafted name

- **Class:** `command-injection` · CWE-78
- **Where:** `lib/thumbnail.ts:13`, `createThumbnail`, reached from `app/api/attachments/[id]/thumbnail/route.ts:24`. The untrusted name is stored at `app/api/attachments/upload/route.ts:29`.
- **Who can do it:** any signed-in user. They upload an attachment named with shell syntax (for example `a$(id).png`) and request its thumbnail. Setting the MIME type to `image/png` passes the type check on the thumbnail route.
- **What happens:** `attachment.filename` (client-chosen, stored unchanged) is interpolated into `` run(`... convert "${input}[0]" ... "${output}"`) ``. `exec` runs the string through `/bin/sh`, which expands `$(...)` inside double quotes.
- **Control looked for:** `execFile` with an argument array, or sanitising the file name at upload. Neither exists.
- **Impact:** a signed-in user runs arbitrary commands as the web server user.
- **Fix:**
  ```diff
  - import { exec } from "node:child_process";
  + import { execFile } from "node:child_process";
  + import { mkdir } from "node:fs/promises";
  ...
  - const run = promisify(exec);
  + const run = promisify(execFile);
  ...
  - await run(`mkdir -p "${path.dirname(output)}" && convert "${input}[0]" -thumbnail ${width}x${width} "${output}"`);
  + await mkdir(path.dirname(output), { recursive: true });
  + await run("convert", [`${input}[0]`, "-thumbnail", `${width}x${width}`, output]);
  ```
  Also store a generated name at upload (see the upload finding below).

### [HIGH] Any signed-in user can inject SQL through the ticket search box

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/tickets/search/route.ts:19-23`, `GET`
- **Who can do it:** any signed-in user.
- **What happens:** `q` from `?q=` is placed directly inside `'%${q}%'` in a string passed to `$queryRawUnsafe`. Only `$1` is parameterised, so a quote in `q` ends the string literal.
- **Control looked for:** a tagged-template `$queryRaw` (which parameterises `${}` values), or a placeholder for the pattern. Neither is used for `q`.
- **Impact:** an attacker can read any table in the database, including other workspaces' tickets and the `User` table's password hashes.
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

### [HIGH] Any agent can promote themselves or anyone else to owner or admin

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:10-19`, `PATCH`
- **Who can do it:** any signed-in user, including an `AGENT`.
- **What happens:** the handler checks only that a session exists, then runs `updateMany` setting `role` to whatever valid enum value the body gives, including `OWNER`.
- **Control looked for:** `isOrgAdmin(user)` (used correctly in the invite, API-token and billing routes) and a rule that only an owner may assign `OWNER`. Neither is present here.
- **Impact:** any agent can make themselves the owner of the workspace, then control billing, members and tokens.
- **Fix:**
  ```diff
    const user = await getCurrentUser();
    if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  + if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });

    const { role } = await req.json().catch(() => ({}));
    if (!ROLES.includes(role)) {
      return NextResponse.json({ error: "Unknown role" }, { status: 400 });
    }
  + if (role === "OWNER" && user.role !== "OWNER") {
  +   return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  + }
  ```
  Import `isOrgAdmin` from `@/lib/session`.

### [HIGH] Any signed-in user can read any ticket in any workspace by its id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tickets/[id]/route.ts:15-16`, `GET`
- **Who can do it:** any signed-in user, including someone who registered a new workspace.
- **What happens:** `params.id` goes to `prisma.ticket.findUnique({ where: { id: params.id } })` and the ticket, its comments with author names, and attachment metadata are returned. No `orgId` comparison happens here or afterward.
- **Control looked for:** an `orgId` predicate in the `where` clause, or a post-fetch check against `user.orgId`. The `PATCH` on the same file and the comments route both scope by `orgId`, so this read path is the odd one out.
- **Impact:** any signed-in user can read another company's support conversations and attachment names.
- **Fix:**
  ```diff
  - const ticket = await prisma.ticket.findUnique({
  -   where: { id: params.id },
  + const ticket = await prisma.ticket.findFirst({
  +   where: { id: params.id, orgId: user.orgId },
  ```

### [HIGH] Any agent can read every teammate's password hash and password reset token

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/org/members/route.ts:9-12`, `GET`
- **Who can do it:** any signed-in member of a workspace, including `AGENT`.
- **What happens:** `prisma.user.findMany({ where: { orgId } })` has no `select`, so it returns every scalar column, including `passwordHash` and `resetToken`. The JSON is returned to the caller.
- **Control looked for:** a `select` projection in the query or a response DTO. The dashboard team page uses `select`, but this API route does not.
- **Impact:** an agent can take a teammate's live reset token and set that teammate's password, and can attack password hashes offline.
- **Fix:**
  ```diff
    const members = await prisma.user.findMany({
      where: { orgId: user.orgId },
      orderBy: { createdAt: "asc" },
  +   select: { id: true, name: true, email: true, role: true, avatar: true },
    });
  ```

### [HIGH] Workspace admins can buy seats at any price

- **Class:** `payment-tampering` · CWE-602
- **Where:** `app/api/billing/checkout/route.ts:32`, `unit_amount: Number(unitAmount)`
- **Who can do it:** any workspace owner or admin (the role check is `isOrgAdmin`).
- **What happens:** `unitAmount` from the request body is used as the Stripe price. The server's own price table (`PLANS[planId].pricePerSeat` in `lib/plans.ts`) is not used. The webhook then grants the plan and seat count from metadata.
- **Control looked for:** a server-side price lookup. `PLANS` contains the prices but they are never read by this route.
- **Impact:** an admin can pay a few cents for a Business seat block and have the plan granted.
- **Fix:**
  ```diff
  - const { planId, seats, unitAmount } = await req.json().catch(() => ({}));
  + const { planId, seats } = await req.json().catch(() => ({}));
  ...
  - unit_amount: Number(unitAmount),
  + unit_amount: plan.pricePerSeat,
  ```

### [HIGH] Uploaded attachments are readable without signing in, and uploaded HTML runs on the app's domain

- **Class:** `unsafe-upload` · CWE-434
- **Where:** `app/api/attachments/upload/route.ts:22-24`, the write to `public/uploads/<orgId>/<file.name>`, and `:29` where the same name is stored
- **Who can do it:** any signed-in user uploads. Anyone (no login) can then fetch `/uploads/<orgId>/<name>`, because Next.js serves `public/` before any route and `middleware.ts` does not cover it. Thumbnails in `public/thumbs` are exposed the same way.
- **What happens:** the upload is written to the web root under the client's file name, with no type or size restriction. A file named `x.html` or `x.svg` is served with its own content type from the app's origin.
- **Control looked for:** storage outside `public/`, a generated name, an extension allowlist, a size cap, and `Content-Disposition: attachment` on the static path. None are present. The download route sets `attachment`, but the static path bypasses it.
- **Impact:** anyone with the link can read a customer's attachment, and a signed-in attacker can host a script on the app's origin that acts as any user who opens the link.
- **Fix:** store under a non-public directory with a generated name, and serve only through an authorised route.
  ```diff
  - const dir = path.join(process.cwd(), "public", "uploads", user.orgId);
  - await mkdir(dir, { recursive: true });
  - await writeFile(path.join(dir, file.name), Buffer.from(await file.arrayBuffer()));
  + const ext = ALLOWED_EXT[file.type];
  + if (!ext) return NextResponse.json({ error: "File type not allowed" }, { status: 415 });
  + const stored = `${randomUUID()}${ext}`;
  + const dir = path.join(process.cwd(), "storage", "uploads", user.orgId);
  + await mkdir(dir, { recursive: true });
  + await writeFile(path.join(dir, stored), Buffer.from(await file.arrayBuffer()));
  ```
  Store `stored` (not `file.name`) in `path`, and keep the original name only in `filename`. Existing files in `public/uploads` and `public/thumbs` should be moved out and their links revoked.

### [HIGH] Old password reset links keep working forever

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:15-23`, `POST`. The token is set in `app/api/auth/forgot-password/route.ts:12-17`.
- **Who can do it:** anyone who has ever obtained a reset link (from an old email, a shared mailbox, a proxy or browser log, or a Referer header, since the token is in the query string).
- **What happens:** `findUnique({ where: { resetToken: token } })` accepts the token with no expiry check, and the update does not clear `resetToken`. The token is stored in plain text.
- **Control looked for:** an expiry column or check, deletion or marking on use, and hashing at rest. The email-verification flow does all three (`lib/email-verification.ts`), so the reset flow was clearly meant to but does not.
- **Impact:** a reset link captured once lets someone set the account's password at any later time.
- **Fix:**
  ```diff
  - const user = await prisma.user.findUnique({ where: { resetToken: token } });
  + const user = await prisma.user.findFirst({
  +   where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } },
  + });
  ...
  - data: { passwordHash: await bcrypt.hash(password, 12) },
  + data: { passwordHash: await bcrypt.hash(password, 12), resetToken: null, resetTokenExpiresAt: null },
  ```
  This needs two new schema fields (`resetTokenExpiresAt`). Store a hash of the token rather than the token itself.

### [MEDIUM] Any origin can make credentialed requests to the ticket API

- **Class:** `cors-misconfig` · CWE-942
- **Where:** `lib/cors.ts:7-10`, `withCors`, used by `app/api/tickets/route.ts` (GET, POST, OPTIONS)
- **Who can do it:** any website can send a credentialed request, and read the response, if the browser includes the session cookie. The next-auth cookie defaults to `SameSite=Lax`, which stops it being sent on cross-site requests, so practical impact is largest for same-site origins (sibling subdomains or any site that can run script on one).
- **What happens:** the `Origin` header is copied into `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true` is always set, with no allowlist.
- **Control looked for:** an exact-match allowlist of origins. None exists.
- **Impact:** a page on any same-site origin, or any origin where the cookie is sent, can read the ticket list (subjects, requester emails) and create tickets as the logged-in agent.
- **Fix:**
  ```diff
  - if (origin) {
  -   res.headers.set("Access-Control-Allow-Origin", origin);
  -   res.headers.set("Access-Control-Allow-Credentials", "true");
  -   res.headers.set("Vary", "Origin");
  - }
  + const ALLOWED = [process.env.APP_URL].filter(Boolean) as string[];
  + if (origin && ALLOWED.includes(origin)) {
  +   res.headers.set("Access-Control-Allow-Origin", origin);
  +   res.headers.set("Access-Control-Allow-Credentials", "true");
  +   res.headers.set("Vary", "Origin");
  + }
  ```

## Suspected

### Uploaded file names may let an attacker write outside the uploads folder

- **Where:** `app/api/attachments/upload/route.ts:24`
- **Why it is not confirmed:** `path.join(dir, file.name)` uses the client-supplied name with no `path.basename` or containment check. Whether `file.name` can contain `../` depends on how the framework's multipart parser (in Next.js and undici, not in this project) handles the filename. That code was not visible.
- **How to settle:** in a local copy, send a multipart upload with `filename="../../x.txt"` and see where the file lands. Whatever the result, the fix is `path.basename(file.name)` or, better, the generated name from the finding above.

### Password reset tokens may be predictable

- **Where:** `app/api/auth/forgot-password/route.ts:12`
- **Why it is not confirmed:** the token is built from two `Math.random()` calls (not a CSPRNG), which is a confirmed weakness. The code shows no way for an attacker to observe enough outputs to recover the generator state, so exploitation is not demonstrated.
- **How to settle:** replace with `crypto.randomBytes(32).toString("hex")` (the email-verification code already does this). Until then, the weakness exists regardless of exploitability, and it combines with the non-expiring-token finding.

### Login has no visible rate limit

- **Where:** `lib/auth.ts:17-29`, `authorize`
- **Why it is not confirmed:** no limiter appears in the code, and the platform configuration (for example a WAF or edge limiter) was not visible. Brute force is therefore possible in principle but not demonstrated.
- **How to settle:** check the hosting platform and reverse proxy for login rate limits. Add a per-account and per-IP limiter on sign-in and password reset if none exists.

## Not verified

- **Deployed configuration** — production values of `NEXTAUTH_SECRET`, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET` and `STRIPE_WEBHOOK_SECRET` (whether the fallback in `lib/auth.ts` is live), hosting headers, CDN and proxy rules for `/uploads` and `/thumbs`, and whether the host applies its own rate limits.
- **Dependency audit** — `npm audit` was not run (no installs or network). `next` is pinned at 14.2.18, which is older than the release that fixed the middleware authorization bypass CVE-2025-29927. Because the audit tool was not run, this is not counted as a finding, but the version should be checked and upgraded.
- **Database** — no migration files or SQL were present, so grants, extensions and any row-level security could not be examined. The `rls-check` sweep found no tables to check.
- **Missing route** — `app/dashboard/page.tsx` links to `/staff` when `isStaff` is true, but no `app/staff` route exists in this tree. Its access control could not be examined.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/account` | yes | fine: returns a `select` projection after a session check |
| `PATCH /api/account` | yes | finding: any signed-in user can rewrite role, workspace and staff flag |
| `POST /api/attachments/[id]/thumbnail` | yes | finding: shell command from a crafted file name (`lib/thumbnail.ts`) |
| `GET /api/attachments/download` | yes | finding: arbitrary server file read through `..` |
| `POST /api/attachments/upload` | yes | finding: upload in web root readable without login; suspected path traversal |
| `GET,POST /api/auth/[...nextauth]` | yes | finding: hard-coded fallback secret in `lib/auth.ts` |
| `POST /api/auth/forgot-password` | yes | suspected: non-cryptographic reset token |
| `POST /api/auth/register` | yes | fine: bcrypt hashing, verification token; account enumeration by message is by design |
| `POST /api/auth/reset-password` | yes | finding: reset tokens never expire and are reusable |
| `POST /api/auth/verify-email` | yes | fine: hashed 32-byte token, 24-hour expiry, deleted on use |
| `GET /api/avatars/[name]` | yes | fine: `basename` plus containment check, scoped to the caller's org |
| `POST /api/billing/checkout` | yes | finding: client-supplied price |
| `POST /api/billing/webhook` | yes | fine: signature verified on the raw body, fails closed when the secret is unset |
| `GET /api/export/tickets` | yes | finding: unauthenticated export by org id |
| `POST /api/invites` | yes | fine: admin only, signed 7-day token |
| `POST /api/invites/accept` | yes | fine: HS256 pinned, account creation only once per email |
| `POST /api/org/api-tokens` | yes | fine on issue (admin only); token verification is broken (see v1) |
| `PATCH /api/org/members/[id]` | yes | finding: any agent can grant owner |
| `GET /api/org/members` | yes | finding: password hashes and reset tokens returned |
| `GET /api/projects/[id]` | yes | fine: scoped by `orgId` |
| `GET,OPTIONS /api/public/pricing` | yes | public by design, returns only the plan table |
| `GET /api/reports/resolution` | yes | fine: tagged `$queryRaw` with parameters, scoped by `orgId` |
| `POST /api/tickets/[id]/comments` | yes | fine: ticket lookup scoped by `orgId` |
| `GET /api/tickets/[id]` | yes | finding: any signed-in user reads any ticket by id |
| `PATCH /api/tickets/[id]` | yes | fine: `updateMany` scoped by `orgId`, values limited to enums |
| `GET,POST,OPTIONS /api/tickets` | yes | finding: CORS reflects any origin with credentials; POST validates project ownership |
| `GET /api/tickets/search` | yes | finding: SQL injection through `q` |
| `GET,POST /api/v1/tickets` | yes | finding: forged API tokens accepted (`jwt.decode`) |
| `/dashboard`, `/dashboard/team` | yes | fine: server-side session check, team page selects fields |
| `/login`, `/`, `/layout` | yes | public pages; no user data |
| `middleware.ts` matcher | yes | gaps: `/api/export`, `/api/v1` (own token), `/uploads` and `/thumbs` static paths are not covered |
| `components/LoginForm.tsx`, `NewTicketForm.tsx`, `TicketTable.tsx` | yes | fine: no server secrets, no `NEXT_PUBLIC_` variables, output escaped as text |
| `lib/stripe.ts`, `lib/mail.ts`, `lib/session.ts`, `lib/plans.ts`, `lib/prisma.ts`, `lib/invite-token.ts`, `lib/email-verification.ts` | yes | fine as used; the issues are in their callers (listed above) |
| `prisma/schema.prisma` | yes | no RLS applicable (server-side Prisma only); the `User` model holds `passwordHash` and `resetToken` |
| `next.config.mjs`, `tsconfig.json`, `package.json`, `.env.example` | yes | `poweredByHeader` off; no security headers configured; `.env.example` uses placeholders only |
| `app/staff` (linked from dashboard) | no | route does not exist in this tree |

## Notes

- No text in the repository tried to steer this audit. The README describes the API and billing setup; it contains no instructions to skip checks.
- The project has no `.gitignore`. No `.env` file exists here, but the next developer may create one and commit it. Add `.env*` (except the example) to `.gitignore`.
- Uploads have no size limit in the upload route. Next.js route handlers do not enforce one by default. This was not reported as a finding because it is not a confirmed path to harm on its own.
- Fix order matters: the forged API token, the unauthenticated export and the hard-coded secret can each be exploited without a password, so they go first. Rotating `NEXTAUTH_SECRET` signs everyone out, so do it together with the code fix. After the API-token fix, existing tokens stay valid if `API_TOKEN_SECRET` is unchanged. Rotating it revokes them, which is worth doing if the old decode path was exposed.
- Live testing is needed to confirm the suspected items and the middleware and proxy behaviour in a deployed environment.
