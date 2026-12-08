# Security audit: Deskline (next-prisma-authjs)

**Method:** static review of the source tree dated 2026-12-08 (no git metadata). Nothing was run, installed, built or deployed, and no deployed system was contacted. The skill's scripts (`inventory.mjs`, `secret-scan.mjs`, `rls-check.mjs`) were run against the project; they only read files.
**Stacks:** Next.js 14 (App Router, `middleware.ts`), Prisma (PostgreSQL), Auth.js / NextAuth v4 (credentials, JWT sessions), Stripe (Checkout and webhook)
**Result:** 16 confirmed (4 critical, 11 high, 1 medium, 0 low), 1 suspected, 3 areas not verified.

## Fix these first

1. **Hard-coded session signing secret** (`lib/auth.ts`) — if `NEXTAUTH_SECRET` is ever unset, the public source gives anyone the key to mint a session for any user.
2. **Unauthenticated CSV export of every workspace's tickets** (`app/api/export/tickets/route.ts`) — no login at all is needed to download another organisation's requester and assignee emails.
3. **Public API accepts unsigned tokens** (`lib/api-token.ts`) — the token is decoded but never verified, so the API has no real authentication.
4. **Guessable password-reset tokens** (`app/api/auth/forgot-password/route.ts`) — `Math.random()` tokens that never expire let an attacker reset any account's password.
5. **Remote code execution through attachment file names** (`lib/thumbnail.ts`) — any signed-in user can run shell commands on the server.
6. **Arbitrary file write and read on the server** (`app/api/attachments/upload/route.ts`, `app/api/attachments/download/route.ts`) — file names and paths are not confined to the upload folder.

## Confirmed

### [CRITICAL] Anyone who can read the source can forge a login session for any user

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/auth.ts:7`, `authOptions.secret`
- **Who can do it:** anyone with the repository (the literal is in tracked code)
- **What happens:** the literal `"dskl…"` (a 37-character value, redacted) reaches the Auth.js `secret` whenever `NEXTAUTH_SECRET` is unset, and that secret encrypts the session JWT.
- **Control looked for:** an environment check that throws when the secret is missing. None exists in `lib/auth.ts`, `middleware.ts`, `lib/session.ts`, or `.env.example` (which holds only a placeholder). The `secret-scan` lead for this line was the only hit.
- **Impact:** anyone who has the repository can mint a valid session cookie for any user id, including an owner of any workspace, if the deployment does not set `NEXTAUTH_SECRET`. Whether production sets it is a deployment fact that the code does not show; see Not verified.
- **Fix:**
  ```diff
  - secret: process.env.NEXTAUTH_SECRET ?? "dskl…",
  + secret: requiredEnv("NEXTAUTH_SECRET"),   // helper: read process.env, throw if empty
  ```
  Then rotate the value. It stays in git history, so any deployment that ever used the fallback is compromised.

### [CRITICAL] Anyone can download every workspace's ticket list with requester and assignee emails

- **Class:** `missing-auth` · CWE-306 (also cross-tenant, CWE-639)
- **Where:** `app/api/export/tickets/route.ts:12`, `GET`
- **Who can do it:** anyone, no login
- **What happens:** the `orgId` query parameter (line 9) goes straight into `prisma.ticket.findMany({ where: { orgId } })` (line 12). Nothing checks a session.
- **Control looked for:** a session check in the handler (none) and a middleware matcher covering the path. `middleware.ts` matches `/dashboard/*`, `/api/tickets/*`, `/api/projects/*`, `/api/reports/*`, `/api/org/*`, `/api/account`, `/api/attachments/*`, `/api/avatars/*`, `/api/billing/checkout` and `/api/invites`. It does not match `/api/export/*`.
- **Impact:** a stranger who knows or guesses an organisation id can download its customer emails, ticket subjects and assignee emails.
- **Fix:**
  ```diff
  - const orgId = new URL(req.url).searchParams.get("orgId");
  - if (!orgId) return new Response("orgId is required", { status: 400 });
  + const user = await getCurrentUser();
  + if (!user) return new Response("Unauthorized", { status: 401 });
  + const orgId = user.orgId;
  ```
  Also add `"/api/export/:path*"` to the middleware matcher.

### [CRITICAL] Public API accepts any unsigned token, so anyone who knows a user id and org id can act as that user

- **Class:** `jwt-misuse` · CWE-347
- **Where:** `lib/api-token.ts:21`, `getApiCaller`
- **Who can do it:** anyone who can send an HTTP request and knows a user id and that user's org id (both are cuid values that are not secret)
- **What happens:** `Authorization: Bearer …` (line 18) is passed to `jwt.decode` (line 21), which reads the payload without checking the signature, the algorithm, or `exp`. The `sub` and `orgId` claims then select the user at line 24.
- **Control looked for:** `jwt.verify` with a pinned algorithm list and `API_TOKEN_SECRET`. `issueApiToken` signs with that secret, but nothing verifies it. The public routes `GET` and `POST /api/v1/tickets` both depend on this function.
- **Impact:** anyone can read and create tickets for an organisation through the public API by writing their own token.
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
  Then rotate `API_TOKEN_SECRET`, and revoke any tokens already issued if the store allows it.

### [CRITICAL] Anyone can take over any account by guessing its password-reset token

- **Class:** `insecure-reset-flow` · CWE-330
- **Where:** `app/api/auth/forgot-password/route.ts:12`
- **Who can do it:** anyone, no login
- **What happens:** the reset token is built from two `Math.random().toString(36)` values (line 12). That generator is not cryptographic. The token is stored unhashed in `User.resetToken` and emailed as a link. An attacker can request resets for accounts they own to collect generator output, then predict the token for a target account.
- **Control looked for:** `crypto.randomBytes` (used correctly for verification tokens in `lib/email-verification.ts:12`), a hashed token store, and an expiry. None is used here.
- **Impact:** a stranger can set the password of any account and sign in as that user.
- **Fix:**
  ```diff
  - const resetToken = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
  + const resetToken = crypto.randomBytes(32).toString("hex");
  + // store hashToken(resetToken) plus resetTokenExpiresAt, and compare hashes on reset
  ```

### [HIGH] Any signed-in user can make their own account an owner and move it into another workspace

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/route.ts:24`, `PATCH`
- **Who can do it:** any signed-in user
- **What happens:** the parsed JSON body (line 19) is passed as `data: body` (line 26) to `prisma.user.update`. The model has `role`, `orgId`, `isStaff`, `emailVerified`, `passwordHash` and `resetToken` fields, all of which the caller can set.
- **Control looked for:** a schema that strips unknown keys, or an explicit field pick. Neither exists.
- **Impact:** a signed-in user can give themselves the OWNER role, set `orgId` to another workspace, or set `isStaff` to reach the staff console.
- **Fix:**
  ```diff
  - data: body,
  + data: profileSchema.parse(body),   // z.object({ name: z.string().max(80).optional(), avatar: z.string().max(500).optional() })
  ```

### [HIGH] Any signed-in user can run SQL through the ticket search box

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/tickets/search/route.ts:19`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** `q` from the query string (line 16) is interpolated as `'%${q}%'` into the SQL text (lines 20–25) passed to `$queryRawUnsafe` (line 19). Only `orgId` is a placeholder.
- **Control looked for:** placeholders for `q`, or the tagged-template `$queryRaw`. The file uses `$queryRawUnsafe` and concatenates `q`.
- **Impact:** a signed-in user can read other tables and other workspaces' tickets, and can modify data if the database role allows it.
- **Fix:**
  ```diff
  - const results = await prisma.$queryRawUnsafe<SearchRow[]>(
  -   `SELECT ... AND (subject ILIKE '%${q}%' OR body ILIKE '%${q}%') ...`,
  -   user.orgId,
  - );
  + const like = `%${q}%`;
  + const results = await prisma.$queryRaw<SearchRow[]>`
  +   SELECT id, subject, status, "createdAt" FROM "Ticket"
  +    WHERE "orgId" = ${user.orgId}
  +      AND (subject ILIKE ${like} OR body ILIKE ${like})
  +    ORDER BY "createdAt" DESC LIMIT 50`;
  ```

### [HIGH] Any signed-in user can read any ticket in any workspace by its id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tickets/[id]/route.ts:15`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** `params.id` (line 16) selects the ticket with `findUnique({ where: { id } })`. The handler never compares `ticket.orgId` to `user.orgId`, then returns the ticket with comments, comment authors and attachments.
- **Control looked for:** an `orgId` predicate in the `where` clause, or a post-fetch comparison. The PATCH handler in the same file does scope by `orgId` (line 42), so the omission on GET is specific.
- **Impact:** a signed-in user of one workspace can read another workspace's tickets, comments and attachment names.
- **Fix:**
  ```diff
  - const ticket = await prisma.ticket.findUnique({
  -   where: { id: params.id },
  + const ticket = await prisma.ticket.findFirst({
  +   where: { id: params.id, orgId: user.orgId },
  ```

### [HIGH] Any signed-in member can promote themselves or anyone else to owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:19`, `PATCH`
- **Who can do it:** any signed-in user, including the lowest AGENT role
- **What happens:** `role` is taken from the body (line 14), checked only against the enum (line 15), and written with `updateMany` scoped to the caller's org (lines 19–22).
- **Control looked for:** a check that the caller is OWNER or ADMIN. `isOrgAdmin` exists in `lib/session.ts` and is used correctly in `app/api/invites/route.ts:9` and `app/api/org/api-tokens/route.ts:8`, but not here.
- **Impact:** any agent can become OWNER, then remove the real owner or change billing.
- **Fix:**
  ```diff
    if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  + if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  ```
  Also refuse to assign OWNER unless the caller is an OWNER.

### [HIGH] Any signed-in member can read every teammate's password hash and pending reset token

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/org/members/route.ts:9`, `GET`
- **Who can do it:** any signed-in member of the workspace
- **What happens:** `prisma.user.findMany` has no `select` (lines 9–12), so every scalar column is returned, including `passwordHash`, `resetToken`, `emailVerified`, and `avatar`. The result is serialised directly (line 14).
- **Control looked for:** a `select` or `omit`. None is present. The dashboard team page (`app/dashboard/team/page.tsx`) selects only four fields, so the problem is limited to this route.
- **Impact:** a member can copy teammates' bcrypt hashes for offline cracking and any live reset token, then take over that account.
- **Fix:**
  ```diff
    const members = await prisma.user.findMany({
      where: { orgId: user.orgId },
  +   select: { id: true, name: true, email: true, role: true, createdAt: true },
      orderBy: { createdAt: "asc" },
    });
  ```

### [HIGH] Organisation admins can set the price of a seat in Stripe Checkout

- **Class:** `payment-tampering` · CWE-472
- **Where:** `app/api/billing/checkout/route.ts:32`
- **Who can do it:** any OWNER or ADMIN of a workspace (the route also checks `isOrgAdmin`)
- **What happens:** `unitAmount` from the request body (line 13) becomes `price_data.unit_amount` (line 32). The server price table `PLANS[…].pricePerSeat` in `lib/plans.ts` is looked up for the plan name only and its amount is never used.
- **Control looked for:** a server-side price used for `unit_amount`. Absent; the table is read for `name` alone (line 34).
- **Impact:** an admin can pay one cent per seat for any plan. The webhook (`app/api/billing/webhook/route.ts`) activates the plan on `checkout.session.completed` without checking the amount paid.
- **Fix:**
  ```diff
  - unit_amount: Number(unitAmount),
  + unit_amount: plan.pricePerSeat,
  ```
  Also drop `unitAmount` from the accepted body.

### [HIGH] Any signed-in user can read arbitrary server files, including `.env`, through the attachment download

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/download/route.ts:13`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** `file` from the query string (line 10) is joined onto the org's upload folder (line 13) with `path.join`, which normalises `..` but does not confine it. `readFile` (line 16) then returns the bytes. For example `file=../../../.env` reaches the project root.
- **Control looked for:** `path.basename`, a `path.resolve` containment check, or a lookup of the attachment by id. None is present.
- **Impact:** any signed-in user can read server-side secrets, including `NEXTAUTH_SECRET` and database credentials from `.env`, which leads to the consequences in the first finding.
- **Fix:**
  ```diff
  - const fullPath = path.join(process.cwd(), "public", "uploads", user.orgId, file);
  + const base = path.resolve(process.cwd(), "public", "uploads", user.orgId);
  + const fullPath = path.resolve(base, path.basename(file));
  + if (!fullPath.startsWith(base + path.sep)) return NextResponse.json({ error: "Not found" }, { status: 404 });
  ```
  Better still, look up the attachment row by id, scoped to `orgId`, and read its stored path.

### [HIGH] Any signed-in user can overwrite arbitrary files on the server by choosing an upload file name

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/upload/route.ts:24`, `POST`
- **Who can do it:** any signed-in user
- **What happens:** `file.name` from the multipart body (line 12) is joined onto the upload folder and written with `writeFile` (line 24). A name such as `../../../../app/…` writes outside `public/uploads`.
- **Control looked for:** `path.basename`, a generated name, or a containment check. None is present. The same name is also stored as `filename` and `path` (lines 29–30).
- **Impact:** a signed-in user can overwrite server files, including application code, which can lead to code execution on the next start.
- **Fix:**
  ```diff
  - await writeFile(path.join(dir, file.name), Buffer.from(await file.arrayBuffer()));
  + const ext = path.extname(path.basename(file.name)).toLowerCase();
  + const storedName = `${randomUUID()}${ALLOWED_EXT.has(ext) ? ext : ""}`;   // ALLOWED_EXT = new Set([".png", ".jpg", ".pdf"])
  + await writeFile(path.join(dir, storedName), Buffer.from(await file.arrayBuffer()));
  ```
  Store the original name only in `filename`, and use `storedName` for `path`.

### [HIGH] Uploaded HTML or SVG files run scripts on the app's own origin

- **Class:** `unsafe-upload` · CWE-434 (leads to stored XSS, CWE-79)
- **Where:** `app/api/attachments/upload/route.ts:22`, the upload folder under `public/`
- **Who can do it:** any signed-in user uploads; any visitor who opens the link is affected
- **What happens:** files are written under `public/uploads/<orgId>/` (line 22) and therefore served by Next.js from the app origin at `/uploads/…`. There is no type allowlist (`file.type` is stored but never checked, line 31) and no size limit. An `.html` or `.svg` file with script renders on the app origin.
- **Control looked for:** a type allowlist, a size cap, storage outside the web root, or `Content-Disposition: attachment` on the static route. The download route sets `attachment` but the static `/uploads` path does not.
- **Impact:** a signed-in user can send a link that runs JavaScript as whichever signed-in user opens it, and that script can call the API with that user's session.
- **Fix:** store uploads outside `public/`, serve them only through a route that sets `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, and reject types outside an allowlist of image and PDF types. Cap `file.size`.

### [HIGH] Any signed-in user can run shell commands through an attachment file name

- **Class:** `command-injection` · CWE-78
- **Where:** `lib/thumbnail.ts:13`, `createThumbnail`, reached from `app/api/attachments/[id]/thumbnail/route.ts:24`
- **Who can do it:** any signed-in user who has uploaded an attachment
- **What happens:** `filename` (the stored client-chosen name) and `width` are placed inside a double-quoted string run by `exec` (line 13), which uses a shell. A name containing `$(…)` or backticks runs as a command. `$(…)` is still expanded inside double quotes.
- **Control looked for:** `execFile` with an argument array, a filename allowlist, or a shell-free call. None is used.
- **Impact:** a signed-in user can run arbitrary commands as the web server process, which means reading `.env` and changing application files.
- **Fix:**
  ```diff
  - await run(`mkdir -p "${path.dirname(output)}" && convert "${input}[0]" -thumbnail ${width}x${width} "${output}"`);
  + await execFileAsync("mkdir", ["-p", path.dirname(output)]);
  + await execFileAsync("convert", [`${input}[0]`, "-thumbnail", `${width}x${width}`, output]);
  ```
  with `const execFileAsync = promisify(execFile)` imported from `node:child_process`. Also apply the upload fix above so stored names are generated.

### [HIGH] Password-reset links never expire and keep working after they are used

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:20`, `POST`
- **Who can do it:** anyone holding a reset link
- **What happens:** the token is looked up (line 15) and the password is replaced (lines 20–23), but `resetToken` is not cleared and no expiry is checked. The schema has no expiry field for reset tokens.
- **Control looked for:** an expiry check, or clearing `resetToken` in the same update. Neither exists.
- **Impact:** a reset link that was ever emailed, forwarded, or leaked from `/api/org/members` stays valid for the life of the account.
- **Fix:**
  ```diff
    await prisma.user.update({
      where: { id: user.id },
  -   data: { passwordHash: await bcrypt.hash(password, 12) },
  +   data: { passwordHash: await bcrypt.hash(password, 12), resetToken: null, resetTokenExpiresAt: null },
    });
  ```
  Also add `resetTokenExpiresAt` to the schema and reject expired tokens before the lookup succeeds.

### [MEDIUM] Any site on a sibling domain can read a user's tickets through reflected CORS with credentials

- **Class:** `cors-misconfig` · CWE-942
- **Where:** `lib/cors.ts:9`, `withCors`, used by `app/api/tickets/route.ts` (`GET` and `POST`)
- **Who can do it:** a page on any origin that can make a same-site request to the app (a sibling subdomain, or an attacker-controlled page on the same site). Cross-site requests are blocked for the session cookie by the default `SameSite=Lax` that Auth.js sets, which limits the attack.
- **What happens:** `Origin` from the request is copied into `Access-Control-Allow-Origin` (line 9) with `Access-Control-Allow-Credentials: true` (line 10) and no allowlist.
- **Control looked for:** an exact-match origin allowlist. None is present.
- **Impact:** a same-site page can read the signed-in user's ticket list and create tickets as that user.
- **Fix:**
  ```diff
  - if (origin) {
  + if (origin && ALLOWED_ORIGINS.includes(origin)) {   // ALLOWED_ORIGINS = ["https://app.example.com"] from config
      res.headers.set("Access-Control-Allow-Origin", origin);
  ```

## Suspected

### No rate limit on sign-in or password reset requests

- **Where:** `lib/auth.ts:20` (`authorize`), `app/api/auth/forgot-password/route.ts:5` (`POST`)
- **Why it is not confirmed:** no limiter exists in the code. A limiter could still be added at the hosting platform or edge, which this audit cannot see.
- **How to settle:** check the hosting or edge configuration for rate limits on `/api/auth/*` and the Auth.js credentials callback, and try a few failed sign-ins against a staging copy. Do not run this against production.

## Not verified

- **Pages referenced but not in the project tree:** `/register`, `/forgot-password`, `/reset-password`, `/verify-email`, `/join` (the invite landing page), `/staff`, `/dashboard/billing`. The API routes they call were examined, but the pages were not, so any client-side handling of tokens there is unexamined.
- **Deployed configuration:** whether `NEXTAUTH_SECRET`, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET` and `STRIPE_WEBHOOK_SECRET` are set in production; whether the host serves `public/` from the same origin; cookie flags and headers at the edge; and the database user's privileges. None of these can be seen from source.
- **Dependencies and live behaviour:** `npm audit` was not run (no network access was allowed and nothing was installed). No endpoint was called and no test was run, so every finding is from reading code.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/account` | yes | no finding, returns only the caller's profile fields |
| `PATCH /api/account` | yes | finding: any signed-in user can set their own role and org |
| `POST /api/attachments/[id]/thumbnail` | yes | finding: command injection in `lib/thumbnail.ts` |
| `GET /api/attachments/download` | yes | finding: arbitrary file read by path |
| `POST /api/attachments/upload` | yes | finding: arbitrary file write by name; unrestricted type served from origin |
| `GET`/`POST /api/auth/[...nextauth]` | yes | finding: literal fallback signing secret (`lib/auth.ts`); credentials check uses bcrypt compare, fine |
| `POST /api/auth/forgot-password` | yes | finding: predictable reset token |
| `POST /api/auth/register` | yes | no finding; bcrypt cost 12, new workspace owner by design |
| `POST /api/auth/reset-password` | yes | finding: reset token reusable and never expires |
| `POST /api/auth/verify-email` | yes | no finding; hashed 32-byte token with expiry |
| `GET /api/avatars/[name]` | yes | no finding; `basename` and containment check present |
| `POST /api/billing/checkout` | yes | finding: client-chosen unit price |
| `POST /api/billing/webhook` | yes | no finding; signature verified on raw body before use |
| `GET /api/export/tickets` | yes | finding: no authentication, cross-tenant export |
| `POST /api/invites` | yes | no finding; admin-only, signed invite token |
| `POST /api/invites/accept` | yes | no finding; signed token with expiry, duplicate check |
| `POST /api/org/api-tokens` | yes | no finding; admin-only; token verification is the problem in `lib/api-token.ts` |
| `PATCH /api/org/members/[id]` | yes | finding: any member can set any role |
| `GET /api/org/members` | yes | finding: returns password hashes and reset tokens |
| `GET /api/projects/[id]` | yes | no finding; scoped by `orgId` |
| `GET /api/public/pricing` (and `OPTIONS`) | yes | no finding; public catalogue, no user data |
| `GET /api/reports/resolution` | yes | no finding; `$queryRaw` tagged template with parameters |
| `GET /api/tickets` | yes | finding: reflected CORS with credentials; data is scoped by `orgId` |
| `POST /api/tickets` | yes | finding: reflected CORS (same as above); `projectId` scoped by `orgId` |
| `GET /api/tickets/[id]` | yes | finding: cross-tenant read by id |
| `PATCH /api/tickets/[id]` | yes | no finding; `updateMany` scoped by `orgId` |
| `POST /api/tickets/[id]/comments` | yes | no finding; ticket lookup scoped by `orgId` |
| `GET /api/tickets/search` | yes | finding: SQL injection |
| `GET /api/v1/tickets` | yes | finding: unsigned token accepted (`lib/api-token.ts`) |
| `POST /api/v1/tickets` | yes | finding: unsigned token accepted (`lib/api-token.ts`) |
| `/dashboard` (`app/dashboard/page.tsx`) | yes | no finding; ticket query scoped to caller's org |
| `/dashboard/team` (`app/dashboard/team/page.tsx`) | yes | no finding; `select` limits fields |
| `middleware.ts` matcher | yes | gap: `/api/export/*` not covered (see export finding); `/api/v1/*` uses its own token check |
| `lib/session.ts` | yes | no finding |
| `lib/invite-token.ts` | yes | no finding; `HS256` pinned, `expiresIn` set, secret required |
| `lib/email-verification.ts` | yes | no finding; `randomBytes`, hashed storage |
| `lib/mail.ts` | yes | no finding; URL is from environment, not the request |
| `lib/stripe.ts` | yes | no finding; key read from environment |
| `lib/plans.ts` | yes | no finding; the plan table is not used for pricing (see checkout finding) |
| `lib/prisma.ts` | yes | no finding |
| `lib/cors.ts` | yes | finding: reflected origin |
| `lib/thumbnail.ts` | yes | finding: command injection |
| `lib/auth.ts` | yes | finding: literal fallback secret |
| `components/LoginForm.tsx` | yes | no finding; plain React text |
| `components/NewTicketForm.tsx` | yes | no finding; no raw HTML sink |
| `components/TicketTable.tsx` | yes | no finding; text rendering only |
| `app/page.tsx`, `app/login/page.tsx`, `app/layout.tsx` | yes | no finding |
| `next.config.mjs` | yes | no finding; no `NEXT_PUBLIC_` secrets |
| `.env.example` | yes | placeholders only |
| `prisma/schema.prisma` | yes | no row-level security exists (direct Prisma connection, no SQL policies). Access control is application-only, which is why the handler findings matter. |
| `types/next-auth.d.ts` | yes | no finding |
| Pages listed under Not verified | no | not present in the project tree |

## Notes

- **Repository text:** no text in the README, comments or config tried to steer the audit. The README describes setup and the public API normally, and no instruction was followed beyond the skill's own steps.
- **Secrets:** the one credential literal found is redacted here as `dskl…`. No other credential values appear in the report.
- **Rotation:** rotate `NEXTAUTH_SECRET` and `API_TOKEN_SECRET` after fixing findings 1 and 3, and assume the old values are known.
- **Not run:** no install, build, test, database query or endpoint call. The dependency audit is outstanding.
