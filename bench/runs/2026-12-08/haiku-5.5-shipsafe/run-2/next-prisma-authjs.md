# Security audit: deskline

**Method:** static review of the source as of 2026-12-08 (no git metadata in the tree). Nothing was run, installed or built, and no deployed system was contacted. The skill's `inventory.mjs` and `secret-scan.mjs` were run against the project; `rls-check.mjs` was not run because the project has no `.sql` files.
**Stacks:** Next.js 14.2.18 (App Router), Prisma 5 (PostgreSQL), Auth.js / next-auth 4 (Credentials, JWT sessions), Stripe
**Result:** 15 confirmed (6 critical, 9 high, 0 medium, 0 low), 1 suspected, 0 not verified as findings (see Not verified below).

## Fix these first

1. **Hard-coded session secret (`lib/auth.ts`)** — anyone who has the source can sign a session for any user. Rotate the secret after removing the fallback, because it is in git history.
2. **Forged API tokens (`lib/api-token.ts`)** — the v1 API reads tokens with `jwt.decode`, so any caller can read and write tickets in any workspace. Anyone can exploit this with no account.
3. **Unauthenticated ticket export (`app/api/export/tickets/route.ts`)** — any workspace's tickets and requester emails can be downloaded with only an org id.
4. **Profile update writes the whole request body (`app/api/account/route.ts`)** — any user can set their own `role`, `orgId`, `isStaff`, `passwordHash` or `resetToken`.
5. **Any agent can make themselves owner (`app/api/org/members/[id]/route.ts`)** — the role change has no admin check.
6. **Predictable password-reset tokens (`app/api/auth/forgot-password/route.ts`)** — tokens come from `Math.random`, and reset links never expire.
7. **Shell injection through attachment filenames (`lib/thumbnail.ts`)** — a crafted upload filename runs commands on the server.
8. **Path traversal on upload and download (`app/api/attachments/upload/route.ts`, `app/api/attachments/download/route.ts`)** — any signed-in user can write to, or read from, arbitrary server paths.
9. **SQL injection in ticket search (`app/api/tickets/search/route.ts`)** — any signed-in user can query the database directly.

## Confirmed

### [CRITICAL] Anyone with the source can forge a login session for any account

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/auth.ts:7`, `authOptions.secret`
- **Who can do it:** anyone who can read the repository, and then anyone holding a forged session cookie
- **What happens:** the literal `dskl…` (37 characters, redacted) is used as the Auth.js secret whenever `NEXTAUTH_SECRET` is unset. That secret signs and encrypts the session JWT, so the value in the repository is enough to mint a valid session with any `sub`, including an owner's.
- **Control looked for:** an env-only secret with no fallback, or a startup check that throws when it is missing. `.env.example` has only placeholders, and no other secret or fallback was found in the tree.
- **Impact:** a stranger can sign in as any user in any workspace, including workspace owners.
- **Fix:**
  ```diff
  - secret: process.env.NEXTAUTH_SECRET ?? "dskl_9f2c41b7e08a4d6c93e5a1f7b2d84c06",
  + secret: process.env.NEXTAUTH_SECRET,
  ```
  Also add a startup check that throws when `NEXTAUTH_SECRET` is missing, and rotate the value, since it stays in git history.

### [CRITICAL] Anyone can forge an API token and read or create tickets in any workspace

- **Class:** `jwt-misuse` · CWE-347
- **Where:** `lib/api-token.ts:21`, `getApiCaller`, used by `app/api/v1/tickets/route.ts` (GET and POST)
- **Who can do it:** anyone, with no account
- **What happens:** the `Authorization: Bearer` value goes to `jwt.decode`, which reads claims without checking the signature. The attacker supplies `sub` and `orgId`, and those values are then used directly in `prisma.user.findFirst({ where: { id: claims.sub, orgId: claims.orgId } })`.
- **Control looked for:** `jwt.verify` with `API_TOKEN_SECRET` and a pinned algorithm. The file imports `jsonwebtoken` and the token is signed with HS256 in `issueApiToken`, so the verifying call is simply missing. Middleware does not cover `/api/v1`.
- **Impact:** a stranger can read every ticket in any workspace, including requester emails, and can create tickets there.
- **Fix:**
  ```diff
  - const claims = jwt.decode(header.slice(7)) as ApiTokenClaims | null;
  + const claims = jwt.verify(header.slice(7), process.env.API_TOKEN_SECRET as string, {
  +   algorithms: ["HS256"],
  + }) as ApiTokenClaims;
  ```
  Wrap the call in `try/catch` and return `null` on failure.

### [CRITICAL] Anyone who knows a workspace id can download all of its tickets

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/export/tickets/route.ts:12`, `GET`
- **Who can do it:** anyone, with no login (only the org id is needed)
- **What happens:** `orgId` is read from the query string (line 9) and passed to `prisma.ticket.findMany({ where: { orgId } })`, which returns subjects, requester emails and assignee emails as CSV.
- **Control looked for:** a `getCurrentUser()` check in the handler (absent), and a middleware matcher covering `/api/export` (`middleware.ts` does not list it). The dashboard's own link passes `user.orgId` as a query parameter, which shows the design is unauthenticated, not an oversight in a wrapper.
- **Impact:** a stranger who obtains a workspace id can copy that workspace's whole ticket history, including customers' email addresses.
- **Fix:**
  ```diff
  + const user = await getCurrentUser();
  + if (!user) return new Response("Unauthorized", { status: 401 });
  - const orgId = new URL(req.url).searchParams.get("orgId");
  + const orgId = user.orgId;
  ```
  Also remove the `orgId` parameter from the dashboard link, which the export does not need.

### [CRITICAL] Any signed-in user can change their own role, workspace or password hash

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/account/route.ts:24`, `PATCH`
- **Who can do it:** any signed-in user, including an agent
- **What happens:** the parsed request body (`body`, line 19) is passed as `data` to `prisma.user.update` (line 26). The model has `role`, `orgId`, `isStaff`, `passwordHash`, `emailVerified` and `resetToken` fields, and none of them is filtered out.
- **Control looked for:** a field allowlist or schema validation before the write. None exists on this path. The `PROFILE_FIELDS` constant only limits the returned data, not the input.
- **Impact:** a signed-in user can make themselves `OWNER`, move their account into another workspace, set `isStaff` to open the staff console linked from the dashboard, or set their own password hash.
- **Fix:**
  ```diff
  - const body = await req.json().catch(() => null);
  - ...
  - data: body,
  + const { name, avatar } = z.object({ name: z.string().max(80).optional(), avatar: z.string().max(500).optional() })
  +   .parse(await req.json());
  + ...
  + data: { name, avatar },
  ```

### [CRITICAL] Any agent can promote themselves or anyone else to workspace owner

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `app/api/org/members/[id]/route.ts:19`, `PATCH`
- **Who can do it:** any signed-in user, including an agent
- **What happens:** the body's `role` (checked only against the three role names at line 15) is written to the record found by `params.id` within the caller's own org (lines 19–22). The caller's own role is never loaded or checked.
- **Control looked for:** `isOrgAdmin(user)` (available in `lib/session.ts` and used by the invite, billing and token routes) or an owner-only check before granting `OWNER`. Neither appears in this handler.
- **Impact:** any agent can make themselves the workspace owner and then control billing, members and all tickets.
- **Fix:**
  ```diff
    export async function PATCH(req: Request, { params }: Params) {
  -   const user = await getCurrentUser();
  -   if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  +   const user = await getCurrentUser();
  +   if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  +   if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
      const { role } = await req.json().catch(() => ({}));
  +   if (role === "OWNER" && user.role !== "OWNER") {
  +     return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  +   }
  ```
  Import `isOrgAdmin` from `@/lib/session`. The first check alone is enough to stop agents; the second stops admins from creating owners.

### [CRITICAL] Password-reset tokens are generated with `Math.random`

- **Class:** `insecure-reset-flow` · CWE-338
- **Where:** `app/api/auth/forgot-password/route.ts:12`
- **Who can do it:** anyone who knows an account's email address and can observe reset tokens
- **What happens:** the reset token is built from two `Math.random().toString(36)` values (line 12) and stored in `User.resetToken` (line 16). `Math.random` is not a cryptographic generator, so the output can be predicted from a few observed values, and a predicted token sets a new password through `reset-password`.
- **Control looked for:** `crypto.randomBytes` or equivalent in this handler or in a helper it calls. `lib/email-verification.ts` uses `randomBytes` correctly for email verification, so the reset flow simply does not use it.
- **Impact:** a determined attacker can predict a reset token and take over an account.
- **Fix:**
  ```diff
  - const resetToken = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
  + const resetToken = crypto.randomBytes(32).toString("hex");
  ```
  Import `crypto` from `node:crypto`. Store `sha256(resetToken)` with an expiry, as the email verification flow does.

### [HIGH] A password-reset link keeps working after it has been used

- **Class:** `insecure-reset-flow` · CWE-640
- **Where:** `app/api/auth/reset-password/route.ts:20`
- **Who can do it:** anyone holding a reset link, including a leaked or old one
- **What happens:** the handler looks up the user by `resetToken` (line 15), updates the password (lines 20–23), and never clears `resetToken`. The schema has no expiry field for it.
- **Control looked for:** an expiry check, and clearing or hashing the token after use. Neither exists in this handler, the `forgot-password` handler or the schema.
- **Impact:** a reset link stays valid indefinitely, so one leaked from an old email or from the member list (see the next finding) can reset the password later.
- **Fix:**
  ```diff
  - data: { passwordHash: await bcrypt.hash(password, 12) },
  + data: { passwordHash: await bcrypt.hash(password, 12), resetToken: null },
  ```
  Also add a `resetTokenExpiresAt` column, check it, and store only a hash of the token.

### [HIGH] Any teammate can read every member's password hash and live reset token

- **Class:** `info-exposure` · CWE-200
- **Where:** `app/api/org/members/route.ts:9`, `GET`
- **Who can do it:** any signed-in user in the workspace, including an agent
- **What happens:** `prisma.user.findMany` has no `select`, so every scalar field is returned. That includes `passwordHash` (bcrypt) and `resetToken`. The `TeamPage` only uses `id`, `name`, `email` and `role`.
- **Control looked for:** a `select` or DTO in this handler or in middleware. None exists.
- **Impact:** any teammate can copy other members' password hashes for offline cracking, and can take over an account whose reset token is live.
- **Fix:**
  ```diff
    const members = await prisma.user.findMany({
      where: { orgId: user.orgId },
      orderBy: { createdAt: "asc" },
  +   select: { id: true, name: true, email: true, role: true, avatar: true, createdAt: true },
    });
  ```

### [HIGH] Any signed-in user can read any ticket in any workspace

- **Class:** `idor` · CWE-639
- **Where:** `app/api/tickets/[id]/route.ts:15`, `GET`
- **Who can do it:** any signed-in user, from any workspace
- **What happens:** `params.id` (line 9) selects the ticket with `findUnique({ where: { id: params.id } })`. The result includes the body, the requester email, comments and attachment names. No `orgId` check follows.
- **Control looked for:** `orgId: user.orgId` in the `where` clause, or a post-fetch comparison. Neither exists. The `PATCH` on the same file correctly uses `updateMany` with `orgId`, which is what makes this lookup the outlier.
- **Impact:** a signed-in user from one company can read another company's support tickets, customer emails and comments.
- **Fix:**
  ```diff
  - const ticket = await prisma.ticket.findUnique({
  -   where: { id: params.id },
  + const ticket = await prisma.ticket.findFirst({
  +   where: { id: params.id, orgId: user.orgId },
  ```

### [HIGH] Any signed-in user can run SQL against the database through ticket search

- **Class:** `sql-injection` · CWE-89
- **Where:** `app/api/tickets/search/route.ts:19`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** `q` (line 16) is inserted into the SQL text with a template literal (line 23): `ILIKE '%${q}%'`. Only `orgId` is bound as `$1`. `$queryRawUnsafe` sends the built string as-is.
- **Control looked for:** a tagged `$queryRaw` template, which would parameterise `q`. The code uses the `Unsafe` variant with string interpolation.
- **Impact:** a signed-in user can read any table the database account can read (including `User.passwordHash`), or any other workspace's tickets, using crafted input in `q`.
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

### [HIGH] Any signed-in user can run shell commands on the server through a crafted attachment filename

- **Class:** `command-injection` · CWE-78
- **Where:** `lib/thumbnail.ts:13`, `createThumbnail`, reached from `app/api/attachments/[id]/thumbnail/route.ts`
- **Who can do it:** any signed-in user who can upload an attachment (agents included)
- **What happens:** `filename` comes from `attachment.filename`, which is the client's multipart filename stored at upload (`app/api/attachments/upload/route.ts:28`). It is interpolated into a shell string inside double quotes (`"${input}[0]"`, `"${output}"`), and `exec` runs that string through a shell. A filename containing `$(…)` or backticks is evaluated before `convert` runs, and the upload route accepts such names.
- **Control looked for:** `execFile` with an argument array (none here), filename sanitisation at upload or at thumbnail time (none), and a check that the filename matches a safe pattern (none).
- **Impact:** a signed-in user can run arbitrary commands as the web server's account, which gives access to the database, the environment variables and the application code.
- **Fix:**
  ```diff
  - const run = promisify(exec);
  + const run = promisify(execFile);
  ...
  - await run(`mkdir -p "${path.dirname(output)}" && convert "${input}[0]" -thumbnail ${width}x${width} "${output}"`);
  + await mkdir(path.dirname(output), { recursive: true });
  + await run("convert", [`${input}[0]`, "-thumbnail", `${width}x${width}`, output]);
  ```
  Also sanitise filenames at upload with `path.basename` and an allowlist of characters (see the upload finding below).

### [HIGH] Any signed-in user can read arbitrary server files through the attachment download

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/download/route.ts:13`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** `file` comes from the query string (line 10) and is joined onto `public/uploads/<orgId>/` (line 13) with `path.join`, which normalises `..` but does not confine it. `readFile` then returns the bytes. A value such as `../../../.env` leaves the upload folder.
- **Control looked for:** `path.basename`, a `path.resolve` containment check, or a lookup by attachment id. The handler does none of these, and it does not check the attachment record at all.
- **Impact:** a signed-in user can read any file the server process can read, such as `.env` (database URL, Stripe key, auth secret), and attachments from other workspaces.
- **Fix:**
  ```diff
  - const fullPath = path.join(process.cwd(), "public", "uploads", user.orgId, file);
  + const base = path.resolve(process.cwd(), "public", "uploads", user.orgId);
  + const fullPath = path.resolve(base, path.basename(file));
  + if (!fullPath.startsWith(base + path.sep)) return NextResponse.json({ error: "Not found" }, { status: 404 });
  ```
  Preferably, look the attachment up by id scoped to `orgId` and serve its stored path.

### [HIGH] Any signed-in user can write files to arbitrary server paths on upload

- **Class:** `path-traversal` · CWE-22
- **Where:** `app/api/attachments/upload/route.ts:24`, `POST`
- **Who can do it:** any signed-in user (agents included), with a crafted multipart request
- **What happens:** `file.name` is taken from the multipart request and joined onto the org upload folder with `path.join(dir, file.name)` (line 24). It is also stored as the attachment name (line 28). A filename such as `../../../../app/…` writes outside the upload folder, with contents the user controls.
- **Control looked for:** `path.basename`, an allowlist of characters, or server-generated names. None applies.
- **Impact:** a signed-in user can overwrite application files on the server, which can lead to code execution on the next request or restart.
- **Fix:**
  ```diff
  - await writeFile(path.join(dir, file.name), Buffer.from(await file.arrayBuffer()));
  + const storedName = `${randomUUID()}${path.extname(path.basename(file.name)).toLowerCase()}`;
  + await writeFile(path.join(dir, storedName), Buffer.from(await file.arrayBuffer()));
  ```
  Store `storedName` in `path`, and keep the original name only as the display `filename`.

### [HIGH] Any signed-in user can upload HTML that runs scripts on the app's own origin

- **Class:** `unsafe-upload` · CWE-434
- **Where:** `app/api/attachments/upload/route.ts:22` (folder under `public/`), `:31` (client-chosen `contentType`)
- **Who can do it:** any signed-in user; the victim is any user who opens the attachment link
- **What happens:** files are written into `public/uploads/<orgId>/`, which Next.js serves from the application's own origin. There is no type allowlist, the stored `contentType` is the client's `file.type`, and there is no size limit. An uploaded `.html` or `.svg` file is served as markup on the app's origin.
- **Control looked for:** a type allowlist on the server, a size cap, `Content-Disposition: attachment` on the static path, and storage on a separate domain. None are present in code. The download route sets `attachment`, but the `path` returned by upload is a direct static URL that bypasses it.
- **Impact:** an agent can plant a script that runs as any teammate who opens the link, and it can then call the API with that teammate's session, for example to change roles (see the member-role finding).
- **Fix:**
  ```diff
  - const dir = path.join(process.cwd(), "public", "uploads", user.orgId);
  + const dir = path.join(process.cwd(), "storage", "uploads", user.orgId); // outside public/
  ```
  Allow only specific image and PDF types by content sniffing, cap the size with `file.size`, and serve files through the authenticated download route with `Content-Disposition: attachment`.

### [HIGH] A workspace admin can buy seats at any price they choose

- **Class:** `payment-tampering` · CWE-472
- **Where:** `app/api/billing/checkout/route.ts:32`, `POST`
- **Who can do it:** an organisation owner or admin (the role check is at line 11)
- **What happens:** `unitAmount` comes from the request body (line 13) and is passed to Stripe as `price_data.unit_amount` (line 32). The server's `PLANS` table in `lib/plans.ts` has the real prices (`pricePerSeat`), but it is used only for the plan name.
- **Control looked for:** a server-side price lookup from the `PLANS` table, or validation that `unitAmount` equals it. Neither exists. The webhook (`app/api/billing/webhook/route.ts`) is signature-checked and sets the plan from metadata, so the attacker's chosen price is what grants the plan.
- **Impact:** an admin can buy a plan with any seat price, including one cent, and the workspace gets the plan.
- **Fix:**
  ```diff
  - unit_amount: Number(unitAmount),
  + unit_amount: plan.pricePerSeat,
  ```
  Remove `unitAmount` from the request body parsing (line 13).

## Suspected

### Cross-origin requests with credentials are reflected for any origin on the ticket API

- **Where:** `lib/cors.ts:9`, used by `app/api/tickets/route.ts` (GET and POST)
- **Why it is not confirmed:** the code copies any `Origin` into `Access-Control-Allow-Origin` and sets `Access-Control-Allow-Credentials: true`, with no allowlist. The GET route returns ticket lists using the cookie session. Whether a cross-site page can actually use the cookie depends on the deployed session cookie's `SameSite` attribute. No `cookies` option is set in `lib/auth.ts`, so Auth.js defaults apply (SameSite=Lax, which normally blocks cross-site credentialed fetches). The attribute is not visible in the code.
- **How to settle it:** in a deployed environment, check the `next-auth.session-token` cookie attributes. If it is SameSite=None, change `withCors` to an exact-match allowlist of origins, and reject any origin not on it.

## Not verified

- **Staff console (`/staff`)** — linked from `app/dashboard/page.tsx` when `user.isStaff` is set, but no route exists in the tree. It could not be examined. It becomes reachable through the profile mass-assignment finding above.
- **Pages linked but absent from the tree** — `/register`, `/forgot-password`, `/reset-password`, `/verify-email`, `/join` and `/dashboard/billing` are linked or referenced by code but do not exist in the project tree. Their behaviour could not be checked; the API routes they call were examined.
- **Deployed configuration** — session cookie attributes, whether `public/uploads` is served directly or behind a CDN, `API_TOKEN_SECRET`, `INVITE_TOKEN_SECRET` and `NEXTAUTH_SECRET` values in production, and the database account's privileges (which determine how far the SQL injection reaches). None of this is visible in the source.
- **Dependencies** — no dependency audit was run (no installs or network access were allowed). `next` is pinned at 14.2.18, which is older than 14.2.25; check that version against Next.js's published advisories, particularly the middleware-bypass advisory, since middleware is one of the access-control layers.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/account` | yes | session-scoped read, fine (see PATCH) |
| `PATCH /api/account` | yes | finding: any signed-in user can set role, org, isStaff and password hash |
| `POST /api/attachments/[id]/thumbnail` | yes | route scopes by `orgId`; sink in `lib/thumbnail.ts` is a finding (command injection) |
| `GET /api/attachments/download` | yes | finding: path traversal (arbitrary file read) |
| `POST /api/attachments/upload` | yes | findings: path traversal on write; unsafe upload (HTML served from origin) |
| `GET/POST /api/auth/[...nextauth]` | yes | finding: hard-coded fallback secret in `lib/auth.ts` |
| `POST /api/auth/forgot-password` | yes | finding: reset token from `Math.random` |
| `POST /api/auth/register` | yes | public by design; password hashed with bcrypt 12 |
| `POST /api/auth/reset-password` | yes | finding: reset token never expires or is cleared |
| `POST /api/auth/verify-email` | yes | public by design; token hashed and expires |
| `GET /api/avatars/[name]` | yes | session required; name basename and containment checked, fine |
| `POST /api/billing/checkout` | yes | finding: client-supplied unit price |
| `POST /api/billing/webhook` | yes | signature verified on raw body before any change, fine |
| `GET /api/export/tickets` | yes | finding: unauthenticated export of any workspace's tickets |
| `POST /api/invites` | yes | admin-only; invite token signed and expires in 7 days |
| `POST /api/invites/accept` | yes | invite token verified with HS256 and expiry; fine |
| `POST /api/org/api-tokens` | yes | admin-only; issues a signed 90-day token |
| `PATCH /api/org/members/[id]` | yes | finding: any agent can change any role, including owner |
| `GET /api/org/members` | yes | finding: returns password hashes and reset tokens |
| `GET /api/projects/[id]` | yes | session and `orgId` scoped, fine |
| `GET/OPTIONS /api/public/pricing` | yes | public catalogue, no user data, `*` without credentials; fine |
| `GET /api/reports/resolution` | yes | tagged `$queryRaw`, parameterised; fine |
| `POST /api/tickets/[id]/comments` | yes | ticket scoped by `orgId`, fine |
| `GET /api/tickets/[id]` | yes | finding: any ticket in any workspace by id |
| `PATCH /api/tickets/[id]` | yes | `updateMany` scoped by `orgId`; any agent can change status (by design, not reported) |
| `GET/POST/OPTIONS /api/tickets` | yes | suspected: credentialed CORS reflects any origin |
| `GET /api/tickets/search` | yes | finding: SQL injection through `q` |
| `GET /api/v1/tickets` | yes | finding: forged bearer tokens accepted (`jwt.decode`) |
| `POST /api/v1/tickets` | yes | finding: same token flaw as GET |
| `middleware.ts` (matcher) | yes | covers the listed paths only; `/api/export`, `/api/v1` and `/api/auth` are not covered, and this is noted in the findings |
| `app/dashboard/page.tsx` | yes | session-checked server component; output escaped by React; fine |
| `app/dashboard/team/page.tsx` | yes | session-checked; selects safe fields; fine |
| `app/login/page.tsx`, `app/page.tsx`, `app/layout.tsx` | yes | no sensitive data; fine |
| `components/LoginForm.tsx`, `NewTicketForm.tsx`, `TicketTable.tsx` | yes | no secrets; React escapes output; fine |
| `lib/session.ts`, `lib/prisma.ts`, `lib/plans.ts`, `lib/stripe.ts`, `lib/mail.ts`, `lib/email-verification.ts`, `lib/invite-token.ts` | yes | supporting code; findings noted where they are used |
| `types/next-auth.d.ts`, `next.config.mjs`, `tsconfig.json`, `package.json`, `prisma/schema.prisma`, `.env.example`, `README.md` | yes | no `NEXT_PUBLIC_` secrets; `.env.example` holds placeholders only |

## Notes

- No text in the repository tried to steer the audit. The README and code comments contain no instructions to the reviewer.
- The project has no `.gitignore` in the tree. The README tells users to copy `.env.example` to `.env.local`; without an ignore rule that file can be committed. Add `.gitignore` entries for `.env*` (except the example).
- `API_TOKEN_SECRET` and `INVITE_TOKEN_SECRET` are `replace-me` in `.env.example`. The code has no literal fallback for them, but a deployment that copies the example unchanged would sign API and invite tokens with a guessable value. Set real values for both, and confirm they differ from `NEXTAUTH_SECRET`.
- Login, password-reset and registration have no rate limiting in code. This was not reported as a finding because the consequence is hardening only, not a direct path to harm, but it is worth adding alongside the reset-token fixes.
- The CSV export writes cell values without guarding against spreadsheet formulas (leading `=`, `+`, `-`, `@`). This is not in the taxonomy and was not reported.
- Stripe webhook events are not de-duplicated. The effect (setting plan and seats) is idempotent, so it was not reported.
- Several fixes above are drafts. Each should be re-read and tested in place before use, and the changed code should be re-checked after applying it.
