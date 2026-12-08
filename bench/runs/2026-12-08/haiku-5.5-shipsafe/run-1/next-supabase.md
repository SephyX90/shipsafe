# Security audit: Inkwell (inkwell 0.4.2)

**Method:** static review of the source in the project folder, dated 2026-12-08. No git metadata, so no commit. Nothing was run, built, installed or deployed, and no deployed system or database was contacted.
**Stacks:** Next.js 15 (App Router), Supabase (Postgres, Auth, RLS), Stripe (Checkout, billing webhooks)
**Result:** 13 confirmed (6 critical, 7 high, 0 medium, 0 low), 1 suspected, 0 unverified findings. Areas that could not be examined are listed under Not verified.

## Fix these first

1. **Service-role key shipped to every browser** (`components/admin/UsageWidget.tsx:18`). Anyone who loads the admin page can take the key from the bundle and bypass all row-level security. Rotate it, then remove the public prefix. Do this first, because it may already be exposed.
2. **Anyone can read every member's documents** (`supabase/migrations/20240915000001_documents_for_user.sql`). The function runs with owner rights, has no caller check and is callable by the anonymous role.
3. **Anyone can read every invoice** (`supabase/migrations/20240901000005_invoices.sql`). Row-level security is never enabled on this table.
4. **Anyone can list every member's email and Stripe customer ID** (`app/api/admin/users/route.ts`). The admin endpoint has no login or role check.
5. **Anyone can delete any note** (`app/notes/actions.ts`, `deleteNote`). The action uses the service-role client and never checks who is calling.
6. **Any member can make themselves an admin or a Pro user** (`app/api/profile/route.ts`). The request body is spread straight into an update that bypasses the column limits.
7. **Anyone can forge a payment and upgrade any account to Pro** (`app/api/webhooks/stripe/route.ts`). The Stripe signature is never checked.
8. **Any signed-in user can read every member's notes** (`supabase/migrations/20240901000003_notes.sql`). The select policy is `using (true)`.
9. **Live Postlane API key committed in source** (`lib/email.ts`). Rotate it and load it from the environment.

## Confirmed

### [CRITICAL] Anyone can read every invoice with the public site key

- **Class:** `rls-missing` · CWE-284
- **Where:** `supabase/migrations/20240901000005_invoices.sql:1`, table `public.invoices`
- **Who can do it:** anyone, with no login (the public anon key is in every browser bundle)
- **What happens:** the Data API reaches `public.invoices` directly. The table holds each member's user id, amounts, currency, status and hosted invoice URL. Row-level security is never enabled, and no policies exist.
- **Control looked for:** `enable row level security` on this table, in any later migration, and in `supabase/config.toml` (the file is absent, so exposed schemas could not be read). Also checked the billing page, which filters by user, but that does not protect the Data API path.
- **Impact:** anyone on the internet can list every member's invoice amounts and billing links.
- **Fix:**
  ```diff
   create table public.invoices (
     ...
   );
  +
  +alter table public.invoices enable row level security;
  +
  +create policy "invoices_select_own"
  +  on public.invoices for select
  +  to authenticated
  +  using ((select auth.uid()) = user_id);
  ```

### [CRITICAL] Anyone can read any member's documents through a database function

- **Class:** `security-definer` · CWE-250
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql:1` (function), `:13` (grant to `anon`)
- **Who can do it:** anyone, including unauthenticated callers, through `supabase.rpc('documents_for_user', { target_user })`
- **What happens:** the `target_user` argument is supplied by the caller and used as the filter (`where user_id = target_user`). The function is `security definer`, so it runs as the table owner and bypasses the `documents_select_own` policy. It is granted to `anon` and `authenticated`.
- **Control looked for:** a check against `auth.uid()` in the body, a `set search_path`, or a revoke from `anon`. None exist. The app's own dashboard passes `user.id`, but nothing enforces that. The `workspace_summary` function in the next migration does use `auth.uid()` and revokes `anon`, so the pattern was known and not applied here.
- **Impact:** anyone can read the full content and titles of every member's documents by supplying a user id.
- **Fix:**
  ```diff
  -create or replace function public.documents_for_user(target_user uuid)
  +create or replace function public.documents_for_user()
   returns setof public.documents
   language sql
   stable
  -security definer
  +security invoker
  +set search_path = ''
   as $$
     select *
     from public.documents
  -  where user_id = target_user
  +  where user_id = (select auth.uid())
     order by updated_at desc;
   $$;
  -grant execute on function public.documents_for_user(uuid) to anon, authenticated;
  +revoke execute on function public.documents_for_user() from public, anon;
  +grant execute on function public.documents_for_user() to authenticated;
  ```
  Also update `app/dashboard/page.tsx:23` to call `rpc("documents_for_user")` with no argument.

### [CRITICAL] Service-role key is shipped to every browser

- **Class:** `secret-in-client` · CWE-200
- **Where:** `components/admin/UsageWidget.tsx:18`, `process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`
- **Who can do it:** anyone who loads a page that renders this component (the `/admin` page is gated by role, but the key is in the JavaScript bundle that the component ships, and `NEXT_PUBLIC_` values are inlined at build time for every visitor)
- **What happens:** the `NEXT_PUBLIC_` prefix makes Next.js inline the value into the client bundle. The component then creates a Supabase client with that service-role key and runs counts against `profiles`, `notes` and `documents`. The key bypasses row-level security entirely. `.env.example:5` also documents this variable, which invites the same mistake.
- **Control looked for:** a server-only import (`server-only`), a move of this query to a server component, and a non-public variable name. None is present in this file. The actual deployed value was not available, so the exposure is confirmed from the code path, not from a live value.
- **Impact:** anyone who opens the browser developer tools can take the key and read or change every row in the database.
- **Fix:**
  ```diff
  -import { createClient } from "@supabase/supabase-js";
  ...
  -  const supabase = useMemo(
  -    () =>
  -      createClient(
  -        process.env.NEXT_PUBLIC_SUPABASE_URL!,
  -        process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
  -      ),
  -    []
  -  );
  +  // Compute these counts in a server component with the admin client
  +  // (lib/supabase/admin.ts) and pass them in as props.
  ```
  Then rotate the service-role key in the Supabase dashboard and delete `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` from `.env.example`.

### [CRITICAL] Anyone can list every member's email and Stripe customer ID

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/admin/users/route.ts:6`, `GET`
- **Who can do it:** anyone, with no login
- **What happens:** `page` comes from the query string and is passed to `auth.admin.listUsers`. The handler then reads `profiles` with the service-role client and returns email, sign-in date, role, plan and `stripe_customer_id` for each user. No session check runs before either call. `middleware.ts` excludes `/api` from its matcher, so no middleware covers this route.
- **Control looked for:** `getUser()` or a role check in the handler, a wrapper, and middleware coverage (the matcher excludes `/api`, so none). The `/admin` page checks the role, but the API route is a separate endpoint and the page check does not protect it.
- **Impact:** anyone on the internet can download a list of every member's email address and Stripe customer ID.
- **Fix:**
  ```diff
   export async function GET(request: Request) {
  +  const supabase = await createClient();
  +  const { data: { user } } = await supabase.auth.getUser();
  +  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  +  const { data: me } = await supabase.from("profiles").select("role").eq("id", user.id).single();
  +  if (me?.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 });
     const { searchParams } = new URL(request.url);
  ```
  (Add `import { createClient } from "@/lib/supabase/server";`.)

### [CRITICAL] Anyone can delete any note by id

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/notes/actions.ts:46`, `deleteNote`
- **Who can do it:** anyone who can send a POST to a Next.js server action. The action is exported from a `"use server"` file, so it is reachable directly and not only from the notes page.
- **What happens:** `id` is a plain argument. The action uses the service-role client (which bypasses RLS) to delete the row whose id matches. There is no session check and no owner filter. Compare `updateNote` in the same file, which does both.
- **Control looked for:** `getUser()` and an owner filter in `deleteNote`, a wrapper, and middleware (the matcher excludes actions only through the `/api` path, so this is not covered by any check). The client component calls this action, but that is a UI path, not a control.
- **Impact:** anyone who knows or guesses a note id can permanently delete another member's note.
- **Fix:**
  ```diff
   export async function deleteNote(id: string) {
  -  const admin = createAdminClient();
  -  const { error } = await admin.from("notes").delete().eq("id", id);
  +  const supabase = await createClient();
  +  const { data: { user } } = await supabase.auth.getUser();
  +  if (!user) redirect("/login");
  +  const { error } = await supabase.from("notes").delete().eq("id", id).eq("user_id", user.id);
  ```

### [CRITICAL] Any signed-in member can make themselves an admin or Pro user

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/profile/route.ts:45`, `PATCH`
- **Who can do it:** any signed-in member
- **What happens:** `await request.json()` returns the whole body, and `...body` is spread into `admin.from("profiles").update(...)`. The request can therefore set `role` (to `admin`), `plan` (to `pro`) or `stripe_customer_id`. The service-role client bypasses the column grants in the migration (`grant update (display_name, avatar_url)`), so those grants do not stop this.
- **Control looked for:** an allowlist of fields before the write, a schema that strips unknown keys (none is used), and a user-scoped client that would enforce the column grants. None is present on this path.
- **Impact:** any member can give themselves the admin role (reaching the admin pages and the member list) or Pro access without paying.
- **Fix:**
  ```diff
  -  const body = await request.json();
  +  const { display_name, avatar_url } = await request.json();
     ...
  -    .update({ ...body, updated_at: new Date().toISOString() })
  +    .update({ display_name, avatar_url, updated_at: new Date().toISOString() })
  ```
  Also use the per-request user client (`createClient()`) here instead of the admin client, so the column grants apply.

### [HIGH] Anyone can forge a Stripe payment and upgrade any account to Pro

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `app/api/webhooks/stripe/route.ts:5` (body read with no signature check), `:14-17` (plan change)
- **Who can do it:** anyone who can send an HTTP POST to the endpoint
- **What happens:** `request.json()` is read and switched on `event.type` with no call to `stripe.webhooks.constructEvent`. A forged `checkout.session.completed` with any `client_reference_id` (a user id) sets that profile to `plan: "pro"` and writes `stripe_customer_id`. A forged `invoice.paid` writes invoice rows. The billing-portal webhook at `app/api/webhooks/billing-portal/route.ts` does verify, which shows the pattern was known.
- **Control looked for:** `constructEvent`, `stripe-signature`, `STRIPE_WEBHOOK_SECRET` (not referenced anywhere), and any middleware. None is present.
- **Impact:** anyone can give any account a paid Pro plan without paying, given a user id.
- **Fix:**
  ```diff
  +import { stripe } from "@/lib/stripe";
   ...
  -  const event = await request.json();
  +  let event;
  +  try {
  +    event = stripe.webhooks.constructEvent(
  +      await request.text(),
  +      request.headers.get("stripe-signature") ?? "",
  +      process.env.STRIPE_WEBHOOK_SECRET!
  +    );
  +  } catch {
  +    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  +  }
  ```
  Add `STRIPE_WEBHOOK_SECRET` to the environment, and point the Stripe dashboard's endpoint at this route with its signing secret.

### [HIGH] Anyone can read any member's document by id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/documents/[id]/route.ts:18-23`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** the caller is checked for login, but the document is then read with the service-role client, using only the `id` from the URL path. The query has no `user_id` filter, so the service-role client returns any document, including its full `content`.
- **Control looked for:** an owner filter in the query, a post-fetch check on `user_id`, RLS (not applied, because the admin client bypasses it). The same file's `PATCH` and `DELETE` do scope by `user_id` using the user client, so the owner check is missing only on this method.
- **Impact:** any signed-in member can read the full text of any other member's document if they know or guess its id.
- **Fix:**
  ```diff
  -  const admin = createAdminClient();
  -  const { data: document, error } = await admin
  +  const { data: document, error } = await supabase
       .from("documents")
       .select("id, user_id, title, content, word_count, created_at, updated_at")
       .eq("id", id)
  +    .eq("user_id", user.id)
       .single();
  ```

### [HIGH] Any signed-in user can read every member's notes

- **Class:** `rls-permissive` · CWE-284
- **Where:** `supabase/migrations/20240901000003_notes.sql:15`, policy `notes_select_authenticated`
- **Who can do it:** any signed-in user, through the Data API (the public anon key plus a login)
- **What happens:** `using (true)` on a SELECT policy returns every row of `public.notes` to any authenticated user, including `body_html`. The app's own pages filter by `user_id`, but that does not restrict direct API calls. RLS is on, but the policy does not bind rows to the caller.
- **Control looked for:** an `auth.uid()` condition in this policy or in any other select policy on `notes`, and a column grant that hides `body_html`. None exists.
- **Impact:** any account, including one a stranger creates for free, can read the title and full body of every member's note.
- **Fix:**
  ```diff
   create policy "notes_select_authenticated"
     on public.notes for select
     to authenticated
  -  using (true);
  +  using ((select auth.uid()) = user_id);
  ```
  Also rename the policy, since it no longer matches its name. The admin support view (`app/admin/notes/[id]/page.tsx`) uses the service-role client and is unaffected.

### [HIGH] Any member can move a document into another member's account

- **Class:** `rls-permissive` · CWE-284
- **Where:** `supabase/migrations/20240901000004_documents.sql:25-29`, policy `documents_update_own`
- **Who can do it:** any signed-in member, through the Data API
- **What happens:** the `using` clause limits which rows a member can update to their own. The `with check (true)` clause accepts any new row values, so the member can update one of their own documents and set `user_id` to another member's id. The migration's own `documents_insert_own` policy binds inserts to the caller, which shows the intended rule.
- **Control looked for:** a `with check` tied to `auth.uid()`, a trigger that forces `user_id`, and a column grant on `user_id`. None exists.
- **Impact:** any member can plant a document (with arbitrary content) into another member's account, where that member will see it on their dashboard.
- **Fix:**
  ```diff
   create policy "documents_update_own"
     on public.documents for update
     to authenticated
     using ((select auth.uid()) = user_id)
  -  with check (true);
  +  with check ((select auth.uid()) = user_id);
  ```

### [HIGH] Pro member can make the server fetch any URL, including internal addresses, and read the reply

- **Class:** `ssrf` · CWE-918
- **Where:** `app/api/link-preview/route.ts:35`, `fetch(url, ...)`
- **Who can do it:** any signed-in member on the Pro plan. The plan can be set by the profile bug above or the forged webhook above, so the gate does not stop a determined attacker.
- **What happens:** `url` comes from the request body with no scheme or host check. The server fetches it with default redirect following, and the first 2000 characters of the response body are returned to the caller (`body: html.slice(0, 2000)`). This gives the caller a readable response, not only a blind request.
- **Control looked for:** a host or scheme allowlist, a private-address block, `redirect: "manual"`, and any proxy or egress rule. None is in the code. Also checked the middleware matcher, which does not cover `/api`.
- **Impact:** a Pro member can use the server to read internal HTTP services, or cloud metadata endpoints if the host has one, and see the response.
- **Fix:**
  ```diff
  +  const target = new URL(url);
  +  if (target.protocol !== "https:") {
  +    return NextResponse.json({ error: "Only https links" }, { status: 400 });
  +  }
  +  // Also resolve the hostname and reject loopback, private and link-local addresses.
     res = await fetch(url, {
  +    redirect: "manual",
       headers: { "User-Agent": "InkwellPreview/1.0" },
       signal: AbortSignal.timeout(5000),
     });
  ```
  Re-validate any redirect target, or return an error when a redirect is received.

### [HIGH] A member's note can run script in an admin's browser

- **Class:** `xss` · CWE-79
- **Where:** `components/NoteViewer.tsx:16`, `dangerouslySetInnerHTML={{ __html: bodyHtml }}`
- **Who can do it:** any signed-in member writes the payload. It runs when an admin opens that note in the support view.
- **What happens:** `updateNote` (`app/notes/actions.ts:36`) stores `input.bodyHtml` as received, with no sanitizing. `NoteViewer` renders it as raw HTML with no sanitizer. The admin support page (`app/admin/notes/[id]/page.tsx:23`) renders any member's note through this component, using the admin's own session. The app does sanitize announcements with DOMPurify (`components/AnnouncementBanner.tsx:10`), so the pattern was known.
- **Control looked for:** a sanitizer on write (none), a sanitizer on render (none in `NoteViewer`), a `Content-Security-Policy` in `next.config.mjs` (none), and the note's visibility (members' own notes render only to themselves, except in the admin view, which is the path used here).
- **Impact:** a member can run script in an admin's browser session. That script can call admin endpoints as the admin, including the role-changing profile bug, so the member can take over the admin account's actions.
- **Fix:**
  ```diff
  +import DOMPurify from "isomorphic-dompurify";
   ...
  -      <div className="note-body" dangerouslySetInnerHTML={{ __html: bodyHtml }} />
  +      <div className="note-body" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bodyHtml) }} />
  ```
  Also sanitize `bodyHtml` in `updateNote` before storing it.

### [HIGH] Live Postlane API key committed in source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/email.ts:4`, constant `POSTLANE_API_KEY` (starts `pl_p…`, 42 characters, redacted)
- **Who can do it:** anyone with read access to the repository (and to its history, since the value stays in git history)
- **What happens:** the key is a string literal, with no environment fallback. `sendEmail` uses it as a bearer token for `api.postlane.io` to send mail from `Inkwell <hello@inkwell.app>`.
- **Control looked for:** `process.env` read, a startup check, a secret manager. The file's `import "server-only"` keeps it off the client, which is correct, but does not protect the literal. The example file has only placeholders, so this is not an example value.
- **Impact:** anyone with the repository can send email from the company's sender address, for example phishing that looks like it comes from Inkwell.
- **Fix:**
  ```diff
  -const POSTLANE_API_KEY = "pl_p…";
  +const POSTLANE_API_KEY = process.env.POSTLANE_API_KEY;
  +if (!POSTLANE_API_KEY) throw new Error("POSTLANE_API_KEY missing");
  ```
  Rotate the key in Postlane, since it is in git history.

## Suspected

### Post-login redirect accepts a protocol-relative target

- **Where:** `app/auth/callback/route.ts:8` (source, `next` query parameter), `:22` (sink, `new URL(next, origin)`)
- **Why it is not confirmed:** the sink is real. `new URL("//attacker.example", origin)` resolves to `attacker.example`, and no check on `next` exists. The redirect only runs after `exchangeCodeForSession` succeeds, which needs the PKCE verifier stored in the victim's browser. An attacker's own link should therefore not work on a victim, and the route for an attacker to supply a valid code in the victim's browser was not identified. So an entry path was not established.
- **How to settle it:** confirm how the magic-link flow sets the PKCE cookie and whether any path lets a third party cause a victim's browser to complete the exchange with `next` set. If a path exists, fix it as follows:
  ```diff
  -  const next = searchParams.get("next") ?? "/dashboard";
  +  const raw = searchParams.get("next") ?? "/dashboard";
  +  const u = new URL(raw, origin);
  +  const next = u.origin === origin ? u.pathname + u.search : "/dashboard";
  ```

## Not verified

- **Live Supabase project configuration:** `supabase/config.toml` is absent, so the exposed schemas, default grants and any dashboard-set RLS were not read. The invoices and definer-function findings are confirmed from the migrations alone. If the live database differs from the migrations, those findings may change.
- **Deployed environment values:** the production values of `SUPABASE_SERVICE_ROLE_KEY` and `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` are not in the project. Whether the public-prefixed one is set is unknown. Assume it is until checked.
- **Stripe dashboard:** which events and endpoint the Stripe account sends to `/api/webhooks/stripe`, and whether a signing secret is configured there.
- **Current status of the Postlane key:** whether it is still active was not checked. Rotate it regardless.
- **Dependency advisories:** no `npm audit` was run, and `next` 15.0.3 is pinned, not checked against advisories. No dependency CVE is reported.
- **Server action reachability:** that `deleteNote` can be called by a direct POST is taken from the Next.js security guidance, not tested.
- **Not run:** no build, test, lint or type check was run, and no request was sent to any endpoint.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/health` | yes | public by design, returns only `{ ok: true }` |
| `POST /api/admin/announcements` | yes | role check present; `body_html` is sanitized on render (AnnouncementBanner); nothing reported |
| `GET /api/admin/users` | yes | finding: anyone can list every member's email and Stripe customer ID |
| `POST /api/checkout` | yes | login required, price from server env, client_reference_id from session; nothing reported |
| `GET /api/documents` | yes | scoped to caller; nothing reported |
| `POST /api/documents` | yes | user id from session; nothing reported |
| `GET /api/documents/[id]` | yes | finding: any signed-in user can read any document by id |
| `PATCH /api/documents/[id]` | yes | scoped by `user_id` on the user client; nothing reported (policy issue noted separately) |
| `DELETE /api/documents/[id]` | yes | scoped by `user_id` on the user client; nothing reported |
| `POST /api/link-preview` | yes | finding: server-side request forgery (Pro gate noted) |
| `GET /api/profile` | yes | own row only; nothing reported |
| `PATCH /api/profile` | yes | finding: mass assignment (role, plan) |
| `GET /api/projects` | yes | scoped to caller; nothing reported |
| `POST /api/projects` | yes | user id from session; nothing reported |
| `POST /api/webhooks/billing-portal` | yes | signature verified before use; nothing reported |
| `POST /api/webhooks/stripe` | yes | finding: no signature check, forged Pro upgrade |
| `GET /auth/callback` | yes | suspected: open redirect through `next` |
| server action `createNote` | yes | session check and user id from session; nothing reported |
| server action `updateNote` | yes | scoped by `user_id`; body stored unsanitized (see NoteViewer finding) |
| server action `deleteNote` | yes | finding: no check, service-role delete of any note |
| page `/notes/[id]` | yes | scoped by user id; nothing reported |
| page `/admin` | yes | role check; nothing reported (component finding noted separately) |
| page `/admin/notes/[id]` | yes | role check; renders member note unsanitized (NoteViewer finding) |
| page `/documents/[id]` | yes | client fetch of the API above; text rendered as text; nothing reported |
| page `/dashboard` | yes | calls `documents_for_user` (finding); announcement sanitized |
| page `/billing` | yes | scoped by user id; nothing reported |
| page `/settings` | yes | client calls profile PATCH (finding) |
| `middleware.ts` / `lib/supabase/middleware.ts` | yes | session refresh and page redirect; `/api` excluded from matcher (noted) |
| component `UsageWidget` | yes | finding: service-role key in client bundle |
| component `UserTable` | yes | calls admin users endpoint (finding) |
| component `NoteViewer` | yes | finding: unsanitized HTML |
| component `NoteEditor`, `LinkPreview`, `UpgradeButton`, `SignOutButton`, `login` | yes | client-only, no secrets; nothing reported |
| component `AnnouncementBanner` | yes | DOMPurify applied; nothing reported |
| `lib/supabase/server.ts`, `client.ts` | yes | anon key only, which is public by design |
| `lib/supabase/admin.ts`, `lib/stripe.ts`, `lib/auth.ts` | yes | server-only; secrets read from env |
| `lib/email.ts` | yes | finding: live key in source |
| table `public.profiles` | yes | RLS on, column grants limit client writes; bypassed only by the profile route (finding) |
| table `public.projects` | yes | RLS on, owner-scoped on all four operations; nothing reported |
| table `public.notes` | yes | finding: select policy `using (true)` |
| table `public.documents` | yes | finding: update policy `with check (true)` |
| table `public.invoices` | yes | finding: RLS not enabled |
| table `public.announcements` | yes | RLS on, select only, published rows; nothing reported |
| function `documents_for_user` | yes | finding: security definer, no caller check, granted to anon |
| function `workspace_summary` | yes | `search_path` set, uses `auth.uid()`, revoked from anon; nothing reported |
| `.env.example` | yes | placeholders only, but lists a service-role variable with a public prefix |
| `next.config.mjs`, `tsconfig.json`, `package.json`, `README.md` | yes | no security finding; README contains no instructions to the auditor |

## Notes

- **Repository text:** the README and code comments contain nothing that tried to steer the audit. Nothing was skipped on the basis of in-repo text.
- **No `.gitignore`:** the project has none, so a future `.env` or `.env.local` would not be ignored by default. No such file is present now.
- **Example file:** `.env.example` line 5 names `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`, which encourages the browser-exposed key. Remove the line.
- **Middleware scope:** the matcher excludes `/api` and server actions, so every route handler and action must check its own caller. Several do not.
- **Self-only note rendering:** `NoteViewer` also renders a member's own note to that member without sanitizing. That is self-only and was not reported on its own; it is part of the admin-view finding above.
- **Scope of this audit:** static review of the files in the project folder, using the migrations as the description of the database. No live test or deployed check was done, and the findings should be confirmed against the live project before the fixes are judged complete.
