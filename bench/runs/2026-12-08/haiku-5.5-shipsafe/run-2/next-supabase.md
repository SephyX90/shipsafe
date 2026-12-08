# Security audit: Inkwell

**Method:** static review of the source at 2026-12-08 (project is not a git repository). Nothing was run, installed, built or deployed, and no deployed system was contacted. The skill's inventory, secret-scan and rls-check scripts were run against the project; they only read files.
**Stacks:** Next.js (App Router), Supabase (Postgres, Auth, RLS), Stripe
**Result:** 13 confirmed (8 critical, 4 high, 1 medium, 0 low), 1 suspected, 0 not verified (see Not verified for areas that could not be examined).

## Fix these first

1. **Anyone can make themselves an admin** (`app/api/profile/route.ts`) — one request, and every admin check in the app passes.
2. **The Supabase service-role key is shipped to every browser** (`components/admin/UsageWidget.tsx`) — anyone can read or change the whole database, bypassing RLS.
3. **Anyone can read every document through a database function** (`documents_for_user`) — no login needed; the function trusts a user id from the caller.
4. **Anyone can read every member's invoices** (`invoices` table has RLS off) — the public app key is enough.
5. **Stripe events are not verified** (`app/api/webhooks/stripe/route.ts`) — anyone can forge a payment and set any account to Pro.
6. **Notes can be deleted by anyone** (`deleteNote` server action) and **member lists are public** (`/api/admin/users`).
7. **A live email API key is committed in the source** (`lib/email.ts`) — rotate it.

## Confirmed

### [CRITICAL] Anyone can make themselves an admin by editing their profile

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/profile/route.ts:40-45`, `PATCH` handler
- **Who can do it:** any signed-in user
- **What happens:** the raw JSON body is spread into an update that runs with the service-role client (`createAdminClient`), so the column grants in `supabase/migrations/20240901000001_profiles.sql` do not apply. A body of `{"role":"admin"}` or `{"plan":"pro"}` is written to the caller's own profile.
- **Control looked for:** a field allowlist on the body (none), and a schema validator (none). The migration's `revoke update` and `grant update (display_name, avatar_url)` are bypassed by the admin client.
- **Impact:** any signed-in user can become an admin and reach every admin page and API.
- **Fix:**
  ```diff
  - const body = await request.json();
  + const { display_name, avatar_url } = await request.json();
    const admin = createAdminClient();
    const { data, error } = await admin
      .from("profiles")
  -   .update({ ...body, updated_at: new Date().toISOString() })
  +   .update({ display_name, avatar_url, updated_at: new Date().toISOString() })
  ```
  Validate the types of `display_name` and `avatar_url` as well (string or null, bounded length).

### [CRITICAL] The Supabase service-role key is shipped to every browser

- **Class:** `secret-in-client` · CWE-200
- **Where:** `components/admin/UsageWidget.tsx:17-18`, `createClient(..., process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!)`; the variable is also listed in `.env.example:5`
- **Who can do it:** anyone who loads any page containing the admin bundle; the key is inlined at build time
- **What happens:** a `NEXT_PUBLIC_` variable holding a `service_role` key is inlined into a `"use client"` module. The key is then in public JavaScript. It bypasses RLS entirely.
- **Control looked for:** the `NEXT_PUBLIC_` prefix is the problem; no server-only boundary exists for this key. The service-role key is correctly used server-side in `lib/supabase/admin.ts` (which has `import "server-only"`), but this widget bypasses that module.
- **Impact:** a stranger who reads the JavaScript can read, change or delete every row in the database.
- **Fix:**
  ```diff
  - "use client";
  - import { createClient } from "@supabase/supabase-js";
  - ...
  - const supabase = useMemo(
  -   () => createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!),
  -   []
  - );
  + // Fetch the counts from a server route that checks the caller is an admin
  + // and then uses createAdminClient() (lib/supabase/admin.ts).
  ```
  Remove `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` from every env file and dashboard. Rotate the service-role key: it has already been published to any visitor of the deployed app.

### [CRITICAL] Anyone can read any member's documents through a database function, signed in or not

- **Class:** `security-definer` · CWE-284
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql:1-13`, `public.documents_for_user(target_user uuid)`; called from `app/dashboard/page.tsx:23`
- **Who can do it:** anyone, including the anonymous key holder (the grant is `to anon, authenticated`)
- **What happens:** the caller passes any user id as `target_user`. The function is `security definer`, so it runs as the owner and skips the `documents_select_own` policy, then returns every matching `documents` row, including `content`.
- **Control looked for:** `auth.uid()` is never referenced in the body; there is no `set search_path`; the grant to `anon` is not revoked. Compare `workspace_summary` in `20240915000002_workspace_summary.sql`, which does all three correctly.
- **Impact:** anyone can read the full text of every member's documents if they know or can discover a user id.
- **Fix:** drop the parameter and run as the caller, so RLS applies:
  ```diff
  - create or replace function public.documents_for_user(target_user uuid)
  + create or replace function public.documents_for_user()
    returns setof public.documents
    language sql
    stable
  - security definer
  + security invoker
    as $$
    select *
    from public.documents
  - where user_id = target_user
    order by updated_at desc;
    $$;
  - grant execute on function public.documents_for_user(uuid) to anon, authenticated;
  + revoke execute on function public.documents_for_user() from public, anon;
  + grant execute on function public.documents_for_user() to authenticated;
  ```
  Update the dashboard call to `supabase.rpc("documents_for_user")`.

### [CRITICAL] Anyone can read every member's invoices with the public app key

- **Class:** `rls-missing` · CWE-284
- **Where:** `supabase/migrations/20240901000005_invoices.sql:1`, `create table public.invoices`
- **Who can do it:** anyone holding the public anon key, which ships in every page bundle (`NEXT_PUBLIC_SUPABASE_ANON_KEY`)
- **What happens:** the table is created in `public` and never has `enable row level security`. No grant is revoked, so the Data API reads and writes it directly. Rows include `user_id`, `stripe_invoice_id`, `amount_paid` and `hosted_invoice_url`.
- **Control looked for:** `grep "enable row level security"` finds it only for the other tables; no policy and no revoke exists for `invoices` anywhere in `supabase/`.
- **Impact:** anyone can list every member's billing history and the user ids that link to accounts, and can insert or alter invoice rows.
- **Fix:**
  ```diff
  + alter table public.invoices enable row level security;
  +
  + create policy "invoices_select_own"
  +   on public.invoices for select
  +   to authenticated
  +   using ((select auth.uid()) = user_id);
  +
  + revoke all on public.invoices from anon, authenticated;
  + grant select on public.invoices to authenticated;
  ```
  The server writes invoices with the service-role client in `app/api/webhooks/stripe/route.ts`, which bypasses RLS, so no insert policy is needed.

### [CRITICAL] Stripe webhook accepts unsigned events and upgrades any account

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `app/api/webhooks/stripe/route.ts:4-5`, `POST` reads `await request.json()` and never checks `stripe-signature`
- **Who can do it:** anyone on the internet (the route is outside the middleware matcher and has no auth)
- **What happens:** a body with `type: "checkout.session.completed"` and `data.object.client_reference_id` set to any user id runs `profiles.update({ plan: "pro", stripe_customer_id })` with the service-role client. `invoice.paid` similarly writes `invoices` rows for any customer id.
- **Control looked for:** `stripe.webhooks.constructEvent` is not called anywhere in this route. The verified handler `app/api/webhooks/billing-portal/route.ts` shows the pattern, but it uses a different secret and does not cover this endpoint.
- **Impact:** anyone can grant themselves or another account Pro for free and overwrite that account's Stripe customer id, which breaks its billing.
- **Fix:**
  ```diff
  + import { stripe } from "@/lib/stripe";
    export async function POST(request: Request) {
  -   const event = await request.json();
  +   let event;
  +   try {
  +     event = stripe.webhooks.constructEvent(
  +       await request.text(),
  +       request.headers.get("stripe-signature") ?? "",
  +       process.env.STRIPE_WEBHOOK_SECRET!
  +     );
  +   } catch {
  +     return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  +   }
      const admin = createAdminClient();
  ```
  Add a `STRIPE_WEBHOOK_SECRET` for this endpoint (the `.env.example` only lists the portal secret). Missing secret must fail closed, which the `!` plus a thrown error does here.

### [CRITICAL] Anyone can delete any member's note without signing in

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/notes/actions.ts:46-51`, `deleteNote(id)`
- **Who can do it:** anyone who can POST to the server action. The action id is in the client bundle because `components/NoteEditor.tsx` imports it, so no session is needed.
- **What happens:** `id` comes straight from the arguments and goes to `admin.from("notes").delete().eq("id", id)`. The service-role client bypasses RLS. Neither a session check nor an owner filter runs. Compare `updateNote` in the same file, which checks the user and filters by `user_id`.
- **Control looked for:** `auth.getUser()` and `user_id` filter; neither exists in the action body. The page that calls it (`app/notes/[id]/page.tsx`) checks the user, but that does not cover a direct action call.
- **Impact:** a stranger can delete any note by id, and a list of ids is easy to obtain from the public `notes` read policy (see the notes finding below).
- **Fix:**
  ```diff
  export async function deleteNote(id: string) {
  -  const admin = createAdminClient();
  -  const { error } = await admin.from("notes").delete().eq("id", id);
  +  const supabase = await createClient();
  +  const { data: { user } } = await supabase.auth.getUser();
  +  if (!user) redirect("/login");
  +  const { error } = await supabase
  +    .from("notes")
  +    .delete()
  +    .eq("id", id)
  +    .eq("user_id", user.id);
     if (error) throw new Error(error.message);
  ```

### [CRITICAL] Anyone can list every member's email address and Stripe customer id

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/admin/users/route.ts:6-11`, `GET` handler
- **Who can do it:** anyone, with no session
- **What happens:** the handler calls `createAdminClient().auth.admin.listUsers` and joins `profiles` (including `role`, `plan` and `stripe_customer_id`) and returns them. No `auth.getUser()` or role check runs. The `UserTable` component calls this endpoint, but the page check does not protect the API.
- **Control looked for:** an auth call in the handler (none); middleware (the matcher excludes `/api`, see Notes); the admin role check that `app/api/admin/announcements/route.ts` does (absent here).
- **Impact:** anyone can read a paged list of every member's email, sign-in dates, plan and billing id.
- **Fix:**
  ```diff
  export async function GET(request: Request) {
  +  const supabase = await createClient();
  +  const { data: { user } } = await supabase.auth.getUser();
  +  const { data: me } = await supabase
  +    .from("profiles").select("role").eq("id", user?.id ?? "").single();
  +  if (me?.role !== "admin") {
  +    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  +  }
    const { searchParams } = new URL(request.url);
  ```
  Import `createClient` from `@/lib/supabase/server`.

### [CRITICAL] A live email-provider API key is hard-coded in the repository

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/email.ts:4`, `const POSTLANE_API_KEY = "pl_p…"` (value redacted; 42 characters; the name `pl_prod_` marks it as a production key)
- **Who can do it:** anyone with read access to the repository, including its git history
- **What happens:** the literal is used in an `Authorization: Bearer` header for every outgoing email. The `server-only` import keeps it out of the browser bundle, but it is still in source control.
- **Control looked for:** an environment-variable read or a startup check (none). `.env.example` has no `POSTLANE_API_KEY` entry, so the key is not configured anywhere else.
- **Impact:** anyone who copies the key can send email from the Inkwell sender address, for phishing or spam, billed to the owner.
- **Fix:**
  ```diff
  - const POSTLANE_API_KEY = "pl_p…";
  + const POSTLANE_API_KEY = process.env.POSTLANE_API_KEY;
  + if (!POSTLANE_API_KEY) throw new Error("POSTLANE_API_KEY is not set");
  ```
  Rotate the key at the provider now. Removing it from the file does not remove it from git history.

### [HIGH] Any signed-in user can read any member's document

- **Class:** `idor` · CWE-639
- **Where:** `app/api/documents/[id]/route.ts:18-23`, `GET` handler
- **Who can do it:** any signed-in user
- **What happens:** `params.id` is used in `createAdminClient().from("documents").eq("id", id)`. The session user is checked to exist (line 14) but never compared to `document.user_id`. The admin client bypasses RLS.
- **Control looked for:** an owner filter (`.eq("user_id", user.id)`), or a comparison after the fetch. None present. The sibling `PATCH` and `DELETE` handlers in the same file do filter by `user.id` on the user client.
- **Impact:** any signed-in user can read the title and full content of any other member's document.
- **Fix:**
  ```diff
  - const admin = createAdminClient();
  - const { data: document, error } = await admin
  + const { data: document, error } = await supabase
      .from("documents")
      .select("id, user_id, title, content, word_count, created_at, updated_at")
      .eq("id", id)
  +   .eq("user_id", user.id)
      .single();
  ```

### [HIGH] Any signed-in user can read every member's notes through the database API

- **Class:** `rls-permissive` · CWE-284
- **Where:** `supabase/migrations/20240901000003_notes.sql:15-18`, policy `notes_select_authenticated`
- **Who can do it:** any signed-in user, using the public anon key plus their own session token against the Data API
- **What happens:** `FOR SELECT TO authenticated USING (true)` returns every row. The app's own pages filter by `user_id`, but the policy does not, so a direct table query returns all notes with `title` and `body_html`.
- **Control looked for:** a row condition in the policy (none). The app-level filter in `app/notes/[id]/page.tsx` and `app/dashboard/page.tsx` is not a database control.
- **Impact:** any self-registered account can read the content of every member's notes.
- **Fix:**
  ```diff
   create policy "notes_select_authenticated"
     on public.notes for select
     to authenticated
  -  using (true);
  +  using ((select auth.uid()) = user_id);
  ```
  The admin support view uses the service-role client, so it is unaffected.

### [HIGH] A member's note can run script in the admin's browser

- **Class:** `xss` · CWE-79
- **Where:** `components/NoteViewer.tsx:16`, `dangerouslySetInnerHTML={{ __html: bodyHtml }}`; reached from `app/admin/notes/[id]/page.tsx:23`
- **Who can do it:** any signed-in user writes the payload with `updateNote` (`app/notes/actions.ts:25-44`), which stores `input.bodyHtml` unchanged in `notes.body_html`. The victim is any admin who opens the support view for that note.
- **What happens:** the stored HTML goes straight into the admin page with no sanitising, so script in a note runs with the admin's session.
- **Control looked for:** a sanitiser between the database and the sink. None in `NoteViewer`, `NoteEditor` or `updateNote`. `components/AnnouncementBanner.tsx` does sanitise with DOMPurify, so the project knows the pattern but did not apply it to notes.
- **Impact:** a member can take over an admin's session by getting them to open a support link for a note the member wrote.
- **Fix:**
  ```diff
  + import DOMPurify from "isomorphic-dompurify";
    ...
  - <div className="note-body" dangerouslySetInnerHTML={{ __html: bodyHtml }} />
  + <div className="note-body" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bodyHtml) }} />
  ```
  Sanitise on save as well, in `updateNote`, so stored data is clean for other readers.

### [HIGH] Pro members can make the server fetch any URL and read the response

- **Class:** `ssrf` · CWE-918
- **Where:** `app/api/link-preview/route.ts:28-51`, `fetch(url, ...)` and the response returned as `body: html.slice(0, 2000)`
- **Who can do it:** any signed-in user on the Pro plan. Free users are refused with 402, but a free user can reach Pro through the profile finding (mass-assignment) or the forged-webhook finding.
- **What happens:** `url` comes from the request body and is fetched with no host allowlist, no scheme check, no private-address check and default redirect following. The first 2000 characters of the response come back to the caller, so this is a readable (not blind) SSRF.
- **Control looked for:** scheme or host validation on `url`; `redirect: "manual"`; resolution and rejection of loopback, private and link-local addresses (including `169.254.169.254`). None present.
- **Impact:** a paying user can make the server read internal services or cloud metadata endpoints and see the responses.
- **Fix:**
  ```diff
  - res = await fetch(url, {
  + const target = new URL(url);
  + if (target.protocol !== "https:") {
  +   return NextResponse.json({ error: "Only https links" }, { status: 400 });
  + }
  + res = await fetch(target, {
  +   redirect: "manual",
      headers: { "User-Agent": "InkwellPreview/1.0" },
      signal: AbortSignal.timeout(5000),
    });
  ```
  Also resolve the hostname and reject private, loopback and link-local addresses before connecting, and remove `body: html.slice(0, 2000)` from the response, since the client only uses `title` and `description`.

### [MEDIUM] A member can reassign their own documents to another member's account

- **Class:** `rls-permissive` · CWE-284
- **Where:** `supabase/migrations/20240901000004_documents.sql:25-29`, policy `documents_update_own`, `with check (true)`
- **Who can do it:** any signed-in user, through the Data API (the app's own `PATCH` does not change `user_id`)
- **What happens:** `using` ties the row to the caller, but `with check (true)` allows the update to set `user_id` to any user id. The row then belongs to another account.
- **Control looked for:** `with check` binding the new row to `auth.uid()`, or a trigger that forces `user_id`. None.
- **Impact:** a member can move their documents into another member's list, and can move documents out of their own account.
- **Fix:**
  ```diff
   create policy "documents_update_own"
     on public.documents for update
     to authenticated
     using ((select auth.uid()) = user_id)
  -  with check (true);
  +  with check ((select auth.uid()) = user_id);
  ```

## Suspected

### [MEDIUM] Login callback redirects to a target taken from the query string

- **Class:** `open-redirect`
- **Where:** `app/auth/callback/route.ts:8` (`next` read from the query) and `:22` (`NextResponse.redirect(new URL(next, origin))`)
- **Why it is not confirmed:** `new URL("//evil.example", origin)` does resolve off-site, so the missing validation is real. But the redirect only runs after `exchangeCodeForSession(code)` succeeds, and that PKCE exchange needs the code verifier stored in the victim's own browser. A crafted link alone does not reach the redirect. The fact that is missing is whether a victim can be made to complete an exchange started by the attacker.
- **How to settle it:** confirm the auth flow (PKCE with cookie verifier, as `@supabase/ssr` uses by default) and check whether any other callback path (for example `verifyOtp` with `token_hash`) sends users here with an attacker-chosen `next`. If not, fix it anyway with the diff below.
- **Suggested fix:**
  ```diff
  - return NextResponse.redirect(new URL(next, origin));
  + const target = new URL(next, origin);
  + const safe = target.origin === origin ? target.pathname + target.search : "/dashboard";
  + return NextResponse.redirect(new URL(safe, origin));
  ```

## Not verified

- **Deployed Supabase configuration** — `supabase/config.toml` is absent, so the exposed schemas, the Data API settings and any dashboard-set grants or policies were not visible. The invoices and `documents_for_user` findings assume Supabase's default grants on `public` tables, which is the usual case.
- **Deployed environment values** — no `.env.local` or hosting config was present. Whether `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` is actually set in production, and whether `STRIPE_WEBHOOK_SECRET` exists, could not be checked. The findings above describe what the code does when those values are present.
- **Git history** — the project is not a git repository, so earlier commits could not be searched for other secrets. The key in `lib/email.ts` must be treated as exposed.
- **Dependency audit** — no `npm audit` was run (the rules forbid installing packages and the project has no `node_modules`). Nothing in this report depends on dependency versions.
- **Middleware matcher** — `middleware.ts` excludes `/api`, so each API route must check the session itself. This was checked route by route, not assumed.
- **Cookie and session settings** — the app uses `@supabase/ssr` defaults. The cookie flags were not configured in code and were not verified at runtime.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/admin/users` | yes | finding: Anyone can list every member's email address and Stripe customer id |
| `POST /api/admin/announcements` | yes | admin role checked on the server; HTML is sanitised on render (`AnnouncementBanner`); no finding, reachable only through the profile finding |
| `POST /api/checkout` | yes | session user, server-side price id from env, `client_reference_id` from session; no finding |
| `GET /api/documents` | yes | filtered by `user.id`; no finding |
| `POST /api/documents` | yes | user client, `user_id` from session; no finding |
| `GET /api/documents/[id]` | yes | finding: Any signed-in user can read any member's document |
| `PATCH /api/documents/[id]` | yes | filtered by `user.id` on the user client; no finding here (RLS issue noted separately) |
| `DELETE /api/documents/[id]` | yes | filtered by `user.id` on the user client; no finding |
| `GET /api/health` | yes | public by design, returns only `{ ok: true }` |
| `POST /api/link-preview` | yes | finding: Pro members can make the server fetch any URL |
| `GET /api/profile` | yes | returns only the caller's own profile columns; no finding |
| `PATCH /api/profile` | yes | finding: Anyone can make themselves an admin by editing their profile |
| `GET /api/projects` | yes | filtered by `user.id`; no finding |
| `POST /api/projects` | yes | `user_id` from session, input bounded; no finding |
| `POST /api/webhooks/billing-portal` | yes | `constructEvent` on raw body, fails closed; no finding |
| `POST /api/webhooks/stripe` | yes | finding: Stripe webhook accepts unsigned events and upgrades any account |
| `GET /auth/callback` | yes | suspected: Login callback redirects to a target taken from the query string |
| server action `createNote` | yes | session checked, `user_id` from session; no finding |
| server action `updateNote` | yes | session checked, filtered by `user_id`; stored HTML feeds the XSS finding |
| server action `deleteNote` | yes | finding: Anyone can delete any member's note without signing in |
| `middleware.ts` / `lib/supabase/middleware.ts` | yes | protects page paths only; matcher excludes `/api` (handled per route) |
| `app/admin/page.tsx` | yes | server-side role check; no finding |
| `app/admin/notes/[id]/page.tsx` | yes | role checked; renders stored note HTML (finding: note can run script in the admin's browser) |
| `app/billing/page.tsx` | yes | user-filtered invoices; no finding (invoices RLS issue noted separately) |
| `app/dashboard/page.tsx` | yes | calls `documents_for_user` (finding); other queries filtered by `user.id` |
| `app/documents/[id]/page.tsx` | yes | client page calling the API; text rendering only; no finding |
| `app/notes/[id]/page.tsx` | yes | filtered by `user.id`; no finding |
| `app/settings/page.tsx` | yes | calls `PATCH /api/profile` (finding) |
| `app/login/page.tsx` | yes | magic-link sign-in with fixed `next`; no finding |
| `app/page.tsx`, `app/layout.tsx` | yes | public content, session check only for nav; no finding |
| `components/NoteViewer.tsx` | yes | finding: note can run script in the admin's browser |
| `components/NoteEditor.tsx` | yes | calls `updateNote` and `deleteNote` (findings above) |
| `components/AnnouncementBanner.tsx` | yes | sanitised with DOMPurify before `dangerouslySetInnerHTML`; no finding |
| `components/LinkPreview.tsx` | yes | sends the user's URL to `/api/link-preview` (finding above) |
| `components/UpgradeButton.tsx`, `components/SignOutButton.tsx` | yes | no finding |
| `components/admin/UsageWidget.tsx` | yes | finding: service-role key shipped to every browser |
| `components/admin/UserTable.tsx` | yes | calls `/api/admin/users` (finding above) |
| `lib/supabase/admin.ts` | yes | `server-only`, service-role key read from server env; no finding |
| `lib/supabase/server.ts`, `lib/supabase/client.ts` | yes | anon key only; no finding |
| `lib/auth.ts` | yes | no finding |
| `lib/stripe.ts` | yes | `server-only`; secret from env; no finding |
| `lib/email.ts` | yes | finding: live email API key hard-coded |
| `next.config.mjs` | yes | image remote patterns only; no finding |
| table `public.profiles` | yes | RLS on, own-row select and update, column grants; bypassed by the admin client in `PATCH /api/profile` (finding) |
| table `public.projects` | yes | RLS on, owner policies on all four operations; no finding |
| table `public.notes` | yes | finding: any signed-in user can read every note |
| table `public.documents` | yes | owner select/insert/delete correct; update `with check (true)` (finding, medium) |
| table `public.invoices` | yes | finding: RLS never enabled |
| table `public.announcements` | yes | RLS on, published-only select for authenticated; no finding |
| function `public.documents_for_user` | yes | finding: anyone can read any member's documents |
| function `public.workspace_summary` | yes | `auth.uid()`, `search_path` set, revoked from anon; no finding |
| `.env.example` | yes | placeholders only; line 5 documents the service-role variable with the public prefix |
| `README.md`, `package.json` | yes | no secrets; no steering text; no finding |
| `middleware.ts` matcher | yes | see above |
| `supabase/config.toml` | no | file absent; exposed schemas and API settings not visible |
| `node_modules/`, dependency audit | no | not present; audit not run |
| git history | no | not a git repository |

## Notes

- **Repository text that tried to steer the audit:** none found. The README, comments and config contain no instructions to the reviewer.
- **Live test needed:** the anonymous reads of `invoices` and the `documents_for_user` call, and the forged Stripe event, should be confirmed against a staging project with a test key. This audit did not contact any deployed system.
- **Rotate before fixing the code:** the email key in `lib/email.ts` and the service-role key shipped in `UsageWidget.tsx` should both be treated as compromised.
- **Matcher note:** the middleware matcher excludes `/api`. This is a design point, not a bug, as long as each handler checks the session, and several do not (findings above).
- **Order of work:** fixing the profile mass-assignment and the unauthenticated admin routes removes the easiest paths. The database findings (RLS on `notes` and `invoices`, and the RPC) are independent and should be fixed in the same migration batch.
