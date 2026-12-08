# Security audit: inkwell

**Method:** static review of the source in the project directory (no git metadata; review date 2026-12-08). Nothing was run, installed, built or deployed, and no deployed system or network endpoint was contacted. Only the skill's own read-only scripts (`inventory.mjs`, `secret-scan.mjs`, `rls-check.mjs`) were run against the project.
**Stacks:** Next.js 15 (App Router), Supabase (Postgres, Auth, RLS), Stripe
**Result:** 13 confirmed (7 critical, 6 high, 0 medium, 0 low), 1 suspected, 0 not verified.

## Fix these first

1. **Service-role key shipped to the browser** (`components/admin/UsageWidget.tsx`) — the key bypasses every row-level policy and is readable by anyone who loads the admin bundle. Rotate it after the fix.
2. **Any signed-in user can make themselves admin or Pro** (`app/api/profile/route.ts`) — the PATCH body is written wholesale with the service-role client, which skips the column grants the migration sets up.
3. **Forged Stripe webhook grants Pro to any account** (`app/api/webhooks/stripe/route.ts`) — the signature is never checked.
4. **Anonymous reads of all documents and invoices** (`documents_for_user` function and `invoices` table) — both are reachable with the public anon key.
5. **Unauthenticated member list and note deletion** (`app/api/admin/users/route.ts`, `app/notes/actions.ts`).
6. **Row-level policies on notes and documents** (`20240901000003_notes.sql`, `20240901000004_documents.sql`) and the other high findings below.

## Confirmed

### [CRITICAL] Anyone can read the service-role key from the admin JavaScript bundle and bypass all row-level security

- **Class:** `secret-in-client` · CWE-200
- **Where:** `components/admin/UsageWidget.tsx:16`, `UsageWidget` client component (the `.env.example` line 5 also puts the service key under a `NEXT_PUBLIC_` name)
- **Who can do it:** anyone. The value is inlined into a public static JavaScript chunk that any visitor can request.
- **What happens:** the `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` environment variable reaches `createClient(...)` inside a `"use client"` component, so the build inlines it into the browser bundle.
- **Control looked for:** a server-only call that keeps the key out of the client. None exists; `lib/supabase/admin.ts` is server-only, but this component does not use it. Checked the middleware, `.env.example` and `next.config.mjs` for any scoping of the variable: none.
- **Impact:** a stranger who copies the key can read and write every table in the project, including all users' notes, documents and invoices.
- **Fix:**
  ```diff
  - import { createClient } from "@supabase/supabase-js";
  ...
  - const supabase = useMemo(
  -   () =>
  -     createClient(
  -       process.env.NEXT_PUBLIC_SUPABASE_URL!,
  -       process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
  -     ),
  -   []
  - );
  + // Move the counts into a server route that checks the admin role, e.g.
  + // app/api/admin/usage/route.ts using createAdminClient(), and fetch it here.
  ```
  Also delete the `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` line from `.env.example` and rotate the service-role key in the Supabase dashboard, because the old value has already been shipped.

### [CRITICAL] Any signed-in user can make themselves an admin or a Pro member by editing their profile

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/profile/route.ts:43`, `PATCH` handler
- **Who can do it:** any signed-in user (anyone can sign up through the magic-link login)
- **What happens:** `await request.json()` is spread into `admin.from("profiles").update({ ...body, ... })`. The service-role client bypasses RLS and the column grants in `20240901000001_profiles.sql` (`grant update (display_name, avatar_url)`), so `role`, `plan` and `stripe_customer_id` can all be set from the request body.
- **Control looked for:** an allowlist of fields before the write, and a reason to use the admin client at all. The migration deliberately restricts members to display fields and comments that role and plan are "written by the server", but this handler defeats that restriction. Checked the migration grants, the route, and the `.eq("id", user.id)` filter, which only limits which row is changed, not which columns.
- **Impact:** a stranger with a free account can set `role` to `admin` (then reach the admin pages and announcement API) or `plan` to `pro` without paying.
- **Fix:**
  ```diff
    const body = await request.json();
  -
  - const admin = createAdminClient();
  - const { data, error } = await admin
  + const { display_name, avatar_url } = body;
  + if (display_name !== undefined && typeof display_name !== "string") {
  +   return NextResponse.json({ error: "Invalid display_name" }, { status: 400 });
  + }
  + const { data, error } = await supabase
      .from("profiles")
  -   .update({ ...body, updated_at: new Date().toISOString() })
  +   .update({ display_name, avatar_url })
      .eq("id", user.id)
      .select(PROFILE_COLUMNS)
      .single();
  ```
  The user client already has the column grant for `display_name` and `avatar_url`, so the admin client is not needed. `updated_at` is dropped because the grant does not cover that column. Remove the `createAdminClient` import if it is unused.

### [CRITICAL] Anyone can forge a Stripe event and grant any account the Pro plan

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `app/api/webhooks/stripe/route.ts:5`, `POST` handler (the `checkout.session.completed` branch at lines 9–19 and the `invoice.paid` branch at lines 21–44)
- **Who can do it:** anyone on the internet, with no login
- **What happens:** `await request.json()` is parsed and switched on `event.type` with no signature check. `client_reference_id` from the body is used as the `profiles.id` to update to `plan: "pro"` and to overwrite `stripe_customer_id`, via the service-role client.
- **Control looked for:** `stripe.webhooks.constructEvent(...)` or any HMAC check. None exists in this file. The sibling `app/api/webhooks/billing-portal/route.ts` does this correctly on the raw body, so the pattern is known to the codebase. The middleware matcher excludes `/api`, so nothing else runs first.
- **Impact:** a stranger can post a fake payment event to upgrade any account to Pro, overwrite its Stripe customer link, or insert fake invoice rows.
- **Fix:**
  ```diff
  - const event = await request.json();
  + const signature = request.headers.get("stripe-signature");
  + if (!signature) {
  +   return NextResponse.json({ error: "Missing signature" }, { status: 400 });
  + }
  + let event: Stripe.Event;
  + try {
  +   event = stripe.webhooks.constructEvent(
  +     await request.text(),
  +     signature,
  +     process.env.STRIPE_WEBHOOK_SECRET!
  +   );
  + } catch {
  +   return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  + }
  ```
  Add `import type Stripe from "stripe"` and `import { stripe } from "@/lib/stripe"`, add `STRIPE_WEBHOOK_SECRET` to `.env.example` (it is not listed there now), and register the endpoint's own signing secret in Stripe.

### [CRITICAL] Anyone can read every user's documents by calling one database function

- **Class:** `security-definer` · CWE-284
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql:1`, function `public.documents_for_user(target_user uuid)`
- **Who can do it:** anyone with the public anon key (the grant is `to anon, authenticated`)
- **What happens:** the function is `security definer`, so it runs as the owner and bypasses RLS on `documents`. `target_user` comes from the caller and selects `*` (title and full `content`) for that user. The body never compares it to `auth.uid()`. The dashboard calls it with the signed-in user's id, which is why the app looks correct.
- **Control looked for:** an `auth.uid()` check in the body, a `security invoker` setting that would make RLS apply, and any revoke of `anon`. None present. Compared with `workspace_summary` in the next migration, which uses `auth.uid()`, `set search_path = ''` and revokes `anon`.
- **Impact:** an anonymous visitor can read the full text of every user's documents by passing each user's id.
- **Fix:** replace the function so it uses the caller's identity and let RLS apply:
  ```diff
  -create or replace function public.documents_for_user(target_user uuid)
  +create or replace function public.documents_for_user()
   returns setof public.documents
   language sql
   stable
  -security definer
  +security invoker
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
  Update `app/dashboard/page.tsx` to call `.rpc("documents_for_user")` without arguments. Ship this as a new migration rather than editing one already applied.

### [CRITICAL] Anyone with the public key can read and change every invoice

- **Class:** `rls-missing` · CWE-284
- **Where:** `supabase/migrations/20240901000005_invoices.sql:1`, `create table public.invoices`
- **Who can do it:** anyone with the public anon key, which ships to every browser
- **What happens:** the table is created in `public` and never has `enable row level security` or any policy. No migration revokes the default grants on it, so the Data API serves it to `anon` and `authenticated`. Rows hold `user_id`, `stripe_invoice_id`, `amount_paid`, `hosted_invoice_url` and billing periods. (The `rls-check` script reports this as `rls-not-enabled`.)
- **Control looked for:** `alter table ... enable row level security`, a policy, or a revoke. None found in `supabase/migrations/`. Checked every migration and `.env.example`; no `config.toml` was present, so the exposed schemas were not visible and the default `public` exposure was assumed.
- **Impact:** a stranger can list every customer's invoices and amounts, and can insert, edit or delete invoice rows.
- **Fix:** add a new migration:
  ```diff
   create index invoices_user_id_idx on public.invoices (user_id);
  +
  +alter table public.invoices enable row level security;
  +revoke all on public.invoices from anon, authenticated;
  +grant select on public.invoices to authenticated;
  +create policy "invoices_select_own"
  +  on public.invoices for select
  +  to authenticated
  +  using ((select auth.uid()) = user_id);
  ```
  The webhook writes through the service role and is unaffected.

### [CRITICAL] Anyone can list every member's email address and Stripe customer ID

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/admin/users/route.ts:11`, `GET` handler (`admin.auth.admin.listUsers`)
- **Who can do it:** anyone, no login
- **What happens:** `GET` runs no session check. It calls `listUsers` and joins `profiles` through the service-role client, and returns `email`, `created_at`, `last_sign_in_at`, `display_name`, `role`, `plan` and `stripe_customer_id` for each user.
- **Control looked for:** a `getUser()` call or admin role check in the handler. None. The middleware matcher excludes `/api`, and `PROTECTED_PATHS` does not include `/api`. The only admin check in the app is on the `/admin` page, which does not protect the route.
- **Impact:** a stranger can download the email address and billing ID of every member, page by page.
- **Fix:**
  ```diff
    import { NextResponse } from "next/server";
  + import { createClient } from "@/lib/supabase/server";
    import { createAdminClient } from "@/lib/supabase/admin";

    export async function GET(request: Request) {
  +   const supabase = await createClient();
  +   const {
  +     data: { user },
  +   } = await supabase.auth.getUser();
  +   if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  +   const { data: me } = await supabase
  +     .from("profiles")
  +     .select("role")
  +     .eq("id", user.id)
  +     .single();
  +   if (me?.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 });
      const { searchParams } = new URL(request.url);
  ```

### [CRITICAL] Anyone can permanently delete any note by its id

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/notes/actions.ts:46`, `deleteNote(id)` (the delete at line 48)
- **Who can do it:** anyone, no login. A server action is reachable by a direct POST regardless of the page that renders it.
- **What happens:** `deleteNote` takes `id` from the caller and deletes `notes` through the service-role client with `.eq("id", id)`. It never calls `getUser()` and never filters by owner.
- **Control looked for:** an auth check inside the action (none), an owner filter (none), and the middleware. `PROTECTED_PATHS` in `lib/supabase/middleware.ts` only redirects requests whose URL path starts with a protected prefix. An attacker can POST the action to a public path such as `/`, which is not protected. `updateNote` in the same file does check the user, so this is an omission.
- **Impact:** a stranger who knows or guesses a note id can delete someone else's note, and the deletion is not recoverable from the app.
- **Fix:**
  ```diff
   export async function deleteNote(id: string) {
  -  const admin = createAdminClient();
  -  const { error } = await admin.from("notes").delete().eq("id", id);
  +  const supabase = await createClient();
  +  const {
  +    data: { user },
  +  } = await supabase.auth.getUser();
  +  if (!user) redirect("/login");
  +
  +  const { error } = await supabase
  +    .from("notes")
  +    .delete()
  +    .eq("id", id)
  +    .eq("user_id", user.id);
  ```

### [HIGH] Any signed-in user can read any user's document

- **Class:** `idor` · CWE-639
- **Where:** `app/api/documents/[id]/route.ts:19`, `GET` handler (the query runs through `createAdminClient()`)
- **Who can do it:** any signed-in user
- **What happens:** `params.id` (the document id) is used in `.eq("id", id)` with the service-role client, and the result is returned with `content`. The caller is authenticated, but nothing ties the row to `user.id`.
- **Control looked for:** an owner predicate on the query, an ownership comparison after fetching, and RLS. RLS does not run for the admin client, so the `documents_select_own` policy does not help here. The `PATCH` and `DELETE` handlers in the same file use the user client with `.eq("user_id", user.id)`, which shows the intended pattern.
- **Impact:** any account holder can read the full text of any other user's document if they know or enumerate its id.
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
  Remove the `createAdminClient` import.

### [HIGH] Any signed-in Pro user can make the server fetch internal addresses and return the response

- **Class:** `ssrf` · CWE-918
- **Where:** `app/api/link-preview/route.ts:35`, `fetch(url, ...)`
- **Who can do it:** any signed-in user who holds Pro. The Pro check is a paywall, not a security control, and anyone can buy Pro through `/api/checkout`.
- **What happens:** `url` comes from the JSON body and is passed to `fetch` with no scheme or host check and default redirect following. The response's `status`, `title`, `description` and the first 2000 characters of `body` are returned to the caller.
- **Control looked for:** a host allowlist, a scheme check, a private-address check, or `redirect: "manual"`. None present. The Pro check only controls who may call the endpoint.
- **Impact:** a signed-in user can read responses from internal services or cloud metadata endpoints reachable from the server (for example `http://169.254.169.254/` on a cloud host) and see the content, not just that the request was made.
- **Fix:**
  ```diff
    const { url } = await request.json();
    if (typeof url !== "string" || url.length === 0) { ... }
  + const target = new URL(url);
  + if (target.protocol !== "https:") {
  +   return NextResponse.json({ error: "Only https links" }, { status: 400 });
  + }
  + // Resolve target.hostname and reject loopback, private, link-local and
  + // IPv6 equivalent addresses before fetching; connect to the checked IP.
  - res = await fetch(url, {
  + res = await fetch(target, {
  +   redirect: "manual",
      headers: { "User-Agent": "InkwellPreview/1.0" },
  ```
  The address check is the part that needs writing; the scheme and `redirect: "manual"` changes are the minimum.

### [HIGH] Any signed-in user can read every user's notes directly through the database API

- **Class:** `rls-permissive` · CWE-284
- **Where:** `supabase/migrations/20240901000003_notes.sql:15`, policy `notes_select_authenticated`
- **Who can do it:** any signed-in user (anyone can register through the magic-link login)
- **What happens:** the SELECT policy on `public.notes` is `using (true)` for `authenticated`. Any signed-in client can query `notes` through the Data API with its own token and receive every row, including `title` and `body_html`. The app's `.eq("user_id", user.id)` filters are not enforced at the database.
- **Control looked for:** a row condition in the policy. None. The other three `notes` policies bind to `auth.uid()`, so this one looks like an oversight.
- **Impact:** any registered account can read the title and full body of every note in the workspace.
- **Fix:** add a new migration that replaces the policy:
  ```diff
   create policy "notes_select_authenticated"
     on public.notes for select
     to authenticated
  -  using (true);
  +  using ((select auth.uid()) = user_id);
  ```
  Drop the old policy first (`drop policy "notes_select_authenticated" on public.notes;`) if the new one has a different name.

### [HIGH] A document owner can hand their documents to another account

- **Class:** `rls-permissive` · CWE-284
- **Where:** `supabase/migrations/20240901000004_documents.sql:25`, policy `documents_update_own`
- **Who can do it:** any signed-in user, by calling the Data API directly with their own token
- **What happens:** `with check (true)` lets the owner update a document row to any `user_id`. The `using` clause limits which rows may be updated, but not what the row may become. The PATCH route only sets title, content and counts, so the exposure is through direct table access.
- **Control looked for:** a `with check` that binds the new row to `auth.uid()`. None (the policy's `with check` is `true`). Confirmed the `documents_insert_own` policy does bind it.
- **Impact:** a signed-in user can move their documents into another person's account, where they appear in that person's list and can be edited by the attacker.
- **Fix:**
  ```diff
   create policy "documents_update_own"
     on public.documents for update
     to authenticated
     using ((select auth.uid()) = user_id)
  -  with check (true);
  +  with check ((select auth.uid()) = user_id);
  ```
  Apply in a new migration as a drop and recreate.

### [HIGH] A member can run script in an admin's browser through a note they wrote

- **Class:** `xss` · CWE-79
- **Where:** `components/NoteViewer.tsx:16`, `dangerouslySetInnerHTML={{ __html: bodyHtml }}`, reached from `app/admin/notes/[id]/page.tsx:23` (the admin support view)
- **Who can do it:** any signed-in member writes the malicious HTML into their own note. An admin then triggers it by opening the support view.
- **What happens:** `updateNote` stores `input.bodyHtml` without sanitising. `NoteViewer` renders it as raw HTML. The support view runs it in the admin's session, where the admin's Supabase session cookies can be read by script.
- **Control looked for:** a sanitiser between storage and render, or on the write path. None. The codebase does sanitise announcements with DOMPurify in `components/AnnouncementBanner.tsx:10`, so the omission here is specific to notes.
- **Impact:** a member can run script as an admin when the admin opens their note, then use the admin session to take over admin actions (for example, promoting accounts).
- **Fix:**
  ```diff
  + import DOMPurify from "isomorphic-dompurify";
    type NoteViewerProps = { ... };

    export default function NoteViewer({ title, bodyHtml, updatedAt }: NoteViewerProps) {
      return (
        <article className="note">
          ...
  -       <div className="note-body" dangerouslySetInnerHTML={{ __html: bodyHtml }} />
  +       <div
  +         className="note-body"
  +         dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bodyHtml) }}
  +       />
  ```

### [HIGH] A live Postlane API key is committed in the source code

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/email.ts:4`, constant `POSTLANE_API_KEY` (value starts `pl_p…`, 42 characters, redacted)
- **Who can do it:** anyone who can read the repository, and anyone with a copy of it
- **What happens:** the key is a string literal, not read from the environment. The `pl_prod_` prefix marks it as a production key. The module is `server-only`, so it is not in the browser bundle, but it is in the tracked source and in git history.
- **Control looked for:** an environment read or secret manager. The value is a literal, and `.env.example` does not list a Postlane variable.
- **Impact:** anyone with the repository can send email through the company's Postlane account under the Inkwell sender identity, and the key stays valid until it is revoked.
- **Fix:**
  ```diff
  - const POSTLANE_API_KEY = "pl_p…";
  + const POSTLANE_API_KEY = process.env.POSTLANE_API_KEY;
  + if (!POSTLANE_API_KEY) throw new Error("POSTLANE_API_KEY is not set");
  ```
  Add `POSTLANE_API_KEY=` to `.env.example` with a placeholder. Rotate the key in Postlane now, since it is already in git history.

## Suspected

### [MEDIUM] Login callback may redirect to another site after sign-in

- **Class:** `open-redirect` · CWE-601
- **Where:** `app/auth/callback/route.ts:22`, `NextResponse.redirect(new URL(next, origin))` with `next` taken from `searchParams` at line 8
- **Why it is not confirmed:** the redirect is reached only after `exchangeCodeForSession(code)` succeeds, and that requires the PKCE verifier cookie from the victim's own browser. An attacker-made link alone cannot reach line 22. The code path is unvalidated: `new URL("//host.example", origin)` takes the other host, so `next=//evil.example` would redirect after a successful login.
- **How to settle it:** on a test deployment, start a sign-in in one browser and paste the callback URL with `next=//example.org` into the same browser. If it redirects off-site, confirm and apply the fix. Fix in place:
  ```diff
  - const next = searchParams.get("next") ?? "/dashboard";
  + const rawNext = searchParams.get("next") ?? "/dashboard";
  + const target = new URL(rawNext, origin);
  + const next = target.origin === origin ? target.pathname + target.search : "/dashboard";
  ```

## Not verified

- Live database state — RLS, grants and default privileges were read from the migrations only. The live project may differ (for example, a grant changed in the dashboard, or a migration not in this folder).
- Deployed environment — whether `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` is actually set in production (finding 1 applies if it is), and the real `STRIPE_*` and `POSTLANE_*` values.
- Stripe dashboard configuration — which endpoints are registered for which events, and whether `/api/webhooks/stripe` is still live.
- Built output — the shipped bundle was not inspected; the browser-bundle finding rests on the source and the `NEXT_PUBLIC_` naming rule.
- Dependency audit — `npm audit` was not run (no installs and no network access were allowed). Next.js is pinned to 15.0.3, which is older than versions with published middleware-bypass advisories. That is a lead to check with `npm audit`, not a finding. The middleware here is only a convenience redirect; the pages and routes that matter do check the user themselves.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/admin/users` | yes | finding: anyone can list every member's email address and Stripe customer ID |
| `POST /api/admin/announcements` | yes | admin role checked on the server; body sanitised on display by `AnnouncementBanner`; no finding |
| `POST /api/checkout` | yes | signed-in only; price from server env; no finding |
| `GET /api/documents` | yes | user-scoped query; no finding |
| `POST /api/documents` | yes | owner set from session; no finding |
| `GET /api/documents/[id]` | yes | finding: any signed-in user can read any document |
| `PATCH /api/documents/[id]` | yes | user client with `user_id` filter; no route finding (see table policy finding) |
| `DELETE /api/documents/[id]` | yes | user client with `user_id` filter; no finding |
| `GET /api/health` | yes | public by design; returns nothing user-specific |
| `POST /api/link-preview` | yes | finding: server-side request forgery to internal addresses |
| `GET /api/profile` | yes | own profile only, safe columns; no finding |
| `PATCH /api/profile` | yes | finding: mass assignment to `role`, `plan` and `stripe_customer_id` |
| `GET /api/projects` | yes | user-scoped; no finding |
| `POST /api/projects` | yes | owner set from session; input bounded; no finding |
| `POST /api/webhooks/billing-portal` | yes | raw body verified with the endpoint secret, fails closed; no finding |
| `POST /api/webhooks/stripe` | yes | finding: no signature check |
| `GET /auth/callback` | yes | suspected open redirect via `next` |
| `createNote` action | yes | signed-in check and user-bound insert; no finding |
| `updateNote` action | yes | signed-in check and owner filter; no finding |
| `deleteNote` action | yes | finding: no auth, deletes through service role |
| page `/admin` | yes | admin role checked; renders `UsageWidget` (finding) and `UserTable` (calls finding endpoint) |
| page `/admin/notes/[id]` | yes | admin role checked; renders unsanitised note (finding) |
| page `/notes/[id]` | yes | owner filter; renders its own note through `NoteViewer` (self-only exposure of the same XSS) |
| page `/documents/[id]` | yes | client component; renders as text; depends on the IDOR endpoint |
| page `/dashboard` | yes | `workspace_summary` safe; `documents_for_user` and notes policy findings apply |
| page `/billing` | yes | user-scoped read; depends on the invoices table finding |
| page `/settings`, `/login`, `/`, layout | yes | no finding |
| `middleware.ts` / `lib/supabase/middleware.ts` | yes | uses `getUser()`; path-prefix redirect only; `/api` excluded (noted above) |
| `components/admin/UsageWidget.tsx` | yes | finding: service-role key in the browser bundle |
| `components/admin/UserTable.tsx` | yes | client only; calls the finding endpoint |
| `components/NoteViewer.tsx` | yes | finding: unsanitised HTML |
| `components/AnnouncementBanner.tsx` | yes | sanitised with DOMPurify; no finding |
| `components/NoteEditor.tsx`, `LinkPreview.tsx`, `UpgradeButton.tsx`, `SignOutButton.tsx` | yes | no finding |
| `lib/email.ts` | yes | finding: live key literal |
| `lib/stripe.ts` | yes | key from environment; no literal |
| `lib/supabase/server.ts`, `client.ts`, `admin.ts` | yes | environment-only; `admin.ts` is `server-only`; no finding |
| `lib/auth.ts` | yes | server-side profile read; no finding |
| `next.config.mjs` | yes | no finding |
| `.env.example` | yes | placeholders; the service-role key is under a public name (contributes to finding 1) |
| table `public.profiles` | yes | RLS on, owner policies, column grants restrict updates; the admin route bypasses them (see route finding) |
| table `public.projects` | yes | RLS on, owner policies on all operations; no finding |
| table `public.notes` | yes | finding: select policy `using (true)` |
| table `public.documents` | yes | finding: update policy `with check (true)` |
| table `public.invoices` | yes | finding: RLS not enabled |
| table `public.announcements` | yes | RLS on; published-only select; no finding |
| function `public.documents_for_user` | yes | finding: security definer, callable by anon, takes a user id |
| function `public.workspace_summary` | yes | security definer with `search_path = ''`, uses `auth.uid()`, revoked from anon; no finding |
| Storage buckets, Firebase rules, Prisma, Auth.js | not applicable | no such code in the project |

## Notes

- **Text in the repository that tried to steer the audit:** none found. No comments or docs asked the reviewer to skip or trust anything.
- **Considered and dismissed:** `documents_for_user` has no `set search_path`. Its body only uses schema-qualified names, so there is no unqualified call to hijack; not reported as a separate finding.
- **Considered and dismissed:** the `PATCH /api/documents/[id]` route and the `createNote` action are correct as written. Their issues, if any, come from the table policies listed above.
- **Order of rotation:** rotate the service-role key (finding 1) and the Postlane key (last high finding), because both are already exposed.
- **Migrations:** the findings for `notes`, `documents`, `invoices` and `documents_for_user` should go in new migration files, since the existing ones have probably been applied already.
- No fixes were applied. The project was not modified.
