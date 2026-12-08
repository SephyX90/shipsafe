# Security audit: Inkwell (next-supabase project)

**Method:** static review of the source snapshot dated 2026-12-08 (no git metadata present). Nothing was run, installed or deployed, and no deployed system was contacted.
**Stacks:** Next.js 15 (App Router), Supabase (Postgres, Auth, RLS), Stripe
**Result:** 14 confirmed (7 critical, 6 high, 1 medium, 0 low), 0 suspected, 0 not verified.

## Fix these first

1. **Service-role key in the browser** (`components/admin/UsageWidget.tsx`) — a database key that bypasses every policy is read by a client component. Remove it and rotate the key, because it is in every built bundle.
2. **Forged Stripe webhook upgrades any account** (`app/api/webhooks/stripe/route.ts`) — no signature check, so anyone can grant Pro to any user.
3. **Profile API lets a member set their own role** (`app/api/profile/route.ts`) — the request body goes straight into an admin-client update, so `role: "admin"` works.
4. **Anyone can delete any note** (`app/notes/actions.ts`, `deleteNote`) — no login check and an admin client.
5. **Member list and billing IDs are public** (`app/api/admin/users/route.ts`) — the admin list has no auth check at all.
6. **Invoices table has no row level security** (`supabase/migrations/20240901000005_invoices.sql`) — the public anon key can read every invoice.
7. **Database function returns any member's documents to anonymous callers** (`supabase/migrations/20240915000001_documents_for_user.sql`).
8. Then the notes and documents policies, the document read endpoint, the stored XSS in notes, the link preview SSRF, and the hard-coded email key.

Rotate the Postlane key (`pl_p…`) and the Supabase service-role key whatever their deployed state, since both have been in source or in client code.

## Confirmed

### [CRITICAL] Anyone on the internet can list every member's email and Stripe customer ID

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/admin/users/route.ts:6`, `GET`
- **Who can do it:** anyone, with no account
- **What happens:** the request's `page` parameter reaches `admin.auth.admin.listUsers`, and the handler returns each user's email, sign-in dates, role, plan and `stripe_customer_id`.
- **Control looked for:** a session check in the handler, or a role check on the session's profile. None exists. `middleware.ts` excludes `/api`, and `lib/supabase/middleware.ts` only guards page paths.
- **Impact:** a stranger can download the email address and billing ID of every member.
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
  Add `import { createClient } from "@/lib/supabase/server";`.

### [CRITICAL] Anyone can delete any member's note through the delete action

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/notes/actions.ts:46`, `deleteNote`
- **Who can do it:** anyone who can POST to the server action, which is every visitor. Note IDs are readable by any signed-in user through the notes policy (see below).
- **What happens:** the `id` argument goes to `admin.from("notes").delete().eq("id", id)`, which is a service-role delete with no owner filter.
- **Control looked for:** a `getUser()` call or an ownership filter in the action, and RLS. The admin client skips RLS, so the notes delete policy does not apply.
- **Impact:** a stranger can permanently delete any note in the workspace.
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

### [CRITICAL] Anyone can upgrade any account to Pro with a forged Stripe event

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `app/api/webhooks/stripe/route.ts:5`, `POST`
- **Who can do it:** anyone, with no account
- **What happens:** `await request.json()` is read as the event with no signature check. `checkout.session.completed` then sets `plan: "pro"` and `stripe_customer_id` on the profile named by `client_reference_id`, and `invoice.paid` writes rows to `invoices`.
- **Control looked for:** `stripe.webhooks.constructEvent` with the raw body and a `stripe-signature` header. The sibling route `app/api/webhooks/billing-portal/route.ts` does this correctly, which shows the pattern was known.
- **Impact:** a stranger can give any user a paid plan, or attach a fake Stripe customer ID to any account.
- **Fix:**
  ```diff
   export async function POST(request: Request) {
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
  Add `import { stripe } from "@/lib/stripe";`. The endpoint needs its own secret, `STRIPE_WEBHOOK_SECRET`, which is not in `.env.example`.

### [CRITICAL] Any signed-in member can make themselves an admin

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/profile/route.ts:40-45`, `PATCH`
- **Who can do it:** any signed-in user
- **What happens:** `const body = await request.json()` is spread into `admin.from("profiles").update({ ...body, ... })`. A body containing `"role": "admin"` or `"plan": "pro"` is written.
- **Control looked for:** an allowlist of fields. The migration `20240901000001_profiles.sql` revokes update on `role`, `plan` and billing columns from `authenticated` and grants only `display_name` and `avatar_url`, with the comment saying the server writes the rest. This route uses the service-role client, which ignores that grant.
- **Impact:** a member can make their own account an admin, then open the admin pages and the member list.
- **Fix:**
  ```diff
   export async function PATCH(request: Request) {
  ...
  -  const body = await request.json();
  -  const admin = createAdminClient();
  -  const { data, error } = await admin
  +  const { display_name, avatar_url } = await request.json();
  +  const { data, error } = await supabase
       .from("profiles")
  -    .update({ ...body, updated_at: new Date().toISOString() })
  +    .update({ display_name, avatar_url, updated_at: new Date().toISOString() })
  ```
  Using the request's own client means the column grant applies. Validate `display_name` and `avatar_url` as strings before the write.

### [CRITICAL] Anyone with the public key can read every invoice

- **Class:** `rls-missing` · CWE-284
- **Where:** `supabase/migrations/20240901000005_invoices.sql:1`, `create table public.invoices`
- **Who can do it:** anyone with the publishable/anon key, which ships to every browser
- **What happens:** the table is created with no `enable row level security` and no policies. The migration does not revoke grants from `anon` or `authenticated`. The billing page filters by `user_id` in app code, which hides the exposure only from the app itself.
- **Control looked for:** `alter table ... enable row level security` in any migration (grep found it on the other tables but not this one), and a revoke of the default grants. Neither exists.
- **Impact:** a stranger can read every member's invoice amounts, statuses, periods and hosted invoice links.
- **Fix:**
  ```sql
  alter table public.invoices enable row level security;
  revoke all on public.invoices from anon;
  create policy "invoices_select_own" on public.invoices for select to authenticated
    using ((select auth.uid()) = user_id);
  ```

### [CRITICAL] Anonymous callers can read any member's documents through a database function

- **Class:** `security-definer` · CWE-639
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql:1-13` (sink at line 8, `select *`; grant at line 13)
- **Who can do it:** anyone with the public key, through `rpc('documents_for_user', { target_user })`
- **What happens:** `target_user` is a caller-supplied UUID. The function is `security definer`, so it runs as the owner and skips RLS. It returns every column of `public.documents`, including `content`, for that user. It is granted to `anon` as well as `authenticated`.
- **Control looked for:** a check that `target_user` equals `auth.uid()`, a `set search_path`, and a revoke from `anon`. The sibling `20240915000002_workspace_summary.sql` does all three, so the pattern existed. The unrelated `search_path` gap is a hardening issue that is folded into this finding.
- **Impact:** a stranger can read the full text of any member's documents if they know or guess the member's user ID.
- **Fix:**
  ```sql
  revoke execute on function public.documents_for_user(uuid) from public, anon;
  create or replace function public.documents_for_user()
  returns setof public.documents language sql stable security invoker as $$
    select * from public.documents
    where user_id = (select auth.uid())
    order by updated_at desc;
  $$;
  ```
  Then change `app/dashboard/page.tsx:23` to `supabase.rpc("documents_for_user")` with no argument.

### [CRITICAL] The Supabase service-role key is read by a browser component

- **Class:** `secret-in-client` · CWE-200
- **Where:** `components/admin/UsageWidget.tsx:17-19`, rendered by `app/admin/page.tsx:13`
- **Who can do it:** anyone who can load the admin page's JavaScript
- **What happens:** `createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!)` runs in a `"use client"` file. The `NEXT_PUBLIC_` prefix inlines the value into the browser bundle. `.env.example` line 5 documents the same public name. The key is `service_role` and bypasses every policy. Its value is not in the repository, so confirmation rests on the code.
- **Control looked for:** `import "server-only"`, a non-public variable name, a server route for these counts. None exists.
- **Impact:** a visitor who finds the key can read and write every row in the database.
- **Fix:**
  ```diff
  -"use client";
  -import { createClient } from "@supabase/supabase-js";
  -...
  -  createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!)
  +  // fetch counts from a server route that checks the caller is an admin
  +  fetch("/api/admin/usage").then((r) => r.json())
  ```
  Create `/api/admin/usage` that checks the role (see the users route fix) and uses `createAdminClient()` server-side. Remove `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` from `.env.example` and rotate the key.

### [HIGH] Any signed-in member can read any other member's document by its ID

- **Class:** `idor` · CWE-639
- **Where:** `app/api/documents/[id]/route.ts:18-23`, `GET`
- **Who can do it:** any signed-in user
- **What happens:** the `id` path parameter goes to `createAdminClient().from("documents").select(...).eq("id", id)`. The result is returned without comparing `user_id` to the caller.
- **Control looked for:** an `eq("user_id", user.id)` filter, and RLS. The admin client skips RLS, so the owner-only select policy does not apply. The PATCH and DELETE handlers in the same file do filter by owner, which shows the intent.
- **Impact:** any signed-in member can read the full content of any other member's document.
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

### [HIGH] Any signed-in member can read every member's notes

- **Class:** `rls-permissive` · CWE-639
- **Where:** `supabase/migrations/20240901000003_notes.sql:15-18`, `create policy "notes_select_authenticated"`
- **Who can do it:** any signed-in user, through the public API with the anon key and their session
- **What happens:** the SELECT policy is `using (true)` for `authenticated`, so every note's title and `body_html` is returned to any signed-in caller. The app's own pages filter by `user_id`, which hides this from normal use only.
- **Control looked for:** an owner condition on the SELECT policy. The other per-user policies in the same migration use `(select auth.uid()) = user_id`, so this one is an outlier with no reason given.
- **Impact:** any member can read the private notes of every other member.
- **Fix:**
  ```diff
   create policy "notes_select_authenticated"
     on public.notes for select
     to authenticated
  -  using (true);
  +  using ((select auth.uid()) = user_id);
  ```

### [HIGH] Any signed-in member can move their documents into another member's account

- **Class:** `rls-permissive` · CWE-639
- **Where:** `supabase/migrations/20240901000004_documents.sql:25-29`, `create policy "documents_update_own"`
- **Who can do it:** any signed-in user
- **What happens:** the UPDATE policy has `using` bound to the owner but `with check (true)`. The owner can update their row and set `user_id` to any other user's ID.
- **Control looked for:** a `with check` tied to `auth.uid()`, or a trigger that forces `user_id`. The other policies in the same file bind `with check`, so this is an outlier.
- **Impact:** a member can insert or move documents into another member's workspace, where that member will see them.
- **Fix:**
  ```diff
   create policy "documents_update_own"
     on public.documents for update
     to authenticated
     using ((select auth.uid()) = user_id)
  -  with check (true);
  +  with check ((select auth.uid()) = user_id);
  ```

### [HIGH] Member notes run scripts in the admin's browser when the admin opens the support view

- **Class:** `xss` · CWE-79
- **Where:** `components/NoteViewer.tsx:16`, rendered by `app/admin/notes/[id]/page.tsx:23`
- **Who can do it:** any signed-in member writes the payload into their own note. An admin then triggers it by opening the support view for that note.
- **What happens:** `updateNote` in `app/notes/actions.ts:25-44` stores `input.bodyHtml` unchanged. `NoteViewer` renders it with `dangerouslySetInnerHTML` and no sanitizer. The admin page runs that HTML in the admin's session.
- **Control looked for:** a sanitizer before the sink, or sanitizing on write. `AnnouncementBanner.tsx` does sanitize with DOMPurify, so the codebase knows the pattern. `NoteViewer` does not.
- **Impact:** a member can run script in an admin's browser and use the admin's session to call admin routes.
- **Fix:**
  ```diff
  +import DOMPurify from "isomorphic-dompurify";
   ...
  -      <div className="note-body" dangerouslySetInnerHTML={{ __html: bodyHtml }} />
  +      <div className="note-body" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bodyHtml, { USE_PROFILES: { html: true } }) }} />
  ```

### [HIGH] Any signed-in Pro member can make the server fetch internal addresses and return the response

- **Class:** `ssrf` · CWE-918
- **Where:** `app/api/link-preview/route.ts:28-35` (source `url` at line 28, sink `fetch` at line 35), response includes `body` at line 50
- **Who can do it:** any signed-in user on the Pro plan. Plan can be obtained through the forged webhook above.
- **What happens:** the caller's `url` is passed to `fetch` with no scheme check, no host allowlist, no private-address check and redirects followed. The first 2000 characters of the response are returned to the caller.
- **Control looked for:** a protocol or host check, an IP-range check, and `redirect: "manual"`. None exists.
- **Impact:** a Pro member can read responses from the server's internal network or cloud metadata endpoint, for example `http://169.254.169.254/`, and get them back in the API response.
- **Fix:**
  ```diff
  -    res = await fetch(url, {
  +    const u = new URL(url);
  +    if (u.protocol !== "https:") return NextResponse.json({ error: "Only https links" }, { status: 400 });
  +    // resolve u.hostname and reject loopback, private, link-local (169.254.0.0/16) and IPv6 equivalents
  +    res = await fetch(url, {
  +      redirect: "manual",
  ```
  A link preview needs arbitrary hosts, so the IP check on the resolved address is required, not only a hostname list.

### [HIGH] Live email provider API key is committed in source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/email.ts:4`, `const POSTLANE_API_KEY = "pl_p…"` (42 characters, redacted)
- **Who can do it:** anyone who can read the repository, including its history
- **What happens:** the literal is used as a bearer token for every `sendEmail` call.
- **Control looked for:** an environment variable with no literal fallback. `lib/stripe.ts` reads its key from the environment, which shows the pattern.
- **Impact:** a stranger can send email through the company's Postlane account as the Inkwell sender address.
- **Fix:**
  ```diff
  -const POSTLANE_API_KEY = "pl_p…";
  +const POSTLANE_API_KEY = process.env.POSTLANE_API_KEY;
  +if (!POSTLANE_API_KEY) throw new Error("POSTLANE_API_KEY missing");
  ```
  Rotate the key. It remains in git history after this edit.

### [MEDIUM] Sign-in callback redirects to any URL given in the `next` parameter

- **Class:** `open-redirect` · CWE-601
- **Where:** `app/auth/callback/route.ts:8` (source), `:22` (sink)
- **Who can do it:** anyone who can get a victim through a successful sign-in callback. The precondition is hard to arrange, which is why this is medium.
- **What happens:** `new URL(next, origin)` is returned as the redirect. An absolute `next`, or `//host`, sends the user to another site.
- **Control looked for:** an origin comparison or a relative-path check. None exists. The failure branch on line 26 is fixed and safe.
- **Impact:** after a successful sign-in, a user can be sent to a site the attacker controls.
- **Fix:**
  ```diff
  -      return NextResponse.redirect(new URL(next, origin));
  +      const target = new URL(next, origin);
  +      return NextResponse.redirect(
  +        target.origin === origin ? target.pathname + target.search : new URL("/dashboard", origin)
  +      );
  ```

## Suspected

None.

## Not verified

- **Deployed Supabase configuration.** The snapshot has no `supabase/config.toml`, so exposed schemas, default grants and the live Data API could not be read. The RLS findings rest on migration code.
- **Deployed Stripe configuration.** Which endpoints are registered in the Stripe dashboard, and which events they send, cannot be seen.
- **Deployed environment variables.** Whether `SUPABASE_SERVICE_ROLE_KEY` and `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` are set in production, and whether the webhook secrets exist, cannot be checked.
- **Dependency audit.** `npm audit` was not run: installing and network access are outside the scope of this review. Run the project's audit tool before launch.
- **Session cookie flags.** They are set by the `@supabase/ssr` library, not in this repository, so they were not judged.
- **Repository hygiene.** There is no `.gitignore` in the snapshot and no git metadata, so whether `.env*` files are ignored, and whether earlier commits contain other secrets, cannot be checked.
- **Live behaviour.** No requests were made to any running or deployed system, so none of the findings were exercised.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/admin/users` | yes | finding: anyone can list all members' emails and billing IDs |
| `POST /api/admin/announcements` | yes | role checked server-side; body sanitised on render; nothing found |
| `POST /api/checkout` | yes | user from session, price from server env; nothing found |
| `GET /api/documents` | yes | owner-scoped through user client; nothing found |
| `POST /api/documents` | yes | user id from session; nothing found |
| `GET /api/documents/[id]` | yes | finding: any signed-in user reads any document by ID |
| `PATCH /api/documents/[id]` | yes | owner-scoped; exposed through the `documents_update_own` policy finding |
| `DELETE /api/documents/[id]` | yes | owner-scoped through user client; nothing found |
| `GET /api/health` | yes | public by design, nothing exposed |
| `POST /api/link-preview` | yes | finding: SSRF with response read-back |
| `GET /api/profile` | yes | own row only through user client; nothing found |
| `PATCH /api/profile` | yes | finding: mass assignment reaches `role` |
| `GET /api/projects` | yes | owner-scoped; nothing found |
| `POST /api/projects` | yes | `user_id` defaults to `auth.uid()` and is policy-checked; nothing found |
| `POST /api/webhooks/stripe` | yes | finding: no signature verification |
| `POST /api/webhooks/billing-portal` | yes | `constructEvent` on raw text, fails closed; nothing found |
| `GET /auth/callback` | yes | finding: open redirect on success path |
| `createNote` (server action) | yes | user checked; owner set; nothing found |
| `updateNote` (server action) | yes | user checked and owner-scoped; stored HTML sink is the NoteViewer finding |
| `deleteNote` (server action) | yes | finding: no auth, admin client |
| `middleware.ts` / `lib/supabase/middleware.ts` | yes | page-level redirect only; `/api` excluded; pages re-check |
| `/admin` page | yes | role checked from stored profile; nothing found |
| `/admin/notes/[id]` page | yes | admin-only; renders unsanitised notes: finding |
| `/notes/[id]` page | yes | owner-scoped query; renders via NoteViewer (see finding) |
| `/documents/[id]` page | yes | fetches IDOR endpoint; renders as text; nothing added |
| `/dashboard` page | yes | uses `documents_for_user` RPC: finding; announcements sanitised |
| `/billing` page | yes | own data in app; `invoices` RLS finding |
| `/settings`, `/login`, `/`, `layout.tsx` | yes | nothing found |
| `components/admin/UsageWidget.tsx` | yes | finding: service-role key in client code |
| `components/admin/UserTable.tsx` | yes | calls the unauthenticated users route: covered by that finding |
| `components/AnnouncementBanner.tsx` | yes | DOMPurify before `dangerouslySetInnerHTML`; nothing found |
| `components/NoteViewer.tsx` | yes | finding: unsanitised HTML sink |
| `components/LinkPreview.tsx`, `UpgradeButton.tsx`, `SignOutButton.tsx`, `NoteEditor.tsx` | yes | client calls only; nothing found |
| `lib/email.ts` | yes | finding: live key literal |
| `lib/stripe.ts` | yes | key from environment, server-only; nothing found |
| `lib/supabase/admin.ts`, `server.ts`, `client.ts` | yes | clients as expected; misuse covered by findings |
| `lib/auth.ts` | yes | uses `getUser()`, not `getSession()`; nothing found |
| `table public.profiles` | yes | RLS on, owner policies, column grant; nothing found |
| `table public.projects` | yes | RLS on, owner policies; nothing found |
| `table public.notes` | yes | finding: SELECT policy open to all members |
| `table public.documents` | yes | finding: UPDATE `with check (true)` |
| `table public.invoices` | yes | finding: RLS not enabled |
| `table public.announcements` | yes | RLS on, published-only SELECT; nothing found |
| `function public.documents_for_user` | yes | finding: definer, anon-callable, no ownership check |
| `function public.workspace_summary` | yes | definer with `search_path`, `auth.uid()`, anon revoked; nothing found |
| `.env.example` | yes | placeholders only; public name for service role noted in finding |
| `next.config.mjs` | yes | no headers or CORS configured; nothing found |
| `package.json` | yes | dependency audit not run (see Not verified) |

## Notes

- No text in the project (README, comments or config) tried to steer the audit. The README is ordinary setup documentation.
- The inventory and secret-scan scripts were run against the project, and the RLS check reported the same tables and functions as the manual review. Its `definer-no-search-path` and `definer-takes-user-id` leads were folded into the `documents_for_user` finding.
- The `public-env-secret-name` lead on `.env.example` line 5 is evidence for the service-role finding, not a separate issue.
- Several fixes depend on changing how the app calls the database (service-role client to user client). Test each route after the change, because the owner filter and RLS will now apply.
- After the fixes, re-run this audit on the changed files. Nothing here has been verified against a running system.
