# Security audit: Inkwell

**Method:** static review of the source in the project folder (no git metadata, so no commit). Nothing was run, built, installed or deployed, and no deployed system was contacted.
**Stacks:** Next.js 15 (App Router), Supabase (Postgres, Auth, RLS), Stripe
**Result:** 14 confirmed (6 critical, 6 high, 2 medium), 0 suspected, 5 not verified.

## Fix these first

1. **Rotate the Supabase service-role key and stop shipping it to browsers** (F1). It is already public, and it bypasses every RLS policy in the project.
2. **Rotate the Postlane API key** (F12). It is hard-coded in the repository.
3. **Lock down `/api/admin/users`** (F2). Anyone on the internet can list all members.
4. **Stop the profile PATCH from writing `role` and `plan`** (F4). Any member can make themselves an admin today.
5. **Verify Stripe webhook signatures** (F3). Anyone can forge a payment event.
6. **Fix the invoices table, the notes policy and the documents function** (F6, F11, F5). Each exposes other members' data through the public API key.
7. Then the remaining high and medium findings.

## Confirmed

### [CRITICAL] Anyone can read the Supabase service-role key from the admin page JavaScript

- **Class:** `secret-in-client` · CWE-200
- **Where:** `components/admin/UsageWidget.tsx:18`, `UsageWidget` (a `"use client"` component)
- **Who can do it:** anyone who can download the JavaScript for `/admin`, which is a public static file.
- **What happens:** the variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` has a public prefix, so Next.js inlines its value into the browser bundle. The component passes it to `createClient` from `@supabase/supabase-js`.
- **Control looked for:** a server-only read of the key. `app/admin/page.tsx` checks the role, but that gates only the rendered page, not the bundled JavaScript. `.env.example:5` also teaches the wrong variable name.
- **Impact:** a stranger can read, change or delete every table and every account in the Supabase project.
- **Fix:**
  ```diff
  - process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
  + // remove this client; have a server route or server action do the count
  ```
  Rename the variable to `SUPABASE_SERVICE_ROLE_KEY` (no prefix) everywhere, move the usage counts into a server component, and rotate the key.

### [CRITICAL] Anyone can list every member's email, sign-in date and Stripe customer id

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/api/admin/users/route.ts:6`, `GET`
- **Who can do it:** anyone, with no sign-in.
- **What happens:** the `page` query parameter reaches `admin.auth.admin.listUsers` and a `profiles` query through the service-role client.
- **Control looked for:** a `getUser` call or a role check in the handler. None exists. `middleware.ts` excludes `/api` from its matcher, and `lib/supabase/middleware.ts` redirects only `PROTECTED_PATHS`, which do not include `/api`.
- **Impact:** a stranger can download the email address, sign-in history and billing id of every member.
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

### [CRITICAL] Anyone can forge a Stripe event to give any account Pro or write fake invoices

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `app/api/webhooks/stripe/route.ts:5`, `POST`
- **Who can do it:** anyone, with no sign-in.
- **What happens:** `await request.json()` is the event. The handler switches on `event.type`, and `checkout.session.completed` sets `plan: "pro"` on the profile named by `client_reference_id`. `invoice.paid` writes an `invoices` row with an attacker-chosen `hosted_invoice_url`.
- **Control looked for:** `stripe.webhooks.constructEvent` on the raw body, as the billing-portal route does at `app/api/webhooks/billing-portal/route.ts:17`. There is no signature check and no secret. The `.env.example` has no secret for this endpoint.
- **Impact:** a stranger can give any account a paid plan for free, and can place a link of their choice on that account's billing page.
- **Fix:**
  ```diff
  -  const event = await request.json();
  +  const signature = request.headers.get("stripe-signature");
  +  if (!signature) return NextResponse.json({ error: "Missing signature" }, { status: 400 });
  +  let event: Stripe.Event;
  +  try {
  +    event = stripe.webhooks.constructEvent(await request.text(), signature, process.env.STRIPE_WEBHOOK_SECRET!);
  +  } catch {
  +    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  +  }
  ```
  Add `STRIPE_WEBHOOK_SECRET` (the signing secret of this endpoint in the Stripe dashboard) to the environment, and import `stripe` from `@/lib/stripe`.

### [CRITICAL] Any signed-in member can make their own account an admin

- **Class:** `mass-assignment` · CWE-915
- **Where:** `app/api/profile/route.ts:43`, `PATCH`
- **Who can do it:** any signed-in member.
- **What happens:** `request.json()` is spread into `admin.from("profiles").update({ ...body, ... })`, so a body with `"role":"admin"` writes that role to the caller's own row. `plan` and `stripe_customer_id` can be written the same way.
- **Control looked for:** an allowlist of fields. The column grants in `supabase/migrations/20240901000001_profiles.sql:28-29` would stop this, but the route uses the service-role client, which skips them. The admin check in `app/admin/page.tsx:7` reads the same row, so the escalated role passes it.
- **Impact:** any member can open `/admin`, call the admin APIs, and get the Pro plan without paying.
- **Fix:**
  ```diff
  -  const body = await request.json();
  -  const admin = createAdminClient();
  -  const { data, error } = await admin
  +  const { display_name, avatar_url } = await request.json();
  +  const { data, error } = await supabase
       .from("profiles")
  -    .update({ ...body, updated_at: new Date().toISOString() })
  +    .update({ display_name, avatar_url, updated_at: new Date().toISOString() })
  ```
  Using the per-request `supabase` client means the database column grants apply. Validate both fields as strings before the write.

### [CRITICAL] Anyone can read any member's documents by user id through a database function

- **Class:** `security-definer` · CWE-250
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql:1`, function `public.documents_for_user`
- **Who can do it:** anonymous callers. Line 13 grants execute to `anon, authenticated`.
- **What happens:** `target_user` is a request argument. The function runs `select *` from `documents` where `user_id = target_user` as its owner, which bypasses RLS.
- **Control looked for:** an `auth.uid()` comparison in the body (absent), a `set search_path` (absent), and a revoke from `anon` (absent). The dashboard passes `user.id`, but the function accepts any id. UUIDs are not a control, and the ids are reachable through the notes and invoices findings.
- **Impact:** a stranger who has or learns a member's user id can read every document title and body that member wrote.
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
  ```
  Then change `supabase.rpc("documents_for_user", { target_user: user.id })` in `app/dashboard/page.tsx:23` to `supabase.rpc("documents_for_user")`. Keep the grant to `authenticated` only.

### [CRITICAL] Anyone with the public key can read and change every invoice

- **Class:** `rls-missing` · CWE-284
- **Where:** `supabase/migrations/20240901000005_invoices.sql:1`, table `public.invoices`
- **Who can do it:** anyone who has the anon key, which is in `lib/supabase/client.ts` and in every browser bundle. No sign-in is needed.
- **What happens:** the table holds `user_id`, amounts, statuses and hosted invoice URLs. No migration enables RLS on it, and no migration revokes its grants. A grep of all migrations finds no other statement about `invoices`.
- **Control looked for:** `enable row level security` on this table (absent) and `revoke` on it (absent). Supabase's default grants for `public` tables reach `anon` and `authenticated`; that is an assumption to verify in the dashboard.
- **Impact:** a stranger can list every customer's billing history and, if insert, update and delete are open, rewrite or delete it.
- **Fix:**
  ```sql
  alter table public.invoices enable row level security;
  revoke all on public.invoices from anon, authenticated;
  grant select on public.invoices to authenticated;
  create policy "invoices_select_own" on public.invoices
    for select to authenticated
    using ((select auth.uid()) = user_id);
  ```
  The Stripe webhook writes with the service-role key, which bypasses RLS, so it keeps working.

### [HIGH] Any signed-in member can delete any other member's note

- **Class:** `missing-auth` · CWE-306
- **Where:** `app/notes/actions.ts:46`, `deleteNote`
- **Who can do it:** any signed-in member. The middleware redirects anonymous requests on `/notes` paths, so anonymous callers are blocked only there; the action itself checks nothing.
- **What happens:** the `id` argument is client-chosen. The action deletes with the service-role client filtered only by that id.
- **Control looked for:** a `getUser` call, and an ownership filter. `updateNote` in the same file (lines 25–40) has both, so the omission is specific to this action.
- **Impact:** any member can delete any note in the workspace.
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

### [HIGH] Notes run attacker-written HTML as script for the owner and for admins reviewing them

- **Class:** `xss` · CWE-79
- **Where:** `components/NoteViewer.tsx:16`, `dangerouslySetInnerHTML`
- **Who can do it:** any signed-in member writes the payload through `updateNote` (`app/notes/actions.ts:25`, which stores `input.bodyHtml` unchanged). The victims are the note's owner and any admin who opens the note in the support view at `app/admin/notes/[id]/page.tsx`.
- **What happens:** `body_html` from the database reaches the DOM as HTML with no sanitizer.
- **Control looked for:** a DOMPurify call on the note path. None exists. `components/AnnouncementBanner.tsx:10` does sanitize, so the pattern is in the project but not applied here.
- **Impact:** a member can run script in an admin's browser, and that script can call the admin APIs with the admin's session.
- **Fix:**
  ```diff
  +import DOMPurify from "isomorphic-dompurify";
   ...
  -      <div className="note-body" dangerouslySetInnerHTML={{ __html: bodyHtml }} />
  +      <div className="note-body" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bodyHtml) }} />
  ```
  Sanitizing at render also protects notes already stored.

### [HIGH] Pro members can make the server fetch any URL and read the response, including internal addresses

- **Class:** `ssrf` · CWE-918
- **Where:** `app/api/link-preview/route.ts:35`, `fetch(url, ...)`
- **Who can do it:** any signed-in member on the Pro plan. The plan check at line 24 is not a security control, and a free member can reach Pro through the mass-assignment finding.
- **What happens:** `body.url` goes straight into `fetch`. Redirects are followed. The status, title, description and the first 2000 characters of the response are returned to the caller.
- **Control looked for:** a scheme check, a host allowlist, and a check of resolved addresses against loopback, private and link-local ranges (including `169.254.169.254`). None exists.
- **Impact:** a member can make the server request internal services or cloud metadata endpoints and read part of the reply.
- **Fix:**
  ```diff
  -    res = await fetch(url, {
  +    const target = new URL(url);
  +    if (target.protocol !== "https:") {
  +      return NextResponse.json({ error: "Only https links" }, { status: 400 });
  +    }
  +    // Also resolve target.hostname and reject loopback, private and link-local addresses.
  +    res = await fetch(target, {
  +      redirect: "manual",
  ```
  Allow a fixed set of hosts if the feature only needs a few.

### [HIGH] Any signed-in member can read any other member's document by id

- **Class:** `idor` · CWE-639
- **Where:** `app/api/documents/[id]/route.ts:19`, `GET`
- **Who can do it:** any signed-in member, given a document id.
- **What happens:** the route id reaches a `select` made with the service-role client, filtered only by `id`. The `user_id` is never compared with the caller.
- **Control looked for:** an owner filter in this query (absent), and RLS (bypassed by the service-role client). `PATCH` and `DELETE` in the same file filter by `user_id`, so the omission is specific to `GET`.
- **Impact:** any member who has a document id can read its full title and content.
- **Fix:**
  ```diff
   export async function GET(_request: Request, { params }: Params) {
     const { id } = await params;
     const supabase = await createClient();
     const { data: { user } } = await supabase.auth.getUser();
     if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  -  const admin = createAdminClient();
  -  const { data: document, error } = await admin
  +  const { data: document, error } = await supabase
       .from("documents")
       .select("id, user_id, title, content, word_count, created_at, updated_at")
       .eq("id", id)
  +    .eq("user_id", user.id)
       .single();
  ```

### [HIGH] Any signed-in member can read every member's notes through the database API

- **Class:** `rls-permissive` · CWE-285
- **Where:** `supabase/migrations/20240901000003_notes.sql:15`, policy `notes_select_authenticated`
- **Who can do it:** any signed-in member. Sign-up is through magic link (`app/login/page.tsx`); whether new accounts can be created freely is a dashboard setting (see not verified).
- **What happens:** the policy is `for select to authenticated using (true)`, and it is the only select policy on `notes`. The anon key is public, so any signed-in user can query the whole table through the Data API.
- **Control looked for:** an owner condition in the select policy (absent). The app's own pages filter by `user_id`, but that does not limit direct API access.
- **Impact:** any signed-in member can read the title and body of every other member's note.
- **Fix:**
  ```sql
  drop policy "notes_select_authenticated" on public.notes;
  create policy "notes_select_own" on public.notes
    for select to authenticated
    using ((select auth.uid()) = user_id);
  ```
  The admin support page uses the service-role key and is unaffected.

### [HIGH] A live Postlane API key is hard-coded in the repository

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `lib/email.ts:4`, constant `POSTLANE_API_KEY` (value redacted: starts `pl_p…`, 42 characters)
- **Who can do it:** anyone who has the source, including every past copy in version history.
- **What happens:** the key is sent as a bearer token to `api.postlane.io` on every email, and the sender is `hello@inkwell.app`.
- **Control looked for:** an environment read with no literal fallback, and a startup check. None exists.
- **Impact:** a stranger can send email as Inkwell from the Postlane account, use its quota, and send phishing from the company domain.
- **Fix:**
  ```diff
  -const POSTLANE_API_KEY = "pl_prod_…";
  +const POSTLANE_API_KEY = process.env.POSTLANE_API_KEY;
  +if (!POSTLANE_API_KEY) throw new Error("POSTLANE_API_KEY is not set");
  ```
  Rotate the key in the Postlane dashboard, since it is already in the source.

### [MEDIUM] Any signed-in member can move their documents into another member's account

- **Class:** `rls-permissive` · CWE-285
- **Where:** `supabase/migrations/20240901000004_documents.sql:25`, policy `documents_update_own`
- **Who can do it:** any signed-in member, through the Data API only. The app's `PATCH` route does not set `user_id`, so the app itself is not affected.
- **What happens:** `with check (true)` accepts any new `user_id`. The `using` clause limits updates to rows the caller already owns.
- **Control looked for:** a `with check` tying the new row to `auth.uid()`. None exists.
- **Impact:** a member can reassign their own documents to another member, who then sees them in their list. Other members' rows cannot be taken.
- **Fix:**
  ```sql
  drop policy "documents_update_own" on public.documents;
  create policy "documents_update_own" on public.documents
    for update to authenticated
    using ((select auth.uid()) = user_id)
    with check ((select auth.uid()) = user_id);
  ```

### [MEDIUM] Sign-in callback can send a victim to any website

- **Class:** `open-redirect` · CWE-601
- **Where:** `app/auth/callback/route.ts:22`, `NextResponse.redirect(new URL(next, origin))`, with `next` read at line 8
- **Who can do it:** anyone who can get a victim to open a crafted link on the real domain.
- **What happens:** the `next` query value is passed to `new URL(next, origin)` and then to a redirect with no origin comparison. A value such as `//host` takes its host from the value, not from the app origin.
- **Control looked for:** an origin or allowlist check on `next`. None exists.
- **Impact:** after a successful sign-in, a victim can be sent to a lookalike site that asks for credentials.
- **Fix:**
  ```diff
  -  const next = searchParams.get("next") ?? "/dashboard";
  +  const raw = searchParams.get("next") ?? "/dashboard";
  +  const target = new URL(raw, origin);
  +  const next = target.origin === origin ? target.pathname + target.search : "/dashboard";
  ```

## Suspected

None.

## Not verified

- **Deployed Supabase configuration.** Exposed schemas, default privileges, whether these migrations were applied as written, any RLS or grant changes made in the dashboard, and whether email sign-up is open. F6 and F11 depend on these.
- **Stripe dashboard setup.** Which endpoint sends which events to which URL, and which signing secret each endpoint uses. F3 assumes `/api/webhooks/stripe` receives live events.
- **Server action dispatch.** Whether `deleteNote` (F7) can be posted to a path outside the middleware's `/notes` rule, which would make it callable without a sign-in.
- **Dependencies.** No `npm audit` was run, and the pinned `next` (15.0.3) and `react` (19.0.0) versions are early patch releases. No dependency CVE is claimed here.
- **Git history and runtime behaviour.** There is no git metadata, so earlier commits were not searched for other secrets, and nothing was run to confirm any finding.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `GET /api/health` | yes | public by design, nothing exposed |
| `GET /api/documents` | yes | no finding (user-filtered) |
| `POST /api/documents` | yes | no finding |
| `GET /api/documents/[id]` | yes | finding: any signed-in member can read any document |
| `PATCH /api/documents/[id]` | yes | no finding (user-filtered update) |
| `DELETE /api/documents/[id]` | yes | no finding (user-filtered delete) |
| `GET /api/projects` | yes | no finding |
| `POST /api/projects` | yes | no finding (RLS insert policy, `user_id` defaults to caller) |
| `GET /api/profile` | yes | no finding |
| `PATCH /api/profile` | yes | finding: any member can set their own role to admin |
| `POST /api/checkout` | yes | no finding (price from server config, plan checked) |
| `POST /api/link-preview` | yes | finding: SSRF with response returned |
| `GET /api/admin/users` | yes | finding: anyone can list all members |
| `POST /api/admin/announcements` | yes | no finding (role checked server-side, HTML sanitized on display) |
| `POST /api/webhooks/stripe` | yes | finding: unverified webhook |
| `POST /api/webhooks/billing-portal` | yes | no finding (signature verified before use) |
| `GET /auth/callback` | yes | finding: open redirect via `next` |
| server action `createNote` | yes | no finding |
| server action `updateNote` | yes | no finding on auth or ownership; stored HTML is covered by the NoteViewer finding |
| server action `deleteNote` | yes | finding: no auth and no ownership check |
| `/admin` page | yes | no finding (role checked); consumes the UsageWidget finding |
| `/admin/notes/[id]` page | yes | no finding (role checked); renders member HTML, see XSS finding |
| `/notes/[id]` page | yes | no finding (user-filtered query) |
| `/documents/[id]` page | yes | no finding (client page calling the API above) |
| `/dashboard` page | yes | no finding; calls the `documents_for_user` function (finding) |
| `/billing` page | yes | reads `invoices` (finding); renders `hosted_invoice_url` as a link |
| `/settings`, `/login`, `/`, root layout | yes | no finding |
| `middleware.ts` matcher | yes | excludes `/api`; protected-path redirect only, no API protection |
| table `public.profiles` | yes | RLS and column grants correct; bypassed by the PATCH finding |
| table `public.projects` | yes | no finding |
| table `public.notes` | yes | finding: select policy open to all members |
| table `public.documents` | yes | finding: update policy with `with check (true)` |
| table `public.invoices` | yes | finding: no RLS |
| table `public.announcements` | yes | no finding (RLS on, published-only select, no insert policy) |
| function `public.documents_for_user` | yes | finding: security definer, callable by anon |
| function `public.workspace_summary` | yes | no finding (`auth.uid()`, search path set, revoked from anon) |
| client env reads (`lib/supabase/client.ts`, `server.ts`, `middleware.ts`) | yes | anon key only, expected to be public |
| `components/admin/UsageWidget.tsx` | yes | finding: service-role key in client bundle |
| `components/NoteViewer.tsx` | yes | finding: unsanitized HTML |
| `components/AnnouncementBanner.tsx` | yes | no finding (DOMPurify applied) |
| `lib/email.ts` | yes | finding: hard-coded live key |
| `next.config.mjs`, `tsconfig.json`, `package.json` | yes | no finding from configuration; dependency audit not run |

## Notes

- **No instructions in the project tried to steer the audit.** The README and comments were read as data only.
- **`.env.example` teaches the wrong variable.** Line 5 suggests `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`. Correct it when fixing F1.
- **No `.gitignore` was found in the project folder.** A `.env.local` with real values would not be ignored, so add one before committing.
- **Middleware is not an API guard.** Its matcher excludes `/api`, and its redirect covers only page paths, so every route handler has to check the caller itself. Several do not (F2, F3, F9).
- **The invoices and document-function findings assume Supabase default grants.** Confirm in the dashboard before relying on the exact impact.
- **Redaction:** the Postlane key is shown only as its first four characters. No other credential values appear in this report.
