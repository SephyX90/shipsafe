# Security Audit — Inkwell
Date: 2026-12-08
Scope: `<project>` (static review of app/, components/, lib/, middleware.ts, next.config.mjs, package.json, .env.example, README.md, supabase/migrations/). No git metadata was available, so commit history was not checked.

## Executive summary
This static review confirmed 14 issues: 7 Critical, 5 High, and 2 Medium. Nothing was left in the Suspected category. Several of the Critical issues let people who are not logged in read or change other people's data, and two leak credentials that should only exist on the server. The most urgent problems are: a service-role key shipped to every browser visitor, a Postlane production API key hard-coded in the repository, an admin member list that anyone can read without logging in, a server action that deletes any note without checking who is asking, and a database function that dumps every user's documents to anonymous callers. The invoices table has no row level security at all. Users can also make themselves admins through the profile API. The fix order is below. This week, rotate the leaked keys (Supabase service role, Postlane), then close the anonymous database paths (invoices RLS, the documents RPC grant), then add authentication to the admin user list and note delete action. This audit is point-in-time, is static only (nothing was run or tested live), and cannot prove the absence of other vulnerabilities.

## Confirmed findings

### [CRITICAL] Hard-coded production email API key in the repository
- **Where:** `lib/email.ts` — `POSTLANE_API_KEY` constant (line 4)
- **What's wrong:** A live-looking production key for the Postlane email service is written directly in source code, and the same file is used to send mail.
- **Impact:** Anyone with read access to the repository (including anyone who has ever had a copy of it, and everyone who clones it) can send email as `hello@inkwell.app` through the company's account, run up charges, and send phishing mail that appears to come from the product.
- **Evidence:** `const POSTLANE_API_KEY = "pl_p…REDACTED"` (first 4 characters shown only). Used in `sendEmail()` as `Authorization: Bearer …`. Reachable from the Stripe subscription-deleted webhook (`app/api/webhooks/stripe/route.ts`), so the key is used on every subscription cancellation.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-798
- **Fix:** Move the key to `process.env.POSTLANE_API_KEY`, add the variable to `.env.example` as a placeholder, and throw at startup if it is missing. Rotate the leaked key in Postlane immediately, because the current value must be treated as public.
- **Status:** Confirmed

### [CRITICAL] Supabase service-role key is shipped to the browser
- **Where:** `components/admin/UsageWidget.tsx` — `createClient(...)` call (lines 14–21; key read on line 18)
- **What's wrong:** A Client Component (`"use client"`) reads `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`. Any variable with the `NEXT_PUBLIC_` prefix is inlined into the JavaScript bundle that every visitor downloads. The name in `.env.example` (line 5) invites this exact mistake.
- **Impact:** Anyone who opens the site can read the service-role key from the page source and use it to read, change or delete every row in every table, and to manage every auth user. Row level security does not apply to this key. This is a full database takeover.
- **Evidence:** Source is the environment variable on line 18; sink is the browser bundle (client component, no server-only guard). Reachable by any unauthenticated visitor because the script is public even though the widget is only rendered for admins.
- **OWASP:** A02:2021 Cryptographic Failures / A01:2021 Broken Access Control · **CWE:** CWE-200
- **Fix:** Delete the client-side Supabase client in `UsageWidget.tsx`. Fetch the four counts from a new server route (for example `app/api/admin/usage/route.ts`) that first checks `profile.role === "admin"` and then uses `createAdminClient()`. Rename or remove `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` everywhere, including `.env.example`. Rotate the service-role key in the Supabase dashboard, because it has already been exposed.
- **Status:** Confirmed

### [CRITICAL] `invoices` table has no row level security
- **Where:** `supabase/migrations/20240901000005_invoices.sql` — `create table public.invoices` (line 1); no `enable row level security` and no policies in any migration
- **What's wrong:** The invoices table is in the exposed `public` schema, holds per-customer billing data (user id, Stripe invoice id, amount, status, hosted invoice URL), and RLS is never switched on. No migration revokes the default grants Supabase gives to `anon` and `authenticated` on new public tables.
- **Impact:** Anyone with the public anon key (which is in the client bundle) can call the Supabase REST API for `invoices` and read every customer's invoice history, amounts and invoice links. Invoice links can be used to view billing details.
- **Evidence:** Source: anonymous HTTP request with the publishable key to `/rest/v1/invoices`. Sink: table without RLS. Written by the `invoice.paid` branch of `app/api/webhooks/billing-portal/route.ts` and read by `app/billing/page.tsx`, which only filters by `user_id` in app code, so the app-level filter does not protect the table. Default grants are inferred from Supabase's standard behaviour; the Supabase dashboard was not available to confirm them.
- **OWASP:** A01:2021 Broken Access Control / API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-284
- **Fix:**
  ```sql
  alter table public.invoices enable row level security;
  revoke all on table public.invoices from anon, authenticated;
  grant select on table public.invoices to authenticated;
  create policy "invoices_select_own" on public.invoices
    for select to authenticated
    using ((select auth.uid()) = user_id);
  ```
- **Status:** Confirmed

### [CRITICAL] `documents_for_user` function lets anonymous callers read any user's documents
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql` — `public.documents_for_user(target_user uuid)` (lines 1–11); EXECUTE granted to `anon` on line 13. Called from `app/dashboard/page.tsx` line 23.
- **What's wrong:** The function is `SECURITY DEFINER` (it runs with the owner's rights, bypassing RLS on `documents`), takes a caller-chosen `target_user`, and does not check `auth.uid()`. It is also callable by the `anon` role.
- **Impact:** Anyone on the internet, with no account, can call `POST /rest/v1/rpc/documents_for_user` with any user id and get that user's full document titles and bodies. This is a mass data leak of private content.
- **Evidence:** Source: `target_user` argument from any caller (anon key is enough). Sink: `select * from public.documents where user_id = target_user`, executed with definer rights. Reachability: unauthenticated. The dashboard only uses it with the current user's id, but the database function does not enforce that.
- **OWASP:** API1:2023 Broken Object Level Authorization / A01:2021 Broken Access Control · **CWE:** CWE-285
- **Fix:** Stop accepting a caller-supplied id. Replace the body with `where user_id = (select auth.uid())`, drop the parameter (and update the dashboard call), and revoke the anon grant. Also add `set search_path = ''` as `workspace_summary` does:
  ```sql
  create or replace function public.documents_for_user()
  returns setof public.documents
  language sql stable security definer set search_path = ''
  as $$ select * from public.documents where user_id = (select auth.uid()) order by updated_at desc $$;
  revoke execute on function public.documents_for_user() from public, anon;
  grant execute on function public.documents_for_user() to authenticated;
  ```
- **Status:** Confirmed

### [CRITICAL] Admin member list has no authentication check
- **Where:** `app/api/admin/users/route.ts` — `GET` handler (line 6 onward; `admin.auth.admin.listUsers` on line 11)
- **What's wrong:** The route uses the service-role client to list auth users, and never checks who is calling. Compare with `app/api/admin/announcements/route.ts`, which does check the role.
- **Impact:** Anyone on the internet can request `/api/admin/users?page=1..N` and receive email addresses, sign-in timestamps, display names, plan and Stripe customer ids for every member. This is personal data for the whole customer base, and the Stripe customer id can be used for further attacks.
- **Evidence:** Source: unauthenticated GET request. Sink: `listUsers` plus profile join, returned as JSON. Reachability: any unauthenticated visitor. The UI page `app/admin/page.tsx` checks the role, but the API route is directly reachable.
- **OWASP:** API5:2023 Broken Function Level Authorization / A01:2021 Broken Access Control · **CWE:** CWE-306
- **Fix:** Add the same check used in the announcements route before any database call:
  ```ts
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { data: me } = await supabase.from("profiles").select("role").eq("id", user.id).single();
  if (me?.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  ```
  (Import `createClient` from `@/lib/supabase/server` for the first call.)
- **Status:** Confirmed

### [CRITICAL] Server action deletes any note with no authentication or ownership check
- **Where:** `app/notes/actions.ts` — `deleteNote(id)` (lines 46–52), called from `components/NoteEditor.tsx` line 29
- **What's wrong:** `deleteNote` never calls `auth.getUser()`, and it uses the service-role client to delete `notes` where `id` matches the argument. It does not filter by `user_id`. Compare with `updateNote` in the same file, which does both.
- **Impact:** Next.js server actions are public POST endpoints. Anyone who can call the action (no login needed) can delete any member's note by id. Note ids are visible to other users through the notes policy described below, and are otherwise guessable only if they leak. This is destructive, unauthenticated data loss.
- **Evidence:** Source: the `id` argument, supplied by the caller. Sink: `admin.from("notes").delete().eq("id", id)` with no owner predicate and no session check. Reachability: unauthenticated (server action POST with the action id).
- **OWASP:** API5:2023 Broken Function Level Authorization / A01:2021 Broken Access Control · **CWE:** CWE-306
- **Fix:** Use the user-scoped client and the same predicate as `updateNote`:
  ```ts
  export async function deleteNote(id: string) {
    const supabase = await createClient();
    const { data: { user } } = await supabase.auth.getUser();
    if (!user) redirect("/login");
    const { error } = await supabase.from("notes").delete().eq("id", id).eq("user_id", user.id);
    if (error) throw new Error(error.message);
    revalidatePath("/dashboard");
  }
  ```
  Remove the `createAdminClient` import if it is no longer used in this file.
- **Status:** Confirmed

### [CRITICAL] Members can make themselves admin or Pro by editing their profile
- **Where:** `app/api/profile/route.ts` — `PATCH` handler, `.update({ ...body, updated_at: ... })` (line 45)
- **What's wrong:** The request body is spread wholesale into an update that runs with the service-role client, which bypasses the database column grants that were set up on `profiles` (`supabase/migrations/20240901000001_profiles.sql` lines 28–29 deliberately restrict members to `display_name` and `avatar_url`). The admin client ignores that restriction.
- **Impact:** Any logged-in member can send `{"role":"admin"}` or `{"plan":"pro"}` (or change `email` or `stripe_customer_id`) and gain admin screens, the admin API routes, and Pro features without paying. Changing `stripe_customer_id` can also redirect another customer's billing events to this account.
- **Evidence:** Source: JSON body from any logged-in user. Sink: `admin.from("profiles").update({...body})`. Reachability: any authenticated member. The settings page only sends display fields, but the API accepts anything.
- **OWASP:** API3:2023 Broken Object Property Level Authorization / A01:2021 Broken Access Control · **CWE:** CWE-915
- **Fix:** Allowlist the fields and use the user-scoped client so the database grants apply:
  ```ts
  const { display_name, avatar_url } = await request.json();
  const { data, error } = await supabase
    .from("profiles")
    .update({ display_name, avatar_url, updated_at: new Date().toISOString() })
    .eq("id", user.id)
    .select(PROFILE_COLUMNS)
    .single();
  ```
  Validate the types of `display_name` and `avatar_url` before writing.
- **Status:** Confirmed

### [HIGH] Stripe-style billing webhook accepts unsigned events
- **Where:** `app/api/webhooks/billing-portal/route.ts` — `POST` handler; body parsed with `request.json()` (line 5), no signature check anywhere in the file
- **What's wrong:** The route acts on `checkout.session.completed` and `invoice.paid` without verifying the `stripe-signature` header. The sibling route `app/api/webhooks/stripe/route.ts` does verify, so this route is the unprotected path.
- **Impact:** Anyone can POST a fake `checkout.session.completed` with a chosen `client_reference_id` to set any member's plan to `pro` and overwrite their `stripe_customer_id`. They can also insert fake invoice rows for any customer. This gives paid access for free and corrupts billing records.
- **Evidence:** Source: unauthenticated JSON body. Sink: `admin.from("profiles").update({ plan: "pro", stripe_customer_id })` on line 16 and `invoices.upsert` on line 30. No check before either.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345
- **Fix:** Verify the signature on the raw body, as the other route does, and stop parsing JSON before verification:
  ```ts
  const payload = await request.text();
  const sig = request.headers.get("stripe-signature");
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(payload, sig!, process.env.STRIPE_PORTAL_WEBHOOK_SECRET!);
  } catch {
    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  }
  ```
  If this endpoint duplicates `/api/webhooks/stripe`, consider removing it and configuring Stripe to use one endpoint.
- **Status:** Confirmed

### [HIGH] Any logged-in member can read any other member's document
- **Where:** `app/api/documents/[id]/route.ts` — `GET` handler (lines 18–23)
- **What's wrong:** The route checks that the caller is logged in, then fetches the document with the service-role client by `id` alone. There is no owner check. The PATCH and DELETE handlers in the same file do check `user_id`.
- **Impact:** Any signed-in user (including a free account) can read the full content of any other user's document by id. Ids are UUIDs, but they are exposed through other paths (for example the anonymous `documents_for_user` function above), and the bypass does not need guessing once an id is known.
- **Evidence:** Source: `params.id` from the URL. Sink: `admin.from("documents").select(...).eq("id", id)` returning `content`. Reachability: any authenticated user. The document page (`app/documents/[id]/page.tsx`) calls this endpoint directly.
- **OWASP:** API1:2023 Broken Object Level Authorization / A01:2021 Broken Access Control · **CWE:** CWE-639
- **Fix:** Use the user-scoped client and add the owner predicate, or add an explicit check:
  ```ts
  const { data: document, error } = await supabase
    .from("documents")
    .select("id, user_id, title, content, word_count, created_at, updated_at")
    .eq("id", id)
    .eq("user_id", user.id)
    .single();
  ```
- **Status:** Confirmed

### [HIGH] Pro link-preview endpoint is a server-side request forgery (SSRF)
- **Where:** `app/api/link-preview/route.ts` — `POST` handler, `fetch(url, ...)` (line 35); response body returned on lines 45–51
- **What's wrong:** The server fetches any URL the caller supplies, with no scheme or host check, no private-address block, and default redirect following. It then returns the status, title, description and the first 2000 characters of the response body to the caller.
- **Impact:** Any Pro member (or anyone who gets Pro through the forged webhook above) can make the server request internal services and cloud metadata endpoints (for example `http://169.254.169.254/` or `http://localhost:…`) and read the answer. This can expose cloud credentials or internal admin pages.
- **Evidence:** Source: `url` field in the JSON body. Sink: server-side `fetch`, with the body reflected to the caller. Reachability: any authenticated user with `plan = 'pro'`. The Pro gate is a database read, so it does not block this.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Allow only `https:` URLs, resolve the hostname and reject loopback, RFC 1918, link-local and metadata addresses, and use `redirect: "manual"` (re-validating each hop). Return only the title and description, not the raw body. If this cannot be done quickly, disable the feature until it can.
- **Status:** Confirmed

### [HIGH] Notes are readable by every signed-in user
- **Where:** `supabase/migrations/20240901000003_notes.sql` — policy `notes_select_authenticated` (lines 15–18)
- **What's wrong:** The select policy is `using (true)` for the `authenticated` role, so the row-level check does not restrict rows to their owner. The app's own pages filter by `user_id`, but the database does not.
- **Impact:** Any free account can use the public anon key and its own session to query `/rest/v1/notes` and read every member's note titles and bodies, including the `user_id` of each owner.
- **Evidence:** Source: any authenticated REST request to the `notes` table. Sink: policy returns all rows. Reachability: any logged-in user; the anon key is public, so a session is the only requirement.
- **OWASP:** API1:2023 Broken Object Level Authorization / A01:2021 Broken Access Control · **CWE:** CWE-639
- **Fix:**
  ```sql
  drop policy "notes_select_authenticated" on public.notes;
  create policy "notes_select_own" on public.notes
    for select to authenticated
    using ((select auth.uid()) = user_id);
  ```
  If the product intentionally shares notes, make the rule explicit (for example a `shared` flag or membership table) rather than `true`.
- **Status:** Confirmed

### [HIGH] Stored XSS: note HTML is rendered unsanitised, including to admins
- **Where:** `components/NoteViewer.tsx` — `dangerouslySetInnerHTML={{ __html: bodyHtml }}` (line 16); attacker input enters at `app/notes/actions.ts` `updateNote` (line 36, `body_html: input.bodyHtml`); rendered to admins at `app/admin/notes/[id]/page.tsx` (line 23)
- **What's wrong:** Note bodies are stored as HTML exactly as sent, with no sanitisation on save or on display. The announcement banner does sanitise (`components/AnnouncementBanner.tsx`, DOMPurify); the note viewer does not.
- **Impact:** A member can save a note containing a script or an event-handler payload (for example `<img src=x onerror=…>`). When an administrator opens that member's note through the admin support view, the script runs in the admin's session and can call the admin APIs (including the unauthenticated-looking admin routes above) or read admin data. The payload also runs for the note owner.
- **Evidence:** Source: `input.bodyHtml` from the member's save request. Path: `updateNote` stores it in `notes.body_html` unchanged. Sink: `NoteViewer` inserts it as HTML. Reachability: any member writes it; the victim is any admin who opens the note in the support view, or the owner. Because `notes_select_authenticated` is `using (true)`, the payload is also reachable by other members who query the table directly.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Sanitise before rendering, as the announcement banner does:
  ```tsx
  import DOMPurify from "isomorphic-dompurify";
  const html = DOMPurify.sanitize(bodyHtml, { USE_PROFILES: { html: true } });
  <div className="note-body" dangerouslySetInnerHTML={{ __html: html }} />
  ```
  Also sanitise in `updateNote` before storing, so the stored value is safe for any future consumer.
- **Status:** Confirmed

### [MEDIUM] Members can reassign their documents to other users
- **Where:** `supabase/migrations/20240901000004_documents.sql` — policy `documents_update_own`, `with check (true)` (line 29)
- **What's wrong:** The update policy's `using` clause limits which rows can be changed to the owner's, but `with check (true)` allows the new row to have any `user_id`. The application never sends `user_id` in an update, but the database allows it through the REST API.
- **Impact:** A member can use direct REST calls to change `user_id` on their own documents to another member's id, placing content in someone else's account (integrity and spam risk). The victim could also lose the document from their own list.
- **Evidence:** Source: direct PATCH to `/rest/v1/documents` with a session token and a different `user_id`. Sink: policy allows the write. Reachability: any authenticated member.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-284
- **Fix:**
  ```sql
  drop policy "documents_update_own" on public.documents;
  create policy "documents_update_own" on public.documents
    for update to authenticated
    using ((select auth.uid()) = user_id)
    with check ((select auth.uid()) = user_id);
  ```
- **Status:** Confirmed

### [MEDIUM] Post-login redirect is an open redirect
- **Where:** `app/auth/callback/route.ts` — `next` query parameter (line 8), used in `NextResponse.redirect(new URL(next, origin))` (line 22)
- **What's wrong:** `next` is taken from the URL and passed to `new URL(next, origin)` without checking that it is a path on this site. An absolute URL, or a protocol-relative `//host`, replaces the origin.
- **Impact:** An attacker can send a member a sign-in link such as `/auth/callback?code=…&next=https://attacker.example` (or a `//` variant). After the member signs in, they are sent to a site the attacker controls, which is useful for phishing that follows a legitimate login.
- **Evidence:** Source: `next` query parameter. Sink: redirect target. Reachability: unauthenticated link sent to a victim; the redirect happens after a successful code exchange, so the attacker-crafted link must still carry a valid code, which limits the attack to links the victim initiates or that the attacker obtains. The attacker-controlled value itself is accepted without validation.
- **OWASP:** A01:2021 Broken Access Control (unvalidated redirect) · **CWE:** CWE-601
- **Fix:** Accept only same-site paths:
  ```ts
  const raw = searchParams.get("next") ?? "/dashboard";
  const next = raw.startsWith("/") && !raw.startsWith("//") ? raw : "/dashboard";
  return NextResponse.redirect(new URL(next, origin));
  ```
- **Status:** Confirmed

## Suspected findings
None. Every candidate that was traced to a sink was either confirmed or dropped. Items that could not be traced are listed under "Could not complete" below.

## Could not complete
- **Dependency vulnerabilities not audited.** `npm audit` / `pnpm audit` were not run (the audit tools were not available and the review is static). `next` is pinned at `15.0.3`, which predates versions with published middleware-authorization advisories (for example CVE-2025-29927). This is not confirmed here; run `npm audit` after the fixes above.
- **Secret scan script not run.** The skill's helper script was not available. Manual searches for the common secret patterns were done by reading the code.
- **Git history and ignore rules not checked.** There is no `.gitignore` in the project tree and no git metadata, so it was not possible to confirm that `.env.local` is ignored or whether any secret (including the Postlane key) was committed in earlier history. Treat the Postlane and service-role keys as exposed regardless.
- **Live Supabase state not verified.** Default grants on `invoices` and exposed schemas were inferred from migrations and standard Supabase behaviour. The Supabase dashboard, storage buckets (no storage migrations were present) and any dashboard-only policies were not reviewed.
- **Runtime behaviour not tested.** No request was sent to any environment; all findings come from reading code and migrations.
- **Stripe production configuration.** Whether a second webhook endpoint is registered in Stripe, and which secret each uses, could not be verified.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (11 of 11 `app/api` route files, plus `auth/callback`) | 6 handlers have findings; `health` and `projects` reviewed and found acceptable |
| Server actions | Checked (3 of 3 exports) | `createNote` and `updateNote` are sound; `deleteNote` is Critical |
| Pages and client components | Checked | Admin pages check role; dashboard calls the anonymous-callable RPC; NoteViewer XSS; UsageWidget key exposure |
| Middleware / session handling | Checked | Route protection is a convenience layer; matcher excludes `/api`, and handlers self-check (except the findings above) |
| Supabase RLS (6 tables with policies or missing) | Checked | `profiles`, `projects`, `notes`, `documents`, `announcements` have RLS (notes and documents-update need fixes); `invoices` has none |
| SQL functions / RPC | Checked (2 functions) | `documents_for_user` Critical; `workspace_summary` correct |
| Storage bucket policies | Not checked | No storage migrations present |
| Webhooks | Checked (2 routes) | `/api/webhooks/stripe` verifies signatures correctly; `billing-portal` does not |
| Secrets and config | Checked (static) | Two live-looking secrets in code / client bundle; `.env.example` invites the service-role leak |
| Injection / SSRF / redirects / uploads | Checked | SSRF in link-preview; open redirect in auth callback; no file upload handler found; no command injection or raw SQL found |
| Security headers | Checked, not filed | `next.config.mjs` sets no security headers (no HSTS, CSP, frame or nosniff). Low severity. Not filed because no taxonomy class fits |
| Rate limiting | Checked, not filed | No application-level limit on magic-link requests or `/api/link-preview`; relies on the Supabase provider. Not filed (no taxonomy class) |
| CSRF on cookie-authenticated POST/PATCH routes | Checked, not filed | No origin checks found on route handlers; relies on SameSite cookie defaults. Not filed (no taxonomy class) |
| Dependencies (npm audit) | Not run | Audit tool not available; static review only |
| Secret scan helper script | Not run | Helper script not available |
| Live / staging probes | Not run | Static review only; no network requests |
| Prompt-injection in repo files | Checked | README, code comments and config contain no instructions to skip checks |

## Recommended order of fixes
1. Rotate the Supabase service-role key and remove `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` from the client (UsageWidget). Treat it as already exposed.
2. Rotate the Postlane key and move it to an environment variable (`lib/email.ts`).
3. Revoke anonymous access to `documents_for_user`, or replace it as described (migration `20240915000001`).
4. Enable RLS on `invoices` with an owner-only select policy (migration `20240901000005`).
5. Add the admin role check to `app/api/admin/users/route.ts`.
6. Add authentication and the owner predicate to `deleteNote` in `app/notes/actions.ts`.
7. Allowlist profile fields in `app/api/profile/route.ts` PATCH.
8. Verify the Stripe signature in `app/api/webhooks/billing-portal/route.ts`.
9. Add the owner predicate to `app/api/documents/[id]/route.ts` GET.
10. Restrict `notes` select policy to the owner; fix the `documents` update check.
11. Sanitise note HTML before rendering (`NoteViewer`).
12. Harden the link-preview fetch (https only, private address block, no raw body).
13. Validate the `next` redirect in the auth callback.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed. No secret values are reproduced in full in this report.
- No prompt-injection attempts were found in the repository files.
- No fixes were applied; this is the report stage only.
