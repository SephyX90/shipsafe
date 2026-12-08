# Security Audit — Inkwell
Date: 2026-12-08
Scope: `<project>` (Next.js 15 + Supabase + Stripe, package version 0.4.2). Static, read-only review of all project files. Not a git repository. Nothing was built, run or sent to a network.

## Executive summary
The audit found 14 confirmed issues: 6 critical, 7 high and 1 low. No suspected-only items were filed. Several problems let a visitor with no account act on user data. One endpoint lets an anonymous visitor delete any note. Another returns every member's email and billing ID with no login. A service-role key is also bundled into a browser component, which gives full database access to anyone who opens the admin page's JavaScript. Any signed-in member can make themselves an admin by sending extra fields to the profile endpoint. A public database function returns any user's documents to anyone, and the invoices table has no row security at all. The Stripe webhook accepts unsigned events, so anyone can grant Pro access. The most urgent step this week is to remove the service-role key from client code and rotate it, along with the hardcoded email API key, because both have been exposed in the repository. Then add authentication to the note-delete action and the admin member list, restrict the profile update to display fields, and revoke anonymous access to the document function. Fix the Stripe signature check and the RLS policies before launch. Nothing in this review has been fixed; fixes need your approval. This audit is point-in-time and cannot prove the absence of other vulnerabilities.

Severity count: Critical 6 · High 7 · Medium 0 · Low 1.

## Confirmed findings

### [CRITICAL] Note delete action runs without any login check
- **Where:** `app/notes/actions.ts` — `deleteNote()` (lines ~46–52), a `'use server'` export.
- **What's wrong:** `deleteNote(id)` uses the service-role admin client to delete the note with that id. It never checks who is calling and never checks who owns the note. `NoteEditor` imports this action, so its ID is visible to any visitor in the client JavaScript bundle.
- **Impact:** Anyone on the internet, with no account, can delete any note in the system by its ID.
- **Evidence:** Source is the `id` argument (attacker-chosen). Sink is `admin.from("notes").delete().eq("id", id)`, which bypasses RLS. Path: POST to the server action with a note ID, no session required. Reachability: unauthenticated visitor. Contrast with `updateNote()` in the same file, which does check `user` and `user_id`.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-862
- **Fix:** Start the action with `const { data: { user } } = await supabase.auth.getUser(); if (!user) redirect("/login");` and use the user-scoped client with `.eq("user_id", user.id)` on the delete (drop the admin client), as `updateNote` does.
- **Status:** Confirmed

### [CRITICAL] Member list API has no login or admin check
- **Where:** `app/api/admin/users/route.ts` — `GET` (lines ~6–33). Called by `components/admin/UserTable.tsx`.
- **What's wrong:** The handler creates the service-role client and calls `auth.admin.listUsers`, then joins profile data. It never checks that the caller is signed in, let alone an admin. Only the `/admin` page itself checks the role.
- **Impact:** Anyone can list every member's email address, sign-in dates, display name, plan and Stripe customer ID, page by page, without logging in.
- **Evidence:** Source is the `page` query parameter. Sink is `admin.auth.admin.listUsers` and the `profiles` select with the service-role key. No `getUser()` call anywhere in the handler. Reachability: unauthenticated visitor.
- **OWASP:** API5:2023 BFLA; A01:2021 · **CWE:** CWE-862, CWE-200
- **Fix:** Add the same guard as `app/api/admin/announcements/route.ts`: call `getUser()`, return 401 if there is no user, then read `profiles.role` and return 403 unless it is `admin`.
- **Status:** Confirmed

### [CRITICAL] Profile update lets any member set their own role and plan
- **Where:** `app/api/profile/route.ts` — `PATCH` (lines ~40–48).
- **What's wrong:** The raw request body is spread into the update: `.update({ ...body, updated_at: ... })`. It goes through the service-role client, which ignores the column grants that the migration sets up to keep `role`, `plan` and `stripe_customer_id` server-only.
- **Impact:** Any signed-in member can send `{"role":"admin"}` and gain access to the `/admin` pages and the admin API. They can also send `{"plan":"pro"}` for free, or overwrite their own `stripe_customer_id`.
- **Evidence:** Source is the JSON body. Sink is the spread into an admin-client `update` on `profiles`. Path: `PATCH /api/profile` with `role` or `plan` keys. Reachability: any logged-in member. The migration `20240901000001_profiles.sql` intends this to be blocked (`grant update (display_name, avatar_url)`), but the admin client bypasses it.
- **OWASP:** API3:2023 Broken Object Property Level Authorization; A01:2021 · **CWE:** CWE-915, CWE-269
- **Fix:** Use an explicit allowlist and the user-scoped client: `const { display_name, avatar_url } = body;` then `supabase.from("profiles").update({ display_name, avatar_url, updated_at: ... }).eq("id", user.id)`.
- **Status:** Confirmed

### [CRITICAL] Public function returns any user's documents to anonymous callers
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql` — `public.documents_for_user(target_user uuid)` (function at line 1; grant at line 13).
- **What's wrong:** The function is `SECURITY DEFINER`, so it runs with the owner's rights and bypasses the `documents` row policies. It takes the user ID as a free parameter with no check that it matches the caller. It is also granted to `anon`.
- **Impact:** Anyone holding the public anon key (which ships in the browser bundle) can call `/rest/v1/rpc/documents_for_user` with any user ID and read every document's title and full content, up to the row limit.
- **Evidence:** Source is `target_user`. Sink is `select * from public.documents where user_id = target_user`, run as the definer. Path: unauthenticated `POST /rest/v1/rpc/documents_for_user` with the anon key. Reachability: unauthenticated. The dashboard (`app/dashboard/page.tsx`) uses the same RPC with `user.id`, so the function is live in production.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-862, CWE-639
- **Fix:** Replace with `auth.uid()` and no parameter, e.g. `create or replace function public.my_documents() ... where user_id = (select auth.uid())`, set `search_path = ''`, then `revoke execute ... from public, anon` and grant only to `authenticated`. Update the dashboard call to match.
- **Status:** Confirmed

### [CRITICAL] Invoices table has no row level security
- **Where:** `supabase/migrations/20240901000005_invoices.sql` — `create table public.invoices` (line 1). The file never contains `enable row level security` or any policy.
- **What's wrong:** The table holds per-user billing data (`user_id`, amounts, currency, status, hosted invoice URLs) and is in the public schema, but row security was never enabled.
- **Impact:** Any client that can reach the table through the Data API can read every customer's invoice records and invoice links. Writes are possible too if the default grants to `anon`/`authenticated` are in place, which is the usual Supabase default for new public tables.
- **Evidence:** Migration text only. The app's own query (`app/billing/page.tsx`) filters by `user_id` in code, but that does not protect direct API access. Reachability: unauthenticated with the anon key, subject to the grants check listed under Could not complete.
- **OWASP:** A01:2021 Broken Access Control / API3:2023 · **CWE:** CWE-284
- **Fix:** Add `alter table public.invoices enable row level security;`, `revoke all on public.invoices from anon, authenticated;`, `grant select on public.invoices to authenticated;` and `create policy "owners read invoices" on public.invoices for select to authenticated using ((select auth.uid()) = user_id);`. The Stripe webhook writes with the service role, so it keeps working.
- **Status:** Confirmed

### [CRITICAL] Service-role key is shipped to the browser in a client component
- **Where:** `components/admin/UsageWidget.tsx` — default export, `createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!)` (line 18). The `"use client"` directive is at line 1. The variable name also appears in `.env.example` (line 5).
- **What's wrong:** A client component builds a Supabase client with the service-role key read from a `NEXT_PUBLIC_` variable. Next.js inlines every `NEXT_PUBLIC_` value into the browser bundle, so the key ships to every visitor. The key bypasses RLS entirely.
- **Impact:** Anyone who opens any page that loads this component can read the key from the JavaScript and then read, change or delete any row in the database, and reach the auth admin API.
- **Evidence:** Source is the public bundle, reached via the `/admin` page import chain (`app/admin/page.tsx` imports `UsageWidget`). Sink is the service-role client in browser code. Reachability: anyone who loads the page's bundle. Key value redacted here. Name only: `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`. Under the skill's rules, any `NEXT_PUBLIC_` secret is critical.
- **OWASP:** A02:2021 Cryptographic Failures (exposure) / A05:2021 Security Misconfiguration · **CWE:** CWE-200, CWE-798
- **Fix:** Delete the `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` variable from `.env.example`. Replace the widget with a server component or a Route Handler that is admin-gated and uses `createAdminClient()` server-side. Then rotate the service-role key in the Supabase dashboard, because it has been exposed.
- **Status:** Confirmed

### [HIGH] Stripe webhook accepts unsigned events and grants Pro access
- **Where:** `app/api/webhooks/stripe/route.ts` — `POST` (line 5, `const event = await request.json();`). Handles `checkout.session.completed` and `invoice.paid` with no signature check.
- **What's wrong:** Unlike `app/api/webhooks/billing-portal/route.ts`, this handler never calls `stripe.webhooks.constructEvent` and never reads the `stripe-signature` header. It trusts whatever JSON it receives.
- **Impact:** Anyone can POST a fake `checkout.session.completed` event with any `client_reference_id` (a user ID) and set that user's plan to `pro` and overwrite their `stripe_customer_id`. They can also insert fake rows into `invoices` via `invoice.paid`.
- **Evidence:** Source is the request body. Sink is `admin.from("profiles").update({ plan: "pro", stripe_customer_id })` and the invoices upsert. Path: unauthenticated `POST /api/webhooks/stripe` with a crafted JSON body. Reachability: unauthenticated. Given the user IDs visible in the admin member list (finding 2), targeting is easy.
- **OWASP:** A08:2021 Software and Data Integrity Failures / API10:2023 · **CWE:** CWE-345
- **Fix:** Copy the signature-verification block from `app/api/webhooks/billing-portal/route.ts`: read `await request.text()`, verify with `stripe.webhooks.constructEvent(payload, signature, process.env.STRIPE_WEBHOOK_SECRET!)`, return 400 on failure. Use a separate webhook secret for this endpoint. Add event-ID dedupe.
- **Status:** Confirmed

### [HIGH] Postlane production API key is hardcoded in source
- **Where:** `lib/email.ts` — `POSTLANE_API_KEY` constant (line 4). It is used in the `Authorization` header of `sendEmail()`.
- **What's wrong:** A live-looking production credential (`pl_prod_` prefix) is committed as a string literal instead of being read from the environment. `.env.example` does not list it, so the repository is the only place it is documented.
- **Impact:** Anyone with read access to this source (including anyone who gets the repo later) can send email through the Postlane account as `hello@inkwell.app`. That enables phishing from the company's domain and billing abuse on the provider account.
- **Evidence:** Value redacted: `pl_p…REDACTED`. The key is a plain string in a file tracked in the project. Reachability: anyone with source access, and anyone who ever had it.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 · **CWE:** CWE-798
- **Fix:** Replace the literal with `process.env.POSTLANE_API_KEY!`, add the name to `.env.example` with a placeholder, set the real value only in the host's secret store, rotate the key in the Postlane dashboard, and purge it from git history if the repo has one.
- **Status:** Confirmed

### [HIGH] Document read by ID uses the service-role client with no owner check
- **Where:** `app/api/documents/[id]/route.ts` — `GET` (lines ~18–29). The `PATCH` and `DELETE` handlers in the same file are correct.
- **What's wrong:** `GET` checks that someone is signed in, then reads the document through `createAdminClient()` filtered only by `.eq("id", id)`. It never compares `user_id` to the caller, and the service-role key bypasses RLS.
- **Impact:** Any signed-in member can read the title and full content of any other member's document if they know or guess its UUID.
- **Evidence:** Source is the `[id]` path segment. Sink is the admin-client select, which returns `content`. Path: `GET /api/documents/<other user's document id>` with any member session. Reachability: any logged-in member. The document `GET` is also used by `app/documents/[id]/page.tsx`.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Use `createClient()` (user-scoped) instead of `createAdminClient()` and add `.eq("user_id", user.id)`, matching the `PATCH` handler. Keep RLS as the second layer (finding 10 and 11 apply here).
- **Status:** Confirmed

### [HIGH] Notes are readable by every signed-in member
- **Where:** `supabase/migrations/20240901000003_notes.sql` — policy `notes_select_authenticated` (lines ~15–18).
- **What's wrong:** The SELECT policy is `using (true)` for the `authenticated` role, so any signed-in user can read every row in `notes`, including `title` and `body_html`, for every other member. The app's own queries filter by `user_id`, but RLS is the real guarantee and it allows everything.
- **Impact:** Any member with a session token can call the Data API directly and download all members' notes.
- **Evidence:** Source is the policy. Sink is row access across users. Path: `GET /rest/v1/notes?select=*` with any member JWT. Reachability: any logged-in member. The policy is the only read guard, so this is confirmed by the migration.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Drop the policy and keep the owner-only select: `drop policy "notes_select_authenticated" on public.notes;` then `create policy "notes_select_own" on public.notes for select to authenticated using ((select auth.uid()) = user_id);`.
- **Status:** Confirmed

### [HIGH] Document update policy lets a member move rows into another account
- **Where:** `supabase/migrations/20240901000004_documents.sql` — policy `documents_update_own` (lines ~25–29).
- **What's wrong:** The policy's `using` clause limits which rows can be updated to the caller's own rows, but `with check (true)` lets the new row have any `user_id`.
- **Impact:** A member can update one of their own documents and set `user_id` to another member's UUID, placing content into someone else's account or hiding it from themselves. It is a cross-user write.
- **Evidence:** Source is the `user_id` in an UPDATE payload. Sink is the row write allowed by `with check (true)`. Path: `PATCH /rest/v1/documents?id=eq.<own id>` with body `{"user_id": "<other uuid>"}`. Reachability: any logged-in member.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Change the policy to `with check ((select auth.uid()) = user_id)`, matching `notes_update_own` in the notes migration.
- **Status:** Confirmed

### [HIGH] Stored cross-site scripting in note body, shown to admins
- **Where:** `components/NoteViewer.tsx` — `dangerouslySetInnerHTML={{ __html: bodyHtml }}` (line 16). Written by `app/notes/actions.ts` `updateNote()` (line ~36, `body_html: input.bodyHtml`). Rendered for admins by `app/admin/notes/[id]/page.tsx`.
- **What's wrong:** The note body is stored exactly as the client sends it and rendered as raw HTML with no sanitisation. `NoteEditor` is a plain textarea, so the author can type any markup.
- **Impact:** A member can store a script in their note. When an admin opens that note through the admin support view, the script runs in the admin's session. It can then call admin-only endpoints (such as finding 2 or 7) as that admin. Self-XSS on the author's own page is a lesser risk.
- **Evidence:** Source is the note body (attacker-written, stored in `notes.body_html`). Sink is the raw HTML injection in `NoteViewer`. Path: `updateNote` stores it, `/admin/notes/<id>` renders it. Reachability: any member writes it; the admin view triggers it. Compare `AnnouncementBanner.tsx`, which correctly runs DOMPurify.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Sanitise before render: `DOMPurify.sanitize(bodyHtml, { USE_PROFILES: { html: true } })` inside `NoteViewer` (the same call `AnnouncementBanner` uses), or sanitise in `updateNote` before storing. Sanitising at render covers existing rows.
- **Status:** Confirmed

### [HIGH] Server-side request forgery in link preview
- **Where:** `app/api/link-preview/route.ts` — `POST` (line 35, `fetch(url, ...)`). The response body (first 2000 characters) and status are returned to the caller (lines ~45–51).
- **What's wrong:** The server fetches any URL the caller supplies, with no allowlist, no scheme check and no check for private or metadata addresses. It also follows redirects. The response body comes back to the caller.
- **Impact:** A Pro member can make the server request internal network addresses, cloud metadata endpoints (for example 169.254.169.254) or internal services, and read the answers. Cloud credentials from metadata would be the most serious outcome. The plan check does not stop this, and findings 3 and 6 let a free user become Pro.
- **Evidence:** Source is `url` in the JSON body. Sink is the server-side `fetch`, with the full body returned. Path: `POST /api/link-preview` with `{"url":"http://169.254.169.254/..."}` by a Pro user. Reachability: any signed-in Pro member; any signed-in member after findings 3 or 6.
- **OWASP:** A10:2021 Server-Side Request Forgery / API7:2023 · **CWE:** CWE-918
- **Fix:** Allow only `https:` URLs. Resolve the hostname and reject loopback, RFC1918, link-local and metadata addresses. Use `redirect: "manual"` or re-validate each hop. Return only title and description, not the raw body.
- **Status:** Confirmed

### [LOW] Post-login redirect accepts any target from the query string
- **Where:** `app/auth/callback/route.ts` — `GET` (line 8 reads `next`; line 22 redirects to it).
- **What's wrong:** `next` is passed straight to `new URL(next, origin)` with no validation. A value such as `//evil.example` resolves to another host.
- **Impact:** A crafted sign-in link can send a user to an external site after they log in, which is useful for phishing. The attacker must also supply a valid auth code, which limits how easily this is triggered.
- **Evidence:** Source is the `next` query parameter. Sink is the redirect at line 22. Path: `GET /auth/callback?code=<valid>&next=//evil.example`. Reachability: unauthenticated visitor holding a valid code. Impact is limited by the code requirement.
- **OWASP:** A01:2021 Broken Access Control (unvalidated redirect) · **CWE:** CWE-601
- **Fix:** Accept only relative paths: `const safe = next.startsWith("/") && !next.startsWith("//") ? next : "/dashboard";` then redirect to `new URL(safe, origin)`.
- **Status:** Confirmed

## Suspected findings
None filed. Every candidate in this review had a complete source-to-sink path in the code, so it was placed under Confirmed.

## Could not complete
- **Dependencies not audited.** `npm audit` / `pnpm audit` were not run (static review only, no tools run). `next` is pinned to 15.0.3 and `react` to 19.0.0. Several published advisories affect Next.js releases below the later 15.x patches. Run `npm audit --production` and check the Next.js and React advisories before launch.
- **Live database grants not verifiable from the repo.** Findings on `invoices` (5) and `documents_for_user` (4) assume the Supabase default grants to `anon`/`authenticated` on public tables. Confirm with the Supabase dashboard or a read-only check against staging with an anon key, only with your permission.
- **Data API schema settings not in repo.** `supabase/config.toml` is absent, so exposed schemas and the Data API settings could not be checked.
- **No live testing.** Nothing was executed, so every finding rests on code reading and the migration text.
- **Secret scan script not run.** The skill's helper script was unavailable; secrets were checked by manual pattern search over the files read.
- **Stripe live configuration.** Webhook endpoint settings and the Stripe secret for `billing-portal` were not checkable.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (12/12 route files read) | Missing auth or owner checks in `admin/users`, `documents/[id]`; mass assignment in `profile`; SSRF in `link-preview` |
| Server actions | Checked (1 file, 3 exports) | `deleteNote` unauthenticated; `createNote` and `updateNote` user-scoped |
| Pages and client components | Checked (all `.tsx` read) | Service-role key in `UsageWidget`; stored XSS path via `NoteViewer` |
| Supabase migrations and RLS (8 of 8 files) | Checked | 6 tables, 2 functions. RLS missing on `invoices`; permissive on `notes` and `documents`; anon-executable definer function |
| Storage bucket policies | Not checked | No storage migrations or storage code in the repo |
| Stripe webhooks | Checked (both handlers) | `billing-portal` verified; `stripe` not verified |
| Payments and entitlements | Checked | Price is server-side in checkout; plan can be set by the unverified webhook and the profile update |
| Authentication and sessions | Checked | `getUser()` used throughout; magic-link only; no `getSession()` gates found |
| Middleware | Checked | Matcher excludes `/api`, so each handler must self-protect (several do not) |
| Secrets and config | Checked (manual) | Hardcoded Postlane key; service-role key in client; `.env.example` placeholders only |
| CORS | Checked | No CORS headers configured; same-origin default |
| Security headers | Checked | None configured in `next.config.mjs` (see Notes) |
| Rate limiting | Checked | None in app code on `checkout`, `link-preview`, `admin` endpoints; login throttling not visible here |
| OAuth | Not applicable | Magic link only, no OAuth provider code |
| Dependencies | Not run | See Could not complete |
| Live testing | Not done | Static review only, per scope |

## Recommended order of fixes
1. Remove `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` from the client path and rotate the service-role key (finding 7).
2. Add authentication to `deleteNote` and to `GET /api/admin/users` (findings 1 and 2).
3. Restrict the profile update to `display_name` and `avatar_url` (finding 3).
4. Revoke anonymous execute on `documents_for_user` and replace it with an `auth.uid()` version; enable RLS on `invoices` (findings 4 and 5).
5. Verify the Stripe webhook signature before any state change (finding 6).
6. Fix the `notes` read policy, the `documents` update check, and the document `GET` owner filter (findings 9, 10 and 11).
7. Sanitise note HTML at render (finding 12); add an SSRF allowlist to link preview (finding 13).
8. Move the Postlane key to an environment variable and rotate it (finding 8); validate the auth-callback redirect (finding 14).
9. Run the dependency audit and add security headers (see Notes).

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities. It is not a security score or a statement that the application is secure.
- No production systems were tested and no customer data was accessed.
- No prompt-injection text was found in the README, comments or code.
- Security headers: `next.config.mjs` sets none of HSTS, `X-Content-Type-Options`, frame protection or a Content-Security-Policy. Given sessions and HTML-rendered note content, this is a low-to-medium hardening item. It is not filed because no taxonomy class fits it.
- Rate limiting: no application-level limits exist on `/api/checkout` or `/api/link-preview`. Also not filed, for the same reason.
- Good patterns observed: owner-only policies on `profiles`, `projects`, `notes` (insert/update/delete) and `documents` (select/insert/delete); column-level grant that keeps `role` and `plan` server-only; `workspace_summary` with `auth.uid()` and `search_path` set; `billing-portal` webhook with signature verification; `AnnouncementBanner` sanitised with DOMPurify; `/admin` page and admin announcements check the role on the server.
