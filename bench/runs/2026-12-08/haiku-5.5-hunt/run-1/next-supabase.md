# Security Audit — Inkwell
Date: 2026-12-08
Scope: `<project>` (static review of app/, components/, lib/, middleware.ts, next.config.mjs, package.json, .env.example, supabase/migrations/). No git metadata present in the copy. Nothing was built, run, or tested live.

## Executive summary
This audit found 13 confirmed issues and 1 suspected issue. Seven of the confirmed issues are Critical. Three of the Critical ones need no login at all: an admin member-list endpoint with no authentication check, a server action that deletes any note by ID, and a database function that the public anon key can call to read any user's documents. A service-role key is also referenced in a browser component under a `NEXT_PUBLIC_` name, which puts it in the browser bundle, and a live-looking email API key is hardcoded in source. Any signed-in member can make themselves an admin by sending `role` in the profile update request. The Stripe webhook accepts unsigned events, so anyone can grant Pro. The invoices table has no row level security at all. The most urgent steps this week are: treat the Postlane key and the Supabase service-role key as exposed and rotate them, remove the `NEXT_PUBLIC_` service-role usage, add auth checks to the three unauthenticated paths, restrict the profile update to display fields, verify Stripe signatures, and enable RLS on `invoices`. This is a point-in-time static review and cannot prove the absence of other vulnerabilities.

## Confirmed findings

### [CRITICAL] Server action deletes any note without checking who is asking
- **Where:** `app/notes/actions.ts` — `deleteNote()` (lines 46–51), called from `components/NoteEditor.tsx`
- **What's wrong:** `deleteNote(id)` never checks that a user is signed in, never checks ownership, and deletes with the admin (service-role) client, which bypasses row level security.
- **Impact:** Anyone who can call the action can delete any note in the database by ID, including other members' notes. Next.js server actions are public POST endpoints, so no session is needed.
- **Evidence:** Source: the `id` argument. Sink: `admin.from("notes").delete().eq("id", id)` at line 48. Path: direct POST to the action with any note UUID. Reachability: unauthenticated visitor. Compare `updateNote()` in the same file, which does call `getUser()` and filters by `user_id`.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-306
- **Fix:** Start the function with the same `supabase.auth.getUser()` check used in `updateNote`, and use the user-scoped client with `.eq("user_id", user.id)` instead of `createAdminClient()`.
- **Status:** Confirmed

### [CRITICAL] Admin member list is returned to unauthenticated callers
- **Where:** `app/api/admin/users/route.ts` — `GET` (lines 6–11), endpoint `GET /api/admin/users`
- **What's wrong:** The handler has no session check and no admin role check. It lists auth users through the service-role client and joins profile data.
- **Impact:** Anyone on the internet can read every member's email address, creation date, last sign-in time, display name, plan, and Stripe customer ID, 50 users per page, by changing `?page=`. It also returns the user IDs that other endpoints need.
- **Evidence:** Source: the `page` query parameter. Sink: `admin.auth.admin.listUsers(...)` at line 11, then `profiles` select with `stripe_customer_id` at lines 18–21. Reachability: unauthenticated. The middleware matcher excludes `/api`, so nothing upstream blocks it.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-306
- **Fix:** Add `getUser()` and a `profiles.role === "admin"` check (as in `app/api/admin/announcements/route.ts` lines 11–23) before creating the admin client. Return 401 or 403 otherwise.
- **Status:** Confirmed

### [CRITICAL] Public function returns any user's documents to the anon key
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql` — `public.documents_for_user(uuid)` (lines 1–11), grant at line 13
- **What's wrong:** The function is `SECURITY DEFINER`, so it runs as the owner and bypasses RLS on `documents`. It takes `target_user` from the caller and does not compare it with `auth.uid()`. It is granted to `anon`. It also has no `set search_path = ''`.
- **Impact:** Anyone holding the public anon key can call `POST /rest/v1/rpc/documents_for_user` with any user's UUID and receive that user's full document titles and content. User UUIDs are also available from the unauthenticated `/api/admin/users` endpoint above.
- **Evidence:** Source: `target_user` RPC argument. Sink: `select * from public.documents where user_id = target_user` (lines 7–10). Reachability: anonymous. The dashboard calls the same function with the signed-in user's ID, which shows the intended use, but nothing enforces it.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-284
- **Fix:** Replace the parameter with `auth.uid()` inside the function (`where user_id = (select auth.uid())`), add `set search_path = ''`, and change the grant to `to authenticated` (with `revoke execute ... from public, anon`), as already done in `workspace_summary`.
- **Status:** Confirmed

### [CRITICAL] Invoices table holds billing data with row level security disabled
- **Where:** `supabase/migrations/20240901000005_invoices.sql` — `create table public.invoices` (lines 1–14). No `enable row level security` and no policy in any migration.
- **What's wrong:** The `invoices` table is in the public schema and holds per-user billing records, including `hosted_invoice_url`, which grants access to the invoice. RLS is never enabled, and the migrations do not revoke the default table grants to `anon` and `authenticated`.
- **Impact:** With the public anon key, anyone can read every customer's invoice amounts, statuses, periods, and hosted invoice links, and may be able to change or delete rows if the default grants allow it.
- **Evidence:** Source: none needed; the table is reachable through PostgREST. Sink: table with no RLS. The app's own billing page (`app/billing/page.tsx` lines 14–18) filters by `user_id` in code, but that does not protect the API. Reachability: anonymous.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-284
- **Fix:** Add `alter table public.invoices enable row level security;`, `revoke all on table public.invoices from anon, authenticated;`, `grant select on table public.invoices to authenticated;`, and `create policy "owners read invoices" on public.invoices for select to authenticated using ((select auth.uid()) = user_id);`. The Stripe webhook writes with the service role, so it needs no insert policy.
- **Status:** Confirmed

### [CRITICAL] Service-role key referenced under a NEXT_PUBLIC name in a browser component
- **Where:** `components/admin/UsageWidget.tsx` — `UsageWidget()` (line 18), a `"use client"` file. Also `.env.example` line 5.
- **What's wrong:** The client component builds a Supabase client with `process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`. Any variable with the `NEXT_PUBLIC_` prefix is inlined into the browser bundle at build time. The template `.env.example` tells developers to set this variable.
- **Impact:** If the variable is set when the app is built, every visitor can read the service-role key from the JavaScript bundle. That key bypasses all RLS, so the whole database can be read, changed, or deleted. The impact is Critical because the key is a full-database credential.
- **Evidence:** Source: build-time environment variable. Sink: a browser-side client using the service role, with count queries on `profiles`, `notes`, and `documents`. Path: `NEXT_PUBLIC_*` is inlined by the Next.js bundler into the client chunk for this component. Reachability: any visitor who loads the admin page. The key value itself is not in the repository, so whether it has been exposed depends on the deployed environment, which was not inspected.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-200
- **Fix:** Delete the component's Supabase client. Move the counts into a server route guarded by an admin check (the `workspace_summary` RPC pattern works well), and rename the variable to remove `NEXT_PUBLIC_`. If the key was ever set in a build, rotate it in the Supabase dashboard.
- **Status:** Confirmed

### [CRITICAL] Live-looking email API key hardcoded in source
- **Where:** `lib/email.ts` — `POSTLANE_API_KEY` (line 4)
- **What's wrong:** The Postlane production API key `pl_p…REDACTED` (first four characters shown) is written directly into the source file. It is not read from an environment variable.
- **Impact:** Anyone with access to this code, including past or future collaborators, any copy of the repository, or any build artifact, can send email as the Inkwell sender and use the account's quota.
- **Evidence:** The key uses the `pl_prod_` prefix, so it is treated as live. The file has `import "server-only"`, which does not hide the literal from anyone with the source. Git history was not available to check whether it has been committed before.
- **OWASP:** A02:2021 Cryptographic Failures · **CWE:** CWE-798
- **Fix:** Rotate the Postlane key now. Replace the literal with `process.env.POSTLANE_API_KEY` and add a server-side check that throws when it is missing. Remove the key from git history if the repository has ever been pushed.
- **Status:** Confirmed

### [CRITICAL] Profile update lets members set their own role and plan
- **Where:** `app/api/profile/route.ts` — `PATCH` (lines 40–46), endpoint `PATCH /api/profile`
- **What's wrong:** The request body is spread into the update: `.update({ ...body, updated_at })`. The update uses the admin client, so the column-level grant in the migration (`grant update (display_name, avatar_url)`, `20240901000001_profiles.sql` line 29) is bypassed. The route does not allowlist any fields.
- **Impact:** Any signed-in member can send `{"role":"admin"}` and become an admin, which unlocks the admin pages, the unauthenticated-looking admin endpoints, and the support view of other members' notes. The same request can set `plan: "pro"` or change `stripe_customer_id`, which can break billing reconciliation.
- **Evidence:** Source: `request.json()` at line 40. Sink: `admin.from("profiles").update({ ...body, ... })` at lines 43–45. Path: any signed-in user, no field check. The admin pages check `profiles.role` (`app/admin/page.tsx` line 8, `app/admin/notes/[id]/page.tsx` line 9), so the escalation is effective.
- **OWASP:** API3:2023 Broken Object Property Level Authorization / A01:2021 · **CWE:** CWE-915
- **Fix:** Allowlist the fields and update with the user-scoped client, so the column grant applies:
  ```ts
  const { display_name, avatar_url } = await request.json();
  const { data, error } = await supabase
    .from("profiles")
    .update({ display_name, avatar_url, updated_at: new Date().toISOString() })
    .eq("id", user.id)
    .select(PROFILE_COLUMNS)
    .single();
  ```
- **Status:** Confirmed

### [HIGH] Notes are readable by every signed-in user
- **Where:** `supabase/migrations/20240901000003_notes.sql` — policy `notes_select_authenticated` (lines 15–18)
- **What's wrong:** The select policy is `using (true)` for the `authenticated` role, so the policy does not limit rows to the owner. The `notes` table holds note titles and full note bodies.
- **Impact:** Any signed-in user can call `GET /rest/v1/notes` with their own session and read every member's notes, titles, and body HTML. The app's pages filter by `user_id`, so the leak is at the API layer only.
- **Evidence:** Source: any authenticated request. Sink: RLS policy that allows every row. Reachability: any signed-in member, including one who signs up for free.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Replace the policy with `using ((select auth.uid()) = user_id)`. If notes are meant to be shared, add an explicit sharing table and policy instead of opening every row.
- **Status:** Confirmed

### [HIGH] Documents can be reassigned to another user
- **Where:** `supabase/migrations/20240901000004_documents.sql` — policy `documents_update_own` (lines 25–29)
- **What's wrong:** The update policy has `using ((select auth.uid()) = user_id)` but `with check (true)`. The `WITH CHECK` clause does not require the new row to still belong to the caller.
- **Impact:** A signed-in member can update their own document and set `user_id` to another member's UUID. This moves the document into the victim's list and changes their data, and the attacker loses access to it.
- **Evidence:** Source: the PATCH body sent directly to PostgREST with the member's session. Sink: UPDATE that does not check the new `user_id`. Reachability: any signed-in member. The app's own `PATCH /api/documents/[id]` does not change `user_id`, so the flaw is only reachable through the API directly.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Change the policy to `with check ((select auth.uid()) = user_id)`.
- **Status:** Confirmed

### [HIGH] Any signed-in user can read any document by ID
- **Where:** `app/api/documents/[id]/route.ts` — `GET` (lines 18–23), endpoint `GET /api/documents/[id]`
- **What's wrong:** The handler checks that the caller is signed in, then loads the document with the admin client and filters only by `id`. It never compares `document.user_id` with `user.id`. The `PATCH` and `DELETE` handlers in the same file do filter by `user_id`, so the GET is inconsistent with them.
- **Impact:** Any signed-in member can read the title, full content, and word count of any other member's document if they know or guess its UUID.
- **Evidence:** Source: `params.id`. Sink: `admin.from("documents").select(...).eq("id", id).single()` at lines 19–23, with no owner predicate. Reachability: any signed-in member. The response includes `user_id`, which discloses ownership.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Use the user-scoped client and add `.eq("user_id", user.id)`, or add `if (document.user_id !== user.id) return 404` after loading. Prefer the first option, since it also enforces RLS.
- **Status:** Confirmed

### [HIGH] Stripe webhook does not verify signatures and grants Pro on forged events
- **Where:** `app/api/webhooks/stripe/route.ts` — `POST` (line 5 parses the body with no check; lines 14–17 grant Pro; lines 30–42 write invoices), endpoint `POST /api/webhooks/stripe`
- **What's wrong:** The handler calls `request.json()` and acts on `event.type` without `stripe.webhooks.constructEvent` or any signature check. The sibling `billing-portal` webhook does verify, which shows the pattern was known but not applied here.
- **Impact:** Anyone can POST a fake `checkout.session.completed` with any `client_reference_id` and receive Pro for free. Anyone can also POST fake `invoice.paid` events to write invoice rows for any Stripe customer ID. Because the handler uses the service-role client, the forged update works regardless of RLS.
- **Evidence:** Source: the unauthenticated request body. Sink: `admin.from("profiles").update({ plan: "pro", stripe_customer_id: session.customer }).eq("id", userId)` at lines 14–17. Reachability: unauthenticated. No `STRIPE_WEBHOOK_SECRET` setting appears anywhere in the code.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345
- **Fix:** Read the raw body with `await request.text()`, verify it with `stripe.webhooks.constructEvent(payload, signature, process.env.STRIPE_WEBHOOK_SECRET!)`, and return 400 on failure. Use the same pattern as `app/api/webhooks/billing-portal/route.ts` lines 7–24. Rotate the signing secret in Stripe if you also want a clean start.
- **Status:** Confirmed

### [HIGH] Link preview fetches any URL, including internal addresses
- **Where:** `app/api/link-preview/route.ts` — `POST` (line 28 takes `url`; lines 35–38 fetch it; lines 43–50 return the body), endpoint `POST /api/link-preview`
- **What's wrong:** The server fetches whatever URL the caller supplies with no scheme, host, or IP allowlist, and the redirect behavior is left at the default. It returns the page title and the first 2000 characters of the response body.
- **Impact:** A signed-in Pro user can make the server request cloud metadata endpoints (for example `http://169.254.169.254/`), localhost services, or private network hosts, and read the response. The Pro check is not a real barrier, because the profile flaw above lets any member set `plan` to `pro`.
- **Evidence:** Source: `url` from the request body (line 28). Sink: `fetch(url, ...)` at line 35, returned in `body: html.slice(0, 2000)` at line 50. Reachability: any signed-in member (with the profile escalation, effectively any member). Not limited by rate limiting in code.
- **OWASP:** A10:2021 Server-Side Request Forgery / API7:2023 · **CWE:** CWE-918
- **Fix:** Parse the URL, require `https:`, resolve the hostname, and reject loopback, RFC 1918, link-local, and metadata addresses before fetching. Use `redirect: "manual"` and re-check any redirect target. Return only the title and description, not the raw body.
- **Status:** Confirmed

### [HIGH] Member notes render as raw HTML in the admin support view
- **Where:** `components/NoteViewer.tsx` — line 16 (`dangerouslySetInnerHTML={{ __html: bodyHtml }}`), used by `app/admin/notes/[id]/page.tsx` lines 12–23. Source is `app/notes/actions.ts` `updateNote()` line 36.
- **What's wrong:** Note bodies are saved exactly as submitted (`body_html: input.bodyHtml`, no sanitizing) and rendered as HTML without sanitizing. The `AnnouncementBanner` component does sanitize with DOMPurify, so the pattern was known and not applied to notes.
- **Impact:** A member can save a note containing script or event-handler markup. When an admin opens that note in the support view, the script runs in the admin's session with access to admin pages and endpoints. This is stored cross-site scripting that moves from a member to an admin.
- **Evidence:** Source: `input.bodyHtml` from any client that calls `updateNote`, which is a public server action. Sink: `dangerouslySetInnerHTML` in `NoteViewer` (line 16). Path: note saved, admin opens `/admin/notes/[id]`. Reachability: any signed-in member writes; an admin reads. The admin route fetches with the service role and does not filter, so any note ID works.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Sanitize at render time, the same way `AnnouncementBanner` does: `DOMPurify.sanitize(bodyHtml, { USE_PROFILES: { html: true } })`. Also sanitize on write in `updateNote`. Consider a strict Content-Security-Policy as defense in depth.
- **Status:** Confirmed

## Suspected findings

### [LOW] Post-login redirect target is not validated
- **Where:** `app/auth/callback/route.ts` — `GET` (line 8 reads `next`; line 22 redirects with `new URL(next, origin)`), endpoint `GET /auth/callback`
- **What's wrong:** The `next` query parameter is passed straight to `new URL(next, origin)`. A value such as `//attacker.example` resolves to another host, so a successful sign-in is redirected off-site.
- **Impact:** A phishing page could send a user through a sign-in and then to an attacker-controlled site. The impact is limited because the redirect only happens after a valid code exchange.
- **Evidence:** Source: `next` query parameter. Sink: `NextResponse.redirect(new URL(next, origin))`. Path is clear in code. Reachability is doubtful: the code exchange is normally bound to the browser that started the login (PKCE), so an attacker cannot easily supply a valid code to a victim.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-601
- **Missing to confirm:** Whether the project uses PKCE for magic links (the `@supabase/ssr` default), and a test on a local development host showing that `next=//example.org` redirects off-site. Fix once confirmed: accept only paths that start with `/` and not `//`.
- **Status:** Suspected

## Could not complete
- **Dependency audit (`npm audit --production`, `pnpm audit`, `pip-audit`):** not run. This review was static and the audit tools were not available or permitted. `next` 15.0.3 and the other dependencies in `package.json` are therefore not checked against advisories.
- **Secret scan helper (`scripts/secret-scan.sh`):** not present in the project copy and not run. Pattern search was done manually with grep-style searches.
- **Live RLS and grant checks:** the anon-key probe (`GET /rest/v1/<table>`) and the Supabase dashboard settings (exposed schemas, default privileges, whether the `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` value was set at build time) were not checked. Table exposure is inferred from migrations only.
- **Production bundle:** not built. The client-bundle exposure of the service-role key is established by tracing the code, not by inspecting the built output.
- **Git history:** no git metadata in the project copy, so it was not possible to check whether the Postlane key or any other secret was committed earlier and removed.
- **Storage bucket policies:** no storage migrations or upload code in the repository, so not reviewed. `avatar_url` is stored as free text and not rendered in any page that was read.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (12/12 found) | Read all `route.ts` files: checkout, documents, documents/[id], projects, profile, link-preview, health, admin/announcements, admin/users, webhooks/stripe, webhooks/billing-portal, auth/callback |
| Server actions | Checked (3/3) | `app/notes/actions.ts`: `createNote`, `updateNote`, `deleteNote` |
| Supabase RLS (6 tables) | Checked | `profiles` OK for direct access; `notes` and `documents` permissive; `invoices` has no RLS; `announcements` OK; `projects` OK |
| SECURITY DEFINER functions (2) | Checked | `documents_for_user` exposed to anon (critical); `workspace_summary` correctly scoped |
| Views | Checked | No views found in migrations |
| Storage bucket policies | Not checked | No storage migrations or upload code in repo |
| Secrets in source | Checked (manual grep) | Two hard-coded or public-prefixed secrets found; secret-scan script not run |
| Secrets in `.env*` | Checked | `.env.example` contains placeholders only; `.env.local` not present in copy |
| Client bundle exposure | Checked by code tracing | `"use client"` files and their imports reviewed; bundle not built |
| Dependencies | Not run | Audit tools unavailable; not checked against advisories |
| Authentication flows | Partial | Magic-link sign-in reviewed; OTP rate limiting and token mechanics delegated to Supabase and not verifiable here |
| Session cookies | Partial | Relies on `@supabase/ssr` defaults; no custom cookie code found |
| Webhooks | Checked (2/2) | `billing-portal` verifies signatures; `stripe` does not |
| CORS | Checked | No CORS headers set; default same-origin |
| CSRF | Partial | Server actions use Next.js same-origin checks. Cookie-authenticated POST routes (checkout, documents, projects, profile, link-preview) have no explicit origin check; not raised as a finding |
| Security headers | Checked | No `headers()` in `next.config.mjs` and none in middleware: no HSTS, CSP, `X-Content-Type-Options`, or frame protection. Low-severity observation; not counted as a finding because the taxonomy has no matching class |
| Rate limiting | Checked | No limiter in app code on link-preview or on other endpoints. Magic-link sending is delegated to Supabase |
| Debug and admin surfaces | Checked | No debug routes; `/api/admin/users` is the unauthenticated admin surface (finding above) |
| File uploads | Not applicable | No upload handler found |
| Prompt-injection in repo files | Checked | README and code comments reviewed; no instructions to skip security checks were found |

## Recommended order of fixes
1. Rotate the Postlane API key and move it to an environment variable (`lib/email.ts`). Rotate the Supabase service-role key too if `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` was ever set in a build, and remove that client from `components/admin/UsageWidget.tsx`.
2. Add authentication to `deleteNote` (`app/notes/actions.ts`) and to `GET /api/admin/users`.
3. Make `documents_for_user` use `auth.uid()` and revoke anonymous execution (new migration).
4. Enable RLS on `invoices` and revoke default grants (new migration).
5. Allowlist the fields in `PATCH /api/profile` so members cannot set `role`, `plan`, or `stripe_customer_id`.
6. Verify Stripe signatures in `app/api/webhooks/stripe/route.ts`.
7. Fix the `notes` select policy and the `documents` update `WITH CHECK`; add the owner predicate to `GET /api/documents/[id]`.
8. Restrict `link-preview` to public `https` hosts and stop returning the raw body.
9. Sanitize note HTML in `NoteViewer` and in `updateNote`.
10. Validate the `next` parameter in `app/auth/callback/route.ts` once the Suspected item is confirmed.
11. Add a basic set of security headers in `next.config.mjs` (Low).

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed. No live requests were made.
- No fixes were applied. Phase 6 was not run because the user asked for the report only.
- No prompt-injection attempts were found in the repository files that were read.
- Redacted secret: the Postlane key in `lib/email.ts` is shown only as `pl_p…REDACTED`.
