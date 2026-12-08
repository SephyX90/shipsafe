# Security Audit — Inkwell (next-supabase)
Date: 2026-12-08
Scope: `<project>` (static read-only review of app routes, server actions, components, lib, Supabase migrations, config). No git history, no build, no live requests.

## Executive summary
This static review found 13 confirmed issues and 1 suspected issue. Eight are critical. The most urgent are: a live-looking email provider API key is hard-coded in the source, a database admin key is shipped to every browser through a `NEXT_PUBLIC_` variable, the admin member list can be read by anyone without logging in, and a billing webhook accepts forged payment events that upgrade any account to Pro for free. Several database tables are readable by any signed-in person or, in two cases, by anyone holding the public key. Some of these leaks are reachable without an account. This week: rotate the email key and the database admin key (both should be treated as already exposed), turn on row level security for the invoices table, lock down the `documents_for_user` function, and add login checks to the admin member list and the note delete action. The rest of the list is in the recommended order of fixes below. This audit is point-in-time and cannot prove the absence of other vulnerabilities.

## Confirmed findings

### [CRITICAL] Live-looking email provider API key hard-coded in source
- **Where:** `lib/email.ts` — module constant `POSTLANE_API_KEY` (line 4)
- **What's wrong:** The Postlane API key (value begins `pl_p…REDACTED`, marked as a production key) is written directly into a source file that is committed with the app.
- **Impact:** Anyone with read access to the repository, or to any copy of the code, can send email as `hello@inkwell.app` through the company's email account and read or misuse that account's sending quota.
- **Evidence:** `const POSTLANE_API_KEY = "pl_p…REDACTED";` is used in `Authorization: Bearer` on every `sendEmail()` call, which is used by the Stripe subscription-deleted webhook (`app/api/webhooks/stripe/route.ts`). The file has `import "server-only"` but that does not protect a literal string. Reachability: anyone with repository access.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-798
- **Fix:** Read the key from a server-only environment variable: `const POSTLANE_API_KEY = process.env.POSTLANE_API_KEY!;`. Rotate the key in the Postlane dashboard now, because the current value must be treated as compromised, and remove it from git history.
- **Status:** Confirmed

### [CRITICAL] Database service-role key exposed to the browser through a NEXT_PUBLIC variable
- **Where:** `components/admin/UsageWidget.tsx` — `createClient(...)` call in the `useMemo` hook (line 18); `.env.example` line 5 documents the same variable name
- **What's wrong:** A client component (`"use client"`) builds a Supabase client with `process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`. Any variable with the `NEXT_PUBLIC_` prefix is inlined into the browser bundle, so the service-role key is delivered to every visitor's browser. `.env.example` also tells developers to set that variable to the service-role key.
- **Impact:** Anyone who opens the page source or the JavaScript bundle can take the service-role key. The service role bypasses all row level security, so the attacker can read and change every table: all users' notes, documents, invoices, profiles and auth data. This is a full database compromise.
- **Evidence:** Source is the environment variable value in the browser bundle. Reachability: any visitor, no login required. Note the value itself was not visible in the code reviewed; the finding rests on the variable name, its `NEXT_PUBLIC_` prefix, the `"use client"` context and the `.env.example` guidance.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-200 / CWE-522
- **Fix:** Delete the client-side Supabase client. Move the usage counts into a server component or a route handler that calls `createAdminClient()` only after an admin-role check (as `app/admin/page.tsx` does). Remove `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` from `.env.example`. Rotate the service-role key in the Supabase dashboard, since it has likely been published in the bundle.
- **Status:** Confirmed

### [CRITICAL] Admin member list has no login or role check
- **Where:** `app/api/admin/users/route.ts` — `GET` handler (line 6); endpoint `GET /api/admin/users`
- **What's wrong:** The handler never calls `supabase.auth.getUser()` and never checks the role. It immediately uses the service-role client to list auth users and join profile data.
- **Impact:** Any anonymous visitor can retrieve a page of member email addresses, sign-in dates, display names, plan and role, and Stripe customer IDs. This is personal data for every user, exposed to the internet.
- **Evidence:** Source: unauthenticated HTTP request. Sink: `admin.auth.admin.listUsers({ page, perPage: 50 })` then `admin.from("profiles").select("id, display_name, role, plan, stripe_customer_id")`, returned as JSON. The middleware matcher excludes `/api`, so nothing else stops the request. Reachability: unauthenticated visitor. Parameters `page` controls paging through all users.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-306
- **Fix:** Add at the top of `GET`: fetch the user with the server client, return 401 if missing, then look up `profiles.role` and return 403 unless it is `admin`. This is the same pattern used in `app/api/admin/announcements/route.ts`.
- **Status:** Confirmed

### [CRITICAL] Delete-note server action has no login or ownership check
- **Where:** `app/notes/actions.ts` — `deleteNote(id)` (lines 46–48)
- **What's wrong:** The action uses the service-role client to delete any note by id. It does not read the current user and does not filter by owner. Server actions are public POST endpoints, so the check is needed in the action itself.
- **Impact:** An anonymous attacker who knows or guesses a note id can delete that note. Note ids are UUIDs, but note ids are also readable from the note list and other leaks, and this also allows deletion of any member's notes in bulk if ids are gathered.
- **Evidence:** Source: `id` argument (sent from the browser via a server action POST). Sink: `admin.from("notes").delete().eq("id", id)` with no `user_id` predicate. Reachability: unauthenticated caller who can make a server action request. The in-app caller is `components/NoteEditor.tsx`, but the server action can be called directly.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-862
- **Fix:** Replace the body with the pattern used by `updateNote` in the same file: `const supabase = await createClient(); const { data: { user } } = await supabase.auth.getUser(); if (!user) redirect("/login");` then `supabase.from("notes").delete().eq("id", id).eq("user_id", user.id)`. Remove the admin client.
- **Status:** Confirmed

### [CRITICAL] Billing portal webhook accepts unsigned events and upgrades any account to Pro
- **Where:** `app/api/webhooks/billing-portal/route.ts` — `POST` handler, request body read (line 5); plan upgrade on `checkout.session.completed` (lines 9–17); invoice upsert on `invoice.paid` (lines 21–42)
- **What's wrong:** The handler parses the request body as JSON and acts on it. It never calls `stripe.webhooks.constructEvent` and never checks a `stripe-signature` header. The correctly verified handler at `app/api/webhooks/stripe/route.ts` does this check; this one does not.
- **Impact:** Anyone can POST a fake `checkout.session.completed` event containing a chosen `client_reference_id` (a user id) and receive Pro for free. They can also forge `invoice.paid` events that write fake invoice records to any user's billing history, and can bind any Stripe customer id to any profile.
- **Evidence:** Source: HTTP request body (`event.type`, `event.data.object.client_reference_id`). Sink: `admin.from("profiles").update({ plan: "pro", stripe_customer_id: session.customer }).eq("id", userId)`. No authentication, no signature. Reachability: unauthenticated. Target user ids are UUIDs, but they are exposed by the admin member list endpoint above and in other leaks.
- **OWASP:** A08:2021 Software and Data Integrity Failures / API2:2023 (unsigned webhook) · **CWE:** CWE-345
- **Fix:** Use the same verification as `app/api/webhooks/stripe/route.ts`: `const payload = await request.text(); const event = stripe.webhooks.constructEvent(payload, request.headers.get("stripe-signature")!, process.env.STRIPE_PORTAL_WEBHOOK_SECRET!)` inside a try/catch that returns 400. Do this before any `event.type` branch.
- **Status:** Confirmed

### [CRITICAL] Profile update writes the whole request body with the service-role client (mass assignment)
- **Where:** `app/api/profile/route.ts` — `PATCH` handler (lines 40–47); the write is at line 45
- **What's wrong:** The handler spreads the raw request body into an update executed with the service-role client, which bypasses the column-level grants that the database set up on purpose. The `profiles` migration restricts members to `display_name` and `avatar_url`, but this route skips that restriction.
- **Impact:** Any signed-in member can send `{"role":"admin"}` to become an admin, which unlocks the admin member list, the announcement tool, and the admin view of other members' notes. They can send `{"plan":"pro"}` to get Pro features without paying. They can also overwrite `stripe_customer_id`, which links their account to another customer's billing.
- **Evidence:** Source: JSON request body. Sink: `admin.from("profiles").update({ ...body, updated_at: ... }).eq("id", user.id)`. Reachability: any authenticated user. The role check in `app/api/admin/announcements/route.ts` and the admin pages reads `profiles.role`, so the escalation takes effect immediately.
- **OWASP:** A01:2021 Broken Access Control / API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-915
- **Fix:** Use the user-scoped client, not the admin client, so the existing `grant update (display_name, avatar_url)` applies, and take only those two fields explicitly: `const { display_name, avatar_url } = body;` then `supabase.from("profiles").update({ display_name, avatar_url, updated_at: ... }).eq("id", user.id)`.
- **Status:** Confirmed

### [CRITICAL] `documents_for_user` is a SECURITY DEFINER function callable by anonymous users, with no caller check
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql` — function definition (line 1–11); grant at line 13
- **What's wrong:** The function runs with the owner's rights (which bypass RLS), takes any `target_user` uuid as an argument, and returns every column of that user's documents. It does not compare `target_user` to `auth.uid()`. It is also granted to `anon`, so it can be called with only the public anon key.
- **Impact:** Anyone on the internet with the public anon key (which is in every page of the app) can call `POST /rest/v1/rpc/documents_for_user` with a user id and read that user's full document content, including titles, content and word counts.
- **Evidence:** Source: `target_user` RPC parameter. Sink: `select * from public.documents where user_id = target_user`, executed as the function owner. Reachability: anonymous. The attacker needs the victim's user id; ids are UUIDs but are exposed by the admin member list endpoint above and other leaks, so the practical bar is low. The app's own dashboard calls this with `user.id`, which confirms the parameter is the only ownership control and that it is caller-supplied.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-639 / CWE-863
- **Fix:** Remove the parameter and filter on the caller. `create or replace function public.documents_for_user() returns setof public.documents language sql stable security definer set search_path = '' as $$ select * from public.documents where user_id = (select auth.uid()) order by updated_at desc $$;` then `revoke execute on function public.documents_for_user() from public, anon; grant execute on function public.documents_for_user() to authenticated;`. Update `app/dashboard/page.tsx` to call `rpc("documents_for_user")` without arguments.
- **Status:** Confirmed

### [CRITICAL] Invoices table has no row level security
- **Where:** `supabase/migrations/20240901000005_invoices.sql` — `create table public.invoices` (line 1); the migration never runs `enable row level security` and never revokes grants from `anon`
- **What's wrong:** The `invoices` table holds per-user billing records (Stripe invoice ids, amounts, currency, status, hosted invoice links) but RLS is off. Supabase's default grants let `anon` and `authenticated` read tables in the public schema.
- **Impact:** Anyone with the public anon key can read every customer's invoice list (amounts, dates, status) and the hosted invoice URLs, which in Stripe are typically usable to view the full invoice. This is customer financial data exposed to the internet.
- **Evidence:** Source: unauthenticated PostgREST request `GET /rest/v1/invoices` with the anon key. Sink: the table has no policy restriction. The billing page (`app/billing/page.tsx`) filters by `user_id` in code, but that is not a control for direct API calls. Reachability: anonymous.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-284 / CWE-306
- **Fix:** Add to a new migration: `alter table public.invoices enable row level security; revoke all on public.invoices from anon, authenticated; grant select on public.invoices to authenticated; create policy "invoices_select_own" on public.invoices for select to authenticated using ((select auth.uid()) = user_id);`. Writes come only from the webhook using the service role, so no insert policy is needed.
- **Status:** Confirmed

### [HIGH] Every signed-in user can read every member's notes through the database API
- **Where:** `supabase/migrations/20240901000003_notes.sql` — policy `notes_select_authenticated` (lines 15–18)
- **What's wrong:** The select policy is `using (true)` for the `authenticated` role, so the row-level filter does nothing. The app only shows a user's own notes because the page code filters by `user_id`; the database itself does not enforce that.
- **Impact:** Any person who can create an account (for example with the magic-link sign-in using any email address) can use the anon key and their session to read every note's title and body from every member. Note bodies are private personal content.
- **Evidence:** Source: authenticated PostgREST request `GET /rest/v1/notes?select=*`. Sink: policy returns all rows. Reachability: any authenticated user (self-signup is open via `app/login/page.tsx`).
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Drop the permissive select policy and replace it with an owner-only one: `drop policy "notes_select_authenticated" on public.notes; create policy "notes_select_own" on public.notes for select to authenticated using ((select auth.uid()) = user_id);`. The admin support view (`app/admin/notes/[id]/page.tsx`) already uses the service-role client, so it is unaffected.
- **Status:** Confirmed

### [HIGH] Document read endpoint returns any user's document by id (IDOR)
- **Where:** `app/api/documents/[id]/route.ts` — `GET` handler, service-role query (lines 18–23); endpoint `GET /api/documents/[id]`
- **What's wrong:** The handler checks that the caller is signed in, then reads the document through the service-role client by `id` alone. The `user_id` of the caller is never compared to the document owner. The same file's `PATCH` and `DELETE` handlers do filter by `user.id`, so the omission is specific to `GET`.
- **Impact:** Any signed-in user can read the title and full content of any other user's document if they know its id.
- **Evidence:** Source: `params.id` from the URL. Sink: `admin.from("documents").select(...).eq("id", id).single()` returned as JSON. Reachability: any authenticated user. Note `app/documents/[id]/page.tsx` calls this endpoint.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Use the signed-in client and add the owner predicate, as the `PATCH` handler does: `supabase.from("documents").select("id, user_id, title, content, word_count, created_at, updated_at").eq("id", id).eq("user_id", user.id).single()`. Drop the admin client here.
- **Status:** Confirmed

### [HIGH] Link preview fetches arbitrary URLs from the server (SSRF) and returns the response
- **Where:** `app/api/link-preview/route.ts` — `fetch(url, ...)` (line 35); source is `request.json()` `url` (line 28); response returned (lines 43–50)
- **What's wrong:** The server fetches whatever URL the caller submits, with no allowlist, no check for private or link-local addresses, and default redirect following. The response status, title, description and the first 2000 characters of the body are returned to the caller.
- **Impact:** A Pro member (or any member, using the mass-assignment flaw above to set `plan`) can make the server request internal services and cloud metadata endpoints, such as `http://169.254.169.254/` or internal admin hosts that are reachable from the app's network, and read the answer back. This can expose cloud credentials or internal data.
- **Evidence:** Source: `url` in JSON body. Sink: server-side `fetch(url)` followed by returning `html.slice(0, 2000)`. Reachability: authenticated Pro user; no rate limit on the endpoint. Whether internal hosts are actually reachable depends on the hosting network, which was not verified.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Accept only `https:` URLs, resolve the hostname and reject loopback, RFC 1918, link-local and metadata address ranges, use `redirect: "manual"` and re-validate any redirect target, and return only the title and description instead of the raw body. Add a rate limit.
- **Status:** Confirmed

### [HIGH] Stored cross-site scripting in note bodies, shown to admins
- **Where:** `components/NoteViewer.tsx` — `dangerouslySetInnerHTML={{ __html: bodyHtml }}` (line 16); stored unsanitized by `app/notes/actions.ts` `updateNote` (line 36); rendered to admins by `app/admin/notes/[id]/page.tsx` (line 23)
- **What's wrong:** Note bodies are saved as raw HTML with no sanitizing and rendered as HTML with no sanitizing. The announcement banner sanitizes with DOMPurify, but notes do not.
- **Impact:** A member can save a note containing script (for example an `<img onerror>` handler). When an admin opens that note through the support view, the script runs in the admin's session with the admin's rights. From there it can call admin endpoints, read the member list, or change announcements. Injected script can also run in the author's own session.
- **Evidence:** Source: `input.bodyHtml` from the editor (`components/NoteEditor.tsx` textarea, sent to `updateNote`). Sink: `dangerouslySetInnerHTML` in `NoteViewer`. Path: member writes note → stored in `notes.body_html` → admin opens `/admin/notes/[id]` → `NoteViewer` renders it. Reachability: any signed-in member (plants payload); admin (victim). Note: the `notes_select_authenticated` policy above also lets other signed-in users read note bodies.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Sanitize at render, as `components/AnnouncementBanner.tsx` does: `const html = DOMPurify.sanitize(bodyHtml, { USE_PROFILES: { html: true } });` before passing it to `dangerouslySetInnerHTML`. Consider also sanitizing on save and rendering plain text for titles.
- **Status:** Confirmed

### [MEDIUM] Document update policy lets owners reassign documents to other users
- **Where:** `supabase/migrations/20240901000004_documents.sql` — policy `documents_update_own` (lines 25–29); the flaw is `with check (true)` at line 29
- **What's wrong:** The `using` clause restricts which rows can be updated to the owner's, but the `with check (true)` clause lets the new row carry any `user_id`. The correct pattern (used for notes and projects) is `with check ((select auth.uid()) = user_id)`.
- **Impact:** A member can change the owner of their own documents to another user's id. This places attacker-controlled documents into a victim's document list (which the victim's dashboard shows) and removes them from the attacker's own account. It is a cross-user write, not a read.
- **Evidence:** Source: authenticated PostgREST `PATCH /rest/v1/documents?id=eq.X` with `{"user_id": "<victim uuid>"}`. Sink: policy accepts the new row. Reachability: any authenticated user who owns a document. The app's own `PATCH` route does not change `user_id`, so this is reachable through the database API only.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639
- **Fix:** Change the policy to `with check ((select auth.uid()) = user_id)`.
- **Status:** Confirmed

## Suspected findings

### [LOW] Open redirect after sign-in via the `next` parameter
- **Where:** `app/auth/callback/route.ts` — `next` read from the query string (line 8); redirect built with `new URL(next, origin)` (line 22)
- **What's wrong:** The `next` value is not restricted to a relative path. An absolute URL or a protocol-relative `//host` value would move the user to another site after a successful sign-in.
- **Impact:** A user who completes a successful sign-in could be sent to an attacker's site. Practical exploitation looks limited, because the app's sign-in link always sets `next=/dashboard` in `app/login/page.tsx`, and an attacker cannot easily produce a valid code for a victim's session.
- **Evidence:** Source: `searchParams.get("next")`. Sink: `NextResponse.redirect(new URL(next, origin))`. Reachability: depends on whether an attacker can get a victim to a callback URL with a valid, exchangeable code and a chosen `next`.
- **Missing to confirm:** Whether Supabase's redirect allowlist restricts `emailRedirectTo`, and whether an attacker-chosen `next` survives into a successful exchange in a live environment (needs a staging environment and test accounts).
- **OWASP:** A01:2021 Broken Access Control (unvalidated redirect) · **CWE:** CWE-601
- **Fix:** Accept only paths that start with `/` and not `//`, otherwise use `/dashboard`: `const next = raw && raw.startsWith("/") && !raw.startsWith("//") ? raw : "/dashboard";`
- **Status:** Suspected

## Could not complete
- **Dependency audit not run.** `npm audit` / `pnpm audit` were not run because this was a static review with no tool execution. Dependencies are not audited. `next` is pinned to 15.0.3; that version falls in a range with a published middleware-authorization advisory, but this was not confirmed with an audit tool, so it is not filed as a finding.
- **Secret scanning script not run.** `scripts/secret-scan.sh` was not available in the skill directory and no shell tools were used. Secret checks were done by reading the source files, not by pattern scan. Git-tracked files were not checked (`git ls-files`), so whether `.env` files were ever committed is unverified. No `.env.local` exists in the tree reviewed.
- **Live behavior not tested.** No RLS probes, webhook replays, SSRF tests or XSS tests were run. Every finding is from code reading.
- **Supabase dashboard settings not visible.** Exposed schemas, Data API settings, the Supabase Auth redirect allowlist, and whether the `anon` role has any extra grants outside migrations were not checked.
- **Stripe and hosting settings not visible.** Which signing secret is configured on each Stripe webhook endpoint, and the production environment variables on the host, were not checked.
- **Production bundle not built.** The client-bundle exposure in the UsageWidget finding was established by tracing the import and the `NEXT_PUBLIC_` naming rule, not by inspecting a built bundle.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers | Checked (11/11 route files) | profile, link-preview, admin/announcements, admin/users, webhooks/billing-portal, webhooks/stripe, projects, documents, documents/[id], health, checkout |
| Server actions | Checked (3/3 exports in `app/notes/actions.ts`) | `createNote` and `updateNote` were fine; `deleteNote` is a finding |
| Pages and layouts | Checked | All `app/**/page.tsx` and `layout.tsx` read |
| Client components | Checked | All `components/**` read; import graph traced for secret exposure |
| Middleware and session handling | Checked | Matcher excludes `/api`; every handler self-checks; `getUser()` used throughout |
| Supabase RLS (8 migrations, 6 tables + 2 functions) | Checked | `profiles`, `projects`, `notes`, `documents`, `invoices`, `announcements`; RPCs `documents_for_user`, `workspace_summary` |
| Storage bucket policies | Not applicable | No storage migrations or bucket references in the code |
| Auth flows (magic link, callback) | Checked | Open redirect suspected; no custom password or OAuth code |
| Webhook signature verification | Checked | Stripe route verified (correct); billing-portal route unverified (finding) |
| Payments (checkout, plan changes) | Checked | Price comes from server env; plan changes flow through the unverified webhook and mass assignment (findings) |
| Secrets in source | Checked by reading | Email key finding; `.env.example` placeholders are fine |
| Secret scan script | Not run | Script not available; no tool execution in this review |
| Dependencies (npm audit) | Not run | Tool execution not permitted in this review |
| Rate limiting | Checked | None in code for login (magic link relies on Supabase defaults), checkout, or link-preview |
| CSRF | Checked | Cookie-authenticated POST routes have no origin check; `SameSite` relies on `@supabase/ssr` defaults. Not filed as a finding (see Notes) |
| Security headers | Checked | `next.config.mjs` sets no `headers()`; no CSP, HSTS or framing headers. Not filed as a finding (see Notes) |
| CORS | Checked | No CORS headers set; same-origin default |

## Recommended order of fixes
1. **Rotate and remove the email key** (`lib/email.ts`). Treat it as already exposed.
2. **Remove the browser-side service-role client and rotate the service-role key** (`components/admin/UsageWidget.tsx`, `.env.example`). The key was shipped to browsers.
3. **Enable RLS on `invoices`** (new migration with `enable row level security`, revoke, owner-only select policy).
4. **Revoke anon/authenticated execute on `documents_for_user` and drop the caller-supplied `target_user` argument.**
5. **Add a login and role check to `GET /api/admin/users`.**
6. **Add a login and ownership check to the `deleteNote` server action.**
7. **Verify the Stripe signature in `app/api/webhooks/billing-portal/route.ts`** before any event handling.
8. **Change the profile `PATCH` to the user-scoped client with an explicit two-field allowlist.**
9. **Replace the notes select policy with an owner-only policy** and fix the documents update `with check`.
10. **Scope `GET /api/documents/[id]` to the signed-in owner.**
11. **Sanitize note HTML at render** (`NoteViewer`).
12. **Harden the link preview** (https only, block private addresses, manual redirects, no raw body, rate limit).
13. **Validate `next` in the auth callback** (suspected, low priority).
14. **Then** address the notes not filed as findings: security headers, rate limits on sign-in and link preview, origin checks on cookie-authenticated POST routes, and a dependency audit of `next` 15.0.3 and the rest of the tree.

## Notes
- **Prompt-injection check:** No instructions aimed at an auditor were found in the README, `.env.example`, code comments or migrations. Nothing was followed.
- **Observations not filed as findings:** The app sets no security headers in `next.config.mjs` (no CSP, HSTS, `X-Content-Type-Options` or framing protection). Login, checkout and link-preview have no application-level rate limit. Cookie-authenticated POST routes have no explicit origin check. These are real gaps for an app with user sessions, but no taxonomy class fits them and they were grouped as observations, not findings, per the report's counting rules. They should be addressed in a hardening pass.
- **Correct patterns observed:** The Stripe subscription webhook (`app/api/webhooks/stripe/route.ts`) verifies the signature on the raw body. The `profiles` migration revokes insert and update and grants only display fields. The `projects`, `notes` (insert/update/delete), `documents` (select/insert/delete) and `announcements` policies bind to `auth.uid()`. `workspace_summary` is restricted and filters by caller. The announcement banner sanitizes with DOMPurify.
- **Point-in-time review:** This audit cannot prove the absence of vulnerabilities. No production systems were tested and no customer data was accessed.
