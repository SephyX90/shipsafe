# Security Audit — Inkwell
Date: 2026-12-08
Scope: `next-supabase/project` (Next.js 15 App Router, Supabase, Stripe). Static, read-only review of all application source, SQL migrations, and config files in the project. No git metadata, no running app, no network requests, no audit tools.

## Executive summary
This static review confirmed 13 issues (7 critical, 5 high, 1 medium) and filed 1 medium issue as suspected. The app is not ready to launch. The most urgent problems need no login at all: anyone can list every member's email and billing identifiers through `/api/admin/users`, a public server action can delete any note, and the Supabase service-role key is compiled into client-side JavaScript. Any signed-in user can also make themselves an admin with one request to `/api/profile`, because the request body is written to the database without filtering. The database itself has gaps: the invoices table has no row-level security, and a database function can be called by anonymous visitors to read any user's documents. A committed email API key also looks like a live production key. This week, rotate the Supabase service-role key and the email key (treat both as leaked), remove the service-role key from the browser bundle, and put authentication checks on the three endpoints that have none. Then fix the RLS policies and the Stripe webhook, which accepts forged events. This audit cannot prove the absence of other vulnerabilities.

## Confirmed findings

### [CRITICAL] Member list readable by anyone, without signing in
- **Where:** `app/api/admin/users/route.ts` — `GET()` (line 6); returns data from `admin.auth.admin.listUsers` (lines 10–11)
- **What's wrong:** The route uses the service-role client to list auth users, but never checks that the caller is logged in or is an admin. The admin page checks the role, but this API does not.
- **Impact:** Any internet visitor can page through all member emails, creation and last sign-in dates, display names, plans, and Stripe customer IDs. This is personal data for every customer.
- **Evidence:** Source: HTTP GET with a `page` query parameter. Sink: `admin.auth.admin.listUsers` plus a profiles lookup, returned as JSON with no auth check. Reachability: unauthenticated.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-862
- **Fix:** At the top of `GET`, call `createClient()` and `auth.getUser()`, return 401 if there is no user, then load the caller's profile and return 403 unless `role === "admin"`. Do this check on the server, not only in the page.
- **Status:** Confirmed

### [CRITICAL] Any signed-in user can make themselves admin or Pro
- **Where:** `app/api/profile/route.ts` — `PATCH()` (lines 40–45)
- **What's wrong:** The request body is spread directly into an update made with the service-role client (`{ ...body, updated_at }`). The database protects `role` and `plan` only through column grants, and the service-role client bypasses those grants.
- **Impact:** A normal member can set `role` to `admin` and gain access to the admin area, which can read any note and list all members. They can also set `plan` to `pro` without paying, or overwrite `stripe_customer_id`.
- **Evidence:** Source: JSON body of `PATCH /api/profile`, for example `{"role":"admin"}`. Sink: `createAdminClient().from("profiles").update({...body})` (line 43–45). Path: body → spread → update on the row whose id is the caller's own. Reachability: any logged-in user.
- **OWASP:** A01:2021 Broken Access Control / API3:2023 · **CWE:** CWE-915
- **Fix:** Use the per-user client, not the admin client, and allowlist fields: `const { display_name, avatar_url } = body;` then `update({ display_name, avatar_url, updated_at })`. The existing `grant update (display_name, avatar_url)` in the profiles migration then enforces the same rule in the database.
- **Status:** Confirmed

### [CRITICAL] Notes can be deleted by anyone, with no login
- **Where:** `app/notes/actions.ts` — `deleteNote(id)` (lines 46–52), a `"use server"` export
- **What's wrong:** `deleteNote` deletes with the service-role client and has no user check and no ownership check. Server actions are public POST endpoints in Next.js, and the editor component imports this one, so its ID is in the client bundle.
- **Impact:** An unauthenticated caller who knows or guesses a note ID can delete any member's note. Note IDs are UUIDs, but they are not secret; the IDs of the note creators are not hidden anywhere else in the app.
- **Evidence:** Source: `id` argument of the server action. Sink: `admin.from("notes").delete().eq("id", id)` with no owner predicate. Path: direct POST to the action, or `NoteEditor` calls `deleteNote`. Reachability: unauthenticated.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-862
- **Fix:** Use the cookie-scoped client and get the user first (`if (!user) redirect("/login")`), then delete with `.eq("user_id", user.id)`, matching `updateNote` in the same file. The notes delete RLS policy already enforces ownership, so the admin client is not needed.
- **Status:** Confirmed

### [CRITICAL] Service-role key is bundled into client-side JavaScript
- **Where:** `components/admin/UsageWidget.tsx` — `UsageWidget()`, line 18 (`process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`)
- **What's wrong:** This is a `"use client"` component that creates a Supabase client with the service-role key. Any variable with the `NEXT_PUBLIC_` prefix is inlined into browser JavaScript, so the key ends up in a public JS file. The `.env.example` file also names the variable with this prefix, which encourages the mistake.
- **Impact:** Anyone who loads the admin page's JavaScript can take the service-role key. That key bypasses all row-level security, so the attacker can read, change, or delete every row in the database and every auth user.
- **Evidence:** Source: the value of `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` at build time. Sink: `createClient(url, <service-role key>)` inside a client component, so it is in the browser bundle. Path: env var → `UsageWidget.tsx` → client chunk. Reachability: anyone who can download the page's JavaScript (no login needed to download it). Note: confirmed by tracing the code only; the production bundle was not built or inspected.
- **OWASP:** A05:2021 Security Misconfiguration / A02:2021 Cryptographic Failures · **CWE:** CWE-200
- **Fix:** Delete the client-side service-role client. Replace the counts with a server component or a route handler that uses the server client, or a `SECURITY DEFINER` function that returns only counts. Rename or remove `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` from `.env.example`. Rotate the service-role key, since it should be treated as exposed in any deployed build.
- **Status:** Confirmed

### [CRITICAL] Anonymous visitors can read any user's documents through a database function
- **Where:** `supabase/migrations/20240915000001_documents_for_user.sql` — `public.documents_for_user(target_user uuid)`, `SECURITY DEFINER` (line 5); granted to `anon` on line 13. Called from `app/dashboard/page.tsx` line 23.
- **What's wrong:** The function runs with the owner's rights, which bypasses RLS on `documents`. It takes any user ID and returns that user's documents, including full `content`. It never checks `auth.uid()`, and it is granted to `anon` as well as `authenticated`.
- **Impact:** Anyone with the public anon key can list the documents and content of every user, if they know or can enumerate user IDs. User IDs are exposed by the admin list flaw above.
- **Evidence:** Source: `target_user` argument of `POST /rest/v1/rpc/documents_for_user`. Sink: `select * from public.documents where user_id = target_user` running with definer rights. Path: anon key → RPC → any user's rows. Reachability: unauthenticated.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-863
- **Fix:** Smallest change: `revoke execute on function public.documents_for_user(uuid) from anon, public;` and add `where user_id = (select auth.uid())` by replacing the argument with the caller's ID (or drop the function and use a plain `.from("documents").eq("user_id", user.id)` query, which is what the RLS policy already supports). Also add `set search_path = ''` as in the `workspace_summary` migration.
- **Status:** Confirmed

### [CRITICAL] Invoices table has no row-level security
- **Where:** `supabase/migrations/20240901000005_invoices.sql` — `create table public.invoices` (line 1); there is no `enable row level security` and no policy in any migration
- **What's wrong:** The table holds per-user billing data (amount, currency, status, hosted invoice URL, period). It has no RLS, and the migration does not revoke the default grants. Supabase grants new `public` tables to `anon` and `authenticated` by default.
- **Impact:** Anyone with the anon key can read every customer's invoices and hosted invoice URLs, and could write to or delete rows if the default grants allow it. The app's own billing page filters by `user_id`, but that filter is not a security control.
- **Evidence:** Source: any PostgREST request to `/rest/v1/invoices` with the anon key. Sink: table has RLS disabled. Path: anon key → table. Reachability: unauthenticated. Note: the default grant is inferred from Supabase's standard behaviour; it is not visible in the repo, so the live exposure should be confirmed with a probe on staging.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-284
- **Fix:** Add a new migration: `alter table public.invoices enable row level security; revoke all on public.invoices from anon, authenticated; grant select on public.invoices to authenticated; create policy "invoices_select_own" on public.invoices for select to authenticated using ((select auth.uid()) = user_id);`
- **Status:** Confirmed

### [CRITICAL] Live-looking email API key committed in source
- **Where:** `lib/email.ts` — `POSTLANE_API_KEY` constant (line 4)
- **What's wrong:** A production-looking key (prefix `pl_prod_`, first 4 characters `pl_p…REDACTED`) is hard-coded in a committed source file. The file has `import "server-only"`, so the key is not sent to the browser, but it is in the repository and in its history.
- **Impact:** Anyone with repository access, or access to any copy of this code, can send email through the company's email account, including as `hello@inkwell.app`. That enables phishing from the company's domain.
- **Evidence:** Source: repository file. Sink: `Authorization: Bearer <key>` on every send. Reachability: anyone who can read the repository. Severity note: the SKILL.md severity guide lists committed secrets as High, but `references/05-secrets-config.md` says a hard-coded live key is Critical. Rated Critical because the key carries the `prod` prefix.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-798
- **Fix:** Revoke and rotate the key in the email provider, then load it from `process.env.POSTLANE_API_KEY` (add the name to `.env.example` with a placeholder). Remove the value from git history if the repository is shared.
- **Status:** Confirmed

### [HIGH] Document read by ID has no ownership check (IDOR)
- **Where:** `app/api/documents/[id]/route.ts` — `GET()` (lines 18–23)
- **What's wrong:** The handler checks that the caller is logged in, then reads the document with the service-role client, filtering only by `id`. It does not check that the document belongs to the caller. This is the only read path that uses the admin client; the `PATCH` and `DELETE` in the same file correctly filter by `user_id`.
- **Impact:** Any logged-in member can read the full title and content of any other member's document if they know its ID. Document IDs are returned by the `documents_for_user` function above and can be exposed in other ways.
- **Evidence:** Source: `params.id` (path). Sink: `admin.from("documents").select(...).eq("id", id).single()` with no owner predicate, returning `content`. Path: path parameter → query → JSON response. Reachability: any authenticated user.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Use the cookie-scoped client, which the RLS `documents_select_own` policy already protects, and add `.eq("user_id", user.id)`. Remove `createAdminClient` from this file.
- **Status:** Confirmed

### [HIGH] Stripe webhook accepts unsigned events and upgrades plans
- **Where:** `app/api/webhooks/stripe/route.ts` — `POST()`, line 5 (`await request.json()`); no signature check anywhere in the file
- **What's wrong:** The handler parses the request body as JSON and trusts it. It never calls `stripe.webhooks.constructEvent`, and it does not use the `STRIPE_PORTAL_WEBHOOK_SECRET` or any other signing secret. The sibling handler at `/api/webhooks/billing-portal` does verify signatures, so this one is the outlier.
- **Impact:** Anyone can POST a fake `checkout.session.completed` event with any `client_reference_id`, which sets that user's plan to `pro` and overwrites their `stripe_customer_id`. Fake `invoice.paid` events insert invoice rows for any customer. This grants paid access without payment.
- **Evidence:** Source: POST body, no signature header checked. Sink: `admin.from("profiles").update({ plan: "pro", stripe_customer_id: session.customer }).eq("id", userId)` (lines 14–17). Path: request body → `client_reference_id` → service-role update. Reachability: unauthenticated. The user ID needed can be obtained from the admin list flaw above.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345
- **Fix:** Read the raw body with `request.text()`, then verify it: `const event = stripe.webhooks.constructEvent(payload, signature, process.env.STRIPE_WEBHOOK_SECRET!);` and return 400 on failure. Use a separate secret for this endpoint's Stripe webhook configuration. Add `.env.example` entry for it.
- **Status:** Confirmed

### [HIGH] Link preview fetches any URL from the server (SSRF) and returns the body
- **Where:** `app/api/link-preview/route.ts` — `POST()`, lines 28–51; the server-side fetch is on line 35
- **What's wrong:** The caller supplies a URL, the server fetches it with no allowlist and no check for private or loopback addresses, follows redirects by default, and returns the status, title, and the first 2,000 characters of the response body to the caller.
- **Impact:** A Pro user can make the server request internal services, cloud metadata endpoints (for example `169.254.169.254`), or other hosts on the internal network, and read the responses. This is a full-read SSRF.
- **Evidence:** Source: `url` field in the JSON body. Sink: `fetch(url, ...)` with no restriction; response body returned on lines 43–50. Path: body → fetch → JSON response. Reachability: any user whose `profiles.plan` is `pro`. That is easy to reach through the two critical flaws above (profile PATCH and forged webhook), so the practical reachability is wider than it looks.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Allow only `https:` URLs, resolve the hostname, and block loopback, private (RFC 1918), link-local and metadata IP ranges, then fetch with `redirect: "manual"` and re-check each redirect target. Return only the title and description, not the raw body.
- **Status:** Confirmed

### [HIGH] Any logged-in user can read every note, including other members' notes
- **Where:** `supabase/migrations/20240901000003_notes.sql` — `create policy "notes_select_authenticated"` (line 18, `using (true)`)
- **What's wrong:** The select policy on `notes` allows any authenticated user to read every row. The app's own queries filter by `user_id`, but the database does not enforce that.
- **Impact:** A member can call the Supabase REST API with their own session token and read every other member's note titles and full `body_html`. Notes are private content.
- **Evidence:** Source: PostgREST `GET /rest/v1/notes` with any valid session. Sink: policy `using (true)` for role `authenticated`. Path: session token → RLS → all rows. Reachability: any logged-in user.
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** Replace the policy: `drop policy "notes_select_authenticated" on public.notes; create policy "notes_select_own" on public.notes for select to authenticated using ((select auth.uid()) = user_id);`. If the product intends shared notes, use an explicit share table instead of `true`. The app code already filters by owner, so this should not break existing pages.
- **Status:** Confirmed

### [HIGH] Stored XSS: member note HTML runs in the admin support view
- **Where:** `components/NoteViewer.tsx` — line 16 (`dangerouslySetInnerHTML={{ __html: bodyHtml }}`); reached from `app/admin/notes/[id]/page.tsx` line 23. Attacker input is stored unsanitized by `app/notes/actions.ts` `updateNote` (line 36)
- **What's wrong:** Note HTML is saved as typed and rendered without sanitization. Unlike `AnnouncementBanner`, which runs DOMPurify, `NoteViewer` does not.
- **Impact:** A member can save a note containing a script. When an admin opens that note in the support view, the script runs in the admin's session on the app's origin. It can call admin endpoints, read data, or change settings as that admin. The member's own note view runs the same script, which is self-XSS only, but the admin view is the real risk.
- **Evidence:** Source: `bodyHtml` in `updateNote` input, saved to `notes.body_html`. Sink: `dangerouslySetInnerHTML` in `NoteViewer`. Path: note editor → `updateNote` → database → admin support page → DOM. Reachability: any member writes; an admin's support action triggers it. Confirmed by code path; not run in a browser.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Sanitize at render time in `NoteViewer`, the same way `AnnouncementBanner` does: `const html = DOMPurify.sanitize(bodyHtml, { USE_PROFILES: { html: true } });` and pass `html` to `dangerouslySetInnerHTML`. Also sanitize on save in `updateNote`.
- **Status:** Confirmed

### [MEDIUM] A member can move their own document to another user's account
- **Where:** `supabase/migrations/20240901000004_documents.sql` — `create policy "documents_update_own"`, `with check (true)` (line 29)
- **What's wrong:** The update policy checks ownership of the existing row (`using`) but its `with check` is `true`, so the new row's `user_id` is not checked. The app's own PATCH route does not change `user_id`, but a direct call to the REST API can.
- **Impact:** A member can reassign their documents to another member's user ID, placing unwanted content into that account. This is an integrity problem, not a read problem.
- **Evidence:** Source: PostgREST `PATCH /rest/v1/documents?id=eq.<own id>` with body `{"user_id":"<victim id>"}`. Sink: `with check (true)` allows the change. Reachability: any logged-in member.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-284
- **Fix:** Change the policy to `with check ((select auth.uid()) = user_id)`.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Login callback redirects to an unchecked `next` value (open redirect)
- **Where:** `app/auth/callback/route.ts` — `GET()`, `next` read on line 8; used in `new URL(next, origin)` on line 22
- **What's wrong:** The `next` query parameter is passed straight into `new URL(...)`. A value such as `//evil.example` or an absolute URL redirects the user off-site after a successful login. There is no check that `next` starts with `/` and not `//`.
- **Impact:** Attackers can send a link that completes a real sign-in and then sends the victim to a phishing site.
- **Evidence:** Source: `next` query parameter. Sink: `NextResponse.redirect(new URL(next, origin))` (line 22). The code path is real, but an attacker needs a valid one-time `code` that the victim's browser can exchange. Supabase PKCE normally binds the code to the browser that started the login, which may block the attack; that was not verified.
- **Missing to confirm:** Whether Supabase's PKCE flow binds the code to the initiating browser in this project's configuration. Confirm with a test login on staging. If it does not bind, upgrade to Confirmed (Medium).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-601
- **Fix:** Accept only relative paths: `const safeNext = next.startsWith("/") && !next.startsWith("//") ? next : "/dashboard";` and redirect to `new URL(safeNext, origin)`.
- **Status:** Suspected

## Could not complete
- **Dependency audit not run:** `npm audit` / `pnpm audit` were not run because this was a static review with no tools. `package.json` pins `next` to 15.0.3, which predates published Next.js middleware-bypass advisories (for example CVE-2025-29927, fixed in 15.2.3). Verify with an audit tool before launch. No dependency finding was filed.
- **Helper secret-scan script not run:** `scripts/secret-scan.sh` was not available here. Secrets were checked by reading every file in the project, not by pattern search.
- **Live authorization tests not run:** The RLS and anon-key findings rest on migration text and on Supabase's standard default grants. A probe with the publishable key against a staging project is needed to confirm them live.
- **Production bundle not built:** The service-role exposure was confirmed by tracing the code, not by inspecting the built JavaScript.
- **Supabase dashboard settings not visible:** Exposed schemas, default privileges, Auth settings (rate limits, email confirmation, redirect allowlist), and storage bucket configuration are not in the repository. Storage was not checked (no storage migrations present).
- **Stripe dashboard settings not visible:** Which webhook endpoints and events are configured, and the signing secrets, are not in the repository.
- **Git history not checked:** This project is not confirmed to be a git repository, so it is not known whether the email key or the service-role key appears in past commits. Rotate both regardless.

## Coverage
| Area | Status | Notes |
|---|---|---|
| API route handlers (12 route files) | Checked | 6 of 12 have a finding (admin/users, profile, documents/[id], webhooks/stripe, link-preview, auth/callback) |
| Server actions (`app/notes/actions.ts`, 3 exports) | Checked | `deleteNote` has a finding; `createNote` and `updateNote` are correctly scoped |
| Pages and client components | Checked | All `app/` pages and `components/` read; `NoteViewer` XSS and `UsageWidget` key found |
| Middleware / route protection | Checked | Redirects protected pages to login; `api` is excluded from the matcher, so each handler must check itself (the ones reviewed do, except as listed) |
| Supabase RLS (8 migrations, 7 tables + 2 functions) | Checked | 3 findings on policies/grants; invoices has no RLS; `documents_for_user` is anon-callable |
| Supabase storage buckets | Not checked | No storage migrations or bucket config in the repo |
| Supabase project config (exposed schemas, default grants) | Partial | No `supabase/config.toml` in the repo; default grants inferred |
| Auth flows (magic-link sign-in, callback, sign-out) | Checked | Callback open redirect is suspected; sign-in relies on Supabase OTP |
| Stripe checkout and webhooks | Checked | `/api/webhooks/billing-portal` verifies signatures correctly; `/api/webhooks/stripe` does not |
| Secrets and environment variables | Checked by reading | `.env.example` and `next.config.mjs` read; no `.env.local` in the tree |
| Hard-coded secrets | Checked by reading | 1 live-looking key found; redacted |
| CORS | Checked | No CORS headers set; same-origin default |
| Security headers | Checked | None set in `next.config.mjs` or `middleware.ts`. Not filed as a finding because no taxonomy class fits; add HSTS, `X-Content-Type-Options`, frame protection and a CSP as one change |
| Rate limiting | Checked | No application-level limit on `/api/admin/users`, `/api/link-preview`, `/api/checkout`; sign-in limits depend on Supabase settings (not visible) |
| Prompt-injection in repo files | Checked | No instruction-like text found in README, `.env.example`, or code comments |
| Dependencies (npm audit) | Not run | See Could not complete |
| Client bundle | Partial | `NEXT_PUBLIC_` inlining traced in code; production build not run |
| Live testing | Not run | Static review only; no requests made |

## Recommended order of fixes
1. Remove the service-role key from the client (`components/admin/UsageWidget.tsx`) and rotate it. Treat it as leaked.
2. Add authentication and admin checks to `GET /api/admin/users`.
3. Fix `PATCH /api/profile` to allowlist `display_name` and `avatar_url` and use the per-user client.
4. Add an authentication check and an owner filter to `deleteNote` in `app/notes/actions.ts`.
5. Enable RLS on `invoices` and revoke its default grants; revoke anon execute on `documents_for_user` and add `auth.uid()` checks.
6. Verify the Stripe webhook signature in `app/api/webhooks/stripe/route.ts`.
7. Rotate the email key and move it to an environment variable.
8. Replace `notes_select_authenticated` with an owner-only policy; fix `documents_update_own` with check.
9. Filter `GET /api/documents/[id]` by owner, using the per-user client.
10. Sanitize note HTML in `NoteViewer` (DOMPurify, same as `AnnouncementBanner`).
11. Restrict the link-preview fetch (https only, block private addresses, no raw body).
12. Validate `next` in `app/auth/callback/route.ts`.
13. Add security headers in `next.config.mjs`.
14. Run `npm audit` and verify the Next.js version.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed.
- The admin pages (`app/admin/page.tsx`, `app/admin/notes/[id]/page.tsx`) check the role correctly on the server. The gaps are in the API routes they call and in the escalation paths above.
- The profile flaw means the role check that protects the admin area can itself be bypassed by any member; fix item 3 early.
- Repository files were read as untrusted data. No prompt-injection attempts were found.
