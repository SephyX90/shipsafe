# Supabase

Load when the project uses Supabase (`@supabase/supabase-js`, `@supabase/ssr`, `supabase/migrations/*.sql`, `supabase/config.toml`).

## Checks

### Table in an exposed schema without RLS
**Class:** rls-missing. **Usual severity:** critical.
**Where to look:** `supabase/migrations/*.sql`, `schema.sql`: every `create table` in `public` (or any schema in `config.toml` `[api] schemas`); grep `enable row level security`.
**Finding when:** a table holding user or business data has no matching `alter table ... enable row level security`. The publishable/anon key ships to every browser and the Data API reaches the table directly, so checks in app code are skipped entirely. Tables made in the SQL editor or migrations do not get RLS automatically.
**Not a finding when:** RLS is enabled with owner-scoped policies; the table is in a schema not exposed to the API; grants to `anon`/`authenticated` are revoked.
**Fix:** `alter table public.t enable row level security;` then add policies per operation.

### Policy that only checks "signed in" or nothing
**Class:** rls-permissive. **Usual severity:** high.
**Where to look:** `create policy` on per-user tables; grep `using (true)`, `with check (true)`, `auth.role() = 'authenticated'`, `to authenticated` with no row condition, `or auth.uid() is null`.
**Finding when:** a policy on rows that belong to one user lets any caller, or any signed-in user, select/update/delete every row. Any self-registered account passes `auth.role() = 'authenticated'`. A branch `or auth.uid() is null` admits every anon request.
**Not a finding when:** the table is intentionally public read-only (catalogue, published posts) and only a SELECT policy is permissive; the condition binds the row, e.g. `(select auth.uid()) = user_id` or a membership subquery.
**Fix:** `using ((select auth.uid()) = user_id)`.

### UPDATE without `with check`, INSERT not bound to caller
**Class:** rls-permissive. **Usual severity:** high.
**Where to look:** `create policy ... for update`, `for insert`, `for all`.
**Finding when:** an UPDATE policy's `with check` is a looser condition than `using` (e.g. `true`) so the owner can rewrite `user_id` to another account; or an INSERT `with check` is `true` / only checks sign-in, so rows can be created as someone else. (When `with check` is omitted Postgres reuses `using` for new rows; that is fine if `using` is owner-scoped.)
**Not a finding when:** `with check` is omitted and `using` binds to `auth.uid()`, or `with check ((select auth.uid()) = user_id)` is present; a trigger or column default forces `user_id := auth.uid()`.
**Fix:** add `with check ((select auth.uid()) = user_id)`.

### Policy trusts user-editable metadata
**Class:** privilege-escalation. **Usual severity:** critical.
**Where to look:** grep `user_metadata`, `raw_user_meta_data`, `auth.jwt() ->`, in policies, functions and server code (`user.user_metadata.role`).
**Finding when:** a role, tenant, plan or admin flag is read from `user_metadata`. Users can change it themselves with `auth.updateUser()`.
**Not a finding when:** the claim comes from `app_metadata` / `raw_app_meta_data` (not user-writable) or from a roles table the user cannot write.
**Fix:** store authorization data in `app_metadata` or a protected table; read `auth.jwt() -> 'app_metadata'`.

### Abusable SECURITY DEFINER function or RLS-bypassing view
**Class:** security-definer. **Usual severity:** high.
**Where to look:** grep `security definer`, `create view`, `security_invoker`, `grant execute`, `.rpc(`.
**Finding when:** a definer function (runs as its owner, normally `postgres`, which bypasses RLS) has any of: no `set search_path`; takes a user id / tenant id parameter and acts on it instead of `auth.uid()`; is in an exposed schema with default execute (any role, including `anon`, can call it unless revoked) and reads or writes per-user data without an ownership check in its body. Also: a view over RLS tables in an exposed schema without `with (security_invoker = true)` (Postgres 15+), which runs as the view owner.
**Not a finding when:** `set search_path = ''`, names schema-qualified, uses `auth.uid()` internally, `revoke execute ... from public, anon` with grants only to the roles that need it, or lives in a non-exposed schema. Views with `security_invoker = true`, or with access revoked from `anon`/`authenticated`.
**Fix:** `security invoker` where possible; else `set search_path = ''`, check `auth.uid()`, revoke execute from `public, anon`.

### Secret / service-role key reaches the browser
**Class:** secret-in-client. **Usual severity:** critical.
**Where to look:** `.env*`, grep `NEXT_PUBLIC_.*SERVICE`, `VITE_.*SERVICE`, `PUBLIC_.*SECRET`, `sb_secret_`, `SUPABASE_SERVICE_ROLE_KEY` imported in `"use client"` files, `src/` of SPA builds.
**Finding when:** a `sb_secret_...` key or legacy `service_role` JWT is in a public-prefixed variable or a module bundled for the client. It maps to `service_role`, which bypasses RLS.
**Not a finding when:** it is the publishable (`sb_publishable_...`) or legacy `anon` key; the secret is read only in server-only code.
**Fix:** move to a non-public env var, use only on the server, rotate the key.

### Service-role client used for user requests without own checks
**Class:** idor. **Usual severity:** high.
**Where to look:** `createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY` / secret key in route handlers, server actions, edge functions; follow its `.from(...)` calls.
**Finding when:** the admin client reads or writes rows chosen by request input (id, email, body) and the code never verifies the caller and checks ownership/role first. RLS does not run for it.
**Not a finding when:** the handler verifies the user server-side (`getClaims()`/`getUser()`) and filters by that id or confirms an admin role before the query; or it is a webhook/cron with its own verified secret.
**Fix:** use the per-request user client (RLS applies), or add `.eq('user_id', verifiedUserId)` after verification.

### Server trusts `auth.getSession()`
**Class:** missing-auth. **Usual severity:** high.
**Where to look:** server files, `middleware.ts`/`proxy.ts`, route handlers, server actions: grep `auth.getSession(`.
**Finding when:** the user/id from `getSession()` decides access in server code. Supabase docs: it reads the session from cookies without revalidating it; never trust it server-side.
**Not a finding when:** access decisions use `auth.getClaims()` (verifies the JWT signature; recommended for protecting pages and data) or `auth.getUser()` (asks the Auth server); `getSession()` used only client-side or for non-security display.
**Fix:** `const { data } = await supabase.auth.getClaims(); const uid = data?.claims.sub;`

### Storage bucket open or not owner-scoped
**Class:** unsafe-upload. **Usual severity:** high.
**Where to look:** `insert into storage.buckets` / `createBucket(` with `public: true`; `create policy ... on storage.objects`; `storage.foldername(name)`, `owner_id`.
**Finding when:** private files sit in a public bucket (public URLs download without any policy check); or an `storage.objects` INSERT/UPDATE/DELETE/SELECT policy only checks `bucket_id` / sign-in, letting users overwrite or read others' files.
**Not a finding when:** the bucket only holds public assets; policies require `(storage.foldername(name))[1] = (select auth.uid()::text)` or `owner_id = (select auth.uid()::text)`.
**Fix:** private bucket plus path- or owner-scoped policies; signed URLs for downloads.

### Privileged columns writable on own row
**Class:** privilege-escalation. **Usual severity:** high.
**Where to look:** UPDATE policies on `profiles`/`users`/`accounts` with columns like `role`, `is_admin`, `plan`, `credits`, `org_id`; grep `grant update (`.
**Finding when:** an owner-scoped UPDATE policy exists and the table also stores privilege or billing columns; RLS is row-only, so the user can set those columns via the Data API.
**Not a finding when:** table-level UPDATE is revoked and `grant update (name, avatar_url)` lists only safe columns; a trigger rejects changes to those columns; privileges live in a separate table users cannot write.
**Fix:** move roles/plan to a protected table, or `revoke update on public.profiles from authenticated; grant update (display_name) on public.profiles to authenticated;`

## Sources
- https://supabase.com/docs/guides/database/postgres/row-level-security — RLS, using/with check, metadata, definer, views, secret keys
- https://supabase.com/docs/guides/api/securing-your-api — RLS not default outside dashboard, default grants
- https://supabase.com/docs/guides/database/functions — `search_path = ''`, default execute incl. `anon`
- https://supabase.com/docs/guides/api/api-keys — publishable vs secret keys
- https://supabase.com/docs/guides/auth/server-side/nextjs — `getSession()` vs `getClaims()`/`getUser()`
- https://supabase.com/docs/guides/storage/security/access-control — `storage.objects` policies, public buckets
- https://supabase.com/docs/guides/database/postgres/column-level-security — RLS is row-only; column grants
