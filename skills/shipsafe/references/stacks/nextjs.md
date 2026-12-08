# Next.js

Load when the project depends on `next` (App Router `app/`, Pages Router `pages/`, `middleware.ts` or `proxy.ts`).

## Checks

### Route handler with no authentication
**Class:** missing-auth. **Usual severity:** high.
**Where to look:** `app/**/route.{ts,js}` (exported `GET`/`POST`/`PUT`/`PATCH`/`DELETE`), `pages/api/**`. Then `middleware.ts` / `proxy.ts` (`proxy` replaces `middleware` from v16) and its `config.matcher`.
**Finding when:** a handler that returns or changes non-public data calls no session check (`auth()`, `getServerSession`, `verifySession`, `getClaims`, token verify) before the work, and protection is assumed to come from middleware/proxy. Flag especially when the matcher does not cover the path, e.g. the common `'/((?!api|_next/static|...).*)'` excludes every `/api` route, or a list like `['/dashboard/:path*']` omits it. Even with full coverage, Next.js docs call proxy checks optimistic and say they should not be the only line of defense; route handlers must verify the user themselves.
**Not a finding when:** the endpoint is intentionally public (health check, public catalogue, sign-up/login, OAuth callback); a webhook verifies a signature (see webhook reference); the handler verifies the session and scopes the query to that user; or it only calls a `server-only` Data Access Layer whose functions verify the session (e.g. `cache`d `verifySession()`), authorize per record and return minimal DTOs (the pattern Next.js recommends). Then audit the DAL functions instead, and grep for db or `process.env` use outside the DAL, which bypasses it. Same applies to actions and pages below.
**Fix:** `const s = await verifySession(); if (!s) return new Response(null, { status: 401 })`, then filter by `s.userId`.

### Server Action without auth/authorization inside it
**Class:** missing-auth. **Usual severity:** high.
**Where to look:** files starting with `'use server'`, inline functions containing `'use server'`; every exported async function.
**Finding when:** an action that mutates or returns protected data does not verify the caller inside the action body (or a DAL function it calls). Each used action is reachable by direct POST regardless of which page renders it; a page-level or layout check, a hidden button, or proxy does not cover it (a matcher that excludes a path also skips actions on it). Arguments (FormData, ids, bound args via `.bind`) are attacker-controlled; trusting an `id`/`userId`/`role` argument is the same flaw (use **idor** if authenticated but no ownership check).
**Not a finding when:** the action (or the `server-only` DAL it delegates to) calls `auth()`/`verifySession()` and checks ownership or role before acting; the action is deliberately public (contact form) and touches nothing protected.
**Fix:** start each action with session verification; derive the user id from the session, not arguments; validate input with a schema.

Closure note: values captured by inline actions are encrypted and round-trip through the client. Next.js advises not to rely on that encryption for secrets, so flag secrets captured in closures as **secret-in-client** (medium).

### Server-only secrets or data reaching the client
**Class:** secret-in-client. **Usual severity:** high.
**Where to look:** `.env*` and grep `NEXT_PUBLIC_.*(SECRET|KEY|TOKEN|PASSWORD|SERVICE)`; files with `"use client"` importing db clients, `process.env.<non-public>`, or `lib/` modules without `import 'server-only'`; Server Components passing `user={row}` / spread DB objects to client components; actions returning raw `db.*.update(...)` results.
**Finding when:** a credential is in a `NEXT_PUBLIC_` variable (inlined into the browser bundle at build); or a client component receives a whole DB record containing fields like `passwordHash`, tokens, emails of other users; or an action returns a full record with such fields (report record leaks as **info-exposure**).
**Not a finding when:** the `NEXT_PUBLIC_` value is designed to be public (publishable/anon keys, analytics ids); props are a DTO with only rendered fields; secret-using modules start with `import 'server-only'` (build fails if imported client-side).
**Fix:** drop the prefix and read on the server; return a minimal object; add `import 'server-only'`.

### Route params used as object ids without ownership check
**Class:** idor. **Usual severity:** high.
**Where to look:** `app/**/[id]/page.tsx`, `[id]/route.ts`, `pages/api/**/[id].ts`, `params`, `searchParams`, `req.query`.
**Finding when:** `params.id` / `searchParams` select a record that is returned or modified without filtering by the session user or checking ownership/membership. Apply the access-control reference for detail.
**Not a finding when:** the query includes `userId: session.userId` (or org membership) or the record is public.
**Fix:** scope the lookup to the caller; return 404 otherwise.

### Redirect target taken from the request
**Class:** open-redirect. **Usual severity:** medium.
**Where to look:** grep `redirect(`, `permanentRedirect(`, `NextResponse.redirect(`, `Response.redirect(`, `router.push(` fed by `searchParams.get('next'|'redirect'|'returnTo'|'callbackUrl')`, `formData.get(...)`, `req.query`.
**Finding when:** the value reaches the redirect without validation. `redirect()` accepts absolute URLs to external sites. `new URL(param, request.url)` ignores the base when `param` is absolute, and a `//host` value takes only the scheme from the base, so the origin argument does not pin the host.
**Not a finding when:** the value is validated to a same-site relative path (starts with a single `/`, not `//` or `/\`) or parsed and its origin compared to the app origin / an allowlist; or the target is a server-side constant or a mapped key.
**Fix:**
```ts
const u = new URL(next ?? '/', req.nextUrl.origin)
const target = u.origin === req.nextUrl.origin ? u.pathname + u.search : '/'
```

### `dangerouslySetInnerHTML` with stored or request data
**Class:** xss. **Usual severity:** high.
**Where to look:** grep `dangerouslySetInnerHTML`; trace `__html` back to DB fields, CMS/user content, `searchParams`, markdown renderers with HTML enabled.
**Finding when:** the HTML originates from users, the database, or the request and is not sanitized before rendering.
**Not a finding when:** the HTML passes through a sanitizer such as DOMPurify (`DOMPurify.sanitize(html)`) or `sanitize-html` first; it is a build-time constant or developer-authored content.
**Fix:** render as text, or sanitize at the point the `{__html}` object is created.

## Sources
- https://nextjs.org/docs/app/guides/data-security — DAL/DTO, `server-only`, `NEXT_PUBLIC_`, actions reachable by direct POST, page check does not cover actions, closure encryption not to be relied on, return-value filtering, audit list
- https://nextjs.org/docs/app/guides/authentication — proxy for optimistic checks only, not the only line of defense; verify in route handlers and Server Actions; layout checks insufficient
- https://nextjs.org/docs/app/api-reference/file-conventions/proxy — middleware renamed to proxy in v16, matcher semantics, excluded paths also skip Server Functions
- https://nextjs.org/docs/app/guides/environment-variables — `NEXT_PUBLIC_` values inlined into the client bundle at build
- https://nextjs.org/docs/app/api-reference/functions/redirect — `redirect` accepts absolute external URLs
- https://developer.mozilla.org/en-US/docs/Web/API/URL/URL — absolute `url` ignores `base`; `//host` takes scheme only
- https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html — validate redirect targets, compare parsed origin, avoid prefix matching
- https://react.dev/reference/react-dom/components/common — `dangerouslySetInnerHTML` requires trusted, sanitized HTML
