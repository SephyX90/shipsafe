# Not a finding

Load when about to mark any finding `confirmed`: check it against this list first.

## Looks alarming, is correct (verify the one thing, then dismiss)

**missing-auth**
- Public route (health, status, pricing, public catalogue, login/signup, OAuth callback): verify it returns nothing user-specific and changes nothing protected.
- Handler with no auth call: verify no middleware, router guard or wrapper covers this exact path and method before reporting.

**idor**
- `findUnique({ where: { id } })` followed by an ownership comparison that rejects: verify the rejection returns/throws before data is used.
- Query with no app-level owner filter, database RLS on: verify RLS is enabled, a policy ties rows to the user, and the client is not a service-role/owner/`BYPASSRLS` connection.

**mass-assignment**
- `{ ...body }` after schema parsing: verify the schema strips or rejects unknown keys and has no sensitive field.

**sql-injection**
- `` sql`...${x}` `` / `` $queryRaw`...${x}` ``: tagged templates are parameterised; verify it is not the `Unsafe`/`raw`/`unsafe` variant.

**command-injection**
- `execFile`/`spawn` with an argument array: verify `shell: true` is absent.

**xss**
- `dangerouslySetInnerHTML` / `v-html`: verify the value is a constant, admin-authored, or passed through a sanitizer just before the sink.

**ssrf**
- `fetch(url)` where `url` is built from config: verify no part of the host comes from the request.

**secret-in-repo / secret-in-client**
- `pk_live_`/`pk_test_`, Supabase publishable/`anon`, Firebase web `apiKey`: public by design (see secrets-config). Verify it is not a secret/service key.
- `.env.example` with placeholders: verify the values are placeholders.
- `sk_test_` in tests: low at most; verify it is not also used at runtime.

**cors-misconfig**
- `Access-Control-Allow-Origin: *`: verify credentials are not allowed and the data is public.

**info-exposure**
- `res.json(user)`: verify which columns the query actually selects before claiming hashes or tokens leak.

## Report padding: never `confirmed` without evidence of exploitability

- **Missing security headers on a static or content-only site.** Clickjacking headers and CSP matter for pages with interactive, state-changing UI or that render user input; they do nothing for JSON APIs or redirects. Mention only if tied to a concrete reachable issue.
- **Absent rate limiting.** At most `suspected`, and only on a sensitive single operation (login, OTP check, password reset, paid third-party calls) where you found no limiter in code or platform config.
- **Dependency CVEs** not reported by the project's audit tool (`npm audit` or equivalent) run in this session, or with no reachable call into the affected function.
- **"Best practice" notes** (use a newer algorithm, add logging, hide `X-Powered-By`) with no vulnerable code path.
- **Theoretical issues**: the dangerous sink exists but no request-controlled value reaches it, or the code is dead, test-only or behind a disabled flag.

A finding must name the file, line, the input that reaches it and why the control is absent. If you cannot name all four, it is `suspected` or `unverified`, not `confirmed`.

## Sources
- https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html — which headers apply to pages versus APIs and redirects
- https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption — rate limiting on sensitive single operations
- https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html — reachable calls decide response; npm audit / Dependency-Check
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin — `*` cannot be used with credentials
- https://www.postgresql.org/docs/current/ddl-rowsecurity.html — RLS bypass by owners, superusers, `BYPASSRLS`
- https://nodejs.org/api/child_process.html — `execFile`/`spawn` without `shell` do not use a shell
- https://www.prisma.io/docs/orm/prisma-client/using-raw-sql/raw-queries — tagged `$queryRaw` is parameterised
- https://docs.stripe.com/keys — publishable keys safe to expose
- https://supabase.com/docs/guides/api/api-keys — publishable/anon keys for the browser
- https://firebase.google.com/docs/projects/api-keys — Firebase API keys in client config
