# Access control

Load when auditing any route handler, API endpoint, server action, RPC or resolver that reads or changes data belonging to users or tenants.

**Choosing the class.** Ask in order: (1) Is the caller's identity checked at all? No → `missing-auth`. (2) Identity checked, but an id from the request picks a record that is never tied to that identity → `idor`. (3) The caller ends up holding a role, or running an admin-only action, they do not have → `privilege-escalation`. (4) The route to that outcome is unfiltered body fields written to a record (for example `role`, `isAdmin`, `ownerId`) → `mass-assignment`. One root cause, one finding.

## Checks

### Endpoint with no authentication
**Class:** missing-auth. **Usual severity:** critical (writes, personal data), high (other protected reads).
**Where to look:** route definitions (`app.get(`, `router.post(`, `export async function GET|POST|PUT|PATCH|DELETE`, `"use server"`, `@app.route`, resolver maps); compare against auth calls (`getSession`, `auth()`, `getServerSession`, `currentUser`, `verifyToken`, `requireAuth`, `req.user`) and middleware matchers (`middleware.ts` `matcher`, `app.use(` order).
**Finding when:** the handler returns or mutates non-public data and no session/token check runs on its path: no call in the handler, no middleware whose matcher covers this path, and no router-level guard. Server actions count as public endpoints even if only called from protected pages.
**Not a finding when:** the endpoint is public by design (health/status, public catalogue, pricing, marketing content, login/signup themselves) and returns nothing user-specific; or a middleware/guard demonstrably runs first. Confirm coverage: read the matcher or mount path and check this route's actual path matches it, and that the guard rejects (returns/throws) rather than only logging.
**Fix:** call the shared auth helper first and return 401 when absent: `const user = await requireUser(req); if (!user) return res.status(401).end();`

### Record selected by request id without ownership check
**Class:** idor. **Usual severity:** high (critical for writes/deletes or sensitive data).
**Where to look:** `req.params.id`, `req.query`, `params.id`, `searchParams.get(`, body ids flowing into `findUnique`, `findById`, `findOne`, `get(`, `update`, `delete`, `WHERE id =`, storage keys. Multi-tenant: `orgId`, `tenantId`, `workspaceId`, `teamId` read from params, body, query or headers.
**Finding when:** the caller is authenticated, but the query selects by a request-supplied id alone and nothing compares the record's owner/tenant to the session (no `userId: session.user.id` in the where clause, no post-fetch `record.ownerId !== user.id` rejection, no membership lookup). Tenant variant: the tenant/org id used to scope the query comes from the request and is not verified as one the caller is a member of. Unguessable ids (UUIDs) do not fix it.
**Not a finding when:** the query is scoped by the session's identity (`where: { id, userId: session.user.id }`) or a membership check runs against the session's tenant; the resource is meant to be shared (public profile, published post) and only public fields are returned; or database row-level security enforces ownership and the query runs as the end user (see below).
**Fix:** add the session owner to the lookup and return 404 when nothing matches: `findFirst({ where: { id, ownerId: user.id } })`.

### Admin or role-changing function callable by any signed-in user
**Class:** privilege-escalation. **Usual severity:** critical.
**Where to look:** paths and names with `admin`, `role`, `permissions`, `promote`, `invite`, `ban`, `impersonate`, `setPlan`, `users/:id` under PUT/PATCH/DELETE; role checks (`role ===`, `isAdmin`, `hasPermission`, `can(`, `@Roles`, `authorize(`).
**Finding when:** the handler checks only that a user is signed in, then performs an admin action (managing other users, changing roles, viewing all records, toggling features) without a server-side role/permission check; or the role check reads a value the client controls (request body/query, a header, a client-editable profile field, unverified token claims). A UI that hides the button is not a check.
**Not a finding when:** a server-side check on the session's stored role runs before the action (in the handler, or in an admin router/base controller this route is mounted under; confirm the mount path); or the operation only affects the caller's own non-privileged data.
**Fix:** `if (user.role !== "admin") return res.status(403).end();` using the role loaded from the server's records.

### Request body written to a record wholesale
**Class:** mass-assignment. **Usual severity:** high (critical when it reaches `role`, `isAdmin`, `ownerId`, `tenantId`, balance or plan fields).
**Where to look:** `create({ data: req.body })`, `update({ data: body })`, `Object.assign(record, req.body)`, `{ ...req.body }`, `new Model(req.body)`, `.set(req.body)`, `insert(body)`, `updateOne({...}, { $set: req.body })`, `await request.json()` passed straight into an ORM call.
**Finding when:** caller-supplied keys reach a create/update without an allowlist, and the model has at least one field the caller must not set. Name the field from the schema/model definition.
**Not a finding when:** fields are picked explicitly (`{ name, bio } = body`), a schema validator strips unknown keys before the write (zod `z.object()` strips unknown keys by default, `z.strictObject()` rejects them; Nest `ValidationPipe({ whitelist: true })` with a DTO), or the model declares an allowlist (Laravel `$fillable`, Spring `setAllowedFields`). A denylist alone is weaker: report only if a sensitive field is missing from it.
**Fix:** `const { name, bio } = schema.parse(body); update({ where: { id: user.id }, data: { name, bio } })`.

### Whole records returned with sensitive fields
**Class:** info-exposure. **Usual severity:** high (hashes, tokens, others' personal data), medium otherwise.
**Where to look:** `res.json(user)`, `return Response.json(rows)`, `findMany()` with no `select`, `SELECT *` sent to the client, `include: { user: true }`, serialisers, props passed from server to client components.
**Finding when:** the response carries fields such as `password`/`passwordHash`, reset or verification tokens, API keys, session ids, MFA secrets, or other users' email/phone/address, and the caller is not entitled to them. Check the model to see which columns a bare query returns.
**Not a finding when:** a `select`/projection, response DTO, serializer or model-level field exclusion removes those fields (read it to confirm it covers this response); or the data is the caller's own non-secret profile.
**Fix:** project explicitly: `select: { id: true, name: true, avatarUrl: true }`.

## Shared notes for "Not a finding when"

- **Row-level security one layer down.** Valid only if RLS is enabled on the table, a policy ties rows to the user, and the query runs as the end user, not with a service-role key, table owner or a role with `BYPASSRLS`. If any of those fail, the app-layer gap stands.
- **Wrapper or middleware.** Name the wrapper (`withAuth(handler)`, `protectedProcedure`, guard decorator) and confirm this exact export is wrapped. Confirm the middleware matcher covers this path and the HTTP method. Unwrapped siblings in the same file are common.
- **Allowlisted fields.** Confirm the allowlist is applied on this write path, not only on a different route.

## Sources
- https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization — object checks on every client id; unguessable ids not enough
- https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization — admin functions reachable by regular users
- https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization — data exposure, mass assignment
- https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html — deny by default, server-side checks on every request
- https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html — allowlists and DTOs; denylist not enough alone
- https://cwe.mitre.org/data/definitions/306.html — missing authentication
- https://cwe.mitre.org/data/definitions/639.html — user-controlled key
- https://cwe.mitre.org/data/definitions/915.html — mass assignment
- https://zod.dev/api — `z.object` strips, `z.strictObject` rejects unknown keys
- https://docs.nestjs.com/techniques/validation — `whitelist: true`
- https://www.postgresql.org/docs/current/ddl-rowsecurity.html — RLS default deny; owner/`BYPASSRLS` bypass
