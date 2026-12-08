# Prisma ORM

Load when the project depends on `@prisma/client` or has a `schema.prisma` file.

## Checks

### Unsafe raw SQL built from strings
**Class:** sql-injection. **Usual severity:** critical
**Where to look:** grep `\$queryRawUnsafe|\$executeRawUnsafe|Prisma\.raw\(|\.raw\s*=|\$queryRaw\(|\$executeRaw\(`.
**Finding when:** request-derived data reaches the SQL text, i.e. any of:
- `$queryRawUnsafe` / `$executeRawUnsafe` whose first argument is built with `+`, `.concat` or a `` `...${x}...` `` string (not a tagged call);
- `$queryRaw` / `$executeRaw` called as a function with a built string, including an array given a fake `raw` property or a cast like `as any` / `as TemplateStringsArray`;
- `Prisma.raw(x)` (alone or inside `Prisma.sql` / a tagged template) where `x` comes from the request, e.g. a sort column or direction.
**Not a finding when:** the call is a tagged template, `` prisma.$queryRaw`... ${x}` `` or `` Prisma.sql`... ${x}` `` (Prisma sends `${}` values as prepared-statement parameters); `$queryRawUnsafe(sql, a, b)` where `sql` is a constant with `$1`/`$2` (or `?`) placeholders and input is passed only as the extra arguments; `Prisma.raw` gets only a constant or a value picked from a hard-coded allowlist.
**Fix:** use the tagged template. Identifiers cannot be parameters, so map them: `const col = { name: 'name', date: 'createdAt' }[req.query.sort] ?? 'createdAt'`.

### Request body used as `data`
**Class:** mass-assignment. **Usual severity:** high
**Where to look:** `create(|update(|upsert(|createMany(|updateMany(` with `data: req.body`, `data: body`, `data: await req.json()`, `data: { ...body }`, `data: input` where `input` is unvalidated or validated with `z.looseObject` / `.passthrough()` / `z.any()` / `z.record`.
**Finding when:** the object written can carry fields the caller must not set, as defined in `schema.prisma`: `role`, `isAdmin`, `orgId` / `tenantId`, `userId` / `ownerId`, `passwordHash`, `emailVerified`, `plan`, `credits`, balance fields; or a relation field the caller could add a nested `connect` to (e.g. linking to another org).
**Not a finding when:** a zod / yup / valibot schema lists only editable fields and strips unknown keys (zod's default `z.object` strips), and the parsed result is what is written; or the code builds `data` field by field (`{ name: body.name, bio: body.bio }`); or the model has no privileged fields.
**Fix:** `data: UpdateProfile.parse(body)` with `UpdateProfile = z.object({ name: z.string(), bio: z.string() })`; set `userId` / `orgId` from the session.

### Caller-controlled `where` / `orderBy` / `select` / `include`
**Class:** info-exposure. **Usual severity:** high
**Where to look:** `where: req.body.where`, `where: JSON.parse(req.query.filter)`, `include: body.include`, `select: query.select`, `orderBy: body.sort`, `...req.query` spread into query args.
**Finding when:** a client-supplied object is passed through as a query argument. Prisma's filter objects accept operators (`startsWith`, `contains`, `not`, `OR`, relation filters like `some`), so the caller can filter or sort on fields such as `passwordHash` or `resetToken` to infer values one character at a time, drop the tenant condition via `OR`, or `include` relations (sessions, other members) the endpoint was not meant to return.
**Not a finding when:** the code reads named scalar parameters (`where: { status: q.status }`) validated as strings/enums; `orderBy` / `include` keys are chosen from an allowlist; the tenant condition is applied outside the client object (`where: { AND: [clientFilter, { orgId }] }`) AND the client filter is limited to an allowlist of fields.
**Fix:** accept specific parameters and build the Prisma object server-side.

### Lookup by id without tenant or owner scope
**Class:** idor. **Usual severity:** high
**Where to look:** `findUnique({ where: { id`, `findFirst({ where: { id`, `update({ where: { id`, `delete({ where: { id`, `upsert({ where: { id` where `id` comes from `params`, query or body. Check `schema.prisma` for models carrying `userId`, `ownerId`, `orgId`, `teamId`, `workspaceId`.
**Finding when:** the model belongs to a user or tenant, the `where` has only the id (or other caller-supplied keys), and no earlier code in the handler loads the record and compares its owner/org to the session before returning or writing.
**Not a finding when:** the `where` also includes the session's id, e.g. `findFirst({ where: { id, orgId: session.orgId } })`, or `update({ where: { id, userId: session.user.id } })` (Prisma's unique `where` accepts extra non-unique fields); or the record is fetched first and the handler returns 403/404 when `record.orgId !== session.orgId`; or the model is public by design (published posts, product catalogue).
**Fix:** add the session-derived owner or org field to the `where`; for `updateMany`/`deleteMany` check the returned `count`.

### Full records returned to the client
**Class:** info-exposure. **Usual severity:** high
**Where to look:** `return Response.json(user)`, `res.json(await prisma.user.find…)`, `NextResponse.json(...)`, server components passing records to client components, `include: { user: true }` / `include: { members: true }` in responses.
**Finding when:** a model containing secrets or third-party personal data (`password`, `passwordHash`, `resetToken`, `apiKey`, `twoFactorSecret`, `email`/`phone` of other users) is returned without `select` or `omit`; by default Prisma returns every scalar field of the model and of each included relation.
**Not a finding when:** the query uses `select` with only safe fields; `omit: { passwordHash: true }` is set on the query or globally on `new PrismaClient({ omit: … })`; the record is mapped to a DTO before sending; the model has no sensitive fields and the record belongs to the caller.
**Fix:** `select: { id: true, name: true, image: true }` on the query and on nested relations.

### Tenant-scoped role change with no check of the caller's role
**Class:** privilege-escalation. **Usual severity:** high
**Where to look:** `membership.update`, `member.update`, `user.update` with `data: { role` / `isAdmin` / `permissions`; routes like `/members/[id]/role`, `/invite`, `/admin`.
**Finding when:** the handler scopes the update to the caller's org (`where: { id, orgId: session.orgId }`) but never loads the caller's own membership/role and requires admin/owner, so any member can promote themselves or others; or the role value is unrestricted and a lower role can assign `owner`.
**Not a finding when:** the handler (or a shared guard it calls) verifies the caller's role from the database or verified session, e.g. `if (me.role !== 'OWNER') return 403`, and the assignable roles are limited to those at or below the caller's.
**Fix:** load `me = await prisma.membership.findFirst({ where: { userId: session.user.id, orgId } })`, check `me.role`, validate the new role with an enum.

## Sources
- https://www.prisma.io/docs/orm/prisma-client/using-raw-sql/raw-queries — tagged templates and `Prisma.sql` are parameterised; `*Unsafe` with placeholders escapes arguments; concatenation, faked `raw` and `Prisma.raw` are injectable; identifiers cannot be parameters.
- https://www.prisma.io/docs/orm/prisma-client/queries/excluding-fields — `omit` per query and globally on the client; `select` for subsets.
- https://www.prisma.io/docs/orm/reference/prisma-client-reference — `WhereUniqueInput` accepts non-unique fields; string and relation filter operators; `select`/`include` control returned fields.
- https://www.prisma.io/docs/orm/prisma-client/queries/filtering-and-sorting — `OR`, `NOT`, relation `some` filters, sorting on related fields.
- https://zod.dev/api — `z.object` strips unknown keys by default; `z.looseObject` passes them through.
- https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization — object-level authorization on every id from the client.
- https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization — mass assignment and excessive data exposure.
- https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization — role checks on privileged functions.
