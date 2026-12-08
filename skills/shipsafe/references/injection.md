# Injection and untrusted input

Load when request data or stored user content reaches a SQL query, shell, file path, outbound HTTP request, HTML sink or redirect.

## Checks

### SQL built from strings
**Class:** sql-injection. **Usual severity:** critical.
**Where to look:** `query(`, `execute(`, `db.prepare(`, `sequelize.query`, `knex.raw` with `` `...${ `` or `+` building SQL; `$queryRawUnsafe`, `$executeRawUnsafe`, `Prisma.raw(`, `sql.raw(` (Drizzle), `sql.unsafe(` (postgres.js); `ORDER BY ${`, table/column names from input.
**Finding when:** a request-derived value is concatenated or `${}`-interpolated into SQL text that is sent unparameterised. Trace it to the request; constants and server-computed values are not findings.
**Not a finding when:** values use placeholders (`?`, `$1`, `:name`) with a separate values array; a parameterising tagged template (postgres.js or Drizzle `` sql`...${x}` ``, Prisma `` $queryRaw`...${x}` ``) with no `raw`/`unsafe` wrapper around the input; an ORM builder with object conditions; or identifiers and sort direction are mapped through a fixed allowlist to literal values.
**Fix:** `db.query("SELECT * FROM notes WHERE id = $1 AND owner = $2", [id, user.id])`.

### Shell command built from input
**Class:** command-injection. **Usual severity:** critical.
**Where to look:** `exec(`, `execSync(`, `spawn(`/`execFile(` with `shell: true`, `os.system`, `subprocess` with `shell=True`.
**Finding when:** a request-derived value is part of a command string run by a shell (`exec`/`execSync` always use one; `spawn`/`execFile` only with `shell` set).
**Not a finding when:** `execFile`/`spawn` run a fixed program, input is a separate array element, no `shell` option, and the value is checked against an allowlist or strict pattern; a free argument cannot start with `-`, or `--` precedes it.
**Fix:** `execFile("convert", ["--", inPath, outPath])` with server-generated paths.

### File path chosen by the request
**Class:** path-traversal. **Usual severity:** high.
**Where to look:** `fs.readFile`, `createReadStream`, `writeFile`, `unlink`, `res.sendFile`, `res.download`, `open(` taking `path.join(base, req.*)` or `` `${dir}/${name}` ``; archive extraction using entry names.
**Finding when:** a request-controlled name or path is combined with a base directory and used for file access with no containment check. `path.join` normalises `..` but does not confine it; `path.resolve` drops the base if a later segment is absolute.
**Not a finding when:** input is reduced with `path.basename()` or looked up in an id-to-file map; or the full path is resolved (`path.resolve`, or `realpath` when symlinks matter) and rejected unless it starts with `path.resolve(base) + path.sep`; or Express `res.sendFile(name, { root })` is used, which validates the path stays inside `root`.
**Fix:** `const p = path.resolve(BASE, name); if (!p.startsWith(path.resolve(BASE) + path.sep)) return res.status(400).end();`

### Server fetches a caller-supplied URL
**Class:** ssrf. **Usual severity:** high (critical on cloud hosts with a metadata service).
**Where to look:** `fetch(`, `axios`, `got(`, `http.get(`, `requests.get` where URL or host comes from the request: `url`, `imageUrl`, `webhookUrl`, `callback`, `avatar`; link previews, PDF/screenshot renderers, import-from-URL.
**Finding when:** the caller chooses the destination host and it is not checked against a host allowlist, or is checked by substring/prefix, or is checked but redirects are still followed, letting an allowed host bounce the request to an internal address.
**Not a finding when:** the server builds the URL and the caller only picks a path or id on a fixed host; or the parsed hostname is matched exactly against an allowlist with redirects disabled or re-validated; or, for open-ended fetching, every resolved IP is checked against loopback, private, link-local (including `169.254.169.254`) and IPv6 equivalents and the connection goes to that checked IP.
**Fix:** `const u = new URL(input); if (u.protocol !== "https:" || !ALLOWED.has(u.hostname)) reject();` then fetch with redirects disabled.

### Raw HTML sink fed with user data
**Class:** xss. **Usual severity:** high (stored), medium (reflected), low (self only).
**Where to look:** `dangerouslySetInnerHTML`, `.innerHTML =`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `v-html`, `bypassSecurityTrust`, `{@html`, `unsafeHTML`, the raw-output form of the server template engine; `href={userUrl}`; markdown rendered to HTML.
**Finding when:** request data, or stored data users can write, reaches one of these sinks without sanitising, or a user-supplied URL goes into `href`/`src` without a scheme check.
**Not a finding when:** rendered as text (JSX `{value}`, `{{ value }}`, `textContent`, auto-escaping templates); passed through a maintained sanitizer such as DOMPurify and not modified afterwards; the HTML is a constant or admin-authored only; URLs are restricted to `http:`/`https:`.
**Fix:** `dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }}`, or render as text.

### Redirect target taken from the request
**Class:** open-redirect. **Usual severity:** medium (high on OAuth/SSO return URLs that carry tokens).
**Where to look:** `res.redirect(req.query.*)`, `redirect(searchParams.get(`, `Location` set from input; params `next`, `returnTo`, `redirect`, `callbackUrl`, `continue`; client `window.location = param`.
**Finding when:** the target comes from the request and can point to another site, with no validation or only a prefix/substring check.
**Not a finding when:** an id is mapped to fixed destinations; or the value is parsed (`new URL(value, APP_ORIGIN)`) and its origin compared to an allowlist or the app's own origin.
**Fix:** `const u = new URL(next, APP_ORIGIN); redirect(u.origin === APP_ORIGIN ? u.pathname + u.search : "/");`

### Upload stored without restrictions
**Class:** unsafe-upload. **Usual severity:** high (medium when stored off the web root).
**Where to look:** `multer(`, `formidable`, `busboy`, `request.formData()`, `file.originalname`, `file.name`, `diskStorage`; writes into `public/`, `static/`, `uploads/` served by the app; signed upload URLs with no type/size condition.
**Finding when:** any of: the client filename becomes the stored name or path; no size limit (multer `limits.fileSize` defaults to unlimited); type unchecked, or checked only via client `Content-Type` or an extension denylist; files served from the app's own origin, where HTML/SVG would render.
**Not a finding when:** the server generates the name and takes the extension from an allowlist; size is capped; type is verified server-side; and files live outside the web root or on a separate storage domain, or are served with `Content-Disposition: attachment`.
**Fix:** `multer({ storage, limits: { fileSize: 5e6 }, fileFilter })` with `filename` returning `randomUUID() + allowedExt`.

## Sources
- https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html — parameterisation; allowlists for identifiers
- https://www.prisma.io/docs/orm/prisma-client/using-raw-sql/raw-queries — tagged `$queryRaw` safe; `Unsafe`/`Prisma.raw` not
- https://github.com/porsager/postgres — `sql` template parameterises; `sql.unsafe` not
- https://orm.drizzle.team/docs/sql — `sql` parameterises; `sql.raw` not
- https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html — avoid shell, argument arrays, allowlists, `--`
- https://nodejs.org/api/child_process.html — which functions use a shell
- https://nodejs.org/api/path.html — `join`, `resolve`, `basename` behaviour
- https://cwe.mitre.org/data/definitions/22.html — canonicalise, then check containment
- https://expressjs.com/en/5x/api/response — `sendFile` `root` containment
- https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html — allowlists, redirects, internal ranges, DNS rebinding
- https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html — escape hatches, safe sinks, DOMPurify, URL schemes
- https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML — XSS vector; `textContent`
- https://react.dev/reference/react-dom/components/common — `dangerouslySetInnerHTML`
- https://vuejs.org/guide/best-practices/security.html — `v-html`
- https://svelte.dev/docs/svelte/@html — `{@html}` unescaped
- https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html — mapping, parsed-URL allowlist
- https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html — allowlist, generated names, size, outside web root
- https://github.com/expressjs/multer — `fileSize` default, `originalname` untrusted
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Disposition — `attachment`
