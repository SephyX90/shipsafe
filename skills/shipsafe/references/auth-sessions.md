# Authentication and sessions

Load when auditing login, session or token handling in any stack; for Auth.js / NextAuth also load `stacks/authjs.md`. Endpoints with no authentication are in `access-control.md`; CORS is in `secrets-config.md`.

## Checks

### JWT trusted without proper verification
**Class:** jwt-misuse. **Usual severity:** critical
**Where to look:** `jwt.decode(`, `jwt.verify(`, `jwtVerify(`, `algorithms`, `ignoreExpiration`, `expiresIn`, `alg`, manual `split(".")` + `atob`/`Buffer.from(..., "base64")` on tokens; JWT secrets in code (`secret = "..."`).
**Finding when:** claims are read from a token that was only decoded (not verified); the verifier accepts `none` or an algorithm list mixing HMAC and public-key algorithms; the algorithm is taken from the token header; expiry is ignored or tokens are issued with no `exp`; or the HMAC secret is a short/guessable literal (also report secret-in-repo).
**Not a finding when:** a maintained library verifies with a fixed `algorithms` list, a key from env/KMS, and `exp` is set on issue. Decoding without verifying is fine for display only when nothing authorises on it.
**Fix:** `jwt.verify(token, key, { algorithms: ["HS256"] })`; issue with `expiresIn`; secret of at least 160 bits from a CSPRNG.

### Session cookie missing protective attributes
**Class:** weak-auth. **Usual severity:** low (medium when the app has an XSS finding or serves over plain HTTP)
**Where to look:** `res.cookie(`, `Set-Cookie`, `cookies().set(`, `express-session`/`cookie-session` options, `SESSION_COOKIE_*` settings, `httpOnly:`, `secure:`, `sameSite:`.
**Finding when:** the cookie holding the session id or token is set with `httpOnly: false` (scripts can read it, so XSS steals the session) or without `Secure` in production (sent over plain HTTP); or `SameSite=None` on a session cookie with no CSRF token on state-changing requests. `SameSite=None` without `Secure` is rejected by browsers, a bug rather than a hole.
**Not a finding when:** `HttpOnly` and `Secure` set (Secure may be off only for local dev); `SameSite=Lax` or `Strict`. Missing `SameSite` alone is not a finding: some browsers default to `Lax`, and SameSite is defence in depth, not a CSRF replacement.
**Fix:** `{ httpOnly: true, secure: true, sameSite: "lax", path: "/" }`; consider the `__Host-` prefix.

### Session id not regenerated or not invalidated
**Class:** weak-auth. **Usual severity:** medium
**Where to look:** login handler (`req.session.regenerate`, `session.cycle_key`, `session_regenerate_id`), logout handler (`req.session.destroy`, `DELETE FROM sessions`, `res.clearCookie`), password change handler.
**Finding when:** with server-side sessions, login sets the user on the existing session without regenerating its id (fixation); or logout only clears the cookie and the server-side session stays valid; or password change leaves other sessions active. For stateless JWTs, report only if the app claims revocation (logout, "sign out everywhere", ban) but has no denylist or token version check.
**Not a finding when:** the framework regenerates on login by default; logout destroys the server record; JWTs are short-lived and no revocation is promised.
**Fix:** regenerate on login and privilege change; destroy server-side on logout.

### Weak password storage
**Class:** weak-auth. **Usual severity:** high
**Where to look:** signup, login, change-password code; grep `createHash(`, `md5`, `sha1`, `sha256`, `password ===`, `password: body.password` written to DB; `hashlib`, `MessageDigest`.
**Finding when:** passwords are stored in plaintext, encrypted reversibly, or hashed with a fast digest (MD5, SHA-1, SHA-256, even salted); or compared as plaintext at login.
**Not a finding when:** Argon2id, scrypt, bcrypt (cost at least 10) or PBKDF2 (high iteration count) via a maintained library, compared with the library's verify function.
**Fix:** `argon2.hash(pw)` / `bcrypt.hash(pw, 12)`; re-hash on next login to migrate. Note bcrypt ignores input beyond 72 bytes.

### Reset, verification or invite token lifecycle
**Class:** insecure-reset-flow. **Usual severity:** high
**Where to look:** forgot/reset/verify/invite/magic-link handlers; token tables; grep `Math.random`, `random.random`, `rand(`, `Date.now()`, `uniqid`, `randomBytes`, `secrets.token_`, `expires`.
**Finding when:** the token is from a non-cryptographic PRNG, a timestamp, an incrementing id or a hash of the email (critical when it alone sets a new password); or it never expires; or it stays valid after use; or the reset endpoint accepts a user id/email from the request instead of resolving the user from the token. Storing tokens in plaintext is a lower-severity note.
**Not a finding when:** a CSPRNG (`crypto.randomBytes`, `secrets.token_urlsafe`) with enough length, a checked expiry, deletion/marking on use, user resolved from the token row.
**Fix:** 32 random bytes, store a hash with `expiresAt`, delete on success.

## Sources
- https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication — unsigned/weak JWTs, unchecked expiry, weak password storage, reset brute force.
- https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html — reject `none`, pin algorithms, `exp`, 160-bit HMAC secrets, revocation needs state.
- https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html — Secure/HttpOnly/SameSite, regenerate on privilege change, server-side invalidation on logout.
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie — attribute semantics, `None` requires `Secure`, some browsers default to `Lax`, `__Host-` prefix.
- https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html — Argon2id/scrypt/bcrypt/PBKDF2 parameters, fast hashes unsuitable, bcrypt 72-byte limit.
- https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html — CSPRNG tokens, expiry, single use, consistent responses.
- https://cwe.mitre.org/data/definitions/338.html — weak PRNG for security purposes.
