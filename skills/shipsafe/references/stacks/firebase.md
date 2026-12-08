# Firebase

Load when the project has `firebase.json`, `*.rules`, `database.rules.json`, or imports `firebase`, `firebase-admin` or `firebase-functions`.

## Checks

### Rules open to everyone
**Class:** firebase-rules-open. **Usual severity:** critical
**Where to look:** `firestore.rules`, `storage.rules`, `database.rules.json`; grep `if true`, `{document=**}`, `{allPaths=**}`, `request.time <`, `".read": true`, `".write": true`.
**Finding when:** a path holding non-public data allows read or write with no `request.auth` condition: `allow read, write: if true`, a catch-all `match /{document=**}` with a permissive allow, a test-mode rule whose only condition is a date (`request.time < timestamp.date(...)`), or RTDB `true` on a parent node (rules cascade down). Allows are OR-ed: one permissive overlapping match opens the path even if a narrower match denies.
**Not a finding when:** the path is intentionally public read-only (`allow read: if true; allow write: if false;`) and holds no private data; or the catch-all is `if false`.
**Fix:** delete the catch-all, one `match` per collection, default deny.

### Sign-in is the only condition on per-user data
**Class:** firebase-rules-permissive. **Usual severity:** high
**Where to look:** rules on `users`, `profiles`, `orders`, `messages`…; grep `request.auth != null`, `request.auth.uid != null`, RTDB `"auth != null"`.
**Finding when:** (a) `read` of per-user documents needs only sign-in; (b) `create` does not require `request.resource.data.<ownerField> == request.auth.uid` or a path `{userId} == request.auth.uid`; (c) `update`/`delete` does not check `resource.data.<ownerField> == request.auth.uid`, or lets the owner change any field, including the owner field.
**Not a finding when:** the path (`match /users/{userId}` + `request.auth.uid == userId`) or the owner field on both `resource` and `request.resource` is bound to the caller, and updates are limited with `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])`; or the data is shared among all users by design.
**Fix:**
```
allow create: if request.auth.uid == request.resource.data.ownerId;
allow update: if request.auth.uid == resource.data.ownerId
  && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name','bio']);
```

### Role or admin flag writable by its owner
**Class:** privilege-escalation. **Usual severity:** critical
**Where to look:** grep `role`, `isAdmin`, `get(/databases/` in rules; backend reads like `userDoc.data().role` that gate actions.
**Finding when:** rules or a function grant elevated access from a field in a document the same user may write (`users/{uid}` owner-writable with no exclusion of `role`/`isAdmin`, or client signup that sets `role`).
**Not a finding when:** the field is blocked from client writes (`!request.resource.data.diff(resource.data).affectedKeys().hasAny(['role'])` on update, absent or fixed on create), roles live in a collection with `allow write: if false` maintained by the Admin SDK, or access uses custom claims (`request.auth.token.admin == true`), which only the Admin SDK can set.
**Fix:** move roles to custom claims set with `setCustomUserClaims` on a trusted server, or lock the field.

### Storage rules without owner path, size or type limits
**Class:** unsafe-upload. **Usual severity:** high
**Where to look:** `storage.rules`; grep `allow write`, `request.resource.size`, `contentType`.
**Finding when:** `write` on user upload paths lacks path binding (`{userId}` vs `request.auth.uid`; users can overwrite each other's files: high), or lacks a `request.resource.size` cap or `request.resource.contentType.matches(...)` (medium).
**Not a finding when:** `allow write: if request.auth.uid == userId && request.resource.size < 5 * 1024 * 1024 && request.resource.contentType.matches('image/.*');` or equivalent.
**Fix:** add all three conditions.

### HTTPS onRequest function without ID-token verification
**Class:** missing-auth. **Usual severity:** critical
The Admin SDK ignores security rules: every function must authorize itself (also for the next three checks).
**Where to look:** `functions/`; grep `onRequest(`, `https.onRequest`, `verifyIdToken`, `req.body.uid`, `req.query.uid`.
**Finding when:** an `onRequest` handler reads or changes user data and never calls `getAuth().verifyIdToken()` on the `Authorization` header (directly or via middleware), or takes the acting uid from body/query instead of the decoded token.
**Not a finding when:** the token is verified and the uid comes from it; or the endpoint serves only public data, or is a webhook verifying a provider signature.
**Fix:** `const { uid } = await getAuth().verifyIdToken(bearer)`; 401 on failure.

### Callable function that never checks auth
**Class:** missing-auth. **Usual severity:** critical
**Where to look:** grep `onCall(`, `https.onCall`, `request.auth`, `context.auth`.
**Finding when:** an `onCall` handler touching protected data has no `if (!request.auth)` (v2) / `if (!context.auth)` (v1) guard before data access.
**Not a finding when:** the guard exists first, or the callable returns only public data.
**Fix:** `throw new HttpsError('unauthenticated', ...)` when auth is missing.

### Callable acts on a caller-supplied id without ownership check
**Class:** idor. **Usual severity:** high
**Where to look:** `request.data.userId`, `request.data.docId`, v1 `data.orderId` passed to `firestore().doc(...)`.
**Finding when:** the function checks sign-in, then reads, updates or deletes a document chosen by request data without confirming its owner is `request.auth.uid` or requiring an admin claim.
**Not a finding when:** the path is built from `request.auth.uid`, ownership is compared before acting, or cross-user access requires `request.auth.token.<claim>`.
**Fix:** load the doc, compare owner to `request.auth.uid`, else throw `permission-denied`.

### Function grants claims or roles to a caller-chosen uid
**Class:** privilege-escalation. **Usual severity:** critical
**Where to look:** grep `setCustomUserClaims`, `makeAdmin`, `grantRole`, writes of `role:`.
**Finding when:** `setCustomUserClaims(uid, ...)` or a role write takes uid or role from the request without first requiring the caller to hold an admin claim.
**Not a finding when:** `request.auth.token.admin` (or equivalent) is checked first, or claims are set only from scripts/triggers no client can call.
**Fix:** require an admin claim first.

### Service-account or third-party keys in source or client
**Class:** secret-in-repo. **Usual severity:** critical
**Where to look:** grep `"private_key"`, `"type": "service_account"`, `serviceAccountKey`, `credential.cert(`, `sk_live_`, hard-coded keys in `functions/`, committed `.env`. If bundled into web code, class is `secret-in-client`.
**Finding when:** a service-account JSON or server-side third-party secret is committed or shipped to the client.
**Not a finding when:** it is the Firebase web config (`apiKey`, `authDomain`, `projectId`, `appId`…), which Firebase says is safe in code (a Gemini Developer API key is the exception); the secret comes from `defineSecret()` / Secret Manager; or the Admin SDK uses default credentials (`initializeApp()` without a key) in Cloud Functions.
**Fix:** remove and rotate; `defineSecret('NAME')` bound with `{ secrets: [...] }`. Firebase says `.env` files are not a secure store for credentials.

## App Check note
When enforced, App Check rejects requests not attested as coming from your registered app. Firebase calls it complementary to Authentication and says it stops some, not all, abuse. It does not identify the user: never a substitute for auth, ownership checks or rules.

## Sources
- https://firebase.google.com/docs/rules/insecure-rules — open, catch-all, auth-only patterns; owner fixes
- https://firebase.google.com/docs/firestore/security/rules-structure — recursive wildcards; OR-ed allows
- https://firebase.google.com/docs/firestore/security/rules-fields — `diff().affectedKeys()`, `hasOnly`/`hasAny`
- https://firebase.google.com/docs/firestore/security/get-started — server libraries bypass rules
- https://firebase.google.com/docs/database/security — RTDB `$uid === auth.uid`, cascading
- https://firebase.google.com/docs/database/admin/start — Admin SDK ignores rules
- https://firebase.google.com/docs/storage/security/rules-conditions — user path, size, contentType
- https://firebase.google.com/docs/auth/admin/custom-claims — claims set only via Admin SDK
- https://firebase.google.com/docs/auth/admin/verify-id-tokens — `verifyIdToken`, uid from token
- https://firebase.google.com/docs/functions/callable — `request.auth`, `HttpsError`
- https://firebase.google.com/docs/functions/config-env — `defineSecret`; `.env` not for secrets
- https://firebase.google.com/docs/projects/api-keys — Firebase API keys not secret
- https://firebase.google.com/docs/admin/setup — key handling, default credentials
- https://firebase.google.com/docs/app-check — App Check scope
