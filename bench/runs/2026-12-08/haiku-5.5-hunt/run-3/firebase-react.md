# Security Audit — Stallhop
Date: 2026-12-08
Scope: `<project>` (static review of the web client in `src/`, Cloud Functions in `functions/src/`, `firestore.rules`, `storage.rules`, `firebase.json`, `.env.example`, `README.md`, `package.json` files). No git repository, no live environment, no tests run.

## Executive summary
This static review found 13 confirmed issues (7 critical, 6 high) and 1 suspected issue. The most serious problems let anyone bypass payment, delete any customer account, and make themselves an admin, all without needing a real login. The Firestore `messages` collection and the public `uploads/` storage path are open to everyone, including people who are not signed in. A live Pushwire API key is hard-coded in the source. Several functions return other users' orders and the personal details of every member to any signed-in account. This week, rotate the Pushwire key and remove it from git history, add signature verification to the Stripe and shipping webhooks, add an admin check to `setUserRole` and an auth check to `deleteUserAccount`, and close the Firestore and Storage rules so that clients cannot write orders, roles or messages they do not own. Nothing was fixed, and no live system was tested, so this report cannot show that the app is secure; it lists what was checked and what was not.

## Confirmed findings

### [CRITICAL] Stripe webhook accepts unsigned events, so anyone can mark an order paid
- **Where:** `functions/src/webhooks.ts` — `stripeWebhook` (HTTP endpoint `POST /stripeWebhook`), line 12 (`const event = req.body;`), lines 14–41
- **What's wrong:** The handler never checks the `stripe-signature` header and never calls `stripe.webhooks.constructEvent`. It trusts whatever JSON is posted to it.
- **Impact:** Anyone on the internet can send a fake `checkout.session.completed` event naming their own pending order. The order is set to `paid`, an invoice is created, and the seller is notified, all without paying. This gives free goods and corrupts the order and invoice records.
- **Evidence:** Source is the HTTP request body (`req.body`, line 12). Sink is `ref.update({ status: "paid", ... })` (lines 28–32). Path: body → `event.data.object.metadata.orderId` (line 17) → Firestore order update. Reachability: unauthenticated visitor. The `orderId` is the buyer's own pending order, which the buyer can create through the normal checkout flow.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345 / CWE-347
- **Fix:** Read the raw body and verify it before acting. Recommended: `const event = getStripe().webhooks.constructEvent(req.rawBody, req.get("stripe-signature") ?? "", stripeWebhookSecret.value());` with `stripeWebhookSecret = defineSecret("STRIPE_WEBHOOK_SECRET")` added to the function's `secrets` list, and return 400 on failure.
- **Status:** Confirmed

### [CRITICAL] Checkout charges the amount the browser sends, not the product price
- **Where:** `functions/src/billing.ts` — `createCheckoutSession` (callable), line 10 (`const { orderId, amount } = request.data`), line 14 (validation only checks that `amount` is a positive integer), line 45 (`unit_amount: amount`). Client caller: `src/pages/CheckoutPage.tsx` line 36.
- **What's wrong:** The Stripe charge uses `amount` from the request. The server's own product record (`product.price`, loaded at line 32) is never compared with it or used.
- **Impact:** A buyer can open the checkout call with any amount, such as 1 cent, and pay that. Once the forged-webhook issue above is also considered, the order is marked paid for that amount.
- **Evidence:** Source: `request.data.amount` (line 10). Sink: Stripe `price_data.unit_amount` (line 45). Path: client input → Stripe session, with no server price lookup. Reachability: any signed-in user, for any order they own (`order.buyerId === request.auth.uid`, line 25).
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-602 / CWE-472
- **Fix:** Remove `amount` from the input. Use `const amount = product.price;` (from `productSnap`) for `unit_amount`, and reject the request if `product.price` is not a positive integer.
- **Status:** Confirmed

### [CRITICAL] `deleteUserAccount` has no authentication and can delete any user
- **Where:** `functions/src/admin.ts` — `deleteUserAccount` (HTTP endpoint `POST /deleteUserAccount`), lines 5–13 (no identity check; only the HTTP method is checked), line 20 (`adminAuth.deleteUser(uid)`), lines 25–26 (Firestore profile and avatar files deleted).
- **What's wrong:** The handler reads `uid` from the request body and deletes that account, along with its profile document and avatar files. It never verifies an ID token and never checks for an admin claim. The CORS allowlist does not stop direct calls from a script or curl.
- **Impact:** Anyone who knows or guesses a user ID can permanently delete that user's login, profile and avatar. Mass deletion is possible by iterating IDs (which can be enumerated through `listMembers`).
- **Evidence:** Source: `req.body.uid` (line 13). Sink: `adminAuth.deleteUser(uid)` (line 20), `db.collection("users").doc(uid).delete()` (line 25), `bucket.deleteFiles` (line 26). Reachability: unauthenticated visitor.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-306
- **Fix:** Verify the caller first: read `Authorization: Bearer <idToken>`, call `adminAuth.verifyIdToken`, require `decoded.admin === true`, and reject 401/403 otherwise. The client `src/lib/api.ts` already sends the token.
- **Status:** Confirmed

### [CRITICAL] `setUserRole` lets any signed-in user make anyone an admin
- **Where:** `functions/src/roles.ts` — `setUserRole` (callable), lines 7–10 (only checks that the caller is signed in; no check of the caller's role), lines 21–25 (`setCustomUserClaims` and `users/{uid}.role` written).
- **What's wrong:** There is no `request.auth.token.admin === true` check. Any signed-in member can call the function with their own `uid` or someone else's and set `role: "admin"`.
- **Impact:** Any member can become an admin. Admin claims then unlock `banUser` (which disables accounts and revokes sessions, `moderation.ts` line 8) and the admin screens. The effect is full administrative control of the marketplace.
- **Evidence:** Source: `request.data.uid` and `request.data.role` (line 12). Sink: `adminAuth.setCustomUserClaims(uid, { admin: ... })` (line 21). Path: any authenticated call → custom claim `admin: true` on the caller → `banUser` accepts it. Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-269
- **Fix:** Add `if (request.auth.token.admin !== true) throw new HttpsError("permission-denied", "Only admins can set roles.");` immediately after the sign-in check.
- **Status:** Confirmed

### [CRITICAL] Live Pushwire API key hard-coded in source
- **Where:** `functions/src/notifications.ts` — line 5 (`const PUSHWIRE_API_KEY = "pw_l…REDACTED"`, first 4 characters `pw_l`), used at line 15.
- **What's wrong:** A live-looking production API key is written into the source file rather than read from a secret. The key is also committed to the repository, so anyone with read access to the code has it.
- **Impact:** Anyone with the repository can send push notifications through the Pushwire account, under the owner's billing and quota, and can impersonate the app's messages to users.
- **Evidence:** The key matches the live pattern (`pw_live_`). It is used in the Authorization header of the outbound `fetch` (line 15). The README and `.env.example` do not reference this key, so it is not a placeholder.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-798
- **Fix:** Revoke and rotate the key at Pushwire now. Replace the constant with `defineSecret("PUSHWIRE_API_KEY")`, add it to the function's `secrets` list and deploy with `firebase functions:secrets:set PUSHWIRE_API_KEY`. Purge the old key from git history (for example with `git filter-repo`) before publishing the repository.
- **Status:** Confirmed

### [CRITICAL] Firestore `messages` collection is readable and writable by everyone, including signed-out visitors
- **Where:** `firestore.rules` — `match /messages/{messageId}`, line 43 (`allow read, write: if true;`)
- **What's wrong:** Every message in every conversation can be read, and new messages can be written or changed, with no sign-in and no participant check. The conversation's participant list is not consulted.
- **Impact:** Anyone can read private buyer–seller conversations, including addresses or payment arrangements shared in chat. Anyone can also forge messages that look like they come from a seller, or delete and overwrite messages, since `write` covers update and delete too.
- **Evidence:** The client reads messages by `conversationId` in `src/hooks/useConversation.ts` (lines 11–15), so the data is intended to be private to participants. The rule enforces nothing. Reachability: unauthenticated visitor, using the public Firebase web config from `src/lib/firebase.ts`.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-284 / CWE-639
- **Fix:** Replace the rule with `allow read: if signedIn() && request.auth.uid in get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;`, `allow create: if signedIn() && request.resource.data.senderId == request.auth.uid && request.auth.uid in get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;`, and `allow update, delete: if false;`.
- **Status:** Confirmed

### [CRITICAL] Storage `uploads/` path is public read and public write
- **Where:** `storage.rules` — `match /uploads/{allPaths=**}`, lines 19–21 (`allow read, write: if true;`). Client writer: `src/components/ChatInput.tsx` lines 23–24.
- **What's wrong:** Anyone can upload any file to `uploads/`, and anyone can read everything in it. Chat attachments are stored here, so they are also public with no sign-in.
- **Impact:** Anonymous users can fill the bucket with arbitrary files (storage cost and abuse), host malicious content on the project's storage domain, and read every chat attachment by guessing or enumerating paths. The attachment path is `uploads/{conversationId}/...`, and conversation IDs are visible to anyone who can read the open messages collection (see above).
- **Evidence:** No authentication, participant, size or content-type check on either operation. `ChatInput.tsx` sends `contentType: file.type` as provided by the browser.
- **OWASP:** A01:2021 Broken Access Control / A04:2021 Insecure Design · **CWE:** CWE-284 / CWE-434
- **Fix:** Require `request.auth != null`, restrict reads to conversation participants (`firestore.get` on the conversation, as with `messages`), and add `request.resource.size < 10 * 1024 * 1024 && request.resource.contentType.matches('image/(png|jpeg|gif|webp)')` to writes.
- **Status:** Confirmed

### [HIGH] Users can write their own `role` field and so pass the Firestore admin check
- **Where:** `firestore.rules` — `match /users/{uid}`, line 17 (`allow write: if signedIn() && request.auth.uid == uid;`), combined with `isAdmin()` at lines 10–13, which reads `users/{uid}.data.role == 'admin'`.
- **What's wrong:** The owner can write any field of their own profile document, including `role`. The admin test in `isAdmin()` reads that same field, so the check is defeated by the user it is meant to restrict.
- **Impact:** A member can write `role: "admin"` to their own profile and then read, update and delete all reports (`reports` rule, line 55). The app's admin page (`src/pages/AdminPage.tsx` line 22) is also gated by this field on the client. The custom-claim admin is separate and is still protected by the `setUserRole` finding above, so this issue gives access to reports and the admin UI, not to `banUser`.
- **Evidence:** Source: any field in the request body of a write to `users/{uid}`. Sink: the `role` value consulted by `isAdmin()`. Path: `set({ role: "admin" })` from the browser SDK (no field restriction in the rule) → `isAdmin()` true → `reports` read/update/delete. Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-269 / CWE-915
- **Fix:** Split the rule: on create require `request.resource.data.role == 'member'`; on update use `request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'banned', 'bannedBy', 'bannedAt'])` to deny. Base `isAdmin()` on `request.auth.token.admin == true` (the custom claim) instead of the profile field.
- **Status:** Confirmed

### [HIGH] Orders can be created and edited by any signed-in user, for any buyer or seller
- **Where:** `firestore.rules` — `match /orders/{orderId}`, lines 29–30 (`allow create: if request.auth != null;` and `allow update: if request.auth != null;`)
- **What's wrong:** Any signed-in user can create an order naming any buyer or seller and any amount and status. Any signed-in user can also update any existing order, including its `status`, `amount`, `buyerId`, `sellerId` and `shippingAddress`.
- **Impact:** A user can set another buyer's pending order to `paid` or `shipped`, lower its `amount`, or change its shipping address. A user can also fabricate `paid` orders with a chosen seller to trigger seller notifications and ship-now prompts. Read access is restricted correctly (line 26–28), so the damage is to order integrity, not to order privacy.
- **Evidence:** The rules do not compare `request.resource.data.buyerId` or `resource.data.buyerId` with `request.auth.uid`. The client `CheckoutPage.tsx` lines 27–35 writes `status: "pending"`, but nothing enforces it. Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639 / CWE-284
- **Fix:** On create require `request.resource.data.buyerId == request.auth.uid && request.resource.data.status == 'pending'`. On update, deny client writes entirely (`allow update: if false;`) because `markShipped`, `stripeWebhook` and `createCheckoutSession` all use the Admin SDK and are not affected by rules.
- **Status:** Confirmed

### [HIGH] `getOrderDetails` returns any order to any signed-in user (IDOR)
- **Where:** `functions/src/orders.ts` — `getOrderDetails` (callable), line 15 (`db.collection("orders").doc(orderId).get()`), lines 20–28 (returns the full order, including buyer and seller IDs, shipping address and tracking number).
- **What's wrong:** The function checks that the caller is signed in, then loads the order named by the client. It never checks that the caller is the buyer or the seller.
- **Impact:** Any signed-in user can read another person's order details, including their name-linked shipping address (via the buyer ID), tracking number and purchase history, by iterating order IDs.
- **Evidence:** Source: `request.data.orderId` (line 10). Sink: `snap.data()` returned at line 28 with no ownership test. Reachability: any signed-in user. (Compare `markShipped` at lines 48–50, which does check the seller, and `getInvoice`, which checks the buyer.)
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** After loading the order: `if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) throw new HttpsError("permission-denied", "You do not have access to this order.");`
- **Status:** Confirmed

### [HIGH] `listMembers` gives every signed-in user the emails, phone numbers and addresses of up to 200 members
- **Where:** `functions/src/users.ts` — `listMembers` (callable), line 9 (`orderBy("createdAt","desc").limit(200)`), lines 11–21 (returns `email`, `phone`, `address` for each member). Client: `src/pages/MembersPage.tsx` lines 10–11 only uses name, photo and role.
- **What's wrong:** The function returns personal contact data for all members to any signed-in account. The community page needs only the display name, photo and role.
- **Impact:** Any member account can harvest the personal email addresses, phone numbers and home addresses of members, for spam, phishing or stalking. A free sign-up is enough to do this.
- **Evidence:** Source: caller is any signed-in user (line 5). Sink: the response body contains `email`, `phone`, `address` (lines 16–18). Reachability: any signed-in user, and anyone can create an account with the public sign-up form.
- **OWASP:** API3:2023 Broken Object Property Level Authorization / A01:2021 · **CWE:** CWE-359 / CWE-200
- **Fix:** Return only `uid`, `displayName`, `photoPath` and `role` to non-admin callers, and include `email`, `phone` and `address` only when `request.auth.token.admin === true`.
- **Status:** Confirmed

### [HIGH] `importImageFromUrl` fetches any URL the caller provides (SSRF)
- **Where:** `functions/src/media.ts` — `importImageFromUrl` (callable), line 11 (`request.data?.url`), line 16 (`await fetch(url)`), with redirects followed by default.
- **What's wrong:** The server fetches an arbitrary caller-supplied URL. There is no scheme check, host allowlist, private-address block, or redirect control. The response status is echoed back in the error message on line 18.
- **Impact:** Any signed-in user can make the function server request internal or metadata endpoints reachable from Cloud Functions (for example the instance metadata service), and can use the status and error text to map which internal hosts and ports respond. The response body is only saved if it is an image, so direct data theft is limited, but probing is not.
- **Evidence:** Source: `request.data.url` (line 11). Sink: `fetch(url)` (line 16). Path: caller input → outbound request, with no validation. Reachability: any signed-in user (the sign-up form is public).
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Accept only `https:` URLs, check the hostname against an allowlist of image hosts, resolve the address and reject private, loopback and link-local ranges, and use `redirect: "manual"` (re-checking any redirect target), or reject redirects entirely.
- **Status:** Confirmed

### [HIGH] Chat messages are rendered as raw HTML, so any sender can run script in another user's browser
- **Where:** `src/components/MessageBubble.tsx` — `toDisplayHtml` lines 10–14 (only replaces newlines and wraps URLs; does not escape `<`, `>` or `"`), and line 20 (`dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }}`).
- **What's wrong:** Message text is inserted as HTML without escaping or sanitising. The URL regex on line 13 also allows `"` characters inside the captured URL, so a crafted link can break out of the `href` attribute.
- **Impact:** A malicious participant (and, because `messages` is open per the critical finding above, potentially any person) can send a message that runs JavaScript in the browser of whoever opens the conversation. That script can act as the victim: read the victim's Firestore data, send messages as them, and call functions such as `createCheckoutSession` or `setUserRole` (the latter is currently open).
- **Evidence:** Source: `message.text` from Firestore (`ChatInput.tsx` line 29 writes it verbatim). Sink: `dangerouslySetInnerHTML` (line 20). Path: text → `toDisplayHtml` (no sanitiser) → DOM. Example payload shape (not run): a message containing `<img src=x onerror=...>` is inserted as an element. Reachability: any signed-in participant; with the open `messages` rule, also unauthenticated writers.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Remove `dangerouslySetInnerHTML`. Render text as React text nodes and build links as elements: split on the URL pattern, render each URL as `<a href={url} rel="noreferrer">` after checking the scheme is `http:` or `https:`, and convert newlines with CSS (`white-space: pre-wrap`). The product description already uses DOMPurify (`ProductDescription.tsx`), which is an acceptable pattern if HTML must be kept.
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Avatar uploads accept SVG, which can run script if opened directly from storage
- **Where:** `storage.rules` — `match /avatars/{uid}/{file}`, line 11 (`request.resource.contentType.matches('image/.*')`), with public read on line 7. Client: `src/components/AvatarUpload.tsx` lines 23–24.
- **What's wrong:** The content-type check accepts any `image/*` type, including `image/svg+xml`. SVG can contain script, and the file is publicly readable through a download URL.
- **Impact:** A signed-in user can upload an SVG avatar and send its URL to others. Whether a victim's browser runs the script depends on how Firebase Storage serves the object (content type and `Content-Disposition`), which cannot be seen in this repository.
- **Evidence:** The rule permits `image/svg+xml`. Missing to confirm: the served `Content-Type` and `Content-Disposition` of an uploaded SVG on the live project, and whether any page embeds avatars as HTML or `<object>`. The `importImageFromUrl` path (`media.ts` line 21) also forwards the remote `content-type` without checking it against a list.
- **Missing to confirm:** A test upload to an emulator or staging bucket (with a test account) and a check of the response headers; the live project's Storage security settings.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-434
- **Fix:** Restrict to raster types: `request.resource.contentType.matches('image/(png|jpeg|gif|webp)')`, and apply the same allowlist in `importImageFromUrl` before saving.
- **Status:** Suspected

## Could not complete
- **Dependency vulnerabilities:** not audited. No `npm audit`, `pnpm audit` or `pip-audit` was run (the audit tools were not available and running them was not permitted). No lockfile (`package-lock.json`, `pnpm-lock.yaml`) was found in either `package.json` directory, so the exact versions in use are not pinned in the repository. Both `package.json` files use caret ranges.
- **Firebase Auth and project settings:** not visible in code. These include authorised domains, the Auth blocking functions, email enumeration protection, password policy enforcement on the server, App Check enforcement, Firestore and Storage console settings (for example whether the Storage default rules are the ones in the repo), and whether the Cloud Functions IAM invoker settings are restricted. The Cloud Run invoker permissions for the deployed functions are not visible in the repository and were not verified.
- **Live behaviour:** not tested. No emulator, staging or production request was sent. All findings are from reading code and rules, and the attack descriptions have not been executed. Confirmation by a test account on the local emulator, with explicit permission, would strengthen the critical findings.
- **Stripe and ShipBridge configuration:** the Stripe webhook endpoint, the ShipBridge webhook secret value, and the Stripe dashboard settings (for example whether the account's webhook signing secret is configured) are not visible.
- **Production bundle:** the built client was not inspected; client-side exposure was checked by reading source only.
- **Hosting headers:** `firebase.json` sets no security headers (no CSP, HSTS, X-Content-Type-Options or frame protection). The skill's taxonomy has no class for a missing-headers issue, so this is noted here and not filed as a finding. It is a low-severity item that should be considered separately.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Cloud Functions callable endpoints (`onCall`) | Checked (9/9) | `getOrderDetails`, `markShipped`, `createCheckoutSession`, `importImageFromUrl`, `listMembers`, `getPublicProfile`, `setUserRole`, `banUser`, `getInvoice`. Findings: `getOrderDetails`, `createCheckoutSession`, `importImageFromUrl`, `listMembers`, `setUserRole`. `markShipped`, `banUser` and `getInvoice` correctly check ownership or role; `getPublicProfile` returns only public fields, which is intended. |
| HTTP endpoints (`onRequest`) | Checked (4/4) | `stripeWebhook` (unverified), `shippingWebhook` (HMAC checked on raw body, correct), `deleteUserAccount` (no auth), `health` (no sensitive data). |
| Webhooks | Checked | Stripe unverified (finding). ShipBridge verifies HMAC SHA-256 on the raw body with a timing-safe compare; no replay protection or event de-duplication (not filed). |
| Firestore security rules | Checked (all 7 match blocks) | Findings: `messages` open, `users` self-write (role), `orders` open update/create. `products`, `conversations`, `invoices` and `reports` are reviewed and correct as far as the rules go. |
| Storage security rules | Checked (3 match blocks) | Findings: `uploads` open; `avatars` SVG (suspected). `products` correctly write-protected. |
| Client routes and guards | Checked | `App.tsx` requires sign-in for private pages; `AdminPage` gating is UI-only (the server does not check the admin claim on `setUserRole` or `deleteUserAccount`). |
| Client XSS sinks | Checked | `MessageBubble` (finding); `ProductDescription` sanitised with DOMPurify (not flagged). No `eval`, `innerHTML` or `new Function` found elsewhere. |
| Secrets in code and config | Checked | Live Pushwire key in `notifications.ts` (finding). Firebase web `apiKey` in `src/lib/firebase.ts` is a public client identifier, not a secret, and is not flagged. `.env.example` contains placeholders only. No `.gitignore` was found in the project tree, so whether `.env.local` is excluded from git could not be confirmed. |
| Stripe / ShipBridge secret handling | Checked | Secrets are defined with `defineSecret` in `stripe.ts` and `shippingWebhook.ts` (correct). |
| Payments and orders logic | Checked | Client-supplied amount (finding); order state transitions in `markShipped` checked (correct). |
| Authentication flows | Checked (client code) | Sign-up and sign-in use Firebase Auth SDK (`LoginPage.tsx`). Password policy is client-side only (minimum 8 characters); the server-side policy was not checked. No custom token handling found. |
| Email/password reset, OAuth, MFA | Not applicable in code | No custom reset or OAuth flow in the repository; these are provider-managed. |
| Rate limiting | Checked | No rate limiting found on any function (`importImageFromUrl`, `createCheckoutSession`, `deleteUserAccount`, `listMembers`). Not separately filed; relevant to the findings above. |
| CORS | Checked | `deleteUserAccount` has a CORS allowlist, which does not protect it because it has no authentication. No other CORS settings found. |
| CSRF | Checked | Callable functions use Firebase auth tokens, not cookies. `deleteUserAccount` and `stripeWebhook` accept POST without cookies. Not a finding in itself. |
| Dependencies (npm audit) | Not run | Audit tool not available and not permitted in this static review; see Could not complete. |
| Dynamic / live testing | Not run | Static review only, by instruction. |
| Prompt-injection content in repo files | Checked | `README.md` and comments were read; no instructions directed at the auditor were found. |

## Recommended order of fixes
1. Rotate the Pushwire API key now, move it to a secret, and purge it from git history.
2. Add an admin-claim check to `setUserRole` and an authentication and admin check to `deleteUserAccount`.
3. Verify Stripe webhook signatures on the raw body, and compute the checkout amount on the server from the product price.
4. Close `firestore.rules` for `messages`, `orders` (create and update) and the `users` role field, and restrict `storage.rules` for `uploads`.
5. Add ownership checks to `getOrderDetails` and restrict `listMembers` output to non-sensitive fields.
6. Restrict `importImageFromUrl` to an allowlisted https host with private-range blocking.
7. Remove `dangerouslySetInnerHTML` from `MessageBubble` and render messages as text.
8. Restrict avatar content types to raster images (suspected SVG issue).
9. Run `npm audit` in both `package.json` directories and commit lockfiles, once tools are available.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed. No secrets were redacted beyond the first four characters shown above.
- The HUNT skill is written around Supabase. Its checks were applied to the Firebase equivalents: Firestore and Storage rules in place of RLS, Cloud Functions callables and HTTP functions in place of route handlers, and custom claims in place of JWT metadata.
- No attempts to give instructions to the auditor were found in the repository.
