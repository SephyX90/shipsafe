# Security Audit — Stallhop
Date: 2026-12-08
Scope: `<project>` (static review of web client `src/`, Cloud Functions `functions/src/`, `firestore.rules`, `storage.rules`, `firebase.json`, env/config files). No git history, no running instance, no live services tested.

## Executive summary
This static review found 13 confirmed issues (6 critical, 6 high, 1 medium) and 1 suspected low-severity issue. The most serious problems are in the server code and security rules: anyone on the internet can delete any user account, anyone signed in can make themselves an admin, the Stripe webhook accepts forged "paid" events, and the checkout accepts a price chosen by the buyer. The chat collection is readable and writable by everyone, and the Pushwire API key is hard-coded in source. Chat messages are also rendered as raw HTML, so one user can run script in another user's browser. This week: rotate the Pushwire key, close the open `messages` and `uploads` rules, add authentication and admin checks to `deleteUserAccount` and `setUserRole`, verify the Stripe signature, and take the price from the server's product record. Do not launch until these are fixed. The app should not be treated as secure on the basis of this review; it only states what was checked.

## Confirmed findings

### [CRITICAL] Account deletion endpoint has no authentication
- **Where:** `functions/src/admin.ts` — `deleteUserAccount` (lines 5–31), endpoint `POST /deleteUserAccount` (HTTP function)
- **What's wrong:** The function is a plain HTTP endpoint. It reads `uid` from the request body and deletes that user's Auth account, Firestore profile and avatar files. It never checks the caller's identity or the `Authorization` header that the client sends.
- **Impact:** Anyone on the internet, with no account, can delete any user's account, profile and avatars by knowing or guessing a user id. Ids are visible to other users through `listMembers`.
- **Evidence:** Source: request body `uid` (line 13). Sink: `adminAuth.deleteUser(uid)`, `db.collection("users").doc(uid).delete()`, `bucket.deleteFiles(...)` (lines 20–26). No `request.auth`, no token verification, no admin check before the sink. Reachability: unauthenticated visitor.
- **OWASP:** A01:2021 Broken Access Control / API2:2023 (BFLA) · **CWE:** CWE-306
- **Fix:** Verify the Firebase ID token from the `Authorization` header with `adminAuth.verifyIdToken`, then allow the deletion only when `decoded.uid === uid` or `decoded.admin === true`. Return 401/403 otherwise.
- **Status:** Confirmed

### [CRITICAL] Any signed-in user can make any account an admin
- **Where:** `functions/src/roles.ts` — `setUserRole` (lines 7–28), callable function
- **What's wrong:** The callable checks that the caller is signed in (line 8) but never checks that the caller is an admin. It then sets custom claims and the role on any `uid` the caller names.
- **Impact:** Any account holder can grant themselves or anyone else the `admin` claim. Admins can then ban users (`banUser` checks that claim) and read reports. Combined with the `users` rule finding below, this is a full privilege escalation path.
- **Evidence:** Source: `request.data.uid` and `request.data.role` (line 12). Sink: `adminAuth.setCustomUserClaims(uid, { admin: nextRole === "admin", ... })` (lines 21–24) and `users/{uid}.role` write (line 25). The only checks are signed-in status and the role value. Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 (BFLA) · **CWE:** CWE-285
- **Fix:** Immediately after the sign-in check, add `if (request.auth.token.admin !== true) throw new HttpsError("permission-denied", "Only admins can set roles.");`. Also prevent an admin from removing their own admin role if that is not intended.
- **Status:** Confirmed

### [CRITICAL] Stripe webhook accepts unsigned events and marks orders paid
- **Where:** `functions/src/webhooks.ts` — `stripeWebhook` (lines 6–49), HTTP endpoint `POST /stripeWebhook`; sink at lines 12, 28–41
- **What's wrong:** The handler parses `req.body` and acts on `checkout.session.completed` without verifying the `stripe-signature` header. The Stripe secret is imported but never used to construct an event. There is also no event-id deduplication.
- **Impact:** Anyone can send a fake Stripe event naming any pending order id. The order is set to `paid`, an invoice is created and the seller is notified. A buyer can therefore create a pending order, forge the payment event and have the seller ship goods that were never paid for.
- **Evidence:** Source: raw request body (line 12). Sink: `ref.update({ status: "paid", ... })` (lines 28–32), `invoices.add` (line 33), `notifyUser` (line 41). No `constructEvent` or HMAC check. Reachability: unauthenticated visitor, who needs one pending order id (their own order is enough, because they create it through the client).
- **OWASP:** A08:2021 Software and Data Integrity Failures / API10 · **CWE:** CWE-345
- **Fix:** Read the raw body and verify the signature before any branch, using the Stripe SDK: `const event = getStripe().webhooks.constructEvent(req.rawBody, req.get("stripe-signature"), STRIPE_WEBHOOK_SECRET);` inside a try/catch that returns 400. Define `STRIPE_WEBHOOK_SECRET` with `defineSecret`. Optionally store processed `event.id` values to make the handler idempotent.
- **Status:** Confirmed

### [CRITICAL] Checkout charges the amount sent by the browser
- **Where:** `functions/src/billing.ts` — `createCheckoutSession` (lines 5–60); client caller `src/pages/CheckoutPage.tsx` lines 31 and 36
- **What's wrong:** The function accepts `amount` from the request (line 10, validated only as a positive integer on line 14) and uses it as the Stripe `unit_amount` (line 45). The product record's `price`, which the server could use, is ignored. The client also writes `amount: product.price` into the order (CheckoutPage line 31), which is not used for the charge.
- **Impact:** A buyer can pay any amount, including 1 cent, for any product. The sale is recorded as paid and the seller ships. This is a direct revenue loss.
- **Evidence:** Source: `request.data.amount` (line 10). Sink: `price_data.unit_amount: amount` (line 45) sent to Stripe, then the order is marked paid by the forged-or-real webhook. The server reads `product.currency` and `product.title` from Firestore but not `product.price`. Reachability: any signed-in user.
- **OWASP:** A04:2021 Insecure Design / API6:2023 (business flow) · **CWE:** CWE-639 / CWE-472
- **Fix:** Remove `amount` from the request. Read `product.price` from the server-side `products` document (line 32–36) and use it as `unit_amount`. Optionally check `order.amount === product.price` before creating the session.
- **Status:** Confirmed

### [CRITICAL] Live Pushwire API key hard-coded in source
- **Where:** `functions/src/notifications.ts` — line 5 (`PUSHWIRE_API_KEY`), used at line 15
- **What's wrong:** A live-looking Pushwire bearer token (`pw_l…REDACTED`) is written directly into the committed source file instead of being read from a Firebase secret.
- **Impact:** Anyone with access to the repository, or to the deployed function source, can send push notifications through the company's Pushwire account, at the company's cost and under its name. The key should be treated as compromised until rotated.
- **Evidence:** Literal string assignment on line 5. Used in the `Authorization: Bearer` header (line 15) for every `notifyUser` call. Reachability: anyone who can read the repository or deployed code.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-798
- **Fix:** Rotate the key in Pushwire now. Replace the constant with `const PUSHWIRE_API_KEY = defineSecret("PUSHWIRE_API_KEY");` and read `.value()`, then set it with `firebase functions:secrets:set PUSHWIRE_API_KEY`. Remove the old value from git history if the repository has one.
- **Status:** Confirmed

### [CRITICAL] Chat messages readable and writable by anyone, including unauthenticated visitors
- **Where:** `firestore.rules` — `match /messages/{messageId}` (lines 42–44)
- **What's wrong:** The rule is `allow read, write: if true;`. Unlike the `conversations` rule, it does not check that the requester is a participant.
- **Impact:** Anyone on the internet can read every buyer–seller message, including addresses and attachments referenced by path. Anyone can also insert messages into any conversation with any `senderId`, impersonating a buyer or seller.
- **Evidence:** Rule at line 43 with no `request.auth` or participant check. The client reads and writes this collection directly (`src/hooks/useConversation.ts` lines 11–18; `src/components/ChatInput.tsx` lines 26–32). Reachability: unauthenticated visitor (no login needed).
- **OWASP:** A01:2021 Broken Access Control / API1:2023 (BOLA) · **CWE:** CWE-284
- **Fix:** Replace with a participant check on the parent conversation and an owner check on create, for example: `allow read: if signedIn() && request.auth.uid in get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants; allow create: if signedIn() && request.resource.data.senderId == request.auth.uid && request.auth.uid in get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants; allow update, delete: if false;`
- **Status:** Confirmed

### [HIGH] Storage `uploads` path is open to everyone
- **Where:** `storage.rules` — `match /uploads/{allPaths=**}` (lines 19–21); client writer `src/components/ChatInput.tsx` line 23–24
- **What's wrong:** `allow read, write: if true;` on the whole `uploads/` tree. No sign-in, size, or type restriction.
- **Impact:** Anyone can upload arbitrary files (of any size, type, or content) to the project's storage bucket, which costs money and can host unwanted content on the project's storage domain. Anyone can also read every chat attachment without signing in, since attachment paths are stored in messages that are themselves public.
- **Evidence:** Rule at line 20. Chat attachments are stored under `uploads/{conversationId}/...` (ChatInput line 23). Reachability: unauthenticated visitor.
- **OWASP:** A01:2021 Broken Access Control / A05:2021 · **CWE:** CWE-732
- **Fix:** Restrict to conversation participants for read and write, with `request.auth != null`, a size limit (`request.resource.size < 10 * 1024 * 1024`) and a content-type allowlist (`request.resource.contentType.matches('image/.*')`). Remove the open rule.
- **Status:** Confirmed

### [HIGH] Any signed-in user can read any order (IDOR)
- **Where:** `functions/src/orders.ts` — `getOrderDetails` (lines 5–29), callable; client `src/pages/OrderDetailPage.tsx` line 19
- **What's wrong:** The function checks that the caller is signed in (line 6) and that the `orderId` is a string (line 11). It then loads the order by id (line 15) and returns it with the product, without checking that the caller is the buyer or the seller.
- **Impact:** Any signed-in user can read any other person's order: buyer and seller ids, shipping address, amount, tracking number, and the product. The shipping address is personal data.
- **Evidence:** Source: `request.data.orderId` (line 10). Sink: `db.collection("orders").doc(orderId).get()` and return of `...order` (lines 15–27). Missing predicate: `order.buyerId === request.auth.uid || order.sellerId === request.auth.uid`. Reachability: any signed-in user, who needs one order id (order ids are random Firestore ids, so this is a guessing or leak risk rather than a trivial enumeration; the function still returns data for any id given).
- **OWASP:** API1:2023 BOLA / A01:2021 · **CWE:** CWE-639
- **Fix:** After loading the order, add `if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) throw new HttpsError("permission-denied", "Not your order.");`.
- **Status:** Confirmed

### [HIGH] Member directory exposes every member's email, phone and address
- **Where:** `functions/src/users.ts` — `listMembers` (lines 4–23), callable; client `src/pages/MembersPage.tsx` line 10
- **What's wrong:** Any signed-in user can list the 200 most recent member profiles. The response includes `email`, `phone` and `address` for every member, not only the public fields (name, photo, role) that the Members page displays.
- **Impact:** Any account can harvest the personal contact details and home addresses of up to 200 users, and repeat the call as sign-up grows. This is a privacy and regulatory exposure (for example GDPR) and a phishing and stalking risk.
- **Evidence:** Source: any signed-in caller. Sink: lines 11–21 return `email`, `phone` and `address` from `users` documents. The Members page only renders `displayName`, `photoPath` and `role` (`MembersPage.tsx` lines 17–23). Reachability: any signed-in user.
- **OWASP:** API3:2023 Broken Object Property Level Authorization / A01:2021 · **CWE:** CWE-200
- **Fix:** Return only `uid`, `displayName`, `photoPath`, `role` from `listMembers`, and remove `email`, `phone` and `address` from the response. Use `getPublicProfile` for anything more. If an admin view needs contact data, gate it behind `request.auth.token.admin === true`.
- **Status:** Confirmed

### [HIGH] Users can write any field of their own profile, including role and ban status
- **Where:** `firestore.rules` — `match /users/{uid}` (lines 15–18), write at line 17; relevant also to `src/pages/ProfilePage.tsx` line 27 and `src/pages/LoginPage.tsx` lines 22–27
- **What's wrong:** The owner rule allows any write to the user's own document with no field restriction. The `role` field and the `banned` flag, which the app treats as authoritative, can be set by the user.
- **Impact:** A normal member can write `role: "admin"` into their own profile. `isAdmin()` in the rules (lines 10–13) reads `users/{uid}.role`, so the member immediately gains read access to all `reports` (line 55) and the Admin page and its UI checks (`AdminPage.tsx` line 22). A banned user can also clear `banned: true` on their own profile. The `banUser` function itself is not affected, because it uses the Auth disabled flag.
- **Evidence:** Rule line 17 `allow write: if signedIn() && request.auth.uid == uid;` with no `request.resource.data` restriction. Source: any client-side `setDoc`/`updateDoc` on the user's own document. Sink: `isAdmin()` trusting `users/{uid}.role` (rules lines 10–13, used at line 55). Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control / API3:2023 · **CWE:** CWE-915 (mass assignment)
- **Fix:** Restrict writes so the owner cannot change protected fields: `allow update: if signedIn() && request.auth.uid == uid && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role','banned','bannedBy','bannedReason','bannedAt']);` and `allow create` with `request.resource.data.role == 'member'`. Better still, have `isAdmin()` read the admin custom claim (`request.auth.token.admin == true`), which the server controls.
- **Status:** Confirmed

### [HIGH] Chat message text rendered as raw HTML (stored XSS)
- **Where:** `src/components/MessageBubble.tsx` — `toDisplayHtml` (lines 10–14) and sink at line 20
- **What's wrong:** `message.text` is turned into HTML by string replacement only (newlines to `<br>`, URLs to links) and is then injected with `dangerouslySetInnerHTML`. The text is never escaped or sanitized, so markup in the message is executed. The URL replacement also places the matched text inside an `href="..."` attribute without escaping quotes.
- **Impact:** Any user who can post a message (and, because of the open `messages` rule, anyone at all) can run JavaScript in the browser of the other participant when they open the conversation. That script runs with the victim's session and can call the Cloud Functions as the victim (for example `setUserRole` or `deleteUserAccount` in some cases), read their profile and orders, and send messages as them.
- **Evidence:** Source: `message.text` from Firestore (`useConversation.ts` line 17), written by any user (`ChatInput.tsx` line 29). Path: `MessageBubble` props → `toDisplayHtml` → `dangerouslySetInnerHTML` (line 20). No sanitizer (compare the correct `ProductDescription.tsx`, which uses DOMPurify). Reachability: any participant in a conversation, and any unauthenticated visitor through the open `messages` rule.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Do not use `dangerouslySetInnerHTML` for chat. Render the text as React children (`<div>{message.text}</div>`), and build links with React elements after splitting on the URL pattern, only allowing `http:` and `https:` schemes. Alternatively, sanitize with DOMPurify as `ProductDescription.tsx` already does.
- **Status:** Confirmed

### [HIGH] Any signed-in user can change any order (including buyer, seller, amount and status)
- **Where:** `firestore.rules` — `match /orders/{orderId}` (lines 25–32), update at line 30 and create at line 29
- **What's wrong:** The update rule only requires that the caller is signed in. It does not check that the caller is the buyer or seller, and it does not restrict which fields change. Create also accepts any `sellerId`, `amount` and `status`.
- **Impact:** Any signed-in user can edit any order: change `status` (for example to `delivered`), change `amount`, change `shippingAddress`, or change `sellerId`/`buyerId` to reassign the order. The server's own Stripe charge is unaffected, but the order records and what the seller and buyer see can be falsified, and the seller can be misled about payment state.
- **Evidence:** Rule line 30 `allow update: if request.auth != null;`. Client create writes `amount`, `status` and `sellerId` directly (`CheckoutPage.tsx` lines 27–35). Reachability: any signed-in user, against any order id.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 · **CWE:** CWE-639
- **Fix:** Update only by the buyer or seller, and only for allowed fields. For example: `allow update: if signedIn() && (resource.data.buyerId == request.auth.uid || resource.data.sellerId == request.auth.uid) && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['amount','buyerId','sellerId','productId','status','checkoutSessionId']);`. Let the server (Cloud Functions with the Admin SDK) own status and amount changes. On create, require `request.resource.data.buyerId == request.auth.uid` and `status == 'pending'`.
- **Status:** Confirmed

### [MEDIUM] Server-side URL fetch in avatar import (SSRF, limited)
- **Where:** `functions/src/media.ts` — `importImageFromUrl` (lines 6–37), `fetch(url)` at line 16; client `src/components/AvatarUpload.tsx` lines 28–36
- **What's wrong:** The function fetches whatever URL the signed-in user supplies, with no scheme, host or IP restriction, and no redirect limits. It only checks the response `content-type` and size after the request has been made.
- **Impact:** Any account holder can make the Cloud Functions server send requests to arbitrary hosts, including internal ones such as the Google metadata endpoint `169.254.169.254` and other private network addresses, which allows internal port scanning and probing. Because the response must be an image, the attacker cannot easily read arbitrary text back, so exposure is limited, but the request itself still reaches internal services. Medium severity because exfiltration is constrained; it would be higher if any other output reached the caller.
- **Evidence:** Source: `request.data.url` (line 11). Sink: `fetch(url)` (line 16), then the body is saved to `avatars/{uid}/imported-...` (line 32–33), which the public `avatars` rule makes readable (`storage.rules` line 7). Reachability: any signed-in user.
- **OWASP:** A10:2021 SSRF · **CWE:** CWE-918
- **Fix:** Allow only `https:` URLs, resolve the hostname and reject loopback, link-local, RFC1918 and metadata addresses, disable automatic redirects (`redirect: "manual"`) or re-check each hop, and set a request timeout. A simpler option is to remove URL import and accept only uploads.
- **Status:** Confirmed

## Suspected findings

### [LOW] Avatar uploads accept SVG, which can carry script
- **Where:** `storage.rules` — `match /avatars/{uid}/{file}` lines 6–12 (`request.resource.contentType.matches('image/.*')` on line 11)
- **What's wrong:** The rule allows any `image/*` content type, including `image/svg+xml`. SVG files can contain script, and the avatar is readable by everyone at a storage URL.
- **Impact:** A user could upload an SVG that runs script when someone opens its storage URL directly. The script would run on the storage download domain, not on the app's origin, so the direct impact on the app's sessions is limited. Still, serving user SVG on a public domain is a common weakness.
- **Evidence:** Rule line 11 permits `image/svg+xml`. The client's `AvatarUpload.tsx` line 41 uses `accept="image/*"`, but that is client-side only and does not stop a crafted upload.
- **OWASP:** A05:2021 / A03:2021 · **CWE:** CWE-434
- **Missing to confirm:** Confirm how Firebase Storage serves `image/svg+xml` for this bucket (inline versus download), and whether the app ever links avatars in an `<img>` context or directly. A live test on the emulator or a staging bucket would settle it.
- **Fix:** Restrict to raster types: `request.resource.contentType.matches('image/(png|jpeg|gif|webp)')`.
- **Status:** Suspected

## Could not complete
- **npm audit / pnpm audit / pip-audit:** not run. The audit was static only, and package audit tools were not available or permitted. Dependencies in `package.json` and `functions/package.json` (for example `firebase`, `firebase-admin`, `firebase-functions`, `stripe`, `dompurify`, `react-router-dom`, `vite`) are **not audited**, and no CVEs are claimed.
- **Secret scan script:** not run (`scripts/secret-scan.sh` is not available in this review). Secrets were searched with a text search across the project only.
- **Firebase Console settings:** not visible in code. Not checked: Firebase Auth configuration (email enumeration protection, password policy, authorized domains), App Check enforcement, Cloud Functions IAM invoker settings (`allUsers` on the HTTP functions), Storage CORS, and the Firebase project's hosting headers.
- **Git history:** no `.git` data was readable in the given tree. Whether the Pushwire key and any `.env` values were committed previously is **not verified**.
- **Rules behaviour:** rules were read, not executed. No emulator run, no rules unit tests, and no live probes with test accounts (no authorized staging environment was provided).
- **Rate limiting and abuse controls:** not verifiable in code. No rate limiting is visible on `deleteUserAccount`, `importImageFromUrl`, `listMembers` or the `stripeWebhook` route.
- **Firebase web config (`src/lib/firebase.ts`):** the `apiKey` and project ids are public client identifiers by design and were **not** flagged.
- **Security headers:** `firebase.json` sets no custom headers (no CSP, no `X-Content-Type-Options`, no `frame-ancestors`). Firebase Hosting provides defaults, so this was not raised as a finding; it is not verified in a deployed build.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Cloud Functions callables and HTTP endpoints | Checked | 13 of 13 exported functions read (`getOrderDetails`, `markShipped`, `createCheckoutSession`, `stripeWebhook`, `shippingWebhook`, `importImageFromUrl`, `listMembers`, `getPublicProfile`, `deleteUserAccount`, `setUserRole`, `banUser`, `getInvoice`, `health`) plus `notifications.ts`, `stripe.ts`, `firebase.ts` |
| Server actions (`'use server'`) | Not applicable | Project is Vite + React with Firebase; no Next.js server actions |
| Firestore rules | Checked | All 7 match blocks reviewed (`users`, `products`, `orders`, `conversations`, `messages`, `invoices`, `reports`) |
| Storage rules | Checked | 3 match blocks (`avatars`, `products`, `uploads`) |
| Client-side data access (`src/`) | Checked | All hooks, pages and components reviewed; sinks checked by search for `dangerouslySetInnerHTML`, `innerHTML`, `fetch` |
| Auth flows and sessions | Partial | Sign-in/sign-up reviewed in `LoginPage.tsx` and `useAuth.tsx`; Firebase Auth provider settings not visible |
| Webhook signature verification | Checked | Stripe: failed. ShipBridge (`shippingWebhook.ts`): HMAC-SHA256 over raw body with timing-safe compare, no findings |
| Secrets and configuration | Checked | Text search across project; `.env.example` placeholders only; one hard-coded live key found |
| Secure patterns (DOMPurify in `ProductDescription.tsx`, ShipBridge HMAC, buyer check in `createCheckoutSession`/`getInvoice`, admin check in `banUser`) | Checked | Not flagged |
| Dependencies (npm audit) | Not run | Static review only; audit tools not run per scope |
| Secret scan script | Not run | Not available in this review |
| Live / emulator testing | Not run | Static review only |
| Rate limiting | Partial | Not verifiable in code; no limiter found |
| CORS | Checked | Only `deleteUserAccount` sets CORS (`https://stallhop.app`, `http://localhost:5173`); no credential-reflecting CORS found |
| Security headers | Partial | `firebase.json` has none set; not verified on deployed site |
| Infrastructure / Firebase Console | Not checked | Not visible in code |

## Recommended order of fixes
1. Rotate the Pushwire key (`notifications.ts` line 5), then move it into a Firebase secret.
2. Add authentication to `deleteUserAccount` (`admin.ts`) and an admin check to `setUserRole` (`roles.ts`).
3. Verify the Stripe signature in `stripeWebhook` (`webhooks.ts`) before any state change.
4. Use the server-side product price in `createCheckoutSession` (`billing.ts` line 45).
5. Replace the open `messages` rule and the open `uploads` storage rule with participant-scoped rules.
6. Restrict the `users` and `orders` update rules so users cannot change `role`, `banned`, `amount`, `status`, or party ids; move `isAdmin()` to custom claims.
7. Remove `dangerouslySetInnerHTML` from `MessageBubble.tsx` (render text as children or sanitize).
8. Add an ownership check to `getOrderDetails` and reduce the fields returned by `listMembers`.
9. Restrict `importImageFromUrl` to https and block internal addresses, or remove it.
10. Restrict avatar content types to raster images.

## Notes
- This audit is point-in-time, static, and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed; no secrets were used or validated.
- Repository files were read as data. No prompt-injection text was found in `README.md`, `.env.example`, `package.json` or code comments.
- The Pushwire key value is redacted in this report (first 4 characters shown only). It should be treated as exposed.
- No fixes were applied. Status for every finding is as listed: 13 Confirmed, 1 Suspected.
