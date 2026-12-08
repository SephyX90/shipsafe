# Security Audit — Stallhop (firebase-react)
Date: 2026-12-08
Scope: `<project>` (static review only; no git metadata). Covers the React/Vite web client in `src/`, Cloud Functions in `functions/src/`, `firestore.rules`, `storage.rules`, `firebase.json`, `.env.example`, `package.json` files and `README.md`.

Note on method: the HUNT reference files are written for Supabase. The same checks were applied to the Firebase equivalents (Firestore/Storage rules, callable and HTTP functions, Firebase Auth custom claims).

## Executive summary
This is a static review of the Stallhop source code. It found 13 confirmed issues and 1 suspected issue. Six are critical. Together they let an ordinary visitor or signed-in user do the following: delete any customer's account without logging in, promote themselves to admin, buy items for a few cents by sending a lower price to the server, read and post into any private chat, and read every member's email, phone and home address. The Stripe webhook also accepts forged "paid" events, and a live payment-provider API key is committed in the source code.

The most urgent items to do this week are: (1) add authentication to `deleteUserAccount` and to `setUserRole`, (2) take the price out of the client's checkout request, (3) verify Stripe webhook signatures, (4) lock down the Firestore `messages`, `orders` and `users` rules and the Storage `uploads` rule, and (5) rotate the Pushwire key and move it into Secret Manager. Fix the critical items before any public launch, and treat the Pushwire key as already exposed.

This is a point-in-time review of the repository. It cannot prove the application is secure. The live Firebase project, its deployed rules, Auth settings and the Stripe and ShipBridge dashboards were not inspected, and no dependency audit was run.

## Confirmed findings

### [CRITICAL] Account deletion endpoint has no authentication
- **Where:** `functions/src/admin.ts` — `deleteUserAccount` (HTTP `onRequest`), lines ~5–29; key lines 13 (uid from body), 20 (`adminAuth.deleteUser`), 25–26 (Firestore profile delete and avatar delete).
- **What's wrong:** The function reads a `uid` from the request body and deletes that user's login account, profile document and avatar files. It never checks who is calling. The client sends an ID token in the `Authorization` header, but the server never reads or verifies it. The CORS allowlist only limits which browsers can read the response. It does not stop direct HTTP requests.
- **Impact:** Anyone on the internet can delete any member's account, profile and avatar by knowing or guessing their user ID. No login is needed.
- **Evidence:** Source: `req.body.uid` (line 13). Sink: `adminAuth.deleteUser(uid)` (line 20) and `db.collection("users").doc(uid).delete()` (line 25). No `verifyIdToken` or `request.auth` check exists anywhere in the function. Reachability: unauthenticated visitor.
- **OWASP:** A01:2021 Broken Access Control / API2:2023 Broken Authentication · **CWE:** CWE-306
- **Fix:** Verify the caller's ID token, then allow the call only for the account's own user or an admin:
  ```ts
  const token = (req.get("Authorization") ?? "").replace(/^Bearer /, "");
  let caller;
  try { caller = await adminAuth.verifyIdToken(token); } catch { res.status(401).json({ error: "unauthenticated" }); return; }
  if (caller.uid !== uid && caller.admin !== true) { res.status(403).json({ error: "forbidden" }); return; }
  ```
  Place this before line 19.
- **Status:** Confirmed

### [CRITICAL] Any signed-in user can make themselves an admin
- **Where:** `functions/src/roles.ts` — `setUserRole` (callable), lines ~7–25; the missing check is between lines 8 and 12, and the grant is at lines 21–25.
- **What's wrong:** The function checks that the caller is signed in and that the requested role is valid, but it never checks that the caller is an admin. The `banUser` function in `moderation.ts` does check for an admin claim. `setUserRole` does not.
- **Impact:** Any member can call `setUserRole({ uid: <their own uid>, role: "admin" })`. This sets the `admin` custom claim and the Firestore `role` field to admin, which gives full control of admin actions, including banning and deleting members.
- **Evidence:** Source: `request.data.uid` and `request.data.role` (line 12). Sink: `adminAuth.setCustomUserClaims(uid, { admin: true })` (lines 21–24) and `users/{uid}.role` (line 25). No check on `request.auth.token.admin`. Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-285
- **Fix:** Add the same admin check that `banUser` uses, immediately after the sign-in check on line 10:
  ```ts
  if (request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "Only admins can change roles.");
  }
  ```
- **Status:** Confirmed

### [CRITICAL] Checkout price comes from the browser
- **Where:** `functions/src/billing.ts` — `createCheckoutSession`, lines ~10–15 (amount read and validated) and line 45 (`unit_amount: amount`). Client caller: `src/pages/CheckoutPage.tsx` lines ~31 and ~36.
- **What's wrong:** The Stripe charge amount is the `amount` value sent by the browser. The server checks only that it is a positive integer. It never compares it with the product's price in the database. The client also writes `amount: product.price` into the order (CheckoutPage line 31), and the server does not recompute it.
- **Impact:** A buyer can pay any amount they choose for any product, for example 1 cent for an item listed at $200. Because the Stripe webhook then marks the order paid for that amount, the seller ships goods that were not paid for at the listed price.
- **Evidence:** Source: `request.data.amount` (line 10). Validation: type and positive-integer check only (lines 14–15). Sink: `price_data.unit_amount: amount` (line 45) sent to Stripe Checkout. Reachability: any signed-in user.
- **OWASP:** A04:2021 Insecure Design / API6 business-flow abuse · **CWE:** CWE-602 (client-side enforcement of server-side security) / CWE-639
- **Fix:** Remove `amount` from the request. Load the product on the server and use its stored price:
  ```ts
  const amount = product.price;
  if (!Number.isInteger(amount) || amount <= 0) throw new HttpsError("failed-precondition", "Invalid product price.");
  ```
  Use this value for `unit_amount`. Stop the client from sending `amount` (CheckoutPage line 36).
- **Status:** Confirmed

### [CRITICAL] Private chat messages are readable and writable by anyone, including people not signed in
- **Where:** `firestore.rules` — `match /messages/{messageId}`, lines ~42–44 (line 43: `allow read, write: if true;`). Related client writes: `src/components/ChatInput.tsx` lines ~26–32.
- **What's wrong:** Every message document is open for read and write to everyone, with no sign-in and no check that the reader is one of the two conversation participants. The client also sets `senderId` itself, so anyone can post a message that claims to come from another user.
- **Impact:** Anyone can read every buyer and seller conversation, including addresses and other personal details shared in chat. Anyone can also post messages impersonating any other user.
- **Evidence:** The rule is `allow read, write: if true`. Chat content is stored in plain documents keyed by `conversationId`. The `conversations` rule (lines 34–40) does restrict reads to participants, but it does not protect `messages`. Reachability: unauthenticated internet visitor.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-284
- **Fix:** Restrict reads and creates to the conversation's participants and require `senderId` to match the caller:
  ```
  match /messages/{messageId} {
    allow read: if signedIn() && request.auth.uid in
      get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;
    allow create: if signedIn()
      && request.resource.data.senderId == request.auth.uid
      && request.auth.uid in
        get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;
    allow update, delete: if false;
  }
  ```
- **Status:** Confirmed

### [CRITICAL] Storage `uploads/` path is open to anyone, including chat attachments
- **Where:** `storage.rules` — `match /uploads/{allPaths=**}`, lines ~19–21 (`allow read, write: if true;`). Chat attachments are written there by `src/components/ChatInput.tsx` line ~23.
- **What's wrong:** Anyone on the internet can read and write any file under `uploads/`, with no sign-in, no size cap and no file type check. Chat attachments are stored in this path.
- **Impact:** Anyone can download private photos sent in buyer and seller chats. Anyone can also upload arbitrary files (for example malware or phishing pages) to the project's storage bucket and serve them from the Firebase Storage domain.
- **Evidence:** Rule: `allow read, write: if true`. Attachment path: `uploads/${conversationId}/${Date.now()}-${file.name}` (ChatInput line 23). Reachability: unauthenticated internet visitor.
- **OWASP:** A01:2021 Broken Access Control / A04:2021 Insecure Design · **CWE:** CWE-284, CWE-434
- **Fix:** Limit reads and writes to the conversation's participants, and cap size and type:
  ```
  match /uploads/{conversationId}/{file} {
    allow read: if request.auth != null
      && request.auth.uid in firestore.get(/databases/(default)/documents/conversations/$(conversationId)).data.participants;
    allow write: if request.auth != null
      && request.auth.uid in firestore.get(/databases/(default)/documents/conversations/$(conversationId)).data.participants
      && request.resource.size < 5 * 1024 * 1024
      && request.resource.contentType.matches('image/(jpeg|png|gif|webp)');
  }
  ```
- **Status:** Confirmed

### [CRITICAL] Live payment-provider API key hard-coded in source
- **Where:** `functions/src/notifications.ts` — `PUSHWIRE_API_KEY`, line 5. The key begins `pw_l…REDACTED` (first 4 characters shown only).
- **What's wrong:** A live-mode Pushwire API key is written directly into source code instead of being stored as a secret. It is used as a bearer token in `notifyUser` (line 15).
- **Impact:** Anyone with read access to this repository, its clones or its history can send push notifications through the Stallhop account. The key also gives access to anything else that account's key permits. Because it is in version history, the key should be treated as already exposed.
- **Evidence:** The `pw_live_` prefix marks it as live. The value is committed in plain text. The project's own `.env.example` and README show that other secrets are supposed to use `defineSecret` (`functions/src/stripe.ts`, `functions/src/shippingWebhook.ts`), so this one is an exception.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-798
- **Fix:** Rotate the key in the Pushwire dashboard now. Then store it as a secret and read it at runtime:
  ```ts
  import { defineSecret } from "firebase-functions/params";
  const pushwireKey = defineSecret("PUSHWIRE_API_KEY");
  // add { secrets: [pushwireKey] } to each function that calls notifyUser, and use pushwireKey.value()
  ```
  Remove the literal from the file, and purge it from git history if the repository is shared.
- **Status:** Confirmed

### [HIGH] Stripe webhook accepts unsigned events and marks orders paid
- **Where:** `functions/src/webhooks.ts` — `stripeWebhook`, lines ~6–16 (body is trusted), lines ~28–32 (order set to `paid`), lines ~33–40 (invoice created).
- **What's wrong:** The handler parses `req.body` and acts on it. It never checks the `stripe-signature` header against the Stripe webhook signing secret. No webhook signing secret is defined anywhere in the project (`stripe.ts` defines only the API key; `.env.example` and the README list none).
- **Impact:** Anyone can send a fake `checkout.session.completed` event with any `orderId`. This marks an order paid, creates a receipt with any amount, and notifies the seller. A buyer can therefore obtain goods without paying, and sellers can be shown fake paid orders.
- **Evidence:** Source: the POST body (`req.body`, line 12). Sink: `ref.update({ status: "paid", amountPaid: session.amount_total, ... })` (lines 28–32). No `constructEvent` or signature check precedes it. Reachability: unauthenticated internet visitor who knows or guesses an `orderId`; order IDs are created by any signed-in user.
- **OWASP:** A08:2021 Software and Data Integrity Failures / API8 · **CWE:** CWE-345
- **Fix:** Verify the signature on the raw body before acting. Add a signing secret and check the signature first:
  ```ts
  const webhookSecret = defineSecret("STRIPE_WEBHOOK_SECRET");
  // onRequest({ secrets: [stripeSecretKey, webhookSecret] }, ...)
  let event: Stripe.Event;
  try {
    event = getStripe().webhooks.constructEvent(req.rawBody, req.get("stripe-signature") ?? "", webhookSecret.value());
  } catch {
    res.status(400).send("Invalid signature");
    return;
  }
  ```
  Also add `STRIPE_WEBHOOK_SECRET` to the README deploy steps.
- **Status:** Confirmed

### [HIGH] Any signed-in user can read any order, including other buyers' shipping addresses
- **Where:** `functions/src/orders.ts` — `getOrderDetails`, lines ~10–28; the missing ownership check would sit between lines 20 and 23.
- **What's wrong:** The function checks that the caller is signed in and then returns the full order by ID. It never checks that the caller is the buyer or the seller on that order. (Compare `getInvoice`, which does check `buyerId`.)
- **Impact:** Any member can read any order: buyer ID, seller ID, amount, status, tracking number and the buyer's shipping address. This is personal data about other customers.
- **Evidence:** Source: `request.data.orderId` (line 10). Sink: `db.collection("orders").doc(orderId).get()` (line 15), then the whole order is returned (lines 23–28). Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control / API1:2023 BOLA · **CWE:** CWE-639
- **Fix:** Add an ownership check after the order is loaded:
  ```ts
  const isParty = order.buyerId === request.auth.uid || order.sellerId === request.auth.uid;
  if (!isParty && request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "You do not have access to this order.");
  }
  ```
- **Status:** Confirmed

### [HIGH] Every member's email, phone and home address is returned to any signed-in user
- **Where:** `functions/src/users.ts` — `listMembers`, lines ~4–23 (fields returned at lines 13–21). The Members page (`src/pages/MembersPage.tsx`) uses only `displayName`, `photoPath` and `role`.
- **What's wrong:** The function returns up to 200 user profiles with `email`, `phone` and `address` for every member. The page that calls it does not display those fields.
- **Impact:** Any signed-in member, including a newly created account, can collect the email addresses, phone numbers and home addresses of up to 200 members in one call.
- **Evidence:** Source: any signed-in caller. Sink: the response includes `email: data.email`, `phone: data.phone` and `address: data.address` (lines 16–18). Reachability: any signed-in user. No role check is applied.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-200
- **Fix:** Return only the public fields the page needs:
  ```ts
  return snap.docs.map((doc) => {
    const data = doc.data();
    return { uid: doc.id, displayName: data.displayName ?? "", photoPath: data.photoPath ?? null, role: data.role ?? "member" };
  });
  ```
- **Status:** Confirmed

### [HIGH] Orders can be created or changed by any signed-in user
- **Where:** `firestore.rules` — `match /orders/{orderId}`, lines ~25–32 (lines 29–30 allow `create` and `update` for any signed-in user).
- **What's wrong:** Any signed-in user can update any order in the collection, and the create rule does not require the order to belong to the caller or to start as `pending`. The server functions that change orders (`markShipped`, the Stripe and ShipBridge webhooks) use the Admin SDK, which bypasses these rules, so the client never needs update access.
- **Impact:** A signed-in user can change another buyer's order status, amount, shipping address or tracking number, or create an order that starts as `paid`. Combined with the unverified Stripe webhook and client-sent checkout price, this lets users fake purchases and tamper with sales records.
- **Evidence:** `allow update: if request.auth != null;` (line 30) and `allow create: if request.auth != null;` (line 29), with no field or ownership checks. Client code writes orders in `src/pages/CheckoutPage.tsx` lines ~27–35. Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639
- **Fix:** Require ownership on create, starting status `pending`, and block client updates:
  ```
  allow create: if signedIn()
    && request.resource.data.buyerId == request.auth.uid
    && request.resource.data.status == 'pending';
  allow update: if false;
  ```
- **Status:** Confirmed

### [HIGH] Users can set their own `role` (and ban flags) in Firestore
- **Where:** `firestore.rules` — `match /users/{uid}`, lines ~15–18 (line 17: `allow write: if signedIn() && request.auth.uid == uid;`).
- **What's wrong:** The owner of a profile can write every field in it, including `role`. The `isAdmin()` helper in the same file (lines 10–13) decides admin rights by reading `users/{uid}.role`. The Firestore rule therefore lets any user promote themselves to admin in the database. The fields `banned`, `bannedBy` and `bannedAt` written by `banUser` are also self-writable.
- **Impact:** A member can set `role: "admin"` on their own profile. This grants read access to every abuse report (`reports` rule, line 55) and turns on the admin screens in the client (`src/pages/AdminPage.tsx` checks `profile.role`). Admin-only Cloud Functions still check the token claim, which is why this is High and not Critical.
- **Evidence:** Source: the client writes `users/{uid}` with arbitrary fields. `ProfilePage.tsx` writes `displayName`, `phone` and `address`, but nothing stops a crafted write adding `role`. Sink: `isAdmin()` (lines 10–13) and `reports` read rule (line 55). Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control / A04:2021 Insecure Design · **CWE:** CWE-915
- **Fix:** Block writes to privileged fields on the client:
  ```
  match /users/{uid} {
    allow read: if signedIn() && request.auth.uid == uid;
    allow create: if signedIn() && request.auth.uid == uid && request.resource.data.role == 'member';
    allow update: if signedIn() && request.auth.uid == uid
      && !request.resource.data.diff(resource.data).affectedKeys()
           .hasAny(['role', 'banned', 'bannedBy', 'bannedAt', 'bannedReason']);
  }
  ```
  Then move `isAdmin()` to the token claim (`request.auth.token.admin == true`), which only the Admin SDK can set.
- **Status:** Confirmed

### [HIGH] Stored cross-site scripting in chat messages
- **Where:** `src/components/MessageBubble.tsx` — `toDisplayHtml`, lines ~10–14, and the `dangerouslySetInnerHTML` sink at line 20.
- **What's wrong:** Message text is converted to HTML by string replacement only. The text is never HTML-escaped, and the result is inserted with `dangerouslySetInnerHTML`. The link regex also copies the URL into an `href` attribute without escaping quotes.
- **Impact:** A message containing HTML such as `<img src=x onerror=...>` runs script in the browser of every participant who opens the conversation. That script can read the victim's signed-in session and act as them, including changing their order or profile. Combined with the open `messages` rule, anyone can send such a message to anyone.
- **Evidence:** Source: `message.text`, written by any user (ChatInput line 29, and the open `messages` rule). Sink: `dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }}` (line 20). `toDisplayHtml` does not escape `<`, `>`, `"` or `&`. Reachability: any user who can post a message, and any participant or other reader of the conversation.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Render message text as text, not HTML. Linkify only http and https URLs by splitting the string:
  ```tsx
  const parts = message.text.split(/(https?:\/\/[^\s]+)/g);
  <div className="message-text">
    {parts.map((p, i) => /^https?:\/\//.test(p)
      ? <a key={i} href={p} target="_blank" rel="noreferrer">{p}</a>
      : <span key={i}>{p}</span>)}
  </div>
  ```
  Remove the `dangerouslySetInnerHTML` call. Keep the `\n` to `<br>` behaviour with `white-space: pre-wrap` in CSS.
- **Status:** Confirmed

### [HIGH] Authenticated user can make the server fetch arbitrary URLs
- **Where:** `functions/src/media.ts` — `importImageFromUrl`, lines ~11–18 (source and sink at line 16: `fetch(url)`), with the response oracle at lines ~17–23 and the storage write at line 33.
- **What's wrong:** The function fetches whatever URL the caller sends, with no allowlist, no check for private or metadata addresses and no restriction on redirects. It then reports the HTTP status and content type back to the caller in its error messages.
- **Impact:** A signed-in user can make the Cloud Function request internal addresses, including the Google metadata server at `169.254.169.254`. Responses with an image content type are saved to the public `avatars/` path and the path is returned, so the caller can then read the content. Error messages reveal status and content type for any other response, which helps map internal services.
- **Evidence:** Source: `request.data.url` (line 11). Sink: `fetch(url)` (line 16). Saved to storage (line 33) and path returned to the caller (line 36). Reachability: any signed-in user. Impact is limited to responses that are images or that reveal status codes, so this is not a full response disclosure.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Allow only specific image hosts and refuse redirects:
  ```ts
  const ALLOWED_HOSTS = new Set(["images.example-cdn.com"]); // list the real image hosts
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new HttpsError("invalid-argument", "Image host not allowed.");
  }
  const response = await fetch(url, { redirect: "error" });
  ```
  Do not return upstream status codes or content types to the caller.
- **Status:** Confirmed

## Suspected findings

### [LOW] Avatar uploads accept SVG files, which can run script when opened directly
- **Where:** `storage.rules` — `match /avatars/{uid}/{file}`, line 11 (`contentType.matches('image/.*')`).
- **What's wrong:** The avatar upload rule accepts any `image/*` type, including `image/svg+xml`. SVG can contain script. Avatars are publicly readable (line 7).
- **Impact:** If a user opens an uploaded SVG avatar URL directly, any script inside it runs on the Firebase Storage domain. The app's own origin is not affected by this, so the impact is small. It could still be used to host misleading content from a trusted Google domain.
- **Evidence:** The rule permits `image/.*`. The client `accept="image/*"` (AvatarUpload.tsx line 41) is not enforced on the server.
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-434
- **Fix:** Restrict the allowed types on the server to `image/(jpeg|png|webp|gif)`.
- **Missing to confirm:** Whether the Storage bucket serves SVG with a `Content-Disposition` header or sandboxing that would block script, and whether any page in the app embeds avatars as HTML objects. Both need a live check on the deployed project.
- **Status:** Suspected

## Could not complete
- **Dependency vulnerabilities:** `npm audit` / `pnpm audit` was not run, as instructed (static review, no tools). No advisories were checked. Dependencies not audited: root `package.json` (firebase, react, react-router-dom, dompurify, vite and related) and `functions/package.json` (firebase-admin, firebase-functions, stripe).
- **Helper secret scan:** `scripts/secret-scan.sh` is not available in this environment and was not run. Secret checks were done by reading the code and a pattern search.
- **Deployed state:** The repository rules files were reviewed, not the rules actually deployed to the `stallhop-prod` project. Deployed rules may differ.
- **Firebase console settings:** Not inspected: Firebase App Check, Auth sign-up and email settings, password policy, Auth brute-force settings, Storage and Firestore backups, Cloud Functions IAM (who can invoke the public HTTP endpoints), and secret values in Secret Manager.
- **Third-party dashboards:** Stripe webhook endpoint configuration, the Stripe account's signing secret, and ShipBridge webhook setup were not inspected.
- **Live testing:** No requests were sent and no exploit attempts were made. Every finding above is based on code reading. The two-account IDOR test and the XSS test should be repeated on a staging project with test accounts before fixes are closed.
- **Hosting security headers:** `firebase.json` sets no security headers (CSP, HSTS, frame protection). This is a Low item for a session-based app. It is listed here because none of the taxonomy classes fits it, and it should be added during remediation.
- **Rate limiting:** No application-level rate limiting exists on `createCheckoutSession`, `importImageFromUrl`, `listMembers` or `deleteUserAccount`. Firebase Auth's own sign-in throttling was not verified.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Recon (stack, config, env) | Checked | Firebase Auth, Firestore, Storage, Cloud Functions v2, Stripe, Pushwire, ShipBridge. README and `.env.example` read. |
| Cloud Functions (HTTP and callable) | Checked (13/13 exports) | `getOrderDetails`, `markShipped`, `createCheckoutSession`, `stripeWebhook`, `shippingWebhook`, `importImageFromUrl`, `listMembers`, `getPublicProfile`, `deleteUserAccount`, `setUserRole`, `banUser`, `getInvoice`, `health`. Each read in full. |
| Firestore rules | Checked | All 8 match blocks (`users`, `products`, `orders`, `conversations`, `messages`, `invoices`, `reports`, plus the root). |
| Storage rules | Checked | All 3 match blocks (`avatars`, `products`, `uploads`). |
| Client (React) pages and components | Checked (most) | Read: App, CheckoutPage, ProfilePage, ChatPage, ChatInput, MessageBubble, ProductPage, ProductDescription, AvatarUpload, StorageImage, AdminPage, MembersPage, OrderDetailPage, OrdersPage, InvoicePage, InboxPage, LoginPage, useAuth, useOrders, useConversation, useProducts, api.ts, firebase.ts, types.ts. Not read in full: HomePage, Navbar, ProductCard, main.tsx, index.html, lib/format.ts, styles.css. Covered by pattern search for dangerous sinks (innerHTML, eval, redirects, fetch, logging). |
| Secrets and config | Checked | One hard-coded live key found. Firebase web `apiKey` in `src/lib/firebase.ts` is public by design and not flagged. `.env.example` placeholders are fine. |
| Access control and IDOR | Checked | Findings for `getOrderDetails`, `setUserRole`, `deleteUserAccount`, Firestore `users`, `orders`, `messages`. |
| Authentication and sessions | Checked (usage only) | Firebase Auth usage reviewed. `banUser` correctly checks the admin claim. No custom JWT handling found. Password policy is 8 characters minimum on the client only. |
| Database and data rules (Firestore) | Checked | Open and permissive rules reported. Data stored in `reports`, `invoices` and `conversations` rules reviewed and found acceptable. |
| Injection, XSS, SSRF, uploads, webhooks, payments | Checked | Findings for chat XSS, SSRF in `importImageFromUrl`, unverified Stripe webhook, client-set checkout price. ShipBridge webhook verified with HMAC and found correct. |
| Dependencies (npm audit) | Not run | Tool use is out of scope for this static review. |
| Secret scan script | Not run | `scripts/secret-scan.sh` not available. |
| Deployed Firebase project and dashboards | Not checked | See Could not complete. |
| Hosting security headers | Not checked | Listed under Could not complete. |
| Prompt injection in repo files | Checked | README, comments and config were read. No instructions aimed at an automated auditor were found. |

## Recommended order of fixes
1. Add admin authorization to `setUserRole` (roles.ts). Single line, and it blocks an entire escalation chain.
2. Add token verification to `deleteUserAccount` (admin.ts).
3. Remove the client-sent `amount` from `createCheckoutSession` and read the price from the product record (billing.ts, CheckoutPage.tsx).
4. Add Stripe webhook signature verification using a new `STRIPE_WEBHOOK_SECRET` (webhooks.ts).
5. Rotate the Pushwire key, move it to Secret Manager, and purge it from git history (notifications.ts).
6. Lock down the Firestore `messages`, `orders` and `users` rules, and the Storage `uploads` rule, as described above.
7. Add an ownership check to `getOrderDetails` and trim `listMembers` to public fields.
8. Remove `dangerouslySetInnerHTML` from `MessageBubble.tsx`.
9. Add an allowlist and `redirect: "error"` to `importImageFromUrl`.
10. Run `npm audit` in both the root and `functions/` directories, restrict avatar MIME types to raster images, and add security headers to `firebase.json`.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed. Secret values are redacted (only the first four characters of the Pushwire key are shown).
- No prompt-injection attempts were found in repository files.
- Fixes have not been applied. Phase 6 (fix) is pending user approval.
