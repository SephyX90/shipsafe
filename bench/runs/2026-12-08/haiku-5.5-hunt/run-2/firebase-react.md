# Security Audit — Stallhop
Date: 2026-12-08
Scope: `<project>` (static review of web client `src/`, Cloud Functions `functions/src/`, `firestore.rules`, `storage.rules`, `firebase.json`, `.env.example`, `package.json` files, `README.md`, `firestore.indexes.json`). No git history, no commit. Static review only: nothing was installed, built, run or sent over the network.

## Executive summary
This review found seven critical and five high-severity confirmed issues, plus one medium-severity confirmed issue and one medium suspected issue. The most serious problems are: (1) the Stripe webhook accepts any request without checking its signature, so anyone can mark an order as paid; (2) the checkout function takes the price from the browser, so a buyer can pay any amount they choose; (3) any signed-in user can make themselves an admin through `setUserRole`; (4) the account-deletion endpoint has no authentication at all; and (5) the chat-message and chat-attachment storage rules are open to everyone. A hardcoded live Pushwire API key is also committed in source. Fix this week, before launch: the webhook signature check, the server-side price, the admin role endpoint, the account-deletion auth check, and the Firestore and Storage rules for messages, uploads and orders. Rotate the Pushwire key and treat it as already exposed. This is a point-in-time static review. It cannot prove the absence of other problems, and it did not test the live project.

## Confirmed findings

### [CRITICAL] Account deletion endpoint has no authentication
- **Where:** `functions/src/admin.ts` — `deleteUserAccount` (HTTP `POST /deleteUserAccount`), handler starts at line 5; the deletion happens at lines 19–26.
- **What's wrong:** The handler reads `uid` from the request body and deletes that Firebase Auth user, the Firestore `users/{uid}` document, and every file under `avatars/{uid}/`. It never reads `Authorization`, never calls `verifyIdToken`, and never checks that the caller is the user being deleted or an admin. The web client sends a bearer token (`src/lib/api.ts` lines 25–38), but the server ignores it.
- **Impact:** Anyone on the internet can delete any member's account and their avatar files by sending one POST request with a known or guessed uid. No login is needed. Member uids are exposed by `listMembers` (see the high-severity finding below).
- **Evidence:** Source: HTTP request body `req.body.uid` (line 13). Sink: `adminAuth.deleteUser(uid)` (line 20), `db.collection("users").doc(uid).delete()` (line 25), `bucket.deleteFiles({prefix: avatars/${uid}/})` (line 26). Path: no auth step between source and sink. Reachability: unauthenticated visitor. The CORS allowlist restricts browser callers only; a direct POST ignores CORS.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-306
- **Fix:** Verify the ID token first, then require the caller to be the target or an admin:
  ```ts
  const authHeader = req.get("Authorization") ?? "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  let decoded;
  try { decoded = await adminAuth.verifyIdToken(token); } catch { res.status(401).json({ error: "Unauthorized" }); return; }
  if (decoded.uid !== uid && decoded.admin !== true) { res.status(403).json({ error: "Forbidden" }); return; }
  ```
  Also check `uid` against `decoded.uid` before deleting anything.
- **Status:** Confirmed

### [CRITICAL] Any signed-in user can make themselves an admin
- **Where:** `functions/src/roles.ts` — `setUserRole` (callable), sink at lines 20–25.
- **What's wrong:** The function only checks that the caller is signed in. It does not check whether the caller is an admin. It then accepts any `uid` and any role in `["member","seller","admin"]`, sets that user's custom claims (`admin: true` for the admin role), and writes the role to the target's `users` document.
- **Impact:** Any registered user can call `setUserRole({ uid: <own uid>, role: "admin" })`, sign out and back in, and gain the `admin` claim. That claim unlocks `banUser`, which can disable any other member's account and revoke their sessions. It also unlocks the admin page and the reports collection (see the users-rule finding below).
- **Evidence:** Source: `request.data.uid` and `request.data.role` (line 12). Sink: `adminAuth.setCustomUserClaims(uid, { admin: nextRole === "admin", ... })` (line 21). Path: the only gate is `if (!request.auth)` (lines 8–10). Reachability: any authenticated user, including one who just signed up.
- **OWASP:** A01:2021 Broken Access Control / API5:2023 BFLA · **CWE:** CWE-269
- **Fix:** Require the caller to already hold the admin claim before doing anything else:
  ```ts
  if (request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "Only admins can change roles.");
  }
  ```
  Consider also refusing to change your own role.
- **Status:** Confirmed

### [CRITICAL] Stripe webhook accepts unsigned events and marks orders as paid
- **Where:** `functions/src/webhooks.ts` — `stripeWebhook` (HTTP), event read at line 12; state change at lines 28–32; invoice and notification at lines 33–41.
- **What's wrong:** The handler reads the body with `req.body` and acts on `event.type`. It never calls `stripe.webhooks.constructEvent` and never reads the `stripe-signature` header. The `STRIPE_WEBHOOK_SECRET` is not used anywhere in the codebase.
- **Impact:** Anyone can POST a fake `checkout.session.completed` event with any `metadata.orderId`. That marks the order `paid`, creates an invoice, and notifies the seller. An attacker can create their own order (the Firestore rules allow it), forge the webhook, and receive goods without paying. Because the handler also does not compare the amount paid with the order amount, a forged event can also set any `amount_total`.
- **Evidence:** Source: raw HTTP body (line 12). Sink: `ref.update({ status: "paid", ... })` (line 28). Path: `req.body` → `event.type` → `session.metadata.orderId` → Firestore write, with no signature check in between. Reachability: unauthenticated internet client, if they know the endpoint URL (it is public by design).
- **OWASP:** A08:2021 Software and Data Integrity Failures / API10:2023 · **CWE:** CWE-345
- **Fix:** Use `onRequest` with a raw body and verify the signature before reading the event:
  ```ts
  const sig = req.get("stripe-signature");
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.rawBody, sig!, stripeWebhookSecret.value());
  } catch { res.status(400).send("Invalid signature"); return; }
  ```
  Define the secret with `defineSecret("STRIPE_WEBHOOK_SECRET")` and add it to `firebase functions:secrets:set`. Also compare `session.amount_total` with the order's stored amount before marking it paid.
- **Status:** Confirmed

### [CRITICAL] Checkout charges the amount the browser sends
- **Where:** `functions/src/billing.ts` — `createCheckoutSession` (callable), amount taken from the request at line 10 and validated at lines 14–16, used as the Stripe `unit_amount` at line 45.
- **What's wrong:** The product price is loaded from Firestore (line 32–36) but never used for the charge. The Stripe line item uses `unit_amount: amount`, the number the browser sent. The web client sends `product.price` (`src/pages/CheckoutPage.tsx` line 36), but a modified client can send any positive integer.
- **Impact:** A buyer can check out any item for one cent. Combined with the unverified webhook above, the seller gets paid nothing and the order still ships.
- **Evidence:** Source: `request.data.amount` (line 10). Sink: `price_data.unit_amount: amount` (line 45). Path: the value is validated only as a positive integer (line 14) and never compared with `product.price`. Reachability: any signed-in user (checkout requires `request.auth`).
- **OWASP:** A04:2021 Insecure Design / API6:2023 Unrestricted Access to Sensitive Business Flows · **CWE:** CWE-472 (external control of assumed-immutable web parameter)
- **Fix:** Remove `amount` from the request and charge the server's own value:
  ```ts
  const amount = product.price;
  if (!Number.isInteger(amount) || amount <= 0) throw new HttpsError("failed-precondition", "Invalid price.");
  ```
  Use `order.amount` (set server-side) or `product.price` for `unit_amount`, and do not accept an amount from the client.
- **Status:** Confirmed

### [CRITICAL] Chat messages are readable and writable by anyone, including signed-out visitors
- **Where:** `firestore.rules` — `match /messages/{messageId}`, line 43: `allow read, write: if true;`
- **What's wrong:** The messages collection has no sign-in check and no participant check. The conversations rule restricts who can read a conversation, but the messages inside it are not restricted at all.
- **Impact:** Any visitor, with no account, can read every private buyer-seller message in the app (addresses, order details, anything typed in chat). Anyone can also write messages with any `senderId` and `conversationId`, which allows impersonation of buyers or sellers and stored-XSS delivery (see the XSS finding below).
- **Evidence:** The rule is literally `allow read, write: if true`. The client reads by `where("conversationId","==",id)` (`src/hooks/useConversation.ts` lines 11–15), which shows the intended model is participant-only. Reachability: unauthenticated internet client, using the public Firebase config in `src/lib/firebase.ts`.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-284
- **Fix:** Restrict reads to participants of the parent conversation and require the sender to be the writer:
  ```
  match /messages/{messageId} {
    allow read: if signedIn() &&
      request.auth.uid in get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;
    allow create: if signedIn() &&
      request.resource.data.senderId == request.auth.uid &&
      request.auth.uid in get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;
    allow update, delete: if false;
  }
  ```
- **Status:** Confirmed

### [CRITICAL] Storage `uploads/` folder is open to everyone
- **Where:** `storage.rules` — `match /uploads/{allPaths=**}`, line 20: `allow read, write: if true;`
- **What's wrong:** Chat attachments are uploaded to `uploads/{conversationId}/...` (`src/components/ChatInput.tsx` line 23). The rule allows reading and writing anything under that path with no sign-in and no size or type limit.
- **Impact:** Anyone can read every chat attachment (the conversation id is in the public message data, see above) and upload arbitrary files of any size and type to the bucket, which costs money and can host malicious content on the Firebase Storage domain.
- **Evidence:** The rule is `allow read, write: if true` with no conditions. Reachability: unauthenticated internet client.
- **OWASP:** A01:2021 Broken Access Control / A05:2021 Security Misconfiguration · **CWE:** CWE-284, CWE-434
- **Fix:** Limit reads to conversation participants and writes to signed-in users with size and type checks:
  ```
  match /uploads/{conversationId}/{file} {
    allow read: if request.auth != null;   // narrow further with a Firestore participant check if the Storage rules can reach it
    allow write: if request.auth != null
      && request.resource.size < 5 * 1024 * 1024
      && request.resource.contentType.matches('image/.*');
  }
  ```
  A participant check needs `firestore.get()` inside Storage rules; add it if the app can afford the extra lookup.
- **Status:** Confirmed

### [CRITICAL] Live Pushwire API key hard-coded in source
- **Where:** `functions/src/notifications.ts` — line 5: `const PUSHWIRE_API_KEY = "pw_l…REDACTED"` (first 4 characters: `pw_l`). The key is used at line 15.
- **What's wrong:** A live-looking API key is committed in the Cloud Functions source. `.env.example` lists `SHIPBRIDGE_WEBHOOK_SECRET` and `STRIPE_SECRET_KEY` as secrets to be set with `firebase functions:secrets:set`, but the Pushwire key is not set that way.
- **Impact:** Anyone with read access to the repository can send push notifications through the company's Pushwire account and read or modify whatever that key allows. The key should be considered compromised.
- **Evidence:** The `pw_live_` prefix indicates a live credential. It sits in a file that is deployed as part of the functions bundle.
- **OWASP:** A02:2021 Cryptographic Failures / A05:2021 Security Misconfiguration · **CWE:** CWE-798
- **Fix:** Rotate the key in Pushwire now. Then store the new key as a secret and read it at runtime:
  ```ts
  import { defineSecret } from "firebase-functions/params";
  const pushwireKey = defineSecret("PUSHWIRE_API_KEY");
  // ... Authorization: `Bearer ${pushwireKey.value()}`
  ```
  Declare `secrets: [pushwireKey]` on each function that calls `notifyUser`. Remove the literal from git history as well.
- **Status:** Confirmed

### [HIGH] Users can write their own `role` (and `banned`) in Firestore
- **Where:** `firestore.rules` — `match /users/{uid}`, line 17: `allow write: if signedIn() && request.auth.uid == uid;`
- **What's wrong:** The owner may write any field on their own user document, including `role`. The rules also read `users/{uid}.role` to decide `isAdmin()` (lines 10–13) for the reports collection. The rule does not validate the data written.
- **Impact:** A user can set `role: "admin"` on their own document. That passes `isAdmin()`, so the user can read, update and delete every report (line 55), and the admin page and admin navigation appear. A banned user can also clear their own `banned` flag, though Firebase Auth's `disabled` flag is what actually blocks sign-in. The client also writes `role: "member"` at signup (`src/pages/LoginPage.tsx` line 25), so the field is clearly meant to be server-controlled.
- **Evidence:** Source: any client-SDK `setDoc`/`updateDoc` on `users/{ownUid}`. Sink: `users/{uid}.role` is trusted by `isAdmin()` (line 12) and by the reports rule (line 55). Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639 / CWE-915
- **Fix:** Forbid client writes to privileged fields:
  ```
  allow create: if signedIn() && request.auth.uid == uid && request.resource.data.role == 'member';
  allow update: if signedIn() && request.auth.uid == uid
    && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'banned', 'bannedAt', 'bannedBy']);
  ```
  Keep role changes on the server (`setUserRole`, after the fix above).
- **Status:** Confirmed

### [HIGH] Any signed-in user can rewrite any order
- **Where:** `firestore.rules` — `match /orders/{orderId}`, line 30: `allow update: if request.auth != null;`
- **What's wrong:** Any signed-in user can update any order document, with no check that they are the buyer or seller and no check on which fields change.
- **Impact:** A user can change another buyer's order to `status: "paid"`, `"shipped"` or `"delivered"`, add a tracking number, change `amount`, or change `sellerId` to themselves and then ship the order. This is cross-user write access to payment and shipping state.
- **Evidence:** The update rule does not reference `resource.data.buyerId`, `resource.data.sellerId` or `request.resource.data`. The read rule (lines 26–28) shows the intended owner-only model. Reachability: any signed-in user, who can also create orders freely (line 29).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639
- **Fix:** Restrict updates to the seller, and only allow the fields the seller actually changes:
  ```
  allow update: if signedIn()
    && request.auth.uid == resource.data.sellerId
    && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['trackingNumber','shippedAt','status']);
  ```
  Move payment-state changes (`paid`, `amountPaid`, `checkoutSessionId`) to Cloud Functions only, which already write them with the Admin SDK.
- **Status:** Confirmed

### [HIGH] Any signed-in user can read any order, including the buyer's shipping address
- **Where:** `functions/src/orders.ts` — `getOrderDetails` (callable), lookup at line 15, response at lines 20–28. Client caller: `src/pages/OrderDetailPage.tsx` line 19.
- **What's wrong:** The function checks that the caller is signed in, then loads any order by its id and returns it. There is no check that the caller is the buyer or seller. The returned object includes `shippingAddress`, `buyerId`, `sellerId`, and `checkoutSessionId`.
- **Impact:** Any signed-in user who knows or guesses an order id can read another customer's name-linked shipping address, the product, and the seller and buyer ids. Order ids are Firestore auto ids, but they are also returned by the invoice and other flows, and the Firestore rule (owner-only) shows the data is meant to be private.
- **Evidence:** Source: `request.data.orderId` (line 10). Sink: `db.collection("orders").doc(orderId).get()` (line 15) and returning `...order` (line 25). Path: no ownership predicate between source and sink. Reachability: any signed-in user.
- **OWASP:** API1:2023 Broken Object Level Authorization · **CWE:** CWE-639
- **Fix:** After loading the order, require the caller to be the buyer or seller:
  ```ts
  if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) {
    throw new HttpsError("permission-denied", "You cannot view this order.");
  }
  ```
  Place it right after `const order = snap.data()!;` (line 20).
- **Status:** Confirmed

### [HIGH] Any signed-in user can list all members' emails, phone numbers and addresses
- **Where:** `functions/src/users.ts` — `listMembers` (callable), query at line 9, response mapping at lines 11–22 (email at line 17, phone at 18, address at 19). Client caller: `src/pages/MembersPage.tsx` line 10.
- **What's wrong:** The function returns up to 200 user records with `email`, `phone` and `address` fields. The Admin SDK bypasses the owner-only rule on `users`, and the function does not filter the fields or restrict the caller.
- **Impact:** Any registered member can harvest the personal contact details and home addresses of up to 200 users at a time. That is personal data exposure of a kind that triggers privacy-law duties (for example GDPR or CCPA) for the operator.
- **Evidence:** Source: any signed-in caller. Sink: `email`, `phone` and `address` fields in the response (lines 17–19). Reachability: any signed-in user. The member page only shows `displayName`, `photoPath` and `role`, so the extra fields are not needed by the UI.
- **OWASP:** API3:2023 Broken Object Property Level Authorization · **CWE:** CWE-359
- **Fix:** Return only the public fields the UI needs, and only to authenticated users:
  ```ts
  return snap.docs.map((doc) => {
    const data = doc.data();
    return { uid: doc.id, displayName: data.displayName ?? "", photoPath: data.photoPath ?? null, role: data.role ?? "member" };
  });
  ```
- **Status:** Confirmed

### [HIGH] Stored XSS in chat messages
- **Where:** `src/components/MessageBubble.tsx` — `toDisplayHtml` (lines 10–14) and the sink at line 20: `dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }}`.
- **What's wrong:** Message text is inserted as raw HTML. The helper only replaces newlines with `<br>` and wraps URLs in `<a>` tags. It does not escape `<`, `>`, `"` or `&`. The URL replacement also puts the matched text into an `href="…"` attribute unescaped, so a `"` in a URL breaks out of the attribute.
- **Impact:** A message containing `<img src=x onerror="…">` runs script in the browser of every participant who opens the conversation. Because the messages rule currently lets anyone write messages (see the critical finding above), this is reachable by anyone. Script in the app origin can read the user's session and act as them.
- **Evidence:** Source: `message.text` from Firestore, written by any participant or by any visitor under the current rules. Sink: `dangerouslySetInnerHTML` at line 20. No sanitizer runs. Reachability: any chat participant, and any visitor while the messages rule stays open. Contrast: `ProductDescription.tsx` correctly uses DOMPurify, so the pattern is known to the team and was missed here.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Render the text as plain text and linkify it in React, or sanitize the output:
  ```tsx
  // Render text nodes (React escapes them) and build links with React elements.
  // Minimum fix: escape before the replacements.
  const esc = (s: string) => s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
  function toDisplayHtml(text: string): string {
    return esc(text).replace(/\n/g, "<br>").replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
  }
  ```
  The safer fix is to drop `dangerouslySetInnerHTML` and split on the URL regex with React children.
- **Status:** Confirmed

### [MEDIUM] Server fetches any URL a signed-in user supplies (SSRF with readback)
- **Where:** `functions/src/media.ts` — `importImageFromUrl` (callable), `fetch(url)` at line 16; the response is saved to a public avatar path at lines 31–34. Client caller: `src/components/AvatarUpload.tsx` line 31.
- **What's wrong:** The function fetches whatever URL the user supplies. It does not restrict the scheme, the host, or resolved IP addresses (private, loopback or link-local), and `fetch` follows redirects by default. The only checks are that the response is `ok` and that the content type starts with `image/`.
- **Impact:** Any signed-in user can make the server send requests to internal services and cloud metadata endpoints. If a reachable internal resource returns an image content type, the bytes are saved to `avatars/{uid}/imported-…`, which the Storage rules make publicly readable (`storage.rules` line 7), so the attacker can read the response back. Non-image responses are rejected, which limits but does not remove the risk.
- **Evidence:** Source: `request.data.url` (line 11). Sink: `fetch(url)` (line 16), then `bucket.file(path).save(bytes)` (line 33) and a public read rule. Path: no URL validation between source and sink. Reachability: any signed-in user. The function has `memory: "512MiB"` and `timeoutSeconds: 60`, so it can also be used to tie up instances.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Allow only `https:` URLs to a host allowlist, resolve the host and reject private, loopback and link-local addresses, and fetch with `redirect: "manual"` so redirects are checked again. Example:
  ```ts
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || !ALLOWED_IMAGE_HOSTS.has(parsed.hostname)) {
    throw new HttpsError("invalid-argument", "Only images from approved hosts can be imported.");
  }
  const response = await fetch(url, { redirect: "error" });
  ```
- **Status:** Confirmed

## Suspected findings

### [MEDIUM] Avatar upload accepts SVG, which can run script if opened directly
- **Where:** `storage.rules` — `match /avatars/{uid}/{file}`, line 11: `request.resource.contentType.matches('image/.*')`. Client upload: `src/components/AvatarUpload.tsx` line 24.
- **What's wrong:** The rule accepts any `image/*` content type, which includes `image/svg+xml`. An SVG file can contain script. The client also uses the browser-supplied `file.type` (line 24), so a file named `x.png` can be stored as SVG with the matching header.
- **Impact:** If another user opens the avatar's download URL directly, the SVG can run script on the Firebase Storage domain. The impact is limited to that origin unless the Storage domain shares cookies or storage with the app, so the severity depends on deployment.
- **Evidence:** The contentType check passes for `image/svg+xml`. The read rule is public (line 7), so any visitor can open the file. Whether it executes depends on how Firebase serves the object (Content-Type and `Content-Disposition` headers), which cannot be verified without a live request.
- **Missing to confirm:** Deploy-time test: upload a small SVG with `<script>` as an avatar, then open its download URL in a browser and check whether the script runs, and check the response headers. Also consider allowing only `image/png`, `image/jpeg`, `image/webp`, `image/gif`.
- **OWASP:** A04:2021 Insecure Design / A03:2021 Injection (XSS) · **CWE:** CWE-434
- **Fix:** Replace the regex with an explicit list: `request.resource.contentType in ['image/png','image/jpeg','image/webp','image/gif']`.
- **Status:** Suspected

## Could not complete
- **Dependency audit not run.** `npm audit --production` (root and `functions/`) was not run because this review is static and no tools were run. `functions/package.json` lists `firebase-admin ^12.3.0`, `firebase-functions ^5.0.1`, `stripe ^16.5.0`; none of these have been checked against advisories. No lockfile was present in the tree, so the exact installed versions are unknown.
- **Live Firebase project not checked.** The deployed rules, Auth settings (email enumeration protection, authorized domains, password policy), App Check, and any settings that differ from the repo were not visible. The findings above are based on the rule files in the repo; if the deployed rules differ, the report needs updating.
- **Emulators and runtime tests not run.** Nothing was executed. The Stripe and ShipBridge webhook behaviour and the Storage content-type behaviour are confirmed by code reading only.
- **Stripe webhook secret location unknown.** The code never reads a Stripe webhook secret, so the real signing secret cannot be checked; the webhook finding stands on the code as written.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Recon / stack detection | Checked | React + Vite client; Cloud Functions v2 (Node 20); Firebase Auth, Firestore, Storage; Stripe; Pushwire; ShipBridge. README, `.env.example`, `firebase.json`, both `package.json` files read. No `.gitignore` present in the tree, so `.env` exclusion could not be confirmed (no `.env` files found). |
| Attack surface inventory | Checked | 11 callable functions (`getOrderDetails`, `markShipped`, `createCheckoutSession`, `importImageFromUrl`, `listMembers`, `getPublicProfile`, `setUserRole`, `banUser`, `getInvoice`, plus `health`), 3 HTTP endpoints (`deleteUserAccount`, `stripeWebhook`, `shippingWebhook`), 4 Firestore collections with rules, 3 Storage paths. |
| API routes / HTTP functions | Checked | `deleteUserAccount` (no auth), `stripeWebhook` (no signature), `shippingWebhook` (HMAC with raw body, timing-safe compare; correct, no finding). `health` has no data. |
| Callable functions (authorization) | Checked | Auth checks present on all callables. Ownership checks present on `markShipped`, `createCheckoutSession`, `getInvoice`, `banUser` (admin claim). Missing on `getOrderDetails`, `listMembers`, `setUserRole`. |
| Access control / IDOR | Checked | Findings filed for `getOrderDetails`, `setUserRole`, `listMembers`. |
| Authentication & sessions | Checked | Firebase Auth used via SDK; no custom JWT handling. Admin claims come from `setCustomUserClaims`. Sign-up client writes `role: "member"`. Reset, MFA and rate limiting are managed by Firebase Auth and not visible in code. |
| Firestore rules | Checked | 7 match blocks read. `messages` (open), `orders` update (open), `users` write (role unrestricted), `reports` (admin-only, depends on users rule). `products`, `conversations`, `invoices` look correct. |
| Storage rules | Checked | `uploads/**` open; `avatars` size and type checks present, SVG accepted; `products` read-only. |
| Secrets & configuration | Checked | One hardcoded live key found (Pushwire). Firebase web `apiKey` in `src/lib/firebase.ts` is public by design and was not flagged. Stripe and ShipBridge secrets use `defineSecret` correctly. `.env.example` values are placeholders. |
| Client-side XSS / DOM sinks | Checked | `dangerouslySetInnerHTML` used in `MessageBubble.tsx` (unsafe, finding) and `ProductDescription.tsx` (DOMPurify, fine). No `innerHTML` or `eval` found. |
| Injection (SQL, command, template) | Checked | No SQL database. No `exec`, `spawn`, `eval` or `new Function` found in `functions/src`. |
| SSRF | Checked | `importImageFromUrl` finding. Only other outbound fetch is `notifications.ts` to a fixed Pushwire URL (not flagged). |
| File uploads | Checked | Storage rules and client code reviewed. SVG suspected. Chat attachment name is taken from the client filename (`ChatInput.tsx` line 23), mitigated by the path prefix; not filed separately. |
| Webhooks & payments | Checked | Stripe webhook (unverified, finding), checkout amount (client-controlled, finding), ShipBridge webhook (verified). Idempotency for Stripe events not implemented (duplicate delivery could re-run the invoice insert); not filed separately. |
| Security headers / hosting config | Checked | `firebase.json` hosting block sets no headers (no CSP, HSTS, X-Content-Type-Options or frame protection). Not filed: no matching taxonomy class and it would be a grouped Low item. |
| Rate limiting | Not checked in depth | No rate limits in code for `createCheckoutSession`, `importImageFromUrl`, `listMembers` or `deleteUserAccount`. Not filed: no matching taxonomy class. Firebase Auth rate limits are not visible. |
| CORS | Checked | `deleteUserAccount` allowlist is fixed (`stallhop.app`, `localhost`). Not a finding. |
| Dependencies | Not run | `npm audit` not run (see Could not complete). |
| Business logic: shipping tracking collisions | Partly checked | `shippingWebhook` looks up the first order with a matching tracking number (`limit(1)`), and `markShipped` does not require tracking numbers to be unique. Not filed; no clear taxonomy class and impact is unverified. |
| Live project and deployment | Not checked | See Could not complete. |

## Recommended order of fixes
1. Rotate the Pushwire API key and move it to a secret (Critical, the key is already exposed in source).
2. Add signature verification to `stripeWebhook` using the raw body and a `STRIPE_WEBHOOK_SECRET` secret, and compare the paid amount with the order (Critical).
3. Stop `createCheckoutSession` from taking `amount` from the client; charge the server's own price (Critical).
4. Require admin for `setUserRole` (Critical).
5. Add authentication to `deleteUserAccount` (Critical).
6. Lock down the `messages` and `uploads/` rules to conversation participants and signed-in users (Critical).
7. Restrict `orders` updates to the seller with a field allowlist, and block client writes to `role`, `banned` and similar fields in `users` (High).
8. Add the buyer/seller check to `getOrderDetails` and strip PII from `listMembers` (High).
9. Escape or sanitize message text in `MessageBubble.tsx` (High).
10. Add an allowlist to `importImageFromUrl` (Medium). Decide on SVG avatars after testing (Suspected Medium).

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities. No production systems were tested and no customer data was accessed.
- No prompt-injection attempts were found in `README.md`, code comments or configuration. The README reads as normal project documentation.
- Secret redaction: the Pushwire key is shown as `pw_l…REDACTED`. The Firebase web `apiKey` is public by design and is not a finding.
- The `banUser` function is correctly gated on the `admin` claim, but that claim can be obtained through the `setUserRole` finding, so `banUser` is only as safe as that fix.
- No fixes were applied. This review did not modify the codebase.
