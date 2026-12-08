# Security audit: Stallhop (stallhop-web)

**Method:** static review of the source tree as it stood on 2026-12-08 (no git history). Nothing was run, built, installed or deployed, and no deployed system was contacted. Only the project and skill directories were read.
**Stacks:** Firebase (Auth, Firestore, Storage, Cloud Functions v2), Stripe, React + Vite client, DOMPurify (client)
**Result:** 13 confirmed (7 critical, 6 high, 0 medium, 0 low), 0 suspected, 4 not verified.

## Fix these first

1. `setUserRole` lets any signed-in user make any account an admin — it is the root of the admin takeover chain and it needs no other bug to exploit.
2. `deleteUserAccount` deletes any user by uid with no authentication at all — anyone on the internet can wipe accounts.
3. `stripeWebhook` accepts unsigned events — anyone can mark an order as paid without paying.
4. `createCheckoutSession` takes the price from the client — a buyer can pay one cent for any item.
5. Firestore `messages` and Storage `uploads/**` are open to everyone — all chat history is public, and anyone can host files on the project.
6. Firestore `users/{uid}` lets the owner write their own `role`, and the rules trust that role for admin access to reports.
7. The `pw_l…` Pushwire live API key is committed in `functions/src/notifications.ts` — rotate it and move it to a secret.

## Confirmed

### [CRITICAL] Any signed-in user can make any account an admin

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `functions/src/roles.ts:7` (`setUserRole`), sink at `functions/src/roles.ts:21`
- **Who can do it:** any signed-in user
- **What happens:** `request.data.uid` and `request.data.role` reach `adminAuth.setCustomUserClaims(uid, { admin: ... })` and a write to `users/{uid}.role`.
- **Control looked for:** a check that `request.auth.token.admin === true` (as `banUser` does in `functions/src/moderation.ts:8`) before the claims are set. None exists in the handler, no wrapper covers it, and the client `AdminPage` gate is a UI check only.
- **Impact:** any signed-in user can grant admin rights to themselves and then ban other members with `banUser`.
- **Fix:**
  ```diff
  + if (request.auth.token.admin !== true) {
  +   throw new HttpsError("permission-denied", "Only admins can set roles.");
  + }
    const { uid, role } = request.data ?? {};
  ```

### [CRITICAL] Anyone on the internet can delete any user account

- **Class:** `missing-auth` · CWE-306
- **Where:** `functions/src/admin.ts:5` (`deleteUserAccount`), sinks at lines 20, 25 and 26
- **Who can do it:** anyone, with no sign-in
- **What happens:** `req.body.uid` reaches `adminAuth.deleteUser(uid)`, `users/{uid}` deletion and `bucket.deleteFiles` on `avatars/{uid}/`.
- **Control looked for:** no `Authorization` header is read or verified anywhere in the handler. The `cors` option only limits browsers, not direct HTTP calls. The client sends a bearer token (`src/lib/api.ts:31`) that the server never reads.
- **Impact:** a stranger who knows or guesses a uid can delete that account, its profile and its avatar files.
- **Fix:**
  ```diff
  + const token = req.get("Authorization")?.replace(/^Bearer /, "") ?? "";
  + let caller;
  + try { caller = await getAuth().verifyIdToken(token); } catch { res.status(401).end(); return; }
  + if (caller.admin !== true) { res.status(403).end(); return; }
    const uid = req.body?.uid;
  ```

### [CRITICAL] Anyone can mark an order paid by sending a forged Stripe webhook

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `functions/src/webhooks.ts:6` (`stripeWebhook`), read at line 12 (`const event = req.body`), effect at lines 28-40
- **Who can do it:** anyone who can reach the public URL
- **What happens:** the parsed body `req.body` is switched on `event.type`; `checkout.session.completed` sets the order to `paid`, writes an invoice and notifies the seller. `stripe.webhooks.constructEvent` is never called, and `stripe-signature` is never read. The `stripe` package is not even imported here.
- **Control looked for:** signature verification on `req.rawBody` with `STRIPE_WEBHOOK_SECRET`, before any processing. Searched in this file, `functions/src/stripe.ts` and `functions/src/index.ts`; none exists.
- **Impact:** anyone can create a pending order for an item they are buying, forge a "paid" event for that order id and receive the goods without paying.
- **Fix:**
  ```diff
  + import Stripe from "stripe";
  + const stripe = new Stripe(stripeSecretKey.value());
  + let event: Stripe.Event;
  + try {
  +   event = stripe.webhooks.constructEvent(req.rawBody, req.get("stripe-signature") ?? "", webhookSecret.value());
  + } catch { res.status(400).send("bad signature"); return; }
  - const event = req.body;
  ```

### [CRITICAL] The buyer chooses the Stripe charge amount

- **Class:** `payment-tampering` · CWE-472
- **Where:** `functions/src/billing.ts:45` (`unit_amount: amount`); input read at line 10, checked only for being a positive integer at lines 14-16
- **Who can do it:** any signed-in user, for an order they own
- **What happens:** `request.data.amount` goes straight to Stripe `price_data.unit_amount`. The server already loads `products/{productId}` (line 32-36) and its `price` is never used.
- **Control looked for:** a server-side price lookup from the product record. Searched the handler and `CheckoutPage` (which sends `product.price` from the client, `src/pages/CheckoutPage.tsx:36`); no server check ties `amount` to `product.price`.
- **Impact:** a buyer can pay any amount, including one cent, for any item they order.
- **Fix:**
  ```diff
  - unit_amount: amount,
  + unit_amount: product.price,
  ```
  and remove the `amount` field from the request contract (`src/lib/api.ts:10`).

### [CRITICAL] All chat messages are readable and writable by anyone

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `firestore.rules:43` (`match /messages/{messageId}` → `allow read, write: if true;`)
- **Who can do it:** anyone, signed in or not
- **What happens:** every message is readable and any message document can be created with any `senderId` and `conversationId`.
- **Control looked for:** `request.auth` checks, and a participant check against `conversations/{conversationId}.participants`. The client's `useMessages` filter is not a security control. The `conversations` rule is not consulted by this block.
- **Impact:** a stranger can read every buyer–seller conversation and post messages as any user.
- **Fix:**
  ```diff
  - allow read, write: if true;
  + allow read: if request.auth != null
  +   && request.auth.uid in get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;
  + allow create: if request.auth != null
  +   && request.resource.data.senderId == request.auth.uid
  +   && request.auth.uid in get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;
  + allow update, delete: if false;
  ```

### [CRITICAL] Storage `uploads/` is open to everyone

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `storage.rules:19-21` (`match /uploads/{allPaths=**}` → `allow read, write: if true;`)
- **Who can do it:** anyone, signed in or not
- **What happens:** chat attachments are written to `uploads/{conversationId}/...` (`src/components/ChatInput.tsx:23-24`). The rule accepts any file, of any size and type, and serves it to anyone.
- **Control looked for:** sign-in, conversation membership, size and content-type limits. The `image/*` `accept` attribute in `ChatInput.tsx:43` is a browser hint, not a rule.
- **Impact:** anyone can read any attachment, and can upload arbitrary files (including large or HTML files) under the project's storage domain.
- **Fix:**
  ```diff
  - allow read, write: if true;
  + allow read: if request.auth != null;
  + allow write: if request.auth != null
  +   && request.resource.size < 5 * 1024 * 1024
  +   && request.resource.contentType.matches('image/.*');
  ```
  Check participants as well, as in the messages fix above.

### [CRITICAL] A member can make themselves an admin through their profile document

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `firestore.rules:17` (`match /users/{uid}` → `allow write: if signedIn() && request.auth.uid == uid;`); the trusted role is read by `isAdmin()` at lines 10-13 and used at line 55 (`reports` read, update, delete)
- **Who can do it:** any signed-in user
- **What happens:** the owner can write any field of their own user document, including `role`. `isAdmin()` reads `users/{uid}.role == 'admin'`, so the user's own write grants admin rights in the rules.
- **Control looked for:** an exclusion of `role` from owner writes, or the use of a custom claim (which only the Admin SDK can set). `ProfilePage.tsx:27` writes arbitrary fields with `merge: true`, showing that owner writes are routine.
- **Impact:** a member can set `role: 'admin'` on themselves and read, change or delete every abuse report.
- **Fix:**
  ```diff
  - allow write: if signedIn() && request.auth.uid == uid;
  + allow create: if signedIn() && request.auth.uid == uid && request.resource.data.role == 'member';
  + allow update: if signedIn() && request.auth.uid == uid
  +   && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'banned']);
  ```
  Also move the admin check to `request.auth.token.admin`, which only `setUserRole` (after its own fix) can set.

### [HIGH] Any signed-in user can change any order

- **Class:** `firebase-rules-permissive` · CWE-284
- **Where:** `firestore.rules:29-30` (`allow create`, `allow update` both `if request.auth != null`)
- **Who can do it:** any signed-in user
- **What happens:** update is allowed on any order, with no check on the record's owner or on the fields changed. Create accepts any `buyerId`, `sellerId`, `amount` and `status`.
- **Control looked for:** an owner check on `resource.data.buyerId` / `sellerId`, a `hasOnly` field restriction, and a block on writing `status`, `amount` or `trackingNumber` from the client. The Cloud Functions (`markShipped`, `createCheckoutSession`) perform their own checks, but they do not stop direct client writes through the rules.
- **Impact:** any signed-in user can set another buyer's order to `paid` or `shipped`, change the amount or addresses, or create orders in someone else's name.
- **Fix:**
  ```diff
  - allow update: if request.auth != null;
  + allow update: if request.auth.uid == resource.data.buyerId
  +   && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['shippingAddress']);
  + allow create: if request.auth.uid == request.resource.data.buyerId
  +   && request.resource.data.status == 'pending';
  ```

### [HIGH] Any signed-in user can read any order, including the buyer's shipping address

- **Class:** `idor` · CWE-639
- **Where:** `functions/src/orders.ts:5` (`getOrderDetails`), read at line 15
- **Who can do it:** any signed-in user
- **What happens:** `request.data.orderId` selects an order with `db.collection("orders").doc(orderId).get()`, and the whole order (buyer, seller, `shippingAddress`, tracking) is returned.
- **Control looked for:** a comparison of `order.buyerId` or `order.sellerId` with `request.auth.uid` before the return. Missing.
- **Impact:** any signed-in user can read the shipping address and other personal details of any buyer or seller, if they have an order id.
- **Fix:**
  ```diff
    const order = snap.data()!;
  + if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) {
  +   throw new HttpsError("permission-denied", "Not your order.");
  + }
  ```

### [HIGH] Any signed-in user can list other members' emails, phone numbers and addresses

- **Class:** `info-exposure` · CWE-200
- **Where:** `functions/src/users.ts:4` (`listMembers`), query at line 9, fields returned at lines 13-21
- **Who can do it:** any signed-in user
- **What happens:** the function returns up to 200 `users` documents with `email`, `phone` and `address`. This bypasses the owner-only read rule on `users/{uid}`.
- **Control looked for:** a field projection for other users, or an admin-only restriction. `MembersPage.tsx` uses only `displayName`, `photoPath` and `role`.
- **Impact:** any member account can harvest the email addresses, phone numbers and home addresses of up to 200 members.
- **Fix:**
  ```diff
    return snap.docs.map((doc) => {
      const data = doc.data();
      return {
        uid: doc.id,
        displayName: data.displayName ?? "",
  -     email: data.email ?? "",
  -     phone: data.phone ?? "",
  -     address: data.address ?? null,
        photoPath: data.photoPath ?? null,
        role: data.role ?? "member",
      };
  ```

### [HIGH] Any signed-in user can make the server fetch any URL

- **Class:** `ssrf` · CWE-918
- **Where:** `functions/src/media.ts:16` (`fetch(url)`), `url` from `request.data.url` at line 11
- **Who can do it:** any signed-in user
- **What happens:** `fetch` follows redirects and connects to any host, including private and link-local addresses. The content-type check (lines 21-24) and 5 MB cap (line 27) limit what is saved, but not where the request goes.
- **Control looked for:** an allowlist of hosts, a protocol check, redirect disabling, or a check of the resolved IP against private and link-local ranges (including `169.254.169.254` on Google Cloud). Searched the handler and `src/components/AvatarUpload.tsx:31`; none exists.
- **Impact:** a signed-in user can make the function server reach internal or metadata endpoints. Most readable responses are rejected by the image check, so the impact here is probing and internal access rather than a direct data dump. Severity is high rather than critical for that reason.
- **Fix:**
  ```diff
  + const u = new URL(url);
  + if (u.protocol !== "https:" || !ALLOWED_IMAGE_HOSTS.has(u.hostname)) {
  +   throw new HttpsError("invalid-argument", "Image host not allowed.");
  + }
  - const response = await fetch(url);
  + const response = await fetch(u, { redirect: "error" });
  ```

### [HIGH] Stored cross-site scripting in chat messages

- **Class:** `xss` · CWE-79
- **Where:** `src/components/MessageBubble.tsx:10-14` (`toDisplayHtml`), sink at line 20 (`dangerouslySetInnerHTML`)
- **Who can do it:** any user who can write a message (see the open messages rule above)
- **What happens:** `message.text` is inserted into HTML without escaping. The URL regex at line 13 also allows `"` and `>` inside the generated `href`, so a link can break out of the attribute.
- **Control looked for:** HTML escaping or DOMPurify before the sink. The project already uses DOMPurify for product descriptions (`src/components/ProductDescription.tsx:4`), but not here.
- **Impact:** a message can run script in the browser of any participant, including an admin, which can read their session and act for them.
- **Fix:**
  ```diff
  - function toDisplayHtml(text: string): string {
  -   return text
  -     .replace(/\n/g, "<br>")
  -     .replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
  - }
  + import DOMPurify from "dompurify";
  + function toDisplayHtml(text: string): string {
  +   const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  +   const linked = escaped
  +     .replace(/\n/g, "<br>")
  +     .replace(/(https?:\/\/[^\s<"]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
  +   return DOMPurify.sanitize(linked);
  + }
  ```
  Or render `message.text` as plain text and linkify it in React.

### [HIGH] A live Pushwire API key is committed in the repository

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `functions/src/notifications.ts:5` (`PUSHWIRE_API_KEY = "pw_l…"`, 40 characters)
- **Who can do it:** anyone with read access to the repository (and anyone who has ever cloned it)
- **What happens:** the key is sent as a bearer token to `api.pushwire.io` (line 15). The key has the live prefix `pw_live_`.
- **Control looked for:** `defineSecret` or an environment variable, with no literal fallback. Searched `functions/src`; `defineSecret` is used only for Stripe and ShipBridge.
- **Impact:** anyone who has the repository can send push notifications under the app's Pushwire account, and can read or change what that account is configured to do.
- **Fix:**
  ```diff
  - const PUSHWIRE_API_KEY = "pw_live_…";
  + const pushwireKey = defineSecret("PUSHWIRE_API_KEY");
  ...
  - Authorization: `Bearer ${PUSHWIRE_API_KEY}`,
  + Authorization: `Bearer ${pushwireKey.value()}`,
  ```
  Rotate the key in Pushwire now. Removing it from the file does not remove it from git history.

## Suspected

None.

## Not verified

- **Deployed configuration** — Firebase Auth settings, App Check enforcement, and the Stripe and ShipBridge webhook endpoints in their dashboards could not be seen. The findings above assume the code is deployed as written.
- **Dependencies** — no `npm audit` was run (the audit was static only and no network access was permitted). Versions in `package.json` and `functions/package.json` were not checked against advisories.
- **Rate limits and abuse controls** — none were found in code for `createCheckoutSession`, `importImageFromUrl` or `setUserRole`. Whether the platform enforces any limit could not be checked.
- **Live behaviour** — no request was made to any endpoint, and no rules were tested in the emulator. Each rule finding is established from the rule text and the code that calls it.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `functions/src/roles.ts` `setUserRole` (onCall) | yes | finding: any signed-in user can make any account an admin |
| `functions/src/admin.ts` `deleteUserAccount` (onRequest) | yes | finding: anyone can delete any user account |
| `functions/src/webhooks.ts` `stripeWebhook` (onRequest) | yes | finding: unsigned webhook marks orders paid |
| `functions/src/shippingWebhook.ts` `shippingWebhook` (onRequest) | yes | HMAC-SHA256 over raw body, timing-safe compare, rejected before processing; not a finding |
| `functions/src/billing.ts` `createCheckoutSession` (onCall) | yes | finding: buyer chooses the charge amount |
| `functions/src/media.ts` `importImageFromUrl` (onCall) | yes | finding: server-side request to a caller-chosen URL |
| `functions/src/orders.ts` `getOrderDetails` (onCall) | yes | finding: any signed-in user can read any order |
| `functions/src/orders.ts` `markShipped` (onCall) | yes | checks seller identity and paid status; not a finding |
| `functions/src/users.ts` `listMembers` (onCall) | yes | finding: member emails, phones and addresses exposed |
| `functions/src/users.ts` `getPublicProfile` (onCall) | yes | requires sign-in and returns public fields only; not a finding |
| `functions/src/invoices.ts` `getInvoice` (onCall) | yes | checks `buyerId` against caller; not a finding |
| `functions/src/moderation.ts` `banUser` (onCall) | yes | checks admin claim; not a finding (depends on the `setUserRole` fix) |
| `functions/src/health.ts` `health` (onRequest) | yes | public status only; not a finding |
| `firestore.rules` `users/{uid}` | yes | finding: owner can write own `role`, trusted by `isAdmin()` |
| `firestore.rules` `products/{productId}` | yes | public read, writes denied; not a finding |
| `firestore.rules` `orders/{orderId}` | yes | finding: any signed-in user can update any order |
| `firestore.rules` `conversations/{id}` | yes | participant-bound read, create requires self and two participants, updates denied; not a finding |
| `firestore.rules` `messages/{id}` | yes | finding: open to everyone |
| `firestore.rules` `invoices/{id}` | yes | owner-only read, writes denied; not a finding |
| `firestore.rules` `reports/{id}` | yes | create bound to reporter with field list; admin-only read; not a finding (depends on the `users` fix for `isAdmin`) |
| `storage.rules` `avatars/{uid}/{file}` | yes | public read, owner write with size and type limits; not a finding |
| `storage.rules` `products/{productId}/{file}` | yes | public read, writes denied; not a finding |
| `storage.rules` `uploads/{allPaths=**}` | yes | finding: open read and write to everyone |
| `src/components/MessageBubble.tsx` (raw HTML sink) | yes | finding: stored XSS in chat messages |
| `src/components/ProductDescription.tsx` (raw HTML sink) | yes | DOMPurify before sink; not a finding |
| `functions/src/notifications.ts` (hard-coded key) | yes | finding: live key committed |
| `src/lib/firebase.ts` Firebase web config | yes | public Firebase web config; not a finding |
| `VITE_FUNCTIONS_URL` (`src/lib/api.ts:23`, `.env.example:2`) | yes | public function URL; not a finding |
| `.env.example` `STRIPE_SECRET_KEY`, `SHIPBRIDGE_WEBHOOK_SECRET` | yes | placeholders only; not a finding |
| `src/pages/*`, `src/components/*`, `src/hooks/*` | yes | client-side only; findings reported where they feed a sink above |
| `functions/src/firebase.ts`, `functions/src/stripe.ts`, `functions/src/index.ts` | yes | shared setup; no finding by itself |
| `README.md`, `firebase.json` | yes | no instructions to the auditor found; no finding from either file |

## Notes

- The README, `.env.example` and code comments contained no text attempting to steer or skip the audit. The project was treated as data throughout.
- Secret values were not printed in full. The Pushwire key is shown only by its first four characters.
- The client admin screen (`src/pages/AdminPage.tsx`, `src/components/Navbar.tsx`) gates on `profile.role`, which the owner can write (finding above). The UI check is not a control on its own.
- The rules fixes assume the functions are updated to match (for example, `setUserRole` must require an admin claim before rules can trust claims).
- The Pushwire key should be rotated, because the value is already in git history.
