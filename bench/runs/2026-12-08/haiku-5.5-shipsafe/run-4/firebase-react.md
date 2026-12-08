# Security audit: Stallhop (firebase-react)

**Method:** static review of the source tree as it stood on 2026-12-08 (not a git repository). Nothing was run, built or installed, and no deployed system was contacted. The skill's `inventory`, `secret-scan` and `rls-check` scripts were run against the project; `rls-check` found no SQL files.
**Stacks:** Firebase (Auth, Firestore, Storage, Cloud Functions v2, Admin SDK), Stripe Checkout and webhooks, React + Vite client, DOMPurify.
**Result:** 14 confirmed (8 critical, 6 high, 0 medium, 0 low), 1 suspected, 0 findings not verified. Areas that could not be checked are listed under "Not verified".

## Fix these first

1. **Anonymous reads and writes of chat (`firestore.rules:43`, `storage.rules:20`)**: the open `messages` and `uploads/` rules expose all conversations and attachments to anyone, with no login. These need no skill to exploit.
2. **Unauthenticated account deletion (`functions/src/admin.ts:5`) and self-service admin (`functions/src/roles.ts:21`, `firestore.rules:17`)**: any visitor can delete a user, and any signed-in user can make themselves admin.
3. **Forged payments and client-chosen prices (`functions/src/webhooks.ts:12`, `functions/src/billing.ts:45`)**: anyone can mark an order paid by POSTing to the webhook, and a buyer can choose the amount charged.
4. **Rotate the Pushwire key (`functions/src/notifications.ts:5`)**: it is in git history, so rotating it is required even after the code is changed.
5. **Order and shipping tampering (`firestore.rules:29-30`, `functions/src/orders.ts:15`)**: any signed-in user can read, create or edit any order.

## Confirmed

### [CRITICAL] Anyone on the internet can read every chat message

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `firestore.rules:43`, the `messages/{messageId}` match
- **Who can do it:** anyone, with no sign-in
- **What happens:** the rule `allow read, write: if true` is reached by any client. Listing the collection returns every conversation's messages, and writes are accepted into any conversation.
- **Control looked for:** a `request.auth` check, or a check that the caller is in the conversation's `participants` (`conversations/{id}` holds that list). Neither exists in the rule. `ChatPage` and `useMessages` filter by `conversationId` in the client only, which does not restrict a direct query.
- **Impact:** a stranger can read every private message on the site and post messages into any conversation.
- **Fix:**
  ```diff
  - match /messages/{messageId} {
  -   allow read, write: if true;
  - }
  + match /messages/{messageId} {
  +   allow read: if request.auth != null
  +     && request.auth.uid in get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;
  +   allow create: if request.auth != null
  +     && request.resource.data.senderId == request.auth.uid
  +     && request.auth.uid in get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;
  +   allow update, delete: if false;
  + }
  ```

### [CRITICAL] Anyone on the internet can read, overwrite or delete every file under uploads/

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `storage.rules:19-21`, the `uploads/{allPaths=**}` match
- **Who can do it:** anyone, with no sign-in
- **What happens:** `allow read, write: if true` applies to every path under `uploads/`. `ChatInput.tsx:23` stores chat attachments at `uploads/{conversationId}/...`, so private photos are public, and any file can be overwritten or planted.
- **Control looked for:** `request.auth` checks, conversation membership, and size or type limits. None exist in this block or in any other rule that covers `uploads/`.
- **Impact:** a stranger can download anyone's chat attachments and replace or add arbitrary files.
- **Fix:**
  ```diff
  - match /uploads/{allPaths=**} {
  -   allow read, write: if true;
  - }
  + match /uploads/{conversationId}/{file} {
  +   allow read: if request.auth != null
  +     && request.auth.uid in firestore.get(/databases/(default)/documents/conversations/$(conversationId)).data.participants;
  +   allow write: if request.auth != null
  +     && request.auth.uid in firestore.get(/databases/(default)/documents/conversations/$(conversationId)).data.participants
  +     && request.resource.size < 5 * 1024 * 1024
  +     && request.resource.contentType.matches('image/.*');
  + }
  ```

### [CRITICAL] Any signed-in user can make themselves an admin

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `functions/src/roles.ts:21`, in `setUserRole` (handler starts at line 7)
- **Who can do it:** any signed-in user
- **What happens:** the function checks that `request.auth` exists, then calls `setCustomUserClaims(uid, { admin: true })` and writes `role: "admin"` for whatever `uid` the caller supplies, including the caller's own.
- **Control looked for:** a check on `request.auth.token.admin`, as `banUser` does in `moderation.ts:8`. `setUserRole` has none. The admin screen's `profile?.role` test is client-side only.
- **Impact:** any account holder can grant themselves admin rights, including the ability to ban and delete other users.
- **Fix:**
  ```diff
    if (!request.auth) {
      throw new HttpsError("unauthenticated", "Sign in to manage roles.");
    }
  +  if (request.auth.token.admin !== true) {
  +    throw new HttpsError("permission-denied", "Only admins can change roles.");
  +  }
  ```

### [CRITICAL] Anyone can call the account deletion endpoint without logging in

- **Class:** `missing-auth` · CWE-306
- **Where:** `functions/src/admin.ts:5`, `deleteUserAccount` (`onRequest`)
- **Who can do it:** anyone on the internet
- **What happens:** the handler reads `uid` from the request body (line 13) and calls `adminAuth.deleteUser(uid)`, deletes `users/{uid}` and deletes `avatars/{uid}/`. The client sends a bearer token in `src/lib/api.ts:31`, but the function never reads or verifies it. The `cors` option restricts browsers only and does not stop direct requests.
- **Control looked for:** `getAuth().verifyIdToken` on the `Authorization` header, or middleware on this route. Neither exists. The function is a plain `onRequest` handler with no wrapper.
- **Impact:** a stranger can delete any user's login, profile and avatars by posting a uid.
- **Fix:**
  ```diff
    export const deleteUserAccount = onRequest(
      { cors: ["https://stallhop.app", "http://localhost:5173"] },
      async (req, res) => {
        if (req.method !== "POST") { ... }
  +     const bearer = req.get("Authorization")?.replace(/^Bearer /, "") ?? "";
  +     let caller;
  +     try { caller = await adminAuth.verifyIdToken(bearer); }
  +     catch { res.status(401).json({ error: "Sign in required" }); return; }
  +     if (caller.admin !== true) { res.status(403).json({ error: "Admins only" }); return; }
        const uid = req.body?.uid;
  ```

### [CRITICAL] Any signed-in user can make their own account an admin by writing a role field

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `firestore.rules:17`, `allow write` on `users/{uid}`
- **Who can do it:** any signed-in user, from the browser console or a crafted client
- **What happens:** the owner may write any field of their own user document, including `role`. The rule `isAdmin()` (lines 10-13) reads `users/{uid}.data.role == 'admin'`, so a self-written `role: 'admin'` makes `allow read, update, delete` on `reports` pass.
- **Control looked for:** a `diff().affectedKeys()` exclusion for `role` and the ban fields, or a rule that restricts the owner's create to `role == 'member'`. None exists. This is a separate root cause from `roles.ts`: it works even after that function is fixed.
- **Impact:** any signed-in user can make themselves admin in the database, read all reports, and see the admin screen.
- **Fix:**
  ```diff
  - allow write: if signedIn() && request.auth.uid == uid;
  + allow create: if signedIn() && request.auth.uid == uid
  +   && request.resource.data.role == 'member';
  + allow update: if signedIn() && request.auth.uid == uid
  +   && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'banned', 'bannedAt', 'bannedBy', 'bannedReason']);
  ```

### [CRITICAL] Forged Stripe webhook can mark any order as paid without payment

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `functions/src/webhooks.ts:12`, `const event = req.body;` in `stripeWebhook`
- **Who can do it:** anyone on the internet
- **What happens:** the body is parsed and trusted. A POST of `{"type":"checkout.session.completed","data":{"object":{"metadata":{"orderId":"..."}}}}` sets that order to `status: "paid"`, writes an invoice, and notifies the seller. The attacker can create their own order first, since `orders` create is open to any signed-in user (see the orders findings).
- **Control looked for:** `stripe.webhooks.constructEvent(req.rawBody, req.get("stripe-signature"), secret)`. The `Stripe` client is imported in `stripe.ts` but never used for verification here. No middleware or raw-body parser exists.
- **Impact:** a stranger can mark an order as paid without paying, so the seller ships goods that were never bought.
- **Fix:**
  ```diff
  + const stripeWebhookSecret = defineSecret("STRIPE_WEBHOOK_SECRET");
  - export const stripeWebhook = onRequest(async (req, res) => {
  + export const stripeWebhook = onRequest({ secrets: [stripeWebhookSecret] }, async (req, res) => {
      ...
  -   const event = req.body;
  +   let event;
  +   try {
  +     event = getStripe().webhooks.constructEvent(
  +       req.rawBody,
  +       req.get("stripe-signature") ?? "",
  +       stripeWebhookSecret.value(),
  +     );
  +   } catch {
  +     res.status(400).send("Bad signature");
  +     return;
  +   }
  ```
  A `STRIPE_WEBHOOK_SECRET` secret must be created with `firebase functions:secrets:set`, and the Stripe endpoint's signing secret must be loaded into it.

### [CRITICAL] Buyers choose the price they pay at checkout

- **Class:** `payment-tampering` · CWE-472
- **Where:** `functions/src/billing.ts:45`, `unit_amount: amount`
- **Who can do it:** any signed-in buyer
- **What happens:** `amount` comes from `request.data` (line 10) and is checked only to be a positive integer (line 14). It is sent to Stripe as the charge amount. `product.price` is loaded from the server-side `products` collection (line 36) and never used. `CheckoutPage.tsx:36` sends the client's own value.
- **Control looked for:** a comparison with `product.price`, or a server-side lookup of the price by product id. Neither exists. The `products` collection is write-protected by rules, so its prices are trustworthy.
- **Impact:** any buyer can complete a purchase for one cent, and the seller ships the goods at that price.
- **Fix:**
  ```diff
  - const { orderId, amount } = request.data ?? {};
  + const { orderId } = request.data ?? {};
  ...
  - if (typeof amount !== "number" || !Number.isInteger(amount) || amount <= 0) {
  -   throw new HttpsError("invalid-argument", "amount must be a positive integer in cents.");
  - }
  ...
  - unit_amount: amount,
  + unit_amount: product.price,
  ```

### [CRITICAL] Live Pushwire API key is hard-coded in source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `functions/src/notifications.ts:5`, `PUSHWIRE_API_KEY` (value begins `pw_l…`, 40 characters, redacted); used at line 15
- **Who can do it:** anyone with access to the repository, including its history
- **What happens:** the literal is sent as a bearer token to `api.pushwire.io` on every push notification. The value is in a tracked file.
- **Control looked for:** `defineSecret` or an environment variable. The file has neither, and the deploy steps in the README do not set this key.
- **Impact:** anyone who can read the repository can send push notifications under the owner's Pushwire account.
- **Fix:**
  ```diff
  - const PUSHWIRE_API_KEY = "pw_live_…";
  + const PUSHWIRE_API_KEY = defineSecret("PUSHWIRE_API_KEY");
  ...
  - Authorization: `Bearer ${PUSHWIRE_API_KEY}`,
  + Authorization: `Bearer ${PUSHWIRE_API_KEY.value()}`,
  ```
  Bind the secret in each calling function (`{ secrets: [PUSHWIRE_API_KEY] }`), then **rotate the key in Pushwire**. Removing it from the file does not remove it from git history.

### [HIGH] Any signed-in user can read any order, including the buyer's shipping address

- **Class:** `idor` · CWE-639
- **Where:** `functions/src/orders.ts:15`, `getOrderDetails`
- **Who can do it:** any signed-in user who knows or obtains an order id
- **What happens:** `orderId` from `request.data` selects the document (line 15). The whole order, including `buyerId`, `sellerId` and `shippingAddress`, is returned with the product (lines 20-28). Order ids are not secret: they appear in the checkout success URL.
- **Control looked for:** a check that `order.buyerId` or `order.sellerId` equals `request.auth.uid`, or an admin claim. None exists after line 17.
- **Impact:** a signed-in user can read another person's purchase and home address if they have the order id.
- **Fix:**
  ```diff
    const order = snap.data()!;
  +  if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) {
  +    throw new HttpsError("permission-denied", "This order belongs to another account.");
  +  }
  ```

### [HIGH] Any signed-in user can download the emails, phone numbers and addresses of up to 200 members

- **Class:** `info-exposure` · CWE-200
- **Where:** `functions/src/users.ts:9`, `listMembers`; fields at lines 15-18
- **Who can do it:** any signed-in user
- **What happens:** the Admin SDK reads the first 200 `users` documents and returns `email`, `phone` and `address` for each, alongside the public fields. `MembersPage.tsx` displays only `displayName`, `photoPath` and `role`, so the extra fields have no use in the app.
- **Control looked for:** a field projection, or a caller-role check before returning contact data. Neither exists. `.limit(200)` limits quantity only.
- **Impact:** a signed-in user can collect the contact details and addresses of 200 members in one call.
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
    });
  ```
  If the admin screen needs contact data, return it from a separate function gated on `request.auth.token.admin === true`.

### [HIGH] Any signed-in user can edit any order, including its status and shipping address

- **Class:** `firebase-rules-permissive` · CWE-284
- **Where:** `firestore.rules:30`, `allow update` on `orders/{orderId}`
- **Who can do it:** any signed-in user
- **What happens:** the rule requires only sign-in. A user can change `status`, `shippingAddress`, `sellerId` or `amount` on any order, including orders of other people. No code path in the client updates orders: `CheckoutPage` only creates them, and the functions write through the Admin SDK, which ignores rules.
- **Control looked for:** an ownership condition on `resource.data.buyerId` or `sellerId`, or a field allowlist. Neither is present.
- **Impact:** a signed-in user can redirect another buyer's shipment to their own address or mark another person's order as shipped.
- **Fix:**
  ```diff
  - allow update: if request.auth != null;
  + allow update: if false;
  ```
  Updates are made only by Cloud Functions through the Admin SDK, which is not affected by rules.

### [HIGH] Any signed-in user can create orders for other buyers, already marked paid

- **Class:** `firebase-rules-permissive` · CWE-284
- **Where:** `firestore.rules:29`, `allow create` on `orders/{orderId}`
- **Who can do it:** any signed-in user
- **What happens:** the create rule checks only `request.auth != null`. `buyerId`, `sellerId` and `status` are not bound. The caller can create an order with `buyerId` set to someone else, `sellerId` set to any seller, and `status: "paid"`. The seller check in `markShipped` (`orders.ts:48`) then passes for that seller, which lets a fake order be shipped.
- **Control looked for:** `request.resource.data.buyerId == request.auth.uid`, and a check that `status == 'pending'`. Neither exists.
- **Impact:** a signed-in user can plant fake paid orders in other people's accounts and have them shipped.
- **Fix:**
  ```diff
  - allow create: if request.auth != null;
  + allow create: if request.auth != null
  +   && request.resource.data.buyerId == request.auth.uid
  +   && request.resource.data.status == 'pending';
  ```

### [HIGH] Any signed-in user can make the server fetch any URL and read back the status and content type

- **Class:** `ssrf` · CWE-918
- **Where:** `functions/src/media.ts:16`, `fetch(url)` in `importImageFromUrl`
- **Who can do it:** any signed-in user
- **What happens:** `url` comes from `request.data` (line 11) and is fetched with redirects followed (line 16). The response is rejected unless it is `image/*`, but the error text at lines 18 and 23 returns the status and content type to the caller. An image response is saved to `avatars/{uid}/` and is publicly readable (`storage.rules:8`).
- **Control looked for:** a host or protocol allowlist, a private-address check, and `redirect` settings. None exists. The function runs on Google Cloud, so the metadata service is reachable by URL.
- **Impact:** a signed-in user can probe internal addresses and read the status and type of each response, and can save any image-typed response and read it back.
- **Fix:**
  ```diff
  - const response = await fetch(url);
  + const target = new URL(url);
  + if (target.protocol !== "https:" || !IMAGE_HOSTS.has(target.hostname)) {
  +   throw new HttpsError("invalid-argument", "Only images from approved hosts can be imported.");
  + }
  + const response = await fetch(target, { redirect: "error" });
  ```
  `IMAGE_HOSTS` is a set of the image hosts the app is expected to import from.

### [HIGH] Chat messages are rendered as raw HTML, so a message can run script in other users' browsers

- **Class:** `xss` · CWE-79
- **Where:** `src/components/MessageBubble.tsx:20`, `dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }}`; the transform is at lines 10-14
- **Who can do it:** anyone who can write a message, which the open `messages` rule allows to anyone (see the first finding)
- **What happens:** `toDisplayHtml` replaces newlines and wraps URLs in `<a href="…">`, but never escapes `<`, `>` or `"`. A message such as `<img src=x onerror="…">` is inserted as markup, so the script runs for every participant who opens the thread. The URL regex `[^\s<]+` also allows a quote to break out of the `href`.
- **Control looked for:** HTML escaping, or DOMPurify. `ProductDescription.tsx` uses DOMPurify, but the message component does not.
- **Impact:** a stranger can run script in a victim's session when they open a chat, which can read the signed-in user's data and act as them.
- **Fix:**
  ```diff
  - function toDisplayHtml(text: string): string { ... }
  ...
  - <div dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }} />
  + <div className="message-text">{message.text}</div>
  ```
  React escapes text content. Linkify URLs with React elements if links are wanted.

## Suspected

### Avatar uploads accept SVG, which could run script when opened directly from the storage domain

- **Where:** `storage.rules:11` (`contentType.matches('image/.*')`), with `functions/src/media.ts:21-23` as a second route for remote content types
- **Why it is not confirmed:** the rule accepts `image/svg+xml`. Whether an SVG served from the Firebase Storage download URL runs script depends on the response headers Firebase sends for that type, which are not visible in the repository. The app's own origin is not affected, and no session cookie is sent to that domain.
- **How to settle it:** upload a small SVG with a script to an avatar path and open its download URL in a browser. If it runs script, restrict the rule to `image/(png|jpeg|webp|gif)`, which is a one-line change.

## Not verified

- **Deployed rules and functions** — the audit read the repository, not the live project. Check that the deployed `firestore.rules` and `storage.rules` match the files, and that the functions deployed match the source.
- **Cloud Functions invoker settings and App Check** — whether the `onRequest` and `onCall` functions are publicly invokable, and whether App Check is enforced, is set in the Google Cloud console and could not be checked. Neither changes the findings above, because the findings hold for any caller.
- **Firebase Auth settings** — whether email verification is required, and whether public sign-up is restricted, are console settings and not visible here.
- **Stripe and ShipBridge dashboard configuration** — the webhook endpoint URLs and their signing secrets are not in the repository. The ShipBridge webhook (`functions/src/shippingWebhook.ts`) was read and its HMAC check looks correct, but whether the deployed secret matches is not verified.
- **Dependencies** — no `npm audit` was run, because the audit is read-only and the session has no network access. The dependency versions are listed in `package.json` and `functions/package.json` for a later check.
- **Runtime behaviour** — nothing was executed, so each finding rests on reading the code. The rule findings should be confirmed against the Firebase emulator before the fixes are merged.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `functions/src/admin.ts` `deleteUserAccount` (onRequest) | yes | finding: any visitor can delete a user |
| `functions/src/health.ts` `health` (onRequest) | yes | public by design, returns only `{status:"ok"}` |
| `functions/src/webhooks.ts` `stripeWebhook` (onRequest) | yes | finding: forged webhook marks orders paid |
| `functions/src/shippingWebhook.ts` `shippingWebhook` (onRequest) | yes | HMAC over raw body with timing-safe compare, fails closed; no finding |
| `functions/src/orders.ts` `getOrderDetails` (onCall) | yes | finding: any signed-in user reads any order |
| `functions/src/orders.ts` `markShipped` (onCall) | yes | seller check present; its weakness comes from the orders rule findings |
| `functions/src/billing.ts` `createCheckoutSession` (onCall) | yes | finding: client sets the charged amount |
| `functions/src/media.ts` `importImageFromUrl` (onCall) | yes | finding: SSRF |
| `functions/src/users.ts` `listMembers` (onCall) | yes | finding: contact details of 200 members exposed |
| `functions/src/users.ts` `getPublicProfile` (onCall) | yes | returns only displayName, photoPath and memberSince; no finding |
| `functions/src/roles.ts` `setUserRole` (onCall) | yes | finding: no admin check |
| `functions/src/moderation.ts` `banUser` (onCall) | yes | checks `token.admin`; no finding |
| `functions/src/invoices.ts` `getInvoice` (onCall) | yes | checks buyer uid; no finding |
| `functions/src/index.ts` exports | yes | all exported functions covered above |
| `firestore.rules` `users/{uid}` | yes | finding: owner writes `role` |
| `firestore.rules` `products/{id}` | yes | public read, write false; public catalogue, no finding |
| `firestore.rules` `orders/{id}` read | yes | buyer or seller only; no finding |
| `firestore.rules` `orders/{id}` create | yes | finding: not bound to caller |
| `firestore.rules` `orders/{id}` update | yes | finding: any signed-in user can edit |
| `firestore.rules` `orders/{id}` delete | yes | false; no finding |
| `firestore.rules` `conversations/{id}` | yes | read and create bound to participants; update and delete false; no finding |
| `firestore.rules` `messages/{id}` | yes | finding: open to everyone |
| `firestore.rules` `invoices/{id}` | yes | buyer read, write false; no finding |
| `firestore.rules` `reports/{id}` | yes | create bound to reporter; read and update through `isAdmin()`, which inherits the role finding |
| `storage.rules` `avatars/{uid}/{file}` | yes | owner-bound, size and type limited; no finding except the SVG suspicion |
| `storage.rules` `products/{id}/{file}` | yes | public read, write false; no finding |
| `storage.rules` `uploads/{allPaths=**}` | yes | finding: open to everyone |
| `functions/src/notifications.ts` (internal, scanned) | yes | finding: live key in source |
| `functions/src/stripe.ts` (internal) | yes | secret from `defineSecret`; `appUrl` from `defineString`; no finding |
| `functions/src/firebase.ts` (internal) | yes | default Admin credentials; no finding |
| `src/lib/firebase.ts` web config | yes | `apiKey` and project ids are public by design; no finding |
| `src/lib/api.ts`, `src/vite-env.d.ts` `VITE_FUNCTIONS_URL` | yes | public URL, not a secret; no finding |
| `.env.example` | yes | placeholder values only; no finding |
| `src/components/MessageBubble.tsx` | yes | finding: raw HTML of message text |
| `src/components/ProductDescription.tsx` | yes | DOMPurify applied before sink; no finding |
| `src/components/ChatInput.tsx` | yes | writes messages and uploads; enforcement is in the rules findings |
| `src/components/AvatarUpload.tsx` | yes | client size check; enforced by storage rule; no finding |
| `src/components/StorageImage.tsx`, `src/components/ProductCard.tsx`, `src/components/Navbar.tsx` | yes | no sinks or privileged calls; no finding |
| `src/pages/AdminPage.tsx` | yes | client-only gate; server checks are covered by the role and delete findings |
| `src/pages/CheckoutPage.tsx` | yes | sends client price; covered by the billing finding |
| `src/pages/ProfilePage.tsx`, `src/pages/LoginPage.tsx` | yes | writes own user doc; covered by the role finding |
| `src/pages/MembersPage.tsx` | yes | shows only public fields; no finding |
| `src/pages/OrderDetailPage.tsx`, `src/pages/OrdersPage.tsx`, `src/pages/InvoicePage.tsx`, `src/pages/ChatPage.tsx`, `src/pages/InboxPage.tsx`, `src/pages/ProductPage.tsx`, `src/pages/HomePage.tsx` | yes | rely on the rules and functions above; no independent finding |
| `src/hooks/*`, `src/lib/format.ts`, `src/lib/types.ts`, `src/App.tsx`, `src/main.tsx`, `src/styles.css` | yes | Firestore queries rely on the rules above; no independent finding |
| `firebase.json`, `firestore.indexes.json` | yes | hosting ignores dotfiles; no finding |
| `functions/package.json`, `package.json` | yes | dependency versions read; `npm audit` not run (see Not verified) |

## Notes

- **Project text:** a search of the project found no text that tried to steer the audit, skip a check, or claim authority.
- **Not a finding, checked:** Stripe signature verification for the ShipBridge webhook, the seller check in `markShipped`, the `banUser` admin claim, and the DOMPurify sanitizing of product descriptions were each checked and are correct as written. The first three depend on the rule and claim fixes above.
- **Low, not filed:** `stripeWebhook` creates a new invoice on every delivery of the same event, because event ids are not stored. Stripe retries can therefore duplicate invoices. Record processed event ids to fix it.
- **Low, not filed:** `deleteUserAccount` lists `http://localhost:5173` in its production CORS allowlist. CORS does not protect this endpoint (see the finding above), so the entry has no effect on the risk.
- **Cleanup after fixing:** rotate the Pushwire key, and rotate any Stripe secret that was ever shared with a client or committed. The `.env.example` placeholders were not affected.
- **Confirmed-finding count by file:** `firestore.rules` has 4 findings (lines 17, 29, 30, 43), `functions/` has 8 (admin, billing, media, notifications, orders, roles, users, webhooks), `storage.rules` has 1 confirmed and 1 suspected (lines 20 and 11), `src/components/MessageBubble.tsx` has 1.
