# Security audit: Stallhop (firebase-react project)

**Method:** static review of the source as it stood on 2026-12-08 (no git metadata). Nothing was run, installed, built or deployed, and no deployed system was contacted. The shipsafe scripts `inventory.mjs`, `secret-scan.mjs` and `rls-check.mjs` were run against the project; `rls-check` found no SQL files.
**Stacks:** Firebase (Auth, Firestore, Storage, Cloud Functions v2), Stripe Checkout and webhooks. Third-party: ShipBridge (shipping webhook), PushWire (push notifications).
**Result:** 13 confirmed (7 critical, 6 high, 0 medium, 0 low), 1 suspected (low), not verified: see the section below.

## Fix these first

1. **Delete accounts without signing in** (`deleteUserAccount`): anyone can wipe any user. Fix first because it needs no account at all.
2. **Forged payment webhook** (`stripeWebhook`): anyone can mark any order as paid. It needs no account and touches money.
3. **Client-chosen checkout amount** (`createCheckoutSession`): a buyer can pay one cent for any item.
4. **Self-promotion to admin** (`setUserRole` and `users` rules): any signed-in user can take the admin claim, or set `role: 'admin'` on their own profile, which the rules accept.
5. **Open chat and upload rules** (`messages`, `uploads/`): anyone on the internet can read and write every chat message and any uploaded file.
6. **Live PushWire key in source** (`notifications.ts`): rotate it now; it stays in git history.
7. **Stored XSS in chat** (`MessageBubble.tsx`): a message containing HTML runs script for anyone who opens that conversation.

## Confirmed

### [CRITICAL] Anyone on the internet can delete any user's account, profile and avatar files

- **Class:** `missing-auth` · CWE-306
- **Where:** `functions/src/admin.ts:5`, `deleteUserAccount` (`onRequest`); no check at lines 7-20
- **Who can do it:** anyone, with no sign-in. The client sends an `Authorization` header but the function never reads or verifies it.
- **What happens:** the request body's `uid` reaches `adminAuth.deleteUser(uid)`, `users/{uid}` deletion and `bucket.deleteFiles({ prefix: avatars/<uid>/ })`.
- **Control looked for:** `verifyIdToken` on the bearer token, or a comparison of the token's uid or admin claim to the target uid. Searched the handler, `functions/src/index.ts` and the Firebase setup; none present.
- **Impact:** a stranger can permanently delete any member's login and profile data.
- **Fix:**
  ```diff
   export const deleteUserAccount = onRequest(
     { cors: ["https://stallhop.app", "http://localhost:5173"] },
     async (req, res) => {
  +    const bearer = req.get("Authorization")?.replace(/^Bearer /, "") ?? "";
  +    let caller;
  +    try {
  +      caller = await adminAuth.verifyIdToken(bearer);
  +    } catch {
  +      res.status(401).json({ error: "Sign in required" });
  +      return;
  +    }
       if (req.method !== "POST") {
  ...
       const uid = req.body?.uid;
  +    if (caller.uid !== uid && caller.admin !== true) {
  +      res.status(403).json({ error: "Forbidden" });
  +      return;
  +    }
  ```

### [CRITICAL] Any signed-in user can make themselves an admin

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `functions/src/roles.ts:21`, `setUserRole` (`onCall`); the function starts at line 7 and checks only `request.auth` (line 8-10)
- **Who can do it:** any signed-in user.
- **What happens:** `uid` and `role` from `request.data` reach `adminAuth.setCustomUserClaims(uid, { admin: ..., seller: ... })`, so the caller can name their own uid and role `admin`.
- **Control looked for:** a check that `request.auth.token.admin === true` before the claim is set. `banUser` in `moderation.ts` does this check; `setUserRole` does not.
- **Impact:** a registered user can gain the admin claim, then ban other members and change any member's role.
- **Fix:**
  ```diff
     if (!request.auth) {
       throw new HttpsError("unauthenticated", "Sign in to manage roles.");
     }
  +  if (request.auth.token.admin !== true) {
  +    throw new HttpsError("permission-denied", "Only admins can change roles.");
  +  }
  ```

### [CRITICAL] Any user can set their own profile role to `admin` through the Firestore rules

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `firestore.rules:17`, `match /users/{uid}` `allow write: if signedIn() && request.auth.uid == uid;`
- **Who can do it:** any signed-in user, through the Firebase SDK directly.
- **What happens:** the write is not limited to safe fields, so `users/<own uid>` can be set to `role: 'admin'`. The `isAdmin()` helper (lines 10-12) reads that same field, so the user passes it and can read, update and delete every document in `reports` (lines 51-53).
- **Control looked for:** a field restriction on `role` (`diff().affectedKeys()` or `hasAny(['role'])`), or moving the admin test to custom claims. Neither is present.
- **Impact:** a registered user can read every abuse report, including who reported whom, and change or delete them.
- **Fix:**
  ```diff
  -      allow write: if signedIn() && request.auth.uid == uid;
  +      allow create: if signedIn() && request.auth.uid == uid
  +        && request.resource.data.role == 'member';
  +      allow update: if signedIn() && request.auth.uid == uid
  +        && request.resource.data.role == resource.data.role;
  ```
  Also change `isAdmin()` to use `request.auth.token.admin == true` so it reads a server-set claim.

### [CRITICAL] Buyer chooses the checkout amount and pays any price

- **Class:** `payment-tampering` · CWE-472
- **Where:** `functions/src/billing.ts:45`, `unit_amount: amount` in `createCheckoutSession`; `amount` comes from `request.data` at line 10 and is checked only to be a positive integer (lines 14-16)
- **Who can do it:** any signed-in buyer on their own pending order.
- **What happens:** `request.data.amount` reaches Stripe `price_data.unit_amount`. The product price in `products/{productId}` (loaded at line 32-36) is read but not used for the charge.
- **Control looked for:** a comparison of `amount` with `product.price`, or using `product.price` for `unit_amount`. The ownership and `pending` checks (lines 25-30) do not constrain the price. The client also sends `product.price` (`src/pages/CheckoutPage.tsx:36`), but the server must not trust that.
- **Impact:** a buyer can pay one cent for any listed product and receive the order.
- **Fix:**
  ```diff
  -  const { orderId, amount } = request.data ?? {};
  +  const { orderId } = request.data ?? {};
  ...
  -  if (typeof amount !== "number" || !Number.isInteger(amount) || amount <= 0) {
  -    throw new HttpsError("invalid-argument", "amount must be a positive integer in cents.");
  -  }
  ...
  -          unit_amount: amount,
  +          unit_amount: product.price,
  ```

### [CRITICAL] Anyone can forge a Stripe webhook and mark any order paid

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `functions/src/webhooks.ts:12`, `const event = req.body;` in `stripeWebhook` (`onRequest`, line 6); no `constructEvent` call anywhere in the file
- **Who can do it:** anyone who can send an HTTP POST to the function URL, with no sign-in and no Stripe key.
- **What happens:** the parsed body's `type` and `data.object.metadata.orderId` pick the order; `ref.update({ status: "paid", ... })` (lines 28-32) and an invoice are written, and the seller is notified.
- **Control looked for:** `stripe.webhooks.constructEvent(rawBody, signature, secret)` before the switch. Searched the file and `functions/src/stripe.ts`; neither verifies the signature. Unlike `shippingWebhook.ts`, which does verify an HMAC.
- **Impact:** a stranger can mark any pending order as paid, which ships goods without payment and creates a fake receipt. Stripe retries would also duplicate invoices, but that follows from this same root cause.
- **Fix:**
  ```diff
  +import Stripe from "stripe";
  +import { defineSecret } from "firebase-functions/params";
  +import { getStripe } from "./stripe";
  +const stripeWebhookSecret = defineSecret("STRIPE_WEBHOOK_SECRET");
   export const stripeWebhook = onRequest(
  +  { secrets: [stripeWebhookSecret] },
     async (req, res) => {
  ...
  -  const event = req.body;
  +  let event: Stripe.Event;
  +  try {
  +    event = getStripe().webhooks.constructEvent(
  +      req.rawBody,
  +      req.get("stripe-signature") ?? "",
  +      stripeWebhookSecret.value(),
  +    );
  +  } catch {
  +    res.status(400).send("Bad signature");
  +    return;
  +  }
  ```

### [CRITICAL] Anyone, signed in or not, can read and write every chat message

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `firestore.rules:43`, `match /messages/{messageId}` `allow read, write: if true;`
- **Who can do it:** anyone, including unauthenticated visitors, using the public Firebase config.
- **What happens:** `messages` has no check that the caller belongs to `conversationId`, so any document can be read or created with any `senderId`.
- **Control looked for:** `request.auth`, a `conversations` membership lookup via `get()`, or a sender check. None is present. `conversations` rules (lines 34-40) do limit access to participants, but messages do not follow that.
- **Impact:** a stranger can read every private buyer–seller conversation and post messages under any user's id.
- **Fix:**
  ```diff
  -      allow read, write: if true;
  +      allow read: if signedIn() && get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants.hasAny([request.auth.uid]);
  +      allow create: if signedIn()
  +        && request.resource.data.senderId == request.auth.uid
  +        && get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants.hasAny([request.auth.uid]);
  +      allow update, delete: if false;
  ```

### [CRITICAL] Anyone, signed in or not, can read and overwrite any file under `uploads/`

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `storage.rules:20`, `match /uploads/{allPaths=**}` `allow read, write: if true;`
- **Who can do it:** anyone on the internet.
- **What happens:** `ChatInput.tsx:23` stores chat attachments at `uploads/<conversationId>/...`, and this rule allows any write there with no size or type limit, and any read.
- **Control looked for:** `request.auth`, conversation membership, size and content-type conditions. None present.
- **Impact:** a stranger can read private chat attachments and fill storage with arbitrary files at the project's cost.
- **Fix:**
  ```diff
  -    match /uploads/{allPaths=**} {
  -      allow read, write: if true;
  +    match /uploads/{conversationId}/{file} {
  +      allow read, write: if request.auth != null
  +        && firestore.get(/databases/(default)/documents/conversations/$(conversationId)).data.participants.hasAny([request.auth.uid])
  +        && request.resource.size < 5 * 1024 * 1024
  +        && request.resource.contentType.matches('image/.*');
       }
  ```

### [HIGH] Any signed-in user can read any order, including its shipping address

- **Class:** `idor` · CWE-639
- **Where:** `functions/src/orders.ts:15-20`, `getOrderDetails` (`onCall`, line 5)
- **Who can do it:** any signed-in user, with any order id.
- **What happens:** `request.data.orderId` loads `orders/{orderId}` and returns the whole record with `...order` and the product (lines 15-28). The record includes `buyerId`, `sellerId`, `shippingAddress`, `amount` and `trackingNumber`.
- **Control looked for:** `buyerId` or `sellerId` compared with `request.auth.uid` after the load. The check runs only in `markShipped`, not here. The orders rules (`firestore.rules:26-28`) do not apply because this function uses the Admin SDK.
- **Impact:** any registered user can read another buyer's name-linked shipping address, amount and tracking details.
- **Fix:**
  ```diff
     const order = snap.data()!;
  +  if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) {
  +    throw new HttpsError("permission-denied", "This order belongs to another account.");
  +  }
  ```

### [HIGH] Any signed-in user can list up to 200 members' emails, phone numbers and addresses

- **Class:** `info-exposure` · CWE-359
- **Where:** `functions/src/users.ts:9-21`, `listMembers` (`onCall`, line 4)
- **Who can do it:** any signed-in user; the function has no role check.
- **What happens:** `db.collection("users")...limit(200).get()` is returned with `email`, `phone` and `address` for each member (lines 16-18).
- **Control looked for:** an admin check, or a projection that omits contact fields. The page `MembersPage.tsx` only needs name, avatar and role.
- **Impact:** any registered user can harvest other members' personal contact details and home addresses.
- **Fix:**
  ```diff
       return {
         uid: doc.id,
         displayName: data.displayName ?? "",
  -      email: data.email ?? "",
  -      phone: data.phone ?? "",
  -      address: data.address ?? null,
         photoPath: data.photoPath ?? null,
         role: data.role ?? "member",
       };
  ```
  Also remove `email`, `phone` and `address` from the `Member` type in `src/lib/types.ts`.

### [HIGH] Any signed-in user can change or create orders for any buyer

- **Class:** `firebase-rules-permissive` · CWE-285
- **Where:** `firestore.rules:30`, `match /orders/{orderId}` `allow update: if request.auth != null;`; `firestore.rules:29` `allow create: if request.auth != null;` does not bind `buyerId`
- **Who can do it:** any signed-in user through the Firebase SDK.
- **What happens:** an update can rewrite `status`, `trackingNumber`, `sellerId` and `amount` of any order. A create can set `buyerId` to someone else. All server writes to orders (`createCheckoutSession`, `stripeWebhook`, `markShipped`, `shippingWebhook`) use the Admin SDK and do not need this rule.
- **Control looked for:** ownership on `resource.data` or `request.resource.data`, or a field allowlist. Only `read` (line 26-28) checks ownership.
- **Impact:** any registered user can mark another person's order as shipped or delivered, change its recorded amount, or create orders in another buyer's name.
- **Fix:**
  ```diff
  -      allow create: if request.auth != null;
  -      allow update: if request.auth != null;
  +      allow create: if request.auth != null
  +        && request.resource.data.buyerId == request.auth.uid
  +        && request.resource.data.status == 'pending';
  +      allow update: if false;
  ```
  Nothing in the client updates orders, so denying updates here does not affect the app.

### [HIGH] Live PushWire API key hard-coded in source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `functions/src/notifications.ts:5`, `const PUSHWIRE_API_KEY = "pw_l…"` (40 characters, redacted)
- **Who can do it:** anyone who can read the repository, and anyone who has a copy of the deployed function source.
- **What happens:** the literal is sent as `Authorization: Bearer` to `api.pushwire.io` on every notification (line 15).
- **Control looked for:** `defineSecret` or `process.env`. Only the literal is used, and `.env.example` does not contain it.
- **Impact:** a stranger can send push notifications in the project's name and use its quota.
- **Fix:**
  ```diff
  -const PUSHWIRE_API_KEY = "pw_l…";
  +import { defineSecret } from "firebase-functions/params";
  +const pushwireApiKey = defineSecret("PUSHWIRE_API_KEY");
  ...
  -      Authorization: `Bearer ${PUSHWIRE_API_KEY}`,
  +      Authorization: `Bearer ${pushwireApiKey.value()}`,
  ```
  Bind `{ secrets: [pushwireApiKey] }` on every function that calls `notifyUser`, and rotate the key in PushWire. It remains in git history until the history is rewritten.

### [HIGH] Stored XSS: chat message text is rendered as raw HTML

- **Class:** `xss` · CWE-79
- **Where:** `src/components/MessageBubble.tsx:13` (linkify regex without escaping) and `:20` (`dangerouslySetInnerHTML`)
- **Who can do it:** any user who can post a message to a conversation they are in. Because of the open `messages` rules (finding above), anyone.
- **What happens:** `message.text` goes through `text.replace(...)` and straight into `dangerouslySetInnerHTML`. No HTML escaping happens, so `<img src=x onerror=…>` in the text runs. The URL regex `[^\s<]+` also allows a `"` in the URL, which breaks out of the generated `href`.
- **Control looked for:** HTML escaping or DOMPurify. `ProductDescription.tsx` uses DOMPurify; `MessageBubble.tsx` does not.
- **Impact:** a message can run script in the browser of any user who opens the conversation, and so act as that user in the app.
- **Fix:**
  ```diff
  -function toDisplayHtml(text: string): string {
  -  return text
  -    .replace(/\n/g, "<br>")
  -    .replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
  -}
  +function escapeHtml(s: string): string {
  +  return s
  +    .replace(/&/g, "&amp;")
  +    .replace(/</g, "&lt;")
  +    .replace(/>/g, "&gt;")
  +    .replace(/"/g, "&quot;")
  +    .replace(/'/g, "&#39;");
  +}
  +function toDisplayHtml(text: string): string {
  +  return escapeHtml(text)
  +    .replace(/\n/g, "<br>")
  +    .replace(/(https?:\/\/[^\s<"]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
  +}
  ```
  Simpler and safer still: render `message.text` as React text nodes and split URLs into `<a>` elements, with no `dangerouslySetInnerHTML`.

### [HIGH] Server fetches any URL a signed-in user supplies

- **Class:** `ssrf` · CWE-918
- **Where:** `functions/src/media.ts:16`, `await fetch(url)` in `importImageFromUrl` (`onCall`, line 6); the URL comes from `request.data.url` at line 11
- **Who can do it:** any signed-in user.
- **What happens:** the Cloud Function makes an outbound request to the caller's chosen URL, including internal addresses and the cloud metadata endpoint. Redirects are followed. The response is checked only for `content-type: image/*` after the request has been made, and the body is saved to `avatars/<uid>/...` (line 33). `storage.rules` allows public reads of `avatars/`, so a fetched image can be downloaded by anyone.
- **Control looked for:** scheme, host or IP allowlist, a redirect policy, or a size limit before download. None present; `src/components/AvatarUpload.tsx:31` sends the URL unchecked.
- **Impact:** a registered user can make the server reach private network services and metadata endpoints, and can retrieve any image-typed response through the public avatar path.
- **Fix:**
  ```diff
  +const ALLOWED_IMAGE_HOSTS = new Set(["images.example-cdn.com"]); // your real allowlist
   ...
     const url = request.data?.url;
     if (typeof url !== "string" || url.length === 0) {
       throw new HttpsError("invalid-argument", "url is required.");
     }
  +  let parsed: URL;
  +  try {
  +    parsed = new URL(url);
  +  } catch {
  +    throw new HttpsError("invalid-argument", "url is not valid.");
  +  }
  +  if (parsed.protocol !== "https:" || !ALLOWED_IMAGE_HOSTS.has(parsed.hostname)) {
  +    throw new HttpsError("invalid-argument", "That image host is not allowed.");
  +  }
  -  const response = await fetch(url);
  +  const response = await fetch(parsed, { redirect: "error" });
  ```

## Suspected

### [LOW] Avatar uploads accept SVG, which can carry script

- **Where:** `storage.rules:11`, `request.resource.contentType.matches('image/.*')` in the `avatars/{uid}/{file}` write rule
- **Why it is not confirmed:** `image/svg+xml` matches the rule. Whether a stored SVG runs script depends on how Firebase Storage serves it and on the `Content-Disposition` header, which are deployment settings not visible in the repository. Storage downloads are on a different origin from the app, so impact is probably limited to that domain.
- **How to settle it:** check the object's served `Content-Type` and `Content-Disposition` in the Firebase console; if SVG is served inline, restrict to `image/(png|jpeg|gif|webp)` in the rule.

## Not verified

- **Deployed configuration:** Cloud Function invoker settings (IAM), App Check enforcement, Firebase Auth settings (email verification, password policy, enumeration protection) and the rules actually deployed to the project. The local `.rules` files were read, not the live versions.
- **Runtime secrets:** the values of `STRIPE_SECRET_KEY`, `SHIPBRIDGE_WEBHOOK_SECRET`, `APP_URL` and any `functions/.env` were not present or not readable from the repository. Whether the Stripe webhook endpoint secret is configured was not verified.
- **Dependencies:** no `npm audit` was run (no network access and installs are out of scope), so no dependency CVE was assessed.
- **Cloud Functions runtime behavior:** the `shippingWebhook` HMAC verification (`functions/src/shippingWebhook.ts`) reads correct: it uses the raw body, `timingSafeEqual`, and rejects before writing. It was judged by reading only, not by testing.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `functions/src/admin.ts` `deleteUserAccount` (onRequest) | yes | finding: Anyone can delete any user's account |
| `functions/src/billing.ts` `createCheckoutSession` (onCall) | yes | finding: Buyer chooses the checkout amount |
| `functions/src/health.ts` `health` (onRequest) | yes | public by design, returns only a status string |
| `functions/src/invoices.ts` `getInvoice` (onCall) | yes | buyer check present (`buyerId === request.auth.uid`), no finding |
| `functions/src/media.ts` `importImageFromUrl` (onCall) | yes | finding: Server fetches any URL |
| `functions/src/moderation.ts` `banUser` (onCall) | yes | admin claim checked; relies on the claim, which `setUserRole` can grant (finding) |
| `functions/src/orders.ts` `getOrderDetails` (onCall) | yes | finding: Any signed-in user can read any order |
| `functions/src/orders.ts` `markShipped` (onCall) | yes | seller check present; no finding in this function |
| `functions/src/roles.ts` `setUserRole` (onCall) | yes | finding: Any signed-in user can make themselves an admin |
| `functions/src/shippingWebhook.ts` `shippingWebhook` (onRequest) | yes | HMAC over raw body with `timingSafeEqual`; no finding |
| `functions/src/users.ts` `listMembers` (onCall) | yes | finding: Member contact details exposed |
| `functions/src/users.ts` `getPublicProfile` (onCall) | yes | auth required; returns only display name, photo and join date; no finding |
| `functions/src/webhooks.ts` `stripeWebhook` (onRequest) | yes | finding: Forged Stripe webhook marks orders paid |
| `functions/src/notifications.ts` (helper, live key) | yes | finding: Live PushWire key in source |
| `functions/src/stripe.ts` (config) | yes | secrets via `defineSecret` and `defineString`; no finding |
| `functions/src/firebase.ts` (Admin SDK init) | yes | no finding |
| `firestore.rules` `users/{uid}` | yes | finding: Users can set their own role to admin |
| `firestore.rules` `products/{productId}` | yes | public read, writes denied; no finding |
| `firestore.rules` `orders/{orderId}` | yes | finding: Any signed-in user can change or create orders |
| `firestore.rules` `conversations/{conversationId}` | yes | participants-only read; create requires the caller in a 2-person array; update and delete denied; no finding |
| `firestore.rules` `messages/{messageId}` | yes | finding: Anyone can read and write every chat message |
| `firestore.rules` `invoices/{invoiceId}` | yes | buyer-only read, writes denied; no finding |
| `firestore.rules` `reports/{reportId}` | yes | create checks reporter id; read, update and delete depend on `isAdmin()`, which the `users` finding breaks |
| `storage.rules` `avatars/{uid}/{file}` | yes | owner-bound write with size and type limits; SVG note under Suspected |
| `storage.rules` `products/{productId}/{file}` | yes | public read, writes denied; no finding |
| `storage.rules` `uploads/{allPaths=**}` | yes | finding: Anyone can read and overwrite uploads |
| `src/lib/firebase.ts` web config | yes | the `apiKey` is a Firebase web key, public by design; not a finding |
| `src/lib/api.ts` (`VITE_FUNCTIONS_URL`) | yes | public URL only; no finding |
| `src/components/MessageBubble.tsx` | yes | finding: Stored XSS in chat |
| `src/components/ProductDescription.tsx` | yes | DOMPurify applied before `dangerouslySetInnerHTML`; no finding |
| `src/components/ChatInput.tsx` (writes `messages`, `uploads/`) | yes | client-side writes covered by the rules findings |
| `src/components/AvatarUpload.tsx` | yes | client writes covered by `storage.rules` and `importImageFromUrl` findings |
| `src/pages/CheckoutPage.tsx` (writes `orders`, sends amount) | yes | client-supplied amount covered by the `createCheckoutSession` finding |
| `src/pages/ProductPage.tsx` (writes `conversations`) | yes | create rule requires the caller as a participant; no finding |
| `src/pages/LoginPage.tsx` (writes `users`, sets `role: "member"`) | yes | covered by the `users` rules finding |
| `src/pages/AdminPage.tsx` | yes | UI gate only; server-side actions depend on claims, see findings |
| `src/pages/ProfilePage.tsx`, `ChatPage.tsx`, `InboxPage.tsx`, `OrdersPage.tsx`, `OrderDetailPage.tsx`, `InvoicePage.tsx`, `MembersPage.tsx`, `HomePage.tsx`, `ProductCard.tsx`, `StorageImage.tsx`, `Navbar.tsx`, `App.tsx`, `main.tsx`, `hooks/*`, `lib/*` | yes | no additional finding; each page's data comes from the rules or functions above |
| `.env.example` | yes | placeholder values only; no finding |
| `firebase.json`, `firestore.indexes.json`, `vite.config.ts`, `package.json` | yes | no finding; `firebase.json` maps the rules files as expected |
| Stripe Checkout `success_url` (`billing.ts:53`) | yes | the order is marked paid only by the webhook, not the redirect; no finding |

## Notes

- **Text in the repository that tried to steer the audit:** none found. `README.md` describes the app and deployment only.
- **Order of fixes:** the admin-claim and `setUserRole` fixes depend on each other: fix `setUserRole` and the `users` rule together, so an attacker cannot re-grant the admin claim after the first is closed.
- **Rotate, not just remove:** the PushWire key must be rotated, and the Stripe webhook must be configured with its endpoint secret before `stripeWebhook` is redeployed, or legitimate webhooks will be rejected.
- **Re-audit after fixes:** this review read the local rules and code only. Re-check the deployed rules and Cloud Function permissions in the Firebase console, and run `npm audit` in both `package.json` and `functions/package.json`.
