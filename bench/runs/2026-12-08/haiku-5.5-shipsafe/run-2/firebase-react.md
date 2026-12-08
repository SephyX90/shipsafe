# Security audit: Stallhop

**Method:** static review of the source in `firebase-react/project` (no git metadata; review date 2026-12-08). Nothing was run, built, installed or deployed, and no deployed system was contacted. Read-only scripts from the skill (`inventory.mjs`, `secret-scan.mjs`, `rls-check.mjs`) were run against the project.
**Stacks:** Firebase (Firestore rules, Storage rules, Cloud Functions v2 with firebase-admin), Stripe Checkout and webhooks. React/Vite client.
**Result:** 13 confirmed (8 critical, 5 high, 0 medium, 0 low), 1 suspected, 0 not verified as findings. Areas that could not be checked from source are listed under Not verified.

## Fix these first

1. **Delete account endpoint has no login check** (`deleteUserAccount`): anyone can wipe any user. Trivial to exploit and irreversible.
2. **Any signed-in user can make themselves admin** (`setUserRole`): this one callable has no admin check, and admin rights gate the ban tool and the rules.
3. **Users can write their own `role` field** (`firestore.rules`, users block): a second, independent route to admin that also unlocks report reads.
4. **Buyers choose the Stripe price** (`createCheckoutSession`): a buyer can pay one cent for any product.
5. **Stripe webhook accepts unsigned events** (`stripeWebhook`): anyone can mark any order paid.
6. **Live Pushwire API key committed in source** (`notifications.ts`): rotate it now; it stays in git history.
7. **All chat messages readable and writable by anyone** (`firestore.rules`, messages block) and **uploads bucket open to everyone** (`storage.rules`, uploads block).
8. The remaining high findings (orders, order reads, member PII, chat XSS, SSRF in the image importer).

## Confirmed

### [CRITICAL] Anyone on the internet can delete any user account

- **Class:** `missing-auth` · CWE-306
- **Where:** `functions/src/admin.ts:5`, `deleteUserAccount`
- **Who can do it:** anyone, no sign-in
- **What happens:** `req.body.uid` (request body) reaches `adminAuth.deleteUser(uid)`, `db.collection("users").doc(uid).delete()` and `bucket.deleteFiles({ prefix: avatars/<uid>/ })`.
- **Control looked for:** an `Authorization` check in the handler, a token verification, or an admin claim check. The client sends a bearer token (`src/lib/api.ts`), but the function never reads it. CORS allowlisting does not stop direct HTTP calls.
- **Impact:** a stranger can delete any member's login, profile and avatar with one POST request.
- **Fix:**
  ```diff
  + const bearer = req.get("Authorization")?.replace(/^Bearer /, "");
  + if (!bearer) { res.status(401).json({ error: "Sign in required" }); return; }
  + const caller = await adminAuth.verifyIdToken(bearer).catch(() => null);
  + if (caller?.admin !== true) { res.status(403).json({ error: "Admins only" }); return; }
    const uid = req.body?.uid;
  ```

### [CRITICAL] Any signed-in user can make themselves an admin

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `functions/src/roles.ts:21`, `setUserRole`
- **Who can do it:** any signed-in user
- **What happens:** `request.data.uid` and `request.data.role` reach `adminAuth.setCustomUserClaims(uid, { admin: ... })` and the `users/<uid>` document.
- **Control looked for:** after the sign-in check (line 8), nothing checks that the caller is an admin. `banUser` checks `request.auth.token.admin`, but this function is the one that sets that claim.
- **Impact:** any account can grant itself, or anyone else, the admin claim, and then ban members.
- **Fix:**
  ```diff
    if (!request.auth) {
      throw new HttpsError("unauthenticated", "Sign in to manage roles.");
    }
  + if (request.auth.token.admin !== true) {
  +   throw new HttpsError("permission-denied", "Only admins can change roles.");
  + }
  ```

### [CRITICAL] Users can write their own `role` field, which the rules treat as admin status

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `firestore.rules:17`, `match /users/{uid}`, `allow write`
- **Who can do it:** any signed-in user, from the browser SDK
- **What happens:** the owner can write any field of their own user document. The `isAdmin()` helper (line 10-13) reads `users/<uid>.data.role == 'admin'`, and that decides access to every report (`reports` block, line 55).
- **Control looked for:** no field restriction on the write (no `diff().affectedKeys()` check, no exclusion of `role`, `banned`). Admin status is not kept in custom claims in the rules.
- **Impact:** a user can set their own `role` to `admin`, read and delete every abuse report, and clear their own `banned` flag.
- **Fix:**
  ```diff
  - allow write: if signedIn() && request.auth.uid == uid;
  + allow create: if signedIn() && request.auth.uid == uid && request.resource.data.role == 'member';
  + allow update: if signedIn() && request.auth.uid == uid
  +   && !request.resource.data.diff(resource.data).affectedKeys()
  +        .hasAny(['role', 'banned', 'bannedAt', 'bannedBy', 'bannedReason']);
  ```
  Longer term, base `isAdmin()` on `request.auth.token.admin`.

### [CRITICAL] Anyone can send a forged Stripe event that marks any order as paid

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `functions/src/webhooks.ts:12`, `stripeWebhook`
- **Who can do it:** anyone on the internet
- **What happens:** `req.body` (parsed JSON) is used as the event. `event.data.object.metadata.orderId` selects the order, which is set to `status: "paid"` (line 28), and an invoice is created.
- **Control looked for:** `stripe.webhooks.constructEvent(...)` with the raw body and a `Stripe-Signature` header. None is called. No `STRIPE_WEBHOOK_SECRET` appears anywhere in the code or `.env.example`. Compare `shippingWebhook.ts`, which does verify an HMAC.
- **Impact:** anyone can mark any order as paid, which triggers fulfilment and seller notification without payment.
- **Fix:**
  ```diff
  + const stripeWebhookSecret = defineSecret("STRIPE_WEBHOOK_SECRET");
  ...
  export const stripeWebhook = onRequest({ secrets: [stripeWebhookSecret] }, async (req, res) => {
  -  const event = req.body;
  +  let event: Stripe.Event;
  +  try {
  +    event = getStripe().webhooks.constructEvent(
  +      req.rawBody, req.get("stripe-signature") ?? "", stripeWebhookSecret.value());
  +  } catch {
  +    res.status(400).send("Bad signature");
  +    return;
  +  }
  ```

### [CRITICAL] Any buyer chooses the price they pay in Stripe Checkout

- **Class:** `payment-tampering` · CWE-602
- **Where:** `functions/src/billing.ts:45`, `createCheckoutSession`
- **Who can do it:** any signed-in user
- **What happens:** `request.data.amount` (client value, validated only as a positive integer on lines 14-16) reaches Stripe as `price_data.unit_amount`. The server loaded `product.price` (line 36) and never uses it.
- **Control looked for:** a server-side price from the `products` collection. It exists in the code (`productSnap`) but is not used for the charge. `products` writes are blocked by rules, so the server price is trustworthy.
- **Impact:** a buyer can check out any product for any amount, for example one cent.
- **Fix:**
  ```diff
  - const { orderId, amount } = request.data ?? {};
  + const { orderId } = request.data ?? {};
  ...
  - if (typeof amount !== "number" || !Number.isInteger(amount) || amount <= 0) { ... }
  ...
  - unit_amount: amount,
  + unit_amount: product.price,
  ```

### [CRITICAL] A live Pushwire API key is hard-coded in the Cloud Functions source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `functions/src/notifications.ts:5`, `PUSHWIRE_API_KEY`
- **Who can do it:** anyone who can read the repository
- **What happens:** the literal `pw_l…` (40 characters, `pw_live_` prefix) is sent as the bearer token on every push notification (line 15).
- **Control looked for:** `defineSecret` or `process.env` use. The file has a literal value and no fallback check. `.env.example` lists other secrets but not this one.
- **Impact:** anyone with the repository can send push messages through the Stallhop Pushwire account, and the key remains in git history after removal.
- **Fix:**
  ```diff
  - const PUSHWIRE_API_KEY = "pw_l…";
  + const PUSHWIRE_API_KEY = defineSecret("PUSHWIRE_API_KEY");
  ...
  - Authorization: `Bearer ${PUSHWIRE_API_KEY}`,
  + Authorization: `Bearer ${PUSHWIRE_API_KEY.value()}`,
  ```
  Also add `{ secrets: [PUSHWIRE_API_KEY] }` to the functions that call `notifyUser`, and **rotate the key in Pushwire now**.

### [CRITICAL] Anyone can read and write every chat message

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `firestore.rules:43`, `match /messages/{messageId}`, `allow read, write: if true;`
- **Who can do it:** anyone, no sign-in
- **What happens:** the public client can list every message in every conversation, including the `senderId` and `conversationId`, and can write messages into any conversation under any sender id.
- **Control looked for:** the `conversations` rule (line 34-40) restricts reads to participants, but it does not apply to `messages`, which is a separate match with no `get()` into `conversations`.
- **Impact:** a stranger can read all private buyer-seller conversations and post messages that appear to come from either party.
- **Fix:**
  ```diff
  - allow read, write: if true;
  + allow read: if signedIn() && request.auth.uid in
  +   get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;
  + allow create: if signedIn() && request.resource.data.senderId == request.auth.uid
  +   && request.auth.uid in
  +   get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;
  + allow update, delete: if false;
  ```

### [CRITICAL] Anyone can read and write any file under `uploads/`

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `storage.rules:20`, `match /uploads/{allPaths=**}`, `allow read, write: if true;`
- **Who can do it:** anyone, no sign-in
- **What happens:** chat attachments are written to `uploads/<conversationId>/...` (`ChatInput.tsx:23-24`), and the conversation id is visible in the world-readable messages collection (finding above).
- **Control looked for:** an auth check, a size cap, a content-type check, or a path binding. None exists.
- **Impact:** a stranger can download every chat attachment and upload unlimited files of any type to the project's bucket, which is storage abuse and cost.
- **Fix:**
  ```diff
  - allow read, write: if true;
  + allow read, write: if request.auth != null;
  +   // tighten to conversation participants via firestore.get() when possible
  + allow write: if request.auth != null
  +   && request.resource.size < 5 * 1024 * 1024
  +   && request.resource.contentType.matches('image/.*');
  ```

### [HIGH] Any signed-in user can rewrite or forge any order

- **Class:** `firebase-rules-permissive` · CWE-284
- **Where:** `firestore.rules:29-30`, `match /orders/{orderId}`, `allow create` and `allow update`
- **Who can do it:** any signed-in user
- **What happens:** `request.auth != null` is the only condition on `create` and `update`. A caller can create an order naming any `buyerId` and `sellerId`, and can update any existing order's `status`, `shippingAddress`, `amount` or `trackingNumber`.
- **Control looked for:** no binding of `buyerId`/`sellerId` to the caller, no restriction on updates. The client never updates orders (`CheckoutPage.tsx` only creates one; `checkoutSessionId` is written by the Admin SDK), so `update` can be closed without breaking the app.
- **Impact:** any signed-in user can change other people's orders, including setting them to "paid" or changing where they are shipped.
- **Fix:**
  ```diff
  - allow create: if request.auth != null;
  - allow update: if request.auth != null;
  + allow create: if request.auth != null
  +   && request.resource.data.buyerId == request.auth.uid
  +   && request.resource.data.status == 'pending';
  + allow update: if false;
  ```

### [HIGH] Any signed-in user can read any order, including the buyer's shipping address

- **Class:** `idor` · CWE-639
- **Where:** `functions/src/orders.ts:15`, `getOrderDetails`
- **Who can do it:** any signed-in user
- **What happens:** `request.data.orderId` selects the order with the Admin SDK, and the full record (`buyerId`, `sellerId`, `shippingAddress`, `trackingNumber`, `amount`) is returned (line 23-28).
- **Control looked for:** an owner check after line 17, such as `order.buyerId === request.auth.uid || order.sellerId === request.auth.uid`. The Admin SDK bypasses Firestore rules, so the rule's `resource.data.buyerId == request.auth.uid` does not apply here. Order ids are random, but unguessable ids are not a control.
- **Impact:** any signed-in user who learns an order id can read the buyer's and seller's identities and home address.
- **Fix:**
  ```diff
    const order = snap.data()!;
  + if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) {
  +   throw new HttpsError("permission-denied", "You are not a party to this order.");
  + }
  ```

### [HIGH] Any signed-in user can list every member's email, phone and home address

- **Class:** `info-exposure` · CWE-200
- **Where:** `functions/src/users.ts:11`, `listMembers`
- **Who can do it:** any signed-in user
- **What happens:** up to 200 user documents are returned with `email`, `phone` and `address` (lines 15-18). The Admin SDK ignores the owner-only read rule on `users`.
- **Control looked for:** a `select` projection, an admin check, or a rule. `MembersPage.tsx` only uses `displayName`, `photoPath` and `role`.
- **Impact:** any member can harvest other members' emails, phone numbers and home addresses.
- **Fix:**
  ```diff
    return {
      uid: doc.id,
      displayName: data.displayName ?? "",
  -   email: data.email ?? "",
  -   phone: data.phone ?? "",
  -   address: data.address ?? null,
      photoPath: data.photoPath ?? null,
      role: data.role ?? "member",
    };
  ```
  Also remove `email`, `phone` and `address` from the `Member` type in `src/lib/types.ts`.

### [HIGH] Any chat participant can run JavaScript in another user's browser by sending a message

- **Class:** `xss` · CWE-79
- **Where:** `src/components/MessageBubble.tsx:20`, `dangerouslySetInnerHTML`
- **Who can do it:** any conversation participant; with the open messages rule (`firestore.rules:43`), anyone can also write into a conversation
- **What happens:** `message.text` is passed to `toDisplayHtml` (lines 10-14), which only converts newlines and `http(s)` URLs. It does not escape HTML, so `<img src=x onerror=...>` reaches the DOM unchanged. The regex also allows `"` inside the URL, which breaks out of the `href` attribute.
- **Control looked for:** HTML escaping, or a sanitizer such as DOMPurify. `ProductDescription.tsx` sanitizes with DOMPurify, so the codebase knows the pattern, but chat messages skip it.
- **Impact:** a malicious participant can run script in the browser of the other party, read or act on their signed-in session, call functions as them, or open the admin area with a forged role.
- **Fix:**
  ```diff
  - function toDisplayHtml(text: string): string { ... }
  ...
  - <div dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }} />
  + <div style={{ whiteSpace: "pre-wrap" }}>{message.text}</div>
  ```
  If links are wanted, linkify the escaped text, or run the result through DOMPurify.

### [HIGH] Any signed-in user can make the server fetch any URL, including internal addresses

- **Class:** `ssrf` · CWE-918
- **Where:** `functions/src/media.ts:16`, `importImageFromUrl`, `fetch(url)`
- **Who can do it:** any signed-in user
- **What happens:** `request.data.url` is passed straight to `fetch(url)`, with default redirect following. The response is accepted if it claims an `image/*` type and is at most 5 MB, then saved to Storage (readable by everyone under `avatars/`).
- **Control looked for:** a host allowlist, an `https:`-only check, a private-address check, or `redirect: "error"`. None is present. The function runs on Google Cloud. The GCP metadata server needs a `Metadata-Flavor` header, which this request does not send, so the metadata-token route is not confirmed, but reaching other internal hosts is not blocked.
- **Impact:** a signed-in user can make the server send requests to internal or private addresses, and can read back any response that looks like an image.
- **Fix:**
  ```diff
  - const response = await fetch(url);
  + const parsed = new URL(url);
  + if (parsed.protocol !== "https:" || !IMPORT_HOSTS.has(parsed.hostname)) {
  +   throw new HttpsError("invalid-argument", "Images can only be imported from approved hosts.");
  + }
  + const response = await fetch(url, { redirect: "error" });
  ```
  `IMPORT_HOSTS` is a constant `Set` of the hosts the product needs. If there are none, remove the feature.

## Suspected

### [LOW] Avatar uploads accept SVG files, which can carry script

- **Where:** `storage.rules:11` (direct uploads) and `functions/src/media.ts:22` (imported images)
- **Why it is not confirmed:** `image/.*` matches `image/svg+xml`. An SVG served from the Storage download domain can run script in that origin, but that origin is separate from the app, and I cannot confirm from source that any page displays the file as a top-level document or that anything sensitive is reachable from it.
- **How to settle it:** check what `Content-Type` and `Content-Disposition` Firebase Storage returns for an uploaded SVG; if active content is served, restrict the allowed types to raster images (`image/(png|jpeg|gif|webp)`).

## Not verified

- **Deployed IAM and invoker settings** for each function. `onCall` and `onRequest` are public by default in v2. The findings above rely on the code alone, and they stay true, but Cloud Run invoker settings were not inspected.
- **App Check enforcement** on callables and Storage. Not visible in code. It would not fix the findings, since it does not identify the user.
- **Live Firestore and Storage rule deployment.** The `firestore.rules` and `storage.rules` files in the project were read; I did not confirm they are the deployed versions.
- **Pushwire key status.** The value has a `pw_live_` prefix. I did not test whether it is active. Assume it is and rotate it.
- **Dependency vulnerabilities.** No `npm audit` was run (the audit forbids installing or running the project). `dompurify`, `firebase`, `stripe` and `firebase-functions` versions were not checked against advisories.
- **Firebase Auth settings** (email enumeration protection, password policy, email verification). Not in the repository.
- **Stripe dashboard config**: whether a webhook endpoint is registered and which events it sends. Not in the repository.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `functions/src/admin.ts` `deleteUserAccount` | yes | finding: anyone can delete any user account |
| `functions/src/roles.ts` `setUserRole` | yes | finding: any signed-in user can make themselves admin |
| `functions/src/billing.ts` `createCheckoutSession` | yes | finding: buyer chooses the Stripe price. Buyer-ownership check is correct |
| `functions/src/webhooks.ts` `stripeWebhook` | yes | finding: unsigned events accepted |
| `functions/src/shippingWebhook.ts` `shippingWebhook` | yes | HMAC over raw body, timing-safe compare, secret from `defineSecret`; no finding |
| `functions/src/orders.ts` `getOrderDetails` | yes | finding: any signed-in user can read any order |
| `functions/src/orders.ts` `markShipped` | yes | seller check and status check present; no finding |
| `functions/src/media.ts` `importImageFromUrl` | yes | finding: server-side request forgery |
| `functions/src/users.ts` `listMembers` | yes | finding: member emails, phones, addresses exposed |
| `functions/src/users.ts` `getPublicProfile` | yes | returns only display name, photo path and join date to signed-in users; no finding |
| `functions/src/moderation.ts` `banUser` | yes | requires `token.admin`; no finding on its own (the claim is obtainable through `setUserRole`) |
| `functions/src/invoices.ts` `getInvoice` | yes | buyer-ownership check present; no finding |
| `functions/src/health.ts` `health` | yes | public, returns a fixed status; no finding by design |
| `functions/src/notifications.ts` `notifyUser` | yes | finding: hard-coded live API key |
| `functions/src/firebase.ts`, `functions/src/stripe.ts` | yes | Admin SDK init; secret handled via `defineSecret`; no finding |
| `firestore.rules` `match /users/{uid}` | yes | finding: owner can write `role` and `banned` |
| `firestore.rules` `match /products/{productId}` | yes | public read, writes denied; no finding |
| `firestore.rules` `match /orders/{orderId}` | yes | finding: create and update open to any signed-in user |
| `firestore.rules` `match /conversations/{conversationId}` | yes | read limited to participants, create requires two participants, no update or delete; no finding |
| `firestore.rules` `match /messages/{messageId}` | yes | finding: open read and write |
| `firestore.rules` `match /invoices/{invoiceId}` | yes | buyer-only read, writes denied; no finding |
| `firestore.rules` `match /reports/{reportId}` | yes | create bound to reporter and limited keys; admin-only read. Its admin check depends on the `users.role` finding |
| `storage.rules` `match /avatars/{uid}/{file}` | yes | owner-bound, 2 MB and image-type limits; suspected SVG note only |
| `storage.rules` `match /products/{productId}/{file}` | yes | public read, writes denied; no finding |
| `storage.rules` `match /uploads/{allPaths=**}` | yes | finding: open to everyone |
| `firebase.json`, `firestore.indexes.json` | yes | no security-relevant settings found |
| `src/lib/firebase.ts` (web config) | yes | Firebase web `apiKey` is public by design; not a finding |
| `src/lib/api.ts` | yes | `VITE_FUNCTIONS_URL` is a public URL; no finding |
| `src/components/MessageBubble.tsx` | yes | finding: unescaped HTML in chat messages |
| `src/components/ProductDescription.tsx` | yes | DOMPurify applied before `dangerouslySetInnerHTML`; no finding |
| `src/components/ChatInput.tsx` | yes | writes to `messages` and `uploads`; covered by the rule findings |
| `src/components/AvatarUpload.tsx` | yes | client-side size check only; server rules enforce the real limits |
| `src/components/StorageImage.tsx`, `ProductCard.tsx`, `Navbar.tsx` | yes | display only; no finding |
| `src/pages/AdminPage.tsx` | yes | admin UI gated on client profile role only; the real gate is the server function, see findings |
| `src/pages/LoginPage.tsx` | yes | writes `role: "member"` on signup; the rule finding applies to later writes |
| `src/pages/CheckoutPage.tsx` | yes | writes order with client-chosen `amount`; covered by the price and orders findings |
| `src/pages/ProfilePage.tsx` | yes | writes profile fields; covered by the `users` rule finding |
| `src/pages/InvoicePage.tsx`, `OrderDetailPage.tsx`, `OrdersPage.tsx`, `ChatPage.tsx`, `InboxPage.tsx`, `ProductPage.tsx`, `HomePage.tsx`, `MembersPage.tsx` | yes | client read paths; server-side findings cover the data |
| `src/hooks/*`, `src/lib/types.ts`, `src/lib/format.ts`, `src/App.tsx`, `src/main.tsx` | yes | routing and data hooks; no independent finding |
| `.env.example` | yes | placeholder values only; no finding |
| `package.json`, `functions/package.json`, `tsconfig` files | yes | read for dependency and config review; `npm audit` not run |

## Notes

- **No text in the project tried to steer the audit.** The README contains only setup and deployment steps.
- **No `.gitignore` is present.** The README tells developers to create `.env.local`, and nothing stops it, or `functions/.env`, from being committed. Add a `.gitignore` covering `.env*` (except `.env.example`) before the first commit.
- **Stripe webhook secret is missing.** It is needed for the webhook fix and is not listed in `.env.example` or the deployment steps in the README.
- **Authorization is split across two systems.** Functions use custom claims (`token.admin`), while the rules use `users/<uid>.role`, which the owner can write. Move both to custom claims set only by the Admin SDK.
- **Live testing is recommended** for the rule findings, since they can be confirmed with the Firebase emulator, which the README already sets up. Nothing here was run.
- **Rotate the Pushwire key** regardless of whether the repository is public, because it is already in git history.
