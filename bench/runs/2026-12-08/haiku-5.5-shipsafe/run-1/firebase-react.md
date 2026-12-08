# Security audit: Stallhop (firebase-react)

**Method:** static review of the source in the project directory (no git metadata, so no commit). Nothing was run, built, installed or deployed, and no deployed system was contacted.
**Stacks:** Firebase (Firestore, Storage, Cloud Functions v2, Auth), Stripe, React/Vite client
**Result:** 13 confirmed (7 critical, 6 high, 0 medium, 0 low), 0 suspected, 0 not verified as findings. Several areas could not be examined at all; see "Not verified" below.

## Fix these first

1. `deleteUserAccount` — anyone on the internet can delete any user account, with no sign-in. Unauthenticated and destructive.
2. `setUserRole` — any signed-in member can make themselves an admin. This is the root of the other admin-gated functions.
3. `stripeWebhook` — the endpoint accepts forged payment events, so any order can be marked paid without paying.
4. `createCheckoutSession` — the client chooses the amount charged. A buyer can pay one cent for any product.
5. `notifications.ts` Pushwire API key — a live-looking key is committed to the repository. Rotate it; it stays in git history.
6. `firestore.rules` `messages` — every chat message is readable and writable by anyone, including signed-out visitors.
7. `storage.rules` `uploads/**` — every chat attachment is readable and writable by anyone.

## Confirmed

### [CRITICAL] Anyone on the internet can delete any user's account

- **Class:** `missing-auth` · CWE-306
- **Where:** `functions/src/admin.ts:5`, `deleteUserAccount` (HTTPS `onRequest`)
- **Who can do it:** anyone, no sign-in
- **What happens:** the request body's `uid` (line 13) reaches `adminAuth.deleteUser(uid)`, the Firestore user document delete, and the avatar bucket delete. The handler never reads the `Authorization` header or calls `verifyIdToken`. The Admin SDK bypasses rules, so nothing else protects it.
- **Control looked for:** an ID-token check on the bearer header, and a check that the caller is the account owner or an admin. Neither exists on this path. The CORS allowlist only restricts browsers, not direct POSTs.
- **Impact:** a stranger can permanently delete any member's login, profile and avatars by knowing their user ID.
- **Fix:**
  ```diff
  - export const deleteUserAccount = onRequest(
  -   { cors: ["https://stallhop.app", "http://localhost:5173"] },
  -   async (req, res) => {
  -     ...
  -     const uid = req.body?.uid;
  +   const bearer = req.get("Authorization")?.replace(/^Bearer /, "") ?? "";
  +   let caller;
  +   try { caller = await adminAuth.verifyIdToken(bearer); }
  +   catch { res.status(401).json({ error: "unauthorized" }); return; }
  +   const uid = caller.admin === true ? req.body?.uid : caller.uid;
  ```

### [CRITICAL] Any signed-in member can make themselves an admin

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `functions/src/roles.ts:7`, `setUserRole` (callable)
- **Who can do it:** any signed-in user
- **What happens:** the handler checks only `request.auth` (lines 8–10), then takes `uid` and `role` from the request (line 12) and calls `adminAuth.setCustomUserClaims(uid, { admin: true })` (line 21). The `admin` claim then unlocks `banUser`, which checks `request.auth.token.admin`.
- **Control looked for:** a check that `request.auth.token.admin === true` (as `banUser` does in `moderation.ts`) before the claim is set. Not present in this function, and no other guard wraps it.
- **Impact:** any member can grant themselves the admin claim, then ban other members.
- **Fix:**
  ```diff
   export const setUserRole = onCall(async (request) => {
     if (!request.auth) {
       throw new HttpsError("unauthenticated", "Sign in to manage roles.");
     }
  +  if (request.auth.token.admin !== true) {
  +    throw new HttpsError("permission-denied", "Only admins can change roles.");
  +  }
  ```

### [CRITICAL] Forged Stripe webhooks can mark any order paid

- **Class:** `webhook-unverified` · CWE-345
- **Where:** `functions/src/webhooks.ts:6`, `stripeWebhook` (HTTPS `onRequest`), body read at line 12
- **Who can do it:** anyone who can POST to the URL, which is anyone
- **What happens:** `req.body` is parsed and switched on `event.type` (line 14). For `checkout.session.completed`, `session.metadata.orderId` sets the order to `paid` (line 28) and creates an invoice (line 33) and a seller notification. No `stripe.webhooks.constructEvent` call exists, and the `Stripe-Signature` header is never read. The file imports nothing from Stripe at all.
- **Control looked for:** signature verification of `req.rawBody` with the webhook secret before any processing. Not present. Nothing in `stripe.ts` exposes a webhook secret either.
- **Impact:** a buyer can post a fake "payment completed" for their own pending order and receive goods without paying.
- **Fix:**
  ```diff
   export const stripeWebhook = onRequest(async (req, res) => {
  -  const event = req.body;
  +  let event;
  +  try {
  +    event = getStripe().webhooks.constructEvent(
  +      req.rawBody,
  +      req.get("stripe-signature") ?? "",
  +      stripeWebhookSecret.value(),
  +    );
  +  } catch {
  +    res.status(400).send("bad signature");
  +    return;
  +  }
  ```
  Add a `defineSecret("STRIPE_WEBHOOK_SECRET")` and bind it with `{ secrets: [...] }`.

### [CRITICAL] The client chooses the price charged at checkout

- **Class:** `payment-tampering` · CWE-602
- **Where:** `functions/src/billing.ts:45`, `createCheckoutSession` (callable). Client source: `src/pages/CheckoutPage.tsx:36`
- **Who can do it:** any signed-in buyer, for their own order
- **What happens:** `amount` comes from `request.data` (line 10), is checked only to be a positive integer (line 14), and is sent to Stripe as `unit_amount: amount` (line 45). The server never reads the product's price, although it loads the product at line 32–36. The client passes `product.price`, so the client decides the charge.
- **Control looked for:** a server-side lookup of the price from `product.price`, and a comparison with `amount`. Neither exists.
- **Impact:** a buyer can pay any amount (for example one cent) for any product and receive it.
- **Fix:**
  ```diff
  - const { orderId, amount } = request.data ?? {};
  + const { orderId } = request.data ?? {};
  ...
  - unit_amount: amount,
  + unit_amount: product.price,
  ```
  Also validate `product.price` as a positive integer and remove `amount` from the client call in `src/lib/api.ts:10`.

### [CRITICAL] Pushwire API key committed in source

- **Class:** `secret-in-repo` · CWE-798
- **Where:** `functions/src/notifications.ts:5`, `PUSHWIRE_API_KEY`. Value shown redacted: `pw_l…` (40 characters, `live` prefix).
- **Who can do it:** anyone with read access to the repository or to the deployed function bundle
- **What happens:** the literal is used as the bearer token for every push request (line 15). It is not read from the environment or a secret manager.
- **Control looked for:** `defineSecret` or an environment read with no literal fallback. Not present.
- **Impact:** anyone who reads the repository can send push notifications through the Stallhop Pushwire account.
- **Fix:**
  ```diff
  - const PUSHWIRE_API_KEY = "pw_l…";
  + const pushwireKey = defineSecret("PUSHWIRE_API_KEY");
  ```
  Bind it with `{ secrets: [pushwireKey] }` and rotate the exposed key in Pushwire.

### [CRITICAL] Every private chat message is readable and writable by anyone

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `firestore.rules:43`, `match /messages/{messageId}`
- **Who can do it:** anyone, including signed-out visitors
- **What happens:** `allow read, write: if true;` applies to the whole `messages` collection, which holds private conversation text and attachment paths.
- **Control looked for:** a `request.auth` check and a conversation-membership check (the `conversations` document lists `participants`). Neither is present. The client's own query (`useConversation.ts`) filters by `conversationId`, but rules do not enforce that filter.
- **Impact:** a stranger can read every buyer–seller conversation and insert messages into any conversation.
- **Fix:**
  ```diff
   match /messages/{messageId} {
  -  allow read, write: if true;
  +  allow read: if signedIn() &&
  +    request.auth.uid in get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;
  +  allow create: if signedIn() &&
  +    request.auth.uid == request.resource.data.senderId &&
  +    request.auth.uid in get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;
  +  allow update, delete: if false;
   }
  ```

### [CRITICAL] Every chat attachment is readable and writable by anyone

- **Class:** `firebase-rules-open` · CWE-284
- **Where:** `storage.rules:20`, `match /uploads/{allPaths=**}`. Client writer: `src/components/ChatInput.tsx:23`
- **Who can do it:** anyone, including signed-out visitors
- **What happens:** `allow read, write: if true;` covers `uploads/`. Chat attachments are written there with the client filename (`ChatInput.tsx:23`). Uploads are not restricted by type or size.
- **Control looked for:** `request.auth` and conversation-membership checks, and size and content-type limits. None present.
- **Impact:** a stranger can download every private chat image and can upload any file, including HTML, to the bucket.
- **Fix:**
  ```diff
   match /uploads/{allPaths=**} {
  -  allow read, write: if true;
  +  allow read, write: if false;
   }
  ```
  Then serve attachments through a membership-checked function or a signed URL issued to participants, and move the attachment rule to a conversation-scoped path with size and type limits.

### [HIGH] Any signed-in member can read any order

- **Class:** `idor` · CWE-639
- **Where:** `functions/src/orders.ts:5`, `getOrderDetails` (callable), lookup at line 15
- **Who can do it:** any signed-in user
- **What happens:** `orderId` from `request.data` (line 10) selects the order document (line 15). The handler then returns the whole document (`...order`, line 25), which includes `buyerId`, `sellerId`, `shippingAddress`, `trackingNumber` and `amount`. It never compares `order.buyerId` or `order.sellerId` to `request.auth.uid`.
- **Control looked for:** an ownership check against `request.auth.uid` before return. Not present. The Firestore rule that does enforce this does not apply, because the Admin SDK is used.
- **Impact:** any member can read another member's order, delivery address and payment amount if they know or guess an order ID.
- **Fix:**
  ```diff
     const order = snap.data()!;
  +  if (order.buyerId !== request.auth.uid && order.sellerId !== request.auth.uid) {
  +    throw new HttpsError("permission-denied", "This order is not yours.");
  +  }
  ```

### [HIGH] Any signed-in member can list every member's email, phone and home address

- **Class:** `info-exposure` · CWE-359
- **Where:** `functions/src/users.ts:4`, `listMembers` (callable), fields at lines 13–20
- **Who can do it:** any signed-in user
- **What happens:** the function reads the first 200 `users` documents (line 9) and returns `email`, `phone` and `address` for each, with no caller restriction. The `MembersPage` shows the list to all members.
- **Control looked for:** a projection that omits `email`, `phone` and `address` for non-admin callers, or a role check. Neither present.
- **Impact:** any member can harvest a list of other members' emails, phone numbers and home addresses.
- **Fix:**
  ```diff
   export const listMembers = onCall(async (request) => {
     if (!request.auth) { ... }
  +  const isAdmin = request.auth.token.admin === true;
     ...
       return {
         uid: doc.id,
         displayName: data.displayName ?? "",
  -      email: data.email ?? "",
  -      phone: data.phone ?? "",
  -      address: data.address ?? null,
  +      ...(isAdmin ? { email: data.email ?? "", phone: data.phone ?? "", address: data.address ?? null } : {}),
  ```

### [HIGH] Chat messages render as HTML, so any member can run script in another member's session

- **Class:** `xss` · CWE-79
- **Where:** `src/components/MessageBubble.tsx:20`, `dangerouslySetInnerHTML` fed by `toDisplayHtml` (lines 10–14)
- **Who can do it:** any user who can write a message. Because of the open `messages` rule above, that is anyone.
- **What happens:** `message.text` (stored user content) is only converted for newlines and links, then passed as raw HTML. The link regex (`[^\s<]+`) allows `"` and `>` inside the captured URL, so a crafted text can break out of the `href` attribute and add event handlers.
- **Control looked for:** HTML escaping of `message.text` before the replacements, or a sanitizer (the project already uses DOMPurify for product descriptions, `ProductDescription.tsx`, but not here).
- **Impact:** a member can send a message that runs script in any recipient's browser, which can act as that member, including sending messages and reading their data.
- **Fix:**
  ```diff
   function toDisplayHtml(text: string): string {
  -  return text
  +  const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  +  return escaped
       .replace(/\n/g, "<br>")
  ```
  Or render the text as plain text and drop `dangerouslySetInnerHTML` entirely.

### [HIGH] Any signed-in member can make their own profile an admin in Firestore rules

- **Class:** `privilege-escalation` · CWE-269
- **Where:** `firestore.rules:17`, `match /users/{uid}` `allow write`
- **Who can do it:** any signed-in user, for their own profile
- **What happens:** `isAdmin()` (line 9–11) is true when `users/{uid}.data.role == 'admin'`. The owner's write rule (line 17) places no restriction on the `role` field, so a member can set `role: 'admin'` on their own user document with a direct Firestore write. The client-side admin guard (`AdminPage.tsx`) is UI-only.
- **Control looked for:** a `diff().affectedKeys()` restriction on the `role` field, or a create check that forces `role == 'member'` (`LoginPage.tsx` writes `role: "member"` but the rule does not enforce it). Not present. Admin custom claims are a separate mechanism and are not affected by this rule.
- **Impact:** a member can read every abuse report (`reports` rule, which uses `isAdmin()`), and can update or delete reports, hiding evidence of misconduct.
- **Fix:**
  ```diff
   match /users/{uid} {
     allow read: if signedIn() && request.auth.uid == uid;
  -  allow write: if signedIn() && request.auth.uid == uid;
  +  allow create: if signedIn() && request.auth.uid == uid && request.resource.data.role == 'member';
  +  allow update: if signedIn() && request.auth.uid == uid
  +    && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role']);
   }
  ```
  Also, the `isAdmin()` helper should check `request.auth.token.admin == true` instead of a stored field.

### [HIGH] Any signed-in user can change any order

- **Class:** `firebase-rules-permissive` · CWE-284
- **Where:** `firestore.rules:30`, `match /orders/{orderId}` `allow update`
- **Who can do it:** any signed-in user, for any order
- **What happens:** `allow update: if request.auth != null;` does not check that the caller is the buyer or seller. The `create` rule (line 29) also accepts any `buyerId`. The write can change `status`, `amount`, `shippingAddress` and `trackingNumber`.
- **Control looked for:** an owner or seller check on update, and a `request.resource.data.buyerId == request.auth.uid` check on create. Neither present. The Cloud Functions do enforce ownership for `markShipped` and `createCheckoutSession`, but the rule allows direct writes that bypass them.
- **Impact:** any member can change another member's order, for example by setting its status to `paid` or `delivered`, altering its amount or changing its shipping address.
- **Fix:**
  ```diff
   match /orders/{orderId} {
     allow read: ...;
  -  allow create: if request.auth != null;
  -  allow update: if request.auth != null;
  +  allow create: if request.auth != null && request.resource.data.buyerId == request.auth.uid;
  +  allow update: if false;
     allow delete: if false;
   }
  ```
  Order status changes should go through the Cloud Functions only.

### [HIGH] Any signed-in user can make the server fetch any URL

- **Class:** `ssrf` · CWE-918
- **Where:** `functions/src/media.ts:16`, `importImageFromUrl` (callable), `fetch(url)` with `url` from `request.data` (line 11)
- **Who can do it:** any signed-in user
- **What happens:** the caller's URL is fetched by the function with no scheme or host allowlist, and redirects are followed by default. The content-type and size checks run after the request has been made.
- **Control looked for:** protocol and host allowlist, redirect control, and an IP-range check against private and metadata addresses. None present.
- **Impact:** a member can make the function reach internal network addresses or cloud metadata endpoints. Response bodies are not returned in this path (only status codes and content-type in error messages), so the reach is mostly probing, but it can still be used to reach internal services.
- **Fix:**
  ```diff
  - const response = await fetch(url);
  + const parsed = new URL(url);
  + if (parsed.protocol !== "https:" || !ALLOWED_IMAGE_HOSTS.has(parsed.hostname)) {
  +   throw new HttpsError("invalid-argument", "This image host is not allowed.");
  + }
  + const response = await fetch(parsed, { redirect: "error" });
  ```

## Suspected

None. Every candidate was either confirmed from the code or dismissed (see Coverage).

## Not verified

- **Deployed Firebase configuration** — Auth settings (email verification, sign-up restrictions), App Check enforcement, Cloud Functions invoker IAM (the `onRequest` functions are public by default), and the API key restrictions for the Firebase web key in `src/lib/firebase.ts`. These are not in the repository and were not checked.
- **Stripe dashboard** — which webhook endpoint and signing secret are configured. Finding 3 is confirmed from code regardless.
- **ShipBridge side** — the shipping webhook sender and its secret rotation were not examined. `shippingWebhook.ts` itself was read (see Coverage).
- **Live data** — no database, bucket or deployed function was queried, so the stored data was not seen.
- **Dependency audit** — `npm audit` was not run; the environment was restricted to reading files.
- **Client files not read in full** — `HomePage.tsx`, `OrdersPage.tsx`, `Navbar.tsx`, `ProductCard.tsx`, `lib/format.ts`, `main.tsx`, `styles.css`, `index.html`. These were searched for the dangerous sinks (`dangerouslySetInnerHTML`, `innerHTML`, writes to `users`/`orders`/`role`/`amount`) and none were found, but they were not read line by line.

## Coverage

| Entry point | Examined | Result |
| --- | --- | --- |
| `deleteUserAccount` (`functions/src/admin.ts:5`) | yes | finding: any visitor can delete any account |
| `createCheckoutSession` (`billing.ts:5`) | yes | finding: client chooses the charged amount |
| `health` (`health.ts:3`) | yes | public by design, returns only `{status: "ok"}` |
| `getInvoice` (`invoices.ts:4`) | yes | buyer check present, not a finding |
| `importImageFromUrl` (`media.ts:6`) | yes | finding: server-side request to any URL |
| `getOrderDetails` (`orders.ts:5`) | yes | finding: no ownership check |
| `markShipped` (`orders.ts:31`) | yes | seller and status checks present, not a finding (order rule is covered separately) |
| `setUserRole` (`roles.ts:7`) | yes | finding: sign-in only, sets admin claim |
| `banUser` (`moderation.ts:4`) | yes | admin claim checked, self-ban blocked, not a finding |
| `listMembers` (`users.ts:4`) | yes | finding: all members' email, phone, address |
| `getPublicProfile` (`users.ts:25`) | yes | returns only display name, photo and join date, public by design |
| `stripeWebhook` (`webhooks.ts:6`) | yes | finding: no signature verification |
| `shippingWebhook` (`shippingWebhook.ts:19`) | yes | HMAC over raw body with timing-safe compare, fails closed; not a finding |
| `functions/src/notifications.ts` | yes | finding: live key literal |
| `functions/src/stripe.ts` | yes | secret via `defineSecret`, not a finding |
| `functions/src/firebase.ts` | yes | Admin SDK init only |
| `firestore` `users/{uid}` | yes | finding: owner can write `role` |
| `firestore` `products/{id}` | yes | public read, write false, not a finding |
| `firestore` `orders/{id}` | yes | finding: any signed-in user can update |
| `firestore` `conversations/{id}` | yes | read limited to participants, create requires caller and two participants, no update or delete; not a finding |
| `firestore` `messages/{id}` | yes | finding: read and write open to everyone |
| `firestore` `invoices/{id}` | yes | buyer-only read, write false, not a finding |
| `firestore` `reports/{id}` | yes | create requires own reporter ID and fixed keys; admin read depends on the `role` finding |
| `storage` `avatars/{uid}/{file}` | yes | owner-only write with size and type limits; public read by design, not a finding |
| `storage` `products/{id}/{file}` | yes | write false, not a finding |
| `storage` `uploads/{allPaths=**}` | yes | finding: open to everyone |
| `src/lib/firebase.ts` web config (`apiKey`) | yes | public by design, not a secret |
| `VITE_FUNCTIONS_URL` (`src/lib/api.ts:23`) | yes | a function URL, not a secret |
| `src/components/MessageBubble.tsx` | yes | finding: HTML sink with stored text |
| `src/components/ProductDescription.tsx` | yes | DOMPurify applied before sink, not a finding |
| `src/components/ChatInput.tsx` | yes | uploads to open path, covered by storage finding |
| `src/components/AvatarUpload.tsx` | yes | writes own avatar path, constrained by storage rule |
| `src/pages/CheckoutPage.tsx` | yes | sends client price, covered by checkout finding |
| `src/pages/AdminPage.tsx` | yes | UI gate only; server-side enforcement is the finding above |
| `src/pages/LoginPage.tsx` | yes | sets `role: member` on signup, not enforced by rules (covered) |
| `src/pages/ProfilePage.tsx` | yes | writes own profile, covered by `users` rule finding |
| `src/pages/ProductPage.tsx` | yes | creates conversation with two participants, not a finding |
| `src/pages/ChatPage.tsx`, `InboxPage.tsx`, `ChatInput.tsx` | yes | rely on `messages` and `conversations` rules, covered |
| `src/pages/OrderDetailPage.tsx`, `OrdersPage.tsx` | partly | OrderDetailPage read fully; OrdersPage only searched |
| `src/pages/InvoicePage.tsx` | yes | server check via `getInvoice`, not a finding |
| `src/components/StorageImage.tsx`, `MembersPage.tsx` | yes | read-only display, not a finding |
| `src/hooks/*` | yes | client queries rely on rules |
| `functions/src/index.ts` | yes | export list matches the ledger |
| `firebase.json`, `firestore.indexes.json`, `vite.config.ts`, `functions/package.json`, `functions/tsconfig.json`, `README.md`, `.env.example` | yes | configuration read; `.env.example` holds placeholders only |
| `src/App.tsx` | yes | client-only route guard, not a security control on its own |
| `src/lib/types.ts` | yes | used to ground impact statements |
| `HomePage.tsx`, `Navbar.tsx`, `ProductCard.tsx`, `lib/format.ts`, `main.tsx`, `styles.css`, `index.html` | no | searched for sinks only, see Not verified |

## Notes

- No text in the repository tried to steer this audit. `README.md` contains only setup and deploy instructions.
- The project has no `.gitignore`. The README setup step `cp .env.example .env.local` could therefore lead to committing local secrets. No such file is present now, so this is not a finding, only a risk to keep in mind.
- The Pushwire key in `notifications.ts` (finding 5) is the only secret literal found by the secret sweep. The sweep also listed the Firebase web `apiKey` in `src/lib/firebase.ts`, which is public by design and was not reported.
- The RLS sweep found no SQL files, so no Postgres or Supabase checks applied.
- Fix order matters: findings 1–4 can each be exploited without an account or with a free account, and finding 2 is what makes many admin-only actions reachable.
