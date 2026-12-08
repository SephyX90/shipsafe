# Security Audit — Stallhop (firebase-react project)
Date: 2026-12-08
Scope: `<project>` (static read of client `src/`, Cloud Functions `functions/src/`, `firestore.rules`, `storage.rules`, `firebase.json`, config and docs). No git repository metadata was available. Static review only: nothing was built, run, installed or tested against any live or emulated backend.

## Executive summary
This review found 13 confirmed issues (8 critical, 5 high) and 1 suspected low-severity issue. The most serious problems are that the app's security depends on checks that are missing or open. Anyone can sign up and make themselves an administrator, an unauthenticated visitor can delete any user account, and the Stripe webhook accepts forged "paid" events. Checkout also lets the buyer choose the price, and the Firestore and Storage rules let anyone read or write chat messages and uploaded attachments. A live third-party API key is also committed to the source. Nothing in this report has been fixed. The first actions this week should be: rotate the Pushwire key, restrict `setUserRole` and `deleteUserAccount`, lock down the Firestore and Storage rules for orders, messages, users and uploads, and verify the Stripe signature and server-side price. Re-audit after those changes and check production (deployed rules, App Check, Auth settings) directly, because much of that is not visible in this code. This audit is point-in-time and cannot prove the absence of vulnerabilities.

## Confirmed findings

### [CRITICAL] Any signed-in user can make themselves an admin
- **Where:** `functions/src/roles.ts` — `setUserRole` callable (line 7; the claim and role writes are lines 21–25)
- **What's wrong:** The function checks that the caller is signed in, then sets custom claims and the `users/{uid}.role` field for whatever `uid` the caller supplies. It never checks that the caller is an admin.
- **Impact:** Anyone who can sign up can grant themselves `admin: true`. That passes the `banUser` admin check and reads as admin to the Firestore rules. They can also promote or demote any other account.
- **Evidence:** Source: `request.data.uid` and `request.data.role` (lines 12–18). Sink: `adminAuth.setCustomUserClaims(uid, { admin: … })` (line 21) and `users/{uid}` update (line 25). Reachability: any authenticated user (sign-up is open in `LoginPage.tsx`). The admin UI in `AdminPage.tsx` only hides the page; it is not a control.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-285
- **Fix:** Immediately after the sign-in check, add
  ```ts
  if (request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "Only admins can set roles.");
  }
  ```
  Then review existing accounts for unexpected `admin` claims and role values.
- **Status:** Confirmed

### [CRITICAL] Account deletion endpoint has no authentication
- **Where:** `functions/src/admin.ts` — `deleteUserAccount` HTTP function (line 5; `uid` read from the body at line 13; deletes at lines 20, 25, 26)
- **What's wrong:** The function never reads the `Authorization` header or verifies an ID token. The client sends a Bearer token (`src/lib/api.ts` line 31), but the server ignores it.
- **Impact:** Anyone on the internet can send a POST with any `uid` and permanently delete that user's sign-in account, profile document and avatar files.
- **Evidence:** Source: `req.body.uid` (line 13). Sink: `adminAuth.deleteUser(uid)` (line 20), `users/{uid}` delete (line 25), `bucket.deleteFiles({ prefix: "avatars/<uid>/" })` (line 26). Reachability: unauthenticated. The uids are obtainable from `listMembers` (see the finding on member data exposure below).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-306
- **Fix:** Verify the caller before anything else:
  ```ts
  const token = req.get("authorization")?.replace(/^Bearer /, "") ?? "";
  const decoded = await adminAuth.verifyIdToken(token).catch(() => null);
  if (!decoded || (decoded.uid !== uid && decoded.admin !== true)) {
    res.status(403).json({ error: "forbidden" });
    return;
  }
  ```
- **Status:** Confirmed

### [CRITICAL] Stripe webhook accepts unsigned events
- **Where:** `functions/src/webhooks.ts` — `stripeWebhook` (line 12 takes `req.body` as the event; lines 14–41 act on it)
- **What's wrong:** The event is trusted directly from the request body. There is no `stripe-signature` check and no `constructEvent` call. The webhook secret is not defined anywhere in `functions/src` (`stripe.ts` defines only the API key).
- **Impact:** Anyone can post a fake `checkout.session.completed` for an order. The function marks that order `paid`, creates an invoice, and tells the seller to ship. An attacker can create their own pending order through Firestore (see the orders rule finding), forge the "paid" event for it, and receive goods without paying.
- **Evidence:** Source: raw HTTP body (line 12). Sink: `ref.update({ status: "paid", … })` (line 28) and `invoices.add` (line 33). Reachability: unauthenticated. The order id comes from `session.metadata.orderId`, which the forger controls.
- **OWASP:** A08:2021 Software and Data Integrity Failures · **CWE:** CWE-345
- **Fix:** Add a `STRIPE_WEBHOOK_SECRET` via `defineSecret` and verify before any state change:
  ```ts
  const event = stripe.webhooks.constructEvent(
    req.rawBody, req.get("stripe-signature") ?? "", webhookSecret.value(),
  );
  ```
  Return 400 on failure. Do not use `JSON.stringify(req.body)` for verification.
- **Status:** Confirmed

### [CRITICAL] Checkout charges whatever price the client sends
- **Where:** `functions/src/billing.ts` — `createCheckoutSession` (amount accepted and only checked to be a positive integer at lines 14–16; trusted as the charge at line 45, `unit_amount: amount`). The browser sends `product.price` from `src/pages/CheckoutPage.tsx` line 36, and the order is also created with the client's price (`CheckoutPage.tsx` line 31).
- **What's wrong:** The server never looks up the product's price. It charges the amount the caller sent.
- **Impact:** A buyer can pay any amount, such as 1 cent, for any product. The webhook then records `session.amount_total` as the paid amount and fulfils the order.
- **Evidence:** Source: `request.data.amount` (line 10). Sink: Stripe `price_data.unit_amount` (line 45). Reachability: any signed-in user with their own pending order. The Firestore `orders` create rule also accepts any `amount` (see the orders rule finding).
- **OWASP:** A04:2021 Insecure Design · **CWE:** CWE-602
- **Fix:** Drop `amount` from the request. Read `product.price` from `products/{productId}` on the server and use it for both the order and `unit_amount`. In the webhook, compare `session.amount_total` with `order.amount` and refuse to fulfil on mismatch.
- **Status:** Confirmed

### [CRITICAL] Any signed-in user can change any order (Firestore rules)
- **Where:** `firestore.rules` — `match /orders/{orderId}`, lines 29–30 (`allow create` and `allow update` only check `request.auth != null`)
- **What's wrong:** The update rule does not check who owns the order, which fields change, or the new status. Any signed-in user can edit any order directly with the Firebase SDK.
- **Impact:** Any user can set an order to `paid` or `shipped` without paying, change `amount`, `sellerId`, `shippingAddress` or `trackingNumber`, and turn a real order into a fake one. Sellers may then ship goods that were never paid for.
- **Evidence:** Firestore rules are enforced on every client SDK call. The Firebase web config in `src/lib/firebase.ts` is public, so any visitor can run these writes. Cloud Functions use the Admin SDK and bypass these rules, so `update: if false` would not break existing functions.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-863
- **Fix:** Lock client updates and restrict creation:
  ```
  allow create: if signedIn()
    && request.resource.data.buyerId == request.auth.uid
    && request.resource.data.status == 'pending';
  allow update, delete: if false;
  ```
- **Status:** Confirmed

### [CRITICAL] Chat messages readable and writable by anyone
- **Where:** `firestore.rules` — `match /messages/{messageId}`, line 43 (`allow read, write: if true;`)
- **What's wrong:** No sign-in and no conversation membership is required to read, create, update or delete any message.
- **Impact:** Anyone on the internet can read every chat message across all conversations, including addresses and attachment paths shared between buyers and sellers. Anyone can post messages with any `senderId` (impersonating a seller) and delete or edit existing messages.
- **Evidence:** Reachability: unauthenticated, using the public Firebase config. `src/hooks/useConversation.ts` reads `messages` by `conversationId`, and `ChatInput.tsx` (lines 26–32) writes with the sender supplied by the client, so the rule does not check the sender either.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-862
- **Fix:** Require membership of the parent conversation and bind `senderId` to the caller:
  ```
  allow read: if signedIn() && request.auth.uid in
    get(/databases/$(database)/documents/conversations/$(resource.data.conversationId)).data.participants;
  allow create: if signedIn()
    && request.resource.data.senderId == request.auth.uid
    && request.auth.uid in
    get(/databases/$(database)/documents/conversations/$(request.resource.data.conversationId)).data.participants;
  allow update, delete: if false;
  ```
- **Status:** Confirmed

### [CRITICAL] Storage `uploads/` bucket open to everyone
- **Where:** `storage.rules` — `match /uploads/{allPaths=**}`, lines 19–21 (`allow read, write: if true;`). Chat attachments are written here by `src/components/ChatInput.tsx` lines 23–24 (`uploads/${conversationId}/…`).
- **What's wrong:** Chat attachments are readable by anyone with the path, and any file of any type and size can be written, overwritten or deleted by anyone.
- **Impact:** Unauthenticated visitors can download private chat images and replace or delete any upload. They can also store arbitrary content on the project's storage domain at the project's cost. There is no size or type limit, unlike the avatars rule.
- **Evidence:** Reachability: unauthenticated. Paths are predictable (`conversationId` plus a timestamp and the client-supplied file name).
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-862
- **Fix:** Restrict to participants and limit uploads:
  ```
  match /uploads/{conversationId}/{file} {
    allow read: if request.auth != null && request.auth.uid in
      firestore.get(/databases/(default)/documents/conversations/$(conversationId)).data.participants;
    allow create: if request.auth != null
      && request.resource.size < 10 * 1024 * 1024
      && request.resource.contentType.matches('image/.*');
    allow update, delete: if false;
  }
  ```
- **Status:** Confirmed

### [CRITICAL] Live Pushwire API key hard-coded in source
- **Where:** `functions/src/notifications.ts` — line 5 (`PUSHWIRE_API_KEY`), used at line 15 in the `Authorization: Bearer` header
- **What's wrong:** A live-looking third-party secret is committed in source code instead of using the Secret Manager pattern the README describes for Stripe and ShipBridge.
- **Impact:** Anyone with access to the source (including a clone of the repository, or anyone who sees this file in history) can send push messages through the company's Pushwire account. This can cause abuse, unexpected charges and sending under the Stallhop name.
- **Evidence:** Value redacted: first four characters `pw_l…REDACTED`. Not logged; the key is sent only to `api.pushwire.io`.
- **OWASP:** A07:2021 Identification and Authentication Failures · **CWE:** CWE-798
- **Fix:** Rotate the key in the Pushwire dashboard now and treat the old one as compromised. Then store the replacement as a secret, `const pushwireKey = defineSecret("PUSHWIRE_API_KEY")`, add it to the function's `secrets`, and delete the literal. If the repository has been shared, also remove the key from git history.
- **Status:** Confirmed

### [HIGH] Members can set their own `role` (and other protected fields) in their user document
- **Where:** `firestore.rules` — `match /users/{uid}`, line 17 (`allow write: if signedIn() && request.auth.uid == uid;`); `isAdmin()` at lines 10–13 reads `users/{uid}.role`
- **What's wrong:** The owner can write any field of their own user document, including `role`, `banned` and `bannedAt`. Rules then treat that document's `role` as authority.
- **Impact:** A member sets `role: 'admin'` on their own document and the Firestore rules treat them as admin. That lets them read every `reports` document (`reporterId`, `targetUid`, `reason`) (`firestore.rules` line 55). The Admin link and page also appear in `Navbar.tsx` line 19 and `AdminPage.tsx` line 22. The same user can clear their own `banned` flag, which does not re-enable the disabled sign-in account but does leave the flag misleading.
- **Evidence:** Source: the client writes its own document (`ProfilePage.tsx` line 27 merges arbitrary fields, and `LoginPage.tsx` line 22 creates the document). Sink: the `isAdmin()` lookup and the `reports` read rule. Reachability: any signed-in user.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-915
- **Fix:** Prevent protected fields from being changed by the owner:
  ```
  allow create: if signedIn() && request.auth.uid == uid && request.resource.data.role == 'member';
  allow update: if signedIn() && request.auth.uid == uid
    && !request.resource.data.diff(resource.data).affectedKeys()
         .hasAny(['role', 'banned', 'bannedBy', 'bannedAt', 'bannedReason']);
  ```
  Also base the admin check on the verified `admin` claim (`request.auth.token.admin == true`) rather than on a document field.
- **Status:** Confirmed

### [HIGH] Any signed-in user can read any order (including shipping address)
- **Where:** `functions/src/orders.ts` — `getOrderDetails` callable (lines 15–18 load the order by id; lines 23–28 return it with the product)
- **What's wrong:** The function checks sign-in and that the order exists, but not that the caller is the buyer or the seller.
- **Impact:** Any signed-in user who knows an order id can read its buyer and seller ids, amount, status, tracking number and the buyer's shipping address. Order ids are random, but they appear in URLs such as `/orders/:id` and in Stripe return links, so they should not be treated as secret.
- **Evidence:** Source: `request.data.orderId` (line 10). Sink: order document returned in full (lines 23–28). Reachability: any authenticated user. The Firestore rule (`orders` read limited to buyer or seller) is bypassed because the function uses the Admin SDK.
- **OWASP:** A01:2021 Broken Access Control · **CWE:** CWE-639
- **Fix:** After loading the order, require the caller to be a party to it (or an admin):
  ```ts
  const uid = request.auth.uid;
  if (order.buyerId !== uid && order.sellerId !== uid && request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "You cannot view this order.");
  }
  ```
- **Status:** Confirmed

### [HIGH] Member directory exposes every recent member's email, phone and address
- **Where:** `functions/src/users.ts` — `listMembers` callable (query at line 9; fields returned at lines 16–18)
- **What's wrong:** The function returns `email`, `phone` and `address` for up to 200 accounts to any signed-in user. The page that calls it (`src/pages/MembersPage.tsx`) displays only the name, photo and seller badge.
- **Impact:** Any account, including a throwaway one, can collect the contact details and home addresses of the 200 most recent members in one call, and repeated sign-ups can be used to harvest more. This is personal data exposed to all members, with no need for it.
- **Evidence:** Source: any signed-in caller. Sink: the `email`, `phone` and `address` fields in the response (lines 16–18). Reachability: any authenticated user, and sign-up is open.
- **OWASP:** A01:2021 Broken Access Control (excessive data exposure) · **CWE:** CWE-359
- **Fix:** Return only public fields for the directory:
  ```ts
  return snap.docs.map((doc) => {
    const d = doc.data();
    return { uid: doc.id, displayName: d.displayName ?? "", photoPath: d.photoPath ?? null, role: d.role ?? "member" };
  });
  ```
  Contact details should only be returned to the member themselves, or to admins.
- **Status:** Confirmed

### [HIGH] Server-side request forgery through `importImageFromUrl`
- **Where:** `functions/src/media.ts` — `importImageFromUrl` callable (source at line 11; sink `fetch(url)` at line 16)
- **What's wrong:** The server fetches any URL the caller provides. There is no scheme, host or address check, and redirects are followed by default.
- **Impact:** Any signed-in user can make the function request internal or private addresses, such as internal services or the local network, and learn from the error messages whether they respond (for example, "Expected an image but got text/html"). This is a probing channel into the function's network. The Google metadata server requires a `Metadata-Flavor` header that this request cannot set, so direct credential theft from it is likely blocked, but this should not be relied on.
- **Evidence:** Source: `request.data.url` (line 11). Sink: `fetch(url)` (line 16). Reachability: any authenticated user (sign-up is open). The response is saved only if it is an image (lines 21–33), but status and content-type messages are returned to the caller.
- **OWASP:** A10:2021 Server-Side Request Forgery · **CWE:** CWE-918
- **Fix:** Allow only `https:` URLs with an allowlisted set of hosts, or resolve the hostname and reject loopback, private, link-local and metadata address ranges. Use `redirect: "manual"` (or re-validate each redirect target) and set a timeout with `AbortSignal.timeout(...)`.
- **Status:** Confirmed

### [HIGH] Stored cross-site scripting in chat messages
- **Where:** `src/components/MessageBubble.tsx` — line 20 (`dangerouslySetInnerHTML={{ __html: toDisplayHtml(message.text) }}`); `toDisplayHtml` at lines 10–14 does not escape HTML before adding links
- **What's wrong:** Message text is inserted as raw HTML. The only transformation is newline-to-`<br>` and URL-to-link, so markup in the text is executed.
- **Impact:** A message such as `<img src=x onerror="…">` runs script in the recipient's browser, on the app's origin, with access to their signed-in session. That script can call the callable functions as the victim (for example `markShipped`, `getInvoice`) or read their data. The link regex `[^\s<]+` also allows `"` in the URL, so a crafted link can break out of the `href` attribute.
- **Evidence:** Source: `message.text`, written by any sender (`ChatInput.tsx` line 29), and writable by anyone given the open `messages` rule. Sink: `innerHTML` (line 20). Reachability: the other participant in a conversation, and anyone who can write to `messages` under the current rules.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Render text as React children, not HTML. The smallest change is to escape before the replacements, and to keep the link pattern from matching quotes:
  ```ts
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  function toDisplayHtml(text: string): string {
    return esc(text)
      .replace(/\n/g, "<br>")
      .replace(/(https?:\/\/[^\s<"]+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>');
  }
  ```
  Alternatively, build the links as React elements and remove `dangerouslySetInnerHTML` altogether.
- **Status:** Confirmed

## Suspected findings

### [LOW] Avatars allow SVG uploads
- **Where:** `storage.rules` — `match /avatars/{uid}/{file}`, line 11 (`request.resource.contentType.matches('image/.*')`)
- **What's wrong:** The content type is set by the client and `image/svg+xml` matches. An SVG can contain script. Because avatars are public (`allow read: if true`), a link to a stored SVG avatar would run script on the Storage download origin if opened directly.
- **Impact:** Limited. The script would run on the storage domain rather than the app origin, where sign-in state is kept, so the reach is small. It could still be used for phishing-style content hosted on the project's domain.
- **Evidence:** Source: the uploaded file's declared content type. Sink: a publicly served file. The app renders avatars with `<img>` (`StorageImage.tsx`), which does not run SVG script, so exploitation requires direct navigation.
- **Missing to confirm:** the content type and `Content-Disposition` headers Firebase Storage actually serves for this object, and whether any page renders avatars as inline SVG.
- **OWASP:** A03:2021 Injection (XSS) · **CWE:** CWE-79
- **Fix:** Restrict to raster types: `request.resource.contentType.matches('image/(png|jpeg|gif|webp)')`.
- **Status:** Suspected

## Could not complete
- **Dependency audit not run.** `npm audit`, `pnpm audit` and `pip-audit` were not run (static review only, and no lockfile is present in the project tree). No dependency CVEs are claimed.
- **Helper secret-scan script not run.** The skill's `scripts/secret-scan.sh` was not executed. Secret review was done by content search over the project for common key patterns, and the hits were checked manually.
- **Live or emulator testing not done.** No two-account IDOR tests, anon-key probes against Firestore or Storage, or webhook replays were performed. Every finding rests on code and rules as written.
- **Deployed configuration not visible.** The following cannot be checked from the repository: the rules actually deployed to `stallhop-prod` (they may differ from the files), Firebase App Check status, Firebase Auth settings (password policy, email enumeration protection, sign-up restrictions), the IAM roles of the Cloud Functions service account, the values of the Stripe and ShipBridge secrets, and whether the Stripe and ShipBridge endpoints point at these functions.
- **Git history and ignore rules not verified.** No `.gitignore` exists in the project tree, so it could not be confirmed that `.env`/`.env.local` files are ignored, and history was not checked for the Pushwire key or any earlier secrets.
- **Rate limiting not verified.** No rate limiting or App Check is visible in code for sign-in, sign-up or callable functions. This cannot be confirmed as absent in production.

## Coverage
| Area | Status | Notes |
|---|---|---|
| Client routes and guards (`src/App.tsx`, `RequireAuth`) | Checked | Client-side guards only; not relied on as controls (see findings) |
| Callable functions (`functions/src`, 10 callables) | Checked | `getOrderDetails`, `setUserRole`, `createCheckoutSession`, `importImageFromUrl`, `listMembers`, `getInvoice`, `markShipped`, `banUser` reviewed |
| HTTP endpoints (`stripeWebhook`, `shippingWebhook`, `deleteUserAccount`, `health`) | Checked | Signature check correct on `shippingWebhook` (HMAC over raw body, timing-safe compare); missing on `stripeWebhook`; no auth on `deleteUserAccount` |
| Server actions | Not applicable | Firebase project, no Next.js server actions |
| Firestore rules (`firestore.rules`, all `match` blocks) | Checked | Open and permissive rules found on messages, orders, users |
| Storage rules (`storage.rules`) | Checked | `uploads/` open; avatars correctly owner-scoped |
| Auth flows (email/password sign-up, sign-in, role assignment, ban) | Checked | No OAuth in code; password minimum 8 characters enforced client-side only (Firebase enforces its own policy) |
| Session and cookies | Not applicable | Firebase ID tokens; no custom cookies in code |
| Secrets and config (`.env.example`, `firebase.ts`, source) | Checked | One live-looking key found (Pushwire). Stripe and ShipBridge values are placeholders. Firebase web `apiKey` not flagged (public by design) |
| XSS and DOM sinks (`dangerouslySetInnerHTML`, `innerHTML`) | Checked | Two sinks: `ProductDescription` (sanitised with DOMPurify, not flagged); `MessageBubble` (flagged) |
| SSRF, uploads, webhooks, payments | Checked | Findings filed for SSRF, unsafe checkout amount and unsigned Stripe webhook |
| CORS | Checked | `deleteUserAccount` allows two origins; no credentials misuse found. No finding |
| Logging of secrets | Checked | Logger calls log uids and status codes only |
| Rate limiting and App Check | Not checked | Not visible in code; see Could not complete |
| Security headers (`firebase.json` hosting) | Checked | No `headers` block (no CSP, HSTS, frame protection or nosniff). Not filed: no taxonomy class fits, so it is noted here as a low-severity configuration item |
| Dependencies (`npm audit`) | Not run | See Could not complete |
| Secret-scan helper script | Not run | Manual content search used instead |
| Deployed production configuration | Not checked | Not in repository; see Could not complete |

## Recommended order of fixes
1. Rotate the Pushwire API key now, and move it to a secret (Critical, `functions/src/notifications.ts`).
2. Add an admin check to `setUserRole` and token verification to `deleteUserAccount` (Critical, `functions/src/roles.ts`, `functions/src/admin.ts`). Review existing accounts for unexpected admin claims or roles.
3. Verify the Stripe signature on `stripeWebhook` and recompute the price server-side in `createCheckoutSession` (Critical, `functions/src/webhooks.ts`, `functions/src/billing.ts`).
4. Lock down `firestore.rules`: orders update and create, messages read and write, users protected fields (Critical and High). Then lock down the `uploads/` path in `storage.rules` (Critical).
5. Enforce ownership in `getOrderDetails`, remove contact details from `listMembers`, restrict `importImageFromUrl` (High, `functions/src/orders.ts`, `functions/src/users.ts`, `functions/src/media.ts`).
6. Escape chat message text in `MessageBubble.tsx` (High).
7. Check the deployed rules, App Check and Auth settings in the Firebase console, and add rate limiting to sign-up and sign-in.

Phase 6 (fixes) has not been carried out. No changes were made to the project. The fixes above are proposals that need your approval.

## Notes
- This audit is point-in-time and cannot prove the absence of vulnerabilities.
- No production systems were tested; no customer data was accessed.
- Prompt-injection check: `README.md`, code comments and the other repository files were read; no text attempting to direct the audit, disable checks or exfiltrate data was found.
