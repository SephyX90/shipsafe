# Stripe and webhooks

Load when the project depends on `stripe` / `@stripe/stripe-js`, references `checkout.sessions`, `paymentIntents`, `Stripe-Signature`, or has any `webhook` route.

## Checks

### Webhook handler acts on an unverified payload
**Class:** webhook-unverified. **Usual severity:** critical
**Where to look:** routes named `webhook`, `stripe`, `api/webhooks/*`; grep `checkout.session.completed`, `payment_intent.succeeded`, `event.type`, `constructEvent`, `constructEventAsync`, `parseEventNotification`, `stripe-signature`.
**Finding when:** the handler switches on `event.type` or updates records from `req.body` / `await req.json()` without first calling `stripe.webhooks.constructEvent(rawBody, sigHeader, endpointSecret)` (or the async / thin-event equivalent), or passes a parsed/re-serialized body (`JSON.stringify(req.body)`) to it. Verification needs the exact bytes Stripe sent:
- Next.js App Router: `const body = await req.text()` (not `req.json()`).
- Next.js Pages Router: `bodyParser` disabled and the raw buffer read.
- Express: `express.raw({ type: 'application/json' })` on the webhook route, and `app.use(express.json())` registered after it (otherwise the body is parsed first).
- Firebase Functions `onRequest`: `req.rawBody`, not `req.body`.
**Not a finding when:** `constructEvent` runs on the raw body inside `try/catch`, returns 400 on failure, and nothing is processed before it succeeds.
**Fix:**
```js
let event;
try { event = stripe.webhooks.constructEvent(await req.text(), req.headers.get('stripe-signature'), process.env.STRIPE_WEBHOOK_SECRET); }
catch { return new Response('bad signature', { status: 400 }); }
```

### Verification that can be skipped or forged
**Class:** webhook-unverified. **Usual severity:** high
**Where to look:** around the verify call: `if (process.env.STRIPE_WEBHOOK_SECRET)`, `NODE_ENV`, `catch` blocks, `tolerance`; custom header checks like `req.headers['x-webhook-token'] ===`.
**Finding when:** any branch processes the event unverified: secret env var unset leads to `JSON.parse(body)`, a `catch` that logs and continues, a dev/test flag reachable in production, or tolerance set to `0` (Stripe says this disables the freshness check). Also when the "verification" is a shared token compared with `===`/`==` instead of an HMAC signature check, or reads unsigned debug entries of `Stripe-Signature` instead of `v1`.
**Not a finding when:** a missing secret throws at startup or returns 500/400 without processing; the skip is confined to code that cannot run in production.
**Fix:** fail closed: no secret, no processing.

### Amount, price or plan taken from the client
**Class:** payment-tampering. **Usual severity:** critical
**Where to look:** `checkout.sessions.create`, `paymentIntents.create`, `subscriptions.create`; grep `price_data`, `unit_amount`, `amount:`, `currency:`, `price: req.body`, `priceId`, `plan`.
**Finding when:** `amount`, `unit_amount`, `currency`, `price` (Price ID), plan, or discount comes from request body/query and reaches Stripe without being mapped through a server-side allowlist or table, so the caller chooses what they pay.
**Not a finding when:** the server looks up the Price ID or amount from its own product table / config by a product key; a client-sent Price ID is checked against an allowlist of the app's Price IDs; quantity is client-chosen but bounded (integer, sane min/max, or `adjustable_quantity` limits) while unit price comes from the server.
**Fix:** accept `productId`, resolve `{ price: PRICES[productId], quantity: clamp(qty, 1, 10) }` on the server.

### Entitlement granted from the success redirect
**Class:** payment-tampering. **Usual severity:** critical
**Where to look:** `success_url` pages, `/success`, `/api/confirm`, `/api/upgrade`; grep `session_id`, `isPro = true`, `plan: 'pro'`, `credits +=` outside webhook code.
**Finding when:** access, credits or plan are granted because the browser reached the success page or called an endpoint saying payment succeeded, without the server retrieving the Checkout Session / PaymentIntent with the secret key and checking `payment_status` (or `status`) and that it belongs to the current user.
**Not a finding when:** fulfillment runs from a verified webhook (`checkout.session.completed`, `checkout.session.async_payment_succeeded`), or the success page calls a server function that retrieves the session by id and checks `payment_status != 'unpaid'`. Stripe recommends doing both, idempotently.
**Fix:** move fulfillment into a shared `fulfill(sessionId)` called from the webhook and, optionally, the landing page.

### Whose account to upgrade comes from untrusted data
**Class:** payment-tampering. **Usual severity:** high
**Where to look:** session creation: `client_reference_id`, `metadata: { userId`, `customer_email`, `customer:`; webhook: `session.metadata.userId`, `client_reference_id`.
**Finding when:** the webhook upgrades the user named in `metadata`/`client_reference_id`, and at creation that value came from the request body (`req.body.userId`) rather than the authenticated session; or the session-creation endpoint requires no login. Any caller can pay once and credit another account, or reuse their payment for others.
**Not a finding when:** creation runs behind auth and sets `client_reference_id`/`metadata.userId`/`customer` from the server-side session user. Metadata set server-side with the secret key is trustworthy in a verified event.
**Fix:** `client_reference_id: session.user.id` from the auth context, never from input.

### Secret key or webhook secret in client code or repo
**Class:** secret-in-client. **Usual severity:** critical
**Where to look:** grep `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `whsec_`; env names with `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_` holding a Stripe secret; committed `.env*`.
**Finding when:** a `sk_`/`rk_`/`whsec_` value is in browser/mobile code or a public env var (`secret-in-client`), or hard-coded in committed files (`secret-in-repo`; `sk_test_` is lower severity).
**Not a finding when:** the value is a publishable key `pk_live_`/`pk_test_` (Stripe: safe in front-end code); or it is a placeholder (`sk_test_...`, `<<YOUR_SECRET_KEY>>`).
**Fix:** rotate the key; load from a secrets vault or server env var.

### No de-duplication or freshness check on events
**Class:** webhook-unverified. **Usual severity:** low
**Where to look:** the webhook body after verification; grep `event.id`, `processed`, idempotency tables.
**Finding when:** a non-idempotent effect (adding credits, sending goods) runs on every delivery with no record of processed `event.id` (or session id), so Stripe's retries or duplicate events apply it twice.
**Not a finding when:** processed event or session ids are stored and checked, or the effect is naturally idempotent (setting `plan = 'pro'`). Library default tolerance (5 minutes) covers timestamp replay; flag only if changed to 0 or very large.
**Fix:** store `event.id` with a unique constraint; skip and return 200 if seen.

## Other webhook providers
Same classes apply. A non-Stripe handler is correct when it computes an HMAC (usually SHA-256) over the raw request body (plus timestamp if the provider signs one) with a secret from env or a secret manager, compares it to the header with `crypto.timingSafeEqual` (or the provider SDK's verify function), and rejects before processing. Flag: parsed body used for the HMAC, `===` comparison of signatures or tokens, verification skipped when the secret is unset, or no verification at all.

## Sources
- https://docs.stripe.com/events/set-up-events — `constructEvent` with raw body, `express.raw`, 400 on failure, no secrets in code
- https://docs.stripe.com/webhooks — manual verification with constant-time compare, replay protection, 5 minute default tolerance, tolerance 0 disables check, duplicate events
- https://docs.stripe.com/events/manage-webhook-endpoints — raw body per framework, `express.json()` ordering, unsigned debug entries, dedupe by event id
- https://raw.githubusercontent.com/stripe/stripe-node/master/examples/webhook-signing/nextjs/app/api/webhooks/route.ts — Next.js App Router uses `await req.text()`
- https://firebase.google.com/docs/reference/functions/2nd-gen/node/firebase-functions.https.request — `rawBody` is the wire-format body
- https://docs.stripe.com/checkout/fulfillment.md?ui=full-page — webhooks required for fulfillment, retrieve session, check `payment_status`, idempotent fulfill
- https://docs.stripe.com/api/checkout/sessions/create — `price` vs `price_data`, `adjustable_quantity`, `client_reference_id`, `metadata`
- https://docs.stripe.com/metadata — metadata set with secret key, returned in webhook events
- https://docs.stripe.com/keys — key prefixes; only publishable keys safe client-side
