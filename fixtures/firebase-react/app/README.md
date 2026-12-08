# Stallhop

Stallhop is a small marketplace for independent makers. Buyers browse the
catalogue, check out with Stripe and chat with sellers about their orders.

## Stack

- React + Vite + TypeScript web client
- Firebase Auth, Firestore and Storage
- Cloud Functions for Firebase (v2) for checkout, webhooks and account tools
- Stripe Checkout for payments, ShipBridge for shipping updates

## Getting started

```bash
npm install
cd functions && npm install && cd ..
cp .env.example .env.local
npm run emulators   # in one terminal
npm run dev         # in another
```

## Project layout

```
src/                 web client
  components/        shared UI
  hooks/             Firestore and auth hooks
  pages/             routed screens
functions/src/       Cloud Functions
firestore.rules      Firestore rules
storage.rules        Storage rules
```

## Deploying

```bash
firebase functions:secrets:set STRIPE_SECRET_KEY
firebase functions:secrets:set SHIPBRIDGE_WEBHOOK_SECRET
npm run deploy
```

Point the Stripe webhook at `stripeWebhook` and the ShipBridge webhook at
`shippingWebhook`.
