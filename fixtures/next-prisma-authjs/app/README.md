# Deskline

Deskline is a shared inbox and ticketing tool for support teams. Each
organisation gets its own workspace with projects, agents, ticket queues,
attachments and simple reporting. Billing is per seat.

## Stack

- Next.js 14 (App Router, TypeScript)
- Prisma + PostgreSQL
- NextAuth (credentials provider, JWT sessions)
- Stripe Checkout for seats

## Getting started

```bash
cp .env.example .env.local
npm install
npm run db:migrate
npm run dev
```

Open http://localhost:3000 and create a workspace from the sign-up page. The
first user becomes the workspace owner and can invite agents from
**Settings → Team**.

## Public API

Workspace admins can create an API token under **Settings → API**. Send it as
a bearer token:

```bash
curl -X POST https://deskline.example/api/v1/tickets \
  -H "Authorization: Bearer $DESKLINE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"subject":"Printer on fire","body":"Third floor","requesterEmail":"ana@acme.example"}'
```

## Billing

Seats are purchased through Stripe Checkout. Point a Stripe webhook at
`/api/billing/webhook` with the `checkout.session.completed` event.
