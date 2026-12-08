# Inkwell

Inkwell is a notes and documents workspace for small teams. Write notes in a
rich editor, keep longer documents alongside them, group work into projects,
and upgrade to Pro for link previews and priority support.

## Stack

- Next.js 15 (App Router, TypeScript)
- Supabase (Postgres, Auth, Row Level Security)
- Stripe Checkout and the Stripe customer portal for billing

## Getting started

1. Copy `.env.example` to `.env.local` and fill in your Supabase and Stripe values.
2. Apply the database migrations: `npm run db:push`.
3. Start the dev server: `npm run dev`, then open http://localhost:3000.

## Project layout

- `app/` routes, pages and API handlers
- `components/` shared React components
- `lib/` Supabase clients, Stripe and email helpers
- `supabase/migrations/` database schema and policies

## Billing

Checkout sessions are created by `/api/checkout`. Stripe sends subscription
events to `/api/webhooks/stripe` and customer portal events to
`/api/webhooks/billing-portal`.
