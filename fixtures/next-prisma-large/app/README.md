# Cadence

Cadence is a client-work tracker for agencies: projects, tasks, comments and
files, time tracking, clients and invoices, all inside a shared workspace.

## Features

- **Workspaces** with Owner, Admin and Member roles (see `docs/permissions.md`).
- **Projects and tasks** with comments (light markdown) and file attachments.
- **Time entries** per project, rolled up into **invoices** per client.
- **Share links** that give clients a read-only view of one project.
- **Public REST API (v1)** with workspace and personal tokens (see `docs/api.md`).
- **Outgoing webhooks** for task and invoice events.
- **Billing** through Stripe, with Free, Team and Business plans.
- **Internal admin console** for Cadence staff.

## Stack

Next.js 14 (App Router), TypeScript, Prisma with PostgreSQL, NextAuth
(email and password, JWT sessions), zod, Stripe.

## Getting started

```bash
cp .env.example .env      # fill in DATABASE_URL, NEXTAUTH_SECRET, etc.
npm install
npm run db:migrate
npm run dev
```

The app runs on http://localhost:3000.

## Project layout

```
app/            Next.js routes (pages and API handlers)
components/     shared React components
lib/            server code: auth, database helpers, storage, billing, mail
prisma/         database schema
docs/           product documentation
```

API handlers wrap their logic in the guards from `lib/auth/guards.ts`
(`withAuth`, `withRole`, `withStaff`, `withCron`) or, for the public API,
`withApiToken` from `lib/auth/api-token.ts`. Page routes are protected by
`middleware.ts`.

## Scheduled jobs

Routes under `/api/cron/*` are called by the scheduler with the
`x-cron-secret` header set to `CRON_SECRET`.

## Storage

Uploaded files are stored on local disk under `STORAGE_ROOT`, one folder per
workspace. Downloads go through short-lived signed links.
