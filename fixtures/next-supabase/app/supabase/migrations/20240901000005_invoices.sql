create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  stripe_invoice_id text not null unique,
  amount_paid integer not null,
  currency text not null default 'usd',
  status text not null,
  hosted_invoice_url text,
  period_start timestamptz,
  period_end timestamptz,
  created_at timestamptz not null default now()
);

create index invoices_user_id_idx on public.invoices (user_id);
