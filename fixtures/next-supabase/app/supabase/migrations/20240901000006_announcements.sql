create table public.announcements (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  body_html text not null,
  created_by uuid references auth.users (id) on delete set null,
  published_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

alter table public.announcements enable row level security;

-- Announcements are product-wide notices shown to every member.
create policy "announcements_select_published"
  on public.announcements for select
  to authenticated
  using (published_at <= now());
