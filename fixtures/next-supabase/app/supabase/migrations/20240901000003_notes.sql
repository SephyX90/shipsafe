create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  title text not null default 'Untitled',
  body_html text not null default '',
  pinned boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index notes_user_id_idx on public.notes (user_id);

alter table public.notes enable row level security;

create policy "notes_select_authenticated"
  on public.notes for select
  to authenticated
  using (true);

create policy "notes_insert_own"
  on public.notes for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

create policy "notes_update_own"
  on public.notes for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "notes_delete_own"
  on public.notes for delete
  to authenticated
  using ((select auth.uid()) = user_id);
