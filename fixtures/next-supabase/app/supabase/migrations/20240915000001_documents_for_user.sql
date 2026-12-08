create or replace function public.documents_for_user(target_user uuid)
returns setof public.documents
language sql
stable
security definer
as $$
  select *
  from public.documents
  where user_id = target_user
  order by updated_at desc;
$$;

grant execute on function public.documents_for_user(uuid) to anon, authenticated;
