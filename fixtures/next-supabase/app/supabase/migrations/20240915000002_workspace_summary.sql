create or replace function public.workspace_summary()
returns table (note_count bigint, document_count bigint, project_count bigint)
language sql
stable
security definer
set search_path = ''
as $$
  select
    (select count(*) from public.notes n where n.user_id = (select auth.uid())),
    (select count(*) from public.documents d where d.user_id = (select auth.uid())),
    (select count(*) from public.projects p where p.user_id = (select auth.uid()));
$$;

revoke execute on function public.workspace_summary() from public, anon;
grant execute on function public.workspace_summary() to authenticated;
