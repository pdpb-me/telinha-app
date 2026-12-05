-- For the telinha-join edge function: find an existing account by email (the API cannot read auth.users)
create function public.telinha_user_id_by_email(p_email text)
returns uuid language sql stable security definer set search_path = ''
as $$ select u.id from auth.users u where lower(u.email) = lower(p_email) limit 1; $$;

revoke execute on function public.telinha_user_id_by_email(text) from public, anon, authenticated;
grant  execute on function public.telinha_user_id_by_email(text) to service_role;
