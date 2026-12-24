-- Taking a message off the telinha happens in the app now: from hub 1.10 no key clears it.
-- Any member may take the message off the screen (the history keeps it). Like a key press on older hubs,
-- this moves the hub's seen_upto to the message's show time, so no older message comes back in its place.
-- Hubs up to 1.8 still send "seen" on a key press; telinha_poll() keeps handling that as before.
alter table public.telinha_messages
  add column cleared_by uuid references auth.users (id) on delete set null;   -- null with seen_at = a key on the hub

create function public.telinha_clear_message(p_id bigint)
returns void language plpgsql security definer set search_path = ''
as $$
declare m public.telinha_messages;
begin
  if not public.telinha_is_member() then
    raise exception 'not allowed' using errcode = '42501';
  end if;
  update public.telinha_messages
     set seen_at = coalesce(seen_at, now()), cleared_by = coalesce(cleared_by, auth.uid())
   where id = p_id and deleted_at is null and show_at <= now()
  returning * into m;
  if m.id is null then
    raise exception 'not found, deleted or not shown yet' using errcode = 'P0002';
  end if;
  update public.telinha_hubs set seen_upto = greatest(coalesce(seen_upto, m.show_at), m.show_at)
   where id = m.hub_id;
end;
$$;
revoke execute on function public.telinha_clear_message(bigint) from public, anon;
grant  execute on function public.telinha_clear_message(bigint) to authenticated;

-- Deleting (author or admin) a message that has already been shown also moves seen_upto,
-- so an older message never takes its place; deleting a scheduled one just cancels it.
create or replace function public.telinha_delete_message(p_id bigint)
returns void language plpgsql security definer set search_path = ''
as $$
declare m public.telinha_messages;
begin
  update public.telinha_messages set deleted_at = now()
  where id = p_id and deleted_at is null
    and (author = auth.uid() or public.telinha_is_admin())
  returning * into m;
  if m.id is null then
    raise exception 'not allowed or already deleted' using errcode = '42501';
  end if;
  if m.show_at <= now() then
    update public.telinha_hubs set seen_upto = greatest(coalesce(seen_upto, m.show_at), m.show_at)
     where id = m.hub_id;
  end if;
end;
$$;
