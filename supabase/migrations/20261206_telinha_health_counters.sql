-- More health counters from "hub 1.3": node packets, Wi-Fi drops, failures, panel errors, cloud task stack.
-- All counters are since boot, so they restart at 0 after a reboot.
alter table public.telinha_health
  add column n1rx   integer, add column n1lost integer,
  add column n2rx   integer, add column n2lost integer,
  add column wdis   integer,    -- Wi-Fi disconnects
  add column pfail  integer,    -- poll failures
  add column ffail  integer,    -- forecast failures
  add column rerr   integer,    -- panel refresh errors
  add column stk    integer;    -- cloud task's minimum free stack, bytes

-- Same columns as before, in the same order, with the new ones appended (so no drop is needed)
create or replace view public.telinha_health_daily with (security_invoker = true) as
with h as (
  select h.*, (h.ts at time zone coalesce(hb.timezone, 'Europe/Paris'))::date as day,
         lag(h.boots) over w as prev_boots, lag(h.up) over w as prev_up
  from public.telinha_health h join public.telinha_hubs hb on hb.id = h.hub_id
  window w as (partition by h.hub_id order by h.ts)
)
select hub_id, day, count(*) as polls,
       min(heapmin) as heapmin_min, max(heapmin) as heapmin_max, min(heapblk) as heapblk_min,
       count(*) filter (where boots is distinct from prev_boots and prev_boots is not null
                        or up < prev_up) as reboots,
       string_agg(distinct fw, ', ') as fw,
       min(stk) as stk_min,
       max(n1lost) as n1lost_max, max(n2lost) as n2lost_max, max(wdis) as wdis_max,
       max(pfail) as pfail_max, max(ffail) as ffail_max, max(rerr) as rerr_max,
       max(n1rx) as n1rx_max, max(n2rx) as n2rx_max
from h group by hub_id, day;
grant select on public.telinha_health_daily to authenticated;
revoke all on public.telinha_health_daily from anon;

-- telinha_poll(): health row now also takes the counters
create or replace function public.telinha_poll(p_key text, p_have bigint, p_seen bigint, p_status jsonb)
returns jsonb language plpgsql security definer set search_path = ''
as $$
declare
  hub   public.telinha_hubs;
  msg   record;
  plant public.telinha_plants;
  s     jsonb := coalesce(p_status, '{}'::jsonb);
  seen_show timestamptz;
begin
  select * into hub from public.telinha_hubs
  where key_hash = encode(extensions.digest(coalesce(p_key, ''), 'sha256'), 'hex');
  if hub.id is null then
    raise exception 'invalid device credentials' using errcode = '28000';
  end if;

  if p_seen is not null then
    update public.telinha_messages set seen_at = coalesce(seen_at, now())
    where id = p_seen and hub_id = hub.id
    returning show_at into seen_show;
    if seen_show is not null then
      update public.telinha_hubs set seen_upto = greatest(coalesce(seen_upto, seen_show), seen_show)
      where id = hub.id returning * into hub;
    end if;
  end if;

  update public.telinha_hubs
  set last_seen_at = now(),
      fw_version = coalesce(left(s ->> 'fw', 40), fw_version),
      rssi_dbm   = coalesce(public.bounded_int(s ->> 'rssi', -127, 0)::smallint, rssi_dbm),
      uptime_s   = coalesce(public.bounded_int(s ->> 'up', 0, 2147483647), uptime_s)
  where id = hub.id;

  if coalesce(s ->> 'tin', s ->> 'rin', s ->> 'tout', s ->> 'rout', s ->> 'co2') is not null then
    insert into public.telinha_readings (hub_id, ts, tin, rin, tout, rout, co2)
    values (hub.id, date_trunc('second', now()),
            public.plain_real(s ->> 'tin'), public.plain_real(s ->> 'rin'),
            public.plain_real(s ->> 'tout'), public.plain_real(s ->> 'rout'), public.plain_real(s ->> 'co2'))
    on conflict do nothing;
  end if;

  if coalesce(s ->> 'heap', s ->> 'heapmin', s ->> 'heapblk', s ->> 'psram', s ->> 'boots', s ->> 'rst', s ->> 'stk') is not null then
    insert into public.telinha_health (hub_id, ts, fw, up, boots, rst, heap, heapmin, heapblk, psram, rssi,
                                       n1rx, n1lost, n2rx, n2lost, wdis, pfail, ffail, rerr, stk)
    values (hub.id, date_trunc('second', now()), left(s ->> 'fw', 40),
            public.bounded_int(s ->> 'up', 0, 2147483647), public.bounded_int(s ->> 'boots', 0, 2147483647),
            case when (s ->> 'rst') ~ '^[A-Za-z0-9_-]{1,24}$' then s ->> 'rst' end,
            public.bounded_int(s ->> 'heap', 0, 2147483647), public.bounded_int(s ->> 'heapmin', 0, 2147483647),
            public.bounded_int(s ->> 'heapblk', 0, 2147483647), public.bounded_int(s ->> 'psram', 0, 2147483647),
            public.bounded_int(s ->> 'rssi', -127, 0)::smallint,
            public.bounded_int(s ->> 'n1rx', 0, 2147483647), public.bounded_int(s ->> 'n1lost', 0, 2147483647),
            public.bounded_int(s ->> 'n2rx', 0, 2147483647), public.bounded_int(s ->> 'n2lost', 0, 2147483647),
            public.bounded_int(s ->> 'wdis', 0, 2147483647), public.bounded_int(s ->> 'pfail', 0, 2147483647),
            public.bounded_int(s ->> 'ffail', 0, 2147483647), public.bounded_int(s ->> 'rerr', 0, 2147483647),
            public.bounded_int(s ->> 'stk', 0, 2147483647))
    on conflict do nothing;
  end if;

  select m.id, m.kind, m.bitmap, to_char(m.show_at at time zone hub.timezone, 'HH24:MI') as at
    into msg
    from public.telinha_messages m
   where m.hub_id = hub.id and m.deleted_at is null and m.seen_at is null
     and m.show_at <= now()
     and (m.expires_at is null or m.expires_at > now())
     and (hub.seen_upto is null or m.show_at > hub.seen_upto)
   order by m.show_at desc, m.id desc
   limit 1;

  select * into plant from public.telinha_plants where hub_id = hub.id;

  return jsonb_strip_nulls(jsonb_build_object(
    'msg',  msg.id,
    'kind', msg.kind,
    'at',   msg.at,
    'bmp',  case when msg.id is distinct from p_have then msg.bitmap end,
    'plants', coalesce(plant.enabled and plant.last_watered is not null
                       and (now() at time zone hub.timezone)::date - plant.last_watered >= plant.every_days, false),
    'next', hub.poll_s,
    'ota',  case when hub.ota_ver is not null and (s ->> 'fw') is not null and hub.ota_ver <> (s ->> 'fw') then
              jsonb_build_object('ver', hub.ota_ver, 'url', hub.ota_url, 'sha256', hub.ota_sha256, 'size', hub.ota_size) end
  )) || jsonb_build_object('msg', msg.id);
end;
$$;

revoke execute on function public.telinha_poll(text, bigint, bigint, jsonb) from public, anon, authenticated;
grant  execute on function public.telinha_poll(text, bigint, bigint, jsonb) to service_role;
