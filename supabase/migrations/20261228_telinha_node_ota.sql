-- Sensor node updates over Wi-Fi (hub 1.11, node 1.1): the hub reports each node's firmware code and the
-- result of its last update, and relays a node image when one is offered for that hub.
-- Offers are set by hand per hub (like ota_*), from the private telinha-firmware bucket; the edge function
-- signs a 1 h URL per poll. Code = major*1000 + minor*10 + test number, +32768 for a bench build; 1010 = node 1.1.
alter table public.telinha_hubs
  add column n1_fw integer, add column n2_fw integer,               -- node firmware code as last reported
  add column n1_upd smallint, add column n2_upd smallint,           -- last update result: 0 installed, 1-8 failure
  add column n1_try integer, add column n2_try integer,             -- update attempts
  add column ota1_code integer, add column ota1_url text,           -- offer for node 1 (indoor)
  add column ota1_sha256 text check (ota1_sha256 is null or ota1_sha256 ~ '^[0-9a-f]{64}$'),
  add column ota1_size integer,
  add column ota2_code integer, add column ota2_url text,           -- offer for node 2 (outdoor)
  add column ota2_sha256 text check (ota2_sha256 is null or ota2_sha256 ~ '^[0-9a-f]{64}$'),
  add column ota2_size integer;

grant select (n1_fw, n2_fw, n1_upd, n2_upd, n1_try, n2_try, ota1_code, ota2_code) on public.telinha_hubs to authenticated;

alter table public.telinha_health
  add column n1fw integer, add column n2fw integer,
  add column n1upd smallint, add column n2upd smallint,
  add column n1try integer, add column n2try integer;

-- telinha_poll(): also node firmware, update results and node offers
create or replace function public.telinha_poll(p_key text, p_have bigint, p_seen bigint, p_status jsonb)
returns jsonb language plpgsql security definer set search_path = ''
as $$
declare
  hub   public.telinha_hubs;
  msg   record;
  plant public.telinha_plants;
  s     jsonb := coalesce(p_status, '{}'::jsonb);
  seen_show timestamptz;
  v_adv text := case when (p_status ->> 'adv') ~ '^[a-z_]{1,16}$' then p_status ->> 'adv' end;
  v_txt text := nullif(left(regexp_replace(coalesce(p_status ->> 'advtxt', ''), '[[:cntrl:]]', '', 'g'), 40), '');
  v_why text := nullif(left(regexp_replace(coalesce(p_status ->> 'advwhy', ''), '[[:cntrl:]]', '', 'g'), 100), '');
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
      uptime_s   = coalesce(public.bounded_int(s ->> 'up', 0, 2147483647), uptime_s),
      -- Window advice exactly as the hub shows it (adv = state token, advtxt = headline, advwhy = reason)
      adv_since  = case when adv is distinct from v_adv and v_adv is not null then now() else adv_since end,
      adv        = coalesce(v_adv, adv),
      adv_txt    = case when v_adv is not null then v_txt else adv_txt end,
      adv_why    = case when v_adv is not null then v_why else adv_why end,
      adv_at     = case when v_adv is not null then now() else adv_at end,
      -- Nodes: last packet the hub received, its signal, and battery where it can be measured
      n1_seen_at = coalesce(now() - make_interval(secs => public.bounded_int(s ->> 'n1age', 0, 2592000)), n1_seen_at),
      n2_seen_at = coalesce(now() - make_interval(secs => public.bounded_int(s ->> 'n2age', 0, 2592000)), n2_seen_at),
      n1_rssi    = case when s ? 'n1age' then coalesce(public.bounded_int(s ->> 'n1rssi', -127, 0)::smallint, n1_rssi) else n1_rssi end,
      n2_rssi    = case when s ? 'n2age' then coalesce(public.bounded_int(s ->> 'n2rssi', -127, 0)::smallint, n2_rssi) else n2_rssi end,
      hub_mv     = case when s ? 'hubmv' then public.bounded_int(s ->> 'hubmv', 2500, 5500)::smallint else hub_mv end,
      n1_mv      = case when s ? 'n1mv'  then public.bounded_int(s ->> 'n1mv',  2500, 5500)::smallint else n1_mv end,
      n2_mv      = case when s ? 'n2mv'  then public.bounded_int(s ->> 'n2mv',  2500, 5500)::smallint else n2_mv end,
      -- Nodes' firmware (code = major*1000 + minor*10 + test, +32768 for a bench build) and last update result
      n1_fw      = case when s ? 'n1fw' then public.bounded_int(s ->> 'n1fw', 0, 99999) else n1_fw end,
      n2_fw      = case when s ? 'n2fw' then public.bounded_int(s ->> 'n2fw', 0, 99999) else n2_fw end,
      n1_upd     = coalesce(public.bounded_int(s ->> 'n1upd', 0, 255)::smallint, n1_upd),
      n2_upd     = coalesce(public.bounded_int(s ->> 'n2upd', 0, 255)::smallint, n2_upd),
      n1_try     = coalesce(public.bounded_int(s ->> 'n1try', 0, 1000000), n1_try),
      n2_try     = coalesce(public.bounded_int(s ->> 'n2try', 0, 1000000), n2_try),
      status_at  = now()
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
                                       n1rx, n1lost, n2rx, n2lost, wdis, pfail, ffail, rerr, stk,
                                       n1age, n2age, n1rssi, n2rssi, hubmv, n1mv, n2mv,
                                       n1fw, n2fw, n1upd, n2upd, n1try, n2try)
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
            public.bounded_int(s ->> 'stk', 0, 2147483647),
            public.bounded_int(s ->> 'n1age', 0, 2592000), public.bounded_int(s ->> 'n2age', 0, 2592000),
            public.bounded_int(s ->> 'n1rssi', -127, 0)::smallint, public.bounded_int(s ->> 'n2rssi', -127, 0)::smallint,
            public.bounded_int(s ->> 'hubmv', 2500, 5500)::smallint,
            public.bounded_int(s ->> 'n1mv', 2500, 5500)::smallint, public.bounded_int(s ->> 'n2mv', 2500, 5500)::smallint,
            public.bounded_int(s ->> 'n1fw', 0, 99999), public.bounded_int(s ->> 'n2fw', 0, 99999),
            public.bounded_int(s ->> 'n1upd', 0, 255)::smallint, public.bounded_int(s ->> 'n2upd', 0, 255)::smallint,
            public.bounded_int(s ->> 'n1try', 0, 1000000), public.bounded_int(s ->> 'n2try', 0, 1000000))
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
              jsonb_build_object('ver', hub.ota_ver, 'url', hub.ota_url, 'sha256', hub.ota_sha256, 'size', hub.ota_size) end,
    -- Node updates, relayed by the hub: only while the node reports a version and it differs from the offer
    'ota1', case when hub.ota1_code is not null and public.bounded_int(s ->> 'n1fw', 0, 99999) is distinct from null
                  and public.bounded_int(s ->> 'n1fw', 0, 99999) <> hub.ota1_code then
              jsonb_build_object('code', hub.ota1_code, 'url', hub.ota1_url, 'sha256', hub.ota1_sha256, 'size', hub.ota1_size) end,
    'ota2', case when hub.ota2_code is not null and public.bounded_int(s ->> 'n2fw', 0, 99999) is distinct from null
                  and public.bounded_int(s ->> 'n2fw', 0, 99999) <> hub.ota2_code then
              jsonb_build_object('code', hub.ota2_code, 'url', hub.ota2_url, 'sha256', hub.ota2_sha256, 'size', hub.ota2_size) end
  )) || jsonb_build_object('msg', msg.id);
end;
$$;

revoke execute on function public.telinha_poll(text, bigint, bigint, jsonb) from public, anon, authenticated;
grant  execute on function public.telinha_poll(text, bigint, bigint, jsonb) to service_role;
