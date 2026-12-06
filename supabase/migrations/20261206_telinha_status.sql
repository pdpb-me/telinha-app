-- Hub v1.1 status: the window advice as the hub shows it, and each node's last contact, signal and battery.
-- The hub sends them in its poll (all optional); the app shows the latest values from telinha_hubs,
-- and every poll also keeps them in telinha_health for soak checks.
alter table public.telinha_hubs
  add column adv        text,          -- advice state token from the hub, e.g. 'abrir', 'fechar', 'ok'
  add column adv_txt    text,          -- headline as on the hub screen
  add column adv_why    text,          -- reason line as on the hub screen
  add column adv_since  timestamptz,   -- when adv last changed
  add column adv_at     timestamptz,   -- last poll that carried adv
  add column n1_seen_at timestamptz,   -- last packet from node 1 (indoor), as reported by the hub
  add column n2_seen_at timestamptz,   -- last packet from node 2 (outdoor)
  add column n1_rssi    smallint,
  add column n2_rssi    smallint,
  add column hub_mv     smallint,      -- battery millivolts, only where the board can measure it
  add column n1_mv      smallint,
  add column n2_mv      smallint,
  add column status_at  timestamptz;   -- last poll that updated these

grant select (adv, adv_txt, adv_why, adv_since, adv_at, n1_seen_at, n2_seen_at, n1_rssi, n2_rssi,
              hub_mv, n1_mv, n2_mv, status_at) on public.telinha_hubs to authenticated;

alter table public.telinha_health
  add column n1age integer, add column n2age integer,      -- seconds since the node's last packet
  add column n1rssi smallint, add column n2rssi smallint,
  add column hubmv smallint, add column n1mv smallint, add column n2mv smallint;

-- telinha_poll(): also stores advice and node status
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
                                       n1age, n2age, n1rssi, n2rssi, hubmv, n1mv, n2mv)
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
            public.bounded_int(s ->> 'n1mv', 2500, 5500)::smallint, public.bounded_int(s ->> 'n2mv', 2500, 5500)::smallint)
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
