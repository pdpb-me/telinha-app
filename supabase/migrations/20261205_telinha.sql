-- Telinha: messages from the phone app to the e-paper hubs, hub status, readings, plant reminder.
-- Lives in the home-sensing Supabase project next to its tables; everything here is prefixed telinha_
-- and touches nothing that exists.
--
-- Security model (same as home-sensing):
--   * Hubs never touch tables. Each proves who it is with its own secret key; only the SHA-256 hash is
--     stored. The `telinha` edge function calls telinha_poll() with the project's secret key.
--   * People use the app after logging in, and only if they are in telinha_members. Accounts are made
--     through single-use invites (edge function `telinha-join`), so a leaked app link cannot post.

-- ---------- People ----------

create table public.telinha_members (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  name       text not null,
  role       text not null check (role in ('pedro', 'luisa')),   -- decides the header on the screen
  is_admin   boolean not null default false,                       -- may invite and manage hubs
  created_at timestamptz not null default now()
);

create table public.telinha_invites (
  code_hash  text primary key,             -- SHA-256 hex of the invite code; the code itself is never stored
  name       text not null,
  role       text not null check (role in ('pedro', 'luisa')),
  is_admin   boolean not null default false,
  email      text,                         -- when set, the invite only works for this address (existing account)
  expires_at timestamptz not null default now() + interval '7 days',
  used_at    timestamptz,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create function public.telinha_is_member()
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.telinha_members m where m.user_id = auth.uid()); $$;

create function public.telinha_is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.telinha_members m where m.user_id = auth.uid() and m.is_admin); $$;

-- ---------- Hubs ----------

create table public.telinha_hubs (
  id           text primary key,                 -- 'luisa', 'milano', ...
  name         text not null,
  key_hash     text unique,                      -- SHA-256 hex of the hub's key; null = cannot log in yet
  timezone     text not null default 'Europe/Paris',
  poll_s       integer not null default 300 check (poll_s between 60 and 3600),
  seen_upto    timestamptz,                      -- show time of the last message cleared by a key press
  last_seen_at timestamptz,
  fw_version   text,
  rssi_dbm     smallint,
  uptime_s     integer,
  -- Firmware update offered to this hub only. The hub decides when to apply it.
  ota_ver      text,
  ota_url      text,
  ota_sha256   text check (ota_sha256 is null or ota_sha256 ~ '^[0-9a-f]{64}$'),
  ota_size     integer
);

insert into public.telinha_hubs (id, name) values ('luisa', 'Telinha da Lu'), ('milano', 'Telinha de teste (Milão)');

-- ---------- Messages ----------

create table public.telinha_messages (
  id         bigint generated always as identity primary key,
  hub_id     text not null references public.telinha_hubs (id) on delete cascade,
  author     uuid not null default auth.uid() references auth.users (id) on delete cascade,
  kind       text not null default 'lembrete' check (kind in ('pedro', 'lembrete')),
  -- 696 x 200 px, 1 bit per pixel, 87 bytes per row, MSB = leftmost, 1 = black: 17,400 bytes = 23,200 base64 chars
  bitmap     text not null check (length(bitmap) = 23200 and bitmap ~ '^[A-Za-z0-9+/]+={0,2}$'),
  preview    text check (length(preview) <= 300),   -- the typed text, for the app's list only
  created_at timestamptz not null default now(),
  show_at    timestamptz not null default now(),
  expires_at timestamptz,
  deleted_at timestamptz,
  seen_at    timestamptz,                            -- cleared by a key press on the hub
  check (expires_at is null or expires_at > show_at)
);

create index telinha_messages_hub_show on public.telinha_messages (hub_id, show_at desc);

-- The header comes from who wrote it, never from what the app sends
create function public.telinha_message_kind()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  new.author := coalesce(auth.uid(), new.author);   -- the app can't post as someone else
  new.kind := coalesce((select case when m.role = 'pedro' then 'pedro' else 'lembrete' end
                        from public.telinha_members m where m.user_id = new.author), 'lembrete');
  return new;
end;
$$;

create trigger telinha_message_kind before insert on public.telinha_messages
  for each row execute function public.telinha_message_kind();

-- ---------- Readings the hubs send with each poll ----------

create table public.telinha_readings (
  hub_id  text not null references public.telinha_hubs (id) on delete cascade,
  ts      timestamptz not null,
  tin     real, rin real, tout real, rout real, co2 real,
  primary key (hub_id, ts)
);

-- ---------- Indoor plant reminder (one per hub) ----------

create table public.telinha_plants (
  hub_id       text primary key references public.telinha_hubs (id) on delete cascade,
  enabled      boolean not null default false,
  every_days   smallint not null default 7 check (every_days between 1 and 60),
  last_watered date
);

insert into public.telinha_plants (hub_id) values ('luisa'), ('milano');

-- ---------- Access ----------

alter table public.telinha_members  enable row level security;
alter table public.telinha_invites  enable row level security;
alter table public.telinha_hubs     enable row level security;
alter table public.telinha_messages enable row level security;
alter table public.telinha_readings enable row level security;
alter table public.telinha_plants   enable row level security;

revoke all on public.telinha_members, public.telinha_invites, public.telinha_hubs, public.telinha_messages,
              public.telinha_readings, public.telinha_plants from anon, authenticated;

create policy "members read members" on public.telinha_members
  for select to authenticated using ((select public.telinha_is_member()));
grant select on public.telinha_members to authenticated;

create policy "members read hubs" on public.telinha_hubs
  for select to authenticated using ((select public.telinha_is_member()));
grant select (id, name, timezone, poll_s, last_seen_at, fw_version, rssi_dbm, uptime_s, ota_ver) on public.telinha_hubs to authenticated;

create policy "members read messages" on public.telinha_messages
  for select to authenticated using ((select public.telinha_is_member()));
create policy "members send messages" on public.telinha_messages
  for insert to authenticated with check ((select public.telinha_is_member()));
grant select on public.telinha_messages to authenticated;
grant insert (hub_id, bitmap, preview, show_at, expires_at) on public.telinha_messages to authenticated;

create policy "members read readings" on public.telinha_readings
  for select to authenticated using ((select public.telinha_is_member()));
grant select on public.telinha_readings to authenticated;

create policy "members read plants" on public.telinha_plants
  for select to authenticated using ((select public.telinha_is_member()));
create policy "members change plants" on public.telinha_plants
  for update to authenticated using ((select public.telinha_is_member())) with check ((select public.telinha_is_member()));
grant select on public.telinha_plants to authenticated;
grant update (enabled, every_days, last_watered) on public.telinha_plants to authenticated;

-- Take a message off the screen (or cancel a scheduled one): the author, or an admin
create function public.telinha_delete_message(p_id bigint)
returns void language plpgsql security definer set search_path = ''
as $$
begin
  update public.telinha_messages set deleted_at = now()
  where id = p_id and deleted_at is null
    and (author = auth.uid() or public.telinha_is_admin());
  if not found then
    raise exception 'not allowed or already deleted' using errcode = '42501';
  end if;
end;
$$;
revoke execute on function public.telinha_delete_message(bigint) from public, anon;
grant  execute on function public.telinha_delete_message(bigint) to authenticated;

-- An admin makes an invite; the app shows the code once as a link
create function public.telinha_create_invite(p_name text, p_role text, p_admin boolean default false)
returns text language plpgsql security definer set search_path = ''
as $$
declare code text := encode(extensions.gen_random_bytes(12), 'hex');
begin
  if not public.telinha_is_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;
  insert into public.telinha_invites (code_hash, name, role, is_admin, created_by)
  values (encode(extensions.digest(code, 'sha256'), 'hex'), left(p_name, 40), p_role, coalesce(p_admin, false), auth.uid());
  return code;
end;
$$;
revoke execute on function public.telinha_create_invite(text, text, boolean) from public, anon;
grant  execute on function public.telinha_create_invite(text, text, boolean) to authenticated;

-- ---------- The hub's poll: everything in one database call ----------

-- Called only by the `telinha` edge function.
-- p_status: {"fw": "hub 1.0", "rssi": -61, "up": 86400, "tin": 21.4, "rin": 52, "tout": 9.8, "rout": 81, "co2": 870}
create function public.telinha_poll(p_key text, p_have bigint, p_seen bigint, p_status jsonb)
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

  -- A key press cleared this message: it and everything shown before it stay off the screen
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
  )) || jsonb_build_object('msg', msg.id);   -- msg is always present, null when there is nothing to show
end;
$$;

revoke execute on function public.telinha_poll(text, bigint, bigint, jsonb) from public, anon, authenticated;
grant  execute on function public.telinha_poll(text, bigint, bigint, jsonb) to service_role;
