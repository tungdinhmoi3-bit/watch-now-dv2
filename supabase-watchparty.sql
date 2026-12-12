create extension if not exists pgcrypto with schema extensions;

create table if not exists public.watchparty_rooms (
  room_id text primary key check (room_id ~ '^[A-Z2-9]{8}$'),
  pin_hash text not null,
  owner_token_hash text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.watchparty_room_members (
  room_id text not null references public.watchparty_rooms(room_id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  client_id text not null,
  display_name text not null,
  color text not null,
  last_seen timestamptz not null default now(),
  primary key (room_id, user_id)
);

create table if not exists public.watchparty_pin_attempts (
  user_id uuid not null references auth.users(id) on delete cascade,
  room_id text not null,
  attempted_at timestamptz not null default now()
);

create table if not exists public.watchparty_queue_states (
  room_id text primary key references public.watchparty_rooms(room_id) on delete cascade,
  revision bigint not null default 0,
  payload jsonb not null,
  updated_at timestamptz not null default now()
);

alter table public.watchparty_rooms enable row level security;
alter table public.watchparty_room_members enable row level security;
alter table public.watchparty_pin_attempts enable row level security;
alter table public.watchparty_queue_states enable row level security;
revoke all on public.watchparty_rooms from anon, authenticated;
revoke all on public.watchparty_room_members from anon, authenticated;
revoke all on public.watchparty_pin_attempts from anon, authenticated;
revoke all on public.watchparty_queue_states from anon, authenticated;

create or replace function public.watchparty_create_room(
  p_room_id text,
  p_pin text,
  p_owner_token text,
  p_client_id text,
  p_display_name text,
  p_color text
) returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null
    or p_room_id !~ '^[A-Z2-9]{8}$'
    or p_pin !~ '^[0-9]{1,4}$'
    or length(p_owner_token) < 32
  then
    return false;
  end if;

  insert into public.watchparty_rooms (room_id, pin_hash, owner_token_hash)
  values (
    p_room_id,
    extensions.crypt(p_pin, extensions.gen_salt('bf')),
    extensions.crypt(p_owner_token, extensions.gen_salt('bf'))
  );

  insert into public.watchparty_room_members (
    room_id, user_id, client_id, display_name, color
  ) values (p_room_id, auth.uid(), p_client_id, p_display_name, p_color);

  return true;
exception
  when unique_violation then return false;
end;
$$;

create or replace function public.watchparty_join_room(
  p_room_id text,
  p_pin text,
  p_client_id text,
  p_display_name text,
  p_color text
) returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  room_pin_hash text;
  member_count integer;
  recent_failures integer;
begin
  if auth.uid() is null or p_pin !~ '^[0-9]{1,4}$' then
    return 'invalid';
  end if;

  select pin_hash into room_pin_hash
  from public.watchparty_rooms
  where room_id = upper(p_room_id)
  for update;

  if room_pin_hash is null then
    return 'missing';
  end if;

  delete from public.watchparty_pin_attempts
  where user_id = auth.uid()
    and room_id = upper(p_room_id)
    and attempted_at < now() - interval '15 minutes';
  select count(*) into recent_failures
  from public.watchparty_pin_attempts
  where user_id = auth.uid()
    and room_id = upper(p_room_id)
    and attempted_at >= now() - interval '15 minutes';
  if recent_failures >= 10 then
    return 'locked';
  end if;

  if extensions.crypt(p_pin, room_pin_hash) <> room_pin_hash then
    insert into public.watchparty_pin_attempts (user_id, room_id)
    values (auth.uid(), upper(p_room_id));
    return 'wrong_pin';
  end if;

  delete from public.watchparty_pin_attempts
  where user_id = auth.uid() and room_id = upper(p_room_id);
  delete from public.watchparty_room_members
  where room_id = upper(p_room_id)
    and last_seen < now() - interval '60 seconds';

  if not exists (
    select 1 from public.watchparty_room_members
    where room_id = upper(p_room_id) and user_id = auth.uid()
  ) then
    select count(*) into member_count
    from public.watchparty_room_members
    where room_id = upper(p_room_id);
    if member_count >= 10 then
      return 'full';
    end if;
  end if;

  insert into public.watchparty_room_members (
    room_id, user_id, client_id, display_name, color, last_seen
  ) values (
    upper(p_room_id), auth.uid(), p_client_id, p_display_name, p_color, now()
  )
  on conflict (room_id, user_id) do update
    set client_id = excluded.client_id,
        display_name = excluded.display_name,
        color = excluded.color,
        last_seen = now();

  return 'ok';
end;
$$;

create or replace function public.watchparty_is_owner(
  p_room_id text,
  p_owner_token text
) returns boolean
language sql
security definer
set search_path = ''
as $$
  select auth.uid() is not null
    and exists (
      select 1 from public.watchparty_rooms
      where room_id = upper(p_room_id)
        and extensions.crypt(p_owner_token, owner_token_hash) = owner_token_hash
    );
$$;

create or replace function public.watchparty_heartbeat(p_room_id text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.watchparty_room_members
  set last_seen = now()
  where room_id = upper(p_room_id) and user_id = auth.uid();
  return found;
end;
$$;

create or replace function public.watchparty_leave_room(p_room_id text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  delete from public.watchparty_room_members
  where room_id = upper(p_room_id) and user_id = auth.uid();
  delete from public.watchparty_rooms r
  where r.room_id = upper(p_room_id)
    and not exists (
      select 1 from public.watchparty_room_members m where m.room_id = r.room_id
    );
end;
$$;

create or replace function public.watchparty_kick_member(
  p_room_id text,
  p_owner_token text,
  p_target_user_id uuid
) returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.watchparty_is_owner(p_room_id, p_owner_token) then
    return false;
  end if;
  delete from public.watchparty_room_members
  where room_id = upper(p_room_id) and user_id = p_target_user_id;
  return found;
end;
$$;

create or replace function public.watchparty_get_queue_state(p_room_id text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null or not exists (
    select 1
    from public.watchparty_room_members m
    where m.room_id = upper(p_room_id)
      and m.user_id = auth.uid()
      and m.last_seen > now() - interval '60 seconds'
  ) then
    return null;
  end if;

  return coalesce(
    (select q.payload from public.watchparty_queue_states q where q.room_id = upper(p_room_id)),
    jsonb_build_object(
      'revision', 0,
      'queue', '[]'::jsonb,
      'queueVotes', '{}'::jsonb,
      'skipVotes', '[]'::jsonb
    )
  );
end;
$$;

create or replace function public.watchparty_set_queue_state(
  p_room_id text,
  p_owner_token text,
  p_payload jsonb
) returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  room_owner_hash text;
  payload_revision bigint;
  affected_rows integer;
begin
  if auth.uid() is null
    or p_payload is null
    or jsonb_typeof(p_payload) is distinct from 'object'
    or jsonb_typeof(p_payload->'queue') is distinct from 'array'
    or jsonb_typeof(p_payload->'queueVotes') is distinct from 'object'
    or jsonb_typeof(p_payload->'skipVotes') is distinct from 'array'
    or coalesce(p_payload->>'revision', '') !~ '^[0-9]{1,18}$'
    or case
      when jsonb_typeof(p_payload->'queue') = 'array'
      then jsonb_array_length(p_payload->'queue') > 50
      else true
    end
  then
    return false;
  end if;

  payload_revision := (p_payload->>'revision')::bigint;
  select r.owner_token_hash into room_owner_hash
  from public.watchparty_rooms r
  join public.watchparty_room_members m
    on m.room_id = r.room_id and m.user_id = auth.uid()
  where r.room_id = upper(p_room_id)
    and m.last_seen > now() - interval '60 seconds'
  for update of r;

  if room_owner_hash is null
    or extensions.crypt(p_owner_token, room_owner_hash) is distinct from room_owner_hash
  then
    return false;
  end if;

  insert into public.watchparty_queue_states (room_id, revision, payload, updated_at)
  values (upper(p_room_id), payload_revision, p_payload, now())
  on conflict (room_id) do update
    set revision = excluded.revision,
        payload = excluded.payload,
        updated_at = now()
    where public.watchparty_queue_states.revision < excluded.revision;

  get diagnostics affected_rows = row_count;
  return affected_rows = 1;
end;
$$;

revoke all on function public.watchparty_create_room(text,text,text,text,text,text) from public, anon;
revoke all on function public.watchparty_join_room(text,text,text,text,text) from public, anon;
revoke all on function public.watchparty_is_owner(text,text) from public, anon;
revoke all on function public.watchparty_heartbeat(text) from public, anon;
revoke all on function public.watchparty_leave_room(text) from public, anon;
revoke all on function public.watchparty_kick_member(text,text,uuid) from public, anon;
revoke all on function public.watchparty_get_queue_state(text) from public, anon;
revoke all on function public.watchparty_set_queue_state(text,text,jsonb) from public, anon;

grant execute on function public.watchparty_create_room(text,text,text,text,text,text) to authenticated;
grant execute on function public.watchparty_join_room(text,text,text,text,text) to authenticated;
grant execute on function public.watchparty_is_owner(text,text) to authenticated;
grant execute on function public.watchparty_heartbeat(text) to authenticated;
grant execute on function public.watchparty_leave_room(text) to authenticated;
grant execute on function public.watchparty_kick_member(text,text,uuid) to authenticated;
grant execute on function public.watchparty_get_queue_state(text) to authenticated;
grant execute on function public.watchparty_set_queue_state(text,text,jsonb) to authenticated;

create or replace function public.watchparty_realtime_topic_allowed()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select auth.uid() is not null and (
    realtime.topic() = 'watchparty:lobby'
    or exists (
      select 1
      from public.watchparty_room_members m
      where m.room_id = split_part(realtime.topic(), ':', 2)
        and m.user_id = auth.uid()
        and m.last_seen > now() - interval '60 seconds'
    )
  );
$$;

revoke all on function public.watchparty_realtime_topic_allowed() from public, anon;
grant execute on function public.watchparty_realtime_topic_allowed() to authenticated;

drop policy if exists "WatchParty members can receive realtime" on realtime.messages;
create policy "WatchParty members can receive realtime"
on realtime.messages for select to authenticated
using (public.watchparty_realtime_topic_allowed());

drop policy if exists "WatchParty members can send realtime" on realtime.messages;
create policy "WatchParty members can send realtime"
on realtime.messages for insert to authenticated
with check (public.watchparty_realtime_topic_allowed());
