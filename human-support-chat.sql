-- ============================================================
-- 人工客服呼叫与聊天日志
-- 可重复执行：建表、RPC、权限一次完成
-- ============================================================

create table if not exists public.support_sessions (
  id uuid primary key default gen_random_uuid(),
  platform text not null check (platform in ('query', 'submit')),
  device_id text not null,
  ip text,
  status text not null default 'pending' check (status in ('pending', 'active', 'ended')),
  admin_id uuid,
  admin_email text,
  created_at timestamptz not null default now(),
  joined_at timestamptz,
  ended_at timestamptz,
  last_message_at timestamptz not null default now()
);

create table if not exists public.support_messages (
  id bigint generated always as identity primary key,
  session_id uuid not null references public.support_sessions(id) on delete cascade,
  sender text not null check (sender in ('user', 'admin', 'system')),
  content text not null,
  created_at timestamptz not null default now()
);

create index if not exists support_sessions_status_idx
  on public.support_sessions (status, last_message_at desc);
create index if not exists support_sessions_device_idx
  on public.support_sessions (platform, device_id, status);
create index if not exists support_messages_session_idx
  on public.support_messages (session_id, id);

alter table public.support_messages
  add column if not exists read_at timestamptz;

alter table public.support_sessions
  add column if not exists device_info jsonb;
alter table public.support_sessions
  add column if not exists ip_location text;
alter table public.support_sessions
  add column if not exists public_ip text;

-- 同一通人工会话里，介入/退出系统提示只允许保留一条
delete from public.support_messages a
using public.support_messages b
where a.ctid < b.ctid
  and a.session_id = b.session_id
  and a.sender = b.sender
  and a.content = b.content
  and a.sender = 'system';

create unique index if not exists support_messages_system_unique
  on public.support_messages (session_id, sender, content)
  where sender = 'system';

alter table public.support_sessions enable row level security;
alter table public.support_messages enable row level security;

revoke all on public.support_sessions from public, anon, authenticated;
revoke all on public.support_messages from public, anon, authenticated;

-- ---------- 用户端：发起呼叫 ----------
drop function if exists public.support_user_start(text, text);

create or replace function public.support_user_start(
  p_platform text,
  p_device_id text,
  p_device_info jsonb default null,
  p_ip_location text default null,
  p_public_ip text default null
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id uuid;
begin
  if p_platform not in ('query', 'submit') then
    raise exception '平台参数不正确';
  end if;

  if coalesce(length(trim(p_device_id)), 0) < 8 then
    raise exception '设备标识不正确';
  end if;

  select id into v_id
  from public.support_sessions
  where platform = p_platform
    and device_id = p_device_id
    and status in ('pending', 'active')
  order by created_at desc
  limit 1;

  if v_id is null then
    insert into public.support_sessions (
      platform, device_id, ip, device_info, ip_location, public_ip
    )
    values (
      p_platform,
      p_device_id,
      host(inet_client_addr()),
      p_device_info,
      nullif(btrim(p_ip_location), ''),
      nullif(btrim(p_public_ip), '')
    )
    returning id into v_id;
  else
    update public.support_sessions
    set device_info = coalesce(p_device_info, device_info),
        ip_location = coalesce(nullif(btrim(p_ip_location), ''), ip_location),
        public_ip = coalesce(nullif(btrim(p_public_ip), ''), public_ip)
    where id = v_id;
  end if;

  return v_id;
end;
$$;

-- ---------- 用户端：轮询会话和新消息 ----------
drop function if exists public.support_user_poll(uuid, text, bigint);

create or replace function public.support_user_poll(
  p_session_id uuid,
  p_device_id text,
  p_after_id bigint default 0,
  p_device_info jsonb default null,
  p_ip_location text default null,
  p_public_ip text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_session public.support_sessions%rowtype;
  v_messages jsonb;
  v_read_states jsonb;
begin
  select * into v_session
  from public.support_sessions
  where id = p_session_id;

  if not found or v_session.device_id <> p_device_id then
    raise exception '会话不存在或已失效';
  end if;

  if p_device_info is not null
     or nullif(btrim(coalesce(p_ip_location, '')), '') is not null
     or nullif(btrim(coalesce(p_public_ip, '')), '') is not null then
    update public.support_sessions
    set device_info = coalesce(p_device_info, device_info),
        ip_location = coalesce(nullif(btrim(p_ip_location), ''), ip_location),
        public_ip = coalesce(nullif(btrim(p_public_ip), ''), public_ip)
    where id = p_session_id;
  end if;

  -- 人工聊天进行中，用户打开客服窗轮询时，把人工消息标记为用户已读
  if v_session.status = 'active' then
    update public.support_messages
    set read_at = now()
    where session_id = p_session_id
      and sender = 'admin'
      and read_at is null;
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
    'id', id,
    'sender', sender,
    'content', content,
    'created_at', created_at,
    'read_at', read_at
  ) order by id), '[]'::jsonb)
  into v_messages
  from public.support_messages
  where session_id = p_session_id
    and id > coalesce(p_after_id, 0);

  select coalesce(jsonb_agg(jsonb_build_object(
    'id', id,
    'sender', sender,
    'read_at', read_at
  ) order by id desc), '[]'::jsonb)
  into v_read_states
  from (
    select id, sender, read_at
    from public.support_messages
    where session_id = p_session_id
    order by id desc
    limit 100
  ) recent_messages;

  return jsonb_build_object(
    'session', row_to_json(v_session),
    'messages', v_messages,
    'read_states', v_read_states
  );
end;
$$;

-- ---------- 用户端：发送消息 ----------
create or replace function public.support_user_send(
  p_session_id uuid,
  p_device_id text,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_session public.support_sessions%rowtype;
  v_message public.support_messages%rowtype;
  v_content text;
begin
  v_content := btrim(coalesce(p_content, ''));
  if length(v_content) = 0 then
    raise exception '消息不能为空';
  end if;
  if length(v_content) > 1000 then
    raise exception '消息不能超过1000字';
  end if;

  select * into v_session
  from public.support_sessions
  where id = p_session_id;

  if not found or v_session.device_id <> p_device_id then
    raise exception '会话不存在或已失效';
  end if;

  if v_session.status = 'ended' then
    raise exception '人工聊天已结束';
  end if;

  insert into public.support_messages (session_id, sender, content)
  values (p_session_id, 'user', v_content)
  returning * into v_message;

  update public.support_sessions
  set last_message_at = now()
  where id = p_session_id;

  return row_to_json(v_message);
end;
$$;

-- ---------- 管理端鉴权：必须是已登录后台用户 ----------
create or replace function public.support_require_admin()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.role() <> 'authenticated' or auth.uid() is null then
    raise exception '请先登录管理端';
  end if;
end;
$$;

-- ---------- 管理端：呼叫列表 / 聊天日志列表 ----------
create or replace function public.support_admin_list(
  p_status text default 'open'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  perform public.support_require_admin();

  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'id', s.id,
      'platform', s.platform,
      'device_id', s.device_id,
      'ip', s.ip,
      'device_info', s.device_info,
      'ip_location', s.ip_location,
      'public_ip', s.public_ip,
      'status', s.status,
      'admin_email', s.admin_email,
      'created_at', s.created_at,
      'joined_at', s.joined_at,
      'ended_at', s.ended_at,
      'last_message_at', s.last_message_at,
      'message_count', (
        select count(*)
        from public.support_messages m
        where m.session_id = s.id
      ),
      'last_content', (
        select m.content
        from public.support_messages m
        where m.session_id = s.id
        order by m.id desc
        limit 1
      )
    ) order by s.last_message_at desc)
    from public.support_sessions s
    where case
      when p_status = 'open' then s.status in ('pending', 'active')
      when p_status = 'all' then true
      else s.status = p_status
    end
  ), '[]'::jsonb);
end;
$$;

-- ---------- 管理端：介入 ----------
create or replace function public.support_admin_join(
  p_session_id uuid,
  p_admin_email text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_session public.support_sessions%rowtype;
  v_admin_email text;
begin
  perform public.support_require_admin();

  v_admin_email := coalesce(nullif(btrim(p_admin_email), ''), '管理员');

  update public.support_sessions
  set status = 'active',
      joined_at = coalesce(joined_at, now()),
      admin_id = auth.uid(),
      admin_email = v_admin_email,
      last_message_at = now()
  where id = p_session_id
  returning * into v_session;

  if not found then
    raise exception '呼叫不存在';
  end if;

  update public.support_messages
  set read_at = now()
  where session_id = p_session_id
    and sender = 'user'
    and read_at is null;

  insert into public.support_messages (session_id, sender, content)
  select p_session_id, 'system', '系统：人工客服已介入'
  where not exists (
    select 1
    from public.support_messages m
    where m.session_id = p_session_id
      and m.sender = 'system'
      and m.content = '系统：人工客服已介入'
  )
  on conflict do nothing;

  update public.support_sessions
  set last_message_at = now()
  where id = p_session_id;

  return row_to_json(v_session);
end;
$$;

-- ---------- 管理端：读取聊天记录 ----------
create or replace function public.support_admin_messages(
  p_session_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  perform public.support_require_admin();

  -- 管理员正在查看聊天时，把用户消息标记为管理员已读；结束后的会话不再更新已读
  update public.support_messages m
  set read_at = now()
  from public.support_sessions s
  where m.session_id = p_session_id
    and m.session_id = s.id
    and s.status = 'active'
    and m.sender = 'user'
    and m.read_at is null;

  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'id', id,
      'sender', sender,
      'content', content,
      'created_at', created_at,
      'read_at', read_at
    ) order by id)
    from public.support_messages
    where session_id = p_session_id
  ), '[]'::jsonb);
end;
$$;

-- ---------- 管理端：发送人工消息 ----------
create or replace function public.support_admin_send(
  p_session_id uuid,
  p_content text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_session public.support_sessions%rowtype;
  v_message public.support_messages%rowtype;
  v_content text;
begin
  perform public.support_require_admin();

  v_content := btrim(coalesce(p_content, ''));
  if length(v_content) = 0 then
    raise exception '消息不能为空';
  end if;
  if length(v_content) > 1000 then
    raise exception '消息不能超过1000字';
  end if;

  select * into v_session
  from public.support_sessions
  where id = p_session_id;

  if not found then
    raise exception '会话不存在';
  end if;

  if v_session.status <> 'active' then
    raise exception '请先介入或该聊天已结束';
  end if;

  insert into public.support_messages (session_id, sender, content)
  values (p_session_id, 'admin', v_content)
  returning * into v_message;

  update public.support_sessions
  set last_message_at = now()
  where id = p_session_id;

  return row_to_json(v_message);
end;
$$;

-- ---------- 管理端：结束聊天 ----------
create or replace function public.support_admin_end(
  p_session_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_session public.support_sessions%rowtype;
begin
  perform public.support_require_admin();

  update public.support_sessions
  set status = 'ended',
      ended_at = now(),
      last_message_at = now()
  where id = p_session_id
  returning * into v_session;

  if not found then
    raise exception '会话不存在';
  end if;

  insert into public.support_messages (session_id, sender, content)
  select p_session_id, 'system', '系统：人工客服已退出'
  where not exists (
    select 1
    from public.support_messages m
    where m.session_id = p_session_id
      and m.sender = 'system'
      and m.content = '系统：人工客服已退出'
  )
  on conflict do nothing;

  update public.support_sessions
  set last_message_at = now()
  where id = p_session_id;

  return row_to_json(v_session);
end;
$$;

-- ---------- 权限：用户端可调用用户函数，管理端函数仅登录用户 ----------
revoke execute on function public.support_user_start(text, text, jsonb, text, text) from public;
revoke execute on function public.support_user_poll(uuid, text, bigint, jsonb, text, text) from public;
revoke execute on function public.support_user_send(uuid, text, text) from public;
grant execute on function public.support_user_start(text, text, jsonb, text, text) to anon, authenticated;
grant execute on function public.support_user_poll(uuid, text, bigint, jsonb, text, text) to anon, authenticated;
grant execute on function public.support_user_send(uuid, text, text) to anon, authenticated;

revoke execute on function public.support_require_admin() from public;
revoke execute on function public.support_admin_list(text) from public;
revoke execute on function public.support_admin_join(uuid, text) from public;
revoke execute on function public.support_admin_messages(uuid) from public;
revoke execute on function public.support_admin_send(uuid, text) from public;
revoke execute on function public.support_admin_end(uuid) from public;

grant execute on function public.support_require_admin() to authenticated;
grant execute on function public.support_admin_list(text) to authenticated;
grant execute on function public.support_admin_join(uuid, text) to authenticated;
grant execute on function public.support_admin_messages(uuid) to authenticated;
grant execute on function public.support_admin_send(uuid, text) to authenticated;
grant execute on function public.support_admin_end(uuid) to authenticated;

-- 自检：应返回两张表和 9 个函数
select 'support_sessions' as object_name, count(*) as exists_count
from information_schema.tables
where table_schema = 'public' and table_name = 'support_sessions'
union all
select 'support_messages', count(*)
from information_schema.tables
where table_schema = 'public' and table_name = 'support_messages';

select proname
from pg_proc
where pronamespace = 'public'::regnamespace
  and proname like 'support_%'
order by proname;

notify pgrst, 'reload schema';
