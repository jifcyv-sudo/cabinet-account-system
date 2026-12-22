-- =====================================================
-- 柜子系统：全局锁定备注
-- 作用：管理端锁定的备注保存在数据库，查询端任意柜号都能显示
-- 直接在 Supabase SQL Editor 整段执行
-- =====================================================

-- 1. 全局设置表：只保留一行 id = 1
create table if not exists public.cabinet_settings (
  id bigint primary key default 1,
  locked_note text not null default '',
  note_locked boolean not null default false,
  updated_at timestamptz not null default now(),
  updated_by text,
  constraint cabinet_settings_single_row check (id = 1)
);

insert into public.cabinet_settings (id, locked_note, note_locked, updated_at)
values (1, '', false, now())
on conflict (id) do nothing;

-- 2. 表级权限：匿名只读，登录管理员可写
grant select on public.cabinet_settings to anon, authenticated;
grant insert, update on public.cabinet_settings to authenticated;

-- 3. 开启 RLS
alter table public.cabinet_settings enable row level security;

drop policy if exists "anon can read cabinet settings" on public.cabinet_settings;
drop policy if exists "authenticated can read cabinet settings" on public.cabinet_settings;
drop policy if exists "authenticated can insert cabinet settings" on public.cabinet_settings;
drop policy if exists "authenticated can update cabinet settings" on public.cabinet_settings;

create policy "anon can read cabinet settings"
on public.cabinet_settings
for select
to anon
using (true);

create policy "authenticated can read cabinet settings"
on public.cabinet_settings
for select
to authenticated
using (true);

create policy "authenticated can insert cabinet settings"
on public.cabinet_settings
for insert
to authenticated
with check (true);

create policy "authenticated can update cabinet settings"
on public.cabinet_settings
for update
to authenticated
using (true)
with check (true);

-- 4. 匿名读取全局锁定备注的受控 RPC
create or replace function public.get_cabinet_locked_note()
returns text
language sql
security definer
set search_path = public
as $$
  select coalesce(locked_note, '')
  from public.cabinet_settings
  where id = 1
    and note_locked = true
  limit 1;
$$;

grant execute on function public.get_cabinet_locked_note() to anon, authenticated;

-- 5. 管理员保存/解除全局锁定备注的受控 RPC
create or replace function public.set_cabinet_locked_note(
  p_note text,
  p_locked boolean,
  p_updated_by text default null
)
returns table (
  locked_note text,
  note_locked boolean,
  updated_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.cabinet_settings (id, locked_note, note_locked, updated_at, updated_by)
  values (
    1,
    case when p_locked then coalesce(p_note, '') else '' end,
    coalesce(p_locked, false),
    now(),
    p_updated_by
  )
  on conflict (id) do update
  set locked_note = case when excluded.note_locked then excluded.locked_note else '' end,
      note_locked = excluded.note_locked,
      updated_at = now(),
      updated_by = excluded.updated_by
  returning
    cabinet_settings.locked_note,
    cabinet_settings.note_locked,
    cabinet_settings.updated_at;
end;
$$;

grant execute on function public.set_cabinet_locked_note(text, boolean, text) to authenticated;

-- 6. 检查结果
select
  id,
  locked_note,
  note_locked,
  updated_at,
  updated_by
from public.cabinet_settings;

select
  p.proname,
  p.prosecdef,
  pg_get_function_identity_arguments(p.oid) as args
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.proname in ('get_cabinet_locked_note', 'set_cabinet_locked_note')
order by p.proname;
