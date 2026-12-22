-- =====================================================
-- 柜子系统：最新完整整合 SQL
-- 包含：
-- 1. Schema / 表级权限
-- 2. cabinet_accounts RLS
-- 3. cabinet_query_logs RLS
-- 4. query_cabinet_account RPC（修复只读事务 + 字段歧义）
-- 5. 权限、策略、函数检查
-- 直接在 Supabase SQL Editor 整段执行
-- =====================================================

-- 1. 基础 schema 权限
grant usage on schema public to anon, authenticated;

-- =====================================================
-- 2. cabinet_accounts 表权限
-- =====================================================

-- 匿名用户只允许读取，不允许直接写入主表
revoke all on public.cabinet_accounts from anon;
grant select on public.cabinet_accounts to anon;

-- 登录管理员拥有完整表级权限
grant select, insert, update, delete on public.cabinet_accounts to authenticated;

-- 自增序列权限，避免新增记录时报 sequence 权限错误
grant usage, select on all sequences in schema public to authenticated;

-- 开启 RLS
alter table public.cabinet_accounts enable row level security;

-- 删除旧策略，避免重复或遗留匿名写入策略
drop policy if exists "anon can read cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can insert cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can update cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can delete cabinet accounts" on public.cabinet_accounts;

drop policy if exists "authenticated can read cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can insert cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can update cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can delete cabinet accounts" on public.cabinet_accounts;

-- 匿名用户只能读取，不能写入
create policy "anon can read cabinet accounts"
on public.cabinet_accounts
for select
to anon
using (true);

-- 登录用户可读取
create policy "authenticated can read cabinet accounts"
on public.cabinet_accounts
for select
to authenticated
using (true);

-- 登录用户可新增
create policy "authenticated can insert cabinet accounts"
on public.cabinet_accounts
for insert
to authenticated
with check (true);

-- 登录用户可修改
create policy "authenticated can update cabinet accounts"
on public.cabinet_accounts
for update
to authenticated
using (true)
with check (true);

-- 登录用户可删除
create policy "authenticated can delete cabinet accounts"
on public.cabinet_accounts
for delete
to authenticated
using (true);

-- =====================================================
-- 3. cabinet_query_logs 日志表权限
-- =====================================================

grant select, insert on public.cabinet_query_logs to anon;
grant select, insert, update, delete on public.cabinet_query_logs to authenticated;

alter table public.cabinet_query_logs enable row level security;

drop policy if exists "anon can insert query logs" on public.cabinet_query_logs;
drop policy if exists "anon can read query logs" on public.cabinet_query_logs;
drop policy if exists "authenticated can read query logs" on public.cabinet_query_logs;
drop policy if exists "authenticated can update query logs" on public.cabinet_query_logs;
drop policy if exists "authenticated can delete query logs" on public.cabinet_query_logs;

-- 查询端可以写入查询日志
create policy "anon can insert query logs"
on public.cabinet_query_logs
for insert
to anon
with check (true);

-- 登录用户可读取日志
create policy "authenticated can read query logs"
on public.cabinet_query_logs
for select
to authenticated
using (true);

-- 登录用户可修改日志
create policy "authenticated can update query logs"
on public.cabinet_query_logs
for update
to authenticated
using (true)
with check (true);

-- 登录用户可删除日志
create policy "authenticated can delete query logs"
on public.cabinet_query_logs
for delete
to authenticated
using (true);

-- =====================================================
-- 4. 查询端 RPC：原子校验并一次性作废密钥
-- 不使用 SELECT ... FOR UPDATE，避免只读事务报错
-- =====================================================

create or replace function public.query_cabinet_account(
  p_secret_key text,
  p_cabinet_no text
)
returns table (
  id bigint,
  cabinet_no text,
  secret_key text,
  account text,
  account_secret text,
  note text,
  status text,
  key_used boolean,
  user_viewed boolean,
  key_used_at timestamptz,
  viewed_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_now timestamptz := now();
begin
  -- 只允许状态为 stored 且未使用的记录被领取。
  -- 单条 UPDATE 本身是原子操作，不需要 SELECT ... FOR UPDATE。
  return query
  update public.cabinet_accounts ca
  set status = 'used',
      key_used = true,
      key_used_at = v_now,
      user_viewed = true,
      viewed_at = v_now,
      updated_at = v_now
  where ca.id = (
    select t.id
    from public.cabinet_accounts t
    where t.secret_key = p_secret_key
      and t.cabinet_no = p_cabinet_no
      and t.status = 'stored'
      and coalesce(t.key_used, false) = false
    order by t.updated_at desc
    limit 1
  )
  returning
    ca.id,
    ca.cabinet_no,
    ca.secret_key,
    ca.account,
    ca.account_secret,
    ca.note,
    ca.status,
    ca.key_used,
    ca.user_viewed,
    ca.key_used_at,
    ca.viewed_at;
end;
$$;

grant execute on function public.query_cabinet_account(text, text) to anon, authenticated;

-- =====================================================
-- 5. 检查 cabinet_accounts 表级授权
-- =====================================================

select
  grantee,
  privilege_type
from information_schema.role_table_grants
where table_schema = 'public'
  and table_name = 'cabinet_accounts'
order by grantee, privilege_type;

-- =====================================================
-- 6. 检查 cabinet_accounts RLS 策略
-- =====================================================

select
  policyname,
  roles,
  cmd
from pg_policies
where schemaname = 'public'
  and tablename = 'cabinet_accounts'
order by policyname;

-- =====================================================
-- 7. 检查 cabinet_query_logs RLS 策略
-- =====================================================

select
  policyname,
  roles,
  cmd
from pg_policies
where schemaname = 'public'
  and tablename = 'cabinet_query_logs'
order by policyname;

-- =====================================================
-- 8. 检查 RPC 函数是否存在
-- =====================================================

select
  p.proname,
  p.prosecdef,
  pg_get_function_identity_arguments(p.oid) as args
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.proname = 'query_cabinet_account';
