-- =====================================================
-- 柜子系统：完整整合 SQL（含权限收紧）
-- 覆盖：schema 权限 / cabinet_accounts / 查询日志 / 提交记录 / RPC / 自检
-- 关键点：匿名只能读“校验必需”的列，account 与 account_secret 对匿名彻底不可见
-- 用法：Supabase → SQL Editor → 清空 → 整段粘贴 → Run
-- =====================================================

grant usage on schema public to anon, authenticated;

-- =====================================================
-- 1. cabinet_accounts（柜内账号主表）
-- =====================================================

-- 先收回匿名的所有表级权限，再只开放“校验必需”的列
revoke all on public.cabinet_accounts from anon;
revoke select on public.cabinet_accounts from public;

grant select (
  secret_key,
  cabinet_no,
  status,
  key_used,
  key_used_at,
  banned_until,
  ban_reason,
  updated_at,
  created_at,
  note
) on public.cabinet_accounts to anon;

-- 登录管理员保留完整权限
grant select, insert, update, delete on public.cabinet_accounts to authenticated;
grant usage, select on all sequences in schema public to authenticated;

alter table public.cabinet_accounts enable row level security;

drop policy if exists "anon can read cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can insert cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can update cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can delete cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can read cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can insert cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can update cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can delete cabinet accounts" on public.cabinet_accounts;

create policy "anon can read cabinet accounts"
on public.cabinet_accounts for select to anon using (true);

create policy "authenticated can read cabinet accounts"
on public.cabinet_accounts for select to authenticated using (true);

create policy "authenticated can insert cabinet accounts"
on public.cabinet_accounts for insert to authenticated with check (true);

create policy "authenticated can update cabinet accounts"
on public.cabinet_accounts for update to authenticated using (true) with check (true);

create policy "authenticated can delete cabinet accounts"
on public.cabinet_accounts for delete to authenticated using (true);

-- =====================================================
-- 2. cabinet_query_logs（查询日志）：匿名只写不读
-- =====================================================

revoke all on public.cabinet_query_logs from anon;
grant insert on public.cabinet_query_logs to anon;
grant select, insert, update, delete on public.cabinet_query_logs to authenticated;

alter table public.cabinet_query_logs enable row level security;

drop policy if exists "anon can insert query logs" on public.cabinet_query_logs;
drop policy if exists "anon can read query logs" on public.cabinet_query_logs;
drop policy if exists "authenticated can read query logs" on public.cabinet_query_logs;
drop policy if exists "authenticated can update query logs" on public.cabinet_query_logs;
drop policy if exists "authenticated can delete query logs" on public.cabinet_query_logs;

create policy "anon can insert query logs"
on public.cabinet_query_logs for insert to anon with check (true);

create policy "authenticated can read query logs"
on public.cabinet_query_logs for select to authenticated using (true);

create policy "authenticated can update query logs"
on public.cabinet_query_logs for update to authenticated using (true) with check (true);

create policy "authenticated can delete query logs"
on public.cabinet_query_logs for delete to authenticated using (true);

-- =====================================================
-- 3. records（用户提交的邮箱+密码）：匿名只写不读
-- =====================================================

revoke select on public.records from anon;
revoke select on public.records from public;
grant insert on public.records to anon;
grant select, insert, update, delete on public.records to authenticated;

-- =====================================================
-- 4. 查询端 RPC：原子校验并一次性作废密钥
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

-- 让接口层立刻感知权限变化
notify pgrst, 'reload schema';

-- =====================================================
-- 5. 自检：执行后看这张表，六列应全部符合预期
--    anon_read_account  false   anon_read_password  false
--    anon_read_table    false   anon_read_cabinet_no true
--    anon_read_records  false   anon_read_logs      false
-- =====================================================

select
  has_column_privilege('anon', 'public.cabinet_accounts', 'account', 'select')        as anon_read_account,
  has_column_privilege('anon', 'public.cabinet_accounts', 'account_secret', 'select') as anon_read_password,
  has_table_privilege ('anon', 'public.cabinet_accounts', 'select')                   as anon_read_table,
  has_column_privilege('anon', 'public.cabinet_accounts', 'cabinet_no', 'select')     as anon_read_cabinet_no,
  has_table_privilege ('anon', 'public.records', 'select')                            as anon_read_records,
  has_table_privilege ('anon', 'public.cabinet_query_logs', 'select')                 as anon_read_logs;
