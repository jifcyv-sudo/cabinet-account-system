-- ============================================================
-- 站点防护：禁止匿名读取账号密码 / 提交记录 / 查询日志
-- 用法：Supabase → SQL Editor → 清空原有内容 → 整段粘贴 → Run
-- 说明：不改表结构、不删数据、不影响管理端（登录后仍可读全表）
-- ============================================================

begin;

-- ① 柜内账号表：撤回整表读取（含 PUBLIC，防止角色继承绕过）
revoke select on public.cabinet_accounts from anon;
revoke select on public.cabinet_accounts from public;

-- 只给匿名重新开放“校验必需”的这几列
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

-- ② 用户提交表（邮箱+密码）：匿名只许写，不许读
revoke select on public.records from anon;
revoke select on public.records from public;
grant insert on public.records to anon;

-- ③ 查询日志：匿名只许写，不许读
revoke select on public.cabinet_query_logs from anon;
revoke select on public.cabinet_query_logs from public;
grant insert on public.cabinet_query_logs to anon;

commit;

-- 让接口层立刻感知权限变化
notify pgrst, 'reload schema';

-- ============================================================
-- 自检结果（执行后会自动出现一张表，看下面六列）
--   anon_read_account         应为 false   ← 账号读不到
--   anon_read_password        应为 false   ← 密码读不到
--   anon_read_table           应为 false   ← 整表读不到
--   anon_read_cabinet_no      应为 true    ← 校验字段仍可读
--   anon_read_records         应为 false   ← 提交记录读不到
--   anon_read_logs            应为 false   ← 查询日志读不到
-- ============================================================
select
  has_column_privilege('anon', 'public.cabinet_accounts', 'account', 'select')        as anon_read_account,
  has_column_privilege('anon', 'public.cabinet_accounts', 'account_secret', 'select') as anon_read_password,
  has_table_privilege ('anon', 'public.cabinet_accounts', 'select')                   as anon_read_table,
  has_column_privilege('anon', 'public.cabinet_accounts', 'cabinet_no', 'select')     as anon_read_cabinet_no,
  has_table_privilege ('anon', 'public.records', 'select')                            as anon_read_records,
  has_table_privilege ('anon', 'public.cabinet_query_logs', 'select')                 as anon_read_logs;

-- ============================================================
-- 万一页面异常，执行下面四行可原样回滚
-- ============================================================
-- begin;
-- grant select on public.cabinet_accounts to anon;
-- grant select on public.records to anon;
-- grant select on public.cabinet_query_logs to anon;
-- commit;
