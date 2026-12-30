-- ============================================================
-- 收紧匿名读取权限（防“拿 key 直接读账号密码”）
-- 用法：Supabase 后台 → SQL Editor → 整段粘贴 → Run
-- 特点：不改表结构、不删数据、不影响管理端（登录后仍是全权限）
-- ============================================================

begin;

-- 1) 柜内账号表：匿名只能读“校验必需”的列
--    收回整表读取后，account / account_secret 对匿名彻底不可见
revoke select on public.cabinet_accounts from anon;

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

-- 2) 用户提交表（邮箱+密码）：匿名只允许写入，不允许读取
revoke select on public.records from anon;

-- 3) 查询日志：匿名只允许写入，不允许读取
revoke select on public.cabinet_query_logs from anon;

-- 4) 写入权限确保仍在（提交端、日志上报依赖它）
grant insert on public.records to anon;
grant insert on public.cabinet_query_logs to anon;

commit;

-- 让接口层立刻感知权限变化
notify pgrst, 'reload schema';

-- ============================================================
-- 执行后自检（可选）：把下面两句单独跑，看结果
-- ============================================================
-- 期望：报错 permission denied for table cabinet_accounts（说明账号密码读不到了）
-- select account, account_secret from public.cabinet_accounts limit 1;

-- 期望：正常返回若干行（说明校验字段仍可读）
-- select secret_key, cabinet_no, status from public.cabinet_accounts limit 3;

-- ============================================================
-- 万一页面出问题，回滚用（整段执行即恢复原状）
-- ============================================================
-- begin;
-- grant select on public.cabinet_accounts to anon;
-- grant select on public.records to anon;
-- grant select on public.cabinet_query_logs to anon;
-- commit;
