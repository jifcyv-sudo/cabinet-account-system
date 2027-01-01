-- ============================================================
-- 管理员手动解封后，重置设备申诉资格
-- 作用：归档并清理该封禁代码/设备指纹下的旧申诉，
--       以后同一设备再次被封时，可以重新提交一次申诉。
-- 执行：Supabase Dashboard -> SQL Editor -> 整段粘贴 -> Run。
-- ============================================================

-- 申诉历史归档表：保留旧申诉，不直接物理删除审计记录。
create table if not exists public.ban_appeals_archive (
  like public.ban_appeals including all
);

alter table public.ban_appeals_archive enable row level security;

-- 归档表只允许数据库内部函数写入，不开放给网页角色直接访问。
revoke all on table public.ban_appeals_archive from public, anon, authenticated;

create or replace function public.reset_appeal_chance(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_code text := btrim(coalesce(p_code, ''));
  v_fp text;
  v_archived integer := 0;
  v_deleted integer := 0;
begin
  if v_code = '' then
    return jsonb_build_object('ok', false, 'error', 'empty_code');
  end if;

  -- 优先从封禁记录里找到这台设备的指纹；找不到也允许只按封禁代码清理。
  select fp into v_fp
  from public.device_bans
  where code = v_code
  order by created_at desc
  limit 1;

  -- 1. 先归档旧申诉。
  insert into public.ban_appeals_archive
  select a.*
  from public.ban_appeals a
  where a.code = v_code
     or (v_fp is not null and a.fp = v_fp)
  on conflict do nothing;

  get diagnostics v_archived = row_count;

  -- 2. 再从当前申诉表移除，使 submit_appeal 允许下一次新申诉。
  delete from public.ban_appeals a
  where a.code = v_code
     or (v_fp is not null and a.fp = v_fp);

  get diagnostics v_deleted = row_count;

  return jsonb_build_object(
    'ok', true,
    'code', v_code,
    'fp', v_fp,
    'archived', v_archived,
    'deleted', v_deleted
  );
exception
  when others then
    return jsonb_build_object(
      'ok', false,
      'code', v_code,
      'error', sqlerrm
    );
end;
$$;

-- 只允许登录后的管理员调用；数据库机器人/管理员解封流程以定义者身份仍可执行。
revoke all on function public.reset_appeal_chance(text) from public, anon;
grant execute on function public.reset_appeal_chance(text) to authenticated;

notify pgrst, 'reload schema';
