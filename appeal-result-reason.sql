-- ============================================================
-- 查询端申诉失败原因读取补丁（Supabase / PostgreSQL）
-- 作用：查询端申诉被驳回后，读取 ban_appeals.note 中由管理员或
--       申诉机器人写入的驳回原因，并显示在“系统：……”提示框中。
-- 执行方式：Supabase Dashboard -> SQL Editor -> 整段粘贴 -> Run。
-- 可重复执行。
-- ============================================================

create or replace function public.appeal_result_reason(p_fp text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.ban_appeals%rowtype;
begin
  if coalesce(p_fp, '') = '' then
    return jsonb_build_object('ok', false, 'reason', '');
  end if;

  select *
  into v_row
  from public.ban_appeals
  where fp = p_fp
    and status = 'rejected'
  order by created_at desc
  limit 1;

  if not found then
    return jsonb_build_object('ok', true, 'status', 'none', 'reason', '');
  end if;

  return jsonb_build_object(
    'ok', true,
    'status', 'rejected',
    'code', coalesce(v_row.code, ''),
    'reason', coalesce(v_row.note, ''),
    'note', coalesce(v_row.note, '')
  );
end;
$$;

revoke all on function public.appeal_result_reason(text) from public;
grant execute on function public.appeal_result_reason(text) to anon, authenticated;

notify pgrst, 'reload schema';
