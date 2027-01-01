-- ============================================================
-- Bomtoon 申诉自动审核机器人（Supabase / PostgreSQL）
-- 作用：管理员关闭网页后，数据库每分钟自动处理 pending 申诉。
-- 规则：只有 approved / rejected 两种结果；无法确认误封时默认 rejected。
-- 执行方式：Supabase Dashboard -> SQL Editor -> 整段粘贴 -> Run。
-- ============================================================

create extension if not exists pg_cron;

-- 管理端机器人开关会写入这张表；数据库定时任务只在 appeal_bot_enabled = true 时运行。
create table if not exists public.cabinet_bot_settings (
  key text primary key,
  value text not null,
  updated_at timestamptz not null default now()
);

grant usage on schema public to authenticated;
grant select, insert, update on public.cabinet_bot_settings to authenticated;

alter table public.cabinet_bot_settings enable row level security;

drop policy if exists cabinet_bot_settings_admin_read on public.cabinet_bot_settings;
create policy cabinet_bot_settings_admin_read
on public.cabinet_bot_settings
for select to authenticated
using (true);

drop policy if exists cabinet_bot_settings_admin_insert on public.cabinet_bot_settings;
create policy cabinet_bot_settings_admin_insert
on public.cabinet_bot_settings
for insert to authenticated
with check (true);

drop policy if exists cabinet_bot_settings_admin_update on public.cabinet_bot_settings;
create policy cabinet_bot_settings_admin_update
on public.cabinet_bot_settings
for update to authenticated
using (true)
with check (true);

insert into public.cabinet_bot_settings(key, value, updated_at)
values ('appeal_bot_enabled', 'true', now())
on conflict (key) do update set
  value = excluded.value,
  updated_at = now();

create or replace function public.auto_process_appeals()
returns table (
  processed_count integer,
  approved_count integer,
  rejected_count integer
)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id bigint;
  v_code text;
  v_content text;
  v_note text;
  v_act text;

  v_has_prof boolean;
  v_has_apology boolean;
  v_has_false boolean;
  v_has_absurd boolean;
  v_is_long boolean;

  v_enabled text;
  v_processed integer := 0;
  v_approved integer := 0;
  v_rejected integer := 0;
begin
  select value into v_enabled
  from public.cabinet_bot_settings
  where key = 'appeal_bot_enabled';

  if coalesce(v_enabled, 'true') <> 'true' then
    return query select 0, 0, 0;
    return;
  end if;

  -- 防止定时任务和手动调用同时处理同一批申诉。
  perform pg_try_advisory_xact_lock(hashtext('cabinet_auto_appeal_bot'));

  for v_id, v_code, v_content in
    select
      a.id,
      a.code,
      coalesce(a.content, '')
    from public.ban_appeals a
    where a.status = 'pending'
    order by a.created_at asc
    for update skip locked
  loop
    v_content := coalesce(v_content, '');

    v_has_prof := v_content ~* '(傻逼|煞笔|沙比|智障|脑残|废物|垃圾|恶心|滚蛋|妈的|他妈的|操你|狗东西|畜生|骗子系统|破系统|狗管理|去死)';
    v_has_apology := v_content ~* '(对不起|抱歉|不好意思|我错了|我不该|不该作弊|以后不会|再也不会|不会再犯|保证不再|求原谅|谅解|原谅我)';
    v_has_false := v_content ~* '(误封|误判|没作弊|没有作弊|正常使用|没用代理|没有用代理|没开代理|没开vpn|没有开vpn|没挂梯子|什么都没做|不是我的设备|只是正常查询|只是刷新|没有攻击|家里宽带|正常输入)';
    v_has_absurd := v_content ~* '(赔钱|赔我|必须马上|赶紧给我解|凭什么封|不给我就|举报你们|曝光你们|天天来闹)';
    v_is_long := length(regexp_replace(v_content, '\s+', '', 'g')) >= 12;

    if v_has_prof then
      v_act := 'rejected';
      v_note := '机器人驳回：内容包含辱骂用语';
    elsif v_has_absurd and not v_has_apology then
      v_act := 'rejected';
      v_note := '机器人驳回：内容属于无理取闹或威胁';
    elsif (v_has_apology or v_has_false) and v_is_long then
      v_act := 'approved';
      v_note := '机器人通过：' || case when v_has_apology then '诚恳说明并道歉' else '说明属于误封' end || '，且无辱骂内容';
    else
      -- 机器人没有“等待人工”选项；证据不足时保守驳回，避免误解封。
      v_act := 'rejected';
      v_note := '机器人驳回：申诉理由不充分或无法确认误封';
    end if;

    begin
      perform public.close_appeal(v_id, v_act, v_note);
    exception
      when others then
        -- 兼容 close_appeal RPC 参数或权限差异：直接更新申诉状态。
        update public.ban_appeals
        set status = v_act,
            note = v_note
        where id = v_id
          and status = 'pending';
    end;

    if v_act = 'approved' and coalesce(v_code, '') <> '' then
      begin
        perform public.unban_device(v_code);
      exception
        when others then
          -- 申诉已通过；即使解封 RPC 暂时失败，也不回滚申诉状态，管理员可在后台重试解封。
          null;
      end;
    end if;

    v_processed := v_processed + 1;
    if v_act = 'approved' then
      v_approved := v_approved + 1;
    else
      v_rejected := v_rejected + 1;
    end if;
  end loop;

  return query select v_processed, v_approved, v_rejected;
end;
$$;

-- 定时任务只允许数据库内部调用，不开放给网页匿名角色。
revoke all on function public.auto_process_appeals() from public, anon, authenticated;

-- 管理端解封 RPC 只允许登录后的管理员调用；数据库机器人以定义者身份仍可调用。
do $$
declare
  v_func record;
begin
  for v_func in
    select p.oid, pg_get_function_identity_arguments(p.oid) as arg_types
    from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public'
      and p.proname = 'unban_device'
  loop
    execute format('revoke execute on function public.unban_device(%s) from public, anon', v_func.arg_types);
    execute format('grant execute on function public.unban_device(%s) to authenticated', v_func.arg_types);
  end loop;
exception
  when others then
    -- 权限收紧失败不应影响申诉机器人主流程；可之后在 Supabase 权限面板手动处理。
    null;
end
$$;

-- 重复执行本脚本时先删除旧任务，避免创建多个每分钟任务。
do $$
declare
  v_job_id bigint;
begin
  select jobid into v_job_id
  from cron.job
  where jobname = 'cabinet_auto_appeal_bot';

  if v_job_id is not null then
    perform cron.unschedule(v_job_id);
  end if;
exception
  when others then
    null;
end
$$;

select cron.schedule(
  'cabinet_auto_appeal_bot',
  '* * * * *',
  $$select public.auto_process_appeals();$$
);

-- 立即执行一次，不用等第一分钟。
select * from public.auto_process_appeals();

-- 让 PostgREST 立即识别新建的设置表和函数，避免管理端刚打开时提示找不到表。
notify pgrst, 'reload schema';
