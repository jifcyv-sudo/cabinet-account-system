-- ============================================================
-- Bomtoon 申诉自动审核机器人（Supabase / PostgreSQL）
-- 作用：管理员关闭网页后，数据库每分钟自动处理 pending 申诉。
-- 规则：
--   1. 辱骂、威胁类申诉直接驳回；
--   2. 申诉承认违规时，写死 20% 概率直接放行；
--   3. 未抽中或未承认违规时，读取 device_bans 原始封禁原因，
--      与申诉内容做证据比对；
--   4. 抓包、代理、批量查询、爆破等严重风控证据且申诉描述矛盾，驳回；
--   5. 网络波动类误触发且申诉说明相符，可通过；
--   6. 证据不足或找不到封禁记录时保守驳回，管理员可人工复核。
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
  v_fp text;
  v_content text;
  v_note text;
  v_act text;

  v_ban_reason text := '';
  v_ban_code text;
  v_ban_fp text;
  v_ban_kind text := 'unknown';

  v_has_prof boolean;
  v_has_apology boolean;
  v_has_false boolean;
  v_has_absurd boolean;
  v_has_admit boolean;
  v_has_attack_word boolean;
  v_has_network_word boolean;
  v_random numeric;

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

  for v_id, v_code, v_fp, v_content in
    select
      a.id,
      a.code,
      a.fp,
      coalesce(a.content, '')
    from public.ban_appeals a
    where a.status = 'pending'
    order by a.created_at asc
    for update skip locked
  loop
    v_content := coalesce(v_content, '');
    v_ban_reason := '';
    v_ban_code := null;
    v_ban_fp := null;
    v_ban_kind := 'unknown';

    -- 优先按封禁代码匹配，其次按设备指纹匹配；优先取仍处于 active 的最新记录。
    select b.reason, b.code, b.fp
    into v_ban_reason, v_ban_code, v_ban_fp
    from public.device_bans b
    where (
        coalesce(v_code, '') <> '' and b.code = v_code
      )
      or (
        v_fp is not null and b.fp = v_fp
      )
    order by coalesce(b.active, true) desc, b.created_at desc
    limit 1;

    v_ban_reason := coalesce(v_ban_reason, '');

    v_has_prof := v_content ~* '(傻逼|煞笔|沙比|智障|脑残|废物|垃圾|恶心|滚蛋|妈的|他妈的|操你|狗东西|畜生|骗子系统|破系统|狗管理|去死)';
    v_has_apology := v_content ~* '(对不起|抱歉|不好意思|我错了|我不该|不该作弊|以后不会|再也不会|不会再犯|保证不再|求原谅|谅解|原谅我)';
    v_has_false := v_content ~* '(误封|误判|没作弊|没有作弊|正常使用|没用代理|没有用代理|没开代理|没开vpn|没有开vpn|没挂梯子|什么都没做|不是我的设备|只是正常查询|只是刷新|没有攻击|家里宽带|正常输入)';
    v_has_absurd := v_content ~* '(赔钱|赔我|必须马上|赶紧给我解|凭什么封|不给我就|举报你们|曝光你们|天天来闹)';

    -- 承认违规/认错关键词。
    v_has_admit := v_content ~* '(我错了|对不起|抱歉|不好意思|我不该|我确实|我承认|是我.*(做|开|用|刷|查|弄)|我开了|我用了|我抓包|我批量|我刷了|我频繁|操作不当|不小心|以后不会|再也不会|保证不再|求原谅|谅解|原谅我)';

    -- 申诉中是否出现与严重风控证据对应的行为词。
    v_has_attack_word := v_content ~* '(抓包|中间人|代理|vpn|梯子|翻墙|批量|爆破|试卡|刷卡|高频|频繁|反复查询|请求过多|节点|机房|数据中心|模拟器|脚本|自动查询|抓包工具)';

    -- 申诉中是否出现网络波动类说明。
    v_has_network_word := v_content ~* '(网络|wifi|流量|信号|波动|丢包|延迟|抖动|切换|ip|出口|家里宽带|手机热点|重启|飞行模式)';

    -- 后台封禁原因分类。
    v_ban_kind := case
      when v_ban_reason ~* '(抓包|中间人|代理|vpn|梯子|翻墙|批量|爆破|试卡|刷卡|高频|频繁|异常请求|请求过多|节点|机房|数据中心|脚本|模拟器|出口.?ip.*(跳|变化|波动)|ip.*(跳|变化|波动))'
        then 'attack'
      when v_ban_reason ~* '(网络|波动|丢包|抖动|延迟|不稳定|超时|连接失败|ip.*变化|出口.?ip)'
        then 'network'
      else 'unknown'
    end;

    if v_has_prof then
      v_act := 'rejected';
      v_note := '机器人驳回：内容包含辱骂用语';
    elsif v_has_absurd and not v_has_apology then
      v_act := 'rejected';
      v_note := '机器人驳回：内容属于无理取闹或威胁';
    else
      v_random := random();

      if v_has_admit and v_random <= 0.20 then
        -- 写死 20% 认错放行概率；每次申诉独立随机。
        v_act := 'approved';
        v_note := '机器人通过：申诉承认相关操作，命中写死的20%随机放行；本次随机值='
          || round(v_random::numeric, 3)
          || '。';
      else
        -- 未命中 20%，或申诉没有认错：读取后台封禁证据进行比对。
        if v_ban_kind = 'attack' then
          if v_has_admit or v_has_attack_word then
            v_act := 'rejected';
            v_note := '机器人驳回：后台封禁证据为“' || left(v_ban_reason, 120)
              || '”，申诉描述与抓包、代理、批量查询或高频请求等风控记录一致，未命中20%随机放行。';
          elsif v_has_false then
            v_act := 'rejected';
            v_note := '机器人驳回：后台封禁证据为“' || left(v_ban_reason, 120)
              || '”，但申诉仅称误封或无操作，未解释抓包、代理、批量查询等记录，证据比对不一致。';
          else
            v_act := 'rejected';
            v_note := '机器人驳回：后台封禁证据为“' || left(v_ban_reason, 120)
              || '”，申诉内容未能说明合理原因。';
          end if;
        elsif v_ban_kind = 'network' then
          if v_has_network_word or v_has_false then
            v_act := 'approved';
            v_note := '机器人通过：后台封禁原因偏向网络波动，申诉内容与网络环境说明相符，按误触发放行。';
          else
            v_act := 'rejected';
            v_note := '机器人驳回：后台封禁原因偏向网络波动，但申诉未提供对应网络情况说明。';
          end if;
        else
          if v_has_false and not v_has_admit then
            v_act := 'rejected';
            v_note := '机器人驳回：未找到可核对的设备封禁记录，且申诉仅称误封，保守驳回；如确有误判可联系管理员人工复核。';
          else
            v_act := 'rejected';
            v_note := '机器人驳回：缺少可比对的封禁原因，或申诉说明不足，保守驳回。';
          end if;
        end if;
      end if;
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
