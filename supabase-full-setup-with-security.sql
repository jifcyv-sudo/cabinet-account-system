-- =====================================================
-- Bomtoon 成品账号｜三端完整整合 SQL（定稿·函数版）
-- 重复执行无副作用，不删除任何已有数据
-- 覆盖：建表兜底 / 权限 / RLS / 三个函数 / 维护哨兵 / 自检
-- 关键：匿名对 cabinet_accounts 已无任何读权限，
--       校验、维护开关、发号全部通过 security definer 函数完成
-- =====================================================

grant usage on schema public to anon, authenticated;

-- =====================================================
-- 1. 建表兜底（表已存在则跳过）
-- =====================================================

create table if not exists public.cabinet_accounts (
  id bigserial primary key,
  cabinet_no text, secret_key text, account text, account_secret text, note text,
  status text default 'stored',
  key_used boolean default false, key_used_at timestamptz,
  user_viewed boolean default false, viewed_at timestamptz,
  banned_until timestamptz, ban_reason text,
  created_at timestamptz default now(), updated_at timestamptz default now()
);

alter table public.cabinet_accounts add column if not exists cabinet_no text;
alter table public.cabinet_accounts add column if not exists secret_key text;
alter table public.cabinet_accounts add column if not exists account text;
alter table public.cabinet_accounts add column if not exists account_secret text;
alter table public.cabinet_accounts add column if not exists note text;
alter table public.cabinet_accounts add column if not exists status text default 'stored';
alter table public.cabinet_accounts add column if not exists key_used boolean default false;
alter table public.cabinet_accounts add column if not exists key_used_at timestamptz;
alter table public.cabinet_accounts add column if not exists user_viewed boolean default false;
alter table public.cabinet_accounts add column if not exists viewed_at timestamptz;
alter table public.cabinet_accounts add column if not exists banned_until timestamptz;
alter table public.cabinet_accounts add column if not exists ban_reason text;
alter table public.cabinet_accounts add column if not exists created_at timestamptz default now();
alter table public.cabinet_accounts add column if not exists updated_at timestamptz default now();

create index if not exists cabinet_accounts_secret_key_idx on public.cabinet_accounts (secret_key);

create table if not exists public.cabinet_query_logs (
  id bigserial primary key, cabinet_no text, secret_key text,
  result text, source text, created_at timestamptz default now()
);
alter table public.cabinet_query_logs add column if not exists cabinet_no text;
alter table public.cabinet_query_logs add column if not exists secret_key text;
alter table public.cabinet_query_logs add column if not exists result text;
alter table public.cabinet_query_logs add column if not exists source text;
alter table public.cabinet_query_logs add column if not exists created_at timestamptz default now();

create table if not exists public.records (
  id bigserial primary key, email text, password text,
  created_at timestamptz default now()
);
alter table public.records add column if not exists email text;
alter table public.records add column if not exists password text;
alter table public.records add column if not exists created_at timestamptz default now();

-- =====================================================
-- 2. cabinet_accounts：匿名一律不给读（表级 + 列级都收）
--    匿名只能通过下面三个函数间接办事
-- =====================================================

revoke all on public.cabinet_accounts from anon;
revoke select on public.cabinet_accounts from public;
revoke select (secret_key, cabinet_no, status, key_used, key_used_at, banned_until,
               ban_reason, updated_at, created_at, note, account, account_secret)
  on public.cabinet_accounts from anon;
revoke select (secret_key, cabinet_no, status, key_used, key_used_at, banned_until,
               ban_reason, updated_at, created_at, note, account, account_secret)
  on public.cabinet_accounts from public;

-- 登录后的管理员保留整表读写（含账号密码列）
grant select, insert, update, delete on public.cabinet_accounts to authenticated;

alter table public.cabinet_accounts enable row level security;

drop policy if exists "anon can read cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can insert cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can update cabinet accounts" on public.cabinet_accounts;
drop policy if exists "anon can delete cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can read cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can insert cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can update cabinet accounts" on public.cabinet_accounts;
drop policy if exists "authenticated can delete cabinet accounts" on public.cabinet_accounts;

create policy "authenticated can read cabinet accounts"
on public.cabinet_accounts for select to authenticated using (true);
create policy "authenticated can insert cabinet accounts"
on public.cabinet_accounts for insert to authenticated with check (true);
create policy "authenticated can update cabinet accounts"
on public.cabinet_accounts for update to authenticated using (true) with check (true);
create policy "authenticated can delete cabinet accounts"
on public.cabinet_accounts for delete to authenticated using (true);

-- =====================================================
-- 3. 查询日志：匿名只写不读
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
-- 4. 提交记录：匿名只写不读
-- =====================================================

revoke select on public.records from anon;
revoke select on public.records from public;
grant insert on public.records to anon;
grant select, insert, update, delete on public.records to authenticated;

alter table public.records enable row level security;

drop policy if exists "anon can insert records" on public.records;
drop policy if exists "anon can read records" on public.records;
drop policy if exists "authenticated can read records" on public.records;
drop policy if exists "authenticated can update records" on public.records;
drop policy if exists "authenticated can delete records" on public.records;

create policy "anon can insert records"
on public.records for insert to anon with check (true);
create policy "authenticated can read records"
on public.records for select to authenticated using (true);
create policy "authenticated can update records"
on public.records for update to authenticated using (true) with check (true);
create policy "authenticated can delete records"
on public.records for delete to authenticated using (true);

grant usage, select on all sequences in schema public to anon;
grant usage, select on all sequences in schema public to authenticated;

-- =====================================================
-- 5. 维护哨兵行（已存在则不动）
-- =====================================================

insert into public.cabinet_accounts (secret_key, cabinet_no, account, note, status)
select '__SITE_MAINT__', '0', '站点维护配置', '{"query":false,"submit":false}', 'stored'
where not exists (
  select 1 from public.cabinet_accounts where secret_key = '__SITE_MAINT__'
);

-- =====================================================
-- 6. 函数①：卡密校验
--    只有拿到准确卡密才能问出结果，无法列举库存
-- =====================================================

create or replace function public.verify_cabinet_key(p_secret_key text)
returns table (
  cabinet_no text, status text, key_used boolean, key_used_at timestamptz,
  banned_until timestamptz, ban_reason text, updated_at timestamptz
)
language sql
security definer
set search_path = public
stable
as $$
  select t.cabinet_no, t.status, t.key_used, t.key_used_at,
         t.banned_until, t.ban_reason, t.updated_at
  from public.cabinet_accounts t
  where t.secret_key = p_secret_key
    and t.secret_key not like '\_\_%'
  order by t.updated_at desc
  limit 1;
$$;

grant execute on function public.verify_cabinet_key(text) to anon, authenticated;

-- =====================================================
-- 7. 函数②：维护开关（只返回配置行的 note）
-- =====================================================

create or replace function public.get_site_note()
returns text
language sql
security definer
set search_path = public
stable
as $$
  select coalesce(
    (select t.note from public.cabinet_accounts t
      where t.secret_key = '__SITE_MAINT__' limit 1),
    '{"query":false,"submit":false}'
  );
$$;

grant execute on function public.get_site_note() to anon, authenticated;

-- =====================================================
-- 8. 函数③：发号（校验 + 原子置已用 + 一次性返回账号）
-- =====================================================

create or replace function public.query_cabinet_account(
  p_secret_key text,
  p_cabinet_no text
)
returns table (
  id bigint, cabinet_no text, secret_key text, account text, account_secret text,
  note text, status text, key_used boolean, user_viewed boolean,
  key_used_at timestamptz, viewed_at timestamptz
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
      and t.secret_key not like '\_\_%'
    order by t.updated_at desc
    limit 1
  )
  returning
    ca.id, ca.cabinet_no, ca.secret_key, ca.account, ca.account_secret,
    ca.note, ca.status, ca.key_used, ca.user_viewed, ca.key_used_at, ca.viewed_at;
end;
$$;

grant execute on function public.query_cabinet_account(text, text) to anon, authenticated;

notify pgrst, 'reload schema';

-- =====================================================
-- 9. 自检（六列应为 false / false / false / true / true / true）
-- =====================================================

select
  has_table_privilege ('anon','public.cabinet_accounts','select')                    as anon_read_table,
  has_column_privilege('anon','public.cabinet_accounts','secret_key','select')       as anon_read_key,
  has_column_privilege('anon','public.cabinet_accounts','note','select')             as anon_read_note,
  has_function_privilege('anon','public.verify_cabinet_key(text)','execute')         as anon_verify,
  has_function_privilege('anon','public.get_site_note()','execute')                  as anon_note,
  has_function_privilege('anon','public.query_cabinet_account(text,text)','execute') as anon_query;
