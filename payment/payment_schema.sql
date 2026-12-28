-- =====================================================
-- 购买卡密支付模块：订单表 + 库存锁定 + 原子发卡 RPC
-- 执行位置：Supabase Dashboard → SQL Editor → New query
-- 可重复执行；不删除 cabinet_accounts 现有数据。
-- 说明：
--   1. card_orders 订单表只允许 Edge Function 用 service_role 访问，
--      不向 anon / authenticated 开放任何表权限。
--   2. cabinet_accounts 新增 sold_order_no 字段，用于支付成功后
--      锁定已售出的库存卡密，防止并发回调重复发放。
--   3. claim_card_for_order 只做“领取并锁定库存卡密”，
--      不改变 status / key_used，买家后续仍走原查询 RPC 一次性作废。
-- =====================================================

-- 1. 订单表
create table if not exists public.card_orders (
  id            bigint generated always as identity primary key,
  order_no      text not null unique,              -- 商户订单号（自己生成，唯一）
  access_token  text not null,                     -- 前端轮询订单用的随机令牌
  cabinet_no    text not null,                     -- 购买的柜号
  amount        numeric(10,2) not null,             -- 支付金额（元，以后端配置为准）
  channel       text not null default 'mock',      -- mock / alipay / wechat
  status        text not null default 'pending',   -- pending / paid / closed / refunded
  trade_no      text,                              -- 第三方支付流水号
  card_id       bigint,                            -- 发放的 cabinet_accounts.id
  secret_key    text,                              -- 发放的卡密（支付成功后才对前端返回）
  pay_url       text,                              -- 支付宝跳转链接
  code_url      text,                              -- 微信扫码链接
  notify_raw    text,                              -- 回调原始报文（排障用）
  paid_at       timestamptz,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

create index if not exists idx_card_orders_order_no on public.card_orders (order_no);
create index if not exists idx_card_orders_status on public.card_orders (status);
create index if not exists idx_card_orders_created_at on public.card_orders (created_at desc);

-- 订单表开启 RLS，且不创建任何 anon/authenticated 策略：
-- 前端只能通过 pay Edge Function 访问，service_role 绕过 RLS。
alter table public.card_orders enable row level security;

revoke all on public.card_orders from anon;
revoke all on public.card_orders from authenticated;

-- 2. 柜子账号表增加“售出订单号”锁定列
alter table public.cabinet_accounts
  add column if not exists sold_order_no text;

create index if not exists idx_cabinet_accounts_sold_order
  on public.cabinet_accounts (sold_order_no);

-- 3. 原子领取一张未售出的库存卡密
--    条件：同柜号、status=stored、未使用、未被订单锁定、已录入账号邮箱
--    FOR UPDATE SKIP LOCKED + 立即写 sold_order_no，保证并发支付只发出一张。
create or replace function public.claim_card_for_order(
  p_order_no   text,
  p_cabinet_no text
)
returns table (
  card_id        bigint,
  cabinet_no     text,
  secret_key     text,
  account        text,
  account_secret text
)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id bigint;
begin
  -- 先锁定并选出一张可用库存
  select ca.id into v_id
  from public.cabinet_accounts ca
  where ca.cabinet_no = p_cabinet_no
    and ca.status = 'stored'
    and coalesce(ca.key_used, false) = false
    and ca.sold_order_no is null
    and coalesce(ca.account, '') <> ''
  order by ca.updated_at asc, ca.id asc
  limit 1
  for update skip locked;

  if v_id is null then
    return; -- 无库存，由 Edge Function 按配置决定是否自动生成
  end if;

  -- 立即锁定到本订单，其他并发事务不会再领到这张
  update public.cabinet_accounts
  set sold_order_no = p_order_no,
      updated_at = now()
  where id = v_id;

  return query
  select ca.id, ca.cabinet_no, ca.secret_key, ca.account, ca.account_secret
  from public.cabinet_accounts ca
  where ca.id = v_id;
end;
$$;

-- 仅服务端 service_role 调用（Edge Function），不开放给 anon
revoke execute on function public.claim_card_for_order(text, text) from public;
grant execute on function public.claim_card_for_order(text, text) to service_role;

-- 4. 订单表 updated_at 触发器
drop trigger if exists trg_card_orders_updated_at on public.card_orders;
create trigger trg_card_orders_updated_at
before update on public.card_orders
for each row
execute function public.set_updated_at();

-- 5. 检查结果
select
  table_name, column_name, data_type
from information_schema.columns
where table_schema = 'public'
  and table_name in ('card_orders', 'cabinet_accounts')
  and column_name in ('order_no', 'access_token', 'status', 'secret_key', 'sold_order_no')
order by table_name, ordinal_position;
