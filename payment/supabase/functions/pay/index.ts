// =====================================================
// 柜子账号查询端 - 购买卡密支付函数
// 部署：Supabase Dashboard → Edge Functions → Create function → 名称 pay
//       把本文件全部内容粘贴到 index.ts，再配置下方环境变量后 Deploy。
//
// 支持动作（POST JSON）：
//   { action: "create-order", cabinet_no: "1", channel: "alipay" | "wechat" | "mock" }
//   { action: "mock-pay", order_no: "...", access_token: "..." }   仅 PAY_MODE=mock
// 查询（GET）：
//   /functions/v1/pay?action=status&order_no=...&access_token=...
// 异步回调（由支付平台调用，地址在商户后台配置）：
//   /functions/v1/pay?action=alipay-notify
//   /functions/v1/pay?action=wechat-notify
// =====================================================

import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";

// 支付总模式：mock（演示，不真实扣款）| alipay | wechat
// 选 alipay 时只走支付宝；选 wechat 时只走微信；选 mock 时可用模拟收银台。
const PAY_MODE = (Deno.env.get("PAY_MODE") || "mock").toLowerCase();
// 单价（元）。前端只展示，实际金额以这里为准。
const PAY_PRICE = Number(Deno.env.get("PAY_PRICE") || "9.9");
const PAY_CURRENCY = Deno.env.get("PAY_CURRENCY") || "CNY";
// 发卡方式：stock = 从 cabinet_accounts 领取已录入账号的未售库存；
//           generate = 支付成功后自动生成新卡密（账号字段留空，管理员后台补录）。
const DELIVER_MODE = (Deno.env.get("DELIVER_MODE") || "stock").toLowerCase();
const SITE_ORIGIN = Deno.env.get("SITE_ORIGIN") || "";

const ALIPAY = {
  appId: Deno.env.get("ALIPAY_APP_ID") || "",
  privateKey: Deno.env.get("ALIPAY_PRIVATE_KEY") || "",
  publicKey: Deno.env.get("ALIPAY_PUBLIC_KEY") || "",
  gateway: Deno.env.get("ALIPAY_GATEWAY") || "https://openapi.alipay.com/gateway.do",
  notifyUrl: Deno.env.get("ALIPAY_NOTIFY_URL") || "",
  returnUrl: Deno.env.get("ALIPAY_RETURN_URL") || "",
};

const WECHAT = {
  appId: Deno.env.get("WECHAT_APP_ID") || "",
  mchId: Deno.env.get("WECHAT_MCH_ID") || "",
  apiV3Key: Deno.env.get("WECHAT_API_V3_KEY") || "",
  privateKey: Deno.env.get("WECHAT_PRIVATE_KEY") || "",
  certSerial: Deno.env.get("WECHAT_CERT_SERIAL") || "",
  platformPublicKey: Deno.env.get("WECHAT_PLATFORM_PUBLIC_KEY") || "",
  notifyUrl: Deno.env.get("WECHAT_NOTIFY_URL") || "",
};

const CABINET_OPTIONS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(String);
const CARD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";

const sb = createClient(SUPABASE_URL, SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});

// ---------- 通用工具 ----------

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": SITE_ORIGIN || "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Content-Type": "application/json; charset=utf-8",
  };
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders() });
}

function randomString(len: number, alphabet: string) {
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  let out = "";
  for (let i = 0; i < len; i++) out += alphabet[buf[i] % alphabet.length];
  return out;
}

function randomOrderNo() {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  const stamp =
    d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) +
    p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds());
  return "C" + stamp + randomString(6, "0123456789");
}

function generateCardKey() {
  return randomString(10, CARD_ALPHABET);
}

// 环境变量里的 PEM 常被写成单行或带字面 \n，这里统一还原。
function normalizePem(raw: string, kind: "private" | "public") {
  if (!raw) return "";
  let s = raw.trim().replace(/\\n/g, "\n").replace(/\r/g, "");
  if (s.includes("-----BEGIN")) return s;
  const body = s.replace(/\s+/g, "");
  const label = kind === "private" ? "PRIVATE KEY" : "PUBLIC KEY";
  const lines = body.match(/.{1,64}/g)?.join("\n") || body;
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----`;
}

async function importRsaPrivate(pem: string) {
  const der = Uint8Array.from(
    atob(normalizePem(pem, "private").replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")),
    (c) => c.charCodeAt(0),
  );
  return crypto.subtle.importKey(
    "pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"],
  );
}

async function importRsaPublic(pem: string) {
  const der = Uint8Array.from(
    atob(normalizePem(pem, "public").replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")),
    (c) => c.charCodeAt(0),
  );
  return crypto.subtle.importKey(
    "spki", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"],
  );
}

async function rsaSign(privatePem: string, content: string) {
  const key = await importRsaPrivate(privatePem);
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(content),
  );
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

async function rsaVerify(publicPem: string, content: string, signBase64: string) {
  try {
    const key = await importRsaPublic(publicPem);
    const sig = Uint8Array.from(atob(signBase64), (c) => c.charCodeAt(0));
    return await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5", key, sig, new TextEncoder().encode(content),
    );
  } catch {
    return false;
  }
}

function sortedQueryString(params: Record<string, string>) {
  return Object.keys(params)
    .filter((k) => params[k] !== undefined && params[k] !== null && params[k] !== "")
    .sort()
    .map((k) => `${k}=${params[k]}`)
    .join("&");
}

// ---------- 数据库：订单与发卡 ----------

async function findOrder(orderNo: string, token?: string) {
  let q = sb.from("card_orders").select("*").eq("order_no", orderNo);
  if (token) q = q.eq("access_token", token);
  const { data, error } = await q.maybeSingle();
  if (error) throw new Error("订单查询失败：" + error.message);
  return data;
}

async function countStock(cabinetNo: string) {
  const { count, error } = await sb
    .from("cabinet_accounts")
    .select("id", { count: "exact", head: true })
    .eq("cabinet_no", cabinetNo)
    .eq("status", "stored")
    .eq("key_used", false)
    .is("sold_order_no", null)
    .not("account", "is", null)
    .neq("account", "");
  if (error) throw new Error("库存查询失败：" + error.message);
  return count || 0;
}

// 支付成功后的唯一发卡入口，幂等：同一订单重复回调不会重复发卡。
async function fulfillOrder(order: Record<string, unknown>, tradeNo: string, notifyRaw: string) {
  const orderNo = String(order.order_no);

  // 1) 原子地把订单从 pending 改为 paid；只有首次更新成功才继续发卡。
  const { data: updated, error: updErr } = await sb
    .from("card_orders")
    .update({
      status: "paid",
      trade_no: tradeNo || order.trade_no || null,
      notify_raw: notifyRaw ? notifyRaw.slice(0, 4000) : order.notify_raw,
      paid_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    })
    .eq("order_no", orderNo)
    .eq("status", "pending")
    .select("*");

  if (updErr) throw new Error("订单更新失败：" + updErr.message);
  if (!updated || updated.length === 0) {
    // 已处理过（重复回调），直接返回，保证幂等。
    return { idempotent: true };
  }

  const cabinetNo = String(order.cabinet_no);
  let cardId: number | null = null;
  let secretKey = "";

  if (DELIVER_MODE === "generate") {
    // 自动生成新卡密，账号/密码留空，由管理员在后台补录。
    secretKey = generateCardKey();
    const { data: inserted, error: insErr } = await sb
      .from("cabinet_accounts")
      .insert({
        cabinet_no: cabinetNo,
        secret_key: secretKey,
        account: null,
        account_secret: null,
        status: "stored",
        key_used: false,
        user_viewed: false,
        sold_order_no: orderNo,
      })
      .select("id")
      .single();
    if (insErr) throw new Error("卡密生成失败：" + insErr.message);
    cardId = inserted.id;
  } else {
    // 库存模式：调用 RPC 原子领取一张已录入账号的未售卡密。
    const { data: claimed, error: claimErr } = await sb.rpc("claim_card_for_order", {
      p_order_no: orderNo,
      p_cabinet_no: cabinetNo,
    });
    if (claimErr) throw new Error("库存领取失败：" + claimErr.message);
    const row = Array.isArray(claimed) ? claimed[0] : claimed;
    if (!row) {
      // 极端并发下库存被抢完：订单已收款但无卡可发，保留 paid 并记录，
      // 由管理员在后台人工补卡或退款。
      console.error("NO_STOCK_FOR_PAID_ORDER", orderNo, cabinetNo);
      await sb.from("card_orders")
        .update({ notify_raw: ("[NO_STOCK] " + notifyRaw).slice(0, 4000) })
        .eq("order_no", orderNo);
      return { noStock: true };
    }
    cardId = row.card_id;
    secretKey = row.secret_key;
  }

  const { error: linkErr } = await sb
    .from("card_orders")
    .update({ card_id: cardId, secret_key: secretKey, updated_at: new Date().toISOString() })
    .eq("order_no", orderNo);
  if (linkErr) throw new Error("订单关联卡密失败：" + linkErr.message);

  return { idempotent: false, cardId, secretKey };
}

// ---------- 支付宝 ----------

async function createAlipayPayUrl(orderNo: string, amount: number, subject: string) {
  if (!ALIPAY.appId || !ALIPAY.privateKey || !ALIPAY.publicKey) {
    throw new Error("支付宝参数未配置完整（ALIPAY_APP_ID / ALIPAY_PRIVATE_KEY / ALIPAY_PUBLIC_KEY）");
  }
  const bizContent = JSON.stringify({
    out_trade_no: orderNo,
    total_amount: amount.toFixed(2),
    subject,
    product_code: "FAST_INSTANT_TRADE_PAY",
    timeout_express: "15m",
  });
  // 支付宝要求北京时间（GMT+8），用加 8 小时后取 UTC 字段的方式生成。
  const beijingNow = new Date(Date.now() + 8 * 3600 * 1000)
    .toISOString().replace("T", " ").slice(0, 19);
  const params: Record<string, string> = {
    app_id: ALIPAY.appId,
    method: "alipay.trade.page.pay",
    charset: "utf-8",
    sign_type: "RSA2",
    timestamp: beijingNow,
    version: "1.0",
    biz_content: bizContent,
  };
  if (ALIPAY.notifyUrl) params.notify_url = ALIPAY.notifyUrl;
  if (ALIPAY.returnUrl) params.return_url = ALIPAY.returnUrl;

  const sign = await rsaSign(ALIPAY.privateKey, sortedQueryString(params));
  // 签名串使用未编码的原始值；实际跳转 URL 再对 key/value 分别编码。
  const allParams = { ...params, sign };
  const query = Object.keys(allParams)
    .filter((k) => allParams[k] !== undefined && allParams[k] !== null && allParams[k] !== "")
    .sort()
    .map((k) => encodeURIComponent(k) + "=" + encodeURIComponent(allParams[k]))
    .join("&");
  return ALIPAY.gateway + "?" + query;
}

async function handleAlipayNotify(req: Request) {
  const form = await req.formData();
  const params: Record<string, string> = {};
  form.forEach((v, k) => { params[k] = String(v); });

  const sign = params.sign || "";
  const signType = params.sign_type || "RSA2";
  const verifyParams = { ...params };
  delete verifyParams.sign;
  delete verifyParams.sign_type;

  const ok = await rsaVerify(ALIPAY.publicKey, sortedQueryString(verifyParams), sign);
  if (!ok) return new Response("failure", { status: 400 });

  if (params.app_id !== ALIPAY.appId) return new Response("failure", { status: 400 });
  const order = await findOrder(params.out_trade_no);
  if (!order) return new Response("failure", { status: 404 });
  if (Number(params.total_amount) !== Number(order.amount)) {
    return new Response("failure", { status: 400 });
  }
  if (!["TRADE_SUCCESS", "TRADE_FINISHED"].includes(params.trade_status)) {
    return new Response("success"); // 非成功状态也回 success，避免重复通知
  }

  await fulfillOrder(order, params.trade_no || "", JSON.stringify(params));
  return new Response("success", { headers: { "Content-Type": "text/plain" } });
}

// ---------- 微信 Native ----------

async function wechatAuthorization(method: string, urlPath: string, body: string) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = randomString(32, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
  const message = `${method}\n${urlPath}\n${timestamp}\n${nonce}\n${body}\n`;
  const signature = await rsaSign(WECHAT.privateKey, message);
  return `WECHATPAY2-SHA256-RSA2048 mchid="${WECHAT.mchId}",nonce_str="${nonce}",timestamp="${timestamp}",serial_no="${WECHAT.certSerial}",signature="${signature}"`;
}

async function createWechatCodeUrl(orderNo: string, amount: number, subject: string) {
  if (!WECHAT.appId || !WECHAT.mchId || !WECHAT.privateKey || !WECHAT.certSerial) {
    throw new Error("微信支付参数未配置完整（WECHAT_APP_ID / MCH_ID / PRIVATE_KEY / CERT_SERIAL）");
  }
  const urlPath = "/v3/pay/transactions/native";
  const body = JSON.stringify({
    appid: WECHAT.appId,
    mchid: WECHAT.mchId,
    description: subject,
    out_trade_no: orderNo,
    time_expire: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    notify_url: WECHAT.notifyUrl,
    amount: { total: Math.round(amount * 100), currency: "CNY" },
  });
  const auth = await wechatAuthorization("POST", urlPath, body);
  const resp = await fetch("https://api.mch.weixin.qq.com" + urlPath, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      Authorization: auth,
    },
    body,
  });
  const data = await resp.json();
  if (!resp.ok || !data.code_url) {
    throw new Error("微信下单失败：" + (data.message || resp.status));
  }
  return data.code_url as string;
}

async function decryptWechatResource(resource: {
  ciphertext: string; nonce: string; associated_data?: string;
}) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(WECHAT.apiV3Key),
    { name: "AES-GCM" }, false, ["decrypt"],
  );
  const cipher = Uint8Array.from(atob(resource.ciphertext), (c) => c.charCodeAt(0));
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: new TextEncoder().encode(resource.nonce),
      additionalData: new TextEncoder().encode(resource.associated_data || ""),
    },
    key,
    cipher,
  );
  return JSON.parse(new TextDecoder().decode(plain));
}

async function handleWechatNotify(req: Request) {
  const raw = await req.text();
  const headers = req.headers;
  const timestamp = headers.get("wechatpay-timestamp") || "";
  const nonce = headers.get("wechatpay-nonce") || "";
  const signature = headers.get("wechatpay-signature") || "";

  if (!WECHAT.platformPublicKey) {
    return json({ code: "FAIL", message: "未配置微信支付平台公钥" }, 500);
  }
  const signMessage = `${timestamp}\n${nonce}\n${raw}\n`;
  const ok = await rsaVerify(WECHAT.platformPublicKey, signMessage, signature);
  if (!ok) return json({ code: "FAIL", message: "验签失败" }, 401);

  let event: { resource?: { ciphertext: string; nonce: string; associated_data?: string } };
  try {
    event = JSON.parse(raw);
  } catch {
    return json({ code: "FAIL", message: "报文格式错误" }, 400);
  }
  if (!event.resource) return json({ code: "SUCCESS" });

  const data = await decryptWechatResource(event.resource);
  if (data.trade_state !== "SUCCESS") return json({ code: "SUCCESS" });

  const order = await findOrder(data.out_trade_no);
  if (!order) return json({ code: "FAIL", message: "订单不存在" }, 404);
  if (Number(data.amount?.total) !== Math.round(Number(order.amount) * 100)) {
    return json({ code: "FAIL", message: "金额不一致" }, 400);
  }

  await fulfillOrder(order, data.transaction_id || "", raw);
  return json({ code: "SUCCESS", message: "成功" });
}

// ---------- 主入口 ----------

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders() });
  }

  const url = new URL(req.url);
  const action = url.searchParams.get("action") || "";

  try {
    // 支付平台异步回调（不需要前端 apikey 之外的鉴权，靠验签保证安全）
    if (action === "alipay-notify" && req.method === "POST") {
      return await handleAlipayNotify(req);
    }
    if (action === "wechat-notify" && req.method === "POST") {
      return await handleWechatNotify(req);
    }

    // 订单状态轮询
    if (action === "status" && req.method === "GET") {
      const orderNo = url.searchParams.get("order_no") || "";
      const token = url.searchParams.get("access_token") || "";
      if (!orderNo || !token) return json({ error: "缺少订单参数" }, 400);
      const order = await findOrder(orderNo, token);
      if (!order) return json({ error: "订单不存在" }, 404);
      return json({
        order_no: order.order_no,
        status: order.status,
        amount: order.amount,
        cabinet_no: order.cabinet_no,
        channel: order.channel,
        pay_url: order.pay_url || "",
        code_url: order.code_url || "",
        secret_key: order.status === "paid" ? order.secret_key || "" : "",
        card_id: order.card_id,
      });
    }

    if (req.method !== "POST") return json({ error: "Method Not Allowed" }, 405);
    const body = await req.json().catch(() => ({}));
    const act = body.action || "create-order";

    if (act === "create-order") {
      const cabinetNo = String(body.cabinet_no || "");
      const channel = String(body.channel || "mock").toLowerCase();
      if (!CABINET_OPTIONS.includes(cabinetNo)) {
        return json({ error: "请选择正确的柜号（1-10）" }, 400);
      }
      if (!["mock", "alipay", "wechat"].includes(channel)) {
        return json({ error: "不支持的支付方式" }, 400);
      }
      if (channel !== "mock" && PAY_MODE !== channel && PAY_MODE !== "both") {
        return json({ error: `当前服务端支付模式为 ${PAY_MODE}，未开启 ${channel}` }, 403);
      }
      if (channel === "mock" && PAY_MODE !== "mock" && PAY_MODE !== "both") {
        return json({ error: "演示支付未开启" }, 403);
      }

      // 库存模式下单前先确认有货
      if (DELIVER_MODE === "stock") {
        const stock = await countStock(cabinetNo);
        if (stock <= 0) {
          return json({ error: `${cabinetNo} 号柜暂时无可用卡密，请更换柜号或联系管理员` }, 409);
        }
      }

      const orderNo = randomOrderNo();
      const accessToken = randomString(32, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
      const subject = `Bomtoon 成品号-${cabinetNo}号柜卡密`;

      const { error: insErr } = await sb.from("card_orders").insert({
        order_no: orderNo,
        access_token: accessToken,
        cabinet_no: cabinetNo,
        amount: PAY_PRICE.toFixed(2),
        channel,
        status: "pending",
      });
      if (insErr) throw new Error("创建订单失败：" + insErr.message);

      const result: Record<string, unknown> = {
        order_no: orderNo,
        access_token: accessToken,
        amount: Number(PAY_PRICE.toFixed(2)),
        cabinet_no: cabinetNo,
        channel,
      };

      if (channel === "alipay") {
        const payUrl = await createAlipayPayUrl(orderNo, PAY_PRICE, subject);
        await sb.from("card_orders").update({ pay_url: payUrl }).eq("order_no", orderNo);
        result.pay_url = payUrl;
      } else if (channel === "wechat") {
        const codeUrl = await createWechatCodeUrl(orderNo, PAY_PRICE, subject);
        await sb.from("card_orders").update({ code_url: codeUrl }).eq("order_no", orderNo);
        result.code_url = codeUrl;
      } else {
        result.mock = true;
      }
      return json(result);
    }

    if (act === "mock-pay") {
      if (PAY_MODE !== "mock" && PAY_MODE !== "both") {
        return json({ error: "演示支付未开启" }, 403);
      }
      const orderNo = String(body.order_no || "");
      const token = String(body.access_token || "");
      const order = await findOrder(orderNo, token);
      if (!order) return json({ error: "订单不存在" }, 404);
      if (order.status === "paid") {
        return json({ status: "paid", secret_key: order.secret_key || "" });
      }
      const fulfilled = await fulfillOrder(order, "MOCK_" + orderNo, "mock pay");
      const fresh = await findOrder(orderNo, token);
      return json({
        status: "paid",
        secret_key: fresh?.secret_key || "",
        no_stock: !!fulfilled.noStock,
      });
    }

    return json({ error: "未知 action" }, 400);
  } catch (err) {
    console.error("pay function error", err);
    return json({ error: err instanceof Error ? err.message : "服务器错误" }, 500);
  }
});
