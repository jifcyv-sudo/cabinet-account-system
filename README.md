# 柜子账号查询系统

包含：

- `query.html`：用户账号查询端
- `admin.html`：管理端账号后台
- `supabase-setup.sql`：Supabase 表权限、RLS、日志表和查询 RPC 完整 SQL

## 使用

1. 在 Supabase SQL Editor 执行 `supabase-setup.sql`。
2. 打开 `admin.html`，使用 Supabase Auth 管理员账号登录。
3. 打开 `query.html`，输入柜子密钥并选择柜号查询。

查询端通过受控 RPC `public.query_cabinet_account(text, text)` 完成校验和一次性作废。
