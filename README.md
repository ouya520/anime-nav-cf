# anime-nav-cf

Serverless anime personal navigation page for Cloudflare Workers + D1 free tier.

## 极简 2 步部署说明

1. **创建 D1 数据库并配置 `wrangler.toml`**
   - 在 Cloudflare 控制台或使用 `wrangler d1 create anime-nav-db` 创建 D1 数据库，并将返回的 `database_id` 填入 `wrangler.toml` 中的 `YOUR_D1_DATABASE_ID`。
   - 支持自动建表，也可手动执行 `npm run db:init` 导入 `schema.sql`。

2. **配置环境变量并部署**
   - 必填 Secret：设置 `ADMIN_PASSWORD`（通过 `wrangler secret put ADMIN_PASSWORD` 或在控制台配置）。
   - 可选变量：`ADMIN_USERNAME`（管理员用户名）、`BRAND_NAME`（站点名称，默认 `AnimeNav`）。
   - 执行 `npm run deploy` 完成部署。
