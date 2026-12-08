# AnimeNav CF

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ouya520/anime-nav-cf)

基于 **Cloudflare Workers + Static Assets + D1 + Cron Triggers** 的无服务器个人动漫导航页，完全运行在 Cloudflare **免费额度**内，无需 VPS、无需修改配置文件、无需提前配置环境变量。

## 功能特性

- **极简透明界面**：默认全透明搜索框（悬停或输入时浮现毛玻璃）、无框微光图标、移动端左右滑动切换分组。
- **三源自动容灾高清壁纸**：通过 Cloudflare Cron 每小时自动换图，支持 **Wallhaven → Konachan.net → Yande.re** 三源无缝接管（含独立冷却、9 秒总耗时预算、本地标签去杂图与像素密度防糊）及后台静默预热下一张，彻底免疫共享出口 IP 限流。
- **真正一键部署**：支持 Cloudflare 自动创建 D1 数据库、首次访问自动建表、直接在网页上设置管理员账号和密码（PBKDF2-SHA256 加盐哈希存入 D1）。

## 一键部署（推荐）

只需准备一个 GitHub 账号和一个 Cloudflare 免费账号，全程网页点选，无需改任何代码：

### 第 1 步：点击一键部署
1. 点击上方 **Deploy to Cloudflare** 按钮。
2. 按页面提示登录 Cloudflare 并授权连接 GitHub。
3. 确认仓库名称与 Worker 名称（保持默认即可），点击 **Create and Deploy**。
   - Cloudflare 会自动在你的 GitHub 账号下创建副本仓库，并自动创建及绑定 `anime-nav-db` D1 数据库，等待约 30 秒即可部署完成。

### 第 2 步：打开网页设置管理员密码
1. 部署完成后点击页面给出的 `*.workers.dev` 访问地址。
   > 如所在网络访问 `workers.dev` 不稳定，可在 Worker 详情页进入 **Settings → Domains & Routes → Add → Custom domain** 绑定自己的域名。
2. 首次打开会自动创建数据表并拉取首张高清动漫壁纸，页面将显示**「首次使用 · 请设置管理员账号和密码」**。
3. 输入账号（默认 `admin`）与密码（至少 6 位），点击**完成初始化并登录**即可开始使用。

## 备选：手动连接 GitHub 部署

如果不使用一键按钮，也可以手动导入：
1. 点击本页右上角 **Fork** 将仓库复制到自己的 GitHub。
2. 登录 Cloudflare 控制台，进入 **Compute (Workers) → Workers & Pages → Create → Continue with GitHub**，选择 Fork 后的仓库。
3. 部署命令保持默认（`npx wrangler deploy`），直接点击 **Save and Deploy**（Wrangler 会自动创建并绑定 D1 数据库，无需手动修改 `wrangler.toml`）。
4. 部署完成后打开域名，按上述第 2 步设置管理员密码即可。

## 常用配置与维护

### 1. 修改站点标题
在你的仓库中编辑 `wrangler.toml`，修改 `BRAND_NAME` 的值并提交，Cloudflare 会自动重新部署：
```toml
[vars]
BRAND_NAME = "我的动漫导航"
```

### 2. 忘记密码如何重置
任选以下两种方式之一：
- **方式一（通过环境变量覆盖）**：在 Cloudflare 控制台进入该 Worker → **Settings → Variables and Secrets → Add**，添加一个类型为 **Secret** 的变量，名称填 `ADMIN_PASSWORD`，值填新密码，保存后即可直接用新密码登录（账号默认 `admin`）。
- **方式二（清空记录重新初始化）**：在 Cloudflare 控制台进入 **Storage & Databases → D1 SQL Database → anime-nav-db → Console**，执行以下 SQL 后刷新网页即可重新设置密码：
  ```sql
  DELETE FROM settings WHERE key = 'admin_pass';
  ```

### 3. 免费额度说明
- **Cloudflare Workers**：每天 100,000 次免费请求。
- **Cloudflare D1**：每天 5,000,000 次读、100,000 次写、5 GB 免费存储。
- 个人日常使用完全在免费额度内，无需绑卡付费。

## 致谢与代码来源

- **灵感与接口兼容来源**：本项目的交互风格与接口设计参考并兼容开源导航面板 [Sun-Panel](https://github.com/hslr-s/sun-panel)，衷心感谢原作者 [@hslr-s](https://github.com/hslr-s) 的优秀创意与开源贡献。本项目基于其使用体验面向 Cloudflare Workers + D1 无服务器架构进行了独立重写与轻量化定制。
- **壁纸与基础设施**：感谢 [Wallhaven](https://wallhaven.cc/)、[Konachan.net](https://konachan.net/) 与 [Yande.re](https://yande.re/) 提供的高清动漫壁纸接口，以及 Cloudflare 提供的 Workers 与 D1 免费额度支持。
- **开发协助**：特别感谢 **Gemini** 在本项目无服务器架构重构、界面细节打磨与一键部署优化全过程中提供的协助。
