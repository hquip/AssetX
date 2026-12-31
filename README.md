# AssetX（X · 通用资产测绘平台）

AssetX 是一套面向安全研究与资产管理的通用网络空间资产接入、规范化、检索、变更监控与 AI 只读分析平台。支持 Ghost 及任意第三方采集器通过标准 Ingest API 推送资产，内置 Web 控制台、网站变更监控、移动资产监控、HaENet 规则引擎与 MCP 只读查询服务。

## 系统架构

```text
Ghost / 采集器 ──POST /api/v1/ingest (Bearer Token)──▶ Fastify API (Node 22 + Worker Threads)
                                                             │ 规范化 / 去重 / 触发器快照
                                                             ▼
React SPA (Vite + Tailwind) ◀─── REST + JWT ───▶ PostgreSQL 18 (触发器实时统计快照)
AI 客户端 / Claude / Codex  ◀─── /api/mcp & /api/ai/v1/* (xai_ 只读 Token) ───┘
```

### 目录结构

| 目录 | 说明 |
|---|---|
| `server/` | 后端服务（Node.js 22 + Fastify 5 + TypeScript + PostgreSQL 18），含 Worker 读写隔离通道、触发器总览快照、资产质量治理、网站监控 Worker、规则引擎、邀请码与续费链接 |
| `client/` | 前端控制台（React 18 + Vite 6 + TypeScript + Tailwind CSS） |
| `ghost/` | Ghost 信息收集与资产推送核心引擎（Go 1.22+），支持多源子域/空间测绘、JS 抓取与敏感规则扫描、本地 SQLite Outbox 断点续传与内嵌管理面板（`/ghostpanel`） |
| `mcp/` | 本地 stdio MCP 适配器，自动同步线上只读工具列表供 Claude Code / Codex / Cursor 等客户端调用 |
| `tools/ghost-sync/` | Ghost `sessions.db` 只读历史与增量同步工具 |
| `mobile-watch/` | 移动端资产（APP / 小程序 / 公众号）每日定时监控模块 |
| `collectors/bdziyi/` | 外部 SRC 目录数据同步与处理脚本 |
| `deploy/` | 生产环境 `Dockerfile`、`compose.yaml`、`postgres.compose.yaml`、`Caddyfile.assetx`、数据库索引迁移及备份脚本 |
| `docs/` | AI 只读接口规范（`ai-read-api.md`）与采集工具规则同步协议（`information-tool-rule-integration.md`） |

要求 **Node.js 22.5+**、**pnpm 10+** 与 **PostgreSQL 18**（支持 SQLite 本地单测/开发模式）。

## 核心能力

- **多源资产聚合与归属管理**：按自然身份跨采集来源去重聚合，保留各来源首次/最近观测时间、次数及厂商/根域（SRC）归属关系。
- **结构化测绘视图**：统一管理网站、域名、IP、端口、APP、小程序、公众号资产，支持 URL 路径、外链、服务、DNS/证书、关键 JS 版本历史、规则命中与主机关系多视图检索。
- **HaENet 规则库集成**：内置 HaENet 兼容规则集（`server/resources/hae/`，Apache-2.0），支持规则分发、命中回传与敏感凭证脱敏。
- **网站变更监控与移动资产监控**：支持站点基线构建、状态/内容变更检测与移动资产每日增量巡检。
- **SRC 排行榜实时监控与推送**：内置 31 个在营国内外免登录 SRC / Bug Bounty 公开榜单适配器（国内 25 榜：小米、字节、腾讯、美团、快手、爱奇艺、贝壳、华为季度/总榜、京东、百度、阿里、B站、携程、同程、酷狗、Soul、优刻得、吉利、华住、有赞、新浪、东方财富、途牛、唯品会；国外 6 榜：HackerOne 季度/高危/总榜、YesWeHack、Intigriti 总榜/高危榜），支持国内/国外分区筛选与推送隔离、按名次范围（前 5/10/20/50 名）过滤、每日定时汇总日报与可视化自定义 JSON/HTML 榜单源，支持钉钉 ActionCard、飞书卡片（带加签）、企业微信、Telegram 与自定义 Webhook。
- **权限隔离与成员管理**：三级 RBAC（`admin` / `operator` / `viewer`）、按 SRC 厂商隔离可见范围、邀请码注册、单次及共享会员续费链接。
- **AI 只读接口与 MCP 协议**：签发独立 `xai_` 只读 Token，支持 `/api/ai/v1/*` 与 `/api/mcp`（自动暴露资产、路径、JS、规则命中、主机聚合、变更记录、移动资产等查询工具），严格隔离管理接口。

## 快速开始

### 1. Docker Compose 部署（推荐）

```bash
cd deploy
cp assetx.env.example assetx.env
cp postgres.env.example postgres.env
# 编辑 assetx.env 与 postgres.env，填入强随机密钥与密码

docker network create deploy_default || true
docker compose -f postgres.compose.yaml up -d --wait
docker compose -f compose.yaml up -d --build --wait
```

前端生产构建：

```bash
cd client
pnpm install --frozen-lockfile
pnpm build
# 将 client/dist 交由 Caddy/Nginx 托管，配置参考 deploy/Caddyfile.assetx
```

### 2. 本地开发

```bash
# 后端
cd server
pnpm install
pnpm seed
pnpm dev

# 前端
cd client
pnpm install
pnpm dev
```

前端默认访问 `http://127.0.0.1:5173`，后端监听 `http://127.0.0.1:3000`。生产环境必须通过环境变量显式配置 `JWT_SECRET`、`ADMIN_USER`、`ADMIN_PASS`、`INGEST_TOKEN` 与 `CORS_ORIGINS`，程序会拒绝使用默认开发凭据启动生产模式。

### 3. MCP 客户端接入

详见 [`mcp/README.md`](mcp/README.md) 与 [`docs/ai-read-api.md`](docs/ai-read-api.md)。

```bash
cd mcp
npm install
ASSETX_URL=https://assetx.example.com ASSETX_AI_TOKEN=xai_YOUR_TOKEN node index.js
```

### 4. Ghost 采集引擎编译与运行

```bash
cd ghost
cp config.yaml.example config.yaml
cp runtime.env.example runtime.env
# 编辑 config.yaml 填入各测绘数据源 API Key，编辑 runtime.env 填入 ASSETX_URL 与 ASSETX_TOKEN

go build -o ghost ./cmd/enscan
./run.sh
```

### 5. Ghost 历史数据同步（可选）

```bash
cd tools/ghost-sync
pnpm install
pnpm start -- --db /path/to/sessions.db --token <ingest-token> --source ghost --full
```

## 许可与声明

本项目包含源自上游 HaENet 的规则文件，相关来源与 Apache-2.0 声明见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
