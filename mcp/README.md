# AssetX MCP Server

把 X 测绘系统（assetx.example.com）的只读 AI API 包成 MCP 工具，让 Claude Code 之类的客户端直接查资产，
不用再手写 curl 或翻页面。

1.1.0 通过 `/api/mcp` 自动获取线上工具定义并转发查询；服务端复用 `/api/ai/v1/*`——**全部只读**（服务端 `read_only: true`），
不碰 ingest 写路径，也不直连数据库。

在 X 的「设置 → API / MCP 调用统计」查看次数。管理员可查看全部、管理员和用户汇总及用户明细，普通用户查看自己的统计。新版适配器带有调用来源标识，工具请求计入 MCP 次数；旧进程需要重启后才会使用新版标识，旧脚本需更新。托管 HTTP MCP 的统计由服务器自动完成。

## 1. 拿一个 AI token

Token 形如 `xai_...`，在 X 里创建，有 scope 和有效期。两种方式：

**方式 A：X 界面**（推荐）
登录 assetx.example.com → AI Token 页面 → 新建 → **明文只显示一次，当场复制**。

**方式 B：命令行**

```bash
# 1) 登录拿 JWT
curl -s https://assetx.example.com/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"<你的用户名>","password":"<密码>"}'
# → 记下返回里的 token

# 2) 用 JWT 建 AI token
curl -s https://assetx.example.com/api/me/ai-tokens \
  -H 'Authorization: Bearer <上一步的 JWT>' \
  -H 'Content-Type: application/json' \
  -d '{"name":"mcp","scopes":["assets:read","metadata:read","intelligence:read"]}'
# → 返回里的明文 token 只出现这一次
```

可用 scope：

| scope | 开放的工具 |
|---|---|
| `assets:read` | `assetx_search_assets`、`assetx_get_asset`、`assetx_search_mobile_assets`、`assetx_search_library`、`assetx_get_library_stats` |
| `metadata:read` | `assetx_overview`、`assetx_list_vendors`、`assetx_list_scopes`、`assetx_list_tasks` |
| `intelligence:read` | `assetx_list_paths`、`assetx_list_javascript`、`assetx_list_changes`、`assetx_search_rule_matches`、`assetx_get_relations`、`assetx_search_facts` |
| `assets:read` + `intelligence:read` | `assetx_get_host` |
| `assets:raw` | 允许 `include_raw=true` 取原始 raw/extra（很大，一般不给） |

## 2. 接到 Claude Code

```bash
claude mcp add assetx \
  --env ASSETX_URL=https://assetx.example.com \
  --env ASSETX_AI_TOKEN=xai_你的token \
  -- node F:\111\cursor\X\mcp\index.js
```

或手写配置：

```json
{
  "mcpServers": {
    "assetx": {
      "command": "node",
      "args": ["F:\\111\\cursor\\X\\mcp\\index.js"],
      "env": {
        "ASSETX_URL": "https://assetx.example.com",
        "ASSETX_AI_TOKEN": "xai_你的token"
      }
    }
  }
}
```

> Token 是明文存在配置里的。**放用户级配置（`~/.claude.json`），别放进会提交到 git 的项目级 `.mcp.json`。**

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `ASSETX_URL` | `https://assetx.example.com` | X 地址 |
| `ASSETX_AI_TOKEN` | 无，必填 | AI token |
| `ASSETX_TIMEOUT_MS` | `30000` | 单次请求超时 |

## 3. 工具

| 工具 | 用途 |
|---|---|
| `assetx_whoami` | 看 token 身份、scope、过期时间、可用端点。排查 401/403 先用它 |
| `assetx_overview` | 资产/单位/根域名/任务总数与风险分布 |
| `assetx_search_assets` | **主力**。按关键词/类型/风险/单位/根域/状态码检索，支持排序和 `updated_after` 增量拉取 |
| `assetx_get_asset` | 按 ID 取单条完整详情 |
| `assetx_list_vendors` | 列出 SRC 单位（组），拿 `vendor_id` |
| `assetx_list_scopes` | 列出根域名，可按 `vendor_id` 过滤 |
| `assetx_list_tasks` | 采集任务及状态 |
| `assetx_list_paths` | jscrawl 从 JS 提取的接口/路由路径 |
| `assetx_list_javascript` | JS 文件情报（`is_key`/`key_score`/端点数/sourcemap） |
| `assetx_list_changes` | 资产字段变化历史，做监控用 |
| `assetx_search_mobile_assets` | APP / 小程序 / 公众号；归属状态、今日 / 近7天 / 监控后新增 |
| `assetx_search_library` | 按主机聚合的资产库，与网页统计口径一致 |
| `assetx_get_host` | 主机档案：网站、路径、JS、指纹、证书和规则 |
| `assetx_get_library_stats` | 指定主机的路径、外链、关键 JS 和规则命中数量 |
| `assetx_search_rule_matches` | 规则命中，沿用角色脱敏和 SRC 可见范围 |
| `assetx_get_relations` | 域名 / IP / CNAME / 服务 / 外链 / JS 关系 |
| `assetx_search_facts` | 分页查询结构化指纹、DNS、证书等事实 |

工具定义来自线上 `tools/list`，按 Token scope 过滤；具备全部查询 scope 时为 17 个工具。升级本地文件后，需要重启或重新连接客户端的 MCP 服务。后续后端新增工具时，重新加载工具列表即可同步。原有 `assetx_list_paths` 等名称保持兼容。

移动资产参数：`type=app|miniapp|wechat|all`、`ownership=all|verified|matched|pending|confirmed|rejected`、`new_since=all|today|week|watch`、`vendor_id`。专用工具默认 `ownership=verified`；通用资产工具默认 `all`。`today` 按北京时间；通用工具使用归属和新增筛选时，须指定一种移动类型。

## 4. 上下文控制

资产表 30 多列且含 raw/extra 大字段（web 类型 raw 均值 5KB，最大 31KB），整条塞回对话会瞬间吃满上下文。所以：

- 列表工具默认只回**关键列**并丢掉空值；要全字段传 `full=true`
- 默认 `size=20`（服务端上限 200）
- 输出是「一行摘要 + 紧凑 JSON」，比缩进 JSON 省不少 token
- `include_raw` 默认 `false`，且需要 `assets:raw` scope
- 资产、任务、路径、JS、变更、规则和事实列表默认 `include_total=false`，返回 `total=null`、`total_exact=false`；按 `has_more` 翻页，不应把 `null` 当成 0
- 确实需要精确总数时传 `include_total=true`；大范围精确计数会更慢
- 总览与网页共用后台统计快照，资产总量和分类统计会有短暂延迟
- 关系图有展示预算；完整明细使用对应的分页工具继续查询

服务端限流 **300 次/分钟**，触发会返回 429。

## 5. 自检

```bash
node selftest.js                          # 无 Token 时只验证 stdio 握手
ASSETX_AI_TOKEN=xai_xxx node selftest.js  # 从线上获取工具并验证查询（勿把真实 Token 写入命令历史）
```

## 6. 用法示例

配好之后直接说人话：

- 「阿里这个组下面有多少 web 资产，列前 20 个」
- 「查所有 status_code 是 200 且有 title 的资产」
- 「9 月 1 号以后更新的资产有哪些」（走 `updated_after` 增量）
- 「哪些 JS 被判定为关键（is_key），按 key_score 排」
- 「最近哪些资产的标题或 IP 变了」
