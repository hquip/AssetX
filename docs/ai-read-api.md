# X AI 只读接口

X 为 AI 客户端提供独立的只读 API。它不接受用户 JWT 或采集端 `ax_` Token，
只能使用管理员签发并绑定到具体用户的 `xai_` Token。

## 授权

管理员可在创建邀请码时选择“支持 AI”，通过该邀请码注册的用户会自动获得 AI
接口资格。获授权用户登录后，可在“系统设置 -> AI API”自行生成和管理自己的
Token，无需管理员逐个签发。管理员仍可在“AI API 授权”中统一管理全部 Token，
并单独授予原始数据权限。

原始 Token 只显示一次，服务端仅保存 SHA-256 摘要。绑定用户被停用、删除、取消
AI 授权或会员到期，或者 Token 被停用、撤销、到期后，访问立即失效。取消用户
AI 授权时，其旧 Token 会同步停用，重新授权不会自动恢复旧 Token。

已使用的邀请码支持“批量支持 AI / 批量关闭 AI”，可一次更新该邀请码下所有
既有账号；批量关闭同样会停用旧 Token。

```http
Authorization: Bearer xai_<token>
```

权限范围：

| Scope | 能力 |
|---|---|
| `assets:read` | 资产列表、资产详情和关联资产 |
| `metadata:read` | 概览、厂商、根域和采集任务 |
| `intelligence:read` | URL 路径、关键 JavaScript、事实和变化记录 |
| `assets:raw` | 显式请求时返回 `raw`、`extra` 和结构化 metadata；必须同时有 `assets:read` |

普通用户自助 Token 仅能选择前三项只读权限，最多保留 5 个、最长 90 天且不能
超过账号到期时间。`assets:raw` 只能由管理员授予。

## 接口

所有接口均为 `GET`，API 版本固定为 `/api/ai/v1`。

| Path | Scope | 说明 |
|---|---|---|
| `/me` | 任意 | 当前 Token、绑定用户、权限和可用端点 |
| `/overview` | `metadata:read` | 资产、厂商、范围、任务及风险统计 |
| `/assets` | `assets:read` | 分页检索标准化资产 |
| `/assets/{id}` | `assets:read` | 单资产、来源和关联项；有情报权限时附带路径、JS、事实和变化 |
| `/vendors` | `metadata:read` | 厂商及资产数量 |
| `/scopes` | `metadata:read` | 根域及资产数量 |
| `/tasks` | `metadata:read` | 采集任务 |
| `/paths` | `intelligence:read` | 跨资产查询 URL 路径和参数 |
| `/javascript` | `intelligence:read` | 跨资产查询关键 JS；`key_only=false` 可查看全部 |
| `/changes` | `intelligence:read` | 相邻观测的字段变化 |

分页接口统一返回：

```json
{
  "items": [],
  "total": 0,
  "page": 1,
  "size": 50,
  "has_more": false
}
```

资产查询支持现有高级搜索语法以及 `source`、`type`、`risk`、`risks`、
`vendor_id`、`scope_id`、`task_id`、`status`、`sort`、`dir`、
`updated_after`。单页最多 200 条。

```bash
curl -sS 'https://assetx.example.com/api/ai/v1/assets?risk=high&size=50' \
  -H 'Authorization: Bearer xai_REPLACE_ME'

curl -sS 'https://assetx.example.com/api/ai/v1/javascript?key_only=true&size=100' \
  -H 'Authorization: Bearer xai_REPLACE_ME'
```

默认响应不会包含 `raw`、`extra` 或任意 metadata。仅持有 `assets:raw` 的 Token
可以对支持的接口传 `include_raw=true`。
