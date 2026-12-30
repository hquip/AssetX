# Ghost Sync

只读 Ghost `sessions.db`，把资产和可选的 checkpoint 结果增量推送到 AssetX。

## 使用

```powershell
pnpm install
pnpm start -- --db C:\path\sessions.db --api http://127.0.0.1:3000 --token <ingest-token>
pnpm start -- --watch --interval 15 --timeout 30 --include-checkpoints
```

常用环境变量：`GHOST_DB`、`ASSETX_API`、`ASSETX_TOKEN`、`ASSETX_SOURCE`、`ASSETX_VENDOR`、`ASSETX_TIMEOUT`、`GHOST_DEAD_LETTER`。

使用 `pnpm start -- --help` 查看全部参数。`--batch` 必须是 1 到 10000 的整数，`--limit` 必须是非负整数，`--interval` 和 `--timeout` 必须是正数。

## 水位与恢复

- 水位绑定规范化后的数据库路径、AssetX API、source 和 `includeRaw`。身份不一致会终止运行，避免多个同步源误用同一个水位。
- `--full` 是显式重置，会同时清空 asset 和 checkpoint 水位。切换数据库、API、source 或 `--include-raw` 时，优先使用独立的 `--watermark`；只有确认需要重放时才使用 `--full`。
- 水位先写同目录临时文件、执行 `fsync`，再原子替换。JSON 或结构损坏时会保留 `.corrupt*.bak` 并终止，不会静默从 0 开始。
- 无法解析的 asset 或 checkpoint 会追加到 `<watermark>.dead-letter.ndjson`，同步水位停在失败记录之前并终止。修复 Ghost 源库中的该记录后直接重跑即可继续；dead-letter 中保留了失败游标、原因和原始行，可用于定位和人工恢复。
- 若确认要隔离而不是修复某条 asset，可显式使用 `--from-id <失败记录 ID>` 从它之后继续；该原始记录仍保留在 dead-letter，之后应修复源数据并单独补录。
- dead-letter 可能含原始资产数据，应按源数据库相同的敏感级别保存。

HTTP 请求默认 30 秒超时。仅网络错误、`429` 和 `5xx` 会重试；其他 `4xx` 会立即失败。watch 模式收到 `SIGINT` 或 `SIGTERM` 后会中断等待/HTTP 请求、关闭数据库并退出。

## 验证

```powershell
pnpm check
```
