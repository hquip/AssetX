-- 用户（登录）
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'viewer',
  enabled       INTEGER NOT NULL DEFAULT 1,
  ai_access_enabled INTEGER NOT NULL DEFAULT 0 CHECK(ai_access_enabled IN (0,1)),
  plan          TEXT NOT NULL DEFAULT 'trial',   -- trial | member
  -- 可同时查看的 SRC（厂商）数量。-1 = 不限；0 = 一个都看不到。
  src_quota      INTEGER NOT NULL DEFAULT 2 CHECK(src_quota >= -1),
  src_swap_limit INTEGER NOT NULL DEFAULT 3 CHECK(src_swap_limit >= 0),
  src_swap_used  INTEGER NOT NULL DEFAULT 0 CHECK(src_swap_used >= 0),
  expire_at     TEXT,
  invite_id     INTEGER REFERENCES invite_codes(id) ON DELETE SET NULL,
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 用户当前选中的 SRC（厂商）。行数上限即 users.src_quota，由应用层校验。
CREATE TABLE IF NOT EXISTS user_vendors (
  user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  vendor_id INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
  picked_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (user_id, vendor_id)
);
CREATE INDEX IF NOT EXISTS idx_user_vendors_user ON user_vendors(user_id);

-- 邀请码（仅保存摘要；原始邀请码只在创建响应中返回一次）
CREATE TABLE IF NOT EXISTS invite_codes (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  code_hash     TEXT UNIQUE NOT NULL CHECK(length(code_hash) = 64),
  code_hint     TEXT NOT NULL DEFAULT '',
  name          TEXT NOT NULL DEFAULT '',
  role          TEXT NOT NULL DEFAULT 'viewer' CHECK(role IN ('operator','viewer')),
  plan          TEXT NOT NULL DEFAULT 'trial' CHECK(plan IN ('trial','member')),
  account_days  INTEGER CHECK(account_days IS NULL OR account_days BETWEEN 1 AND 3650),
  max_uses      INTEGER NOT NULL DEFAULT 1 CHECK(max_uses BETWEEN 1 AND 1000),
  used_count    INTEGER NOT NULL DEFAULT 0 CHECK(used_count >= 0 AND used_count <= max_uses),
  enabled       INTEGER NOT NULL DEFAULT 1,
  ai_access_enabled INTEGER NOT NULL DEFAULT 0 CHECK(ai_access_enabled IN (0,1)),
  -- 用此码注册的新账号带上的 SRC 额度与替换次数（-1 = 不限）
  src_quota      INTEGER NOT NULL DEFAULT 2 CHECK(src_quota >= -1),
  src_swap_limit INTEGER NOT NULL DEFAULT 3 CHECK(src_swap_limit >= 0),
  expires_at    TEXT,
  created_by    INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_used_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_invite_codes_status ON invite_codes(enabled, expires_at, used_count);
CREATE INDEX IF NOT EXISTS idx_invite_codes_creator ON invite_codes(created_by, created_at);

-- 审计日志（actor_username 保留操作发生时的用户名快照）
CREATE TABLE IF NOT EXISTS audit_logs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  actor_username TEXT NOT NULL DEFAULT '',
  action        TEXT NOT NULL,
  target_type   TEXT NOT NULL DEFAULT '',
  target_id     TEXT NOT NULL DEFAULT '',
  detail        TEXT,
  method        TEXT NOT NULL DEFAULT '',
  path          TEXT NOT NULL DEFAULT '',
  status_code   INTEGER,
  ip            TEXT NOT NULL DEFAULT '',
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);

-- 接入 Token（收集工具上报凭据）
CREATE TABLE IF NOT EXISTS ingest_tokens (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  token        TEXT UNIQUE NOT NULL,
  name         TEXT NOT NULL DEFAULT '',
  source       TEXT NOT NULL DEFAULT '',
  enabled      INTEGER NOT NULL DEFAULT 1,
  created_at   TEXT NOT NULL DEFAULT (datetime('now')),
  last_used_at TEXT
);

-- AI 只读接口 Token。原始 Token 只在创建响应中返回一次，数据库仅保存摘要。
CREATE TABLE IF NOT EXISTS ai_api_tokens (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT UNIQUE NOT NULL CHECK(length(token_hash) = 64),
  token_hint   TEXT NOT NULL,
  name         TEXT NOT NULL DEFAULT '',
  scopes       TEXT NOT NULL DEFAULT '["assets:read"]',
  enabled      INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  expires_at   TEXT NOT NULL,
  created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at   TEXT NOT NULL DEFAULT (datetime('now')),
  last_used_at TEXT,
  last_used_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ai_api_tokens_user ON ai_api_tokens(user_id, enabled);
CREATE INDEX IF NOT EXISTS idx_ai_api_tokens_expiry ON ai_api_tokens(enabled, expires_at);

-- SRC 厂商
CREATE TABLE IF NOT EXISTS vendors (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT UNIQUE NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  region     TEXT NOT NULL DEFAULT 'domestic' CHECK(region IN ('domestic','foreign')),
  platform   TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 根域名
CREATE TABLE IF NOT EXISTS scopes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  domain     TEXT UNIQUE NOT NULL,
  vendor_id  INTEGER REFERENCES vendors(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 采集任务 / 会话
CREATE TABLE IF NOT EXISTS tasks (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ext_id     TEXT,
  source     TEXT NOT NULL DEFAULT '',
  name       TEXT NOT NULL DEFAULT '',
  targets    TEXT NOT NULL DEFAULT '',
  node       TEXT NOT NULL DEFAULT 'local',
  status     TEXT NOT NULL DEFAULT 'done',   -- queued | running | done | failed
  progress   INTEGER NOT NULL DEFAULT 100,
  found      INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  raw        TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_ext ON tasks(source, ext_id) WHERE ext_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_updated ON tasks(updated_at DESC);

-- 资产（通用模型：type + 标准字段 + extra/raw）
CREATE TABLE IF NOT EXISTS assets (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  type        TEXT NOT NULL DEFAULT 'other',   -- web|domain|subdomain|ip|port|service|cert|company|email|leak|other
  dedup_key   TEXT NOT NULL,
  host        TEXT,
  domain      TEXT,
  ip          TEXT,
  port        INTEGER,
  protocol    TEXT,
  url         TEXT,
  title       TEXT,
  status_code INTEGER,
  body_size   INTEGER,
  server      TEXT,
  frameworks  TEXT,                            -- json array
  cname       TEXT,
  cert        TEXT,                            -- json
  org         TEXT,
  country     TEXT,
  province    TEXT,
  city        TEXT,
  asn         TEXT,
  icp         TEXT,
  risk        TEXT NOT NULL DEFAULT 'info',    -- critical|high|medium|low|info
  tags        TEXT,                            -- json array
  source      TEXT NOT NULL DEFAULT '',
  vendor_id   INTEGER REFERENCES vendors(id) ON DELETE SET NULL,
  scope_id    INTEGER REFERENCES scopes(id) ON DELETE SET NULL,
  task_id     INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
  first_seen  TEXT NOT NULL DEFAULT (datetime('now')),
  last_seen   TEXT NOT NULL DEFAULT (datetime('now')),
  extra       TEXT,                            -- json（未知标准列的字段）
  raw         TEXT,                            -- json（原始整条）
  UNIQUE(type, dedup_key)
);
CREATE INDEX IF NOT EXISTS idx_assets_host     ON assets(host);
CREATE INDEX IF NOT EXISTS idx_assets_domain   ON assets(domain);
CREATE INDEX IF NOT EXISTS idx_assets_ip       ON assets(ip);
CREATE INDEX IF NOT EXISTS idx_assets_risk     ON assets(risk);
-- idx_assets_source / idx_assets_type 已删除，见文件末尾「已废弃的索引」一节。
CREATE INDEX IF NOT EXISTS idx_assets_vendor   ON assets(vendor_id);
CREATE INDEX IF NOT EXISTS idx_assets_scope    ON assets(scope_id);
CREATE INDEX IF NOT EXISTS idx_assets_task     ON assets(task_id);
CREATE INDEX IF NOT EXISTS idx_assets_status   ON assets(status_code);
CREATE INDEX IF NOT EXISTS idx_assets_firstseen ON assets(first_seen);
CREATE INDEX IF NOT EXISTS idx_assets_lastseen ON assets(last_seen);
CREATE INDEX IF NOT EXISTS idx_scopes_vendor   ON scopes(vendor_id);

-- 复合索引：上面的单列索引只能把范围缩到「同 type 的全部行」，剩下的仍是逐行过滤，
-- 随资产量线性退化。54 万行实测：ingest 去重查 594ms/条（推 5000 条约 50 分钟，且写事务
-- 独占 node:sqlite 单线程导致整站卡顿）→ 0.02ms/条；按组筛选分页 533ms → 1.1ms。
-- 代价：库体积约 +15%。
-- idx_assets_type_url_norm 的表达式须与 store.ts findExistingAsset 中的 rtrim(url, '/') 写法对应，
-- 否则查询规划器不会选用它。
CREATE INDEX IF NOT EXISTS idx_assets_type_url_norm     ON assets(type, rtrim(url, '/'));
-- idx_assets_type_host 已被 idx_assets_type_cover 取代（前缀相同、多带四列），见下。
CREATE INDEX IF NOT EXISTS idx_assets_type_ip           ON assets(type, ip);
CREATE INDEX IF NOT EXISTS idx_assets_vendor_lastseen   ON assets(vendor_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_scope_lastseen    ON assets(scope_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_vendor_type_lastseen ON assets(vendor_id, type, last_seen DESC);
-- 受限账号（只看得到自己挑的几个 SRC）的总览按 vendor 分组数 risk。生产 33.9 万行实测：
-- 不强制索引时规划器选 idx_assets_vendor 再回表，863ms；走这条覆盖索引 240ms。
-- routes/stats.ts 与 routes/ai.ts 里写了 INDEXED BY，索引缺失会直接报错而不是退化，
-- 所以它必须在 schema 里（生产是手工建的，这里补登记；定义与线上逐字一致）。
CREATE INDEX IF NOT EXISTS idx_assets_vendor_host_cover ON assets(vendor_id, host, risk, last_seen);

-- 资产库 /api/asset-library 的两个热点（3.5 万行实测：该接口线上 responseTime 1451ms，
-- 而 node:sqlite 是同步阻塞的，一次慢查询会把整个 event loop 占住、后续请求全部排队，
-- 表现为「整个页面都卡」）：
--
-- 1) idx_assets_domain_url_partial —— external_count 的 fallback 相关子查询
--    (SELECT COUNT(DISTINCT ex.url) FROM assets ex WHERE ex.domain=? AND ex.host<>? AND ex.url IS NOT NULL)
--    对本页每个 host 各跑一次。external_urls 表几乎是空的，所以每行都会走这个 fallback。
--    SRC 资产的形状是「少量根域 + 海量子域」：alibaba.com 一个域下 9604 行但只有 3 个 url，
--    旧的 idx_assets_domain 会把这 9604 行全扫一遍只为数出 3。加 WHERE url IS NOT NULL 的
--    部分索引后只索引那几十个有 url 的行，且 (domain,url,host) 完全覆盖查询不必回表：
--    117ms → 0.9ms（123x）。索引本身只有几十行，体积可忽略。
--
-- 2) idx_assets_host_cover —— step1 的 GROUP BY a.host 需要 risk/last_seen/url 三列，
--    只有 idx_assets_host 时每行都要回表取值（35732 次）。做成覆盖索引后不再回表：
--    126.6ms → 39.0ms（3.2x）。
--
-- 合计 249.5ms → 47.0ms（5.3x）。代价：库体积 +2.2MB（+2.3%），写入 INSERT 1.07x /
-- UPDATE 1.19x / 去重查 1.23x（绝对值均在 0.2ms 量级，推 5000 条资产多花约 7ms）。
-- 仍未消除的是 GROUP BY 后按 risk_score 排序的 TEMP B-TREE：它要对全部 host 分组排序、
-- 无法提前终止，500 万行时会退化到秒级，那时需要 host_summary 汇总表。
CREATE INDEX IF NOT EXISTS idx_assets_domain_url_partial ON assets(domain, url, host) WHERE url IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_assets_host_cover        ON assets(host, risk, last_seen, url);

-- 3) idx_assets_search_cover —— 搜索框（裸关键词）的覆盖索引。
--    lib/search.ts 的 pushFree() 把裸关键词展开成
--      (host LIKE ? OR url LIKE ? OR title LIKE ? OR domain LIKE ? OR ip LIKE ?)
--    前后都是通配符，任何索引都无法 seek，只能整表过一遍 —— 这一点改不掉。改得掉的是
--    「过一遍要读多少字节」：库涨到 21GB 后 assets 平均行宽 3846B（raw 存在主表里），
--    idx_assets_host_cover 缺 title/domain/ip 三列，于是 53 万行每行都要回表取值，
--    ≈2GB 的随机页读。生产实测 step1 32.2s、COUNT(DISTINCT host) 12.2s，
--    EXPLAIN 是 `SEARCH a USING INDEX idx_assets_host` —— 注意没有 COVERING。
--    把五个被 LIKE 的列 + GROUP BY 需要的 risk/last_seen 全塞进一个索引后，
--    整表扫描退化成扫索引（每行约 200B 而不是 3846B），且 host 打头顺带免掉 GROUP BY 排序。
--    → 大库上判断一条查询快不快，光看 EXPLAIN 有没有 SCAN 已经不够，要看 COVERING 在不在。
CREATE INDEX IF NOT EXISTS idx_assets_search_cover     ON assets(host, risk, last_seen, url, title, domain, ip);

-- 4) / 5) idx_assets_port_cover、idx_assets_type_cover —— 按 port / type 筛选的覆盖索引。
--
--    2026-09-23 在 18.6GB 库（97.7 万行）上量到的核心事实：
--    **回表（随机 I/O）比顺序扫一个覆盖索引慢 73 倍**。全扫 idx_assets_search_cover
--    的 97.7 万行只要 235ms；而走窄索引定位出 46 万行再逐行回表要 17,127ms。
--    所以「窄索引 + 回表」在高频值上永远输给「宽索引 + 顺扫」，正解是让索引覆盖查询，
--    不是继续堆更多的窄组合索引。
--
--    更要命的是规划器会主动选错：**sqlite_stat1 只存平均值**。
--    `idx_assets_port_type_host : 977341 572 445 1` 声称 port 每个值平均 572 行，
--    但 port=443 实际有 463,256 行（占全表 47%）。规划器按 572 行估算、以为回表很便宜，
--    于是在最该避开回表的那个值上偏偏选了回表。热点值上它必然被骗，加索引时不能信它。
--
--    实测（step1 = /api/asset-library 的 GROUP BY host 主查询）：
--      type:web port:8080     36,183ms →     6ms （6030x）
--      status:200 port:443    17,127ms →   509ms （34x）
--      type:web                3,435ms → 1,009ms （3.4x）
--      type:domain             1,454ms →   268ms （5.4x）
--    列顺序按「筛选列打头 + host 紧随」排：host 在第二位时 GROUP BY a.host 能直接走
--    索引序，省掉 TEMP B-TREE；尾部的 risk/last_seen/url/status_code/source 是 step1
--    的输出列，凑齐才能 COVERING。两个索引合计只多占约 130MB。
CREATE INDEX IF NOT EXISTS idx_assets_port_cover ON assets(port, type, host, risk, last_seen, url, status_code, source);
CREATE INDEX IF NOT EXISTS idx_assets_type_cover ON assets(type, host, risk, last_seen, url, status_code, source);

-- ---------------------------------------------------------------------------
-- lower(host) / lower(domain) 表达式索引
--
-- 代码里有 6 处按 host 的等值查询写成 `WHERE lower(host)=?`（资产详情页、情报关联、
-- HaE 上报时的资产关联、批量操作等）。函数包住列会让普通索引整个失效，只能全表扫，
-- 与 idx_assets_type_url_norm 要对应 store.ts 的 rtrim(url,'/') 是同一回事。
--
-- 不能简单地把查询里的 lower() 去掉：host 目前恰好全是小写，但这不是代码保证的
-- 不变式 —— ingest 只对 source 做了 toLowerCase，assets.host 没有任何规范化。
-- 一旦写入大写 host，去掉 lower() 会静默漏数据。所以改为建表达式索引，
-- 查询一行都不用动，规划器自动命中。
--
-- 生产库实测（35732 行）：
--   资产详情页 lower(a.host)=?                27.10ms → 0.48ms  (56.8x)
--   情报关联 lower(host)=? OR lower(domain)=? 43.81ms → 0.13ms  (325x，走 MULTI-INDEX OR)
--   HaE 上报关联资产（写路径）                 27.97ms → 0.06ms  (460x)
--   批量操作 lower(host) IN (30 个)           28.90ms → 0.18ms  (164x)
-- 代价：体积 +1.7MB（+1.6%），INSERT +53µs/条（1.22x）。
--
-- hae_rule_matches 上的那个当前收益为 0（该表才 1409 行，且查询是 asset_id OR host
-- 的 MULTI-INDEX OR），纯粹是给将来铺路：按每个 web 命中 16.8 条估，全量 jscrawl 后
-- 这张表约 300 万行，届时没有它 host 分支就会退化成全表扫。
CREATE INDEX IF NOT EXISTS idx_assets_host_lower   ON assets(lower(host));
-- Exact rule-match URL lookup: hash keeps long URLs within index tuple limits;
-- the original URL equality in the query still verifies the actual identity.
CREATE INDEX IF NOT EXISTS idx_assets_url_delivery ON assets(md5(url),last_seen DESC,id DESC) WHERE url IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_assets_domain_lower ON assets(lower(domain));
-- hae_rule_matches 上的那一个建在该表定义之后，见文件末尾 idx_hae_rm_host_lower。

-- ---------------------------------------------------------------------------
-- host_summary：资产库列表的预聚合表
--
-- /api/asset-library 的第一步是 `GROUP BY a.host ORDER BY MAX(risk_score) DESC LIMIT 30`。
-- 聚合值只有扫完全部行才能确定，LIMIT 无法提前终止，所以代价随资产量线性上涨且
-- 换任何数据库都一样（500 万行实测 8.11s）。唯一的解法是把每个 host 的聚合结果物化下来，
-- 让排序分页退化成一次普通的索引扫描。
--
-- 一致性靠触发器而不是 JS：assets 的写入分散在 store.ts(upsert)、assets.ts(改字段/删除)、
-- assetsBulk.ts(批量)、vendors.ts / scopes.ts / tasks.ts(解绑) 共 6 个文件 17 处，
-- 在每处手工维护汇总表迟早会漏，而且新增写入点时没有任何提示。
--
-- 触发器只往 host_summary_dirty 记一个 host，不在触发器里做聚合 —— 因为 MAX(risk)/
-- MIN(first_seen)/COUNT(DISTINCT url) 在 UPDATE 和 DELETE 时无法增量维护（比如把唯一一条
-- critical 资产降级，MAX 必须重算才能得到正确值）。真正的重算由 lib/hostSummary.ts 批量做。
CREATE TABLE IF NOT EXISTS host_summary (
  host              TEXT PRIMARY KEY,
  asset_count       INTEGER NOT NULL DEFAULT 0,
  risk_score        INTEGER NOT NULL DEFAULT 0,  -- MAX(risk 权重)，与 library.ts 的 RISK_SCORE_SQL 对应
  last_seen         TEXT,                        -- MAX(last_seen)
  first_seen        TEXT,                        -- MIN(first_seen)
  legacy_path_count INTEGER NOT NULL DEFAULT 0,  -- COUNT(DISTINCT url)，asset_paths 缺数据时的兜底
  -- 列表「路径数」列的排序键，口径 = COALESCE(COUNT(DISTINCT asset_paths.path), legacy_path_count)，
  -- 与 library.ts 里实时聚合那条 LEFT JOIN 完全一致（asset_paths.path 是 NOT NULL，
  -- 所以「COUNT 为 0」和「LEFT JOIN 没匹配上」是同一件事，NULLIF(...,0) 即等价回落）。
  -- 单独存这一列而不是排序时现算：现算要遍历 231 万行 asset_paths，实测 2.6s，且无法被 LIMIT 提前终止。
  path_count        INTEGER NOT NULL DEFAULT 0,
  updated_at        TEXT NOT NULL
);
-- 四个排序键各配一个索引，让 ORDER BY ... LIMIT 直接走索引、不再建临时 B-树。
-- 第二列都带 host 以保证与原查询相同的稳定次序（原查询是 ORDER BY <sort>, a.host ASC）。
CREATE INDEX IF NOT EXISTS idx_host_summary_risk     ON host_summary(risk_score DESC, host ASC);
CREATE INDEX IF NOT EXISTS idx_host_summary_lastseen ON host_summary(last_seen DESC, host ASC);
CREATE INDEX IF NOT EXISTS idx_host_summary_path     ON host_summary(path_count DESC, host ASC);

-- 待重算的 host。正常只有几十行（一次推送涉及的 host），大批量导入后可能涨到几万，
-- lib/hostSummary.ts 会据此决定同步重算还是回退到实时聚合。
CREATE TABLE IF NOT EXISTS host_summary_dirty (
  host TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS host_summary_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_assets_hs_insert AFTER INSERT ON assets
WHEN NEW.host IS NOT NULL AND trim(NEW.host) <> ''
BEGIN
  INSERT OR IGNORE INTO host_summary_dirty(host) VALUES (NEW.host);
END;

-- UPDATE 要同时标记新旧 host：改 host 会让两边的聚合都变。这里用 INSERT..SELECT..WHERE
-- 而不是触发器级的 WHEN，因为 WHEN 只能给整个触发器加一个条件，无法分别判断 NEW/OLD。
CREATE TRIGGER IF NOT EXISTS trg_assets_hs_update AFTER UPDATE ON assets
BEGIN
  INSERT OR IGNORE INTO host_summary_dirty(host)
    SELECT NEW.host WHERE NEW.host IS NOT NULL AND trim(NEW.host) <> '';
  INSERT OR IGNORE INTO host_summary_dirty(host)
    SELECT OLD.host WHERE OLD.host IS NOT NULL AND trim(OLD.host) <> '';
END;

CREATE TRIGGER IF NOT EXISTS trg_assets_hs_delete AFTER DELETE ON assets
WHEN OLD.host IS NOT NULL AND trim(OLD.host) <> ''
BEGIN
  INSERT OR IGNORE INTO host_summary_dirty(host) VALUES (OLD.host);
END;

-- 每个来源对同一自然资产的观测统计。assets.source 保留为最近来源以兼容旧 API。
CREATE TABLE IF NOT EXISTS asset_sources (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id     INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  source       TEXT NOT NULL,
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  seen_count   INTEGER NOT NULL DEFAULT 1 CHECK(seen_count > 0),
  last_task_id INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
  metadata     TEXT,
  UNIQUE(asset_id, source)
);
CREATE INDEX IF NOT EXISTS idx_asset_sources_source ON asset_sources(source);
CREATE INDEX IF NOT EXISTS idx_asset_sources_last_seen ON asset_sources(last_seen);

-- 仅在首次发现或内容变化时保存快照；不对 hash 加唯一约束，以记录 A -> B -> A。
CREATE TABLE IF NOT EXISTS asset_observations (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id     INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  source       TEXT NOT NULL,
  task_id      INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
  observed_at  TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  title        TEXT,
  status_code  INTEGER,
  body_size    INTEGER,
  ip           TEXT,
  port         INTEGER,
  protocol     TEXT,
  server       TEXT,
  risk         TEXT NOT NULL DEFAULT 'info',
  frameworks   TEXT,
  cname        TEXT,
  cert         TEXT,
  tags         TEXT,
  metadata     TEXT,
  raw          TEXT
);
CREATE INDEX IF NOT EXISTS idx_asset_observations_asset_time ON asset_observations(asset_id, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_asset_observations_source_time ON asset_observations(source, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_asset_observations_hash ON asset_observations(asset_id, content_hash);
-- store.ts 查「该资产该来源的最近一条观测」写的是 WHERE asset_id=? AND source=? ORDER BY id DESC
-- LIMIT 1。没有这个索引时 SQLite 改走 idx_asset_observations_hash 定位，再把该资产的**全部**
-- 观测行读出来建临时 B 树排序 —— 单资产观测数没有上限（elink.aliexpress.com 已累积 11.6 万条），
-- 于是这一条查询就能把 node:sqlite 的单连接焊死、整站陪着卡。
-- 2026-09-23 实测 3654.7ms → 0.39ms（9314x）；ingest 从「每分钟 1 批、每批 81~120 秒」
-- 恢复到「每分钟 100+ 批、中位 0.00s」。注意不能改成按 observed_at 排序来绕开：
-- observed_at 是上报方给的扫描时间、不单调，抽样 2801 组里有 84 组（3.0%）会取到不同的行。
CREATE INDEX IF NOT EXISTS idx_asset_observations_asset_source_id ON asset_observations(asset_id, source, id DESC);

-- URL 的结构化路径。path 包含 pathname + search，query_string 仅保存查询串。
CREATE TABLE IF NOT EXISTS asset_paths (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id     INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  source       TEXT NOT NULL,
  url          TEXT NOT NULL,
  path         TEXT NOT NULL,
  query_string TEXT NOT NULL DEFAULT '',
  status_code  INTEGER,
  title        TEXT,
  body_size    INTEGER,
  risk         TEXT NOT NULL DEFAULT 'info',
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  seen_count   INTEGER NOT NULL DEFAULT 1 CHECK(seen_count > 0),
  metadata     TEXT,
  UNIQUE(asset_id, source, url)
);
CREATE INDEX IF NOT EXISTS idx_asset_paths_asset_path ON asset_paths(asset_id, path);
CREATE INDEX IF NOT EXISTS idx_asset_paths_last_seen ON asset_paths(last_seen);

-- The summary's path_count also depends on this table. Mark hosts dirty even
-- when a path is changed independently of the parent asset's ingestion update.
CREATE TRIGGER IF NOT EXISTS trg_asset_paths_hs_insert AFTER INSERT ON asset_paths
BEGIN
  INSERT OR IGNORE INTO host_summary_dirty(host)
    SELECT host FROM assets WHERE id=NEW.asset_id AND host > '' AND trim(host) <> '';
END;
CREATE TRIGGER IF NOT EXISTS trg_asset_paths_hs_update AFTER UPDATE OF asset_id,path ON asset_paths
WHEN OLD.asset_id <> NEW.asset_id OR OLD.path <> NEW.path
BEGIN
  INSERT OR IGNORE INTO host_summary_dirty(host)
    SELECT host FROM assets WHERE id IN (OLD.asset_id,NEW.asset_id) AND host > '' AND trim(host) <> '';
END;
CREATE TRIGGER IF NOT EXISTS trg_asset_paths_hs_delete AFTER DELETE ON asset_paths
BEGIN
  INSERT OR IGNORE INTO host_summary_dirty(host)
    SELECT host FROM assets WHERE id=OLD.asset_id AND host > '' AND trim(host) <> '';
END;

-- 从 raw/extra 中发现的非当前主机 URL；当前主机 URL 归入 asset_paths。
CREATE TABLE IF NOT EXISTS external_urls (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id   INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  source     TEXT NOT NULL,
  url        TEXT NOT NULL,
  host       TEXT NOT NULL,
  relation   TEXT NOT NULL CHECK(relation IN ('same_domain','external')),
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  seen_count INTEGER NOT NULL DEFAULT 1 CHECK(seen_count > 0),
  metadata   TEXT,
  UNIQUE(asset_id, source, url)
);
CREATE INDEX IF NOT EXISTS idx_external_urls_asset_relation ON external_urls(asset_id, relation);
CREATE INDEX IF NOT EXISTS idx_external_urls_host ON external_urls(host);
CREATE INDEX IF NOT EXISTS idx_external_urls_last_seen ON external_urls(last_seen);

-- 信息收集工具上报的 JavaScript 清单。平台仅归档和评分，不主动请求这些 URL。
CREATE TABLE IF NOT EXISTS asset_javascript (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id       INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  source         TEXT NOT NULL,
  url            TEXT NOT NULL,
  host           TEXT NOT NULL,
  file_name      TEXT NOT NULL DEFAULT '',
  kind           TEXT NOT NULL DEFAULT 'unknown' CHECK(kind IN ('classic','module','unknown')),
  noise_reason   TEXT NOT NULL DEFAULT '',
  canonical_id   INTEGER,
  dedup_key      TEXT,
  quality_base   TEXT,
  is_key         INTEGER NOT NULL DEFAULT 0 CHECK(is_key IN (0,1)),
  key_score      INTEGER NOT NULL DEFAULT 0 CHECK(key_score >= 0),
  reasons        TEXT NOT NULL DEFAULT '[]',
  size           INTEGER CHECK(size IS NULL OR size >= 0),
  content_hash   TEXT,
  sourcemap_url  TEXT,
  endpoint_count INTEGER CHECK(endpoint_count IS NULL OR endpoint_count >= 0),
  metadata       TEXT,
  first_seen     TEXT NOT NULL,
  last_seen      TEXT NOT NULL,
  seen_count     INTEGER NOT NULL DEFAULT 1 CHECK(seen_count > 0),
  UNIQUE(asset_id, source, url)
);
CREATE INDEX IF NOT EXISTS idx_asset_javascript_asset_key ON asset_javascript(asset_id, is_key, key_score DESC);
CREATE INDEX IF NOT EXISTS idx_asset_javascript_host ON asset_javascript(host);
CREATE INDEX IF NOT EXISTS idx_asset_javascript_last_seen ON asset_javascript(last_seen);
CREATE INDEX IF NOT EXISTS idx_js_quality_key ON asset_javascript(dedup_key,id);
CREATE TABLE IF NOT EXISTS javascript_quality_queue (
  javascript_id INTEGER PRIMARY KEY REFERENCES asset_javascript(id) ON DELETE CASCADE,
  generation INTEGER NOT NULL DEFAULT 1
);

-- 工具上报的内容哈希发生变化时保存一个版本；不下载或保存脚本正文。
CREATE TABLE IF NOT EXISTS asset_javascript_versions (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  javascript_id INTEGER NOT NULL REFERENCES asset_javascript(id) ON DELETE CASCADE,
  content_hash  TEXT NOT NULL,
  size          INTEGER CHECK(size IS NULL OR size >= 0),
  observed_at   TEXT NOT NULL,
  metadata      TEXT,
  UNIQUE(javascript_id, content_hash)
);
CREATE INDEX IF NOT EXISTS idx_asset_javascript_versions_time ON asset_javascript_versions(javascript_id, observed_at DESC);

-- 可检索的测绘事实：服务、技术栈、DNS 与证书。
CREATE TABLE IF NOT EXISTS asset_facts (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id   INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  source     TEXT NOT NULL,
  category   TEXT NOT NULL CHECK(category IN ('service','technology','dns','certificate')),
  fact_key   TEXT NOT NULL,
  fact_value TEXT NOT NULL,
  metadata   TEXT,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  seen_count INTEGER NOT NULL DEFAULT 1 CHECK(seen_count > 0),
  UNIQUE(asset_id, source, category, fact_key, fact_value)
);
CREATE INDEX IF NOT EXISTS idx_asset_facts_asset_category ON asset_facts(asset_id, category);
CREATE INDEX IF NOT EXISTS idx_asset_facts_lookup ON asset_facts(category, fact_key, fact_value);
CREATE INDEX IF NOT EXISTS idx_asset_facts_last_seen ON asset_facts(last_seen);

-- 相邻观测快照的字段变化，old_value/new_value 为 JSON 编码值。
CREATE TABLE IF NOT EXISTS asset_changes (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id       INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  observation_id INTEGER NOT NULL REFERENCES asset_observations(id) ON DELETE CASCADE,
  source         TEXT NOT NULL,
  field_name     TEXT NOT NULL,
  old_value      TEXT,
  new_value      TEXT,
  detected_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_asset_changes_asset_time ON asset_changes(asset_id, detected_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_asset_changes_field_time ON asset_changes(field_name, detected_at DESC);

-- HaE-compatible rule metadata. The platform stores and distributes rules, but never
-- compiles regular expressions or executes validator commands on the API server.
CREATE TABLE IF NOT EXISTS hae_rule_sets (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  source      TEXT NOT NULL,
  version     TEXT NOT NULL DEFAULT '',
  source_url  TEXT NOT NULL DEFAULT '',
  license     TEXT NOT NULL DEFAULT '',
  checksum    TEXT NOT NULL,
  imported_at TEXT NOT NULL,
  UNIQUE(name, source)
);

CREATE TABLE IF NOT EXISTS hae_rules (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_key          TEXT NOT NULL UNIQUE,
  set_id            INTEGER NOT NULL REFERENCES hae_rule_sets(id) ON DELETE CASCADE,
  group_name        TEXT NOT NULL,
  name              TEXT NOT NULL,
  loaded            INTEGER NOT NULL DEFAULT 0 CHECK(loaded IN (0,1)),
  f_regex           TEXT NOT NULL DEFAULT '',
  s_regex           TEXT NOT NULL DEFAULT '',
  format            TEXT NOT NULL DEFAULT '{0}',
  color             TEXT NOT NULL DEFAULT 'gray',
  scope             TEXT NOT NULL DEFAULT 'any',
  engine            TEXT NOT NULL DEFAULT 'nfa' CHECK(engine IN ('dfa','nfa')),
  sensitive         INTEGER NOT NULL DEFAULT 0 CHECK(sensitive IN (0,1)),
  validator         TEXT NOT NULL DEFAULT '',
  validator_timeout INTEGER NOT NULL DEFAULT 0 CHECK(validator_timeout >= 0),
  validator_bulk    INTEGER NOT NULL DEFAULT 0 CHECK(validator_bulk >= 0),
  modified          INTEGER NOT NULL DEFAULT 0 CHECK(modified IN (0,1)),
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hae_rules_group_name
  ON hae_rules(lower(group_name), lower(name));
CREATE INDEX IF NOT EXISTS idx_hae_rules_set ON hae_rules(set_id);
CREATE INDEX IF NOT EXISTS idx_hae_rules_group ON hae_rules(group_name);
CREATE INDEX IF NOT EXISTS idx_hae_rules_flags ON hae_rules(loaded, sensitive, modified);

-- Match rows are passive findings reported by an information-collection tool. Rule
-- and asset references are nullable so their immutable snapshots survive deletion.
CREATE TABLE IF NOT EXISTS hae_rule_matches (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id      INTEGER REFERENCES assets(id) ON DELETE SET NULL,
  rule_id       INTEGER REFERENCES hae_rules(id) ON DELETE SET NULL,
  rule_key      TEXT NOT NULL,
  group_name    TEXT NOT NULL,
  rule_name     TEXT NOT NULL,
  source        TEXT NOT NULL DEFAULT '',
  task_id       INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
  host          TEXT,
  url           TEXT,
  scope         TEXT NOT NULL DEFAULT '',
  matched_value TEXT NOT NULL,
  context       TEXT NOT NULL DEFAULT '',
  observed_at   TEXT NOT NULL,
  metadata      TEXT,
  raw           TEXT,
  dedup_key     TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_hae_rule_matches_asset_time
  ON hae_rule_matches(asset_id, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_hae_rule_matches_rule_time
  ON hae_rule_matches(rule_key, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_hae_rule_matches_source_time
  ON hae_rule_matches(source, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_hae_rule_matches_task ON hae_rule_matches(task_id);
CREATE INDEX IF NOT EXISTS idx_hae_rule_matches_host ON hae_rule_matches(host);
-- 资产详情/情报关联/HaE 上报都按 lower(host) 找命中；host 不是小写不变式(ingest 只把
-- source 转小写)，所以不能删 lower() 改用普通索引，只能建表达式索引。
-- 原先和 assets 的两个 lower 索引写在一起(文件靠前)，但那里 hae_rule_matches 还没建表，
-- 全新库执行 schema 会直接报 no such table 而起不来 —— 生产是老库才没暴露。
CREATE INDEX IF NOT EXISTS idx_hae_rm_host_lower ON hae_rule_matches(lower(host));
-- 资产库列表要按 host 数命中数，既要 host 也要 asset_id。只有 host 的索引取不到
-- asset_id，得回表 —— 这张表 693 万行约 2.6GB，整库 21GB 装不进 page cache，
-- 一页 30 个 host 的 10882 条命中实测从 67.6ms 退化到 21.7s（321 倍），且重复执行不会变快。
-- 把 asset_id 并进索引让这条查询变成纯覆盖扫描。
CREATE INDEX IF NOT EXISTS idx_hae_rm_host_asset ON hae_rule_matches(host, asset_id);
-- /api/rule-matches 的默认列表不带任何过滤，排序键是 (observed_at DESC, id DESC)。
-- 上面那三个 *_time 索引都以 asset_id/rule_key/source 打头，只要不按这几个字段过滤就一个也用不上，
-- 于是退化成 SCAN 693 万行 + USE TEMP B-TREE FOR ORDER BY —— 生产实测接口要 94~126s，
-- 而 node:sqlite 是同步的，这一条查询就能把整站拖到 /api/health 30s 超时。
-- 加一条纯时间序索引之后，ORDER BY ... LIMIT 30 直接取索引头 30 行，只回表 30 次。
-- （对照证明只差这一条：同样的语句加个 source 过滤，立刻变成 SEARCH ... USING COVERING INDEX。）
CREATE INDEX IF NOT EXISTS idx_hae_rule_matches_time
  ON hae_rule_matches(observed_at DESC, id DESC);

-- Existing databases predate declared foreign keys, so triggers enforce the same rules
-- without requiring a destructive table rebuild.
CREATE TRIGGER IF NOT EXISTS trg_scopes_vendor_insert
BEFORE INSERT ON scopes
WHEN NEW.vendor_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM vendors WHERE id=NEW.vendor_id)
BEGIN SELECT RAISE(ABORT, 'invalid scopes.vendor_id'); END;

CREATE TRIGGER IF NOT EXISTS trg_scopes_vendor_update
BEFORE UPDATE OF vendor_id ON scopes
WHEN NEW.vendor_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM vendors WHERE id=NEW.vendor_id)
BEGIN SELECT RAISE(ABORT, 'invalid scopes.vendor_id'); END;

CREATE TRIGGER IF NOT EXISTS trg_assets_refs_insert
BEFORE INSERT ON assets
WHEN (NEW.vendor_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM vendors WHERE id=NEW.vendor_id))
  OR (NEW.scope_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM scopes WHERE id=NEW.scope_id))
  OR (NEW.task_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM tasks WHERE id=NEW.task_id))
BEGIN SELECT RAISE(ABORT, 'invalid asset reference'); END;

CREATE TRIGGER IF NOT EXISTS trg_assets_refs_update
BEFORE UPDATE OF vendor_id,scope_id,task_id ON assets
WHEN (NEW.vendor_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM vendors WHERE id=NEW.vendor_id))
  OR (NEW.scope_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM scopes WHERE id=NEW.scope_id))
  OR (NEW.task_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM tasks WHERE id=NEW.task_id))
BEGIN SELECT RAISE(ABORT, 'invalid asset reference'); END;

CREATE TRIGGER IF NOT EXISTS trg_assets_values_insert
BEFORE INSERT ON assets
WHEN NEW.type NOT IN ('web','domain','subdomain','ip','port','service','cert','company','email','leak','other')
  OR NEW.risk NOT IN ('critical','high','medium','low','info')
  OR (NEW.port IS NOT NULL AND (NEW.port < 1 OR NEW.port > 65535))
  OR (NEW.status_code IS NOT NULL AND (NEW.status_code < 100 OR NEW.status_code > 599))
  OR (NEW.body_size IS NOT NULL AND NEW.body_size < 0)
BEGIN SELECT RAISE(ABORT, 'invalid asset value'); END;

CREATE TRIGGER IF NOT EXISTS trg_assets_values_update
BEFORE UPDATE OF type,risk,port,status_code,body_size ON assets
WHEN NEW.type NOT IN ('web','domain','subdomain','ip','port','service','cert','company','email','leak','other')
  OR NEW.risk NOT IN ('critical','high','medium','low','info')
  OR (NEW.port IS NOT NULL AND (NEW.port < 1 OR NEW.port > 65535))
  OR (NEW.status_code IS NOT NULL AND (NEW.status_code < 100 OR NEW.status_code > 599))
  OR (NEW.body_size IS NOT NULL AND NEW.body_size < 0)
BEGIN SELECT RAISE(ABORT, 'invalid asset value'); END;

CREATE TRIGGER IF NOT EXISTS trg_tasks_values_insert
BEFORE INSERT ON tasks
WHEN NEW.status NOT IN ('queued','running','done','failed')
  OR NEW.progress < 0 OR NEW.progress > 100 OR NEW.found < 0
BEGIN SELECT RAISE(ABORT, 'invalid task value'); END;

CREATE TRIGGER IF NOT EXISTS trg_tasks_values_update
BEFORE UPDATE OF status,progress,found ON tasks
WHEN NEW.status NOT IN ('queued','running','done','failed')
  OR NEW.progress < 0 OR NEW.progress > 100 OR NEW.found < 0
BEGIN SELECT RAISE(ABORT, 'invalid task value'); END;

-- 厂商别名：归一键 → 厂商。解决「小鹏汽车src 该进 小鹏」这类归一也算不出来的语义映射。
-- 存的是 normalizeVendorKey(store.ts) 之后的键，不是原始名。
CREATE TABLE IF NOT EXISTS vendor_aliases (
  alias_key  TEXT PRIMARY KEY,
  vendor_id  INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 用户反馈：登录用户提交的意见/建议，管理员在系统设置里查看与处理。
-- user_id 用 ON DELETE SET NULL，账号注销后反馈仍在（username 保留提交时的快照）。
CREATE TABLE IF NOT EXISTS feedback (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
  username    TEXT NOT NULL DEFAULT '',                          -- 提交时用户名快照
  category    TEXT NOT NULL DEFAULT 'other',                     -- 取值只由 routes/feedback.ts 的白名单约束，不加 CHECK：加类型不必重建表
  content     TEXT NOT NULL,                                     -- 意见正文
  contact     TEXT NOT NULL DEFAULT '',                          -- 可选联系方式
  page_url    TEXT NOT NULL DEFAULT '',                          -- 提交时所在页面，便于定位问题
  status      TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved')),
  admin_reply TEXT NOT NULL DEFAULT '',                          -- 管理员回复
  created_at  TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
-- 管理员列表默认按状态筛选后倒序翻页；用户只查自己的。两个索引各配一个热点。
CREATE INDEX IF NOT EXISTS idx_feedback_status ON feedback(status, id DESC);
CREATE INDEX IF NOT EXISTS idx_feedback_user   ON feedback(user_id, id DESC);

-- Follow-up conversation; the original feedback and legacy admin_reply stay intact.
CREATE TABLE IF NOT EXISTS feedback_replies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  feedback_id INTEGER NOT NULL REFERENCES feedback(id) ON DELETE CASCADE,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  username TEXT NOT NULL DEFAULT '',
  author_role TEXT NOT NULL CHECK(author_role IN ('user','admin')),
  content TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_feedback_replies_thread ON feedback_replies(feedback_id, id);

-- ---------------------------------------------------------------------------
-- 已废弃的索引（2026-09-23）
--
-- 放在文件末尾统一 DROP，而不是删掉上面的 CREATE 就算数 —— 生产库里这些索引早已建好，
-- 光删 CREATE 语句它们会一直留着白吃写入开销。DROP 是幂等的，索引不在时几十毫秒就返回。
--
-- · idx_assets_source(source)
--     source 列全库只有 **1 个取值**（977,344 行全是 'ghost'），选择性为零，帮不上任何查询，
--     却要在每条 ingest 插入时维护一棵 B 树 —— **删它的收益在写入侧，不在查询侧**。
--     删除前后实测 source:ghost 都是 5 秒级、都在回表：有索引时走它回表 97 万次，删掉后
--     改走 idx_assets_host 回表验 source。想让它 COVERING 就得再建一个含 source 的宽索引，
--     而 source 单值意味着那等于复制一份全表，不值得。
--     这条查询的真实下限在别处：把 source=? 整个去掉（单值列上它语义等于不筛选），
--     走 idx_assets_host_cover 的 COVERING 是 1779ms —— 那是全库 GROUP BY host 的固有
--     成本，跟索引无关。将来真接入多来源时要建的也该是覆盖索引，不是这个单列索引。
-- · idx_assets_type(type)          —— 是 idx_assets_type_cover 的前缀，100% 冗余。
-- · idx_assets_type_host(type,host) —— 同上，且它正是 type:web 走去回表 60 万次的元凶。
-- · idx_assets_type_host_cover(type,host,risk,last_seen)
--     只差一个 url 列就能覆盖 step1，差这一列就得回表。已由 idx_assets_type_cover 取代。
--
-- 前三个数学上可证是前缀冗余（type ⊂ (type,host) ⊂ idx_assets_type_cover），
-- 任何用得上它们的查询都能用新索引；删除前后四个探针实测全部 COVERING、耗时持平。
DROP INDEX IF EXISTS idx_assets_source;
DROP INDEX IF EXISTS idx_assets_type;
DROP INDEX IF EXISTS idx_assets_type_host;
DROP INDEX IF EXISTS idx_assets_type_host_cover;


-- Structured external/JS counts are computed off the request path. A missing
-- row means zero only after bootstrap is ready and the host is not dirty.
CREATE TABLE IF NOT EXISTS host_library_counts (
  host TEXT PRIMARY KEY,
  external_count INTEGER NOT NULL DEFAULT 0,
  javascript_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_library_dirty (host TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS host_library_state (key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS trg_assets_library_insert AFTER INSERT ON assets
WHEN NEW.host>'' AND trim(NEW.host)<>''
BEGIN INSERT OR IGNORE INTO host_library_dirty(host) VALUES(NEW.host); END;
CREATE TRIGGER IF NOT EXISTS trg_assets_library_update AFTER UPDATE OF host ON assets
WHEN OLD.host IS NOT NEW.host
BEGIN
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT OLD.host WHERE OLD.host>'' AND trim(OLD.host)<>'';
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT NEW.host WHERE NEW.host>'' AND trim(NEW.host)<>'';
END;
CREATE TRIGGER IF NOT EXISTS trg_assets_library_delete AFTER DELETE ON assets
WHEN OLD.host>'' AND trim(OLD.host)<>''
BEGIN INSERT OR IGNORE INTO host_library_dirty(host) VALUES(OLD.host); END;
CREATE TRIGGER IF NOT EXISTS trg_external_library_insert AFTER INSERT ON external_urls

BEGIN
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=NEW.asset_id AND host>'' AND trim(host)<>'';
END;
CREATE TRIGGER IF NOT EXISTS trg_external_library_update AFTER UPDATE OF asset_id,url ON external_urls
WHEN OLD.asset_id IS NOT NEW.asset_id OR OLD.url IS NOT NEW.url
BEGIN
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=OLD.asset_id AND host>'' AND trim(host)<>'';
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=NEW.asset_id AND host>'' AND trim(host)<>'';
END;
CREATE TRIGGER IF NOT EXISTS trg_external_library_delete AFTER DELETE ON external_urls

BEGIN
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=OLD.asset_id AND host>'' AND trim(host)<>'';
END;
CREATE TRIGGER IF NOT EXISTS trg_javascript_library_insert AFTER INSERT ON asset_javascript
WHEN NEW.is_key=1
BEGIN
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=NEW.asset_id AND host>'' AND trim(host)<>'';
END;
CREATE TRIGGER IF NOT EXISTS trg_javascript_library_update AFTER UPDATE OF asset_id,url,is_key ON asset_javascript
WHEN (OLD.is_key=1 OR NEW.is_key=1) AND (OLD.asset_id IS NOT NEW.asset_id OR OLD.url IS NOT NEW.url OR OLD.is_key IS NOT NEW.is_key)
BEGIN
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=OLD.asset_id AND host>'' AND trim(host)<>'';
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=NEW.asset_id AND host>'' AND trim(host)<>'';
END;
CREATE TRIGGER IF NOT EXISTS trg_javascript_library_delete AFTER DELETE ON asset_javascript
WHEN OLD.is_key=1
BEGIN
  INSERT OR IGNORE INTO host_library_dirty(host) SELECT host FROM assets WHERE id=OLD.asset_id AND host>'' AND trim(host)<>'';
END;
