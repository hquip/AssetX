import { DatabaseSync } from 'node:sqlite';
import { isMainThread, workerData } from 'node:worker_threads';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config';
import { PRIMARY_ASSET_INDEX_SQL } from './lib/assetRepresentative';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Workers connect only after the main process has completed schema migrations.
const workerMode = !isMainThread ? workerData?.assetxDatabaseWorker : undefined;
// Only request workers use a read-only handle. Summary/statistics workers need
// to publish their derived rows and are otherwise isolated from API writes.
export const databaseReadOnly = workerMode === 'library';
if (!databaseReadOnly) fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
export const db = new DatabaseSync(config.dbPath, { readOnly: databaseReadOnly });
if (!databaseReadOnly) {
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = NORMAL;');
}

db.exec('PRAGMA foreign_keys = ON;');
db.exec(
  `PRAGMA busy_timeout = ${workerMode === 'summary' || workerMode === 'libraryCounts' ? 50 : 5000};`,
);
db.exec('PRAGMA wal_autocheckpoint = 1000;');
// 用内存映射读数据库，省掉每次读页从 page cache 拷进 SQLite 缓冲区的开销。
// 生产库实测：资产库带过滤的回退路径 92.1ms → 38.0ms（2.42x）、LIKE 模糊搜索
// 13.4ms → 8.2ms（1.64x），其余查询与写入均持平（mmap 只用于读，写仍走 write()）。
//
// 只设这一项：单独加 cache_size=-65536 也能到 45ms，但与 mmap 并存反而更慢
// （同一份数据被 OS 和 SQLite 各缓存一次）；temp_store=MEMORY 实测让总览的
// GROUP BY risk 从 8.7ms 退化到 11~13ms，两轮可复现，所以都不要。
//
// 1GB 是虚拟地址空间上限而非实际内存占用，超出部分自动退回普通读；当前库 113MB。
// 代价：底层文件若出现 I/O 错误，mmap 访问会 SIGBUS 杀进程而不是返回错误码
// （容器 restart: unless-stopped 会拉起，且有每日备份）。
db.exec('PRAGMA mmap_size = 1073741824;');

if (!workerMode) {
  // PRAGMA table_info 对不存在的表返回空数组而不是报错，所以表和列要分开判断。
  function hasTable(table: string): boolean {
    return (
      db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(table) !==
      undefined
    );
  }

  function hasColumn(table: string, column: string): boolean {
    return (db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).some(
      (item) => item.name === column,
    );
  }

  // 这一条 ALTER 必须跑在 db.exec(schema) 之前：schema.sql 里的 idx_host_summary_path
  // 建在 path_count 上，老库里还没有这一列，CREATE INDEX 会直接报 no such column 而不是被跳过。
  if (hasTable('host_summary') && !hasColumn('host_summary', 'path_count')) {
    db.exec('ALTER TABLE host_summary ADD COLUMN path_count INTEGER NOT NULL DEFAULT 0;');
    // 新列在已有行上是 0，必须全部重算。标脏后由 lib/hostSummary.ts 分批回填；
    // 回填完成前脏数据量远超阈值，ensureHostSummaryFresh() 返回 false，
    // 列表自动回退实时聚合 —— 慢，但绝不会拿一堆 0 去排序。
    db.exec('INSERT OR IGNORE INTO host_summary_dirty(host) SELECT host FROM host_summary;');
  }

  const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  db.exec(schema);

  // CREATE TABLE IF NOT EXISTS cannot add columns to an existing installation.
  if (!hasColumn('users', 'enabled')) {
    db.exec('ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;');
  }
  if (!hasColumn('users', 'invite_id')) {
    db.exec(
      'ALTER TABLE users ADD COLUMN invite_id INTEGER REFERENCES invite_codes(id) ON DELETE SET NULL;',
    );
  }
  if (!hasColumn('users', 'ai_access_enabled')) {
    db.exec(
      'ALTER TABLE users ADD COLUMN ai_access_enabled INTEGER NOT NULL DEFAULT 0 CHECK(ai_access_enabled IN (0,1));',
    );
    // Preserve access for tokens issued before the user-level authorization flag existed.
    db.exec(`UPDATE users SET ai_access_enabled=1
    WHERE EXISTS (
      SELECT 1 FROM ai_api_tokens t
      WHERE t.user_id=users.id AND t.enabled=1
        AND julianday(t.expires_at)>julianday('now')
    );`);
  }
  if (!hasColumn('invite_codes', 'ai_access_enabled')) {
    db.exec(
      'ALTER TABLE invite_codes ADD COLUMN ai_access_enabled INTEGER NOT NULL DEFAULT 0 CHECK(ai_access_enabled IN (0,1));',
    );
  }
  // SRC（厂商）可见范围配额。新列的 DEFAULT 2 只应作用于此后注册的账号 —— 迁移当下
  // 已存在的用户一律置为 -1（不限），否则他们下次登录会突然一个 SRC 都看不到。
  // 回填必须留在 hasColumn 判断内：放到外面会在每次重启时把管理员刚收紧的额度重置掉。
  if (!hasColumn('users', 'src_quota')) {
    db.exec(
      'ALTER TABLE users ADD COLUMN src_quota INTEGER NOT NULL DEFAULT 2 CHECK(src_quota >= -1);',
    );
    db.exec(
      'ALTER TABLE users ADD COLUMN src_swap_limit INTEGER NOT NULL DEFAULT 3 CHECK(src_swap_limit >= 0);',
    );
    db.exec(
      'ALTER TABLE users ADD COLUMN src_swap_used INTEGER NOT NULL DEFAULT 0 CHECK(src_swap_used >= 0);',
    );
    db.exec('UPDATE users SET src_quota=-1;');
  }
  if (!hasColumn('invite_codes', 'src_quota')) {
    db.exec(
      'ALTER TABLE invite_codes ADD COLUMN src_quota INTEGER NOT NULL DEFAULT 2 CHECK(src_quota >= -1);',
    );
    db.exec(
      'ALTER TABLE invite_codes ADD COLUMN src_swap_limit INTEGER NOT NULL DEFAULT 3 CHECK(src_swap_limit >= 0);',
    );
    // 已有邀请码同样保持原状：用它注册的人不该因为这次上线被静默限制。
    db.exec('UPDATE invite_codes SET src_quota=-1;');
  }
  // Existing vendors were created before domestic/foreign classification existed.
  // Keep them domestic by default; admins can reclassify them from the UI.
  if (!hasColumn('vendors', 'region')) {
    db.exec("ALTER TABLE vendors ADD COLUMN region TEXT NOT NULL DEFAULT 'domestic';");
  }
  if (!hasColumn('vendors', 'platform')) {
    db.exec("ALTER TABLE vendors ADD COLUMN platform TEXT NOT NULL DEFAULT ''; ");
  }
  // feedback.category 原先带 CHECK(category IN ('bug','feature','other'))。加「SRC 资产补充」时
  // 才发现 SQLite 改不了已有表的 CHECK，只能重建表。重建后库里不再约束 category，取值只由
  // routes/feedback.ts 的 FeedbackCategory 白名单把关，以后再加类型不用重建。
  // 按 SQLite 官方改表流程：外键只能在事务外关，重建整体放一个事务。feedback 只是 users 的
  // 子表、没有别的表引用它；关外键只为防止万一有历史脏引用让拷贝失败、导致启动崩溃。
  // 新表定义必须与 schema.sql 里的 feedback 一致（test/feedbackCategory.test.ts 逐列比对）。
  const feedbackSql =
    (
      db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='feedback'").get() as
        | { sql?: string }
        | undefined
    )?.sql ?? '';
  if (feedbackSql.includes('CHECK(category IN')) {
    const seq = Number(
      (
        db.prepare("SELECT seq FROM sqlite_sequence WHERE name='feedback'").get() as
          | { seq?: number }
          | undefined
      )?.seq ?? 0,
    );
    db.exec('PRAGMA foreign_keys = OFF;');
    db.exec('BEGIN IMMEDIATE;');
    try {
      db.exec(`
      DROP TABLE IF EXISTS feedback_new;
      CREATE TABLE feedback_new (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
        username    TEXT NOT NULL DEFAULT '',
        category    TEXT NOT NULL DEFAULT 'other',
        content     TEXT NOT NULL,
        contact     TEXT NOT NULL DEFAULT '',
        page_url    TEXT NOT NULL DEFAULT '',
        status      TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved')),
        admin_reply TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
      );
      INSERT INTO feedback_new(id,user_id,username,category,content,contact,page_url,status,admin_reply,created_at,updated_at)
        SELECT id,user_id,username,category,content,contact,page_url,status,admin_reply,created_at,updated_at FROM feedback;
      DROP TABLE feedback;
      ALTER TABLE feedback_new RENAME TO feedback;
      CREATE INDEX IF NOT EXISTS idx_feedback_status ON feedback(status, id DESC);
      CREATE INDEX IF NOT EXISTS idx_feedback_user   ON feedback(user_id, id DESC);
    `);
      // DROP TABLE 会连带删掉 sqlite_sequence 里的水位；RENAME 带过来的只是「拷贝后的最大 id」，
      // 表被删空时连这一行都没有。已删反馈的 id 不能被新反馈复用（审计日志按 target_id 指着它们），
      // 所以两种情况统一改写成「原水位」与「现存最大 id」里较大的那个。
      db.prepare("DELETE FROM sqlite_sequence WHERE name='feedback'").run();
      db.prepare(
        `INSERT INTO sqlite_sequence(name, seq)
      VALUES('feedback', MAX(?, (SELECT COALESCE(MAX(id), 0) FROM feedback)))`,
      ).run(seq);
      db.exec('COMMIT;');
    } catch (error) {
      db.exec('ROLLBACK;');
      throw error;
    } finally {
      db.exec('PRAGMA foreign_keys = ON;');
    }
  }
  db.exec("UPDATE users SET role='viewer' WHERE role NOT IN ('admin','operator','viewer');");

  db.exec(PRIMARY_ASSET_INDEX_SQL);
  // Planner maintenance must not delay listening on a large production database.
  // Run bounded ANALYZE/optimize explicitly in the maintenance process after DDL.
}

export type Row = Record<string, unknown>;
