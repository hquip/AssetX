import { z } from 'zod';
import { assetNoiseReason } from './assetQuality';
import { recordQualitySkips } from './assetQualityStore';
import { normalizeAsset } from './normalize';
import { invalidateCache } from './queryCache';
import {
  assertEntityExists,
  assertScopeMatchesVendor,
  ensureScope,
  ensureVendor,
  getScopeVendorId,
  resolveAssetScope,
  tx,
  upsertAsset,
  upsertTask,
} from './store';

const optionalText = (max: number) => z.string().trim().max(max).nullable().optional();
const sourceText = z.string().trim().min(1).max(64);
const positiveId = z.number().int().positive();
const riskLevel = z.enum(['critical', 'high', 'medium', 'low', 'info']);
const assetType = z.enum([
  'web',
  'domain',
  'subdomain',
  'ip',
  'port',
  'service',
  'cert',
  'company',
  'email',
  'leak',
  'other',
 'app', 'miniapp', 'wechat',
]);

export const AssetIn = z
  .object({
    type: assetType.optional(),
    host: optionalText(2048),
    domain: optionalText(253),
    ip: optionalText(64),
    port: z.union([z.number(), z.string()]).nullable().optional(),
    protocol: optionalText(32),
    url: optionalText(4096),
    title: optionalText(2048),
    status_code: z.union([z.number(), z.string()]).nullable().optional(),
    body_size: z.union([z.number(), z.string()]).nullable().optional(),
    server: optionalText(1024),
    frameworks: z.union([z.string().max(8192), z.array(z.any()).max(128)]).optional(),
    org: optionalText(1024),
    country: optionalText(128),
    province: optionalText(128),
    city: optionalText(128),
    asn: optionalText(64),
    icp: optionalText(256),
    risk: riskLevel.nullable().optional(),
    tags: z.union([z.string().max(4096), z.array(z.any()).max(64)]).optional(),
    source: sourceText.optional(),
    vendor: z.string().trim().min(1).max(256).optional(),
    vendor_id: positiveId.nullable().optional(),
    scope: z.string().trim().min(1).max(253).optional(),
    scope_id: positiveId.nullable().optional(),
    first_seen: optionalText(64),
    last_seen: optionalText(64),
    extra: z.any().optional(),
    raw: z.any().optional(),
  })
  .passthrough();

export const TaskIn = z
  .object({
    ext_id: z.string().trim().min(1).max(256).optional(),
    name: z.string().trim().min(1).max(512),
    targets: z.string().max(8192).optional(),
    node: z.string().trim().max(128).optional(),
    status: z.enum(['queued', 'running', 'done', 'failed']).optional(),
    progress: z.number().int().min(0).max(100).optional(),
    found: z.number().int().nonnegative().optional(),
    raw: z.any().optional(),
  })
  .passthrough();

export const IngestBody = z.object({
  source: sourceText.optional(),
  vendor: z.string().trim().min(1).max(256).optional(),
  vendor_id: positiveId.nullable().optional(),
  scope: z.string().trim().min(1).max(253).optional(),
  task: TaskIn.optional(),
  assets: z.array(AssetIn).max(20000).default([]),
});

export type IngestInput = z.infer<typeof IngestBody>;

const STATIC_CONTENT_TYPES = [
  'text/css',
  'image/',
  'font/',
  'audio/',
  'video/',
  'application/font',
  'application/x-font',
  'application/vnd.ms-fontobject',
];

const STATIC_EXTS = [
  '.css',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.bmp',
  '.ico',
  '.svg',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.mp4',
  '.mp3',
  '.webm',
];

function pickContentType(row: Record<string, any>): string {
  for (const holder of [row.extra, row.raw]) {
    if (holder && typeof holder === 'object' && typeof holder.content_type === 'string') {
      return holder.content_type;
    }
  }
  return typeof row.content_type === 'string' ? row.content_type : '';
}

// 样式表、图片、字体不登记成资产。它们没有业务逻辑，规则命中几乎全是误报（生产实测
// CSS 上 74170 条命中里 96% 是 Linkfinder/All URL 从背景图路径和注释外链里提出来的
// URL），还会在资产库里抢走 host 的代表资产位置，把整行显示成「3.2MB、无标题」。
//
// 采集端（Ghost pkg/assetx/convert.go 的 IsStaticAssetPage）已经不再上报这些，这里是
// 第二道闸：老版本的 ghost.exe、以及任何别的推送方，都不该再把它们塞进来。两边口径必须
// 一致 —— 以 Content-Type 为准，后缀只在推送方没给类型时兜底：URL 以 .css 结尾却返回
// XML 的，多半是对象存储开着目录列表（实测撞到过 <Key>...</Key> 的 ListBucketResult），
// 那是真发现，不能按后缀误杀。
//
// JS 不在此列 —— 它带着端点和密钥情报，照旧收。.map 同理（sourcemap 能还原源码）。
//
// 站点根地址永远留下：那是主机本身、是探活的结果，不是从别的页面上爬下来的文件。
// 生产实测有 180 台主机的首页直接返回图片 —— pcookie.1688.com 是 image/gif 埋点像素、
// appwos.58.com 是 ico，按静态资源挡掉等于这台主机永远进不了资产库。
export function isStaticAssetPayload(row: Record<string, any>): boolean {
  const url = typeof row.url === 'string' ? row.url.trim() : '';
  if (!url) return false; // 域名/IP/服务这类没有 URL 的资产不在此列
  const path = urlPath(url).split('#')[0].split('?')[0];
  if (path === '' || path === '/') return false;
  const contentType = pickContentType(row).trim().toLowerCase();
  if (contentType) return STATIC_CONTENT_TYPES.some((prefix) => contentType.startsWith(prefix));
  const lower = path.toLowerCase();
  return STATIC_EXTS.some((ext) => lower.endsWith(ext));
}

function urlPath(url: string): string {
  const afterScheme = url.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  const slash = afterScheme.indexOf('/');
  return slash < 0 ? '' : afterScheme.slice(slash);
}

// RFC 2606 文档保留域。这些域名下永远不存在真实资产——被动源(urlscan/CT 等)里的
// example.com 数据全是演示页和钓鱼培训样例(paypal-login-security.example.com 之类)，
// 采进来就是纯垃圾：生产实测一次灌入 732 个失败任务 + 1641 条资产 + 1 条无主 scope。
// 与静态资源闸同一思路：推送方可能是任何版本，平台端必须自己挡。
const RESERVED_DOC_SUFFIXES = [
  'example.com',
  'example.net',
  'example.org',
  'example.edu',
  '.test',
  '.invalid',
  '.localhost',
  '.example',
];

export function isReservedDocAsset(row: Record<string, any>): boolean {
  const v = [row.host, row.domain]
    .map((x) => (typeof x === 'string' ? x.trim().toLowerCase() : ''))
    .find((x) => x !== '');
  if (!v) return false;
  if (v === 'localhost') return true;
  return RESERVED_DOC_SUFFIXES.some((s) =>
    s.startsWith('.') ? v.endsWith(s) : v === s || v.endsWith('.' + s),
  );
}

type BatchHead = {
  batchVendorId: number | null;
  batchScopeId: number | null;
  taskId: number | null;
};

type Counts = { inserted: number; updated: number; skipped: number };

// 单个切片允许占用主线程的时长。node:sqlite 是同步 API、全应用共用 db.ts 里的一个连接，
// 一批两万条资产会把事件循环连续冻死上百秒 —— 生产实测单次 ingest 最长 103s，09-14 06:56
// 那次 11580ms 的推送期间 /api/vendors 花了 9805ms、/api/asset-library 花了 10618ms，
// 前端整个界面点不动。切片之间让出事件循环，把「死冻十几秒」摊成「每个请求最多多等 80ms」。
const SLICE_BUDGET_MS = 80;

// setImmediate 排在 check 阶段，它之前的 poll 阶段会先把已就绪的 I/O 回调跑完 ——
// 也就是排队中的 HTTP 请求，正是我们要让出主线程给它的对象。
const yieldToEventLoop = () =>
  new Promise<void>((resolve) => {
    setImmediate(resolve);
  });

function isSqliteBusy(error: unknown): boolean {
  const value = error as { code?: unknown; errcode?: unknown; message?: unknown } | null;
  const code = Number(value?.errcode);
  return (
    ['40001', '40P01', '55P03'].includes(String(value?.code)) ||
    code === 5 ||
    code === 6 ||
    code === 517 ||
    (value?.code === 'ERR_SQLITE_ERROR' &&
      /database is locked|busy/i.test(String(value.message || error)))
  );
}

const sleepRetry = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Derived-library maintenance uses separate SQLite connections. A short writer
 * collision must not turn one Ghost ingest chunk into a permanent HTTP 500.
 * Retry the whole slice transaction; upsertTask/upsertAsset are idempotent.
 */
async function txWithBusyRetry<T>(fn: () => T | Promise<T>): Promise<T> {
  let delay = 80;
  for (let attempt = 0; ; attempt++) {
    try {
      return await tx(fn);
    } catch (error) {
      if (!isSqliteBusy(error) || attempt >= 8) throw error;
      await sleepRetry(delay);
      delay = Math.min(1_000, delay * 2);
    }
  }
}

// Keep batches ordered for deterministic deduplication. PostgreSQL transactions
// own separate clients; yielding I/O no longer mixes transactions.
let ingestChain: Promise<unknown> = Promise.resolve();

function withIngestLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = ingestChain.then(
    () => fn(),
    () => fn(),
  );
  ingestChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

// 批次级的厂商/根域名/任务。必须和第一片资产在同一个事务里，否则整批失败会留下孤儿任务。
async function prepareBatch(body: IngestInput, source: string): Promise<BatchHead> {
  if (body.vendor_id) await assertEntityExists('vendors', body.vendor_id, 'vendor_id');
  const batchVendorId = body.vendor_id ?? (body.vendor ? await ensureVendor(body.vendor) : null);
  const batchScopeId = body.scope ? await ensureScope(body.scope, batchVendorId) : null;
  // 整批都是文档保留域垃圾时连任务也不建——否则每个假子域都会留下一条失败任务
  // （生产实测 example.com 一晚上刷出 727 条）。空批次(allReserved=false)不受影响。
  const allReserved =
    body.assets.length > 0 &&
    body.assets.every((raw) => isReservedDocAsset(raw as Record<string, any>));
  const taskId =
    body.task && !allReserved
      ? await upsertTask({ ...body.task, source, found: body.task.found ?? body.assets.length })
      : null;
  return { batchVendorId, batchScopeId, taskId };
}

// All database calls await the connection owned by this batch transaction.
async function ingestOne(
  raw: any,
  head: BatchHead,
  source: string,
  lockSource: boolean,
  qualitySkips: Record<string,number>,
): Promise<keyof Counts> {
  const row = raw as Record<string, any>;
  const noise=assetNoiseReason(row);
  if(noise){qualitySkips[noise]=(qualitySkips[noise]||0)+1;return 'skipped';}
  // 放在最前面：被挡下的资产完全不碰库，也不会顺手建出厂商/根域名。
  if (isStaticAssetPayload(row)) return 'skipped';
  if (isReservedDocAsset(row)) return 'skipped';
  if (row.vendor_id) await assertEntityExists('vendors', row.vendor_id, 'vendor_id');
  if (row.scope_id) await assertEntityExists('scopes', row.scope_id, 'scope_id');
  let vendorId =
    row.vendor_id ?? (row.vendor ? await ensureVendor(String(row.vendor)) : head.batchVendorId);
  const assetSource = lockSource ? source : raw.source || source;
  const n = normalizeAsset({ ...raw, source: assetSource }, source);
  const scopeName = row.scope || row.scope_domain;
  // 前三档都是推送方显式指定的归属，照旧 ensure；最后一档是拿资产自己的根域名兜底，
  // 走 resolveAssetScope —— 归属不明时不再新登记根域名（见该函数注释）。
  const sid =
    row.scope_id ??
    head.batchScopeId ??
    (scopeName ? await ensureScope(String(scopeName), vendorId) : null) ??
    (n.domain ? await resolveAssetScope(n.domain, vendorId) : null);
  // 推送方没说归属、但资产落进的根域名已经绑了厂商 → 继承过来。
  // 不继承就会造出「挂在阿里根域名下、厂商却是空」的资产：厂商资产数少算，
  // 在厂商视角里彻底隐形。生产实测这种资产目前是 0 条，是个该守住的不变式。
  // 必须放在 assertScopeMatchesVendor 之前 —— 继承来的归属天然与 scope 一致，不会触发它。
  if (sid !== null) {
    const scopeVendorId = await getScopeVendorId(sid);
    const assetVendorSpecified = row.vendor_id != null || Boolean(row.vendor);
    // 批次厂商是未逐条指定厂商时的默认值。已有根域名的归属优先，避免
    // 混合归属的历史结果因为任务默认厂商不同而整批拒收。
    // 逐条指定的厂商，以及显式的批次 scope，仍必须通过下方归属校验。
    if (vendorId === null || (!assetVendorSpecified && head.batchScopeId === null)) {
      vendorId = scopeVendorId ?? vendorId;
    }
  }
  await assertScopeMatchesVendor(sid, vendorId);
  const r = await upsertAsset(n, { vendorId, scopeId: sid, taskId: head.taskId });
  return r.inserted ? 'inserted' : 'updated';
}

export function ingestBatch(
  input: IngestInput,
  defaultSource = 'ingest',
  options: { lockSource?: boolean } = {},
) {
  const body = IngestBody.parse(input);
  const source =
    (body.source || defaultSource || 'ingest').trim().toLowerCase().slice(0, 64) || 'ingest';
  const lockSource = options.lockSource === true;

  return withIngestLock(async () => {
    const counts: Counts = { inserted: 0, updated: 0, skipped: 0 };
    let head!: BatchHead;
    let cursor = 0;
    let slices = 0;
    let firstSlice = true;

    // 一片就跑得完的批次（生产上 56% 的推送请求体不到 1KB、中位 7ms）走的是完整单事务，
    // 语义与改造前一字不差：prepareBatch 和全部资产在同一个 BEGIN...COMMIT 里，中途出错
    // 整批回滚。只有跑不完一片预算的大批次才会被切开，代价是「部分写入」——切到第 N 片时
    // 失败，前 N-1 片已经提交。这是刻意的取舍，两个前提让它可控：
    //   1. 重推是安全的：upsertAsset 按 dedup_key、upsertTask 按 source+ext_id、
    //      ensureVendor/ensureScope 都是先查后建，整批重推只会走 update 分支。
    //   2. 走到这里的数据已经逐条 zod 校验过（routes/ingest.ts 的 validateAsset），剩下
    //      能抛错的只有 vendor_id/scope_id 指向不存在的记录，推送方基本不会带。
    // 切小事务本身几乎不额外花钱：WAL + synchronous=NORMAL 下 COMMIT 不做 fsync。
    while (firstSlice || cursor < body.assets.length) {
      const start = cursor;
      const openBatch = firstSlice;
      const slice = await txWithBusyRetry(async () => {
        if (openBatch) head = await prepareBatch(body, source);
        const qualitySkips: Record<string,number>={};
        const local: Counts = { inserted: 0, updated: 0, skipped: 0 };
        let i = start;
        const deadline = Date.now() + SLICE_BUDGET_MS;
        while (i < body.assets.length) {
          local[await ingestOne(body.assets[i], head, source, lockSource, qualitySkips)]++;
          i++;
          // 先做再判：保证每片至少推进一条，预算再紧也不会空转成死循环。
          if (Date.now() >= deadline) break;
        }
        await recordQualitySkips(source,qualitySkips);
        return { next: i, local };
      });
      // 提交成功才计数 —— 回滚掉的那片不该算进返回值。
      counts.inserted += slice.local.inserted;
      counts.updated += slice.local.updated;
      counts.skipped += slice.local.skipped;
      cursor = slice.next;
      slices++;
      firstSlice = false;
      if (cursor < body.assets.length) await yieldToEventLoop();
    }

    // 事务提交之后再失效：这批写入改变了总览数字和列表 total，
    // 不清掉的话推送完最多要再等一个 TTL 才看得到新资产。
    invalidateCache();
    return {
      ...counts,
      total: body.assets.length,
      // 这批用了几个事务。1 = 没切片、整批原子提交；>1 = 切过片，中途失败会留下部分写入。
      // 排查「推了一半」时先看这个数。
      slices,
      vendor_id: head.batchVendorId,
      scope_id: head.batchScopeId,
      task_id: head.taskId,
    };
  });
}
