import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { requireIngestToken } from '../auth';
import { AssetIn, IngestBody, ingestBatch } from '../lib/ingest';
import { config } from '../config';

const Source = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z0-9._-]+$/)
  .transform((value) => value.toLowerCase());

const ASSET_FIELD_LIMITS: Record<string, number> = {
  type: 32,
  host: 1024,
  domain: 253,
  ip: 64,
  protocol: 32,
  url: 8192,
  title: 2048,
  server: 1024,
  org: 1024,
  country: 128,
  province: 128,
  city: 128,
  asn: 64,
  icp: 256,
  risk: 32,
  source: 64,
  vendor: 256,
  scope: 253,
  first_seen: 64,
  last_seen: 64,
};

const TASK_FIELD_LIMITS: Record<string, number> = {
  ext_id: 256,
  name: 256,
  targets: 8192,
  node: 128,
  status: 32,
};

// 顶层请求校验（不深校验 assets 元素）。assets 元素改为逐条容错处理——一条坏 asset
// 不该让整批（可达 5000 条）被 400 整体拒收；逐条 skip 才是"挡坏放好"的防御闸语义。
// 请求级字段（task / vendor / scope / 批量条数上限）仍严格校验，错了该整体拒。
const IngestHead = IngestBody.extend({
  assets: z.array(z.unknown()).max(20000).default([]),
}).superRefine((body, ctx) => {
  if (body.assets.length > config.ingestMaxAssets) {
    ctx.addIssue({
      code: z.ZodIssueCode.too_big,
      type: 'array',
      maximum: config.ingestMaxAssets,
      inclusive: true,
      path: ['assets'],
      message: `单次最多上报 ${config.ingestMaxAssets} 条资产`,
    });
  }
  if (body.vendor && body.vendor.length > 256) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['vendor'], message: 'vendor 过长' });
  }
  if (body.scope && body.scope.length > 253) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['scope'], message: 'scope 过长' });
  }
  if (body.vendor_id != null && (!Number.isInteger(body.vendor_id) || body.vendor_id <= 0)) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['vendor_id'],
      message: 'vendor_id 必须为正整数',
    });
  }
  if (body.task) {
    for (const [field, maximum] of Object.entries(TASK_FIELD_LIMITS)) {
      const value = (body.task as Record<string, unknown>)[field];
      if (typeof value === 'string' && value.length > maximum) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['task', field],
          message: `${field} 过长`,
        });
      }
    }
  }
});

type AssetValidation =
  | { ok: true; data: z.infer<typeof AssetIn> }
  | { ok: false; issues: z.ZodIssue[] };

// validateAsset 逐条校验单条资产：先跑 AssetIn（类型/枚举/长度），再补充 ASSET_FIELD_LIMITS
// 的字段长度上限。任一不过则返回问题清单，由调用方 skip 该条并计数，不影响同批其它资产入库。
function validateAsset(asset: unknown): AssetValidation {
  const parsed = AssetIn.safeParse(asset);
  if (!parsed.success) return { ok: false, issues: parsed.error.issues };
  const issues: z.ZodIssue[] = [];
  for (const [field, maximum] of Object.entries(ASSET_FIELD_LIMITS)) {
    const value = (parsed.data as Record<string, unknown>)[field];
    if (typeof value === 'string' && value.length > maximum) {
      issues.push({
        code: z.ZodIssueCode.custom,
        path: [field],
        message: `${field} 过长`,
      } as z.ZodIssue);
    }
  }
  if (issues.length) return { ok: false, issues };
  return { ok: true, data: parsed.data };
}

export default async function ingestRoutes(app: FastifyInstance) {
  app.post('/api/v1/ingest', { preHandler: requireIngestToken }, async (req, reply) => {
    const head = IngestHead.parse(req.body || {});
    const tok: any = (req as any).ingestToken;
    const tokenSource = Source.safeParse(tok.source || 'ingest');
    if (!tokenSource.success) {
      req.log.error({ tokenId: tok.id }, 'ingest token has an invalid source binding');
      return reply.code(403).send({ error: 'invalid ingest token source' });
    }
    if (head.source !== undefined) {
      const requestedSource = Source.safeParse(head.source);
      if (!requestedSource.success) {
        return reply.code(400).send({ error: 'invalid source' });
      }
      if (requestedSource.data !== tokenSource.data) {
        return reply.code(403).send({ error: 'source does not match ingest token' });
      }
    }
    const source = tokenSource.data;

    // 逐条校验：好条入库、坏条 skip 并计入 rejected。绝不因单条越界让整批 400。
    const goodAssets: z.infer<typeof AssetIn>[] = [];
    const rejected: { index: number; issues: z.ZodIssue[] }[] = [];
    (head.assets as unknown[]).forEach((raw, index) => {
      const result = validateAsset(raw);
      if (result.ok) {
        goodAssets.push({ ...result.data, source });
      } else {
        rejected.push({ index, issues: result.issues });
      }
    });

    if (rejected.length) {
      req.log.warn(
        {
          source,
          total: head.assets.length,
          rejected: rejected.length,
          sample: rejected.slice(0, 5),
        },
        'ingest dropped invalid assets',
      );
    }

    const result = await ingestBatch(
      {
        source,
        vendor: head.vendor,
        vendor_id: head.vendor_id,
        scope: head.scope,
        task: head.task,
        assets: goodAssets,
      },
      source,
      { lockSource: true },
    );
    return { ...result, rejected: rejected.length, rejected_detail: rejected.slice(0, 20) };
  });

  app.get('/api/v1/ingest/ping', { preHandler: requireIngestToken }, async (req) => {
    const tok: any = (req as any).ingestToken;
    return { ok: true, source: tok.source, name: tok.name };
  });
}
