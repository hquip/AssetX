import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAuth, requireOperator } from '../auth';
import { tx } from '../lib/store';
import { decorateTaskHealth } from '../lib/taskHealth';
import { allowedVendorIds } from '../lib/vendorScope';

const positiveId = z.coerce.number().int().positive();

// 采集任务没有 vendor 维度：一次任务可以同时打到多个厂商，而 name/targets 里直接写着
// 目标域名。按资产反查归属既慢（要 COUNT(DISTINCT task_id) 扫 vendor 索引再回表）
// 又挡不住 targets 里那串别家域名，所以受限账号一条任务都不给 —— 采集任务是平台运维
// 视角的东西，不属于「某个 SRC 的资产」。
async function taskAccessDenied(req: any): Promise<boolean> {
  return (await allowedVendorIds(req)) !== null;
}

function decorateTask<T extends Record<string, any>>(row: T): T {
  const target = row as Record<string, any>;
  if (typeof target.raw === 'string') {
    try {
      target.raw = JSON.parse(target.raw);
    } catch {
      /* retain legacy text */
    }
  }
  return decorateTaskHealth(row);
}

export default async function taskRoutes(app: FastifyInstance) {
  app.get('/api/tasks', { preHandler: requireAuth }, async (req) => {
    const qp = z
      .object({
        page: z.coerce.number().int().min(1).max(1_000_000).default(1),
        size: z.coerce.number().int().min(1).max(200).default(50),
        status: z.enum(['queued', 'running', 'done', 'failed', 'stalled']).optional(),
        source: z.string().trim().max(64).optional(),
        q: z.string().trim().max(1024).optional(),
      })
      .parse(req.query || {});
    const { page, size } = qp;
    if (await taskAccessDenied(req)) return { total: 0, page: qp.page, size: qp.size, items: [] };
    const cond: string[] = ['1=1'];
    const params: any[] = [];
    if (qp.status) {
      cond.push('effective_status=?');
      params.push(qp.status);
    }
    if (qp.source) {
      cond.push('source=?');
      params.push(qp.source);
    }
    if (qp.q) {
      cond.push('(name LIKE ? OR targets LIKE ?)');
      params.push('%' + qp.q + '%', '%' + qp.q + '%');
    }
    const where = cond.join(' AND ');
    const total = (
      (await db.prepare(`SELECT COUNT(*) c FROM assetx_task_health WHERE ${where}`).get(...params)) as any
    ).c;
    const items = (
      await db
        .prepare(`SELECT * FROM assetx_task_health WHERE ${where} ORDER BY updated_at DESC LIMIT ? OFFSET ?`)
        .all(...params, size, (page - 1) * size)
    ).map((row) => decorateTask(row as Record<string, any>));
    return { total, page, size, items };
  });

  app.get('/api/tasks/:id', { preHandler: requireAuth }, async (req, reply) => {
    const id = positiveId.parse((req.params as any).id);
    if (await taskAccessDenied(req)) return reply.code(404).send({ error: 'not found' });
    const row = await db.prepare('SELECT * FROM assetx_task_health WHERE id=?').get(id);
    if (!row) return reply.code(404).send({ error: 'not found' });
    return decorateTask(row as Record<string, any>);
  });

  app.delete('/api/tasks/:id', { preHandler: requireOperator }, async (req) => {
    const id = positiveId.parse((req.params as any).id);
    await tx(async () => {
      await db.prepare('UPDATE assets SET task_id=NULL WHERE task_id=?').run(id);
      await db.prepare('DELETE FROM tasks WHERE id=?').run(id);
    });
    return { ok: true };
  });
}
