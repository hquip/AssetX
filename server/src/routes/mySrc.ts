// 用户自助挑选 SRC（厂商）。
//
// 受限账号（users.src_quota >= 0）只能看到自己挑中的那几个 SRC 的资产，
// /api/vendors 也被收窄成「只列自己挑中的」，所以挑选时浏览全量厂商目录只能走
// 这里的 /api/me/src/vendors —— 它只给厂商名和资产条数，不给任何资产内容。
//
// 替换次数的口径：**累计被移除的 SRC 个数**。首次挑选、以及在额度没满时补选，
// 都不消耗次数；只有把已选的换掉才算。
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAuth } from '../auth';
import { overviewAggregates } from '../lib/overviewSnapshot';
import { withTransaction, writeAudit } from '../lib/audit';
import { isSrcUnlimited, pickedVendorIds, srcQuotaState } from '../lib/vendorScope';

const VendorListQuery = z
  .object({
    q: z.string().trim().max(100).optional(),
    page: z.coerce.number().int().min(1).default(1),
    size: z.coerce.number().int().min(1).max(200).default(50),
  })
  .strict();

const PickBody = z
  .object({
    vendor_ids: z.array(z.number().int().positive()).max(1000),
  })
  .strict();

interface Principal {
  uid: number;
  username: string;
  role: string;
  plan: string;
  src_quota: number;
  src_swap_limit: number;
  src_swap_used: number;
}

function principal(req: unknown): Principal {
  return (req as { user: Principal }).user;
}

/** 重新从库里取一遍额度字段，返回给前端的状态必须是写入之后的值。 */
async function freshState(userId: number) {
  const row = await db
    .prepare(
      `SELECT id,role,plan,src_quota,src_swap_limit,src_swap_used
    FROM users WHERE id=?`,
    )
    .get(userId);
  return await srcQuotaState(row);
}

export default async function mySrcRoutes(app: FastifyInstance) {
  app.get('/api/me/src', { preHandler: requireAuth }, async (req) => ({
    src: await srcQuotaState(principal(req)),
  }));

  app.get('/api/me/src/vendors', { preHandler: requireAuth }, async (req) => {
    const query = VendorListQuery.parse(req.query || {});
    const params: string[] = [];
    let where = '';
    if (query.q) {
      // 只按名字搜。vendors.note 里放的是内部代号/备注，不该出现在自助挑选界面。
      where = " WHERE name LIKE ? ESCAPE '\\'";
      params.push(`%${query.q.replace(/[\\%_]/g, '\\$&')}%`);
    }
    const rows = (await db.prepare(`SELECT id,name FROM vendors${where}`).all(...params)) as Array<{
      id: number;
      name: string;
    }>;
    // 资产数走 entityCounts 缓存，挑选界面不值得为它扫一遍 assets。
    // 厂商总共一百多个，排序和分页在内存里做比让 SQLite 再算一次计数便宜得多。
    const overview = await overviewAggregates();
    const picked = new Set(await pickedVendorIds(principal(req).uid));
    const items = rows
      .map((row) => ({
        id: row.id,
        name: row.name,
        assets: overview.vendors[String(row.id)]?.total ?? 0,
        picked: picked.has(row.id),
      }))
      .sort((a, b) => b.assets - a.assets || a.id - b.id);
    const offset = (query.page - 1) * query.size;
    return {
      items: items.slice(offset, offset + query.size),
      total: items.length,
      page: query.page,
      size: query.size,
    };
  });

  app.put('/api/me/src', { preHandler: requireAuth }, async (req, reply) => {
    const user = principal(req);
    const body = PickBody.parse(req.body || {});
    if (isSrcUnlimited(user)) {
      return reply.code(400).send({ error: '当前账号不受 SRC 限制，无需选择' });
    }
    const quota = Number(user.src_quota);
    if (quota === 0) {
      return reply.code(403).send({ error: '当前账号的 SRC 额度为 0，请联系管理员' });
    }
    const wanted = [...new Set(body.vendor_ids)];
    if (wanted.length > quota) {
      return reply
        .code(400)
        .send({ error: `最多只能选 ${quota} 个 SRC，收到 ${wanted.length} 个` });
    }
    if (wanted.length) {
      const known = (
        (await db
          .prepare(`SELECT id FROM vendors WHERE id IN (${wanted.map(() => '?').join(',')})`)
          .all(...wanted)) as Array<{ id: number }>
      ).length;
      if (known !== wanted.length) return reply.code(400).send({ error: '存在不存在的厂商 id' });
    }

    const current = await pickedVendorIds(user.uid);
    const kept = new Set(wanted);
    const removed = current.filter((id) => !kept.has(id));
    const added = wanted.filter((id) => !current.includes(id));
    if (!removed.length && !added.length) {
      return { src: await srcQuotaState(user), swaps_spent: 0 };
    }
    // 换掉一个算一次。加选（额度没满时补上）和首次挑选都不收费。
    const swapLeft = Math.max(0, Number(user.src_swap_limit) - Number(user.src_swap_used));
    if (removed.length > swapLeft) {
      return reply.code(409).send({
        error: `替换次数不足：本次要换掉 ${removed.length} 个，只剩 ${swapLeft} 次`,
        swap_left: swapLeft,
      });
    }

    await withTransaction(async () => {
      if (removed.length) {
        await db
          .prepare(
            `DELETE FROM user_vendors
          WHERE user_id=? AND vendor_id IN (${removed.map(() => '?').join(',')})`,
          )
          .run(user.uid, ...removed);
        await db
          .prepare('UPDATE users SET src_swap_used=src_swap_used+? WHERE id=?')
          .run(removed.length, user.uid);
      }
      const pick = db.prepare('INSERT INTO user_vendors(user_id,vendor_id) VALUES(?,?)');
      for (const vendorId of added) await pick.run(user.uid, vendorId);
      await writeAudit(req, 'user.src.pick', 'user', user.uid, {
        username: user.username,
        before: current,
        after: wanted,
        added,
        removed,
        swaps_spent: removed.length,
      });
    });
    return { src: await freshState(user.uid), swaps_spent: removed.length };
  });
}
