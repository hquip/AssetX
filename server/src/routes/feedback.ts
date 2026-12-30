import type { FastifyInstance } from 'fastify';
import type { SQLInputValue } from 'node:sqlite';
import { z } from 'zod';
import { db } from '../db';
import { requireAdmin, requireAuth } from '../auth';
import { withTransaction, writeAudit } from '../lib/audit';

// 反馈类型的唯一白名单：库里 category 列不带 CHECK（见 db.ts 里重建 feedback 表的说明），
// 加类型只改这里和前端 FeedbackWidget.tsx 的 FEEDBACK_CATEGORIES，不用再动表结构。
const FeedbackCategory = z.enum(['bug', 'feature', 'src_asset', 'other']);
const FeedbackStatus = z.enum(['open', 'resolved']);

const SubmitBody = z
  .object({
    category: FeedbackCategory.default('other'),
    content: z.string().trim().min(1, '反馈内容不能为空').max(4000),
    contact: z.string().trim().max(200).optional(),
    page_url: z.string().trim().max(512).optional(),
  })
  .strict();

const ListQuery = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    size: z.coerce.number().int().min(1).max(100).default(20),
    status: FeedbackStatus.optional(),
    category: FeedbackCategory.optional(),
    q: z.string().trim().max(100).optional(),
  })
  .strict();

const PatchBody = z
  .object({
    status: FeedbackStatus.optional(),
    admin_reply: z.string().trim().max(4000).optional(),
  })
  .strict()
  .refine((body) => Object.keys(body).length > 0, {
    message: '至少提供一个修改字段',
  });

const IdParams = z.object({ id: z.coerce.number().int().positive() });
const ReplyBody = z
  .object({
    content: z.string().trim().min(1, '回复内容不能为空').max(4000),
  })
  .strict();

// 防刷：同一连接每分钟最多提交 10 条反馈。rate limit 是按路由 opt-in 的（global:false）。
const SUBMIT_RATE_LIMIT = { rateLimit: { max: 10, timeWindow: '1 minute' } };

interface FeedbackRow {
  id: number;
  user_id: number | null;
  username: string;
  category: z.infer<typeof FeedbackCategory>;
  content: string;
  contact: string;
  page_url: string;
  status: 'open' | 'resolved';
  admin_reply: string;
  created_at: string;
  updated_at: string;
}

function apiTimestamp(value: string | null): string | null {
  if (!value) return null;
  return /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)
    ? `${value.replace(' ', 'T')}Z`
    : value;
}

async function conversation(row: FeedbackRow) {
  const replies = (await db
    .prepare(
      `SELECT * FROM (
    SELECT id,author_role,content,created_at FROM feedback_replies
    WHERE feedback_id=? ORDER BY id DESC LIMIT 100
  ) ORDER BY id`,
    )
    .all(row.id)) as Array<{
    id: number;
    author_role: 'user' | 'admin';
    content: string;
    created_at: string;
  }>;
  if (row.admin_reply && !replies.some((item) => item.author_role === 'admin')) {
    replies.unshift({
      id: 0,
      author_role: 'admin',
      content: row.admin_reply,
      created_at: row.updated_at,
    });
  }
  return replies.map((item) => ({ ...item, created_at: apiTimestamp(item.created_at) }));
}

// Copy an old single reply into the conversation only when a thread is written.
// Existing feedback rows need no table rebuild or bulk migration.
async function preserveLegacyReply(row: FeedbackRow) {
  if (
    row.admin_reply &&
    !(await db
      .prepare("SELECT 1 FROM feedback_replies WHERE feedback_id=? AND author_role='admin' LIMIT 1")
      .get(row.id))
  ) {
    await db
      .prepare(
        `INSERT INTO feedback_replies(feedback_id,username,author_role,content,created_at)
      VALUES(?,'管理员','admin',?,?)`,
      )
      .run(row.id, row.admin_reply, row.updated_at);
  }
}

// 管理员视图：整行都可见。
async function adminFeedback(row: FeedbackRow) {
  return {
    ...row,
    created_at: apiTimestamp(row.created_at),
    updated_at: apiTimestamp(row.updated_at),
    replies: await conversation(row),
  };
}

// 用户视图：只回自己那条的字段（不含 user_id/username 等无关内部字段）。
async function ownFeedback(row: FeedbackRow) {
  return {
    id: row.id,
    category: row.category,
    content: row.content,
    contact: row.contact,
    page_url: row.page_url,
    status: row.status,
    admin_reply: row.admin_reply,
    created_at: apiTimestamp(row.created_at),
    updated_at: apiTimestamp(row.updated_at),
    replies: await conversation(row),
  };
}

export default async function feedbackRoutes(app: FastifyInstance) {
  // 登录用户提交反馈
  app.post(
    '/api/feedback',
    {
      preHandler: requireAuth,
      config: SUBMIT_RATE_LIMIT,
    },
    async (req, reply) => {
      const body = SubmitBody.parse(req.body || {});
      const user = (req as any).user as { uid: number; username: string };
      let id = 0;
      await withTransaction(async () => {
        id = Number(
          (
            await db
              .prepare(
                `INSERT INTO feedback(
        user_id,username,category,content,contact,page_url
      ) VALUES(?,?,?,?,?,?)`,
              )
              .run(
                user.uid,
                user.username,
                body.category,
                body.content,
                body.contact || '',
                body.page_url || '',
              )
          ).lastInsertRowid,
        );
        await writeAudit(
          req,
          'feedback.create',
          'feedback',
          id,
          {
            category: body.category,
            length: body.content.length,
          },
          201,
        );
      });
      const row = (await db
        .prepare('SELECT * FROM feedback WHERE id=?')
        .get(id)) as unknown as FeedbackRow;
      return reply.code(201).send({ feedback: await ownFeedback(row) });
    },
  );

  // 查看自己提交过的反馈（含管理员回复与处理状态）
  app.get('/api/feedback/mine', { preHandler: requireAuth }, async (req) => {
    const user = (req as any).user as { uid: number };
    const rows = (await db
      .prepare(
        `SELECT * FROM feedback
      WHERE user_id=? ORDER BY updated_at DESC,id DESC LIMIT 100`,
      )
      .all(user.uid)) as unknown as FeedbackRow[];
    return { items: await Promise.all(rows.map(ownFeedback)) } satisfies {
      items: Awaited<ReturnType<typeof ownFeedback>>[];
    };
  });

  // Owners can continue their own thread; admins can reply to any feedback.
  // Return 404 for other users' ids, without disclosing whether a thread exists.
  app.post(
    '/api/feedback/:id/replies',
    {
      preHandler: requireAuth,
      config: SUBMIT_RATE_LIMIT,
    },
    async (req, reply) => {
      const { id } = IdParams.parse(req.params);
      const body = ReplyBody.parse(req.body || {});
      const user = (req as any).user as { uid: number; username: string; role: string };
      const current = (await db.prepare('SELECT * FROM feedback WHERE id=?').get(id)) as
        | FeedbackRow
        | undefined;
      const admin = user.role === 'admin';
      if (!current || (!admin && current.user_id !== user.uid)) {
        return reply.code(404).send({ error: '反馈不存在' });
      }
      await withTransaction(async () => {
        await preserveLegacyReply(current);
        await db
          .prepare(
            `INSERT INTO feedback_replies(feedback_id,user_id,username,author_role,content)
        VALUES(?,?,?,?,?)`,
          )
          .run(id, user.uid, user.username, admin ? 'admin' : 'user', body.content);
        if (admin) {
          await db
            .prepare("UPDATE feedback SET admin_reply=?,updated_at=datetime('now') WHERE id=?")
            .run(body.content, id);
        } else {
          await db
            .prepare("UPDATE feedback SET status='open',updated_at=datetime('now') WHERE id=?")
            .run(id);
        }
        await writeAudit(
          req,
          'feedback.reply',
          'feedback',
          id,
          { role: admin ? 'admin' : 'user', length: body.content.length },
          201,
        );
      });
      const row = (await db
        .prepare('SELECT * FROM feedback WHERE id=?')
        .get(id)) as unknown as FeedbackRow;
      return reply
        .code(201)
        .send({ feedback: admin ? await adminFeedback(row) : await ownFeedback(row) });
    },
  );

  // 管理员：反馈列表（分页 + 状态/分类/关键词筛选），并回一个待处理计数供角标显示
  app.get('/api/feedback', { preHandler: requireAdmin }, async (req) => {
    const query = ListQuery.parse(req.query || {});
    const conditions: string[] = [];
    const params: SQLInputValue[] = [];
    if (query.status) {
      conditions.push('status=?');
      params.push(query.status);
    }
    if (query.category) {
      conditions.push('category=?');
      params.push(query.category);
    }
    if (query.q) {
      conditions.push("(content LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\')");
      const escaped = query.q.replace(/[\\%_]/g, '\\$&');
      params.push(`%${escaped}%`, `%${escaped}%`);
    }
    const where = conditions.length ? ` WHERE ${conditions.join(' AND ')}` : '';
    const total = Number(
      (
        (await db.prepare(`SELECT COUNT(*) AS count FROM feedback${where}`).get(...params)) as {
          count: number;
        }
      ).count,
    );
    const open = Number(
      (
        (await db.prepare("SELECT COUNT(*) AS count FROM feedback WHERE status='open'").get()) as {
          count: number;
        }
      ).count,
    );
    const offset = (query.page - 1) * query.size;
    const rows = (await db
      .prepare(
        `SELECT * FROM feedback${where}
      ORDER BY updated_at DESC,id DESC LIMIT ? OFFSET ?`,
      )
      .all(...params, query.size, offset)) as unknown as FeedbackRow[];
    return {
      items: await Promise.all(rows.map(adminFeedback)),
      total,
      open,
      page: query.page,
      size: query.size,
    } satisfies {
      items: Awaited<ReturnType<typeof adminFeedback>>[];
      total: number;
      open: number;
      page: number;
      size: number;
    };
  });

  // 管理员：处理反馈（改状态 / 回复）
  app.patch('/api/feedback/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const body = PatchBody.parse(req.body || {});
    const current = (await db.prepare('SELECT * FROM feedback WHERE id=?').get(id)) as
      | FeedbackRow
      | undefined;
    if (!current) return reply.code(404).send({ error: '反馈不存在' });
    const columns: string[] = [];
    const values: SQLInputValue[] = [];
    if (body.status !== undefined) {
      columns.push('status=?');
      values.push(body.status);
    }
    if (body.admin_reply !== undefined) {
      columns.push('admin_reply=?');
      values.push(body.admin_reply);
    }
    columns.push("updated_at=datetime('now')");
    await withTransaction(async () => {
      if (
        body.admin_reply !== undefined &&
        body.admin_reply &&
        body.admin_reply !== current.admin_reply
      ) {
        await preserveLegacyReply(current);
        const user = (req as any).user as { uid: number; username: string };
        await db
          .prepare(
            `INSERT INTO feedback_replies(feedback_id,user_id,username,author_role,content)
          VALUES(?,?,?,'admin',?)`,
          )
          .run(id, user.uid, user.username, body.admin_reply);
      }
      await db.prepare(`UPDATE feedback SET ${columns.join(',')} WHERE id=?`).run(...values, id);
      await writeAudit(req, 'feedback.update', 'feedback', id, {
        before: { status: current.status, admin_reply: current.admin_reply },
        changes: body,
      });
    });
    const row = (await db
      .prepare('SELECT * FROM feedback WHERE id=?')
      .get(id)) as unknown as FeedbackRow;
    return { feedback: await adminFeedback(row) };
  });

  // 管理员：删除反馈
  app.delete('/api/feedback/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const current = (await db
      .prepare('SELECT username,category FROM feedback WHERE id=?')
      .get(id)) as Pick<FeedbackRow, 'username' | 'category'> | undefined;
    if (!current) return reply.code(404).send({ error: '反馈不存在' });
    await withTransaction(async () => {
      await db.prepare('DELETE FROM feedback WHERE id=?').run(id);
      await writeAudit(req, 'feedback.delete', 'feedback', id, {
        username: current.username,
        category: current.category,
      });
    });
    return { ok: true };
  });
}
