import type { FastifyRequest } from 'fastify';
import { db } from '../db';

interface RequestUser {
  uid: number;
  username: string;
}

export async function withTransaction<T>(work: () => T | Promise<T>): Promise<T> {
  return await db.transaction(work);
}

export async function writeAudit(
  req: FastifyRequest,
  action: string,
  targetType: string,
  targetId: string | number | null,
  detail?: unknown,
  statusCode = 200,
) {
  const actor = (req as FastifyRequest & { user?: RequestUser }).user;
  await db
    .prepare(
      `INSERT INTO audit_logs(
    actor_user_id,actor_username,action,target_type,target_id,detail,
    method,path,status_code,ip
  ) VALUES(?,?,?,?,?,?,?,?,?,?)`,
    )
    .run(
      actor?.uid ?? null,
      actor?.username ?? '',
      action,
      targetType,
      targetId === null ? null : String(targetId),
      detail === undefined ? null : JSON.stringify(detail),
      req.method,
      req.url.split('?')[0],
      statusCode,
      req.ip || null,
    );
}
