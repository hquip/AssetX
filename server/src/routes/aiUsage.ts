import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { requireAdmin, requireAuth } from '../auth';
import { readAiCallUsage } from '../lib/aiCallUsage';
import { USAGE_PRESETS } from '../lib/aiUsageRange';
const query = z.object({
  scope: z.enum(['all','admin','user']).default('all'),
  q: z.string().trim().max(100).default(''),
  page: z.coerce.number().int().min(1).max(1_000_000).default(1),
  size: z.coerce.number().int().min(1).max(200).default(25),
  preset: z.enum(USAGE_PRESETS).default('all'),
}).strict();
export default async function aiUsageRoutes(app: FastifyInstance) {
  app.get('/api/ai/usage', {preHandler: requireAdmin}, async (req,reply) => {
    reply.header('Cache-Control','private, no-store');
    return readAiCallUsage(query.parse(req.query || {}));
  });
  app.get('/api/me/ai-usage', {preHandler: requireAuth}, async (req,reply) => {
    reply.header('Cache-Control','private, no-store');
    const input=query.parse(req.query || {});
    return readAiCallUsage({...input, userId: Number((req as any).user.uid), scope: 'all', q: ''});
  });
}
