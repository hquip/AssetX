import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { db } from '../db';
import { requireAdmin } from '../auth';
import { reviewAssetQuality } from '../lib/assetQualityStore';
import { readFileSync } from 'node:fs';
const consoleHtml=readFileSync(new URL('./assetQualityConsole.html',import.meta.url),'utf8');

export default async function assetQualityRoutes(app:FastifyInstance) {
  app.get('/api/asset-quality/console',async(_req,reply)=>reply
    .header('Cache-Control','no-store').header('X-Content-Type-Options','nosniff')
    .header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
    .type('text/html; charset=utf-8').send(consoleHtml));
  app.get('/api/asset-quality',{preHandler:requireAdmin},async(req,reply)=>{
    reply.header('Cache-Control','private, no-store');
    const qp=z.object({after_id:z.coerce.number().int().nonnegative().default(0),size:z.coerce.number().int().min(1).max(100).default(30)}).parse(req.query||{});
    const [items,rollup,skipped,quarantine,tasks]=await Promise.all([
      db.prepare(`SELECT a.id,a.type,a.host,a.url,a.status_code,a.body_size,a.risk,h.reason quarantine_reason
        FROM asset_quality_hidden h JOIN assets a ON a.id=h.asset_id
        WHERE h.asset_id>? ORDER BY h.asset_id LIMIT ?`).all(qp.after_id,qp.size+1),
      db.prepare("SELECT c active FROM assetx_quality_rollup WHERE kind='total' AND vendor_id=0 AND label=''").get(),
      db.prepare('SELECT day,source,reason,c FROM asset_quality_ingest_counts ORDER BY day DESC LIMIT 50').all(),
      db.prepare('SELECT count(*) c FROM asset_quality_hidden').get(),
      db.prepare("SELECT id,name,progress,found,last_progress_at FROM assetx_task_health WHERE effective_status='stalled' ORDER BY last_progress_at DESC LIMIT 30").all(),
    ]);
    const has_more=items.length>qp.size;items.splice(qp.size);
    return {active:rollup?.active||0,quarantined:quarantine.c,items,has_more,next_cursor:has_more?items.at(-1)?.id:null,skipped,stalled_tasks:tasks};
  });
  app.post('/api/asset-quality/review',{preHandler:requireAdmin},async req=>{
    const body=z.object({ids:z.array(z.number().int().positive()).min(1).max(1000),action:z.enum(['restore','quarantine'])}).strict().parse(req.body);
    return {ok:true,changed:await reviewAssetQuality([...new Set(body.ids)],body.action==='restore',Number((req as any).user.uid))};
  });
}
