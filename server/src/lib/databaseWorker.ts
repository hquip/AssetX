import { parentPort, workerData } from 'node:worker_threads';
import Fastify from 'fastify';
import { db } from '../db';
import { config } from '../config';
import { flushDirty, calibratePathSummaries } from './hostSummary';
import { invalidateCache, expireCache } from './queryCache';
import libraryRoutes from '../routes/library';
import statsRoutes, { prewarmOverview } from '../routes/stats';
import aiRoutes from '../routes/ai';
import { initializeLibraryCounts, refreshLibraryCounts } from './hostLibraryCounts';
import { overviewAggregates, refreshOverviewSnapshot } from './overviewSnapshot';
import {ReadQueue} from './readQueue';
import { initRuleCountSnapshots,refreshRuleCountSnapshots } from './ruleCountSnapshot';
import { isTransientDatabaseError } from './databaseErrors';

if (!parentPort) throw new Error('Database worker requires a parent port');
const port = parentPort;

if(workerData.assetxDatabaseWorker==='ruleCounts'){
  await initRuleCountSnapshots();
  const step=async()=>{
    try{await refreshRuleCountSnapshots();}
    catch{port.postMessage({ruleStatisticsError:true});}
    setTimeout(step,60000);
  };
  port.on('message',()=>{});
  setTimeout(step,60000);
} else if (workerData.assetxDatabaseWorker === 'libraryCounts') {
  await initializeLibraryCounts();
  let batchSize = 25;
  const step = async () => {
    let delay = 1000;
    try {
      await refreshLibraryCounts(batchSize);
      batchSize = Math.min(25, batchSize + 1);
    } catch (error) {
      const code = Number((error as any).errcode) & 255;
      if (code !== 5 && code !== 6) port.postMessage({ statisticsError: true });
      batchSize = Math.max(1, Math.floor(batchSize / 2));
    }
    setTimeout(step, delay);
  };
  port.on('message', () => {});
  await step();
} else if (workerData.assetxDatabaseWorker === 'summary') {
  await calibratePathSummaries();
  let batchSize = 25;
  const step = async () => {
    let delay = 1000;
    try {
      await flushDirty(batchSize, 100);
      batchSize = Math.min(25, batchSize + 1);
    } catch (error) {
      // A concurrent writer invalidates the deferred read snapshot. Shrink
      // the next batch and retry later; no dirty flag is lost on rollback.
      const err = error as { errcode?: number };
      if ((Number(err.errcode) & 255) !== 5 && (Number(err.errcode) & 255) !== 6) {
        port.postMessage({ maintenanceError: true });
      }
      batchSize = Math.max(1, Math.floor(batchSize / 2));
    }
    setTimeout(step, delay);
  };
  port.on('message', () => {});
  await step();
} else {
  const app = Fastify({ logger: false, bodyLimit: config.bodyLimit, pluginTimeout: 120_000 });
  app.setErrorHandler((error, _req, reply) => {
    if ((error as Error).name === 'ZodError') {
      return reply.code(400).send({ error: '参数错误', detail: (error as any).issues });
    }
    if (isTransientDatabaseError(error) || Number((error as any).statusCode) === 503) {
      return reply.code(503).header('Retry-After', '2').send({ error: '数据库暂时繁忙，请稍后重试', code: 'database_unavailable' });
    }
    if((error as any).code==='57014'||/timeout exceeded when trying to connect|connection timeout/i.test(String((error as any)?.message||'')))
      return reply.code(503).send({error:'查询超时，请使用 next_cursor 连续读取或缩小筛选范围',code:'query_timeout',retry_after:2});
    const raw = Number((error as any).statusCode);
    const status = Number.isInteger(raw) && raw >= 400 && raw < 500 ? raw : 500;
    const messages: Record<number, string> = {
      400: 'bad request',
      401: 'unauthorized',
      403: 'forbidden',
      404: 'not found',
      413: 'payload too large',
      415: 'unsupported media type',
      429: 'too many requests',
      500: 'server error',
    };
    return reply.code(status).send({ error: messages[status] || 'request error' });
  });
  await app.register(libraryRoutes);
  await app.register(statsRoutes);
  await app.register(aiRoutes);
  await app.ready();
  // Notifications are delivered after COMMIT; reads no longer create fake
  // data versions that invalidate the cache on every request.
  let overviewDirty = false;
  await db.subscribeChanges((channel) => {
    if (!workerData.purpose || workerData.purpose === 'library' || workerData.purpose === 'overview') {
      expireCache('library:');
      expireCache('stats:');
    } else invalidateCache();
    if (channel === undefined || channel === 'assetx_quality_rollup_changed') overviewDirty = true;
  });
  if (workerData.purpose === 'overview') {
    await overviewAggregates();
    await prewarmOverview();
    const refresh = async () => {
      if (overviewDirty) {
        overviewDirty = false;
        try {
          if (!(await refreshOverviewSnapshot())) overviewDirty = true;
        } catch {
          overviewDirty = true;
          port.postMessage({ overviewError: true });
        }
      }
      setTimeout(() => void refresh(), 15_000).unref();
    };
    setTimeout(() => void refresh(), 15_000).unref();
  }
  const poolMax=Number(process.env.PG_POOL_MAX||(workerData.purpose==='ai-assets'?5:3));
  const queue=new ReadQueue(Math.max(1,Math.min(4,poolMax-1)));
  port.on('message', (message) => {void queue.run(async()=>{
    try {
      const response = await app.inject({
        method: message.method,
        url: message.url,
        headers: { authorization: message.authorization, 'content-type': 'application/json' },
        ...(message.method === 'POST' ? { payload: message.body } : {}),
      });
      port.postMessage({ id: message.id, statusCode: response.statusCode, body: response.body });
    } catch {
      port.postMessage({ id: message.id, statusCode: 500, body: '{"error":"server error"}' });
    }
  }).catch(()=>port.postMessage({id:message.id,statusCode:503,body:'{"error":"查询队列繁忙，请稍后重试","code":"query_busy","retry_after":2}'}));});
}
