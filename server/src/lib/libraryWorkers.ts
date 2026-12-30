import { Worker } from 'node:worker_threads';
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { requireAuth, requireAiToken } from '../auth';
import {AI_RATE_LIMIT} from './aiRateLimit';
import {initRuleCountSnapshots} from './ruleCountSnapshot';

type Result = { statusCode: number; body: string };
type Pending = { resolve: (value: Result) => void; timer: ReturnType<typeof setTimeout> };
const unavailable = (): Result => ({ statusCode: 503, body: '{"error":"查询繁忙，请稍后重试"}' });
const entry = new URL('./databaseWorker.mjs', import.meta.url);
const TIMEOUT_MS = 60_000;
const MAX_PENDING = 16;

export class ReadLane {
  private worker?: Worker;
  private pending = new Map<number, Pending>();
  private nextId = 0;
  private closed = false;
  private retryAt = 0;

  constructor(private purpose = 'library') {}

  warm(): void {
    if (!this.closed) this.start();
  }

  private start(): Worker {
    if (this.worker) return this.worker;
    const worker = new Worker(entry, {
      execArgv: [],
      workerData: { assetxDatabaseWorker: 'library', purpose: this.purpose },
    });
    this.worker = worker;
    worker.on('message', (result: Result & { id: number }) => {
      const job = this.pending.get(result.id);
      if (!job || this.worker !== worker) return;
      clearTimeout(job.timer);
      this.pending.delete(result.id);
      this.retryAt = 0;
      job.resolve(result);
    });
    worker.on('error', async (error) => {
      console.error('Database read worker failed', { message: error.message });
      await this.reset(worker);
    });
    worker.on('exit', async () => {
      void (await this.reset(worker));
    });
    return worker;
  }

  private async reset(worker: Worker): Promise<void> {
    if (this.worker !== worker) return;
    this.worker = undefined;
    this.retryAt = Date.now() + 5000;
    for (const job of this.pending.values()) {
      clearTimeout(job.timer);
      job.resolve(unavailable());
    }
    this.pending.clear();
    await worker.terminate().catch(() => {});
  }

  request(req: FastifyRequest): Promise<Result> {
    if (this.closed || Date.now() < this.retryAt || this.pending.size >= (this.purpose.startsWith('ai')?64:MAX_PENDING)) return Promise.resolve(unavailable());
    const worker = this.start();
    const id = ++this.nextId;
    return new Promise(async (resolve) => {
      const timer = setTimeout(async () => {
        void (await this.reset(worker));
      }, TIMEOUT_MS);
      this.pending.set(id, { resolve, timer });
      try {
        // Forward only the original JWT and the library request. The worker
        // rechecks account state, vendor permissions and protected-match masking.
        worker.postMessage({
          id,
          method: req.method,
          url: req.raw.url || req.url,
          authorization: req.headers.authorization || '',
          body: req.body,
        });
      } catch {
        void (await this.reset(worker));
      }
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.worker) await this.reset(this.worker);
  }
}

export async function libraryProxyRoutes(app: FastifyInstance): Promise<void> {
  await initRuleCountSnapshots();
  // A slow stats/detail request cannot queue in front of the list's first paint.
  const list = new ReadLane();
  const details = new ReadLane();
  let closed = false;
  let maintenance: Worker | undefined;
  let restartTimer: ReturnType<typeof setTimeout> | undefined;
  const startMaintenance = () => {
    if (closed) return;
    const worker = new Worker(entry, {
      execArgv: [],
      workerData: { assetxDatabaseWorker: 'summary' },
    });
    maintenance = worker;
    worker.on('message', (message) => {
      if (message.maintenanceError) app.log.warn('host summary maintenance will retry');
    });
    worker.on('error', () => app.log.error('host summary worker failed; restarting'));
    worker.on('exit', () => {
      if (maintenance === worker) maintenance = undefined;
      if (!closed) restartTimer = setTimeout(startMaintenance, 30_000);
    });
  };
  let statistics: Worker | undefined;
  let statisticsRestart: ReturnType<typeof setTimeout> | undefined;
  const startStatistics = () => {
    if (closed) return;
    const worker = new Worker(entry, {
      execArgv: [],
      workerData: { assetxDatabaseWorker: 'libraryCounts' },
    });
    statistics = worker;
    worker.on('message', (message) => {
      if (message.statisticsError) app.log.warn('host library statistics will retry');
    });
    worker.on('error', () => app.log.error('host library statistics worker failed; restarting'));
    worker.on('exit', () => {
      if (statistics === worker) statistics = undefined;
      if (!closed) statisticsRestart = setTimeout(startStatistics, 30_000);
    });
  };
  let ruleStatistics:Worker|undefined;
  let ruleRestart:ReturnType<typeof setTimeout>|undefined;
  const startRuleStatistics=()=>{
    if(closed)return;
    const worker=new Worker(entry,{execArgv:[],workerData:{assetxDatabaseWorker:'ruleCounts'}});
    ruleStatistics=worker;
    worker.on('message',message=>{if(message.ruleStatisticsError)app.log.warn('rule-count snapshot refresh will retry');});
    worker.on('error',()=>app.log.error('rule-count snapshot worker failed; restarting'));
    worker.on('exit',()=>{
      if(ruleStatistics===worker)ruleStatistics=undefined;
      if(!closed)ruleRestart=setTimeout(startRuleStatistics,30_000);
    });
  };
  app.addHook('onReady', async () => {
    restartTimer = setTimeout(startMaintenance, 5000);
    statisticsRestart = setTimeout(startStatistics, 10_000);
    ruleRestart = setTimeout(startRuleStatistics, 15_000);
  });

  const proxy = (lane: ReadLane) => async (req: FastifyRequest, reply: FastifyReply) => {
    const result = await lane.request(req);
    if (result.statusCode === 503) reply.header('Retry-After', '2');
    return reply.code(result.statusCode).type('application/json; charset=utf-8').send(result.body);
  };
  app.get('/api/asset-library', { preHandler: requireAuth }, proxy(list));
  app.post('/api/asset-library/stats', { preHandler: requireAuth }, proxy(details));
  app.get('/api/asset-library/:host', { preHandler: requireAuth }, proxy(details));
  app.addHook('onClose', async () => {
    closed = true;
    if (restartTimer) clearTimeout(restartTimer);
    if (statisticsRestart) clearTimeout(statisticsRestart);
    if (ruleRestart)clearTimeout(ruleRestart);
    await Promise.all([
      await list.close(),
      await details.close(),
      maintenance?.terminate(),
      statistics?.terminate(),
      ruleStatistics?.terminate(),
    ]);
  });
}

export async function statsProxyRoutes(app: FastifyInstance): Promise<void> {
  const lane = new ReadLane('overview');
  app.get('/api/stats/overview', { preHandler: requireAuth }, async (req, reply) => {
    const result = await lane.request(req);
    if (result.statusCode === 503) reply.header('Retry-After', '2');
    return reply.code(result.statusCode).type('application/json; charset=utf-8').send(result.body);
  });
  app.addHook('onClose', async () => await lane.close());
}

export async function aiProxyRoutes(app: FastifyInstance): Promise<void> {
  const lanes = new Map(['assets','paths','javascript','changes','views','metadata'].map(key => [key,new ReadLane(key==='assets'?'ai-assets':'ai')]));
  const laneFor = (path: string) => lanes.get(path.includes('/paths') ? 'paths' : path.includes('/javascript') ? 'javascript' : path.includes('/changes') ? 'changes' : path.includes('/library') || path.includes('/relations') || path.includes('/rule-matches') || path.includes('/facts') ? 'views' : path.includes('/assets') || path.includes('/mobile-assets') ? 'assets' : 'metadata')!;
  // Register the same public paths and rate limit as the existing AI routes.
  // Their original handlers in the worker enforce the token's per-endpoint scopes.
  const paths = [
    '/api/ai/v1/me',
    '/api/ai/v1/overview',
    '/api/ai/v1/assets',
    '/api/ai/v1/assets/:id',
    '/api/ai/v1/vendors',
    '/api/ai/v1/scopes',
    '/api/ai/v1/tasks',
    '/api/ai/v1/paths',
    '/api/ai/v1/javascript',
    '/api/ai/v1/changes',
    '/api/ai/v1/mobile-assets',
    '/api/ai/v1/library',
    '/api/ai/v1/library/stats',
    '/api/ai/v1/library/:host',
    '/api/ai/v1/rule-matches',
    '/api/ai/v1/relations',
    '/api/ai/v1/facts',
  ];
  for (const path of paths)
    app.get(
      path,
      {
        preHandler: requireAiToken,
        config: { rateLimit: AI_RATE_LIMIT },
      },
      async (req, reply) => {
        const result = await laneFor(path).request(req);
        if (result.statusCode === 503) reply.header('Retry-After', '2');
        return reply
          .code(result.statusCode)
          .type('application/json; charset=utf-8')
          .send(result.body);
      },
    );
  app.addHook('onClose', async () => await Promise.all([...lanes.values()].map(lane => lane.close())));
}
