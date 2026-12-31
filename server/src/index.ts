import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify from 'fastify';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import { config } from './config';
import { db } from './db';
import { isTransientDatabaseError } from './lib/databaseErrors';
import { assertNoDevelopmentCredentialsInDatabase } from './auth';
import authRoutes from './routes/auth';
import ingestRoutes from './routes/ingest';
import assetRoutes from './routes/assets';
import statsRoutes from './routes/stats';
import vendorRoutes from './routes/vendors';
import scopeRoutes from './routes/scopes';
import taskRoutes from './routes/tasks';
import tokenRoutes from './routes/tokens';
import libraryRoutes from './routes/library';
import mobileAssetRoutes from './routes/mobileAssets';
import websiteWatchRoutes from './routes/websiteWatch';
import srcRankWatchRoutes from './routes/srcRankWatch';
import userRoutes from './routes/users';
import renewalRoutes from './routes/renewals';
import { backfillLegacyIntelligenceOnce } from './lib/intelligence';
import { initHostSummary } from './lib/hostSummary';
import intelligenceRoutes from './routes/intelligence';
import assetBulkRoutes from './routes/assetsBulk';
import ruleRoutes from './routes/rules';
import { syncBundledHaeRules } from './lib/rules';
import ruleMatchRoutes from './routes/ruleMatches';
import inviteRoutes from './routes/invites';
import aiTokenRoutes from './routes/aiTokens';
import aiUsageRoutes from './routes/aiUsage';
import { initAiCallUsage, installAiCallUsageHooks } from './lib/aiCallUsage';
import aiRoutes from './routes/ai';
import mcpRoutes from './routes/mcp';
import mySrcRoutes from './routes/mySrc';
import feedbackRoutes from './routes/feedback';
import ghostRoutes from './routes/ghost';
import assetQualityRoutes from './routes/assetQuality';
import { initJavascriptQuality, startJavascriptQualityWorker } from './lib/javascriptQualityStore';

export async function buildApp(options: { logger?: boolean } = {}) {
  await initJavascriptQuality();
  await initAiCallUsage();
  await backfillLegacyIntelligenceOnce(); // 只在老库首次升级时真跑；之后靠 user_version 水位跳过
  await syncBundledHaeRules();
  await initHostSummary(); // 老库首次升级时回填 host_summary；之后由触发器 + flushDirty 增量维护
  const app = Fastify({
    logger: options.logger ?? true,
    bodyLimit: config.bodyLimit,
    trustProxy: config.trustProxy,
    pluginTimeout: 120_000,
  });

  const allowedOrigins = new Set(config.corsOrigins);
  installAiCallUsageHooks(app);
  await app.register(cors, {
    origin(origin, callback) {
      if (!origin) {
        callback(null, true);
        return;
      }
      callback(null, allowedOrigins.has(origin.replace(/\/$/, '')));
    },
  });
  await app.register(rateLimit, { global: false });

  app.addContentTypeParser(
    ['text/csv', 'application/csv'],
    { parseAs: 'string' },
    (_request, body, done) => done(null, body),
  );

  app.setErrorHandler((error, req, reply) => {
    const err = error instanceof Error ? error : new Error(String(error));
    if (err.name === 'ZodError') {
      return reply.code(400).send({ error: '参数错误', detail: (err as any).issues });
    }
    if (isTransientDatabaseError(error) || Number((error as any).statusCode) === 503) {
      req.log.warn({ code: (error as any).code }, 'database request will retry');
      return reply.code(503).header('Retry-After', '2').send({ error: '数据库暂时繁忙，请稍后重试', code: 'database_unavailable' });
    }

    const rawStatus = Number((error as { statusCode?: unknown } | null)?.statusCode);
    const statusCode =
      Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus < 500 ? rawStatus : 500;
    if (statusCode === 500) {
      req.log.error({ err }, 'request failed');
      return reply.code(500).send({ error: 'server error' });
    }

    const clientMessages: Record<number, string> = {
      400: 'bad request',
      401: 'unauthorized',
      403: 'forbidden',
      404: 'not found',
      413: 'payload too large',
      415: 'unsupported media type',
      429: 'too many requests',
    };
    return reply.code(statusCode).send({ error: clientMessages[statusCode] || 'request error' });
  });

  app.get('/api/health', async () => ({ ok: true, ts: new Date().toISOString() }));

  await app.register(authRoutes);
  await app.register(mySrcRoutes);
  await app.register(inviteRoutes);
  await app.register(ingestRoutes);
  await app.register(assetRoutes);
  await app.register(statsRoutes);
  await app.register(vendorRoutes);
  await app.register(scopeRoutes);
  await app.register(taskRoutes);
  await app.register(tokenRoutes);
  await app.register(aiTokenRoutes);
  await app.register(aiUsageRoutes);
  await app.register(aiRoutes);
  // MCP 是 AI 只读接口的协议门面：每个工具都在运行时 inject 转发到上面那批 /api/ai/v1/*，
  // 自身不碰任何查询。挨着 aiRoutes 注册只为可读性，顺序本身无影响。
  await app.register(mcpRoutes);
  await app.register(libraryRoutes);
  await app.register(mobileAssetRoutes);
  await app.register(websiteWatchRoutes);
  await app.register(srcRankWatchRoutes);
  await app.register(userRoutes);
  await app.register(renewalRoutes);
  await app.register(intelligenceRoutes);
  await app.register(assetBulkRoutes);
  await app.register(ruleRoutes);
  await app.register(ruleMatchRoutes);
  await app.register(feedbackRoutes);
  await app.register(ghostRoutes);
  await app.register(assetQualityRoutes);

  startJavascriptQualityWorker(app);
  return app;
}

export async function start() {
  await db.connectAsync();
  await assertNoDevelopmentCredentialsInDatabase();
  const app = await buildApp();
  let shuttingDown = false;

  const shutdown = async (signal: NodeJS.Signals) => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'shutting down');
    try {
      await app.close();
      await db.close();
    } catch (error) {
      const closeError = error instanceof Error ? error : new Error(String(error));
      app.log.error({ err: closeError }, 'graceful shutdown failed');
      process.exitCode = 1;
    }
  };

  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);

  try {
    await app.listen({ port: config.port, host: config.host });
    app.log.info(`AssetX server listening on http://${config.host}:${config.port}`);
    if (!config.isProduction && config.usingDevelopmentCredentials) {
      app.log.warn(
        'development credentials are active; set JWT_SECRET, ADMIN_USER, ADMIN_PASS and INGEST_TOKEN for production',
      );
    }
    return app;
  } catch (error) {
    process.off('SIGINT', shutdown);
    process.off('SIGTERM', shutdown);
    const startError = error instanceof Error ? error : new Error(String(error));
    app.log.error({ err: startError }, 'server startup failed');
    await app.close();
    await db.close();
    process.exitCode = 1;
    throw startError;
  }
}

const entryPath = process.argv[1] ? path.resolve(process.argv[1]).toLowerCase() : '';
if (fileURLToPath(import.meta.url).toLowerCase() === entryPath) {
  await start();
}
