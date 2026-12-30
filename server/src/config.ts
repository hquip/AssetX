import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const DEVELOPMENT_DEFAULTS = Object.freeze({
  jwtSecret: 'assetx-dev-secret-change-me',
  adminUser: 'admintop',
  adminPassword: 'Hadmin521521',
  ingestToken: 'assetx-default-ingest-token',
});

const DEV_JWT_SECRET = DEVELOPMENT_DEFAULTS.jwtSecret;
const DEV_ADMIN_USER = DEVELOPMENT_DEFAULTS.adminUser;
const DEV_ADMIN_PASSWORD = DEVELOPMENT_DEFAULTS.adminPassword;
const DEV_INGEST_TOKEN = DEVELOPMENT_DEFAULTS.ingestToken;

function looksLikePlaceholder(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return (
    normalized.startsWith('replace-') ||
    normalized.startsWith('replace_with_') ||
    normalized.startsWith('change-me') ||
    normalized.startsWith('change_me') ||
    normalized.startsWith('your-') ||
    normalized.startsWith('your_')
  );
}

function integerEnv(name: string, fallback: number, min: number, max: number): number {
  const raw = process.env[name];
  const value = raw === undefined ? fallback : Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function csvEnv(value: string | undefined): string[] {
  return (value || '')
    .split(',')
    .map((item) => item.trim().replace(/\/$/, ''))
    .filter(Boolean);
}

const isProduction = process.env.NODE_ENV === 'production';
const jwtSecret = process.env.JWT_SECRET || DEV_JWT_SECRET;
const adminUser = (process.env.ADMIN_USER || DEV_ADMIN_USER).trim();
const adminPassword = process.env.ADMIN_PASS || DEV_ADMIN_PASSWORD;
const defaultIngestToken = process.env.INGEST_TOKEN || DEV_INGEST_TOKEN;
const adminPlan = process.env.ADMIN_PLAN || 'trial';
if (!['trial', 'member'].includes(adminPlan)) {
  throw new Error('ADMIN_PLAN must be trial or member');
}
const adminExpireRaw = process.env.ADMIN_EXPIRE_AT?.trim();
let adminExpireAt: string | null = null;
if (adminExpireRaw && adminExpireRaw.toLowerCase() !== 'never') {
  const expireDate = new Date(adminExpireRaw);
  if (Number.isNaN(expireDate.getTime()))
    throw new Error('ADMIN_EXPIRE_AT must be an ISO date or never');
  adminExpireAt = expireDate.toISOString();
}

if (isProduction) {
  const errors: string[] = [];
  if (
    !process.env.JWT_SECRET ||
    jwtSecret === DEV_JWT_SECRET ||
    jwtSecret.length < 32 ||
    looksLikePlaceholder(jwtSecret)
  ) {
    errors.push(
      'JWT_SECRET must be explicitly set to a non-placeholder value of at least 32 characters',
    );
  }
  if (!process.env.ADMIN_USER || adminUser === DEV_ADMIN_USER || looksLikePlaceholder(adminUser)) {
    errors.push(
      'ADMIN_USER must be explicitly set and must not use a default or placeholder value',
    );
  }
  if (
    !process.env.ADMIN_PASS ||
    adminPassword === DEV_ADMIN_PASSWORD ||
    adminPassword.length < 12 ||
    looksLikePlaceholder(adminPassword)
  ) {
    errors.push(
      'ADMIN_PASS must be explicitly set to a non-default, non-placeholder value of at least 12 characters',
    );
  }
  if (
    !process.env.INGEST_TOKEN ||
    defaultIngestToken === DEV_INGEST_TOKEN ||
    defaultIngestToken.length < 24 ||
    looksLikePlaceholder(defaultIngestToken)
  ) {
    errors.push(
      'INGEST_TOKEN must be explicitly set to a non-default, non-placeholder value of at least 24 characters',
    );
  }
  if (errors.length) {
    throw new Error(`Invalid production configuration:\n- ${errors.join('\n- ')}`);
  }
}

export const config = {
  isProduction,
  port: integerEnv('PORT', 3000, 1, 65535),
  host: process.env.HOST || '127.0.0.1',
  trustProxy: process.env.TRUST_PROXY === 'true',
  jwtSecret,
  jwtExpires: process.env.JWT_EXPIRES || '7d',
  dbPath: process.env.DB_PATH || path.join(__dirname, '..', 'data', 'app.db'),
  // PostgreSQL is enabled only by the async database adapter during cutover;
  // the current production driver remains SQLite until the route migration is complete.
  databaseUrl: process.env.DATABASE_URL || '',
  bodyLimit: integerEnv('BODY_LIMIT_BYTES', 16 * 1024 * 1024, 64 * 1024, 64 * 1024 * 1024),
  ingestMaxAssets: integerEnv('INGEST_MAX_ASSETS', 5000, 1, 20000),
  loginRateLimitMax: integerEnv('LOGIN_RATE_LIMIT_MAX', 5, 1, 1000),
  loginRateLimitWindow: process.env.LOGIN_RATE_LIMIT_WINDOW || '1 minute',
  corsOrigins: csvEnv(
    process.env.CORS_ORIGINS ?? (isProduction ? '' : 'http://localhost:5173,http://127.0.0.1:5173'),
  ),
  defaultIngestToken,
  usingDevelopmentCredentials:
    jwtSecret === DEV_JWT_SECRET ||
    adminUser === DEV_ADMIN_USER ||
    adminPassword === DEV_ADMIN_PASSWORD ||
    defaultIngestToken === DEV_INGEST_TOKEN,
  admin: {
    username: adminUser,
    password: adminPassword,
    plan: adminPlan,
    expireAt: adminExpireAt,
    updateMembership:
      process.env.ADMIN_PLAN !== undefined || process.env.ADMIN_EXPIRE_AT !== undefined,
  },
};
