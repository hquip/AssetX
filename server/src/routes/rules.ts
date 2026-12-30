import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { SQLInputValue } from 'node:sqlite';
import { z } from 'zod';
import { requireAdmin, requireAuth } from '../auth';
import { db } from '../db';
import { withTransaction, writeAudit } from '../lib/audit';
import {
  deriveHaeRuleKey,
  exportHaeRules,
  getHaeRuleById,
  getHaeRuleManifest,
  importHaeRules,
  syncBundledHaeRules,
} from '../lib/rules';

const Identity = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .refine((value) => !/[\u0000-\u001f\u007f]/.test(value), '包含控制字符');
const RuleString = (max: number) =>
  z
    .string()
    .max(max)
    .refine((value) => !value.includes('\0'), '包含 NUL');
const BooleanQuery = z
  .enum(['true', 'false', '1', '0'])
  .transform((value) => (value === 'true' || value === '1' ? 1 : 0));
const ValidatorObject = z
  .object({
    command: RuleString(4096),
    timeout: z.number().int().min(0).max(600_000).optional(),
    bulk: z.number().int().min(0).max(100_000).optional(),
  })
  .strict();
const ValidatorInput = z.union([RuleString(4096), ValidatorObject, z.null()]);

const RuleListQuery = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    size: z.coerce.number().int().min(1).max(100).default(20),
    q: z.string().trim().max(256).optional(),
    group: z.string().trim().min(1).max(128).optional(),
    source: z.string().trim().min(1).max(128).optional(),
    set_id: z.coerce.number().int().positive().optional(),
    loaded: BooleanQuery.optional(),
    sensitive: BooleanQuery.optional(),
    modified: BooleanQuery.optional(),
  })
  .strict();

const ExportQuery = z
  .object({
    format: z.enum(['yaml', 'json']).default('yaml'),
    set_id: z.coerce.number().int().positive().optional(),
  })
  .strict();

const ImportBody = z
  .object({
    content: z
      .string()
      .min(1)
      .max(1024 * 1024),
    format: z.enum(['yaml', 'json', 'auto']).default('auto'),
    name: Identity.default('Imported HaE Rules'),
    source: z.string().trim().min(1).max(128).default('manual'),
    version: z.string().trim().max(256).default(''),
    source_url: z.union([z.string().trim().url().max(2048), z.literal('')]).default(''),
    license: z.string().trim().max(128).default(''),
    replace: z.boolean().default(false),
  })
  .strict();

const BaseRuleFields = {
  set_id: z.number().int().positive().optional(),
  group_name: Identity,
  name: Identity,
  loaded: z.boolean().default(false),
  f_regex: RuleString(65_536).default(''),
  s_regex: RuleString(65_536).default(''),
  format: RuleString(2048).default('{0}'),
  color: RuleString(64).default('gray'),
  scope: RuleString(128).default('any'),
  engine: z.enum(['dfa', 'nfa']).default('nfa'),
  sensitive: z.boolean().default(false),
  validator: ValidatorInput.optional(),
  validator_timeout: z.number().int().min(0).max(600_000).optional(),
  validator_bulk: z.number().int().min(0).max(100_000).optional(),
};
const CreateRuleBody = z.object(BaseRuleFields).strict();
const PatchRuleBody = z
  .object({
    set_id: BaseRuleFields.set_id,
    group_name: BaseRuleFields.group_name.optional(),
    name: BaseRuleFields.name.optional(),
    loaded: z.boolean().optional(),
    f_regex: RuleString(65_536).optional(),
    s_regex: RuleString(65_536).optional(),
    format: RuleString(2048).optional(),
    color: RuleString(64).optional(),
    scope: RuleString(128).optional(),
    engine: z.enum(['dfa', 'nfa']).optional(),
    sensitive: z.boolean().optional(),
    validator: ValidatorInput.optional(),
    validator_timeout: BaseRuleFields.validator_timeout,
    validator_bulk: BaseRuleFields.validator_bulk,
  })
  .strict()
  .refine((body) => Object.keys(body).length > 0, '至少提供一个修改字段');
const IdParams = z.object({ id: z.coerce.number().int().positive() }).strict();

interface ValidatorFields {
  validator: string;
  validator_timeout: number;
  validator_bulk: number;
}

interface RuleState extends ValidatorFields {
  set_id: number;
  group_name: string;
  name: string;
  loaded: boolean;
  f_regex: string;
  s_regex: string;
  format: string;
  color: string;
  scope: string;
  engine: 'dfa' | 'nfa';
  sensitive: boolean;
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

async function ensureCustomRuleSet(): Promise<number> {
  const current = (await db
    .prepare("SELECT id FROM hae_rule_sets WHERE name='Custom Rules' AND source='assetx'")
    .get()) as { id: number } | undefined;
  if (current) return current.id;
  return Number(
    (
      await db
        .prepare(
          `INSERT INTO hae_rule_sets(
    name,source,version,source_url,license,checksum,imported_at
  ) VALUES('Custom Rules','assetx','','','','',?)`,
        )
        .run(new Date().toISOString())
    ).lastInsertRowid,
  );
}

async function hasRuleSet(id: number): Promise<boolean> {
  return Boolean(await db.prepare('SELECT id FROM hae_rule_sets WHERE id=?').get(id));
}

function validatorFields(
  value: z.infer<typeof ValidatorInput> | undefined,
  timeout: number | undefined,
  bulk: number | undefined,
  current: ValidatorFields = { validator: '', validator_timeout: 0, validator_bulk: 0 },
): ValidatorFields {
  if (value === null) return { validator: '', validator_timeout: 0, validator_bulk: 0 };
  if (typeof value === 'object') {
    const validator = value.command;
    return validator
      ? {
          validator,
          validator_timeout: value.timeout ?? 0,
          validator_bulk: value.bulk ?? 0,
        }
      : { validator: '', validator_timeout: 0, validator_bulk: 0 };
  }
  const validator = typeof value === 'string' ? value : current.validator;
  return validator
    ? {
        validator,
        validator_timeout: timeout ?? current.validator_timeout,
        validator_bulk: bulk ?? current.validator_bulk,
      }
    : { validator: '', validator_timeout: 0, validator_bulk: 0 };
}

function isRuleConflict(error: unknown): boolean {
  return (
    error instanceof Error &&
    /UNIQUE constraint failed|idx_hae_rules_group_name/i.test(error.message)
  );
}

export default async function ruleRoutes(app: FastifyInstance) {
  app.get('/api/rules', { preHandler: requireAuth }, async (req) => {
    const query = RuleListQuery.parse(req.query || {});
    const where: string[] = [];
    const params: SQLInputValue[] = [];
    if (query.q) {
      const search = `%${escapeLike(query.q)}%`;
      where.push(`(r.name LIKE ? ESCAPE '\\' OR r.group_name LIKE ? ESCAPE '\\'
        OR r.f_regex LIKE ? ESCAPE '\\' OR r.s_regex LIKE ? ESCAPE '\\')`);
      params.push(search, search, search, search);
    }
    if (query.group) {
      where.push('r.group_name=? COLLATE NOCASE');
      params.push(query.group);
    }
    if (query.source) {
      where.push('s.source=? COLLATE NOCASE');
      params.push(query.source);
    }
    if (query.set_id !== undefined) {
      where.push('r.set_id=?');
      params.push(query.set_id);
    }
    for (const flag of ['loaded', 'sensitive', 'modified'] as const) {
      if (query[flag] !== undefined) {
        where.push(`r.${flag}=?`);
        params.push(query[flag]);
      }
    }
    const clause = where.length ? ` WHERE ${where.join(' AND ')}` : '';
    const total = Number(
      (
        (await db
          .prepare(
            `SELECT COUNT(*) AS count FROM hae_rules r
      JOIN hae_rule_sets s ON s.id=r.set_id${clause}`,
          )
          .get(...params)) as { count: number }
      ).count,
    );
    const offset = (query.page - 1) * query.size;
    const rows = (await db
      .prepare(
        `SELECT r.id,r.rule_key,r.set_id,s.name AS set_name,
      s.source AS set_source,r.group_name,r.name,r.loaded,r.f_regex,r.s_regex,r.format,
      r.color,r.scope,r.engine,r.sensitive,r.validator,r.validator_timeout,r.validator_bulk,
      r.modified,r.created_at,r.updated_at FROM hae_rules r
      JOIN hae_rule_sets s ON s.id=r.set_id${clause}
      ORDER BY r.group_name COLLATE NOCASE,r.id LIMIT ? OFFSET ?`,
      )
      .all(...params, query.size, offset)) as unknown as Array<Record<string, unknown>>;
    return {
      items: rows.map((row) => ({
        ...row,
        loaded: Boolean(row.loaded),
        sensitive: Boolean(row.sensitive),
        modified: Boolean(row.modified),
      })),
      total,
      page: query.page,
      size: query.size,
    };
  });

  app.get('/api/rules/groups', { preHandler: requireAuth }, async () => {
    const groups = await db
      .prepare(
        `SELECT group_name AS name,COUNT(*) AS count,
      SUM(CASE WHEN loaded=1 THEN 1 ELSE 0 END) AS loaded_count,
      SUM(CASE WHEN sensitive=1 THEN 1 ELSE 0 END) AS sensitive_count
      FROM hae_rules GROUP BY group_name ORDER BY MIN(id)`,
      )
      .all();
    return { groups };
  });

  app.get(
    '/api/rules/manifest',
    { preHandler: requireAuth },
    async () => await getHaeRuleManifest(),
  );

  app.get('/api/rules/export', { preHandler: requireAuth }, async (req, reply) => {
    const query = ExportQuery.parse(req.query || {});
    if (query.set_id !== undefined && !(await hasRuleSet(query.set_id))) {
      return reply.code(404).send({ error: '规则集不存在' });
    }
    const result = await exportHaeRules(query.format, query.set_id);
    return reply
      .header('content-type', result.contentType)
      .header('content-disposition', `attachment; filename="${result.filename}"`)
      .send(result.content);
  });

  app.get('/api/rules/:id', { preHandler: requireAuth }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const rule = await getHaeRuleById(id);
    if (!rule) return reply.code(404).send({ error: '规则不存在' });
    return { rule };
  });

  app.post('/api/rules/sync', { preHandler: requireAdmin }, async (req) => {
    const result = await syncBundledHaeRules();
    await writeAudit(req, 'hae.rules.sync', 'hae_rule_set', Number(result.set.id), {
      source: result.set.source,
      version: result.set.version,
      inserted: result.inserted,
      updated: result.updated,
      skipped_modified: result.skipped_modified,
      deleted: result.deleted,
    });
    return result;
  });

  app.post('/api/rules/import', { preHandler: requireAdmin }, async (req, reply) => {
    const body = ImportBody.parse(req.body || {});
    const result = await importHaeRules(
      body.content,
      {
        name: body.name,
        source: body.source,
        version: body.version,
        source_url: body.source_url,
        license: body.license,
      },
      { format: body.format, replace: body.replace },
    );
    await writeAudit(
      req,
      'hae.rules.import',
      'hae_rule_set',
      Number(result.set.id),
      {
        name: body.name,
        source: body.source,
        version: body.version,
        inserted: result.inserted,
        updated: result.updated,
        deleted: result.deleted,
        total: result.total,
      },
      201,
    );
    return reply.code(201).send(result);
  });

  app.post('/api/rules', { preHandler: requireAdmin }, async (req, reply) => {
    const body = CreateRuleBody.parse(req.body || {});
    let setId = body.set_id || 0;
    if (setId && !(await hasRuleSet(setId))) return reply.code(404).send({ error: '规则集不存在' });
    const validator = validatorFields(body.validator, body.validator_timeout, body.validator_bulk);
    let id = 0;
    try {
      await withTransaction(async () => {
        if (!setId) setId = await ensureCustomRuleSet();
        id = Number(
          (
            await db
              .prepare(
                `INSERT INTO hae_rules(
          rule_key,set_id,group_name,name,loaded,f_regex,s_regex,format,color,scope,engine,
          sensitive,validator,validator_timeout,validator_bulk,modified,updated_at
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
              )
              .run(
                deriveHaeRuleKey(body.group_name, body.name),
                setId,
                body.group_name,
                body.name,
                body.loaded ? 1 : 0,
                body.f_regex,
                body.s_regex,
                body.format,
                body.color,
                body.scope,
                body.engine,
                body.sensitive ? 1 : 0,
                validator.validator,
                validator.validator_timeout,
                validator.validator_bulk,
                1,
                new Date().toISOString(),
              )
          ).lastInsertRowid,
        );
        await writeAudit(
          req,
          'hae.rule.create',
          'hae_rule',
          id,
          {
            rule_key: deriveHaeRuleKey(body.group_name, body.name),
            group_name: body.group_name,
            name: body.name,
            set_id: setId,
          },
          201,
        );
      });
    } catch (error) {
      if (isRuleConflict(error)) return reply.code(409).send({ error: '同名规则已存在' });
      throw error;
    }
    return reply.code(201).send({ rule: await getHaeRuleById(id) });
  });

  app.patch('/api/rules/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const body = PatchRuleBody.parse(req.body || {});
    const current = await getHaeRuleById(id);
    if (!current) return reply.code(404).send({ error: '规则不存在' });
    const setId = body.set_id ?? current.set_id;
    if (!(await hasRuleSet(setId))) return reply.code(404).send({ error: '规则集不存在' });
    const validator = validatorFields(
      body.validator,
      body.validator_timeout,
      body.validator_bulk,
      current,
    );
    const next: RuleState = {
      set_id: setId,
      group_name: body.group_name ?? current.group_name,
      name: body.name ?? current.name,
      loaded: body.loaded ?? current.loaded,
      f_regex: body.f_regex ?? current.f_regex,
      s_regex: body.s_regex ?? current.s_regex,
      format: body.format ?? current.format,
      color: body.color ?? current.color,
      scope: body.scope ?? current.scope,
      engine: body.engine ?? current.engine,
      sensitive: body.sensitive ?? current.sensitive,
      ...validator,
    };
    const nextKey = deriveHaeRuleKey(next.group_name, next.name);
    try {
      await withTransaction(async () => {
        await db
          .prepare(
            `UPDATE hae_rules SET rule_key=?,set_id=?,group_name=?,name=?,loaded=?,
          f_regex=?,s_regex=?,format=?,color=?,scope=?,engine=?,sensitive=?,validator=?,
          validator_timeout=?,validator_bulk=?,modified=1,updated_at=? WHERE id=?`,
          )
          .run(
            nextKey,
            next.set_id,
            next.group_name,
            next.name,
            next.loaded ? 1 : 0,
            next.f_regex,
            next.s_regex,
            next.format,
            next.color,
            next.scope,
            next.engine,
            next.sensitive ? 1 : 0,
            next.validator,
            next.validator_timeout,
            next.validator_bulk,
            new Date().toISOString(),
            id,
          );
        await writeAudit(req, 'hae.rule.update', 'hae_rule', id, {
          rule_key: nextKey,
          before: { group_name: current.group_name, name: current.name, set_id: current.set_id },
          changes: Object.fromEntries(Object.entries(body).filter(([key]) => key !== 'validator')),
          validator_changed:
            body.validator !== undefined ||
            body.validator_timeout !== undefined ||
            body.validator_bulk !== undefined,
        });
      });
    } catch (error) {
      if (isRuleConflict(error)) return reply.code(409).send({ error: '同名规则已存在' });
      throw error;
    }
    return { rule: await getHaeRuleById(id) };
  });

  app.delete('/api/rules/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = IdParams.parse(req.params);
    const current = await getHaeRuleById(id);
    if (!current) return reply.code(404).send({ error: '规则不存在' });
    await withTransaction(async () => {
      await db.prepare('DELETE FROM hae_rules WHERE id=?').run(id);
      await writeAudit(req, 'hae.rule.delete', 'hae_rule', id, {
        rule_key: current.rule_key,
        group_name: current.group_name,
        name: current.name,
        set_id: current.set_id,
      });
    });
    return { ok: true };
  });
}
