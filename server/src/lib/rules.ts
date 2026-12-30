import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseDocument, stringify, visit } from 'yaml';
import { z } from 'zod';
import { db } from '../db';
import { withTransaction } from './audit';
import { CLOUD_CREDENTIAL_REGEX } from './cloudCredentials';

export const HAE_IMPORT_LIMITS = Object.freeze({
  documentBytes: 1024 * 1024,
  groups: 256,
  rulesPerGroup: 500,
  rules: 2000,
  regexLength: 65_536,
  validatorLength: 4096,
});

export const BUNDLED_HAE_MANIFEST = Object.freeze({
  name: 'HaE Official Rules',
  source: 'overspace-labs/HaE',
  version: 'HaENet@3ac13daa4812be3cebd63b1a5d79f8422750e15e',
  source_url: 'https://github.com/overspace-labs/HaE',
  license: 'Apache-2.0',
  license_url: 'https://github.com/overspace-labs/HaE/blob/main/LICENSE',
  rule_count: 39,
  execution_enabled: false,
});

const bundledRulesPath = fileURLToPath(new URL('../../resources/hae/Rules.yml', import.meta.url));

const Identity = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .refine((value) => !/[\u0000-\u001f\u007f]/.test(value), 'contains control characters');
const RuleText = (max: number) =>
  z
    .string()
    .max(max)
    .refine((value) => !value.includes('\0'), 'contains NUL');
const ValidatorSchema = z
  .object({
    command: RuleText(HAE_IMPORT_LIMITS.validatorLength).default(''),
    timeout: z.number().int().min(0).max(600_000).optional(),
    bulk: z.number().int().min(0).max(100_000).optional(),
  })
  .strict();

export const HaeRuleDefinitionSchema = z
  .object({
    name: Identity,
    loaded: z.boolean().default(false),
    f_regex: RuleText(HAE_IMPORT_LIMITS.regexLength).default(''),
    s_regex: RuleText(HAE_IMPORT_LIMITS.regexLength).default(''),
    format: RuleText(2048).default('{0}'),
    color: RuleText(64).default('gray'),
    scope: RuleText(128).default('any'),
    engine: z.enum(['dfa', 'nfa']).default('nfa'),
    sensitive: z.boolean().default(false),
    validator: ValidatorSchema.optional(),
  })
  .strict();

const HaeGroupSchema = z
  .object({
    group: Identity,
    rule: z.array(HaeRuleDefinitionSchema).max(HAE_IMPORT_LIMITS.rulesPerGroup),
  })
  .strict();

const HaeDocumentSchema = z
  .object({
    rules: z.array(HaeGroupSchema).min(1).max(HAE_IMPORT_LIMITS.groups),
  })
  .strict()
  .superRefine((document, context) => {
    let count = 0;
    const groups = new Set<string>();
    const keys = new Set<string>();
    for (let groupIndex = 0; groupIndex < document.rules.length; groupIndex += 1) {
      const group = document.rules[groupIndex];
      count += group.rule.length;
      const normalizedGroup = normalizeIdentity(group.group);
      if (groups.has(normalizedGroup)) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['rules', groupIndex, 'group'],
          message: 'duplicate group',
        });
      }
      groups.add(normalizedGroup);
      for (let ruleIndex = 0; ruleIndex < group.rule.length; ruleIndex += 1) {
        const key = deriveHaeRuleKey(group.group, group.rule[ruleIndex].name);
        if (keys.has(key)) {
          context.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['rules', groupIndex, 'rule', ruleIndex, 'name'],
            message: 'duplicate rule identity',
          });
        }
        keys.add(key);
      }
    }
    if (count > HAE_IMPORT_LIMITS.rules) {
      context.addIssue({
        code: z.ZodIssueCode.too_big,
        maximum: HAE_IMPORT_LIMITS.rules,
        inclusive: true,
        type: 'array',
        path: ['rules'],
        message: `no more than ${HAE_IMPORT_LIMITS.rules} rules are allowed`,
      });
    }
  });

const RuleSetMetadataSchema = z
  .object({
    name: Identity,
    source: z.string().trim().min(1).max(128),
    version: z.string().trim().max(256).default(''),
    source_url: z.union([z.string().trim().url().max(2048), z.literal('')]).default(''),
    license: z.string().trim().max(128).default(''),
  })
  .strict();

export type HaeRuleDefinition = z.infer<typeof HaeRuleDefinitionSchema>;
export type HaeRuleDocument = z.infer<typeof HaeDocumentSchema>;
export type HaeRuleFormat = 'yaml' | 'json';

export interface HaeRuleRecord {
  id: number;
  rule_key: string;
  set_id: number;
  set_name: string;
  set_source: string;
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
  validator: string;
  validator_timeout: number;
  validator_bulk: number;
  modified: boolean;
  created_at: string;
  updated_at: string;
}

interface StoredRuleRow extends Omit<HaeRuleRecord, 'loaded' | 'sensitive' | 'modified'> {
  loaded: number;
  sensitive: number;
  modified: number;
}

interface FlatRule {
  rule_key: string;
  group_name: string;
  name: string;
  loaded: number;
  f_regex: string;
  s_regex: string;
  format: string;
  color: string;
  scope: 'dfa' | 'nfa' | string;
  engine: 'dfa' | 'nfa';
  sensitive: number;
  validator: string;
  validator_timeout: number;
  validator_bulk: number;
}

interface RuleSetMetadata {
  name: string;
  source: string;
  version: string;
  source_url: string;
  license: string;
}

export interface RuleImportResult {
  set: Record<string, unknown>;
  inserted: number;
  updated: number;
  unchanged: number;
  skipped_modified: number;
  deleted: number;
  total: number;
}

export class HaeRuleImportError extends Error {
  readonly statusCode = 400;

  constructor(
    message: string,
    readonly issues?: unknown,
  ) {
    super(message);
    this.name = 'HaeRuleImportError';
  }
}

function normalizeIdentity(value: string): string {
  return value.normalize('NFKC').trim().toLowerCase();
}

export function deriveHaeRuleKey(groupName: string, name: string): string {
  const identity = `${normalizeIdentity(groupName)}\0${normalizeIdentity(name)}`;
  return `hae_${crypto.createHash('sha256').update(identity).digest('hex').slice(0, 32)}`;
}

function checksum(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function ruleCount(document: HaeRuleDocument): number {
  return document.rules.reduce((total, group) => total + group.rule.length, 0);
}

function parseYaml(content: string): unknown {
  const document = parseDocument(content, {
    schema: 'core',
    strict: true,
    uniqueKeys: true,
  });
  if (document.errors.length) {
    throw new HaeRuleImportError(
      'invalid HaE YAML',
      document.errors.map((error) => error.message),
    );
  }
  if (document.warnings.length) {
    throw new HaeRuleImportError(
      'unsafe HaE YAML',
      document.warnings.map((warning) => warning.message),
    );
  }
  try {
    visit(document, {
      Alias() {
        throw new HaeRuleImportError('YAML aliases are not allowed');
      },
      Node(_key, node) {
        if (node && 'tag' in node && node.tag) {
          throw new HaeRuleImportError('explicit YAML tags are not allowed');
        }
      },
    });
    return document.toJS({ maxAliasCount: 0 });
  } catch (error) {
    if (error instanceof HaeRuleImportError) throw error;
    throw new HaeRuleImportError('invalid HaE YAML');
  }
}

export function parseHaeRules(content: string, format?: HaeRuleFormat | 'auto'): HaeRuleDocument {
  if (typeof content !== 'string' || !content.trim()) {
    throw new HaeRuleImportError('HaE rule document is empty');
  }
  if (Buffer.byteLength(content, 'utf8') > HAE_IMPORT_LIMITS.documentBytes) {
    throw new HaeRuleImportError('HaE rule document is too large');
  }

  const resolvedFormat =
    format && format !== 'auto' ? format : content.trimStart().startsWith('{') ? 'json' : 'yaml';
  let raw: unknown;
  try {
    raw = resolvedFormat === 'json' ? JSON.parse(content) : parseYaml(content);
  } catch (error) {
    if (error instanceof HaeRuleImportError) throw error;
    throw new HaeRuleImportError(`invalid HaE ${resolvedFormat.toUpperCase()}`);
  }

  const parsed = HaeDocumentSchema.safeParse(raw);
  if (!parsed.success) {
    throw new HaeRuleImportError('invalid HaE rule fields', parsed.error.issues);
  }
  if (ruleCount(parsed.data) === 0) {
    throw new HaeRuleImportError('HaE rule document contains no rules');
  }
  return parsed.data;
}

function flattenDocument(document: HaeRuleDocument): FlatRule[] {
  return document.rules.flatMap((group) =>
    group.rule.map((rule) => {
      const validator = rule.validator?.command || '';
      return {
        rule_key: deriveHaeRuleKey(group.group, rule.name),
        group_name: group.group,
        name: rule.name,
        loaded: rule.loaded ? 1 : 0,
        f_regex: rule.f_regex,
        s_regex: rule.s_regex,
        format: rule.format,
        color: rule.color,
        scope: rule.scope,
        engine: rule.engine,
        sensitive: rule.sensitive ? 1 : 0,
        validator,
        validator_timeout: validator ? rule.validator?.timeout || 0 : 0,
        validator_bulk: validator ? rule.validator?.bulk || 0 : 0,
      };
    }),
  );
}

function publicRule(row: StoredRuleRow): HaeRuleRecord {
  return {
    ...row,
    loaded: Boolean(row.loaded),
    sensitive: Boolean(row.sensitive),
    modified: Boolean(row.modified),
  };
}

const ruleSelect = `SELECT r.id,r.rule_key,r.set_id,s.name AS set_name,s.source AS set_source,
  r.group_name,r.name,r.loaded,r.f_regex,r.s_regex,r.format,r.color,r.scope,r.engine,
  r.sensitive,r.validator,r.validator_timeout,r.validator_bulk,r.modified,r.created_at,r.updated_at
  FROM hae_rules r JOIN hae_rule_sets s ON s.id=r.set_id`;

export async function getHaeRuleByKey(ruleKey: string): Promise<HaeRuleRecord | undefined> {
  if (typeof ruleKey !== 'string' || ruleKey.length > 128) return undefined;
  const row = (await db.prepare(`${ruleSelect} WHERE r.rule_key=?`).get(ruleKey)) as
    | StoredRuleRow
    | undefined;
  return row ? publicRule(row) : undefined;
}

export async function getHaeRuleById(id: number): Promise<HaeRuleRecord | undefined> {
  if (!Number.isInteger(id) || id < 1) return undefined;
  const row = (await db.prepare(`${ruleSelect} WHERE r.id=?`).get(id)) as StoredRuleRow | undefined;
  return row ? publicRule(row) : undefined;
}

async function getRuleSet(id: number): Promise<Record<string, unknown>> {
  const row = (await db
    .prepare(
      `SELECT s.id,s.name,s.source,s.version,s.source_url,s.license,
    s.checksum,s.imported_at,COUNT(r.id) AS rule_count,
    COALESCE(SUM(CASE WHEN r.modified=1 THEN 1 ELSE 0 END),0) AS modified_count
    FROM hae_rule_sets s LEFT JOIN hae_rules r ON r.set_id=s.id
    WHERE s.id=? GROUP BY s.id`,
    )
    .get(id)) as Record<string, unknown> | undefined;
  if (!row) throw new Error('HaE rule set not found');
  return row;
}

async function upsertRuleSet(
  metadata: RuleSetMetadata,
  digest: string,
  touchUnchanged: boolean,
): Promise<number> {
  const current = (await db
    .prepare(
      `SELECT id,name,source,version,source_url,license,checksum
    FROM hae_rule_sets WHERE name=? AND source=?`,
    )
    .get(metadata.name, metadata.source)) as
    | (RuleSetMetadata & { id: number; checksum: string })
    | undefined;
  const now = new Date().toISOString();
  if (!current) {
    return Number(
      (
        await db
          .prepare(
            `INSERT INTO hae_rule_sets(
      name,source,version,source_url,license,checksum,imported_at
    ) VALUES(?,?,?,?,?,?,?)`,
          )
          .run(
            metadata.name,
            metadata.source,
            metadata.version,
            metadata.source_url,
            metadata.license,
            digest,
            now,
          )
      ).lastInsertRowid,
    );
  }
  const changed =
    current.version !== metadata.version ||
    current.source_url !== metadata.source_url ||
    current.license !== metadata.license ||
    current.checksum !== digest;
  if (changed || touchUnchanged) {
    await db
      .prepare(
        `UPDATE hae_rule_sets SET version=?,source_url=?,license=?,checksum=?,imported_at=?
      WHERE id=?`,
      )
      .run(metadata.version, metadata.source_url, metadata.license, digest, now, current.id);
  }
  return current.id;
}

function sameStoredRule(row: Record<string, unknown>, rule: FlatRule, setId: number): boolean {
  return (
    Number(row.set_id) === setId &&
    row.group_name === rule.group_name &&
    row.name === rule.name &&
    Number(row.loaded) === rule.loaded &&
    row.f_regex === rule.f_regex &&
    row.s_regex === rule.s_regex &&
    row.format === rule.format &&
    row.color === rule.color &&
    row.scope === rule.scope &&
    row.engine === rule.engine &&
    Number(row.sensitive) === rule.sensitive &&
    row.validator === rule.validator &&
    Number(row.validator_timeout) === rule.validator_timeout &&
    Number(row.validator_bulk) === rule.validator_bulk
  );
}

async function insertRule(setId: number, rule: FlatRule, modified: number): Promise<void> {
  await db
    .prepare(
      `INSERT INTO hae_rules(
    rule_key,set_id,group_name,name,loaded,f_regex,s_regex,format,color,scope,engine,
    sensitive,validator,validator_timeout,validator_bulk,modified,updated_at
  ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    )
    .run(
      rule.rule_key,
      setId,
      rule.group_name,
      rule.name,
      rule.loaded,
      rule.f_regex,
      rule.s_regex,
      rule.format,
      rule.color,
      rule.scope,
      rule.engine,
      rule.sensitive,
      rule.validator,
      rule.validator_timeout,
      rule.validator_bulk,
      modified,
      new Date().toISOString(),
    );
}

async function updateRule(
  id: number,
  setId: number,
  rule: FlatRule,
  modified: number,
): Promise<void> {
  await db
    .prepare(
      `UPDATE hae_rules SET rule_key=?,set_id=?,group_name=?,name=?,loaded=?,f_regex=?,
    s_regex=?,format=?,color=?,scope=?,engine=?,sensitive=?,validator=?,validator_timeout=?,
    validator_bulk=?,modified=?,updated_at=? WHERE id=?`,
    )
    .run(
      rule.rule_key,
      setId,
      rule.group_name,
      rule.name,
      rule.loaded,
      rule.f_regex,
      rule.s_regex,
      rule.format,
      rule.color,
      rule.scope,
      rule.engine,
      rule.sensitive,
      rule.validator,
      rule.validator_timeout,
      rule.validator_bulk,
      modified,
      new Date().toISOString(),
      id,
    );
}

async function importValidatedDocument(
  document: HaeRuleDocument,
  contentDigest: string,
  metadataInput: RuleSetMetadata,
  options: { replace: boolean; protectModified: boolean; markModified: boolean; touchSet: boolean },
): Promise<RuleImportResult> {
  const metadata = RuleSetMetadataSchema.parse(metadataInput);
  const incoming = flattenDocument(document);
  let setId = 0;
  let inserted = 0;
  let updated = 0;
  let unchanged = 0;
  let skippedModified = 0;
  let deleted = 0;

  await withTransaction(async () => {
    setId = await upsertRuleSet(metadata, contentDigest, options.touchSet);
    for (const rule of incoming) {
      const current = (await db
        .prepare('SELECT * FROM hae_rules WHERE rule_key=?')
        .get(rule.rule_key)) as Record<string, unknown> | undefined;
      if (!current) {
        await insertRule(setId, rule, options.markModified ? 1 : 0);
        inserted += 1;
      } else if (options.protectModified && Number(current.modified) === 1) {
        skippedModified += 1;
      } else if (
        sameStoredRule(current, rule, setId) &&
        Number(current.modified) === (options.markModified ? 1 : 0)
      ) {
        unchanged += 1;
      } else {
        await updateRule(Number(current.id), setId, rule, options.markModified ? 1 : 0);
        updated += 1;
      }
    }

    if (options.replace) {
      const keys = new Set(incoming.map((rule) => rule.rule_key));
      const existing = (await db
        .prepare('SELECT id,rule_key,modified FROM hae_rules WHERE set_id=?')
        .all(setId)) as unknown as Array<{ id: number; rule_key: string; modified: number }>;
      for (const row of existing) {
        if (keys.has(row.rule_key) || (options.protectModified && row.modified)) continue;
        await db.prepare('DELETE FROM hae_rules WHERE id=?').run(row.id);
        deleted += 1;
      }
    }
  });

  return {
    set: await getRuleSet(setId),
    inserted,
    updated,
    unchanged,
    skipped_modified: skippedModified,
    deleted,
    total: incoming.length,
  };
}

export async function importHaeRules(
  content: string,
  input: Partial<RuleSetMetadata> & Pick<RuleSetMetadata, 'name' | 'source'>,
  options: { format?: HaeRuleFormat | 'auto'; replace?: boolean } = {},
): Promise<RuleImportResult> {
  const document = parseHaeRules(content, options.format || 'auto');
  return await importValidatedDocument(
    document,
    checksum(content),
    {
      name: input.name,
      source: input.source,
      version: input.version || '',
      source_url: input.source_url || '',
      license: input.license || '',
    },
    {
      replace: options.replace === true,
      protectModified: false,
      markModified: true,
      touchSet: true,
    },
  );
}

export async function syncBundledHaeRules(): Promise<RuleImportResult> {
  const content = fs.readFileSync(bundledRulesPath, 'utf8');
  const document = parseHaeRules(content, 'yaml');
  if (ruleCount(document) !== BUNDLED_HAE_MANIFEST.rule_count) {
    throw new Error('bundled HaE rule count does not match the manifest');
  }
  return await importValidatedDocument(
    document,
    checksum(content),
    {
      name: BUNDLED_HAE_MANIFEST.name,
      source: BUNDLED_HAE_MANIFEST.source,
      version: BUNDLED_HAE_MANIFEST.version,
      source_url: BUNDLED_HAE_MANIFEST.source_url,
      license: BUNDLED_HAE_MANIFEST.license,
    },
    {
      replace: true,
      protectModified: true,
      markModified: false,
      touchSet: false,
    },
  );
}

async function exportedDocument(setId?: number): Promise<HaeRuleDocument> {
  const rows = (await db
    .prepare(
      `SELECT group_name,name,loaded,f_regex,s_regex,format,color,scope,
    engine,sensitive,validator,validator_timeout,validator_bulk FROM hae_rules
    ${setId === undefined ? '' : 'WHERE set_id=?'} ORDER BY id ASC`,
    )
    .all(...(setId === undefined ? [] : [setId]))) as unknown as Array<Record<string, unknown>>;
  const groups = new Map<string, HaeRuleDefinition[]>();
  for (const row of rows) {
    const groupName = String(row.group_name);
    const rule: HaeRuleDefinition = {
      name: String(row.name),
      loaded: Boolean(row.loaded),
      f_regex: String(row.name).trim().toLowerCase()==='cloud key' ? CLOUD_CREDENTIAL_REGEX : String(row.f_regex),
      s_regex: String(row.s_regex),
      format: String(row.format),
      color: String(row.color),
      scope: String(row.scope),
      engine: row.engine === 'dfa' ? 'dfa' : 'nfa',
      sensitive: Boolean(row.sensitive),
    };
    if (row.validator) {
      rule.validator = {
        command: String(row.validator),
        ...(Number(row.validator_timeout) > 0 ? { timeout: Number(row.validator_timeout) } : {}),
        ...(Number(row.validator_bulk) > 0 ? { bulk: Number(row.validator_bulk) } : {}),
      };
    }
    const existing = groups.get(groupName) || [];
    existing.push(rule);
    groups.set(groupName, existing);
  }
  return { rules: [...groups].map(([group, rule]) => ({ group, rule })) };
}

export async function exportHaeRules(format: HaeRuleFormat, setId?: number) {
  if (setId !== undefined && (!Number.isInteger(setId) || setId < 1)) {
    throw new HaeRuleImportError('invalid rule set id');
  }
  const document = await exportedDocument(setId);
  const baseName =
    setId === undefined
      ? 'hae-rules'
      : String(
          (
            (await db.prepare('SELECT name FROM hae_rule_sets WHERE id=?').get(setId)) as
              | { name: string }
              | undefined
          )?.name || `hae-rules-${setId}`,
        )
          .replace(/[^a-zA-Z0-9._-]+/g, '-')
          .replace(/^-+|-+$/g, '') || `hae-rules-${setId}`;
  return {
    content:
      format === 'json'
        ? `${JSON.stringify(document, null, 2)}\n`
        : stringify(document, { lineWidth: 0 }),
    contentType:
      format === 'json' ? 'application/json; charset=utf-8' : 'application/yaml; charset=utf-8',
    filename: `${baseName}.${format === 'json' ? 'json' : 'yml'}`,
    count: ruleCount(document),
  };
}

export async function getHaeRuleManifest() {
  const bundledContent = fs.readFileSync(bundledRulesPath, 'utf8');
  const storedSets = (await db
    .prepare(
      `SELECT s.id,s.name,s.source,s.version,s.source_url,s.license,
    s.checksum,s.imported_at,COUNT(r.id) AS rule_count,
    COALESCE(SUM(CASE WHEN r.modified=1 THEN 1 ELSE 0 END),0) AS modified_count,
    MAX(r.updated_at) AS effective_updated_at
    FROM hae_rule_sets s LEFT JOIN hae_rules r ON r.set_id=s.id
    GROUP BY s.id ORDER BY s.id ASC`,
    )
    .all()) as unknown as Array<Record<string, unknown>>;
  const sets = await Promise.all(
    storedSets.map(async (set) => ({
      ...set,
      effective_checksum: checksum(JSON.stringify(await exportedDocument(Number(set.id)))),
    })),
  );
  const totals = (await db
    .prepare(
      `SELECT COUNT(*) AS rules,
    COALESCE(SUM(CASE WHEN loaded=1 THEN 1 ELSE 0 END),0) AS loaded,
    COALESCE(SUM(CASE WHEN sensitive=1 THEN 1 ELSE 0 END),0) AS sensitive,
    COALESCE(SUM(CASE WHEN modified=1 THEN 1 ELSE 0 END),0) AS modified
    FROM hae_rules`,
    )
    .get()) as Record<string, unknown>;
  return {
    bundled: { ...BUNDLED_HAE_MANIFEST, checksum: checksum(bundledContent) },
    sets,
    totals: { sets: sets.length, ...totals },
  };
}

export const getRuleManifest = getHaeRuleManifest;
