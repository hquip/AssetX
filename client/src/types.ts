export type Risk = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type AssetType =
  | 'web' | 'domain' | 'subdomain' | 'ip' | 'port' | 'service'
  | 'cert' | 'company' | 'email' | 'leak' | 'other' | 'app' | 'miniapp' | 'wechat';
export type TaskStatus = 'queued' | 'running' | 'done' | 'failed';

/**
 * SRC（厂商）可见范围。试用账号只能看自己挑的那几个 SRC 的资产。
 * quota = -1 表示全开；unlimited 已经把管理员、操作员、正式会员一并算进去了，
 * 前端一律判 unlimited，不要自己去比 quota === -1。
 */
export interface SrcQuotaState {
  quota: number;
  swap_limit: number;
  swap_used: number;
  swap_left: number;
  unlimited: boolean;
  vendor_ids: number[];
  vendors: { id: number; name: string }[];
}

export interface User {
  id: number;
  username: string;
  role: string;
  plan: string;
  expire_at: string | null;
  ai_access_enabled: boolean;
  src?: SrcQuotaState;
}

export interface Asset {
  id: number;
  type: AssetType | string;
  host: string | null;
  domain: string | null;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  url: string | null;
  title: string | null;
  status_code: number | null;
  body_size: number | null;
  server: string | null;
  frameworks: string[] | null;
  cname: string | null;
  cert: unknown;
  org: string | null;
  country: string | null;
  province: string | null;
  city: string | null;
  asn: string | null;
  icp: string | null;
  risk: Risk | string;
  tags: string[] | null;
  source: string;
  vendor_id: number | null;
  scope_id: number | null;
  vendor_name?: string | null;
  scope_domain?: string | null;
  task_id: number | null;
  first_seen: string;
  last_seen: string;
  extra?: unknown;
  raw?: unknown;
}

export interface LibraryRow {
  host: string;
  domain: string | null;
  url: string | null;
  title: string | null;
  status_code: number | null;
  ip: string | null;
  server: string | null;
  body_size: number | null;
  risk: Risk | string;
  tags: string[] | null;
  frameworks: string[] | null;
  source: string;
  vendor_id: number | null;
  vendor_name: string | null;
  scope_id: number | null;
  scope_domain: string | null;
  // 这四列走延迟加载(列表请求带 stats=defer)：首屏是 null，第二段请求回来后才填上。
  path_count: number | null;
  external_count: number | null;
  first_seen: string | null;
  last_seen: string;
  asset_ids?: number[];
  observation_count?: number;
  change_count?: number;
  service_count?: number;
  javascript_count?: number | null;
  rule_match_count?: number | null;
}

export interface LibraryStats {
  host: string;
  path_count: number;
  external_count: number;
  javascript_count: number;
  rule_match_count: number;
}

export interface JavascriptVersion {
  id: number;
  content_hash: string | null;
  size: number | null;
  observed_at: string;
  metadata: unknown;
}

export interface JavascriptAsset {
	noise_reason?: string;
  id: number;
  asset_id: number;
  source: string;
  url: string;
  host: string;
  file_name: string;
  kind: string;
  is_key: boolean;
  key_score: number;
  reasons: string[];
  size: number | null;
  content_hash: string | null;
  sourcemap_url: string | null;
  endpoint_count: number;
  metadata: unknown;
  first_seen: string | null;
  last_seen: string | null;
  seen_count: number;
  versions: JavascriptVersion[];
}

export interface LibraryPath {
  id?: number;
  asset_id?: number;
  path: string;
  url: string | null;
  query_string?: string | null;
  status_code: number | null;
  title: string | null;
  body_size: number | null;
  risk: Risk | string;
  source: string;
  first_seen?: string | null;
  last_seen: string;
  seen_count?: number;
  metadata?: unknown;
}

export interface LibraryExternalUrl {
  url: string;
  host?: string | null;
  relation: 'same_domain' | 'external';
  source: string;
  first_seen?: string | null;
  last_seen?: string | null;
  seen_count?: number;
  metadata?: unknown;
}

export interface AssetFact {
  id?: number;
  asset_id?: number;
  kind: 'service' | 'technology' | 'dns' | 'certificate';
  name: string;
  value: unknown;
  metadata: unknown;
  source: string;
  first_seen: string | null;
  last_seen: string | null;
  seen_count: number;
}

export interface AssetSource {
  source: string;
  first_seen: string;
  last_seen: string;
  seen_count: number;
  last_task_id: number | null;
}

export interface AssetChange {
  id: number;
  asset_id: number;
  observation_id: number;
  source: string;
  field_name: string;
  old_value: unknown;
  new_value: unknown;
  detected_at: string;
}

export interface AssetObservation {
  id: number;
  asset_id: number;
  source: string;
  task_id: number | null;
  observed_at: string;
  content_hash: string | null;
  title: string | null;
  status_code: number | null;
  body_size: number | null;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  server: string | null;
  risk: Risk | string;
  frameworks: string[] | null;
  cname: string | null;
  cert: unknown;
  tags: string[] | null;
  metadata: unknown;
}

export interface RawSample {
  asset_id: number;
  observation_id?: number;
  source: string;
  observed_at: string;
  raw: unknown;
}

export interface LibraryDetail {
  summary: LibraryRow;
  paths: LibraryPath[];
  external_urls: LibraryExternalUrl[];
  services: AssetFact[];
  dns_records: AssetFact[];
  certificates: AssetFact[];
  technologies: AssetFact[];
  sources: AssetSource[];
  changes: AssetChange[];
  observations: AssetObservation[];
  raw_samples: RawSample[];
  javascript?: JavascriptAsset[];
  rule_matches?: RuleMatch[];
}

export interface HaeRule {
  id: number;
  rule_key: string;
  set_id: number;
  set_name: string;
  set_source?: string;
  group_name: string;
  name: string;
  loaded: boolean;
  f_regex: string;
  s_regex: string;
  format: string;
  color: string;
  scope: string;
  engine: string;
  sensitive: boolean;
  case_sensitive?: boolean;
  validator: string | null;
  validator_timeout: number | null;
  validator_bulk: number | null;
  modified: boolean;
  created_at: string;
  updated_at: string;
}

export interface HaeRuleGroup {
  name: string;
  count: number;
  loaded_count: number;
  sensitive_count: number;
}

export interface HaeRuleSet {
  id: number;
  name: string;
  source: string;
  version: string | null;
  source_url: string | null;
  license: string | null;
  checksum?: string | null;
  imported_at?: string;
  modified_count?: number;
  bundled?: boolean;
  rule_count?: number;
  created_at?: string;
  updated_at?: string;
}

export interface HaeBundledManifest {
  project?: string;
  name?: string;
  source?: string;
  repository?: string;
  source_url?: string;
  commit?: string;
  version?: string;
  parent_commit?: string;
  rules_sha256?: string;
  license?: string;
  license_url?: string;
  checksum?: string;
  rule_count?: number;
  execution_enabled?: boolean;
  [key: string]: unknown;
}

export interface HaeManifest {
  bundled: HaeBundledManifest | null;
  sets: HaeRuleSet[];
  totals?: {
    sets: number;
    rules: number;
    loaded: number;
    sensitive: number;
    modified: number;
  };
}

export interface RuleMatch {
  id: number;
  rule_id: number | null;
  rule_key: string;
  group_name: string;
  rule_name: string;
  color: string | null;
  case_sensitive: boolean;
  protected: boolean;
  sensitive?: boolean;
  asset_id: number | null;
  task_id: number | null;
  source: string;
  host: string | null;
  url: string | null;
  ip: string | null;
  matched_value: string;
  scope: string;
  rule_scope: string | null;
  engine: string | null;
  context?: unknown;
  metadata?: unknown;
  observed_at: string;
}

export interface Vendor {
  id: number;
  name: string;
  note: string;
  created_at: string;
  scopes: number;
  roots?: number;
  assets: number;
  region: 'domestic' | 'foreign' | string;
  platform: string;
}

export interface Scope {
  id: number;
  domain: string;
  vendor_id: number | null;
  vendor_name?: string | null;
  created_at: string;
  assets?: number;
}

export interface Task {
  id: number;
  ext_id: string | null;
  source: string;
  name: string;
  targets: string;
  node: string;
  status: TaskStatus | string;
  progress: number;
  found: number;
  created_at: string;
  updated_at: string;
  raw?: unknown;
}

export interface IngestToken {
  id: number;
  token?: string;
  token_hint?: string;
  name: string;
  source: string;
  enabled: number;
  created_at: string;
  last_used_at: string | null;
}

export type AiApiScope = 'assets:read' | 'metadata:read' | 'intelligence:read' | 'assets:raw';

export interface AiApiToken {
  id: number;
  user_id: number;
  username: string;
  token_hint: string;
  name: string;
  scopes: AiApiScope[];
  enabled: boolean;
  expires_at: string;
  created_at: string;
  last_used_at: string | null;
  last_used_ip: string;
  api_calls?: number;
  mcp_calls?: number;
}

export interface AiCallCounts {
  api_calls: number;
  mcp_calls: number;
  api_failed: number;
  mcp_failed: number;
  today_api_calls: number;
  today_mcp_calls: number;
  total_calls: number;
}
export interface AiCallUsage {
  groups: Record<'all' | 'admin' | 'user', AiCallCounts>;
  users: Array<AiCallCounts & {user_id: number; username: string; role: string; last_called_at: string | null}>;
  total: number;
  page: number;
  size: number;
  today: string;
  timezone: string;
  started_at: string | null;
  range: {
    preset: 'all' | 'today' | 'yesterday' | '24h' | '7d' | '14d' | '30d' | 'month' | 'last_month';
    start: string | null;
    end: string;
    precision: 'day' | 'minute';
    available_since: string | null;
    partial: boolean;
  };
}

export interface Overview {
  total: number;
  vendors: number;
  /** 有厂商归属的根域名数，与 SRC 厂商页那一列加起来一致 */
  scopes: number;
  /** 无厂商归属的根域名数：深采在声明范围外发现的域名 */
  scopesUnowned: number;
  tasks: number;
  high: number;
  riskMap: Record<string, number>;
  risk: { risk: string; c: number }[];
  byType: { type: string; c: number }[];
  sources: { source: string; c: number }[];
  recentTasks: Task[];
  topVendors: { id: number; name: string; assets: number }[];
  trend: { d: string; c: number }[];
  /** 受限账号的总览：趋势、来源、任务三项为空数组，前端据此隐藏卡片而不是显示空状态 */
  scoped?: boolean;
}

export interface PageResult<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
}

export interface ImportResult {
  inserted: number;
  updated: number;
  skipped?: number;
  task_id?: number;
  format?: string;
}

export type FeedbackCategory = 'bug' | 'feature' | 'src_asset' | 'other';
export type FeedbackStatus = 'open' | 'resolved';

/** 用户自己提交 / 查看的反馈（后端 ownFeedback 返回形状，不含提交人信息） */
export interface MyFeedback {
  id: number;
  category: FeedbackCategory;
  content: string;
  contact: string;
  page_url: string;
  status: FeedbackStatus;
  admin_reply: string;
  replies?: FeedbackReply[];
  created_at: string | null;
  updated_at: string | null;
}

export interface FeedbackReply {
  id: number;
  author_role: 'user' | 'admin';
  content: string;
  created_at: string | null;
}

/** 管理员视图的反馈（多了提交人 user_id / username） */
export interface Feedback extends MyFeedback {
  user_id: number | null;
  username: string;
}
