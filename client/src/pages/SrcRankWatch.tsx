import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  Bell,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  FlaskConical,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Send,
  Trash2,
  Trophy,
  X,
} from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import { fmtTime } from '../lib';
import {
  Btn,
  EmptyState,
  ErrorBanner,
  Field,
  LoadingBlock,
  PageHeader,
  Panel,
  Select,
} from '../components/ui';

type Settings = {
  enabled: boolean;
  default_interval_seconds: number;
  daily_digest_enabled: boolean;
  daily_digest_hour: number;
  daily_digest_last_date: string;
  worker_heartbeat: string | null;
  last_error: string;
  updated_at: string;
};

type CustomSourceConfig = {
  parser: 'json' | 'html_table';
  url_template: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body_template?: string;
  items_path?: string;
  rank_field?: string;
  name_field?: string;
  score_field?: string;
  id_field?: string;
  team_field?: string;
  rank_col?: number;
  name_col?: number;
  score_col?: number;
  team_col?: number;
  max_items?: number;
};

type SourceItem = {
  source_key: string;
  name: string;
  region: 'domestic' | 'foreign';
  vendor_id: number | null;
  vendor_name?: string | null;
  board_mode: 'monthly' | 'quarterly' | 'total';
  site_url: string;
  is_custom: boolean;
  custom_config: CustomSourceConfig | null;
  enabled: boolean;
  interval_seconds: number;
  lookback_months: number;
  min_delta_notify: number;
  max_rank_notify: number;
  last_checked_at: string | null;
  last_ok_at: string | null;
  failure_streak: number;
  last_error: string;
  snapshot_count?: number;
};

type EventItem = {
  id: number;
  source_key: string;
  source_name: string;
  region?: 'domestic' | 'foreign';
  vendor_id: number | null;
  site_url?: string;
  board_period: string;
  user_key: string;
  display_name: string;
  old_rank: number | null;
  new_rank: number;
  old_score: number;
  new_score: number;
  delta_score: number;
  detected_at: string;
  notified_at: string | null;
};

type SnapshotItem = {
  source_key: string;
  board_period: string;
  user_key: string;
  display_name: string;
  rank: number;
  score: number;
  team_name: string;
  updated_at: string;
};

type ChannelItem = {
  id: number;
  name: string;
  channel_type: 'feishu' | 'wecom' | 'dingtalk' | 'telegram' | 'webhook';
  webhook_url: string;
  has_secret: boolean;
  enabled: boolean;
  filter: {
    region?: 'all' | 'domestic' | 'foreign';
    source_keys?: string[];
    min_delta?: number;
    max_rank?: number;
    watch_users?: string[];
  };
  last_sent_at: string | null;
  last_error: string;
};

type EventsResponse = {
  settings: Settings | null;
  sources: SourceItem[];
  stats: {
    total_events: number;
    today_events: number;
    active_sources: number;
    tracked_entries: number;
  };
  periods: string[];
  items: EventItem[];
  has_more: boolean;
  page: number;
  size: number;
};

type SnapshotsResponse = {
  source_key: string;
  period: string;
  available_periods: string[];
  items: SnapshotItem[];
  has_more: boolean;
  page: number;
  size: number;
};

type CustomFormState = {
  editingKey: string | null;
  source_key: string;
  name: string;
  region: 'domestic' | 'foreign';
  board_mode: 'monthly' | 'quarterly' | 'total';
  site_url: string;
  vendor_id: string;
  interval_seconds: number;
  lookback_months: number;
  min_delta_notify: number;
  max_rank_notify: number;
  parser: 'json' | 'html_table';
  url_template: string;
  method: 'GET' | 'POST';
  headers_text: string;
  body_template: string;
  items_path: string;
  rank_field: string;
  name_field: string;
  score_field: string;
  id_field: string;
  team_field: string;
  rank_col: number;
  name_col: number;
  score_col: number;
  team_col: number;
  max_items: number;
};

type TestPreviewResult = {
  period: string;
  resolved_url: string;
  total_parsed: number;
  preview: Array<{
    userKey: string;
    displayName: string;
    rank: number;
    score: number;
    teamName?: string;
  }>;
  raw_preview: string;
};

const EMPTY_CUSTOM_FORM: CustomFormState = {
  editingKey: null,
  source_key: '',
  name: '',
  region: 'domestic',
  board_mode: 'monthly',
  site_url: '',
  vendor_id: '',
  interval_seconds: 120,
  lookback_months: 1,
  min_delta_notify: 1,
  max_rank_notify: 20,
  parser: 'json',
  url_template: '',
  method: 'GET',
  headers_text: '',
  body_template: '',
  items_path: 'data.result',
  rank_field: 'rank',
  name_field: 'nickname',
  score_field: 'score',
  id_field: '',
  team_field: '',
  rank_col: 1,
  name_col: 2,
  score_col: 3,
  team_col: 0,
  max_items: 100,
};

const CHANNEL_LABELS: Record<ChannelItem['channel_type'], string> = {
  feishu: '飞书机器人卡片',
  wecom: '企业微信机器人',
  dingtalk: '钉钉机器人',
  telegram: 'Telegram Bot',
  webhook: '自定义 Webhook',
};

function fmtPeriod(p: string) {
  const m = /^(\d{4})-(\d{2})$/.exec(p);
  if (m) return `${m[1]}年${Number(m[2])}月`;
  const q = /^(\d{4})-Q([1-4])$/.exec(p);
  if (q) return `${q[1]}年Q${q[2]}`;
  return p === 'total' ? '实时总榜' : p;
}

function fmtBoardMode(mode: SourceItem['board_mode']) {
  if (mode === 'monthly') return '月榜';
  if (mode === 'quarterly') return '季度榜';
  return '实时总榜';
}

function fmtNum(n: number) {
  return Number.isInteger(n) ? n.toLocaleString() : Number(n.toFixed(2)).toLocaleString();
}

function parseHeadersText(text: string): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf(':');
    if (idx <= 0) continue;
    const k = trimmed.slice(0, idx).trim();
    const v = trimmed.slice(idx + 1).trim();
    if (k && v) out[k] = v;
  }
  return Object.keys(out).length ? out : undefined;
}

function headersToText(headers?: Record<string, string>): string {
  if (!headers) return '';
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
}

function buildCustomConfig(f: CustomFormState): CustomSourceConfig {
  const headers = parseHeadersText(f.headers_text);
  const base: CustomSourceConfig = {
    parser: f.parser,
    url_template: f.url_template.trim(),
    method: f.method,
    headers,
    body_template: f.method === 'POST' && f.body_template.trim() ? f.body_template : undefined,
    max_items: Number(f.max_items) || 100,
  };
  if (f.parser === 'json') {
    return {
      ...base,
      items_path: f.items_path.trim(),
      rank_field: f.rank_field.trim(),
      name_field: f.name_field.trim() || 'nickname',
      score_field: f.score_field.trim() || 'score',
      id_field: f.id_field.trim(),
      team_field: f.team_field.trim(),
    };
  }
  return {
    ...base,
    rank_col: Number(f.rank_col) || 0,
    name_col: Number(f.name_col) || 2,
    score_col: Number(f.score_col) || 3,
    team_col: Number(f.team_col) || 0,
  };
}

function ChannelCreateForm({
  sources,
  onCreated,
  onError,
}: {
  sources: SourceItem[];
  onCreated: () => Promise<void>;
  onError: (msg: string) => void;
}) {
  const [name, setName] = useState('SRC 榜单通知');
  const [channelType, setChannelType] = useState<ChannelItem['channel_type']>('dingtalk');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [secret, setSecret] = useState('');
  const [minDelta, setMinDelta] = useState('0');
  const [maxRank, setMaxRank] = useState('0');
  const [regionFilter, setRegionFilter] = useState<'all' | 'domestic' | 'foreign'>('all');
  const [users, setUsers] = useState('');
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);
  const [testing, setTesting] = useState(false);
  const [localMsg, setLocalMsg] = useState<{ ok: boolean; text: string } | null>(null);

  async function testDraft() {
    if (!webhookUrl.trim()) {
      setLocalMsg({ ok: false, text: '请先填写完整的 Webhook URL（以 https:// 开头）。' });
      return;
    }
    setTesting(true);
    setLocalMsg(null);
    onError('');
    try {
      await api('/api/src-rank/channels/test-draft', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim() || '测试渠道',
          channel_type: channelType,
          webhook_url: webhookUrl.trim(),
          secret: secret.trim(),
        }),
      });
      setLocalMsg({ ok: true, text: '测试消息已发送成功！请到群里确认收到后点击「保存推送渠道」。' });
    } catch (e) {
      setLocalMsg({ ok: false, text: errorMessage(e) });
    } finally {
      setTesting(false);
    }
  }

  async function submit() {
    if (!name.trim() || !webhookUrl.trim()) {
      setLocalMsg({ ok: false, text: '请填写渠道名称和 Webhook URL。' });
      return;
    }
    setCreating(true);
    setLocalMsg(null);
    onError('');
    try {
      const watchUsers = users
        .split(/[,，\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api('/api/src-rank/channels', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          channel_type: channelType,
          webhook_url: webhookUrl.trim(),
          secret: secret.trim(),
          enabled: true,
          filter: {
            region: regionFilter !== 'all' ? regionFilter : undefined,
            source_keys: selectedKeys.length ? selectedKeys : undefined,
            min_delta: Number(minDelta) > 0 ? Number(minDelta) : undefined,
            max_rank: Number(maxRank) > 0 ? Number(maxRank) : undefined,
            watch_users: watchUsers.length ? watchUsers : undefined,
          },
        }),
      });
      setWebhookUrl('');
      setSecret('');
      setMinDelta('0');
      setMaxRank('0');
      setRegionFilter('all');
      setUsers('');
      setSelectedKeys([]);
      setLocalMsg({ ok: true, text: '推送渠道已保存并启用！上方列表可随时点击「测试推送」或删除。' });
      await onCreated();
    } catch (e) {
      setLocalMsg({ ok: false, text: errorMessage(e) });
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="space-y-3 rounded-xl border border-dashed border-slate-300 bg-slate-50/60 p-4">
      <div className="flex items-center gap-1.5 text-xs font-medium text-slate-700">
        <Plus size={14} />
        新增推送渠道
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <label className="space-y-1 text-xs text-slate-600">
          <div>渠道名称</div>
          <Field
            name="src-rank-ch-name"
            autoComplete="off"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="例如：钉钉 SRC 监测群"
          />
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>通知类型</div>
          <Select
            value={channelType}
            onChange={(e) => setChannelType(e.target.value as ChannelItem['channel_type'])}
          >
            <option value="dingtalk">钉钉群机器人</option>
            <option value="feishu">飞书自定义机器人卡片</option>
            <option value="wecom">企业微信群机器人</option>
            <option value="telegram">Telegram Bot sendMessage URL</option>
            <option value="webhook">自定义 JSON Webhook</option>
          </Select>
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>推送区域</div>
          <Select
            value={regionFilter}
            onChange={(e) => setRegionFilter(e.target.value as 'all' | 'domestic' | 'foreign')}
          >
            <option value="all">全部（国内 + 国外）</option>
            <option value="domestic">仅国内 SRC</option>
            <option value="foreign">仅国外 SRC</option>
          </Select>
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>仅推送前 N 名（0 为全部）</div>
          <Select value={maxRank} onChange={(e) => setMaxRank(e.target.value)}>
            <option value="0">全部名次</option>
            <option value="5">仅前 5 名</option>
            <option value="10">仅前 10 名</option>
            <option value="20">仅前 20 名</option>
            <option value="30">仅前 30 名</option>
            <option value="50">仅前 50 名</option>
          </Select>
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>最小推送积分增量（0 为全部）</div>
          <Field type="number" min={0} value={minDelta} onChange={(e) => setMinDelta(e.target.value)} />
        </label>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="space-y-1 text-xs text-slate-600">
          <div>Webhook URL *</div>
          <Field
            name="src-rank-webhook-url"
            autoComplete="off"
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            placeholder={
              channelType === 'dingtalk'
                ? 'https://oapi.dingtalk.com/robot/send?access_token=...'
                : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'
            }
          />
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>{channelType === 'telegram' ? 'Telegram Chat ID' : '签名密钥 Secret（飞书/钉钉加签必填，关键词模式留空）'}</div>
          <Field
            name="src-rank-webhook-secret"
            autoComplete="off"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            placeholder={channelType === 'dingtalk' ? 'SEC...（如选加签则填，选关键词留空）' : '未开启加签可留空'}
          />
        </label>
      </div>
      <label className="block space-y-1 text-xs text-slate-600">
        <div>仅关注指定白帽子（可选，逗号分隔；留空推送所有涨分人员）</div>
        <Field
          name="src-rank-watch-users"
          autoComplete="off"
          value={users}
          onChange={(e) => setUsers(e.target.value)}
          placeholder="例如：Secx, Zhou_Hao_PolyU"
        />
      </label>
      <div className="space-y-1 text-xs text-slate-600">
        <div>限定推送平台（全不选表示监控全部启用平台）</div>
        <div className="flex flex-wrap gap-3 pt-1">
          {sources.map((s) => (
            <label key={s.source_key} className="flex items-center gap-1.5 text-xs">
              <input
                type="checkbox"
                checked={selectedKeys.includes(s.source_key)}
                onChange={(e) =>
                  setSelectedKeys((prev) =>
                    e.target.checked ? [...prev, s.source_key] : prev.filter((k) => k !== s.source_key),
                  )
                }
              />
              {s.name}
            </label>
          ))}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Btn disabled={testing || creating} onClick={() => void testDraft()}>
          <Send size={14} />
          {testing ? '测试发送中…' : '先测试推送'}
        </Btn>
        <Btn variant="primary" disabled={creating || testing} onClick={() => void submit()}>
          <Plus size={14} />
          {creating ? '保存中…' : '保存推送渠道'}
        </Btn>
        {localMsg && (
          <span
            role="status"
            className={`text-xs ${localMsg.ok ? 'text-emerald-700' : 'text-rose-600'}`}
          >
            {localMsg.text}
          </span>
        )}
      </div>
    </div>
  );
}

function ChannelEditForm({
  channel,
  sources,
  onSaved,
  onCancel,
}: {
  channel: ChannelItem;
  sources: SourceItem[];
  onSaved: (msg: string) => Promise<void>;
  onCancel: () => void;
}) {
  const [name, setName] = useState(channel.name);
  const [channelType, setChannelType] = useState<ChannelItem['channel_type']>(channel.channel_type);
  const [webhookUrl, setWebhookUrl] = useState(channel.webhook_url);
  const [secret, setSecret] = useState('');
  const [clearSecret, setClearSecret] = useState(false);
  const [regionFilter, setRegionFilter] = useState<'all' | 'domestic' | 'foreign'>(
    channel.filter?.region || 'all',
  );
  const [maxRank, setMaxRank] = useState(String(channel.filter?.max_rank || 0));
  const [minDelta, setMinDelta] = useState(String(channel.filter?.min_delta || 0));
  const [users, setUsers] = useState((channel.filter?.watch_users || []).join(', '));
  const [selectedKeys, setSelectedKeys] = useState<string[]>(channel.filter?.source_keys || []);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState('');

  async function submit() {
    if (!name.trim() || !webhookUrl.trim()) {
      setErr('请填写渠道名称和 Webhook URL。');
      return;
    }
    setSaving(true);
    setErr('');
    try {
      const watchUsers = users
        .split(/[,，\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api(`/api/src-rank/channels/${channel.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          name: name.trim(),
          channel_type: channelType,
          webhook_url: webhookUrl.trim(),
          secret: clearSecret ? '' : secret.trim() || undefined,
          clear_secret: clearSecret || undefined,
          filter: {
            region: regionFilter !== 'all' ? regionFilter : undefined,
            source_keys: selectedKeys.length ? selectedKeys : undefined,
            min_delta: Number(minDelta) > 0 ? Number(minDelta) : undefined,
            max_rank: Number(maxRank) > 0 ? Number(maxRank) : undefined,
            watch_users: watchUsers.length ? watchUsers : undefined,
          },
        }),
      });
      await onSaved(`推送渠道「${name.trim()}」已更新。`);
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mt-3 space-y-3 border-t border-slate-100 pt-3">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <label className="space-y-1 text-xs text-slate-600">
          <div>渠道名称</div>
          <Field
            name={`edit-ch-name-${channel.id}`}
            autoComplete="off"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>通知类型</div>
          <Select
            value={channelType}
            onChange={(e) => setChannelType(e.target.value as ChannelItem['channel_type'])}
          >
            <option value="dingtalk">钉钉群机器人</option>
            <option value="feishu">飞书自定义机器人卡片</option>
            <option value="wecom">企业微信群机器人</option>
            <option value="telegram">Telegram Bot sendMessage URL</option>
            <option value="webhook">自定义 JSON Webhook</option>
          </Select>
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>推送区域</div>
          <Select
            value={regionFilter}
            onChange={(e) => setRegionFilter(e.target.value as 'all' | 'domestic' | 'foreign')}
          >
            <option value="all">全部（国内 + 国外）</option>
            <option value="domestic">仅国内 SRC</option>
            <option value="foreign">仅国外 SRC</option>
          </Select>
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>仅推送前 N 名</div>
          <Select value={maxRank} onChange={(e) => setMaxRank(e.target.value)}>
            <option value="0">全部名次</option>
            <option value="5">仅前 5 名</option>
            <option value="10">仅前 10 名</option>
            <option value="20">仅前 20 名</option>
            <option value="30">仅前 30 名</option>
            <option value="50">仅前 50 名</option>
          </Select>
        </label>
        <label className="space-y-1 text-xs text-slate-600">
          <div>最小推送积分增量</div>
          <Field type="number" min={0} value={minDelta} onChange={(e) => setMinDelta(e.target.value)} />
        </label>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="space-y-1 text-xs text-slate-600">
          <div>Webhook URL *</div>
          <Field
            name={`edit-ch-url-${channel.id}`}
            autoComplete="off"
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
          />
        </label>
        <div className="space-y-1 text-xs text-slate-600">
          <div className="flex items-center justify-between gap-2">
            <span>
              {channelType === 'telegram'
                ? 'Telegram Chat ID（留空保留原值）'
                : '签名密钥 Secret（留空保留原密钥）'}
            </span>
            {channel.has_secret && (
              <label className="flex items-center gap-1 text-[11px] text-rose-600">
                <input
                  type="checkbox"
                  checked={clearSecret}
                  onChange={(e) => setClearSecret(e.target.checked)}
                />
                清空原密钥
              </label>
            )}
          </div>
          <Field
            name={`edit-ch-secret-${channel.id}`}
            autoComplete="off"
            disabled={clearSecret}
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            placeholder={
              clearSecret
                ? '保存后将清空签名密钥'
                : channel.has_secret
                  ? '已配置（留空保持不变）'
                  : '未配置（需要加签时填写）'
            }
          />
        </div>
      </div>
      <label className="block space-y-1 text-xs text-slate-600">
        <div>仅关注指定白帽子（逗号分隔；留空不限）</div>
        <Field
          name={`edit-ch-users-${channel.id}`}
          autoComplete="off"
          value={users}
          onChange={(e) => setUsers(e.target.value)}
          placeholder="例如：Secx, Zhou_Hao_PolyU"
        />
      </label>
      <div className="space-y-1 text-xs text-slate-600">
        <div>限定推送平台（全不选表示监控全部启用平台）</div>
        <div className="flex flex-wrap gap-3 pt-1">
          {sources.map((s) => (
            <label key={s.source_key} className="flex items-center gap-1.5 text-xs">
              <input
                type="checkbox"
                checked={selectedKeys.includes(s.source_key)}
                onChange={(e) =>
                  setSelectedKeys((prev) =>
                    e.target.checked ? [...prev, s.source_key] : prev.filter((k) => k !== s.source_key),
                  )
                }
              />
              {s.name}
            </label>
          ))}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Btn variant="primary" disabled={saving} onClick={() => void submit()}>
          {saving ? '保存中…' : '保存修改'}
        </Btn>
        <Btn variant="ghost" disabled={saving} onClick={onCancel}>
          取消
        </Btn>
        {err && <span className="text-xs text-rose-600">{err}</span>}
      </div>
    </div>
  );
}

export default function SrcRankWatch() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';

  const [tab, setTab] = useState<'events' | 'snapshots' | 'config'>('events');
  const [eventsData, setEventsData] = useState<EventsResponse | null>(null);
  const [regionFilter, setRegionFilter] = useState<'' | 'domestic' | 'foreign'>('');
  const [configRegionFilter, setConfigRegionFilter] = useState<'' | 'domestic' | 'foreign'>('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [periodFilter, setPeriodFilter] = useState('');
  const [minDelta, setMinDelta] = useState('');
  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [autoRefreshSec, setAutoRefreshSec] = useState<number>(() => {
    try {
      const saved = localStorage.getItem('x:src-rank-autorefresh');
      return saved === null ? 30 : Number(saved);
    } catch {
      return 30;
    }
  });
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string>('');

  // Snapshots state
  const [snapSource, setSnapSource] = useState('xiaomi');
  const [snapPeriod, setSnapPeriod] = useState('');
  const [snapQuery, setSnapQuery] = useState('');
  const [snapPage, setSnapPage] = useState(1);
  const [snapData, setSnapData] = useState<SnapshotsResponse | null>(null);
  const [snapBusy, setSnapBusy] = useState(false);

  // Admin config state
  const [vendors, setVendors] = useState<Array<{ id: number; name: string }>>([]);
  const [channels, setChannels] = useState<ChannelItem[]>([]);
  const [checkingKey, setCheckingKey] = useState('');
  const [savingKey, setSavingKey] = useState('');
  const [testingId, setTestingId] = useState<number | null>(null);
  const [editingChannelId, setEditingChannelId] = useState<number | null>(null);
  const [sendingDigest, setSendingDigest] = useState(false);
  const [editingVendorKey, setEditingVendorKey] = useState<string | null>(null);
  const [vendorSearch, setVendorSearch] = useState('');

  // Bulk source actions state
  const [selectedSources, setSelectedSources] = useState<string[]>([]);
  const [bulkInterval, setBulkInterval] = useState('');
  const [bulkLookback, setBulkLookback] = useState('');
  const [bulkMaxRank, setBulkMaxRank] = useState('');
  const [bulkMinDelta, setBulkMinDelta] = useState('');
  const [bulkBusy, setBulkBusy] = useState(false);

  // Custom SRC form state
  const [customOpen, setCustomOpen] = useState(false);
  const [customForm, setCustomForm] = useState<CustomFormState>(EMPTY_CUSTOM_FORM);
  const [customTesting, setCustomTesting] = useState(false);
  const [customSaving, setCustomSaving] = useState(false);
  const [customPreview, setCustomPreview] = useState<TestPreviewResult | null>(null);
  const [customVendorSearch, setCustomVendorSearch] = useState('');

  // Load events + summary with silent auto-refresh (pauses when tab is hidden)
  useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let active: AbortController | undefined;

    const load = async (initial = false) => {
      if (disposed) return;
      const controller = new AbortController();
      active = controller;
      if (initial) setBusy(true);
      try {
        const res = await api<EventsResponse>(
          '/api/src-rank/events' +
            qs({
              region: regionFilter || undefined,
              source_key: sourceFilter,
              period: periodFilter,
              q: query,
              min_delta: minDelta ? Number(minDelta) : undefined,
              page,
              size: 30,
            }),
          { signal: controller.signal },
        );
        if (disposed || controller.signal.aborted) return;
        setEventsData(res);
        setLastRefreshedAt(new Date().toISOString());
        setError('');
        if (res.sources.length && !res.sources.some((s) => s.source_key === snapSource)) {
          setSnapSource(res.sources[0].source_key);
        }
      } catch (e) {
        if (!disposed && !isAbortError(e)) setError(errorMessage(e));
      } finally {
        if (!disposed) {
          if (initial) setBusy(false);
          schedule();
        }
      }
    };

    const schedule = () => {
      if (disposed || autoRefreshSec <= 0 || tab === 'config') return;
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (document.visibilityState === 'visible') void load(false);
        else schedule();
      }, autoRefreshSec * 1000);
    };

    const onVisible = () => {
      if (document.visibilityState === 'visible' && autoRefreshSec > 0 && tab !== 'config' && !disposed) {
        clearTimeout(timer);
        void load(false);
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    void load(true);
    return () => {
      disposed = true;
      clearTimeout(timer);
      active?.abort();
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [regionFilter, sourceFilter, periodFilter, query, minDelta, page, version, autoRefreshSec, tab]);

  // Load snapshots when on snapshots tab (also auto-refreshes silently)
  useEffect(() => {
    if (tab !== 'snapshots' || !snapSource) return;
    let disposed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let active: AbortController | undefined;

    const loadSnap = async (initial = false) => {
      if (disposed) return;
      const controller = new AbortController();
      active = controller;
      if (initial) setSnapBusy(true);
      try {
        const res = await api<SnapshotsResponse>(
          '/api/src-rank/snapshots' +
            qs({
              source_key: snapSource,
              period: snapPeriod,
              q: snapQuery,
              page: snapPage,
              size: 50,
            }),
          { signal: controller.signal },
        );
        if (!disposed && !controller.signal.aborted) {
          setSnapData(res);
          setError('');
        }
      } catch (e) {
        if (!disposed && !isAbortError(e)) setError(errorMessage(e));
      } finally {
        if (!disposed) {
          if (initial) setSnapBusy(false);
          if (autoRefreshSec > 0) {
            clearTimeout(timer);
            timer = setTimeout(() => {
              if (document.visibilityState === 'visible') void loadSnap(false);
            }, autoRefreshSec * 1000);
          }
        }
      }
    };

    void loadSnap(true);
    return () => {
      disposed = true;
      clearTimeout(timer);
      active?.abort();
    };
  }, [tab, snapSource, snapPeriod, snapQuery, snapPage, version, autoRefreshSec]);

  // Load admin config (vendors + channels)
  const loadAdminExtras = useCallback(async () => {
    if (!isAdmin) return;
    try {
      const [srcRes, chRes] = await Promise.all([
        api<{ sources: SourceItem[]; vendors: Array<{ id: number; name: string }> }>('/api/src-rank/sources'),
        api<{ items: ChannelItem[] }>('/api/src-rank/channels'),
      ]);
      setVendors(srcRes.vendors || []);
      setChannels(chRes.items || []);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [isAdmin]);

  useEffect(() => {
    if (tab === 'config' && isAdmin) void loadAdminExtras();
  }, [tab, isAdmin, loadAdminExtras, version]);

  async function updateSettings(patch: {
    enabled?: boolean;
    daily_digest_enabled?: boolean;
    daily_digest_hour?: number;
  }) {
    const cur = eventsData?.settings;
    if (!cur) return;
    setError('');
    setNotice('');
    try {
      await api('/api/src-rank/settings', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: patch.enabled ?? cur.enabled,
          default_interval_seconds: cur.default_interval_seconds || 120,
          daily_digest_enabled: patch.daily_digest_enabled ?? cur.daily_digest_enabled,
          daily_digest_hour: patch.daily_digest_hour ?? cur.daily_digest_hour,
        }),
      });
      setNotice('全局巡检与日报设置已保存。');
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function sendDigestNow() {
    setSendingDigest(true);
    setError('');
    setNotice('');
    try {
      const res = await api<{
        ok: boolean;
        result: { dateStr: string; totalEvents: number; channelsSent: number; errors: string[] };
      }>('/api/src-rank/digest/send', { method: 'POST' });
      setNotice(
        `今日日报（${res.result.dateStr}）已推送至 ${res.result.channelsSent} 个渠道，统计变动 ${res.result.totalEvents} 条${
          res.result.errors.length ? `；部分失败：${res.result.errors.join('，')}` : ''
        }。`,
      );
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSendingDigest(false);
    }
  }

  async function updateSource(src: SourceItem, patch: Partial<SourceItem>) {
    setSavingKey(src.source_key);
    setError('');
    setNotice('');
    try {
      const merged = { ...src, ...patch };
      await api(`/api/src-rank/sources/${src.source_key}`, {
        method: 'PUT',
        body: JSON.stringify({
          enabled: merged.enabled,
          interval_seconds: merged.interval_seconds,
          lookback_months: merged.lookback_months,
          min_delta_notify: merged.min_delta_notify,
          max_rank_notify: merged.max_rank_notify,
          vendor_id: merged.vendor_id,
        }),
      });
      setNotice(`已保存「${src.name}」配置。`);
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSavingKey('');
    }
  }

  async function applyBulkSources(explicitPatch?: { enabled?: boolean }) {
    const payload: Record<string, unknown> = {};
    if (selectedSources.length > 0) payload.source_keys = selectedSources;
    if (explicitPatch?.enabled !== undefined) payload.enabled = explicitPatch.enabled;
    if (bulkInterval !== '') payload.interval_seconds = Number(bulkInterval);
    if (bulkLookback !== '') payload.lookback_months = Number(bulkLookback);
    if (bulkMaxRank !== '') payload.max_rank_notify = Number(bulkMaxRank);
    if (bulkMinDelta !== '') payload.min_delta_notify = Number(bulkMinDelta);

    const hasChange =
      payload.enabled !== undefined ||
      payload.interval_seconds !== undefined ||
      payload.lookback_months !== undefined ||
      payload.max_rank_notify !== undefined ||
      payload.min_delta_notify !== undefined;
    if (!hasChange) {
      setError('请先选择至少一项要批量修改的配置（或点击全部启用/停用）。');
      return;
    }
    setBulkBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await api<{ ok: boolean; updated: number }>('/api/src-rank/sources/bulk', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      setBulkInterval('');
      setBulkLookback('');
      setBulkMaxRank('');
      setBulkMinDelta('');
      setNotice(
        `批量更新成功：已应用到 ${res.updated} 个 SRC 监控源${selectedSources.length ? '（已勾选）' : '（全部）'}。`,
      );
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBulkBusy(false);
    }
  }

  async function deleteCustomSource(src: SourceItem) {
    if (!window.confirm(`确定删除自定义监控源「${src.name}」及其所有快照和变动记录？`)) return;
    setError('');
    setNotice('');
    try {
      await api(`/api/src-rank/sources/${src.source_key}`, { method: 'DELETE' });
      setNotice(`已删除自定义监控源「${src.name}」。`);
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  function openNewCustomForm() {
    setCustomForm(EMPTY_CUSTOM_FORM);
    setCustomPreview(null);
    setCustomOpen(true);
  }

  function openEditCustomForm(src: SourceItem) {
    const cfg = src.custom_config;
    setCustomForm({
      editingKey: src.source_key,
      source_key: src.source_key,
      name: src.name,
      region: src.region || 'domestic',
      board_mode: src.board_mode,
      site_url: src.site_url || '',
      vendor_id: src.vendor_id ? String(src.vendor_id) : '',
      interval_seconds: src.interval_seconds,
      lookback_months: src.lookback_months,
      min_delta_notify: src.min_delta_notify,
      max_rank_notify: src.max_rank_notify || 0,
      parser: cfg?.parser || 'json',
      url_template: cfg?.url_template || '',
      method: cfg?.method || 'GET',
      headers_text: headersToText(cfg?.headers),
      body_template: cfg?.body_template || '',
      items_path: cfg?.items_path ?? '',
      rank_field: cfg?.rank_field ?? '',
      name_field: cfg?.name_field ?? 'nickname',
      score_field: cfg?.score_field ?? 'score',
      id_field: cfg?.id_field ?? '',
      team_field: cfg?.team_field ?? '',
      rank_col: cfg?.rank_col ?? 1,
      name_col: cfg?.name_col ?? 2,
      score_col: cfg?.score_col ?? 3,
      team_col: cfg?.team_col ?? 0,
      max_items: cfg?.max_items ?? 100,
    });
    setCustomPreview(null);
    setCustomOpen(true);
  }

  async function testCustomSource() {
    if (!customForm.url_template.trim()) {
      setError('请先填写排行榜接口 URL 模板。');
      return;
    }
    setCustomTesting(true);
    setError('');
    setCustomPreview(null);
    try {
      const res = await api<TestPreviewResult>('/api/src-rank/sources/test-custom', {
        method: 'POST',
        body: JSON.stringify({
          source_key: customForm.source_key.trim() || 'preview',
          board_mode: customForm.board_mode,
          custom_config: buildCustomConfig(customForm),
        }),
      });
      setCustomPreview(res);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCustomTesting(false);
    }
  }

  async function saveCustomSource() {
    if (!customForm.name.trim() || !customForm.url_template.trim()) {
      setError('请填写平台名称和排行榜接口 URL。');
      return;
    }
    if (!customForm.editingKey && !customForm.source_key.trim()) {
      setError('请填写唯一标识（例如 meituan、oppo、sf）。');
      return;
    }
    setCustomSaving(true);
    setError('');
    setNotice('');
    try {
      const payload = {
        name: customForm.name.trim(),
        region: customForm.region,
        board_mode: customForm.board_mode,
        site_url: customForm.site_url.trim(),
        vendor_id: customForm.vendor_id ? Number(customForm.vendor_id) : null,
        interval_seconds: Number(customForm.interval_seconds) || 120,
        lookback_months: customForm.board_mode === 'monthly' ? Number(customForm.lookback_months) : 0,
        min_delta_notify: Number(customForm.min_delta_notify) || 1,
        max_rank_notify: Number(customForm.max_rank_notify) || 0,
        custom_config: buildCustomConfig(customForm),
      };
      if (customForm.editingKey) {
        await api(`/api/src-rank/sources/${customForm.editingKey}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        setNotice(`自定义监控源「${payload.name}」已更新。`);
      } else {
        await api('/api/src-rank/sources', {
          method: 'POST',
          body: JSON.stringify({
            ...payload,
            source_key: customForm.source_key.trim().toLowerCase(),
            enabled: true,
          }),
        });
        setNotice(`已新增自定义 SRC 监控源「${payload.name}」，后台将自动建基线并开始巡检。`);
      }
      setCustomOpen(false);
      setCustomPreview(null);
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCustomSaving(false);
    }
  }

  async function checkSourceNow(sourceKey: string, name: string) {
    setCheckingKey(sourceKey);
    setError('');
    setNotice('');
    try {
      const res = await api<{
        ok: boolean;
        result: {
          periods: Array<{ period: string; fetched: number; baseline: boolean; events: number; error?: string }>;
          notified: number;
        };
      }>(`/api/src-rank/sources/${sourceKey}/check`, { method: 'POST' });
      const summary = res.result.periods
        .map((p) =>
          p.error
            ? `${fmtPeriod(p.period)} 失败(${p.error})`
            : `${fmtPeriod(p.period)} 抓取 ${p.fetched} 人${p.baseline ? '(建基线)' : `，变动 ${p.events} 条`}`,
        )
        .join('；');
      setNotice(`「${name}」抓取完成：${summary}${res.result.notified ? `，已推送 ${res.result.notified} 次` : ''}。`);
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCheckingKey('');
    }
  }

  async function toggleChannel(ch: ChannelItem) {
    setError('');
    try {
      await api(`/api/src-rank/channels/${ch.id}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !ch.enabled }),
      });
      await loadAdminExtras();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function deleteChannel(ch: ChannelItem) {
    if (!window.confirm(`确定删除通知渠道「${ch.name}」？`)) return;
    setError('');
    try {
      await api(`/api/src-rank/channels/${ch.id}`, { method: 'DELETE' });
      setNotice(`已删除渠道「${ch.name}」。`);
      await loadAdminExtras();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function testChannel(ch: ChannelItem) {
    setTestingId(ch.id);
    setError('');
    setNotice('');
    try {
      await api(`/api/src-rank/channels/${ch.id}/test`, { method: 'POST' });
      setNotice(`已向「${ch.name}」发送测试卡片，请在群内查看。`);
      await loadAdminExtras();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setTestingId(null);
    }
  }

  const heartbeat = eventsData?.settings?.worker_heartbeat;
  const workerRunning =
    Boolean(eventsData?.settings?.enabled) &&
    Boolean(heartbeat) &&
    Date.now() - Date.parse(heartbeat || '') < 120_000;
  const sources = eventsData?.sources || [];
  const filteredConfigSources = configRegionFilter
    ? sources.filter((s) => s.region === configRegionFilter)
    : sources;
  const domesticCount = sources.filter((s) => s.region !== 'foreign').length;
  const foreignCount = sources.filter((s) => s.region === 'foreign').length;

  return (
    <div className="min-w-0 space-y-5 [&_select]:max-w-full [&_input]:max-w-full">
      <PageHeader
        title="SRC 排行榜监控"
        desc="持续巡检主流与自定义 SRC 月榜及总榜（默认同时跟踪当月与上月补发），捕捉积分上涨与名次跃升并实时推送"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {lastRefreshedAt && (
              <span className="hidden text-xs text-slate-400 sm:inline">
                更新于 {fmtTime(lastRefreshedAt)}
              </span>
            )}
            <Select
              aria-label="页面自动刷新间隔"
              value={autoRefreshSec}
              onChange={(e) => {
                const v = Number(e.target.value);
                setAutoRefreshSec(v);
                try {
                  localStorage.setItem('x:src-rank-autorefresh', String(v));
                } catch {}
              }}
            >
              <option value={15}>自动刷新：15 秒</option>
              <option value={30}>自动刷新：30 秒</option>
              <option value={60}>自动刷新：60 秒</option>
              <option value={0}>自动刷新：关闭</option>
            </Select>
            <Btn onClick={() => setVersion((v) => v + 1)}>
              <RefreshCw size={14} />
              立即刷新
            </Btn>
          </div>
        }
      />

      <ErrorBanner message={error} />
      {notice && (
        <div
          role="status"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-800"
        >
          {notice}
        </div>
      )}

      {/* KPI cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Panel>
          <div className="text-xs text-slate-500">启用监控源</div>
          <div className="mt-2 text-xl font-semibold tabular-nums">
            {eventsData ? `${eventsData.stats.active_sources} / ${sources.length}` : '…'}
          </div>
        </Panel>
        <Panel>
          <div className="text-xs text-slate-500">跟踪上榜记录</div>
          <div className="mt-2 text-xl font-semibold tabular-nums">
            {eventsData ? eventsData.stats.tracked_entries.toLocaleString() : '…'}
          </div>
        </Panel>
        <Panel>
          <div className="text-xs text-slate-500">近 24 小时变动</div>
          <div className="mt-2 text-xl font-semibold tabular-nums text-emerald-700">
            {eventsData ? eventsData.stats.today_events.toLocaleString() : '…'}
          </div>
        </Panel>
        <Panel>
          <div className="text-xs text-slate-500">累计捕获变动</div>
          <div className="mt-2 text-xl font-semibold tabular-nums">
            {eventsData ? eventsData.stats.total_events.toLocaleString() : '…'}
          </div>
        </Panel>
      </div>

      {/* Admin global heartbeat + daily digest bar */}
      {isAdmin && eventsData?.settings && (
        <Panel className="flex flex-wrap items-center justify-between gap-3 py-3">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-700">
            <div className="flex items-center gap-2">
              <Activity
                size={15}
                className={workerRunning ? 'text-emerald-600' : 'text-amber-500'}
              />
              <span className="font-medium">
                {eventsData.settings.enabled
                  ? workerRunning
                    ? '后台巡检运行中'
                    : '巡检已启用 · 等待后台心跳'
                  : '后台巡检已暂停'}
              </span>
              <span className="text-slate-400">最近心跳：{fmtTime(heartbeat)}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2 border-l border-slate-200 pl-3">
              <label className="flex items-center gap-1.5 font-medium text-slate-700">
                <input
                  type="checkbox"
                  checked={eventsData.settings.daily_digest_enabled}
                  onChange={(e) =>
                    void updateSettings({ daily_digest_enabled: e.target.checked })
                  }
                />
                每日汇总日报
              </label>
              <Select
                aria-label="每日日报发送时间"
                value={eventsData.settings.daily_digest_hour}
                onChange={(e) =>
                  void updateSettings({ daily_digest_hour: Number(e.target.value) })
                }
              >
                {[8, 9, 12, 18, 20, 21, 22, 23].map((h) => (
                  <option key={h} value={h}>
                    每天 {String(h).padStart(2, '0')}:00
                  </option>
                ))}
              </Select>
              {eventsData.settings.daily_digest_last_date && (
                <span className="text-slate-400">
                  已发：{eventsData.settings.daily_digest_last_date}
                </span>
              )}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Btn disabled={sendingDigest} onClick={() => void sendDigestNow()}>
              <Send size={13} />
              {sendingDigest ? '汇总发送中…' : '立即发今日日报'}
            </Btn>
            <Btn
              variant={eventsData.settings.enabled ? 'ghost' : 'primary'}
              onClick={() => void updateSettings({ enabled: !eventsData.settings!.enabled })}
            >
              {eventsData.settings.enabled ? '暂停全局巡检' : '启用全局巡检'}
            </Btn>
          </div>
        </Panel>
      )}

      {/* Main tabbed panel */}
      <Panel className="min-w-0 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
          <div className="flex flex-wrap gap-2">
            <Btn variant={tab === 'events' ? 'primary' : 'ghost'} onClick={() => setTab('events')}>
              <Trophy size={14} />
              榜单变动
            </Btn>
            <Btn
              variant={tab === 'snapshots' ? 'primary' : 'ghost'}
              onClick={() => setTab('snapshots')}
            >
              实时快照
            </Btn>
            {isAdmin && (
              <Btn
                variant={tab === 'config' ? 'primary' : 'ghost'}
                onClick={() => setTab('config')}
              >
                <Bell size={14} />
                监控与推送设置
              </Btn>
            )}
          </div>
        </div>

        {/* TAB 1: EVENTS */}
        {tab === 'events' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                aria-label="筛选区域"
                value={regionFilter}
                onChange={(e) => {
                  setRegionFilter(e.target.value as '' | 'domestic' | 'foreign');
                  setSourceFilter('');
                  setPage(1);
                }}
              >
                <option value="">全部区域（国内+国外）</option>
                <option value="domestic">仅国内 SRC ({domesticCount})</option>
                <option value="foreign">仅国外 SRC ({foreignCount})</option>
              </Select>
              <Select
                aria-label="筛选 SRC 平台"
                value={sourceFilter}
                onChange={(e) => {
                  setSourceFilter(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">全部 SRC 平台</option>
                {sources
                  .filter((s) => !regionFilter || s.region === regionFilter)
                  .map((s) => (
                    <option key={s.source_key} value={s.source_key}>
                      {s.region === 'foreign' ? '[国外] ' : ''}
                      {s.name}
                    </option>
                  ))}
              </Select>
              <Select
                aria-label="筛选榜单周期"
                value={periodFilter}
                onChange={(e) => {
                  setPeriodFilter(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">全部周期</option>
                {(eventsData?.periods || []).map((p) => (
                  <option key={p} value={p}>
                    {fmtPeriod(p)}
                  </option>
                ))}
              </Select>
              <Select
                aria-label="最小积分增量"
                value={minDelta}
                onChange={(e) => {
                  setMinDelta(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">全部增量</option>
                <option value="100">≥ +100</option>
                <option value="500">≥ +500</option>
                <option value="1000">≥ +1000</option>
                <option value="2000">≥ +2000</option>
              </Select>
              <Field
                aria-label="搜索白帽子昵称"
                placeholder="输入白帽子昵称回车"
                value={queryInput}
                onChange={(e) => setQueryInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    setQuery(queryInput.trim());
                    setPage(1);
                  }
                }}
              />
            </div>

            {busy && !eventsData ? (
              <LoadingBlock />
            ) : !eventsData?.items.length ? (
              <EmptyState
                title="暂无榜单变动记录"
                desc="首次抓取会静默建立各家 SRC 基线快照；之后只要有白帽子积分上涨或新上榜，就会在此记录并触发推送。"
              />
            ) : (
              <div className="space-y-2.5">
                {eventsData.items.map((ev) => (
                  <div
                    key={ev.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-white px-4 py-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        {ev.region === 'foreign' && (
                          <span className="rounded-md bg-indigo-50 px-1.5 py-0.5 text-[11px] font-medium text-indigo-700">
                            国外
                          </span>
                        )}
                        <span className="rounded-md bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700">
                          {ev.source_name} {fmtPeriod(ev.board_period)}
                        </span>
                        <span className="text-sm font-semibold text-slate-800">
                          {ev.display_name}
                        </span>
                        <span className="rounded-md bg-emerald-50 px-2 py-0.5 text-xs font-semibold tabular-nums text-emerald-700">
                          +{fmtNum(ev.delta_score)}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 tabular-nums">
                        <span>
                          名次：
                          {ev.old_rank == null ? (
                            <strong className="text-slate-700">新上榜 → {ev.new_rank}</strong>
                          ) : (
                            <strong className="text-slate-700">
                              {ev.old_rank} → {ev.new_rank}
                            </strong>
                          )}
                        </span>
                        <span>
                          积分：
                          <strong className="text-slate-700">
                            {fmtNum(ev.old_score)} → {fmtNum(ev.new_score)}
                          </strong>
                        </span>
                        <span>发现于 {fmtTime(ev.detected_at)}</span>
                        {ev.notified_at && <span className="text-emerald-600">已推送</span>}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {ev.vendor_id && (
                        <Link
                          to={`/assets?vendor_id=${ev.vendor_id}`}
                          className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-accent hover:bg-blue-50"
                        >
                          查看厂商资产
                        </Link>
                      )}
                      {ev.site_url && (
                        <a
                          href={ev.site_url}
                          target="_blank"
                          rel="noreferrer"
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                          title="打开官方榜单"
                        >
                          <ExternalLink size={14} />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="flex items-center justify-between border-t border-slate-100 pt-3 text-xs text-slate-500">
              <span>第 {page} 页 · 每页 30 条</span>
              <div className="flex gap-2">
                <Btn disabled={page === 1 || busy} onClick={() => setPage((v) => v - 1)}>
                  <ChevronLeft size={14} />
                  上一页
                </Btn>
                <Btn disabled={!eventsData?.has_more || busy} onClick={() => setPage((v) => v + 1)}>
                  下一页
                  <ChevronRight size={14} />
                </Btn>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: SNAPSHOTS */}
        {tab === 'snapshots' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                aria-label="选择 SRC 平台"
                value={snapSource}
                onChange={(e) => {
                  setSnapSource(e.target.value);
                  setSnapPeriod('');
                  setSnapPage(1);
                }}
              >
                {sources.map((s) => (
                  <option key={s.source_key} value={s.source_key}>
                    {s.region === 'foreign' ? '[国外] ' : '[国内] '}
                    {s.name}（{fmtBoardMode(s.board_mode)}）
                  </option>
                ))}
              </Select>
              {snapData && snapData.available_periods.length > 0 && (
                <Select
                  aria-label="选择周期"
                  value={snapPeriod || snapData.period}
                  onChange={(e) => {
                    setSnapPeriod(e.target.value);
                    setSnapPage(1);
                  }}
                >
                  {snapData.available_periods.map((p) => (
                    <option key={p} value={p}>
                      {fmtPeriod(p)}
                    </option>
                  ))}
                </Select>
              )}
              <Field
                aria-label="搜索榜单昵称或团队"
                placeholder="筛选昵称或团队回车"
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    setSnapQuery(e.currentTarget.value.trim());
                    setSnapPage(1);
                  }
                }}
              />
              {isAdmin && (
                <Btn
                  variant="primary"
                  disabled={checkingKey === snapSource}
                  onClick={() => {
                    const s = sources.find((x) => x.source_key === snapSource);
                    if (s) void checkSourceNow(s.source_key, s.name);
                  }}
                >
                  <Play size={13} />
                  {checkingKey === snapSource ? '抓取中…' : '立即抓取'}
                </Btn>
              )}
            </div>

            {snapBusy && !snapData ? (
              <LoadingBlock />
            ) : !snapData?.items.length ? (
              <EmptyState
                title="暂无该周期快照"
                desc="可点击「立即抓取」或等待后台巡检自动拉取榜单基线。"
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-slate-200/80">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 text-slate-500">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">名次</th>
                      <th className="px-4 py-2.5 font-medium">白帽子</th>
                      <th className="px-4 py-2.5 font-medium">所属团队</th>
                      <th className="px-4 py-2.5 font-medium">积分 / 贡献值</th>
                      <th className="px-4 py-2.5 font-medium">快照时间</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 bg-white">
                    {snapData.items.map((row) => (
                      <tr key={row.user_key} className="hover:bg-slate-50/70">
                        <td className="px-4 py-2.5 font-semibold tabular-nums text-slate-700">
                          #{row.rank}
                        </td>
                        <td className="px-4 py-2.5 font-medium text-slate-800">
                          {row.display_name}
                        </td>
                        <td className="px-4 py-2.5 text-slate-500">{row.team_name || '—'}</td>
                        <td className="px-4 py-2.5 font-semibold tabular-nums text-accent">
                          {fmtNum(row.score)}
                        </td>
                        <td className="px-4 py-2.5 text-slate-400">{fmtTime(row.updated_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <div className="flex items-center justify-between border-t border-slate-100 pt-3 text-xs text-slate-500">
              <span>第 {snapPage} 页 · 每页 50 条</span>
              <div className="flex gap-2">
                <Btn disabled={snapPage === 1 || snapBusy} onClick={() => setSnapPage((v) => v - 1)}>
                  <ChevronLeft size={14} />
                  上一页
                </Btn>
                <Btn
                  disabled={!snapData?.has_more || snapBusy}
                  onClick={() => setSnapPage((v) => v + 1)}
                >
                  下一页
                  <ChevronRight size={14} />
                </Btn>
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: ADMIN CONFIG & NOTIFICATION CHANNELS */}
        {tab === 'config' && isAdmin && (
          <div className="space-y-6">
            {/* Sources header + custom form */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="text-sm font-semibold text-slate-800">
                    1. SRC 榜单监控源（国内 {domesticCount} 家 + 国外 {foreignCount} 家）
                  </div>
                  <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-0.5 text-xs">
                    {([['', `全部 ${sources.length}`], ['domestic', `国内 ${domesticCount}`], ['foreign', `国外 ${foreignCount}`]] as const).map(([val, label]) => (
                      <button
                        key={val || 'all'}
                        type="button"
                        onClick={() => setConfigRegionFilter(val)}
                        className={`rounded-md px-2 py-0.5 transition-colors ${
                          configRegionFilter === val
                            ? 'bg-white font-medium text-slate-800 shadow-sm'
                            : 'text-slate-500 hover:text-slate-700'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <Btn
                  variant="primary"
                  onClick={() => (customOpen ? setCustomOpen(false) : openNewCustomForm())}
                >
                  {customOpen ? <X size={14} /> : <Plus size={14} />}
                  {customOpen ? '收起表单' : '新增自定义 SRC'}
                </Btn>
              </div>

              {/* Bulk toolbar */}
              <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 text-slate-600">
                    <span className="font-semibold text-slate-800">
                      批量设置{selectedSources.length ? `（已选 ${selectedSources.length} 家）` : `（未勾选时作用于全部 ${sources.length} 家）`}
                    </span>
                    <button
                      type="button"
                      className="text-accent hover:underline"
                      onClick={() => setSelectedSources(sources.map((s) => s.source_key))}
                    >
                      全选
                    </button>
                    <button
                      type="button"
                      className="text-accent hover:underline"
                      onClick={() =>
                        setSelectedSources(
                          sources.filter((s) => s.region !== 'foreign').map((s) => s.source_key),
                        )
                      }
                    >
                      仅选国内
                    </button>
                    <button
                      type="button"
                      className="text-accent hover:underline"
                      onClick={() =>
                        setSelectedSources(
                          sources.filter((s) => s.region === 'foreign').map((s) => s.source_key),
                        )
                      }
                    >
                      仅选国外
                    </button>
                    <button
                      type="button"
                      className="text-accent hover:underline"
                      onClick={() =>
                        setSelectedSources(
                          sources.filter((s) => s.board_mode === 'monthly').map((s) => s.source_key),
                        )
                      }
                    >
                      仅选月榜
                    </button>
                    <button
                      type="button"
                      className="text-accent hover:underline"
                      onClick={() =>
                        setSelectedSources(
                          sources.filter((s) => s.board_mode === 'total').map((s) => s.source_key),
                        )
                      }
                    >
                      仅选总榜
                    </button>
                    {selectedSources.length > 0 && (
                      <button
                        type="button"
                        className="text-slate-500 hover:underline"
                        onClick={() => setSelectedSources([])}
                      >
                        清空选择
                      </button>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Btn disabled={bulkBusy} onClick={() => void applyBulkSources({ enabled: true })}>
                      批量启用
                    </Btn>
                    <Btn disabled={bulkBusy} onClick={() => void applyBulkSources({ enabled: false })}>
                      批量停用
                    </Btn>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2.5 text-slate-600">
                  <Select
                    aria-label="批量巡检间隔"
                    value={bulkInterval}
                    onChange={(e) => setBulkInterval(e.target.value)}
                  >
                    <option value="">巡检间隔（不修改）</option>
                    <option value="60">设为 1 分钟</option>
                    <option value="120">设为 2 分钟</option>
                    <option value="300">设为 5 分钟</option>
                    <option value="600">设为 10 分钟</option>
                    <option value="1800">设为 30 分钟</option>
                    <option value="3600">设为 1 小时</option>
                    <option value="86400">设为 1 天</option>
                  </Select>
                  <Select
                    aria-label="批量监测范围"
                    value={bulkMaxRank}
                    onChange={(e) => setBulkMaxRank(e.target.value)}
                  >
                    <option value="">监测范围（不修改）</option>
                    <option value="0">设为 全部名次</option>
                    <option value="5">设为 仅前 5 名</option>
                    <option value="10">设为 仅前 10 名</option>
                    <option value="20">设为 仅前 20 名</option>
                    <option value="30">设为 仅前 30 名</option>
                    <option value="50">设为 仅前 50 名</option>
                    <option value="100">设为 仅前 100 名</option>
                  </Select>
                  <Select
                    aria-label="批量最小推送增量"
                    value={bulkMinDelta}
                    onChange={(e) => setBulkMinDelta(e.target.value)}
                  >
                    <option value="">最小推送增量（不修改）</option>
                    <option value="1">设为 ≥ +1</option>
                    <option value="50">设为 ≥ +50</option>
                    <option value="100">设为 ≥ +100</option>
                    <option value="500">设为 ≥ +500</option>
                    <option value="1000">设为 ≥ +1000</option>
                  </Select>
                  <Select
                    aria-label="批量回溯月数"
                    value={bulkLookback}
                    onChange={(e) => setBulkLookback(e.target.value)}
                  >
                    <option value="">回溯月数（不修改）</option>
                    <option value="0">仅当月</option>
                    <option value="1">当月 + 上月（推荐）</option>
                    <option value="2">近 3 个月</option>
                  </Select>
                  <Btn variant="primary" disabled={bulkBusy} onClick={() => void applyBulkSources()}>
                    {bulkBusy
                      ? '应用中…'
                      : selectedSources.length
                        ? `应用到已选 (${selectedSources.length})`
                        : `一键应用到全部 (${sources.length})`}
                  </Btn>
                </div>
              </div>

              {customOpen && (
                <div className="space-y-3 rounded-xl border border-blue-200 bg-blue-50/30 p-4">
                  <div className="text-xs font-semibold text-slate-800">
                    {customForm.editingKey
                      ? `编辑自定义监控源：${customForm.editingKey}`
                      : '新增自定义 SRC 监控源（支持任意公开 JSON API 或 HTML 表格）'}
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>平台名称 *</div>
                      <Field
                        value={customForm.name}
                        onChange={(e) => setCustomForm({ ...customForm, name: e.target.value })}
                        placeholder="例如：美团 / 顺丰 / OPPO"
                      />
                    </label>
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>唯一标识（英文/数字）*</div>
                      <Field
                        disabled={Boolean(customForm.editingKey)}
                        value={customForm.source_key}
                        onChange={(e) =>
                          setCustomForm({
                            ...customForm,
                            source_key: e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, ''),
                          })
                        }
                        placeholder="例如：meituan"
                      />
                    </label>
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>区域</div>
                      <Select
                        value={customForm.region}
                        onChange={(e) =>
                          setCustomForm({
                            ...customForm,
                            region: e.target.value as 'domestic' | 'foreign',
                          })
                        }
                      >
                        <option value="domestic">国内 SRC</option>
                        <option value="foreign">国外 SRC</option>
                      </Select>
                    </label>
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>榜单模式</div>
                      <Select
                        value={customForm.board_mode}
                        onChange={(e) =>
                          setCustomForm({
                            ...customForm,
                            board_mode: e.target.value as 'monthly' | 'quarterly' | 'total',
                          })
                        }
                      >
                        <option value="monthly">月榜（支持当月+上月）</option>
                        <option value="total">实时总榜</option>
                      </Select>
                    </label>
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>监测范围</div>
                      <Select
                        value={customForm.max_rank_notify}
                        onChange={(e) =>
                          setCustomForm({
                            ...customForm,
                            max_rank_notify: Number(e.target.value),
                          })
                        }
                      >
                        <option value={0}>全部名次</option>
                        <option value={10}>仅前 10 名</option>
                        <option value={20}>仅前 20 名</option>
                        <option value={30}>仅前 30 名</option>
                        <option value={50}>仅前 50 名</option>
                        <option value={100}>仅前 100 名</option>
                      </Select>
                    </label>
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>解析方式</div>
                      <Select
                        value={customForm.parser}
                        onChange={(e) =>
                          setCustomForm({
                            ...customForm,
                            parser: e.target.value as 'json' | 'html_table',
                          })
                        }
                      >
                        <option value="json">JSON 接口（推荐）</option>
                        <option value="html_table">HTML 表格（&lt;tr&gt;/&lt;td&gt;）</option>
                      </Select>
                    </label>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-3">
                    <label className="space-y-1 text-xs text-slate-600 sm:col-span-2">
                      <div>
                        排行榜接口 URL *（可用占位符：<code>{'{year}'}</code> <code>{'{month}'}</code>{' '}
                        <code>{'{month2}'}</code> <code>{'{lastDay}'}</code>）
                      </div>
                      <Field
                        value={customForm.url_template}
                        onChange={(e) =>
                          setCustomForm({ ...customForm, url_template: e.target.value })
                        }
                        placeholder="https://sec.example.com/api/rank?year={year}&month={month}"
                      />
                    </label>
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>请求方式</div>
                      <Select
                        value={customForm.method}
                        onChange={(e) =>
                          setCustomForm({
                            ...customForm,
                            method: e.target.value as 'GET' | 'POST',
                          })
                        }
                      >
                        <option value="GET">GET</option>
                        <option value="POST">POST</option>
                      </Select>
                    </label>
                  </div>

                  {customForm.parser === 'json' ? (
                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>列表路径（点号分隔，根数组留空）</div>
                        <Field
                          value={customForm.items_path}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, items_path: e.target.value })
                          }
                          placeholder="例如：data.result 或 retdata.rank"
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>昵称字段 *</div>
                        <Field
                          value={customForm.name_field}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, name_field: e.target.value })
                          }
                          placeholder="例如：nickname / nick_name"
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>积分字段 *</div>
                        <Field
                          value={customForm.score_field}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, score_field: e.target.value })
                          }
                          placeholder="例如：sumScore / score / contribute"
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>名次字段（留空按数组顺序）</div>
                        <Field
                          value={customForm.rank_field}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, rank_field: e.target.value })
                          }
                          placeholder="例如：rank"
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>稳定用户 ID 字段（可选，防改名误报）</div>
                        <Field
                          value={customForm.id_field}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, id_field: e.target.value })
                          }
                          placeholder="例如：uid / userId / hash"
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>团队字段（可选，支持 team.name）</div>
                        <Field
                          value={customForm.team_field}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, team_field: e.target.value })
                          }
                          placeholder="例如：teamName / team.name"
                        />
                      </label>
                    </div>
                  ) : (
                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>名次列号（1 开始，0 表示按行序）</div>
                        <Field
                          type="number"
                          min={0}
                          max={30}
                          value={customForm.rank_col}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, rank_col: Number(e.target.value) })
                          }
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>昵称列号（1 开始）*</div>
                        <Field
                          type="number"
                          min={1}
                          max={30}
                          value={customForm.name_col}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, name_col: Number(e.target.value) })
                          }
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>积分列号（1 开始）*</div>
                        <Field
                          type="number"
                          min={1}
                          max={30}
                          value={customForm.score_col}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, score_col: Number(e.target.value) })
                          }
                        />
                      </label>
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>团队列号（可选，0 为无）</div>
                        <Field
                          type="number"
                          min={0}
                          max={30}
                          value={customForm.team_col}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, team_col: Number(e.target.value) })
                          }
                        />
                      </label>
                    </div>
                  )}

                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="space-y-1 text-xs text-slate-600">
                      <div>自定义请求头（可选，每行 Key: Value，如 Referer / Cookie）</div>
                      <textarea
                        rows={2}
                        className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 outline-none focus:border-accent"
                        value={customForm.headers_text}
                        onChange={(e) =>
                          setCustomForm({ ...customForm, headers_text: e.target.value })
                        }
                        placeholder={'Referer: https://sec.example.com/\nX-Requested-With: XMLHttpRequest'}
                      />
                    </label>
                    {customForm.method === 'POST' ? (
                      <label className="space-y-1 text-xs text-slate-600">
                        <div>POST 请求体模板（支持占位符）</div>
                        <textarea
                          rows={2}
                          className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 outline-none focus:border-accent"
                          value={customForm.body_template}
                          onChange={(e) =>
                            setCustomForm({ ...customForm, body_template: e.target.value })
                          }
                          placeholder='{"year":{year},"month":{month},"page":1,"size":50}'
                        />
                      </label>
                    ) : (
                      <div className="grid gap-3 sm:grid-cols-2">
                        <label className="space-y-1 text-xs text-slate-600">
                          <div>官方榜单页面网址（可选）</div>
                          <Field
                            value={customForm.site_url}
                            onChange={(e) =>
                              setCustomForm({ ...customForm, site_url: e.target.value })
                            }
                            placeholder="https://sec.example.com/rank"
                          />
                        </label>
                        <div className="space-y-1 text-xs text-slate-600">
                          <div>关联 AssetX 厂商（可选）</div>
                          <div className="flex gap-1.5">
                            <Field
                              aria-label="筛选关联厂商"
                              className="w-24"
                              value={customVendorSearch}
                              onChange={(e) => setCustomVendorSearch(e.target.value)}
                              placeholder="搜厂商"
                            />
                            <Select
                              value={customForm.vendor_id}
                              onChange={(e) =>
                                setCustomForm({ ...customForm, vendor_id: e.target.value })
                              }
                            >
                              <option value="">不关联</option>
                              {vendors
                                .filter(
                                  (v) =>
                                    !customVendorSearch.trim() ||
                                    v.name
                                      .toLowerCase()
                                      .includes(customVendorSearch.trim().toLowerCase()),
                                )
                                .slice(0, 60)
                                .map((v) => (
                                  <option key={v.id} value={v.id}>
                                    {v.name}
                                  </option>
                                ))}
                            </Select>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Btn disabled={customTesting} onClick={() => void testCustomSource()}>
                      <FlaskConical size={14} />
                      {customTesting ? '测试抓取中…' : '测试抓取预览'}
                    </Btn>
                    <Btn
                      variant="primary"
                      disabled={customSaving}
                      onClick={() => void saveCustomSource()}
                    >
                      <Plus size={14} />
                      {customSaving
                        ? '保存中…'
                        : customForm.editingKey
                          ? '保存修改'
                          : '保存并加入监控'}
                    </Btn>
                  </div>

                  {customPreview && (
                    <div className="space-y-2 rounded-xl border border-emerald-200 bg-white p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-700">
                        <span className="font-medium">
                          解析成功：周期 {fmtPeriod(customPreview.period)} 共提取{' '}
                          {customPreview.total_parsed} 条（下方展示前 {customPreview.preview.length}{' '}
                          条）
                        </span>
                        <span className="truncate text-[11px] text-slate-400">
                          {customPreview.resolved_url}
                        </span>
                      </div>
                      {customPreview.preview.length === 0 ? (
                        <div className="space-y-1 text-amber-700">
                          <div>未提取到有效条目，请检查列表路径或字段名/列号。原始响应前 300 字：</div>
                          <pre className="overflow-auto rounded bg-slate-50 p-2 text-[11px] text-slate-600">
                            {customPreview.raw_preview}
                          </pre>
                        </div>
                      ) : (
                        <div className="overflow-x-auto">
                          <table className="min-w-full divide-y divide-slate-100 text-left text-xs">
                            <thead className="text-slate-400">
                              <tr>
                                <th className="py-1 pr-4">名次</th>
                                <th className="py-1 pr-4">昵称</th>
                                <th className="py-1 pr-4">积分</th>
                                <th className="py-1 pr-4">团队</th>
                                <th className="py-1">唯一 Key</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-50">
                              {customPreview.preview.map((row) => (
                                <tr key={row.userKey}>
                                  <td className="py-1 pr-4 font-semibold tabular-nums">#{row.rank}</td>
                                  <td className="py-1 pr-4 font-medium text-slate-800">
                                    {row.displayName}
                                  </td>
                                  <td className="py-1 pr-4 font-semibold tabular-nums text-accent">
                                    {fmtNum(row.score)}
                                  </td>
                                  <td className="py-1 pr-4 text-slate-500">{row.teamName || '—'}</td>
                                  <td className="py-1 text-slate-400">{row.userKey}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              <div className="space-y-2.5">
                {filteredConfigSources.map((src) => (
                  <div
                    key={src.source_key}
                    className="rounded-xl border border-slate-200/80 bg-white p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <input
                          type="checkbox"
                          title="勾选用于批量操作"
                          aria-label={`选择 ${src.name} 用于批量操作`}
                          checked={selectedSources.includes(src.source_key)}
                          onChange={(e) =>
                            setSelectedSources((prev) =>
                              e.target.checked
                                ? [...prev, src.source_key]
                                : prev.filter((k) => k !== src.source_key),
                            )
                          }
                        />
                        <span className="text-sm font-medium text-slate-800">{src.name}</span>
                        <button
                          type="button"
                          disabled={savingKey === src.source_key}
                          onClick={() => void updateSource(src, { enabled: !src.enabled })}
                          className={`rounded-full px-2 py-0.5 text-[11px] font-medium transition-colors ${
                            src.enabled
                              ? 'bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
                              : 'bg-slate-100 text-slate-400 hover:bg-slate-200'
                          }`}
                        >
                          {src.enabled ? '监控中' : '已停用'}
                        </button>
                        {src.region === 'foreign' && (
                          <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-[11px] font-medium text-indigo-700">
                            国外
                          </span>
                        )}
                        {src.is_custom && (
                          <span className="rounded bg-blue-50 px-1.5 py-0.5 text-[11px] font-medium text-accent">
                            自定义
                          </span>
                        )}
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-500">
                          {fmtBoardMode(src.board_mode)}
                        </span>
                        <span className="text-xs text-slate-400">
                          快照 {src.snapshot_count || 0} 条 · 最近成功 {fmtTime(src.last_ok_at)}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Btn
                          disabled={checkingKey === src.source_key}
                          onClick={() => void checkSourceNow(src.source_key, src.name)}
                        >
                          <Play size={13} />
                          {checkingKey === src.source_key ? '抓取中…' : '立即抓取'}
                        </Btn>
                        {src.is_custom && (
                          <>
                            <Btn variant="ghost" onClick={() => openEditCustomForm(src)}>
                              <Pencil size={13} />
                            </Btn>
                            <Btn variant="ghost" onClick={() => void deleteCustomSource(src)}>
                              <Trash2 size={13} className="text-rose-500" />
                            </Btn>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-500">
                      <label className="flex items-center gap-1.5">
                        巡检间隔
                        <Select
                          value={src.interval_seconds}
                          onChange={(e) =>
                            void updateSource(src, { interval_seconds: Number(e.target.value) })
                          }
                        >
                          <option value={60}>1 分钟</option>
                          <option value={120}>2 分钟</option>
                          <option value={300}>5 分钟</option>
                          <option value={600}>10 分钟</option>
                          <option value={1800}>30 分钟</option>
                          <option value={3600}>1 小时</option>
                          <option value={86400}>1 天</option>
                        </Select>
                      </label>
                      {src.board_mode === 'monthly' && (
                        <label className="flex items-center gap-1.5">
                          回溯月数
                          <Select
                            value={src.lookback_months}
                            onChange={(e) =>
                              void updateSource(src, { lookback_months: Number(e.target.value) })
                            }
                          >
                            <option value={0}>仅当月</option>
                            <option value={1}>当月 + 上月（推荐）</option>
                            <option value={2}>近 3 个月</option>
                          </Select>
                        </label>
                      )}
                      <label className="flex items-center gap-1.5">
                        监测范围
                        <Select
                          value={src.max_rank_notify || 0}
                          onChange={(e) =>
                            void updateSource(src, { max_rank_notify: Number(e.target.value) })
                          }
                        >
                          <option value={0}>全部名次</option>
                          <option value={5}>仅前 5 名</option>
                          <option value={10}>仅前 10 名</option>
                          <option value={20}>仅前 20 名</option>
                          <option value={30}>仅前 30 名</option>
                          <option value={50}>仅前 50 名</option>
                          <option value={100}>仅前 100 名</option>
                        </Select>
                      </label>
                      <label className="flex items-center gap-1.5">
                        最小推送增量
                        <Select
                          value={src.min_delta_notify}
                          onChange={(e) =>
                            void updateSource(src, { min_delta_notify: Number(e.target.value) })
                          }
                        >
                          <option value={1}>≥ +1（全部涨分）</option>
                          <option value={50}>≥ +50</option>
                          <option value={100}>≥ +100</option>
                          <option value={500}>≥ +500</option>
                          <option value={1000}>≥ +1000</option>
                        </Select>
                      </label>
                      <div className="flex items-center gap-1.5">
                        <span>关联厂商：</span>
                        {editingVendorKey === src.source_key ? (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Field
                              aria-label="搜索厂商"
                              className="w-32"
                              value={vendorSearch}
                              onChange={(e) => setVendorSearch(e.target.value)}
                              placeholder="搜厂商名"
                            />
                            <Select
                              value={src.vendor_id ?? ''}
                              onChange={(e) => {
                                const val = e.target.value ? Number(e.target.value) : null;
                                setEditingVendorKey(null);
                                setVendorSearch('');
                                void updateSource(src, { vendor_id: val });
                              }}
                            >
                              <option value="">不关联</option>
                              {vendors
                                .filter(
                                  (v) =>
                                    !vendorSearch.trim() ||
                                    v.name.toLowerCase().includes(vendorSearch.trim().toLowerCase()),
                                )
                                .slice(0, 60)
                                .map((v) => (
                                  <option key={v.id} value={v.id}>
                                    {v.name}
                                  </option>
                                ))}
                            </Select>
                            <button
                              type="button"
                              className="text-slate-400 hover:text-slate-700"
                              onClick={() => {
                                setEditingVendorKey(null);
                                setVendorSearch('');
                              }}
                            >
                              取消
                            </button>
                          </div>
                        ) : (
                          <>
                            <span className="font-medium text-slate-700">
                              {src.vendor_name || '未关联'}
                            </span>
                            <button
                              type="button"
                              className="text-accent hover:underline"
                              onClick={() => {
                                setEditingVendorKey(src.source_key);
                                setVendorSearch('');
                              }}
                            >
                              修改
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                    {src.last_error && (
                      <div className="mt-2 text-xs text-rose-600">
                        最近错误（连续 {src.failure_streak} 次）：{src.last_error}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Notification channels */}
            <div className="space-y-3 border-t border-slate-100 pt-5">
              <div className="text-sm font-semibold text-slate-800">
                2. 推送通知渠道（飞书卡片 / 企微 / 钉钉 / Telegram / Webhook）
              </div>

              {channels.length > 0 && (
                <div className="space-y-2">
                  {channels.map((ch) => (
                    <div
                      key={ch.id}
                      className={`rounded-xl border px-4 py-3 ${
                        ch.enabled
                          ? 'border-slate-200/80 bg-white'
                          : 'border-slate-200/60 bg-slate-50/70 opacity-80'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-slate-800">{ch.name}</span>
                            <span
                              className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                                ch.enabled
                                  ? 'bg-emerald-50 text-emerald-700'
                                  : 'bg-slate-200/80 text-slate-500'
                              }`}
                            >
                              {ch.enabled ? '启用中' : '已禁用'}
                            </span>
                            <span className="rounded bg-blue-50 px-2 py-0.5 text-[11px] text-accent">
                              {CHANNEL_LABELS[ch.channel_type]}
                            </span>
                            {ch.has_secret && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-500">
                                已配置签名/ChatID
                              </span>
                            )}
                          </div>
                          <div className="truncate text-xs text-slate-400">{ch.webhook_url}</div>
                          <div className="flex flex-wrap gap-3 text-[11px] text-slate-500">
                            {ch.filter?.region && ch.filter.region !== 'all' ? (
                              <span>
                                区域：{ch.filter.region === 'foreign' ? '仅国外 SRC' : '仅国内 SRC'}
                              </span>
                            ) : null}
                            {ch.filter?.source_keys?.length ? (
                              <span>限定平台：{ch.filter.source_keys.join(', ')}</span>
                            ) : (
                              <span>全部平台</span>
                            )}
                            {ch.filter?.min_delta ? (
                              <span>最小增量：+{ch.filter.min_delta}</span>
                            ) : null}
                            {ch.filter?.max_rank ? (
                              <span>监测范围：前 {ch.filter.max_rank} 名</span>
                            ) : null}
                            {ch.filter?.watch_users?.length ? (
                              <span>关注白帽子：{ch.filter.watch_users.join(', ')}</span>
                            ) : null}
                            <span>最近推送：{fmtTime(ch.last_sent_at)}</span>
                          </div>
                          {ch.last_error && (
                            <div className="text-xs text-rose-600">最近错误：{ch.last_error}</div>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Btn
                            variant="ghost"
                            onClick={() => void toggleChannel(ch)}
                          >
                            {ch.enabled ? '禁用' : '启用'}
                          </Btn>
                          <Btn
                            variant="ghost"
                            onClick={() =>
                              setEditingChannelId((cur) => (cur === ch.id ? null : ch.id))
                            }
                          >
                            <Pencil size={13} />
                            {editingChannelId === ch.id ? '收起' : '编辑'}
                          </Btn>
                          <Btn
                            disabled={testingId === ch.id}
                            onClick={() => void testChannel(ch)}
                          >
                            <Send size={13} />
                            {testingId === ch.id ? '发送中…' : '测试推送'}
                          </Btn>
                          <Btn variant="ghost" onClick={() => void deleteChannel(ch)}>
                            <Trash2 size={13} className="text-rose-500" />
                          </Btn>
                        </div>
                      </div>
                      {editingChannelId === ch.id && (
                        <ChannelEditForm
                          channel={ch}
                          sources={sources}
                          onCancel={() => setEditingChannelId(null)}
                          onSaved={async (msg) => {
                            setEditingChannelId(null);
                            setNotice(msg);
                            await loadAdminExtras();
                          }}
                        />
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Isolated create channel form so typing never re-renders the source cards */}
              <ChannelCreateForm
                sources={sources}
                onError={setError}
                onCreated={async () => {
                  setNotice('推送渠道已添加，可点击「测试推送」验证卡片效果。');
                  await loadAdminExtras();
                }}
              />
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
