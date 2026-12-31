import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  Bell,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Play,
  Plus,
  RefreshCw,
  Send,
  Trash2,
  Trophy,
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
  worker_heartbeat: string | null;
  last_error: string;
  updated_at: string;
};

type SourceItem = {
  source_key: string;
  name: string;
  vendor_id: number | null;
  vendor_name?: string | null;
  board_mode: 'monthly' | 'total';
  site_url: string;
  enabled: boolean;
  interval_seconds: number;
  lookback_months: number;
  min_delta_notify: number;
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
  filter: { source_keys?: string[]; min_delta?: number; watch_users?: string[] };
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
  return p === 'total' ? '实时总榜' : p;
}

function fmtNum(n: number) {
  return Number.isInteger(n) ? n.toLocaleString() : Number(n.toFixed(2)).toLocaleString();
}

export default function SrcRankWatch() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';

  const [tab, setTab] = useState<'events' | 'snapshots' | 'config'>('events');
  const [eventsData, setEventsData] = useState<EventsResponse | null>(null);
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

  // New channel form
  const [newChName, setNewChName] = useState('SRC 榜单通知');
  const [newChType, setNewChType] = useState<ChannelItem['channel_type']>('feishu');
  const [newChUrl, setNewChUrl] = useState('');
  const [newChSecret, setNewChSecret] = useState('');
  const [newChMinDelta, setNewChMinDelta] = useState('0');
  const [newChUsers, setNewChUsers] = useState('');
  const [newChSources, setNewChSources] = useState<string[]>([]);
  const [creatingCh, setCreatingCh] = useState(false);

  // Load events + summary
  useEffect(() => {
    let disposed = false;
    const controller = new AbortController();
    setBusy(true);
    api<EventsResponse>(
      '/api/src-rank/events' +
        qs({
          source_key: sourceFilter,
          period: periodFilter,
          q: query,
          min_delta: minDelta ? Number(minDelta) : undefined,
          page,
          size: 30,
        }),
      { signal: controller.signal },
    )
      .then((res) => {
        if (disposed) return;
        setEventsData(res);
        setError('');
        if (res.sources.length && !res.sources.some((s) => s.source_key === snapSource)) {
          setSnapSource(res.sources[0].source_key);
        }
      })
      .catch((e) => {
        if (!disposed && !isAbortError(e)) setError(errorMessage(e));
      })
      .finally(() => {
        if (!disposed) setBusy(false);
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [sourceFilter, periodFilter, query, minDelta, page, version]);

  // Load snapshots when on snapshots tab
  useEffect(() => {
    if (tab !== 'snapshots' || !snapSource) return;
    let disposed = false;
    const controller = new AbortController();
    setSnapBusy(true);
    api<SnapshotsResponse>(
      '/api/src-rank/snapshots' +
        qs({
          source_key: snapSource,
          period: snapPeriod,
          q: snapQuery,
          page: snapPage,
          size: 50,
        }),
      { signal: controller.signal },
    )
      .then((res) => {
        if (!disposed) {
          setSnapData(res);
          setError('');
        }
      })
      .catch((e) => {
        if (!disposed && !isAbortError(e)) setError(errorMessage(e));
      })
      .finally(() => {
        if (!disposed) setSnapBusy(false);
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [tab, snapSource, snapPeriod, snapQuery, snapPage, version]);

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

  async function toggleGlobal(enabled: boolean) {
    setError('');
    setNotice('');
    try {
      await api('/api/src-rank/settings', {
        method: 'PUT',
        body: JSON.stringify({
          enabled,
          default_interval_seconds: eventsData?.settings?.default_interval_seconds || 120,
        }),
      });
      setNotice(enabled ? 'SRC 榜单后台巡检已启用。' : 'SRC 榜单后台巡检已暂停。');
      setVersion((v) => v + 1);
    } catch (e) {
      setError(errorMessage(e));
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

  async function createChannel() {
    if (!newChName.trim() || !newChUrl.trim()) {
      setError('请填写渠道名称和 Webhook 地址。');
      return;
    }
    setCreatingCh(true);
    setError('');
    setNotice('');
    try {
      const watchUsers = newChUsers
        .split(/[,，\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api('/api/src-rank/channels', {
        method: 'POST',
        body: JSON.stringify({
          name: newChName.trim(),
          channel_type: newChType,
          webhook_url: newChUrl.trim(),
          secret: newChSecret.trim(),
          enabled: true,
          filter: {
            source_keys: newChSources.length ? newChSources : undefined,
            min_delta: Number(newChMinDelta) > 0 ? Number(newChMinDelta) : undefined,
            watch_users: watchUsers.length ? watchUsers : undefined,
          },
        }),
      });
      setNewChUrl('');
      setNewChSecret('');
      setNewChMinDelta('0');
      setNewChUsers('');
      setNewChSources([]);
      setNotice('推送渠道已添加，可点击「测试推送」验证卡片效果。');
      await loadAdminExtras();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCreatingCh(false);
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

  return (
    <div className="min-w-0 space-y-5 [&_select]:max-w-full [&_input]:max-w-full">
      <PageHeader
        title="SRC 排行榜监控"
        desc="持续巡检主流 SRC 月榜与总榜（默认同时跟踪当月与上月补发），捕捉积分上涨与名次跃升并实时推送"
        actions={
          <Btn onClick={() => setVersion((v) => v + 1)}>
            <RefreshCw size={14} />
            刷新
          </Btn>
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

      {/* Admin global heartbeat bar */}
      {isAdmin && eventsData?.settings && (
        <Panel className="flex flex-wrap items-center justify-between gap-3 py-3">
          <div className="flex items-center gap-2 text-xs text-slate-700">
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
            <span className="text-slate-400">
              最近心跳：{fmtTime(heartbeat)}
            </span>
          </div>
          <Btn
            variant={eventsData.settings.enabled ? 'ghost' : 'primary'}
            onClick={() => void toggleGlobal(!eventsData.settings!.enabled)}
          >
            {eventsData.settings.enabled ? '暂停全局巡检' : '启用全局巡检'}
          </Btn>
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
                aria-label="筛选 SRC 平台"
                value={sourceFilter}
                onChange={(e) => {
                  setSourceFilter(e.target.value);
                  setPage(1);
                }}
              >
                <option value="">全部 SRC 平台</option>
                {sources.map((s) => (
                  <option key={s.source_key} value={s.source_key}>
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
                        {ev.notified_at && (
                          <span className="text-emerald-600">已推送</span>
                        )}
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
                    {s.name}（{s.board_mode === 'monthly' ? '月榜' : '总榜'}）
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
            {/* Sources table */}
            <div className="space-y-3">
              <div className="text-sm font-semibold text-slate-800">1. SRC 榜单监控源</div>
              <div className="space-y-2.5">
                {sources.map((src) => (
                  <div
                    key={src.source_key}
                    className="rounded-xl border border-slate-200/80 bg-white p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <label className="flex items-center gap-2 text-sm font-medium text-slate-800">
                          <input
                            type="checkbox"
                            checked={src.enabled}
                            disabled={savingKey === src.source_key}
                            onChange={(e) => void updateSource(src, { enabled: e.target.checked })}
                          />
                          {src.name}
                        </label>
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-500">
                          {src.board_mode === 'monthly' ? '月榜' : '实时总榜'}
                        </span>
                        <span className="text-xs text-slate-400">
                          快照 {src.snapshot_count || 0} 条 · 最近成功 {fmtTime(src.last_ok_at)}
                        </span>
                      </div>
                      <Btn
                        disabled={checkingKey === src.source_key}
                        onClick={() => void checkSourceNow(src.source_key, src.name)}
                      >
                        <Play size={13} />
                        {checkingKey === src.source_key ? '抓取中…' : '立即抓取'}
                      </Btn>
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
                      <label className="flex items-center gap-1.5">
                        关联厂商
                        <Select
                          value={src.vendor_id ?? ''}
                          onChange={(e) =>
                            void updateSource(src, {
                              vendor_id: e.target.value ? Number(e.target.value) : null,
                            })
                          }
                        >
                          <option value="">不关联</option>
                          {vendors.map((v) => (
                            <option key={v.id} value={v.id}>
                              {v.name}
                            </option>
                          ))}
                        </Select>
                      </label>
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
                      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-white px-4 py-3"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <label className="flex items-center gap-2 text-sm font-medium text-slate-800">
                            <input
                              type="checkbox"
                              checked={ch.enabled}
                              onChange={() => void toggleChannel(ch)}
                            />
                            {ch.name}
                          </label>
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
                          {ch.filter?.source_keys?.length ? (
                            <span>限定平台：{ch.filter.source_keys.join(', ')}</span>
                          ) : (
                            <span>全部平台</span>
                          )}
                          {ch.filter?.min_delta ? (
                            <span>最小增量：+{ch.filter.min_delta}</span>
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
                      <div className="flex items-center gap-2">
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
                  ))}
                </div>
              )}

              {/* Create channel form */}
              <div className="space-y-3 rounded-xl border border-dashed border-slate-300 bg-slate-50/60 p-4">
                <div className="flex items-center gap-1.5 text-xs font-medium text-slate-700">
                  <Plus size={14} />
                  新增推送渠道
                </div>
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  <label className="space-y-1 text-xs text-slate-600">
                    <div>渠道名称</div>
                    <Field
                      value={newChName}
                      onChange={(e) => setNewChName(e.target.value)}
                      placeholder="例如：飞书 SRC 通报群"
                    />
                  </label>
                  <label className="space-y-1 text-xs text-slate-600">
                    <div>通知类型</div>
                    <Select
                      value={newChType}
                      onChange={(e) => setNewChType(e.target.value as ChannelItem['channel_type'])}
                    >
                      <option value="feishu">飞书自定义机器人卡片</option>
                      <option value="wecom">企业微信群机器人</option>
                      <option value="dingtalk">钉钉群机器人</option>
                      <option value="telegram">Telegram Bot sendMessage URL</option>
                      <option value="webhook">自定义 JSON Webhook</option>
                    </Select>
                  </label>
                  <label className="space-y-1 text-xs text-slate-600">
                    <div>最小推送积分增量（0 为全部）</div>
                    <Field
                      type="number"
                      min={0}
                      value={newChMinDelta}
                      onChange={(e) => setNewChMinDelta(e.target.value)}
                    />
                  </label>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="space-y-1 text-xs text-slate-600">
                    <div>Webhook URL</div>
                    <Field
                      value={newChUrl}
                      onChange={(e) => setNewChUrl(e.target.value)}
                      placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
                    />
                  </label>
                  <label className="space-y-1 text-xs text-slate-600">
                    <div>
                      {newChType === 'telegram'
                        ? 'Telegram Chat ID'
                        : '签名密钥 Secret（飞书/钉钉可选）'}
                    </div>
                    <Field
                      type="password"
                      value={newChSecret}
                      onChange={(e) => setNewChSecret(e.target.value)}
                      placeholder="未开启加签可留空"
                    />
                  </label>
                </div>
                <label className="block space-y-1 text-xs text-slate-600">
                  <div>仅关注指定白帽子（可选，逗号分隔；留空推送所有涨分人员）</div>
                  <Field
                    value={newChUsers}
                    onChange={(e) => setNewChUsers(e.target.value)}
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
                          checked={newChSources.includes(s.source_key)}
                          onChange={(e) =>
                            setNewChSources((prev) =>
                              e.target.checked
                                ? [...prev, s.source_key]
                                : prev.filter((k) => k !== s.source_key),
                            )
                          }
                        />
                        {s.name}
                      </label>
                    ))}
                  </div>
                </div>
                <div>
                  <Btn variant="primary" disabled={creatingCh} onClick={() => void createChannel()}>
                    <Plus size={14} />
                    {creatingCh ? '保存中…' : '添加推送渠道'}
                  </Btn>
                </div>
              </div>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
