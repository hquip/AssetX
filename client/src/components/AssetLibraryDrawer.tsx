import { Fragment, useEffect, useMemo, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Braces, ChevronDown, ChevronUp, ChevronsUpDown, Clock3, ExternalLink, FileCode2, FileSearch, History, LayoutDashboard, ListFilter, Server, ShieldCheck, X } from 'lucide-react';
import type { AssetFact, JavascriptAsset, LibraryDetail, LibraryPath, RuleMatch } from '../types';
import { RISK_LABEL, RISK_ORDER, asList, fmtBytes, fmtTime } from '../lib';
import { EmptyState, ErrorBanner, Field, LoadingBlock, Select } from './ui';

type DetailTab = 'overview' | 'rules' | 'links' | 'javascript' | 'services' | 'dns' | 'history' | 'raw';
const TABS: Array<{ id: DetailTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: '概览', icon: LayoutDashboard },
  { id: 'rules', label: '规则命中', icon: ListFilter },
  { id: 'links', label: '路径与外链', icon: FileSearch },
  { id: 'javascript', label: '关键 JS', icon: FileCode2 },
  { id: 'services', label: '服务', icon: Server },
  { id: 'dns', label: 'DNS / 证书', icon: ShieldCheck },
  { id: 'history', label: '历史', icon: History },
  { id: 'raw', label: '原始', icon: Braces },
];
const CHANGE_LABELS: Record<string, string> = {
  title: '标题', status_code: '状态码', body_size: '响应长度', ip: 'IP', port: '端口',
  protocol: '协议', server: 'Server', risk: '风险', frameworks: '技术栈', cname: 'CNAME', cert: '证书', tags: '标签',
};

function riskClass(risk?: string) { return `risk-${risk || 'info'} rounded px-1.5 py-0.5 text-[11px]`; }
function statusClass(status: number | null) {
  if (status == null) return 'text-slate-400';
  if (status >= 200 && status < 300) return 'text-emerald-700';
  if (status >= 400) return 'text-rose-700';
  return 'text-slate-600';
}
function SafeLink({ href, children }: { href: string; children: ReactNode }) {
  if (!/^https?:\/\//i.test(href)) return <>{children}</>;
  return <a href={href} target="_blank" rel="noreferrer" className="hover:underline">{children}</a>;
}
function textValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return String(value);
  try { return JSON.stringify(value); } catch { return String(value); }
}
function uniqueFactValues(facts: AssetFact[]): AssetFact[] {
  const seen = new Set<string>();
  return facts.filter((fact) => {
    const key = textValue(fact.value).trim().toLowerCase();
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
function PrettyValue({ value, compact = false }: { value: unknown; compact?: boolean }) {
  if (value === null || value === undefined || value === '') return <span className="text-slate-400">—</span>;
  if (typeof value !== 'object') return <span className="break-all">{String(value)}</span>;
  return <pre className={`${compact ? 'max-h-24' : 'max-h-[460px]'} overflow-auto whitespace-pre-wrap break-all rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[11px] leading-5 text-slate-700`}>{JSON.stringify(value, null, 2)}</pre>;
}
function SectionTitle({ children, count }: { children: ReactNode; count?: number }) {
  return <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-900">{children}{count !== undefined && <span className="font-normal text-slate-400">({count})</span>}</h3>;
}
function FactTable({ facts, empty }: { facts: AssetFact[]; empty: string }) {
  if (!facts.length) return <div className="border-y border-slate-100"><EmptyState title={empty} /></div>;
  return (
    <div className="overflow-x-auto border-y border-slate-200">
      <table className="w-full min-w-[650px] text-xs">
        <thead className="bg-slate-50 text-left text-slate-500"><tr><th className="px-3 py-2 font-medium">类型</th><th className="py-2 font-medium">值</th><th className="py-2 font-medium">来源</th><th className="py-2 font-medium">首次发现</th><th className="px-3 py-2 font-medium">最后观测</th></tr></thead>
        <tbody>{facts.map((fact, index) => (
          <tr key={`${fact.name}-${textValue(fact.value)}-${index}`} className="border-t border-slate-100 align-top">
            <td className="px-3 py-2 font-medium text-slate-700">{fact.name}</td><td className="max-w-[320px] py-2 font-mono text-slate-700"><PrettyValue value={fact.value} compact /></td><td className="py-2 font-mono text-[11px] text-slate-500">{fact.source || '—'}</td><td className="whitespace-nowrap py-2 text-slate-500">{fmtTime(fact.first_seen)}</td><td className="whitespace-nowrap px-3 py-2 text-slate-500">{fmtTime(fact.last_seen)}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

export function AssetLibraryDrawer({ host, detail, loading, error, onClose }: { host: string; detail: LibraryDetail | null; loading: boolean; error: string; onClose: () => void }) {
  const [tab, setTab] = useState<DetailTab>('overview');
  useEffect(() => setTab('overview'), [host]);
  useEffect(() => {
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKeyDown = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKeyDown);
    return () => { document.body.style.overflow = previous; window.removeEventListener('keydown', onKeyDown); };
  }, [onClose]);

  const summary = detail?.summary;
  const paths = detail?.paths || [];
  const externalUrls = detail?.external_urls || [];

  return createPortal((
    <div className="fixed inset-0 z-40 bg-slate-950/40" onMouseDown={onClose}>
      <aside role="dialog" aria-modal="true" aria-label={`${host} 资产详情`} className="ml-auto flex h-full w-full flex-col bg-white shadow-xl md:w-[72vw] md:min-w-[700px] md:max-w-[1180px]" onMouseDown={(event) => event.stopPropagation()}>
        <header className="flex min-h-13 shrink-0 items-center justify-between gap-3 border-b border-slate-200 px-4 sm:px-5">
          <div className="min-w-0 py-2"><div className="truncate font-mono text-sm font-semibold text-slate-900">{host}</div>{summary && <div className="mt-0.5 truncate text-[11px] text-slate-500">{summary.ip || 'IP 未知'} · {summary.source || '来源未知'} · {fmtTime(summary.last_seen)}</div>}</div>
          <button autoFocus type="button" title="关闭" aria-label="关闭详情" onClick={onClose} className="shrink-0 p-1 text-slate-400 hover:text-slate-700"><X size={18} /></button>
        </header>
        <nav className="no-scrollbar flex shrink-0 overflow-x-auto border-b border-slate-200 px-2 sm:px-4" aria-label="资产详情视图">
          {TABS.map((item) => { const Icon = item.icon; return <button key={item.id} type="button" onClick={() => setTab(item.id)} className={`flex h-10 shrink-0 items-center gap-1.5 border-b-2 px-3 text-xs ${tab === item.id ? 'border-blue-600 font-medium text-blue-700' : 'border-transparent text-slate-500 hover:text-slate-800'}`}><Icon size={14} /> {item.label}</button>; })}
        </nav>
        <div className="min-h-0 flex-1 overflow-y-auto">
          {loading && !detail ? <LoadingBlock label="正在加载站点情报…" /> : error && !detail ? <div className="p-5"><ErrorBanner message={error} /></div> : summary && detail ? (
            <div className="px-4 py-4 sm:px-5">
              {error && <div className="mb-4"><ErrorBanner message={error} /></div>}
              {tab === 'overview' && <OverviewTab detail={detail} />}
              {tab === 'rules' && <RuleMatchesTab detail={detail} />}
              {tab === 'links' && <LinksTab detail={detail} />}
              {tab === 'javascript' && <JavascriptTab detail={detail} />}
              {tab === 'services' && <div className="space-y-7"><section><SectionTitle count={detail.services.length}>开放服务</SectionTitle><FactTable facts={detail.services} empty="暂无服务记录" /></section><section><SectionTitle count={detail.technologies.length}>技术识别</SectionTitle><FactTable facts={detail.technologies} empty="暂无技术识别记录" /></section></div>}
              {tab === 'dns' && <div className="space-y-7"><section><SectionTitle count={detail.dns_records.length}>DNS 记录</SectionTitle><FactTable facts={detail.dns_records} empty="暂无 DNS 记录" /></section><section><SectionTitle count={detail.certificates.length}>证书</SectionTitle><FactTable facts={detail.certificates} empty="暂无证书记录" /></section></div>}
              {tab === 'history' && <HistoryTab detail={detail} />}
              {tab === 'raw' && <RawTab detail={detail} />}
            </div>
          ) : null}
        </div>
      </aside>
    </div>
  ), document.body);
}

function OverviewTab({ detail }: { detail: LibraryDetail }) {
  const summary = detail.summary;
  const javascriptCount = detail.javascript?.filter((item) => item.is_key).length ?? summary.javascript_count ?? 0;
  return <div className="space-y-6">
    <section><div className="grid grid-cols-2 border-y border-slate-200 sm:grid-cols-3 lg:grid-cols-7">{[
      ['首次发现', fmtTime(summary.first_seen)], ['最后观测', fmtTime(summary.last_seen)], ['数据来源', detail.sources.length], ['变化事件', summary.change_count ?? detail.changes.length], ['路径', summary.path_count], ['关键 JS', javascriptCount], ['规则命中', summary.rule_match_count ?? detail.rule_matches?.length ?? 0],
    ].map(([label, value], index) => <div key={String(label)} className={`px-3 py-3 ${index > 0 ? 'border-l border-slate-100' : ''}`}><div className="text-[11px] text-slate-500">{label}</div><div className="mt-1 truncate text-sm font-medium text-slate-800">{value}</div></div>)}</div></section>
    <section><SectionTitle>站点信息</SectionTitle><div className="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-3">{[
      ['URL', summary.url || summary.host], ['标题', summary.title], ['状态码', summary.status_code], ['IP', summary.ip], ['Server', summary.server], ['响应长度', fmtBytes(summary.body_size)], ['厂商', summary.vendor_name], ['根域', summary.scope_domain || summary.domain], ['资产记录', summary.asset_ids?.length || 1],
    ].map(([label, value]) => <div key={String(label)} className="min-w-0"><div className="mb-0.5 text-[11px] text-slate-500">{label}</div><div className="break-all text-slate-800">{label === 'URL' && typeof value === 'string' ? <SafeLink href={value}><span className="font-mono text-xs text-blue-700">{value}</span></SafeLink> : value == null || value === '' ? '—' : String(value)}</div></div>)}</div>
      <div className="mt-4 flex flex-wrap items-center gap-1.5"><span className={riskClass(String(summary.risk))}>{RISK_LABEL[String(summary.risk)] || summary.risk}</span>{asList(summary.tags).map((tag) => <span key={`tag-${tag}`} className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600">{tag}</span>)}{uniqueFactValues(detail.technologies).map((technology, index) => <span key={`${technology.name}-${textValue(technology.value)}-${index}`} className="rounded bg-blue-50 px-1.5 py-0.5 text-[11px] text-blue-700">{textValue(technology.value)}</span>)}</div>
    </section>
    <section><SectionTitle count={detail.sources.length}>观测来源</SectionTitle>{detail.sources.length === 0 ? <EmptyState title="暂无来源记录" /> : <div className="overflow-x-auto border-y border-slate-200"><table className="w-full min-w-[560px] text-xs"><thead className="bg-slate-50 text-left text-slate-500"><tr><th className="px-3 py-2 font-medium">来源</th><th className="font-medium">观测次数</th><th className="font-medium">首次发现</th><th className="px-3 font-medium">最后观测</th></tr></thead><tbody>{detail.sources.map((source) => <tr key={source.source} className="border-t border-slate-100"><td className="px-3 py-2 font-mono text-slate-700">{source.source}</td><td className="tabular-nums text-slate-600">{source.seen_count}</td><td className="text-slate-500">{fmtTime(source.first_seen)}</td><td className="px-3 text-slate-500">{fmtTime(source.last_seen)}</td></tr>)}</tbody></table></div>}</section>
  </div>;
}

type PathSortKey = 'path' | 'status_code' | 'title' | 'body_size' | 'risk' | 'last_seen';
type PathSort = { key: PathSortKey; dir: 'asc' | 'desc' };

// 状态码分档筛选。「未探测」是这里最要紧的一档：路径表里绝大多数行是 Ghost 从页面
// 和 JS 里提取出来的地址，它只记了 URL、没真发过请求，所以状态和长度都是空的。
// 不写清楚的话，满屏的「—」看起来像是数据丢了。
const PATH_STATUS_BUCKETS: Array<{ id: string; label: string; hit: (code: number | null) => boolean }> = [
  { id: 'all', label: '全部状态', hit: () => true },
  { id: 'unprobed', label: '未探测', hit: (code) => code == null },
  { id: 'probed', label: '已探测', hit: (code) => code != null },
  { id: '2xx', label: '2xx 正常', hit: (code) => code != null && code >= 200 && code < 300 },
  { id: '3xx', label: '3xx 跳转', hit: (code) => code != null && code >= 300 && code < 400 },
  { id: '4xx', label: '4xx 客户端', hit: (code) => code != null && code >= 400 && code < 500 },
  { id: '5xx', label: '5xx 服务端', hit: (code) => code != null && code >= 500 },
];

// 排序里把「没有值」一律当成最小 —— 降序时未探测的沉到底部，升序时浮到顶部，
// 两个方向都有用：想看结果就降序，想看还没打的就升序。
const LOWEST = Number.NEGATIVE_INFINITY;

function comparePaths(a: LibraryPath, b: LibraryPath, key: PathSortKey): number {
  switch (key) {
    case 'status_code': return (a.status_code ?? LOWEST) - (b.status_code ?? LOWEST);
    case 'body_size': return (a.body_size ?? LOWEST) - (b.body_size ?? LOWEST);
    case 'risk': return (RISK_ORDER[String(a.risk)] ?? 0) - (RISK_ORDER[String(b.risk)] ?? 0);
    case 'title': return (a.title || '').localeCompare(b.title || '', 'zh');
    case 'last_seen': return String(a.last_seen || '').localeCompare(String(b.last_seen || ''));
    default: return (a.path || '').localeCompare(b.path || '');
  }
}

function PathTh({ label, sortKey, sort, onSort, className = '' }: {
  label: string;
  sortKey: PathSortKey;
  sort: PathSort;
  onSort: (key: PathSortKey) => void;
  className?: string;
}) {
  const active = sort.key === sortKey;
  const Icon = !active ? ChevronsUpDown : sort.dir === 'asc' ? ChevronUp : ChevronDown;
  return (
    <th className={className} aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        title={`按${label}排序`}
        className={`inline-flex items-center gap-0.5 font-medium ${active ? 'text-slate-800' : 'text-slate-500 hover:text-slate-800'}`}
      >
        {label}
        <Icon size={12} className={active ? 'text-blue-600' : 'text-slate-300'} />
      </button>
    </th>
  );
}

// 路径整行都可能被 truncate 截掉尾巴，而同站路径往往前缀一模一样（比如一串
// /unisso/login.action?service=... 只有 query 不同），所以 title 必须给完整 URL，
// 否则光看表格根本分不出哪行是哪行。
function PathCell({ item }: { item: LibraryPath }) {
  const text = item.path || '/';
  const href = (item.url || '').trim();
  if (!/^https?:\/\//i.test(href)) {
    return <span className="block truncate font-mono text-slate-700" title={text}>{text}</span>;
  }
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={`在新标签打开 ${href}`}
      className="group flex min-w-0 items-center gap-1 font-mono text-blue-700 hover:underline"
    >
      <span className="truncate">{text}</span>
      <ExternalLink size={10} className="shrink-0 text-slate-300 group-hover:text-blue-700" />
    </a>
  );
}

function PathsSection({ paths }: { paths: LibraryPath[] }) {
  const [sort, setSort] = useState<PathSort>({ key: 'last_seen', dir: 'desc' });
  const [bucket, setBucket] = useState('all');
  const [risk, setRisk] = useState('all');
  const [keyword, setKeyword] = useState('');

  // 风险下拉只列这批数据里真出现过的值，按危险程度从高到低排。
  const riskOptions = useMemo(
    () => [...new Set(paths.map((item) => String(item.risk || 'info')))]
      .sort((a, b) => (RISK_ORDER[b] ?? 0) - (RISK_ORDER[a] ?? 0)),
    [paths],
  );
  const unprobed = useMemo(() => paths.filter((item) => item.status_code == null).length, [paths]);

  const visible = useMemo(() => {
    const test = (PATH_STATUS_BUCKETS.find((item) => item.id === bucket) ?? PATH_STATUS_BUCKETS[0]).hit;
    const needle = keyword.trim().toLowerCase();
    const filtered = paths.filter((item) => {
      if (!test(item.status_code)) return false;
      if (risk !== 'all' && String(item.risk || 'info') !== risk) return false;
      if (!needle) return true;
      // 路径和标题一起匹配：找后台时「admin」命中路径，「登录」命中标题。
      return `${item.path || ''} ${item.title || ''}`.toLowerCase().includes(needle);
    });
    const sign = sort.dir === 'asc' ? 1 : -1;
    return filtered.sort((a, b) => sign * comparePaths(a, b, sort.key));
  }, [paths, bucket, risk, keyword, sort]);

  function onSort(key: PathSortKey) {
    // 点同一列切方向，换列则从降序开始（时间/状态/长度都是大的更有看头）。
    setSort((prev) => (prev.key === key
      ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' }
      : { key, dir: 'desc' }));
  }

  if (paths.length === 0) {
    return <section>
      <SectionTitle count={0}>目录与路径</SectionTitle>
      <div className="border-y border-slate-100"><EmptyState title="暂无路径记录" /></div>
    </section>;
  }

  return <section>
    <SectionTitle count={paths.length}>目录与路径</SectionTitle>
    {unprobed > 0 && (
      <p className="mb-2 rounded border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] leading-5 text-amber-800">
        其中 <strong className="font-mono">{unprobed}</strong> 条只记录了地址、没有发过请求，所以状态码和长度是空的
        —— 这些是从页面和 JS 里提取出来的链接。点路径可以在新标签手动打开。
      </p>
    )}
    <div className="mb-2 flex flex-wrap items-center gap-2">
      <Field
        className="min-w-[180px] flex-1 py-1 font-mono text-xs"
        placeholder="筛路径或标题，如 admin / 登录"
        value={keyword}
        onChange={(event) => setKeyword(event.target.value)}
      />
      <Select className="py-1 text-xs" value={bucket} onChange={(event) => setBucket(event.target.value)}>
        {PATH_STATUS_BUCKETS.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
      </Select>
      <Select className="py-1 text-xs" value={risk} onChange={(event) => setRisk(event.target.value)}>
        <option value="all">全部风险</option>
        {riskOptions.map((item) => <option key={item} value={item}>{RISK_LABEL[item] || item}</option>)}
      </Select>
      <span className="text-[11px] tabular-nums text-slate-500">
        {visible.length === paths.length ? `${paths.length} 条` : `${visible.length} / ${paths.length} 条`}
      </span>
      {(keyword || bucket !== 'all' || risk !== 'all') && (
        <button
          type="button"
          onClick={() => { setKeyword(''); setBucket('all'); setRisk('all'); }}
          className="text-[11px] text-blue-700 hover:underline"
        >
          清除筛选
        </button>
      )}
    </div>
    {visible.length === 0 ? (
      <div className="border-y border-slate-100"><EmptyState title="没有符合条件的路径" desc="放宽筛选条件再看看。" /></div>
    ) : (
      <div className="overflow-x-auto border-y border-slate-200">
        <table className="w-full min-w-[720px] text-xs">
          <thead className="bg-slate-50 text-left text-slate-500">
            <tr>
              <PathTh className="px-3 py-2" label="路径" sortKey="path" sort={sort} onSort={onSort} />
              <PathTh label="状态" sortKey="status_code" sort={sort} onSort={onSort} />
              <PathTh label="标题" sortKey="title" sort={sort} onSort={onSort} />
              <PathTh label="长度" sortKey="body_size" sort={sort} onSort={onSort} />
              <PathTh label="风险" sortKey="risk" sort={sort} onSort={onSort} />
              <th className="font-medium">来源</th>
              <PathTh className="px-3" label="最后观测" sortKey="last_seen" sort={sort} onSort={onSort} />
            </tr>
          </thead>
          <tbody>{visible.map((path, index) => <tr key={`${path.url || path.path}-${index}`} className="border-t border-slate-100">
            <td className="max-w-[300px] px-3 py-2"><PathCell item={path} /></td>
            <td className={`tabular-nums ${statusClass(path.status_code)}`}>{path.status_code ?? '—'}</td>
            <td className="max-w-[180px] truncate text-slate-600" title={path.title || undefined}>{path.title || '—'}</td>
            <td className="whitespace-nowrap text-slate-500">{fmtBytes(path.body_size)}</td>
            <td><span className={riskClass(String(path.risk))}>{RISK_LABEL[String(path.risk)] || path.risk}</span></td>
            <td className="font-mono text-[11px] text-slate-400">{path.source}</td>
            <td className="whitespace-nowrap px-3 text-slate-500">{fmtTime(path.last_seen)}</td>
          </tr>)}</tbody>
        </table>
      </div>
    )}
  </section>;
}

function LinksTab({ detail }: { detail: LibraryDetail }) {
  return <div className="space-y-7">
    <PathsSection paths={detail.paths} />
    <section><SectionTitle count={detail.external_urls.length}>外链情报</SectionTitle>{detail.external_urls.length === 0 ? <div className="border-y border-slate-100"><EmptyState title="暂无外部 URL" /></div> : <ul className="divide-y divide-slate-100 border-y border-slate-200">{detail.external_urls.map((item, index) => <li key={`${item.url}-${index}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-xs"><SafeLink href={item.url}><span className="flex min-w-0 items-center gap-1 font-mono text-blue-700"><span className="break-all">{item.url}</span><ExternalLink size={11} className="shrink-0" /></span></SafeLink><div className="ml-auto flex shrink-0 items-center gap-2"><span className="text-[11px] text-slate-400">{item.source}</span><span className="rounded border border-slate-200 px-1.5 py-0.5 text-[11px] text-slate-500">{item.relation === 'same_domain' ? '同根域' : '外部'}</span><span className="hidden text-[11px] text-slate-400 sm:inline">{fmtTime(item.last_seen)}</span></div></li>)}</ul>}</section>
  </div>;
}

const RULE_COLOR_CLASS: Record<string, string> = {
  red: 'bg-red-500', orange: 'bg-orange-500', yellow: 'bg-yellow-400', green: 'bg-emerald-500',
  cyan: 'bg-cyan-500', blue: 'bg-blue-500', purple: 'bg-violet-500', gray: 'bg-slate-400',
};

function matchLocation(match: RuleMatch): string {
  return match.url || match.host || match.ip || '—';
}

function RuleMatchesTab({ detail }: { detail: LibraryDetail }) {
  const matches = detail.rule_matches || [];
  if (matches.length === 0) return <div className="border-y border-slate-100"><EmptyState title="暂无规则命中" desc="当前资产没有信息收集工具上报的 HaE 规则命中。" /></div>;
  const groups = new Map<string, RuleMatch[]>();
  for (const match of matches) {
    const name = match.group_name || '未分组';
    const items = groups.get(name) || [];
    items.push(match);
    groups.set(name, items);
  }
  return <div className="space-y-6">
    <div className="flex flex-wrap items-center gap-x-5 gap-y-1 border-y border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-500">
      <span>命中 <strong className="ml-1 font-mono text-slate-800">{matches.length}</strong></span>
      <span>规则 <strong className="ml-1 font-mono text-slate-800">{new Set(matches.map((item) => item.rule_key || item.rule_id)).size}</strong></span>
      <span>分组 <strong className="ml-1 font-mono text-slate-800">{groups.size}</strong></span>
    </div>
    {[...groups.entries()].map(([group, items]) => <section key={group}>
      <SectionTitle count={items.length}>{group}</SectionTitle>
      <div className="divide-y divide-slate-100 border-y border-slate-200">
        {items.map((match) => {
          const contextAvailable = match.context !== null && match.context !== undefined && match.context !== '';
          return <article key={match.id} className="grid min-w-0 gap-x-5 gap-y-2 py-3 text-xs md:grid-cols-[minmax(0,1fr)_150px_150px]">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`h-2.5 w-2.5 shrink-0 rounded-sm ${RULE_COLOR_CLASS[match.color || ''] || 'bg-slate-400'}`} aria-hidden="true" />
                <span className="font-medium text-slate-800">{match.rule_name || match.rule_key}</span>
                {match.protected && <span className="rounded bg-rose-50 px-1.5 py-0.5 text-[10px] text-rose-700">受保护</span>}
              </div>
              <div className="mt-2 max-h-24 overflow-auto whitespace-pre-wrap break-all rounded border border-slate-200 bg-slate-50 px-2.5 py-2 font-mono text-[11px] leading-5 text-slate-700">{match.matched_value || '—'}</div>
              {contextAvailable && <details className="mt-2">
                <summary className="cursor-pointer text-[11px] font-medium text-blue-700">查看命中上下文</summary>
                <div className="mt-2"><PrettyValue value={match.context} compact /></div>
              </details>}
            </div>
            <div className="min-w-0 text-[11px] text-slate-500">
              <div className="text-[10px] text-slate-400">位置 / Scope</div>
              <div className="mt-1 break-all font-mono text-slate-600" title={matchLocation(match)}>{matchLocation(match)}</div>
              <span className="mt-1.5 inline-block rounded border border-slate-200 px-1.5 py-0.5">{match.scope || match.rule_scope || 'unknown'}</span>
            </div>
            <div className="min-w-0 text-[11px] text-slate-500">
              <div className="text-[10px] text-slate-400">来源 / 观测时间</div>
              <div className="mt-1 truncate font-mono" title={match.source}>{match.source || '—'}</div>
              <div className="mt-1 whitespace-nowrap">{fmtTime(match.observed_at)}</div>
            </div>
          </article>;
        })}
      </div>
    </section>)}
  </div>;
}

const JAVASCRIPT_KIND_LABELS: Record<string, string> = {
  classic: '普通脚本',
  module: 'ES Module',
  unknown: '未知',
  entry: '入口',
  runtime: '运行时',
  config: '配置',
  chunk: '业务分包',
  vendor: '第三方依赖',
  sourcemap: 'SourceMap',
  other: '其他',
};

const JAVASCRIPT_REASON_LABELS: Record<string, string> = {
  'explicit important marker': '工具标记为重要',
  'configuration or environment bundle': '配置或环境脚本',
  'entry or application bundle': '入口或应用脚本',
  'runtime bundle': '运行时脚本',
  'source map reported': '已上报 SourceMap',
};

function reasonLabel(reason: string) {
  if(reason==='reference only; content not verified')return '仅引用，尚未验证脚本内容';
  const endpoint = /^(\d+) API endpoints? reported$/i.exec(reason);
  if (endpoint) return `${endpoint[1]} 个 API 接口`;
  return JAVASCRIPT_REASON_LABELS[reason] || reason;
}

function scoreClass(score: number) {
  if (score >= 80) return 'border-rose-200 bg-rose-50 text-rose-700';
  if (score >= 60) return 'border-amber-200 bg-amber-50 text-amber-700';
  return 'border-slate-200 bg-slate-50 text-slate-700';
}

function ScoreReasons({ item }: { item: JavascriptAsset }) {
  return <div className="min-w-0">
    <div className="flex flex-wrap items-center gap-1.5">
      <span className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums ${scoreClass(item.key_score)}`}>{item.key_score}</span>
      {item.endpoint_count > 0 && <span className="text-[10px] text-slate-400">接口 {item.endpoint_count}</span>}
    </div>
    <div className="mt-1 flex flex-wrap gap-1">
      {(item.reasons || []).length === 0 ? <span className="text-[11px] text-slate-400">—</span> : item.reasons.map((reason, index) => <span key={`${reason}-${index}`} className="max-w-full break-all rounded bg-slate-100 px-1.5 py-0.5 text-[10px] leading-4 text-slate-600">{reasonLabel(reason)}</span>)}
    </div>
  </div>;
}

function JavascriptIdentity({ item }: { item: JavascriptAsset }) {
  return <div className="min-w-0">
    <div className="truncate font-mono text-xs font-medium text-slate-800" title={item.file_name || item.url}>{item.file_name || '未命名脚本'}</div>
    {item.noise_reason && <span className="mt-1 inline-block rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-500">已降噪 · {({html_response:'HTML 响应',fetch_failed:'请求失败',recursive_path:'循环路径',non_javascript_response:'非脚本响应',third_party_library:'第三方通用库',generic_library:'通用依赖库',duplicate_content:'同内容重复记录'} as Record<string,string>)[item.noise_reason]||item.noise_reason}</span>}
    <SafeLink href={item.url}>
      <span className="mt-1 flex min-w-0 items-start gap-1 font-mono text-[11px] leading-4 text-blue-700" title={item.url}>
        <span className="min-w-0 break-all">{item.url}</span><ExternalLink size={10} className="mt-0.5 shrink-0" />
      </span>
    </SafeLink>
  </div>;
}

function SourceMapLink({ url }: { url: string | null }) {
  if (!url) return <span className="text-slate-400">—</span>;
  return <SafeLink href={url}><span className="inline-flex max-w-full items-center gap-1 font-mono text-[11px] text-blue-700" title={url}><span className="truncate">已上报</span><ExternalLink size={10} className="shrink-0" /></span></SafeLink>;
}

function JavascriptVersions({ item }: { item: JavascriptAsset }) {
  const versions = item.versions || [];
  if (versions.length === 0) return <div className="text-[11px] text-slate-400">暂无版本历史</div>;
  return <details>
    <summary className="cursor-pointer text-[11px] font-medium text-blue-700">版本历史 ({versions.length})</summary>
    <div className="mt-2 overflow-x-auto border-y border-slate-100">
      <table className="w-full min-w-[520px] text-[11px]">
        <thead className="bg-slate-50 text-left text-slate-400"><tr><th className="px-2 py-1.5 font-medium">观测时间</th><th className="font-medium">大小</th><th className="px-2 font-medium">内容 Hash</th></tr></thead>
        <tbody>{versions.map((version) => <tr key={version.id} className="border-t border-slate-100"><td className="whitespace-nowrap px-2 py-1.5 text-slate-500">{fmtTime(version.observed_at)}</td><td className="whitespace-nowrap text-slate-500">{fmtBytes(version.size)}</td><td className="max-w-[360px] truncate px-2 font-mono text-slate-600" title={version.content_hash || undefined}>{version.content_hash || '—'}</td></tr>)}</tbody>
      </table>
    </div>
  </details>;
}

function JavascriptTab({ detail }: { detail: LibraryDetail }) {
  const [showAll,setShowAll]=useState(false);
  const reported = detail.javascript || [];
  const items = reported.filter((item) => showAll || (item.is_key && !item.noise_reason));
  const versionCount = items.reduce((total, item) => total + (item.versions?.length || 0), 0);
  if (items.length === 0) return <section><label className="mb-3 flex items-center gap-2 text-xs text-slate-500"><input type="checkbox" checked={showAll} onChange={e=>setShowAll(e.target.checked)}/>查看全部上报（含已降噪记录）</label><div className="border-y border-slate-100"><EmptyState title="暂无关键 JS 记录" desc="可切换查看全部上报及降噪原因。" /></div></section>;

  return <section>
    <label className="mb-3 flex items-center gap-2 text-xs text-slate-500"><input type="checkbox" checked={showAll} onChange={e=>setShowAll(e.target.checked)}/>查看全部上报（含已降噪记录）</label>
    <div className="mb-3 flex flex-wrap items-center gap-x-5 gap-y-1 border-y border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-500">
      <span>{showAll?'显示记录':'关键 JS'} <strong className="ml-1 font-mono text-slate-800">{items.length}</strong></span>
      <span>版本快照 <strong className="ml-1 font-mono text-slate-800">{versionCount}</strong></span>
      {reported.length > items.length && <span>全部上报 <strong className="ml-1 font-mono text-slate-800">{reported.length}</strong></span>}
    </div>

    <div className="space-y-3 md:hidden">
      {items.map((item) => <article key={item.id} className="overflow-hidden border-y border-slate-200 py-3">
        <JavascriptIdentity item={item} />
        <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
          <div><div className="mb-1 text-[10px] text-slate-400">类型</div><span className="rounded border border-slate-200 px-1.5 py-0.5 text-[11px] text-slate-600" title={item.kind}>{JAVASCRIPT_KIND_LABELS[item.kind] || item.kind || '其他'}</span></div>
          <div><div className="mb-1 text-[10px] text-slate-400">大小</div><div className="text-slate-600">{fmtBytes(item.size)}</div></div>
          <div className="col-span-2"><div className="mb-1 text-[10px] text-slate-400">关键评分与原因</div><ScoreReasons item={item} /></div>
          <div className="min-w-0"><div className="mb-1 text-[10px] text-slate-400">来源</div><div className="truncate font-mono text-[11px] text-slate-600">{item.source || '—'}</div></div>
          <div className="min-w-0"><div className="mb-1 text-[10px] text-slate-400">SourceMap</div><SourceMapLink url={item.sourcemap_url} /></div>
          <div className="col-span-2 min-w-0"><div className="mb-1 text-[10px] text-slate-400">内容 Hash</div><div className="break-all font-mono text-[11px] text-slate-600">{item.content_hash || '—'}</div></div>
          <div><div className="mb-1 text-[10px] text-slate-400">首次发现</div><div className="text-[11px] text-slate-500">{fmtTime(item.first_seen)}</div></div>
          <div><div className="mb-1 text-[10px] text-slate-400">最后观测</div><div className="text-[11px] text-slate-500">{fmtTime(item.last_seen)}</div></div>
          <div className="col-span-2"><JavascriptVersions item={item} /></div>
        </div>
      </article>)}
    </div>

    <div className="hidden overflow-x-auto border-y border-slate-200 md:block">
      <table className="w-full min-w-[940px] text-xs">
        <thead className="bg-slate-50 text-left text-slate-500"><tr><th className="w-[29%] px-3 py-2 font-medium">文件 / URL</th><th className="font-medium">类型</th><th className="w-[22%] font-medium">关键评分与原因</th><th className="font-medium">大小 / Hash</th><th className="font-medium">来源</th><th className="font-medium">首次 / 最后观测</th><th className="px-3 font-medium">SourceMap</th></tr></thead>
        <tbody>{items.map((item) => <Fragment key={item.id}>
          <tr className="border-t border-slate-100 align-top">
            <td className="px-3 py-2"><JavascriptIdentity item={item} /></td>
            <td className="py-2"><span className="whitespace-nowrap rounded border border-slate-200 px-1.5 py-0.5 text-[11px] text-slate-600" title={item.kind}>{JAVASCRIPT_KIND_LABELS[item.kind] || item.kind || '其他'}</span></td>
            <td className="py-2 pr-3"><ScoreReasons item={item} /></td>
            <td className="max-w-[170px] py-2 pr-3"><div className="whitespace-nowrap text-slate-500">{fmtBytes(item.size)}</div><div className="mt-1 truncate font-mono text-[10px] text-slate-400" title={item.content_hash || undefined}>{item.content_hash || '—'}</div></td>
            <td className="max-w-[110px] truncate py-2 pr-3 font-mono text-[11px] text-slate-500" title={item.source}>{item.source || '—'}</td>
            <td className="whitespace-nowrap py-2 pr-3 text-[11px] text-slate-500"><div>{fmtTime(item.first_seen)}</div><div className="mt-1">{fmtTime(item.last_seen)}</div></td>
            <td className="max-w-[110px] px-3 py-2"><SourceMapLink url={item.sourcemap_url} /></td>
          </tr>
          <tr className="border-t border-slate-50"><td colSpan={7} className="bg-slate-50/50 px-3 py-1.5"><JavascriptVersions item={item} /></td></tr>
        </Fragment>)}</tbody>
      </table>
    </div>
  </section>;
}

function HistoryTab({ detail }: { detail: LibraryDetail }) {
  return <div className="space-y-7">
    <section><SectionTitle count={detail.changes.length}>字段变化</SectionTitle>{detail.changes.length === 0 ? <div className="border-y border-slate-100"><EmptyState title="暂无变化记录" /></div> : <div className="divide-y divide-slate-100 border-y border-slate-200">{detail.changes.map((change) => <div key={change.id} className="grid gap-2 py-3 text-xs sm:grid-cols-[140px_100px_minmax(0,1fr)]"><div className="text-slate-500"><div className="flex items-center gap-1"><Clock3 size={12} />{fmtTime(change.detected_at)}</div><div className="mt-1 font-mono text-[11px] text-slate-400">{change.source}</div></div><div className="font-medium text-slate-700">{CHANGE_LABELS[change.field_name] || change.field_name}</div><div className="grid min-w-0 gap-2 sm:grid-cols-2"><div><div className="mb-1 text-[10px] text-slate-400">变化前</div><PrettyValue value={change.old_value} compact /></div><div><div className="mb-1 text-[10px] text-slate-400">变化后</div><PrettyValue value={change.new_value} compact /></div></div></div>)}</div>}</section>
    <section><SectionTitle count={detail.observations.length}>观测快照</SectionTitle>{detail.observations.length === 0 ? <div className="border-y border-slate-100"><EmptyState title="暂无观测快照" /></div> : <div className="overflow-x-auto border-y border-slate-200"><table className="w-full min-w-[760px] text-xs"><thead className="bg-slate-50 text-left text-slate-500"><tr><th className="px-3 py-2 font-medium">时间</th><th className="font-medium">来源</th><th className="font-medium">状态</th><th className="font-medium">IP / 服务</th><th className="font-medium">标题</th><th className="px-3 font-medium">响应长度</th></tr></thead><tbody>{detail.observations.map((item) => <tr key={item.id} className="border-t border-slate-100"><td className="whitespace-nowrap px-3 py-2 text-slate-500">{fmtTime(item.observed_at)}</td><td className="font-mono text-slate-500">{item.source}</td><td className={statusClass(item.status_code)}>{item.status_code ?? '—'}</td><td className="font-mono text-slate-600">{item.ip || '—'}{item.port ? `:${item.port}/${item.protocol || 'tcp'}` : ''}</td><td className="max-w-[240px] truncate text-slate-700">{item.title || '—'}</td><td className="px-3 text-slate-500">{fmtBytes(item.body_size)}</td></tr>)}</tbody></table></div>}</section>
  </div>;
}

function RawTab({ detail }: { detail: LibraryDetail }) {
  return <section><SectionTitle count={detail.raw_samples.length}>原始样本</SectionTitle>{detail.raw_samples.length === 0 ? <div className="border-y border-slate-100"><EmptyState title="暂无原始样本" /></div> : <div className="divide-y divide-slate-200 border-y border-slate-200">{detail.raw_samples.map((sample, index) => <details key={`${sample.observation_id || sample.asset_id}-${index}`} className="group py-2" open={index === 0}><summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 px-2 py-1 text-xs text-slate-600"><Braces size={13} className="text-slate-400" /><span className="font-mono">{sample.source}</span><span>{fmtTime(sample.observed_at)}</span><span className="ml-auto text-[11px] text-slate-400">asset #{sample.asset_id}</span></summary><div className="mt-1 px-2"><PrettyValue value={sample.raw} /></div></details>)}</div>}</section>;
}
