import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ArrowDown, ArrowUp, Download, ExternalLink, SquareCode, Upload, X } from 'lucide-react';
import { api, download, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import type { ImportResult, LibraryDetail, LibraryRow, LibraryStats, PageResult, Vendor } from '../types';
import { RISK_LABEL, TYPE_LABEL, fmtBytes, fmtTime, siteUrl } from '../lib';
import { getVendors, invalidateScopes, invalidateVendors } from '../referenceData';
import { PAGE_SIZES, Pager } from '../components/Pager';
import { AssetLibraryDrawer } from '../components/AssetLibraryDrawer';
import { AssetBulkActions } from '../components/AssetBulkActions';
import { SearchSyntaxHelp } from '../components/SearchSyntaxHelp';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, PageHeader, Panel, Select } from '../components/ui';
import { ScopeSelect } from '../components/ScopeSelect';

const TYPES = ['web', 'domain', 'subdomain', 'ip', 'port', 'service', 'cert', 'company', 'email', 'leak', 'other'];
const RISKS = ['critical', 'high', 'medium', 'low', 'info'];
const SCOPE_FILTER_LEADING = [{ value: '', label: '全部根域' }];

function riskClass(r?: string) {
  return `risk-${r || 'info'} text-[11px] px-1.5 py-0.5 rounded`;
}

function clampSize(n: number) {
  return (PAGE_SIZES as readonly number[]).includes(n) ? n : 30;
}

function positivePage(value: string | null) {
  const parsed = Number(value || 1);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : 1;
}

// 延迟加载的统计列：还没回来时占位，别用 0 顶替 —— 0 是个看起来合理的错值。
function StatCell({ value, loading }: { value: number | null | undefined; loading: boolean }) {
  if (typeof value === 'number') return <>{value}</>;
  return <span className="text-slate-300">{loading ? '···' : '—'}</span>;
}

// 子域名一格要同时担两件事：整行点击打开情报抽屉，域名本身点开真站点。
// 所以链接上要把 click/keydown 都拦下来，否则点一次既跳转又弹抽屉。
// 站点是外部的、且多半是刚扫出来的可疑资产，noopener 必须带上。
function HostLink({ item }: { item: LibraryRow }) {
  const href = siteUrl(item);
  const text = <span className="truncate font-mono text-xs font-medium">{item.host}</span>;
  if (!href) return <div className="truncate font-mono text-xs font-medium text-slate-900">{item.host}</div>;
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={`在新标签打开 ${href}`}
      onClick={(event) => event.stopPropagation()}
      onKeyDown={(event) => event.stopPropagation()}
      className="group inline-flex max-w-full items-center gap-1 text-slate-900 hover:text-accent"
    >
      {text}
      <ExternalLink size={11} className="shrink-0 text-slate-300 group-hover:text-accent" />
    </a>
  );
}

export default function Assets() {
  const { user } = useAuth();
  const canManage = ['admin', 'operator'].includes(String(user?.role));
  const [sp, setSp] = useSearchParams();
  const [data, setData] = useState<PageResult<LibraryRow> | null>(null);
  const [vendors, setVendors] = useState<Vendor[]>([]);
  const [selectedHost, setSelectedHost] = useState<string | null>(null);
  const [detail, setDetail] = useState<LibraryDetail | null>(null);
  const [detailErr, setDetailErr] = useState('');
  const [err, setErr] = useState('');
  const [metaErr, setMetaErr] = useState('');
  const [statsErr, setStatsErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [statsBusy, setStatsBusy] = useState(false);
  const [detailBusy, setDetailBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [impOpen, setImpOpen] = useState(false);
  const [importing, setImporting] = useState(false);
  const [impMsg, setImpMsg] = useState('');
  const [refreshKey, setRefreshKey] = useState(0);
  const [selectedHosts, setSelectedHosts] = useState<Set<string>>(new Set());
  const [bulkMsg, setBulkMsg] = useState('');
  const [syntaxOpen, setSyntaxOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const listRequestId = useRef(0);
  const detailRequest = useRef<AbortController | null>(null);
  const importRequest = useRef<AbortController | null>(null);
  const exportRequest = useRef<AbortController | null>(null);

  const q = sp.get('q') || '';
  const type = sp.get('type') || '';
  const risk = sp.get('risk') || '';
  const vendor_id = sp.get('vendor_id') || '';
  const scope_id = sp.get('scope_id') || '';
  const source = sp.get('source') || '';
  const sort = sp.get('sort') || 'risk';
  const dir = sp.get('dir') === 'asc' ? 'asc' : 'desc';
  const page = positivePage(sp.get('page'));
  const size = clampSize(Number(sp.get('size') || 30));

  const query = useMemo(
    () => ({ q, type, risk, vendor_id, scope_id, source, sort, dir, page, size }),
    [q, type, risk, vendor_id, scope_id, source, sort, dir, page, size],
  );

  useEffect(() => {
    const controller = new AbortController();
    getVendors(controller.signal)
      .then((vendorItems) => setVendors(vendorItems))
      .catch((error: unknown) => {
        if (!isAbortError(error)) setMetaErr(errorMessage(error, '筛选项加载失败'));
      });
    return () => controller.abort();
  }, []);

  // 分两段拉：第一段(stats=defer)只要索引就能给出的字段，几十毫秒就能把表格画出来；
  // 路径数/关键 JS/规则命中/外链数要扫明细表，重的那几页要好几秒，放第二段单独补。
  // 两段共用一个 AbortController 与 requestId：换页/改筛选时旧的两段都会被丢弃。
  useEffect(() => {
    const controller = new AbortController();
    const requestId = ++listRequestId.current;
    const current = () => requestId === listRequestId.current;
    setSelectedHosts(new Set());
    setBusy(true);
    setStatsBusy(false);
    setErr('');
    setStatsErr('');

    void (async () => {
      let result: PageResult<LibraryRow>;
      let listTimedOut=false;
      const listDeadline=setTimeout(()=>{listTimedOut=true;controller.abort();},20000);
      try {
        result = await api<PageResult<LibraryRow>>(
          `/api/asset-library${qs({ ...query, stats: 'defer' })}`,
          { signal: controller.signal },
        );
      } catch (error: unknown) {
        if (current() && (listTimedOut||!isAbortError(error))) setErr(listTimedOut?'资产查询超时，请重试或缩小筛选范围。':errorMessage(error, '资产查询失败'));
        if (current() && (!controller.signal.aborted||listTimedOut)) setBusy(false);
        return;
      } finally {clearTimeout(listDeadline);}
      if (!current()||controller.signal.aborted) return;
      setData(result);
      setBusy(false);
      if (!result.items.length) return;

      setStatsBusy(true);
      let statsTimedOut=false;
      const statsDeadline=setTimeout(()=>{statsTimedOut=true;controller.abort();},30000);
      try {
        const stats = await api<{ items: LibraryStats[] }>('/api/asset-library/stats', {
          method: 'POST',
          signal: controller.signal,
          // 过滤条件要带上：path_count 在没有结构化路径时回落成「匹配行的 URL 数」，
          // 不带条件补回来的数就和筛选结果对不上了。
          body: JSON.stringify({
            hosts: result.items.map((row) => row.host),
            q: q || undefined,
            type: type || undefined,
            risk: risk || undefined,
            vendor_id: vendor_id || undefined,
            scope_id: scope_id || undefined,
            source: source || undefined,
          }),
        });
        if (!current()) return;
        const byHost = new Map(stats.items.map((row) => [row.host, row]));
        setData((prev) => (prev === result
          ? { ...prev, items: prev.items.map((row) => ({ ...row, ...byHost.get(row.host) })) }
          : prev));
      } catch (error: unknown) {
        // 列表本身已经出来了，这里只把几列留空，不要把整页打成错误态。
        if (current() && (statsTimedOut||!isAbortError(error))) setStatsErr(statsTimedOut?'统计列加载超时，资产列表已保留。':errorMessage(error, '统计列加载失败'));
      } finally {
        clearTimeout(statsDeadline);
        if (current() && (!controller.signal.aborted||statsTimedOut)) setStatsBusy(false);
      }
    })();
    return () => controller.abort();
  }, [query, refreshKey, q, type, risk, vendor_id, scope_id, source]);

  useEffect(() => () => {
    detailRequest.current?.abort();
    importRequest.current?.abort();
    exportRequest.current?.abort();
  }, []);

  function set(k: string, v: string) {
    const n = new URLSearchParams(sp);
    if (!v) n.delete(k); else n.set(k, v);
    if (k !== 'page') n.set('page', '1');
    setSp(n);
  }

  async function openDetail(host: string) {
    detailRequest.current?.abort();
    const controller = new AbortController();
    detailRequest.current = controller;
    setSelectedHost(host);
    setDetail(null);
    setDetailErr('');
    setDetailBusy(true);
    try {
      const result = await api<LibraryDetail>(`/api/asset-library/${encodeURIComponent(host)}`, {
        signal: controller.signal,
      });
      setDetail(result);
    } catch (error: unknown) {
      if (!isAbortError(error)) setDetailErr(errorMessage(error, '站点情报加载失败'));
    } finally {
      if (!controller.signal.aborted) setDetailBusy(false);
    }
  }

  const closeDetail = useCallback(() => {
    detailRequest.current?.abort();
    setDetailBusy(false);
    setDetailErr('');
    setSelectedHost(null);
    setDetail(null);
  }, []);

  async function exportAssets(format: 'csv' | 'json') {
    exportRequest.current?.abort();
    const controller = new AbortController();
    exportRequest.current = controller;
    setExporting(true);
    setErr('');
    try {
      await download(
        `/api/assets/export${qs({ ...query, format, limit: 20000, page: undefined, size: undefined })}`,
        `assets.${format}`,
        { signal: controller.signal },
      );
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '导出失败'));
    } finally {
      if (!controller.signal.aborted) setExporting(false);
    }
  }

  async function downloadTemplate() {
    exportRequest.current?.abort();
    const controller = new AbortController();
    exportRequest.current = controller;
    setExporting(true);
    setErr('');
    try {
      await download('/api/assets/template.csv', 'assets-template.csv', { signal: controller.signal });
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '模板下载失败'));
    } finally {
      if (!controller.signal.aborted) setExporting(false);
    }
  }

  async function importFile(file: File) {
    if (!canManage) return;
    importRequest.current?.abort();
    const controller = new AbortController();
    importRequest.current = controller;
    setImpMsg('');
    setErr('');
    setImporting(true);
    try {
      const text = await file.text();
      if (controller.signal.aborted) return;
      const isCsv = /\.csv$/i.test(file.name) || file.type.includes('csv');
      let body: Record<string, unknown> = { source: 'import' };
      if (isCsv) {
        body = { ...body, format: 'csv', csv: text };
      } else {
        const parsed = JSON.parse(text);
        const items = Array.isArray(parsed) ? parsed : (parsed.items || parsed.assets || []);
        body = { ...body, format: 'json', items };
      }
      const r = await api<ImportResult>('/api/assets/import', {
        method: 'POST',
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      setImpMsg(`导入完成：新增 ${r.inserted ?? 0}，更新 ${r.updated ?? 0}，跳过 ${r.skipped ?? 0}`);
      setRefreshKey((value) => value + 1);
      invalidateVendors();
      invalidateScopes();
      try {
        setVendors(await getVendors(controller.signal));
      } catch (error: unknown) {
        if (!isAbortError(error)) setMetaErr(errorMessage(error, '筛选项刷新失败'));
      }
    } catch (error: unknown) {
      if (!isAbortError(error)) setErr(errorMessage(error, '导入失败'));
    } finally {
      if (!controller.signal.aborted) {
        setImporting(false);
        if (fileRef.current) fileRef.current.value = '';
      }
    }
  }

  const items = data?.items || [];
  const allSelected = items.length > 0 && items.every((item) => selectedHosts.has(item.host));

  function toggleHost(host: string, selected?: boolean) {
    setSelectedHosts((current) => {
      const next = new Set(current);
      const shouldSelect = selected ?? !next.has(host);
      if (shouldSelect) next.add(host); else next.delete(host);
      return next;
    });
  }

  function togglePage() {
    setSelectedHosts((current) => {
      const next = new Set(current);
      if (allSelected) items.forEach((item) => next.delete(item.host));
      else items.forEach((item) => next.add(item.host));
      return next;
    });
  }

  return (
    <div className="min-w-0 space-y-3 [&_select]:min-w-0 [&_select]:max-w-full [&_input]:max-w-full">
      <PageHeader
        title="资产库"
        actions={<a href="/mobile-assets" className="rounded-xl border border-slate-200 px-3 py-2 text-sm text-slate-700">APP / 小程序 / 公众号</a>}
        desc="按子域聚合，一行可能对应多条资产 · 点域名直达站点，点行内其它位置看情报详情"
      />
      <Panel className="space-y-3">
        <div className="grid min-w-0 grid-cols-1 gap-2 md:grid-cols-3 lg:grid-cols-6 [&>*]:min-w-0">
          <Field
            className="lg:col-span-2"
            placeholder="子域 / URL / 标题 / IP，或 title:&quot;后台&quot;"
            defaultValue={q}
            key={q}
            onKeyDown={(e) => {
              if (e.key === 'Enter') set('q', (e.target as HTMLInputElement).value);
            }}
          />
          <Select value={type} onChange={(e) => set('type', e.target.value)}>
            <option value="">全部类型</option>
            {TYPES.map((t) => <option key={t} value={t}>{TYPE_LABEL[t]}</option>)}
          </Select>
          <Select value={risk} onChange={(e) => set('risk', e.target.value)}>
            <option value="">全部风险</option>
            {RISKS.map((t) => <option key={t} value={t}>{RISK_LABEL[t]}</option>)}
          </Select>
          <Select value={vendor_id} onChange={(e) => set('vendor_id', e.target.value)}>
            <option value="">全部厂商</option>
            {vendors.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
          </Select>
          <ScopeSelect
            value={scope_id}
            onChange={(v) => set('scope_id', v)}
            leading={SCOPE_FILTER_LEADING}
          />
        </div>
        <div className="flex flex-wrap gap-2">
          <Field
            placeholder="来源 source"
            defaultValue={source}
            key={'src-' + source}
            onKeyDown={(e) => {
              if (e.key === 'Enter') set('source', (e.target as HTMLInputElement).value);
            }}
          />
          <Select aria-label="排序字段" value={sort} onChange={(e) => set('sort', e.target.value)}>
            <option value="risk">按风险排序</option>
            <option value="last_seen">按最后观测排序</option>
            <option value="path_count">按路径数排序</option>
            <option value="host">按域名排序</option>
          </Select>
          <button
            type="button"
            title={dir === 'desc' ? '当前降序，点击切换升序' : '当前升序，点击切换降序'}
            aria-label={dir === 'desc' ? '切换升序' : '切换降序'}
            onClick={() => set('dir', dir === 'desc' ? 'asc' : 'desc')}
            className="flex h-[34px] w-[34px] items-center justify-center rounded-md border border-slate-200 text-slate-600 hover:bg-slate-50"
          >
            {dir === 'desc' ? <ArrowDown size={14} /> : <ArrowUp size={14} />}
          </button>
          <Btn
            onClick={() => setSyntaxOpen((open) => !open)}
            aria-expanded={syntaxOpen}
            title="查看高级搜索语法"
            className={syntaxOpen ? 'border-blue-400 text-accent' : ''}
          >
            <SquareCode size={13} /> 语法
          </Btn>
          <Btn onClick={() => setSp(new URLSearchParams())}>清空</Btn>
          <div className="ml-auto flex flex-wrap gap-2">
            {canManage && <Btn disabled={importing} onClick={() => setImpOpen(true)}><Upload size={13} /> 导入</Btn>}
            <Btn disabled={exporting} onClick={() => void exportAssets('csv')}><Download size={13} /> 导出 CSV</Btn>
            <Btn disabled={exporting} onClick={() => void exportAssets('json')}><Download size={13} /> 导出 JSON</Btn>
          </div>
        </div>
        {syntaxOpen && (
          <SearchSyntaxHelp
            onPick={(example) => set('q', example)}
            onClose={() => setSyntaxOpen(false)}
          />
        )}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-slate-500">{busy ? '查询中…' : data ? `当前筛选 ${data.total} 个子域` : ''}</div>
          {canManage && selectedHosts.size > 0 && (
            <AssetBulkActions
              hosts={[...selectedHosts]}
              vendors={vendors}
              onClear={() => setSelectedHosts(new Set())}
              onDone={(message) => {
                setBulkMsg(message);
                setSelectedHosts(new Set());
                setRefreshKey((value) => value + 1);
                closeDetail();
              }}
            />
          )}
        </div>
      </Panel>

      <ErrorBanner message={err || metaErr || statsErr} />
      {bulkMsg && <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-700">{bulkMsg}</div>}

      <Panel padded={false}>
        {busy && !data ? (
          <LoadingBlock label="正在聚合资产库…" />
        ) : err && !data ? (
          <EmptyState title="资产列表暂时无法加载" desc="请刷新页面重试，也可以选择厂商或搜索条件后重新查询。"/>
        ) : items.length === 0 ? (
          <EmptyState
            title="没有匹配站点"
            desc="可以导入 CSV/JSON，或通过接入 Token 让 Ghost / HunterX 上报。"
            action={canManage ? <Btn variant="primary" onClick={() => setImpOpen(true)}><Upload size={13} /> 导入资产</Btn> : undefined}
          />
        ) : (
          <>
            <div className="divide-y divide-slate-100 md:hidden">
              {items.map((item) => (
                <div
                  key={item.host}
                  tabIndex={0}
                  role="button"
                  onClick={() => void openDetail(item.host)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter') void openDetail(item.host);
                  }}
                  className={`cursor-pointer px-4 py-3 outline-none hover:bg-slate-50 focus:bg-blue-50 ${selectedHost === item.host ? 'bg-blue-50' : ''}`}
                >
                  <div className="flex min-w-0 items-start gap-3">
                    {canManage && <input type="checkbox" aria-label={`选择 ${item.host}`} checked={selectedHosts.has(item.host)} onClick={(event) => event.stopPropagation()} onChange={(event) => toggleHost(item.host, event.target.checked)} className="mt-0.5 shrink-0" />}
                    <div className="min-w-0 flex-1"><HostLink item={item} /><div className="mt-1 truncate text-xs text-slate-600">{item.title || '—'}</div></div>
                    <span className={riskClass(String(item.risk))}>{RISK_LABEL[String(item.risk)] || item.risk}</span>
                  </div>
                  <div className={`mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-400 ${canManage ? 'pl-6' : ''}`}><span>{fmtBytes(item.body_size)}</span><span>路径 <StatCell value={item.path_count} loading={statsBusy} /></span><span>关键 JS <StatCell value={item.javascript_count} loading={statsBusy} /></span><span>规则 <StatCell value={item.rule_match_count} loading={statsBusy} /></span><span>{item.source}</span><span>{fmtTime(item.last_seen)}</span></div>
                </div>
              ))}
            </div>
            <div className="hidden overflow-auto md:block">
              <table className="w-full min-w-[940px] text-sm">
                <thead className="bg-slate-50 text-xs text-slate-500">
                  <tr className="text-left">
                    {canManage && <th className="w-10 px-4 py-2.5"><input type="checkbox" aria-label="选择当前页" checked={allSelected} onChange={togglePage} /></th>}
                    <th className={`${canManage ? '' : 'px-4'} py-2.5 font-medium`}>子域名</th>
                    <th className="font-medium">标题</th>
                    <th className="font-medium">风险</th>
                    <th className="font-medium">来源</th>
                    <th className="font-medium">最后观测</th>
                    <th className="font-medium">路径数</th>
                    <th className="font-medium">关键 JS</th>
                    <th className="px-4 font-medium">规则命中</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr
                      key={item.host}
                      tabIndex={0}
                      role="button"
                      onClick={() => void openDetail(item.host)}
                      onKeyDown={(event) => {
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault();
                          void openDetail(item.host);
                        }
                      }}
                      className={`cursor-pointer border-t border-slate-100 outline-none hover:bg-slate-50 focus:bg-blue-50 ${selectedHost === item.host ? 'bg-blue-50' : ''}`}
                    >
                      {canManage && <td className="px-4" onClick={(event) => event.stopPropagation()}><input type="checkbox" aria-label={`选择 ${item.host}`} checked={selectedHosts.has(item.host)} onChange={(event) => toggleHost(item.host, event.target.checked)} /></td>}
                      <td className={`max-w-[300px] ${canManage ? '' : 'px-4'} py-2.5`}><HostLink item={item} /><div className="mt-0.5 text-[11px] text-slate-400">{fmtBytes(item.body_size)}</div></td>
                      <td className="max-w-[300px] truncate py-2.5 text-slate-700">{item.title || '—'}</td>
                      <td><span className={riskClass(String(item.risk))}>{RISK_LABEL[String(item.risk)] || item.risk}</span></td>
                      <td className="font-mono text-xs text-slate-500">{item.source}</td>
                      <td className="whitespace-nowrap text-xs text-slate-500">{fmtTime(item.last_seen)}</td>
                      <td className="font-mono text-xs tabular-nums text-slate-700"><StatCell value={item.path_count} loading={statsBusy} /></td>
                      <td className="font-mono text-xs tabular-nums text-slate-700"><StatCell value={item.javascript_count} loading={statsBusy} /></td>
                      <td className="px-4 font-mono text-xs tabular-nums text-slate-700"><StatCell value={item.rule_match_count} loading={statsBusy} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Panel>

      {data&&<Pager
        page={page}
        size={size}
        total={data?.total || 0}
        disabled={busy}
        onPage={(p) => set('page', String(p))}
        onSize={(s) => set('size', String(s))}
      />}

      {selectedHost && (
        <AssetLibraryDrawer
          host={selectedHost}
          detail={detail}
          loading={detailBusy}
          error={detailErr}
          onClose={closeDetail}
        />
      )}

      {canManage && impOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/30 flex items-center justify-center p-6" onClick={() => setImpOpen(false)}>
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-5 space-y-3" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between">
              <div className="text-sm font-medium">导入资产</div>
              <button onClick={() => setImpOpen(false)} className="text-slate-400 hover:text-slate-700"><X size={16} /></button>
            </div>
            <p className="text-xs text-slate-500 leading-5">支持 CSV / JSON。JSON 可为数组，或含 <code>items</code> / <code>assets</code> 字段。</p>
            <input
              ref={fileRef}
              type="file"
              disabled={importing}
              accept=".csv,.json,text/csv,application/json"
              className="block w-full text-xs text-slate-500"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void importFile(f);
              }}
            />
            {importing && <div className="text-xs text-slate-500">正在导入，请稍候…</div>}
            <button
              className="text-xs text-accent"
              disabled={exporting}
              onClick={() => void downloadTemplate()}
            >
              下载 CSV 模板
            </button>
            {impMsg && <div className="text-xs text-emerald-700">{impMsg}</div>}
          </div>
        </div>
      )}
    </div>
  );
}
