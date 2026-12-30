import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, errorMessage, isAbortError, qs } from '../api';
import type { PageResult, Task } from '../types';
import { TASK_STATUS, cls, fmtTime } from '../lib';
import { taskPresentation, taskRaw } from '../taskState';
import { Pager } from '../components/Pager';
import { EmptyState, ErrorBanner, Field, LoadingBlock, Panel, Select } from '../components/ui';

export default function Tasks() {
  const [data, setData] = useState<PageResult<Task> | null>(null);
  const [sourceInput, setSourceInput] = useState('');
  const [source, setSource] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(30);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [detail, setDetail] = useState<Task | null>(null);
  const requestId = useRef(0);

  useEffect(() => {
    const timer = window.setTimeout(() => setSource(sourceInput.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [sourceInput]);

  useEffect(() => {
    const controller = new AbortController();
    const currentRequest = ++requestId.current;
    setBusy(true);
    setErr('');
    api<PageResult<Task>>(`/api/tasks${qs({ source, status, page, size })}`, { signal: controller.signal })
      .then((result) => {
        if (currentRequest === requestId.current) setData(result);
      })
      .catch((error: unknown) => {
        if (currentRequest === requestId.current && !isAbortError(error)) {
          setErr(errorMessage(error, '任务查询失败'));
        }
      })
      .finally(() => {
        if (currentRequest === requestId.current && !controller.signal.aborted) setBusy(false);
      });
    return () => controller.abort();
  }, [source, status, page, size]);

  const items = data?.items || [];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        <Field
          placeholder="来源 ghost / hunterx / …"
          value={sourceInput}
          onChange={(e) => { setSourceInput(e.target.value); setPage(1); }}
        />
        <Select
          value={status}
          onChange={(e) => { setStatus(e.target.value); setPage(1); }}
        >
          <option value="">全部状态</option>
          {Object.entries(TASK_STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </Select>
        {busy && <span className="self-center text-xs text-slate-500">查询中…</span>}
      </div>
      <ErrorBanner message={err} />
      <Panel padded={false}>
        {busy && !data ? (
          <LoadingBlock label="正在加载采集任务…" />
        ) : items.length === 0 ? (
          <EmptyState
            title="还没有采集任务"
            desc="Ghost / HunterX 等节点通过接入 Token 上报后，任务进度会出现在这里。"
          />
        ) : (
          <div className="overflow-auto">
            <table className="w-full text-sm min-w-[800px]">
              <thead className="text-xs text-slate-500 bg-slate-50 text-left">
                <tr>
                  <th className="px-4 py-2.5 font-medium">任务</th>
                  <th className="font-medium">目标</th>
                  <th className="font-medium">来源 / 节点</th>
                  <th className="font-medium">状态</th>
                  <th className="font-medium">进度</th>
                  <th className="font-medium">发现</th>
                  <th className="px-4 font-medium">更新</th>
                </tr>
              </thead>
              <tbody>
                {items.map((t) => {
                  const presentation = taskPresentation(t);
                  return (
                  <tr key={t.id} className="border-t border-slate-100 hover:bg-slate-50 cursor-pointer" onClick={() => setDetail(t)}>
                    <td className="px-4 py-2 max-w-[240px] truncate">{t.name || `#${t.id}`}</td>
                    <td className="max-w-[280px] truncate font-mono text-xs text-slate-500">{t.targets || '—'}</td>
                    <td className="text-xs text-slate-500">{t.source} · {t.node}</td>
                    <td className="py-2 max-w-[300px]" title={presentation.reason}>
                      <span className={cls(
                        'text-[11px] px-1.5 py-0.5 rounded',
                        presentation.tone === 'error' ? 'bg-rose-50 text-rose-700' :
                        presentation.tone === 'running' ? 'bg-blue-50 text-blue-700' :
                        presentation.tone === 'waiting' ? 'bg-amber-50 text-amber-700' :
                        'bg-emerald-50 text-emerald-700',
                      )}>{presentation.label}</span>
                      {presentation.issue && <div className="text-[11px] text-amber-700 mt-1">{presentation.issue}</div>}
                      {presentation.delivery && <div className="text-[11px] text-slate-500 mt-1">{presentation.delivery}</div>}
                    </td>
                    <td className="tabular-nums text-xs" title={t.status === 'failed' ? '本次执行已结束，百分比不代表采集成功' : undefined}>{t.status === 'failed' ? '已结束' : `${t.progress}%`}</td>
                    <td>
                      <Link to={`/assets?source=${encodeURIComponent(t.source)}`} className="text-accent text-xs" onClick={(e) => e.stopPropagation()}>
                        {t.found}
                      </Link>
                    </td>
                    <td className="px-4 text-xs text-slate-400">{fmtTime(t.updated_at)}</td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Pager
        page={page}
        size={size}
        total={data?.total || 0}
        onPage={setPage}
        onSize={(s) => { setSize(s); setPage(1); }}
      />
      {detail && (
        <div className="fixed inset-0 z-40 bg-slate-900/30 flex items-center justify-center p-6" onClick={() => setDetail(null)}>
          <div className="max-w-2xl w-full max-h-[80vh] overflow-auto rounded-lg bg-white border border-slate-200 p-5" onClick={(e) => e.stopPropagation()}>
            <div className="text-sm font-medium mb-1">{detail.name}</div>
            <div className="text-xs text-slate-500 mb-3 font-mono">{detail.targets}</div>
            <div className="text-xs text-slate-700 mb-2">{taskPresentation(detail).label} · 执行状态：{TASK_STATUS[detail.status] || detail.status}</div>
            {taskPresentation(detail).reason && <div className="text-xs text-amber-700 mb-2">{taskPresentation(detail).reason}</div>}
            {taskPresentation(detail).delivery && <div className="text-xs text-slate-600 mb-3">{taskPresentation(detail).delivery}</div>}
            <pre className="text-[11px] font-mono bg-slate-50 border border-slate-100 rounded-md p-3 overflow-auto text-slate-700">
              {JSON.stringify(detail.raw ? taskRaw(detail.raw) : detail, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
