import { useEffect, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { cls, fmtTime } from '../lib';
import type { Feedback } from '../types';
import { CATEGORY_LABEL, FEEDBACK_CATEGORIES } from './FeedbackWidget';
import { Pager } from './Pager';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, Panel, PanelTitle, Select } from './ui';
import FeedbackConversation from './FeedbackConversation';

/** 每次列表加载完广播最新待处理数，侧栏「用户反馈」角标接住，不用自己再请求一次 */
export const FEEDBACK_OPEN_EVENT = 'x:feedback-open';

interface FeedbackPage {
  items: Feedback[];
  total: number;
  open: number;
  page: number;
  size: number;
}

function FeedbackItem({ item, busy, onReply, onResolve, onReopen, onDelete }: {
  item: Feedback;
  busy: boolean;
  onReply: (item: Feedback, reply: string) => Promise<boolean>;
  onResolve: (item: Feedback) => void;
  onReopen: (item: Feedback) => void;
  onDelete: (item: Feedback) => void;
}) {
  const [reply, setReply] = useState('');
  const [editing, setEditing] = useState(false);

  return (
    <div className="border-t border-slate-100 px-3 py-3 first:border-t-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
          {/* SRC 资产补充是要落地去采集的需求，标签单独着色，混在一堆建议里一眼能挑出来 */}
          <span className={cls('rounded px-1.5 py-0.5', item.category === 'src_asset' ? 'bg-blue-50 text-accent' : 'bg-slate-100 text-slate-600')}>{CATEGORY_LABEL[item.category] || '其他'}</span>
          <span className="font-medium text-slate-700">{item.username || '（已注销）'}</span>
          <span>{fmtTime(item.created_at)}</span>
          {item.contact && <span className="text-slate-400">联系：{item.contact}</span>}
        </div>
        <span className={item.status === 'resolved' ? 'text-xs text-emerald-700' : 'text-xs text-amber-700'}>
          {item.status === 'resolved' ? '已处理' : '待处理'}
        </span>
      </div>
      <div className="mt-1.5 whitespace-pre-wrap break-words text-sm text-slate-800">{item.content}</div>
      {item.page_url && <div className="mt-1 break-all text-[11px] text-slate-400">来源页：{item.page_url}</div>}

      <FeedbackConversation replies={item.replies} legacyReply={item.admin_reply} />

      {editing ? (
        <div className="mt-2 flex flex-wrap gap-2">
          <Field className="min-w-0 flex-1" placeholder="输入回复…" value={reply} maxLength={4000} onChange={(e) => setReply(e.target.value)} />
          <Btn variant="primary" disabled={busy || !reply.trim()} onClick={async () => {
            if (await onReply(item, reply.trim())) { setReply(''); setEditing(false); }
          }}>发送回复</Btn>
          <Btn variant="ghost" disabled={busy} onClick={() => setEditing(false)}>取消</Btn>
        </div>
      ) : (
        <div className="mt-2 flex flex-wrap gap-3 text-xs">
          <button type="button" disabled={busy} className="text-accent disabled:text-slate-300" onClick={() => setEditing(true)}>
            回复
          </button>
          {item.status === 'open' ? (
            <button type="button" disabled={busy} className="text-emerald-700 disabled:text-slate-300" onClick={() => onResolve(item)}>标记已处理</button>
          ) : (
            <button type="button" disabled={busy} className="text-slate-500 disabled:text-slate-300" onClick={() => onReopen(item)}>重新打开</button>
          )}
          <button type="button" disabled={busy} className="text-rose-600 disabled:opacity-40" onClick={() => onDelete(item)}>删除</button>
        </div>
      )}
    </div>
  );
}

export default function FeedbackManagement() {
  const [items, setItems] = useState<Feedback[]>([]);
  const [total, setTotal] = useState(0);
  const [open, setOpen] = useState(0);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(10);
  const [status, setStatus] = useState('');
  const [category, setCategory] = useState('');
  const [query, setQuery] = useState('');
  const [search, setSearch] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const loadReq = useRef<AbortController | null>(null);
  const actionReq = useRef<AbortController | null>(null);

  async function load() {
    loadReq.current?.abort();
    const controller = new AbortController();
    loadReq.current = controller;
    setLoading(true);
    setError('');
    try {
      const r = await api<FeedbackPage>(
        `/api/feedback${qs({ page, size, status: status || undefined, category: category || undefined, q: search })}`,
        { signal: controller.signal },
      );
      setItems(Array.isArray(r.items) ? r.items : []);
      setTotal(r.total || 0);
      setOpen(r.open || 0);
      window.dispatchEvent(new CustomEvent(FEEDBACK_OPEN_EVENT, { detail: r.open || 0 }));
    } catch (e: unknown) {
      if (!isAbortError(e)) setError(errorMessage(e, '反馈列表加载失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    return () => loadReq.current?.abort();
  }, [page, size, status, category, search]);

  useEffect(() => () => actionReq.current?.abort(), []);

  function startAction() {
    actionReq.current?.abort();
    const controller = new AbortController();
    actionReq.current = controller;
    setBusy(true);
    setError('');
    return controller;
  }

  async function patch(item: Feedback, payload: Record<string, unknown>, fallback: string) {
    const controller = startAction();
    try {
      await api(`/api/feedback/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      await load();
    } catch (e: unknown) {
      if (!isAbortError(e)) setError(errorMessage(e, fallback));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function remove(item: Feedback) {
    if (!confirm('删除这条反馈？')) return;
    const controller = startAction();
    try {
      await api(`/api/feedback/${item.id}`, { method: 'DELETE', signal: controller.signal });
      await load();
    } catch (e: unknown) {
      if (!isAbortError(e)) setError(errorMessage(e, '删除失败'));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function sendReply(item: Feedback, content: string): Promise<boolean> {
    const controller = startAction();
    try {
      await api(`/api/feedback/${item.id}/replies`, {
        method: 'POST', body: JSON.stringify({ content }), signal: controller.signal,
      });
      await load();
      return true;
    } catch (e: unknown) {
      if (!isAbortError(e)) setError(errorMessage(e, '回复失败，请重试'));
      return false;
    } finally { if (!controller.signal.aborted) setBusy(false); }
  }

  return (
    <Panel>
      <PanelTitle
        title="用户反馈"
        extra={<span className="text-xs text-slate-400">{open > 0 ? `${open} 条待处理 · ` : ''}共 {total} 条</span>}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">全部状态</option>
          <option value="open">待处理</option>
          <option value="resolved">已处理</option>
        </Select>
        <Select value={category} onChange={(e) => { setCategory(e.target.value); setPage(1); }}>
          <option value="">全部类型</option>
          {FEEDBACK_CATEGORIES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
        </Select>
        <form className="flex min-w-0 items-center gap-2" onSubmit={(e) => { e.preventDefault(); setPage(1); setSearch(query.trim()); }}>
          <div className="relative min-w-0">
            <Search size={15} className="pointer-events-none absolute left-2.5 top-2 text-slate-400" />
            <Field className="w-full pl-8 sm:w-56" placeholder="搜索内容或提交人" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          <Btn type="submit" disabled={loading}>查询</Btn>
        </form>
      </div>
      <div className="mt-3"><ErrorBanner message={error} /></div>

      {loading && items.length === 0 ? (
        <LoadingBlock label="正在加载反馈…" />
      ) : items.length === 0 ? (
        status || category || search
          ? <EmptyState title="没有符合条件的反馈" desc="换个状态、类型或关键词试试。" />
          : <EmptyState title="还没有反馈" desc="用户通过左下角「意见反馈」提交后会显示在这里。" />
      ) : (
        <div className="mt-3 overflow-hidden rounded-md border border-slate-200">
          {items.map((item) => (
            <FeedbackItem
              key={item.id}
              item={item}
              busy={busy}
              onReply={sendReply}
              onResolve={(it) => void patch(it, { status: 'resolved' }, '状态更新失败')}
              onReopen={(it) => void patch(it, { status: 'open' }, '状态更新失败')}
              onDelete={(it) => void remove(it)}
            />
          ))}
        </div>
      )}
      <div className="mt-3">
        <Pager disabled={loading || busy} page={page} size={size} total={total} onPage={setPage} onSize={(n) => { setSize(n); setPage(1); }} />
      </div>
    </Panel>
  );
}
