import { useEffect, useRef, useState, type FormEvent } from 'react';
import { MessageSquarePlus, Send, X } from 'lucide-react';
import { api, errorMessage, isAbortError } from '../api';
import { cls, fmtTime } from '../lib';
import type { FeedbackCategory, MyFeedback } from '../types';
import { Btn, ErrorBanner, Field, LoadingBlock, Select } from './ui';
import FeedbackConversation from './FeedbackConversation';

/** 反馈类型，下拉按这里的顺序排。后端白名单在 server/src/routes/feedback.ts，加类型两边一起改。 */
export const FEEDBACK_CATEGORIES: ReadonlyArray<{ value: FeedbackCategory; label: string; placeholder?: string }> = [
  { value: 'feature', label: '功能建议' },
  {
    value: 'src_asset',
    label: 'SRC 资产补充',
    placeholder: '想补充哪家 SRC 的资产？请写明厂商名称、根域名 / 资产范围，附上 SRC 官网或范围说明链接更好…',
  },
  { value: 'bug', label: '问题报告' },
  { value: 'other', label: '其他' },
];

export const CATEGORY_LABEL: Record<string, string> = Object.fromEntries(
  FEEDBACK_CATEGORIES.map((item) => [item.value, item.label]),
);

const DEFAULT_PLACEHOLDER = '说说你遇到的问题或希望增加的功能…';

const STATUS_LABEL: Record<string, string> = {
  open: '待处理',
  resolved: '已处理',
};

function MyFeedbackItem({ item, onUpdated }: { item: MyFeedback; onUpdated: (value: MyFeedback) => void }) {
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function send(e: FormEvent) {
    e.preventDefault();
    if (!text.trim() || busy) return;
    setBusy(true);
    setError('');
    try {
      const result = await api<{ feedback: MyFeedback }>(`/api/feedback/${item.id}/replies`, {
        method: 'POST', body: JSON.stringify({ content: text.trim() }),
      });
      onUpdated(result.feedback);
      setText('');
      setEditing(false);
    } catch (e: unknown) {
      setError(errorMessage(e, '回复失败，请重试'));
    } finally { setBusy(false); }
  }
  return (
    <li className="rounded-md border border-slate-200 p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-slate-500">{CATEGORY_LABEL[item.category] || '其他'} · {fmtTime(item.created_at)}</span>
        <span className={cls('rounded px-1.5 py-0.5 text-[11px]', item.status === 'resolved' ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-700')}>{STATUS_LABEL[item.status] || item.status}</span>
      </div>
      <div className="mt-1.5 whitespace-pre-wrap break-words text-sm text-slate-800">{item.content}</div>
      <FeedbackConversation replies={item.replies} legacyReply={item.admin_reply} />
      {editing ? (
        <form onSubmit={send} className="mt-3 space-y-2">
          <textarea aria-label="回复或补充内容" className="w-full rounded-md border border-slate-200 px-3 py-2 text-sm" rows={3} maxLength={4000} required disabled={busy} placeholder="回复管理员，或补充 SRC 名称、根域名等信息…" value={text} onChange={(e) => setText(e.target.value)} />
          <ErrorBanner message={error} />
          <div className="flex gap-2">
            <Btn type="submit" variant="primary" disabled={busy || !text.trim()}>{busy ? '发送中…' : '发送回复'}</Btn>
            <Btn type="button" disabled={busy} onClick={() => setEditing(false)}>取消</Btn>
          </div>
        </form>
      ) : <Btn type="button" className="mt-2" onClick={() => setEditing(true)}>回复 / 补充信息</Btn>}
    </li>
  );
}

export default function FeedbackModal({ open, onClose, onSubmitted }: {
  open: boolean;
  onClose: () => void;
  onSubmitted?: () => void;
}) {
  const [tab, setTab] = useState<'submit' | 'mine'>('submit');
  const [category, setCategory] = useState<FeedbackCategory>('feature');
  const [content, setContent] = useState('');
  const [contact, setContact] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const [mine, setMine] = useState<MyFeedback[]>([]);
  const [loadingMine, setLoadingMine] = useState(false);
  const actionRef = useRef<AbortController | null>(null);

  // ESC 关闭弹窗
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => () => actionRef.current?.abort(), []);

  // 关闭后复位，下次打开是干净的提交页
  useEffect(() => {
    if (!open) {
      setTab('submit');
      setDone(false);
      setError('');
    }
  }, [open]);

  useEffect(() => {
    if (!open || tab !== 'mine') return;
    let aborted = false;
    setLoadingMine(true);
    setError('');
    api<{ items: MyFeedback[] }>('/api/feedback/mine')
      .then((r) => { if (!aborted) setMine(Array.isArray(r.items) ? r.items : []); })
      .catch((e: unknown) => { if (!aborted && !isAbortError(e)) setError(errorMessage(e, '加载失败')); })
      .finally(() => { if (!aborted) setLoadingMine(false); });
    return () => { aborted = true; };
  }, [open, tab]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const text = content.trim();
    if (!text) { setError('请填写反馈内容'); return; }
    actionRef.current?.abort();
    const controller = new AbortController();
    actionRef.current = controller;
    setSubmitting(true);
    setError('');
    try {
      await api('/api/feedback', {
        method: 'POST',
        body: JSON.stringify({
          category,
          content: text,
          contact: contact.trim() || undefined,
          page_url: location.pathname + location.search,
        }),
        signal: controller.signal,
      });
      setContent('');
      setContact('');
      setDone(true);
      onSubmitted?.();
    } catch (err: unknown) {
      if (!isAbortError(err)) setError(errorMessage(err, '提交失败，请稍后再试'));
    } finally {
      if (!controller.signal.aborted) setSubmitting(false);
    }
  }

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-end justify-center sm:items-center" role="dialog" aria-modal="true" aria-label="意见反馈">
      <div className="absolute inset-0 bg-slate-900/40" onClick={onClose} />
      <div className="relative z-10 flex max-h-[85vh] w-full flex-col overflow-hidden rounded-t-xl bg-white shadow-xl sm:max-w-lg sm:rounded-xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <MessageSquarePlus size={16} className="text-accent" /> 意见反馈
          </div>
          <button type="button" onClick={onClose} aria-label="关闭" className="p-1 text-slate-400 hover:text-slate-700"><X size={18} /></button>
        </div>

        <div className="flex gap-1 border-b border-slate-100 px-3 pt-2 text-sm">
          <button type="button" onClick={() => setTab('submit')} className={cls('px-3 py-1.5', tab === 'submit' ? 'border-b-2 border-accent font-medium text-accent' : 'text-slate-500 hover:text-slate-800')}>我要提意见</button>
          <button type="button" onClick={() => setTab('mine')} className={cls('px-3 py-1.5', tab === 'mine' ? 'border-b-2 border-accent font-medium text-accent' : 'text-slate-500 hover:text-slate-800')}>我的反馈</button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          {tab === 'submit' ? (
            done ? (
              <div className="py-8 text-center">
                <div className="text-sm text-slate-800">反馈已提交，感谢你的建议！</div>
                <div className="mt-4 flex justify-center gap-2">
                  <Btn variant="ghost" onClick={() => setDone(false)}>再提一条</Btn>
                  <Btn variant="ghost" onClick={() => setTab('mine')}>查看我的反馈</Btn>
                </div>
              </div>
            ) : (
              <form onSubmit={submit} className="space-y-3">
                <label className="block text-xs text-slate-500">类型
                  <Select className="mt-1 w-full" value={category} onChange={(e) => setCategory(e.target.value as FeedbackCategory)}>
                    {FEEDBACK_CATEGORIES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
                  </Select>
                </label>
                <label className="block text-xs text-slate-500">内容
                  <textarea
                    className="mt-1 w-full resize-y rounded-md border border-slate-200 bg-white px-3 py-2 text-sm text-slate-800 outline-none placeholder:text-slate-400 focus:border-blue-500"
                    rows={5}
                    maxLength={4000}
                    required
                    placeholder={FEEDBACK_CATEGORIES.find((item) => item.value === category)?.placeholder ?? DEFAULT_PLACEHOLDER}
                    value={content}
                    onChange={(e) => setContent(e.target.value)}
                  />
                  <span className="mt-1 block text-right text-[11px] text-slate-400">{content.length}/4000</span>
                </label>
                <label className="block text-xs text-slate-500">联系方式（可选）
                  <Field className="mt-1 w-full" maxLength={200} placeholder="邮箱 / 微信，便于回复" value={contact} onChange={(e) => setContact(e.target.value)} />
                </label>
                <ErrorBanner message={error} />
                <div className="flex justify-end">
                  <Btn variant="primary" disabled={submitting}><Send size={15} />{submitting ? '提交中…' : '提交反馈'}</Btn>
                </div>
              </form>
            )
          ) : (
            <div>
              <ErrorBanner message={error} />
              {loadingMine ? (
                <LoadingBlock label="正在加载…" />
              ) : mine.length === 0 ? (
                <div className="py-10 text-center text-sm text-slate-500">你还没有提交过反馈</div>
              ) : (
                <ul className="space-y-3">
                  {mine.map((f) => (
                    <MyFeedbackItem key={f.id} item={f} onUpdated={(value) => {
                      setMine((items) => items.map((item) => item.id === value.id ? value : item));
                      onSubmitted?.();
                    }} />
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
