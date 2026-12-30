import type { FeedbackReply } from '../types';
import { cls, fmtTime } from '../lib';

export default function FeedbackConversation({ replies, legacyReply }: {
  replies?: FeedbackReply[];
  legacyReply?: string;
}) {
  const items = replies?.length ? replies : legacyReply
    ? [{ id: 0, author_role: 'admin' as const, content: legacyReply, created_at: null }] : [];
  return (
    <div className="mt-2 space-y-2">
      {items.map((item) => (
        <div key={item.id} className={cls('rounded-md p-2 text-sm text-slate-700', item.author_role === 'admin' ? 'bg-slate-50' : 'bg-blue-50')}>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span className="font-medium">{item.author_role === 'admin' ? '管理员回复' : '用户补充'}</span>
            {item.created_at && <span>{fmtTime(item.created_at)}</span>}
          </div>
          <div className="mt-0.5 whitespace-pre-wrap break-words">{item.content}</div>
        </div>
      ))}
    </div>
  );
}
