import { useEffect, useState, type FormEvent } from 'react';
import { X } from 'lucide-react';
import { api, errorMessage, isAbortError } from '../api';
import { bdziyiConfigPayload, bdziyiConfigState, type GhostConfig } from '../ghostConfig';
import { Btn, ErrorBanner, Field, LoadingBlock } from './ui';

async function readGhostConfig(signal?: AbortSignal) {
  await api('/api/ghost/session', { method: 'POST', signal });
  return api<GhostConfig>('/ghostpanel/api/config', { signal });
}

export default function BDZiyiConfig({ onClose }: { onClose: () => void }) {
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const [cookie, setCookie] = useState('');
  const [clear, setClear] = useState(false);
  const [states, setStates] = useState<ReturnType<typeof bdziyiConfigState>>([]);
  useEffect(() => {
    const controller = new AbortController();
    readGhostConfig(controller.signal)
      .then((config) => {
        const list = bdziyiConfigState(config);
        setStates(list);
      })
      .catch((e: unknown) => { if (!isAbortError(e)) setError(errorMessage(e, '读取配置失败')); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => { controller.abort(); document.removeEventListener('keydown', onKey); };
  }, [onClose]);
  async function save(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true); setError(''); setSaved(false);
    try {
      // Re-read before saving so changes to unrelated config made since opening
      // this dialog are preserved, including masked keys and paging settings.
      const current = await readGhostConfig();
      const payload = bdziyiConfigPayload(current, cookie, clear);
      const result = await api<GhostConfig>('/ghostpanel/api/config', { method: 'POST', body: JSON.stringify(payload) });
      setStates(bdziyiConfigState(result));
      setCookie(''); setClear(false); setSaved(true);
    } catch (e: unknown) { setError(errorMessage(e, '保存失败，请重试')); }
    finally { setBusy(false); }
  }
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 px-4" role="dialog" aria-modal="true" aria-label="BDZiyi 快速配置">
      <div className="max-h-[85vh] w-full max-w-lg overflow-y-auto rounded-xl bg-white p-4 shadow-xl">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="font-semibold text-slate-900">BDZiyi 快速配置</h2>
          <button type="button" onClick={onClose} aria-label="关闭快速配置" disabled={busy}><X size={18} /></button>
        </div>
        {loading ? <LoadingBlock label="读取 Ghost 配置…" /> : (
          <form onSubmit={save} className="space-y-4">
            <p className="text-sm text-slate-600">登录 <a href="https://bdziyi.com/" target="_blank" rel="noopener noreferrer" className="text-accent">bdziyi.com</a> 后复制 Cookie。只需配置这一项，FOFA / ZoomEye / ICP 共用。</p>
            <label className="block text-sm text-slate-700">Cookie
              <Field type="password" autoComplete="new-password" className="mt-1 w-full" aria-label="BDZiyi Cookie" placeholder="留空保留已有 Cookie；可粘贴 Cookie: 开头的一行" value={cookie} onChange={(e) => setCookie(e.target.value)} disabled={busy} />
            </label>
            <div className={states.some((state) => state.configured) ? 'text-sm text-emerald-700' : 'text-sm text-slate-400'}>{states.some((state) => state.configured) ? 'Cookie 已配置' : '未配置 Cookie'}</div>
            <label className="flex items-center gap-2 text-xs text-slate-500"><input type="checkbox" checked={clear} disabled={busy} onChange={(e) => setClear(e.target.checked)} />清空共享 Cookie</label>
            <p className="text-xs text-slate-500">保存后用于后续新任务，正在运行的采集不会中断。分页、超时及其他数据源配置会保留。</p>
            <ErrorBanner message={error} />
            {saved && <div role="status" className="text-sm text-emerald-700">配置已保存，后续新任务生效。</div>}
            <div className="flex justify-end gap-2"><Btn type="button" onClick={onClose} disabled={busy}>关闭</Btn><Btn type="submit" variant="primary" disabled={busy || states.length !== 3}>{busy ? '保存中…' : '保存配置'}</Btn></div>
          </form>
        )}
      </div>
    </div>
  );
}
