import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { Navigate, useSearchParams } from 'react-router-dom';
import { useAuth } from '../auth';
import { api, errorMessage, isAbortError } from '../api';
import { Btn, ErrorBanner, LoadingBlock } from '../components/ui';
import { installBDZiyiConfigList } from '../ghostConfigList';
const BDZiyiConfig = lazy(() => import('../components/BDZiyiConfig'));

// Exchange the existing X admin login for a scoped HttpOnly Ghost session.
// The iframe mounts only after the cookie is set, so no second password prompt.
export default function Ghost() {
  const [params] = useSearchParams();
  const { user } = useAuth();
  const [ready, setReady] = useState(false);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);
  const [configOpen, setConfigOpen] = useState(false);
  const iframe = useRef<HTMLIFrameElement>(null);
  const detachConfigList = useRef<(() => void) | null>(null);
  const closeConfig = useCallback(() => setConfigOpen(false), []);
  useEffect(() => () => detachConfigList.current?.(), []);
  const attachConfigList = useCallback(() => {
    detachConfigList.current?.();
    try {
      const doc = iframe.current?.contentDocument;
      detachConfigList.current = doc ? installBDZiyiConfigList(doc, () => setConfigOpen(true)) : null;
    } catch { detachConfigList.current = null; }
  }, []);
  useEffect(() => {
    if (user?.role !== 'admin') return;
    const controller = new AbortController();
    setReady(false);
    setError('');
    const renew = async () => {
      try {
        await api('/api/ghost/session', { method: 'POST', signal: controller.signal });
        if (!controller.signal.aborted) { setReady(true); setError(''); }
      } catch (e: unknown) {
        if (!isAbortError(e)) setError(errorMessage(e, 'Ghost 页面暂时无法打开，请重试'));
      }
    };
    void renew();
    const interval = window.setInterval(() => void renew(), 15 * 60_000);
    const onFocus = () => void renew();
    window.addEventListener('focus', onFocus);
    return () => { controller.abort(); window.clearInterval(interval); window.removeEventListener('focus', onFocus); };
  }, [user?.id, user?.role, retry]);
  // 采集面板能发起主动扫描，只给管理员；普通账号手敲 /ghost 直接送回总览
  if (user?.role !== 'admin') return <Navigate to="/" replace />;
  if (error) return <div className="space-y-3"><ErrorBanner message={error} /><Btn onClick={() => setRetry((n) => n + 1)}>重新打开</Btn></div>;
  if (!ready) return <LoadingBlock label="正在打开 Ghost 采集…" />;
  return (
    <div>
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="text-sm font-medium text-slate-700">Ghost 采集</span>
        <Btn onClick={() => setConfigOpen(true)}>BDZiyi 快速配置</Btn>
      </div>
    <iframe
      ref={iframe}
      onLoad={attachConfigList}
      src={params.get("tab") === "mobilecollect" ? "/ghostpanel/#mobilecollect" : "/ghostpanel/"}
      title="Ghost 采集面板"
      className="block w-full rounded-lg border border-slate-200 bg-white"
      style={{ height: 'calc(100dvh - 168px)', minHeight: '520px' }}
    />
      {configOpen && <Suspense fallback={<LoadingBlock label="加载快速配置…" />}><BDZiyiConfig onClose={closeConfig} /></Suspense>}
    </div>
  );
}
