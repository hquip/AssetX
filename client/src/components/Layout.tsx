import { useCallback, useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { Building2, ChevronRight, Database, Globe2, ListChecks, ListFilter, LogOut, Menu, MessageSquarePlus, MessagesSquare, Settings, LayoutDashboard, Radar, ShieldCheck, Trophy, X } from 'lucide-react';
import { api, qs } from '../api';
import { useAuth } from '../auth';
import { cls } from '../lib';
import { recentVendors, RECENT_VENDORS_EVENT, type RecentVendor } from '../recentVendors';
import { BrandLockup } from './Brand';
import FeedbackModal from './FeedbackWidget';
import { FEEDBACK_OPEN_EVENT } from './FeedbackManagement';

const NAV = [
  { to: '/', label: '总览', end: true, icon: LayoutDashboard },
  { to: '/assets', label: '资产库', icon: Database },
  { to: '/mobile-assets', label: '移动资产', icon: Database },
  { to: '/website-watch', label: '网站监控', icon: Radar },
  { to: '/src-rank', label: 'SRC 榜单', icon: Trophy },
  { to: '/tasks', label: '采集任务', icon: ListChecks },
  { to: '/vendors', label: 'SRC 厂商', icon: Building2 },
  { to: '/scopes', label: '根域名', icon: Globe2 },
  { to: '/rules', label: '匹配规则', icon: ListFilter },
  { to: '/settings', label: '系统设置', icon: Settings },
  { to: '/feedback', label: '用户反馈', icon: MessagesSquare, adminOnly: true },
  { to: '/ghost', label: 'Ghost 采集', icon: Radar, adminOnly: true },
];
function initialCompact() { try { return localStorage.getItem('x:sidebar-compact') === '1'; } catch { return false; } }

export default function Layout() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [fbOpen, setFbOpen] = useState(false);
  const [openCount, setOpenCount] = useState(0);
  const [collapsed, setCollapsed] = useState(initialCompact);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [recent, setRecent] = useState<RecentVendor[]>([]);
  const isAdmin = user?.role === 'admin';
  const compact = collapsed && !mobileOpen;
  const nav = NAV.filter((item) => !item.adminOnly || isAdmin);
  const currentLabel = NAV.find((item) => item.to === location.pathname)?.label || '资产测绘';
  const roleLabel = user?.role === 'admin' ? '管理员' : user?.role === 'operator' ? '操作员' : '只读用户';
  const loadOpenCount = useCallback((signal?: AbortSignal) => {
    api<{ open?: number }>(`/api/feedback${qs({ page: 1, size: 1 })}`, { signal }).then((r) => setOpenCount(Number(r.open) || 0)).catch(() => {});
  }, []);
  useEffect(() => {
    if (!isAdmin) { setOpenCount(0); return; }
    const controller = new AbortController(); loadOpenCount(controller.signal);
    const onOpen = (e: Event) => setOpenCount(Number((e as CustomEvent<number>).detail) || 0);
    window.addEventListener(FEEDBACK_OPEN_EVENT, onOpen);
    return () => { controller.abort(); window.removeEventListener(FEEDBACK_OPEN_EVENT, onOpen); };
  }, [isAdmin, loadOpenCount]);
  useEffect(() => {
    const load = () => setRecent(user ? recentVendors(user.id) : []);
    load(); window.addEventListener(RECENT_VENDORS_EVENT, load);
    return () => window.removeEventListener(RECENT_VENDORS_EVENT, load);
  }, [user?.id]);
  useEffect(() => { setMobileOpen(false); }, [location.pathname, location.search]);
  function toggleSidebar() {
    if (window.matchMedia('(min-width: 1024px)').matches) {
      setCollapsed((previous) => { try { localStorage.setItem('x:sidebar-compact', previous ? '0' : '1'); } catch {} return !previous; });
    } else setMobileOpen((value) => !value);
  }

  return (
    <div className="min-h-screen bg-paper">
      {mobileOpen && <button type="button" aria-label="关闭导航" className="fixed inset-0 z-30 bg-slate-900/30 lg:hidden" onClick={() => setMobileOpen(false)} />}
      <aside aria-label="主导航" className={cls('fixed inset-y-0 left-0 z-40 flex flex-col border-r border-slate-200/80 bg-[#f8fafc] transition-[width] duration-150', compact ? 'w-[76px]' : 'w-56', mobileOpen ? 'flex' : 'hidden lg:flex')}>
        <div className={cls('flex h-16 shrink-0 items-center border-b border-slate-200/70', compact ? 'justify-center px-2' : 'justify-between px-5')}><BrandLockup compact={compact} />{mobileOpen && <button type="button" aria-label="关闭导航" onClick={() => setMobileOpen(false)}><X size={16} /></button>}</div>
        <div className="min-h-0 flex-1 overflow-y-auto px-3 py-5">
          {!compact && <div className="mb-2 px-3 text-[10px] font-medium tracking-wider text-slate-400">工作空间</div>}
          <nav className="space-y-1.5">
            {nav.map((item, i) => {
              const Icon = item.icon; const badge = item.to === '/feedback' ? openCount : 0;
              return <div key={item.to}>{i === 6 && !compact && <div className="mb-2 mt-5 px-3 text-[10px] font-medium tracking-wider text-slate-400">管理与接入</div>}<NavLink to={item.to} end={item.end} title={compact ? item.label : undefined} aria-label={item.label} className={({ isActive }) => cls('relative flex h-10 items-center rounded-xl text-[13px] transition-colors', compact ? 'justify-center px-2' : 'gap-3 px-3', isActive ? 'bg-[#e9eff7] font-medium text-[#345d8b]' : 'text-slate-500 hover:bg-slate-100 hover:text-slate-800')}><Icon size={16} strokeWidth={1.7} /><span className={compact ? 'sr-only' : ''}>{item.label}</span>{badge > 0 && <span title={`${badge} 条待处理`} className={cls('min-w-[17px] rounded-full bg-rose-500 px-1 text-center text-[9px] font-medium leading-[17px] text-white', compact ? 'absolute right-0.5 top-0.5' : 'ml-auto')}>{badge > 99 ? '99+' : badge}</span>}</NavLink></div>;
            })}
          </nav>
          {!compact && <div className="mt-8 border-t border-slate-200/60 pt-4"><div className="mb-2 px-3 text-[10px] font-medium text-slate-400">最近查看</div>{!recent.length ? <p className="px-3 text-[11px] leading-5 text-slate-400">查看厂商资产后，会在这里保留快捷入口。</p> : recent.map((vendor) => <NavLink key={vendor.id} to={`/assets?vendor_id=${vendor.id}`} className="flex items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs text-slate-500 hover:bg-slate-100 hover:text-accent"><span className="truncate">{vendor.name}</span><ChevronRight size={11} className="shrink-0 text-slate-300" /></NavLink>)}</div>}
        </div>
        <div className="shrink-0 border-t border-slate-200/80 p-3">
          <button type="button" title="意见反馈" aria-label="意见反馈" onClick={() => setFbOpen(true)} className={cls('mb-2 flex w-full items-center rounded-xl py-2 text-xs text-slate-500 hover:bg-slate-100 hover:text-slate-800', compact ? 'justify-center' : 'gap-3 px-3')}><MessageSquarePlus size={16} /><span className={compact ? 'sr-only' : ''}>意见反馈</span></button>
          <div className={cls('flex items-center gap-2', compact ? 'flex-col' : 'rounded-xl border border-slate-200/60 bg-white p-2')}><span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-blue-50 text-xs font-semibold text-accent" title={user?.username}>{user?.username?.slice(0, 1).toUpperCase()}</span>{!compact && <div className="min-w-0 flex-1"><div className="truncate text-xs font-medium text-slate-700">{user?.username}</div><div className="mt-0.5 text-[10px] text-slate-400">{roleLabel}</div></div>}<button type="button" title="退出登录" aria-label="退出登录" onClick={logout} className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600"><LogOut size={14} /></button></div>
        </div>
      </aside>
      <div className={cls('min-w-0 transition-[padding] duration-150', collapsed ? 'lg:pl-[76px]' : 'lg:pl-56')}>
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-slate-200/70 bg-paper px-4 sm:px-6"><div className="flex min-w-0 items-center gap-3"><button type="button" aria-label="切换侧栏" title="展开 / 收起导航" onClick={toggleSidebar} className="rounded-xl border border-slate-200/80 bg-white p-2 text-slate-500 hover:text-slate-800"><Menu size={15} /></button><span className="hidden h-8 w-8 items-center justify-center rounded-xl border border-slate-200/70 bg-white text-accent sm:flex"><ShieldCheck size={15} /></span><span className="text-xs text-slate-500">{currentLabel}</span></div><div className="flex shrink-0 items-center gap-3 text-[11px] text-slate-400"><span className="hidden sm:inline">X · 资产测绘</span><span className="h-1 w-1 rounded-full bg-emerald-500" /><span>{roleLabel}</span></div></header>
        <main className="mx-auto min-w-0 max-w-[1440px] px-4 py-7 sm:px-7 lg:px-9"><Outlet /></main>
      </div>
      <FeedbackModal open={fbOpen} onClose={() => setFbOpen(false)} onSubmitted={isAdmin ? () => loadOpenCount() : undefined} />
    </div>
  );
}
