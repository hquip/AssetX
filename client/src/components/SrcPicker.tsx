// 试用账号自助挑选 SRC（厂商）。
//
// 只对受限账号显示：全开的账号（管理员、操作员、正式会员、以及被管理员设成
// 「不限」的试用号）看不到这个面板，后端 PUT /api/me/src 对他们也直接 400。
//
// 替换次数的口径跟后端一致 —— 只有「换掉已选的」才收费，首次挑选和额度没满时
// 补选都不消耗，所以界面上把「本次消耗」按移除个数实时算出来给用户看。
import { useEffect, useRef, useState } from 'react';
import { Check, Search } from 'lucide-react';
import { api, errorMessage, isAbortError, qs } from '../api';
import { useAuth } from '../auth';
import type { SrcQuotaState } from '../types';
import { Pager } from './Pager';
import { Btn, EmptyState, ErrorBanner, Field, LoadingBlock, Panel, PanelTitle } from './ui';

interface VendorOption {
  id: number;
  name: string;
  assets: number;
  picked: boolean;
}

interface VendorPage {
  items: VendorOption[];
  total: number;
  page: number;
  size: number;
}

function sameIds(a: number[], b: number[]): boolean {
  if (a.length !== b.length) return false;
  const set = new Set(b);
  return a.every((id) => set.has(id));
}

export default function SrcPicker() {
  const { user, refresh } = useAuth();
  const [src, setSrc] = useState<SrcQuotaState | null>(user?.src ?? null);
  const [selected, setSelected] = useState<number[]>(user?.src?.vendor_ids ?? []);
  // 已选的厂商可能不在当前页，名字得单独记着才能在「已选」那一行显示出来。
  const [names, setNames] = useState<Map<number, string>>(
    () => new Map((user?.src?.vendors ?? []).map((v) => [v.id, v.name])),
  );
  const [items, setItems] = useState<VendorOption[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [query, setQuery] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const loadRequest = useRef<AbortController | null>(null);
  const saveRequest = useRef<AbortController | null>(null);

  const quota = src?.quota ?? 0;
  const picked = src?.vendor_ids ?? [];
  const removed = picked.filter((id) => !selected.includes(id));
  const added = selected.filter((id) => !picked.includes(id));
  const dirty = !sameIds(selected, picked);
  const swapLeft = src?.swap_left ?? 0;
  const overSwap = removed.length > swapLeft;
  const full = selected.length >= quota;

  async function load() {
    loadRequest.current?.abort();
    const controller = new AbortController();
    loadRequest.current = controller;
    setLoading(true);
    setError('');
    try {
      const result = await api<VendorPage>(
        `/api/me/src/vendors${qs({ page, size, q: search })}`,
        { signal: controller.signal },
      );
      const rows = Array.isArray(result.items) ? result.items : [];
      setItems(rows);
      setTotal(result.total || 0);
      setNames((current) => {
        const next = new Map(current);
        for (const row of rows) next.set(row.id, row.name);
        return next;
      });
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, 'SRC 列表加载失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    return () => loadRequest.current?.abort();
  }, [page, size, search]);

  useEffect(() => () => saveRequest.current?.abort(), []);

  // 管理员在后台改了额度或代选之后，刷新页面就能对上号。
  useEffect(() => {
    if (!user?.src) return;
    setSrc(user.src);
    setSelected(user.src.vendor_ids);
    setNames((current) => {
      const next = new Map(current);
      for (const vendor of user.src!.vendors) next.set(vendor.id, vendor.name);
      return next;
    });
  }, [user?.src]);

  function toggle(id: number) {
    setMessage('');
    setSelected((current) => {
      if (current.includes(id)) return current.filter((value) => value !== id);
      if (current.length >= quota) return current;
      return [...current, id];
    });
  }

  async function save() {
    if (!dirty || overSwap) return;
    if (removed.length && !confirm(
      `本次要换掉 ${removed.length} 个 SRC，将消耗 ${removed.length} 次替换机会（剩余 ${swapLeft} 次）。继续？`,
    )) return;
    saveRequest.current?.abort();
    const controller = new AbortController();
    saveRequest.current = controller;
    setSaving(true);
    setError('');
    setMessage('');
    try {
      const result = await api<{ src: SrcQuotaState; swaps_spent: number }>('/api/me/src', {
        method: 'PUT',
        body: JSON.stringify({ vendor_ids: selected }),
        signal: controller.signal,
      });
      setSrc(result.src);
      setSelected(result.src.vendor_ids);
      setMessage(result.swaps_spent
        ? `已保存，消耗 ${result.swaps_spent} 次替换，还剩 ${result.src.swap_left} 次`
        : '已保存，本次没有消耗替换次数');
      // 资产页、总览页都按 user.src 走，保存后必须让全局的 user 也跟上。
      await refresh();
      await load();
    } catch (requestError: unknown) {
      if (!isAbortError(requestError)) setError(errorMessage(requestError, 'SRC 选择保存失败'));
    } finally {
      if (!controller.signal.aborted) setSaving(false);
    }
  }

  if (!src || src.unlimited) return null;

  return (
    <Panel>
      <PanelTitle
        title="我的 SRC"
        extra={<span className="text-xs text-slate-400">
          已选 {selected.length} / {quota} 个 · 还可替换 {swapLeft} 次（共 {src.swap_limit} 次）
        </span>}
      />
      <p className="mb-3 text-xs leading-5 text-slate-500">
        试用账号只能查看自己挑选的 SRC 厂商的资产。补选（额度没满时新增）不消耗替换次数，
        只有把已选的换掉才会扣次数。需要更多额度请联系管理员。
      </p>

      {quota === 0 ? (
        <EmptyState title="当前额度为 0" desc="管理员还没有给这个账号分配可查看的 SRC，请联系管理员开通。" />
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-2">
            <span className="text-xs text-slate-500">当前选择</span>
            {selected.length === 0 ? (
              <span className="text-xs text-slate-400">还没有选，下面勾选后点保存</span>
            ) : selected.map((id) => (
              <span key={id} className="inline-flex items-center gap-1 rounded bg-white px-2 py-0.5 text-xs text-slate-700 ring-1 ring-slate-200">
                {names.get(id) || `#${id}`}
                <button type="button" title="取消选择" aria-label={`取消 ${names.get(id) || id}`} className="text-slate-400 hover:text-rose-600" onClick={() => toggle(id)}>×</button>
              </span>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <form
              className="flex min-w-0 items-center gap-2"
              onSubmit={(event) => { event.preventDefault(); setPage(1); setSearch(query.trim()); }}
            >
              <div className="relative min-w-0">
                <Search size={15} className="pointer-events-none absolute left-2.5 top-2 text-slate-400" />
                <Field className="w-full pl-8 sm:w-56" placeholder="搜索厂商名称" value={query} onChange={(event) => setQuery(event.target.value)} />
              </div>
              <Btn type="submit" disabled={loading}>查询</Btn>
            </form>
            <div className="flex items-center gap-3">
              {dirty && (
                <span className={overSwap ? 'text-xs text-rose-600' : 'text-xs text-slate-500'}>
                  {added.length > 0 && `新增 ${added.length} 个`}
                  {added.length > 0 && removed.length > 0 && ' · '}
                  {removed.length > 0 && `换掉 ${removed.length} 个，消耗 ${removed.length} 次替换`}
                  {overSwap && `（只剩 ${swapLeft} 次）`}
                </span>
              )}
              <Btn
                variant="primary"
                disabled={!dirty || overSwap || saving}
                onClick={() => void save()}
              >
                <Check size={15} />{saving ? '保存中…' : '保存选择'}
              </Btn>
            </div>
          </div>

          {message && <div className="mt-3 text-xs text-emerald-700">{message}</div>}
          <div className="mt-3"><ErrorBanner message={error} /></div>

          {loading && items.length === 0 ? (
            <LoadingBlock label="正在加载厂商目录…" />
          ) : items.length === 0 ? (
            <EmptyState title="没有匹配的厂商" desc="换个关键词试试，或清空搜索查看全部。" />
          ) : (
            <div className="mt-3 overflow-hidden rounded-md border border-slate-200">
              <table className="w-full text-sm">
                <thead className="bg-slate-50 text-left text-xs text-slate-500">
                  <tr>
                    <th className="w-12 px-3 py-2.5 font-medium">选择</th>
                    <th className="font-medium">厂商</th>
                    <th className="px-3 text-right font-medium">资产数</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => {
                    const checked = selected.includes(item.id);
                    return (
                      <tr key={item.id} className="border-t border-slate-100">
                        <td className="px-3 py-2.5">
                          <input
                            type="checkbox"
                            checked={checked}
                            // 额度满了就不能再勾新的，得先取消一个 —— 直接禁用比提交后报错清楚。
                            disabled={saving || (!checked && full)}
                            aria-label={`选择 ${item.name}`}
                            onChange={() => toggle(item.id)}
                          />
                        </td>
                        <td className="text-slate-800">
                          {item.name}
                          {item.picked && <span className="ml-2 text-[11px] text-slate-400">已生效</span>}
                        </td>
                        <td className="px-3 text-right tabular-nums text-slate-600">{item.assets}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="mt-3">
            <Pager disabled={loading || saving} page={page} size={size} total={total} onPage={setPage} onSize={(next) => { setSize(next); setPage(1); }} />
          </div>
        </>
      )}
    </Panel>
  );
}
