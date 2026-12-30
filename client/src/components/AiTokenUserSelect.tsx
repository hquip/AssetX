import * as React from 'react';

interface Props {
  value: string;
  onChange: (value: string) => void;
  children: React.ReactNode;
  disabled?: boolean;
  required?: boolean;
}

/** Controlled user picker; native option children keep the selection source shared. */
export function AiTokenUserSelect({ value, onChange, children, disabled, required }: Props) {
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState('');
  const [active, setActive] = React.useState(0);
  const [above, setAbove] = React.useState(false);
  const root = React.useRef<HTMLDivElement>(null);
  const trigger = React.useRef<HTMLButtonElement>(null);
  const search = React.useRef<HTMLInputElement>(null);
  const list = React.useRef<HTMLDivElement>(null);
  const listId = React.useId();
  const options = React.Children.toArray(children).flatMap((child) => {
    if (!React.isValidElement<{ value?: string | number; children?: React.ReactNode }>(child)) return [];
    const optionValue = String(child.props.value ?? '');
    if (!optionValue) return [];
    const label = React.Children.toArray(child.props.children).join('');
    return [{ value: optionValue, label }];
  });
  const text = query.trim().toLocaleLowerCase();
  const filtered = options.filter((item) => (
    `${item.label} ${item.value} ${item.label.includes('admin') ? '管理员' : ''}`.toLocaleLowerCase().includes(text)
  ));
  const selected = options.find((item) => item.value === value);
  const activeIndex = Math.min(active, Math.max(0, filtered.length - 1));

  React.useEffect(() => {
    if (!open) return;
    search.current?.focus();
    const rect = trigger.current?.getBoundingClientRect();
    if (rect) setAbove(window.innerHeight - rect.bottom < 280 && rect.top > window.innerHeight - rect.bottom);
    const outside = (event: PointerEvent) => {
      if (root.current && !root.current.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [open]);

  React.useEffect(() => {
    if (!open) return;
    const option = list.current?.querySelector<HTMLElement>(`[data-option-index="${activeIndex}"]`);
    if (option && list.current) {
      if (option.offsetTop < list.current.scrollTop) list.current.scrollTop = option.offsetTop;
      else if (option.offsetTop + option.offsetHeight > list.current.scrollTop + list.current.clientHeight) {
        list.current.scrollTop = option.offsetTop + option.offsetHeight - list.current.clientHeight;
      }
    }
  }, [open, query, activeIndex]);

  function choose(next: string) {
    onChange(next);
    setOpen(false);
    setQuery('');
    trigger.current?.focus();
  }

  function keyDown(event: React.KeyboardEvent) {
    if (event.key === 'Escape' && open) {
      event.preventDefault(); event.stopPropagation(); setOpen(false); trigger.current?.focus();
    } else if (event.key === 'Tab') {
      setOpen(false);
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (!open) { setOpen(true); setQuery(''); setActive(Math.max(0, options.findIndex((item) => item.value === value))); }
      else setActive((current) => Math.max(0, Math.min(filtered.length - 1, current + (event.key === 'ArrowDown' ? 1 : -1))));
    } else if (event.key === 'Enter' && open) {
      event.preventDefault();
      if (filtered[activeIndex]) choose(filtered[activeIndex].value);
    }
  }

  return (
    <div ref={root} className="relative min-w-0" onKeyDown={keyDown}>
      <button ref={trigger} type="button" role="combobox" aria-label="选择 AI Token 绑定用户"
        aria-expanded={open} aria-controls={listId} aria-haspopup="listbox" aria-required={required}
        disabled={disabled} className="flex w-full items-center gap-2 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-left text-sm text-slate-800 outline-none focus:border-blue-500 disabled:opacity-50"
        onClick={() => { setOpen((current) => !current); setQuery(''); setActive(Math.max(0, options.findIndex((item) => item.value === value))); }}>
        <span className="min-w-0 flex-1 truncate">{selected?.label || (options.length ? '选择绑定用户' : '没有可授权用户')}</span>
        <span aria-hidden="true" className="text-slate-400">⌄</span>
      </button>
      {open && (
        <div className="absolute z-50 w-full rounded-md border border-slate-200 bg-white shadow-lg"
          style={{ minWidth: '240px', ...(above ? { bottom: '100%', marginBottom: '4px' } : { top: '100%', marginTop: '4px' }) }}>
          <div className="border-b border-slate-100 p-2">
            <input ref={search} type="search" value={query} aria-label="搜索绑定用户" aria-controls={listId}
              aria-activedescendant={filtered.length ? `${listId}-${activeIndex}` : undefined}
              autoComplete="off" placeholder="搜索用户名、用户 ID 或管理员"
              onChange={(event) => { setQuery(event.target.value); setActive(0); if (list.current) list.current.scrollTop = 0; }}
              className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-sm outline-none focus:border-blue-500" />
          </div>
          <div ref={list} id={listId} role="listbox" aria-label="可授权用户"
            style={{ maxHeight: 'min(16rem, 50vh)', overflowY: 'auto', overscrollBehavior: 'contain', position: 'relative' }}>
            {filtered.length === 0 ? <div className="px-3 py-3 text-sm text-slate-400">没有匹配的可授权用户</div> : filtered.map((item, index) => (
              <button key={item.value} id={`${listId}-${index}`} type="button" role="option" aria-selected={item.value === value}
                tabIndex={-1} data-option-index={index} onClick={() => choose(item.value)}
                className={`flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-slate-50 ${index === activeIndex ? 'bg-blue-50' : ''}`}>
                <span className="min-w-0 flex-1 truncate">{item.label}</span>
                {item.value === value && <span aria-hidden="true">✓</span>}
              </button>
            ))}
          </div>
          <div className="border-t border-slate-100 px-3 py-2 text-xs text-slate-400">{text ? `匹配 ${filtered.length} / ` : '共 '}{options.length} 个可授权用户</div>
        </div>
      )}
    </div>
  );
}
