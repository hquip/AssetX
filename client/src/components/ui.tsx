import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react';
import { Inbox, Loader2 } from 'lucide-react';
import { cls } from '../lib';

export function PageHeader({
  title,
  desc,
  actions,
  eyebrow,
}: {
  title: string;
  desc?: string;
  actions?: ReactNode;
  eyebrow?: string;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="min-w-0">
        {eyebrow && <div className="mb-2 text-[10px] font-medium uppercase tracking-[.16em] text-slate-400">{eyebrow}</div>}
        <h2 className="text-2xl font-semibold tracking-tight text-slate-950">{title}</h2>
        {desc && <p className="mt-2 text-xs leading-5 text-slate-500">{desc}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Panel({
  children,
  className = '',
  padded = true,
}: {
  children: ReactNode;
  className?: string;
  padded?: boolean;
}) {
  return (
    <div className={cls('rounded-2xl bg-white border border-slate-200/80 shadow-sm', padded && 'p-5', className)}>
      {children}
    </div>
  );
}

export function PanelTitle({
  title,
  extra,
}: {
  title: string;
  extra?: ReactNode;
}) {
  return (
    <div className="flex items-center justify-between gap-3 mb-3">
      <div className="text-sm font-medium text-slate-800">{title}</div>
      {extra}
    </div>
  );
}

export function EmptyState({
  title,
  desc,
  action,
}: {
  title: string;
  desc?: string;
  action?: ReactNode;
}) {
  return (
    <div className="py-12 px-6 text-center">
      <div className="mx-auto h-10 w-10 rounded-md border border-slate-200 bg-slate-50 flex items-center justify-center text-slate-400 mb-3">
        <Inbox size={18} />
      </div>
      <div className="text-sm text-slate-700">{title}</div>
      {desc && <div className="mt-1 text-xs text-slate-500 max-w-md mx-auto">{desc}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function LoadingBlock({ label = '加载中…' }: { label?: string }) {
  return (
    <div className="py-16 flex items-center justify-center gap-2 text-slate-500 text-sm">
      <Loader2 size={16} className="animate-spin" /> {label}
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div className="rounded-md border border-rose-200 bg-rose-50 px-4 py-2.5 text-sm text-rose-700">
      {message}
    </div>
  );
}

export function Field({
  className = '',
  ...props
}: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className={cls(
        'px-3 py-2 rounded-xl bg-white border border-slate-200 text-sm text-slate-800 outline-none placeholder:text-slate-400 focus:border-blue-500',
        className,
      )}
    />
  );
}

export function Select({
  className = '',
  children,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...props}
      className={cls(
        'px-3 py-1.5 rounded-md bg-white border border-slate-200 text-sm text-slate-800 outline-none focus:border-blue-500',
        className,
      )}
    >
      {children}
    </select>
  );
}

export function Btn({
  children,
  variant = 'ghost',
  className = '',
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'ghost' | 'danger';
}) {
  const v = {
    primary: 'bg-accent hover:bg-accent-dim text-white',
    ghost: 'border border-slate-200 text-slate-700 hover:bg-slate-50',
    danger: 'text-rose-600 hover:text-rose-700',
  }[variant];
  return (
    <button
      {...props}
      className={cls('px-3 py-2 rounded-xl text-sm inline-flex items-center justify-center gap-1.5 disabled:opacity-50', v, className)}
    >
      {children}
    </button>
  );
}
