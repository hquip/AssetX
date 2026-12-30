import { Radar } from 'lucide-react';

export function BrandMark({ size = 28 }: { size?: number }) {
  const glyphSize = Math.max(15, Math.round(size * 0.64));

  return (
    <span
      className="inline-flex shrink-0 items-center justify-center rounded-md border border-slate-800 bg-slate-950 text-cyan-300 shadow-sm"
      style={{ width: size, height: size }}
      aria-hidden
    >
      <Radar size={glyphSize} strokeWidth={1.9} />
    </span>
  );
}

export function BrandLockup({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5 min-w-0">
      <BrandMark size={compact ? 24 : 28} />
      <div className="min-w-0 leading-tight">
        <div className="text-[15px] font-semibold text-slate-900">X</div>
        {!compact && <div className="text-[11px] text-slate-500">资产测绘</div>}
      </div>
    </div>
  );
}
