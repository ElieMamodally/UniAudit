import { cn } from "@/lib/utils";

/** Monogramme : un « U » massif dont la base forme la pointe d'un bouclier. */
export const Mark = ({ className }: { className?: string }) => (
  <svg viewBox="0 0 32 32" fill="currentColor" aria-hidden="true" className={cn("h-7 w-7", className)}>
    <path d="M3 4h9v12.5l4 3.6 4-3.6V4h9v16.3L16 30 3 20.3z" />
  </svg>
);

export const Logo = ({ className, subtitle }: { className?: string; subtitle?: string }) => (
  <span className={cn("flex items-center gap-2.5", className)}>
    <Mark />
    <span className="leading-tight">
      <span className="block text-lg font-semibold tracking-tight">UniAudit</span>
      {subtitle && <span className="block text-[11px] opacity-60">{subtitle}</span>}
    </span>
  </span>
);

/** Étiquette de section à point violet. */
export const Eyebrow = ({ dark, children }: { dark?: boolean; children: React.ReactNode }) => (
  <span className={cn("inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-xs font-medium",
    dark ? "bg-white/10 text-white ring-1 ring-white/25 backdrop-blur" : "bg-slate-200/70 text-slate-800")}>
    <span className="h-2 w-2 rounded-full bg-brand-500" />{children}
  </span>
);
