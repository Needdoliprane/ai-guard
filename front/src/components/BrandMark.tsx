import { cn } from "../ui/cn.ts";
import { useI18n } from "../i18n/index.tsx";

export function BrandMark({ dark = false, compact = false }: { dark?: boolean; compact?: boolean }) {
  const { t } = useI18n();
  return (
    <div
      className="inline-flex shrink-0 items-center gap-2.5 select-none whitespace-nowrap"
      role="img"
      aria-label={`OVPT · ai-guard · ${t("appTagline")}`}
    >
      <span
        className={cn(
          "inline-flex items-center justify-center rounded-lg px-2 py-1 text-sm font-black tracking-tight",
          dark
            ? "bg-[var(--accent)] text-[var(--accent-ink)]"
            : "bg-[var(--primary)] text-[var(--primary-ink)]",
        )}
      >
        OVPT
      </span>
      <span
        aria-hidden="true"
        className={cn(
          "h-5 w-px",
          compact && "hidden sm:inline-block",
          dark ? "bg-[var(--nav-border)]" : "bg-[var(--border-strong)]",
        )}
      />
      <div className={cn("flex flex-col leading-none", compact && "hidden sm:flex")}>
        <span className={cn("text-sm font-bold tracking-tight whitespace-nowrap", dark ? "text-[var(--nav-ink)]" : "text-[var(--ink)]")}>
          ai-guard
        </span>
        {!compact ? (
          <span
            className={cn(
              "mt-0.5 text-[10px] font-semibold tracking-widest uppercase",
              dark ? "text-[var(--nav-muted)]" : "text-[var(--ink-muted)]",
            )}
          >
            {t("appTagline")}
          </span>
        ) : null}
      </div>
    </div>
  );
}
