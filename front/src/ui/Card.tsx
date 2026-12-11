import type { ReactNode } from "react";
import { cn } from "./cn.ts";

export function Card({
  className,
  children,
  "data-testid": dataTestId,
}: {
  className?: string;
  children: ReactNode;
  "data-testid"?: string;
}) {
  return (
    <section
      data-testid={dataTestId}
      className={cn(
        "rounded-2xl border border-[var(--border)] bg-[var(--surface)] shadow-[var(--shadow-sm)]",
        className,
      )}
    >
      {children}
    </section>
  );
}

export function CardHeader({
  title,
  subtitle,
  action,
  icon,
  className,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  action?: ReactNode;
  icon?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex items-start justify-between gap-4 px-5 pt-5 pb-3", className)}>
      <div className="min-w-0 flex items-start gap-2.5">
        {icon ? (
          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[var(--bg-subtle)] text-[var(--ink-secondary)]">
            {icon}
          </span>
        ) : null}
        <div className="min-w-0">
          <h2 className="text-base font-semibold tracking-tight text-[var(--ink)]">{title}</h2>
          {subtitle ? <p className="mt-0.5 text-xs text-[var(--ink-muted)]">{subtitle}</p> : null}
        </div>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}

export function KpiCard({
  label,
  value,
  sublabel,
  icon,
  badge,
  onClick,
  tone = "neutral",
}: {
  label: string;
  value: ReactNode;
  sublabel?: ReactNode;
  icon?: ReactNode;
  badge?: ReactNode;
  onClick?: () => void;
  tone?: "neutral" | "emerald" | "rose" | "amber";
}) {
  const accentBar =
    tone === "emerald"
      ? "bg-[var(--emerald-solid)]"
      : tone === "rose"
        ? "bg-[var(--rose-solid)]"
        : tone === "amber"
          ? "bg-[var(--amber-solid)]"
          : "bg-transparent";

  const inner = (
    <div className="relative flex h-full flex-col justify-between overflow-hidden rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-5 shadow-[var(--shadow-sm)] transition-colors hover:border-[var(--border-strong)]">
      {tone !== "neutral" ? <span aria-hidden="true" className={cn("absolute inset-x-0 top-0 h-0.5", accentBar)} /> : null}
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-xs font-medium uppercase tracking-wider text-[var(--ink-muted)]">
          {icon ? <span className="text-[var(--ink-secondary)]">{icon}</span> : null}
          {label}
        </span>
        {badge}
      </div>
      <div className="mt-3 flex items-baseline gap-2">
        <span className="text-3xl font-semibold tracking-tight text-[var(--ink)] tabular-nums">{value}</span>
      </div>
      {sublabel ? <p className="mt-1.5 text-xs text-[var(--ink-muted)]">{sublabel}</p> : null}
    </div>
  );

  if (onClick) {
    return (
      <button type="button" onClick={onClick} className="block w-full text-left cursor-pointer rounded-2xl">
        {inner}
      </button>
    );
  }
  return inner;
}
