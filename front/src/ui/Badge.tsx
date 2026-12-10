import type { ReactNode } from "react";
import { cn } from "./cn.ts";

export type BadgeTone = "neutral" | "emerald" | "rose" | "amber" | "indigo" | "accent";

const TONE_STYLES: Record<BadgeTone, string> = {
  neutral: "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] border-[var(--border)]",
  emerald: "bg-[var(--emerald-bg)] text-[var(--emerald-ink)] border-[var(--emerald-border)]",
  rose: "bg-[var(--rose-bg)] text-[var(--rose-ink)] border-[var(--rose-border)]",
  amber: "bg-[var(--amber-bg)] text-[var(--amber-ink)] border-[var(--amber-border)]",
  indigo: "bg-[var(--indigo-bg)] text-[var(--indigo-ink)] border-[var(--indigo-border)]",
  accent: "bg-[var(--accent)] text-[var(--accent-ink)] border-transparent font-semibold",
};

export function Badge({
  tone = "neutral",
  dot = false,
  pulse = false,
  className,
  title,
  "data-testid": dataTestId,
  children,
}: {
  tone?: BadgeTone;
  dot?: boolean;
  pulse?: boolean;
  className?: string;
  title?: string;
  "data-testid"?: string;
  children: ReactNode;
}) {
  const dotColor =
    tone === "emerald"
      ? "bg-[var(--emerald-solid)]"
      : tone === "rose"
        ? "bg-[var(--rose-solid)]"
        : tone === "amber"
          ? "bg-[var(--amber-solid)]"
          : tone === "indigo"
            ? "bg-[var(--indigo-solid)]"
            : "bg-[var(--ink-muted)]";

  return (
    <span
      title={title}
      data-testid={dataTestId}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium leading-5 whitespace-nowrap",
        TONE_STYLES[tone],
        className,
      )}
    >
      {dot ? (
        <span
          aria-hidden="true"
          className={cn("h-1.5 w-1.5 rounded-full shrink-0", dotColor, pulse && "ag-pulse")}
        />
      ) : null}
      {children}
    </span>
  );
}
