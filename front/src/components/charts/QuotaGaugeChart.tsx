import { memo } from "react";
import { PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer } from "recharts";
import type { SummaryQuota } from "../../summary-model.ts";
import { formatGibibytes, formatGroupedInteger } from "../../human-display.ts";
import { useI18n } from "../../i18n/index.tsx";
import { cn } from "../../ui/cn.ts";

function exactPct(held: bigint, max: bigint): { pct: number; level: "normal" | "warn" | "danger" | "zero" } {
  if (max <= 0n) return { pct: 0, level: held > 0n ? "danger" : "zero" };
  const raw = Number((held * 1000n) / max) / 10;
  const pct = Math.min(100, Math.max(0, raw));
  const level = held > max || raw >= 90 ? "danger" : raw >= 70 ? "warn" : "normal";
  return { pct, level };
}

function displayedPct(held: bigint, max: bigint, pct: number, locale: "fr" | "en"): string {
  if (max === 0n) return "—";
  if (held > max) {
    // Limit only the arc to its domain. Keep the ratio exact in the text.
    const tenths = (held * 1000n) / max;
    if (tenths === 1000n) return "> 100%";
    const whole = formatGroupedInteger((tenths / 10n).toString(), locale);
    const decimal = tenths % 10n;
    return whole + (decimal ? (locale === "fr" ? "," : ".") + decimal : "") + "%";
  }
  if (pct === 0 && held > 0n) return locale === "fr" ? "< 0,1%" : "< 0.1%";
  return pct.toLocaleString(locale === "fr" ? "fr-FR" : "en-US") + "%";
}

export const QuotaGaugeChart = memo(function QuotaGaugeChart({ quota }: { quota: SummaryQuota }) {
  const { t, locale } = useI18n();

  const metrics = [
    {
      key: "workers",
      label: t("workers"),
      held: BigInt(quota.held_workers),
      max: BigInt(quota.max_active_workers),
      heldText: formatGroupedInteger(quota.held_workers, locale),
      maxText: formatGroupedInteger(quota.max_active_workers, locale),
    },
    {
      key: "cpu",
      label: t("cpu"),
      held: BigInt(quota.held_cpu_millis),
      max: BigInt(quota.max_cpu_millis),
      heldText: `${formatGroupedInteger(quota.held_cpu_millis, locale)} mCPU`,
      maxText: `${formatGroupedInteger(quota.max_cpu_millis, locale)} mCPU`,
    },
    {
      key: "memory",
      label: t("memory"),
      held: BigInt(quota.held_memory_bytes),
      max: BigInt(quota.max_memory_bytes),
      heldText: formatGibibytes(quota.held_memory_bytes, locale),
      maxText: formatGibibytes(quota.max_memory_bytes, locale),
    },
  ];

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
      {metrics.map((m) => {
        const { pct, level } = exactPct(m.held, m.max);
        const fill =
          level === "danger"
            ? "var(--rose-solid)"
            : level === "warn"
              ? "var(--amber-solid)"
              : level === "zero"
                ? "var(--border-strong)"
                : "var(--emerald-solid)";
        const barData = [{ name: m.label, value: pct, fill }];
        const bytes = locale === "fr" ? "o" : "B";
        const exact = m.key === "memory"
          ? `${formatGroupedInteger(quota.held_memory_bytes, locale)} ${bytes} / ${formatGroupedInteger(quota.max_memory_bytes, locale)} ${bytes}`
          : null;
        const percent = displayedPct(m.held, m.max, pct, locale);

        return (
          <div
            key={m.key}
            className="flex flex-col items-center rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3.5 text-center"
          >
            <div className="relative h-28 w-28" role="img" aria-label={`${m.label}: ${m.heldText} / ${m.maxText}${exact ? ` · ${exact}` : ""} (${percent})`}>
              <ResponsiveContainer width="100%" height="100%">
                <RadialBarChart
                  cx="50%"
                  cy="50%"
                  innerRadius="72%"
                  outerRadius="100%"
                  barSize={8}
                  data={barData}
                  startAngle={210}
                  endAngle={-30}
                >
                  <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
                  <RadialBar
                    background={{ fill: "var(--border)" }}
                    dataKey="value"
                    cornerRadius={6}
                    isAnimationActive={false}
                  />
                </RadialBarChart>
              </ResponsiveContainer>
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center pt-1">
                <span
                  className={cn(
                    "text-lg font-semibold tabular-nums",
                    level === "danger"
                      ? "text-[var(--rose-ink)]"
                      : level === "warn"
                        ? "text-[var(--amber-ink)]"
                        : "text-[var(--ink)]",
                  )}
                >
                  {percent}
                </span>
              </div>
            </div>
            <p className="mt-1 text-xs font-semibold text-[var(--ink)]">{m.label}</p>
            <p className="mt-0.5 text-[11px] text-[var(--ink-muted)] tabular-nums">
              {m.heldText} / {m.maxText}
            </p>
            {exact && <p className="mt-1 break-words text-[11px] tabular-nums text-[var(--ink-secondary)]">{exact}</p>}
          </div>
        );
      })}
    </div>
  );
});
