import { memo } from "react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { useI18n } from "../../i18n/index.tsx";

export interface VerdictData {
  allow: number;
  deny: number;
  requireApproval: number;
  review?: number;
}

export const VerdictDistributionChart = memo(function VerdictDistributionChart({
  data,
}: {
  data: VerdictData;
}) {
  const { t, locale } = useI18n();
  const numTag = locale === "fr" ? "fr-FR" : "en-US";
  const total = data.allow + data.deny + data.requireApproval + (data.review ?? 0);

  const share = (value: number) => {
    const raw = total > 0 ? (value / total) * 100 : 0;
    const fmt = (n: number) => n.toLocaleString(numTag, { maximumFractionDigits: 1 });
    if (value > 0 && raw < 0.1) return "< " + fmt(0.1);
    if (value < total && raw > 99.9) return "> " + fmt(99.9);
    return fmt(raw);
  };

  const slices = [
    { key: "allow", name: t("allow"), value: data.allow, color: "var(--emerald-solid)", dotClass: "bg-[var(--emerald-solid)]" },
    ...(data.review == null || data.requireApproval > 0
      ? [{ key: "require_approval", name: t("requireApproval"), value: data.requireApproval, color: "var(--amber-solid)", dotClass: "bg-[var(--amber-solid)]" }]
      : []),
    ...(data.review != null ? [{ key: "review", name: t("review"), value: data.review, color: "var(--indigo-solid)", dotClass: "bg-[var(--indigo-solid)]" }] : []),
    { key: "deny", name: t("deny"), value: data.deny, color: "var(--rose-solid)", dotClass: "bg-[var(--rose-solid)]" },
  ];

  const nonZero = slices.filter((s) => s.value > 0);
  const chartData = nonZero.length > 0 ? nonZero : [{ key: "empty", name: "—", value: 1, color: "var(--border)" }];

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6">
      <div className="relative h-44 w-44 shrink-0" role="img" aria-label={`${t("verdictDistribution")}: ${total}`}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={chartData}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              innerRadius={54}
              outerRadius={76}
              paddingAngle={nonZero.length > 1 ? 3 : 0}
              strokeWidth={0}
              isAnimationActive={false}
            >
              {chartData.map((entry) => (
                <Cell key={entry.key} fill={entry.color} />
              ))}
            </Pie>
            {total > 0 ? (
              <Tooltip
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null;
                  const row = payload[0];
                  if (!row || row.name === "—") return null;
                  const val = Number(row.value ?? 0);
                  const pct = share(val);
                  return (
                    <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] px-3 py-2 text-xs shadow-[var(--shadow-md)]">
                      <p className="font-semibold text-[var(--ink)]">{row.name}</p>
                      <p className="mt-0.5 text-[var(--ink-secondary)] tabular-nums">
                        {val.toLocaleString(numTag)} ({pct}%)
                      </p>
                    </div>
                  );
                }}
              />
            ) : null}
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-2xl font-semibold tracking-tight text-[var(--ink)] tabular-nums">
            {total.toLocaleString(numTag)}
          </span>
          <span className="text-[11px] font-medium text-[var(--ink-muted)]">
            {total === 0 ? t("verdictEmptyLabel") : t("verdictTotalLabel")}
          </span>
        </div>
      </div>

      <ul className="flex-1 w-full space-y-2.5">
        {slices.map((s) => {
          const pct = share(s.value);
          return (
            <li key={s.key} className="flex items-center justify-between gap-3 text-sm">
              <span className="flex items-center gap-2.5 min-w-0 text-[var(--ink-secondary)]">
                <span
                  aria-hidden="true"
                  className={`h-2.5 w-2.5 rounded-full shrink-0 ${s.dotClass}`}
                  data-tone={s.key}
                />
                <span className="truncate">{s.name}</span>
              </span>
              <span className="flex items-baseline gap-2 shrink-0 tabular-nums">
                <strong className="font-semibold text-[var(--ink)]">{s.value.toLocaleString(numTag)}</strong>
                <span className="min-w-9 text-right text-xs text-[var(--ink-muted)]">{total > 0 ? `${pct}%` : "—"}</span>
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
});
