import { memo } from "react";
import {
  Bar,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceArea,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useI18n } from "../../i18n/index.tsx";

export interface ActivityLatencyPoint {
  label: string;
  rangeLabel: string;
  allow: number;
  deny: number;
  review: number;
  unspecified?: number;
  p50Ms?: number | null;
  p95Ms?: number | null;
  indeterminate?: boolean;
}

export const ActivityLatencyChart = memo(function ActivityLatencyChart({
  points,
  showLatency,
}: {
  points: ActivityLatencyPoint[];
  showLatency: boolean;
}) {
  const { t, locale } = useI18n();
  const numTag = locale === "fr" ? "fr-FR" : "en-US";
  const hasLatency = showLatency && points.some((p) => p.p50Ms != null || p.p95Ms != null);
  const hasIndeterminate = points.some((p) => p.indeterminate);
  const hasUnspecified = points.some((p) => (p.unspecified ?? 0) > 0);

  return (
    <div className="space-y-3">
      <div className="h-56 w-full" role="img" aria-label={showLatency ? t("activityLatencyTitle") : t("activityOnlyTitle")}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={points} margin={{ top: 8, right: hasLatency ? 8 : 4, left: -16, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" vertical={false} />
            <XAxis
              dataKey="label"
              tickLine={false}
              axisLine={false}
              minTickGap={20}
            />
            <YAxis
              yAxisId="count"
              allowDecimals={false}
              tickLine={false}
              axisLine={false}
            />
            {hasLatency ? (
              <YAxis
                yAxisId="ms"
                orientation="right"
                tickLine={false}
                axisLine={false}
                unit=" ms"
                width={48}
              />
            ) : null}
            <Tooltip
              content={({ active, payload }) => {
                if (!active || !payload?.length) return null;
                const row = payload[0]?.payload as ActivityLatencyPoint | undefined;
                if (!row) return null;
                return (
                  <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-3 text-xs shadow-[var(--shadow-md)] space-y-1.5 min-w-[180px]">
                    <p className="font-semibold text-[var(--ink)]">{row.rangeLabel}</p>
                    {row.indeterminate ? (
                      <p className="text-[var(--amber-ink)]">{t("indeterminateCoverage")}</p>
                    ) : (
                      <div className="space-y-1 tabular-nums">
                        <div className="flex justify-between gap-4">
                          <span className="text-[var(--emerald-ink)]">{t("allow")}</span>
                          <strong>{row.allow.toLocaleString(numTag)}</strong>
                        </div>
                        <div className="flex justify-between gap-4">
                          <span className="text-[var(--amber-ink)]">{showLatency ? t("requireApproval") : t("review")}</span>
                          <strong>{row.review.toLocaleString(numTag)}</strong>
                        </div>
                        <div className="flex justify-between gap-4">
                          <span className="text-[var(--rose-ink)]">{t("deny")}</span>
                          <strong>{row.deny.toLocaleString(numTag)}</strong>
                        </div>
                        {row.unspecified ? (
                          <div className="flex justify-between gap-4">
                            <span className="text-[var(--ink-muted)]">{t("unspecified")}</span>
                            <strong>{row.unspecified.toLocaleString(numTag)}</strong>
                          </div>
                        ) : null}
                        {showLatency && row.p50Ms == null && row.p95Ms == null && row.allow + row.deny + row.review > 0 ? (
                          <p>{locale === "fr" ? "Durée non mesurée" : "Duration not measured"}</p>
                        ) : null}
                        {showLatency && (row.p50Ms != null || row.p95Ms != null) ? (
                          <div className="border-t border-[var(--border)] pt-1 mt-1 space-y-0.5">
                            {row.p50Ms != null ? (
                              <div className="flex justify-between gap-4">
                                <span className="text-[var(--indigo-ink)]">p50</span>
                                <strong>{row.p50Ms.toLocaleString(numTag, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms</strong>
                              </div>
                            ) : null}
                            {row.p95Ms != null ? (
                              <div className="flex justify-between gap-4">
                                <span className="text-[var(--ink)]">p95</span>
                                <strong>{row.p95Ms.toLocaleString(numTag, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms</strong>
                              </div>
                            ) : null}
                          </div>
                        ) : null}
                      </div>
                    )}
                  </div>
                );
              }}
            />
            {points.map((point, index) => point.indeterminate && (
              <ReferenceArea
                key={index}
                x1={point.label}
                x2={point.label}
                yAxisId="count"
                ifOverflow="hidden"
                shape={({ x, y, width, height }) => (
                  <svg x={x} y={y} width={width} height={height} overflow="hidden"
                    data-coverage="indeterminate" pointerEvents="none" stroke="var(--amber-ink)">
                    <title>{point.rangeLabel} · {t("indeterminateCoverage")}</title>
                    {Array.from({ length: Math.ceil((height + width) / 8) }, (_, i) => (
                      <line key={i} x1={0} y1={i * 8} x2={width} y2={i * 8 - width} />
                    ))}
                  </svg>
                )}
              />
            ))}
            <Bar yAxisId="count" dataKey="allow" stackId="v" fill="var(--emerald-solid)" radius={[0, 0, 0, 0]} maxBarSize={24} isAnimationActive={false} />
            <Bar yAxisId="count" dataKey="review" stackId="v" fill="var(--amber-solid)" radius={[0, 0, 0, 0]} maxBarSize={24} isAnimationActive={false} />
            {hasUnspecified ? (
              <Bar yAxisId="count" dataKey="unspecified" stackId="v" fill="var(--ink-muted)" maxBarSize={24} isAnimationActive={false} />
            ) : null}
            <Bar yAxisId="count" dataKey="deny" stackId="v" fill="var(--rose-solid)" radius={[4, 4, 0, 0]} maxBarSize={24} isAnimationActive={false} />
            {hasLatency ? (
              <>
                <Line
                  yAxisId="ms"
                  type="monotone"
                  dataKey="p50Ms"
                  stroke="var(--indigo-solid)"
                  strokeWidth={2}
                  dot={{ r: 2 }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
                <Line
                  yAxisId="ms"
                  type="monotone"
                  dataKey="p95Ms"
                  stroke="var(--ink)"
                  strokeWidth={2}
                  strokeDasharray="4 3"
                  dot={{ r: 2 }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              </>
            ) : null}
          </ComposedChart>
        </ResponsiveContainer>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-[var(--ink-muted)]">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-[var(--emerald-solid)]" aria-hidden="true" />
          {t("allow")}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-[var(--amber-solid)]" aria-hidden="true" />
          {showLatency ? t("requireApproval") : t("review")}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-[var(--rose-solid)]" aria-hidden="true" />
          {t("deny")}
        </span>
        {hasLatency ? (
          <>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-0.5 w-3.5 bg-[var(--indigo-solid)]" aria-hidden="true" />
              p50 (ms)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-0.5 w-3.5 border-t-2 border-dashed border-[var(--ink)]" aria-hidden="true" />
              p95 (ms)
            </span>
          </>
        ) : null}
        {hasUnspecified ? (
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[var(--ink-muted)]" aria-hidden="true" />
            {t("unspecified")}
          </span>
        ) : null}
        {hasIndeterminate ? (
          <span className="text-[var(--amber-ink)]">· {t("partialBucketsNote")}</span>
        ) : null}
      </div>

      {!showLatency && (
        <details className="text-sm">
          <summary>{locale === "fr" ? "Consulter les tranches" : "Show time buckets"}</summary>
          <div className="ag-table-wrap">
            <table className="ag-table">
              <caption>{t("activityOnlyTitle")}</caption>
              <thead>
                <tr>
                  <th scope="col">UTC</th>
                  <th scope="col">{t("allow")}</th>
                  <th scope="col">{t("review")}</th>
                  <th scope="col">{t("deny")}</th>
                  <th scope="col">{t("unspecified")}</th>
                </tr>
              </thead>
              <tbody>
                {points.map((point, index) => (
                  <tr key={index}>
                    <th scope="row">{point.rangeLabel}</th>
                    {point.indeterminate ? (
                      <td colSpan={4}>{t("indeterminateCoverage")}</td>
                    ) : (
                      <>
                        <td>{point.allow.toLocaleString(numTag)}</td>
                        <td>{point.review.toLocaleString(numTag)}</td>
                        <td>{point.deny.toLocaleString(numTag)}</td>
                        <td>{(point.unspecified ?? 0).toLocaleString(numTag)}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
});
