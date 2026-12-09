import { useCallback, useEffect, useRef, useState } from "react";
import { Gauge, Layers } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanSuperseded } from "../human-api.ts";
import type { HumanContext } from "../human-model.ts";
import type { Allocation, HumanQuota } from "../admin-model.ts";
import { can } from "../access-model.ts";
import { grouped, perSecond } from "../summary-model.ts";
import { humanRuntimeLabel } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card, CardHeader } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { TechDetailsButton } from "../ui/TechDetailsDrawer.tsx";
import { QuotaGaugeChart } from "../components/charts/QuotaGaugeChart.tsx";

function gibSeconds(byteNs: string): string {
  const gibS = (BigInt(byteNs) * 10n) / ((1n << 30n) * 1_000_000_000n);
  return `${grouped((gibS / 10n).toString())},${(gibS % 10n).toString()} Gio·s`;
}

export function UsageView({
  api,
  context,
  refreshSignal,
}: {
  api: HumanApiClient;
  context: HumanContext;
  refreshSignal: number;
}) {
  const { t, locale } = useI18n();
  const canUsage = can(context, "usage_read");
  const [quota, setQuota] = useState<HumanQuota | null>(null);
  const [allocations, setAllocations] = useState<Allocation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    const [qRes, uRes] = await Promise.allSettled([
      api.quota(controller.signal),
      canUsage ? api.usage(null, controller.signal, 50) : Promise.resolve(null),
    ]);
    if (controller.signal.aborted) return;
    let firstErr: string | null = null;
    if (qRes.status === "fulfilled") setQuota(qRes.value);
    else if (!(qRes.reason instanceof HumanSuperseded)) {
      setQuota(null);
      firstErr = qRes.reason instanceof Error ? qRes.reason.message : t("unavailable");
    }
    if (uRes.status === "fulfilled" && uRes.value) setAllocations(uRes.value.items);
    else if (uRes.status === "rejected" && !(uRes.reason instanceof HumanSuperseded)) {
      setAllocations([]);
      firstErr ??= uRes.reason instanceof Error ? uRes.reason.message : t("unavailable");
    }
    setError(firstErr);
    setLoading(false);
  }, [api, canUsage, t]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load, refreshSignal]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("usageTitle")}</h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("usageSub")}</p>
        </div>
        <Badge tone="neutral">{t("notBillable")}</Badge>
      </div>

      {loading ? <TableSkeleton rows={3} /> : null}

      {!loading && error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <span>{error}</span>
          <Button variant="secondary" size="sm" onClick={() => void load()}>
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {!loading && quota ? (
        <Card>
          <CardHeader
            title={t("quotasTitle")}
            subtitle={`Max timeout ${quota.max_timeout_seconds}s`}
            icon={<Gauge className="h-4 w-4" />}
            action={
              <TechDetailsButton
                label={t("techDetailsShort")}
                entries={[
                  { label: "Read Receipt ID", value: quota.read_receipt.request_id },
                  { label: "Audit Event ID", value: quota.read_receipt.audit_event_id },
                ]}
              />
            }
          />
          <div className="px-5 pb-5">
            <QuotaGaugeChart quota={quota.quota} />
          </div>
        </Card>
      ) : null}

      {!loading && canUsage ? (
        allocations.length === 0 ? (
          <EmptyState
            icon={<Layers className="h-6 w-6" />}
            title={t("noAllocationsTitle")}
            description={t("noAllocationsDesc")}
          />
        ) : (
          <Card className="overflow-hidden">
            <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("usageTitle")}>
              <table className="ag-table ag-table-stack">
                <thead>
                  <tr>
                    <th>Worker</th>
                    <th>Runtime</th>
                    <th>Durée</th>
                    <th>CPU</th>
                    <th>Mémoire</th>
                    <th>{t("date")}</th>
                    <th className="text-right">{t("actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {allocations.map((alloc, i) => (
                    <tr key={alloc.attempt_id}>
                      <td data-label="Worker" className="font-medium text-[var(--ink)]">
                        {locale === "fr" ? `Exécution #${i + 1}` : `Run #${i + 1}`}
                      </td>
                      <td data-label="Runtime">
                        <Badge tone="neutral">{humanRuntimeLabel(alloc.source.runtime_kind)}</Badge>
                      </td>
                      <td data-label="Durée" className="tabular-nums text-xs">
                        {perSecond(alloc.duration_ns)} s
                      </td>
                      <td data-label="CPU" className="tabular-nums text-xs">
                        {perSecond(alloc.cpu_millicore_nanoseconds)} mCPU·s
                      </td>
                      <td data-label="Mémoire" className="tabular-nums text-xs">
                        {gibSeconds(alloc.memory_byte_nanoseconds)}
                      </td>
                      <td data-label={t("date")}>
                        <RelativeTime iso={alloc.finished_at} className="text-xs text-[var(--ink-muted)]" />
                      </td>
                      <td data-label={t("actions")} className="text-right">
                        <TechDetailsButton
                          label={t("techDetailsShort")}
                          entries={[
                            { label: "Worker ID", value: alloc.worker_id },
                            { label: "Attempt ID", value: alloc.attempt_id },
                            { label: "Container ID", value: alloc.source.container_id },
                            { label: "Spec Hash (SHA-256)", value: alloc.source.spec_hash },
                            { label: "Authority ID", value: alloc.source.authority_id },
                          ]}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )
      ) : null}
    </div>
  );
}
