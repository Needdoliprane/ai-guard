import { useCallback, useEffect, useRef, useState } from "react";
import { Gauge, Layers } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { HumanContext } from "../human-model.ts";
import {
  USAGE_PAGE_SIZES,
  type Allocation,
  type HumanQuota,
  type UsagePage,
  type UsagePageSize,
} from "../admin-model.ts";
import { can } from "../access-model.ts";
import {
  formatDurationSeconds,
  formatGibSeconds,
  formatPerSecond,
  humanRuntimeLabel,
} from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card, CardHeader } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { TechDetailsButton } from "../ui/TechDetailsDrawer.tsx";
import { QuotaGaugeChart } from "../components/charts/QuotaGaugeChart.tsx";

export interface UsageNavigationState {
  limit: UsagePageSize;
  cursors: readonly (string | null)[];
}

export const INITIAL_USAGE_NAVIGATION: UsageNavigationState = {
  limit: 50,
  cursors: [null],
};

interface ConfirmedQuotaState {
  data: HumanQuota;
  evaluatedAt: string | null;
}

interface ConfirmedUsageState {
  page: UsagePage;
  positionKey: string;
  pageNumber: number;
  limit: UsagePageSize;
  evaluatedAt: string | null;
}

function navPositionKey(nav: UsageNavigationState): string {
  const currentCursor = nav.cursors[nav.cursors.length - 1] ?? null;
  return `${nav.limit}:${nav.cursors.length}:${currentCursor ?? ""}`;
}

function isAuthRefusal(error: unknown): boolean {
  return error instanceof HumanApiError && (error.status === 401 || error.status === 403);
}

export function UsageView({
  api,
  context,
  refreshSignal,
  navigation,
  onNavigationChange,
}: {
  api: HumanApiClient;
  context: HumanContext;
  refreshSignal: number;
  navigation?: UsageNavigationState;
  onNavigationChange?: (next: UsageNavigationState) => void;
}) {
  const { t, locale } = useI18n();
  const canUsage = can(context, "usage_read");
  const [localNav, setLocalNav] = useState<UsageNavigationState>(INITIAL_USAGE_NAVIGATION);
  const activeNav = navigation ?? localNav;
  const commitNav = onNavigationChange ?? setLocalNav;

  const navRef = useRef<UsageNavigationState>(activeNav);
  navRef.current = activeNav;
  const commitNavRef = useRef(commitNav);
  commitNavRef.current = commitNav;

  const [confirmedQuota, setConfirmedQuota] = useState<ConfirmedQuotaState | null>(null);
  const [quotaLoading, setQuotaLoading] = useState(true);
  const [quotaError, setQuotaError] = useState<string | null>(null);

  const [confirmedUsage, setConfirmedUsage] = useState<ConfirmedUsageState | null>(null);
  const [usageLoading, setUsageLoading] = useState(canUsage);
  const [usageError, setUsageError] = useState<string | null>(null);
  const [failedTargetNav, setFailedTargetNav] = useState<UsageNavigationState | null>(null);

  const quotaAbortRef = useRef<AbortController | null>(null);
  const usageAbortRef = useRef<AbortController | null>(null);
  const quotaSeqRef = useRef(0);
  const usageSeqRef = useRef(0);

  const contextKey = `${context.id}:${context.authorization_version ?? ""}`;
  const prevContextKeyRef = useRef(contextKey);

  const loadQuota = useCallback(async () => {
    quotaAbortRef.current?.abort();
    const controller = new AbortController();
    quotaAbortRef.current = controller;
    const seq = ++quotaSeqRef.current;
    setQuotaLoading(true);
    try {
      const result = await api.quota(controller.signal);
      if (controller.signal.aborted || seq !== quotaSeqRef.current) return;
      if (result) {
        setConfirmedQuota({ data: result, evaluatedAt: result.evaluated_at ?? null });
      } else {
        setConfirmedQuota(null);
      }
      setQuotaError(null);
    } catch (err) {
      if (controller.signal.aborted || seq !== quotaSeqRef.current || err instanceof HumanSuperseded) return;
      if (isAuthRefusal(err)) {
        setConfirmedQuota(null);
      }
      setQuotaError(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      if (!controller.signal.aborted && seq === quotaSeqRef.current) {
        setQuotaLoading(false);
      }
    }
  }, [api, t]);

  const loadUsage = useCallback(
    async (targetNav: UsageNavigationState, mode: "refresh" | "navigate") => {
      if (!canUsage) {
        setConfirmedUsage(null);
        setUsageError(null);
        setFailedTargetNav(null);
        setUsageLoading(false);
        return;
      }
      usageAbortRef.current?.abort();
      const controller = new AbortController();
      usageAbortRef.current = controller;
      const seq = ++usageSeqRef.current;
      const targetCursor = targetNav.cursors[targetNav.cursors.length - 1] ?? null;
      setUsageLoading(true);
      try {
        const result = await api.usage(targetCursor, controller.signal, targetNav.limit);
        if (controller.signal.aborted || seq !== usageSeqRef.current) return;
        if (mode === "navigate") {
          navRef.current = targetNav;
          commitNavRef.current(targetNav);
        }
        if (result) {
          setConfirmedUsage({
            page: result,
            positionKey: navPositionKey(targetNav),
            pageNumber: targetNav.cursors.length,
            limit: targetNav.limit,
            evaluatedAt: result.evaluated_at ?? null,
          });
        } else {
          setConfirmedUsage(null);
        }
        setUsageError(null);
        setFailedTargetNav(null);
      } catch (err) {
        if (controller.signal.aborted || seq !== usageSeqRef.current || err instanceof HumanSuperseded) return;
        if (isAuthRefusal(err)) {
          setConfirmedUsage(null);
          setFailedTargetNav(null);
        } else if (mode === "navigate") {
          setFailedTargetNav(targetNav);
        }
        setUsageError(err instanceof Error ? err.message : t("unavailable"));
      } finally {
        if (!controller.signal.aborted && seq === usageSeqRef.current) {
          setUsageLoading(false);
        }
      }
    },
    [api, canUsage, t],
  );

  // Immediately wipe retained data on context / authorization change, then load both sources.
  useEffect(() => {
    if (prevContextKeyRef.current !== contextKey) {
      prevContextKeyRef.current = contextKey;
      setConfirmedQuota(null);
      setQuotaError(null);
      setConfirmedUsage(null);
      setUsageError(null);
      setFailedTargetNav(null);
    }
    setFailedTargetNav(null);
    void loadQuota();
    void loadUsage(navRef.current, "refresh");
    return () => {
      quotaAbortRef.current?.abort();
      usageAbortRef.current?.abort();
    };
  }, [contextKey, loadQuota, loadUsage, refreshSignal]);

  const currentPosKey = navPositionKey(activeNav);
  const displayedUsage =
    confirmedUsage && confirmedUsage.positionKey === currentPosKey ? confirmedUsage : null;
  const allocations: Allocation[] | null = displayedUsage ? displayedUsage.page.items : null;
  const nextCursor = displayedUsage ? displayedUsage.page.next_cursor ?? null : null;
  const currentPageNumber = displayedUsage ? displayedUsage.pageNumber : activeNav.cursors.length;
  const hasRetainedRows = Boolean(allocations && allocations.length > 0);
  const initialSkeleton =
    quotaLoading && usageLoading && !confirmedQuota && !displayedUsage && !quotaError && !usageError;

  const navigateTo = (target: UsageNavigationState) => {
    if (usageLoading) return;
    setFailedTargetNav(null);
    void loadUsage(target, "navigate");
  };

  const handleRetryQuota = () => {
    if (quotaLoading) return;
    void loadQuota();
    if (usageError) {
      const target = failedTargetNav ?? activeNav;
      void loadUsage(target, failedTargetNav ? "navigate" : "refresh");
    }
  };

  const handleRetryUsage = () => {
    if (usageLoading) return;
    const target = failedTargetNav ?? activeNav;
    void loadUsage(target, failedTargetNav ? "navigate" : "refresh");
    if (quotaError) {
      void loadQuota();
    }
  };

  return (
    <div className="space-y-6" data-testid="usage-view">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("usageTitle")}</h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("usageSub")}</p>
        </div>
        <Badge tone="neutral">{t("notBillable")}</Badge>
      </div>

      {initialSkeleton ? <TableSkeleton rows={3} /> : null}

      {quotaError ? (
        <div
          role="alert"
          data-testid="usage-quota-alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <div className="space-y-0.5">
            <span>{quotaError}</span>
            {confirmedQuota ? (
              <p className="text-xs opacity-90">
                {t("usageQuotaStaleNotice")}
                {confirmedQuota.evaluatedAt ? (
                  <>
                    {" · "}
                    {t("usageLastConfirmed")}{" "}
                    <RelativeTime iso={confirmedQuota.evaluatedAt} className="font-medium" />
                  </>
                ) : null}
              </p>
            ) : null}
          </div>
          <Button
            variant="secondary"
            size="sm"
            data-testid="usage-quota-retry"
            disabled={quotaLoading}
            onClick={handleRetryQuota}
          >
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {confirmedQuota ? (
        <Card>
          <CardHeader
            title={t("quotasTitle")}
            subtitle={`${t("maxTimeoutLabel")} : ${formatDurationSeconds(Number(confirmedQuota.data.max_timeout_seconds), locale)}`}
            icon={<Gauge className="h-4 w-4" />}
            action={
              <TechDetailsButton
                label={t("techDetailsShort")}
                entries={[
                  { label: "Read Receipt ID", value: confirmedQuota.data.read_receipt.request_id },
                  { label: "Audit Event ID", value: confirmedQuota.data.read_receipt.audit_event_id },
                ]}
              />
            }
          />
          <div className="px-5 pb-5">
            <QuotaGaugeChart quota={confirmedQuota.data.quota} />
          </div>
        </Card>
      ) : null}

      {canUsage ? (
        <div className="space-y-4">
          <nav
            aria-label={t("usagePaginationNav")}
            data-testid="usage-pagination-nav"
            className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3 text-xs"
          >
            <label className="inline-flex items-center gap-2 text-[var(--ink-secondary)]">
              <span>{t("usageRowsPerPage")}</span>
              <select
                data-testid="usage-page-size"
                value={activeNav.limit}
                disabled={usageLoading}
                onChange={(e) => {
                  const nextLimit = Number(e.target.value) as UsagePageSize;
                  if (USAGE_PAGE_SIZES.includes(nextLimit)) {
                    navigateTo({ limit: nextLimit, cursors: [null] });
                  }
                }}
                className="rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1 text-xs font-medium text-[var(--ink)]"
              >
                {USAGE_PAGE_SIZES.map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </select>
            </label>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                data-testid="usage-page-first"
                disabled={usageLoading || activeNav.cursors.length < 2}
                onClick={() => navigateTo({ limit: activeNav.limit, cursors: [null] })}
              >
                {t("usageFirstPage")}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                data-testid="usage-page-prev"
                disabled={usageLoading || activeNav.cursors.length < 2}
                onClick={() =>
                  navigateTo({
                    limit: activeNav.limit,
                    cursors: activeNav.cursors.slice(0, -1),
                  })
                }
              >
                {t("usagePrevPage")}
              </Button>
              <span
                aria-live="polite"
                data-testid="usage-page-indicator"
                className="px-2 font-medium tabular-nums text-[var(--ink)]"
              >
                {t("usagePageLabel")} {currentPageNumber}
              </span>
              <Button
                variant="secondary"
                size="sm"
                data-testid="usage-page-next"
                disabled={usageLoading || !nextCursor}
                onClick={() => {
                  if (nextCursor) {
                    navigateTo({
                      limit: activeNav.limit,
                      cursors: [...activeNav.cursors, nextCursor],
                    });
                  }
                }}
              >
                {t("next")}
              </Button>
            </div>
          </nav>

          {usageError ? (
            <div
              role="alert"
              data-testid="usage-allocations-alert"
              className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
            >
              <div className="space-y-0.5">
                <span>{usageError}</span>
                {failedTargetNav ? (
                  <p className="text-xs opacity-90">
                    {t("usageNavFailedNotice")} ({t("usagePageLabel")} {failedTargetNav.cursors.length})
                  </p>
                ) : hasRetainedRows && displayedUsage ? (
                  <p className="text-xs opacity-90">
                    {t("usageStaleNotice")}
                    {displayedUsage.evaluatedAt ? (
                      <>
                        {" · "}
                        {t("usageLastConfirmed")}{" "}
                        <RelativeTime iso={displayedUsage.evaluatedAt} className="font-medium" />
                      </>
                    ) : null}
                  </p>
                ) : null}
              </div>
              <Button
                variant="secondary"
                size="sm"
                data-testid="usage-allocations-retry"
                disabled={usageLoading}
                onClick={handleRetryUsage}
              >
                {t("retry")}
              </Button>
            </div>
          ) : null}

          {!initialSkeleton && usageLoading && !displayedUsage ? <TableSkeleton rows={3} /> : null}

          {!usageError && allocations !== null && allocations.length === 0 ? (
            <EmptyState
              icon={<Layers className="h-6 w-6" />}
              title={t("noAllocationsTitle")}
              description={t("noAllocationsDesc")}
            />
          ) : null}

          {allocations !== null && allocations.length > 0 && displayedUsage ? (
            <Card className="overflow-hidden">
              {displayedUsage.evaluatedAt ? (
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-5 py-2.5 text-xs text-[var(--ink-muted)]">
                  <span>
                    {t("usagePageLabel")} {displayedUsage.pageNumber}
                  </span>
                  <span>
                    {t("usageLastConfirmed")}{" "}
                    <RelativeTime iso={displayedUsage.evaluatedAt} className="font-medium text-[var(--ink-secondary)]" />
                  </span>
                </div>
              ) : null}
              <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("usageTitle")}>
                <table className="ag-table ag-table-stack">
                  <thead>
                    <tr>
                      <th>Worker</th>
                      <th>Runtime</th>
                      <th>{t("durationColumn")}</th>
                      <th>{t("cpu")}</th>
                      <th>{t("memory")}</th>
                      <th>{t("date")}</th>
                      <th className="text-right">{t("actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {allocations.map((alloc, i) => {
                      const rowNumber = (displayedUsage.pageNumber - 1) * displayedUsage.limit + i + 1;
                      return (
                        <tr key={alloc.attempt_id}>
                          <td data-label="Worker" className="font-medium text-[var(--ink)]">
                            {locale === "fr" ? `Exécution #${rowNumber}` : `Run #${rowNumber}`}
                          </td>
                          <td data-label="Runtime">
                            <Badge tone="neutral">{humanRuntimeLabel(alloc.source.runtime_kind)}</Badge>
                          </td>
                          <td data-label={t("durationColumn")} className="tabular-nums text-xs">
                            {formatPerSecond(alloc.duration_ns, locale)} s
                          </td>
                          <td data-label={t("cpu")} className="tabular-nums text-xs">
                            {formatPerSecond(alloc.cpu_millicore_nanoseconds, locale)} mCPU·s
                          </td>
                          <td data-label={t("memory")} className="tabular-nums text-xs">
                            {formatGibSeconds(alloc.memory_byte_nanoseconds, locale)}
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
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Card>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
