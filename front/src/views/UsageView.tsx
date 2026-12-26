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

interface LastUsageState {
  page: UsagePage;
  positionKey: string;
  pageNumber: number;
  limit: UsagePageSize;
  stale: boolean;
}

function readTimedOut(error: unknown): boolean {
  if (error instanceof DOMException) return error.name === "TimeoutError";
  return (
    error instanceof HumanApiError &&
    error.code === "request_timeout" &&
    error.retryAction === "retry" &&
    (error.status === 408 || error.status === 504)
  );
}

function navPositionKey(nav: UsageNavigationState): string {
  const currentCursor = nav.cursors[nav.cursors.length - 1] ?? null;
  return `${nav.limit}:${nav.cursors.length}:${currentCursor ?? ""}`;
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
  const [localNav, setLocalNav] = useState<UsageNavigationState>(
    navigation ?? INITIAL_USAGE_NAVIGATION,
  );
  const activeNav = navigation ?? localNav;

  const navRef = useRef<UsageNavigationState>(activeNav);
  navRef.current = activeNav;
  const uncontrolledRef = useRef(navigation === undefined);
  uncontrolledRef.current = navigation === undefined;
  const onNavigationChangeRef = useRef(onNavigationChange);
  onNavigationChangeRef.current = onNavigationChange;

  const [quota, setQuota] = useState<HumanQuota | null>(null);
  const [last, setLast] = useState<LastUsageState | null>(null);
  const [loading, setLoading] = useState(true);
  const [quotaArrived, setQuotaArrived] = useState(false);
  const [pageArrived, setPageArrived] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [failedTargetNav, setFailedTargetNav] = useState<UsageNavigationState | null>(null);

  const retryRef = useRef<HTMLButtonElement>(null);
  const pagesRef = useRef<HTMLElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  const loadSeqRef = useRef(0);

  const contextKey = `${context.id}:${context.authorization_version ?? ""}`;
  const prevContextKeyRef = useRef(contextKey);

  const load = useCallback(
    async (to: UsageNavigationState, mode: "refresh" | "navigate", force = false) => {
      if (!force && abortRef.current && !abortRef.current.signal.aborted) return;
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const seq = ++loadSeqRef.current;
      const targetCursor = to.cursors[to.cursors.length - 1] ?? null;
      const toKey = navPositionKey(to);
      setRefreshing(mode === "refresh");
      setLoading(true);
      setQuotaArrived(false);
      setPageArrived(false);

      const quotaRead = api.quota(controller.signal);
      const pageRead = canUsage ? api.usage(targetCursor, controller.signal, to.limit) : Promise.resolve(null);
      const current = () => !controller.signal.aborted && seq === loadSeqRef.current;
      const snapshot = (page: UsagePage): LastUsageState => ({
        page,
        positionKey: toKey,
        pageNumber: to.cursors.length,
        limit: to.limit,
        stale: false,
      });
      // An in-place refresh can publish each success independently. Navigation
      // and the joint timeout policy still settle only after both responses.
      if (mode === "refresh") {
        void quotaRead.then(
          (value) => {
            if (!current() || !value) return;
            setQuota(value);
            setQuotaArrived(true);
          },
          () => {},
        );
        void pageRead.then(
          (value) => {
            if (!current() || !value) return;
            setLast(snapshot(value));
            setPageArrived(true);
          },
          () => {},
        );
      }

      const [qRes, uRes] = await Promise.allSettled([quotaRead, pageRead]);
      if (controller.signal.aborted || seq !== loadSeqRef.current) return;

      const describe = (e: unknown) => (e instanceof Error ? e.message.trim() : "");
      let firstErr: string | null = null;

      if (qRes.status === "fulfilled") {
        setQuota(qRes.value ?? null);
      } else {
        setQuota(null);
        if (!(qRes.reason instanceof HumanSuperseded)) {
          firstErr = describe(qRes.reason);
        }
      }

      if (!canUsage) {
        setLast(null);
        setFailedTargetNav(null);
      } else if (uRes.status === "fulfilled") {
        const result = uRes.value ?? null;
        if (result) {
          if (mode === "navigate") {
            navRef.current = to;
            if (uncontrolledRef.current) setLocalNav(to);
            onNavigationChangeRef.current?.(to);
          } else if (uncontrolledRef.current) {
            onNavigationChangeRef.current?.(to);
          }
          setLast(snapshot(result));
        } else {
          setLast(null);
        }
        setFailedTargetNav(null);
      } else {
        const delayed =
          readTimedOut(uRes.reason) &&
          (qRes.status === "fulfilled" || readTimedOut(qRes.reason));
        setLast((prev) =>
          delayed &&
          mode === "refresh" &&
          prev?.positionKey === toKey &&
          prev.page.items.length > 0
            ? { ...prev, stale: true }
            : null,
        );
        setFailedTargetNav(mode === "navigate" ? to : null);
        if (!(uRes.reason instanceof HumanSuperseded)) {
          const usageError = describe(uRes.reason);
          if (firstErr === null) {
            firstErr = usageError;
          } else if (firstErr && usageError && firstErr !== usageError) {
            firstErr = `Quota · ${firstErr} / Allocations · ${usageError}`;
          } else if (!firstErr && usageError) {
            firstErr = usageError;
          }
        }
      }

      abortRef.current = null;
      const retry = retryRef.current;
      if (firstErr === null && retry && retry.ownerDocument?.activeElement === retry) {
        pagesRef.current?.focus();
      }
      setError(firstErr);
      setLoading(false);
    },
    [api, canUsage],
  );

  // Immediately wipe retained data on context / authorization change, then load both sources.
  useEffect(() => {
    if (prevContextKeyRef.current !== contextKey) {
      prevContextKeyRef.current = contextKey;
      setQuota(null);
      setLast(null);
      setError(null);
      setFailedTargetNav(null);
    }
    setFailedTargetNav(null);
    void load(navRef.current, "refresh", true);
    return () => {
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, [contextKey, load, refreshSignal]);

  useEffect(() => {
    if (typeof document === "undefined") return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && !api.readBudgetStopped) {
        void load(navRef.current, "refresh");
      }
    }, 30_000);
    return () => clearInterval(timer);
  }, [api, contextKey, load]);

  type SortableMeasure = "duration_ns" | "cpu_millicore_nanoseconds" | "memory_byte_nanoseconds";
  const [sort, setSort] = useState<{ field: SortableMeasure; descending: boolean } | null>(null);
  const measureHeader = (field: SortableMeasure, label: string) => {
    const active = sort?.field === field;
    return (
      <th className="ag-measure-sort" aria-sort={active ? (sort.descending ? "descending" : "ascending") : undefined}>
        <button
          type="button"
          onClick={() =>
            setSort({
              field,
              descending: active && !sort.descending,
            })
          }
        >
          {label} {active ? (sort.descending ? "↓" : "↑") : "↕"}
        </button>
      </th>
    );
  };

  const currentPosKey = navPositionKey(activeNav);
  const displayedUsage = last && last.positionKey === currentPosKey ? last : null;
  const allocations: Allocation[] | null = displayedUsage ? displayedUsage.page.items : null;
  const displayRows = (allocations ?? []).map((alloc, i) => ({ alloc, i }));
  if (sort) {
    displayRows.sort((left, right) => {
      const a = BigInt(left.alloc[sort.field]);
      const b = BigInt(right.alloc[sort.field]);
      return (a < b ? -1 : a > b ? 1 : 0) * (sort.descending ? -1 : 1);
    });
  }
  const keepPage = loading && refreshing && !pageArrived && displayedUsage !== null;
  const showPage = !loading || pageArrived || keepPage;
  const reading = displayedUsage?.stale ? t("staleWarning") : keepPage ? t("loading") : undefined;
  const focusInUsage = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const target = focusInUsage.current;
    if (!target || target.isConnected || (loading && !pageArrived)) return;
    focusInUsage.current = null;
    if (target.ownerDocument.activeElement === target.ownerDocument.body) {
      (retryRef.current ?? pagesRef.current)?.focus();
    }
  }, [loading, pageArrived, last]);
  const nextCursor = displayedUsage ? displayedUsage.page.next_cursor ?? null : null;
  const currentPageNumber = displayedUsage ? displayedUsage.pageNumber : activeNav.cursors.length;

  const readAt = (at: string, id: string) => (
    <time data-testid={id} dateTime={at}>
      {new Date(at).toLocaleString(locale === "fr" ? "fr-FR" : "en-US", {
        year: "numeric",
        month: "numeric",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
        second: "2-digit",
        timeZoneName: "shortOffset",
      })}
    </time>
  );

  const navigateTo = (target: UsageNavigationState) => {
    if (loading) return;
    void load(target, "navigate");
  };

  const handleRetry = () => {
    if (loading) return;
    const target = failedTargetNav ?? navRef.current;
    void load(target, failedTargetNav ? "navigate" : "refresh");
  };

  const turn = (testId: string, label: string, cursors: readonly (string | null)[] | null) => {
    const unavailable = loading || !cursors;
    return (
      <Button
        variant="secondary"
        size="sm"
        data-testid={testId}
        aria-disabled={unavailable || undefined}
        onClick={() => {
          if (!unavailable && cursors) {
            navigateTo({ limit: activeNav.limit, cursors });
          }
        }}
      >
        {label}
      </Button>
    );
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

      {loading ? <TableSkeleton rows={3} /> : null}

      {error !== null ? (
        <div
          role={loading ? "status" : "alert"}
          data-testid="usage-error-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <div className="space-y-0.5">
            <span>{loading ? t("loading") : error || t("unavailable")}</span>
            {!loading && failedTargetNav ? (
              <p className="text-xs opacity-90">
                {t("usageNavFailedNotice")} ({t("usagePageLabel")} {failedTargetNav.cursors.length})
              </p>
            ) : null}
          </div>
          <Button
            ref={retryRef}
            variant="secondary"
            size="sm"
            data-testid="usage-allocations-retry"
            loading={loading}
            onClick={handleRetry}
          >
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {(!loading || quotaArrived) && quota ? (
        <Card>
          <CardHeader
            title={t("quotasTitle")}
            subtitle={`${t("maxTimeoutLabel")} : ${formatDurationSeconds(Number(quota.max_timeout_seconds), locale)}`}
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
            {quota.evaluated_at ? (
              <p className="mt-2 text-xs text-[var(--ink-muted)]">
                {locale === "fr" ? "Quota lu le " : "Quota read on "}
                {readAt(quota.evaluated_at, "quota-read-at")}
              </p>
            ) : null}
          </div>
        </Card>
      ) : null}

      {canUsage ? (
        <div
          className="space-y-4"
          onFocusCapture={(event) => { focusInUsage.current = event.target; }}
        >
          <nav
            ref={pagesRef}
            tabIndex={-1}
            aria-label={t("usagePaginationNav")}
            data-testid="usage-pagination-nav"
            className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3 text-xs"
          >
            <label className="inline-flex items-center gap-2 text-[var(--ink-secondary)]">
              <span>{t("usageRowsPerPage")}</span>
              <select
                data-testid="usage-page-size"
                value={activeNav.limit}
                aria-disabled={loading || undefined}
                onChange={(e) => {
                  if (loading) return;
                  const raw =
                    e.target?.value ??
                    (e.currentTarget
                      ? String(USAGE_PAGE_SIZES[e.currentTarget.selectedIndex] ?? "")
                      : "");
                  const nextLimit = Number(raw) as UsagePageSize;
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
              {turn("usage-page-first", t("usageFirstPage"), activeNav.cursors.length > 1 ? [null] : null)}
              {turn(
                "usage-page-prev",
                t("usagePrevPage"),
                activeNav.cursors.length > 1 ? activeNav.cursors.slice(0, -1) : null,
              )}
              <span
                aria-live="polite"
                data-testid="usage-page-indicator"
                className="px-2 font-medium tabular-nums text-[var(--ink)]"
              >
                {t("usagePageLabel")} {currentPageNumber}
              </span>
              {turn(
                "usage-page-next",
                t("next"),
                nextCursor ? [...activeNav.cursors, nextCursor] : null,
              )}
            </div>
          </nav>

          {showPage && displayedUsage && (keepPage || displayedUsage.stale || displayedUsage.page.evaluated_at) ? (
            <p
              className="text-sm text-[var(--ink-secondary)]"
              role="status"
              data-testid="usage-allocations-status"
            >
              {keepPage && <strong>{t("loading")} </strong>}
              {displayedUsage.stale && <strong>{t("staleWarning")} </strong>}
              {displayedUsage.page.evaluated_at ? (
                <>
                  {locale === "fr" ? "Allocations lues le " : "Allocations read on "}
                  {readAt(displayedUsage.page.evaluated_at, "allocation-read-at")}
                </>
              ) : null}
            </p>
          ) : null}

          {showPage && displayedUsage?.page.read_receipt ? (
            <TechDetailsButton
              subtitle={reading}
              label={locale === "fr" ? "Reçu de lecture des allocations" : "Allocation read receipt"}
              entries={[
                { label: "Read Receipt ID", value: displayedUsage.page.read_receipt.request_id },
                { label: "Audit Event ID", value: displayedUsage.page.read_receipt.audit_event_id },
              ]}
            />
          ) : null}

          {showPage && allocations !== null ? (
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
                    <thead className="ag-measure-head">
                      <tr>
                        <th>Worker</th>
                        <th>Runtime</th>
                        {measureHeader("duration_ns", t("durationColumn"))}
                        {measureHeader("cpu_millicore_nanoseconds", t("cpu"))}
                        {measureHeader("memory_byte_nanoseconds", t("memory"))}
                        <th>{t("date")}</th>
                        <th className="text-right">{t("actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {displayRows.map(({ alloc, i }) => {
                        const rowNumber =
                          ((displayedUsage?.pageNumber ?? 1) - 1) * (displayedUsage?.limit ?? activeNav.limit) + i + 1;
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
                              {Number.isFinite(Date.parse(alloc.finished_at)) ? (
                                <RelativeTime iso={alloc.finished_at} className="text-xs text-[var(--ink-muted)]" />
                              ) : (
                                <span>{alloc.finished_at} · {locale === "fr" ? "UTC du registre" : "Ledger UTC"}</span>
                              )}
                            </td>
                            <td data-label={t("actions")} className="text-right">
                              <TechDetailsButton
                                detached
                                subtitle={reading}
                                label={t("techDetailsShort")}
                                entries={[
                                  { label: locale === "fr" ? "Début" : "Started", value: alloc.started_at },
                                  { label: locale === "fr" ? "Fin" : "Finished", value: alloc.finished_at },
                                  { label: locale === "fr" ? "Durée (ns)" : "Duration (ns)", value: alloc.duration_ns },
                                  { label: "CPU (mCPU·ns)", value: alloc.cpu_millicore_nanoseconds },
                                  { label: locale === "fr" ? "Mémoire (octet·ns)" : "Memory (byte·ns)", value: alloc.memory_byte_nanoseconds },
                                  { label: locale === "fr" ? "Méthode" : "Method", value: String(alloc.method_version) },
                                  { label: t("provenance"), value: t("observed") },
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
            )
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
