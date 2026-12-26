import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Cpu,
  Gauge,
  GlobeLock,
  Layers,
  Play,
  ShieldCheck,
  Users,
} from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { HumanContext } from "../human-model.ts";
import { can } from "../access-model.ts";
import { type HumanSummary, type SummaryWindow } from "../summary-model.ts";
import type { JournalTrends, TrendWindow } from "../journal-trends-model.ts";
import type { GuardTelemetry, GuardTelemetryWindow } from "../guard-telemetry-model.ts";
import {
  formatCount,
  formatGroupedInteger,
  formatPerSecond,
  formatGibSeconds,
  humanAttentionKind,
  humanBrokerState,
  humanRuntimeLabel,
  humanTenantName,
  humanWorkerState,
} from "../human-display.ts";
import type { AttentionTarget } from "./SupervisionView.tsx";
import { overviewVerdicts } from "../overview-verdicts.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card, CardHeader, KpiCard } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { KpiGridSkeleton, Skeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { TechDetailsButton } from "../ui/TechDetailsDrawer.tsx";
import { RadixSelect } from "../ui/RadixPrimitives.tsx";
import { VerdictDistributionChart } from "../components/charts/VerdictDistributionChart.tsx";
import { ActivityLatencyChart, type ActivityLatencyPoint } from "../components/charts/ActivityLatencyChart.tsx";
import { QuotaGaugeChart } from "../components/charts/QuotaGaugeChart.tsx";
import { EgressKillSwitchPanel } from "../components/charts/EgressKillSwitchPanel.tsx";
import { OnboardingGuide } from "../components/OnboardingGuide.tsx";
import { cn } from "../ui/cn.ts";

export type OverviewPeriod = "1h" | "24h" | "7d" | "30d";

const PERIOD_TO_SUMMARY: Record<OverviewPeriod, SummaryWindow> = {
  "1h": "24h",
  "24h": "24h",
  "7d": "7d",
  "30d": "30d",
};

const PERIOD_TO_TREND: Record<OverviewPeriod, TrendWindow> = {
  "1h": "1h",
  "24h": "24h",
  "7d": "7d",
  "30d": "7d",
};

const PERIOD_TO_GUARD: Record<OverviewPeriod, GuardTelemetryWindow> = {
  "1h": "1h",
  "24h": "24h",
  "7d": "7d",
  "30d": "7d",
};

function formatBucketTick(iso: string, period: OverviewPeriod | TrendWindow, locale: "fr" | "en"): string {
  const d = new Date(iso);
  if (period === "7d" || period === "30d") {
    return new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
      day: "2-digit",
      month: "short",
      timeZone: "UTC",
    }).format(d);
  }
  return new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
    hour: "2-digit",
    minute: "2-digit",
    timeZone: "UTC",
  }).format(d);
}

export function OverviewView({
  api,
  context,
  refreshSignal,
  versionsMatched = false,
  onboardingDismissed = false,
  onDismissOnboarding,
  onOpenSimulator,
  onOpenHealth,
  onOpenEgressWizard,
  onNavigate,
  onAccessDoubt,
  onPendingApprovalsCount,
}: {
  api: HumanApiClient;
  context: HumanContext;
  refreshSignal: number;
  versionsMatched?: boolean;
  onboardingDismissed?: boolean;
  onDismissOnboarding?: () => void;
  onOpenSimulator?: () => void;
  onOpenHealth?: () => void;
  onOpenEgressWizard?: () => void;
  onNavigate: (view: string, target?: AttentionTarget) => void;
  onAccessDoubt: () => void;
  onPendingApprovalsCount?: (count: number) => void;
}) {
  const { t, locale } = useI18n();
  const [telemetryUnavailable, setTelemetryUnavailable] = useState(false);
  const [period, setPeriod] = useState<OverviewPeriod>("24h");
  const [cadenceMs, setCadenceMs] = useState<number>(120000);
  const [summary, setSummary] = useState<HumanSummary | null>(null);
  const [trends, setTrends] = useState<JournalTrends | null>(null);
  const [telemetry, setTelemetry] = useState<GuardTelemetry | null>(null);
  const [showAllFacts, setShowAllFacts] = useState(false);
  const [pendingCount, setPendingCount] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const reading = useRef(false);

  const canSummary = can(context, "summary_read");
  const canTrends = can(context, "journal_trends_read");
  const canApprovals = can(context, "launch_approve");
  const isAdmin = context.mode === "administration";

  const loadData = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    reading.current = true;
    if (!summary) {
      setError(null);
      setLoading(true);
    }

    // Parallel fetches — eliminates request waterfalls (react-best-practices: async-parallel)
    const [summaryRes, trendsRes, telemetryRes, approvalsRes] = await Promise.allSettled([
      canSummary ? api.summary(PERIOD_TO_SUMMARY[period], controller.signal) : Promise.resolve(null),
      canTrends ? api.journalTrends(PERIOD_TO_TREND[period], controller.signal) : Promise.resolve(null),
      canSummary ? api.guardTelemetry(PERIOD_TO_GUARD[period], controller.signal) : Promise.resolve(null),
      canApprovals ? api.pendingApprovals(controller.signal) : Promise.resolve(null),
    ]);

    if (controller.signal.aborted) return;
    reading.current = false;

    if (summaryRes.status === "fulfilled") {
      setError(null);
      setSummary(summaryRes.value);
    } else if (!(summaryRes.reason instanceof HumanSuperseded)) {
      if (summaryRes.reason instanceof HumanApiError && summaryRes.reason.status === 403) {
        setSummary(null);
        setTrends(null);
        setTelemetry(null);
        setPendingCount(null);
        onPendingApprovalsCount?.(0);
        onAccessDoubt();
        setLoading(false);
        return;
      }
      setError((summaryRes.reason instanceof Error && summaryRes.reason.message.trim()) || t("unavailable"));
    }

    if (trendsRes.status === "fulfilled") {
      setTrends(trendsRes.value);
    } else if (!(trendsRes.reason instanceof HumanSuperseded)) {
      setTrends(null);
    }

    if (telemetryRes.status === "fulfilled") {
      setTelemetryUnavailable(false);
      setTelemetry(telemetryRes.value);
    } else if (!(telemetryRes.reason instanceof HumanSuperseded)) {
      setTelemetryUnavailable(true);
      setTelemetry(null);
    }

    if (approvalsRes.status === "fulfilled") {
      if (approvalsRes.value) {
        const pending = approvalsRes.value.items.filter((i) => i.status === "pending").length;
        setPendingCount(pending);
        onPendingApprovalsCount?.(pending);
      } else {
        setPendingCount(null);
        onPendingApprovalsCount?.(0);
      }
    } else if (!(approvalsRes.reason instanceof HumanSuperseded)) {
      setPendingCount(null);
      onPendingApprovalsCount?.(0);
    }

    setLoading(false);
  }, [api, canApprovals, canSummary, canTrends, onAccessDoubt, onPendingApprovalsCount, period, summary, t]);

  useEffect(() => {
    void loadData();
    return () => abortRef.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [context.id, period, refreshSignal]);

  const latestLoad = useRef(loadData);
  useEffect(() => {
    latestLoad.current = loadData;
  }, [loadData]);

  useEffect(() => {
    if (cadenceMs <= 0 || api.readBudgetStopped) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && !reading.current) void latestLoad.current();
    }, cadenceMs);
    return () => clearInterval(timer);
  }, [cadenceMs, api.readBudgetStopped, context.id, period]);

  const verdictData = overviewVerdicts(period, summary, telemetry);
  const totalVerdicts = verdictData
    ? verdictData.allow + verdictData.deny + verdictData.requireApproval + (verdictData.review ?? 0)
    : null;
  const verdictSource = telemetry?.window === period ? t("verdictSourceTelemetry") : t("navJournal");

  const activityTelemetry = telemetry?.buckets.length ? telemetry : null;
  const activityWindow = activityTelemetry?.window ?? trends?.window;
  const activitySubtitle = !activityTelemetry
    ? t("activityOnlySub")
    : activityTelemetry.buckets.some((b) => b.p50_ms != null || b.p95_ms != null)
      ? t("activityLatencySub")
      : locale === "fr"
        ? "Aucune mesure de latence sur ces tranches"
        : "No latency measurements in these buckets";
  const windowLabel = (win: string) => locale === "fr" ? win.replace("d", "j") : win;

  // Build trend points for Recharts ComposedChart
  const activityPoints = useMemo<ActivityLatencyPoint[]>(() => {
    const detail = new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
      timeZone: "UTC", year: "numeric", month: "short", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3,
    });
    if (activityTelemetry) {
      return activityTelemetry.buckets.map((b) => ({
        label: formatBucketTick(b.start_at, activityWindow ?? period, locale),
        rangeLabel: `${detail.format(new Date(b.start_at))} – ${detail.format(new Date(b.end_at))} UTC`,
        allow: b.allow,
        deny: b.deny,
        review: b.require_approval,
        p50Ms: b.p50_ms,
        p95Ms: b.p95_ms,
      }));
    }
    if (trends && trends.buckets.length > 0) {
      return trends.buckets.map((b) => ({
        label: formatBucketTick(b.start_at, activityWindow ?? period, locale),
        rangeLabel: `${detail.format(new Date(b.start_at))} – ${detail.format(new Date(b.end_at))} UTC`,
        allow: b.counts?.allow ?? 0,
        deny: b.counts?.deny ?? 0,
        review: b.counts?.review ?? 0,
        unspecified: b.counts?.unspecified ?? 0,
        indeterminate: b.counts === null,
      }));
    }
    return [];
  }, [activityTelemetry, activityWindow, locale, period, trends]);

  // Authorized summary sections only — zero gray "Non accordé" overload!
  const workersSec = summary?.sections.workers.status === "ready" ? summary.sections.workers.data : null;
  const brokersSec = summary?.sections.brokers.status === "ready" ? summary.sections.brokers.data : null;
  const usage = summary?.period.window === period ? summary.sections.usage : undefined;
  const quotaSec = summary?.sections.quota.status === "ready" ? summary.sections.quota.data : null;
  const measuredScope = telemetry?.buckets.reduce((n, b) => n + b.count, 0) ?? 0;
  const latencyCoverage =
    telemetry && telemetry.latency_ms.samples > 0 && telemetry.latency_ms.samples < measuredScope
      ? `${telemetry.latency_ms.samples}/${measuredScope}${locale === "fr" ? " durées mesurées" : " measured durations"}`
      : null;
  const resourcesSec = summary?.sections.resources.status === "ready" ? summary.sections.resources.data : null;
  const membershipsSec = summary?.sections.memberships.status === "ready" ? summary.sections.memberships.data : null;
  const attentionSec = summary?.sections.attention.status === "ready" ? summary.sections.attention.data : null;
  // The registry limits the list to its latest items but reports counts for every kind.
  const attentionTotal = attentionSec
    ? Object.values(attentionSec.by_kind).reduce((sum, count) => sum + BigInt(count), 0n)
    : 0n;

  // One subject can account for several facts in this response.
  const subjectNumbers = useMemo(() => {
    const ordinals = new Map<string, number>();
    return attentionSec?.items.map((item) => {
      const key = `${item.subject_kind}:${item.subject_id}`;
      if (!ordinals.has(key)) ordinals.set(key, ordinals.size + 1);
      return ordinals.get(key);
    });
  }, [attentionSec]);

  const totalResources = useMemo(() => {
    if (!resourcesSec) return null;
    return Object.values(resourcesSec.by_kind).reduce((acc, v) => acc + BigInt(v), 0n);
  }, [resourcesSec]);

  const renderWorkerCounts = (states: Readonly<Record<string, string>>, held: string) =>
    [
      ...Object.entries(states).map(([state, n]) => `${humanWorkerState(state, locale)} ${formatGroupedInteger(n, locale)}`),
      `${locale === "fr" ? "Réservations " : "Reservations "}${formatGroupedInteger(held, locale)}`,
    ].join(" · ");

  const activeWorkersCount = useMemo(() => {
    if (!workersSec) return null;
    return ["reserved", "preparing", "created", "start_issued", "running", "stopping"].reduce(
      (acc, k) => acc + BigInt(workersSec.by_state[k] ?? "0"),
      0n,
    );
  }, [workersSec]);

  const activeBrokersCount = useMemo(() => {
    if (!brokersSec) return null;
    return BigInt(brokersSec.by_state.current ?? "0");
  }, [brokersSec]);

  const partialSummary =
    !verdictData &&
    summary?.period.window === period &&
    summary.sections.decisions.status === "ready" &&
    !summary.sections.decisions.data.complete
      ? summary.sections.decisions.data
      : null;
  const tenantLabel = humanTenantName(context, locale);
  const cadenceOptions = [
    { value: "30000", label: `${t("autoRefresh")} · ${t("every30s")}` },
    { value: "120000", label: `${t("autoRefresh")} · ${t("every2m")}` },
    { value: "0", label: t("manual") },
  ];
  const cadenceLabel = cadenceOptions.find((item) => item.value === String(cadenceMs))?.label;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">
              {isAdmin ? t("overviewAdminTitle") : t("overviewPersonalTitle")}
            </h1>
            <Badge tone={isAdmin ? "indigo" : "neutral"}>{tenantLabel}</Badge>
          </div>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">
            {isAdmin ? t("overviewAdminSub") : t("overviewPersonalSub")}
          </p>
        </div>

        {/* Single unified toolbar: 1-Click Action Simulator CTA + Period pills + Auto-refresh cadence */}
        <div className="flex flex-wrap items-center gap-2">
          {onOpenSimulator ? (
            <Button
              variant="accent"
              size="sm"
              onClick={onOpenSimulator}
              data-testid="open-action-simulator"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("simulateActionCta")}</span>
            </Button>
          ) : null}

          <div
            role="group"
            aria-label={t("periodLabel")}
            className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1 shadow-[var(--shadow-xs)]"
          >
            {(["1h", "24h", "7d", "30d"] as const).map((win) => (
              <button
                key={win}
                type="button"
                aria-pressed={period === win}
                data-testid={`overview-period-${win}`}
                onClick={() => {
                  if (period === win) return;
                  setLoading(true);
                  setPeriod(win);
                }}
                className={cn(
                  "rounded-lg px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer",
                  period === win
                    ? "bg-[var(--primary)] text-[var(--primary-ink)]"
                    : "text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                )}
              >
                {win === "7d" && locale === "fr" ? "7j" : win === "30d" && locale === "fr" ? "30j" : win}
              </button>
            ))}
          </div>

          <RadixSelect
            value={String(cadenceMs)}
            onValueChange={(v) => setCadenceMs(Number(v))}
            ariaLabel={`${locale === "fr" ? "Actualisation" : "Refresh interval"} · ${cadenceLabel ?? t("autoRefresh")}`}
            placeholder={t("autoRefresh")}
            className="h-9 text-xs"
            options={cadenceOptions}
          />
        </div>
      </div>

      {/* First-Run Onboarding Guide (shown cleanly on fresh/empty workspaces, dismissible) */}
      {!onboardingDismissed && !loading && totalVerdicts === 0 && onDismissOnboarding && onOpenHealth && onOpenSimulator && onOpenEgressWizard ? (
        <OnboardingGuide
          versionsMatched={versionsMatched}
          hasEgressRules={(telemetry?.egress.active_grants ?? 0) > 0}
          canManageEgress={can(context, "egress_grant_approve")}
          onOpenHealth={onOpenHealth}
          onOpenEgressWizard={onOpenEgressWizard}
          onOpenSimulator={onOpenSimulator}
          onOpenSessions={() => onNavigate("sessions")}
          onDismiss={onDismissOnboarding}
        />
      ) : null}

      {/* Freshness / Authority / Provenance Status Strip (zero raw UUIDs!) */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          {summary ? (
            <Badge tone={error ? "amber" : "emerald"} dot>
              {error ? t("staleWarning") : t("snapshotVerified")}
            </Badge>
          ) : null}
          {summary ? (
            <span className="inline-flex items-center gap-1.5 text-[var(--ink-muted)]">
              <Clock className="h-3.5 w-3.5" aria-hidden="true" />
              <RelativeTime iso={summary.evaluated_at} />
            </span>
          ) : null}
          {workersSec?.runtime_inventory === "unknown" ? (
            <span className="hidden md:inline text-[var(--ink-muted)]">· {t("runtimeInventoryUnknown")}</span>
          ) : null}
        </div>

        <div className="flex items-center gap-2">
          {summary ? (
            <TechDetailsButton
              label={t("techDetailsShort")}
              entries={[
                { label: "Tenant ID", value: context.tenant_id },
                { label: "Organization Scope", value: context.organization_scope },
                { label: "Read Receipt Request ID", value: summary.read_receipt.request_id },
                { label: "Audit Event ID", value: summary.read_receipt.audit_event_id },
                { label: "Authorization Version", value: summary.authorization_version },
                ...(telemetry
                  ? [{ label: "Telemetry Receipt ID", value: telemetry.read_receipt.request_id }]
                  : []),
              ]}
            />
          ) : null}
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <span>{error}</span>
          <Button variant="secondary" size="sm" onClick={() => { if (!reading.current) void loadData(); }}>
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {api.readBudgetStopped ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--amber-border)] bg-[var(--amber-bg)] px-5 py-3 text-xs text-[var(--amber-ink)]">
          <span>{t("budgetStopped")}</span>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              api.allowReadAfterOperatorAction();
              void loadData();
            }}
          >
            {t("operatorRetry")}
          </Button>
        </div>
      ) : null}

      {telemetryUnavailable && !telemetry && trends ? (
        <p role="status" className="text-sm text-[var(--amber-ink)]">
          {locale === "fr"
            ? "Télémétrie indisponible. Le graphique présente les événements du journal sans mesure de latence."
            : "Telemetry unavailable. The chart shows journal events without latency measurements."}
        </p>
      ) : null}

      {/* Smart KPI Row — Disciplined 4-card max symmetrical row (zero orphan gaps!) */}
      {loading && !summary ? (
        <KpiGridSkeleton count={4} />
      ) : (
        <div data-testid="overview-kpi-grid" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {(() => {
            const cards: ReactNode[] = [];
            if (verdictData && totalVerdicts !== null) cards.push(
              <KpiCard
                key="decisions"
                label={t("decisionsTotal")}
                value={totalVerdicts.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}
                sublabel={
                  verdictData.deny > 0
                    ? `${formatCount(verdictData.allow, locale, { fr: ["autorisé", "autorisés"], en: ["allowed", "allowed"] })} · ${formatCount(verdictData.deny, locale, { fr: ["refusé", "refusés"], en: ["denied", "denied"] })}`
                    : formatCount(verdictData.allow, locale, { fr: ["autorisé", "autorisés"], en: ["allowed", "allowed"] })
                }
                icon={<ShieldCheck className="h-4 w-4" />}
                tone={verdictData.deny > 0 ? "amber" : "emerald"}
                onClick={() => onNavigate("journal")}
              />,
            );
            if (telemetry?.latency_ms.p95 != null) {
              const samplesText = formatCount(telemetry.latency_ms.samples, locale, {
                fr: ["mesure", "mesures"],
                en: ["sample", "samples"],
              });
              cards.push(
                <KpiCard
                  key="latency"
                  label={`${t("latencyP95")} · ${windowLabel(telemetry.window)}`}
                  value={`${telemetry.latency_ms.p95.toLocaleString(locale === "fr" ? "fr-FR" : "en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms`}
                  sublabel={
                    telemetry.latency_ms.p50 != null
                      ? `p50 ${telemetry.latency_ms.p50.toLocaleString(locale === "fr" ? "fr-FR" : "en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms · ${samplesText}`
                      : samplesText
                  }
                  icon={<Gauge className="h-4 w-4" />}
                  tone={telemetry.latency_ms.p95 > 250 ? "amber" : "emerald"}
                />,
              );
            }
            if (can(context, "launch_approve") && pendingCount !== null) {
              cards.push(
                <KpiCard
                  key="approvals"
                  label={t("pendingApprovals")}
                  value={pendingCount.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}
                  sublabel={pendingCount > 0 ? t("requireApproval") : t("noApprovalsTitle")}
                  icon={<AlertTriangle className="h-4 w-4" />}
                  tone={pendingCount > 0 ? "amber" : "emerald"}
                  onClick={() => onNavigate("approvals")}
                />,
              );
            }
            if (telemetry) {
              cards.push(
                <KpiCard
                  key="egress"
                  label={t("egressBlocked")}
                  value={telemetry.egress.blocked_count.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}
                  sublabel={formatCount(telemetry.kill_switches.active_count, locale, {
                    fr: ["arrêt d’urgence actif", "arrêts d’urgence actifs"],
                    en: ["active emergency stop", "active emergency stops"],
                  })}
                  icon={<GlobeLock className="h-4 w-4" />}
                  tone={telemetry.egress.blocked_count > 0 || telemetry.kill_switches.active_count > 0 ? "rose" : "neutral"}
                  onClick={can(context, "egress_policies_read") ? () => onNavigate("egress") : undefined}
                />,
              );
            }
            if (cards.length < 4 && workersSec && activeWorkersCount !== null) {
              cards.push(
                <KpiCard
                  key="workers"
                  label={t("workers")}
                  value={formatGroupedInteger(activeWorkersCount.toString(), locale)}
                  sublabel={
                    activeBrokersCount !== null
                      ? formatCount(activeBrokersCount, locale, {
                          fr: ["broker actif", "brokers actifs"],
                          en: ["active broker", "active brokers"],
                        })
                      : formatCount(BigInt(workersSec.quota_held), locale, {
                          fr: ["réservation active", "réservations actives"],
                          en: ["active reservation", "active reservations"],
                        })
                  }
                  icon={<Cpu className="h-4 w-4" />}
                  onClick={() => onNavigate("supervision")}
                />,
              );
            }
            if (cards.length < 4 && membershipsSec) {
              // Disabled accounts are included in active memberships, not in inactive ones.
              const disabled = BigInt(membershipsSec.inactive_accounts);
              const activeUsers = BigInt(membershipsSec.by_state.active ?? "0") - disabled;
              const inactiveUsers = BigInt(membershipsSec.by_state.inactive ?? "0") + disabled;
              cards.push(
                <KpiCard
                  key="users"
                  label={t("usersActive")}
                  value={formatGroupedInteger(activeUsers.toString(), locale)}
                  sublabel={formatCount(inactiveUsers, locale, {
                    fr: ["inactif", "inactifs"],
                    en: ["inactive", "inactive"],
                  })}
                  icon={<Users className="h-4 w-4" />}
                  onClick={() => onNavigate("memberships")}
                />,
              );
            }
            if (cards.length < 4 && resourcesSec && totalResources !== null) {
              cards.push(
                <KpiCard
                  key="resources"
                  label={t("sessionsAndResources")}
                  value={formatGroupedInteger(totalResources.toString(), locale)}
                  sublabel={`${formatCount(BigInt(resourcesSec.by_kind.session ?? "0"), locale, {
                    fr: ["session", "sessions"],
                    en: ["session", "sessions"],
                  })} · ${formatCount(BigInt(resourcesSec.by_kind.agent ?? "0"), locale, {
                    fr: ["agent", "agents"],
                    en: ["agent", "agents"],
                  })}`}
                  icon={<Layers className="h-4 w-4" />}
                  onClick={() => onNavigate(context.mode === "personal" ? "sessions" : "supervision")}
                />,
              );
            }
            return cards.slice(0, 4);
          })()}
        </div>
      )}

      {workersSec ? (
        <details className="rounded-xl border border-[var(--border)] p-4 text-sm">
          <summary className="cursor-pointer">
            {locale === "fr" ? "Flotte par groupe de lancement" : "Fleet by launch group"}
          </summary>
          <p className="my-2">{renderWorkerCounts(workersSec.by_state, workersSec.quota_held)}</p>
          {!workersSec.groups_complete ? (
            <p role="status">
              {locale === "fr"
                ? "Liste des groupes partielle. Les comptes ci-dessus couvrent toute la flotte enregistrée."
                : "Partial list of groups. Counts above cover the entire registered fleet."}
            </p>
          ) : null}
          <ul className="space-y-2">
            {workersSec.groups.map((group, i) => (
              <li key={i}>
                <span>{humanRuntimeLabel(group.runtime_kind)} #{i + 1} · </span>
                <span>
                  {group.broker
                    ? humanBrokerState(group.broker.state, locale)
                    : group.association === "unregistered"
                      ? locale === "fr"
                        ? "Autorité non enregistrée"
                        : "Unregistered authority"
                      : locale === "fr"
                        ? "Rattachement inconnu"
                        : "Association unknown"}
                </span>
                {" · "}
                {renderWorkerCounts(group.by_state, group.quota_held)}
              </li>
            ))}
          </ul>
        </details>
      ) : null}

      {(usage?.status === "ready" || usage?.status === "unavailable") ? (
        <Card>
          <div className="space-y-2 p-5 text-sm" data-testid="overview-usage">
            <h2 className="font-semibold">
              {locale === "fr" ? "Usage observé" : "Observed usage"} · {windowLabel(period)}
            </h2>
            {usage.status === "ready" ? (
              <>
                <p>
                  {formatCount(BigInt(usage.data.allocations), locale, {
                    fr: ["allocation", "allocations"],
                    en: ["allocation", "allocations"],
                  })} · {locale === "fr" ? "Méthode" : "Method"} {usage.data.method_version} · {t("notBillable")}
                </p>
                {usage.data.allocations !== "0" ? (
                  <p className="tabular-nums">
                    {t("durationColumn")} {formatPerSecond(usage.data.duration_ns, locale)} s ·{" "}
                    {formatPerSecond(usage.data.cpu_millicore_nanoseconds, locale)} mCPU·s ·{" "}
                    {formatGibSeconds(usage.data.memory_byte_nanoseconds, locale)}
                  </p>
                ) : (
                  <p>{t("noAllocationsTitle")}</p>
                )}
              </>
            ) : (
              <p>
                {t("unavailable")} ·{" "}
                {usage.code === "capacity_exceeded"
                  ? locale === "fr"
                    ? "Capacité dépassée"
                    : "Capacity exceeded"
                  : locale === "fr"
                    ? "Profil indisponible"
                    : "Profile unavailable"}
              </p>
            )}
          </div>
        </Card>
      ) : null}

      {/* Charts Row: Verdict Distribution + Activity & Latency Trend */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-5 flex flex-col">
          <CardHeader
            title={t("verdictDistribution")}
            subtitle={verdictData ? `${t("verdictDistributionSub")} · ${verdictSource}` : undefined}
            icon={<ShieldCheck className="h-4 w-4" />}
            action={
              <Button variant="ghost" size="sm" onClick={() => onNavigate("journal")}>
                <span>{t("openView")}</span>
                <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            }
          />
          <div className="px-5 pb-5 flex-1 flex items-center">
            {loading && !verdictData ? (
              summary ? (
                <p role="status" className="py-8 text-center text-sm">{t("loading")}</p>
              ) : (
                <Skeleton className="h-44 w-full" />
              )
            ) : (
              <div className="w-full">
                {verdictData ? (
                  <VerdictDistributionChart data={verdictData} />
                ) : partialSummary ? (
                  <div className="p-3 text-sm" role="status">
                    <p>{locale === "fr" ? "Décompte partiel du journal" : "Partial journal counts"}</p>
                    {partialSummary.oldest_counted_at ? (
                      <p>
                        {locale === "fr" ? "Plus ancienne réception comptée " : "Oldest counted receipt "}
                        <time dateTime={partialSummary.oldest_counted_at}>
                          {new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
                            dateStyle: "medium",
                            timeStyle: "long",
                          }).format(new Date(partialSummary.oldest_counted_at))}
                        </time>
                      </p>
                    ) : null}
                    <ul>
                      {(["allow", "deny", "review"] as const).map((key) => (
                        <li key={key}>
                          {t(key)} · {formatGroupedInteger(partialSummary.by_outcome[key] ?? "0", locale)}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <p className="py-8 text-center text-sm text-[var(--ink-muted)]">{t("unavailable")}</p>
                )}
              </div>
            )}
          </div>
        </Card>

        <Card className="lg:col-span-7 flex flex-col">
          <CardHeader
            title={activityTelemetry ? t("activityLatencyTitle") : t("activityOnlyTitle")}
            subtitle={activityWindow && `${activitySubtitle} · ${windowLabel(activityWindow)}`}
            icon={<Activity className="h-4 w-4" />}
          />
          {!activityTelemetry && trends?.read_receipt ? (
            <div className="flex flex-wrap items-center gap-2 px-5 pb-3 text-xs">
              <span>{locale === "fr" ? "Tendances évaluées le " : "Trends evaluated at "}</span>
              <time dateTime={trends.evaluated_at}>
                {new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
                  dateStyle: "medium",
                  timeStyle: "long",
                }).format(new Date(trends.evaluated_at))}
              </time>
              <TechDetailsButton
                label={locale === "fr" ? "Reçu des tendances" : "Trends receipt"}
                entries={[
                  { label: "Read receipt ID", value: trends.read_receipt.request_id },
                  { label: "Audit event ID", value: trends.read_receipt.audit_event_id },
                ]}
              />
            </div>
          ) : null}
          <div className="px-5 pb-5 flex-1">
            {loading && activityPoints.length === 0 ? (
              <Skeleton className="h-56 w-full" />
            ) : activityPoints.length > 0 ? (
              <>
                {latencyCoverage ? (
                  <p className="pb-2 text-xs text-[var(--ink-muted)]" role="status">{latencyCoverage}</p>
                ) : null}
                <ActivityLatencyChart points={activityPoints} showLatency={activityTelemetry !== null} />
              </>
            ) : (
              <div className="flex h-56 flex-col items-center justify-center rounded-xl border border-dashed border-[var(--border)] bg-[var(--bg-subtle)]/40 text-center px-4">
                <Activity className="h-6 w-6 text-[var(--ink-muted)]" aria-hidden="true" />
                <p className="mt-2 text-xs text-[var(--ink-muted)]">{t(telemetry && totalVerdicts === 0 ? "noEventsTitle" : "unavailable")}</p>
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* Conditional Secondary Dataviz Row: Quotas Gauges + Egress/Kill-Switch + Attention */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {quotaSec ? (
          <Card className={cn(telemetry ? "lg:col-span-6" : "lg:col-span-7")}>
            <CardHeader
              title={t("quotasTitle")}
              subtitle={t("quotasSub")}
              icon={<Gauge className="h-4 w-4" />}
              action={<Badge tone="neutral">{t("notBillable")}</Badge>}
            />
            <div className="px-5 pb-5">
              <QuotaGaugeChart quota={quotaSec} />
            </div>
          </Card>
        ) : null}

        {telemetry ? (
          <Card className={cn(quotaSec ? "lg:col-span-6" : attentionSec ? "lg:col-span-7" : "lg:col-span-12")}>
            <CardHeader
              title={t("egressKillSwitchTitle")}
              subtitle={t("egressKillSwitchSub")}
              icon={<GlobeLock className="h-4 w-4" />}
              action={
                can(context, "egress_policies_read") ? (
                  <Button variant="ghost" size="sm" onClick={() => onNavigate("egress")}>
                    <span>{t("openView")}</span>
                    <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                ) : undefined
              }
            />
            <div className="px-5 pb-5">
              <EgressKillSwitchPanel telemetry={telemetry} />
            </div>
          </Card>
        ) : null}

        {attentionSec ? (
          <Card className={cn(quotaSec && telemetry ? "lg:col-span-12" : quotaSec || telemetry ? "lg:col-span-5" : "lg:col-span-12")}>
            <CardHeader
              title={t("attentionTitle")}
              icon={<AlertTriangle className="h-4 w-4" />}
              action={
                <Badge tone={attentionTotal > 0n ? "amber" : "emerald"}>
                  {formatGroupedInteger(attentionTotal.toString(), locale)}
                </Badge>
              }
            />
            <div className="px-5 pb-5">
              {attentionSec.items.length > 6 ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  aria-expanded={showAllFacts}
                  onClick={() => setShowAllFacts((previous) => !previous)}
                >
                  {showAllFacts
                    ? locale === "fr"
                      ? "Réduire les points d’attention"
                      : "Collapse attention items"
                    : locale === "fr"
                      ? `Voir les ${attentionSec.items.length} faits reçus`
                      : `View ${attentionSec.items.length} received items`}
                </Button>
              ) : null}
              {attentionSec.items.length === 0 ? (
                <div className="flex items-center gap-3 rounded-xl border border-[var(--emerald-border)] bg-[var(--emerald-bg)]/60 px-4 py-3 text-xs text-[var(--emerald-ink)]">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{t("attentionEmpty")}</span>
                </div>
              ) : (
                <ul className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)]">
                  {(showAllFacts ? attentionSec.items : attentionSec.items.slice(0, 6)).map((item, i) => (
                    <li
                      key={`${item.kind}-${item.subject_id}-${i}`}
                      className="flex items-center justify-between gap-3 px-4 py-3 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="font-medium text-[var(--ink)]">{humanAttentionKind(item.kind, locale)}</p>
                        <p className="text-[var(--ink-muted)]">
                          {item.subject_kind === "worker" ? "Worker" : "Broker"} #{subjectNumbers?.[i]}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <RelativeTime iso={item.at} className="text-[var(--ink-muted)]" />
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => onNavigate("supervision", { kind: item.subject_kind, id: item.subject_id })}
                        >
                          {t("inspect")}
                        </Button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Card>
        ) : null}
      </div>
    </div>
  );
}
