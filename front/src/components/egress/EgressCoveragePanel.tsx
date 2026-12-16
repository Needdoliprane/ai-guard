import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  EyeOff,
  GlobeLock,
  Lock,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import type { EgressCoverageV1, EgressSummaryV1 } from "../../egress-model.ts";
import {
  humanEgressEnforcementMode,
  humanEgressSensorBackend,
  humanEgressUncoveredPath,
} from "../../human-display.ts";
import { useI18n } from "../../i18n/index.tsx";
import { Card, CardHeader, KpiCard } from "../../ui/Card.tsx";
import { Badge } from "../../ui/Badge.tsx";
import { RelativeTime } from "../../ui/RelativeTime.tsx";
import { TechDetailsButton } from "../../ui/TechDetailsDrawer.tsx";

export type EgressTabId =
  | "policies"
  | "coverage"
  | "pending"
  | "grants"
  | "revocations"
  | "attempts"
  | "denied";

/** Compact 4-KPI summary strip shown at the top of EgressView (clicks jump straight to tabs). */
export function EgressSummaryKpiStrip({
  summary,
  onJumpTab,
}: {
  summary: EgressSummaryV1;
  onJumpTab: (tab: EgressTabId) => void;
}) {
  const { t, locale } = useI18n();
  const blockedTotal = summary.denied_attempts + summary.direct_drops;

  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4" data-testid="egress-summary-kpi-grid">
      <KpiCard
        label={t("egressKpiActivePolicies")}
        value={summary.active_policies}
        tone={summary.active_policies > 0 ? "emerald" : "neutral"}
        icon={<ShieldCheck className="h-4 w-4" aria-hidden="true" />}
        sublabel={
          summary.revoking_policies > 0
            ? locale === "fr"
              ? `${summary.revoking_policies} en révocation`
              : `${summary.revoking_policies} revoking`
            : t("defaultDenyBadge")
        }
        onClick={() => onJumpTab("policies")}
      />
      <KpiCard
        label={t("egressKpiPendingReviews")}
        value={summary.pending_reviews}
        tone={summary.pending_reviews > 0 ? "amber" : "neutral"}
        icon={<AlertTriangle className="h-4 w-4" aria-hidden="true" />}
        sublabel={
          summary.pending_reviews > 0
            ? locale === "fr"
              ? "Validation opérateur requise"
              : "Operator review required"
            : locale === "fr"
              ? "File vide"
              : "Queue clear"
        }
        onClick={() => onJumpTab("pending")}
      />
      <KpiCard
        label={t("egressKpiActiveGrants")}
        value={summary.active_grants}
        tone={summary.active_grants > 0 ? "emerald" : "neutral"}
        icon={<GlobeLock className="h-4 w-4" aria-hidden="true" />}
        sublabel={
          summary.allowed_attempts > 0
            ? locale === "fr"
              ? `${summary.allowed_attempts} autorisée(s)`
              : `${summary.allowed_attempts} allowed`
            : locale === "fr"
              ? "Bornées dans le temps"
              : "Time-bounded"
        }
        onClick={() => onJumpTab("grants")}
      />
      <KpiCard
        label={t("egressKpiDeniedAndDrops")}
        value={blockedTotal}
        tone={blockedTotal > 0 ? "rose" : "neutral"}
        icon={<ShieldAlert className="h-4 w-4" aria-hidden="true" />}
        sublabel={
          locale === "fr"
            ? `${summary.denied_attempts} refus · ${summary.direct_drops} direct`
            : `${summary.denied_attempts} denied · ${summary.direct_drops} direct`
        }
        onClick={() => onJumpTab("denied")}
      />
    </div>
  );
}

/** View 1: État & Couverture (`egress_coverage_read` + `egress_summary_read`). */
export function EgressCoveragePanel({
  coverage,
  summary,
  canCoverage,
  canSummary,
}: {
  coverage: EgressCoverageV1 | null;
  summary: EgressSummaryV1 | null;
  canCoverage: boolean;
  canSummary: boolean;
}) {
  const { t, locale } = useI18n();

  if (!canCoverage && !canSummary) {
    return (
      <Card className="p-5 text-sm text-[var(--ink-secondary)]" data-testid="egress-coverage-unavailable">
        {t("egressOperationUnavailable")}
      </Card>
    );
  }

  const totalAttempts = summary
    ? summary.allowed_attempts + summary.denied_attempts + summary.pending_reviews + summary.direct_drops
    : 0;
  const allowPct = totalAttempts > 0 && summary ? (summary.allowed_attempts / totalAttempts) * 100 : 0;
  const reviewPct = totalAttempts > 0 && summary ? (summary.pending_reviews / totalAttempts) * 100 : 0;
  const denyPct = totalAttempts > 0 && summary ? (summary.denied_attempts / totalAttempts) * 100 : 0;
  const dropPct = totalAttempts > 0 && summary ? (summary.direct_drops / totalAttempts) * 100 : 0;

  const sensorObserved = coverage?.direct_attempt_sensor.status === "observed";
  const mediatorConfigured = coverage?.web_egress_mediator.status === "configured";

  return (
    <div className="space-y-4" data-testid="egress-coverage-panel">
      {/* Decision & Drop Breakdown Bar (SVG — zero inline style, strict CSP) */}
      {summary ? (
        <Card className="p-5 space-y-4" data-testid="egress-coverage-breakdown">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-[var(--ink)]">{t("egressDecisionBreakdown")}</h2>
              <p className="text-xs text-[var(--ink-muted)]">
                {locale === "fr" ? "Évaluation serveur" : "Server evaluation"} ·{" "}
                <RelativeTime iso={summary.evaluated_at} />
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {summary.active_kill_switches > 0 ? (
                <Badge tone="rose" dot pulse data-testid="egress-emergency-stop-badge">
                  {locale === "fr"
                    ? `${summary.active_kill_switches} arrêt(s) d’urgence actif(s)`
                    : `${summary.active_kill_switches} active emergency stop(s)`}
                </Badge>
              ) : null}
              <TechDetailsButton
                label={t("techDetailsShort")}
                entries={[
                  { label: "Request ID", value: summary.read_receipt.request_id },
                  { label: "Audit Event ID", value: summary.read_receipt.audit_event_id },
                  { label: "Evaluated At", value: summary.evaluated_at },
                ]}
              />
            </div>
          </div>

          <div className="space-y-2">
            <svg
              viewBox="0 0 100 6"
              preserveAspectRatio="none"
              className="h-3 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]"
              role="img"
              aria-label={t("egressDecisionBreakdown")}
            >
              {totalAttempts > 0 ? (
                <>
                  <rect x={0} y={0} width={allowPct} height={6} className="fill-[var(--emerald-solid)]" />
                  <rect x={allowPct} y={0} width={reviewPct} height={6} className="fill-[var(--amber-solid)]" />
                  <rect x={allowPct + reviewPct} y={0} width={denyPct} height={6} className="fill-[var(--rose-solid)]" />
                  <rect
                    x={allowPct + reviewPct + denyPct}
                    y={0}
                    width={dropPct}
                    height={6}
                    className="fill-[var(--indigo-solid)]"
                  />
                </>
              ) : (
                <rect x={0} y={0} width={100} height={6} className="fill-[var(--border)]" />
              )}
            </svg>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-[var(--ink-secondary)] tabular-nums">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[var(--emerald-solid)]" aria-hidden="true" />
                {t("allow")}: <strong className="text-[var(--ink)]">{summary.allowed_attempts}</strong>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[var(--amber-solid)]" aria-hidden="true" />
                {t("review")}: <strong className="text-[var(--ink)]">{summary.pending_reviews}</strong>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[var(--rose-solid)]" aria-hidden="true" />
                {t("deny")}: <strong className="text-[var(--ink)]">{summary.denied_attempts}</strong>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[var(--indigo-solid)]" aria-hidden="true" />
                {locale === "fr" ? "Blocages directs" : "Direct drops"}:{" "}
                <strong className="text-[var(--ink)]">{summary.direct_drops}</strong>
              </span>
            </div>
          </div>
        </Card>
      ) : null}

      {/* Coverage Matrix Cards */}
      {coverage ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-[var(--ink)]">{t("egressCoverageTitle")}</h2>
              <p className="text-xs text-[var(--ink-muted)]">{t("egressCoverageSub")}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald" dot data-testid="egress-enforcement-mode-badge">
                {humanEgressEnforcementMode(coverage.enforcement_mode, locale)}
              </Badge>
              <TechDetailsButton
                label={t("techDetailsShort")}
                entries={[
                  { label: "Enforcement Mode", value: coverage.enforcement_mode },
                  { label: "Default Policy", value: coverage.default_policy },
                  { label: "Sensor Backend", value: coverage.direct_attempt_sensor.backend },
                  { label: "Host Platform", value: coverage.direct_attempt_sensor.host_platform },
                  { label: "Read Receipt ID", value: coverage.read_receipt.request_id },
                  { label: "Audit Event ID", value: coverage.read_receipt.audit_event_id },
                ]}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {/* 1. Broker Proxy */}
            <Card data-testid="egress-coverage-broker-card">
              <CardHeader
                title={t("egressBrokerProxyTitle")}
                subtitle={
                  locale === "fr"
                    ? "Canal médié sur worker sans réseau externe"
                    : "Mediated channel on isolated worker"
                }
                icon={<Radio className="h-4 w-4" aria-hidden="true" />}
                action={
                  <Badge
                    tone={
                      coverage.broker_proxy.status === "active"
                        ? "emerald"
                        : coverage.broker_proxy.status === "configured"
                          ? "indigo"
                          : "neutral"
                    }
                    dot
                  >
                    {coverage.broker_proxy.status === "active"
                      ? t("active")
                      : coverage.broker_proxy.status === "configured"
                        ? locale === "fr"
                          ? "Configuré"
                          : "Configured"
                        : t("inactive")}
                  </Badge>
                }
              />
              <div className="px-5 pb-5 space-y-2 text-xs text-[var(--ink-secondary)]">
                <div className="flex items-center justify-between border-t border-[var(--border)] pt-3">
                  <span>{locale === "fr" ? "Canaux ouverts" : "Open channels"}</span>
                  <span className="font-semibold text-[var(--ink)] tabular-nums">
                    {coverage.broker_proxy.open_channels}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span>{locale === "fr" ? "Dernier canal observé" : "Last observed channel"}</span>
                  <span className="font-medium text-[var(--ink)]">
                    {coverage.broker_proxy.last_channel_at ? (
                      <RelativeTime iso={coverage.broker_proxy.last_channel_at} />
                    ) : locale === "fr" ? (
                      "Aucun canal observé"
                    ) : (
                      "No channel observed"
                    )}
                  </span>
                </div>
              </div>
            </Card>

            {/* 2. Dedicated Web Egress Mediator (`ai-guard-web-egress`) */}
            <Card data-testid="egress-coverage-mediator-card">
              <CardHeader
                title={t("egressMediatorTitle")}
                subtitle="ai-guard-web-egress"
                icon={<Activity className="h-4 w-4" aria-hidden="true" />}
                action={
                  <Badge tone={mediatorConfigured ? "emerald" : "amber"} dot>
                    {mediatorConfigured
                      ? locale === "fr"
                        ? "Configuré"
                        : "Configured"
                      : locale === "fr"
                        ? "Non configuré"
                        : "Not configured"}
                  </Badge>
                }
              />
              <div className="px-5 pb-5 space-y-2 text-xs text-[var(--ink-secondary)]">
                <div className="flex items-center justify-between border-t border-[var(--border)] pt-3">
                  <span>{locale === "fr" ? "Latence max de révocation" : "Max revocation latency"}</span>
                  <span className="font-semibold text-[var(--ink)] tabular-nums">
                    ≤ {coverage.web_egress_mediator.revocation_latency_max_seconds} s
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <Badge tone={coverage.web_egress_mediator.enforces_pinned_ip_dial ? "emerald" : "neutral"}>
                    {locale === "fr" ? "Connexion IP épinglée" : "Pinned-IP dial"}
                  </Badge>
                  <Badge tone={coverage.web_egress_mediator.enforces_ssrf_block ? "emerald" : "neutral"}>
                    {locale === "fr" ? "Blocage SSRF" : "SSRF block"}
                  </Badge>
                </div>
              </div>
            </Card>

            {/* 3. Honest Direct-Attempt Sensor */}
            <Card data-testid="egress-coverage-sensor-card">
              <CardHeader
                title={t("egressDirectSensorTitle")}
                subtitle={humanEgressSensorBackend(coverage.direct_attempt_sensor.backend, locale)}
                icon={
                  sensorObserved ? (
                    <CheckCircle2 className="h-4 w-4 text-[var(--emerald-solid)]" aria-hidden="true" />
                  ) : (
                    <EyeOff className="h-4 w-4 text-[var(--amber-solid)]" aria-hidden="true" />
                  )
                }
                action={
                  <Badge
                    tone={sensorObserved ? "emerald" : "amber"}
                    dot
                    data-testid="egress-direct-sensor-badge"
                  >
                    {sensorObserved ? t("egressSensorObserved") : t("egressSensorUnobserved")}
                  </Badge>
                }
              />
              <div className="px-5 pb-5 space-y-2.5 text-xs text-[var(--ink-secondary)]">
                <div className="flex items-center justify-between border-t border-[var(--border)] pt-3">
                  <span>{locale === "fr" ? "Blocages directs relevés" : "Observed direct drops"}</span>
                  <span className="font-semibold text-[var(--ink)] tabular-nums">
                    {sensorObserved
                      ? coverage.direct_attempt_sensor.observed_drops_total
                      : locale === "fr"
                        ? "Non observé"
                        : "Unobserved"}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span>{locale === "fr" ? "Plateforme hôte" : "Host platform"}</span>
                  <span className="font-medium text-[var(--ink)]">
                    {coverage.direct_attempt_sensor.host_platform === "linux" ? "Linux" : "macOS"}
                  </span>
                </div>
                <p
                  data-testid="egress-direct-sensor-honesty"
                  className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-2 text-[11px] leading-relaxed text-[var(--ink-secondary)]"
                >
                  {locale === "fr" && !sensorObserved && coverage.direct_attempt_sensor.host_platform === "macos"
                    ? "Les compteurs noyau/CNI de tentatives directes ne sont pas observables sur macOS ; les conteneurs restent isolés sans route externe et médiés par le proxy."
                    : coverage.direct_attempt_sensor.honesty_note}
                </p>
              </div>
            </Card>

            {/* 4. Opaque TLS & Remote Tools Honesty */}
            <Card data-testid="egress-coverage-tls-tools-card">
              <CardHeader
                title={t("egressTlsOpaqueTitle")}
                subtitle={t("egressRemoteToolsTitle")}
                icon={<Lock className="h-4 w-4" aria-hidden="true" />}
                action={
                  <Badge tone="indigo" data-testid="egress-tls-opaque-badge">
                    {t("egressTlsOpaqueBadge")}
                  </Badge>
                }
              />
              <div className="px-5 pb-5 space-y-3 text-xs text-[var(--ink-secondary)]">
                <p className="border-t border-[var(--border)] pt-3 leading-relaxed">
                  {t("egressTlsNoDecrypt")}
                </p>
                <div className="flex flex-wrap gap-1.5" data-testid="egress-remote-tools-badges">
                  <Badge tone={coverage.remote_tools.web_tools_mediated ? "emerald" : "amber"}>
                    <Wrench className="h-3 w-3" aria-hidden="true" />
                    <span>
                      {locale === "fr"
                        ? coverage.remote_tools.web_tools_mediated
                          ? "Outils Web médiés"
                          : "Outils Web non médiés"
                        : coverage.remote_tools.web_tools_mediated
                          ? "Web tools mediated"
                          : "Web tools unmediated"}
                    </span>
                  </Badge>
                  <Badge tone={coverage.remote_tools.mcp_remote_mediated ? "emerald" : "amber"}>
                    <span>
                      {locale === "fr"
                        ? coverage.remote_tools.mcp_remote_mediated
                          ? "MCP distants médiés"
                          : "MCP distants non médiés"
                        : coverage.remote_tools.mcp_remote_mediated
                          ? "Remote MCP mediated"
                          : "Remote MCP unmediated"}
                    </span>
                  </Badge>
                </div>
                {coverage.remote_tools.uncovered_paths.length > 0 ? (
                  <div className="space-y-1">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
                      {locale === "fr" ? "Limites explicites" : "Explicit coverage limits"}
                    </p>
                    <ul className="space-y-1">
                      {coverage.remote_tools.uncovered_paths.map((code) => (
                        <li
                          key={code}
                          className="flex items-start gap-1.5 text-[11px] text-[var(--ink-secondary)]"
                        >
                          <AlertTriangle
                            className="mt-0.5 h-3 w-3 shrink-0 text-[var(--amber-solid)]"
                            aria-hidden="true"
                          />
                          <span>{humanEgressUncoveredPath(code, locale)}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            </Card>
          </div>
        </div>
      ) : null}
    </div>
  );
}
