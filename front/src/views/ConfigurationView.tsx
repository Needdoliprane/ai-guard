import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CheckCircle2, ChevronDown, ShieldAlert, ShieldCheck, Sliders } from "lucide-react";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { HumanApiClient } from "../human-api.ts";
import { HumanSuperseded } from "../human-api.ts";
import type { HumanAuditIntegrity, HumanConfiguration } from "../admin-model.ts";
import type { HumanCapabilitiesV1 } from "../capabilities-model.ts";
import { formatCount, humanConfigKey, humanConfigValue } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card, CardHeader } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { TechDetailsButton, TechDetailsInline } from "../ui/TechDetailsDrawer.tsx";
import { useToast } from "../ui/Toast.tsx";
import { cn } from "../ui/cn.ts";

const INTERNAL_DIAGNOSTIC_KEYS = new Set([
  "oidc_close_debt",
  "oidc_close_debt_count",
  "oidc_close_debt_unattributed",
  "oidc_close_debt_unattributed_dropped",
  "oidc_close_debt_oldest_age_seconds",
  "oidc_close_debt_last_failure",
]);

const AXIS_LABELS: Record<"fr" | "en", Record<string, string>> = {
  fr: {
    build: "Version",
    topology: "Topologie",
    identity: "Identité",
    storage: "Stockage",
    decision: "Décision",
    runtime: "Runtimes",
    egress: "Sorties réseau",
    providers: "Clients IA",
  },
  en: {
    build: "Version",
    topology: "Topology",
    identity: "Identity",
    storage: "Storage",
    decision: "Decision",
    runtime: "Runtimes",
    egress: "Network Egress",
    providers: "AI Clients",
  },
};

export function ConfigurationView({
  api,
  capabilities,
  refreshSignal,
}: {
  api: HumanApiClient;
  capabilities?: HumanCapabilitiesV1 | null;
  refreshSignal: number;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const [config, setConfig] = useState<HumanConfiguration | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [axisFilter, setAxisFilter] = useState<string>("all");
  const [showAdvanced, setShowAdvanced] = useState(false);

  // On-demand Audit Chain Integrity (NEVER called automatically!)
  const [integrity, setIntegrity] = useState<HumanAuditIntegrity | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [integrityError, setIntegrityError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const res = await api.configuration(controller.signal);
      if (!controller.signal.aborted) setConfig(res);
    } catch (err) {
      if (!(err instanceof HumanSuperseded) && !controller.signal.aborted) {
        setConfig(null);
        setIntegrity(null);
        setError(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [api, t]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load, refreshSignal]);

  const handleVerifyIntegrity = async () => {
    if (verifying) return;
    setVerifying(true);
    setIntegrityError(null);
    try {
      const report = await api.adminIntegrity();
      setIntegrity(report);
      if (report.valid) toast.success(t("chainValid"));
      else toast.error(t("chainBroken"));
    } catch (err) {
      // CDX-GUARD-020: invalidate any previous integrity verdict when a new
      // check fails so a stale green banner never coexists with an error alert.
      setIntegrity(null);
      const msg = err instanceof Error ? err.message : t("unavailable");
      setIntegrityError(msg);
      toast.error(msg);
    } finally {
      setVerifying(false);
    }
  };

  const { primaryEntries, diagnosticEntries, axes } = useMemo(() => {
    const entries = config?.entries ?? [];
    const k8sEnabled = capabilities?.features.kubernetes_enabled ?? false;
    const contextual = entries.filter((e) => {
      if (!k8sEnabled && e.key === "kubernetes_held_create") return false;
      return true;
    });
    const primary = contextual.filter((e) => !INTERNAL_DIAGNOSTIC_KEYS.has(e.key));
    const diag = contextual.filter((e) => INTERNAL_DIAGNOSTIC_KEYS.has(e.key));
    const distinctAxes = Array.from(new Set(primary.map((e) => e.axis)));
    return { primaryEntries: primary, diagnosticEntries: diag, axes: distinctAxes };
  }, [capabilities, config]);

  const visibleEntries = useMemo(
    () => (axisFilter === "all" ? primaryEntries : primaryEntries.filter((e) => e.axis === axisFilter)),
    [axisFilter, primaryEntries],
  );

  const integrityChartData = useMemo(() => {
    if (!integrity) return [];
    return [
      { name: t("liveEvents"), value: integrity.stored_events, fill: "var(--emerald-solid)" },
      { name: t("archivedEvents"), value: integrity.retention.reclaimed_events, fill: "var(--indigo-solid)" },
    ];
  }, [integrity, t]);

  return (
    <div className="space-y-6" data-testid="config-view">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("configTitle")}</h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("configSub")}</p>
        </div>
        {config ? (
          <TechDetailsButton
            label={t("techDetailsShort")}
            entries={[
              { label: "Read Receipt Request ID", value: config.read_receipt.request_id },
              { label: "Audit Event ID", value: config.read_receipt.audit_event_id },
              { label: "Evaluated At", value: config.evaluated_at },
            ]}
          />
        ) : null}
      </div>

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

      {/* Hero On-Demand Audit Integrity Card */}
      <Card>
        <CardHeader
          title={t("integrityTitle")}
          subtitle={t("integritySub")}
          icon={<ShieldCheck className="h-4 w-4" />}
          action={
            <Button
              variant="primary"
              size="sm"
              loading={verifying}
              data-testid="config-verify-integrity-btn"
              onClick={() => void handleVerifyIntegrity()}
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              <span>{verifying ? t("verifying") : t("verifyIntegrity")}</span>
            </Button>
          }
        />

        {integrityError ? (
          <div className="px-5 pb-5">
            <div role="alert" className="rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-4 py-3 text-xs text-[var(--rose-ink)]">
              {integrityError}
            </div>
          </div>
        ) : null}

        {integrity ? (
          <div className="px-5 pb-5 space-y-4" data-testid="config-integrity-result">
            <div
              className={cn(
                "flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3",
                integrity.valid
                  ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                  : "border-[var(--rose-border)] bg-[var(--rose-bg)] text-[var(--rose-ink)]",
              )}
            >
              <div className="flex items-center gap-2.5 text-sm font-semibold">
                {integrity.valid ? (
                  <CheckCircle2 className="h-5 w-5 shrink-0" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="h-5 w-5 shrink-0" aria-hidden="true" />
                )}
                <span>{integrity.valid ? t("chainValid") : t("chainBroken")}</span>
              </div>
              <div className="flex items-center gap-2 text-xs opacity-80">
                <span>{t("integrityVerifiedAt")}:</span>
                <RelativeTime iso={integrity.read_receipt.received_at} />
                <span className="tabular-nums">
                  ({new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", { timeStyle: "medium" }).format(
                    new Date(integrity.read_receipt.received_at),
                  )})
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/60 p-3.5">
                <p className="text-xs text-[var(--ink-muted)]">{t("totalEvents")}</p>
                <p className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
                  {integrity.event_count.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/60 p-3.5">
                <p className="text-xs text-[var(--ink-muted)]">{t("liveEvents")}</p>
                <p className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
                  {integrity.stored_events.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/60 p-3.5">
                <p className="text-xs text-[var(--ink-muted)]">{t("archivedEvents")}</p>
                <p className="mt-1 text-2xl font-semibold text-[var(--ink)] tabular-nums">
                  {integrity.retention.reclaimed_events.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}
                </p>
                <p className="mt-0.5 text-[11px] text-[var(--ink-muted)] tabular-nums">
                  {formatCount(integrity.retention.segments, locale, {
                    fr: ["segment", "segments"],
                    en: ["segment", "segments"],
                  })}
                </p>
              </div>
            </div>

            <div className="h-24 w-full" role="img" aria-label={t("integrityTitle")}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={integrityChartData} layout="vertical" margin={{ top: 0, right: 16, left: 10, bottom: 0 }}>
                  <XAxis type="number" allowDecimals={false} hide />
                  <YAxis type="category" dataKey="name" width={110} tickLine={false} axisLine={false} />
                  <Tooltip
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const row = payload[0];
                      const num =
                        typeof row?.value === "number"
                          ? row.value.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")
                          : row?.value;
                      return (
                        <div className="rounded-lg border border-[var(--border-strong)] bg-[var(--surface-raised)] px-2.5 py-1.5 text-xs shadow-[var(--shadow-sm)]">
                          <span>{row?.name}: </span>
                          <strong className="tabular-nums">{num}</strong>
                        </div>
                      );
                    }}
                  />
                  <Bar dataKey="value" radius={[0, 6, 6, 0]} barSize={14} isAnimationActive={false}>
                    {integrityChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            {/* Head hash & durable receipt UUID tucked inside collapsed cryptographic proof! */}
            <TechDetailsInline
              entries={[
                { label: t("integrityHeadHash"), value: integrity.head_hash },
                { label: t("integrityReceiptId"), value: integrity.read_receipt.audit_event_id },
                { label: t("integrityRequestId"), value: integrity.read_receipt.request_id },
                { label: "Verified At (UTC)", value: integrity.read_receipt.received_at },
                { label: t("integrityArchivedSeq"), value: String(integrity.retention.archived_through_seq) },
                ...(integrity.error ? [{ label: t("integrityErrorLabel"), value: integrity.error }] : []),
              ]}
            />
          </div>
        ) : null}
      </Card>

      {/* Effective Configuration (humanized labels & values!) */}
      {loading ? (
        <TableSkeleton rows={5} />
      ) : config ? (
        <Card>
          <CardHeader
            title={t("settingsTitle")}
            icon={<Sliders className="h-4 w-4" />}
            action={
              <div className="flex flex-wrap gap-1">
                <button
                  type="button"
                  onClick={() => setAxisFilter("all")}
                  aria-pressed={axisFilter === "all"}
                  className={cn(
                    "rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors",
                    axisFilter === "all"
                      ? "bg-[var(--primary)] text-[var(--primary-ink)]"
                      : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                  )}
                >
                  {t("allCategories")}
                </button>
                {axes.map((axis) => (
                  <button
                    key={axis}
                    type="button"
                    onClick={() => setAxisFilter(axis)}
                    aria-pressed={axisFilter === axis}
                    className={cn(
                      "rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors",
                      axisFilter === axis
                        ? "bg-[var(--primary)] text-[var(--primary-ink)]"
                        : "bg-[var(--bg-subtle)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                    )}
                  >
                    {AXIS_LABELS[locale][axis] ?? axis}
                  </button>
                ))}
              </div>
            }
          />
          <div className="px-5 pb-5 space-y-4">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {visibleEntries.map((entry) => (
                <div
                  key={`${entry.axis}/${entry.key}`}
                  className="flex items-start justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/40 px-4 py-3"
                >
                  <div className="min-w-0">
                    <p className="text-xs text-[var(--ink-muted)]">
                      {AXIS_LABELS[locale][entry.axis] ?? entry.axis}
                    </p>
                    <p className="mt-0.5 text-sm font-medium text-[var(--ink)]">
                      {humanConfigKey(entry.axis, entry.key, locale)}
                    </p>
                  </div>
                  <div className="text-right shrink-0 space-y-1">
                    <Badge
                      tone={
                        entry.value === "unknown" || entry.value === "selected_unavailable"
                          ? "amber"
                          : entry.value === "disabled" ||
                              entry.value === "absent" ||
                              entry.value === "none" ||
                              entry.value === "not_configured" ||
                              entry.value === "not_applicable"
                            ? "neutral"
                            : "emerald"
                      }
                    >
                      {humanConfigValue(entry.value, locale)}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>

            {diagnosticEntries.length > 0 ? (
              <div className="border-t border-[var(--border)] pt-3">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((v) => !v)}
                  aria-expanded={showAdvanced}
                  className="flex w-full items-center justify-between text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer"
                >
                  <span>
                    {t("advancedDiagnostics")} ({diagnosticEntries.length})
                  </span>
                  <ChevronDown className={cn("h-4 w-4 transition-transform", showAdvanced && "rotate-180")} aria-hidden="true" />
                </button>
                {showAdvanced ? (
                  <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {diagnosticEntries.map((entry) => (
                      <div
                        key={entry.key}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-2 text-xs"
                      >
                        <span className="text-[var(--ink-secondary)]">
                          {humanConfigKey(entry.axis, entry.key, locale)}
                        </span>
                        <span className="font-medium text-[var(--ink)]">
                          {humanConfigValue(entry.value, locale)}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>
        </Card>
      ) : null}
    </div>
  );
}
