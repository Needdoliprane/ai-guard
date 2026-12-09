import { useEffect, useRef, useState } from "react";
import { Activity, CheckCircle2, AlertTriangle, RefreshCw, Server, ShieldCheck } from "lucide-react";
import {
  BuildIdentityStore,
  identityRows,
  identitySummary,
  type ServiceIdentities,
} from "../build-identity.ts";
import { FRONTEND_IDENTITY } from "../frontend-version.ts";
import type { DeploymentMode, HumanCapabilitiesV1 } from "../capabilities-model.ts";
import { humanDeploymentModeLabel } from "../human-display.ts";
import { NativeDialog } from "../ui/Dialog.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { cn } from "../ui/cn.ts";
import { useI18n } from "../i18n/index.tsx";

export function HealthStatusPill({
  capabilities,
  authMethod,
  openExternal,
  onOpenExternalChange,
  onHealthReady,
}: {
  capabilities: HumanCapabilitiesV1 | null;
  authMethod?: "oidc" | "local";
  openExternal?: boolean;
  onOpenExternalChange?: (open: boolean) => void;
  onHealthReady?: (healthy: boolean) => void;
}) {
  const { t, locale } = useI18n();
  const storeRef = useRef<BuildIdentityStore | null>(null);
  const [state, setState] = useState<ServiceIdentities>({
    dashboard: { kind: "loading" },
    gateway: { kind: "loading" },
  });
  const [internalOpen, setInternalOpen] = useState(false);

  const open = openExternal ?? internalOpen;
  const setOpen = (next: boolean) => {
    setInternalOpen(next);
    onOpenExternalChange?.(next);
  };

  useEffect(() => {
    const store = new BuildIdentityStore();
    storeRef.current = store;
    const unsub = store.subscribe(setState);
    void store.refresh();
    return () => {
      unsub();
      store.close();
    };
  }, []);

  const summary = identitySummary(FRONTEND_IDENTITY, state, locale);
  const rows = identityRows(FRONTEND_IDENTITY, state, locale);
  const loading = state.dashboard.kind === "loading" || state.gateway.kind === "loading";
  const allReachable = state.dashboard.kind === "available" && state.gateway.kind === "available";
  const healthy = allReachable && !summary.mismatch;

  useEffect(() => {
    if (!loading) onHealthReady?.(healthy);
  }, [healthy, loading, onHealthReady]);

  const effectiveMode: DeploymentMode =
    capabilities?.deployment_mode ??
    (state.gateway.kind === "available" ? state.gateway.identity.deployment_mode : undefined) ??
    (state.dashboard.kind === "available" ? state.dashboard.identity.deployment_mode : undefined) ??
    "local_compose";

  const modeLabel = humanDeploymentModeLabel(effectiveMode, locale);

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        data-testid="header-health-pill"
        aria-label={`${t("systemHealth")} · ${modeLabel}`}
        className="inline-flex items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--ink-secondary)] shadow-[var(--shadow-xs)] hover:border-[var(--border-strong)] hover:text-[var(--ink)] transition-colors cursor-pointer shrink-0"
      >
        <span
          aria-hidden="true"
          className={cn(
            "h-2 w-2 rounded-full shrink-0",
            loading
              ? "bg-[var(--ink-muted)] ag-pulse"
              : healthy
                ? "bg-[var(--emerald-solid)]"
                : "bg-[var(--amber-solid)]",
          )}
        />
        <span className="hidden sm:inline font-semibold text-[var(--ink)]">{modeLabel}</span>
        <span className="hidden xl:inline text-[var(--ink-muted)]">
          · {loading ? t("healthChecking") : healthy ? t("healthHealthy") : t("healthDegraded")}
        </span>
      </button>

      <NativeDialog
        open={open}
        onClose={() => setOpen(false)}
        title={t("systemHealth")}
        subtitle={`${modeLabel} · ${summary.message}`}
        dataTestId="health-diagnostic-dialog"
        footer={
          <Button
            variant="secondary"
            size="sm"
            data-testid="health-refresh-btn"
            onClick={() => void storeRef.current?.refresh()}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("refresh")}</span>
          </Button>
        }
      >
        <div className="space-y-4">
          {/* Overall Banner */}
          <div
            className={cn(
              "flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs",
              healthy
                ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                : "border-[var(--amber-border)] bg-[var(--amber-bg)] text-[var(--amber-ink)]",
            )}
          >
            <span className="flex items-center gap-2 font-semibold">
              {healthy ? (
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              ) : (
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              )}
              <span>{healthy ? t("healthHealthy") : t("healthDegraded")}</span>
            </span>
            <Badge tone={healthy ? "emerald" : "amber"}>{modeLabel}</Badge>
          </div>

          {/* Runtime & Security Posture */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 text-xs">
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
                {locale === "fr" ? "Authentification" : "Authentication"}
              </p>
              <p className="mt-1 font-semibold text-[var(--ink)]">
                {authMethod === "oidc"
                  ? "SSO OIDC (PKCE S256)"
                  : locale === "fr"
                    ? "Jeton personnel local"
                    : "Local personal token"}
              </p>
            </div>
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
                {locale === "fr" ? "Moteur de décision" : "Decision engine"}
              </p>
              <p className="mt-1 font-semibold text-[var(--ink)]">
                {capabilities?.decision_engine.label ??
                  (locale === "fr" ? "Moteur Rust déterministe" : "Deterministic Rust engine")}
              </p>
            </div>
          </div>

          {/* Services Table */}
          <div className="space-y-2">
            <p className="flex items-center gap-1.5 text-xs font-semibold text-[var(--ink-secondary)]">
              <Server className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{locale === "fr" ? "Services observés" : "Observed services"}</span>
            </p>
            {rows.map((row) => {
              const ok = row.version !== null;
              return (
                <div
                  key={row.label}
                  className="flex items-start justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2.5 text-xs"
                >
                  <div>
                    <p className="font-semibold text-[var(--ink)]">{row.label}</p>
                    <p className="text-[var(--ink-muted)]">{row.message}</p>
                  </div>
                  <div className="text-right shrink-0">
                    <Badge tone={ok ? "emerald" : "amber"} dot>
                      {ok ? row.version : t("unavailable")}
                    </Badge>
                  </div>
                </div>
              );
            })}
          </div>

          {capabilities ? (
            <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 px-3.5 py-2.5 text-[11px] text-[var(--ink-secondary)]">
              <ShieldCheck className="h-3.5 w-3.5 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
              <span>
                {capabilities.features.ai_assistant_enabled
                  ? `${t("aiSourceAssistant")} : ${capabilities.features.ai_assistant_provider_label ?? "Actif"}`
                  : t("aiSourceDeterministic")}
              </span>
              {capabilities.features.persistent_sessions_enabled ? (
                <span className="inline-flex items-center gap-1">
                  · <Activity className="h-3 w-3" aria-hidden="true" /> {t("persistentSessionsTitle")}
                </span>
              ) : null}
            </div>
          ) : null}
        </div>
      </NativeDialog>
    </>
  );
}
