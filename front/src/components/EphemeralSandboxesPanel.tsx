import { useMemo, useState } from "react";
import {
  CheckCircle2,
  Clock,
  Cpu,
  Eye,
  Lock,
  OctagonX,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import {
  EPHEMERAL_SANDBOX_STAGES,
  humanEphemeralWorkflowTitle,
  type EphemeralSandboxDisplayStatusV1,
  type EphemeralSandboxListResponseV1,
  type EphemeralSandboxViewV1,
} from "../ephemeral-sandboxes-model.ts";
import {
  collectDataWorkspaceOptions,
  formatDataWorkspaceLabel,
  type DataWorkspaceOption,
} from "../data-workspace-display.ts";
import { Card, CardHeader } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { ConfirmDialog } from "../ui/Dialog.tsx";
import { InspectionDrawer } from "../ui/InspectionDrawer.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { cn } from "../ui/cn.ts";

type EphemeralFilter = "all" | "active" | "awaiting" | "destroyed";

function statusTone(status: EphemeralSandboxDisplayStatusV1): BadgeTone {
  switch (status) {
    case "RUNNING":
    case "RESUMING":
      return "emerald";
    case "PROVISIONING":
      return "indigo";
    case "AWAITING_APPROVAL":
      return "amber";
    case "DESTROYING":
      return "rose";
    case "DESTROYED":
      return "neutral";
  }
}

function statusLabel(status: EphemeralSandboxDisplayStatusV1, locale: "fr" | "en"): string {
  const labels: Record<EphemeralSandboxDisplayStatusV1, { fr: string; en: string }> = {
    PROVISIONING: { fr: "Préparation", en: "Provisioning" },
    RUNNING: { fr: "En cours", en: "Running" },
    AWAITING_APPROVAL: { fr: "Attente approbation", en: "Awaiting approval" },
    RESUMING: { fr: "Reprise Pod 2", en: "Resuming Pod 2" },
    DESTROYING: { fr: "Destruction", en: "Destroying" },
    DESTROYED: { fr: "Détruite", en: "Destroyed" },
  };
  return labels[status][locale];
}

function stageShortLabel(stage: EphemeralSandboxDisplayStatusV1, locale: "fr" | "en"): string {
  const labels: Record<EphemeralSandboxDisplayStatusV1, { fr: string; en: string }> = {
    PROVISIONING: { fr: "Prép.", en: "Prov." },
    RUNNING: { fr: "Actif", en: "Run" },
    AWAITING_APPROVAL: { fr: "Valid.", en: "Appr." },
    RESUMING: { fr: "Pod 2", en: "Pod 2" },
    DESTROYING: { fr: "Arrêt", en: "Stop" },
    DESTROYED: { fr: "Détruit", en: "Done" },
  };
  return labels[stage][locale];
}

function formatRemainingTtl(expiresAtSec: number, locale: "fr" | "en"): string {
  const diffSec = Math.max(0, expiresAtSec - Math.floor(Date.now() / 1000));
  if (diffSec === 0) return locale === "fr" ? "Expiré" : "Expired";
  const mins = Math.ceil(diffSec / 60);
  if (mins < 60) return `${mins} min`;
  const hours = Math.floor(mins / 60);
  const rem = mins % 60;
  return rem > 0 ? `${hours} h ${rem} min` : `${hours} h`;
}

export function EphemeralSandboxesPanel({
  data,
  loading,
  readFailed,
  canStop,
  busyIds,
  locale,
  onRefresh,
  onKill,
  onKillDataWorkspace,
  onNavigateApprovals,
}: {
  data: EphemeralSandboxListResponseV1 | null;
  loading: boolean;
  readFailed: boolean;
  canStop: boolean;
  busyIds: ReadonlySet<string>;
  locale: "fr" | "en";
  onRefresh: () => void;
  onKill: (sandbox: EphemeralSandboxViewV1, reason: string) => Promise<boolean>;
  onKillDataWorkspace?: (workspace: DataWorkspaceOption) => void;
  onNavigateApprovals?: () => void;
}) {
  const [filter, setFilter] = useState<EphemeralFilter>("all");
  const [workspaceFilter, setWorkspaceFilter] = useState<string>("all");
  const [inspectTarget, setInspectTarget] = useState<EphemeralSandboxViewV1 | null>(null);
  const [killTarget, setKillTarget] = useState<EphemeralSandboxViewV1 | null>(null);
  const [killReason, setKillReason] = useState("");

  const items = data?.items ?? [];
  const workspaceOptions = useMemo(() => collectDataWorkspaceOptions(items, locale), [items, locale]);
  const selectedWorkspaceOption = useMemo(
    () => workspaceOptions.find((opt) => opt.id === workspaceFilter) ?? null,
    [workspaceFilter, workspaceOptions],
  );
  const filtered = useMemo(() => {
    return items.filter((item) => {
      if (workspaceFilter !== "all" && item.data_workspace_id !== workspaceFilter) {
        return false;
      }
      if (filter === "all") return true;
      if (filter === "active") {
        return (
          item.display_status === "PROVISIONING" ||
          item.display_status === "RUNNING" ||
          item.display_status === "RESUMING" ||
          item.display_status === "DESTROYING"
        );
      }
      if (filter === "awaiting") return item.display_status === "AWAITING_APPROVAL";
      return item.display_status === "DESTROYED";
    });
  }, [filter, items, workspaceFilter]);

  if (readFailed) {
    return (
      <div role="alert" data-testid="ephemeral-sandboxes-error"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)]/60 px-4 py-3 text-xs text-[var(--rose-ink)]"
      >
        <span>{locale === "fr" ? "Impossible de lire les sandboxes éphémères." : "Could not load ephemeral sandboxes."}</span>
        <Button size="sm" variant="secondary" onClick={onRefresh}>
          {locale === "fr" ? "Réessayer" : "Retry"}
        </Button>
      </div>
    );
  }
  if (!data?.enabled) return null;

  const activeCount = data?.active_count ?? 0;
  const awaitingCount = data?.awaiting_approval_count ?? 0;
  const destroyedCount = data?.destroyed_count ?? 0;
  const residualTotal = data?.residual_pods_total ?? 0;

  return (
    <Card data-testid="ephemeral-sandboxes-section">
      <CardHeader
        title={
          locale === "fr"
            ? "Sandboxes Éphémères & Preuves d’Isolation"
            : "Ephemeral Sandboxes & Isolation Proofs"
        }
        subtitle={
          locale === "fr"
            ? "Profil déclaré par le service. Les badges décrivent la configuration. Leur application sur le pod reste à vérifier."
            : "Declared profile from the service. Badges describe the configuration. Enforcement on the pod requires separate verification."
        }
        icon={<ShieldCheck className="h-4 w-4" />}
        action={
          <Button
            variant="ghost"
            size="sm"
            loading={loading}
            data-testid="ephemeral-sandboxes-refresh-btn"
            onClick={onRefresh}
            aria-label={locale === "fr" ? "Actualiser les sandboxes éphémères" : "Refresh ephemeral sandboxes"}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        }
      />

      <div className="px-5 pb-5 space-y-4">
        {items.length >= 100 && (
          <p role="status" className="text-xs text-[var(--ink-secondary)]">
            {locale === "fr"
              ? "Les compteurs et les filtres couvrent les 100 dernières opérations. Des opérations plus anciennes peuvent exister."
              : "Counts and filters cover the latest 100 operations. Older operations may exist."}
          </p>
        )}
        <div
          className="grid grid-cols-2 lg:grid-cols-4 gap-3"
          data-testid="ephemeral-sandboxes-kpis"
        >
          <div className="rounded-xl border border-[var(--border)] bg-[var(--bg)]/70 p-3">
            <p className="text-[11px] font-medium text-[var(--ink-secondary)]">
              {locale === "fr" ? "Sandboxes actives" : "Active sandboxes"}
            </p>
            <p className="mt-1 text-xl font-semibold text-[var(--ink)] tabular-nums" data-testid="ephemeral-kpi-active">
              {activeCount}
            </p>
          </div>
          <div className="rounded-xl border border-[var(--border)] bg-[var(--bg)]/70 p-3">
            <p className="text-[11px] font-medium text-[var(--ink-secondary)]">
              {locale === "fr" ? "En attente de validation" : "Awaiting approval"}
            </p>
            <p
              className={cn(
                "mt-1 text-xl font-semibold tabular-nums",
                awaitingCount > 0 ? "text-[var(--amber-ink)]" : "text-[var(--ink)]",
              )}
              data-testid="ephemeral-kpi-awaiting"
            >
              {awaitingCount}
            </p>
          </div>
          <div className="rounded-xl border border-[var(--border)] bg-[var(--bg)]/70 p-3">
            <p className="text-[11px] font-medium text-[var(--ink-secondary)]">
              {locale === "fr" ? "Détruites vérifiées" : "Verified destroyed"}
            </p>
            <p className="mt-1 text-xl font-semibold text-[var(--ink)] tabular-nums" data-testid="ephemeral-kpi-destroyed">
              {destroyedCount}
            </p>
          </div>
          <div
            className={cn(
              "rounded-xl border p-3",
              residualTotal === 0
                ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)]/50"
                : "border-[var(--indigo-border)] bg-[var(--indigo-bg)]/40",
            )}
          >
            <p className="text-[11px] font-medium text-[var(--ink-secondary)]">
              {locale === "fr" ? "Opérations sans absence confirmée" : "Operations awaiting proof of absence"}
            </p>
            <div className="mt-1 flex items-center gap-2">
              <span
                className={cn(
                  "text-xl font-semibold tabular-nums",
                  residualTotal === 0 ? "text-[var(--emerald-ink)]" : "text-[var(--ink)]",
                )}
                data-testid="ephemeral-kpi-residual"
              >
                {residualTotal}
              </span>
            </div>
          </div>
        </div>

        {/* Lifecycle filter pills */}
        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label={locale === "fr" ? "Filtrer les sandboxes éphémères" : "Filter ephemeral sandboxes"}>
          {(
            [
              { id: "all", fr: `Toutes (${items.length})`, en: `All (${items.length})` },
              { id: "active", fr: `Actives (${activeCount})`, en: `Active (${activeCount})` },
              { id: "awaiting", fr: `Approbation (${awaitingCount})`, en: `Approval (${awaitingCount})` },
              { id: "destroyed", fr: `Détruites (${destroyedCount})`, en: `Destroyed (${destroyedCount})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={filter === tab.id}
              data-testid={`ephemeral-filter-${tab.id}`}
              onClick={() => setFilter(tab.id)}
              className={cn(
                "rounded-full border px-3 py-1 text-xs font-medium transition-colors cursor-pointer",
                filter === tab.id
                  ? "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-ink)]"
                  : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
              )}
            >
              {tab[locale]}
            </button>
          ))}
        </div>

        {/* Business Workspace filter & scoped Kill-Switch (Enterprise / Mode 2 only; hidden in local mode) */}
        {workspaceOptions.length > 0 ? (
          <div
            className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border)] bg-[var(--bg)]/60 px-3 py-2"
            data-testid="ephemeral-workspace-filter-bar"
          >
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-medium text-[var(--ink-secondary)]">
                {locale === "fr" ? "Workspace :" : "Workspace:"}
              </span>
              <button
                type="button"
                aria-pressed={workspaceFilter === "all"}
                data-testid="ephemeral-ws-filter-all"
                onClick={() => setWorkspaceFilter("all")}
                className={cn(
                  "min-h-7 rounded-full border px-3 py-1 text-xs font-medium transition-colors cursor-pointer tabular-nums",
                  workspaceFilter === "all"
                    ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                    : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                )}
              >
                {locale === "fr" ? `Tous (${items.length})` : `All (${items.length})`}
              </button>
              {workspaceOptions.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={workspaceFilter === opt.id}
                  data-testid={`ephemeral-ws-filter-${opt.slug ?? opt.id}`}
                  onClick={() => setWorkspaceFilter(opt.id)}
                  className={cn(
                    "min-h-7 rounded-full border px-3 py-1 text-xs font-medium transition-colors cursor-pointer tabular-nums",
                    workspaceFilter === opt.id
                      ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                      : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                  )}
                >
                  {opt.label} ({opt.count})
                </button>
              ))}
            </div>
            {canStop && selectedWorkspaceOption && onKillDataWorkspace ? (
              <Button
                variant="danger"
                size="sm"
                data-testid="ephemeral-ws-kill-switch-btn"
                onClick={() => onKillDataWorkspace(selectedWorkspaceOption)}
              >
                <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {locale === "fr"
                    ? `Arrêt d’urgence · ${selectedWorkspaceOption.label}`
                    : `Emergency stop · ${selectedWorkspaceOption.label}`}
                </span>
              </Button>
            ) : null}
          </div>
        ) : null}

        {/* Cards list */}
        {filtered.length === 0 ? (
          <div
            data-testid="ephemeral-sandboxes-empty"
            className="rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--bg)]/40 px-4 py-6 text-center text-xs text-[var(--ink-secondary)]"
          >
            {items.length === 0
              ? locale === "fr"
                ? "Aucune mission éphémère lancée pour l’instant. Le profil déclaré et le suivi de la destruction apparaîtront ici."
                : "No ephemeral mission launched yet. The declared profile and cleanup status will appear here."
              : locale === "fr"
                ? "Aucune sandbox ne correspond à ce filtre."
                : "No sandbox matches this filter."}
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3.5">
            {filtered.map((sb) => {
              const title = humanEphemeralWorkflowTitle(sb.workflow, locale);
              const workspaceLabel = formatDataWorkspaceLabel(
                sb.data_workspace_slug,
                sb.data_workspace_id,
                locale,
              );
              const stageIdx = EPHEMERAL_SANDBOX_STAGES.indexOf(sb.display_status);
              const isDestroyed = sb.display_status === "DESTROYED";
              const isAwaiting = sb.display_status === "AWAITING_APPROVAL";
              const isBusy = busyIds.has(sb.operation_id);

              return (
                <div
                  key={sb.operation_id}
                  data-testid="ephemeral-sandbox-card"
                  data-sandbox-status={sb.display_status}
                  className="rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-4 space-y-3 shadow-xs"
                >
                  {/* Card header — human title only, zero raw UUID */}
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-semibold text-[var(--ink)] truncate">
                          {title}
                        </h3>
                        <Badge tone={statusTone(sb.display_status)} dot={!isDestroyed}>
                          {statusLabel(sb.display_status, locale)}
                        </Badge>
                        {workspaceLabel ? (
                          <Badge tone="indigo" data-testid="ephemeral-workspace-badge">
                            {workspaceLabel}
                          </Badge>
                        ) : null}
                      </div>
                      <p className="mt-0.5 text-xs text-[var(--ink-secondary)] flex flex-wrap items-center gap-1.5">
                        <span>
                          {locale === "fr"
                            ? `Génération #${sb.generation} · Politique v${sb.policy_generation}`
                            : `Generation #${sb.generation} · Policy v${sb.policy_generation}`}
                        </span>
                        <span aria-hidden="true">·</span>
                        <RelativeTime iso={new Date(sb.observed_at * 1000).toISOString()} />
                      </p>
                    </div>
                  </div>

                  {/* 6-stage visual lifecycle stepper with smooth animated progression */}
                  <div className="space-y-1.5" data-testid="ephemeral-lifecycle-stepper">
                    <div className="flex items-center justify-between text-[10px] font-medium text-[var(--ink-secondary)]">
                      <span>
                        {locale === "fr"
                          ? `Étape ${Math.max(1, stageIdx + 1)} / ${EPHEMERAL_SANDBOX_STAGES.length} · ${statusLabel(sb.display_status, locale)}`
                          : `Step ${Math.max(1, stageIdx + 1)} / ${EPHEMERAL_SANDBOX_STAGES.length} · ${statusLabel(sb.display_status, locale)}`}
                      </span>
                      <span className="tabular-nums">
                        {Math.round(((Math.max(0, stageIdx) + 1) / EPHEMERAL_SANDBOX_STAGES.length) * 100)}%
                      </span>
                    </div>
                    <div
                      className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg)] border border-[var(--border)]/60"
                      role="progressbar"
                      aria-valuenow={Math.max(1, stageIdx + 1)}
                      aria-valuemin={0}
                      aria-valuemax={EPHEMERAL_SANDBOX_STAGES.length}
                      aria-label={locale === "fr" ? "Progression du cycle de vie" : "Lifecycle progress"}
                    >
                      <div
                        className={cn(
                          "h-full rounded-full transition-all duration-500 ease-out",
                          isDestroyed
                            ? "bg-[var(--emerald-ink)]"
                            : isAwaiting
                              ? "bg-[var(--amber-ink)]"
                              : sb.display_status === "DESTROYING"
                                ? "bg-[var(--rose-ink)]"
                                : "bg-[var(--indigo-ink)]",
                          stageIdx <= 0
                            ? "w-1/6"
                            : stageIdx === 1
                              ? "w-2/6"
                              : stageIdx === 2
                                ? "w-3/6"
                                : stageIdx === 3
                                  ? "w-4/6"
                                  : stageIdx === 4
                                    ? "w-5/6"
                                    : "w-full",
                        )}
                      />
                    </div>
                    <ol
                      className="grid grid-cols-3 sm:grid-cols-6 gap-1"
                      aria-label={locale === "fr" ? "Étapes du cycle de vie" : "Lifecycle stages"}
                    >
                      {EPHEMERAL_SANDBOX_STAGES.map((stage, idx) => {
                        const reached = idx <= stageIdx;
                        const current = idx === stageIdx;
                        return (
                          <li
                            key={stage}
                            data-stage={stage}
                            data-stage-state={current ? "current" : reached ? "completed" : "pending"}
                            className={cn(
                              "flex items-center justify-center gap-1 rounded-md px-1.5 py-1 text-center text-[10px] font-medium border truncate transition-all duration-300",
                              current && isDestroyed
                                ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)] ring-1 ring-[var(--emerald-border)]"
                                : current && isAwaiting
                                  ? "border-[var(--amber-border)] bg-[var(--amber-bg)] text-[var(--amber-ink)] ring-1 ring-[var(--amber-border)]"
                                  : current && sb.display_status === "DESTROYING"
                                    ? "border-[var(--rose-border)] bg-[var(--rose-bg)] text-[var(--rose-ink)] ring-1 ring-[var(--rose-border)]"
                                    : current
                                      ? "border-[var(--indigo-border)] bg-[var(--indigo-bg)] text-[var(--indigo-ink)] ring-1 ring-[var(--indigo-border)]"
                                      : reached
                                        ? "border-[var(--border)] bg-[var(--bg)] text-[var(--ink)]"
                                        : "border-transparent bg-[var(--bg)]/40 text-[var(--ink-muted)]",
                            )}
                            title={statusLabel(stage, locale)}
                          >
                            {current && !isDestroyed && (
                              <span
                                className="h-1.5 w-1.5 shrink-0 rounded-full bg-current animate-pulse"
                                aria-hidden="true"
                              />
                            )}
                            <span className="truncate">{stageShortLabel(stage, locale)}</span>
                          </li>
                        );
                      })}
                    </ol>
                  </div>

                  {/* Declared isolation settings */}
                  <div className="flex flex-wrap gap-1.5" data-testid="ephemeral-isolation-badges">
                    <span className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                      <ShieldOff className="h-3 w-3 shrink-0" aria-hidden="true" />
                      {sb.isolation.egress_blocked
                        ? locale === "fr"
                          ? "Egress bloqué par défaut"
                          : "Default-deny egress"
                        : locale === "fr"
                          ? "Politique réseau non confirmée"
                          : "Network policy unconfirmed"}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                      <Lock className="h-3 w-3 shrink-0" aria-hidden="true" />
                      {sb.isolation.zero_secret_c14_relay
                        ? locale === "fr" ? "Zéro secret (relais IA)" : "Zero-secret (AI relay)"
                        : locale === "fr" ? "Relais non confirmé" : "Relay unconfirmed"}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                      <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
                      {sb.isolation.non_root_readonly_rootfs
                        ? locale === "fr" ? "Non-root · Rootfs lecture seule" : "Non-root · Read-only rootfs"
                        : locale === "fr" ? "Restrictions système non confirmées" : "System restrictions unconfirmed"}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                      <Cpu className="h-3 w-3 shrink-0" aria-hidden="true" />
                      {sb.isolation.runtime_class
                        ? `Runtime ${sb.isolation.runtime_class}`
                        : locale === "fr"
                          ? "Runtime non renseigné"
                          : "Runtime unspecified"}
                    </span>
                    {isDestroyed ? (
                      <span
                        data-testid="ephemeral-destruction-proof"
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-bg)] px-2 py-0.5 text-[11px] font-semibold text-[var(--emerald-ink)]"
                      >
                        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                        {locale === "fr"
                          ? `Destruction vérifiée · ${sb.residual_pods} pod résiduel`
                          : `Destruction verified · ${sb.residual_pods} residual pod`}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                        <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
                        {locale === "fr"
                          ? `TTL restant : ${formatRemainingTtl(sb.expires_at, locale)}`
                          : `TTL left: ${formatRemainingTtl(sb.expires_at, locale)}`}
                      </span>
                    )}
                  </div>

                  {/* Operator Actions */}
                  <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-[var(--border)]/70">
                    <Button
                      size="sm"
                      variant="ghost"
                      data-testid="ephemeral-sandbox-inspect-btn"
                      onClick={() => setInspectTarget(sb)}
                    >
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{locale === "fr" ? "Inspecter la preuve" : "Inspect proof"}</span>
                    </Button>

                    {isAwaiting && onNavigateApprovals ? (
                      <Button
                        size="sm"
                        variant="primary"
                        data-testid="ephemeral-sandbox-approve-btn"
                        onClick={onNavigateApprovals}
                      >
                        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{locale === "fr" ? "Valider / Refuser" : "Approve / Deny"}</span>
                      </Button>
                    ) : null}

                    {!isDestroyed && canStop ? (
                      <Button
                        size="sm"
                        variant="danger"
                        loading={isBusy}
                        disabled={isBusy}
                        data-testid="ephemeral-sandbox-kill-btn"
                        onClick={() => {
                          setKillReason("");
                          setKillTarget(sb);
                        }}
                      >
                        <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{locale === "fr" ? "Arrêt d’urgence" : "Emergency stop"}</span>
                      </Button>
                    ) : null}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Emergency Kill Confirmation Dialog */}
      <ConfirmDialog
        open={killTarget !== null}
        onClose={() => setKillTarget(null)}
        title={
          locale === "fr"
            ? "Arrêt d’urgence de la sandbox éphémère"
            : "Emergency stop ephemeral sandbox"
        }
        body={
          killTarget
            ? locale === "fr"
              ? `Détruire immédiatement le Pod et révoquer tous les permis réseau/actions pour « ${humanEphemeralWorkflowTitle(killTarget.workflow, locale)} » ?`
              : `Immediately destroy the Pod and revoke all network/action permits for "${humanEphemeralWorkflowTitle(killTarget.workflow, locale)}"?`
            : ""
        }
        confirmLabel={locale === "fr" ? "Confirmer l’arrêt d’urgence" : "Confirm emergency stop"}
        confirmVariant="danger"
        loading={killTarget ? busyIds.has(killTarget.operation_id) : false}
        dataTestId="ephemeral-sandbox-kill-dialog"
        onConfirm={() => {
          if (!killTarget || busyIds.has(killTarget.operation_id)) return;
          const target = killTarget;
          void onKill(target, killReason.trim() || "dashboard_emergency_kill").then((succeeded) => {
            if (succeeded) {
              setKillTarget(null);
            }
          });
        }}
      >
        <div className="space-y-1.5">
          <label
            htmlFor="ephemeral-kill-reason"
            className="block text-xs font-medium text-[var(--ink-secondary)]"
          >
            {locale === "fr" ? "Motif d’audit" : "Audit reason"}
          </label>
          <input
            id="ephemeral-kill-reason"
            type="text"
            value={killReason}
            onChange={(e) => setKillReason(e.target.value)}
            data-testid="ephemeral-kill-reason-input"
            placeholder={
              locale === "fr"
                ? "Motif de l’arrêt d’urgence…"
                : "Emergency stop reason…"
            }
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)]"
          />
        </div>
      </ConfirmDialog>

      {/* Structured Inspection Drawer — Zero raw JSON on facade, crypto details collapsed */}
      <InspectionDrawer
        open={inspectTarget !== null}
        onClose={() => setInspectTarget(null)}
        title={
          inspectTarget
            ? humanEphemeralWorkflowTitle(inspectTarget.workflow, locale)
            : locale === "fr"
              ? "Preuve d’isolation"
              : "Isolation proof"
        }
        subtitle={
          inspectTarget
            ? `${statusLabel(inspectTarget.display_status, locale)} · ${
                locale === "fr"
                  ? inspectTarget.resources_absent ? "Absence confirmée" : "Absence à confirmer"
                  : inspectTarget.resources_absent ? "Absence confirmed" : "Absence unconfirmed"
              }`
            : undefined
        }
        dataTestId="ephemeral-sandbox-inspection-drawer"
        summary={
          inspectTarget
            ? {
                who: inspectTarget.isolation.namespace,
                what: `${humanEphemeralWorkflowTitle(inspectTarget.workflow, locale)} (${inspectTarget.profile})`,
                decisionLabel: statusLabel(inspectTarget.display_status, locale),
                decisionTone: statusTone(inspectTarget.display_status),
                reason:
                  inspectTarget.revocation_reason ||
                  inspectTarget.terminal_reason ||
                  (locale === "fr"
                    ? "Aucun motif transmis par le service."
                    : "The service supplied no reason."),
                timestampIso: new Date(inspectTarget.observed_at * 1000).toISOString(),
                primaryRefId: inspectTarget.operation_id,
              }
            : { who: "", what: "", decisionLabel: "", decisionTone: "neutral", reason: "" }
        }
        techEntries={
          inspectTarget
            ? [
                { label: "Operation ID", value: inspectTarget.operation_id },
                { label: "Mission ID", value: inspectTarget.mission_id },
                ...(inspectTarget.data_workspace_id
                  ? [
                      {
                        label: "Data Workspace ID",
                        value: inspectTarget.data_workspace_slug
                          ? `${inspectTarget.data_workspace_slug} (${inspectTarget.data_workspace_id})`
                          : inspectTarget.data_workspace_id,
                      },
                    ]
                  : []),
                { label: "Raw State", value: inspectTarget.raw_state },
                { label: "Cluster / Namespace", value: `${inspectTarget.isolation.cluster_id} / ${inspectTarget.isolation.namespace}` },
                { label: "RuntimeClass", value: inspectTarget.isolation.runtime_class ?? (locale === "fr" ? "Non renseignée" : "Unspecified") },
                { label: "Cleanup Confirmed", value: String(inspectTarget.cleanup_confirmed) },
                { label: "Resources Absent", value: String(inspectTarget.resources_absent) },
                ...(inspectTarget.pod_uid ? [{ label: "Pod UID", value: inspectTarget.pod_uid }] : []),
                ...(inspectTarget.previous_pod_uid
                  ? [{ label: "Previous Pod UID (Pod 1)", value: inspectTarget.previous_pod_uid }]
                  : []),
                ...(inspectTarget.approval_checkpoint
                  ? [
                      {
                        label: "Checkpoint SHA-256",
                        value: inspectTarget.approval_checkpoint.checkpoint_sha256,
                      },
                      {
                        label: "Approval Digest",
                        value: inspectTarget.approval_checkpoint.approval_digest,
                      },
                    ]
                  : []),
              ]
            : []
        }
        rawJson={inspectTarget ?? undefined}
      />
    </Card>
  );
}
