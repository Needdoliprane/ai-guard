import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CheckCircle2, Clock, Eye, ShieldAlert, ShieldCheck, User, XCircle } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { PendingApprovalItem } from "../guard-telemetry-model.ts";
import {
  collectDataWorkspaceOptions,
  formatDataWorkspaceLabel,
} from "../data-workspace-display.ts";
import {
  formatCount,
  humanApprovalActionLabel,
  humanApprovalStatus,
  humanApprovalSummary,
  humanGuardScopeLabel,
  stripBidiControls,
} from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { ConfirmDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { InspectionDrawer } from "../ui/InspectionDrawer.tsx";
import { useToast } from "../ui/Toast.tsx";

function statusTone(status: PendingApprovalItem["status"]): BadgeTone {
  if (status === "approved") return "emerald";
  if (status === "approved_remote") return "amber";
  if (status === "denied") return "rose";
  if (status === "pending") return "amber";
  return "neutral";
}

export function ApprovalsView({
  api,
  refreshSignal,
  onCountChange,
  onOpenSimulator,
  onNavigate,
}: {
  api: HumanApiClient;
  refreshSignal: number;
  onCountChange?: (count: number) => void;
  onOpenSimulator?: () => void;
  onNavigate?: (view: string) => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const [items, setItems] = useState<PendingApprovalItem[]>([]);
  const [malformedCount, setMalformedCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [endpointPending, setEndpointPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ item: PendingApprovalItem; decision: "approve" | "deny" } | null>(null);
  const [inspectItem, setInspectItem] = useState<PendingApprovalItem | null>(null);
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const [workspaceFilter, setWorkspaceFilter] = useState<string>("all");
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setError(null);
    setEndpointPending(false);
    try {
      const page = await api.pendingApprovals(controller.signal);
      if (controller.signal.aborted) return;
      setItems(page.items);
      setMalformedCount(page.malformed_count);
      onCountChange?.(page.items.filter((i) => i.status === "pending").length);
    } catch (err) {
      if (controller.signal.aborted || err instanceof HumanSuperseded) return;
      // Clear any previously displayed items/dialogs on error or 403 refusal (AGENTS.md invariant).
      setItems([]);
      setMalformedCount(0);
      setDialog(null);
      setInspectItem(null);
      setReason("");
      onCountChange?.(0);
      if (err instanceof HumanApiError && err.status === 404) {
        setEndpointPending(true);
      } else {
        setError(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [api, onCountChange, t]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load, refreshSignal]);

  const handleConfirmDecision = async () => {
    if (!dialog || submitting || submittingRef.current) return;
    submittingRef.current = true;
    setSubmitting(true);
    try {
      await api.decideApproval(dialog.item.approval_id, {
        operation_id: crypto.randomUUID(),
        decision: dialog.decision,
        reason: reason.trim() || undefined,
      });
      toast.success(t("approvalRecorded"));
      setDialog(null);
      setReason("");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
      if (err instanceof HumanApiError && (err.status === 409 || err.status === 410)) {
        setDialog(null);
        setReason("");
        await load();
      }
    } finally {
      submittingRef.current = false;
      setSubmitting(false);
    }
  };

  const workspaceOptions = useMemo(() => collectDataWorkspaceOptions(items, locale), [items, locale]);
  const visibleItems = useMemo(
    () =>
      workspaceFilter === "all"
        ? items
        : items.filter((i) => i.data_workspace_id === workspaceFilter),
    [items, workspaceFilter],
  );
  const pendingItems = visibleItems.filter((i) => i.status === "pending");
  const historyItems = visibleItems.filter((i) => i.status !== "pending");

  return (
    <div className="space-y-6" data-testid="approvals-view">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">
            {t("approvalsTitle")}
          </h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("approvalsSub")}</p>
        </div>
        <Badge tone={pendingItems.length > 0 ? "amber" : "emerald"} dot data-testid="approvals-pending-badge">
          {formatCount(pendingItems.length, locale, {
            fr: ["validation en attente", "validations en attente"],
            en: ["pending approval", "pending approvals"],
          })}
        </Badge>
      </div>

      {loading ? <TableSkeleton rows={3} /> : null}

      {!loading && endpointPending ? (
        <EmptyState
          icon={<ShieldAlert className="h-6 w-6" />}
          title={t("approvalsTitle")}
          description={t("approvalsEndpointPending")}
          action={
            <Button variant="secondary" size="sm" onClick={() => void load()}>
              {t("retry")}
            </Button>
          }
        />
      ) : null}

      {!loading && error ? (
        <div
          role="alert"
          className="rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)] flex items-center justify-between gap-3"
        >
          <span>{error}</span>
          <Button variant="secondary" size="sm" onClick={() => void load()}>
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {!loading && malformedCount > 0 ? (
        <div
          role="status"
          data-testid="approvals-malformed-warning"
          className="rounded-2xl border border-[var(--amber-border)] bg-[var(--amber-bg)] px-5 py-3 text-xs text-[var(--amber-ink)]"
        >
          {locale === "fr"
            ? `${malformedCount} demande(s) d’approbation au format non conforme ont été isolées sans bloquer le reste de la liste.`
            : `${malformedCount} malformed approval entry(ies) were isolated without blocking the rest of the list.`}
        </div>
      ) : null}

      {!loading && !endpointPending && !error && items.length === 0 ? (
        <div className="space-y-6">
          <EmptyState
            icon={<ShieldCheck className="h-6 w-6 text-[var(--emerald-solid)]" />}
            title={t("noApprovalsTitle")}
            description={t("noApprovalsDesc")}
            action={
              <div className="flex flex-wrap items-center justify-center gap-2.5">
                {onOpenSimulator ? (
                  <Button variant="accent" size="sm" onClick={onOpenSimulator} data-testid="approvals-empty-sim-btn">
                    {locale === "fr" ? "Tester une action sensible" : "Simulate a sensitive action"}
                  </Button>
                ) : null}
                {onNavigate ? (
                  <Button variant="secondary" size="sm" onClick={() => onNavigate("egress")}>
                    {locale === "fr" ? "Configurer l’accès réseau" : "Configure network access"}
                  </Button>
                ) : null}
              </div>
            }
          />

          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {[
              {
                step: "01",
                title: locale === "fr" ? "Interception avant effet" : "Pre-effect interception",
                body:
                  locale === "fr"
                    ? "Toute commande critique, sortie réseau non listée ou action jugée sensible par le moteur de décision met la session en pause."
                    : "Any critical command, unlisted network egress, or sensitive action flagged by the decision engine pauses execution cleanly.",
              },
              {
                step: "02",
                title: locale === "fr" ? "Décision nominative auditée" : "Audited human decision",
                body:
                  locale === "fr"
                    ? "Un opérateur autorisé relit le contexte sans JSON brut, saisit un motif explicite et valide ou refuse avant tout effet."
                    : "An authorized operator reviews the structured context without raw JSON, records a reason, and approves or denies before effect.",
              },
              {
                step: "03",
                title: locale === "fr" ? "Consommation unique & traçabilité" : "Single-use resume & traceability",
                body:
                  locale === "fr"
                    ? "Chaque approbation est liée à son empreinte canonique, valable une seule fois et immédiatement annulable en cas d’arrêt d’urgence."
                    : "Every approval is bound to its canonical digest, single-use only, and immediately invalidated on emergency stop.",
              },
            ].map((card) => (
              <Card key={card.step} className="p-5 space-y-2">
                <div className="flex items-center gap-2">
                  <span className="inline-flex h-6 w-6 items-center justify-center rounded-lg bg-[var(--accent)] text-[11px] font-bold text-[var(--accent-ink)]">
                    {card.step}
                  </span>
                  <h2 className="text-sm font-semibold text-[var(--ink)]">{card.title}</h2>
                </div>
                <p className="text-xs leading-relaxed text-[var(--ink-secondary)]">{card.body}</p>
              </Card>
            ))}
          </div>
        </div>
      ) : null}

      {!loading && workspaceOptions.length > 0 ? (
        <div
          className="flex flex-wrap items-center gap-1.5"
          data-testid="approvals-workspace-filter-bar"
        >
          <span className="text-xs font-medium text-[var(--ink-secondary)]">
            {locale === "fr" ? "Workspace :" : "Workspace:"}
          </span>
          <button
            type="button"
            aria-pressed={workspaceFilter === "all"}
            data-testid="approvals-ws-filter-all"
            onClick={() => setWorkspaceFilter("all")}
            className={`min-h-7 rounded-full border px-3 py-1 text-xs font-medium cursor-pointer transition-colors tabular-nums ${
              workspaceFilter === "all"
                ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]"
            }`}
          >
            {locale === "fr" ? `Tous (${items.length})` : `All (${items.length})`}
          </button>
          {workspaceOptions.map((opt) => (
            <button
              key={opt.id}
              type="button"
              aria-pressed={workspaceFilter === opt.id}
              data-testid={`approvals-ws-filter-${opt.slug ?? opt.id}`}
              onClick={() => setWorkspaceFilter(opt.id)}
              className={`min-h-7 rounded-full border px-3 py-1 text-xs font-medium cursor-pointer transition-colors tabular-nums ${
                workspaceFilter === opt.id
                  ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                  : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]"
              }`}
            >
              {opt.label} ({opt.count})
            </button>
          ))}
        </div>
      ) : null}

      {!loading && pendingItems.length > 0 ? (
        <div className="space-y-4">
          {pendingItems.map((item) => {
            const actionLabel = humanApprovalActionLabel(item.action_label, locale);
            const requesterLabel = humanGuardScopeLabel(item.requester_display_name, locale);
            const scopeLabel = humanGuardScopeLabel(item.target_scope_label, locale);
            const workspaceLabel = formatDataWorkspaceLabel(
              item.data_workspace_slug,
              item.data_workspace_id,
              locale,
            );
            return (
              <Card key={item.approval_id} data-testid="approval-pending-card" className="p-5 space-y-4">
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-2 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="amber" dot>
                        {humanApprovalStatus(item.status, locale)}
                      </Badge>
                      {workspaceLabel ? (
                        <Badge tone="indigo" data-testid="approval-workspace-badge">
                          {workspaceLabel}
                        </Badge>
                      ) : null}
                      <h2 className="text-base font-semibold text-[var(--ink)]">{actionLabel}</h2>
                    </div>
                    <p data-audit-user-text="true" className="text-sm text-[var(--ink-secondary)] leading-relaxed">
                      {humanApprovalSummary(item.action_summary, locale)}
                    </p>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--ink-muted)]">
                      <span className="inline-flex items-center gap-1.5">
                        <User className="h-3.5 w-3.5" aria-hidden="true" />
                        <strong className="text-[var(--ink-secondary)] font-medium">{requesterLabel}</strong>
                      </span>
                      {scopeLabel !== requesterLabel ? (
                        <span>
                          {t("scope")}: {scopeLabel}
                        </span>
                      ) : null}
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                        <RelativeTime iso={item.requested_at} />
                      </span>
                      {item.expires_at ? (
                        <span>
                          {t("expiresAt")}: <RelativeTime iso={item.expires_at} />
                        </span>
                      ) : null}
                    </div>
                  </div>

                  {/* Server-side RBAC gated action buttons + Structured Inspection */}
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <Button
                      variant="ghost"
                      size="sm"
                      data-testid="approval-inspect-btn"
                      onClick={() => setInspectItem(item)}
                    >
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t("inspect")}</span>
                    </Button>
                    {item.can_decide ? (
                      <>
                        <Button
                          variant="secondary"
                          size="sm"
                          data-testid="approval-deny-btn"
                          onClick={() => {
                            setReason("");
                            setDialog({ item, decision: "deny" });
                          }}
                        >
                          <XCircle className="h-4 w-4 text-[var(--rose-solid)]" aria-hidden="true" />
                          <span>{t("denyAction")}</span>
                        </Button>
                        <Button
                          variant="accent"
                          size="sm"
                          data-testid="approval-approve-btn"
                          onClick={() => {
                            setReason("");
                            setDialog({ item, decision: "approve" });
                          }}
                        >
                          <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                          <span>{t("approve")}</span>
                        </Button>
                      </>
                    ) : (
                      <Badge tone="neutral">{t("readOnlyApproval")}</Badge>
                    )}
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      ) : null}

      {!loading && historyItems.length > 0 ? (
        <section className="space-y-3" aria-label={t("decisionHistory")}>
          <h2 className="text-sm font-semibold text-[var(--ink-secondary)]">{t("decisionHistory")}</h2>
          <Card className="overflow-hidden">
            <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("decisionHistory")}>
              <table className="ag-table ag-table-stack">
                <thead>
                  <tr>
                    <th>{t("actions")}</th>
                    <th>{t("requester")}</th>
                    <th>{t("status")}</th>
                    <th>{t("date")}</th>
                    <th className="text-right">{t("detailsColumn")}</th>
                  </tr>
                </thead>
                <tbody>
                  {historyItems.map((item) => {
                    const actionLabel = humanApprovalActionLabel(item.action_label, locale);
                    const requesterLabel = humanGuardScopeLabel(item.requester_display_name, locale);
                    const historyWorkspaceLabel = formatDataWorkspaceLabel(
                      item.data_workspace_slug,
                      item.data_workspace_id,
                      locale,
                    );
                    return (
                      <tr key={item.approval_id}>
                        <td data-label={t("actions")}>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <p className="font-medium text-[var(--ink)]">{actionLabel}</p>
                            {historyWorkspaceLabel ? (
                              <Badge tone="indigo" data-testid="approval-history-workspace-badge">
                                {historyWorkspaceLabel}
                              </Badge>
                            ) : null}
                          </div>
                          <p data-audit-user-text="true" className="text-xs text-[var(--ink-muted)] line-clamp-2 max-w-[220px] lg:max-w-md">
                            {stripBidiControls(item.action_summary)}
                          </p>
                        </td>
                        <td data-label={t("requester")}>{requesterLabel}</td>
                        <td data-label={t("status")}>
                          <Badge tone={statusTone(item.status)}>
                            {humanApprovalStatus(item.status, locale)}
                          </Badge>
                        </td>
                        <td data-label={t("date")}>
                          <RelativeTime iso={item.requested_at} className="text-xs text-[var(--ink-muted)]" />
                        </td>
                        <td data-label={t("detailsColumn")} className="text-right">
                          <Button
                            variant="ghost"
                            size="sm"
                            data-testid="approval-history-inspect-btn"
                            onClick={() => setInspectItem(item)}
                          >
                            {t("inspect")}
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        </section>
      ) : null}

      {/* Structured Inspection Drawer (Zero raw JSON / UUID on facade) */}
      <InspectionDrawer
        open={inspectItem !== null}
        onClose={() => setInspectItem(null)}
        title={inspectItem ? humanApprovalActionLabel(inspectItem.action_label, locale) : t("approvalsTitle")}
        subtitle={inspectItem ? humanGuardScopeLabel(inspectItem.target_scope_label, locale) : undefined}
        dataTestId="approval-inspection-drawer"
        summary={
          inspectItem
            ? {
                who: humanGuardScopeLabel(inspectItem.requester_display_name, locale),
                what: inspectItem.action_summary,
                decisionLabel: humanApprovalStatus(inspectItem.status, locale),
                decisionTone: statusTone(inspectItem.status),
                reason: inspectItem.reason_message,
                timestampIso: inspectItem.requested_at,
                primaryRefId: inspectItem.approval_id,
                extraBadges: [
                  {
                    label: humanGuardScopeLabel(inspectItem.target_scope_label, locale),
                    tone: "neutral",
                  },
                ],
              }
            : { who: "", what: "", decisionLabel: "", decisionTone: "neutral", reason: "" }
        }
        timeline={
          inspectItem
            ? [
                {
                  label: locale === "fr" ? "Demande soumise au contrôle" : "Request submitted to control plane",
                  at: inspectItem.requested_at,
                  detail: inspectItem.action_summary,
                },
                ...(inspectItem.expires_at
                  ? [
                      {
                        label: locale === "fr" ? "Échéance de validation" : "Approval deadline",
                        at: inspectItem.expires_at,
                      },
                    ]
                  : []),
              ]
            : undefined
        }
        techEntries={
          inspectItem
            ? [
                { label: "Approval ID", value: inspectItem.approval_id },
                { label: "Evaluation ID", value: inspectItem.evaluation_id },
                ...(inspectItem.data_workspace_id
                  ? [
                      {
                        label: "Data Workspace ID",
                        value: inspectItem.data_workspace_slug
                          ? `${inspectItem.data_workspace_slug} (${inspectItem.data_workspace_id})`
                          : inspectItem.data_workspace_id,
                      },
                    ]
                  : []),
                { label: "Policy Version", value: inspectItem.policy_version },
                { label: "Reason Code", value: inspectItem.reason_code },
                { label: "Intent Digest", value: inspectItem.intent_digest },
                { label: "Audit Hash (SHA-256)", value: inspectItem.audit_hash },
              ]
            : []
        }
        rawJson={inspectItem ?? undefined}
      />

      <ConfirmDialog
        open={dialog !== null}
        onClose={() => setDialog(null)}
        onConfirm={() => void handleConfirmDecision()}
        loading={submitting}
        dataTestId="approval-confirm-dialog"
        title={dialog?.decision === "approve" ? t("confirmApproveTitle") : t("confirmDenyTitle")}
        body={dialog?.decision === "approve" ? t("confirmApproveBody") : t("confirmDenyBody")}
        confirmLabel={dialog?.decision === "approve" ? t("approve") : t("denyAction")}
        confirmVariant={dialog?.decision === "approve" ? "accent" : "danger"}
      >
        <div className="space-y-1.5">
          <label htmlFor="approval-reason" className="block text-xs font-semibold text-[var(--ink)]">
            {t("decisionReasonLabel")}
          </label>
          <input
            id="approval-reason"
            type="text"
            maxLength={512}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            data-testid="approval-reason-input"
            placeholder={t("decisionReasonPlaceholder")}
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)]"
          />
        </div>
      </ConfirmDialog>
    </div>
  );
}
