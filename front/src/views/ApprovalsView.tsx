import { useCallback, useEffect, useRef, useState } from "react";
import { CheckCircle2, Clock, ShieldAlert, ShieldCheck, User, XCircle } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { PendingApprovalItem } from "../guard-telemetry-model.ts";
import {
  formatCount,
  humanApprovalActionLabel,
  humanApprovalStatus,
  humanGuardScopeLabel,
} from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { ConfirmDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { TechDetailsButton, TechDetailsInline } from "../ui/TechDetailsDrawer.tsx";
import { useToast } from "../ui/Toast.tsx";

export function ApprovalsView({
  api,
  refreshSignal,
  onCountChange,
}: {
  api: HumanApiClient;
  refreshSignal: number;
  onCountChange?: (count: number) => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const [items, setItems] = useState<PendingApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [endpointPending, setEndpointPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ item: PendingApprovalItem; decision: "approve" | "deny" } | null>(null);
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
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
      onCountChange?.(page.items.filter((i) => i.status === "pending").length);
    } catch (err) {
      if (controller.signal.aborted || err instanceof HumanSuperseded) return;
      // Clear any previously displayed items/dialogs on error or 403 refusal (AGENTS.md invariant).
      setItems([]);
      setDialog(null);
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
    if (!dialog || submitting) return;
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
    } finally {
      setSubmitting(false);
    }
  };

  const pendingItems = items.filter((i) => i.status === "pending");
  const historyItems = items.filter((i) => i.status !== "pending");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">
            {t("approvalsTitle")}
          </h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("approvalsSub")}</p>
        </div>
        <Badge tone={pendingItems.length > 0 ? "amber" : "emerald"} dot>
          {formatCount(pendingItems.length, locale, {
            fr: ["approbation en attente", "approbations en attente"],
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

      {!loading && !endpointPending && !error && items.length === 0 ? (
        <EmptyState
          icon={<ShieldCheck className="h-6 w-6 text-[var(--emerald-solid)]" />}
          title={t("noApprovalsTitle")}
          description={t("noApprovalsDesc")}
        />
      ) : null}

      {!loading && pendingItems.length > 0 ? (
        <div className="space-y-4">
          {pendingItems.map((item) => {
            const actionLabel = humanApprovalActionLabel(item.action_label, locale);
            const requesterLabel = humanGuardScopeLabel(item.requester_display_name, locale);
            const scopeLabel = humanGuardScopeLabel(item.target_scope_label, locale);
            const techEntries = [
              { label: "Approval ID", value: item.approval_id },
              { label: "Evaluation ID", value: item.evaluation_id },
              { label: "Target Scope (raw)", value: item.target_scope_label },
              ...(item.requester_display_name !== item.target_scope_label
                ? [{ label: "Requester (raw)", value: item.requester_display_name }]
                : []),
              { label: "Policy Version", value: item.policy_version },
              { label: "Reason Code", value: item.reason_code },
              { label: "Intent Digest (SHA-256)", value: item.intent_digest },
              { label: "Audit Hash", value: item.audit_hash },
            ];
            return (
              <Card key={item.approval_id} className="p-5 space-y-4">
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-2 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="amber" dot>
                        {humanApprovalStatus(item.status, locale)}
                      </Badge>
                      <h2 className="text-base font-semibold text-[var(--ink)]">{actionLabel}</h2>
                    </div>
                    <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">{item.action_summary}</p>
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

                  {/* Server-side RBAC gated action buttons */}
                  <div className="flex items-center gap-2 shrink-0">
                    {item.can_decide ? (
                      <>
                        <Button
                          variant="secondary"
                          size="sm"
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

                <TechDetailsInline entries={techEntries} />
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
                    const techEntries = [
                      { label: "Approval ID", value: item.approval_id },
                      { label: "Evaluation ID", value: item.evaluation_id },
                      { label: "Target Scope (raw)", value: item.target_scope_label },
                      ...(item.requester_display_name !== item.target_scope_label
                        ? [{ label: "Requester (raw)", value: item.requester_display_name }]
                        : []),
                      { label: "Policy Version", value: item.policy_version },
                      { label: "Reason Code", value: item.reason_code },
                      { label: "Intent Digest (SHA-256)", value: item.intent_digest },
                      { label: "Audit Hash", value: item.audit_hash },
                    ];
                    return (
                      <tr key={item.approval_id}>
                        <td data-label={t("actions")}>
                          <p className="font-medium text-[var(--ink)]">{actionLabel}</p>
                          <p className="text-xs text-[var(--ink-muted)] truncate max-w-md">{item.action_summary}</p>
                        </td>
                        <td data-label={t("requester")}>{requesterLabel}</td>
                        <td data-label={t("status")}>
                          <Badge
                            tone={
                              item.status === "approved"
                                ? "emerald"
                                : item.status === "denied"
                                  ? "rose"
                                  : item.status === "pending"
                                    ? "amber"
                                    : "neutral"
                            }
                          >
                            {humanApprovalStatus(item.status, locale)}
                          </Badge>
                        </td>
                        <td data-label={t("date")}>
                          <RelativeTime iso={item.requested_at} className="text-xs text-[var(--ink-muted)]" />
                        </td>
                        <td data-label={t("detailsColumn")} className="text-right">
                          <TechDetailsButton
                            title={t("techDetails")}
                            subtitle={actionLabel}
                            label={t("techDetailsShort")}
                            entries={techEntries}
                          />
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

      <ConfirmDialog
        open={dialog !== null}
        onClose={() => setDialog(null)}
        onConfirm={() => void handleConfirmDecision()}
        loading={submitting}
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
            placeholder={t("decisionReasonPlaceholder")}
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)]"
          />
        </div>
      </ConfirmDialog>
    </div>
  );
}
