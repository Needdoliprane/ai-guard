import { useCallback, useEffect, useRef, useState } from "react";
import { Copy, Eye, Globe, GlobeLock, Plus, ShieldOff, Trash2 } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { HumanContext } from "../human-model.ts";
import type { HumanCapabilitiesV1 } from "../capabilities-model.ts";
import { can } from "../access-model.ts";
import {
  egressSelectorFromSessionId,
  type EgressPolicyItem,
} from "../guard-telemetry-model.ts";
import {
  formatRevision,
  humanEgressOwnerLabel,
  humanEgressStatus,
  humanGuardScopeLabel,
  humanResourceLabel,
} from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { ConfirmDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { InspectionDrawer } from "../ui/InspectionDrawer.tsx";
import {
  EgressPolicyWizardModal,
  type EgressWizardInitialDraft,
} from "../components/EgressPolicyWizardModal.tsx";
import { useToast } from "../ui/Toast.tsx";

export function EgressView({
  api,
  context,
  capabilities,
  refreshSignal,
  autoOpenDraft,
  onClearAutoOpenDraft,
}: {
  api: HumanApiClient;
  context: HumanContext;
  capabilities: HumanCapabilitiesV1 | null;
  refreshSignal: number;
  autoOpenDraft?: EgressWizardInitialDraft | null;
  onClearAutoOpenDraft?: () => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const canApproveEgress = can(context, "egress_grant_approve");
  const canRevokeEgress = can(context, "egress_grant_revoke");
  const canResources = can(context, "resources_read");

  const [items, setItems] = useState<EgressPolicyItem[]>([]);
  const [sessions, setSessions] = useState<{ id: string; label: string }[]>([]);
  const [loading, setLoading] = useState(true);
  const [endpointPending, setEndpointPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<EgressPolicyItem | null>(null);
  const [inspectPolicy, setInspectPolicy] = useState<EgressPolicyItem | null>(null);
  const [mutating, setMutating] = useState(false);

  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardDraft, setWizardDraft] = useState<EgressWizardInitialDraft | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (autoOpenDraft && canApproveEgress) {
      setWizardDraft(autoOpenDraft);
      setWizardOpen(true);
      onClearAutoOpenDraft?.();
    }
  }, [autoOpenDraft, canApproveEgress, onClearAutoOpenDraft]);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setError(null);
    setEndpointPending(false);
    try {
      const [pageRes, resRes] = await Promise.allSettled([
        api.egressPolicies(controller.signal),
        canResources ? api.resources(null, controller.signal, 50) : Promise.resolve(null),
      ]);
      if (controller.signal.aborted) return;

      if (pageRes.status === "fulfilled") {
        setItems(pageRes.value.items);
      } else {
        throw pageRes.reason;
      }

      if (resRes.status === "fulfilled" && resRes.value) {
        const onlySessions = resRes.value.items
          .filter((r) => r.resource.kind === "session")
          .map((r, idx) => ({
            id: r.resource.resource_id,
            label: humanResourceLabel(r, idx, locale),
          }));
        setSessions(onlySessions);
      }
    } catch (err) {
      if (controller.signal.aborted || err instanceof HumanSuperseded) return;
      // Clear displayed policies and open dialogs immediately on error or 403 refusal (AGENTS.md).
      setItems([]);
      setRevokeTarget(null);
      setInspectPolicy(null);
      setWizardOpen(false);
      if (err instanceof HumanApiError && err.status === 404) {
        setEndpointPending(true);
      } else {
        setError(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [api, canResources, locale, t]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load, refreshSignal]);

  const handleRevoke = async () => {
    if (!revokeTarget || mutating || !canRevokeEgress) return;
    setMutating(true);
    try {
      const selector = egressSelectorFromSessionId(revokeTarget.session_id);
      const inspection = await api.inspectEgressPolicy(selector);
      if (inspection.head.presence !== "present") {
        toast.info(
          locale === "fr"
            ? "Aucune règle active à révoquer sur ce périmètre."
            : "No active rule remains to revoke on this scope.",
        );
        setRevokeTarget(null);
        await load();
        return;
      }
      await api.revokeEgressPolicy({
        operation_id: crypto.randomUUID(),
        expected_scope: inspection.scope,
        selector,
        expected_revision: inspection.head.revision,
        expected_epoch: inspection.head.epoch,
      });
      toast.success(
        locale === "fr" ? "Règle d’accès réseau révoquée et auditée." : "Network access rule revoked and audited.",
      );
      setRevokeTarget(null);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      setMutating(false);
    }
  };

  const handleDuplicate = (policy: EgressPolicyItem) => {
    setWizardDraft({
      selector: policy.session_id === "tenant" ? "tenant" : "session",
      sessionId: policy.session_id === "tenant" ? undefined : policy.session_id,
      destinations: policy.destinations.map((d) => ({
        host: d.host,
        port: d.port,
        protocol: d.protocol,
      })),
      ttlHours: 24,
    });
    setWizardOpen(true);
  };

  return (
    <div className="space-y-6" data-testid="egress-view">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("egressTitle")}</h1>
            <Badge tone="emerald" dot>
              {t("defaultDenyBadge")}
            </Badge>
          </div>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("egressSub")}</p>
        </div>

        {!endpointPending && canApproveEgress ? (
          <Button
            variant="primary"
            size="sm"
            data-testid="egress-open-wizard"
            onClick={() => {
              setWizardDraft(null);
              setWizardOpen(true);
            }}
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            <span>{t("addRule")}</span>
          </Button>
        ) : null}
      </div>

      {loading ? <TableSkeleton rows={3} /> : null}

      {!loading && endpointPending ? (
        <EmptyState
          icon={<GlobeLock className="h-6 w-6" />}
          title={t("egressTitle")}
          description={t("egressEndpointPending")}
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
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <span>{error}</span>
          <Button variant="secondary" size="sm" onClick={() => void load()}>
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {!loading && !endpointPending && !error && items.length === 0 ? (
        <EmptyState
          icon={<GlobeLock className="h-6 w-6 text-[var(--emerald-solid)]" />}
          title={t("noEgressTitle")}
          description={t("noEgressDesc")}
          action={
            canApproveEgress ? (
              <Button
                variant="primary"
                size="sm"
                data-testid="egress-empty-open-wizard"
                onClick={() => {
                  setWizardDraft(null);
                  setWizardOpen(true);
                }}
              >
                <Plus className="h-4 w-4" aria-hidden="true" />
                <span>{t("addRule")}</span>
              </Button>
            ) : undefined
          }
        />
      ) : null}

      {!loading && items.length > 0 ? (
        <div className="grid grid-cols-1 gap-4">
          {items.map((policy) => (
            <Card key={policy.policy_id} data-testid="egress-policy-card" className="p-5 space-y-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-base font-semibold text-[var(--ink)]">
                      {humanGuardScopeLabel(policy.session_label, locale)}
                    </h2>
                    <Badge
                      tone={
                        policy.status === "active"
                          ? "emerald"
                          : policy.status === "revoked"
                            ? "rose"
                            : "neutral"
                      }
                      dot
                    >
                      {humanEgressStatus(policy.status, locale)}
                    </Badge>
                  </div>
                  <p className="text-xs text-[var(--ink-muted)]">
                    {humanEgressOwnerLabel(policy.owner_display_name, locale)} · {formatRevision(policy.revision, locale)} ·{" "}
                    <RelativeTime iso={policy.updated_at} />
                    {policy.expires_at ? (
                      <>
                        {" "}
                        · {t("expiresAt")}: <RelativeTime iso={policy.expires_at} />
                      </>
                    ) : null}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Button
                    variant="ghost"
                    size="sm"
                    data-testid="egress-inspect-btn"
                    onClick={() => setInspectPolicy(policy)}
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("inspect")}</span>
                  </Button>

                  {canApproveEgress ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid="egress-duplicate-btn"
                      onClick={() => handleDuplicate(policy)}
                    >
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t("duplicateRule")}</span>
                    </Button>
                  ) : null}

                  {canRevokeEgress && policy.can_manage && policy.status === "active" ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid="egress-revoke-btn"
                      onClick={() => setRevokeTarget(policy)}
                    >
                      <Trash2 className="h-3.5 w-3.5 text-[var(--rose-solid)]" aria-hidden="true" />
                      <span>{t("revokePolicy")}</span>
                    </Button>
                  ) : null}
                </div>
              </div>

              {/* Destination pills */}
              <div className="flex flex-wrap gap-2">
                {policy.destinations.length === 0 ? (
                  <Badge tone="neutral">
                    <ShieldOff className="h-3 w-3" aria-hidden="true" />
                    <span>{t("defaultDenyBadge")}</span>
                  </Badge>
                ) : (
                  policy.destinations.map((dest, idx) => (
                    <span
                      key={`${dest.host}:${dest.port}:${idx}`}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--ink)]"
                    >
                      <Globe className="h-3.5 w-3.5 text-[var(--emerald-solid)]" aria-hidden="true" />
                      <span>{dest.host}</span>
                      <span className="text-[var(--ink-muted)] tabular-nums">
                        :{dest.port} ({dest.protocol.toUpperCase()})
                      </span>
                    </span>
                  ))
                )}
              </div>
            </Card>
          ))}
        </div>
      ) : null}

      {/* Structured Inspection Drawer for Egress Rules */}
      <InspectionDrawer
        open={inspectPolicy !== null}
        onClose={() => setInspectPolicy(null)}
        title={inspectPolicy ? humanGuardScopeLabel(inspectPolicy.session_label, locale) : t("egressTitle")}
        subtitle={
          inspectPolicy
            ? `${humanEgressOwnerLabel(inspectPolicy.owner_display_name, locale)} · ${formatRevision(inspectPolicy.revision, locale)}`
            : undefined
        }
        dataTestId="egress-inspection-drawer"
        summary={
          inspectPolicy
            ? {
                who: humanEgressOwnerLabel(inspectPolicy.owner_display_name, locale),
                what:
                  inspectPolicy.destinations.length > 0
                    ? inspectPolicy.destinations.map((d) => `${d.host}:${d.port}`).join(", ")
                    : t("defaultDenyBadge"),
                decisionLabel: humanEgressStatus(inspectPolicy.status, locale),
                decisionTone:
                  inspectPolicy.status === "active"
                    ? "emerald"
                    : inspectPolicy.status === "revoked"
                      ? "rose"
                      : "neutral",
                reason:
                  locale === "fr"
                    ? "Politique de refus par défaut avec autorisations explicites bornées dans le temps."
                    : "Default-deny network policy with explicit, time-bounded outbound destinations.",
                timestampIso: inspectPolicy.updated_at,
                primaryRefId: inspectPolicy.policy_id,
              }
            : { who: "", what: "", decisionLabel: "", decisionTone: "neutral", reason: "" }
        }
        timeline={
          inspectPolicy
            ? [
                {
                  label: locale === "fr" ? "Dernière mise à jour vérifiée" : "Last verified update",
                  at: inspectPolicy.updated_at,
                  detail: formatRevision(inspectPolicy.revision, locale),
                },
                ...(inspectPolicy.expires_at
                  ? [
                      {
                        label: locale === "fr" ? "Expiration automatique" : "Automatic expiration",
                        at: inspectPolicy.expires_at,
                      },
                    ]
                  : []),
              ]
            : undefined
        }
        techEntries={
          inspectPolicy
            ? [
                { label: "Policy ID", value: inspectPolicy.policy_id },
                { label: "Target Selector", value: inspectPolicy.session_id },
                { label: "Revision", value: inspectPolicy.revision },
                { label: "Default Action", value: inspectPolicy.default_action },
              ]
            : []
        }
        rawJson={inspectPolicy ?? undefined}
      />

      <ConfirmDialog
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => void handleRevoke()}
        loading={mutating}
        dataTestId="egress-revoke-dialog"
        title={t("confirmRevokeTitle")}
        body={t("confirmRevokeBody")}
        confirmLabel={t("revokePolicy")}
        confirmVariant="danger"
      />

      <EgressPolicyWizardModal
        open={wizardOpen}
        onClose={() => setWizardOpen(false)}
        api={api}
        capabilities={capabilities}
        existingPolicies={items}
        availableSessions={sessions}
        initialDraft={wizardDraft}
        onCommitted={load}
      />
    </div>
  );
}
