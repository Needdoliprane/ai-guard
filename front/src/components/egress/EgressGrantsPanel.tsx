import { useMemo, useState } from "react";
import { CheckCircle2, Clock, Eye, Globe, Plus, ShieldOff, Trash2 } from "lucide-react";
import type { EgressGrantItemV1, EgressGrantStatus } from "../../egress-model.ts";
import {
  formatRevision,
  humanEgressOwnerLabel,
  humanEgressStatus,
  humanGuardScopeLabel,
} from "../../human-display.ts";
import { useI18n } from "../../i18n/index.tsx";
import { Card } from "../../ui/Card.tsx";
import { Badge, type BadgeTone } from "../../ui/Badge.tsx";
import { Button } from "../../ui/Button.tsx";
import { EmptyState } from "../../ui/EmptyState.tsx";
import { RelativeTime } from "../../ui/RelativeTime.tsx";
import { cn } from "../../ui/cn.ts";

function grantTone(status: EgressGrantStatus): BadgeTone {
  if (status === "active") return "emerald";
  if (status === "revoke_requested") return "amber";
  if (status === "revoked") return "rose";
  if (status === "pending") return "indigo";
  return "neutral";
}

function RevocationProgression({ status }: { status: EgressGrantStatus }) {
  const { t } = useI18n();
  const stage = status === "revoked" ? 3 : status === "revoke_requested" ? 2 : 1;

  return (
    <ol
      className="flex flex-wrap items-center gap-1.5 text-[11px]"
      aria-label={t("egressTabRevocations")}
      data-testid="egress-revocation-stepper"
    >
      {[
        { step: 1, label: t("egressRevokeStepActive") },
        { step: 2, label: t("egressRevokeStepEnforcing") },
        { step: 3, label: t("egressRevokeStepRevoked") },
      ].map((item, idx) => {
        const done = stage > item.step;
        const current = stage === item.step;
        return (
          <li key={item.step} className="inline-flex items-center gap-1.5">
            {idx > 0 ? <span className="text-[var(--ink-muted)]" aria-hidden="true">→</span> : null}
            <span
              className={cn(
                "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-medium",
                current && item.step === 2
                  ? "border-[var(--amber-border)] bg-[var(--amber-bg)] text-[var(--amber-ink)]"
                  : current && item.step === 3
                    ? "border-[var(--rose-border)] bg-[var(--rose-bg)] text-[var(--rose-ink)]"
                    : current
                      ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                      : done
                        ? "border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)]"
                        : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-muted)]",
              )}
            >
              {done ? <CheckCircle2 className="h-3 w-3" aria-hidden="true" /> : null}
              <span>{item.label}</span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}

/** Views 4 & 5: Temporary bounded grants (`mode="grants"`) and Live revocations (`mode="revocations"`). */
export function EgressGrantsPanel({
  mode,
  grants,
  canApprove,
  canRevoke,
  onOpenWizard,
  onRevokeGrant,
  onInspectGrant,
}: {
  mode: "grants" | "revocations";
  grants: EgressGrantItemV1[];
  canApprove: boolean;
  canRevoke: boolean;
  onOpenWizard: () => void;
  onRevokeGrant: (grant: EgressGrantItemV1) => void;
  onInspectGrant: (grant: EgressGrantItemV1) => void;
}) {
  const { t, locale } = useI18n();
  const [statusFilter, setStatusFilter] = useState<"all" | EgressGrantStatus>("all");

  const visibleGrants = useMemo(() => {
    const base =
      mode === "revocations"
        ? grants.filter(
            (g) => g.status === "active" || g.status === "revoke_requested" || g.status === "revoked",
          )
        : grants;
    if (statusFilter === "all") return base;
    return base.filter((g) => g.status === statusFilter);
  }, [grants, mode, statusFilter]);

  const filterChoices: readonly ("all" | EgressGrantStatus)[] =
    mode === "revocations"
      ? ["all", "active", "revoke_requested", "revoked"]
      : ["all", "active", "pending", "expired", "revoke_requested", "revoked"];

  return (
    <div className="space-y-4" data-testid={mode === "grants" ? "egress-grants-panel" : "egress-revocations-panel"}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="flex flex-wrap items-center gap-1.5"
          role="group"
          aria-label={t("status")}
        >
          {filterChoices.map((st) => (
            <button
              key={st}
              type="button"
              data-testid={`egress-${mode}-filter-${st}`}
              aria-pressed={statusFilter === st}
              onClick={() => setStatusFilter(st)}
              className={cn(
                "rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer",
                statusFilter === st
                  ? "border-transparent bg-[var(--primary)] text-[var(--primary-ink)]"
                  : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
              )}
            >
              {st === "all" ? t("allCategories") : humanEgressStatus(st, locale)}
            </button>
          ))}
        </div>

        {mode === "grants" && canApprove ? (
          <Button
            variant="primary"
            size="sm"
            data-testid="egress-grants-create-btn"
            onClick={onOpenWizard}
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("egressNewTempGrantBtn")}</span>
          </Button>
        ) : null}
      </div>

      {visibleGrants.length === 0 ? (
        <EmptyState
          icon={mode === "grants" ? <Clock className="h-6 w-6" /> : <ShieldOff className="h-6 w-6" />}
          title={mode === "grants" ? t("egressGrantsEmptyTitle") : t("egressRevocationsEmptyTitle")}
          description={mode === "grants" ? t("egressGrantsEmptyDesc") : t("egressRevocationsEmptyDesc")}
          action={
            mode === "grants" && canApprove ? (
              <Button variant="secondary" size="sm" onClick={onOpenWizard}>
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("egressNewTempGrantBtn")}</span>
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {visibleGrants.map((grant) => (
            <Card
              key={grant.grant_id}
              data-testid={mode === "grants" ? "egress-grant-card" : "egress-revocation-card"}
              className="p-5 space-y-3"
            >
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-semibold text-[var(--ink)]">
                      {humanGuardScopeLabel(grant.session_label, locale)}
                    </h3>
                    <Badge
                      data-testid="egress-grant-status-badge"
                      tone={grantTone(grant.status)}
                      dot
                      pulse={grant.status === "revoke_requested"}
                    >
                      {humanEgressStatus(grant.status, locale)}
                    </Badge>
                    <Badge tone="neutral">
                      {grant.source_kind === "temporary_grant"
                        ? locale === "fr"
                          ? "Autorisation temporaire"
                          : "Temporary grant"
                        : locale === "fr"
                          ? "Politique bornée"
                          : "Bounded policy"}
                    </Badge>
                  </div>

                  <p className="text-xs text-[var(--ink-muted)]">
                    {t("egressApproverLabel")}:{" "}
                    <span className="font-medium text-[var(--ink-secondary)]">
                      {humanEgressOwnerLabel(grant.approver_display_name, locale)}
                    </span>
                    {grant.revision ? <> · {formatRevision(grant.revision, locale)}</> : null} ·{" "}
                    {t("egressIssuedLabel")}: <RelativeTime iso={grant.issued_at} />
                    {grant.expires_at ? (
                      <>
                        {" "}
                        · {t("expiresAt")}: <RelativeTime iso={grant.expires_at} />
                      </>
                    ) : null}
                    {grant.revoked_at ? (
                      <>
                        {" "}
                        · {t("egressRevokedAtLabel")}: <RelativeTime iso={grant.revoked_at} />
                      </>
                    ) : null}
                  </p>

                  {mode === "revocations" ? <RevocationProgression status={grant.status} /> : null}
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Button
                    variant="ghost"
                    size="sm"
                    data-testid="egress-grant-inspect-btn"
                    onClick={() => onInspectGrant(grant)}
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("inspect")}</span>
                  </Button>

                  {canRevoke && grant.can_revoke && grant.status === "active" ? (
                    <Button
                      variant="danger"
                      size="sm"
                      data-testid="egress-live-revoke-btn"
                      onClick={() => onRevokeGrant(grant)}
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t("egressRevokeNowBtn")}</span>
                    </Button>
                  ) : null}
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {grant.destinations.map((dest, idx) => (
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
                ))}
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
