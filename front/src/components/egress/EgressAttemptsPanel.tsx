import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Eye,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  EgressAttemptItemV1,
  EgressAttemptOutcome,
  EgressConnectionStatus,
} from "../../egress-model.ts";
import {
  formatBytesShort,
  humanEgressConnectionStatus,
  humanEgressOutcome,
  humanEgressReason,
  humanGuardScopeLabel,
} from "../../human-display.ts";
import { useI18n } from "../../i18n/index.tsx";
import { Card } from "../../ui/Card.tsx";
import { Badge, type BadgeTone } from "../../ui/Badge.tsx";
import { Button } from "../../ui/Button.tsx";
import { EmptyState } from "../../ui/EmptyState.tsx";
import { RelativeTime } from "../../ui/RelativeTime.tsx";
import { cn } from "../../ui/cn.ts";

function outcomeTone(outcome: EgressAttemptOutcome): BadgeTone {
  if (outcome === "allow") return "emerald";
  if (outcome === "review") return "amber";
  if (outcome === "direct_drop") return "indigo";
  return "rose";
}

function connectionTone(status: EgressConnectionStatus): BadgeTone {
  if (status === "connected") return "emerald";
  if (status === "closed") return "neutral";
  if (status === "failed") return "rose";
  return "neutral";
}

function isSsrfOrFatalBlock(attempt: EgressAttemptItemV1): boolean {
  return (
    attempt.kind === "direct_drop" ||
    attempt.reason === "ssrf_blocked" ||
    attempt.reason === "kill_switch_revoked" ||
    attempt.reason === "binding_mismatch"
  );
}

/**
 * Views 3, 6, 7:
 * - `mode="pending"`: actionable review queue with 1-click Approve (prefills wizard) or Keep Denied.
 * - `mode="journal"`: searchable/filterable correlated table separating decision, permit, and observed connection + pagination.
 * - `mode="denied"`: focused denied attempts & direct drops with human-readable reasons.
 */
export function EgressAttemptsPanel({
  mode,
  attempts,
  hasMore,
  loadingMore,
  canApprove,
  dismissedPendingIds,
  onLoadMore,
  onApproveAttempt,
  onKeepDenied,
  onInspectAttempt,
}: {
  mode: "pending" | "journal" | "denied";
  attempts: EgressAttemptItemV1[];
  hasMore: boolean;
  loadingMore: boolean;
  canApprove: boolean;
  dismissedPendingIds: ReadonlySet<string>;
  onLoadMore: () => void;
  onApproveAttempt: (attempt: EgressAttemptItemV1) => void;
  onKeepDenied: (attempt: EgressAttemptItemV1) => void;
  onInspectAttempt: (attempt: EgressAttemptItemV1) => void;
}) {
  const { t, locale } = useI18n();
  const [search, setSearch] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState<"all" | EgressAttemptOutcome>("all");
  const [connFilter, setConnFilter] = useState<"all" | EgressConnectionStatus>("all");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return attempts.filter((item) => {
      if (mode === "pending") {
        if (item.outcome !== "review" || dismissedPendingIds.has(item.attempt_id)) return false;
      } else if (mode === "denied") {
        if (item.outcome !== "deny" && item.outcome !== "direct_drop") return false;
      } else {
        if (outcomeFilter !== "all" && item.outcome !== outcomeFilter) return false;
        if (connFilter !== "all" && item.connection_status !== connFilter) return false;
      }
      if (!q) return true;
      const reasonText = humanEgressReason(item.reason, locale);
      return `${item.destination} ${item.host} ${item.session_label} ${reasonText} ${item.outcome}`
        .toLowerCase()
        .includes(q);
    });
  }, [attempts, connFilter, dismissedPendingIds, locale, mode, outcomeFilter, search]);

  if (mode === "pending") {
    return (
      <div className="space-y-4" data-testid="egress-pending-panel">
        {!canApprove ? (
          <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] px-4 py-2.5 text-xs text-[var(--ink-secondary)]">
            {t("readOnlyApproval")}
          </div>
        ) : null}

        {filtered.length === 0 ? (
          <EmptyState
            icon={<CheckCircle2 className="h-6 w-6 text-[var(--emerald-solid)]" />}
            title={t("egressPendingEmptyTitle")}
            description={t("egressPendingEmptyDesc")}
          />
        ) : (
          <div className="grid grid-cols-1 gap-3">
            {filtered.map((item) => (
              <Card key={item.attempt_id} data-testid="egress-pending-card" className="p-5 space-y-3">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="amber" dot>
                        {humanEgressOutcome(item.outcome, locale)}
                      </Badge>
                      <span className="text-sm font-semibold text-[var(--ink)] break-all">
                        {item.destination}
                      </span>
                      <Badge tone="neutral">{item.protocol.toUpperCase()}</Badge>
                    </div>
                    <p className="text-xs text-[var(--ink-secondary)]">
                      {humanEgressReason(item.reason, locale)}
                    </p>
                    <p className="text-xs text-[var(--ink-muted)]">
                      {humanGuardScopeLabel(item.session_label, locale)} · <RelativeTime iso={item.observed_at} />
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <Button
                      variant="ghost"
                      size="sm"
                      data-testid="egress-pending-inspect-btn"
                      onClick={() => onInspectAttempt(item)}
                    >
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t("inspect")}</span>
                    </Button>
                    {canApprove && item.can_approve && !isSsrfOrFatalBlock(item) ? (
                      <>
                        <Button
                          variant="secondary"
                          size="sm"
                          data-testid="egress-pending-keep-denied-btn"
                          onClick={() => onKeepDenied(item)}
                        >
                          <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{t("egressKeepDeniedBtn")}</span>
                        </Button>
                        <Button
                          variant="accent"
                          size="sm"
                          data-testid="egress-pending-approve-btn"
                          onClick={() => onApproveAttempt(item)}
                        >
                          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{t("egressApproveTempBtn")}</span>
                        </Button>
                      </>
                    ) : null}
                  </div>
                </div>
              </Card>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4" data-testid={mode === "journal" ? "egress-attempts-panel" : "egress-denied-panel"}>
      {/* Search & Filter Toolbar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:w-80">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--ink-muted)]"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            data-testid={`egress-${mode}-search`}
            placeholder={t("filterPlaceholder")}
            aria-label={t("filterPlaceholder")}
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
        </div>

        {mode === "journal" ? (
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap items-center gap-1" role="group" aria-label={t("decisionLabel")}>
              {(["all", "allow", "deny", "review", "direct_drop"] as const).map((out) => (
                <button
                  key={out}
                  type="button"
                  data-testid={`egress-journal-outcome-${out}`}
                  aria-pressed={outcomeFilter === out}
                  onClick={() => setOutcomeFilter(out)}
                  className={cn(
                    "rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer",
                    outcomeFilter === out
                      ? "border-transparent bg-[var(--primary)] text-[var(--primary-ink)]"
                      : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                  )}
                >
                  {out === "all" ? t("allCategories") : humanEgressOutcome(out, locale)}
                </button>
              ))}
            </div>
            <select
              value={connFilter}
              onChange={(e) => setConnFilter(e.target.value as "all" | EgressConnectionStatus)}
              data-testid="egress-journal-conn-filter"
              aria-label={locale === "fr" ? "Statut de connexion" : "Connection status"}
              className="h-8 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2 text-xs text-[var(--ink)]"
            >
              <option value="all">{locale === "fr" ? "Toutes connexions" : "All connections"}</option>
              <option value="connected">{humanEgressConnectionStatus("connected", locale)}</option>
              <option value="closed">{humanEgressConnectionStatus("closed", locale)}</option>
              <option value="failed">{humanEgressConnectionStatus("failed", locale)}</option>
              <option value="not_observed">{humanEgressConnectionStatus("not_observed", locale)}</option>
            </select>
          </div>
        ) : null}
      </div>

      {mode === "journal" ? (
        <p className="inline-flex items-center gap-1.5 text-xs text-[var(--ink-muted)]">
          <ShieldCheck className="h-3.5 w-3.5 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
          <span>{t("egressConnectionDistinctNote")}</span>
        </p>
      ) : null}

      {filtered.length === 0 ? (
        <EmptyState
          icon={
            mode === "denied" ? (
              <ShieldAlert className="h-6 w-6 text-[var(--emerald-solid)]" />
            ) : (
              <AlertTriangle className="h-6 w-6" />
            )
          }
          title={mode === "denied" ? t("egressDeniedEmptyTitle") : t("egressAttemptsEmptyTitle")}
          description={mode === "denied" ? t("egressDeniedEmptyDesc") : t("egressAttemptsEmptyDesc")}
        />
      ) : (
        <Card className="overflow-hidden">
          <div
            className="ag-table-wrap"
            tabIndex={0}
            role="region"
            aria-label={mode === "denied" ? t("egressTabDenied") : t("egressTabAttempts")}
          >
            <table className="ag-table ag-table-stack" data-testid={`egress-${mode}-table`}>
              <thead>
                <tr>
                  <th>{locale === "fr" ? "Destination" : "Destination"}</th>
                  <th>{t("scope")}</th>
                  <th>{t("decisionLabel")}</th>
                  <th>{mode === "denied" ? t("reasonLabel") : locale === "fr" ? "Connexion observée" : "Observed connection"}</th>
                  <th>{t("date")}</th>
                  <th className="text-right">{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => {
                  const directDrops =
                    item.kind === "direct_drop"
                      ? (item.ipv4_no_route ?? 0) + (item.ipv6_no_route ?? 0)
                      : null;
                  return (
                    <tr key={item.attempt_id} data-testid={`egress-${mode}-row`}>
                      <td data-label="Destination" className="font-medium text-[var(--ink)]">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="break-all">
                            {item.kind === "direct_drop"
                              ? locale === "fr"
                                ? "Sortie directe non médiée"
                                : "Direct unmediated attempt"
                              : item.destination}
                          </span>
                          <Badge tone="neutral">{item.protocol.toUpperCase()}</Badge>
                        </div>
                        {mode === "journal" ? (
                          <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
                            {humanEgressReason(item.reason, locale)}
                          </p>
                        ) : null}
                      </td>

                      <td data-label={t("scope")} className="text-xs text-[var(--ink-secondary)]">
                        <div>{humanGuardScopeLabel(item.session_label, locale)}</div>
                        <span className="text-[11px] text-[var(--ink-muted)]">
                          {item.kind === "direct_drop" ? t("observed") : item.grant_id ? (locale === "fr" ? "Avec permis" : "Permit bound") : (locale === "fr" ? "Sans permis" : "No permit")}
                        </span>
                      </td>

                      <td data-label={t("decisionLabel")}>
                        <Badge tone={outcomeTone(item.outcome)} dot>
                          {humanEgressOutcome(item.outcome, locale)}
                        </Badge>
                      </td>

                      <td
                        data-label={
                          mode === "denied"
                            ? t("reasonLabel")
                            : locale === "fr"
                              ? "Connexion observée"
                              : "Observed connection"
                        }
                        className="text-xs text-[var(--ink-secondary)]"
                      >
                        {mode === "denied" ? (
                          <div className="space-y-0.5">
                            <span>{humanEgressReason(item.reason, locale)}</span>
                            {directDrops !== null ? (
                              <p className="text-[11px] text-[var(--ink-muted)] tabular-nums">
                                IPv4: {item.ipv4_no_route ?? 0} · IPv6: {item.ipv6_no_route ?? 0}
                              </p>
                            ) : null}
                          </div>
                        ) : (
                          <div className="space-y-1">
                            <Badge tone={connectionTone(item.connection_status)}>
                              {humanEgressConnectionStatus(item.connection_status, locale)}
                            </Badge>
                            {item.bytes_up !== null && item.bytes_down !== null ? (
                              <p className="text-[11px] text-[var(--ink-muted)] tabular-nums">
                                ↑ {formatBytesShort(item.bytes_up, locale)} · ↓{" "}
                                {formatBytesShort(item.bytes_down, locale)}
                                {item.duration_ms !== null ? ` · ${item.duration_ms} ms` : ""}
                              </p>
                            ) : null}
                          </div>
                        )}
                      </td>

                      <td data-label={t("date")}>
                        <RelativeTime iso={item.observed_at} className="text-xs text-[var(--ink-muted)]" />
                      </td>

                      <td data-label={t("actions")} className="text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          {mode === "denied" &&
                          canApprove &&
                          item.can_approve &&
                          !isSsrfOrFatalBlock(item) ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              data-testid="egress-denied-request-rule-btn"
                              onClick={() => onApproveAttempt(item)}
                            >
                              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>{t("egressRequestRuleBtn")}</span>
                            </Button>
                          ) : null}
                          <Button
                            variant="ghost"
                            size="sm"
                            data-testid={`egress-${mode}-inspect-btn`}
                            onClick={() => onInspectAttempt(item)}
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t("inspect")}</span>
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {hasMore ? (
        <div className="flex justify-center">
          <Button
            variant="secondary"
            size="sm"
            loading={loadingMore}
            data-testid={`egress-${mode}-load-more-btn`}
            onClick={onLoadMore}
          >
            {t("egressLoadMore")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}
