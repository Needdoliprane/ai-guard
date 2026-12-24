import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Search, Shield, UserCheck, Users } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanSuperseded } from "../human-api.ts";
import { type HumanContext, validRegistryQuery } from "../human-model.ts";
import type { Membership } from "../admin-model.ts";
import {
  capabilityChoices,
  delegationOffers,
  membershipDraft,
  membershipProblems,
  toggleCapability,
  type MembershipDraft,
} from "../delegation-model.ts";
import { formatCount, humanCapabilityLabel, humanPrincipalAuthBadge, pluralize } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { NativeDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { ToggleSwitch } from "../ui/RadixPrimitives.tsx";
import { TechDetailsButton } from "../ui/TechDetailsDrawer.tsx";
import { useToast } from "../ui/Toast.tsx";
import { cn } from "../ui/cn.ts";

export function UsersView({
  api,
  context,
  refreshSignal,
  onContextChanged,
}: {
  api: HumanApiClient;
  context: HumanContext;
  refreshSignal: number;
  onContextChanged: () => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const canManage = delegationOffers(context).memberships;

  const [items, setItems] = useState<Membership[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [position, setPosition] = useState({ query: "", cursors: [null] as (string | null)[] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "active" | "inactive">("all");
  const [editing, setEditing] = useState<{ member: Membership; draft: MembershipDraft } | null>(null);
  const [saving, setSaving] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const page = await api.memberships(position.cursors.at(-1) ?? null, controller.signal, position.query);
      if (!controller.signal.aborted) {
        setItems(page.items);
        setNextCursor(page.next_cursor);
      }
    } catch (err) {
      if (!(err instanceof HumanSuperseded) && !controller.signal.aborted) {
        setItems([]);
        setEditing(null);
        setError(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [api, position, t]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load, refreshSignal]);

  const filtered = useMemo(() => {
    const term = search.trim() === position.query ? "" : search.trim().toLowerCase();
    return items.filter((m) => {
      if (statusFilter === "active" && !m.active) return false;
      if (statusFilter === "inactive" && m.active) return false;
      if (!term) return true;
      return m.display_name.toLowerCase().includes(term);
    });
  }, [items, search, statusFilter, position.query]);

  const activeCount = items.filter((m) => m.active).length;

  const savingRef = useRef(false);
  const saveOpIdRef = useRef<string | null>(null);

  const handleSave = async () => {
    if (!editing || saving || savingRef.current) return;
    const problems = membershipProblems(context, editing.member, editing.draft);
    if (problems.length > 0) return;
    savingRef.current = true;
    setSaving(true);
    const operationId = saveOpIdRef.current ?? crypto.randomUUID();
    saveOpIdRef.current = operationId;
    try {
      await api.changeMembership(editing.member.membership_id, {
        operation_id: operationId,
        expected_revision: editing.member.revision,
        capabilities: editing.draft.capabilities,
        active: editing.draft.active,
      });
      saveOpIdRef.current = null;
      toast.success(locale === "fr" ? "Droits mis à jour et audités." : "Permissions updated and audited.");
      setEditing(null);
      await load();
      onContextChanged();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6" data-testid="users-view">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("usersTitle")}</h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("usersSub")}</p>
        </div>

        {/* Single unified search + filter bar (no duplicate server/local search bars!) */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-full sm:w-56">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--ink-muted)]"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              data-testid="users-search-input"
              placeholder={t("filterPlaceholder")}
              aria-label={t("filterPlaceholder")}
              className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
            />
          </div>

          <div role="group" aria-label={t("status")} className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1">
            {(
              [
                ["all", `${t("allCategories")} (${items.length})`],
                [
                  "active",
                  `${pluralize(activeCount, locale, { fr: ["Actif", "Actifs"], en: ["Active", "Active"] })} (${activeCount})`,
                ],
                [
                  "inactive",
                  `${pluralize(items.length - activeCount, locale, { fr: ["Inactif", "Inactifs"], en: ["Inactive", "Inactive"] })} (${items.length - activeCount})`,
                ],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                aria-pressed={statusFilter === k}
                data-testid={`users-filter-${k}`}
                onClick={() => setStatusFilter(k)}
                className={cn(
                  "rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors",
                  statusFilter === k
                    ? "bg-[var(--primary)] text-[var(--primary-ink)]"
                    : "text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                )}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <nav className="flex flex-wrap gap-2" aria-label={t("usersTitle")}>
        <Button size="sm" disabled={loading || !validRegistryQuery(search.trim())}
          onClick={() => setPosition({ query: search.trim(), cursors: [null] })}>
          {locale === "fr" ? "Rechercher sur le contrôle" : "Search on server"}
        </Button>
        {position.query && <Button size="sm" disabled={loading} onClick={() => {
          setSearch("");
          setPosition({ query: "", cursors: [null] });
        }}>{locale === "fr" ? "Effacer la recherche" : "Clear search"}</Button>}
        {position.cursors.length > 1 && <Button size="sm" disabled={loading}
          onClick={() => setPosition({ ...position, cursors: position.cursors.slice(0, -1) })}>
          {t("usagePrevPage")}
        </Button>}
        <span>{t("usagePageLabel")} {position.cursors.length}</span>
        {!error && nextCursor && <Button size="sm" disabled={loading}
          onClick={() => setPosition({ ...position, cursors: [...position.cursors, nextCursor] })}>
          {t("next")}
        </Button>}
      </nav>

      {loading ? (
        <TableSkeleton rows={4} />
      ) : error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <span>{error}</span>
          <Button variant="secondary" size="sm" onClick={() => void load()}>
            {t("retry")}
          </Button>
        </div>
      ) : filtered.length === 0 && (nextCursor || position.cursors.length > 1) ? (
        <p>{locale === "fr" ? "Aucune correspondance sur cette page." : "No match on this page."}</p>
      ) : filtered.length === 0 ? (
        <EmptyState icon={<Users className="h-6 w-6" />} title={t("noUsersTitle")} description={t("noUsersDesc")} />
      ) : (
        <Card className="overflow-hidden">
          <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("usersTitle")}>
            <table className="ag-table ag-table-stack">
              <thead>
                <tr>
                  <th>{t("userColumn")}</th>
                  <th>{t("status")}</th>
                  <th>{t("permissionsColumn")}</th>
                  <th className="text-right">{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((member) => {
                  const initials = member.display_name
                    .split(/\s+/)
                    .filter((w) => /[A-Za-z0-9]/.test(w))
                    .slice(0, 2)
                    .map((w) => w[0]?.toUpperCase() ?? "")
                    .join("");
                  const techEntries = [
                    { label: "Membership ID", value: member.membership_id },
                    { label: "Revision", value: member.revision },
                    ...(member.principal.kind === "human_oidc"
                      ? [
                          { label: "OIDC Issuer", value: member.principal.issuer },
                          { label: "OIDC Subject", value: member.principal.subject },
                        ]
                      : [
                          { label: "Installation ID", value: member.principal.installation_id },
                          { label: "Account ID", value: member.principal.account_id },
                        ]),
                  ];
                  return (
                    <tr key={member.membership_id}>
                      {/* Human display name ONLY — ZERO raw OIDC UUID under the name! */}
                      <td data-label={t("userColumn")}>
                        <div className="flex items-center gap-3">
                          <span
                            aria-hidden="true"
                            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-[var(--bg-subtle)] border border-[var(--border)] text-xs font-bold text-[var(--ink)]"
                          >
                            {initials || <UserCheck className="h-4 w-4" />}
                          </span>
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-semibold text-[var(--ink)] truncate">{member.display_name}</span>
                              {member.own ? <Badge tone="accent">{t("youBadge")}</Badge> : null}
                            </div>
                            <p className="text-xs text-[var(--ink-muted)]">
                              {humanPrincipalAuthBadge(member.principal, locale)}
                              {!member.account_active ? ` · ${t("inactive")}` : ""}
                            </p>
                          </div>
                        </div>
                      </td>
                      <td data-label={t("status")}>
                        <Badge tone={member.active ? "emerald" : "amber"} dot>
                          {member.active ? t("active") : t("inactive")}
                        </Badge>
                      </td>
                      <td data-label={t("permissionsColumn")}>
                        <Badge tone="neutral">
                          <Shield className="h-3 w-3" aria-hidden="true" />
                          <span>
                            {formatCount(member.capabilities.length, locale, {
                              fr: ["capacité", "capacités"],
                              en: ["capability", "capabilities"],
                            })}
                          </span>
                        </Badge>
                      </td>
                      <td data-label={t("actions")}>
                        <div className="flex items-center justify-end gap-2">
                          <TechDetailsButton
                            title={member.display_name}
                            label={t("techDetailsShort")}
                            entries={techEntries}
                          />
                          {!member.own && canManage ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              data-testid="users-edit-btn"
                              onClick={() => setEditing({ member, draft: membershipDraft(member) })}
                            >
                              {t("editMembership")}
                            </Button>
                          ) : null}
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

      {/* Edit Delegated Membership Dialog */}
      <NativeDialog
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing ? `${t("editMembership")} · ${editing.member.display_name}` : ""}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEditing(null)} disabled={saving}>
              {t("cancel")}
            </Button>
            <Button
              variant="primary"
              loading={saving}
              disabled={editing ? membershipProblems(context, editing.member, editing.draft).length > 0 : true}
              onClick={() => void handleSave()}
            >
              {t("saveChanges")}
            </Button>
          </>
        }
      >
        {editing ? (
          <div className="space-y-4">
            <div className="flex items-center justify-between rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] px-4 py-3">
              <span className="text-sm font-medium text-[var(--ink)]">{t("active")}</span>
              <ToggleSwitch
                checked={editing.draft.active}
                onCheckedChange={(checked) =>
                  setEditing((prev) => (prev ? { ...prev, draft: { ...prev.draft, active: checked } } : null))
                }
                aria-label={t("active")}
              />
            </div>

            <div className="space-y-2">
              {(() => {
                const selectedSet = new Set(editing.draft.capabilities);
                return capabilityChoices(context, editing.member).map((choice) => {
                  const checked = selectedSet.has(choice.capability);
                  const disabled = !checked && !choice.addable;
                  return (
                    <label
                      key={choice.capability}
                      className={cn(
                        "flex items-center justify-between gap-3 rounded-xl border border-[var(--border)] px-3.5 py-2.5 text-sm",
                        disabled ? "opacity-50" : "cursor-pointer hover:bg-[var(--surface-hover)]",
                      )}
                    >
                      <span className="text-[var(--ink)]">{humanCapabilityLabel(choice.capability, locale)}</span>
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={disabled}
                        onChange={(e) =>
                          setEditing((prev) =>
                            prev
                              ? {
                                  ...prev,
                                  draft: toggleCapability(prev.draft, choice.capability, e.target.checked),
                                }
                              : null,
                          )
                        }
                        className="h-4 w-4 accent-[var(--primary)]"
                      />
                    </label>
                  );
                });
              })()}
            </div>
          </div>
        ) : null}
      </NativeDialog>
    </div>
  );
}
