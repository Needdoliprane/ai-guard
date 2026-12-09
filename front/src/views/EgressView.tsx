import { useCallback, useEffect, useRef, useState } from "react";
import { Globe, GlobeLock, Plus, ShieldOff, Trash2 } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { HumanContext } from "../human-model.ts";
import { can } from "../access-model.ts";
import {
  egressSelectorFromSessionId,
  type EgressPolicyDestinationInputV1,
  type EgressPolicyItem,
  type EgressPolicySelectorV1,
} from "../guard-telemetry-model.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { ConfirmDialog, NativeDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { RadixSelect } from "../ui/RadixPrimitives.tsx";
import { TechDetailsInline } from "../ui/TechDetailsDrawer.tsx";
import { useToast } from "../ui/Toast.tsx";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TTL_OPTIONS_MS: Record<string, number> = {
  "1h": 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
};

export function EgressView({
  api,
  context,
  refreshSignal,
}: {
  api: HumanApiClient;
  context: HumanContext;
  refreshSignal: number;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const canApproveEgress = can(context, "egress_grant_approve");
  const canRevokeEgress = can(context, "egress_grant_revoke");

  const [items, setItems] = useState<EgressPolicyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [endpointPending, setEndpointPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<EgressPolicyItem | null>(null);
  const [mutating, setMutating] = useState(false);

  // Add/Replace Rule Dialog (real E1 inspect -> replace workflow)
  const [addOpen, setAddOpen] = useState(false);
  const [targetScope, setTargetScope] = useState<"tenant" | "session">("tenant");
  const [sessionId, setSessionId] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("443");
  const [ttlWindow, setTtlWindow] = useState<"1h" | "24h" | "7d">("24h");
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setError(null);
    setEndpointPending(false);
    try {
      const page = await api.egressPolicies(controller.signal);
      if (controller.signal.aborted) return;
      setItems(page.items);
    } catch (err) {
      if (controller.signal.aborted || err instanceof HumanSuperseded) return;
      // Clear displayed policies and open dialogs immediately on error or 403 refusal (AGENTS.md).
      setItems([]);
      setRevokeTarget(null);
      setAddOpen(false);
      if (err instanceof HumanApiError && err.status === 404) {
        setEndpointPending(true);
      } else {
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

  const handleRevoke = async () => {
    if (!revokeTarget || mutating || !canRevokeEgress) return;
    setMutating(true);
    try {
      const selector = egressSelectorFromSessionId(revokeTarget.session_id);
      const inspection = await api.inspectEgressPolicy(selector);
      if (inspection.head.presence !== "present") {
        toast.info(
          locale === "fr"
            ? "Aucune politique active à révoquer sur ce périmètre."
            : "No active policy remains to revoke on this scope.",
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
      toast.success(locale === "fr" ? "Politique egress révoquée et auditée." : "Egress policy revoked and audited.");
      setRevokeTarget(null);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      setMutating(false);
    }
  };

  const handleReplace = async () => {
    if (!canApproveEgress || mutating) return;
    const cleanHost = host.trim().toLowerCase();
    const cleanPort = Number(port);
    const cleanSession = sessionId.trim();
    if (!cleanHost || cleanHost.includes("/") || cleanHost.includes(" ") || !Number.isInteger(cleanPort) || cleanPort < 1 || cleanPort > 65535) {
      toast.error(locale === "fr" ? "Vérifiez le domaine et le port (1–65535)." : "Check destination host and port (1–65535).");
      return;
    }
    if (targetScope === "session" && (!UUID_RE.test(cleanSession) || cleanSession === "00000000-0000-0000-0000-000000000000")) {
      toast.error(locale === "fr" ? "Identifiant de session UUID valide requis." : "A valid session UUID is required.");
      return;
    }

    const selector: EgressPolicySelectorV1 =
      targetScope === "tenant" ? { kind: "tenant" } : { kind: "session", session_id: cleanSession };

    setMutating(true);
    try {
      const inspection = await api.inspectEgressPolicy(selector);
      let tenantCeiling: { revision: number; epoch: number; digest: string } | null = null;
      if (selector.kind === "session") {
        if (inspection.tenant_ceiling.status !== "active") {
          toast.error(
            locale === "fr"
              ? "Définissez d’abord une politique plafond au niveau du tenant avant d’autoriser une session."
              : "Configure an active tenant ceiling policy before adding a session policy.",
          );
          return;
        }
        tenantCeiling = {
          revision: inspection.tenant_ceiling.revision,
          epoch: inspection.tenant_ceiling.epoch,
          digest: inspection.tenant_ceiling.digest,
        };
      }

      const existingMatch = items.find((p) =>
        selector.kind === "tenant"
          ? p.session_id === "tenant" && p.status === "active"
          : p.session_id === selector.session_id && p.status === "active",
      );

      const destMap = new Map<string, EgressPolicyDestinationInputV1>();
      for (const d of existingMatch?.destinations ?? []) {
        const key = `${d.host.trim().toLowerCase()}:${d.port}`;
        destMap.set(key, { name: d.host.trim().toLowerCase(), port: d.port, transport: "connect_tcp_opaque" });
      }
      destMap.set(`${cleanHost}:${cleanPort}`, { name: cleanHost, port: cleanPort, transport: "connect_tcp_opaque" });
      const destinations = Array.from(destMap.values());

      const nowMs = Date.now();
      const ttlMs = TTL_OPTIONS_MS[ttlWindow] ?? 86_400_000;
      const expectedRevision = inspection.head.presence === "present" ? inspection.head.revision : 0;
      const expectedEpoch = inspection.head.presence === "present" ? inspection.head.epoch : 0;

      await api.replaceEgressPolicy({
        operation_id: crypto.randomUUID(),
        expected_scope: inspection.scope,
        selector,
        expected_revision: expectedRevision,
        expected_epoch: expectedEpoch,
        policy: {
          not_before_ms: nowMs,
          expires_at_ms: nowMs + ttlMs,
          destinations,
          max_destinations: Math.max(16, destinations.length),
          max_resolution_ips: 8,
        },
        tenant_ceiling: tenantCeiling,
      });

      toast.success(locale === "fr" ? "Règle réseau enregistrée dans l’audit." : "Egress rule committed to audit.");
      setAddOpen(false);
      setHost("");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      setMutating(false);
    }
  };

  return (
    <div className="space-y-6">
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
          <Button variant="primary" size="sm" onClick={() => setAddOpen(true)}>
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
        />
      ) : null}

      {!loading && items.length > 0 ? (
        <div className="grid grid-cols-1 gap-4">
          {items.map((policy) => (
            <Card key={policy.policy_id} className="p-5 space-y-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-base font-semibold text-[var(--ink)]">{policy.session_label}</h2>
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
                      {policy.status === "active"
                        ? locale === "fr"
                          ? "Actif"
                          : "Active"
                        : policy.status === "revoked"
                          ? locale === "fr"
                            ? "Révoquée"
                            : "Revoked"
                          : locale === "fr"
                            ? "Expirée"
                            : "Expired"}
                    </Badge>
                  </div>
                  <p className="text-xs text-[var(--ink-muted)]">
                    {policy.owner_display_name} · rev {policy.revision} ·{" "}
                    <RelativeTime iso={policy.updated_at} />
                    {policy.expires_at ? (
                      <>
                        {" "}
                        · {t("expiresAt")} <RelativeTime iso={policy.expires_at} />
                      </>
                    ) : null}
                  </p>
                </div>

                {canRevokeEgress && policy.can_manage && policy.status === "active" ? (
                  <Button variant="secondary" size="sm" onClick={() => setRevokeTarget(policy)}>
                    <Trash2 className="h-3.5 w-3.5 text-[var(--rose-solid)]" aria-hidden="true" />
                    <span>{t("revokePolicy")}</span>
                  </Button>
                ) : null}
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

              <TechDetailsInline
                entries={[
                  { label: "Policy ID", value: policy.policy_id },
                  { label: "Session ID", value: policy.session_id },
                  { label: "Revision", value: policy.revision },
                ]}
              />
            </Card>
          ))}
        </div>
      ) : null}

      <ConfirmDialog
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => void handleRevoke()}
        loading={mutating}
        title={t("confirmRevokeTitle")}
        body={t("confirmRevokeBody")}
        confirmLabel={t("revokePolicy")}
        confirmVariant="danger"
      />

      <NativeDialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title={t("addRule")}
        subtitle={t("defaultDenyBadge")}
        footer={
          <>
            <Button variant="secondary" onClick={() => setAddOpen(false)} disabled={mutating}>
              {t("cancel")}
            </Button>
            <Button variant="primary" onClick={() => void handleReplace()} loading={mutating}>
              {t("confirm")}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="space-y-1.5">
            <span className="block text-xs font-semibold text-[var(--ink)]">{t("scope")}</span>
            <RadixSelect
              value={targetScope}
              onValueChange={(v) => setTargetScope(v as "tenant" | "session")}
              placeholder={locale === "fr" ? "Plafond du tenant" : "Tenant ceiling"}
              ariaLabel={t("scope")}
              className="w-full"
              options={[
                { value: "tenant", label: locale === "fr" ? "Plafond du tenant (global)" : "Tenant ceiling (global)" },
                { value: "session", label: locale === "fr" ? "Session spécifique" : "Specific session" },
              ]}
            />
          </div>

          {targetScope === "session" ? (
            <div className="space-y-1.5">
              <label htmlFor="egress-session" className="block text-xs font-semibold text-[var(--ink)]">
                {t("sessionIdLabel")}
              </label>
              <input
                id="egress-session"
                type="text"
                value={sessionId}
                onChange={(e) => setSessionId(e.target.value)}
                placeholder="UUID"
                className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm font-mono text-[var(--ink)]"
              />
            </div>
          ) : null}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2 space-y-1.5">
              <label htmlFor="egress-host" className="block text-xs font-semibold text-[var(--ink)]">
                {t("hostLabel")}
              </label>
              <input
                id="egress-host"
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="api.openai.com"
                className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)]"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="egress-port" className="block text-xs font-semibold text-[var(--ink)]">
                {t("portLabel")}
              </label>
              <input
                id="egress-port"
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm tabular-nums text-[var(--ink)]"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <span className="block text-xs font-semibold text-[var(--ink)]">{t("expiresAt")}</span>
            <RadixSelect
              value={ttlWindow}
              onValueChange={(v) => setTtlWindow(v as "1h" | "24h" | "7d")}
              placeholder="24h"
              ariaLabel={t("expiresAt")}
              className="w-full"
              options={[
                { value: "1h", label: locale === "fr" ? "Temporaire · 1 heure" : "Temporary · 1 hour" },
                { value: "24h", label: locale === "fr" ? "Temporaire · 24 heures" : "Temporary · 24 hours" },
                { value: "7d", label: locale === "fr" ? "Temporaire · 7 jours" : "Temporary · 7 days" },
              ]}
            />
          </div>

          <p className="text-[11px] text-[var(--ink-muted)]">
            {locale === "fr"
              ? "Transport E1 : tunnel TLS/TCP CONNECT opaque vérifié hors du worker, révocable à tout moment."
              : "E1 transport: opaque TLS/TCP CONNECT mediated outside the worker, revocable at any time."}
          </p>
        </div>
      </NativeDialog>
    </div>
  );
}
