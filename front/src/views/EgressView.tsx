import { useCallback, useEffect, useRef, useState } from "react";
import { Globe, GlobeLock, Plus, ShieldOff, Trash2 } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { EgressPolicyItem } from "../guard-telemetry-model.ts";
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

export function EgressView({
  api,
  refreshSignal,
}: {
  api: HumanApiClient;
  refreshSignal: number;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const [items, setItems] = useState<EgressPolicyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [endpointPending, setEndpointPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<EgressPolicyItem | null>(null);
  const [mutating, setMutating] = useState(false);

  // Add/Replace Rule Dialog
  const [addOpen, setAddOpen] = useState(false);
  const [sessionId, setSessionId] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("443");
  const [protocol, setProtocol] = useState<"https" | "http" | "tcp">("https");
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
      if (err instanceof HumanApiError && (err.status === 404 || err.status === 503)) {
        setEndpointPending(true);
        setItems([]);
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

  const canManageAny = items.some((i) => i.can_manage);

  const handleRevoke = async () => {
    if (!revokeTarget || mutating) return;
    setMutating(true);
    try {
      await api.mutateEgressPolicy("revoke", {
        version: 1,
        operation_id: crypto.randomUUID(),
        session_id: revokeTarget.session_id,
        expected_revision: revokeTarget.revision,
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
    const cleanHost = host.trim();
    const cleanPort = Number(port);
    if (!sessionId.trim() || !cleanHost || !Number.isInteger(cleanPort) || cleanPort < 1 || cleanPort > 65535) {
      toast.error(locale === "fr" ? "Vérifiez la session, le domaine et le port." : "Check session, host, and port.");
      return;
    }
    setMutating(true);
    try {
      await api.mutateEgressPolicy("replace", {
        version: 1,
        operation_id: crypto.randomUUID(),
        session_id: sessionId.trim(),
        destinations: [{ host: cleanHost, port: cleanPort, protocol }],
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

        {!endpointPending && (canManageAny || items.length === 0) ? (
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
        <div role="alert" className="rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]">
          {error}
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

                {policy.can_manage && policy.status === "active" ? (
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
            <span className="block text-xs font-semibold text-[var(--ink)]">{t("protocolLabel")}</span>
            <RadixSelect
              value={protocol}
              onValueChange={(v) => setProtocol(v as "https" | "http" | "tcp")}
              placeholder="HTTPS"
              ariaLabel={t("protocolLabel")}
              className="w-full"
              options={[
                { value: "https", label: "HTTPS (TLS)" },
                { value: "http", label: "HTTP" },
                { value: "tcp", label: "TCP" },
              ]}
            />
          </div>
        </div>
      </NativeDialog>
    </div>
  );
}
