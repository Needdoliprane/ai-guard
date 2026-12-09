import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Box, Cpu, Layers, Search, Server } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanSuperseded } from "../human-api.ts";
import type { HumanBroker, HumanContext, HumanResource, HumanWorker, Principal } from "../human-model.ts";
import { can } from "../access-model.ts";
import {
  formatGibibytes,
  humanBrokerLabel,
  humanBrokerState,
  humanPrincipalName,
  humanResourceKind,
  humanResourceLabel,
  humanRuntimeLabel,
  humanWorkerLabel,
  humanWorkerNetwork,
  humanWorkerState,
} from "../human-display.ts";
import { principalKey } from "../supervision-model.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { NativeDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { Tabs } from "../ui/RadixPrimitives.tsx";
import { TechDetailsInline } from "../ui/TechDetailsDrawer.tsx";

function workerTone(state: HumanWorker["state"]): BadgeTone {
  if (state === "running") return "emerald";
  if (state === "in_doubt") return "amber";
  if (state === "cancelled") return "rose";
  if (state === "terminal") return "neutral";
  return "indigo";
}

function brokerTone(state: HumanBroker["state"]): BadgeTone {
  if (state === "current") return "emerald";
  if (state === "revoked" || state === "expired") return "rose";
  if (state === "stale" || state === "clock_uncertain") return "amber";
  return "neutral";
}

type DetailItem =
  | { kind: "worker"; item: HumanWorker; index: number }
  | { kind: "broker"; item: HumanBroker; index: number }
  | { kind: "resource"; item: HumanResource; index: number };

export function SupervisionView({
  api,
  context,
  principal,
  refreshSignal,
}: {
  api: HumanApiClient;
  context: HumanContext;
  principal: Principal;
  refreshSignal: number;
}) {
  const { t, locale } = useI18n();
  const canWorkers = can(context, "workers_read");
  const canBrokers = can(context, "brokers_read");
  const canResources = can(context, "resources_read");

  const defaultTab = canWorkers ? "workers" : canBrokers ? "brokers" : "resources";
  const [tab, setTab] = useState<string>(defaultTab);
  const [search, setSearch] = useState("");
  const [workers, setWorkers] = useState<HumanWorker[]>([]);
  const [brokers, setBrokers] = useState<HumanBroker[]>([]);
  const [resources, setResources] = useState<HumanResource[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<DetailItem | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setTab(defaultTab);
  }, [defaultTab]);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    const [wRes, bRes, rRes] = await Promise.allSettled([
      canWorkers ? api.workers(null, controller.signal, 100) : Promise.resolve(null),
      canBrokers ? api.brokers(null, controller.signal, 100) : Promise.resolve(null),
      canResources ? api.resources(null, controller.signal, 100) : Promise.resolve(null),
    ]);
    if (controller.signal.aborted) return;
    let firstErr: string | null = null;
    if (wRes.status === "fulfilled" && wRes.value) setWorkers(wRes.value.items);
    else if (wRes.status === "rejected" && !(wRes.reason instanceof HumanSuperseded)) {
      setWorkers([]);
      setDetail(null);
      firstErr ??= wRes.reason instanceof Error ? wRes.reason.message : t("unavailable");
    }
    if (bRes.status === "fulfilled" && bRes.value) setBrokers(bRes.value.items);
    else if (bRes.status === "rejected" && !(bRes.reason instanceof HumanSuperseded)) {
      setBrokers([]);
      setDetail(null);
      firstErr ??= bRes.reason instanceof Error ? bRes.reason.message : t("unavailable");
    }
    if (rRes.status === "fulfilled" && rRes.value) setResources(rRes.value.items);
    else if (rRes.status === "rejected" && !(rRes.reason instanceof HumanSuperseded)) {
      setResources([]);
      setDetail(null);
      firstErr ??= rRes.reason instanceof Error ? rRes.reason.message : t("unavailable");
    }
    setError(firstErr);
    setLoading(false);
  }, [api, canBrokers, canResources, canWorkers, t]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load, refreshSignal]);

  const term = search.trim().toLowerCase();

  const filteredWorkers = useMemo(
    () =>
      workers
        .map((item, index) => ({
          item,
          index,
          label: humanWorkerLabel(item, index, locale),
          stateLabel: humanWorkerState(item.state, locale),
        }))
        .filter(
          ({ item, label, stateLabel }) =>
            !term || `${label} ${item.state} ${stateLabel} ${item.runtime_kind}`.toLowerCase().includes(term),
        ),
    [locale, term, workers],
  );

  const filteredBrokers = useMemo(
    () =>
      brokers
        .map((item, index) => ({
          item,
          index,
          label: humanBrokerLabel(item, index, locale),
          stateLabel: humanBrokerState(item.state, locale),
        }))
        .filter(
          ({ item, label, stateLabel }) =>
            !term || `${label} ${item.state} ${stateLabel}`.toLowerCase().includes(term),
        ),
    [brokers, locale, term],
  );

  const filteredResources = useMemo(
    () =>
      resources
        .map((item, index) => ({
          item,
          index,
          label: humanResourceLabel(item, index, locale),
          kindLabel: humanResourceKind(item.resource.kind, locale),
          ownerName: humanPrincipalName(item.owner, {
            displayName: item.owner_display_name,
            isSelf: principalKey(item.owner) === principalKey(principal),
            locale,
          }),
        }))
        .filter(
          ({ item, label, kindLabel, ownerName }) =>
            !term || `${label} ${item.resource.kind} ${kindLabel} ${ownerName}`.toLowerCase().includes(term),
        ),
    [locale, principal, resources, term],
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">
            {t("supervisionTitle")}
          </h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("supervisionSub")}</p>
        </div>

        <div className="relative w-full sm:w-64">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--ink-muted)]"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("filterPlaceholder")}
            aria-label={t("filterPlaceholder")}
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
        </div>
      </div>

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

      <Tabs.Root value={tab} onValueChange={setTab} className="space-y-4">
        <Tabs.List className="inline-flex flex-wrap gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1 shadow-[var(--shadow-xs)]">
          {canWorkers ? (
            <Tabs.Trigger
              value="workers"
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--ink-secondary)] cursor-pointer data-[state=active]:bg-[var(--primary)] data-[state=active]:text-[var(--primary-ink)]"
            >
              <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("workers")}</span>
              <span className="opacity-70 tabular-nums">{workers.length}</span>
            </Tabs.Trigger>
          ) : null}
          {canBrokers ? (
            <Tabs.Trigger
              value="brokers"
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--ink-secondary)] cursor-pointer data-[state=active]:bg-[var(--primary)] data-[state=active]:text-[var(--primary-ink)]"
            >
              <Server className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("brokers")}</span>
              <span className="opacity-70 tabular-nums">{brokers.length}</span>
            </Tabs.Trigger>
          ) : null}
          {canResources ? (
            <Tabs.Trigger
              value="resources"
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--ink-secondary)] cursor-pointer data-[state=active]:bg-[var(--primary)] data-[state=active]:text-[var(--primary-ink)]"
            >
              <Layers className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("resources")}</span>
              <span className="opacity-70 tabular-nums">{resources.length}</span>
            </Tabs.Trigger>
          ) : null}
        </Tabs.List>

        {loading ? <TableSkeleton rows={4} /> : null}

        {/* Workers Tab */}
        {!loading && canWorkers ? (
          <Tabs.Content value="workers">
            {filteredWorkers.length === 0 ? (
              <EmptyState icon={<Cpu className="h-6 w-6" />} title={t("noWorkersTitle")} description={t("noWorkersDesc")} />
            ) : (
              <Card className="overflow-hidden">
                <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("workers")}>
                  <table className="ag-table ag-table-stack">
                    <thead>
                      <tr>
                        <th>Worker</th>
                        <th>{t("status")}</th>
                        <th>Runtime</th>
                        <th>CPU / RAM</th>
                        <th>{t("date")}</th>
                        <th className="text-right">{t("actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredWorkers.map(({ item, index, label, stateLabel }) => (
                        <tr key={item.worker_id}>
                          <td data-label="Worker" className="font-medium text-[var(--ink)]">
                            {label}
                          </td>
                          <td data-label={t("status")}>
                            <Badge tone={workerTone(item.state)} dot>
                              {stateLabel}
                            </Badge>
                          </td>
                          <td data-label="Runtime">{humanRuntimeLabel(item.runtime_kind)}</td>
                          <td data-label="CPU / RAM" className="tabular-nums text-xs text-[var(--ink-secondary)]">
                            {item.cpu_millis.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")} mCPU · {formatGibibytes(item.memory_bytes, locale)}
                          </td>
                          <td data-label={t("date")}>
                            <RelativeTime iso={item.last_observation?.observed_at ?? item.observed_started_at} className="text-xs text-[var(--ink-muted)]" />
                          </td>
                          <td data-label={t("actions")} className="text-right">
                            <Button variant="ghost" size="sm" onClick={() => setDetail({ kind: "worker", item, index })}>
                              {t("inspect")}
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            )}
          </Tabs.Content>
        ) : null}

        {/* Brokers Tab */}
        {!loading && canBrokers ? (
          <Tabs.Content value="brokers">
            {filteredBrokers.length === 0 ? (
              <EmptyState icon={<Server className="h-6 w-6" />} title={t("noBrokersTitle")} description={t("noBrokersDesc")} />
            ) : (
              <Card className="overflow-hidden">
                <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("brokers")}>
                  <table className="ag-table ag-table-stack">
                    <thead>
                      <tr>
                        <th>Broker</th>
                        <th>{t("status")}</th>
                        <th>Runtimes</th>
                        <th>Heartbeat</th>
                        <th>{t("expiresAt")}</th>
                        <th className="text-right">{t("actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredBrokers.map(({ item, index, label, stateLabel }) => (
                        <tr key={item.broker_id}>
                          <td data-label="Broker" className="font-medium text-[var(--ink)]">
                            {label}
                          </td>
                          <td data-label={t("status")}>
                            <Badge tone={brokerTone(item.state)} dot>
                              {stateLabel}
                            </Badge>
                          </td>
                          <td data-label="Runtimes">
                            <div className="flex flex-wrap gap-1">
                              {item.authorities.map((a, i) => (
                                <Badge key={i} tone="neutral">
                                  {humanRuntimeLabel(a.runtime_kind)}
                                </Badge>
                              ))}
                            </div>
                          </td>
                          <td data-label="Heartbeat">
                            <RelativeTime iso={item.last_heartbeat?.received_at} className="text-xs text-[var(--ink-muted)]" />
                          </td>
                          <td data-label={t("expiresAt")}>
                            <RelativeTime iso={item.not_after} className="text-xs text-[var(--ink-muted)]" />
                          </td>
                          <td data-label={t("actions")} className="text-right">
                            <Button variant="ghost" size="sm" onClick={() => setDetail({ kind: "broker", item, index })}>
                              {t("inspect")}
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            )}
          </Tabs.Content>
        ) : null}

        {/* Resources Tab */}
        {!loading && canResources ? (
          <Tabs.Content value="resources">
            {filteredResources.length === 0 ? (
              <EmptyState icon={<Box className="h-6 w-6" />} title={t("noResourcesTitle")} description={t("noResourcesDesc")} />
            ) : (
              <Card className="overflow-hidden">
                <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("resources")}>
                  <table className="ag-table ag-table-stack">
                    <thead>
                      <tr>
                        <th>{t("resourceColumn")}</th>
                        <th>Type</th>
                        <th>{t("ownerColumn")}</th>
                        <th>{t("permissionsColumn")}</th>
                        <th className="text-right">{t("actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredResources.map(({ item, index, label, kindLabel, ownerName }) => (
                        <tr key={`${item.resource.kind}:${item.resource.resource_id}`}>
                          <td data-label={t("resourceColumn")} className="font-medium text-[var(--ink)]">
                            {label}
                          </td>
                          <td data-label="Type">
                            <Badge tone="neutral">{kindLabel}</Badge>
                          </td>
                          <td data-label={t("ownerColumn")}>{ownerName}</td>
                          <td data-label={t("permissionsColumn")}>
                            <div className="flex flex-wrap gap-1">
                              {item.permissions.metadata ? <Badge tone="emerald">{t("permMetadata")}</Badge> : null}
                              {item.permissions.content ? <Badge tone="indigo">{t("permContent")}</Badge> : null}
                              {item.permissions.export ? <Badge tone="neutral">{t("permExport")}</Badge> : null}
                            </div>
                          </td>
                          <td data-label={t("actions")} className="text-right">
                            <Button variant="ghost" size="sm" onClick={() => setDetail({ kind: "resource", item, index })}>
                              {t("inspect")}
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            )}
          </Tabs.Content>
        ) : null}
      </Tabs.Root>

      {/* Slide-over Detail Drawer with collapsed Technical Details */}
      <NativeDialog
        open={detail !== null}
        onClose={() => setDetail(null)}
        variant="drawer"
        title={
          detail?.kind === "worker"
            ? humanWorkerLabel(detail.item, detail.index, locale)
            : detail?.kind === "broker"
              ? humanBrokerLabel(detail.item, detail.index, locale)
              : detail?.kind === "resource"
                ? humanResourceLabel(detail.item, detail.index, locale)
                : ""
        }
      >
        {detail?.kind === "worker" ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">{t("status")}</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">{humanWorkerState(detail.item.state, locale)}</p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">Runtime</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">{humanRuntimeLabel(detail.item.runtime_kind)}</p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">CPU / RAM</p>
                <p className="mt-1 font-semibold text-[var(--ink)] tabular-nums">
                  {detail.item.cpu_millis.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")} mCPU · {formatGibibytes(detail.item.memory_bytes, locale)}
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">{t("networkLabel")}</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">{humanWorkerNetwork(detail.item.network, locale)}</p>
              </div>
            </div>
            <TechDetailsInline
              entries={[
                { label: "Worker ID", value: detail.item.worker_id },
                { label: "Session ID", value: detail.item.session_id },
                { label: "Request ID", value: detail.item.request_id },
                { label: "Attempt ID", value: detail.item.attempt_id },
                { label: "Revision", value: detail.item.revision },
              ]}
            />
          </div>
        ) : null}

        {detail?.kind === "broker" ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">{t("status")}</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">{humanBrokerState(detail.item.state, locale)}</p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">{t("expiresAt")}</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">
                  <RelativeTime iso={detail.item.not_after} />
                </p>
              </div>
            </div>
            <TechDetailsInline
              entries={[
                { label: "Broker ID", value: detail.item.broker_id },
                { label: "Incarnation ID", value: detail.item.incarnation_id },
                { label: "Grant Revision", value: detail.item.grant_revision },
                { label: "Heartbeat Revision", value: detail.item.heartbeat_revision },
              ]}
            />
          </div>
        ) : null}

        {detail?.kind === "resource" ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">Type</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">{humanResourceKind(detail.item.resource.kind, locale)}</p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">{t("revisionLabel")}</p>
                <p className="mt-1 font-semibold text-[var(--ink)] tabular-nums">{detail.item.revision}</p>
              </div>
            </div>
            <TechDetailsInline
              entries={[
                { label: "Resource ID", value: detail.item.resource.resource_id },
                {
                  label: "Owner Principal",
                  value:
                    detail.item.owner.kind === "human_oidc"
                      ? `${detail.item.owner.issuer} :: ${detail.item.owner.subject}`
                      : `${detail.item.owner.installation_id} :: ${detail.item.owner.account_id}`,
                },
              ]}
            />
          </div>
        ) : null}
      </NativeDialog>
    </div>
  );
}
