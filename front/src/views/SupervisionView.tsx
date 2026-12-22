import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, Box, Cpu, Layers, Search, Server, ShieldCheck } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { MAX_RESOURCE_PAGES, MAX_WORKER_PAGES, SUPERVISION_PAGE } from "../supervision-store.ts";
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
  humanAttentionKind,
  humanWorkerLabel,
  humanWorkerNetwork,
  humanWorkerState,
} from "../human-display.ts";
import { heartbeatOfPreviousIncarnation, principalKey, searchTerms } from "../supervision-model.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { Tabs } from "../ui/RadixPrimitives.tsx";
import { InspectionDrawer } from "../ui/InspectionDrawer.tsx";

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

type Page<T> = { items: T[]; next_cursor: string | null };
type RegistryWindow<T> = Page<T> & { pages: number };

async function readWindow<T>(
  read: (cursor: string | null) => Promise<Page<T>>,
  key: (row: T) => string, pages: number, previous?: RegistryWindow<T> | null,
): Promise<RegistryWindow<T>> {
  const rows = new Map((previous?.items ?? []).map(row => [key(row), row]));
  let cursor = previous?.next_cursor ?? null;
  let loaded = previous?.pages ?? 0;
  do {
    const page = await read(cursor);
    for (const row of page.items) rows.set(key(row), row);
    loaded++;
    cursor = page.next_cursor;
  } while (cursor && loaded < pages);
  return { items: [...rows.values()], next_cursor: cursor, pages: loaded };
}

type DetailItem =
  | { kind: "worker"; item: HumanWorker; index: number }
  | { kind: "broker"; item: HumanBroker; index: number }
  | { kind: "resource"; item: HumanResource; index: number };

export type AttentionTarget = { kind: "worker" | "broker"; id: string };

export function SupervisionView({
  initialTarget,
  api,
  context,
  principal,
  refreshSignal,
  initialSearch = "",
  onSearchChange,
  onNavigate,
}: {
  api: HumanApiClient;
  context: HumanContext;
  principal: Principal;
  refreshSignal: number;
  initialSearch?: string;
  onSearchChange?: (term: string) => void;
  initialTarget?: AttentionTarget;
  onNavigate?: (view: string) => void;
}) {
  const { t, locale } = useI18n();
  const canWorkers = can(context, "workers_read");
  const canBrokers = can(context, "brokers_read");
  const canResources = can(context, "resources_read");

  const previousHeartbeat = locale === "fr"
    ? "Heartbeat d’une ancienne incarnation"
    : "Heartbeat from a previous incarnation";
  const defaultTab = canWorkers ? "workers" : canBrokers ? "brokers" : "resources";
  const [tab, setTab] = useState<string>(defaultTab);
  const [search, setSearch] = useState(initialSearch);
  const [pages, setPages] = useState<{
    workers: RegistryWindow<HumanWorker> | null; resources: RegistryWindow<HumanResource> | null;
  }>({ workers: null, resources: null });
  const [brokers, setBrokers] = useState<HumanBroker[] | null>(null);
  const workers = pages.workers?.items ?? null;
  const resources = pages.resources?.items ?? null;
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<DetailItem | null>(null);
  const [pendingTarget, setPendingTarget] = useState(initialTarget);
  const [targetMissing, setTargetMissing] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const windowRef = useRef(pages);
  const pending = useRef(false);
  const [moreStatus, setMoreStatus] = useState<string | true | null>(null);
  const readWorkers = useCallback((signal: AbortSignal, append = false) => readWindow(
    cursor => api.workers(cursor, signal, SUPERVISION_PAGE), row => row.worker_id,
    windowRef.current.workers?.pages ?? 1, append ? windowRef.current.workers : null,
  ), [api]);
  const readResources = useCallback((signal: AbortSignal, append = false) => readWindow(
    cursor => api.resources(cursor, signal, SUPERVISION_PAGE), row => JSON.stringify([row.resource.kind, row.resource.resource_id]),
    windowRef.current.resources?.pages ?? 1, append ? windowRef.current.resources : null,
  ), [api]);

  useEffect(() => {
    setTab(defaultTab);
  }, [defaultTab]);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    pending.current = false;
    setMoreStatus(null);
    const [wRes, bRes, rRes] = await Promise.allSettled([
      canWorkers ? readWorkers(controller.signal) : Promise.resolve(null),
      canBrokers ? api.brokers(null, controller.signal, 100) : Promise.resolve(null),
      canResources ? readResources(controller.signal) : Promise.resolve(null),
    ]);
    if (controller.signal.aborted) return;
    let firstErr: string | null = null;
    windowRef.current = { workers: wRes.status === "fulfilled" ? wRes.value : null,
      resources: rRes.status === "fulfilled" ? rRes.value : null };
    setPages(windowRef.current);
    if (wRes.status === "rejected" && !(wRes.reason instanceof HumanSuperseded)) {
      setDetail(null);
      firstErr ??= (wRes.reason instanceof Error && wRes.reason.message.trim()) || t("unavailable");
    }
    if (bRes.status === "fulfilled" && bRes.value) setBrokers(bRes.value.items);
    else if (bRes.status === "rejected" && !(bRes.reason instanceof HumanSuperseded)) {
      setBrokers(null);
      setDetail(null);
      firstErr ??= (bRes.reason instanceof Error && bRes.reason.message.trim()) || t("unavailable");
    }
    if (rRes.status === "rejected" && !(rRes.reason instanceof HumanSuperseded)) {
      setDetail(null);
      firstErr ??= (rRes.reason instanceof Error && rRes.reason.message.trim()) || t("unavailable");
    }
    // The drawer describes one row of the latest page, even if a refresh moved it.
    setDetail((current): DetailItem | null => {
      if (!current) return null;
      if (current.kind === "worker" && wRes.status === "fulfilled" && wRes.value) {
        const rows = wRes.value.items;
        const index = rows.findIndex((item) => item.worker_id === current.item.worker_id);
        return index < 0 ? null : { kind: "worker", item: rows[index]!, index };
      }
      if (current.kind === "broker" && bRes.status === "fulfilled" && bRes.value) {
        const rows = bRes.value.items;
        const index = rows.findIndex((item) => item.broker_id === current.item.broker_id);
        return index < 0 ? null : { kind: "broker", item: rows[index]!, index };
      }
      if (current.kind === "resource" && rRes.status === "fulfilled" && rRes.value) {
        const rows = rRes.value.items;
        const { kind, resource_id } = current.item.resource;
        const index = rows.findIndex((item) =>
          item.resource.kind === kind && item.resource.resource_id === resource_id,
        );
        return index < 0 ? null : { kind: "resource", item: rows[index]!, index };
      }
      return null;
    });
    setError(firstErr);
    setLoading(false);
  }, [api, canBrokers, canResources, canWorkers, readWorkers, readResources, t]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load, refreshSignal]);

  useEffect(() => {
    if (!pendingTarget || loading || error) return;
    if (detail) {
      setPendingTarget(undefined);
      setTargetMissing(false);
      return;
    }
    if (pendingTarget.kind === "worker") {
      const list = workers ?? [];
      const index = list.findIndex((row) => row.worker_id === pendingTarget.id);
      const item = list[index];
      if (item) {
        setTab("workers");
        setDetail({ kind: "worker", item, index });
      } else {
        setTargetMissing(true);
        return;
      }
    } else {
      const list = brokers ?? [];
      const index = list.findIndex((row) => row.broker_id === pendingTarget.id);
      const item = list[index];
      if (item) {
        setTab("brokers");
        setDetail({ kind: "broker", item, index });
      } else {
        setTargetMissing(true);
        return;
      }
    }
    setTargetMissing(false);
    setPendingTarget(undefined);
  }, [pendingTarget, loading, error, detail, workers, brokers]);

  function continuation(source: "workers" | "resources", cap: number) {
    const window = pages[source];
    if (!window?.next_cursor) return null;
    if (window.pages >= cap) return <p>{locale === "fr" ? "Limite d’affichage atteinte." : "Display limit reached."}</p>;
    const more = async () => {
      const signal = abortRef.current?.signal;
      if (!signal || signal.aborted || pending.current || window !== windowRef.current[source]) return;
      pending.current = true;
      setMoreStatus(true);
      try {
        const next = source === "workers"
          ? { workers: await readWorkers(signal, true) }
          : { resources: await readResources(signal, true) };
        if (signal.aborted) return;
        windowRef.current = { ...windowRef.current, ...next };
        setPages(windowRef.current);
        // The merge keeps existing positions, but replaces repeated rows with their latest values.
        setDetail(current => {
          if (current?.kind === "worker" && next.workers)
            return { ...current, item: next.workers.items[current.index]! };
          if (current?.kind === "resource" && next.resources)
            return { ...current, item: next.resources.items[current.index]! };
          return current;
        });
        setMoreStatus(null);
      } catch (reason) {
        if (!signal.aborted) setMoreStatus(reason instanceof HumanSuperseded ? null :
          (reason instanceof Error && reason.message.trim()) || t("unavailable"));
      } finally {
        if (!signal.aborted) pending.current = false;
      }
    };
    const label = locale === "fr" ? "Charger plus" : "Load more";
    return <Button data-testid={`supervision-more-${source}`} aria-disabled={moreStatus === true} onClick={more}>{label}</Button>;
  }

  const term = search.trim().toLowerCase();
  const terms = useMemo(() => searchTerms(term), [term]);
  const matches = useCallback((fields: string) => {
    const haystack = fields.toLowerCase();
    return terms.every((part) => haystack.includes(part));
  }, [terms]);

  const filteredWorkers = useMemo(
    () =>
      (workers ?? [])
        .map((item, index) => ({
          item,
          index,
          label: humanWorkerLabel(item, index, locale),
          stateLabel: humanWorkerState(item.state, locale),
        }))
        .filter(
          ({ item, label, stateLabel }) =>
            matches(`${label} ${item.state} ${stateLabel} ${item.runtime_kind}`),
        ),
    [locale, matches, workers],
  );

  const filteredBrokers = useMemo(
    () =>
      (brokers ?? [])
        .map((item, index) => ({
          item,
          index,
          label: humanBrokerLabel(item, index, locale),
          stateLabel: humanBrokerState(item.state, locale),
        }))
        .filter(
          ({ item, label, stateLabel }) =>
            matches(`${label} ${item.state} ${stateLabel} ${item.authorities.map((a) => a.runtime_kind).join(" ")}`),
        ),
    [brokers, locale, matches],
  );

  const filteredResources = useMemo(
    () =>
      (resources ?? [])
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
            matches(`${label} ${item.resource.kind} ${kindLabel} ${ownerName}`),
        ),
    [locale, principal, resources, matches],
  );

  const count = (shown: number, loaded: number | undefined) => {
    if (loaded === undefined) return "—";
    if (!term) return loaded;
    return locale === "fr" ? `${shown} sur ${loaded} chargés` : `${shown} of ${loaded} loaded`;
  };
  const noMatch = locale === "fr"
    ? "Aucune correspondance parmi les lignes chargées."
    : "No match among the loaded rows.";

  return (
    <div className="space-y-6" data-testid="supervision-view">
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
            onChange={(e) => {
              setSearch(e.target.value);
              onSearchChange?.(e.target.value);
            }}
            data-testid="supervision-search-input"
            placeholder={t("filterPlaceholder")}
            aria-label={t("filterPlaceholder")}
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
        </div>
      </div>

      {targetMissing ? (
        <p role="status">
          {locale === "fr"
            ? "L’élément choisi est hors de la liste chargée."
            : "The selected item is not in the loaded list."}
        </p>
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

      {typeof moreStatus === "string" && <p role="alert">{moreStatus}</p>}
      <Tabs.Root value={tab} onValueChange={setTab} className="space-y-4">
        <Tabs.List className="inline-flex flex-wrap gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1 shadow-[var(--shadow-xs)]">
          {canWorkers ? (
            <Tabs.Trigger
              value="workers"
              data-testid="supervision-tab-workers"
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--ink-secondary)] cursor-pointer data-[state=active]:bg-[var(--primary)] data-[state=active]:text-[var(--primary-ink)]"
            >
              <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("workers")}</span>
              <span className="opacity-70 tabular-nums">{count(filteredWorkers.length, workers?.length)}</span>
            </Tabs.Trigger>
          ) : null}
          {canBrokers ? (
            <Tabs.Trigger
              value="brokers"
              data-testid="supervision-tab-brokers"
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--ink-secondary)] cursor-pointer data-[state=active]:bg-[var(--primary)] data-[state=active]:text-[var(--primary-ink)]"
            >
              <Server className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("brokers")}</span>
              <span className="opacity-70 tabular-nums">{count(filteredBrokers.length, brokers?.length)}</span>
            </Tabs.Trigger>
          ) : null}
          {canResources ? (
            <Tabs.Trigger
              value="resources"
              data-testid="supervision-tab-resources"
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--ink-secondary)] cursor-pointer data-[state=active]:bg-[var(--primary)] data-[state=active]:text-[var(--primary-ink)]"
            >
              <Layers className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("resources")}</span>
              <span className="opacity-70 tabular-nums">{count(filteredResources.length, resources?.length)}</span>
            </Tabs.Trigger>
          ) : null}
        </Tabs.List>

        {loading ? <TableSkeleton rows={4} /> : null}

        {/* Workers Tab */}
        {!loading && canWorkers ? (
          <Tabs.Content value="workers">
            {workers === null ? (
              <p>{t("unavailable")}</p>
            ) : term && filteredWorkers.length === 0 ? (
              <p>{noMatch}</p>
            ) : filteredWorkers.length === 0 && pages.workers?.next_cursor ? null : filteredWorkers.length === 0 ? (
              <div className="space-y-4">
                <EmptyState
                  icon={<Cpu className="h-6 w-6" />}
                  title={t("noWorkersTitle")}
                  description={t("noWorkersDesc")}
                  action={
                    !term && onNavigate ? (
                      <Button
                        variant="primary"
                        size="sm"
                        data-testid="supervision-goto-sessions"
                        onClick={() => onNavigate("sessions")}
                      >
                        <span>{locale === "fr" ? "Ouvrir Sessions & Workers" : "Open Sessions & Workers"}</span>
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    ) : undefined
                  }
                />
                {!term ? (
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-3" data-testid="supervision-posture-guide">
                    {[
                      {
                        title: locale === "fr" ? "1. Isolation par conteneur" : "1. Container isolation",
                        desc:
                          locale === "fr"
                            ? "Chaque worker démarre sans privilège, sans secret hôte et sur un espace de travail dédié."
                            : "Each worker starts unprivileged, without host secrets, on an isolated workspace.",
                      },
                      {
                        title: locale === "fr" ? "2. Quotas CPU / RAM / PID" : "2. CPU / RAM / PID quotas",
                        desc:
                          locale === "fr"
                            ? "Les plafonds d’exécution sont appliqués au démarrage et mesurés en continu dans cette vue."
                            : "Execution ceilings are enforced at launch and continuously measured in this view.",
                      },
                      {
                        title: locale === "fr" ? "3. Arrêt d’urgence garanti" : "3. Guaranteed emergency stop",
                        desc:
                          locale === "fr"
                            ? "Une révocation opérateur stoppe immédiatement le worker et inscrit la clôture au journal."
                            : "An operator revocation immediately stops the worker and records closure in the audit log.",
                      },
                    ].map((card) => (
                      <Card key={card.title} className="p-4 space-y-1.5">
                        <div className="flex items-center gap-2 text-xs font-semibold text-[var(--ink)]">
                          <ShieldCheck className="h-3.5 w-3.5 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
                          <span>{card.title}</span>
                        </div>
                        <p className="text-xs leading-relaxed text-[var(--ink-muted)]">{card.desc}</p>
                      </Card>
                    ))}
                  </div>
                ) : null}
              </div>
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
                            {item.allocation_inconsistent && (
                              <Badge tone="amber">{humanAttentionKind("worker_allocation_inconsistent", locale)}</Badge>
                            )}
                            {item.last_observation?.oom_killed === true && (
                              <Badge tone="rose">{humanAttentionKind("worker_oom_killed", locale)}</Badge>
                            )}
                          </td>
                          <td data-label="Runtime">{humanRuntimeLabel(item.runtime_kind)}</td>
                          <td data-label="CPU / RAM" className="tabular-nums text-xs text-[var(--ink-secondary)]">
                            {item.cpu_millis.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")} mCPU · {formatGibibytes(item.memory_bytes, locale)}
                          </td>
                          <td data-label={t("date")}>
                            <RelativeTime iso={item.last_observation?.observed_at ?? null} className="text-xs text-[var(--ink-muted)]" />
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
            {continuation("workers", MAX_WORKER_PAGES)}
          </Tabs.Content>
        ) : null}

        {/* Brokers Tab */}
        {!loading && canBrokers ? (
          <Tabs.Content value="brokers">
            {brokers === null ? (
              <p>{t("unavailable")}</p>
            ) : term && filteredBrokers.length === 0 ? (
              <p>{noMatch}</p>
            ) : filteredBrokers.length === 0 ? (
              <EmptyState
                icon={<Server className="h-6 w-6" />}
                title={t("noBrokersTitle")}
                description={t("noBrokersDesc")}
                action={
                  !term && onNavigate ? (
                    <Button variant="secondary" size="sm" onClick={() => onNavigate("configuration")}>
                      <span>{locale === "fr" ? "Voir la configuration" : "View configuration"}</span>
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>
                  ) : undefined
                }
              />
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
                            {heartbeatOfPreviousIncarnation(item) ? <span>{previousHeartbeat} · </span> : null}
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
            {resources === null ? (
              <p>{t("unavailable")}</p>
            ) : term && filteredResources.length === 0 ? (
              <p>{noMatch}</p>
            ) : filteredResources.length === 0 && pages.resources?.next_cursor ? null : filteredResources.length === 0 ? (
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
            {continuation("resources", MAX_RESOURCE_PAGES)}
          </Tabs.Content>
        ) : null}
      </Tabs.Root>

      {/* Structured Inspection Drawer (Zero raw UUID / JSON on facade) */}
      <InspectionDrawer
        open={detail !== null}
        onClose={() => setDetail(null)}
        dataTestId="supervision-inspection-drawer"
        title={
          detail?.kind === "worker"
            ? humanWorkerLabel(detail.item, detail.index, locale)
            : detail?.kind === "broker"
              ? humanBrokerLabel(detail.item, detail.index, locale)
              : detail?.kind === "resource"
                ? humanResourceLabel(detail.item, detail.index, locale)
                : ""
        }
        summary={
          detail?.kind === "worker"
            ? {
                who: humanRuntimeLabel(detail.item.runtime_kind),
                what: `${detail.item.cpu_millis.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")} mCPU · ${formatGibibytes(detail.item.memory_bytes, locale)}`,
                decisionLabel: humanWorkerState(detail.item.state, locale),
                decisionTone: workerTone(detail.item.state),
                reason: `${t("networkLabel")}: ${humanWorkerNetwork(detail.item.network, locale)}`,
                timestampIso: detail.item.last_observation?.observed_at ?? null,
                primaryRefId: detail.item.worker_id,
              }
            : detail?.kind === "broker"
              ? {
                  who: humanBrokerLabel(detail.item, detail.index, locale),
                  what: detail.item.authorities.map((a) => humanRuntimeLabel(a.runtime_kind)).join(", ") || "Broker",
                  decisionLabel: humanBrokerState(detail.item.state, locale),
                  decisionTone: brokerTone(detail.item.state),
                  reason: [
                    heartbeatOfPreviousIncarnation(detail.item) ? previousHeartbeat : null,
                    `${t("expiresAt")}: ${detail.item.not_after}`,
                  ].filter(Boolean).join(" · "),
                  timestampIso: detail.item.last_heartbeat?.received_at ?? null,
                  primaryRefId: detail.item.broker_id,
                }
              : detail?.kind === "resource"
                ? {
                    who: humanPrincipalName(detail.item.owner, {
                      displayName: detail.item.owner_display_name,
                      isSelf: principalKey(detail.item.owner) === principalKey(principal),
                      locale,
                    }),
                    what: humanResourceKind(detail.item.resource.kind, locale),
                    decisionLabel: `${t("revisionLabel")} ${detail.item.revision}`,
                    decisionTone: "neutral",
                    reason: [
                      detail.item.permissions.metadata ? t("permMetadata") : "",
                      detail.item.permissions.content ? t("permContent") : "",
                      detail.item.permissions.export ? t("permExport") : "",
                    ]
                      .filter(Boolean)
                      .join(" · "),
                    primaryRefId: detail.item.resource.resource_id,
                  }
                : { who: "", what: "", decisionLabel: "", decisionTone: "neutral", reason: "" }
        }
        techEntries={
          detail?.kind === "worker"
            ? [
                { label: "Worker ID", value: detail.item.worker_id },
                { label: "Session ID", value: detail.item.session_id },
                { label: "Request ID", value: detail.item.request_id },
                { label: "Attempt ID", value: detail.item.attempt_id },
                { label: "Revision", value: detail.item.revision },
              ]
            : detail?.kind === "broker"
              ? [
                  { label: "Broker ID", value: detail.item.broker_id },
                  { label: "Incarnation ID", value: detail.item.incarnation_id },
                  { label: "Grant Revision", value: detail.item.grant_revision },
                  { label: "Heartbeat Revision", value: detail.item.heartbeat_revision },
                ]
              : detail?.kind === "resource"
                ? [
                    { label: "Resource ID", value: detail.item.resource.resource_id },
                    {
                      label: "Owner Principal",
                      value:
                        detail.item.owner.kind === "human_oidc"
                          ? `${detail.item.owner.issuer} :: ${detail.item.owner.subject}`
                          : `${detail.item.owner.installation_id} :: ${detail.item.owner.account_id}`,
                    },
                  ]
                : []
        }
        rawJson={detail?.item ?? undefined}
      />
    </div>
  );
}
