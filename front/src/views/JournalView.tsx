import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, FileText, Radio, Search } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanSuperseded } from "../human-api.ts";
import type { HumanContext, HumanEvent } from "../human-model.ts";
import { can } from "../access-model.ts";
import type { JournalTrends, TrendWindow } from "../journal-trends-model.ts";
import { humanEventKind, humanEventSource, humanGuardScopeLabel, humanResourceLabel } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card, CardHeader } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { NativeDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { TechDetailsInline } from "../ui/TechDetailsDrawer.tsx";
import { ActivityLatencyChart, type ActivityLatencyPoint } from "../components/charts/ActivityLatencyChart.tsx";
import { cn } from "../ui/cn.ts";

function decisionTone(d: HumanEvent["metadata"]["decision"]): BadgeTone {
  if (d === "allow") return "emerald";
  if (d === "deny") return "rose";
  if (d === "review") return "amber";
  return "neutral";
}

export function JournalView({
  api,
  context,
  refreshSignal,
}: {
  api: HumanApiClient;
  context: HumanContext;
  refreshSignal: number;
}) {
  const { t, locale } = useI18n();
  const canStream = can(context, "events_stream");
  const canTrends = can(context, "journal_trends_read");

  const [events, setEvents] = useState<HumanEvent[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [liveStatus, setLiveStatus] = useState<"connecting" | "live" | "retrying" | "off">("off");
  const [search, setSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState<"all" | "allow" | "deny" | "review" | "none">("all");
  const [selectedEvent, setSelectedEvent] = useState<HumanEvent | null>(null);

  const [trendWindow, setTrendWindow] = useState<TrendWindow>("1h");
  const [trends, setTrends] = useState<JournalTrends | null>(null);
  const [trendsLoading, setTrendsLoading] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const streamAbortRef = useRef<AbortController | null>(null);

  const loadTrends = useCallback(
    async (win: TrendWindow) => {
      if (!canTrends) return;
      setTrendsLoading(true);
      try {
        const res = await api.journalTrends(win);
        setTrends(res);
      } catch (err) {
        if (!(err instanceof HumanSuperseded)) {
          setTrends(null);
        }
      } finally {
        setTrendsLoading(false);
      }
    },
    [api, canTrends],
  );

  const openJournal = useCallback(async () => {
    abortRef.current?.abort();
    streamAbortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);

    try {
      const page = await api.recentEvents({ view: "metadata", limit: 100 }, controller.signal);
      if (controller.signal.aborted) return;
      setEvents(page.items);
      setNextCursor(page.next_cursor);
      setLoading(false);

      if (canStream && page.live_cursor && !api.readBudgetStopped) {
        const streamCtrl = new AbortController();
        streamAbortRef.current = streamCtrl;
        void api
          .listen(
            { view: "metadata", cursor: page.live_cursor, limit: 100 },
            streamCtrl.signal,
            (batch) => {
              if (batch.items.length === 0) return;
              setEvents((prev) => {
                const seen = new Set(prev.map((e) => e.metadata.id));
                const fresh = batch.items.filter((e) => !seen.has(e.metadata.id));
                if (fresh.length === 0) return prev;
                return [...fresh.reverse(), ...prev].slice(0, 1000);
              });
            },
            (status) => {
              setLiveStatus(status === "closed" ? "off" : status);
            },
          )
          .catch(() => {
            if (!streamCtrl.signal.aborted) setLiveStatus("off");
          });
      }
    } catch (err) {
      if (!controller.signal.aborted && !(err instanceof HumanSuperseded)) {
        // Retire displayed events, details, and stream state immediately on refusal or outage.
        setEvents([]);
        setNextCursor(null);
        setSelectedEvent(null);
        setLiveStatus("off");
        setError(err instanceof Error ? err.message : t("unavailable"));
        setLoading(false);
      }
    }
  }, [api, canStream, t]);

  useEffect(() => {
    void openJournal();
    if (canTrends) void loadTrends(trendWindow);
    return () => {
      abortRef.current?.abort();
      streamAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [context.id, refreshSignal]);

  const loadOlder = async () => {
    if (!nextCursor || loadingOlder) return;
    setLoadingOlder(true);
    try {
      const page = await api.recentEvents({ view: "metadata", cursor: nextCursor, limit: 100 });
      setEvents((prev) => {
        const seen = new Set(prev.map((e) => e.metadata.id));
        return [...prev, ...page.items.filter((e) => !seen.has(e.metadata.id))].slice(0, 1000);
      });
      setNextCursor(page.next_cursor);
    } finally {
      setLoadingOlder(false);
    }
  };

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return events.filter((ev) => {
      const d = ev.metadata.decision;
      if (decisionFilter === "none" && d !== null) return false;
      if (decisionFilter !== "all" && decisionFilter !== "none" && d !== decisionFilter) return false;
      if (!term) return true;
      const kindLabel = humanEventKind(ev.metadata.kind, locale);
      const hay = `${kindLabel} ${ev.metadata.kind} ${ev.metadata.source} ${ev.metadata.actor_display_name ?? ""} ${ev.metadata.resource_display_name ?? ""}`.toLowerCase();
      return hay.includes(term);
    });
  }, [decisionFilter, events, locale, search]);

  const trendPoints = useMemo<ActivityLatencyPoint[]>(() => {
    if (!trends) return [];
    const fmt =
      trendWindow === "7d"
        ? new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
            day: "2-digit",
            month: "short",
            timeZone: "UTC",
          })
        : new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
            hour: "2-digit",
            minute: "2-digit",
            timeZone: "UTC",
          });
    return trends.buckets.map((b) => ({
      label: fmt.format(new Date(b.start_at)),
      rangeLabel: `${fmt.format(new Date(b.start_at))} – ${fmt.format(new Date(b.end_at))} UTC`,
      allow: b.counts?.allow ?? 0,
      deny: b.counts?.deny ?? 0,
      review: b.counts?.review ?? 0,
      unspecified: b.counts?.unspecified ?? 0,
      indeterminate: b.counts === null,
    }));
  }, [locale, trendWindow, trends]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("journalTitle")}</h1>
            <Badge
              tone={liveStatus === "live" ? "emerald" : liveStatus === "retrying" ? "amber" : "neutral"}
              dot
              pulse={liveStatus === "live"}
            >
              <Radio className="h-3 w-3" aria-hidden="true" />
              <span>
                {liveStatus === "live"
                  ? t("liveConnected")
                  : liveStatus === "connecting"
                    ? t("liveConnecting")
                    : liveStatus === "retrying"
                      ? t("liveRetrying")
                      : t("liveOff")}
              </span>
            </Badge>
          </div>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("journalSub")}</p>
        </div>
      </div>

      {!loading && error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <span>{error}</span>
          <Button variant="secondary" size="sm" onClick={() => void openJournal()}>
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {/* Trends Chart Card */}
      {canTrends ? (
        <Card>
          <CardHeader
            title={t("activityOnlyTitle")}
            subtitle={t("activityOnlySub")}
            icon={<Activity className="h-4 w-4" />}
            action={
              <div className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] p-1">
                {(["1h", "6h", "24h", "7d"] as const).map((win) => (
                  <button
                    key={win}
                    type="button"
                    aria-pressed={trendWindow === win}
                    onClick={() => {
                      setTrendWindow(win);
                      void loadTrends(win);
                    }}
                    className={cn(
                      "rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors",
                      trendWindow === win
                        ? "bg-[var(--primary)] text-[var(--primary-ink)]"
                        : "text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                    )}
                  >
                    {win === "7d" && locale === "fr" ? "7j" : win}
                  </button>
                ))}
              </div>
            }
          />
          <div className="px-5 pb-5">
            {trendsLoading && !trends ? (
              <p className="text-xs text-[var(--ink-muted)] py-8 text-center">{t("loading")}</p>
            ) : trendPoints.length > 0 ? (
              <ActivityLatencyChart points={trendPoints} showLatency={false} />
            ) : null}
          </div>
        </Card>
      ) : null}

      {/* Filter Bar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative flex-1 max-w-md">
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

        <div role="group" aria-label={t("verdictDistribution")} className="inline-flex flex-wrap gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1">
          {(
            [
              ["all", t("allCategories")],
              ["allow", t("allow")],
              ["deny", t("deny")],
              ["review", t("review")],
              ["none", t("unspecified")],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              aria-pressed={decisionFilter === key}
              onClick={() => setDecisionFilter(key)}
              className={cn(
                "rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors",
                decisionFilter === key
                  ? "bg-[var(--primary)] text-[var(--primary-ink)]"
                  : "text-[var(--ink-secondary)] hover:text-[var(--ink)]",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Events Table */}
      {loading ? (
        <TableSkeleton rows={5} />
      ) : filtered.length === 0 ? (
        <EmptyState icon={<FileText className="h-6 w-6" />} title={t("noEventsTitle")} description={t("noEventsDesc")} />
      ) : (
        <Card className="overflow-hidden">
          <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("journalTitle")}>
            <table className="ag-table ag-table-stack">
              <thead>
                <tr>
                  <th>{t("date")}</th>
                  <th>{t("eventColumn")}</th>
                  <th>{t("resourceColumn")}</th>
                  <th>{t("provenance")}</th>
                  <th>Verdict</th>
                  <th className="text-right">{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev, idx) => {
                  const resLabel = humanResourceLabel(
                    { resource: ev.metadata.resource, display_name: ev.metadata.resource_display_name },
                    idx,
                    locale,
                  );
                  return (
                    <tr key={ev.metadata.id}>
                      <td data-label={t("date")}>
                        <RelativeTime iso={ev.metadata.received_at} className="text-xs text-[var(--ink-muted)]" />
                      </td>
                      <td data-label={t("eventColumn")}>
                        <p className="font-medium text-[var(--ink)]">{humanEventKind(ev.metadata.kind, locale)}</p>
                        {ev.metadata.actor_display_name ? (
                          <p className="text-xs text-[var(--ink-muted)]">
                            {humanGuardScopeLabel(ev.metadata.actor_display_name, locale)}
                          </p>
                        ) : null}
                      </td>
                      <td data-label={t("resourceColumn")} className="text-sm text-[var(--ink-secondary)]">
                        {resLabel}
                      </td>
                      <td data-label={t("provenance")}>
                        <Badge tone="neutral">
                          {ev.metadata.provenance === "observed"
                            ? t("observed")
                            : ev.metadata.provenance === "declared"
                              ? t("declared")
                              : t("inferred")}
                        </Badge>
                      </td>
                      <td data-label="Verdict">
                        <Badge tone={decisionTone(ev.metadata.decision)} dot>
                          {ev.metadata.decision === "allow"
                            ? t("verdictAllowSingle")
                            : ev.metadata.decision === "deny"
                              ? t("verdictDenySingle")
                              : ev.metadata.decision === "review"
                                ? t("review")
                                : t("unspecified")}
                        </Badge>
                      </td>
                      <td data-label={t("actions")} className="text-right">
                        <Button variant="ghost" size="sm" onClick={() => setSelectedEvent(ev)}>
                          {t("inspect")}
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {nextCursor ? (
            <div className="border-t border-[var(--border)] px-5 py-3 flex justify-center">
              <Button variant="secondary" size="sm" loading={loadingOlder} onClick={() => void loadOlder()}>
                {t("loadOlder")}
              </Button>
            </div>
          ) : null}
        </Card>
      )}

      {/* Event Detail Drawer */}
      <NativeDialog
        open={selectedEvent !== null}
        onClose={() => setSelectedEvent(null)}
        variant="drawer"
        title={selectedEvent ? humanEventKind(selectedEvent.metadata.kind, locale) : t("eventDetailTitle")}
      >
        {selectedEvent ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">{t("date")}</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">
                  <RelativeTime iso={selectedEvent.metadata.received_at} />
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">Verdict</p>
                <p className="mt-1">
                  <Badge tone={decisionTone(selectedEvent.metadata.decision)} dot>
                    {selectedEvent.metadata.decision === "allow"
                      ? t("verdictAllowSingle")
                      : selectedEvent.metadata.decision === "deny"
                        ? t("verdictDenySingle")
                        : selectedEvent.metadata.decision === "review"
                          ? t("review")
                          : t("unspecified")}
                  </Badge>
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">{t("provenance")}</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">
                  {selectedEvent.metadata.provenance === "observed"
                    ? t("observed")
                    : selectedEvent.metadata.provenance === "declared"
                      ? t("declared")
                      : t("inferred")}
                </p>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <p className="text-[var(--ink-muted)]">Source</p>
                <p className="mt-1 font-semibold text-[var(--ink)]">
                  {humanEventSource(selectedEvent.metadata.source, locale)}
                </p>
              </div>
            </div>

            <TechDetailsInline
              entries={[
                { label: "Event UUID", value: selectedEvent.metadata.id },
                { label: "Technical Kind", value: selectedEvent.metadata.kind },
                { label: "Technical Source", value: selectedEvent.metadata.source },
                { label: "Resource Kind", value: selectedEvent.metadata.resource.kind },
                { label: "Resource ID", value: selectedEvent.metadata.resource.resource_id },
                { label: "Received At (UTC)", value: selectedEvent.metadata.received_at },
              ]}
              rawJson={selectedEvent.content ?? undefined}
            />
          </div>
        ) : null}
      </NativeDialog>
    </div>
  );
}
