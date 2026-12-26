import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, Download, FileSpreadsheet, FileText, Radio, Search } from "lucide-react";
import { HumanApiError, HumanSuperseded, type HumanApiClient } from "../human-api.ts";
import type { HumanContext, HumanEvent, ReadReceipt } from "../human-model.ts";
import { can } from "../access-model.ts";
import type { JournalTrends, TrendWindow } from "../journal-trends-model.ts";
import { JOURNAL_MAX_EVENTS, LIVE_RETRY_DELAYS, LIVE_STABLE_MS } from "../journal-store.ts";
import {
  humanEventKind,
  humanEventSource,
  humanGuardScopeLabel,
  humanResourceKind,
  humanResourceLabel,
  humanTenantName,
  relativeTimeFormats,
} from "../human-display.ts";
import { eventCoverageLabel, formatAuditEventsCsv, formatAuditEventsMarkdown, journalResourceIndex, journalWorkspaces } from "../export-format.ts";
import { FILTER_ANNOUNCE_MS } from "../supervision-model.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card, CardHeader } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { DropdownMenu } from "../ui/RadixPrimitives.tsx";
import { TechDetailsButton } from "../ui/TechDetailsDrawer.tsx";
import { InspectionDrawer } from "../ui/InspectionDrawer.tsx";
import { ActivityLatencyChart, type ActivityLatencyPoint } from "../components/charts/ActivityLatencyChart.tsx";
import { useToast } from "../ui/Toast.tsx";
import { cn } from "../ui/cn.ts";

function decisionTone(d: HumanEvent["metadata"]["decision"]): BadgeTone {
  if (d === "allow") return "emerald";
  if (d === "deny") return "rose";
  if (d === "review") return "amber";
  return "neutral";
}

function triggerFileDownload(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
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
  const toast = useToast();
  const readingList = useRef(false);
  const retryList = useRef<HTMLButtonElement>(null);
  const newestButton = useRef<HTMLButtonElement>(null);
  const journal = useRef<HTMLDivElement>(null);
  const canStream = can(context, "events_stream");
  const canTrends = can(context, "journal_trends_read");

  const [{ events, history, trimmed, received }, setList] = useState({
    events: [] as HumanEvent[],
    history: false,
    trimmed: false,
    received: 0,
  });
  const [lastPageReceipt, setLastPageReceipt] = useState<ReadReceipt | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [cursorExpired, setCursorExpired] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const olderButton = useRef<HTMLButtonElement>(null);
  const shownCount = useRef<HTMLSpanElement>(null);
  const [liveStale, setLiveStale] = useState(false);
  const [liveStatus, setLiveStatus] = useState<"connecting" | "live" | "retrying" | "suspended" | "off">("off");
  const suspendedByTab = useRef(false);
  const [search, setSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState<"all" | "allow" | "deny" | "review" | "none">("all");
  type Origin = HumanEvent["metadata"]["provenance"];
  type Kind = HumanEvent["metadata"]["resource"]["kind"];
  const [origin, setOrigin] = useState<Origin | "all">("all");
  const [kind, setKind] = useState<Kind | "all">("all");
  const [workspaceFilter, setWorkspaceFilter] = useState<string>("all");
  const allWorkspaces = useRef<HTMLButtonElement>(null);
  const [scope, setScope] = useState<{
    resource: HumanEvent["metadata"]["resource"]; display_name?: string; index: number;
  } | null>(null);
  const scopeText = scope ? `${humanResourceKind(scope.resource.kind, locale)} · ${humanResourceLabel(scope, scope.index, locale)}` : "";
  const [selectedEvent, setSelectedEvent] = useState<{ event: HumanEvent; index: number } | null>(null);

  const [trendWindow, setTrendWindow] = useState<TrendWindow>("1h");
  const [trends, setTrends] = useState<JournalTrends | null>(null);
  const [trendsLoading, setTrendsLoading] = useState(false);
  const [showTrendRetry, setShowTrendRetry] = useState(false);
  const trendRetryRef = useRef<HTMLButtonElement>(null);
  const trendRegionRef = useRef<HTMLDivElement>(null);

  const abortRef = useRef<AbortController | null>(null);
  const olderPending = useRef(false);
  const streamAbortRef = useRef<AbortController | null>(null);
  const trendAbortRef = useRef<AbortController | null>(null);
  const pendingTrend = useRef<TrendWindow | null>(null);

  const loadTrends = useCallback(
    async (win: TrendWindow) => {
      if (!canTrends) return;
      trendAbortRef.current?.abort();
      const controller = new AbortController();
      trendAbortRef.current = controller;
      pendingTrend.current = win;
      setTrends(null);
      setTrendsLoading(true);
      try {
        const res = await api.journalTrends(win, controller.signal);
        if (controller.signal.aborted) return;
        const retry = trendRetryRef.current;
        if (retry && retry.ownerDocument.activeElement === retry) trendRegionRef.current?.focus();
        setTrends(res);
        setShowTrendRetry(false);
      } catch (err) {
        if (!controller.signal.aborted) setShowTrendRetry(!(err instanceof HumanSuperseded));
      } finally {
        if (!controller.signal.aborted) {
          trendAbortRef.current = null;
          pendingTrend.current = null;
          setTrendsLoading(false);
        }
      }
    },
    [api, canTrends],
  );

  const openJournal = useCallback(async () => {
    suspendedByTab.current = false;
    abortRef.current?.abort();
    streamAbortRef.current?.abort();
    setLiveStatus("off");
    const controller = new AbortController();
    abortRef.current = controller;
    olderPending.current = false;
    setLoadingOlder(false);
    setLoading(true);
    setLastPageReceipt(null);
    readingList.current = true;

    try {
      const page = await api.recentEvents(
        { view: "metadata", limit: 100, ...(scope ? { resource: scope.resource } : {}) },
        controller.signal,
      );
      if (controller.signal.aborted) return;
      const button = retryList.current;
      if (button && button.ownerDocument.activeElement === button) journal.current?.focus();
      setError(null);
      setLiveStale(false);
      setList({ events: page.items, history: false, trimmed: false, received: 0 });
      setLastPageReceipt(page.read_receipt);
      setNextCursor(page.next_cursor);
      setLoading(false);

      if (canStream && page.live_cursor && !api.readBudgetStopped) {
        if (typeof document !== "undefined" && document.visibilityState === "hidden") {
          suspendedByTab.current = true;
          setLiveStatus("suspended");
          return;
        }
        const streamCtrl = new AbortController();
        streamAbortRef.current = streamCtrl;
        let position = page.live_cursor;
        let retries = 0;
        let liveSince: number | null = null;
        let partial = false;
        let interrupted = false;
        let timer: ReturnType<typeof setTimeout> | null = null;
        streamCtrl.signal.addEventListener(
          "abort",
          () => {
            if (timer !== null) clearTimeout(timer);
          },
          { once: true },
        );
        const markGap = () => {
          if (partial) interrupted = true;
          setLiveStale(true);
        };
        const connect = () => {
          if (streamCtrl.signal.aborted || api.readBudgetStopped) return;
          void api
            .listen(
              { view: "metadata", cursor: position, limit: 100, ...(scope ? { resource: scope.resource } : {}) },
              streamCtrl.signal,
              (batch, nextPosition) => {
                if (streamCtrl.signal.aborted) return;
                position = nextPosition;
                retries = 0;
                if (batch.items.length === 0) return;
                partial = batch.has_more;
                if (!partial) {
                  if (!interrupted) setLiveStale(false);
                  interrupted = false;
                }
                setList((prev) => {
                  if (prev.history) return prev;
                  const seen = new Set(prev.events.map((e) => e.metadata.id));
                  const fresh = batch.items.filter((event) => {
                    if (seen.has(event.metadata.id)) return false;
                    seen.add(event.metadata.id);
                    return true;
                  });
                  if (fresh.length === 0) return prev;
                  const rows = [...fresh.reverse(), ...prev.events];
                  return {
                    events: rows.slice(0, JOURNAL_MAX_EVENTS),
                    history: false,
                    received: prev.received + fresh.length,
                    trimmed: prev.trimmed || rows.length > JOURNAL_MAX_EVENTS,
                  };
                });
              },
              (status) => {
                if (streamCtrl.signal.aborted) return;
                if (status === "live") liveSince = Date.now();
                if (status === "retrying") markGap();
                setLiveStatus(status === "closed" ? "off" : status);
              },
            )
            .catch((reason: unknown) => {
              if (streamCtrl.signal.aborted) return;
              if (
                !(
                  reason instanceof HumanApiError &&
                  reason.retryAction === "retry" &&
                  [502, 503, 504].includes(reason.status)
                )
              ) {
                setLiveStatus("off");
                return;
              }
              markGap();
              if (liveSince !== null && Date.now() - liveSince >= LIVE_STABLE_MS) retries = 0;
              liveSince = null;
              const delay = LIVE_RETRY_DELAYS[retries++];
              if (delay === undefined) {
                setLiveStatus("off");
                return;
              }
              setLiveStatus("retrying");
              timer = setTimeout(connect, delay);
            });
        };
        connect();
      }
    } catch (err) {
      if (!controller.signal.aborted && !(err instanceof HumanSuperseded)) {
        // Retire displayed events, details, and stream state immediately on refusal or outage.
        setList({ events: [], history: false, trimmed: false, received: 0 });
        setNextCursor(null);
        setSelectedEvent(null);
        setLiveStatus("off");
        setError((err instanceof Error && err.message.trim()) || t("unavailable"));
        setLoading(false);
      }
    } finally {
      if (!controller.signal.aborted) {
        setCursorExpired(false);
        readingList.current = false;
        const button = newestButton.current;
        if (button && button.ownerDocument.activeElement === button) journal.current?.focus();
      }
    }
  }, [api, canStream, scope, t]);

  useEffect(() => {
    void openJournal();
    return () => {
      abortRef.current?.abort();
      streamAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [context.id, refreshSignal, scope]);

  useEffect(() => {
    if (canTrends) void loadTrends(trendWindow);
    return () => trendAbortRef.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [context.id, refreshSignal]);

  useEffect(() => {
    if (!canStream || history || typeof document === "undefined" ||
        typeof document.addEventListener !== "function") return;
    const visibilityChanged = () => {
      if (document.visibilityState === "hidden") {
        const stream = streamAbortRef.current;
        if (!stream || stream.signal.aborted) return;
        stream.abort();
        suspendedByTab.current = true;
        setLiveStatus("suspended");
      } else if (document.visibilityState === "visible" && suspendedByTab.current) {
        suspendedByTab.current = false;
        if (api.readBudgetStopped) setLiveStatus("off");
        else if (!readingList.current) void openJournal();
      }
    };
    document.addEventListener("visibilitychange", visibilityChanged);
    return () => document.removeEventListener("visibilitychange", visibilityChanged);
  }, [api, canStream, history, openJournal]);

  useEffect(() => {
    if (!history) return;
    suspendedByTab.current = false;
    streamAbortRef.current?.abort();
    setLiveStatus("off");
  }, [history]);

  const focusNewest = useRef(false);
  useEffect(() => {
    if (!cursorExpired || !focusNewest.current) return;
    focusNewest.current = false;
    const target = newestButton.current;
    if (target && target.ownerDocument.activeElement === target.ownerDocument.body) target.focus();
  }, [cursorExpired]);

  const loadOlder = async () => {
    const signal = abortRef.current?.signal;
    if (!signal || signal.aborted || !nextCursor || olderPending.current) return;
    olderPending.current = true;
    setLoadingOlder(true);
    try {
      const page = await api.recentEvents(
        { view: "metadata", cursor: nextCursor, limit: 100, ...(scope ? { resource: scope.resource } : {}) },
        signal,
      );
      if (signal.aborted) return;
      setList((prev) => {
        const seen = new Set(prev.events.map((e) => e.metadata.id));
        const older = page.items.filter((e) => !seen.has(e.metadata.id));
        if (!older.length) return prev;
        // A live update may have evicted rows between the displayed tail and this cursor.
        if (prev.trimmed) return { events: older, history: true, trimmed: false, received: prev.received };
        const rows = [...prev.events, ...older];
        return {
          events: rows.slice(-JOURNAL_MAX_EVENTS),
          received: prev.received,
          history: prev.history || rows.length > JOURNAL_MAX_EVENTS,
          trimmed: false,
        };
      });
      const button = olderButton.current;
      if (!page.next_cursor && button && button.ownerDocument.activeElement === button) shownCount.current?.focus();
      setLastPageReceipt(page.read_receipt);
      setNextCursor(page.next_cursor);
    } catch (err) {
      if (!signal.aborted && !(err instanceof HumanSuperseded)) {
        if (err instanceof HumanApiError && err.code === "invalid_cursor") {
          const from = olderButton.current;
          focusNewest.current = !!from && from.ownerDocument.activeElement === from;
          setNextCursor(null);
          setCursorExpired(true);
        }
        toast.error((err instanceof Error && err.message.trim()) || t("unavailable"));
      }
    } finally {
      if (!signal.aborted) {
        olderPending.current = false;
        setLoadingOlder(false);
      }
    }
  };

  const { options: workspaceOptions, label: workspaceLabel } = useMemo(
    () => journalWorkspaces(events, locale),
    [events, locale],
  );

  const missingWorkspace = !loading && !error && workspaceFilter !== "all" &&
    !workspaceOptions.some((option) => option.id === workspaceFilter);

  const resourceIndex = useMemo(() => {
    const indices = journalResourceIndex(events);
    return (event: HumanEvent, fallback: number) => {
      const row = event.metadata.resource;
      return scope && row.kind === scope.resource.kind && row.resource_id === scope.resource.resource_id
        ? scope.index
        : indices(event, fallback);
    };
  }, [events, scope]);
  const filtered = useMemo(() => {
    const terms = search.normalize("NFC").toLowerCase().split(/\s+/).filter(Boolean);
    return events.filter((ev) => {
      if (origin !== "all" && ev.metadata.provenance !== origin) return false;
      if (kind !== "all" && ev.metadata.resource.kind !== kind) return false;
      if (workspaceFilter !== "all" && ev.metadata.data_workspace_id !== workspaceFilter) {
        return false;
      }
      const d = ev.metadata.decision;
      if (decisionFilter === "none" && d !== null) return false;
      if (decisionFilter !== "all" && decisionFilter !== "none" && d !== decisionFilter) return false;
      if (!terms.length) return true;
      const kindLabel = humanEventKind(ev.metadata.kind, locale);
      const resource = ev.metadata.resource;
      const readableResource = humanResourceLabel(
        { resource, display_name: ev.metadata.resource_display_name }, resourceIndex(ev, 0), locale,
      );
      const wsLabel = workspaceLabel(ev.metadata) ?? "";
      const hay = `${kindLabel} ${ev.metadata.kind} ${ev.metadata.source} ${ev.metadata.actor_display_name ?? ""} ${ev.metadata.resource_display_name ?? ""} ${readableResource} ${wsLabel}`
        .normalize("NFC")
        .toLowerCase();
      return terms.every((term) => hay.includes(term));
    });
  }, [decisionFilter, events, kind, locale, origin, resourceIndex, search, workspaceFilter, workspaceLabel]);

  const recentMatches = filtered.slice(0, 25);
  const rowTimes = relativeTimeFormats(locale);

  const [announcement, setAnnouncement] = useState("");
  const announced = useRef("");
  const priorFilters = useRef({ search, decisionFilter, workspaceFilter, origin, kind, locale });
  const hasFiltered = useRef(false);
  const label = locale === "fr" ? "Lignes affichées / chargées" : "Rows shown / loaded";
  const countText = `${label} ${filtered.length} / ${events.length}`;
  const currentCount = useRef(countText);
  useEffect(() => {
    currentCount.current = countText;
    // A data-only update invalidates an old notice without announcing each batch.
    setAnnouncement("");
  }, [countText]);
  useEffect(() => {
    const prior = priorFilters.current;
    priorFilters.current = { search, decisionFilter, workspaceFilter, origin, kind, locale };
    if (
      search === prior.search &&
      decisionFilter === prior.decisionFilter &&
      workspaceFilter === prior.workspaceFilter &&
      origin === prior.origin &&
      kind === prior.kind &&
      (!hasFiltered.current || locale === prior.locale)
    ) {
      return;
    }
    hasFiltered.current = true;
    let repeat: ReturnType<typeof setTimeout> | undefined;
    const notice = setTimeout(() => {
      const message = currentCount.current;
      if (message === announced.current) {
        setAnnouncement("");
        repeat = setTimeout(() => {
          announced.current = currentCount.current;
          setAnnouncement(currentCount.current);
        }, 100);
      } else {
        announced.current = message;
        setAnnouncement(message);
      }
    }, FILTER_ANNOUNCE_MS);
    return () => {
      clearTimeout(notice);
      if (repeat !== undefined) clearTimeout(repeat);
    };
  }, [search, decisionFilter, workspaceFilter, origin, kind, locale]);

  const trendPoints = useMemo<ActivityLatencyPoint[]>(() => {
    if (!trends) return [];
    const detail = new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
      timeZone: "UTC", year: "numeric", month: "short", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3,
    });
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
      rangeLabel: `${detail.format(new Date(b.start_at))} – ${detail.format(new Date(b.end_at))} UTC`,
      allow: b.counts?.allow ?? 0,
      deny: b.counts?.deny ?? 0,
      review: b.counts?.review ?? 0,
      unspecified: b.counts?.unspecified ?? 0,
      indeterminate: b.counts === null,
    }));
  }, [locale, trendWindow, trends]);

  const handleExportCsv = () => {
    const dateStamp = new Date().toISOString().slice(0, 10);
    const csv = formatAuditEventsCsv(filtered, locale, resourceIndex, workspaceLabel);
    triggerFileDownload(csv, `ai-guard-journal-${dateStamp}.csv`, "text/csv;charset=utf-8");
    toast.success(locale === "fr" ? "Export CSV propre téléchargé." : "Clean CSV export downloaded.");
  };

  const workspaceCaption = locale === "fr" ? "Espace" : "Workspace";
  const handleExportMarkdown = () => {
    const exportedAtIso = new Date().toISOString();
    const dateStamp = exportedAtIso.slice(0, 10);
    const activeWorkspaceLabel =
      workspaceFilter !== "all"
        ? workspaceOptions.find((opt) => opt.id === workspaceFilter)?.label ?? ""
        : "";
    const filterParts = [
      scopeText ? `${t("resourceColumn")} · ${scopeText}` : "",
      origin === "all" ? "" : `${t("provenance")} · ${provenanceText(origin)}`,
      kind === "all" ? "" : `${t("resourceColumn")} · ${humanResourceKind(kind, locale)}`,
      activeWorkspaceLabel ? `${workspaceCaption}: ${activeWorkspaceLabel}` : "",
      decisionFilter !== "all" ? `${t("decisionLabel")}: ${decisionText(decisionFilter === "none" ? null : decisionFilter)}` : "",
      search.trim() ? `${locale === "fr" ? "Recherche" : "Search"}: ${search.trim()}` : "",
    ].filter(Boolean);
    const md = formatAuditEventsMarkdown(filtered, {
      locale,
      workspaceName: humanTenantName(context, locale),
      exportedAtIso,
      resourceIndex,
      workspaceLabel,
      filterSummary: filterParts.join(" · "),
    });
    triggerFileDownload(md, `ai-guard-journal-${dateStamp}.md`, "text/markdown;charset=utf-8");
    toast.success(locale === "fr" ? "Export Markdown téléchargé." : "Markdown export downloaded.");
  };

  const decisionText = (d: HumanEvent["metadata"]["decision"]) =>
    d === "allow"
      ? t("verdictAllowSingle")
      : d === "deny"
        ? t("verdictDenySingle")
        : d === "review"
          ? t("review")
          : t("unspecified");

  const provenanceText = (p: HumanEvent["metadata"]["provenance"]) =>
    p === "observed" ? t("observed") : p === "declared" ? t("declared") : t("inferred");

  return (
    <div ref={journal} tabIndex={-1} role="region" aria-label={t("journalTitle")} className="space-y-6" data-testid="journal-view">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("journalTitle")}</h1>
            <Badge
              tone={liveStatus === "live" ? "emerald" : liveStatus === "retrying" ? "amber" : "neutral"}
              dot
              pulse={liveStatus === "live"}
              data-testid="journal-live-badge"
            >
              <Radio className="h-3 w-3" aria-hidden="true" />
              <span>
                {liveStatus === "live"
                  ? t("liveConnected")
                  : liveStatus === "connecting"
                    ? t("liveConnecting")
                    : liveStatus === "retrying"
                      ? t("liveRetrying")
                      : liveStatus === "suspended"
                        ? t("liveSuspended")
                        : t("liveOff")}
                {canStream && !loading && !error && !history ? (
                  <span>
                    {locale === "fr" ? " · reçus " : " · received "}
                    {received}
                  </span>
                ) : null}
              </span>
            </Badge>
          </div>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("journalSub")}</p>
          {liveStale && !history && !loading && !error ? <p role="status">{t("staleWarning")}</p> : null}
        </div>

        <span className="sr-only" role="status" aria-live="polite" aria-atomic="true">{announcement}</span>
        {/* Clean CSV & Markdown Export Dropdown (formula-injection safe, zero secrets) */}
        <DropdownMenu.Root modal={false}>
          <DropdownMenu.Trigger asChild>
            <Button
              variant="secondary"
              size="sm"
              disabled={loading || filtered.length === 0}
              data-testid="journal-export-menu"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("exportMenu")}</span>
            </Button>
          </DropdownMenu.Trigger>
          <DropdownMenu.Portal>
            <DropdownMenu.Content
              align="end"
              sideOffset={6}
              className="z-50 min-w-[210px] rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-1.5 shadow-[var(--shadow-md)]"
            >
              <DropdownMenu.Item
                onSelect={handleExportCsv}
                data-testid="journal-export-csv"
                className="flex cursor-pointer items-center gap-2.5 rounded-lg px-3 py-2 text-xs text-[var(--ink)] outline-none data-[highlighted]:bg-[var(--surface-hover)]"
              >
                <FileSpreadsheet className="h-3.5 w-3.5 text-[var(--emerald-solid)]" aria-hidden="true" />
                <span>{t("exportCsv")}</span>
              </DropdownMenu.Item>
              <DropdownMenu.Item
                onSelect={handleExportMarkdown}
                data-testid="journal-export-md"
                className="flex cursor-pointer items-center gap-2.5 rounded-lg px-3 py-2 text-xs text-[var(--ink)] outline-none data-[highlighted]:bg-[var(--surface-hover)]"
              >
                <FileText className="h-3.5 w-3.5 text-[var(--indigo-solid)]" aria-hidden="true" />
                <span>{t("exportMarkdown")}</span>
              </DropdownMenu.Item>
            </DropdownMenu.Content>
          </DropdownMenu.Portal>
        </DropdownMenu.Root>
      </div>

      {error ? (
        <div
          role={loading ? "status" : "alert"}
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <span>{loading ? t("loading") : error}</span>
          <Button ref={retryList} variant="secondary" size="sm" loading={loading} onClick={() => {
            if (!readingList.current) void openJournal();
          }}>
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
                    data-testid={`journal-trend-${win}`}
                    onClick={() => {
                      if (pendingTrend.current === win) return;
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
          {trends?.read_receipt ? (
            <div className="flex flex-wrap items-center gap-2 px-5 pb-3 text-xs">
              <span>{locale === "fr" ? "Tendances évaluées le " : "Trends evaluated at "}</span>
              <time dateTime={trends.evaluated_at}>
                {new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
                  dateStyle: "medium",
                  timeStyle: "long",
                }).format(new Date(trends.evaluated_at))}
              </time>
              <TechDetailsButton
                label={locale === "fr" ? "Reçu des tendances" : "Trends receipt"}
                entries={[
                  { label: "Read receipt ID", value: trends.read_receipt.request_id },
                  { label: "Audit event ID", value: trends.read_receipt.audit_event_id },
                ]}
              />
            </div>
          ) : null}
          <div ref={trendRegionRef} tabIndex={-1} role="group" aria-label={t("activityOnlyTitle")} className="px-5 pb-5">
            {showTrendRetry ? (
              <div
                role={trendsLoading ? "status" : "alert"}
                aria-label={t("activityOnlyTitle")}
                className="flex flex-wrap items-center justify-center gap-3 py-8"
              >
                <span className="text-sm text-[var(--ink-secondary)]">{t(trendsLoading ? "loading" : "unavailable")}</span>
                <Button
                  ref={trendRetryRef}
                  variant="secondary"
                  size="sm"
                  loading={trendsLoading}
                  onClick={() => {
                    if (!trendAbortRef.current) void loadTrends(trendWindow);
                  }}
                >
                  {t("retry")}
                </Button>
              </div>
            ) : trendsLoading ? (
              <p className="text-xs text-[var(--ink-muted)] py-8 text-center">{t("loading")}</p>
            ) : trendPoints.length > 0 ? (
              <ActivityLatencyChart points={trendPoints} showLatency={false} />
            ) : null}
          </div>
        </Card>
      ) : null}

      {scope ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span>{scopeText}</span>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            loading={loading}
            onClick={() => {
              if (!readingList.current) {
                setSelectedEvent(null);
                setScope(null);
              }
            }}
          >
            {locale === "fr" ? "Retirer la limite" : "Clear limit"}
          </Button>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-3 text-sm">
        <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--ink-secondary)]">
          <span>{t("provenance")}</span>
          <select
            value={origin}
            onChange={(e) => setOrigin(e.target.value as Origin | "all")}
            className="h-8 rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-xs font-medium text-[var(--ink)] focus:outline-none focus:ring-2 focus:ring-[var(--focus-ring)]"
          >
            <option value="all">{t("allCategories")}</option>
            {(["observed", "declared", "inferred"] as const).map((value) => (
              <option key={value} value={value}>
                {provenanceText(value)}
              </option>
            ))}
          </select>
        </label>
        <label className="inline-flex items-center gap-2 text-xs font-medium text-[var(--ink-secondary)]">
          <span>{t("resourceColumn")}</span>
          <select
            value={kind}
            onChange={(e) => setKind(e.target.value as Kind | "all")}
            className="h-8 rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-xs font-medium text-[var(--ink)] focus:outline-none focus:ring-2 focus:ring-[var(--focus-ring)]"
          >
            <option value="all">{t("allCategories")}</option>
            {(["project", "agent", "session", "sandbox"] as const).map((value) => (
              <option key={value} value={value}>
                {humanResourceKind(value, locale)}
              </option>
            ))}
          </select>
        </label>
      </div>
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
            data-testid="journal-search-input"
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
              data-testid={`journal-filter-${key}`}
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

      {!loading && !error && recentMatches.length > 0 && (
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <p>{locale === "fr" ? "Répartition des dernières lignes affichées" : "Latest matching rows"} ({recentMatches.length})</p>
          <dl className="flex flex-wrap gap-3">
            {(["allow", "deny", "review", null] as const).map((outcome) => (
              <div key={outcome ?? "none"} className="flex items-center gap-1">
                <dt>{decisionText(outcome)}</dt>
                <dd className="font-semibold tabular-nums" data-testid={"journal-count-" + (outcome ?? "none")}>
                  {recentMatches.filter((event) => event.metadata.decision === outcome).length}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      {workspaceOptions.length > 0 || missingWorkspace ? (
        <div
          className="flex flex-wrap items-center gap-1.5"
          data-testid="journal-workspace-filter-bar"
        >
          <span className="text-xs font-medium text-[var(--ink-secondary)]">
            {workspaceCaption}{locale === "fr" ? " :" : ":"}
          </span>
          <button
            type="button"
            aria-pressed={workspaceFilter === "all"}
            data-testid="journal-ws-filter-all"
            ref={allWorkspaces}
            onClick={() => {
              const button = allWorkspaces.current;
              if (!workspaceOptions.length && button && button.ownerDocument.activeElement === button) shownCount.current?.focus();
              setWorkspaceFilter("all");
            }}
            className={cn(
              "min-h-7 rounded-full border px-3 py-1 text-xs font-medium cursor-pointer transition-colors tabular-nums",
              workspaceFilter === "all"
                ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
            )}
          >
            {locale === "fr" ? `Tous (${events.length})` : `All (${events.length})`}
          </button>
          {missingWorkspace && (
            <span role="status" className="text-xs text-[var(--ink-secondary)]">
              {locale === "fr" ? "Aucune ligne chargée pour cet espace." : "No loaded rows for this workspace."}
            </span>
          )}
          {workspaceOptions.map((opt) => (
            <button
              key={opt.id}
              type="button"
              aria-pressed={workspaceFilter === opt.id}
              data-testid={`journal-ws-filter-${opt.slug ?? opt.id}`}
              onClick={() => setWorkspaceFilter(opt.id)}
              className={cn(
                "min-h-7 rounded-full border px-3 py-1 text-xs font-medium cursor-pointer transition-colors tabular-nums",
                workspaceFilter === opt.id
                  ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                  : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
              )}
            >
              {opt.label} ({opt.count})
            </button>
          ))}
        </div>
      ) : null}

      {/* Events Table */}
      {error ? null : loading ? (
        <TableSkeleton rows={5} />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={<FileText className="h-6 w-6" />}
          title={t("noEventsTitle")}
          description={
            nextCursor
              ? locale === "fr"
                ? "Chargez les événements plus anciens pour poursuivre la recherche."
                : "Load older events to continue searching."
              : history
                ? locale === "fr"
                  ? "Modifiez les filtres ou revenez aux plus récents pour reprendre le direct."
                  : "Change the filters or return to newest to resume live updates."
                : liveStatus === "live"
                  ? t("noEventsDesc")
                  : locale === "fr"
                    ? "Modifiez les filtres ou actualisez le journal."
                    : "Change the filters or refresh the journal."
          }
        />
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
                  <th>{locale === "fr" ? "Couverture" : "Coverage"}</th>
                  <th>{t("decisionLabel")}</th>
                  <th className="text-right">{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev, idx) => {
                  const resLabel = humanResourceLabel(
                    { resource: ev.metadata.resource, display_name: ev.metadata.resource_display_name },
                    resourceIndex(ev, idx),
                    locale,
                  );
                  const wsLabel = workspaceLabel(ev.metadata);
                  return (
                    <tr key={ev.metadata.id}>
                      <td data-label={t("date")}>
                        <RelativeTime formats={rowTimes} iso={ev.metadata.received_at} className="text-xs text-[var(--ink-muted)]" />
                      </td>
                      <td data-label={t("eventColumn")}>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <p className="font-medium text-[var(--ink)]">{humanEventKind(ev.metadata.kind, locale)}</p>
                          {wsLabel ? (
                            <Badge tone="indigo" data-testid="journal-workspace-badge">
                              {wsLabel}
                            </Badge>
                          ) : null}
                        </div>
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
                        <Badge tone="neutral">{provenanceText(ev.metadata.provenance)}</Badge>
                      </td>
                      <td data-label={locale === "fr" ? "Couverture" : "Coverage"}>
                        <Badge tone={ev.metadata.coverage === "partial" ? "amber" : "neutral"}>
                          {eventCoverageLabel(ev.metadata.coverage, locale)}
                        </Badge>
                      </td>
                      <td data-label={t("decisionLabel")}>
                        <Badge tone={decisionTone(ev.metadata.decision)} dot>
                          {decisionText(ev.metadata.decision)}
                        </Badge>
                      </td>
                      <td data-label={t("actions")} className="text-right">
                        {!scope ? (
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            onClick={() => {
                              setSelectedEvent(null);
                              setScope({
                                resource: ev.metadata.resource,
                                display_name: ev.metadata.resource_display_name,
                                index: resourceIndex(ev, idx),
                              });
                            }}
                          >
                            {locale === "fr" ? "Limiter" : "Limit"}
                          </Button>
                        ) : null}
                        <Button
                          variant="ghost"
                          size="sm"
                          data-testid="journal-inspect-btn"
                          onClick={() => setSelectedEvent({ event: ev, index: idx })}
                        >
                          {t("inspect")}
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {(history || cursorExpired) ? (
        <div className="flex flex-wrap items-center gap-3">
          <span role="status">
            {cursorExpired
              ? locale === "fr"
                ? "Position perdue. Reprendre depuis les plus récents."
                : "Page unavailable. Start again from the newest entries."
              : locale === "fr"
                ? "Historique"
                : "History"}
            {history && canStream ? (locale === "fr" ? " · Direct suspendu" : " · Live updates paused") : null}
          </span>
          <Button ref={newestButton} variant="secondary" size="sm" loading={loading} data-testid="journal-newest"
            onClick={() => { if (!readingList.current) void openJournal(); }}>
            {locale === "fr" ? "Revenir aux plus récents" : "Return to newest"}
          </Button>
        </div>
      ) : null}
      {trimmed && !history && !loading && !error ? (
        <div className="flex flex-wrap gap-3">
          <span role="status">
            {locale === "fr"
              ? "Fenêtre partielle · des lignes plus anciennes ont quitté la liste."
              : "Partial window · older rows have left the list."}
          </span>
          {!nextCursor && !cursorExpired ? (
            <Button
              ref={newestButton}
              data-testid="journal-restart-live"
              variant="secondary"
              size="sm"
              onClick={() => {
                if (!readingList.current) void openJournal();
              }}
            >
              {locale === "fr" ? "Relire depuis les plus récents" : "Reload from newest"}
            </Button>
          ) : null}
        </div>
      ) : null}
      {!loading && !error && lastPageReceipt ? (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span>{locale === "fr" ? "Dernière page lue" : "Last page read"}</span>
          <time dateTime={lastPageReceipt.received_at}>
            {rowTimes.exact.format(new Date(lastPageReceipt.received_at))}
          </time>
          <TechDetailsButton
            label={locale === "fr" ? "Reçu de page" : "Page receipt"}
            entries={[
              { label: "Read receipt ID", value: lastPageReceipt.request_id },
              { label: "Audit event ID", value: lastPageReceipt.audit_event_id },
            ]}
          />
        </div>
      ) : null}
      {!loading && !error && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span ref={shownCount} tabIndex={-1} className="text-sm" data-testid="journal-shown-count">
            {label} {filtered.length} / {events.length}
          </span>
          {nextCursor ? (
            <Button ref={olderButton} variant="secondary" size="sm" loading={loadingOlder}
              data-testid="journal-load-older" onClick={() => void loadOlder()}>
              {t("loadOlder")}
            </Button>
          ) : null}
        </div>
      )}

      {/* Structured Inspection Drawer (Who / What / Decision / Reason + Collapsed Crypto Proof) */}
      <InspectionDrawer
        open={selectedEvent !== null}
        onClose={() => setSelectedEvent(null)}
        title={selectedEvent ? humanEventKind(selectedEvent.event.metadata.kind, locale) : t("eventDetailTitle")}
        subtitle={selectedEvent ? humanEventSource(selectedEvent.event.metadata.source, locale) : undefined}
        dataTestId="journal-inspection-drawer"
        summary={
          selectedEvent
            ? {
                who: selectedEvent.event.metadata.actor_display_name
                  ? humanGuardScopeLabel(selectedEvent.event.metadata.actor_display_name, locale)
                  : locale === "fr"
                    ? "Système de contrôle"
                    : "Control system",
                what: humanResourceLabel(
                  {
                    resource: selectedEvent.event.metadata.resource,
                    display_name: selectedEvent.event.metadata.resource_display_name,
                  },
                  resourceIndex(selectedEvent.event, selectedEvent.index),
                  locale,
                ),
                decisionLabel: decisionText(selectedEvent.event.metadata.decision),
                decisionTone: decisionTone(selectedEvent.event.metadata.decision),
                reason: `${humanEventKind(selectedEvent.event.metadata.kind, locale)} · ${humanEventSource(selectedEvent.event.metadata.source, locale)} (${provenanceText(selectedEvent.event.metadata.provenance)})`,
                timestampIso: selectedEvent.event.metadata.received_at,
                primaryRefId: selectedEvent.event.metadata.id,
                extraBadges: [
                  { label: provenanceText(selectedEvent.event.metadata.provenance), tone: "neutral" },
                ],
              }
            : { who: "", what: "", decisionLabel: "", decisionTone: "neutral", reason: "" }
        }
        timeline={
          selectedEvent
            ? [
                {
                  label: locale === "fr" ? "Événement enregistré et chaîné dans l’audit" : "Event recorded and hash-chained in audit",
                  at: selectedEvent.event.metadata.received_at,
                  detail: `${humanEventSource(selectedEvent.event.metadata.source, locale)} · ${decisionText(selectedEvent.event.metadata.decision)}`,
                },
              ]
            : undefined
        }
        techEntries={
          selectedEvent
            ? [
                { label: "Event ID", value: selectedEvent.event.metadata.id },
                ...(selectedEvent.event.metadata.data_workspace_id
                  ? [
                      {
                        label: "Data Workspace ID",
                        value: selectedEvent.event.metadata.data_workspace_slug
                          ? `${selectedEvent.event.metadata.data_workspace_slug} (${selectedEvent.event.metadata.data_workspace_id})`
                          : selectedEvent.event.metadata.data_workspace_id,
                      },
                    ]
                  : []),
                { label: "Technical Kind", value: selectedEvent.event.metadata.kind },
                { label: "Technical Source", value: selectedEvent.event.metadata.source },
                { label: "Resource Kind", value: selectedEvent.event.metadata.resource.kind },
                { label: "Resource ID", value: selectedEvent.event.metadata.resource.resource_id },
                { label: "Received At (UTC)", value: selectedEvent.event.metadata.received_at },
              ]
            : []
        }
        rawJson={selectedEvent?.event.content ?? selectedEvent?.event.metadata ?? undefined}
      />
    </div>
  );
}
