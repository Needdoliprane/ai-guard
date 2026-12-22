import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { parseHumanEvent } from "../src/human-model.ts";
import { formatAuditEventsCsv, formatAuditEventsMarkdown } from "../src/export-format.ts";
import { formatRelativeTime } from "../src/human-display.ts";
import { FILTER_ANNOUNCE_MS } from "../src/supervision-model.ts";
import {
  shallowView,
  shallowOverview,
  textOf,
  makeSummary,
  trendsCtx,
} from "./r2-view-harness.mjs";
import { catalogue, context, event as baseEvent, principal, uuid, secondUuid } from "./human-fixtures.mjs";

const _openUis = [];
afterEach(() => {
  while (_openUis.length) {
    const x = _openUis.pop();
    try { x.close(); } catch {}
  }
});
function _track(ui) {
  _openUis.push(ui);
  return ui;
}

const mkEv = (n, extra = {}) =>
  parseHumanEvent({
    metadata: {
      ...baseEvent().metadata,
      id: "00000000-0000-4000-8000-" + String(n).padStart(12, "0"),
      ...extra,
    },
    content: null,
  }, "metadata");

test("FIAB-1524: JournalView limits recentEvents, live stream, loadOlder and Markdown summary to exact row resource without reloading trends", async () => {
  const recentCalls = [];
  const listenCalls = [];
  let trendCalls = 0;
  const targetRes = { kind: "project", resource_id: uuid };
  const streamTrendsCtx = {
    ...context(),
    operations: catalogue({
      events_stream: ["granted", "own_and_shared", "available"],
      journal_trends_read: ["granted", "own_and_shared", "available"],
    }),
  };
  const api = {
    readBudgetStopped: false,
    recentEvents: async (opts) => {
      recentCalls.push(opts);
      return {
        items: [mkEv(1, { resource: targetRes, resource_display_name: "Atlas" })],
        next_cursor: "cur-next",
        live_cursor: "live-1",
        read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
      };
    },
    listen: (opts, _sig, _onBatch, onStatus) => {
      listenCalls.push(opts);
      onStatus("live");
      return new Promise(() => {});
    },
    journalTrends: async () => {
      trendCalls += 1;
      return null;
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: streamTrendsCtx, refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  assert.equal(trendCalls, 1);

  const limitBtn = nodes.find((n) => textOf([n]) === "Limiter");
  assert.ok(limitBtn, "FIAB-1524: row Limit button must render");
  limitBtn.onClick();
  ui.render();
  nodes = await ui.settle();

  assert.deepEqual(recentCalls.at(-1).resource, targetRes, "FIAB-1524: recentEvents must carry scoped resource");
  assert.deepEqual(listenCalls.at(-1).resource, targetRes, "FIAB-1524: listen must carry scoped resource");
  assert.equal(trendCalls, 1, "FIAB-1524: changing scope must not reload trends");

  nodes.find((n) => n["data-testid"] === "journal-load-older").onClick();
  await ui.settle();
  assert.deepEqual(recentCalls.at(-1).resource, targetRes, "FIAB-1524: loadOlder must carry scoped resource");
});

test("FIAB-1525: JournalView empty state distinguishes paused history from active live stream", async () => {
  let pageNo = 0;
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => {
      pageNo += 1;
      return {
        items: pageNo === 1
          ? Array.from({ length: 1000 }, (_, i) => mkEv(i + 1))
          : [mkEv(1001)],
        next_cursor: pageNo === 1 ? "cur-2" : null,
        live_cursor: null,
        read_receipt: { request_id: `r${pageNo}`, audit_event_id: `a${pageNo}`, received_at: "2026-12-21T10:00:00Z" },
      };
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  // Load older -> pushes into history mode (total > 1000) with nextCursor null
  nodes.find((n) => n["data-testid"] === "journal-load-older").onClick();
  ui.render();
  nodes = await ui.settle();
  // Filter to empty selection while in history mode
  nodes.find((n) => n["data-testid"] === "journal-search-input").onChange({ target: { value: "no-such-row-xyz" } });
  nodes = ui.render();
  const empty = nodes.find((n) => n.title === ui.t("noEventsTitle"));
  assert.ok(empty, "EmptyState must render");
  assert.equal(
    empty.description,
    "Modifiez les filtres ou revenez aux plus récents pour reprendre le direct.",
    "FIAB-1525: empty history selection must not promise live updates",
  );
});

test("FIAB-1526: JournalView announces filter result counts after debounce delay in polite live region", async (t) => {
  const scheduled = [];
  t.mock.method(globalThis, "setTimeout", (fn, delay) => {
    const token = { fn, delay, cleared: false };
    scheduled.push(token);
    return token;
  });
  t.mock.method(globalThis, "clearTimeout", (token) => {
    if (token) token.cleared = true;
  });

  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: [
        mkEv(1, { actor_display_name: "Alice" }),
        mkEv(2, { actor_display_name: "Bob" }),
      ],
      next_cursor: null,
      live_cursor: null,
      read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    }),
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  assert.equal(scheduled.length, 0, "FIAB-1526: initial load must not schedule filter announcement");

  nodes.find((n) => n["data-testid"] === "journal-search-input").onChange({ target: { value: "Alice" } });
  nodes = ui.render();
  const timer = scheduled.find((x) => x.delay === FILTER_ANNOUNCE_MS);
  assert.ok(timer, "FIAB-1526: filter change must schedule announcement after FILTER_ANNOUNCE_MS");
  timer.fn();
  nodes = ui.render();
  const region = nodes.find((n) => n["aria-live"] === "polite" && n.role === "status");
  assert.ok(region, "FIAB-1526: polite live status region must exist");
  assert.equal(textOf([region]), "Lignes affichées / chargées 1 / 2");
});

test("FIAB-1527: SupervisionView persists search via initialSearch/onSearchChange and App.tsx retains fleetFilter per context", async () => {
  const changes = [];
  const supCtx = {
    ...context(),
    operations: catalogue({
      workers_read: ["granted", "own_and_shared", "available"],
      brokers_read: ["granted", "own_and_shared", "available"],
      resources_read: ["granted", "own_and_shared", "available"],
    }),
  };
  const api = {
    workers: async () => ({ items: [], next_cursor: null }),
    brokers: async () => ({ items: [], next_cursor: null }),
    resources: async () => ({ items: [], next_cursor: null }),
  };
  const ui = _track(shallowView("views/SupervisionView", "SupervisionView", {
    api,
    context: supCtx,
    principal,
    refreshSignal: 0,
    initialSearch: "docker",
    onSearchChange: (v) => changes.push(v),
  }, "fr"));
  ui.render();
  const nodes = await ui.settle();
  const input = nodes.find((n) => n["data-testid"] === "supervision-search-input");
  assert.equal(input.value, "docker", "FIAB-1527: SupervisionView must initialize search from initialSearch");
  input.onChange({ target: { value: "podman" } });
  assert.deepEqual(changes, ["podman"], "FIAB-1527: SupervisionView must propagate search updates via onSearchChange");

  const appSrc = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  assert.match(appSrc, /const \[fleetFilter, setFleetFilter\]/, "FIAB-1527: App.tsx must track fleetFilter state");
  assert.match(appSrc, /initialSearch=\{fleetFilter\?\.id === context\.id \? fleetFilter\.term : ""\}/, "FIAB-1527: App.tsx must pass context-scoped initialSearch");
});

test("R9-R007: JournalView search matches multi-term non-contiguous queries across NFC and readable resource labels", async () => {
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: [
        mkEv(1, { kind: "worker_finished", actor_display_name: "E\u0301quipe Atlas" }),
        mkEv(2, { kind: "worker_started", actor_display_name: "Autre" }),
      ],
      next_cursor: null,
      live_cursor: null,
      read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    }),
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "en"));
  ui.render();
  let nodes = await ui.settle();
  // Reversed word order + multiple spaces + NFC accent
  nodes.find((n) => n["data-testid"] === "journal-search-input").onChange({ target: { value: "atlas   worker_finished   \u00c9quipe" } });
  nodes = ui.render();
  assert.match(textOf([nodes.find((n) => n["data-testid"] === "journal-shown-count")]), /1 \/ 2/, "R9-R007: non-contiguous multi-term search must match row 1");
});

test("R9-R008: CSV, Markdown and JournalView include Coverage column distinguishing all 4 coverages while keeping Data workspace last", async () => {
  const coverages = ["native", "observed", "generic", "partial"];
  const rows = coverages.map((coverage, i) => mkEv(i + 1, { coverage }));
  for (const locale of ["fr", "en"]) {
    const csvLines = formatAuditEventsCsv(rows, locale).trimEnd().split("\r\n");
    assert.ok(csvLines[0].includes(locale === "fr" ? '"Couverture"' : '"Coverage"'), `R9-R008 (${locale}): CSV must have Coverage header`);
    assert.ok(csvLines[0].endsWith(locale === "fr" ? '"Espace métier"' : '"Data workspace"'), `R9-R008 + FIAB-250 (${locale}): CSV keeps Data workspace last`);
    assert.equal(new Set(csvLines.slice(1)).size, 4, `R9-R008 (${locale}): 4 coverages must produce 4 distinct CSV rows`);

    const md = formatAuditEventsMarkdown(rows, { locale, workspaceName: "Demo", exportedAtIso: "2026-12-21T10:00:00Z" });
    const tableLines = md.split("\n").filter((l) => l.startsWith("| "));
    assert.ok(tableLines[0].includes(locale === "fr" ? "Couverture" : "Coverage"), `R9-R008 (${locale}): Markdown must have Coverage header`);
    assert.equal(new Set(tableLines.slice(2)).size, 4, `R9-R008 (${locale}): 4 coverages must produce 4 distinct Markdown rows`);
  }
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: rows,
      next_cursor: null,
      live_cursor: null,
      read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    }),
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  const nodes = await ui.settle();
  assert.ok(textOf(nodes).includes("Couverture"), "R9-R008: JournalView table must display Couverture column");
  assert.ok(textOf(nodes).includes("Partielle"), "R9-R008: JournalView table must display Partielle coverage");
});

test("FIAB-1607: EphemeralSandboxesPanel 6-stage lifecycle progressbar uses aria-valuemin=0", () => {
  const ui = _track(shallowView("components/EphemeralSandboxesPanel", "EphemeralSandboxesPanel", {
    data: {
      enabled: true,
      active_count: 1,
      awaiting_approval_count: 0,
      destroyed_count: 0,
      residual_pods_total: 0,
      items: [
        {
          operation_id: uuid,
          mission_id: secondUuid,
          workflow: "audit_scan",
          profile: "restricted_v1",
          display_status: "RUNNING",
          raw_state: "running",
          generation: 1,
          policy_generation: 1,
          isolation: {
            egress_blocked: true,
            egress_policy: "default_deny",
            zero_secret_c14_relay: true,
            non_root_readonly_rootfs: true,
            namespace: "ai-guard",
            cluster_id: "dev",
          },
          residual_pods: 0,
          terminal: false,
          cleanup_confirmed: false,
          resources_absent: false,
          quota_held: true,
          created_at: 1766311100,
          observed_at: 1766311200,
          expires_at: 1766314800,
          job_name: "sb-job-1",
        },
      ],
    },
    loading: false,
    readFailed: false,
    canStop: false,
    busyIds: new Set(),
    locale: "fr",
    onRefresh() {},
    onKill: async () => {},
  }, "fr"));
  const nodes = ui.render();
  const bar = nodes.find((n) => n.role === "progressbar");
  assert.ok(bar, "progressbar must render");
  assert.equal(bar["aria-valuemin"], 0, "FIAB-1607: progressbar aria-valuemin must be 0 to match displayed percentage scale");
});

test("FIAB-1608: OverviewView cadence selector ariaLabel reflects Manual mode instead of Auto", async () => {
  const api = {
    readBudgetStopped: false,
    summary: async (win) => makeSummary(win, "2026-12-21T10:00:00Z", 5),
    journalTrends: async () => null,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  for (const [locale, prefix, manualText] of [
    ["fr", "Actualisation", "Manuel"],
    ["en", "Refresh interval", "Manual"],
  ]) {
    const ui = _track(shallowOverview(api, locale));
    ui.render();
    let nodes = await ui.settle();
    const sel = () => nodes.find((n) => Array.isArray(n.options) && n.options.some((o) => o.value === "0"));
    sel().onValueChange("0");
    nodes = ui.render();
    assert.equal(sel().ariaLabel, `${prefix} · ${manualText}`, `FIAB-1608 (${locale}): manual cadence ariaLabel must name Manual, not Auto`);
  }
});

test("FIAB-1609: QuotaGaugeChart caps radial bar at 100 while reporting exact over-100% ratios via BigInt", () => {
  const quota = {
    held_workers: "8", max_active_workers: "4",
    held_cpu_millis: "201", max_cpu_millis: "200",
    held_memory_bytes: "2001", max_memory_bytes: "2000",
  };
  for (const [locale, expected] of [
    ["en", ["200%", "100.5%", "> 100%"]],
    ["fr", ["200%", "100,5%", "> 100%"]],
  ]) {
    const ui = _track(shallowView("components/charts/QuotaGaugeChart", "QuotaGaugeChart", { quota }, locale));
    const nodes = ui.render();
    const bars = nodes.filter((n) => Array.isArray(n.data)).map((n) => n.data[0].value);
    assert.deepEqual(bars, [100, 100, 100], "FIAB-1609: radial arc stays capped at 100");
    const labels = nodes.filter((n) => n.role === "img").map((n) => n["aria-label"]);
    for (let i = 0; i < 3; i++) {
      assert.ok(labels[i].endsWith(`(${expected[i]})`), `FIAB-1609 (${locale}): label ${labels[i]} must end with (${expected[i]})`);
    }
  }
});

test("FIAB-1610: OverviewView attention inspect passes target to SupervisionView which opens the matching worker/broker or reports missing", async () => {
  const s = makeSummary("24h", "2026-12-21T10:00:00Z", 5);
  s.sections.attention = {
    status: "ready",
    data: {
      by_kind: { broker_stale: "1" },
      items: [{ kind: "broker_stale", subject_kind: "broker", subject_id: secondUuid, at: "2026-12-21T10:00:00Z" }],
    },
  };
  const navCalls = [];
  const ovProps = {
    api: {
      readBudgetStopped: false,
      summary: async () => s,
      journalTrends: async () => null,
      guardTelemetry: async () => null,
      pendingApprovals: async () => ({ items: [] }),
    },
    context: trendsCtx,
    refreshSignal: 0,
    onboardingDismissed: true,
    onNavigate: (v, target) => navCalls.push([v, target]),
    onAccessDoubt() {},
  };
  const ovUi = _track(shallowView("views/OverviewView", "OverviewView", ovProps, "fr"));
  ovUi.render();
  const ovNodes = await ovUi.settle();
  const inspectBtn = ovNodes.find((n) => typeof n.onClick === "function" && textOf([n]) === ovUi.t("inspect"));
  inspectBtn.onClick();
  assert.deepEqual(navCalls, [["supervision", { kind: "broker", id: secondUuid }]], "FIAB-1610: OverviewView must pass AttentionTarget");

  // SupervisionView receives initialTarget and opens matching broker drawer
  const supCtx = {
    ...context(),
    operations: catalogue({
      workers_read: ["granted", "own_and_shared", "available"],
      brokers_read: ["granted", "own_and_shared", "available"],
      resources_read: ["granted", "own_and_shared", "available"],
    }),
  };
  const brokerRow = {
    broker_id: secondUuid,
    display_name: "Broker-B",
    state: "stale",
    authorities: [{ authority_id: "a1", runtime_kind: "docker" }],
    not_after: "2099-01-01T00:00:00Z",
    last_heartbeat: null,
  };
  const supApi = {
    workers: async () => ({ items: [], next_cursor: null }),
    brokers: async () => ({ items: [brokerRow], next_cursor: null }),
    resources: async () => ({ items: [], next_cursor: null }),
  };
  const supUi = _track(shallowView("views/SupervisionView", "SupervisionView", {
    api: supApi,
    context: supCtx,
    principal,
    refreshSignal: 0,
    initialTarget: { kind: "broker", id: secondUuid },
  }, "fr"));
  supUi.render();
  await supUi.settle();
  const supNodes = supUi.render();
  const drawer = supNodes.find((n) => n.dataTestId === "supervision-inspection-drawer");
  assert.equal(drawer.open, true, "FIAB-1610: SupervisionView must open detail drawer for matching broker target");
  assert.equal(drawer.summary.primaryRefId, secondUuid);

  // Missing target shows status message
  const missingUi = _track(shallowView("views/SupervisionView", "SupervisionView", {
    api: supApi,
    context: supCtx,
    principal,
    refreshSignal: 0,
    initialTarget: { kind: "worker", id: "missing-worker-id" },
  }, "fr"));
  missingUi.render();
  await missingUi.settle();
  const missingNodes = missingUi.render();
  assert.ok(textOf(missingNodes).includes("L’élément choisi est hors de la liste chargée."), "FIAB-1610: missing target must announce out-of-list status");
});

test("SNC-004: formatRelativeTime avoids double rounding via minutes around 1h29m59s / 1h30m00s / 1h30m01s (past & future)", () => {
  const now = Date.parse("2026-12-21T12:00:00.000Z");
  const rtfFr = new Intl.RelativeTimeFormat("fr", { numeric: "auto", style: "short" });
  const rtfEn = new Intl.RelativeTimeFormat("en", { numeric: "auto", style: "short" });
  const cases = [
    // Future: 1h29m59s -> +1h (NOT +2h!), 1h30m00s -> +2h, 1h30m01s -> +2h
    [5_399_000, 1],
    [5_399_999, 1],
    [5_400_000, 2],
    [5_401_000, 2],
    // Past: -1h29m59s -> -1h, -1h30m00s -> -1h (Math.round(-1.5) == -1), -1h30m01s -> -2h (NOT -1h!)
    [-5_399_000, -1],
    [-5_400_000, -1],
    [-5_400_001, -2],
    [-5_401_000, -2],
  ];
  for (const [offsetMs, expectedHours] of cases) {
    const iso = new Date(now + offsetMs).toISOString();
    assert.equal(formatRelativeTime(iso, "fr", now).relative, rtfFr.format(expectedHours, "hour"), `SNC-004 (fr, offset=${offsetMs}ms)`);
    assert.equal(formatRelativeTime(iso, "en", now).relative, rtfEn.format(expectedHours, "hour"), `SNC-004 (en, offset=${offsetMs}ms)`);
  }
});
