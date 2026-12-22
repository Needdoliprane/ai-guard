import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { parseHumanEvent } from "../src/human-model.ts";
import {
  shallowView,
  shallowOverview,
  textOf,
  makeSummary,
  makeTrends,
  trendsCtx,
} from "./r2-view-harness.mjs";
import { context, event as baseEvent } from "./human-fixtures.mjs";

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

test("FIAB-1345: OverviewView renders partial journal counts and oldest_counted_at when decisions exceed 20,000 rows", async () => {
  const partialSummary = makeSummary("24h", "2026-12-21T10:00:00Z", 20000);
  partialSummary.sections.decisions = {
    status: "ready",
    coverage: "verified_journal",
    data: {
      by_outcome: { allow: "19995", deny: "3", review: "2" },
      complete: false,
      oldest_counted_at: "2026-12-21T03:40:03.373Z",
    },
  };
  const api = {
    readBudgetStopped: false,
    summary: async () => partialSummary,
    journalTrends: async () => null,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  for (const locale of ["fr", "en"]) {
    const ui = _track(shallowOverview(api, locale));
    ui.render();
    const nodes = await ui.settle();
    const all = textOf(nodes);
    assert.ok(
      all.includes(locale === "fr" ? "Décompte partiel du journal" : "Partial journal counts"),
      `FIAB-1345 (${locale}): must show partial journal counts notice`,
    );
    assert.ok(
      nodes.some((n) => n.dateTime === "2026-12-21T03:40:03.373Z"),
      `FIAB-1345 (${locale}): must render oldest_counted_at <time>`,
    );
  }
});

test("FIAB-1346: JournalView and OverviewView expose trends evaluated_at and Trends receipt (reconciled with FIAB-1304)", async () => {
  const trends = makeTrends("1h", "2026-12-21T10:06:00Z", 4);
  trends.read_receipt = {
    request_id: "trend-req-77",
    audit_event_id: "trend-aud-77",
    received_at: "2026-12-21T10:06:00Z",
  };
  const journalApi = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: [mkEv(1)],
      next_cursor: null,
      live_cursor: null,
      read_receipt: { request_id: "page-req-1", audit_event_id: "page-aud-1", received_at: "2026-12-21T10:00:00Z" },
    }),
    journalTrends: async () => trends,
  };
  const jUi = _track(shallowView("views/JournalView", "JournalView", { api: journalApi, context: trendsCtx, refreshSignal: 0 }, "fr"));
  jUi.render();
  const jNodes = await jUi.settle();
  assert.ok(
    jNodes.some((n) => Array.isArray(n.entries) && n.entries.some((e) => e.value === "trend-req-77")),
    "FIAB-1346: JournalView must display trends receipt",
  );
  assert.ok(
    jNodes.some((n) => Array.isArray(n.entries) && n.entries.some((e) => e.value === "page-req-1")),
    "FIAB-1346 + FIAB-1304: JournalView must also preserve page receipt",
  );

  // OverviewView with journalTrends fallback (no telemetry buckets)
  const ovApi = {
    readBudgetStopped: false,
    summary: async (win) => makeSummary(win, "2026-12-21T10:00:00Z", 10),
    journalTrends: async () => trends,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  const oUi = _track(shallowOverview(ovApi, "en"));
  oUi.render();
  const oNodes = await oUi.settle();
  assert.ok(
    oNodes.some((n) => Array.isArray(n.entries) && n.entries.some((e) => e.value === "trend-req-77")),
    "FIAB-1346: OverviewView must display trends receipt when chart uses journalTrends",
  );
});

test("FIAB-1347: JournalView ignores duplicate click on the currently loading trend period", async () => {
  const calls = [];
  let aborted = 0;
  let resolve6h;
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: [mkEv(1)],
      next_cursor: null,
      live_cursor: null,
      read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    }),
    journalTrends: (win, signal) => {
      calls.push(win);
      if (win === "6h") {
        signal.addEventListener("abort", () => { aborted += 1; });
        return new Promise((r) => { resolve6h = () => r(makeTrends("6h", "2026-12-21T10:00:00Z", 2)); });
      }
      return Promise.resolve(makeTrends(win, "2026-12-21T10:00:00Z", 1));
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: trendsCtx, refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  const btn6h = () => nodes.find((n) => n["data-testid"] === "journal-trend-6h");
  btn6h().onClick();
  nodes = ui.render();
  // Second click on same in-flight period 6h must be ignored
  btn6h().onClick();
  nodes = ui.render();
  assert.deepEqual(calls, ["1h", "6h"], "FIAB-1347: second click on in-flight 6h must not start duplicate read");
  assert.equal(aborted, 0, "FIAB-1347: in-flight 6h signal must not be aborted");
  resolve6h();
  await ui.settle();
});

test("FIAB-1348: OverviewView keeps auto-refresh interval alive across re-renders and avoids overlapping reads", async (t) => {
  const prevDoc = globalThis.document;
  globalThis.document = { visibilityState: "visible" };
  let intervalsCreated = 0;
  let lastCallback = null;
  t.mock.method(globalThis, "setInterval", (fn) => {
    intervalsCreated += 1;
    lastCallback = fn;
    return intervalsCreated;
  });
  t.mock.method(globalThis, "clearInterval", () => {});

  try {
    let summaryCalls = 0;
    let resolveInflight;
    const api = {
      readBudgetStopped: false,
      summary: () => {
        summaryCalls += 1;
        if (summaryCalls === 2) {
          return new Promise((r) => { resolveInflight = () => r(makeSummary("24h", "2026-12-21T10:02:00Z", 22)); });
        }
        return Promise.resolve(makeSummary("24h", "2026-12-21T10:00:00Z", 20));
      },
      journalTrends: async () => null,
      guardTelemetry: async () => null,
      pendingApprovals: async () => ({ items: [] }),
    };
    const ui = _track(shallowOverview(api, "fr"));
    ui.render();
    await ui.settle();
    const afterMount = intervalsCreated;
    // Re-rendering (e.g. parent clock tick) must NOT recreate interval
    ui.render();
    ui.render();
    assert.equal(intervalsCreated, afterMount, "FIAB-1348: re-renders must not reset auto-refresh timer");

    // Tick 1 starts read #2 (remains in-flight)
    lastCallback();
    assert.equal(summaryCalls, 2);
    // Tick 2 while read #2 is still in-flight must skip overlapping read
    lastCallback();
    assert.equal(summaryCalls, 2, "FIAB-1348: timer must skip when a read is already in flight");
    resolveInflight();
    await ui.settle();
  } finally {
    globalThis.document = prevDoc;
  }
});

test("FIAB-1349: OverviewView renders collapsible fleet launch groups and partial-list notice when groups_complete is false", async () => {
  const s = makeSummary("24h", "2026-12-21T10:00:00Z", 5);
  s.sections.workers = {
    status: "ready",
    data: {
      by_state: { running: "4" },
      quota_held: "4",
      runtime_inventory: "known",
      groups_complete: false,
      groups: [
        { runtime_kind: "docker", association: "registered", broker: { state: "current" }, by_state: { running: "3" }, quota_held: "3" },
        { runtime_kind: "kubernetes", association: "unregistered", broker: null, by_state: { running: "1" }, quota_held: "1" },
      ],
    },
  };
  const api = {
    readBudgetStopped: false,
    summary: async () => s,
    journalTrends: async () => null,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  for (const locale of ["fr", "en"]) {
    const ui = _track(shallowOverview(api, locale));
    ui.render();
    const nodes = await ui.settle();
    const all = textOf(nodes);
    assert.ok(
      all.includes(locale === "fr" ? "Flotte par groupe de lancement" : "Fleet by launch group"),
      `FIAB-1349 (${locale}): must render fleet launch group details`,
    );
    assert.ok(
      all.includes(locale === "fr" ? "Liste des groupes partielle." : "Partial list of groups."),
      `FIAB-1349 (${locale}): must warn when groups_complete is false`,
    );
    assert.ok(
      all.includes(locale === "fr" ? "Autorité non enregistrée" : "Unregistered authority"),
      `FIAB-1349 (${locale}): must label unregistered group authority`,
    );
  }
});

test("FIAB-1350: OverviewView distinguishes unknown worker inventory from zero connected workers", async () => {
  const s = makeSummary("24h", "2026-12-21T10:00:00Z", 5);
  s.sections.workers = {
    status: "ready",
    data: {
      by_state: { running: "0" },
      quota_held: "0",
      runtime_inventory: "unknown",
      groups_complete: true,
      groups: [],
    },
  };
  const api = {
    readBudgetStopped: false,
    summary: async () => s,
    journalTrends: async () => null,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  for (const [locale, expected] of [
    ["fr", "Nombre de workers connectés inconnu"],
    ["en", "Number of connected workers unknown"],
  ]) {
    const ui = _track(shallowOverview(api, locale));
    ui.render();
    const nodes = await ui.settle();
    assert.ok(textOf(nodes).includes(expected), `FIAB-1350 (${locale}): expected "${expected}"`);
  }
});

test("FIAB-1351: OverviewView expands and collapses received attention items beyond the first 6", async () => {
  const s = makeSummary("24h", "2026-12-21T10:00:00Z", 5);
  s.sections.attention = {
    status: "ready",
    data: {
      by_kind: { worker_oom_killed: "8" },
      items: Array.from({ length: 8 }, (_, i) => ({
        kind: "worker_oom_killed",
        subject_kind: "worker",
        subject_id: `w-${i + 1}`,
        at: `2026-12-21T10:00:0${i}Z`,
      })),
    },
  };
  const api = {
    readBudgetStopped: false,
    summary: async () => s,
    journalTrends: async () => null,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  const ui = _track(shallowOverview(api, "fr"));
  ui.render();
  let nodes = await ui.settle();
  const toggleBtn = () => nodes.find((n) => n["aria-expanded"] !== undefined && textOf([n]).includes("faits"));
  assert.ok(toggleBtn(), "FIAB-1351: expand button must render when > 6 attention items");
  assert.equal(toggleBtn()["aria-expanded"], false);
  assert.equal(nodes.filter((n) => n.tag === "li" && textOf([n]).includes("Worker #")).length, 6);

  toggleBtn().onClick();
  nodes = ui.render();
  assert.equal(nodes.filter((n) => n.tag === "li" && textOf([n]).includes("Worker #")).length, 8, "FIAB-1351: all 8 items must render when expanded");
});

test("R7-R007: JournalView Markdown export on current head keeps identical ISO date in filename and header", async (t) => {
  const prevDate = globalThis.Date;
  const prevBlob = globalThis.Blob;
  const prevDocument = globalThis.document;
  let calls = 0;
  const stamps = ["2026-12-31T23:59:59.999Z", "2027-01-01T00:00:00.001Z"];
  let downloaded = null;
  let capturedContent = "";

  class FakeDate extends prevDate {
    constructor(...args) {
      if (args.length === 0) super(stamps[Math.min(calls++, stamps.length - 1)]);
      else super(...args);
    }
  }
  globalThis.Date = FakeDate;
  globalThis.Blob = class { constructor(parts) { capturedContent = parts.join(""); } };
  t.mock.method(URL, "createObjectURL", () => "blob:md");
  t.mock.method(URL, "revokeObjectURL", () => {});
  globalThis.document = {
    createElement: () => ({ click() {}, remove() {}, set download(v) { downloaded = v; } }),
    body: { appendChild() {} },
  };
  try {
    const api = {
      readBudgetStopped: false,
      recentEvents: async () => ({
        items: [mkEv(1)],
        next_cursor: null,
        live_cursor: null,
        read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-31T23:00:00Z" },
      }),
    };
    const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
    ui.render();
    const nodes = await ui.settle();
    nodes.find((n) => n["data-testid"] === "journal-export-md").onSelect();
    assert.equal(downloaded, "ai-guard-journal-2026-12-31.md", "R7-R007: filename uses first ISO instant");
    assert.ok(capturedContent.includes("2026-12-31T23:59:59.999Z"), "R7-R007: header uses identical ISO instant");
  } finally {
    globalThis.Date = prevDate;
    globalThis.Blob = prevBlob;
    globalThis.document = prevDocument;
  }
});

test("FIAB-1473: OverviewView displays partial latency coverage and ActivityLatencyChart tooltip marks unmeasured active buckets", async () => {
  const telemetryPartial = {
    window: "24h",
    evaluated_at: "2026-12-21T10:00:00Z",
    read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    verdicts: { allow: 5, deny: 0, require_approval: 0 },
    latency_ms: { samples: 2, p50: 10.0, p95: 20.0 },
    egress: { active_grants: 0, blocked_count: 0 },
    kill_switches: { active_count: 0 },
    buckets: [
      { start_at: "2026-12-21T08:00:00Z", end_at: "2026-12-21T09:00:00Z", count: 2, allow: 2, deny: 0, require_approval: 0, p50_ms: 10.0, p95_ms: 20.0 },
      { start_at: "2026-12-21T09:00:00Z", end_at: "2026-12-21T10:00:00Z", count: 3, allow: 3, deny: 0, require_approval: 0, p50_ms: null, p95_ms: null },
    ],
  };
  const api = {
    readBudgetStopped: false,
    summary: async (win) => makeSummary(win, "2026-12-21T10:00:00Z", 5),
    journalTrends: async () => null,
    guardTelemetry: async () => telemetryPartial,
    pendingApprovals: async () => ({ items: [] }),
  };
  for (const locale of ["fr", "en"]) {
    const ui = _track(shallowOverview(api, locale));
    ui.render();
    const nodes = await ui.settle();
    assert.ok(
      textOf(nodes).includes(locale === "fr" ? "2/5 durées mesurées" : "2/5 measured durations"),
      `FIAB-1473 (${locale}): must report partial latency coverage`,
    );

    const chart = _track(shallowView("components/charts/ActivityLatencyChart", "ActivityLatencyChart", {
      showLatency: true,
      points: [
        { label: "08:00", rangeLabel: "08:00 – 09:00 UTC", allow: 2, deny: 0, review: 0, p50Ms: 10, p95Ms: 20 },
        { label: "09:00", rangeLabel: "09:00 – 10:00 UTC", allow: 3, deny: 0, review: 0, p50Ms: null, p95Ms: null },
      ],
    }, locale));
    const chartNodes = chart.render();
    const tooltip = chartNodes.find((n) => typeof n.content === "function");
    const tipTree = tooltip.content({
      active: true,
      payload: [{ payload: { label: "09:00", rangeLabel: "09:00 – 10:00 UTC", allow: 3, deny: 0, review: 0, p50Ms: null, p95Ms: null } }],
    });
    assert.ok(
      textOf(tipTree).includes(locale === "fr" ? "Durée non mesurée" : "Duration not measured"),
      `FIAB-1473 (${locale}): active unmeasured bucket tooltip must state unmeasured duration`,
    );
  }
});

test("FIAB-1474: OverviewView announces telemetry unavailability when chart falls back to journal trends", async () => {
  const api = {
    readBudgetStopped: false,
    summary: async (win) => makeSummary(win, "2026-12-21T10:00:00Z", 5),
    journalTrends: async (win) => makeTrends(win, "2026-12-21T10:00:00Z", 5),
    guardTelemetry: async () => { throw new Error("telemetry-503"); },
    pendingApprovals: async () => ({ items: [] }),
  };
  for (const [locale, expected] of [
    ["fr", "Télémétrie indisponible. Le graphique présente les événements du journal sans mesure de latence."],
    ["en", "Telemetry unavailable. The chart shows journal events without latency measurements."],
  ]) {
    const ui = _track(shallowOverview(api, locale));
    ui.render();
    const nodes = await ui.settle();
    assert.ok(textOf(nodes).includes(expected), `FIAB-1474 (${locale}): must announce telemetry fallback`);
  }
});

test("FIAB-1475: VerdictDistributionChart shows zero review when defined and omits unmeasured requireApproval", () => {
  const ui = _track(shallowView("components/charts/VerdictDistributionChart", "VerdictDistributionChart", {
    data: { allow: 10, deny: 2, requireApproval: 0, review: 0 },
  }, "fr"));
  const nodes = ui.render();
  const tones = nodes.map((n) => n["data-tone"]).filter(Boolean);
  assert.deepEqual(tones, ["allow", "review", "deny"], "FIAB-1475: journal source must show review=0 and hide unmeasured require_approval");
});

test("FIAB-1476: OverviewView shows loading status instead of unavailable while switching period", async () => {
  let resolve7d;
  const api = {
    readBudgetStopped: false,
    summary: (win) => {
      if (win === "7d") return new Promise((r) => { resolve7d = () => r(makeSummary("7d", "2026-12-21T10:00:00Z", 50)); });
      return Promise.resolve(makeSummary(win, "2026-12-21T10:00:00Z", 10));
    },
    journalTrends: async () => null,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  const ui = _track(shallowOverview(api, "fr"));
  ui.render();
  let nodes = await ui.settle();
  nodes.find((n) => n["data-testid"] === "overview-period-7d").onClick();
  nodes = ui.render();
  const statusLoading = nodes.find((n) => n.role === "status" && textOf([n]) === ui.t("loading"));
  assert.ok(statusLoading, "FIAB-1476: period switch must show loading status instead of unavailable");
  assert.ok(!nodes.some((n) => n.children === ui.t("unavailable")), "FIAB-1476: must not declare unavailable during period load");
  resolve7d();
  await ui.settle();
});

test("R8-R016: OverviewView latency KpiCard formats p50 and p95 with active locale matching tooltip", async () => {
  const telemetry = {
    window: "24h",
    evaluated_at: "2026-12-21T10:00:00Z",
    read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    verdicts: { allow: 5, deny: 0, require_approval: 0 },
    latency_ms: { samples: 5, p50: 1.5, p95: 1219.5 },
    egress: { active_grants: 0, blocked_count: 0 },
    kill_switches: { active_count: 0 },
    buckets: [],
  };
  const api = {
    readBudgetStopped: false,
    summary: async (win) => makeSummary(win, "2026-12-21T10:00:00Z", 5),
    journalTrends: async () => null,
    guardTelemetry: async () => telemetry,
    pendingApprovals: async () => ({ items: [] }),
  };
  const uiFr = _track(shallowOverview(api, "fr"));
  uiFr.render();
  const nodesFr = await uiFr.settle();
  const cardFr = nodesFr.find((n) => n.key === "latency");
  assert.ok(cardFr, "latency KpiCard must render");
  assert.equal(cardFr.value.replace(/\s+/gu, " "), "1 219,5 ms", "R8-R016 (fr): p95 must use French grouping & comma");
  assert.ok(cardFr.sublabel.includes("p50 1,5 ms"), `R8-R016 (fr): p50 got ${cardFr.sublabel}`);

  const uiEn = _track(shallowOverview(api, "en"));
  uiEn.render();
  const nodesEn = await uiEn.settle();
  const cardEn = nodesEn.find((n) => n.key === "latency");
  assert.equal(cardEn.value, "1,219.5 ms", "R8-R016 (en): p95 must use English grouping");
  assert.ok(cardEn.sublabel.includes("p50 1.5 ms"), `R8-R016 (en): p50 got ${cardEn.sublabel}`);
});
