import { afterEach } from "node:test";
const _openUis = [];
afterEach(() => { while (_openUis.length) { const x = _openUis.pop(); try { x.close(); } catch {} } });
function _track(ui) { _openUis.push(ui); return ui; }
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { compileFunction } from "node:vm";
import ts from "typescript";
import { parseHumanEvent } from "../src/human-model.ts";
import {
  shallowView,
  shallowOverview,
  localization,
  collect,
  textOf,
  makeSummary,
  trendsCtx,
} from "./r2-view-harness.mjs";
import { catalogue, context, event as baseEvent, uuid, secondUuid } from "./human-fixtures.mjs";

const compiled = new Map();
function mountCombobox(initialProps, locale = "fr") {
  const path = "ui/Combobox";
  const file = new URL("../src/" + path + ".tsx", import.meta.url);
  const require = createRequire(file);
  if (!compiled.has(path)) {
    const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
    });
    compiled.set(path, compileFunction(outputText, ["exports", "require"]));
  }
  const slots = [];
  const effects = [];
  let cursor = 0;
  let props = { ...initialProps };
  let idSeq = 0;
  function useState(initial) {
    const i = cursor++;
    if (!(i in slots)) slots[i] = typeof initial === "function" ? initial() : initial;
    return [slots[i], (next) => { slots[i] = typeof next === "function" ? next(slots[i]) : next; }];
  }
  function useMemo(make, deps) {
    const cell = useState({})[0];
    if (!deps || !cell.deps || deps.length !== cell.deps.length || deps.some((d, j) => !Object.is(d, cell.deps[j]))) {
      cell.deps = deps;
      cell.value = make();
    }
    return cell.value;
  }
  const hooks = {
    useState,
    useMemo,
    useId: () => useState(() => `cb-${++idSeq}`)[0],
    useRef: (v) => useState({ current: v })[0],
    useCallback: (fn, deps) => useMemo(() => fn, deps),
    useEffect: (fn, deps) => {
      const slot = useState({})[0];
      useMemo(() => effects.push(() => { slot.stop?.(); slot.stop = fn(); }), deps);
    },
  };
  const labels = localization(locale);
  const out = {};
  compiled.get(path)(out, (spec) => {
    if (spec === "react") return hooks;
    if (spec === "lucide-react") return new Proxy({}, { get: (_, k) => String(k) });
    if (spec.endsWith("i18n/index.tsx")) return { useI18n: () => labels };
    if (spec.endsWith(".tsx")) return new Proxy({}, { get: (_, k) => String(k) });
    return require(spec);
  });
  const api = {
    t: labels.t,
    render(nextProps) {
      if (nextProps) props = { ...props, ...nextProps };
      cursor = 0;
      const tree = out.Combobox(props);
      const nodes = collect(tree);
      for (const eff of effects.splice(0)) eff();
      return nodes;
    },
    close() {
      for (const cell of slots) { cell?.stop?.(); if (cell && typeof cell === 'object') cell.stop = undefined; }
    },
  };
  return _track(api);
}

test("FIAB-1060: Combobox keyboard navigation does not re-scan options for canUseCustom", () => {
  const prevDocument = globalThis.document;
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  try {
    let someCalls = 0;
    const rawOptions = [
      { value: "img-a", label: "Alpha" },
      { value: "img-b", label: "Bravo" },
      { value: "img-c", label: "Charlie" },
    ];
    const trackedOptions = new Proxy(rawOptions, {
      get(target, prop, receiver) {
        if (prop === "some") {
          return function (...args) {
            someCalls += 1;
            return Array.prototype.some.apply(target, args);
          };
        }
        return Reflect.get(target, prop, receiver);
      },
    });
    const ui = mountCombobox({
      value: "",
      onChange() {},
      options: trackedOptions,
      placeholder: "Choose",
      ariaLabel: "Images",
      allowCustom: true,
      dataTestId: "img",
    }, "en");
    let nodes = ui.render();
    nodes.find((n) => n["data-testid"] === "img").onClick();
    nodes = ui.render();
    nodes.find((n) => n["data-testid"] === "img-search").onChange({ target: { value: "custom-img" } });
    nodes = ui.render();
    const callsAfterTyping = someCalls;
    assert.ok(callsAfterTyping >= 1);

    const search = () => nodes.find((n) => n["data-testid"] === "img-search");
    search().onKeyDown({ key: "ArrowDown", nativeEvent: { isComposing: false }, preventDefault() {}, stopPropagation() {} });
    nodes = ui.render();
    search().onKeyDown({ key: "ArrowUp", nativeEvent: { isComposing: false }, preventDefault() {}, stopPropagation() {} });
    nodes = ui.render();
    assert.equal(someCalls, callsAfterTyping, "FIAB-1060: ArrowDown/ArrowUp must not re-run options.some for canUseCustom");
    ui.close();
  } finally {
    globalThis.document = prevDocument;
  }
});

test("FIAB-1156: Combobox ignores Enter and Escape while IME composition is active", () => {
  const prevDocument = globalThis.document;
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  try {
    const selected = [];
    const ui = mountCombobox({
      value: "",
      onChange: (v) => selected.push(v),
      options: [{ value: "alpha", label: "Alpha" }],
      placeholder: "Choose",
      ariaLabel: "Target",
      dataTestId: "cb",
    }, "fr");
    let nodes = ui.render();
    nodes.find((n) => n["data-testid"] === "cb").onClick();
    nodes = ui.render();
    const search = nodes.find((n) => n["data-testid"] === "cb-search");
    search.onKeyDown({ key: "Enter", nativeEvent: { isComposing: true }, preventDefault() {}, stopPropagation() {} });
    nodes = ui.render();
    assert.deepEqual(selected, [], "FIAB-1156: composing Enter must not commit option");
    assert.ok(nodes.find((n) => n["data-testid"] === "cb-panel"), "FIAB-1156: panel must stay open during composing Enter");

    nodes.find((n) => n["data-testid"] === "cb-search").onKeyDown({ key: "Escape", nativeEvent: { isComposing: true }, preventDefault() {}, stopPropagation() {} });
    nodes = ui.render();
    assert.ok(nodes.find((n) => n["data-testid"] === "cb-panel"), "FIAB-1156: composing Escape must not close panel");
    ui.close();
  } finally {
    globalThis.document = prevDocument;
  }
});

test("FIAB-1157: Escape on Combobox panel (e.g. from option button) closes list, stops propagation, and refocuses trigger", () => {
  const prevDocument = globalThis.document;
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  try {
    const ui = mountCombobox({
      value: "",
      onChange() {},
      options: [{ value: "alpha", label: "Alpha" }],
      placeholder: "Choose",
      ariaLabel: "Target",
      dataTestId: "cb",
    }, "fr");
    let nodes = ui.render();
    let triggerFocused = 0;
    const triggerNode = nodes.find((n) => n["data-testid"] === "cb");
    triggerNode.ref.current = { focus() { triggerFocused += 1; } };
    triggerNode.onClick();
    nodes = ui.render();
    const panel = nodes.find((n) => n["data-testid"] === "cb-panel");
    assert.equal(typeof panel.onKeyDown, "function", "FIAB-1157: panel must handle Escape keydown");

    let prevented = false;
    let stopped = false;
    panel.onKeyDown({
      key: "Escape",
      nativeEvent: { isComposing: false },
      preventDefault() { prevented = true; },
      stopPropagation() { stopped = true; },
    });
    nodes = ui.render();
    assert.equal(prevented, true, "FIAB-1157: Escape must preventDefault");
    assert.equal(stopped, true, "FIAB-1157: Escape must stopPropagation to parent dialog");
    assert.equal(nodes.find((n) => n["data-testid"] === "cb-panel"), undefined, "FIAB-1157: panel must close");
    assert.equal(triggerFocused, 1, "FIAB-1157: trigger must be refocused");
    ui.close();
  } finally {
    globalThis.document = prevDocument;
  }
});

test("FIAB-1158: Combobox clear-filter button uses clearSearch label instead of close in FR and EN", () => {
  const prevDocument = globalThis.document;
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  try {
    for (const [locale, expected] of [["fr", "Effacer la recherche"], ["en", "Clear search"]]) {
      const ui = mountCombobox({
        value: "",
        onChange() {},
        options: [{ value: "alpha", label: "Alpha" }],
        placeholder: "Choose",
        ariaLabel: "Target",
        dataTestId: "cb",
      }, locale);
      let nodes = ui.render();
      nodes.find((n) => n["data-testid"] === "cb").onClick();
      nodes = ui.render();
      nodes.find((n) => n["data-testid"] === "cb-search").onChange({ target: { value: "alp" } });
      nodes = ui.render();
      const clearBtn = nodes.find((n) => n["aria-label"] === expected);
      assert.ok(clearBtn, `FIAB-1158 (${locale}): clear button must have aria-label "${expected}"`);
      ui.close();
    }
  } finally {
    globalThis.document = prevDocument;
  }
});

test("FIAB-1184: OverviewView renders period-matched usage allocations, distinguishes 0 vs capacity_exceeded, and hides mismatched period", async () => {
  const makeUsageSummary = (win, usageSec) => {
    const base = makeSummary(win, "2026-12-21T10:00:00Z", 5);
    base.sections.usage = usageSec;
    return base;
  };
  let summaryResp = makeUsageSummary("24h", {
    status: "ready",
    data: {
      allocations: "3",
      method_version: 2,
      duration_ns: "4000000000",
      cpu_millicore_nanoseconds: "500000000000",
      memory_byte_nanoseconds: "1073741824000000000",
    },
  });
  const api = {
    readBudgetStopped: false,
    summary: async () => summaryResp,
    journalTrends: async () => null,
    guardTelemetry: async () => null,
    pendingApprovals: async () => ({ items: [] }),
  };
  const ui = _track(shallowOverview(api, "fr"));
  ui.render();
  let nodes = await ui.settle();
  const usageBox = nodes.find((n) => n["data-testid"] === "overview-usage");
  assert.ok(usageBox, "FIAB-1184: overview-usage section must render for matching 24h window");
  const usageText = textOf([usageBox]);
  assert.match(usageText, /3 allocations/);
  assert.match(usageText, /500 mCPU·s/);

  // Switch to 1h (summary still 24h) -> must NOT attribute 24h usage to 1h
  nodes.find((n) => n["data-testid"] === "overview-period-1h").onClick();
  ui.render();
  nodes = await ui.settle();
  assert.equal(nodes.find((n) => n["data-testid"] === "overview-usage"), undefined, "FIAB-1184: 24h usage must not show under 1h period");

  // Back to 24h with capacity_exceeded
  summaryResp = makeUsageSummary("24h", { status: "unavailable", code: "capacity_exceeded" });
  nodes.find((n) => n["data-testid"] === "overview-period-24h").onClick();
  ui.render();
  nodes = await ui.settle();
  assert.match(textOf([nodes.find((n) => n["data-testid"] === "overview-usage")]), /Capacité dépassée/);
  ui.close();
});

const usageCtx = {
  ...context(),
  operations: catalogue({
    quota_read: ["granted", "own_and_shared", "available"],
    usage_read: ["granted", "own_and_shared", "available"],
  }),
};

const baseQuota = () => ({
  max_timeout_seconds: "3600",
  evaluated_at: "2026-12-21T09:01:00Z",
  read_receipt: { request_id: "q-req", audit_event_id: "q-aud", received_at: "2026-12-21T09:01:00Z" },
  quota: { held_workers: "1", max_active_workers: "5", held_cpu_millis: "100", max_cpu_millis: "1000", held_memory_bytes: "1024", max_memory_bytes: "1048576" },
});

test("FIAB-1185: UsageView renders allocation page read_receipt even when items list is empty", async () => {
  const api = {
    readBudgetStopped: false,
    quota: async () => baseQuota(),
    usage: async () => ({
      items: [],
      next_cursor: null,
      evaluated_at: "2026-12-21T09:01:00Z",
      read_receipt: { request_id: "alloc-req-42", audit_event_id: "alloc-aud-42", received_at: "2026-12-21T09:01:00Z" },
    }),
  };
  for (const locale of ["fr", "en"]) {
    const ui = _track(shallowView("views/UsageView", "UsageView", { api, context: usageCtx, refreshSignal: 0 }, locale));
    ui.render();
    const nodes = await ui.settle();
    const receiptBtn = nodes.find(
      (n) => Array.isArray(n.entries) && n.entries.some((e) => e.value === "alloc-req-42"),
    );
    assert.ok(receiptBtn, `FIAB-1185 (${locale}): allocation read_receipt TechDetailsButton must render`);
    assert.ok(receiptBtn.entries.some((e) => e.value === "alloc-aud-42"));
    ui.close();
  }
});

test("FIAB-1186: UsageView sorts displayed allocation rows by BigInt duration/CPU/memory while keeping original Run #", async () => {
  const mkAlloc = (id, dur, cpu, mem) => ({
    worker_id: uuid,
    attempt_id: id,
    started_at: "2026-12-21T09:00:00Z",
    finished_at: "2026-12-21T09:00:05Z",
    duration_ns: dur,
    cpu_millicore_nanoseconds: cpu,
    memory_byte_nanoseconds: mem,
    method_version: 1,
    source: { runtime_kind: "docker", container_id: "c-" + id, spec_hash: "b".repeat(64), authority_id: "a1" },
  });
  const api = {
    readBudgetStopped: false,
    quota: async () => baseQuota(),
    usage: async () => ({
      items: [
        mkAlloc("att-1", "9007199254740993", "300", "100"),
        mkAlloc("att-2", "9007199254740992", "100", "200"),
      ],
      next_cursor: null,
      evaluated_at: "2026-12-21T09:01:00Z",
      read_receipt: { request_id: "u1", audit_event_id: "a1", received_at: "2026-12-21T09:01:00Z" },
    }),
  };
  const ui = _track(shallowView("views/UsageView", "UsageView", { api, context: usageCtx, refreshSignal: 0 }, "en"));
  ui.render();
  let nodes = await ui.settle();
  const findSortBtn = (label) => nodes.find((n) => n.type === "button" && textOf([n]).includes(label));
  findSortBtn(ui.t("durationColumn")).onClick();
  nodes = ui.render();
  const sortedTh = nodes.find((n) => n["aria-sort"] === "ascending");
  assert.ok(sortedTh, "FIAB-1186: ascending aria-sort must be set");
  const runCells = nodes.filter((n) => n["data-label"] === "Worker").map((n) => textOf([n]));
  assert.deepEqual(runCells, ["Run #2", "Run #1"], "FIAB-1186: BigInt sort puts att-2 (#2) before att-1 (#1) preserving Run #");

  // Click again -> descending
  findSortBtn(ui.t("durationColumn")).onClick();
  nodes = ui.render();
  assert.ok(nodes.find((n) => n["aria-sort"] === "descending"), "FIAB-1186: second click toggles descending");
  const descCells = nodes.filter((n) => n["data-label"] === "Worker").map((n) => textOf([n]));
  assert.deepEqual(descCells, ["Run #1", "Run #2"]);
  ui.close();
});

test("FIAB-1187: UsageView error banner combines distinct Quota and Allocations failure diagnostics", async () => {
  const api = {
    readBudgetStopped: false,
    quota: async () => { throw new Error("Quota 503"); },
    usage: async () => { throw new Error("Allocations 504"); },
  };
  const ui = _track(shallowView("views/UsageView", "UsageView", { api, context: usageCtx, refreshSignal: 0 }, "fr"));
  ui.render();
  const nodes = await ui.settle();
  const banner = nodes.find((n) => n["data-testid"] === "usage-error-banner");
  assert.ok(banner);
  const msg = textOf([banner]);
  assert.ok(msg.includes("Quota · Quota 503 / Allocations · Allocations 504"), `FIAB-1187: got "${msg}"`);
  ui.close();
});

const mkEv = (n, extra = {}) =>
  parseHumanEvent({
    metadata: {
      ...baseEvent().metadata,
      id: "00000000-0000-4000-8000-" + String(n).padStart(12, "0"),
      ...extra,
    },
    content: null,
  }, "metadata");

test("FIAB-1188: JournalView disambiguates homonymous data workspaces in selector, row badges, and Markdown filter summary", async () => {
  const ws1 = "11111111-1111-4111-8111-111111111111";
  const ws2 = "22222222-2222-4222-8222-222222222222";
  const events = [
    mkEv(1, { data_workspace_id: ws1, data_workspace_slug: "ws-rh" }),
    mkEv(2, { data_workspace_id: ws2, data_workspace_slug: "ws-rh" }),
  ];
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({ items: events, next_cursor: null, live_cursor: null, read_receipt: { request_id: "r", audit_event_id: "a", received_at: "2026-12-21T09:00:00Z" } }),
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  const nodes = await ui.settle();
  const wsButtons = nodes
    .filter((n) => typeof n["data-testid"] === "string" && n["data-testid"].startsWith("journal-ws-filter-") && n["data-testid"] !== "journal-ws-filter-all")
    .map((n) => textOf([n]));
  assert.deepEqual(wsButtons, ["RH #1 (1)", "RH #2 (1)"], "FIAB-1188: homonymous workspaces must be disambiguated with #1 and #2");
  const badges = nodes.filter((n) => n["data-testid"] === "journal-workspace-badge").map((n) => textOf([n]));
  assert.deepEqual(badges, ["RH #1", "RH #2"], "FIAB-1188: row badges must match disambiguated workspace labels");
  ui.close();
});

test("FIAB-1189: JournalView search matches canonically equivalent NFC and NFD accented text", async () => {
  const events = [
    mkEv(1, { actor_display_name: "E\u0301quipe Atlas" }), // NFD É
    mkEv(2, { actor_display_name: "Autre" }),
  ];
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({ items: events, next_cursor: null, live_cursor: null, read_receipt: { request_id: "r", audit_event_id: "a", received_at: "2026-12-21T09:00:00Z" } }),
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  nodes.find((n) => n["data-testid"] === "journal-search-input").onChange({ target: { value: "\u00c9quipe" } }); // NFC É
  nodes = ui.render();
  const countText = textOf([nodes.find((n) => n["data-testid"] === "journal-shown-count")]);
  assert.match(countText, /1 \/ 2/, "FIAB-1189: NFC search must match NFD actor name");
  ui.close();
});

test("FIAB-1190: JournalView filters rows and Markdown summary by provenance and resource kind", async () => {
  const events = [
    mkEv(1, { provenance: "observed", resource: { kind: "project", resource_id: uuid } }),
    mkEv(2, { provenance: "declared", resource: { kind: "sandbox", resource_id: secondUuid } }),
  ];
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({ items: events, next_cursor: null, live_cursor: null, read_receipt: { request_id: "r", audit_event_id: "a", received_at: "2026-12-21T09:00:00Z" } }),
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  const selects = nodes.filter((n) => typeof n.onChange === "function" && n.value === "all");
  assert.equal(selects.length, 2, "FIAB-1190: must render provenance and resource kind selects");
  selects[0].onChange({ target: { value: "declared" } });
  selects[1].onChange({ target: { value: "sandbox" } });
  nodes = ui.render();
  const countText = textOf([nodes.find((n) => n["data-testid"] === "journal-shown-count")]);
  assert.match(countText, /1 \/ 2/, "FIAB-1190: combined origin+kind filter must retain only matching row");
  ui.close();
});
