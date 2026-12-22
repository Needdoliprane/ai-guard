import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { compileFunction } from "node:vm";
import ts from "typescript";
import { shallowView, collect, textOf, localization } from "./r2-view-harness.mjs";
import { catalogue, context, principal, resource, uuid, secondUuid } from "./human-fixtures.mjs";

const supCtx = {
  ...context(),
  operations: catalogue({
    workers_read: ["granted", "own_and_shared", "available"],
    brokers_read: ["granted", "own_and_shared", "available"],
    resources_read: ["granted", "own_and_shared", "available"],
  }),
};

function makeWorker(id, state, runtimeKind, displayName) {
  return {
    worker_id: id,
    session_id: secondUuid,
    request_id: uuid,
    attempt_id: secondUuid,
    revision: "1",
    state,
    runtime_kind: runtimeKind,
    display_name: displayName,
    cpu_millis: 500,
    memory_bytes: 536870912,
    network: { mode: "none" },
    observed_started_at: "2026-12-20T10:00:00Z",
    last_observation: { observed_at: "2026-12-20T10:01:00Z", oom_killed: false },
    allocation_inconsistent: false,
  };
}

function makeBroker(id, incarnationId, hbIncarnationId, receivedAt, runtimes = ["docker", "podman"]) {
  return {
    broker_id: id,
    incarnation_id: incarnationId,
    grant_revision: "1",
    heartbeat_revision: "2",
    state: "current",
    display_name: `Broker ${id.slice(0, 4)}`,
    not_after: "2099-01-01T00:00:00Z",
    authorities: runtimes.map((runtime_kind) => ({ runtime_kind })),
    last_heartbeat: receivedAt
      ? { incarnation_id: hbIncarnationId, received_at: receivedAt }
      : null,
  };
}

test("FIAB-718: SupervisionView displays visible/loaded counts and distinguishes empty filter match from empty registry", async () => {
  for (const locale of ["fr", "en"]) {
    const workers = [
      makeWorker("11111111-1111-4111-8111-111111111111", "running", "docker", "Alpha"),
      makeWorker("22222222-2222-4222-8222-222222222222", "terminal", "podman", "Bravo"),
      makeWorker("33333333-3333-4333-8333-333333333333", "running", "kubernetes", "Charlie"),
    ];
    const brokers = [
      makeBroker("aaaa1111-1111-4111-8111-111111111111", "inc-1", "inc-1", "2026-12-20T10:00:00Z"),
      makeBroker("bbbb2222-2222-4222-8222-222222222222", "inc-2", "inc-2", "2026-12-20T10:00:00Z"),
      makeBroker("cccc3333-3333-4333-8333-333333333333", "inc-3", "inc-3", "2026-12-20T10:00:00Z"),
    ];
    const resources = [
      { ...resource("44444444-4444-4444-8444-444444444444"), display_name: "Atlas" },
      { ...resource("55555555-5555-4555-8555-555555555555"), display_name: "Boreal" },
      { ...resource("66666666-6666-4666-8666-666666666666"), display_name: "Cedre" },
    ];
    const ui = shallowView("views/SupervisionView", "SupervisionView", {
      api: {
        workers: async () => ({ items: workers, next_cursor: null }),
        brokers: async () => ({ items: brokers, next_cursor: null }),
        resources: async () => ({ items: resources, next_cursor: null }),
      },
      context: supCtx,
      principal,
      refreshSignal: 0,
    }, locale);

    ui.render();
    let nodes = await ui.settle();
    const search = nodes.find((n) => n["data-testid"] === "supervision-search-input");

    // Partial match (1 of 3)
    search.onChange({ target: { value: "Alpha" } });
    nodes = ui.render();
    const workersTabText = textOf(nodes.find((n) => n["data-testid"] === "supervision-tab-workers")?.children);
    assert.ok(
      workersTabText.includes(locale === "fr" ? "1 sur 3 chargés" : "1 of 3 loaded"),
      `FIAB-718 (${locale}): expected 1 of 3 loaded in tab, got ${workersTabText}`,
    );

    // Zero matches -> must NOT show empty registry titles, must show noMatch
    nodes.find((n) => n["data-testid"] === "supervision-search-input").onChange({ target: { value: "zzz-nomatch" } });
    nodes = ui.render();
    const zeroTabText = textOf(nodes.find((n) => n["data-testid"] === "supervision-tab-workers")?.children);
    assert.ok(zeroTabText.includes(locale === "fr" ? "0 sur 3 chargés" : "0 of 3 loaded"));
    const allText = nodes.map((n) => textOf(n.children)).join(" ");
    const expectedNoMatch = locale === "fr"
      ? "Aucune correspondance parmi les lignes chargées."
      : "No match among the loaded rows.";
    assert.ok(allText.includes(expectedNoMatch), `FIAB-718 (${locale}): missing noMatch notice`);
    assert.ok(!nodes.some((n) => n.title === ui.t("noWorkersTitle")), "Must not announce empty worker registry");
    assert.ok(!nodes.some((n) => n.title === ui.t("noBrokersTitle")), "Must not announce empty broker registry");
    assert.ok(!nodes.some((n) => n.title === ui.t("noResourcesTitle")), "Must not announce empty resource registry");
    ui.close();
  }
});

test("FIAB-719: SupervisionView search matches non-contiguous multi-term queries and secondary broker engines", async () => {
  const workers = [
    makeWorker("11111111-1111-4111-8111-111111111111", "running", "podman", "Worker Nord"),
  ];
  const brokers = [
    makeBroker("aaaa1111-1111-4111-8111-111111111111", "inc-1", "inc-1", "2026-12-20T10:00:00Z", ["docker", "kubernetes"]),
  ];
  const resources = [
    { ...resource("44444444-4444-4444-8444-444444444444"), resource: { kind: "project", resource_id: "44444444-4444-4444-8444-444444444444" }, display_name: "Atlas" },
  ];
  const ui = shallowView("views/SupervisionView", "SupervisionView", {
    api: {
      workers: async () => ({ items: workers, next_cursor: null }),
      brokers: async () => ({ items: brokers, next_cursor: null }),
      resources: async () => ({ items: resources, next_cursor: null }),
    },
    context: supCtx,
    principal,
    refreshSignal: 0,
  }, "en");

  ui.render();
  let nodes = await ui.settle();

  // Multi-term non-contiguous resource query: "project Atlas"
  nodes.find((n) => n["data-testid"] === "supervision-search-input").onChange({ target: { value: "project Atlas" } });
  nodes = ui.render();
  const resTab = textOf(nodes.find((n) => n["data-testid"] === "supervision-tab-resources")?.children);
  assert.ok(resTab.includes("1 of 1"), `FIAB-719: "project Atlas" must match resource Atlas (got ${resTab})`);

  // Multi-term reordered worker state + runtime: "podman running"
  nodes.find((n) => n["data-testid"] === "supervision-search-input").onChange({ target: { value: "podman running" } });
  nodes = ui.render();
  const wTab = textOf(nodes.find((n) => n["data-testid"] === "supervision-tab-workers")?.children);
  assert.ok(wTab.includes("1 of 1"), `FIAB-719: "podman running" must match worker (got ${wTab})`);

  // Secondary broker runtime engine: "kubernetes current"
  nodes.find((n) => n["data-testid"] === "supervision-search-input").onChange({ target: { value: "kubernetes current" } });
  nodes = ui.render();
  const bTab = textOf(nodes.find((n) => n["data-testid"] === "supervision-tab-brokers")?.children);
  assert.ok(bTab.includes("1 of 1"), `FIAB-719: broker secondary engine "kubernetes" must match (got ${bTab})`);
  ui.close();
});

test("FIAB-724: SupervisionView flags previous-incarnation heartbeat and never substitutes not_after when heartbeat is absent", async () => {
  const prevIncBroker = makeBroker("aaaa1111-1111-4111-8111-111111111111", "inc-new", "inc-old", "2026-12-20T09:00:00Z");
  const noHbBroker = makeBroker("bbbb2222-2222-4222-8222-222222222222", "inc-2", "inc-2", null);

  for (const locale of ["fr", "en"]) {
    const ui = shallowView("views/SupervisionView", "SupervisionView", {
      api: {
        workers: async () => ({ items: [], next_cursor: null }),
        brokers: async () => ({ items: [prevIncBroker, noHbBroker], next_cursor: null }),
        resources: async () => ({ items: [], next_cursor: null }),
      },
      context: supCtx,
      principal,
      refreshSignal: 0,
    }, locale);

    ui.render();
    let nodes = await ui.settle();
    const expectedPrevLabel = locale === "fr"
      ? "Heartbeat d’une ancienne incarnation"
      : "Heartbeat from a previous incarnation";

    // Table cell must mention previous incarnation
    const hbCells = nodes.filter((n) => n["data-label"] === "Heartbeat");
    assert.ok(
      textOf(hbCells[0]?.children).includes(expectedPrevLabel),
      `FIAB-724 (${locale}): broker cell must indicate previous incarnation`,
    );

    // Inspect broker 1 (previous incarnation): drawer reason includes previous incarnation notice
    const inspectBtns = nodes.filter((n) => typeof n.onClick === "function" && textOf(n.children) === ui.t("inspect"));
    inspectBtns[0].onClick();
    nodes = ui.render();
    let drawer = nodes.find((n) => n.dataTestId === "supervision-inspection-drawer");
    assert.ok(drawer.summary.reason.includes(expectedPrevLabel));
    assert.equal(drawer.summary.timestampIso, "2026-12-20T09:00:00Z");

    // Inspect broker 2 (no heartbeat): timestampIso must be null, NOT not_after!
    inspectBtns[1].onClick();
    nodes = ui.render();
    drawer = nodes.find((n) => n.dataTestId === "supervision-inspection-drawer");
    assert.equal(drawer.summary.timestampIso, null, "FIAB-724: missing heartbeat must yield null timestampIso, never not_after");
    assert.ok(drawer.summary.reason.includes("2099-01-01T00:00:00Z"), "Expiration remains in reason");
    ui.close();
  }
});

function mountToastProvider(t, locale = "fr") {
  const file = new URL("../src/ui/Toast.tsx", import.meta.url);
  const require = createRequire(file);
  const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  });
  const slots = [];
  const effects = [];
  let cursor = 0;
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
  let ctxValue = null;
  const hooks = {
    createContext: () => ({ Provider: ({ value, children }) => { ctxValue = value; return children; } }),
    useContext: () => ctxValue,
    useState,
    useMemo,
    useRef: (v) => useState({ current: v })[0],
    useCallback: (fn, deps) => useMemo(() => fn, deps),
    useEffect: (fn, deps) => {
      const slot = useState({})[0];
      useMemo(() => effects.push(() => { slot.stop?.(); slot.stop = fn(); }), deps);
    },
  };
  const labels = localization(locale);
  const mod = {};
  compileFunction(outputText, ["exports", "require"])(mod, (spec) => {
    if (spec === "react") return hooks;
    if (spec === "lucide-react") return new Proxy({}, { get: (_, k) => String(k) });
    if (spec.endsWith("i18n/index.tsx")) return { useI18n: () => labels };
    return require(spec);
  });
  const prevDoc = globalThis.document;
  const prevHtmlEl = globalThis.HTMLElement;
  globalThis.document = {};
  if (typeof globalThis.HTMLElement === "undefined") globalThis.HTMLElement = class {};
  function render() {
    cursor = 0;
    const tree = mod.ToastProvider({ children: null });
    ctxValue = tree.props.value;
    const nodes = collect(tree);
    for (const effect of effects.splice(0)) effect();
    return nodes;
  }
  function unmount() {
    for (const cell of slots) cell?.stop?.();
    globalThis.document = prevDoc;
    if (prevHtmlEl === undefined) delete globalThis.HTMLElement;
    else globalThis.HTMLElement = prevHtmlEl;
  }
  return { render, api: () => ctxValue, unmount };
}

test("FIAB-720: ToastProvider clear() cancels pending announcement timer and clears published live region", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const tp = mountToastProvider(t, "fr");
  try {
    let nodes = tp.render();
    tp.api().success("Ancien message FR");
    nodes = tp.render();

    // Clear BEFORE 20ms announcement timer fires
    tp.api().clear();
    nodes = tp.render();
    t.mock.timers.tick(50);
    nodes = tp.render();
    const statusRegion1 = nodes.find((n) => n.role === "status");
    assert.equal(textOf(statusRegion1?.children), "", "FIAB-720: pending announcement must not fire after clear()");

    // Push, let 20ms pass so announcement is published, then clear()
    tp.api().info("Message publié");
    nodes = tp.render();
    t.mock.timers.tick(25);
    nodes = tp.render();
    assert.equal(textOf(nodes.find((n) => n.role === "status")?.children), "Message publié");
    tp.api().clear();
    nodes = tp.render();
    assert.equal(textOf(nodes.find((n) => n.role === "status")?.children), "", "FIAB-720: published announcement must be cleared on clear()");
  } finally {
    tp.unmount();
  }
});

test("FIAB-721: ToastProvider keeps toast paused until BOTH pointer hover and keyboard focus have left", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const tp = mountToastProvider(t, "en");
  try {
    tp.render();
    tp.api().info("Important notice");
    let nodes = tp.render();
    const getToastCard = (ns) => ns.find((n) => typeof n.onMouseEnter === "function" && typeof n.onFocus === "function");
    let card = getToastCard(nodes);
    assert.ok(card, "toast card must be rendered");

    // Hover + Focus, then mouse leaves while focus stays -> must NOT auto-dismiss
    card.onMouseEnter();
    card.onFocus({ relatedTarget: null });
    card.onMouseLeave();
    t.mock.timers.tick(5000);
    nodes = tp.render();
    assert.ok(getToastCard(nodes), "FIAB-721: toast must stay visible while focused after pointer leaves");

    // Re-hover then blur while pointer stays -> must NOT auto-dismiss
    card = getToastCard(nodes);
    card.onMouseEnter();
    card.onBlur();
    t.mock.timers.tick(5000);
    nodes = tp.render();
    assert.ok(getToastCard(nodes), "FIAB-721: toast must stay visible while hovered after focus leaves");

    // Now pointer leaves as last pause cause -> auto-dismiss resumes after 3000ms
    getToastCard(nodes).onMouseLeave();
    t.mock.timers.tick(3100);
    nodes = tp.render();
    assert.equal(getToastCard(nodes), undefined, "FIAB-721: toast must auto-dismiss once both hover and focus have ended");
  } finally {
    tp.unmount();
  }
});
