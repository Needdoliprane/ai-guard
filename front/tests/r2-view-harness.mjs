// Real React scheduler + bilingual I18nProvider harness for permanent FIAB unit tests.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { compileFunction } from "node:vm";
import { setImmediate } from "node:timers/promises";
import ts from "typescript";
import React, { act } from "react";
import jsx from "react/jsx-runtime";
import { context, catalogue, uuid, secondUuid } from "./human-fixtures.mjs";
import { parseJournalTrends, TREND_WINDOWS } from "../src/journal-trends-model.ts";
import { parseHumanSummary } from "../src/summary-model.ts";

class Host {
  constructor(name, type = 1) {
    this.nodeName = name.toUpperCase();
    this.localName = name;
    this.tagName = this.nodeName;
    this.nodeType = type;
    this.ownerDocument = globalThis.document;
    this.childNodes = [];
    this.attrs = {};
    this.namespaceURI = "http://www.w3.org/1999/xhtml";
    this.style = { setProperty() {} };
    this.parentNode = null;
    this.raw = "";
    this.value = "";
    this.defaultValue = "";
    this.checked = false;
  }
  appendChild(c) { return this.insertBefore(c, null); }
  insertBefore(c, b) {
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this;
    this.childNodes.splice(b ? this.childNodes.indexOf(b) : this.childNodes.length, 0, c);
    return c;
  }
  removeChild(c) {
    this.childNodes.splice(this.childNodes.indexOf(c), 1);
    c.parentNode = null;
    return c;
  }
  setAttribute(n, v) { this.attrs[n] = String(v); }
  removeAttribute(n) { delete this.attrs[n]; }
  getAttribute(n) { return this.attrs[n] ?? null; }
  hasAttribute(n) { return n in this.attrs; }
  addEventListener() {}
  removeEventListener() {}
  focus() { globalThis.document.activeElement = this; }
  get firstChild() { return this.childNodes[0] ?? null; }
  get lastChild() { return this.childNodes.at(-1) ?? null; }
  get nextSibling() { return this.parentNode?.childNodes[this.parentNode.childNodes.indexOf(this) + 1] ?? null; }
  get textContent() { return this.raw + this.childNodes.map((n) => n.textContent).join(""); }
  set textContent(x) { this.raw = String(x); this.childNodes = []; }
  get nodeValue() { return this.raw; }
  set nodeValue(x) { this.raw = String(x); }
  get options() { return this.childNodes; }
}

function ensureDomHost() {
  if (globalThis.__aigR2DomReady) return;
  globalThis.document = new Host("#document", 9);
  globalThis.window = {
    document: globalThis.document,
    HTMLIFrameElement: class {},
    addEventListener() {},
    removeEventListener() {},
    location: { protocol: "file:" },
  };
  Object.assign(globalThis.document, {
    defaultView: globalThis.window,
    documentElement: new Host("html"),
    body: new Host("body"),
    createElement: (n) => new Host(n),
    createElementNS: (ns, n) => Object.assign(new Host(n), { namespaceURI: ns }),
    createTextNode: (v) => Object.assign(new Host("#text", 3), { nodeValue: v }),
    activeElement: null,
    visibilityState: "visible",
  });
  globalThis.document.activeElement = globalThis.document.body;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  globalThis.__aigR2DomReady = true;
}

const shallowCompiled = new Map();
function sourceModuleShallow(path, react, labels) {
  const file = new URL("../src/" + path + ".tsx", import.meta.url);
  const require = createRequire(file);
  if (!shallowCompiled.has(path)) {
    const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
    });
    shallowCompiled.set(path, compileFunction(outputText, ["exports", "require"]));
  }
  const result = {};
  shallowCompiled.get(path)(result, (spec) => {
    if (spec === "react") return react;
    if (spec === "lucide-react" || spec === "recharts") return new Proxy({}, { get: (_, key) => key });
    if (spec.endsWith("index.tsx")) return { useI18n: () => labels };
    if (spec.endsWith("Toast.tsx")) return { useToast: () => ({ error() {}, success() {} }) };
    if (spec.endsWith("RadixPrimitives.tsx")) return { DropdownMenu: {}, Tabs: {} };
    if (spec.endsWith("human-api.ts")) return require(spec);
    if (spec.endsWith("journal-store.ts")) return require(spec);
    if (spec.endsWith(".tsx")) return {};
    return require(spec);
  });
  return result;
}

export function localization(locale) {
  const hooks = {
    createContext: () => ({ Provider: "provider" }),
    useState: (x) => [x, () => {}],
    useCallback: (f) => f,
    useMemo: (f) => f(),
    useEffect: () => {},
  };
  return sourceModuleShallow("i18n/index", hooks).I18nProvider({ initialLocale: locale }).props.value;
}

export function collect(node, out = []) {
  if (Array.isArray(node)) node.forEach((v) => collect(v, out));
  else if (node?.props) {
    out.push({ ...node.props, tag: node.type, key: node.key });
    collect(node.props.children, out);
    collect(node.props.action, out);
  }
  return out;
}

export function textOf(node) {
  return Array.isArray(node)
    ? node.map(textOf).join("")
    : node?.props
      ? textOf(node.props.children)
      : node && typeof node === "object" && "children" in node
        ? textOf(node.children)
        : typeof node === "string" || typeof node === "number"
          ? String(node)
          : "";
}

export function shallowView(path, name, props, locale) {
  const state = [];
  const effects = [];
  let cursor = 0;
  function useState(initial) {
    const i = cursor++;
    if (!(i in state)) state[i] = typeof initial === "function" ? initial() : initial;
    return [state[i], (x) => { state[i] = typeof x === "function" ? x(state[i]) : x; }];
  }
  function useMemo(fn, deps) {
    const cell = useState({})[0];
    if (!cell.deps || !deps || cell.deps.length !== deps.length || deps.some((d, j) => !Object.is(d, cell.deps[j]))) {
      cell.value = fn();
      cell.deps = deps;
    }
    return cell.value;
  }
  const hooks = {
    memo: (f) => f,
    useState,
    useMemo,
    useRef: (v) => useState({ current: v })[0],
    useCallback: (f, d) => useMemo(() => f, d),
    useEffect: (fn, deps) => {
      const slot = useState({})[0];
      useMemo(() => effects.push(() => { slot.stop?.(); slot.stop = fn(); }), deps);
    },
  };
  const labels = localization(locale);
  const component = sourceModuleShallow(path, hooks, labels)[name];
  function render() {
    cursor = 0;
    const nodes = collect(component(props));
    for (const effect of effects.splice(0)) effect();
    return nodes;
  }
  return {
    render,
    t: labels.t,
    async settle() { await setImmediate(); return render(); },
    close() { for (const cell of state) cell?.stop?.(); },
  };
}

export const trendsCtx = {
  ...context("d".repeat(64)),
  operations: catalogue({
    journal_trends_read: ["granted", "own_and_shared", "available"],
    summary_read: ["granted", "own_and_shared", "available"],
  }),
};

export function summaryFrame(at) {
  return {
    version: 1,
    context_id: trendsCtx.id,
    authorization_version: trendsCtx.authorization_version,
    evaluated_at: at,
    read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: at },
  };
}

export function makeTrends(win, at, total = 1) {
  const n = TREND_WINDOWS[win].buckets;
  const ms = TREND_WINDOWS[win].minutes * 60000;
  const stamp = (i) => new Date(Date.parse(at) - (n - i) * ms).toISOString();
  return parseJournalTrends(
    {
      ...summaryFrame(at),
      window: win,
      time_basis: "received_at_utc",
      buckets: Array.from({ length: n }, (_, i) => ({
        start_at: stamp(i),
        end_at: stamp(i + 1),
        coverage: "complete",
        counts: { allow: total, deny: 0, review: 0, unspecified: 0 },
      })),
    },
    win,
  );
}

export function makeSummary(win, at, total = 20) {
  const none = { status: "not_granted" };
  const from = new Date(Date.parse(at) - ({ "24h": 1, "7d": 7, "30d": 30 }[win]) * 86400000).toISOString();
  return parseHumanSummary(
    {
      ...summaryFrame(at),
      mode: "personal",
      period: { window: win, from, to: at },
      consistency: "transaction_snapshot",
      sections: {
        resources: none,
        decisions: {
          status: "ready",
          coverage: "verified_journal",
          data: { by_outcome: { allow: String(total), deny: "0", review: "0" }, complete: true, oldest_counted_at: null },
        },
        workers: none,
        brokers: none,
        quota: none,
        usage: none,
        attention: none,
        memberships: none,
      },
    },
    { contextId: trendsCtx.id, authorizationVersion: trendsCtx.authorization_version },
  );
}

export function shallowOverview(api, locale) {
  const p = { api, context: trendsCtx, refreshSignal: 0, onboardingDismissed: true, onNavigate() {}, onAccessDoubt() {} };
  const ui = shallowView("views/OverviewView", "OverviewView", p, locale);
  return { ...ui, refresh: () => { p.refreshSignal++; return ui.render(); } };
}

const fullCompiled = new Map();
const wrappers = new Map();
function wrapped(name) {
  if (!wrappers.has(name)) {
    wrappers.set(name, ({ children, title, description, subtitle, action, ...props }) =>
      React.createElement("section", { "data-testid": props["data-testid"] }, title, subtitle, description, action, children),
    );
  }
  return wrappers.get(name);
}
const widget = new Proxy({}, { get: (_, key) => wrapped(key) });
const noopToast = { success() {}, error() {} };

function compiledFullView(path, hook, deps) {
  const file = new URL("../src/" + path + ".tsx", import.meta.url);
  const require = createRequire(file);
  if (!fullCompiled.has(path)) {
    const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
    });
    fullCompiled.set(path, compileFunction(outputText, ["exports", "require"]));
  }
  const result = {};
  fullCompiled.get(path)(result, (spec) => {
    if (spec === "react/jsx-runtime" && hook) return hook;
    if (spec.endsWith("/i18n/index.tsx")) return deps.i18n;
    if (spec.endsWith("/Toast.tsx")) return { useToast: () => noopToast };
    if (spec.endsWith("/Button.tsx")) return deps.button;
    if (spec.endsWith("/RelativeTime.tsx")) return deps.relative;
    if (spec.endsWith("/RadixPrimitives.tsx")) return { DropdownMenu: widget, Tabs: widget, ToggleSwitch: wrapped("ToggleSwitch") };
    if (spec.endsWith(".tsx")) return widget;
    if (spec === "lucide-react") return new Proxy({}, { get: () => () => null });
    return require(spec);
  });
  return result;
}

let fullDeps = null;
let createRootFn = null;

export async function renderView(name, props, locale) {
  return renderComponent("views", name, props, locale);
}

export async function renderComponent(folder, name, props, locale) {
  ensureDomHost();
  if (!createRootFn) {
    createRootFn = (await import("react-dom/client")).createRoot;
  }
  if (!fullDeps) {
    const i18n = compiledFullView("i18n/index", null, {});
    const button = compiledFullView("ui/Button", null, { i18n });
    const relative = compiledFullView("ui/RelativeTime", null, { i18n });
    fullDeps = { i18n, button, relative };
  }
  const host = new Host("div");
  const root = createRootFn(host);
  let nodes = [];
  let i18nValue;
  let seen = [];
  function observe(method) {
    return function create(type, p, key) {
      if (p) seen.push({ ...p, key, tag: typeof type === "string" ? type : undefined });
      return jsx[method](type, p, key);
    };
  }
  const module = compiledFullView(folder + "/" + name, { ...jsx, jsx: observe("jsx"), jsxs: observe("jsxs") }, fullDeps);
  function Route(p) {
    i18nValue = fullDeps.i18n.useI18n();
    seen = [];
    const tree = module[name](p);
    nodes = seen;
    return tree;
  }
  const draw = () =>
    root.render(React.createElement(fullDeps.i18n.I18nProvider, { initialLocale: locale }, React.createElement(Route, props)));
  const tick = async (fn) => act(async () => { fn?.(); await setImmediate(); });
  await tick(draw);
  return {
    get nodes() { return nodes; },
    get text() { return host.textContent; },
    get: (id) => nodes.find((p) => p["data-testid"] === id || p.dataTestId === id || p.key === id),
    do: tick,
    change: async (p) => tick(() => { Object.assign(props, p); draw(); }),
    locale: async (lang) => tick(() => i18nValue.setLocale(lang)),
    close: async () => tick(() => root.unmount()),
  };
}
