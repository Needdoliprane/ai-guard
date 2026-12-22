import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { compileFunction } from "node:vm";
import ts from "typescript";
import { localization, collect, textOf } from "./r2-view-harness.mjs";

const compiled = new Map();
function loadComponent(path, react, locale = "en") {
  const file = new URL("../src/" + path + ".tsx", import.meta.url);
  const require = createRequire(file);
  if (!compiled.has(path)) {
    const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
    });
    compiled.set(path, compileFunction(outputText, ["exports", "require"]));
  }
  const labels = localization(locale);
  const out = {};
  compiled.get(path)(out, (spec) => {
    if (spec === "react") return react;
    if (spec === "lucide-react") return new Proxy({}, { get: (_, k) => String(k) });
    if (spec.endsWith("i18n/index.tsx")) return { useI18n: () => labels };
    if (spec.endsWith("Toast.tsx")) return { useToast: () => ({ success() {}, error() {}, info() {} }) };
    if (spec.endsWith("Dialog.tsx")) return { NativeDialog: ({ children, footer, open }) => (open ? [children, footer] : null) };
    if (spec.endsWith(".tsx")) return new Proxy({}, { get: (_, k) => String(k) });
    return require(spec);
  });
  return out;
}

function mountHookComponent(path, exportName, initialProps, locale = "en") {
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
    useId: () => useState(() => `id-${++idSeq}`)[0],
    useRef: (v) => useState({ current: v })[0],
    useCallback: (fn, deps) => useMemo(() => fn, deps),
    useEffect: (fn, deps) => {
      const slot = useState({})[0];
      useMemo(() => effects.push(() => { slot.stop?.(); slot.stop = fn(); }), deps);
    },
  };
  let mod = loadComponent(path, hooks, locale);
  function render(nextProps, nextLocale) {
    if (nextProps) props = { ...props, ...nextProps };
    if (nextLocale && nextLocale !== locale) {
      locale = nextLocale;
      mod = loadComponent(path, hooks, locale);
    }
    cursor = 0;
    const tree = mod[exportName](props);
    const nodes = collect(tree);
    for (const n of [...nodes]) {
      if (n.footer) collect(n.footer, nodes);
    }
    for (const effect of effects.splice(0)) effect();
    return nodes;
  }
  function close() {
    for (const cell of slots) cell?.stop?.();
  }
  return { render, close };
}

test("FIAB-661: Combobox restores focus to trigger on Escape, Enter option, and Enter custom value", () => {
  const docListeners = new Map();
  const prevDocument = globalThis.document;
  globalThis.document = {
    addEventListener: (type, fn) => docListeners.set(type, fn),
    removeEventListener: (type) => docListeners.delete(type),
  };
  try {
    const changes = [];
    const options = [
      { value: "alpha", label: "Alpha" },
      { value: "bravo", label: "Bravo" },
    ];
    const ui = mountHookComponent("ui/Combobox", "Combobox", {
      value: "alpha",
      onChange: (v) => changes.push(v),
      options,
      placeholder: "Pick",
      ariaLabel: "Target",
      allowCustom: true,
      dataTestId: "cb",
    });

    let triggerFocusCount = 0;
    const fakeTrigger = { focus: () => { triggerFocusCount += 1; } };
    const attachTriggerRef = (nodes) => {
      const trigger = nodes.find((n) => n["data-testid"] === "cb");
      if (trigger?.ref && typeof trigger.ref === "object") trigger.ref.current = fakeTrigger;
      return trigger;
    };

    // 1. Escape closes and refocuses trigger
    let nodes = ui.render();
    let trigger = attachTriggerRef(nodes);
    assert.ok(trigger.ref, "FIAB-661: trigger button must attach triggerRef");
    trigger.onClick();
    nodes = ui.render();
    attachTriggerRef(nodes);
    const searchEsc = nodes.find((n) => n["data-testid"] === "cb-search");
    searchEsc.onKeyDown({ key: "Escape", preventDefault() {}, stopPropagation() {} });
    nodes = ui.render();
    assert.equal(triggerFocusCount, 1, "Escape must return focus to trigger");
    assert.equal(nodes.find((n) => n["data-testid"] === "cb")["aria-expanded"], false);

    // 2. Enter selects Bravo and refocuses trigger
    attachTriggerRef(nodes).onClick();
    nodes = ui.render();
    attachTriggerRef(nodes);
    let search = nodes.find((n) => n["data-testid"] === "cb-search");
    search.onKeyDown({ key: "ArrowDown", preventDefault() {} });
    nodes = ui.render();
    search = nodes.find((n) => n["data-testid"] === "cb-search");
    search.onKeyDown({ key: "Enter", preventDefault() {} });
    nodes = ui.render();
    assert.equal(changes.at(-1), "bravo");
    assert.equal(triggerFocusCount, 2, "Enter option must return focus to trigger");

    // 3. Enter commits custom value Delta and refocuses trigger
    attachTriggerRef(nodes).onClick();
    nodes = ui.render();
    attachTriggerRef(nodes);
    search = nodes.find((n) => n["data-testid"] === "cb-search");
    search.onChange({ target: { value: "Delta" } });
    nodes = ui.render();
    search = nodes.find((n) => n["data-testid"] === "cb-search");
    search.onKeyDown({ key: "Enter", preventDefault() {} });
    nodes = ui.render();
    assert.equal(changes.at(-1), "Delta");
    assert.equal(triggerFocusCount, 3, "Enter custom value must return focus to trigger");

    // 4. Outside mousedown closes WITHOUT refocusing trigger
    attachTriggerRef(nodes).onClick();
    nodes = ui.render();
    const rootDiv = nodes[0];
    rootDiv.ref.current = { contains: () => false };
    docListeners.get("mousedown")?.({ target: {} });
    nodes = ui.render();
    assert.equal(triggerFocusCount, 3, "Outside click must NOT steal focus back to trigger");
    ui.close();
  } finally {
    globalThis.document = prevDocument;
  }
});

test("FIAB-662: CommandPaletteModal ignores Enter and Arrow keys during IME composition", () => {
  let closed = 0;
  const selected = [];
  const actions = [
    { id: "boreal", label: "Boréal", group: "Nav", onSelect: () => selected.push("boreal") },
    { id: "cedre", label: "Cèdre", group: "Nav", onSelect: () => selected.push("cedre") },
    { id: "delta", label: "Delta", group: "Nav", onSelect: () => selected.push("delta") },
  ];
  const ui = mountHookComponent("components/CommandPaletteModal", "CommandPaletteModal", {
    open: true,
    onClose: () => { closed += 1; },
    actions,
  });

  let nodes = ui.render();
  let input = nodes.find((n) => n["data-testid"] === "palette-search-input");
  let prevented = false;
  input.onKeyDown({ key: "ArrowDown", nativeEvent: { isComposing: true }, preventDefault() { prevented = true; } });
  nodes = ui.render();
  assert.equal(prevented, false, "ArrowDown during composition must be ignored");
  assert.equal(nodes.find((n) => n["data-testid"] === "palette-search-input")["aria-activedescendant"], "palette-opt-boreal");

  input = nodes.find((n) => n["data-testid"] === "palette-search-input");
  input.onKeyDown({ key: "Enter", nativeEvent: { isComposing: true }, preventDefault() { prevented = true; } });
  nodes = ui.render();
  assert.equal(closed, 0, "Enter during composition must NOT close palette");
  assert.deepEqual(selected, [], "Enter during composition must NOT invoke onSelect");

  // Ordinary Enter afterwards runs the single active command
  input = nodes.find((n) => n["data-testid"] === "palette-search-input");
  input.onKeyDown({ key: "Enter", nativeEvent: { isComposing: false }, preventDefault() {} });
  assert.equal(closed, 1);
  assert.deepEqual(selected, ["boreal"]);
  ui.close();
});

test("FIAB-664: Combobox closes without refocusing or changing value when focus leaves container", () => {
  const prevDocument = globalThis.document;
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  try {
    let changes = 0;
    let triggerFocusCount = 0;
    const ui = mountHookComponent("ui/Combobox", "Combobox", {
      value: "alpha",
      onChange: () => { changes += 1; },
      options: [{ value: "alpha", label: "Alpha" }, { value: "bravo", label: "Bravo" }],
      placeholder: "Pick",
      ariaLabel: "Target",
      dataTestId: "cb",
    });

    let nodes = ui.render();
    const trigger = nodes.find((n) => n["data-testid"] === "cb");
    if (trigger?.ref && typeof trigger.ref === "object") trigger.ref.current = { focus: () => { triggerFocusCount += 1; } };
    trigger.onClick();
    nodes = ui.render();
    assert.equal(nodes.find((n) => n["data-testid"] === "cb")["aria-expanded"], true);

    const container = nodes[0];
    assert.equal(typeof container.onBlur, "function", "FIAB-664: container must observe blur leaving the combobox");

    const insideOption = { id: "opt" };
    const outsideButton = { id: "outside" };
    const fakeContainer = { contains: (target) => target === insideOption };

    // Focus moving to an internal option keeps menu open
    container.onBlur({ currentTarget: fakeContainer, relatedTarget: insideOption });
    nodes = ui.render();
    assert.equal(nodes.find((n) => n["data-testid"] === "cb")["aria-expanded"], true);

    // Focus moving to an outside button closes without refocusing or changing selection
    nodes[0].onBlur({ currentTarget: fakeContainer, relatedTarget: outsideButton });
    nodes = ui.render();
    assert.equal(nodes.find((n) => n["data-testid"] === "cb")["aria-expanded"], false);
    assert.equal(changes, 0);
    assert.equal(triggerFocusCount, 0);
    ui.close();
  } finally {
    globalThis.document = prevDocument;
  }
});

test("FIAB-716: PersistentSessionWizardModal preserves step and selection on identical re-emitted catalog or locale switch", () => {
  const capsA = {
    features: { persistent_sessions_enabled: true },
    catalog: {
      worker_images: [
        { image: "standard:1", label: "Standard", source: "default" },
        { image: "graph:1", label: "Graph", source: "configured" },
      ],
      ai_providers: [
        { id: "prov-a", label_fr: "Fournisseur A", label_en: "Provider A", models: ["m1"], auth_mode: "api_key" },
      ],
    },
  };
  const capsReordered = {
    features: { persistent_sessions_enabled: true },
    catalog: {
      worker_images: [
        { image: "graph:1", label: "Graphe", source: "configured" },
        { image: "standard:1", label: "Standard EN", source: "default" },
      ],
      ai_providers: [
        { id: "prov-a", label_fr: "Fournisseur A2", label_en: "Provider A2", models: ["m1"], auth_mode: "api_key" },
      ],
    },
  };
  const capsChanged = {
    features: { persistent_sessions_enabled: true },
    catalog: {
      worker_images: [
        { image: "new-img:2", label: "New", source: "configured" },
      ],
      ai_providers: [
        { id: "prov-a", label_fr: "Fournisseur A", label_en: "Provider A", models: ["m1"], auth_mode: "api_key" },
      ],
    },
  };
  const ui = mountHookComponent("components/PersistentSessionWizardModal", "PersistentSessionWizardModal", {
    open: true,
    onClose() {},
    api: {},
    capabilities: capsA,
    onLaunched() {},
  }, "fr");

  // Open on step 1, choose graph:1, advance to step 2
  let nodes = ui.render();
  nodes = ui.render();
  const imgCombo = nodes.find((n) => n.dataTestId === "ps-wizard-image-combobox");
  assert.ok(imgCombo);
  imgCombo.onChange("graph:1");
  nodes = ui.render();
  const nextBtn = nodes.find((n) => n["data-testid"] === "ps-wizard-next-btn");
  nextBtn.onClick();
  nodes = ui.render();
  assert.ok(nodes.find((n) => n["data-testid"] === "ps-wizard-launch-btn"), "Wizard must be at step 2");

  // Re-emit identical catalog in different order AND switch locale -> step 2 and graph:1 preserved
  nodes = ui.render({ capabilities: capsReordered }, "en");
  nodes = ui.render();
  assert.ok(nodes.find((n) => n["data-testid"] === "ps-wizard-launch-btn"), "FIAB-716: step 2 must survive identical reordered catalog & locale switch");
  // Navigate back to step 1 and verify imageRef is still "graph:1" (not reset to default)
  const backBtn = nodes.find((n) => typeof n.onClick === "function" && textOf(n.children).includes("Back"));
  assert.ok(backBtn);
  backBtn.onClick();
  nodes = ui.render();
  assert.equal(nodes.find((n) => n.dataTestId === "ps-wizard-image-combobox").value, "graph:1", "FIAB-716: selected image graph:1 must stay selected");
  nodes.find((n) => n["data-testid"] === "ps-wizard-next-btn").onClick();
  nodes = ui.render();
  assert.ok(nodes.find((n) => n["data-testid"] === "ps-wizard-launch-btn"));

  // Actually changing catalog options resets back to step 1 with new default
  nodes = ui.render({ capabilities: capsChanged }, "en");
  nodes = ui.render();
  assert.ok(nodes.find((n) => n["data-testid"] === "ps-wizard-next-btn"), "Real catalog change must reset wizard to step 1");
  assert.equal(nodes.find((n) => n.dataTestId === "ps-wizard-image-combobox").value, "new-img:2");
  ui.close();
});

test("FIAB-717: Combobox and CommandPaletteModal clamp active index when option list shrinks or grows from empty", () => {
  const prevDocument = globalThis.document;
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  try {
    // Part A: Combobox shrinks from 3 options to 1 while index was on 3rd option
    const picked = [];
    const cb = mountHookComponent("ui/Combobox", "Combobox", {
      value: "",
      onChange: (v) => picked.push(v),
      options: [
        { value: "one", label: "One" },
        { value: "two", label: "Two" },
        { value: "three", label: "Three" },
      ],
      placeholder: "Pick",
      ariaLabel: "Target",
      dataTestId: "cb",
    });
    let nodes = cb.render();
    nodes.find((n) => n["data-testid"] === "cb").onClick();
    nodes = cb.render();
    let search = nodes.find((n) => n["data-testid"] === "cb-search");
    search.onKeyDown({ key: "ArrowDown", preventDefault() {} });
    nodes = cb.render();
    search = nodes.find((n) => n["data-testid"] === "cb-search");
    search.onKeyDown({ key: "ArrowDown", preventDefault() {} });
    nodes = cb.render();
    // Shrink to 1 option
    nodes = cb.render({ options: [{ value: "only", label: "Only" }] });
    search = nodes.find((n) => n["data-testid"] === "cb-search");
    assert.match(search["aria-activedescendant"], /-opt-0$/, "FIAB-717: active descendant must clamp to index 0");
    search.onKeyDown({ key: "Enter", preventDefault() {} });
    assert.deepEqual(picked, ["only"], "FIAB-717: Enter must select the remaining single option");
    cb.close();

    // Part B: CommandPaletteModal empty list -> ArrowDown -> 1 action arrives -> Enter selects it
    const ran = [];
    const pal = mountHookComponent("components/CommandPaletteModal", "CommandPaletteModal", {
      open: true,
      onClose() {},
      actions: [],
    });
    let pNodes = pal.render();
    let pInput = pNodes.find((n) => n["data-testid"] === "palette-search-input");
    pInput.onKeyDown({ key: "ArrowDown", nativeEvent: { isComposing: false }, preventDefault() {} });
    pNodes = pal.render();
    pInput = pNodes.find((n) => n["data-testid"] === "palette-search-input");
    pInput.onKeyDown({ key: "Enter", nativeEvent: { isComposing: false }, preventDefault() {} });
    assert.deepEqual(ran, [], "Enter on empty palette does nothing");
    pNodes = pal.render({
      actions: [{ id: "first", label: "First", group: "G", onSelect: () => ran.push("first") }],
    });
    pInput = pNodes.find((n) => n["data-testid"] === "palette-search-input");
    assert.equal(pInput["aria-activedescendant"], "palette-opt-first");
    pInput.onKeyDown({ key: "Enter", nativeEvent: { isComposing: false }, preventDefault() {} });
    assert.deepEqual(ran, ["first"], "FIAB-717: Enter must select newly arrived first option without negative index");
    pal.close();
  } finally {
    globalThis.document = prevDocument;
  }
});
