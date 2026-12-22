import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { compileFunction } from "node:vm";
import ts from "typescript";

// Render one view with its real handlers. Child components are opaque, as in sessions-view.test.mjs.
export function view(path, name, props, toast = {}) {
  const file = new URL("../src/" + path + ".tsx", import.meta.url);
  const require = createRequire(file);
  const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  });
  const slots = [], effects = [];
  let i;
  function useState(initial) {
    const key = i++;
    if (!(key in slots)) slots[key] = typeof initial === "function" ? initial() : initial;
    return [slots[key], next => { slots[key] = typeof next === "function" ? next(slots[key]) : next; }];
  }
  function useMemo(make, deps) {
    const cell = useState({})[0];
    if (!deps || !cell.deps || deps.length !== cell.deps.length || deps.some((d, j) => !Object.is(d, cell.deps[j]))) {
      cell.deps = deps;
      cell.value = make();
    }
    return cell.value;
  }
  function useEffect(start, deps) {
    const cleanup = useState({})[0];
    useMemo(() => effects.push(() => {
      cleanup.run?.();
      cleanup.run = start();
    }), deps);
  }
  const hooks = {
    useState, useRef: current => useState({ current })[0], memo: f => f,
    useCallback: (f, deps) => useMemo(() => f, deps), useMemo, useEffect,
  };
  const labels = { locale: "en", t: key => key };
  const component = {};
  compileFunction(outputText, ["exports", "require"])(component, spec => {
    if (spec === "react") return hooks;
    if (spec.endsWith("index.tsx")) return { useI18n: () => labels };
    if (spec.endsWith("Toast.tsx")) return { useToast: () => toast };
    if (spec.endsWith("RadixPrimitives.tsx")) return { DropdownMenu: {}, Tabs: {} };
    if (spec.endsWith(".tsx")) return {};
    return require(spec);
  });
  function collect(node, all) {
    if (Array.isArray(node)) return node.forEach(child => collect(child, all));
    if (!node?.props) return;
    all.push(node.props);
    collect(node.props.action, all);
    collect(node.props.children, all);
  }
  return () => {
    i = 0;
    const elements = [];
    collect(component[name](props), elements);
    for (const effect of effects.splice(0)) effect();
    return elements;
  };
}

export function dashboard(api) {
  const operations = ["journal_trends_read", "usage_read"].map(operation => ({
    operation, permission: "granted", availability: "available",
  }));
  return { api, context: { id: "fixture", operations }, refreshSignal: 0 };
}
