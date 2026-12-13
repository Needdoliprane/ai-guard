import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { compileFunction } from "node:vm";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";

const modules = new Map();
function loadView(url) {
  if (modules.has(url.href)) return modules.get(url.href);
  const exports = {}, require = createRequire(url);
  modules.set(url.href, exports);
  const { outputText } = ts.transpileModule(readFileSync(url, "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  });
  compileFunction(outputText, ["exports", "require"])(exports, name =>
    name.endsWith(".tsx") ? loadView(new URL(name, url)) : require(name));
  return exports;
}

const { I18nProvider } = loadView(new URL("../src/i18n/index.tsx", import.meta.url));
const { EphemeralSandboxesPanel } = loadView(new URL("../src/components/EphemeralSandboxesPanel.tsx", import.meta.url));
const empty = { enabled: true, items: [], active_count: 0, destroyed_count: 0, awaiting_approval_count: 0, residual_pods_total: 0 };
function render(data, readFailed = false, locale = "fr") {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale },
    createElement(EphemeralSandboxesPanel, { data, readFailed, locale, busyIds: new Set(), canStop: true })));
}

test("a failed sandbox read shows retry without claiming zero residual pods", () => {
  for (const data of [null, empty]) {
    const html = render(data, true);
    assert.ok(html.includes('role="alert"') && html.includes("Réessayer"));
    assert.ok(!html.includes("ephemeral-kpi-residual") && !html.includes("Zéro résidu"));
    assert.ok(!html.includes("ephemeral-sandbox-kill-btn"));
  }
  assert.ok(render(empty).includes("ephemeral-kpi-residual"));
  assert.equal(render(null), "");
});
