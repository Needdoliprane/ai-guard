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

const running = {
  operation_id: "one", workflow: "workflow", display_status: "RUNNING", generation: 1, policy_generation: 1,
  observed_at: 1770000000, expires_at: 1770000600, residual_pods: 1,
  isolation: { egress_blocked: false, zero_secret_c14_relay: false, non_root_readonly_rootfs: false },
};

test("badges describe only the declared controls and never guess a runtime", () => {
  for (const locale of ["fr", "en"]) {
    const html = render({ ...empty, items: [running] }, false, locale);
    assert.doesNotMatch(html, /Zéro secret|Zero-secret|Non-root|Egress filtré|Egress filtered|Confinement K8s|Restricted K8s/i);
    assert.ok(html.includes(locale === "fr" ? "Profil déclaré" : "Declared profile"));
    const isolation = { egress_blocked: true, zero_secret_c14_relay: true, non_root_readonly_rootfs: true, runtime_class: "gvisor" };
    const declared = render({ ...empty, items: [{ ...running, isolation }] }, false, locale);
    for (const label of [locale === "fr" ? "Zéro secret" : "Zero-secret", "Non-root", "gvisor"]) assert.ok(declared.includes(label));
    assert.doesNotMatch(declared, /0 Internet/);
  }
});

test("a full page scopes counts to the latest 100 operations", () => {
  const page = size => ({
    ...empty, destroyed_count: size, items: Array.from({ length: size }, (_, i) => ({
      ...running, operation_id: String(i), display_status: "DESTROYED", resources_absent: true, cleanup_confirmed: true, residual_pods: 0,
    })),
  });
  for (const locale of ["fr", "en"]) {
    const warning = locale === "fr" ? "100 dernières opérations" : "latest 100 operations";
    const full = render(page(100), false, locale);
    assert.ok(full.includes(warning));
    assert.ok(!full.includes("Zéro résidu") && !full.includes("Zero residual"));
    assert.ok(!render(page(99), false, locale).includes(warning));
  }
});
