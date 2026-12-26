import assert from "node:assert/strict";
import { test } from "node:test";
import { shallowView, textOf } from "./r2-view-harness.mjs";

const version = "1.0.0";
const build = { id: "fixture-A", revision: "0123456789abcdef0123456789abcdef01234567" };
for (const locale of ["fr", "en"]) {
  test(`component identities establish version agreement only (${locale})`, async t => {
    globalThis.__AI_GUARD_FRONTEND_IDENTITY__ = { version, build };
    t.after(() => { delete globalThis.__AI_GUARD_FRONTEND_IDENTITY__; });
    const paths = [];
    t.mock.method(globalThis, "fetch", async path => {
      paths.push(path);
      const component = path.includes("/gateway/") ? "gateway" : "dashboard";
      return Response.json({schema_version: 1, product: "ai-guard", version, component, build, deployment_mode: "enterprise"});
    });
    const versions = [];
    const panel = shallowView("components/HealthStatusPill", "HealthStatusPill", {
      capabilities: null, openExternal: true, onVersionsChecked: value => versions.push(value),
    }, locale);
    t.after(() => panel.close());
    panel.render();
    const nodes = await panel.settle();
    assert.deepEqual(paths, ["/api/v1/status", "/api/v1/gateway/status"]);
    const header = nodes.find(n => n["data-testid"] === "header-health-pill");
    assert.doesNotMatch(textOf(header.children), /Système opérationnel|System healthy/);
    const title = locale === "fr" ? "Versions des services" : "Service versions";
    assert.equal(header["aria-label"], title + (locale === "fr" ? " · Entreprise" : " · Enterprise"));
    assert.deepEqual(versions, [false, true]);
    const guide = shallowView("components/OnboardingGuide", "OnboardingGuide", {versionsMatched: versions.at(-1)}, locale);
    t.after(() => guide.close());
    const first = guide.render().find(n => n.key === "health");
    assert.ok(textOf([first]).includes(title));
    assert.ok(textOf([first]).includes("OK"));
    assert.doesNotMatch(textOf([first]), /durable audit|l’audit.*répondent/);
  });
}
