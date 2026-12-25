import assert from "node:assert/strict";
import { test } from "node:test";
import { shallowView, textOf } from "./r2-view-harness.mjs";

const bundle = { version: "1.0.0", build: { id: "fixture-A", revision: null } };
for (const locale of ["fr", "en"]) {
  for (const [serviceId, tone, expected] of [
    ["fixture-A", "emerald", ["Identités concordantes", "Matching builds"]],
    [null, "amber", ["Version concordante · build inconnu", "Matching version · unknown build"]],
    ["fixture-B", "rose", ["Versions ou builds différents", "Version or build mismatch"]],
  ]) {
    test(`build status respects the gateway's reported ID (${serviceId}, ${locale})`, async t => {
      // Supply the same build constant that Vite injects into frontend-version.ts.
      globalThis.__AI_GUARD_FRONTEND_IDENTITY__ = bundle;
      t.after(() => { delete globalThis.__AI_GUARD_FRONTEND_IDENTITY__; });
      const calls = [];
      t.mock.method(globalThis, "fetch", async path => {
        calls.push(path);
        const gateway = path === "/api/v1/gateway/status";
        return Response.json({
          schema_version: 1, product: "ai-guard", version: bundle.version,
          component: gateway ? "gateway" : "dashboard",
          build: { id: gateway ? serviceId : bundle.build.id, revision: null },
        });
      });
      const ui = shallowView("components/BuildIdentityPill", "BuildIdentityPill", {}, locale);
      t.after(() => ui.close());
      ui.render();
      const nodes = await ui.settle();
      assert.deepEqual(calls, ["/api/v1/status", "/api/v1/gateway/status"]);
      const pill = nodes.find(n => n.tag === "button");
      const status = textOf(pill.children.at(-1));
      assert.equal(status, expected[locale === "fr" ? 0 : 1]);
      const dots = nodes.filter(n => n.tag === "span" && n.className?.includes("rounded-full"));
      assert.equal(dots.length, 3);
      assert.ok(dots[2].className.includes(`var(--${tone}-solid)`));
      if (serviceId === null) assert.equal(nodes.find(n => n.subtitle)?.subtitle, status);
    });
  }
}
