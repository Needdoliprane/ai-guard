import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { view } from "./dashboard-render.mjs";
import { principal } from "./human-fixtures.mjs";
import { adminContext, brokersPage, resourcesPage, workersPage } from "./supervision-fixtures.mjs";

const pages = { workers: workersPage([]), brokers: brokersPage([]), resources: resourcesPage([]) };
const titles = { workers: "noWorkersTitle", brokers: "noBrokersTitle", resources: "noResourcesTitle" };

for (const source of Object.keys(pages)) {
  test(`supervision shows an unavailable ${source} registry separately from successful empty pages`, async () => {
    let failed = true;
    const api = Object.fromEntries(Object.entries(pages).map(([name, page]) => [name, async () => {
      if (failed && name === source) throw new Error(name === "resources" ? "" : "Temporary outage");
      return page;
    }]));
    const draw = view("views/SupervisionView", "SupervisionView",
      { api, context: adminContext(), principal, refreshSignal: 0 });
    const empty = name => draw().some(p => p.title === titles[name]);
    const count = name => draw().find(p => p["data-testid"] === "supervision-tab-" + name)
      .children.at(-1).props.children;
    draw();
    await setImmediate();
    assert.equal(empty(source), false, "an unread registry cannot assert that it has no entries");
    assert.notEqual(count(source), 0);
    for (const other of Object.keys(pages).filter(name => name !== source)) {
      assert.equal(empty(other), true);
      assert.equal(count(other), 0);
    }
    assert.ok(draw().some(p => p.role === "alert"));
    failed = false;
    draw().find(p => p.children === "retry").onClick();
    await setImmediate();
    assert.equal(empty(source), true);
    assert.equal(count(source), 0);
    assert.equal(draw().some(p => p.role === "alert"), false);
  });
}
