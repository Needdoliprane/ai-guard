import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("the Journal can load an older matching event while the local filter is empty", async () => {
  const row = n => ({ metadata: {
    id: String(n), kind: "allocation.finished", received_at: "2026-03-29T04:29:00Z",
    source: "worker", provenance: "observed", resource: { kind: "project", resource_id: "lot" },
    decision: n === 1 ? "deny" : "allow",
  } });
  const calls = [];
  const render = view("views/JournalView", "JournalView", dashboard({
    journalTrends: async () => ({ buckets: [] }),
    recentEvents: async ({ cursor }) => {
      calls.push(cursor);
      return cursor ? { items: [row(1)], next_cursor: null }
        : { items: Array.from({ length: 100 }, (_, i) => row(101 - i)), next_cursor: "older" };
    },
  }));
  const control = id => render().find(p => p["data-testid"] === "journal-" + id);
  render();
  await setImmediate();
  control("filter-deny").onClick();
  assert.equal(control("export-menu").disabled, true);
  assert.ok(control("load-older"), "no route to an older matching event");
  control("load-older").onClick();
  await setImmediate();
  assert.deepEqual(calls, [undefined, "older"]);
  assert.equal(control("load-older"), undefined);
  assert.equal(control("filter-deny")["aria-pressed"], true);
  assert.equal(render().filter(p => p["data-testid"] === "journal-inspect-btn").length, 1);
  assert.equal(control("export-menu").disabled, false);
  assert.match(control("shown-count").children.join(""), /1 \/ 101$/);
});
