import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("the Journal counts the 25 newest matches and keeps unspecified decisions", async () => {
  const values = ["deny", "allow", ...Array(4).fill("deny"), ...Array(8).fill("review"), ...Array(12).fill(null), "deny"];
  const items = values.map((decision, i) => ({ metadata: {
    id: String(i), received_at: new Date(1700000000000 - i * 1000).toISOString(),
    kind: "allocation.finished", source: "worker", provenance: "observed", decision,
    resource: { kind: "project", resource_id: "lot" }, resource_display_name: i === 0 ? "Outside" : "Target",
  } }));
  const render = view("views/JournalView", "JournalView", dashboard({
    recentEvents: async () => ({ items, next_cursor: null }),
    journalTrends: async () => ({ buckets: [] }),
  }));
  render();
  await setImmediate();
  render().find(p => p["data-testid"] === "journal-search-input").onChange({ target: { value: "Target" } });
  const result = render();
  assert.equal(result.filter(p => p["data-testid"] === "journal-inspect-btn").length, 26);
  const counts = ["allow", "deny", "review", "none"].map(key =>
    result.find(p => p["data-testid"] === "journal-count-" + key)?.children);
  assert.deepEqual(counts, [1, 4, 8, 12], "missing or incorrect breakdown for the newest matches");
});
