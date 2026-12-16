import assert from "node:assert/strict";
import { test } from "node:test";
import { dashboard, view } from "./dashboard-render.mjs";

test("the selected activity period survives an older reply", async () => {
  const pending = [];
  const render = view("views/JournalView", "JournalView", dashboard({
    recentEvents: async () => ({ items: [] }),
    journalTrends: win => new Promise(resolve => pending.push({ win, resolve })),
  }));
  const counts = allow => ({ buckets: [{
    start_at: "2026-03-25T10:00:00Z", end_at: "2026-03-25T11:00:00Z", counts: { allow },
  }] });
  render().find(p => p["data-testid"] === "journal-trend-6h").onClick();
  assert.deepEqual(pending.map(r => r.win), ["1h", "6h"]);
  pending[1].resolve(counts(7));
  await Promise.resolve();
  assert.equal(render().find(p => p.points).points[0].allow, 7);
  pending[0].resolve(counts(1));
  await Promise.resolve();
  assert.equal(render().find(p => p.points).points[0].allow, 7);
});
