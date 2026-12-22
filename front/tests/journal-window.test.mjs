import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("the Journal retains requested older rows at the window limit and can reopen the newest page", async () => {
  const streams = [];
  let freshCalls = 0, release;
  const delayed = new Promise(resolve => { release = resolve; });
  const record = n => ({ metadata: {
    id: String(n), received_at: new Date(1700000000000 + n * 1000).toISOString(),
    kind: "allocation.finished", provenance: "observed", decision: "allow",
    resource: { kind: "project", resource_id: "lot" },
  } });
  const props = dashboard({
    journalTrends: async () => ({ buckets: [] }),
    recentEvents: async ({ cursor }) => {
      if (!cursor && ++freshCalls > 1) await delayed;
      const high = cursor ? Number(cursor.slice(5)) : 1101;
      const items = Array.from({ length: Math.min(high, 100) }, (_, index) => record(high - index));
      return { items, next_cursor: high > 100 ? `from-${high - 100}` : null, live_cursor: cursor ? null : "live" };
    },
    listen: async (_query, signal, publish) => { streams.push({ signal, publish }); },
  });
  props.context.operations.push({ operation: "events_stream", permission: "granted", availability: "available" });
  const render = view("views/JournalView", "JournalView", props);
  const control = key => render().find(p => p["data-testid"] === "journal-" + key);
  const ids = () => render().filter(p => p.iso).map(p => (Date.parse(p.iso) - 1700000000000) / 1000);
  render();
  await setImmediate();
  for (let i = 1; i < 12; i++) {
    control("load-older").onClick();
    await setImmediate();
    assert.ok(ids().length <= 1000);
    // FIAB-807: verify exact contiguous descending ID order across all 11 older-page loads.
    const last = Math.max(1, 1102 - (i + 1) * 100);
    const expected = Array.from({ length: Math.min(1102 - last, 1000) }, (_, j) => last + j).reverse();
    assert.deepEqual(ids(), expected, "R3-04 (FIAB-807): no missing or reordered event at each page boundary");
  }
  assert.equal(ids().at(-1), 1, "the oldest row was consumed without being displayed");
  assert.equal(control("load-older"), undefined);
  assert.equal(streams.length, 1);
  assert.equal(streams[0].signal.aborted, true);
  const history = ids();
  streams[0].publish({ items: [record(1102)] });
  assert.deepEqual(ids(), history);
  const newest = control("newest");
  newest.onClick();
  newest.onClick();
  assert.equal(freshCalls, 2, "one read for a double click");
  assert.equal(control("newest").loading, true);
  release();
  await setImmediate();
  assert.equal(ids()[0], 1101);
  assert.equal(ids().length, 100);
  assert.equal(streams.length, 2);
  assert.equal(control("newest"), undefined);
});
