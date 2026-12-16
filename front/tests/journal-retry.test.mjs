import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("the activity error retries only the selected chart", async () => {
  let lists = 0, attempts = 0;
  const render = view("views/JournalView", "JournalView", dashboard({
    recentEvents: async () => { lists++; return { items: [] }; },
    journalTrends: async () => {
      if (++attempts === 1) throw new Error("interrupted");
      return { buckets: [{
        start_at: "2026-03-25T10:00:00Z", end_at: "2026-03-25T11:00:00Z", counts: { allow: 2 },
      }] };
    },
  }));
  render();
  await setImmediate();
  const error = render();
  assert.ok(error.some(p => p.role === "alert" && p["aria-label"] === "activityOnlyTitle"));
  await error.find(p => p.children === "retry").onClick();
  await setImmediate();
  const next = render();
  assert.equal(next.find(p => p.points).points[0].allow, 2);
  assert.equal(next.some(p => p.role === "alert"), false);
  assert.deepEqual([lists, attempts], [1, 2]);
});

test("a pending retry stays available for focus and ignores repeated activations", async () => {
  const reads = [];
  const render = view("views/JournalView", "JournalView", dashboard({
    recentEvents: async () => ({ items: [] }),
    journalTrends: (period, signal) => new Promise((_, reject) => reads.push({ period, signal, reject })),
  }));
  const retry = () => render().find(p => p.children === "retry");
  render().find(p => p["data-testid"] === "journal-trend-6h").onClick();
  reads[1].reject(new Error("first interruption"));
  await setImmediate();
  const button = retry();
  assert.ok(button);
  button.onClick();
  button.onClick();
  assert.equal(reads.length, 3);
  const pending = retry();
  assert.equal(pending.loading, true);
  assert.notEqual(pending.disabled, true);
  pending.onClick();
  assert.equal(reads[2].signal.aborted, false);
  assert.deepEqual(reads.map(read => read.period), ["1h", "6h", "6h"]);
  reads[2].reject(new Error("second interruption"));
  await setImmediate();
  assert.equal(retry().loading, false);
});
