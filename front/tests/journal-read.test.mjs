import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("the Journal shows an empty selection only after a successful read", async () => {
  const calls = [];
  const render = view("views/JournalView", "JournalView", dashboard({
    journalTrends: async () => ({ buckets: [] }),
    recentEvents: () => new Promise((resolve, reject) => calls.push({ resolve, reject })),
  }));
  const empty = () => render().some(p => p.title === "noEventsTitle");
  const retry = () => render().find(p => p.children === "retry");
  render();
  calls[0].reject(new Error("temporary list failure"));
  await setImmediate();
  assert.ok(render().some(p => p.role === "alert"));
  assert.equal(empty(), false, "the failed list is announced as empty");
  const button = retry();
  button.onClick();
  button.onClick();
  assert.equal(calls.length, 2);
  assert.equal(retry().loading, true);
  assert.notEqual(retry().disabled, true);
  calls[1].resolve({ items: [], next_cursor: null });
  await setImmediate();
  assert.equal(empty(), true);
  assert.equal(retry(), undefined);
});
