import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("refreshing the Journal retires a pending older page and keeps the new cursor", async () => {
  const reads = [];
  const props = dashboard({
    journalTrends: async () => ({ buckets: [] }),
    recentEvents: ({ cursor }) => new Promise(resolve => reads.push({ cursor, resolve })),
  });
  const render = view("views/JournalView", "JournalView", props);
  const page = (high, next_cursor) => ({
    next_cursor, items: Array.from({ length: 100 }, (_, i) => ({ metadata: {
      id: String(high - i), received_at: "2026-03-29T04:29:00Z",
      kind: "allocation.finished", provenance: "observed", decision: "allow",
      resource: { kind: "project", resource_id: "lot" },
    } })),
  });
  const older = () => render().find(p => p["data-testid"] === "journal-load-older");
  render();
  reads[0].resolve(page(200, "first"));
  await setImmediate();
  older().onClick();
  render();
  assert.equal(reads.length, 2, "an unchanged render must not start another read");
  props.refreshSignal++;
  render();
  assert.equal(reads.length, 3, "the changed refresh signal must trigger a new Journal read");
  reads[2].resolve(page(201, "refreshed"));
  await setImmediate();
  reads[1].resolve(page(100, null));
  await setImmediate();
  const shown = render().filter(p => p["data-testid"] === "journal-inspect-btn");
  assert.equal(shown.length, 100, "the older page was appended after refresh");
  const button = older();
  button.onClick();
  button.onClick();
  assert.deepEqual(reads.map(r => r.cursor), [undefined, "first", undefined, "refreshed"]);
  reads[3].resolve(page(101, "last"));
  await setImmediate();
  assert.ok(older());
});

test("an older page without an error message remains retryable and announces unavailability", async () => {
  const calls = [], notices = [];
  const props = dashboard({
    journalTrends: async () => ({ buckets: [] }),
    recentEvents: async ({ cursor }) => {
      calls.push(cursor);
      if (calls.length === 2) throw Error("   ");
      return { items: [], next_cursor: cursor ? null : "older" };
    },
  });
  const render = view("views/JournalView", "JournalView", props, { error: text => notices.push(text) });
  const older = () => render().find(p => p["data-testid"] === "journal-load-older");
  render();
  await setImmediate();
  older().onClick();
  await setImmediate();
  assert.deepEqual(notices, ["unavailable"]);
  older().onClick();
  await setImmediate();
  assert.deepEqual(calls, [undefined, "older", "older"]);
  assert.equal(older(), undefined);
});
