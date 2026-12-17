import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("CONT-035: retrying while a quota/allocation reload is in flight leaves the ongoing read running", async () => {
  for (const settleFirst of ["quota", "allocations"]) {
    const calls = { quota: [], allocations: [] };
    const defer = (key, signal) =>
      new Promise((resolve, reject) => {
        calls[key].push({ signal, resolve, reject });
      });
    const draw = view(
      "views/UsageView",
      "UsageView",
      dashboard({
        quota: (signal) => defer("quota", signal),
        usage: (_cursor, signal) => defer("allocations", signal),
      }),
    );
    const retry = () => draw().find((p) => p["data-testid"] === "usage-allocations-retry");

    draw();
    calls.quota[0].reject(new Error("interrupted"));
    calls.allocations[0].reject(new Error("interrupted"));
    await setImmediate();

    const firstRetry = retry();
    assert.ok(firstRetry);
    // Double-click synchronously before React re-renders (and again after re-render while loading)
    firstRetry.onClick();
    firstRetry.onClick();
    assert.equal(calls.quota.length, 2, "synchronous duplicate retry must not restart quota");
    assert.equal(calls.allocations.length, 2, "synchronous duplicate retry must not restart allocations");
    assert.equal(calls.quota[1].signal.aborted, false);
    assert.equal(calls.allocations[1].signal.aborted, false);

    // One source settles while the other is still pending; clicking Retry must not cancel the pending one
    if (settleFirst === "quota") {
      calls.quota[1].resolve({ evaluated_at: "2026-03-29T04:30:10Z", max_timeout_seconds: "60", quota: {}, read_receipt: {} });
    } else {
      calls.allocations[1].resolve({ evaluated_at: "2026-03-29T04:30:10Z", items: [], next_cursor: null });
    }
    await setImmediate();
    const busyRetry = retry();
    assert.equal(busyRetry.loading, true);
    assert.equal(busyRetry.disabled, undefined);
    busyRetry.onClick();
    assert.equal(calls.quota.length, 2, "retry while pending must not restart settled quota");
    assert.equal(calls.allocations.length, 2, "retry while pending must not restart pending allocations");
    assert.equal(calls.quota[1].signal.aborted, false);
    assert.equal(calls.allocations[1].signal.aborted, false);

    // Finish the remaining source
    if (settleFirst === "quota") {
      calls.allocations[1].resolve({ evaluated_at: "2026-03-29T04:30:12Z", items: [], next_cursor: null });
    } else {
      calls.quota[1].resolve({ evaluated_at: "2026-03-29T04:30:12Z", max_timeout_seconds: "60", quota: {}, read_receipt: {} });
    }
    await setImmediate();
    assert.equal(draw().some((p) => p.role === "alert"), false);
  }
});
