import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("CONT-033: a confirmed empty allocation page and the quota display their own distinct read times", async () => {
  const quotaAt = "2026-03-29T04:30:10Z";
  const pageAt = "2026-03-29T04:30:25Z";
  const draw = view(
    "views/UsageView",
    "UsageView",
    dashboard({
      quota: async () => ({ evaluated_at: quotaAt, quota: {}, max_timeout_seconds: "60", read_receipt: {} }),
      usage: async () => ({ evaluated_at: pageAt, items: [], next_cursor: null, has_more: false }),
    }),
  );
  draw();
  await setImmediate();
  const result = draw();
  assert.ok(result.some((p) => p.title === "noAllocationsTitle"));
  assert.equal(result.find((p) => p["data-testid"] === "quota-read-at")?.dateTime, quotaAt);
  assert.equal(result.find((p) => p["data-testid"] === "allocation-read-at")?.dateTime, pageAt);
});

test("CONT-033 (RES-012 contract): failed refresh after empty page clears empty state fail-closed while keeping quota timestamp and retry", async () => {
  const pageAt = "2026-03-29T04:30:25Z";
  const quotaAt = "2026-03-29T04:30:40Z";
  let attempts = 0;
  const props = dashboard({
    quota: async () => ({ evaluated_at: quotaAt, quota: {}, max_timeout_seconds: "60", read_receipt: {} }),
    usage: async () => {
      if (++attempts === 2) throw new Error("offline");
      return { evaluated_at: attempts === 1 ? pageAt : "2026-03-29T04:31:00Z", items: [], next_cursor: null, has_more: false };
    },
  });
  const draw = view("views/UsageView", "UsageView", props);
  draw();
  await setImmediate();
  assert.ok(draw().some((p) => p.title === "noAllocationsTitle"));
  assert.equal(draw().find((p) => p["data-testid"] === "allocation-read-at")?.dateTime, pageAt);

  props.refreshSignal++;
  draw();
  await setImmediate();
  const failed = draw();
  assert.equal(failed.some((p) => p.title === "noAllocationsTitle"), false, "no false empty state on error");
  assert.equal(failed.find((p) => p["data-testid"] === "usage-error-banner")?.role, "alert");
  // Per RES-012 (787f87ffc), only nonempty pages retain their read timestamp on recognized timeouts.
  assert.equal(failed.find((p) => p["data-testid"] === "allocation-read-at"), undefined);
  assert.equal(failed.find((p) => p["data-testid"] === "quota-read-at")?.dateTime, quotaAt);

  failed.find((p) => p["data-testid"] === "usage-allocations-retry").onClick();
  await setImmediate();
  const recovered = draw();
  assert.ok(recovered.some((p) => p.title === "noAllocationsTitle"));
  assert.equal(recovered.find((p) => p["data-testid"] === "allocation-read-at")?.dateTime, "2026-03-29T04:31:00Z");
  assert.equal(attempts, 3);
});
