import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("CONT-032: a quota or allocation failure without a message still shows unavailable alert and retry", async () => {
  const okQuota = { evaluated_at: "2026-03-29T04:30:00Z", quota: {}, max_timeout_seconds: "60", read_receipt: {} };
  const okUsage = { evaluated_at: "2026-03-29T04:30:05Z", items: [], next_cursor: null, has_more: false };

  for (const reason of ["", "   "]) {
    for (const mode of ["both", "usage-only", "quota-only"]) {
      let attempt = 0;
      const draw = view(
        "views/UsageView",
        "UsageView",
        dashboard({
          quota: async () => {
            if (attempt === 0 && (mode === "both" || mode === "quota-only")) throw new Error(reason);
            return okQuota;
          },
          usage: async () => {
            if (attempt === 0 && (mode === "both" || mode === "usage-only")) throw new Error(reason);
            return okUsage;
          },
        }),
      );
      draw();
      await setImmediate();
      const page = draw();
      const banner = page.find((p) => p["data-testid"] === "usage-error-banner");
      assert.equal(banner?.role, "alert", `${mode}/${JSON.stringify(reason)}: alert banner must stay visible`);
      assert.ok(page.some((p) => p.children === "unavailable"), `${mode}: blank error must fall back to unavailable`);
      const retry = page.find((p) => p["data-testid"] === "usage-allocations-retry");
      assert.ok(retry, `${mode}: retry button must remain reachable`);
      if (mode !== "quota-only") {
        assert.equal(page.some((p) => p.title === "noAllocationsTitle"), false, `${mode}: no false EmptyState`);
      }
      attempt = 1;
      retry.onClick();
      await setImmediate();
      assert.equal(draw().some((p) => p.role === "alert"), false, `${mode}: alert clears after retry`);
    }
  }
});
