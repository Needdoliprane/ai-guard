import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("an unreadable usage page is not reported as an empty result", async () => {
  for (const failed of [false, true]) {
    const render = view("views/UsageView", "UsageView", dashboard({
      quota: async () => null,
      usage: async () => {
        if (failed) throw new Error("interrupted");
        return { items: [] };
      },
    }));
    render();
    await setImmediate();
    const props = render();
    assert.equal(props.some(p => p.role === "alert"), failed);
    assert.equal(props.some(p => p.title === "noAllocationsTitle"), !failed);
  }
});
