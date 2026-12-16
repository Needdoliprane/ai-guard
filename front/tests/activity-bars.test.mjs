import assert from "node:assert/strict";
import { test } from "node:test";
import { view } from "./dashboard-render.mjs";

test("journal bars reconcile unspecified events with the legend", () => {
  for (const unspecified of [0, 3]) {
    const points = [{ label: "A", allow: 1, deny: 0, review: 0, unspecified }];
    const props = view("components/charts/ActivityLatencyChart", "ActivityLatencyChart", { points })();
    assert.equal(props.some(p => p.dataKey === "unspecified" && p.stackId === "v"), unspecified > 0);
    const visible = props.filter(p => p.stackId === "v").reduce((n, p) => n + points[0][p.dataKey], 0);
    assert.equal(visible, 1 + unspecified);
    assert.equal(props.some(p => Array.isArray(p.children) && p.children.includes("unspecified")), unspecified > 0);
  }
});
