import assert from "node:assert/strict";
import { test } from "node:test";
import { view } from "./dashboard-render.mjs";

test("journal bars reconcile unspecified events with the legend", () => {
  for (const unspecified of [0, 3]) {
    // FIAB-805: distinct non-zero counts ensure no series can silently duplicate or replace another.
    const points = [{ label: "A", allow: 1, deny: 2, review: 4, unspecified }];
    const props = view("components/charts/ActivityLatencyChart", "ActivityLatencyChart", { points })();
    assert.equal(props.some(p => p.dataKey === "unspecified" && p.stackId === "v"), unspecified > 0);
    const visible = props.filter(p => p.stackId === "v").reduce((n, p) => n + points[0][p.dataKey], 0);
    assert.equal(visible, 7 + unspecified, "R3-02 (FIAB-805): each distinct series contributes once");
    assert.deepEqual(props.filter(p => p.stackId === "v").map(p => p.dataKey).sort(),
      unspecified ? ["allow", "deny", "review", "unspecified"] : ["allow", "deny", "review"]);
    assert.equal(props.some(p => Array.isArray(p.children) && p.children.includes("unspecified")), unspecified > 0);
  }
});
