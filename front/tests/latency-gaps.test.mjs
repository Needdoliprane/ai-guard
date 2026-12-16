import assert from "node:assert/strict";
import { test } from "node:test";
import { view } from "./dashboard-render.mjs";

test("an isolated zero is drawn and missing latency samples stay disconnected", () => {
  const points = [{ p50Ms: 0, p95Ms: 3 }, { p50Ms: null, p95Ms: null }, { p50Ms: 4, p95Ms: 6 }];
  const props = view("components/charts/ActivityLatencyChart", "ActivityLatencyChart", { points, showLatency: true })();
  const lines = props.filter(p => p.yAxisId === "ms" && p.dataKey);
  assert.deepEqual(lines.map(p => p.dataKey), ["p50Ms", "p95Ms"]);
  for (const line of lines) {
    assert.equal(line.connectNulls, false);
    assert.ok(line.dot.r > 0);
  }
});
