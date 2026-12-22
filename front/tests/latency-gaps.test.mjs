import assert from "node:assert/strict";
import { test } from "node:test";
import { view } from "./dashboard-render.mjs";

test("an isolated zero is drawn and missing latency samples stay disconnected", () => {
  const points = [{ p50Ms: 0, p95Ms: 3 }, { p50Ms: null, p95Ms: null }, { p50Ms: 4, p95Ms: 6 }];
  const props = view("components/charts/ActivityLatencyChart", "ActivityLatencyChart", { points, showLatency: true })();
  // FIAB-804: verify exact [p50Ms, p95Ms] pairs passed to chart so an isolated 0 ms cannot be turned into null.
  const chart = props.find(p => Array.isArray(p.data));
  assert.deepEqual(chart.data.map(p => [p.p50Ms, p.p95Ms]),
    [[0, 3], [null, null], [4, 6]], "R3-01 (FIAB-804): preserve an isolated zero in chart data");
  const lines = props.filter(p => p.yAxisId === "ms" && p.dataKey);
  assert.deepEqual(lines.map(p => p.dataKey), ["p50Ms", "p95Ms"]);
  for (const line of lines) {
    assert.equal(line.connectNulls, false);
    assert.ok(line.dot.r > 0);
  }
});
