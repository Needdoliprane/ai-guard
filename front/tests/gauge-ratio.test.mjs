import assert from "node:assert/strict";
import { test } from "node:test";
import { view } from "./dashboard-render.mjs";

test("gauges agree with their labels at zero, near zero and just below the maximum", () => {
  const quota = {
    held_workers: "0", max_active_workers: "0", held_cpu_millis: "1999",
    max_cpu_millis: "2000", held_memory_bytes: "1", max_memory_bytes: "1073741824",
  };
  const props = view("components/charts/QuotaGaugeChart", "QuotaGaugeChart", { quota })();
  const labels = props.filter(p => p.role === "img").map(p => p["aria-label"]);
  assert.equal(labels.length, 3);
  for (const [i, expected] of ["—", "99.9%", "< 0.1%"].entries()) {
    assert.ok(labels[i].endsWith("(" + expected + ")"), labels[i]);
    assert.ok(props.some(p => p.children === expected));
  }
});
