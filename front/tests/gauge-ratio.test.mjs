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
  const points = props.filter(p => Array.isArray(p.data)).map(p => [p.data[0].name, p.data[0].value]);
  assert.deepEqual(points, [["workers", 0], ["cpu", 99.9], ["memory", 0]], "FIAB-1174 / T5-14: radial series use the same 0..100 scale as their labels");
  for (const [i, expected] of ["—", "99.9%", "< 0.1%"].entries()) {
    assert.ok(labels[i].endsWith("(" + expected + ")"), labels[i]);
    assert.ok(props.some(p => p.children === expected));
  }
});

test("FIAB-171: memory reservations a MiB apart retain their exact byte counts beside the gauge", () => {
  const quota = {
    held_workers: "1", max_active_workers: "10", held_cpu_millis: "1000",
    max_cpu_millis: "6000", held_memory_bytes: "1073741824", max_memory_bytes: "1074790400",
  };
  const props = view("components/charts/QuotaGaugeChart", "QuotaGaugeChart", { quota })();
  const memory = props.find(p => p.role === "img" && p["aria-label"].startsWith("memory:"));
  assert.match(memory["aria-label"], /1,073,741,824 B \/ 1,074,790,400 B/);
  assert.ok(props.some(p => p.children === "1,073,741,824 B / 1,074,790,400 B"));
  assert.match(memory["aria-label"], /99\.9%\)$/);
});
