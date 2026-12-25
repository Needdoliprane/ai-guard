import assert from "node:assert/strict";
import { test } from "node:test";
import { shallowView } from "./r2-view-harness.mjs";

function thresholds(unit) {
  const maximum = 1000n * unit;
  return [
    [0n, 0n, 0, "—", "border-strong"],
    [1n, 0n, 0, "—", "rose-solid"],
    [0n, maximum, 0, "0%", "emerald-solid"],
    [unit - 1n, maximum, 0, "< 0.1%", "emerald-solid"],
    [unit, maximum, 0.1, "0.1%", "emerald-solid"],
    [700n * unit - 1n, maximum, 69.9, "69.9%", "emerald-solid"],
    [700n * unit, maximum, 70, "70%", "amber-solid"],
    [900n * unit - 1n, maximum, 89.9, "89.9%", "amber-solid"],
    [900n * unit, maximum, 90, "90%", "rose-solid"],
    [maximum - 1n, maximum, 99.9, "99.9%", "rose-solid"],
    [maximum, maximum, 100, "100%", "rose-solid"],
    [maximum + 1n, maximum, 100, "> 100%", "rose-solid"],
  ];
}

// 10 GB fits the service policy. The larger series tests decimal-string rendering only.
const ratios = [...thresholds(10_000_000n), ...thresholds(100_000_000_000_000n)];

for (const locale of ["fr", "en"]) {
  test(`quota thresholds distinguish a single byte at normal and extended scale (${locale})`, () => {
    for (const [held, max, arc, percent, color] of ratios) {
      const quota = {
        held_workers: "1", max_active_workers: "2", held_cpu_millis: "700",
        max_cpu_millis: "1000", held_memory_bytes: String(held), max_memory_bytes: String(max),
      };
      const chart = shallowView("components/charts/QuotaGaugeChart", "QuotaGaugeChart", { quota }, locale);
      try {
        const rendered = chart.render();
        const bars = rendered.filter(n => n.tag === "RadialBarChart").map(n => n.data[0]);
        assert.deepEqual(bars.map(b => b.value), [50, 70, arc], "fixed scale at " + held);
        assert.equal(bars[2].fill, `var(--${color})`, "threshold band at " + held);
        const label = rendered.filter(n => n.role === "img")[2]["aria-label"];
        const text = locale === "fr" ? percent.replace(".", ",") : percent;
        assert.ok(label.endsWith("(" + text + ")"), label);
        assert.ok(rendered.some(n => n.children === text), "visible percentage at " + held);
        const tag = locale === "fr" ? "fr-FR" : "en-US";
        const symbol = locale === "fr" ? "o" : "B";
        const exact = `${held.toLocaleString(tag)} ${symbol} / ${max.toLocaleString(tag)} ${symbol}`;
        assert.ok(label.includes(exact), "accessible exact byte pair");
        assert.ok(rendered.some(n => n.children === exact), exact);
      } finally { chart.close(); }
    }
  });
}
