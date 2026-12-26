import assert from "node:assert/strict";
import { test } from "node:test";
import { parseGuardTelemetry } from "../src/guard-telemetry-model.ts";
import { parseJournalTrends } from "../src/journal-trends-model.ts";
import { makeSummary, makeTrends, shallowOverview, shallowView, textOf } from "./r2-view-harness.mjs";

const at = "2026-10-25T01:15:17.125Z";
function series(window) {
  const trend = makeTrends(window, at, 0);
  trend.buckets[0].counts.review = 3;
  return parseJournalTrends({ ...trend, version: 1, time_basis: "received_at_utc" }, window);
}
function telemetry(window, present) {
  const trend = series(window);
  return parseGuardTelemetry({
    version: 1, window, evaluated_at: at, read_receipt: trend.read_receipt,
    verdicts: {allow: 0, deny: 0, require_approval: present ? 7 : 0},
    latency_ms: {samples: 0, p50: null, p95: null},
    buckets: present ? trend.buckets.map(({start_at, end_at}, i) => ({
      start_at, end_at, allow: 0, deny: 0, require_approval: i ? 0 : 7,
      count: i ? 0 : 7, p50_ms: null, p95_ms: null,
    })) : [],
    kill_switches: {active_count: 0, total_count: 0, recent: []},
    egress: {blocked_count: 0, allowed_count: 0, active_grants: 0, recent_blocks: []},
  }, window);
}

for (const locale of ["fr", "en"]) {
  for (const present of [false, true]) {
    test(`activity uses the plotted source for its legend and table (${locale}, telemetry series ${present})`, async t => {
      const ui = shallowOverview({
        summary: async win => makeSummary(win, at),
        journalTrends: async win => series(win),
        guardTelemetry: async win => telemetry(win, present),
      }, locale);
      t.after(() => ui.close());
      ui.render();
      for (const period of ["24h", "1h", "7d", "30d"]) {
        if (period !== "24h") {
          ui.render().find(n => n["data-testid"] === "overview-period-" + period).onClick();
          ui.render();
        }
        const nodes = await ui.settle();
        const props = nodes.find(n => n.points);
        assert.equal(props.points[0].review, present ? 7 : 3);
        const chart = shallowView("components/charts/ActivityLatencyChart", "ActivityLatencyChart", props, locale);
        t.after(() => chart.close());
        const body = chart.render();
        const label = ui.t(present ? "requireApproval" : "review");
        const tip = body.find(n => n.tag === "Tooltip").content({ active: true, payload: [{payload: props.points[0]}] });
        assert.ok(textOf(tip).includes(label), textOf(tip));
        assert.equal(body.some(n => n.tag === "table"), !present);
        assert.equal(props.showLatency, present);
        assert.ok(nodes.some(n => n.title === ui.t(present ? "activityLatencyTitle" : "activityOnlyTitle")));
      }
    });
  }
}
