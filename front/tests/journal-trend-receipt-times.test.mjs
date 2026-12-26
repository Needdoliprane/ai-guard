import assert from "node:assert/strict";
import { test } from "node:test";
import {
  shallowView, shallowOverview, trendsCtx, makeTrends, makeSummary, textOf,
} from "./r2-view-harness.mjs";

const samples = [
  ["Europe/Paris", "2026-10-25T00:15:37Z", "2026-10-25T01:15:37Z", 3600],
  ["America/New_York", "2026-11-01T05:30:37Z", "2026-11-01T06:30:37Z", 3600],
  ["Australia/Lord_Howe", "2026-04-04T14:45:37Z", "2026-04-04T15:15:37Z", 1800],
  ["Asia/Kathmandu", "2026-06-05T05:23:37Z", "2026-06-05T05:23:39Z", 2],
  ["UTC", "2026-06-05T23:59:37Z", "2026-06-05T23:59:39Z", 2],
];
async function render(iso, locale) {
  const oldest = new Date(Date.parse(iso) - 30000).toISOString();
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({items: [], next_cursor: null, live_cursor: null}),
    journalTrends: async (window) => makeTrends(window, iso, 2),
    guardTelemetry: async () => null,
    summary: async (window) => {
      const sample = makeSummary(window, iso, 20000);
      sample.sections.decisions.data.complete = false;
      sample.sections.decisions.data.oldest_counted_at = oldest;
      return sample;
    },
  };
  const labels = [];
  for (const kind of ["journal", "overview"]) {
    const view = kind === "journal"
      ? shallowView("views/JournalView", "JournalView", {api, context: trendsCtx, refreshSignal: 0}, locale)
      : shallowOverview(api, locale);
    try {
      view.render();
      const nodes = await view.settle();
      const label = (at) => {
        const clocks = nodes.filter((n) => n.tag === "time" && Date.parse(n.dateTime) === Date.parse(at));
        assert.equal(clocks.length, 1, kind + " clock " + at);
        assert.ok(textOf(clocks[0]).length > 0);
        return textOf(clocks[0]);
      };
      labels.push(label(iso));
      if (kind === "overview") labels.push(label(oldest));
    } finally { view.close(); }
  }
  assert.equal(labels[0], labels[1]);
  return labels;
}
for (const [zone, first, second, seconds] of samples) {
  for (const locale of ["fr", "en"]) {
    test("trend clocks and oldest counted receipt " + locale + " " + zone, async () => {
      const current = process.env.TZ;
      process.env.TZ = zone;
      try {
        assert.equal((Date.parse(second) - Date.parse(first)) / 1000, seconds);
        const compact = new Intl.DateTimeFormat("en-GB", {dateStyle:"medium", timeStyle:"short"});
        assert.equal(compact.format(new Date(first)), compact.format(new Date(second)));
        const one = await render(first, locale);
        const two = await render(second, locale);
        console.log(zone, locale, first, one, second, two);
        const collisions = one.map((v, i) => v === two[i] ? i : -1).filter((i) => i >= 0);
        assert.deepEqual(collisions, [], "journal trend, overview trend, oldest receipt");
        const fmt = new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US",
          {dateStyle:"medium", timeStyle:"long", timeZone:zone});
        for (const [at, labels] of [[first, one], [second, two]]) {
          const recent = fmt.format(new Date(at));
          assert.deepEqual(labels, [recent, recent, fmt.format(new Date(Date.parse(at) - 30000))]);
        }
      } finally {
        if (current === undefined) delete process.env.TZ;
        else process.env.TZ = current;
      }
    });
  }
}
