import assert from "node:assert/strict";
import { test } from "node:test";
import { makeSummary, shallowOverview, textOf } from "./r2-view-harness.mjs";

for (const locale of ["fr", "en"]) {
  for (const previous of [false, true]) {
    test(`a failed summary remains actionable with or without a prior value (${locale}, previous ${previous})`, async t => {
      for (const message of ["", "  ", "Summary unavailable"]) {
        const first = makeSummary("24h", "2026-12-19T10:00:00Z", 17);
        const replacement = makeSummary("24h", "2026-12-19T10:00:10Z", 23);
        const pending = Promise.withResolvers();
        let calls = 0;
        const ui = shallowOverview({
          summary: async () => {
            calls++;
            if (previous && calls === 1) return first;
            if (calls === Number(previous) + 1) throw new Error(message);
            return pending.promise;
          },
          journalTrends: async () => null,
          guardTelemetry: async () => null,
        }, locale);
        t.after(() => ui.close());
        ui.render();
        if (previous) { await ui.settle(); ui.refresh(); }
        const rows = await ui.settle();
        const value = list => list.find(n => n.key === "decisions")?.value;
        const stale = list => list.some(n => n.children === ui.t("staleWarning") && n.tone === "amber");
        assert.equal(value(rows), previous ? "17" : undefined);
        assert.equal(stale(rows), previous);
        const warning = rows.find(n => n.role === "alert");
        assert.ok(warning, "a missing message still requires a visible failure");
        assert.ok(textOf(warning.children).includes(message.trim() || ui.t("unavailable")));
        const retry = rows.find(n => n.children === ui.t("retry"));
        retry.onClick();
        retry.onClick();
        assert.equal(calls, Number(previous) + 2, "one request per attempt");
        assert.equal(stale(await ui.settle()), previous);
        pending.resolve(replacement);
        const ready = await ui.settle();
        assert.equal(value(ready), "23");
        assert.ok(ready.some(n => n.children === ui.t("snapshotVerified")));
        assert.ok(!ready.some(n => n.role === "alert"));
      }
    });
  }
}
