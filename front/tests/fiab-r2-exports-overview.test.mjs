import assert from "node:assert/strict";
import { test } from "node:test";
import { formatAuditEventsCsv, formatAuditEventsMarkdown } from "../src/export-format.ts";
import { formatDataWorkspaceLabel } from "../src/data-workspace-display.ts";
import { parseHumanEvent } from "../src/human-model.ts";
import { parseJournalTrends } from "../src/journal-trends-model.ts";
import { event as baseEvent } from "./human-fixtures.mjs";
import {
  shallowView,
  shallowOverview,
  textOf,
  trendsCtx,
  summaryFrame,
  makeTrends,
  makeSummary,
} from "./r2-view-harness.mjs";

const id = (n) => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const mkEvent = (n, extra = {}) =>
  parseHumanEvent(
    {
      metadata: {
        ...baseEvent().metadata,
        id: id(n),
        resource: { kind: "project", resource_id: id(10) },
        ...extra,
      },
      content: null,
    },
    "metadata",
  );

function parseExportTable(events, locale, format) {
  if (format === "CSV") {
    return formatAuditEventsCsv(events, locale)
      .trimEnd()
      .split("\r\n")
      .map((line) => line.slice(1, -1).split('","').map((c) => c.replaceAll('""', '"')));
  }
  const lines = formatAuditEventsMarkdown(events, {
    locale,
    workspaceName: "Demo",
    exportedAtIso: "2026-12-21T09:00:00.000Z",
  })
    .split("\n")
    .filter((l) => l.startsWith("| "));
  return [lines[0], ...lines.slice(2)].map((l) => l.slice(2, -2).split(" | "));
}

test("FIAB-250: CSV and Markdown exports include the Data workspace column matching JournalView", () => {
  const rows = [
    mkEvent(1, { data_workspace_id: id(25), data_workspace_slug: "ws-rh" }),
    mkEvent(2, { data_workspace_id: id(26), data_workspace_slug: "ws-finance" }),
    mkEvent(3),
  ];
  for (const locale of ["fr", "en"]) {
    for (const format of ["CSV", "MD"]) {
      const displayed = rows.map(
        ({ metadata: m }) => formatDataWorkspaceLabel(m.data_workspace_slug, m.data_workspace_id, locale) ?? "",
      );
      assert.deepEqual(displayed, ["RH", "Finance", ""]);
      const [headers, ...out] = parseExportTable(rows, locale, format);
      assert.equal(headers.at(-1), locale === "fr" ? "Espace métier" : "Data workspace");
      assert.equal(new Set(out.map((r) => JSON.stringify(r))).size, 3);
      assert.deepEqual(out.map((r) => r.at(-1)), ["RH", "Finance", ""]);
      assert.ok(out.every((r) => r.length === headers.length));
    }
  }
});

test("FIAB-251: missing actor stays unspecified instead of being attributed to System in CSV and Markdown", () => {
  const rows = [
    mkEvent(1),
    mkEvent(2, { actor_display_name: "system" }),
    mkEvent(3, { actor_display_name: "Camille" }),
  ];
  for (const locale of ["fr", "en"]) {
    for (const format of ["CSV", "MD"]) {
      const [, ...out] = parseExportTable(rows, locale, format);
      const names = out.map((r) => r[2]);
      const explicit = locale === "fr" ? "Système" : "System";
      const unspecified = locale === "fr" ? "Acteur non renseigné" : "Actor not supplied";
      assert.equal(names[0], unspecified);
      assert.notEqual(names[0], explicit);
      assert.equal(names[1], explicit);
      assert.equal(names[2], "Camille");
    }
  }
});

test("FIAB-252: VerdictDistributionChart distinguishes 99.9% and 0.1% from 100% and 0% in legend and tooltip", () => {
  for (const locale of ["fr", "en"]) {
    for (const [yes, no] of [[1000, 0], [999, 1], [500, 500], [1, 999]]) {
      const ui = shallowView(
        "components/charts/VerdictDistributionChart",
        "VerdictDistributionChart",
        { data: { allow: yes, deny: no, requireApproval: 0 } },
        locale,
      );
      const nodes = ui.render();
      const legend = nodes
        .filter((n) => n.tag === "li" && ["allow", "deny"].includes(n.key))
        .map((n) => textOf(n.children));
      const hover = nodes.find((n) => n.tag === "Tooltip").content;
      const tooltips = [yes, no].map((value, i) =>
        value === 0 ? "" : textOf(hover({ active: true, payload: [{ name: i ? "Denied" : "Allowed", value }] })),
      );
      const expected = locale === "fr" ? ["99,9%", "0,1%"] : ["99.9%", "0.1%"];
      const want = yes === 999 ? expected : yes === 1 ? [...expected].reverse() : yes === 500 ? ["50%", "50%"] : ["100%", "0%"];
      want.forEach((pct, i) => {
        assert.ok(legend[i].endsWith(pct), `legend ${locale} ${yes}/${no}: ${legend[i]} vs ${pct}`);
        if (tooltips[i]) assert.ok(tooltips[i].includes(`(${pct})`), `tooltip ${locale}: ${tooltips[i]} vs ${pct}`);
      });
      ui.close();
    }
  }
});

test("FIAB-253: OverviewView keeps stale warning while retry fetch is still pending", async () => {
  const at = "2026-12-21T09:30:00.000Z";
  const fresh = "2026-12-21T09:31:00.000Z";
  for (const locale of ["fr", "en"]) {
    let reads = 0;
    const hold = Promise.withResolvers();
    const first = makeSummary("24h", at, 20);
    const last = makeSummary("24h", fresh, 23);
    const api = {
      summary: async () => {
        if (++reads === 1) return first;
        if (reads === 2) throw new Error("incident");
        return hold.promise;
      },
      journalTrends: async (win) => makeTrends(win, at),
      guardTelemetry: async () => null,
    };
    const ui = shallowOverview(api, locale);
    const sample = (rows) => ({
      tone: rows.find((p) => p.children === ui.t("snapshotVerified") || p.children === ui.t("staleWarning"))?.tone,
      count: rows.find((p) => p.key === "decisions")?.value,
      date: rows.find((p) => p.iso)?.iso,
    });
    try {
      ui.render();
      const initial = sample(await ui.settle());
      ui.refresh();
      const failed = sample(await ui.settle());
      ui.refresh();
      const pending = sample(await ui.settle());
      hold.resolve(last);
      const recovered = sample(await ui.settle());
      assert.equal(initial.count, "20");
      assert.equal(failed.tone, "amber");
      assert.equal(pending.tone, "amber");
      assert.equal(pending.date, at);
      assert.equal(recovered.count, "23");
      assert.equal(recovered.tone, "emerald");
      assert.equal(recovered.date, fresh);
    } finally {
      ui.close();
    }
  }
});

test("FIAB-254: Journal and Overview tooltips expose full UTC bucket bounds distinguishing shifted intervals", async () => {
  for (const locale of ["fr", "en"]) {
    for (const kind of ["Journal", "Overview"]) {
      for (const win of ["7d", "24h"]) {
        const first = "2026-12-21T08:15:30.000Z";
        const second = win === "7d" ? "2026-12-21T20:15:30.000Z" : "2026-12-22T08:15:30.000Z";
        let at = first;
        const api = {
          summary: async (w) => makeSummary(w, at),
          guardTelemetry: async () => null,
          recentEvents: async () => ({ items: [], next_cursor: null }),
          journalTrends: async (w) => makeTrends(w, at, 2),
        };
        const props = { api, context: trendsCtx, refreshSignal: 0 };
        const ui = kind === "Overview" ? shallowOverview(api, locale) : shallowView("views/JournalView", "JournalView", props, locale);
        function tooltip(nodes) {
          const chart = nodes.find((p) => p.points);
          const component = shallowView("components/charts/ActivityLatencyChart", "ActivityLatencyChart", chart, locale);
          const hover = component.render().find((n) => n.tag === "Tooltip").content;
          const row = chart.points.at(-1);
          const tip = textOf(hover({ active: true, payload: [{ payload: row }] }));
          assert.ok(tip.includes(row.rangeLabel));
          component.close();
          return row.rangeLabel;
        }
        try {
          ui.render();
          const initial = await ui.settle();
          const btnId = (kind === "Journal" ? "journal-trend-" : "overview-period-") + win;
          initial.find((p) => p["data-testid"] === btnId).onClick();
          ui.render();
          const before = tooltip(await ui.settle());
          at = second;
          if (kind === "Overview") ui.refresh();
          else { props.refreshSignal++; ui.render(); }
          const after = tooltip(await ui.settle());
          assert.notEqual(before, after, `${locale} ${kind} ${win} must distinguish shifted UTC buckets`);
          assert.ok(before.includes("UTC") && after.includes("UTC"));
        } finally {
          ui.close();
        }
      }
    }
  }
});

test("FIAB-255: Overview shows unavailable instead of noEventsTitle when time series fail while summary has 24 decisions", async () => {
  const at = "2026-12-21T11:24:46.000Z";
  for (const locale of ["fr", "en"]) {
    let unavailable = true;
    const api = {
      summary: async (win) => makeSummary(win, at, 24),
      journalTrends: async (win) => {
        if (unavailable) throw new Error("incident-tendance");
        return makeTrends(win, at, 1);
      },
      guardTelemetry: async () => { throw new Error("incident-mesure"); },
    };
    const ui = shallowOverview(api, locale);
    try {
      ui.render();
      const failed = await ui.settle();
      assert.equal(failed.find((n) => n.key === "decisions")?.value, "24");
      assert.equal(failed.some((n) => n.children === ui.t("noEventsTitle")), false);
      assert.equal(failed.some((n) => n.children === ui.t("unavailable")), true);
      unavailable = false;
      ui.refresh();
      const recovered = await ui.settle();
      assert.equal(recovered.find((n) => n.points)?.points?.length, 24);
      assert.equal(recovered.some((n) => n.children === ui.t("noEventsTitle")), false);
    } finally {
      ui.close();
    }
  }
});

test("FIAB-256: ActivityLatencyChart renders expandable bucket table locating indeterminate coverage buckets", async () => {
  const at = "2026-12-21T11:24:46.000Z";
  for (const locale of ["fr", "en"]) {
    for (const incomplete of [1, 8]) {
      const base = makeTrends("1h", at, 0);
      const buckets = base.buckets.map((b, i) => (i === incomplete ? { ...b, coverage: "indeterminate", counts: null } : b));
      const parsed = parseJournalTrends({ ...summaryFrame(at), window: "1h", buckets, time_basis: "received_at_utc" }, "1h");
      const api = { recentEvents: async () => ({ items: [], next_cursor: null }), journalTrends: async () => parsed };
      const page = shallowView("views/JournalView", "JournalView", { api, context: trendsCtx, refreshSignal: 0 }, locale);
      page.render();
      const rows = await page.settle();
      const chartArgs = rows.find((p) => p.points);
      const ui = shallowView("components/charts/ActivityLatencyChart", "ActivityLatencyChart", chartArgs, locale);
      const output = ui.render();
      const point = chartArgs.points[incomplete];
      const exposed = output
        .filter((n) => n.tag === "tr" && textOf(n.children).includes(ui.t("indeterminateCoverage")))
        .map((n) => textOf(n.children));
      assert.equal(exposed.length, 1);
      assert.ok(exposed[0].includes(point.rangeLabel));
      page.close();
      ui.close();
    }
  }
});
