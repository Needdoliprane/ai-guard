import assert from "node:assert/strict";
import { test } from "node:test";
import { parseHumanEvent } from "../src/human-model.ts";
import { context, event } from "./human-fixtures.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

const id = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const rows = [11, 12, 11, 12].map((project, i) => parseHumanEvent({
  metadata: { ...event().metadata, id: id(i + 1), resource: {kind: "project", resource_id: id(project)} },
  content: null,
}, "metadata"));

for (const locale of ["fr", "en"]) {
  test(`scoping an unnamed project retains the selected reference through both exports (${locale})`, async t => {
    const calls = [];
    const api = { recentEvents: async ({resource}) => {
      calls.push(resource);
      const items = resource ? rows.filter(r => r.metadata.resource.resource_id === resource.resource_id) : rows;
      return {items, next_cursor: null, live_cursor: null};
    }};
    const ui = shallowView("views/JournalView", "JournalView", {api, context:context(),refreshSignal:0}, locale);
    t.after(() => ui.close());
    const original = globalThis.document;
    globalThis.document = { createElement: () => ({ click() {}, remove() {} }), body: { appendChild() {} } };
    t.after(() => { globalThis.document = original; });
    let content;
    t.mock.method(URL, "createObjectURL", blob => { content = blob.text(); return "blob:test"; });
    const labels = nodes => nodes.filter(n => n["data-label"] === ui.t("resourceColumn")).map(n => n.children);
    ui.render();
    let nodes = await ui.settle();
    const label = locale === "fr" ? "Projet #2" : "Project #2";
    assert.equal(labels(nodes)[1], label);
    nodes.filter(n => n.children === (locale === "fr" ? "Limiter" : "Limit"))[1].onClick();
    ui.render();
    nodes = await ui.settle();
    assert.deepEqual(calls, [undefined, rows[1].metadata.resource]);
    nodes.find(n => n["data-testid"] === "journal-inspect-btn").onClick();
    const detail = ui.render().find(n => n.dataTestId === "journal-inspection-drawer");
    assert.equal(detail.summary.primaryRefId, id(2));
    detail.onClose();
    nodes.find(n => n["data-testid"] === "journal-export-csv").onSelect();
    const csv = (await content).trimEnd().split("\r\n").slice(1).map(s => s.split('","')[3]);
    nodes.find(n => n["data-testid"] === "journal-export-md").onSelect();
    const report = await content;
    const md = report.split("\n").filter(s=>s.startsWith("| ")).slice(2).map(s => s.split(" | ")[3]);
    assert.ok(report.split("\n").filter(s=>s.startsWith("- ")).some(line => line.includes(label)));
    assert.deepEqual([labels(nodes), detail.summary.what, csv, md],
      [[label,label],label,[label,label],[label,label]]);
  });
}
