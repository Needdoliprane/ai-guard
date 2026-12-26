import assert from "node:assert/strict";
import { test } from "node:test";
import { formatAuditEventsCsv, formatAuditEventsMarkdown } from "../src/export-format.ts";
import { parseHumanEvent } from "../src/human-model.ts";
import { event } from "./human-fixtures.mjs";

const decisions = [
  ["allow","Autorisé","Allowed"], ["deny","Refusé","Denied"],
  ["review","À examiner","Review"], [null,"Sans avis","Unspecified"],
];
const origins = [["observed","Observé","Observed"],["declared","Déclaré","Declared"],["inferred","Inféré","Inferred"]];
const coverages = [
  ["native","Native","Native"], ["observed","Observée","Observed"],
  ["generic","Générique","Generic"], ["partial","Partielle","Partial"],
];

function csvCells(line) {
  const matches = [...line.matchAll(/"((?:""|[^"])*)"(?:,|$)/g)];
  assert.equal(matches.map(m => m[0]).join(""),line);
  return matches.map(m => m[1].replaceAll('""','"'));
}

for (const locale of ["fr","en"]) {
  test(`event reports preserve all counts, categories and row order in ${locale}`, () => {
    const column = locale === "fr" ? 1 : 2;
    const items = [], expected = [];
    for (const decision of decisions) for (const origin of origins) for (const coverage of coverages) {
      const index = items.length + 1;
      const name = `Atelier "Été", lot ${index}`;
      const metadata = { ...event().metadata, id:"00000000-0000-4000-8000-" + String(index).padStart(12,"0"),
        resource_display_name:name, decision:decision[0], provenance:origin[0], coverage:coverage[0] };
      items.push(parseHumanEvent({metadata,content:null},"metadata"));
      expected.push([name,origin[column],decision[column],coverage[column]]);
    }
    const project = cells => {
      assert.equal(cells.length,9);
      return [cells[3],cells[4],cells[5],cells[7]];
    };
    const exportMarkdown = rows => formatAuditEventsMarkdown(rows, {
      locale, workspaceName:"Démonstration", exportedAtIso:"2026-12-01T00:00:00Z",
    });
    const csvRows = rows => formatAuditEventsCsv(rows,locale).trimEnd().split("\r\n").slice(1);
    const mdRows = rows => exportMarkdown(rows).split("\n").filter(line=>line.startsWith("| ")).slice(2);
    assert.deepEqual(csvRows([]),[]);
    assert.deepEqual(mdRows([]),[]);
    assert.deepEqual(csvRows(items).map(s => project(csvCells(s))),expected);
    assert.deepEqual(mdRows(items).map(s => project(s.slice(2,-2).split(" | "))),expected);
  });
}
