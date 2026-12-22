import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { view } from "./dashboard-render.mjs";
import { context, event } from "./human-fixtures.mjs";
import { parseHumanEvent } from "../src/human-model.ts";
import { formatAuditEventsCsv, formatAuditEventsMarkdown } from "../src/export-format.ts";

const uuid = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const items = [11, 12, 11, 13].map((project, i) => parseHumanEvent({
  metadata: {
    ...event().metadata, id: uuid(i + 1), resource: { kind: "project", resource_id: uuid(project) },
    decision: i === 1 ? "deny" : "allow",
    ...(i === 3 ? { resource_display_name: "Orion" } : {}),
  }, content: null,
}, "metadata"));

for (const locale of ["fr", "en"]) {
  test("journal exports group repeated projects without changing a supplied name in " + locale, () => {
    const prefix = locale === "fr" ? "Projet" : "Project";
    const expected = [prefix + " #1", prefix + " #2", prefix + " #1", "Orion"];
    const csv = formatAuditEventsCsv(items, locale).trimEnd().split("\r\n").slice(1);
    const md = formatAuditEventsMarkdown(items, {
      locale, workspaceName: "Demo", exportedAtIso: "2026-11-01T12:06:00Z",
    }).split("\n").filter(line => line.startsWith("| ")).slice(2);
    assert.deepEqual(csv.map(line => line.split('","')[3]), expected);
    assert.deepEqual(md.map(line => line.split(" | ")[3]), expected);
  });
}

test("FIAB-172: journal rows, detail and filtered view agree on project labels", async () => {
  const api = { recentEvents: async () => ({ items, next_cursor: null }) };
  const render = view("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 });
  render();
  await setImmediate();
  const labels = () => render().filter(p => p["data-label"] === "resourceColumn").map(p => p.children);
  assert.deepEqual(labels(), ["Project #1", "Project #2", "Project #1", "Orion"]);
  render().filter(p => p["data-testid"] === "journal-inspect-btn")[2].onClick();
  const drawer = render().find(p => p.dataTestId === "journal-inspection-drawer");
  assert.equal(drawer.summary.what, "Project #1");
  // FIAB-808: verify the exact third event reference is opened, not the first event of the same project.
  assert.equal(drawer.summary.primaryRefId, uuid(3), "R3-05 (FIAB-808): open the third event, not the first from its project");
  drawer.onClose();
  render().find(p => p["data-testid"] === "journal-filter-deny").onClick();
  assert.deepEqual(labels(), ["Project #2"]);
});
