import assert from "node:assert/strict";
import { test } from "node:test";
import { parseHumanEvent } from "../src/human-model.ts";
import { context, event, uuid, secondUuid } from "./human-fixtures.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

for (const locale of ["fr", "en"]) {
  for (const format of ["csv", "md"]) {
    test(`journal ${format} keeps workspace labels before and after filtering (${locale})`, async t => {
      const row = (id, slug) => parseHumanEvent({
        metadata: { ...event().metadata, id, data_workspace_id: id, data_workspace_slug: slug },
        content: null,
      }, "metadata");
      const items = [row(uuid, "ws-rh"), row(secondUuid, "rh")];
      const api = { recentEvents: async () => ({ items, next_cursor: null, live_cursor: null }) };
      const ui = shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, locale);
      t.after(() => ui.close());
      const originalDocument = globalThis.document;
      globalThis.document = { createElement: () => ({ click() {}, remove() {} }), body: { appendChild() {} } };
      t.after(() => { globalThis.document = originalDocument; });
      let blob;
      t.mock.method(URL, "createObjectURL", value => { blob = value; return "blob:test"; });
      ui.render();
      await ui.settle();
      const exported = async () => {
        const nodes = ui.render();
        const badges = nodes.filter(n => n["data-testid"] === "journal-workspace-badge").map(n => textOf([n]));
        nodes.find(n => n["data-testid"] === "journal-export-" + format).onSelect();
        const text = await blob.text();
        const values = format === "csv"
          ? text.trim().split("\r\n").slice(1).map(s => s.split(",").at(-1).slice(1, -1))
          : text.split("\n").filter(s => s.startsWith("|")).slice(2).map(s => s.split("|").at(-2).trim());
        return { badges, values };
      };
      const whole = await exported();
      ui.render().find(n => n["data-testid"] === "journal-ws-filter-rh").onClick();
      const selected = await exported();
      assert.deepEqual(whole.badges, ["RH #1", "RH #2"]);
      assert.deepEqual(selected.badges, ["RH #2"]);
      assert.deepEqual([whole.values, selected.values], [whole.badges, selected.badges]);
    });
  }
}
