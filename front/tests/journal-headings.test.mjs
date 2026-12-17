import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("the Markdown heading names the active search and unspecified decision", async t => {
  const item = { metadata: {
    id: "1", received_at: "2026-03-29T04:29:00Z", kind: "allocation.finished", source: "worker",
    provenance: "observed", decision: null, resource: { kind: "project", resource_id: "Target" },
    resource_display_name: "Target",
  } };
  const render = view("views/JournalView", "JournalView", dashboard({
    recentEvents: async () => ({ items: [item], next_cursor: null }),
    journalTrends: async () => ({ buckets: [] }),
  }));
  const control = key => render().find(p => p["data-testid"] === "journal-" + key);
  render();
  await setImmediate();
  control("filter-none").onClick();
  control("search-input").onChange({ target: { value: "  Target  " } });
  // Stop at the handoff of the finished file, before any browser interaction.
  let file;
  const captured = new Error("file captured");
  t.mock.method(URL, "createObjectURL", blob => { file = blob; throw captured; });
  assert.throws(() => control("export-md").onSelect(), e => e === captured);
  const markdown = await file.text();
  assert.match(markdown, /\*\*Active filters\*\*: .*unspecified · Search: Target$/im);
  assert.match(markdown, /\| Unspecified \|/);
});
