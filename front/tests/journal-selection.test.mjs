import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("All clears an absent workspace filter without changing search or decision", async () => {
  const event = (id, name, decision, tags = {}) => ({ metadata: {
    id, kind: "allocation.finished", received_at: "2026-03-29T04:29:00Z", source: "worker",
    provenance: "observed", resource: { kind: "project", resource_id: "lot" },
    resource_display_name: name, decision, ...tags,
  } });
  let items = [event("1", "Target", "deny", { data_workspace_id: "group", data_workspace_slug: "studio" })];
  const props = dashboard({
    recentEvents: async () => ({ items, next_cursor: null }),
    journalTrends: async () => ({ buckets: [] }),
  });
  const render = view("views/JournalView", "JournalView", props);
  const control = key => render().find(p => p["data-testid"] === "journal-" + key);
  render();
  await setImmediate();
  control("ws-filter-studio").onClick();
  control("filter-deny").onClick();
  control("search-input").onChange({ target: { value: "Target" } });
  items = [event("4", "Other", "deny"), event("3", "Target", "allow"), event("2", "Target", "deny")];
  props.refreshSignal++;
  render();
  await setImmediate();
  assert.equal(control("export-menu").disabled, true);
  assert.ok(control("ws-filter-all"), "All is unreachable while the workspace filter still hides every row");
  control("ws-filter-all").onClick();
  assert.equal(control("filter-deny")["aria-pressed"], true);
  assert.equal(control("search-input").value, "Target");
  assert.equal(control("export-menu").disabled, false);
  assert.equal(render().filter(p => p["data-testid"] === "journal-inspect-btn").length, 1);
  assert.equal(control("workspace-filter-bar"), undefined);
});
