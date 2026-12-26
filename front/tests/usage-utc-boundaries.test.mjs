import assert from "node:assert/strict";
import { test } from "node:test";
import { parseUsagePage } from "../src/admin-model.ts";
import { HumanContractError } from "../src/human-model.ts";
import { catalogue, context, uuid, secondUuid } from "./human-fixtures.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

const expected = { contextId: "a".repeat(64), authorizationVersion: "b".repeat(64) };
const at = "2026-12-01T00:00:00Z";
const row = {
  attempt_id: uuid, worker_id: uuid, terminal_observation_id: secondUuid, method_version: 1, billable: false,
  duration_ns: "1000000000", cpu_millicore_nanoseconds: "2000000000000", memory_byte_nanoseconds: "1073741824000000000",
  started_at: "2026-11-30T23:59:59.000000000Z", finished_at: "2026-12-01T00:00:00.000000000Z",
  source: { authority_id: uuid, runtime_kind: "docker", container_id: "fixture", spec_hash: "b".repeat(64), provenance: "observed" },
};
const page = extra => ({
  version: 1, context_id: expected.contextId, authorization_version: expected.authorizationVersion,
  evaluated_at: at, source: "tenant_terminal_allocations", method_version: 1, billable: false,
  items: [row, {...row, attempt_id: secondUuid, ...extra}], has_more: false, next_cursor: null,
  read_receipt: {request_id: uuid, audit_event_id: secondUuid, received_at: at},
});
for (const [started_at, finished_at] of [
  ["2016-12-31T23:59:59.125000000Z", "2016-12-31T23:59:60.125000000Z"],
  ["+10000-01-01T00:59:58.123456789Z", "+10000-01-01T00:59:59.123456789Z"],
]) {
  test("keep both ledger rows and display the exceptional UTC instant " + finished_at, async t => {
    const raw = page({ started_at, finished_at });
    assert.doesNotThrow(() => parseUsagePage(raw, expected));
    const decoded = parseUsagePage(raw, expected);
    assert.deepEqual(decoded.items, raw.items);
    const api = {readBudgetStopped: false, quota: async () => null, usage: async () => decoded};
    const operations = catalogue({usage_read: ["granted", "tenant", "available"]});
    const ui = shallowView("views/UsageView", "UsageView", {api, context:{...context(),operations}, refreshSignal:0}, "en");
    t.after(() => ui.close());
    ui.render();
    const nodes = await ui.settle();
    assert.ok(nodes.some(n => n.tag === "td" && textOf([n]).includes(finished_at)));
  });
}

test("reject non-canonical or impossible dates without changing the ordinary page", () => {
  for (const finished_at of ["2026-02-31T12:00:00.000000000Z", "2016-12-31T23:59:61.000000000Z",
    "2016-12-31T23:59:60Z", "+10000-02-30T00:00:00.000000000Z", "+10000-01-01T00:00:00Z"]) {
    assert.throws(() => parseUsagePage(page({finished_at}), expected), HumanContractError);
  }
  assert.equal(parseUsagePage(page({}), expected).items.length, 2);
});
