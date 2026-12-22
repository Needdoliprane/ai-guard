import assert from "node:assert/strict";
import { test } from "node:test";
import { parseHumanSummary } from "../src/summary-model.ts";
import { view } from "./dashboard-render.mjs";

const context = {
  id: "c".repeat(64), tenant_id: "demo", mode: "administration",
  operations: [{ operation: "summary_read", permission: "granted", availability: "available" }],
};
const at = "2026-12-01T00:00:00Z";
function snapshot(overrides) {
  const keys = ["resources", "decisions", "workers", "brokers", "quota", "usage", "attention", "memberships"];
  return parseHumanSummary({
    version: 1, context_id: context.id, authorization_version: "a".repeat(64), mode: "administration",
    evaluated_at: at, period: { window: "24h", from: "2026-11-30T00:00:00Z", to: at },
    consistency: "transaction_snapshot",
    sections: { ...Object.fromEntries(keys.map(key => [key, { status: "not_granted" }])), ...overrides },
    read_receipt: {
      request_id: "00000000-0000-4000-8000-000000000001",
      audit_event_id: "00000000-0000-4000-8000-000000000002", received_at: at,
    },
  }, { contextId: context.id, authorizationVersion: "a".repeat(64) });
}

async function cards(overrides) {
  const summary = snapshot(overrides);
  const api = { summary: async () => summary, guardTelemetry: async () => null, readBudgetStopped: true };
  const render = view("views/OverviewView", "OverviewView", { api, context, refreshSignal: 0 });
  render();
  await new Promise(resolve => setImmediate(resolve));
  return render();
}

test("FIAB-168: active users exclude disabled accounts with an active membership", async () => {
  // Three active memberships, one of those accounts is disabled. A fourth membership is inactive.
  const data = { by_state: { active: "3", inactive: "1" }, inactive_accounts: "1" };
  const props = await cards({ memberships: { status: "ready", coverage: "authorized_selection", data } });
  const card = props.find(item => item.label === "usersActive");
  assert.deepEqual([card.value, card.sublabel], ["2", "2 inactive"]);
});

test("FIAB-169: attention badge counts all reported facts, including those beyond the first 50", async () => {
  // The registry computes the two group totals before capping its list at 50.
  const items = Array.from({ length: 50 }, (_, index) => ({
    subject_id: "00000000-0000-4000-8000-" + String(index + 1).padStart(12, "0"),
    subject_kind: "worker", kind: index < 48 ? "worker_in_doubt" : "worker_oom_killed", at,
  }));
  const data = { by_kind: { worker_in_doubt: "48", worker_oom_killed: "3" }, items, has_more: true };
  const props = await cards({ attention: { status: "ready", coverage: "complete_registry", data } });
  const title = props.find(item => item.title === "attentionTitle");
  assert.equal(String(title.action.props.children), "51");
});
