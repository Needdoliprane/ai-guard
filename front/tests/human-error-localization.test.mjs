import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiError } from "../src/human-api.ts";
import { catalogue, context, tenantScope } from "./human-fixtures.mjs";
import { quotaBody, usagePage } from "./admin-fixtures.mjs";
import { installNodes } from "./session-dom-fixture.mjs";
import { register } from "node:module";

const css = new URL("../src/overview.css", import.meta.url).href;
register(`data:text/javascript,${encodeURIComponent(`
export async function load(url, context, next) {
  if (url === ${JSON.stringify(css)}) return { format: "module", source: "", shortCircuit: true };
  return next(url, context);
}`)}`, import.meta.url);
const { OverviewView, defaultOverviewPreferences } = await import("../src/overview-view.ts");
const { UsageView } = await import("../src/admin-views.ts");

const tick = () => new Promise((resolve) => setImmediate(resolve));
const contextId = "c".repeat(64);
const stamp = "2026-12-04T10:00:00Z";
const summary = {
  version: 1, context_id: contextId, authorization_version: "a".repeat(64), mode: "administration", evaluated_at: stamp,
  period: { window: "all", from: null, to: stamp }, consistency: "transaction_snapshot",
  sections: Object.fromEntries(["resources", "decisions", "workers", "brokers", "quota", "usage", "attention", "memberships"].map((key) => [key, { status: "not_granted" }])),
  read_receipt: { request_id: "00000000-0000-4000-8000-000000000001", audit_event_id: "00000000-0000-4000-8000-000000000002", received_at: stamp },
};

test("la synthèse conserve sa dernière lecture et localise un timeout connu", async (t) => {
  let view = null;
  t.after(() => view?.close());
  installNodes(t);
  let reads = 0;
  view = new OverviewView({
    context: { ...context(contextId, "administration"), operations: catalogue({ summary_read: tenantScope }) },
    preferences: { ...defaultOverviewPreferences(), window: "all", cadence: 0 },
    read: async () => { if (++reads === 1) return summary; throw new DOMException("signal timed out", "TimeoutError"); },
    budgetStopped: () => false, onAccessDoubt: () => {}, onReadStateChange: () => {}, openSubject: null,
    openLedger: () => {}, canOpenLedger: () => false,
  });
  document.body.append(view.element);
  view.start(); await tick();
  const previousRead = view.element.querySelector("time").textContent;
  await view.refresh();
  const warning = view.element.querySelector(".control-warning");
  assert.ok(warning, "previous summary remains visibly stale");
  assert.match(warning.textContent, /Délai de lecture dépassé/u);
  assert.doesNotMatch(warning.textContent, /signal timed out|TimeoutError/u);
  assert.equal(view.element.querySelector("time").textContent, previousRead, "the previous dated receipt remains visible");
});

test("Usage localise le 503 connu par son code et conserve l’état partiel", async (t) => {
  let view = null;
  t.after(() => view?.close());
  installNodes(t);
  const admin = { ...context("context-admin", "administration"), operations: catalogue({ quota_read: tenantScope, usage_read: tenantScope }) };
  let quotaReads = 0;
  view = new UsageView({ context: admin, quota: async () => {
    if (++quotaReads === 1) return quotaBody(admin.id);
    throw new HumanApiError(503, "identity_unavailable", "The human gateway is unavailable.", "retry");
  }, usage: async () => usagePage(admin.id), budgetStopped: () => false, onReadStateChange: () => {}, onAccessDoubt: () => {} });
  document.body.append(view.element);
  view.start(); await tick();
  await view.refresh();
  const panel = view.element.querySelector(".ov-panel");
  assert.match(panel.textContent, /Données périmées · dernière lecture conservée/u);
  assert.match(panel.textContent, /passerelle de contrôle est temporairement indisponible/u);
  assert.doesNotMatch(panel.textContent, /The human gateway is unavailable/u);
  assert.equal(panel.dataset.state, "stale");
  assert.ok(panel.querySelector(".ov-provenance"), "previous quota reading and provenance stay available as stale");
});
