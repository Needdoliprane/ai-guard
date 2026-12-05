// The 360° summary leads to the exact views behind its rows, only when the catalogue offers them to this context.
// Real OverviewView over the minimal DOM fixture; the host decides, as the dashboard does, from the catalogue.
import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { HumanApiError } from "../src/human-api.ts";
import { installNodes } from "./session-dom-fixture.mjs";

// Node exercises the view's DOM without applying its stylesheet.
const css = new URL("../src/overview.css", import.meta.url).href;
register(`data:text/javascript,${encodeURIComponent(`
export async function load(url, context, next) {
  if (url === ${JSON.stringify(css)}) return { format: "module", source: "", shortCircuit: true };
  return next(url, context);
}`)}`, import.meta.url);
const { OverviewView, defaultOverviewPreferences } = await import("../src/overview-view.ts");

const contextId = "c".repeat(64);
const context = { id: contextId, authorization_version: "a".repeat(64), mode: "administration", tenant_id: "A", operations: [] };
const ready = (data, coverage = "complete_registry") => ({ status: "ready", coverage, data });
const summary = (evaluatedAt = "2026-11-29T12:00:00Z") => ({
  version: 1, context_id: contextId, authorization_version: "a".repeat(64), mode: "administration", evaluated_at: evaluatedAt,
  period: { window: "24h", from: "2026-11-28T12:00:00Z", to: evaluatedAt }, consistency: "transaction_snapshot",
  sections: {
    resources: ready({ by_kind: { session: "3", agent: "2", sandbox: "1", project: "0" } }, "authorized_selection"),
    decisions: ready({ by_outcome: { allow: "4", deny: "1", review: "0" }, complete: true, oldest_counted_at: null }, "verified_journal"),
    workers: ready({ by_state: { running: "2" }, quota_held: "2", groups: [], groups_complete: true, runtime_inventory: "unknown" }),
    brokers: { status: "not_granted" },
    quota: { status: "unavailable", code: "capacity_exceeded" },
    usage: { status: "not_granted" },
    attention: { status: "not_granted" },
    memberships: ready({ by_state: { active: "2", inactive: "1" }, inactive_accounts: "0" }, "authorized_selection"),
  },
  read_receipt: { request_id: "00000000-0000-4000-8000-000000000001", audit_event_id: "00000000-0000-4000-8000-000000000002", received_at: evaluatedAt },
});
const settle = () => new Promise((resolve) => setImmediate(resolve));
const links = (view) => Object.fromEntries(view.element.querySelectorAll("tr").filter((row) => row.dataset.ledgerRow)
  .map((row) => [row.dataset.ledgerRow, row.querySelectorAll("button").find((node) => node.dataset.ledgerOpen)?.dataset.ledgerOpen ?? null]));

function overview(t, offered, read) {
  // Close the view before the fixture's globals are restored (hooks run in registration order).
  let view = null; t.after(() => view?.close());
  installNodes(t);
  const opened = [];
  view = new OverviewView({ context, preferences: { ...defaultOverviewPreferences(), cadence: 0 },
    read, budgetStopped: () => false, onAccessDoubt: () => opened.push("doubt"), onReadStateChange: () => {},
    openSubject: null, openLedger: (row) => opened.push(row), canOpenLedger: (row) => offered.has(row) });
  document.body.append(view.element);
  return { view, opened };
}

test("chaque ligne de la synthèse mène à sa vue exacte seulement si le catalogue l’offre maintenant", async (t) => {
  const offered = new Set(["memberships", "workers", "resources", "decisions", "quota"]);
  const { view, opened } = overview(t, offered, async () => summary());
  view.start(); await settle();
  assert.deepEqual(links(view), { memberships: "memberships", workers: "workers", brokers: null, resources: "resources", decisions: "decisions", quota: "quota", usage: null });
  const users = view.element.querySelectorAll("tr").find((row) => row.dataset.ledgerRow === "memberships");
  assert.match(users.textContent, /2appartenances actives/u);
  assert.match(users.textContent, /0comptes désactivés encore membres/u);
  // A row without an offered view says so instead of showing an inert command.
  const brokers = view.element.querySelectorAll("tr").find((row) => row.dataset.ledgerRow === "brokers");
  assert.match(brokers.textContent, /Aucune vue détaillée offerte/);
  // An unavailable section still leads to its exact view, which reads under its own authorization.
  const quota = view.element.querySelectorAll("tr").find((row) => row.dataset.ledgerRow === "quota");
  assert.equal(quota.dataset.sourceState, "unavailable");
  quota.querySelectorAll("button")[0].click();
  assert.deepEqual(opened, ["quota"]);
  // A right withdrawn after rendering: the command opens nothing.
  const resources = view.element.querySelectorAll("button").find((node) => node.dataset.ledgerOpen === "resources");
  offered.delete("resources");
  resources.click();
  assert.deepEqual(opened, ["quota"]);
});

test("une relecture garde le focus sur la commande, et un refus retire la synthèse et ses liens", async (t) => {
  const offered = new Set(["resources"]);
  let answer = async () => summary();
  const { view, opened } = overview(t, offered, () => answer());
  view.start(); await settle();
  const first = view.element.querySelectorAll("button").find((node) => node.dataset.ledgerOpen === "resources");
  first.focus();
  answer = async () => summary("2026-11-29T12:00:30Z");
  await view.refresh(); await settle();
  const second = view.element.querySelectorAll("button").find((node) => node.dataset.ledgerOpen === "resources");
  assert.notEqual(second, first, "the ledger is rebuilt by the reread");
  assert.equal(document.activeElement, second, "the focus follows the same command");
  answer = async () => { throw new HumanApiError(403, "permission_denied", "Refusé.", "review_permissions"); };
  await view.refresh(); await settle();
  assert.equal(view.element.dataset.state, "refused");
  assert.equal(view.element.querySelectorAll("button").filter((node) => node.dataset.ledgerOpen).length, 0);
  assert.equal(view.element.querySelectorAll("tr").length, 0, "no previous value survives a refusal");
  assert.deepEqual(opened, ["doubt"]);
});

test("changer de période pendant une lecture en vol annule l’ancienne et publie le reçu exact de la nouvelle", async (t) => {
  const requests = [];
  const fromFor = (window) => ({ "24h": "2026-11-28T12:00:00Z", "7d": "2026-11-22T12:00:00Z", "30d": "2026-10-30T12:00:00Z", all: null })[window];
  const summaryFor = (window, requestId) => ({
    ...summary(),
    period: { window, from: fromFor(window), to: "2026-11-29T12:00:00Z" },
    read_receipt: { request_id: requestId, audit_event_id: "00000000-0000-4000-8000-000000000002", received_at: "2026-11-29T12:00:00Z" },
  });
  const { view } = overview(t, new Set(["decisions"]), (window, signal) => new Promise((resolve) => {
    requests.push({ window, signal, resolve });
  }));
  view.start(); await settle();
  assert.equal(requests.length, 1);
  assert.equal(requests[0].window, "24h");
  const select = view.element.querySelectorAll("select").find((node) => node.id === "ov-window");
  select.value = "7d";
  select.dispatchEvent(new Event("change"));
  await settle();
  assert.equal(requests[0].signal.aborted, true, "superseded 24h read must be aborted");
  assert.equal(requests.length, 2, "7d read must be issued immediately");
  assert.equal(requests[1].window, "7d");
  // Resolve the superseded 24h promise first: it must NOT mark the view ready with a 24h receipt.
  requests[0].resolve(summaryFor("24h", "11111111-1111-4111-8111-111111111111"));
  await settle();
  assert.notEqual(view.element.dataset.state, "ready", "stale 24h response must never settle a 7d selection");
  // Resolve the 7d response: now the view is ready with the 7d receipt and label.
  requests[1].resolve(summaryFor("7d", "77777777-7777-4777-8777-777777777777"));
  await settle();
  assert.equal(view.element.dataset.state, "ready");
  assert.match(view.element.textContent, /77777777/);
  assert.match(view.element.textContent, /période 7 jours/);
});

test("changer de période après un état ready invalide immédiatement l’ancien reçu, et une période incohérente reste récupérable", async (t) => {
  const requests = [];
  const fromFor = (window) => ({ "24h": "2026-11-28T12:00:00Z", "7d": "2026-11-22T12:00:00Z", "30d": "2026-10-30T12:00:00Z", all: null })[window];
  const summaryFor = (window, requestId, evaluatedAt = "2026-11-29T12:00:00Z") => ({
    ...summary(evaluatedAt),
    period: { window, from: fromFor(window), to: evaluatedAt },
    read_receipt: { request_id: requestId, audit_event_id: "00000000-0000-4000-8000-000000000002", received_at: evaluatedAt },
  });
  const { view } = overview(t, new Set(["decisions"]), (window, signal) => new Promise((resolve) => {
    requests.push({ window, signal, resolve });
  }));
  view.start(); await settle();
  requests[0].resolve(summaryFor("24h", "24242424-2424-4242-8242-242424242424"));
  await settle();
  assert.equal(view.element.dataset.state, "ready");
  assert.match(view.element.textContent, /24242424/);

  // Switch to 7d while previous summary was ready: old 24h receipt MUST disappear immediately!
  const select = view.element.querySelectorAll("select").find((node) => node.id === "ov-window");
  select.value = "7d";
  select.dispatchEvent(new Event("change"));
  await settle();
  assert.equal(view.element.dataset.state, "loading", "old ready receipt must be invalidated immediately on period change");
  assert.doesNotMatch(view.element.textContent, /24242424/, "stale 24h receipt must not remain visible while loading 7d");

  // Server answers with mismatched 24h period for 7d request: MUST exit loading into recoverable error!
  requests[1].resolve(summaryFor("24h", "99999999-9999-4999-8999-999999999999"));
  await settle();
  assert.equal(view.element.dataset.state, "error", "mismatched period response must transition to recoverable error, never stay stuck loading");
  assert.equal(view.reading, false);
  assert.doesNotMatch(view.element.textContent, /99999999/);

  // Explicit refresh recovers cleanly when server returns the requested 7d period.
  const refresh = view.element.querySelectorAll("button").find((node) => node.dataset.focusKey === "ov-refresh");
  refresh.click();
  await settle();
  assert.equal(requests.length, 3);
  assert.equal(requests[2].window, "7d");
  requests[2].resolve(summaryFor("7d", "77777777-7777-4777-8777-777777777777"));
  await settle();
  assert.equal(view.element.dataset.state, "ready");
  assert.match(view.element.textContent, /77777777/);
});

test("filterEvents aligne la fenêtre du Journal sur la référence temporelle de la synthèse 360°", async () => {
  const { filterEvents, defaultEventFilter } = await import("../src/supervision-model.ts");
  const eventAt = (id, received_at) => ({
    metadata: {
      id, kind: "security.decision", source: "gateway", received_at,
      resource: { kind: "session", resource_id: "s-1" },
      decision: "allow", provenance: "observed", coverage: "complete",
    },
  });
  const items = [
    eventAt("too-old", "2026-11-28T11:59:59Z"),
    eventAt("in-window", "2026-11-28T12:00:00Z"),
    eventAt("at-ref", "2026-11-29T12:00:00Z"),
    eventAt("after-ref", "2026-11-29T12:00:01Z"),
  ];
  const filtered = filterEvents(items, {
    ...defaultEventFilter(),
    period: "24h",
    periodReference: "2026-11-29T12:00:00Z",
  }, Date.parse("2026-12-02T00:00:00Z"));
  assert.deepEqual(filtered.map((item) => item.metadata.id), ["in-window", "at-ref"]);
});

test("journal manual rolling period bounds both ends when browser and gateway clocks differ", async () => {
  const { filterEvents, defaultEventFilter } = await import("../src/supervision-model.ts");
  const now = Date.parse("2026-12-02T10:00:00Z");
  const row = (id, received_at) => ({
    metadata: {
      id, kind: "qa.decision", source: "gateway", received_at,
      resource: { kind: "session", resource_id: "s1" }, decision: "allow",
      provenance: "observed", coverage: "complete",
    },
  });
  const result = filterEvents([
    row("before", "2026-12-01T09:59:59Z"),
    row("at-start", "2026-12-01T10:00:00Z"),
    row("at-end", "2026-12-02T10:00:00Z"),
    row("future", "2026-12-04T10:00:00Z"),
  ], { ...defaultEventFilter(), period: "24h", periodReference: null }, now);
  assert.deepEqual(result.map(({ metadata }) => metadata.id), ["at-start", "at-end"]);
});

test("manual overview cadence does not consume another read when a tab becomes visible", async (t) => {
  let reads = 0;
  const { view } = overview(t, new Set(["decisions"]), async () => { reads++; return summary(); });
  view.start();
  await settle();
  assert.equal(reads, 1, "initial entry reads the selected context");
  document.visibilityState = "hidden";
  document.dispatchEvent(new Event("visibilitychange"));
  await settle();
  document.visibilityState = "visible";
  document.dispatchEvent(new Event("visibilitychange"));
  await settle();
  assert.equal(reads, 1, "returning to a manually refreshed tab must not issue an audited read");
  await view.refresh();
  assert.equal(reads, 2, "an explicit refresh is still available");
});

test("automatic overview cadence resumes with a fresh read on return to a visible tab", async (t) => {
  let reads = 0;
  const { view } = overview(t, new Set(["decisions"]), async () => { reads++; return summary(); });
  view.start();
  await settle();
  const cadence = view.element.querySelectorAll("select").find((node) => node.id === "ov-cadence");
  cadence.value = "30000";
  cadence.dispatchEvent(new Event("change"));
  document.visibilityState = "hidden";
  document.dispatchEvent(new Event("visibilitychange"));
  await settle();
  document.visibilityState = "visible";
  document.dispatchEvent(new Event("visibilitychange"));
  await settle();
  assert.equal(reads, 2);
});

test("bounded decision summary states sequence-cap partial coverage without claiming continuous coverage", async (t) => {
  const partial = summary();
  partial.sections.decisions.data = {
    by_outcome: { allow: "20000", deny: "0", review: "0" },
    complete: false,
    oldest_counted_at: "2026-11-28T12:00:00.001Z",
  };
  const { view } = overview(t, new Set(["decisions"]), async () => partial);
  view.start();
  await settle();
  const row = view.element.querySelectorAll("tr").find((r) => r.dataset.ledgerRow === "decisions");
  assert.ok(row);
  assert.match(row.textContent, /budget|partiel|limite/i);
  assert.doesNotMatch(row.textContent, /comptées depuis/i);
});


test("la synthèse garde les petites allocations positives et trace uniquement le quota offert", async (t) => {
  const initial = summary();
  initial.sections.usage = ready({ allocations: "1", duration_ns: "500000000", cpu_millicore_nanoseconds: "300000000" });
  const { view } = overview(t, new Set(), async () => initial);
  await view.refresh();
  const row = (key) => view.element.querySelectorAll("tr").find((item) => item.dataset.ledgerRow === key);
  assert.match(row("usage").textContent, /< 1secondes allouées/);
  assert.match(row("usage").textContent, /< 1milliCPU·s/);
  assert.equal(row("quota").querySelectorAll("svg").length, 0);
  initial.sections.quota = ready({ max_active_workers: "4", held_workers: "1", max_cpu_millis: "5000", held_cpu_millis: "500",
    max_memory_bytes: "1073741824", held_memory_bytes: "0" });
  await view.refresh();
  assert.equal(row("quota").querySelectorAll("svg").length, 3);
  assert.equal(row("quota").querySelector("rect").getAttribute("width"), "250");
});


test("la synthèse regroupe seulement les états explicitement nuls et laisse les états absents inconnus", async (t) => {
  const snapshot = summary();
  snapshot.sections.workers.data.by_state = { reserved: "1", terminal: "0", cancelled: "0" };
  const { view } = overview(t, new Set(), async () => snapshot);
  await view.refresh();
  const row = view.element.querySelectorAll("tr").find((item) => item.dataset.ledgerRow === "workers");
  assert.match(row.textContent, /1Réservés/);
  assert.equal(row.querySelector(".ov-zero-states").textContent, "À zéro · Terminés · Annulés");
  assert.doesNotMatch(row.textContent, /En cours selon le contrôle/);
});
