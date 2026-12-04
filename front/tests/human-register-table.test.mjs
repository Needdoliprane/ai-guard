import assert from "node:assert/strict";
import { test } from "node:test";
import { installNodes } from "./session-dom-fixture.mjs";
import { el } from "../src/dom.ts";
import { registerTable } from "../src/human-register-table.ts";
import { brokerLeaseRemaining, parseHumanOwnedBrokerPage } from "../src/human-owned-brokers.ts";
import { ownedBrokerPage } from "./owned-brokers-fixture.mjs";

import { register } from "node:module";
import { catalogue, context, errorResponse, identity, own, page, resource } from "./human-fixtures.mjs";
register("data:text/javascript," + encodeURIComponent(
  'export async function load(url, ctx, next) { return url.endsWith(".css") ? { format: "module", source: "", shortCircuit: true } : next(url, ctx); }'
), import.meta.url);
const { HumanDashboard } = await import("../src/human-view.ts");

test("recherche des lignes déjà reçues, avec les mêmes rubriques sur mobile", (t) => {
  installNodes(t);
  const items = ["Bail périmé", "Bail courant"].map((state, index) => el("tr", "",
    el("td", "", `broker-${index}`), el("td", "", state)));
  const filter = { query: "" };
  const registry = registerTable("Brokers de la page", ["Identité", "État"], items, filter);
  const input = registry.querySelector("input");
  const status = registry.descendants().find((node) => node.getAttribute("role") === "status");
  assert.deepEqual(items[0].children.map((cell) => cell.getAttribute("data-label")), ["Identité", "État"]);
  assert.equal(items[0].children[0].getAttribute("role"), "rowheader");
  for (const [needle, visible, result] of [
    ["PERIME broker", [true, false], "1 / 2 sur cette page"],
    ["introuvable", [false, false], "Aucune correspondance sur cette page."],
    ["", [true, true], ""],
  ]) {
    input.value = needle;
    input.dispatchEvent(new Event("input"));
    assert.deepEqual(items.map((row) => !row.hidden), visible);
    assert.equal(status.textContent, result);
    assert.equal(filter.query, needle);
  }
  const fresh = registerTable("Ressources", ["Type"], [el("tr", "", el("td", "", "Projet"))], { query: "absente" });
  assert.equal(fresh.querySelector("input").value, "absente");
  assert.ok(fresh.descendants().some((row) => row.tag === "tr" && row.hidden));
});
test("le bail ne représente que la part restante à l’évaluation du contrôle", () => {
  const page = parseHumanOwnedBrokerPage(ownedBrokerPage());
  const item = page.items[0];
  const heartbeat = { ...item.last_heartbeat, received_at: "2026-11-01T12:00:00Z", lease_expires_at: "2026-11-01T12:00:30Z" };
  const broker = { ...item, last_heartbeat: heartbeat };
  assert.deepEqual(brokerLeaseRemaining(broker, "2026-11-01T12:00:15Z"),
    { remaining: 15000000000n, duration: 30000000000n, label: "15 s à l’évaluation serveur" });
  assert.equal(brokerLeaseRemaining(broker, "2026-11-01T12:00:29.999999999Z").label, "Moins de 1 s à l’évaluation serveur");
  for (const state of ["unseen", "stale", "expired", "revoked", "clock_uncertain"])
    assert.equal(brokerLeaseRemaining({ ...broker, state }, "2026-11-01T12:00:15Z"), null);
  for (const value of [
    { ...broker, last_heartbeat: null },
    { ...broker, owned: { ...broker.owned, clock_uncertain: true } },
    { ...broker, last_heartbeat: { ...heartbeat, incarnation_id: "ancienne-incarnation" } },
  ]) assert.equal(brokerLeaseRemaining(value, "2026-11-01T12:00:15Z"), null);
  for (const evaluation of ["2026-11-01T11:59:59Z", "2026-11-01T12:00:30Z", "2026-11-01T11:59:60Z"])
    assert.equal(brokerLeaseRemaining(broker, evaluation), null);
});
test("la recherche conserve les autorisations et un budget épuisé bloque visiblement l’export", async (t) => {
  const personal = { ...context(), operations: catalogue({ resources_read: own, events_read_metadata: own, events_export: own }) };
  let reads = 0;
  let dashboard;
  t.after(() => dashboard?.close());
  const root = installNodes(t, { fetch: async (path) => {
    reads++;
    if (path.endsWith("/identity")) return Response.json({ ...identity(), contexts: [personal] });
    if (path.startsWith("/api/v1/human/resources")) return Response.json(page(personal.id, [resource("session-a"), resource("session-b")]));
    if (path.startsWith("/api/v1/human/events?")) return errorResponse(429, "audit_read_budget_exhausted", "contact_operator");
    assert.fail("Lecture inattendue " + path);
  } });
  dashboard = new HumanDashboard(root, "fixture-owner", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  const byKey = (key) => root.querySelector(`[data-focus-key="${key}"]`);
  await dashboard.start();
  byKey("context-0").click();
  await new Promise((resolve) => setImmediate(resolve));
  const before = reads;
  const search = byKey("human-register-search");
  search.value = "session-b";
  search.dispatchEvent(new Event("input"));
  assert.equal(reads, before);
  const rows = root.querySelectorAll(".human-resource-row");
  assert.deepEqual(rows.map((row) => row.hidden), [true, false]);
  byKey("resource-metadata-1").click();
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(root.querySelector(".human-budget-stop"));
  assert.equal(byKey("human-export").disabled, true);
  assert.equal(root.querySelector(".human-event-row"), null);
  const after = reads;
  byKey("human-export").click();
  assert.equal(reads, after);
});

test("relire le registre conserve l’aide et son focus, quitter le contexte les retire", async (t) => {
  const personal = { ...context(), operations: catalogue({ resources_read: own, events_read_metadata: own }) };
  let dashboard;
  t.after(() => dashboard?.close());
  const root = installNodes(t, { fetch: async (path) => {
    if (path.endsWith("/identity")) return Response.json({ ...identity(), contexts: [personal] });
    if (path.startsWith("/api/v1/human/resources")) return Response.json(page(personal.id, [resource("session-a")]));
    if (path.startsWith("/api/v1/human/events?")) return Response.json(page(personal.id, [], { view: "metadata" }));
    assert.fail("Lecture inattendue " + path);
  } });
  dashboard = new HumanDashboard(root, "fixture-owner", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  const byKey = (key) => root.querySelector(`[data-focus-key="${key}"]`);
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  async function openEventPage() {
    byKey("context-0").click();
    await tick();
    byKey("resource-metadata-0").click();
    await tick();
  }
  await dashboard.start();
  await openEventPage();
  const summary = byKey("human-export-help");
  summary.parentElement.open = true;
  summary.focus();
  byKey("human-refresh").click();
  await tick();
  const reread = byKey("human-export-help");
  assert.notEqual(reread, summary);
  assert.equal(reread.parentElement.open, true);
  assert.equal(document.activeElement, reread);
  byKey("human-nav-contexts").click();
  await tick();
  assert.equal(byKey("human-export-help"), null);
  await openEventPage();
  assert.equal(byKey("human-export-help").parentElement.open, false);
});
