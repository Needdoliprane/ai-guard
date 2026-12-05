import assert from "node:assert/strict";
import { test } from "node:test";
import { installNodes } from "./session-dom-fixture.mjs";
import { el } from "../src/dom.ts";
import { registerTable } from "../src/human-register-table.ts";
import { brokerLeaseRemaining, parseHumanOwnedBrokerPage } from "../src/human-owned-brokers.ts";
import { ownedBroker, ownedBrokerPage } from "./owned-brokers-fixture.mjs";

import { register } from "node:module";
import { brokerIdentity, catalogue, context, errorResponse, event, identity, own, page, resource, secondUuid, tenantScope, uuid } from "./human-fixtures.mjs";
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

test("l’expiration d’une requête d’export n’annonce pas une durée totale fictive", async (t) => {
  const personal = { ...context(), operations: catalogue({ resources_read: own, events_read_metadata: own,
    events_export: ["granted", "own_and_shared", "available"] }) };
  let dashboard;
  t.after(() => dashboard?.close());
  const root = installNodes(t, { fetch: async (path) => {
    if (path.endsWith("/identity")) return Response.json({ ...identity(), contexts: [personal] });
    if (path.startsWith("/api/v1/human/resources?")) return Response.json(page(personal.id, [resource()]));
    if (path.startsWith("/api/v1/human/events?")) return Response.json(page(personal.id, [], { view: "metadata" }));
    if (path.startsWith("/api/v1/human/export?")) throw new DOMException("Request timed out", "TimeoutError");
    assert.fail("Lecture inattendue " + path);
  } });
  dashboard = new HumanDashboard(root, "fixture-owner", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  const click = async (key) => { root.querySelector(`[data-focus-key="${key}"]`).click(); await new Promise(setImmediate); };
  await dashboard.start(); await click("context-0"); await click("resource-metadata-0"); await click("human-export");
  assert.match(root.querySelector(".human-export-status").textContent, /délai de lecture/i);
  assert.doesNotMatch(root.querySelector(".human-export-status").textContent, /60 secondes/);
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

test("le tri annoncé ne change ni les lignes filtrées ni les actions de la ligne", (t) => {
  installNodes(t);
  const items = ["worker-12", "worker-2", "worker-1"].map((id) => el("tr", "", el("td", "", id)));
  const view = registerTable("Workers", ["Identifiant"], items, { query: "" });
  const sort = view.querySelector("select");
  const order = () => view.querySelector("tbody").children.map((row) => row.textContent);
  for (const [value, expected, direction] of [
    ["0-ascending", ["worker-1", "worker-2", "worker-12"], "ascending"],
    ["0-descending", ["worker-12", "worker-2", "worker-1"], "descending"],
    ["", ["worker-12", "worker-2", "worker-1"], "none"],
  ]) {
    sort.value = value; sort.dispatchEvent(new Event("change"));
    assert.deepEqual(order(), expected);
    assert.equal(view.querySelector("th").getAttribute("aria-sort"), direction);
  }
});

test("une recherche du registre repart en première page, lit la tranche suivante et s’efface", async (t) => {
  const personal = { ...context(), operations: catalogue({ resources_read: own, events_read_metadata: own }) };
  const requests = [];
  let dashboard;
  t.after(() => dashboard?.close());
  const root = installNodes(t, { fetch: async (path) => {
    if (path.endsWith("/identity")) return Response.json({ ...identity(), contexts: [personal] });
    const params = new URL(path, "http://localhost").searchParams;
    const q = params.get("q"); const cursor = params.get("cursor"); requests.push([q, cursor]);
    const selection = q ? { count_scope: "page", evaluated_at: "2026-11-01T12:00:00Z" } : {};
    return Response.json(page(personal.id, q && !cursor ? [] : [resource(q ?? "premiere")],
      { ...selection, has_more: !cursor, next_cursor: cursor ? null : "position-suivante" }));
  } });
  dashboard = new HumanDashboard(root, "fixture-owner", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  const byKey = (key) => root.querySelector(`[data-focus-key="${key}"]`);
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  await dashboard.start(); byKey("context-0").click(); await tick();
  byKey("human-next").click(); await tick();
  const input = byKey("registry-server-input");
  input.value = "e\u0301quipe"; input.dispatchEvent(new Event("input"));
  assert.equal(requests.length, 2, "Saisir une recherche n’envoie aucune lecture");
  root.querySelector("form").dispatchEvent(new Event("submit")); await tick();
  assert.match(root.textContent, /Aucune correspondance dans cette tranche/);
  assert.equal(byKey("human-previous"), null);
  byKey("human-next").click(); await tick();
  assert.equal(byKey("registry-server-input").value, "équipe");
  assert.match(root.querySelector(".human-resource-row").textContent, /équipe/);
  byKey("registry-server-clear").click(); await tick();
  assert.deepEqual(requests, [[null, null], [null, "position-suivante"], ["équipe", null], ["équipe", "position-suivante"], [null, null]]);
  assert.equal(byKey("human-previous"), null);
  assert.equal(byKey("registry-server-input").value, "");
});

for (const status of [403, 429, 503]) test(`recherche du registre et réponse HTTP ${status}`, async (t) => {
  const personal = { ...context(), operations: catalogue({ resources_read: own, events_read_metadata: own }) };
  let searches = 0;
  let dashboard;
  t.after(() => dashboard?.close());
  const root = installNodes(t, { fetch: async (path) => {
    if (path.endsWith("/identity")) return Response.json({ ...identity(), contexts: [personal] });
    if (!path.includes("&q=")) return Response.json(page(personal.id, [resource("initiale")]));
    searches++;
    if (status === 403) return new Response(new ReadableStream({ start() {} }), { status });
    return status === 429 ? errorResponse(status, "audit_read_budget_exhausted", "contact_operator") :
      errorResponse(status, "audit_unavailable", "retry");
  } });
  dashboard = new HumanDashboard(root, "fixture-owner", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  const byKey = (key) => root.querySelector(`[data-focus-key="${key}"]`);
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  await dashboard.start(); byKey("context-0").click(); await tick();
  const input = byKey("registry-server-input");
  input.value = "recherche"; input.dispatchEvent(new Event("input"));
  root.querySelector("form").dispatchEvent(new Event("submit")); await tick();
  assert.equal(root.querySelector(".human-resource-row"), null);
  if (status === 403) {
    assert.equal(byKey("registry-server-input"), null, "retrait avant toute lecture du corps");
    byKey("context-0").click(); await tick();
    assert.equal(byKey("registry-server-input").value, "");
    return;
  }
  assert.equal(byKey("registry-server-input").value, "recherche");
  if (status === 429) {
    assert.ok(root.querySelector(".human-budget-stop"));
    root.querySelector("form").dispatchEvent(new Event("submit")); await tick();
    assert.equal(searches, 1, "le budget reste suspendu");
  } else {
    assert.equal(root.querySelector(".human-budget-stop"), null);
    assert.ok(byKey("human-retry"));
    byKey("human-retry").click(); await tick();
    assert.equal(searches, 2, "l’opérateur relit la recherche courante");
  }
});

for (const registry of ["brokers", "events"]) test(`le détail ${registry} retrouve son identifiant ou une commande de navigation après relecture`, async (t) => {
  const personal = { ...context(), operations: catalogue({ resources_read: own, events_read_metadata: own }) };
  const makeEvent = (id) => {
    const item = event();
    return { ...item, metadata: { ...item.metadata, id } };
  };
  let ids = [uuid, secondUuid];
  let dashboard; t.after(() => dashboard?.close());
  const root = installNodes(t, { fetch: async (path) => {
    if (path.endsWith("/identity")) {
      if (registry === "events") return Response.json({ ...identity(), contexts: [personal] });
      const supplied = brokerIdentity();
      supplied.contexts[0].operations = catalogue({ brokers_read: tenantScope });
      return Response.json(supplied);
    }
    if (path.startsWith("/api/v1/human/owned/brokers?")) return Response.json(ownedBrokerPage(ids.map((id) => ownedBroker({ broker_id: id }))));
    if (path.startsWith("/api/v1/human/resources?")) return Response.json(page(personal.id, [resource("session-a")]));
    if (path.startsWith("/api/v1/human/events?")) return Response.json(page(personal.id, ids.map(makeEvent), { view: "metadata" }));
    if (path.startsWith("/api/v1/human/events/")) return Response.json(page(personal.id, [makeEvent(uuid)], { view: "metadata" }));
    assert.fail("Lecture inattendue " + path);
  } });
  dashboard = new HumanDashboard(root, "fixture-owner", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  const byKey = (key) => root.querySelector(`[data-focus-key="${key}"]`);
  const update = () => new Promise((resolve) => setImmediate(resolve));
  await dashboard.start();
  byKey("context-0").click(); await update();
  if (registry === "events") { byKey("resource-metadata-0").click(); await update(); }
  else { byKey("human-nav-brokers").click(); await update(); }
  const key = `${registry === "events" ? "human-event" : "broker-detail"}-${uuid}`;
  function open() {
    const trigger = byKey(key);
    assert.ok(trigger, "la ligne porte l’identité du détail");
    trigger.focus(); trigger.click();
  }
  open(); await update();
  ids = [secondUuid, uuid];
  byKey("human-refresh").click(); await update();
  root.querySelector("dialog").close();
  assert.equal(document.activeElement, byKey(key));
  open(); await update();
  ids = [secondUuid]; byKey("human-refresh").click(); await update();
  root.querySelector("dialog")?.close();
  assert.equal(byKey(key), null);
  const fallback = registry === "events" ? byKey("human-content-resources") : byKey("registry-server-input") ?? root.querySelector("h1");
  assert.equal(document.activeElement, fallback);
});
