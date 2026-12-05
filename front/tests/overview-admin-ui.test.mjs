import assert from "node:assert/strict";
import { test } from "node:test";
import { ConfigurationView, MembershipsView } from "../src/admin-views.ts";
import { quotaMeters } from "../src/overview-chart.ts";
import { configurationBody, membership, membershipPage, quotaBody } from "./admin-fixtures.mjs";
import { installNodes } from "./session-dom-fixture.mjs";

const host = { context: { operations: [] }, budgetStopped: () => false, onAccessDoubt() {}, onReadStateChange() {}, focusRefresh() {} };

test("les jauges décrivent les réservations exactes, même au-delà de la précision flottante", (t) => {
  installNodes(t);
  const quota = { ...quotaBody("a").quota, max_active_workers: "4", held_workers: "1",
    held_memory_bytes: "9007199254740993", max_memory_bytes: "18014398509481986" };
  const [workers, , memory] = quotaMeters(quota);
  const svg = workers.querySelector("svg");
  assert.equal(svg.getAttribute("role"), "img");
  assert.equal(svg.getAttribute("aria-label"), "Réservation de 1 worker sur 4 workers. Reste disponible · 3 workers");
  assert.equal(svg.querySelector("title").textContent, svg.getAttribute("aria-label"));
  assert.equal(svg.querySelector("rect").getAttribute("width"), "250");
  assert.match(memory.querySelector("small").textContent, /9\s007\s199\s254\s740\s993 octets/);
  assert.equal(memory.querySelector("rect").getAttribute("width"), "500");
});

test("une limite nulle ou dépassée et un octet réservé restent explicites", (t) => {
  installNodes(t);
  const quota = { ...quotaBody("a").quota, held_workers: "0", max_active_workers: "0", held_cpu_millis: "40", max_cpu_millis: "20", held_memory_bytes: "1" };
  const [workers, cpu, memory] = quotaMeters(quota);
  assert.equal(workers.querySelector("svg"), null);
  assert.match(workers.textContent, /Plafond nul/);
  assert.equal(cpu.querySelector("svg"), null);
  assert.match(cpu.textContent, /Plafond dépassé/);
  assert.equal(memory.querySelector("strong").textContent, "< 0,1 Gio");
});

test("le tableau des membres conserve les identités, états et droits sous leur intitulé", async (t) => {
  installNodes(t);
  const member = membership({ account_active: false, capabilities: ["read_metadata", "read_content", "export"] });
  const view = new MembershipsView({ ...host, change: null, read: async () => membershipPage("a", { items: [member] }) });
  await view.refresh();
  assert.equal(view.element.querySelectorAll("button").some((node) => node.textContent === "Actualiser"), false);
  const cells = view.element.querySelectorAll("td");
  assert.deepEqual(cells.map((cell) => cell.dataset.label), ["Compte", "Appartenance", "Capacités", "Action"]);
  assert.match(cells[0].textContent, /User One.*OIDC user-1.*Compte inactif/);
  assert.match(cells[1].textContent, /Active.*Révision 3/);
  assert.equal(cells[2].querySelector("summary").textContent, "3 capacités");
  assert.deepEqual(cells[2].querySelectorAll("li").map((node) => node.textContent), ["Métadonnées", "Contenus", "Export"]);
  assert.equal(view.element.querySelectorAll("button").some((node) => node.textContent === "Modifier"), false);
  view.close();
});

test("le domaine de configuration filtre la lecture autorisée localement, y compris les inconnues", async (t) => {
  installNodes(t); let reads = 0;
  const entries = [
    { axis: "storage", key: "backend", value: "sqlite", provenance: "configured" },
    { axis: "egress", key: "mode", value: "unknown", provenance: "unknown" },
  ];
  const view = new ConfigurationView({ ...host, read: async () => { reads++; return configurationBody("a", { entries }); } });
  await view.refresh();
  const filter = view.element.querySelector("select");
  assert.equal(view.element.querySelectorAll("tbody")[0].children.length, 2);
  filter.value = "egress";
  filter.dispatchEvent(new Event("change"));
  assert.equal(reads, 1);
  assert.equal(view.element.querySelector("tbody").children.length, 1);
  assert.match(view.element.textContent, /Mode réseau.*unknown.*Inconnu de la passerelle/);
  assert.doesNotMatch(view.element.textContent, /sqlite/);
  filter.value = ""; filter.dispatchEvent(new Event("change"));
  assert.match(view.element.textContent, /Moteur de stockage.*sqlite/);
  const keys = view.element.querySelector("input");
  assert.equal(view.element.querySelector("code").hidden, true);
  keys.checked = true; keys.dispatchEvent(new Event("change"));
  assert.equal(view.element.querySelector("code").hidden, false);
  assert.equal(view.element.querySelector("code").textContent, "backend");
  assert.equal(reads, 1);
  view.close();
});

test("rechercher un compte filtre seulement la page et sa nouvelle lecture garde le filtre", async (t) => {
  installNodes(t);
  const items = [membership(), membership({ display_name: "Compte B", principal: { kind: "human_oidc", subject: "subject-b" } })];
  let reads = 0;
  const view = new MembershipsView({ ...host, change: null, read: async () => { reads++; return membershipPage("a", { items }); } });
  await view.refresh();
  const search = view.element.querySelector(".ov-member-search");
  search.value = "SUBJECT-B"; search.dispatchEvent(new Event("input"));
  const rows = () => view.element.querySelector("tbody").children;
  assert.deepEqual(rows().map((row) => row.hidden), [true, false]);
  assert.match(view.element.textContent, /1 sur 2 dans cette page/);
  assert.equal(reads, 1);
  await view.refresh();
  assert.equal(view.element.querySelector(".ov-member-search").value, "SUBJECT-B");
  assert.deepEqual(rows().map((row) => row.hidden), [true, false]);
  view.close();
});

test("la recherche des appartenances conserve une tranche vide traversable", async (t) => {
  installNodes(t);
  const calls = [];
  const view = new MembershipsView({ ...host, change: null, read: async (cursor, _signal, query) => {
    calls.push([cursor, query]);
    return membershipPage("a", { items: query && !cursor ? [] : [membership()], has_more: !cursor, next_cursor: cursor ? null : "suite" });
  } });
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  t.after(() => view.close());
  await view.refresh();
  const search = view.element.querySelector('[data-focus-key="registry-server-input"]');
  search.value = "Compte"; search.dispatchEvent(new Event("input"));
  assert.equal(calls.length, 1);
  view.element.querySelector("form").dispatchEvent(new Event("submit")); await tick();
  assert.match(view.element.textContent, /Poursuivez avec la page suivante/);
  const next = view.element.querySelectorAll("button").find((button) => button.dataset.membershipPage === "next");
  next.click(); await tick();
  assert.deepEqual(calls, [[null, ""], [null, "Compte"], ["suite", "Compte"]]);
  view.element.querySelector('[data-focus-key="registry-server-clear"]').click(); await tick();
  assert.deepEqual(calls.at(-1), [null, ""]);
});
