import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { HumanApiError } from "../src/human-api.ts";
import { OWNED_WORKER_PROFILE } from "../src/human-model.ts";
import { formatDate } from "../src/format.ts";
import { catalogue, organization, tenantScope } from "./human-fixtures.mjs";
import { installNodes } from "./session-dom-fixture.mjs";
import { adminContext, broker, brokerId, brokersPage, fleetWorker, registered, resourcesPage, sessionResource, workersPage } from "./supervision-fixtures.mjs";

// Node exercises the view's DOM without applying its stylesheet.
const css = new URL("../src/supervision.css", import.meta.url).href;
register(`data:text/javascript,${encodeURIComponent(`
export async function load(url, context, next) {
  if (url === ${JSON.stringify(css)}) return { format: "module", source: "", shortCircuit: true };
  return next(url, context);
}`)}`, import.meta.url);
const { SupervisionView, defaultSupervisionPreferences } = await import("../src/supervision-view.ts");

test("le détail d’un broker distingue une lecture en échec d’une page workers vide et datée", async (t) => {
  const body = installNodes(t);
  const id = brokerId(1);
  const unlisted = brokerId(2);
  const readAt = Date.UTC(2026, 10, 29, 12);
  let now = readAt;
  t.mock.method(Date, "now", () => now);
  const unavailable = async () => { throw new HumanApiError(503, "identity_unavailable", "Contrôle indisponible.", "retry"); };
  let workers = unavailable;
  const reads = {
    readProfiles: { worker_registry: OWNED_WORKER_PROFILE },
    readBudgetStopped: false,
    workers: () => workers(),
    brokers: async () => brokersPage([broker({ broker_id: id })]),
  };
  const operations = catalogue({ workers_read: tenantScope, brokers_read: tenantScope });
  const preferences = { ...defaultSupervisionPreferences(), cadence: 0 };
  const view = new SupervisionView({
    reads,
    context: adminContext(undefined, { operations }),
    preferences,
    contextsComplete: () => true,
    onReviewAccess: () => assert.fail("aucun refus d’accès dans ce parcours"),
    onAccessDoubt: () => assert.fail("ce profil peut lire les deux registres"),
    onReadStateChange: () => {},
    openRegistry: () => assert.fail("la consultation reste dans Supervision"),
    hasRegistry: () => true,
    openJournal: null,
  });
  body.append(view.element);
  const control = (key, root = view.element) => root.querySelector(`[data-focus-key="${key}"]`);
  const openBroker = () => control(`sv-broker-${id}`).click();
  const brokerAssociations = () => view.element.querySelectorAll("td").find((node) => node.dataset.label === "Workers associés");
  const unlistedGroup = () => view.element.querySelectorAll("li").find((node) => node.textContent.includes(`Broker ${unlisted} référencé par des workers`));
  const search = view.element.querySelectorAll("input").find((node) => node.id === "sv-worker-search");
  const searchWorkers = (text) => { search.value = text; search.dispatchEvent(new Event("input")); };

  try {
    await view.refresh();
    openBroker();
    const detail = body.querySelector("dialog");
    const associations = () => body.querySelector("dialog").querySelectorAll("p").map((node) => node.textContent).join("\n");
    assert.doesNotMatch(associations(), /0 worker|Aucune association/);
    assert.match(associations(), /Lecture du registre des workers en échec/);
    assert.match(associations(), /associations inconnues/);
    assert.equal(detail.querySelector('[data-focus-key="sv-detail-broker-workers"]'), null);

    let finishRead;
    workers = () => new Promise((resolve) => { finishRead = resolve; });
    const retry = view.refresh();
    assert.match(associations(), /Lecture du registre des workers en cours/);
    finishRead(workersPage([]));
    await retry;
    assert.match(associations(), /Aucune association dans la fenêtre de workers chargée/);
    assert.equal(detail.querySelector('[data-focus-key="sv-detail-broker-workers"]'), null);

    now += 120_000;
    workers = unavailable;
    await view.refresh();
    assert.strictEqual(body.querySelector("dialog"), detail);
    const retained = `Aucune association dans la dernière fenêtre de workers conservée · données périmées · page la plus ancienne lue le ${formatDate(new Date(readAt).toISOString(), true)}`;
    assert.ok(associations().includes(retained));
    assert.equal(brokerAssociations().textContent, retained);

    const worker = fleetWorker(1, { launch_broker: registered(id) });
    const otherWorker = fleetWorker(2, { launch_broker: registered(unlisted) });
    const linked = async () => workersPage([worker, otherWorker]);
    workers = linked;
    await view.refresh();
    assert.match(associations(), /1 worker associé dans la fenêtre de workers chargée/);
    await t.test("le détail préserve la provenance historique et l’inventaire runtime inconnu", () => {
      assert.match(associations(), /Association historique d’autorité/);
      assert.match(associations(), /l’inventaire runtime reste inconnu/);
    });
    await t.test("le broker hors page garde le décompte et la date de la fenêtre conservée", async () => {
      const linkedAt = now;
      now += 120_000;
      workers = unavailable;
      await view.refresh();
      const date = formatDate(new Date(linkedAt).toISOString(), true);
      assert.ok(unlistedGroup().textContent.includes(`1 worker associé dans la dernière fenêtre de workers conservée · données périmées · page la plus ancienne lue le ${date}`));
    });

    workers = linked;
    await view.refresh();
    detail.close();
    await t.test("les liens suivent le résultat réel des filtres Workers", () => {
      searchWorkers("podman");
      assert.ok(!control(`sv-broker-workers-${id}`), "aucun bouton pour le broker affiché");
      assert.ok(!control(`sv-group-${unlisted}`), "aucun bouton pour le broker hors page");
      const hidden = /Aucun worker de ce groupe ne correspond aux filtres actifs/;
      assert.match(brokerAssociations().textContent, hidden);
      assert.match(unlistedGroup().textContent, hidden);
      openBroker();
      assert.ok(!control("sv-detail-broker-workers", body.querySelector("dialog")), "aucun bouton dans le détail");
      assert.match(associations(), hidden);
    });

    body.querySelector("dialog")?.close();
    searchWorkers(worker.session_id);
    assert.ok(control(`sv-broker-workers-${id}`));
    assert.ok(!control(`sv-group-${unlisted}`), "le filtre identifie uniquement le worker du broker affiché");
    openBroker();
    const filter = control("sv-detail-broker-workers", body.querySelector("dialog"));
    filter.click();
    assert.equal(preferences.fleet.broker, id);
    assert.equal(preferences.fleet.text, worker.session_id);
    assert.match(document.activeElement.textContent, /1 worker affiché sur 2 chargés/);
    assert.equal(body.querySelector("dialog"), null);
  } finally {
    view.close();
  }
});

test("les raccourcis pointent vers les registres proposés et la couverture conserve son état à la relecture", async (t) => {
  const body = installNodes(t);
  let reachable = true;
  const view = new SupervisionView({
    reads: { readProfiles: { worker_registry: OWNED_WORKER_PROFILE }, readBudgetStopped: false,
      workers: async () => {
        if (!reachable) throw new HumanApiError(503, "identity_unavailable", "Contrôle indisponible.", "retry");
        return workersPage([fleetWorker(1)]);
      }, brokers: async () => brokersPage([]), resources: async () => resourcesPage([sessionResource(1)]) },
    context: adminContext(undefined, { operations: catalogue({ resources_read: organization, workers_read: tenantScope, brokers_read: tenantScope }) }),
    preferences: { ...defaultSupervisionPreferences(), cadence: 0 },
    contextsComplete: () => false, onReviewAccess() {}, onAccessDoubt() {},
    onReadStateChange() {}, openRegistry() {}, hasRegistry: () => true, openJournal: null,
  });
  body.append(view.element);
  try {
    const links = view.element.querySelector("nav").querySelectorAll("a");
    const headings = view.element.querySelectorAll("h2");
    assert.deepEqual(links.map((link) => link.textContent), ["Brokers", "Workers", "Ressources"]);
    for (const link of links) {
      const heading = headings.find((node) => `#${node.id}` === link.getAttribute("href"));
      assert.equal(heading?.tabIndex, -1);
    }
    const coverage = view.element.querySelector(".sv-coverage");
    const summary = coverage.querySelector("summary");
    assert.match(summary.textContent, /Couverture partielle · Contextes incomplets · Inventaire runtime inconnu/);
    coverage.open = true;
    await view.refresh();
    assert.equal(view.element.querySelector(".sv-coverage"), coverage);
    assert.equal(coverage.open, true);
    assert.match(coverage.querySelector("ul").textContent, /aucun broker enregistré à cette lecture réussie/);
    const correlation = () => view.element.querySelectorAll("td").find((cell) => cell.dataset.label === "Corrélation").textContent;
    assert.equal(correlation(), "1 worker déclare cette session · fenêtre chargée");
    reachable = false;
    await view.refresh();
    assert.equal(correlation(), "1 worker déclare cette session · dernière fenêtre chargée, données périmées");
  } finally { view.close(); }
});

test("le retour du canal attend la ressource liée et remet le focus sur la commande du même worker", async (t) => {
  let view; t.after(() => view?.close());
  const body = installNodes(t);
  const worker = fleetWorker(1);
  let deliverResources;
  const opened = [];
  view = new SupervisionView({
    reads: { readProfiles: { worker_registry: OWNED_WORKER_PROFILE }, readBudgetStopped: false,
      workers: async () => workersPage([worker]), brokers: async () => brokersPage([]),
      resources: () => new Promise((resolve) => { deliverResources = resolve; }) },
    context: adminContext(undefined, { operations: catalogue({ resources_read: organization, workers_read: tenantScope }) }),
    preferences: { ...defaultSupervisionPreferences(), cadence: 0 },
    contextsComplete: () => true, onReviewAccess() {}, onAccessDoubt() {},
    onReadStateChange() {}, openRegistry() {}, hasRegistry: () => true, openJournal: null,
    canReadConversation: () => true, openConversation: (sessionId, workerId) => opened.push([sessionId, workerId]),
    initialDetail: { kind: "worker", id: worker.worker_id, returnTo: "conversation" },
  });
  body.append(view.element); view.start();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(body.querySelector("dialog"), null);
  deliverResources(resourcesPage([sessionResource(1)]));
  await new Promise((resolve) => setImmediate(resolve));
  const command = body.querySelector('[data-focus-key="sv-session-conversation"]');
  assert.ok(command);
  assert.equal(document.activeElement, command);
  command.click();
  assert.deepEqual(opened, [[worker.session_id, worker.worker_id]]);
});
