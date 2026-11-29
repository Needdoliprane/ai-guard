import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { HumanApiError } from "../src/human-api.ts";
import { OWNED_WORKER_PROFILE } from "../src/human-model.ts";
import { formatDate } from "../src/model.ts";
import { catalogue, tenantScope } from "./human-fixtures.mjs";
import { installNodes } from "./session-dom-fixture.mjs";
import { adminContext, broker, brokerId, brokersPage, fleetWorker, registered, workersPage } from "./supervision-fixtures.mjs";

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

  try {
    await view.refresh();
    view.element.querySelector(`[data-focus-key="sv-broker-${id}"]`).click();
    const detail = body.querySelector("dialog");
    const associations = () => detail.querySelectorAll("p").map((node) => node.textContent).join("\n");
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
    const cell = view.element.querySelectorAll("td").find((node) => node.dataset.label === "Workers associés");
    assert.equal(cell.textContent, retained);

    workers = async () => workersPage([fleetWorker(1, { launch_broker: registered(id) }), fleetWorker(2)]);
    await view.refresh();
    assert.match(associations(), /1 worker associé dans la fenêtre de workers chargée/);
    const filter = detail.querySelector('[data-focus-key="sv-detail-broker-workers"]');
    filter.click();
    assert.equal(preferences.fleet.broker, id);
    assert.match(document.activeElement.textContent, /1 worker affiché sur 2 chargés/);
    assert.equal(body.querySelector("dialog"), null);
  } finally {
    view.close();
  }
});
