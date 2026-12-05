// DOM-level journey of the "Nouvelle session" view: prepare then launch, distinct refusals, unknown-outcome retry,
// and the catalogue gating. A minimal node shim stands in for the browser; the api is a controlled double.
import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiError } from "../src/human-api.ts";
import { catalogue, context, uuid, secondUuid } from "./human-fixtures.mjs";
import { SessionLaunchView } from "../src/session-launch-view.ts";

class Element extends EventTarget {
  className = ""; classList = { add: (name) => { this.className = `${this.className} ${name}`; } };
  dataset = {}; children = []; attributes = new Map(); disabled = false; parent = null; value = "";
  constructor(tag, text = "") { super(); this.tag = tag; this.text = text; }
  get isConnected() { return this === document.body || this.parent?.isConnected === true; }
  get textContent() { return this.text + this.children.map((child) => child.textContent).join(""); }
  set textContent(text) { this.replaceChildren(); this.text = String(text); }
  contains(node) { return this === node || this.children.some((child) => child.contains(node)); }
  descendants() { return this.children.flatMap((child) => [child, ...child.descendants()]); }
  append(...children) { for (const value of children) { const child = typeof value === "string" ? new Element("#text", value) : value; child.remove(); child.parent = this; this.children.push(child); } }
  replaceChildren(...children) { for (const child of [...this.children]) child.remove(); this.append(...children); }
  remove() { if (!this.parent) return; this.parent.children.splice(this.parent.children.indexOf(this), 1); this.parent = null; }
  setAttribute(name, value) { this.attributes.set(name, value); }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  removeAttribute(name) { this.attributes.delete(name); }
  querySelector(selector) {
    const attr = /^\[data-focus-key="([^"]+)"\]$/.exec(selector);
    if (attr) return this.descendants().find((node) => node.dataset.focusKey === attr[1]) ?? null;
    if (selector.startsWith("#")) return this.descendants().find((node) => node.id === selector.slice(1)) ?? null;
    if (selector.startsWith(".")) return this.descendants().find((node) => node.className.split(" ").includes(selector.slice(1))) ?? null;
    return this.descendants().find((node) => node.tag === selector) ?? null;
  }
  focus() { if (this.isConnected && !this.disabled) document.activeElement = this; }
  click() { if (!this.disabled) this.dispatchEvent(new Event("click")); }
}
function installNodes(t) {
  const body = new Element("body");
  const globals = { Node: Element, HTMLElement: Element,
    document: { body, activeElement: body, createElement: (tag) => new Element(tag),
      createElementNS: (_ns, tag) => new Element(tag), createTextNode: (text) => new Element("#text", text) } };
  for (const [name, value] of Object.entries(globals)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => original ? Object.defineProperty(globalThis, name, original) : Reflect.deleteProperty(globalThis, name));
  }
}
const tick = () => new Promise((resolve) => setImmediate(resolve));
const hash = "a".repeat(64); const auditHash = "b".repeat(64);
const future = new Date(Date.now() + 600000).toISOString();
const prepareReceipt = (operationId) => ({ version: 1, operation_id: operationId, preparation_id: "prep-1",
  launch_target_id: secondUuid, target_revision: 7, input_hash: hash, expires_at: future, audit_seq: 12, audit_hash: auditHash, replayed: false });
const launchReceipt = (operationId) => ({ version: 1, operation_id: operationId, launch_id: "launch-1", session_id: "session-1",
  launch_target_id: secondUuid, target_revision: 7, preparation_operation_id: uuid, preparation_id: "prep-1", input_hash: hash,
  grant_revision: 3, grant_audit_seq: 13, grant_audit_hash: auditHash, audit_seq: 14, audit_hash: auditHash,
  conversation: { version: 1, tenant_id: "tenant-a", source_id: "source-1", session_id: "session-1", launch_target_id: secondUuid,
    target_revision: 7, broker_id: null, broker_incarnation: null, worker_id: null, attempt_id: null, runtime_instance: null,
    input_epoch: 0, provider: null, protocol: null, expires_at: future, status: "prepared" }, replayed: false });
const launchContext = () => ({ ...context("context-launch", "personal"), operations: catalogue({
  session_launch_prepare: ["granted", "own_and_shared", "available"], session_launch: ["granted", "own_and_shared", "available"] }) });
const byKey = (view, key) => view.element.descendants().find((node) => node.dataset.focusKey === key);
const hasText = (view, text) => view.element.descendants().some((node) => node.textContent.includes(text));
function fill(view, target, revision) {
  byKey(view, "sl-target").value = target; byKey(view, "sl-revision").value = revision;
}

test("le parcours prépare puis lance l’intention exacte et distingue accepté de en cours d’exécution", async (t) => {
  installNodes(t);
  const calls = { prepare: [], launch: [] };
  const api = { sessionPrepare: async (request) => { calls.prepare.push(request); return prepareReceipt(request.operation_id); },
    sessionLaunch: async (request) => { calls.launch.push(request); return launchReceipt(request.operation_id); } };
  const view = new SessionLaunchView({ context: launchContext(), api, onAccessDoubt: () => assert.fail("pas de doute d’accès"), onReadStateChange: () => {} });
  try {
    view.start(); fill(view, secondUuid, "7");
    byKey(view, "sl-prepare").click(); await tick();
    assert.equal(calls.prepare.length, 1);
    assert.equal(calls.prepare[0].launch_target_id, secondUuid); assert.equal(calls.prepare[0].expected_target_revision, 7);
    assert.equal(calls.prepare[0].version, 1); assert.ok(calls.prepare[0].expires_at);
    assert.ok(hasText(view, "Préparation retenue"), "la préparation durable est affichée");
    assert.ok(hasText(view, "ne lance rien"), "la préparation ne consomme aucune réservation");
    const launch = byKey(view, "sl-launch"); assert.ok(launch && !launch.disabled, "le lancement est offert après préparation");
    launch.click(); await tick();
    assert.equal(calls.launch.length, 1);
    assert.equal(calls.launch[0].preparation_operation_id, calls.prepare[0].operation_id, "le lancement consomme la préparation exacte");
    assert.equal(calls.launch[0].preparation_input_hash, hash);
    assert.equal(calls.launch[0].expected_target_revision, 7);
    assert.ok(hasText(view, "Lancement accepté"));
    assert.ok(hasText(view, "démarrage du worker restent à observer"), "l’acceptation ne prouve pas le démarrage");
    assert.ok(hasText(view, "Inconnu"), "les faits broker non admis restent inconnus");
  } finally { view.close(); }
});

test("une référence invalide est refusée localement avant toute requête", async (t) => {
  installNodes(t);
  let calls = 0;
  const api = { sessionPrepare: async () => { calls++; return prepareReceipt(uuid); }, sessionLaunch: async () => launchReceipt(uuid) };
  const view = new SessionLaunchView({ context: launchContext(), api, onAccessDoubt: () => {}, onReadStateChange: () => {} });
  try {
    view.start(); fill(view, "pas-un-uuid", "7");
    byKey(view, "sl-prepare").click(); await tick();
    assert.equal(calls, 0, "aucune requête pour une référence invalide");
    assert.ok(hasText(view, "identifiant opaque"), "le motif de la cible est affiché");
  } finally { view.close(); }
});

test("la relecture d’une préparation interrompue garde une seule opération et restaure les champs retenus", async (t) => {
  installNodes(t);
  const pending = Promise.withResolvers();
  let prepares = 0;
  const view = new SessionLaunchView({ context: launchContext(), onAccessDoubt() {}, onReadStateChange() {},
    recoveredOperation: { kind: "prepare", operationId: uuid },
    api: {
      sessionPreparation: () => pending.promise,
      sessionPrepare: async () => { prepares++; return prepareReceipt(uuid); },
      sessionLaunch: async () => assert.fail("pas de lancement attendu"),
    },
  });
  t.after(() => view.close());
  view.start();
  fill(view, secondUuid, "1");
  byKey(view, "sl-recover-prepare").click();
  byKey(view, "sl-recover-dismiss").click();
  view.element.querySelector("form").dispatchEvent(new Event("submit"));
  assert.equal(prepares, 0);
  assert.equal(view.pendingOperation().operationId, uuid);
  pending.resolve(prepareReceipt(uuid));
  await tick();
  assert.equal(byKey(view, "sl-target").value, secondUuid);
  assert.equal(byKey(view, "sl-revision").value, "7");
  assert.equal(byKey(view, "sl-target").readOnly, true);
  view.element.querySelector("form").dispatchEvent(new Event("submit"));
  assert.equal(prepares, 0);
});

test("le reçu ouvre le canal de la session sur demande explicite", async (t) => {
  installNodes(t);
  const inspected = [];
  const api = {
    sessionPrepare: async (request) => prepareReceipt(request.operation_id),
    sessionLaunch: async (request) => {
      const result = launchReceipt(request.operation_id);
      return { ...result, session_id: secondUuid, conversation: { ...result.conversation, session_id: secondUuid } };
    },
  };
  const view = new SessionLaunchView({ context: launchContext(), api, onAccessDoubt() {}, onReadStateChange() {},
    onInspectConversation: (sessionId) => inspected.push(sessionId) });
  t.after(() => view.close());
  view.start();
  fill(view, secondUuid, "7");
  byKey(view, "sl-prepare").click();
  await tick();
  byKey(view, "sl-launch").click();
  await tick();
  assert.deepEqual(inspected, []);
  const inspect = view.element.descendants().find((node) => node.tag === "button" && node.textContent === "Consulter le canal");
  inspect.click();
  assert.deepEqual(inspected, [secondUuid]);
});

test("une réponse de lancement perdue se réconcilie en rejouant exactement le même lancement", async (t) => {
  installNodes(t);
  const prepared = [];
  const launched = [];
  let now = Date.now();
  const api = {
    sessionPrepare: async (request) => {
      prepared.push(request);
      return { ...prepareReceipt(request.operation_id), expires_at: new Date(now + 60_000).toISOString() };
    },
    sessionLaunch: async (request) => {
      launched.push(request);
      if (launched.length === 1) {
        now += 120_000;
        throw new HumanApiError(503, "identity_unavailable", "réponse perdue", "retry");
      }
      return { ...launchReceipt(request.operation_id), replayed: true };
    },
  };
  const view = new SessionLaunchView({
    context: launchContext(), api, now: () => now,
    onAccessDoubt: () => assert.fail("pas de doute d’accès"), onReadStateChange: () => {},
  });
  try {
    view.start();
    fill(view, secondUuid, "7");
    byKey(view, "sl-prepare").click();
    await tick();
    byKey(view, "sl-launch").click();
    await tick();

    const retry = byKey(view, "sl-launch-retry");
    assert.ok(retry && !retry.disabled, "le reçu retenu reste récupérable après expiration");
    assert.ok(byKey(view, "sl-prepare").disabled);
    assert.ok(byKey(view, "sl-reset").disabled);
    retry.click();
    await tick();

    assert.equal(prepared.length, 1);
    assert.equal(launched.length, 2);
    assert.deepEqual(launched[1], launched[0]);
    assert.ok(hasText(view, "Lancement accepté"));
    assert.ok(hasText(view, "Rejeu exact"));
  } finally { view.close(); }
});

test("un refus de permission, un conflit et un résultat inconnu restent trois états distincts", async (t) => {
  installNodes(t);
  for (const [status, code, expected] of [[403, "permission_denied", "Refusé par le contrôle"], [409, "conflict", "Conflit"], [503, "identity_unavailable", "inconnu"]]) {
    let doubts = 0;
    const api = { sessionPrepare: async () => { throw new HumanApiError(status, code, `refus ${status}`, status === 409 ? "reread" : "retry"); }, sessionLaunch: async () => launchReceipt(uuid) };
    const view = new SessionLaunchView({ context: launchContext(), api, onAccessDoubt: () => { doubts++; }, onReadStateChange: () => {} });
    try {
      view.start(); fill(view, secondUuid, "7");
      byKey(view, "sl-prepare").click(); await tick();
      assert.ok(hasText(view, expected), `état ${status} affiché`);
      assert.equal(doubts, 0, "un refus métier n’est pas une perte de contexte");
      if (status === 503) {
        assert.ok(byKey(view, "sl-prepare-retry"), "le rejeu de la même opération est proposé");
        assert.ok(hasText(view, "réessayer reprend la même opération"));
      }
    } finally { view.close(); }
  }
});

test("un contexte qui n’offre pas la préparation désactive l’action et le dit", async (t) => {
  installNodes(t);
  let calls = 0;
  const api = { sessionPrepare: async () => { calls++; return prepareReceipt(uuid); }, sessionLaunch: async () => launchReceipt(uuid) };
  const readOnly = { ...context("context-launch", "personal"), operations: catalogue() };
  const view = new SessionLaunchView({ context: readOnly, api, onAccessDoubt: () => {}, onReadStateChange: () => {} });
  try {
    view.start(); fill(view, secondUuid, "7");
    const prepare = byKey(view, "sl-prepare"); assert.ok(prepare.disabled, "aucune action offerte");
    prepare.click(); await tick();
    assert.equal(calls, 0); assert.ok(hasText(view, "n’offre pas la préparation"));
  } finally { view.close(); }
});

test("la frappe caractère par caractère conserve les champs connectés et le focus, et la préparation en cours désactive le bouton", async (t) => {
  installNodes(t);
  let resolvePrepare;
  const api = {
    sessionPrepare: () => new Promise((resolve) => { resolvePrepare = resolve; }),
    sessionLaunch: async () => launchReceipt(uuid),
  };
  const view = new SessionLaunchView({ context: launchContext(), api, onAccessDoubt: () => {}, onReadStateChange: () => {} });
  document.body.append(view.element);
  try {
    view.start();
    const targetInput = byKey(view, "sl-target");
    const revisionInput = byKey(view, "sl-revision");
    // Trigger an initial validation problem: error must appear once in role="alert" (not duplicated in role="status").
    byKey(view, "sl-prepare").click();
    assert.ok(hasText(view, "identifiant opaque"));
    const alerts = view.element.descendants().filter((n) => n.attributes.get("role") === "alert" && n.textContent.includes("identifiant opaque"));
    const statuses = view.element.descendants().filter((n) => n.attributes.get("role") === "status" && n.textContent.includes("identifiant opaque"));
    assert.equal(alerts.length, 1, "l’erreur de validation apparaît dans une seule région alert");
    assert.equal(statuses.length, 0, "l’erreur de validation n’est pas dupliquée dans la région status");
    targetInput.focus();
    for (const ch of secondUuid) {
      targetInput.value += ch;
      targetInput.dispatchEvent(new Event("input"));
      assert.equal(document.activeElement, targetInput, "le focus reste sur le champ cible pendant la frappe");
      assert.equal(byKey(view, "sl-target"), targetInput, "le nœud input cible reste attaché");
    }
    revisionInput.focus();
    for (const ch of "123") {
      revisionInput.value += ch;
      revisionInput.dispatchEvent(new Event("input"));
      assert.equal(document.activeElement, revisionInput, "le focus reste sur le champ révision pendant la frappe");
      assert.equal(byKey(view, "sl-revision"), revisionInput, "le nœud input révision reste attaché");
    }
    assert.equal(targetInput.value, secondUuid);
    assert.equal(revisionInput.value, "123");
    const prepareBtn = byKey(view, "sl-prepare");
    prepareBtn.focus();
    prepareBtn.click();
    assert.equal(prepareBtn.disabled, false, "le bouton reste focalisable pendant l’envoi de préparation");
    assert.equal(prepareBtn.getAttribute("aria-disabled"), "true", "le bouton annonce aria-disabled pendant l’envoi");
    assert.equal(document.activeElement, prepareBtn, "le focus ne tombe pas sur body pendant la requête en cours");
    assert.ok(hasText(view, "En attente de la réponse du contrôle…"), "le statut d’attente est affiché sans anticiper l’acceptation");
    assert.equal(hasText(view, "Préparation retenue"), false, "aucune acceptation n’est annoncée avant la réponse du contrôle");
    resolvePrepare(prepareReceipt(uuid));
    await tick();
    assert.ok(hasText(view, "Préparation retenue"));
    assert.equal(targetInput.readOnly, true, "la cible affichée reste celle de la préparation");
    assert.equal(revisionInput.readOnly, true);
    assert.equal(document.activeElement, byKey(view, "sl-launch"), "le focus passe sur Lancer la session après préparation");
  } finally { view.close(); view.element.remove(); }
});

const targetPage = (items) => ({ items, has_more: false, next_cursor: null, evaluated_at: future, read_receipt: { audit_event_id: uuid } });
const target = { launch_target_id: secondUuid, display_name: "Atelier qualité", revision: "7" };
test("sélection puis conflit de révision ou révocation : relecture explicite sans lancement automatique", async (t) => {
  installNodes(t);
  for (const status of [409, 403, 404]) {
    const requests = [];
    let reads = 0;
    const api = {
      sessionTargets: async () => ++reads === 1 ? targetPage([target]) : targetPage([]),
      sessionPrepare: async (request) => { requests.push(request); throw new HumanApiError(status, status === 409 ? "conflict" : "not_found", "Cible modifiée"); },
      sessionLaunch: async () => assert.fail("pas de lancement attendu"),
    };
    const view = new SessionLaunchView({ context: launchContext(), api, onReadStateChange() {}, onAccessDoubt() {} });
    view.start(); await tick();
    const select = byKey(view, "sl-target-choice");
    assert.ok(hasText(view, "Atelier qualité"));
    select.value = secondUuid; select.dispatchEvent(new Event("change"));
    assert.deepEqual(requests, []);
    assert.equal(byKey(view, "sl-target").value, secondUuid);
    assert.equal(byKey(view, "sl-revision").value, "7");
    assert.equal(byKey(view, "sl-target").readOnly, true);
    byKey(view, "sl-prepare").click(); await tick();
    assert.equal(requests.length, 1); assert.equal(requests[0].expected_target_revision, 7);
    assert.equal(byKey(view, "sl-target").value, ""); assert.equal(select.children.length, 0);
    assert.equal(reads, 1);
    byKey(view, "sl-target-reread").click(); await tick();
    assert.ok(hasText(view, "Aucune cible autorisée sur cette page"));
    view.close();
  }
});

test("la saisie manuelle reste disponible après une panne et une lecture tardive du contexte fermé ne republie aucune option", async (t) => {
  installNodes(t);
  const pending = Promise.withResolvers(); let reads = 0;
  let signal;
  const api = {
    sessionTargets: async (_cursor, abort) => { signal = abort; if (++reads === 1) throw new HumanApiError(503, "identity_unavailable", "Indisponible"); return pending.promise; },
    sessionPrepare: () => assert.fail("pas de préparation implicite"), sessionLaunch: () => assert.fail("pas de lancement implicite"),
  };
  const view = new SessionLaunchView({ context: launchContext(), api, onReadStateChange() {}, onAccessDoubt() {} });
  view.start(); await tick();
  assert.ok(hasText(view, "Liste des cibles indisponible"));
  byKey(view, "sl-target-mode").click(); assert.equal(byKey(view, "sl-target").readOnly, false);
  byKey(view, "sl-target-mode").click();
  assert.ok(view.reading);
  view.close(); assert.ok(signal.aborted);
  pending.resolve(targetPage([target])); await tick();
  assert.equal(view.element.children.length, 0);
});

test("une tranche sans cible visible conserve la suite et les cibles non nommées montrent leur référence", async (t) => {
  installNodes(t);
  const seen = [];
  const cursor = "c".repeat(1082);
  const api = { sessionTargets: async (after) => {
    seen.push(after);
    return after ? targetPage([{ ...target, display_name: null }]) : { ...targetPage([]), has_more: true, next_cursor: cursor };
  }};
  const view = new SessionLaunchView({ context: launchContext(), api, onReadStateChange() {}, onAccessDoubt() {} });
  t.after(() => view.close());
  view.start(); await tick();
  const next = view.element.descendants().find(node => node.tag === "button" && node.textContent === "Page suivante");
  assert.ok(hasText(view, "Aucune cible autorisée sur cette page"));
  assert.equal(next.hidden, false);
  next.click(); await tick();
  assert.ok(hasText(view, "Sans nom · " + secondUuid));
  const previous = view.element.descendants().find(node => node.tag === "button" && node.textContent === "Page précédente");
  previous.click(); await tick();
  assert.deepEqual(seen, [null, cursor, null]);
});

test("la reprise manuelle relit uniquement l’UUID soumis et interdit de confirmer un reçu expiré", async (t) => {
  installNodes(t);
  const lookups = [];
  const view = new SessionLaunchView({ context: launchContext(), api: {
    sessionPreparation: async (id) => { lookups.push(id); return { ...prepareReceipt(id), expires_at: "2020-01-01T00:00:00Z" }; },
    sessionPrepare: () => assert.fail("nouvelle préparation"), sessionLaunch: () => assert.fail("lancement automatique"),
  }, onAccessDoubt: () => {}, onReadStateChange: () => {} });
  t.after(() => view.close());
  const field = byKey(view, "sl-lookup-operation"), form = byKey(view, "sl-lookup-submit").parent;
  field.value = "invalide"; form.dispatchEvent(new Event("submit")); await tick();
  assert.deepEqual(lookups, []);
  field.value = uuid; form.dispatchEvent(new Event("submit")); await tick();
  assert.deepEqual(lookups, [uuid]);
  assert.equal(byKey(view, "sl-launch").disabled, true);
  assert.equal(field.value, "");
});

test("une relecture manuelle achevée après retrait du contexte ne restaure aucune préparation", async (t) => {
  installNodes(t);
  let resolveRead, signal;
  const view = new SessionLaunchView({ context: launchContext(), api: {
    sessionPreparation: (_id, abort) => { signal = abort; return new Promise((resolve) => { resolveRead = resolve; }); },
    sessionPrepare: () => assert.fail("nouvelle préparation"), sessionLaunch: () => assert.fail("lancement automatique"),
  }, onAccessDoubt: () => {}, onReadStateChange: () => {} });
  const field = byKey(view, "sl-lookup-operation");
  field.value = uuid; byKey(view, "sl-lookup-submit").parent.dispatchEvent(new Event("submit"));
  view.close(); assert.equal(signal.aborted, true);
  resolveRead(prepareReceipt(uuid)); await tick();
  assert.equal(byKey(view, "sl-launch"), undefined);
});

test("la sélection de la cible et l’activation explicite du mode épinglent protocole et révision", async (t) => {
  installNodes(t);
  const conversation = { profile: "broker_execution_owned_v2", protocol: "deterministic_peer_v1", client_revision: "1" };
  const requests = [];
  const view = new SessionLaunchView({ context: launchContext(), onReadStateChange() {}, onAccessDoubt() {},
    api: {
      sessionTargets: async () => targetPage([{ ...target, conversation }]),
      sessionPrepare: async request => { requests.push(request); return prepareReceipt(request.operation_id); },
      sessionLaunch: async () => assert.fail("pas de lancement implicite"),
    } });
  t.after(() => view.close());
  view.start(); await tick();
  const choose = byKey(view, "sl-target-choice");
  choose.value = secondUuid; choose.dispatchEvent(new Event("change"));
  assert.equal(byKey(view, "sl-prepare").disabled, true);
  view.element.querySelector("form").dispatchEvent(new Event("submit"));
  assert.equal(requests.length, 0);
  assert.match(view.element.textContent, /deterministic_peer_v1/);
  const mode = byKey(view, "sl-conversation-mode");
  mode.checked = true; mode.dispatchEvent(new Event("change"));
  byKey(view, "sl-prepare").click(); await tick();
  assert.deepEqual(requests[0].conversation, conversation);
  assert.equal(mode.disabled, true);
});

test("une conversation sans annonce compatible bloque la préparation, y compris au clavier", async t => {
  installNodes(t);
  let submits = 0;
  const view = new SessionLaunchView({ context: launchContext(), onReadStateChange() {}, onAccessDoubt() {},
    api: {
      sessionTargets: async () => targetPage([{ ...target, conversation_unavailable: true }]),
      sessionPrepare: async () => { submits++; return prepareReceipt(uuid); },
      sessionLaunch: async () => assert.fail("pas de lancement implicite"),
    } });
  t.after(() => view.close());
  view.start(); await tick();
  const select = byKey(view, "sl-target-choice");
  select.value = secondUuid; select.dispatchEvent(new Event("change"));
  assert.match(view.element.textContent, /broker n’a pas annoncé un adaptateur conversationnel compatible/);
  assert.equal(byKey(view, "sl-conversation-mode").disabled, true);
  assert.equal(byKey(view, "sl-prepare").disabled, true);
  view.element.querySelector("form").dispatchEvent(new Event("submit"));
  assert.equal(submits, 0);
});
