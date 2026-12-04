// Nominative session STOP tests (P2 08-007): wire contract, HumanApiClient.sessionStop,
// SessionStopWidget inline confirmation & focus, SessionLaunchView receipt card STOP, and
// SupervisionView session detail drawer STOP — strictly gated on personal stop_session capability.
import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { HumanApiClient, HumanApiError } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import { sessionStopAvailable } from "../src/delegation-model.ts";
import { parseSessionStopReceipt, sessionStopBody, sessionStopUrl } from "../src/session-stop-model.ts";
import { SessionStopWidget } from "../src/session-stop-view.ts";
import { SessionLaunchView } from "../src/session-launch-view.ts";
import { catalogue, context, identity, own, page, resource, secondUuid, uuid } from "./human-fixtures.mjs";
import { installNodes } from "./session-dom-fixture.mjs";

register(`data:text/javascript,${encodeURIComponent(`
export async function load(url, ctx, next) {
  if (url.endsWith(".css")) return { format: "module", source: "", shortCircuit: true };
  return next(url, ctx);
}`)}`, import.meta.url);
const { SupervisionView, defaultSupervisionPreferences } = await import("../src/supervision-view.ts");

const tick = () => new Promise((resolve) => setImmediate(resolve));
const hash = "a".repeat(64);
const auditHash = "b".repeat(64);
const stopId = "33333333-3333-4333-8333-333333333333";
const opId = "44444444-4444-4444-8444-444444444444";
const launchOpId = "55555555-5555-4555-8555-555555555555";
const future = new Date(Date.now() + 600_000).toISOString();

const stopReceipt = (overrides = {}) => ({
  version: 1,
  operation_id: opId,
  stop_id: stopId,
  session_id: secondUuid,
  launch_operation_id: launchOpId,
  basis: "owner",
  audit_seq: 42,
  audit_hash: auditHash,
  replayed: false,
  ...overrides,
});

test("session-stop-model : URL, corps fermé {version, operation_id} et décodage fail-closed du reçu", () => {
  assert.equal(sessionStopUrl(secondUuid), `/api/v1/human/owned/sessions/${secondUuid}/stop`);
  assert.throws(() => sessionStopUrl("00000000-0000-0000-0000-000000000000"), HumanContractError);
  assert.throws(() => sessionStopUrl("not-a-uuid"), HumanContractError);

  const rawBody = sessionStopBody({ version: 1, operation_id: opId });
  assert.deepEqual(JSON.parse(rawBody), { version: 1, operation_id: opId });
  assert.throws(() => sessionStopBody({ version: 2, operation_id: opId }), HumanContractError);
  assert.throws(() => sessionStopBody({ version: 1, operation_id: "00000000-0000-0000-0000-000000000000" }), HumanContractError);

  const parsed = parseSessionStopReceipt(stopReceipt(), { operationId: opId, sessionId: secondUuid });
  assert.equal(parsed.audit_seq, 42);
  assert.equal(parsed.basis, "owner");
  assert.equal(parsed.replayed, false);

  // A replay may return the first committed STOP's operation_id, different from the replayed operationId.
  const replayed = parseSessionStopReceipt(
    stopReceipt({ operation_id: uuid, basis: "stop_session", replayed: true }),
    { operationId: opId, sessionId: secondUuid },
  );
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.operation_id, uuid);
  assert.equal(replayed.basis, "stop_session");

  // Fresh receipt with mismatched operation_id or wrong session_id or unknown extra field fails closed.
  assert.throws(() => parseSessionStopReceipt(stopReceipt({ operation_id: uuid, replayed: false }), { operationId: opId, sessionId: secondUuid }), HumanContractError);
  assert.throws(() => parseSessionStopReceipt(stopReceipt({ session_id: uuid }), { operationId: opId, sessionId: secondUuid }), HumanContractError);
  assert.throws(() => parseSessionStopReceipt({ ...stopReceipt(), extra: true }, { operationId: opId, sessionId: secondUuid }), HumanContractError);
  assert.throws(() => parseSessionStopReceipt(stopReceipt({ audit_seq: 0 }), { operationId: opId, sessionId: secondUuid }), HumanContractError);
});

test("sessionStopAvailable exige un contexte personnel détenteur de la capacité stop_session", () => {
  assert.equal(sessionStopAvailable(null), false);
  assert.equal(sessionStopAvailable({ ...context("c1", "personal"), capabilities: ["read_metadata"] }), false);
  assert.equal(sessionStopAvailable({ ...context("c2", "administration"), capabilities: ["stop_session"] }), false);
  assert.equal(sessionStopAvailable({ ...context("c3", "personal"), capabilities: ["read_metadata", "stop_session"] }), true);
});

test("HumanApiClient.sessionStop émet POST /api/v1/human/owned/sessions/{id}/stop avec corps exact", async (t) => {
  const requests = [];
  const personal = { ...context("ctx-stop", "personal"), capabilities: ["read_metadata", "stop_session"] };
  const api = new HumanApiClient(
    "bearer-stop-token-1234567890",
    { onAuthentication: () => {}, onContextInvalidated: () => {} },
    async (path, options) => {
      requests.push({ path, options });
      if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [personal] });
      return Response.json(stopReceipt());
    },
  );
  t.after(() => api.close());
  await api.identity();
  api.selectContext("ctx-stop");
  const receipt = await api.sessionStop(secondUuid, opId);
  assert.equal(receipt.stop_id, stopId);
  const call = requests.at(-1);
  assert.equal(call.path, `/api/v1/human/owned/sessions/${secondUuid}/stop`);
  assert.equal(call.options.method, "POST");
  assert.equal(call.options.credentials, "omit");
  assert.equal(call.options.cache, "no-store");
  assert.equal(call.options.headers["X-AiGuard-Context"], "ctx-stop");
  assert.deepEqual(JSON.parse(call.options.body), { version: 1, operation_id: opId });
});

test("SessionStopWidget : confirmation inline accessible, aria-disabled en vol, rejeu sur erreur 503 et reçu durable", async (t) => {
  const body = installNodes(t);
  let calls = [];
  let pending;
  const widget = new SessionStopWidget({
    sessionId: secondUuid,
    newId: () => opId,
    sendStop: (sessionId, operationId) => {
      calls.push({ sessionId, operationId });
      if (calls.length === 1) {
        return new Promise((resolve, reject) => { pending = { resolve, reject }; });
      }
      return Promise.resolve(stopReceipt({ replayed: true }));
    },
  });
  body.append(widget.element);
  t.after(() => widget.close());

  const openBtn = widget.element.querySelector(`[data-focus-key="ss-open-${secondUuid}"]`);
  assert.ok(openBtn, "bouton Arrêter la session affiché");
  openBtn.focus();
  openBtn.click();

  const title = widget.element.querySelector('[data-focus-key="ss-confirm-title"]');
  assert.ok(title, "confirmation inline ouverte sans window.confirm");
  assert.equal(document.activeElement, title, "le focus passe au titre de confirmation");
  assert.match(widget.element.textContent, new RegExp(opId));

  // Cancel restores focus to open button.
  widget.element.querySelector(`[data-focus-key="ss-cancel-${secondUuid}"]`).click();
  assert.equal(document.activeElement, widget.element.querySelector(`[data-focus-key="ss-open-${secondUuid}"]`));

  // Open again and submit: stays focusable via aria-disabled="true" while in flight.
  widget.element.querySelector(`[data-focus-key="ss-open-${secondUuid}"]`).click();
  const confirmBtn = widget.element.querySelector(`[data-focus-key="ss-confirm-${secondUuid}"]`);
  confirmBtn.focus();
  confirmBtn.click();
  assert.equal(calls.length, 1);
  const inFlightConfirm = widget.element.querySelector(`[data-focus-key="ss-confirm-${secondUuid}"]`);
  assert.equal(inFlightConfirm.disabled, false);
  assert.equal(inFlightConfirm.getAttribute("aria-disabled"), "true");
  assert.equal(document.activeElement, inFlightConfirm, "le focus reste sur le bouton pendant la requête");
  inFlightConfirm.click();
  assert.equal(calls.length, 1, "un second clic pendant l’envoi est bloqué");

  // Transient audit_unavailable keeps the same operation_id for idempotent replay.
  pending.reject(new HumanApiError(503, "audit_unavailable", "The required audit store is unavailable.", "retry"));
  await tick();
  const err = widget.element.querySelector('[data-focus-key="ss-error"]');
  assert.ok(err && err.textContent.includes("audit obligatoire est indisponible"));
  assert.equal(document.activeElement, err, "le focus passe sur l’alerte d’erreur");

  // Retry reuses exact same operation_id and renders durable receipt.
  widget.element.querySelector(`[data-focus-key="ss-confirm-${secondUuid}"]`).click();
  await tick();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].operationId, opId, "le rejeu conserve le même operation_id");
  assert.match(widget.element.textContent, /Arrêt de session demandé/);
  assert.match(widget.element.textContent, /Rejeu exact/);
  assert.match(widget.element.textContent, new RegExp(stopId));
});

test("SessionLaunchView expose Arrêter la session sur le reçu de lancement seulement avec stop_session", async (t) => {
  const body = installNodes(t);
  const prepareReceipt = (id) => ({
    version: 1, operation_id: id, preparation_id: "prep-1", launch_target_id: secondUuid,
    target_revision: 3, input_hash: hash, expires_at: future, audit_seq: 10, audit_hash: auditHash, replayed: false,
  });
  const launchReceipt = (id) => ({
    version: 1, operation_id: id, launch_id: "launch-1", session_id: secondUuid,
    launch_target_id: secondUuid, target_revision: 3, preparation_operation_id: uuid, preparation_id: "prep-1",
    input_hash: hash, grant_revision: 2, grant_audit_seq: 11, grant_audit_hash: auditHash,
    audit_seq: 12, audit_hash: auditHash,
    conversation: {
      version: 1, tenant_id: "tenant-a", source_id: "src-1", session_id: secondUuid, launch_target_id: secondUuid,
      target_revision: 3, broker_id: null, broker_incarnation: null, worker_id: null, attempt_id: null,
      runtime_instance: null, input_epoch: 0, provider: null, protocol: null, expires_at: future, status: "prepared",
    },
    replayed: false,
  });

  const baseOps = catalogue({
    session_launch_prepare: ["granted", "own_and_shared", "available"],
    session_launch: ["granted", "own_and_shared", "available"],
  });
  for (const hasStop of [false, true]) {
    let stopCalls = 0;
    const ctx = { ...context("ctx-launch", "personal"), capabilities: hasStop ? ["launch_session", "stop_session"] : ["launch_session"], operations: baseOps };
    const view = new SessionLaunchView({
      context: ctx,
      api: {
        sessionPrepare: async (req) => prepareReceipt(req.operation_id),
        sessionLaunch: async (req) => launchReceipt(req.operation_id),
        sessionStop: async (sid, oid) => { stopCalls++; return stopReceipt({ session_id: sid, operation_id: oid }); },
      },
      onAccessDoubt: () => {},
      onReadStateChange: () => {},
    });
    body.append(view.element);
    view.start();
    view.element.querySelector('[data-focus-key="sl-target"]').value = secondUuid;
    view.element.querySelector('[data-focus-key="sl-revision"]').value = "3";
    view.element.querySelector('[data-focus-key="sl-prepare"]').click();
    await tick();
    view.element.querySelector('[data-focus-key="sl-launch"]').click();
    await tick();

    const stopBtn = view.element.querySelector(`[data-focus-key="ss-open-${secondUuid}"]`);
    assert.equal(Boolean(stopBtn), hasStop, hasStop ? "STOP offert avec stop_session" : "STOP masqué sans stop_session");
    if (hasStop) {
      stopBtn.click();
      view.element.querySelector(`[data-focus-key="ss-confirm-${secondUuid}"]`).click();
      await tick();
      assert.equal(stopCalls, 1);
      assert.match(view.element.textContent, /Arrêt de session demandé/);
    }
    view.close();
    view.element.remove();
  }
});

test("SupervisionView expose Arrêter la session dans le détail d’une ressource session avec stop_session", async (t) => {
  const body = installNodes(t);
  let stopCalls = 0;
  const ctx = {
    ...context("ctx-sv-stop", "personal"),
    capabilities: ["read_metadata", "stop_session"],
    operations: catalogue({ resources_read: own }),
  };
  const view = new SupervisionView({
    reads: {
      readBudgetStopped: false,
      workers: async () => assert.fail("no workers"),
      brokers: async () => assert.fail("no brokers"),
      resources: async () => page("ctx-sv-stop", [resource(secondUuid)]),
      recentEvents: async () => assert.fail("no events"),
      sessionStop: async (sid, oid) => { stopCalls++; return stopReceipt({ session_id: sid, operation_id: oid }); },
    },
    context: ctx,
    preferences: { ...defaultSupervisionPreferences(), cadence: 0 },
    contextsComplete: () => true,
    onReviewAccess: () => {},
    onAccessDoubt: () => {},
    onReadStateChange: () => {},
    openRegistry: () => {},
    hasRegistry: () => false,
    openJournal: null,
  });
  body.append(view.element);
  t.after(() => view.close());
  await view.refresh();
  view.element.querySelector(`[data-focus-key="sv-resource-session-${secondUuid}"]`).click();
  const dialog = body.querySelector("dialog");
  assert.ok(dialog, "dialogue de détail session ouvert");
  const stopBtn = dialog.querySelector(`[data-focus-key="ss-open-${secondUuid}"]`);
  assert.ok(stopBtn, "bouton Arrêter la session présent dans le détail ressource session");
  stopBtn.click();
  dialog.querySelector(`[data-focus-key="ss-confirm-${secondUuid}"]`).click();
  await tick();
  assert.equal(stopCalls, 1);
  assert.match(dialog.textContent, /Arrêt de session demandé/);
});
