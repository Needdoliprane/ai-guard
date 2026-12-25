// Nominative session STOP tests: wire contract, delegation availability, and HumanApiClient.sessionStop.
import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiClient } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import { sessionStopAvailable } from "../src/delegation-model.ts";
import { parseSessionStopReceipt, sessionStopBody, sessionStopUrl } from "../src/session-stop-model.ts";
import { context, identity, resource, secondUuid, uuid } from "./human-fixtures.mjs";

const auditHash = "b".repeat(64);
const stopId = "33333333-3333-4333-8333-333333333333";
const opId = "44444444-4444-4444-8444-444444444444";
const launchOpId = "55555555-5555-4555-8555-555555555555";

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

  const replayed = parseSessionStopReceipt(
    stopReceipt({ operation_id: uuid, basis: "stop_session", replayed: true }),
    { operationId: opId, sessionId: secondUuid },
  );
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.operation_id, uuid);
  assert.equal(replayed.basis, "stop_session");

  assert.throws(() => parseSessionStopReceipt(stopReceipt({ operation_id: uuid, replayed: false }), { operationId: opId, sessionId: secondUuid }), HumanContractError);
  assert.throws(() => parseSessionStopReceipt(stopReceipt({ session_id: uuid }), { operationId: opId, sessionId: secondUuid }), HumanContractError);
  assert.throws(() => parseSessionStopReceipt({ ...stopReceipt(), extra: true }, { operationId: opId, sessionId: secondUuid }), HumanContractError);
  assert.throws(() => parseSessionStopReceipt(stopReceipt({ audit_seq: 0 }), { operationId: opId, sessionId: secondUuid }), HumanContractError);
});

test("l’arrêt d’une ressource de session suit le propriétaire ou son partage de métadonnées", () => {
  const person = identity().principal;
  const ownerSession = resource(secondUuid);
  const anotherSession = { ...ownerSession, owner: { ...person, account_id: secondUuid } };
  const personal = { ...context(), capabilities: ["read_metadata"] };
  const delegate = { ...personal, capabilities: ["read_metadata", "stop_session"] };
  assert.equal(sessionStopAvailable(personal, ownerSession, person), true);
  assert.equal(sessionStopAvailable(personal, anotherSession, person), false);
  assert.equal(sessionStopAvailable(personal, ownerSession, null), false);
  assert.equal(sessionStopAvailable(delegate, anotherSession, person), true);
  assert.equal(sessionStopAvailable(delegate, { ...anotherSession, permissions: { metadata: false, content: false, export: false } }, person), false);
  assert.equal(sessionStopAvailable({ ...delegate, mode: "administration" }, ownerSession, person), false);
  assert.equal(sessionStopAvailable(null, ownerSession, person), false);
  assert.equal(sessionStopAvailable(personal, { ...ownerSession, resource: { kind: "project", resource_id: secondUuid } }, person), false);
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
  assert.equal(call.options.credentials, "same-origin");
  assert.equal(call.options.cache, "no-store");
  assert.equal(call.options.headers["X-AiGuard-Context"], "ctx-stop");
  assert.deepEqual(JSON.parse(call.options.body), { version: 1, operation_id: opId });
});
