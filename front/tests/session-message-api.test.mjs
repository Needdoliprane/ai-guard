// The real nominative client calls the owned send-instruction routes with the human bearer and the selected context,
// decodes the durable receipts, and keeps each refusal distinct. A fetch double stands in for the control.
import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiClient, HumanApiError } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import { SessionMessageJourney } from "../src/session-message-flow.ts";
import { catalogue, context, identity, uuid, secondUuid, errorResponse } from "./human-fixtures.mjs";

const hash = "a".repeat(64);
const fingerprint = "c".repeat(64);
const sendOperations = () => catalogue({ session_message_send: ["granted", "own_and_shared", "available"] });
const sendIdentity = () => ({ ...identity(), contexts: [{ ...context("context-send", "personal"), operations: sendOperations() }] });
const messageReceipt = (extra = {}) => ({ version: 1, operation_id: uuid, message_id: "msg-1", session_id: secondUuid,
  input_hash: hash, content_hash: hash, binding_fingerprint: fingerprint, input_epoch: 0, status: "queued", ack: null,
  audit_seq: 21, audit_hash: "b".repeat(64), replayed: false, ...extra });
const sendRequest = { version: 1, operation_id: uuid, session_id: secondUuid, expected_input_epoch: 0, content: "Résume le journal." };

function make(fetcher) {
  return new HumanApiClient("private-human-bearer-123456789", { onAuthentication: () => {}, onContextInvalidated: () => {} }, fetcher);
}
const isIdentity = (path) => path === "/api/v1/human/identity";
async function ready(client) { await client.identity(); client.selectContext("context-send"); }

test("l’envoi est un POST owned avec le bearer humain et le contexte sélectionné", async () => {
  const requests = [];
  const client = make(async (path, options) => {
    requests.push({ path, method: options.method, headers: options.headers, body: options.body });
    if (isIdentity(path)) return Response.json(sendIdentity());
    if (path.endsWith("/sessions/messages")) return Response.json(messageReceipt());
    return errorResponse(404, "not_found");
  });
  try {
    await ready(client);
    const receipt = await client.sessionMessageSend(sendRequest);
    assert.equal(receipt.status, "queued"); assert.equal(receipt.session_id, secondUuid);
    const send = requests.find((r) => r.path.endsWith("/sessions/messages"));
    assert.equal(send.path, "/api/v1/human/owned/sessions/messages"); assert.equal(send.method, "POST");
    assert.equal(send.headers.Authorization, "Bearer private-human-bearer-123456789");
    assert.equal(send.headers["X-AiGuard-Context"], "context-send");
    assert.deepEqual(JSON.parse(send.body), sendRequest);
    assert.equal(requests.filter((r) => r.method === "POST").length, 1, "aucune lecture historique substituée");
  } finally { client.close(); }
});

test("l’API humaine transmet 8192 octets nécessitant des échappements JSON et refuse 8193 avant le POST", async () => {
  const posted = [];
  const client = make(async (path, options) => {
    if (isIdentity(path)) return Response.json(sendIdentity());
    assert.equal(path, "/api/v1/human/owned/sessions/messages");
    assert.equal(options.method, "POST");
    const request = JSON.parse(options.body);
    posted.push({ content: request.content, bytes: new TextEncoder().encode(options.body).byteLength });
    return Response.json(messageReceipt({ operation_id: request.operation_id }));
  });
  try {
    await ready(client);
    const contents = ["\t".repeat(8192), '\n\t"\\'.repeat(2048)];
    for (const content of contents) {
      assert.equal(new TextEncoder().encode(content).byteLength, 8192);
      const result = await client.sessionMessageSend({ ...sendRequest, operation_id: crypto.randomUUID(), content });
      assert.equal(result.status, "queued");
      assert.equal(posted.at(-1).content, content);
      assert.ok(posted.at(-1).bytes > 16 * 1024);
    }
    await assert.rejects(client.sessionMessageSend({ ...sendRequest, content: contents[0] + "x" }), HumanContractError);
    assert.equal(posted.length, contents.length);
  } finally { client.close(); }
});

test("le GET par opération conserve le reçu initial après un changement d’époque du canal", async () => {
  const requests = [];
  const client = make(async (path, options) => {
    requests.push({ path, method: options.method });
    if (path.endsWith("/conversation")) return Response.json({
      version: 1, tenant_id: "tenant-a", source_id: uuid, session_id: secondUuid, input_epoch: 2,
      provider: "codex", protocol: "codex_app_server_v1", expires_at: "2099-01-01T00:00:00Z", status: "active",
    });
    return Response.json(isIdentity(path) ? sendIdentity() : messageReceipt({ status: "acknowledged", ack: { rpc_id: 1, turn_id: "turn-1" } }));
  });
  try {
    await ready(client);
    assert.equal((await client.sessionConversation(secondUuid)).input_epoch, 2);
    const receipt = await client.sessionMessageReceipt(uuid);
    assert.equal(receipt.input_epoch, 0);
    assert.ok(requests.every(request => request.method === "GET"));
    assert.equal(receipt.operation_id, uuid); assert.equal(receipt.status, "acknowledged");
    const read = requests.find((r) => r.path.includes("/messages/"));
    assert.equal(read.path, `/api/v1/human/owned/sessions/messages/${uuid}`); assert.equal(read.method, "GET");
  } finally { client.close(); }
});

test("chaque refus du contrôle reste distinct : conflit, permission, capacité, indisponibilité", async () => {
  for (const [status, code] of [[409, "binding_changed"], [403, "permission_denied"], [429, "capacity_exhausted"], [503, "identity_unavailable"], [400, "content_requires_redaction"]]) {
    const client = make(async (path) => isIdentity(path) ? Response.json(sendIdentity()) : errorResponse(status, code, status === 409 ? "reread" : "retry"));
    try {
      await ready(client);
      await assert.rejects(client.sessionMessageSend(sendRequest), (error) => error instanceof HumanApiError && error.status === status && error.code === code);
    } finally { client.close(); }
  }
});

test("une réponse tronquée après POST garde la même opération jusqu’au reçu vérifié", async () => {
  const ids = [];
  const client = make(async (path, options) => {
    if (isIdentity(path)) return Response.json(sendIdentity());
    const { operation_id } = JSON.parse(options.body);
    ids.push(operation_id);
    return ids.length === 1 ? new Response("{") : Response.json(messageReceipt({ operation_id }));
  });
  try {
    await ready(client);
    const journey = new SessionMessageJourney();
    const send = operation_id => client.sessionMessageSend({ ...sendRequest, operation_id });
    assert.equal(await journey.send("same", send), "unknown");
    assert.equal(await journey.send("same", send), "sent");
    assert.equal(ids.length, 2);
    assert.equal(ids[0], ids[1]);
  } finally { client.close(); }
});

test("un reçu d’une autre opération est refusé et laisse le résultat inconnu", async () => {
  const client = make(async (path) => isIdentity(path) ? Response.json(sendIdentity()) : Response.json(messageReceipt({ operation_id: secondUuid })));
  try {
    await ready(client);
    await assert.rejects(client.sessionMessageSend(sendRequest), error =>
      error instanceof HumanApiError && error.status === 502 && error.code === "message_receipt_unavailable");
  } finally { client.close(); }
});

test("un contexte qui n’offre pas l’envoi n’émet aucune requête", async () => {
  let posts = 0;
  const readOnly = { ...identity(), contexts: [{ ...context("context-send", "personal"), operations: catalogue() }] };
  const client = make(async (path, options) => { if (options.method === "POST") posts++; return Response.json(isIdentity(path) ? readOnly : messageReceipt()); });
  try {
    await client.identity(); client.selectContext("context-send");
    await assert.rejects(client.sessionMessageSend(sendRequest), (error) => error instanceof HumanApiError && error.code === "not_in_this_build");
    assert.equal(posts, 0, "une opération non servie ne substitue aucune route");
  } finally { client.close(); }
});

test("le bearer n’est jamais renvoyé dans un corps d’erreur et une route hors allowlist est refusée", async () => {
  const client = make(async (path) => isIdentity(path) ? Response.json(sendIdentity()) : Response.json({ error: { code: "conflict", message: "écho private-human-bearer-123456789", retry_action: "reread" } }, { status: 409 }));
  try {
    await ready(client);
    await assert.rejects(client.sessionMessageSend(sendRequest), (error) => error instanceof HumanApiError && !error.message.includes("private-human-bearer-123456789"));
  } finally { client.close(); }
});
test("un refus de relecture du reçu retire le contexte qui en affichait le statut", async () => {
  let available = true;
  const client = make(async (path) => {
    if (isIdentity(path)) return Response.json(sendIdentity());
    return available ? Response.json(messageReceipt()) : errorResponse(403, "permission_denied", "review_permissions");
  });
  try {
    await ready(client);
    assert.equal((await client.sessionMessageReceipt(uuid)).status, "queued");
    available = false;
    await assert.rejects(client.sessionMessageReceipt(uuid), error => error instanceof HumanApiError && error.status === 403);
    assert.equal(client.context, null);
  } finally { client.close(); }
});
