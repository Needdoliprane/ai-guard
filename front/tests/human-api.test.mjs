import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiClient, HumanApiError, HumanSuperseded, HUMAN_EXPORT_LIMITS } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import { translateControlError } from "../src/human-messages.ts";
import { identity, page, resource, event, errorResponse, uuid } from "./human-fixtures.mjs";
import { brokerIdentity, catalogue } from "./human-fixtures.mjs";
import { ownedBrokerPage } from "./owned-brokers-fixture.mjs";
import { eventOf } from "./supervision-fixtures.mjs";

for (const recovery of [
  { name: "events/view", invoke: (client) => client.events({ view: "metadata", resource: resource().resource }),
    wrong: () => page("context-brokers", [event("content")], { view: "content" }) },
  { name: "events/resource", invoke: (client) => client.events({ view: "metadata", resource: resource().resource }),
    wrong: () => page("context-brokers", [event("metadata", "foreign-resource")], { view: "metadata" }) },
  { name: "event/view", invoke: (client) => client.event(uuid, "metadata"),
    wrong: () => page("context-brokers", [event("content")], { view: "content" }) },
  { name: "event/id", invoke: (client) => client.event(uuid, "metadata"),
    wrong: () => page("context-brokers", [{ ...event(), metadata: { ...event().metadata, id: "00000000-0000-4000-8000-000000000002" } }], { view: "metadata" }) },
  { name: "export/view", invoke: (client) => client.exportSelection({ view: "metadata", resource: resource().resource }, new AbortController().signal, () => {}),
    wrong: () => page("context-brokers", [event("content")], { view: "content", selection_complete: true }) },
  { name: "export/resource", invoke: (client) => client.exportSelection({ view: "metadata", resource: resource().resource }, new AbortController().signal, () => {}),
    wrong: () => page("context-brokers", [event("metadata", "foreign-resource")], { view: "metadata", selection_complete: true }) },
]) {
  test(`la reprise ${recovery.name} conserve le latch si la sélection reçue est incorrecte`, async () => {
    let phase = "exhausted"; let calls = 0;
    const { client } = make(async (path) => {
      calls++;
      if (identityRoute(path)) return Response.json(brokerIdentity(true));
      if (phase === "exhausted") return errorResponse(429, "audit_read_budget_exhausted", "contact_operator");
      return Response.json(phase === "wrong" ? recovery.wrong() : page("context-brokers", [event()], { view: "metadata", selection_complete: true }));
    });
    try {
      await client.identity(); client.selectContext("context-brokers");
      await assert.rejects(client.brokers(), (error) => error.code === "audit_read_budget_exhausted");
      phase = "wrong"; client.allowReadAfterOperatorAction();
      await assert.rejects(recovery.invoke(client), HumanContractError);
      assert.equal(client.readBudgetStopped, true, "Une sélection rejetée n’est pas une reprise réussie");
      const stopped = calls;
      for (const automatic of [() => client.identity(), () => client.resources(), () => client.brokers(),
        () => client.listen({ view: "metadata" }, new AbortController().signal, () => {}, () => {})])
        await assert.rejects(automatic(), (error) => error.code === "audit_read_budget_exhausted");
      assert.equal(calls, stopped, "Les lectures automatiques restent bloquées avant fetch");
      phase = "valid"; client.allowReadAfterOperatorAction(); await recovery.invoke(client);
      assert.equal(client.readBudgetStopped, false); assert.equal(calls, stopped + 1);
    } finally { client.close(); }
  });
}

test("une reprise broker annulée pendant fetch ne réarme pas le budget durable", async () => {
  let phase = "exhausted"; let calls = 0; let entered; let release;
  const started = new Promise((resolve) => { entered = resolve; });
  const { client } = make(async (path) => {
    calls++; if (identityRoute(path)) return Response.json(brokerIdentity());
    if (phase === "exhausted") return errorResponse(429, "audit_read_budget_exhausted", "contact_operator");
    if (phase === "held") { entered(); await new Promise((resolve) => { release = resolve; }); }
    return Response.json(ownedBrokerPage());
  });
  try {
    await client.identity(); client.selectContext("context-brokers");
    await assert.rejects(client.brokers(), (error) => error.code === "audit_read_budget_exhausted");
    phase = "held"; client.allowReadAfterOperatorAction(); const cancel = new AbortController();
    const pending = client.brokers(null, cancel.signal); await started; cancel.abort(); release();
    await assert.rejects(pending, HumanSuperseded); assert.equal(client.readBudgetStopped, true);
    const stopped = calls; await assert.rejects(client.identity(), (error) => error.code === "audit_read_budget_exhausted"); assert.equal(calls, stopped);
    phase = "valid"; client.allowReadAfterOperatorAction(); await client.brokers(); assert.equal(client.readBudgetStopped, false);
  } finally { client.close(); }
});

test("le client broker seul ne lit que l’identité et le registre humain GET", async () => {
  const requests = [];
  const { client } = make(async (path, options) => {
    requests.push({ path, options }); return Response.json(identityRoute(path) ? brokerIdentity() : ownedBrokerPage());
  });
  try {
    await client.identity(); client.selectContext("context-brokers");
    assert.equal(typeof client.brokers, "function", "Le registre dispose de sa propre lecture");
    const page = await client.brokers();
    assert.equal(page.source, "tenant_broker_registry");
    assert.equal(page.profile, "human_broker_registry_owned_v1");
    assert.deepEqual(requests.map(({ path }) => path), ["/api/v1/human/identity", "/api/v1/human/owned/brokers?limit=25"]);
    assert.equal(requests[1].options.method, "GET"); assert.equal(requests[1].options.headers["X-AiGuard-Context"], "context-brokers");
    assert.equal(requests[1].options.credentials, "same-origin");
  } finally { client.close(); }
});

test("le registre refuse contexte/version divergents et réponse retardée après retrait", async () => {
  let mismatch = true; let release; let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const { client, notifications } = make(async (path) => {
    if (identityRoute(path)) return Response.json(brokerIdentity());
    if (!mismatch) { entered(); await new Promise((resolve) => { release = resolve; }); }
    return Response.json(ownedBrokerPage([], mismatch ? { authorization_version: "b".repeat(64) } : {}));
  });
  try {
    await client.identity(); client.selectContext("context-brokers");
    await assert.rejects(client.brokers(), (error) => error.code === "context_revoked");
    assert.equal(client.context, null); assert.equal(notifications.length, 1);
    mismatch = false; await client.identity(); client.selectContext("context-brokers");
    const pending = client.brokers(); await started; client.clearContext(); release();
    await assert.rejects(pending, HumanSuperseded);
  } finally { client.close(); }
});

test("le budget durable bloque toutes les lectures et survit aux changements de contexte", async () => {
  let exhausted = true; let reads = 0;
  const { client } = make(async (path) => {
    reads++; if (identityRoute(path)) return Response.json(brokerIdentity());
    return exhausted ? errorResponse(429, "audit_read_budget_exhausted", "contact_operator") : Response.json(ownedBrokerPage());
  });
  try {
    await client.identity(); client.selectContext("context-brokers");
    await assert.rejects(client.brokers(), (error) => error.code === "audit_read_budget_exhausted");
    assert.equal(client.readBudgetStopped, true); const before = reads;
    client.clearContext(); client.selectContext("context-brokers");
    await assert.rejects(client.brokers(), (error) => error.retryAction === "contact_operator");
    await assert.rejects(client.identity(), (error) => error.code === "audit_read_budget_exhausted");
    await assert.rejects(client.resources(), (error) => error.code === "audit_read_budget_exhausted");
    assert.equal(reads, before, "Aucune navigation ni lecture automatique ne réarme le budget");
    exhausted = false; client.allowReadAfterOperatorAction(); await client.brokers();
    assert.equal(client.readBudgetStopped, false); assert.equal(reads, before + 1);
  } finally { client.close(); }
});

test("une identité relue retirant le cap invalide le contexte sans sélection de remplacement", async () => {
  let removed = false;
  const { client, notifications } = make(async () => { const value = brokerIdentity(); if (removed) { value.contexts[0].capabilities = []; value.contexts[0].operations = catalogue(); } return Response.json(value); });
  try {
    await client.identity(); client.selectContext("context-brokers"); removed = true; await client.identity();
    assert.equal(client.context, null); assert.deepEqual(notifications, [["context", "context_revoked"]]);
  } finally { client.close(); }
});

function make(fetcher) {
  const notifications = [];
  const client = new HumanApiClient("private-human-bearer-123456789", {
    onAuthentication: (error) => notifications.push(["authentication", error.code]),
    onContextInvalidated: (error) => notifications.push(["context", error.code]),
  }, fetcher);
  return { client, notifications };
}
const identityRoute = (path) => path === "/api/v1/human/identity";

test("les credentials humains n’utilisent que les routes humaines et les contextes proposés", async () => {
  const requests = [];
  const { client } = make(async function (path, options) {
    assert.equal(this, undefined); requests.push({ path, options });
    return Response.json(identityRoute(path) ? identity() : page(options.headers["X-AiGuard-Context"], [resource()]));
  });
  try {
    await assert.rejects(client.resources(), (error) => error.code === "context_required");
    await client.identity(); assert.throws(() => client.selectContext("invented-tenant"), /proposé/);
    client.selectContext("context-a"); await client.resources();
    assert.equal(requests.length, 2);
    assert.ok(requests.every(({ path, options }) => path.startsWith("/api/v1/human/") && options.credentials === "same-origin" && options.cache === "no-store" && options.redirect === "error" && options.method === "GET"));
    assert.equal(requests[1].options.headers["X-AiGuard-Context"], "context-a");
    assert.ok(requests.every(({ path }) => !path.includes("private-human") && !path.includes("tenant_id")));
  } finally { client.close(); }
});

test("une ancienne lecture ne réactive pas les données d’un autre contexte", async () => {
  let release; let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const { client, notifications } = make(async (path, options) => {
    if (identityRoute(path)) return Response.json(identity());
    const context = options.headers["X-AiGuard-Context"];
    if (context === "context-a") { entered(); await new Promise((resolve) => { release = resolve; }); }
    return Response.json(page(context, [resource(context)]));
  });
  try {
    await client.identity(); client.selectContext("context-a");
    const pending = client.resources(); await started;
    client.selectContext("context-b"); release();
    await assert.rejects(pending, HumanSuperseded);
    assert.equal((await client.resources()).context_id, "context-b"); assert.deepEqual(notifications, []);
  } finally { client.close(); }
});

test("401 même sans DTO ferme la session, 403 ressource ne ferme pas le compte", async () => {
  let status = 403;
  const { client, notifications } = make(async (path) => identityRoute(path) ? Response.json(identity()) :
    status === 401 ? new Response("unavailable", { status: 401 }) : errorResponse(403, "permission_denied", "review_permissions"));
  try {
    await client.identity(); client.selectContext("context-a");
    await assert.rejects(client.events({ view: "metadata" }), (error) => error instanceof HumanApiError && error.code === "permission_denied");
    assert.equal(client.context.id, "context-a"); assert.deepEqual(notifications, []);
    status = 401;
    await assert.rejects(client.resources(), (error) => error.status === 401);
    assert.equal(client.context, null); assert.deepEqual(notifications, [["authentication", "authentication_required"]]);
  } finally { client.close(); }
});

test("une version d’autorisation modifiée purge le contexte avant restitution d’une page", async () => {
  const { client, notifications } = make(async (path) => Response.json(identityRoute(path) ? identity() : page("context-a", [], { authorization_version: "b".repeat(64) })));
  try {
    await client.identity(); client.selectContext("context-a");
    await assert.rejects(client.resources(), (error) => error.code === "context_revoked");
    assert.equal(client.context, null); assert.deepEqual(notifications, [["context", "context_revoked"]]);
  } finally { client.close(); }
});

test("l’export borné ne restitue pas de snapshot partiel ni d’écho du bearer", async () => {
  let endless = false; let reads = 0;
  const { client } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    reads++;
    return Response.json(page("context-a", [event("content", "session-a", { echo: "private-human-bearer-123456789" })], {
      view: "content", next_cursor: endless ? `cursor-${reads}` : null, has_more: endless, selection_complete: !endless,
    }));
  });
  try {
    await client.identity(); client.selectContext("context-a");
    const selection = { view: "content", resource: resource().resource };
    const exported = await client.exportSelection(selection, new AbortController().signal, () => {});
    const data = await exported.text(); assert.ok(!data.includes("private-human-bearer")); assert.ok(data.includes("[REDACTED]"));
    assert.equal(JSON.parse(data).selection_complete, true); assert.equal(JSON.parse(data).pages[0].items[0].metadata.id, uuid);
    endless = true; reads = 0;
    await assert.rejects(client.exportSelection(selection, new AbortController().signal, () => {}), /25 pages/);
    assert.equal(reads, HUMAN_EXPORT_LIMITS.pages);
  } finally { client.close(); }
});

test("un 403 après la première page d’export retire le contexte dès les en-têtes", async () => {
  const cancel = Promise.withResolvers(); let cancelled = false, pulled = false, reads = 0;
  const { client, notifications } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    if (++reads === 1) return Response.json(page("context-a", [event("content")], {
      view: "content", next_cursor: "suivant", has_more: true, selection_complete: false,
    }));
    return new Response(new ReadableStream({
      pull() { pulled = true; }, cancel() { cancelled = true; return cancel.promise; },
    }, { highWaterMark: 0 }), { status: 403 });
  });
  try {
    await client.identity(); client.selectContext("context-a");
    const received = [];
    const pending = client.exportSelection({ view: "content", resource: resource().resource },
      new AbortController().signal, (count) => received.push(count));
    const rejected = assert.rejects(pending, { status: 403, code: "permission_denied" });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(client.context, null); assert.equal(pulled, false); assert.equal(cancelled, true);
    assert.deepEqual(notifications, [["context", "permission_denied"]]); assert.deepEqual(received, [1]);
    await rejected;
  } finally { cancel.resolve(); client.close(); }
});

test("le conflit 409 d’archive du contrôle indique la reprise par l’opérateur", async () => {
  const { client } = make(async (path) => identityRoute(path) ? Response.json(identity()) : Response.json({ error: {
    code: "archived_selection", message: "The live Store cannot provide a complete export after offline retention. Contact the operator for the archives.",
    retry_action: "contact_operator",
  } }, { status: 409 }));
  try {
    await client.identity(); client.selectContext("context-a");
    const progress = [];
    await assert.rejects(client.exportSelection({ view: "content", resource: resource().resource },
      new AbortController().signal, (count) => progress.push(count)), (error) => {
      assert.equal(error.code, "archived_selection"); assert.equal(error.retryAction, "contact_operator");
      assert.match(translateControlError(error), /Demandez les archives à l’opérateur/);
      return true;
    });
    assert.deepEqual(progress, []); assert.equal(client.context.id, "context-a");
  } finally { client.close(); }
});

test("une archive annoncée en cours d’export retire la sélection avant téléchargement", async () => {
  let reads = 0;
  const { client } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    const first = ++reads === 1;
    return Response.json(page("context-a", [], {
      view: "content", next_cursor: first ? "suivant" : null, has_more: first, selection_complete: !first,
      ...(first ? {} : { archived_through_seq: 42 }),
    }));
  });
  try {
    await client.identity(); client.selectContext("context-a");
    const received = [];
    await assert.rejects(client.exportSelection({ view: "content", resource: resource().resource },
      new AbortController().signal, (count) => received.push(count)), /Export arrêté.*archivé n° 42/);
    assert.deepEqual(received, [1]);
  } finally { client.close(); }
});

test("SSE humain interprète son erreur terminale et ne traite pas une séquence legacy", async () => {
  const { client, notifications } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    const body = `id: opaque-cursor\nevent: human_audit\ndata: ${JSON.stringify(page("context-a", [], { view: "metadata" }))}\n\nevent: error\ndata: ${JSON.stringify({ error: { code: "context_revoked", message: "Contexte retiré", retry_action: "select_context" } })}\n\n`;
    return new Response(body, { headers: { "content-type": "text/event-stream" } });
  });
  try {
    await client.identity(); client.selectContext("context-a"); let batches = 0;
    await client.listen({ view: "metadata" }, new AbortController().signal, () => batches++, () => {});
    assert.equal(batches, 1); assert.equal(client.context, null); assert.deepEqual(notifications, [["context", "context_revoked"]]);
  } finally { client.close(); }
});

test("SSE humain arme immédiatement le budget durable sur audit_read_budget_exhausted (429)", async () => {
  let budgetEvents = 0; let calls = 0;
  const client = new HumanApiClient("private-human-bearer-123456789", {
    onAuthentication: () => assert.fail("ne doit pas fermer la session"),
    onContextInvalidated: () => assert.fail("ne doit pas fermer le contexte"),
    onReadBudgetExhausted: (error) => { budgetEvents++; assert.equal(error.status, 429); assert.equal(error.code, "audit_read_budget_exhausted"); },
  }, async (path) => {
    calls++;
    if (identityRoute(path)) return Response.json(identity());
    const body = `event: error\ndata: ${JSON.stringify({ error: { code: "audit_read_budget_exhausted", message: "Budget atteint", retry_action: "contact_operator" } })}\n\n`;
    return new Response(body, { headers: { "content-type": "text/event-stream" } });
  });
  try {
    await client.identity(); client.selectContext("context-a");
    await assert.rejects(client.listen({ view: "metadata" }, new AbortController().signal, () => {}, () => {}),
      (error) => error instanceof HumanApiError && error.status === 429 && error.code === "audit_read_budget_exhausted");
    assert.equal(budgetEvents, 1);
    assert.equal(client.readBudgetStopped, true);
    assert.equal(client.context?.id, "context-a");
    const stopped = calls;
    await assert.rejects(client.resources(), (error) => error.status === 429 && error.code === "audit_read_budget_exhausted");
    assert.equal(calls, stopped, "aucune lecture automatique après fermeture SSE sur budget");
  } finally { client.close(); }
});

test("la limite de réponse et l’annulation d’export ne livrent aucun contenu partiel", async () => {
  let oversized = true; let reads = 0;
  const { client } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    reads++;
    if (oversized) return Response.json({ padding: "x".repeat(256 * 1024) });
    return Response.json(page("context-a", [], { view: "metadata", has_more: true, next_cursor: `cursor-${reads}`, selection_complete: false }));
  });
  try {
    await client.identity(); client.selectContext("context-a");
    await assert.rejects(client.resources(), /trop volumineuse/);
    oversized = false; reads = 0; const cancellation = new AbortController();
    await assert.rejects(client.exportSelection({ view: "metadata", resource: resource().resource }, cancellation.signal,
      () => cancellation.abort()), (error) => error.name === "AbortError");
    assert.equal(reads, 1, "Annuler après la première page empêche la suivante");
  } finally { client.close(); }
});

test("un401 retardé du même client ferme aussi le contexte sélectionné depuis la demande", async () => {
  let release; let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const { client, notifications } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    entered(); await new Promise((resolve) => { release = resolve; });
    return errorResponse(401, "credential_invalid", "authenticate");
  });
  try {
    await client.identity(); client.selectContext("context-a");
    const pending = client.resources().catch((error) => error); await started;
    client.selectContext("context-b"); release();
    const rejected = await pending;
    assert.ok(rejected instanceof HumanApiError && rejected.status === 401, "Le refus du credential est indépendant de l’ancienne génération de contexte");
    assert.equal(client.context, null); assert.equal(notifications.length, 1); assert.equal(notifications[0][0], "authentication");
  } finally { client.close(); }
});

test("un401 ne dépend jamais de la lecture d’un corps invalide", async () => {
  let bodyRead = false;
  const { client, notifications } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    const response = new Response("not-json", { status: 401 });
    const reader = response.body.getReader.bind(response.body);
    response.body.getReader = (...args) => { bodyRead = true; return reader(...args); };
    return response;
  });
  try {
    await client.identity(); client.selectContext("context-a");
    await assert.rejects(client.resources(), (error) => error.status === 401);
    assert.equal(bodyRead, false, "Le statut401 ferme la session sans parser son corps");
    assert.equal(client.context, null); assert.equal(notifications.length, 1);
  } finally { client.close(); }
});

test("un401 à corps suspendu ferme immédiatement sans attendre les octets", async () => {
  let body; let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const { client, notifications } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    const response = new Response(new ReadableStream({ start(controller) { body = controller; } }, { highWaterMark: 0 }), { status: 401 });
    entered(); return response;
  });
  try {
    await client.identity(); client.selectContext("context-a");
    const pending = client.resources().catch((error) => error); await started;
    await new Promise((resolve) => setImmediate(resolve));
    const whileSuspended = { context: client.context, notifications: [...notifications] };
    // Always release the real stream before assertions, including the unchanged RED implementation.
    try { body.enqueue(new TextEncoder().encode("invalid")); body.close(); } catch { /* Already cancelled by immediate401 handling. */ }
    const rejected = await pending;
    assert.equal(whileSuspended.context, null, "Le contexte doit être retiré avant la fin du corps401");
    assert.equal(whileSuspended.notifications.length, 1, "L’expiration est annoncée avant réception du corps");
    assert.equal(rejected.status, 401);
  } finally { try { body?.close(); } catch {} client.close(); }
});

test("le401 tardif d’un client fermé ne ferme pas une nouvelle session", async () => {
  let release; let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const old = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    entered(); await new Promise((resolve) => { release = resolve; }); return errorResponse(401, "credential_invalid", "authenticate");
  });
  const fresh = make(async (path) => Response.json(identityRoute(path) ? identity() : page("context-b", [resource("session-b")])));
  try {
    await old.client.identity(); old.client.selectContext("context-a");
    const pending = old.client.resources().catch((error) => error); await started; old.client.close();
    await fresh.client.identity(); fresh.client.selectContext("context-b"); release();
    assert.ok(await pending instanceof HumanSuperseded);
    assert.deepEqual(old.notifications, []); assert.deepEqual(fresh.notifications, []);
    assert.equal((await fresh.client.resources()).context_id, "context-b");
  } finally { old.client.close(); fresh.client.close(); }
});

test("les refus de capacité conservent leur code et leur action sans relance ni retrait du contexte", async () => {
  for (const [status, code, action] of [
    [429, "capacity_exhausted", "close_unused_streams"],
    [503, "stream_admission_unavailable", "contact_operator"],
    [429, "audit_read_budget_exhausted", "contact_operator"],
  ]) {
    let refusedCalls = 0;
    const { client, notifications } = make(async (path) => {
      if (identityRoute(path)) return Response.json(identity());
      refusedCalls++; return errorResponse(status, code, action);
    });
    try {
      await client.identity(); client.selectContext("context-a");
      await assert.rejects(code === "audit_read_budget_exhausted" ? client.resources() :
        client.listen({ view: "metadata" }, new AbortController().signal,
          () => assert.fail("a refused stream must deliver no page"), () => {}),
      (error) => error instanceof HumanApiError && error.status === status && error.code === code && error.retryAction === action);
      assert.equal(refusedCalls, 1);
      assert.equal(client.context.id, "context-a");
      assert.deepEqual(notifications, []);
    } finally { client.close(); }
  }
});

test("SSE garde le dernier ID d’un frame complet après interruption d’un ID seul", async () => {
  const paths = []; let streams = 0;
  const { client } = make(async (path, options) => {
    if (identityRoute(path)) return Response.json(identity());
    paths.push(path); assert.equal(options.headers["Last-Event-ID"], undefined);
    const body = streams++ === 0 ?
      `id: confirmed-opaque\nevent: human_audit\ndata: ${JSON.stringify(page("context-a", [], { view: "metadata" }))}\n\nid: unconfirmed-opaque\n` :
      `event: error\ndata: ${JSON.stringify({ error: { code: "context_revoked", message: "Contexte retiré", retry_action: "select_context" } })}\n\n`;
    return new Response(body, { headers: { "content-type": "text/event-stream" } });
  });
  try {
    await client.identity(); client.selectContext("context-a"); let batches = 0;
    await client.listen({ view: "metadata" }, new AbortController().signal, () => batches++, () => {});
    assert.equal(batches, 1); assert.equal(paths.length, 2);
    assert.equal(new URL(paths[1], "http://localhost").searchParams.get("cursor"), "confirmed-opaque");
  } finally { client.close(); }
});

test("le SSE filtré reprend au dernier lot valide et refuse un lot contenant une autre ressource", async (t) => {
  const selected = resource().resource;
  for (const [field, other] of [["resource_id", { ...selected, resource_id: "session-b" }], ["kind", { ...selected, kind: "project" }]]) {
    await t.test(field, async () => {
      const requests = []; const delivered = [];
      const { client } = make(async (path) => {
        if (identityRoute(path)) return Response.json(identity());
        const params = new URL(path, "http://localhost").searchParams;
        requests.push([params.get("resource_kind"), params.get("resource_id"), params.get("cursor")]);
        if (requests.length > 2) return errorResponse(503, "identity_unavailable");
        const first = requests.length === 1;
        const items = first ? [eventOf(1, selected)] : [eventOf(2, selected), eventOf(3, other)];
        const body = `id: ${first ? "confirmed" : "mixed"}\nevent: human_audit\ndata: ${JSON.stringify(page("context-a", items, { view: "metadata" }))}\n\n`;
        return new Response(body, { headers: { "content-type": "text/event-stream" } });
      });
      try {
        await client.identity(); client.selectContext("context-a");
        const stream = client.listen({ view: "metadata", resource: selected, cursor: "start" }, new AbortController().signal,
          (batch, cursor) => delivered.push([cursor, batch.items.map((item) => item.metadata.resource)]), () => {});
        await assert.rejects(stream, HumanContractError);
        assert.deepEqual(delivered, [["confirmed", [selected]]]);
        assert.deepEqual(requests, [["session", "session-a", "start"], ["session", "session-a", "confirmed"]]);
      } finally { client.close(); }
    });
  }
});

test("HumanApiClient plafonne la concurrence non-streaming à 2 et évince les lectures annulées en file (zéro 429)", async () => {
  let active = 0;
  let peak = 0;
  const startedOrder = [];
  const gates = [];

  const { client } = make(async (path, options) => {
    if (identityRoute(path)) return Response.json(identity());
    active += 1;
    peak = Math.max(peak, active);
    startedOrder.push(`${options.method}:${path.split("?")[0]}`);
    await new Promise((resolve) => {
      gates.push(resolve);
    });
    active -= 1;
    if (path.endsWith("/api/v1/human/policy/simulate")) {
      return Response.json({
        version: 1,
        kind: "action",
        dry_run: true,
        valid: true,
        evaluated_at: "2026-12-09T23:00:00Z",
        verdict: "deny",
        reason_code: "policy_deny",
        summary_fr: "Refusé",
        summary_en: "Denied",
        checks: [],
        conflicts: [],
        normalized_destinations: [],
        read_receipt: { request_id: uuid, audit_event_id: uuid, received_at: "2026-12-09T23:00:00Z" },
      });
    }
    return Response.json(page("context-a", [resource("context-a")]));
  });

  try {
    await client.identity();
    client.selectContext("context-a");

    const cancelQueued = new AbortController();
    const r1 = client.resources(null);
    const r2 = client.resources(null);
    const r3QueuedCancelled = client.resources(null, cancelQueued.signal);
    const r4QueuedGet = client.resources(null);
    const p5PriorityPost = client.simulatePolicy({
      kind: "action",
      action_kind: "network_connect",
      target: "169.254.169.254:80",
      isolation_mode: "strict",
    });

    // Only 2 requests may enter fetcher concurrently
    assert.equal(active, 2, "au plus 2 requêtes simultanées en vol");
    assert.equal(peak, 2);

    // Abort r3 while still queued -> must reject immediately without ever hitting fetcher
    cancelQueued.abort();
    await assert.rejects(r3QueuedCancelled, (err) => err?.name === "AbortError");

    // Release first slot -> priority POST must run BEFORE r4QueuedGet
    gates.shift()();
    await r1;
    // Allow microtask for next slot dispatch
    await Promise.resolve();
    assert.equal(peak, 2);
    assert.equal(startedOrder[2], "POST:/api/v1/human/policy/simulate", "POST prioritaire devant les GET en attente");

    // Release remaining slots cleanly
    while (gates.length > 0) {
      gates.shift()();
      await new Promise((r) => setTimeout(r, 0));
    }
    await Promise.all([r2, r4QueuedGet, p5PriorityPost]);
    assert.equal(peak, 2, "la concurrence maximale ne dépasse jamais 2");
    assert.equal(startedOrder.length, 4, "r3 annulée en file n’a jamais atteint fetcher");
  } finally {
    while (gates.length > 0) gates.shift()();
    client.close();
  }
});

test("HumanApiClient réessaie automatiquement un GET 429 capacity_exhausted transitoire (retry_action=retry) sans toucher aux refus durables", async () => {
  let resourceCalls = 0;
  let postCalls = 0;
  const { client } = make(async (path, options) => {
    if (identityRoute(path)) return Response.json(identity());
    if (options.method === "POST") {
      postCalls += 1;
      return errorResponse(429, "capacity_exhausted", "retry");
    }
    resourceCalls += 1;
    if (resourceCalls <= 2) {
      return errorResponse(429, "capacity_exhausted", "retry");
    }
    return Response.json(page("context-a", [resource("context-a")]));
  });
  try {
    await client.identity();
    client.selectContext("context-a");
    const res = await client.resources(null);
    assert.equal(res.items.length, 1);
    assert.equal(resourceCalls, 3, "2 échecs 429 transitoires puis succès au 3e essai");

    // POST must NEVER be auto-retried on 429 capacity_exhausted
    await assert.rejects(
      client.simulatePolicy({
        kind: "action",
        action_kind: "network_connect",
        target: "api.github.com:443",
        isolation_mode: "strict",
      }),
      (err) => err instanceof HumanApiError && err.status === 429 && err.code === "capacity_exhausted",
    );
    assert.equal(postCalls, 1, "aucun retry automatique sur une requête POST");
  } finally {
    client.close();
  }
});

test("HumanApiClient ne réessaie jamais un 429 close_unused_streams ni audit_read_budget_exhausted", async () => {
  let calls = 0;
  const { client } = make(async (path) => {
    if (identityRoute(path)) return Response.json(identity());
    calls += 1;
    return errorResponse(429, "capacity_exhausted", "close_unused_streams");
  });
  try {
    await client.identity();
    client.selectContext("context-a");
    await assert.rejects(
      client.resources(null),
      (err) => err instanceof HumanApiError && err.status === 429 && err.retryAction === "close_unused_streams",
    );
    assert.equal(calls, 1, "aucun retry lorsque retry_action=close_unused_streams");
  } finally {
    client.close();
  }
});

test("P2-CONC-01 : un 403 withdrawOffers transmet une identité purgée (contexts=[]) à onContextInvalidated pour éviter toute carte périmée", async () => {
  const seen = [];
  const client = new HumanApiClient(
    "private-human-bearer-123456789",
    {
      onAuthentication: (error) => seen.push(["auth", error.code]),
      onContextInvalidated: (error, freshIdentity) =>
        seen.push(["context", error.code, freshIdentity?.contexts?.length ?? "missing"]),
    },
    async (path) => {
      if (identityRoute(path)) return Response.json(identity());
      return errorResponse(403, "permission_denied", "review_permissions");
    },
  );
  try {
    await client.identity();
    client.selectContext("context-a");
    await assert.rejects(client.egressPolicies(), (err) => err instanceof HumanApiError && err.status === 403);
    assert.equal(client.context, null);
    assert.deepEqual(
      seen,
      [["context", "permission_denied", 0]],
      "withdrawOffers doit fournir une identité vidée (contexts=[]) afin que l’écran ne conserve aucune carte périmée",
    );
    assert.throws(() => client.selectContext("context-a"), /proposé/);
  } finally {
    client.close();
  }
});

test("P2-CONC-01 : HumanApiClient réessaie un GET 503 identity_unavailable (retry_action=retry) sans toucher aux POST ni aux refus contact_operator/audit_unavailable", async () => {
  let getCalls = 0;
  let postCalls = 0;
  let operatorCalls = 0;
  let auditCalls = 0;
  const { client } = make(async (path, options) => {
    if (identityRoute(path)) return Response.json(identity());
    if (options.method === "POST") {
      postCalls += 1;
      return errorResponse(503, "identity_unavailable", "retry");
    }
    if (path.includes("q=operator")) {
      operatorCalls += 1;
      return errorResponse(503, "identity_unavailable", "contact_operator");
    }
    if (path.includes("q=audit")) {
      auditCalls += 1;
      return errorResponse(503, "audit_unavailable", "retry");
    }
    getCalls += 1;
    if (getCalls <= 2) {
      return errorResponse(503, "identity_unavailable", "retry");
    }
    return Response.json(page("context-a", [resource("context-a")]));
  });
  try {
    await client.identity();
    client.selectContext("context-a");
    const res = await client.resources(null);
    assert.equal(res.items.length, 1);
    assert.equal(getCalls, 3, "2 échecs 503 GateBusy retry transitoires puis succès au 3e essai");

    await assert.rejects(
      client.simulatePolicy({
        kind: "action",
        action_kind: "network_connect",
        target: "api.github.com:443",
        isolation_mode: "strict",
      }),
      (err) => err instanceof HumanApiError && err.status === 503 && err.code === "identity_unavailable",
    );
    assert.equal(postCalls, 1, "aucun retry automatique sur POST");

    await assert.rejects(
      client.resources(null, undefined, 25, "operator"),
      (err) => err instanceof HumanApiError && err.status === 503 && err.retryAction === "contact_operator",
    );
    assert.equal(operatorCalls, 1, "aucun retry sur contact_operator");

    await assert.rejects(
      client.resources(null, undefined, 25, "audit"),
      (err) => err instanceof HumanApiError && err.status === 503 && err.code === "audit_unavailable",
    );
    assert.equal(auditCalls, 1, "aucun retry sur audit_unavailable");
  } finally {
    client.close();
  }
});

test("M173: les requêtes humaines (GET, POST, SSE) transmettent credentials same-origin pour traverser un reverse-proxy forward_auth", async () => {
  const seen = [];
  const { client, notifications } = make(async (path, options) => {
    seen.push({ path, method: options.method, credentials: options.credentials });
    if (options.credentials !== "same-origin") {
      return Response.json(
        { error: "demo_access_required" },
        { status: 401, headers: { "content-type": "application/json" } },
      );
    }
    if (identityRoute(path)) return Response.json(identity());
    if (path.startsWith("/api/v1/human/stream")) {
      const payload = JSON.stringify(page("context-a", [event()], { view: "metadata" }));
      return new Response(`id: opaque-cursor\nevent: human_audit\ndata: ${payload}\n\n`, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    }
    if (path === "/api/v1/human/policy/simulate") {
      return Response.json({
        version: 1,
        kind: "action",
        dry_run: true,
        valid: true,
        evaluated_at: "2026-12-25T18:00:00Z",
        verdict: "allow",
        reason_code: "ok",
        summary_fr: "Autorisé",
        summary_en: "Allowed",
        checks: [],
        conflicts: [],
        normalized_destinations: [],
        read_receipt: page("context-a", []).read_receipt,
      });
    }
    return Response.json(page("context-a", [resource("context-a")]));
  });
  try {
    await client.identity();
    client.selectContext("context-a");
    await client.resources(null);
    await client.simulatePolicy({
      kind: "action",
      action_kind: "network_connect",
      target: "api.github.com:443",
      isolation_mode: "strict",
    });
    let batches = 0;
    const stopStream = new AbortController();
    await client.listen(
      { view: "metadata" },
      stopStream.signal,
      () => {
        batches++;
        stopStream.abort();
      },
      () => {},
    );
    assert.equal(batches, 1);
    assert.deepEqual(notifications, []);
    assert.equal(seen.length, 4);
    assert.ok(seen.some((entry) => entry.method === "GET" && entry.path === "/api/v1/human/identity"));
    assert.ok(seen.some((entry) => entry.method === "POST" && entry.path === "/api/v1/human/policy/simulate"));
    assert.ok(seen.some((entry) => entry.path.startsWith("/api/v1/human/stream")));
    assert.ok(seen.every((entry) => entry.credentials === "same-origin"));
  } finally {
    client.close();
  }
});
