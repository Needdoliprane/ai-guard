import assert from "node:assert/strict";
import { test } from "node:test";
import { parseHumanIdentity, parseResourcePage, parseHumanEventPage, humanUrl } from "../src/human-model.ts";
import * as humanModel from "../src/human-model.ts";
import { brokerIdentity, catalogue, event, nativeReadProfiles, own, tenantScope, OPERATION_ORDER } from "./human-fixtures.mjs";

const uuid = "00000000-0000-4000-8000-000000000001";
const principal = { kind: "human_local", installation_id: uuid, account_id: uuid };
const read_profiles = nativeReadProfiles();
const context = { id: "signed-context-a", tenant_id: "tenant-a", organization_scope: "organization-a", mode: "personal",
  capabilities: ["read_metadata"], membership_revision: "1", authorization_version: "a".repeat(64), expires_at: "2099-01-01T00:00:00Z",
  operations: catalogue({ resources_read: own, events_read_metadata: own, events_stream: own, summary_read: own }) };
const envelope = { version: 1, context_id: context.id, authorization_version: context.authorization_version,
  coverage: "authorized_selection", items: [], next_cursor: null, has_more: false,
  read_receipt: { request_id: uuid, audit_event_id: uuid, received_at: "2026-11-01T12:00:00Z" } };

test("l’identité conserve une version d’autorisation opaque et la révision propre d’appartenance", () => {
  const identity = { version: 1, principal, display_name: "Alice", authentication: { method: "local_credential", credential_id: uuid, expires_at: null }, contexts: [context], contexts_complete: true, read_profiles };
  assert.equal(parseHumanIdentity(identity).contexts[0].authorization_version, "a".repeat(64));
  for (const bad of [1, "01", "18446744073709551616", "g".repeat(64)])
    assert.throws(() => parseHumanIdentity({ ...identity, contexts: [{ ...context, authorization_version: bad }] }), /Contrat/);
  for (const bad of [1, "01", "18446744073709551616", "-1"])
    assert.throws(() => parseHumanIdentity({ ...identity, contexts: [{ ...context, membership_revision: bad }] }), /Contrat/);
  assert.throws(() => parseHumanIdentity({ ...identity, authentication: { ...identity.authentication, method: "viewer" } }), /Contrat/);
});

test("un contexte garde chaque capacité que le contrôle peut accorder et refuse un nom inconnu", () => {
  const all = ["read_metadata", "read_content", "export", "read_tenant_metadata", "manage_memberships", "manage_grants",
    "read_broker_registry", "read_worker_registry", "approve_launch", "read_memberships", "read_configuration",
    "launch_session", "send_session_message", "approve_egress", "settle_execution"];
  const identity = { version: 1, principal, display_name: "Alice", authentication: { method: "local_credential", credential_id: uuid, expires_at: null },
    contexts: [{ ...context, mode: "administration", capabilities: all }], contexts_complete: true, read_profiles };
  assert.deepEqual(parseHumanIdentity(identity).contexts[0].capabilities, all);
  for (const bad of [[...all, "read_everything"], ["admin"], ["read_metadata", "read_metadata"]])
    assert.throws(() => parseHumanIdentity({ ...identity, contexts: [{ ...context, capabilities: bad }] }), /Contrat/);
});

test("le catalogue d’opérations d’un contexte est conservé entrée par entrée, sans portée hors accord", () => {
  const identity = { version: 1, principal, display_name: "Alice", authentication: { method: "local_credential", credential_id: uuid, expires_at: null },
    contexts: [context], contexts_complete: true, read_profiles };
  const parsed = parseHumanIdentity(identity).contexts[0].operations;
  assert.deepEqual(parsed, context.operations);
  assert.deepEqual(parsed.map((entry) => entry.operation), OPERATION_ORDER);
  assert.deepEqual(parsed[0], { operation: "resources_read", permission: "granted", scope: "own_and_shared", availability: "available" });
  assert.equal(Object.hasOwn(parsed.find((entry) => entry.operation === "brokers_read"), "scope"), false, "une opération non accordée ne porte aucune portée");
  // A right held elsewhere names the opposite mode: both directions are kept as served.
  const personal = catalogue({ resources_read: own, brokers_read: ["requires_administration"], workers_read: ["requires_administration"] });
  assert.equal(parseHumanIdentity({ ...identity, contexts: [{ ...context, operations: personal }] }).contexts[0].operations.find((entry) => entry.operation === "brokers_read").permission, "requires_administration");
  const administration = catalogue({ brokers_read: tenantScope, session_launch: ["requires_personal"] });
  const admin = parseHumanIdentity({ ...identity, contexts: [{ ...context, mode: "administration", operations: administration }] }).contexts[0].operations;
  assert.deepEqual(admin.find((entry) => entry.operation === "session_launch"), { operation: "session_launch", permission: "requires_personal", availability: "not_in_this_build" });
  for (const availability of ["profile_unavailable", "not_in_this_build"]) {
    assert.equal(parseHumanIdentity({ ...identity, contexts: [{ ...context, operations: catalogue({ quota_read: ["not_granted", null, availability] }) }] })
      .contexts[0].operations.find((entry) => entry.operation === "quota_read").availability, availability);
  }
  assert.throws(() => parseHumanIdentity({ ...identity, contexts: [{ ...context, operations: catalogue({ quota_read: ["not_granted", null, "migration_required"] }) }] }), /Contrat/);
  // Zero legacy shims: any retired federation_read operation or federation_registry profile is rejected fail-closed.
  const retired = [...context.operations.slice(0, 8), { operation: "federation_read", permission: "not_granted", availability: "profile_unavailable" }, ...context.operations.slice(8)];
  assert.throws(() => parseHumanIdentity({ ...identity, contexts: [{ ...context, operations: retired }] }), /Contrat/);
  const availableRetired = [...context.operations.slice(0, 8), { operation: "federation_read", permission: "granted", scope: "tenant", availability: "available" }, ...context.operations.slice(8)];
  assert.throws(() => parseHumanIdentity({ ...identity, contexts: [{ ...context, operations: availableRetired }] }), /Contrat/);
  assert.throws(() => parseHumanIdentity({ ...identity, read_profiles: { ...read_profiles, federation_registry: "unavailable" } }), /Contrat/);
});

test("un catalogue d’opérations absent, incomplet, réordonné ou ouvert est une rupture de contrat", () => {
  const { operations: _removed, ...withoutOperations } = context;
  const identity = (operations, mode = "personal") => ({ version: 1, principal, display_name: "Alice",
    authentication: { method: "local_credential", credential_id: uuid, expires_at: null },
    contexts: [{ ...withoutOperations, mode, ...(operations === undefined ? {} : { operations }) }], contexts_complete: true, read_profiles });
  const valid = () => structuredClone(context.operations);
  const edited = (change) => { const list = valid(); change(list); return list; };
  const bad = [
    ["sans tableau", undefined], ["tableau nul", null], ["objet", {}], ["vide", []],
    ["une entrée manquante", valid().slice(1)], ["une entrée en plus", [...valid(), valid()[0]]],
    ["deux entrées échangées", edited((list) => { [list[0], list[1]] = [list[1], list[0]]; })],
    ["une entrée dupliquée à la place d’une autre", edited((list) => { list[1] = { ...list[0] }; })],
    ["opération inconnue", edited((list) => { list[18] = { ...list[18], operation: "session_delete" }; })],
    ["permission inconnue", edited((list) => { list[6] = { ...list[6], permission: "admin" }; })],
    ["disponibilité inconnue", edited((list) => { list[0] = { ...list[0], availability: "partial" }; })],
    ["portée inconnue", edited((list) => { list[0] = { ...list[0], scope: "global" }; })],
    ["accord sans portée", edited((list) => { delete list[0].scope; })],
    ["portée sans accord", edited((list) => { list.find((entry) => entry.operation === "brokers_read").scope = "tenant"; })],
    ["portée nulle sans accord", edited((list) => { list.find((entry) => entry.operation === "brokers_read").scope = null; })],
    ["champ supplémentaire", edited((list) => { list[0] = { ...list[0], capability: "read_metadata" }; })],
    ["disponibilité absente", edited((list) => { delete list[3].availability; })],
    ["entrée nulle", edited((list) => { list[2] = null; })],
    ["entrée texte", edited((list) => { list[2] = "events_read_content"; })],
  ];
  for (const [label, operations] of bad)
    assert.throws(() => parseHumanIdentity(identity(operations)), /Contrat/, label);
  assert.doesNotThrow(() => parseHumanIdentity(identity(valid())), "the same helper accepts the served catalogue");
  // The redirection names the other mode, so it cannot appear in the mode it names.
  assert.throws(() => parseHumanIdentity(identity(catalogue({ brokers_read: ["requires_administration"] }), "administration")), /Contrat/);
  assert.throws(() => parseHumanIdentity(identity(catalogue({ session_launch: ["requires_personal"] }), "personal")), /Contrat/);
});

test("les droits sur une ressource restent distincts et une page incorrecte ne devient pas vide", () => {
  const item = { resource: { kind: "sandbox", resource_id: "sandbox/a" }, owner: principal, revision: "2",
    permissions: { metadata: true, content: false, export: false } };
  assert.deepEqual(parseResourcePage({ ...envelope, items: [item] }).items[0].permissions, item.permissions);
  for (const bad of [{}, { ...envelope, items: null }, { ...envelope, next_cursor: "123", has_more: true },
    { ...envelope, has_more: true }, { ...envelope, items: [{ ...item, permissions: { metadata: true } }] }])
    assert.throws(() => parseResourcePage(bad), /Contrat/);
});

test("une page partagée conserve les propriétaires locaux et OIDC sans modifier leurs identités", () => {
  const local = { resource: { kind: "session", resource_id: "session-local" }, owner: principal, revision: "1",
    permissions: { metadata: true, content: true, export: true } };
  const shared = { resource: { kind: "project", resource_id: "project-shared" },
    owner: { kind: "human_oidc", issuer: "https://identity.example.test/realms/a/", subject: '<img src=x onerror="alert(1)">' },
    revision: "2", permissions: { metadata: true, content: false, export: false } };
  const parsed = parseResourcePage({ ...envelope, items: [local, shared] });
  assert.deepEqual(parsed.items, [local, shared]);
  const loopbackOwner = { kind: "human_oidc", issuer: "http://127.0.0.1:8080/realms/discovery", subject: "é".repeat(256) };
  assert.deepEqual(parseResourcePage({ ...envelope, items: [{ ...shared, owner: loopbackOwner }] }).items[0].owner, loopbackOwner);
});

test("un propriétaire OIDC invalide ou une identité de contrôle ne deviennent pas un propriétaire humain", () => {
  const owner = { kind: "human_oidc", issuer: "https://identity.example.test/realms/a", subject: "user-1" };
  const item = { resource: { kind: "session", resource_id: "session-shared" }, owner, revision: "1",
    permissions: { metadata: true, content: false, export: false } };
  const badIssuers = [null, "", " ", "identity.example.test/realms/a", "file:///realms/a", "https://",
    "https://user:password@identity.example.test", "https://identity.example.test?", "https://identity.example.test?tenant=a",
    "https://identity.example.test#", "https://identity.example.test#fragment", "https://identity.example.test/\u0085",
    `https://identity.example.test/${"é".repeat(1024)}`];
  const badSubjects = [null, "", " ", "user\n1", "user\u00851", "a".repeat(513), "é".repeat(257)];
  const badOwners = [
    ...badIssuers.map((issuer) => ({ ...owner, issuer })), ...badSubjects.map((subject) => ({ ...owner, subject })),
    { kind: "legacy_control", credential_id: "legacy-viewer", role: "viewer" }, { kind: "unknown" },
    { ...owner, account_id: uuid },
  ];
  for (const bad of badOwners)
    assert.throws(() => parseResourcePage({ ...envelope, items: [{ ...item, owner: bad }] }), /Contrat/);
});

test("un propriétaire OIDC ne permet pas de se connecter avec une identité ou une méthode SSO non intégrée", () => {
  const identity = { version: 1, principal, display_name: "Alice locale",
    authentication: { method: "local_credential", credential_id: uuid, expires_at: null }, contexts: [context], contexts_complete: true, read_profiles };
  assert.deepEqual(parseHumanIdentity(identity).principal, principal);
  const oidc = { kind: "human_oidc", issuer: "https://identity.example.test/realms/a", subject: "user-1" };
  assert.throws(() => parseHumanIdentity({ ...identity, principal: oidc }), /Contrat/);
  for (const method of ["oidc", "oidc_access_token", "unknown"])
    assert.throws(() => parseHumanIdentity({ ...identity, authentication: { ...identity.authentication, method } }), /Contrat/);
});

test("la projection metadata interdit contenus, séquences et identités de contrôle", () => {
  const event = { metadata: { id: uuid, timestamp: "2026-11-01T12:00:00Z", received_at: "2026-11-01T12:00:01Z",
    kind: "command.completed", source: "test", provenance: "observed", coverage: "partial",
    resource: { kind: "session", resource_id: "session-a" }, decision: "allow" }, content: null };
  assert.equal(parseHumanEventPage({ ...envelope, items: [event], view: "metadata" }).items[0].content, null);
  for (const bad of [{ ...event, content: { command: {}, decision: null, result: null, data: {} } },
    { ...event, metadata: { ...event.metadata, seq: 5 } },
    { ...event, metadata: { ...event.metadata, kind: "control.identity.provisioned" } }])
    assert.throws(() => parseHumanEventPage({ ...envelope, items: [bad], view: "metadata" }), /Contrat/);
  assert.throws(() => parseHumanEventPage({ ...envelope, items: [], view: "metadata", selection_complete: false }, true), /Contrat/);
  const denseStream = { ...envelope, items: [event], view: "metadata", has_more: true, next_cursor: null };
  assert.throws(() => parseHumanEventPage(denseStream), /Contrat/);
  assert.equal(parseHumanEventPage(denseStream, false, "stream").has_more, true);
});

test("le détail owned exige un UUID canonique et la liste préserve les UUID historiques", () => {
  const historical = "ABCDEF01-2345-4678-9ABC-DEF012345678";
  const canonical = "abcdef01-2345-4678-9abc-def012345678";
  const data = event();
  const items = [historical, canonical].map((id) => ({ ...data, metadata: { ...data.metadata, id } }));
  const parsed = parseHumanEventPage({ ...envelope, items, view: "metadata" }).items;
  assert.deepEqual(parsed.map((item) => item.metadata.id), [historical, canonical]);
  assert.deepEqual(parsed.map(humanModel.hasCanonicalEventId), [false, true]);
});

test("une page d’événements d’une base archivée nomme le préfixe archivé", () => {
  const page = { ...envelope, items: [], view: "metadata" };
  assert.equal(parseHumanEventPage(page).archived_through_seq, undefined);
  assert.equal(parseHumanEventPage({ ...page, archived_through_seq: 240 }).archived_through_seq, 240);
  for (const bad of [0, -1, 1.5, "240", null])
    assert.throws(() => parseHumanEventPage({ ...page, archived_through_seq: bad }), /Contrat/);
});

test("les URLs humaines ne contiennent aucun tenant ni identifiant de contexte libre", () => {
  const path = humanUrl("events", { view: "metadata", resource: { kind: "sandbox", resource_id: "a/b & c" }, cursor: "opaque-cursor" });
  const url = new URL(path, "http://localhost");
  assert.equal(url.pathname, "/api/v1/human/events");
  assert.equal(url.searchParams.get("resource_id"), "a/b & c");
  assert.equal(url.searchParams.get("limit"), "25");
  assert.equal(url.searchParams.has("tenant_id"), false);
  assert.equal(url.searchParams.has("context_id"), false);
});

test("la capacité broker reste explicite et ne donne aucune autre capacité", () => {
  assert.deepEqual(parseHumanIdentity(brokerIdentity()).contexts[0].capabilities, ["read_broker_registry"]);
  const supplied = brokerIdentity(); supplied.contexts[0].capabilities.push("invented_capability");
  assert.throws(() => parseHumanIdentity(supplied), /Contrat/);
});

test("le profil broker_registry indisponible est accepté en cohérence avec brokers_read et refuse toute contradiction", () => {
  const unavailableOps = context.operations.map((entry) =>
    entry.operation === "brokers_read" || entry.operation === "workers_read"
      ? { ...entry, availability: "profile_unavailable" }
      : entry);
  const unavailableIdentity = {
    version: 1,
    principal,
    display_name: "Alice",
    authentication: { method: "local_credential", credential_id: uuid, expires_at: null },
    contexts: [{ ...context, operations: unavailableOps }],
    contexts_complete: true,
    read_profiles: { broker_registry: "unavailable", worker_registry: "unavailable" },
  };
  const parsed = parseHumanIdentity(unavailableIdentity);
  assert.deepEqual(parsed.read_profiles, { broker_registry: "unavailable", worker_registry: "unavailable" });
  assert.equal(parsed.contexts[0].operations.find((entry) => entry.operation === "brokers_read").availability, "profile_unavailable");

  // Contradiction: broker_registry unavailable while brokers_read stays available.
  assert.throws(() => parseHumanIdentity({
    ...unavailableIdentity,
    contexts: [{ ...context, operations: unavailableOps.map((entry) =>
      entry.operation === "brokers_read" ? { ...entry, availability: "available" } : entry) }],
  }), /Contrat/);

  // Contradiction: broker_registry owned_v1 while brokers_read is profile_unavailable.
  assert.throws(() => parseHumanIdentity({
    ...unavailableIdentity,
    read_profiles: { broker_registry: "human_broker_registry_owned_v1", worker_registry: "unavailable" },
  }), /Contrat/);

  // Unknown values stay refused fail-closed.
  for (const bad of ["legacy", "available", "", null])
    assert.throws(() => parseHumanIdentity({
      ...unavailableIdentity,
      read_profiles: { broker_registry: bad, worker_registry: "unavailable" },
    }), /Contrat/);
});
