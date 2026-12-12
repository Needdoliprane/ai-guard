import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiClient } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import {
  approvalDecisionBody,
  approvalUrls,
  egressInspectBody,
  egressReplaceBody,
  egressRevokeBody,
  egressSelectorFromSessionId,
  egressUrls,
  guardTelemetryUrl,
  parseApprovalDecisionReceipt,
  parseEgressPolicies,
  parseEgressPolicyInspection,
  parseEgressPolicyReceipt,
  parseGuardTelemetry,
  parsePendingApprovals,
} from "../src/guard-telemetry-model.ts";
import { catalogue, context, identity, secondUuid, tenantScope, uuid } from "./human-fixtures.mjs";

const nowIso = "2026-12-09T15:30:00Z";
const sha = "a".repeat(64);
const receipt = { request_id: uuid, audit_event_id: secondUuid, received_at: nowIso };

const telemetryWire = (window = "24h") => ({
  version: 1,
  window,
  evaluated_at: nowIso,
  verdicts: { allow: 142, deny: 9, require_approval: 3 },
  latency_ms: { p50: 1.4, p95: 4.8, samples: 154 },
  buckets: [
    {
      start_at: "2026-12-09T14:30:00Z",
      end_at: nowIso,
      allow: 142,
      deny: 9,
      require_approval: 3,
      count: 154,
      p50_ms: 1.4,
      p95_ms: 4.8,
      egress_blocked: 4,
    },
  ],
  kill_switches: {
    active_count: 1,
    total_count: 2,
    recent: [
      {
        revocation_id: "rev-001",
        subject_kind: "session",
        subject_label: "Session Codex · Analyse dépôt",
        subject_key: "sess-key-1",
        scope: "project",
        project_label: "Backend API",
        reason: "Arrêt préventif demandé par l'opérateur",
        actor_display_name: "Alice Martin",
        revoked_at: nowIso,
        active: true,
      },
    ],
  },
  egress: {
    blocked_count: 4,
    allowed_count: 28,
    active_grants: 2,
    recent_blocks: [
      {
        id: "eg-blk-1",
        destination: "unknown.example:443",
        session_label: "Session Codex · Analyse dépôt",
        session_id: secondUuid,
        reason: "Domaine hors politique par défaut",
        observed_at: nowIso,
      },
    ],
  },
  read_receipt: receipt,
});

const approvalsWire = () => ({
  version: 1,
  evaluated_at: nowIso,
  items: [
    {
      approval_id: "appr-001",
      evaluation_id: "eval-001",
      action_label: "Exécution git push",
      action_summary: "Publication vers la branche de revue",
      requester_display_name: "Alice Martin",
      target_scope_label: "Dépôt principal",
      reason_code: "policy_requires_human_approval",
      reason_message: "Validation humaine requise avant poussée distante",
      policy_version: "v2026.12",
      status: "pending",
      requested_at: nowIso,
      expires_at: "2026-12-09T16:30:00Z",
      intent_digest: sha,
      audit_hash: sha,
      can_decide: true,
    },
  ],
  read_receipt: receipt,
});

const egressWire = () => ({
  version: 1,
  evaluated_at: nowIso,
  items: [
    {
      policy_id: "egp-001",
      session_id: secondUuid,
      session_label: "Session Codex · Analyse dépôt",
      owner_display_name: "Alice Martin",
      revision: "3",
      status: "active",
      default_action: "deny",
      destinations: [{ host: "api.openai.com", port: 443, protocol: "https" }],
      updated_at: nowIso,
      expires_at: "2026-12-10T15:30:00Z",
      can_manage: true,
    },
  ],
  read_receipt: receipt,
});

test("guard-telemetry-model valide les quatre fenêtres et échoue fail-closed sur champs inconnus ou invalides", () => {
  for (const w of ["1h", "6h", "24h", "7d"]) {
    assert.equal(guardTelemetryUrl(w), `/api/v1/human/guard/telemetry?window=${w}`);
    const parsed = parseGuardTelemetry(telemetryWire(w), w);
    assert.equal(parsed.verdicts.allow, 142);
    assert.equal(parsed.latency_ms.p95, 4.8);
    assert.equal(parsed.kill_switches.active_count, 1);
    assert.equal(parsed.egress.blocked_count, 4);
  }
  assert.throws(() => guardTelemetryUrl("30d"), HumanContractError);
  assert.throws(() => parseGuardTelemetry(telemetryWire("6h"), "24h"), HumanContractError);
  assert.throws(() => parseGuardTelemetry({ ...telemetryWire(), unexpected: 1 }, "24h"), HumanContractError);
  assert.throws(
    () => parseGuardTelemetry({ ...telemetryWire(), verdicts: { allow: -1, deny: 0, require_approval: 0 } }, "24h"),
    HumanContractError,
  );
});

test("pending-approvals et décision humaine : validation stricte et refus de champs inconnus", () => {
  assert.equal(approvalUrls.list(), "/api/v1/human/approvals");
  assert.equal(approvalUrls.decide("appr-001"), "/api/v1/human/approvals/appr-001/decide");
  assert.throws(() => approvalUrls.decide("../escape"), HumanContractError);

  const page = parsePendingApprovals(approvalsWire());
  assert.equal(page.items.length, 1);
  assert.equal(page.items[0].requester_display_name, "Alice Martin");
  assert.throws(() => parsePendingApprovals({ ...approvalsWire(), extra: true }), HumanContractError);

  const body = JSON.parse(approvalDecisionBody({ operation_id: uuid, decision: "approve", reason: "  Vérifié  " }));
  assert.deepEqual(body, { version: 1, operation_id: uuid, decision: "approve", reason: "Vérifié" });
  assert.throws(() => approvalDecisionBody({ operation_id: "00000000-0000-0000-0000-000000000000", decision: "approve" }), HumanContractError);

  const dec = parseApprovalDecisionReceipt(
    { version: 1, approval_id: "appr-001", decision: "approve", decided_at: nowIso, audit_event_id: secondUuid, audit_hash: sha },
    "appr-001",
  );
  assert.equal(dec.decision, "approve");
  assert.throws(
    () =>
      parseApprovalDecisionReceipt(
        { version: 1, approval_id: "other-id", decision: "approve", decided_at: nowIso, audit_event_id: secondUuid, audit_hash: sha },
        "appr-001",
      ),
    HumanContractError,
  );
});

test("egress-policies : default_action=deny obligatoire et ports bornés", () => {
  assert.equal(egressUrls.list(), "/api/v1/human/egress/policies");
  const parsed = parseEgressPolicies(egressWire());
  assert.equal(parsed.items[0].default_action, "deny");
  assert.equal(parsed.items[0].destinations[0].host, "api.openai.com");

  const badDefault = egressWire();
  badDefault.items[0].default_action = "allow";
  assert.throws(() => parseEgressPolicies(badDefault), HumanContractError);

  const badPort = egressWire();
  badPort.items[0].destinations[0].port = 70000;
  assert.throws(() => parseEgressPolicies(badPort), HumanContractError);
});

test("HumanApiClient appelle guardTelemetry, pendingApprovals, decideApproval et egressPolicies avec X-AiGuard-Context", async (t) => {
  const calls = [];
  const adminCtx = {
    ...context("ctx-admin", "administration"),
    operations: catalogue({
      summary_read: tenantScope,
      launch_approve: tenantScope,
      egress_policies_read: tenantScope,
      egress_grant_approve: tenantScope,
      egress_grant_revoke: tenantScope,
    }),
  };
  const api = new HumanApiClient(
    "bearer-telemetry-1234567890",
    { onAuthentication: assert.fail, onContextInvalidated: assert.fail },
    async (path, opts) => {
      calls.push({ path, method: opts.method ?? "GET", ctx: opts.headers["X-AiGuard-Context"] });
      if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [adminCtx] });
      if (path.startsWith("/api/v1/human/guard/telemetry")) return Response.json(telemetryWire("24h"));
      if (path === "/api/v1/human/approvals") return Response.json(approvalsWire());
      if (path === "/api/v1/human/approvals/appr-001/decide") {
        return Response.json({
          version: 1,
          approval_id: "appr-001",
          decision: "deny",
          decided_at: nowIso,
          audit_event_id: secondUuid,
          audit_hash: sha,
        });
      }
      if (path === "/api/v1/human/egress/policies") return Response.json(egressWire());
      return new Response("not found", { status: 404 });
    },
  );
  t.after(() => api.close());

  await api.identity();
  api.selectContext("ctx-admin");

  const tel = await api.guardTelemetry("24h");
  assert.equal(tel.verdicts.deny, 9);

  const apprs = await api.pendingApprovals();
  assert.equal(apprs.items[0].approval_id, "appr-001");

  const dec = await api.decideApproval("appr-001", { operation_id: uuid, decision: "deny", reason: "Refusé" });
  assert.equal(dec.decision, "deny");

  const eg = await api.egressPolicies();
  assert.equal(eg.items[0].policy_id, "egp-001");

  assert.deepEqual(
    calls.slice(1).map((c) => [c.method, c.path, c.ctx]),
    [
      ["GET", "/api/v1/human/guard/telemetry?window=24h", "ctx-admin"],
      ["GET", "/api/v1/human/approvals", "ctx-admin"],
      ["POST", "/api/v1/human/approvals/appr-001/decide", "ctx-admin"],
      ["GET", "/api/v1/human/egress/policies", "ctx-admin"],
    ],
  );
});

const egressInspectionWire = (selector = { kind: "tenant" }) => ({
  version: 1,
  schema_version: 16,
  scope: { tenant_id: "tenant-a", control_namespace_uuid: uuid },
  selector,
  head: { presence: "present", revision: 2, epoch: 2, state: "active" },
  tenant_ceiling:
    selector.kind === "tenant"
      ? { status: "not_applicable" }
      : { status: "active", revision: 2, epoch: 2, digest: sha },
  session_resource: selector.kind === "tenant" ? "not_applicable" : "active",
  observed_at: nowIso,
  coverage: "policy_registry_metadata",
  historical: true,
});

const egressReceiptWire = (action, opId, selector = { kind: "tenant" }) => ({
  version: 1,
  operation_id: opId,
  action,
  selector,
  revision: 3,
  policy_digest: sha,
  before_epoch: 2,
  after_epoch: 3,
  state: action === "replace" ? "active" : "revoke_requested",
  event_id: secondUuid,
  event_seq: 99,
  event_hash: sha,
  received_at: nowIso,
});

test("E1 egress inspect/replace/revoke : contrats fermés exacts et validation fail-closed", () => {
  assert.deepEqual(egressSelectorFromSessionId("tenant"), { kind: "tenant" });
  assert.deepEqual(egressSelectorFromSessionId(secondUuid), { kind: "session", session_id: secondUuid });
  assert.throws(() => egressSelectorFromSessionId("not-a-uuid"), HumanContractError);

  assert.deepEqual(JSON.parse(egressInspectBody({ kind: "tenant" })), {
    version: 1,
    selector: { kind: "tenant" },
  });

  const insp = parseEgressPolicyInspection(egressInspectionWire({ kind: "session", session_id: secondUuid }));
  assert.equal(insp.tenant_ceiling.status, "active");
  assert.throws(() => parseEgressPolicyInspection({ ...egressInspectionWire(), extra: 1 }), HumanContractError);

  const replaceJson = JSON.parse(
    egressReplaceBody({
      operation_id: uuid,
      expected_scope: { tenant_id: "tenant-a", control_namespace_uuid: uuid },
      selector: { kind: "tenant" },
      expected_revision: 0,
      expected_epoch: 0,
      policy: {
        not_before_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_003_600_000,
        destinations: [{ name: "API.OpenAI.com", port: 443, transport: "connect_tcp_opaque" }],
        max_destinations: 16,
        max_resolution_ips: 8,
      },
      tenant_ceiling: null,
    }),
  );
  assert.equal(replaceJson.policy.destinations[0].name, "api.openai.com");
  assert.equal(replaceJson.tenant_ceiling, null);

  // Session selector requires active tenant_ceiling.
  assert.throws(
    () =>
      egressReplaceBody({
        operation_id: uuid,
        expected_scope: { tenant_id: "tenant-a", control_namespace_uuid: uuid },
        selector: { kind: "session", session_id: secondUuid },
        expected_revision: 0,
        expected_epoch: 0,
        policy: {
          not_before_ms: 1_700_000_000_000,
          expires_at_ms: 1_700_003_600_000,
          destinations: [{ name: "api.openai.com", port: 443, transport: "connect_tcp_opaque" }],
          max_destinations: 16,
          max_resolution_ips: 8,
        },
        tenant_ceiling: null,
      }),
    HumanContractError,
  );

  const revokeJson = JSON.parse(
    egressRevokeBody({
      operation_id: uuid,
      expected_scope: { tenant_id: "tenant-a", control_namespace_uuid: uuid },
      selector: { kind: "tenant" },
      expected_revision: 2,
      expected_epoch: 2,
    }),
  );
  assert.equal(revokeJson.expected_revision, 2);
  assert.equal(revokeJson.expected_epoch, 2);

  const rec = parseEgressPolicyReceipt(egressReceiptWire("replace", uuid), "replace", uuid);
  assert.equal(rec.revision, 3);
  assert.throws(() => parseEgressPolicyReceipt(egressReceiptWire("revoke", uuid), "replace", uuid), HumanContractError);
  assert.throws(() => parseEgressPolicyReceipt(egressReceiptWire("replace", secondUuid), "replace", uuid), HumanContractError);
});

test("HumanApiClient : E1 inspect/replace/revoke typés et retrait immédiat sur HTTP 403", async (t) => {
  const adminCtx = {
    ...context("ctx-egress", "administration"),
    operations: catalogue({
      summary_read: tenantScope,
      launch_approve: tenantScope,
      egress_policies_read: tenantScope,
      egress_grant_approve: tenantScope,
      egress_grant_revoke: tenantScope,
    }),
  };
  let force403 = false;
  let invalidated = 0;
  let cancelledBodies = 0;
  const api = new HumanApiClient(
    "bearer-e1-egress-1234567890",
    {
      onAuthentication: assert.fail,
      onContextInvalidated() {
        invalidated++;
      },
    },
    async (path) => {
      if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [adminCtx] });
      if (force403) {
        const body = new ReadableStream({
          pull: () => new Promise(() => {}),
          cancel: () => {
            cancelledBodies++;
            return Promise.resolve();
          },
        });
        return new Response(body, { status: 403 });
      }
      if (path === "/api/v1/egress/policies/inspect") return Response.json(egressInspectionWire());
      if (path === "/api/v1/egress/policies/replace") return Response.json(egressReceiptWire("replace", uuid));
      if (path === "/api/v1/egress/policies/revoke") return Response.json(egressReceiptWire("revoke", uuid));
      return new Response("not found", { status: 404 });
    },
  );
  t.after(() => api.close());

  await api.identity();
  api.selectContext("ctx-egress");
  const insp = await api.inspectEgressPolicy({ kind: "tenant" });
  assert.equal(insp.scope.tenant_id, "tenant-a");

  const rep = await api.replaceEgressPolicy({
    operation_id: uuid,
    expected_scope: insp.scope,
    selector: { kind: "tenant" },
    expected_revision: 2,
    expected_epoch: 2,
    policy: {
      not_before_ms: 1_700_000_000_000,
      expires_at_ms: 1_700_003_600_000,
      destinations: [{ name: "api.anthropic.com", port: 443, transport: "connect_tcp_opaque" }],
      max_destinations: 16,
      max_resolution_ips: 8,
    },
    tenant_ceiling: null,
  });
  assert.equal(rep.state, "active");

  const rev = await api.revokeEgressPolicy({
    operation_id: uuid,
    expected_scope: insp.scope,
    selector: { kind: "tenant" },
    expected_revision: 2,
    expected_epoch: 2,
  });
  assert.equal(rev.state, "revoke_requested");

  // Verify HTTP 403 immediately retires context without reading body on telemetry/approvals/egress reads.
  force403 = true;
  for (const call of [
    () => api.guardTelemetry("24h"),
    () => api.pendingApprovals(),
    () => api.egressPolicies(),
  ]) {
    await api.identity();
    api.selectContext("ctx-egress");
    await assert.rejects(call, (e) => e.status === 403);
    assert.equal(api.context, null);
  }
  assert.equal(invalidated, 3);
  assert.equal(cancelledBodies, 3);
});

test("AUD-GUARD-007: colon evaluation_id encodes cleanly and one malformed approval item never rejects the whole page", async (t) => {
  const colonId = "unleash:eval:0193a8c0-0006";
  assert.equal(approvalUrls.decide(colonId), `/api/v1/human/approvals/${encodeURIComponent(colonId)}/decide`);
  assert.throws(() => approvalUrls.decide("bad/../id"), HumanContractError);
  assert.throws(() => approvalUrls.decide("a".repeat(129)), HumanContractError);

  const wire = approvalsWire();
  const page = parsePendingApprovals({
    ...wire,
    items: [
      wire.items[0],
      {
        ...wire.items[0],
        approval_id: "😀".repeat(70),
        evaluation_id: "😀".repeat(70),
      },
      {
        ...wire.items[0],
        approval_id: colonId,
        evaluation_id: colonId,
      },
    ],
  });
  assert.equal(page.items.length, 2);
  assert.equal(page.items[1].approval_id, colonId);
  assert.equal(page.malformed_count, 1);

  const calls = [];
  const adminCtx = {
    ...context("ctx-colon", "administration"),
    operations: catalogue({ launch_approve: tenantScope }),
  };
  const api = new HumanApiClient(
    "bearer-colon-1234567890",
    { onAuthentication: assert.fail, onContextInvalidated: assert.fail },
    async (path) => {
      calls.push(path);
      if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [adminCtx] });
      if (path === `/api/v1/human/approvals/${encodeURIComponent(colonId)}/decide`) {
        return Response.json({
          version: 1,
          approval_id: colonId,
          decision: "deny",
          decided_at: nowIso,
          audit_event_id: secondUuid,
          audit_hash: sha,
        });
      }
      throw new Error(`unexpected path: ${path}`);
    },
  );
  t.after(() => api.close());
  await api.identity();
  api.selectContext("ctx-colon");
  const receipt = await api.decideApproval(colonId, { operation_id: uuid, decision: "deny" });
  assert.equal(receipt.approval_id, colonId);
  assert.ok(calls.includes(`/api/v1/human/approvals/${encodeURIComponent(colonId)}/decide`));
});

test("CDX-GUARD-020: egress policy status distinguishes revoke_requested from revoked and preserves tcp transport", () => {
  const wire = {
    version: 1,
    evaluated_at: nowIso,
    items: [
      {
        policy_id: "tenant:r2",
        session_id: "tenant",
        session_label: "Tenant policy",
        owner_display_name: "Tenant operator",
        revision: "r2",
        status: "revoke_requested",
        default_action: "deny",
        destinations: [{ host: "api.github.com", port: 443, protocol: "tcp" }],
        updated_at: nowIso,
        expires_at: null,
        can_manage: true,
      },
    ],
    read_receipt: receipt,
  };
  const parsed = parseEgressPolicies(wire);
  assert.equal(parsed.items.length, 1);
  assert.equal(parsed.items[0].status, "revoke_requested");
  assert.equal(parsed.items[0].destinations[0].protocol, "tcp");
});
