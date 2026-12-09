import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiClient } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import {
  approvalDecisionBody,
  approvalUrls,
  egressUrls,
  guardTelemetryUrl,
  parseApprovalDecisionReceipt,
  parseEgressPolicies,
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
