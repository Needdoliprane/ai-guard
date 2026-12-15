import test from "node:test";
import assert from "node:assert/strict";

import {
  collectDataWorkspaceOptions,
  formatDataWorkspaceLabel,
} from "../src/data-workspace-display.ts";
import { humanApprovalSummary, humanGuardScopeLabel } from "../src/human-display.ts";
import {
  ephemeralSandboxUrls,
  parseEphemeralSandboxView,
} from "../src/ephemeral-sandboxes-model.ts";
import {
  parseDataWorkspaceKillSwitchResponse,
  parsePersistentWorkspaceRecord,
  persistentWorkspaceUrls,
} from "../src/persistent-workspaces-model.ts";
import {
  approvalUrls,
  parsePendingApprovals,
} from "../src/guard-telemetry-model.ts";
import { parseHumanEvent } from "../src/human-model.ts";
import { HumanApiClient } from "../src/human-api.ts";

const TENANT_A = "11111111-1111-4111-8111-111111111111";
const INSTALL_ID = "22222222-2222-4222-8222-222222222222";
const WS_B_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const WS_D_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const PW_ID = "33333333-3333-4333-8333-333333333333";
const OP_ID = "44444444-4444-4444-8444-444444444444";
const MISSION_ID = "55555555-5555-4555-8555-555555555555";
const EVENT_ID = "66666666-6666-4666-8666-666666666666";
const REQ_ID = "77777777-7777-4777-8777-777777777777";
const AUDIT_ID = "88888888-8888-4888-8888-888888888888";

test("M54 display: formats readable workspace names and never renders bare UUID alone", () => {
  assert.equal(formatDataWorkspaceLabel("direction-juridique", WS_B_ID, "fr"), "Direction Juridique");
  assert.equal(formatDataWorkspaceLabel("rh-sirh", WS_D_ID, "fr"), "RH SIRH");
  assert.equal(formatDataWorkspaceLabel("ws-rh", WS_B_ID, "fr"), "RH");
  assert.equal(formatDataWorkspaceLabel("ws-rd", WS_D_ID, "fr"), "R&D");
  assert.equal(formatDataWorkspaceLabel("ws-finance", WS_B_ID, "en"), "Finance");
  assert.equal(formatDataWorkspaceLabel("public", WS_B_ID, "fr"), "Espace Public");
  assert.equal(formatDataWorkspaceLabel("public", WS_B_ID, "en"), "Public Workspace");

  // Missing slug falls back to clean human label, never raw UUID
  const fallbackFr = formatDataWorkspaceLabel(null, WS_B_ID, "fr");
  assert.equal(fallbackFr, "Espace métier confiné");
  assert.ok(!fallbackFr.includes(WS_B_ID));

  // Unscoped local open-source mode returns null (zero workspace badge)
  assert.equal(formatDataWorkspaceLabel(null, null, "fr"), null);
  assert.equal(formatDataWorkspaceLabel(undefined, undefined, "en"), null);
});

test("M54 display: collectDataWorkspaceOptions stays empty in local open-source mode and deduplicates in enterprise mode", () => {
  const localItems = [{ data_workspace_id: undefined }, { data_workspace_id: null }];
  assert.deepEqual(collectDataWorkspaceOptions(localItems, "fr"), []);

  const enterpriseItems = [
    { data_workspace_id: WS_D_ID, data_workspace_slug: "rh-sirh" },
    { data_workspace_id: WS_B_ID, data_workspace_slug: "direction-juridique" },
    { data_workspace_id: WS_B_ID, data_workspace_slug: "direction-juridique" },
  ];
  const opts = collectDataWorkspaceOptions(enterpriseItems, "fr");
  assert.equal(opts.length, 2);
  assert.equal(opts[0].id, WS_B_ID);
  assert.equal(opts[0].label, "Direction Juridique");
  assert.equal(opts[0].count, 2);
  assert.equal(opts[1].id, WS_D_ID);
  assert.equal(opts[1].label, "RH SIRH");
  assert.equal(opts[1].count, 1);

  // M58 UX-02: humanApprovalSummary eliminates raw machine action codes on approval card facades
  assert.equal(
    humanApprovalSummary("Action git_remote (git.push) soumise à validation opérateur.", "fr"),
    "Publication Git distante soumise à validation opérateur.",
  );
  assert.equal(
    humanApprovalSummary("Action network_egress (http.post) awaiting operator approval.", "en"),
    "Outbound network request awaiting operator approval.",
  );
  assert.ok(!humanApprovalSummary("Action git_remote (git.push) soumise à validation opérateur.", "fr").includes("git_remote"));

  // M58 UX-07: humanGuardScopeLabel never leaks raw UUIDs in "Tenant <uuid>" / "Session <uuid>" card titles
  assert.equal(humanGuardScopeLabel(`Tenant ${TENANT_A}`, "fr"), "Politique d’organisation");
  assert.equal(humanGuardScopeLabel(`Tenant ${TENANT_A}`, "en"), "Organization policy");
  assert.equal(humanGuardScopeLabel(`Session ${OP_ID}`, "fr"), "Session");
  assert.equal(humanGuardScopeLabel("Tenant Asterive Egress Crud", "fr"), "Tenant Asterive Egress Crud");
});

test("M54 models: ephemeral sandbox, persistent workspace, approvals, and audit events parse optional data_workspace_id/slug", () => {
  assert.equal(ephemeralSandboxUrls.list(WS_B_ID), `/api/v1/human/ephemeral-sandboxes?data_workspace_id=${WS_B_ID}`);
  assert.equal(persistentWorkspaceUrls.list(WS_B_ID), `/api/v1/human/persistent-workspaces?data_workspace_id=${WS_B_ID}`);
  assert.equal(persistentWorkspaceUrls.killDataWorkspace(WS_B_ID), `/api/v1/human/data-workspaces/${WS_B_ID}/kill-switch`);
  assert.equal(approvalUrls.list(WS_B_ID), `/api/v1/human/approvals?data_workspace_id=${WS_B_ID}`);

  const sandbox = parseEphemeralSandboxView({
    operation_id: OP_ID,
    mission_id: MISSION_ID,
    workflow: "aifm-rh-sirh",
    profile: "worker-v2",
    display_status: "RUNNING",
    raw_state: "running",
    generation: 1,
    policy_generation: 1,
    isolation: {
      egress_blocked: true,
      egress_policy: "default-deny",
      zero_secret_c14_relay: true,
      non_root_readonly_rootfs: true,
      namespace: "aifm",
      cluster_id: "cluster-1",
    },
    residual_pods: 0,
    terminal: false,
    cleanup_confirmed: false,
    resources_absent: false,
    quota_held: true,
    created_at: 1700000000,
    observed_at: 1700000010,
    expires_at: 1700003600,
    job_name: "aig-m-test",
    data_workspace_id: WS_B_ID,
    data_workspace_slug: "direction-juridique",
  });
  assert.equal(sandbox.data_workspace_id, WS_B_ID);
  assert.equal(sandbox.data_workspace_slug, "direction-juridique");

  const pw = parsePersistentWorkspaceRecord({
    schema_version: "aifm.persistent-workspace.v1",
    workspace_id: PW_ID,
    installation_id: INSTALL_ID,
    tenant_id: TENANT_A,
    data_workspace_id: WS_D_ID,
    data_workspace_slug: "rh-sirh",
    owner_principal_id: "user-w@tenant-a",
    owner_display_name: "Utilisateur W",
    label: "Atelier RH",
    state: "RUNNING",
    generation: 1,
    runtime_kind: "docker",
    image_digest: "sha256:" + "a".repeat(64),
    image_ref: "registry.internal/unleash@sha256:" + "a".repeat(64),
    volume_name: "aig-pw-vol",
    workload_name: "aig-pw-wl",
    ui_base_path: `/ui-proxy/workspaces/${PW_ID}`,
    resources: { cpu_millicores: 1000, memory_mib: 1024, storage_gib: 10, pids_limit: 256 },
    idle_sleep_secs: 900,
    ttl_secs: 3600,
    storage_bytes_used: 0,
    created_at: 1700000000,
    updated_at: 1700000010,
    last_active_at: 1700000010,
    expires_at: 1700003600,
  });
  assert.equal(pw.data_workspace_id, WS_D_ID);
  assert.equal(pw.data_workspace_slug, "rh-sirh");

  const approvals = parsePendingApprovals({
    version: 1,
    evaluated_at: "2026-12-14T00:00:00Z",
    items: [
      {
        approval_id: "eval-m54-1",
        evaluation_id: "eval-m54-1",
        action_label: "Git remote push",
        action_summary: "Push requested on workspace B",
        requester_display_name: "Agent W",
        target_scope_label: "project:demo",
        reason_code: "APPROVAL_REQUIRED",
        reason_message: "Human approval required",
        policy_version: "1",
        status: "pending",
        requested_at: "2026-12-14T00:00:00Z",
        expires_at: "2026-12-14T01:00:00Z",
        intent_digest: "sha256:" + "1".repeat(64),
        audit_hash: "a".repeat(64),
        can_decide: true,
        data_workspace_id: WS_B_ID,
        data_workspace_slug: "direction-juridique",
      },
    ],
    read_receipt: {
      request_id: REQ_ID,
      audit_event_id: AUDIT_ID,
      received_at: "2026-12-14T00:00:00Z",
    },
  });
  assert.equal(approvals.items.length, 1);
  assert.equal(approvals.items[0].data_workspace_id, WS_B_ID);
  assert.equal(approvals.items[0].data_workspace_slug, "direction-juridique");

  const ev = parseHumanEvent(
    {
      metadata: {
        id: EVENT_ID,
        timestamp: "2026-12-14T00:00:00Z",
        received_at: "2026-12-14T00:00:01Z",
        kind: "control.guard_v1.evaluate",
        source: "ai-guard-gateway",
        provenance: "observed",
        coverage: "native",
        resource: { kind: "project", resource_id: "demo" },
        decision: "review",
        data_workspace_id: WS_B_ID,
        data_workspace_slug: "direction-juridique",
      },
      content: null,
    },
    "metadata",
  );
  assert.equal(ev.metadata.data_workspace_id, WS_B_ID);
  assert.equal(ev.metadata.data_workspace_slug, "direction-juridique");

  const ksResp = parseDataWorkspaceKillSwitchResponse({
    schema_version: "ai-guard.data-workspace-kill-switch.v1",
    tenant_id: TENANT_A,
    data_workspace_id: WS_B_ID,
    revocation_id: "human-dws-ks-1",
    revoked_mission_ids: [MISSION_ID],
    affected_operation_ids: [OP_ID],
    killed_persistent_workspace_ids: [PW_ID],
    ui_sessions_revoked: 2,
    cleanup_confirmed: true,
  });
  assert.equal(ksResp.data_workspace_id, WS_B_ID);
  assert.equal(ksResp.ui_sessions_revoked, 2);
});

test("M54 HumanApiClient: killDataWorkspace sends scoped POST to /api/v1/human/data-workspaces/<id>/kill-switch", async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, method: init?.method, body: init?.body });
    if (String(url).startsWith("/api/v1/human/identity")) {
      return new Response(
        JSON.stringify({
          version: 1,
          principal: { kind: "human_local", installation_id: INSTALL_ID, account_id: PW_ID },
          display_name: "Admin A",
          authentication: { method: "local_credential", credential_id: REQ_ID, expires_at: null },
          contexts_complete: true,
          read_profiles: { broker_registry: "unavailable", worker_registry: "unavailable" },
          contexts: [
            {
              id: "ctx_m54_admin",
              tenant_id: TENANT_A,
              organization_scope: "org-a",
              mode: "administration",
              capabilities: ["read_metadata", "stop_session"],
              membership_revision: "1",
              authorization_version: "a".repeat(64),
              expires_at: "2099-01-01T00:00:00Z",
              operations: [
                "resources_read", "events_read_metadata", "events_read_content", "events_export", "events_stream", "journal_trends_read",
                "summary_read", "brokers_read", "workers_read", "quota_read", "usage_read", "memberships_read",
                "configuration_read", "memberships_manage", "grants_manage", "launch_approve", "session_launch_prepare", "session_launch",
                "session_message_send", "session_messages_read", "session_attribution_read", "egress_policies_read", "egress_attempts_read",
                "egress_grants_read", "egress_coverage_read", "egress_summary_read", "egress_grant_approve", "egress_grant_revoke",
              ].map((operation) => ({
                operation,
                permission: "not_granted",
                availability:
                  operation === "brokers_read" || operation === "workers_read"
                    ? "profile_unavailable"
                    : "available",
              })),
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({
        schema_version: "ai-guard.data-workspace-kill-switch.v1",
        tenant_id: TENANT_A,
        data_workspace_id: WS_B_ID,
        revocation_id: "human-dws-ks-42",
        revoked_mission_ids: [MISSION_ID],
        affected_operation_ids: [OP_ID],
        killed_persistent_workspace_ids: [PW_ID],
        ui_sessions_revoked: 3,
        cleanup_confirmed: true,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };

  const client = new HumanApiClient(
    "local_test_token_m54",
    { onAuthentication: () => {}, onContextInvalidated: () => {} },
    fakeFetch,
  );
  try {
    const identity = await client.identity();
    client.selectContext(identity.contexts[0].id);
    const res = await client.killDataWorkspace(WS_B_ID, "workspace_b_compromised", false);
    assert.equal(res.data_workspace_id, WS_B_ID);
    assert.equal(res.ui_sessions_revoked, 3);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].url, `/api/v1/human/data-workspaces/${WS_B_ID}/kill-switch`);
    assert.equal(calls[1].method, "POST");
    assert.deepEqual(JSON.parse(String(calls[1].body)), {
      reason: "workspace_b_compromised",
      remove_volumes: false,
    });
  } finally {
    client.close();
  }
});
