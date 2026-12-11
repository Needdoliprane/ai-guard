import { test } from "node:test";
import assert from "node:assert/strict";
import {
  formatWorkspaceResourcesSummary,
  parsePersistentWorkspaceDeleteResponse,
  parsePersistentWorkspaceList,
  persistentWorkspaceUrls,
} from "../src/persistent-workspaces-model.ts";

const SAMPLE_WS = {
  schema_version: "aifm.persistent-workspace.v1",
  workspace_id: "11111111-1111-4111-8111-111111111111",
  installation_id: "22222222-2222-4222-8222-222222222222",
  tenant_id: "33333333-3333-4333-8333-333333333333",
  owner_principal_id: "user-alice",
  owner_display_name: "Alice Martin",
  label: "Audit Sécurité Tâche X-Y",
  state: "RUNNING",
  runtime_observation: "unknown",
  generation: 2,
  runtime_kind: "kubernetes",
  image_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  image_ref: "docker.io/dolicorp/unleash-worker@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  volume_name: "aig-pw-33333333-11111111",
  workload_name: "aig-pw-ws-111111111111",
  ui_base_path: "/ui-proxy/workspaces/11111111-1111-4111-8111-111111111111",
  resources: {
    cpu_millicores: 2000,
    memory_mib: 2048,
    storage_gib: 10,
    pids_limit: 256,
  },
  idle_sleep_secs: 1800,
  ttl_secs: 604800,
  storage_bytes_used: 4194304,
  created_at: 1765430000,
  updated_at: 1765430100,
  last_active_at: 1765430100,
  expires_at: 1766034800,
};

test("parses persistent workspace list and formats resource summary", () => {
  const list = parsePersistentWorkspaceList({
    schema_version: "aifm.persistent-workspace.v1",
    items: [SAMPLE_WS],
  });
  assert.equal(list.length, 1);
  assert.equal(list[0]?.label, "Audit Sécurité Tâche X-Y");
  assert.equal(list[0]?.state, "RUNNING");
  assert.equal(formatWorkspaceResourcesSummary(list[0].resources), "2 vCPU · 2 GiB · 10 GiB");
});

test("rejects malformed workspace URLs and invalid kill responses", () => {
  assert.equal(
    persistentWorkspaceUrls.action(SAMPLE_WS.workspace_id, "kill"),
    `/api/v1/human/persistent-workspaces/${SAMPLE_WS.workspace_id}/kill`,
  );
  assert.throws(() => persistentWorkspaceUrls.action("../escape", "pause"));
  const killed = parsePersistentWorkspaceDeleteResponse({
    schema_version: "aifm.persistent-workspace.v1",
    workspace_id: SAMPLE_WS.workspace_id,
    state: "KILLED",
    runtime_observation: "absent",
    volume_removed: false,
    ui_sessions_revoked: 3,
  });
  assert.equal(killed.state, "KILLED");
  assert.equal(killed.ui_sessions_revoked, 3);
  assert.throws(() => parsePersistentWorkspaceDeleteResponse({ schema_version: "wrong" }));
});

test("keeps durable workspace state separate from runtime observation", () => {
  const list = (item) => parsePersistentWorkspaceList({
    schema_version: "aifm.persistent-workspace.v1", items: [item],
  });
  for (const state of ["PAUSED", "KILLED"]) {
    const [workspace] = list({ ...SAMPLE_WS, state, runtime_observation: "unknown" });
    assert.equal(workspace.state, state);
    assert.equal(workspace.runtime_observation, "unknown");
  }
  for (const runtime_observation of [undefined, null, "running", true]) {
    assert.throws(() => list({ ...SAMPLE_WS, runtime_observation }));
  }
  const killed = {
    schema_version: "aifm.persistent-workspace.v1", workspace_id: SAMPLE_WS.workspace_id,
    state: "KILLED", runtime_observation: "absent", volume_removed: false,
    ui_sessions_revoked: 3,
  };
  assert.equal(parsePersistentWorkspaceDeleteResponse(killed).runtime_observation, "absent");
  for (const runtime_observation of [undefined, null, "unknown", "paused"]) {
    assert.throws(() => parsePersistentWorkspaceDeleteResponse({ ...killed, runtime_observation }));
  }
});
