import { test } from "node:test";
import assert from "node:assert/strict";
import { HumanApiClient } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import { identity } from "./human-fixtures.mjs";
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

test("the dashboard client reaches the workspace list, pause and kill routes", async () => {
  const calls = [];
  const base = "/api/v1/human/persistent-workspaces";
  const id = SAMPLE_WS.workspace_id;
  const client = new HumanApiClient("fixture", {
    onAuthentication() {}, onContextInvalidated() {},
  }, async (path, { method, body }) => {
    if (path === "/api/v1/human/identity") return Response.json(identity());
    calls.push([method, path, body && JSON.parse(body)]);
    if (path === base) return Response.json({ schema_version: SAMPLE_WS.schema_version, items: [SAMPLE_WS] });
    if (path === `${base}/${id}/pause`) {
      return Response.json({ ...SAMPLE_WS, state: "PAUSED" });
    }
    if (path === `${base}/${id}/kill`) return Response.json({
      schema_version: SAMPLE_WS.schema_version, workspace_id: id, state: "KILLED",
      volume_removed: false, ui_sessions_revoked: 1,
    });
    assert.fail("unexpected workspace route");
  });
  try {
    await client.identity();
    client.selectContext("context-a");
    const [item] = await client.listPersistentWorkspaces();
    assert.equal(item.workspace_id, id);
    assert.equal((await client.pausePersistentWorkspace(id)).state, "PAUSED");
    assert.equal((await client.killPersistentWorkspace(id, "finished")).state, "KILLED");
    assert.deepEqual(calls, [
      ["GET", base, undefined],
      ["POST", `${base}/${id}/pause`, { reason: "dashboard_pause" }],
      ["POST", `${base}/${id}/kill`, { reason: "finished", remove_volume: false }],
    ]);
  } finally { client.close(); }
});

test("workspace action receipts must match the workspace, terminal state and volume choice", async () => {
  const id = SAMPLE_WS.workspace_id;
  const other = "44444444-4444-4444-8444-444444444444";
  let receipt = { ...SAMPLE_WS, workspace_id: other, state: "PAUSED" };
  const client = new HumanApiClient("fixture", {
    onAuthentication() {}, onContextInvalidated() {},
  }, async (path) => Response.json(path === "/api/v1/human/identity" ? identity() : receipt));
  try {
    await client.identity();
    client.selectContext("context-a");
    await assert.rejects(client.pausePersistentWorkspace(id), HumanContractError);
    receipt = {
      schema_version: SAMPLE_WS.schema_version, workspace_id: other, state: "KILLED",
      volume_removed: false, ui_sessions_revoked: 1,
    };
    await assert.rejects(client.killPersistentWorkspace(id, "finished"), HumanContractError);
    receipt.workspace_id = id;
    await assert.rejects(client.killPersistentWorkspace(id, "finished", true), HumanContractError);
    receipt = {
      schema_version: SAMPLE_WS.schema_version, workspace_id: id, state: "KILLED",
      volume_removed: false, volume_erasure_status: "retained_or_purge_pending", ui_sessions_revoked: 1,
    };
    const retained = await client.killPersistentWorkspace(id, "finished", true);
    assert.equal(retained.volume_removed, false);
    assert.equal(retained.volume_erasure_status, "retained_or_purge_pending");
    receipt = {
      schema_version: SAMPLE_WS.schema_version, workspace_id: id, state: "KILLED",
      volume_removed: true, ui_sessions_revoked: 1,
    };
    await assert.rejects(client.killPersistentWorkspace(id, "finished", false), HumanContractError);
    assert.equal((await client.killPersistentWorkspace(id, "finished", true)).volume_removed, true);
    receipt.state = "RUNNING";
    await assert.rejects(client.killPersistentWorkspace(id, "finished", true), HumanContractError);
  } finally { client.close(); }
});

test("parses persistent workspace list and formats resource summary", () => {
  const list = parsePersistentWorkspaceList({
    schema_version: "aifm.persistent-workspace.v1",
    items: [SAMPLE_WS],
  });
  assert.equal(list.length, 1);
  assert.equal(list[0]?.label, "Audit Sécurité Tâche X-Y");
  assert.equal(list[0]?.state, "RUNNING");
  assert.equal(formatWorkspaceResourcesSummary(list[0].resources), "2 vCPU · 2 GiB · 10 GiB");
  assert.equal(
    formatWorkspaceResourcesSummary({ ...SAMPLE_WS.resources, cpu_millicores: 256, memory_mib: 1152 }),
    "0.256 vCPU · 1152 MiB · 10 GiB",
  );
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
    volume_removed: false,
    ui_sessions_revoked: 3,
  });
  assert.equal(killed.state, "KILLED");
  assert.equal(killed.ui_sessions_revoked, 3);
  assert.throws(() => parsePersistentWorkspaceDeleteResponse({ schema_version: "wrong" }));
});
