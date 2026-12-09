import assert from "node:assert/strict";
import { test } from "node:test";
import {
  DEFAULT_PERSISTENT_HARDENING,
  parsePersistentSessionCheckpoint,
  parsePersistentSessionExecResult,
  parsePersistentSessionList,
  persistentSessionCreateBody,
  persistentSessionExecBody,
} from "../src/persistent-sessions-model.ts";

const SID = "11111111-1111-4111-8111-111111111111";
const CID = "22222222-2222-4222-8222-222222222222";

test("persistentSessionCreateBody impose les invariants de confinement non-négociables", () => {
  const valid = JSON.parse(persistentSessionCreateBody({ image_ref: "agentsandbox-unleash-worker:307c3350" }));
  assert.equal(valid.image_ref, "agentsandbox-unleash-worker:307c3350");
  assert.equal(valid.hardening.read_only_root_fs, true);
  assert.equal(valid.hardening.cap_drop_all, true);
  assert.equal(valid.egress.mode, "none");

  assert.throws(() => persistentSessionCreateBody({ image_ref: "-evil" }));
  assert.throws(() =>
    persistentSessionCreateBody({
      image_ref: "agentsandbox-worker:local",
      hardening: { ...DEFAULT_PERSISTENT_HARDENING, user_uid: 0 },
    }),
  );
  assert.throws(() =>
    persistentSessionCreateBody({
      image_ref: "agentsandbox-worker:local",
      hardening: { ...DEFAULT_PERSISTENT_HARDENING, read_only_root_fs: false },
    }),
  );
});

test("parsePersistentSessionList, exec et checkpoint valident strictement le schéma fermé", () => {
  const list = parsePersistentSessionList({
    version: 1,
    sessions: [
      {
        schema_version: "1",
        session_id: SID,
        tenant_id: "ai-guard-demo",
        owner_principal_id: "oidc:abc:def",
        mission_id: null,
        image_ref: "agentsandbox-unleash-worker:307c3350",
        container_name: "aig-ps-demo",
        workspace_volume: "aig-ps-vol",
        state: "running",
        hardening: DEFAULT_PERSISTENT_HARDENING,
        egress: { mode: "none" },
        created_at_ms: 1700000000000,
        last_activity_at_ms: 1700000001000,
        expires_at_ms: 1700003600000,
        idle_timeout_secs: 900,
        exec_count: 1,
        checkpoint_count: 0,
        termination_reason: null,
        terminated_at_ms: null,
      },
    ],
  });
  assert.equal(list.length, 1);
  assert.equal(list[0].state, "running");

  const execBody = JSON.parse(persistentSessionExecBody(["ls", "-la"]));
  assert.deepEqual(execBody.argv, ["ls", "-la"]);

  const execRes = parsePersistentSessionExecResult({
    session_id: SID,
    exec_seq: 1,
    exit_code: 0,
    stdout: "README.md\n",
    stderr: "",
    stdout_truncated: false,
    stderr_truncated: false,
    duration_ms: 12,
  });
  assert.equal(execRes.exit_code, 0);

  const cp = parsePersistentSessionCheckpoint({
    version: 1,
    checkpoint_id: CID,
    session_id: SID,
    tenant_id: "ai-guard-demo",
    created_at_ms: 1700000002000,
    sha256: "a".repeat(64),
    size_bytes: 1024,
  });
  assert.equal(cp.size_bytes, 1024);
});
