import assert from "node:assert/strict";
import test from "node:test";
import { createSseParser } from "../src/sse.ts";
import {
  persistentSessionUrls,
  tokenizeStructuredArgv,
  persistentSessionExecBody,
  parsePersistentSessionExecResult,
  parsePersistentSessionCheckpoint,
  parsePersistentSessionRevocationOutcome,
  DEFAULT_PERSISTENT_HARDENING,
} from "../src/persistent-sessions-model.ts";
import {
  persistentWorkspaceUrls,
  parsePersistentWorkspaceRecord,
} from "../src/persistent-workspaces-model.ts";
import {
  parseRfc3339Nanoseconds,
} from "../src/summary-model.ts";
import {
  SESSION_MESSAGE_CONTENT_BYTES,
  isNonNilCanonicalUuid,
  messageContentProblem,
  destinationExpired,
  messageDestination,
} from "../src/session-message-model.ts";
import { OPERATION_FACTS } from "../src/access-model.ts";
import { GUARD_TELEMETRY_WINDOWS, approvalUrls, isValidApprovalId } from "../src/guard-telemetry-model.ts";
import { HumanContractError } from "../src/human-model.ts";

const VALID_UUID = "0000000a-0000-4000-8000-00000000004f";
const VALID_UUID_2 = "0000000b-0000-4000-8000-00000000009e";
const NIL_UUID = "00000000-0000-0000-0000-000000000000";

test("M54 SSE parser: handles BOM, CRLF, multi-line data, comments, chunk splitting & id persistence", () => {
  const received = [];
  const parser = createSseParser((msg) => received.push(msg));

  // Feed BOM + comment + split CRLF + multi-line data across tiny chunks
  parser.feed("\uFEFF: heartbeat keepalive\r\n");
  parser.feed("event: audit.event\r");
  parser.feed("\nid: seq-42\nretry: 3000\n");
  parser.feed("data: {\"line\":1}\n");
  parser.feed("data: {\"line\":2}\n\n");

  // Second message inherits previous id when no new id field is sent, and rejects NUL id
  parser.feed("id: bad\0id\ndata: next-event\n\n");

  assert.equal(received.length, 2);
  assert.equal(received[0].event, "audit.event");
  assert.equal(received[0].id, "seq-42");
  assert.equal(received[0].retry, 3000);
  assert.equal(received[0].data, "{\"line\":1}\n{\"line\":2}");

  assert.equal(received[1].event, "message");
  assert.equal(received[1].id, "seq-42");
  assert.equal(received[1].retry, undefined);
  assert.equal(received[1].data, "next-event");
});

test("M54 SSE parser: enforces maxBytes ceiling fail-closed on oversized streams", () => {
  const parser = createSseParser(() => {}, 64);
  assert.throws(() => {
    parser.feed("data: " + "x".repeat(120) + "\n\n");
  }, /trop volumineux/i);
});

test("M54 PersistentSessions tokenizeStructuredArgv: parses quotes, escapes & UTF-8 and refuses unclosed quotes", () => {
  assert.deepEqual(tokenizeStructuredArgv("/bin/ls -la /workspace"), ["/bin/ls", "-la", "/workspace"]);
  assert.deepEqual(
    tokenizeStructuredArgv(`/bin/echo "Élodie Préférences" 'exact literal'`),
    ["/bin/echo", "Élodie Préférences", "exact literal"],
  );
  assert.deepEqual(tokenizeStructuredArgv(`   /bin/pwd   `), ["/bin/pwd"]);
  assert.deepEqual(tokenizeStructuredArgv(""), []);
  assert.deepEqual(tokenizeStructuredArgv("   \t  "), []);

  // Unclosed single or double quotes MUST return null (refused before send)
  assert.equal(tokenizeStructuredArgv(`/bin/echo "unterminated`), null);
  assert.equal(tokenizeStructuredArgv(`/bin/echo 'unterminated`), null);
});

test("M54 PersistentSessions URLs & exec body: rejects nil/invalid UUIDs, empty argv & out-of-range timeouts", () => {
  assert.equal(
    persistentSessionUrls.item(VALID_UUID),
    `/api/v1/human/persistent-sessions/${VALID_UUID}`,
  );
  assert.equal(
    persistentSessionUrls.action(VALID_UUID, "checkpoint"),
    `/api/v1/human/persistent-sessions/${VALID_UUID}/checkpoint`,
  );
  for (const badId of [NIL_UUID, "../admin", "not-a-uuid", `${VALID_UUID}/../evil`]) {
    assert.throws(() => persistentSessionUrls.item(badId), HumanContractError);
    assert.throws(() => persistentSessionUrls.action(badId, "revoke"), HumanContractError);
  }

  const okBody = JSON.parse(persistentSessionExecBody(["/bin/pwd"], "/workspace", 30));
  assert.deepEqual(okBody, { argv: ["/bin/pwd"], workdir: "/workspace", timeout_secs: 30 });

  assert.throws(() => persistentSessionExecBody([], "/workspace", 30), HumanContractError);
  assert.throws(() => persistentSessionExecBody(["   "], "/workspace", 30), HumanContractError);
  assert.throws(() => persistentSessionExecBody(["/bin/pwd"], "/workspace", 0), HumanContractError);
  assert.throws(() => persistentSessionExecBody(["/bin/pwd"], "/workspace", 601), HumanContractError);
  assert.throws(
    () => persistentSessionExecBody(Array.from({ length: 65 }, () => "x"), "/workspace", 30),
    HumanContractError,
  );
});

test("M54 PersistentSessions wire parsers: strict closed-world decoding for exec, checkpoint & revocation", () => {
  const execOk = parsePersistentSessionExecResult({
    session_id: VALID_UUID,
    exec_seq: 1,
    exit_code: 0,
    stdout: "hello\n",
    stderr: "",
    stdout_truncated: false,
    stderr_truncated: false,
    duration_ms: 42,
  });
  assert.equal(execOk.exit_code, 0);
  assert.throws(
    () => parsePersistentSessionExecResult({ ...execOk, rogue: true }),
    HumanContractError,
  );
  assert.throws(
    () => parsePersistentSessionExecResult({ ...execOk, session_id: NIL_UUID }),
    HumanContractError,
  );

  const ckpt = parsePersistentSessionCheckpoint({
    version: 1,
    checkpoint_id: VALID_UUID_2,
    session_id: VALID_UUID,
    tenant_id: "entreprise-a",
    created_at_ms: 1_765_660_000_000,
    sha256: `sha256:${"a".repeat(64)}`,
    size_bytes: 512,
  });
  assert.equal(ckpt.size_bytes, 512);
  assert.throws(
    () => parsePersistentSessionCheckpoint({ ...ckpt, version: 2 }),
    HumanContractError,
  );

  const validRecord = {
    schema_version: "ai-guard.persistent-session.v1",
    session_id: VALID_UUID,
    tenant_id: "entreprise-a",
    owner_principal_id: "alice@asterive",
    mission_id: null,
    image_ref: "docker.io/library/alpine:3.21",
    container_name: "ag-ps-m54",
    workspace_volume: "aig-ps-vol-m54",
    state: "revoked",
    hardening: { ...DEFAULT_PERSISTENT_HARDENING },
    egress: { mode: "none" },
    created_at_ms: 1_765_660_000_000,
    last_activity_at_ms: 1_765_660_001_000,
    expires_at_ms: 1_765_663_600_000,
    idle_timeout_secs: 600,
    exec_count: 1,
    checkpoint_count: 1,
    termination_reason: "emergency stop",
    terminated_at_ms: 1_765_660_002_000,
  };
  const revDurable = parsePersistentSessionRevocationOutcome({ record: validRecord, audit: "durable" });
  assert.equal(revDurable.audit, "durable");
  const revUnavail = parsePersistentSessionRevocationOutcome({ record: validRecord, audit: "unavailable" });
  assert.equal(revUnavail.audit, "unavailable");
  assert.throws(
    () => parsePersistentSessionRevocationOutcome({ record: validRecord, audit: "ok" }),
    HumanContractError,
  );
});

test("M54 PersistentWorkspaces model: validates all 6 states, runtimes, URLs & refuses unknown states", () => {
  assert.equal(
    persistentWorkspaceUrls.action(VALID_UUID, "pause"),
    `/api/v1/human/persistent-workspaces/${VALID_UUID}/pause`,
  );
  assert.throws(() => persistentWorkspaceUrls.action("bad-id", "kill"), HumanContractError);

  const baseWs = {
    schema_version: "aifm.persistent-workspace.v1",
    workspace_id: VALID_UUID,
    installation_id: VALID_UUID_2,
    tenant_id: VALID_UUID,
    owner_principal_id: "user:alice",
    owner_display_name: "Alice Astérive",
    label: "Workspace Unleash Principal",
    state: "RUNNING",
    generation: 2,
    runtime_kind: "docker",
    image_digest: `sha256:${"b".repeat(64)}`,
    image_ref: "ghcr.io/ovpt/unleash@sha256:" + "b".repeat(64),
    volume_name: "aig-pw-vol-1",
    workload_name: "aig-pw-1",
    ui_base_path: `/ui-proxy/workspaces/${VALID_UUID}`,
    resources: { cpu_millicores: 1000, memory_mib: 1024, storage_gib: 5, pids_limit: 128 },
    idle_sleep_secs: 1800,
    ttl_secs: 86400,
    storage_bytes_used: 4096,
    created_at: 1_765_660_000,
    updated_at: 1_765_660_100,
    last_active_at: 1_765_660_100,
    expires_at: 1_765_746_400,
  };

  for (const state of ["PROVISIONING", "RUNNING", "PAUSED", "STOPPED", "KILLED", "ERROR"]) {
    for (const runtime_kind of ["docker", "kubernetes"]) {
      const parsed = parsePersistentWorkspaceRecord({ ...baseWs, state, runtime_kind });
      assert.equal(parsed.state, state);
      assert.equal(parsed.runtime_kind, runtime_kind);
    }
  }
  assert.throws(() => parsePersistentWorkspaceRecord({ ...baseWs, state: "UNKNOWN" }), HumanContractError);
  assert.throws(() => parsePersistentWorkspaceRecord({ ...baseWs, runtime_kind: "runc" }), HumanContractError);
  assert.throws(
    () => parsePersistentWorkspaceRecord({ ...baseWs, schema_version: "aifm.persistent-workspace.v2" }),
    HumanContractError,
  );
});

test("M54 SummaryModel parseRfc3339Nanoseconds: exact leap-year calendar & nanosecond precision", () => {
  const ns1 = parseRfc3339Nanoseconds("2026-12-13T22:00:00Z");
  const ns2 = parseRfc3339Nanoseconds("2026-12-13T22:00:00.000000001Z");
  assert.ok(ns1 !== null && ns2 !== null);
  assert.equal(ns2 - ns1, 1n);

  // Leap day 2024-02-29 valid; non-leap 2026-02-29 invalid
  assert.notEqual(parseRfc3339Nanoseconds("2024-02-29T12:00:00Z"), null);
  assert.equal(parseRfc3339Nanoseconds("2026-02-29T12:00:00Z"), null);
  assert.equal(parseRfc3339Nanoseconds("2026-13-01T00:00:00Z"), null);
  assert.equal(parseRfc3339Nanoseconds("2026-12-13T25:00:00Z"), null);
  assert.equal(parseRfc3339Nanoseconds("not-a-timestamp"), null);
});

test("M54 SessionMessageModel: enforces UTF-8 byte ceiling (8192), control chars, canonical UUID & expiry", () => {
  assert.equal(messageContentProblem(""), "empty");
  assert.equal(messageContentProblem("Analyser les logs\n\tet produire le bilan."), null);

  // Exact 8192 ASCII bytes accepted; 8193 bytes rejected; multibyte UTF-8 counted by UTF-8 bytes!
  assert.equal(messageContentProblem("a".repeat(SESSION_MESSAGE_CONTENT_BYTES)), null);
  assert.equal(messageContentProblem("a".repeat(SESSION_MESSAGE_CONTENT_BYTES + 1)), "too_long");
  assert.equal(messageContentProblem("é".repeat(4097)), "too_long"); // 8194 UTF-8 bytes > 8192

  // C0 & C1 control characters (except \n and \t) MUST be refused
  assert.equal(messageContentProblem("hello\x00world"), "control");
  assert.equal(messageContentProblem("hello\x1b[31mred"), "control");
  assert.equal(messageContentProblem("hello\x7fdel"), "control");
  assert.equal(messageContentProblem("hello\u0085nel"), "control");

  // Non-nil lowercase canonical UUID check
  assert.equal(isNonNilCanonicalUuid(VALID_UUID), true);
  assert.equal(isNonNilCanonicalUuid(NIL_UUID), false);
  assert.equal(isNonNilCanonicalUuid(VALID_UUID.toUpperCase()), false);

  // Destination expiry check
  const dest = {
    sessionId: VALID_UUID,
    inputEpoch: 1,
    tenantId: "entreprise-a",
    sourceId: "src-1",
    provider: "codex",
    protocol: "v2",
    expiresAt: "2026-12-13T23:00:00Z",
  };
  assert.equal(destinationExpired(dest, Date.parse("2026-12-13T22:59:59Z")), false);
  assert.equal(destinationExpired(dest, Date.parse("2026-12-13T23:00:00Z")), true);
});

test("M54 DEFAULT_PERSISTENT_HARDENING: immutable non-root least-privilege defaults", () => {
  assert.ok(Object.isFrozen(DEFAULT_PERSISTENT_HARDENING));
  assert.notEqual(DEFAULT_PERSISTENT_HARDENING.user_uid, 0);
  assert.notEqual(DEFAULT_PERSISTENT_HARDENING.user_gid, 0);
  assert.equal(DEFAULT_PERSISTENT_HARDENING.read_only_root_fs, true);
  assert.equal(DEFAULT_PERSISTENT_HARDENING.cap_drop_all, true);
  assert.equal(DEFAULT_PERSISTENT_HARDENING.no_new_privileges, true);
  assert.ok(DEFAULT_PERSISTENT_HARDENING.pids_limit > 0 && DEFAULT_PERSISTENT_HARDENING.pids_limit <= 512);
});

test("M54 AccessModel OPERATION_FACTS: every admin read is isolated from resourceAcl and labels are non-empty", () => {
  const keys = Object.keys(OPERATION_FACTS);
  assert.ok(keys.length >= 14);
  for (const key of keys) {
    const fact = OPERATION_FACTS[key];
    assert.ok(fact.label.trim().length > 0, `Operation ${key} must have a non-empty label`);
    assert.ok(fact.description.trim().length > 0, `Operation ${key} must have a non-empty description`);
    if (fact.class === "admin_read") {
      assert.equal(fact.resourceAcl, false, `Admin read ${key} must not claim per-resource ACL`);
    }
  }
});

test("M54 GuardTelemetryModel: exact 4 windows and URL-safe colon-scoped approvalUrls.decide encoding", () => {
  assert.deepEqual([...GUARD_TELEMETRY_WINDOWS], ["1h", "6h", "24h", "7d"]);
  assert.equal(isValidApprovalId("unleash:eval:m54-test-01"), true);
  assert.equal(isValidApprovalId("../admin"), false);
  assert.equal(isValidApprovalId(""), false);
  const encoded = approvalUrls.decide("unleash:eval:m54-test-01");
  assert.equal(encoded, "/api/v1/human/approvals/unleash%3Aeval%3Am54-test-01/decide");
  assert.throws(() => approvalUrls.decide("../admin"), HumanContractError);
  assert.throws(() => approvalUrls.decide(""), HumanContractError);
});

test("M54 SessionMessageModel messageDestination: refuses non-active, nil-UUID, and expired channels", () => {
  const baseFacts = {
    version: 1,
    session_id: VALID_UUID,
    tenant_id: "entreprise-a",
    source_id: "src-1",
    status: "active",
    input_epoch: 3,
    provider: "codex",
    protocol: "v2",
    expires_at: "2026-12-14T00:00:00Z",
  };
  const active = messageDestination(baseFacts, Date.parse("2026-12-13T23:00:00Z"));
  assert.ok(active !== null);
  assert.equal(active.inputEpoch, 3);

  assert.equal(messageDestination({ ...baseFacts, status: "stopped" }, Date.parse("2026-12-13T23:00:00Z")), null);
  assert.equal(messageDestination({ ...baseFacts, session_id: NIL_UUID }, Date.parse("2026-12-13T23:00:00Z")), null);
  assert.equal(messageDestination(baseFacts, Date.parse("2026-12-14T00:00:00Z")), null);
});
