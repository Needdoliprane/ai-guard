import assert from "node:assert/strict";
import { test } from "node:test";
import {
  DEFAULT_PERSISTENT_HARDENING,
  parsePersistentSessionCheckpoint,
  parsePersistentSessionExecResult,
  parsePersistentSessionList,
  parsePersistentSessionRevocationOutcome,
  persistentSessionCreateBody,
  persistentSessionExecBody,
  tokenizeStructuredArgv,
} from "../src/persistent-sessions-model.ts";
import { HumanApiClient } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import { identity } from "./human-fixtures.mjs";

const SID = "11111111-1111-4111-8111-111111111111";
const CID = "22222222-2222-4222-8222-222222222222";

function sampleRecord(state = "running") {
  return {
    schema_version: "1",
    session_id: SID,
    tenant_id: "ai-guard-demo",
    owner_principal_id: "oidc:abc:def",
    mission_id: null,
    image_ref: "agentsandbox-unleash-worker:307c3350",
    container_name: "aig-ps-demo",
    workspace_volume: "aig-ps-vol",
    state,
    hardening: DEFAULT_PERSISTENT_HARDENING,
    egress: { mode: "none" },
    created_at_ms: 1700000000000,
    last_activity_at_ms: 1700000001000,
    expires_at_ms: 1700003600000,
    idle_timeout_secs: 900,
    exec_count: 1,
    checkpoint_count: 0,
    termination_reason: state === "revoked" ? "emergency_stop" : null,
    terminated_at_ms: state === "revoked" ? 1700000003000 : null,
  };
}

test("a persistent action never acknowledges another session", async (t) => {
  let receipt;
  const client = new HumanApiClient("fixture", {
    onAuthentication() {}, onContextInvalidated() {},
  }, async (path) => Response.json(path.endsWith("/identity") ? identity() : receipt));
  try {
    await client.identity();
    client.selectContext("context-a");
    const wrong = (state) => ({ ...sampleRecord(state), session_id: CID });
    for (const [action, result, args] of [
      ["exec", { session_id: CID, exec_seq: 1, exit_code: 0, stdout: "", stderr: "",
        stdout_truncated: false, stderr_truncated: false, duration_ms: 12 }, [["pwd"]]],
      ["checkpoint", { version: 1, checkpoint_id: SID, session_id: CID, tenant_id: "ai-guard-demo",
        created_at_ms: 1700000002000, sha256: "a".repeat(64), size_bytes: 10 }, []],
      ["attach", wrong("running"), []],
      ["detach", wrong("detached"), []],
      ["stop", wrong("stopped"), []],
      ["revoke", { record: wrong("revoked"), audit: "unavailable" }, ["stop"]],
    ]) {
      await t.test(action, async () => {
        receipt = result;
        const request = () => client[action + "PersistentSession"](SID, ...args);
        await assert.rejects(request(), HumanContractError);
        (receipt.record ?? receipt).session_id = SID;
        await request();
      });
    }
  } finally { client.close(); }
});

test("structured argv preserves quoted empty fields and adjacent text", () => {
  const args = tokenizeStructuredArgv(`  sample  "" 'two words' code="é" ''  `);
  assert.deepEqual(args, ["sample", "", "two words", "code=é", ""]);
  assert.deepEqual(JSON.parse(persistentSessionExecBody(args)).argv, args);
});

test("structured argv reports unmatched quotes instead of submitting partial text", () => {
  for (const quote of ["'", '"']) {
    assert.equal(tokenizeStructuredArgv("sample " + quote + "unfinished"), null);
  }
});

test("structured argv requires a nonempty program without shifting later fields", () => {
  assert.throws(() => persistentSessionExecBody(tokenizeStructuredArgv('"" other')));
  assert.throws(() => persistentSessionExecBody(["   ", "other"]));
});

test("persistent exec accepts both bounded streams after JSON escaping and rejects oversized replies", async () => {
  const result = {
    session_id: SID, exec_seq: 2, exit_code: 7, duration_ms: 34,
    stdout: "a".repeat(256 * 1024), stderr: "b".repeat(256 * 1024),
    stdout_truncated: true, stderr_truncated: false,
  };
  const client = new HumanApiClient(
    "fixture", { onAuthentication() {}, onContextInvalidated() {} },
    async (path) => {
      if (String(path).endsWith("/identity")) return Response.json(identity());
      assert.ok(String(path).endsWith(`/persistent-sessions/${SID}/exec`));
      return Response.json(result);
    },
  );
  try {
    await client.identity();
    client.selectContext("context-a");
    const exec = () => client.execPersistentSession(SID, ["fixture"]);
    assert.deepEqual(await exec(), result);
    result.stdout = result.stderr = "\u0001".repeat(256 * 1024);
    assert.deepEqual(await exec(), result);
    result.stdout = "x".repeat(4 * 1024 * 1024);
    await assert.rejects(exec(), /trop volumineuse/);
  } finally {
    client.close();
  }
});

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

test("parsePersistentSessionRevocationOutcome distingue audit durable vs unavailable et ferme le schéma", () => {
  const durable = parsePersistentSessionRevocationOutcome({ record: sampleRecord("revoked"), audit: "durable" });
  assert.equal(durable.audit, "durable");
  assert.equal(durable.record.state, "revoked");

  const unavailable = parsePersistentSessionRevocationOutcome({
    record: sampleRecord("revoked"),
    audit: "unavailable",
  });
  assert.equal(unavailable.audit, "unavailable");

  assert.throws(() => parsePersistentSessionRevocationOutcome({ record: sampleRecord("revoked"), audit: "unknown" }));
  assert.throws(() =>
    parsePersistentSessionRevocationOutcome({ record: sampleRecord("revoked"), audit: "durable", extra: 1 }),
  );
});

test("HumanApiClient envoie un corps vide (sans Content-Type JSON) sur checkpoint/detach/attach et remonte audit: unavailable sur revoke", async () => {
  const calls = [];
  const client = new HumanApiClient(
    "test-bearer-token",
    {
      onAuthentication: () => {},
      onContextInvalidated: () => {},
    },
    async (path, options = {}) => {
      calls.push({ path: String(path), options });
      if (String(path).endsWith("/api/v1/human/identity")) {
        return Response.json(identity());
      }
      if (String(path).endsWith("/checkpoint")) {
        return Response.json({
          version: 1,
          checkpoint_id: CID,
          session_id: SID,
          tenant_id: "ai-guard-demo",
          created_at_ms: 1700000002000,
          sha256: "b".repeat(64),
          size_bytes: 2048,
        });
      }
      if (String(path).endsWith("/detach")) {
        return Response.json(sampleRecord("detached"));
      }
      if (String(path).endsWith("/attach")) {
        return Response.json(sampleRecord("running"));
      }
      if (String(path).endsWith("/revoke")) {
        return Response.json(
          { record: sampleRecord("revoked"), audit: "unavailable" },
          { headers: { "x-aiguard-audit": "unavailable" } },
        );
      }
      return new Response("not found", { status: 404 });
    },
  );

  try {
    await client.identity();
    client.selectContext("context-a");

    const cp = await client.checkpointPersistentSession(SID);
    assert.equal(cp.checkpoint_id, CID);
    const detached = await client.detachPersistentSession(SID);
    assert.equal(detached.state, "detached");
    const attached = await client.attachPersistentSession(SID);
    assert.equal(attached.state, "running");

    // DEFECT-F1: checkpoint / detach / attach must send POST with empty body (no `{}` and no JSON Content-Type)
    for (const call of calls.slice(1, 4)) {
      assert.equal(call.options.method, "POST", `${call.path} doit utiliser POST`);
      assert.equal(call.options.body, undefined, `${call.path} doit envoyer un corps vide`);
      assert.equal(
        call.options.headers?.["Content-Type"],
        undefined,
        `${call.path} ne doit pas envoyer Content-Type: application/json sur un corps vide`,
      );
    }

    // DEFECT-F6: revoke must surface audit: "unavailable" honestly (never masked as durable audit)
    const rev = await client.revokePersistentSession(SID, "emergency");
    assert.equal(rev.record.state, "revoked");
    assert.equal(rev.audit, "unavailable");
    const revCall = calls[4];
    assert.equal(revCall.options.method, "POST");
    assert.equal(revCall.options.headers?.["Content-Type"], "application/json");
    assert.deepEqual(JSON.parse(String(revCall.options.body)), {
      reason: "emergency",
      remove_workspace_volume: true,
    });
  } finally {
    client.close();
  }
});
