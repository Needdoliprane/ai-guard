import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { compileFunction } from "node:vm";
import ts from "typescript";
import { HumanApiClient, HumanApiError } from "../src/human-api.ts";
import { catalogue, context, identity, principal, resource, secondUuid, uuid } from "./human-fixtures.mjs";

// Shallow render the real TSX handlers in memory. Child components are opaque.
const source = new URL("../src/views/SessionsView.tsx", import.meta.url);
const require = createRequire(source);
const { outputText } = ts.transpileModule(readFileSync(source, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
});
const load = compileFunction(outputText, ["exports", "require"]);
const active = (session_id) => ({ session_id, input_epoch: 1, status: "active", messages: [] });
const running = session_id => ({
  session_id, state: "running", hardening: { cpus_millicores: 256, memory_mb: 512 },
  image_ref: "test", exec_count: 0, checkpoint_count: 0,
});

async function dashboard(overrides, locale = "fr") {
  const slots = [], effects = [];
  let cursor, tree;
  function useState(initial) {
    const i = cursor++;
    if (!(i in slots)) slots[i] = typeof initial === "function" ? initial() : initial;
    return [slots[i], value => { slots[i] = typeof value === "function" ? value(slots[i]) : value; }];
  }
  function useMemo(make, deps) {
    const i = cursor++, prev = slots[i];
    if (!prev || deps.some((d, j) => d !== prev.deps[j])) slots[i] = { deps, value: make(prev?.value) };
    return slots[i].value;
  }
  const hooks = {
    useState, useMemo, useRef: current => useMemo(() => ({ current }), []),
    useCallback: (fn, deps) => useMemo(() => fn, deps),
    useEffect: (fn, deps) => useMemo(prev => {
      const effect = {};
      effects.push(() => { prev?.cleanup?.(); effect.cleanup = fn(); });
      return effect;
    }, deps),
  };
  const view = {}, i18n = { locale, t: key => key };
  load(view, name => {
    if (name === "react") return hooks;
    if (name.endsWith(".tsx")) return { useI18n: () => i18n, useToast: () => ({ success() {}, error() {} }) };
    return require(name);
  });
  const api = {
    resources: async () => ({ items: [resource(uuid), resource(secondUuid)] }),
    listPersistentWorkspaces: async () => [], sessionConversation: async id => active(id), ...overrides,
  };
  const allowed = ["granted", "own_and_shared", "available"];
  const operations = catalogue({ session_message_send: allowed, session_launch_prepare: allowed, session_launch: allowed });
  api.sessionTargets ??= async () => ({ items: [{ launch_target_id: uuid, revision: "5", display_name: "Test" }] });
  function render() {
    cursor = 0;
    const capabilities = { features: { persistent_sessions_enabled: Boolean(api.persistentSessions) } };
    const baseCtx = context();
    const effectiveCtx = overrides?.__context
      ? { ...baseCtx, operations, ...overrides.__context }
      : { ...baseCtx, capabilities: [...baseCtx.capabilities, "stop_session"], operations };
    tree = view.SessionsView({ api, context: effectiveCtx, capabilities, principal, refreshSignal: 0 });
    for (const effect of effects.splice(0)) effect();
  }
  function find(id, node) {
    if (!node) return;
    if (node.type === "button" && node.props.children === id) return node.props;
    if (node.key === id || node.props?.["data-testid"] === id || node.props?.dataTestId === id) return node.props;
    for (const child of [node.props?.children].flat(2)) {
      const match = find(id, child);
      if (match) return match;
    }
  }
  async function settle() { await setImmediate(); render(); }
  render(); await settle(); await settle();
  return { get: id => find(id, tree), render, settle };
}

test("switching sessions hides the previous channel and keeps its draft separate", async () => {
  const next = Promise.withResolvers();
  const ui = await dashboard({ sessionConversation: async id => id === uuid ? active(id) : next.promise });
  ui.get("session-instruction-input").onChange({ target: { value: "Only for A" } });
  ui.get(secondUuid).onClick();
  ui.render();
  assert.equal(ui.get("session-instruction-input")?.value, undefined);
  next.resolve(active(secondUuid));
  await ui.settle();
  assert.equal(ui.get("session-instruction-input").value, "");
});

test("a late conversation cannot replace the selected channel or erase a newer edit", async () => {
  const first = Promise.withResolvers(), sent = Promise.withResolvers();
  const destinations = [];
  const ui = await dashboard({
    sessionConversation: async id => id === uuid ? first.promise : active(id),
    sessionMessageSend: request => { destinations.push(request.session_id); return sent.promise; },
  });
  ui.get(secondUuid).onClick();
  ui.render(); await ui.settle();
  first.resolve({ ...active(uuid), status: "closed" });
  await ui.settle();
  const type = value => { ui.get("session-instruction-input").onChange({ target: { value } }); ui.render(); };
  type("Send this");
  ui.get("session-send-instruction-btn").onClick();
  assert.deepEqual(destinations, [secondUuid]);
  type("Keep this");
  sent.resolve({ session_id: secondUuid });
  await ui.settle(); await ui.settle();
  assert.equal(ui.get("session-instruction-input").value, "Keep this");
});

test("retrying a lost instruction reply reuses the request until acknowledged", async () => {
  const calls = [];
  const ui = await dashboard({ sessionMessageSend: async request => {
    calls.push(request);
    if (calls.length === 1) throw new Error("response lost");
    return { session_id: uuid };
  } });
  const type = () => {
    ui.get("session-instruction-input").onChange({ target: { value: "Count files" } });
    ui.render();
  };
  type();
  ui.get("session-send-instruction-btn").onClick();
  await ui.settle();
  ui.get("session-send-instruction-btn").onClick();
  await ui.settle(); await ui.settle();
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1], calls[0]);
  type();
  ui.get("session-send-instruction-btn").onClick();
  await ui.settle();
  assert.notEqual(calls[2].operation_id, calls[0].operation_id);
});

test("returning to a new input epoch never redirects an existing draft", async () => {
  let epoch = 1;
  const ui = await dashboard({ sessionConversation: async id => ({ ...active(id), input_epoch: epoch }) });
  ui.get("session-instruction-input").onChange({ target: { value: "Only epoch 1" } });
  ui.get(secondUuid).onClick();
  ui.render(); await ui.settle();
  epoch++;
  ui.get(uuid).onClick();
  ui.render(); await ui.settle();
  assert.equal(ui.get("session-instruction-input").value, "");
  assert.equal(ui.get("session-send-instruction-btn").disabled, true);
});

test("a successful send in B does not forget the uncertain operation in A", async () => {
  const calls = [];
  const ui = await dashboard({ sessionMessageSend: async request => {
    calls.push(request);
    if (calls.length === 1) throw new Error("response lost");
    return { session_id: request.session_id };
  } });
  for (const id of [uuid, secondUuid, uuid]) {
    ui.get(id).onClick();
    ui.render(); await ui.settle();
    ui.get("session-instruction-input").onChange({ target: { value: "Count files" } });
    ui.render();
    ui.get("session-send-instruction-btn").onClick();
    await ui.settle(); await ui.settle();
  }
  assert.deepEqual(calls.map(c => c.session_id), [uuid, secondUuid, uuid]);
  assert.notEqual(calls[0].operation_id, calls[1].operation_id);
  assert.equal(calls[0].operation_id, calls[2].operation_id);
});

test("a receipt for another input epoch preserves the draft and the original POST across sessions", async () => {
  const posts = [], replay = Promise.withResolvers();
  const operations = catalogue({ session_message_send: ["granted", "own_and_shared", "available"] });
  const client = new HumanApiClient("synthetic-browser-test", { onAuthentication() {}, onContextInvalidated() {} }, async (path, options) => {
    if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [{ ...context(), operations }] });
    const request = JSON.parse(options.body);
    posts.push(request);
    if (posts.length === 3) await replay.promise;
    const hash = "a".repeat(64);
    return Response.json({
      version: 1, operation_id: request.operation_id, session_id: request.session_id, message_id: "msg-1",
      input_epoch: posts.length === 1 ? 0 : request.expected_input_epoch, replayed: posts.length === 3,
      input_hash: hash, content_hash: hash, binding_fingerprint: hash, status: "queued", ack: null,
      audit_seq: 21, audit_hash: hash,
    });
  });
  try {
    await client.identity();
    client.selectContext("context-a");
    const ui = await dashboard({ sessionMessageSend: request => client.sessionMessageSend(request) });
    const edit = value => { ui.get("session-instruction-input").onChange({ target: { value } }); ui.render(); };
    const steps = [[uuid, "Count files"], [secondUuid, "Read notes"], [uuid, "Count files"]];
    for (const [index, [id, text]] of steps.entries()) {
      ui.get(id).onClick();
      ui.render(); await ui.settle();
      assert.equal(posts.length, index);
      edit(text);
      ui.get("session-send-instruction-btn").onClick();
      await ui.settle(); await ui.settle();
      assert.equal(posts.length, index + 1);
      assert.equal(ui.get("session-instruction-input").value, index === 1 ? "" : text);
    }
    assert.deepEqual(posts.map(p => p.session_id), [uuid, secondUuid, uuid]);
    assert.equal(posts[0].expected_input_epoch, 1);
    assert.notEqual(posts[0].operation_id, posts[1].operation_id);
    assert.deepEqual(posts[2], posts[0]);
    edit("Keep the next draft");
    replay.resolve();
    await ui.settle(); await ui.settle();
    assert.equal(ui.get("session-instruction-input").value, "Keep the next draft");
    assert.equal(posts.length, 3);
  } finally { replay.resolve(); client.close(); }
});

test("lost preparation and launch replies retry the original operations including the deadline", async () => {
  const preparations = [], launches = [];
  const ui = await dashboard({
    sessionPrepare: async request => {
      preparations.push(request);
      if (preparations.length === 1) throw new Error("response lost");
      return { ...request, target_revision: "5", input_hash: "a".repeat(64), preparation_id: secondUuid };
    },
    sessionLaunch: async request => {
      launches.push(request);
      if (launches.length === 1) throw new Error("response lost");
      return { ...request, session_id: uuid };
    },
  });
  ui.get("session-target-combobox").onChange(uuid);
  ui.render();
  for (const step of ["prepare", "prepare", "launch", "launch"]) {
    const button = ui.get(`session-${step}-btn`);
    assert.equal(button.disabled, false);
    button.onClick();
    await ui.settle();
  }
  assert.equal(preparations.length, 2);
  assert.equal(launches.length, 2);
  assert.deepEqual(preparations[1], preparations[0]);
  assert.deepEqual(launches[1], launches[0]);
  assert.equal(launches[0].preparation_operation_id, preparations[0].operation_id);
});

test("workspace controls refresh after lost replies and stay disabled until a successful read", async () => {
  const ws = {
    workspace_id: uuid, label: "Example", generation: 1, state: "RUNNING",
    resources: { cpu_millicores: 256, memory_mib: 1024, storage_gib: 10, pids_limit: 128 },
  };
  const calls = [];
  let reads = 0;
  const ui = await dashboard({
    listPersistentWorkspaces: async () => {
      if (++reads === 2) throw new HumanApiError(503, "unavailable", "Unavailable");
      return [{ ...ws }];
    },
    pausePersistentWorkspace: async id => {
      calls.push(["pause", id]);
      ws.state = "PAUSED";
      throw new Error("reply lost");
    },
    killPersistentWorkspace: async (id, _, removeVolume) => {
      calls.push(["kill", id, removeVolume]);
      ws.state = "KILLED";
      throw new Error("reply lost");
    },
  });
  const pause = `pw-pause-${uuid}`, kill = `pw-kill-${uuid}`;
  ui.get(pause).onClick();
  await ui.settle();
  assert.equal(reads, 2);
  assert.equal(ui.get(pause).disabled, true);
  assert.equal(ui.get(kill).disabled, true);
  const alert = ui.get("pw-load-error");
  assert.equal(alert.role, "alert");
  alert.children.find(child => child.props.onClick).props.onClick();
  await ui.settle();
  assert.equal(ui.get("pw-load-error"), undefined);
  assert.equal(ui.get(pause), undefined);
  assert.equal(ui.get(kill).disabled, false);
  ui.get(kill).onClick();
  ui.render();
  assert.equal(ui.get("pw-kill-dialog").open, true);
  ui.get("pw-kill-dialog").onConfirm();
  await ui.settle();
  assert.equal(ui.get("pw-kill-dialog").open, false);
  assert.equal(ui.get("pw-load-error"), undefined);
  assert.ok(ui.get(`pw-row-${uuid}`));
  assert.equal(ui.get(pause), undefined);
  assert.equal(ui.get(kill), undefined);
  assert.equal(reads, 4);
  assert.deepEqual(calls, [["pause", uuid], ["kill", uuid, false]]);
});

test("persistent drafts survive editing another session during a pending command", async () => {
  const pending = Promise.withResolvers(), sent = [];
  const ui = await dashboard({
    persistentSessions: async () => [running(uuid), running(secondUuid)],
    execPersistentSession: (id, argv) => { sent.push([id, argv]); return pending.promise; },
  });
  const edit = value => { ui.get("ps-exec-input").onChange({ target: { value } }); ui.render(); };
  const select = n => { ui.get(`Session isolée #${n}`).onClick(); ui.render(); };
  edit("first");
  ui.get("ps-exec-submit").onClick();
  ui.render();
  edit("next for A");
  select(2);
  assert.equal(ui.get("ps-exec-input").value, "");
  edit("next for B");
  select(1);
  assert.equal(ui.get("ps-exec-input").value, "next for A");
  select(2);
  pending.resolve({ session_id: uuid, exit_code: 0, exec_seq: 1, duration_ms: 10 });
  await ui.settle();
  assert.equal(ui.get("ps-exec-input").value, "next for B");
  select(1);
  assert.equal(ui.get("ps-exec-input").value, "next for A");
  assert.deepEqual(sent, [[uuid, ["first"]]]);
});

test("persistent drafts clear only the submitted edit, even when retyped identically", async () => {
  const pending = Promise.withResolvers(), sent = [];
  const result = { session_id: uuid, exit_code: 0, exec_seq: 1, duration_ms: 10 };
  const ui = await dashboard({
    persistentSessions: async () => [running(uuid)],
    execPersistentSession: async (id, argv) => {
      sent.push([id, argv]);
      return sent.length === 1 ? pending.promise : { ...result, exec_seq: 2 };
    },
  });
  const edit = value => { ui.get("ps-exec-input").onChange({ target: { value } }); ui.render(); };
  edit("first");
  ui.get("ps-exec-submit").onClick();
  edit("");
  edit("first");
  pending.resolve(result);
  await ui.settle();
  assert.equal(ui.get("ps-exec-input").value, "first");
  ui.get("ps-exec-submit").onClick();
  await ui.settle();
  assert.equal(ui.get("ps-exec-input").value, "");
  assert.deepEqual(sent, [[uuid, ["first"]], [uuid, ["first"]]]);
});

for (const action of ["stop", "exec", "revoke"]) {
  test(`persistent actions refresh after a lost ${action} reply without replaying the request`, async () => {
    const session = running(uuid);
    const calls = [];
    let reads = 0;
    const ui = await dashboard({
      persistentSessions: async () => {
        reads++;
        if (action === "exec" && reads === 2) throw new HumanApiError(503, "unavailable", "Unavailable");
        return [{ ...session }];
      },
      [`${action}PersistentSession`]: async (id, ...args) => {
        calls.push([id, ...args]);
        session.state = { stop: "stopped", exec: "expired", revoke: "revoked" }[action];
        throw new Error("reply lost");
      },
    });
    assert.ok(ui.get("ps-exec-input"));
    if (action === "exec") {
      ui.get("ps-exec-input").onChange({ target: { value: "first" } });
      ui.render();
      ui.get("ps-exec-submit").onClick();
    } else if (action === "revoke") {
      ui.get("ps-emergency-stop-btn").onClick();
      ui.render();
      ui.get("ps-revoke-dialog").onConfirm();
    } else {
      ui.get("ps-stop-btn").onClick();
    }
    await ui.settle();
    assert.equal(reads, 2);
    if (action === "exec") {
      assert.equal(ui.get("ps-exec-input"), undefined);
      const alert = ui.get("ps-load-error");
      assert.equal(alert.role, "alert");
      alert.children.find(child => child.props.onClick).props.onClick();
      await ui.settle();
      assert.equal(reads, 3);
    }
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], uuid);
    if (action === "stop") assert.equal(calls[0][1], false);
    assert.ok(ui.get("persistent-session-card"));
    assert.equal(ui.get("ps-revoke-dialog").open, false);
    assert.equal(ui.get("ps-stop-btn"), undefined);
    assert.equal(ui.get("ps-exec-input"), undefined);
  });
}

test("persistent actions keep a newer reason if the session is still running", async () => {
  const pending = Promise.withResolvers();
  const ui = await dashboard({
    persistentSessions: async () => [running(uuid)],
    revokePersistentSession: () => pending.promise,
  });
  ui.get("ps-emergency-stop-btn").onClick();
  ui.render();
  ui.get("ps-revoke-dialog").onConfirm();
  ui.render();
  ui.get("ps-revoke-reason-input").onChange({ target: { value: "updated reason" } });
  pending.reject(new Error("reply lost"));
  await ui.settle();
  assert.equal(ui.get("ps-revoke-dialog").open, true);
  assert.equal(ui.get("ps-revoke-reason-input").value, "updated reason");
});

test("persistent actions skip refresh when the client cancels an in-flight request", async () => {
  let reads = 0, posts = 0;
  const client = new HumanApiClient("synthetic-browser-test", { onAuthentication() {}, onContextInvalidated() {} }, async (path, options) => {
    if (path === "/api/v1/human/identity") return Response.json(identity());
    posts++;
    return new Promise((_, reject) => {
      options.signal.addEventListener("abort", () => reject(options.signal.reason), { once: true });
    });
  });
  try {
    await client.identity();
    client.selectContext("context-a");
    const ui = await dashboard({
      persistentSessions: async () => { reads++; return [running(uuid)]; },
      stopPersistentSession: id => client.stopPersistentSession(id, false),
    });
    ui.get("ps-stop-btn").onClick();
    assert.equal(posts, 1);
    client.clearContext();
    await ui.settle();
    assert.equal(reads, 1);
  } finally { client.close(); }
});

test("switching between sessions on the same epoch preserves each session draft independently", async () => {
  const ui = await dashboard({});
  ui.get("session-instruction-input").onChange({ target: { value: "Draft for A" } });
  ui.render();
  ui.get(secondUuid).onClick();
  ui.render(); await ui.settle();
  assert.equal(ui.get("session-instruction-input").value, "");
  ui.get("session-instruction-input").onChange({ target: { value: "Draft for B" } });
  ui.render();
  ui.get(uuid).onClick();
  ui.render(); await ui.settle();
  assert.equal(ui.get("session-instruction-input").value, "Draft for A");
  ui.get(secondUuid).onClick();
  ui.render(); await ui.settle();
  assert.equal(ui.get("session-instruction-input").value, "Draft for B");
});

test("resources read failure surfaces a visible error alert with retry instead of pretending empty", async () => {
  let reads = 0;
  const ui = await dashboard({
    resources: async () => {
      reads++;
      if (reads === 1) throw new HumanApiError(503, "unavailable", "Gateway temporarily unavailable");
      return { items: [resource(uuid)] };
    },
  });
  const alert = ui.get("sessions-load-error");
  assert.ok(alert, "missing sessions-load-error alert when resources() fails");
  assert.equal(alert.role, "alert");
  alert.children.find(child => child.props?.onClick).props.onClick();
  await ui.settle();
  assert.equal(ui.get("sessions-load-error"), undefined);
  assert.ok(ui.get(uuid));
});

test("persistent workspace row exposes safe UI proxy link when RUNNING and structured inspection drawer", async () => {
  const ws = {
    workspace_id: uuid,
    label: "Workspace Unleash Alpha",
    owner_display_name: "Alice Martin",
    generation: 2,
    state: "RUNNING",
    runtime_kind: "docker",
    ui_base_path: `/ui-proxy/workspaces/${uuid}/`,
    ui_origin: `https://w-${uuid.replaceAll("-", "")}.ws.ai-guard.example.test`,
    latest_checkpoint_sha256: "b".repeat(64),
    volume_name: "ai-guard-pw-vol-alpha",
    workload_name: "ai-guard-pw-alpha",
    created_at: 1765620000,
    updated_at: 1765620300,
    resources: { cpu_millicores: 500, memory_mib: 1024, storage_gib: 10, pids_limit: 128 },
  };
  const issuedTickets = [];
  const ui = await dashboard({
    listPersistentWorkspaces: async () => [ws],
    issuePersistentWorkspaceUiTicket: async (id) => {
      issuedTickets.push(id);
      return {
        schema_version: "aifm.persistent-workspace.v1",
        workspace_id: id,
        ticket: "test-ticket-opaque-value",
        expires_at: 1765623600,
        ui_base_path: ws.ui_base_path,
        ui_origin: ws.ui_origin,
      };
    },
  });
  const openUi = ui.get(`pw-open-ui-${uuid}`);
  assert.ok(openUi, "missing UI proxy ticket button on RUNNING workspace");
  assert.equal(typeof openUi.onClick, "function", "AUD-P5-AIGUARD-015: Open UI must invoke authenticated ticket exchange");
  const withoutOrigin = await dashboard({
    listPersistentWorkspaces: async () => [{ ...ws, ui_origin: undefined }],
  });
  assert.equal(
    withoutOrigin.get(`pw-open-ui-${uuid}`),
    undefined,
    "OPUS-033: must not render UI launch button when ui_origin is absent",
  );
  // AUD-P5-AIGUARD-022: Read-only viewer (without stop_session) MUST NOT see Pause/Kill/Kill-Switch buttons.
  const viewerUi = await dashboard({
    __context: { mode: "personal", capabilities: ["read_metadata"] },
    listPersistentWorkspaces: async () => [ws],
    persistentSessions: async () => [running(uuid)],
  });
  assert.equal(viewerUi.get(`pw-pause-${uuid}`), undefined, "viewer must not see Pause button");
  assert.equal(viewerUi.get(`pw-kill-${uuid}`), undefined, "viewer must not see Kill button");
  assert.equal(viewerUi.get("pw-data-workspace-kill-switch-btn"), undefined, "viewer must not see DataWorkspace Kill-Switch");
  assert.equal(viewerUi.get("ps-stop-btn"), undefined, "viewer must not see persistent session Stop button");
  assert.equal(viewerUi.get("ps-emergency-stop-btn"), undefined, "viewer must not see persistent session Emergency Stop button");
  const inspectBtn = ui.get(`pw-inspect-${uuid}`);
  assert.ok(inspectBtn, "missing inspect button on persistent workspace row");
  inspectBtn.onClick();
  ui.render();
  const drawer = ui.get("pw-inspection-drawer");
  assert.equal(drawer.open, true);
  assert.equal(drawer.summary.primaryRefId, uuid);
  assert.ok(drawer.techEntries.some(e => e.value === "b".repeat(64)));
});

function persistentReadState(ui) {
  const states = [];
  function walk(node) {
    if (!node?.props) return;
    if (node.props.role === "status") states.push(node.props.children);
    if (["Aucune session isolée active", "No active isolated sessions"].includes(node.props.title)) states.push("empty");
    if (node.props["data-testid"] === "ps-load-error" && node.props.role === "alert") states.push("error");
    if (node.props["data-testid"] === "persistent-session-card") states.push("row");
    for (const child of [node.props.children].flat(2)) walk(child);
  }
  walk({ props: ui.get("persistent-sessions-section") });
  return states;
}

for (const [locale, pending] of [
  ["fr", "Chargement des sessions isolées…"], ["en", "Loading isolated sessions…"],
]) {
  test(`persistent loading shows one status through failure, retry and an empty result in ${locale}`, async () => {
    const first = Promise.withResolvers(), second = Promise.withResolvers();
    let calls = 0;
    const ui = await dashboard({ persistentSessions: () => (++calls === 1 ? first : second).promise }, locale);
    assert.deepEqual(persistentReadState(ui), [pending]);
    first.reject(new Error("Service unavailable"));
    await ui.settle();
    assert.deepEqual(persistentReadState(ui), ["error"]);
    ui.get("ps-load-error").children.find(child => child.props.onClick).props.onClick();
    await ui.settle();
    assert.deepEqual(persistentReadState(ui), [pending]);
    second.resolve([]);
    await ui.settle();
    assert.deepEqual(persistentReadState(ui), ["empty"]);
    assert.equal(calls, 2);
  });
}

for (const outcome of ["row", "error", "empty"]) {
  test(`persistent result publishes ${outcome} before unrelated resources settle`, async () => {
    const slow = Promise.withResolvers();
    const ui = await dashboard({
      resources: () => slow.promise,
      persistentSessions: async () => {
        if (outcome === "error") throw new Error("temporary outage");
        return outcome === "row" ? [running(uuid)] : [];
      },
    });
    const early = persistentReadState(ui);
    slow.resolve({ items: [] });
    await ui.settle();
    assert.deepEqual(early, [outcome]);
    assert.deepEqual(persistentReadState(ui), [outcome]);
  });
}

test("persistent selection and draft survive a temporary list failure and reorder", async () => {
  const third = "33333333-3333-4333-8333-333333333333";
  let reads = 0;
  const ui = await dashboard({
    persistentSessions: async () => {
      reads++;
      if (reads === 2) throw new HumanApiError(503, "unavailable", "Unavailable");
      if (reads === 3) return [running(third), running(uuid), running(secondUuid)];
      return [running(uuid), running(secondUuid)];
    },
  });
  const edit = value => { ui.get("ps-exec-input").onChange({ target: { value } }); ui.render(); };
  edit("draft A");
  ui.get("Session isolée #2").onClick();
  ui.render();
  edit("draft B");
  const section = ui.get("persistent-sessions-section");
  section.children.find(child => child.props.action).props.action.props.onClick();
  await ui.settle();
  assert.deepEqual(persistentReadState(ui), ["error"]);
  assert.equal(ui.get("ps-exec-input"), undefined);
  ui.get("ps-load-error").children.find(child => child.props.onClick).props.onClick();
  await ui.settle();
  assert.equal(ui.get("ps-exec-input").value, "draft B");
  ui.get("Session isolée #2").onClick();
  ui.render();
  assert.equal(ui.get("ps-exec-input").value, "draft A");
  assert.equal(reads, 3);
});

test("session resources follow a page with only projects and return to it after retry", async () => {
  const calls = [];
  const projects = Array.from({ length: 50 }, (_, i) =>
    ({ ...resource(uuid), resource: { kind: "project", resource_id: "project-" + i } }));
  const ui = await dashboard({
    resources: async (cursor, signal, limit) => {
      calls.push([cursor, limit]);
      if (calls.length === 2) throw new Error("outage");
      if (cursor === "page-b") return { items: [resource(uuid)], has_more: false, next_cursor: null };
      return { items: projects, has_more: true, next_cursor: "page-b" };
    },
  });
  assert.equal(Boolean(ui.get("sessions-empty-guide")), false, "an incomplete list has no empty verdict");
  const next = ui.get("sessions-resources-next").onClick;
  next();
  next();
  await ui.settle();
  assert.equal(ui.get("sessions-resources-error").role, "alert");
  ui.get("sessions-resources-next").onClick();
  await ui.settle();
  assert.ok(ui.get(uuid));
  assert.equal(ui.get("sessions-resources-error"), undefined);
  assert.equal(ui.get("sessions-resources-next"), undefined);
  ui.get("sessions-resources-prev").onClick();
  await ui.settle();
  assert.equal(ui.get(uuid), undefined);
  assert.ok(ui.get("sessions-resources-next"));
  assert.deepEqual(calls, [[null, 50], ["page-b", 50], ["page-b", 50], [null, 50]]);
});

test("session resources do not report an empty list when the first read fails", async () => {
  let failed = true;
  const ui = await dashboard({ resources: async () => {
    if (failed) throw new Error("");
    return { items: [], has_more: false, next_cursor: null };
  } });
  assert.equal(Boolean(ui.get("sessions-empty-guide")), false, "failure and emptiness are exclusive");
  const alert = ui.get("sessions-load-error");
  assert.equal(alert.role, "alert");
  failed = false;
  alert.children.find(child => child.props?.onClick).props.onClick();
  await ui.settle();
  assert.ok(ui.get("sessions-empty-guide"));
  assert.equal(ui.get("sessions-load-error"), undefined);
});

test("target picker continues past an empty page and refreshes the selected revision", async () => {
  const calls = [];
  const a = "a".repeat(1082), b = "b".repeat(1082);
  const target = { launch_target_id: uuid, display_name: "Atelier", revision: "5" };
  const ui = await dashboard({
    sessionTargets: async cursor => {
      calls.push(cursor);
      if (cursor === a) return { items: [target], next_cursor: b, has_more: true };
      if (cursor === b) return { items: [
        { ...target, revision: "9007199254740993" }, { ...target, launch_target_id: secondUuid },
      ], next_cursor: null, has_more: false };
      return { items: [], next_cursor: a, has_more: true };
    },
  });
  const picker = () => ui.get("session-target-combobox");
  const more = () => ui.get("session-targets-more");
  assert.notEqual(picker().placeholder, "Aucune cible disponible");
  assert.ok(more());
  const activate = more().onClick;
  activate();
  activate();
  await ui.settle();
  assert.equal(picker().options.length, 1);
  picker().onChange(uuid);
  ui.render();
  more().onClick();
  await ui.settle();
  assert.equal(more(), undefined);
  assert.deepEqual(calls, [null, a, b]);
  assert.deepEqual(picker().options.map(x => x.value), [uuid, secondUuid]);
  assert.equal(picker().value, uuid);
  assert.match(picker().options[0].hint, /9007199254740993/);
});

test("target picker retains the last page and cursor after a failed continuation", async () => {
  const calls = [];
  const cursor = "c".repeat(1082);
  const first = { launch_target_id: uuid, revision: "7", display_name: "First" };
  const ui = await dashboard({
    sessionTargets: async next => {
      calls.push(next);
      if (!next) return { items: [first], next_cursor: cursor, has_more: true };
      if (calls.length === 2) throw new Error("unavailable");
      return { items: [{ ...first, launch_target_id: secondUuid }], next_cursor: null, has_more: false };
    },
  });
  const more = () => ui.get("session-targets-more");
  assert.ok(more(), "a page with a continuation must expose the next read");
  more().onClick();
  await ui.settle();
  assert.equal(ui.get("session-targets-error").role, "alert");
  assert.equal(ui.get("session-target-combobox").options.length, 1);
  more().onClick();
  await ui.settle();
  assert.equal(ui.get("session-targets-error"), undefined);
  assert.equal(ui.get("session-target-combobox").options.length, 2);
  assert.deepEqual(calls, [null, cursor, cursor]);
});

test("target picker distinguishes an unavailable first read from an exhausted catalogue", async () => {
  let failed = true;
  const ui = await dashboard({
    sessionTargets: async () => {
      if (failed) throw new Error("");
      return { items: [], has_more: false, next_cursor: null };
    },
  });
  const picker = () => ui.get("session-target-combobox");
  assert.notEqual(picker().placeholder, "Aucune cible disponible");
  const alert = ui.get("sessions-load-error");
  assert.equal(alert.role, "alert");
  failed = false;
  alert.children.find(child => child.props?.onClick).props.onClick();
  await ui.settle();
  assert.equal(picker().placeholder, "Aucune cible disponible");
  assert.equal(ui.get("sessions-load-error"), undefined);
});

for (const locale of ["fr", "en"]) {
  test(`session resources retry the confirmed page and selected draft after a 503 in ${locale}`, async () => {
    const calls = [];
    const other = "33333333-3333-4333-8333-333333333333";
    const ui = await dashboard({
      persistentSessions: async () => [],
      resources: async cursor => {
        calls.push(cursor);
        if (calls.length === 3) throw new HumanApiError(503, "unavailable", "Unavailable");
        return cursor
          ? { items: [resource(other), resource(secondUuid)], has_more: false, next_cursor: null }
          : { items: [resource(uuid)], has_more: true, next_cursor: "page-b" };
      },
    }, locale);
    const settle = async () => { await ui.settle(); await ui.settle(); };
    ui.get("sessions-resources-next").onClick();
    await settle();
    ui.get(secondUuid).onClick();
    await settle();
    ui.get("session-instruction-input").onChange({ target: { value: "draft B" } });
    ui.render();
    ui.get("persistent-sessions-section").children.find(c => c.props.action).props.action.props.onClick();
    await settle();
    assert.equal(ui.get("session-instruction-input"), undefined);
    ui.get("sessions-load-error").children.find(c => c.props?.onClick).props.onClick();
    await settle();
    assert.deepEqual(calls, [null, "page-b", "page-b", "page-b"]);
    assert.ok(ui.get(secondUuid));
    assert.equal(ui.get("session-instruction-input").value, "draft B");
    ui.get("sessions-resources-prev").onClick();
    await settle();
    assert.ok(ui.get(uuid));
    assert.equal(ui.get("session-instruction-input").value, "");
    assert.equal(calls.at(-1), null);
  });
}
