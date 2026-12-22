import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { compileFunction } from "node:vm";
import ts from "typescript";
import { HumanApiClient, HumanApiError } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import {
  PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
  parsePersistentSessionPage,
  persistentSessionUrls,
} from "../src/persistent-sessions-model.ts";
import { catalogue, context, identity, principal, resource, secondUuid, uuid } from "./human-fixtures.mjs";

const source = new URL("../src/views/SessionsView.tsx", import.meta.url);
const require = createRequire(source);
const { outputText } = ts.transpileModule(readFileSync(source, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
});
const load = compileFunction(outputText, ["exports", "require"]);

function makeSession(id, state, createdAtMs, terminationReason = null) {
  return {
    schema_version: "ai-guard.persistent-session.v1",
    session_id: id,
    tenant_id: "tenant-fiab046",
    owner_principal_id: "local:inst:alice",
    mission_id: null,
    image_ref: "registry.k8s.home.arpa/dev/unleash:v1",
    container_name: `aiguard-ps-${id.slice(0, 8)}`,
    workspace_volume: `aiguard-vol-${id.slice(0, 8)}`,
    state,
    hardening: {
      user_uid: 1000,
      user_gid: 1000,
      read_only_root_fs: true,
      cap_drop_all: true,
      no_new_privileges: true,
      pids_limit: 128,
      memory_mb: 512,
      cpus_millicores: 1000,
      tmpfs_size_mb: 64,
    },
    egress: { mode: "none" },
    created_at_ms: createdAtMs,
    last_activity_at_ms: createdAtMs + 50,
    expires_at_ms: createdAtMs + 3_600_000,
    idle_timeout_secs: 900,
    exec_count: 1,
    checkpoint_count: 0,
    termination_reason: terminationReason,
    terminated_at_ms: state === "running" || state === "detached" ? null : createdAtMs + 100,
  };
}

async function renderSessionsView(overrides, locale = "fr") {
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
    useState,
    useMemo,
    useRef: current => useMemo(() => ({ current }), []),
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
    if (name.endsWith(".tsx")) return { useI18n: () => i18n, useToast: () => ({ success() {}, error() {}, info() {} }) };
    return require(name);
  });
  const api = {
    resources: async () => ({ items: [resource(uuid), resource(secondUuid)], next_cursor: null }),
    listPersistentWorkspaces: async () => [],
    sessionConversation: async id => ({ session_id: id, input_epoch: 1, status: "active", messages: [] }),
    sessionTargets: async () => ({ items: [{ launch_target_id: uuid, revision: "5", display_name: "Test" }], next_cursor: null }),
    ...overrides,
  };
  const allowed = ["granted", "own_and_shared", "available"];
  const operations = catalogue({ session_message_send: allowed, session_launch_prepare: allowed, session_launch: allowed });
  function render() {
    cursor = 0;
    const capabilities = { features: { persistent_sessions_enabled: true } };
    tree = view.SessionsView({ api, context: { ...context(), operations }, capabilities, principal, refreshSignal: 0 });
    for (const effect of effects.splice(0)) effect();
  }
  function findAll(predicate, node = tree, acc = []) {
    if (!node) return acc;
    if (Array.isArray(node)) {
      for (const child of node) findAll(predicate, child, acc);
      return acc;
    }
    if (typeof node === "object") {
      if (predicate(node)) acc.push(node);
      if (node.props?.children !== undefined) findAll(predicate, node.props.children, acc);
    }
    return acc;
  }
  function getByTestId(id) {
    return findAll(n => n.props?.["data-testid"] === id)[0]?.props;
  }
  function textOf(node) {
    if (node == null || typeof node === "boolean") return "";
    if (typeof node === "string" || typeof node === "number") return String(node);
    if (Array.isArray(node)) return node.map(textOf).join("");
    if (typeof node === "object" && node.props?.children !== undefined) return textOf(node.props.children);
    return "";
  }
  async function settle() {
    await setImmediate();
    await setImmediate();
    render();
  }
  render();
  await settle();
  await settle();
  return { getByTestId, findAll, textOf, render, settle };
}

test("FIAB-046: parsePersistentSessionPage enforces closed V2 contract & fails closed on dropped cursor or > 256 KiB", () => {
  const s1 = makeSession("11111111-1111-4111-8111-111111111111", "running", 1_700_000_000_000);
  const s2 = makeSession("22222222-2222-4222-8222-222222222222", "stopped", 1_700_000_000_000, "Arrêt éàü עברית 漢字 🔥🚀");
  const valid = parsePersistentSessionPage({
    version: 2,
    max_bytes: PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
    active: { items: [s1], has_more: false, next_cursor: null },
    history: { items: [s2], has_more: true, next_cursor: "a".repeat(64) },
  });
  assert.equal(valid.version, 2);
  assert.equal(valid.active.items.length, 1);
  assert.equal(valid.history.has_more, true);

  // Silent continuation loss (`has_more: true` with `next_cursor: null`) MUST throw HumanContractError
  assert.throws(
    () =>
      parsePersistentSessionPage({
        version: 2,
        max_bytes: PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
        active: { items: [s1], has_more: false, next_cursor: null },
        history: { items: [s2], has_more: true, next_cursor: null },
      }),
    HumanContractError,
  );

  // `has_more: false` with non-null cursor MUST throw
  assert.throws(
    () =>
      parsePersistentSessionPage({
        version: 2,
        max_bytes: PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
        active: { items: [], has_more: false, next_cursor: "abc" },
        history: { items: [], has_more: false, next_cursor: null },
      }),
    HumanContractError,
  );

  // `max_bytes > 262_144` MUST throw
  assert.throws(
    () =>
      parsePersistentSessionPage({
        version: 2,
        max_bytes: PERSISTENT_SESSIONS_MAX_PAGE_BYTES + 1,
        active: { items: [], has_more: false, next_cursor: null },
        history: { items: [], has_more: false, next_cursor: null },
      }),
    HumanContractError,
  );
});

test("FIAB-046: HumanApiClient.persistentSessionPages enforces <= 256 KiB UTF-8 byte ceiling", async () => {
  const s1 = makeSession("11111111-1111-4111-8111-111111111111", "running", 1_700_000_000_000);
  const paths = [];
  let oversized = false;
  const client = new HumanApiClient(
    "fixture",
    { onAuthentication() {}, onContextInvalidated() {} },
    async path => {
      paths.push(path);
      if (path === "/api/v1/human/identity") return Response.json(identity());
      if (oversized) {
        const huge = JSON.stringify({
          version: 2,
          max_bytes: 262144,
          active: { items: [], has_more: false, next_cursor: null },
          history: { items: [], has_more: false, next_cursor: null },
          padding: "🔥".repeat(70_000),
        });
        return new Response(huge, { status: 200, headers: { "content-type": "application/json" } });
      }
      return Response.json({
        version: 2,
        max_bytes: 262144,
        active: { items: [s1], has_more: false, next_cursor: null },
        history: { items: [], has_more: false, next_cursor: null },
      });
    },
  );
  try {
    await client.identity();
    client.selectContext("context-a");
    const page = await client.persistentSessionPages({ activeLimit: 50, historyLimit: 50, historyCursor: "deadbeef" });
    assert.equal(page.active.items[0].session_id, s1.session_id);
    assert.equal(
      paths.at(-1),
      persistentSessionUrls.pages({ activeLimit: 50, historyLimit: 50, historyCursor: "deadbeef" }),
    );
    oversized = true;
    await assert.rejects(
      client.persistentSessionPages({ activeLimit: 50, historyLimit: 50 }),
      { message: /volumineuse/i },
    );
  } finally {
    client.close();
  }
});

for (const locale of ["fr", "en"]) {
  test(`FIAB-046 (${locale.toUpperCase()}): SessionsView preserves selection & command drafts across 503 on page 2, retry, and page round-trip`, async () => {
    const activeA = makeSession("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "running", 1_700_000_010_000);
    const activeB = makeSession("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "running", 1_700_000_009_000);
    const hist1 = makeSession("11111111-1111-4111-8111-111111111111", "stopped", 1_700_000_008_000, "Fin page 1 · éàü 🔥");
    const hist2 = makeSession("22222222-2222-4222-8222-222222222222", "revoked", 1_700_000_007_000, "Fin page 2 · עברית 漢字 🚀");

    let failPage2Once = true;
    let closeBOnNextPage1 = false;
    const requests = [];

    const ui = await renderSessionsView(
      {
        persistentSessionPages: async query => {
          requests.push(query);
          if (query?.historyCursor === "cur-page-2") {
            if (failPage2Once) {
              failPage2Once = false;
              throw new HumanApiError(503, "audit_unavailable", "Service temporarily unavailable (503)", "retry");
            }
            return {
              version: 2,
              max_bytes: 262144,
              active: { items: [activeA, activeB], has_more: false, next_cursor: null },
              history: { items: [hist2], has_more: false, next_cursor: null },
            };
          }
          return {
            version: 2,
            max_bytes: 262144,
            active: {
              items: closeBOnNextPage1 ? [activeA] : [activeA, activeB],
              has_more: false,
              next_cursor: null,
            },
            history: {
              items: closeBOnNextPage1
                ? [{ ...activeB, state: "stopped", termination_reason: "closed", terminated_at_ms: 1_700_000_020_000 }, hist1]
                : [hist1],
              has_more: true,
              next_cursor: "cur-page-2",
            },
          };
        },
      },
      locale,
    );

    // 1. Page 1 renders scope & pagination bar; type separate drafts for activeA and activeB
    const scope1 = ui.textOf({ props: { children: ui.getByTestId("ps-page-scope")?.children } });
    assert.ok(
      locale === "fr" ? scope1.includes("Page d’historique 1") : scope1.includes("History page 1"),
      `unexpected page 1 scope (${locale}): ${scope1}`,
    );

    // activeA is selected by default -> type draft for A
    assert.ok(ui.getByTestId("ps-exec-input"), "exec input must be visible for activeA");
    ui.getByTestId("ps-exec-input").onChange({ target: { value: "pytest -q tests/auth" } });
    ui.render();
    assert.equal(ui.getByTestId("ps-exec-input").value, "pytest -q tests/auth");

    const cardLabel = n => locale === "fr" ? `Session isolée #${n}` : `Isolated Session #${n}`;
    // Select activeB -> type draft for B
    const cardButtons = ui.findAll(
      n => n.type === "button" && typeof n.props?.onClick === "function" && ui.textOf(n).includes(cardLabel(2)),
    );
    assert.equal(cardButtons.length, 1);
    cardButtons[0].props.onClick();
    ui.render();
    assert.equal(ui.getByTestId("ps-exec-input").value, "");
    ui.getByTestId("ps-exec-input").onChange({ target: { value: "ls -la /workspace" } });
    ui.render();
    assert.equal(ui.getByTestId("ps-exec-input").value, "ls -la /workspace");

    // Reselect activeA -> verify A's draft is still intact
    const buttonA = ui.findAll(
      n => n.type === "button" && typeof n.props?.onClick === "function" && ui.textOf(n).includes(cardLabel(1)),
    )[0];
    buttonA.props.onClick();
    ui.render();
    assert.equal(ui.getByTestId("ps-exec-input").value, "pytest -q tests/auth");

    // 2. Click "Next page" -> hits transient 503 on page 2!
    ui.getByTestId("ps-history-next-btn").onClick();
    await ui.settle();

    // Error alert + Retry button rendered, page stays on 1, selection (activeA) and BOTH drafts preserved!
    assert.ok(ui.getByTestId("ps-page-error"), `503 error alert must be displayed (${locale})`);
    assert.ok(ui.getByTestId("ps-page-retry-btn"), `retry button must be displayed (${locale})`);
    assert.equal(
      ui.getByTestId("ps-exec-input")?.value,
      "pytest -q tests/auth",
      `activeA selection & draft must survive 503 on page 2 (${locale})`,
    );

    // 3. Click "Retry this page" -> succeeds and advances to page 2!
    ui.getByTestId("ps-page-retry-btn").onClick();
    await ui.settle();

    assert.equal(ui.getByTestId("ps-page-error"), undefined, "retry clears page error");
    const scope2 = ui.textOf({ props: { children: ui.getByTestId("ps-page-scope")?.children } });
    assert.ok(
      locale === "fr" ? scope2.includes("Page d’historique 2") : scope2.includes("History page 2"),
      `unexpected page 2 scope (${locale}): ${scope2}`,
    );
    assert.equal(
      ui.getByTestId("ps-exec-input")?.value,
      "pytest -q tests/auth",
      `activeA selection & draft must persist onto page 2 (${locale})`,
    );

    // Switch to activeB on page 2 -> verify B's draft ALSO survived the 503 + retry!
    const buttonBOnPage2 = ui.findAll(
      n => n.type === "button" && typeof n.props?.onClick === "function" && ui.textOf(n).includes(cardLabel(2)),
    )[0];
    buttonBOnPage2.props.onClick();
    ui.render();
    assert.equal(
      ui.getByTestId("ps-exec-input")?.value,
      "ls -la /workspace",
      `activeB draft must survive 503 + retry onto page 2 (${locale})`,
    );

    // 4. Return to Page 1 where activeB is confirmed stopped -> B's draft is pruned, A's draft stays!
    closeBOnNextPage1 = true;
    const buttonAOnPage2 = ui.findAll(
      n => n.type === "button" && typeof n.props?.onClick === "function" && ui.textOf(n).includes(cardLabel(1)),
    )[0];
    buttonAOnPage2.props.onClick();
    ui.render();
    ui.getByTestId("ps-history-prev-btn").onClick();
    await ui.settle();

    assert.equal(ui.getByTestId("ps-exec-input")?.value, "pytest -q tests/auth");
    assert.ok(requests.length >= 4);
  });
}
