import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { renderView } from "./r2-view-harness.mjs";
import {
  context,
  catalogue,
  resource,
  event as baseEvent,
  uuid,
  principal,
  secondUuid,
  worker,
  workerPage,
  workerObservation,
  workerIdentity,
} from "./human-fixtures.mjs";
import { parseSessionConversation } from "../src/session-message-model.ts";
import { parseMembershipPage, parseUsagePage, parseHumanQuota } from "../src/admin-model.ts";
import { parseHumanEvent, parseHumanWorkerPage } from "../src/human-model.ts";
import { workerFlags } from "../src/supervision-model.ts";

test("FIAB-337: SessionsView distinguishes delivery_uncertain, late_acknowledgement, and acknowledged states", async () => {
  const ctx = {
    ...context(),
    operations: catalogue({
      resources_read: ["granted", "own_and_shared"],
      session_message_send: ["granted", "own_and_shared", "available"],
    }),
  };
  for (const locale of ["fr", "en"]) {
    const outputs = [];
    for (const end of ["acknowledged", "delivery_uncertain", "late_acknowledgement"]) {
      const closed = end !== "acknowledged";
      const states = [
        "queued",
        "emission_authorized",
        "transmitted",
        ...(end === "late_acknowledgement" ? ["delivery_uncertain"] : []),
        end,
      ];
      const channel = parseSessionConversation(
        {
          version: 1,
          session_id: uuid,
          tenant_id: ctx.tenant_id,
          source_id: "fixture",
          input_epoch: 1,
          status: closed ? "closed" : "active",
          provider: "fixture",
          protocol: "deterministic_peer_v1",
          expires_at: "2099-12-21T00:00:00Z",
          conversation: { profile: "broker_execution_owned_v2", protocol: "deterministic_peer_v1", client_revision: "1" },
          ...(closed ? { closed_reason: "channel_lost" } : {}),
          messages: [
            {
              operation_id: secondUuid,
              input_epoch: 1,
              steps: states.map((state, i) => ({ state, audit_seq: i + 1 })),
              ...(closed ? { closed_reason: "channel_lost" } : {}),
            },
          ],
        },
        uuid,
        ctx.tenant_id,
      );
      const api = { resources: async () => ({ items: [resource(uuid)], next_cursor: null }), sessionConversation: async () => channel };
      const ui = await renderView(
        "SessionsView",
        { api, context: ctx, principal, capabilities: { features: { persistent_sessions_enabled: false } }, refreshSignal: 0 },
        locale,
      );
      const uncertain = ui.text.includes(locale === "fr" ? "Livraison incertaine" : "Delivery uncertain");
      const late = ui.text.includes(locale === "fr" ? "Accusé tardif" : "Late ack");
      outputs.push({ end, uncertain, late, text: ui.text });
      await ui.close();
    }
    assert.equal(outputs[0].uncertain, false);
    assert.equal(outputs[0].late, false);
    assert.equal(outputs[1].uncertain, true);
    assert.equal(outputs[1].late, false);
    assert.equal(outputs[2].late, true);
    assert.notEqual(outputs[1].text, outputs[2].text);
  }
});

test("FIAB-338: UsersView exposes server search and pagination to reach matches on page 2", async () => {
  const ctx = {
    ...context("d".repeat(64), "administration"),
    operations: catalogue({ memberships_read: ["granted", "organization", "available"] }),
  };
  const id = (n) => "20000000-0000-4000-8000-" + String(n).padStart(12, "0");
  const items = Array.from({ length: 51 }, (_, i) => ({
    membership_id: id(i + 1),
    principal: { ...principal, account_id: id(100 + i) },
    display_name: i === 50 ? "Nora Vasseur" : "Collègue " + (i + 1),
    account_active: true,
    organization_scope: "Equipe",
    capabilities: [],
    revision: "1",
    active: true,
    credentials: [],
    credentials_complete: true,
    own: false,
  }));
  const at = "2026-12-21T09:00:00Z";
  const next = "f".repeat(32);
  const mkPage = (rows, cursor, searching = false) =>
    parseMembershipPage(
      {
        version: 1,
        context_id: ctx.id,
        authorization_version: ctx.authorization_version,
        ...(searching ? { count_scope: "page" } : {}),
        source: "tenant_identity_memberships",
        consistency: "snapshot_per_page",
        evaluated_at: at,
        items: rows,
        has_more: !!cursor,
        next_cursor: cursor,
        read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: at },
      },
      { contextId: ctx.id, authorizationVersion: ctx.authorization_version },
      searching,
    );
  const firstPage = mkPage(items.slice(0, 50), next);
  const lastPage = mkPage(items.slice(50), null);

  for (const locale of ["fr", "en"]) {
    const calls = [];
    const api = {
      memberships: async (cursor, _signal, q = "") => {
        calls.push({ page: cursor === next ? 2 : 1, q });
        return q === "Vasseur"
          ? mkPage(cursor === next ? lastPage.items : [], cursor === next ? null : next, true)
          : cursor === next
            ? lastPage
            : firstPage;
      },
    };
    const ui = await renderView("UsersView", { api, context: ctx, refreshSignal: 0, onContextChanged: () => {} }, locale);
    await ui.do(() => ui.get("users-search-input").onChange({ target: { value: "Vasseur" } }));
    const nextLabel = locale === "fr" ? "Suivant" : "Next";
    const searchLabel = locale === "fr" ? "Rechercher sur le contrôle" : "Search on server";
    const searchBtn = ui.nodes.find((p) => p.onClick && p.children === searchLabel);
    assert.ok(searchBtn, `server search button must exist in ${locale}`);
    await ui.do(() => searchBtn.onClick());
    assert.ok(ui.text.includes(locale === "fr" ? "Aucune correspondance sur cette page." : "No match on this page."));
    const nextBtn = ui.nodes.find((p) => p.onClick && p.children === nextLabel);
    assert.ok(nextBtn, `next page button must exist in ${locale}`);
    await ui.do(() => nextBtn.onClick());
    assert.ok(ui.text.includes("Nora Vasseur"));
    assert.deepEqual(calls.at(-1), { page: 2, q: "Vasseur" });
    const clearLabel = locale === "fr" ? "Effacer la recherche" : "Clear search";
    await ui.do(() => ui.nodes.find((p) => p.onClick && p.children === clearLabel).onClick());
    assert.ok(ui.text.includes("Collègue 50"));
    assert.equal(ui.get("users-search-input").value, "");
    await ui.close();
  }
});

test("FIAB-339: UsageView preserves in-flight page 2 navigation when locale switches", async () => {
  const ctx = {
    ...context("d".repeat(64), "administration"),
    operations: catalogue({ usage_read: ["granted", "tenant", "available"] }),
  };
  const id = (n) => "20000000-0000-4000-8000-" + String(n).padStart(12, "0");
  const next = "f".repeat(32);
  const at = "2026-12-21T09:00:00Z";
  const row = (n) => ({
    attempt_id: id(n),
    worker_id: id(n + 500),
    terminal_observation_id: "observation-" + n,
    started_at: "2026-12-21T08:59:59Z",
    finished_at: at,
    duration_ns: "1000000000",
    cpu_millicore_nanoseconds: "1000000000",
    memory_byte_nanoseconds: "1073741824000000000",
    method_version: 1,
    billable: false,
    source: { authority_id: "local", runtime_kind: "docker", container_id: "container-" + n, spec_hash: "c".repeat(64), provenance: "observed" },
  });
  const mkPage = (rows, cursor) =>
    parseUsagePage(
      {
        version: 1,
        context_id: ctx.id,
        authorization_version: ctx.authorization_version,
        source: "tenant_terminal_allocations",
        method_version: 1,
        billable: false,
        evaluated_at: at,
        items: rows,
        has_more: !!cursor,
        next_cursor: cursor,
        read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: at },
      },
      { contextId: ctx.id, authorizationVersion: ctx.authorization_version },
      50,
    );
  const p1 = mkPage(Array.from({ length: 50 }, (_, i) => row(i + 1)), next);
  const p2 = mkPage([row(51)], null);

  for (const from of ["fr", "en"]) {
    const to = from === "fr" ? "en" : "fr";
    const wait = Promise.withResolvers();
    const calls = [];
    let signal2;
    let navigation = { limit: 50, cursors: [null] };
    const api = {
      quota: async () => null,
      usage: async (cursor, signal) => {
        calls.push(cursor ? 2 : 1);
        if (cursor) {
          signal2 = signal;
          return wait.promise;
        }
        return p1;
      },
    };
    const ui = await renderView(
      "UsageView",
      { api, context: ctx, refreshSignal: 0, navigation, onNavigationChange: (v) => (navigation = v) },
      from,
    );
    await ui.do(() => ui.get("usage-page-next").onClick());
    await ui.locale(to);
    await ui.do(() => wait.resolve(p2));
    await ui.change({ navigation });
    assert.equal(signal2.aborted, false);
    assert.deepEqual(calls, [1, 2]);
    assert.ok(ui.text.includes("Page 2"));
    assert.ok(ui.text.includes(to === "fr" ? "Exécution #51" : "Run #51"));
    await ui.close();
  }
});

test("FIAB-340: JournalView search matches readable resource fallback labels like Atlas-tulipe", async () => {
  const items = [
    parseHumanEvent(
      { metadata: { ...baseEvent().metadata, id: uuid, resource: { kind: "project", resource_id: "Atlas-tulipe" } }, content: null },
      "metadata",
    ),
    parseHumanEvent(
      {
        metadata: { ...baseEvent().metadata, id: secondUuid, resource: { kind: "project", resource_id: "rose" }, resource_display_name: "Projet Pivoine" },
        content: null,
      },
      "metadata",
    ),
  ];
  for (const locale of ["fr", "en"]) {
    const ui = await renderView(
      "JournalView",
      { context: context(), refreshSignal: 0, api: { recentEvents: async () => ({ items, next_cursor: null }) } },
      locale,
    );
    const rows = () =>
      ui.nodes.filter((p) => p["data-label"] === (locale === "fr" ? "Ressource" : "Resource")).map((p) => p.children);
    await ui.do(() => ui.get("journal-search-input").onChange({ target: { value: "atlas-tulipe" } }));
    assert.deepEqual(rows(), ["Atlas-tulipe"]);
    assert.equal(ui.get("journal-export-menu").disabled, false);
    await ui.close();
  }
});

test("FIAB-341: SupervisionView and SessionsView do not substitute observed_started_at when observed_at is null", async () => {
  const started = "2026-10-29T10:00:00.000000000Z";
  const observed = "2026-10-29T10:00:02.000000000Z";
  for (const locale of ["fr", "en"]) {
    for (const viewName of ["SupervisionView", "SessionsView"]) {
      for (const known of [true, false]) {
        const last = workerObservation({ observed_at: known ? observed : null, observed_at_status: known ? "known" : "unknown" });
        const page = parseHumanWorkerPage(
          workerPage([worker({ state: "terminal", quota_held: false, last_observation: last, observed_started_at: started, observed_started_at_status: "known" })]),
        );
        const api = { workers: async () => page, resources: async () => ({ items: [], next_cursor: null }) };
        const ui = await renderView(
          viewName,
          { api, context: workerIdentity().contexts[0], principal, capabilities: { features: { persistent_sessions_enabled: false } }, refreshSignal: 0 },
          locale,
        );
        const date = ui.nodes.find((p) => p["data-label"] === "Date");
        assert.equal(date.children.props.iso, known ? observed : null);
        assert.equal(ui.text.includes(locale === "fr" ? "Non observé" : "Not observed"), !known);
        if (viewName === "SupervisionView") {
          const inspect = ui.nodes.find((p) => p.onClick && p.children === (locale === "fr" ? "Inspecter" : "Inspect"));
          await ui.do(() => inspect.onClick());
          assert.equal(ui.get("supervision-inspection-drawer").summary.timestampIso ?? null, known ? observed : null);
        }
        await ui.close();
      }
    }
  }
});

test("FIAB-342: SupervisionView and SessionsView display allocation_inconsistent and oom_killed badges on worker rows", async () => {
  for (const locale of ["fr", "en"]) {
    for (const viewName of ["SupervisionView", "SessionsView"]) {
      let page;
      const update = (bad, oom) => {
        page = parseHumanWorkerPage(
          workerPage([worker({ state: "terminal", quota_held: false, allocation_inconsistent: bad, last_observation: workerObservation({ oom_killed: oom }) })]),
        );
      };
      update(false, false);
      const api = { workers: async () => page, resources: async () => ({ items: [], next_cursor: null }) };
      const ui = await renderView(
        viewName,
        { api, context: workerIdentity().contexts[0], principal, capabilities: { features: { persistent_sessions_enabled: false } }, refreshSignal: 0 },
        locale,
      );
      let signal = 0;
      for (const [bad, oom] of [[false, false], [true, false], [false, true], [true, true], [false, false]]) {
        update(bad, oom);
        const flags = workerFlags(page.items[0]);
        assert.equal(flags.includes("allocation_inconsistent"), bad);
        assert.equal(flags.includes("oom_killed"), oom);
        await ui.change({ refreshSignal: ++signal });
        assert.equal(ui.text.includes(locale === "fr" ? "Allocation worker incohérente" : "Inconsistent worker allocation"), bad);
        assert.equal(ui.text.includes(locale === "fr" ? "manque de mémoire" : "out of memory"), oom);
      }
      await ui.close();
    }
  }
});

test("FIAB-343: UsageView auto-refreshes every 30s while visible, preserving cursor and avoiding overlap", async () => {
  const ctx = {
    ...context("d".repeat(64), "administration"),
    operations: catalogue({ usage_read: ["granted", "tenant", "available"], quota_read: ["granted", "tenant", "available"] }),
  };
  const anchors = { contextId: ctx.id, authorizationVersion: ctx.authorization_version };
  const base = Date.parse("2026-12-21T09:00:00Z");
  const next = "f".repeat(32);

  for (const locale of ["fr", "en"]) {
    mock.timers.enable({ apis: ["setInterval", "Date"], now: base });
    try {
      const at = () => new Date(Date.now()).toISOString();
      const mkFrame = () => ({
        version: 1,
        context_id: ctx.id,
        authorization_version: ctx.authorization_version,
        evaluated_at: at(),
        read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: at() },
      });
      let quotaReads = 0;
      const loads = [];
      const pending = Promise.withResolvers();
      const api = {
        readBudgetStopped: false,
        quota: async () => {
          quotaReads++;
          return parseHumanQuota(
            {
              ...mkFrame(),
              source: "tenant_worker_reservations",
              max_timeout_seconds: "60",
              quota: { max_active_workers: "10", max_cpu_millis: "1000", max_memory_bytes: "1000000", held_workers: "0", held_cpu_millis: "0", held_memory_bytes: "0" },
            },
            anchors,
          );
        },
        usage: async (cursor, _signal, limit) => {
          loads.push([Date.now() - base, cursor === next, limit]);
          if (loads.length === 3) await pending.promise;
          return parseUsagePage(
            { ...mkFrame(), source: "tenant_terminal_allocations", method_version: 1, billable: false, items: [], has_more: false, next_cursor: null },
            anchors,
            25,
          );
        },
      };
      const ui = await renderView("UsageView", { api, context: ctx, refreshSignal: 0, navigation: { limit: 25, cursors: [null, next] } }, locale);
      const sample = () => [ui.get("quota-read-at")?.dateTime, ui.get("allocation-read-at")?.dateTime];
      const tick = async (ms) => { await ui.do(() => mock.timers.tick(ms)); await ui.change({}); };
      for (let step = 0; step < 5; step++) await tick(5000);
      assert.equal(loads.length, 1);
      await tick(5000);
      const due = at();
      assert.deepEqual(sample(), [due, due]);
      await tick(30000);
      await tick(30000);
      assert.equal(loads.length, 3);
      await ui.do(() => pending.resolve());
      globalThis.document.visibilityState = "hidden";
      await tick(30000);
      globalThis.document.visibilityState = "visible";
      api.readBudgetStopped = true;
      await tick(30000);
      assert.equal(loads.length, 3);
      assert.equal(quotaReads, 3);
      assert.ok(loads.every(([, samePage, size]) => samePage && size === 25));
      await ui.close();
      mock.timers.tick(30000);
      assert.equal(loads.length, 3);
    } finally {
      mock.timers.reset();
    }
  }
});

test("FIAB-344: delayed send receipt for session A does not reload active session B or erase its draft", async () => {
  const ctx = {
    ...context(),
    operations: catalogue({ resources_read: ["granted", "own_and_shared"], session_message_send: ["granted", "own_and_shared", "available"] }),
  };
  const mkChannel = (id) =>
    parseSessionConversation(
      { version: 1, session_id: id, tenant_id: ctx.tenant_id, source_id: "fixture", input_epoch: 1, status: "active", provider: "fixture", protocol: "deterministic_peer_v1", expires_at: "2099-12-21T00:00:00Z", messages: [] },
      id,
      ctx.tenant_id,
    );
  for (const locale of ["fr", "en"]) {
    for (const other of [false, true]) {
      const receipt = Promise.withResolvers();
      const reads = [];
      const api = {
        resources: async () => ({ items: [resource(uuid), resource(secondUuid)], next_cursor: null }),
        sessionConversation: async (id) => {
          const tag = id === uuid ? "A" : "B";
          const duplicate = reads.includes(tag);
          reads.push(tag);
          if (duplicate && tag === "B" && reads.join() === "A,B,B") throw new Error("incident-lecture-B");
          return mkChannel(id);
        },
        sessionMessageSend: async () => {
          await receipt.promise;
          return { session_id: uuid, input_epoch: 1, status: "queued", message_id: "synthetic-A" };
        },
      };
      const ui = await renderView(
        "SessionsView",
        { api, context: ctx, principal, capabilities: { features: { persistent_sessions_enabled: false } }, refreshSignal: 0 },
        locale,
      );
      const field = "session-instruction-input";
      await ui.do(() => ui.get(field).onChange({ target: { value: "Note A" } }));
      await ui.do(() => ui.get("session-send-instruction-btn").onClick());
      if (other) await ui.do(() => ui.get(secondUuid).onClick());
      const draft = other ? "Brouillon de B" : "Nouvelle note A";
      await ui.do(() => ui.get(field).onChange({ target: { value: draft } }));
      await ui.do(() => receipt.resolve());
      assert.equal(ui.get(field)?.value ?? null, draft);
      assert.equal(ui.text.includes("incident-lecture-B"), false);
      assert.equal(reads.join(), other ? "A,B" : "A,A");
      await ui.close();
    }
  }
});
