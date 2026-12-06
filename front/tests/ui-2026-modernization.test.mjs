// Focused unit tests for the 2026 UI/UX modernization:
// - Admin Audit Integrity decoding, API binding, ConfigurationView card & HumanDashboard wiring
// - Conversation v2 native SVG Delivery Stepper (main stages + branches)
// - Build identity footer 3 concordance dots
// - Journal inline Trends strip, SVG gridlines/peak, 1-click decision pills, floating new-events pill
// - Supervision clickable fleet health SVG bars, sticky sub-tabs, single Refresh control
// - HumanDashboard grouped nav, Contexts TTL/4-dot matrix, Resources type bar, Events view switch, 5-col Brokers, compact Workers
import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { adminUrls, parseHumanIntegrity } from "../src/admin-model.ts";
import { HumanApiClient } from "../src/human-api.ts";
import { HumanContractError, OWNED_WORKER_PROFILE } from "../src/human-model.ts";
import { componentDotState, buildIdentityFooter } from "../src/build-identity-view.ts";
import { deliveryStepperSvg } from "../src/session-conversation-view.ts";
import { JournalTrendsView } from "../src/journal-trends-view.ts";
import { parseJournalTrends } from "../src/journal-trends-model.ts";
import { journalDecisions } from "../src/journal-decisions.ts";
import { configurationBody } from "./admin-fixtures.mjs";
import { brokerIdentity, catalogue, context, event, identity, own, page, resource, secondUuid, tenantScope, uuid, worker, workerIdentity, workerPage } from "./human-fixtures.mjs";
import { ownedBroker, ownedBrokerPage } from "./owned-brokers-fixture.mjs";
import { installNodes } from "./session-dom-fixture.mjs";
import { adminContext, broker, brokerId, brokersPage, eventOf, fleetWorker, recentPage, resourcesPage, sessionId, sessionResource, workersPage } from "./supervision-fixtures.mjs";

register(`data:text/javascript,${encodeURIComponent(`
export async function load(url, ctx, next) {
  if (url.endsWith(".css")) return { format: "module", source: "", shortCircuit: true };
  return next(url, ctx);
}`)}`, import.meta.url);

const { ConfigurationView } = await import("../src/admin-views.ts");
const { JournalView, defaultJournalPreferences } = await import("../src/journal-view.ts");
const { SupervisionView, defaultSupervisionPreferences } = await import("../src/supervision-view.ts");
const { HumanDashboard } = await import("../src/human-view.ts");

const tick = () => new Promise((resolve) => setImmediate(resolve));
const hex64 = "a".repeat(64);
const hex64b = "b".repeat(64);

function integrityBody(overrides = {}) {
  return {
    tenant_id: "tenant-a",
    valid: true,
    event_count: 120,
    head_hash: hex64,
    error: null,
    stored_events: 80,
    retention: {
      capability: true,
      segments: 1,
      archived_through_seq: 40,
      reclaimed_events: 40,
      reclaimed_bytes: 16384,
      last: {
        segment_index: 0,
        archive_id: "arch-001",
        manifest_sha256: hex64b,
        first_seq: 1,
        last_seq: 40,
        last_hash: hex64b,
        reclaimed_events: 40,
        reclaimed_bytes: 16384,
        retention_event_seq: 41,
      },
      segment_list: [{
        segment_index: 0,
        archive_id: "arch-001",
        manifest_sha256: hex64b,
        first_seq: 1,
        last_seq: 40,
        last_hash: hex64b,
        reclaimed_events: 40,
        reclaimed_bytes: 16384,
        retention_event_seq: 41,
      }],
    },
    read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: "2026-12-05T10:00:00Z" },
    ...overrides,
  };
}

test("parseHumanIntegrity & HumanApiClient.adminIntegrity : décodage fail-closed et contrôle de mode", async (t) => {
  assert.equal(adminUrls.integrity(), "/api/v1/human/admin/integrity");
  const parsed = parseHumanIntegrity(integrityBody(), { tenantId: "tenant-a" });
  assert.equal(parsed.valid, true);
  assert.equal(parsed.stored_events, 80);
  assert.equal(parsed.retention.reclaimed_events, 40);

  // Compromised chain carries an explicit error.
  const broken = parseHumanIntegrity(integrityBody({ valid: false, error: "hash mismatch at seq 42" }), { tenantId: "tenant-a" });
  assert.equal(broken.valid, false);
  assert.equal(broken.error, "hash mismatch at seq 42");

  // Reject wrong tenant, extra key, valid=true with error, inconsistent stored_events, or invalid hash.
  for (const mutate of [
    (b) => { b.tenant_id = "tenant-b"; },
    (b) => { b.extra = true; },
    (b) => { b.error = "unexpected"; },
    (b) => { b.stored_events = 99; },
    (b) => { b.head_hash = "short"; },
    (b) => { b.retention.segments = 0; },
  ]) {
    const raw = integrityBody();
    mutate(raw);
    assert.throws(() => parseHumanIntegrity(raw, { tenantId: "tenant-a" }), HumanContractError);
  }

  // HumanApiClient enforces administration mode before any fetch.
  const personal = context("ctx-p", "personal");
  const admin = context("ctx-a", "administration");
  const calls = [];
  const api = new HumanApiClient("fixture-integrity", { onAuthentication() {}, onContextInvalidated() {} }, async (path) => {
    calls.push(path);
    if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [personal, admin] });
    if (path === "/api/v1/human/admin/integrity") return Response.json(integrityBody());
    assert.fail("Unexpected path " + path);
  });
  t.after(() => api.close());
  await api.identity();
  api.selectContext("ctx-p");
  await assert.rejects(() => api.adminIntegrity(), (err) => err.status === 403 && err.code === "permission_denied");
  assert.deepEqual(calls, ["/api/v1/human/identity"]);

  api.selectContext("ctx-a");
  const report = await api.adminIntegrity();
  assert.equal(report.valid, true);
  assert.deepEqual(calls, ["/api/v1/human/identity", "/api/v1/human/admin/integrity"]);
});

test("ConfigurationView : carte Intégrité d’audit à la demande uniquement en administration", async (t) => {
  const body = installNodes(t);
  let integrityCalls = 0;
  const adminCtx = { ...context("ctx-adm", "administration"), operations: catalogue({ configuration_read: tenantScope }) };
  const cView = new ConfigurationView({
    context: adminCtx,
    budgetStopped: () => false,
    onAccessDoubt: () => {},
    onReadStateChange: () => {},
    read: async () => configurationBody("ctx-adm"),
    integrity: async () => { integrityCalls++; return parseHumanIntegrity(integrityBody(), { tenantId: "tenant-a" }); },
  });
  body.append(cView.element);
  t.after(() => cView.close());
  cView.start();
  await tick();
  assert.equal(integrityCalls, 0, "la vérification d’intégrité ne s’exécute jamais automatiquement");
  const btn = cView.element.querySelector('[data-focus-key="ov-verify-integrity"]');
  assert.ok(btn, "bouton de vérification d’intégrité affiché en administration");
  btn.click();
  await tick();
  assert.equal(integrityCalls, 1);
  assert.match(cView.element.textContent, /Chaîne valide/);
  assert.ok(cView.element.querySelectorAll("svg").some((s) => s.getAttribute("class") === "seg-strip-svg"), "barre SVG base vivante / archivés rendue");
  assert.match(cView.element.textContent, /120/);
});

test("HumanDashboard : branchement de GET /api/v1/human/admin/integrity sur Configuration en administration", async (t) => {
  let dash; t.after(() => dash?.close());
  let dashIntegrityCalls = 0;
  const adminId = "c".repeat(64);
  const adminCtx = { ...context(adminId, "administration"), operations: catalogue({ configuration_read: tenantScope }) };
  const root = installNodes(t, { fetch: async (path) => {
    if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [adminCtx] });
    if (path === "/api/v1/human/admin/configuration") return Response.json(configurationBody(adminId));
    if (path === "/api/v1/human/admin/integrity") { dashIntegrityCalls++; return Response.json(integrityBody()); }
    assert.fail("Unexpected fetch " + path);
  } });
  dash = new HumanDashboard(root, "fixture-dash-integrity", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("unexpected logout"));
  await dash.start();
  root.querySelector('[data-focus-key="context-0"]').click();
  await tick();
  root.querySelector('[data-focus-key="human-nav-configuration"]').click();
  await tick();
  await tick();
  assert.equal(dashIntegrityCalls, 0);
  const verify = root.querySelector('[data-focus-key="ov-verify-integrity"]');
  assert.ok(verify, "bouton d’intégrité branché dans Configuration");
  verify.click();
  await tick();
  assert.equal(dashIntegrityCalls, 1);
  assert.match(root.textContent, /Chaîne valide/);
});

test("deliveryStepperSvg : 5 nœuds principaux, audit_seq et branches incertain / STOP / tardif", (t) => {
  installNodes(t);
  const base = {
    operation_id: uuid,
    message_id: secondUuid,
    input_epoch: 1,
    body_sha256: hex64,
    body_bytes: 24,
    latest_state: "turn_result",
    latest_audit_seq: 5,
    steps: [
      { state: "queued", audit_seq: 1, audit_hash: hex64, recorded_at: "2026-12-05T10:00:01Z" },
      { state: "emission_authorized", audit_seq: 2, audit_hash: hex64, recorded_at: "2026-12-05T10:00:02Z" },
      { state: "transmitted", audit_seq: 3, audit_hash: hex64, recorded_at: "2026-12-05T10:00:03Z" },
      { state: "acknowledged", audit_seq: 4, audit_hash: hex64, recorded_at: "2026-12-05T10:00:04Z" },
      { state: "turn_result", audit_seq: 5, audit_hash: hex64, recorded_at: "2026-12-05T10:00:05Z" },
    ],
  };
  const happy = deliveryStepperSvg(base);
  assert.equal(happy.getAttribute("role"), "img");
  assert.equal(happy.dataset.svgStepper, "conversation-v2");
  assert.equal(happy.querySelectorAll("circle").length, 5);
  assert.match(happy.querySelector("title").textContent, /#1.*#5/);
  assert.match(happy.textContent, /#5/);

  const branched = deliveryStepperSvg({
    ...base,
    latest_state: "interrupted_by_stop",
    latest_audit_seq: 8,
    steps: [
      ...base.steps.slice(0, 3),
      { state: "delivery_uncertain", audit_seq: 6, audit_hash: hex64, recorded_at: "2026-12-05T10:00:06Z" },
      { state: "interrupted_by_stop", audit_seq: 7, audit_hash: hex64, recorded_at: "2026-12-05T10:00:07Z" },
      { state: "late_acknowledgement", audit_seq: 8, audit_hash: hex64, recorded_at: "2026-12-05T10:00:08Z" },
    ],
  });
  assert.equal(branched.querySelectorAll("circle").length, 8, "5 nœuds principaux + 3 branches");
  assert.equal(branched.getAttribute("viewBox"), "0 0 600 124");
  assert.match(branched.textContent, /Incertaine/);
  assert.match(branched.textContent, /STOP/);
  assert.match(branched.textContent, /Accusé tardif/);
});

test("buildIdentityFooter : 3 pastilles de concordance UI / Dashboard / Gateway", async (t) => {
  const body = installNodes(t);
  const frontend = { version: "0.0.1", build: { id: "build-1", revision: "a".repeat(40) } };
  assert.equal(componentDotState(frontend, { kind: "loading" }), "unknown");
  assert.equal(componentDotState(frontend, { kind: "available", identity: { schema_version: 1, product: "ai-guard", component: "dashboard", version: "0.0.1", build: { id: "build-1", revision: "A".repeat(40) } } }), "match");
  assert.equal(componentDotState(frontend, { kind: "available", identity: { schema_version: 1, product: "ai-guard", component: "gateway", version: "0.0.2", build: { id: "build-1", revision: "a".repeat(40) } } }), "mismatch");

  const statusResp = (component, version) => new Response(JSON.stringify({
    schema_version: 1, product: "ai-guard", component, version, build: { id: "build-1", revision: "a".repeat(40) },
  }), { status: 200, headers: { "content-type": "application/json" } });

  const footer = buildIdentityFooter(frontend, async (url) =>
    url === "/api/v1/status" ? statusResp("dashboard", "0.0.1") : statusResp("gateway", "0.0.2"));
  body.append(footer.node);
  t.after(() => footer.close());
  await new Promise((r) => setTimeout(r, 20));
  const dots = footer.node.querySelectorAll(".build-dot");
  assert.equal(dots.length, 3);
  assert.deepEqual(dots.map((d) => [d.dataset.component, d.dataset.state]), [
    ["Interface", "mismatch"],
    ["Dashboard", "match"],
    ["Gateway", "mismatch"],
  ]);
});

test("Journal & Tendances : bande inline repliée, gridlines/pic SVG, pilules 1-clic, barre cliquable et bouton flottant", async (t) => {
  const body = installNodes(t);
  const ref = { kind: "session", resource_id: sessionId(1) };
  const date = new Date("2026-12-05T10:00:00Z");
  const trendWire = (window) => ({
    version: 1, context_id: "context-a", authorization_version: hex64, window,
    evaluated_at: date.toISOString(), time_basis: "received_at_utc",
    buckets: Array.from({ length: 12 }, (_, i) => ({
      start_at: new Date(+date - (12 - i) * 300_000).toISOString(),
      end_at: new Date(+date - (11 - i) * 300_000).toISOString(),
      coverage: "complete", counts: { allow: i === 2 ? 5 : 0, deny: 0, review: 0, unspecified: 0 },
    })),
    read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: date.toISOString() },
  });

  // Trends idle strip expands on pill click and draws Y gridlines + peak marker without changing <g> count.
  const tView = new JournalTrendsView({ readBudgetStopped: false, journalTrends: async (w) => parseJournalTrends(trendWire(w), w) }, () => {});
  body.append(tView.element);
  t.after(() => tView.close());
  assert.equal(tView.element.dataset.idle, "true");
  tView.element.querySelector('[data-window="6h"]')?.click?.();
  // Select the 6h pill explicitly.
  const pills = tView.element.querySelectorAll(".pill-btn");
  assert.deepEqual(pills.map((p) => p.textContent), ["1h", "6h", "24h", "7j"]);
  pills[0].click();
  await tick();
  assert.equal(tView.element.dataset.idle, "false");
  assert.equal(tView.element.querySelectorAll("g").length, 12);
  assert.equal(tView.element.querySelectorAll("line").length, 3, "3 lignes de grille Y");
  assert.match(tView.element.querySelector("text").textContent, /pic 5/);

  // Clickable journalDecisions callback.
  const clicked = [];
  const fig = journalDecisions([eventOf(1, ref, { decision: "deny" })], false, (d) => clicked.push(d));
  fig.querySelector(".jr-legend-btn").click();
  assert.deepEqual(clicked, ["allow"]);

  // JournalView: no duplicate Relire button, 1-click decision pills filter rows, floating button appears when scrolled.
  let onPage;
  let onStatus;
  const jView = new JournalView({
    reads: {
      readBudgetStopped: false,
      recentEvents: async () => recentPage([eventOf(2, ref, { decision: "allow" }), eventOf(1, ref, { decision: "deny" })]),
      listen: (_sel, signal, pageCb, statusCb) => new Promise((resolve) => {
        onPage = pageCb; onStatus = statusCb;
        signal.addEventListener("abort", () => resolve(), { once: true });
      }),
      journalTrends: async (w) => parseJournalTrends(trendWire(w), w),
    },
    context: { ...context("ctx-j", "personal"), operations: catalogue({ events_read_metadata: own, events_stream: own }) },
    preferences: defaultJournalPreferences(),
    onReviewAccess: () => {},
    onReadStateChange: () => {},
    openWorkers: null,
  });
  body.append(jView.element);
  t.after(() => jView.close());
  assert.equal(jView.element.querySelector('[data-focus-key="jr-reload"]'), null, "aucun bouton Relire en doublon");
  jView.start();
  await tick();
  const decisionPills = () => jView.element.querySelector(".jr-decision-pills").querySelectorAll(".pill-btn");
  const denyPill = decisionPills().find((b) => b.dataset.decision === "deny");
  assert.ok(denyPill);
  denyPill.click();
  assert.equal(jView.element.querySelector("tbody").children.length, 1);
  // Reset back to all and simulate live arrival while scrolled down.
  decisionPills()[0].click();
  const prevScrollY = globalThis.scrollY;
  globalThis.scrollY = 400;
  t.after(() => { globalThis.scrollY = prevScrollY; });
  onStatus("live");
  onPage(recentPage([eventOf(3, ref, { decision: "allow" })]));
  const newPill = jView.element.querySelector('[data-focus-key="jr-new-pill"]');
  assert.equal(newPill.hidden, false);
  assert.match(newPill.textContent, /↑ 1 nouveau/);
});

test("SupervisionView : pas de doublon Actualiser, barres santé cliquables et sous-onglets avec compteurs", async (t) => {
  const body = installNodes(t);
  const id = brokerId(1);
  const view = new SupervisionView({
    reads: {
      readProfiles: { worker_registry: OWNED_WORKER_PROFILE },
      readBudgetStopped: false,
      workers: async () => workersPage([fleetWorker(1, { state: "running" }), fleetWorker(2, { state: "in_doubt" })]),
      brokers: async () => brokersPage([broker({ broker_id: id, state: "current" })]),
      resources: async () => resourcesPage([sessionResource(1)]),
    },
    context: adminContext(undefined, { operations: catalogue({ resources_read: own, workers_read: tenantScope, brokers_read: tenantScope }) }),
    preferences: { ...defaultSupervisionPreferences(), cadence: 0 },
    contextsComplete: () => true,
    onReviewAccess() {}, onAccessDoubt() {}, onReadStateChange() {}, openRegistry() {}, hasRegistry: () => true, openJournal: null,
  });
  body.append(view.element);
  t.after(() => view.close());
  await view.refresh();
  assert.equal(view.element.querySelector('[data-focus-key="sv-refresh"]'), null, "aucun 2e bouton Actualiser");
  assert.equal(view.element.querySelectorAll(".sv-health-card").length, 2, "barres santé Brokers & Workers");

  // Sticky sub-tabs show exact counters and isolate panels on click.
  const workersTab = view.element.querySelector('[data-focus-key="sv-tab-workers"]');
  const brokersTab = view.element.querySelector('[data-focus-key="sv-tab-brokers"]');
  assert.match(workersTab.textContent, /Workers2/);
  assert.match(brokersTab.textContent, /Brokers1/);
  workersTab.click();
  assert.equal(workersTab.getAttribute("aria-selected"), "true");
  const panels = view.element.querySelectorAll(".sv-panel");
  assert.equal(panels.filter((p) => !p.hidden).length, 1);

  // Clicking Workers health pill filters activity.
  const findUncertain = () => view.element.querySelectorAll(".sv-health-pill").find((b) => b.dataset.healthKind === "workers" && b.dataset.healthKey === "uncertain");
  assert.ok(findUncertain());
  findUncertain().click();
  assert.equal(findUncertain().getAttribute("aria-pressed"), "true");
  assert.match(view.element.textContent, /1 worker affiché sur 2 chargés/);
});

test("HumanDashboard : nav groupée, contexte TTL/4 points, Ressources/Événements switch, Brokers 5 col, Workers compacts", async (t) => {
  let dash; t.after(() => dash?.close());
  const ctx = {
    ...context("ctx-full", "administration"),
    capabilities: ["read_metadata", "read_content", "read_broker_registry", "read_worker_registry"],
    operations: catalogue({
      resources_read: tenantScope,
      events_read_metadata: tenantScope,
      events_read_content: tenantScope,
      brokers_read: tenantScope,
      workers_read: tenantScope,
    }),
  };
  const eventViews = [];
  const resItems = [
    { ...resource("sess-1"), resource: { kind: "session", resource_id: "sess-1" }, permissions: { metadata: true, content: true, export: true } },
    { ...resource("ag-1"), resource: { kind: "agent", resource_id: "ag-1" }, permissions: { metadata: true, content: false, export: false } },
  ];
  const root = installNodes(t, { fetch: async (path) => {
    if (path === "/api/v1/human/identity") return Response.json({
      ...identity(),
      read_profiles: { broker_registry: "human_broker_registry_owned_v1", worker_registry: OWNED_WORKER_PROFILE },
      contexts: [ctx],
    });
    if (path.startsWith("/api/v1/human/resources")) return Response.json(page(ctx.id, resItems));
    if (path.startsWith("/api/v1/human/events?")) {
      const view = new URL(path, "http://localhost").searchParams.get("view");
      eventViews.push(view);
      const base = event();
      const ev = { ...base, metadata: { ...base.metadata, resource: { kind: "session", resource_id: "sess-1" } } };
      return Response.json(page(ctx.id, [ev], { view }));
    }
    if (path.startsWith("/api/v1/human/owned/brokers")) return Response.json(ownedBrokerPage([ownedBroker()], { context_id: ctx.id }));
    if (path.startsWith("/api/v1/human/workers")) return Response.json({ ...workerPage([worker()]), context_id: ctx.id });
    assert.fail("Unexpected fetch " + path);
  } });
  dash = new HumanDashboard(root, "fixture-full-ui", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("unexpected logout"));
  await dash.start();

  // Contexts screen: TTL bar, 4-dot matrix, French capability labels, primary CTA.
  assert.equal(root.querySelectorAll(".human-context-dot").length, 4);
  assert.ok(root.querySelector(".human-context-ttl").querySelector("svg"));
  assert.match(root.querySelector('[data-focus-key="context-0"]').className, /button-primary/);
  assert.doesNotMatch(root.textContent, /read_broker_registry/, "pas de snake_case brut sur la carte contexte");

  // Open context -> grouped nav separators, no Événements tab, no redundant .human-context-summary.
  root.querySelector('[data-focus-key="context-0"]').click();
  await tick();
  assert.ok(root.querySelectorAll(".human-nav-sep").length >= 1, "séparateurs de groupes dans la nav");
  assert.equal(root.querySelector('[data-focus-key="human-nav-events"]'), null);
  assert.equal(root.querySelector(".human-context-summary"), null);

  // Resources screen: type SVG strip, type filter pills, M/C/E matrix.
  root.querySelector('[data-focus-key="human-nav-resources"]').click();
  await tick();
  assert.ok(root.querySelectorAll("svg").some((s) => s.getAttribute("class") === "seg-strip-svg"));
  assert.equal(root.querySelectorAll(".human-perm-matrix").length, 2);

  // Open session events -> breadcrumb + in-place segmented Métadonnées | Contenu switch + Decisions SVG bar.
  root.querySelector('[data-focus-key="resource-metadata-0"]').click();
  await tick();
  assert.match(root.querySelector(".human-breadcrumb").textContent, /Ressources \/ Session sess-1/);
  assert.ok(root.querySelector(".jr-distribution").querySelector("svg"), "barre Décisions SVG réutilisée");
  root.querySelector('[data-focus-key="human-view-content"]').click();
  await tick();
  assert.deepEqual(eventViews, ["metadata", "content"]);

  // Brokers screen: 5 columns + lease health SVG bar + no raw snake_case keys in help.
  root.querySelector('[data-focus-key="human-nav-brokers"]').click();
  await tick();
  assert.equal(root.querySelector("thead").querySelectorAll("th").length, 5);
  assert.ok(root.querySelectorAll("svg").some((s) => s.getAttribute("class") === "seg-strip-svg"));
  assert.doesNotMatch(root.textContent, /live_keyset|count_scope|tenant_broker_registry/);

  // Workers screen: status SVG bar + CPU/RAM micro-bars + merged provenance strip.
  root.querySelector('[data-focus-key="human-nav-workers"]').click();
  await tick();
  assert.ok(root.querySelectorAll("svg").some((s) => s.getAttribute("class") === "seg-strip-svg"));
  assert.ok(root.querySelector(".human-worker-bars").querySelector("svg"));
});
