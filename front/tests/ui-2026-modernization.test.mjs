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
import { deliveryStepperSvg, conversationProtocolPreviewSvg } from "../src/session-conversation-view.ts";
import { JournalTrendsView } from "../src/journal-trends-view.ts";
import { parseJournalTrends } from "../src/journal-trends-model.ts";
import { journalDecisions } from "../src/journal-decisions.ts";
import { CommandPalette, fuzzyMatchScore } from "../src/command-palette.ts";
import { bigIntRatio, radialDonut, radialGauge, segmentedBar } from "../src/overview-chart.ts";
import { loginArchitectureSvg, loginHeroSection } from "../src/login-hero.ts";
import { configurationBody, quotaBody, usagePage } from "./admin-fixtures.mjs";
import { brokerIdentity, catalogue, context, event, identity, own, page, resource, secondUuid, tenantScope, uuid, worker, workerIdentity, workerPage } from "./human-fixtures.mjs";
import { ownedBroker, ownedBrokerPage } from "./owned-brokers-fixture.mjs";
import { installNodes } from "./session-dom-fixture.mjs";
import { adminContext, broker, brokerId, brokersPage, eventOf, fleetWorker, recentPage, resourcesPage, sessionId, sessionResource, workersPage } from "./supervision-fixtures.mjs";

register(`data:text/javascript,${encodeURIComponent(`
export async function load(url, ctx, next) {
  if (url.endsWith(".css")) return { format: "module", source: "", shortCircuit: true };
  return next(url, ctx);
}`)}`, import.meta.url);

const { ConfigurationView, UsageView } = await import("../src/admin-views.ts");
const { OverviewView, defaultOverviewPreferences } = await import("../src/overview-view.ts");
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

function assertNoInlineStyles(root, label) {
  for (const node of root.descendants()) {
    assert.equal(node.getAttribute("style"), null, `${label} : aucun attribut style inline autorisé (CSP stricte)`);
  }
}

function hasSvgClass(node, name) {
  return (node.getAttribute("class") ?? "").split(/\s+/).includes(name);
}

test("CommandPalette : ouverture ⌘K/Ctrl+K, filtre flou, navigation clavier, garde d’accès et restitution focus", (t) => {
  let palette;
  t.after(() => palette?.destroy());
  const body = installNodes(t);
  const opener = document.createElement("button");
  const inputField = document.createElement("input");
  body.append(opener, inputField);
  const executed = [];

  palette = new CommandPalette({
    container: body,
    getItems: () => [
      { id: "overview", label: "Vue 360°", group: "Pilotage", glyph: "overview", active: true, keywords: "synthese", run: () => executed.push("overview") },
      { id: "journal", label: "Journal", group: "Pilotage", glyph: "journal", keywords: "audit", run: () => executed.push("journal") },
      { id: "secret-admin", label: "Configuration", group: "Admin", glyph: "config", disabled: true, run: () => executed.push("forbidden") },
      { id: "theme", label: "Basculer le thème clair / sombre", group: "Actions", glyph: "sun", run: () => executed.push("theme") },
    ],
  });

  // Ignored when focus is inside an input element.
  inputField.focus();
  const blockedKey = Object.assign(new Event("keydown"), { metaKey: true, key: "k", preventDefault() {} });
  window.dispatchEvent(blockedKey);
  assert.equal(palette.isOpen, false, "⌘K ignoré dans un champ de saisie");
  assert.equal(body.querySelector("dialog"), null);

  // Opens on Ctrl+K when focus is on a normal button.
  opener.focus();
  const openKey = Object.assign(new Event("keydown"), { ctrlKey: true, key: "k", preventDefault() {} });
  window.dispatchEvent(openKey);
  assert.equal(palette.isOpen, true);
  const dialog = body.querySelector("dialog");
  assert.ok(dialog && dialog.className.includes("cmd-palette"));
  assertNoInlineStyles(dialog, "CommandPalette");

  // Disabled (unauthorized) items are never shown.
  assert.equal(dialog.querySelectorAll(".cmd-option").length, 3);
  assert.doesNotMatch(dialog.textContent, /Configuration/);

  // Live fuzzy filter (diacritic-insensitive).
  assert.ok(fuzzyMatchScore("theme", "Basculer le thème clair / sombre") > 0);
  const input = dialog.querySelector("#cmd-palette-input") ?? dialog.querySelector("input");
  input.value = "jour";
  input.dispatchEvent(new Event("input"));
  assert.equal(dialog.querySelectorAll(".cmd-option").length, 1);
  assert.equal(dialog.querySelector(".cmd-option").dataset.commandId, "journal");

  // Clear filter -> keyboard ArrowDown + Enter executes 2nd option ("journal").
  input.value = "";
  input.dispatchEvent(new Event("input"));
  dialog.dispatchEvent(Object.assign(new Event("keydown"), { key: "ArrowDown", preventDefault() {} }));
  const selected = dialog.querySelectorAll(".cmd-option")[1];
  assert.equal(selected.getAttribute("aria-selected"), "true");
  dialog.dispatchEvent(Object.assign(new Event("keydown"), { key: "Enter", preventDefault() {} }));
  assert.deepEqual(executed, ["journal"]);
  assert.equal(palette.isOpen, false);
  assert.equal(body.querySelector("dialog"), null, "aucun <dialog> résiduel après fermeture");

  // Re-open via API, press Escape -> closes and restores focus cleanly to opener.
  opener.focus();
  palette.open();
  assert.equal(palette.isOpen, true);
  body.querySelector("dialog").dispatchEvent(Object.assign(new Event("keydown"), { key: "Escape", preventDefault() {} }));
  assert.equal(palette.isOpen, false);
  assert.equal(body.querySelector("dialog"), null);
  assert.equal(document.activeElement, opener, "focus restauré sur le déclencheur après Échap");
});

test("radialDonut & radialGauge : SVG natif honnête (normal/warn/danger/vide/inconnu), BigInt et zéro style inline", (t) => {
  const body = installNodes(t);

  // Multi-segment donut
  const donut = radialDonut([
    { key: "allow", label: "Autorisé", count: 75n, tone: "teal" },
    { key: "review", label: "À examiner", count: 15n, tone: "amber" },
    { key: "deny", label: "Refusé", count: 10n, tone: "red" },
  ], "100", "décisions", "Décisions d’audit");
  body.append(donut);
  assert.equal(donut.getAttribute("role"), "img");
  assert.equal(donut.dataset.chart, "radial-donut");
  const arcs = donut.querySelectorAll("circle").filter((c) => hasSvgClass(c, "ov-donut-arc"));
  assert.equal(arcs.length, 3);
  assert.ok(arcs.every((a) => a.getAttribute("stroke-linecap") === "butt"));
  assert.match(donut.textContent, /100/);
  assertNoInlineStyles(donut, "radialDonut");

  // Empty donut renders honest dashed ring
  const emptyDonut = radialDonut([{ key: "allow", label: "Autorisé", count: 0n, tone: "teal" }], "0", "aucune", "Aucune décision");
  body.append(emptyDonut);
  assert.equal(emptyDonut.querySelectorAll("circle").filter((c) => hasSvgClass(c, "ov-donut-arc")).length, 0);
  const emptyCircle = emptyDonut.querySelectorAll("circle").find((c) => hasSvgClass(c, "ov-donut-empty"));
  assert.ok(emptyCircle);
  assert.equal(emptyCircle.dataset.empty, "true");
  assert.equal(emptyCircle.getAttribute("stroke-dasharray"), "4 5");

  // Radial gauges across normal / warn / danger / unknown levels + exact BigInt ratio
  assert.equal(bigIntRatio(9007199254740993n, 18014398509481986n), 0.5);
  assert.equal(bigIntRatio(1n, 0n), null);
  const gNormal = radialGauge(0.4, "Workers", "40 %", "2 / 5", "normal", "Workers 40 %");
  const gWarn = radialGauge(0.75, "CPU", "75 %", "3000 / 4000", "warn", "CPU 75 %");
  const gDanger = radialGauge(0.95, "RAM", "95 %", "15 / 16 Gio", "danger", "RAM 95 %");
  const gUnknown = radialGauge(null, "Durée", "—", "Non accordé", "unknown", "Durée inconnue");
  body.append(gNormal, gWarn, gDanger, gUnknown);
  const normalArc = gNormal.querySelectorAll("path").find((p) => hasSvgClass(p, "ov-gauge-normal"));
  assert.equal(normalArc.getAttribute("pathLength"), "100");
  assert.equal(gWarn.dataset.level, "warn");
  assert.equal(gDanger.dataset.level, "danger");
  const unknownArc = gUnknown.querySelectorAll("path").find((p) => hasSvgClass(p, "ov-gauge-unknown"));
  assert.equal(unknownArc.dataset.empty, "true");
  assertNoInlineStyles(body, "radialGauges");
});

test("Vue 360° Bento 2026 : rail d’alerte en tête, 4 KPI, 3 cartes Bento (donut/jauges/flotte) et ledger intact", async (t) => {
  let view;
  t.after(() => view?.close());
  const body = installNodes(t);
  const ctx = { id: "c".repeat(64), authorization_version: "a".repeat(64), mode: "administration", tenant_id: "A", operations: [] };
  const ready = (data, coverage = "complete_registry") => ({ status: "ready", coverage, data });
  const now = "2026-12-06T11:00:00Z";
  const snap = {
    version: 1, context_id: ctx.id, authorization_version: ctx.authorization_version, mode: "administration",
    evaluated_at: now, period: { window: "24h", from: "2026-12-05T11:00:00Z", to: now }, consistency: "transaction_snapshot",
    sections: {
      resources: ready({ by_kind: { session: "4", agent: "2", sandbox: "1", project: "1" } }, "authorized_selection"),
      decisions: ready({ by_outcome: { allow: "18", review: "2", deny: "1" }, complete: true, oldest_counted_at: null }, "verified_journal"),
      workers: ready({ by_state: { running: "3", in_doubt: "1" }, quota_held: "4", groups: [], groups_complete: true, runtime_inventory: "unknown" }),
      brokers: ready({ by_state: { current: "2", stale: "1", unseen: "0", expired: "0", revoked: "0", clock_uncertain: "0" } }),
      quota: ready({ max_active_workers: "10", held_workers: "4", max_cpu_millis: "8000", held_cpu_millis: "6000", max_memory_bytes: "8589934592", held_memory_bytes: "4294967296" }),
      usage: ready({ allocations: "6", duration_ns: "42000000000", cpu_millicore_nanoseconds: "12000000000" }),
      attention: ready({ by_kind: { worker_in_doubt: "1" }, items: [{ kind: "worker_in_doubt", subject_kind: "worker", subject_id: uuid, at: now }], has_more: false }),
      memberships: ready({ by_state: { active: "5", inactive: "1" }, inactive_accounts: "0" }, "authorized_selection"),
    },
    read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: now },
  };
  const opened = [];
  view = new OverviewView({
    context: ctx,
    preferences: { ...defaultOverviewPreferences(), cadence: 0 },
    read: async () => snap,
    budgetStopped: () => false,
    onAccessDoubt: () => {},
    onReadStateChange: () => {},
    openSubject: (s) => opened.push(`subject:${s.kind}`),
    openLedger: (row) => opened.push(`ledger:${row}`),
    canOpenLedger: () => true,
    openSessions: () => opened.push("sessions"),
  });
  body.append(view.element);
  view.start();
  await tick();

  // Alert rail appears FIRST before the KPI strip and Bento row.
  const bodyChildren = view.element.querySelector(".ov-body").children;
  assert.ok(bodyChildren[0].className.includes("ov-attention-elevated"), "rail d’alerte affiché tout en haut");
  assert.ok(bodyChildren[1].className.includes("ov-kpi-strip"), "bandeau 4 KPI en deuxième position");
  assert.ok(bodyChildren[2].className.includes("ov-bento-grid"), "grille Bento 3 cartes en troisième position");
  assert.ok(bodyChildren[3].className.includes("ov-ledger-panel"), "ledger détaillé préservé dessous");

  // 3 Bento cards: Decisions donut, Quotas 4 radial gauges, Fleet & Resources strips.
  const cards = view.element.querySelectorAll(".ov-bento-card");
  assert.equal(cards.length, 3);
  assert.equal(cards[0].querySelectorAll("svg").find((s) => s.dataset.chart === "radial-donut")?.dataset.chart, "radial-donut");
  assert.equal(cards[1].querySelectorAll("svg").filter((s) => s.dataset.chart === "radial-gauge").length, 4, "4 jauges radiales Workers/CPU/RAM/Durée");
  assert.match(cards[1].textContent, /Hors facturation/);
  assert.equal(cards[2].querySelectorAll("svg").filter((s) => hasSvgClass(s, "seg-strip-svg")).length, 3, "3 bandes Brokers/Workers/Ressources");

  // Bento jump links open exact destinations without colliding with ledgerOpen dataset.
  cards[0].querySelector('[data-focus-key="ov-bento-open-decisions"]').click();
  cards[2].querySelector('[data-focus-key="ov-bento-open-sessions"]').click();
  assert.deepEqual(opened, ["ledger:decisions", "sessions"]);
  assertNoInlineStyles(view.element, "OverviewView Bento");
});

test("Journal 196px Y-ticks + accents décision, Login SVG architectural, Bezier stepper, Supervision donuts et Integrity gauge", async (t) => {
  let tView, jView, svView, cView;
  t.after(() => { cView?.close(); svView?.close(); jView?.close(); tView?.close(); });
  const body = installNodes(t);

  // 1. Login architectural hero SVG
  const hero = loginHeroSection();
  const archSvg = loginArchitectureSvg();
  body.append(hero, archSvg);
  assert.equal(archSvg.dataset.archDiagram, "isolation-chain");
  assert.match(archSvg.textContent, /Identité.*Contrôle.*Sandbox.*Audit/);
  assert.ok(archSvg.querySelectorAll("rect").some((r) => hasSvgClass(r, "login-arch-citron")), "accent citron OVPT présent");
  assertNoInlineStyles(hero, "loginHeroSection");

  // 2. Conversation v2 Bezier branch curves (Q command)
  const branched = deliveryStepperSvg({
    operation_id: uuid, message_id: secondUuid, input_epoch: 1, body_sha256: hex64, body_bytes: 16,
    latest_state: "interrupted_by_stop", latest_audit_seq: 6,
    steps: [
      { state: "queued", audit_seq: 1, audit_hash: hex64, recorded_at: "2026-12-06T10:00:01Z" },
      { state: "transmitted", audit_seq: 2, audit_hash: hex64, recorded_at: "2026-12-06T10:00:02Z" },
      { state: "delivery_uncertain", audit_seq: 3, audit_hash: hex64, recorded_at: "2026-12-06T10:00:03Z" },
      { state: "interrupted_by_stop", audit_seq: 4, audit_hash: hex64, recorded_at: "2026-12-06T10:00:04Z" },
    ],
  });
  const branchPaths = branched.querySelectorAll("path").filter((p) => hasSvgClass(p, "sc-step-branch-line"));
  assert.equal(branchPaths.length, 2);
  assert.ok(branchPaths.every((p) => p.getAttribute("d").includes("Q")), "courbes de Bézier quadratiques sur les branches");

  // 3. Journal 196px SVG Y-axis ticks & decision row data-decision accents
  const ref = { kind: "session", resource_id: sessionId(1) };
  const date = new Date("2026-12-06T10:00:00Z");
  const trendWire = {
    version: 1, context_id: "context-a", authorization_version: hex64, window: "1h",
    evaluated_at: date.toISOString(), time_basis: "received_at_utc",
    buckets: Array.from({ length: 12 }, (_, i) => ({
      start_at: new Date(+date - (12 - i) * 300_000).toISOString(),
      end_at: new Date(+date - (11 - i) * 300_000).toISOString(),
      coverage: "complete", counts: { allow: i === 3 ? 6 : 0, deny: i === 3 ? 2 : 0, review: 0, unspecified: 0 },
    })),
    read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: date.toISOString() },
  };
  tView = new JournalTrendsView({ readBudgetStopped: false, journalTrends: async () => parseJournalTrends(trendWire, "1h") }, () => {});
  body.append(tView.element);
  await tView.read();
  assert.equal(tView.element.querySelector("svg").dataset.trendChart, "stacked-196");
  const yTicks = tView.element.querySelectorAll("text").filter((n) => hasSvgClass(n, "jr-trend-ytick")).map((n) => n.textContent);
  assert.deepEqual(yTicks, ["8", "4", "0"], "graduations Y 100% / 50% / 0");
  tView.element.querySelectorAll("g")[3].dispatchEvent(new Event("focus"));
  assert.match(tView.element.querySelector(".jr-trend-detail").textContent, /Total 8.*Autorisés 6.*Refusés 2/);

  jView = new JournalView({
    reads: {
      readBudgetStopped: false,
      recentEvents: async () => recentPage([
        eventOf(1, ref, { decision: "allow" }),
        eventOf(2, ref, { decision: "review" }),
        eventOf(3, ref, { decision: "deny" }),
      ]),
      listen: (_s, signal) => new Promise((resolve) => signal.addEventListener("abort", () => resolve(), { once: true })),
      journalTrends: async () => parseJournalTrends(trendWire, "1h"),
    },
    context: { ...context("ctx-j2", "personal"), operations: catalogue({ events_read_metadata: own, events_stream: own }) },
    preferences: defaultJournalPreferences(),
    onReviewAccess: () => {}, onReadStateChange: () => {}, openWorkers: null,
  });
  body.append(jView.element);
  jView.start();
  await tick();
  const decisions = jView.element.querySelector("tbody").querySelectorAll("tr").map((tr) => tr.dataset.decision);
  assert.deepEqual(decisions, ["allow", "review", "deny"], "accents décision sur les lignes du Journal");

  // 4. Supervision health cards pair compact radialDonut + pills
  svView = new SupervisionView({
    reads: {
      readProfiles: { worker_registry: OWNED_WORKER_PROFILE }, readBudgetStopped: false,
      workers: async () => workersPage([fleetWorker(1, { state: "running" })]),
      brokers: async () => brokersPage([broker({ broker_id: brokerId(1), state: "current" })]),
      resources: async () => resourcesPage([sessionResource(1)]),
    },
    context: adminContext(undefined, { operations: catalogue({ resources_read: own, workers_read: tenantScope, brokers_read: tenantScope }) }),
    preferences: { ...defaultSupervisionPreferences(), cadence: 0 },
    contextsComplete: () => true,
    onReviewAccess() {}, onAccessDoubt() {}, onReadStateChange() {}, openRegistry() {}, hasRegistry: () => true, openJournal: null,
  });
  body.append(svView.element);
  await svView.refresh();
  assert.equal(svView.element.querySelectorAll("svg").filter((s) => hasSvgClass(s, "ov-donut-compact")).length, 2, "mini-donuts Brokers & Workers en Supervision");

  // 5. Configuration Integrity card renders radialGauge + shield
  cView = new ConfigurationView({
    context: { ...context("ctx-adm2", "administration"), operations: catalogue({ configuration_read: tenantScope }) },
    budgetStopped: () => false, onAccessDoubt: () => {}, onReadStateChange: () => {},
    read: async () => configurationBody("ctx-adm2"),
    integrity: async () => parseHumanIntegrity(integrityBody(), { tenantId: "tenant-a" }),
  });
  body.append(cView.element);
  cView.start();
  await tick();
  cView.element.querySelector('[data-focus-key="ov-verify-integrity"]').click();
  await tick();
  assert.ok(cView.element.querySelectorAll("svg").some((s) => s.dataset.chart === "radial-gauge"), "jauge radiale Base vivante rendue");
  assert.equal(cView.element.querySelector(".ov-integrity-shield").dataset.tone, "teal");
  assertNoInlineStyles(body, "2026 modernization suite");
});

test("HumanDashboard : icônes sur chaque onglet, pastille contexte actif et palette ⌘K branchée", async (t) => {
  let dash; t.after(() => dash?.close());
  const ctx = {
    ...context("ctx-shell", "administration"),
    operations: catalogue({ resources_read: tenantScope, workers_read: tenantScope, configuration_read: tenantScope }),
  };
  let themeClicks = 0;
  const root = installNodes(t, { fetch: async (path) => {
    if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [ctx] });
    if (path.startsWith("/api/v1/human/resources")) return Response.json(page(ctx.id, []));
    if (path.startsWith("/api/v1/human/workers")) return Response.json({ ...workerPage([]), context_id: ctx.id });
    if (path === "/api/v1/human/admin/configuration") return Response.json(configurationBody(ctx.id));
    assert.fail("Unexpected fetch " + path);
  } });
  dash = new HumanDashboard(root, "fixture-shell-2026", {
    brand: () => document.createElement("span"),
    themeButton: () => {
      const btn = document.createElement("button");
      btn.addEventListener("click", () => { themeClicks++; });
      return btn;
    },
  }, () => assert.fail("unexpected logout"));
  await dash.start();
  root.querySelector('[data-focus-key="context-0"]').click();
  await tick();

  // Every nav tab contains a 16px SVG icon while preserving exact textContent.
  const tabs = root.querySelectorAll(".human-tab");
  assert.ok(tabs.length >= 4);
  assert.ok(tabs.every((tab) => tab.querySelector("svg") !== null), "chaque onglet porte son icône SVG");

  // Topbar context pill & ⌘K trigger present.
  assert.ok(root.querySelector('[data-focus-key="human-context-pill"]'));
  const cmdTrigger = root.querySelector('[data-focus-key="human-cmd-palette"]');
  assert.ok(cmdTrigger);
  cmdTrigger.click();
  const paletteDialog = root.querySelector("dialog");
  assert.ok(paletteDialog && paletteDialog.className.includes("cmd-palette"));
  // Authorized destination "Configuration" is listed; unauthorized "Brokers" is absent.
  assert.match(paletteDialog.textContent, /Configuration/);
  assert.doesNotMatch(paletteDialog.textContent, /Brokers/);
  // Trigger theme toggle quick action via palette option.
  paletteDialog.querySelectorAll(".cmd-option").find((btn) => btn.dataset.commandId === "action-theme").click();
  assert.equal(themeClicks, 1);
  assert.equal(root.querySelector("dialog"), null);
  assertNoInlineStyles(root, "HumanDashboard 2026 shell");
});

test("Wave 3 pixel polish : jauge hors arc, intégrité en tête, valeurs formatées, barres vides, pilule Sans avis, aperçu v2 et jauges Usage", async (t) => {
  let cView, uView, oView, jView;
  t.after(() => { cView?.close(); uView?.close(); oView?.close(); jView?.close(); });
  const body = installNodes(t);

  // 1. radialGauge places only value inside SVG and full label below in HTML .ov-gauge-label
  const gauge = radialGauge(1, "Base vivante", "100%", "80 / 80", "normal", "Base vivante 100%");
  body.append(gauge);
  assert.equal(gauge.querySelector("svg").querySelectorAll("text").length, 1, "seule la valeur reste dans l’arc SVG");
  assert.equal(gauge.querySelector(".ov-gauge-label").textContent, "Base vivante");

  // 2. segmentedBar with 0 total renders honest empty track (data-empty=true, .seg-empty)
  const emptyBar = segmentedBar("Vide", [{ key: "a", label: "A", count: 0n, tone: "teal" }], 6);
  body.append(emptyBar);
  assert.equal(emptyBar.dataset.empty, "true");
  assert.ok(hasSvgClass(emptyBar.querySelector("rect"), "seg-empty"));

  // 3. ConfigurationView: integrity card FIRST at top + formatted enum badges + raw toggle
  const adminCtx = { ...context("ctx-w3", "administration"), operations: catalogue({ configuration_read: tenantScope, quota_read: tenantScope, usage_read: tenantScope }) };
  cView = new ConfigurationView({
    context: adminCtx,
    budgetStopped: () => false, onAccessDoubt: () => {}, onReadStateChange: () => {},
    read: async () => configurationBody("ctx-w3", {
      entries: [
        { axis: "storage", key: "backend", value: "sqlite", provenance: "configured" },
        { axis: "identity", key: "oidc_transport", value: "not_applicable", provenance: "default" },
        { axis: "identity", key: "oidc", value: "enabled", provenance: "configured" },
      ],
    }),
    integrity: async () => parseHumanIntegrity(integrityBody(), { tenantId: "tenant-a" }),
  });
  body.append(cView.element);
  cView.start();
  await tick();
  const cChildren = cView.element.querySelector(".ov-body").children;
  assert.ok(cChildren[0].className.includes("ov-integrity-card"), "la carte Intégrité d’audit est tout en haut de Configuration");
  assert.match(cView.element.textContent, /Non applicable/);
  assert.match(cView.element.textContent, /Activé/);
  assert.match(cView.element.textContent, /SQLite/);
  const rawValues = cView.element.querySelectorAll(".ov-raw-value");
  assert.ok(rawValues.length === 3 && rawValues.every((n) => n.hidden === true));
  const toggleKeys = cView.element.querySelector("input");
  toggleKeys.checked = true;
  toggleKeys.dispatchEvent(new Event("change"));
  assert.ok(cView.element.querySelectorAll(".ov-raw-value").every((n) => n.hidden === false));

  // 4. UsageView renders 4 radialGauge SVG meters while preserving .ov-quota-meter strong
  uView = new UsageView({
    context: adminCtx,
    budgetStopped: () => false, onAccessDoubt: () => {}, onReadStateChange: () => {}, focusRefresh: () => {},
    quota: async () => quotaBody("ctx-w3"),
    usage: async () => usagePage("ctx-w3"),
  });
  body.append(uView.element);
  uView.start();
  await tick();
  assert.equal(uView.element.querySelectorAll("svg").filter((s) => s.dataset.chart === "radial-gauge").length, 4, "4 jauges radiales dans Quotas et usage");
  assert.equal(uView.element.querySelector(".ov-quota-meter").querySelector("strong").textContent, "2");

  // 5. OverviewView: tight % unit, 4+ zero states collapsed in <details>, ledger chips with arrow
  const now = "2026-12-06T12:00:00Z";
  const ready = (data, coverage = "complete_registry") => ({ status: "ready", coverage, data });
  oView = new OverviewView({
    context: adminCtx,
    preferences: { ...defaultOverviewPreferences(), cadence: 0 },
    read: async () => ({
      version: 1, context_id: adminCtx.id, authorization_version: adminCtx.authorization_version, mode: "administration",
      evaluated_at: now, period: { window: "24h", from: "2026-12-05T12:00:00Z", to: now }, consistency: "transaction_snapshot",
      sections: {
        resources: ready({ by_kind: { session: "0", agent: "0", sandbox: "0", project: "0" } }, "authorized_selection"),
        decisions: ready({ by_outcome: { allow: "0", review: "0", deny: "0" }, complete: true, oldest_counted_at: null }, "verified_journal"),
        workers: ready({ by_state: { reserved: "0", preparing: "0", created: "0", start_issued: "0", running: "0", stopping: "0", terminal: "0" }, quota_held: "0", groups: [], groups_complete: true, runtime_inventory: "unknown" }),
        brokers: ready({ by_state: { unseen: "0", current: "0", stale: "0", expired: "0", revoked: "0", clock_uncertain: "0" } }),
        quota: ready({ max_active_workers: "100", held_workers: "0", max_cpu_millis: "1000", held_cpu_millis: "0", max_memory_bytes: "1073741824", held_memory_bytes: "0" }),
        usage: ready({ allocations: "0", duration_ns: "0", cpu_millicore_nanoseconds: "0" }),
        attention: ready({ by_kind: {}, items: [], has_more: false }),
        memberships: ready({ by_state: { active: "1", inactive: "0" }, inactive_accounts: "0" }, "authorized_selection"),
      },
      read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: now },
    }),
    budgetStopped: () => false, onAccessDoubt: () => {}, onReadStateChange: () => {},
    openSubject: null, openLedger: () => {}, canOpenLedger: () => true,
  });
  body.append(oView.element);
  oView.start();
  await tick();
  assert.equal(oView.element.querySelector(".ov-kpi-unit").textContent, "%");
  assert.ok(oView.element.querySelector(".ov-zero-disclosure"), "4+ états à zéro repliés dans un <details>");
  assert.ok(oView.element.querySelector(".ov-ledger-chip"), "liens du ledger stylés en puces avec flèche");

  // 6. JournalView: "Sans avis" compact pill with accessible aria-label="Décision non fournie"
  const ref = { kind: "session", resource_id: sessionId(1) };
  jView = new JournalView({
    reads: {
      readBudgetStopped: false,
      recentEvents: async () => recentPage([eventOf(1, ref, { decision: null })]),
      listen: (_s, signal) => new Promise((resolve) => signal.addEventListener("abort", () => resolve(), { once: true })),
      journalTrends: async () => assert.fail("unused"),
    },
    context: { ...context("ctx-jw3", "personal"), operations: catalogue({ events_read_metadata: own, events_stream: own }) },
    preferences: defaultJournalPreferences(),
    onReviewAccess: () => {}, onReadStateChange: () => {}, openWorkers: null,
  });
  body.append(jView.element);
  const nonePill = jView.element.querySelector(".jr-decision-pills").querySelectorAll(".pill-btn").find((b) => b.dataset.decision === "none");
  assert.equal(nonePill.textContent, "Sans avis");
  assert.equal(nonePill.getAttribute("aria-label"), "Décision non fournie");

  // 7. Conversation v2 idle 5-stage preview SVG + BuildIdentityFooter separator
  const preview = conversationProtocolPreviewSvg();
  body.append(preview);
  assert.equal(preview.dataset.svgPreview, "conversation-v2-idle");
  assert.equal(preview.querySelectorAll("circle").length, 5);
  assert.match(preview.textContent, /En file.*Émission.*Transmis.*Acquitté.*Résultat/);

  const footer = buildIdentityFooter({ version: "0.0.1", build: { id: null, revision: null } }, async () => new Response(null, { status: 404 }));
  body.append(footer.node);
  t.after(() => footer.close());
  assert.equal(footer.node.querySelector(".build-summary-sep").textContent, "·");
  assertNoInlineStyles(body, "Wave 3 pixel polish");
});
