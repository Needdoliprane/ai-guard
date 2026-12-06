// Regression tests covering Lane A3 UI / UX / A11y fixes:
// 07-001, 07-002, 07-003, 07-004, 07-005/08-003, 07-006/07-017, 07-009/08-005/07-013,
// 07-012, 07-014, 07-029, 06-002, 08-001, 08-002, 08-004, 08-006, 08-008, 08-010.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { register } from "node:module";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { HumanApiError } from "../src/human-api.ts";
import { formatContextRemaining, isolateBidiText, translateControlMessage } from "../src/human-messages.ts";
import { targetReferenceProblems } from "../src/session-launch-model.ts";
import { SessionLaunchJourney } from "../src/session-launch-flow.ts";
import { SessionLaunchView } from "../src/session-launch-view.ts";
import { JournalStore } from "../src/journal-store.ts";
import { discoveryRequestAllowed, readDiscoveryConfig } from "./browser_oidc_live.mjs";
import { requestAllowed, readRefreshConfig } from "./browser_oidc_refresh.mjs";
import { catalogue, context, errorResponse, identity, own, secondUuid, tenantScope, uuid, worker, workerIdentity, workerObservation, workerPage } from "./human-fixtures.mjs";
import { configurationBody, membership, membershipPage, membershipReceipt, quotaBody, usagePage } from "./admin-fixtures.mjs";
import { installNodes } from "./session-dom-fixture.mjs";
import { eventOf, recentPage, sessionId } from "./supervision-fixtures.mjs";

register(`data:text/javascript,${encodeURIComponent(`
export async function load(url, ctx, next) {
  if (url.endsWith(".css")) return { format: "module", source: "", shortCircuit: true };
  return next(url, ctx);
}`)}`, import.meta.url);

const { ConfigurationView, MembershipsView } = await import("../src/admin-views.ts");
const { OverviewView, defaultOverviewPreferences } = await import("../src/overview-view.ts");
const { MembershipEditor, GrantEditor } = await import("../src/delegation-views.ts");
const { JournalView, defaultJournalPreferences } = await import("../src/journal-view.ts");
const { HumanDashboard } = await import("../src/human-view.ts");

const frontPath = (rel) => fileURLToPath(new URL(`../${rel}`, import.meta.url));
const readText = (rel) => readFileSync(frontPath(rel), "utf8");
const tick = () => new Promise((resolve) => setImmediate(resolve));

function relativeLuminance(hex) {
  const n = parseInt(hex.slice(1), 16);
  const channels = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}
function contrast(a, b) {
  const l1 = relativeLuminance(a), l2 = relativeLuminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test("08-005 / 07-009 / 07-013 : contrastes WCAG >= 3:1 en thème clair et surfaces sombres neutres", () => {
  const theme = readText("src/theme.css");
  const lightBlock = theme.split(':root[data-theme="dark"]')[0];
  const darkBlock = theme.split(':root[data-theme="dark"]')[1];
  const token = (block, name) => {
    const m = block.match(new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`));
    assert.ok(m, `token --${name} présent`);
    return m[1].toLowerCase();
  };
  const lightBg = token(lightBlock, "bg");
  const lightBorder = token(lightBlock, "line-strong");
  assert.ok(contrast(lightBorder, lightBg) >= 3.0, `contraste bordure claire ${contrast(lightBorder, lightBg).toFixed(2)} >= 3.0`);

  for (const [name, expected] of [["bg", "#0b0b0b"], ["nav", "#171717"], ["surface", "#181818"], ["surface-alt", "#202020"], ["line", "#4a4a4a"]]) {
    const value = token(darkBlock, name);
    assert.equal(value, expected, `thème sombre --${name}`);
    // Verify pure neutral gray (zero muddy olive tint: R === G === B).
    assert.equal(value.slice(1, 3), value.slice(3, 5), `--${name} neutre`);
    assert.equal(value.slice(3, 5), value.slice(5, 7), `--${name} neutre`);
  }
});

test("07-001 / 07-002 / 07-003 / 07-004 / 07-006 / 07-012 / 07-017 : règles CSS responsive, tableaux et barres mobiles", () => {
  const style = readText("src/style.css");
  const human = readText("src/human.css");
  const overview = readText("src/overview.css");
  const supervision = readText("src/supervision.css");

  // An operator-supplied OIDC provider label can contain 128 unbroken characters.
  const ssoButton = style.match(/\.login-sso-connect\s*\{([^}]*)\}/)?.[1] ?? "";
  assert.match(ssoButton, /white-space:\s*normal/);
  assert.match(ssoButton, /overflow-wrap:\s*anywhere/);

  // 07-001: no blanket overflow-wrap: anywhere on .human-page; nowrap on thead th; mobile cards for .ov-groups.
  assert.doesNotMatch(human, /\.human-page\s*\{[^}]*overflow-wrap\s*:\s*anywhere/);
  assert.match(overview, /\.ov-groups thead th\s*\{[^}]*white-space:\s*nowrap/);
  assert.match(overview, /\.ov-groups-memberships th:nth-child\(2\)/);
  assert.match(overview, /\.ov-groups td::before\s*\{\s*content:\s*attr\(data-label\)/);

  // 07-002 + 07-012: block caption on mobile + focus-visible on .ov-scroll.
  assert.match(overview, /\.ov-ledger caption:not\(\.sr-only\)\s*\{\s*display:\s*block;\s*width:\s*100%;\s*\}/);
  assert.match(overview, /\.ov-scroll:focus-visible\s*\{[^}]*outline:/);

  // 07-003: journal table defines explicit widths for all 6 columns including col 4, and cards up to 1100px.
  assert.match(supervision, /\.sv-table-journal th:nth-child\(4\)\s*\{\s*width:\s*19%;\s*\}/);
  assert.match(supervision, /@media\s*\(max-width:\s*1100px\)[\s\S]*\.sv-table-journal/);
  assert.match(supervision, /\.sv-table td \.badge,\s*\.sv-table td \.button\s*\{\s*white-space:\s*nowrap;\s*\}/);
  assert.match(supervision, /#sv-worker-order\s*\{[^}]*padding-inline-end:/);
  assert.match(supervision, /\.sv-field:has\(#sv-worker-order\)\s*\{[^}]*grid-column:\s*1\s*\/\s*-1/);

  // 07-004: nowrap on table buttons/badges, min-widths for État & Détail, flex: none on info-strip button at all widths.
  assert.match(human, /\.human-page td \.button,\s*\.human-page td \.badge\s*\{\s*white-space:\s*nowrap;\s*\}/);
  assert.match(human, /\.human-broker-table th:nth-child\(2\),\s*\.human-broker-table td:nth-child\(2\)\s*\{\s*min-width:\s*150px;\s*\}/);
  assert.match(human, /\.human-broker-table th:last-child,\s*\.human-broker-table td:last-child\s*\{\s*min-width:\s*120px;\s*\}/);
  assert.match(style, /\.info-strip \.button\s*\{\s*flex:\s*none;\s*\}/);

  // 07-006 + 07-017: max-height: 600px applies without min-width: 741px restriction, static topbar, compact dock height shared by both layers.
  assert.doesNotMatch(style, /@media\s*\(max-height:\s*600px\)\s*and\s*\(min-width:\s*741px\)/);
  assert.match(style, /@media\s*\(max-height:\s*600px\)\s*\{[\s\S]*\.topbar\s*\{\s*position:\s*static;/);
  assert.match(style, /@media\s*\(max-width:\s*740px\)\s*\{[\s\S]*\.topbar\s*\{\s*position:\s*static;/);
  assert.match(human, /@media\s*\(max-height:\s*600px\)\s*\{[\s\S]*\.human-toolbar\s*\{\s*position:\s*static;/);
  assert.match(style, /--dock-height:\s*64px;/);
  assert.match(human, /\.human-shell \{ --dock-height: 64px;/);
  assert.doesNotMatch(style, /\.control-dock/);
  assert.match(style, /bdi\s*\{\s*unicode-bidi:\s*isolate;\s*\}/);
});

test("07-001 / 07-002 / 07-012 / 06-002 : régions .ov-scroll focalisables, titres hors scroller, data-label et <bdi>", async (t) => {
  const body = installNodes(t);
  const ctx = { ...context("c".repeat(64), "administration"), operations: catalogue() };

  // MembershipsView with RTL/bidi override display_name.
  const pageData = membershipPage("c".repeat(64));
  pageData.items[0].display_name = "Alice \u202eAdmin";
  const mView = new MembershipsView({
    context: ctx,
    budgetStopped: () => false,
    onAccessDoubt: () => {},
    onReadStateChange: () => {},
    read: async () => pageData,
    change: null,
  });
  body.append(mView.element);
  mView.start();
  await tick();
  const mScroll = mView.element.querySelector(".ov-scroll");
  assert.equal(mScroll.tabIndex, 0);
  assert.equal(mScroll.getAttribute("role"), "region");
  assert.ok(mScroll.getAttribute("aria-label"));
  const mHeading = mView.element.querySelector("h2");
  assert.ok(mHeading && !mScroll.contains(mHeading), "le titre visible est hors du conteneur .ov-scroll");
  assert.equal(mScroll.querySelector("caption").className, "sr-only");
  const cells = mScroll.querySelectorAll("td");
  assert.deepEqual(cells.map((td) => td.dataset.label), ["Compte", "Appartenance", "Capacités", "Action"], "chaque cellule porte son libellé mobile");
  const bdiNode = mScroll.querySelector("bdi");
  assert.ok(bdiNode && bdiNode.textContent === "Alice \u202eAdmin", "display_name isolé dans <bdi>");
  mView.close();

  // ConfigurationView: heading outside .ov-scroll, region focusable.
  const cView = new ConfigurationView({
    context: ctx,
    budgetStopped: () => false,
    onAccessDoubt: () => {},
    onReadStateChange: () => {},
    read: async () => configurationBody("c".repeat(64)),
  });
  body.append(cView.element);
  cView.start();
  await tick();
  const cScroll = cView.element.querySelector(".ov-scroll");
  assert.equal(cScroll.tabIndex, 0);
  assert.equal(cScroll.getAttribute("role"), "region");
  assert.ok(cView.element.querySelector("h2") && !cScroll.contains(cView.element.querySelector("h2")));
  cView.close();

  // MembershipEditor & GrantEditor bidi isolation.
  const editor = new MembershipEditor({
    context: ctx,
    membership: pageData.items[0],
    send: async () => assert.fail("no send"),
    onApplied: () => {},
    onStale: () => {},
    onRefused: () => {},
    onClosed: () => {},
  });
  editor.open();
  assert.ok(editor.dialog.querySelector("bdi")?.textContent === "Alice \u202eAdmin");
  editor.close();

  const grantEditor = new GrantEditor({
    context: ctx,
    self: { kind: "human_local", installation_id: uuid, account_id: secondUuid },
    resource: { kind: "session", resource_id: secondUuid },
    read: async () => ({
      version: 1, context_id: ctx.id, authorization_version: ctx.authorization_version,
      resource: { kind: "session", resource_id: secondUuid },
      owner: { kind: "human_local", installation_id: uuid, account_id: uuid },
      owner_display_name: "Owner \u202eRTL",
      active: true, revision: "1", evaluated_at: "2026-12-01T12:00:00Z",
      shares: [{ principal: { kind: "human_local", installation_id: uuid, account_id: "33333333-3333-4333-8333-333333333333" }, display_name: "Share \u202eRTL", permissions: ["metadata"] }],
      read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: "2026-12-01T12:00:00Z" },
    }),
    members: async () => pageData,
    send: async () => assert.fail("no send"),
    onApplied: () => {},
    onRefused: () => {},
    onClosed: () => {},
  });
  grantEditor.open();
  await tick();
  const grantBdis = grantEditor.dialog.querySelectorAll("bdi").map((n) => n.textContent);
  assert.ok(grantBdis.includes("Owner \u202eRTL"));
  assert.ok(grantBdis.includes("Share \u202eRTL"));
  assert.equal(isolateBidiText("Org"), "\u2068Org\u2069");
  grantEditor.close();
});

test("07-005 / 08-003 : traduction française des motifs serveur et décompte d’expiration", () => {
  assert.equal(translateControlMessage("Select a current authorized context."), "Choisissez un contexte autorisé en cours de validité.");
  assert.equal(translateControlMessage("The selected human source coverage is unavailable."), "La couverture de la source humaine sélectionnée est indisponible.");
  assert.equal(translateControlMessage("The retained source is busy. Retry the same request."), "La source est temporairement occupée. Réessayez la même demande.");
  assert.equal(translateControlMessage("This context does not permit stopping a session."), "Ce contexte ne permet pas d’arrêter cette session.");
  assert.equal(translateControlMessage("Message français déjà localisé."), "Message français déjà localisé.");

  const now = Date.UTC(2026, 11, 3, 12, 0, 0);
  assert.deepEqual(formatContextRemaining(new Date(now + 150_000).toISOString(), now), { label: "Expire dans 2\u00a0min 30\u00a0s", urgent: false, expired: false });
  assert.deepEqual(formatContextRemaining(new Date(now + 45_000).toISOString(), now), { label: "Expire dans 45\u00a0s", urgent: true, expired: false });
  assert.deepEqual(formatContextRemaining(new Date(now - 1_000).toISOString(), now), { label: "Contexte expiré", urgent: true, expired: true });
});

test("07-029 : HTTP 502/503 (même contact_operator) et coupure réseau du direct basculent en reconnexion avec Reconnecter maintenant", async (t) => {
  const body = installNodes(t);
  let seq = 0;
  const timers = new Map();
  const clock = {
    now: () => 5_000_000,
    visible: () => true,
    setTimer: (run, ms) => { timers.set(++seq, { run, ms }); return seq; },
    clearTimer: (id) => { timers.delete(id); },
  };
  const streams = [];
  const reads = {
    readBudgetStopped: false,
    recentEvents: async () => recentPage([eventOf(10, { kind: "session", resource_id: sessionId(1) })]),
    listen: (selection, signal, onPage, onStatus) => new Promise((resolve, reject) => {
      streams.push({ selection, signal, onPage, onStatus, reject });
      signal.addEventListener("abort", () => resolve(), { once: true });
    }),
  };
  const store = new JournalStore(reads, clock, () => {});
  await store.open();
  streams[0].onStatus("live");
  // HTTP 502 with contact_operator must retry, NOT mark permanent refused.
  streams[0].reject(new HumanApiError(502, "identity_unavailable", "The human gateway is unavailable.", "contact_operator"));
  await tick();
  assert.equal(store.state.live, "retrying");
  assert.match(store.state.liveMessage, /Connexion au contrôle interrompue/);
  assert.equal(timers.size, 1);

  // Explicit reconnectLive() cancels timer and immediately reopens stream.
  store.reconnectLive();
  assert.equal(timers.size, 0);
  assert.equal(streams.length, 2);

  // Transport TypeError also enters bounded retrying.
  streams[1].reject(new TypeError("Failed to fetch"));
  await tick();
  assert.equal(store.state.live, "retrying");
  assert.match(store.state.liveMessage, /Connexion au contrôle interrompue/);
  store.close();

  // Drive the same timers and button as the JournalView on screen.
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const viewStreams = [];
  let pageReads = 0;
  const viewReads = {
    readBudgetStopped: false,
    recentEvents: async () => {
      pageReads++;
      return recentPage([eventOf(11, { kind: "session", resource_id: sessionId(1) })]);
    },
    listen: (selection, signal, _onPage, onStatus) => new Promise((resolve, reject) => {
      viewStreams.push({ selection, onStatus, reject });
      signal.addEventListener("abort", () => resolve(), { once: true });
    }),
  };
  const jView = new JournalView({
    reads: viewReads,
    context: { ...context("ctx-j", "personal"), operations: catalogue({ events_read_metadata: own, events_stream: own }) },
    preferences: defaultJournalPreferences(),
    onReviewAccess: () => {},
    onReadStateChange: () => {},
    openWorkers: null,
  });
  body.append(jView.element);
  t.after(() => jView.close());
  jView.start();
  await tick();
  viewStreams[0].reject(new HumanApiError(503, "identity_unavailable", "The human gateway is unavailable.", "contact_operator"));
  await tick();
  const reconnect = jView.element.querySelector('[data-focus-key="jr-reconnect"]');
  assert.ok(reconnect && reconnect.textContent === "Reconnecter maintenant", "bouton Reconnecter maintenant affiché");
  reconnect.click();
  assert.equal(viewStreams.length, 2, "clic Reconnecter maintenant rouvre immédiatement le flux");

  const sources = jView.element.querySelector(".sv-sources");
  const unavailable = () => new HumanApiError(503, "identity_unavailable", "The human gateway is unavailable.", "contact_operator");
  for (const delay of [1000, 2000, 4000, 8000, 16000, 30000]) {
    const before = viewStreams.length;
    viewStreams.at(-1).reject(unavailable());
    await tick();
    assert.match(sources.textContent, /nouvelle tentative automatique/i);
    t.mock.timers.tick(delay);
    assert.equal(viewStreams.length, before + 1);
  }
  viewStreams.at(-1).reject(unavailable());
  await tick();
  assert.match(sources.textContent, /après 6 tentatives/);
  assert.doesNotMatch(sources.textContent, /nouvelle tentative automatique/i);
  assert.match(sources.textContent, /Reconnecter maintenant/);
  const exhausted = viewStreams.length;
  t.mock.timers.tick(120_000);
  await tick();
  assert.equal(viewStreams.length, exhausted, "le navigateur ne relance plus le direct tout seul");

  jView.element.querySelector('[data-focus-key="jr-reconnect"]').click();
  assert.equal(viewStreams.length, exhausted + 1);
  assert.equal(viewStreams.at(-1).selection.cursor, viewStreams[0].selection.cursor);
  assert.equal(pageReads, 1, "la reprise manuelle conserve la page et sa position");
  viewStreams.at(-1).onStatus("live");
  assert.match(sources.textContent, /Direct connecté/);
  assert.doesNotMatch(sources.textContent, /après 6 tentatives/);
});

test("08-001 / 08-002 / 08-004 / 08-006 / 08-008 : formulaire <form>, labels/a11y, focus, copie honnête et préservation operation_id", async (t) => {
  const body = installNodes(t);
  assert.deepEqual(targetReferenceProblems("", ""), ["target", "revision"]);
  assert.deepEqual(targetReferenceProblems(secondUuid, "0"), ["revision"]);

  const ops = catalogue({
    session_launch_prepare: ["granted", "own_and_shared", "available"],
    session_launch: ["granted", "own_and_shared", "available"],
  });
  const ctx = { ...context("ctx-sl", "personal"), operations: ops };
  let prepareCalls = 0;
  let rejectNext = null;
  const view = new SessionLaunchView({
    context: ctx,
    api: {
      sessionPrepare: async (req) => {
        prepareCalls++;
        if (rejectNext) { const err = rejectNext; rejectNext = null; throw err; }
        return {
          version: 1, operation_id: req.operation_id, preparation_id: "prep-42",
          launch_target_id: secondUuid, target_revision: 5, input_hash: "a".repeat(64),
          expires_at: new Date(Date.now() + 300_000).toISOString(), audit_seq: 9, audit_hash: "b".repeat(64), replayed: false,
        };
      },
      sessionLaunch: async () => assert.fail("not launched here"),
    },
    onAccessDoubt: () => {},
    onReadStateChange: () => {},
  });
  body.append(view.element);
  t.after(() => view.close());
  view.start();

  // 08-008: real <form novalidate>, labels bound to ids, no divergent aria-label, honest help text (08-006).
  const form = view.element.querySelector("form");
  assert.ok(form && form.noValidate === true, "formulaire <form novalidate> présent");
  const target = view.element.querySelector('[data-focus-key="sl-target"]');
  const revision = view.element.querySelector('[data-focus-key="sl-revision"]');
  assert.equal(target.id, "sl-target");
  assert.equal(revision.id, "sl-revision");
  assert.equal(target.getAttribute("aria-label"), null, "pas d’aria-label divergent (WCAG 2.5.3)");
  assert.equal(revision.getAttribute("aria-label"), null, "pas d’aria-label divergent (WCAG 2.5.3)");
  assert.equal(target.getAttribute("aria-describedby"), "sl-target-help");
  assert.equal(revision.getAttribute("aria-describedby"), "sl-revision-help");
  assert.doesNotMatch(view.element.textContent, /la cible est relue|Relisez la cible/i, "copie honnête 08-006");

  // 08-001: status and validation slot appear ABOVE .sl-actions.
  const formChildren = form.children;
  const problemIdx = formChildren.findIndex((n) => n.contains(view.element.querySelector(".sl-notice-slot")));
  const statusIdx = formChildren.findIndex((n) => n.className === "sl-status");
  const actionsIdx = formChildren.findIndex((n) => n.className === "sl-actions");
  assert.ok(problemIdx < actionsIdx && statusIdx < actionsIdx, "alerte et statut au-dessus des boutons");

  // 08-008: Enter / form submit on empty fields validates BOTH fields and focuses the first invalid input.
  form.dispatchEvent(new Event("submit"));
  assert.equal(prepareCalls, 0);
  assert.equal(target.getAttribute("aria-invalid"), "true");
  assert.equal(revision.getAttribute("aria-invalid"), "true");
  assert.equal(target.getAttribute("aria-errormessage"), "sl-target-error");
  assert.equal(revision.getAttribute("aria-errormessage"), "sl-revision-error");
  assert.equal(document.activeElement, target, "focus sur le premier champ invalide");

  // 08-002: refusal focuses .sl-status; reset returns focus to #sl-target.
  target.value = secondUuid;
  revision.value = "5";
  rejectNext = new HumanApiError(409, "conflict", "Revision mismatch", "reread");
  form.dispatchEvent(new Event("submit"));
  await tick();
  assert.equal(document.activeElement, view.element.querySelector(".sl-status"), "focus sur .sl-status après refus");
  view.element.querySelector('[data-focus-key="sl-reset"]').click();
  assert.equal(document.activeElement, target, "focus rendu à #sl-target après Recommencer");
  assert.equal(view.element.querySelector(".sr-only").textContent, "", "le refus précédent quitte la région d’annonce");

  // 08-006: preparation receipt renders all fields including operation_id.
  target.value = secondUuid;
  revision.value = "5";
  form.dispatchEvent(new Event("submit"));
  await tick();
  assert.match(view.element.textContent, /Opération de préparation/);
  assert.match(view.element.textContent, /prep-42/);
  assert.equal(document.activeElement, view.element.querySelector('[data-focus-key="sl-launch"]'));

  // 08-004: SessionLaunchJourney keeps pending operation_id on context_expired 403.
  const journey = new SessionLaunchJourney(() => uuid);
  await journey.prepare("k1", async () => {
    throw new HumanApiError(403, "context_expired", "Select a current authorized context.", "select_context");
  });
  assert.deepEqual(journey.pendingOperation(), { kind: "prepare", operationId: uuid });
});

test("07-005 / 08-003 / 08-004 / 08-010 / 06-002 : HumanDashboard focus post-login, titre dynamique, barre d’expiration et notice visible", async (t) => {
  const scrollCalls = [];
  let revokeResources = false;
  let dashboard = null;
  t.after(() => dashboard?.close());
  const root = installNodes(t, {
    scrollTo: (opts) => scrollCalls.push(opts),
    fetch: async (path, options) => {
      if (path === "/api/v1/human/identity") {
        return Response.json({
          ...identity(),
          display_name: "Ada \u202eLovelace",
          contexts: [{
            ...context("ctx-main", "personal"),
            organization_scope: "Org \u202eAlpha",
            expires_at: new Date(Date.now() + 240_000).toISOString(),
            operations: catalogue({ resources_read: own, session_launch_prepare: ["granted", "own_and_shared", "available"], session_launch: ["granted", "own_and_shared", "available"] }),
          }],
        });
      }
      if (path.startsWith("/api/v1/human/resources")) {
        if (!revokeResources) {
          return Response.json({
            version: 1, context_id: "ctx-main", authorization_version: "a".repeat(64),
            coverage: "authorized_selection", items: [], next_cursor: null, has_more: false,
            read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: new Date().toISOString() },
          });
        }
        return Response.json({ error: { code: "context_revoked", message: "Select a current authorized context.", retry_action: "select_context" } }, { status: 403 });
      }
      assert.fail("unexpected fetch " + path + " " + options?.method);
    },
  });
  dashboard = new HumanDashboard(root, "synthetic-token-1234567890", {
    brand: () => document.createElement("span"),
    themeButton: () => document.createElement("button"),
  }, () => assert.fail("unexpected logout"));

  await dashboard.start();
  // 08-010: post-login focus lands on <h1> and document.title reflects current view.
  assert.equal(document.title, "Choisir un contexte · ai-guard");
  assert.equal(document.activeElement, root.querySelector("h1"), "focus sur <h1> après connexion");
  // 06-002: display_name and organization_scope wrapped in <bdi>.
  const bdis = root.querySelectorAll("bdi").map((n) => n.textContent);
  assert.ok(bdis.includes("Ada \u202eLovelace"));
  assert.ok(bdis.includes("Org \u202eAlpha"));

  // Select context -> opens Ressources -> shows expiry indicator & dynamic title.
  root.querySelector('[data-focus-key="context-0"]').click();
  await tick();
  const expiry = root.querySelector(".human-context-expiry");
  assert.ok(expiry && !expiry.hidden && expiry.textContent.includes("Expire dans"), "indicateur d’expiration visible dans la barre");
  assert.equal(document.title, "Ressources · ai-guard");

  // Navigate to Sessions -> dynamic title updates cleanly.
  root.querySelector('[data-focus-key="human-nav-sessions"]').click();
  await tick();
  assert.equal(document.title, "Sessions · ai-guard");

  // Trigger Resources read that returns 403 context_revoked with raw English message.
  revokeResources = true;
  root.querySelector('[data-focus-key="human-nav-resources"]').click();
  await tick();
  assert.equal(document.title, "Choisir un contexte · ai-guard");
  const notice = root.querySelector(".notice");
  assert.ok(notice && !notice.hidden);
  assert.equal(notice.textContent, "Choisissez un contexte autorisé en cours de validité.", "motif serveur traduit en français");
  assert.ok(scrollCalls.length > 0 && scrollCalls.at(-1).top === 0, "scroll vers le haut pour révéler la notice sous les barres fixes");
  assert.equal(notice.getAttribute("role"), "alert");
  assert.equal(document.activeElement, notice, "focus déplacé sur .notice (role=alert)");
});

async function openWorkerRegistry(t, readWorkers, readRecent = null) {
  let dashboard;
  t.after(() => dashboard?.close());
  const account = workerIdentity();
  account.contexts[0].operations = catalogue({ workers_read: tenantScope, ...(readRecent ? { events_read_metadata: own } : {}) });
  const root = installNodes(t, { fetch: async (path) => {
    if (path === "/api/v1/human/identity") return Response.json(account);
    if (path === "/api/v1/human/workers?limit=25") return readWorkers();
    if (readRecent && path.startsWith("/api/v1/human/events/recent?")) return readRecent(path);
    assert.fail("Lecture inattendue : " + path);
  } });
  dashboard = new HumanDashboard(root, "fixture-worker-registry", {
    brand: () => document.createElement("span"),
    themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  await dashboard.start();
  root.querySelector('[data-focus-key="context-0"]').click();
  await tick();
  return root;
}

test("du détail worker au Journal limité, le retour ne rouvre qu’une ligne relue dans ce contexte", async (t) => {
  let items = [worker()], workerReads = 0, journalReads = 0;
  const root = await openWorkerRegistry(t, () => {
    workerReads++; return Response.json(workerPage(items));
  }, (path) => {
    journalReads++;
    const query = new URL(path, "http://localhost").searchParams;
    assert.equal(query.get("resource_id"), secondUuid);
    assert.equal(query.get("resource_kind"), "session");
    return Response.json(recentPage([], { context_id: "context-workers" }));
  });
  const control = (key) => root.querySelector(`[data-focus-key="${key}"]`);
  const open = control(`human-worker-${uuid}`); open.focus(); open.click();
  control("worker-session-journal").click(); await tick();
  assert.equal(journalReads, 1);
  assert.ok(control("journal-return"));
  control("journal-return").click(); await tick();
  assert.equal(workerReads, 2);
  assert.ok(root.querySelector("dialog"));
  assert.equal(document.activeElement, control("worker-session-journal"));
  control("worker-session-journal").click(); await tick();
  items = [];
  control("journal-return").click(); await tick();
  assert.equal(root.querySelector("dialog"), null);
  assert.equal(control(`human-worker-${uuid}`), null);
});

test("Workers réserve le code de sortie lisible à une observation de fin cohérente", async (t) => {
  const active = worker({ state: "running", last_observation: workerObservation({ status: "running", running: true,
    finished_at: null, finished_at_status: "absent", exit_code: "0" }) });
  const ended = worker({ worker_id: secondUuid, state: "terminal", last_observation: workerObservation({ exit_code: "9007199254740993" }) });
  const root = await openWorkerRegistry(t, () => Response.json(workerPage([active, ended])));
  const rows = root.querySelector("tbody").querySelectorAll("tr");
  assert.match(rows[0].textContent, /Code de sortie\s*: Fin non confirmée/);
  assert.match(rows[1].textContent, /Code de sortie\s*: 9007199254740993/);
  root.querySelector(`[data-focus-key="human-worker-${uuid}"]`).click();
  assert.match(root.querySelector("dialog").textContent, /Code de sortie\s*: Fin non confirmée/);
});

test("le registre Workers traduit les états et affiche les réservations dans des unités lisibles", async (t) => {
  const items = [
    worker({ state: "start_issued" }),
    worker({ worker_id: secondUuid, state: "in_doubt", cpu_millis: 1250, memory_bytes: "536870912" }),
  ];
  const root = await openWorkerRegistry(t, () => Response.json(workerPage(items)));
  const rows = root.querySelector("tbody").querySelectorAll("tr");
  assert.equal(rows[0].querySelectorAll("td")[1].textContent, "Démarrage émis");
  assert.match(rows[0].textContent, /2 CPU · 1 Gio/);
  assert.match(root.querySelector(".human-registry-scope").textContent, /Consommation réelle inconnue · non facturable/);
  assert.equal(rows[1].querySelectorAll("td")[1].textContent, "Incertain");
  assert.match(rows[1].textContent, /1,25 CPU · 512 Mio/);
});

test("la reprise du budget rend à la pastille le statut du registre courant", async (t) => {
  let exhausted = true;
  const root = await openWorkerRegistry(t, () => exhausted
    ? errorResponse(429, "audit_read_budget_exhausted", "contact_operator")
    : Response.json(workerPage()));
  assert.equal(root.querySelector(".stream-pill").textContent, "Lecture automatique suspendue");
  exhausted = false;
  root.querySelector('[data-focus-key="human-operator-retry"]').click();
  await tick();
  assert.ok(root.querySelector("tbody"));
  assert.equal(root.querySelector(".human-budget-stop"), null);
  assert.equal(root.querySelector(".stream-pill").textContent, "Registre · lectures ponctuelles");
});

test("le rafraîchissement du registre garde le focus et ignore les doubles activations", async (t) => {
  let reads = 0;
  let finish;
  const root = await openWorkerRegistry(t, async () => {
    if (++reads === 2) await new Promise((resolve) => { finish = resolve; });
    return Response.json(workerPage());
  });
  const refresh = () => root.querySelector('[data-focus-key="human-refresh"]');
  refresh().focus();
  refresh().click();
  assert.ok(document.activeElement === refresh(), "le bouton reste focalisé pendant la lecture");
  assert.equal(refresh().getAttribute("aria-disabled"), "true");
  refresh().click();
  assert.equal(reads, 2);
  finish();
  await tick();
  assert.ok(document.activeElement === refresh(), "le bouton reste focalisé après la lecture");
  assert.equal(refresh().getAttribute("aria-disabled"), "false");
});

test("le sélecteur compact propose les mêmes destinations et garde le périmètre du contexte", async (t) => {
  const root = await openWorkerRegistry(t, () => Response.json(workerPage()));
  const picker = root.querySelector('[data-focus-key="human-page-select"]');
  const nav = root.querySelector("nav");
  assert.equal(picker.getAttribute("aria-label"), "Changer de page");
  assert.equal(picker.value, "workers");
  const tabs = nav.querySelectorAll(".human-tab");
  assert.deepEqual(picker.children.map((opt) => [opt.value, opt.textContent, opt.disabled]),
    tabs.map((tab) => [tab.dataset.focusKey.slice("human-nav-".length), tab.textContent, tab.disabled]));
  picker.value = "events";
  picker.dispatchEvent(new Event("change"));
  assert.equal(nav.dataset.mode, "workers");
  picker.value = "contexts";
  picker.dispatchEvent(new Event("change"));
  assert.equal(nav.dataset.mode, "workers", "les flèches du sélecteur n’ouvrent pas une page");
  root.querySelector('[data-focus-key="human-page-open"]').click();
  assert.equal(nav.dataset.mode, "contexts");
  assert.equal(picker, root.querySelector('[data-focus-key="human-page-select"]'));
});

test("la navigation d’un contexte administratif s’annonce comme telle", async (t) => {
  const root = await openWorkerRegistry(t, () => Response.json(workerPage()));
  assert.equal(root.querySelector("nav").getAttribute("aria-label"), "Espace d’administration");
});

test("07-014 / 08-010 : favicons valides, liens index.html, allowlists OIDC et login aria-busy/status", () => {
  const ico = readFileSync(frontPath("public/favicon.ico"));
  assert.equal(ico.readUInt16LE(0), 0);
  assert.equal(ico.readUInt16LE(2), 1, "ICO type");
  assert.equal(ico.readUInt16LE(4), 2, "deux tailles 16x16 et 32x32");

  const png = readFileSync(frontPath("public/apple-touch-icon.png"));
  assert.deepEqual([...png.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], "signature PNG valide");
  assert.equal(png.readUInt32BE(16), 180, "largeur 180px");
  assert.equal(png.readUInt32BE(20), 180, "hauteur 180px");

  const html = readText("index.html");
  assert.match(html, /rel="icon" href="\/favicon\.ico"/);
  assert.match(html, /rel="apple-touch-icon" href="\/apple-touch-icon\.png"/);
  assert.match(html, /href="\/favicon\.svg\?v=ovpt-20261030"/);

  const liveCfg = readDiscoveryConfig({
    AI_GUARD_TEST_DASHBOARD: "http://127.0.0.1:8080/",
    AI_GUARD_TEST_OIDC_ISSUER: "http://keycloak.ai-guard.test:18080/realms/ai-guard-demo",
  });
  assert.equal(discoveryRequestAllowed("http://127.0.0.1:8080/favicon.ico", "GET", liveCfg), true);
  assert.equal(discoveryRequestAllowed("http://127.0.0.1:8080/apple-touch-icon.png", "GET", liveCfg), true);

  const refreshCfg = readRefreshConfig({
    AI_GUARD_TEST_OIDC_DASHBOARD: "http://127.0.0.1:8080/",
    AI_GUARD_TEST_OIDC_ISSUER: "http://127.0.0.1:18080/realm",
  });
  assert.equal(requestAllowed("http://127.0.0.1:8080/favicon.ico", "GET", refreshCfg), true);
  assert.equal(requestAllowed("http://127.0.0.1:8080/apple-touch-icon.png", "GET", refreshCfg), true);

  const mainTs = readText("src/main.ts");
  assert.match(mainTs, /document\.title = "Connexion · ai-guard"/);
  assert.match(mainTs, /authStatus\.setAttribute\("role", "status"\)/);
  assert.match(mainTs, /form\.setAttribute\("aria-busy", "true"\)/);
  assert.match(mainTs, /authStatus\.textContent = "Connexion…"/);
});


test("la pagination des allocations rejoint l’unique commande Actualiser du dashboard", async (t) => {
  const id = "c".repeat(64), cursor = "ab".repeat(16);
  let dashboard; t.after(() => dashboard?.close());
  const account = identity();
  account.contexts = [{ ...context(id, "administration"),
    operations: catalogue({ quota_read: ["granted", "tenant", "available"], usage_read: ["granted", "tenant", "available"] }) }];
  const root = installNodes(t, { fetch: async (path) => {
    if (path === "/api/v1/human/identity") return Response.json(account);
    if (path === "/api/v1/human/admin/quota") return Response.json(quotaBody(id));
    if (path === "/api/v1/human/admin/usage?limit=50") return Response.json(usagePage(id, { next_cursor: cursor, has_more: true }));
    if (path === `/api/v1/human/admin/usage?limit=50&cursor=${cursor}`) return Response.json(usagePage(id));
    assert.fail("Lecture inattendue " + path);
  } });
  dashboard = new HumanDashboard(root, "fixture-admin-refresh", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  await dashboard.start();
  root.querySelector('[data-focus-key="context-0"]').click(); await tick();
  root.querySelector('[data-focus-key="human-nav-usage"]').click(); await tick();
  assert.equal(root.querySelectorAll("button").filter((node) => node.textContent === "Actualiser").length, 1);
  const next = root.querySelectorAll("button").find((node) => node.textContent === "Allocations suivantes");
  assert.ok(next, root.textContent.slice(-500));
  next.focus(); next.click(); await tick();
  assert.equal(document.activeElement, root.querySelector('[data-focus-key="human-refresh"]'));
  const previous = root.querySelectorAll("button").find((node) => node.textContent === "Allocations précédentes");
  assert.ok(previous);
  // A command temporarily unavailable in the shell cannot receive keyboard focus.
  root.querySelector('[data-focus-key="human-refresh"]').disabled = true;
  previous.focus(); previous.click(); await tick();
  assert.equal(document.activeElement, root.querySelector("h1"));
});

for (const replay of [false, true]) test(`le reçu d’appartenance est annoncé comme succès après ${replay ? "rejeu explicite" : "confirmation"}`, async (t) => {
  let dashboard; t.after(() => dashboard?.close());
  const admin = { ...context("c".repeat(64), "administration"),
    capabilities: ["read_metadata", "read_memberships", "manage_memberships"],
    operations: catalogue({ memberships_read: tenantScope, memberships_manage: ["granted", "tenant", "available"] }) };
  const member = membership();
  let attempts = 0;
  const root = installNodes(t, { fetch: async (path, options) => {
    if (path.endsWith("/identity")) return Response.json({ ...identity(), contexts: [admin] });
    if (path.startsWith("/api/v1/human/admin/memberships?")) return Response.json(membershipPage(admin.id));
    if (options.method === "POST") {
      attempts++;
      if (replay && attempts === 1) throw new TypeError("fixture response lost");
      return Response.json(membershipReceipt(JSON.parse(options.body).operation_id, member.membership_id));
    }
    assert.fail("Lecture inattendue " + path);
  } });
  dashboard = new HumanDashboard(root, "fixture-owner", {
    brand: () => document.createElement("span"), themeButton: () => document.createElement("button"),
  }, () => assert.fail("Déconnexion inattendue"));
  const control = key => root.querySelector(`[data-focus-key="${key}"]`);
  await dashboard.start();
  control("context-0").click(); await tick();
  control("human-nav-memberships").click(); await tick();
  control(`ov-member-${member.membership_id}`).click();
  const active = control("dg-active");
  active.checked = false; active.dispatchEvent(new Event("change"));
  control("dg-review").click();
  control("dg-confirm").click(); await tick();
  if (replay) {
    const warning = root.querySelector(".notice");
    assert.equal(warning.getAttribute("role"), "alert");
    assert.ok(!warning.hidden && !warning.className.includes("notice-success"));
    const retry = root.descendants().find(node => node.tag === "button" && node.textContent.startsWith("Réessayer la même opération"));
    assert.ok(retry);
    retry.click(); await tick();
  }
  assert.equal(attempts, replay ? 2 : 1);
  const notice = root.querySelector(".notice");
  assert.match(notice.textContent, /position d’audit 250/);
  assert.equal(notice.getAttribute("role"), "status");
  assert.ok(notice.className.split(" ").includes("notice-success"));
  assert.equal(document.activeElement, root.querySelector("h1"));
});
