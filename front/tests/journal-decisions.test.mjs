import { register } from "node:module";
import { HumanApiError } from "../src/human-api.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { journalDecisions } from "../src/journal-decisions.ts";
import { installNodes } from "./session-dom-fixture.mjs";
import { eventOf, recentPage, personalContext, sessionId } from "./supervision-fixtures.mjs";

test("répartition des événements fournis, décision absente et fenêtre périmée explicites", (t) => {
  installNodes(t);
  const ref = { kind: "session", resource_id: sessionId(1) };
  const rows = ["deny", "deny", "allow", null].map((decision, index) => eventOf(index, ref, { decision }));
  assert.equal(journalDecisions([], false), null);
  const figure = journalDecisions(rows, true);
  const svg = figure.querySelector("svg");
  assert.equal(svg.getAttribute("role"), "img");
  assert.match(svg.getAttribute("aria-label"), /chargés après filtrage · données périmées/);
  assert.equal(svg.querySelector("title").textContent, svg.getAttribute("aria-label"));
  assert.deepEqual(svg.querySelectorAll("rect").map((rect) => [rect.getAttribute("x"), rect.getAttribute("width")]),
    [["0", "1"], ["1", "2"], ["3", "1"]]);
  assert.deepEqual(figure.querySelectorAll("li").map((li) => li.textContent),
    ["Autorisés : 1", "Refusés : 2", "À examiner : 0", "Décision non fournie : 1"]);
});

test("le graphique suit les filtres locaux et disparaît au refus de lecture", async (t) => {
  const css = new URL("../src/supervision.css", import.meta.url).href;
  register(`data:text/javascript,${encodeURIComponent(`export async function load(url, context, next) {
    if (url === ${JSON.stringify(css)}) return { format: "module", source: "", shortCircuit: true };
    return next(url, context);
  }`)}`, import.meta.url);
  const { JournalView, defaultJournalPreferences } = await import("../src/journal-view.ts");
  const body = installNodes(t);
  const ref = { kind: "session", resource_id: sessionId(1) };
  const page = recentPage([eventOf(2, ref, { decision: "deny" }), eventOf(1, ref)]);
  let calls = 0;
  const view = new JournalView({
    reads: { readBudgetStopped: false, listen: async () => {},
      recentEvents: async () => {
        if (++calls === 1) return page;
        throw new HumanApiError(403, "permission_denied", "Refusé", "review_permissions");
      } },
    context: personalContext(), preferences: defaultJournalPreferences(),
    onReviewAccess() {}, onReadStateChange() {}, openWorkers: null,
  });
  body.append(view.element);
  const figure = () => view.element.querySelector("figure");
  try {
    assert.equal(figure(), null);
    await view.reload();
    assert.match(figure().textContent, /Décision non fournie : 1/);
    const select = view.element.querySelectorAll("select").find((control) => control.id === "jr-decision");
    select.value = "deny"; select.dispatchEvent(new Event("change"));
    assert.match(figure().textContent, /Refusés : 1/);
    assert.match(figure().textContent, /Décision non fournie : 0/);
    const more = view.element.querySelector(".jr-more-filters");
    const kind = more.querySelectorAll("select").find((control) => control.id === "jr-kind");
    kind.value = "agent"; kind.dispatchEvent(new Event("change"));
    assert.equal(more.querySelector("summary").textContent, "Autres filtres (1 actif)");
    assert.equal(figure(), null);
    view.element.querySelector('[data-focus-key="jr-reset"]').click();
    assert.equal(more.querySelector("summary").textContent, "Autres filtres");
    assert.match(figure().textContent, /Décision non fournie : 1/);
    assert.equal(calls, 1);
    await view.reload();
    assert.equal(figure(), null);
    assert.equal(view.element.querySelectorAll("tr").length, 0);
  } finally { view.close(); }
});

test("la répartition locale s’arrête aux 25 lignes filtrées les plus récentes", (t) => {
  installNodes(t);
  const ref = { kind: "session", resource_id: sessionId(1) };
  const rows = Array.from({ length: 60 }, (_, i) => eventOf(60 - i, ref, { decision: i < 25 ? "allow" : "deny" }));
  const figure = journalDecisions(rows, false);
  assert.match(figure.textContent, /25 plus récents au maximum/);
  assert.deepEqual(figure.querySelectorAll("li").slice(0, 2).map((li) => li.textContent), ["Autorisés : 25", "Refusés : 0"]);
});
