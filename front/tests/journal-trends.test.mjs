import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiClient, HumanApiError } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import { parseJournalTrends, trendsUrl } from "../src/journal-trends-model.ts";
import { JournalTrendsView } from "../src/journal-trends-view.ts";
import { catalogue, identity, own, uuid, secondUuid } from "./human-fixtures.mjs";
import { installNodes } from "./session-dom-fixture.mjs";

const date = new Date("2026-10-25T02:25:00Z");
const wire = (window = "1h") => {
  const [length, step] = { "1h": [12, 300000], "6h": [12, 1800000], "24h": [24, 3600000], "7d": [7, 86400000] }[window];
  return { version: 1, context_id: "context-a", authorization_version: "a".repeat(64), window, evaluated_at: date.toISOString(),
    time_basis: "received_at_utc", buckets: Array.from({ length }, (_, i) => ({
      start_at: new Date(+date - (length - i) * step).toISOString(), end_at: new Date(+date - (length - i - 1) * step).toISOString(),
      ...(i === 0 ? { coverage: "indeterminate", counts: null } :
        { coverage: "complete", counts: { allow: i === 1 ? 2 : 0, deny: 0, review: 0, unspecified: 0 } }),
    })), read_receipt: { request_id: uuid, audit_event_id: secondUuid, received_at: date.toISOString() } };
};

test("tendance auditable sur les quatre fenêtres UTC avec compte nul distinct d’une lacune", () => {
  for (const window of ["1h", "6h", "24h", "7d"]) {
    assert.equal(trendsUrl(window), "/api/v1/human/journal/trends?window=" + window);
    const raw = wire(window); const parsed = parseJournalTrends(raw, window);
    assert.deepEqual(parsed.buckets, raw.buckets);
    assert.deepEqual(parsed.read_receipt, raw.read_receipt);
  }
  for (const change of [
    (r) => { r.buckets[0].counts = { ...r.buckets[1].counts }; },
    (r) => { r.buckets[1].counts = null; }, (r) => { r.buckets[1].counts.allow = 4097; },
    (r) => { delete r.buckets[1].counts.unspecified; },
    (r) => { r.buckets[1].end_at = r.buckets[1].start_at; }, (r) => { r.buckets.reverse(); },
    (r) => { r.buckets.pop(); }, (r) => { r.evaluated_at = "2026-02-31T12:00:00Z"; },
    (r) => { r.read_receipt.audit_event_id = "absent"; }, (r) => { r.window = "6h"; },
  ]) {
    const raw = wire(); change(raw);
    assert.throws(() => parseJournalTrends(raw, "1h"), HumanContractError);
  }
  assert.throws(() => trendsUrl("all"), HumanContractError);
});

test("l’API lie les tranches au contexte courant, à sa révision et à la fenêtre demandée", async () => {
  const ident = identity(); ident.contexts[0].operations = catalogue({ journal_trends_read: own });
  let raw = wire(); let offerRevoked = false;
  const calls = [];
  const client = new HumanApiClient("fixture", { onAuthentication() {}, onContextInvalidated() { offerRevoked = true; } },
    async (url, opts) => { calls.push([url, opts.headers["X-AiGuard-Context"]]); return Response.json(url.endsWith("/identity") ? ident : raw); });
  try {
    await client.identity(); client.selectContext("context-a");
    const page = await client.journalTrends("1h");
    assert.equal(page.buckets.length, 12); assert.deepEqual(calls.at(-1), [trendsUrl("1h"), "context-a"]);
    await assert.rejects(client.journalTrends("6h"), HumanContractError);
    raw = { ...raw, authorization_version: "b".repeat(64) };
    await assert.rejects(client.journalTrends("1h"), (e) => e.code === "context_revoked");
    assert.equal(offerRevoked, true); assert.equal(client.context, null);
  } finally { client.close(); }
});

test("SVG et tableau partagent la même lecture ; une lacune reste hachurée et textuelle", async (t) => {
  const body = installNodes(t);
  const seen = []; const said = [];
  const view = new JournalTrendsView({ readBudgetStopped: false, journalTrends: async (window) => {
    seen.push(window); return parseJournalTrends(wire(window), window);
  } }, (text) => said.push(text));
  body.append(view.element);
  assert.deepEqual(seen, [], "un affichage seul ne consomme aucun reçu");
  await view.read();
  const buckets = view.element.querySelectorAll("g");
  assert.equal(buckets.length, 12); assert.equal(buckets.filter((g) => g.getAttribute("tabindex") === "0").length, 1);
  assert.match(buckets[0].getAttribute("aria-label"), /Couverture indéterminée/);
  assert.ok(buckets[0].querySelectorAll("rect").some((r) => r.getAttribute("fill") === "url(#jr-trend-gap)"));
  const rows = view.element.querySelector("tbody").querySelectorAll("tr");
  assert.equal(rows.length, 12);
  assert.deepEqual(rows[0].querySelectorAll("td").map((td) => td.textContent), ["Couverture indéterminée"]);
  assert.deepEqual(rows[1].querySelectorAll("td").map((td) => td.textContent), ["2", "0", "0", "0"]);
  buckets[1].dispatchEvent(new Event("focus"));
  assert.equal(buckets[1].getAttribute("tabindex"), "0");
  assert.match(view.element.querySelector(".jr-trend-detail").textContent, /Autorisés 2/);
  const key = new Event("keydown"); key.key = "ArrowLeft"; buckets[1].dispatchEvent(key);
  assert.equal(document.activeElement, buckets[0]);
  const select = view.element.querySelector("select"); select.value = "7d"; select.dispatchEvent(new Event("change"));
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(seen, ["1h", "7d"]); assert.equal(view.element.querySelectorAll("g").length, 7);
  assert.match(said.at(-1), /7 jours/);
  view.close();
});

test("panne, refus et budget durable ont des états distincts ; purger annule les réponses tardives", async (t) => {
  installNodes(t);
  let mode = "ready", calls = 0, resolve;
  const reads = { readBudgetStopped: false, journalTrends: async () => {
    calls++;
    if (mode === "ready") return wire();
    if (mode === "slow") return new Promise((r) => { resolve = () => r(wire()); });
    if (mode === "denied") throw new HumanApiError(403, "permission_denied", "Refusé", "review_permissions");
    throw new HumanApiError(503, "identity_unavailable", "Unavailable", "retry");
  } };
  const view = new JournalTrendsView(reads, () => {});
  await view.read(); mode = "error"; await view.read();
  assert.ok(view.element.querySelector("svg")); assert.match(view.element.textContent, /périmée/);
  mode = "denied"; await view.read();
  assert.equal(view.element.querySelector("svg"), null); assert.equal(view.element.querySelector("table"), null);
  mode = "slow"; const pending = view.read(); view.update(true); resolve(); await pending;
  assert.equal(view.element.querySelector("svg"), null); assert.match(view.element.textContent, /retirées/);
  view.update(false); reads.readBudgetStopped = true;
  await view.read(); assert.equal(calls, 4);
  reads.readBudgetStopped = false; const closing = view.read(); view.close(); resolve(); await closing;
  assert.equal(view.element.querySelector("svg"), null); assert.equal(view.element.textContent, "");
});

test("un refus HTTP retire l’offre et les tranches dès les en-têtes", async () => {
  const ident = identity(); ident.contexts[0].operations = catalogue({ journal_trends_read: own });
  let cancelled = false;
  const body = new ReadableStream({ pull: () => new Promise(() => {}), cancel: () => { cancelled = true; return new Promise(() => {}); } });
  let invalidated = false;
  const client = new HumanApiClient("fixture", { onAuthentication() {}, onContextInvalidated() { invalidated = true; } },
    async (url) => url.endsWith("/identity") ? Response.json(ident) : new Response(body, { status: 403 }));
  try {
    await client.identity(); client.selectContext("context-a");
    await assert.rejects(client.journalTrends("1h"), (e) => e.status === 403);
    assert.ok(cancelled); assert.ok(invalidated); assert.equal(client.context, null);
  } finally { client.close(); }
});
