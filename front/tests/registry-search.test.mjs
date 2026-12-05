import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiClient } from "../src/human-api.ts";
import { HumanContractError, registrySearchUrl } from "../src/human-model.ts";
import { catalogue, context, identity, organization, own, page, tenantScope, workerPage } from "./human-fixtures.mjs";
import { membershipPage } from "./admin-fixtures.mjs";
import { ownedBrokerPage } from "./owned-brokers-fixture.mjs";

test("les quatre lectures de registre encodent q et vérifient la portée de page", async () => {
  const id = "c".repeat(64);
  const admin = { ...context(id, "administration"), operations: catalogue({ memberships_read: organization,
    brokers_read: tenantScope, workers_read: tenantScope, resources_read: own }) };
  const stamp = { count_scope: "page", evaluated_at: "2026-11-01T12:00:00Z" };
  let contract = true;
  let lastUrl;
  const pages = {
    resources: page(id, []), workers: { ...workerPage([]), context_id: id },
    "owned/brokers": { ...ownedBrokerPage(), context_id: id }, "admin/memberships": membershipPage(id),
  };
  const api = new HumanApiClient("fixture-owner", { onAuthentication: assert.fail, onContextInvalidated: assert.fail }, async (path) => {
    if (path.endsWith("/identity")) return Response.json({ ...identity(), contexts: [admin] });
    lastUrl = new URL(path, "http://localhost");
    const route = lastUrl.pathname.slice("/api/v1/human/".length);
    return Response.json({ ...pages[route], ...stamp, count_scope: contract ? "page" : "tenant" });
  });
  const term = "Équipe 2";
  try {
    await api.identity(); api.selectContext(id);
    for (const [route, call] of [
      ["resources", () => api.resources(null, undefined, 7, term)], ["workers", () => api.workers(null, undefined, 7, term)],
      ["owned/brokers", () => api.brokers(null, undefined, 7, term)], ["admin/memberships", () => api.memberships(null, undefined, term)],
    ]) {
      contract = true;
      assert.equal((await call()).context_id, id);
      assert.equal(lastUrl.pathname, "/api/v1/human/" + route);
      assert.deepEqual(lastUrl.searchParams.getAll("q"), [term]);
      contract = false; await assert.rejects(call, HumanContractError);
    }
  } finally { api.close(); }
});

test("la recherche refuse les séparateurs et borne le nombre de caractères Unicode", () => {
  const path = "/api/v1/human/workers?limit=25";
  assert.equal(registrySearchUrl(path, ""), path);
  for (const term of ["avant ", " après", "non&cursor=1", "ab/cd", "tab\t", "é".repeat(65)])
    assert.throws(() => registrySearchUrl(path, term), HumanContractError);
  const symbols = "𐐀".repeat(64);
  assert.equal(new URL(registrySearchUrl(path, symbols), "http://localhost").searchParams.get("q"), symbols);
});
