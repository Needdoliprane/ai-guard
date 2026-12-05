// Run inside an authenticated Chromium page against the owned dashboard. This probe uses only visible
// controls. It keeps records and cursor contents in memory and returns page-scoped, anonymized evidence.
import { createHash } from "node:crypto";

const routes = {
  resources: { path: "resources", key: (row) => row.resource.resource_id },
  workers: { path: "workers", key: (row) => row.worker_id },
  brokers: { path: "owned/brokers", key: (row) => row.broker_id },
  memberships: { path: "admin/memberships", key: (row) => row.membership_id },
};

const digest = (value) => createHash("sha256").update(value).digest("hex");
const idShape = /^[\p{Alphabetic}\p{Number} ._@-]{1,64}$/u;

/**
 * Supply the UI action that opens the registry, or enter its first unfiltered page beforehand. If it has a second page the
 * probe reads it first and chooses a returned identifier absent on the first. An optional expectedId
 * additionally checks the specific resource/worker/broker/membership established by the caller.
 */
export async function verifyRegistrySearch({ page, registry, source, expectedId, openRegistry, timeoutMs = 12000 }) {
  const spec = routes[registry];
  if (!Object.hasOwn(routes, registry) || !["provisioned", "docker_session"].includes(source) ||
      source === "docker_session" && expectedId === undefined ||
      expectedId !== undefined && (typeof expectedId !== "string" || !idShape.test(expectedId)))
    throw new Error("REGISTRY_PROBE_ARGUMENT");
  const started = Date.now();
  const origin = new URL(page.url()).origin;
  const path = "/api/v1/human/" + spec.path;
  const key = (name) => page.locator(`[data-focus-key="${name}"]`);
  let stage = "first";
  const evidence = { registry, source, first_page_count: null, second_page_count: null,
    outside_first_page_verified: false, requested_id_verified: expectedId === undefined ? null : false, searches: [], receipt_digests: [] };

  function check(condition, code) { if (!condition) throw new Error("REGISTRY_PROBE_" + code); }
  const ready = () => page.waitForFunction(() => document.querySelector('[data-focus-key="registry-server-submit"]')
    ?.getAttribute("aria-disabled") === "false", null, { timeout: timeoutMs });
  async function read(query, cursor, trigger, opening = false) {
    if (!opening) await ready();
    function matches(request) {
      const url = new URL(request.url());
      return request.method() === "GET" && url.origin === origin && url.pathname === path &&
        url.searchParams.get("q") === query && url.searchParams.get("cursor") === cursor;
    }
    const { promise, resolve, reject } = Promise.withResolvers();
    const onResponse = (response) => { if (matches(response.request())) resolve(response); };
    const onFailure = (request) => { if (matches(request)) reject(new Error("REGISTRY_PROBE_REQUEST_FAILED")); };
    const timer = setTimeout(() => reject(new Error("REGISTRY_PROBE_READ_TIMEOUT")), timeoutMs);
    page.on("response", onResponse); page.on("requestfailed", onFailure);
    let response;
    try {
      [response] = await Promise.all([promise, trigger()]);
    } finally {
      clearTimeout(timer); page.off("response", onResponse); page.off("requestfailed", onFailure);
    }
    check(response.status() === 200, "HTTP_" + response.status());
    const body = await response.json();
    check(Array.isArray(body.items) && typeof body.has_more === "boolean" &&
      body.has_more === (typeof body.next_cursor === "string") &&
      typeof body.read_receipt?.audit_event_id === "string" && typeof body.read_receipt?.request_id === "string", "PAGE");
    const receipt = digest(body.read_receipt.request_id + "/" + body.read_receipt.audit_event_id);
    check(!evidence.receipt_digests.includes(receipt), "REUSED_RECEIPT");
    evidence.receipt_digests.push(receipt);
    if (query !== null) check(body.count_scope === "page" && Number.isFinite(Date.parse(body.evaluated_at)), "SEARCH_SCOPE");
    await ready();
    return body;
  }
  async function waitForRow(id) {
    await page.waitForFunction(({ id, memberships }) => Array.from(document.querySelectorAll("tbody tr"))
      .some((row) => row.getClientRects().length > 0 && (memberships ? row.dataset.membershipId === id :
        Array.from(row.querySelectorAll(".control-id")).some((cell) => cell.textContent === id))),
    { id, memberships: registry === "memberships" }, { timeout: timeoutMs });
  }
  try {
    const first = openRegistry
      ? await read(null, null, openRegistry, true)
      : await read(null, null, () => key("human-refresh").click({ timeout: timeoutMs }));
    check(await key("registry-server-input").inputValue() === "", "INITIAL_FILTER");
    evidence.first_page_count = first.items.length;
    const firstIds = first.items.map(spec.key);
    const observed = new Map(first.items.map((row) => [spec.key(row), row]));
    let nextId = null;
    if (first.has_more) {
      stage = "second";
      const second = await read(null, first.next_cursor, () => page.getByRole("button", { name: "Page suivante", exact: true })
        .click({ timeout: timeoutMs }));
      evidence.second_page_count = second.items.length;
      for (const row of second.items) observed.set(spec.key(row), row);
      nextId = second.items.map(spec.key).find((id) => !firstIds.includes(id)) ?? null;
      if (nextId) await waitForRow(nextId);
      stage = "return_first";
      const returned = await read(null, null, () => page.getByRole("button", { name: "Page précédente", exact: true })
        .click({ timeout: timeoutMs }));
      if (nextId) check(!returned.items.some((item) => spec.key(item) === nextId), "LIVE_PAGE_CHANGED");
      if (returned.items.length) await waitForRow(spec.key(returned.items[0]));
    }
    const ids = [...new Set([nextId ?? expectedId ?? firstIds[0], expectedId].filter(Boolean))];
    check(ids.length > 0, "NO_OBSERVED_ROW");
    for (const id of ids) {
      stage = "submit";
      check(idShape.test(id), "UNSEARCHABLE_ID");
      const name = registry === "memberships" ? observed.get(id)?.display_name : undefined;
      const term = typeof name === "string" && name.trim() === name && idShape.test(name.normalize("NFC")) ? name.normalize("NFC") : id;
      await key("registry-server-input").fill(term, { timeout: timeoutMs });
      const result = await read(term, null, () => key("registry-server-input").press("Enter", { timeout: timeoutMs }));
      // A sparse search can return a traversable empty slice. Continue only on explicit page buttons.
      let found = result;
      let slices = 1;
      while (!found.items.some((item) => spec.key(item) === id) && found.has_more && slices < 8) {
        stage = "next_match";
        found = await read(term, found.next_cursor, () => page.getByRole("button", { name: "Page suivante", exact: true })
          .click({ timeout: timeoutMs }));
        slices++;
      }
      check(found.items.some((item) => spec.key(item) === id), "MISSING_MATCH");
      await waitForRow(id);
      evidence.searches.push({ selected_id_sha256: digest(id), query_field: term === id ? "identifier" : "display_name", result_page_count: found.items.length, slices });
      if (id === nextId) evidence.outside_first_page_verified = true;
      if (id === expectedId) evidence.requested_id_verified = true;
      stage = "clear";
      await read(null, null, () => key("registry-server-clear").click({ timeout: timeoutMs }));
      check(await key("registry-server-input").inputValue() === "", "NOT_CLEARED");
    }
    return { ...evidence, elapsed_ms: Date.now() - started };
  } catch (error) {
    // Playwright diagnostics can include full text from the active page. Surface only a bounded stage.
    const reason = /^REGISTRY_PROBE_[A-Z0-9_]+$/.test(error?.message ?? "") ? error.message : "REGISTRY_PROBE_UI";
    throw new Error(`${reason}_${registry.toUpperCase()}_${stage.toUpperCase()}`);
  }
}
