import assert from "node:assert/strict";
import { test } from "node:test";
import {
  parseBuildStatus, parseBuildJson, frontendIdentity, identitySummary, identityRows,
  readBuildStatus, BuildIdentityStore, BuildIdentityAnnouncements,
} from "../src/build-identity.ts";

const status = (component = "dashboard", version = "0.0.1", build = { id: null, revision: null }) =>
  ({ schema_version: 1, product: "ai-guard", version, component, build });
const frontend = frontendIdentity("0.0.1");
const available = (component, version = "0.0.1", build) =>
  ({ kind: "available", identity: parseBuildStatus(status(component, version, build), component) });

test("strict service decoder preserves different valid versions and rejects fields outside the public contract", () => {
  assert.equal(parseBuildStatus(status("gateway", "12.3.4-rc.1+build.02"), "gateway").version, "12.3.4-rc.1+build.02");
  for (const version of ["v0.0.1", "01.0.1", "1.2", "1.2.3-01", "1.2.3+", "1.2.3-", "1.2.3\n", "1.2.3+é", "1.2.3+" + "x".repeat(64)])
    assert.throws(() => parseBuildStatus(status("dashboard", version), "dashboard"));
  for (const bad of [null, [], { ...status(), schema_version: 2 }, { ...status(), product: "other" },
    { ...status(), component: "gateway" }, { ...status(), tenant_id: "private" },
    { ...status(), deployment_mode: "invalid_mode" }, { ...status(), deployment_mode: 123 },
    { ...status(), build: {} }, { ...status(), build: { id: null, revision: null, path: "private" } },
    { ...status(), version: 1 }, { ...status(), build: null }])
    assert.throws(() => parseBuildStatus(bad, "dashboard"));
  for (const mode of ["local_compose", "enterprise", "kubernetes"]) {
    assert.equal(parseBuildStatus({ ...status("gateway"), deployment_mode: mode }, "gateway").deployment_mode, mode);
  }
});

test("raw status JSON refuses duplicate root and build keys, including escaped equivalents", async () => {
  const fields = '"schema_version":1,"product":"ai-guard","version":"0.0.1","component":"dashboard"';
  const build = '{"id":"delivery-A","revision":null}';
  const dto = status("dashboard", "0.0.1", { id: "delivery-A", revision: null });
  const wires = [
    `{"schema_version":1,${fields},"build":${build}}`,
    `{"product":"ai-guard",${fields},"build":${build}}`,
    `{"version":"0.0.0",${fields},"build":${build}}`,
    `{"component":"gateway",${fields},"build":${build}}`,
    `{"build":{"id":"old","revision":null},${fields},"build":${build}}`,
    `{${fields},"build":{"id":"old","id":"delivery-A","revision":null}}`,
    `{${fields},"build":{"id":"delivery-A","revision":"${"a".repeat(40)}","revision":null}}`,
    String.raw`{"vers\u0069on":"0.0.0",${fields},"build":${build}}`,
    String.raw`{"\u0062uild":{"id":"old","revision":null},${fields},"build":${build}}`,
    String.raw`{${fields},"build":{"id":"old","\u0069d":"delivery-A","revision":null}}`,
    String.raw`{${fields},"build":{"id":"delivery-A","revision":"${"a".repeat(40)}","revis\u0069on":null}}`,
  ];
  const read = (wire) => readBuildStatus("dashboard", async () => new Response(wire, { headers: { "content-type": "application/json" } }));
  assert.deepEqual(await read(`{${fields},"build":${build}}`), { kind: "available", identity: dto });
  for (const wire of wires) {
    assert.deepEqual(JSON.parse(wire), dto, "ordinary JSON parsing would hide the duplicate in an otherwise valid DTO");
    assert.deepEqual(await read(wire), { kind: "unavailable", reason: "invalid" });
  }
});

test("raw JSON key guard ignores punctuation inside strings and keys in distinct objects", () => {
  const wire = String.raw`{"message":"punctuation: { } [ ] , \"id\": \"old\", \"id\": \"new\"","slash":"\\","items":[{"id":"A"},{"id":"B"}]}`;
  assert.deepEqual(parseBuildJson(wire), {
    message: 'punctuation: { } [ ] , "id": "old", "id": "new"', slash: "\\", items: [{ id: "A" }, { id: "B" }],
  });
});

test("build metadata is bounded and explicit; invalid optional compile metadata remains unknown", () => {
  const revision = "aB".repeat(20);
  assert.deepEqual(frontendIdentity("0.0.1", "release_1.0+-", revision),
    { version: "0.0.1", build: { id: "release_1.0+-", revision } });
  assert.equal(frontendIdentity("0.0.1", "x".repeat(64), "a".repeat(64)).build.id.length, 64);
  for (const id of ["", "x".repeat(65), "build secret", "path/file", "é", "bad\n"])
    assert.equal(frontendIdentity("0.0.1", id).build.id, null);
  for (const revision of ["", "a".repeat(39), "a".repeat(41), "g".repeat(40), " a".repeat(20), "a".repeat(40) + "\n"])
    assert.equal(frontendIdentity("0.0.1", undefined, revision).build.revision, null);
  assert.deepEqual(frontend.build, { id: null, revision: null });
  assert.throws(() => parseBuildStatus(status("dashboard", "0.0.1", { id: "bad value", revision: null }), "dashboard"));
  assert.throws(() => parseBuildStatus(status("dashboard", "0.0.1", { id: null, revision: "g".repeat(40) }), "dashboard"));
});

test("canonical build version is an assertion, never an override or independently generated identity", () => {
  assert.equal(frontendIdentity("0.0.1", undefined, undefined, "0.0.1").version, "0.0.1");
  assert.equal(frontendIdentity("0.0.1", "", "", "").version, "0.0.1", "empty Docker ARG means an absent assertion");
  assert.deepEqual(frontendIdentity("0.0.1", "", "", "").build, { id: null, revision: null });
  for (const expected of ["0.0.2", " 0.0.1", "0.0.1\n"])
    assert.throws(() => frontendIdentity("0.0.1", undefined, undefined, expected), /AI_GUARD_VERSION/);
  assert.deepEqual(frontendIdentity("0.0.1").build, { id: null, revision: null });
});

test("common delivery ID and revision detect partial updates without rewriting backend facts", () => {
  const bundle = frontendIdentity("0.0.1", "delivery-A", "a".repeat(40));
  const state = { dashboard: available("dashboard", "0.0.1", { id: "delivery-A", revision: "a".repeat(40) }),
    gateway: available("gateway", "0.0.1", { id: "delivery-B", revision: "b".repeat(40) }) };
  assert.equal(identitySummary(bundle, state).mismatch, true);
  assert.match(identitySummary(bundle, state).message, /Builds différents/);
  assert.equal(identityRows(bundle, state)[2].build.id, "delivery-B");
  const unknown = frontendIdentity("0.0.1");
  assert.equal(identitySummary(unknown, state).mismatch, true, "two known services still disagree when the bundle build is unknown");
  state.gateway = available("gateway", "0.0.1", { id: "delivery-A", revision: "b".repeat(40) });
  assert.equal(identitySummary(bundle, state).mismatch, true, "a revision divergence alone must be visible");
  state.gateway = available("gateway", "0.0.1", { id: "delivery-B", revision: "a".repeat(40) });
  assert.equal(identitySummary(bundle, state).mismatch, true, "a build ID divergence alone must be visible");
  state.gateway = available("gateway");
  assert.equal(identitySummary(bundle, state).mismatch, false, "missing identity is unknown, not invented mismatch");
  assert.match(identityRows(bundle, state)[2].build.id ?? "inconnu", /inconnu/);
});

test("revision comparison uses hexadecimal identity while preserving the received spelling", () => {
  const bundle = frontendIdentity("0.0.1", "delivery-A", "aB".repeat(20));
  const state = { dashboard: available("dashboard", "0.0.1", { id: "delivery-A", revision: "ab".repeat(20) }),
    gateway: available("gateway", "0.0.1", { id: "delivery-A", revision: "AB".repeat(20) }) };
  assert.equal(identitySummary(bundle, state).mismatch, false);
  assert.equal(identityRows(bundle, state)[2].build.revision, "AB".repeat(20));
  state.gateway = available("gateway", "0.0.1", { id: "delivery-a", revision: "AB".repeat(20) });
  assert.equal(identitySummary(bundle, state).mismatch, true, "build IDs retain their case-sensitive identity");
});

test("presentation preserves the bundle identity and never assigns its version to unknown services", () => {
  const unknown = { dashboard: { kind: "loading" }, gateway: { kind: "unavailable", reason: "unsupported" } };
  const rows = identityRows(frontend, unknown);
  assert.equal(rows[0].version, "0.0.1"); assert.equal(rows[0].label, "Interface");
  assert.equal(rows[1].version, null); assert.equal(rows[2].version, null);
  assert.match(rows[2].message, /Indisponible/); assert.match(rows[2].message, /ancienne/);
  assert.equal(identitySummary(frontend, unknown).mismatch, false);
  const mixed = { dashboard: available("dashboard", "0.0.2"), gateway: available("gateway") };
  assert.equal(identitySummary(frontend, mixed).mismatch, true);
  assert.match(identitySummary(frontend, mixed).message, /Versions différentes/);
  assert.equal(identityRows(frontend, mixed)[1].version, "0.0.2");
  assert.equal(identitySummary(frontend, { dashboard: available("dashboard"), gateway: { kind: "unavailable", reason: "network" } }).complete, false);
  assert.equal(identitySummary(frontend, { dashboard: available("dashboard"), gateway: available("gateway") }).complete, true);
});

test("a mismatch arriving before its peer is announced when both readings settle", () => {
  const messages = [];
  const announcements = new BuildIdentityAnnouncements(frontend, (message) => messages.push(message));
  announcements.update({ dashboard: { kind: "loading" }, gateway: { kind: "loading" } });
  announcements.update({ dashboard: available("dashboard", "0.0.2"), gateway: { kind: "loading" } });
  assert.deepEqual(messages, [], "an intermediate reading is not a completed announcement");
  const settled = { dashboard: available("dashboard", "0.0.2"), gateway: available("gateway") };
  announcements.update(settled);
  assert.deepEqual(messages, ["Versions différentes"], "unchanged computed mismatch must be announced at completion");
  announcements.update(settled);
  assert.deepEqual(messages, ["Versions différentes"], "the same settled message is not repeatedly announced");
  announcements.update({ dashboard: { kind: "loading" }, gateway: { kind: "loading" } });
  announcements.update({ dashboard: available("dashboard"), gateway: available("gateway") });
  assert.deepEqual(messages, ["Versions différentes", "Version concordante · build inconnu"], "a changed settled result remains observable");
});

test("public reads use fixed routes, same-origin credentials for forward_auth proxies, no redirect/cache, and preserve the actual component", async () => {
  const calls = [];
  const request = async function (path, options) {
    assert.equal(this, undefined); calls.push({ path, options });
    return Response.json(status(path.includes("gateway") ? "gateway" : "dashboard", "0.0.2"));
  };
  assert.equal((await readBuildStatus("dashboard", request)).identity.version, "0.0.2");
  assert.equal((await readBuildStatus("gateway", request)).identity.component, "gateway");
  assert.deepEqual(calls.map((call) => call.path), ["/api/v1/status", "/api/v1/gateway/status"]);
  for (const { options } of calls) {
    assert.equal(options.method, "GET"); assert.equal(options.credentials, "same-origin");
    assert.equal(options.cache, "no-store"); assert.equal(options.redirect, "error");
    assert.equal(options.referrerPolicy, "no-referrer"); assert.deepEqual(options.headers, { Accept: "application/json" });
    assert.ok(options.signal instanceof AbortSignal); assert.equal(options.body, undefined);
  }
});

test("old servers, HTTP errors, non-JSON, malformed or oversized bodies remain unavailable", async () => {
  const dto = status();
  const validJson = JSON.stringify(dto);
  const oversizedJson = validJson + " ".repeat(4097 - new TextEncoder().encode(validJson).byteLength);
  assert.deepEqual(JSON.parse(oversizedJson), dto, "byte-limit fixture remains valid JSON and DTO");
  assert.equal(new TextEncoder().encode(oversizedJson).byteLength, 4097);
  assert.deepEqual(await readBuildStatus("dashboard", async () => new Response(validJson, { headers: { "content-type": "application/json" } })),
    { kind: "available", identity: dto }, "otherwise identical public DTO is accepted");
  for (const [response, reason] of [
    [new Response(null, { status: 404 }), "unsupported"], [new Response(null, { status: 503 }), "http"],
    [new Response(validJson, { headers: { "content-type": "text/html" } }), "invalid"],
    [new Response("{", { headers: { "content-type": "application/json" } }), "invalid"],
    [Response.json(status("gateway")), "invalid"],
    [Response.json({ ...status(), private: "never displayed" }), "invalid"],
    [new Response(oversizedJson, { headers: { "content-type": "application/json" } }), "invalid"],
    [new Response(validJson, { headers: { "content-type": "application/json", "content-length": "4097" } }), "invalid"],
  ]) assert.deepEqual(await readBuildStatus("dashboard", async () => response), { kind: "unavailable", reason });
  assert.deepEqual(await readBuildStatus("gateway", async () => { throw new Error("private detail"); }),
    { kind: "unavailable", reason: "network" });
});

test("deadline includes a blocked response body and cancellation does not wait for its source", async () => {
  let cancelled = false;
  const body = new ReadableStream({ pull() { return new Promise(() => {}); }, cancel() { cancelled = true; return new Promise(() => {}); } });
  const result = await readBuildStatus("dashboard", async () => new Response(body, { headers: { "content-type": "application/json" } }), 10);
  assert.deepEqual(result, { kind: "unavailable", reason: "timeout" }); assert.equal(cancelled, true);
  assert.deepEqual(await readBuildStatus("gateway", () => new Promise(() => {}), 10), { kind: "unavailable", reason: "timeout" });
});

test("byte bound applies across chunks and malformed UTF-8 is refused", async () => {
  const dto = status();
  const validJson = JSON.stringify(dto);
  const encoder = new TextEncoder();
  const padded = validJson + " ".repeat(4097 - encoder.encode(validJson).byteLength);
  const bytes = encoder.encode(padded);
  assert.deepEqual(JSON.parse(padded), dto);
  assert.equal(bytes.byteLength, 4097);
  const chunks = new ReadableStream({ start(controller) {
    controller.enqueue(bytes.slice(0, 2048)); controller.enqueue(bytes.slice(2048)); controller.close();
  } });
  assert.deepEqual(await readBuildStatus("dashboard", async () => new Response(chunks, { headers: { "content-type": "application/json" } })),
    { kind: "unavailable", reason: "invalid" });
  assert.deepEqual(await readBuildStatus("dashboard", async () => new Response(new Uint8Array([0xff]), { headers: { "content-type": "application/json" } })),
    { kind: "unavailable", reason: "invalid" });
  const fragmented = (emptyChunks) => new ReadableStream({ start(controller) {
    for (let index = 0; index < emptyChunks; index++) controller.enqueue(new Uint8Array(0));
    controller.enqueue(encoder.encode(validJson));
    controller.close();
  } });
  assert.deepEqual(await readBuildStatus("dashboard", async () => new Response(fragmented(127), { headers: { "content-type": "application/json" } })),
    { kind: "available", identity: dto }, "128 chunks are accepted, including a valid final DTO");
  assert.deepEqual(await readBuildStatus("dashboard", async () => new Response(fragmented(128), { headers: { "content-type": "application/json" } })),
    { kind: "unavailable", reason: "invalid" });
});

test("refresh is explicit and serialized; delayed identity reads never publish after close", async () => {
  const pending = []; const publications = [];
  const store = new BuildIdentityStore(async (path) => new Promise((resolve) => pending.push({ path, resolve })));
  store.subscribe((state) => publications.push(state));
  const first = store.refresh(); const second = store.refresh();
  assert.equal(pending.length, 2, "only one request per service while in flight");
  for (const item of pending) item.resolve(Response.json(status(item.path.includes("gateway") ? "gateway" : "dashboard")));
  await Promise.all([first, second]); assert.equal(publications.at(-1).gateway.kind, "available");
  assert.equal(pending.length, 2, "no background poll after completion");
  const last = store.refresh(); const count = publications.length; store.close();
  for (const item of pending.slice(2)) item.resolve(Response.json(status(item.path.includes("gateway") ? "gateway" : "dashboard")));
  await last; assert.equal(publications.length, count, "closed view cannot republish a late response");
});

test("M173: readBuildStatus sends credentials same-origin to pass forward_auth reverse proxies", async () => {
  const seen = [];
  const gatedRequest = async (path, options) => {
    seen.push({ path, credentials: options.credentials });
    if (options.credentials !== "same-origin") {
      return Response.json({ error: "demo_access_required" }, { status: 401 });
    }
    return Response.json(status(path.includes("gateway") ? "gateway" : "dashboard", "0.0.2"));
  };
  assert.equal((await readBuildStatus("dashboard", gatedRequest)).kind, "available");
  assert.equal((await readBuildStatus("gateway", gatedRequest)).kind, "available");
  assert.deepEqual(seen, [
    { path: "/api/v1/status", credentials: "same-origin" },
    { path: "/api/v1/gateway/status", credentials: "same-origin" },
  ]);
});
