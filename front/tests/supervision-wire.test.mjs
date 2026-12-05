// Opt-in: exact responses of the real Rust gateway, captured by tests/supervision_stack_api.rs in the same
// private QA run, checked against the federation contract and decoded by the applicable product parsers. Without the directory these tests are skipped
// (NOT_RUN, never PASS). Nothing here is imported by the application.
import assert from "node:assert/strict";
import { test } from "node:test";
import { lstatSync, readFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { brokerUuid, parseHumanEventPage, parseHumanWorkerPage, parseResourcePage } from "../src/human-model.ts";
import { defaultFleetFilter, filterWorkers, joinFleet, sessionResource, sortWorkers, workerActivity, workerFlags } from "../src/supervision-model.ts";

const directory = process.env.AIGUARD_SUPERVISION_WIRE_DIR;
const read = (name) => {
  assert.ok(isAbsolute(directory), "the wire directory is the absolute QA-owned path");
  const parent = lstatSync(directory);
  assert.ok(parent.isDirectory() && !parent.isSymbolicLink()); assert.equal(parent.mode & 0o777, 0o700);
  const path = join(directory, name); const metadata = lstatSync(path);
  assert.ok(metadata.isFile() && !metadata.isSymbolicLink(), `${name} was captured by its Rust parent`);
  assert.equal(metadata.mode & 0o777, 0o600); assert.ok(metadata.size > 0 && metadata.size <= 2 * 256 * 1024 + 4096);
  return JSON.parse(readFileSync(path, "utf8"));
};

function readFederation(name) {
  const { workers: workerPage, brokers, ...envelope } = read(name);
  assert.deepEqual(envelope, { version: 1, source: "tenant_federation_registry", consistency: "independent_snapshots",
    coverage: "partial", runtime_inventory: "unknown" });
  const workers = parseHumanWorkerPage(workerPage);
  // The composed route publishes the flat human broker registry. The owned route has a separate profile.
  assert.equal(brokers.version, 1);
  assert.equal(brokers.source, "tenant_broker_registry");
  assert.equal(brokers.consistency, "live_keyset");
  assert.equal(brokers.runtime_inventory, "unknown");
  assert.ok(brokers.context_id === workers.context_id && brokers.authorization_version === workers.authorization_version,
    "both registries belong to the same admitted context and rights revision");
  assert.ok(brokerUuid(brokers.read_receipt.request_id) && brokerUuid(brokers.read_receipt.audit_event_id));
  assert.notEqual(brokers.read_receipt.audit_event_id, workers.read_receipt.audit_event_id);
  assert.equal(brokers.has_more, false);
  assert.equal(brokers.next_cursor, null);
  for (const broker of brokers.items) assert.ok(brokerUuid(broker.broker_id) && brokerUuid(broker.incarnation_id));
  return { workers, brokers };
}

test("the real federation pages join and filter workers by their registered broker identities", { skip: !directory }, () => {
  const { workers: first, brokers } = readFederation("federation-first.json");
  const { workers: next, brokers: nextBrokers } = readFederation("federation-next.json");
  assert.ok(first.context_id === next.context_id && first.authorization_version === next.authorization_version);
  assert.equal(new Set([first, next, brokers, nextBrokers].map(page => page.read_receipt.audit_event_id)).size, 4);
  assert.ok(first.items.length >= 1 && first.items.length <= 100);
  assert.equal(first.has_more, true); assert.equal(next.has_more, false);
  assert.equal(brokers.items.length, 3);
  assert.deepEqual(brokers.items.map(broker => broker.state).sort(), ["current", "revoked", "unseen"]);
  const brokerIds = brokers.items.map(broker => broker.broker_id);
  assert.equal(new Set(brokerIds).size, 3);
  assert.deepEqual(nextBrokers.items.map(broker => broker.broker_id), brokerIds);
  const workers = [...first.items, ...next.items];
  assert.equal(new Set(workers.map((item) => item.worker_id)).size, workers.length, "no row repeats across the two real pages");
  assert.equal(workers.length, 120);
  const groups = joinFleet(brokers.items, workers);
  assert.deepEqual(groups.filter((group) => group.kind === "broker").map((group) => group.key), brokers.items.map((item) => item.broker_id));
  assert.ok(groups.some((group) => group.kind === "unregistered" && group.workers.length > 0), "the unregistered authority keeps its workers");
  assert.equal(groups.some((group) => group.kind === "unlisted_broker"), false, "every referenced broker is on the real broker page");
  assert.equal(new Set(groups.flatMap((group) => group.workers.map((item) => item.worker_id))).size, workers.length, "the join loses no real row");
  const states = new Set(workers.map((item) => item.state));
  for (const state of ["reserved", "running", "terminal", "in_doubt", "cancelled"]) assert.ok(states.has(state));
  const counts = { open: 0, uncertain: 0, ended: 0 }; for (const item of workers) counts[workerActivity(item.state)]++;
  assert.equal(counts.open + counts.uncertain + counts.ended, workers.length);
  assert.ok(counts.open > 0 && counts.uncertain > 0 && counts.ended > 0);
  assert.equal(filterWorkers(workers, { ...defaultFleetFilter(), activity: "uncertain" }).length, counts.uncertain);
  assert.ok(workers.some((item) => workerFlags(item).includes("oom_killed")), "a real observed OOM is reported as such");
  assert.ok(workers.some((item) => workerFlags(item).includes("runtime_mismatch")), "a real runtime mismatch is reported as such");
  const sorted = sortWorkers(workers, "activity");
  assert.equal(sorted.length, workers.length); assert.equal(workerActivity(sorted[0].state), "open"); assert.equal(workerActivity(sorted.at(-1).state), "ended");
  const observed = sorted.filter((item) => workerActivity(item.state) === "open" && item.last_observation?.observed_at_status === "known").map((item) => item.last_observation.observed_at);
  assert.deepEqual(observed, [...observed].sort().reverse(), "canonical real dates sort newest first as text");
});

test("a real empty registry decodes as a successful empty read with unknown runtime inventory", { skip: !directory }, () => {
  const { workers, brokers } = readFederation("federation-empty.json");
  assert.deepEqual([workers.items.length, brokers.items.length], [0, 0]);
  assert.equal(workers.has_more, false); assert.equal(workers.runtime_inventory, "unknown");
  assert.deepEqual(joinFleet(brokers.items, workers.items), []);
});

test("real resources and session events decode and link by exact session identifier", { skip: !directory }, () => {
  const resources = parseResourcePage(read("resources-admin.json"));
  const events = parseHumanEventPage(read("events-session.json"));
  assert.ok(resources.items.length >= 10); assert.ok(events.items.length > 0);
  for (const kind of ["session", "agent", "sandbox", "project"]) assert.ok(resources.items.some((item) => item.resource.kind === kind));
  const session = events.items[0].metadata.resource;
  assert.equal(session.kind, "session");
  assert.ok(events.context_id === resources.context_id && events.authorization_version === resources.authorization_version);
  assert.equal(events.view, "metadata");
  assert.ok(events.items.every((item) => item.metadata.resource.kind === "session" &&
    item.metadata.resource.resource_id === session.resource_id && item.content === null));
  const granted = sessionResource(resources.items, session.resource_id);
  assert.ok(granted, "the event session is an explicitly granted resource");
  assert.deepEqual(granted.permissions, { metadata: true, content: false, export: false });
  // Each Rust scenario has its own installation and grants.
  const fleetResources = parseResourcePage(read("resources-fleet.json"));
  const { workers: first } = readFederation("federation-first.json");
  const { workers: next } = readFederation("federation-next.json");
  assert.ok(fleetResources.context_id === first.context_id && fleetResources.authorization_version === first.authorization_version);
  const workers = [...first.items, ...next.items];
  const linked = workers.filter((item) => sessionResource(fleetResources.items, item.session_id));
  const sessions = fleetResources.items.filter(item => item.resource.kind === "session").map(item => item.resource.resource_id);
  assert.ok(sessions.length > 0);
  assert.deepEqual(linked.map(item => item.session_id).sort(), sessions.sort(), "each granted session matches its declared worker by exact identity");
  assert.equal(workers.filter((item) => sessionResource(resources.items, item.session_id)).length, 0, "identifiers of another data set never link");
});
