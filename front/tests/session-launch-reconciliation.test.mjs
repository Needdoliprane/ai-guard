import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiError, HumanSuperseded } from "../src/human-api.ts";
import { SessionLaunchJourney } from "../src/session-launch-flow.ts";
import { uuid, secondUuid } from "./human-fixtures.mjs";

test("one pending preparation survives another click and a superseded response", async () => {
  const calls = [];
  const journey = new SessionLaunchJourney(() => uuid);
  const pending = Promise.withResolvers();
  const first = journey.prepare("pair", id => { calls.push(id); return pending.promise; });
  assert.equal(journey.prepareOperationId, uuid);
  assert.deepEqual(journey.pendingOperation(), { kind: "prepare", operationId: uuid });
  assert.equal(await journey.prepare("other", async id => { calls.push(id); }), "preparing");
  journey.reset();
  journey.forgetPreparation();
  assert.equal(journey.phase, "preparing");
  pending.reject(new HumanSuperseded());
  await assert.rejects(first, HumanSuperseded);
  assert.equal(journey.phase, "editing");
  assert.deepEqual(calls, [uuid]);
  await journey.prepare("pair", async id => ({ operation_id: id }));
  assert.equal(journey.pendingOperation(), null);
  const held = journey.preparation;
  await assert.rejects(journey.prepare("replacement", async () => { throw new HumanSuperseded(); }), HumanSuperseded);
  assert.equal(journey.phase, "prepared");
  assert.equal(journey.preparation, held);
});

test("superseding a retry preserves the unresolved launch and its operation", async () => {
  const ids = [uuid, secondUuid];
  const journey = new SessionLaunchJourney(() => ids.shift());
  const attempts = [];
  await journey.prepare("pair", async id => ({ operation_id: id }));
  const interrupt = async id => { attempts.push(id); throw new HumanSuperseded(); };
  await assert.rejects(journey.launch("pair", interrupt), HumanSuperseded);
  assert.equal(journey.phase, "prepared");
  await journey.launch("pair", async id => { attempts.push(id); throw new Error("reply lost"); });
  assert.equal(journey.launchUnknown, true);
  await assert.rejects(journey.launch("pair", interrupt), HumanSuperseded);
  assert.equal(journey.phase, "unknown");
  assert.deepEqual(journey.pendingOperation(), { kind: "launch", operationId: secondUuid });
  assert.equal(await journey.prepare("other", async id => { attempts.push(id); }), "unknown");
  await journey.launch("pair", async id => { attempts.push(id); return { operation_id: id, replayed: true }; });
  assert.deepEqual(attempts, Array(4).fill(secondUuid));
  assert.equal(journey.phase, "launched");
  assert.equal(journey.launchOperationId, null);
  assert.equal(journey.receipt.replayed, true);
});


test("a double click cannot duplicate a launch, and a confirmed conflict ends the attempt", async () => {
  const ids = [uuid, secondUuid];
  const journey = new SessionLaunchJourney(() => ids.shift());
  const pending = Promise.withResolvers();
  await journey.prepare("pair", async id => ({ operation_id: id }));
  const calls = [];
  const first = journey.launch("pair", id => { calls.push(id); return pending.promise; });
  assert.equal(await journey.launch("pair", async id => { calls.push(id); }), "launching");
  assert.deepEqual(calls, [secondUuid]);
  pending.reject(new HumanApiError(409, "conflict", "Revision changed", "retry"));
  assert.equal(await first, "conflict");
  assert.equal(journey.pendingOperation(), null);
  assert.equal(journey.receipt, null);
  journey.forgetPreparation();
  assert.equal(journey.preparation, null);
  assert.equal(journey.phase, "conflict");
});
