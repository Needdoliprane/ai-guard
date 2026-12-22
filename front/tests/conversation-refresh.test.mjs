import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { parseSessionConversation } from "../src/session-message-model.ts";
import { view } from "./dashboard-render.mjs";
import { context, catalogue, resource, uuid, principal } from "./human-fixtures.mjs";

const ctx = { ...context(), operations: catalogue({
  resources_read: ["granted", "own_and_shared"],
  session_message_send: ["granted", "own_and_shared", "available"],
}) };
const channel = parseSessionConversation({
  version: 1, session_id: uuid, tenant_id: ctx.tenant_id, source_id: "fixture",
  input_epoch: 1, status: "active", provider: "fixture", protocol: "deterministic_peer_v1",
  expires_at: "2099-12-21T00:00:00Z", messages: [],
}, uuid, ctx.tenant_id);

async function openChannel(read) {
  const props = {
    api: {
      resources: async () => ({ items: [resource(uuid)], next_cursor: null }),
      sessionConversation: read,
    },
    context: ctx, principal, capabilities: { features: { persistent_sessions_enabled: false } },
    refreshSignal: 0,
  };
  const render = view("views/SessionsView", "SessionsView", props);
  async function settle() {
    render();
    await setImmediate();
    render();
    await setImmediate();
    return render();
  }
  const first = await settle();
  return { first, refresh: async () => { props.refreshSignal++; return settle(); } };
}

test("FIAB-173: refresh retries a failed conversation without losing the same channel draft", async () => {
  let reads = 0;
  const ui = await openChannel(async id => {
    assert.equal(id, uuid);
    if (++reads === 1) throw Error("incident-503");
    return channel;
  });
  const input = list => list.find(p => p["data-testid"] === "session-instruction-input");
  assert.ok(ui.first.some(p => p.children === "incident-503"));
  const retry = await ui.refresh();
  assert.equal(reads, 2);
  assert.ok(!retry.some(p => p.children === "incident-503"));
  input(retry).onChange({ target: { value: "draft" } });
  assert.equal(input(await ui.refresh()).value, "draft");
});

test("an empty read error never describes the session channel as ready", async () => {
  const ui = await openChannel(async () => { throw Error("   "); });
  assert.ok(!ui.first.some(p => p.children === "Channel ready"));
  assert.ok(ui.first.some(p => p.children === "unavailable"));
});
