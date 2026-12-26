import assert from "node:assert/strict";
import { test } from "node:test";
import { HumanApiError } from "../src/human-api.ts";
import { parseHumanEvent } from "../src/human-model.ts";
import { context, event } from "./human-fixtures.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

const row = n => parseHumanEvent({
  metadata: {...event().metadata, id:"00000000-0000-4000-8000-" + String(n).padStart(12,"0"),
    resource_display_name:"Project " + n},
  content:null,
},"metadata");

async function journal(t) {
  let clock = Date.parse("2026-10-25T01:00:00Z");
  const pending = [], connections = [];
  t.mock.method(Date, "now", () => clock);
  t.mock.method(globalThis, "setTimeout", (run,ms) => {
    const timer={run,ms}; pending.push(timer); return timer;
  });
  t.mock.method(globalThis, "clearTimeout", timer => {
    const i=pending.indexOf(timer);
    if(i>=0) pending.splice(i,1);
  });
  const api = {
    recentEvents:async()=>({items:[row(1)],next_cursor:null,live_cursor:"p1"}),
    listen({cursor},signal,send,status) {
      const connection = Promise.withResolvers();
      connections.push({cursor,signal,send,status,reject:connection.reject});
      status("live");
      return connection.promise;
    },
  };
  const props={api,context:context(),refreshSignal:0};
  const ui=shallowView("views/JournalView","JournalView",props,"en");
  t.after(()=>ui.close());
  ui.render();
  await ui.settle();
  const current=()=>connections.at(-1);
  return {
    current,connections,
    refresh: async () => {props.refreshSignal++; ui.render(); await ui.settle();},
    delays:()=>pending.map(t=>t.ms),
    stale:()=>ui.render().some(n=>n.children===ui.t("staleWarning")),
    names:()=>ui.render().filter(n=>n["data-label"]===ui.t("resourceColumn")).map(n=>n.children),
    badge:()=>textOf([ui.render().find(n=>n["data-testid"]==="journal-live-badge")]),
    fail:async elapsed=>{
      clock+=elapsed;
      current().reject(new HumanApiError(503,"unavailable","unavailable","retry"));
      await ui.settle();
    },
    reconnect:async()=>{
      assert.equal(pending.length,1);
      const timer=pending.shift();
      clock+=timer.ms;
      timer.run();
      await ui.settle();
    },
  };
}

test("the visible stream stops after six retries without changing the last position", async t => {
  const ui=await journal(t);
  for (const delay of [1000,2000,4000,8000,16000,30000]) {
    await ui.fail(2);
    assert.deepEqual(ui.delays(),[delay]);
    await ui.reconnect();
  }
  await ui.fail(2);
  assert.deepEqual(ui.delays(),[]);
  assert.deepEqual(ui.connections.map(s=>s.cursor),Array(7).fill("p1"));
  assert.match(ui.badge(),/Live off/);
  assert.ok(ui.stale());
});

test("the backoff resets only at a full minute of stable connection", async t => {
  const ui=await journal(t);
  await ui.fail(5);
  await ui.reconnect();
  await ui.fail(59999);
  assert.deepEqual(ui.delays(),[2000]);
  await ui.reconnect();
  await ui.fail(60000);
  assert.deepEqual(ui.delays(),[1000]);
});

test("interrupted partial batches remain stale until the next complete window", async t => {
  const ui=await journal(t);
  ui.current().send({items:[row(2)],has_more:true},"p2");
  await ui.fail(1);
  await ui.reconnect();
  assert.equal(ui.current().cursor,"p2");
  ui.current().send({items:[],has_more:false},"p2");
  assert.ok(ui.stale());
  ui.current().send({items:[row(3)],has_more:false},"p3");
  assert.ok(ui.stale());
  ui.current().send({items:[row(3),row(4),row(5)],has_more:false},"p5");
  assert.equal(ui.stale(),false);
  assert.deepEqual(ui.names(),[5,4,3,2,1].map(n=>"Project "+n));
  assert.match(ui.badge(),/received 4/);
});

test("stream status and replayed events never duplicate arrivals", async t => {
  const ui=await journal(t);
  const c=ui.current();
  c.status("retrying");
  assert.ok(ui.stale());
  c.status("live");
  assert.ok(ui.stale(), "a connection alone is not a complete window");
  c.send({items:[row(2)],has_more:false},"p2");
  c.send({items:[row(2)],has_more:false},"p2");
  assert.equal(ui.stale(),false);
  assert.deepEqual(ui.names(),["Project 2","Project 1"]);
  assert.match(ui.badge(),/received 1/);
  c.status("closed");
  assert.match(ui.badge(),/Live off/);
});

test("refresh drops late notifications and pending attempts of the previous stream", async t => {
  const ui=await journal(t);
  const old=ui.current();
  await ui.refresh();
  assert.ok(old.signal.aborted);
  old.status("retrying");
  old.send({items:[row(9)],has_more:false},"p9");
  old.reject(new HumanApiError(503,"unavailable","unavailable","retry"));
  await ui.fail(5);
  assert.deepEqual(ui.delays(),[1000]);
  await ui.refresh();
  assert.deepEqual(ui.delays(),[]);
  assert.equal(ui.connections.length,3);
  assert.deepEqual(ui.names(),["Project 1"]);
  assert.match(ui.badge(),/Live connected/);
  assert.equal(ui.stale(),false);
});
