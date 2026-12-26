import assert from "node:assert/strict";
import { test } from "node:test";
import { context,event } from "./human-fixtures.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

for(const [zone,first,last] of [
  ["Europe/Paris","2026-10-25T00:15:17Z","2026-10-25T01:15:17Z"],
  ["America/New_York","2026-11-01T05:30:09Z","2026-11-01T06:30:09Z"],
  ["Australia/Lord_Howe","2026-04-04T14:45:19Z","2026-04-04T15:15:19Z"],
]) for(const locale of ["fr","en"]) {
  test("successive Journal page times remain distinct at " + zone + " fallback, " + locale, async t => {
    const previous=process.env.TZ;
    t.after(()=>{ if (previous===undefined) delete process.env.TZ; else process.env.TZ=previous; });
    process.env.TZ=zone;
    const tag=locale==="fr"?"fr-FR":"en-US";
    const wall=new Intl.DateTimeFormat(tag,{timeStyle:"medium"});
    assert.equal(wall.format(new Date(first)),wall.format(new Date(last)));
    let calls=0;
    const api={recentEvents:async()=>{
      const i=calls++;
      const row=event();
      row.metadata.id="00000000-0000-4000-8000-00000000000"+(i+1);
      return {items:[row],next_cursor:i?null:"page2",live_cursor:null,
        read_receipt:{request_id:"r"+i,audit_event_id:"e"+i,received_at:i?last:first}};
    }};
    const ui=shallowView("views/JournalView","JournalView",{context:context(),refreshSignal:0,api},locale);
    t.after(()=>ui.close());
    const time=(nodes,iso)=>{
      const stamp=nodes.find(n=>n.tag==="time"&&n.dateTime===iso);
      assert.ok(stamp);
      return textOf(stamp);
    };
    ui.render();
    const initial=await ui.settle();
    const left=time(initial,first);
    initial.find(n=>n["data-testid"]==="journal-load-older").onClick();
    ui.render();
    const right=time(await ui.settle(),last);
    assert.equal(calls,2);
    assert.notEqual(left,right,"the second receipt must be visibly distinct");
    const detailed=new Intl.DateTimeFormat(tag,{dateStyle:"medium",timeStyle:"long"});
    assert.deepEqual([left,right],[first,last].map(iso=>detailed.format(new Date(iso))));
  });
}
