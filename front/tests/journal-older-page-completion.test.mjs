import assert from "node:assert/strict";
import { test } from "node:test";
import { dashboard } from "./dashboard-render.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

const event = n => ({metadata:{
  id:String(n), kind:"allocation.finished", received_at:"2026-03-29T04:29:0" + n + "Z",
  source:"worker", provenance:"observed", decision:"allow",
  resource:{kind:"project",resource_id:"project-"+n}, resource_display_name:"Projet "+n,
}});
const packet = (rows, index, cursor) => ({
  items:rows.map(event), next_cursor:cursor, live_cursor:null,
  read_receipt:{request_id:"batch-"+index, audit_event_id:"event-"+index,
    received_at:"2026-03-29T04:30:0"+index+"Z"},
});
for (const locale of ["fr","en"]) {
  for (const finalRows of [[],[4,3],[3,2,1]]) {
    for (const move of [true,false]) {
      test("older page completion " + locale + " rows=" + finalRows.length + " leave=" + move, async () => {
        const pending = [], requests=[];
        const api = {
          recentEvents:({cursor})=>{
            requests.push(cursor??null);
            if (!cursor) return Promise.resolve(packet([6,5,4], 1, "before-4"));
            const deferred=Promise.withResolvers();
            pending.push(deferred);
            return deferred.promise;
          },
          journalTrends:async()=>({buckets:[]}),
        };
        const ui=shallowView("views/JournalView","JournalView",dashboard(api),locale);
        const get=(nodes,key)=>nodes.find(x=>x["data-testid"]==="journal-"+key);
        const stages=(nodes,rows,index)=>{
          assert.deepEqual(nodes.filter(n=>n.iso).map(n=>Number(n.iso.at(-2))), rows);
          assert.ok(textOf(get(nodes,"shown-count")).endsWith(rows.length+" / "+rows.length));
          assert.ok(nodes.some(n=>n.tag==="time" && n.dateTime==="2026-03-29T04:30:0"+index+"Z"));
          assert.deepEqual(nodes.filter(n=>n.entries).flatMap(n=>n.entries.map(o=>o.value)),
            ["batch-"+index,"event-"+index]);
        };
        try {
          ui.render();
          let nodes=await ui.settle();
          stages(nodes,[6,5,4],1);
          const first=get(nodes,"load-older");
          first.onClick(); first.onClick();
          nodes=ui.render();
          assert.equal(get(nodes,"load-older").loading,true);
          assert.deepEqual(requests,[null,"before-4"]);
          pending[0].resolve(packet([4,3],2,"before-3"));
          nodes=await ui.settle();
          stages(nodes,[6,5,4,3],2);
          const next=get(nodes,"load-older");
          const table={activeElement:null};
          const trigger={ownerDocument:table};
          let transferred=0;
          next.ref.current=trigger;
          get(nodes,"shown-count").ref.current={focus:()=>{transferred++;}};
          table.activeElement=trigger;
          next.onClick();
          if(move) table.activeElement={};
          assert.equal(get(ui.render(),"load-older").loading,true);
          pending[1].resolve(packet(finalRows,3,null));
          nodes=await ui.settle();
          const sequence=finalRows.length===3?[6,5,4,3,2,1]:[6,5,4,3];
          stages(nodes,sequence,3);
          assert.equal(transferred,move?0:1);
          assert.equal(get(nodes,"load-older"),undefined);
          assert.deepEqual(requests,[null,"before-4","before-3"]);
        } finally {ui.close();}
      });
    }
  }
}
