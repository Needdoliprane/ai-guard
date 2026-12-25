import assert from "node:assert/strict";
import { test } from "node:test";
import { dashboard } from "./dashboard-render.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

for (const locale of ["fr","en"]) {
  test("allocation ordering preserves equal values, row references and units in "+locale, async t => {
    const start=Date.UTC(2028,1,29,23,59,58);
    const at=new Date(start+60000).toISOString();
    const items=[
      [2,250,2],[3,200,1],[1,600,3],[1,700,2],[5,400,1],
    ].map(([seconds,cpu,gib],i)=>{
      const duration=BigInt(seconds)*1000000000n;
      return {
        attempt_id:"observation-"+(i+1), worker_id:"atelier",
        started_at:new Date(start).toISOString(), finished_at:new Date(start+seconds*1000).toISOString(),
        duration_ns:String(duration), cpu_millicore_nanoseconds:String(duration*BigInt(cpu)),
        memory_byte_nanoseconds:String(duration*BigInt(gib)*(2n**30n)), method_version:1,billable:false,
        source:{runtime_kind:"docker",provenance:"observed",container_id:"sample-"+i},
      };
    });
    const data=structuredClone(items);
    const api={quota:async()=>({evaluated_at:at,quota:{},max_timeout_seconds:"60",read_receipt:{}}),
      usage:async()=>({evaluated_at:at,items,next_cursor:null,has_more:false})};
    const ui=shallowView("views/UsageView","UsageView",dashboard(api),locale);
    t.after(()=>ui.close());
    ui.render();
    let nodes=await ui.settle();
    const cells=key=>nodes.filter(n=>n["data-label"]===key).map(n=>textOf(n));
    const orders=[
      ["durationColumn",[3,4,1,2,5],[5,2,1,3,4]],
      ["cpu",[1,2,3,4,5],[5,4,2,3,1]],
      ["memory",[4,2,3,1,5],[5,1,2,3,4]],
    ];
    for(const [key,ascending,descending] of orders) {
      for(const [direction,expected] of [["ascending",ascending],["descending",descending]]) {
        const button=nodes.find(n=>n.tag==="button"&&textOf(n).startsWith(ui.t(key)+" "));
        assert.ok(button,"sorting button "+key);
        button.onClick();
        nodes=ui.render();
        const header=nodes.filter(n=>n["aria-sort"]===direction);
        assert.equal(header.length,1);
        assert.ok(textOf(header[0]).startsWith(ui.t(key)));
        const prefix=locale==="fr"?"Exécution #":"Run #";
        assert.deepEqual(cells("Worker"),expected.map(n=>prefix+n),key+" stable "+direction);
        const facts=nodes.filter(n=>n.entries?.some(e=>e.label==="Attempt ID"))
          .map(n=>Object.fromEntries(n.entries.map(e=>[e.label,e.value])));
        assert.deepEqual(facts.map(f=>f["Attempt ID"]),expected.map(n=>items[n-1].attempt_id));
        assert.deepEqual(facts.map(f=>f["CPU (mCPU·ns)"]),expected.map(n=>items[n-1].cpu_millicore_nanoseconds));
        assert.deepEqual(facts.map(f=>f[locale==="fr"?"Mémoire (octet·ns)":"Memory (byte·ns)"]),
          expected.map(n=>items[n-1].memory_byte_nanoseconds));
        assert.deepEqual(items,data,"the original allocation page is unchanged");
      }
    }
  });
}
