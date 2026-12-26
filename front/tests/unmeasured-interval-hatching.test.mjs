import assert from "node:assert/strict";
import { test } from "node:test";
import { shallowView, textOf, collect } from "./r2-view-harness.mjs";

for(const locale of ["fr","en"]) {
  test("locate missing measurements even when every observed count is zero, " + locale, () => {
    for(const flags of [[true,false],[false,true],[true,false,true],[true,true],[false,false],[false,false,false,false,false,false,true]]){
      const points=flags.map((indeterminate,i)=>({
        label:"T"+i, rangeLabel:"Interval "+i, allow:0, review:0, deny:0, indeterminate,
      }));
      const ui=shallowView("components/charts/ActivityLatencyChart","ActivityLatencyChart",
        {points,showLatency:false},locale);
      try {
        const nodes=ui.render();
        const zones=nodes.filter(n=>n.tag==="ReferenceArea");
        assert.deepEqual(zones.map(z=>z.x1),points.filter(p=>p.indeterminate).map(p=>p.label),
          "the chart must locate each missing measurement");
        const rows=nodes.filter(n=>n.tag==="tr").slice(1);
        for(const [i,payload] of points.entries()){
          const box={x:22+i*40,y:8,width:24,height:160};
          const zone=zones.find(z=>z.x1===payload.label && z.x2===payload.label && z.yAxisId==="count");
          const mark=zone?.shape(box);
          const hatch=collect(mark).filter(n=>n.tag==="line");
          const unknown=locale==="fr"?"Couverture indéterminée":"Indeterminate coverage";
          assert.equal(textOf(rows[i]).includes(unknown),flags[i]);
          assert.equal(hatch.length>0,flags[i],"only unmeasured intervals get strokes");
          if(flags[i]){
            assert.equal(zone.ifOverflow,"hidden","clip fractional terminal bands to the plot");
            for(const [key,value] of Object.entries(box))assert.equal(mark.props[key],value);
            assert.ok(hatch.every(n=>n.x1!==n.x2&&n.y1!==n.y2));
            assert.ok(textOf(mark).includes(unknown));
            assert.ok(textOf(mark).includes(payload.rangeLabel));
          }
        }
      } finally {ui.close();}
    }
  });
}
