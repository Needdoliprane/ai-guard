import assert from "node:assert/strict";
import { test } from "node:test";
import { collect, shallowView, textOf } from "./r2-view-harness.mjs";

const point = {label:"10:00", rangeLabel:"10:00 – 11:00 UTC", allow:5, deny:2, review:4};
function chart(t,locale,points,showLatency) {
  const ui = shallowView("components/charts/ActivityLatencyChart", "ActivityLatencyChart",
    {points,showLatency}, locale);
  t.after(() => ui.close());
  const nodes=ui.render();
  const tip=nodes.find(n=>n.tag==="Tooltip").content;
  return {nodes,tip,tooltip: row=>tip({active:true,payload:[{payload:row}]}),label:ui.t};
}

for (const locale of ["fr","en"]) {
  test(`indeterminate buckets never become rows of zero counts (${locale})`, t => {
    const known={...point,unspecified:3};
    const unknown={...point,rangeLabel:"11:00 – 12:00 UTC",allow:0,review:0,deny:0,indeterminate:true};
    const none={...unknown,rangeLabel:"12:00 – 13:00 UTC",indeterminate:false};
    const {nodes,tip,tooltip,label}=chart(t,locale,[known,unknown,none],false);
    for(const input of [{active:false,payload:[{payload:known}]},{active:true},{active:true,payload:[]},
      {active:true,payload:[{}]}]) assert.equal(tip(input),null);
    const rows = nodes.filter(n=>n.tag==="tr").slice(1);
    const cells = row => collect(row.children).filter(n=>n.tag==="td").map(n=>textOf([n]));
    assert.deepEqual(cells(rows[0]),["5","4","2","3"]);
    assert.deepEqual(cells(rows[1]),[label("indeterminateCoverage")]);
    assert.deepEqual(cells(rows[2]),["0","0","0","0"]);
    const tipNumbers = row => collect(tooltip(row)).filter(n=>n.tag==="strong").map(n=>textOf([n]));
    assert.deepEqual(tipNumbers(known),["5","4","2","3"]);
    assert.deepEqual(tipNumbers(unknown),[]);
    assert.ok(textOf(tooltip(unknown)).includes(label("indeterminateCoverage")));
    assert.deepEqual(tipNumbers(none),["0","0","0"]);
  });

  test(`partial latency reports distinguish the observed zero from a missing percentile (${locale})`, t => {
    const p50 = {...point,p50Ms:0,p95Ms:null};
    const p95 = {...point,p50Ms:null,p95Ms:25};
    const gap = {...point,p50Ms:null,p95Ms:null};
    const empty = {...gap,allow:0,deny:0,review:0};
    const {tooltip}=chart(t,locale,[p50,p95,gap,empty],true);
    const digits = locale === "fr" ? "," : ".";
    const absent = locale === "fr" ? "Durée non mesurée" : "Duration not measured";
    assert.ok(textOf(tooltip(p50)).includes("p500" + digits + "0 ms"));
    assert.ok(!textOf(tooltip(p50)).includes("p95"));
    assert.ok(textOf(tooltip(p95)).includes("p9525" + digits + "0 ms"));
    assert.ok(!textOf(tooltip(p95)).includes("p50"));
    assert.ok(textOf(tooltip(gap)).includes(absent));
    assert.ok(!textOf(tooltip(empty)).includes(absent));
  });
}
