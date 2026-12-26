import assert from "node:assert/strict";
import { test } from "node:test";
import { compileFunction } from "node:vm";
import { mkdtempSync, readFileSync, writeFileSync, existsSync, statSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Use the scripts' metadata projections and HTML writer without encoding media.
const read = f => readFileSync(new URL("../e2e/demos/generate-"+f+".mjs",import.meta.url),"utf8");
const index = read("index"), showcase = read("showcase");
function block(source,start,end) {
  const a=source.indexOf(start), b=source.indexOf(end,a);
  assert.ok(a>=0 && b>a);
  return source.slice(a,b);
}
const indexItem = compileFunction(
  block(index, "  const videoSizeKb =", "  const stepCount =") + "return {videoSizeKb,videoInfo};",
  ["videoPath","videoInfo","statSync"]);
const indexTotal = compileFunction(
  block(index,"  const totalMb =", "  const distinctShas =") + "return [Math.round(totalSec),totalMb];",["entries"]);
const add = compileFunction(
  block(showcase,"    demos.push({", "\n  }\n"),
  ["demos","slug","info","mp4","statSync","title","promise","mode","chapters","steps","probes"]);
const publish = compileFunction(
  block(showcase, "function escapeHtml(", "function parseChapters(")
    + block(showcase, "function writeOfflineShowcaseHtml(", "function main()") + "\nreturn writeOfflineShowcaseHtml;",
  ["DEMO_ROOT","join","readFileSync","existsSync","writeFileSync"]);

for (const [label, count, microseconds, bytes] of [
  ["whole units",3,11_000_000,1_048_576],
  ["fractional clip lengths",3,10_160_000,1_048_576],
  ["frame based durations",60,10_166_667,1_048_576],
  ["individual sizes below the next KiB",120,11_000_000,1_049_076],
]) {
  test("catalogue totals are rounded once, " + label, t => {
    const dir=mkdtempSync(join(tmpdir(),"demo-stats-"));
    t.after(()=>rmSync(dir,{recursive:true}));
    const sample=join(dir,"sizing.txt");
    writeFileSync(sample,"a".repeat(bytes));
    const demos=[], entries=[];
    const info={duration:microseconds/1_000_000,width:1920,height:1080,codec:"h264"};
    const report={verdict:"PASS",counts:{probes:1,geometry_shots:1}};
    for(let i=0;i<count;i++){
      add(demos,"demo-"+i,info,sample,statSync,"Exemple","Total","offline",[],[],report);
      entries.push(indexItem(sample,info,statSync));
    }
    publish(dir,join,readFileSync,existsSync,writeFileSync)(demos,[]);
    const page=readFileSync(join(dir,"showcase.html"),"utf8");
    const [,seconds,mib]=page.match(/<strong>(\d+) s \(([\d.]+) Mio\)<\/strong>Durée démos/);
    const expectedSeconds = Math.floor((microseconds*count+500_000)/1_000_000);
    const tenths = Math.floor((bytes*count*10+524_288)/1_048_576);
    const expected=[expectedSeconds, (tenths/10).toFixed(1)];
    assert.deepEqual([indexTotal(entries),[Number(seconds),mib]],[expected,expected]);
  });
}

function permutations(values) {
  if (values.length < 2) return [values];
  return values.flatMap((first, i) =>
    permutations(values.filter((_, n) => n !== i)).map(rest => [first, ...rest]));
}

const seconds = compileFunction(
  block(showcase, "  const totalSec =","  const html =") + "return [totalSec,totalMb];", ["demos"]);
const rows = Array.from(index.matchAll(/\$\{([^{}]*videoSizeKb[^{}]*)\} Kio/g),
  m => compileFunction("return " + m[1], ["e"]));

for (const offset of [-1, 0, 1]) {
  test("all 24 frame orders round a half second consistently, offset µs " + offset, () => {
    const clips = [567n,711n,1924n,353n].map(n => (n * 1_000_000n + 15n) / 30n);
    clips[0] += BigInt(offset);
    const orders = permutations(clips);
    const mismatches = [0,0];
    assert.equal(orders.length,24);
    for (const order of orders) {
      const entries=[], demos=[];
      const bytes=1_049_076;
      const stat=()=>({ size:bytes });
      for(const us of order) {
        const info={ duration:Number(us)/1e6, width:1920, height:1080, codec:"h264" };
        entries.push(indexItem("sample",info,stat));
        add(demos,"demo-"+entries.length,info,"sample",stat,"Exemple","Total","offline",[],[],
          {verdict:"PASS",counts:{probes:1,geometry_shots:1}});
      }
      const total = order.reduce((s,n)=>s+n,0n);
      assert.equal(total,118_500_000n+BigInt(offset));
      const expected=Number((total+500_000n)/1_000_000n);
      const values=[indexTotal(entries),seconds(demos)];
      values.forEach(([s,mib],i)=>{
        if (s !== expected) mismatches[i]++;
        assert.equal(mib,"4.0");
      });
    }
    console.log("offset-us",offset,"orders",orders.length,"bad-index",mismatches[0],"bad-show",mismatches[1]);
    assert.deepEqual(mismatches,[0,0]);
  });
}

test("both human index tables display integral KiB", () => {
  assert.equal(rows.length,2);
  for (const bytes of [1_049_076,1_049_088,1_049_089]) {
    const entry=indexItem("sample",{},()=>({size:bytes}));
    assert.deepEqual(rows.map(row=>row(entry)),Array(2).fill(Math.floor((bytes+512)/1024)));
  }
});

test("aggregation must preserve the existing segment positions", () => {
  const limits = compileFunction(
    block(showcase,"      const maxStart =", "      const clipOut =") +
      "return [start.toFixed(2),dur.toFixed(2)];", ["demo","seg"]);
  const demos=[], segment={start:50,dur:6};
  for (const frames of [305,353,567,711,1924]) {
    const duration=Math.round(frames*1e6/30)/1e6;
    const info={duration,width:1920,height:1080,codec:"h264"};
    add(demos,"demo-"+frames,info,"sample",()=>({size:1_049_076}),"Total","Exemple","local",[],[],
      {verdict:"PASS",counts:{probes:1,geometry_shots:1}});
    const prior={durationSec:Number(duration.toFixed(1))};
    const observed=limits(demos.at(-1),segment);
    console.log("segment",frames,"previous",limits(prior,segment),"observed",observed);
    assert.deepEqual(observed,limits(prior,segment));
  }
});
