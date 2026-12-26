import assert from "node:assert/strict";
import { test } from "node:test";
import { compileFunction } from "node:vm";
import { mkdtempSync, readFileSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import ts from "typescript";

// The real text writers are embedded in scripts with a media pipeline at top level.
function section(path, left, right) {
  const source = readFileSync(new URL("../e2e/demos/" + path, import.meta.url), "utf8");
  const a = source.indexOf(left), b = source.indexOf(right, a);
  assert.ok(a >= 0 && b > a, path);
  return source.slice(a,b);
}
const kit = "helpers/demo-kit.ts";
const typescript = section(kit,"function formatChapterTimestamp(", "function probeVideoMp4(")
  + section(kit,"    const trimOffset =", "    const verdict = oracle.finalize");
const writeKit = compileFunction(ts.transpileModule(typescript, {
  compilerOptions:{ target:ts.ScriptTarget.ES2022, module:ts.ModuleKind.None },
}).outputText, ["steps","meta","videoProbe","args","writeFileSync","join"]);
const writeIndex = compileFunction(section("generate-index.mjs","  const chaptersRaw =", "  const srtRaw ="),
  ["dirPath","videoInfo","readFileSync","writeFileSync","existsSync","join"]);
const ms = text => {
  const [,h,m,s,f] = /^(\d+):(\d\d):(\d\d),(\d{3})$/.exec(text);
  return Number(h)*3600000 + Number(m)*60000 + Number(s)*1000 + Number(f);
};

for (const writer of ["kit", "index"]) {
  function run(t, seconds, duration) {
    const dir = mkdtempSync(join(tmpdir(),"demo-cues-"));
    t.after(() => rmSync(dir,{recursive:true}));
    if (writer === "kit") {
      const steps = seconds.slice(1).map(elapsedSec=>({elapsedSec,title:"Piste "+elapsedSec,detail:"Texte"}));
      writeKit(steps,{title:"Première",promise:"Lecture"},{duration_sec:duration},{outDir:dir},writeFileSync,join);
    } else {
      writeFileSync(join(dir,"chapters.txt"),seconds.map(s=>"00:"+String(s).padStart(2,"0")+" Piste "+s).join("\n"));
      writeFileSync(join(dir,"youtube-description.md"),"Lecture\n");
      writeIndex(dir,{duration},readFileSync,writeFileSync,existsSync,join);
    }
    return ["fr","en"].map(locale => readFileSync(join(dir,"subtitles."+locale+".srt"),"utf8")
      .split("\n").filter(line=>line.includes(" --> ")).map(line=>line.split(" --> ").map(ms)));
  }
  for(const [kind,times,duration] of [
    ["ordinary",[0,3,7],12],
    ["tight",[0,1,2,7],12],
    ["last fraction",[0,4,11],11.2],
  ]) {
    test(`${writer}: ${kind} subtitles end within each chapter and the recording`, t => {
      const [fr,en] = run(t,times,duration);
      assert.deepEqual(fr,en);
      assert.deepEqual(fr.map(([start])=>start),times.map(s=>s*1000));
      for (const [i,[start,end]] of fr.entries()) {
        const bound = (times[i+1] ?? duration)*1000;
        assert.ok(start < end && end <= bound,`cue ${i+1}: ${start}..${end} past ${bound}`);
      }
    });
  }
  test(`${writer}: do not invent a cue beyond the end of the recording`, t => {
    assert.throws(() => run(t,[0,3,12],12), /subtitle interval/i);
  });
}
