import assert from "node:assert/strict";
import { test } from "node:test";
import { compileFunction } from "node:vm";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import ts from "typescript";

const file = new URL("../e2e/demos/helpers/demo-kit.ts", import.meta.url);
const source = readFileSync(file, "utf8");
const part = (from, to) => {
  const start = source.indexOf(from), stop = source.indexOf(to, start);
  assert.ok(start >= 0 && stop > start);
  return source.slice(start,stop);
};
const writer = part("function formatChapterTimestamp(", "function probeVideoMp4(")
  + part("    const trimOffset =", "    const verdict = oracle.finalize");
const write = compileFunction(ts.transpileModule(writer, {
  compilerOptions:{target:ts.ScriptTarget.ES2022, module:ts.ModuleKind.None},
}).outputText, ["steps","meta","videoProbe","args","writeFileSync","join"]);

const prefix = "A".repeat(126);
for (const [name, text, expected] of [
  ["short", "Équipe", "Équipe"],
  ["exact", "A".repeat(130), "A".repeat(130)],
  ["plain", "A".repeat(131), "A".repeat(127)+"…"],
  ["emoji", prefix+"📁 fini", prefix+"…"],
  ["combining", prefix+"e\u0301 fini", prefix+"…"],
  ["family", prefix+"👩‍👧 fini", prefix+"…"],
]) {
  test("bilingual subtitle detail keeps whole graphemes, " + name, t => {
    const outDir = mkdtempSync(join(tmpdir(),"demo-detail-"));
    t.after(() => rmSync(outDir, {recursive:true}));
    write([{elapsedSec:3,title:"Lecture",detail:text}],
      {title:"Ouverture",promise:text}, {duration_sec:12}, {outDir}, writeFileSync,join);
    for(const language of ["fr","en"]) {
      const file = readFileSync(join(outDir,"subtitles."+language+".srt"),"utf8");
      const details = file.trimEnd().split("\n\n").map(block=>block.split("\n").at(-1));
      assert.deepEqual(details,[expected,expected]);
    }
  });
}
