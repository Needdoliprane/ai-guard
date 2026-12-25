import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { compileFunction } from "node:vm";

const root = new URL("../e2e/demos/", import.meta.url);
const read = file => readFileSync(new URL(file, root), "utf8");
function part(text, left, right) {
  const start = text.indexOf(left), stop = text.indexOf(right, start);
  assert.ok(start >= 0 && stop > start, left);
  return text.slice(start, stop);
}

// Exercise the v2 producer with synthetic observations and metadata, no media tools.
const probe = compileFunction(
  stripTypeScriptTypes(part(read("helpers/demo-kit.ts"), "function probeVideoMp4(", "\n/**")) +
    "\nreturn probeVideoMp4('demo.mp4');",
  ["findFfprobe", "execFileSync", "existsSync", "statSync"]);
const report = compileFunction(
  part(read("helpers/triple-oracle.ts"), "    const failedProbes = this.probes", "\n  }\n}"),
  ["outDir", "slug", "videoProbe", "writeFileSync", "join"]);
const metadata = (duration = "11.200000") => JSON.stringify({
  format: { duration },
  streams: [
    { codec_type:"video", width:1920, height:1080, codec_name:"h264", pix_fmt:"yuv420p",
      r_frame_rate:"30/1", avg_frame_rate:"30/1" },
    { codec_type:"audio", codec_name:"aac", sample_rate:"48000" },
  ],
});
const bytes = 1_049_076;
function produce(slug, { probes = 1, views = 1, failed = false, duration } = {}) {
  const video = probe(() => "local", () => metadata(duration), () => true, () => ({ size:bytes }));
  const at = "2026-03-01T00:00:00.000Z";
  const observations = {
    sourceLabel:"synthetic",
    mutations:[{method:"POST", path:"/api/sample", status:200, request_id:null, at}],
    probes:Array.from({ length:probes }, (_, i) => ({
      oracle:"ui", name:"Titre " + i, expected:"présent", observed:!failed, pass:!failed, at,
    })),
    geometry:Array.from({ length:views }, (_, i) => ({
      label:"accueil", theme:i === 3 ? "dark" : "light", width:[1920,390,768,1920][i],
      height:[1080,844,1024,1080][i], screenshot:"step-" + i + ".png", overflow_x:false,
      raw_uuid_on_facade:[], raw_json_on_facade:false, stuck_spinners:0, clipped_controls:[], pass:true,
    })),
  };
  let doc;
  const verdict = report.call(observations, slug, slug, video,
    (name, data) => { assert.equal(name, join(slug, "backend-probes.json")); doc = JSON.parse(data); }, join);
  assert.equal(doc.schema_version, "ovpt.quadruple-oracle.v2");
  assert.equal(doc.verdict, failed ? "FAIL" : "PASS");
  return { doc, summary:verdict.summary.join("\n") };
}

function campaign(t) {
  const dir = mkdtempSync(join(tmpdir(), "demo-report-"));
  t.after(() => rmSync(dir, {recursive:true}));
  return {
    add(slug, doc) {
      mkdirSync(join(dir, slug));
      if (doc) writeFileSync(join(dir, slug, "backend-probes.json"), JSON.stringify(doc));
    },
    run(kind = "matrix") {
      const file = fileURLToPath(new URL("generate-" + kind + ".mjs", root));
      const result = spawnSync(process.execPath, [file], {
        cwd:dir, encoding:"utf8", timeout:8000, env:{...process.env, AI_GUARD_DEMO_OUT_DIR:dir},
      });
      assert.ifError(result.error);
      assert.equal(result.signal, null);
      return result;
    },
    read: file => readFileSync(join(dir,file), "utf8"),
    outputs: () => readdirSync(dir, {withFileTypes:true}).filter(f => f.isFile()).map(f => f.name),
  };
}
for (const kind of ["matrix", "index"]) {
  test("empty campaign cannot publish " + kind, t => {
    const run = campaign(t), result = run.run(kind);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /no demo/i);
    assert.deepEqual(run.outputs(), []);
  });
}

const invalid = {
  missing: () => null,
  failed: () => produce("second", {failed:true}).doc,
  name: d => ({ ...d, slug:"another" }),
  schema: d => ({ ...d, schema_version:"v1" }),
  counter: d => ({ ...d, counts:{...d.counts, probes_failed:1} }),
  mismatch: d => ({ ...d, counts:{...d.counts, geometry_shots:2} }),
  type: d => ({ ...d, counts:{...d.counts, probes:"1"} }),
  empty: () => produce("second", { probes:0, views:0 }).doc,
  placeholder: d => ({ ...d, video_ffprobe:{pass:true}, probes:[{pass:true}], geometry:[{pass:true}] }),
  observation: d => ({ ...d, probes:[{ ...d.probes[0], observed:undefined }] }),
  contradiction: d => ({ ...d, geometry:[{ ...d.geometry[0], pass:false }] }),
  geometry: d => ({ ...d, geometry:[{ ...d.geometry[0], overflow_x:true }] }),
  video: d => ({ ...d, video_ffprobe:{ ...d.video_ffprobe, width:1024 } }),
  mutation: d => ({ ...d, mutations:[] }),
};
for (const [label, change] of Object.entries(invalid)) {
  test("a valid first report cannot hide a second report with " + label, t => {
    const run = campaign(t);
    run.add("first", produce("first").doc);
    run.add("second", change(produce("second").doc));
    const result = run.run();
    assert.notEqual(result.status, 0, label);
    assert.match(result.stderr, /second/);
    assert.deepEqual(run.outputs(), []);
  });
}

test("actual v2 observations distinguish one view from four and inventory from coverage", t => {
  const run = campaign(t), one = produce("first");
  run.add("first", one.doc);
  run.add("second", produce("second", { views:4, probes:2 }).doc);
  const result = run.run();
  assert.equal(result.status, 0, result.stderr);
  const { schema_version, summary:s, features } = JSON.parse(run.read("functional-matrix.json"));
  assert.deepEqual([s.demos_total, s.demos_pass, s.oracle_probes_passed,
    s.geometry_views_passed, s.mp4_1080p_ffprobe_verified], [2,2,3,5,2]);
  assert.equal(schema_version, "ovpt.functional-matrix.v4");
  assert.equal(s.measurement_scope, "demo_reports_only");
  assert.ok(features.length > 0 && features.every(f => f.status === "REFERENCE"));
  for (const field of ["interactive_controls_covered","features_pass","zero_mock","skipped","ux_frictions_fixed"]) {
    assert.equal(s[field], null, field);
  }
  assert.doesNotMatch(one.summary, /390|768|toutes les sondes/);
  assert.match(one.summary,/1920px/);
  const markdown = run.read("functional-matrix.md");
  assert.match(markdown, /5\/5/);
  assert.doesNotMatch(markdown, /PASS \(100 %\)|390px.*768px.*1920px/);
  assert.doesNotMatch(run.read("buttons-coverage.md"), /Modes couverts|Rôles couverts|\(100 %\)/);
  assert.doesNotMatch(run.read("resilience-report.md"), /Preuves vérifiées en conditions réelles/);
  assert.doesNotMatch(run.read("ux-friction-log.md"), /20\/20/);
  const visual = run.read("visual-ux-audit.md");
  assert.match(visual, /first.*1\/1/);
  assert.match(visual, /second.*4\/4/);
});

test("valid partial campaigns do not accredit an absent channel or a failed rerun", t => {
  const run = campaign(t);
  run.add("first", produce("first",{views:0,duration:"10.001000"}).doc);
  run.add("second", produce("second",{probes:0}).doc);
  const result = run.run();
  assert.equal(result.status,0,result.stderr);
  const old = run.read("functional-matrix.json");
  assert.equal(JSON.parse(old).summary.demos_total,2);
  assert.doesNotMatch(run.read("visual-ux-audit.md"),/0\/0|390×844|768×1024/);
  run.add("third", produce("third",{failed:true}).doc);
  const failed = run.run();
  assert.notEqual(failed.status,0);
  assert.doesNotMatch(failed.stdout,/PASS/);
  assert.equal(run.read("functional-matrix.json"),old);
});

// Execute both real catalogue writers on a file map, stopping before any reel generation.
function project(kind, docs) {
  const paths = new Map(), writes = [];
  const text = read("generate-" + kind + ".mjs");
  const helper = existsSync(new URL("demo-evidence.mjs", root))
    ? read("demo-evidence.mjs").replaceAll("export function ", "function ") : "";
  const section = kind === "index"
    ? part(text,"function parseFrameRate(","  const allDocs =") + "}\nmain();"
    : part(text,"function ffprobe(","function buildCinemaReel(") +
      part(text,"function writeOfflineShowcaseHtml(","function main()") +
      "writeOfflineShowcaseHtml(collectDemos(), []);";
  const call = compileFunction(helper + "\n" + section,
    ["DEMO_ROOT","join","existsSync","readFileSync","readdirSync","writeFileSync","statSync",
      "findFfprobe","findBin","execFileSync"]);
  const dir = "/demo";
  const dirs = new Set([dir]);
  for (const [slug, doc] of Object.entries(docs)) {
    const folder = join(dir,slug);
    dirs.add(folder);
    dirs.add(join(folder,"steps"));
    for (const file of ["demo.mp4","thumbnail.png","steps/step.png","youtube-description.md"]) {
      paths.set(join(folder,file),"");
    }
    paths.set(join(folder,"summary.md"),"# Exemple\n");
    paths.set(join(folder,"chapters.txt"),"00:00 Test\n");
    if (doc) paths.set(join(folder,"backend-probes.json"), JSON.stringify(doc));
  }
  const ls = (parent,opts) => [...dirs,...paths.keys()]
    .filter(p=>p.startsWith(parent+"/") && !p.slice(parent.length+1).includes("/"))
    .map(p=>opts ? {name:p.slice(parent.length+1),isDirectory:()=>dirs.has(p)} : p.slice(parent.length+1));
  let error;
  try {
    call(dir, join, p=>paths.has(p)||dirs.has(p), p=>paths.get(p), ls,
      (p,v)=>{writes.push(p);paths.set(p,v);}, ()=>({size:bytes}), ()=>"metadata", ()=>"metadata", bin=>{
        assert.equal(bin,"metadata"); return metadata();
      });
  } catch (e) {
    if (e.name !== "Error") throw e;
    error=e;
  }
  return {paths,writes,error};
}

for (const kind of ["index","showcase"]) {
  test("a later incomplete or failed " + kind + " report must precede all writes", () => {
    const first=produce("first").doc, second=produce("second").doc;
    for (const name of ["failed","placeholder","counter","geometry","mutation"]) {
      const {error,writes} = project(kind, {first,second:invalid[name](second)});
      assert.match(error?.message ?? "", /second/, name);
      assert.deepEqual(writes, [], name);
    }
    const empty = project(kind,{});
    assert.match(empty.error?.message ?? "",/no demo/i);
    assert.deepEqual(empty.writes, []);
  });
  test("a valid mixed v2 campaign reaches the " + kind + " document", () => {
    const first=produce("first").doc, second=produce("second",{probes:2,views:4}).doc;
    const {paths,error} = project(kind, {first,second});
    assert.ifError(error);
    const page = paths.get(kind==="index" ? "/demo/INDEX.md" : "/demo/showcase.html");
    assert.ok(page);
    if (kind==="index") {
      assert.match(page,/1\/1 vues/);
      assert.match(page,/4\/4 vues/);
      assert.ok(paths.has("/demo/first/subtitles.fr.vtt"));
      assert.doesNotMatch(page,/12 Fichiers Maîtres|4 paliers|CRF 18|vitesse humaine/);
    } else {
      assert.match(page,/<strong>3\/3<\/strong>Sondes/);
      assert.match(page,/<strong>5\/5<\/strong>Vues/);
      assert.doesNotMatch(page,/Vues 390\/768\/1080|Matrice Fonctionnelle 100 %/);
    }
  });
}
