import assert from "node:assert/strict";
import { test } from "node:test";
import { event, context } from "./human-fixtures.mjs";
import { parseHumanEvent } from "../src/human-model.ts";
import { shallowView } from "./r2-view-harness.mjs";

const id = n => "00000000-0000-4000-8000-" + String(n).padStart(12,"0");
const items = [11,12,11,13].map((project,i) => parseHumanEvent({
  metadata:{ ...event().metadata, id:id(i+1), resource:{kind:"project",resource_id:id(project)},
    ...(i===3?{resource_display_name:"Équipe Soleil"}:{}) }, content:null,
},"metadata"));

for (const locale of ["fr","en"]) {
  test("find the displayed project number in both journal reports, " + locale, async t => {
    const api={recentEvents:async()=>({items,next_cursor:null})};
    const ui=shallowView("views/JournalView","JournalView",{context:context(),refreshSignal:0,api},locale);
    t.after(()=>ui.close());
    ui.render();
    await ui.settle();
    const prefix=locale==="fr"?"Projet":"Project";
    const column=locale==="fr"?"Ressource":"Resource";
    const rows=()=>ui.render().filter(n=>n["data-label"]===column).map(n=>n.children);
    const control=name=>ui.render().find(n=>n["data-testid"]==="journal-"+name);
    const search=value=>control("search-input").onChange({target:{value}});
    const fileReady=new Error("captured blob");
    let file;
    t.mock.method(URL,"createObjectURL",blob=>{file=blob;throw fileReady;});
    async function read(kind) {
      assert.throws(()=>control("export-"+kind).onSelect(),e=>e===fileReady);
      const content=await file.text();
      return kind==="csv" ? content.trimEnd().split("\r\n").slice(1).map(l=>l.split('","')[3])
        : content.split("\n").filter(l=>l.startsWith("| ")).slice(2).map(l=>l.split(" | ")[3]);
    }
    const a=prefix+" #1", b=prefix+" #2";
    assert.deepEqual(rows(),[a,b,a,"Équipe Soleil"]);
    for(const [input,expected] of [[b,[b]],["#1   "+prefix,[a,a]],["E\u0301quipe",["Équipe Soleil"]]]) {
      search(input);
      assert.deepEqual(rows(),expected,"match the visible resource label");
      assert.equal(control("export-menu").disabled,false);
      assert.deepEqual(await read("csv"),expected);
      assert.deepEqual(await read("md"),expected);
    }
    search(prefix+" #7");
    assert.deepEqual(rows(),[]);
    assert.equal(control("export-menu").disabled,true);
  });
}
