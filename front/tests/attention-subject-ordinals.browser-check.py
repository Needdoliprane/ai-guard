"""Offline browser test for a local React form, no service."""
import json
import os
from pathlib import Path
import subprocess
from playwright.sync_api import sync_playwright

PAGE = '<!doctype html><meta charset="utf-8"><main></main>'
BUNDLE = r"""const {buildSync}=require("esbuild");
const source=String.raw`
import React,{useState,useEffect,useRef} from "react";
import {createRoot} from "react-dom/client";
import {flushSync} from "react-dom";
import {I18nProvider} from "./src/i18n/index";
import {OverviewView} from "./src/views/OverviewView";
import {parseHumanSummary} from "./src/summary-model";
import {ToastProvider} from "./src/ui/Toast";
const ctx=${JSON.stringify(require("./tests/r2-view-harness.mjs").trendsCtx)};
const base=${JSON.stringify(require("./tests/r2-view-harness.mjs").makeSummary("24h","2026-02-18T08:30:00Z"))};
const types=["worker_allocation_inconsistent","worker_in_doubt","worker_oom_killed"];
function packet(sample) {
 const groups=sample==="shared"?[[0,1,2],[1],[0],[0,1,2]]:sample==="edge"?[...Array.from({length:48},()=>[0]),[0,1,2]]:Array.from({length:8},()=>[0]);
 const rows=groups.flatMap((kinds,i)=>kinds.map(idx=>({
   kind:types[idx], subject_kind:"worker",
   subject_id:"00000000-0000-4000-8000-"+String(i+1).padStart(12,"0"),
   at:new Date(Date.UTC(2026,1,18,8,15)-i*1000).toISOString(),
 })));
 const by_kind={};
 for(const item of rows)by_kind[item.kind]=String(Number(by_kind[item.kind]??0)+1);
 const reply=structuredClone(base);
 reply.sections.attention={status:"ready",coverage:"complete_registry",data:{items:rows.slice(0,50),has_more:rows.length>50,by_kind}};
 const s=parseHumanSummary(reply,{contextId:base.context_id,authorizationVersion:base.authorization_version});
 window.targets=s.sections.attention.data.items.map(x=>[x.subject_kind,x.subject_id]);
 return s;
}
function Form({sample="shared",refresh=0}){
 const api=React.useMemo(()=>({summary:async win=>{receipts.push(win);return packet(sample)},
    journalTrends:async()=>null, guardTelemetry:async()=>null}),[sample]);
 return <ToastProvider><OverviewView api={api} context={ctx} refreshSignal={refresh} onboardingDismissed
  onNavigate={(where,subject)=>receipts.push([where,subject?.kind,subject?.id])}/></ToastProvider>
}
const root=createRoot(document.querySelector("main"));
let props,revision=0;
function render(){flushSync(()=>root.render(<I18nProvider key={revision} initialLocale={props.lang}><Form {...props}/></I18nProvider>))}
window.draw=x=>{props=x;revision++;window.receipts=[];render()};
window.update=x=>{props={...props,...x};render()};
`;
// Derive the component styles from the two local stylesheets, entirely in memory.
const { readFileSync }=require("node:fs");
const { compile }=require("tailwindcss");
const { createHash }=require("node:crypto");
const hash=text=>createHash("sha256").update(text).digest("hex");
async function renderBundle(){
  const packet=buildSync({stdin:{contents:source,resolveDir:process.cwd(),loader:"tsx"},
    jsx:"automatic",platform:"browser",alias:{recharts:require("node:path").resolve("node_modules/recharts/umd/Recharts.js")},bundle:true,metafile:true,write:false,
    define:{"process.env.NODE_ENV":'"production"'}});
  const files=Object.keys(packet.metafile.inputs).filter(k=>/^src\/(ui\/[^/]+|components\/[^/]+|components\/charts\/[^/]+|views\/[^/]+|i18n\/index)\.tsx$/.test(k));
  const read=file=>readFileSync(file,"utf8");
  const input=read("src/styles/app.css").replace('@import "tailwindcss";',read("node_modules/tailwindcss/index.css"));
  const engine=await compile(input);
  const candidates=new Set();
  for(const path of files) {
    for(const found of read(path).matchAll(/"([^"\n]*)"/g)){
      for(const token of found[1].split(/\s+/)){
        if(token.length&&token.length<120)candidates.add(token);
      }
    }
  }
  const styles=engine.build([...candidates].sort());
  if(!styles.includes("dialog.ag-dialog")||styles.includes("@import ")||styles.includes("url("))throw Error("Styles not self-contained");
  const bundle=packet.outputFiles[0].text;
  process.stdout.write(JSON.stringify({bundle,styles,fingerprints:{source:hash(source),bundle:hash(bundle),styles:hash(styles),
    inputs:Object.fromEntries(files.map(path=>[path,hash(read(path))]))}}));
}
renderBundle().catch(err=>{console.error(err);process.exitCode=1;});
"""

def paint(page):
    page.evaluate("()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)))")

def scenario(page, lang):
    log={}
    def show(sample):
        page.evaluate("o=>draw(o)",dict(lang=lang,sample=sample))
        paint(page)
        paint(page)
    def labels():
        return page.locator("li").filter(has_text="Worker #").evaluate_all("""rows=>rows.map(r=>r.querySelector("p:nth-of-type(2)").textContent)""")
    def toggle():
        button=page.get_by_role("button",name="faits" if lang=="fr" else "received items")
        button.focus()
        page.keyboard.press("Enter")
        paint(page)
    def collapse():
        button=page.get_by_role("button",name="Réduire les points" if lang=="fr" else "Collapse attention")
        button.focus()
        page.keyboard.press("Enter")
        paint(page)
    for sample in ["shared","unique","edge"]:
        show(sample)
        event=dict(compact=labels(),calls=page.evaluate("()=>receipts.slice()"))
        event["total"]=page.locator("li").filter(has_text="Worker #").first.evaluate(
          "r=>r.closest('section').firstElementChild.lastElementChild.textContent")
        toggle()
        event["full"]=labels()
        event["targets"]=page.evaluate("()=>targets")
        if sample=="shared":
            for btn in page.locator("li").filter(has_text="Worker #").get_by_role("button").all():
                btn.focus()
                page.keyboard.press("Enter")
                paint(page)
        event["actions"]=page.evaluate("()=>receipts.slice()")
        collapse()
        event["closed"]=labels()
        log[sample]=event

    issues=[]
    for sample,obs in log.items():
        expected={"shared":[1,1,1,2,3,4,4,4],"unique":list(range(1,9)),"edge":list(range(1,50))+[49]}[sample]
        assert obs["total"]==("51" if sample=="edge" else "8")
        assert len(obs["targets"])==len(expected)
        assert [int(item[1][-4:]) for item in obs["targets"]]==expected
        assert len(obs["compact"])==6 and obs["compact"]==obs["full"][:6]==obs["closed"]
        assert obs["calls"]==["24h"] and obs["actions"][0]=="24h"
        if sample=="shared":
            assert obs["actions"][1:]==[["supervision",*target] for target in obs["targets"]]
        else:assert obs["actions"]==["24h"]
        if obs["full"]!=["Worker #"+str(x) for x in expected]:
            issues.append([sample,obs["full"],expected])
    return log,issues

if __name__=="__main__":
    packet=json.loads(subprocess.check_output(["node","-e",BUNDLE],cwd=Path(__file__).resolve().parents[1],text=True))
    print("Packet",json.dumps(packet["fingerprints"],sort_keys=True))
    requests,errors,problems=[],[],[]
    with sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True,executable_path=os.environ.get("CHROMIUM_PATH"),
          args=["--disable-background-networking","--disable-sync","--no-first-run","--disable-extensions",
                "--disable-component-update","--disable-default-apps","--disable-breakpad","--no-pings"])
        try:
            ctx=browser.new_context(offline=True,service_workers="block",reduced_motion="reduce")
            ctx.route("**/*",lambda route:route.abort())
            ctx.on("request",lambda req:requests.append(req.resource_type))
            page=ctx.new_page()
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.set_default_timeout(3500)
            page.set_content(PAGE)
            page.add_style_tag(content=packet["styles"])
            page.add_script_tag(content=packet["bundle"])
            for width in [360,1080]:
                page.set_viewport_size(dict(width=width,height=660))
                for lang in ["fr","en"]:
                    page.mouse.move(1,1)
                    observed,issue=scenario(page,lang)
                    print(width,lang,json.dumps(observed,ensure_ascii=False))
                    if issue:problems.append((width,lang,issue))
        finally:
            print("Chromium",browser.version,"requests",requests,"errors",errors)
            browser.close()
    assert not requests and not errors
    assert not problems, problems
