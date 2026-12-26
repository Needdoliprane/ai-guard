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
import {UsageView} from "./src/views/UsageView";
import {ToastProvider} from "./src/ui/Toast";
const ctx=${JSON.stringify(require("./tests/dashboard-render.mjs").dashboard({}).context)};
const at=Date.UTC(2026,1,18,8);
function row(id,seconds){
 return {attempt_id:id,worker_id:"Atelier",method_version:1,
   started_at:new Date(at).toISOString(),finished_at:new Date(at+seconds*1000).toISOString(),
   duration_ns:String(seconds*1000000000),cpu_millicore_nanoseconds:String(seconds*250000000000),
   memory_byte_nanoseconds:String(BigInt(seconds)*1073741824000000000n),
   source:{runtime_kind:"local",container_id:"lot",spec_hash:"fixture",authority_id:"source"}};
}
function view(number,mode){
 const items=mode==="empty"?[]:mode==="remove"?[row("c",4)]:mode==="reverse"?[row("b",3),row("a",9)]:[row("a",9),row("b",3)];
 return {items,evaluated_at:new Date(at+60000*number).toISOString(),next_cursor:number===1?"p2":null,
    read_receipt:{request_id:"lecture"+number,audit_event_id:"ligne"+number}};
}
function Form({refresh=0}){
 const api=React.useMemo(()=>{
   window.pending=[];
   return {quota:async()=>null,usage:async(cursor,signal,limit)=>{
    const call=Promise.withResolvers();pending.push(call);receipts.push([cursor,limit]);
    if(pending.length===1){
      const orders=[row("a",9),row("b",3),row("c",4)];
      const cpu=[3,9,1],memory=[9,1,3];
      orders.forEach((v,i)=>{
       v.cpu_millicore_nanoseconds=String(cpu[i]*1000000000);
       v.memory_byte_nanoseconds=String(BigInt(memory[i])*1073741824000000000n);
      });
      return {...view(1),items:orders};
    }
    return call.promise;
   }};
 },[]);
 return <ToastProvider><button id="outside">Repère</button><UsageView api={api} context={ctx} refreshSignal={refresh}/></ToastProvider>
}
window.finish=(n,mode)=>mode==="fail"?pending[n].reject(new Error("lecture interrompue")):pending[n].resolve(view(n+1,mode));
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
    log=[]
    issues=[]
    views=[page.viewport_size["width"]]
    if views[0]==360:
        views=[320,360]
    else:
        views=[622,623,1080]
    for width in views:
        page.set_viewport_size(dict(width=width,height=660))
        page.evaluate("lang=>draw({lang})",lang)
        paint(page)
        wrap=page.locator(".ag-table-wrap")
        assert wrap.count()==1
        table_width=wrap.evaluate("n=>n.clientWidth")
        heads=page.locator("thead button")
        assert heads.count()==3
        visible=heads.evaluate_all("""buttons=>buttons.map(n=>{
          const r=n.getBoundingClientRect();
          return r.height>=12 && r.width>=12 && r.left>=0 && r.right<=innerWidth+1;
        })""")
        overflow=page.evaluate("()=>document.documentElement.scrollWidth>innerWidth")
        rows=lambda: page.locator("tbody tr").evaluate_all("ls=>ls.map(r=>Number.parseInt(r.cells[2].textContent,10))")
        assert rows()==[9,3,4]
        trace=[]
        if not all(visible) or overflow:
            issues.append([width,table_width,"visibility",visible,overflow])
        else:
            for index,order in enumerate([[3,4,9],[4,9,3],[3,4,9]]):
                button=heads.nth(index)
                button.focus()
                page.keyboard.press("Enter")
                paint(page)
                assert button.evaluate("b=>b===document.activeElement")
                assert rows()==order
                assert button.evaluate("b=>b.parentElement.getAttribute('aria-sort')")=="ascending"
                trace.append(rows())
                button.click()
                paint(page)
                assert rows()==list(reversed(order))
                assert button.evaluate("b=>b.parentElement.getAttribute('aria-sort')")=="descending"
                trace.append(rows())
            assert page.evaluate("()=>receipts")==[[None,50]]
        log.append([width,table_width,visible,overflow,trace])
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
