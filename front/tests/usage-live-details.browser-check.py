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
 const items=mode==="empty"||mode==="empty-more"?[]:mode==="remove"?[row("c",4)]:mode==="reverse"?[row("b",3),row("a",9)]:[row("a",9),row("b",3)];
 return {items,evaluated_at:new Date(at+60000*number).toISOString(),has_more:number===1 && mode!=="empty",next_cursor:number===1 && mode!=="empty"?"p2":null,
    read_receipt:{request_id:"lecture"+number,audit_event_id:"ligne"+number}};
}
function Form({refresh=0,initial="keep"}){
 const api=React.useMemo(()=>{
   window.pending=[];
   return {quota:async()=>null,usage:async(cursor,signal,limit)=>{
    const call=Promise.withResolvers();pending.push(call);receipts.push([cursor,limit]);
    if(pending.length===1 && initial!=="deferred")return view(1,initial);
    return call.promise;
   }};
 },[]);
 return <ToastProvider><button id="outside">Repère</button><UsageView api={api} context={ctx} refreshSignal={refresh}/></ToastProvider>
}
window.finish=(n,mode)=>mode==="timeout"?pending[n].reject(new DOMException("fixture","TimeoutError")):mode==="fail"?pending[n].reject(new Error("lecture interrompue")):pending[n].resolve(view(n+1,mode));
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
    page.evaluate('lang=>draw({lang})',lang)
    paint(page)
    log={}
    def snap(tag):
        log[tag]=page.evaluate("""()=>{
          const active=document.activeElement,field=active?.closest('th'),details=document.querySelector('dialog[open]');
          const rows=[...document.querySelectorAll('tbody tr')];
          return {status:document.querySelector('[data-testid=usage-allocations-status]')?.innerText,
           hasReceipt:!!document.querySelector('[data-testid=usage-allocations-status]+button'),
           row:active?.closest('tbody tr')?.cells[2].textContent,
           read:active?.nodeName==="BUTTON"?active.textContent:undefined,
           page:document.querySelector('[data-testid=usage-page-indicator]')?.textContent,
           caption:details?.querySelector("p")?.textContent,
           focus:active?.dataset.testid||active?.id||active?.getAttribute("aria-label")||active?.nodeName,
           header:field?.cellIndex,sort:document.querySelector('th[aria-sort]')?.getAttribute('aria-sort'),
           detail:!!details,modal:!!details?.matches(":modal"),at:document.querySelector('[data-testid=allocation-read-at]')?.dateTime,
           visible:rows.map(r=>[r.cells[0].textContent,r.cells[2].textContent]),
           details:details?[...details.querySelectorAll('dd')].map(e=>e.textContent):[],
           error:document.querySelector('[role=alert]')?.textContent,
           calls:receipts.slice()};
        }""")
    def key(k):
        page.keyboard.press(k)
        paint(page)
    def refresh(number):
        page.evaluate("refresh=>update({refresh})",number)
        paint(page)
    def finish(number,mode):
        page.evaluate("([n,m])=>finish(n,m)",[number,mode])
        paint(page)
        paint(page)

    def tick():
        page.clock.fast_forward(30001)
        paint(page)
        paint(page)
        assert page.evaluate("()=>pending.length")==2
    for i,(id_,mode) in enumerate([(0,"keep"),(1,"reverse"),(0,"reverse"),(0,"remove"),(1,"empty"),(0,"timeout"),(1,"fail")]):
        page.evaluate("lang=>draw({lang})",lang)
        paint(page)
        button=page.locator("tbody tr").nth(id_).locator("button").first
        button.focus()
        key("Enter")
        paint(page)
        snap("initial"+str(i))
        tick()
        snap("pending"+str(i))
        finish(1,mode)
        snap("after"+str(i))
        if log["after"+str(i)]["detail"]:
            key("Escape")
            paint(page)
        snap("escape"+str(i))
    if page.viewport_size["width"]>620:
        page.evaluate("lang=>draw({lang})",lang)
        paint(page)
        header=page.locator('thead button').first
        header.focus()
        key("Enter")
        snap("sorted")
        tick()
        finish(1,"keep")
        snap("sorted-after")
    page.evaluate("lang=>draw({lang})",lang)
    paint(page)
    page.get_by_test_id("usage-page-next").focus()
    key("Enter")
    snap("nav-pending")
    finish(1,"reverse")
    snap("nav-after")

    for label,mode in [("stay","reverse"),("away","empty")]:
        page.evaluate("lang=>draw({lang})",lang)
        paint(page)
        first=page.locator("tbody tr").first.locator("button").first
        first.focus()
        tick()
        if label=="away":page.locator("#outside").focus()
        finish(1,mode)
        snap(label)
    page.evaluate("lang=>draw({lang})",lang)
    paint(page)
    page.locator('[data-testid=usage-allocations-status]+button').focus()
    key("Enter")
    paint(page)
    snap("receipt")
    tick()
    snap("receipt-wait")
    finish(1,"keep")
    snap("receipt-after")
    if log["receipt-after"]["detail"]:
        key("Escape")
        paint(page)
    snap("receipt-close")

    issues=[]
    def check(value,why):
        if not value:issues.append(why)
    close="Fermer" if lang=="fr" else "Close"
    wait="Chargement" if lang=="fr" else "Loading"
    stale="Données périmées" if lang=="fr" else "Stale data"
    date1="2026-02-18T08:01:00.000Z"
    date2="2026-02-18T08:02:00.000Z"
    for i,x in enumerate("abaabab"):
        before,during,after,closed=[log[phase+str(i)] for phase in ("initial","pending","after","escape")]
        assert before["modal"] and before["details"][8]==x and before["at"]==date1
        assert during["calls"]==after["calls"]==[[None,50],[None,50]]
        check(during["modal"] and during["details"][8]==x and during["focus"]==close,"pending "+str(i))
        check(wait in (during.get("caption") or "") and wait in (during.get("status") or "") and during.get("at")==date1,"pending status "+str(i))
        check(after.get("at")==({5:date1,6:None}.get(i,date2)),"time "+str(i))
        if i in (0,1,2,5):
            check(after["modal"] and after["details"][8]==x and after["focus"]==close,"modal "+str(i))
            check(not closed["detail"] and closed.get("row")==("9 s" if x=="a" else "3 s"),"Escape "+str(i))
            if i==5:check(stale in (after.get("caption") or "") and stale in (after.get("status") or ""),"stale")
            else:check(not after.get("caption") and wait not in (after.get("status") or ""),"settled "+str(i))
            if i in (1,2):check([r[1] for r in after["visible"]]==["3 s","9 s"],"reorder")
        else:
            check(not after["detail"] and len(after["visible"])==(1 if i==3 else 0),"absent "+str(i))
            check(after["focus"]==("usage-allocations-retry" if i==6 else "usage-pagination-nav"),"fallback "+str(i))
    if "sorted" in log:
        check(log["sorted-after"].get("header")==2 and log["sorted-after"]["sort"]=="ascending","sort")
    assert log["nav-pending"]["calls"]==[[None,50],["p2",50]]
    check(not log["nav-pending"]["visible"] and log["nav-after"]["focus"]=="usage-page-next" and log["nav-after"]["page"]=="Page 2","navigation")
    check(log["stay"].get("row")=="9 s" and log["away"]["focus"]=="outside","user focus")
    for label,n in [("receipt",1),("receipt-wait",1),("receipt-after",2)]:
        frame=log[label]
        check(frame["modal"] and frame["details"]==["lecture"+str(n),"ligne"+str(n)],label)
    check(log["receipt-close"].get("read")==("Reçu de lecture des allocations" if lang=="fr" else "Allocation read receipt"),"receipt escape")
    # A confirmed empty page has its own receipt. A refresh in flight and
    # a timed-out read have different retention rules.
    def empty_show(initial):
        page.evaluate("o=>draw(o)",dict(lang=lang,initial=initial))
        paint(page)
        paint(page)
    empty_show("deferred")
    snap("unconfirmed")
    assert not log["unconfirmed"]["hasReceipt"] and not log["unconfirmed"]["at"]
    finish(0,"empty")
    snap("confirmed")
    assert log["confirmed"]["hasReceipt"] and not log["confirmed"]["visible"]
    receipt_button=page.locator('[data-testid=usage-allocations-status]+button')
    for mode in ["empty","keep","timeout","fail"]:
        empty_show("empty")
        receipt_button.focus()
        key("Enter")
        paint(page)
        prefix="empty-"+mode
        snap(prefix+"-initial")
        first=log[prefix+"-initial"]
        assert first["modal"] and first["details"]==["lecture1","ligne1"] and first["at"]==date1
        assert first["visible"]==[] and first["focus"]==close
        tick()
        snap(prefix+"-waiting")
        waiting=log[prefix+"-waiting"]
        check(waiting["modal"] and waiting["details"]==first["details"] and waiting["focus"]==close,prefix+" wait")
        check(waiting["at"]==date1 and wait in (waiting.get("caption") or "") and wait in (waiting.get("status") or ""),prefix+" loading")
        finish(1,mode)
        snap(prefix+"-settled")
        settled=log[prefix+"-settled"]
        assert waiting["calls"]==settled["calls"]==[[None,50],[None,50]]
        if mode in ["empty","keep"]:
            assert len(settled["visible"])==(0 if mode=="empty" else 2) and settled["at"]==date2
            check(settled["modal"] and settled["focus"]==close and settled["details"]==["lecture2","ligne2"],prefix+" updated")
            check(not settled.get("caption") and wait not in (settled.get("status") or ""),prefix+" complete")
            if settled["detail"]:
                key("Escape")
                paint(page)
            snap(prefix+"-escaped")
            closed=log[prefix+"-escaped"]
            check(not closed["detail"] and closed.get("read")==("Reçu de lecture des allocations" if lang=="fr" else "Allocation read receipt"),prefix+" Escape")
        else:
            check(not settled["hasReceipt"] and not settled["detail"] and not settled["at"] and not settled["visible"] and bool(settled["error"]),prefix+" remove")
            check(settled["focus"]=="usage-allocations-retry",prefix+" retry")
    empty_show("empty")
    receipt_button.focus()
    tick()
    page.locator("#outside").focus()
    finish(1,"empty")
    snap("empty-away")
    check(log["empty-away"]["focus"]=="outside" and log["empty-away"]["hasReceipt"],"empty focus left")
    empty_show("empty-more")
    page.get_by_test_id("usage-page-next").focus()
    key("Enter")
    snap("empty-navigation")
    check(not log["empty-navigation"]["hasReceipt"] and not log["empty-navigation"]["at"],"empty navigation transient")
    finish(1,"empty")
    snap("empty-next")
    page2=log["empty-next"]
    check(page2["hasReceipt"] and page2["at"]==date2 and page2["page"]=="Page 2","empty next page")
    assert page2["calls"]==[[None,50],["p2",50]]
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
            page.clock.install(time="2026-02-18T08:01:00Z")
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
