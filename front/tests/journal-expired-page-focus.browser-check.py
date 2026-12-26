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
import {JournalView} from "./src/views/JournalView";
import {useI18n} from "./src/i18n/index";
import {ToastProvider} from "./src/ui/Toast";
const ctx=${JSON.stringify(require("./tests/dashboard-render.mjs").dashboard({}).context)};
function event(n,name,decision,workspace) {
 return {metadata:{id:"00000000-0000-4000-8000-"+String(n).padStart(12,"0"), kind:"allocation.finished",
  received_at:new Date(Date.UTC(2026,1,18,8,n)).toISOString(),source:"worker",provenance:"observed",
  resource:{kind:"project",resource_id:"project-"+n},resource_display_name:name,decision,
  ...(workspace?{data_workspace_id:workspace,data_workspace_slug:workspace}:{})}};
}
const first=[event(3,"Nord","deny","bleu"),event(2,"Sud","allow","vert"),event(1,"Est","allow","vert")];
const other=[event(5,"Nord","deny","bleu"),event(4,"Nord","allow","vert")];
const old=[event(8,"Nord","deny","bleu")];
import {HumanApiError} from "./src/human-api";
function Form({refresh=0,lang}){
 const {setLocale}=useI18n();
 useEffect(()=>setLocale(lang),[lang,setLocale]);
 const api=React.useMemo(()=>{
    window.queue=[];
    return {
     recentEvents:async opt=>{
       const item=Promise.withResolvers();queue.push(item);
       receipts.push(opt.cursor??null);
       return receipts.length===1?data(first,"earlier",1):item.promise;
     },
     journalTrends:async()=>({buckets:[]}),
    };
 },[]);
 return <ToastProvider><button id="outside">Repère</button>
    <JournalView api={api} context={ctx} refreshSignal={refresh}/></ToastProvider>
}
function data(items,cursor,n){
 return {items,next_cursor:cursor,live_cursor:null,read_receipt:{
  request_id:"lecture"+n,audit_event_id:"batch"+n,received_at:"2026-02-18T08:03:0"+n+"Z"}};
}
window.deliver=(n,mode)=>{
 if(mode==="expired")queue[n].reject(new HumanApiError(400,"invalid_cursor","position","reload"));
 else if(mode==="read-error")queue[n].reject(new Error("Relecture interrompue"));
 else if(mode==="last")queue[n].resolve(data(old,null,n+1));
 else if(mode==="more")queue[n].resolve(data(old,"still",n+1));
 else queue[n].resolve(data(other,"first",n+1));
};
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
    def snap(tag):
        log[tag]=page.evaluate("""()=>{
          const active=document.activeElement,field=active?.closest('th'),details=document.querySelector('dialog[open]');
          const rows=[...document.querySelectorAll('tbody tr')];
          const text=id=>document.querySelector('[data-testid=journal-'+id+']')?.textContent;
          return {focus:active?.dataset.testid||active?.id||active?.getAttribute("aria-label")||active?.nodeName,
           locale:document.documentElement.lang,visible:text("shown-count"),notice:document.querySelector('.sr-only[role=status][aria-live=polite]')?.textContent,
           query:document.querySelector('[data-testid=journal-search-input]')?.value,
           rows:rows.map(r=>r.cells[2]?.textContent),detail:details?.matches(":modal")?details.textContent:null,
           current:document.querySelector('button[aria-pressed=true][data-testid^=journal-filter]')?.dataset.testid,
           newest:!!document.querySelector('[data-testid=journal-newest]'),
           older:!!document.querySelector('[data-testid=journal-load-older]'),
           receipt:document.querySelector('time[datetime^="2026-02-18T08:03:0"]:not([datetime*="."])')?.dateTime,
           calls:receipts.slice()};
        }""")
    def show():
        page.evaluate('lang=>draw({lang})',lang)
        paint(page)
        paint(page)
    def key(k):
        page.keyboard.press(k)
        paint(page)

    def submit(id_):
        btn=page.get_by_test_id('journal-'+id_)
        btn.focus()
        key("Enter")
        paint(page)
    def deliver(n,mode):
        page.evaluate("o=>deliver(o.n,o.mode)",dict(n=n,mode=mode))
        paint(page)
        paint(page)
    for mode in ["expired","away","leave","read-error","last","more","unavailable"]:
        show()
        page.get_by_test_id("journal-search-input").fill("Nord")
        paint(page)
        submit("load-older")
        snap(mode+"-pending")
        if mode=="away":page.locator("#outside").focus()
        deliver(1,"read-error" if mode=="unavailable" else mode if mode in ["last","more"]else"expired")
        snap(mode)
        if mode in ["expired","leave","read-error"]:
            submit("newest")
            snap(mode+"-reload")
            if mode=="leave":page.locator("#outside").focus()
            deliver(2,mode if mode=="read-error" else "new")
            snap(mode+"-ready")

    issues=[]
    def check(key,where):
        if log[key]["focus"]!=where:issues.append([key,where,log[key]["focus"]])
    for mode in ["expired","away","leave","read-error","last","more","unavailable"]:
        item=log[mode]
        check(mode+"-pending","journal-load-older")
        assert item["query"]=="Nord" and item["calls"]==[None,"earlier"]
        assert item["receipt"]==("2026-02-18T08:03:02Z" if mode in ["last","more"] else "2026-02-18T08:03:01Z")
        assert item["visible"].endswith("2 / 4" if mode in ["last","more"]else"1 / 3")
        if mode in ["expired","away","leave","read-error"]:
            assert not item["older"] and item["newest"]
            check(mode,"outside" if mode=="away"else"journal-newest")
            if mode=="away":continue
            check(mode+"-reload","journal-newest")
            ready=log[mode+"-ready"]
            assert ready["calls"]==[None,"earlier",None] and ready["query"]=="Nord" and not ready["newest"]
            check(mode+"-ready","outside" if mode=="leave"else"journal-view")
            if mode=="read-error":assert not ready["older"] and not ready["receipt"]
            else:assert ready["receipt"]=="2026-02-18T08:03:03Z" and ready["visible"].endswith("2 / 2")
        elif mode=="last":check(mode,"journal-shown-count")
        else:
            check(mode,"journal-load-older")
            assert item["older"] and not item["newest"]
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
