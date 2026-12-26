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
function Form({refresh=0,lang,variant="first"}){
 const {setLocale,toggleLocale}=useI18n();
 useEffect(()=>setLocale(lang),[lang,setLocale]);
 const api=React.useMemo(()=>({
    recentEvents:async opt=>{
       receipts.push([opt.cursor??null,opt.resource?.resource_id??null]);
       return {items:opt.cursor?old:variant==="first"?first:other,next_cursor:opt.cursor?null:"older",live_cursor:null};
    },
    journalTrends:async()=>({buckets:[]}),
 }),[variant]);
 return <ToastProvider><button id="outside" onClick={toggleLocale}>Lang</button>
  <JournalView api={api} context={ctx} refreshSignal={refresh}/></ToastProvider>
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
           calls:receipts.slice()};
        }""")
    def show():
        page.evaluate('lang=>draw({lang})',lang)
        paint(page)
        paint(page)
    def key(k):
        page.keyboard.press(k)
        paint(page)
    def later(ms=725):
        page.clock.fast_forward(ms)
        paint(page)
    def click(id_):
        page.get_by_test_id('journal-'+id_).click()
        paint(page)
    def switch():
        page.locator('#outside').click()
        paint(page)
    def search(query):
        page.get_by_test_id("journal-search-input").fill(query)
        paint(page)
    def refresh(number):
        page.evaluate("refresh=>update({refresh,variant:'other'})",number)
        paint(page)
        paint(page)

    show()
    later()
    snap("initial")
    switch()
    later()
    snap("quiet")
    show()
    search("Nord")
    switch()
    snap("before")
    later()
    snap("soon")
    switch()
    later()
    snap("back")
    show()
    search("Nord")
    later()
    snap("normal")
    switch()
    later()
    snap("late")
    click("filter-allow")
    later()
    snap("filter")
    click("filter-all")
    later()
    snap("all")
    click("load-older")
    later()
    snap("older")
    refresh(1)
    later()
    snap("reread")
    search("Nord ")
    later()
    later(150)
    snap("same")

    search("Nord  ")
    later()
    later(150)
    snap("repeat")
    show()
    search("Nord")
    refresh(1)
    later()
    snap("arrival")
    search("N")
    search("S")
    search("Est")
    later()
    snap("rapid")
    show()
    search("Nord")
    later()
    refresh(1)
    later()
    page.evaluate("()=>update({refresh:2,variant:'first'})")
    paint(page)
    later()
    snap("bounce")

    issues=[]
    other="fr" if lang=="en" else "en"
    for label,frame in log.items():
        expected=other if label in ("quiet","before","soon","late","filter","all","older","reread","same","repeat") else lang
        assert frame["locale"]==expected
        if label!="before":
            assert frame["visible"].split(" / ")[-2].split()[-1]==str(len(frame["rows"]))
        if label in ("initial","quiet","before","older","reread","bounce"):
            if frame["notice"]!="":issues.append([label,"silence",frame["notice"]])
        elif frame["notice"]!=frame["visible"]:
            issues.append([label,frame["visible"],frame["notice"]])
    assert log["soon"]["visible"].endswith("1 / 3") and log["soon"]["query"]=="Nord"
    assert log["filter"]["visible"].endswith("0 / 3")
    assert log["older"]["visible"].endswith("2 / 4") and log["reread"]["visible"].endswith("2 / 2")
    assert log["arrival"]["visible"].endswith("2 / 2") and log["rapid"]["visible"].endswith("0 / 2")
    assert len(log["late"]["calls"])==1 and len(log["older"]["calls"])==2 and len(log["reread"]["calls"])==3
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
