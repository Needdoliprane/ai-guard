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
import {TechDetailsInline} from "./src/ui/TechDetailsDrawer";
import {ToastProvider} from "./src/ui/Toast";
Object.defineProperty(navigator,"clipboard",{value:{writeText(value){
  receipts.push(["requested",value]);
  return new Promise((ok,fail)=>pending.push({ok,fail}));
}}});
function Form({station="ST-A",visible=true}){
 return <ToastProvider>{visible?<div id="observations"><TechDetailsInline
    label="Stations" entries={[{label:"Station",value:station}]}/></div>:null}</ToastProvider>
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
    jsx:"automatic",platform:"browser",bundle:true,metafile:true,write:false,
    define:{"process.env.NODE_ENV":'"production"'}});
  const files=Object.keys(packet.metafile.inputs).filter(k=>/^src\/(ui\/[^/]+|components\/CommandPaletteModal)\.tsx$/.test(k));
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
    def fresh():
        page.evaluate("lang=>{window.pending=[];draw({lang})}",lang)
        paint(page)
        page.locator("#observations button[aria-expanded]").focus()
        page.keyboard.press("Enter")
        paint(page)
    def ask():
        page.locator("#observations button[aria-label]").focus()
        page.keyboard.press("Enter")
        paint(page)
    def answer(i,ok=True):
        page.evaluate("([i,ok])=>{if(ok)pending[i].ok();else pending[i].fail(Error('offline fixture'))}",[i,ok])
        paint(page)
    def change(station):
        page.evaluate("station=>update({station})",station)
        paint(page)
    def observe(tag):
        data=page.evaluate("""()=>{
          const el=document.querySelector('#observations button[aria-label] svg');
          return {id:document.querySelector('#observations p.font-mono')?.textContent,
            classes:el?.getAttribute('class'),checked:el?.classList.contains('lucide-check')??false,
            receipts:receipts.slice(),messages:Array.from(document.querySelectorAll('[data-testid=toast-region] p'),n=>n.textContent)};
        }""")
        log.append([tag,data])
    fresh()
    observe("start")
    ask()
    answer(0)
    observe("normal")
    change("ST-B")
    observe("rerender")
    fresh()
    ask()
    change("ST-B")
    answer(0)
    observe("late")
    fresh()
    ask()
    change("ST-B")
    change("ST-A")
    answer(0)
    observe("return")
    fresh()
    ask()
    page.evaluate("()=>update({visible:false})")
    paint(page)
    answer(0)
    observe("closed")
    fresh()
    ask()
    change("ST-B")
    ask()
    answer(1)
    answer(0,False)
    observe("stale-failure")
    fresh()
    ask()
    answer(0)
    ask()
    observe("repeat-pending")
    answer(1,False)
    observe("repeat-failed")
    fresh()
    ask()
    answer(0,False)
    observe("failed")
    states=dict(log)
    success=states["normal"]["messages"]
    failure=states["failed"]["messages"]
    assert len(success)==len(failure)==1 and success!=failure
    assert not states["start"]["checked"] and states["normal"]["checked"] and not states["failed"]["checked"]
    assert states["late"]["receipts"]==[["requested","ST-A"]] and states["late"]["id"]=="ST-B"
    assert states["return"]["id"]=="ST-A" and states["closed"]["id"] is None
    assert states["stale-failure"]["receipts"]==[["requested","ST-A"],["requested","ST-B"]]
    expectations={
        "rerender":(False,success),
        "late":(False,[]),
        "return":(False,[]),
        "closed":(False,[]),
        "stale-failure":(True,success),
        "repeat-pending":(False,success),
        "repeat-failed":(False,success+failure),
    }
    return log,[key for key,want in expectations.items() if (states[key]["checked"],states[key]["messages"])!=want]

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
