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
import {ToastProvider,useToast} from "./src/ui/Toast";
function Signals(){
 const api=useToast();
 useEffect(()=>{window.cues=api},[api]);
 return <button id="source" onClick={()=>api.info("Alpes")}>Recevoir</button>
}
function Form(){return <ToastProvider><Signals/></ToastProvider>}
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
    page.mouse.move(1,1)
    region=page.get_by_test_id("toast-region")
    log={}
    def snapshot(tag):
        log[tag]=region.evaluate("""box=>{
          const buttons=[...box.querySelectorAll('button')];
          const active=buttons.findIndex(b=>b===document.activeElement);
          return {focus:active<0?document.activeElement?.id||document.activeElement?.nodeName:buttons[active].parentElement.querySelector('p').textContent,
            visible:[...box.querySelectorAll('p')].map(n=>n.textContent),
            layer:box.matches(':popover-open'),labels:buttons.map(b=>b.getAttribute("aria-label"))};
        }""")
    def add(name):
        page.evaluate("name=>cues.info(name)",name)
        paint(page)
        paint(page)
    def fresh():
        page.evaluate("lang=>draw({lang})",lang)
        paint(page)
        page.locator("#source").focus()
        page.keyboard.press("Enter")
        paint(page)
        region.locator("button").first.focus()
        paint(page)
    fresh()
    snapshot("one")
    add("Berlin")
    snapshot("two")
    add("Cape")
    snapshot("three")
    add("Docks")
    snapshot("four")
    add("East")
    snapshot("saturated")
    fresh()
    add("Berlin")
    region.locator("button").first.focus()
    page.keyboard.press("Enter")
    paint(page)
    paint(page)
    snapshot("close-first")
    page.keyboard.press("Enter")
    paint(page)
    paint(page)
    snapshot("close-second")
    fresh()
    add("Berlin")
    region.locator("button").last.focus()
    page.keyboard.press("Enter")
    paint(page)
    paint(page)
    snapshot("close-last")
    fresh()
    page.keyboard.press("Enter")
    paint(page)
    paint(page)
    snapshot("single-close")
    for mode in ("hover","split","fifo"):
        page.mouse.move(1,1)
        fresh()
        page.locator("#source").focus()
        for item in ("Berlin","Cape","Docks"):
            add(item)
        if mode=="split":
            region.locator("button").nth(1).focus()
        if mode!="fifo":
            region.locator("button").first.hover()
            paint(page)
        snapshot(mode+"-before")
        add("East")
        snapshot(mode)
    page.mouse.move(1,1)
    assert log["two"]["focus"]==log["three"]["focus"]==log["four"]["focus"]=="Alpes"
    assert log["close-first"]["focus"]=="Berlin" and log["close-last"]["focus"]=="Alpes"
    assert log["close-second"]["focus"]==log["single-close"]["focus"]=="source"
    assert not log["close-second"]["layer"] and not log["single-close"]["layer"]
    want={
        "saturated":("Alpes",["Alpes","Cape","Docks","East"]),
        "hover":("source",["Alpes","Cape","Docks","East"]),
        "split":("Berlin",["Alpes","Berlin","Docks","East"]),
        "fifo":("source",["Berlin","Cape","Docks","East"]),
    }
    return log,[key for key,expect in want.items() if (log[key]["focus"],log[key]["visible"])!=expect]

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
