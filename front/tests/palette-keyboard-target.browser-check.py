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
import {CommandPaletteModal} from "./src/components/CommandPaletteModal";
function Form({items,lang}){
 const [open,setOpen]=useState(true);
 const actions=items.map((id)=>({id,label:id==="e"?"École":"Station "+id,
  keywords:id==="a"?"Départ":"",group:lang==="fr"?"Lignes":"Lines",
  onSelect:()=>receipts.push(id)}));
 return <CommandPaletteModal open={open} onClose={()=>{receipts.push("close");setOpen(false)}} actions={actions}/>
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
    log={}
    field=page.get_by_test_id("palette-search-input")
    def fresh(items="abcd"):
        page.mouse.move(1,1)
        page.evaluate('p=>draw(p)',dict(lang=lang,items=list(items)))
        paint(page)
        field.focus()
        paint(page)
    def update(items):
        page.evaluate('items=>update({items})',list(items))
        paint(page)
        paint(page)
    def press(key):
        page.keyboard.press(key)
        paint(page)
    def state(tag):
        log[tag]=page.evaluate("""()=>{
          const f=document.querySelector('[data-testid=palette-search-input]');
          const a=document.getElementById(f?.getAttribute('aria-activedescendant'));
          const r=a?.getBoundingClientRect(),box=a?.parentElement.getBoundingClientRect();
          return {focus:document.activeElement?.dataset.testid||document.activeElement?.nodeName,
            choice:a?.id??null,selected:document.querySelector('[role=option][aria-selected=true]')?.id??null,
            related:f?!!f.getAttribute('aria-controls')&&f.getAttribute('aria-controls')===a?.parentElement.id:null,
            shown:r?r.top>=box.top-1&&r.bottom<=box.bottom+1:null,
            count:document.querySelectorAll('[role=option]').length,
            box:box?[Math.round(r.top-box.top),Math.round(r.bottom-box.top),box.height]:null,
            sent:receipts.slice()};
        }""")
    fresh()
    press("ArrowDown")
    state("before-tab")
    press("Tab")
    state("after-tab")
    press("Enter")
    state("sent-tab")
    fresh()
    press("ArrowDown")
    update("bacd")
    state("reordered")
    press("Enter")
    state("sent-update")
    fresh()
    press("ArrowDown")
    update("xcbd")
    state("inserted")
    press("Enter")
    state("sent-insert")
    fresh()
    press("ArrowDown")
    update("x")
    state("shrink")
    update("")
    state("empty")
    update("cd")
    state("refill")

    fresh()
    press("ArrowDown")
    press("Tab")
    press("ArrowDown")
    state("button-step")
    page.get_by_test_id("palette-action-a").hover()
    paint(page)
    state("button-hover")
    press("Enter")
    state("button-submit")
    fresh()
    press("ArrowDown")
    press("Tab")
    update("bacd")
    state("moving-button")
    press("Enter")
    state("moving-submit")
    fresh()
    press("ArrowDown")
    press("Tab")
    update("adbc")
    state("moving-forward")
    press("Enter")
    state("forward-submit")
    fresh()
    press("ArrowDown")
    press("Tab")
    update("acd")
    state("removing")
    press("Enter")
    state("removed-submit")
    fresh()
    press("ArrowDown")
    press("Tab")
    update("")
    state("removed-empty")
    update("cd")
    state("back-again")
    fresh()
    press("ArrowDown")
    press("Tab")
    page.locator("dialog[open] button").first.focus()
    update("acd")
    state("left-by-choice")

    fresh("abcdefghijklmnopqrstuvwxyz")
    for _ in range(10):
        page.keyboard.press("ArrowDown")
    paint(page)
    paint(page)
    state("down")
    press("Enter")
    state("sent-down")
    fresh("abcdefghijklmnopqrstuvwxyz")
    page.get_by_test_id("palette-action-b").hover()
    paint(page)
    state("hover")
    for _ in range(10):
        page.keyboard.press("ArrowDown")
    paint(page)
    paint(page)
    state("mixed")
    press("Enter")
    state("sent-mixed")
    issues=[]
    for key,target in {
        "before-tab":"b","after-tab":"b","reordered":"b","inserted":"b","shrink":"x","refill":"c",
        "button-step":"c","button-hover":"c","moving-button":"b","moving-forward":"b","removing":"c",
        "back-again":"c","down":"k","hover":"b","mixed":"l",
    }.items():
        row=log[key]
        if row["choice"]!="palette-opt-"+target or row["choice"]!=row["selected"] or not row["shown"]:
            issues.append(key)
        if row["focus"] not in ("palette-search-input","palette-action-"+target):
            issues.append(key+"-focus")
    for key,target in {
        "sent-tab":"b","sent-update":"b","sent-insert":"b","button-submit":"c",
        "moving-submit":"b","forward-submit":"b","removed-submit":"c","sent-down":"k","sent-mixed":"l",
    }.items():
        if log[key]["sent"]!=["close",target]:
            issues.append(key)
    for key in ("empty","removed-empty"):
        if log[key]["choice"] is not None or log[key]["focus"]!="palette-search-input":
            issues.append(key)
    if not log["before-tab"]["related"]:
        issues.append("list-relation")
    if log["left-by-choice"]["focus"]!="BUTTON":
        issues.append("unwanted-focus")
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
