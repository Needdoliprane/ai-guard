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
import {NativeDialog,ConfirmDialog} from "./src/ui/Dialog";
function Form({lang,pending=false,items=["Alpes","Berlin","Centre"]}){
 const [mode,setMode]=useState(null);
 const close=()=>{receipts.push("close");setMode(null)};
 return <main>
   <button id="palette" onClick={()=>setMode("palette")}>Palette</button>
   <button id="confirm" onClick={()=>setMode("confirm")}>Résumé</button>
   <button id="plain" onClick={()=>setMode("plain")}>Liste</button>
   <CommandPaletteModal open={mode==="palette"} onClose={close}
     actions={items.map(name=>({label:name,id:name,group:"Zone",onSelect:()=>receipts.push(name)}))}/>
   <ConfirmDialog open={mode==="confirm"} loading={pending} title="Zone" onClose={close}
     body={lang==="fr"?"Choisir Alpes ?":"Choose Alps?"}
     onConfirm={()=>{receipts.push("confirmed");setMode(null)}} confirmLabel="OK" dataTestId="zone"/>
   <NativeDialog open={mode==="plain"} title="Détail" onClose={close}>
     <p>34 km</p><button id="inside" onClick={close}>OK</button>
   </NativeDialog>
 </main>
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
    page.evaluate('lang=>draw({lang})',lang)
    def snapshot():
        return page.evaluate("""()=>{
          const el=document.activeElement,field=document.querySelector('[data-testid=palette-search-input]');
          return {id:el?.dataset.testid||el?.id||el?.getAttribute('aria-label')||el?.nodeName,
            open:document.querySelectorAll('dialog[open]').length,
            field:field?.value,action:field?.getAttribute('aria-activedescendant'),receipts:receipts.slice()};
        }""")
    def key(k):
        page.keyboard.press(k)
        paint(page)
        paint(page)


    log={}
    issues=[]
    close="Fermer" if lang=="fr" else "Close"
    for mode in ("palette","confirm","plain"):
        for turn in (1,2):
            tag=mode+str(turn)
            page.locator('#'+mode).focus()
            key("Enter")
            first=snapshot()
            assert first["open"]==1
            expect={"palette":"palette-search-input","confirm":"zone-cancel","plain":close}[mode]
            ok=first["id"]==expect
            during=None
            if mode=="palette":
                page.keyboard.type("Ber")
                paint(page)
                during=snapshot()
                ok=ok and during["field"]=="Ber" and during["action"]=="palette-opt-Berlin"
            key("Escape" if turn==1 and mode!="palette" else "Enter")
            final=snapshot()
            expected=["close","Berlin"] if mode=="palette" else ["close"]
            ok=ok and final["open"]==0 and final["receipts"]==expected and final["id"]==mode
            log[tag]=[first,during,final,ok]
            if not ok:
                issues.append(tag)
            assert not final["open"]
            page.evaluate("()=>window.receipts=[]")
    page.evaluate("()=>update({pending:true})")
    page.locator("#confirm").focus()
    key("Enter")
    locked=snapshot()
    assert locked["id"]==close and page.get_by_test_id("zone-cancel").is_disabled(),locked
    key("Escape")
    log["pending"]=[locked,snapshot()]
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
