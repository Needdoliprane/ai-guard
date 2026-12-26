"""Offline browser test for a local React form, no service."""
import json
import os
from pathlib import Path
import subprocess
from playwright.sync_api import sync_playwright

PAGE = """<!doctype html><meta charset="utf-8"><style>
body{margin:8px;font:14px sans-serif}
form{display:flex;flex-direction:column;gap:12px}
.relative{position:relative}.absolute{position:absolute}.top-full{top:100%}.z-40{z-index:40}
.left-0{left:0}.right-0{right:0}.max-h-60{max-height:15rem}.overflow-y-auto{overflow-y:auto}
.w-full{width:100%}ul,li,p{margin:0;padding:0;list-style-type:none}
[role=option] button{height:44px;background:white}[role=listbox]{background:white}
</style><main></main>"""
BUNDLE = r"""const {buildSync}=require("esbuild");
const source=String.raw`
import React,{useState} from "react";
import {createRoot} from "react-dom/client";
import {flushSync} from "react-dom";
import {I18nProvider} from "./src/i18n/index";
import {Combobox} from "./src/ui/Combobox";
import {Button} from "./src/ui/Button";
const rows=[{value:"blue",label:"Azur"},{value:"green",label:"Sauge"}];
function Form({lang,pending=false}){
 const [value,setValue]=useState("blue");
 return <form onSubmit={e=>{e.preventDefault();receipts.push(["form",new FormData(e.currentTarget).get("color")])}}>
   <input type="hidden" name="color" value={value}/>
   <Combobox value={value} onChange={(v)=>{setValue(v);receipts.push(["choice",v])}}
     options={rows} ariaLabel="Palette" disabled={pending} placeholder="Palette" dataTestId="color" />
   <Button loading={pending} type="submit" data-testid="save" onClick={()=>receipts.push(["click"])}>
     {lang==="fr"?"Enregistrer":"Save"}
   </Button>
 </form>
}
const root=createRoot(document.querySelector("main"));
let props,revision=0;
function render(){flushSync(()=>root.render(<I18nProvider key={revision} initialLocale={props.lang}><Form {...props}/></I18nProvider>))}
window.draw=x=>{props=x;revision++;window.receipts=[];render()};
window.update=x=>{props={...props,...x};render()};
`;
process.stdout.write(buildSync({
  stdin:{contents:source,resolveDir:process.cwd(),loader:"tsx"},
  jsx:"automatic",platform:"browser",bundle:true,write:false,
  define:{"process.env.NODE_ENV":'"production"'}
}).outputFiles[0].text);"""

def paint(page):
    page.evaluate("()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)))")

def scenario(page, lang):
    page.evaluate("lang=>draw({lang})",lang)
    trigger=page.get_by_test_id("color")
    save=page.get_by_test_id("save")
    def pending(waiting):
        page.evaluate("pending=>update({pending})",waiting)
        paint(page)
    trigger.focus()
    page.keyboard.press("Enter")
    paint(page)
    page.keyboard.press("End")
    paint(page)
    pending(True)
    opened=trigger.get_attribute("aria-expanded")
    assert trigger.is_disabled()
    page.keyboard.press("Enter")
    paint(page)
    changes=page.evaluate("()=>receipts")
    page.evaluate("()=>window.receipts=[]")
    save.focus()
    assert save.evaluate("b=>b===document.activeElement")
    assert save.get_attribute("aria-busy")=="true" and save.get_attribute("aria-disabled")=="true"
    page.keyboard.press("Enter")
    page.keyboard.press("Space")
    b=save.bounding_box()
    page.mouse.click(b["x"]+b["width"]/2,b["y"]+b["height"]/2)
    paint(page)
    submitted=page.evaluate("()=>receipts")
    focused=save.evaluate("b=>b===document.activeElement")
    pending(False)
    assert trigger.is_enabled()
    page.evaluate("()=>window.receipts=[]")
    page.mouse.move(1,1)
    trigger.focus()
    page.keyboard.press("Enter")
    paint(page)
    page.keyboard.press("End")
    page.keyboard.press("Enter")
    paint(page)
    save.focus()
    page.keyboard.press("Enter")
    paint(page)
    final=page.evaluate("()=>receipts")
    assert final==[["choice","green"],["click"],["form","green"]],final
    return [opened,changes,submitted,focused,final],(opened!="false" or bool(changes) or bool(submitted) or not focused)

if __name__=="__main__":
    bundle=subprocess.check_output(["node","-e",BUNDLE],cwd=Path(__file__).resolve().parents[1],text=True)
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
            page.set_default_timeout(5000)
            page.set_content(PAGE)
            page.add_script_tag(content=bundle)
            for width in [360,960]:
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
