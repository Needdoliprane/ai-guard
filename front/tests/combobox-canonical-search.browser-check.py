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
function Form({lang,rows,custom}){
 const [value,setValue]=useState("");
 return <form onSubmit={e=>{e.preventDefault();receipts.push(["form",new FormData(e.currentTarget).get("city")])}}>
   <input type="hidden" name="city" value={value}/>
   <Combobox value={value} onChange={(v,row)=>{setValue(v);receipts.push(["item",v,!!row])}}
     options={rows} ariaLabel="Destination" placeholder={lang==="fr"?"Choisir":"Choose"}
     dataTestId="city" allowCustom={custom}/>
   <button type="submit">{lang==="fr"?"Confirmer":"Confirm"}</button>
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
    trigger=page.get_by_test_id("city")
    search=page.get_by_test_id("city-search")
    log=[]
    issues=[]
    def check(field,original,typed,custom,match,extra):
        row={"label":"Hub","value":"d1",field:original}
        page.evaluate("props=>draw(props)",dict(lang=lang,rows=[row],custom=custom))
        trigger.focus()
        page.keyboard.press("Enter")
        paint(page)
        search.fill(typed)
        paint(page)
        ids=page.locator("[role=option] button").evaluate_all("bs=>bs.map(b=>b.dataset.testid)")
        expected=(["city-option-"+row["value"]] if match else [])+(["city-custom"] if extra else [])
        page.keyboard.press("Enter")
        paint(page)
        if trigger.get_attribute("aria-expanded")=="true":
            page.keyboard.press("Escape")
        page.locator("button[type=submit]").focus()
        page.keyboard.press("Enter")
        receipt=page.evaluate("()=>receipts")
        want=row["value"] if match else typed.strip() if extra else ""
        target=([["item",want,match]] if want else [])+[["form",want]]
        log.append([field,original,typed,ids,receipt])
        if ids!=expected or receipt!=target:
            issues.append([field,original,typed])
    a="École"
    b="E\u0301cole"
    for f in ("label","hint","badge","keywords"):
        check(f,a,b,False,True,False)
    check("value",a," "+b.upper()+" ",True,True,False)
    check("value",b,a,True,True,False)
    check("label",b,a,True,True,True)
    check("label",a,a,False,True,False)
    check("label",a,"Ecole",False,False,False)
    check("value",a," Ecole ",True,False,True)
    return log,issues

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
