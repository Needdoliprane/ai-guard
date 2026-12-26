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
const rows=Array.from({length:24},(_,i)=>({value:"d"+i,label:"Station "+i}));
function Form({lang}){
 const [value,setValue]=useState("");
 return <form onSubmit={e=>{e.preventDefault();receipts.push(new FormData(e.currentTarget).get("city"))}}>
   <input type="hidden" name="city" value={value}/>
   <Combobox value={value} onChange={setValue} options={rows} ariaLabel="Destination"
     placeholder={lang==="fr"?"Choisir":"Choose"} dataTestId="city" allowCustom/>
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
    page.evaluate("lang=>draw({lang})",lang)
    trigger=page.get_by_test_id("city")
    search=page.get_by_test_id("city-search")
    log=[]
    def step(key,last):
        page.keyboard.press(key)
        paint(page)
        item=search.evaluate("""s=>{
          const option=document.getElementById(s.getAttribute('aria-activedescendant'));
          const box=option.parentElement.getBoundingClientRect(), r=option.getBoundingClientRect();
          return {id:option.firstElementChild.dataset.testid,focus:document.activeElement===s,
            top:r.top-box.top,bottom:r.bottom-box.top,viewport:box.height};
        }""")
        assert item["id"]==last and item["focus"],item
        log.append([key,item["id"],item["top"],item["bottom"],item["viewport"]])
    trigger.focus()
    page.keyboard.press("Enter")
    paint(page)
    step("End","city-option-d23")
    step("Home","city-option-d0")
    step("ArrowUp","city-option-d23")
    step("ArrowDown","city-option-d0")
    search.fill("Station")
    paint(page)
    step("End","city-custom")
    step("ArrowUp","city-option-d23")
    page.keyboard.press("Enter")
    paint(page)
    assert trigger.evaluate("b=>b===document.activeElement")
    page.locator("button[type=submit]").focus()
    page.keyboard.press("Enter")
    assert page.evaluate("()=>receipts")==["d23"]
    # When the viewport moves beneath a stationary pointer, keep the keyboard choice.
    page.evaluate("lang=>draw({lang})",lang)
    trigger.focus()
    page.keyboard.press("Enter")
    paint(page)
    page.get_by_test_id("city-option-d1").hover()
    paint(page)
    assert search.evaluate("s=>document.getElementById(s.getAttribute('aria-activedescendant')).firstElementChild.dataset.testid")=="city-option-d1"
    step("End","city-option-d23")
    paint(page)
    page.keyboard.press("Enter")
    paint(page)
    page.locator("button[type=submit]").focus()
    page.keyboard.press("Enter")
    assert page.evaluate("()=>receipts")==["d23"]
    return log,[key for key,_,top,bottom,h in log if top<0 or bottom>h+1]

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
