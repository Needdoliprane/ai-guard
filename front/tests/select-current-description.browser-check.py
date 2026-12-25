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
import {RadixSelect,ToggleSwitch} from "./src/ui/RadixPrimitives";
function Form({lang,variant="field",value="l"}){
 const [unit,setUnit]=useState(value);
 const [metric,setMetric]=useState(true);
 const fr=lang==="fr";
 const units=[{value:"l",label:fr?"Litres":"Liters"},{value:"m",label:fr?"Mètres":"Meters"}];
 const field=fr?"Unité":"Unit";
 const label=units.find(o=>o.value===unit)?.label;
 return <form onSubmit={e=>{e.preventDefault();receipts.push(["form",Object.fromEntries(new FormData(e.currentTarget))])}}>
   <input type="hidden" name="unit" value={unit}/><input type="hidden" name="metric" value={String(metric)}/>
   <section id="unit"><RadixSelect value={unit} options={units}
    onValueChange={v=>{receipts.push(["unit",v]);setUnit(v)}}
    ariaLabel={variant==="plain"?undefined:variant==="both"?field+" · "+label:field}
    placeholder={fr?"Choisir":"Choose"}/></section>
   <ToggleSwitch id="metric" checked={metric} onCheckedChange={v=>{receipts.push(["metric",v]);setMetric(v)}}
    aria-label={fr?"Mesures métriques":"Metric units"}/>
   <button type="submit">OK</button>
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
    menu=page.locator("#unit button")
    switch=page.locator("#metric")
    reader=page.context.new_cdp_session(page)
    units=["Litres","Mètres"] if lang=="fr" else ["Liters","Meters"]
    field="Unité" if lang=="fr" else "Unit"
    log=[]
    issues=[]
    def check(variant,label):
        tree=reader.send("Accessibility.getFullAXTree")["nodes"]
        buttons=[{k:n.get(k,{}).get("value") for k in ("name","description","value")} for n in tree
                 if n.get("role",{}).get("value")=="button" and n.get("name",{}).get("value")!="OK"]
        assert len(buttons)==1,buttons
        row=buttons[0]
        assert menu.inner_text().strip()==label
        log.append([variant,label,row])
        spoken=" ".join(x for x in row.values() if x)
        if spoken.count(label)!=1 or (variant!="plain" and field not in row["name"]):
            issues.append([variant,label])
    def key(k):
        page.keyboard.press(k)
        paint(page)
    for variant in ["field","both","plain"]:
        page.evaluate("props=>draw(props)",dict(lang=lang,variant=variant))
        paint(page)
        check(variant,units[0])
        menu.focus()
        key("Enter")
        key("End")
        key("Enter")
        check(variant,units[1])
        assert switch.get_attribute("aria-checked")=="true"
        switch.focus()
        key("Space")
        assert switch.get_attribute("aria-checked")=="false"
        page.locator("button[type=submit]").focus()
        key("Enter")
        receipt=page.evaluate("()=>receipts")
        assert receipt==[["unit","m"],["metric",False],["form",{"unit":"m","metric":"false"}]],receipt
        log.append(receipt)
    page.evaluate("lang=>draw({lang,value:''})",lang)
    paint(page)
    check("empty","Choisir" if lang=="fr" else "Choose")
    reader.detach()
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
