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
function Form({lang,items,revision=1}){
 const [value,setValue]=useState("");
 const rows=items.map(code=>typeof code==="string"?{value:code,label:"Zone "+code+" v"+revision}:code);
 return <form onSubmit={e=>{e.preventDefault();receipts.push(["form",new FormData(e.currentTarget).get("city")])}}>
   <input type="hidden" name="city" value={value}/>
   <Combobox value={value} onChange={(v,row)=>{setValue(v);receipts.push(["item",v,row?.label??null])}}
     options={rows} ariaLabel="Destination" placeholder={lang==="fr"?"Choisir":"Choose"}
     dataTestId="city" allowCustom/>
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
    def active():
        return search.evaluate("""s=>document.getElementById(s.getAttribute('aria-activedescendant'))?.firstElementChild.dataset.testid??null""")
    def choose(label,source,changes,key,want,query=""):
        page.evaluate("props=>draw(props)",dict(lang=lang,items=list(source)))
        trigger.focus()
        page.keyboard.press("Enter")
        paint(page)
        if query:
            search.fill(query)
            paint(page)
        if key:
            page.keyboard.press(key)
            paint(page)
        progress=[active()]
        for revision,items in enumerate(changes,2):
            page.evaluate("props=>update(props)",dict(items=list(items),revision=revision))
            paint(page)
            progress.append(active())
        assert search.evaluate("s=>document.activeElement===s")
        page.keyboard.press("Enter")
        paint(page)
        page.locator("button[type=submit]").focus()
        page.keyboard.press("Enter")
        receipt=page.evaluate("()=>receipts")
        custom=want=="Zone"
        expect=["item",want,None if custom else "Zone "+want+" v"+str(revision)]
        wanted="city-custom" if custom else "city-option-"+want
        log.append([label,progress,receipt])
        if progress[-1]!=wanted or receipt!=[expect,["form",want]]:
            issues.append(label)
    choose("permutation","abc",["bac"],"ArrowDown","b")
    choose("rename","abc",["abc"],"ArrowDown","b")
    choose("first","abc",["cab"],None,"a")
    choose("insertion","abc",["xabc","xbac"],"ArrowDown","b")
    choose("filtered","abc",["acb"],"ArrowDown","b","Zone")
    choose("custom","abc",["abcd"],"End","Zone","Zone")
    choose("shrink","abc",["d"],"End","d")
    choose("removed","abc",["ad","bd"],"ArrowDown","d")
    choose("empty","abc",["","cad"],"ArrowDown","c")

    def transition(tag,typed,new_values,wanted,custom=True,offer=False):
        label=typed.strip()
        previous={"value":"b","label":label+" b"}
        additions=[{"value":v,"label":label+" exact "+str(i)} for i,v in enumerate(new_values)]
        page.evaluate("props=>draw(props)",dict(lang=lang,items=[previous]))
        trigger.focus()
        page.keyboard.press("Enter")
        paint(page)
        search.fill(typed)
        paint(page)
        if custom:
            page.keyboard.press("End")
            paint(page)
        first=active()
        assert first==("city-custom" if custom else "city-option-b"),[tag,first]
        page.evaluate("items=>update({items})",additions+[previous])
        paint(page)
        second=active()
        ids=page.locator("[role=option] button").evaluate_all("bs=>bs.map(b=>b.dataset.testid)")
        page.keyboard.press("Enter")
        paint(page)
        page.locator("button[type=submit]").focus()
        page.keyboard.press("Enter")
        receipt=page.evaluate("()=>receipts")
        expected=next((row for row in additions+[previous] if row["value"]==wanted),None)
        desired="city-option-"+wanted if expected else "city-custom"
        target=[["item",wanted,expected["label"] if expected else None],["form",wanted]]
        valid=second==desired and receipt==target and (("city-custom" in ids)==(expected is None or offer))
        log.append([tag,typed,new_values,first,ids,second,receipt,target,valid])
        if not valid:
            issues.append(tag)
    transition("lower","Zone",["zone"],"zone")
    transition("trim","  zOnE ",["ZONE"],"ZONE")
    transition("direct","Zone",["Zone"],"Zone")
    transition("prefer-exact","Zone",["ZONE","Zone"],"Zone")
    transition("variants","Zone",["ZONE","zone"],"ZONE")
    transition("still-custom","Zone",["Zone longue"],"Zone")
    transition("real-stays","Zone",["zone","B"],"b",False)
    transition("real-case","sec",["B"],"b",False,True)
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
