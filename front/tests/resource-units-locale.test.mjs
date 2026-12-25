import assert from "node:assert/strict";
import { test } from "node:test";
import { shallowView, textOf, collect } from "./r2-view-harness.mjs";
import { context, principal, uuid, secondUuid } from "./human-fixtures.mjs";
import { formatWorkspaceResourcesSummary } from "../src/persistent-workspaces-model.ts";

for (const locale of ["fr", "en"]) {
  const fr = locale === "fr", mib = fr ? "Mio" : "MiB", gib = fr ? "Gio" : "GiB";
  test("workspace card and detail use the selected resource units in " + locale, async t => {
    const resources = { cpu_millicores:256, memory_mib:1152, storage_gib:10, pids_limit:128 };
    const ws = { workspace_id:uuid, label:"Exemple", generation:1, state:"RUNNING",
      owner_display_name:"Équipe", updated_at:1700000000, resources };
    const ps = { session_id:secondUuid, state:"running", created_at_ms:1700000000000,
      hardening:{ cpus_millicores:500, memory_mb:512 }, image_ref:"sample", exec_count:0, checkpoint_count:0 };
    const api = { resources:async()=>({items:[],next_cursor:null}),
      listPersistentWorkspaces:async()=>[ws], persistentSessions:async()=>[ps] };
    const ui = shallowView("views/SessionsView","SessionsView",{
      api, context:context(), principal, refreshSignal:0, capabilities:{features:{persistent_sessions_enabled:true}},
    },locale);
    t.after(()=>ui.close());
    ui.render();
    const nodes = await ui.settle();
    const element = id=>nodes.find(n=>n["data-testid"]===id);
    const expected = (fr?"0,256":"0.256")+" vCPU · 1152 "+mib+" · 10 "+gib;
    assert.ok(textOf(element("pw-row-"+uuid)).includes(expected), expected);
    element("pw-inspect-"+uuid).onClick();
    const details=ui.render().find(n=>n.dataTestId==="pw-inspection-drawer");
    assert.equal(details.subtitle, expected);
    assert.ok(details.summary.reason.includes(expected));
    const ram="500 mCPU · 512 "+mib+" RAM";
    assert.ok(textOf(element("persistent-session-card")).includes(ram),ram);
    element("ps-inspect-btn").onClick();
    assert.ok(ui.render().find(n=>n.dataTestId==="ps-inspection-drawer").summary.reason.includes(ram));
    assert.equal(formatWorkspaceResourcesSummary({...resources,cpu_millicores:2000,memory_mib:2048},locale),
      "2 vCPU · 2 "+gib+" · 10 "+gib);
  });

  test("wizard displays localized unit choices without changing quantities in " + locale, t => {
    const ui=shallowView("components/PersistentSessionWizardModal","PersistentSessionWizardModal",
      {open:true,api:{},capabilities:null,onClose(){},onLaunched(){}},locale);
    t.after(()=>ui.close());
    ui.render();
    const panel=ui.render().find(n=>n.dataTestId==="persistent-session-wizard");
    collect(panel.footer).find(n=>n["data-testid"]==="ps-wizard-next-btn").onClick();
    const options=ui.render();
    const ram=options.find(n=>n.ariaLabel==="RAM");
    assert.equal(ram.placeholder,"512 "+mib);
    assert.deepEqual(ram.options.map(x=>[x.value,x.label]),
      [["256","256 "+mib],["512","512 "+mib],["1024","1 "+gib]]);
    const cpu=options.find(n=>n.ariaLabel==="CPU").options[0];
    assert.deepEqual([cpu.value,cpu.label],["500",fr?"0,5 vCPU":"0.5 vCPU"]);
  });
}
