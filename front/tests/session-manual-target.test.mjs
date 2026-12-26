import assert from "node:assert/strict";
import { test } from "node:test";
import { parseSessionPrepareReceipt, sessionPrepareBody } from "../src/session-launch-model.ts";
import { catalogue, context, principal, uuid, secondUuid } from "./human-fixtures.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

for (const locale of ["fr", "en"]) {
  test(`the preparation names the exact manually supplied target and revision (${locale})`, async t => {
    const allowed = ["granted", "own_and_shared", "available"];
    const operations = catalogue({session_launch_prepare: allowed, session_launch: allowed});
    const targets = [
      { launch_target_id: uuid, revision: "5", display_name: "Atelier Atlas" },
      { launch_target_id: secondUuid, revision: "9", display_name: "Atelier Boréal" },
    ];
    const sent = [];
    const api = {
      resources: async () => ({ items: [], next_cursor: null }),
      listPersistentWorkspaces: async () => [],
      sessionTargets: async () => ({items: targets, next_cursor: null, has_more: false}),
      sessionPrepare: async request => {
        const body = JSON.parse(sessionPrepareBody(request));
        sent.push([body.launch_target_id, body.expected_target_revision]);
        return parseSessionPrepareReceipt({
          version: 1, operation_id: body.operation_id, preparation_id: "fixture",
          launch_target_id: body.launch_target_id, target_revision: body.expected_target_revision,
          input_hash: "a".repeat(64), expires_at: body.expires_at, audit_seq: 17,
          audit_hash: "b".repeat(64), replayed: false,
        }, {operationId: body.operation_id, launchTargetId: secondUuid, targetRevision: 9});
      },
    };
    const ui = shallowView("views/SessionsView", "SessionsView",
      {api, context: {...context(), operations}, principal, capabilities: null, refreshSignal: 0}, locale);
    t.after(() => ui.close());
    const byId = id => ui.render().find(n => (n.dataTestId ?? n["data-testid"]) === id);
    const edit = (key, value) => ui.render().find(n => n["aria-label"] === ui.t(key)).onChange({target:{value}});
    ui.render();
    await ui.settle();
    byId("session-target-combobox").onChange(uuid);
    byId("session-advanced-toggle").onClick();
    edit("targetUuidPlaceholder", secondUuid);
    const partial = byId("session-prepare-btn").disabled;
    edit("revisionLabel", "9");
    const prepare = byId("session-prepare-btn");
    assert.equal(prepare.disabled, false);
    prepare.onClick();
    const nodes = await ui.settle();
    assert.deepEqual(sent, [[secondUuid, 9]]);
    assert.ok(byId("session-launch-btn"), "the receipt was parsed");
    const labels = nodes.filter(n => n.tag === "p").map(n => textOf([n])).filter(s => s.includes("Atelier"));
    assert.deepEqual(labels, [locale === "fr" ? "Atelier Boréal · rév. 9" : "Atelier Boréal · rev 9"]);
    assert.equal(partial, true, "never borrow the picker's revision for a manual target");
    assert.equal(byId("session-target-combobox").value, "");
    assert.ok(ui.render().find(n => n["aria-label"] === ui.t("revisionLabel")).disabled);
  });
}
