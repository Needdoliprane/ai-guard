import assert from "node:assert/strict";
import { test } from "node:test";
import { localization, renderComponent } from "./r2-view-harness.mjs";

const rows = [
  { value: "d1", label: "Lyon", hint: "Rhône", badge: "A7", keywords: "traboules" },
  { value: "d2", label: "Dijon", hint: "Bourgogne", badge: "A38", keywords: "moutarde" },
  { value: "d3", label: "Brest" },
];

async function picker(locale, overrides, run) {
  const calls = [];
  const ui = await renderComponent("ui", "Combobox", {
    dataTestId: "city", options: rows, value: "d1", ariaLabel: "Destination",
    placeholder: locale === "fr" ? "Choisir" : "Choose",
    onChange(value, row) { calls.push([value, row]); },
    ...overrides,
  }, locale);
  const input = () => ui.get("city-search");
  const open = () => ui.do(() => ui.get("city").onClick());
  const type = (value) => ui.do(() => input().onChange({ target: { value } }));
  async function press(key) {
    let count = 0;
    await ui.do(() => input().onKeyDown({ key, preventDefault() { count++; } }));
    assert.equal(count, 1, key);
  }
  const offered = () => ui.nodes.filter(p => p.role === "option");
  const active = () => offered().find(o => o.id === input()["aria-activedescendant"]);
  try {
    await open();
    await run({ calls, ui, input, open, type, press, offered, active });
  } finally {
    await ui.close();
  }
}

for (const locale of ["fr", "en"]) {
  test("Saisie " + locale + " · libellé, indice, badge, valeur et mots-clés transmettent la même option", async () => {
    await picker(locale, {}, async ({ calls, ui, open, type, press, offered, active }) => {
      for (const [i, term] of ["  DIJON ", "bourgogne", "A38", "D2", "MoutaRDe"].entries()) {
        if (i) await open();
        await type(term);
        assert.equal(offered().length, 1);
        assert.ok(ui.get("city-option-d2"));
        assert.equal(active()["aria-selected"], false);
        await press("Enter");
        assert.equal(calls.length, i + 1);
        assert.equal(calls[i][0], "d2");
        assert.equal(calls[i][1], rows[1]);
        assert.equal(ui.get("city")["aria-expanded"], false);
      }
    });
  });
  test("Saisie " + locale + " · saisie libre explicite, espaces et refus des doublons", async () => {
    await picker(locale, { allowCustom: true }, async ({ calls, ui, input, type, press, offered, active }) => {
      await type("   ");
      assert.equal(offered().length, rows.length);
      assert.equal(ui.get("city-custom"), undefined);
      await type("  D1   ");
      assert.equal(offered().length, 1);
      assert.equal(active()["aria-selected"], true);
      assert.equal(ui.get("city-custom"), undefined);
      await type("  Lyon  ");
      assert.equal(offered().length, 2);
      assert.equal(ui.get("city-custom").children[1].props.children,
        locale === "fr" ? "Saisie personnalisée : Lyon" : "Custom entry: Lyon");
      await press("End");
      assert.equal(active(), offered()[1]);
      await press("Home");
      assert.equal(active(), offered()[0]);
      await press("ArrowUp");
      assert.equal(active(), offered()[1]);
      await press("ArrowDown");
      assert.equal(active(), offered()[0]);
      await press("End");
      await press("Enter");
      assert.equal(input(), undefined);
      assert.deepEqual(calls, [["Lyon", undefined]]);
    });
  });
  test("Saisie " + locale + " · aucun choix quand la liste est vide, puis sélection au pointeur", async () => {
    await picker(locale, { value: "", emptyLabel: "Ø", searchPlaceholder: "…" }, async ({
      calls, ui, input, type, press, offered, active,
    }) => {
      assert.equal(input().placeholder, "…");
      await type("Nantes");
      assert.equal(offered().length, 0);
      assert.equal(input()["aria-activedescendant"], undefined);
      assert.ok(ui.text.includes("Ø"));
      await press("ArrowDown");
      await press("ArrowUp");
      await press("Enter");
      assert.deepEqual(calls, []);
      await type("");
      const row = ui.get("city-option-d3");
      await ui.do(() => (row.onMouseMove ?? row.onMouseEnter)());
      assert.equal(active(), offered()[2]);
      await ui.do(() => ui.get("city-option-d3").onClick());
      assert.deepEqual(calls, [["d3", rows[2]]]);
    });
  });
  test("Saisie " + locale + " · rendu de saisie libre fourni par le formulaire", async () => {
    await picker(locale, {
      value: "Lille", allowCustom: true, customOptionLabel: v => "<" + v + ">",
    }, async ({ calls, ui, type, offered, active }) => {
      assert.ok(ui.text.includes("Lille"));
      await type("  Locronan  ");
      assert.equal(offered().length, 1);
      assert.ok(ui.text.includes("<Locronan>"));
      const row = ui.get("city-custom");
      await ui.do(() => (row.onMouseMove ?? row.onMouseEnter)());
      assert.equal(active(), offered()[0]);
      await ui.do(() => ui.get("city-custom").onClick());
      assert.deepEqual(calls, [["Locronan", undefined]]);
    });
  });
}

for (const locale of ["fr", "en"]) {
  test("Saisie " + locale + " · choix sans identifiant de test et absence de résultat localisée", async () => {
    const calls = [];
    const ui = await renderComponent("ui", "Combobox", {
      value: "", ariaLabel: "Destination", options: rows, placeholder: "Ville",
      allowCustom: true, onChange: v => calls.push(v),
    }, locale);
    const trigger = () => ui.nodes.find(n => n.role === "combobox");
    const input = () => ui.nodes.find(n => n.tag === "input");
    const panel = () => ui.nodes.find(n => n.tag === "div" && typeof n.onKeyDown === "function");
    try {
      await ui.do(() => trigger().onClick());
      assert.equal(trigger()["aria-controls"], input()["aria-controls"]);
      await ui.do(() => input().onChange({ target: { value: "Bordeaux" } }));
      assert.equal(ui.nodes.filter(n => n.role === "option").length, 1);
      const option = ui.nodes.find(n => n.role === "option");
      assert.equal(option.id, input()["aria-activedescendant"]);
      await ui.do(() => input().onKeyDown({ key: "Tab" }));
      await ui.do(() => panel().onKeyDown({ key: "Tab" }));
      await ui.do(() => panel().onKeyDown({ key: "Escape", nativeEvent: { isComposing: true } }));
      assert.equal(trigger()["aria-expanded"], true);
      await ui.change({ allowCustom: false });
      assert.equal(ui.nodes.filter(n => n.role === "option").length, 0);
      assert.ok(ui.text.includes(localization(locale).t("noResults")));
      await ui.do(() => trigger().onClick());
      assert.equal(trigger()["aria-expanded"], false);
      assert.deepEqual(calls, []);
    } finally {
      await ui.close();
    }
  });
}
