import assert from "node:assert/strict";
import { test } from "node:test";
import { copyReference, controlTime } from "../src/control-reference.ts";
import { installNodes } from "./session-dom-fixture.mjs";

test("la copie utilise la référence publiée et annonce le résultat dans le détail encore ouvert", async (t) => {
  const writes = [];
  const pending = Promise.withResolvers();
  const body = installNodes(t, { navigator: { clipboard: { writeText: (value) => { writes.push(value); return pending.promise; } } } });
  const reference = copyReference("reçu", "lecture-42");
  body.append(reference);
  const control = reference.querySelector("button");
  assert.equal(control.getAttribute("aria-label"), "Copier l’identifiant du reçu");
  control.click();
  pending.resolve();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(writes, ["lecture-42"]);
  assert.equal(reference.querySelector('[role="status"]').textContent, "Identifiant copié.");
  reference.remove();
  control.click();
  assert.deepEqual(writes, ["lecture-42"]);
});

test("une copie refusée conserve l’identifiant sélectionnable et l’heure exacte", async (t) => {
  const body = installNodes(t, { navigator: { clipboard: { writeText: async () => { throw new Error("unavailable"); } } } });
  const reference = copyReference("session", "session-a");
  body.append(reference);
  reference.querySelector("button").click();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(reference.querySelector("bdi").textContent, "session-a");
  assert.match(reference.querySelector('[role="status"]').textContent, /Copie indisponible/);
  const iso = "2026-11-20T23:59:59.124Z", time = controlTime(iso);
  assert.equal(time.title, iso); assert.equal(time.dateTime, iso);
});
