import { bdi, el } from "./dom.ts";
import { formatDate } from "./format.ts";

type ReferenceKind = "session" | "worker" | "broker" | "reçu" | "opération";
const nouns = { session: "de session", worker: "du worker", broker: "du broker", reçu: "du reçu", opération: "de l’opération" };

/** Callers supply a published identifier from the current authorized projection. */
export function copyReference(kind: ReferenceKind, value: string) {
  const label = bdi(value, "mono control-reference-value");
  const group = el("span", "control-reference", label);
  if (!globalThis.navigator?.clipboard?.writeText) return group;
  const copy = el("button", "reference-copy", "Copier");
  copy.type = "button";
  copy.setAttribute("aria-label", `Copier l’identifiant ${nouns[kind]}`);
  const status = el("span", "reference-feedback");
  status.setAttribute("role", "status");
  copy.addEventListener("click", async () => {
    if (!group.isConnected) return;
    status.textContent = "";
    try {
      await navigator.clipboard.writeText(value);
      if (group.isConnected) status.textContent = "Identifiant copié.";
    } catch {
      if (group.isConnected) status.textContent = "Copie indisponible. Sélectionnez l’identifiant.";
    }
  });
  group.append(copy, status);
  return group;
}

/** The localized reading and the exact timestamp come from the same server field. */
export function controlTime(iso: string) {
  const node = el("time", "mono", formatDate(iso, true));
  node.dateTime = iso;
  node.title = iso;
  return node;
}
