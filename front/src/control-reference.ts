import { bdi, el, icon } from "./dom.ts";
import { formatDate } from "./format.ts";

type ReferenceKind = "session" | "worker" | "broker" | "reçu" | "opération";
const nouns = { session: "de session", worker: "du worker", broker: "du broker", reçu: "du reçu", opération: "de l’opération" };

/** Callers supply a published identifier from the current authorized projection. */
export function copyReference(kind: ReferenceKind, value: string) {
  const label = bdi(value, "mono control-reference-value");
  label.title = value;
  const group = el("span", "control-reference", label);
  if (!globalThis.navigator?.clipboard?.writeText) return group;
  const copy = el("button", "reference-copy", icon("copy"));
  copy.type = "button";
  const accessibleLabel = `Copier l’identifiant ${nouns[kind]}`;
  copy.setAttribute("aria-label", accessibleLabel);
  copy.title = accessibleLabel;
  const status = el("span", "reference-feedback");
  status.setAttribute("role", "status");
  let resetTimer: ReturnType<typeof setTimeout> | undefined;
  copy.addEventListener("click", async () => {
    if (typeof document === "undefined" || !group.isConnected) {
      clearTimeout(resetTimer);
      return;
    }
    clearTimeout(resetTimer);
    status.textContent = "";
    try {
      await navigator.clipboard.writeText(value);
      if (typeof document !== "undefined" && group.isConnected) {
        status.textContent = "Identifiant copié.";
        copy.dataset.copied = "true";
        copy.replaceChildren(icon("check"));
        resetTimer = setTimeout(() => {
          if (typeof document !== "undefined" && group.isConnected) {
            delete copy.dataset.copied;
            copy.replaceChildren(icon("copy"));
          }
        }, 1800);
        (resetTimer as unknown as { unref?: () => void })?.unref?.();
      }
    } catch {
      if (typeof document !== "undefined" && group.isConnected) {
        delete copy.dataset.copied;
        copy.replaceChildren(icon("copy"));
        status.textContent = "Copie indisponible. Sélectionnez l’identifiant.";
      }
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
