import { el } from "./dom.ts";
import { validRegistryQuery } from "./human-model.ts";

export interface RegistrySearch { draft: string; applied: string }
export const newRegistrySearch = (): RegistrySearch => ({ draft: "", applied: "" });

export function registrySearchControl(state: RegistrySearch, fieldLabel: string, blocked: () => boolean, read: (query: string) => void) {
  const input = el("input", "text-input human-register-search");
  input.type = "search"; input.value = state.draft; input.maxLength = 128;
  input.placeholder = "Rechercher sur le contrôle…";
  input.dataset.focusKey = "registry-server-input";
  const submit = el("button", "button button-secondary", "Rechercher");
  submit.type = "submit"; submit.dataset.focusKey = "registry-server-submit";
  const clear = el("button", "button button-quiet", "Effacer");
  clear.type = "button"; clear.dataset.focusKey = "registry-server-clear";
  const scope = el("span", "badge badge-neutral");
  const feedback = el("span", "muted"); feedback.id = "registry-search-feedback"; feedback.setAttribute("role", "status");
  input.setAttribute("aria-describedby", feedback.id);
  const element = el("form", "human-register-tools", el("label", "", fieldLabel, input), submit, clear, scope, feedback);
  element.setAttribute("role", "search"); element.setAttribute("aria-label", "Rechercher dans le registre autorisé");
  function refresh() {
    submit.setAttribute("aria-disabled", String(blocked()));
    clear.setAttribute("aria-disabled", String(blocked()));
    clear.hidden = !state.applied && !state.draft;
    scope.textContent = state.applied ? `Recherche · « ${state.applied} »` : "Périmètre autorisé";
  }
  input.addEventListener("input", () => { state.draft = input.value; feedback.textContent = ""; input.setAttribute("aria-invalid", "false"); refresh(); });
  element.addEventListener("submit", (event) => {
    event.preventDefault();
    if (blocked()) return;
    const query = input.value.normalize("NFC");
    if (!validRegistryQuery(query)) {
      input.setAttribute("aria-invalid", "true");
      feedback.textContent = "Saisissez 1 à 64 lettres, chiffres, espaces intérieurs ou signes . _ @ -.";
      input.focus(); return;
    }
    state.draft = query; input.value = query;
    read(query);
  });
  clear.addEventListener("click", () => {
    if (blocked()) return;
    input.value = ""; state.draft = ""; feedback.textContent = ""; input.setAttribute("aria-invalid", "false");
    input.focus();
    if (state.applied) read("");
    else refresh();
  });
  refresh();
  return { element, refresh };
}

export function searchPageEmpty(hasMore: boolean) {
  return hasMore ? "Aucune correspondance dans cette tranche. Poursuivez avec la page suivante." :
    "Aucune correspondance sur cette page. Fin de la recherche dans le périmètre autorisé.";
}
