import { button, el } from "./dom.ts";
import { controlTime, copyReference } from "./control-reference.ts";
import { HumanApiError, HumanSuperseded, type HumanApiClient } from "./human-api.ts";
import { HumanContractError } from "./human-model.ts";
import { launchContextLost } from "./session-launch-flow.ts";
import type { SessionLaunchTarget, SessionLaunchTargetPage } from "./session-launch-model.ts";

/** One audited page at a time. Selecting an option only fills the preparation form. */
export class SessionTargetPicker {
  readonly element = el("div", "sl-field");
  readonly select = el("select", "select-input sl-target-select");
  #read: HumanApiClient["sessionTargets"];
  #onSelection: (target: SessionLaunchTarget | null) => void;
  #onState: () => void;
  #onAccessDoubt: () => void;
  #page: SessionLaunchTargetPage | null = null;
  #cursors: (string | null)[] = [null];
  #status = el("p", "field-help");
  #details = el("div");
  #pickerBody = el("div", "sl-field");
  #retry = button("Relire les cibles", "button button-secondary", () => { if (!this.#locked && !this.reading) void this.refresh(); });
  #prev = button("Page précédente", "button button-secondary", () => { if (!this.#locked && !this.reading && this.#cursors.length > 1) void this.#load(this.#cursors.slice(0, -1)); });
  #next = button("Page suivante", "button button-secondary", () => {
    if (!this.#locked && !this.reading && this.#page?.next_cursor) void this.#load([...this.#cursors, this.#page.next_cursor]);
  });
  #request: AbortController | null = null;
  #locked = false;
  #pickerHidden = false;
  #closed = false;

  constructor(read: HumanApiClient["sessionTargets"], onSelection: (target: SessionLaunchTarget | null) => void,
      onState: () => void, onAccessDoubt: () => void, trailingAction?: HTMLElement) {
    this.#read = read; this.#onSelection = onSelection; this.#onState = onState; this.#onAccessDoubt = onAccessDoubt;
    this.select.id = "sl-target-choice"; this.select.dataset.focusKey = "sl-target-choice";
    const label = el("label", "field-label", "Choisir une cible autorisée");
    label.htmlFor = this.select.id;
    this.#status.id = "sl-target-list-status"; this.#status.tabIndex = -1; this.#status.setAttribute("role", "status");
    this.select.setAttribute("aria-describedby", this.#status.id);
    this.select.addEventListener("change", () => {
      if (!this.reading && !this.#locked) this.#onSelection(this.#page?.items.find(item => item.launch_target_id === this.select.value) ?? null);
    });
    this.#retry.dataset.focusKey = "sl-target-reread";
    this.#pickerBody.append(label, this.select, this.#status, this.#details);
    this.element.append(this.#pickerBody, el("div", "sl-actions sl-picker-actions", this.#prev, this.#next, this.#retry, trailingAction ?? null));
    this.#controls();
  }
  get reading() { return this.#request !== null; }
  lock(locked: boolean) { this.#locked = locked; this.#controls(); }
  setPickerHidden(hidden: boolean) { this.#pickerHidden = hidden; this.#controls(); }
  refresh() { return this.#load([null]); }
  #controls() {
    this.#pickerBody.hidden = this.#pickerHidden;
    this.select.disabled = this.#locked || this.reading || !this.#page?.items.length;
    this.#prev.hidden = this.#pickerHidden || this.#cursors.length <= 1;
    this.#next.hidden = this.#pickerHidden || !this.#page?.has_more;
    this.#retry.hidden = this.#pickerHidden;
    for (const action of [this.#prev, this.#next, this.#retry]) {
      action.disabled = this.#locked;
      action.setAttribute("aria-disabled", String(this.#locked || this.reading));
    }
  }
  clear(reason = "") {
    this.#request?.abort(); this.#request = null;
    this.#page = null; this.#cursors = [null]; this.select.replaceChildren(); this.select.value = "";
    this.#details.replaceChildren(); this.#status.textContent = reason;
    this.#controls();
  }
  close() {
    this.#closed = true; this.clear(); this.element.replaceChildren();
  }
  async #load(cursors: (string | null)[]) {
    if (this.#closed || this.#locked || this.reading) return;
    if (document.activeElement === this.#prev || document.activeElement === this.#next) this.#status.focus({ preventScroll: true });
    this.clear("Lecture des cibles autorisées…");
    const request = new AbortController();
    this.#request = request; this.#onSelection(null);
    this.#controls(); this.#onState();
    try {
      const page = await this.#read(cursors.at(-1) ?? null, request.signal);
      if (request !== this.#request) return;
      this.#page = page; this.#cursors = cursors;
      const placeholder = el("option", "", "Sélectionner une cible"); placeholder.value = "";
      this.select.replaceChildren(placeholder);
      for (const target of page.items) {
        const label = target.display_name ?? `Sans nom · ${target.launch_target_id}`;
        const option = el("option", "", `${label} · rév. ${target.revision}`);
        option.value = target.launch_target_id; this.select.append(option);
      }
      this.#status.textContent = page.items.length ? `Page ${cursors.length} · ${page.items.length} cible(s) sur cette page.` :
        "Aucune cible autorisée sur cette page.";
      this.#details.replaceChildren(el("details", "", el("summary", "", "Preuve de lecture"),
        el("p", "field-help", "Évaluation du contrôle · ", controlTime(page.evaluated_at)),
        copyReference("reçu", page.read_receipt.audit_event_id)));
    } catch (error) {
      if (request !== this.#request || error instanceof HumanSuperseded) return;
      if (launchContextLost(error)) { this.#onAccessDoubt(); return; }
      this.#status.textContent = error instanceof HumanApiError && error.status === 403 ?
        "La consultation des cibles est refusée dans ce contexte." :
        error instanceof HumanApiError && error.status === 429 ? "Budget de lecture atteint. Contactez l’opérateur." :
        error instanceof HumanContractError ? error.message :
        "Liste des cibles indisponible. Relisez-la ou saisissez une référence manuellement.";
    } finally {
      if (this.#request === request) {
        this.#request = null; this.#controls(); this.#onState();
        if (document.activeElement === this.#status) (this.select.disabled ? this.#retry : this.select).focus({ preventScroll: true });
      }
    }
  }
}
