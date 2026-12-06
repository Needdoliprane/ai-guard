// Global ⌘K / Ctrl+K command palette built on native <dialog> with zero dependencies.
// Only lists destinations and actions currently authorized by the host; mounts in DOM strictly while open.
import { el, icon } from "./dom.ts";

export type CommandGroup = "Pilotage" | "Registres" | "Admin" | "Actions";

export interface CommandPaletteItem {
  id: string;
  label: string;
  group: CommandGroup;
  glyph: string;
  active?: boolean;
  disabled?: boolean;
  keywords?: string;
  shortcut?: string;
  run: () => void;
}

const GROUP_ORDER: readonly CommandGroup[] = ["Pilotage", "Registres", "Admin", "Actions"];

function normalize(value: string): string {
  return value.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().trim();
}

/** Fuzzy score (> 0 match, -1 mismatch): prefix > substring > ordered subsequence. */
export function fuzzyMatchScore(query: string, candidate: string): number {
  const needle = normalize(query);
  if (!needle) return 1;
  const hay = normalize(candidate);
  if (!hay) return -1;
  if (hay.startsWith(needle)) return 1000 - hay.length;
  const subIndex = hay.indexOf(needle);
  if (subIndex !== -1) {
    const boundary = subIndex === 0 || /[\s·/-]/.test(hay[subIndex - 1] ?? "");
    return (boundary ? 600 : 300) - subIndex;
  }
  let pos = 0;
  let gaps = 0;
  for (let i = 0; i < needle.length; i++) {
    const found = hay.indexOf(needle[i]!, pos);
    if (found === -1) return -1;
    gaps += found - pos;
    pos = found + 1;
  }
  return Math.max(1, 150 - gaps);
}

function isEditableElement(node: unknown): boolean {
  if (!node || typeof node !== "object") return false;
  const target = node as { tagName?: string; tag?: string; isContentEditable?: boolean; getAttribute?: (k: string) => string | null };
  const tag = (target.tagName ?? target.tag ?? "").toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (target.isContentEditable === true) return true;
  const ce = typeof target.getAttribute === "function" ? target.getAttribute("contenteditable") : null;
  return ce === "" || ce === "true" || ce === "plaintext-only";
}

export interface CommandPaletteOptions {
  container: HTMLElement;
  getItems: () => readonly CommandPaletteItem[];
}

export class CommandPalette {
  #container: HTMLElement;
  #getItems: () => readonly CommandPaletteItem[];
  #dialog: HTMLDialogElement | null = null;
  #input: HTMLInputElement | null = null;
  #list: HTMLUListElement | null = null;
  #status: HTMLElement | null = null;
  #opener: HTMLElement | null = null;
  #visible: CommandPaletteItem[] = [];
  #activeIndex = 0;
  #closed = false;

  constructor(options: CommandPaletteOptions) {
    this.#container = options.container;
    this.#getItems = options.getItems;
    window.addEventListener("keydown", this.#onGlobalKeydown);
  }

  get isOpen(): boolean {
    return this.#dialog !== null && this.#dialog.open;
  }

  #onGlobalKeydown = (event: Event) => {
    if (this.#closed) return;
    const keyEvent = event as KeyboardEvent;
    if (!(keyEvent.metaKey || keyEvent.ctrlKey) || keyEvent.altKey) return;
    if ((keyEvent.key ?? "").toLowerCase() !== "k") return;
    if (this.isOpen) {
      keyEvent.preventDefault?.();
      this.close(true);
      return;
    }
    if (isEditableElement(document.activeElement) || isEditableElement(keyEvent.target)) return;
    keyEvent.preventDefault?.();
    this.open();
  };

  open() {
    if (this.#closed) return;
    if (this.isOpen) {
      this.#input?.focus();
      return;
    }
    this.#opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const dialog = el("dialog", "cmd-palette");
    dialog.setAttribute("aria-label", "Palette de commandes");
    dialog.dataset.commandPalette = "true";

    const input = el("input", "cmd-input");
    input.type = "search";
    input.id = "cmd-palette-input";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = "Aller vers une vue ou exécuter une action…";
    input.setAttribute("role", "combobox");
    input.setAttribute("aria-expanded", "true");
    input.setAttribute("aria-autocomplete", "list");
    input.setAttribute("aria-controls", "cmd-palette-list");
    input.setAttribute("aria-label", "Filtrer les vues et actions");
    input.dataset.focusKey = "cmd-palette-input";

    const escBtn = el("button", "cmd-close", "Échap");
    escBtn.type = "button";
    escBtn.setAttribute("aria-label", "Fermer la palette");
    escBtn.addEventListener("click", () => this.close(true));

    const list = el("ul", "cmd-list");
    list.id = "cmd-palette-list";
    list.setAttribute("role", "listbox");
    list.setAttribute("aria-label", "Destinations et actions disponibles");

    const status = el("span", "sr-only");
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");

    const footer = el("div", "cmd-footer",
      el("span", "", "↑↓ naviguer · ↵ ouvrir · Échap fermer"),
      el("span", "mono", "⌘K"));

    dialog.append(
      el("div", "cmd-head", icon("command"), input, escBtn),
      status,
      list,
      footer,
    );

    input.addEventListener("input", () => {
      this.#activeIndex = 0;
      this.#renderList(input.value);
    });

    dialog.addEventListener("keydown", (raw) => {
      const e = raw as KeyboardEvent;
      const key = e.key;
      if (key === "Escape") {
        e.preventDefault?.();
        this.close(true);
      } else if (key === "ArrowDown") {
        e.preventDefault?.();
        if (this.#visible.length) {
          this.#activeIndex = (this.#activeIndex + 1) % this.#visible.length;
          this.#syncSelection();
        }
      } else if (key === "ArrowUp") {
        e.preventDefault?.();
        if (this.#visible.length) {
          this.#activeIndex = (this.#activeIndex - 1 + this.#visible.length) % this.#visible.length;
          this.#syncSelection();
        }
      } else if (key === "Home") {
        if (this.#visible.length) {
          e.preventDefault?.();
          this.#activeIndex = 0;
          this.#syncSelection();
        }
      } else if (key === "End") {
        if (this.#visible.length) {
          e.preventDefault?.();
          this.#activeIndex = this.#visible.length - 1;
          this.#syncSelection();
        }
      } else if (key === "Enter") {
        const chosen = this.#visible[this.#activeIndex];
        if (chosen) {
          e.preventDefault?.();
          this.#execute(chosen);
        }
      }
    });

    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) this.close(true);
    });

    dialog.addEventListener("close", () => {
      if (this.#dialog === dialog) {
        this.#teardown(true);
      }
    });

    this.#dialog = dialog;
    this.#input = input;
    this.#list = list;
    this.#status = status;
    this.#activeIndex = 0;

    this.#container.append(dialog);
    this.#renderList("");
    dialog.showModal();
    input.focus();
  }

  close(restoreFocus = false) {
    const dialog = this.#dialog;
    if (!dialog) return;
    this.#dialog = null;
    this.#input = null;
    this.#list = null;
    this.#status = null;
    this.#visible = [];
    if (dialog.open) dialog.close();
    dialog.remove();
    const opener = this.#opener;
    this.#opener = null;
    if (restoreFocus && opener?.isConnected) opener.focus({ preventScroll: true });
  }

  destroy() {
    this.#closed = true;
    if (typeof window !== "undefined") window.removeEventListener("keydown", this.#onGlobalKeydown);
    this.close(false);
  }

  #teardown(restoreFocus: boolean) {
    const dialog = this.#dialog;
    this.#dialog = null;
    this.#input = null;
    this.#list = null;
    this.#status = null;
    this.#visible = [];
    dialog?.remove();
    const opener = this.#opener;
    this.#opener = null;
    if (restoreFocus && opener?.isConnected) opener.focus({ preventScroll: true });
  }

  #execute(item: CommandPaletteItem) {
    const opener = this.#opener;
    this.close(false);
    item.run();
    if (document.activeElement === document.body && opener?.isConnected) {
      opener.focus({ preventScroll: true });
    }
  }

  #renderList(query: string) {
    if (!this.#list || !this.#input) return;
    const all = this.#getItems().filter((item) => !item.disabled);
    const trimmed = query.trim();
    const scored = all
      .map((item) => ({
        item,
        score: fuzzyMatchScore(trimmed, `${item.label} ${item.group} ${item.keywords ?? ""}`),
      }))
      .filter((entry) => entry.score > 0);

    if (trimmed) {
      scored.sort((a, b) => b.score - a.score);
    } else {
      scored.sort((a, b) => GROUP_ORDER.indexOf(a.item.group) - GROUP_ORDER.indexOf(b.item.group));
    }

    this.#visible = scored.map((entry) => entry.item);
    if (this.#activeIndex >= this.#visible.length) this.#activeIndex = 0;

    if (!this.#visible.length) {
      this.#list.replaceChildren(el("li", "cmd-empty", "Aucune destination ou action ne correspond."));
      this.#input.setAttribute("aria-activedescendant", "");
      if (this.#status) this.#status.textContent = "Aucun résultat.";
      return;
    }

    const nodes: HTMLElement[] = [];
    let lastGroup: CommandGroup | null = null;
    this.#visible.forEach((item, index) => {
      if (!trimmed && item.group !== lastGroup) {
        lastGroup = item.group;
        const heading = el("li", "cmd-group-heading", item.group);
        heading.setAttribute("role", "presentation");
        nodes.push(heading);
      }
      const option = el("button", "cmd-option",
        el("span", "cmd-option-main", icon(item.glyph), el("span", "", item.label)),
        el("span", "cmd-option-meta",
          item.active ? el("span", "badge badge-teal", "Active") : null,
          el("span", "cmd-option-group", item.group),
          item.shortcut ? el("kbd", "cmd-kbd", item.shortcut) : null));
      option.type = "button";
      option.id = `cmd-opt-${item.id}`;
      option.dataset.commandId = item.id;
      option.dataset.commandIndex = String(index);
      option.setAttribute("role", "option");
      option.setAttribute("aria-selected", String(index === this.#activeIndex));
      option.addEventListener("pointerenter", () => {
        if (this.#activeIndex !== index) {
          this.#activeIndex = index;
          this.#syncSelection();
        }
      });
      option.addEventListener("click", () => this.#execute(item));
      const li = el("li", "", option);
      li.setAttribute("role", "none");
      nodes.push(li);
    });

    this.#list.replaceChildren(...nodes);
    this.#syncSelection();
    if (this.#status) {
      this.#status.textContent = `${this.#visible.length} résultat${this.#visible.length > 1 ? "s" : ""}.`;
    }
  }

  #syncSelection() {
    if (!this.#list || !this.#input) return;
    const options = this.#list.querySelectorAll<HTMLButtonElement>(".cmd-option");
    let activeId = "";
    options.forEach((option, index) => {
      const selected = index === this.#activeIndex;
      option.setAttribute("aria-selected", String(selected));
      if (selected) {
        activeId = option.id;
        option.scrollIntoView?.({ block: "nearest" });
      }
    });
    this.#input.setAttribute("aria-activedescendant", activeId);
  }
}
