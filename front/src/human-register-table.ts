import { el } from "./dom.ts";

// Each scope owns one disclosure. Dropping its page state, identity or offered context
// also drops the previous element; a new scope always starts closed.
const previousDisclosure = new WeakMap<object, WeakRef<HTMLDetailsElement>>();

export function registerDisclosure(owner: object, key: string, label: string, className: string, ...content: HTMLElement[]) {
  const summary = el("summary", "", label);
  summary.dataset.focusKey = key;
  const details = el("details", className, summary, ...content);
  details.open = previousDisclosure.get(owner)?.deref()?.open ?? false;
  previousDisclosure.set(owner, new WeakRef(details));
  return details;
}

const sortOrders = new WeakMap<object, string>();
const collator = new Intl.Collator("fr", { numeric: true, sensitivity: "base" });

/** Clickable desktop <th> sort headers synced with a compact mobile <select> fallback. */
export function pageSort(owner: object, headers: HTMLTableCellElement[], body: HTMLTableSectionElement,
  rows: HTMLTableRowElement[], columns: number[]) {
  if (rows.length < 2) return null;
  const labels = headers.map((header) => header.textContent ?? "");
  const select = el("select");
  select.dataset.focusKey = "registry-page-sort";
  const natural = el("option", "", "Ordre du contrôle"); natural.value = ""; select.append(natural);
  for (const index of columns) {
    for (const [direction, label] of [["ascending", "A à Z"], ["descending", "Z à A"]] as const) {
      const option = el("option", "", `${labels[index]} · ${label}`);
      option.value = `${index}-${direction}`; select.append(option);
    }
  }
  select.value = sortOrders.get(owner) ?? "";
  function apply() {
    const [field, direction] = select.value.split("-");
    const index = field ? Number(field) : -1;
    const ordered = rows.slice();
    if (columns.includes(index)) ordered.sort((left, right) =>
      collator.compare(left.children[index]?.textContent ?? "", right.children[index]?.textContent ?? "") *
      (direction === "descending" ? -1 : 1));
    headers.forEach((header, i) => {
      if (columns.includes(i)) header.setAttribute("aria-sort", i === index ? direction! : "none");
    });
    body.replaceChildren(...ordered);
  }
  for (const index of columns) {
    const header = headers[index];
    if (!header) continue;
    const btn = el("button", "th-sort-btn", labels[index]);
    btn.type = "button";
    btn.dataset.sortColumn = String(index);
    btn.addEventListener("click", () => {
      const current = select.value;
      const next = current === `${index}-ascending` ? `${index}-descending` :
        current === `${index}-descending` ? "" : `${index}-ascending`;
      select.value = next;
      sortOrders.set(owner, next);
      apply();
    });
    header.replaceChildren(btn);
  }
  apply();
  select.addEventListener("change", () => { sortOrders.set(owner, select.value); apply(); });
  return el("label", "human-page-sort-mobile", "Trier cette page", select);
}

/** One row model for wide tables, narrow labelled cards and local page search. */
export function registerTable(caption: string, columns: readonly string[], rows: HTMLTableRowElement[],
  filter: { query: string }, tableClass = "") {
  const headers = columns.map((label) => {
    const header = el("th", "", label);
    header.scope = "col";
    header.setAttribute("role", "columnheader");
    return header;
  });
  const clean = (text: string) => text.normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase("fr");
  const searchable = rows.map((row) => {
    row.setAttribute("role", "row");
    const values = Array.from(row.children, (cell, index) => {
      const value = cell.textContent ?? "";
      cell.setAttribute("data-label", columns[index]!);
      cell.setAttribute("role", index === 0 ? "rowheader" : "cell");
      return value;
    });
    return clean(values.join(" "));
  });
  const body = el("tbody", "", ...rows);
  const table = el("table", `human-register-table ${tableClass}`.trim(),
    el("caption", "sr-only", caption), el("thead", "", el("tr", "", ...headers)), body);
  table.setAttribute("role", "table");
  const region = el("div", "human-broker-scroll", table);
  region.tabIndex = 0;
  region.setAttribute("role", "region");
  region.setAttribute("aria-label", caption);
  if (rows.length < 2 && !filter.query) return region;
  const sort = pageSort(filter, headers, body, rows, columns.length > 2 ? [0, 1] : [0]);
  const input = el("input", "text-input human-register-search");
  input.type = "search";
  input.maxLength = 256;
  input.value = filter.query;
  input.placeholder = "Filtrer cette page…";
  input.dataset.focusKey = "human-register-search";
  const result = el("span", "muted");
  result.setAttribute("role", "status");
  function apply() {
    filter.query = input.value;
    const terms = clean(input.value.trim()).split(/\s+/).filter(Boolean);
    let matches = 0;
    rows.forEach((row, index) => {
      row.hidden = !terms.every((term) => searchable[index]!.includes(term));
      if (!row.hidden) matches++;
    });
    result.textContent = !terms.length ? "" : matches === 0 ? "Aucune correspondance sur cette page." :
      `${matches} / ${rows.length} sur cette page`;
  }
  input.addEventListener("input", apply);
  apply();
  return el("div", "human-register", el("div", "human-register-tools human-page-filter-bar",
    el("label", "", "Filtre local (page affichée)", input), sort, result), region);
}
