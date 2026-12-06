import { button, el, svgNode } from "./dom.ts";
import { HumanApiError, HumanSuperseded } from "./human-api.ts";
import { sourceError } from "./supervision-store.ts";
import { OUTCOMES, TREND_WINDOWS, type JournalTrends, type TrendBucket, type TrendWindow } from "./journal-trends-model.ts";

const LABEL = { allow: "Autorisés", deny: "Refusés", review: "À examiner", unspecified: "Décision non fournie" } as const;
const FILL = { allow: "var(--teal-text)", deny: "var(--red-text)", review: "var(--amber-text)", unspecified: "var(--muted)" };
const stamp = new Intl.DateTimeFormat("fr-FR", { timeZone: "UTC", day: "2-digit", month: "2-digit", year: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit" });
function period(bucket: TrendBucket) { return `${stamp.format(new Date(bucket.start_at))} – ${stamp.format(new Date(bucket.end_at))}`; }
function describe(bucket: TrendBucket) {
  return `${period(bucket)} UTC · ${bucket.counts ? OUTCOMES.map((key) => `${LABEL[key]} ${bucket.counts[key]}`).join(" · ") : "Couverture indéterminée"}`;
}
function rect(x: number, y: number, width: number, height: number, fill: string) {
  const shape = svgNode("rect");
  for (const [key, value] of Object.entries({ x, y, width, height, fill })) shape.setAttribute(key, String(value));
  return shape;
}

function line(x1: number, y1: number, x2: number, y2: number, className: string) {
  const shape = svgNode("line");
  for (const [key, value] of Object.entries({ x1, y1, x2, y2, class: className })) shape.setAttribute(key, String(value));
  return shape;
}

function bucketChart(data: JournalTrends) {
  const buckets = data.buckets;
  const max = Math.max(...buckets.map(({ counts }) => counts ? OUTCOMES.reduce((sum, key) => sum + counts[key], 0) : 0));
  const width = buckets.length * 22;
  const svg = svgNode("svg");
  svg.setAttribute("viewBox", `0 0 ${width} 100`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("role", "group");
  svg.setAttribute("aria-label", "Événements par tranche de réception. Flèches gauche et droite pour parcourir les tranches.");
  const defs = svgNode("defs");
  const pattern = svgNode("pattern");
  pattern.setAttribute("id", "jr-trend-gap"); pattern.setAttribute("width", "6"); pattern.setAttribute("height", "6");
  pattern.setAttribute("patternUnits", "userSpaceOnUse");
  const stripes = svgNode("path"); stripes.setAttribute("d", "M-1 1L1 -1M0 6L6 0M5 7L7 5");
  stripes.setAttribute("stroke", "var(--muted)"); pattern.append(stripes); defs.append(pattern); svg.append(defs);

  // Subtle horizontal Y gridlines (0%, 50%, 100%) and peak marker directly in SVG (not <g>, keeping bucket <g> count exact).
  for (const gy of [7, 51, 95]) svg.append(line(0, gy, width, gy, "jr-trend-grid"));
  if (max > 0) {
    const peakTag = svgNode("text");
    peakTag.setAttribute("x", "3");
    peakTag.setAttribute("y", "14");
    peakTag.setAttribute("class", "jr-trend-peak");
    peakTag.textContent = `pic ${max}`;
    svg.append(peakTag);
  }

  const detail = el("p", "jr-trend-detail");
  const groups = buckets.map((bucket, index) => {
    const node = svgNode("g");
    const text = describe(bucket);
    node.setAttribute("role", "img"); node.setAttribute("aria-label", text);
    const title = svgNode("title"); title.textContent = text; node.append(title);
    const x = index * 22;
    node.append(rect(x, 0, 22, 100, "transparent"));
    if (bucket.counts === null) {
      node.append(rect(x + 3, 5, 16, 90, "url(#jr-trend-gap)"));
    } else {
      let y = 95;
      for (const key of OUTCOMES) {
        const n = bucket.counts[key];
        if (!n) continue;
        const height = 88 * n / max;
        y -= height;
        node.append(rect(x + 3, y, 16, height, FILL[key]));
      }
      if (y === 95) node.append(rect(x + 3, 94, 16, 1, "var(--muted)"));
    }
    const outline = rect(x + 0.7, 1, 20.6, 98, "none"); outline.setAttribute("class", "jr-trend-outline"); node.append(outline);
    svg.append(node);
    return node;
  });
  const activate = (index: number) => {
    for (const [i, node] of groups.entries()) node.setAttribute("tabindex", i === index ? "0" : "-1");
    detail.textContent = describe(buckets[index]!);
  };
  groups.forEach((group, index) => {
    group.addEventListener("focus", () => activate(index));
    group.addEventListener("pointerenter", () => { detail.textContent = describe(buckets[index]!); });
    group.addEventListener("pointerleave", () => {
      const current = groups.findIndex((node) => node.getAttribute("tabindex") === "0");
      detail.textContent = describe(buckets[current]!);
    });
    group.addEventListener("click", () => group.focus());
    group.addEventListener("keydown", (event) => {
      const target = event.key === "ArrowRight" ? Math.min(index + 1, groups.length - 1) :
        event.key === "ArrowLeft" ? Math.max(index - 1, 0) : event.key === "Home" ? 0 : event.key === "End" ? groups.length - 1 : null;
      if (target === null) return;
      event.preventDefault(); groups[target]!.focus();
    });
  });
  activate(groups.length - 1);
  const legend = el("ul", "jr-legend");
  for (const key of OUTCOMES) legend.append(el("li", "", el("span", `jr-swatch jr-${key}`), LABEL[key]));
  if (buckets.some((bucket) => !bucket.counts)) legend.append(el("li", "", el("span", "jr-swatch jr-indeterminate"), "Couverture indéterminée"));
  const caption = el("figcaption", "", `${TREND_WINDOWS[data.window].label} · réception UTC`);
  const peak = max ? `Pic observé sur les tranches complètes · ${max}` :
    buckets.some((bucket) => bucket.counts) ? "Aucun événement dans les tranches complètes" : "Couverture indéterminée sur toute la période";
  return el("figure", "jr-trend-figure", caption, el("p", "muted", peak), svg,
    el("div", "jr-trend-axis", el("span", "", stamp.format(new Date(buckets[0]!.start_at))),
      el("span", "", stamp.format(new Date(data.evaluated_at)))), legend, detail);
}

function bucketTable(data: JournalTrends) {
  const headings = ["Tranche UTC", ...OUTCOMES.map((key) => LABEL[key])];
  const head = el("tr");
  for (const label of headings) { const th = el("th", "", label); th.scope = "col"; head.append(th); }
  const body = el("tbody");
  for (const bucket of data.buckets) {
    const range = el("th", "", period(bucket)); range.scope = "row";
    range.title = `[${bucket.start_at}, ${bucket.end_at})`;
    const row = el("tr", "", range);
    if (bucket.counts === null) {
      const gap = el("td", "jr-trend-missing", "Couverture indéterminée"); gap.colSpan = OUTCOMES.length; row.append(gap);
    } else {
      for (const key of OUTCOMES) row.append(el("td", "", bucket.counts[key]));
    }
    body.append(row);
  }
  return el("details", "jr-trend-table", el("summary", "", `Tableau des ${data.buckets.length} tranches`),
    el("table", "", el("caption", "sr-only", "Événements par tranche de réception UTC, de la plus ancienne à la plus récente"), el("thead", "", head), body));
}

interface TrendReads {
  readonly readBudgetStopped: boolean;
  journalTrends(window: TrendWindow, signal?: AbortSignal): Promise<JournalTrends>;
}

const SHORT_WINDOW: Record<TrendWindow, string> = { "1h": "1h", "6h": "6h", "24h": "24h", "7d": "7j" };

export class JournalTrendsView {
  readonly element = el("section", "panel jr-trends");
  #reads: TrendReads;
  #say: (text: string) => void;
  #select = el("select", "select-input");
  #windowPills: HTMLButtonElement[] = [];
  #command = button("Lire les tendances", "button button-secondary", () => { void this.read(); });
  #note = el("p", "jr-trend-status");
  #output = el("div", "jr-trend-output");
  #pending: AbortController | null = null;
  #window: TrendWindow = "1h";
  #loaded = false;
  #closed = false;
  #forbidden = false;

  constructor(reads: TrendReads, say: (text: string) => void) {
    this.#reads = reads; this.#say = say;
    this.element.dataset.idle = "true";
    const label = el("label", "", "Période"); label.htmlFor = this.#select.id = "jr-trend-window";
    const windows = Object.keys(TREND_WINDOWS) as TrendWindow[];
    for (const key of windows) {
      const option = el("option", "", TREND_WINDOWS[key].label); option.value = key; this.#select.append(option);
      const pill = el("button", "pill-btn", SHORT_WINDOW[key]);
      pill.type = "button";
      pill.dataset.window = key;
      pill.setAttribute("aria-label", `Tendances sur ${TREND_WINDOWS[key].label}`);
      pill.setAttribute("aria-pressed", "false");
      pill.addEventListener("click", () => {
        if (this.#reads.readBudgetStopped || this.#forbidden) return;
        this.#cancel(); this.#output.replaceChildren(); this.#note.textContent = "";
        this.#window = key;
        this.#select.value = key;
        this.#syncPills();
        void this.read();
      });
      this.#windowPills.push(pill);
    }
    this.#select.value = this.#window;
    this.#select.addEventListener("change", () => {
      this.#cancel(); this.#output.replaceChildren(); this.#note.textContent = "";
      this.#window = this.#select.value as TrendWindow;
      this.#syncPills();
      void this.read();
    });
    const pillGroup = el("div", "pill-group", ...this.#windowPills);
    pillGroup.setAttribute("role", "group");
    pillGroup.setAttribute("aria-label", "Fenêtre des tendances");
    this.#command.dataset.focusKey = "jr-trends-read";
    this.element.setAttribute("aria-label", "Tendances du journal");
    const srSelect = el("div", "jr-trend-select-sr", label, this.#select);
    this.element.append(
      el("div", "jr-trend-strip",
        el("div", "jr-trend-strip-left", el("span", "jr-trend-label", "Tendances :"), pillGroup),
        el("div", "jr-trend-controls", srSelect, this.#command)),
      this.#note, this.#output);
    this.#controls();
  }

  #syncPills() {
    for (const pill of this.#windowPills) {
      pill.setAttribute("aria-pressed", String(this.#loaded && pill.dataset.window === this.#window));
    }
  }
  #cancel() { this.#pending?.abort(); this.#pending = null; }
  #controls() {
    const disabled = this.#reads.readBudgetStopped || this.#forbidden;
    this.#command.disabled = disabled;
    this.#select.disabled = disabled;
    for (const pill of this.#windowPills) pill.disabled = disabled;
    this.#command.setAttribute("aria-disabled", String(!!this.#pending || disabled));
    this.#command.textContent = this.#loaded ? "Relire" : "Lire les tendances";
    this.#syncPills();
  }
  /** A refused history page or stream invalidates even a trends read still in flight. */
  update(forbidden: boolean) {
    if (forbidden) {
      this.#cancel(); this.#loaded = false; this.element.dataset.idle = "true";
      this.#output.replaceChildren();
      this.#note.textContent = "Tendances retirées. Relisez vos accès au journal.";
    } else if (this.#forbidden) this.#note.textContent = "";
    this.#forbidden = forbidden; this.#controls();
  }
  async read() {
    if (this.#closed || this.#pending || this.#forbidden || this.#reads.readBudgetStopped) return;
    const request = new AbortController(); this.#pending = request;
    this.element.dataset.idle = "false";
    this.#controls(); this.#note.textContent = "Lecture des tendances en cours…";
    try {
      const data = await this.#reads.journalTrends(this.#window, request.signal);
      if (request.signal.aborted) return;
      this.#loaded = true;
      const held = this.#output.contains(document.activeElement);
      const tableOpen = this.#output.querySelector("details")?.open ?? false;
      const table = bucketTable(data);
      table.open = tableOpen;
      this.#output.replaceChildren(bucketChart(data), table);
      if (held) this.#command.focus({ preventScroll: true });
      const receiptId = data.read_receipt.audit_event_id;
      this.#note.textContent = `Évalué le ${stamp.format(new Date(data.evaluated_at))} UTC · reçu ${receiptId.slice(0, 8)}…`;
      this.#note.title = `Reçu complet : ${receiptId}`;
      this.#say(`Tendances lues sur ${TREND_WINDOWS[data.window].label}. ${data.buckets.length} tranches disponibles.`);
    } catch (error) {
      if (request.signal.aborted || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && (error.status === 401 || error.status === 403)) {
        this.#loaded = false; this.element.dataset.idle = "true";
        this.#output.replaceChildren(); this.#note.textContent = "Lecture des tendances refusée. Relisez vos accès au journal.";
      } else {
        const prefix = this.#output.firstChild ? "Dernière tendance périmée." : "Tendance inconnue.";
        this.#note.textContent = `${prefix} ${sourceError(error).message}`;
      }
      this.#say(this.#note.textContent);
    } finally {
      if (this.#pending === request) { this.#pending = null; this.#controls(); }
    }
  }
  close() {
    this.#closed = true; this.#loaded = false; this.#cancel(); this.#note.textContent = ""; this.#output.replaceChildren(); this.element.replaceChildren();
  }
}
