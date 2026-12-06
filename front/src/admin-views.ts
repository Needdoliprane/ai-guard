// Administration views of the 360° dashboard: memberships, quota and usage, configuration (+ on-demand audit integrity).
// Each view reads the offered Rust routes with the selected context, shows their provenance and read time, keeps the last
// successful page dated and marked stale after a failure, and withdraws everything on a refusal or on close.
import { newRegistrySearch, registrySearchControl, searchPageEmpty } from "./registry-search.ts";
import { pageSort } from "./human-register-table.ts";
import { bdi, el, icon, type Child } from "./dom.ts";
import { formatDate } from "./format.ts";
import { HumanApiError, HumanSuperseded } from "./human-api.ts";
import { translateControlError, translateControlMessage } from "./human-messages.ts";
import { accessExplanation, can } from "./access-model.ts";
import type { HumanContext, Principal, ReadReceipt } from "./human-model.ts";
import { USAGE_PAGE_SIZES, type ConfigurationProvenance, type HumanAuditIntegrity, type HumanConfiguration, type HumanQuota, type Membership, type MembershipPage, type UsagePage, type UsagePageSize } from "./admin-model.ts";
import { bigIntRatio, inlineRatioBar, radialGauge, segmentedBar, segmentedStrip, skeletonBlock, thresholdLevel, type GaugeLevel, type SegmentItem } from "./overview-chart.ts";
import { controlTime, copyReference } from "./control-reference.ts";
import { CAPABILITY_LABELS } from "./delegation-model.ts";
import { gibibytes, grouped, perSecond } from "./summary-model.ts";

export interface AdminHost {
  context: HumanContext;
  budgetStopped: () => boolean;
  onAccessDoubt: () => void;
  onReadStateChange: () => void;
  focusRefresh: (scroll?: ScrollIntoViewOptions) => void;
}
type Phase = "loading" | "ready" | "partial" | "error" | "refused";
type ReadStamp = { evaluated_at: string; read_receipt: ReadReceipt };
function provenance(value: ReadStamp) {
  return el("p", "ov-provenance", el("span", "", "Lecture du contrôle · évaluée le "), controlTime(value.evaluated_at),
    el("span", "", " · reçu de lecture "), el("span", "mono", value.read_receipt.request_id.slice(0, 8)));
}

/** Shared read lifecycle of one administration view: one read in flight, dated result, stale after failure. */
abstract class AdminView<T> {
  readonly element: HTMLElement;
  protected host: AdminHost;
  protected value: T | null = null;
  #phase: Phase = "loading"; #error = ""; #controller: AbortController | null = null; #closed = false;
  #status = el("div", "ov-status"); #body = el("div", "ov-body"); #announce = el("p", "sr-only");
  constructor(host: AdminHost, className: string) {
    this.host = host; this.element = el("div", `ov ${className}`);
    this.#announce.setAttribute("role", "status"); this.#announce.setAttribute("aria-live", "polite");
    this.element.append(this.#announce, this.#status, this.#body);
  }
  get reading() { return this.#controller !== null; }
  start() { void this.read(); }
  /** For the host, on an explicit action of the person; a read in flight answers instead. */
  refresh() { return this.read(); }
  close() { this.#closed = true; this.#controller?.abort(); this.#controller = null; this.value = null; this.element.replaceChildren(); }
  protected abstract fetch(signal: AbortSignal): Promise<T>;
  protected abstract render(value: T): HTMLElement[];
  protected abstract readStamp(value: T): ReadStamp | null;
  protected partial(_value: T): boolean { return false; }
  protected async read() {
    if (this.#closed || this.#controller) return;
    const controller = new AbortController(); this.#controller = controller;
    if (!this.value) this.#phase = "loading";
    this.paint(); this.host.onReadStateChange();
    try {
      const value = await this.fetch(controller.signal);
      if (this.#closed || controller.signal.aborted) return;
      this.value = value; this.#phase = this.partial(value) ? "partial" : "ready"; this.#error = "";
      const stamp = this.readStamp(value);
      this.#announce.textContent = this.#phase === "partial" ? "Lectures incomplètes. Consultez l’état de chaque section." :
        stamp ? `Lecture réussie à ${formatDate(stamp.evaluated_at, true)}.` : "Lectures réussies.";
    } catch (error) {
      if (this.#closed || controller.signal.aborted || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && error.status === 403) {
        this.value = null; this.#phase = "refused"; this.#error = translateControlMessage(error.message, error.code);
        this.#announce.textContent = "Lecture refusée par le contrôle : vos accès sont relus.";
      } else {
        this.#phase = "error";
        this.#error = translateControlError(error);
        this.#announce.textContent = this.value ? "Nouvelle lecture en échec : la dernière lecture reste affichée, périmée." : "Lecture indisponible.";
      }
    } finally {
      if (this.#controller === controller) this.#controller = null;
      if (!this.#closed) { this.paint(); this.host.onReadStateChange(); }
    }
    if (!this.#closed && this.#phase === "refused") this.host.onAccessDoubt();
  }
  protected paint() {
    if (this.#closed) return;
    const value = this.value; const stale = this.#phase === "error" && value !== null;
    const stamp = value ? this.readStamp(value) : null;
    this.element.dataset.state = stale ? "stale" : this.#phase;
    this.element.dataset.reloading = String(this.reading && value !== null);
    this.#status.replaceChildren(
      this.#phase === "loading" && !value ? el("p", "muted", "Lecture en cours…") : "",
      stamp ? provenance(stamp) : "",
      stale ? el("div", "control-warning", el("p", "", "Données périmées · dernière lecture conservée. "), el("p", "", this.#error)) : "",
      this.#phase === "error" && !value ? el("div", "control-error", el("p", "", `Lecture indisponible. ${this.#error}`)) : "",
      this.#phase === "refused" ? el("div", "control-error", el("p", "", "Lecture refusée pour ce contexte. Vos accès sont relus ; aucune donnée antérieure n’est conservée.")) : "",
      this.host.budgetStopped() ? el("p", "muted", "Lecture suspendue : budget durable de lecture atteint.") : "");
    this.#body.replaceChildren(...(value ? this.render(value) : this.#phase === "loading" ? [skeletonBlock(3)] : []));
  }
}
function th(label: string) { const node = el("th", "", label); node.scope = "col"; return node; }
function labeledCell(label: string, className: string, ...children: Child[]) {
  const node = el("td", className, ...children);
  node.dataset.label = label;
  return node;
}
function scrollRegion(table: HTMLElement, ariaLabel: string) {
  const region = el("div", "ov-scroll", table);
  region.tabIndex = 0;
  region.setAttribute("role", "region");
  region.setAttribute("aria-label", ariaLabel);
  return region;
}
function principalLabel(principal: Principal) {
  return principal.kind === "human_local" ? `Compte local ${principal.account_id.slice(0, 8)}` : `OIDC ${principal.subject}`;
}
function memberCapabilities(item: Membership) {
  const labels = item.capabilities.map((capability) => CAPABILITY_LABELS[capability]);
  if (!labels.length) return el("span", "muted", "Aucune");
  if (labels.length <= 2) return el("span", "", labels.join(" · "));
  return el("details", "ov-disclosure", el("summary", "", `${labels.length} capacités`),
    el("ul", "ov-cap-list", ...labels.map((label) => el("li", "", label))));
}
export interface MembershipsHost extends AdminHost {
  read: (cursor: string | null, signal: AbortSignal, query: string) => Promise<MembershipPage>;
  /** A delegated change is offered only when the context's catalogue grants and serves it. */
  change: ((membership: Membership) => void) | null;
}
type PagePosition = { cursor: string | null; history: readonly (string | null)[] };
type MembershipRead = { page: MembershipPage; position: PagePosition };
type MemberStatusFilter = "all" | "active" | "inactive";
export class MembershipsView extends AdminView<MembershipRead> {
  #requestedPosition: PagePosition | null = null;
  #membershipHost: MembershipsHost;
  #search = "";
  #statusFilter: MemberStatusFilter = "all";
  #server = newRegistrySearch();
  #control: ReturnType<typeof registrySearchControl>;
  constructor(host: MembershipsHost) {
    super(host, "ov-memberships"); this.#membershipHost = host;
    this.#control = registrySearchControl(this.#server, "Nom du compte ou identifiant d’appartenance",
      () => this.reading || this.host.budgetStopped(), (query) => {
        if (this.#server.applied !== query) { this.value = null; this.#search = ""; this.#statusFilter = "all"; }
        this.#server.applied = query;
        this.#requestedPosition = { cursor: null, history: [] };
        void this.read();
      });
    this.element.firstElementChild?.before(this.#control.element);
  }
  close() {
    this.#server.draft = ""; this.#server.applied = ""; this.#search = ""; this.#statusFilter = "all"; this.#requestedPosition = null;
    this.#control.element.replaceChildren(); super.close();
  }
  protected async fetch(signal: AbortSignal) {
    const position = this.#requestedPosition ?? this.value?.position ?? { cursor: null, history: [] };
    this.#requestedPosition = null;
    // AdminView publishes the page and its position only after a successful, current read.
    return { page: await this.#membershipHost.read(position.cursor, signal, this.#server.applied), position };
  }
  protected readStamp({ page }: MembershipRead) { return page; }
  protected paint() {
    const active = document.activeElement;
    const focused = active instanceof HTMLElement && this.element.contains(active) ? active : null;
    const direction = focused?.dataset.membershipPage;
    const key = focused?.dataset.focusKey;
    const caret = key === "membership-local-filter" ? (focused as HTMLInputElement).selectionStart : null;
    super.paint();
    if (this.element.dataset.state === "refused") {
      this.#search = ""; this.#statusFilter = "all"; this.#server.draft = ""; this.#server.applied = ""; this.#control.element.remove();
    }
    this.#control.refresh();
    if (direction !== "previous" && direction !== "next") {
      if (key && focused && !focused.isConnected) {
        const replacement = [...this.element.querySelectorAll<HTMLElement>("[data-focus-key]")].find((item) => item.dataset.focusKey === key);
        replacement?.focus({ preventScroll: true });
        if (typeof caret === "number" && replacement) (replacement as HTMLInputElement).setSelectionRange(caret, caret);
      }
      return;
    }
    const replacement = this.element.querySelector<HTMLElement>(`[data-membership-page="${direction}"]`) ??
      this.element.querySelector<HTMLElement>("[data-membership-page]");
    if (replacement) replacement.focus({ preventScroll: this.reading });
    else this.host.focusRefresh({ block: "center", inline: "nearest", behavior: "instant" });
  }
  protected render({ page, position: { cursor, history } }: MembershipRead) {
    const title = "Appartenances de l’organisation";
    const table = el("table", "ov-groups ov-groups-memberships");
    const headers = ["Compte", "Appartenance", "Capacités", "Action"].map(th);
    table.append(el("caption", "sr-only", title), el("thead", "", el("tr", "", ...headers)));
    const body = el("tbody");
    let activeCount = 0n, inactiveCount = 0n, disabledAccountCount = 0n;
    for (const item of page.items) {
      if (item.active) activeCount++;
      else inactiveCount++;
      if (!item.account_active) disabledAccountCount++;
      const tr = el("tr"); tr.dataset.membershipId = item.membership_id;
      const ownBadge = el("span", "badge badge-neutral", "Vous");
      ownBadge.title = "Votre appartenance : changement réservé au contrôle";
      const action = item.own ? ownBadge :
        this.#membershipHost.change ? (() => {
          const button = el("button", "button button-secondary", "Modifier"); button.type = "button";
          button.dataset.focusKey = `ov-member-${item.membership_id}`;
          button.addEventListener("click", () => this.#membershipHost.change?.(item)); return button;
        })() : el("span", "muted", "Lecture seule");
      tr.append(
        labeledCell("Compte", "", el("div", "ov-member-identity", el("strong", "", bdi(item.display_name)),
          bdi(principalLabel(item.principal), "mono muted mono-wrap"), item.account_active ? null : el("span", "badge badge-amber", "Compte inactif"))),
        labeledCell("Appartenance", "", el("div", "ov-member-identity",
          el("span", `badge badge-${item.active ? "teal" : "amber"}`, item.active ? "Active" : "Inactive"),
          el("span", "muted mono", `Révision ${item.revision}`))),
        labeledCell("Capacités", "", memberCapabilities(item)),
        labeledCell("Action", "", action));
      body.append(tr);
    }
    table.append(body);
    const query = el("input", "ov-member-search");
    query.type = "search"; query.dataset.focusKey = "membership-local-filter"; query.maxLength = 100; query.value = this.#search;
    query.placeholder = "Filtrer cette page…";
    const matches = el("span", "ov-filter-count muted"); matches.setAttribute("role", "status");
    const rows = [...body.children] as HTMLTableRowElement[];
    const sort = pageSort(this, headers, body, rows, [0, 1]);
    const statusPills: HTMLButtonElement[] = (["all", "active", "inactive"] as const).map((mode) => {
      const label = mode === "all" ? "Tous" : mode === "active" ? "Actifs" : "Inactifs";
      const count = mode === "all" ? page.items.length : mode === "active" ? Number(activeCount) : Number(inactiveCount);
      const pill = el("button", "pill-btn", label, el("span", "pill-count", String(count)));
      pill.type = "button";
      pill.dataset.memberFilter = mode;
      pill.setAttribute("aria-pressed", String(this.#statusFilter === mode));
      pill.addEventListener("click", () => {
        this.#statusFilter = mode;
        for (const btn of statusPills) btn.setAttribute("aria-pressed", String(btn.dataset.memberFilter === mode));
        filter();
      });
      return pill;
    });
    const statusGroup = el("div", "pill-group", ...statusPills);
    statusGroup.setAttribute("role", "group");
    statusGroup.setAttribute("aria-label", "Filtrer par statut");
    const filter = () => {
      this.#search = query.value;
      const term = query.value.trim().toLocaleLowerCase("fr");
      let shown = 0;
      page.items.forEach((item, index) => {
        const id = item.principal.kind === "human_local" ? item.principal.account_id : item.principal.subject;
        const textMatch = !term || [item.display_name, id].some((text) => text.toLocaleLowerCase("fr").includes(term));
        const stateMatch = this.#statusFilter === "all" || (this.#statusFilter === "active" ? item.active : !item.active);
        const found = textMatch && stateMatch;
        rows[index]!.hidden = !found;
        if (found) shown++;
      });
      matches.textContent = term || this.#statusFilter !== "all" ? `${shown} sur ${rows.length} dans cette page` : "";
    };
    filter(); query.addEventListener("input", filter);
    const pager = el("div", "ov-toolbar");
    if (history.length) pager.append(this.#pageButton("Page précédente", "previous", { cursor: history.at(-1) ?? null, history: history.slice(0, -1) }));
    if (page.has_more && page.next_cursor) pager.append(this.#pageButton("Page suivante", "next", { cursor: page.next_cursor, history: [...history, cursor] }));
    const breakdown = page.items.length ? segmentedStrip("Appartenances de la page", [
      { key: "active", label: "Actives", count: activeCount, tone: "teal" },
      { key: "inactive", label: "Inactives", count: inactiveCount, tone: "amber" },
      ...(disabledAccountCount > 0n ? [{ key: "disabled", label: "Comptes désactivés", count: disabledAccountCount, tone: "red" as const }] : []),
    ], `${page.items.length} sur la page`) : null;
    return [
      el("h2", "ov-table-heading", title),
      ...(breakdown ? [breakdown] : []),
      ...(page.items.length > 1 || this.#search ? [el("div", "ov-toolbar", statusGroup, el("label", "field", "Filtre local", query), sort, matches)] : []),
      page.items.length ? scrollRegion(table, "Tableau des appartenances de l’organisation, défilement horizontal") : el("p", "", this.#server.applied ? searchPageEmpty(page.has_more) : "Aucune appartenance dans cette page de l’organisation."),
      pager,
      el("details", "ov-disclosure", el("summary", "", "Gestion des comptes et des droits"),
        el("p", "muted", "Les comptes, identifiants et droits réservés au contrôle sont gérés hors ligne par l’opérateur."))];
  }
  #pageButton(label: string, direction: "previous" | "next", position: PagePosition) {
    const button = el("button", "button button-quiet", label);
    button.type = "button";
    button.dataset.membershipPage = direction;
    button.setAttribute("aria-disabled", String(this.reading || this.host.budgetStopped()));
    button.addEventListener("click", () => {
      if (this.reading || this.host.budgetStopped()) return;
      this.#requestedPosition = position;
      void this.read();
    });
    return button;
  }
}

export interface UsageHost extends AdminHost {
  quota: (signal: AbortSignal) => Promise<HumanQuota>;
  usage: (cursor: string | null, signal: AbortSignal, limit: UsagePageSize) => Promise<UsagePage>;
}
type ReadPart<T> = { value: T | null; error: Error | null };
type UsagePosition = PagePosition & { limit: UsagePageSize };
type QuotaUsageRead = { quota: ReadPart<HumanQuota>; usage: ReadPart<UsagePage>; position: UsagePosition };
export class UsageView extends AdminView<QuotaUsageRead> {
  #usageHost: UsageHost; #requestedPosition: UsagePosition | null = null; #canUsage: boolean;
  #sort = "control";
  constructor(host: UsageHost) {
    super(host, "ov-usage");
    this.#usageHost = host;
    this.#canUsage = can(host.context, "usage_read");
  }
  protected async fetch(signal: AbortSignal): Promise<QuotaUsageRead> {
    const previousPosition: UsagePosition = this.value?.position ?? { cursor: null, history: [], limit: 50 };
    const position = this.#requestedPosition ?? previousPosition;
    this.#requestedPosition = null;
    const readQuota = () => this.#usageHost.quota(signal);
    const readUsage = () => this.#usageHost.usage(position.cursor, signal, position.limit);
    // Owned reads share a Store that refuses concurrent access. Keep each successful reading and its receipt.
    const quota = await this.#readPart(readQuota, this.value?.quota.value ?? null, signal);
    if (!this.#canUsage) {
      if (quota.error) throw quota.error;
      return { quota, usage: { value: null, error: null }, position: previousPosition };
    }
    const lastUsage = this.value?.usage.value ?? null;
    const usage = this.host.budgetStopped() ? { value: lastUsage, error: new Error("Lecture de l’usage suspendue par la limite de lecture du contrôle.") } :
      await this.#readPart(readUsage, lastUsage, signal);
    return { quota, usage, position: usage.error ? previousPosition : position };
  }
  async #readPart<T>(read: () => Promise<T>, previous: T | null, signal: AbortSignal): Promise<ReadPart<T>> {
    try {
      signal.throwIfAborted();
      const value = await read();
      signal.throwIfAborted();
      return { value, error: null };
    } catch (error) {
      if (signal.aborted || error instanceof HumanSuperseded ||
          (error instanceof HumanApiError && error.status === 401)) {
        this.close();
        throw error;
      }
      if (error instanceof DOMException && error.name === "AbortError") {
        this.value = null;
        throw new Error("Lecture annulée. Vous pouvez actualiser.");
      }
      if (error instanceof HumanApiError && error.status === 403) throw error;
      return { value: previous, error: error instanceof Error ? error : new Error("Lecture impossible.") };
    }
  }
  protected readStamp({ quota, usage }: QuotaUsageRead) {
    return this.#canUsage ? null : usage.value ?? quota.value;
  }
  protected partial({ quota, usage }: QuotaUsageRead) { return quota.error !== null || usage.error !== null; }
  #panel<T extends ReadStamp>(title: string, { value, error }: ReadPart<T>, extraBadge?: HTMLElement) {
    const head = extraBadge ? el("div", "ov-attention-head", el("h2", "", title), extraBadge) : el("h2", "", title);
    const panel = el("section", "panel ov-panel", head);
    if (this.#canUsage) {
      panel.dataset.state = error ? (value ? "stale" : "error") : "ready";
      if (value) panel.append(provenance(value));
      if (error) panel.append(el("p", value ? "control-warning" : "control-error",
        `${value ? "Données périmées · dernière lecture conservée." : "Lecture indisponible."} ${translateControlError(error)}`));
    }
    return panel;
  }
  protected render({ quota, usage, position }: QuotaUsageRead) {
    return [this.#renderQuota(quota), this.#renderUsage(usage, position)];
  }
  #quotaCard(title: string, held: string, maximum: string, unit: string, label: string, memory: boolean) {
    const amount = BigInt(held), limit = BigInt(maximum);
    const format = memory ? gibibytes : grouped;
    const exact = (value: string) => `${grouped(value)} ${value === "1" && unit.endsWith("s") ? unit.slice(0, -1) : unit}`;
    const shown = (value: string) => memory && BigInt(value) > 0n && format(value) === gibibytes("0") ? "< 0,1 Gio" : format(value);
    const exceeded = limit > 0n && amount > limit;
    const zeroLimit = limit <= 0n;
    const pct = !zeroLimit && !exceeded ? (amount * 100n / limit).toString() : null;
    const level: GaugeLevel = zeroLimit || exceeded ? "danger" : thresholdLevel(amount, limit);
    const exactLabel = `Réservation de ${exact(held)} sur ${exact(maximum)}`;
    const gauge = radialGauge(
      zeroLimit ? null : exceeded ? 1 : bigIntRatio(amount, limit),
      title,
      zeroLimit ? "—" : exceeded ? ">100%" : `${pct}%`,
      `${shown(held)} / ${shown(maximum)}`,
      level,
      zeroLimit ? `${exactLabel} · plafond nul` : exceeded ? `${exactLabel} · plafond dépassé` : `${exactLabel} (${pct}%)`,
    );
    const remaining = !zeroLimit && !exceeded ? (limit - amount).toString() : null;
    const available = remaining !== null ? `Reste disponible · ${memory ? shown(remaining) : exact(remaining)}` : null;
    const card = el("div", "ov-stat ov-quota-meter ov-quota-card",
      gauge,
      el("div", "ov-quota-card-meta",
        el("span", "ov-quota-head",
          el("strong", "ov-num", shown(held)),
          el("span", "ov-stat-label", `${label} ${shown(maximum)}`)),
        zeroLimit || exceeded ? el("span", "ov-quota-status", exceeded ? "Plafond dépassé" : "Plafond nul") :
          el("small", "ov-byte-count", available!),
        memory ? el("small", "ov-byte-count", exactLabel) : null));
    card.dataset.level = level;
    card.title = exactLabel;
    return card;
  }
  #renderQuota(read: ReadPart<HumanQuota>) {
    const reservations = this.#panel("Quota du tenant", read);
    const quota = read.value;
    if (!quota) return reservations;
    const timeoutGauge = radialGauge(
      null,
      "Durée max",
      `${grouped(quota.max_timeout_seconds)} s`,
      "Par tentative",
      "unknown",
      `Durée maximale d’un worker : ${grouped(quota.max_timeout_seconds)} s par tentative`,
    );
    const timeoutTile = el("div", "ov-stat ov-quota-meter ov-quota-card",
      timeoutGauge,
      el("div", "ov-quota-card-meta",
        el("span", "ov-quota-head",
          el("strong", "ov-num", `${grouped(quota.max_timeout_seconds)} s`),
          el("span", "ov-stat-label", "Durée maximale d’un worker")),
        el("small", "ov-byte-count", "Plafond par tentative · réservations durables")));
    reservations.append(el("div", "ov-quota-grid",
      this.#quotaCard("Workers", quota.quota.held_workers, quota.quota.max_active_workers, "workers", "workers réservés sur", false),
      this.#quotaCard("milliCPU", quota.quota.held_cpu_millis, quota.quota.max_cpu_millis, "milliCPU", "milliCPU réservés sur", false),
      this.#quotaCard("Mémoire", quota.quota.held_memory_bytes, quota.quota.max_memory_bytes, "octets", "mémoire réservée sur", true),
      timeoutTile));
    return reservations;
  }
  #pageSizeControl(position: UsagePosition) {
    const select = el("select", "select-input ov-config-select");
    select.id = "allocation-page-size";
    select.dataset.focusKey = select.id;
    for (const limit of USAGE_PAGE_SIZES) {
      const option = el("option", "", String(limit)); option.value = String(limit); select.append(option);
    }
    select.value = String(position.limit);
    select.disabled = this.reading || this.host.budgetStopped();
    const changeLimit = (limit: UsagePageSize, returnFocus: boolean) => {
      if (limit === position.limit || !this.value || this.reading || this.host.budgetStopped()) return;
      // The control seals cursors to their page size. Old pages and history do not describe the new selection.
      this.value = { ...this.value, position: { cursor: null, history: [], limit }, usage: { value: null, error: null } };
      void this.read();
      if (returnFocus) this.host.focusRefresh();
    };
    select.addEventListener("change", () => {
      const limit = USAGE_PAGE_SIZES.find((size) => String(size) === select.value);
      if (limit) changeLimit(limit, document.activeElement === select);
    });
    const pills = el("div", "pill-group", ...USAGE_PAGE_SIZES.map((limit) => {
      const pill = el("button", "pill-btn", String(limit));
      pill.type = "button";
      pill.disabled = select.disabled;
      pill.setAttribute("aria-pressed", String(limit === position.limit));
      pill.addEventListener("click", () => changeLimit(limit, true));
      return pill;
    }));
    pills.setAttribute("role", "group");
    pills.setAttribute("aria-label", "Allocations par page");
    const label = el("label", "", "Allocations par page"); label.htmlFor = select.id;
    return el("div", "", label, pills, select);
  }
  #renderUsage(read: ReadPart<UsagePage>, position: UsagePosition) {
    const allocations = this.#panel("Usage observé", read, el("span", "badge badge-neutral", "Hors facturation · Méthode 1"));
    const usage = read.value;
    if (!usage) {
      if (this.#canUsage) {
        allocations.append(el("div", "allocation-page-tools", this.#pageSizeControl(position)));
        if (this.reading && !read.error) {
          allocations.dataset.state = "loading";
          allocations.append(el("p", "muted", "Lecture des allocations en cours…"));
        }
      } else if (!read.error) allocations.append(el("p", "muted", accessExplanation(this.host.context, "usage_read")));
      return allocations;
    }
    const subtitle = "Allocations terminales observées · méthode 1 · billable=false";
    const table = el("table", "ov-groups ov-allocations");
    const workerHeading = th("Worker"), durationHeading = th("Durée allouée");
    table.append(el("caption", "sr-only", subtitle),
      el("thead", "", el("tr", "", workerHeading, th("Fin observée"), durationHeading, th("milliCPU·s"), th("Mémoire (Gio·s)"), th("Autorité · runtime"))));
    const body = el("tbody");
    const maxDur = usage.items.reduce((m, it) => BigInt(it.duration_ns) > m ? BigInt(it.duration_ns) : m, 0n);
    const maxCpu = usage.items.reduce((m, it) => BigInt(it.cpu_millicore_nanoseconds) > m ? BigInt(it.cpu_millicore_nanoseconds) : m, 0n);
    const maxMem = usage.items.reduce((m, it) => BigInt(it.memory_byte_nanoseconds) > m ? BigInt(it.memory_byte_nanoseconds) : m, 0n);
    const entries = usage.items.map((item) => {
      const tr = el("tr"); tr.dataset.attemptId = item.attempt_id;
      const durBig = BigInt(item.duration_ns);
      const cpuBig = BigInt(item.cpu_millicore_nanoseconds);
      const memBig = BigInt(item.memory_byte_nanoseconds);
      const seconds = perSecond(item.duration_ns);
      const durBar = maxDur > 0n ? inlineRatioBar(durBig, maxDur) : null;
      const duration = labeledCell("Durée allouée", "mono", el("span", "", `${seconds} s`), durBar);
      if (seconds === "0" && item.duration_ns !== "0") {
        const exact = `${grouped(item.duration_ns)} ns`;
        const short = el("span", "", "< 1 s");
        short.setAttribute("aria-hidden", "true");
        duration.title = exact;
        duration.replaceChildren(short, el("span", "sr-only", `Moins d’une seconde, ${exact}.`), ...(durBar ? [durBar] : []));
      }
      const cpu = perSecond(item.cpu_millicore_nanoseconds);
      const cpuAllocation = cpu === "0" && item.cpu_millicore_nanoseconds !== "0" ? "< 1" : cpu;
      const tenthsGiBSeconds = memBig * 10n / ((1n << 30n) * 1_000_000_000n);
      const memoryAllocation = tenthsGiBSeconds === 0n && item.memory_byte_nanoseconds !== "0" ? "< 0,1" :
        `${grouped((tenthsGiBSeconds / 10n).toString())},${tenthsGiBSeconds % 10n}`;
      tr.append(
        labeledCell("Worker", "mono", copyReference("worker", item.worker_id)),
        labeledCell("Fin observée", "", controlTime(item.finished_at)),
        duration,
        labeledCell("milliCPU·s", "mono", el("span", "", cpuAllocation), maxCpu > 0n ? inlineRatioBar(cpuBig, maxCpu) : null),
        labeledCell("Mémoire (Gio·s)", "mono", el("span", "", `${memoryAllocation} Gio·s`), maxMem > 0n ? inlineRatioBar(memBig, maxMem) : null),
        labeledCell("Autorité · runtime", "", el("span", "", el("span", "mono mono-wrap", item.source.authority_id), el("span", "muted", ` · ${item.source.runtime_kind}`))));
      return { item, tr };
    });
    const sort = el("select", "select-input");
    sort.id = "allocation-page-order";
    for (const [value, label] of [["control", "Ordre du contrôle"], ["short", "Durée croissante"],
      ["long", "Durée décroissante"], ["worker", "Identifiant du worker"]] as const) {
      const option = el("option", "", label); option.value = value; sort.append(option);
    }
    sort.value = this.#sort;
    const orderRows = () => {
      this.#sort = sort.value;
      const ordered = [...entries];
      if (this.#sort === "worker") ordered.sort((a, b) => a.item.worker_id.localeCompare(b.item.worker_id));
      if (this.#sort === "short" || this.#sort === "long") ordered.sort((a, b) => {
        const left = BigInt(a.item.duration_ns), right = BigInt(b.item.duration_ns);
        const comparison = left < right ? -1 : left > right ? 1 : 0;
        return this.#sort === "short" ? comparison : -comparison;
      });
      workerHeading.setAttribute("aria-sort", this.#sort === "worker" ? "ascending" : "none");
      durationHeading.setAttribute("aria-sort", this.#sort === "short" ? "ascending" : this.#sort === "long" ? "descending" : "none");
      body.replaceChildren(...ordered.map(({ tr }) => tr));
    };
    if (entries.length > 1) {
      const workerSortBtn = el("button", "th-sort-btn", "Worker");
      workerSortBtn.type = "button";
      workerSortBtn.addEventListener("click", () => {
        sort.value = this.#sort === "worker" ? "control" : "worker";
        orderRows();
      });
      workerHeading.replaceChildren(workerSortBtn);

      const durSortBtn = el("button", "th-sort-btn", "Durée allouée");
      durSortBtn.type = "button";
      durSortBtn.addEventListener("click", () => {
        sort.value = this.#sort === "short" ? "long" : this.#sort === "long" ? "control" : "short";
        orderRows();
      });
      durationHeading.replaceChildren(durSortBtn);
    }
    sort.addEventListener("change", orderRows);
    orderRows();
    const sortLabel = el("label", "", "Trier cette page"); sortLabel.htmlFor = sort.id;
    table.append(body);
    allocations.append(
      el("div", "allocation-page-tools",
        el("p", "ov-table-subtitle", `Page ${position.history.length + 1} · ${usage.items.length} allocation${usage.items.length > 1 ? "s" : ""}`),
        entries.length > 1 ? el("div", "", sortLabel, sort) : null, this.#pageSizeControl(position)),
      usage.items.length ? scrollRegion(table, "Tableau des allocations terminales observées, défilement horizontal") :
        el("p", "", "Aucune allocation terminale dans cette page. La durée reste inconnue en l’absence d’une observation terminale complète."),
      el("details", "ov-disclosure", el("summary", "", "Méthode de mesure"),
        el("p", "muted", "Méthode 1 · billable=false. Temps d’allocation CPU et mémoire relevé à la fin observée.")));
    const pageButton = (title: string, destination: PagePosition) => {
      const button = el("button", "button button-quiet", title); button.type = "button";
      button.disabled = this.reading || this.host.budgetStopped();
      button.addEventListener("click", () => {
        if (this.reading || this.host.budgetStopped()) return;
        const returnFocus = document.activeElement === button;
        this.#requestedPosition = { ...destination, limit: position.limit };
        void this.read();
        if (returnFocus) this.host.focusRefresh();
      });
      return button;
    };
    const { cursor, history } = position;
    const pagerButtons: HTMLButtonElement[] = [];
    if (history.length > 1) pagerButtons.push(pageButton("Première page", { cursor: null, history: [] }));
    if (history.length) pagerButtons.push(pageButton("Allocations précédentes", { cursor: history.at(-1) ?? null, history: history.slice(0, -1) }));
    if (usage.has_more && usage.next_cursor) pagerButtons.push(pageButton("Allocations suivantes", { cursor: usage.next_cursor, history: [...history, cursor] }));
    if (pagerButtons.length) allocations.append(el("div", "table-footer ov-usage-pager", ...pagerButtons));
    return allocations;
  }
}

export interface ConfigurationHost extends AdminHost {
  read: (signal: AbortSignal) => Promise<HumanConfiguration>;
  /** On-demand audit chain integrity verification (GET /api/v1/human/admin/integrity). Never called automatically. */
  integrity?: (signal: AbortSignal) => Promise<HumanAuditIntegrity>;
}
const axisLabel: Record<string, string> = { build: "Version", topology: "Topologie", identity: "Identité", storage: "Stockage", decision: "Décision",
  runtime: "Runtimes", egress: "Sorties réseau", providers: "Clients IA" };
const provenanceLabel = { configured: "Configuré", default: "Valeur par défaut", derived: "Établi par le contrôle", declared: "Déclaré par un broker", unknown: "Inconnu de la passerelle" } as const;
const provenanceShort: Record<ConfigurationProvenance, string> = {
  configured: "Configuré", default: "Par défaut", derived: "Contrôle", declared: "Déclaré", unknown: "Inconnu",
};
const provenanceTone: Record<ConfigurationProvenance, "teal" | "blue" | "amber" | "muted"> = {
  configured: "teal", declared: "teal", derived: "blue", default: "muted", unknown: "amber",
};
const settingLabel: Readonly<Record<string, string>> = {
  product_version: "Version du produit", source_profile: "Profil des sources", local_credentials: "Identité locale",
  oidc: "Authentification OIDC", oidc_transport: "Transport OIDC", oidc_close_debt: "Clôtures OIDC en attente",
  oidc_close_debt_count: "Nombre de clôtures en attente", oidc_close_debt_unattributed: "Clôtures sans attribution",
  oidc_close_debt_unattributed_dropped: "Clôtures sans attribution écartées",
  oidc_close_debt_oldest_age_seconds: "Ancienneté de la première clôture (s)", oidc_close_debt_last_failure: "Dernier échec de clôture",
  backend: "Moteur de stockage", tls_profile: "Profil TLS", store_format: "Format du stockage", human_rights_marker: "Marqueur des droits humains",
  engine: "Moteur de décision", selection: "Sélection du moteur", declared_runtime_kinds: "Runtimes déclarés",
  kubernetes_held_create: "Politique de création Kubernetes réservée", mode: "Mode réseau", availability: "Disponibilité des clients IA",
};
const configValueFormat: Readonly<Record<string, { label: string; tone: "teal" | "blue" | "amber" | "neutral" }>> = {
  not_applicable: { label: "Non applicable", tone: "neutral" },
  enabled: { label: "Activé", tone: "teal" },
  disabled: { label: "Désactivé", tone: "neutral" },
  configured: { label: "Configuré", tone: "teal" },
  not_configured: { label: "Non configuré", tone: "neutral" },
  available: { label: "Disponible", tone: "teal" },
  unavailable: { label: "Indisponible", tone: "amber" },
  active: { label: "Actif", tone: "teal" },
  inactive: { label: "Inactif", tone: "neutral" },
  absent: { label: "Absent", tone: "neutral" },
  present: { label: "Présent", tone: "teal" },
  none: { label: "Aucun", tone: "neutral" },
  unknown: { label: "Inconnu", tone: "amber" },
  true: { label: "Oui", tone: "teal" },
  false: { label: "Non", tone: "neutral" },
  sqlite: { label: "SQLite", tone: "neutral" },
  mysql: { label: "MySQL", tone: "neutral" },
  mysql_mtls: { label: "MySQL · mTLS", tone: "teal" },
  local: { label: "Local", tone: "neutral" },
  cloud: { label: "Cloud", tone: "blue" },
  deterministic: { label: "Déterministe", tone: "neutral" },
  docker: { label: "Docker", tone: "neutral" },
  podman: { label: "Podman", tone: "neutral" },
  kubernetes: { label: "Kubernetes", tone: "blue" },
  off: { label: "Désactivé", tone: "neutral" },
  on: { label: "Activé", tone: "teal" },
};
export class ConfigurationView extends AdminView<HumanConfiguration> {
  #configurationHost: ConfigurationHost;
  #axis = "";
  #showKeys = false;
  #integrityAbort: AbortController | null = null;
  #integrityBusy = false;
  #integrityResult: HumanAuditIntegrity | null = null;
  #integrityError = "";
  #integrityBox = el("section", "panel ov-panel ov-integrity-card");
  constructor(host: ConfigurationHost) { super(host, "ov-configuration"); this.#configurationHost = host; }
  override close() {
    this.#integrityAbort?.abort(); this.#integrityAbort = null;
    this.#integrityBusy = false; this.#integrityResult = null; this.#integrityError = "";
    this.#integrityBox.replaceChildren();
    super.close();
  }
  protected fetch(signal: AbortSignal) { return this.#configurationHost.read(signal); }
  protected readStamp(value: HumanConfiguration) { return value; }
  async #verifyIntegrity() {
    if (!this.#configurationHost.integrity || this.#integrityBusy || this.host.budgetStopped()) return;
    this.#integrityAbort?.abort();
    const controller = new AbortController();
    this.#integrityAbort = controller;
    this.#integrityBusy = true;
    this.#integrityError = "";
    this.#renderIntegrity();
    this.host.onReadStateChange();
    try {
      const report = await this.#configurationHost.integrity(controller.signal);
      if (controller.signal.aborted) return;
      this.#integrityResult = report;
      this.#integrityError = "";
    } catch (error) {
      if (controller.signal.aborted || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && error.status === 403) {
        this.#integrityResult = null;
        this.#integrityError = translateControlMessage(error.message, error.code);
        this.host.onAccessDoubt();
      } else {
        this.#integrityError = translateControlError(error);
      }
    } finally {
      if (this.#integrityAbort === controller) {
        this.#integrityAbort = null;
        this.#integrityBusy = false;
        this.#renderIntegrity();
        this.host.onReadStateChange();
      }
    }
  }
  #renderIntegrity() {
    if (!this.#configurationHost.integrity || this.host.context.mode !== "administration") return;
    const report = this.#integrityResult;
    const verify = el("button", "button button-secondary", this.#integrityBusy ? "Vérification…" : "Vérifier l’intégrité de l’audit");
    verify.type = "button";
    verify.dataset.focusKey = "ov-verify-integrity";
    verify.disabled = this.host.budgetStopped();
    verify.setAttribute("aria-disabled", String(this.#integrityBusy || verify.disabled));
    verify.addEventListener("click", () => { if (!this.#integrityBusy) void this.#verifyIntegrity(); });

    const shield = el("span", "ov-integrity-shield", icon(report ? (report.valid ? "shieldCheck" : "alert") : "shield"));
    shield.setAttribute("aria-hidden", "true");
    if (report) shield.dataset.tone = report.valid ? "teal" : "red";

    const children: (Element | null)[] = [
      el("div", "ov-integrity-head",
        el("div", "ov-integrity-title",
          shield,
          el("div", "",
            el("h2", "", "Intégrité de la chaîne d’audit"),
            el("p", "muted", "Vérification à la demande de la chaîne de hachage vivante et du registre de rétention."))),
        verify),
    ];
    if (this.#integrityError) {
      children.push(el("div", "control-error", el("p", "", this.#integrityError)));
    }
    if (report) {
      const verdict = el("div", "ov-attention-head",
        el("span", `badge badge-${report.valid ? "teal" : "red"}`,
          icon(report.valid ? "shieldCheck" : "alert"),
          report.valid ? "Chaîne valide" : "Intégrité compromise"),
        el("span", "muted mono", `Tenant ${report.tenant_id} · vérifié le `, controlTime(report.read_receipt.received_at)));
      const storedBig = BigInt(report.stored_events);
      const totalBig = BigInt(report.event_count);
      const livePct = totalBig > 0n ? `${(storedBig * 100n / totalBig).toString()}%` : "—";
      const storageGauge = radialGauge(
        bigIntRatio(storedBig, totalBig),
        "Base vivante",
        livePct,
        `${grouped(String(report.stored_events))} / ${grouped(String(report.event_count))}`,
        totalBig === 0n ? "unknown" : report.valid ? "normal" : "danger",
        `Base vivante : ${grouped(String(report.stored_events))} événements sur ${grouped(String(report.event_count))} (${livePct})`,
      );
      const storageBar = report.event_count > 0 ? segmentedBar(
        `Audit · ${report.stored_events} en base vivante · ${report.retention.reclaimed_events} archivés`,
        [
          { key: "stored", label: "Base vivante", count: storedBig, tone: report.valid ? "teal" : "red" },
          { key: "archived", label: "Archivés", count: BigInt(report.retention.reclaimed_events), tone: "blue" },
        ], 6) : null;
      const headShort = `${report.head_hash.slice(0, 12)}…${report.head_hash.slice(-8)}`;
      const headEl = el("span", "mono mono-wrap", headShort);
      headEl.title = report.head_hash;
      const facts = el("dl", "ov-integrity-dl",
        el("div", "", el("dt", "", "Événements totaux"), el("dd", "mono", grouped(String(report.event_count)))),
        el("div", "", el("dt", "", "Base vivante"), el("dd", "mono", grouped(String(report.stored_events)))),
        el("div", "", el("dt", "", "Archivés / segments"), el("dd", "mono", `${grouped(String(report.retention.reclaimed_events))} · ${report.retention.segments} segment${report.retention.segments > 1 ? "s" : ""}`)),
        el("div", "", el("dt", "", "Archivé jusqu’au n°"), el("dd", "mono", grouped(String(report.retention.archived_through_seq)))),
        el("div", "", el("dt", "", "Empreinte de tête"), el("dd", "", headEl)),
        el("div", "", el("dt", "", "Reçu durable"), el("dd", "", copyReference("reçu", report.read_receipt.audit_event_id))));
      children.push(
        verdict,
        report.error ? el("p", "control-error", report.error) : null,
        storageBar,
        el("div", "ov-integrity-hero", storageGauge, facts),
        el("details", "ov-disclosure", el("summary", "", "Portée de la vérification"),
          el("p", "muted", "Couvre la base vivante et le registre de rétention ; la vérification des archives hors ligne s’effectue côté opérateur.")));
    }
    this.#integrityBox.replaceChildren(...children.filter((n): n is Element => n !== null));
  }
  protected render(value: HumanConfiguration) {
    const title = "Réglages du contrôle";
    if (!value.entries.length) {
      const out: HTMLElement[] = [];
      if (this.#configurationHost.integrity && this.host.context.mode === "administration") {
        this.#renderIntegrity();
        out.push(this.#integrityBox);
      }
      out.push(el("p", "muted", "Aucun réglage publié dans ce contexte."));
      return out;
    }
    const axes = [...new Set(value.entries.map((entry) => entry.axis))];
    if (!axes.includes(this.#axis)) this.#axis = "";
    const filter = el("select", "ov-config-select");
    for (const axis of ["", ...axes]) {
      const option = el("option", "", axis ? axisLabel[axis] ?? axis : "Tous les domaines");
      option.value = axis; option.selected = axis === this.#axis; filter.append(option);
    }
    const axisCounts = new Map<string, number>();
    for (const entry of value.entries) axisCounts.set(entry.axis, (axisCounts.get(entry.axis) ?? 0) + 1);
    const axisPills: HTMLButtonElement[] = ["", ...axes].map((axis) => {
      const count = axis ? axisCounts.get(axis) ?? 0 : value.entries.length;
      const pill = el("button", "pill-btn", axis ? axisLabel[axis] ?? axis : "Tous", el("span", "pill-count", String(count)));
      pill.type = "button";
      pill.dataset.axis = axis;
      pill.setAttribute("aria-pressed", String(axis === this.#axis));
      pill.addEventListener("click", () => {
        this.#axis = axis;
        filter.value = axis;
        syncPills();
        renderRows();
      });
      return pill;
    });
    const syncPills = () => {
      for (const pill of axisPills) pill.setAttribute("aria-pressed", String(pill.dataset.axis === this.#axis));
    };
    const pillGroup = el("div", "pill-group", ...axisPills);
    pillGroup.setAttribute("role", "group");
    pillGroup.setAttribute("aria-label", "Filtrer par domaine");

    const provCounts: Record<ConfigurationProvenance, bigint> = { configured: 0n, default: 0n, derived: 0n, declared: 0n, unknown: 0n };
    for (const entry of value.entries) provCounts[entry.provenance]++;
    const provStrip = segmentedStrip("Provenance des réglages", (["configured", "derived", "declared", "default", "unknown"] as const).map((key): SegmentItem => ({
      key, label: provenanceShort[key], count: provCounts[key], tone: provenanceTone[key],
    })), `${value.entries.length} réglages`);

    const keys = el("input");
    keys.type = "checkbox"; keys.checked = this.#showKeys;
    const table = el("table", "ov-groups ov-config-table");
    table.append(el("caption", "sr-only", title), el("thead", "", el("tr", "", th("Réglage"), th("Valeur"), th("Provenance"))));
    const body = el("tbody");
    const renderRows = () => {
      body.replaceChildren(...value.entries.filter((entry) => !this.#axis || entry.axis === this.#axis).map((entry) => {
        const name = el("strong", "", settingLabel[entry.key] ?? entry.key);
        const key = el("code", "mono-wrap muted", entry.key); key.hidden = !this.#showKeys;
        const provBadge = entry.provenance === "unknown"
          ? (() => {
            const b = el("span", "badge badge-amber", "Inconnu", el("span", "sr-only", " de la passerelle"));
            b.title = provenanceLabel.unknown;
            return b;
          })()
          : el("span", entry.provenance === "configured" ? "badge badge-teal" : entry.provenance === "derived" ? "badge badge-blue" : "badge",
            provenanceLabel[entry.provenance]);
        const formatted = configValueFormat[entry.value];
        const valueNode = formatted
          ? (() => {
            const valBadge = el("span", `badge badge-${formatted.tone}`, formatted.label);
            valBadge.title = entry.value;
            const raw = el("span", "mono muted ov-raw-value", entry.value);
            raw.hidden = !this.#showKeys;
            return el("div", "ov-config-val", valBadge, raw);
          })()
          : el("span", "mono-wrap", entry.value);
        const row = el("tr", "",
          labeledCell("Réglage", "", el("div", "ov-setting", name, !this.#axis ? el("small", "muted", axisLabel[entry.axis] ?? entry.axis) : null, key)),
          labeledCell("Valeur", formatted ? "" : "mono", valueNode),
          labeledCell("Provenance", "", provBadge));
        row.dataset.configurationKey = `${entry.axis}/${entry.key}`;
        return row;
      }));
    };
    renderRows(); table.append(body);
    filter.addEventListener("change", () => { this.#axis = filter.value; syncPills(); renderRows(); });
    keys.addEventListener("change", () => { this.#showKeys = keys.checked; renderRows(); });

    const out: HTMLElement[] = [];
    if (this.#configurationHost.integrity && this.host.context.mode === "administration") {
      this.#renderIntegrity();
      out.push(this.#integrityBox);
    }
    out.push(
      el("div", "ov-config-head", icon("config"), el("h2", "ov-table-heading", title)),
      provStrip,
      el("div", "ov-toolbar ov-config-toolbar",
        pillGroup,
        el("label", "field ov-config-select", "Filtrer par domaine", filter),
        el("label", "dg-check", keys, "Afficher les clés techniques")),
      scrollRegion(table, "Réglages du contrôle"),
    );
    return out;
  }
}
