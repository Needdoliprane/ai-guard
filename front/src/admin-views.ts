// Administration views of the 360° dashboard: memberships, quota and usage, configuration.
// Each view reads the offered Rust routes with the selected context, shows their provenance and read time, keeps the last
// successful page dated and marked stale after a failure, and withdraws everything on a refusal or on close.
import { bdi, el, type Child } from "./dom.ts";
import { formatDate } from "./format.ts";
import { HumanApiError, HumanSuperseded } from "./human-api.ts";
import { translateControlMessage } from "./human-messages.ts";
import { accessExplanation, can } from "./access-model.ts";
import type { HumanContext, Principal, ReadReceipt } from "./human-model.ts";
import type { HumanConfiguration, HumanQuota, Membership, MembershipPage, UsagePage } from "./admin-model.ts";
import { gibibytes, grouped, perSecond } from "./summary-model.ts";

export interface AdminHost {
  context: HumanContext;
  budgetStopped: () => boolean;
  onAccessDoubt: () => void;
  onReadStateChange: () => void;
}
type Phase = "loading" | "ready" | "partial" | "error" | "refused";
type ReadStamp = { evaluated_at: string; read_receipt: ReadReceipt };
function provenance(value: ReadStamp) {
  return el("p", "ov-provenance", el("span", "", "Lecture du contrôle · évaluée le "), el("time", "mono", formatDate(value.evaluated_at, true)),
    el("span", "", " · reçu de lecture "), el("span", "mono", value.read_receipt.request_id.slice(0, 8)));
}

/** Shared read lifecycle of one administration view: one read in flight, dated result, stale after failure. */
abstract class AdminView<T> {
  readonly element: HTMLElement;
  protected host: AdminHost;
  protected value: T | null = null;
  #phase: Phase = "loading"; #error = ""; #controller: AbortController | null = null; #closed = false;
  #status = el("div", "ov-status"); #body = el("div", "ov-body"); #announce = el("p", "sr-only");
  #refresh = el("button", "button button-secondary", "Actualiser");
  constructor(host: AdminHost, className: string) {
    this.host = host; this.element = el("div", `ov ${className}`);
    this.#announce.setAttribute("role", "status"); this.#announce.setAttribute("aria-live", "polite");
    this.#refresh.type = "button"; this.#refresh.dataset.focusKey = `${className}-refresh`;
    this.#refresh.addEventListener("click", () => { if (!this.reading) void this.read(); });
    this.element.append(el("div", "ov-toolbar", this.#refresh), this.#announce, this.#status, this.#body);
  }
  get reading() { return this.#controller !== null; }
  start() { void this.read(); }
  /** For the host, on an explicit action of the person; a read in flight answers instead. */
  refresh() { return this.read(); }
  protected focusRefresh(scroll?: ScrollIntoViewOptions) {
    this.#refresh.focus({ preventScroll: true });
    if (scroll) this.#refresh.scrollIntoView(scroll);
  }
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
        this.#error = error instanceof HumanApiError ? translateControlMessage(error.message, error.code) :
          error instanceof Error ? translateControlMessage(error.message) : "Lecture impossible.";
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
    this.#refresh.setAttribute("aria-disabled", String(this.reading));
    const value = this.value; const stale = this.#phase === "error" && value !== null;
    const stamp = value ? this.readStamp(value) : null;
    this.element.dataset.state = stale ? "stale" : this.#phase;
    this.#status.replaceChildren(
      this.#phase === "loading" && !value ? el("p", "muted", "Lecture en cours…") : "",
      stamp ? provenance(stamp) : "",
      stale ? el("div", "control-warning", el("p", "", "Données périmées · dernière lecture conservée. "), el("p", "", this.#error)) : "",
      this.#phase === "error" && !value ? el("div", "control-error", el("p", "", `Lecture indisponible. ${this.#error}`)) : "",
      this.#phase === "refused" ? el("div", "control-error", el("p", "", "Lecture refusée pour ce contexte. Vos accès sont relus ; aucune donnée antérieure n’est conservée.")) : "",
      this.host.budgetStopped() ? el("p", "muted", "Lecture suspendue : budget durable de lecture atteint.") : "");
    this.#body.replaceChildren(...(value ? this.render(value) : []));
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
const capabilityLabel: Record<string, string> = {
  read_metadata: "Métadonnées", read_content: "Contenus", export: "Export", read_tenant_metadata: "Métadonnées de l’organisation",
  manage_memberships: "Gestion des appartenances", manage_grants: "Gestion des partages", read_broker_registry: "Registre des brokers",
  read_worker_registry: "Registre des workers", approve_launch: "Approbation de lancement", read_memberships: "Lecture des appartenances",
  read_configuration: "Configuration", launch_session: "Lancement de session", send_session_message: "Consigne à une session",
  approve_egress: "Approbation des sorties réseau", stop_session: "Arrêt de session", settle_execution: "Règlement d’exécution",
};

export interface MembershipsHost extends AdminHost {
  read: (cursor: string | null, signal: AbortSignal) => Promise<MembershipPage>;
  /** A delegated change is offered only when the context's catalogue grants and serves it. */
  change: ((membership: Membership) => void) | null;
}
type MembershipPosition = { cursor: string | null; history: readonly (string | null)[] };
type MembershipRead = { page: MembershipPage; position: MembershipPosition };
export class MembershipsView extends AdminView<MembershipRead> {
  #requestedPosition: MembershipPosition | null = null;
  #membershipHost: MembershipsHost;
  constructor(host: MembershipsHost) { super(host, "ov-memberships"); this.#membershipHost = host; }
  protected async fetch(signal: AbortSignal) {
    const position = this.#requestedPosition ?? this.value?.position ?? { cursor: null, history: [] };
    this.#requestedPosition = null;
    // AdminView publishes the page and its position only after a successful, current read.
    return { page: await this.#membershipHost.read(position.cursor, signal), position };
  }
  protected readStamp({ page }: MembershipRead) { return page; }
  protected paint() {
    const active = document.activeElement;
    const direction = active instanceof HTMLElement && this.element.contains(active) ? active.dataset.membershipPage : undefined;
    super.paint();
    if (direction !== "previous" && direction !== "next") return;
    const replacement = this.element.querySelector<HTMLElement>(`[data-membership-page="${direction}"]`) ??
      this.element.querySelector<HTMLElement>("[data-membership-page]");
    if (replacement) replacement.focus({ preventScroll: this.reading });
    else this.focusRefresh({ block: "center", inline: "nearest", behavior: "instant" });
  }
  protected render({ page, position: { cursor, history } }: MembershipRead) {
    const title = "Appartenances de l’organisation";
    const table = el("table", "ov-groups ov-groups-memberships");
    table.append(el("caption", "sr-only", title),
      el("thead", "", el("tr", "", th("Compte"), th("Principal"), th("Capacités"), th("État"), th("Révision"), th("Action"))));
    const body = el("tbody");
    for (const item of page.items) {
      const tr = el("tr"); tr.dataset.membershipId = item.membership_id;
      const action = item.own ? el("span", "muted", "Votre appartenance\u00a0: changement réservé au contrôle") :
        this.#membershipHost.change ? (() => {
          const button = el("button", "button button-quiet", "Modifier"); button.type = "button";
          button.dataset.focusKey = `ov-member-${item.membership_id}`;
          button.addEventListener("click", () => this.#membershipHost.change?.(item)); return button;
        })() : el("span", "muted", "Lecture seule");
      tr.append(
        labeledCell("Compte", "", el("div", "", el("strong", "", bdi(item.display_name)), item.account_active ? "" : el("span", "badge badge-amber", "Compte inactif"))),
        labeledCell("Principal", "mono", el("span", "mono-wrap", principalLabel(item.principal))),
        labeledCell("Capacités", "", el("div", "ov-caps", ...(item.capabilities.length ? item.capabilities.map((capability) => el("span", "ov-inline", capabilityLabel[capability] ?? capability)) : [el("span", "muted", "Aucune")]))),
        labeledCell("État", "", item.active ? el("span", "badge badge-teal", "Active") : el("span", "badge badge-amber", "Inactive")),
        labeledCell("Révision", "mono", el("span", "", item.revision)),
        labeledCell("Action", "", action));
      body.append(tr);
    }
    table.append(body);
    const pager = el("div", "ov-toolbar");
    if (history.length) pager.append(this.#pageButton("Page précédente", "previous", { cursor: history.at(-1) ?? null, history: history.slice(0, -1) }));
    if (page.has_more && page.next_cursor) pager.append(this.#pageButton("Page suivante", "next", { cursor: page.next_cursor, history: [...history, cursor] }));
    return [
      el("h2", "ov-table-heading", title),
      page.items.length ? scrollRegion(table, "Tableau des appartenances de l’organisation, défilement horizontal") : el("p", "", "Aucune appartenance dans cette page de l’organisation."),
      el("p", "muted", "Création de compte et d’identifiant\u00a0: opérateur hors ligne. Les droits réservés au contrôle ne sont jamais accordés depuis cette vue."), pager];
  }
  #pageButton(label: string, direction: "previous" | "next", position: MembershipPosition) {
    const button = el("button", "button button-quiet", label);
    button.type = "button";
    button.dataset.membershipPage = direction;
    button.setAttribute("aria-disabled", String(this.reading));
    button.addEventListener("click", () => {
      if (this.reading) return;
      this.#requestedPosition = position;
      void this.read();
    });
    return button;
  }
}

export interface UsageHost extends AdminHost {
  quota: (signal: AbortSignal) => Promise<HumanQuota>;
  usage: (cursor: string | null, signal: AbortSignal) => Promise<UsagePage>;
}
type ReadPart<T> = { value: T | null; error: Error | null };
type QuotaUsageRead = { quota: ReadPart<HumanQuota>; usage: ReadPart<UsagePage> };
export class UsageView extends AdminView<QuotaUsageRead> {
  #usageHost: UsageHost; #cursor: string | null = null; #canUsage: boolean;
  constructor(host: UsageHost) {
    super(host, "ov-usage");
    this.#usageHost = host;
    this.#canUsage = can(host.context, "usage_read");
  }
  protected async fetch(signal: AbortSignal): Promise<QuotaUsageRead> {
    const cursor = this.#cursor;
    const readQuota = () => this.#usageHost.quota(signal);
    const readUsage = () => this.#usageHost.usage(cursor, signal);
    // Owned reads share a Store that refuses concurrent access. Keep each successful reading and its receipt.
    const quota = await this.#readPart(readQuota, this.value?.quota.value ?? null, signal);
    if (!this.#canUsage) {
      if (quota.error) throw quota.error;
      return { quota, usage: { value: null, error: null } };
    }
    const lastUsage = this.value?.usage.value ?? null;
    const usage = this.host.budgetStopped() ? { value: lastUsage, error: new Error("Lecture de l’usage suspendue par la limite de lecture du contrôle.") } :
      await this.#readPart(readUsage, lastUsage, signal);
    return { quota, usage };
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
  #panel<T extends ReadStamp>(title: string, { value, error }: ReadPart<T>) {
    const panel = el("section", "panel ov-panel", el("h2", "", title));
    if (this.#canUsage) {
      panel.dataset.state = error ? (value ? "stale" : "error") : "ready";
      if (value) panel.append(provenance(value));
      if (error) panel.append(el("p", value ? "control-warning" : "control-error",
        `${value ? "Données périmées · dernière lecture conservée." : "Lecture indisponible."} ${error.message}`));
    }
    return panel;
  }
  protected render({ quota, usage }: QuotaUsageRead) {
    return [this.#renderQuota(quota), this.#renderUsage(usage)];
  }
  #renderQuota(read: ReadPart<HumanQuota>) {
    const reservations = this.#panel("Quota du tenant", read);
    const quota = read.value;
    if (!quota) return reservations;
    const q = quota.quota;
    reservations.append(el("div", "ov-stats",
      el("span", "ov-stat", el("strong", "ov-num", grouped(q.held_workers)), el("span", "ov-stat-label", `workers réservés sur ${grouped(q.max_active_workers)}`)),
      el("span", "ov-stat", el("strong", "ov-num", grouped(q.held_cpu_millis)), el("span", "ov-stat-label", `milliCPU réservés sur ${grouped(q.max_cpu_millis)}`)),
      el("span", "ov-stat", el("strong", "ov-num", gibibytes(q.held_memory_bytes)), el("span", "ov-stat-label", `mémoire réservée sur ${gibibytes(q.max_memory_bytes)}`))),
      el("p", "muted", `Réservations durables, pas une consommation mesurée. Durée maximale d’un worker : ${grouped(quota.max_timeout_seconds)} s.`));
    return reservations;
  }
  #renderUsage(read: ReadPart<UsagePage>) {
    const allocations = this.#panel("Usage observé", read);
    const usage = read.value;
    if (!usage) {
      if (!read.error) allocations.append(el("p", "muted", accessExplanation(this.host.context, "usage_read")));
      return allocations;
    }
    const subtitle = "Allocations terminales observées · méthode 1 · billable=false";
    const table = el("table", "ov-groups");
    table.append(el("caption", "sr-only", subtitle),
      el("thead", "", el("tr", "", th("Worker"), th("Fin observée"), th("Durée allouée"), th("milliCPU·s"), th("Mémoire (Gio·s)"), th("Autorité · runtime"))));
    const body = el("tbody");
    const zeroMemory = gibibytes("0");
    for (const item of usage.items) {
      const tr = el("tr"); tr.dataset.attemptId = item.attempt_id;
      const seconds = perSecond(item.duration_ns);
      const duration = labeledCell("Durée allouée", "mono", el("span", "", `${seconds} s`));
      if (seconds === "0" && item.duration_ns !== "0") {
        const exact = `${grouped(item.duration_ns)} ns`;
        const short = el("span", "", "< 1 s");
        short.setAttribute("aria-hidden", "true");
        duration.title = exact;
        duration.replaceChildren(short, el("span", "sr-only", `Moins d’une seconde, ${exact}.`));
      }
      const cpu = perSecond(item.cpu_millicore_nanoseconds);
      const memory = gibibytes(perSecond(item.memory_byte_nanoseconds).replace(/\D/g, "") || "0");
      const cpuAllocation = cpu === "0" && item.cpu_millicore_nanoseconds !== "0" ? "< 1" : cpu;
      const memoryAllocation = memory === zeroMemory && item.memory_byte_nanoseconds !== "0" ? "< 0,1 Gio" : memory;
      tr.append(
        labeledCell("Worker", "mono", el("span", "mono-wrap", item.worker_id)),
        labeledCell("Fin observée", "", el("time", "mono", formatDate(item.finished_at, true))),
        duration,
        labeledCell("milliCPU·s", "mono", el("span", "", cpuAllocation)),
        labeledCell("Mémoire (Gio·s)", "mono", el("span", "", memoryAllocation)),
        labeledCell("Autorité · runtime", "", el("span", "", el("span", "mono mono-wrap", item.source.authority_id), el("span", "muted", ` · ${item.source.runtime_kind}`))));
      body.append(tr);
    }
    table.append(body);
    allocations.append(
      el("p", "ov-table-subtitle", subtitle),
      usage.items.length ? scrollRegion(table, "Tableau des allocations terminales observées, défilement horizontal") :
        el("p", "", "Aucune allocation terminale dans cette page. La durée reste inconnue en l’absence d’une observation terminale complète."),
      el("p", "muted", "Ni prix, ni facture\u00a0: temps d’allocation CPU/mémoire relevé à la fin observée."));
    if (usage.has_more && usage.next_cursor) {
      const button = el("button", "button button-quiet", "Allocations suivantes"); button.type = "button";
      button.disabled = this.reading;
      button.addEventListener("click", () => {
        if (this.reading) return;
        const returnFocus = document.activeElement === button;
        this.#cursor = usage.next_cursor;
        void this.read();
        if (returnFocus) this.focusRefresh();
      });
      allocations.append(button);
    }
    return allocations;
  }
}

export interface ConfigurationHost extends AdminHost { read: (signal: AbortSignal) => Promise<HumanConfiguration> }
const axisLabel: Record<string, string> = { build: "Version", topology: "Topologie", identity: "Identité", storage: "Stockage", decision: "Décision",
  runtime: "Runtimes", egress: "Sorties réseau", providers: "Clients IA" };
const provenanceLabel = { configured: "Configuré", default: "Valeur par défaut", derived: "Établi par le contrôle", declared: "Déclaré par un broker", unknown: "Inconnu au gateway" } as const;
export class ConfigurationView extends AdminView<HumanConfiguration> {
  #configurationHost: ConfigurationHost;
  constructor(host: ConfigurationHost) { super(host, "ov-configuration"); this.#configurationHost = host; }
  protected fetch(signal: AbortSignal) { return this.#configurationHost.read(signal); }
  protected readStamp(value: HumanConfiguration) { return value; }
  protected render(value: HumanConfiguration) {
    const title = "Configuration effective";
    const table = el("table", "ov-ledger");
    table.append(el("caption", "sr-only", title), el("thead", "", el("tr", "", th("Axe"), th("Réglage"), th("Provenance"))));
    const body = el("tbody");
    for (const entry of value.entries) {
      const head = el("th", "", axisLabel[entry.axis] ?? entry.axis); head.scope = "row";
      const tr = el("tr", "", head, el("td", "", el("span", "muted", `${entry.key} · `), el("strong", "mono mono-wrap", entry.value)),
        el("td", entry.provenance === "unknown" ? "muted" : "", provenanceLabel[entry.provenance]));
      tr.dataset.configurationKey = `${entry.axis}/${entry.key}`; body.append(tr);
    }
    table.append(body);
    return [
      el("h2", "ov-table-heading", title),
      scrollRegion(table, "Tableau de la configuration effective, défilement horizontal"),
      el("p", "muted", "Types et modes seulement\u00a0: aucune adresse, aucun chemin, aucun identifiant secret ni contenu de fichier n’est publié.")];
  }
}
