// Vue 360° / Mon espace: one summary of the selected context, read from the Rust control.
// Every value comes from one transaction of the control; the view adds no count, never shows an unread or
// refused section as zero, and keeps the last summary dated and marked stale when a later read fails.
import { el, icon, type Child } from "./dom.ts";
import "./overview.css";
import { bigIntRatio, fractionBar, quotaMeters, radialDonut, radialGauge, segmentedBar, skeletonBlock, thresholdLevel, type GaugeLevel, type SegmentItem } from "./overview-chart.ts";
import { formatDate } from "./format.ts";
import type { HumanContext } from "./human-model.ts";
import { HumanApiError, HumanSuperseded } from "./human-api.ts";
import { translateControlError, translateControlMessage } from "./human-messages.ts";
import {
  BROKER_STATES, DECISION_OUTCOMES, MEMBERSHIP_STATES, RESOURCE_KINDS, SUMMARY_WINDOWS, WORKER_STATES, countOf, gibibytes, grouped, perSecond,
  type AttentionKind, type Counts, type HumanSummary, type LedgerRow, type SummaryQuota, type SummarySection, type SummaryWindow, type SummaryUnavailable,
} from "./summary-model.ts";

export const OVERVIEW_CADENCES = [120000, 30000, 0] as const;
export type { LedgerRow };
const ledgerAction: Record<LedgerRow, string> = { memberships: "Ouvrir les utilisateurs", workers: "Ouvrir la flotte", brokers: "Ouvrir les brokers",
  resources: "Ouvrir les ressources", decisions: "Ouvrir le journal", quota: "Ouvrir quotas et usage", usage: "Ouvrir quotas et usage" };
export interface OverviewPreferences { window: SummaryWindow; cadence: number }
export const defaultOverviewPreferences = (): OverviewPreferences => ({ window: "24h", cadence: OVERVIEW_CADENCES[0] });

export interface OverviewHost {
  context: HumanContext;
  preferences: OverviewPreferences;
  read: (window: SummaryWindow, signal: AbortSignal) => Promise<HumanSummary>;
  /** Cumulative read budget stop: no automatic read, only an explicit retry after the operator acted. */
  budgetStopped: () => boolean;
  /** A refusal of this read: the host reads the identity again and withdraws what became forbidden. */
  onAccessDoubt: () => void;
  onReadStateChange: () => void;
  /** Opens the exact view of a subject when this context offers it; null when it does not. */
  openSubject: ((subject: { kind: "worker" | "broker"; id: string }) => void) | null;
  /** Integration hook: whether this context offers a view for this kind of subject. Absent: every kind opens. */
  canOpenSubject?: (kind: "worker" | "broker") => boolean;
  /** Opens the exact view behind a ledger row. Offered only when the catalogue serves that view to this context;
   *  the view reads again with its own authorization, so a link never carries a value or a right. */
  openLedger?: (row: LedgerRow, period?: HumanSummary["period"] | null) => void;
  canOpenLedger?: (row: LedgerRow) => boolean;
  /** Opens the Sessions destination when this context grants and serves launch or conversation. */
  openSessions?: (() => void) | null;
  /** When hosted inside HumanDashboard, the shell toolbar already provides #human-refresh. */
  hideRefresh?: boolean;
  focusRefresh?: () => void;
}

type Phase = "loading" | "ready" | "error" | "refused";
const windowLabel: Record<SummaryWindow, string> = { "24h": "24 heures", "7d": "7 jours", "30d": "30 jours", all: "Tout l’historique" };
const windowShort: Record<SummaryWindow, string> = { "24h": "24h", "7d": "7j", "30d": "30j", all: "Tout" };
const cadenceLabel = (cadence: number) => cadence === 0 ? "Manuelle" : cadence === 30000 ? "Toutes les 30 s" : "Toutes les 2 min";
const workerStateLabel: Record<typeof WORKER_STATES[number], string> = { reserved: "Réservés", preparing: "Préparation", created: "Créés",
  start_issued: "Démarrage émis", running: "En cours selon le contrôle", stopping: "Arrêt en cours", terminal: "Terminés", in_doubt: "Incertains", cancelled: "Annulés" };
const brokerStateLabel: Record<typeof BROKER_STATES[number], string> = { unseen: "Heartbeat non reçu", current: "Bail courant", stale: "Bail périmé",
  expired: "Autorisation expirée", revoked: "Autorisation révoquée", clock_uncertain: "Horloge incertaine" };
const resourceLabel: Record<typeof RESOURCE_KINDS[number], string> = { session: "Sessions", agent: "Agents", sandbox: "Sandboxes", project: "Projets" };
const decisionLabel: Record<typeof DECISION_OUTCOMES[number], string> = { allow: "Autorisées", review: "À revoir", deny: "Refusées" };
const membershipLabel: Record<typeof MEMBERSHIP_STATES[number], string> = { active: "appartenances actives", inactive: "appartenances retirées" };
const attentionLabel: Record<AttentionKind, string> = {
  worker_in_doubt: "Worker à l’issue incertaine", worker_allocation_inconsistent: "Allocation incohérente", worker_oom_killed: "Worker arrêté pour mémoire",
  broker_heartbeat_unseen: "Broker sans heartbeat reçu", broker_lease_stale: "Bail de broker périmé", broker_grant_expired: "Autorisation de broker expirée",
  broker_revoked: "Broker révoqué", broker_clock_uncertain: "Horloge de broker incertaine",
};
const unavailableText: Record<SummaryUnavailable, string> = {
  profile_unavailable: "Indisponible pour le profil de sources adopté : rien n’est lu ni déduit.",
  capacity_exceeded: "Indisponible : le registre dépasse le budget de lecture de cette synthèse. Ouvrez la vue exacte.",
};
const coverageText = { complete_registry: "Registre complet du contrôle", authorized_selection: "Sélection autorisée de ce contexte",
  verified_journal: "Journal d’audit vérifié" } as const;

function badge(label: string, tone = "neutral") { return el("span", `badge badge-${tone}`, label); }
function scrollRegion(table: HTMLElement, ariaLabel: string) {
  const region = el("div", "ov-scroll", table);
  region.tabIndex = 0;
  region.setAttribute("role", "region");
  region.setAttribute("aria-label", ariaLabel);
  return region;
}
function labeledCell(label: string, className: string, ...children: Child[]) {
  const cell = el("td", className, ...children);
  cell.dataset.label = label;
  return cell;
}
function statText(shown: string, label: string, title?: string) {
  const node = el("span", "ov-stat", el("strong", "ov-num", shown), el("span", "ov-stat-label", label));
  if (title) node.title = title;
  return node;
}
function stat(value: string, label: string) { return statText(grouped(value), label); }

function sumKnown(counts: Counts, keys: readonly string[]): bigint {
  return keys.reduce((total, key) => {
    const raw = countOf(counts, key);
    return raw !== null ? total + BigInt(raw) : total;
  }, 0n);
}

function workerSegments(byState: Counts): SegmentItem[] {
  const running = sumKnown(byState, ["running"]);
  const open = sumKnown(byState, ["reserved", "preparing", "created", "start_issued", "stopping"]);
  const uncertain = sumKnown(byState, ["in_doubt"]);
  const ended = sumKnown(byState, ["terminal", "cancelled"]);
  return [
    { key: "running", label: "En cours", count: running, tone: "teal" },
    { key: "open", label: "Actifs", count: open, tone: "blue" },
    { key: "uncertain", label: "Incertains", count: uncertain, tone: "amber" },
    { key: "ended", label: "Terminés", count: ended, tone: "muted" },
  ];
}

function quotaPeak(quota: SummaryQuota): { label: string; held: bigint; max: bigint; pct: bigint | null; exceeded: boolean; zeroLimit: boolean } {
  const dims: { label: string; held: bigint; max: bigint }[] = [
    { label: "Workers", held: BigInt(quota.held_workers), max: BigInt(quota.max_active_workers) },
    { label: "CPU", held: BigInt(quota.held_cpu_millis), max: BigInt(quota.max_cpu_millis) },
    { label: "Mémoire", held: BigInt(quota.held_memory_bytes), max: BigInt(quota.max_memory_bytes) },
  ];
  const exceeded = dims.find((d) => d.held > d.max);
  if (exceeded) return { ...exceeded, pct: null, exceeded: true, zeroLimit: exceeded.max === 0n };
  const active = dims.filter((d) => d.max > 0n);
  if (!active.length) return { ...dims[0]!, pct: null, exceeded: false, zeroLimit: true };
  let best = active[0]!;
  for (const dim of active.slice(1)) {
    if (dim.held * best.max > best.held * dim.max) best = dim;
  }
  return { ...best, pct: best.held * 100n / best.max, exceeded: false, zeroLimit: false };
}

export class OverviewView {
  readonly element = el("div", "ov");
  #host: OverviewHost;
  #phase: Phase = "loading"; #summary: HumanSummary | null = null; #loadedAt: number | null = null; #error = "";
  #controller: AbortController | null = null; #timer: ReturnType<typeof setTimeout> | undefined; #closed = false;
  #announce = el("p", "sr-only"); #said = "";
  #toolbar = el("div", "ov-toolbar"); #status = el("div", "ov-status"); #body = el("div", "ov-body");
  #refresh = el("button", "button button-quiet ov-refresh-btn", icon("refresh"), "Actualiser la synthèse");
  #periodSelect: HTMLSelectElement | null = null;
  #periodPills: HTMLButtonElement[] = [];

  constructor(host: OverviewHost) {
    this.#host = host;
    this.#announce.setAttribute("role", "status"); this.#announce.setAttribute("aria-live", "polite");
    this.#refresh.type = "button"; this.#refresh.dataset.focusKey = "ov-refresh";
    this.#refresh.hidden = Boolean(host.hideRefresh);
    this.#refresh.addEventListener("click", () => { if (!this.reading) void this.#read(true); });
    this.#buildToolbar();
    this.element.append(this.#toolbar, this.#announce, this.#status, this.#body);
    this.#render();
  }
  get reading() { return this.#controller !== null; }
  start() {
    document.addEventListener("visibilitychange", this.#visibility);
    void this.#read(false);
  }
  refresh() { return this.reading ? Promise.resolve() : this.#read(true); }
  /** Withdraws every value and stops reads; the host calls it when the context changes or ends. */
  close() {
    this.#closed = true; this.#controller?.abort(); this.#controller = null; clearTimeout(this.#timer);
    document.removeEventListener("visibilitychange", this.#visibility);
    this.#summary = null; this.element.replaceChildren();
  }
  #visibility = () => {
    if (this.#closed) return;
    if (document.visibilityState !== "visible") { clearTimeout(this.#timer); this.#controller?.abort(); return; }
    if (this.#host.preferences.cadence > 0 || this.#phase === "loading") this.#schedule(true);
  };
  #schedule(now = false) {
    clearTimeout(this.#timer);
    const cadence = this.#host.preferences.cadence;
    if (this.#closed || this.#phase === "refused" || this.#host.budgetStopped() || document.visibilityState !== "visible") return;
    if (now) { void this.#read(false); return; }
    if (cadence > 0) this.#timer = setTimeout(() => void this.#read(false), cadence);
  }
  #selectWindow(next: SummaryWindow) {
    this.#host.preferences.window = next;
    if (this.#periodSelect) this.#periodSelect.value = next;
    this.#syncPeriodPills();
    // Supersede any in-flight read and immediately withdraw the previous
    // period's receipt so a stale receipt is never shown as ready.
    this.#controller?.abort();
    this.#controller = null;
    this.#summary = null;
    this.#phase = "loading";
    this.#error = "";
    void this.#read(true);
  }
  #syncPeriodPills() {
    const current = this.#host.preferences.window;
    for (const pill of this.#periodPills) {
      pill.setAttribute("aria-pressed", String(pill.dataset.window === current));
    }
  }
  async #read(asked: boolean) {
    if (this.#closed || this.#controller || (!asked && this.#host.budgetStopped())) return;
    const requestedWindow = this.#host.preferences.window;
    const controller = new AbortController(); this.#controller = controller;
    if (!this.#summary) this.#phase = "loading";
    this.#render(); this.#host.onReadStateChange();
    try {
      const summary = await this.#host.read(requestedWindow, controller.signal);
      if (
        this.#closed ||
        controller.signal.aborted ||
        this.#controller !== controller ||
        this.#host.preferences.window !== requestedWindow
      ) return;
      if (summary.period.window !== requestedWindow) {
        // Never leave the view stuck in loading after a mismatched period response.
        this.#summary = null;
        this.#phase = "error";
        this.#error = `Réponse de synthèse incohérente : période ${windowLabel[summary.period.window]} reçue pour ${windowLabel[requestedWindow]}.`;
        this.#say("Synthèse incohérente pour la période demandée : relisez.");
        return;
      }
      this.#summary = summary; this.#loadedAt = Date.now(); this.#phase = "ready"; this.#error = "";
      this.#say(asked ? `Synthèse relue à ${formatDate(summary.evaluated_at, true)}.` : this.#said ? null : "Synthèse chargée.");
    } catch (error) {
      if (this.#closed || controller.signal.aborted || this.#controller !== controller || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && error.status === 403) {
        // A refused read withdraws what this view showed before the identity is read again.
        this.#summary = null; this.#phase = "refused"; this.#error = translateControlMessage(error.message, error.code);
        this.#say("Synthèse refusée par le contrôle : vos accès sont relus.");
        this.#host.onAccessDoubt();
      } else {
        this.#phase = "error";
        this.#error = translateControlError(error);
        this.#say(this.#summary ? "Nouvelle lecture en échec : la dernière synthèse reste affichée, périmée." : "Synthèse indisponible.");
      }
    } finally {
      if (this.#controller === controller) {
        this.#controller = null;
        if (!this.#closed) { this.#render(); this.#host.onReadStateChange(); this.#schedule(); }
      }
    }
  }
  #say(sentence: string | null) {
    if (!sentence) return;
    // A sentence identical to the current one is said again by clearing then rewriting the region.
    if (sentence === this.#said) { this.#announce.textContent = ""; setTimeout(() => { this.#announce.textContent = sentence; }, 100); }
    else this.#announce.textContent = sentence;
    this.#said = sentence;
  }
  #buildToolbar() {
    const period = el("select", "", ...SUMMARY_WINDOWS.map((window) => {
      const option = el("option", "", windowLabel[window]); option.value = window; option.selected = window === this.#host.preferences.window; return option;
    }));
    period.id = "ov-window"; period.dataset.focusKey = "ov-window";
    period.addEventListener("change", () => this.#selectWindow(period.value as SummaryWindow));
    this.#periodSelect = period;

    this.#periodPills = SUMMARY_WINDOWS.map((window) => {
      const pill = el("button", "pill-btn", windowShort[window]);
      pill.type = "button";
      pill.dataset.window = window;
      pill.dataset.focusKey = `ov-window-${window}`;
      pill.setAttribute("aria-label", `Période ${windowLabel[window]}`);
      pill.setAttribute("aria-pressed", String(window === this.#host.preferences.window));
      pill.addEventListener("click", () => {
        if (this.#host.preferences.window !== window) this.#selectWindow(window);
      });
      return pill;
    });
    const pillGroup = el("div", "pill-group ov-period-pills", ...this.#periodPills);
    pillGroup.setAttribute("role", "group");
    pillGroup.setAttribute("aria-label", "Période");

    const cadence = el("select", "", ...OVERVIEW_CADENCES.map((value) => {
      const option = el("option", "", cadenceLabel(value)); option.value = String(value); option.selected = value === this.#host.preferences.cadence; return option;
    }));
    cadence.id = "ov-cadence"; cadence.dataset.focusKey = "ov-cadence";
    cadence.addEventListener("change", () => { this.#host.preferences.cadence = Number(cadence.value); this.#schedule(); });
    const field = (label: string, control: HTMLSelectElement, extraClass = "") => {
      const node = el("label", `field ${extraClass}`.trim(), label, control); node.htmlFor = control.id; return node;
    };
    this.#toolbar.append(
      el("div", "ov-period-control", el("span", "ov-field-caption", "Période"), pillGroup),
      field("Période", period, "ov-window-select"),
      field("Relecture auto", cadence),
      ...(this.#host.hideRefresh ? [] : [this.#refresh]),
    );
  }
  #render() {
    if (this.#closed) return;
    this.#refresh.setAttribute("aria-disabled", String(this.reading));
    this.#syncPeriodPills();
    const summary = this.#summary;
    const stale = this.#phase === "error" && summary !== null;
    this.element.dataset.reloading = String(this.reading && summary !== null);
    this.#status.replaceChildren(
      this.#phase === "loading" && !summary ? el("p", "muted", "Lecture de la synthèse…") : "",
      summary ? el("p", "ov-provenance",
        el("span", "", "Instantané du contrôle · "), el("time", "mono", formatDate(summary.evaluated_at, true)),
        el("span", "", " · reçu de lecture "), el("span", "mono", summary.read_receipt.request_id.slice(0, 8)),
        el("span", "", ` · période ${windowLabel[summary.period.window]}`)) : "",
      stale ? el("div", "control-warning", el("p", "", "Données périmées · dernière synthèse conservée. "), el("p", "", this.#error)) : "",
      this.#phase === "error" && !summary ? el("div", "control-error", el("p", "", `Synthèse indisponible. ${this.#error}`)) : "",
      this.#phase === "refused" ? el("div", "control-error", el("p", "", "Synthèse refusée pour ce contexte. Vos accès sont relus ; aucune donnée antérieure n’est conservée.")) : "",
      this.#host.budgetStopped() ? el("p", "muted", "Relecture automatique suspendue : budget durable de lecture atteint.") : "",
    );
    this.element.dataset.state = stale ? "stale" : this.#phase;
    // A reread rebuilds the ledger: a command that had the focus keeps it when it is still offered.
    const focused = document.activeElement instanceof HTMLElement && this.#body.contains(document.activeElement) ? document.activeElement.dataset.focusKey : undefined;
    this.#body.replaceChildren(...(summary ? this.#sections(summary) : this.#phase === "loading" ? [skeletonBlock(4)] : []));
    if (focused) {
      const same = [...this.#body.querySelectorAll<HTMLElement>("[data-focus-key]")].find((node) => node.dataset.focusKey === focused);
      if (same) same.focus({ preventScroll: true });
      else if (this.#host.hideRefresh && this.#host.focusRefresh) this.#host.focusRefresh();
      else this.#refresh.focus({ preventScroll: true });
    }
  }
  #heroStrip(summary: HumanSummary): HTMLElement {
    const cards: HTMLElement[] = [];

    // 1. Workers KPI
    const workers = summary.sections.workers;
    if (workers.status === "ready") {
      const segs = workerSegments(workers.data.by_state);
      const total = segs.reduce((s, item) => s + item.count, 0n);
      const running = BigInt(countOf(workers.data.by_state, "running") ?? "0");
      const inDoubt = BigInt(countOf(workers.data.by_state, "in_doubt") ?? "0");
      cards.push(el("article", "ov-kpi-card",
        el("div", "ov-kpi-top",
          el("span", "ov-kpi-label", icon("workers"), "Workers"),
          inDoubt > 0n ? badge(`${grouped(inDoubt.toString())} incertain${inDoubt > 1n ? "s" : ""}`, "amber") :
            badge(`${grouped(workers.data.quota_held)} quota`, "neutral")),
        el("strong", "ov-kpi-value mono", grouped(total.toString())),
        el("span", "ov-kpi-sub", total === 0n ? "Aucun worker enregistré" : `${grouped(running.toString())} en cours · hors runtime`),
        segmentedBar(`Workers · ${grouped(total.toString())} total`, segs, 6)));
    } else {
      cards.push(el("article", "ov-kpi-card ov-kpi-muted",
        el("div", "ov-kpi-top", el("span", "ov-kpi-label", icon("workers"), "Workers"), badge(workers.status === "not_granted" ? "Non accordé" : "Indisponible")),
        el("strong", "ov-kpi-value mono", "—"),
        el("span", "ov-kpi-sub", workers.status === "not_granted" ? "Aucune lecture émise" : "Hors budget de synthèse")));
    }

    // 2. Decisions KPI
    const decisions = summary.sections.decisions;
    if (decisions.status === "ready") {
      const allow = BigInt(countOf(decisions.data.by_outcome, "allow") ?? "0");
      const review = BigInt(countOf(decisions.data.by_outcome, "review") ?? "0");
      const deny = BigInt(countOf(decisions.data.by_outcome, "deny") ?? "0");
      const total = allow + review + deny;
      const allowPct = total > 0n ? `${(allow * 100n / total).toString()}%` : "—";
      const segs: SegmentItem[] = [
        { key: "allow", label: "Autorisées", count: allow, tone: "teal" },
        { key: "review", label: "À revoir", count: review, tone: "amber" },
        { key: "deny", label: "Refusées", count: deny, tone: "red" },
      ];
      cards.push(el("article", "ov-kpi-card",
        el("div", "ov-kpi-top", el("span", "ov-kpi-label", icon("journal"), `Décisions · ${windowShort[summary.period.window]}`),
          deny > 0n ? badge(`${grouped(deny.toString())} refus`, "red") : badge(allowPct, total > 0n ? "teal" : "neutral")),
        el("strong", "ov-kpi-value mono", grouped(total.toString())),
        el("span", "ov-kpi-sub", total === 0n ? "Aucune décision sur la période" : `${allowPct} autorisées · ${grouped(review.toString())} à revoir`),
        segmentedBar(`Décisions · ${grouped(total.toString())} sur ${windowLabel[summary.period.window]}`, segs, 6)));
    } else {
      cards.push(el("article", "ov-kpi-card ov-kpi-muted",
        el("div", "ov-kpi-top", el("span", "ov-kpi-label", icon("journal"), "Décisions"), badge(decisions.status === "not_granted" ? "Non accordé" : "Indisponible")),
        el("strong", "ov-kpi-value mono", "—"),
        el("span", "ov-kpi-sub", decisions.status === "not_granted" ? "Aucune lecture émise" : "Hors budget de synthèse")));
    }

    // 3. Brokers KPI
    const brokers = summary.sections.brokers;
    if (brokers.status === "ready") {
      const current = BigInt(countOf(brokers.data.by_state, "current") ?? "0");
      const stale = BigInt(countOf(brokers.data.by_state, "stale") ?? "0");
      const unseen = BigInt(countOf(brokers.data.by_state, "unseen") ?? "0");
      const bad = sumKnown(brokers.data.by_state, ["expired", "revoked", "clock_uncertain"]);
      const total = current + stale + unseen + bad;
      const segs: SegmentItem[] = [
        { key: "current", label: "Bail courant", count: current, tone: "teal" },
        { key: "stale", label: "Bail périmé", count: stale, tone: "amber" },
        { key: "unseen", label: "Sans heartbeat", count: unseen, tone: "muted" },
        { key: "bad", label: "Expiré/révoqué", count: bad, tone: "red" },
      ];
      cards.push(el("article", "ov-kpi-card",
        el("div", "ov-kpi-top", el("span", "ov-kpi-label", icon("brokers"), "Brokers"),
          stale + bad > 0n ? badge(`${grouped((stale + bad).toString())} alerte`, "amber") :
            badge(total > 0n ? "Baux sains" : "Aucun", total > 0n ? "teal" : "neutral")),
        el("strong", "ov-kpi-value mono", total === 0n ? "0" : `${grouped(current.toString())}/${grouped(total.toString())}`),
        el("span", "ov-kpi-sub", total === 0n ? "Aucun broker enregistré" : `${grouped(current.toString())} bail courant · ${grouped(unseen.toString())} sans heartbeat`),
        segmentedBar(`Brokers · ${grouped(current.toString())} courants sur ${grouped(total.toString())}`, segs, 6)));
    } else {
      cards.push(el("article", "ov-kpi-card ov-kpi-muted",
        el("div", "ov-kpi-top", el("span", "ov-kpi-label", icon("brokers"), "Brokers"), badge(brokers.status === "not_granted" ? "Non accordé" : "Indisponible")),
        el("strong", "ov-kpi-value mono", "—"),
        el("span", "ov-kpi-sub", brokers.status === "not_granted" ? "Aucune lecture émise" : "Hors budget de synthèse")));
    }

    // 4. Quota Peak KPI
    const quota = summary.sections.quota;
    if (quota.status === "ready") {
      const peak = quotaPeak(quota.data);
      const level = peak.exceeded || peak.zeroLimit ? "danger" : thresholdLevel(peak.held, peak.max);
      const tone = level === "danger" ? "red" : level === "warn" ? "amber" : "teal";
      cards.push(el("article", "ov-kpi-card",
        el("div", "ov-kpi-top", el("span", "ov-kpi-label", icon("quotas"), "Pic de quota"),
          badge(peak.exceeded ? "Dépassé" : peak.zeroLimit ? "Plafond nul" : peak.label, tone)),
        peak.pct !== null
          ? el("strong", "ov-kpi-value mono", peak.pct.toString(), el("span", "ov-kpi-unit", "%"))
          : el("strong", "ov-kpi-value mono", "—"),
        el("span", "ov-kpi-sub", peak.exceeded ? `Plafond ${peak.label} dépassé` : peak.zeroLimit ? "Plafond à zéro" : `Dimension la plus chargée · ${peak.label}`),
        peak.pct !== null ? fractionBar(`Pic de quota ${peak.label} · ${peak.pct.toString()}%`, peak.held, peak.max, level) : null));
    } else {
      cards.push(el("article", "ov-kpi-card ov-kpi-muted",
        el("div", "ov-kpi-top", el("span", "ov-kpi-label", icon("quotas"), "Pic de quota"), badge(quota.status === "not_granted" ? "Non accordé" : "Indisponible")),
        el("strong", "ov-kpi-value mono", "—"),
        el("span", "ov-kpi-sub", quota.status === "not_granted" ? "Aucune lecture émise" : "Hors budget de synthèse")));
    }

    return el("section", "ov-kpi-strip", ...cards);
  }
  #bentoLink(key: LedgerRow, label: string): HTMLButtonElement | null {
    const open = this.#host.openLedger;
    if (!open || this.#host.canOpenLedger?.(key) !== true) return null;
    const btn = el("button", "button button-quiet ov-bento-link", `${label} →`);
    btn.type = "button";
    btn.dataset.focusKey = `ov-bento-open-${key}`;
    btn.dataset.bentoOpen = key;
    btn.addEventListener("click", () => {
      if (!this.#closed && this.#host.canOpenLedger?.(key) === true) open(key, this.#summary?.period ?? null);
    });
    return btn;
  }
  #quotaRadialGauge(label: string, heldRaw: string, maxRaw: string, unit: string, memory: boolean): HTMLElement {
    const held = BigInt(heldRaw), max = BigInt(maxRaw);
    const fmt = (raw: string) => memory
      ? (BigInt(raw) > 0n && gibibytes(raw) === gibibytes("0") ? "< 0,1 Gio" : gibibytes(raw))
      : grouped(raw);
    const exactAria = `${label} : ${grouped(heldRaw)} sur ${grouped(maxRaw)} ${unit}`;
    if (max <= 0n) {
      return radialGauge(null, label, "—", "Plafond nul", "danger", `${exactAria} · plafond nul`);
    }
    if (held > max) {
      return radialGauge(1, label, ">100%", `${fmt(heldRaw)} / ${fmt(maxRaw)}`, "danger", `${exactAria} · plafond dépassé`);
    }
    const pct = (held * 100n / max).toString();
    const level: GaugeLevel = thresholdLevel(held, max);
    return radialGauge(bigIntRatio(held, max), label, `${pct}%`, `${fmt(heldRaw)} / ${fmt(maxRaw)}`, level, `${exactAria} (${pct}%)`);
  }
  #bentoRow(summary: HumanSummary): HTMLElement {
    // Card A — Décisions d'audit (radialDonut + 2-col legend + journal jump)
    const decisions = summary.sections.decisions;
    const decCard = el("article", "panel ov-bento-card");
    decCard.dataset.bentoCard = "decisions";
    decCard.append(el("div", "ov-bento-head",
      el("div", "ov-bento-title", icon("journal"), el("h3", "", "Décisions d’audit"), badge(windowShort[summary.period.window], "neutral")),
      this.#bentoLink("decisions", "Ouvrir le journal")));
    if (decisions.status === "ready") {
      const allow = BigInt(countOf(decisions.data.by_outcome, "allow") ?? "0");
      const review = BigInt(countOf(decisions.data.by_outcome, "review") ?? "0");
      const deny = BigInt(countOf(decisions.data.by_outcome, "deny") ?? "0");
      const other = Object.entries(decisions.data.by_outcome)
        .filter(([k]) => k !== "allow" && k !== "review" && k !== "deny")
        .reduce((s, [, v]) => s + (v ? BigInt(v) : 0n), 0n);
      const total = allow + review + deny + other;
      const segs: SegmentItem[] = [
        { key: "allow", label: "Autorisé", count: allow, tone: "teal" },
        { key: "review", label: "À examiner", count: review, tone: "amber" },
        { key: "deny", label: "Refusé", count: deny, tone: "red" },
        ...(other > 0n ? [{ key: "other", label: "Autres", count: other, tone: "muted" as const }] : []),
      ];
      const donut = radialDonut(
        segs,
        grouped(total.toString()),
        total === 0n ? "aucune" : "décisions",
        `Décisions d’audit (${windowLabel[summary.period.window]}) : ${segs.map((s) => `${s.label} ${grouped(s.count.toString())}`).join(", ")}`,
      );
      const legend = el("ul", "ov-donut-legend", ...segs.map((seg) => {
        const share = total > 0n ? `${(seg.count * 100n / total).toString()}%` : "—";
        return el("li", "",
          el("span", "ov-donut-legend-left", el("span", `seg-swatch seg-swatch-${seg.tone}`), el("span", "", seg.label)),
          el("span", "mono ov-donut-legend-val", grouped(seg.count.toString()), el("small", "muted", ` · ${share}`)));
      }));
      decCard.append(el("div", "ov-donut-layout", donut, legend));
      if (!decisions.data.complete) {
        decCard.append(el("p", "muted ov-note", "Couverture partielle · budget des 20\u202f000 dernières entrées."));
      }
    } else {
      const stateText = decisions.status === "not_granted" ? "Non accordé" : "Indisponible";
      decCard.append(
        el("div", "ov-donut-layout",
          radialDonut([], "—", stateText.toLowerCase(), `Décisions d’audit · ${stateText}`),
          el("p", "muted ov-bento-empty", decisions.status === "not_granted" ? "Aucune lecture émise pour ce contexte." : unavailableText[decisions.code])));
    }

    // Card B — Quotas & Capacité (4 radialGauge 240° SVG gauges + Hors facturation pill + link)
    const quota = summary.sections.quota;
    const usage = summary.sections.usage;
    const quotaCard = el("article", "panel ov-bento-card");
    quotaCard.dataset.bentoCard = "quota";
    quotaCard.append(el("div", "ov-bento-head",
      el("div", "ov-bento-title", icon("quotas"), el("h3", "", "Quotas & Capacité"), badge("Hors facturation", "neutral")),
      this.#bentoLink("quota", "Quotas et usage")));
    if (quota.status === "ready") {
      const durationGauge = usage.status === "ready"
        ? (() => {
          const secs = perSecond(usage.data.duration_ns);
          const shown = secs === "0" && usage.data.duration_ns !== "0" ? "< 1 s" : `${grouped(secs)} s`;
          return radialGauge(null, "Durée", shown, `${grouped(usage.data.allocations)} alloc. · ${windowShort[summary.period.window]}`,
            "unknown", `Usage observé : ${shown} sur ${grouped(usage.data.allocations)} allocations terminales`);
        })()
        : radialGauge(null, "Durée", "—", usage.status === "not_granted" ? "Usage non accordé" : "Usage indisponible",
          "unknown", "Durée observée indisponible");
      quotaCard.append(el("div", "ov-bento-gauges",
        this.#quotaRadialGauge("Workers", quota.data.held_workers, quota.data.max_active_workers, "workers", false),
        this.#quotaRadialGauge("CPU", quota.data.held_cpu_millis, quota.data.max_cpu_millis, "milliCPU", false),
        this.#quotaRadialGauge("RAM", quota.data.held_memory_bytes, quota.data.max_memory_bytes, "octets", true),
        durationGauge));
    } else {
      const stateText = quota.status === "not_granted" ? "Non accordé" : "Indisponible";
      quotaCard.append(el("div", "ov-donut-layout",
        radialGauge(null, "Quotas", "—", stateText, "unknown", `Quotas · ${stateText}`),
        el("p", "muted ov-bento-empty", quota.status === "not_granted" ? "Aucune lecture émise pour ce contexte." : unavailableText[quota.code])));
    }

    // Card C — Flotte & Ressources (stacked segmented strips + status pills + 1-click links)
    const fleetCard = el("article", "panel ov-bento-card");
    fleetCard.dataset.bentoCard = "fleet";
    const sessionsJump = this.#host.openSessions ? (() => {
      const btn = el("button", "button button-quiet ov-bento-link", "Sessions →");
      btn.type = "button";
      btn.dataset.focusKey = "ov-bento-open-sessions";
      btn.dataset.bentoOpen = "sessions";
      btn.addEventListener("click", () => { if (!this.#closed) this.#host.openSessions?.(); });
      return btn;
    })() : null;
    fleetCard.append(el("div", "ov-bento-head",
      el("div", "ov-bento-title", icon("supervision"), el("h3", "", "Flotte & Ressources")),
      sessionsJump));

    const fleetRows = el("div", "ov-fleet-rows");

    // C1. Brokers strip
    const brokers = summary.sections.brokers;
    if (brokers.status === "ready") {
      const current = BigInt(countOf(brokers.data.by_state, "current") ?? "0");
      const stale = BigInt(countOf(brokers.data.by_state, "stale") ?? "0");
      const unseen = BigInt(countOf(brokers.data.by_state, "unseen") ?? "0");
      const bad = sumKnown(brokers.data.by_state, ["expired", "revoked", "clock_uncertain"]);
      const total = current + stale + unseen + bad;
      const segs: SegmentItem[] = [
        { key: "current", label: "Courant", count: current, tone: "teal" },
        { key: "stale", label: "Périmé", count: stale, tone: "amber" },
        { key: "unseen", label: "Sans signal", count: unseen, tone: "muted" },
        { key: "bad", label: "Alerte", count: bad, tone: "red" },
      ];
      fleetRows.append(el("div", "ov-fleet-row",
        el("div", "ov-fleet-row-head",
          el("span", "ov-fleet-row-name", icon("brokers"), el("strong", "", "Brokers"),
            badge(total === 0n ? "0" : `${grouped(current.toString())}/${grouped(total.toString())} sains`, stale + bad > 0n ? "amber" : total > 0n ? "teal" : "neutral")),
          this.#bentoLink("brokers", "Brokers")),
        segmentedBar(`Brokers · ${grouped(total.toString())} total`, segs, 7)));
    } else {
      fleetRows.append(el("div", "ov-fleet-row",
        el("div", "ov-fleet-row-head",
          el("span", "ov-fleet-row-name", icon("brokers"), el("strong", "", "Brokers"),
            badge(brokers.status === "not_granted" ? "Non accordé" : "Indisponible")),
          this.#bentoLink("brokers", "Brokers"))));
    }

    // C2. Workers strip
    const workers = summary.sections.workers;
    if (workers.status === "ready") {
      const segs = workerSegments(workers.data.by_state);
      const total = segs.reduce((s, item) => s + item.count, 0n);
      const inDoubt = BigInt(countOf(workers.data.by_state, "in_doubt") ?? "0");
      fleetRows.append(el("div", "ov-fleet-row",
        el("div", "ov-fleet-row-head",
          el("span", "ov-fleet-row-name", icon("workers"), el("strong", "", "Workers"),
            badge(`${grouped(total.toString())} total`, inDoubt > 0n ? "amber" : total > 0n ? "teal" : "neutral")),
          this.#bentoLink("workers", "Supervision")),
        segmentedBar(`Workers · ${grouped(total.toString())} total`, segs, 7)));
    } else {
      fleetRows.append(el("div", "ov-fleet-row",
        el("div", "ov-fleet-row-head",
          el("span", "ov-fleet-row-name", icon("workers"), el("strong", "", "Workers"),
            badge(workers.status === "not_granted" ? "Non accordé" : "Indisponible")),
          this.#bentoLink("workers", "Supervision"))));
    }

    // C3. Resources strip
    const resources = summary.sections.resources;
    if (resources.status === "ready") {
      const segs: SegmentItem[] = [
        { key: "session", label: "Sessions", count: BigInt(countOf(resources.data.by_kind, "session") ?? "0"), tone: "teal" },
        { key: "agent", label: "Agents", count: BigInt(countOf(resources.data.by_kind, "agent") ?? "0"), tone: "blue" },
        { key: "sandbox", label: "Sandboxes", count: BigInt(countOf(resources.data.by_kind, "sandbox") ?? "0"), tone: "amber" },
        { key: "project", label: "Projets", count: BigInt(countOf(resources.data.by_kind, "project") ?? "0"), tone: "muted" },
      ];
      const total = segs.reduce((s, item) => s + item.count, 0n);
      fleetRows.append(el("div", "ov-fleet-row",
        el("div", "ov-fleet-row-head",
          el("span", "ov-fleet-row-name", icon("resources"), el("strong", "", "Ressources"),
            badge(`${grouped(total.toString())} autorisées`, total > 0n ? "blue" : "neutral")),
          this.#bentoLink("resources", "Ressources")),
        segmentedBar(`Ressources · ${grouped(total.toString())} autorisées`, segs, 7)));
    } else {
      fleetRows.append(el("div", "ov-fleet-row",
        el("div", "ov-fleet-row-head",
          el("span", "ov-fleet-row-name", icon("resources"), el("strong", "", "Ressources"),
            badge(resources.status === "not_granted" ? "Non accordé" : "Indisponible")),
          this.#bentoLink("resources", "Ressources"))));
    }

    fleetCard.append(fleetRows);
    return el("section", "ov-bento-grid", decCard, quotaCard, fleetCard);
  }
  #sections(summary: HumanSummary): HTMLElement[] {
    const administration = summary.mode === "administration";
    const title = administration ? "Situation du tenant" : "Situation de mon espace";
    const table = el("table", "ov-ledger");
    table.append(el("caption", "sr-only", title),
      el("thead", "", el("tr", "", ...["Domaine", "Situation", "Source", "Détail"].map((label) => { const th = el("th", "", label); th.scope = "col"; return th; }))));
    const body = el("tbody");
    const row = <T>(key: LedgerRow, label: string, section: SummarySection<T>, render: (data: T) => (HTMLElement | string)[], note?: (data: T) => string | null) => {
      const head = el("th", "", label); head.scope = "row";
      const tr = el("tr", "", head);
      tr.dataset.ledgerRow = key; tr.dataset.sourceState = section.status;
      if (section.status === "not_granted") tr.append(el("td", "muted", "Non accordé à ce contexte."), el("td", "muted", "Aucune lecture émise."));
      else if (section.status === "unavailable") tr.append(el("td", "", unavailableText[section.code]), el("td", "muted", "—"));
      else {
        const extra = note?.(section.data);
        tr.append(el("td", "ov-cell", el("div", "ov-stats", ...render(section.data)), extra ? el("p", "muted ov-note", extra) : ""),
          el("td", "muted", coverageText[section.coverage]));
      }
      tr.append(el("td", "", this.#ledgerLink(key, label)));
      body.append(tr);
    };
    const states = (counts: Counts, labels: Record<string, string>, order: readonly string[]) => {
      const known = order.filter((key) => countOf(counts, key) !== null);
      const zeros = known.filter((key) => counts[key] === "0");
      if (zeros.length < 2) return known.map((key) => stat(counts[key]!, labels[key]!));
      const values: HTMLElement[] = known.filter((key) => counts[key] !== "0").map((key) => stat(counts[key]!, labels[key]!));
      const zeroText = `À zéro · ${zeros.map((key) => labels[key]!).join(" · ")}`;
      if (zeros.length >= 4) {
        const disclosure = el("details", "ov-zero-disclosure",
          el("summary", "", `+${zeros.length} états à zéro`),
          el("span", "ov-zero-states", zeroText));
        if (!values.length) {
          values.push(el("div", "ov-zero-row", badge("0 actif", "neutral"), disclosure));
        } else {
          values.push(disclosure);
        }
      } else {
        values.push(el("span", "ov-zero-states", zeroText));
      }
      return values;
    };
    row("memberships", "Utilisateurs", summary.sections.memberships, (data) => [
      ...states(data.by_state, membershipLabel, MEMBERSHIP_STATES),
      stat(data.inactive_accounts, "comptes désactivés encore membres"),
    ]);
    row("workers", "Workers", summary.sections.workers, (data) => [
      ...(Object.keys(data.by_state).length ? states(data.by_state, workerStateLabel, WORKER_STATES) : [el("span", "muted", "Aucun worker enregistré à cette lecture.")]),
      stat(data.quota_held, "Quota retenu"),
    ], () => "États du contrôle · hors runtime.");
    row("brokers", "Brokers", summary.sections.brokers, (data) => states(data.by_state, brokerStateLabel, BROKER_STATES),
      () => "Bail seul · hors état runtime.");
    row("resources", "Ressources", summary.sections.resources, (data) => states(data.by_kind, resourceLabel, RESOURCE_KINDS));
    row("decisions", `Décisions · ${windowLabel[summary.period.window]}`, summary.sections.decisions,
      (data) => states(data.by_outcome, decisionLabel, DECISION_OUTCOMES),
      (data) => data.complete ? null : `Résultat partiel : 20\u202f000 dernières entrées par séquence (plus ancienne observée : ${formatDate(data.oldest_counted_at, true)}) — budget de lecture du journal atteint.`);
    row("quota", "Quota du tenant", summary.sections.quota, quotaMeters);
    const allocationStat = (nanos: string, label: string) => {
      const shown = perSecond(nanos);
      return statText(shown === "0" && nanos !== "0" ? "< 1" : shown, label);
    };
    row("usage", `Usage observé · ${windowLabel[summary.period.window]}`, summary.sections.usage, (data) => [
      stat(data.allocations, "allocations terminales"),
      allocationStat(data.duration_ns, "secondes allouées"),
      allocationStat(data.cpu_millicore_nanoseconds, "milliCPU·s"),
    ], () => "Méthode 1 · hors facturation (billable=false).");
    table.append(body);

    const attention = summary.sections.attention;
    const hasAlerts = attention.status === "ready" && attention.data.items.length > 0;
    const ledgerPanel = el("section", "panel ov-panel ov-ledger-panel",
      el("div", "ov-ledger-head",
        el("h2", "ov-table-heading", title),
        el("p", "ov-table-subtitle", "Détail par source & provenance")),
      scrollRegion(table, `Tableau « ${title} », défilement horizontal`));
    const sections: HTMLElement[] = [
      ...(hasAlerts ? [this.#attention(attention.data, true)] : []),
      this.#heroStrip(summary),
      this.#bentoRow(summary),
      ledgerPanel,
    ];
    const workers = summary.sections.workers;
    if (workers.status === "ready" && workers.data.groups.length) sections.push(this.#groups(workers.data));
    if (attention.status === "ready" && !hasAlerts) sections.push(this.#attention(attention.data, false));
    return sections;
  }
  /** The exact view behind a row, when this context offers it now; otherwise the cell says there is none. */
  #ledgerLink(key: LedgerRow, label: string) {
    const open = this.#host.openLedger;
    if (!open || this.#host.canOpenLedger?.(key) !== true) {
      return el("span", "muted", "—", el("span", "sr-only", "Aucune vue détaillée offerte"));
    }
    const arrow = el("span", "ov-ledger-arrow", "→");
    arrow.setAttribute("aria-hidden", "true");
    const button = el("button", "button button-quiet ov-ledger-chip", ledgerAction[key], arrow);
    button.type = "button"; button.dataset.focusKey = `ov-open-ledger-${key}`; button.dataset.ledgerOpen = key;
    button.setAttribute("aria-label", `${ledgerAction[key]} · ${label}`);
    button.addEventListener("click", () => { if (!this.#closed && this.#host.canOpenLedger?.(key) === true) open(key, this.#summary?.period ?? null); });
    return button;
  }
  #groups(data: Extract<HumanSummary["sections"]["workers"], { status: "ready" }>["data"]) {
    const subtitle = "Workers par broker, joints par identifiant exact d’autorité";
    const table = el("table", "ov-groups");
    table.append(el("caption", "sr-only", subtitle),
      el("thead", "", el("tr", "", ...["Broker", "État du bail", "Dernière réception observée", "Workers", "Quota retenu"].map((label) => { const th = el("th", "", label); th.scope = "col"; return th; }))));
    const body = el("tbody");
    for (const group of data.groups) {
      const tr = el("tr");
      tr.dataset.brokerId = group.broker?.broker_id ?? "";
      const stale = group.broker && group.broker.state !== "current";
      const groupSegs = workerSegments(group.by_state);
      const groupTotal = groupSegs.reduce((s, item) => s + item.count, 0n);
      tr.append(
        labeledCell("Broker", "", el("span", "", group.broker ? el("span", "mono mono-wrap", group.broker.broker_id) : el("span", "", group.association === "unregistered" ? "Autorité non enregistrée" : "Autorité inconnue"),
          el("span", "muted", ` · ${group.runtime_kind}`))),
        labeledCell("État du bail", "", group.broker ? badge(brokerStateLabel[group.broker.state], stale ? "amber" : "teal") : badge("Sans broker enregistré", "amber")),
        labeledCell("Dernière réception observée", "", group.broker?.last_received_at ? el("time", "mono", formatDate(group.broker.last_received_at, true)) : el("span", "muted", "Aucune réception de l’incarnation courante")),
        labeledCell("Workers", "",
          groupTotal > 0n ? segmentedBar(`Workers du groupe · ${grouped(groupTotal.toString())}`, groupSegs, 5) : null,
          el("div", "ov-caps", ...Object.entries(group.by_state).map(([state, value]) => el("span", "ov-inline", `${workerStateLabel[state as typeof WORKER_STATES[number]]} ${grouped(value)}`))),
          stale ? el("p", "muted ov-note", "Dernier état connu enregistré · bail non courant.") : ""),
        labeledCell("Quota retenu", "mono", el("span", "", grouped(group.quota_held))));
      body.append(tr);
    }
    table.append(body);
    return el("section", "panel ov-panel", el("h2", "", "Flotte par broker"),
      el("p", "ov-table-subtitle", subtitle),
      scrollRegion(table, "Tableau de la flotte par broker, défilement horizontal"),
      data.groups_complete ? "" : el("p", "muted", `Les ${data.groups.length} premiers groupes sont affichés ; ouvrez la flotte pour le registre complet.`));
  }
  #attention(data: Extract<HumanSummary["sections"]["attention"], { status: "ready" }>["data"], elevated: boolean) {
    const kinds = Object.entries(data.by_kind);
    const list = el("ol", "ov-attention");
    for (const item of data.items) {
      const open = this.#host.canOpenSubject?.(item.subject_kind) === false ? null : this.#host.openSubject;
      const li = el("li", "", el("strong", "", attentionLabel[item.kind]), el("span", "mono ov-id", item.subject_id),
        item.at ? el("time", "muted mono", formatDate(item.at, true)) : el("span", "muted", "instant non enregistré"));
      li.dataset.incidentKind = item.kind; li.dataset.subjectKind = item.subject_kind; li.dataset.subjectId = item.subject_id;
      if (open) {
        const button = el("button", "button button-quiet", item.subject_kind === "worker" ? "Ouvrir le worker" : "Ouvrir le broker");
        button.type = "button"; button.dataset.focusKey = `ov-open-${item.subject_kind}-${item.subject_id}-${item.kind}`;
        button.addEventListener("click", () => open({ kind: item.subject_kind, id: item.subject_id }));
        li.append(button);
      }
      list.append(li);
    }
    return el("section", elevated ? "panel ov-panel ov-attention-elevated" : "panel ov-panel",
      el("div", "ov-attention-head", el("h2", "", "Points d’attention"),
        elevated ? badge(`${data.items.length} signal${data.items.length > 1 ? "s" : ""}`, "amber") : badge("Aucun signal", "teal")),
      el("p", "muted", "Signaux durables du contrôle."),
      kinds.length ? el("p", "ov-kinds", ...kinds.map(([kind, value]) => el("span", "ov-inline", `${attentionLabel[kind as AttentionKind]} : ${grouped(value)}`))) :
        el("p", "", "Aucun point d’attention dans les registres lus."),
      list, data.has_more ? el("p", "muted", `Les ${data.items.length} plus récents sont listés ; les comptes ci-dessus couvrent tout le registre.`) : "");
  }
}
