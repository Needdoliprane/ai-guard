import { bdi, button, el, icon } from "./dom.ts";
import { formatDate } from "./format.ts";
import { controlTime, copyReference } from "./control-reference.ts";
import { HumanApiClient, HumanApiError, HumanSuperseded } from "./human-api.ts";
import { formatContextRemaining, isolateBidiText, translateControlMessage } from "./human-messages.ts";
import { HumanContractError, hasCanonicalEventId } from "./human-model.ts";
import { ADMIN_DESTINATIONS, accessExplanation, adminDestinationState, can, destinationState, unservedEventReads } from "./access-model.ts";
import type { AdminDestination } from "./access-model.ts";
import { ConfigurationView, MembershipsView, UsageView } from "./admin-views.ts";
import "./overview.css";
import { RENDER_STEP, SupervisionView, defaultSupervisionPreferences } from "./supervision-view.ts";
import { JournalView, defaultJournalPreferences } from "./journal-view.ts";
import { OverviewView, defaultOverviewPreferences, type LedgerRow } from "./overview-view.ts";
import type { OverviewPreferences } from "./overview-view.ts";
import { brokerAuthorityLabel, defaultEventFilter, defaultFleetFilter, grantKey, landingDestination, ledgerDestination, principalKey, supervisionAccess, workerActivity, workerExitCodeLabel, workerStateLabel } from "./supervision-model.ts";
import { grouped } from "./summary-model.ts";
import { GrantEditor, MembershipEditor } from "./delegation-views.ts";
import { SessionLaunchView, type PendingSessionOperation } from "./session-launch-view.ts";
import { sessionLaunchAvailable } from "./session-launch-model.ts";
import { SessionConversationView } from "./session-conversation-view.ts";
import { isNonNilCanonicalUuid, sessionMessageAvailable } from "./session-message-model.ts";
import { SessionStopWidget } from "./session-stop-view.ts";
import { CAPABILITY_LABELS, DELEGATED_OUTCOME_UNKNOWN, DelegatedChangeRecovery, delegatedContextLost, delegatedReplayRefusal,
  delegationOffers, sessionStopAvailable } from "./delegation-model.ts";
import type { Membership } from "./admin-model.ts";
import { captureIntent, deferredReadAllowed, resumeCandidate, resumeRetryDelay } from "./human-continuity.ts";
import type { ResumeIntent } from "./human-continuity.ts";
import "./human.css";
import type { SupervisionHost, SupervisionPreferences } from "./supervision-view.ts";
import type { JournalPreferences } from "./journal-view.ts";
import type { HumanOperation, Principal, ResourceRef } from "./human-model.ts";
import type { HumanBroker, HumanBrokerPage, HumanWorker, HumanWorkerPage, HumanWorkerAssociation, HumanWorkerTimeStatus, HumanContext, HumanEvent, HumanEventPage, HumanIdentity, ResourcePage, HumanResource, HumanView } from "./human-model.ts";
import { decisionLabel } from "./journal-policy-event.ts";
import { journalDecisions } from "./journal-decisions.ts";
import { newRegistrySearch, registrySearchControl, searchPageEmpty, type RegistrySearch } from "./registry-search.ts";
import { registerDisclosure, registerTable } from "./human-register-table.ts";
import { fractionBar, inlineRatioBar, segmentedStrip, type SegmentItem, type ThresholdLevel } from "./overview-chart.ts";
import { brokerLeaseRemaining, checkpointFacts, checkpointLabel, formatBrokerDate } from "./human-owned-brokers.ts";
import { CommandPalette, type CommandGroup, type CommandPaletteItem } from "./command-palette.ts";

const NAV_ICON: Record<DashboardMode, string> = {
  contexts: "contexts",
  overview: "overview",
  supervision: "supervision",
  journal: "journal",
  sessions: "sessions",
  resources: "resources",
  events: "journal",
  brokers: "brokers",
  workers: "workers",
  memberships: "users",
  usage: "quotas",
  configuration: "config",
};
const NAV_KEYWORDS: Record<DashboardMode, string> = {
  contexts: "contexte tenant organisation portee changer",
  overview: "360 synthese tableau de bord mon espace accueil",
  supervision: "flotte brokers workers ressources surveillance",
  journal: "audit logs evenements direct tendances decisions",
  sessions: "lancer preparer canal conversation consigne",
  resources: "sessions agents sandboxes projets partages",
  events: "evenements metadata contenu export",
  brokers: "baux heartbeat autorites registre",
  workers: "reservations cpu memoire runtime registre",
  memberships: "utilisateurs membres roles capacites comptes",
  usage: "quotas allocations plafonds cpu memoire",
  configuration: "reglages parametres integrite audit chaine",
};

interface ReadState<T> {
  query: string; search: RegistrySearch;
  value: T | null; loading: boolean; error: string; loadedAt: string | null; stale: boolean;
  cursor: string | null; history: (string | null)[];
}
/** Only a confirmed mutation receipt uses the success presentation. */
type DashboardNotice = string | { confirmation: string };
interface HumanChrome { brand: () => HTMLElement; themeButton: () => HTMLButtonElement }
const readState = <T>(): ReadState<T> => ({ query: "", search: newRegistrySearch(), value: null, loading: false, error: "", loadedAt: null, stale: false, cursor: null, history: [] });
const modeName = (context: HumanContext) => context.mode === "administration" ? "Administration" : "Personnel";
const kindName: Record<HumanResource["resource"]["kind"], string> = { session: "Session", sandbox: "Sandbox", agent: "Agent", project: "Projet" };
const kindIcon: Record<HumanResource["resource"]["kind"], string> = { session: "terminal", sandbox: "box", agent: "agents", project: "folder" };
const kindPlural: Record<HumanResource["resource"]["kind"], string> = { session: "Sessions", sandbox: "Sandboxes", agent: "Agents", project: "Projets" };
const shortRef = (id: string) => id.length > 18 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id;
const brokerStateName: Record<HumanBroker["state"], string> = { unseen: "Heartbeat non reçu", current: "Bail courant", stale: "Bail périmé", expired: "Autorisation expirée", revoked: "Autorisation révoquée", clock_uncertain: "Horloge incertaine" };
function workerTimeLabel(value: string | null, status: HumanWorkerTimeStatus) {
  if (status === "absent") return "Non fourni";
  if (status === "unknown") return "Inconnu · date hors format ou non interprétable";
  return value && Number.isFinite(Date.parse(value)) ? formatDate(value, true) : value ?? "Inconnu";
}
type DashboardMode = "contexts" | "overview" | AdminDestination | "supervision" | "journal" | "sessions" | "resources" | "events" | "brokers" | "workers";
type RegistryPosition = Pick<ReadState<unknown>, "cursor" | "history" | "query" | "search">;
function registryPosition({ cursor, history, query, search }: RegistryPosition): RegistryPosition {
  return { cursor, history: [...history], query, search: { ...search } };
}
type ConversationOrigin = { view: "supervision"; workerId: string } |
  { view: "resources"; sessionId: string; position: RegistryPosition };
type JournalOrigin = { view: "sessions"; sessionId: string; conversationOrigin: ConversationOrigin | null } |
  { view: "supervision"; workerId?: string } | { view: "workers"; workerId: string; position: RegistryPosition };
const ADMIN_MODES = Object.keys(ADMIN_DESTINATIONS) as AdminDestination[];
const isAdminMode = (mode: DashboardMode): mode is AdminDestination => (ADMIN_MODES as readonly string[]).includes(mode);
interface ViewPreferences { supervision: SupervisionPreferences; journal: JournalPreferences; overview: OverviewPreferences; pendingSessionOp?: PendingSessionOperation | null }
/** Opaque to the session owner: it only hands it from a replaced dashboard to its successor. */
export type HumanResumeIntent = ResumeIntent<ViewPreferences>;
/** Shown while a resume the person confirmed waits for the control to propose a context that is not elapsed. */
const RESUME_PENDING = "Reprise confirmée. Le contrôle propose encore le contexte expiré : vos accès sont relus dans un instant, puis la vue se rouvre sans autre action.";
/** Shown when the tab was hidden before a confirmed resume reopened the view, whatever the control proposes meanwhile: nothing reopens by itself any more. */
const RESUME_INTERRUPTED = "Reprise interrompue (onglet masqué). Confirmez à nouveau ci-dessous après relecture de vos accès.";
const IDENTITY_REVALIDATION_FAILED = "Revalidation des accès impossible. ";
const DELEGATED_ACCESS_CHANGED = `Vos accès actuels ne permettent plus de reprendre ce changement. ${DELEGATED_OUTCOME_UNKNOWN}`;
function badge(label: string, tone = "neutral") { return el("span", `badge badge-${tone}`, label); }
function workerMemoryLabel(bytes: string): string {
  const amount = BigInt(bytes);
  for (const [unit, size] of [["Gio", 1n << 30n], ["Mio", 1n << 20n], ["Kio", 1n << 10n]] as const) {
    if (amount >= size && amount % size === 0n) return `${grouped((amount / size).toString())} ${unit}`;
  }
  return `${grouped(bytes)} o`;
}
function action(label: string, key: string, call: () => void, disabled = false) {
  const node = button(label, "button button-secondary", call); node.dataset.focusKey = key; node.disabled = disabled; return node;
}
function failure(error: unknown) {
  if (error instanceof HumanApiError) {
    const localized = translateControlMessage(error.message, error.code);
    return `${localized}${error.retryAction === "contact_operator" ? " Action requise\u00a0: contactez l’opérateur." : ""}`;
  }
  return error instanceof HumanContractError ? error.message :
    error instanceof Error && /^(Export arrêté|Réponse trop volumineuse)/.test(error.message) ? error.message :
      "Lecture impossible. Vérifiez la connexion au contrôle puis réessayez.";
}
function empty(title: string, description: string) {
  return el("div", "empty-state", el("h2", "", title), el("p", "", description));
}

/** Human-only UI. No legacy tenant read, runner authority, or locally invented administration mode. */
export class HumanDashboard {
  #api: HumanApiClient;
  #root: HTMLElement;
  #chrome: HumanChrome;
  #onLogout: (message: string, tone?: "info" | "error") => void;
  #identity: HumanIdentity | null = null;
  #context: HumanContext | null = null;
  #resources = readState<ResourcePage>();
  #events = readState<HumanEventPage>();
  #brokers = readState<HumanBrokerPage>();
  #brokerAbort = new AbortController();
  #brokerGeneration = 0;
  #brokerForbidden = false;
  #brokerLastLaunch = 0;
  #workers = readState<HumanWorkerPage>();
  #workerAbort = new AbortController();
  #workerGeneration = 0;
  #workerForbidden = false;
  #workerLastLaunch = 0;
  #selection: { item: HumanResource; view: HumanView } | null = null;
  #supervision: SupervisionView | null = null;
  /** Typed filters of the unified view. They hold no server data and never outlive the selected context. */
  #supervisionPreferences: SupervisionPreferences = defaultSupervisionPreferences();
  #journal: JournalView | null = null;
  #journalOrigin: JournalOrigin | null = null;
  #conversationOrigin: ConversationOrigin | null = null;
  #journalPreferences: JournalPreferences = defaultJournalPreferences();
  #overview: OverviewView | null = null;
  /** Period and cadence chosen for the summary. They hold no server data and never outlive the selected context. */
  #overviewPreferences: OverviewPreferences = defaultOverviewPreferences();
  /** The prepare→launch journey mounted for the selected context; withdrawn with it. */
  #sessionLaunch: SessionLaunchView | null = null;
  /** The send-instruction journey mounted for the selected context; withdrawn with it. */
  #sessionConversation: SessionConversationView | null = null;
  /** The persistent container of the sessions destination, keeping both journeys across navigation within a context. */
  #sessionsPage: HTMLElement | null = null;
  /** Session operation preserved across context expiration until displayed or cleared in Sessions. */
  #recoveredSessionOp: PendingSessionOperation | null = null;
  /** Persistent STOP widget for the currently selected session resource in Événements. */
  #selectionStop: SessionStopWidget | null = null;
  #selectionStopSessionId: string | null = null;
  #dialogStop: SessionStopWidget | null = null;
  /** A subject asked from the summary: opened once, by the destination that reads it, if it is in the loaded window. */
  #pendingSupervisionDetail: SupervisionHost["initialDetail"] = null;
  #pendingBroker: string | null = null;
  /** The one administration view mounted, with the destination it belongs to. */
  #admin: { mode: AdminDestination; view: MembershipsView | UsageView | ConfigurationView } | null = null;
  /** The one delegated-change editor open, withdrawn with its context. */
  #editor: MembershipEditor | GrantEditor | null = null;
  /** After a receipt: the attribution of the context the change was made in, the view to read again and the receipt to show. */
  #changeFollowUp: { key: string; destination: DashboardMode; notice: string } | null = null;
  #delegatedChange: DelegatedChangeRecovery;
  /** Set only after a context expiry or a session rotation; dropped by any other context change. */
  #resume: HumanResumeIntent | null = null;
  #resumeOffer: HumanContext | null = null;
  #resumeAttempts = 0;
  #resumeTimer: ReturnType<typeof setTimeout> | undefined;
  /** Fires when the offered context has itself expired, so that the offer says so. */
  #offerTimer: ReturnType<typeof setTimeout> | undefined;
  /**
   * The person clicked on an offer that had expired: the accesses are read for that click, then at most
   * three more times by themselves, whatever was read before it. The confirmation stands while such reads
   * follow one another in a visible tab. It ends with the first one that fails or decides otherwise, and with
   * a hidden tab: there no deferred read starts and no view reopens, even for a valid context.
   */
  #resumeConfirmed = false;
  /** A visibility change ends a confirmation immediately, including while its identity read is in flight. */
  #resumeInterrupted = false;
  #focusResume = false;
  #mode: DashboardMode = "contexts";
  #generation = 0;
  #selectionGeneration = 0;
  #scope = new AbortController();
  #selectionAbort = new AbortController();
  #exportAbort = new AbortController();
  #detailAbort = new AbortController();
  #streamStatus = "Aucun contexte sélectionné";
  #message: DashboardNotice = "";
  #identityError = "";
  #identityLoading = false;
  #identitySequence = 0;
  #identityOffersWithdrawn = false;
  #exporting = false;
  #exportMessage = "";
  #exportPages = 0;
  #exportBytes = 0;
  #downloadUrl: string | null = null;
  #dialog: HTMLDialogElement | null = null;
  #detailGeneration = 0;
  #page: HTMLElement | null = null;
  #notice: HTMLElement | null = null;
  #contextPill: HTMLButtonElement | null = null;
  #ttlDot: HTMLElement | null = null;
  #scopeLabel: HTMLElement | null = null;
  #orgLabel: HTMLElement | null = null;
  #expiryLabel: HTMLElement | null = null;
  #streamLabel: HTMLElement | null = null;
  #streamText: HTMLElement | null = null;
  #themeBtn: HTMLButtonElement | null = null;
  #palette: CommandPalette | null = null;
  #navigation: HTMLElement | null = null;
  #pageSelect: HTMLSelectElement | null = null;
  #resourceKindFilter: "all" | HumanResource["resource"]["kind"] = "all";
  #poll: ReturnType<typeof setInterval> | undefined;
  #expiryTick: ReturnType<typeof setInterval> | undefined;
  #closed = false;
  #mounted = false;
  #visibilityGeneration = 0;
  #visibility = () => {
    if (this.#closed) return;
    if (document.visibilityState !== "visible") {
      this.#visibilityGeneration++;
      this.#supervision?.suspend(); this.#journal?.suspend(); this.#sessionConversation?.suspend();
      if (this.#resumeConfirmed) {
        this.#resumeConfirmed = false; this.#resumeInterrupted = true;
        clearTimeout(this.#resumeTimer); this.#resumeTimer = undefined;
        this.#message = RESUME_INTERRUPTED; this.#render();
      }
      return;
    }
    // No read while the budget is stopped: the unified views still leave their suspension and name that reason.
    if (this.#api.readBudgetStopped) { this.#resumeViews(); return; }
    if (this.#mode === "brokers" && this.#brokerForbidden || this.#mode === "workers" && this.#workerForbidden) return;
    void this.#revalidateVisibleContext();
  };
  async #revalidateVisibleContext(operatorRetry = false) {
    if (this.#closed || document.visibilityState !== "visible") return;
    const generation = this.#generation;
    const visibility = this.#visibilityGeneration;
    const success = await this.#loadIdentity(operatorRetry);
    if (this.#closed || generation !== this.#generation || !this.#context || document.visibilityState !== "visible") return;
    // A second suspension during the read still needs its own revalidation after the loading latch is released.
    if (visibility !== this.#visibilityGeneration) {
      if (!this.#api.readBudgetStopped) await this.#revalidateVisibleContext();
      else this.#resumeViews();
      return;
    }
    // The unified views resume even when the identity could not be read: their own read reports the real
    // state (unreachable, refused, context lost) with its retry, instead of a suspension that is over.
    this.#resumeViews();
    if (!success) return;
    if (this.#mode === "sessions") void this.#sessionConversation?.refresh();
    this.#refreshActive(true);
  }
  #resumeViews() {
    if (document.visibilityState !== "visible") return;
    this.#supervision?.resume(); this.#journal?.resume();
  }
  #navigationResize = () => {
    const row = this.#navigation?.querySelector<HTMLElement>(".human-nav");
    if (row && row.scrollWidth > row.clientWidth) {
      const focused = row.querySelector<HTMLElement>(".human-tab:focus");
      const destination = focused ?? row.querySelector<HTMLElement>('[aria-current="page"]');
      if (destination) {
        const bounds = row.getBoundingClientRect();
        const visible = destination.getBoundingClientRect();
        const style = getComputedStyle(row);
        const canScrollLeft = row.scrollLeft > 1;
        const canScrollRight = row.scrollLeft + row.clientWidth < row.scrollWidth - 1;
        const left = visible.left - bounds.left - (canScrollLeft ? parseFloat(style.scrollPaddingLeft) || 0 : 0);
        const right = visible.right - bounds.right + (canScrollRight ? parseFloat(style.scrollPaddingRight) || 0 : 0);
        if (left < -1) row.scrollLeft += left;
        else if (right > 1) row.scrollLeft += right;
      }
    }
    this.#markNavigation();
  };
  /** Says on which side the destination row has more to scroll to; CSS fades that edge. */
  #markNavigation() {
    const row = this.#navigation?.querySelector<HTMLElement>(".human-nav"); if (!row) return;
    const start = row.scrollLeft > 1; const end = row.scrollLeft + row.clientWidth < row.scrollWidth - 1;
    const more = start && end ? "both" : start ? "start" : end ? "end" : "";
    if (row.dataset.more !== more) row.dataset.more = more;
  }
  constructor(root: HTMLElement, token: string, chrome: HumanChrome, onLogout: (message: string, tone?: "info" | "error") => void, resume: HumanResumeIntent | null = null) {
    this.#root = root; this.#chrome = chrome; this.#onLogout = onLogout; this.#resume = resume;
    this.#api = new HumanApiClient(token, {
      onAuthentication: (error) => { if (this.#mounted && !this.#closed) this.logout(translateControlMessage(error.message, error.code)); },
      onContextInvalidated: (error, identity) => {
        if (!this.#mounted || this.#closed) return;
        const readingIdentity = this.#identityLoading;
        const changePending = this.#delegatedChange.phase !== null && delegatedContextLost(error);
        const review = changePending && identity ? this.#delegatedChange.revalidate(identity, Date.now()) : undefined;
        const keepChange = changePending && this.#delegatedChange.phase !== null;
        const pendingSessionOp = this.#sessionLaunch?.pendingOperation() ?? this.#recoveredSessionOp;
        // Captured before the purge and holding no server row: at most the view and the typed filters.
        const intent = captureIntent({ cause: error.code, principal: this.#identity?.principal ?? null, context: this.#context, view: this.#mode,
          now: Date.now(), budgetStopped: this.#api.readBudgetStopped, payload: { supervision: this.#supervisionPreferences, journal: this.#journalPreferences, overview: this.#overviewPreferences, pendingSessionOp } });
        this.#purgeContext(keepChange); this.#resume = intent;
        if (pendingSessionOp) this.#recoveredSessionOp = pendingSessionOp;
        if (changePending && identity) {
          this.#identity = identity;
          this.#identityOffersWithdrawn = false;
        } else if (keepChange || error.code === "permission_denied") this.#identityOffersWithdrawn = true;
        const translated = translateControlMessage(error.message, error.code);
        this.#message = review === "withdrawn" ? DELEGATED_ACCESS_CHANGED :
          keepChange ? DELEGATED_OUTCOME_UNKNOWN :
          pendingSessionOp ? `Le contexte a expiré pendant l’opération de session ; resélectionnez un contexte autorisé pour vérifier l’état de l’opération ${pendingSessionOp.operationId}.` :
          translated;
        this.#mode = "contexts"; this.#render();
        if (document.visibilityState === "visible") {
          if (changePending) this.#focusHeading();
          else this.#revealNotice();
        }
        if (!readingIdentity && !this.#api.readBudgetStopped && this.#delegatedChange.phase !== "sending") void this.#loadIdentity();
      },
      onReadBudgetExhausted: () => {
        this.#exportAbort.abort();
        this.#resources.stale = true; this.#events.stale = true; this.#brokers.stale = true; this.#workers.stale = true;
        this.#supervision?.budgetStopped(); this.#sessionConversation?.suspend(); this.#render();
      },
    });
    this.#delegatedChange = new DelegatedChangeRecovery(this.#api);
  }
  async start() {
    this.#identity = await this.#api.identity();
    if (this.#closed) throw new HumanSuperseded();
    this.#mounted = true; this.#shell(); this.#evaluateResume(); this.#render();
    if (!this.#resumeOffer && document.visibilityState === "visible") this.#focusHeading();
    this.#poll = setInterval(() => this.#refreshActive(true), 30000);
    document.addEventListener("visibilitychange", this.#visibility);
    window.addEventListener("resize", this.#navigationResize);
  }
  close() {
    this.#closed = true; this.#palette?.destroy(); this.#palette = null;
    this.#purgeContext(); this.#api.close(); this.#identity = null;
    clearInterval(this.#poll); clearInterval(this.#expiryTick); this.#expiryTick = undefined;
    this.#recoveredSessionOp = null;
    this.#page?.replaceChildren(); if (this.#mounted) this.#root.replaceChildren();
    document.removeEventListener("visibilitychange", this.#visibility);
    window.removeEventListener("resize", this.#navigationResize);
  }
  /** For the session owner, just before it replaces this dashboard after a token rotation. Nothing is read. */
  continuity(): HumanResumeIntent | null {
    if (this.#closed) return null;
    return this.#resume ?? captureIntent({ cause: "session_rotated", principal: this.#identity?.principal ?? null, context: this.#context, view: this.#mode,
      now: Date.now(), budgetStopped: this.#api.readBudgetStopped, payload: { supervision: this.#supervisionPreferences, journal: this.#journalPreferences, overview: this.#overviewPreferences, pendingSessionOp: this.#sessionLaunch?.pendingOperation() ?? this.#recoveredSessionOp } });
  }
  /**
   * After an identity read with a pending intention: offer the one equivalent context the control proposes,
   * read the identity again when it still carries the elapsed expiry, or fall back to the explicit choice.
   */
  #evaluateResume() {
    const intent = this.#resume; const identity = this.#identity;
    if (!intent || !identity || this.#context) return;
    const confirmed = this.#resumeConfirmed;
    const visible = document.visibilityState === "visible";
    if (visible) this.#resumeInterrupted = false;
    const decision = resumeCandidate(intent, identity, { now: Date.now(), visible,
      budgetStopped: this.#api.readBudgetStopped, attempts: this.#resumeAttempts, confirmed });
    // The control may still propose the elapsed context for a moment: the confirmation outlives those re-reads only.
    if (decision.kind !== "retry") this.#resumeConfirmed = false;
    clearTimeout(this.#offerTimer);
    if (decision.kind === "offer") {
      const offer = decision.context; this.#resumeOffer = offer; this.#message = "";
      // The person already confirmed, on an offer that had expired meanwhile: this identity read was made for that click.
      if (decision.reopen) { this.#acceptResume(); return; }
      // Confirmed, but the tab is hidden: the valid context stays an offer, which waits for a click at the return.
      if (confirmed || this.#resumeInterrupted) this.#message = RESUME_INTERRUPTED;
      this.#focusResume = true;
      // The offered context has its own life of at most 300 seconds: when it ends, the offer says so.
      this.#offerTimer = setTimeout(() => { if (!this.#closed && this.#resumeOffer === offer && !this.#context) this.#render(); },
        Math.max(0, Date.parse(offer.expires_at) - Date.now()) + 50);
      return;
    }
    this.#resumeOffer = null;
    if (decision.kind === "retry") {
      clearTimeout(this.#resumeTimer);
      this.#resumeTimer = setTimeout(() => {
        if (this.#closed || this.#resume !== intent || this.#context) return;
        if (deferredReadAllowed({ visible: document.visibilityState === "visible" })) { this.#readForResume(); return; }
        // Hidden tab: this read does not start. A confirmation ends here and the page says so; the return
        // to the foreground reads the accesses and decides again.
        if (!this.#resumeConfirmed) return;
        this.#resumeConfirmed = false; this.#resumeInterrupted = true; this.#message = RESUME_INTERRUPTED; this.#render();
      }, resumeRetryDelay(this.#resumeAttempts));
      this.#resumeAttempts++;
      if (confirmed) this.#message = RESUME_PENDING;
      return;
    }
    // A hidden tab arms no deferred read; its return to the foreground reads the identity and decides again.
    if (decision.reason === "hidden") {
      // The confirmation ended above: the view will not reopen by itself, and the page no longer says it will.
      if (confirmed) this.#message = RESUME_INTERRUPTED;
      return;
    }
    if (decision.reason === "still_expired") {
      // Automatic reads stop here. The intention stays for an explicit refresh of the list, which reads the
      // identity once and offers the resume as soon as the control proposes a new equivalent context.
      this.#message = "Le contexte a expiré et le contrôle propose encore l’ancien. Actualisez la liste dans un instant : la reprise sera proposée dès qu’un nouveau contexte de mêmes droits existera.";
      return;
    }
    this.#resume = null;
    const lost = intent.cause === "session_rotated" ? "Votre session a été renouvelée." : "Le contexte a expiré.";
    this.#message = decision.reason === "none" || decision.reason === "ambiguous" ? `${lost} Aucun contexte unique de mêmes droits n’est proposé : choisissez un contexte.` :
      decision.reason === "too_old" ? "La reprise n’est proposée que pendant 15 minutes après la perte du contexte. Choisissez un contexte." :
        "Le contexte précédent n’est plus sélectionné. Choisissez un contexte.";
  }
  #acceptResume() {
    if (document.visibilityState !== "visible" || this.#delegatedChange.phase === "sending") return;
    const intent = this.#resume; const offer = this.#resumeOffer; if (!intent || !offer) return;
    if (Date.parse(offer.expires_at) <= Date.now()) {
      // The offered context expired while the list stayed open. This click is the explicit action: the
      // accesses are read and the view reopens on the equivalent context the control proposes now.
      // Nothing is purged before that answer, so the intention and its filters survive a failed read.
      // The automatic reads an earlier expiry used are not counted against this click: it gets its own.
      this.#resumeAttempts = 0; this.#resumeConfirmed = true; this.#resumeInterrupted = false; this.#readForResume();
      return;
    }
    // The shared selector checks the offer before purging context data.
    try { if (!this.#selectOfferedContext(offer.id)) return; }
    catch (error) { this.#resumeOffer = null; this.#identityError = failure(error); this.#render(); return; }
    const { view, payload } = intent;
    this.#supervisionPreferences = payload.supervision; this.#journalPreferences = payload.journal; this.#overviewPreferences = payload.overview;
    if (payload.pendingSessionOp) this.#recoveredSessionOp = payload.pendingSessionOp;
    this.#openView(view);
  }
  /** Reads the accesses for a pending resume. A read that fails or does not start ends a confirmation already given. */
  #readForResume() {
    void this.#loadIdentity().then((read) => {
      if (read === true || !this.#resumeConfirmed) return;
      this.#resumeConfirmed = false;
      // Nothing is read again by itself any more: the failure is displayed and the next resume needs a new click.
      if (this.#message === RESUME_PENDING) { this.#message = ""; this.#render(); }
    });
  }
  logout(message?: string) {
    const tone: "info" | "error" = message === undefined ? "info" : "error";
    const detail = message ?? (this.#identity?.authentication.method === "oidc_access_token" ?
      "Session OIDC locale fermée." : "Session personnelle fermée. Le credential local reste administré par le contrôle.");
    this.close(); this.#onLogout(detail, tone);
  }
  #purgeContext(keepDelegatedChange = false) {
    this.#palette?.close(false);
    if (keepDelegatedChange) this.#delegatedChange.withdrawOffer();
    else this.#delegatedChange.clear();
    this.#closeEditor();
    this.#generation++; this.#selectionGeneration++;
    this.#scope.abort(); this.#scope = new AbortController();
    this.#selectionAbort.abort(); this.#selectionAbort = new AbortController();
    this.#exportAbort.abort(); this.#detailAbort.abort();
    this.#context = null; this.#selection = null; this.#resources = readState(); this.#resourceKindFilter = "all"; this.#events = readState();
    this.#closeSupervision(); this.#supervisionPreferences = defaultSupervisionPreferences();
    this.#closeJournal(); this.#journalPreferences = defaultJournalPreferences();
    this.#journalOrigin = null; this.#conversationOrigin = null;
    this.#closeOverview(); this.#overviewPreferences = defaultOverviewPreferences(); this.#closeAdmin();
    this.#closeSessions();
    this.#selectionStop?.close(); this.#selectionStop = null; this.#selectionStopSessionId = null;
    this.#dialogStop?.close(); this.#dialogStop = null;
    clearInterval(this.#expiryTick); this.#expiryTick = undefined;
    this.#pendingSupervisionDetail = null; this.#pendingBroker = null;
    this.#resume = null; this.#resumeOffer = null; this.#resumeAttempts = 0; clearTimeout(this.#resumeTimer);
    this.#resumeConfirmed = false; this.#resumeInterrupted = false; clearTimeout(this.#offerTimer);
    this.#purgeBrokers(); this.#brokerForbidden = false; this.#brokerLastLaunch = 0;
    this.#purgeWorkers(); this.#workerForbidden = false; this.#workerLastLaunch = 0;
    if (this.#identity) this.#identity = { ...this.#identity, contexts: [] };
    this.#identityLoading = false;
    this.#exporting = false; this.#exportMessage = ""; this.#exportPages = 0; this.#exportBytes = 0;
    this.#streamStatus = "Aucun contexte sélectionné";
    this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null;
    if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl); this.#downloadUrl = null;
  }
  // Presentation gating only, from the operation catalogue the control established for the selected context.
  // A capability list never opens a view; Rust revalidates every read.
  #canResources() { return can(this.#context, "resources_read"); }
  #canEvents() { return can(this.#context, "events_read_metadata"); }
  /** The content view also needs the per-resource content permission returned with the resource. */
  #canContent() { return can(this.#context, "events_read_content"); }
  #canExport() { return can(this.#context, "events_export"); }
  /** Granted by the context but not served by its source profile, from the Rust catalogue. */
  #contentUnserved() { return unservedEventReads(this.#context).content; }
  #exportUnserved() { return unservedEventReads(this.#context).export; }
  #canBrokers() { return can(this.#context, "brokers_read"); }
  #purgeBrokers() {
    this.#brokerGeneration++; this.#brokerAbort.abort(); this.#brokerAbort = new AbortController(); this.#brokers = readState();
    if (this.#mode === "brokers") { this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null; }
  }
  #canWorkers() { return can(this.#context, "workers_read"); }
  #purgeWorkers() {
    this.#workerGeneration++; this.#workerAbort.abort(); this.#workerAbort = new AbortController(); this.#workers = readState();
    if (this.#mode === "workers") { this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null; }
  }
  #canSupervise() { return supervisionAccess(this.#context).any; }
  #closeSupervision() { this.#supervision?.close(); this.#supervision = null; }
  #openSupervision() {
    const context = this.#context; if (!context) return;
    this.#closeSupervision();
    this.#supervision = new SupervisionView({ reads: this.#api, context, principal: this.#identity?.principal ?? null, contextsComplete: () => this.#identity?.contexts_complete === true,
      preferences: this.#supervisionPreferences, onReviewAccess: () => this.#openView("contexts"),
      onAccessDoubt: () => { void this.#revalidateAccess(); },
      onReadStateChange: () => this.#updateRefreshState(),
      hasRegistry: (view) => view === "workers" ? !!this.#canWorkers() : view === "brokers" ? !!this.#canBrokers() : this.#canResources(),
      openRegistry: (view) => this.#openView(view),
      openJournal: this.#canJournal() ? (resource, workerId) => this.#openSessionJournal(resource.resource_id, { view: "supervision", workerId }) : null,
      canReadConversation: (resource) => this.#canReadConversation(resource),
      openConversation: (sessionId, workerId) => this.#openConversation(sessionId, { view: "supervision", workerId }),
      initialDetail: this.#pendingSupervisionDetail });
    this.#pendingSupervisionDetail = null;
    this.#supervision.start();
  }
  /**
   * The unified view met a refusal whose reason it could not read. The identity read is the authority: a
   * context that is revoked or expired is purged by it; a context still offered unchanged had only its
   * registries refused, and what was withdrawn meanwhile is read again.
   */
  async #revalidateAccess() {
    const view = this.#supervision; const generation = this.#generation;
    const confirmed = await this.#loadIdentity();
    if (confirmed && !this.#closed && generation === this.#generation && this.#context && view && view === this.#supervision) void view.reread();
  }
  #canJournal() { return supervisionAccess(this.#context).journal; }
  #journalStatus() { return "Journal · récent d’abord, puis direct"; }
  #closeJournal() { const previous = this.#journal; this.#journal = null; previous?.close(); }
  /** "view": the summary is read; "explanation": granted but not served now, the destination says why; null: no destination. */
  #overviewState() { return destinationState(this.#context, "summary_read"); }
  #closeOverview() { const previous = this.#overview; this.#overview = null; previous?.close(); }
  #openOverview() {
    const context = this.#context;
    this.#closeOverview();
    if (!context || this.#overviewState() !== "view") return;
    const generation = this.#generation;
    const view: OverviewView = new OverviewView({ context, preferences: this.#overviewPreferences,
      read: (window, signal) => this.#api.summary(window, signal),
      budgetStopped: () => this.#api.readBudgetStopped,
      // The refused summary already withdrew its values: the identity read decides whether the context still stands.
      onAccessDoubt: () => { if (!this.#closed && generation === this.#generation && this.#overview === view) void this.#loadIdentity(); },
      onReadStateChange: () => this.#updateRefreshState(),
      openSubject: this.#canWorkers() || this.#canBrokers() ? (subject) => this.#openSubject(subject) : null,
      canOpenSubject: (kind) => kind === "worker" ? this.#canWorkers() : this.#canBrokers(),
      openLedger: (row, period) => this.#openLedger(row, period),
      canOpenLedger: (row) => ledgerDestination(this.#context, row) !== null,
      openSessions: this.#canSessions() ? () => this.#openView("sessions") : null });
    this.#overview = view; view.start();
  }
  /** From a summary row to its detailed view; the view reads again under its own authorization. */
  #openLedger(row: LedgerRow, period?: { window: OverviewPreferences["window"]; from: string | null; to: string } | null) {
    if (this.#closed || this.#mode !== "overview") return;
    const destination = ledgerDestination(this.#context, row);
    if (!destination) return;
    if (destination === "journal") {
      const window = period?.window ?? this.#overviewPreferences.window;
      this.#journalPreferences = {
        ...defaultJournalPreferences(),
        filter: {
          ...defaultEventFilter(),
          period: window,
          periodReference: period && window !== "all" ? period.to : null,
        },
      };
    }
    this.#openView(destination);
  }
  /** The launch journey is offered only when the catalogue grants and serves the preparation mutation. */
  #canSessionLaunch() { return sessionLaunchAvailable(this.#context); }
  /** The send journey is offered only by the distinct SendSessionMessage mutation; read/admin/approve never imply it. */
  #canSessionMessage() { return sessionMessageAvailable(this.#context); }
  /** The sessions destination is offered when either journey is granted and served by this context. */
  #canSessions() { return this.#canSessionLaunch() || this.#canSessionMessage(); }
  #closeSessions() {
    const launch = this.#sessionLaunch; this.#sessionLaunch = null; launch?.close();
    const conversation = this.#sessionConversation; this.#sessionConversation = null; conversation?.close();
    this.#sessionsPage = null;
  }
  #openSessions() {
    const context = this.#context;
    if (this.#sessionsPage || !context || !this.#canSessions()) return;
    const page = el("div", "sessions-stack");
    this.#sessionsPage = page;
    if (this.#canSessionLaunch()) {
      const recoveredOperation = this.#recoveredSessionOp;
      this.#recoveredSessionOp = null;
      const view = new SessionLaunchView({ context, api: this.#api, recoveredOperation,
        onInspectConversation: this.#canSessionMessage() ? (id) => { void this.#sessionConversation?.selectSession(id, true); } : undefined,
        onAccessDoubt: () => { if (!this.#closed && this.#sessionLaunch === view) void this.#loadIdentity(); },
        onReadStateChange: () => this.#updateRefreshState() });
      this.#sessionLaunch = view; page.append(view.element); view.start();
    }
    if (this.#canSessionMessage()) {
      const view = new SessionConversationView({ context, api: this.#api, allowKnownSession: !this.#canResources(),
        openJournal: this.#canJournal() ? (sessionId) => this.#openSessionJournal(sessionId, { view: "sessions", sessionId, conversationOrigin: this.#conversationOrigin }) : undefined,
        openResources: this.#canResources() ? () => this.#openView("resources") : undefined,
        onAccessDoubt: () => { if (!this.#closed && this.#sessionConversation === view) void this.#loadIdentity(); },
        onReadStateChange: () => this.#updateRefreshState() });
      this.#sessionConversation = view; page.append(view.element);
    }
  }
  /** From a point of attention of the summary to the exact view of its subject, when this context offers it. */
  #openSubject(subject: { kind: "worker" | "broker"; id: string }) {
    if (this.#closed || this.#mode !== "overview") return;
    if (subject.kind === "worker" && this.#canWorkers()) {
      // Only the worker filter is replaced: the refresh period and the other choices of the person stay.
      this.#supervisionPreferences = { ...this.#supervisionPreferences, fleet: { ...defaultFleetFilter(), text: subject.id }, rendered: RENDER_STEP };
      this.#pendingSupervisionDetail = { kind: "worker", id: subject.id }; this.#openView("supervision");
    } else if (subject.kind === "broker" && this.#canBrokers()) {
      // The registry read starts with the view; its answer opens this broker when it is on the page read.
      this.#openView("brokers"); if ((this.#mode as DashboardMode) === "brokers") this.#pendingBroker = subject.id;
    }
  }
  /** A destination granted but not served now: why, operation by operation, with no read and no value in its place. */
  #renderUnavailable(title: string, operations: readonly HumanOperation[], key: string) {
    const node = el("section", "panel human-overview-unavailable", el("h2", "", title),
      ...operations.map((operation) => el("p", "", accessExplanation(this.#context, operation))),
      el("p", "muted", "Aucune lecture n’est émise et aucune valeur n’est affichée à sa place. Les autres destinations de ce contexte gardent leurs propres accès."),
      action("Relire mes accès", key, () => this.#openView("contexts")));
    node.setAttribute("role", "status");
    return node;
  }
  #adminState(mode: AdminDestination) { return adminDestinationState(this.#context, mode); }
  #closeAdmin() { const previous = this.#admin; this.#admin = null; previous?.view.close(); }
  #openAdmin(mode: AdminDestination) {
    const context = this.#context;
    this.#closeAdmin();
    if (!context || this.#adminState(mode) !== "view") return;
    const generation = this.#generation;
    const host = { context, budgetStopped: () => this.#api.readBudgetStopped,
      focusRefresh: (scroll?: ScrollIntoViewOptions) => {
        if (this.#closed || generation !== this.#generation || this.#mode !== mode) return;
        const refresh = this.#navigation?.querySelector<HTMLButtonElement>('[data-focus-key="human-refresh"]');
        const target = refresh && !refresh.disabled && !this.#api.readBudgetStopped ? refresh : this.#page?.querySelector<HTMLElement>("h1");
        target?.focus({ preventScroll: true });
        if (scroll) target?.scrollIntoView(scroll);
      },
      // The refused read already withdrew its values: the identity read decides whether the context still stands.
      onAccessDoubt: () => { if (!this.#closed && generation === this.#generation && this.#admin?.view === view) void this.#loadIdentity(); },
      onReadStateChange: () => this.#updateRefreshState() };
    const view: MembershipsView | UsageView | ConfigurationView = mode === "memberships" ?
      // The delegated change is offered only when the catalogue grants and serves memberships_manage.
      new MembershipsView({ ...host, read: (cursor, signal, query) => this.#api.memberships(cursor, signal, query),
        change: delegationOffers(context).memberships && this.#delegatedChange.phase === null ? (membership) => this.#editMembership(membership) : null }) :
      mode === "usage" ? new UsageView({ ...host,
        quota: (signal) => this.#api.quota(signal), usage: (cursor, signal, limit) => this.#api.usage(cursor, signal, limit) }) :
        new ConfigurationView({
          ...host,
          read: (signal) => this.#api.configuration(signal),
          integrity: context.mode === "administration" ? (signal) => this.#api.adminIntegrity(signal) : undefined,
        });
    this.#admin = { mode, view }; view.start();
  }
  #closeEditor() { const editor = this.#editor; this.#editor = null; editor?.close(); }
  #editMembership(membership: Membership) {
    const context = this.#context;
    if (!context || membership.own || !delegationOffers(context).memberships || this.#closed || this.#delegatedChange.phase !== null) return;
    this.#closeEditor();
    const generation = this.#generation;
    const editor: MembershipEditor = new MembershipEditor({ context, membership,
      send: (change, signal) => this.#submitDelegatedChange(change.operation_id, signal, (principal, current) =>
        this.#delegatedChange.submitMembership(principal, current, membership.membership_id, change, signal)),
      onApplied: (receipt) => {
        if (this.#editor !== editor) return;
        void this.#followChange("memberships", `Changement enregistré\u00a0: appartenance de ${isolateBidiText(membership.display_name)} en révision ${receipt.membership_revision} · révision d’autorisation ${receipt.authorization_revision} · position d’audit ${receipt.audit_seq}.`);
      },
      onStale: () => { if (this.#editor === editor && this.#mode === "memberships") void this.#admin?.view.refresh(); },
      onRefused: () => {
        if (this.#editor !== editor) return;
        this.#closeEditor();
        this.#message = "Le contrôle a refusé le changement d’appartenance. Vos accès sont relus.";
        this.#render();
        if (generation === this.#generation) void this.#loadIdentity();
        if (document.visibilityState === "visible" && !this.#page?.contains(document.activeElement)) this.#focusHeading();
      },
      onClosed: () => { if (this.#editor === editor) this.#editor = null; } });
    this.#editor = editor; editor.open();
  }
  async #submitDelegatedChange<R>(operationId: string, signal: AbortSignal,
    submit: (principal: Principal, context: HumanContext) => Promise<R>) {
    const context = this.#context; const principal = this.#identity?.principal;
    if (this.#closed || !context || !principal || signal.aborted) throw new HumanSuperseded();
    try {
      return await submit(principal, context);
    } catch (error) {
      if (!this.#closed && this.#delegatedChange.operationId === operationId && this.#delegatedChange.phase === "unknown")
        this.#withdrawDelegatedContext(DELEGATED_OUTCOME_UNKNOWN, true);
      throw error;
    }
  }
  #withdrawDelegatedContext(notice: DashboardNotice, keepDelegatedChange = false) {
    const readingIdentity = this.#identityLoading;
    this.#api.clearContext();
    this.#purgeContext(keepDelegatedChange);
    this.#identityOffersWithdrawn = true;
    this.#mode = "contexts"; this.#message = notice; this.#identityError = ""; this.#render();
    const reloaded = !readingIdentity && !this.#api.readBudgetStopped && !this.#delegatedChange.unavailable ? this.#loadIdentity() : undefined;
    if (document.visibilityState === "visible") this.#focusHeading();
    return reloaded;
  }
  async #retryDelegatedChange() {
    if (this.#closed || this.#mode !== "contexts" || this.#identityLoading || this.#api.readBudgetStopped) return;
    const now = Date.now(); const offer = this.#delegatedChange.offer(now);
    if (!offer) { this.#render(); return; }
    const operationId = this.#delegatedChange.operationId;
    const generation = this.#generation; const signal = this.#scope.signal;
    try {
      this.#message = offer.kind === "grant" ? "Envoi de la même demande de changement des partages au contrôle…" :
        "Envoi de la même demande d’appartenance au contrôle…";
      const pending = this.#delegatedChange.retry(now, signal);
      this.#render();
      const result = await pending;
      if (!result || this.#closed || generation !== this.#generation) return;
      const revision = result.kind === "grant" ? `Révision des partages ${result.receipt.grant_revision}` :
        `Révision de l’appartenance ${result.receipt.membership_revision}`;
      this.#withdrawDelegatedContext({ confirmation: `Changement confirmé par le contrôle. ${revision} · position d’audit ${result.receipt.audit_seq}.` });
    } catch (error) {
      if (this.#closed) return;
      if (this.#delegatedChange.operationId === operationId && this.#delegatedChange.phase === "unknown")
        this.#withdrawDelegatedContext(DELEGATED_OUTCOME_UNKNOWN, true);
      else if (generation === this.#generation) {
        const refused = delegatedReplayRefusal(offer.kind, error);
        const actor = this.#identity?.principal;
        const submitted = this.#api.context;
        const reloaded = this.#withdrawDelegatedContext(refused);
        const nextGeneration = this.#generation;
        const grantConflict = offer.kind === "grant" && error instanceof HumanApiError &&
          error.status === 409 && error.code === "conflict" && error.retryAction === "reread";
        if (!grantConflict || !actor || submitted?.id !== offer.contextId || !await reloaded) return;
        if (this.#closed || this.#dialog || nextGeneration !== this.#generation ||
            this.#mode !== "contexts" || document.visibilityState !== "visible") return;
        const identity = this.#identity;
        if (!identity || principalKey(identity.principal) !== principalKey(actor)) return;
        const matches = identity.contexts.filter(context => grantKey(context) === grantKey(submitted) &&
          Date.parse(context.expires_at) > Date.now() && delegationOffers(context).grants && can(context, "resources_read"));
        const selected = matches.find(context => context.id === offer.contextId) ??
          (identity.contexts_complete && matches.length === 1 ? matches[0] : undefined);
        if (selected) this.#showGrantConflict(selected.id);
      }
    }
  }
  #showGrantConflict(contextId: string) {
    // Reopen only an authorized resource listing. The previous request and its proposed shares were withdrawn.
    const dialog = el("dialog", "detail-dialog");
    const title = el("h2", "", "Conflit sur les partages");
    title.id = "human-grant-conflict-title"; dialog.setAttribute("aria-labelledby", title.id);
    const reread = action("Relire les ressources", "grant-conflict-reread", () => {
      if (this.#dialog !== dialog || this.#closed) return;
      try {
        if (this.#selectOfferedContext(contextId)) this.#openView("resources");
      } catch (error) {
        dialog.close(); this.#identityError = failure(error); this.#render();
      }
    });
    dialog.append(el("div", "detail-header", title), el("div", "detail-body",
      el("p", "ov-provenance", "HTTP 409 · conflict"),
      el("p", "", "La révision a changé ou cet identifiant a servi pour une autre modification. Relisez la ressource et ses membres avant de décider à nouveau."),
      el("p", "muted", DELEGATED_OUTCOME_UNKNOWN),
      el("div", "dg-actions", reread, action("Fermer", "grant-conflict-close", () => dialog.close()))));
    document.body.append(dialog); this.#dialog = dialog; dialog.showModal(); reread.focus();
    dialog.addEventListener("close", () => {
      if (this.#dialog === dialog) { this.#dialog = null; this.#focusHeading(); }
      dialog.remove();
    }, { once: true });
  }
  #editGrant(resource: ResourceRef) {
    const context = this.#context; const self = this.#identity?.principal;
    if (!context || !self || context.mode !== "administration" || !delegationOffers(context).grants ||
        this.#closed || this.#delegatedChange.phase !== null) return;
    this.#closeEditor();
    const generation = this.#generation;
    const editor: GrantEditor = new GrantEditor({ context, self, resource,
      read: (signal) => this.#api.grant(resource, signal),
      members: (cursor, signal) => this.#api.memberships(cursor, signal),
      send: (change, owner, signal) => this.#submitDelegatedChange(change.operation_id, signal, (principal, current) =>
        this.#delegatedChange.submitGrant(principal, current, change, owner, signal)),
      onApplied: (receipt) => {
        if (this.#editor !== editor) return;
        void this.#followChange("resources", `Partages enregistrés : ${resource.kind} ${resource.resource_id} en révision ${receipt.grant_revision} · révision d’autorisation ${receipt.authorization_revision} · position d’audit ${receipt.audit_seq}.`);
      },
      onRefused: () => {
        if (this.#editor !== editor) return;
        this.#closeEditor();
        this.#message = "Le contrôle a refusé l’opération sur les partages. Vos accès sont relus.";
        this.#render();
        if (generation === this.#generation) void this.#loadIdentity();
        if (document.visibilityState === "visible" && !this.#page?.contains(document.activeElement)) this.#focusHeading();
      },
      onClosed: () => { if (this.#editor === editor) this.#editor = null; } });
    this.#editor = editor; editor.open();
  }
  /**
   * A change was recorded under a new authorization revision: the selected context is now refused. The accesses are
   * read again, the one context of the same attribution the control proposes is selected, and the view is read again
   * with the receipt displayed. Without exactly one such context the person chooses, with the receipt kept on screen.
   */
  async #followChange(destination: DashboardMode, notice: string) {
    const previous = this.#context; if (!previous || this.#closed) return;
    this.#closeEditor();
    this.#changeFollowUp = { key: grantKey(previous), destination, notice };
    const read = await this.#loadIdentity();
    const followUp = this.#changeFollowUp; this.#changeFollowUp = null;
    if (!followUp || this.#closed) return;
    if (read !== true) { this.#message = `${notice} Vos accès n’ont pas pu être relus : actualisez la liste des contextes.`; this.#render(); return; }
    if (this.#context?.id === previous.id) { this.#message = { confirmation: notice }; this.#openView(destination); return; }
    const candidates = (this.#identity?.contexts ?? []).filter((context) => grantKey(context) === followUp.key && Date.parse(context.expires_at) > Date.now());
    if (candidates.length !== 1) {
      this.#message = { confirmation: `${notice} Choisissez de nouveau un contexte : le contrôle n’en propose pas un seul de mêmes droits.` }; this.#mode = "contexts"; this.#render(); return;
    }
    try { if (!this.#selectOfferedContext(candidates[0]!.id)) return; }
    catch (error) { this.#identityError = failure(error); this.#message = `${notice} La sélection du contexte a échoué.`; this.#mode = "contexts"; this.#render(); return; }
    this.#message = { confirmation: notice }; this.#openView(followUp.destination);
  }
  #openConversation(sessionId: string, origin: ConversationOrigin) {
    if (this.#closed || this.#mode !== origin.view || !this.#canSessionMessage()) return;
    this.#conversationOrigin = origin;
    this.#openView("sessions", sessionId);
  }
  #returnFromConversation() {
    const origin = this.#conversationOrigin;
    if (!origin || this.#mode !== "sessions") return;
    if (origin.view === "supervision") this.#pendingSupervisionDetail = { kind: "worker", id: origin.workerId, returnTo: "conversation" };
    this.#openView(origin.view, undefined, origin);
  }
  #openSessionJournal(sessionId: string, origin: JournalOrigin) {
    if (this.#closed || this.#mode !== origin.view || !this.#canJournal()) return;
    this.#journalPreferences = { ...defaultJournalPreferences(), resource: { kind: "session", resource_id: sessionId } };
    this.#journalOrigin = origin;
    this.#openView("journal");
  }
  #returnFromJournal() {
    const origin = this.#journalOrigin;
    if (!origin || this.#mode !== "journal") return;
    if (origin.view === "supervision" && origin.workerId) this.#pendingSupervisionDetail = { kind: "worker", id: origin.workerId, returnTo: "journal" };
    if (origin.view === "sessions") this.#conversationOrigin = origin.conversationOrigin;
    this.#openView(origin.view, origin.view === "sessions" ? origin.sessionId : undefined, origin);
  }
  #openJournal() {
    const context = this.#context; if (!context) return;
    this.#closeJournal();
    const journal: JournalView = new JournalView({ reads: this.#api, context, preferences: this.#journalPreferences, onReviewAccess: () => this.#openView("contexts"),
      onReadStateChange: () => this.#updateRefreshState(),
      openWorkers: this.#canWorkers() ? (sessionId) => {
        // Only the worker filter is replaced: the refresh period and the other choices of the person stay.
        this.#supervisionPreferences = { ...this.#supervisionPreferences, fleet: { ...defaultFleetFilter(), text: sessionId }, rendered: RENDER_STEP }; this.#openView("supervision");
      } : null });
    this.#journal = journal; journal.start();
  }
  #stopViewReads() {
    this.#generation++; this.#selectionGeneration++; this.#scope.abort(); this.#scope = new AbortController();
    this.#selectionAbort.abort(); this.#selectionAbort = new AbortController();
    this.#exportAbort.abort(); this.#detailAbort.abort(); this.#detailGeneration++;
    this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null;
    if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl); this.#downloadUrl = null;
    this.#exporting = false; this.#exportMessage = ""; this.#exportPages = 0; this.#exportBytes = 0;
  }
  #openView(mode: DashboardMode, conversationSessionId?: string, returning?: JournalOrigin | ConversationOrigin) {
    if (this.#delegatedChange.phase === "sending") return;
    if (mode !== "journal") this.#journalOrigin = null;
    if (mode !== "sessions" || !conversationSessionId) this.#conversationOrigin = null;
    const previousMode = this.#mode;
    // One view owns server data at a time: leaving the unified view aborts its reads and drops its rows.
    if (mode !== "supervision" && this.#mode === "supervision") this.#closeSupervision();
    if (mode !== "journal" && this.#mode === "journal") this.#closeJournal();
    if (mode !== "sessions" && this.#mode === "sessions") this.#sessionConversation?.suspend();
    if (mode !== this.#mode) this.#closeEditor();
    if (mode !== "overview" && this.#mode === "overview") this.#closeOverview();
    // The sessions journeys stay mounted across navigation within the same context: an in-flight or unknown send keeps
    // its stable operation identifier so a lost response is reconciled by replay, never by a second Submit. They are
    // withdrawn only when the context is purged (#closeSessions).
    if (this.#admin && mode !== this.#admin.mode) this.#closeAdmin();
    if (mode !== "brokers") this.#pendingBroker = null;
    if (mode === "overview" && this.#overviewState()) {
      if (this.#mode !== mode || this.#overviewState() === "view" && !this.#overview) {
        this.#stopViewReads(); this.#resources = readState(); this.#events = readState(); this.#selection = null;
        this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode; this.#openOverview();
      } else void this.#overview?.refresh();
      this.#streamStatus = this.#overview ? "Synthèse · instantanés ponctuels" : "Synthèse indisponible pour ce contexte";
    } else if (isAdminMode(mode) && this.#adminState(mode)) {
      if (this.#mode !== mode || this.#adminState(mode) === "view" && !this.#admin) {
        this.#stopViewReads(); this.#resources = readState(); this.#events = readState(); this.#selection = null;
        this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode; this.#openAdmin(mode);
      } else void this.#admin?.view.refresh();
      this.#streamStatus = this.#admin ? "Administration · lectures ponctuelles" : "Lecture indisponible pour ce contexte";
    } else if (mode === "journal" && this.#canJournal()) {
      if (this.#mode !== mode || !this.#journal) {
        this.#stopViewReads(); this.#resources = readState(); this.#events = readState(); this.#selection = null;
        this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode; this.#openJournal();
      } else void this.#journal.reload();
      this.#streamStatus = this.#journalStatus();
    } else if (mode === "supervision" && this.#canSupervise()) {
      if (this.#mode !== mode || !this.#supervision) {
        this.#stopViewReads(); this.#resources = readState(); this.#events = readState(); this.#selection = null;
        this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode; this.#openSupervision();
      } else void this.#supervision.refresh();
      this.#streamStatus = "Supervision · lectures ponctuelles";
    } else if (mode === "sessions" && this.#canSessions()) {
      if (this.#mode !== mode || !this.#sessionsPage) {
        this.#stopViewReads(); this.#resources = readState(); this.#events = readState(); this.#selection = null;
        this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode; this.#openSessions();
      } else void this.#sessionLaunch?.refresh();
      if (conversationSessionId) {
        const view = this.#sessionConversation;
        void view?.selectSession(conversationSessionId).then(() => {
          if (returning?.view === "sessions" && this.#mode === "sessions" && this.#sessionConversation === view &&
              document.activeElement === this.#page?.querySelector("h1")) {
            view.element.querySelector<HTMLElement>('[data-focus-key="sc-open-journal"]')?.focus();
          }
        });
      }
      else void this.#sessionConversation?.refresh();
      this.#streamStatus = "Sessions · préparation, lancement et consigne";
    } else if (mode === "contexts") {
      const keepChange = this.#delegatedChange.phase === "unknown";
      this.#api.clearContext(); this.#purgeContext(keepChange); this.#mode = mode;
      if (keepChange) this.#message = DELEGATED_OUTCOME_UNKNOWN;
      if (!this.#api.readBudgetStopped) void this.#loadIdentity();
    } else if (mode === "workers" && this.#canWorkers()) {
      if (this.#mode !== mode) {
        this.#stopViewReads(); this.#resources = readState(); this.#events = readState(); this.#selection = null;
        this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode;
      }
      this.#streamStatus = "Registre · lectures ponctuelles";
      if (returning?.view === "workers") {
        Object.assign(this.#workers, returning.position);
        const state = this.#workers;
        void this.#loadWorkers().then(() => {
          const item = state.value?.items.find((row) => row.worker_id === returning.workerId);
          if (item && this.#mode === "workers" && this.#workers === state && !state.stale &&
              document.activeElement === this.#page?.querySelector("h1")) {
            this.#page.querySelector<HTMLElement>(`[data-focus-key="human-worker-${item.worker_id}"]`)?.focus();
            this.#showWorker(item);
            this.#dialog?.querySelector<HTMLElement>('[data-focus-key="worker-session-journal"]')?.focus();
          }
        });
      } else this.#refreshActive(false);
    } else if (mode === "brokers" && this.#canBrokers()) {
      if (this.#mode !== mode) {
        this.#stopViewReads(); this.#resources = readState(); this.#events = readState(); this.#selection = null;
        this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode;
      }
      this.#streamStatus = "Registre · sans flux temps réel"; this.#refreshActive(false);
    } else if (mode === "resources" && this.#canResources()) {
      this.#stopViewReads(); this.#purgeBrokers(); this.#purgeWorkers(); this.#mode = mode; this.#resources = readState();
      this.#resourceKindFilter = "all"; this.#events = readState(); this.#selection = null;
      this.#streamStatus = "Ressources · lectures ponctuelles";
      if (returning?.view === "resources") {
        const state = this.#resources;
        Object.assign(state, returning.position);
        void this.#loadResources().then(() => {
          if (this.#mode === "resources" && this.#resources === state && document.activeElement === this.#page?.querySelector("h1")) {
            this.#focusRegistryAction(`resource-conversation-${returning.sessionId}`, "registry-server-input");
          }
        });
      } else this.#refreshActive(false);
    } else if (mode === "events" && this.#selection && this.#canEvents()) {
      this.#mode = mode; this.#streamStatus = "Événements · lectures ponctuelles"; this.#refreshActive(false);
    }
    this.#render();
    const heading = this.#page?.querySelector<HTMLElement>("h1");
    if (heading) {
      const toolbar = this.#root.querySelector<HTMLElement>(".human-toolbar");
      const minTop = (toolbar?.getBoundingClientRect?.().bottom ?? 0) + 12;
      const rect = heading.getBoundingClientRect?.();
      const occluded = !!rect && (rect.top < minTop || rect.bottom > (globalThis.innerHeight || 0));
      if (this.#mode !== previousMode || occluded) {
        if (typeof globalThis.scrollTo === "function" && rect) {
          globalThis.scrollTo({ top: Math.max(0, (globalThis.scrollY || 0) + rect.top - minTop), behavior: "instant" });
        } else {
          heading.scrollIntoView?.({ block: "start" });
        }
      }
      heading.focus({ preventScroll: true });
    }
  }
  #focusRegistryAction(key: string, fallback: string) {
    const commands = [...this.#page?.querySelectorAll<HTMLElement>("[data-focus-key]") ?? []];
    const visible = (focusKey: string) => commands.find((node) => node.dataset.focusKey === focusKey &&
      !node.matches(":disabled") && !node.closest("[hidden], [inert]") && node.getClientRects().length > 0);
    (visible(key) ?? visible(fallback) ?? this.#page?.querySelector<HTMLElement>("h1"))?.focus({ preventScroll: true });
  }
  #focusHeading() { this.#page?.querySelector<HTMLElement>("h1")?.focus({ preventScroll: true }); }
  /** Scrolls the alert notice cleanly below the fixed bars and moves keyboard focus to it when visible. */
  #revealNotice() {
    if (typeof globalThis.scrollTo === "function") {
      globalThis.scrollTo({ top: 0, behavior: "instant" });
    }
    if (this.#notice && !this.#notice.hidden && this.#message) {
      this.#notice.scrollIntoView?.({ block: "nearest" });
      this.#notice.focus({ preventScroll: true });
    } else {
      this.#focusHeading();
    }
  }
  #updateExpiryLabel() {
    if (!this.#expiryLabel) return;
    if (!this.#context) {
      this.#expiryLabel.hidden = true;
      this.#expiryLabel.textContent = "";
      delete this.#expiryLabel.dataset.urgent;
      if (this.#ttlDot) delete this.#ttlDot.dataset.state;
      return;
    }
    const status = formatContextRemaining(this.#context.expires_at, Date.now());
    this.#expiryLabel.hidden = false;
    this.#expiryLabel.textContent = status.label;
    this.#expiryLabel.dataset.urgent = String(status.urgent);
    if (this.#ttlDot) {
      this.#ttlDot.dataset.state = status.expired ? "expired" : status.urgent ? "urgent" : "active";
    }
  }
  #startExpiryTick() {
    clearInterval(this.#expiryTick);
    this.#expiryTick = undefined;
    if (!this.#context || this.#closed) return;
    this.#expiryTick = setInterval(() => {
      if (this.#closed || !this.#context) { clearInterval(this.#expiryTick); this.#expiryTick = undefined; return; }
      this.#updateExpiryLabel();
    }, 1000);
  }
  #refreshActive(automatic: boolean) {
    if (this.#closed || this.#api.readBudgetStopped || automatic && document.visibilityState !== "visible") return;
    // The unified view runs its own bounded cycle; only an explicit action reads from here.
    if (this.#mode === "supervision") { if (!automatic) void this.#supervision?.refresh(); return; }
    if (this.#mode === "journal") { if (!automatic) void this.#journal?.reload(); return; }
    if (this.#mode === "overview") { if (!automatic) void this.#overview?.refresh(); return; }
    if (this.#mode === "sessions") { if (!automatic) { void this.#sessionLaunch?.refresh(); void this.#sessionConversation?.refresh(); } return; }
    if (isAdminMode(this.#mode)) { if (!automatic) void this.#admin?.view.refresh(); return; }
    if (this.#mode === "workers" && this.#canWorkers() && !this.#workerForbidden) void this.#loadWorkers(undefined, undefined, automatic);
    else if (this.#mode === "brokers" && this.#canBrokers() && !this.#brokerForbidden) void this.#loadBrokers(undefined, undefined, automatic);
    else if (this.#mode === "resources" && this.#canResources()) void this.#loadResources();
    else if (this.#mode === "events" && this.#selection && this.#canEvents()) void this.#loadEvents();
  }
  #refreshReading() {
    return this.#identityLoading || this.#delegatedChange.phase === "sending" ||
      this.#mode === "workers" && this.#workers.loading || this.#mode === "brokers" && this.#brokers.loading ||
      this.#mode === "supervision" && this.#supervision?.reading === true ||
      this.#mode === "journal" && this.#journal?.reading === true || this.#mode === "overview" && this.#overview?.reading === true ||
      this.#mode === "sessions" && (this.#sessionLaunch?.reading === true || this.#sessionConversation?.reading === true) ||
      isAdminMode(this.#mode) && this.#admin?.view.reading === true;
  }
  #updateRefreshState() {
    const refresh = this.#navigation?.querySelector<HTMLButtonElement>('[data-focus-key="human-refresh"]');
    if (refresh) refresh.setAttribute("aria-disabled", String(refresh.disabled || this.#refreshReading()));
  }
  #labelForMode(mode: DashboardMode): string {
    return ({
      contexts: "Contextes", overview: this.#context?.mode === "administration" ? "Vue 360°" : "Mon espace",
      memberships: "Utilisateurs", usage: "Quotas et usage", configuration: "Configuration",
      supervision: "Supervision", journal: "Journal", sessions: "Sessions",
      resources: "Ressources", events: "Événements", brokers: "Brokers", workers: "Workers",
    })[mode];
  }
  #paletteItems(): CommandPaletteItem[] {
    const changeSending = this.#delegatedChange.phase === "sending";
    const items: CommandPaletteItem[] = [];
    const addNav = (mode: DashboardMode, group: CommandGroup, disabled = false) => {
      items.push({
        id: `nav-${mode}`,
        label: this.#labelForMode(mode),
        group,
        glyph: NAV_ICON[mode],
        active: this.#mode === mode,
        disabled: changeSending || disabled,
        keywords: NAV_KEYWORDS[mode],
        run: () => this.#openView(mode),
      });
    };
    if (this.#overviewState()) addNav("overview", "Pilotage");
    if (this.#canSupervise()) addNav("supervision", "Pilotage");
    if (this.#canJournal()) addNav("journal", "Pilotage");
    if (this.#canSessions()) addNav("sessions", "Pilotage");
    if (this.#canResources()) addNav("resources", "Registres");
    if (this.#canBrokers()) addNav("brokers", "Registres");
    if (this.#canWorkers()) addNav("workers", "Registres");
    for (const mode of ADMIN_MODES) {
      if (this.#adminState(mode)) addNav(mode, "Admin");
    }
    const refreshBlocked = this.#api.readBudgetStopped || this.#mode === "brokers" && this.#brokerForbidden || this.#mode === "workers" && this.#workerForbidden;
    items.push({
      id: "action-refresh",
      label: "Actualiser la vue",
      group: "Actions",
      glyph: "refresh",
      disabled: refreshBlocked || this.#refreshReading(),
      keywords: "rafraichir relire synchroniser",
      run: () => {
        if (this.#refreshReading()) return;
        if (this.#mode === "contexts") void this.#loadIdentity();
        else this.#refreshActive(false);
      },
    });
    items.push({
      id: "action-theme",
      label: "Basculer le thème clair / sombre",
      group: "Actions",
      glyph: "sun",
      keywords: "mode sombre clair apparence couleur",
      run: () => { this.#themeBtn?.click(); },
    });
    items.push({
      id: "action-contexts",
      label: "Changer de contexte",
      group: "Actions",
      glyph: "contexts",
      active: this.#mode === "contexts",
      disabled: changeSending,
      keywords: "tenant organisation portee contexte",
      run: () => this.#openView("contexts"),
    });
    return items;
  }
  #shell() {
    const logout = action("Se déconnecter", "human-logout", () => this.logout());
    logout.classList.add("header-logout"); logout.replaceChildren(icon("logout"), el("span", "", "Se déconnecter")); logout.setAttribute("aria-label", "Se déconnecter");
    this.#themeBtn = this.#chrome.themeButton();
    const cmdTrigger = el("button", "cmd-trigger",
      icon("search"),
      el("span", "cmd-trigger-label", "Rechercher"),
      el("kbd", "cmd-kbd", "⌘K"));
    cmdTrigger.type = "button";
    cmdTrigger.dataset.focusKey = "human-cmd-palette";
    cmdTrigger.setAttribute("aria-label", "Ouvrir la palette de commandes (⌘K)");
    cmdTrigger.addEventListener("click", () => this.#palette?.open());

    this.#ttlDot = el("span", "header-ttl-dot");
    this.#ttlDot.setAttribute("aria-hidden", "true");
    this.#scopeLabel = el("strong", "authenticated-scope", bdi(this.#identity?.display_name ?? "Compte personnel"));
    this.#contextPill = el("button", "header-context-pill", this.#ttlDot, this.#scopeLabel);
    this.#contextPill.type = "button";
    this.#contextPill.dataset.focusKey = "human-context-pill";
    this.#contextPill.setAttribute("aria-label", "Changer de contexte actif");
    this.#contextPill.addEventListener("click", () => {
      if (this.#context && this.#delegatedChange.phase !== "sending") this.#openView("contexts");
    });

    this.#orgLabel = el("span", "human-org-pill");
    this.#orgLabel.hidden = true;
    this.#expiryLabel = el("span", "human-context-expiry mono");
    this.#expiryLabel.hidden = true;
    const streamDot = el("span", "status-dot");
    streamDot.setAttribute("aria-hidden", "true");
    this.#streamText = el("span", "", "Aucun contexte sélectionné");
    this.#streamLabel = el("span", "stream-pill", streamDot, this.#streamText);
    this.#navigation = el("nav", "human-toolbar");
    const select = el("select", "human-route-select");
    select.setAttribute("aria-label", "Changer de page");
    select.dataset.focusKey = "human-page-select";
    const open = button("Ouvrir", "button route-open", () => {
      // Both navigation controls use the same rendered destinations and disabled states.
      const tab = Array.from(this.#navigation?.querySelectorAll<HTMLButtonElement>(".human-tab") ?? [])
        .find((item) => item.value === select.value);
      if (tab && !tab.disabled && tab.getAttribute("aria-current") !== "page") tab.click();
    });
    open.replaceChildren(icon("arrow"));
    open.title = "Ouvrir la page sélectionnée";
    open.setAttribute("aria-label", open.title);
    select.addEventListener("change", () => { open.disabled = select.disabled || select.value === this.#mode; });
    open.dataset.focusKey = "human-page-open";
    this.#pageSelect = select;
    this.#navigation.append(el("div", "human-page-picker", select, open));
    this.#notice = el("div", "notice"); this.#notice.setAttribute("role", "alert"); this.#notice.tabIndex = -1;
    this.#page = el("main", "page human-page"); this.#page.id = "human-content"; this.#page.tabIndex = -1;
    const skip = el("a", "skip-link", "Aller au contenu"); skip.href = "#human-content";
    this.#root.replaceChildren(skip, el("div", "app-shell human-shell",
      el("header", "topbar", el("div", "header-inner", this.#chrome.brand(),
        el("div", "header-scope", this.#contextPill,
          el("div", "header-scope-meta", this.#streamLabel, this.#orgLabel, this.#expiryLabel)),
        el("div", "topbar-actions", cmdTrigger, this.#themeBtn, logout))),
      this.#navigation, el("div", "main-shell", this.#notice, this.#page)));
    this.#palette?.destroy();
    this.#palette = new CommandPalette({ container: this.#root, getItems: () => this.#paletteItems() });
  }
  #render() {
    if (this.#closed || !this.#page || !this.#notice || !this.#navigation) return;
    const focusScope = this.#navigation.contains(document.activeElement) ? this.#navigation :
      this.#page.contains(document.activeElement) ? this.#page : null;
    const active = focusScope ? document.activeElement as HTMLElement : null;
    const key = active?.dataset.focusKey;
    const search = key === "human-register-search" ? active as HTMLInputElement : null;
    const range = search && search.selectionStart != null && search.selectionEnd != null
      ? [search.selectionStart, search.selectionEnd] as const : null;
    const changeSending = this.#delegatedChange.phase === "sending";
    this.#scopeLabel!.replaceChildren(
      bdi(this.#identity?.display_name ?? "Compte personnel"),
      this.#context ? ` · ${modeName(this.#context)} · ${this.#context.tenant_id}` : "",
    );
    if (this.#contextPill) {
      this.#contextPill.disabled = !this.#context || changeSending;
      this.#contextPill.title = this.#context ? "Cliquer pour changer de contexte actif" : "Sélectionnez un contexte ci-dessous";
    }
    if (this.#orgLabel) {
      if (this.#context) {
        this.#orgLabel.hidden = false;
        this.#orgLabel.replaceChildren(
          icon("shield"),
          this.#identity?.authentication.method === "oidc_access_token" ? "OIDC · " : "Local · ",
          bdi(this.#context.organization_scope),
        );
      } else {
        this.#orgLabel.hidden = true;
        this.#orgLabel.replaceChildren();
      }
    }
    const readStatus = this.#api.readBudgetStopped ? "Lecture automatique suspendue" : this.#streamStatus;
    this.#streamText!.textContent = this.#context ? readStatus : "Aucun contexte sélectionné";
    this.#streamLabel!.dataset.stream = this.#api.readBudgetStopped ? "retrying" :
      this.#context && this.#mode === "journal" ? "live" : "idle";
    this.#navigation.setAttribute("aria-label", this.#context?.mode === "administration" ? "Espace d’administration" :
      this.#context ? "Espace personnel" : "Choix du contexte");
    this.#updateExpiryLabel();
    const titleMap: Record<DashboardMode, string> = {
      contexts: "Choisir un contexte · ai-guard",
      overview: this.#context?.mode === "administration" ? "Vue 360° · ai-guard" : "Mon espace · ai-guard",
      memberships: "Utilisateurs · ai-guard",
      usage: "Quotas et usage · ai-guard",
      configuration: "Configuration · ai-guard",
      supervision: "Supervision · ai-guard",
      journal: "Journal · ai-guard",
      sessions: "Sessions · ai-guard",
      resources: "Ressources · ai-guard",
      events: "Événements · ai-guard",
      brokers: "Brokers · ai-guard",
      workers: "Workers · ai-guard",
    };
    document.title = titleMap[this.#mode];
    const notice = this.#message;
    const confirmed = typeof notice !== "string";
    const message = confirmed ? notice.confirmation : notice;
    const role = confirmed ? "status" : "alert";
    if (this.#notice.getAttribute("role") !== role) {
      this.#notice.className = confirmed ? "notice notice-success" : "notice";
      this.#notice.setAttribute("role", role);
    }
    this.#notice.hidden = !message;
    if (this.#notice.textContent !== message) this.#notice.textContent = message;
    // Grouped navigation: Contextes | Pilotage | Registres | Admin. No permanently disabled Événements tab.
    const rawGroups: DashboardMode[][] = [
      ["contexts"],
      [...(this.#overviewState() ? ["overview" as const] : []), ...(this.#canSupervise() ? ["supervision" as const] : []), ...(this.#canJournal() ? ["journal" as const] : []), ...(this.#canSessions() ? ["sessions" as const] : [])],
      ["resources", ...(this.#canBrokers() ? ["brokers" as const] : []), ...(this.#canWorkers() ? ["workers" as const] : [])],
      ADMIN_MODES.filter((mode) => this.#adminState(mode)),
    ];
    const groups = rawGroups.filter((group) => group.length > 0);
    const nav: HTMLButtonElement[] = [];
    const navChildren: HTMLElement[] = [];
    groups.forEach((group, groupIndex) => {
      if (groupIndex > 0) {
        const sep = el("span", "human-nav-sep");
        sep.setAttribute("aria-hidden", "true");
        navChildren.push(sep);
      }
      for (const mode of group) {
        const label = this.#labelForMode(mode);
        const node = button(label, "button human-tab", () => this.#openView(mode), NAV_ICON[mode]);
        node.dataset.focusKey = `human-nav-${mode}`;
        node.disabled = changeSending || mode === "resources" && !this.#canResources();
        node.value = mode;
        if (mode === this.#mode) node.setAttribute("aria-current", "page");
        nav.push(node);
        navChildren.push(node);
      }
    });
    // The destination row may scroll sideways: keep the user's position, bring a newly opened destination into
    // view, and bring into view whichever destination takes the keyboard focus.
    const scrolled = this.#navigation.querySelector<HTMLElement>(".human-nav")?.scrollLeft ?? 0;
    const row = el("div", "human-nav", ...navChildren);
    row.addEventListener("focusin", (event) => { if (event.target instanceof HTMLElement) event.target.scrollIntoView({ block: "nearest", inline: "nearest" }); });
    row.addEventListener("scroll", () => this.#markNavigation(), { passive: true });
    // While the accesses or the unified view are read, « Actualiser » stays focusable: unavailable, it ignores
    // activation and keeps the focus, so that the same key asks again once that read ended.
    const refresh = button("Actualiser", "button button-secondary", () => {
      if (this.#refreshReading()) return;
      if (this.#mode === "contexts") void this.#loadIdentity();
      else this.#refreshActive(false);
    }, "refresh");
    refresh.dataset.focusKey = "human-refresh";
    refresh.disabled = this.#api.readBudgetStopped || this.#mode === "brokers" && this.#brokerForbidden || this.#mode === "workers" && this.#workerForbidden;
    refresh.setAttribute("aria-disabled", String(refresh.disabled || this.#refreshReading()));
    const select = this.#pageSelect!;
    const optionState = JSON.stringify(nav.map((tab) => [tab.value, tab.textContent, tab.disabled]));
    const changed = select.dataset.options !== optionState;
    if (changed) {
      select.replaceChildren(...nav.map((tab) => {
        const option = el("option", "", tab.textContent);
        option.value = tab.value;
        option.disabled = tab.disabled;
        return option;
      }));
      select.dataset.options = optionState;
    }
    const pickerMode = this.#mode === "events" ? "resources" : this.#mode;
    if (changed || this.#navigation.dataset.mode !== this.#mode) select.value = pickerMode;
    select.disabled = changeSending || nav.every((tab) => tab.disabled || tab.getAttribute("aria-current") === "page");
    // Preserve the native picker when other data in the active view refreshes.
    const picker = select.parentElement!;
    picker.querySelector<HTMLButtonElement>("button")!.disabled = select.disabled || select.value === this.#mode;
    while (picker.nextElementSibling) picker.nextElementSibling.remove();
    this.#navigation.append(row, refresh);
    row.scrollLeft = scrolled;
    if (this.#navigation.dataset.mode !== this.#mode) row.querySelector<HTMLElement>('[aria-current="page"]')?.scrollIntoView({ block: "nearest", inline: "nearest" });
    this.#navigation.dataset.mode = this.#mode; this.#markNavigation();
    const heading = el("h1", "", { contexts: "Choisir un contexte.", overview: this.#context?.mode === "administration" ? "Vue 360° du tenant." : "Mon espace.",
      memberships: "Utilisateurs de l’organisation.", usage: "Quotas et usage du tenant.", configuration: "Configuration effective.", supervision: this.#context?.mode === "administration" ? "Supervision du tenant." : "Supervision de mon espace.", journal: "Journal d’audit.", sessions: "Sessions.", resources: "Ressources autorisées.", events: "Événements autorisés.", brokers: "Brokers enregistrés du tenant.", workers: "Workers enregistrés du tenant." }[this.#mode]);
    heading.tabIndex = -1;
    const breadcrumb = this.#mode === "events" && this.#selection
      ? el("p", "human-breadcrumb", `Ressources / ${kindName[this.#selection.item.resource.kind]} ${shortRef(this.#selection.item.resource.resource_id)}`)
      : null;
    const descriptions: Partial<Record<DashboardMode, string>> = {
      brokers: "Présences et baux évalués par le contrôle.",
      workers: "Réservations du tenant et dernières observations du runtime.",
      usage: "Quotas réservés et allocations terminales observées, hors facturation.",
    };
    const description = descriptions[this.#mode];
    const origin = this.#mode === "journal" ? this.#journalOrigin : null;
    const conversationOrigin = this.#mode === "sessions" ? this.#conversationOrigin : null;
    const sections = [el("div", "page-heading", breadcrumb, heading, description ? el("p", "page-description", description) : null,
      origin ? action(origin.view === "sessions" ? "Revenir au canal" : origin.view === "workers" ? "Revenir au worker" : "Revenir à la supervision",
        "journal-return", () => this.#returnFromJournal()) : null,
      conversationOrigin ? action(conversationOrigin.view === "resources" ? "Revenir aux ressources" : "Revenir au worker en supervision",
        "conversation-return", () => this.#returnFromConversation()) : null),
      this.#renderDelegatedRecovery() ?? "",
      ...(this.#api.readBudgetStopped ? [el("div", "control-error human-budget-stop", el("p", "", "Lecture automatique suspendue : budget durable de lecture atteint. Contactez l’opérateur ; changer de vue ou de contexte ne réinitialise pas ce budget."),
        action("Relire après intervention de l’opérateur", "human-operator-retry", () => {
          if (this.#delegatedChange.phase === "sending") return;
          this.#api.allowReadAfterOperatorAction();
          void this.#refreshAfterOperatorAction();
        }, changeSending || this.#identityLoading || this.#brokers.loading || this.#workers.loading || this.#resources.loading || this.#events.loading))] : []),
      this.#mode === "supervision" || this.#mode === "journal" || this.#mode === "sessions" ? "" : this.#mode === "overview" ? (this.#overview ? "" : this.#renderUnavailable("Synthèse indisponible pour ce contexte", ["summary_read"], "human-overview-access")) :
        isAdminMode(this.#mode) ? (this.#admin ? "" : this.#renderUnavailable({ memberships: "Utilisateurs indisponibles pour ce contexte", usage: "Quotas et usage indisponibles pour ce contexte",
          configuration: "Configuration indisponible pour ce contexte" }[this.#mode], ADMIN_DESTINATIONS[this.#mode], `human-${this.#mode}-access`)) : this.#mode === "contexts" ? this.#renderContexts() : this.#mode === "resources" ? this.#renderResources() : this.#mode === "brokers" ? this.#renderBrokers() : this.#mode === "workers" ? this.#renderWorkers() : this.#renderEvents()];
    const live = this.#mode === "supervision" ? this.#supervision?.element : this.#mode === "journal" ? this.#journal?.element :
      this.#mode === "overview" ? this.#overview?.element : this.#mode === "sessions" ? this.#sessionsPage ?? undefined : isAdminMode(this.#mode) ? this.#admin?.view.element : undefined;
    if (live && live.parentElement === this.#page) {
      // The unified view keeps its own element across dashboard renders, so typed filters keep focus and caret.
      while (this.#page.firstChild && this.#page.firstChild !== live) this.#page.firstChild.remove();
      live.before(...sections.filter((node): node is HTMLElement => typeof node !== "string"));
    } else this.#page.replaceChildren(...sections, ...(live ? [live] : []));
    if (this.#focusResume) {
      const resume = this.#page.querySelector<HTMLElement>('[data-focus-key="human-resume"]:not(:disabled)');
      if (resume) { this.#focusResume = false; resume.focus({ preventScroll: true }); return; }
    }
    if (active?.isConnected && live?.contains(active)) return;
    if (active && focusScope) {
      const replacement = key ? [...focusScope.querySelectorAll<HTMLElement>("[data-focus-key]")]
        .find((node) => node.dataset.focusKey === key && node.isConnected && !node.matches(":disabled") &&
          !node.closest("[hidden], [inert]") && node.getClientRects().length > 0) : null;
      const fallback = focusScope === this.#navigation ? [this.#pageSelect,
        this.#navigation.querySelector<HTMLElement>('[aria-current="page"]:not(:disabled)')]
        .find((node) => node && !node.matches(":disabled") && node.getClientRects().length > 0) : null;
      (replacement ?? fallback ?? heading).focus({ preventScroll: true });
      if (range && replacement) (replacement as HTMLInputElement).setSelectionRange(...range);
    }
  }
  async #refreshAfterOperatorAction() {
    // The stop notice of the dashboard follows the budget of the client: render again once the read settled.
    if (this.#mode === "supervision" && this.#supervision) { await this.#supervision.refresh(); this.#render(); return; }
    if (this.#mode === "journal" && this.#journal) { await this.#journal.reload(); this.#render(); return; }
    // Without a served summary there is nothing to read again here: only the accesses, which may now serve it.
    if (this.#mode === "overview") { if (this.#overview) await this.#overview.refresh(); else await this.#loadIdentity(true); this.#render(); return; }
    if (this.#mode === "sessions") { await this.#sessionLaunch?.refresh(); await this.#sessionConversation?.refresh(); this.#render(); return; }
    if (isAdminMode(this.#mode)) { if (this.#admin) await this.#admin.view.refresh(); else await this.#loadIdentity(true); this.#render(); return; }
    if (this.#mode === "workers" && this.#canWorkers() && !this.#workerForbidden) {
      await this.#loadWorkers(undefined, undefined, false, true); return;
    }
    if (this.#mode === "brokers" && this.#canBrokers() && !this.#brokerForbidden) {
      await this.#loadBrokers(undefined, undefined, false, true); return;
    }
    const mode = this.#mode;
    const success = mode === "resources" && this.#canResources() ? await this.#loadResources(undefined, undefined, true) :
      mode === "events" && this.#selection && this.#canEvents() ? await this.#loadEvents(undefined, undefined, true) : null;
    if (success !== null || this.#closed) return;
    // A refused destination must regain a current offered context before another page read.
    this.#api.clearContext(); this.#purgeContext(this.#delegatedChange.phase === "unknown");
    this.#mode = "contexts"; this.#render();
    await this.#loadIdentity(true);
  }
  async #loadIdentity(operatorRetry = false): Promise<boolean | undefined> {
    if (this.#closed || this.#identityLoading || this.#api.readBudgetStopped && !operatorRetry ||
        this.#mode === "contexts" && this.#delegatedChange.phase === "sending") return;
    this.#delegatedChange.withdrawOffer();
    this.#identityLoading = true; this.#render(); const generation = this.#generation; const read = ++this.#identitySequence;
    let abandoned = false;
    try {
      const identity = await this.#api.identity();
      if (this.#closed || generation !== this.#generation && this.#context) return;
      if (generation !== this.#generation && this.#identityOffersWithdrawn) throw new HumanSuperseded();
      if (this.#identityError && this.#message === IDENTITY_REVALIDATION_FAILED + this.#identityError) this.#message = "";
      this.#identity = identity; this.#identityError = ""; this.#identityOffersWithdrawn = false;
      const review = this.#delegatedChange.revalidate(identity, Date.now());
      if (review === "withdrawn") this.#message = DELEGATED_ACCESS_CHANGED;
      else if (review === "identity_changed") this.#message = "";
      this.#evaluateResume();
      const offer = this.#delegatedChange.offer(Date.now());
      if (offer) {
        clearTimeout(this.#offerTimer);
        this.#offerTimer = setTimeout(() => this.#render(), Math.max(0, Date.parse(offer.expiresAt) - Date.now()) + 25);
      }
      return true;
    } catch (error) {
      // Losing the context aborts the reads in flight, this one included: an abort or a superseded read after a purge is not a failure to report.
      abandoned = error instanceof HumanSuperseded || generation !== this.#generation;
      if (!this.#closed && !abandoned) {
        if (error instanceof HumanApiError && error.status === 503) this.#delegatedChange.noteUnavailable();
        if (error instanceof HumanApiError && error.status === 403) {
          this.#api.clearContext(); this.#purgeContext(); this.#mode = "contexts";
          this.#identityError = failure(error); this.#message = "Revalidation des accès refusée. Les données du contexte ont été retirées ; relisez vos accès.";
        } else {
          this.#identityError = failure(error); this.#resources.stale = true; this.#events.stale = true; this.#brokers.stale = true; this.#workers.stale = true;
          this.#message = this.#context ? IDENTITY_REVALIDATION_FAILED + this.#identityError : this.#message;
        }
      }
      if (!abandoned) return false;
    }
    // Only the latest identity read owns the loading state: an abandoned one must not release it for its successor.
    // A read answered after the person opened another destination releases it too, or « Actualiser » and every later revalidation would stay blocked.
    finally { if (!this.#closed && read === this.#identitySequence) { this.#identityLoading = false; this.#render(); } }
    // Abandoned: the context was lost through another read while this one was in flight. When no later
    // identity read took over and no context is selected, the list of contexts would stay empty: read once more.
    return !this.#closed && read === this.#identitySequence && !this.#context && !this.#api.readBudgetStopped &&
      !this.#delegatedChange.unavailable ? this.#loadIdentity() : false;
  }
  #renderDelegatedRecovery() {
    const kind = this.#delegatedChange.kind;
    if (this.#delegatedChange.phase !== "unknown" || !kind) return null;
    const choosing = this.#mode === "contexts";
    const offer = choosing && !this.#identityLoading && !this.#api.readBudgetStopped ? this.#delegatedChange.offer(Date.now()) : null;
    const focusKey = `human-${kind}-recovery`;
    const title = kind === "grant" ? "Reprise du changement de partages" : "Reprise du changement d’appartenance";
    const status = el("section", "panel", el("h2", "", title),
      el("p", "", "Tant que cette reprise est en attente, les modifications des appartenances et des partages sont indisponibles."));
    if (!choosing) {
      status.append(action("Voir les contextes pour la reprise", `${focusKey}-contexts`, () => this.#openView("contexts")));
    } else if (!offer) {
      status.append(el("p", "", this.#delegatedChange.unavailable ?
        "Le contrôle ou son audit était indisponible. Un rafraîchissement des accès peut constater la remise en service. Si la panne persiste, contactez l’opérateur." :
        "Relisez vos accès pour vérifier si un contexte d’administration équivalent permet une reprise."));
      if (!this.#api.readBudgetStopped && !this.#identityError)
        status.append(action("Relire les accès", `${focusKey}-access`, () => { void this.#loadIdentity(); }, this.#identityLoading));
    } else {
      const revision = `Révision attendue ${offer.expectedRevision}`;
      status.append(el("p", "muted", "Votre confirmation renvoie la demande d’origine."));
      if (offer.kind === "grant") {
        status.append(el("p", "", `${revision} · Partages demandés ${offer.shareCount}`));
      } else {
        status.append(el("p", "", `${revision} · `, offer.active ? "Appartenance active" : "Appartenance désactivée"),
          el("p", "", `Capacités demandées — ${offer.capabilities.map((capability) => CAPABILITY_LABELS[capability]).join(", ") || "aucune"}`));
      }
      status.append(action(`Réessayer la même opération · tenant ${offer.tenant} · organisation ${isolateBidiText(offer.organization)}`,
        focusKey, () => { void this.#retryDelegatedChange(); }));
    }
    status.append(el("p", "muted", "L’abandon retire la reprise de cette session. Tout effet déjà enregistré par le contrôle est conservé."),
      action("Abandonner la reprise", `${focusKey}-abandon`, () => {
        if (this.#delegatedChange.abandon()) this.#withdrawDelegatedContext("Résultat de la demande précédente toujours inconnu");
      }));
    return status;
  }
  #selectOfferedContext(id: string) {
    const selected = this.#delegatedChange.selectContext(this.#identity?.principal, () => this.#api.selectContext(id));
    if (!selected) return null;
    const { context, keepChange } = selected;
    this.#purgeContext(keepChange); this.#context = context;
    this.#startExpiryTick();
    this.#message = keepChange ? DELEGATED_OUTCOME_UNKNOWN : "";
    return context;
  }
  #renderContexts() {
    const contexts = this.#identity?.contexts ?? [];
    const changeSending = this.#delegatedChange.phase === "sending";
    const contextChoiceDisabled = this.#identityLoading || changeSending;
    const complete = this.#identityOffersWithdrawn ? undefined : this.#identity?.contexts_complete;
    const partial = complete === false;
    const coverage = partial ? el("div", "control-status",
      badge("Liste des contextes partielle", "amber"),
      el("p", "", "Des sources sont indisponibles. D’autres contextes peuvent manquer."),
      action("Actualiser les contextes", "human-contexts-retry", () => { void this.#loadIdentity(); }, contextChoiceDisabled)) : null;
    coverage?.setAttribute("role", "status");
    const offer = this.#resume && this.#resumeOffer ? this.#resumeOffer : undefined;
    // The offer names what really happened, and stays usable after the offered context has itself expired.
    const lost = this.#resume?.cause === "session_rotated" ? "Votre session a été renouvelée et les données affichées ont été retirées." :
      "Contexte expiré. Les données affichées ont été retirées.";
    // An identity read temporarily prevents activation without moving focus.
    const resumed = this.#resume?.view === "journal" ? "le journal" :
      this.#resume?.view === "sessions" ? "les sessions" :
      this.#resume?.view === "overview" ? (offer?.mode === "administration" ? "la vue 360°" : "mon espace") : "la supervision";
    const confirm = offer ? action(`Reprendre ${resumed} · ${modeName(offer).toLowerCase()} · ${offer.tenant_id}`, "human-resume",
      () => { if (!this.#identityLoading) this.#acceptResume(); }, changeSending) : null;
    confirm?.setAttribute("aria-disabled", String(contextChoiceDisabled));
    const resume = offer ? el("div", "control-status human-resume",
      el("p", "", Date.parse(offer.expires_at) <= Date.now() ?
        `${lost} Le contexte proposé a aussi expiré. Confirmez pour relire vos accès. Si les droits correspondent, la vue et ses filtres seront rétablis.` :
        `${lost} Un nouveau contexte de mêmes droits est disponible. Confirmez pour rouvrir la vue avec vos filtres.`),
      confirm) : null;
    resume?.setAttribute("role", "status");
    const now = Date.now();
    const contextCard = (context: HumanContext, index: number) => {
      const remainingMs = Math.max(0, Date.parse(context.expires_at) - now);
      const ttlStatus = formatContextRemaining(context.expires_at, now);
      const clampedMs = BigInt(Math.min(300_000, Math.round(remainingMs)));
      const ttlLevel: ThresholdLevel = remainingMs <= 30_000 ? "danger" : remainingMs <= 90_000 ? "warn" : "normal";
      const ttlText = el("span", "human-context-expiry mono", ttlStatus.label);
      ttlText.dataset.urgent = String(ttlStatus.urgent);
      ttlText.title = `Valable jusqu’au ${formatDate(context.expires_at, true)}`;
      const matrix: [string, boolean][] = [
        ["Synthèse", destinationState(context, "summary_read") === "view"],
        ["Flotte", can(context, "workers_read") || can(context, "brokers_read")],
        ["Journal", supervisionAccess(context).journal],
        ["Sessions", sessionLaunchAvailable(context) || sessionMessageAvailable(context)],
      ];
      const dots = el("div", "human-context-dots", ...matrix.map(([label, on]) => {
        const d = el("span", "human-context-dot");
        d.dataset.on = String(on);
        d.setAttribute("aria-hidden", "true");
        const item = el("span", "human-context-dot-item", d, label);
        item.title = `${label} : ${on ? "accessible" : "non accordé"}`;
        return item;
      }));
      const caps = context.capabilities.map((cap) => CAPABILITY_LABELS[cap as keyof typeof CAPABILITY_LABELS] ?? cap);
      const openBtn = button(`Ouvrir ${modeName(context).toLowerCase()} · ${context.tenant_id}`, "button button-primary", () => {
        try {
          const selected = this.#selectOfferedContext(context.id);
          if (!selected) return;
          const landing = landingDestination(selected) ?? (this.#canSessionMessage() ? "sessions" : null);
          if (landing) this.#openView(landing);
          else { this.#mode = "contexts"; this.#message = "Ce contexte n’offre aucune opération de consultation disponible dans ce build. Faites vérifier vos accès."; this.#render(); }
        } catch (error) { this.#identityError = failure(error); this.#render(); }
      });
      openBtn.dataset.focusKey = `context-${index}`;
      openBtn.disabled = contextChoiceDisabled || ttlStatus.expired;
      return el("article", "panel human-context-card",
        el("div", "human-context-card-head",
          el("div", "",
            el("h2", "", `${modeName(context)} · ${context.tenant_id}`),
            el("p", "muted", "Organisation\u00a0: ", bdi(context.organization_scope))),
          badge(context.mode === "administration" ? "Admin" : "Personnel", context.mode === "administration" ? "blue" : "neutral")),
        el("div", "human-context-ttl",
          ttlText,
          fractionBar(ttlStatus.label, clampedMs, 300_000n, ttlLevel)),
        dots,
        registerDisclosure(context, `human-context-capabilities-${index}`,
          `${context.capabilities.length} capacité${context.capabilities.length > 1 ? "s" : ""}`, "",
          caps.length ? el("div", "human-cap-chips", ...caps.map((label) => badge(label))) : el("p", "muted", "Aucune capacité accordée.")),
        el("div", "human-context-actions",
          openBtn,
          supervisionAccess(context).any ? action(`Superviser ${modeName(context).toLowerCase()} · ${context.tenant_id}`, `context-supervise-${index}`, () => {
            try {
              if (this.#selectOfferedContext(context.id)) this.#openView("supervision");
            } catch (error) { this.#identityError = failure(error); this.#render(); }
          }, contextChoiceDisabled || ttlStatus.expired) : null));
    };
    return el("section", "human-contexts", resume,
      el("p", "muted", el("strong", "", this.#identity?.authentication.method === "oidc_access_token" ? "Compte OIDC" :
        this.#identity?.authentication.method === "local_credential" ? "Compte local" : "Identité"), " · ",
        bdi(this.#identity?.display_name ?? "Inconnue")),
      this.#identityLoading ? el("p", "control-status", "Lecture des accès…") : "",
      this.#identityError ? this.#error(this.#identityError, () => { void this.#loadIdentity(); }) : "",
      coverage,
      !this.#context && !contexts.length && complete === true && !this.#identityLoading && !this.#identityError ? empty("Aucun contexte autorisé", "Votre compte est authentifié mais aucun contexte actif n’est proposé. Faites vérifier vos appartenances par l’opérateur.") : "",
      el("div", "human-context-grid", ...contexts.map(contextCard)),
      registerDisclosure(this.#identity ?? contexts, "human-context-help", "Portée des accès et déconnexion", "human-register-help",
        el("p", "field-help", "La vue personnelle des workers reste à raccorder à une chaîne authentifiée d’initiation et de délégation. Une référence de session déclarée ne prouve pas la propriété humaine."),
        el("p", "field-help", "La déconnexion efface ce jeton de l’onglet. Sa révocation et ses permissions restent contrôlées côté serveur.")));
  }
  #error(message: string, retry: () => void) {
    const node = el("div", "control-error", icon("alert"), el("p", "", message), this.#api.readBudgetStopped ? null : action("Réessayer", "human-retry", retry));
    node.setAttribute("role", "alert"); return node;
  }
  #forbiddenError(message: string, focusKey: string) {
    const node = el("div", "control-error", el("p", "", message), action("Relire mes accès", focusKey, () => this.#openView("contexts")));
    node.setAttribute("role", "alert"); return node;
  }
  #status<T extends { read_receipt: { received_at: string } }>(state: ReadState<T>, formatTime: (value: string, detailed: boolean) => string = formatDate, evaluatedAt?: string) {
    const stale = state.stale || !!state.loadedAt && Date.now() - Date.parse(state.loadedAt) > 30000;
    const node = el("div", "control-status", badge(state.loading ? "Lecture en cours…" : state.error ? state.value ? "Données périmées · dernière lecture conservée" : "Données indisponibles" : stale ? "Données à actualiser" : state.value ? "Lecture réussie" : "Lecture requise", state.error || stale ? "amber" : "neutral"),
      el("span", "muted", evaluatedAt ? `Évaluation serveur : ${formatTime(evaluatedAt, true)}` : state.loadedAt ? `Lu le ${formatTime(state.loadedAt, true)}` : "Aucune lecture réussie"),
      state.value && !evaluatedAt ? el("span", "muted", `Reçu du contrôle : ${formatTime(state.value.read_receipt.received_at, true)}`) : null);
    node.setAttribute("role", "status"); return node;
  }
  #pagination<T extends { items: unknown[]; has_more: boolean; next_cursor: string | null }>(state: ReadState<T>, load: (cursor: string | null, history: (string | null)[]) => void, key = "human", label?: string) {
    const blocked = state.loading || this.#api.readBudgetStopped;
    const node = el("div", "table-footer control-pagination", el("span", "control-page-summary",
      state.value ? `${state.value.items.length} résultat(s) sur cette page · page ${state.history.length + 1}${state.value.has_more || state.history.length ? " · lecture partielle" : ""}` : "Sélection autorisée inconnue"),
      el("div", "control-page-actions",
        state.history.length || state.error ? action("Première page", `${key}-first`, () => load(null, []), blocked) : null,
        state.history.length ? action("Page précédente", `${key}-previous`, () => load(state.history.at(-1) ?? null, state.history.slice(0, -1)), blocked) : null,
        state.value?.next_cursor ? action("Page suivante", `${key}-next`, () => load(state.value?.next_cursor ?? null, [...state.history, state.cursor]), blocked || state.history.length >= 100) :
          state.value ? el("span", "muted", "Fin de cette sélection à cette lecture") : null));
    if (label) { node.setAttribute("role", "group"); node.setAttribute("aria-label", label); }
    return node;
  }
  #registrySearch(mode: "resources" | "workers" | "brokers", fieldLabel: string) {
    const current = () => mode === "resources" ? this.#resources : mode === "workers" ? this.#workers : this.#brokers;
    const state = current();
    return registrySearchControl(state.search, fieldLabel,
      () => this.#mode !== mode || current() !== state || state.loading || this.#api.readBudgetStopped, (query) => {
        if (state.search.applied !== query || state.cursor !== null) {
          state.query = ""; state.value = null; state.loadedAt = null; state.stale = false; state.error = "";
          this.#dialog?.close();
        }
        state.search.applied = query; state.cursor = null; state.history = [];
        if (mode === "resources") void this.#loadResources();
        else if (mode === "workers") void this.#loadWorkers();
        else void this.#loadBrokers();
      }).element;
  }
  async #loadBrokers(cursor = this.#brokers.cursor, history = this.#brokers.history, automatic = false, operatorRetry = false) {
    if (!this.#canBrokers() || this.#mode !== "brokers" || this.#closed || this.#brokers.loading || this.#brokerForbidden ||
      this.#api.readBudgetStopped && !operatorRetry || automatic && (document.visibilityState !== "visible" || Date.now() - this.#brokerLastLaunch < 30000)) return;
    const state = this.#brokers; const generation = this.#generation; const request = this.#brokerGeneration;
    let withdrawn: HTMLDialogElement | null = null;
    this.#brokerLastLaunch = Date.now(); state.loading = true; this.#render();
    try {
      const page = await this.#api.brokers(cursor, this.#brokerAbort.signal, undefined, state.search.applied);
      if (this.#closed || generation !== this.#generation || request !== this.#brokerGeneration || this.#mode !== "brokers" || !this.#canBrokers()) return;
      const open = this.#dialog; const row = page.items.find((item) => item.broker_id === open?.dataset.brokerId);
      // A heartbeat refresh keeps the dated detail and its focus. Remove it when its broker leaves the page
      // or its grant/incarnation/disclosed authority metadata changes; context withdrawal purges it earlier.
      if (open?.dataset.brokerId && (!row || open.dataset.brokerDisclosure !== JSON.stringify([row.incarnation_id, row.grant_revision, row.authorities]))) {
        withdrawn = open;
      }
      state.value = page; state.cursor = cursor; state.history = [...history]; state.loadedAt = new Date().toISOString(); state.error = ""; state.stale = false;
    } catch (error) {
      if (this.#closed || generation !== this.#generation || request !== this.#brokerGeneration || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && error.status === 403) {
        this.#purgeBrokers(); this.#brokerForbidden = true; this.#brokers.error = failure(error); this.#brokers.stale = true; this.#workers.stale = true;
      } else { state.error = failure(error); state.stale = true; }
    } finally {
      state.loading = false;
      if (!this.#closed && generation === this.#generation && this.#mode === "brokers") this.#render();
    }
    if (withdrawn && this.#dialog === withdrawn) {
      withdrawn.close(); withdrawn.remove(); this.#dialog = null;
    }
    // A broker asked from the summary opens once, after this read, when it is on the page the control returned.
    const pending = this.#pendingBroker;
    if (pending && !this.#closed && generation === this.#generation && request === this.#brokerGeneration && this.#mode === "brokers") {
      this.#pendingBroker = null;
      const row = this.#brokers.value?.items.find((item) => item.broker_id === pending);
      if (row) this.#showBroker(row);
      else if (this.#brokers.value) { this.#message = `Le broker ${pending} ne figure pas sur cette page du registre : parcourez les pages suivantes.`; this.#render(); }
    }
  }
  async #loadWorkers(cursor = this.#workers.cursor, history = this.#workers.history, automatic = false, operatorRetry = false) {
    if (!this.#canWorkers() || this.#mode !== "workers" || this.#closed || this.#workers.loading || this.#workerForbidden ||
      this.#api.readBudgetStopped && !operatorRetry || automatic && (document.visibilityState !== "visible" || Date.now() - this.#workerLastLaunch < 30000)) return;
    const state = this.#workers; const generation = this.#generation; const request = this.#workerGeneration;
    this.#workerLastLaunch = Date.now(); state.loading = true; this.#render();
    try {
      const page = await this.#api.workers(cursor, this.#workerAbort.signal, undefined, state.search.applied);
      if (this.#closed || generation !== this.#generation || request !== this.#workerGeneration || this.#mode !== "workers" || !this.#canWorkers()) return;
      this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null;
      state.value = page; state.cursor = cursor; state.history = [...history]; state.loadedAt = new Date().toISOString(); state.error = ""; state.stale = false;
    } catch (error) {
      if (this.#closed || generation !== this.#generation || request !== this.#workerGeneration || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && error.status === 403) {
        this.#purgeWorkers(); this.#workerForbidden = true; this.#workers.error = failure(error); this.#workers.stale = true;
      } else { state.error = failure(error); state.stale = true; }
    } finally {
      state.loading = false;
      if (!this.#closed && generation === this.#generation && this.#mode === "workers") this.#render();
    }
  }
  #workerAssociation(value: HumanWorkerAssociation, label: string, detailed = false) {
    const broker = value.broker;
    const status = { registry_unavailable: "Registre indisponible", authority_unknown: "Autorité inconnue", unregistered: "Autorité non enregistrée", registered: "Association historique" }[value.status];
    return el("div", "", el("strong", "", label), el("p", "muted", status), broker ? el("p", "mono control-id", broker.broker_id) : null,
      broker && detailed ? el("p", "muted", `${brokerStateName[broker.state]} · incarnation courante ${broker.current_incarnation_id}`) : null,
      broker && detailed ? el("p", "muted", `Runtime ${value.runtime_kind} · correspondance ${value.runtime_matches ? "oui" : "non"} · dans le grant courant ${value.in_current_grant ? "oui" : "non"}`) : null);
  }
  #renderWorkers() {
    const state = this.#workers;
    const page = state.value;
    const items = page?.items ?? [];
    let maxCpu = 0n, maxMem = 0n;
    const activityCounts = { open: 0n, uncertain: 0n, ended: 0n };
    for (const item of items) {
      const cpu = BigInt(item.cpu_millis), mem = BigInt(item.memory_bytes);
      if (cpu > maxCpu) maxCpu = cpu;
      if (mem > maxMem) maxMem = mem;
      activityCounts[workerActivity(item.state)]++;
    }
    const statusStrip = items.length > 0 ? segmentedStrip("Répartition des états (page)", [
      { key: "open", label: "Ouverts", count: activityCounts.open, tone: "teal" },
      { key: "uncertain", label: "Incertains", count: activityCounts.uncertain, tone: "amber" },
      { key: "ended", label: "Terminés", count: activityCounts.ended, tone: "muted" },
    ], `${items.length} worker${items.length > 1 ? "s" : ""}`) : null;
    const sameAssoc = (a: HumanWorkerAssociation, b: HumanWorkerAssociation) =>
      a.status === b.status && a.runtime_kind === b.runtime_kind && a.broker?.broker_id === b.broker?.broker_id;
    const rows = items.map((item) => {
      const obs = item.last_observation;
      const act = workerActivity(item.state);
      const stateTone = act === "uncertain" ? "amber" : act === "open" ? "teal" : "neutral";
      const assocCell = sameAssoc(item.launch_broker, item.observation_broker)
        ? this.#workerAssociation(item.launch_broker, "Lancement & inspection")
        : el("div", "", this.#workerAssociation(item.launch_broker, "Lancement"), this.#workerAssociation(item.observation_broker, "Inspection"));
      const cpuLabel = `${(item.cpu_millis / 1000).toLocaleString("fr-FR")} CPU · ${workerMemoryLabel(item.memory_bytes)}`;
      const microBars = el("div", "human-worker-bars",
        maxCpu > 0n ? inlineRatioBar(BigInt(item.cpu_millis), maxCpu) : null,
        maxMem > 0n ? inlineRatioBar(BigInt(item.memory_bytes), maxMem) : null);
      return el("tr", "",
        el("td", "", el("p", "mono control-id", item.worker_id),
          el("p", "muted", `Session ${item.session_id} · Rév. ${item.revision} · ${item.runtime_kind}`)),
        el("td", "", badge(workerStateLabel[item.state], stateTone),
          item.allocation_inconsistent ? badge("Allocation incohérente", "amber") : null),
        el("td", "", obs ? el("div", "",
          el("p", "", badge(obs.status), el("span", "mono", ` Code de sortie\u00a0: ${workerExitCodeLabel(obs)}`)),
          el("p", "muted", `Relevé\u00a0: ${workerTimeLabel(obs.observed_at, obs.observed_at_status)}`)) : el("p", "muted", "Observation inconnue")),
        el("td", "", assocCell),
        el("td", "", badge(item.quota_held ? "Quota réservé" : "Sans quota"),
          el("p", "mono muted", cpuLabel), microBars),
        el("td", "", action("Détails", `human-worker-${item.worker_id}`, () => this.#showWorker(item))));
    });
    const scroll = registerTable("Workers de la page · inventaire runtime inconnu",
      ["Worker / session", "État du contrôle", "Observation", "Autorité", "Réservation", "Détail"],
      rows, state, "human-broker-table");
    return el("section", "panel human-broker-panel",
      el("div", "human-registry-scope", badge("Couverture partielle", "amber"),
        el("span", "", `Consommation réelle inconnue · non facturable · référence de session déclarée.${page ? ` Évaluation serveur : ${formatDate(page.evaluated_at, true)}.` : ""}`)),
      this.#status(state, formatDate, page?.evaluated_at),
      statusStrip,
      this.#workerForbidden ? null : this.#registrySearch("workers", "Identifiant du worker, de session, de demande ou de tentative"),
      this.#workerForbidden ? this.#forbiddenError(state.error, "human-worker-access") :
        state.error ? this.#error(state.error, () => { void this.#loadWorkers(); }) : null,
      !page ? empty(state.loading ? "Chargement des workers…" : "Workers inconnus", "La lecture doit réussir avant de conclure sur l’activité.") :
        !items.length ? empty("Aucun worker sur cette page", state.search.applied ? searchPageEmpty(page.has_more) : "Le registre n’a retourné aucune ligne pour cette lecture autorisée. L’inventaire runtime reste inconnu.") : scroll,
      this.#pagination(state, (cursor, history) => { void this.#loadWorkers(cursor, history); }),
      registerDisclosure(state, "human-workers-help", "Dates, associations et source", "human-register-help",
        el("dl", "human-broker-details",
          el("div", "", el("dt", "", "Source"), el("dd", "", "Registre workers du tenant (snapshot par page, pages vivantes)")),
          el("div", "", el("dt", "", "Dates runtime"), el("dd", "", "Valeurs fournies sans preuve de chronologie ; aucune durée calculée ici.")),
          el("div", "", el("dt", "", "Associations"), el("dd", "", "Historiques d’autorité uniquement ; ne prouvent pas le broker physique d’exécution.")),
          el("div", "", el("dt", "", "Actualisation"), el("dd", "", "Toutes les 30 s max sur cette vue, sans délai de notification garanti.")))));
  }
  #showWorker(item: HumanWorker) {
    const page = this.#workers.value;
    if (!this.#canWorkers() || this.#mode !== "workers" || this.#workerForbidden) return;
    if (!page?.items.some((row) => row.worker_id === item.worker_id)) return;
    this.#dialog?.close(); this.#dialog?.remove();
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const heading = el("h2", "", "Métadonnées du worker"); heading.id = "human-worker-detail-title";
    const dialog = el("dialog", "detail-dialog"); dialog.setAttribute("aria-labelledby", heading.id);
    const close = button("", "icon-button", () => dialog.close(), "x"); close.setAttribute("aria-label", "Fermer les détails");
    const data = el("pre", "code-block"); data.textContent = JSON.stringify(item, null, 2);
    const obs = item.last_observation;
    const journalLink = this.#canJournal() ? button("Journal de la session →", "button button-primary", () => {
      this.#openSessionJournal(item.session_id, { view: "workers", workerId: item.worker_id, position: registryPosition(this.#workers) });
    }) : null;
    if (journalLink) {
      journalLink.dataset.focusKey = "worker-session-journal";
      journalLink.setAttribute("aria-label", "Événements de cette session dans le Journal");
    }
    dialog.append(el("div", "detail-header", heading, close), el("div", "detail-body",
      el("div", "detail-badges", badge(workerStateLabel[item.state]),
        obs ? badge(`Observé · ${obs.status}`) : badge("Observation inconnue", "amber"),
        item.allocation_inconsistent ? badge("Allocation incohérente", "amber") : null),
      journalLink,
      el("dl", "human-broker-details",
        el("div", "", el("dt", "", "Worker"), el("dd", "", copyReference("worker", item.worker_id))),
        el("div", "", el("dt", "", "Session déclarée"), el("dd", "", copyReference("session", item.session_id))),
        el("div", "", el("dt", "", "Lecture du contrôle"), el("dd", "", controlTime(page.evaluated_at))),
        el("div", "", el("dt", "", "Allocation"), el("dd", "", `${(item.cpu_millis / 1000).toLocaleString("fr-FR")} CPU · ${workerMemoryLabel(item.memory_bytes)} (non facturable)`)),
        el("div", "", el("dt", "", "Début historique"), el("dd", "", workerTimeLabel(item.observed_started_at, item.observed_started_at_status))),
        ...(obs ? [
          el("div", "", el("dt", "", "Relevé runtime"), el("dd", "", workerTimeLabel(obs.observed_at, obs.observed_at_status))),
          el("div", "", el("dt", "", "Début fourni"), el("dd", "", workerTimeLabel(obs.started_at, obs.started_at_status))),
          el("div", "", el("dt", "", "Fin fournie"), el("dd", "", workerTimeLabel(obs.finished_at, obs.finished_at_status))),
          el("div", "", el("dt", "", "Code de sortie"), el("dd", "mono", `Code de sortie\u00a0: ${workerExitCodeLabel(obs)}`)),
        ] : [])),
      this.#workerAssociation(item.launch_broker, "Autorité du lancement", true),
      this.#workerAssociation(item.observation_broker, "Autorité de l’inspection", true),
      el("p", "muted", "Reçu durable de lecture · ", copyReference("reçu", page.read_receipt.audit_event_id)),
      el("details", "human-register-help", el("summary", "", "Toutes les métadonnées (JSON)"), data)));
    document.body.append(dialog); this.#dialog = dialog; dialog.showModal();
    dialog.addEventListener("close", () => {
      if (this.#dialog === dialog) this.#dialog = null; dialog.remove();
      if (this.#closed || document.querySelector("dialog[open]")) return;
      const key = trigger?.dataset.focusKey;
      const replacement = key ? [...this.#page?.querySelectorAll<HTMLElement>("[data-focus-key]") ?? []].find((node) => node.dataset.focusKey === key) : null;
      (trigger?.isConnected ? trigger : replacement ?? this.#page?.querySelector<HTMLElement>("h1"))?.focus({ preventScroll: true });
    }, { once: true });
  }
  #brokerAuthorities(item: HumanBroker) {
    return el("ul", "human-broker-authorities", ...item.authorities.map((authority) => el("li", "",
      el("span", "mono", brokerAuthorityLabel(authority)),
      el("span", "muted", ` · ${authority.runtime_kind}`))));
  }
  #renderBrokers() {
    const state = this.#brokers;
    const profiles = this.#api.readProfiles;
    const page = state.value;
    const items = page?.items ?? [];
    const leaseCounts = { current: 0n, stale: 0n, unseen: 0n, revoked: 0n };
    for (const item of items) {
      if (item.state === "current") leaseCounts.current++;
      else if (item.state === "stale" || item.state === "clock_uncertain") leaseCounts.stale++;
      else if (item.state === "unseen") leaseCounts.unseen++;
      else leaseCounts.revoked++;
    }
    const healthStrip = items.length > 0 ? segmentedStrip("Santé des baux (page)", [
      { key: "current", label: "Courants", count: leaseCounts.current, tone: "teal" },
      { key: "stale", label: "Périmés / incertains", count: leaseCounts.stale, tone: "amber" },
      { key: "unseen", label: "Non reçus", count: leaseCounts.unseen, tone: "muted" },
      { key: "revoked", label: "Expirés / révoqués", count: leaseCounts.revoked, tone: "red" },
    ], `${items.length} broker${items.length > 1 ? "s" : ""}`) : null;
    const rows = items.map((item) => {
      const heartbeat = item.last_heartbeat;
      const lease = page ? brokerLeaseRemaining(item, page.evaluated_at) : null;
      const leaseLevel: ThresholdLevel = lease
        ? (lease.remaining * 100n <= lease.duration * 10n ? "danger" : lease.remaining * 100n <= lease.duration * 30n ? "warn" : "normal")
        : "normal";
      return el("tr", "",
        el("td", "", el("p", "mono control-id", item.broker_id),
          el("p", "mono muted", `Incarnation ${item.incarnation_id}`)),
        el("td", "", badge(brokerStateName[item.state], item.state === "current" ? "teal" : item.state === "revoked" || item.state === "expired" ? "red" : "amber"),
          lease ? el("div", "human-lease-snapshot",
            fractionBar(`Bail restant · ${lease.label}`, lease.remaining, lease.duration, leaseLevel),
            el("span", "mono muted", lease.label)) : null,
          item.owned?.clock_uncertain && item.state !== "clock_uncertain" ? badge("Horloge incertaine", "amber") : null),
        el("td", "", this.#brokerAuthorities(item)),
        el("td", "",
          heartbeat
            ? el("div", "",
                el("p", "", `Reçu : ${formatBrokerDate(heartbeat.received_at, true)}`),
                el("p", "muted", `Expire : ${formatBrokerDate(heartbeat.lease_expires_at, true)} · Grant : ${formatBrokerDate(item.not_after, true)}`),
                heartbeat.incarnation_id !== item.incarnation_id ? badge("Ancienne incarnation", "amber") : null)
            : el("div", "",
                el("p", "muted", "Aucun heartbeat reçu"),
                el("p", "muted", `Grant : ${formatBrokerDate(item.not_after, true)}`)),
          item.owned ? el("p", "muted", checkpointLabel(item)) : null),
        el("td", "", action("Détails du broker", `broker-detail-${item.broker_id}`, () => this.#showBroker(item))));
    });
    const scroll = registerTable("Registre des brokers · page du tenant",
      ["Broker / incarnation", "État du bail", "Autorités déclarées", "Heartbeat & Expiration", "Détails"],
      rows, state, "human-broker-table");
    return el("section", "panel human-broker-panel",
      el("div", "human-registry-scope", badge("Couverture partielle", "amber"),
        el("span", "", "Registre central (heartbeat déclaré, réception observée) · inventaire runtime inconnu.",
          profiles?.worker_registry === "unavailable" ? " Registre des workers indisponible." : "")),
      this.#status(state, formatBrokerDate, page?.evaluated_at),
      healthStrip,
      this.#brokerForbidden ? null : this.#registrySearch("brokers", "Identifiant du broker ou de son incarnation"),
      this.#brokerForbidden ? this.#forbiddenError(state.error, "human-broker-access") :
        state.error ? this.#error(state.error, () => { void this.#loadBrokers(); }) : null,
      !page ? empty(state.loading ? "Chargement du registre…" : "Registre indisponible", this.#brokerForbidden ? "L’accès a été refusé. Les données, détails et positions de lecture ont été retirés." :
        "Une lecture réussie est nécessaire avant de conclure sur le registre.") :
        !items.length ? empty(state.search.applied ? "Aucun broker sur cette page" : state.history.length ? "Fin de cette traversée live" : "Aucun broker enregistré à cette lecture", state.search.applied ? searchPageEmpty(page.has_more) : "Cette page reflète le registre à l’heure d’évaluation.") : scroll,
      this.#brokerForbidden ? null : this.#pagination(state, (cursor, history) => { void this.#loadBrokers(cursor, history); }),
      registerDisclosure(state, "human-brokers-help", "Source, reçus et accès", "human-register-help",
        el("dl", "human-broker-details",
          el("div", "", el("dt", "", "Source"), el("dd", "", "Registre brokers du tenant (bail et checkpoint évalués séparément)")),
          el("div", "", el("dt", "", "Cohérence"), el("dd", "", "Parcours live par curseur · portée limitée à la page")),
          ...(page ? [
            el("div", "", el("dt", "", "Évaluation serveur"), el("dd", "", formatBrokerDate(page.evaluated_at))),
            el("div", "", el("dt", "", "Reçu du contrôle"), el("dd", "", `${formatBrokerDate(page.read_receipt.received_at)}${state.loadedAt ? ` · Lu le ${formatBrokerDate(state.loadedAt)}` : ""}`)),
          ] : []),
          el("div", "", el("dt", "", "Actualisation"), el("dd", "", "Toutes les 30 s max sur cette vue, sans flux temps réel."))),
        ...(this.#brokerForbidden ? [] : [action("Relire mes accès", "human-owned-profile-access", () => this.#openView("contexts"))])));
  }
  #showBroker(item: HumanBroker) {
    const page = this.#brokers.value;
    if (this.#mode !== "brokers" || !this.#canBrokers() || this.#brokerForbidden) return;
    if (!page?.items.some((row) => row.broker_id === item.broker_id)) return;
    this.#dialog?.close(); this.#dialog?.remove();
    const heading = el("h2", "", "Détails du broker"); heading.id = "human-broker-detail-title";
    const dialog = el("dialog", "detail-dialog human-broker-dialog"); dialog.setAttribute("aria-labelledby", heading.id);
    dialog.dataset.brokerId = item.broker_id;
    dialog.dataset.brokerDisclosure = JSON.stringify([item.incarnation_id, item.grant_revision, item.authorities]);
    const close = button("", "icon-button", () => dialog.close(), "x"); close.setAttribute("aria-label", "Fermer les détails");
    const detail = (name: string, value: string | HTMLElement) => el("div", "", el("dt", "", name), el("dd", "", value));
    const h = item.last_heartbeat;
    dialog.append(el("div", "detail-header", heading, close), el("div", "detail-body",
      el("p", "muted", `Métadonnées de la page évaluée le ${formatBrokerDate(page.evaluated_at, true)}. Inventaire runtime inconnu.`),
      el("h3", "", "Identité & Bail"),
      el("dl", "human-broker-details", detail("Broker", copyReference("broker", item.broker_id)), detail("Incarnation courante", item.incarnation_id),
        detail("État du bail", brokerStateName[item.state]), detail("Révision d’autorisation", item.grant_revision), detail("Révision du heartbeat", item.heartbeat_revision),
        detail("Autorisation accordée", formatBrokerDate(item.granted_at, true)), detail("Expiration de l’autorisation", formatBrokerDate(item.not_after, true)),
        detail("Révocation", item.revoked_at ? formatBrokerDate(item.revoked_at, true) : "Aucune révocation"),
        detail("Heartbeat déclaré", h ? `Séquence ${h.sequence} · incarnation ${h.incarnation_id}${h.incarnation_id !== item.incarnation_id ? " · ancienne incarnation" : ""}` : "Aucun heartbeat reçu"),
        detail("Réception observée", h ? formatBrokerDate(h.received_at, true) : "Inconnue"), detail("Expiration du bail", h ? formatBrokerDate(h.lease_expires_at, true) : "Inconnue")),
      el("h3", "", "Autorités"),
      this.#brokerAuthorities(item),
      el("h3", "", "Checkpoint & Reçu"),
      el("dl", "human-broker-details",
        ...(item.owned ? [detail("Durée du bail autorisée", `${item.owned.lease_seconds} s`),
          detail("Horloge", item.owned.clock_uncertain ? "Incertaine pour le heartbeat ou le checkpoint" : "Aucune incertitude signalée"),
          ...checkpointFacts(item).map(([label, value]) => detail(label, label === "Réception du checkpoint" || label === "Expiration du checkpoint" ? formatBrokerDate(value, true) : value))] : []),
        detail("Demande de lecture", page.read_receipt.request_id), detail("Événement du reçu", copyReference("reçu", page.read_receipt.audit_event_id)),
        detail("Reçu durable du contrôle", formatBrokerDate(page.read_receipt.received_at, true))),
      el("p", "muted", "Le reçu atteste l’enregistrement de la lecture, sans prouver sa livraison ni une exécution runtime. Kubernetes reste une autorité déclarée.")));
    document.body.append(dialog); this.#dialog = dialog; dialog.showModal();
    dialog.addEventListener("close", () => {
      if (this.#dialog === dialog) this.#dialog = null; dialog.remove();
      if (!this.#closed && this.#mode === "brokers" && !document.querySelector("dialog[open]")) {
        this.#focusRegistryAction(`broker-detail-${item.broker_id}`, "registry-server-input");
      }
    }, { once: true });
  }
  async #loadResources(cursor = this.#resources.cursor, history = this.#resources.history, operatorRetry = false) {
    if (!this.#canResources() || this.#mode !== "resources" || this.#closed || this.#resources.loading ||
      this.#api.readBudgetStopped && !operatorRetry) return;
    const state = this.#resources; const generation = this.#generation;
    state.loading = true; this.#render();
    try {
      const page = await this.#api.resources(cursor, this.#scope.signal, undefined, state.search.applied);
      if (this.#closed || generation !== this.#generation) return;
      state.value = page; state.cursor = cursor; state.history = history; state.loadedAt = new Date().toISOString();
      state.error = ""; state.stale = false;
      const stopping = this.#dialogStop?.sessionId;
      if (stopping && !page.items.some((item) => item.resource.resource_id === stopping && this.#offersStop(item))) this.#dialog?.close();
      const selected = this.#selection;
      const updated = selected && page.items.find((item) => item.resource.kind === selected.item.resource.kind && item.resource.resource_id === selected.item.resource.resource_id);
      if (selected && !updated) {
        this.#denySelection("La ressource sélectionnée ne figure pas sur la page relue. Choisissez une ressource affichée pour continuer.");
        this.#revealNotice();
      } else if (updated && selected && (!updated.permissions.metadata || selected.view === "content" && !updated.permissions.content)) this.#denySelection("Les droits de cette ressource ont changé. Choisissez une consultation autorisée.");
      else if (updated && this.#selection) {
        this.#selection.item = updated;
        if (!updated.permissions.export) {
          this.#exportAbort.abort();
          if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl); this.#downloadUrl = null;
        }
      }
      return true;
    } catch (error) {
      if (this.#closed || generation !== this.#generation || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && error.code === "permission_denied") {
        state.value = null; state.query = ""; state.search = newRegistrySearch(); state.cursor = null; state.history = [];
        if (this.#dialogStop) this.#dialog?.close();
        if (this.#selection) this.#denySelection(error.message);
      }
      state.error = failure(error); state.stale = true;
    } finally { state.loading = false; if (!this.#closed && generation === this.#generation) this.#render(); }
  }
  #canReadConversation(item: HumanResource) {
    const principal = this.#identity?.principal;
    return this.#canSessionMessage() && !!principal && item.resource.kind === "session" &&
      isNonNilCanonicalUuid(item.resource.resource_id) && principalKey(item.owner) === principalKey(principal);
  }
  #offersStop(item: HumanResource) {
    return sessionStopAvailable(this.#context, item, this.#identity?.principal ?? null);
  }
  #renderResources() {
    const state = this.#resources;
    const items = state.value?.items ?? [];
    const kindCounts: Record<HumanResource["resource"]["kind"], bigint> = { session: 0n, agent: 0n, sandbox: 0n, project: 0n };
    for (const item of items) kindCounts[item.resource.kind]++;
    const kindSegments: SegmentItem[] = [
      { key: "session", label: "Sessions", count: kindCounts.session, tone: "teal" },
      { key: "agent", label: "Agents", count: kindCounts.agent, tone: "blue" },
      { key: "sandbox", label: "Sandboxes", count: kindCounts.sandbox, tone: "amber" },
      { key: "project", label: "Projets", count: kindCounts.project, tone: "muted" },
    ];
    const typeStrip = items.length > 0 ? segmentedStrip("Types sur cette page", kindSegments, `${items.length} ressource${items.length > 1 ? "s" : ""}`) : null;
    const kindFilter = this.#resourceKindFilter;
    const kindsPresent = (["session", "agent", "sandbox", "project"] as const).filter((k) => kindCounts[k] > 0n);
    const kindBar = items.length > 0 && kindsPresent.length > 1 ? el("div", "human-kind-bar",
      (() => {
        const pills = (["all", ...kindsPresent] as const).map((k) => {
          const count = k === "all" ? items.length : Number(kindCounts[k]);
          const pill = el("button", "pill-btn",
            k === "all" ? null : icon(kindIcon[k]),
            k === "all" ? "Tous" : kindPlural[k],
            el("span", "pill-count", String(count)));
          pill.type = "button";
          pill.dataset.kind = k;
          pill.setAttribute("aria-pressed", String(kindFilter === k));
          pill.addEventListener("click", () => { this.#resourceKindFilter = k; this.#render(); });
          return pill;
        });
        const grp = el("div", "pill-group", ...pills);
        grp.setAttribute("role", "group");
        grp.setAttribute("aria-label", "Filtrer par type de ressource");
        return grp;
      })()) : null;
    const indexed = items.map((item, index) => ({ item, index }))
      .filter(({ item }) => kindFilter === "all" || item.resource.kind === kindFilter);
    const permChip = (letter: string, granted: boolean, name: string) => {
      const node = badge(letter, granted ? "teal" : "neutral");
      node.title = `${name} : ${granted ? "autorisé" : "non autorisé"}`;
      node.setAttribute("aria-label", node.title);
      return node;
    };
    return el("section", "panel human-resource-panel",
      el("p", "muted", "Droits explicites du contrôle · sélection paginée. Inventaire runtime inconnu."),
      this.#contentUnserved() || this.#exportUnserved() ? el("p", "muted", this.#contentUnserved() && this.#exportUnserved() ?
        "Contenu et export indisponibles pour ce profil, quels que soient les droits accordés." :
        this.#contentUnserved() ? "Contenu indisponible pour ce profil, quels que soient les droits accordés." :
          "Export indisponible pour ce profil, quels que soient les droits accordés.") : null,
      typeStrip,
      kindBar,
      this.#registrySearch("resources", "Identifiant de ressource"),
      this.#status(state, formatDate, state.value?.evaluated_at), state.error ? this.#error(state.error, () => { void this.#loadResources(); }) : "",
      !state.value ? empty(state.loading ? "Chargement des ressources…" : "Ressources inconnues", "La lecture doit réussir avant de conclure sur ce contexte.") :
        !items.length ? empty("Aucune ressource sur cette page", state.search.applied ? searchPageEmpty(state.value.has_more) : "Aucune ressource explicitement autorisée dans cette sélection. Une ancienne trace seule n’accorde aucun accès.") :
          !indexed.length ? empty("Aucune ressource de ce type sur cette page", "Sélectionnez « Tous » ou changez de page.") :
          registerTable("Ressources autorisées sur cette page", ["Ressource", "Propriétaire", "Accès"],
            indexed.map(({ item, index }) => {
              const canMeta = this.#canEvents() && item.permissions.metadata;
              const openMeta = button("Ouvrir", canMeta ? "button button-primary" : "button button-secondary", () => this.#select(item, "metadata"));
              openMeta.dataset.focusKey = `resource-metadata-${index}`;
              openMeta.disabled = !canMeta;
              openMeta.setAttribute("aria-label", `Ouvrir les métadonnées · ${kindName[item.resource.kind]} ${item.resource.resource_id}`);
              const stopBtn = this.#offersStop(item) ? button("Arrêter la session", "button button-danger-quiet", () => this.#showSessionStop(item)) : null;
              if (stopBtn) stopBtn.dataset.focusKey = `resource-stop-${index}`;
              const ownerLabel = item.owner.kind === "human_local" ? item.owner.account_id : `${item.owner.subject} · ${item.owner.issuer}`;
              const exportTag = item.permissions.export
                ? (this.#exportUnserved() ? badge("Export indisponible", "amber") : badge("Export ✓", "teal"))
                : badge("Export ✗", "neutral");
              exportTag.title = item.permissions.export
                ? (this.#exportUnserved() ? "Droit d’export accordé · indisponible pour ce profil" : "Export autorisé selon la projection")
                : "Export non autorisé";
              return el("tr", "human-resource-row",
                el("td", "",
                  el("span", "human-resource-kind", icon(kindIcon[item.resource.kind]), el("strong", "", kindName[item.resource.kind])),
                  el("p", "mono control-id", item.resource.resource_id),
                  el("p", "muted", `Rév. ${item.revision}`)),
                el("td", "",
                  el("div", "human-owner-cell",
                    badge(item.owner.kind === "human_local" ? "Local" : "OIDC", "neutral"),
                    el("span", "muted mono-wrap", bdi(ownerLabel)))),
                el("td", "", el("div", "human-resource-actions",
                  el("span", "human-perm-matrix",
                    permChip("M", item.permissions.metadata, "Métadonnées"),
                    permChip("C", item.permissions.content, "Contenu"),
                    permChip("E", item.permissions.export, "Export")),
                  exportTag,
                  openMeta,
                  action("Contenu", `resource-content-${index}`, () => this.#select(item, "content"), !this.#canContent() || !item.permissions.metadata || !item.permissions.content),
                  this.#canReadConversation(item) ? action("Consulter le canal", `resource-conversation-${item.resource.resource_id}`, () => {
                    if (this.#mode === "resources" && this.#resources.value?.items.includes(item) && this.#canReadConversation(item))
                      this.#openConversation(item.resource.resource_id, { view: "resources", sessionId: item.resource.resource_id, position: registryPosition(state) });
                  }) : null,
                  stopBtn,
                  // Delegated sharing: offered in the administration context when the catalogue grants and serves grants_manage.
                  this.#context?.mode === "administration" && delegationOffers(this.#context).grants && this.#delegatedChange.phase === null ?
                    action("Gérer les partages", `resource-grants-${index}`, () => this.#editGrant(item.resource)) : null)));
            }), state),
      this.#pagination(state, (next, previous) => { void this.#loadResources(next, previous); }));
  }
  #showSessionStop(item: HumanResource) {
    if (this.#mode !== "resources" || !this.#resources.value?.items.includes(item) || !this.#offersStop(item)) return;
    const sessionId = item.resource.resource_id;
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    this.#dialogStop?.close(); this.#dialogStop = null;
    this.#dialog?.close(); this.#dialog?.remove();
    const heading = el("h2", "", "Arrêter la session"); heading.id = "human-session-stop-title";
    const dialog = el("dialog", "detail-dialog"); dialog.setAttribute("aria-labelledby", heading.id);
    const close = button("", "icon-button", () => dialog.close(), "x"); close.setAttribute("aria-label", "Fermer");
    const widget = new SessionStopWidget({
      sessionId,
      sendStop: (id, opId, signal) => this.#api.sessionStop(id, opId, signal),
      onAccessDoubt: () => { void this.#loadIdentity(); },
      onReadStateChange: () => this.#updateRefreshState(),
    });
    this.#dialogStop = widget;
    dialog.append(el("div", "detail-header", el("div", "", heading, el("p", "mono control-id", sessionId)), close),
      el("div", "detail-body", widget.element));
    document.body.append(dialog); this.#dialog = dialog; dialog.showModal();
    dialog.addEventListener("close", () => {
      if (this.#dialogStop === widget) { widget.close(); this.#dialogStop = null; }
      if (this.#dialog === dialog) this.#dialog = null;
      dialog.remove();
      if (this.#closed || document.querySelector("dialog[open]")) return;
      const key = trigger?.dataset.focusKey;
      const replacement = key ? [...this.#page?.querySelectorAll<HTMLElement>("[data-focus-key]") ?? []].find((node) => node.dataset.focusKey === key) : null;
      (trigger?.isConnected ? trigger : replacement ?? this.#page?.querySelector<HTMLElement>("h1"))?.focus({ preventScroll: true });
    }, { once: true });
  }
  #select(item: HumanResource, view: HumanView) {
    if (!this.#canResources() || !this.#canEvents() || this.#mode !== "resources" || !item.permissions.metadata ||
      view === "content" && (!this.#canContent() || !item.permissions.content)) return;
    this.#selectionGeneration++; this.#selectionAbort.abort(); this.#selectionAbort = new AbortController();
    this.#exportAbort.abort(); this.#detailAbort.abort();
    this.#selectionStop?.close(); this.#selectionStop = null; this.#selectionStopSessionId = null;
    this.#dialogStop?.close(); this.#dialogStop = null;
    this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null;
    if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl); this.#downloadUrl = null;
    this.#events = readState(); this.#exporting = false; this.#exportMessage = "";
    this.#selection = { item, view }; this.#mode = "events"; this.#message = "";
    this.#streamStatus = "Événements · lectures ponctuelles";
    this.#render(); void this.#loadEvents();
  }
  #denySelection(message: string) {
    this.#selectionGeneration++; this.#selectionAbort.abort(); this.#selectionAbort = new AbortController();
    this.#exportAbort.abort(); this.#detailAbort.abort();
    this.#selectionStop?.close(); this.#selectionStop = null; this.#selectionStopSessionId = null;
    this.#dialogStop?.close(); this.#dialogStop = null;
    this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null;
    if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl); this.#downloadUrl = null;
    this.#selection = null; this.#events = readState(); this.#exporting = false; this.#exportMessage = "";
    this.#message = translateControlMessage(message); this.#mode = this.#canResources() ? "resources" : "contexts"; this.#render();
  }
  async #loadEvents(cursor = this.#events.cursor, history = this.#events.history, operatorRetry = false) {
    const selection = this.#selection;
    if (!selection || this.#mode !== "events" || !this.#canEvents() || this.#closed || this.#events.loading ||
      this.#api.readBudgetStopped && !operatorRetry) return;
    const state = this.#events; const generation = this.#generation; const selected = this.#selectionGeneration;
    state.loading = true; this.#render();
    try {
      const page = await this.#api.events({ view: selection.view, resource: selection.item.resource, cursor }, this.#selectionAbort.signal);
      if (this.#closed || generation !== this.#generation || selected !== this.#selectionGeneration) return;
      state.value = page; state.cursor = cursor; state.history = history; state.error = ""; state.loadedAt = new Date().toISOString(); state.stale = false;
      return true;
    } catch (error) {
      if (this.#closed || generation !== this.#generation || selected !== this.#selectionGeneration || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && ["permission_denied", "not_found"].includes(error.code)) {
        this.#denySelection(error.message); this.#refreshActive(true); return;
      }
      state.error = failure(error); state.stale = true;
    } finally { state.loading = false; if (!this.#closed && generation === this.#generation && selected === this.#selectionGeneration) this.#render(); }
  }
  #selectionStopNode(selection: { item: HumanResource; view: HumanView }): HTMLElement | null {
    const ref = selection.item.resource;
    if (!this.#offersStop(selection.item)) {
      this.#selectionStop?.close(); this.#selectionStop = null; this.#selectionStopSessionId = null;
      return null;
    }
    if (!this.#selectionStop || this.#selectionStopSessionId !== ref.resource_id) {
      this.#selectionStop?.close();
      this.#selectionStopSessionId = ref.resource_id;
      this.#selectionStop = new SessionStopWidget({
        sessionId: ref.resource_id,
        sendStop: (id, opId, signal) => this.#api.sessionStop(id, opId, signal),
        onAccessDoubt: () => { void this.#loadIdentity(); },
        onReadStateChange: () => this.#updateRefreshState(),
      });
    }
    return el("div", "human-export", this.#selectionStop.element);
  }
  #switchEventView(view: HumanView) {
    const selection = this.#selection;
    if (!selection || this.#mode !== "events" || selection.view === view) return;
    if (view === "content" && (!this.#canContent() || !selection.item.permissions.content)) return;
    if (!this.#canEvents() || !selection.item.permissions.metadata) return;
    this.#selectionGeneration++; this.#selectionAbort.abort(); this.#selectionAbort = new AbortController();
    this.#exportAbort.abort(); this.#detailAbort.abort();
    this.#dialog?.close(); this.#dialog?.remove(); this.#dialog = null;
    if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl); this.#downloadUrl = null;
    this.#events = readState(); this.#exporting = false; this.#exportMessage = ""; this.#exportPages = 0; this.#exportBytes = 0;
    this.#selection = { item: selection.item, view }; this.#message = "";
    this.#render(); void this.#loadEvents();
  }
  #renderEvents() {
    const selection = this.#selection; const state = this.#events;
    if (!selection) return empty("Sélection requise", "Choisissez une ressource autorisée.");
    const canContent = this.#canContent() && selection.item.permissions.metadata && selection.item.permissions.content;
    const metaPill = el("button", "pill-btn", "Métadonnées");
    metaPill.type = "button"; metaPill.dataset.focusKey = "human-view-metadata";
    metaPill.setAttribute("aria-pressed", String(selection.view === "metadata"));
    metaPill.addEventListener("click", () => this.#switchEventView("metadata"));
    const contentPill = el("button", "pill-btn", "Contenu");
    contentPill.type = "button"; contentPill.dataset.focusKey = "human-view-content";
    contentPill.disabled = !canContent;
    contentPill.setAttribute("aria-pressed", String(selection.view === "content"));
    contentPill.addEventListener("click", () => this.#switchEventView("content"));
    const viewSwitch = el("div", "pill-group", metaPill, contentPill);
    viewSwitch.setAttribute("role", "group");
    viewSwitch.setAttribute("aria-label", "Mode de lecture des événements");
    const decisionsBar = state.value?.items.length ? journalDecisions(state.value.items, state.stale) : null;
    const provShort = (p: string) => ({ observed: "Obs.", declared: "Décl.", inferred: "Inf." }[p] ?? p);
    return el("section", "panel human-event-panel", el("div", "panel-heading", el("div", "", el("h2", "", `${kindName[selection.item.resource.kind]} · ${selection.view === "metadata" ? "Métadonnées" : "Contenu autorisé"}`),
      el("p", "mono control-id", selection.item.resource.resource_id),
      el("p", "", "Journal autorisé de cette ressource · aucune chaîne complète ni observation runtime déduite.")),
      el("div", "human-event-head-actions", viewSwitch, action("Revenir aux ressources", "human-content-resources", () => this.#openView("resources")))),
      this.#status(state),
      state.error ? this.#error(state.error, () => { void this.#loadEvents(); }) : "",
      state.error && selection.view === "content" ? el("p", "muted", "Le contenu n’a pas été lu. Basculez sur « Métadonnées » ci-dessus.") : null,
      this.#contentUnserved() && this.#exportUnserved() ? el("p", "muted", "Profil de métadonnées uniquement. Contenu et export indisponibles.") : null,
      state.value?.archived_through_seq ? el("p", "notice notice-info retention-notice",
        `Historique archivé hors ligne jusqu’à l’événement n° ${state.value.archived_through_seq}\u00a0: les événements retirés de la base vivante n’apparaissent ni dans ce journal ni dans ses exports. Leur vérification exige les archives de l’opérateur.`) : null,
      decisionsBar,
      !state.value ? empty(state.loading ? "Chargement des événements…" : "Événements inconnus", "Une lecture absente ou refusée ne constitue pas une absence d’activité.") :
        !state.value.items.length ? empty("Aucun événement sur cette page", "Aucune trace reçue pour cette sélection autorisée, à cette lecture.") :
          registerTable("Événements de la ressource sur cette page", ["Événement", "Origine", "Décision", "Inspection"],
            state.value.items.map((item) => {
              const provBadge = badge(`${provShort(item.metadata.provenance)} · ${item.metadata.coverage}`);
              provBadge.title = `Provenance : ${item.metadata.provenance} · Couverture : ${item.metadata.coverage}`;
              return el("tr", "human-event-row",
                el("td", "", el("strong", "", item.metadata.kind), el("p", "muted", formatDate(item.metadata.timestamp, true))),
                el("td", "", el("strong", "", item.metadata.source), el("p", "muted", `Reçu le ${formatDate(item.metadata.received_at, true)}`),
                  el("div", "detail-badges", provBadge)),
                el("td", "", item.metadata.decision ? badge(decisionLabel[item.metadata.decision], item.metadata.decision === "deny" ? "red" : item.metadata.decision === "review" ? "amber" : "teal") : el("span", "muted", "Non fournie")),
                el("td", "", action("Détails", `human-event-${item.metadata.id}`, () => { void this.#showEvent(item); }, !this.#canShowEvent(selection, item))));
            }), state),
      this.#pagination(state, (next, previous) => { void this.#loadEvents(next, previous); }), this.#selectionStopNode(selection), this.#renderExport());
  }
  #canShowEvent(selection: { item: HumanResource; view: HumanView }, item: HumanEvent) {
    return this.#mode === "events" && this.#canEvents() && selection.item.permissions.metadata &&
      !this.#api.readBudgetStopped && hasCanonicalEventId(item);
  }
  async #showEvent(item: HumanEvent) {
    const selection = this.#selection;
    if (!selection || !this.#canShowEvent(selection, item)) return;
    this.#detailAbort.abort(); this.#detailAbort = new AbortController(); const request = ++this.#detailGeneration;
    this.#dialog?.remove();
    const dialog = el("dialog", "detail-dialog"); dialog.setAttribute("aria-labelledby", "human-detail-title");
    const heading = el("h2", "", item.metadata.kind); heading.id = "human-detail-title";
    const close = button("", "icon-button", () => dialog.close(), "x"); close.setAttribute("aria-label", "Fermer les détails");
    const body = el("div", "detail-body", empty("Lecture du détail…", "Vérification du contexte et des permissions côté serveur."));
    dialog.append(el("div", "detail-header", heading, close), body); document.body.append(dialog); this.#dialog = dialog; dialog.showModal();
    dialog.addEventListener("close", () => {
      if (this.#dialog === dialog) { this.#detailAbort.abort(); this.#detailGeneration++; this.#dialog = null; }
      dialog.remove();
      if (!this.#closed && this.#mode === "events" && !document.querySelector("dialog[open]")) {
        this.#focusRegistryAction(`human-event-${item.metadata.id}`, "human-content-resources");
      }
    }, { once: true });
    const generation = this.#generation; const selected = this.#selectionGeneration;
    try {
      const page = await this.#api.event(item.metadata.id, selection.view, this.#detailAbort.signal);
      if (this.#closed || generation !== this.#generation || selected !== this.#selectionGeneration || request !== this.#detailGeneration || !dialog.open) return;
      const received = page.items[0]!;
      const data = el("pre", "code-block"); data.textContent = JSON.stringify(received, null, 2);
      body.replaceChildren(el("div", "detail-badges", badge(selection.view === "metadata" ? "Métadonnées uniquement" : "Contenu autorisé"),
        received.metadata.decision ? badge(decisionLabel[received.metadata.decision],
          received.metadata.decision === "deny" ? "red" : received.metadata.decision === "review" ? "amber" : "teal") : badge("Décision non fournie")),
        el("dl", "human-broker-details",
          el("div", "", el("dt", "", "Source"), el("dd", "", received.metadata.source)),
          el("div", "", el("dt", "", "Horodatage"), el("dd", "", controlTime(received.metadata.timestamp))),
          el("div", "", el("dt", "", "Provenance"), el("dd", "", received.metadata.provenance)),
          el("div", "", el("dt", "", "Couverture"), el("dd", "", received.metadata.coverage)),
          el("div", "", el("dt", "", "Reçu durable de lecture"), el("dd", "", copyReference("reçu", page.read_receipt.audit_event_id))),
          el("div", "", el("dt", "", "Reçu le"), el("dd", "", controlTime(page.read_receipt.received_at)))),
        el("details", "human-register-help", el("summary", "", selection.view === "content" ? "Contenu autorisé et métadonnées (JSON)" : "Toutes les métadonnées (JSON)"), data));
    } catch (error) {
      if (this.#closed || generation !== this.#generation || selected !== this.#selectionGeneration || request !== this.#detailGeneration || !dialog.open || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && ["permission_denied", "not_found"].includes(error.code)) { this.#denySelection(error.message); this.#refreshActive(true); return; }
      body.replaceChildren(this.#error(failure(error), () => { void this.#showEvent(item); }));
    }
  }
  #renderExport() {
    // Two server facts: the context offers the export operation, and this resource grants its own export.
    const offered = this.#canExport();
    const permitted = !!this.#selection?.item.permissions.export;
    // A granted export the profile does not serve is named as such, never as a missing grant.
    const covered = !this.#exportUnserved();
    const status = el("p", "human-export-status", this.#exporting ? `Réception · ${this.#exportPages} / 25 pages · ${this.#exportBytes.toLocaleString("fr-FR")} octets.` : this.#exportMessage);
    status.setAttribute("role", "status");
    const blockedReason = !covered ? "Export indisponible pour ce profil." :
      this.#api.readBudgetStopped ? "Export suspendu : budget durable de lecture atteint." :
      !offered ? "Opération events_export absente de ce contexte." :
      !permitted ? "Droit d’export non accordé pour cette ressource." : null;
    const progress = this.#exporting ? el("div", "human-export-progress",
      el("span", "mono muted", `${this.#exportPages} / 25 pages`),
      fractionBar(`Pages exportées : ${this.#exportPages} sur 25`, BigInt(Math.min(this.#exportPages, 25)), 25n),
      el("span", "mono muted", `${(this.#exportBytes / (1024 * 1024)).toFixed(2).replace(".", ",")} / 4 Mio`),
      fractionBar(`Volume exporté : ${this.#exportBytes} octets sur 4 Mio`, BigInt(Math.min(this.#exportBytes, 4 * 1024 * 1024)), 4_194_304n)) : null;
    return el("section", "human-export", el("h3", "", "Exporter cette sélection"),
      el("p", "muted", "JSON · sélection autorisée complète avec reçus (hors filtre local)."),
      registerDisclosure(this.#events, "human-export-help", "Limites de l’export", "", el("p", "muted", "25 pages, 4 Mio, 60 secondes. Le téléchargement est proposé après réception de toutes les pages.")),
      action(`Exporter ${this.#selection?.view === "content" ? "le contenu" : "les métadonnées"}`, "human-export", () => { void this.#export(); },
        !covered || !offered || !permitted || this.#api.readBudgetStopped || this.#exporting),
      this.#exporting ? action("Annuler l’export", "human-export-cancel", () => this.#exportAbort.abort()) : null,
      progress,
      blockedReason ? el("p", "muted", blockedReason) : null, status);
  }
  async #export() {
    const selection = this.#selection; if (!selection || this.#mode !== "events" || !this.#canEvents() || !this.#canExport() || !selection.item.permissions.export || this.#exporting || this.#api.readBudgetStopped) return;
    this.#exportAbort.abort(); this.#exportAbort = new AbortController(); const signal = this.#exportAbort.signal;
    const generation = this.#generation; const selected = this.#selectionGeneration;
    this.#exporting = true; this.#exportPages = 0; this.#exportBytes = 0; this.#exportMessage = ""; this.#render();
    try {
      const blob = await this.#api.exportSelection({ view: selection.view, resource: selection.item.resource }, signal, (pages, bytes) => {
        if (this.#closed || generation !== this.#generation || selected !== this.#selectionGeneration) return;
        this.#exportPages = pages; this.#exportBytes = bytes; this.#render();
      });
      if (this.#closed || signal.aborted || generation !== this.#generation || selected !== this.#selectionGeneration) return;
      if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl);
      const url = URL.createObjectURL(blob); this.#downloadUrl = url;
      const name = selection.item.resource.resource_id.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 48) || "selection";
      const link = el("a"); link.href = url; link.download = `ai-guard-${selection.item.resource.kind}-${name}-${selection.view}-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.append(link); link.click(); link.remove();
      setTimeout(() => { URL.revokeObjectURL(url); if (this.#downloadUrl === url) this.#downloadUrl = null; }, 1000);
      this.#exportMessage = `Sélection autorisée entièrement reçue. Téléchargement proposé · ${this.#exportPages} page(s) · fichier JSON de ${blob.size.toLocaleString("fr-FR")} octets.`;
    } catch (error) {
      if (this.#closed || generation !== this.#generation || selected !== this.#selectionGeneration || error instanceof HumanSuperseded) return;
      if (error instanceof HumanApiError && ["permission_denied", "not_found"].includes(error.code)) { this.#denySelection(error.message); this.#refreshActive(true); return; }
      this.#exportMessage = signal.aborted ? "Export annulé. Aucun fichier partiel n’a été téléchargé." :
        error instanceof DOMException && error.name === "TimeoutError" ? "Délai de lecture de l’export dépassé. Aucun fichier partiel n’a été téléchargé." : failure(error);
    } finally { if (!this.#closed && generation === this.#generation && selected === this.#selectionGeneration) { this.#exporting = false; this.#render(); } }
  }
}
