// State of the Journal: the newest authorized events first, then a live stream that starts exactly after
// the page that was read. No DOM and no CSS. One store lives for one selected context.
import { HumanApiError, HumanSuperseded } from "./human-api.ts";
import { translateControlMessage } from "./human-messages.ts";
import { HumanContractError } from "./human-model.ts";
import { sourceError } from "./supervision-store.ts";
import type { HumanEvent, HumanEventPage, HumanRecentEventPage, HumanSelection, ReadReceipt, ResourceRef } from "./human-model.ts";
import type { SourceError, SupervisionClock } from "./supervision-store.ts";

export interface JournalReads {
  readonly readBudgetStopped: boolean;
  recentEvents(selection: HumanSelection, signal?: AbortSignal): Promise<HumanRecentEventPage>;
  listen(selection: HumanSelection, signal: AbortSignal, onPage: (page: HumanEventPage, position: string) => void,
    onStatus: (status: "connecting" | "live" | "retrying" | "closed") => void): Promise<void>;
}
export const JOURNAL_PAGE = 100;
export const JOURNAL_MAX_EVENTS = 1000;
/** A stream the control refuses for a while ("retry") is reopened after 1, 2, 4, 8, 16 and 30 seconds, then stops. */
export const LIVE_RETRY_DELAYS = [1000, 2000, 4000, 8000, 16000, 30000] as const;
/** A stream that stayed connected this long was stable: its next refusal starts a new series of attempts. */
export const LIVE_STABLE_MS = 60000;
export type JournalPhase = "idle" | "loading" | "ready" | "error" | "forbidden" | "refused";
export type LiveState = "off" | "connecting" | "live" | "retrying" | "suspended" | "refused";
export interface JournalState {
  phase: JournalPhase;
  /** Server-side restriction to one authorized resource, or null for the whole authorized selection. */
  resource: ResourceRef | null;
  /** Newest first, without duplicate, at most JOURNAL_MAX_EVENTS. */
  items: HumanEvent[];
  loadedAt: number | null; stale: boolean; busy: boolean; error: SourceError | null;
  /** A failed older page. A refused cursor has to be replaced by a new read from the newest. */
  olderError: (SourceError & { retry: "same_page" | "from_newest" }) | null;
  /** Older authorized events exist and can be read below this window. */
  hasOlder: boolean;
  /** The window reached its bound: its oldest events left it and the older position was dropped. */
  trimmed: boolean;
  live: LiveState; liveMessage: string;
  /** Events delivered by the live stream since the last read from the newest. */
  received: number;
  receipt: ReadReceipt | null;
  closed: boolean;
}
const contextCodes = ["context_required", "context_invalid", "context_expired", "context_revoked"];
/**
 * One short sentence for assistive technology, or null while a read or a connection is in flight. It carries
 * neither a time nor a count: an unchanged state gives the same sentence, so a live batch announces nothing.
 */
export function journalAnnouncement(state: JournalState): string | null {
  if (state.closed || state.busy || state.phase === "idle" || state.phase === "loading" || state.live === "connecting") return null;
  if (state.phase !== "ready") return state.phase === "forbidden" ? "Journal : lecture refusée, événements retirés." :
    state.phase === "refused" ? "Journal : ressource non accordée." : "Journal : lecture en échec, contenu inconnu.";
  const live = { off: "Direct arrêté.", live: "Direct connecté.", retrying: "Direct déconnecté, reconnexion en cours.", suspended: "Direct suspendu, onglet masqué.", refused: "Direct refusé." }[state.live];
  const read = state.stale ? "données périmées, dernière lecture conservée" :
    state.olderError ? "page plus ancienne indisponible, dernières lignes conservées" : "lecture réussie";
  return `Journal : ${read}. ${live}`;
}
const initial = (resource: ResourceRef | null): JournalState => ({ phase: "idle", resource, items: [], loadedAt: null, stale: false, busy: false, error: null,
  olderError: null, hasOlder: false, trimmed: false, live: "off", liveMessage: "", received: 0, receipt: null, closed: false });

export class JournalStore {
  #reads: JournalReads; #clock: SupervisionClock; #onChange: () => void;
  #state: JournalState;
  #generation = 0;
  #abort = new AbortController();
  #stream = new AbortController();
  #older: string | null = null;
  #suspended = false;
  /** Position after the last live batch delivered, from which a refused stream is reopened. */
  #position: string | null = null;
  #retries = 0;
  #retryTimer: unknown = null;
  #liveSince: number | null = null;
  // If a page had more rows, its cursor retains that poll's upper bound across a reconnect.
  #liveWindow: "open" | "interrupted" | null = null;

  constructor(reads: JournalReads, clock: SupervisionClock, onChange: () => void, resource: ResourceRef | null = null) {
    this.#reads = reads; this.#clock = clock; this.#onChange = onChange; this.#state = initial(resource);
  }
  /** Live state. Callers read it and never mutate it. */
  get state(): JournalState { return this.#state; }
  open(): Promise<void> { return this.reload(); }
  #publish() { if (!this.#state.closed) this.#onChange(); }
  #selection(cursor: string | null): HumanSelection {
    return { view: "metadata", limit: JOURNAL_PAGE, ...(this.#state.resource ? { resource: this.#state.resource } : {}), ...(cursor ? { cursor } : {}) };
  }
  /** Returns true when the failure belongs to a superseded read or closed the store. */
  #settled(error: unknown, generation: number): boolean {
    if (generation !== this.#generation || this.#state.closed || error instanceof HumanSuperseded) return true;
    if (error instanceof HumanApiError && (error.status === 401 || contextCodes.includes(error.code))) { this.close(); return true; }
    return false;
  }
  #stopStream(state: LiveState, message = "") {
    this.#stream.abort(); this.#stream = new AbortController();
    if (this.#retryTimer !== null) { this.#clock.clearTimer(this.#retryTimer); this.#retryTimer = null; }
    this.#liveSince = null; this.#liveWindow = null;
    this.#state.live = state; this.#state.liveMessage = message;
  }
  #markLiveGap() {
    this.#state.stale = true;
    if (this.#liveWindow) this.#liveWindow = "interrupted";
  }
  /** Withdraw data whose current access could not be revalidated. */
  #withdraw() {
    const state = this.#state;
    state.items = []; state.loadedAt = null; state.receipt = null; state.hasOlder = false;
    state.received = 0; state.trimmed = false; state.stale = false; state.olderError = null; this.#older = null;
    this.#stopStream("off");
  }

  /** Reads the newest page again and restarts the live stream right after it. */
  async reload(): Promise<void> {
    const state = this.#state;
    if (state.closed) return;
    const generation = ++this.#generation;
    // Reading from the newest in a visible tab ends a suspension, even when the host never called `resume`.
    if (this.#clock.visible()) this.#suspended = false;
    this.#abort.abort(); this.#abort = new AbortController();
    this.#stopStream("off");
    this.#retries = 0; this.#position = null;
    state.busy = true; state.error = null;
    // A failed re-read still cannot replace a rejected cursor.
    if (state.olderError?.retry === "same_page") state.olderError = null;
    if (!state.items.length) state.phase = "loading";
    this.#publish();
    try {
      const page = await this.#reads.recentEvents(this.#selection(null), this.#abort.signal);
      if (generation !== this.#generation || state.closed) return;
      state.phase = "ready"; state.items = page.items; state.loadedAt = this.#clock.now(); state.stale = false; state.trimmed = false;
      state.received = 0; state.receipt = page.read_receipt; state.hasOlder = page.has_more; this.#older = page.next_cursor;
      state.olderError = null;
      state.busy = false;
      this.#listen(page.live_cursor, generation);
    } catch (error) {
      if (this.#settled(error, generation)) return;
      state.busy = false;
      if (error instanceof HumanApiError && error.status === 403) {
        this.#withdraw(); state.phase = "forbidden";
      } else if (error instanceof HumanApiError && error.code === "not_found") {
        state.phase = "refused"; state.items = []; state.receipt = null; state.loadedAt = null; state.stale = false; state.trimmed = false; state.received = 0; state.hasOlder = false; state.olderError = null; this.#older = null;
        state.error = { kind: "server", message: "Aucune ressource autorisée de ce contexte ne correspond à cette limite. Le contrôle ne distingue pas une ressource absente d’une ressource non accordée." };
      } else {
        state.error = sourceError(error); state.stale = state.items.length > 0; state.phase = state.items.length ? "ready" : "error";
      }
    }
    if (generation === this.#generation) this.#publish();
  }
  #listen(cursor: string | null, generation: number) {
    const state = this.#state;
    if (!cursor || state.closed) return;
    this.#position = cursor;
    if (this.#suspended || !this.#clock.visible()) { state.live = "suspended"; return; }
    if (this.#reads.readBudgetStopped) { state.live = "refused"; state.liveMessage = "Budget durable de lecture atteint : le direct est arrêté."; return; }
    const signal = this.#stream.signal; const current = () => generation === this.#generation && !signal.aborted && !state.closed;
    // A reopened stream stays "retrying" until it is connected again.
    if (!this.#retries) state.live = "connecting";
    void this.#reads.listen(this.#selection(cursor), signal, (page, position) => {
      if (!current()) return;
      this.#position = position; this.#retries = 0;
      this.#receive(page.items);
      if (page.items.length && !page.has_more) {
        if (this.#liveWindow !== "interrupted" && !state.error) state.stale = false;
        this.#liveWindow = null;
      } else if (page.has_more && !this.#liveWindow) this.#liveWindow = "open";
      this.#publish();
    }, (status) => {
      if (!current() || status === "connecting" && this.#retries) return;
      state.live = status === "closed" ? "off" : status;
      if (status === "retrying") { this.#markLiveGap(); this.#liveSince = null; }
      // The HTTP connection says nothing about backlog. An empty poll has no audit frame to confirm it.
      else if (status === "live") { state.liveMessage = ""; this.#liveSince = this.#clock.now(); }
      this.#publish();
    }).catch((error: unknown) => {
      if (!current() || this.#settled(error, generation)) return;
      if (error instanceof HumanApiError && error.status === 403) {
        this.#withdraw(); state.phase = "forbidden"; this.#publish(); return;
      }
      this.#markLiveGap();
      const transientHttp = error instanceof HumanApiError && (
        error.retryAction === "retry" ||
        error.status === 502 ||
        error.status === 504 ||
        (error.status === 503 && !["read_profile_unavailable", "not_in_this_build"].includes(error.code))
      );
      const transportError = !(error instanceof HumanApiError) && !(error instanceof HumanContractError);
      if (transientHttp || transportError) {
        const reason = error instanceof HumanApiError && ![502, 503, 504].includes(error.status)
          ? translateControlMessage(error.message, error.code)
          : null;
        this.#retryLive(generation, reason);
        return;
      }
      state.live = "refused";
      state.liveMessage = error instanceof HumanApiError && error.retryAction === "close_unused_streams" ?
        "Trop de flux ouverts pour ce compte. Fermez les onglets inutilisés, puis relisez depuis les plus récents." :
        error instanceof HumanApiError && error.code === "audit_read_budget_exhausted" ?
          "Budget durable de lecture atteint : le direct est arrêté." :
          sourceError(error).message;
      this.#publish();
    });
  }
  /** Immediately reconnects the live stream on explicit user action, resetting bounded retry backoff. */
  reconnectLive(): void {
    const state = this.#state;
    if (state.closed || state.busy || state.phase !== "ready" || this.#reads.readBudgetStopped || !this.#clock.visible()) return;
    if (this.#retryTimer !== null) { this.#clock.clearTimer(this.#retryTimer); this.#retryTimer = null; }
    this.#retries = 0;
    this.#suspended = false;
    if (!this.#position) { void this.reload(); return; }
    this.#stream.abort();
    this.#stream = new AbortController();
    state.liveMessage = "";
    this.#listen(this.#position, this.#generation);
    this.#publish();
  }
  /**
   * The control answered "retry" (gateway unreachable through the dashboard, capacity full for a moment):
   * a disconnection, not a refusal. The stream is reopened from the last delivered position with a growing
   * delay. After the last attempt the stream waits for an explicit reconnection at that position.
   */
  #retryLive(generation: number, reason: string | null) {
    const state = this.#state;
    if (this.#liveSince !== null && this.#clock.now() - this.#liveSince >= LIVE_STABLE_MS) this.#retries = 0;
    this.#liveSince = null;
    const delay = LIVE_RETRY_DELAYS[this.#retries];
    if (delay === undefined) {
      state.live = "off"; this.#retries = 0;
      const detail = reason ? ` ${reason}` : "";
      state.liveMessage = `Le direct n’a pas pu être rétabli après ${LIVE_RETRY_DELAYS.length} tentatives.${detail} Choisissez « Reconnecter maintenant » pour reprendre depuis la dernière position.`;
      this.#publish(); return;
    }
    this.#retries++; state.live = "retrying";
    state.liveMessage = reason ?? "Connexion au contrôle interrompue — nouvelle tentative automatique…";
    this.#retryTimer = this.#clock.setTimer(() => {
      this.#retryTimer = null;
      if (generation !== this.#generation || state.closed) return;
      this.#stream.abort(); this.#stream = new AbortController();
      this.#listen(this.#position, generation);
      if (generation === this.#generation) this.#publish();
    }, delay);
    this.#publish();
  }
  /** A live batch arrives oldest first; the window keeps the newest first and no duplicate. */
  #receive(batch: HumanEvent[]) {
    const state = this.#state; const known = new Set(state.items.map((item) => item.metadata.id));
    const fresh = batch.filter((item) => !known.has(item.metadata.id) && known.add(item.metadata.id)).reverse();
    if (!fresh.length) return;
    state.items = [...fresh, ...state.items]; state.received += fresh.length;
    if (state.items.length > JOURNAL_MAX_EVENTS || state.items.length === JOURNAL_MAX_EVENTS && state.hasOlder) {
      state.items = state.items.slice(0, JOURNAL_MAX_EVENTS);
      // The window can no longer accept an older page. Forget its position and any pending attempt to retry it.
      state.trimmed = true; state.hasOlder = false; state.olderError = null; this.#older = null;
    }
  }

  async loadOlder(): Promise<void> {
    const state = this.#state;
    if (state.closed || state.busy || !this.#older || state.items.length >= JOURNAL_MAX_EVENTS) return;
    const cursor = this.#older;
    const generation = this.#generation; state.busy = true; state.olderError = null; this.#publish();
    try {
      const page = await this.#reads.recentEvents(this.#selection(cursor), this.#abort.signal);
      if (generation !== this.#generation || state.closed || cursor !== this.#older) return;
      const known = new Set(state.items.map((item) => item.metadata.id));
      const merged = [...state.items, ...page.items.filter((item) => !known.has(item.metadata.id))];
      // Events cut off by the bound are a partial coverage even when this page was the last one of the control.
      const cut = merged.length > JOURNAL_MAX_EVENTS;
      state.items = merged.slice(0, JOURNAL_MAX_EVENTS);
      state.loadedAt = this.#clock.now(); state.receipt = page.read_receipt;
      state.hasOlder = page.has_more && state.items.length < JOURNAL_MAX_EVENTS;
      this.#older = state.hasOlder ? page.next_cursor : null;
      state.trimmed = cut || page.has_more && state.items.length >= JOURNAL_MAX_EVENTS; state.error = null;
    } catch (error) {
      if (this.#settled(error, generation)) return;
      if (error instanceof HumanApiError && error.status === 403) { this.#withdraw(); state.phase = "forbidden"; }
      else if (cursor === this.#older) {
        const issue = sourceError(error);
        const retryable = error instanceof HumanApiError ? error.retryAction === "retry" :
          error instanceof TypeError || error instanceof DOMException && error.name === "TimeoutError";
        if (error instanceof HumanApiError && error.code === "invalid_cursor") {
          this.#older = null; state.olderError = { ...issue, retry: "from_newest" };
        } else if (retryable) state.olderError = { ...issue, retry: "same_page" };
        else state.error = issue;
      }
    } finally {
      if (generation === this.#generation) { state.busy = false; this.#publish(); }
    }
  }
  /** Restricts the journal to one resource on the server, or removes the restriction. */
  setResource(resource: ResourceRef | null): Promise<void> {
    if (this.#state.closed) return Promise.resolve();
    this.#state.resource = resource; this.#state.items = []; this.#state.receipt = null; this.#state.stale = false;
    this.#state.trimmed = false; this.#state.received = 0; this.#state.hasOlder = false; this.#state.loadedAt = null;
    this.#state.olderError = null; this.#older = null;
    return this.reload();
  }
  /** The tab is hidden: the stream is closed and nothing is read until `resume`. */
  suspend() {
    if (this.#state.closed) return;
    this.#suspended = true;
    if (this.#state.phase === "ready") {
      this.#stopStream("suspended");
      this.#publish();
    }
  }
  /**
   * Back in the foreground: events may have been missed, so the window restarts from the newest. Called on
   * a tab that is hidden again, it reads nothing and the next return resumes.
   */
  resume() {
    const state = this.#state;
    if (state.closed || !this.#suspended && state.live !== "suspended") return;
    if (!this.#clock.visible()) { this.#suspended = true; return; }
    this.#suspended = false;
    if (state.phase !== "ready") return;
    if (this.#reads.readBudgetStopped) {
      this.#stopStream("refused", "Budget durable de lecture atteint : le direct est arrêté.");
      this.#publish();
    }
    else void this.reload();
  }
  close() {
    if (this.#state.closed) return;
    this.#generation++; this.#abort.abort(); this.#stopStream("off"); this.#older = null;
    this.#state = { ...initial(this.#state.resource), closed: true };
  }
}
