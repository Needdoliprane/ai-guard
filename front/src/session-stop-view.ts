// Accessible inline confirmation and durable receipt widget for nominative session STOP
// (POST /api/v1/human/owned/sessions/{session_id}/stop). No window.confirm(); focus stays managed,
// buttons use aria-disabled during pending requests, and one operation_id survives retries.
import { button, el } from "./dom.ts";
import { HumanApiError, HumanSuperseded } from "./human-api.ts";
import { translateControlMessage } from "./human-messages.ts";
import { launchContextLost } from "./session-launch-flow.ts";
import type { SessionStopReceipt } from "./session-stop-model.ts";

export interface SessionStopHost {
  sessionId: string;
  sendStop: (sessionId: string, operationId: string, signal?: AbortSignal) => Promise<SessionStopReceipt>;
  onAccessDoubt?: () => void;
  onReadStateChange?: () => void;
  newId?: () => string;
}

type StopPhase = "idle" | "confirming" | "sending" | "stopped" | "error";

const shortHash = (hash: string) => `${hash.slice(0, 12)}…${hash.slice(-8)}`;
const mono = (value: string) => el("span", "mono mono-wrap", value);
function row(label: string, value: HTMLElement | string) {
  return el("div", "sl-row", el("span", "sl-row-label", label), typeof value === "string" ? el("span", "sl-row-value", value) : value);
}
function badge(label: string, tone = "neutral") { return el("span", `badge badge-${tone}`, label); }

function stopErrorText(error: unknown): { message: string; retryable: boolean } {
  if (error instanceof HumanApiError) {
    if (error.status === 403 && error.code === "permission_denied") {
      return { message: "Ce contexte ne permet pas d’arrêter cette session.", retryable: false };
    }
    if (error.status === 404 || error.code === "not_found") {
      return { message: "Session introuvable ou non autorisée à l’arrêt dans ce contexte.", retryable: false };
    }
    if (error.code === "audit_unavailable") {
      return { message: "Le journal d’audit obligatoire est indisponible : aucun arrêt n’a été demandé. Réessayez la même opération.", retryable: true };
    }
    if (error.status === 400 || error.code === "invalid_request") {
      return { message: "La demande d’arrêt de session est invalide.", retryable: false };
    }
    return { message: translateControlMessage(error.message, error.code), retryable: error.status >= 500 || error.status === 429 || error.retryAction === "retry" };
  }
  return { message: "Résultat de la demande d’arrêt inconnu : réessayer renvoie la même opération sans doublon.", retryable: true };
}

export class SessionStopWidget {
  readonly element = el("section", "ss-box");
  #host: SessionStopHost;
  #phase: StopPhase = "idle";
  #operationId: string | null = null;
  #receipt: SessionStopReceipt | null = null;
  #error = "";
  #retryable = false;
  #abort = new AbortController();
  #closed = false;
  #announce = el("p", "sr-only");
  #body = el("div", "");

  constructor(host: SessionStopHost) {
    this.#host = host;
    this.#announce.setAttribute("role", "status");
    this.#announce.setAttribute("aria-live", "polite");
    this.element.dataset.sessionStop = host.sessionId;
    this.element.append(this.#announce, this.#body);
    this.#render();
  }

  get reading(): boolean { return this.#phase === "sending"; }
  get sessionId(): string { return this.#host.sessionId; }
  get pendingOperationId(): string | null { return this.#phase === "sending" || (this.#phase === "error" && this.#retryable) ? this.#operationId : null; }

  close() {
    this.#closed = true;
    this.#abort.abort();
    this.element.replaceChildren();
  }

  #newId(): string {
    return this.#host.newId ? this.#host.newId() : globalThis.crypto.randomUUID();
  }

  #say(text: string) {
    this.#announce.textContent = text;
  }

  #openConfirm() {
    if (this.#closed || this.#phase === "sending" || this.#phase === "stopped") return;
    if (!this.#operationId) this.#operationId = this.#newId();
    this.#phase = "confirming";
    this.#error = "";
    this.#render();
    const heading = this.#body.querySelector<HTMLElement>('[data-focus-key="ss-confirm-title"]');
    heading?.focus({ preventScroll: true });
    heading?.scrollIntoView?.({ block: "nearest" });
  }

  #cancelConfirm() {
    if (this.#closed || this.#phase === "sending") return;
    this.#phase = "idle";
    this.#error = "";
    this.#render();
    this.#body.querySelector<HTMLElement>(`[data-focus-key="ss-open-${this.#host.sessionId}"]`)?.focus({ preventScroll: true });
  }

  async #submit() {
    if (this.#closed || this.#phase === "sending" || this.#phase === "stopped") return;
    if (!this.#operationId) this.#operationId = this.#newId();
    const operationId = this.#operationId;
    this.#phase = "sending";
    this.#error = "";
    this.#retryable = false;
    this.#say("Envoi de la demande d’arrêt au contrôle…");
    this.#render();
    this.#host.onReadStateChange?.();
    try {
      const receipt = await this.#host.sendStop(this.#host.sessionId, operationId, this.#abort.signal);
      if (this.#closed) return;
      this.#receipt = receipt;
      this.#phase = "stopped";
      this.#say(receipt.replayed ? "Arrêt déjà enregistré par le contrôle." : "Demande d’arrêt enregistrée dans l’audit durable.");
      this.#render();
      const title = this.#body.querySelector<HTMLElement>('[data-focus-key="ss-receipt-title"]');
      title?.focus({ preventScroll: true });
      title?.scrollIntoView?.({ block: "nearest" });
    } catch (error) {
      if (this.#closed || error instanceof HumanSuperseded) return;
      if (launchContextLost(error)) {
        this.#phase = "error";
        this.#retryable = true;
        this.#error = `Le contexte a expiré pendant la demande d’arrêt ; resélectionnez le contexte pour vérifier l’opération ${operationId}.`;
        this.#render();
        this.#host.onAccessDoubt?.();
        return;
      }
      const classified = stopErrorText(error);
      this.#phase = "error";
      this.#error = classified.message;
      this.#retryable = classified.retryable;
      if (!classified.retryable) this.#operationId = null;
      this.#say(classified.message);
      this.#render();
      const alert = this.#body.querySelector<HTMLElement>('[data-focus-key="ss-error"]');
      alert?.focus({ preventScroll: true });
      alert?.scrollIntoView?.({ block: "nearest" });
    } finally {
      if (!this.#closed) this.#host.onReadStateChange?.();
    }
  }

  #render() {
    if (this.#closed) return;
    const id = this.#host.sessionId;
    const activeKey = document.activeElement instanceof HTMLElement && this.#body.contains(document.activeElement)
      ? document.activeElement.dataset.focusKey : undefined;

    if (this.#phase === "stopped" && this.#receipt) {
      const r = this.#receipt;
      const heading = el("h4", "", "Arrêt de session demandé");
      heading.tabIndex = -1;
      heading.dataset.focusKey = "ss-receipt-title";
      const basisLabel = r.basis === "owner" ? "Initiateur de la session" : "Capacité stop_session (partage métadonnées)";
      this.#body.replaceChildren(
        el("div", "panel sl-card",
          el("div", "sl-card-head", heading, r.replayed ? badge("Rejeu exact", "blue") : badge("Durable", "teal")),
          el("p", "muted", "La demande d’arrêt est enregistrée dans l’audit durable et mise à disposition du broker. L’arrêt effectif du worker reste une observation runtime distincte."),
          el("div", "sl-rows",
            row("Session", mono(r.session_id)),
            row("Identifiant d’arrêt", mono(r.stop_id)),
            row("Opération d’arrêt", mono(r.operation_id)),
            row("Lancement lié", mono(r.launch_operation_id)),
            row("Fondement", basisLabel),
            row("Audit durable", `séquence ${r.audit_seq} · ${shortHash(r.audit_hash)}`)),
        ),
      );
      return;
    }

    if (this.#phase === "idle") {
      const openBtn = button("Arrêter la session", "button button-secondary", () => this.#openConfirm());
      openBtn.dataset.focusKey = `ss-open-${id}`;
      this.#body.replaceChildren(el("div", "ss-actions", openBtn));
      return;
    }

    const sending = this.#phase === "sending";
    const heading = el("h4", "", "Confirmer l’arrêt de la session");
    heading.tabIndex = -1;
    heading.dataset.focusKey = "ss-confirm-title";
    const confirmBtn = button(
      this.#phase === "error" && this.#retryable ? "Réessayer la même opération d’arrêt" : "Confirmer l’arrêt",
      "button button-primary",
      () => { if (!sending) void this.#submit(); },
    );
    confirmBtn.dataset.focusKey = `ss-confirm-${id}`;
    confirmBtn.setAttribute("aria-disabled", String(sending));
    if (sending) confirmBtn.setAttribute("aria-busy", "true");

    const cancelBtn = button("Annuler", "button button-secondary", () => { if (!sending) this.#cancelConfirm(); });
    cancelBtn.dataset.focusKey = `ss-cancel-${id}`;
    cancelBtn.setAttribute("aria-disabled", String(sending));

    const errorNode = this.#phase === "error" && this.#error ? (() => {
      const node = el("p", "control-error", this.#error);
      node.setAttribute("role", "alert");
      node.tabIndex = -1;
      node.dataset.focusKey = "ss-error";
      return node;
    })() : null;

    const confirmBox = el("div", "ss-confirm",
      heading,
      el("p", "", "Cette action enregistre un arrêt durable dans l’audit du contrôle pour la session\u00a0: ", mono(id), "."),
      this.#operationId ? el("p", "muted", "Identifiant d’opération stable\u00a0: ", mono(this.#operationId)) : null,
      el("p", "muted", "Le broker lit cet arrêt depuis sa file d’arrêts ; une session arrêtée ne peut plus recevoir de nouvelle réservation."),
      sending ? el("p", "sl-phase", "Enregistrement de la demande d’arrêt auprès du contrôle…") : null,
      errorNode,
      el("div", "ss-actions", this.#phase === "error" && !this.#retryable ? null : confirmBtn, cancelBtn),
    );
    confirmBox.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !sending) {
        event.stopPropagation();
        event.preventDefault();
        this.#cancelConfirm();
      }
    });
    this.#body.replaceChildren(confirmBox);

    if (activeKey) {
      const same = this.#body.querySelector<HTMLElement>(`[data-focus-key="${activeKey}"]`);
      if (same && document.activeElement !== same) same.focus({ preventScroll: true });
    }
  }
}
