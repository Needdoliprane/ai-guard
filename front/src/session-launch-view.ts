// "Nouvelle session": the prepare→launch journey of the selected personal context, driven by the owned human routes.
// DOM only: the wire, the bounds and the life of the request come from session-launch-model.ts and session-launch-flow.ts;
// Rust resolves the target, authorizes every step and commits the mandatory audit before any effect. Every value shown
// comes from a control receipt; an unknown broker-side fact stays unknown, and an accepted launch is never a running worker.
import { button, el } from "./dom.ts";
import { controlTime, copyReference } from "./control-reference.ts";
import { fractionBar } from "./overview-chart.ts";
import { HumanSuperseded, type HumanApiClient } from "./human-api.ts";
import { CONVERSATION_UNAVAILABLE, translateControlMessage } from "./human-messages.ts";
import type { HumanContext } from "./human-model.ts";
import { isNonNilCanonicalUuid } from "./session-message-model.ts";
import { SESSION_PREPARE_TTL_MS, TARGET_PROBLEM_TEXT, preparationExpired, sessionLaunchOffers, targetReferenceProblems,
  type ConversationLaunchMode, type SessionConversationBinding, type SessionLaunchReceipt, type SessionPrepareReceipt } from "./session-launch-model.ts";
import { LAUNCH_OUTCOME_UNKNOWN, SESSION_PHASE_TEXT, SessionLaunchJourney, launchContextLost } from "./session-launch-flow.ts";
import { SessionStopWidget } from "./session-stop-view.ts";
import { SessionTargetPicker } from "./session-target-picker.ts";

export interface PendingSessionOperation {
  kind: "prepare" | "launch";
  operationId: string;
}
export interface SessionLaunchHost {
  context: HumanContext;
  api: Pick<HumanApiClient, "sessionPrepare" | "sessionLaunch"> & Partial<Pick<HumanApiClient, "sessionTargets" | "sessionPreparation" | "sessionStop">>;
  /** A refusal whose reason could not be read: the host reads the identity again and withdraws what became forbidden. */
  onAccessDoubt: () => void;
  onReadStateChange: () => void;
  /** A committed launch receipt: the host may derive the real conversation destination of the send-instruction journey. */
  onLaunched?: (receipt: SessionLaunchReceipt) => void;
  onInspectConversation?: (sessionId: string) => void;
  /** Operation preserved across a context expiration so the operator can check or reconcile its status. */
  recoveredOperation?: PendingSessionOperation | null;
  now?: () => number;
}
const mono = (text: string) => el("span", "mono mono-wrap", text);
const shortHash = (hash: string) => `${hash.slice(0, 12)}…${hash.slice(-8)}`;
function row(label: string, value: HTMLElement | string) {
  return el("div", "sl-row", el("span", "sl-row-label", label), typeof value === "string" ? el("span", "sl-row-value", value) : value);
}
function badge(label: string, tone = "neutral") { return el("span", `badge badge-${tone}`, label); }

export class SessionLaunchView {
  readonly element = el("div", "sl");
  #host: SessionLaunchHost;
  #journey = new SessionLaunchJourney();
  #closed = false;
  #abort = new AbortController();
  #expiryTimer: ReturnType<typeof setTimeout> | undefined;
  /** The exact prepare intent last sent, kept so a retry replays the identical body (same operation, same deadline). */
  #intent: { target: string; revision: number | bigint; expiresAt: string; conversation?: ConversationLaunchMode; key: string } | null = null;
  #problems: ("target" | "revision")[] = [];
  #recoveredOperation: PendingSessionOperation | null = null;
  #reconcilingRecovery = false;
  #recoveryNotice = "";
  #lookup = el("details", "sl-lookup");
  #lookupInput = el("input", "text-input sl-input");
  #lookupStatus = el("p", "field-help");
  #lookupSubmit = el("button", "button button-secondary", "Relire la préparation");

  #stopWidget: SessionStopWidget | null = null;
  #stopSessionId: string | null = null;
  #announce = el("p", "sr-only"); #said = "";
  #targetInput = el("input", "text-input sl-input");
  #revisionInput = el("input", "text-input sl-input");
  #targetPicker: SessionTargetPicker | null = null;
  #manual = true;
  #conversation: ConversationLaunchMode | undefined;
  #conversationUnavailable = false;
  #conversationChoice = el("input");
  #conversationInfo = el("p", "field-help mono mono-wrap");
  #conversationField = el("div", "sl-field");
  #referenceFields = el("div", "sl-field");
  #modeButton = button("Saisir une référence manuellement", "button button-quiet", () => this.#toggleMode());
  #problemSlot = el("div", "sl-notice-slot");
  #offerSlot = el("div", "sl-notice-slot");
  #recoverySlot = el("div", "sl-notice-slot");
  #prepareButton = el("button", "button button-primary", "Préparer le lancement");
  #resetButton = button("Recommencer", "button button-secondary", () => { if (!this.#journey.sending) this.#reset(); });
  #formEl = el("form", "sl-form-fields");
  #stepper = el("ol", "sl-stepper");
  #form = el("section", "panel sl-form");
  #status = el("section", "sl-status");
  #result = el("section", "sl-result");

  constructor(host: SessionLaunchHost) {
    this.#host = host;
    this.#recoveredOperation = host.recoveredOperation ?? null;
    this.#announce.setAttribute("role", "status"); this.#announce.setAttribute("aria-live", "polite");
    this.#status.tabIndex = -1;
    this.#formEl.noValidate = true;
    this.#formEl.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.#prepare();
    });

    this.#targetInput.id = "sl-target";
    this.#targetInput.type = "text"; this.#targetInput.autocomplete = "off"; this.#targetInput.spellcheck = false;
    this.#targetInput.required = true; this.#targetInput.dataset.focusKey = "sl-target";
    this.#targetInput.setAttribute("aria-describedby", "sl-target-help");

    this.#revisionInput.id = "sl-revision";
    this.#revisionInput.type = "text"; this.#revisionInput.inputMode = "numeric"; this.#revisionInput.autocomplete = "off";
    this.#revisionInput.required = true; this.#revisionInput.dataset.focusKey = "sl-revision";
    this.#revisionInput.setAttribute("aria-describedby", "sl-revision-help");

    this.#targetInput.addEventListener("input", () => {
      if (this.#problems.includes("target")) {
        this.#problems = this.#problems.filter((item) => item !== "target");
        this.#paintForm();
      }
    });
    this.#revisionInput.addEventListener("input", () => {
      if (this.#problems.includes("revision")) {
        this.#problems = this.#problems.filter((item) => item !== "revision");
        this.#paintForm();
      }
    });

    this.#prepareButton.type = "submit";
    this.#prepareButton.dataset.focusKey = "sl-prepare";
    this.#prepareButton.addEventListener("click", (event) => {
      event.preventDefault();
      if (!this.#journey.sending && !this.#prepareButton.disabled && this.#prepareButton.getAttribute?.("aria-disabled") !== "true") {
        void this.#prepare();
      }
    });
    this.#resetButton.dataset.focusKey = "sl-reset";

    const targetLabel = el("label", "field-label", "Identifiant de la cible");
    targetLabel.htmlFor = this.#targetInput.id;
    const targetHelp = el("p", "field-help", "UUID fourni par l’opérateur pour cette cible autorisée.");
    targetHelp.id = "sl-target-help";

    const revisionLabel = el("label", "field-label", "Révision de la cible");
    revisionLabel.htmlFor = this.#revisionInput.id;
    const revisionHelp = el("p", "field-help", "Numéro communiqué avec l’identifiant de la cible.");
    revisionHelp.id = "sl-revision-help";

    this.#referenceFields.append(el("div", "sl-field", targetLabel, this.#targetInput, targetHelp),
      el("div", "sl-field", revisionLabel, this.#revisionInput, revisionHelp));
    this.#conversationChoice.id = "sl-conversation-mode"; this.#conversationChoice.type = "checkbox";
    this.#conversationChoice.dataset.focusKey = "sl-conversation-mode";
    this.#conversationChoice.addEventListener("change", () => this.#paintForm());
    const conversationLabel = el("label", "sl-mode-choice", this.#conversationChoice, "Activer le mode conversation");
    this.#conversationInfo.id = "sl-conversation-protocol";
    this.#conversationChoice.setAttribute("aria-describedby", this.#conversationInfo.id);
    this.#conversationField.append(conversationLabel, this.#conversationInfo);
    const readTargets = host.api.sessionTargets?.bind(host.api);
    if (sessionLaunchOffers(host.context).prepare && host.context.mode === "personal" && readTargets) {
      this.#manual = false;
      this.#targetPicker = new SessionTargetPicker(readTargets,
        target => {
          this.#targetInput.value = target?.launch_target_id ?? "";
          this.#revisionInput.value = target?.revision ?? "";
          this.#setConversation(target?.conversation, target?.conversation_unavailable);
          this.#problems = [];
          this.#paintForm();
        }, host.onReadStateChange, host.onAccessDoubt);
      this.#modeButton.dataset.focusKey = "sl-target-mode";
      this.#formEl.append(this.#targetPicker.element, el("div", "sl-actions", this.#modeButton));
    }
    // Keep the form inputs permanently attached so typing never detaches or blurs the active field.
    // Status and validation alerts appear ABOVE the actions so they remain visible above the fold.
    this.#formEl.append(
      this.#referenceFields,
      this.#conversationField,
      this.#recoverySlot,
      this.#problemSlot,
      this.#offerSlot,
      this.#status,
      el("div", "sl-actions", this.#prepareButton, this.#resetButton));
    this.#stepper.setAttribute("aria-label", "Étapes du lancement");
    this.#form.append(
      this.#stepper,
      el("h2", "", "Nouvelle session IA"),
      el("p", "muted", "Préparez la cible puis confirmez le lancement. Le contrôle choisit le fournisseur et les ressources."),
      this.#formEl);
    if (sessionLaunchOffers(host.context).prepare && host.api.sessionPreparation) {
      this.#lookupInput.id = "sl-lookup-operation";
      this.#lookupInput.autocomplete = "off"; this.#lookupInput.spellcheck = false;
      this.#lookupInput.dataset.focusKey = "sl-lookup-operation";
      this.#lookupSubmit.type = "submit"; this.#lookupSubmit.dataset.focusKey = "sl-lookup-submit";
      const label = el("label", "field-label", "UUID de l’opération de préparation");
      label.htmlFor = this.#lookupInput.id;
      const form = el("form", "sl-fields", el("div", "sl-field", label, this.#lookupInput), this.#lookupSubmit, this.#lookupStatus);
      this.#lookupStatus.setAttribute("role", "status");
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (this.#closed || this.#journey.phase !== "editing" || this.#reconcilingRecovery || this.#recoveredOperation) return;
        const id = this.#lookupInput.value.trim();
        if (!isNonNilCanonicalUuid(id)) {
          this.#lookupStatus.textContent = "Saisissez un UUID de préparation valide.";
          this.#lookupInput.focus(); return;
        }
        void this.#reconcilePreparation(id, true);
      });
      this.#lookup.append(el("summary", "", "Reprendre une préparation existante"), form);
      this.#form.append(this.#lookup);
    }
    this.element.append(this.#form, this.#announce, this.#result);
    this.#render();
  }
  get reading() { return this.#journey.sending || this.#reconcilingRecovery || this.#stopWidget?.reading === true || this.#targetPicker?.reading === true; }
  /** Active or unresolved prepare/launch operation identifier to preserve across context expiration. */
  pendingOperation(): PendingSessionOperation | null {
    return this.#journey.pendingOperation() ?? this.#recoveredOperation;
  }
  start() { void this.refresh(); }
  async refresh() {
    this.#render();
    if (!this.#manual) await this.#targetPicker?.refresh();
  }
  close() {
    this.#closed = true; this.#abort.abort(); clearTimeout(this.#expiryTimer);
    this.#stopWidget?.close(); this.#stopWidget = null; this.#stopSessionId = null;
    this.#targetPicker?.close(); this.#targetPicker = null;
    this.#targetInput.value = ""; this.#revisionInput.value = "";
    this.#intent = null; this.#journey = new SessionLaunchJourney(); this.element.replaceChildren();
  }
  #now() { return this.#host.now?.() ?? Date.now(); }
  #say(text: string) { if (this.#said !== text) { this.#said = text; this.#announce.textContent = text; } }

  #setConversation(mode?: ConversationLaunchMode, unavailable = false) {
    this.#conversation = mode;
    this.#conversationUnavailable = unavailable;
    this.#conversationChoice.checked = false;
    this.#conversationField.hidden = !mode && !unavailable;
    this.#conversationInfo.textContent = unavailable ? CONVERSATION_UNAVAILABLE : mode ? `${mode.profile} · ${mode.protocol} · révision ${mode.client_revision}` : "";
  }

  #toggleMode() {
    const picker = this.#targetPicker;
    if (!picker || this.#modeButton.disabled) return;
    this.#manual = !this.#manual;
    this.#setConversation();
    picker.clear(); this.#targetInput.value = ""; this.#revisionInput.value = ""; this.#problems = [];
    this.#render();
    if (this.#manual) this.#targetInput.focus();
    else void picker.refresh();
  }

  #paintStepper() {
    const phase = this.#journey.phase;
    const activeIndex = phase === "launched" ? 2 :
      phase === "prepared" || phase === "launching" || this.#journey.launchUnknown ? 1 : 0;
    const steps = ["1. Cible", "2. Préparation", "3. Lancement"];
    this.#stepper.replaceChildren(...steps.map((label, index) => {
      const state = phase === "launched" ? "done" : index < activeIndex ? "done" : index === activeIndex ? "active" : "pending";
      const item = el("li", "sl-step", label);
      item.dataset.stepState = state;
      if (state === "active") item.setAttribute("aria-current", "step");
      return item;
    }));
  }
  #render() {
    if (this.#closed) return;
    this.#paintStepper(); this.#paintForm(); this.#paintStatus(); this.#paintResult();
    this.#host.onReadStateChange();
  }
  #paintForm() {
    const offers = sessionLaunchOffers(this.#host.context);
    const sending = this.#journey.sending || this.#reconcilingRecovery;
    const prepared = this.#journey.phase === "prepared" || this.#journey.phase === "launched";
    const launchUnknown = this.#journey.launchUnknown;
    const retryPrepare = !launchUnknown && this.#journey.phase === "unknown" && this.#intent !== null;
    const fixedIntent = sending || prepared || launchUnknown || retryPrepare;
    this.#lookup.hidden = this.#journey.phase !== "editing" || this.#recoveredOperation !== null;
    this.#lookupSubmit.setAttribute("aria-disabled", String(sending));
    this.#lookupInput.readOnly = sending;
    this.#targetPicker?.lock(fixedIntent);
    if (this.#targetPicker) this.#targetPicker.element.hidden = this.#manual;
    this.#referenceFields.hidden = !this.#manual && !this.#targetInput.value;
    this.#referenceFields.className = !this.#manual && this.#targetInput.value ? "sl-field sl-ref-compact" : "sl-field";
    this.#modeButton.disabled = fixedIntent;
    this.#conversationField.hidden = prepared || launchUnknown || !this.#conversation && !this.#conversationUnavailable;
    this.#conversationChoice.disabled = fixedIntent || this.#conversationUnavailable;
    this.#modeButton.textContent = this.#manual ? "Choisir dans la liste des cibles" : "Saisir une référence manuellement";
    this.#targetInput.readOnly = fixedIntent || !this.#manual;
    this.#revisionInput.readOnly = fixedIntent || !this.#manual;
    this.#prepareButton.textContent = retryPrepare ? "Réessayer la même préparation" : "Préparer le lancement";
    this.#prepareButton.dataset.focusKey = retryPrepare ? "sl-prepare-retry" : "sl-prepare";
    // Keep the button focusable with aria-disabled while in-flight so focus never drops to <body> (docs/ui.md).
    this.#prepareButton.disabled = !offers.prepare || this.#conversationUnavailable || prepared || launchUnknown || (!this.#manual && !this.#targetInput.value) ||
      (this.#conversation !== undefined && !this.#conversationChoice.checked);
    this.#prepareButton.setAttribute("aria-disabled", String(sending || this.#prepareButton.disabled));
    this.#prepareButton.setAttribute("aria-busy", String(sending));

    this.#resetButton.disabled = launchUnknown || (this.#journey.phase === "editing" && !this.#intent && !this.#recoveredOperation);
    this.#resetButton.setAttribute("aria-disabled", String(sending || this.#resetButton.disabled));

    const targetInvalid = this.#problems.includes("target");
    const revisionInvalid = this.#problems.includes("revision");
    if (targetInvalid) {
      this.#targetInput.setAttribute("aria-invalid", "true");
      this.#targetInput.setAttribute("aria-errormessage", "sl-target-error");
      this.#targetInput.setAttribute("aria-describedby", "sl-target-help sl-target-error");
    } else {
      this.#targetInput.removeAttribute?.("aria-invalid");
      this.#targetInput.removeAttribute?.("aria-errormessage");
      this.#targetInput.setAttribute("aria-describedby", "sl-target-help");
    }
    if (revisionInvalid) {
      this.#revisionInput.setAttribute("aria-invalid", "true");
      this.#revisionInput.setAttribute("aria-errormessage", "sl-revision-error");
      this.#revisionInput.setAttribute("aria-describedby", "sl-revision-help sl-revision-error");
    } else {
      this.#revisionInput.removeAttribute?.("aria-invalid");
      this.#revisionInput.removeAttribute?.("aria-errormessage");
      this.#revisionInput.setAttribute("aria-describedby", "sl-revision-help");
    }

    if (this.#problems.length) {
      const alert = el("div", "control-error", ...this.#problems.map((problem) => {
        const line = el("p", "", TARGET_PROBLEM_TEXT[problem]);
        line.id = problem === "target" ? "sl-target-error" : "sl-revision-error";
        return line;
      }));
      alert.setAttribute("role", "alert");
      this.#problemSlot.replaceChildren(alert);
    } else {
      this.#problemSlot.replaceChildren();
    }

    if (this.#recoveredOperation) {
      const op = this.#recoveredOperation;
      const canVerify = op.kind === "prepare" && offers.prepare && typeof this.#host.api.sessionPreparation === "function";
      const verifyBtn = canVerify ? button("Vérifier l’état de la préparation", "button button-secondary", () => {
        if (!this.#reconcilingRecovery) void this.#reconcilePreparation(op.operationId);
      }) : null;
      if (verifyBtn) {
        verifyBtn.dataset.focusKey = "sl-recover-prepare";
        verifyBtn.setAttribute("aria-disabled", String(sending));
      }
      const dismissBtn = button("Effacer ce rappel", "button button-quiet", () => {
        if (sending) return;
        this.#recoveredOperation = null;
        this.#recoveryNotice = "";
        this.#paintForm();
      });
      dismissBtn.dataset.focusKey = "sl-recover-dismiss";
      dismissBtn.setAttribute("aria-disabled", String(sending));
      const box = el("div", "notice notice-info retention-notice",
        el("div", "",
          el("p", "", `Opération ${op.kind === "launch" ? "de lancement" : "de préparation"} interrompue lors de l’expiration du contexte précédent\u00a0: `, mono(op.operationId), "."),
          this.#recoveryNotice ? el("p", "muted", this.#recoveryNotice) : null,
          el("div", "sl-actions", verifyBtn, dismissBtn)));
      box.setAttribute("role", "status");
      this.#recoverySlot.replaceChildren(box);
    } else {
      this.#recoverySlot.replaceChildren();
    }

    if (!offers.prepare) {
      this.#offerSlot.replaceChildren(el("p", "control-error", "Ce contexte n’offre pas la préparation de lancement : aucune requête n’est émise. Faites vérifier vos droits."));
    } else {
      this.#offerSlot.replaceChildren();
    }
  }
  async #reconcilePreparation(operationId: string, fromLookup = false) {
    if (this.#closed || this.#journey.sending || this.#reconcilingRecovery || !this.#host.api.sessionPreparation) return;
    this.#reconcilingRecovery = true;
    this.#recoveryNotice = "Vérification de la préparation retenue auprès du contrôle…";
    if (fromLookup) this.#lookupStatus.textContent = this.#recoveryNotice;
    this.#render();
    try {
      const receipt = await this.#host.api.sessionPreparation(operationId, this.#abort.signal);
      if (this.#closed) return;
      this.#recoveredOperation = null;
      this.#recoveryNotice = "";
      this.#journey.preparation = receipt;
      this.#journey.phase = "prepared";
      this.#lookupInput.value = ""; this.#lookupStatus.textContent = "";
      this.#setConversation();
      this.#targetInput.value = receipt.launch_target_id;
      this.#revisionInput.value = String(receipt.target_revision);
      this.#say("Préparation retenue retrouvée auprès du contrôle.");
    } catch (error) {
      if (this.#closed || error instanceof HumanSuperseded) return;
      if (launchContextLost(error)) { this.#host.onAccessDoubt(); return; }
      this.#recoveryNotice = error instanceof Error ? translateControlMessage(error.message) : "Impossible de vérifier cette préparation.";
      if (fromLookup) this.#lookupStatus.textContent = this.#recoveryNotice;
    } finally {
      this.#reconcilingRecovery = false;
      if (!this.#closed) {
        this.#render();
        if (fromLookup && this.#journey.phase === "prepared") {
          const launch = this.#result.querySelector<HTMLButtonElement>('[data-focus-key="sl-launch"]');
          (launch && !launch.disabled ? launch : this.#status).focus({ preventScroll: true });
        }
      }
    }
  }
  #paintStatus() {
    const phase = this.#journey.phase;
    if (phase === "editing") { this.#status.replaceChildren(); return; }
    if (phase === "preparing" || phase === "launching" || phase === "prepared") {
      this.#status.replaceChildren(el("p", "sl-phase", SESSION_PHASE_TEXT[phase]));
      this.#say(SESSION_PHASE_TEXT[phase]); return;
    }
    if (phase === "launched") { this.#status.replaceChildren(); this.#say("Lancement accepté par le contrôle."); return; }
    // A distinct refusal: the category is always named, then the control's own message and its retry action.
    const error = this.#journey.error;
    const retry = error?.retryAction === "contact_operator" ? " Action requise\u00a0: contactez l’opérateur." :
      error?.retryAction === "review_permissions" ? " Faites vérifier vos permissions sur ce périmètre." :
      error?.retryAction === "reread" ? " Vérifiez l’identifiant et la révision à jour auprès de l’opérateur avant de recommencer." : "";
    const conversationRefused = error && (error.code === "conversation_unavailable" || error.code === "conversation_incompatible");
    const category = conversationRefused ? translateControlMessage(error.message, error.code) : SESSION_PHASE_TEXT[phase];
    const children: (HTMLElement | string)[] = [el("p", "control-error", category)];
    if (conversationRefused) children.push(el("p", "muted", "Relisez les cibles autorisées avant de préparer un nouveau lancement."));
    else if (error) children.push(el("p", "muted", `${translateControlMessage(error.message, error.code)}${retry}`));
    if (phase === "unknown" && category !== LAUNCH_OUTCOME_UNKNOWN) children.push(el("p", "muted", LAUNCH_OUTCOME_UNKNOWN));
    this.#status.replaceChildren(...children);
    this.#say(category);
  }
  #paintResult() {
    const phase = this.#journey.phase;
    if (phase === "launched" && this.#journey.receipt) { this.#result.replaceChildren(this.#launchCard(this.#journey.receipt)); return; }
    if (this.#stopWidget) { this.#stopWidget.close(); this.#stopWidget = null; this.#stopSessionId = null; }
    const preparation = this.#journey.preparation;
    if (preparation && (phase === "prepared" || phase === "launching" || phase === "unknown")) {
      this.#result.replaceChildren(this.#prepareCard(preparation)); return;
    }
    this.#result.replaceChildren();
  }
  #prepareCard(receipt: SessionPrepareReceipt) {
    const offers = sessionLaunchOffers(this.#host.context);
    const expired = preparationExpired(receipt, this.#now());
    const sending = this.#journey.phase === "launching";
    const retryLaunch = this.#journey.launchUnknown;
    this.#scheduleExpiry(receipt);
    const launch = button(retryLaunch ? "Réessayer le même lancement" : "Lancer la session", "button button-primary", () => {
      if (!this.#journey.sending && !launch.disabled && launch.getAttribute?.("aria-disabled") !== "true") void this.#launch();
    });
    launch.dataset.focusKey = retryLaunch ? "sl-launch-retry" : "sl-launch";
    launch.disabled = !offers.launch || (!retryLaunch && (expired || this.#journey.phase === "unknown"));
    launch.setAttribute("aria-disabled", String(sending || launch.disabled));
    launch.setAttribute("aria-busy", String(sending));
    const hashEl = el("span", "mono mono-wrap", shortHash(receipt.input_hash));
    hashEl.title = receipt.input_hash;
    const auditEl = el("span", "mono mono-wrap", `séquence ${receipt.audit_seq} · ${shortHash(receipt.audit_hash)}`);
    auditEl.title = receipt.audit_hash;
    const remainingMs = Math.max(0, Date.parse(receipt.expires_at) - this.#now());
    const ttlCapped = Math.min(remainingMs, SESSION_PREPARE_TTL_MS);
    const ttlSeconds = Math.ceil(remainingMs / 1000);
    const ttlLevel = remainingMs <= 60_000 ? "danger" : remainingMs <= 120_000 ? "warn" : "normal";
    const card = el("div", "panel sl-card",
      el("div", "sl-card-head", el("h3", "", "Préparation retenue"), receipt.replayed ? badge("Rejeu exact", "blue") : badge("Durable", "teal"),
        expired ? badge("Expirée", "amber") : null),
      !expired ? el("div", "sl-ttl-bar",
        fractionBar(`Validité restante de la préparation · ${ttlSeconds} s`, BigInt(ttlCapped), BigInt(SESSION_PREPARE_TTL_MS), ttlLevel),
        el("span", "mono muted", `Valide ~${ttlSeconds} s`)) : null,
      el("div", "sl-rows",
        row("Cible", mono(receipt.launch_target_id)),
        row("Révision retenue", String(receipt.target_revision)),
        receipt.conversation ? row("Mode retenu", "Conversation") : null,
        receipt.conversation ? row("Profil", mono(receipt.conversation.profile)) : null,
        receipt.conversation ? row("Protocole", mono(receipt.conversation.protocol)) : null,
        receipt.conversation ? row("Révision du client", mono(receipt.conversation.client_revision)) : null,
        row("Expire le", controlTime(receipt.expires_at))),
      el("details", "", el("summary", "", "Références de préparation et d’audit"), el("div", "sl-rows",
        row("Identifiant de préparation", mono(receipt.preparation_id)),
        row("Opération de préparation", mono(receipt.operation_id)),
        row("Empreinte de l’intention", hashEl),
        row("Audit durable", auditEl))),
      !offers.launch ? el("p", "control-error", "Ce contexte n’offre pas le lancement de session : la préparation est retenue mais aucun lancement n’est émis. Faites vérifier vos droits.") : null,
      expired ? el("p", "control-error", retryLaunch
        ? "La préparation a expiré. Réessayez le même lancement pour retrouver son résultat auprès du contrôle."
        : "La préparation a expiré : elle ne peut plus être lancée. Recommencez une préparation.") : null,
      el("div", "sl-actions", launch));
    return card;
  }
  #launchCard(receipt: SessionLaunchReceipt) {
    const binding = receipt.conversation;
    const title = el("h3", "", "Lancement accepté");
    title.tabIndex = -1;
    title.dataset.focusKey = "sl-launch-receipt";
    const stopNode = this.#sessionStopNode(receipt);
    const inputHashEl = el("span", "mono mono-wrap", shortHash(receipt.input_hash));
    inputHashEl.title = receipt.input_hash;
    return el("div", "panel sl-card",
      el("div", "sl-card-head", title, receipt.replayed ? badge("Rejeu exact", "blue") : badge("Durable", "teal")),
      el("p", "control-warning sl-warning", "Le contrôle a autorisé ce lancement. L’admission du broker et le démarrage du worker restent à observer."),
      el("div", "sl-rows",
        row("Session", copyReference("session", receipt.session_id)),
        row("Cible", mono(receipt.launch_target_id)),
        row("Révision", String(receipt.target_revision))),
      el("details", "", el("summary", "", "Références de lancement et d’audit"), el("div", "sl-rows",
        row("Identifiant de lancement", mono(receipt.launch_id)),
        row("Opération de lancement", mono(receipt.operation_id)),
        row("Empreinte de l’intention", inputHashEl),
        row("Grant nominatif", `révision ${receipt.grant_revision} · audit ${receipt.grant_audit_seq}`),
        row("Audit de lancement", `séquence ${receipt.audit_seq} · ${shortHash(receipt.audit_hash)}`),
        row("Préparation consommée", mono(receipt.preparation_operation_id)))),
      this.#host.onInspectConversation && isNonNilCanonicalUuid(receipt.session_id)
        ? el("div", "sl-actions", button("Consulter le canal", "button button-secondary", () => this.#host.onInspectConversation?.(receipt.session_id))) : null,
      stopNode,
      this.#conversationCard(binding));
  }
  #sessionStopNode(receipt: SessionLaunchReceipt): HTMLElement | null {
    const sessionId = receipt.session_id;
    const sendStop = this.#host.api.sessionStop;
    // The control returns this launch receipt only to its authenticated initiator, including on an exact replay.
    if (!sendStop || this.#host.context.mode !== "personal" || receipt.conversation.tenant_id !== this.#host.context.tenant_id ||
      !isNonNilCanonicalUuid(sessionId)) return null;
    if (!this.#stopWidget || this.#stopSessionId !== sessionId) {
      this.#stopWidget?.close();
      this.#stopSessionId = sessionId;
      this.#stopWidget = new SessionStopWidget({
        sessionId,
        sendStop: (id, opId, signal) => sendStop.call(this.#host.api, id, opId, signal),
        onAccessDoubt: () => this.#host.onAccessDoubt(),
        onReadStateChange: () => this.#host.onReadStateChange(),
      });
    }
    return this.#stopWidget.element;
  }
  #conversationCard(binding: SessionConversationBinding) {
    const unknown = (value: string | null) => value === null ? el("span", "muted", "Inconnu") : mono(value);
    return el("div", "sl-conversation",
      el("h4", "", "Canal de conversation retenu"),
      el("p", "muted", "Renseigné dès l’admission du broker."),
      el("details", "", el("summary", "", "Liaison préparée et échéance"), el("div", "sl-rows",
        row("Statut", badge("Préparé", "neutral")),
        row("Tenant", binding.tenant_id),
        row("Source", mono(binding.source_id)),
        row("Époque d’entrée", String(binding.input_epoch)),
        row("Broker", unknown(binding.broker_id)),
        row("Incarnation", unknown(binding.broker_incarnation)),
        row("Worker", unknown(binding.worker_id)),
        row("Tentative", unknown(binding.attempt_id)),
        row("Instance runtime", unknown(binding.runtime_instance)),
        row("Fournisseur", unknown(binding.provider)),
        row("Protocole", unknown(binding.protocol)),
        row("Expire le", controlTime(binding.expires_at)))));
  }
  #scheduleExpiry(receipt: SessionPrepareReceipt) {
    clearTimeout(this.#expiryTimer);
    const remaining = Date.parse(receipt.expires_at) - this.#now();
    if (remaining <= 0) return;
    this.#expiryTimer = setTimeout(() => { if (!this.#closed) this.#render(); }, Math.min(remaining, 2147483647) + 25);
  }
  #reset() {
    if (this.#journey.sending || this.#reconcilingRecovery || this.#journey.launchUnknown) return;
    this.#journey.reset(); this.#intent = null; this.#problems = [];
    this.#conversationChoice.checked = false;
    this.#recoveredOperation = null; this.#recoveryNotice = "";
    this.#abort = new AbortController(); clearTimeout(this.#expiryTimer);
    this.#say("");
    this.#render();
    const input = this.#manual ? this.#targetInput : this.#targetPicker?.select;
    input?.focus({ preventScroll: true });
    input?.scrollIntoView?.({ block: "nearest" });
  }
  #withdrawStaleTargets() {
    const phase = this.#journey.phase;
    if (!this.#targetPicker || phase !== "conflict" && phase !== "refused" && phase !== "not_found") return;
    this.#targetPicker.clear(phase === "conflict" ? "La référence a pu changer. Relisez les cibles pour choisir la révision actuelle." :
      "Cette cible n’est plus disponible. Relisez les cibles autorisées.");
    if (!this.#manual) { this.#targetInput.value = ""; this.#revisionInput.value = ""; this.#setConversation(); }
    this.#intent = null; this.#journey.forgetPreparation();
  }
  async #prepare() {
    const offers = sessionLaunchOffers(this.#host.context);
    if (this.#closed || this.#journey.sending || this.#reconcilingRecovery || this.#prepareButton.disabled || !offers.prepare) return;
    // A retry after an unknown outcome replays the identical intent; a fresh prepare builds a new deadline.
    if (this.#journey.phase !== "unknown" || !this.#intent) {
      const target = this.#targetInput.value.trim();
      const revisionText = this.#revisionInput.value.trim();
      this.#problems = targetReferenceProblems(target, revisionText);
      if (this.#problems.length) {
        this.#paintForm();
        const firstInvalid = this.#problems[0] === "target" ? this.#targetInput : this.#revisionInput;
        firstInvalid.focus({ preventScroll: true });
        firstInvalid.scrollIntoView?.({ block: "nearest" });
        return;
      }
      const numeric = Number(revisionText);
      const revision = Number.isSafeInteger(numeric) ? numeric : BigInt(revisionText);
      const expiresAt = new Date(this.#now() + SESSION_PREPARE_TTL_MS).toISOString();
      const conversation = this.#conversation;
      this.#intent = { target, revision, expiresAt, conversation, key: JSON.stringify([target, revisionText, expiresAt, conversation]) };
    }
    const intent = this.#intent;
    try {
      const outcome = this.#journey.prepare(intent.key, (operationId) => this.#host.api.sessionPrepare(
        { version: 1, operation_id: operationId, launch_target_id: intent.target, expected_target_revision: intent.revision, expires_at: intent.expiresAt,
          ...(intent.conversation && { conversation: intent.conversation }) },
        this.#abort.signal));
      this.#render();
      this.#status.scrollIntoView?.({ block: "nearest" });
      await outcome;
    } catch (error) {
      if (error instanceof HumanSuperseded || this.#closed) return;
      if (launchContextLost(error)) { this.#host.onAccessDoubt(); return; }
    }
    if (this.#closed) return;
    this.#withdrawStaleTargets();
    this.#render();
    if (this.#journey.phase === "prepared") {
      const launchBtn = this.#result.querySelector?.<HTMLElement>('[data-focus-key="sl-launch"]');
      launchBtn?.focus({ preventScroll: true });
      (launchBtn ?? this.#result).scrollIntoView?.({ block: "nearest" });
    } else if (this.#journey.phase !== "editing") {
      this.#status.focus({ preventScroll: true });
      this.#status.scrollIntoView?.({ block: "nearest" });
    }
  }
  async #launch() {
    const preparation = this.#journey.preparation;
    const offers = sessionLaunchOffers(this.#host.context);
    if (this.#closed || this.#journey.sending || !preparation || !offers.launch) return;
    if (!this.#journey.launchUnknown && (this.#journey.phase !== "prepared" || preparationExpired(preparation, this.#now()))) return;
    const key = JSON.stringify([preparation.operation_id, preparation.input_hash]);
    try {
      const outcome = this.#journey.launch(key, (operationId) => this.#host.api.sessionLaunch(
        { version: 1, operation_id: operationId, launch_target_id: preparation.launch_target_id,
          expected_target_revision: preparation.target_revision, preparation_operation_id: preparation.operation_id,
          preparation_input_hash: preparation.input_hash }, this.#abort.signal));
      this.#render();
      this.#status.scrollIntoView?.({ block: "nearest" });
      await outcome;
    } catch (error) {
      if (error instanceof HumanSuperseded || this.#closed) return;
      if (launchContextLost(error)) { this.#host.onAccessDoubt(); return; }
    }
    if (this.#closed) return;
    this.#withdrawStaleTargets();
    if (this.#journey.phase === "launched" && this.#journey.receipt) this.#host.onLaunched?.(this.#journey.receipt);
    this.#render();
    if (this.#journey.phase === "launched") {
      const receiptTitle = this.#result.querySelector?.<HTMLElement>('[data-focus-key="sl-launch-receipt"]');
      receiptTitle?.focus({ preventScroll: true });
      (receiptTitle ?? this.#result).scrollIntoView?.({ block: "nearest" });
    } else if (this.#journey.launchUnknown) {
      const retry = this.#result.querySelector?.<HTMLElement>('[data-focus-key="sl-launch-retry"]');
      retry?.focus({ preventScroll: true });
      (retry ?? this.#status).scrollIntoView?.({ block: "nearest" });
    } else if (this.#journey.phase !== "prepared") {
      this.#status.focus({ preventScroll: true });
      this.#status.scrollIntoView?.({ block: "nearest" });
    }
  }
}
