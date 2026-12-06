import { signatureOf, syncRows } from "./dom-sync.ts";
import { button, el, svgNode } from "./dom.ts";
import { HumanApiError, HumanSuperseded, type HumanApiClient } from "./human-api.ts";
import { HumanContractError } from "./human-model.ts";
import { translateControlMessage } from "./human-messages.ts";
import { controlTime, copyReference } from "./control-reference.ts";
import { CHANNEL_CLOSE_TEXT, DELIVERY_STEP_TEXT, isNonNilCanonicalUuid, messageDestination, type DeliveryStep, type MessageDelivery, type SessionConversationViewV1, type SessionMessageDestination } from "./session-message-model.ts";
import type { MessageDestinationRefusal } from "./session-message-flow.ts";
import { SessionMessageView, type SessionMessageHost } from "./session-message-view.ts";

interface SessionConversationHost extends SessionMessageHost {
  api: SessionMessageHost["api"] & Pick<HumanApiClient, "sessionConversation">;
  allowKnownSession: boolean;
  openJournal?: (sessionId: string) => void;
  openResources?: () => void;
}
const statusLabel = {
  prepared: "Préparé · envoi indisponible", active: "Actif", closed: "Fermé",
  binding_changed: "Canal modifié · relisez le canal", binding_expired: "Expiré",
};

function sameChannel(previous: SessionConversationViewV1, current: SessionConversationViewV1) {
  return previous.session_id === current.session_id && previous.input_epoch === current.input_epoch &&
    previous.source_id === current.source_id && previous.tenant_id === current.tenant_id &&
    previous.provider === current.provider && previous.protocol === current.protocol &&
    previous.conversation?.profile === current.conversation?.profile &&
    previous.conversation?.protocol === current.conversation?.protocol &&
    previous.conversation?.client_revision === current.conversation?.client_revision &&
    previous.expires_at === current.expires_at;
}

const MAIN_STAGES: readonly { state: DeliveryStep; short: string; x: number }[] = [
  { state: "queued", short: "En file", x: 52 },
  { state: "emission_authorized", short: "Émission", x: 176 },
  { state: "transmitted", short: "Transmis", x: 300 },
  { state: "acknowledged", short: "Acquitté", x: 424 },
  { state: "turn_result", short: "Résultat", x: 548 },
];
const BRANCH_META: Partial<Record<DeliveryStep, { short: string; glyph: string; tone: string }>> = {
  delivery_uncertain: { short: "Incertaine", glyph: "?", tone: "warn" },
  interrupted_by_stop: { short: "STOP", glyph: "■", tone: "stop" },
  late_acknowledgement: { short: "Accusé tardif", glyph: "+", tone: "late" },
};

/** 5-node horizontal native SVG Conversation v2 Delivery Stepper with semantic branches & audit_seq tags. */
export function deliveryStepperSvg(message: MessageDelivery): SVGSVGElement {
  const stepByState = new Map<DeliveryStep, number>();
  for (const step of message.steps) stepByState.set(step.state, step.audit_seq);
  const branches = message.steps.filter((step) => Object.hasOwn(BRANCH_META, step.state));
  const hasBranch = branches.length > 0;
  const height = hasBranch ? 124 : 74;
  const svg = svgNode("svg");
  svg.setAttribute("class", "sc-stepper-svg");
  svg.setAttribute("role", "img");
  svg.dataset.svgStepper = "conversation-v2";
  const summary = message.steps.map((step) => `${DELIVERY_STEP_TEXT[step.state]} (#${step.audit_seq})`).join(" → ");
  svg.setAttribute("aria-label", `Progression de livraison : ${summary}`);
  svg.setAttribute("viewBox", `0 0 600 ${height}`);
  const title = svgNode("title");
  title.textContent = `Progression de livraison : ${summary}`;
  svg.append(title);

  let lastMainIndex = -1;
  MAIN_STAGES.forEach((stage, index) => {
    if (stepByState.has(stage.state)) lastMainIndex = index;
  });

  // Main horizontal track lines
  for (let i = 0; i < MAIN_STAGES.length - 1; i++) {
    const line = svgNode("line");
    line.setAttribute("x1", String(MAIN_STAGES[i]!.x + 12));
    line.setAttribute("y1", "24");
    line.setAttribute("x2", String(MAIN_STAGES[i + 1]!.x - 12));
    line.setAttribute("y2", "24");
    line.setAttribute("class", i < lastMainIndex ? "sc-step-line sc-step-line-done" : "sc-step-line");
    svg.append(line);
  }

  // Main 5 stage nodes
  const lastState = message.steps.at(-1)?.state;
  MAIN_STAGES.forEach((stage, index) => {
    const seq = stepByState.get(stage.state);
    const reached = seq !== undefined;
    const isCurrent = reached && stage.state === lastState;
    const circle = svgNode("circle");
    circle.setAttribute("cx", String(stage.x));
    circle.setAttribute("cy", "24");
    circle.setAttribute("r", "10");
    circle.setAttribute("class", isCurrent ? "sc-step-node sc-step-node-active" :
      reached ? "sc-step-node sc-step-node-done" : "sc-step-node");
    circle.dataset.stage = stage.state;
    svg.append(circle);

    if (reached) {
      const mark = svgNode("text");
      mark.setAttribute("x", String(stage.x));
      mark.setAttribute("y", "28");
      mark.setAttribute("text-anchor", "middle");
      mark.setAttribute("class", isCurrent ? "sc-step-glyph sc-step-glyph-active" : "sc-step-glyph");
      mark.textContent = stage.state === "turn_result" ? "✓" : String(index + 1);
      svg.append(mark);
    }

    const label = svgNode("text");
    label.setAttribute("x", String(stage.x));
    label.setAttribute("y", "49");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("class", reached ? "sc-step-label sc-step-label-reached" : "sc-step-label");
    label.textContent = stage.short;
    svg.append(label);

    if (reached) {
      const seqText = svgNode("text");
      seqText.setAttribute("x", String(stage.x));
      seqText.setAttribute("y", "63");
      seqText.setAttribute("text-anchor", "middle");
      seqText.setAttribute("class", "sc-step-seq");
      seqText.textContent = `#${seq}`;
      svg.append(seqText);
    }
  });

  // Semantic branch nodes (delivery_uncertain, interrupted_by_stop, late_acknowledgement) with smooth quadratic Bezier curves
  if (hasBranch) {
    const anchorX = MAIN_STAGES[Math.max(0, lastMainIndex)]!.x;
    const stepGap = 112;
    const maxStart = 548 - (branches.length - 1) * stepGap;
    const startX = Math.max(84, Math.min(maxStart, anchorX + 24));
    let prevBx = anchorX;
    branches.forEach((branch, idx) => {
      const meta = BRANCH_META[branch.state]!;
      const bx = Math.min(548, Math.max(84, startX + idx * stepGap));
      const path = svgNode("path");
      let curve: string;
      if (idx === 0) {
        if (bx >= anchorX + 14) curve = `M${anchorX} 68 Q${anchorX} 88 ${bx - 12} 88`;
        else if (bx <= anchorX - 14) curve = `M${anchorX} 68 Q${anchorX} 88 ${bx + 12} 88`;
        else curve = `M${anchorX} 68 Q${anchorX - 10} 74 ${bx} 76`;
      } else {
        const midX = Math.round((prevBx + bx) / 2);
        curve = `M${prevBx + 12} 88 Q${midX} 79 ${bx - 12} 88`;
      }
      path.setAttribute("d", curve);
      path.setAttribute("fill", "none");
      path.setAttribute("class", `sc-step-branch-line sc-branch-${meta.tone}`);
      svg.append(path);
      prevBx = bx;

      const node = svgNode("circle");
      node.setAttribute("cx", String(bx));
      node.setAttribute("cy", "88");
      node.setAttribute("r", "10");
      node.setAttribute("class", `sc-step-node sc-step-node-${meta.tone}`);
      node.dataset.branch = branch.state;
      svg.append(node);

      const glyph = svgNode("text");
      glyph.setAttribute("x", String(bx));
      glyph.setAttribute("y", "92");
      glyph.setAttribute("text-anchor", "middle");
      glyph.setAttribute("class", `sc-step-glyph sc-glyph-${meta.tone}`);
      glyph.textContent = meta.glyph;
      svg.append(glyph);

      const bLabel = svgNode("text");
      bLabel.setAttribute("x", String(bx));
      bLabel.setAttribute("y", "112");
      bLabel.setAttribute("text-anchor", "middle");
      bLabel.setAttribute("class", `sc-step-label sc-label-${meta.tone}`);
      bLabel.textContent = `${meta.short} · #${branch.audit_seq}`;
      svg.append(bLabel);
    });
  }
  return svg;
}

/** Muted 5-stage Conversation v2 flow preview shown only when no session channel is open. Never fakes active state. */
export function conversationProtocolPreviewSvg(): SVGSVGElement {
  const svg = svgNode("svg");
  svg.setAttribute("class", "sc-stepper-svg sc-preview-svg");
  svg.setAttribute("role", "img");
  svg.dataset.svgPreview = "conversation-v2-idle";
  const labelText = "Aperçu du cycle de vie Conversation v2 : 1. En file, 2. Émission, 3. Transmis, 4. Acquitté, 5. Résultat";
  svg.setAttribute("aria-label", labelText);
  svg.setAttribute("viewBox", "0 0 600 66");
  const title = svgNode("title");
  title.textContent = labelText;
  svg.append(title);

  for (let i = 0; i < MAIN_STAGES.length - 1; i++) {
    const line = svgNode("line");
    line.setAttribute("x1", String(MAIN_STAGES[i]!.x + 12));
    line.setAttribute("y1", "22");
    line.setAttribute("x2", String(MAIN_STAGES[i + 1]!.x - 12));
    line.setAttribute("y2", "22");
    line.setAttribute("class", "sc-step-line");
    svg.append(line);
  }
  MAIN_STAGES.forEach((stage, index) => {
    const circle = svgNode("circle");
    circle.setAttribute("cx", String(stage.x));
    circle.setAttribute("cy", "22");
    circle.setAttribute("r", "10");
    circle.setAttribute("class", "sc-step-node sc-preview-node");
    svg.append(circle);

    const num = svgNode("text");
    num.setAttribute("x", String(stage.x));
    num.setAttribute("y", "26");
    num.setAttribute("text-anchor", "middle");
    num.setAttribute("class", "sc-preview-num");
    num.textContent = String(index + 1);
    svg.append(num);

    const label = svgNode("text");
    label.setAttribute("x", String(stage.x));
    label.setAttribute("y", "49");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("class", "sc-step-label");
    label.textContent = stage.short;
    svg.append(label);
  });
  return svg;
}

function deliveryRow(message: MessageDelivery) {
  const timeline = el("ol", "sc-timeline");
  for (const [index, step] of message.steps.entries()) {
    const shared = step.state === "delivery_uncertain" && step.audit_seq === message.steps[index - 1]?.audit_seq;
    const point = el("li", "", el("strong", "", DELIVERY_STEP_TEXT[step.state]),
      el("span", "mono", `${shared ? "Dernier reçu" : "Reçu"} ${step.audit_seq}`));
    point.dataset.deliveryState = step.state;
    timeline.append(point);
  }
  const node = el("li", "sc-message",
    el("div", "sc-message-head",
      el("h4", "", `Consigne · reçu ${message.steps[0]!.audit_seq}`),
      el("span", "muted mono", message.closed_reason ? `Époque ${message.input_epoch} fermée · ${CHANNEL_CLOSE_TEXT[message.closed_reason]}` :
        `Époque ${message.input_epoch}`)),
    deliveryStepperSvg(message),
    timeline,
    message.steps.at(-1)?.state === "delivery_uncertain" ? el("p", "control-warning sl-warning",
      "Livraison incertaine : relisez le canal pour un éventuel accusé tardif. Aucun renvoi automatique.") : null,
    el("details", "", el("summary", "", "Référence de l’opération"), copyReference("opération", message.operation_id)));
  node.dataset.conversationMessage = message.operation_id;
  return node;
}

export class SessionConversationView {
  readonly element = el("div", "sl");
  #host: SessionConversationHost;
  #message: SessionMessageView;
  #panel = el("section", "panel sl-form");
  #heading = el("h2", "", "Canal de conversation");
  #body = el("div", "sl-rows");
  #messages = el("ol", "sc-messages");
  #truncated = el("p", "muted", "Des consignes plus anciennes existent. Cette lecture présente les plus récentes.");
  #empty = el("p", "muted", "Aucune consigne enregistrée à cette lecture.");
  #history = el("section", "sc-history", el("h3", "", "Suivi des consignes"), this.#truncated, this.#empty, this.#messages);
  #compose = button("Rédiger une nouvelle consigne", "button button-secondary", () => {
    const facts = this.#facts;
    if (!facts || this.#status(facts) !== "active" || this.#cannotSelect() || this.#read) return;
    if (!this.#selected) this.#select(facts);
    this.#message.compose();
  });
  #refreshButton: HTMLButtonElement;
  #selectButton: HTMLButtonElement | null = null;
  #sessionId: string | null = null;
  #facts: SessionConversationViewV1 | null = null;
  #selected: SessionConversationViewV1 | null = null;
  #refused: { destination: SessionMessageDestination; code: MessageDestinationRefusal } | null = null;
  #read: AbortController | null = null;
  #expiryTimer: ReturnType<typeof setTimeout> | undefined;
  #followTimer: ReturnType<typeof setTimeout> | undefined;
  #error = "";
  #closed = false;
  #suspended = false;

  constructor(host: SessionConversationHost) {
    this.#host = host;
    this.#message = new SessionMessageView({ ...host,
      onReadStateChange: () => {
        if (this.#message) this.#syncMessage();
        this.#host.onReadStateChange();
      },
      onQueued: receipt => {
        if (receipt.session_id === this.#sessionId && this.#facts?.conversation && !this.#suspended && !this.#read)
          void this.refresh(true);
      },
      onDestinationRefused: (destination, code) => this.#destinationRefused(destination, code),
    });
    this.#refreshButton = button("Relire le canal", "button button-secondary", () => {
      if (!this.#read) void this.refresh();
    });
    this.#refreshButton.dataset.focusKey = "sc-refresh";
    this.#compose.dataset.focusKey = "sc-compose-new";
    this.#messages.setAttribute("aria-live", "polite");
    this.#messages.setAttribute("aria-relevant", "additions text");
    this.#body.setAttribute("aria-live", "polite");
    this.#heading.tabIndex = -1;
    this.#panel.append(this.#heading);
    if (host.allowKnownSession) this.#panel.append(this.#knownSessionForm());
    this.#panel.append(this.#body, el("div", "sl-actions", this.#refreshButton), this.#history);
    this.element.append(this.#panel);
    this.#render();
  }

  get reading() { return this.#read !== null || this.#message.reading; }

  selectSession(sessionId: string, focus = false) {
    if (focus) this.#heading.focus();
    if (this.#sessionId !== sessionId) {
      this.#sessionId = sessionId; this.#refused = null;
      this.#withdraw();
    }
    return this.refresh();
  }

  async refresh(background = false) {
    const sessionId = this.#sessionId;
    if (!sessionId || this.#closed) return;
    this.#suspended = false;
    this.#read?.abort();
    clearTimeout(this.#followTimer);
    const previous = background ? this.#facts : null;
    const focused = document.activeElement;
    if (!background) clearTimeout(this.#expiryTimer);
    const read = new AbortController();
    this.#read = read; this.#facts = previous; this.#error = "";
    if (!background) this.#render();
    else {
      this.#refreshButton.setAttribute("aria-disabled", "true");
      this.#host.onReadStateChange();
    }
    try {
      const facts = await this.#host.api.sessionConversation(sessionId, read.signal);
      if (this.#read !== read) return;
      this.#facts = previous && signatureOf(previous) === signatureOf(facts) ? previous : facts;
      clearTimeout(this.#expiryTimer);
      this.#scheduleExpiry(this.#facts);
      if (this.#selected && (this.#status(facts) !== "active" || !sameChannel(this.#selected, facts))) this.#withdraw();
    } catch (error) {
      if (this.#read !== read || error instanceof HumanSuperseded) return;
      this.#facts = null;
      if (error instanceof HumanApiError && (error.status === 403 || error.status === 404)) {
        this.#withdraw(true);
        if (this.#host.allowKnownSession) {
          this.#refused = null;
          this.#error = "Session indisponible dans ce contexte.";
          return;
        }
        if (error.status === 403) this.#host.onAccessDoubt();
      }
      if (error instanceof HumanApiError) this.#error = translateControlMessage(error.message, error.code);
      else if (error instanceof HumanContractError) this.#error = error.message;
      else if (error instanceof DOMException && error.name === "TimeoutError") this.#error = "Le délai de lecture du canal est dépassé. Relisez le canal.";
      else this.#error = "Lecture du canal impossible. Réessayez.";
    } finally {
      if (this.#read === read) {
        this.#read = null;
        if (previous && previous === this.#facts && this.#status(previous) === previous.status) {
          this.#refreshButton.setAttribute("aria-disabled", "false");
          this.#host.onReadStateChange();
        } else this.#render();
        if (this.#facts) this.#scheduleFollow(this.#facts);
        if (background && focused && !focused.isConnected && document.activeElement === document.body)
          this.#refreshButton.focus({ preventScroll: true });
      }
    }
  }

  suspend() {
    this.#suspended = true;
    clearTimeout(this.#followTimer);
    this.#read?.abort(); this.#read = null;
    clearTimeout(this.#expiryTimer);
    this.#facts = null;
    this.#render();
  }

  close() {
    this.#closed = true;
    clearTimeout(this.#followTimer);
    this.#read?.abort(); this.#read = null;
    clearTimeout(this.#expiryTimer);
    this.#sessionId = null; this.#facts = null; this.#selected = null; this.#refused = null; this.#error = "";
    this.#selectButton = null;
    this.#message.close();
    this.element.replaceChildren();
  }

  #knownSessionForm() {
    const input = el("input", "text-input");
    input.id = "sc-known-id"; input.type = "text"; input.autocomplete = "off";
    input.autocapitalize = "off"; input.spellcheck = false; input.dataset.focusKey = "sc-known-id";
    const label = el("label", "field-label", "Identifiant de la session"); label.htmlFor = input.id;
    const problem = el("p", "control-error");
    problem.id = "sc-known-id-error"; problem.hidden = true; problem.setAttribute("role", "alert");
    input.setAttribute("aria-describedby", problem.id);
    const submit = el("button", "button button-secondary", "Consulter le canal");
    submit.type = "submit"; submit.dataset.focusKey = "sc-known-submit";
    const form = el("form", "sl-rows", el("div", "sl-field", label, input, problem), el("div", "sl-actions", submit));
    form.dataset.focusKey = "sc-known-form";
    const showProblem = (text: string) => {
      problem.textContent = text; problem.hidden = !text;
      input.setAttribute("aria-invalid", String(!!text));
    };
    input.addEventListener("input", () => showProblem(""));
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (this.#closed) return;
      const sessionId = input.value;
      if (!isNonNilCanonicalUuid(sessionId)) {
        showProblem("Saisissez l’UUID canonique de la session, en minuscules, avec ses tirets.");
        input.focus();
        return;
      }
      showProblem("");
      input.value = "";
      void this.selectSession(sessionId);
    });
    return form;
  }

  #destinationRefused(destination: SessionMessageDestination, code: MessageDestinationRefusal) {
    if (this.#closed || this.#sessionId !== destination.sessionId) return;
    const facts = this.#facts;
    // A refetch can already have confirmed a replacement before the old POST answered.
    if (facts && (facts.source_id !== destination.sourceId ||
      code === "binding_changed" && facts.input_epoch > destination.inputEpoch)) return;
    this.#refused = { destination, code };
    this.#withdraw();
    if (!this.#suspended && !this.#read) void this.refresh();
    else this.#render();
  }

  #status(facts: SessionConversationViewV1): keyof typeof statusLabel {
    if (facts.status === "closed") return "closed";
    const refused = this.#refused;
    if (refused && refused.destination.sourceId === facts.source_id) {
      if (refused.code === "session_closed") return "closed";
      if (refused.code === "binding_expired") return "binding_expired";
      if (facts.input_epoch <= refused.destination.inputEpoch) return "binding_changed";
    }
    return Date.parse(facts.expires_at) <= Date.now() ? "binding_expired" : facts.status;
  }

  #scheduleFollow(facts: SessionConversationViewV1) {
    const status = this.#status(facts);
    if (!facts.conversation || (status !== "active" && status !== "prepared")) return;
    const pending = facts.status === "prepared" || facts.messages?.some(message => {
      const last = message.steps.at(-1)?.state;
      return !message.closed_reason && (last === "queued" || last === "emission_authorized" || last === "transmitted" || last === "acknowledged");
    });
    this.#followTimer = setTimeout(() => {
      if (this.#facts !== facts || this.#suspended || this.#closed || document.visibilityState !== "visible") return;
      if (this.reading) this.#scheduleFollow(facts);
      else void this.refresh(true);
    }, pending ? 5000 : 30000);
  }

  #scheduleExpiry(facts: SessionConversationViewV1) {
    const remaining = Date.parse(facts.expires_at) - Date.now();
    if (facts.status === "closed" || remaining <= 0) return;
    this.#expiryTimer = setTimeout(() => {
      if (this.#facts !== facts) return;
      // A deadline beyond the browser's timer range needs a fresh read at that range's end.
      if (Date.parse(facts.expires_at) > Date.now()) this.#facts = null;
      this.#render();
    }, Math.min(remaining, 2147483647));
  }

  #withdraw(accessLost = false) {
    this.#selected = null;
    if (accessLost || !this.#message.reading && !this.#message.outcomeUnknown) this.#message.setDestination(null);
  }

  #select(facts: SessionConversationViewV1) {
    const destination = messageDestination(facts, Date.now());
    if (this.#closed || this.#read || this.#cannotSelect() || facts !== this.#facts || this.#status(facts) !== "active" || !destination) return;
    this.#selected = facts;
    this.#message.setDestination(destination);
    this.#render();
    this.#message.element.querySelector<HTMLElement>('[data-focus-key="sm-content"]')?.focus();
  }

  #showHistory(facts: SessionConversationViewV1 | null) {
    const messages = facts?.messages ?? [];
    this.#history.hidden = !facts || (!facts.conversation && !messages.length);
    this.#truncated.hidden = !facts?.messages_truncated;
    this.#empty.hidden = messages.length !== 0;
    syncRows(this.#messages, messages.map(message => ({
      key: message.operation_id, signature: signatureOf(message), build: () => deliveryRow(message),
    })));
    const offer = facts && this.#status(facts) === "active" &&
      messages.some(message => message.steps.at(-1)?.state === "delivery_uncertain");
    if (offer) {
      if (!this.#compose.parentElement) this.#history.append(this.#compose);
      this.#compose.disabled = this.#cannotSelect();
    } else this.#compose.remove();
  }

  #cannotSelect() { return this.#message.reading || this.#message.outcomeUnknown; }

  #syncMessage() {
    const facts = this.#facts;
    const canSend = this.#selected !== null && facts !== null && this.#status(facts) === "active";
    this.#message.setChannelCurrent(canSend);
    const canShowReceipt = !this.#suspended && (this.#message.outcomeUnknown || this.#message.hasReceipt);
    if (canSend || canShowReceipt) {
      if (this.#message.element.parentElement !== this.element) this.element.append(this.#message.element);
    } else this.#message.element.remove();
    if (this.#selectButton) this.#selectButton.disabled = this.#cannotSelect();
    this.#compose.disabled = this.#cannotSelect();
  }

  #render() {
    const facts = this.#facts;
    const status = facts ? this.#status(facts) : null;
    this.#syncMessage();
    this.#showHistory(facts);
    this.#refreshButton.hidden = !this.#sessionId;
    this.#refreshButton.setAttribute("aria-disabled", String(this.#read !== null));

    this.#selectButton = null;
    if (facts && status) {
      if (status === "active" && !this.#selected) {
        const select = button("Utiliser ce canal", "button button-primary", () => this.#select(facts));
        select.dataset.focusKey = "sc-select";
        select.disabled = this.#cannotSelect();
        this.#selectButton = select;
      }
      const journal = this.#host.openJournal ? button("Événements de cette session", "button button-secondary", () => this.#host.openJournal?.(facts.session_id)) : null;
      if (journal) journal.dataset.focusKey = "sc-open-journal";
      this.#body.replaceChildren(el("p", "", statusLabel[status]),
        status === "prepared" ? el("p", "muted", facts.conversation ? "En attente de liaison avec le client du worker." :
          facts.messages ? "Le lancement a été préparé en mode non conversationnel." : "Le contrôle a retenu la session. Relisez le canal pour vérifier son activation.") : "",
        status === "closed" && facts.closed_reason ? el("p", "muted", `Époque ${facts.input_epoch} fermée · ${CHANNEL_CLOSE_TEXT[facts.closed_reason]}`) : "",
        copyReference("session", facts.session_id),
        el("p", "", "Échéance ", controlTime(facts.expires_at)),
        el("details", "", el("summary", "", "Liaison du canal"),
          el("p", "", "Époque d’entrée ", facts.input_epoch),
          facts.conversation ? el("p", "", `${facts.conversation.profile} · ${facts.conversation.protocol} · révision ${facts.conversation.client_revision}`) : null,
          facts.provider && facts.protocol ? el("p", "", facts.provider, " · ", facts.protocol) : null),
        el("div", "sl-actions", this.#selectButton, journal));
    } else {
      const refusal = this.#refused?.code;
      const status = refusal === "session_closed" ? statusLabel.closed : refusal ? statusLabel[refusal] : "";
      const idle = !this.#read && !this.#sessionId && !this.#error && !refusal;
      const prompt = this.#read ? "Lecture du canal…" : this.#sessionId ? "Canal à relire." :
        this.#host.allowKnownSession ? "" : "Choisissez une session dont vous êtes propriétaire dans Ressources.";
      const notices: (HTMLElement | string)[] = [];
      if (status) notices.push(el("p", "", status));
      if (this.#error) notices.push(el("p", "control-error", this.#error));
      else if (prompt) notices.push(el("p", "muted", prompt));
      if (idle) {
        const preview = el("figure", "sc-idle-preview",
          el("div", "sc-idle-head",
            el("span", "badge badge-neutral", "Protocole v2"),
            el("span", "mono muted", "En attente d’une session")),
          conversationProtocolPreviewSvg(),
          el("figcaption", "sc-idle-caption", "Cycle de vie d’une consigne · sélectionnez ou lancez une session pour ouvrir un canal"));
        notices.push(preview);
        if (this.#host.openResources) {
          const openRes = button("Ouvrir mes ressources →", "button button-secondary", () => this.#host.openResources?.());
          openRes.dataset.focusKey = "sc-open-resources";
          notices.push(el("div", "sl-actions", openRes));
        }
      }
      this.#body.replaceChildren(...notices);
    }
    this.#host.onReadStateChange();
  }
}
