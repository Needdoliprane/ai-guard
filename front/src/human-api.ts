import { parseJournalTrends, trendsUrl, type TrendWindow } from "./journal-trends-model.ts";
import { createSseParser } from "./sse.ts";
import { registrySearchUrl, OWNED_WORKER_PROFILE, HumanContractError, boundedText, humanWorkersUrl, humanRecentEventsUrl, humanUrl, object, opaque, parseHumanWorkerPage, parseHumanEventPage, parseHumanIdentity, parseHumanRecentEventPage, parseResourcePage, uuid } from "./human-model.ts";
import type { HumanContext, HumanEventPage, HumanIdentity, HumanOperation, HumanRecentEventPage, HumanSelection, Principal, ResourceRef } from "./human-model.ts";
import { humanOwnedBrokersUrl, parseHumanOwnedBrokerPage } from "./human-owned-brokers.ts";
import { SUMMARY_PAGE_BYTES, humanSummaryUrl, parseHumanSummary, type HumanSummary, type SummaryWindow } from "./summary-model.ts";
import { ADMIN_PAGE_BYTES, adminUrls, grantChangeBody, membershipChangeBody, parseGrantChangeReceipt, parseHumanConfiguration, parseHumanGrant, parseHumanIntegrity, parseHumanQuota,
  parseMembershipChangeReceipt, parseMembershipPage, parseUsagePage, type GrantChange, type GrantChangeReceipt, type HumanAuditIntegrity, type HumanConfiguration, type HumanGrant,
  type HumanQuota, type MembershipChange, type MembershipChangeReceipt, type MembershipPage, type UsagePage, type UsagePageSize } from "./admin-model.ts";
import { OPERATION_FACTS, access, availabilityText } from "./access-model.ts";
import { exactTargetRevision, parseSessionLaunchReceipt, parseSessionPrepareReceipt, parseSessionTargets, sessionLaunchBody, sessionLaunchUrls, sessionPrepareBody,
  type SessionLaunchReceipt, type SessionLaunchRequest, type SessionPrepareReceipt, type SessionPrepareRequest } from "./session-launch-model.ts";
import { parseSessionConversation, parseSessionMessageReceipt, sessionMessageAvailable, sessionMessageBody, sessionMessageUrls,
  type SessionConversationViewV1, type SessionMessageReceipt, type SessionMessageRequest } from "./session-message-model.ts";
import { parseSessionStopReceipt, sessionStopBody, sessionStopUrl, type SessionStopReceipt } from "./session-stop-model.ts";
import {
  approvalDecisionBody,
  approvalUrls,
  isValidApprovalId,
  egressInspectBody,
  egressReplaceBody,
  egressRevokeBody,
  egressUrls,
  guardTelemetryUrl,
  parseApprovalDecisionReceipt,
  parseEgressPolicies,
  parseEgressPolicyInspection,
  parseEgressPolicyReceipt,
  parseGuardTelemetry,
  parsePendingApprovals,
  type ApprovalDecisionAction,
  type ApprovalDecisionReceipt,
  type EgressPolicyInspectionV1,
  type EgressPolicyPage,
  type EgressPolicyReceiptV1,
  type EgressPolicySelectorV1,
  type EgressReplacePolicyRequestV1,
  type EgressRevokePolicyRequestV1,
  type GuardTelemetry,
  type GuardTelemetryWindow,
  type PendingApprovalPage,
} from "./guard-telemetry-model.ts";
import {
  egressKeepDeniedBody,
  egressKeepDeniedUrl,
  egressSimulateBody,
  humanEgressUrls,
  parseEgressAttempts,
  parseEgressCoverage,
  parseEgressGrants,
  parseEgressKeepDeniedReceipt,
  parseEgressSimulateResult,
  parseEgressSummary,
  type EgressAttemptsPageV1,
  type EgressAttemptsQueryV1,
  type EgressCoverageV1,
  type EgressGrantsPageV1,
  type EgressGrantsQueryV1,
  type EgressKeepDeniedReceiptV1,
  type EgressSimulateRequestV1,
  type EgressSimulateResultV1,
  type EgressSummaryV1,
} from "./egress-model.ts";
import {
  capabilitiesUrls,
  parseHumanCapabilities,
  parsePolicyExplanationResult,
  parsePolicySimulationResult,
  policyExplainBody,
  policySimulateBody,
  type HumanCapabilitiesV1,
  type PolicyExplainRequestV1,
  type PolicyExplanationResultV1,
  type PolicySimulateRequestV1,
  type PolicySimulationResultV1,
} from "./capabilities-model.ts";
import {
  parsePersistentSessionCheckpoint,
  parsePersistentSessionExecResult,
  parsePersistentSessionList,
  parsePersistentSessionPage,
  parsePersistentSessionRecord,
  parsePersistentSessionRevocationOutcome,
  persistentSessionCreateBody,
  persistentSessionExecBody,
  persistentSessionUrls,
  type PersistentSessionCheckpointReceiptV1,
  type PersistentSessionCreateInputV1,
  type PersistentSessionExecResultV1,
  type PersistentSessionPageQueryV2,
  type PersistentSessionPageResponseV2,
  type PersistentSessionRecordV1,
  type PersistentSessionRevocationOutcomeV1,
} from "./persistent-sessions-model.ts";
import {
  ephemeralSandboxUrls,
  parseEphemeralSandboxList,
  parseEphemeralSandboxView,
  type EphemeralSandboxListResponseV1,
  type EphemeralSandboxViewV1,
} from "./ephemeral-sandboxes-model.ts";
import {
  parseDataWorkspaceKillSwitchResponse,
  parsePersistentWorkspaceDeleteResponse,
  parsePersistentWorkspaceList,
  parsePersistentWorkspaceRecord,
  parsePersistentWorkspaceUiTicketResponse,
  persistentWorkspaceUrls,
  type DataWorkspaceKillSwitchResponseV1,
  type PersistentWorkspaceDeleteResponseV1,
  type PersistentWorkspaceRecordV1,
  type PersistentWorkspaceUiTicketResponseV1,
} from "./persistent-workspaces-model.ts";

export class HumanSuperseded extends Error { constructor() { super("Lecture abandonnée après changement de contexte."); } }
export class HumanApiError extends Error {
  status: number; code: string; retryAction: string;
  constructor(status: number, code: string, message: string, retryAction = "retry") {
    super(message); this.status = status; this.code = code; this.retryAction = retryAction;
  }
}
export const HUMAN_EXPORT_LIMITS = Object.freeze({ pages: 25, bytes: 4 * 1024 * 1024, milliseconds: 60000 });
interface Snapshot { generation: number; context: HumanContext | null; operatorRetry?: boolean }
interface Handlers {
  onAuthentication: (error: HumanApiError) => void;
  onContextInvalidated: (error: HumanApiError, identity?: HumanIdentity) => void;
  onReadBudgetExhausted?: (error: HumanApiError) => void;
}
const codes = new Set(["authentication_required", "credential_invalid", "credential_expired", "identity_revoked", "context_required",
  "context_invalid", "context_expired", "context_revoked", "permission_denied", "not_found", "invalid_request", "invalid_target", "invalid_cursor",
  "capacity_exhausted", "stream_admission_unavailable", "audit_read_budget_exhausted", "identity_unavailable", "audit_unavailable", "conflict", "archived_selection",
  "conversation_unavailable", "conversation_incompatible",
  "secret_rejected", "request_timeout", "payload_too_large",
  // Distinct SendSessionMessage control-plane refusals: unsupported channel, STOP, changed/expired binding, retained
  // delivery uncertainty, and a masking refusal before enqueue. Each stays named, never collapsed into a generic refusal.
  "channel_not_admitted", "session_closed", "binding_changed", "binding_expired", "delivery_unknown", "content_requires_redaction"]);
const actions = new Set(["authenticate", "select_context", "review_permissions", "reduce_page", "retry", "contact_operator", "close_unused_streams", "reread", "remove_secrets", "none"]);

/** Maps a validated SSE terminal `event: error` payload to its contract HTTP status; malformed frames fail closed to 403. */
function sseErrorStatus(value: unknown): number {
  if (!object(value) || !object(value.error) || typeof value.error.code !== "string" || !codes.has(value.error.code) ||
    !boundedText(value.error.message, 1024) || typeof value.error.retry_action !== "string" || !actions.has(value.error.retry_action)) {
    return 403;
  }
  const code = value.error.code;
  if (["authentication_required", "credential_invalid", "credential_expired", "identity_revoked"].includes(code)) return 401;
  if (code === "audit_read_budget_exhausted" || code === "capacity_exhausted") return 429;
  if (code === "identity_unavailable" || code === "audit_unavailable" || code === "stream_admission_unavailable") return 503;
  if (code === "not_found") return 404;
  if (code === "invalid_request" || code === "invalid_cursor") return 400;
  if (code === "conflict") return 409;
  return 403;
}

/** Native owned-source human API client. */
export class HumanApiClient {
  // Backend per-tenant `Lane::Read` semaphore caps concurrent in-flight store reads at 4
  // (and aborted requests can still hold a slot briefly while SQLite unwinds). Keeping at
  // most 2 concurrent non-streaming client requests guarantees 0 × 429 even during Overview
  // mount + rapid period switches without weakening backend DoS protection.
  static readonly #maxConcurrentRequests = 2;
  // UX-15 / M131: Backend `Lane::Read` (cap 4) never cancels a running SQLite `spawn_blocking`
  // task immediately on client disconnect (`src/api/store_io.rs:1`). Holding an aborted
  // request's client slot for an adaptive unwind grace (bounded 800ms..4000ms based on
  // observed completed or aborted GET latency) and applying bounded backoff retries strictly
  // on transient `429 capacity_exhausted` (`retry_action: "retry"`) GET reads prevents rapid
  // tab switches on K8s from flashing spurious HTTP 429 banners.
  static readonly #abortUnwindGraceMs = 300;
  static readonly #maxAbortUnwindGraceMs = 4000;
  static readonly #transientCapacityRetryDelaysMs = [400, 900] as const;
  static readonly #transientBusyRetryDelaysMs = [400, 1200, 2500] as const;
  #token: string;
  #fetcher: typeof fetch;
  #handlers: Handlers;
  #lifetime = new AbortController();
  #scope = new AbortController();
  #generation = 0;
  #identityRequest = 0;
  #identity: HumanIdentity | null = null;
  #context: HumanContext | null = null;
  #expiry: ReturnType<typeof setTimeout> | undefined;
  #credentialExpiry: ReturnType<typeof setTimeout> | undefined;
  #readBudgetStopped = false;
  #operatorReadAllowed = false;
  #inFlightRequests = 0;
  #requestWaiters: { wake: () => void }[] = [];
  #abortTimers = new Set<ReturnType<typeof setTimeout>>();
  #observedReadMs = 0;
  constructor(token: string, handlers: Handlers, fetcher: typeof fetch = fetch) {
    this.#token = token; this.#handlers = handlers; this.#fetcher = fetcher;
  }
  get context() { return this.#context ? structuredClone(this.#context) : null; }
  get readProfiles() { return this.#identity ? structuredClone(this.#identity.read_profiles) : undefined; }
  get readBudgetStopped() { return this.#readBudgetStopped; }
  /** One attempt after the user confirms an operator intervention; no server budget is reset. */
  allowReadAfterOperatorAction() { if (this.#readBudgetStopped) this.#operatorReadAllowed = true; }
  close() {
    this.#token = ""; this.#identity = null;
    for (const timer of this.#abortTimers) clearTimeout(timer);
    this.#abortTimers.clear();
    this.clearContext(); this.#lifetime.abort(); clearTimeout(this.#credentialExpiry);
  }
  clearContext() {
    this.#generation++; this.#scope.abort(); this.#scope = new AbortController();
    this.#context = null; clearTimeout(this.#expiry);
  }
  #snapshot(contextRequired: boolean): Snapshot {
    if (!this.#token || this.#lifetime.signal.aborted) throw new HumanSuperseded();
    if (contextRequired && !this.#context) throw new HumanApiError(403, "context_required", "Choisissez un contexte autorisé.", "select_context");
    if (this.#context && Date.parse(this.#context.expires_at) <= Date.now())
      this.#reject(new HumanApiError(403, "context_expired", "Le contexte a expiré. Choisissez un nouveau contexte.", "select_context"));
    return { generation: this.#generation, context: this.#context };
  }
  #current(snapshot: Snapshot) {
    return !!this.#token && !this.#lifetime.signal.aborted && snapshot.generation === this.#generation && snapshot.context?.id === this.#context?.id;
  }
  #assert(snapshot: Snapshot) { if (!this.#current(snapshot)) throw new HumanSuperseded(); }
  #reject(error: HumanApiError, withdrawOffers = false): never {
    if (error.status === 429 && error.code === "audit_read_budget_exhausted" && error.retryAction === "contact_operator") {
      this.#readBudgetStopped = true; this.#operatorReadAllowed = false; this.#handlers.onReadBudgetExhausted?.(error);
    }
    if (error.status === 401) { this.close(); this.#handlers.onAuthentication(error); }
    else if (withdrawOffers || ["context_required", "context_invalid", "context_expired", "context_revoked"].includes(error.code)) {
      let clearedIdentity: HumanIdentity | undefined;
      if (withdrawOffers) {
        if (this.#identity) {
          this.#identity = { ...this.#identity, contexts: [] };
          clearedIdentity = structuredClone(this.#identity);
        }
        this.#operatorReadAllowed = false;
      }
      this.clearContext(); this.#handlers.onContextInvalidated(error, clearedIdentity);
    }
    throw error;
  }
  #parseError(value: unknown, status: number): HumanApiError {
    if (object(value) && object(value.error) && typeof value.error.code === "string" && codes.has(value.error.code) &&
      boundedText(value.error.message, 1024) && typeof value.error.retry_action === "string" && actions.has(value.error.retry_action))
      return new HumanApiError(status, value.error.code, value.error.message, value.error.retry_action);
    if (object(value) && object(value.error) && typeof value.error.code === "string" && value.error.code.startsWith("egress_policy_")) {
      const code = value.error.code;
      const msg =
        code === "egress_policy_conflict"
          ? "Conflit de révision de la politique réseau : rechargez puis réessayez."
          : code === "egress_policy_invalid_request"
            ? "Requête de politique réseau refusée par le contrôle (champs ou plafond tenant invalides)."
            : code === "egress_policy_forbidden"
              ? "Action réseau refusée par le contrôle (droit ApproveEgress requis en administration)."
              : code === "egress_policy_busy" || code === "egress_policy_unavailable"
                ? "Le contrôle des sorties réseau ou son audit obligatoire est temporairement indisponible."
                : `Politique réseau refusée (${code}).`;
      const action = status === 401 ? "authenticate" : status === 403 ? "review_permissions" : "retry";
      return new HumanApiError(status, code, msg, action);
    }
    // A refusal that does not follow the error contract, as an intermediary may answer, is still a refusal:
    // it is never offered another attempt as an unavailable control is.
    return new HumanApiError(status, status === 401 ? "authentication_required" : status === 403 ? "permission_denied" : "identity_unavailable",
      status === 401 ? "Credential personnel refusé ou expiré. Reconnectez-vous." :
        status === 403 ? "Consultation refusée pour cette ressource. Faites vérifier vos permissions." : `Lecture humaine indisponible (HTTP ${status}). Réessayez ou contactez l’opérateur.`,
      status === 401 ? "authenticate" : status === 403 ? "review_permissions" : "retry");
  }
  #parseText(text: string, preserveTargetRevision = false): unknown {
    // Defense in depth against an echo of this request's bearer, before any UI/export persistence.
    for (const secret of [this.#token, encodeURIComponent(this.#token)]) {
      if (secret) text = text.split(JSON.stringify(secret).slice(1, -1)).join("[REDACTED]");
    }
    try { return JSON.parse(text, preserveTargetRevision ? exactTargetRevision : undefined); } catch { throw new HumanContractError(); }
  }
  async #json(response: Response, snapshot: Snapshot, maxBytes = 256 * 1024, preserveTargetRevision = false): Promise<{ value: unknown; bytes: number }> {
    if (!response.body) throw new HumanContractError();
    const reader = response.body.getReader(); const decoder = new TextDecoder();
    let bytes = 0; let text = "";
    try {
      for (;;) {
        const chunk = await reader.read(); this.#assert(snapshot);
        if (chunk.done) break;
        bytes += chunk.value.byteLength;
        if (bytes > maxBytes) throw new Error("Réponse trop volumineuse. Réduisez la sélection ou contactez l’opérateur.");
        text += decoder.decode(chunk.value, { stream: true });
      }
      text += decoder.decode();
      return { value: this.#parseText(text, preserveTargetRevision), bytes };
    } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
  }
  #waitForRequestSlot(combinedSignal: AbortSignal, snapshot: Snapshot, priority: boolean): Promise<void> {
    if (this.#inFlightRequests < HumanApiClient.#maxConcurrentRequests) {
      this.#inFlightRequests += 1;
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const abortReason = () =>
        !this.#current(snapshot) || this.#lifetime.signal.aborted
          ? new HumanSuperseded()
          : (combinedSignal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
      if (combinedSignal.aborted) {
        reject(abortReason());
        return;
      }
      const waiter = {
        wake: () => {
          combinedSignal.removeEventListener("abort", onAbort);
          this.#inFlightRequests += 1;
          resolve();
        },
      };
      const onAbort = () => {
        const idx = this.#requestWaiters.indexOf(waiter);
        if (idx !== -1) this.#requestWaiters.splice(idx, 1);
        reject(abortReason());
      };
      combinedSignal.addEventListener("abort", onAbort, { once: true });
      if (priority) this.#requestWaiters.unshift(waiter);
      else this.#requestWaiters.push(waiter);
    });
  }
  #releaseRequestSlot() {
    this.#inFlightRequests = Math.max(0, this.#inFlightRequests - 1);
    while (this.#inFlightRequests < HumanApiClient.#maxConcurrentRequests && this.#requestWaiters.length > 0) {
      const next = this.#requestWaiters.shift();
      next?.wake();
    }
  }
  #sleepAbortable(ms: number, signal: AbortSignal, snapshot: Snapshot): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const abortReason = () =>
        !this.#current(snapshot) || this.#lifetime.signal.aborted
          ? new HumanSuperseded()
          : (signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
      if (signal.aborted) {
        reject(abortReason());
        return;
      }
      const onAbort = () => {
        clearTimeout(timer);
        this.#abortTimers.delete(timer);
        reject(abortReason());
      };
      const timer = setTimeout(() => {
        this.#abortTimers.delete(timer);
        signal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      (timer as { unref?: () => void }).unref?.();
      this.#abortTimers.add(timer);
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }
  /** `body` makes the request a POST of that JSON text: a delegated change, never a read. */
  async #request(path: string, snapshot: Snapshot, signal?: AbortSignal, stream = false, body?: string): Promise<Response> {
    this.#assert(snapshot);
    if (!/^\/api\/v1\/human\/(identity|resources|events|export|stream|workers|summary)(?:\/[0-9a-f-]{36})?(?:\?[^#]*)?$/.test(path) &&
      !(body === undefined && /^\/api\/v1\/human\/journal\/trends\?window=(?:1h|6h|24h|7d)$/.test(path)) &&
      !/^\/api\/v1\/human\/events\/recent(?:\?[^#]*)?$/.test(path) &&
      !/^\/api\/v1\/human\/owned\/brokers(?:\?[^#]*)?$/.test(path) &&
      !/^\/api\/v1\/human\/admin\/(memberships|quota|usage|configuration|grants)(?:\?[^#]*)?$/.test(path) &&
      !(body === undefined && /^\/api\/v1\/human\/admin\/integrity$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/admin\/memberships\/[0-9a-fA-F-]{36}$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/owned\/sessions\/(prepare|launch)$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/owned\/sessions\/targets(?:\?[^#]*)?$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/owned\/sessions\/[0-9a-f-]{36}\/stop$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/owned\/sessions\/messages$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/owned\/sessions\/preparations\/[0-9a-f-]{36}$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/owned\/sessions\/[0-9a-f-]{36}\/conversation$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/owned\/sessions\/messages\/[0-9a-f-]{36}$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/guard\/telemetry\?window=(?:1h|6h|24h|7d)$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/approvals(?:\?data_workspace_id=[0-9a-f-]{36})?$/.test(path)) &&
      !(body !== undefined && (() => {
        const m = /^\/api\/v1\/human\/approvals\/([^/#?]+)\/decide$/.exec(path);
        if (!m || !m[1]) return false;
        try { return isValidApprovalId(decodeURIComponent(m[1])); } catch { return false; }
      })()) &&
      !(body === undefined && /^\/api\/v1\/human\/egress\/policies$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/egress\/(?:attempts|grants)(?:\?[^#]*)?$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/egress\/attempts\/[^/#?]+\/keep-denied$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/egress\/(?:coverage|summary)$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/egress\/simulate$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/egress\/policies\/(?:inspect|replace|revoke)$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/capabilities$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/policy\/(?:simulate|explain)$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/ephemeral-sandboxes(?:\?data_workspace_id=[0-9a-f-]{36})?$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/ephemeral-sandboxes\/[0-9a-f-]{36}\/kill$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/persistent-workspaces(?:\?data_workspace_id=[0-9a-f-]{36})?$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/persistent-workspaces\/[0-9a-f-]{36}\/(?:pause|kill|ui-ticket)$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/data-workspaces\/[0-9a-f-]{36}\/kill-switch$/.test(path)) &&
      !/^\/api\/v1\/human\/persistent-sessions$/.test(path) &&
      !(body === undefined && /^\/api\/v1\/human\/persistent-sessions\/pages(?:\?[^#]*)?$/.test(path)) &&
      !(body === undefined && /^\/api\/v1\/human\/persistent-sessions\/[0-9a-f-]{36}$/.test(path)) &&
      !(body !== undefined && /^\/api\/v1\/human\/persistent-sessions\/[0-9a-f-]{36}\/(?:exec|checkpoint|detach|attach|stop|revoke)$/.test(path))) throw new HumanContractError();
    // The durable read budget bounds reads; a change is not a read and keeps its own refusals.
    if (this.#readBudgetStopped && body === undefined) {
      if (!this.#operatorReadAllowed || stream) throw new HumanApiError(429, "audit_read_budget_exhausted", "Lecture automatique suspendue : budget durable de lecture atteint. Contactez l’opérateur.", "contact_operator");
      this.#operatorReadAllowed = false; snapshot.operatorRetry = true;
    }
    const hasNonEmptyBody = body !== undefined && body.length > 0;
    const baseSignals = [this.#lifetime.signal, this.#scope.signal];
    if (signal) baseSignals.push(signal);
    const queueSignal = AbortSignal.any(baseSignals);
    const fetcher = this.#fetcher;
    const isRetryableRead = !stream && body === undefined;
    let attempt = 0;
    for (;;) {
      let response: Response;
      if (!stream) {
        // Acquire synchronously when below concurrency limit (no extra microtask); queue when saturated.
        if (this.#inFlightRequests < HumanApiClient.#maxConcurrentRequests) {
          this.#inFlightRequests += 1;
        } else {
          await this.#waitForRequestSlot(queueSignal, snapshot, body !== undefined || path === "/api/v1/human/capabilities");
        }
        // Start the 15s network timeout AFTER acquiring a slot so queueing behind heavy reads never starves a request.
        const combinedSignal = AbortSignal.any([...baseSignals, AbortSignal.timeout(15000)]);
        let abortedDuringFetch = false;
        const fetchStartedAt = Date.now();
        try {
          this.#assert(snapshot);
          if (this.#readBudgetStopped && body === undefined && !snapshot.operatorRetry) {
            throw new HumanApiError(429, "audit_read_budget_exhausted", "Lecture automatique suspendue : budget durable de lecture atteint. Contactez l’opérateur.", "contact_operator");
          }
          const headers: Record<string, string> = { Authorization: `Bearer ${this.#token}`, Accept: "application/json",
            ...(hasNonEmptyBody ? { "Content-Type": "application/json" } : {}) };
          if (snapshot.context) headers["X-AiGuard-Context"] = snapshot.context.id;
          response = await fetcher(path, { method: body === undefined ? "GET" : "POST", headers, ...(hasNonEmptyBody ? { body } : {}),
            credentials: "same-origin", cache: "no-store", redirect: "error", signal: combinedSignal });
          if (body === undefined && response.ok) {
            const elapsed = Math.max(0, Date.now() - fetchStartedAt);
            this.#observedReadMs = this.#observedReadMs === 0
              ? elapsed
              : Math.round(this.#observedReadMs * 0.5 + elapsed * 0.5);
          }
        } catch (err) {
          if (combinedSignal.aborted) {
            abortedDuringFetch = true;
            const elapsed = Math.max(0, Date.now() - fetchStartedAt);
            if (body === undefined && elapsed > this.#observedReadMs) {
              this.#observedReadMs = Math.min(HumanApiClient.#maxAbortUnwindGraceMs, elapsed);
            }
          }
          throw err;
        } finally {
          if (abortedDuringFetch && !this.#lifetime.signal.aborted) {
            const expectedTotalMs = Math.max(HumanApiClient.#abortUnwindGraceMs, Math.round(this.#observedReadMs * 1.15));
            const remainingMs = Math.max(HumanApiClient.#abortUnwindGraceMs, expectedTotalMs - Math.max(0, Date.now() - fetchStartedAt));
            const graceMs = Math.min(HumanApiClient.#maxAbortUnwindGraceMs, remainingMs);
            const timer = setTimeout(() => {
              this.#abortTimers.delete(timer);
              this.#releaseRequestSlot();
            }, graceMs);
            (timer as { unref?: () => void }).unref?.();
            this.#abortTimers.add(timer);
          } else {
            this.#releaseRequestSlot();
          }
        }
      } else {
        const headers: Record<string, string> = { Authorization: `Bearer ${this.#token}`, Accept: "text/event-stream",
          ...(hasNonEmptyBody ? { "Content-Type": "application/json" } : {}) };
        if (snapshot.context) headers["X-AiGuard-Context"] = snapshot.context.id;
        response = await fetcher(path, { method: body === undefined ? "GET" : "POST", headers, ...(hasNonEmptyBody ? { body } : {}),
          credentials: "same-origin", cache: "no-store", redirect: "error", signal: queueSignal });
      }
      if (!this.#token || this.#lifetime.signal.aborted) {
        void response.body?.cancel().catch(() => {}); throw new HumanSuperseded();
      }
      // Credential refusal applies to this client even when its context changed during the request.
      // Purge before touching the body; neither its bytes nor its cancellation may delay logout.
      if (response.status === 401) {
        const error = new HumanApiError(401, "authentication_required", "Credential personnel refusé ou expiré. Reconnectez-vous.", "authenticate");
        this.close(); this.#handlers.onAuthentication(error);
        void response.body?.cancel().catch(() => {}); throw error;
      }
      if (!this.#current(snapshot)) { void response.body?.cancel().catch(() => {}); throw new HumanSuperseded(); }
      const profiles = this.#identity?.read_profiles;
      const ownedWorkers = profiles?.worker_registry === OWNED_WORKER_PROFILE && path.startsWith("/api/v1/human/workers?");
      const journalTrends = path.startsWith("/api/v1/human/journal/trends?");
      const exportOrContent = path.startsWith("/api/v1/human/export?") ||
        (path.startsWith("/api/v1/human/events") && new URLSearchParams(path.split("?")[1]).get("view") === "content");
      const ownedQuotaUsage = body === undefined && /^\/api\/v1\/human\/admin\/(?:quota|usage)(?:\?|$)/.test(path);
      const messageReceipt = body === undefined && /^\/api\/v1\/human\/owned\/sessions\/messages\/[0-9a-f-]{36}$/.test(path);
      const registrySearch = body === undefined && /[?&]q=/.test(path) &&
        /^\/api\/v1\/human\/(?:resources|workers|owned\/brokers|admin\/memberships)\?/.test(path);
      const guardHumanReads = body === undefined && (
        /^\/api\/v1\/human\/guard\/telemetry(?:\?|$)/.test(path) ||
        path === "/api/v1/human/approvals" ||
        path === "/api/v1/human/egress/policies" ||
        /^\/api\/v1\/human\/egress\/(?:attempts|grants)(?:\?|$)/.test(path) ||
        path === "/api/v1/human/egress/coverage" ||
        path === "/api/v1/human/egress/summary" ||
        path === "/api/v1/human/capabilities" ||
        path === "/api/v1/human/persistent-sessions" ||
        /^\/api\/v1\/human\/persistent-sessions\/pages(?:\?|$)/.test(path) ||
        path === persistentWorkspaceUrls.list()
      );
      if (response.status === 403 && (messageReceipt || journalTrends || exportOrContent || registrySearch || ownedWorkers || ownedQuotaUsage || guardHumanReads || path === "/api/v1/human/identity" ||
          /^\/api\/v1\/human\/owned\/brokers(?:\?|$)/.test(path))) {
        // These reads must retire displayed data as soon as refusal headers arrive.
        // No error body or cancellation acknowledgement may delay that refusal.
        // Other routes keep their existing structured context and stream errors.
        const error = new HumanApiError(403, "permission_denied",
          "Consultation refusée par le contrôle (HTTP 403). Le motif détaillé n’a pas été lu. Relisez vos accès ou faites vérifier vos permissions.", "review_permissions");
        void response.body?.cancel().catch(() => {}); this.#reject(error, messageReceipt || journalTrends || exportOrContent || ownedQuotaUsage || registrySearch || guardHumanReads);
      }
      if (!response.ok) {
        let value: unknown = null;
        try { value = (await this.#json(response, snapshot)).value; } catch { this.#assert(snapshot); }
        const parsedError = this.#parseError(value, response.status);
        const retryDelayMs =
          parsedError.status === 429 &&
          parsedError.code === "capacity_exhausted" &&
          parsedError.retryAction === "retry"
            ? HumanApiClient.#transientCapacityRetryDelaysMs[attempt]
            : parsedError.status === 503 &&
                parsedError.code === "identity_unavailable" &&
                parsedError.retryAction === "retry"
              ? HumanApiClient.#transientBusyRetryDelaysMs[attempt]
              : undefined;
        if (isRetryableRead && retryDelayMs !== undefined) {
          attempt += 1;
          const retryAfterHdr = response.headers.get("retry-after");
          const retryAfterSec = retryAfterHdr && /^\d+$/.test(retryAfterHdr.trim()) ? Number(retryAfterHdr.trim()) : 0;
          const effectiveDelayMs =
            retryAfterSec > 0 ? Math.min(5000, Math.max(retryDelayMs, retryAfterSec * 1000)) : retryDelayMs;
          await this.#sleepAbortable(effectiveDelayMs, queueSignal, snapshot);
          continue;
        }
        this.#reject(parsedError);
      }
      return response;
    }
  }
  #validatePage<T extends { context_id: string; authorization_version: string }>(page: T, snapshot: Snapshot): T {
    this.#assert(snapshot);
    const context = snapshot.context;
    if (!context || page.context_id !== context.id || page.authorization_version !== context.authorization_version)
      this.#reject(new HumanApiError(403, "context_revoked", "Les autorisations ont changé. Les données du contexte ont été retirées.", "select_context"));
    return page;
  }
  #validateEventPage<T extends HumanEventPage>(page: T, snapshot: Snapshot, selection: HumanSelection): T {
    this.#validatePage(page, snapshot);
    const ref = selection.resource;
    if (page.view !== selection.view || ref && page.items.some((item) =>
      item.metadata.resource.kind !== ref.kind || item.metadata.resource.resource_id !== ref.resource_id)) throw new HumanContractError();
    return page;
  }
  #finishSessionAction<T extends { session_id: string } | PersistentSessionRevocationOutcomeV1>(
    sessionId: string, receipt: T, snapshot: Snapshot, signal?: AbortSignal,
  ): T {
    const receivedId = "record" in receipt ? receipt.record.session_id : receipt.session_id;
    if (receivedId.toLowerCase() !== sessionId.toLowerCase()) throw new HumanContractError();
    return this.#finishRead(receipt, snapshot, signal);
  }
  #finishRead<T>(value: T, snapshot: Snapshot, signal?: AbortSignal): T {
    this.#assert(snapshot);
    if (signal?.aborted) throw new HumanSuperseded();
    // Recovery commits only after the endpoint has validated the complete requested selection.
    if (snapshot.operatorRetry) this.#readBudgetStopped = false;
    return value;
  }
  async identity(): Promise<HumanIdentity> {
    const snapshot = this.#snapshot(false); const request = ++this.#identityRequest;
    const body = await this.#json(await this.#request("/api/v1/human/identity", snapshot), snapshot);
    this.#assert(snapshot); if (request !== this.#identityRequest) throw new HumanSuperseded();
    const identity = parseHumanIdentity(body.value);
    const profilesChanged = this.#identity !== null && JSON.stringify(this.#identity.read_profiles) !== JSON.stringify(identity.read_profiles);
    this.#identity = structuredClone(identity);
    clearTimeout(this.#credentialExpiry);
    const expires = identity.authentication.expires_at;
    if (expires && Date.parse(expires) <= Date.now())
      this.#reject(new HumanApiError(401, "credential_expired", "Votre credential personnel a expiré. Reconnectez-vous.", "authenticate"));
    const checkExpiry = () => {
      if (!this.#token || !expires) return;
      const remaining = Date.parse(expires) - Date.now();
      if (remaining <= 0) {
        const error = new HumanApiError(401, "credential_expired", "Votre credential personnel a expiré. Reconnectez-vous.", "authenticate");
        this.close(); this.#handlers.onAuthentication(error);
      } else this.#credentialExpiry = setTimeout(checkExpiry, Math.min(remaining, 2147483647));
    };
    if (expires) checkExpiry();
    if (!this.#token) throw new HumanSuperseded();
    const selected = this.#context;
    const current = selected && identity.contexts.find((context) => context.id === selected.id);
    if (selected && (profilesChanged || !current || current.authorization_version !== selected.authorization_version ||
      current.membership_revision !== selected.membership_revision || current.tenant_id !== selected.tenant_id ||
      current.organization_scope !== selected.organization_scope || current.mode !== selected.mode ||
      [...current.capabilities].sort().join(",") !== [...selected.capabilities].sort().join(",") ||
      JSON.stringify(current.operations) !== JSON.stringify(selected.operations) || Date.parse(current.expires_at) <= Date.now())) {
      const error = new HumanApiError(403, "context_revoked", "Les accès ont changé. Choisissez à nouveau un contexte autorisé.", "select_context");
      this.clearContext(); this.#handlers.onContextInvalidated(error, identity);
    }
    if (snapshot.operatorRetry) this.#readBudgetStopped = false;
    return identity;
  }
  selectContext(id: string): HumanContext {
    const selected = this.#identity?.contexts.find((context) => context.id === id);
    if (!selected) throw new HumanApiError(403, "context_invalid", "Ce contexte n’a pas été proposé par le contrôle.", "select_context");
    if (Date.parse(selected.expires_at) <= Date.now())
      throw new HumanApiError(403, "context_expired", "Ce contexte a expiré. Relisez vos accès.", "select_context");
    this.clearContext(); this.#context = structuredClone(selected);
    const checkExpiry = () => {
      if (this.#context?.id !== selected.id) return;
      const remaining = Date.parse(selected.expires_at) - Date.now();
      if (remaining > 0) this.#expiry = setTimeout(checkExpiry, Math.min(remaining, 2147483647));
      else {
        const error = new HumanApiError(403, "context_expired", "Le contexte a expiré. Relisez vos accès pour continuer.", "select_context");
        this.clearContext(); this.#handlers.onContextInvalidated(error);
      }
    };
    checkExpiry();
    return structuredClone(selected);
  }
  async resources(cursor: string | null = null, signal?: AbortSignal, limit?: number, query = "") {
    const snapshot = this.#snapshot(true);
    const body = await this.#json(await this.#request(registrySearchUrl(humanUrl("resources", { view: "metadata", cursor, limit }), query), snapshot, signal), snapshot);
    return this.#finishRead(this.#validatePage(parseResourcePage(body.value, !!query), snapshot), snapshot, signal);
  }
  async brokers(cursor: string | null = null, signal?: AbortSignal, limit?: number, query = "") {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "brokers_read");
    const body = await this.#json(await this.#request(registrySearchUrl(humanOwnedBrokersUrl(cursor, limit), query), snapshot, signal), snapshot);
    return this.#finishRead(this.#validatePage(parseHumanOwnedBrokerPage(body.value), snapshot), snapshot, signal);
  }
  /**
   * A read the selected context's catalogue announces as not served (source profile or build) is refused here,
   * before any request, whatever its permission: no historical route is substituted. A permission is never
   * decided here; a served read goes to the control, which authorizes it.
   */
  #served(snapshot: Snapshot, operation: HumanOperation) {
    const entry = access(snapshot.context, operation);
    if (!entry || entry.availability === "available") return;
    const code = entry.availability === "profile_unavailable" ? "read_profile_unavailable" : entry.availability;
    throw new HumanApiError(503, code, `${OPERATION_FACTS[operation].label} : ${availabilityText[entry.availability]}`, "contact_operator");
  }
  #anchors(snapshot: Snapshot) {
    const context = snapshot.context;
    if (!context) throw new HumanSuperseded();
    return { contextId: context.id, authorizationVersion: context.authorization_version };
  }
  async workers(cursor: string | null = null, signal?: AbortSignal, limit?: number, query = "") {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "workers_read");
    const body = await this.#json(await this.#request(registrySearchUrl(humanWorkersUrl(cursor, limit), query), snapshot, signal), snapshot);
    return this.#finishRead(this.#validatePage(parseHumanWorkerPage(body.value, !!query), snapshot), snapshot, signal);
  }
  /** One summary of the selected context; its sections follow the control's decision for this context. */
  async summary(window: SummaryWindow, signal?: AbortSignal): Promise<HumanSummary> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "summary_read");
    const body = await this.#json(await this.#request(humanSummaryUrl(window), snapshot, signal), snapshot, SUMMARY_PAGE_BYTES);
    return this.#finishRead(parseHumanSummary(body.value, this.#anchors(snapshot)), snapshot, signal);
  }
  /** Memberships of the administered organization, one page; the control decides what each entry discloses. */
  async memberships(cursor: string | null = null, signal?: AbortSignal, query = ""): Promise<MembershipPage> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "memberships_read");
    const body = await this.#json(await this.#request(registrySearchUrl(adminUrls.memberships(cursor), query), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseMembershipPage(body.value, this.#anchors(snapshot), !!query), snapshot, signal);
  }
  /** The tenant quota policy and its durable reservations. */
  async quota(signal?: AbortSignal): Promise<HumanQuota> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "quota_read");
    const body = await this.#json(await this.#request(adminUrls.quota(), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseHumanQuota(body.value, this.#anchors(snapshot)), snapshot, signal);
  }
  /** Terminal allocations observed, method 1, never billable. */
  async usage(cursor: string | null = null, signal?: AbortSignal, limit: UsagePageSize = 50): Promise<UsagePage> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "usage_read");
    const body = await this.#json(await this.#request(adminUrls.usage(cursor, limit), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseUsagePage(body.value, this.#anchors(snapshot), limit), snapshot, signal);
  }
  /** One resource of the organization with its shares, for the administrator who may change them. */
  async grant(resource: ResourceRef, signal?: AbortSignal): Promise<HumanGrant> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "grants_manage");
    const body = await this.#json(await this.#request(adminUrls.grant(resource), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseHumanGrant(body.value, { ...this.#anchors(snapshot), resource }), snapshot, signal);
  }
  /**
   * A delegated change of one membership. The caller keeps `operation_id` across retries until a definitive answer;
   * a 200 means a new authorization revision, so the selected context is refused afterwards and must be chosen again.
   */
  async changeMembership(membershipId: string, change: MembershipChange, signal?: AbortSignal): Promise<MembershipChangeReceipt> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "memberships_manage");
    const text = membershipChangeBody(change);
    const body = await this.#json(await this.#request(adminUrls.membershipChange(membershipId), snapshot, signal, false, text), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseMembershipChangeReceipt(body.value, { operationId: change.operation_id, membershipId }), snapshot, signal);
  }
  /** A delegated replacement of the shares of one bound resource. `owner` lets the body refuse a share to the owner. */
  async changeGrant(change: GrantChange, owner?: Principal, signal?: AbortSignal): Promise<GrantChangeReceipt> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "grants_manage");
    const text = grantChangeBody(change, owner);
    const body = await this.#json(await this.#request(adminUrls.grantChange(), snapshot, signal, false, text), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseGrantChangeReceipt(body.value, { operationId: change.operation_id, resource: change.resource }), snapshot, signal);
  }
  /** Effective configuration, types and modes only. */
  async configuration(signal?: AbortSignal): Promise<HumanConfiguration> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "configuration_read");
    const body = await this.#json(await this.#request(adminUrls.configuration(), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseHumanConfiguration(body.value, this.#anchors(snapshot)), snapshot, signal);
  }
  /** On-demand audit chain integrity verification (Administration context + ReadTenantMetadata). */
  async adminIntegrity(signal?: AbortSignal): Promise<HumanAuditIntegrity> {
    const snapshot = this.#snapshot(true);
    const context = snapshot.context;
    if (!context || context.mode !== "administration") {
      throw new HumanApiError(403, "permission_denied", "La vérification d’intégrité exige un contexte d’administration.", "review_permissions");
    }
    const body = await this.#json(await this.#request(adminUrls.integrity(), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseHumanIntegrity(body.value, { tenantId: context.tenant_id }), snapshot, signal);
  }
  /**
   * Retain one nominative launch preparation on the caller's own owned source. The control revalidates the personal
   * launch context and commits the mandatory audit before the receipt; prepare creates no grant, reservation or start
   * claim. The caller keeps `operation_id` across retries: an exact replay returns the retained receipt, a divergent
   * intent under the same operation is a conflict.
   */
  async sessionPrepare(request: SessionPrepareRequest, signal?: AbortSignal): Promise<SessionPrepareReceipt> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "session_launch_prepare");
    const text = sessionPrepareBody(request);
    const response = await this.#request(sessionLaunchUrls.prepare(), snapshot, signal, false, text);
    try {
      const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES, true);
      return this.#finishRead(parseSessionPrepareReceipt(body.value, { operationId: request.operation_id,
        launchTargetId: request.launch_target_id, targetRevision: request.expected_target_revision, conversation: request.conversation ?? null }), snapshot, signal);
    } catch (error) {
      if (!(error instanceof HumanContractError)) throw error;
      throw new HumanApiError(502, "prepare_receipt_unavailable", "Le reçu de préparation ne peut pas être vérifié.", "retry");
    }
  }
  /**
   * Commit one retained preparation as a real nominative session launch. The control commits the launch audit, the
   * nominative grant and the retained conversation binding together before the receipt. Accepted launch is not a
   * running worker: the supervised admission and the runtime-observed start remain the broker's separate effect.
   */
  async sessionLaunch(request: SessionLaunchRequest, signal?: AbortSignal): Promise<SessionLaunchReceipt> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "session_launch");
    const text = sessionLaunchBody(request);
    const response = await this.#request(sessionLaunchUrls.launch(), snapshot, signal, false, text);
    try {
      const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES, true);
      return this.#finishRead(parseSessionLaunchReceipt(body.value, { operationId: request.operation_id, launchTargetId: request.launch_target_id, targetRevision: request.expected_target_revision }), snapshot, signal);
    } catch (error) {
      if (!(error instanceof HumanContractError)) throw error;
      throw new HumanApiError(502, "launch_receipt_unavailable", "Le reçu de lancement ne peut pas être vérifié.", "retry");
    }
  }
  async sessionTargets(cursor: string | null = null, signal?: AbortSignal, limit?: number) {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "session_launch_prepare");
    const body = await this.#json(await this.#request(sessionLaunchUrls.targets(cursor, limit), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(this.#validatePage(parseSessionTargets(body.value), snapshot), snapshot, signal);
  }
  /** Read one retained preparation receipt for a still-authorized caller; revocation closes the read. */
  async sessionPreparation(operationId: string, signal?: AbortSignal): Promise<SessionPrepareReceipt> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "session_launch_prepare");
    const body = await this.#json(await this.#request(sessionLaunchUrls.preparation(operationId), snapshot, signal), snapshot, ADMIN_PAGE_BYTES, true);
    return this.#finishRead(parseSessionPrepareReceipt(body.value, { operationId }), snapshot, signal);
  }
  /**
   * Durably request the single STOP of a session (`POST /api/v1/human/owned/sessions/{session_id}/stop`).
   * The control revalidates the personal context, grant ownership or `stop_session` metadata share, and
   * mandatory audit before returning the receipt; a later call returns the committed first STOP.
   */
  async sessionStop(sessionId: string, operationId: string, signal?: AbortSignal): Promise<SessionStopReceipt> {
    const snapshot = this.#snapshot(true);
    const text = sessionStopBody({ version: 1, operation_id: operationId });
    const body = await this.#json(await this.#request(sessionStopUrl(sessionId), snapshot, signal, false, text), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseSessionStopReceipt(body.value, { operationId, sessionId }), snapshot, signal);
  }
  /** Read the current conversation channel facts from the owned source. */
  async sessionConversation(sessionId: string, signal?: AbortSignal): Promise<SessionConversationViewV1> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "session_message_send");
    const context = snapshot.context;
    if (!context || !sessionMessageAvailable(context))
      throw new HumanApiError(403, "permission_denied", "Ce contexte personnel ne permet pas de consulter le canal.", "review_permissions");
    const body = await this.#json(await this.#request(sessionMessageUrls.conversation(sessionId), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseSessionConversation(body.value, sessionId, context.tenant_id), snapshot, signal);
  }
  /**
   * Durably enqueue one short instruction to an existing session on the caller's own owned source. The control
   * revalidates the distinct personal SendSessionMessage context, the session's owner ACL, the retained binding and the
   * masking policy, and commits the mandatory audit before the receipt. The caller keeps `operation_id` across retries:
   * an exact replay returns the retained result, divergent content under the same operation is a conflict. The body is
   * tenant business data, never duplicated into the audit. queued/transmitted/acknowledged/unknown stay distinct.
   */
  async sessionMessageSend(request: SessionMessageRequest, signal?: AbortSignal): Promise<SessionMessageReceipt> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "session_message_send");
    const text = sessionMessageBody(request);
    const expected = {
      operationId: request.operation_id, sessionId: request.session_id, inputEpoch: request.expected_input_epoch,
    };
    const response = await this.#request(sessionMessageUrls.send(), snapshot, signal, false, text);
    try {
      const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
      return this.#finishRead(parseSessionMessageReceipt(body.value, expected), snapshot, signal);
    } catch (error) {
      if (!(error instanceof HumanContractError)) throw error;
      throw new HumanApiError(502, "message_receipt_unavailable", "Le reçu de la consigne ne peut pas être vérifié.", "retry");
    }
  }
  /** Read one retained message receipt (metadata and delivery status only, never the body); revocation closes the read. */
  async sessionMessageReceipt(operationId: string, signal?: AbortSignal): Promise<SessionMessageReceipt> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "session_message_send");
    const body = await this.#json(await this.#request(sessionMessageUrls.receipt(operationId), snapshot, signal), snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseSessionMessageReceipt(body.value, { operationId }), snapshot, signal);
  }
  async events(selection: HumanSelection, signal?: AbortSignal): Promise<HumanEventPage> {
    const snapshot = this.#snapshot(true);
    const body = await this.#json(await this.#request(humanUrl("events", selection), snapshot, signal), snapshot);
    const page = this.#validateEventPage(parseHumanEventPage(body.value), snapshot, selection);
    return this.#finishRead(page, snapshot, signal);
  }
  async journalTrends(window: TrendWindow, signal?: AbortSignal) {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "journal_trends_read");
    const response = await this.#request(trendsUrl(window), snapshot, signal);
    const body = await this.#json(response, snapshot, 32 * 1024);
    return this.#finishRead(this.#validatePage(parseJournalTrends(body.value, window), snapshot), snapshot, signal);
  }
  /** GuardPort v1.1 telemetry (verdicts, /v1/evaluate latency trend, kill-switches, egress blocks). */
  async guardTelemetry(window: GuardTelemetryWindow, signal?: AbortSignal): Promise<GuardTelemetry> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(guardTelemetryUrl(window), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseGuardTelemetry(body.value, window), snapshot, signal);
  }
  /** Pending human approvals (require_approval / LaunchApprove) authorized for this context. */
  async pendingApprovals(signal?: AbortSignal): Promise<PendingApprovalPage> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(approvalUrls.list(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parsePendingApprovals(body.value), snapshot, signal);
  }
  /** Commit an explicit approve/deny decision with mandatory durable audit before effect. */
  async decideApproval(
    approvalId: string,
    request: { operation_id: string; decision: ApprovalDecisionAction; reason?: string },
    signal?: AbortSignal,
  ): Promise<ApprovalDecisionReceipt> {
    const snapshot = this.#snapshot(true);
    const text = approvalDecisionBody(request);
    const response = await this.#request(approvalUrls.decide(approvalId), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseApprovalDecisionReceipt(body.value, approvalId), snapshot, signal);
  }
  /** Tenant-scoped egress policies authorized for this context. */
  async egressPolicies(signal?: AbortSignal): Promise<EgressPolicyPage> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "egress_policies_read");
    const response = await this.#request(egressUrls.list(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressPolicies(body.value), snapshot, signal);
  }
  /** Paginated correlated egress decisions, connections, and direct-attempt drops. */
  async egressAttempts(query: EgressAttemptsQueryV1 = {}, signal?: AbortSignal): Promise<EgressAttemptsPageV1> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "egress_attempts_read");
    const response = await this.#request(humanEgressUrls.attempts(query), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressAttempts(body.value), snapshot, signal);
  }
  /** Active, pending, expired, revoking, and revoked bounded egress grants and policy scopes. */
  async egressGrants(query: EgressGrantsQueryV1 = {}, signal?: AbortSignal): Promise<EgressGrantsPageV1> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "egress_grants_read");
    const response = await this.#request(humanEgressUrls.grants(query), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressGrants(body.value), snapshot, signal);
  }
  /** Honest egress mediation, direct-attempt sensor, TLS, and remote-tool coverage. */
  async egressCoverage(signal?: AbortSignal): Promise<EgressCoverageV1> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "egress_coverage_read");
    const response = await this.#request(humanEgressUrls.coverage(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressCoverage(body.value), snapshot, signal);
  }
  /** Bounded egress KPI summary computed by the control plane. */
  async egressSummary(signal?: AbortSignal): Promise<EgressSummaryV1> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "egress_summary_read");
    const response = await this.#request(humanEgressUrls.summary(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressSummary(body.value), snapshot, signal);
  }
  /** Pure read-only live evaluation of a destination against active egress policies (zero mutation). */
  async egressSimulate(request: EgressSimulateRequestV1, signal?: AbortSignal): Promise<EgressSimulateResultV1> {
    const snapshot = this.#snapshot(true);
    this.#served(snapshot, "egress_policies_read");
    const text = egressSimulateBody(request);
    const response = await this.#request(humanEgressUrls.simulate(), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressSimulateResult(body.value), snapshot, signal);
  }
  /** Inspect current CAS scope/head/ceiling metadata for an E1 egress selector. */
  async inspectEgressPolicy(selector: EgressPolicySelectorV1, signal?: AbortSignal): Promise<EgressPolicyInspectionV1> {
    const snapshot = this.#snapshot(true);
    const text = egressInspectBody(selector);
    const response = await this.#request(egressUrls.inspect(), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressPolicyInspection(body.value), snapshot, signal);
  }
  /** Replace an E1 egress policy with exact CAS revision/epoch and mandatory durable audit. */
  async replaceEgressPolicy(
    request: EgressReplacePolicyRequestV1,
    signal?: AbortSignal,
  ): Promise<EgressPolicyReceiptV1> {
    const snapshot = this.#snapshot(true);
    const text = egressReplaceBody(request);
    const response = await this.#request(egressUrls.replace(), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressPolicyReceipt(body.value, "replace", request.operation_id), snapshot, signal);
  }
  /** Revoke an E1 egress policy with exact CAS revision/epoch and mandatory durable audit. */
  async revokeEgressPolicy(
    request: EgressRevokePolicyRequestV1,
    signal?: AbortSignal,
  ): Promise<EgressPolicyReceiptV1> {
    const snapshot = this.#snapshot(true);
    const text = egressRevokeBody(request);
    const response = await this.#request(egressUrls.revoke(), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressPolicyReceipt(body.value, "revoke", request.operation_id), snapshot, signal);
  }
  /** Server-derived adaptive deployment capabilities and dynamic UI catalog. */
  async capabilities(signal?: AbortSignal): Promise<HumanCapabilitiesV1> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(capabilitiesUrls.get(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseHumanCapabilities(body.value), snapshot, signal);
  }
  /** Dry-run action or egress policy simulation (zero side effects, durable audit receipt). */
  async simulatePolicy(
    request: PolicySimulateRequestV1,
    signal?: AbortSignal,
  ): Promise<PolicySimulationResultV1> {
    const snapshot = this.#snapshot(true);
    const text = policySimulateBody(request);
    const response = await this.#request(capabilitiesUrls.simulate(), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parsePolicySimulationResult(body.value), snapshot, signal);
  }
  /** Opt-in safe AI / deterministic policy explanation & server-revalidated fix proposal (zero auto-apply). */
  async explainPolicy(
    request: PolicyExplainRequestV1,
    signal?: AbortSignal,
  ): Promise<PolicyExplanationResultV1> {
    const snapshot = this.#snapshot(true);
    const text = policyExplainBody(request);
    const response = await this.#request(capabilitiesUrls.explain(), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parsePolicyExplanationResult(body.value), snapshot, signal);
  }
  /** List managed persistent container sessions authorized for this tenant/principal (V1 compat). */
  async persistentSessions(signal?: AbortSignal): Promise<PersistentSessionRecordV1[]> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(persistentSessionUrls.list(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parsePersistentSessionList(body.value), snapshot, signal);
  }
  /** Keyset-paginated V2 read of active & history persistent sessions bounded to <= 256 KiB UTF-8 (FIAB-046). */
  async persistentSessionPages(
    query?: PersistentSessionPageQueryV2,
    signal?: AbortSignal,
  ): Promise<PersistentSessionPageResponseV2> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(persistentSessionUrls.pages(query), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parsePersistentSessionPage(body.value), snapshot, signal);
  }
  /** Launch a hardened persistent container session (requires LaunchSession). */
  async createPersistentSession(
    input: PersistentSessionCreateInputV1,
    signal?: AbortSignal,
  ): Promise<PersistentSessionRecordV1> {
    const snapshot = this.#snapshot(true);
    const text = persistentSessionCreateBody(input);
    const response = await this.#request(persistentSessionUrls.create(), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parsePersistentSessionRecord(body.value), snapshot, signal);
  }
  /** Execute a structured argv inside an active persistent session (no host shell). */
  async execPersistentSession(
    sessionId: string,
    argv: string[],
    options?: { workdir?: string; timeoutSecs?: number },
    signal?: AbortSignal,
  ): Promise<PersistentSessionExecResultV1> {
    const snapshot = this.#snapshot(true);
    const text = persistentSessionExecBody(argv, options?.workdir ?? "/workspace", options?.timeoutSecs ?? 60);
    const response = await this.#request(persistentSessionUrls.action(sessionId, "exec"), snapshot, signal, false, text);
    // Rust caps each stream at 256 KiB. JSON escaping can take up to six bytes per control char.
    const execReplyBytes = 2 * 256 * 1024 * 6 + 1024;
    const body = await this.#json(response, snapshot, execReplyBytes);
    return this.#finishSessionAction(sessionId, parsePersistentSessionExecResult(body.value), snapshot, signal);
  }
  /** Create a verified workspace checkpoint inside a persistent session (empty POST body per Rust contract). */
  async checkpointPersistentSession(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<PersistentSessionCheckpointReceiptV1> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(persistentSessionUrls.action(sessionId, "checkpoint"), snapshot, signal, false, "");
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishSessionAction(sessionId, parsePersistentSessionCheckpoint(body.value), snapshot, signal);
  }
  /** Detach a persistent session cleanly while keeping its confined container alive (empty POST body per Rust contract). */
  async detachPersistentSession(sessionId: string, signal?: AbortSignal): Promise<PersistentSessionRecordV1> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(persistentSessionUrls.action(sessionId, "detach"), snapshot, signal, false, "");
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishSessionAction(sessionId, parsePersistentSessionRecord(body.value), snapshot, signal);
  }
  /** Re-attach a detached persistent session (empty POST body per Rust contract). */
  async attachPersistentSession(sessionId: string, signal?: AbortSignal): Promise<PersistentSessionRecordV1> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(persistentSessionUrls.action(sessionId, "attach"), snapshot, signal, false, "");
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishSessionAction(sessionId, parsePersistentSessionRecord(body.value), snapshot, signal);
  }
  /** Stop a persistent session cleanly. */
  async stopPersistentSession(
    sessionId: string,
    removeWorkspaceVolume = false,
    signal?: AbortSignal,
  ): Promise<PersistentSessionRecordV1> {
    const snapshot = this.#snapshot(true);
    const text = JSON.stringify({ remove_workspace_volume: removeWorkspaceVolume });
    const response = await this.#request(persistentSessionUrls.action(sessionId, "stop"), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishSessionAction(sessionId, parsePersistentSessionRecord(body.value), snapshot, signal);
  }
  /** Emergency stop & immediate revocation of a persistent session (preserves `audit: "durable" | "unavailable"` status). */
  async revokePersistentSession(
    sessionId: string,
    reason: string,
    removeWorkspaceVolume = true,
    signal?: AbortSignal,
  ): Promise<PersistentSessionRevocationOutcomeV1> {
    const snapshot = this.#snapshot(true);
    const cleanReason = reason.trim() || "Emergency stop requested from dashboard";
    const text = JSON.stringify({ reason: cleanReason, remove_workspace_volume: removeWorkspaceVolume });
    const response = await this.#request(persistentSessionUrls.action(sessionId, "revoke"), snapshot, signal, false, text);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishSessionAction(sessionId, parsePersistentSessionRevocationOutcome(body.value), snapshot, signal);
  }
  /** List Mode 2 Persistent Unleash Workspaces visible in the current tenant/principal scope. */
  async listPersistentWorkspaces(signal?: AbortSignal): Promise<PersistentWorkspaceRecordV1[]> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(persistentWorkspaceUrls.list(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parsePersistentWorkspaceList(body.value), snapshot, signal);
  }
  /** Put a persistent Unleash workspace to sleep (stops container/Pod while preserving /workspace). */
  async pausePersistentWorkspace(
    workspaceId: string,
    reason?: string,
    signal?: AbortSignal,
  ): Promise<PersistentWorkspaceRecordV1> {
    const snapshot = this.#snapshot(true);
    const text = JSON.stringify({ reason: reason?.trim() || "dashboard_pause" });
    const response = await this.#request(
      persistentWorkspaceUrls.action(workspaceId, "pause"),
      snapshot,
      signal,
      false,
      text,
    );
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    const receipt = this.#finishRead(parsePersistentWorkspaceRecord(body.value), snapshot, signal);
    if (receipt.workspace_id !== workspaceId) throw new HumanContractError();
    return receipt;
  }
  /** Trigger an immediate Kill-Switch on a persistent Unleash workspace (revokes UI sessions & destroys workload). */
  async killPersistentWorkspace(
    workspaceId: string,
    reason: string,
    removeVolume = false,
    signal?: AbortSignal,
  ): Promise<PersistentWorkspaceDeleteResponseV1> {
    const snapshot = this.#snapshot(true);
    const text = JSON.stringify({
      reason: reason.trim() || "dashboard_kill_switch",
      remove_volume: removeVolume,
    });
    const response = await this.#request(
      persistentWorkspaceUrls.action(workspaceId, "kill"),
      snapshot,
      signal,
      false,
      text,
    );
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    const receipt = this.#finishRead(parsePersistentWorkspaceDeleteResponse(body.value), snapshot, signal);
    // CLD-087: when removeVolume=true on a Retain/archive StorageClass, the gateway honestly
    // reports volume_removed=false ONLY with volume_erasure_status="retained_or_purge_pending";
    // any silent volume_removed mismatch or !removeVolume && volume_removed=true is a contract error.
    const honestRetained = removeVolume && !receipt.volume_removed
      && receipt.volume_erasure_status === "retained_or_purge_pending";
    if (
      receipt.workspace_id !== workspaceId
      || receipt.state !== "KILLED"
      || (receipt.volume_removed !== removeVolume && !honestRetained)
    ) {
      throw new HumanContractError();
    }
    return receipt;
  }
  /** Trigger an immediate Kill-Switch scoped to one business/data workspace (ovpt.workspaces.v1). */
  async killDataWorkspace(
    dataWorkspaceId: string,
    reason: string,
    removeVolumes = false,
    signal?: AbortSignal,
  ): Promise<DataWorkspaceKillSwitchResponseV1> {
    const snapshot = this.#snapshot(true);
    const text = JSON.stringify({
      reason: reason.trim() || "dashboard_data_workspace_kill_switch",
      remove_volumes: removeVolumes,
    });
    const response = await this.#request(
      persistentWorkspaceUrls.killDataWorkspace(dataWorkspaceId),
      snapshot,
      signal,
      false,
      text,
    );
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    const receipt = this.#finishRead(parseDataWorkspaceKillSwitchResponse(body.value), snapshot, signal);
    if (receipt.data_workspace_id !== dataWorkspaceId) throw new HumanContractError();
    return receipt;
  }
  /** AUD-P5-AIGUARD-015: Issue a short-lived single-use UI Proxy ticket before opening workspace UI. */
  async issuePersistentWorkspaceUiTicket(
    workspaceId: string,
    signal?: AbortSignal,
  ): Promise<PersistentWorkspaceUiTicketResponseV1> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(
      persistentWorkspaceUrls.action(workspaceId, "ui-ticket"),
      snapshot,
      signal,
      false,
      "{}",
    );
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    const receipt = this.#finishRead(parsePersistentWorkspaceUiTicketResponse(body.value), snapshot, signal);
    if (receipt.workspace_id !== workspaceId) throw new HumanContractError();
    return receipt;
  }
  /** AUD-P5-AIGUARD-016: Record a durable audited decision keeping a pending egress attempt denied. */
  async keepEgressAttemptDenied(
    attemptId: string,
    operationId: string,
    reason?: string,
    signal?: AbortSignal,
  ): Promise<EgressKeepDeniedReceiptV1> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(
      egressKeepDeniedUrl(attemptId),
      snapshot,
      signal,
      false,
      egressKeepDeniedBody(operationId, reason),
    );
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEgressKeepDeniedReceipt(body.value), snapshot, signal);
  }
  /** List Mode 2 ephemeral sandboxes & real-time isolation proofs for the authenticated tenant. */
  async listEphemeralSandboxes(signal?: AbortSignal): Promise<EphemeralSandboxListResponseV1> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(ephemeralSandboxUrls.list(), snapshot, signal);
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    return this.#finishRead(parseEphemeralSandboxList(body.value), snapshot, signal);
  }
  /** Trigger an immediate emergency kill on an active Mode 2 ephemeral sandbox (destroys Job/Pod & revokes permits). */
  async killEphemeralSandbox(
    operationId: string,
    reason: string,
    signal?: AbortSignal,
  ): Promise<EphemeralSandboxViewV1> {
    const snapshot = this.#snapshot(true);
    const text = JSON.stringify({
      reason: reason.trim() || "dashboard_emergency_kill",
    });
    const response = await this.#request(
      ephemeralSandboxUrls.kill(operationId),
      snapshot,
      signal,
      false,
      text,
    );
    const body = await this.#json(response, snapshot, ADMIN_PAGE_BYTES);
    const receipt = this.#finishRead(parseEphemeralSandboxView(body.value), snapshot, signal);
    if (receipt.operation_id !== operationId) throw new HumanContractError();
    return receipt;
  }
  /** Newest authorized events first. The first page carries the sealed `live_cursor` from which `listen` continues without replay. */
  async recentEvents(selection: HumanSelection, signal?: AbortSignal): Promise<HumanRecentEventPage> {
    const snapshot = this.#snapshot(true);
    const response = await this.#request(humanRecentEventsUrl(selection), snapshot, signal);
    const body = await this.#json(response, snapshot);
    const page = this.#validateEventPage(parseHumanRecentEventPage(body.value, selection.cursor == null), snapshot, selection);
    return this.#finishRead(page, snapshot, signal);
  }
  async event(id: string, view: HumanSelection["view"], signal?: AbortSignal) {
    if (!uuid(id)) throw new HumanContractError();
    const snapshot = this.#snapshot(true);
    const body = await this.#json(await this.#request(`/api/v1/human/events/${id}?view=${view}`, snapshot, signal), snapshot);
    const page = this.#validatePage(parseHumanEventPage(body.value), snapshot);
    if (page.view !== view || page.items.length !== 1 || page.has_more || page.items[0]?.metadata.id !== id) throw new HumanContractError();
    return this.#finishRead(page, snapshot, signal);
  }
  async exportSelection(selection: { view: HumanSelection["view"]; resource: ResourceRef }, signal: AbortSignal,
    onProgress: (pages: number, bytes: number) => void): Promise<Blob> {
    const snapshot = this.#snapshot(true);
    const timeout = AbortSignal.timeout(HUMAN_EXPORT_LIMITS.milliseconds);
    const cancel = AbortSignal.any([signal, timeout]);
    const pages: { items: HumanEventPage["items"]; read_receipt: HumanEventPage["read_receipt"] }[] = [];
    const cursors = new Set<string>(); let cursor: string | null = null; let bytes = 0;
    for (let index = 0; index < HUMAN_EXPORT_LIMITS.pages; index++) {
      cancel.throwIfAborted(); this.#assert(snapshot);
      const body = await this.#json(await this.#request(humanUrl("export", { ...selection, cursor }), snapshot, cancel), snapshot);
      const page = this.#validatePage(parseHumanEventPage(body.value, true), snapshot);
      if (page.archived_through_seq !== undefined) {
        throw new Error(`Export arrêté. Le journal vivant commence après l’événement archivé n° ${page.archived_through_seq}. Demandez les archives à l’opérateur.`);
      }
      if (page.view !== selection.view || page.items.some((item) => item.metadata.resource.kind !== selection.resource.kind ||
        item.metadata.resource.resource_id !== selection.resource.resource_id)) throw new HumanContractError();
      bytes += body.bytes;
      if (bytes > HUMAN_EXPORT_LIMITS.bytes) throw new Error("Export arrêté à 4 Mio. Aucune sélection partielle n’a été téléchargée.");
      pages.push({ items: page.items, read_receipt: page.read_receipt }); onProgress(pages.length, bytes);
      cancel.throwIfAborted(); this.#assert(snapshot);
      if (page.selection_complete) {
        const blob = new Blob([JSON.stringify({ format: "ai-guard-human-export-v1", selection: { ...selection,
          tenant_id: snapshot.context?.tenant_id, organization_scope: snapshot.context?.organization_scope, mode: snapshot.context?.mode },
          authorization_version: page.authorization_version, coverage: "authorized_selection", selection_complete: true, pages })], { type: "application/json" });
        if (blob.size > HUMAN_EXPORT_LIMITS.bytes) throw new Error("Export arrêté à 4 Mio. Réduisez la sélection.");
        return this.#finishRead(blob, snapshot, cancel);
      }
      cursor = page.next_cursor;
      if (!cursor || cursors.has(cursor)) throw new HumanContractError(); cursors.add(cursor);
    }
    throw new Error("Export arrêté après 25 pages. Aucune sélection partielle n’a été téléchargée. Choisissez une ressource plus précise.");
  }
  /** `onPage` also receives the position after its batch: a caller whose stream was refused for a while can restart exactly there. */
  async listen(selection: HumanSelection, signal: AbortSignal, onPage: (page: HumanEventPage, position: string) => void,
    onStatus: (status: "connecting" | "live" | "retrying" | "closed") => void): Promise<void> {
    const snapshot = this.#snapshot(true); let cursor: string | null = selection.cursor ?? null; let attempt = 0;
    const cancel = AbortSignal.any([this.#lifetime.signal, this.#scope.signal, signal]);
    while (!cancel.aborted && this.#current(snapshot)) {
      onStatus(attempt ? "retrying" : "connecting");
      try {
        const response = await this.#request(humanUrl("stream", { ...selection, cursor }), snapshot, cancel, true);
        if (!response.body || !response.headers.get("content-type")?.includes("text/event-stream")) throw new HumanContractError();
        onStatus("live");
        const reader = response.body.getReader(); const decoder = new TextDecoder();
        const parser = createSseParser((message) => {
          this.#assert(snapshot);
          if (new TextEncoder().encode(message.data).byteLength > 256 * 1024) throw new HumanContractError();
          if (message.event === "error") {
            const value = this.#parseText(message.data);
            this.#reject(this.#parseError(value, sseErrorStatus(value)));
          }
          if (message.event !== "human_audit") return;
          const page = this.#validateEventPage(parseHumanEventPage(this.#parseText(message.data), false, "stream"), snapshot, selection);
          if (!opaque(message.id)) throw new HumanContractError();
          cursor = message.id; onPage(page, message.id); attempt = 0;
        }, 256 * 1024);
        try {
          for (;;) {
            const chunk = await reader.read(); this.#assert(snapshot);
            if (chunk.done) { parser.feed(decoder.decode()); break; }
            parser.feed(decoder.decode(chunk.value, { stream: true }));
          }
        } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
      } catch (error) {
        if (cancel.aborted || !this.#current(snapshot)) return;
        if (error instanceof HumanApiError || error instanceof HumanContractError) throw error;
      }
      if (cancel.aborted || !this.#current(snapshot)) return;
      onStatus("retrying"); attempt++;
      await new Promise<void>((resolve) => {
        const finish = () => { clearTimeout(timer); cancel.removeEventListener("abort", finish); resolve(); };
        const timer = setTimeout(finish, Math.min(30000, 1000 * 2 ** Math.min(attempt - 1, 5)));
        cancel.addEventListener("abort", finish, { once: true });
      });
    }
  }
}
