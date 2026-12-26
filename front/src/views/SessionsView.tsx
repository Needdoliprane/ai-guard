import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRightLeft,
  Camera,
  CheckCircle2,
  ChevronDown,
  Cpu,
  ExternalLink,
  Eye,
  Link2,
  MessageSquare,
  OctagonX,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
  Unlink,
} from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { HumanContext, HumanResource, HumanWorker, Principal } from "../human-model.ts";
import type { HumanCapabilitiesV1 } from "../capabilities-model.ts";
import { tokenizeStructuredArgv } from "../persistent-sessions-model.ts";
import type {
  PersistentSessionCheckpointReceiptV1,
  PersistentSessionExecResultV1,
  PersistentSessionPageResponseV2,
  PersistentSessionRecordV1,
} from "../persistent-sessions-model.ts";
import {
  formatWorkspaceResourcesSummary,
  type PersistentWorkspaceRecordV1,
} from "../persistent-workspaces-model.ts";
import type {
  EphemeralSandboxListResponseV1,
  EphemeralSandboxViewV1,
} from "../ephemeral-sandboxes-model.ts";
import { EphemeralSandboxesPanel } from "../components/EphemeralSandboxesPanel.tsx";
import {
  collectDataWorkspaceOptions,
  formatDataWorkspaceLabel,
  type DataWorkspaceOption,
} from "../data-workspace-display.ts";
import { can } from "../access-model.ts";
import {
  SESSION_PREPARE_TTL_MS,
  sessionLaunchOffers,
  type SessionLaunchReceipt,
  type SessionLaunchTarget,
  type SessionPrepareReceipt,
} from "../session-launch-model.ts";
import {
  SESSION_MESSAGE_CONTENT_BYTES,
  isNonNilCanonicalUuid,
  messageContentProblem,
  sessionMessageAvailable,
  type SessionConversationViewV1,
  type SessionMessageReceipt,
} from "../session-message-model.ts";
import { dataWorkspaceKillSwitchAvailable, sessionStopAvailable, workspaceStopAvailable } from "../delegation-model.ts";
import { MESSAGE_OUTCOME_UNKNOWN, SessionMessageJourney } from "../session-message-flow.ts";
import { SessionLaunchJourney } from "../session-launch-flow.ts";
import {
  formatGibibytes,
  formatRevision,
  humanContentProblem,
  humanConversationStatus,
  humanDeliveryStep,
  humanPersistentSessionState,
  humanPrincipalName,
  humanResourceLabel,
  humanRuntimeLabel,
  humanAttentionKind,
  humanWorkerLabel,
  humanWorkerState,
} from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card, CardHeader } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { Combobox, type ComboboxOption } from "../ui/Combobox.tsx";
import { ConfirmDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { ToggleSwitch } from "../ui/RadixPrimitives.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { TechDetailsInline } from "../ui/TechDetailsDrawer.tsx";
import { InspectionDrawer } from "../ui/InspectionDrawer.tsx";
import { PersistentSessionWizardModal } from "../components/PersistentSessionWizardModal.tsx";
import { useToast } from "../ui/Toast.tsx";
import { cn } from "../ui/cn.ts";

const CONVERSATION_STAGES = [
  "queued",
  "emission_authorized",
  "transmitted",
  "acknowledged",
  "turn_result",
] as const;

function persistentSessionActive(session: PersistentSessionRecordV1): boolean {
  return session.state === "running" || session.state === "detached";
}

function persistentStateTone(state: PersistentSessionRecordV1["state"]): BadgeTone {
  if (state === "running") return "emerald";
  if (state === "detached" || state === "starting") return "indigo";
  if (state === "revoked" || state === "failed") return "rose";
  if (state === "stopping" || state === "expired") return "amber";
  return "neutral";
}

function persistentWorkspaceStateTone(state: PersistentWorkspaceRecordV1["state"]): BadgeTone {
  if (state === "RUNNING") return "emerald";
  if (state === "PAUSED" || state === "STOPPED") return "indigo";
  if (state === "KILLED" || state === "ERROR") return "rose";
  return "amber";
}

function persistentWorkspaceStateLabel(state: PersistentWorkspaceRecordV1["state"], locale: "fr" | "en"): string {
  const labels: Record<PersistentWorkspaceRecordV1["state"], { fr: string; en: string }> = {
    PROVISIONING: { fr: "Préparation", en: "Provisioning" },
    RUNNING: { fr: "Actif", en: "Running" },
    PAUSED: { fr: "En veille", en: "Paused" },
    STOPPED: { fr: "Arrêté", en: "Stopped" },
    KILLED: { fr: "Révoqué (arrêt d’urgence)", en: "Emergency stopped" },
    ERROR: { fr: "Erreur", en: "Error" },
  };
  return labels[state][locale];
}

function workerTone(state: HumanWorker["state"]): BadgeTone {
  if (state === "running") return "emerald";
  if (state === "in_doubt") return "amber";
  if (state === "cancelled") return "rose";
  if (state === "terminal") return "neutral";
  return "indigo";
}

export function SessionsView({
  api,
  context,
  capabilities,
  principal,
  refreshSignal,
  autoOpenWizard = false,
  onClearAutoOpenWizard,
  onSwitchContexts,
  onNavigate,
}: {
  api: HumanApiClient;
  context: HumanContext;
  capabilities: HumanCapabilitiesV1 | null;
  principal: Principal;
  refreshSignal: number;
  autoOpenWizard?: boolean;
  onClearAutoOpenWizard?: () => void;
  onSwitchContexts?: () => void;
  onNavigate?: (view: string) => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const offers = sessionLaunchOffers(context);
  const canMessage = sessionMessageAvailable(context);
  const canWorkers = can(context, "workers_read");
  const canStop = workspaceStopAvailable(context);
  const canDataWorkspaceKillSwitch = dataWorkspaceKillSwitchAvailable(context);
  const persistentEnabled = capabilities?.features.persistent_sessions_enabled ?? false;
  const ephemeralBusyRef = useRef<Set<string>>(new Set());
  const wsBusyRef = useRef<Set<string>>(new Set());
  const wsOpenUiBusyRef = useRef<Set<string>>(new Set());
  const dwsKillBusyRef = useRef(false);
  const psBusyRef = useRef(false);
  const stoppingRef = useRef(false);
  const stopOpIdRef = useRef<string | null>(null);

  // Persistent Long Sessions state (FIAB-046 keyset pagination)
  const [persistentSessions, setPersistentSessions] = useState<PersistentSessionRecordV1[]>([]);
  const [psActiveItems, setPsActiveItems] = useState<PersistentSessionRecordV1[]>([]);
  const [psHistoryItems, setPsHistoryItems] = useState<PersistentSessionRecordV1[]>([]);
  const [psActiveNext, setPsActiveNext] = useState<string | null>(null);
  const [psHistoryNext, setPsHistoryNext] = useState<string | null>(null);
  const psHistoryStack = useRef<(string | null)[]>([null]);
  const [psHistoryPageIndex, setPsHistoryPageIndex] = useState(1);
  const [psPaginatedMode, setPsPaginatedMode] = useState(false);
  const [psPagePending, setPsPagePending] = useState(false);
  const [psPageError, setPsPageError] = useState<string | null>(null);
  const psPageBusy = useRef(false);
  const psPageGen = useRef(0);
  const psPendingRetry = useRef<{
    direction: "prev" | "next" | "active_more";
    historyStack: (string | null)[];
    activeCursor: string | null;
  } | null>(null);
  const [psLoading, setPsLoading] = useState(persistentEnabled);
  const [psReadFailed, setPsReadFailed] = useState(false);
  const [psWizardOpen, setPsWizardOpen] = useState(false);
  const [psSelectedId, setPsSelectedId] = useState<string | null>(null);
  const [psDrafts, setPsDrafts] = useState<Map<string, { text: string }>>(() => new Map());
  const psDraft = psSelectedId ? psDrafts.get(psSelectedId) : undefined;
  const psCmdDraft = psDraft?.text ?? "";
  const [psCmdError, setPsCmdError] = useState<{ sessionId: string; message: string } | null>(null);
  const [psBusyId, setPsBusyId] = useState<string | null>(null);
  const [psLastExec, setPsLastExec] = useState<PersistentSessionExecResultV1 | null>(null);
  const [psLastCheckpoint, setPsLastCheckpoint] = useState<PersistentSessionCheckpointReceiptV1 | null>(null);
  const [psInspectRecord, setPsInspectRecord] = useState<PersistentSessionRecordV1 | null>(null);
  const [psRevokeTarget, setPsRevokeTarget] = useState<PersistentSessionRecordV1 | null>(null);
  const [psRevokeReason, setPsRevokeReason] = useState("");
  const [psSearch, setPsSearch] = useState("");

  // Mode 2 Persistent Unleash Workspaces state (Mandat 41)
  const [unleashWorkspaces, setUnleashWorkspaces] = useState<PersistentWorkspaceRecordV1[]>([]);
  const [wsReadFailed, setWsReadFailed] = useState(false);
  const [wsBusyIds, setWsBusyIds] = useState<Set<string>>(() => new Set());
  function setWorkspaceBusy(id: string, busy: boolean) {
    setWsBusyIds((current) => {
      const next = new Set(current);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }
  const [wsKillTarget, setWsKillTarget] = useState<PersistentWorkspaceRecordV1 | null>(null);
  const [wsKillReason, setWsKillReason] = useState("");
  const [wsKillRemoveVolume, setWsKillRemoveVolume] = useState(false);
  const [wsInspectTarget, setWsInspectTarget] = useState<PersistentWorkspaceRecordV1 | null>(null);
  const [wsDataWorkspaceFilter, setWsDataWorkspaceFilter] = useState<string>("all");
  const [dwsKillTarget, setDwsKillTarget] = useState<DataWorkspaceOption | null>(null);
  const [dwsKillReason, setDwsKillReason] = useState("");
  const [dwsKillRemoveVolumes, setDwsKillRemoveVolumes] = useState(false);
  const [dwsKillBusy, setDwsKillBusy] = useState(false);

  // Mode 2 Ephemeral Sandboxes & Isolation Proofs state
  const [ephemeralSandboxes, setEphemeralSandboxes] = useState<EphemeralSandboxListResponseV1 | null>(null);
  const [ephReadFailed, setEphReadFailed] = useState(false);
  const [ephBusyIds, setEphBusyIds] = useState<Set<string>>(() => new Set());
  function setEphemeralBusy(id: string, busy: boolean) {
    setEphBusyIds((current) => {
      const next = new Set(current);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  // Targets & Nominative Launch Journey state
  const [targets, setTargets] = useState<SessionLaunchTarget[]>([]);
  const [targetsLoading, setTargetsLoading] = useState(false);
  const targetDepth = useRef(1);
  const [targetsReadFailed, setTargetsReadFailed] = useState(false);
  const targetBusy = useRef(false);
  const [targetNext, setTargetNext] = useState<string | null>(null);
  const [targetError, setTargetError] = useState<string | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [useConversation, setUseConversation] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [adminPersonalDeckOpen, setAdminPersonalDeckOpen] = useState(false);
  const [manualTargetId, setManualTargetId] = useState("");
  const [manualRevision, setManualRevision] = useState("");
  const [prepareReceipt, setPrepareReceipt] = useState<SessionPrepareReceipt | null>(null);
  const [launchReceipt, setLaunchReceipt] = useState<SessionLaunchReceipt | null>(null);
  const [launchBusy, setLaunchBusy] = useState(false);
  const [launchJourney] = useState(() => new SessionLaunchJourney());
  const deadline = useRef<{ id: string; expiresAt: string } | null>(null);
  const [launchError, setLaunchError] = useState<string | null>(null);

  // Active sessions, workers & Conversation state
  const [sessions, setSessions] = useState<HumanResource[]>([]);
  const [workers, setWorkers] = useState<HumanWorker[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [sessionsLoadError, setSessionsLoadError] = useState<string | null>(null);
  const resourceHistory = useRef<(string | null)[]>([null]);
  const resourceBusy = useRef(false);
  const [resourcePage, setResourcePage] = useState<{ next: string | null; index: number } | null>(null);
  const [resourceError, setResourceError] = useState<string | null>(null);
  const [resourcePending, setResourcePending] = useState(false);
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [loadedConversation, setConversation] = useState<SessionConversationViewV1 | null>(null);
  const conversation = loadedConversation?.session_id === selectedSessionId ? loadedConversation : null;
  const reason = conversation?.status === "closed" ? conversation.closed_reason : null;
  const closeNotice =
    reason === "expired" ? (locale === "fr" ? "Échéance atteinte" : "Deadline reached")
    : reason === "channel_lost" ? (locale === "fr" ? "Canal perdu" : "Channel lost")
    : reason === "attempt_ended" ? (locale === "fr" ? "Tentative terminée" : "Attempt ended")
    : reason === "broker_rotated" ? (locale === "fr" ? "Changement de broker" : "Broker changed")
    : null;
  const [conversationRevision, refreshConversation] = useState(0);
  const [convLoading, setConvLoading] = useState(false);
  const [convError, setConvError] = useState<string | null>(null);
  const [instructionDrafts, setInstructionDrafts] = useState<Map<string, { text: string }>>(() => new Map());
  const draftKey =
    conversation && selectedSessionId === conversation.session_id
      ? `${conversation.session_id}:${conversation.input_epoch}`
      : null;
  const visibleDraftKey = useRef(draftKey);
  useEffect(() => {
    visibleDraftKey.current = draftKey;
  }, [draftKey]);
  const currentInstruction = draftKey ? instructionDrafts.get(draftKey) : undefined;
  const draft = currentInstruction?.text ?? "";
  const instructionField = useRef<HTMLTextAreaElement>(null);
  const pendingCaret = useRef<{
    key: string;
    start: number;
    end: number;
    direction: "forward" | "backward" | "none";
  } | null>(null);
  const [sendingMsg, setSendingMsg] = useState(false);
  const pendingMessages = useRef(new Map<string, SessionMessageJourney>());
  const [lastReceipt, setLastReceipt] = useState<SessionMessageReceipt | null>(null);

  // STOP confirmation dialog
  const [stopTarget, setStopTarget] = useState<{ sessionId: string; label: string } | null>(null);
  const [stopping, setStopping] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  // UX-13: Stale-while-revalidate flag so background refreshes after exec/checkpoint
  // never flash already-rendered sibling panels ("Nouvelle session IA", "Canal de consignes")
  // back into "Chargement...".
  const hasLoadedOnceRef = useRef(false);
  useEffect(() => {
    hasLoadedOnceRef.current = false;
    targetDepth.current = 1;
    resourceHistory.current = [null];
    psHistoryStack.current = [null];
    psPendingRetry.current = null;
    psPageGen.current += 1;
    setPsHistoryPageIndex(1);
    setPsActiveNext(null);
    setPsHistoryNext(null);
    setPsPageError(null);
  }, [context.id]);

  useEffect(() => {
    if (autoOpenWizard && persistentEnabled && offers.prepare) {
      setPsWizardOpen(true);
      onClearAutoOpenWizard?.();
    }
  }, [autoOpenWizard, offers.prepare, onClearAutoOpenWizard, persistentEnabled]);

  const selectedTarget = useMemo(
    () => targets.find((tg) => tg.launch_target_id === selectedTargetId) ?? null,
    [selectedTargetId, targets],
  );

  useEffect(() => {
    if (targetsLoading || targetsReadFailed || targetNext || launchBusy || prepareReceipt) return;
    if (selectedTargetId && !selectedTarget) setSelectedTargetId("");
  }, [launchBusy, prepareReceipt, selectedTarget, selectedTargetId, targetNext, targetsLoading, targetsReadFailed]);

  const targetOptions = useMemo<ComboboxOption[]>(
    () =>
      targets.map((tg, i) => ({
        value: tg.launch_target_id,
        label: tg.display_name || `${locale === "fr" ? "Cible autorisée" : "Authorized target"} #${i + 1}`,
        hint: `${formatRevision(tg.revision, locale)}${tg.conversation ? (locale === "fr" ? " · Consignes en direct" : " · Live channel") : ""}`,
      })),
    [locale, targets],
  );

  const readTargetWindow = useCallback(async (signal: AbortSignal) => {
    const rows = new Map<string, SessionLaunchTarget>();
    let cursor: string | null = null;
    let pages = 0;
    do {
      signal.throwIfAborted();
      const page = await api.sessionTargets(cursor, signal);
      for (const row of page.items) rows.set(row.launch_target_id, row);
      cursor = page.next_cursor ?? null;
      pages++;
    } while (cursor && pages < targetDepth.current);
    return { items: [...rows.values()], next: cursor, pages };
  }, [api]);

  const loadMoreTargets = async () => {
    const signal = abortRef.current?.signal;
    if (!targetNext || !signal || signal.aborted || targetBusy.current) return;
    targetBusy.current = true;
    setTargetsLoading(true);
    setTargetError(null);
    try {
      const page = await api.sessionTargets(targetNext, signal);
      if (signal.aborted) return;
      setTargets(previous => {
        const rows = new Map(previous.map(row => [row.launch_target_id, row]));
        for (const row of page.items) rows.set(row.launch_target_id, row);
        return [...rows.values()];
      });
      targetDepth.current++;
      setTargetNext(page.next_cursor);
    } catch (reason) {
      if (!signal.aborted && !(reason instanceof HumanSuperseded))
        setTargetError((reason instanceof Error && reason.message.trim()) || t("unavailable"));
    } finally {
      if (!signal.aborted) {
        targetBusy.current = false;
        setTargetsLoading(false);
      }
    }
  };

  const showSessionPage = useCallback((page: { items: HumanResource[]; next_cursor: string | null }, history: (string | null)[]) => {
    const rows = page.items.filter(row => row.resource.kind === "session");
    resourceHistory.current = history;
    setResourcePage({ next: page.next_cursor ?? null, index: history.length });
    setSessions(rows);
    setSelectedSessionId(prev => prev && rows.some(row => row.resource.resource_id === prev)
      ? prev : rows[0]?.resource.resource_id ?? null);
  }, []);

  const navigateSessions = async (direction: "prev" | "next") => {
    const signal = abortRef.current?.signal;
    if (!signal || signal.aborted || resourceBusy.current || !resourcePage) return;
    if (direction === "next" ? !resourcePage.next : resourcePage.index === 1) return;
    const history = direction === "next"
      ? [...resourceHistory.current, resourcePage.next]
      : resourceHistory.current.slice(0, -1);
    resourceBusy.current = true;
    setResourcePending(true);
    setResourceError(null);
    try {
      const result = await api.resources(history.at(-1) ?? null, signal, 50);
      if (!signal.aborted) showSessionPage(result, history);
    } catch (reason) {
      if (!signal.aborted && !(reason instanceof HumanSuperseded))
        setResourceError((reason instanceof Error && reason.message.trim()) || t("unavailable"));
    } finally {
      if (!signal.aborted) {
        resourceBusy.current = false;
        setResourcePending(false);
      }
    }
  };

  const mergePersistentPageRows = useCallback(
    (activeRows: PersistentSessionRecordV1[], historyRows: PersistentSessionRecordV1[]) => {
      const seen = new Set<string>();
      const merged: PersistentSessionRecordV1[] = [];
      for (const row of activeRows) {
        if (!seen.has(row.session_id)) {
          seen.add(row.session_id);
          merged.push(row);
        }
      }
      for (const row of historyRows) {
        if (!seen.has(row.session_id)) {
          seen.add(row.session_id);
          merged.push(row);
        }
      }
      return merged;
    },
    [],
  );

  const applyPersistentSessionRows = useCallback(
    (
      rows: PersistentSessionRecordV1[],
      options: { paginated: boolean; preserveMissingSelection: boolean },
    ) => {
      setPsReadFailed(false);
      setPersistentSessions(rows);
      setPsDrafts((current) => {
        if (!current.size) return current;
        if (options.paginated) {
          // FIAB-046: Only prune a draft when a session is explicitly observed terminal;
          // never delete drafts belonging to sessions on another page.
          const confirmedTerminal = new Set(
            rows.filter((s) => !persistentSessionActive(s)).map((s) => s.session_id),
          );
          if (!confirmedTerminal.size) return current;
          return new Map([...current].filter(([id]) => !confirmedTerminal.has(id)));
        }
        const active = new Set(rows.filter(persistentSessionActive).map((s) => s.session_id));
        return new Map([...current].filter(([id]) => active.has(id)));
      });
      const refreshRecord = (record: PersistentSessionRecordV1 | null) =>
        record ? rows.find((row) => row.session_id === record.session_id) ?? null : null;
      setPsInspectRecord(refreshRecord);
      setPsRevokeTarget((current) => {
        const refreshed = refreshRecord(current);
        return refreshed && persistentSessionActive(refreshed) ? refreshed : null;
      });
      if (rows.length < 2 && !options.paginated) setPsSearch("");
      setPsSelectedId((prev) => {
        if (prev && rows.some((s) => s.session_id === prev)) return prev;
        if (prev && options.preserveMissingSelection) return prev;
        return rows[0]?.session_id ?? null;
      });
    },
    [],
  );

  const navigatePersistentHistory = async (direction: "prev" | "next" | "active_more") => {
    const signal = abortRef.current?.signal;
    if (
      typeof api.persistentSessionPages !== "function" ||
      !signal ||
      signal.aborted ||
      psPageBusy.current
    ) {
      return;
    }
    let nextStack = psHistoryStack.current;
    let activeCursor: string | null = null;
    if (direction === "next") {
      if (!psHistoryNext) return;
      nextStack = [...psHistoryStack.current, psHistoryNext];
    } else if (direction === "prev") {
      if (psHistoryStack.current.length <= 1) return;
      nextStack = psHistoryStack.current.slice(0, -1);
    } else if (direction === "active_more") {
      if (!psActiveNext) return;
      activeCursor = psActiveNext;
    }

    const gen = ++psPageGen.current;
    psPageBusy.current = true;
    setPsPagePending(true);
    setPsPageError(null);
    psPendingRetry.current = { direction, historyStack: nextStack, activeCursor };

    try {
      const page: PersistentSessionPageResponseV2 =
        direction === "active_more"
          ? await api.persistentSessionPages(
              { activeCursor, activeLimit: 50, historyLimit: 0 },
              signal,
            )
          : await api.persistentSessionPages(
              {
                activeLimit: 50,
                historyCursor: nextStack.at(-1) ?? null,
                historyLimit: 50,
              },
              signal,
            );
      if (signal.aborted || gen !== psPageGen.current) return;
      psPendingRetry.current = null;
      if (direction === "active_more") {
        const appendedActive = mergePersistentPageRows(psActiveItems, page.active.items);
        setPsActiveItems(appendedActive);
        setPsActiveNext(page.active.next_cursor);
        const merged = mergePersistentPageRows(appendedActive, psHistoryItems);
        applyPersistentSessionRows(merged, { paginated: true, preserveMissingSelection: true });
      } else {
        psHistoryStack.current = nextStack;
        setPsHistoryPageIndex(nextStack.length);
        setPsActiveItems(page.active.items);
        setPsHistoryItems(page.history.items);
        setPsActiveNext(page.active.next_cursor);
        setPsHistoryNext(page.history.next_cursor);
        const merged = mergePersistentPageRows(page.active.items, page.history.items);
        applyPersistentSessionRows(merged, { paginated: true, preserveMissingSelection: true });
      }
    } catch (reason) {
      if (!signal.aborted && gen === psPageGen.current && !(reason instanceof HumanSuperseded)) {
        // FIAB-046: Preserve visible items, selected session, and all drafts on transient page error.
        setPsPageError(
          (reason instanceof Error && reason.message.trim()) ||
            (locale === "fr"
              ? "Échec du chargement de cette page d’historique. Votre sélection et vos brouillons sont conservés."
              : "Failed to load this history page. Your selection and drafts have been preserved."),
        );
      }
    } finally {
      if (!signal.aborted && gen === psPageGen.current) {
        psPageBusy.current = false;
        setPsPagePending(false);
      }
    }
  };

  const retryPersistentPage = async () => {
    const pending = psPendingRetry.current;
    if (!pending) {
      await loadTargetsAndSessions();
      return;
    }
    const signal = abortRef.current?.signal;
    if (
      typeof api.persistentSessionPages !== "function" ||
      !signal ||
      signal.aborted ||
      psPageBusy.current
    ) {
      return;
    }
    const gen = ++psPageGen.current;
    psPageBusy.current = true;
    setPsPagePending(true);
    setPsPageError(null);
    try {
      const page =
        pending.direction === "active_more"
          ? await api.persistentSessionPages(
              { activeCursor: pending.activeCursor, activeLimit: 50, historyLimit: 0 },
              signal,
            )
          : await api.persistentSessionPages(
              {
                activeLimit: 50,
                historyCursor: pending.historyStack.at(-1) ?? null,
                historyLimit: 50,
              },
              signal,
            );
      if (signal.aborted || gen !== psPageGen.current) return;
      psPendingRetry.current = null;
      if (pending.direction === "active_more") {
        const appendedActive = mergePersistentPageRows(psActiveItems, page.active.items);
        setPsActiveItems(appendedActive);
        setPsActiveNext(page.active.next_cursor);
        const merged = mergePersistentPageRows(appendedActive, psHistoryItems);
        applyPersistentSessionRows(merged, { paginated: true, preserveMissingSelection: true });
      } else {
        psHistoryStack.current = pending.historyStack;
        setPsHistoryPageIndex(pending.historyStack.length);
        setPsActiveItems(page.active.items);
        setPsHistoryItems(page.history.items);
        setPsActiveNext(page.active.next_cursor);
        setPsHistoryNext(page.history.next_cursor);
        const merged = mergePersistentPageRows(page.active.items, page.history.items);
        applyPersistentSessionRows(merged, { paginated: true, preserveMissingSelection: true });
      }
    } catch (reason) {
      if (!signal.aborted && gen === psPageGen.current && !(reason instanceof HumanSuperseded)) {
        setPsPageError(
          (reason instanceof Error && reason.message.trim()) ||
            (locale === "fr"
              ? "Échec du chargement de cette page d’historique. Votre sélection et vos brouillons sont conservés."
              : "Failed to load this history page. Your selection and drafts have been preserved."),
        );
      }
    } finally {
      if (!signal.aborted && gen === psPageGen.current) {
        psPageBusy.current = false;
        setPsPagePending(false);
      }
    }
  };

  const loadTargetsAndSessions = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    if (!hasLoadedOnceRef.current) {
      setSessionsLoading(true);
      if (offers.prepare && context.mode === "personal") setTargetsLoading(true);
    }
    if (persistentEnabled) {
      setPsLoading(true);
      setPsReadFailed(false);
      setPsPageError(null);
      psPageBusy.current = false;
      psPageGen.current += 1;
    }

    const workspacesEnabled = capabilities?.features.aifm_mode2_enabled !== false;
    setSessionsLoadError(null);
    resourceBusy.current = true;
    setResourcePending(true);
    setResourceError(null);
    targetBusy.current = true;
    setTargetError(null);
    const usePaginatedPs = persistentEnabled && typeof api.persistentSessionPages === "function";
    const persistentRead = Promise.allSettled([
      usePaginatedPs
        ? api.persistentSessionPages(
            {
              activeLimit: 50,
              historyCursor: psHistoryStack.current.at(-1) ?? null,
              historyLimit: 50,
            },
            controller.signal,
          )
        : persistentEnabled
          ? api.persistentSessions(controller.signal)
          : Promise.resolve(null),
    ]).then(([psRes]) => {
      if (controller.signal.aborted) return;
      if (psRes.status === "fulfilled" && psRes.value) {
        setPsReadFailed(false);
        if (usePaginatedPs) {
          const page = psRes.value as PersistentSessionPageResponseV2;
          setPsPaginatedMode(true);
          setPsActiveItems(page.active.items);
          setPsHistoryItems(page.history.items);
          setPsActiveNext(page.active.next_cursor);
          setPsHistoryNext(page.history.next_cursor);
          setPsHistoryPageIndex(psHistoryStack.current.length);
          const merged = mergePersistentPageRows(page.active.items, page.history.items);
          applyPersistentSessionRows(merged, {
            paginated: true,
            preserveMissingSelection: psHistoryStack.current.length > 1,
          });
        } else {
          const rows = psRes.value as PersistentSessionRecordV1[];
          setPsPaginatedMode(false);
          setPsActiveItems(rows.filter(persistentSessionActive));
          setPsHistoryItems(rows.filter((s) => !persistentSessionActive(s)));
          setPsActiveNext(null);
          setPsHistoryNext(null);
          applyPersistentSessionRows(rows, { paginated: false, preserveMissingSelection: false });
        }
      } else if (psRes.status === "rejected" && !(psRes.reason instanceof HumanSuperseded)) {
        setPsReadFailed(true);
        setPersistentSessions([]);
        // Keep only the selection key (and confirmed history cursor & drafts) across a transient 5xx failure.
        if (!(psRes.reason instanceof HumanApiError && psRes.reason.status >= 500)) {
          setPsSelectedId(null);
          psHistoryStack.current = [null];
          setPsHistoryPageIndex(1);
        }
        setPsInspectRecord(null);
        setPsRevokeTarget(null);
        setPsLastExec(null);
        setPsLastCheckpoint(null);
      }
      setPsLoading(false);
    });

    const [targetsRes, resourcesRes, workersRes, wsRes, ephRes] = await Promise.allSettled([
      offers.prepare && context.mode === "personal"
        ? readTargetWindow(controller.signal)
        : Promise.resolve(null),
      api.resources(resourceHistory.current.at(-1) ?? null, controller.signal, 50),
      canWorkers ? api.workers(null, controller.signal, 50) : Promise.resolve(null),
      workspacesEnabled && typeof api.listPersistentWorkspaces === "function"
        ? api.listPersistentWorkspaces(controller.signal)
        : Promise.resolve([]),
      workspacesEnabled &&
      context.mode === "administration" &&
      typeof api.listEphemeralSandboxes === "function"
        ? api.listEphemeralSandboxes(controller.signal)
        : Promise.resolve(null),
    ]);

    if (controller.signal.aborted) return;

    let firstSessionErr: string | null = null;
    targetBusy.current = false;
    setTargetsReadFailed(targetsRes.status === "rejected");
    if (targetsRes.status === "fulfilled" && targetsRes.value) {
      targetDepth.current = targetsRes.value.pages;
      setTargetNext(targetsRes.value.next);
      setTargets(targetsRes.value.items);
    } else if (targetsRes.status === "rejected" && !(targetsRes.reason instanceof HumanSuperseded)) {
      setTargets([]);
      setTargetNext(null);
      targetDepth.current = 1;
      firstSessionErr ??= (targetsRes.reason instanceof Error && targetsRes.reason.message.trim()) || t("unavailable");
    }
    resourceBusy.current = false;
    setResourcePending(false);
    if (resourcesRes.status === "fulfilled" && resourcesRes.value) {
      showSessionPage(resourcesRes.value, resourceHistory.current);
    } else if (resourcesRes.status === "rejected" && !(resourcesRes.reason instanceof HumanSuperseded)) {
      setSessions([]);
      setResourcePage(null);
      // A server failure hides the rows but does not invalidate the last confirmed cursor.
      if (!(resourcesRes.reason instanceof HumanApiError && resourcesRes.reason.status >= 500)) {
        resourceHistory.current = [null];
      }
      firstSessionErr = (resourcesRes.reason instanceof Error && resourcesRes.reason.message.trim()) || t("unavailable");
    }
    if (workersRes.status === "fulfilled" && workersRes.value) {
      setWorkers(workersRes.value.items);
    } else if (workersRes.status === "rejected" && !(workersRes.reason instanceof HumanSuperseded)) {
      setWorkers([]);
      firstSessionErr ??= workersRes.reason instanceof Error ? workersRes.reason.message : t("unavailable");
    }
    setSessionsLoadError(firstSessionErr);
    if (wsRes.status === "fulfilled" && wsRes.value) {
      const wsRows = wsRes.value;
      setUnleashWorkspaces(wsRows);
      setWsReadFailed(false);
      setWsInspectTarget((current) =>
        current ? wsRows.find((row) => row.workspace_id === current.workspace_id) ?? null : null,
      );
      setWsKillTarget((current) => {
        if (!current) return null;
        const refreshed = wsRows.find((row) => row.workspace_id === current.workspace_id);
        return refreshed && refreshed.state !== "KILLED" ? refreshed : null;
      });
    } else if (wsRes.status === "rejected" && !(wsRes.reason instanceof HumanSuperseded)) {
      setWsReadFailed(true);
      setWsKillTarget(null);
      setWsInspectTarget(null);
      if (!(wsRes.reason instanceof HumanApiError && wsRes.reason.status >= 500)) {
        setUnleashWorkspaces([]);
      }
    }
    if (ephRes.status === "fulfilled") {
      setEphemeralSandboxes(ephRes.value);
      setEphReadFailed(false);
    } else if (ephRes.status === "rejected" && !(ephRes.reason instanceof HumanSuperseded)) {
      setEphReadFailed(true);
      setEphemeralSandboxes(null);
    }
    hasLoadedOnceRef.current = true;
    setTargetsLoading(false);
    setSessionsLoading(false);
    await persistentRead;
  }, [api, applyPersistentSessionRows, canWorkers, capabilities?.features.aifm_mode2_enabled, context.mode, mergePersistentPageRows, offers.prepare, persistentEnabled, readTargetWindow, showSessionPage, t]);

  useEffect(() => {
    void loadTargetsAndSessions();
    return () => abortRef.current?.abort();
  }, [loadTargetsAndSessions, refreshSignal]);

  const handleEphemeralSandboxKill = async (sandbox: EphemeralSandboxViewV1, reason: string): Promise<boolean> => {
    if (ephemeralBusyRef.current.has(sandbox.operation_id)) return false;
    ephemeralBusyRef.current.add(sandbox.operation_id);
    setEphemeralBusy(sandbox.operation_id, true);
    try {
      const receipt = await api.killEphemeralSandbox(sandbox.operation_id, reason);
      if (receipt.display_status === "DESTROYED") {
        toast.success(locale === "fr" ? "Destruction de la sandbox confirmée" : "Sandbox destruction confirmed");
      } else {
        toast.info(locale === "fr" ? "Arrêt demandé, destruction à confirmer" : "Stop requested, awaiting cleanup");
      }
      await loadTargetsAndSessions();
      return true;
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : locale === "fr"
            ? "Impossible d’arrêter la sandbox éphémère."
            : "Could not stop ephemeral sandbox.",
      );
      return false;
    } finally {
      ephemeralBusyRef.current.delete(sandbox.operation_id);
      setEphemeralBusy(sandbox.operation_id, false);
    }
  };

  const handleOpenWorkspaceUi = async (ws: PersistentWorkspaceRecordV1) => {
    if (wsOpenUiBusyRef.current.has(ws.workspace_id)) return;
    wsOpenUiBusyRef.current.add(ws.workspace_id);
    setWorkspaceBusy(ws.workspace_id, true);
    try {
      const issued = await api.issuePersistentWorkspaceUiTicket(ws.workspace_id);
      const origin = (issued.ui_origin ?? ws.ui_origin ?? "").replace(/\/$/, "");
      const basePath = issued.ui_base_path.replace(/\/$/, "");
      if (!origin || !basePath.startsWith("/ui-proxy/workspaces/")) {
        throw new Error(
          locale === "fr"
            ? "Origine d’interface workspace non configurée."
            : "Workspace UI origin is not configured.",
        );
      }
      // AUD-P5-AIGUARD-015: Exchange the single-use ticket via hidden POST form
      // (zero ticket in URL/query/Referer) so ui-proxy sets the HttpOnly session
      // cookie and 303-redirects cleanly into the authenticated workspace UI.
      const form = document.createElement("form");
      form.method = "POST";
      form.action = `${origin}${basePath}/_exchange`;
      form.target = "_blank";
      form.rel = "noopener noreferrer";
      form.style.display = "none";
      const ticketInput = document.createElement("input");
      ticketInput.type = "hidden";
      ticketInput.name = "ticket";
      ticketInput.value = issued.ticket;
      form.appendChild(ticketInput);
      if (ws.data_workspace_id) {
        const dwsInput = document.createElement("input");
        dwsInput.type = "hidden";
        dwsInput.name = "data_workspace_id";
        dwsInput.value = ws.data_workspace_id;
        form.appendChild(dwsInput);
      }
      document.body.appendChild(form);
      form.submit();
      form.remove();
    } catch (err) {
      if (!(err instanceof HumanSuperseded)) {
        toast.error(err instanceof Error ? err.message : String(err));
      }
    } finally {
      wsOpenUiBusyRef.current.delete(ws.workspace_id);
      setWorkspaceBusy(ws.workspace_id, false);
    }
  };

  const handleWorkspacePause = async (ws: PersistentWorkspaceRecordV1) => {
    if (wsReadFailed || !canStop || wsBusyRef.current.has(ws.workspace_id) || wsBusyIds.has(ws.workspace_id)) return;
    wsBusyRef.current.add(ws.workspace_id);
    setWorkspaceBusy(ws.workspace_id, true);
    try {
      const paused = await api.pausePersistentWorkspace(ws.workspace_id, "dashboard_pause");
      if (paused.state !== "PAUSED") {
        throw new Error(
          locale === "fr"
            ? "L’arrêt du workspace n’est pas confirmé."
            : "Workspace stop is not confirmed.",
        );
      }
      toast.success(
        locale === "fr"
          ? `Workspace « ${ws.label} » mis en veille (volume préservé).`
          : `Workspace "${ws.label}" paused (volume preserved).`,
      );
      await loadTargetsAndSessions();
    } catch (err) {
      if (!(err instanceof HumanSuperseded)) {
        toast.error(err instanceof Error ? err.message : String(err));
        // The control may already have committed PAUSED before the runtime failed.
        await loadTargetsAndSessions();
      }
    } finally {
      wsBusyRef.current.delete(ws.workspace_id);
      setWorkspaceBusy(ws.workspace_id, false);
    }
  };

  const handleWorkspaceKillConfirm = async () => {
    if (!wsKillTarget || wsReadFailed || !canStop || wsBusyRef.current.has(wsKillTarget.workspace_id) || wsBusyIds.has(wsKillTarget.workspace_id)) return;
    const target = wsKillTarget;
    wsBusyRef.current.add(target.workspace_id);
    setWorkspaceBusy(target.workspace_id, true);
    try {
      const resp = await api.killPersistentWorkspace(
        target.workspace_id,
        wsKillReason || "dashboard_kill_switch",
        wsKillRemoveVolume,
      );
      const volumeRetainedNote =
        wsKillRemoveVolume && !resp.volume_removed
          ? locale === "fr"
            ? " Volume conservé par la politique de stockage (purge non attestée)."
            : " Volume retained by storage policy (erasure not attested)."
          : "";
      toast.success(
        (locale === "fr"
          ? `Arrêt d’urgence activé sur « ${target.label} » (${resp.ui_sessions_revoked} session(s) UI révoquée(s)).`
          : `Emergency stop activated on "${target.label}" (${resp.ui_sessions_revoked} UI session(s) revoked).`) +
          volumeRetainedNote,
      );
      setWsKillTarget(null);
      setWsKillReason("");
      setWsKillRemoveVolume(false);
      await loadTargetsAndSessions();
    } catch (err) {
      if (!(err instanceof HumanSuperseded)) {
        toast.error(err instanceof Error ? err.message : String(err));
        await loadTargetsAndSessions();
      }
    } finally {
      wsBusyRef.current.delete(target.workspace_id);
      setWorkspaceBusy(target.workspace_id, false);
    }
  };

  const handleDataWorkspaceKillConfirm = async () => {
    if (!dwsKillTarget || dwsKillBusy || dwsKillBusyRef.current || context.mode !== "administration" || !canStop) return;
    const target = dwsKillTarget;
    dwsKillBusyRef.current = true;
    setDwsKillBusy(true);
    try {
      const resp = await api.killDataWorkspace(
        target.id,
        dwsKillReason || "dashboard_data_workspace_kill_switch",
        dwsKillRemoveVolumes,
      );
      toast.success(
        locale === "fr"
          ? `Arrêt d’urgence activé sur « ${target.label} » (${resp.killed_persistent_workspace_ids.length} atelier(s), ${resp.revoked_mission_ids.length} run(s), ${resp.ui_sessions_revoked} session(s) UI révoquée(s)).`
          : `Emergency stop activated on "${target.label}" (${resp.killed_persistent_workspace_ids.length} workspace(s), ${resp.revoked_mission_ids.length} run(s), ${resp.ui_sessions_revoked} UI session(s) revoked).`,
      );
      setDwsKillTarget(null);
      setDwsKillReason("");
      setDwsKillRemoveVolumes(false);
      await loadTargetsAndSessions();
    } catch (err) {
      if (!(err instanceof HumanSuperseded)) {
        toast.error(err instanceof Error ? err.message : String(err));
        await loadTargetsAndSessions();
      }
    } finally {
      dwsKillBusyRef.current = false;
      setDwsKillBusy(false);
    }
  };

  useEffect(() => {
    const field = instructionField.current;
    const key = visibleDraftKey.current;
    if (field) {
      pendingCaret.current =
        key && field.ownerDocument?.activeElement === field
          ? {
              key,
              start: field.selectionStart,
              end: field.selectionEnd,
              direction: field.selectionDirection,
            }
          : null;
    }
    setConvError(null);
    setConversation(null);
    if (!canMessage || !selectedSessionId || !isNonNilCanonicalUuid(selectedSessionId)) {
      setConvLoading(false);
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    setConvLoading(true);
    void api.sessionConversation(selectedSessionId, signal).then(
      view => { if (!signal.aborted) setConversation(view); },
      err => {
        if (!signal.aborted && !(err instanceof HumanSuperseded))
          setConvError((err instanceof Error && err.message.trim()) || t("unavailable"));
      },
    ).finally(() => { if (!signal.aborted) setConvLoading(false); });
    return () => controller.abort();
  }, [api, canMessage, selectedSessionId, conversationRevision, refreshSignal, t]);

  useEffect(() => {
    if (convLoading) return;
    const caret = pendingCaret.current;
    pendingCaret.current = null;
    const field = instructionField.current;
    if (!field || !caret || caret.key !== draftKey) return;
    if (field.ownerDocument?.activeElement !== field.ownerDocument?.body) return;
    field.focus({ preventScroll: true });
    field.setSelectionRange(caret.start, caret.end, caret.direction);
  }, [convLoading, draftKey]);

  const refreshAfterPersistentError = async (err: unknown) => {
    if (err instanceof HumanSuperseded || abortRef.current?.signal.aborted) return;
    if (err instanceof Error && err.name === "AbortError") return;
    toast.error(err instanceof Error ? err.message : t("unavailable"));
    // The operation may have completed even though its reply was lost.
    await loadTargetsAndSessions();
  };

  const handlePsAction = async (
    record: PersistentSessionRecordV1,
    action: "attach" | "detach" | "checkpoint" | "stop",
  ) => {
    if (psBusyId || psBusyRef.current) return;
    psBusyRef.current = true;
    setPsBusyId(record.session_id);
    try {
      if (action === "attach") {
        await api.attachPersistentSession(record.session_id);
        toast.success(locale === "fr" ? "Session rattachée." : "Session attached.");
      } else if (action === "detach") {
        await api.detachPersistentSession(record.session_id);
        toast.info(locale === "fr" ? "Session détachée (active en arrière-plan)." : "Session detached.");
      } else if (action === "checkpoint") {
        const receipt = await api.checkpointPersistentSession(record.session_id);
        setPsLastCheckpoint(receipt);
        toast.success(locale === "fr" ? "Point de sauvegarde vérifié enregistré." : "Verified checkpoint saved.");
      } else if (action === "stop") {
        await api.stopPersistentSession(record.session_id, false);
        toast.success(locale === "fr" ? "Session arrêtée proprement." : "Session stopped cleanly.");
      }
      await loadTargetsAndSessions();
    } catch (err) {
      await refreshAfterPersistentError(err);
    } finally {
      psBusyRef.current = false;
      setPsBusyId(null);
    }
  };

  const handlePsExec = async (record: PersistentSessionRecordV1) => {
    if (!psDraft || psSelectedId !== record.session_id || psBusyId || psBusyRef.current) return;
    const argv = tokenizeStructuredArgv(psCmdDraft);
    // Input mistakes stay next to the field (cleared on edit) instead of a sticky error toast.
    if (!argv) {
      setPsCmdError({
        sessionId: record.session_id,
        message: locale === "fr" ? "Fermez les guillemets de la commande." : "Close the unmatched quote in the command.",
      });
      return;
    }
    if (!argv[0]?.trim()) {
      setPsCmdError({
        sessionId: record.session_id,
        message: locale === "fr" ? "Indiquez le programme à exécuter." : "Enter a program to run.",
      });
      return;
    }
    psBusyRef.current = true;
    setPsBusyId(record.session_id);
    try {
      const res = await api.execPersistentSession(record.session_id, argv);
      setPsLastExec(res);
      setPsDrafts((current) => {
        if (current.get(record.session_id) !== psDraft) return current;
        const next = new Map(current);
        next.delete(record.session_id);
        return next;
      });
      const message =
        locale === "fr"
          ? `Commande terminée (code ${res.exit_code} · ${res.duration_ms} ms)`
          : `Command finished (exit ${res.exit_code} · ${res.duration_ms} ms)`;
      if (res.exit_code !== 0) toast.error(message);
      else if (res.stdout_truncated || res.stderr_truncated) {
        toast.info(message + (locale === "fr" ? " · Sortie incomplète" : " · Incomplete output"));
      } else toast.success(message);
      await loadTargetsAndSessions();
    } catch (err) {
      await refreshAfterPersistentError(err);
    } finally {
      psBusyRef.current = false;
      setPsBusyId(null);
    }
  };

  const handlePsRevokeConfirm = async () => {
    if (!psRevokeTarget || psBusyId || psBusyRef.current) return;
    psBusyRef.current = true;
    setPsBusyId(psRevokeTarget.session_id);
    try {
      const outcome = await api.revokePersistentSession(
        psRevokeTarget.session_id,
        psRevokeReason.trim() || (locale === "fr" ? "Arrêt d’urgence opérateur" : "Operator emergency stop"),
        true,
      );
      if (outcome.audit === "unavailable") {
        toast.info(
          locale === "fr"
            ? "Arrêt d’urgence exécuté immédiatement · audit de clôture temporairement indisponible (rattrapage en attente)."
            : "Emergency stop executed immediately · closure audit temporarily unavailable (queued for catch-up).",
        );
      } else {
        toast.success(t("stopSent"));
      }
      setPsRevokeTarget(null);
      setPsRevokeReason("");
      await loadTargetsAndSessions();
    } catch (err) {
      await refreshAfterPersistentError(err);
    } finally {
      psBusyRef.current = false;
      setPsBusyId(null);
    }
  };

  const launchFailureText = () => launchJourney.phase === "unknown"
    ? locale === "fr"
      ? "Réponse perdue. Réessayez sans modifier la demande pour retrouver le résultat de la même opération."
      : "Reply lost. Retry without changing the request to reconcile the same operation."
    : launchJourney.error?.message ?? t("unavailable");

  // A manual reference is one pair. Never complete it from a different catalog selection.
  const manual = showAdvanced && Boolean(manualTargetId.trim() || manualRevision.trim());
  const targetId = manual ? manualTargetId.trim() : selectedTargetId;
  const revStr = manual ? manualRevision.trim() : selectedTarget?.revision ?? "";
  const preparedTarget = prepareReceipt && targets.find(target =>
    target.launch_target_id === prepareReceipt.launch_target_id &&
    target.revision === String(prepareReceipt.target_revision),
  );

  const handlePrepare = async () => {
    if (!targetId || !revStr || launchBusy || launchJourney.sending) return;
    setLaunchBusy(true);
    setLaunchError(null);
    try {
      const revision = BigInt(revStr);
      const channel = !manual && useConversation ? selectedTarget?.conversation : null;
      const intent = JSON.stringify([targetId, revision.toString(), channel]);
      const phase = await launchJourney.prepare(intent, id => {
        if (deadline.current?.id !== id) {
          deadline.current = { id, expiresAt: new Date(Date.now() + SESSION_PREPARE_TTL_MS).toISOString() };
        }
        return api.sessionPrepare({
          version: 1,
          operation_id: id,
          launch_target_id: targetId,
          expected_target_revision: revision,
          expires_at: deadline.current.expiresAt,
          ...(channel ? { conversation: channel } : {}),
        });
      });
      if (phase !== "prepared") throw new Error(launchFailureText());
      setPrepareReceipt(launchJourney.preparation);
      toast.success(locale === "fr" ? "Préparation validée par le contrôle." : "Session preparation validated.");
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("unavailable");
      setLaunchError(msg);
      toast.error(msg);
    } finally {
      setLaunchBusy(false);
    }
  };

  const handleLaunch = async () => {
    if (!prepareReceipt || launchBusy || launchJourney.sending) return;
    setLaunchBusy(true);
    setLaunchError(null);
    try {
      const phase = await launchJourney.launch(prepareReceipt.operation_id, operation_id => api.sessionLaunch({
        version: 1,
        operation_id,
        preparation_operation_id: prepareReceipt.operation_id,
        launch_target_id: prepareReceipt.launch_target_id,
        expected_target_revision: prepareReceipt.target_revision,
        preparation_input_hash: prepareReceipt.input_hash,
      }));
      const receipt = launchJourney.receipt;
      if (phase !== "launched" || !receipt) throw new Error(launchFailureText());
      setLaunchReceipt(receipt);
      resourceHistory.current = [null];
      setSelectedSessionId(receipt.session_id);
      toast.success(locale === "fr" ? "Session lancée et auditée." : "Session launched and audited.");
      await loadTargetsAndSessions();
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("unavailable");
      setLaunchError(msg);
      toast.error(msg);
    } finally {
      setLaunchBusy(false);
    }
  };

  const handleSendMessage = async () => {
    if (!conversation || conversation.status !== "active" || sendingMsg || !draftKey) return;
    const problem = messageContentProblem(draft);
    if (problem) {
      toast.error(humanContentProblem(problem, locale));
      return;
    }
    const sentKey = draftKey;
    const sentEntry = currentInstruction;
    const intent = JSON.stringify([conversation.session_id, conversation.input_epoch, draft]);
    const messageJourney = pendingMessages.current.get(intent) ?? new SessionMessageJourney();
    if (messageJourney.sending) return;
    pendingMessages.current.set(intent, messageJourney);
    setSendingMsg(true);
    try {
      const phase = await messageJourney.send(intent, operation_id => api.sessionMessageSend({
        version: 1,
        operation_id,
        session_id: conversation.session_id,
        expected_input_epoch: conversation.input_epoch,
        content: draft,
      }));
      if (phase === "unknown") {
        toast.error(locale === "fr" ? MESSAGE_OUTCOME_UNKNOWN
          : "Delivery unknown. Retry the same instruction to reconcile the original request.");
        return;
      }
      if (phase !== "sent") {
        toast.error(messageJourney.error?.message ?? t("unavailable"));
        return;
      }
      setLastReceipt(messageJourney.receipt);
      setInstructionDrafts((current) => {
        if (current.get(sentKey) !== sentEntry) return current;
        const next = new Map(current);
        next.delete(sentKey);
        return next;
      });
      toast.success(locale === "fr" ? "Consigne enregistrée dans l’audit." : "Instruction recorded in audit.");
      if (visibleDraftKey.current === sentKey) refreshConversation(n => n + 1);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      if (messageJourney.phase !== "unknown") pendingMessages.current.delete(intent);
      setSendingMsg(false);
    }
  };

  const handleConfirmStop = async () => {
    if (!stopTarget || stopping || stoppingRef.current) return;
    stoppingRef.current = true;
    setStopping(true);
    const operationId = stopOpIdRef.current ?? crypto.randomUUID();
    stopOpIdRef.current = operationId;
    try {
      await api.sessionStop(stopTarget.sessionId, operationId);
      stopOpIdRef.current = null;
      toast.success(t("stopSent"));
      setStopTarget(null);
      await loadTargetsAndSessions();
      if (selectedSessionId === stopTarget.sessionId) refreshConversation(n => n + 1);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      stoppingRef.current = false;
      setStopping(false);
    }
  };

  const activeStep = launchReceipt ? 2 : prepareReceipt ? 1 : 0;
  const lastMessage = conversation?.messages
    ?.filter((message) => message.input_epoch === conversation.input_epoch)
    .at(-1);
  const latestSteps = lastMessage?.steps ?? [];
  const latestState = latestSteps.at(-1)?.state;
  const draftBytes = useMemo(() => new TextEncoder().encode(draft).length, [draft]);
  const selectedSessionResource = useMemo(
    () => sessions.find((s) => s.resource.resource_id === selectedSessionId) ?? null,
    [selectedSessionId, sessions],
  );
  const canStopSelected =
    selectedSessionResource !== null && sessionStopAvailable(context, selectedSessionResource, principal);

  const selectedPersistent = useMemo(
    () => persistentSessions.find((s) => s.session_id === psSelectedId) ?? null,
    [persistentSessions, psSelectedId],
  );

  const filteredPersistentSessions = useMemo(() => {
    const q = psSearch.trim().toLowerCase();
    return persistentSessions
      .map((ps, idx) => ({ ps, idx }))
      .filter(({ ps, idx }) => {
        if (!q) return true;
        const stateLabel = humanPersistentSessionState(ps.state, locale);
        return `#${idx + 1} ${ps.image_ref} ${ps.state} ${stateLabel} ${ps.session_id}`
          .toLowerCase()
          .includes(q);
      });
  }, [locale, persistentSessions, psSearch]);

  return (
    <div className="space-y-6" data-testid="sessions-view">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("sessionsTitle")}</h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("sessionsSub")}</p>
        </div>

        {persistentEnabled && offers.prepare ? (
          <Button
            variant="primary"
            size="sm"
            data-testid="ps-open-wizard-btn"
            onClick={() => setPsWizardOpen(true)}
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            <span>{t("newPersistentSession")}</span>
          </Button>
        ) : null}
      </div>

      {sessionsLoadError ? (
        <div
          role="alert"
          data-testid="sessions-load-error"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-4 py-3 text-xs text-[var(--rose-ink)]"
        >
          <span>{sessionsLoadError}</span>
          <Button
            size="sm"
            variant="secondary"
            loading={sessionsLoading}
            onClick={() => void loadTargetsAndSessions()}
          >
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {/* Mode 2 Ephemeral Sandboxes & Isolation Proofs */}
      <EphemeralSandboxesPanel
        key={ephReadFailed ? "failed" : "ready"}
        data={ephemeralSandboxes}
        loading={sessionsLoading}
        readFailed={ephReadFailed}
        canStop={context.mode === "administration"}
        busyIds={ephBusyIds}
        locale={locale}
        onRefresh={() => void loadTargetsAndSessions()}
        onKill={handleEphemeralSandboxKill}
        onKillDataWorkspace={(opt) => {
          setDwsKillTarget(opt);
          setDwsKillReason("");
          setDwsKillRemoveVolumes(false);
        }}
        onNavigateApprovals={onNavigate ? () => onNavigate("approvals") : undefined}
      />

      {/* Mode 2 Persistent Unleash Workspaces — prioritized immediately below Ephemeral Sandboxes above the fold */}
      {wsReadFailed ? (
        <div
          role="alert"
          data-testid="pw-load-error"
          className="flex flex-wrap items-center gap-3 rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)]/50 px-4 py-3 text-xs text-[var(--rose-ink)]"
        >
          <span>
            {locale === "fr" ? "Lecture des workspaces impossible." : "Could not load workspaces."}
            {unleashWorkspaces.length > 0 &&
              (locale === "fr"
                ? " Les dernières données affichées peuvent être périmées."
                : " The last available data may be out of date.")}
          </span>
          <Button
            size="sm"
            variant="secondary"
            loading={sessionsLoading}
            onClick={() => void loadTargetsAndSessions()}
          >
            {locale === "fr" ? "Réessayer" : "Retry"}
          </Button>
        </div>
      ) : null}
      {unleashWorkspaces.length > 0 ? (() => {
        const wsOptions = collectDataWorkspaceOptions(unleashWorkspaces, locale);
        const selectedWsOption = wsOptions.find((opt) => opt.id === wsDataWorkspaceFilter) ?? null;
        const visibleWorkspaces =
          wsDataWorkspaceFilter === "all"
            ? unleashWorkspaces
            : unleashWorkspaces.filter((ws) => ws.data_workspace_id === wsDataWorkspaceFilter);
        return (
        <Card data-testid="persistent-unleash-workspaces-card">
          <CardHeader
            title={
              locale === "fr"
                ? "Workspaces Unleash (Persistants)"
                : "Persistent Unleash Workspaces"
            }
            subtitle={
              locale === "fr"
                ? "Workspaces interactifs confinés sans secret, supervisés en direct par ai-guard."
                : "Zero-secret confined interactive workspaces supervised live by ai-guard."
            }
            action={
              <Badge tone="indigo">
                {visibleWorkspaces.filter((ws) => ws.state === "RUNNING").length} /{" "}
                {visibleWorkspaces.length} {locale === "fr" ? "actif(s)" : "running"}
              </Badge>
            }
          />
          {wsOptions.length > 0 ? (
            <div
              className="mx-5 mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border)] bg-[var(--bg)]/60 px-3 py-2"
              data-testid="pw-data-workspace-filter-bar"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-medium text-[var(--ink-secondary)]">
                  {locale === "fr" ? "Workspace :" : "Workspace:"}
                </span>
                <button
                  type="button"
                  aria-pressed={wsDataWorkspaceFilter === "all"}
                  data-testid="pw-ws-filter-all"
                  onClick={() => setWsDataWorkspaceFilter("all")}
                  className={cn(
                    "min-h-7 rounded-full border px-3 py-1 text-xs font-medium cursor-pointer transition-colors tabular-nums",
                    wsDataWorkspaceFilter === "all"
                      ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                      : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                  )}
                >
                  {locale === "fr" ? `Tous (${unleashWorkspaces.length})` : `All (${unleashWorkspaces.length})`}
                </button>
                {wsOptions.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={wsDataWorkspaceFilter === opt.id}
                    data-testid={`pw-ws-filter-${opt.slug ?? opt.id}`}
                    onClick={() => setWsDataWorkspaceFilter(opt.id)}
                    className={cn(
                      "min-h-7 rounded-full border px-3 py-1 text-xs font-medium cursor-pointer transition-colors tabular-nums",
                      wsDataWorkspaceFilter === opt.id
                        ? "border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-ink)]"
                        : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                    )}
                  >
                    {opt.label} ({opt.count})
                  </button>
                ))}
              </div>
              {selectedWsOption && canDataWorkspaceKillSwitch ? (
                <Button
                  variant="danger"
                  size="sm"
                  data-testid="pw-data-workspace-kill-switch-btn"
                  onClick={() => {
                    setDwsKillTarget(selectedWsOption);
                    setDwsKillReason("");
                    setDwsKillRemoveVolumes(false);
                  }}
                >
                  <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {locale === "fr"
                      ? `Arrêt d’urgence · ${selectedWsOption.label}`
                      : `Emergency stop · ${selectedWsOption.label}`}
                  </span>
                </Button>
              ) : null}
            </div>
          ) : null}
          <div className="overflow-x-auto">
            <table className="ag-table ag-table-stack">
              <thead>
                <tr>
                  <th>{locale === "fr" ? "Workspace" : "Workspace"}</th>
                  <th>{locale === "fr" ? "Propriétaire" : "Owner"}</th>
                  <th>{t("status")}</th>
                  <th>{locale === "fr" ? "Ressources" : "Resources"}</th>
                  <th>Runtime</th>
                  <th className="text-right">{locale === "fr" ? "Actions" : "Actions"}</th>
                </tr>
              </thead>
              <tbody>
                {visibleWorkspaces.map((ws) => {
                  const busy = wsReadFailed || wsBusyIds.has(ws.workspace_id);
                  const canPause = canStop && ws.state === "RUNNING";
                  const canKill = canStop && ws.state !== "KILLED";
                  const dataWsLabel = formatDataWorkspaceLabel(
                    ws.data_workspace_slug,
                    ws.data_workspace_id,
                    locale,
                  );
                  return (
                    <tr key={ws.workspace_id} data-testid={`pw-row-${ws.workspace_id}`}>
                      <td data-label="Workspace">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium text-[var(--ink)]">{ws.label}</span>
                          {dataWsLabel ? (
                            <Badge tone="indigo" data-testid="persistent-workspace-data-badge">
                              {dataWsLabel}
                            </Badge>
                          ) : null}
                        </div>
                        <div className="text-xs text-[var(--ink-muted)]">
                          {locale === "fr" ? `Génération #${ws.generation}` : `Generation #${ws.generation}`}
                          {ws.latest_checkpoint_sha256
                            ? ` · ${locale === "fr" ? "Snapshot vérifié" : "Verified checkpoint"}`
                            : ""}
                        </div>
                      </td>
                      <td data-label={locale === "fr" ? "Propriétaire" : "Owner"} className="text-sm text-[var(--ink-secondary)]">
                        {ws.owner_display_name}
                      </td>
                      <td data-label={t("status")}>
                        <Badge tone={persistentWorkspaceStateTone(ws.state)} dot>
                          {persistentWorkspaceStateLabel(ws.state, locale)}
                        </Badge>
                      </td>
                      <td data-label={locale === "fr" ? "Ressources" : "Resources"} className="tabular-nums text-xs text-[var(--ink-secondary)]">
                        {formatWorkspaceResourcesSummary(ws.resources, locale)}
                      </td>
                      <td data-label="Runtime" className="text-xs text-[var(--ink-secondary)]">
                        {ws.runtime_kind === "kubernetes" ? "Kubernetes" : "Docker"}
                      </td>
                      <td data-label="Actions">
                        <div className="flex flex-wrap justify-end gap-2">
                          {ws.state === "RUNNING" &&
                          typeof ws.ui_origin === "string" &&
                          ws.ui_origin.length > 0 &&
                          typeof ws.ui_base_path === "string" &&
                          ws.ui_base_path.startsWith("/ui-proxy/workspaces/") ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={busy}
                              data-testid={`pw-open-ui-${ws.workspace_id}`}
                              onClick={() => void handleOpenWorkspaceUi(ws)}
                            >
                              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>{locale === "fr" ? "Ouvrir l’UI" : "Open UI"}</span>
                            </Button>
                          ) : null}
                          <Button
                            variant="ghost"
                            size="sm"
                            data-testid={`pw-inspect-${ws.workspace_id}`}
                            onClick={() => setWsInspectTarget(ws)}
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t("inspect")}</span>
                          </Button>
                          {canPause ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={busy}
                              data-testid={`pw-pause-${ws.workspace_id}`}
                              onClick={() => void handleWorkspacePause(ws)}
                            >
                              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                              {locale === "fr" ? "Mettre en veille" : "Pause"}
                            </Button>
                          ) : null}
                          {canKill ? (
                            <Button
                              variant="danger"
                              size="sm"
                              disabled={busy}
                              data-testid={`pw-kill-${ws.workspace_id}`}
                              onClick={() => {
                                setWsKillTarget(ws);
                                setWsKillReason("");
                                setWsKillRemoveVolume(false);
                              }}
                            >
                              <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                              {t("emergencyStopAction")}
                            </Button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
        );
      })() : null}

      {/* Persistent Long Sessions Deck (when enabled on gateway) */}
      {persistentEnabled ? (
        <Card data-testid="persistent-sessions-section">
          <CardHeader
            title={t("persistentSessionsTitle")}
            subtitle={
              locale === "fr"
                ? "Sandboxes confinés sans secret, avec point de sauvegarde et arrêt d’urgence instantané."
                : "Zero-secret confined sandboxes with verified checkpoints and instant emergency stop."
            }
            icon={<Terminal className="h-4 w-4" />}
            action={
              <Button
                variant="ghost"
                size="sm"
                loading={psLoading}
                onClick={() => void loadTargetsAndSessions()}
                aria-label={t("refresh")}
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            }
          />
          <div className="px-5 pb-5 space-y-4">
            {psReadFailed ? (
              <div role="alert" data-testid="ps-load-error" className="flex flex-wrap items-center gap-3 rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)]/50 px-4 py-3 text-xs text-[var(--rose-ink)]">
                <span>
                  {locale === "fr"
                    ? "Impossible de charger les sessions isolées."
                    : "Could not load isolated sessions."}
                </span>
                <Button
                  size="sm"
                  variant="secondary"
                  loading={psLoading}
                  onClick={() => void loadTargetsAndSessions()}
                >
                  {locale === "fr" ? "Réessayer" : "Retry"}
                </Button>
              </div>
            ) : psLoading && persistentSessions.length === 0 ? (
              <p role="status" className="text-xs text-[var(--ink-muted)] py-4">
                {locale === "fr"
                  ? "Chargement des sessions isolées…"
                  : "Loading isolated sessions…"}
              </p>
            ) : persistentSessions.length === 0 ? (
              unleashWorkspaces.length > 0 && context.mode === "administration" ? (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 px-4 py-3 text-xs text-[var(--ink-secondary)]">
                  <span>
                    {locale === "fr"
                      ? "Aucune session isolée CLI active. Les workspaces Unleash ci-dessus sont supervisés en direct."
                      : "No active CLI isolated sessions. The Unleash workspaces above are supervised live."}
                  </span>
                  {offers.prepare ? (
                    <Button variant="secondary" size="sm" onClick={() => setPsWizardOpen(true)}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t("newPersistentSession")}</span>
                    </Button>
                  ) : null}
                </div>
              ) : (
                <EmptyState
                  icon={<Terminal className="h-6 w-6" />}
                  title={locale === "fr" ? "Aucune session isolée active" : "No active isolated sessions"}
                  description={
                    locale === "fr"
                      ? "Lancez une session isolée confinée avec le wizard guidé en 3 étapes."
                      : "Launch a confined isolated session using the 3-step guided wizard."
                  }
                  action={
                    offers.prepare ? (
                      <Button variant="primary" size="sm" onClick={() => setPsWizardOpen(true)}>
                        <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t("newPersistentSession")}</span>
                      </Button>
                    ) : undefined
                  }
                />
              )
            ) : (
              <div className="space-y-3">
                {persistentSessions.length >= 2 ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="relative w-full sm:w-72">
                      <Search
                        className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[var(--ink-muted)]"
                        aria-hidden="true"
                      />
                      <input
                        type="search"
                        value={psSearch}
                        onChange={(e) => setPsSearch(e.target.value)}
                        data-testid="ps-search-input"
                        placeholder={
                          locale === "fr"
                            ? "Filtrer par image, statut ou numéro…"
                            : "Filter by image, state, or number…"
                        }
                        aria-label={locale === "fr" ? "Filtrer les sessions isolées" : "Filter isolated sessions"}
                        className="h-8 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] pl-8 pr-3 text-xs text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
                      />
                    </div>
                    <span className="text-xs text-[var(--ink-muted)] tabular-nums">
                      {filteredPersistentSessions.length} / {persistentSessions.length}{" "}
                      {locale === "fr" ? "sessions" : "sessions"}
                    </span>
                  </div>
                ) : null}

                {psPageError ? (
                  <div
                    role="alert"
                    data-testid="ps-page-error"
                    className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)]/50 px-4 py-3 text-xs text-[var(--rose-ink)]"
                  >
                    <span>{psPageError}</span>
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={psPagePending}
                      data-testid="ps-page-retry-btn"
                      onClick={() => void retryPersistentPage()}
                    >
                      {locale === "fr" ? "Réessayer cette page" : "Retry this page"}
                    </Button>
                  </div>
                ) : null}

                {psPaginatedMode && (psHistoryPageIndex > 1 || psHistoryNext !== null || psActiveNext !== null) ? (
                  <div
                    data-testid="ps-pagination-bar"
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/40 px-3 py-2 text-xs text-[var(--ink-secondary)]"
                  >
                    <span data-testid="ps-page-scope" className="tabular-nums">
                      {locale === "fr"
                        ? `Page d’historique ${psHistoryPageIndex} · ${psActiveItems.length} active(s), ${psHistoryItems.length} archivée(s)`
                        : `History page ${psHistoryPageIndex} · ${psActiveItems.length} active, ${psHistoryItems.length} archived`}
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {psActiveNext !== null ? (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={psPagePending}
                          data-testid="ps-active-more-btn"
                          onClick={() => void navigatePersistentHistory("active_more")}
                        >
                          {locale === "fr" ? "Plus d’actives" : "More active"}
                        </Button>
                      ) : null}
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={psPagePending || psHistoryPageIndex <= 1}
                        data-testid="ps-history-prev-btn"
                        onClick={() => void navigatePersistentHistory("prev")}
                      >
                        {locale === "fr" ? "Page précédente" : "Previous page"}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={psPagePending || psHistoryNext === null}
                        data-testid="ps-history-next-btn"
                        onClick={() => void navigatePersistentHistory("next")}
                      >
                        {locale === "fr" ? "Page suivante" : "Next page"}
                      </Button>
                    </div>
                  </div>
                ) : null}

                {filteredPersistentSessions.map(({ ps, idx }) => {
                  const busy = psBusyId !== null;
                  const active = persistentSessionActive(ps);
                  const selected = ps.session_id === psSelectedId;
                  return (
                    <div
                      key={ps.session_id}
                      data-testid="persistent-session-card"
                      className={cn(
                        "ag-cv-auto rounded-xl border p-4 space-y-3 transition-colors",
                        selected
                          ? "border-[var(--primary)] bg-[var(--surface)]"
                          : "border-[var(--border)] bg-[var(--bg-subtle)]/40",
                      )}
                    >
                      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => setPsSelectedId(ps.session_id)}
                              className="text-sm font-semibold text-[var(--ink)] hover:underline cursor-pointer"
                            >
                              {locale === "fr" ? `Session isolée #${idx + 1}` : `Isolated Session #${idx + 1}`}
                            </button>
                            <Badge tone={persistentStateTone(ps.state)} dot>
                              {humanPersistentSessionState(ps.state, locale)}
                            </Badge>
                            <Badge tone="neutral">{ps.image_ref}</Badge>
                          </div>
                          <p className="text-xs text-[var(--ink-muted)] tabular-nums">
                            {ps.hardening.cpus_millicores} mCPU · {ps.hardening.memory_mb} {locale === "fr" ? "Mio" : "MiB"} RAM ·{" "}
                            {ps.exec_count} exec · {ps.checkpoint_count}{" "}
                            {locale === "fr" ? "sauvegardes" : "checkpoints"}
                          </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                          <Button
                            variant="ghost"
                            size="sm"
                            data-testid="ps-inspect-btn"
                            onClick={() => setPsInspectRecord(ps)}
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t("inspect")}</span>
                          </Button>
                          {canMessage && ps.state === "running" ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={busy}
                              data-testid="ps-detach-btn"
                              onClick={() => void handlePsAction(ps, "detach")}
                            >
                              <Unlink className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>{locale === "fr" ? "Détacher" : "Detach"}</span>
                            </Button>
                          ) : canMessage && ps.state === "detached" ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={busy}
                              data-testid="ps-attach-btn"
                              onClick={() => void handlePsAction(ps, "attach")}
                            >
                              <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>{locale === "fr" ? "Rattacher" : "Attach"}</span>
                            </Button>
                          ) : null}
                          {active ? (
                            <>
                              {canMessage ? (
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  disabled={busy}
                                  data-testid="ps-checkpoint-btn"
                                  onClick={() => void handlePsAction(ps, "checkpoint")}
                                >
                                  <Camera className="h-3.5 w-3.5" aria-hidden="true" />
                                  <span>{locale === "fr" ? "Sauvegarder" : "Checkpoint"}</span>
                                </Button>
                              ) : null}
                              {canStop ? (
                                <>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    disabled={busy}
                                    data-testid="ps-stop-btn"
                                    onClick={() => void handlePsAction(ps, "stop")}
                                  >
                                    <Square className="h-3.5 w-3.5" aria-hidden="true" />
                                    <span>{locale === "fr" ? "Arrêter" : "Stop"}</span>
                                  </Button>
                                  <Button
                                    variant="danger"
                                    size="sm"
                                    disabled={busy}
                                    data-testid="ps-emergency-stop-btn"
                                    onClick={() => {
                                      setPsRevokeReason("");
                                      setPsRevokeTarget(ps);
                                    }}
                                  >
                                    <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                                    <span>{t("emergencyStopAction")}</span>
                                  </Button>
                                </>
                              ) : null}
                            </>
                          ) : null}
                        </div>
                      </div>

                      {/* Structured argv command bar when selected & running */}
                      {selected && ps.state === "running" && canMessage ? (
                        <div className="border-t border-[var(--border)] pt-3 space-y-1.5">
                        <div className="flex flex-col gap-2 sm:flex-row">
                          <input
                            type="text"
                            value={psCmdDraft}
                            onChange={(e) => {
                              const text = e.target.value;
                              setPsCmdError(null);
                              setPsDrafts((current) => new Map(current).set(ps.session_id, { text }));
                            }}
                            aria-invalid={psCmdError?.sessionId === ps.session_id}
                            aria-describedby={psCmdError?.sessionId === ps.session_id ? `ps-exec-error-${ps.session_id}` : undefined}
                            data-testid="ps-exec-input"
                            placeholder={
                              locale === "fr"
                                ? "Commande structurée (ex. ls -la /workspace)…"
                                : "Structured command (e.g. ls -la /workspace)…"
                            }
                            aria-label={locale === "fr" ? "Commande structurée" : "Structured command"}
                            className="h-9 flex-1 rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-xs font-mono text-[var(--ink)]"
                          />
                          <Button
                            variant="accent"
                            size="sm"
                            loading={psBusyId === ps.session_id}
                            disabled={busy || !psCmdDraft.trim()}
                            data-testid="ps-exec-submit"
                            onClick={() => void handlePsExec(ps)}
                          >
                            <Send className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{locale === "fr" ? "Exécuter" : "Run"}</span>
                          </Button>
                        </div>
                        {psCmdError?.sessionId === ps.session_id ? (
                          <p
                            id={`ps-exec-error-${ps.session_id}`}
                            data-testid="ps-exec-error"
                            className="text-xs text-[var(--rose-ink)]"
                          >
                            {psCmdError.message}
                          </p>
                        ) : null}
                        </div>
                      ) : null}
                    </div>
                  );
                })}

                {psLastExec && selectedPersistent && psLastExec.session_id === selectedPersistent.session_id ? (
                  <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] p-3.5 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[var(--ink)]">
                        {locale === "fr" ? "Dernier résultat" : "Last output"} · #{psLastExec.exec_seq}
                      </span>
                      <Badge tone={psLastExec.exit_code === 0 ? "emerald" : "rose"}>
                        exit {psLastExec.exit_code} · {psLastExec.duration_ms} ms
                      </Badge>
                    </div>
                    {psLastExec.stdout ? (
                      <pre className="rounded-lg bg-[var(--surface)] p-2.5 text-[11px] font-mono text-[var(--ink)] overflow-x-auto max-h-40">
                        {psLastExec.stdout}
                      </pre>
                    ) : null}
                    {psLastExec.stdout_truncated ? (
                      <p role="status" className="text-[11px] text-[var(--amber-ink)]">
                        {locale === "fr"
                          ? "Sortie standard incomplète (stdout)."
                          : "Incomplete standard output (stdout)."}
                      </p>
                    ) : null}
                    {psLastExec.stderr ? (
                      <pre className="rounded-lg bg-[var(--rose-bg)] p-2.5 text-[11px] font-mono text-[var(--rose-ink)] overflow-x-auto max-h-32">
                        {psLastExec.stderr}
                      </pre>
                    ) : null}
                    {psLastExec.stderr_truncated ? (
                      <p role="status" className="text-[11px] text-[var(--amber-ink)]">
                        {locale === "fr"
                          ? "Sortie d’erreur incomplète (stderr)."
                          : "Incomplete error output (stderr)."}
                      </p>
                    ) : null}
                  </div>
                ) : null}

                {psLastCheckpoint && selectedPersistent && psLastCheckpoint.session_id === selectedPersistent.session_id ? (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--emerald-border)] bg-[var(--emerald-bg)]/50 px-3.5 py-2.5 text-xs text-[var(--emerald-ink)]">
                    <span className="font-medium">
                      {locale === "fr" ? "Dernière sauvegarde vérifiée" : "Latest verified checkpoint"} ·{" "}
                      {psLastCheckpoint.size_bytes.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}{" "}
                      {locale === "fr" ? "octets" : "bytes"}
                    </span>
                    <RelativeTime iso={new Date(psLastCheckpoint.created_at_ms).toISOString()} />
                  </div>
                ) : null}
              </div>
            )}
          </div>
        </Card>
      ) : null}

      {/* In administration mode without nominative launch capability and 0 active sessions,
          keep the disabled personal launch + conversation deck tucked behind a 1-click disclosure
          so admins see Ephemeral Sandboxes & Persistent Workspaces cleanly above the fold. */}
      {(() => {
        const collapsePersonalDeck =
          context.mode === "administration" && !offers.prepare && sessions.length === 0 && resourcePage?.index === 1 && !resourcePage.next;
        const deckBody = (
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Left Column: Create New Nominative Session */}
        <Card className="xl:col-span-5 flex flex-col">
          <CardHeader
            title={t("newSession")}
            icon={<Sparkles className="h-4 w-4" />}
            action={
              <Button
                variant="ghost"
                size="sm"
                onClick={() => void loadTargetsAndSessions()}
                loading={targetsLoading}
                aria-label={t("refresh")}
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            }
          />
          <div className="px-5 pb-5 space-y-5 flex-1">
            {/* Stepper */}
            <ol className="grid grid-cols-3 gap-2" aria-label={t("newSession")}>
              {[t("stepTarget"), t("stepPrepare"), t("stepLaunch")].map((stepLabel, idx) => {
                const done = idx < activeStep || launchReceipt !== null;
                const current = idx === activeStep && !launchReceipt;
                return (
                  <li
                    key={stepLabel}
                    aria-current={current ? "step" : undefined}
                    className={cn(
                      "rounded-xl border px-3 py-2 text-xs font-medium text-center transition-colors",
                      current
                        ? "border-transparent bg-[var(--accent)] text-[var(--accent-ink)] font-semibold"
                        : done
                          ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                          : "border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--ink-muted)]",
                    )}
                  >
                    {stepLabel}
                  </li>
                );
              })}
            </ol>

            {/* Target Picker (upgraded to searchable Combobox!) */}
            <div className="space-y-3">
              <div className="space-y-1.5">
                <span className="block text-xs font-semibold text-[var(--ink)]">{t("chooseTarget")}</span>
                <Combobox
                  value={manual ? "" : selectedTargetId}
                  onChange={(val) => {
                    setSelectedTargetId(val);
                    setPrepareReceipt(null);
                    setLaunchReceipt(null);
                    setLaunchError(null);
                  }}
                  disabled={manual || launchBusy || prepareReceipt !== null || targets.length === 0}
                  placeholder={
                    targetsLoading
                      ? t("loading")
                      : targetsReadFailed ? t("unavailable")
                      : targets.length === 0 && targetNext
                        ? locale === "fr" ? "Aucune cible sur cette page" : "No targets on this page"
                      : targets.length === 0
                        ? locale === "fr"
                          ? "Aucune cible disponible"
                          : "No target available"
                        : t("selectTargetPlaceholder")
                  }
                  ariaLabel={t("chooseTarget")}
                  options={targetOptions}
                  dataTestId="session-target-combobox"
                />
                {targetError && <p role="alert" data-testid="session-targets-error">{targetError}</p>}
                {targetNext && (
                  <Button data-testid="session-targets-more" size="sm" loading={targetsLoading}
                    disabled={launchBusy || prepareReceipt !== null} onClick={() => void loadMoreTargets()}>
                    {locale === "fr" ? "Charger la suite des cibles" : "Load more targets"}
                  </Button>
                )}
                {context.mode === "administration" && targets.length === 0 ? (
                  <p className="text-xs text-[var(--ink-muted)] leading-relaxed">
                    {locale === "fr"
                      ? "Le lancement nominatif s’effectue depuis votre espace personnel."
                      : "Nominative launches are performed from your personal workspace."}
                  </p>
                ) : null}
              </div>

              {!manual && selectedTarget?.conversation ? (
                <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/60 px-3.5 py-2.5">
                  <div>
                    <label htmlFor="conv-v2-switch" className="text-xs font-medium text-[var(--ink)] cursor-pointer">
                      {t("enableConversation")}
                    </label>
                    <p className="text-[11px] text-[var(--ink-muted)]">
                      {selectedTarget.conversation.profile}
                    </p>
                  </div>
                  <ToggleSwitch
                    id="conv-v2-switch"
                    checked={useConversation}
                    onCheckedChange={setUseConversation}
                    disabled={launchBusy || prepareReceipt !== null}
                  />
                </div>
              ) : null}

              {/* Advanced Manual Entry collapsed by default */}
              <div className="border-t border-[var(--border)] pt-3">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((v) => !v)}
                  disabled={launchBusy || prepareReceipt !== null}
                  aria-expanded={showAdvanced}
                  data-testid="session-advanced-toggle"
                  className="flex w-full items-center justify-between text-xs font-medium text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer"
                >
                  <span>{t("advancedManualTarget")}</span>
                  <ChevronDown className={cn("h-4 w-4 transition-transform", showAdvanced && "rotate-180")} aria-hidden="true" />
                </button>
                {showAdvanced ? (
                  <div className="mt-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <input
                      type="text"
                      disabled={launchBusy || prepareReceipt !== null}
                      value={manualTargetId}
                      onChange={(e) => setManualTargetId(e.target.value)}
                      placeholder={t("targetUuidPlaceholder")}
                      aria-label={t("targetUuidPlaceholder")}
                      className="sm:col-span-2 h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-xs font-mono text-[var(--ink)]"
                    />
                    <input
                      type="text"
                      inputMode="numeric"
                      disabled={launchBusy || prepareReceipt !== null}
                      value={manualRevision}
                      onChange={(e) => setManualRevision(e.target.value)}
                      placeholder={t("revisionPlaceholder")}
                      aria-label={t("revisionLabel")}
                      className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-xs font-mono text-[var(--ink)]"
                    />
                  </div>
                ) : null}
              </div>
            </div>

            {launchError ? (
              <div role="alert" className="rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-3.5 py-2.5 text-xs text-[var(--rose-ink)]">
                {launchError}
              </div>
            ) : null}

            {prepareReceipt && !launchReceipt ? (
              <div className="rounded-xl border border-[var(--emerald-border)] bg-[var(--emerald-bg)]/50 p-4 space-y-2.5 text-xs">
                <div className="flex items-center justify-between">
                  <Badge tone="emerald" dot>
                    {locale === "fr" ? "Préparation prête" : "Preparation ready"}
                  </Badge>
                  <RelativeTime iso={prepareReceipt.expires_at} className="text-[var(--ink-muted)]" />
                </div>
                <p className="text-[var(--ink-secondary)]">
                  {preparedTarget?.display_name ?? (locale === "fr" ? "Cible vérifiée" : "Verified target")} ·{" "}
                  {formatRevision(prepareReceipt.target_revision, locale)}
                </p>
                <TechDetailsInline
                  entries={[
                    { label: "Preparation ID", value: prepareReceipt.preparation_id },
                    { label: "Operation ID", value: prepareReceipt.operation_id },
                    { label: "Input Hash (SHA-256)", value: prepareReceipt.input_hash },
                    { label: "Audit Hash (SHA-256)", value: prepareReceipt.audit_hash },
                    { label: "Target ID", value: prepareReceipt.launch_target_id },
                  ]}
                />
              </div>
            ) : null}

            {launchReceipt ? (
              <div className="rounded-xl border border-[var(--emerald-border)] bg-[var(--emerald-bg)] p-4 space-y-2.5 text-xs text-[var(--emerald-ink)]">
                <div className="flex items-center gap-2 font-semibold">
                  <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                  <span>{locale === "fr" ? "Lancement accepté par le contrôle" : "Launch accepted by control"}</span>
                </div>
                <TechDetailsInline
                  entries={[
                    { label: "Session ID", value: launchReceipt.session_id },
                    { label: "Launch Operation ID", value: launchReceipt.operation_id },
                    { label: "Audit Hash", value: launchReceipt.audit_hash },
                  ]}
                />
              </div>
            ) : null}

            {/* Action Buttons */}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {!prepareReceipt ? (
                <Button
                  variant="primary"
                  loading={launchBusy}
                  data-testid="session-prepare-btn"
                  disabled={!offers.prepare || !targetId || !revStr}
                  onClick={() => void handlePrepare()}
                >
                  <Play className="h-4 w-4" aria-hidden="true" />
                  <span>{t("prepareLaunch")}</span>
                </Button>
              ) : !launchReceipt ? (
                <Button
                  variant="accent"
                  loading={launchBusy}
                  data-testid="session-launch-btn"
                  disabled={!offers.launch}
                  onClick={() => void handleLaunch()}
                >
                  <Play className="h-4 w-4" aria-hidden="true" />
                  <span>{t("confirmLaunch")}</span>
                </Button>
              ) : null}

              {prepareReceipt || launchReceipt ? (
                <Button
                  variant="secondary"
                  disabled={launchBusy || launchJourney.launchUnknown}
                  onClick={() => {
                    launchJourney.reset();
                    setPrepareReceipt(null);
                    setLaunchReceipt(null);
                    setLaunchError(null);
                  }}
                >
                  {t("reset")}
                </Button>
              ) : null}
            </div>
          </div>
        </Card>

        {/* Right Column: Active Sessions + Instruction Channel + Emergency Stop */}
        <Card className="xl:col-span-7 flex flex-col">
          <CardHeader
            title={t("conversationChannel")}
            subtitle={t("deliveryNotExecuted")}
            icon={<MessageSquare className="h-4 w-4" />}
            action={
              selectedSessionId && canStopSelected ? (
                <Button
                  variant="danger"
                  size="sm"
                  data-testid="session-emergency-stop-btn"
                  onClick={() => {
                    const idx = sessions.findIndex((s) => s.resource.resource_id === selectedSessionId);
                    const lbl = selectedSessionResource
                      ? humanResourceLabel(selectedSessionResource, Math.max(0, idx), locale)
                      : "Session";
                    setStopTarget({ sessionId: selectedSessionId, label: lbl });
                  }}
                >
                  <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("stopSession")}</span>
                </Button>
              ) : null
            }
          />

          <div className="px-5 pb-5 space-y-5 flex-1">
            {resourceError && <p role="alert" data-testid="sessions-resources-error">{resourceError}</p>}
            {resourcePage && (resourcePage.next || resourcePage.index > 1) ? (
              <nav className="flex items-center gap-2" aria-label={locale === "fr" ? "Pages de ressources" : "Resource pages"}>
                {resourcePage.index > 1 && <Button data-testid="sessions-resources-prev" loading={resourcePending} onClick={() => void navigateSessions("prev")}>
                  {locale === "fr" ? "Précédente" : "Previous"}
                </Button>}
                <span>Page {resourcePage.index}</span>
                {resourcePage.next && <Button data-testid="sessions-resources-next" loading={resourcePending} onClick={() => void navigateSessions("next")}>
                  {locale === "fr" ? "Suivante" : "Next"}
                </Button>}
              </nav>
            ) : null}
            {sessionsLoading ? (
              <p className="text-xs text-[var(--ink-muted)]">{t("loading")}</p>
            ) : !resourcePage ? null : sessions.length === 0 && (resourcePage.next || resourcePage.index > 1) ? (
              <p>{locale === "fr" ? "Aucune session sur cette page." : "No sessions on this page."}</p>
            ) : sessions.length === 0 ? (
              <div className="space-y-4" data-testid="sessions-empty-guide">
                <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/60 p-4 space-y-3">
                  <div className="flex items-start gap-3">
                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[var(--surface)] border border-[var(--border)] text-[var(--ink-secondary)]">
                      <Terminal className="h-4 w-4" aria-hidden="true" />
                    </span>
                    <div className="min-w-0 space-y-1">
                      <h3 className="text-sm font-semibold text-[var(--ink)]">{t("noSessionsTitle")}</h3>
                      <p className="text-xs leading-relaxed text-[var(--ink-secondary)]">{t("noSessionsDesc")}</p>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {context.mode === "administration" && onSwitchContexts ? (
                      <Button
                        variant="primary"
                        size="sm"
                        data-testid="sessions-switch-personal-btn"
                        onClick={onSwitchContexts}
                      >
                        <ArrowRightLeft className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {locale === "fr" ? "Basculer vers l’espace Personnel" : "Switch to Personal workspace"}
                        </span>
                      </Button>
                    ) : null}
                    {persistentEnabled && offers.prepare ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        data-testid="sessions-empty-ps-wizard-btn"
                        onClick={() => setPsWizardOpen(true)}
                      >
                        <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t("newPersistentSession")}</span>
                      </Button>
                    ) : null}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  {[
                    {
                      title: locale === "fr" ? "1. Cible vérifiée" : "1. Verified target",
                      desc:
                        locale === "fr"
                          ? "L’intention est vérifiée et signée dans le journal avant tout démarrage."
                          : "Intent is verified and signed in the audit log before any start.",
                    },
                    {
                      title: locale === "fr" ? "2. Confinement strict" : "2. Strict confinement",
                      desc:
                        locale === "fr"
                          ? "Aucun secret hôte exposé et accès réseau filtré par défaut."
                          : "No host secrets exposed and default-deny network filtering.",
                    },
                    {
                      title: locale === "fr" ? "3. Arrêt immédiat" : "3. Instant stop",
                      desc:
                        locale === "fr"
                          ? "Suivi étape par étape des consignes et bouton d’arrêt d’urgence dédié."
                          : "Step-by-step delivery tracking and dedicated emergency stop button.",
                    },
                  ].map((item) => (
                    <div
                      key={item.title}
                      className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3 space-y-1"
                    >
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-[var(--ink)]">
                        <ShieldCheck className="h-3.5 w-3.5 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
                        <span>{item.title}</span>
                      </div>
                      <p className="text-[11px] leading-relaxed text-[var(--ink-muted)]">{item.desc}</p>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  {sessions.map((s, idx) => {
                    const id = s.resource.resource_id;
                    const active = id === selectedSessionId;
                    const label = humanResourceLabel(s, idx, locale);
                    const ownerName = humanPrincipalName(s.owner, {
                      displayName: s.owner_display_name,
                      locale,
                    });
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setSelectedSessionId(id)}
                        className={cn(
                          "inline-flex items-center gap-2 rounded-xl border px-3 py-2 text-xs font-medium transition-colors cursor-pointer",
                          active
                            ? "border-transparent bg-[var(--primary)] text-[var(--primary-ink)]"
                            : "border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                        )}
                      >
                        <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{label}</span>
                        <span className="opacity-70">· {ownerName}</span>
                      </button>
                    );
                  })}
                </div>

                {/* Delivery Stepper */}
                <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Badge tone={conversation?.status === "active" ? "emerald" : "neutral"} dot>
                        {conversation
                          ? humanConversationStatus(conversation.status, locale)
                          : convLoading
                            ? t("loading")
                            : t("unavailable")}
                      </Badge>
                      {closeNotice ? (
                        <span className="text-xs">{closeNotice}</span>
                      ) : null}
                      {conversation?.provider ? (
                        <span className="text-xs text-[var(--ink-secondary)]">{conversation.provider}</span>
                      ) : null}
                    </div>
                    {conversation?.expires_at ? (
                      <span className="text-xs text-[var(--ink-muted)]">
                        {t("expiresAt")}: <RelativeTime iso={conversation.expires_at} />
                      </span>
                    ) : null}
                  </div>

                  {conversation?.messages_truncated ? (
                    <p role="status" className="text-xs text-[var(--ink-muted)]">
                      {locale === "fr"
                        ? "Historique partiel · seules les dernières consignes sont fournies."
                        : "Partial history · only the latest instructions are included."}
                    </p>
                  ) : conversation?.conversation && !conversation.messages?.length ? (
                    <p className="text-xs text-[var(--ink-muted)]">
                      {locale === "fr" ? "Aucune consigne enregistrée." : "No recorded instructions."}
                    </p>
                  ) : null}

                  {latestState ? (
                    <p role="status" className="text-sm font-medium">
                      {locale === "fr" ? "Dernière étape de la consigne · " : "Latest instruction state · "}
                      {humanDeliveryStep(latestState, locale)}
                    </p>
                  ) : null}
                  <ol className="grid grid-cols-1 gap-1.5 pt-1 sm:grid-cols-5">
                    {CONVERSATION_STAGES.map((stage, i) => {
                      const reached = latestSteps.some((st) => st.state === stage);
                      return (
                        <li
                          key={stage}
                          className={cn(
                            "rounded-lg border px-2 py-2 text-center text-[11px] font-medium",
                            reached
                              ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                              : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-muted)]",
                          )}
                        >
                          <span className="block text-[10px] opacity-70">{i + 1}</span>
                          <span className="block truncate">{humanDeliveryStep(stage, locale)}</span>
                        </li>
                      );
                    })}
                  </ol>
                </div>

                {convError ? <p className="text-xs text-[var(--ink-muted)]">{convError}</p> : null}

                {canMessage && conversation?.status === "active" ? (
                  <div className="space-y-2.5">
                    <textarea
                      rows={3}
                      value={draft}
                      onChange={(e) => {
                        const key = `${conversation.session_id}:${conversation.input_epoch}`;
                        const value = e.target.value;
                        setInstructionDrafts((current) => {
                          const next = new Map(current);
                          if (value) next.set(key, { text: value });
                          else next.delete(key);
                          return next;
                        });
                      }}
                      ref={instructionField}
                      data-testid="session-instruction-input"
                      placeholder={t("instructionPlaceholder")}
                      aria-label={t("instructionPlaceholder")}
                      className="w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] p-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)] resize-y"
                    />
                    <div className="flex items-center justify-between gap-3">
                      <span
                        className={cn(
                          "text-xs tabular-nums",
                          draftBytes > SESSION_MESSAGE_CONTENT_BYTES
                            ? "text-[var(--rose-ink)] font-semibold"
                            : "text-[var(--ink-muted)]",
                        )}
                      >
                        {draftBytes.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")} /{" "}
                        {SESSION_MESSAGE_CONTENT_BYTES.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")}{" "}
                        {locale === "fr" ? "o" : "B"} UTF-8
                      </span>
                      <Button
                        variant="accent"
                        loading={sendingMsg}
                        data-testid="session-send-instruction-btn"
                        disabled={!draft.trim() || draftBytes > SESSION_MESSAGE_CONTENT_BYTES}
                        onClick={() => void handleSendMessage()}
                      >
                        <Send className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t("sendInstruction")}</span>
                      </Button>
                    </div>
                  </div>
                ) : null}

                {selectedSessionId ? (
                  <TechDetailsInline
                    entries={[
                      { label: "Session ID", value: selectedSessionId },
                      ...(lastReceipt?.session_id === selectedSessionId && lastReceipt.input_epoch === conversation?.input_epoch
                        ? [
                            { label: "Last Message ID", value: lastReceipt.message_id },
                            { label: "Audit Hash", value: lastReceipt.audit_hash },
                          ]
                        : []),
                    ]}
                  />
                ) : null}
              </div>
            )}
          </div>
        </Card>
      </div>
        );
        if (!collapsePersonalDeck) return deckBody;
        return (
          <Card data-testid="sessions-personal-launch-disclosure" className="overflow-hidden">
            <button
              type="button"
              aria-expanded={adminPersonalDeckOpen}
              data-testid="sessions-personal-launch-toggle"
              onClick={() => setAdminPersonalDeckOpen((open) => !open)}
              className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left transition-colors hover:bg-[var(--surface-hover)] cursor-pointer"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-[var(--ink)]">
                    {locale === "fr"
                      ? "Sessions nominatives & canal de consignes"
                      : "Nominative sessions & instruction channel"}
                  </span>
                  <Badge tone="neutral">
                    {locale === "fr" ? "Espace personnel" : "Personal workspace"}
                  </Badge>
                </div>
                <p className="mt-0.5 text-xs text-[var(--ink-muted)]">
                  {locale === "fr"
                    ? "Le lancement d’une session IA nominative s’effectue depuis votre espace personnel ; déployer pour inspecter ou basculer."
                    : "Nominative AI session launches happen from your personal workspace; expand to inspect or switch."}
                </p>
              </div>
              <ChevronDown
                className={cn(
                  "h-4 w-4 shrink-0 text-[var(--ink-muted)] transition-transform",
                  adminPersonalDeckOpen && "rotate-180",
                )}
                aria-hidden="true"
              />
            </button>
            {adminPersonalDeckOpen ? (
              <div className="border-t border-[var(--border)] p-5">{deckBody}</div>
            ) : null}
          </Card>
        );
      })()}

      {/* Unified Active Workers Summary (when authorized) */}
      {canWorkers && workers.length > 0 ? (
        <Card data-testid="sessions-workers-summary">
          <CardHeader
            title={t("workers")}
            subtitle={
              locale === "fr"
                ? "Workers observés dans votre espace d’exécution."
                : "Workers observed in your execution workspace."
            }
            icon={<Cpu className="h-4 w-4" />}
            action={<Badge tone="neutral">{workers.length}</Badge>}
          />
          <div className="ag-table-wrap" tabIndex={0} role="region" aria-label={t("workers")}>
            <table className="ag-table ag-table-stack">
              <thead>
                <tr>
                  <th>Worker</th>
                  <th>{t("status")}</th>
                  <th>Runtime</th>
                  <th>CPU / RAM</th>
                  <th>{t("date")}</th>
                </tr>
              </thead>
              <tbody>
                {workers.slice(0, 10).map((w, idx) => (
                  <tr key={w.worker_id}>
                    <td data-label="Worker" className="font-medium text-[var(--ink)]">
                      {humanWorkerLabel(w, idx, locale)}
                    </td>
                    <td data-label={t("status")}>
                      <Badge tone={workerTone(w.state)} dot>
                        {humanWorkerState(w.state, locale)}
                      </Badge>
                      {w.allocation_inconsistent ? (
                        <Badge tone="amber">{humanAttentionKind("worker_allocation_inconsistent", locale)}</Badge>
                      ) : null}
                      {w.last_observation?.oom_killed === true ? (
                        <Badge tone="rose">{humanAttentionKind("worker_oom_killed", locale)}</Badge>
                      ) : null}
                    </td>
                    <td data-label="Runtime">{humanRuntimeLabel(w.runtime_kind)}</td>
                    <td data-label="CPU / RAM" className="tabular-nums text-xs text-[var(--ink-secondary)]">
                      {w.cpu_millis.toLocaleString(locale === "fr" ? "fr-FR" : "en-US")} mCPU ·{" "}
                      {formatGibibytes(w.memory_bytes, locale)}
                    </td>
                    <td data-label={t("date")}>
                      <RelativeTime
                        iso={w.last_observation?.observed_at ?? null}
                        className="text-xs text-[var(--ink-muted)]"
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {/* Structured Inspection Drawer for Persistent Sessions */}
      <InspectionDrawer
        open={psInspectRecord !== null}
        onClose={() => setPsInspectRecord(null)}
        title={locale === "fr" ? "Détail de la session isolée" : "Isolated session details"}
        subtitle={psInspectRecord?.image_ref}
        dataTestId="ps-inspection-drawer"
        summary={
          psInspectRecord
            ? {
                who: locale === "fr" ? "Propriétaire authentifié" : "Authenticated owner",
                what: psInspectRecord.image_ref,
                decisionLabel: humanPersistentSessionState(psInspectRecord.state, locale),
                decisionTone: persistentStateTone(psInspectRecord.state),
                reason:
                  psInspectRecord.termination_reason ??
                  (locale === "fr"
                    ? `Confiné sans secret · ${psInspectRecord.hardening.cpus_millicores} mCPU · ${psInspectRecord.hardening.memory_mb} Mio RAM · réseau coupé par défaut`
                    : `Zero-secret confined · ${psInspectRecord.hardening.cpus_millicores} mCPU · ${psInspectRecord.hardening.memory_mb} MiB RAM · default-deny network`),
                timestampIso: new Date(psInspectRecord.created_at_ms).toISOString(),
                primaryRefId: psInspectRecord.session_id,
              }
            : { who: "", what: "", decisionLabel: "", decisionTone: "neutral", reason: "" }
        }
        techEntries={
          psInspectRecord
            ? [
                { label: "Session ID", value: psInspectRecord.session_id },
                { label: "Container Name", value: psInspectRecord.container_name },
                { label: "Workspace Volume", value: psInspectRecord.workspace_volume },
                { label: "Schema Version", value: psInspectRecord.schema_version },
              ]
            : []
        }
        rawJson={psInspectRecord ?? undefined}
      />

      <PersistentSessionWizardModal
        open={psWizardOpen}
        onClose={() => setPsWizardOpen(false)}
        api={api}
        capabilities={capabilities}
        onLaunched={(record) => {
          setPsSelectedId(record.session_id);
          void loadTargetsAndSessions();
        }}
      />

      <ConfirmDialog
        open={stopTarget !== null}
        onClose={() => setStopTarget(null)}
        onConfirm={() => void handleConfirmStop()}
        loading={stopping}
        dataTestId="session-stop-dialog"
        title={`${t("confirmStopTitle")} — ${stopTarget?.label ?? ""}`}
        body={t("confirmStopBody")}
        confirmLabel={t("stopSession")}
        confirmVariant="danger"
      />

      <ConfirmDialog
        open={psRevokeTarget !== null}
        onClose={() => setPsRevokeTarget(null)}
        onConfirm={() => void handlePsRevokeConfirm()}
        loading={psBusyId !== null}
        dataTestId="ps-revoke-dialog"
        title={t("confirmStopTitle")}
        body={t("confirmStopBody")}
        confirmLabel={t("emergencyStopAction")}
        confirmVariant="danger"
      >
        <div className="space-y-1.5">
          <label htmlFor="ps-revoke-reason" className="block text-xs font-semibold text-[var(--ink)]">
            {t("decisionReasonLabel")}
          </label>
          <input
            id="ps-revoke-reason"
            type="text"
            maxLength={256}
            value={psRevokeReason}
            onChange={(e) => setPsRevokeReason(e.target.value)}
            data-testid="ps-revoke-reason-input"
            placeholder={locale === "fr" ? "Motif de l’arrêt d’urgence…" : "Reason for emergency stop…"}
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)]"
          />
        </div>
      </ConfirmDialog>

      <ConfirmDialog
        open={wsKillTarget !== null}
        onClose={() => setWsKillTarget(null)}
        onConfirm={() => void handleWorkspaceKillConfirm()}
        loading={wsKillTarget !== null && wsBusyIds.has(wsKillTarget.workspace_id)}
        dataTestId="pw-kill-dialog"
        title={
          locale === "fr"
            ? `Arrêt d’urgence — ${wsKillTarget?.label ?? ""}`
            : `Emergency stop — ${wsKillTarget?.label ?? ""}`
        }
        body={
          locale === "fr"
            ? "Révoque immédiatement toutes les sessions Web UI et WebSockets actifs et détruit le conteneur/Pod."
            : "Immediately revokes all active Web UI sessions and WebSockets and destroys the container/Pod."
        }
        confirmLabel={t("emergencyStopAction")}
        confirmVariant="danger"
      >
        <div className="space-y-3">
          <div className="space-y-1.5">
            <label htmlFor="pw-kill-reason" className="block text-xs font-semibold text-[var(--ink)]">
              {t("decisionReasonLabel")}
            </label>
            <input
              id="pw-kill-reason"
              type="text"
              maxLength={256}
              value={wsKillReason}
              onChange={(e) => setWsKillReason(e.target.value)}
              data-testid="pw-kill-reason-input"
              placeholder={
                locale === "fr" ? "Motif de révocation immédiate…" : "Immediate revocation reason…"
              }
              className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)]"
            />
          </div>
          <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
            <input
              type="checkbox"
              checked={wsKillRemoveVolume}
              onChange={(e) => setWsKillRemoveVolume(e.target.checked)}
              data-testid="pw-kill-remove-volume"
            />
            {locale === "fr"
              ? "Supprimer définitivement le volume persistant /workspace"
              : "Permanently delete the persistent /workspace volume"}
          </label>
        </div>
      </ConfirmDialog>

      <ConfirmDialog
        open={dwsKillTarget !== null}
        onClose={() => setDwsKillTarget(null)}
        onConfirm={() => void handleDataWorkspaceKillConfirm()}
        loading={dwsKillBusy}
        dataTestId="dws-kill-dialog"
        title={
          locale === "fr"
            ? `Arrêt d’urgence Workspace — ${dwsKillTarget?.label ?? ""}`
            : `Workspace emergency stop — ${dwsKillTarget?.label ?? ""}`
        }
        body={
          locale === "fr"
            ? "Révoque immédiatement tous les ateliers persistants, WebSockets/SSE actifs et runs éphémères de ce workspace métier sans affecter les autres workspaces du tenant."
            : "Immediately revokes all persistent workspaces, active WebSockets/SSE streams, and ephemeral runs in this business workspace without affecting sibling workspaces in the tenant."
        }
        confirmLabel={t("emergencyStopAction")}
        confirmVariant="danger"
      >
        <div className="space-y-3">
          <div className="space-y-1.5">
            <label htmlFor="dws-kill-reason" className="block text-xs font-semibold text-[var(--ink)]">
              {t("decisionReasonLabel")}
            </label>
            <textarea
              id="dws-kill-reason"
              rows={2}
              maxLength={256}
              value={dwsKillReason}
              onChange={(e) => setDwsKillReason(e.target.value)}
              data-testid="dws-kill-reason-input"
              placeholder={
                locale === "fr" ? "Motif de l’arrêt d’urgence workspace…" : "Reason for workspace emergency stop…"
              }
              className="w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 py-2 text-sm text-[var(--ink)] resize-none"
            />
          </div>
          <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)]">
            <input
              type="checkbox"
              checked={dwsKillRemoveVolumes}
              onChange={(e) => setDwsKillRemoveVolumes(e.target.checked)}
              data-testid="dws-kill-remove-volumes"
            />
            {locale === "fr"
              ? "Supprimer définitivement les volumes persistants /workspace de ce workspace"
              : "Permanently delete persistent /workspace volumes for this workspace"}
          </label>
        </div>
      </ConfirmDialog>

      {/* Structured Inspection Drawer for Persistent Unleash Workspaces */}
      <InspectionDrawer
        open={wsInspectTarget !== null}
        onClose={() => setWsInspectTarget(null)}
        title={wsInspectTarget?.label ?? (locale === "fr" ? "Détail du workspace" : "Workspace details")}
        subtitle={wsInspectTarget ? formatWorkspaceResourcesSummary(wsInspectTarget.resources, locale) : undefined}
        dataTestId="pw-inspection-drawer"
        summary={
          wsInspectTarget
            ? {
                who: wsInspectTarget.owner_display_name,
                what: `${wsInspectTarget.label} · ${wsInspectTarget.runtime_kind === "kubernetes" ? "Kubernetes" : "Docker"}`,
                decisionLabel: persistentWorkspaceStateLabel(wsInspectTarget.state, locale),
                decisionTone: persistentWorkspaceStateTone(wsInspectTarget.state),
                reason:
                  locale === "fr"
                    ? `Génération #${wsInspectTarget.generation} · ${formatWorkspaceResourcesSummary(wsInspectTarget.resources, locale)} · sans secret`
                    : `Generation #${wsInspectTarget.generation} · ${formatWorkspaceResourcesSummary(wsInspectTarget.resources, locale)} · zero-secret`,
                timestampIso: new Date(wsInspectTarget.updated_at * 1000).toISOString(),
                primaryRefId: wsInspectTarget.workspace_id,
              }
            : { who: "", what: "", decisionLabel: "", decisionTone: "neutral", reason: "" }
        }
        techEntries={
          wsInspectTarget
            ? [
                { label: "Workspace ID", value: wsInspectTarget.workspace_id },
                ...(wsInspectTarget.data_workspace_id
                  ? [
                      {
                        label: "Data Workspace ID",
                        value: wsInspectTarget.data_workspace_slug
                          ? `${wsInspectTarget.data_workspace_slug} (${wsInspectTarget.data_workspace_id})`
                          : wsInspectTarget.data_workspace_id,
                      },
                    ]
                  : []),
                { label: "UI Proxy Path", value: wsInspectTarget.ui_base_path },
                { label: "Volume Name", value: wsInspectTarget.volume_name },
                { label: "Workload Name", value: wsInspectTarget.workload_name },
                ...(wsInspectTarget.latest_checkpoint_sha256
                  ? [{ label: "Latest Checkpoint SHA-256", value: wsInspectTarget.latest_checkpoint_sha256 }]
                  : []),
              ]
            : []
        }
        rawJson={wsInspectTarget ?? undefined}
      />
    </div>
  );
}
