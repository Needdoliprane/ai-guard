import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Download,
  Eye,
  FileText,
  Globe,
  GlobeLock,
  MoreHorizontal,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  Trash2,
} from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError, HumanSuperseded } from "../human-api.ts";
import type { HumanContext } from "../human-model.ts";
import type { HumanCapabilitiesV1 } from "../capabilities-model.ts";
import { can } from "../access-model.ts";
import {
  egressSelectorFromSessionId,
  type EgressPolicyItem,
  type EgressPolicySelectorV1,
} from "../guard-telemetry-model.ts";
import type {
  EgressAttemptItemV1,
  EgressCoverageV1,
  EgressGrantItemV1,
  EgressSimulateResultV1,
  EgressSummaryV1,
} from "../egress-model.ts";
import {
  formatRevision,
  humanEgressConnectionStatus,
  humanEgressOutcome,
  humanEgressOwnerLabel,
  humanEgressReason,
  humanEgressStatus,
  humanGuardScopeLabel,
  humanResourceLabel,
} from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { Card } from "../ui/Card.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { ConfirmDialog } from "../ui/Dialog.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TableSkeleton } from "../ui/Skeleton.tsx";
import { RelativeTime } from "../ui/RelativeTime.tsx";
import { InspectionDrawer } from "../ui/InspectionDrawer.tsx";
import { DropdownMenu, Tabs } from "../ui/RadixPrimitives.tsx";
import {
  EgressPolicyWizardModal,
  type EgressWizardInitialDraft,
} from "../components/EgressPolicyWizardModal.tsx";
import {
  EgressCoveragePanel,
  EgressSummaryKpiStrip,
  type EgressTabId,
} from "../components/egress/EgressCoveragePanel.tsx";
import { EgressSimulatorCard } from "../components/egress/EgressSimulatorCard.tsx";
import { EgressGrantsPanel } from "../components/egress/EgressGrantsPanel.tsx";
import { EgressAttemptsPanel } from "../components/egress/EgressAttemptsPanel.tsx";
import { useToast } from "../ui/Toast.tsx";
import { cn } from "../ui/cn.ts";

const EGRESS_COLLAPSE_THRESHOLD = 8;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const EMPTY_STARTER_PRESETS: readonly {
  id: string;
  labelFr: string;
  labelEn: string;
  descFr: string;
  descEn: string;
  draft: EgressWizardInitialDraft;
}[] = [
  {
    id: "strict",
    labelFr: "Strict (0 hôte)",
    labelEn: "Strict (0 hosts)",
    descFr: "Refus total vers l’extérieur : aucune sortie réseau autorisée.",
    descEn: "Full outbound denial: zero external destinations permitted.",
    draft: { selector: "tenant", destinations: [], ttlHours: 24 },
  },
  {
    id: "balanced",
    labelFr: "Équilibré (3 hôtes)",
    labelEn: "Balanced (3 hosts)",
    descFr: "GitHub, crates.io et npm en HTTPS pour un usage courant 24 h.",
    descEn: "GitHub, crates.io, and npm over HTTPS for standard 24h usage.",
    draft: {
      selector: "tenant",
      ttlHours: 24,
      destinations: [
        { host: "api.github.com", port: 443, protocol: "https" },
        { host: "crates.io", port: 443, protocol: "https" },
        { host: "registry.npmjs.org", port: 443, protocol: "https" },
      ],
    },
  },
  {
    id: "ai_dev",
    labelFr: "Développement IA (8 hôtes)",
    labelEn: "AI Development (8 hosts)",
    descFr: "Dépôts code, registres paquets et API IA majeures en HTTPS.",
    descEn: "Code repos, package registries, and major AI APIs over HTTPS.",
    draft: {
      selector: "tenant",
      ttlHours: 24,
      destinations: [
        { host: "api.github.com", port: 443, protocol: "https" },
        { host: "github.com", port: 443, protocol: "https" },
        { host: "crates.io", port: 443, protocol: "https" },
        { host: "registry.npmjs.org", port: 443, protocol: "https" },
        { host: "pypi.org", port: 443, protocol: "https" },
        { host: "files.pythonhosted.org", port: 443, protocol: "https" },
        { host: "api.openai.com", port: 443, protocol: "https" },
        { host: "api.anthropic.com", port: 443, protocol: "https" },
      ],
    },
  },
];

type InspectDetail =
  | { kind: "policy"; item: EgressPolicyItem }
  | { kind: "grant"; item: EgressGrantItemV1 }
  | { kind: "attempt"; item: EgressAttemptItemV1 };

interface RevokeTarget {
  selector: EgressPolicySelectorV1;
  label: string;
}

function isAuthRefusal(err: unknown): boolean {
  return err instanceof HumanApiError && (err.status === 401 || err.status === 403);
}

function statusTone(status: string): BadgeTone {
  if (status === "active" || status === "allow") return "emerald";
  if (status === "revoke_requested" || status === "review") return "amber";
  if (status === "revoked" || status === "deny") return "rose";
  if (status === "direct_drop" || status === "pending") return "indigo";
  return "neutral";
}

const EMPTY_PENDING_SET: ReadonlySet<string> = new Set<string>();

export function EgressView({
  api,
  context,
  capabilities,
  refreshSignal,
  autoOpenDraft,
  onClearAutoOpenDraft,
}: {
  api: HumanApiClient;
  context: HumanContext;
  capabilities: HumanCapabilitiesV1 | null;
  refreshSignal: number;
  autoOpenDraft?: EgressWizardInitialDraft | null;
  onClearAutoOpenDraft?: () => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();

  // Strictly driven by Rust's closed 7-operation egress catalog
  const canPoliciesRead = can(context, "egress_policies_read");
  const canAttemptsRead = can(context, "egress_attempts_read");
  const canGrantsRead = can(context, "egress_grants_read");
  const canCoverageRead = can(context, "egress_coverage_read");
  const canSummaryRead = can(context, "egress_summary_read");
  const canApproveEgress = can(context, "egress_grant_approve");
  const canRevokeEgress = can(context, "egress_grant_revoke");
  const canResources = can(context, "resources_read");

  const defaultTab: EgressTabId = canPoliciesRead
    ? "policies"
    : canCoverageRead || canSummaryRead
      ? "coverage"
      : canAttemptsRead
        ? "attempts"
        : canGrantsRead
          ? "grants"
          : "policies";

  const [activeTab, setActiveTab] = useState<EgressTabId>(defaultTab);
  const [items, setItems] = useState<EgressPolicyItem[]>([]);
  const [summary, setSummary] = useState<EgressSummaryV1 | null>(null);
  const [coverage, setCoverage] = useState<EgressCoverageV1 | null>(null);
  const [grants, setGrants] = useState<EgressGrantItemV1[]>([]);
  const [attempts, setAttempts] = useState<EgressAttemptItemV1[]>([]);
  const [attemptsHasMore, setAttemptsHasMore] = useState(false);
  const [attemptsNextCursor, setAttemptsNextCursor] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<EgressSimulateResultV1 | null>(null);
  const [sessions, setSessions] = useState<{ id: string; label: string }[]>([]);

  const [loading, setLoading] = useState(true);
  const [tabLoading, setTabLoading] = useState(false);
  const [loadingMoreAttempts, setLoadingMoreAttempts] = useState(false);
  const [endpointPending, setEndpointPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tabError, setTabError] = useState<string | null>(null);

  const [revokeTarget, setRevokeTarget] = useState<RevokeTarget | null>(null);
  const [inspectDetail, setInspectDetail] = useState<InspectDetail | null>(null);
  const [mutating, setMutating] = useState(false);
  const mutatingRef = useRef(false);
  const revokeOpIdRef = useRef<string | null>(null);
  const keepDeniedInFlightRef = useRef<Set<string>>(new Set());

  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardDraft, setWizardDraft] = useState<EgressWizardInitialDraft | null>(null);
  const [destSearch, setDestSearch] = useState("");
  const [protoFilter, setProtoFilter] = useState<"all" | "https" | "http" | "tcp">("all");
  const [expandedPolicies, setExpandedPolicies] = useState<Record<string, boolean>>({});

  const abortRef = useRef<AbortController | null>(null);
  const tabAbortRef = useRef<AbortController | null>(null);
  const seqRef = useRef(0);
  const tabSeqRef = useRef(0);
  const contextKey = `${context.id}:${context.authorization_version}`;
  const prevContextKeyRef = useRef(contextKey);

  // Immediately clear all displayed data and close all dialogs/drawers on 403, context switch, or logout.
  const clearAllEgressData = useCallback(() => {
    setItems([]);
    setSummary(null);
    setCoverage(null);
    setGrants([]);
    setAttempts([]);
    setAttemptsHasMore(false);
    setAttemptsNextCursor(null);
    setSimResult(null);
    setSessions([]);
    setRevokeTarget(null);
    setInspectDetail(null);
    setWizardOpen(false);
    setWizardDraft(null);
  }, []);

  useEffect(() => {
    if (prevContextKeyRef.current !== contextKey) {
      prevContextKeyRef.current = contextKey;
      abortRef.current?.abort();
      tabAbortRef.current?.abort();
      seqRef.current += 1;
      tabSeqRef.current += 1;
      clearAllEgressData();
      setError(null);
      setTabError(null);
      setEndpointPending(false);
      setActiveTab(defaultTab);
    }
  }, [clearAllEgressData, contextKey, defaultTab]);

  useEffect(() => {
    if (autoOpenDraft && canApproveEgress) {
      setWizardDraft(autoOpenDraft);
      setWizardOpen(true);
      onClearAutoOpenDraft?.();
    }
  }, [autoOpenDraft, canApproveEgress, onClearAutoOpenDraft]);

  const loadCore = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++seqRef.current;
    setError(null);
    setEndpointPending(false);
    try {
      const [pageRes, sumRes, resRes] = await Promise.allSettled([
        canPoliciesRead ? api.egressPolicies(controller.signal) : Promise.resolve(null),
        canSummaryRead ? api.egressSummary(controller.signal) : Promise.resolve(null),
        canResources ? api.resources(null, controller.signal, 50) : Promise.resolve(null),
      ]);
      if (controller.signal.aborted || seq !== seqRef.current) return;

      if (pageRes.status === "fulfilled") {
        if (pageRes.value) setItems(pageRes.value.items);
      } else if (!(pageRes.reason instanceof HumanSuperseded)) {
        throw pageRes.reason;
      }

      if (sumRes.status === "fulfilled") {
        setSummary(sumRes.value);
      } else if (isAuthRefusal(sumRes.reason)) {
        throw sumRes.reason;
      }

      if (resRes.status === "fulfilled" && resRes.value) {
        const onlySessions = resRes.value.items
          .filter((r) => r.resource.kind === "session")
          .map((r, idx) => ({
            id: r.resource.resource_id,
            label: humanResourceLabel(r, idx, locale),
          }));
        setSessions(onlySessions);
      }
    } catch (err) {
      if (controller.signal.aborted || seq !== seqRef.current || err instanceof HumanSuperseded) return;
      clearAllEgressData();
      if (err instanceof HumanApiError && err.status === 404) {
        setEndpointPending(true);
      } else {
        setError(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      if (!controller.signal.aborted && seq === seqRef.current) setLoading(false);
    }
  }, [api, canPoliciesRead, canResources, canSummaryRead, clearAllEgressData, locale, t]);

  const loadTab = useCallback(
    async (tab: EgressTabId) => {
      if (tab === "policies") return;
      tabAbortRef.current?.abort();
      const controller = new AbortController();
      tabAbortRef.current = controller;
      const seq = ++tabSeqRef.current;
      setTabLoading(true);
      setTabError(null);
      try {
        if (tab === "coverage") {
          const [covRes, sumRes] = await Promise.allSettled([
            canCoverageRead ? api.egressCoverage(controller.signal) : Promise.resolve(null),
            canSummaryRead ? api.egressSummary(controller.signal) : Promise.resolve(null),
          ]);
          if (controller.signal.aborted || seq !== tabSeqRef.current) return;
          if (covRes.status === "fulfilled") setCoverage(covRes.value);
          else if (!(covRes.reason instanceof HumanSuperseded)) throw covRes.reason;
          if (sumRes.status === "fulfilled" && sumRes.value) setSummary(sumRes.value);
          else if (sumRes.status === "rejected" && isAuthRefusal(sumRes.reason)) throw sumRes.reason;
        } else if (tab === "grants" || tab === "revocations") {
          if (!canGrantsRead) return;
          const res = await api.egressGrants({ limit: 100 }, controller.signal);
          if (controller.signal.aborted || seq !== tabSeqRef.current) return;
          setGrants(res.items);
        } else if (tab === "pending" || tab === "attempts" || tab === "denied") {
          if (!canAttemptsRead) return;
          const res = await api.egressAttempts({ limit: 50 }, controller.signal);
          if (controller.signal.aborted || seq !== tabSeqRef.current) return;
          setAttempts(res.items);
          setAttemptsHasMore(res.has_more);
          setAttemptsNextCursor(res.next_cursor);
        }
      } catch (err) {
        if (controller.signal.aborted || seq !== tabSeqRef.current || err instanceof HumanSuperseded) return;
        if (isAuthRefusal(err)) {
          clearAllEgressData();
          setError(err instanceof Error ? err.message : t("unavailable"));
          return;
        }
        setTabError(err instanceof Error ? err.message : t("unavailable"));
      } finally {
        if (!controller.signal.aborted && seq === tabSeqRef.current) {
          setTabLoading(false);
        }
      }
    },
    [api, canAttemptsRead, canCoverageRead, canGrantsRead, canSummaryRead, clearAllEgressData, t],
  );

  const reloadAll = useCallback(async () => {
    await Promise.all([
      loadCore(),
      activeTab !== "policies" ? loadTab(activeTab) : Promise.resolve(),
    ]);
  }, [activeTab, loadCore, loadTab]);

  useEffect(() => {
    void loadCore();
    return () => abortRef.current?.abort();
  }, [loadCore, refreshSignal]);

  useEffect(() => {
    void loadTab(activeTab);
    return () => tabAbortRef.current?.abort();
  }, [activeTab, loadTab, refreshSignal]);

  const handleLoadMoreAttempts = async () => {
    if (!attemptsNextCursor || loadingMoreAttempts || !canAttemptsRead) return;
    setLoadingMoreAttempts(true);
    try {
      const page = await api.egressAttempts({ limit: 50, cursor: attemptsNextCursor });
      setAttempts((prev) => {
        const seen = new Set(prev.map((a) => a.attempt_id));
        return [...prev, ...page.items.filter((a) => !seen.has(a.attempt_id))];
      });
      setAttemptsHasMore(page.has_more);
      setAttemptsNextCursor(page.next_cursor);
    } catch (err) {
      if (err instanceof HumanSuperseded) return;
      if (isAuthRefusal(err)) {
        clearAllEgressData();
        setError(err instanceof Error ? err.message : t("unavailable"));
      } else {
        toast.error(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      setLoadingMoreAttempts(false);
    }
  };

  const handleRevoke = async () => {
    if (!revokeTarget || mutating || mutatingRef.current || !canRevokeEgress) return;
    mutatingRef.current = true;
    setMutating(true);
    const operationId = revokeOpIdRef.current ?? crypto.randomUUID();
    revokeOpIdRef.current = operationId;
    try {
      const inspection = await api.inspectEgressPolicy(revokeTarget.selector);
      if (inspection.head.presence !== "present") {
        toast.info(
          locale === "fr"
            ? "Aucune règle active à révoquer sur ce périmètre."
            : "No active rule remains to revoke on this scope.",
        );
        revokeOpIdRef.current = null;
        setRevokeTarget(null);
        await reloadAll();
        return;
      }
      await api.revokeEgressPolicy({
        operation_id: operationId,
        expected_scope: inspection.scope,
        selector: revokeTarget.selector,
        expected_revision: inspection.head.revision,
        expected_epoch: inspection.head.epoch,
      });
      revokeOpIdRef.current = null;
      toast.success(
        locale === "fr"
          ? "Demande de révocation enregistrée et auditée (application en cours)."
          : "Revocation request recorded and audited (enforcement pending).",
      );
      setRevokeTarget(null);
      await reloadAll();
    } catch (err) {
      if (isAuthRefusal(err)) {
        clearAllEgressData();
        setError(err instanceof Error ? err.message : t("unavailable"));
      } else {
        toast.error(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      mutatingRef.current = false;
      setMutating(false);
    }
  };

  const handleDuplicate = (policy: EgressPolicyItem) => {
    setWizardDraft({
      selector: policy.session_id === "tenant" ? "tenant" : "session",
      sessionId: policy.session_id === "tenant" ? undefined : policy.session_id,
      destinations: policy.destinations.map((d) => ({
        host: d.host,
        port: d.port,
        protocol: d.protocol,
      })),
      ttlHours: 24,
    });
    setWizardOpen(true);
  };

  const handleApproveAttempt = (attempt: EgressAttemptItemV1) => {
    if (!canApproveEgress) return;
    const isSession = Boolean(attempt.session_id && UUID_RE.test(attempt.session_id));
    setWizardDraft({
      selector: isSession ? "session" : "tenant",
      sessionId: isSession ? attempt.session_id ?? undefined : undefined,
      destinations: [
        {
          host: attempt.host,
          port: attempt.port ?? 443,
          protocol: attempt.protocol,
        },
      ],
      ttlHours: 4,
    });
    setWizardOpen(true);
  };

  const handleKeepDenied = async (attempt: EgressAttemptItemV1) => {
    if (!canApproveEgress || keepDeniedInFlightRef.current.has(attempt.attempt_id)) return;
    keepDeniedInFlightRef.current.add(attempt.attempt_id);
    try {
      await api.keepEgressAttemptDenied(
        attempt.attempt_id,
        crypto.randomUUID(),
        "operator_kept_denied",
      );
      toast.success(t("egressKeptDeniedToast"));
      await reloadAll();
    } catch (err) {
      if (isAuthRefusal(err)) {
        clearAllEgressData();
        setError(err instanceof Error ? err.message : t("unavailable"));
      } else {
        toast.error(err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      keepDeniedInFlightRef.current.delete(attempt.attempt_id);
    }
  };

  const handleRevokeGrant = (grant: EgressGrantItemV1) => {
    const selector: EgressPolicySelectorV1 =
      grant.selector_kind === "session" && grant.session_id && UUID_RE.test(grant.session_id)
        ? { kind: "session", session_id: grant.session_id }
        : { kind: "tenant" };
    setRevokeTarget({
      selector,
      label: humanGuardScopeLabel(grant.session_label, locale),
    });
  };

  const handleExportJson = (policy: EgressPolicyItem) => {
    const payload = {
      schema: "ai-guard.egress-policy.export.v1",
      scope: policy.session_id === "tenant" ? "tenant" : "session",
      revision: policy.revision,
      status: policy.status,
      exported_at: new Date().toISOString(),
      destinations: policy.destinations.map((d) => ({
        host: d.host,
        port: d.port,
        protocol: d.protocol,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ai-guard-egress-rev-${policy.revision}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success(
      locale === "fr"
        ? `Politique exportée (${policy.destinations.length} destinations, sans secret).`
        : `Policy exported (${policy.destinations.length} destinations, zero secrets).`,
    );
  };

  const totalDestinations = useMemo(
    () => items.reduce((sum, p) => sum + p.destinations.length, 0),
    [items],
  );
  const destSearchTerm = destSearch.trim().toLowerCase();

  const pendingBadgeCount = useMemo(() => {
    if (summary) return Math.max(0, summary.pending_reviews);
    return attempts.filter((a) => a.outcome === "review").length;
  }, [attempts, summary]);

  const revokingBadgeCount = summary?.revoking_policies ?? 0;

  const visibleTabs = useMemo(() => {
    const allTabs: { id: EgressTabId; testId: string; label: string; icon: typeof ShieldCheck; badge?: number; enabled: boolean }[] = [
      {
        id: "policies",
        testId: "egress-tab-policies",
        label: t("egressTabPolicies"),
        icon: ShieldCheck,
        badge: items.length > 0 ? items.length : undefined,
        enabled: canPoliciesRead,
      },
      {
        id: "coverage",
        testId: "egress-tab-coverage",
        label: t("egressTabCoverage"),
        icon: Activity,
        enabled: canCoverageRead || canSummaryRead,
      },
      {
        id: "pending",
        testId: "egress-tab-pending",
        label: t("egressTabPending"),
        icon: AlertTriangle,
        badge: pendingBadgeCount > 0 ? pendingBadgeCount : undefined,
        enabled: canAttemptsRead,
      },
      {
        id: "grants",
        testId: "egress-tab-grants",
        label: t("egressTabGrants"),
        icon: Clock,
        badge: summary && summary.active_grants > 0 ? summary.active_grants : undefined,
        enabled: canGrantsRead,
      },
      {
        id: "revocations",
        testId: "egress-tab-revocations",
        label: t("egressTabRevocations"),
        icon: ShieldOff,
        badge: revokingBadgeCount > 0 ? revokingBadgeCount : undefined,
        enabled: canGrantsRead || canRevokeEgress,
      },
      {
        id: "attempts",
        testId: "egress-tab-attempts",
        label: t("egressTabAttempts"),
        icon: FileText,
        enabled: canAttemptsRead,
      },
      {
        id: "denied",
        testId: "egress-tab-denied",
        label: t("egressTabDenied"),
        icon: ShieldAlert,
        badge:
          summary && summary.denied_attempts + summary.direct_drops > 0
            ? summary.denied_attempts + summary.direct_drops
            : undefined,
        enabled: canAttemptsRead,
      },
    ];
    return allTabs.filter((tab) => tab.enabled);
  }, [
      canAttemptsRead,
      canCoverageRead,
      canGrantsRead,
      canPoliciesRead,
      canRevokeEgress,
      canSummaryRead,
      items.length,
      pendingBadgeCount,
      revokingBadgeCount,
      summary,
      t,
    ],
  );

  // Build InspectionDrawer props cleanly for whichever entity is being inspected (policy / grant / attempt).
  const drawerProps = useMemo(() => {
    if (!inspectDetail) return null;
    if (inspectDetail.kind === "policy") {
      const policy = inspectDetail.item;
      return {
        title: humanGuardScopeLabel(policy.session_label, locale),
        subtitle: `${humanEgressOwnerLabel(policy.owner_display_name, locale)} · ${formatRevision(policy.revision, locale)}`,
        summary: {
          who: humanEgressOwnerLabel(policy.owner_display_name, locale),
          what:
            policy.destinations.length > 0
              ? policy.destinations.map((d) => `${d.host}:${d.port}`).join(", ")
              : t("defaultDenyBadge"),
          decisionLabel: humanEgressStatus(policy.status, locale),
          decisionTone: statusTone(policy.status),
          reason:
            locale === "fr"
              ? "Politique de refus par défaut avec autorisations explicites bornées dans le temps."
              : "Default-deny network policy with explicit, time-bounded outbound destinations.",
          timestampIso: policy.updated_at,
          primaryRefId: policy.policy_id,
        },
        timeline: [
          {
            label: locale === "fr" ? "Dernière mise à jour vérifiée" : "Last verified update",
            at: policy.updated_at,
            detail: formatRevision(policy.revision, locale),
          },
          ...(policy.expires_at
            ? [
                {
                  label: locale === "fr" ? "Expiration automatique" : "Automatic expiration",
                  at: policy.expires_at,
                },
              ]
            : []),
        ],
        techEntries: [
          { label: "Policy ID", value: policy.policy_id },
          { label: "Target Selector", value: policy.session_id },
          { label: "Revision", value: policy.revision },
          { label: "Default Action", value: policy.default_action },
        ],
        rawJson: policy,
      };
    }
    if (inspectDetail.kind === "grant") {
      const grant = inspectDetail.item;
      return {
        title: humanGuardScopeLabel(grant.session_label, locale),
        subtitle: humanEgressOwnerLabel(grant.approver_display_name, locale),
        summary: {
          who: humanEgressOwnerLabel(grant.approver_display_name, locale),
          what:
            grant.destinations.length > 0
              ? grant.destinations.map((d) => `${d.host}:${d.port}`).join(", ")
              : t("defaultDenyBadge"),
          decisionLabel: humanEgressStatus(grant.status, locale),
          decisionTone: statusTone(grant.status),
          reason:
            grant.reason ??
            (locale === "fr"
              ? "Autorisation réseau bornée dans le temps et auditée."
              : "Time-bounded audited network authorization."),
          timestampIso: grant.issued_at,
          primaryRefId: grant.grant_id,
        },
        timeline: [
          {
            label: t("egressIssuedLabel"),
            at: grant.issued_at,
            detail: grant.revision ? formatRevision(grant.revision, locale) : undefined,
          },
          ...(grant.expires_at
            ? [{ label: t("expiresAt"), at: grant.expires_at }]
            : []),
          ...(grant.revoked_at
            ? [{ label: t("egressRevokedAtLabel"), at: grant.revoked_at }]
            : []),
        ],
        techEntries: [
          { label: "Grant ID", value: grant.grant_id },
          { label: "Source Kind", value: grant.source_kind },
          { label: "Selector", value: grant.selector_kind },
          { label: "Session ID", value: grant.session_id ?? "tenant" },
          { label: "Revision", value: grant.revision ?? "—" },
          { label: "Epoch", value: grant.epoch ?? "—" },
        ],
        rawJson: grant,
      };
    }
    const attempt = inspectDetail.item;
    return {
      title:
        attempt.kind === "direct_drop"
          ? locale === "fr"
            ? "Tentative directe bloquée"
            : "Blocked direct attempt"
          : attempt.destination,
      subtitle: humanGuardScopeLabel(attempt.session_label, locale),
      summary: {
        who: humanGuardScopeLabel(attempt.session_label, locale),
        what:
          attempt.kind === "direct_drop"
            ? locale === "fr"
              ? "Sortie directe non médiée"
              : "Direct unmediated attempt"
            : `${attempt.destination} (${attempt.protocol.toUpperCase()})`,
        decisionLabel: humanEgressOutcome(attempt.outcome, locale),
        decisionTone: statusTone(attempt.outcome),
        reason: humanEgressReason(attempt.reason, locale),
        timestampIso: attempt.observed_at,
        primaryRefId: attempt.attempt_id,
        extraBadges: [
          {
            label: humanEgressConnectionStatus(attempt.connection_status, locale),
            tone: (attempt.connection_status === "connected" ? "emerald" : "neutral") as BadgeTone,
          },
        ],
      },
      timeline: [
        {
          label: locale === "fr" ? "Décision enregistrée" : "Decision recorded",
          at: attempt.observed_at,
          detail: humanEgressOutcome(attempt.outcome, locale),
        },
        {
          label: locale === "fr" ? "État de connexion observé" : "Observed connection state",
          detail: humanEgressConnectionStatus(attempt.connection_status, locale),
        },
      ],
      techEntries: [
        { label: "Attempt ID", value: attempt.attempt_id },
        { label: "Decision ID", value: attempt.decision_id ?? "—" },
        { label: "Grant ID", value: attempt.grant_id ?? "—" },
        { label: "Session ID", value: attempt.session_id ?? "—" },
        { label: "Worker ID", value: attempt.worker_id ?? "—" },
        { label: "Audit Seq", value: attempt.audit_seq },
        { label: "Policy Source", value: attempt.policy_source ?? "—" },
        { label: "Connection Failure", value: attempt.connection_failure ?? "—" },
      ],
      rawJson: attempt,
    };
  }, [inspectDetail, locale, t]);

  return (
    <div className="space-y-6" data-testid="egress-view">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">{t("egressTitle")}</h1>
            <Badge tone="emerald" dot>
              {t("defaultDenyBadge")}
            </Badge>
          </div>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">{t("egressSub")}</p>
        </div>

        {!endpointPending && canApproveEgress ? (
          <Button
            variant="accent"
            size="sm"
            data-testid="egress-open-wizard"
            onClick={() => {
              setWizardDraft(null);
              setWizardOpen(true);
            }}
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            <span>{t("addRule")}</span>
          </Button>
        ) : null}
      </div>

      {/* Compact Top Summary KPI Strip (clicking a KPI card jumps straight to its tab) */}
      {!loading && !endpointPending && !error && summary ? (
        <EgressSummaryKpiStrip summary={summary} onJumpTab={setActiveTab} />
      ) : null}

      {loading ? <TableSkeleton rows={3} /> : null}

      {!loading && endpointPending ? (
        <EmptyState
          icon={<GlobeLock className="h-6 w-6" />}
          title={t("egressTitle")}
          description={t("egressEndpointPending")}
          action={
            <Button variant="secondary" size="sm" onClick={() => void reloadAll()}>
              {t("retry")}
            </Button>
          }
        />
      ) : null}

      {!loading && error ? (
        <div
          role="alert"
          data-testid="egress-error-alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
        >
          <span>{error}</span>
          <Button variant="secondary" size="sm" onClick={() => void reloadAll()}>
            {t("retry")}
          </Button>
        </div>
      ) : null}

      {/* 7-View Accessible Radix Tabs Navigation */}
      {!loading && !endpointPending && !error && visibleTabs.length > 0 ? (
        <Tabs.Root
          value={activeTab}
          onValueChange={(v) => setActiveTab(v as EgressTabId)}
          className="space-y-4"
        >
          <div className="overflow-x-auto pb-1">
            <Tabs.List
              data-testid="egress-tabs-list"
              aria-label={t("egressTitle")}
              className="inline-flex min-w-full sm:min-w-0 flex-wrap gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1 shadow-[var(--shadow-xs)]"
            >
              {visibleTabs.map((tab) => {
                const Icon = tab.icon;
                return (
                  <Tabs.Trigger
                    key={tab.id}
                    value={tab.id}
                    data-testid={tab.testId}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--ink-secondary)] whitespace-nowrap transition-colors cursor-pointer hover:text-[var(--ink)] data-[state=active]:bg-[var(--primary)] data-[state=active]:text-[var(--primary-ink)]"
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{tab.label}</span>
                    {tab.badge !== undefined ? (
                      <span className="rounded-full bg-[var(--bg-subtle)] px-1.5 py-0.2 text-[10px] font-semibold text-[var(--ink)] tabular-nums">
                        {tab.badge}
                      </span>
                    ) : null}
                  </Tabs.Trigger>
                );
              })}
            </Tabs.List>
          </div>

          {tabError ? (
            <div
              role="alert"
              data-testid="egress-tab-error-alert"
              className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-5 py-4 text-sm text-[var(--rose-ink)]"
            >
              <span>{tabError}</span>
              <Button variant="secondary" size="sm" onClick={() => void loadTab(activeTab)}>
                {t("retry")}
              </Button>
            </div>
          ) : null}

          {/* View 2 (Default): Règles & Simulateur (`egress_policies_read` + `POST /api/v1/human/egress/simulate`) */}
          {canPoliciesRead ? (
            <Tabs.Content value="policies" className="space-y-5">
              <EgressSimulatorCard
                api={api}
                sessions={sessions}
                result={simResult}
                onResult={setSimResult}
              />

              {items.length === 0 ? (
                <div className="space-y-4">
                  <EmptyState
                    icon={<GlobeLock className="h-6 w-6 text-[var(--emerald-solid)]" />}
                    title={t("noEgressTitle")}
                    description={t("noEgressDesc")}
                    action={
                      canApproveEgress ? (
                        <Button
                          variant="secondary"
                          size="sm"
                          data-testid="egress-empty-open-wizard"
                          onClick={() => {
                            setWizardDraft(null);
                            setWizardOpen(true);
                          }}
                        >
                          <Plus className="h-4 w-4" aria-hidden="true" />
                          <span>{t("addRule")}</span>
                        </Button>
                      ) : undefined
                    }
                  />
                  {canApproveEgress ? (
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-3" data-testid="egress-empty-starters">
                      {EMPTY_STARTER_PRESETS.map((starter) => (
                        <button
                          key={starter.id}
                          type="button"
                          data-testid={`egress-starter-${starter.id}`}
                          onClick={() => {
                            setWizardDraft(starter.draft);
                            setWizardOpen(true);
                          }}
                          className="rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-4 text-left transition-colors hover:border-[var(--primary)] cursor-pointer space-y-1.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--ink)]">
                              <Sparkles className="h-3.5 w-3.5 text-[var(--primary)]" aria-hidden="true" />
                              <span>{locale === "fr" ? starter.labelFr : starter.labelEn}</span>
                            </span>
                            <Badge tone={starter.draft.destinations.length === 0 ? "neutral" : "emerald"}>
                              {starter.draft.destinations.length}
                            </Badge>
                          </div>
                          <p className="text-xs leading-relaxed text-[var(--ink-muted)]">
                            {locale === "fr" ? starter.descFr : starter.descEn}
                          </p>
                        </button>
                      ))}
                    </div>
                  ) : null}
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="relative w-full sm:w-80">
                      <Search
                        className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--ink-muted)]"
                        aria-hidden="true"
                      />
                      <input
                        type="search"
                        value={destSearch}
                        onChange={(e) => setDestSearch(e.target.value)}
                        data-testid="egress-dest-search"
                        placeholder={
                          locale === "fr"
                            ? `Filtrer parmi ${totalDestinations} destination(s)…`
                            : `Filter across ${totalDestinations} destination(s)…`
                        }
                        aria-label={locale === "fr" ? "Filtrer les destinations réseau" : "Filter network destinations"}
                        className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
                      />
                    </div>

                    <div
                      className="flex flex-wrap items-center gap-1.5"
                      role="group"
                      aria-label={locale === "fr" ? "Protocole" : "Protocol"}
                    >
                      {(["all", "https", "http", "tcp"] as const).map((proto) => (
                        <button
                          key={proto}
                          type="button"
                          data-testid={`egress-proto-${proto}`}
                          aria-pressed={protoFilter === proto}
                          onClick={() => setProtoFilter(proto)}
                          className={cn(
                            "rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer",
                            protoFilter === proto
                              ? "border-transparent bg-[var(--primary)] text-[var(--primary-ink)]"
                              : "border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)] hover:text-[var(--ink)]",
                          )}
                        >
                          {proto === "all" ? (locale === "fr" ? "Tous" : "All") : proto.toUpperCase()}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-4">
                    {items.map((policy) => {
                      const filteredDests = policy.destinations.filter((dest) => {
                        if (protoFilter !== "all" && dest.protocol.toLowerCase() !== protoFilter) return false;
                        if (!destSearchTerm) return true;
                        return `${dest.host}:${dest.port} ${dest.protocol}`.toLowerCase().includes(destSearchTerm);
                      });
                      const isExpanded = Boolean(expandedPolicies[policy.policy_id]) || Boolean(destSearchTerm);
                      const visibleDests = isExpanded
                        ? filteredDests
                        : filteredDests.slice(0, EGRESS_COLLAPSE_THRESHOLD);
                      const hiddenCount = Math.max(0, filteredDests.length - visibleDests.length);

                      return (
                        <Card key={policy.policy_id} data-testid="egress-policy-card" className="p-5 space-y-4">
                          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                            <div className="space-y-1.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <h2 className="text-base font-semibold text-[var(--ink)]">
                                  {humanGuardScopeLabel(policy.session_label, locale)}
                                </h2>
                                <Badge
                                  tone={statusTone(policy.status)}
                                  dot
                                  pulse={policy.status === "revoke_requested"}
                                >
                                  {humanEgressStatus(policy.status, locale)}
                                </Badge>
                                <Badge tone="neutral">
                                  {policy.destinations.length}{" "}
                                  {locale === "fr"
                                    ? policy.destinations.length > 1
                                      ? "destinations"
                                      : "destination"
                                    : policy.destinations.length === 1
                                      ? "destination"
                                      : "destinations"}
                                </Badge>
                              </div>
                              <p className="text-xs text-[var(--ink-muted)]">
                                {humanEgressOwnerLabel(policy.owner_display_name, locale)} ·{" "}
                                {formatRevision(policy.revision, locale)} · <RelativeTime iso={policy.updated_at} />
                                {policy.expires_at ? (
                                  <>
                                    {" "}
                                    · {t("expiresAt")}: <RelativeTime iso={policy.expires_at} />
                                  </>
                                ) : null}
                              </p>
                            </div>

                            <div className="flex flex-wrap items-center gap-2 shrink-0">
                              <Button
                                variant="secondary"
                                size="sm"
                                data-testid="egress-inspect-btn"
                                onClick={() => setInspectDetail({ kind: "policy", item: policy })}
                              >
                                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>{t("inspect")}</span>
                              </Button>

                              <DropdownMenu.Root modal={false}>
                                <DropdownMenu.Trigger asChild>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    data-testid="egress-policy-actions-menu"
                                    aria-label={locale === "fr" ? "Autres actions de la règle" : "More rule actions"}
                                  >
                                    <MoreHorizontal className="h-4 w-4" aria-hidden="true" />
                                  </Button>
                                </DropdownMenu.Trigger>
                                <DropdownMenu.Portal>
                                  <DropdownMenu.Content
                                    align="end"
                                    sideOffset={6}
                                    className="z-50 min-w-[200px] rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-1 shadow-[var(--shadow-md)]"
                                  >
                                    {canApproveEgress ? (
                                      <DropdownMenu.Item
                                        data-testid="egress-duplicate-btn"
                                        onSelect={() => handleDuplicate(policy)}
                                        className="flex cursor-pointer select-none items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[var(--ink)] outline-none data-[highlighted]:bg-[var(--surface-hover)]"
                                      >
                                        <Copy className="h-3.5 w-3.5 text-[var(--ink-secondary)]" aria-hidden="true" />
                                        <span>{t("duplicateRule")}</span>
                                      </DropdownMenu.Item>
                                    ) : null}

                                    <DropdownMenu.Item
                                      data-testid="egress-export-btn"
                                      onSelect={() => handleExportJson(policy)}
                                      className="flex cursor-pointer select-none items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[var(--ink)] outline-none data-[highlighted]:bg-[var(--surface-hover)]"
                                    >
                                      <Download className="h-3.5 w-3.5 text-[var(--ink-secondary)]" aria-hidden="true" />
                                      <span>{locale === "fr" ? "Exporter en JSON" : "Export JSON"}</span>
                                    </DropdownMenu.Item>

                                    {canRevokeEgress && policy.can_manage && policy.status === "active" ? (
                                      <>
                                        <DropdownMenu.Separator className="my-1 h-px bg-[var(--border)]" />
                                        <DropdownMenu.Item
                                          data-testid="egress-revoke-btn"
                                          onSelect={() =>
                                            setRevokeTarget({
                                              selector: egressSelectorFromSessionId(policy.session_id),
                                              label: humanGuardScopeLabel(policy.session_label, locale),
                                            })
                                          }
                                          className="flex cursor-pointer select-none items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[var(--rose-ink)] outline-none data-[highlighted]:bg-[var(--rose-bg)]"
                                        >
                                          <Trash2 className="h-3.5 w-3.5 text-[var(--rose-solid)]" aria-hidden="true" />
                                          <span>{t("revokePolicy")}</span>
                                        </DropdownMenu.Item>
                                      </>
                                    ) : null}
                                  </DropdownMenu.Content>
                                </DropdownMenu.Portal>
                              </DropdownMenu.Root>
                            </div>
                          </div>

                          <div className="space-y-2.5">
                            <div className="flex flex-wrap gap-2">
                              {policy.destinations.length === 0 ? (
                                <Badge tone="neutral">
                                  <ShieldOff className="h-3 w-3" aria-hidden="true" />
                                  <span>{t("defaultDenyBadge")}</span>
                                </Badge>
                              ) : filteredDests.length === 0 ? (
                                <span className="text-xs text-[var(--ink-muted)]">
                                  {locale === "fr"
                                    ? "Aucune destination ne correspond au filtre actif."
                                    : "No destination matches the active filter."}
                                </span>
                              ) : (
                                visibleDests.map((dest, idx) => (
                                  <span
                                    key={`${dest.host}:${dest.port}:${idx}`}
                                    data-testid="egress-dest-pill"
                                    className="ag-cv-auto inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--ink)]"
                                  >
                                    <Globe className="h-3.5 w-3.5 text-[var(--emerald-solid)]" aria-hidden="true" />
                                    <span>{dest.host}</span>
                                    <span className="text-[var(--ink-muted)] tabular-nums">
                                      :{dest.port} ({dest.protocol.toUpperCase()})
                                    </span>
                                  </span>
                                ))
                              )}
                            </div>

                            {filteredDests.length > EGRESS_COLLAPSE_THRESHOLD && !destSearchTerm ? (
                              <div>
                                <button
                                  type="button"
                                  data-testid="egress-toggle-expand"
                                  onClick={() =>
                                    setExpandedPolicies((prev) => ({
                                      ...prev,
                                      [policy.policy_id]: !prev[policy.policy_id],
                                    }))
                                  }
                                  className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 text-xs font-medium text-[var(--ink-secondary)] hover:text-[var(--ink)] cursor-pointer"
                                >
                                  {isExpanded ? (
                                    <>
                                      <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>{locale === "fr" ? "Réduire la liste" : "Collapse list"}</span>
                                    </>
                                  ) : (
                                    <>
                                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                                      <span>
                                        {locale === "fr"
                                          ? `Afficher +${hiddenCount} autre${hiddenCount > 1 ? "s" : ""} (${filteredDests.length} au total)`
                                          : `Show +${hiddenCount} more (${filteredDests.length} total)`}
                                      </span>
                                    </>
                                  )}
                                </button>
                              </div>
                            ) : null}
                          </div>
                        </Card>
                      );
                    })}
                  </div>
                </div>
              )}
            </Tabs.Content>
          ) : null}

          {/* View 1: État & Couverture */}
          {canCoverageRead || canSummaryRead ? (
            <Tabs.Content value="coverage">
              {tabLoading && !coverage ? (
                <TableSkeleton rows={3} />
              ) : (
                <EgressCoveragePanel
                  coverage={coverage}
                  summary={summary}
                  canCoverage={canCoverageRead}
                  canSummary={canSummaryRead}
                />
              )}
            </Tabs.Content>
          ) : null}

          {/* View 3: Demandes en attente */}
          {canAttemptsRead ? (
            <Tabs.Content value="pending">
              {tabLoading && attempts.length === 0 ? (
                <TableSkeleton rows={3} />
              ) : (
                <EgressAttemptsPanel
                  mode="pending"
                  attempts={attempts}
                  hasMore={attemptsHasMore}
                  loadingMore={loadingMoreAttempts}
                  canApprove={canApproveEgress}
                  dismissedPendingIds={EMPTY_PENDING_SET}
                  onLoadMore={() => void handleLoadMoreAttempts()}
                  onApproveAttempt={handleApproveAttempt}
                  onKeepDenied={handleKeepDenied}
                  onInspectAttempt={(item) => setInspectDetail({ kind: "attempt", item })}
                />
              )}
            </Tabs.Content>
          ) : null}

          {/* View 4: Approbations temporaires bornées */}
          {canGrantsRead ? (
            <Tabs.Content value="grants">
              {tabLoading && grants.length === 0 ? (
                <TableSkeleton rows={3} />
              ) : (
                <EgressGrantsPanel
                  mode="grants"
                  grants={grants}
                  canApprove={canApproveEgress}
                  canRevoke={canRevokeEgress}
                  onOpenWizard={() => {
                    setWizardDraft(null);
                    setWizardOpen(true);
                  }}
                  onRevokeGrant={handleRevokeGrant}
                  onInspectGrant={(item) => setInspectDetail({ kind: "grant", item })}
                />
              )}
            </Tabs.Content>
          ) : null}

          {/* View 5: Révocations en direct */}
          {canGrantsRead || canRevokeEgress ? (
            <Tabs.Content value="revocations">
              {tabLoading && grants.length === 0 ? (
                <TableSkeleton rows={3} />
              ) : (
                <EgressGrantsPanel
                  mode="revocations"
                  grants={grants}
                  canApprove={canApproveEgress}
                  canRevoke={canRevokeEgress}
                  onOpenWizard={() => {
                    setWizardDraft(null);
                    setWizardOpen(true);
                  }}
                  onRevokeGrant={handleRevokeGrant}
                  onInspectGrant={(item) => setInspectDetail({ kind: "grant", item })}
                />
              )}
            </Tabs.Content>
          ) : null}

          {/* View 6: Journal des décisions & connexions corrélées */}
          {canAttemptsRead ? (
            <Tabs.Content value="attempts">
              {tabLoading && attempts.length === 0 ? (
                <TableSkeleton rows={4} />
              ) : (
                <EgressAttemptsPanel
                  mode="journal"
                  attempts={attempts}
                  hasMore={attemptsHasMore}
                  loadingMore={loadingMoreAttempts}
                  canApprove={canApproveEgress}
                  dismissedPendingIds={EMPTY_PENDING_SET}
                  onLoadMore={() => void handleLoadMoreAttempts()}
                  onApproveAttempt={handleApproveAttempt}
                  onKeepDenied={handleKeepDenied}
                  onInspectAttempt={(item) => setInspectDetail({ kind: "attempt", item })}
                />
              )}
            </Tabs.Content>
          ) : null}

          {/* View 7: Tentatives refusées & blocages */}
          {canAttemptsRead ? (
            <Tabs.Content value="denied">
              {tabLoading && attempts.length === 0 ? (
                <TableSkeleton rows={3} />
              ) : (
                <EgressAttemptsPanel
                  mode="denied"
                  attempts={attempts}
                  hasMore={attemptsHasMore}
                  loadingMore={loadingMoreAttempts}
                  canApprove={canApproveEgress}
                  dismissedPendingIds={EMPTY_PENDING_SET}
                  onLoadMore={() => void handleLoadMoreAttempts()}
                  onApproveAttempt={handleApproveAttempt}
                  onKeepDenied={handleKeepDenied}
                  onInspectAttempt={(item) => setInspectDetail({ kind: "attempt", item })}
                />
              )}
            </Tabs.Content>
          ) : null}
        </Tabs.Root>
      ) : null}

      {/* Structured Inspection Drawer for Policies, Grants & Attempts */}
      <InspectionDrawer
        open={drawerProps !== null}
        onClose={() => setInspectDetail(null)}
        title={drawerProps?.title ?? t("egressTitle")}
        subtitle={drawerProps?.subtitle}
        dataTestId="egress-inspection-drawer"
        summary={
          drawerProps?.summary ?? {
            who: "",
            what: "",
            decisionLabel: "",
            decisionTone: "neutral",
            reason: "",
          }
        }
        timeline={drawerProps?.timeline}
        techEntries={drawerProps?.techEntries ?? []}
        rawJson={drawerProps?.rawJson}
      />

      <ConfirmDialog
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => void handleRevoke()}
        loading={mutating}
        dataTestId="egress-revoke-dialog"
        title={t("confirmRevokeTitle")}
        body={t("confirmRevokeBody")}
        confirmLabel={t("revokePolicy")}
        confirmVariant="danger"
      />

      <EgressPolicyWizardModal
        open={wizardOpen}
        onClose={() => setWizardOpen(false)}
        api={api}
        capabilities={capabilities}
        existingPolicies={items}
        availableSessions={sessions}
        initialDraft={wizardDraft}
        onCommitted={reloadAll}
      />
    </div>
  );
}
