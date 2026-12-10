import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Bot,
  CheckCircle2,
  Cpu,
  Globe,
  Plus,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  TestTube2,
  X,
} from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError } from "../human-api.ts";
import type {
  CatalogDestinationV1,
  HumanCapabilitiesV1,
  PolicyExplanationResultV1,
  PolicySimulationResultV1,
  SecurityPresetV1,
} from "../capabilities-model.ts";
import type {
  EgressPolicyDestinationInputV1,
  EgressPolicyItem,
  EgressPolicySelectorV1,
} from "../guard-telemetry-model.ts";
import { humanHostCategoryLabel, humanSimulationLayerLabel } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { NativeDialog } from "../ui/Dialog.tsx";
import { Combobox, type ComboboxOption } from "../ui/Combobox.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { RadixSelect } from "../ui/RadixPrimitives.tsx";
import { useToast } from "../ui/Toast.tsx";
import { cn } from "../ui/cn.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const FALLBACK_PRESETS: readonly SecurityPresetV1[] = [
  {
    id: "strict",
    label_fr: "Strict",
    label_en: "Strict",
    description_fr: "Refus total : aucune destination externe autorisée.",
    description_en: "Deny all: zero external destinations permitted.",
    ttl_hours: 24,
    destinations: [],
  },
  {
    id: "balanced",
    label_fr: "Équilibré",
    label_en: "Balanced",
    description_fr: "Dépôts code & paquets standards (GitHub, crates.io, npm) pour 24 h.",
    description_en: "Standard code & package registries (GitHub, crates.io, npm) for 24h.",
    ttl_hours: 24,
    destinations: [
      { host: "api.github.com", port: 443, protocol: "https" },
      { host: "crates.io", port: 443, protocol: "https" },
      { host: "registry.npmjs.org", port: 443, protocol: "https" },
    ],
  },
  {
    id: "local_only",
    label_fr: "Local uniquement",
    label_en: "Local only",
    description_fr: "Aucun accès Internet public ; uniquement l’isolation locale.",
    description_en: "No public Internet egress; local isolation only.",
    ttl_hours: 24,
    destinations: [],
  },
];

export interface EgressWizardInitialDraft {
  selector: "tenant" | "session";
  sessionId?: string;
  destinations: CatalogDestinationV1[];
  ttlHours: number;
}

export function EgressPolicyWizardModal({
  open,
  onClose,
  api,
  capabilities,
  existingPolicies,
  availableSessions,
  initialDraft,
  onCommitted,
}: {
  open: boolean;
  onClose: () => void;
  api: HumanApiClient;
  capabilities: HumanCapabilitiesV1 | null;
  existingPolicies: EgressPolicyItem[];
  availableSessions: { id: string; label: string }[];
  initialDraft?: EgressWizardInitialDraft | null;
  onCommitted: () => Promise<void> | void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();

  const presets = useMemo(
    () => (capabilities?.catalog.security_presets.length ? capabilities.catalog.security_presets : FALLBACK_PRESETS),
    [capabilities],
  );
  const knownHosts = useMemo(() => capabilities?.catalog.known_hosts ?? [], [capabilities]);

  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [selectedPresetId, setSelectedPresetId] = useState<string | null>(null);
  const [targetScope, setTargetScope] = useState<"tenant" | "session">("tenant");
  const [sessionId, setSessionId] = useState("");
  const [destinations, setDestinations] = useState<CatalogDestinationV1[]>([]);
  const [hostPick, setHostPick] = useState("");
  const [portPick, setPortPick] = useState("443");
  const [ttlHours, setTtlHours] = useState<number>(24);

  const [simulating, setSimulating] = useState(false);
  const [simulation, setSimulation] = useState<PolicySimulationResultV1 | null>(null);
  const [simError, setSimError] = useState<string | null>(null);

  const [explaining, setExplaining] = useState(false);
  const [explanation, setExplanation] = useState<PolicyExplanationResultV1 | null>(null);
  const [explainError, setExplainError] = useState<string | null>(null);

  const [committing, setCommitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    setStep(1);
    setSimulation(null);
    setSimError(null);
    setExplanation(null);
    setExplainError(null);
    setHostPick("");
    setPortPick("443");
    if (initialDraft) {
      setSelectedPresetId(null);
      setTargetScope(initialDraft.selector);
      setSessionId(initialDraft.sessionId ?? "");
      setDestinations(initialDraft.destinations.map((d) => ({ ...d })));
      setTtlHours(initialDraft.ttlHours || 24);
    } else {
      setSelectedPresetId(null);
      setTargetScope("tenant");
      setSessionId("");
      setDestinations([]);
      setTtlHours(24);
    }
  }, [initialDraft, open]);

  const hostOptions = useMemo<ComboboxOption[]>(
    () =>
      knownHosts.map((h) => ({
        value: h.host,
        label: h.host,
        hint: `${locale === "fr" ? h.label_fr : h.label_en} · :${h.port}`,
        badge: humanHostCategoryLabel(h.category, locale),
        keywords: `${h.host} ${h.category} ${h.port}`,
      })),
    [knownHosts, locale],
  );

  const sessionOptions = useMemo<ComboboxOption[]>(
    () =>
      availableSessions.map((s) => ({
        value: s.id,
        label: s.label,
        hint: locale === "fr" ? "Session active" : "Active session",
      })),
    [availableSessions, locale],
  );

  const applyPreset = (preset: SecurityPresetV1) => {
    setSelectedPresetId(preset.id);
    setDestinations(preset.destinations.map((d) => ({ ...d })));
    if (preset.ttl_hours > 0) setTtlHours(preset.ttl_hours);
    setSimulation(null);
    setExplanation(null);
    setSimError(null);
  };

  const addDestination = () => {
    const rawHost = hostPick.trim();
    const portNum = Number(portPick);
    if (!rawHost) {
      toast.error(locale === "fr" ? "Choisissez ou saisissez un domaine." : "Pick or enter a host.");
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      toast.error(locale === "fr" ? "Port invalide (1–65535)." : "Invalid port (1–65535).");
      return;
    }
    const protocol: CatalogDestinationV1["protocol"] = portNum === 80 ? "http" : portNum === 443 ? "https" : "tcp";
    setDestinations((prev) => [...prev, { host: rawHost, port: portNum, protocol }]);
    setHostPick("");
    setSelectedPresetId(null);
    setSimulation(null);
    setExplanation(null);
  };

  const removeDestinationAt = (index: number) => {
    setDestinations((prev) => prev.filter((_, idx) => idx !== index));
    setSelectedPresetId(null);
    setSimulation(null);
    setExplanation(null);
  };

  const simulatingRef = useRef(false);
  const explainingRef = useRef(false);

  const runSimulation = async () => {
    if (simulating || simulatingRef.current) return;
    if (targetScope === "session" && (!UUID_RE.test(sessionId.trim()) || sessionId.trim() === "00000000-0000-0000-0000-000000000000")) {
      setSimError(
        locale === "fr"
          ? "Sélectionnez une session cible valide avant de simuler."
          : "Select a valid target session before simulating.",
      );
      return;
    }
    simulatingRef.current = true;
    setSimulating(true);
    setSimError(null);
    setExplanation(null);
    setExplainError(null);
    try {
      const res = await api.simulatePolicy({
        kind: "egress_policy_preview",
        selector: targetScope,
        session_id: targetScope === "session" ? sessionId.trim() : null,
        ttl_hours: ttlHours,
        destinations,
      });
      setSimulation(res);
      setStep(2);
    } catch (err) {
      setSimulation(null);
      if (err instanceof HumanApiError && err.code === "secret_rejected") {
        setSimError(
          locale === "fr"
            ? "Secret ou identifiant sensible détecté et refusé (zéro-secret)."
            : "Sensitive secret detected and refused (zero-secret policy).",
        );
      } else {
        setSimError(err instanceof Error ? err.message : t("unavailable"));
      }
      setStep(2);
    } finally {
      simulatingRef.current = false;
      setSimulating(false);
    }
  };

  const runOptInAiExplain = async () => {
    if (explaining || explainingRef.current) return;
    explainingRef.current = true;
    setExplaining(true);
    setExplainError(null);
    try {
      const res = await api.explainPolicy({
        locale,
        mode: "egress_policy",
        error_code: simulation?.conflicts[0]?.code ?? simulation?.reason_code,
        error_message:
          simError ??
          (simulation ? (locale === "fr" ? simulation.summary_fr : simulation.summary_en) : undefined),
        selector: targetScope,
        session_id: targetScope === "session" && UUID_RE.test(sessionId.trim()) ? sessionId.trim() : null,
        destinations,
        ttl_hours: ttlHours,
      });
      setExplanation(res);
    } catch (err) {
      setExplainError(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      explainingRef.current = false;
      setExplaining(false);
    }
  };

  const applyAiProposal = async () => {
    if (!explanation || !explanation.server_validation.valid) return;
    const nextDests = explanation.proposed_destinations.map((d) => ({ ...d }));
    const nextTtl = explanation.proposed_patch?.recommended_ttl_hours ?? ttlHours;
    setDestinations(nextDests);
    setTtlHours(nextTtl);
    setExplanation(null);
    toast.info(
      locale === "fr"
        ? "Proposition appliquée au brouillon · vérification en cours…"
        : "Proposal applied to draft · re-validating…",
    );
    // Re-run simulation automatically on the user-approved proposal so the user sees green before Step 3!
    setSimulating(true);
    setSimError(null);
    try {
      const res = await api.simulatePolicy({
        kind: "egress_policy_preview",
        selector: targetScope,
        session_id: targetScope === "session" ? sessionId.trim() : null,
        ttl_hours: nextTtl,
        destinations: nextDests,
      });
      setSimulation(res);
    } catch (err) {
      setSimError(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      setSimulating(false);
    }
  };

  // Compute human diff against current active policy for Step 3
  const currentActivePolicy = useMemo(
    () =>
      existingPolicies.find((p) =>
        targetScope === "tenant"
          ? p.session_id === "tenant" && p.status === "active"
          : p.session_id === sessionId.trim() && p.status === "active",
      ) ?? null,
    [existingPolicies, sessionId, targetScope],
  );

  const effectiveDestinations = simulation?.normalized_destinations ?? destinations;

  const diffPreview = useMemo(() => {
    const oldKeys = new Set(
      (currentActivePolicy?.destinations ?? []).map((d) => `${d.host.toLowerCase()}:${d.port}`),
    );
    const newKeys = new Set(effectiveDestinations.map((d) => `${d.host.toLowerCase()}:${d.port}`));
    const added = effectiveDestinations.filter((d) => !oldKeys.has(`${d.host.toLowerCase()}:${d.port}`));
    const kept = effectiveDestinations.filter((d) => oldKeys.has(`${d.host.toLowerCase()}:${d.port}`));
    const removed = (currentActivePolicy?.destinations ?? []).filter(
      (d) => !newKeys.has(`${d.host.toLowerCase()}:${d.port}`),
    );
    return { added, kept, removed };
  }, [currentActivePolicy, effectiveDestinations]);

  const handleCommit = async () => {
    if (committing) return;
    const selector: EgressPolicySelectorV1 =
      targetScope === "tenant" ? { kind: "tenant" } : { kind: "session", session_id: sessionId.trim() };

    setCommitting(true);
    try {
      const inspection = await api.inspectEgressPolicy(selector);

      // Strict / 0 destinations -> revoke existing active policy (or confirm default-deny)
      if (effectiveDestinations.length === 0) {
        if (inspection.head.presence === "present" && inspection.head.state === "active") {
          await api.revokeEgressPolicy({
            operation_id: crypto.randomUUID(),
            expected_scope: inspection.scope,
            selector,
            expected_revision: inspection.head.revision,
            expected_epoch: inspection.head.epoch,
          });
          toast.success(
            locale === "fr"
              ? "Profil Strict appliqué : accès sortant révoqué et audité."
              : "Strict preset applied: outbound access revoked and audited.",
          );
        } else {
          toast.info(
            locale === "fr"
              ? "Le refus par défaut est déjà actif (aucune destination externe)."
              : "Default-deny is already active (zero external destinations).",
          );
        }
        onClose();
        await onCommitted();
        return;
      }

      let tenantCeiling: { revision: number; epoch: number; digest: string } | null = null;
      if (selector.kind === "session") {
        if (inspection.tenant_ceiling.status !== "active") {
          toast.error(
            locale === "fr"
              ? "Définissez d’abord un plafond organisation actif avant d’autoriser une session."
              : "Configure an active organization ceiling before adding a session rule.",
          );
          return;
        }
        tenantCeiling = {
          revision: inspection.tenant_ceiling.revision,
          epoch: inspection.tenant_ceiling.epoch,
          digest: inspection.tenant_ceiling.digest,
        };
      }

      const uniqueMap = new Map<string, EgressPolicyDestinationInputV1>();
      for (const d of effectiveDestinations) {
        const cleanHost = d.host.trim().toLowerCase();
        uniqueMap.set(`${cleanHost}:${d.port}`, {
          name: cleanHost,
          port: d.port,
          transport: "connect_tcp_opaque",
        });
      }
      const wireDestinations = Array.from(uniqueMap.values());
      const nowMs = Date.now();
      const ttlMs = Math.max(1, ttlHours) * 3_600_000;
      const expectedRevision = inspection.head.presence === "present" ? inspection.head.revision : 0;
      const expectedEpoch = inspection.head.presence === "present" ? inspection.head.epoch : 0;

      await api.replaceEgressPolicy({
        operation_id: crypto.randomUUID(),
        expected_scope: inspection.scope,
        selector,
        expected_revision: expectedRevision,
        expected_epoch: expectedEpoch,
        policy: {
          not_before_ms: nowMs,
          expires_at_ms: nowMs + ttlMs,
          destinations: wireDestinations,
          max_destinations: Math.max(16, wireDestinations.length),
          max_resolution_ips: 8,
        },
        tenant_ceiling: tenantCeiling,
      });

      toast.success(
        locale === "fr"
          ? "Règle d’accès réseau appliquée et enregistrée dans l’audit."
          : "Network access rule applied and recorded in durable audit.",
      );
      onClose();
      await onCommitted();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("unavailable"));
    } finally {
      setCommitting(false);
    }
  };

  const hasErrors =
    simError !== null || (simulation !== null && (!simulation.valid || simulation.conflicts.some((c) => c.severity === "error")));

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      title={t("addRule")}
      subtitle={t("defaultDenyBadge")}
      className="max-w-2xl"
      dataTestId="egress-wizard-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={committing || simulating}>
            {t("cancel")}
          </Button>

          {step > 1 ? (
            <Button
              variant="secondary"
              disabled={committing || simulating}
              onClick={() => setStep((s) => (s === 3 ? 2 : 1))}
              data-testid="egress-wizard-back-btn"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("back")}</span>
            </Button>
          ) : null}

          {step === 1 ? (
            <Button
              variant="primary"
              loading={simulating}
              onClick={() => void runSimulation()}
              data-testid="egress-wizard-simulate-btn"
            >
              <TestTube2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("simulateRuleBtn")}</span>
            </Button>
          ) : step === 2 ? (
            <Button
              variant="primary"
              disabled={hasErrors || simulating || simulation === null}
              onClick={() => setStep(3)}
              data-testid="egress-wizard-next-btn"
            >
              <span>{locale === "fr" ? "Aperçu & confirmer" : "Preview & confirm"}</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Button>
          ) : (
            <Button
              variant="accent"
              loading={committing}
              onClick={() => void handleCommit()}
              data-testid="egress-wizard-confirm-btn"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{locale === "fr" ? "Appliquer et enregistrer" : "Apply & save"}</span>
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-5">
        {/* 3-Step Visual Stepper */}
        <ol className="grid grid-cols-3 gap-2" aria-label={t("addRule")}>
          {[
            { num: 1, label: locale === "fr" ? "1. Profil & destinations" : "1. Preset & hosts" },
            { num: 2, label: locale === "fr" ? "2. Simulation" : "2. Live check" },
            { num: 3, label: locale === "fr" ? "3. Confirmation" : "3. Confirm" },
          ].map((st) => (
            <li
              key={st.num}
              aria-current={step === st.num ? "step" : undefined}
              className={cn(
                "rounded-xl border px-3 py-2 text-center text-xs font-medium transition-colors",
                step === st.num
                  ? "border-transparent bg-[var(--accent)] text-[var(--accent-ink)] font-semibold"
                  : st.num < step
                    ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                    : "border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--ink-muted)]",
              )}
            >
              {st.label}
            </li>
          ))}
        </ol>

        {/* STEP 1: Presets & Combobox Host Selection */}
        {step === 1 ? (
          <div className="space-y-4" data-testid="egress-wizard-step-1">
            {/* Quick 1-click Presets */}
            <div className="space-y-2">
              <span className="block text-xs font-semibold text-[var(--ink)]">
                {locale === "fr" ? "Profils prêts à l’emploi" : "Ready-to-use presets"}
              </span>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {presets.map((preset) => {
                  const active = selectedPresetId === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => applyPreset(preset)}
                      data-testid={`egress-preset-${preset.id}`}
                      aria-pressed={active}
                      className={cn(
                        "rounded-xl border p-3 text-left transition-colors cursor-pointer space-y-1",
                        active
                          ? "border-[var(--primary)] bg-[var(--accent)]/25"
                          : "border-[var(--border)] bg-[var(--surface)] hover:border-[var(--border-strong)]",
                      )}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-xs font-semibold text-[var(--ink)]">
                          {locale === "fr" ? preset.label_fr : preset.label_en}
                        </span>
                        <Badge tone={preset.destinations.length === 0 ? "neutral" : "emerald"}>
                          {preset.destinations.length}
                        </Badge>
                      </div>
                      <p className="text-[11px] text-[var(--ink-muted)] leading-snug">
                        {locale === "fr" ? preset.description_fr : preset.description_en}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Scope + TTL */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <span className="block text-xs font-semibold text-[var(--ink)]">{t("scope")}</span>
                <RadixSelect
                  value={targetScope}
                  onValueChange={(v) => setTargetScope(v as "tenant" | "session")}
                  placeholder={locale === "fr" ? "Plafond organisation" : "Organization ceiling"}
                  ariaLabel={t("scope")}
                  className="w-full h-10"
                  options={[
                    {
                      value: "tenant",
                      label: locale === "fr" ? "Plafond organisation (global)" : "Organization ceiling (global)",
                    },
                    {
                      value: "session",
                      label: locale === "fr" ? "Session spécifique" : "Specific session",
                    },
                  ]}
                />
              </div>

              <div className="space-y-1.5">
                <span className="block text-xs font-semibold text-[var(--ink)]">{t("expiresAt")}</span>
                <RadixSelect
                  value={String(ttlHours)}
                  onValueChange={(v) => setTtlHours(Number(v))}
                  placeholder="24 h"
                  ariaLabel={t("expiresAt")}
                  className="w-full h-10"
                  options={[
                    { value: "1", label: locale === "fr" ? "Temporaire · 1 heure" : "Temporary · 1 hour" },
                    { value: "24", label: locale === "fr" ? "Temporaire · 24 heures" : "Temporary · 24 hours" },
                    { value: "168", label: locale === "fr" ? "Temporaire · 7 jours" : "Temporary · 7 days" },
                  ]}
                />
              </div>
            </div>

            {targetScope === "session" ? (
              <div className="space-y-1.5">
                <span className="block text-xs font-semibold text-[var(--ink)]">{t("sessionIdLabel")}</span>
                <Combobox
                  value={sessionId}
                  onChange={(val) => setSessionId(val)}
                  options={sessionOptions}
                  allowCustom
                  placeholder={locale === "fr" ? "Sélectionner une session…" : "Select a session…"}
                  ariaLabel={t("sessionIdLabel")}
                  dataTestId="egress-wizard-session-combobox"
                />
              </div>
            ) : null}

            {/* Known Hosts Combobox + Port + Add */}
            <div className="space-y-1.5">
              <span className="block text-xs font-semibold text-[var(--ink)]">
                {locale === "fr" ? "Ajouter une destination autorisée" : "Add an allowed destination"}
              </span>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-12">
                <div className="sm:col-span-7">
                  <Combobox
                    value={hostPick}
                    onChange={(val) => {
                      setHostPick(val);
                      const matched = knownHosts.find((h) => h.host === val);
                      if (matched) setPortPick(String(matched.port));
                    }}
                    options={hostOptions}
                    allowCustom
                    placeholder={locale === "fr" ? "Choisir un domaine (ex. api.github.com)…" : "Pick a host (e.g. api.github.com)…"}
                    ariaLabel={t("hostLabel")}
                    dataTestId="egress-wizard-host-combobox"
                  />
                </div>
                <div className="sm:col-span-2">
                  <input
                    type="text"
                    inputMode="numeric"
                    value={portPick}
                    onChange={(e) => setPortPick(e.target.value)}
                    aria-label={t("portLabel")}
                    data-testid="egress-wizard-port-input"
                    className="h-10 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-sm tabular-nums text-[var(--ink)]"
                  />
                </div>
                <div className="sm:col-span-3">
                  <Button
                    variant="secondary"
                    className="h-10 w-full"
                    onClick={addDestination}
                    data-testid="egress-wizard-add-dest"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{locale === "fr" ? "Ajouter" : "Add"}</span>
                  </Button>
                </div>
              </div>
            </div>

            {/* Selected Destinations List */}
            <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3.5 space-y-2">
              <p className="text-xs font-semibold text-[var(--ink-secondary)]">
                {locale === "fr"
                  ? `Destinations dans ce brouillon (${destinations.length})`
                  : `Destinations in this draft (${destinations.length})`}
              </p>
              {destinations.length === 0 ? (
                <p className="flex items-center gap-2 text-xs text-[var(--ink-muted)]">
                  <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {locale === "fr"
                      ? "Aucune destination externe (refus par défaut total)."
                      : "No external destinations (strict default-deny)."}
                  </span>
                </p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {destinations.map((dest, idx) => (
                    <span
                      key={`${dest.host}:${dest.port}:${idx}`}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 py-1 text-xs font-medium text-[var(--ink)]"
                    >
                      <Globe className="h-3.5 w-3.5 text-[var(--emerald-solid)]" aria-hidden="true" />
                      <span>
                        {dest.host}:{dest.port}
                      </span>
                      <button
                        type="button"
                        onClick={() => removeDestinationAt(idx)}
                        aria-label={`${locale === "fr" ? "Retirer" : "Remove"} ${dest.host}`}
                        data-testid={`egress-wizard-remove-dest-${idx}`}
                        className="rounded p-0.5 text-[var(--ink-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--ink)] cursor-pointer"
                      >
                        <X className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : null}

        {/* STEP 2: Live Simulation & Opt-in Safe AI Explain/Fix */}
        {step === 2 ? (
          <div className="space-y-4" data-testid="egress-wizard-step-2">
            {simError ? (
              <div
                role="alert"
                data-testid="egress-wizard-sim-error"
                className="flex items-start gap-2.5 rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)] p-4 text-xs text-[var(--rose-ink)]"
              >
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{simError}</span>
              </div>
            ) : null}

            {simulation ? (
              <>
                <div
                  data-testid="egress-wizard-sim-summary"
                  className={cn(
                    "rounded-2xl border p-4 space-y-1.5",
                    simulation.valid
                      ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                      : "border-[var(--rose-border)] bg-[var(--rose-bg)] text-[var(--rose-ink)]",
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-sm font-semibold">
                      {simulation.valid ? (
                        <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                      ) : (
                        <AlertTriangle className="h-4 w-4" aria-hidden="true" />
                      )}
                      <span>
                        {simulation.valid
                          ? locale === "fr"
                            ? "Règle valide — prête à être appliquée"
                            : "Rule valid — ready to apply"
                          : locale === "fr"
                            ? "Conflit ou anomalie détectée avant enregistrement"
                            : "Conflict or issue detected before saving"}
                      </span>
                    </span>
                    <Badge tone={simulation.valid ? "emerald" : "rose"}>
                      {locale === "fr" ? "Simulation sans effet" : "Dry run"}
                    </Badge>
                  </div>
                  <p className="text-xs leading-relaxed">
                    {locale === "fr" ? simulation.summary_fr : simulation.summary_en}
                  </p>
                </div>

                {/* Conflicts list */}
                {simulation.conflicts.length > 0 ? (
                  <ul className="space-y-2" data-testid="egress-wizard-conflicts">
                    {simulation.conflicts.map((c, idx) => (
                      <li
                        key={`${c.code}-${idx}`}
                        className={cn(
                          "rounded-xl border px-3.5 py-2.5 text-xs space-y-1",
                          c.severity === "error"
                            ? "border-[var(--rose-border)] bg-[var(--rose-bg)]/60 text-[var(--rose-ink)]"
                            : "border-[var(--amber-border)] bg-[var(--amber-bg)]/60 text-[var(--amber-ink)]",
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold">
                            {locale === "fr" ? c.message_fr : c.message_en}
                          </span>
                          <Badge tone={c.severity === "error" ? "rose" : "amber"}>
                            {c.severity === "error"
                              ? locale === "fr"
                                ? "Bloquant"
                                : "Blocking"
                              : locale === "fr"
                                ? "Avertissement"
                                : "Warning"}
                          </Badge>
                        </div>
                        {c.suggested_fix ? (
                          <p className="text-[11px] opacity-90">{c.suggested_fix}</p>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                ) : null}

                {/* Checks */}
                {simulation.checks.length > 0 ? (
                  <ul className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
                    {simulation.checks.map((chk, idx) => (
                      <li key={`${chk.layer}-${idx}`} className="flex items-center justify-between gap-3 px-3.5 py-2 text-xs">
                        <div>
                          <span className="font-semibold text-[var(--ink)]">
                            {humanSimulationLayerLabel(chk.layer, locale)}
                          </span>
                          <span className="text-[var(--ink-secondary)]">
                            {" "}
                            · {locale === "fr" ? chk.message_fr : chk.message_en}
                          </span>
                        </div>
                        <Badge tone={chk.outcome === "pass" ? "emerald" : chk.outcome === "deny" ? "rose" : "amber"}>
                          {chk.outcome === "pass" ? "OK" : chk.outcome === "deny" ? t("verdictDenySingle") : "!"}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </>
            ) : null}

            {/* Opt-in Safe AI Explain & Fix Proposal whenever blocked/conflicts/warnings */}
            {(hasErrors || (simulation && simulation.conflicts.length > 0)) ? (
              <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--bg-subtle)]/70 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[var(--ink)]">
                    {locale === "fr"
                      ? "Analyser le problème et préparer une correction validée"
                      : "Analyze the issue and prepare a server-validated fix"}
                  </span>
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={explaining}
                    onClick={() => void runOptInAiExplain()}
                    data-testid="egress-wizard-ai-explain-btn"
                  >
                    <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("aiExplainCta")}</span>
                  </Button>
                </div>

                {explainError ? (
                  <p role="alert" className="text-xs text-[var(--rose-ink)]">
                    {explainError}
                  </p>
                ) : null}

                {explanation ? (
                  <div
                    data-testid="egress-wizard-ai-proposal"
                    className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4 space-y-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Badge tone={explanation.source === "ai_assistant" ? "indigo" : "neutral"}>
                        {explanation.source === "ai_assistant" ? (
                          <Bot className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <Cpu className="h-3 w-3" aria-hidden="true" />
                        )}
                        <span>
                          {explanation.source === "ai_assistant"
                            ? `${t("aiSourceAssistant")}${explanation.provider_label ? ` · ${explanation.provider_label}` : ""}`
                            : t("aiSourceDeterministic")}
                        </span>
                      </Badge>
                      <Badge
                        tone={explanation.server_validation.valid ? "emerald" : "rose"}
                        dot
                        data-testid="egress-wizard-ai-validation-badge"
                      >
                        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        <span>
                          {explanation.server_validation.valid ? t("aiServerValidated") : t("aiServerInvalid")}
                        </span>
                      </Badge>
                    </div>

                    <p className="text-[var(--ink)] leading-relaxed">
                      {locale === "fr" ? explanation.explanation_fr : explanation.explanation_en}
                    </p>

                    {explanation.proposed_patch ? (
                      <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-3 space-y-2">
                        <p className="font-semibold text-[var(--ink)]">
                          {locale === "fr"
                            ? explanation.proposed_patch.summary_fr
                            : explanation.proposed_patch.summary_en}
                        </p>
                        {explanation.proposed_patch.remove_hosts.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {explanation.proposed_patch.remove_hosts.map((h) => (
                              <Badge key={h} tone="rose">
                                − {h}
                              </Badge>
                            ))}
                          </div>
                        ) : null}
                        {explanation.proposed_patch.add_destinations.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {explanation.proposed_patch.add_destinations.map((d) => (
                              <Badge key={`${d.host}:${d.port}`} tone="emerald">
                                + {d.host}:{d.port}
                              </Badge>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    ) : null}

                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-3">
                      <span className="text-[11px] text-[var(--ink-muted)]">{t("aiNoAutoApplyNote")}</span>
                      <Button
                        variant="accent"
                        size="sm"
                        disabled={!explanation.server_validation.valid}
                        onClick={() => void applyAiProposal()}
                        data-testid="egress-wizard-apply-ai-btn"
                      >
                        {t("aiApplyProposal")}
                      </Button>
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : null}

        {/* STEP 3: Human Diff Preview & Explicit Confirmation */}
        {step === 3 ? (
          <div className="space-y-4" data-testid="egress-wizard-step-3">
            <div className="rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[var(--ink)]">
                  {targetScope === "tenant"
                    ? locale === "fr"
                      ? "Plafond organisation (global)"
                      : "Organization ceiling (global)"
                    : locale === "fr"
                      ? "Session sélectionnée"
                      : "Selected session"}
                </span>
                <Badge tone="indigo">
                  {ttlHours === 1
                    ? locale === "fr"
                      ? "1 heure"
                      : "1 hour"
                    : ttlHours === 168
                      ? locale === "fr"
                        ? "7 jours"
                        : "7 days"
                      : `${ttlHours} h`}
                </Badge>
              </div>

              {diffPreview.added.length > 0 ? (
                <div className="space-y-1">
                  <p className="text-[11px] font-semibold text-[var(--emerald-ink)]">
                    {locale === "fr" ? "Destinations ajoutées" : "Added destinations"}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {diffPreview.added.map((d) => (
                      <Badge key={`+${d.host}:${d.port}`} tone="emerald">
                        + {d.host}:{d.port}
                      </Badge>
                    ))}
                  </div>
                </div>
              ) : null}

              {diffPreview.kept.length > 0 ? (
                <div className="space-y-1">
                  <p className="text-[11px] font-semibold text-[var(--ink-muted)]">
                    {locale === "fr" ? "Destinations conservées" : "Kept destinations"}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {diffPreview.kept.map((d) => (
                      <Badge key={`=${d.host}:${d.port}`} tone="neutral">
                        {d.host}:{d.port}
                      </Badge>
                    ))}
                  </div>
                </div>
              ) : null}

              {diffPreview.removed.length > 0 ? (
                <div className="space-y-1">
                  <p className="text-[11px] font-semibold text-[var(--rose-ink)]">
                    {locale === "fr" ? "Destinations retirées" : "Removed destinations"}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {diffPreview.removed.map((d) => (
                      <Badge key={`-${d.host}:${d.port}`} tone="rose">
                        − {d.host}:{d.port}
                      </Badge>
                    ))}
                  </div>
                </div>
              ) : null}

              {effectiveDestinations.length === 0 ? (
                <p className="text-[var(--ink-secondary)]">
                  {locale === "fr"
                    ? "Aucune destination externe : tout trafic réseau sortant reste bloqué."
                    : "Zero external destinations: all outbound network traffic remains blocked."}
                </p>
              ) : null}
            </div>

            <p className="text-xs text-[var(--ink-muted)]">
              {locale === "fr"
                ? "Trafic sortant vérifié hors de la session, journalisé avant application et révocable à tout moment."
                : "Outbound traffic is verified outside the session, audited before taking effect, and revocable at any time."}
            </p>
          </div>
        ) : null}
      </div>
    </NativeDialog>
  );
}
