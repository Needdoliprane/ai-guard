import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cpu,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import { HumanApiError } from "../human-api.ts";
import type {
  ActionKindOptionV1,
  HumanCapabilitiesV1,
  PolicyExplanationResultV1,
  PolicySimulationResultV1,
} from "../capabilities-model.ts";
import { humanHostCategoryLabel, humanSimulationLayerLabel } from "../human-display.ts";
import { translateControlError } from "../human-messages.ts";
import { useI18n } from "../i18n/index.tsx";
import { NativeDialog } from "../ui/Dialog.tsx";
import { Combobox, type ComboboxOption } from "../ui/Combobox.tsx";
import { Badge, type BadgeTone } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { RadixSelect } from "../ui/RadixPrimitives.tsx";
import { cn } from "../ui/cn.ts";

const FALLBACK_ACTION_KINDS: readonly ActionKindOptionV1[] = [
  {
    id: "network_connect",
    aliases: ["network_egress"],
    label_fr: "Connexion réseau sortante",
    label_en: "Outbound network connection",
    target_kind: "host_port",
    example_target: "api.github.com:443",
  },
  {
    id: "local_read",
    aliases: ["file_read"],
    label_fr: "Lecture de fichier",
    label_en: "File read",
    target_kind: "path",
    example_target: "/workspace/README.md",
  },
  {
    id: "local_write",
    aliases: ["file_write"],
    label_fr: "Écriture de fichier",
    label_en: "File write",
    target_kind: "path",
    example_target: "/workspace/src/app.ts",
  },
  {
    id: "process_exec",
    aliases: ["shell_exec"],
    label_fr: "Exécution de commande",
    label_en: "Command execution",
    target_kind: "command",
    example_target: "cargo test",
  },
  {
    id: "git_remote",
    aliases: ["git_push"],
    label_fr: "Push / opération Git distante",
    label_en: "Remote Git push / fetch",
    target_kind: "git_ref",
    example_target: "origin/main",
  },
  {
    id: "secret_access",
    aliases: [],
    label_fr: "Accès à un secret",
    label_en: "Secret access",
    target_kind: "path",
    example_target: ".env",
  },
];

function verdictTone(verdict: PolicySimulationResultV1["verdict"]): BadgeTone {
  if (verdict === "allow") return "emerald";
  if (verdict === "require_approval") return "amber";
  return "rose";
}

function checkTone(outcome: PolicySimulationResultV1["checks"][number]["outcome"]): BadgeTone {
  if (outcome === "pass") return "emerald";
  if (outcome === "deny") return "rose";
  if (outcome === "require_approval" || outcome === "warn") return "amber";
  return "neutral";
}

export function ActionSimulatorModal({
  open,
  onClose,
  api,
  capabilities,
  onOpenEgressWithHosts,
}: {
  open: boolean;
  onClose: () => void;
  api: HumanApiClient;
  capabilities: HumanCapabilitiesV1 | null;
  onOpenEgressWithHosts?: (hosts: { host: string; port: number; protocol: "https" | "http" | "tcp" }[]) => void;
}) {
  const { t, locale } = useI18n();
  const actionKinds = useMemo(
    () => (capabilities?.catalog.action_kinds.length ? capabilities.catalog.action_kinds : FALLBACK_ACTION_KINDS),
    [capabilities],
  );
  const knownHosts = useMemo(() => capabilities?.catalog.known_hosts ?? [], [capabilities]);

  const [actionKind, setActionKind] = useState("network_connect");
  const [target, setTarget] = useState("api.github.com:443");
  const [isolationMode, setIsolationMode] = useState<"strict" | "standard">("strict");
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<PolicySimulationResultV1 | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [explaining, setExplaining] = useState(false);
  const [explanation, setExplanation] = useState<PolicyExplanationResultV1 | null>(null);
  const [explainError, setExplainError] = useState<string | null>(null);
  const runningRef = useRef(false);
  const explainingRef = useRef(false);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setExplainError(null);
  }, [open]);

  const actionOptions = useMemo<ComboboxOption[]>(
    () =>
      actionKinds.map((ak) => ({
        value: ak.id,
        label: locale === "fr" ? ak.label_fr : ak.label_en,
        hint: ak.example_target,
        keywords: ak.aliases.join(" "),
      })),
    [actionKinds, locale],
  );

  const selectedActionDef = useMemo(
    () => actionKinds.find((a) => a.id === actionKind) ?? actionKinds[0],
    [actionKind, actionKinds],
  );

  const isNetworkAction =
    selectedActionDef?.target_kind === "host_port" ||
    actionKind === "network_connect" ||
    actionKind === "network_egress";

  const hostOptions = useMemo<ComboboxOption[]>(
    () =>
      knownHosts.map((h) => ({
        value: `${h.host}:${h.port}`,
        label: `${h.host}:${h.port}`,
        hint: locale === "fr" ? h.label_fr : h.label_en,
        badge: humanHostCategoryLabel(h.category, locale),
        keywords: `${h.host} ${h.category}`,
      })),
    [knownHosts, locale],
  );

  const handleActionChange = (nextId: string) => {
    setActionKind(nextId);
    const matched = actionKinds.find((a) => a.id === nextId);
    if (matched) {
      setTarget(matched.example_target);
    }
    setResult(null);
    setExplanation(null);
    setError(null);
    setExplainError(null);
  };

  const handleSimulate = async () => {
    if (running || runningRef.current) return;
    const cleanTarget = target.trim();
    if (!cleanTarget) {
      setError(
        locale === "fr"
          ? "Saisissez ou sélectionnez une cible avant de simuler."
          : "Select or enter a target before running the simulation.",
      );
      return;
    }
    runningRef.current = true;
    setRunning(true);
    setError(null);
    setExplanation(null);
    setExplainError(null);
    try {
      const sim = await api.simulatePolicy({
        kind: "action",
        action_kind: actionKind,
        target: cleanTarget,
        isolation_mode: isolationMode,
      });
      setResult(sim);
    } catch (err) {
      setResult(null);
      if (err instanceof HumanApiError && err.code === "secret_rejected") {
        setError(
          locale === "fr"
            ? "Secret ou jeton détecté : retiré pour votre sécurité (politique zéro-secret)."
            : "Secret or token detected and blocked (zero-secret policy).",
        );
      } else {
        setError(locale === "fr" ? translateControlError(err) : err instanceof Error ? err.message : t("unavailable"));
      }
    } finally {
      runningRef.current = false;
      setRunning(false);
    }
  };

  const handleOptInExplain = async () => {
    if (!result || explaining || explainingRef.current) return;
    explainingRef.current = true;
    setExplaining(true);
    setExplainError(null);
    try {
      const res = await api.explainPolicy({
        locale,
        mode: "action_denial",
        error_code: result.reason_code,
        error_message: locale === "fr" ? result.summary_fr : result.summary_en,
        action_kind: actionKind,
        target: target.trim(),
      });
      setExplanation(res);
    } catch (err) {
      setExplainError(locale === "fr" ? translateControlError(err) : err instanceof Error ? err.message : t("unavailable"));
    } finally {
      explainingRef.current = false;
      setExplaining(false);
    }
  };

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      title={t("simulateActionTitle")}
      subtitle={t("simulateActionSub")}
      className="max-w-2xl"
      dataTestId="action-simulator-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={running}>
            {t("close")}
          </Button>
          <Button
            variant="accent"
            loading={running}
            onClick={() => void handleSimulate()}
            data-testid="simulator-run-btn"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("simulateRun")}</span>
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <span className="block text-xs font-semibold text-[var(--ink)]">
              {locale === "fr" ? "Type d’action" : "Action type"}
            </span>
            <Combobox
              value={actionKind}
              onChange={handleActionChange}
              options={actionOptions}
              placeholder={locale === "fr" ? "Choisir une action…" : "Select an action…"}
              ariaLabel={locale === "fr" ? "Type d’action" : "Action type"}
              dataTestId="simulator-action-kind"
            />
          </div>

          <div className="space-y-1.5">
            <span className="block text-xs font-semibold text-[var(--ink)]">
              {locale === "fr" ? "Niveau de confinement" : "Isolation level"}
            </span>
            <RadixSelect
              value={isolationMode}
              onValueChange={(v) => setIsolationMode(v as "strict" | "standard")}
              placeholder="Strict"
              ariaLabel={locale === "fr" ? "Niveau de confinement" : "Isolation level"}
              className="w-full h-10"
              options={[
                { value: "strict", label: locale === "fr" ? "Strict (recommandé)" : "Strict (recommended)" },
                { value: "standard", label: "Standard" },
              ]}
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="simulator-target-input" className="block text-xs font-semibold text-[var(--ink)]">
            {locale === "fr" ? "Cible à vérifier" : "Target to verify"}
          </label>
          {isNetworkAction && hostOptions.length > 0 ? (
            <Combobox
              value={target}
              onChange={(val) => {
                setTarget(val);
                setResult(null);
                setExplanation(null);
              }}
              options={hostOptions}
              allowCustom
              placeholder="api.github.com:443"
              searchPlaceholder={
                locale === "fr" ? "Choisir un domaine connu ou saisir un hôte…" : "Pick a known host or type a custom host…"
              }
              ariaLabel={locale === "fr" ? "Cible réseau à vérifier" : "Network target to verify"}
              dataTestId="simulator-target-combobox"
            />
          ) : (
            <input
              id="simulator-target-input"
              type="text"
              value={target}
              onChange={(e) => {
                setTarget(e.target.value);
                setResult(null);
                setExplanation(null);
              }}
              autoComplete="off"
              spellCheck={false}
              data-testid="simulator-target-input"
              placeholder={selectedActionDef?.example_target ?? "/workspace/README.md"}
              className="h-10 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
            />
          )}
        </div>

        {error ? (
          <div
            role="alert"
            data-testid="simulator-error"
            className="flex items-start gap-2.5 rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-4 py-3 text-xs text-[var(--rose-ink)]"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{error}</span>
          </div>
        ) : null}

        {result ? (
          <div className="space-y-4" data-testid="simulator-result">
            {/* Big Clear Verdict Banner */}
            <div
              className={cn(
                "rounded-2xl border p-4 space-y-2",
                result.verdict === "allow"
                  ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]"
                  : result.verdict === "require_approval"
                    ? "border-[var(--amber-border)] bg-[var(--amber-bg)] text-[var(--amber-ink)]"
                    : "border-[var(--rose-border)] bg-[var(--rose-bg)] text-[var(--rose-ink)]",
              )}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-sm font-semibold">
                  {result.verdict === "allow" ? (
                    <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
                  ) : result.verdict === "require_approval" ? (
                    <ShieldAlert className="h-5 w-5" aria-hidden="true" />
                  ) : (
                    <XCircle className="h-5 w-5" aria-hidden="true" />
                  )}
                  <span>
                    {result.verdict === "allow"
                      ? locale === "fr"
                        ? "Action autorisée"
                        : "Action allowed"
                      : result.verdict === "require_approval"
                        ? t("requireApproval")
                        : locale === "fr"
                          ? "Action bloquée"
                          : "Action denied"}
                  </span>
                </span>
                <Badge tone={verdictTone(result.verdict)}>
                  {locale === "fr" ? "Simulation sans effet" : "Dry run · no effect"}
                </Badge>
              </div>
              <p className="text-xs leading-relaxed">
                {locale === "fr" ? result.summary_fr : result.summary_en}
              </p>
            </div>

            {/* Layer-by-Layer Checks */}
            {result.checks.length > 0 ? (
              <div className="space-y-2">
                <p className="text-xs font-semibold text-[var(--ink-secondary)]">
                  {locale === "fr" ? "Contrôles évalués" : "Evaluated controls"}
                </p>
                <ul className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
                  {result.checks.map((chk, idx) => (
                    <li key={`${chk.layer}-${idx}`} className="flex items-start justify-between gap-3 px-3.5 py-2.5 text-xs">
                      <div className="min-w-0">
                        <p className="font-semibold text-[var(--ink)]">
                          {humanSimulationLayerLabel(chk.layer, locale)}
                        </p>
                        <p className="text-[var(--ink-secondary)]">
                          {locale === "fr" ? chk.message_fr : chk.message_en}
                        </p>
                      </div>
                      <Badge tone={checkTone(chk.outcome)} className="shrink-0">
                        {chk.outcome === "pass"
                          ? "OK"
                          : chk.outcome === "deny"
                            ? t("verdictDenySingle")
                            : chk.outcome === "require_approval"
                              ? t("requireApproval")
                              : chk.outcome === "warn"
                                ? locale === "fr"
                                  ? "Alerte"
                                  : "Warning"
                                : "—"}
                      </Badge>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {/* Explicit Opt-in AI Explain/Fix CTA when blocked or approval-gated */}
            {result.verdict !== "allow" ? (
              <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/60 p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[var(--ink-secondary)]">
                    {locale === "fr"
                      ? "Besoin d’aide pour comprendre ce blocage ou préparer une correction sûre ?"
                      : "Need help understanding this block or preparing a safe fix?"}
                  </span>
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={explaining}
                    onClick={() => void handleOptInExplain()}
                    data-testid="simulator-ai-explain-btn"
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
                    data-testid="simulator-ai-result"
                    className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-4 space-y-3 text-xs"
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
                      <Badge tone={explanation.server_validation.valid ? "emerald" : "amber"} dot>
                        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        <span>
                          {explanation.server_validation.valid ? t("aiServerValidated") : t("aiServerInvalid")}
                        </span>
                      </Badge>
                    </div>

                    <p className="text-[var(--ink)] leading-relaxed">
                      {locale === "fr" ? explanation.explanation_fr : explanation.explanation_en}
                    </p>

                    {explanation.root_causes.length > 0 ? (
                      <ul className="list-disc pl-4 space-y-1 text-[var(--ink-secondary)]">
                        {explanation.root_causes.map((rc, i) => (
                          <li key={`${rc.code}-${i}`}>{locale === "fr" ? rc.message_fr : rc.message_en}</li>
                        ))}
                      </ul>
                    ) : null}

                    {explanation.proposed_destinations.length > 0 &&
                    explanation.server_validation.valid &&
                    onOpenEgressWithHosts ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-3">
                        <span className="text-[11px] text-[var(--ink-muted)]">{t("aiNoAutoApplyNote")}</span>
                        <Button
                          variant="accent"
                          size="sm"
                          data-testid="simulator-apply-to-egress-btn"
                          onClick={() => {
                            onClose();
                            onOpenEgressWithHosts(explanation.proposed_destinations);
                          }}
                        >
                          {t("aiApplyProposal")}
                        </Button>
                      </div>
                    ) : (
                      <p className="text-[11px] text-[var(--ink-muted)]">{t("aiNoAutoApplyNote")}</p>
                    )}
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </NativeDialog>
  );
}
