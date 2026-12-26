import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, CheckCircle2, Cpu, GlobeLock, Lock, Play, ShieldCheck } from "lucide-react";
import type { HumanApiClient } from "../human-api.ts";
import type { HumanCapabilitiesV1 } from "../capabilities-model.ts";
import {
  DEFAULT_PERSISTENT_HARDENING,
  type PersistentSessionRecordV1,
} from "../persistent-sessions-model.ts";
import { humanPersistentSessionState } from "../human-display.ts";
import { translateControlError } from "../human-messages.ts";
import { useI18n } from "../i18n/index.tsx";
import { NativeDialog } from "../ui/Dialog.tsx";
import { Combobox, type ComboboxOption } from "../ui/Combobox.tsx";
import { RadixSelect } from "../ui/RadixPrimitives.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { useToast } from "../ui/Toast.tsx";
import { cn } from "../ui/cn.ts";

export function PersistentSessionWizardModal({
  open,
  onClose,
  api,
  capabilities,
  onLaunched,
}: {
  open: boolean;
  onClose: () => void;
  api: HumanApiClient;
  capabilities: HumanCapabilitiesV1 | null;
  onLaunched: (record: PersistentSessionRecordV1) => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();

  const imageOptions = useMemo<ComboboxOption[]>(() => {
    const fromServer = capabilities?.catalog.worker_images ?? [];
    if (fromServer.length > 0) {
      return fromServer.map((w) => ({
        value: w.image,
        label: w.label,
        hint: w.image,
        badge:
          w.source === "configured"
            ? locale === "fr"
              ? "Configurée"
              : "Configured"
            : locale === "fr"
              ? "Défaut"
              : "Default",
      }));
    }
    return [
      {
        value: "agentsandbox-unleash-worker:307c3350",
        label: locale === "fr" ? "Worker isolé Unleash" : "Unleash Isolated Worker",
        hint: "agentsandbox-unleash-worker:307c3350",
        badge: locale === "fr" ? "Défaut" : "Default",
      },
      {
        value: "agentsandbox-worker:local",
        label: locale === "fr" ? "Worker standard local" : "Standard Local Worker",
        hint: "agentsandbox-worker:local",
      },
    ];
  }, [capabilities, locale]);

  const providerOptions = useMemo<ComboboxOption[]>(() => {
    const fromServer = capabilities?.catalog.ai_providers ?? [];
    return fromServer.map((p) => ({
      value: p.id,
      label: locale === "fr" ? p.label_fr : p.label_en,
      hint: p.models.length > 0 ? p.models.join(", ") : undefined,
      badge: p.auth_mode === "subscription" ? (locale === "fr" ? "Abonnement" : "Subscription") : p.auth_mode === "api_key" ? "API" : "Local",
    }));
  }, [capabilities, locale]);

  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [imageRef, setImageRef] = useState(imageOptions[0]?.value ?? "agentsandbox-unleash-worker:307c3350");
  const [ttlSecs, setTtlSecs] = useState("3600");
  const [idleSecs, setIdleSecs] = useState("900");
  const [memoryMb, setMemoryMb] = useState("512");
  const [cpuMillis, setCpuMillis] = useState("1000");
  const [pidsLimit, setPidsLimit] = useState("128");
  const [launching, setLaunching] = useState(false);
  const launchingRef = useRef(false);
  const [created, setCreated] = useState<PersistentSessionRecordV1 | null>(null);
  const [error, setError] = useState<string | null>(null);

  const openedCatalog = useRef<string | null>(null);
  useEffect(() => {
    if (!open) {
      openedCatalog.current = null;
      return;
    }
    const catalogKey = JSON.stringify([
      imageOptions.map((option) => option.value).sort(),
      providerOptions.map((option) => option.value).sort(),
    ]);
    if (openedCatalog.current === catalogKey) return;
    openedCatalog.current = catalogKey;
    launchingRef.current = false;
    setStep(1);
    setCreated(null);
    setError(null);
    setImageRef(imageOptions[0]?.value ?? "agentsandbox-unleash-worker:307c3350");
  }, [imageOptions, open, providerOptions]);

  const handleLaunch = async () => {
    if (launchingRef.current || launching || !imageRef.trim()) return;
    launchingRef.current = true;
    setLaunching(true);
    setError(null);
    try {
      const ttl = Number(ttlSecs);
      const idle = Math.min(Number(idleSecs), ttl);
      const record = await api.createPersistentSession({
        image_ref: imageRef.trim(),
        hardening: {
          ...DEFAULT_PERSISTENT_HARDENING,
          memory_mb: Number(memoryMb),
          cpus_millicores: Number(cpuMillis),
          pids_limit: Number(pidsLimit),
        },
        egress: { mode: "none" },
        absolute_ttl_secs: ttl,
        idle_timeout_secs: idle,
      });
      setCreated(record);
      setStep(3);
      toast.success(
        locale === "fr"
          ? "Session isolée lancée et enregistrée dans l’audit."
          : "Isolated session launched and recorded in audit.",
      );
      onLaunched(record);
    } catch (err) {
      const msg =
        locale === "fr"
          ? translateControlError(err)
          : err instanceof Error
            ? err.message
            : t("unavailable");
      // UX-17/UX-18: Surface localized modal errors inline via role="alert" inside <dialog>.
      setError(msg);
    } finally {
      launchingRef.current = false;
      setLaunching(false);
    }
  };

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      title={t("newPersistentSession")}
      subtitle={
        locale === "fr"
          ? "Conteneur confiné sans secret, réseau coupé par défaut et arrêt d’urgence instantané."
          : "Zero-secret confined container, default-deny network, and instant emergency stop."
      }
      className="max-w-xl"
      dataTestId="persistent-session-wizard"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={launching}>
            {created ? t("close") : t("cancel")}
          </Button>
          {step === 2 && !created ? (
            <Button variant="secondary" onClick={() => setStep(1)} disabled={launching}>
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("back")}</span>
            </Button>
          ) : null}
          {step === 1 ? (
            <Button
              variant="primary"
              disabled={!imageRef.trim()}
              onClick={() => setStep(2)}
              data-testid="ps-wizard-next-btn"
            >
              <span>{t("next")}</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Button>
          ) : step === 2 && !created ? (
            <Button
              variant="accent"
              loading={launching}
              onClick={() => void handleLaunch()}
              data-testid="ps-wizard-launch-btn"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{locale === "fr" ? "Lancer la session isolée" : "Launch isolated session"}</span>
            </Button>
          ) : null}
        </>
      }
    >
      <div className="space-y-5">
        {/* Stepper */}
        <ol className="grid grid-cols-3 gap-2">
          {[
            { num: 1, label: locale === "fr" ? "1. Image & profil" : "1. Image & profile" },
            { num: 2, label: locale === "fr" ? "2. Confinement" : "2. Hardening" },
            { num: 3, label: locale === "fr" ? "3. Active" : "3. Running" },
          ].map((st) => (
            <li
              key={st.num}
              aria-current={step === st.num ? "step" : undefined}
              className={cn(
                "rounded-xl border px-3 py-2 text-center text-xs font-medium",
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

        {step === 1 ? (
          <div className="space-y-4" data-testid="ps-wizard-step-1">
            <div className="space-y-1.5">
              <span className="block text-xs font-semibold text-[var(--ink)]">
                {locale === "fr" ? "Image du worker" : "Worker image"}
              </span>
              <Combobox
                value={imageRef}
                onChange={setImageRef}
                options={imageOptions}
                allowCustom
                placeholder={locale === "fr" ? "Choisir une image…" : "Select an image…"}
                ariaLabel={locale === "fr" ? "Image du worker" : "Worker image"}
                dataTestId="ps-wizard-image-combobox"
              />
            </div>

            {providerOptions.length > 0 ? (
              <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] px-3.5 py-2.5 text-xs text-[var(--ink-secondary)]">
                <p className="font-semibold text-[var(--ink)]">
                  {locale === "fr"
                    ? "Confinement zéro-secret actif"
                    : "Zero-secret confinement active"}
                </p>
                <p className="mt-0.5 text-[var(--ink-muted)]">
                  {locale === "fr"
                    ? "Aucun secret fournisseur n’est injecté dans le conteneur isolé ; les appels IA passent exclusivement par le relais contrôlé."
                    : "No provider credentials are injected into the isolated container; AI requests flow strictly through the controlled relay."}
                </p>
              </div>
            ) : null}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <span className="block text-xs font-semibold text-[var(--ink)]">
                  {locale === "fr" ? "Durée maximale" : "Maximum duration"}
                </span>
                <RadixSelect
                  value={ttlSecs}
                  onValueChange={setTtlSecs}
                  placeholder="1 h"
                  ariaLabel={locale === "fr" ? "Durée maximale" : "Maximum duration"}
                  className="w-full h-10"
                  options={[
                    { value: "1800", label: locale === "fr" ? "30 minutes" : "30 minutes" },
                    { value: "3600", label: locale === "fr" ? "1 heure" : "1 hour" },
                    { value: "14400", label: locale === "fr" ? "4 heures" : "4 hours" },
                  ]}
                />
              </div>
              <div className="space-y-1.5">
                <span className="block text-xs font-semibold text-[var(--ink)]">
                  {locale === "fr" ? "Délai d’inactivité" : "Idle timeout"}
                </span>
                <RadixSelect
                  value={idleSecs}
                  onValueChange={setIdleSecs}
                  placeholder="15 min"
                  ariaLabel={locale === "fr" ? "Délai d’inactivité" : "Idle timeout"}
                  className="w-full h-10"
                  options={[
                    { value: "600", label: "10 min" },
                    { value: "900", label: "15 min" },
                    { value: "1800", label: "30 min" },
                  ]}
                />
              </div>
            </div>
          </div>
        ) : null}

        {step === 2 ? (
          <div className="space-y-4" data-testid="ps-wizard-step-2">
            {/* Non-negotiable Confinement Summary */}
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 text-xs">
              <div className="flex items-start gap-2.5 rounded-xl border border-[var(--emerald-border)] bg-[var(--emerald-bg)]/50 p-3">
                <ShieldCheck className="h-4 w-4 text-[var(--emerald-solid)] shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <p className="font-semibold text-[var(--ink)]">Zero-Secret</p>
                  <p className="text-[var(--ink-secondary)]">
                    {locale === "fr" ? "Aucun jeton humain ni secret du contrôle monté." : "No human token or control secret mounted."}
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-2.5 rounded-xl border border-[var(--emerald-border)] bg-[var(--emerald-bg)]/50 p-3">
                <Lock className="h-4 w-4 text-[var(--emerald-solid)] shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <p className="font-semibold text-[var(--ink)]">
                    {locale === "fr" ? "Système en lecture seule" : "Read-only root FS"}
                  </p>
                  <p className="text-[var(--ink-secondary)]">
                    {locale === "fr" ? "Non-root (UID 1000) · toutes capacités retirées." : "Non-root (UID 1000) · all capabilities dropped."}
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-2.5 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/60 p-3 sm:col-span-2">
                <GlobeLock className="h-4 w-4 text-[var(--indigo-solid)] shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <p className="font-semibold text-[var(--ink)]">
                    {locale === "fr" ? "Réseau coupé par défaut" : "Network isolated by default"}
                  </p>
                  <p className="text-[var(--ink-secondary)]">
                    {locale === "fr"
                      ? "Aucun accès Internet direct. Les sorties autorisées restent gouvernées par Accès réseau."
                      : "No direct Internet access. Outbound access remains governed by Network Access."}
                  </p>
                </div>
              </div>
            </div>

            {/* Bounded Quotas */}
            <div className="grid grid-cols-3 gap-2.5">
              <div className="space-y-1">
                <span className="flex items-center gap-1 text-[11px] font-semibold text-[var(--ink-secondary)]">
                  <Cpu className="h-3 w-3" aria-hidden="true" /> CPU
                </span>
                <RadixSelect
                  value={cpuMillis}
                  onValueChange={setCpuMillis}
                  placeholder="1 vCPU"
                  ariaLabel="CPU"
                  className="w-full h-9 text-xs"
                  options={[
                    { value: "500", label: locale === "fr" ? "0,5 vCPU" : "0.5 vCPU" },
                    { value: "1000", label: "1 vCPU" },
                    { value: "2000", label: "2 vCPU" },
                  ]}
                />
              </div>
              <div className="space-y-1">
                <span className="block text-[11px] font-semibold text-[var(--ink-secondary)]">RAM</span>
                <RadixSelect
                  value={memoryMb}
                  onValueChange={setMemoryMb}
                  placeholder={locale === "fr" ? "512 Mio" : "512 MiB"}
                  ariaLabel="RAM"
                  className="w-full h-9 text-xs"
                  options={[
                    { value: "256", label: locale === "fr" ? "256 Mio" : "256 MiB" },
                    { value: "512", label: locale === "fr" ? "512 Mio" : "512 MiB" },
                    { value: "1024", label: locale === "fr" ? "1 Gio" : "1 GiB" },
                  ]}
                />
              </div>
              <div className="space-y-1">
                <span className="block text-[11px] font-semibold text-[var(--ink-secondary)]">PIDs</span>
                <RadixSelect
                  value={pidsLimit}
                  onValueChange={setPidsLimit}
                  placeholder="128"
                  ariaLabel="PIDs"
                  className="w-full h-9 text-xs"
                  options={[
                    { value: "64", label: "64" },
                    { value: "128", label: "128" },
                    { value: "256", label: "256" },
                  ]}
                />
              </div>
            </div>

            {error ? (
              <div
                role="alert"
                data-testid="ps-wizard-inline-error"
                className="rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-3.5 py-2.5 text-xs text-[var(--rose-ink)]"
              >
                {error}
              </div>
            ) : null}
          </div>
        ) : null}

        {step === 3 && created ? (
          <div
            data-testid="ps-wizard-step-3"
            className="rounded-2xl border border-[var(--emerald-border)] bg-[var(--emerald-bg)] p-4 space-y-2.5 text-xs text-[var(--emerald-ink)]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2 text-sm font-semibold">
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                <span>{locale === "fr" ? "Session isolée prête" : "Isolated session ready"}</span>
              </span>
              <Badge tone="emerald" dot>
                {humanPersistentSessionState(created.state, locale)}
              </Badge>
            </div>
            <p className="text-[var(--ink-secondary)]">
              {created.image_ref} · {created.hardening.cpus_millicores} mCPU · {created.hardening.memory_mb} {locale === "fr" ? "Mio" : "MiB"} RAM
            </p>
          </div>
        ) : null}
      </div>
    </NativeDialog>
  );
}
