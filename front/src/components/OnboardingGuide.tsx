import { CheckCircle2, GlobeLock, Play, ShieldCheck, Sparkles, X } from "lucide-react";
import { Card } from "../ui/Card.tsx";
import { Button } from "../ui/Button.tsx";
import { Badge } from "../ui/Badge.tsx";
import { useI18n } from "../i18n/index.tsx";
import { cn } from "../ui/cn.ts";

export function OnboardingGuide({
  systemHealthy,
  hasEgressRules,
  canManageEgress,
  onOpenHealth,
  onOpenEgressWizard,
  onOpenSimulator,
  onOpenSessions,
  onDismiss,
}: {
  systemHealthy: boolean;
  hasEgressRules: boolean;
  canManageEgress: boolean;
  onOpenHealth: () => void;
  onOpenEgressWizard: () => void;
  onOpenSimulator: () => void;
  onOpenSessions: () => void;
  onDismiss: () => void;
}) {
  const { t, locale } = useI18n();

  const steps = [
    {
      id: "health",
      number: "01",
      done: systemHealthy,
      icon: <ShieldCheck className="h-4 w-4" aria-hidden="true" />,
      title: locale === "fr" ? "Santé du système" : "System health",
      desc:
        locale === "fr"
          ? "Vérifiez que la passerelle, l’audit et le mode d’exécution répondent."
          : "Confirm gateway, durable audit, and deployment mode are healthy.",
      cta: locale === "fr" ? "Voir le diagnostic" : "Check health",
      testId: "onboarding-step-health",
      onClick: onOpenHealth,
    },
    {
      id: "network",
      number: "02",
      done: hasEgressRules,
      icon: <GlobeLock className="h-4 w-4" aria-hidden="true" />,
      title: locale === "fr" ? "Profil réseau" : "Network preset",
      desc:
        locale === "fr"
          ? "Choisissez un profil prêt à l’emploi (Strict, Équilibré ou Local)."
          : "Pick a ready-made network preset (Strict, Balanced, or Local only).",
      cta: canManageEgress
        ? locale === "fr"
          ? "Configurer l’accès réseau"
          : "Configure network access"
        : locale === "fr"
          ? "Voir les règles réseau"
          : "View network rules",
      testId: "onboarding-step-egress",
      onClick: onOpenEgressWizard,
    },
    {
      id: "try",
      number: "03",
      done: false,
      icon: <Play className="h-4 w-4" aria-hidden="true" />,
      title: locale === "fr" ? "Tester ou démarrer" : "Test or launch",
      desc:
        locale === "fr"
          ? "Simulez une action en 1 clic ou lancez une session isolée."
          : "Run a 1-click action dry-run or launch an isolated session.",
      cta: t("simulateActionCta"),
      secondaryCta: locale === "fr" ? "Ouvrir Sessions" : "Open Sessions",
      testId: "onboarding-step-simulate",
      onClick: onOpenSimulator,
      onSecondaryClick: onOpenSessions,
    },
  ];

  return (
    <Card
      data-testid="onboarding-guide"
      className="border-[var(--border-strong)] bg-[var(--surface)] p-5 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-[var(--accent)] text-[var(--accent-ink)]">
            <Sparkles className="h-4 w-4" aria-hidden="true" />
          </span>
          <div>
            <h2 className="text-sm font-semibold text-[var(--ink)]">{t("onboardingTitle")}</h2>
            <p className="text-xs text-[var(--ink-secondary)]">
              {locale === "fr"
                ? "Parcours guidé rapide pour sécuriser votre espace en moins de 2 minutes."
                : "Quick guided checklist to verify and configure your workspace in under 2 minutes."}
            </p>
          </div>
        </div>
        <Button
          variant="ghost"
          size="sm"
          onClick={onDismiss}
          data-testid="onboarding-dismiss"
          aria-label={t("onboardingDismiss")}
        >
          <X className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t("onboardingDismiss")}</span>
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {steps.map((step) => (
          <div
            key={step.id}
            className={cn(
              "flex flex-col justify-between gap-3 rounded-xl border p-4 transition-colors",
              step.done
                ? "border-[var(--emerald-border)] bg-[var(--emerald-bg)]/40"
                : "border-[var(--border)] bg-[var(--bg-subtle)]/50",
            )}
          >
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--ink)]">
                  <span className="text-[11px] font-bold text-[var(--ink-muted)] tabular-nums">{step.number}</span>
                  {step.icon}
                  <span>{step.title}</span>
                </span>
                {step.done ? (
                  <Badge tone="emerald">
                    <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                    <span>OK</span>
                  </Badge>
                ) : null}
              </div>
              <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">{step.desc}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant={step.done || step.id === "try" ? "secondary" : "primary"}
                size="sm"
                data-testid={step.testId}
                onClick={step.onClick}
              >
                {step.cta}
              </Button>
              {step.secondaryCta && step.onSecondaryClick ? (
                <Button
                  variant="ghost"
                  size="sm"
                  data-testid="onboarding-step-sessions"
                  onClick={step.onSecondaryClick}
                >
                  {step.secondaryCta}
                </Button>
              ) : null}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}
