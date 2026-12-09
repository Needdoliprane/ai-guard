import { useEffect, useState } from "react";
import { ArrowRight, Building2, RefreshCw, Shield, UserCheck } from "lucide-react";
import type { HumanContext, HumanIdentity } from "../human-model.ts";
import { formatCount, formatDurationSeconds, humanTenantName, isOpaqueMachineId } from "../human-display.ts";
import { Card } from "../ui/Card.tsx";
import { Badge } from "../ui/Badge.tsx";
import { Button } from "../ui/Button.tsx";
import { EmptyState } from "../ui/EmptyState.tsx";
import { TechDetailsButton } from "../ui/TechDetailsDrawer.tsx";
import { useI18n } from "../i18n/index.tsx";

export function ContextsView({
  identity,
  activeContextId,
  loading,
  onSelect,
  onRefreshIdentity,
}: {
  identity: HumanIdentity;
  activeContextId: string | null;
  loading: boolean;
  onSelect: (context: HumanContext) => void;
  onRefreshIdentity: () => void;
}) {
  const { t, locale } = useI18n();
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 5000);
    return () => clearInterval(id);
  }, []);

  if (identity.contexts.length === 0) {
    return (
      <EmptyState
        icon={<Shield className="h-6 w-6" />}
        title={t("noContextsTitle")}
        description={t("noContextsDesc")}
        action={
          <Button variant="secondary" onClick={onRefreshIdentity} loading={loading}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            {t("rereadAccess")}
          </Button>
        }
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[var(--ink)]">
            {t("chooseWorkspace")}
          </h1>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">
            {identity.display_name} · {t("chooseWorkspaceSub")}
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={onRefreshIdentity} loading={loading} data-testid="context-refresh-btn">
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          {t("rereadAccess")}
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {identity.contexts.map((ctx) => {
          const isAdmin = ctx.mode === "administration";
          const isActive = ctx.id === activeContextId;
          const remSec = Math.max(0, Math.floor((Date.parse(ctx.expires_at) - now) / 1000));
          const expired = remSec <= 0;
          const tenantLabel = humanTenantName(ctx, locale);

          return (
            <Card key={ctx.id} data-testid={`context-card-${ctx.mode}`} className="p-5 flex flex-col justify-between gap-5">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[var(--bg-subtle)] text-[var(--ink)] border border-[var(--border)]">
                      {isAdmin ? (
                        <Shield className="h-5 w-5" aria-hidden="true" />
                      ) : (
                        <UserCheck className="h-5 w-5" aria-hidden="true" />
                      )}
                    </span>
                    <div className="min-w-0">
                      <h2 className="text-base font-semibold text-[var(--ink)] truncate">{tenantLabel}</h2>
                      <p className="flex items-center gap-1.5 text-xs text-[var(--ink-muted)]">
                        <Building2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {t("organization")}
                          {!isOpaqueMachineId(ctx.organization_scope) ? ` · ${ctx.organization_scope}` : ""}
                        </span>
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <Badge tone={isAdmin ? "indigo" : "neutral"}>
                      {isAdmin ? t("adminMode") : t("personalMode")}
                    </Badge>
                    {isActive ? <Badge tone="accent">{t("activeWorkspace")}</Badge> : null}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--ink-muted)]">
                  <span>
                    {expired ? (
                      <span className="text-[var(--rose-ink)] font-medium">{t("expired")}</span>
                    ) : (
                      <>
                        {t("expiresIn")}{" "}
                        <strong className="text-[var(--ink-secondary)] tabular-nums">
                          {formatDurationSeconds(remSec, locale)}
                        </strong>
                      </>
                    )}
                  </span>
                  <span>
                    {formatCount(ctx.capabilities.length, locale, {
                      fr: ["capacité", "capacités"],
                      en: ["capability", "capabilities"],
                    })}
                  </span>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 pt-2 border-t border-[var(--border)]">
                <TechDetailsButton
                  label={t("techDetailsShort")}
                  entries={[
                    { label: "Tenant ID", value: ctx.tenant_id },
                    { label: "Organization Scope", value: ctx.organization_scope },
                    { label: "Context ID", value: ctx.id },
                    { label: "Authorization Version", value: ctx.authorization_version },
                    { label: "Membership Revision", value: ctx.membership_revision },
                  ]}
                />
                <Button
                  variant={isAdmin ? "primary" : "accent"}
                  disabled={expired}
                  data-testid={`context-enter-${ctx.mode}`}
                  aria-label={
                    locale === "fr"
                      ? `Ouvrir ${isAdmin ? "administration" : "personnel"} · ${tenantLabel}`
                      : `Open ${isAdmin ? "administration" : "personal"} · ${tenantLabel}`
                  }
                  onClick={() => onSelect(ctx)}
                >
                  <span>{t("enterWorkspace")}</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Button>
              </div>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
