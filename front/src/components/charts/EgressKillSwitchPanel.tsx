import { memo } from "react";
import { ShieldAlert, ShieldOff, GlobeLock, KeyRound } from "lucide-react";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { GuardTelemetry } from "../../guard-telemetry-model.ts";
import { humanGuardScopeLabel, stripBidiControls } from "../../human-display.ts";
import { useI18n } from "../../i18n/index.tsx";
import { RelativeTime } from "../../ui/RelativeTime.tsx";
import { Badge } from "../../ui/Badge.tsx";

export const EgressKillSwitchPanel = memo(function EgressKillSwitchPanel({
  telemetry,
}: {
  telemetry: GuardTelemetry;
}) {
  const { t, locale } = useI18n();
  const numTag = locale === "fr" ? "fr-FR" : "en-US";
  const chartData = [
    { name: t("egressAllowed"), value: telemetry.egress.allowed_count, fill: "var(--emerald-solid)" },
    { name: t("egressBlocked"), value: telemetry.egress.blocked_count, fill: "var(--rose-solid)" },
    { name: t("activeKillSwitches"), value: telemetry.kill_switches.active_count, fill: "var(--amber-solid)" },
  ];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--ink-muted)]">
            <GlobeLock className="h-3.5 w-3.5 text-[var(--rose-solid)]" aria-hidden="true" />
            <span>{t("egressBlocked")}</span>
          </div>
          <p className="mt-1.5 text-xl font-semibold text-[var(--ink)] tabular-nums">
            {telemetry.egress.blocked_count.toLocaleString(numTag)}
          </p>
        </div>
        <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--ink-muted)]">
            <ShieldAlert className="h-3.5 w-3.5 text-[var(--emerald-solid)]" aria-hidden="true" />
            <span>{t("egressAllowed")}</span>
          </div>
          <p className="mt-1.5 text-xl font-semibold text-[var(--ink)] tabular-nums">
            {telemetry.egress.allowed_count.toLocaleString(numTag)}
          </p>
        </div>
        <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--ink-muted)]">
            <ShieldOff className="h-3.5 w-3.5 text-[var(--amber-solid)]" aria-hidden="true" />
            <span>{t("activeKillSwitches")}</span>
          </div>
          <p className="mt-1.5 text-xl font-semibold text-[var(--ink)] tabular-nums">
            {telemetry.kill_switches.active_count.toLocaleString(numTag)}
          </p>
        </div>
        <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--ink-muted)]">
            <KeyRound className="h-3.5 w-3.5 text-[var(--indigo-solid)]" aria-hidden="true" />
            <span>{t("activeEgressGrants")}</span>
          </div>
          <p className="mt-1.5 text-xl font-semibold text-[var(--ink)] tabular-nums">
            {telemetry.egress.active_grants.toLocaleString(numTag)}
          </p>
        </div>
      </div>

      <div className="h-32 w-full" role="img" aria-label={t("egressKillSwitchTitle")}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chartData} layout="vertical" margin={{ top: 0, right: 16, left: 10, bottom: 0 }}>
            <XAxis type="number" allowDecimals={false} hide />
            <YAxis type="category" dataKey="name" width={130} tickLine={false} axisLine={false} />
            <Tooltip
              content={({ active, payload }) => {
                if (!active || !payload?.length) return null;
                const row = payload[0];
                const num = typeof row?.value === "number" ? row.value.toLocaleString(numTag) : row?.value;
                return (
                  <div className="rounded-lg border border-[var(--border-strong)] bg-[var(--surface-raised)] px-2.5 py-1.5 text-xs shadow-[var(--shadow-sm)]">
                    <span className="font-medium text-[var(--ink)]">{row?.name}: </span>
                    <strong className="tabular-nums">{num}</strong>
                  </div>
                );
              }}
            />
            <Bar dataKey="value" radius={[0, 6, 6, 0]} barSize={16} isAnimationActive={false}>
              {chartData.map((entry) => (
                <Cell key={entry.name} fill={entry.fill} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>

      {telemetry.kill_switches.recent.length > 0 ? (
        <ul className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          {telemetry.kill_switches.recent.slice(0, 3).map((rev) => (
            <li key={rev.revocation_id} className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
              <div className="min-w-0">
                <p className="font-medium text-[var(--ink)] truncate">{humanGuardScopeLabel(rev.subject_label, locale)}</p>
                <p className="text-[var(--ink-muted)] truncate">
                  <span data-audit-user-text="true">{stripBidiControls(rev.reason)}</span> ·{" "}
                  {humanGuardScopeLabel(rev.actor_display_name, locale)}
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <Badge tone={rev.active ? "rose" : "neutral"}>{rev.active ? t("active") : t("closed")}</Badge>
                <RelativeTime iso={rev.revoked_at} className="text-[var(--ink-muted)]" />
              </div>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
});
