import { type ReactNode } from "react";
import { Clock, ShieldCheck } from "lucide-react";
import { NativeDialog } from "./Dialog.tsx";
import { Badge, type BadgeTone } from "./Badge.tsx";
import { CopyIdButton, TechDetailsInline, type TechDetailEntry } from "./TechDetailsDrawer.tsx";
import { RelativeTime } from "./RelativeTime.tsx";
import { stripBidiControls } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";

export interface InspectionTimelineStep {
  label: string;
  at?: string | null;
  detail?: string;
  tone?: BadgeTone;
}

export interface InspectionSummaryCard {
  who: string;
  what: string;
  decisionLabel: string;
  decisionTone: BadgeTone;
  reason: string;
  timestampIso?: string | null;
  primaryRefId?: string | null;
  extraBadges?: { label: string; tone?: BadgeTone }[];
}

/**
 * Structured Inspection Modal/Drawer ("zero JSON de porc" & zero raw UUID on main facade):
 * - Top human summary card (Who / What / Decision / Reason + semantic badges + discreet "Copier l'ID")
 * - Optional chronological human timeline
 * - Collapsed-by-default "Preuve cryptographique / JSON brut" expert accordion.
 */
export function InspectionDrawer({
  open,
  onClose,
  title,
  subtitle,
  summary,
  timeline,
  children,
  techEntries,
  rawJson,
  dataTestId = "inspection-drawer",
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  summary: InspectionSummaryCard;
  timeline?: InspectionTimelineStep[];
  children?: ReactNode;
  techEntries: TechDetailEntry[];
  rawJson?: unknown;
  dataTestId?: string;
}) {
  const { t, locale } = useI18n();

  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      variant="drawer"
      title={stripBidiControls(title)}
      subtitle={subtitle ? stripBidiControls(subtitle) : undefined}
      dataTestId={dataTestId}
    >
      <div className="space-y-5">
        {/* Top Human Summary Card */}
        <section
          aria-label={locale === "fr" ? "Résumé lisible" : "Human summary"}
          className="rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-4 shadow-[var(--shadow-xs)] space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={summary.decisionTone} dot>
                {stripBidiControls(summary.decisionLabel)}
              </Badge>
              {summary.extraBadges?.map((b, i) => (
                <Badge key={`${b.label}-${i}`} tone={b.tone ?? "neutral"}>
                  {stripBidiControls(b.label)}
                </Badge>
              ))}
            </div>
            {summary.primaryRefId ? (
              <CopyIdButton value={summary.primaryRefId} label={t("copyId")} />
            ) : null}
          </div>

          <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
            <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3">
              <dt className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
                {t("whoLabel")}
              </dt>
              <dd className="mt-1 font-semibold text-[var(--ink)] break-words">{stripBidiControls(summary.who)}</dd>
            </div>
            <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3">
              <dt className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
                {t("whatLabel")}
              </dt>
              <dd className="mt-1 font-semibold text-[var(--ink)] break-words">{stripBidiControls(summary.what)}</dd>
            </div>
            <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)]/50 p-3 sm:col-span-2">
              <dt className="text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
                {t("reasonLabel")}
              </dt>
              <dd data-audit-user-text="true" className="mt-1 text-[var(--ink-secondary)] leading-relaxed break-words">
                {stripBidiControls(summary.reason)}
              </dd>
            </div>
          </dl>

          {summary.timestampIso ? (
            <div className="flex items-center gap-1.5 text-xs text-[var(--ink-muted)]">
              <Clock className="h-3.5 w-3.5" aria-hidden="true" />
              <RelativeTime iso={summary.timestampIso} />
            </div>
          ) : null}
        </section>

        {/* Optional Human Timeline */}
        {timeline && timeline.length > 0 ? (
          <section aria-label={locale === "fr" ? "Chronologie" : "Timeline"} className="space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
              {locale === "fr" ? "Chronologie" : "Timeline"}
            </h3>
            <ol className="space-y-2 border-l-2 border-[var(--border)] pl-4">
              {timeline.map((step, i) => (
                <li key={`${step.label}-${i}`} className="relative space-y-0.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-[var(--ink)]">{stripBidiControls(step.label)}</span>
                    {step.at ? <RelativeTime iso={step.at} className="text-[var(--ink-muted)]" /> : null}
                  </div>
                  {step.detail ? (
                    <p className="text-[var(--ink-secondary)]">{stripBidiControls(step.detail)}</p>
                  ) : null}
                </li>
              ))}
            </ol>
          </section>
        ) : null}

        {children}

        {/* Collapsed-by-default Cryptographic Proof / Raw JSON expert accordion */}
        <div data-testid={`${dataTestId}-crypto-proof`}>
          <TechDetailsInline
            label={t("cryptoProofTab")}
            entries={techEntries}
            rawJson={rawJson}
          />
        </div>

        <p className="flex items-center gap-1.5 text-[11px] text-[var(--ink-muted)]">
          <ShieldCheck className="h-3.5 w-3.5 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
          <span>
            {locale === "fr"
              ? "Identifiants techniques et preuve cryptographique disponibles dans la section repliée ci-dessus."
              : "Technical identifiers and cryptographic proof remain available in the collapsed section above."}
          </span>
        </p>
      </div>
    </NativeDialog>
  );
}
