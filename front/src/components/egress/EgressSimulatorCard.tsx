import { useState, type FormEvent } from "react";
import { CheckCircle2, Play, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import type { HumanApiClient } from "../../human-api.ts";
import { HumanSuperseded } from "../../human-api.ts";
import type { EgressSimulateResultV1 } from "../../egress-model.ts";
import { humanEgressOutcome, humanEgressReason } from "../../human-display.ts";
import { validateEgressPortInput, validateEgressTargetInput } from "../../egress-input-validation.ts";
import { translateControlError } from "../../human-messages.ts";
import { useI18n } from "../../i18n/index.tsx";
import { Card } from "../../ui/Card.tsx";
import { Badge } from "../../ui/Badge.tsx";
import { Button } from "../../ui/Button.tsx";
import { TechDetailsButton } from "../../ui/TechDetailsDrawer.tsx";

export function EgressSimulatorCard({
  api,
  sessions,
  result,
  onResult,
}: {
  api: HumanApiClient;
  sessions: { id: string; label: string }[];
  result: EgressSimulateResultV1 | null;
  onResult: (next: EgressSimulateResultV1 | null) => void;
}) {
  const { t, locale } = useI18n();
  const [host, setHost] = useState("");
  const [port, setPort] = useState("443");
  const [protocol, setProtocol] = useState<"https" | "http" | "tcp">("https");
  const [sessionId, setSessionId] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (running) return;
    const hostCheck = validateEgressTargetInput(host, locale);
    if (!hostCheck.valid) {
      onResult(null);
      setError(hostCheck.message);
      return;
    }
    const portCheck = validateEgressPortInput(port, locale);
    if (!portCheck.valid) {
      onResult(null);
      setError(portCheck.message);
      return;
    }

    setRunning(true);
    setError(null);
    try {
      const res = await api.egressSimulate({
        host: hostCheck.normalized,
        port: portCheck.port,
        protocol,
        session_id: sessionId || null,
      });
      onResult(res);
    } catch (err) {
      if (err instanceof HumanSuperseded) return;
      onResult(null);
      setError(
        locale === "fr"
          ? translateControlError(err)
          : err instanceof Error
            ? err.message
            : t("unavailable"),
      );
    } finally {
      setRunning(false);
    }
  };

  const verdictTone =
    result?.verdict === "allow" ? "emerald" : result?.verdict === "review" ? "amber" : "rose";

  return (
    <Card className="p-5 space-y-4" data-testid="egress-live-simulator">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-[var(--ink)]">{t("egressSimTitle")}</h2>
            <Badge tone="neutral">{t("readOnly")}</Badge>
          </div>
          <p className="mt-0.5 text-xs text-[var(--ink-muted)]">{t("egressSimSub")}</p>
        </div>
      </div>

      <form onSubmit={(e) => void handleSubmit(e)} noValidate className="grid grid-cols-1 gap-3 sm:grid-cols-12">
        <label className="sm:col-span-4 space-y-1">
          <span className="block text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
            {t("hostLabel")}
          </span>
          <input
            type="text"
            value={host}
            onChange={(e) => {
              setHost(e.target.value);
              if (error) setError(null);
            }}
            aria-invalid={error !== null}
            aria-describedby={error ? "egress-sim-error-msg" : undefined}
            data-testid="egress-sim-host-input"
            placeholder={t("egressSimHostPlaceholder")}
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
        </label>

        <label className="sm:col-span-2 space-y-1">
          <span className="block text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
            {t("portLabel")}
          </span>
          <input
            type="text"
            inputMode="numeric"
            value={port}
            onChange={(e) => {
              setPort(e.target.value);
              if (error) setError(null);
            }}
            aria-invalid={error !== null}
            aria-describedby={error ? "egress-sim-error-msg" : undefined}
            data-testid="egress-sim-port-input"
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-3 text-sm text-[var(--ink)] tabular-nums"
          />
        </label>

        <label className="sm:col-span-2 space-y-1">
          <span className="block text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
            {t("protocolLabel")}
          </span>
          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as "https" | "http" | "tcp")}
            data-testid="egress-sim-protocol-select"
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-2.5 text-sm text-[var(--ink)]"
          >
            <option value="https">HTTPS</option>
            <option value="http">HTTP</option>
            <option value="tcp">TCP</option>
          </select>
        </label>

        <label className="sm:col-span-2 space-y-1">
          <span className="block text-[11px] font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
            {t("sessionIdLabel")}
          </span>
          <select
            value={sessionId}
            onChange={(e) => setSessionId(e.target.value)}
            data-testid="egress-sim-session-select"
            className="h-9 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] px-2.5 text-sm text-[var(--ink)]"
          >
            <option value="">{t("egressSimAllSessions")}</option>
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}
              </option>
            ))}
          </select>
        </label>

        <div className="sm:col-span-2 flex items-end">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            loading={running}
            data-testid="egress-sim-submit-btn"
            className="h-9 w-full"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("egressSimRunBtn")}</span>
          </Button>
        </div>
      </form>

      {error ? (
        <div
          id="egress-sim-error-msg"
          role="alert"
          data-testid="egress-sim-error"
          className="rounded-xl border border-[var(--rose-border)] bg-[var(--rose-bg)] px-3.5 py-2.5 text-xs text-[var(--rose-ink)]"
        >
          {error}
        </div>
      ) : null}

      {result ? (
        <div
          aria-live="polite"
          data-testid="egress-sim-result"
          className="flex flex-col gap-3 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] p-4 sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {result.verdict === "allow" ? (
                <CheckCircle2 className="h-4 w-4 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
              ) : result.ssrf_blocked ? (
                <ShieldAlert className="h-4 w-4 text-[var(--rose-solid)] shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="h-4 w-4 text-[var(--rose-solid)] shrink-0" aria-hidden="true" />
              )}
              <Badge tone={verdictTone} dot data-testid="egress-sim-verdict-badge">
                {humanEgressOutcome(result.verdict, locale)}
              </Badge>
              <span className="text-sm font-semibold text-[var(--ink)] break-all">
                {result.host}:{result.port}
              </span>
              <Badge tone="neutral">{result.protocol.toUpperCase()}</Badge>
              {result.ssrf_blocked ? (
                <Badge tone="rose" data-testid="egress-sim-ssrf-badge">
                  SSRF
                </Badge>
              ) : null}
            </div>
            <p className="text-xs text-[var(--ink-secondary)]" data-testid="egress-sim-reason">
              {humanEgressReason(result.reason_code, locale)}
            </p>
            <p className="inline-flex items-center gap-1.5 text-[11px] text-[var(--ink-muted)]">
              <ShieldCheck className="h-3.5 w-3.5 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
              <span>{t("egressSimNoMutation")}</span>
            </p>
          </div>

          <div className="shrink-0">
            <TechDetailsButton
              label={t("techDetailsShort")}
              entries={[
                { label: "Reason Code", value: result.reason_code },
                { label: "Matched Policy", value: result.matched_policy_id ?? "none" },
                { label: "Matched Grant", value: result.matched_grant_id ?? "none" },
                { label: "Mutated", value: String(result.mutated) },
                { label: "Read Receipt ID", value: result.read_receipt.request_id },
                { label: "Audit Event ID", value: result.read_receipt.audit_event_id },
              ]}
            />
          </div>
        </div>
      ) : null}
    </Card>
  );
}
