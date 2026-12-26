import { useEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import {
  BuildIdentityStore,
  identityRows,
  identitySummary,
  type FrontendIdentity,
  type IdentityReading,
  type ServiceIdentities,
} from "../build-identity.ts";
import { FRONTEND_IDENTITY } from "../frontend-version.ts";
import { NativeDialog } from "../ui/Dialog.tsx";
import { Button } from "../ui/Button.tsx";
import { cn } from "../ui/cn.ts";
import { useI18n } from "../i18n/index.tsx";

function dotTone(frontend: FrontendIdentity, reading: IdentityReading): "match" | "mismatch" | "unknown" {
  if (reading.kind !== "available") return "unknown";
  const sameVersion = reading.identity.version === frontend.version;
  const sameId = !frontend.build.id || !reading.identity.build.id || frontend.build.id === reading.identity.build.id;
  const sameRev =
    !frontend.build.revision ||
    !reading.identity.build.revision ||
    frontend.build.revision.toLowerCase() === reading.identity.build.revision.toLowerCase();
  if (!sameVersion || !sameId || !sameRev) return "mismatch";
  return frontend.build.id && reading.identity.build.id ? "match" : "unknown";
}

export function BuildIdentityPill() {
  const { t, locale } = useI18n();
  const storeRef = useRef<BuildIdentityStore | null>(null);
  const [state, setState] = useState<ServiceIdentities>({
    dashboard: { kind: "loading" },
    gateway: { kind: "loading" },
  });
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const store = new BuildIdentityStore();
    storeRef.current = store;
    const unsub = store.subscribe(setState);
    void store.refresh();
    return () => {
      unsub();
      store.close();
    };
  }, []);

  const summary = identitySummary(FRONTEND_IDENTITY, state, locale);
  const rows = identityRows(FRONTEND_IDENTITY, state, locale);
  const dots: ("match" | "mismatch" | "unknown")[] = [
    FRONTEND_IDENTITY.build.id ? "match" : "unknown",
    dotTone(FRONTEND_IDENTITY, state.dashboard),
    dotTone(FRONTEND_IDENTITY, state.gateway),
  ];

  const shortStatus = summary.mismatch
    ? t("buildMismatch")
    : state.dashboard.kind === "loading" || state.gateway.kind === "loading"
      ? t("buildLoading")
      : summary.complete
        ? summary.message
        : t("buildIncomplete");

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="inline-flex items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface)] px-3 py-1 text-xs text-[var(--ink-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--ink)] transition-colors cursor-pointer"
      >
        <span className="font-semibold text-[var(--ink)] tabular-nums">ai-guard {FRONTEND_IDENTITY.version}</span>
        <span className="inline-flex items-center gap-1" aria-hidden="true">
          {dots.map((tone, i) => (
            <span
              key={i}
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                tone === "match"
                  ? "bg-[var(--emerald-solid)]"
                  : tone === "mismatch"
                    ? "bg-[var(--rose-solid)]"
                    : "bg-[var(--amber-solid)]",
              )}
            />
          ))}
        </span>
        <span className="hidden sm:inline text-[var(--ink-muted)]">{shortStatus}</span>
      </button>

      <NativeDialog
        open={open}
        onClose={() => setOpen(false)}
        title={t("buildIdentityTitle")}
        subtitle={summary.message}
        footer={
          <Button variant="secondary" size="sm" onClick={() => void storeRef.current?.refresh()}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            {t("refresh")}
          </Button>
        }
      >
        <div className="space-y-3">
          {rows.map((row) => (
            <div
              key={row.label}
              className="rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3 flex items-start justify-between gap-3"
            >
              <div>
                <p className="text-sm font-semibold text-[var(--ink)]">{row.label}</p>
                <p className="mt-0.5 text-xs text-[var(--ink-muted)]">{row.message}</p>
              </div>
              <div className="text-right tabular-nums">
                <p className="text-xs font-semibold text-[var(--ink)]">{row.version ?? "—"}</p>
                {row.build?.id ? (
                  <p className="mt-0.5 text-[11px] font-mono text-[var(--ink-muted)]">{row.build.id}</p>
                ) : null}
              </div>
            </div>
          ))}
        </div>
      </NativeDialog>
    </>
  );
}
