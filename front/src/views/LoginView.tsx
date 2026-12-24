import { useEffect, useState, type FormEvent } from "react";
import {
  ArrowRight,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Lock,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
  ChevronDown,
} from "lucide-react";
import { OidcSession, OidcSessionError, oidcErrorMessage, type OidcStatus } from "../oidc-session.ts";
import { BrandMark } from "../components/BrandMark.tsx";
import { BuildIdentityPill } from "../components/BuildIdentityPill.tsx";
import { Button } from "../ui/Button.tsx";
import { cn } from "../ui/cn.ts";
import { useI18n } from "../i18n/index.tsx";

export function LoginView({
  notice,
  noticeTone = "error",
  dark,
  onToggleTheme,
  onLocalLogin,
}: {
  notice?: string;
  noticeTone?: "error" | "info";
  dark: boolean;
  onToggleTheme: () => void;
  onLocalLogin: (token: string) => Promise<void>;
}) {
  const { t, locale, toggleLocale } = useI18n();
  const [ssoState, setSsoState] = useState<
    | { kind: "loading" }
    | { kind: "enabled"; status: OidcStatus; session: OidcSession }
    | { kind: "disabled" }
    | { kind: "unavailable" }
  >({ kind: "loading" });
  const [ssoBusy, setSsoBusy] = useState(false);
  const [showLocalForm, setShowLocalForm] = useState(false);
  const [token, setToken] = useState("");
  const [tokenVisible, setTokenVisible] = useState(false);
  const [localBusy, setLocalBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState(notice ?? "");
  const [errorTone, setErrorTone] = useState<"error" | "info">(noticeTone);

  useEffect(() => {
    setErrorMsg(notice ?? "");
    setErrorTone(noticeTone);
  }, [notice, noticeTone]);

  const checkSso = async () => {
    setSsoState({ kind: "loading" });
    const candidate = new OidcSession();
    try {
      const status = await candidate.status();
      if (status.enabled) {
        setSsoState({ kind: "enabled", status, session: candidate });
      } else {
        candidate.close();
        setSsoState({ kind: "disabled" });
        setShowLocalForm(true);
      }
    } catch {
      candidate.close();
      setSsoState({ kind: "unavailable" });
      setShowLocalForm(true);
    }
  };

  useEffect(() => {
    void checkSso();
  }, []);

  const handleSsoClick = async () => {
    if (ssoState.kind !== "enabled" || ssoBusy || localBusy) return;
    setSsoBusy(true);
    setErrorMsg("");
    try {
      const url = await ssoState.session.start();
      window.location.assign(url);
    } catch (cause) {
      setSsoBusy(false);
      setErrorTone("error");
      setErrorMsg(cause instanceof OidcSessionError ? oidcErrorMessage(cause.code, locale) : t("ssoUnavailable"));
    }
  };

  const handleLocalSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed || localBusy || ssoBusy) return;
    setLocalBusy(true);
    setErrorMsg("");
    // Immediately clear the input field so the secret does not linger in DOM state
    setToken("");
    setTokenVisible(false);
    try {
      await onLocalLogin(trimmed);
    } catch (cause) {
      setErrorTone("error");
      setErrorMsg(cause instanceof Error ? cause.message : t("unavailable"));
      setLocalBusy(false);
    }
  };

  const ssoEnabled = ssoState.kind === "enabled";

  return (
    <div className="min-h-dvh flex flex-col overflow-x-hidden bg-[var(--bg)] text-[var(--ink)]">
      <header className="sticky top-0 z-20 border-b border-[var(--border)] bg-[var(--bg)]/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <BrandMark />
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" onClick={toggleLocale} aria-label={t("switchLanguage")} data-testid="login-lang-toggle">
              <Globe className="h-4 w-4" aria-hidden="true" />
              <span className="uppercase">{locale}</span>
            </Button>
            <Button
              variant="ghost"
              size="icon"
              onClick={onToggleTheme}
              aria-label={dark ? t("lightTheme") : t("darkTheme")}
              data-testid="login-theme-toggle"
            >
              {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
            </Button>
          </div>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center overflow-hidden px-4 py-10 sm:px-6">
        <div className="mx-auto grid w-full max-w-5xl max-w-full grid-cols-1 items-center gap-10 lg:grid-cols-12">
          {/* Left Hero */}
          <div className="lg:col-span-6 space-y-6 overflow-hidden max-w-full">
            <div className="inline-flex items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface)] px-3 py-1 text-xs font-medium text-[var(--ink-secondary)] shadow-[var(--shadow-xs)]">
              <span className="h-2 w-2 rounded-full bg-[var(--emerald-solid)]" aria-hidden="true" />
              <span>{t("zeroTrustBadge")}</span>
            </div>

            <div className="space-y-3">
              <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-[var(--ink)] leading-tight">
                {t("signInTitle")}
              </h1>
              <p className="text-base text-[var(--ink-secondary)] leading-relaxed max-w-md">
                {t("signInSubtitle")}
              </p>
            </div>

            {/* Clean 2026 visual trust chain */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-2">
              {[
                { step: "01", title: locale === "fr" ? "Identité" : "Identity", sub: "SSO · PKCE" },
                { step: "02", title: locale === "fr" ? "Contrôle" : "Policy", sub: locale === "fr" ? "Temps réel" : "Real-time" },
                { step: "03", title: "Sandbox", sub: locale === "fr" ? "Confiné" : "Confined" },
                { step: "04", title: "Audit", sub: locale === "fr" ? "Chaîné" : "Hash-chained" },
              ].map((item) => (
                <div
                  key={item.step}
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3 shadow-[var(--shadow-xs)]"
                >
                  <span className="text-[10px] font-bold tracking-widest text-[var(--ink-muted)] tabular-nums">
                    {item.step}
                  </span>
                  <p className="mt-1 text-xs font-semibold text-[var(--ink)]">{item.title}</p>
                  <p className="text-[11px] text-[var(--ink-muted)]">{item.sub}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Right Auth Card */}
          <section className="lg:col-span-6">
            <div className="rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-6 sm:p-8 shadow-[var(--shadow-md)] space-y-6">
              {errorMsg ? (
                <div
                  role={errorTone === "error" ? "alert" : "status"}
                  className={cn(
                    "rounded-xl border px-4 py-3 text-sm",
                    errorTone === "error"
                      ? "border-[var(--rose-border)] bg-[var(--rose-bg)] text-[var(--rose-ink)]"
                      : "border-[var(--emerald-border)] bg-[var(--emerald-bg)] text-[var(--emerald-ink)]",
                  )}
                >
                  {errorMsg}
                </div>
              ) : null}

              {/* SSO Section */}
              {ssoState.kind === "loading" ? (
                <div className="flex items-center gap-2 text-sm text-[var(--ink-muted)] py-2">
                  <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" />
                  <span>{t("checkingSso")}</span>
                </div>
              ) : null}

              {ssoEnabled ? (
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-[var(--ink)]">{t("orgAccount")}</h2>
                    <span className="text-xs text-[var(--ink-muted)]">PKCE S256</span>
                  </div>
                  <Button
                    variant="primary"
                    size="lg"
                    loading={ssoBusy}
                    disabled={localBusy}
                    onClick={() => void handleSsoClick()}
                    data-testid="login-sso-btn"
                    className="w-full justify-center login-sso-connect"
                  >
                    <Lock className="h-4 w-4" aria-hidden="true" />
                    <span>
                      {ssoBusy
                        ? t("connectingProvider")
                        : `${t("signInWithSso")} ${ssoState.status.provider_label || "SSO"}`}
                    </span>
                    <ArrowRight className="h-4 w-4" aria-hidden="true" />
                  </Button>
                </div>
              ) : null}

              {ssoState.kind === "unavailable" ? (
                <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--amber-border)] bg-[var(--amber-bg)] px-3.5 py-2.5 text-xs text-[var(--amber-ink)]">
                  <span>{t("ssoUnavailable")}</span>
                  <Button variant="ghost" size="sm" onClick={() => void checkSso()}>
                    {t("retry")}
                  </Button>
                </div>
              ) : null}

              {/* Collapsible Local Token Option */}
              {ssoEnabled ? (
                <div className="border-t border-[var(--border)] pt-4">
                  <button
                    type="button"
                    onClick={() => setShowLocalForm((v) => !v)}
                    aria-expanded={showLocalForm}
                    data-testid="login-local-toggle"
                    className="flex w-full items-center justify-between text-xs font-medium text-[var(--ink-secondary)] hover:text-[var(--ink)] cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-2">
                      <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                      {t("localTokenToggle")}
                    </span>
                    <ChevronDown
                      className={cn("h-4 w-4 transition-transform", showLocalForm && "rotate-180")}
                      aria-hidden="true"
                    />
                  </button>
                </div>
              ) : null}

              {!ssoEnabled || showLocalForm ? (
                <form onSubmit={(e) => void handleLocalSubmit(e)} className="space-y-4">
                  <div className="space-y-1.5">
                    <label htmlFor="human-token" className="block text-xs font-semibold text-[var(--ink)]">
                      {t("localTokenLabel")}
                    </label>
                    <div className="relative">
                      <input
                        id="human-token"
                        type={tokenVisible ? "text" : "password"}
                        value={token}
                        onChange={(e) => setToken(e.target.value)}
                        required
                        autoComplete="off"
                        spellCheck={false}
                        data-testid="login-token-input"
                        placeholder={t("localTokenPlaceholder")}
                        className="h-10 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--bg)] pl-3.5 pr-10 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
                      />
                      <button
                        type="button"
                        onClick={() => setTokenVisible((v) => !v)}
                        aria-label={tokenVisible ? t("hideToken") : t("showToken")}
                        aria-pressed={tokenVisible}
                        className="absolute right-2 top-1/2 -translate-y-1/2 flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ink-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--ink)] cursor-pointer"
                      >
                        {tokenVisible ? (
                          <EyeOff className="h-4 w-4" aria-hidden="true" />
                        ) : (
                          <Eye className="h-4 w-4" aria-hidden="true" />
                        )}
                      </button>
                    </div>
                    <p className="text-xs text-[var(--ink-muted)]">{t("localTokenHelp")}</p>
                  </div>

                  <Button
                    type="submit"
                    variant={ssoEnabled ? "secondary" : "primary"}
                    size="lg"
                    loading={localBusy}
                    disabled={ssoBusy || !token.trim()}
                    data-testid="login-token-submit"
                    className="w-full"
                  >
                    <span>{localBusy ? t("connecting") : t("openSpace")}</span>
                    <ArrowRight className="h-4 w-4" aria-hidden="true" />
                  </Button>
                </form>
              ) : null}

              <div className="flex items-center gap-2 rounded-xl bg-[var(--bg-subtle)] px-3.5 py-2.5 text-xs text-[var(--ink-muted)]">
                <ShieldCheck className="h-4 w-4 shrink-0 text-[var(--emerald-solid)]" aria-hidden="true" />
                <span>{t("inMemoryNotice")}</span>
              </div>
            </div>
          </section>
        </div>
      </main>

      <footer className="border-t border-[var(--border)] bg-[var(--bg)]">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <BuildIdentityPill />
          <span className="text-xs text-[var(--ink-muted)]">Omnia Vincit Progressus Technologicus</span>
        </div>
      </footer>
    </div>
  );
}
