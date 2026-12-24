import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  CheckSquare,
  ChevronDown,
  FileText,
  Gauge,
  Globe,
  GlobeLock,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Play,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Shield,
  Sun,
  Terminal,
  Users,
} from "lucide-react";
import { HumanApiClient, HumanApiError, HumanSuperseded } from "./human-api.ts";
import { HumanContractError, type HumanContext, type HumanIdentity } from "./human-model.ts";
import type { DeploymentMode, HumanCapabilitiesV1 } from "./capabilities-model.ts";
import { OidcSession, OidcSessionError } from "./oidc-session.ts";
import { translateControlMessage } from "./human-messages.ts";
import { adminDestinationState, can } from "./access-model.ts";
import { sessionLaunchAvailable } from "./session-launch-model.ts";
import { sessionMessageAvailable } from "./session-message-model.ts";
import {
  formatCount,
  formatDurationSeconds,
  humanProviderLogoutStatus,
  humanTenantName,
  type Locale,
} from "./human-display.ts";
import { I18nProvider, useI18n } from "./i18n/index.tsx";
import { ToastProvider, useToast } from "./ui/Toast.tsx";
import { TooltipProvider, DropdownMenu } from "./ui/RadixPrimitives.tsx";
import { Button } from "./ui/Button.tsx";
import { Badge } from "./ui/Badge.tsx";
import { NativeDialog } from "./ui/Dialog.tsx";
import { BrandMark } from "./components/BrandMark.tsx";
import { BuildIdentityPill } from "./components/BuildIdentityPill.tsx";
import { HealthStatusPill } from "./components/HealthStatusPill.tsx";
import { CommandPaletteModal, type PaletteAction } from "./components/CommandPaletteModal.tsx";
import { ActionSimulatorModal } from "./components/ActionSimulatorModal.tsx";
import type { EgressWizardInitialDraft } from "./components/EgressPolicyWizardModal.tsx";
import { LoginView } from "./views/LoginView.tsx";
import { ContextsView } from "./views/ContextsView.tsx";
import { OverviewView } from "./views/OverviewView.tsx";
import { ApprovalsView } from "./views/ApprovalsView.tsx";
import { SessionsView } from "./views/SessionsView.tsx";
import { EgressView } from "./views/EgressView.tsx";
import { SupervisionView, type AttentionTarget } from "./views/SupervisionView.tsx";
import { JournalView } from "./views/JournalView.tsx";
import { UsersView } from "./views/UsersView.tsx";
import {
  INITIAL_USAGE_NAVIGATION,
  UsageView,
  type UsageNavigationState,
} from "./views/UsageView.tsx";
import { ConfigurationView } from "./views/ConfigurationView.tsx";
import { cn } from "./ui/cn.ts";

type ViewId =
  | "contexts"
  | "overview"
  | "approvals"
  | "sessions"
  | "egress"
  | "supervision"
  | "journal"
  | "memberships"
  | "usage"
  | "configuration";

const VALID_VIEWS = new Set<ViewId>([
  "contexts",
  "overview",
  "approvals",
  "sessions",
  "egress",
  "supervision",
  "journal",
  "memberships",
  "usage",
  "configuration",
]);

interface NavItem {
  id: ViewId;
  label: string;
  icon: ReactNode;
  badge?: number;
}

function errorMessage(error: unknown, locale: Locale): string {
  if (error instanceof HumanApiError) {
    return locale === "fr" ? translateControlMessage(error.message, error.code) : error.message;
  }
  if (error instanceof HumanContractError || error instanceof OidcSessionError) return error.message;
  return locale === "fr"
    ? "Connexion au contrôle impossible. Vérifiez le service puis réessayez."
    : "Unable to reach the control plane. Check the service and try again.";
}

function WorkspaceApp() {
  const { t, locale, toggleLocale } = useI18n();
  const localeRef = useRef<Locale>(locale);
  useEffect(() => {
    localeRef.current = locale;
  }, [locale]);
  const toast = useToast();
  // UX-14: Never carry stale toasts across locale switches (prevents French alerts stuck on English views).
  useEffect(() => {
    toast.clear();
  }, [locale, toast]);

  // Theme with system-preference change listener per Modern Web Guidance
  const [dark, setDark] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.matchMedia("(prefers-color-scheme: dark)").matches : false,
  );
  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  }, [dark]);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = (e: MediaQueryListEvent) => setDark(e.matches);
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, []);

  // Auth & API client state — bearer kept STRICTLY in memory (never localStorage/sessionStorage!)
  const apiRef = useRef<HumanApiClient | null>(null);
  const oidcRef = useRef<OidcSession | null>(null);
  const capsAbortRef = useRef<AbortController | null>(null);

  const [identity, setIdentity] = useState<HumanIdentity | null>(null);
  const [context, setContext] = useState<HumanContext | null>(null);
  const [runtimeCaps, setRuntimeCaps] = useState<HumanCapabilitiesV1 | null>(null);
  const [view, setViewState] = useState<ViewId>("contexts");
  const [loginNotice, setLoginNotice] = useState<{ text: string; tone: "error" | "info" } | null>(null);
  const [identityLoading, setIdentityLoading] = useState(false);
  const [refreshSignal, setRefreshSignal] = useState(0);
  const [pendingApprovals, setPendingApprovals] = useState<number>(0);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [simulatorOpen, setSimulatorOpen] = useState(false);
  const [healthOpen, setHealthOpen] = useState(false);
  const [systemHealthy, setSystemHealthy] = useState(true);
  const [onboardingDismissed, setOnboardingDismissed] = useState(false);
  const [egressAutoDraft, setEgressAutoDraft] = useState<EgressWizardInitialDraft | null>(null);
  const [sessionAutoWizard, setSessionAutoWizard] = useState(false);
  const [usageNavigation, setUsageNavigation] = useState<UsageNavigationState>(INITIAL_USAGE_NAVIGATION);
  const [attentionTarget, setAttentionTarget] = useState<AttentionTarget | undefined>();
  useEffect(() => {
    if (view !== "supervision") setAttentionTarget(undefined);
  }, [view]);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [fleetFilter, setFleetFilter] = useState<{ id: string; term: string } | null>(null);
  useEffect(() => {
    setFleetFilter(null);
  }, [context?.id]);

  const navigateView = useCallback((next: ViewId, pushHistory = true) => {
    setViewState(next);
    if (typeof window !== "undefined") {
      try {
        const langMatch = /(?:^#|&)lang=(fr|en)(?:&|$)/.exec(window.location.hash ?? "");
        const hash = langMatch?.[1] ? `#view=${next}&lang=${langMatch[1]}` : `#view=${next}`;
        if (pushHistory) {
          window.history.pushState({ view: next }, "", hash);
        } else {
          window.history.replaceState({ view: next }, "", hash);
        }
      } catch {
        // Ignore history restrictions in sandboxed environments
      }
    }
  }, []);

  // Support browser Back/Forward cleanly across views without losing in-memory auth!
  useEffect(() => {
    const onPopState = (event: PopStateEvent) => {
      const candidate = (event.state as { view?: unknown } | null)?.view;
      if (typeof candidate === "string" && VALID_VIEWS.has(candidate as ViewId)) {
        setViewState(candidate as ViewId);
        return;
      }
      const match = /(?:^#|&)view=([a-z]+)(?:&|$)/.exec(window.location.hash);
      if (match?.[1] && VALID_VIEWS.has(match[1] as ViewId)) {
        setViewState(match[1] as ViewId);
      }
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 5000);
    return () => clearInterval(timer);
  }, []);

  // Global Cmd+K / Ctrl+K shortcut for Quick Command Palette
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k" && identity) {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [identity]);

  const teardownSession = useCallback((notice?: string, tone: "error" | "info" = "error") => {
    toast.clear();
    capsAbortRef.current?.abort();
    apiRef.current?.close();
    apiRef.current = null;
    setIdentity(null);
    setContext(null);
    setRuntimeCaps(null);
    setViewState("contexts");
    setPendingApprovals(0);
    setPaletteOpen(false);
    setSimulatorOpen(false);
    setMobileMenuOpen(false);
    setEgressAutoDraft(null);
    setSessionAutoWizard(false);
    setUsageNavigation(INITIAL_USAGE_NAVIGATION);
    if (notice) setLoginNotice({ text: notice, tone });
  }, [toast]);

  // Ensure SSE streams & OIDC timers close cleanly when unloading the page
  useEffect(() => {
    const onUnload = () => {
      capsAbortRef.current?.abort();
      apiRef.current?.close();
      oidcRef.current?.close();
    };
    window.addEventListener("beforeunload", onUnload);
    return () => window.removeEventListener("beforeunload", onUnload);
  }, []);

  // Fetch server-derived adaptive capabilities whenever active context changes or refreshes
  useEffect(() => {
    capsAbortRef.current?.abort();
    const api = apiRef.current;
    if (!api || !context) {
      setRuntimeCaps(null);
      return;
    }
    const controller = new AbortController();
    capsAbortRef.current = controller;
    void api
      .capabilities(controller.signal)
      .then((caps) => {
        if (!controller.signal.aborted) setRuntimeCaps(caps);
      })
      .catch((err) => {
        if (controller.signal.aborted || err instanceof HumanSuperseded) return;
        // Preserve already-verified runtime capabilities across transient 429/5xx/timeout hiccups;
        // clear only if the endpoint explicitly reports absence/4xx refusal or contract mismatch.
        const isTransient =
          (err instanceof HumanApiError && (err.status === 429 || err.status >= 500)) ||
          (err instanceof DOMException && err.name === "TimeoutError");
        if (!isTransient) {
          setRuntimeCaps(null);
        }
      });
    return () => controller.abort();
  }, [context, refreshSignal]);

  const connectWithToken = useCallback(
    async (bearer: string, options?: { isRenewal?: boolean }) => {
      const isRenewal = options?.isRenewal === true;
      capsAbortRef.current?.abort();
      apiRef.current?.close();
      setContext(null);
      setRuntimeCaps(null);
      setViewState("contexts");
      setPendingApprovals(0);
      setPaletteOpen(false);
      setSimulatorOpen(false);
      setMobileMenuOpen(false);
      setUsageNavigation(INITIAL_USAGE_NAVIGATION);

      let reloadingIdentityOnInvalidation = false;
      const client = new HumanApiClient(bearer, {
        onAuthentication: (err) => {
          if (apiRef.current !== client) return;
          if (oidcRef.current) {
            const session = oidcRef.current;
            oidcRef.current = null;
            session.close(errorMessage(err, localeRef.current));
          }
          teardownSession(errorMessage(err, localeRef.current), "error");
        },
        onContextInvalidated: (err, freshIdentity) => {
          if (apiRef.current !== client) return;
          capsAbortRef.current?.abort();
          setContext(null);
          setRuntimeCaps(null);
          setViewState("contexts");
          setPendingApprovals(0);
          setPaletteOpen(false);
          setSimulatorOpen(false);
          setUsageNavigation(INITIAL_USAGE_NAVIGATION);
          // P2-CONC-01: never keep stale unselectable context cards when offers were
          // withdrawn or invalidated. Immediately reflect the cleared/fresh identity,
          // then cleanly reload `/api/v1/human/identity` (without auto-selecting any
          // context, preserving explicit human confirmation).
          if (freshIdentity) {
            setIdentity(freshIdentity);
          } else {
            setIdentity((prev) => (prev ? { ...prev, contexts: [] } : prev));
          }
          toast.info(errorMessage(err, localeRef.current));
          if (
            (!freshIdentity || freshIdentity.contexts.length === 0) &&
            !client.readBudgetStopped &&
            !reloadingIdentityOnInvalidation
          ) {
            reloadingIdentityOnInvalidation = true;
            setIdentityLoading(true);
            void client
              .identity()
              .then((reloaded) => {
                if (apiRef.current !== client) return;
                setIdentity(reloaded);
              })
              .catch(() => {
                // Fail-closed: keep contexts empty until explicit retry ("Relire mes accès").
              })
              .finally(() => {
                reloadingIdentityOnInvalidation = false;
                if (apiRef.current === client) setIdentityLoading(false);
              });
          }
        },
        onReadBudgetExhausted: (err) => {
          toast.error(errorMessage(err, localeRef.current));
        },
      });
      apiRef.current = client;
      setIdentityLoading(true);
      try {
        const id = await client.identity();
        if (apiRef.current !== client) return;
        setIdentity(id);
        setLoginNotice(null);
        // Security invariant (docs/sso.md): after an OIDC token renewal/rotation,
        // NEVER trigger automatic data reads before explicit human context confirmation.
        if (!isRenewal && id.contexts.length === 1) {
          const only = id.contexts[0]!;
          const selected = client.selectContext(only.id);
          setContext(selected);
          navigateView(can(selected, "summary_read") ? "overview" : "sessions", false);
        } else {
          setContext(null);
          setViewState("contexts");
        }
      } catch (err) {
        if (apiRef.current === client) {
          client.close();
          apiRef.current = null;
        }
        throw err;
      } finally {
        setIdentityLoading(false);
      }
    },
    [navigateView, teardownSession, toast],
  );

  // OIDC callback completion (/auth/oidc/complete)
  useEffect(() => {
    if (window.location.pathname !== "/auth/oidc/complete") return;
    let hasConnectedOnce = false;
    const session = new OidcSession(fetch, {
      onChange: () => {
        const token = session.accessToken;
        if (token && oidcRef.current === session) {
          const isRenewal = hasConnectedOnce;
          hasConnectedOnce = true;
          void connectWithToken(token, { isRenewal }).catch((cause) => {
            session.close(errorMessage(cause, localeRef.current));
          });
        }
      },
      onClose: (msg) => {
        if (oidcRef.current !== session) return;
        oidcRef.current = null;
        if (window.location.pathname === "/auth/oidc/complete") {
          window.history.replaceState(null, "", "/");
        }
        teardownSession(msg, "error");
      },
    });
    oidcRef.current = session;
    void session
      .redeem()
      .then(() => {
        if (window.location.pathname === "/auth/oidc/complete") {
          window.history.replaceState(null, "", "/");
        }
      })
      .catch(() => {
        // onClose already handles redirect cleanup and notice
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSignOut = async () => {
    toast.clear();
    const oidc = oidcRef.current;
    oidcRef.current = null;
    capsAbortRef.current?.abort();
    apiRef.current?.close();
    apiRef.current = null;
    setIdentity(null);
    setContext(null);
    setRuntimeCaps(null);
    setViewState("contexts");
    setPendingApprovals(0);
    setSimulatorOpen(false);
    setPaletteOpen(false);
    setUsageNavigation(INITIAL_USAGE_NAVIGATION);

    if (oidc) {
      try {
        const res = await oidc.logout();
        const clean = res.provider_logout === "accepted" && res.audit === "recorded";
        const providerDetail = humanProviderLogoutStatus(res.provider_logout, locale);
        const msg =
          locale === "fr"
            ? clean
              ? "Session fermée et auditée auprès du fournisseur."
              : `Session locale fermée (${providerDetail}${res.audit === "unavailable" ? " · audit indisponible" : ""}).`
            : clean
              ? "Signed out cleanly and recorded in audit."
              : `Local session closed (${providerDetail}${res.audit === "unavailable" ? " · audit unavailable" : ""}).`;
        setLoginNotice({ text: msg, tone: clean ? "info" : "error" });
      } catch {
        setLoginNotice({
          text:
            locale === "fr"
              ? "Session locale fermée. Fermeture fournisseur et audit de clôture non confirmés."
              : "Local session closed. Provider logout and audit status could not be confirmed.",
          tone: "error",
        });
      }
    } else {
      setLoginNotice({
        text: locale === "fr" ? "Session locale fermée." : "Local session closed.",
        tone: "info",
      });
    }
  };

  const handleSelectContext = (next: HumanContext) => {
    const api = apiRef.current;
    if (!api) return;
    try {
      const selected = api.selectContext(next.id);
      toast.clear();
      setContext(selected);
      setUsageNavigation(INITIAL_USAGE_NAVIGATION);
      navigateView(can(selected, "summary_read") ? "overview" : "sessions", true);
    } catch (err) {
      toast.error(errorMessage(err, locale));
    }
  };

  const refreshIdentity = useCallback(async () => {
    const api = apiRef.current;
    if (!api) return;
    setIdentityLoading(true);
    try {
      const id = await api.identity();
      setIdentity(id);
    } catch (err) {
      toast.error(errorMessage(err, locale));
    } finally {
      setIdentityLoading(false);
    }
  }, [locale, toast]);

  const deploymentMode: DeploymentMode = runtimeCaps?.deployment_mode ?? "local_compose";

  // Adaptive RBAC Navigation driven STRICTLY by Rust's `context.operations` + `capabilities.deployment_mode`.
  // Always keep the 5 primary operational tabs + a compact "Administration" dropdown for the 4 secondary
  // admin views across local_compose, kubernetes, and enterprise (zero header crowding, zero post-load shift).
  const { primaryNavItems, adminNavItems, allNavItems } = useMemo(() => {
    if (!context) {
      return { primaryNavItems: [] as NavItem[], adminNavItems: [] as NavItem[], allNavItems: [] as NavItem[] };
    }
    const primary: NavItem[] = [];
    const secondaryAdmin: NavItem[] = [];
    const isAdmin = context.mode === "administration";

    // 1. Vue d'ensemble
    if (can(context, "summary_read")) {
      primary.push({
        id: "overview",
        label: isAdmin ? t("navOverviewAdmin") : t("navOverviewPersonal"),
        icon: <LayoutDashboard className="h-4 w-4" aria-hidden="true" />,
      });
    }

    // 2. Sessions & Workers (unified in local_compose; always accessible when sessions or workers are offered)
    if (
      sessionLaunchAvailable(context) ||
      sessionMessageAvailable(context) ||
      can(context, "workers_read") ||
      can(context, "resources_read") ||
      Boolean(runtimeCaps?.features.persistent_sessions_enabled)
    ) {
      primary.push({
        id: "sessions",
        label: t("navSessions"),
        icon: <Terminal className="h-4 w-4" aria-hidden="true" />,
      });
    }

    // 3. Validations (only when launch_approve or administration context)
    if (can(context, "launch_approve") || isAdmin) {
      primary.push({
        id: "approvals",
        label: t("navApprovals"),
        icon: <CheckSquare className="h-4 w-4" aria-hidden="true" />,
        badge: pendingApprovals > 0 ? pendingApprovals : undefined,
      });
    }

    // 4. Accès réseau (any granted & served egress operation, or administration)
    if (
      can(context, "egress_policies_read") ||
      can(context, "egress_attempts_read") ||
      can(context, "egress_grants_read") ||
      can(context, "egress_coverage_read") ||
      can(context, "egress_summary_read") ||
      can(context, "egress_grant_approve") ||
      can(context, "egress_grant_revoke") ||
      isAdmin
    ) {
      primary.push({
        id: "egress",
        label: t("navEgress"),
        icon: <GlobeLock className="h-4 w-4" aria-hidden="true" />,
      });
    }

    // 5. Journal d'activité
    if (can(context, "events_read_metadata")) {
      primary.push({
        id: "journal",
        label: t("navJournal"),
        icon: <FileText className="h-4 w-4" aria-hidden="true" />,
      });
    }

    // Extended / Secondary Administration items (tucked inside compact "Administration" dropdown in local_compose,
    // revealed in primary bar in enterprise/kubernetes mode, and STRICTLY HIDDEN for non-admin user-1!)
    if (isAdmin && (can(context, "brokers_read") || can(context, "workers_read"))) {
      secondaryAdmin.push({
        id: "supervision",
        label: t("navSupervision"),
        icon: <Activity className="h-4 w-4" aria-hidden="true" />,
      });
    }

    if (adminDestinationState(context, "memberships") === "view") {
      secondaryAdmin.push({
        id: "memberships",
        label: t("navUsers"),
        icon: <Users className="h-4 w-4" aria-hidden="true" />,
      });
    }

    if (adminDestinationState(context, "usage") === "view") {
      secondaryAdmin.push({
        id: "usage",
        label: t("navUsage"),
        icon: <Gauge className="h-4 w-4" aria-hidden="true" />,
      });
    }

    if (adminDestinationState(context, "configuration") === "view") {
      secondaryAdmin.push({
        id: "configuration",
        label: t("navConfig"),
        icon: <Settings className="h-4 w-4" aria-hidden="true" />,
      });
    }

    return {
      primaryNavItems: primary,
      adminNavItems: secondaryAdmin,
      allNavItems: [...primary, ...secondaryAdmin],
    };
  }, [context, pendingApprovals, runtimeCaps, t]);

  // If context switches to one where current view is no longer authorized, fall back immediately!
  useEffect(() => {
    if (!context || view === "contexts") return;
    if (allNavItems.length > 0 && !allNavItems.some((item) => item.id === view)) {
      navigateView(allNavItems[0]!.id, false);
    }
  }, [allNavItems, context, navigateView, view]);

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const list: PaletteAction[] = allNavItems.map((item) => ({
      id: `nav-${item.id}`,
      label: item.label,
      group: locale === "fr" ? "Navigation" : "Navigate",
      icon: item.icon,
      onSelect: () => navigateView(item.id),
    }));

    if (context) {
      list.push({
        id: "open-simulator",
        label: t("simulateActionCta"),
        group: locale === "fr" ? "Actions rapides" : "Quick actions",
        keywords: "simuler tester action politique dry-run",
        icon: <Play className="h-4 w-4" aria-hidden="true" />,
        onSelect: () => setSimulatorOpen(true),
      });

      if (can(context, "egress_grant_approve")) {
        list.push({
          id: "open-egress-wizard",
          label: t("addRule"),
          group: locale === "fr" ? "Actions rapides" : "Quick actions",
          keywords: "egress réseau règle wizard preset",
          icon: <Plus className="h-4 w-4" aria-hidden="true" />,
          onSelect: () => {
            setEgressAutoDraft({ selector: "tenant", destinations: [], ttlHours: 24 });
            navigateView("egress");
          },
        });
      }

      if (runtimeCaps?.features.persistent_sessions_enabled && sessionLaunchAvailable(context)) {
        list.push({
          id: "open-session-wizard",
          label: t("newPersistentSession"),
          group: locale === "fr" ? "Actions rapides" : "Quick actions",
          keywords: "session sandbox worker unleash lancer",
          icon: <Terminal className="h-4 w-4" aria-hidden="true" />,
          onSelect: () => {
            setSessionAutoWizard(true);
            navigateView("sessions");
          },
        });
      }

      list.push({
        id: "open-health",
        label: t("systemHealth"),
        group: locale === "fr" ? "Diagnostic" : "Diagnostics",
        keywords: "santé status gateway version mode",
        icon: <Activity className="h-4 w-4" aria-hidden="true" />,
        onSelect: () => setHealthOpen(true),
      });
    }

    if (identity && identity.contexts.length > 1) {
      list.push({
        id: "switch-ctx",
        label: t("navContexts"),
        group: locale === "fr" ? "Espaces" : "Workspaces",
        onSelect: () => navigateView("contexts"),
      });
    }
    list.push({
      id: "toggle-theme",
      label: dark ? t("lightTheme") : t("darkTheme"),
      group: locale === "fr" ? "Préférences" : "Preferences",
      onSelect: () => setDark((d) => !d),
    });
    list.push({
      id: "toggle-lang",
      label: t("switchLanguage"),
      group: locale === "fr" ? "Préférences" : "Preferences",
      onSelect: toggleLocale,
    });
    return list;
  }, [allNavItems, context, dark, identity, locale, navigateView, runtimeCaps, t, toggleLocale]);

  // UX-12 (WCAG 2.2 AA 2.4.2 Page Titled): keep browser tab title synced with the active view and locale.
  useEffect(() => {
    if (!identity) {
      document.title = `${t("signInTitle")} — ai-guard`;
      return;
    }
    if (!context || view === "contexts") {
      document.title = `${t("chooseWorkspace")} — ai-guard`;
      return;
    }
    const activeItem = allNavItems.find((item) => item.id === view);
    document.title = activeItem ? `${activeItem.label} — ai-guard` : "ai-guard";
  }, [allNavItems, context, identity, t, view]);

  // Unauthenticated view
  if (!identity || !apiRef.current) {
    return (
      <LoginView
        notice={loginNotice?.text}
        noticeTone={loginNotice?.tone ?? "error"}
        dark={dark}
        onToggleTheme={() => setDark((d) => !d)}
        onLocalLogin={connectWithToken}
      />
    );
  }

  const api = apiRef.current;
  const ttlSec = context ? Math.max(0, Math.floor((Date.parse(context.expires_at) - now) / 1000)) : 0;
  const activeInAdminDropdown = adminNavItems.some((item) => item.id === view);

  return (
    <div className="min-h-dvh flex flex-col bg-[var(--bg)] text-[var(--ink)]">
      {/* UX-10 (WCAG 2.2 AA 2.4.1 Bypass Blocks): keyboard skip link straight to main content */}
      <a
        href="#main-content"
        data-testid="skip-to-main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-lg focus:bg-[var(--primary)] focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-[var(--primary-ink)] focus:shadow-[var(--shadow-md)]"
      >
        {t("skipToMain")}
      </a>
      {/* Top Bar */}
      <header className="sticky top-0 z-30 border-b border-[var(--border)] bg-[var(--bg)]/90 backdrop-blur-md">
        <div className="mx-auto flex h-15 max-w-7xl items-center justify-between gap-2.5 px-4 sm:px-6">
          <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
            {context ? (
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                aria-label={t("menuOpen")}
                data-testid="mobile-menu-open"
                className="flex lg:hidden shrink-0 h-9 w-9 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface)] text-[var(--ink)] cursor-pointer"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
            ) : null}
            <BrandMark compact />

            {/* Clean Human Identity & Context Switcher Dropdown (modal={false} for strict CSP) */}
            <DropdownMenu.Root modal={false}>
              <DropdownMenu.Trigger asChild>
                <button
                  type="button"
                  data-testid="header-identity-trigger"
                  className="inline-flex items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-2.5 sm:px-3 py-1.5 text-xs font-medium text-[var(--ink)] shadow-[var(--shadow-xs)] hover:border-[var(--border-strong)] cursor-pointer max-w-[180px] sm:max-w-xs min-w-[110px]"
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "h-2 w-2 rounded-full shrink-0",
                      context ? (ttlSec < 45 ? "bg-[var(--amber-solid)]" : "bg-[var(--emerald-solid)]") : "bg-[var(--ink-muted)]",
                    )}
                  />
                  <span className="truncate font-semibold">{identity.display_name}</span>
                  {context ? (
                    <span className="hidden lg:inline text-[var(--ink-muted)] truncate">
                      · {context.mode === "administration" ? t("adminMode") : t("personalMode")}
                    </span>
                  ) : null}
                  <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[var(--ink-muted)]" aria-hidden="true" />
                </button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  align="start"
                  sideOffset={6}
                  className="z-50 min-w-[240px] rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-1.5 shadow-[var(--shadow-md)]"
                >
                  <div className="px-3 py-2 border-b border-[var(--border)] mb-1">
                    <p className="text-xs font-semibold text-[var(--ink)]">{identity.display_name}</p>
                    {context ? (
                      <p className="text-[11px] text-[var(--ink-muted)] tabular-nums">
                        {humanTenantName(context, locale)} · {formatDurationSeconds(ttlSec, locale)}
                      </p>
                    ) : null}
                  </div>
                  {identity.contexts.map((ctx) => (
                    <DropdownMenu.Item
                      key={ctx.id}
                      onSelect={() => handleSelectContext(ctx)}
                      data-testid={`switch-context-${ctx.mode}`}
                      className="flex cursor-pointer items-center justify-between gap-3 rounded-lg px-3 py-2 text-xs text-[var(--ink)] outline-none data-[highlighted]:bg-[var(--surface-hover)]"
                    >
                      <span className="font-medium truncate">
                        {humanTenantName(ctx, locale)} · {ctx.mode === "administration" ? t("adminMode") : t("personalMode")}
                      </span>
                      {context?.id === ctx.id ? <Badge tone="accent">{t("activeWorkspace")}</Badge> : null}
                    </DropdownMenu.Item>
                  ))}
                  <DropdownMenu.Separator className="my-1 h-px bg-[var(--border)]" />
                  <DropdownMenu.Item
                    onSelect={() => navigateView("contexts")}
                    data-testid="header-open-contexts"
                    className="flex cursor-pointer items-center gap-2 rounded-lg px-3 py-2 text-xs text-[var(--ink-secondary)] outline-none data-[highlighted]:bg-[var(--surface-hover)]"
                  >
                    {t("navContexts")}
                  </DropdownMenu.Item>
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>

            {/* Real-Time Health & Mode Indicator */}
            <HealthStatusPill
              capabilities={runtimeCaps}
              authMethod={identity.authentication.method === "oidc_access_token" ? "oidc" : "local"}
              openExternal={healthOpen}
              onOpenExternalChange={setHealthOpen}
              onHealthReady={setSystemHealthy}
            />
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label={t("searchShortcut")}
              data-testid="header-palette-btn"
              className="hidden md:inline-flex h-9 items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 text-xs text-[var(--ink-muted)] hover:border-[var(--border-strong)] hover:text-[var(--ink)] cursor-pointer"
            >
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden lg:inline">{t("searchShortcut")}</span>
              <kbd className="hidden lg:inline rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10px] font-sans">
                ⌘K
              </kbd>
            </button>

            <Button
              variant="ghost"
              size="sm"
              onClick={toggleLocale}
              aria-label={t("switchLanguage")}
              data-testid="header-lang-toggle"
              className="hidden sm:inline-flex px-2"
            >
              <Globe className="h-4 w-4" aria-hidden="true" />
              <span className="uppercase">{locale}</span>
            </Button>

            <Button
              variant="ghost"
              size="icon"
              onClick={() => setDark((d) => !d)}
              aria-label={dark ? t("lightTheme") : t("darkTheme")}
              data-testid="header-theme-toggle"
              className="hidden sm:inline-flex"
            >
              {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
            </Button>

            <Button
              variant="secondary"
              size="sm"
              onClick={() => void handleSignOut()}
              aria-label={t("signOut")}
              data-testid="header-signout-btn"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden lg:inline">{t("signOut")}</span>
            </Button>
          </div>
        </div>

        {/* Obsidian Adaptive Primary Navigation Bar (Desktop) */}
        {context && allNavItems.length > 0 ? (
          <nav
            aria-label={t("mainNavigation")}
            data-testid="primary-nav"
            className="hidden lg:block bg-[var(--nav-bg)] text-[var(--nav-ink)] border-t border-[var(--nav-border)]"
          >
            <div className="mx-auto flex h-12 max-w-[1400px] items-center justify-between gap-2 px-4 xl:px-6">
              <div className="flex items-center gap-1 overflow-x-auto">
                {primaryNavItems.map((item) => {
                  const active = view === item.id;
                  const compactNav = primaryNavItems.length > 6;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={active ? "page" : undefined}
                      data-testid={`nav-${item.id}`}
                      onClick={() => navigateView(item.id)}
                      className={cn(
                        "inline-flex items-center rounded-lg py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer",
                        compactNav ? "gap-1.5 px-2.5" : "gap-2 px-3",
                        active
                          ? "bg-[var(--accent)] text-[var(--accent-ink)] font-semibold"
                          : "text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)]",
                      )}
                    >
                      {item.icon}
                      <span>{item.label}</span>
                      {item.badge ? (
                        <span
                          aria-label={formatCount(item.badge, locale, {
                            fr: ["validation en attente", "validations en attente"],
                            en: ["pending approval", "pending approvals"],
                          })}
                          className={cn(
                            "rounded-full px-1.5 py-0.2 text-[10px] font-bold tabular-nums",
                            active
                              ? "bg-[var(--accent-ink)] text-[var(--accent)]"
                              : "bg-[var(--amber-solid)] text-white",
                          )}
                        >
                          {item.badge}
                        </span>
                      ) : null}
                    </button>
                  );
                })}

                {/* Compact "Administration" dropdown in sleek local_compose mode (hidden for non-admin!) */}
                {adminNavItems.length > 0 ? (
                  <DropdownMenu.Root modal={false}>
                    <DropdownMenu.Trigger asChild>
                      <button
                        type="button"
                        data-testid="nav-admin-menu"
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer",
                          activeInAdminDropdown
                            ? "bg-[var(--accent)] text-[var(--accent-ink)] font-semibold"
                            : "text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)]",
                        )}
                      >
                        <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t("navAdminMenu")}</span>
                        <ChevronDown className="h-3.5 w-3.5 opacity-80" aria-hidden="true" />
                      </button>
                    </DropdownMenu.Trigger>
                    <DropdownMenu.Portal>
                      <DropdownMenu.Content
                        align="start"
                        sideOffset={6}
                        data-testid="nav-admin-dropdown-content"
                        className="z-50 min-w-[200px] rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-1.5 shadow-[var(--shadow-md)]"
                      >
                        {adminNavItems.map((item) => (
                          <DropdownMenu.Item
                            key={item.id}
                            data-testid={`nav-admin-${item.id}`}
                            onSelect={() => navigateView(item.id)}
                            className={cn(
                              "flex cursor-pointer items-center gap-2.5 rounded-lg px-3 py-2 text-xs outline-none data-[highlighted]:bg-[var(--surface-hover)]",
                              view === item.id
                                ? "font-semibold text-[var(--ink)] bg-[var(--bg-subtle)]"
                                : "text-[var(--ink-secondary)]",
                            )}
                          >
                            {item.icon}
                            <span>{item.label}</span>
                          </DropdownMenu.Item>
                        ))}
                      </DropdownMenu.Content>
                    </DropdownMenu.Portal>
                  </DropdownMenu.Root>
                ) : null}
              </div>

              <button
                type="button"
                data-testid="nav-refresh-btn"
                onClick={() => setRefreshSignal((n) => n + 1)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--nav-border)] px-3 py-1.5 text-xs font-medium text-[var(--nav-ink)] hover:bg-[var(--nav-surface)] cursor-pointer shrink-0"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("refresh")}</span>
              </button>
            </div>
          </nav>
        ) : null}
      </header>

      {/* Mobile Slide-Out Navigation Drawer */}
      <NativeDialog
        open={mobileMenuOpen}
        onClose={() => setMobileMenuOpen(false)}
        variant="drawer-left"
        title="ai-guard"
        subtitle={context ? humanTenantName(context, locale) : undefined}
        dataTestId="mobile-nav-drawer"
      >
        <div className="space-y-1.5">
          {primaryNavItems.map((item) => {
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  navigateView(item.id);
                  setMobileMenuOpen(false);
                }}
                className={cn(
                  "flex w-full items-center justify-between gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-colors cursor-pointer",
                  active
                    ? "bg-[var(--accent)] text-[var(--accent-ink)] font-semibold"
                    : "text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)]",
                )}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  <span>{item.label}</span>
                </span>
                {item.badge ? (
                  <span className="rounded-full bg-[var(--amber-solid)] px-2 py-0.5 text-[11px] font-bold text-white tabular-nums">
                    {item.badge}
                  </span>
                ) : null}
              </button>
            );
          })}

          {adminNavItems.length > 0 ? (
            <div className="pt-2 mt-2 border-t border-[var(--nav-border)] space-y-1">
              <p className="px-3.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--nav-muted)]">
                {t("navAdminMenu")}
              </p>
              {adminNavItems.map((item) => {
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? "page" : undefined}
                    onClick={() => {
                      navigateView(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={cn(
                      "flex w-full items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-colors cursor-pointer",
                      active
                        ? "bg-[var(--accent)] text-[var(--accent-ink)] font-semibold"
                        : "text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)]",
                    )}
                  >
                    {item.icon}
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          ) : null}

          <div className="pt-3 mt-3 border-t border-[var(--nav-border)] space-y-1">
            <button
              type="button"
              onClick={() => {
                setSimulatorOpen(true);
                setMobileMenuOpen(false);
              }}
              className="flex w-full items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)] cursor-pointer"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              <span>{t("simulateActionCta")}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setRefreshSignal((n) => n + 1);
                setMobileMenuOpen(false);
              }}
              className="flex w-full items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)] cursor-pointer"
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" />
              <span>{t("refresh")}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                toggleLocale();
                setMobileMenuOpen(false);
              }}
              className="flex w-full items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)] cursor-pointer"
            >
              <Globe className="h-4 w-4" aria-hidden="true" />
              <span>
                {t("switchLanguage")} ({locale.toUpperCase()})
              </span>
            </button>
            <button
              type="button"
              onClick={() => {
                setDark((d) => !d);
                setMobileMenuOpen(false);
              }}
              className="flex w-full items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)] cursor-pointer"
            >
              {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
              <span>{dark ? t("lightTheme") : t("darkTheme")}</span>
            </button>
          </div>
        </div>
      </NativeDialog>

      {/* Main Content Area */}
      <main id="main-content" tabIndex={-1} className="flex-1 mx-auto w-full max-w-7xl px-4 py-6 sm:px-6 sm:py-8 focus:outline-none">
        {!context || view === "contexts" ? (
          <ContextsView
            identity={identity}
            activeContextId={context?.id ?? null}
            loading={identityLoading}
            onSelect={handleSelectContext}
            onRefreshIdentity={() => void refreshIdentity()}
          />
        ) : view === "overview" ? (
          <OverviewView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            context={context}
            refreshSignal={refreshSignal}
            systemHealthy={systemHealthy}
            onboardingDismissed={onboardingDismissed}
            onDismissOnboarding={() => setOnboardingDismissed(true)}
            onOpenSimulator={() => setSimulatorOpen(true)}
            onOpenHealth={() => setHealthOpen(true)}
            onOpenEgressWizard={() => {
              if (can(context, "egress_grant_approve")) {
                setEgressAutoDraft({ selector: "tenant", destinations: [], ttlHours: 24 });
              }
              navigateView("egress");
            }}
            onNavigate={(v, target) => {
              setAttentionTarget(target);
              navigateView(v as ViewId);
            }}
            onAccessDoubt={() => void refreshIdentity()}
            onPendingApprovalsCount={setPendingApprovals}
          />
        ) : view === "approvals" ? (
          <ApprovalsView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            refreshSignal={refreshSignal}
            onCountChange={setPendingApprovals}
            onOpenSimulator={() => setSimulatorOpen(true)}
            onNavigate={(v) => navigateView(v as ViewId)}
          />
        ) : view === "sessions" ? (
          <SessionsView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            context={context}
            capabilities={runtimeCaps}
            principal={identity.principal}
            refreshSignal={refreshSignal}
            autoOpenWizard={sessionAutoWizard}
            onClearAutoOpenWizard={() => setSessionAutoWizard(false)}
            onSwitchContexts={identity.contexts.length > 1 ? () => navigateView("contexts") : undefined}
            onNavigate={(v) => navigateView(v as ViewId)}
          />
        ) : view === "egress" ? (
          <EgressView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            context={context}
            capabilities={runtimeCaps}
            refreshSignal={refreshSignal}
            autoOpenDraft={egressAutoDraft}
            onClearAutoOpenDraft={() => setEgressAutoDraft(null)}
          />
        ) : view === "supervision" ? (
          <SupervisionView
            key={JSON.stringify([context.id, context.authorization_version])}
            initialSearch={fleetFilter?.id === context.id ? fleetFilter.term : ""}
            onSearchChange={(term) => setFleetFilter({ id: context.id, term })}
            initialTarget={attentionTarget}
            api={api}
            context={context}
            principal={identity.principal}
            refreshSignal={refreshSignal}
            onNavigate={(v) => navigateView(v as ViewId)}
          />
        ) : view === "journal" ? (
          <JournalView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            context={context}
            refreshSignal={refreshSignal}
          />
        ) : view === "memberships" ? (
          <UsersView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            context={context}
            refreshSignal={refreshSignal}
            onContextChanged={() => void refreshIdentity()}
          />
        ) : view === "usage" ? (
          <UsageView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            context={context}
            refreshSignal={refreshSignal}
            navigation={usageNavigation}
            onNavigationChange={setUsageNavigation}
          />
        ) : view === "configuration" ? (
          <ConfigurationView
            key={JSON.stringify([context.id, context.authorization_version])}
            api={api}
            capabilities={runtimeCaps}
            refreshSignal={refreshSignal}
          />
        ) : null}
      </main>

      {/* Subtle Footer */}
      <footer className="border-t border-[var(--border)] bg-[var(--bg)]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <BuildIdentityPill />
          <span className="text-xs text-[var(--ink-muted)]">OVPT · ai-guard</span>
        </div>
      </footer>

      <CommandPaletteModal open={paletteOpen} onClose={() => setPaletteOpen(false)} actions={paletteActions} />

      {context ? (
        <ActionSimulatorModal
          open={simulatorOpen}
          onClose={() => setSimulatorOpen(false)}
          api={api}
          capabilities={runtimeCaps}
          onOpenEgressWithHosts={
            can(context, "egress_grant_approve")
              ? (hosts) => {
                  setEgressAutoDraft({ selector: "tenant", destinations: hosts, ttlHours: 24 });
                  navigateView("egress");
                }
              : undefined
          }
        />
      ) : null}
    </div>
  );
}

export function App() {
  return (
    <I18nProvider initialLocale="fr">
      <TooltipProvider>
        <ToastProvider>
          <WorkspaceApp />
        </ToastProvider>
      </TooltipProvider>
    </I18nProvider>
  );
}
