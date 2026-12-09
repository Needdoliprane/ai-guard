// Pure human-first label & relative-time helpers: ensures zero raw UUIDs, SHA-256 hashes,
// container IDs, or cryptic snake_case machine tokens ever appear on main UI surfaces.
// Technical identifiers remain accessible exclusively inside collapsed Technical Details drawers.
import type { HumanBroker, HumanContext, HumanResource, HumanWorker, Principal, ResourceKind } from "./human-model.ts";

export type Locale = "fr" | "en";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_HASH_PATTERN = /^(?:sha256:)?[0-9a-f]{24,64}$/i;
const OPAQUE_TOKEN_PATTERN = /^(?:ctx|req|op|evt|wrk|brk|ses|tok|aigh\d)[_-][0-9a-f]{8,}$/i;

export function isOpaqueMachineId(value: string | null | undefined): boolean {
  if (!value) return true;
  const trimmed = value.trim();
  if (!trimmed) return true;
  return UUID_PATTERN.test(trimmed) || HEX_HASH_PATTERN.test(trimmed) || OPAQUE_TOKEN_PATTERN.test(trimmed);
}

/** Friendly tenant name from additive display_name or humanized slug (never raw UUID). */
export function humanTenantName(
  context: Pick<HumanContext, "tenant_id" | "tenant_display_name" | "organization_scope">,
  locale: Locale,
): string {
  if (context.tenant_display_name && !isOpaqueMachineId(context.tenant_display_name)) {
    return context.tenant_display_name;
  }
  const raw = context.tenant_id;
  if (isOpaqueMachineId(raw)) {
    return !isOpaqueMachineId(context.organization_scope)
      ? context.organization_scope
      : locale === "fr"
        ? "Espace client"
        : "Tenant workspace";
  }
  return raw
    .split(/[-_]+/)
    .filter(Boolean)
    .map((part) => {
      const lower = part.toLowerCase();
      if (lower === "ai") return "AI";
      if (lower === "ovpt" || lower === "ovtp") return "OVPT";
      if (lower === "sso" || lower === "oidc") return part.toUpperCase();
      return part.charAt(0).toUpperCase() + part.slice(1);
    })
    .join(" ");
}

/** Human-friendly display name for a principal — never exposes raw OIDC sub UUIDs or local account UUIDs. */
export function humanPrincipalName(
  principal: Principal,
  options: { displayName?: string | null; isSelf?: boolean; locale: Locale },
): string {
  if (options.displayName && !isOpaqueMachineId(options.displayName)) {
    return options.displayName;
  }
  if (options.isSelf) {
    return options.locale === "fr" ? "Vous" : "You";
  }
  if (principal.kind === "human_oidc") {
    if (!isOpaqueMachineId(principal.subject)) return principal.subject;
    return options.locale === "fr" ? "Utilisateur SSO" : "SSO User";
  }
  return options.locale === "fr" ? "Opérateur local" : "Local operator";
}

export function humanPrincipalAuthBadge(principal: Principal, locale: Locale): string {
  return principal.kind === "human_oidc"
    ? "SSO OIDC"
    : locale === "fr"
      ? "Local"
      : "Local";
}

const RESOURCE_SINGULAR: Record<Locale, Record<ResourceKind, string>> = {
  fr: { session: "Session", agent: "Agent", sandbox: "Sandbox", project: "Projet" },
  en: { session: "Session", agent: "Agent", sandbox: "Sandbox", project: "Project" },
};

export function humanResourceLabel(
  item: Pick<HumanResource, "resource" | "display_name"> | { resource: { kind: ResourceKind; resource_id: string }; display_name?: string | null },
  index: number,
  locale: Locale,
): string {
  if (item.display_name && !isOpaqueMachineId(item.display_name)) {
    return item.display_name;
  }
  if (!isOpaqueMachineId(item.resource.resource_id)) {
    return item.resource.resource_id;
  }
  return `${RESOURCE_SINGULAR[locale][item.resource.kind]} #${index + 1}`;
}

export function humanRuntimeLabel(kind: string): string {
  if (kind === "docker") return "Docker";
  if (kind === "podman") return "Podman";
  if (kind === "kubernetes") return "Kubernetes";
  return kind;
}

export function humanWorkerLabel(
  worker: Pick<HumanWorker, "runtime_kind"> & { display_name?: string; session_display_name?: string },
  index: number,
  locale: Locale,
): string {
  if (worker.display_name && !isOpaqueMachineId(worker.display_name)) return worker.display_name;
  if (worker.session_display_name && !isOpaqueMachineId(worker.session_display_name)) return worker.session_display_name;
  const rt = humanRuntimeLabel(worker.runtime_kind);
  return locale === "fr" ? `Worker ${rt} #${index + 1}` : `${rt} Worker #${index + 1}`;
}

export function humanBrokerLabel(
  broker: Pick<HumanBroker, "authorities"> & { display_name?: string },
  index: number,
  locale: Locale,
): string {
  if (broker.display_name && !isOpaqueMachineId(broker.display_name)) return broker.display_name;
  const primaryRuntime = broker.authorities[0]?.runtime_kind;
  const suffix = primaryRuntime ? ` · ${humanRuntimeLabel(primaryRuntime)}` : "";
  return locale === "fr" ? `Broker #${index + 1}${suffix}` : `Broker #${index + 1}${suffix}`;
}

const EVENT_KIND_MAP: Record<Locale, Record<string, string>> = {
  fr: {
    "control.guard_v1.evaluate": "Évaluation GuardPort",
    "control.guard_v1.revocation": "Kill-switch / Révocation",
    "control.guard_v1.genesis": "Initialisation GuardPort",
    "control.egress.policy.replace": "Politique réseau mise à jour",
    "control.egress.policy.revoke": "Politique réseau révoquée",
    "control.egress.attempt": "Tentative de sortie réseau",
    "control.session.prepare": "Préparation de session",
    "control.session.launch": "Lancement de session",
    "control.session.stop": "Arrêt de session (STOP)",
    "control.session.message": "Consigne de session",
    "control.worker.reserve": "Réservation de worker",
    "control.worker.start": "Démarrage de worker",
    "control.worker.stop": "Arrêt de worker",
    "tool.exec": "Exécution de commande",
    "tool.call": "Appel d’outil",
  },
  en: {
    "control.guard_v1.evaluate": "GuardPort evaluation",
    "control.guard_v1.revocation": "Kill-switch / Revocation",
    "control.guard_v1.genesis": "GuardPort genesis",
    "control.egress.policy.replace": "Egress policy updated",
    "control.egress.policy.revoke": "Egress policy revoked",
    "control.egress.attempt": "Egress connection attempt",
    "control.session.prepare": "Session prepared",
    "control.session.launch": "Session launched",
    "control.session.stop": "Session stopped (STOP)",
    "control.session.message": "Session instruction",
    "control.worker.reserve": "Worker reserved",
    "control.worker.start": "Worker started",
    "control.worker.stop": "Worker stopped",
    "tool.exec": "Command execution",
    "tool.call": "Tool invocation",
  },
};

export function humanEventKind(kind: string, locale: Locale): string {
  const exact = EVENT_KIND_MAP[locale][kind];
  if (exact) return exact;
  if (kind.startsWith("control.egress.")) {
    return locale === "fr" ? "Contrôle de sortie réseau" : "Egress control event";
  }
  if (kind.startsWith("control.session.")) {
    return locale === "fr" ? "Pilotage de session" : "Session control event";
  }
  if (kind.startsWith("control.worker.")) {
    return locale === "fr" ? "Cycle de vie worker" : "Worker lifecycle";
  }
  if (kind.startsWith("control.broker.")) {
    return locale === "fr" ? "Supervision broker" : "Broker supervision";
  }
  return kind
    .replace(/^control\./, "")
    .split(/[._-]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}

const CONFIG_KEY_LABELS: Record<Locale, Record<string, string>> = {
  fr: {
    "build/product_version": "Version du produit",
    "topology/source_profile": "Profil de sources",
    "identity/local_credentials": "Identité locale nominative",
    "identity/oidc": "Authentification SSO (OIDC)",
    "identity/oidc_transport": "Transport OIDC",
    "identity/oidc_close_debt": "Clôtures OIDC en attente",
    "identity/oidc_close_debt_count": "Nombre de clôtures en attente",
    "identity/oidc_close_debt_unattributed": "Clôtures sans attribution",
    "identity/oidc_close_debt_unattributed_dropped": "Clôtures sans attribution écartées",
    "identity/oidc_close_debt_oldest_age_seconds": "Ancienneté maximale des clôtures",
    "identity/oidc_close_debt_last_failure": "Dernier incident de clôture",
    "storage/backend": "Moteur de stockage",
    "storage/tls_profile": "Chiffrement TLS stockage",
    "storage/store_format": "Schéma de stockage",
    "storage/human_rights_marker": "Marqueur des droits humains",
    "decision/engine": "Moteur de décision actif",
    "decision/selection": "Mode de sélection du moteur",
    "runtime/declared_runtime_kinds": "Runtimes d’exécution déclarés",
    "runtime/kubernetes_held_create": "Création Kubernetes réservée",
    "egress/mode": "Politique de sorties réseau",
    "providers/availability": "Disponibilité des clients IA",
  },
  en: {
    "build/product_version": "Product version",
    "topology/source_profile": "Source profile",
    "identity/local_credentials": "Local nominative identity",
    "identity/oidc": "SSO authentication (OIDC)",
    "identity/oidc_transport": "OIDC transport security",
    "identity/oidc_close_debt": "Pending OIDC closures",
    "identity/oidc_close_debt_count": "Pending closure count",
    "identity/oidc_close_debt_unattributed": "Unattributed closures",
    "identity/oidc_close_debt_unattributed_dropped": "Dropped unattributed closures",
    "identity/oidc_close_debt_oldest_age_seconds": "Oldest pending closure age",
    "identity/oidc_close_debt_last_failure": "Last closure failure",
    "storage/backend": "Storage engine",
    "storage/tls_profile": "Storage TLS profile",
    "storage/store_format": "Storage schema version",
    "storage/human_rights_marker": "Human rights marker",
    "decision/engine": "Active decision engine",
    "decision/selection": "Engine selection mode",
    "runtime/declared_runtime_kinds": "Declared execution runtimes",
    "runtime/kubernetes_held_create": "Kubernetes reserved creation",
    "egress/mode": "Network egress policy",
    "providers/availability": "AI client availability",
  },
};

const CONFIG_VALUE_LABELS: Record<Locale, Record<string, string>> = {
  fr: {
    owned_sources: "Sources possédées (V1 natif)",
    enabled: "Activé",
    disabled: "Désactivé",
    native_intent_only: "OIDC natif (PKCE S256)",
    https_only: "HTTPS strict",
    isolated_demo_http: "HTTP loopback démo",
    sqlite: "SQLite local",
    mysql: "MySQL distant",
    not_applicable: "Non applicable",
    installed: "Installé et actif",
    absent: "Absent",
    jev_typesafe: "Jev réel (TypeSafe)",
    deterministic_rust: "Moteur Rust déterministe",
    local_small_model: "Petit modèle local",
    environment: "Configuration environnement",
    docker: "Docker",
    podman: "Podman",
    kubernetes: "Kubernetes",
    "docker,podman": "Docker, Podman",
    not_configured: "Non configuré",
    unknown: "Non observé",
    none: "Aucun",
    deny_by_default: "Refus par défaut",
    mediated: "Médié par le contrôle",
  },
  en: {
    owned_sources: "Owned sources (V1 native)",
    enabled: "Enabled",
    disabled: "Disabled",
    native_intent_only: "Native OIDC (PKCE S256)",
    https_only: "Strict HTTPS",
    isolated_demo_http: "Loopback demo HTTP",
    sqlite: "Local SQLite",
    mysql: "Remote MySQL",
    not_applicable: "Not applicable",
    installed: "Installed & active",
    absent: "Absent",
    jev_typesafe: "Real Jev (TypeSafe)",
    deterministic_rust: "Deterministic Rust engine",
    local_small_model: "Local small model",
    environment: "Environment config",
    docker: "Docker",
    podman: "Podman",
    kubernetes: "Kubernetes",
    "docker,podman": "Docker, Podman",
    not_configured: "Not configured",
    unknown: "Not observed",
    none: "None",
    deny_by_default: "Deny by default",
    mediated: "Control-mediated",
  },
};

export function humanConfigKey(axis: string, key: string, locale: Locale): string {
  return CONFIG_KEY_LABELS[locale][`${axis}/${key}`] ?? key.replace(/_/g, " ");
}

export function humanConfigValue(value: string, locale: Locale): string {
  const exact = CONFIG_VALUE_LABELS[locale][value];
  if (exact) return exact;
  if (/^\d+$/.test(value)) return value;
  if (/^\d+\.\d+\.\d+/.test(value)) return value;
  return value.replace(/_/g, " ");
}

/** Human-readable relative date ("il y a 3 min" / "3 min ago") + exact localized timestamp for hover tooltip. */
export function formatRelativeTime(iso: string | null | undefined, locale: Locale, nowMs = Date.now()): { relative: string; exact: string } {
  if (!iso) {
    return {
      relative: locale === "fr" ? "Non observé" : "Not observed",
      exact: locale === "fr" ? "Date inconnue" : "Unknown timestamp",
    };
  }
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) {
    return {
      relative: locale === "fr" ? "Inconnu" : "Unknown",
      exact: iso,
    };
  }
  const exact = new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(new Date(ts));

  const diffSec = Math.round((ts - nowMs) / 1000);
  const absSec = Math.abs(diffSec);
  const rtf = new Intl.RelativeTimeFormat(locale === "fr" ? "fr" : "en", { numeric: "auto", style: "short" });

  if (absSec < 10) {
    return { relative: locale === "fr" ? "à l’instant" : "just now", exact };
  }
  if (absSec < 60) {
    return { relative: rtf.format(diffSec, "second"), exact };
  }
  const diffMin = Math.round(diffSec / 60);
  if (Math.abs(diffMin) < 60) {
    return { relative: rtf.format(diffMin, "minute"), exact };
  }
  const diffHour = Math.round(diffMin / 60);
  if (Math.abs(diffHour) < 24) {
    return { relative: rtf.format(diffHour, "hour"), exact };
  }
  const diffDay = Math.round(diffHour / 24);
  if (Math.abs(diffDay) < 30) {
    return { relative: rtf.format(diffDay, "day"), exact };
  }
  return {
    relative: new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", { dateStyle: "medium" }).format(new Date(ts)),
    exact,
  };
}

export function formatDurationSeconds(seconds: number, locale: Locale): string {
  const s = Math.max(0, Math.floor(seconds));
  const hours = Math.floor(s / 3600);
  const min = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (hours > 0) {
    if (min > 0) return locale === "fr" ? `${hours} h ${min} min` : `${hours}h ${min}m`;
    return locale === "fr" ? `${hours} h` : `${hours}h`;
  }
  if (min > 0) return locale === "fr" ? `${min} min ${rem} s` : `${min}m ${rem}s`;
  return locale === "fr" ? `${rem} s` : `${rem}s`;
}
