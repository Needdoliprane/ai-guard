// French presentation helpers for control-plane error messages, context expiry countdowns, and plain-text bidi isolation.
// Pure: no DOM, no CSS, no network, no clock.

export const CONVERSATION_INCOMPATIBLE = "Le profil, le protocole ou la révision du client diffère du choix retenu pour cette cible.";
export const CONVERSATION_UNAVAILABLE = "Le broker n’a pas annoncé un adaptateur conversationnel compatible.";

const EXACT_MESSAGES: Readonly<Record<string, string>> = {
  "Select a current authorized context.": "Choisissez un contexte autorisé en cours de validité.",
  "The selected human source coverage is unavailable.": "La couverture de la source humaine sélectionnée est indisponible.",
  "The retained source is busy. Retry the same request.": "La source est temporairement occupée. Réessayez la même demande.",
  "The human gateway is unavailable.": "La passerelle de contrôle est temporairement indisponible.",
  "The required audit store is unavailable.": "Le journal d’audit obligatoire est indisponible.",
  "Persistent session store or audit is unavailable.": "Le journal d’audit ou le stockage de session est indisponible : opération bloquée par sécurité.",
  "The required identity or audit store is unavailable.": "Le service d’identité ou d’audit obligatoire est indisponible.",
  "The cursor control is unavailable.": "Le contrôle de pagination est temporairement indisponible.",
  "Cursor control unavailable.": "Le contrôle de pagination est temporairement indisponible.",
  "Live stream capacity is temporarily full.": "La capacité du flux en direct est temporairement atteinte.",
  "Concurrent stream capacity is full.": "Trop de flux en direct sont ouverts simultanément.",
  "This context does not permit stopping a session.": "Ce contexte ne permet pas d’arrêter cette session.",
  "The requested resource is unavailable.": "La ressource demandée n’est pas disponible dans ce contexte.",
  "The audit read budget is exhausted.": "Le budget durable de lecture d’audit est atteint.",
  "Cursor invalid.": "Le curseur de pagination n’est plus valide.",
  "The supplied cursor is invalid.": "Le curseur de pagination n’est plus valide.",
  "Page refused.": "Lecture de page refusée par le contrôle.",
  "The selected context has expired.": "Le contexte sélectionné a expiré. Choisissez un nouveau contexte.",
  "The context has expired.": "Le contexte sélectionné a expiré. Choisissez un nouveau contexte.",
  "The selected context is no longer valid.": "Le contexte n’est plus valide ou a été révoqué. Choisissez un nouveau contexte.",
  "The context was revoked.": "Le contexte a été révoqué. Choisissez un nouveau contexte.",
  "Authentication is required.": "Une authentification est requise. Reconnectez-vous.",
  "The credential is invalid.": "Le credential personnel est refusé. Reconnectez-vous.",
  "The credential has expired.": "Votre credential personnel a expiré. Reconnectez-vous.",
  "Permission denied.": "Accès refusé pour ce contexte. Faites vérifier vos permissions.",
  "Access denied.": "Accès refusé pour ce contexte. Faites vérifier vos permissions.",
};

const CODE_FALLBACKS: Readonly<Record<string, string>> = {
  authentication_required: "Une authentification est requise. Reconnectez-vous.",
  credential_invalid: "Credential personnel refusé. Reconnectez-vous.",
  credential_expired: "Votre credential personnel a expiré. Reconnectez-vous.",
  identity_revoked: "Votre identité a été révoquée. Reconnectez-vous.",
  context_required: "Choisissez un contexte autorisé en cours de validité.",
  context_invalid: "Le contexte sélectionné n’est plus valide. Choisissez un nouveau contexte.",
  context_expired: "Le contexte sélectionné a expiré. Choisissez un nouveau contexte.",
  context_revoked: "Les autorisations ont changé ou le contexte a été révoqué. Choisissez un nouveau contexte.",
  permission_denied: "Action ou consultation refusée pour ce contexte. Faites vérifier vos permissions.",
  not_found: "Ressource ou session introuvable dans ce contexte autorisé.",
  invalid_request: "La demande ne respecte pas le contrat attendu par le contrôle.",
  invalid_cursor: "Le curseur de pagination n’est plus valide.",
  archived_selection: "Export arrêté. Une partie du journal est archivée hors ligne. Demandez les archives à l’opérateur.",
  capacity_exhausted: "Capacité temporairement atteinte côté contrôle. Réessayez dans un instant.",
  stream_admission_unavailable: "Admission du flux temporairement indisponible. Réessayez dans un instant.",
  audit_read_budget_exhausted: "Budget durable de lecture atteint.",
  identity_unavailable: "Le service de contrôle est temporairement indisponible.",
  audit_unavailable: "Le journal d’audit obligatoire est indisponible.",
  conflict: "Conflit détecté par le contrôle sur la révision ou l’opération demandée.",
  secret_rejected: "Secret ou jeton détecté et bloqué (politique zéro-secret). Retirez toute donnée sensible avant de réessayer.",
  request_timeout: "La requête a expiré côté contrôle. Réessayez.",
  payload_too_large: "La requête dépasse la taille maximale autorisée (64 Kio).",
};

const RAW_ENGLISH_PREFIX = /^(?:The |Select |Invalid |Permission |Access |Authentication |Concurrent |Live stream |Cursor |Page |This context |A current |No authorized |Persistent )/;

/**
 * Translates raw English control-plane error strings to clear French while leaving already-localized French
 * messages and custom messages untouched.
 */
export function translateControlError(error: unknown): string {
  if (!(error instanceof Error)) return "Une erreur est survenue côté contrôle.";
  if (error.name === "TimeoutError") return "Délai de lecture dépassé. Réessayez.";
  const code = "code" in error && typeof error.code === "string" ? error.code : undefined;
  return translateControlMessage(error.message, code);
}

export function translateControlMessage(message: string, code?: string): string {
  if (code === "conversation_unavailable") return CONVERSATION_UNAVAILABLE;
  if (code === "conversation_incompatible") return CONVERSATION_INCOMPATIBLE;
  const trimmed = message.trim();
  if (!trimmed) return (code && CODE_FALLBACKS[code]) || "Une erreur est survenue côté contrôle.";
  const exact = EXACT_MESSAGES[trimmed];
  if (exact) return exact;
  if (trimmed.startsWith("The session STOP request is invalid.")) {
    return "La demande d’arrêt de session est invalide.";
  }
  if (trimmed.startsWith("This context does not permit ")) {
    return "Ce contexte n’autorise pas cette opération.";
  }
  if (RAW_ENGLISH_PREFIX.test(trimmed) && code && CODE_FALLBACKS[code]) {
    return CODE_FALLBACKS[code];
  }
  return message;
}

/** Formats remaining lifetime of an active context for the fixed header bar. */
export function formatContextRemaining(expiresAt: string, now: number): { label: string; urgent: boolean; expired: boolean } {
  const target = Date.parse(expiresAt);
  if (!Number.isFinite(target)) return { label: "Échéance inconnue", urgent: false, expired: false };
  const remainingSeconds = Math.max(0, Math.ceil((target - now) / 1000));
  if (remainingSeconds <= 0) return { label: "Contexte expiré", urgent: true, expired: true };
  if (remainingSeconds < 60) {
    return { label: `Expire dans ${remainingSeconds}\u00a0s`, urgent: true, expired: false };
  }
  const minutes = Math.floor(remainingSeconds / 60);
  const seconds = remainingSeconds % 60;
  return {
    label: seconds > 0 ? `Expire dans ${minutes}\u00a0min ${seconds}\u00a0s` : `Expire dans ${minutes}\u00a0min`,
    urgent: remainingSeconds <= 60,
    expired: false,
  };
}

/** Isolates untrusted display names / organization names in plain-text contexts where `<bdi>` cannot be used. */
export function isolateBidiText(value: string): string {
  return `\u2068${value}\u2069`;
}
