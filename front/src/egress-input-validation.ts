export type EgressInputValidation = { valid: true; normalized: string } | { valid: false; message: string };

const UNSAFE_CHARS_RE = /[\s<>'"`;\\]/;
const IPV4_CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,3}))?$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function isValidIpv6Address(raw: string): boolean {
  const addr = raw.replace(/^\[|\]$/g, "");
  if (!addr || !addr.includes(":")) return false;
  if (!/^[0-9a-f:.]+$/i.test(addr)) return false;
  const parts = addr.split("::");
  if (parts.length > 2) return false;
  const groups = addr.split(":").filter(Boolean);
  return groups.length >= 1 && groups.length <= 8 && groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g));
}

/** Validates a manual egress host, IPv4/IPv6 literal, or CIDR target with actionable FR/EN errors. */
export function validateEgressTargetInput(raw: string, locale: "fr" | "en"): EgressInputValidation {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      valid: false,
      message: locale === "fr" ? "Saisissez un nom de domaine ou une cible." : "Enter a host name or target.",
    };
  }
  if (trimmed.length > 253) {
    return {
      valid: false,
      message:
        locale === "fr"
          ? "Nom d’hôte trop long (253 caractères maximum)."
          : "Host name is too long (253 characters max).",
    };
  }
  if (UNSAFE_CHARS_RE.test(trimmed)) {
    return {
      valid: false,
      message:
        locale === "fr"
          ? "Caractères non autorisés (espaces, balises ou séparateurs interdits)."
          : "Invalid characters (spaces, angle brackets, or shell separators are not allowed).",
    };
  }
  if (trimmed.includes("://")) {
    return {
      valid: false,
      message:
        locale === "fr"
          ? "Saisissez uniquement le domaine ou l’IP sans protocole (ex. api.github.com)."
          : "Enter only the host or IP without a URL scheme (e.g. api.github.com).",
    };
  }

  // IPv6 or IPv6/CIDR
  if (trimmed.includes(":")) {
    const slashIdx = trimmed.indexOf("/");
    const addrPart = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
    const prefixPart = slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : null;
    if (!isValidIpv6Address(addrPart)) {
      return {
        valid: false,
        message: locale === "fr" ? "Adresse IPv6 invalide." : "Invalid IPv6 address.",
      };
    }
    if (prefixPart !== null) {
      const prefix = Number(prefixPart);
      if (!/^\d{1,3}$/.test(prefixPart) || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
        return {
          valid: false,
          message: locale === "fr" ? "Masque CIDR IPv6 invalide (/0 à /128)." : "Invalid IPv6 CIDR prefix (/0 to /128).",
        };
      }
    }
    return { valid: true, normalized: trimmed.toLowerCase() };
  }

  // Dotted numeric IPv4 / CIDR or malformed numeric CIDR
  const slashIdx = trimmed.indexOf("/");
  const baseHost = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
  if (slashIdx >= 0 || /^\d+(?:\.\d+)+$/.test(baseHost)) {
    const m = IPV4_CIDR_RE.exec(trimmed);
    if (!m) {
      return {
        valid: false,
        message:
          locale === "fr"
            ? "Adresse IPv4 ou CIDR invalide (format attendu : 192.0.2.1 ou 10.0.0.0/24)."
            : "Invalid IPv4 or CIDR syntax (expected e.g. 192.0.2.1 or 10.0.0.0/24).",
      };
    }
    const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      return {
        valid: false,
        message:
          locale === "fr"
            ? "Adresse IPv4 invalide : chaque octet doit être compris entre 0 et 255."
            : "Invalid IPv4 address: each octet must be between 0 and 255.",
      };
    }
    if (m[5] !== undefined) {
      const prefix = Number(m[5]);
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
        return {
          valid: false,
          message:
            locale === "fr"
              ? "Masque CIDR invalide : le préfixe IPv4 doit être compris entre /0 et /32."
              : "Invalid CIDR prefix: IPv4 prefix must be between /0 and /32.",
        };
      }
    }
    return { valid: true, normalized: trimmed };
  }

  // FQDN hostname
  const normalized = trimmed.replace(/\.$/, "").toLowerCase();
  const labels = normalized.split(".");
  if (labels.length === 0 || labels.some((label) => !DOMAIN_LABEL_RE.test(label))) {
    return {
      valid: false,
      message:
        locale === "fr"
          ? "Nom de domaine invalide (ex. api.github.com)."
          : "Invalid host name (e.g. api.github.com).",
    };
  }
  return { valid: true, normalized };
}

/** Validates an egress port string (1..65535 integer). */
export function validateEgressPortInput(
  raw: string,
  locale: "fr" | "en",
): { valid: true; port: number } | { valid: false; message: string } {
  const trimmed = raw.trim();
  const parsed = Number(trimmed);
  if (!/^\d+$/.test(trimmed) || !Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    return {
      valid: false,
      message:
        locale === "fr"
          ? "Port invalide : saisissez un entier compris entre 1 et 65535."
          : "Invalid port: enter an integer between 1 and 65535.",
    };
  }
  return { valid: true, port: parsed };
}
