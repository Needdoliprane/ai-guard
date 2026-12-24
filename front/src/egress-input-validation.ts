export type EgressInputValidation = { valid: true; normalized: string } | { valid: false; message: string };

// AUD-P5-AIGUARD-023: Reject whitespace, HTML/shell separators, ASCII control chars,
// and Unicode BiDi override/embedding/isolate spoofing code points.
// eslint-disable-next-line no-control-regex
const UNSAFE_CHARS_RE = /[\s<>'"`;\\\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;
const IPV4_CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,3}))?$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function isPrivateOrReservedIpv4(octets: [number, number, number, number]): boolean {
  const [a, b] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

/** Strict RFC 4291 IPv6 validator (exact 8 hextets without `::`, <= 7 with single `::`). */
export function isValidIpv6Address(raw: string): boolean {
  const addr = raw.replace(/^\[|\]$/g, "").toLowerCase();
  if (!addr || !addr.includes(":")) return false;
  if (!/^[0-9a-f:]+$/.test(addr)) return false;
  if (addr.includes(":::")) return false;
  const halves = addr.split("::");
  if (halves.length > 2) return false;
  const parsePart = (part: string): string[] | null => {
    if (part === "") return [];
    const groups = part.split(":");
    if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
    return groups;
  };
  if (halves.length === 1) {
    const groups = parsePart(halves[0]!);
    return groups !== null && groups.length === 8;
  }
  const left = parsePart(halves[0]!);
  const right = parsePart(halves[1]!);
  if (!left || !right) return false;
  return left.length + right.length <= 7;
}

function isNonPublicIpv6(raw: string): boolean {
  const addr = raw.replace(/^\[|\]$/g, "").toLowerCase();
  const halves = addr.split("::");
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  const full = [...left, ...Array<string>(Math.max(0, missing)).fill("0"), ...right].map((g) => parseInt(g, 16));
  if (full.length !== 8 || full.some((v) => !Number.isFinite(v))) return true;
  const first = full[0]!;
  // Only IANA Global Unicast 2000::/3 (excluding 2001:db8::/32 documentation) is public.
  if ((first & 0xe000) !== 0x2000) return true;
  if (first === 0x2001 && full[1] === 0x0db8) return true;
  return false;
}

const FORBIDDEN_INTERNAL_SUFFIXES = [
  ".localhost",
  ".svc.cluster.local",
  ".cluster.local",
  ".svc",
  ".internal",
  ".local",
  ".home.arpa",
  ".lan",
  ".corp",
  ".localdomain",
];

/** Validates a manual egress host, IPv4/IPv6 literal, or CIDR target with actionable FR/EN errors. */
export function validateEgressTargetInput(
  raw: string,
  locale: "fr" | "en",
  options?: { blockNonPublicTargets?: boolean },
): EgressInputValidation {
  const blockNonPublicTargets = options?.blockNonPublicTargets ?? false;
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
          ? "Caractères non autorisés (espaces, balises, BiDi ou séparateurs interdits)."
          : "Invalid characters (spaces, angle brackets, BiDi controls, or shell separators are not allowed).",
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
    if (blockNonPublicTargets && isNonPublicIpv6(addrPart)) {
      return {
        valid: false,
        message:
          locale === "fr"
            ? "Adresse IPv6 interne/boucle locale bloquée (anti-SSRF)."
            : "Internal/loopback IPv6 address blocked (anti-SSRF).",
      };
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
            ? "Adresse IPv4 ou CIDR invalide (format attendu : 192.0.2.1 ou 203.0.113.0/24)."
            : "Invalid IPv4 or CIDR syntax (expected e.g. 192.0.2.1 or 203.0.113.0/24).",
      };
    }
    const octets: [number, number, number, number] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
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
    if (blockNonPublicTargets && isPrivateOrReservedIpv4(octets)) {
      return {
        valid: false,
        message:
          locale === "fr"
            ? "Adresse IPv4 privée/métadonnées/boucle locale bloquée (anti-SSRF)."
            : "Private/metadata/loopback IPv4 address blocked (anti-SSRF).",
      };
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
  if (
    blockNonPublicTargets &&
    (normalized === "localhost" ||
      normalized === "instance-data" ||
      normalized === "metadata.goog" ||
      normalized === "metadata.google.internal" ||
      FORBIDDEN_INTERNAL_SUFFIXES.some((s) => normalized.endsWith(s)) ||
      labels.length < 2)
  ) {
    return {
      valid: false,
      message:
        locale === "fr"
          ? "Destination interne/cluster bloquée par défaut (anti-SSRF)."
          : "Internal/cluster destination blocked by default (anti-SSRF).",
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

export interface ParsedBulkDestination {
  host: string;
  port: number;
  protocol: "http" | "https" | "tcp";
}

/**
 * AUD-P5-AIGUARD-023: Parses line/JSON/comma-delimited bulk egress destinations
 * without corrupting unbracketed IPv6 addresses (`::1`, `2001:db8::1`).
 */
export function parseBulkDestinations(raw: string): ParsedBulkDestination[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const results: ParsedBulkDestination[] = [];
  const pushClean = (hostRaw: string, portRaw?: number, protoRaw?: string) => {
    const host = hostRaw.trim().toLowerCase().replace(/^\[|\]$/g, "");
    if (!host) return;
    const port =
      portRaw && Number.isInteger(portRaw) && portRaw >= 1 && portRaw <= 65535 ? portRaw : 443;
    const protocol: ParsedBulkDestination["protocol"] =
      protoRaw === "http" || protoRaw === "https" || protoRaw === "tcp"
        ? protoRaw
        : port === 80
          ? "http"
          : port === 443
            ? "https"
            : "tcp";
    results.push({ host, port, protocol });
  };

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      const arr = Array.isArray(parsed)
        ? parsed
        : parsed &&
            typeof parsed === "object" &&
            Array.isArray((parsed as { destinations?: unknown }).destinations)
          ? (parsed as { destinations: unknown[] }).destinations
          : [];
      for (const entry of arr) {
        if (typeof entry === "string") {
          for (const sub of parseBulkDestinations(entry)) results.push(sub);
        } else if (entry && typeof entry === "object") {
          const obj = entry as { host?: unknown; name?: unknown; port?: unknown; protocol?: unknown };
          const h = typeof obj.host === "string" ? obj.host : typeof obj.name === "string" ? obj.name : "";
          const p = typeof obj.port === "number" ? obj.port : Number(obj.port ?? 443);
          const pr = typeof obj.protocol === "string" ? obj.protocol : undefined;
          pushClean(h, p, pr);
        }
      }
      return results;
    } catch {
      // Fall through to line-by-line parsing
    }
  }

  const parseHostPort = (rawTarget: string, defaultPort: number, defaultProto?: string) => {
    const clean = rawTarget.trim();
    if (!clean) return;
    if (clean.startsWith("[")) {
      const closeIdx = clean.indexOf("]");
      if (closeIdx > 1) {
        const hostPart = clean.slice(1, closeIdx);
        const tail = clean.slice(closeIdx + 1);
        if (tail.startsWith(":") && /^\d+$/.test(tail.slice(1))) {
          pushClean(hostPart, Number(tail.slice(1)), defaultProto);
          return;
        }
        pushClean(hostPart, defaultPort, defaultProto);
        return;
      }
    }
    const firstColon = clean.indexOf(":");
    const lastColon = clean.lastIndexOf(":");
    if (firstColon > 0 && firstColon === lastColon && /^\d+$/.test(clean.slice(lastColon + 1))) {
      pushClean(clean.slice(0, lastColon), Number(clean.slice(lastColon + 1)), defaultProto);
    } else {
      pushClean(clean, defaultPort, defaultProto);
    }
  };

  for (const line of trimmed.split(/\r?\n/)) {
    const noComment = line.replace(/#.*$/, "").trim();
    if (!noComment) continue;
    for (const token of noComment.split(/[,\s;]+/)) {
      const item = token.trim();
      if (!item) continue;
      const sepIdx = item.indexOf("://");
      if (sepIdx > 0) {
        const scheme = item.slice(0, sepIdx).toLowerCase();
        if (scheme === "http" || scheme === "https") {
          const rest = item.slice(sepIdx + 3);
          const slashIdx = rest.indexOf("/");
          const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
          parseHostPort(authority, scheme === "http" ? 80 : 443, scheme);
          continue;
        }
      }
      parseHostPort(item, 443, "https");
    }
  }
  return results;
}

/**
 * AUD-P5-AIGUARD-023: Parses and validates bulk egress destinations, rejecting
 * SSRF/private/loopback/internal-cluster/BiDi/XSS targets fail-closed.
 */
export function parseAndValidateBulkDestinations(
  raw: string,
  locale: "fr" | "en",
): { valid: ParsedBulkDestination[]; rejected: string[] } {
  const parsed = parseBulkDestinations(raw);
  const valid: ParsedBulkDestination[] = [];
  const rejected: string[] = [];
  for (const d of parsed) {
    const check = validateEgressTargetInput(d.host, locale, { blockNonPublicTargets: true });
    if (!check.valid) {
      rejected.push(`${d.host} (${check.message})`);
      continue;
    }
    valid.push({ ...d, host: check.normalized });
  }
  return { valid, rejected };
}
