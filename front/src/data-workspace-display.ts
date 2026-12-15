// Pure display helpers for business/data workspaces (`ovpt.workspaces.v1`).
// Never exposes raw UUIDs alone on the UI facade and keeps local open-source mode clutter-free.

export interface DataWorkspaceRef {
  data_workspace_id?: string | null;
  data_workspace_slug?: string | null;
}

export interface DataWorkspaceOption {
  id: string;
  slug?: string;
  label: string;
  count: number;
}

const UPPERCASE_ACRONYMS = new Set([
  "rh",
  "hr",
  "it",
  "si",
  "sirh",
  "dsi",
  "daf",
  "drh",
  "crm",
  "erp",
  "ai",
  "ia",
  "qa",
  "dev",
  "ops",
  "sec",
  "soc",
  "rgpd",
  "gdpr",
  "api",
  "sre",
  "k8s",
]);

const SPECIAL_TOKENS: Record<string, string> = {
  rd: "R&D",
};

/**
 * Formats a readable business workspace name from `data_workspace_slug`.
 * Strips technical prefixes (`ws-`, `workspace-`) and never renders a bare UUID on the user-facing facade.
 */
export function formatDataWorkspaceLabel(
  slug?: string | null,
  id?: string | null,
  locale: "fr" | "en" = "fr",
): string | null {
  const cleanSlug = typeof slug === "string" ? slug.trim() : "";
  if (cleanSlug.length > 0) {
    if (cleanSlug.toLowerCase() === "public") {
      return locale === "fr" ? "Espace Public" : "Public Workspace";
    }
    const stripped = cleanSlug.replace(/^(?:ws|workspace)[-_]+/i, "");
    const effective = stripped.length > 0 ? stripped : cleanSlug;
    const words = effective
      .split(/[-_]+/)
      .filter((part) => part.length > 0)
      .map((part) => {
        const lower = part.toLowerCase();
        if (Object.hasOwn(SPECIAL_TOKENS, lower)) return SPECIAL_TOKENS[lower];
        if (UPPERCASE_ACRONYMS.has(lower)) return lower.toUpperCase();
        return lower.charAt(0).toUpperCase() + lower.slice(1);
      });
    if (words.length > 0) return words.join(" ");
  }
  const cleanId = typeof id === "string" ? id.trim() : "";
  if (cleanId.length > 0) {
    return locale === "fr" ? "Espace métier confiné" : "Scoped Workspace";
  }
  return null;
}

/**
 * Collects unique business workspace filter options with live item counts.
 * Returns an empty array in local open-source mode (zero workspace chrome rendered).
 */
export function collectDataWorkspaceOptions(
  items: Iterable<DataWorkspaceRef>,
  locale: "fr" | "en" = "fr",
): DataWorkspaceOption[] {
  const byId = new Map<string, DataWorkspaceOption>();
  for (const item of items) {
    const id = typeof item.data_workspace_id === "string" ? item.data_workspace_id.trim() : "";
    if (!id) continue;
    const slug =
      typeof item.data_workspace_slug === "string" && item.data_workspace_slug.trim().length > 0
        ? item.data_workspace_slug.trim()
        : undefined;
    const existing = byId.get(id);
    if (!existing) {
      const label = formatDataWorkspaceLabel(slug, id, locale) ?? (locale === "fr" ? "Espace métier" : "Workspace");
      byId.set(id, { id, ...(slug ? { slug } : {}), label, count: 1 });
    } else {
      existing.count += 1;
      if (!existing.slug && slug) {
        existing.slug = slug;
        existing.label = formatDataWorkspaceLabel(slug, id, locale) ?? existing.label;
      }
    }
  }
  return Array.from(byId.values()).sort((a, b) => a.label.localeCompare(b.label, locale));
}
