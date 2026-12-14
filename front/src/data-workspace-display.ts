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

/**
 * Formats a readable business workspace name from `data_workspace_slug`.
 * Never renders a bare UUID on the user-facing facade.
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
    const words = cleanSlug
      .split(/[-_]+/)
      .filter((part) => part.length > 0)
      .map((part) => {
        const lower = part.toLowerCase();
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
 * Collects unique business workspace filter options from a list of items.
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
    if (!existing || (!existing.slug && slug)) {
      const label = formatDataWorkspaceLabel(slug, id, locale) ?? (locale === "fr" ? "Espace métier" : "Workspace");
      byId.set(id, { id, ...(slug ? { slug } : {}), label });
    }
  }
  return Array.from(byId.values()).sort((a, b) => a.label.localeCompare(b.label, locale));
}
