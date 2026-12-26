// Pure, zero-secret, formula-injection-safe CSV and Markdown exporters for Audit Journal events.
// Pure: no DOM, no network, no clock.
import { collectDataWorkspaceOptions, formatDataWorkspaceLabel } from "./data-workspace-display.ts";
import type { HumanEvent } from "./human-model.ts";
import {
  humanEventKind,
  humanEventSource,
  humanGuardScopeLabel,
  humanResourceLabel,
  stripBidiControls,
  type Locale,
} from "./human-display.ts";

// Neutralizes spreadsheet formula injection (OWASP CSV Injection: =, +, -, @, TAB, CR — even after whitespace).
const FORMULA_PREFIX_RE = /^[\t\r\n ]*[=+\-@\t\r]/;
const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
const SECRET_LINE_RE = /(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}|sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/gi;

function scrubText(raw: string | null | undefined): string {
  if (!raw) return "";
  return stripBidiControls(raw)
    .replace(CONTROL_CHARS_RE, " ")
    .replace(SECRET_LINE_RE, "[REDACTED]")
    .trim();
}

export function sanitizeCsvCell(raw: string | null | undefined): string {
  let clean = scrubText(raw).replace(/\r?\n/g, " ");
  if (FORMULA_PREFIX_RE.test(clean)) {
    clean = `'${clean}`;
  }
  return `"${clean.replace(/"/g, '""')}"`;
}

export function sanitizeMarkdownCell(raw: string | null | undefined): string {
  return scrubText(raw)
    .replace(/\r?\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function decisionLabel(decision: HumanEvent["metadata"]["decision"], locale: Locale): string {
  if (decision === "allow") return locale === "fr" ? "Autorisé" : "Allowed";
  if (decision === "deny") return locale === "fr" ? "Refusé" : "Denied";
  if (decision === "review") return locale === "fr" ? "À examiner" : "Review";
  return locale === "fr" ? "Sans avis" : "Unspecified";
}

function provenanceLabel(provenance: HumanEvent["metadata"]["provenance"], locale: Locale): string {
  if (provenance === "observed") return locale === "fr" ? "Observé" : "Observed";
  if (provenance === "declared") return locale === "fr" ? "Déclaré" : "Declared";
  return locale === "fr" ? "Inféré" : "Inferred";
}

export function eventCoverageLabel(coverage: HumanEvent["metadata"]["coverage"], locale: Locale): string {
  const values =
    locale === "fr"
      ? { native: "Native", observed: "Observée", generic: "Générique", partial: "Partielle" }
      : { native: "Native", observed: "Observed", generic: "Generic", partial: "Partial" };
  return values[coverage] ?? "";
}

export function journalResourceIndex(events: readonly HumanEvent[]) {
  const ordinals = new Map<string, number>();
  const key = ({ metadata: { resource } }: HumanEvent) => resource.kind + ":" + resource.resource_id;
  for (const event of events) {
    const id = key(event);
    if (!ordinals.has(id)) ordinals.set(id, ordinals.size);
  }
  return (event: HumanEvent, fallback: number) => ordinals.get(key(event)) ?? fallback;
}

/** The downloaded subset keeps the workspace labels of the full journal window. */
export function journalWorkspaces(events: readonly HumanEvent[], locale: Locale) {
  const choices = collectDataWorkspaceOptions(events.map(e => e.metadata), locale);
  const groups = new Map<string, string[]>();
  for (const { id, label } of choices) {
    const ids = groups.get(label) ?? [];
    ids.push(id);
    groups.set(label, ids);
  }
  const names = new Map<string, string>();
  for (const [label, ids] of groups) {
    ids.sort().forEach((id, i) => names.set(id, ids.length > 1 ? `${label} #${i + 1}` : label));
  }
  return {
    options: choices.map(option => ({ ...option, label: names.get(option.id) ?? option.label })),
    label: (metadata: HumanEvent["metadata"]) =>
      names.get(metadata.data_workspace_id ?? "") ??
      formatDataWorkspaceLabel(metadata.data_workspace_slug, metadata.data_workspace_id, locale),
  };
}

export function formatAuditEventsCsv(
  events: readonly HumanEvent[], locale: Locale, resourceIndex = journalResourceIndex(events),
  workspaceLabel = journalWorkspaces(events, locale).label,
): string {
  const headers =
    locale === "fr"
      ? ["Date (UTC)", "Événement", "Acteur", "Ressource", "Provenance", "Décision", "Source", "Couverture", "Espace métier"]
      : ["Timestamp (UTC)", "Event", "Actor", "Resource", "Provenance", "Decision", "Source", "Coverage", "Data workspace"];

  const rows = [headers.map(sanitizeCsvCell).join(",")];
  for (let idx = 0; idx < events.length; idx++) {
    const ev = events[idx]!;
    const actor = ev.metadata.actor_display_name
      ? humanGuardScopeLabel(ev.metadata.actor_display_name, locale)
      : locale === "fr"
        ? "Acteur non renseigné"
        : "Actor not supplied";
    const resource = humanResourceLabel(
      { resource: ev.metadata.resource, display_name: ev.metadata.resource_display_name },
      resourceIndex(ev, idx),
      locale,
    );
    rows.push(
      [
        ev.metadata.received_at,
        humanEventKind(ev.metadata.kind, locale),
        actor,
        resource,
        provenanceLabel(ev.metadata.provenance, locale),
        decisionLabel(ev.metadata.decision, locale),
        humanEventSource(ev.metadata.source, locale),
        eventCoverageLabel(ev.metadata.coverage, locale),
        workspaceLabel(ev.metadata) ?? "",
      ]
        .map(sanitizeCsvCell)
        .join(","),
    );
  }
  return rows.join("\r\n") + "\r\n";
}

export function formatAuditEventsMarkdown(
  events: readonly HumanEvent[],
  options: { locale: Locale; workspaceName: string; exportedAtIso: string; filterSummary?: string; resourceIndex?: ReturnType<typeof journalResourceIndex>;
    workspaceLabel?: ReturnType<typeof journalWorkspaces>["label"] },
): string {
  const { locale, workspaceName, exportedAtIso, filterSummary, resourceIndex = journalResourceIndex(events) } = options;
  const workspaceLabel = options.workspaceLabel ?? journalWorkspaces(events, locale).label;
  const title = locale === "fr" ? "# Journal d’activité — ai-guard" : "# Activity Log — ai-guard";
  const lines = [
    title,
    "",
    `- **${locale === "fr" ? "Espace" : "Workspace"}**: ${sanitizeMarkdownCell(workspaceName)}`,
    `- **${locale === "fr" ? "Exporté le (UTC)" : "Exported at (UTC)"}**: ${sanitizeMarkdownCell(exportedAtIso)}`,
    `- **${locale === "fr" ? "Événements inclus" : "Included events"}**: ${events.length}`,
  ];
  if (filterSummary?.trim()) {
    lines.push(`- **${locale === "fr" ? "Filtres actifs" : "Active filters"}**: ${sanitizeMarkdownCell(filterSummary)}`);
  }
  lines.push("");

  const headers =
    locale === "fr"
      ? ["Date (UTC)", "Événement", "Acteur", "Ressource", "Provenance", "Décision", "Source", "Couverture", "Espace métier"]
      : ["Timestamp (UTC)", "Event", "Actor", "Resource", "Provenance", "Decision", "Source", "Coverage", "Data workspace"];

  lines.push(`| ${headers.join(" | ")} |`);
  lines.push(`| ${headers.map(() => "---").join(" | ")} |`);

  for (let idx = 0; idx < events.length; idx++) {
    const ev = events[idx]!;
    const actor = ev.metadata.actor_display_name
      ? humanGuardScopeLabel(ev.metadata.actor_display_name, locale)
      : locale === "fr"
        ? "Acteur non renseigné"
        : "Actor not supplied";
    const resource = humanResourceLabel(
      { resource: ev.metadata.resource, display_name: ev.metadata.resource_display_name },
      resourceIndex(ev, idx),
      locale,
    );
    const cols = [
      ev.metadata.received_at,
      humanEventKind(ev.metadata.kind, locale),
      actor,
      resource,
      provenanceLabel(ev.metadata.provenance, locale),
      decisionLabel(ev.metadata.decision, locale),
      humanEventSource(ev.metadata.source, locale),
      eventCoverageLabel(ev.metadata.coverage, locale),
      workspaceLabel(ev.metadata) ?? "",
    ].map(sanitizeMarkdownCell);
    lines.push(`| ${cols.join(" | ")} |`);
  }

  lines.push("");
  return lines.join("\n");
}
