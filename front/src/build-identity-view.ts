import { el, button } from "./dom.ts";
import { BuildIdentityStore, BuildIdentityAnnouncements, identityRows, identitySummary } from "./build-identity.ts";
import type { FrontendIdentity, IdentityReading } from "./build-identity.ts";

export type BuildDotState = "match" | "mismatch" | "unknown";

export function componentDotState(frontend: FrontendIdentity, reading: IdentityReading): BuildDotState {
  if (reading.kind !== "available") return "unknown";
  const peer = reading.identity;
  if (peer.version !== frontend.version) return "mismatch";
  if (frontend.build.id !== null && peer.build.id !== null && peer.build.id !== frontend.build.id) return "mismatch";
  if (frontend.build.revision !== null && peer.build.revision !== null &&
      peer.build.revision.toLowerCase() !== frontend.build.revision.toLowerCase()) return "mismatch";
  if (frontend.build.id !== null && peer.build.id === null) return "unknown";
  return "match";
}

function dot(component: string, state: BuildDotState) {
  const node = el("span", "build-dot");
  node.dataset.component = component;
  node.dataset.state = state;
  const label = state === "match" ? "concordant" : state === "mismatch" ? "différent" : "inconnu";
  node.title = `${component} : ${label}`;
  return node;
}

/** Remains outside authenticated collections, including while those are purged. */
export function buildIdentityFooter(frontend: FrontendIdentity, request: typeof fetch = fetch) {
  const store = new BuildIdentityStore(request);
  const summaryText = el("span", "build-summary-state");
  const dots = el("span", "build-dots", dot("Interface", "match"), dot("Dashboard", "unknown"), dot("Gateway", "unknown"));
  dots.setAttribute("aria-hidden", "true");
  const sep = el("span", "build-summary-sep", "·");
  sep.setAttribute("aria-hidden", "true");
  const summary = el("summary", "build-summary", el("strong", "", `ai-guard ${frontend.version}`),
    dots, el("span", "build-summary-id", `Build : ${frontend.build.id ?? "inconnu"}`), sep, summaryText);
  const rows = el("dl", "build-rows");
  const announcement = el("p", "sr-only");
  announcement.setAttribute("role", "status");
  let busy = true;
  const retry = button("Relire les versions", "button button-secondary build-refresh", () => { if (!busy) void store.refresh(); }, "refresh");
  const details = el("details", "build-details", summary, rows,
    el("p", "build-note", "Identités descriptives uniquement (hors disponibilité, compatibilité ou qualification)."), retry);
  const footer = el("footer", "build-identity", details, announcement);
  footer.setAttribute("aria-label", "Versions d’ai-guard");
  const announcements = new BuildIdentityAnnouncements(frontend, (message) => { announcement.textContent = message; });
  store.subscribe((state) => {
    const comparison = identitySummary(frontend, state);
    summaryText.textContent = comparison.message;
    summaryText.className = comparison.mismatch ? "build-summary-state build-mismatch" : "build-summary-state";
    dots.replaceChildren(
      dot("Interface", comparison.mismatch ? "mismatch" : "match"),
      dot("Dashboard", componentDotState(frontend, state.dashboard)),
      dot("Gateway", componentDotState(frontend, state.gateway)),
    );
    busy = state.dashboard.kind === "loading" || state.gateway.kind === "loading";
    retry.setAttribute("aria-disabled", String(busy));
    rows.replaceChildren(...identityRows(frontend, state).map((row) => el("div", "build-row",
      el("dt", "", row.label), el("dd", "", el("strong", "", row.version ?? "Version inconnue"),
        el("span", "build-reading", row.message), row.build ? el("span", "build-metadata",
          el("span", "", `Build : ${row.build.id ?? "inconnu"}`), el("span", "", `Révision : ${row.build.revision ?? "inconnue"}`)) : null))));
    announcements.update(state);
  });
  void store.refresh();
  return { node: footer, close: () => store.close() };
}
