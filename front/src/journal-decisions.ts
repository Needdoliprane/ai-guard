import { el, svgNode } from "./dom.ts";
import { chartSvg } from "./overview-chart.ts";
import type { HumanEvent } from "./human-model.ts";

const categories = [
  ["allow", "Autorisés", "var(--teal-text)"],
  ["deny", "Refusés", "var(--red-text)"],
  ["review", "À examiner", "var(--amber-text)"],
  ["none", "Décision non fournie", "var(--muted)"],
] as const;

export type DecisionBucket = "allow" | "deny" | "review" | "none";

/** Only filtered metadata currently in memory. An omitted verdict remains a separate category. */
export function journalDecisions(filtered: HumanEvent[], stale: boolean, onSelect?: (decision: DecisionBucket) => void) {
  const events = filtered.slice(0, 25);
  if (!events.length) return null;
  const counts = { allow: 0, deny: 0, review: 0, none: 0 };
  for (const { metadata } of events) counts[metadata.decision ?? "none"]++;
  const scope = `Répartition locale · ${events.length === 1 ? "1 événement chargé" : events.length + " événements chargés"} après filtrage` + (stale ? " · données périmées" : "");
  const values = categories.map(([key, label]) => `${label} : ${counts[key]}`);
  const graphic = chartSvg(`${scope}. ${values.join(", ")}.`, events.length, 8);
  const legend = el("ul", "jr-legend");
  let offset = 0;
  categories.forEach(([key, , fill], index) => {
    const count = counts[key];
    if (count) {
      const segment = svgNode("rect");
      segment.setAttribute("x", String(offset));
      segment.setAttribute("y", "0");
      segment.setAttribute("width", String(count));
      segment.setAttribute("height", "8");
      segment.setAttribute("fill", fill);
      if (onSelect) {
        segment.dataset.decision = key;
        segment.addEventListener("click", () => onSelect(key));
      }
      graphic.append(segment);
      offset += count;
    }
    const swatch = el("span", `jr-swatch jr-${key}`);
    swatch.setAttribute("aria-hidden", "true");
    if (onSelect) {
      const trigger = el("button", "jr-legend-btn", swatch, values[index]);
      trigger.type = "button";
      trigger.dataset.decision = key;
      trigger.addEventListener("click", () => onSelect(key));
      legend.append(el("li", "", trigger));
    } else {
      legend.append(el("li", "", swatch, values[index]));
    }
  });
  return el("figure", "jr-distribution", el("figcaption", "", scope + " · 25 plus récents au maximum"), graphic, legend);
}
