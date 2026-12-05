import { el, svgNode } from "./dom.ts";
import { gibibytes, grouped, type SummaryQuota } from "./summary-model.ts";

export function chartSvg(label: string, width: number, height: number) {
  const svg = svgNode("svg");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("preserveAspectRatio", "none");
  const title = svgNode("title");
  title.textContent = label;
  svg.append(title);
  return svg;
}

/** Draw only a known fraction with a positive denominator; callers label other states. */
export function fractionBar(label: string, value: bigint, maximum: bigint) {
  const svg = chartSvg(label, 1000, 8);
  svg.setAttribute("class", "ov-quota-track");
  const fill = svgNode("rect");
  fill.setAttribute("width", (value * 1000n / maximum).toString());
  fill.setAttribute("height", "8");
  svg.append(fill);
  return svg;
}

function quotaMeter(held: string, maximum: string, unit: string, label: string, memory: boolean, showRemaining: boolean) {
  const amount = BigInt(held), limit = BigInt(maximum);
  const format = memory ? gibibytes : grouped;
  const exact = (value: string) => `${grouped(value)} ${value === "1" && unit.endsWith("s") ? unit.slice(0, -1) : unit}`;
  const shown = (value: string) => memory && BigInt(value) > 0n && format(value) === gibibytes("0") ? "< 0,1 Gio" : format(value);
  const meter = el("span", "ov-stat ov-quota-meter", el("strong", "ov-num", shown(held)),
    el("span", "ov-stat-label", `${label} ${shown(maximum)}`));
  const exactLabel = `Réservation de ${exact(held)} sur ${exact(maximum)}`;
  meter.title = exactLabel;
  if (limit === 0n || amount > limit) {
    meter.append(el("span", "ov-quota-status", amount > limit ? "Plafond dépassé" : "Plafond nul"));
  } else {
    const remaining = (limit - amount).toString();
    const available = `Reste disponible · ${memory ? shown(remaining) : exact(remaining)}`;
    meter.append(fractionBar(`${exactLabel}. ${available}`, amount, limit));
    if (showRemaining) meter.append(el("small", "ov-byte-count", available));
  }
  if (memory) {
    meter.append(el("small", "ov-byte-count", exactLabel));
  }
  return meter;
}

/** All three amounts come from the same authorized read of the reservation ledger. */
export function quotaMeters(quota: SummaryQuota, showRemaining = false) {
  return [
    quotaMeter(quota.held_workers, quota.max_active_workers, "workers", "workers réservés sur", false, showRemaining),
    quotaMeter(quota.held_cpu_millis, quota.max_cpu_millis, "milliCPU", "milliCPU réservés sur", false, showRemaining),
    quotaMeter(quota.held_memory_bytes, quota.max_memory_bytes, "octets", "mémoire réservée sur", true, showRemaining),
  ];
}
