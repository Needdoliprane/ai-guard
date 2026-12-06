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

export type ThresholdLevel = "normal" | "warn" | "danger";

export function thresholdLevel(value: bigint, maximum: bigint): ThresholdLevel {
  if (maximum <= 0n || value * 100n >= maximum * 90n) return "danger";
  if (value * 100n >= maximum * 70n) return "warn";
  return "normal";
}

/** Draw only a known fraction with a positive denominator; callers label other states. */
export function fractionBar(label: string, value: bigint, maximum: bigint, level?: ThresholdLevel) {
  const svg = chartSvg(label, 1000, 8);
  svg.setAttribute("class", "ov-quota-track");
  svg.dataset.level = level ?? thresholdLevel(value, maximum);
  const fill = svgNode("rect");
  fill.setAttribute("width", (value * 1000n / maximum).toString());
  fill.setAttribute("height", "8");
  fill.setAttribute("rx", "4");
  svg.append(fill);
  return svg;
}

export type SegmentTone = "teal" | "blue" | "amber" | "red" | "muted";
export interface SegmentItem {
  key: string;
  label: string;
  count: bigint;
  tone: SegmentTone;
}

/** BigInt-exact proportional native SVG bar. Never invents counts when total is zero. */
export function segmentedBar(label: string, segments: readonly SegmentItem[], height = 8): SVGSVGElement {
  const total = segments.reduce((sum, item) => sum + (item.count > 0n ? item.count : 0n), 0n);
  const svg = chartSvg(label, 1000, height);
  svg.setAttribute("class", "seg-strip-svg");
  if (total === 0n) {
    const empty = svgNode("rect");
    empty.setAttribute("x", "0");
    empty.setAttribute("y", "0");
    empty.setAttribute("width", "1000");
    empty.setAttribute("height", String(height));
    empty.setAttribute("class", "seg-muted");
    svg.append(empty);
    return svg;
  }
  let offset = 0n;
  const positive = segments.filter((item) => item.count > 0n);
  positive.forEach((item, index) => {
    const width = index === positive.length - 1
      ? 1000n - offset
      : item.count * 1000n / total;
    const clamped = width > 0n ? width : 1n;
    const rect = svgNode("rect");
    rect.setAttribute("x", offset.toString());
    rect.setAttribute("y", "0");
    rect.setAttribute("width", clamped.toString());
    rect.setAttribute("height", String(height));
    rect.setAttribute("class", `seg-${item.tone}`);
    rect.dataset.segment = item.key;
    svg.append(rect);
    offset += clamped;
  });
  return svg;
}

/** Compact page breakdown strip (header + native SVG bar + swatch legend). */
export function segmentedStrip(title: string, segments: readonly SegmentItem[], totalLabel?: string): HTMLElement {
  const nonZero = segments.filter((item) => item.count > 0n);
  const summary = nonZero.map((item) => `${item.label} ${grouped(item.count.toString())}`).join(" · ") || "Aucun élément";
  const bar = segmentedBar(`${title} · ${summary}`, segments, 8);
  const legend = el("ul", "seg-legend", ...nonZero.map((item) =>
    el("li", "", el("span", `seg-swatch seg-swatch-${item.tone}`), `${item.label} ${grouped(item.count.toString())}`)));
  return el("div", "seg-strip",
    el("div", "seg-strip-head", el("strong", "", title), totalLabel ? el("span", "mono muted", totalLabel) : null),
    bar,
    legend);
}

/** Purely decorative 48px inline proportional outlier bar (zero text nodes for table cell tests). */
export function inlineRatioBar(value: bigint, maximum: bigint): SVGSVGElement {
  const svg = svgNode("svg");
  svg.setAttribute("class", "ov-outlier-bar");
  svg.setAttribute("viewBox", "0 0 100 6");
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("aria-hidden", "true");
  const track = svgNode("rect");
  track.setAttribute("x", "0"); track.setAttribute("y", "0");
  track.setAttribute("width", "100"); track.setAttribute("height", "6"); track.setAttribute("rx", "3");
  track.setAttribute("class", "ov-outlier-track");
  svg.append(track);
  if (maximum > 0n && value > 0n) {
    const raw = value * 100n / maximum;
    const width = raw < 4n ? 4n : raw > 100n ? 100n : raw;
    const fill = svgNode("rect");
    fill.setAttribute("x", "0"); fill.setAttribute("y", "0");
    fill.setAttribute("width", width.toString()); fill.setAttribute("height", "6"); fill.setAttribute("rx", "3");
    fill.setAttribute("class", "ov-outlier-fill");
    svg.append(fill);
  }
  return svg;
}

/** Editorial CSS-only skeleton loader (animation gated on prefers-reduced-motion). */
export function skeletonBlock(rows = 3): HTMLElement {
  const block = el("div", "ui-skeleton",
    el("div", "ui-skeleton-row",
      el("div", "ui-skeleton-bar ui-skeleton-bar-lg"),
      el("div", "ui-skeleton-bar ui-skeleton-bar-lg"),
      el("div", "ui-skeleton-bar ui-skeleton-bar-lg"),
      el("div", "ui-skeleton-bar ui-skeleton-bar-lg")),
    ...Array.from({ length: rows }, () => el("div", "ui-skeleton-bar")),
    el("div", "ui-skeleton-bar ui-skeleton-bar-sm"));
  block.setAttribute("aria-hidden", "true");
  return block;
}

function quotaMeter(held: string, maximum: string, unit: string, label: string, memory: boolean, showRemaining: boolean) {
  const amount = BigInt(held), limit = BigInt(maximum);
  const format = memory ? gibibytes : grouped;
  const exact = (value: string) => `${grouped(value)} ${value === "1" && unit.endsWith("s") ? unit.slice(0, -1) : unit}`;
  const shown = (value: string) => memory && BigInt(value) > 0n && format(value) === gibibytes("0") ? "< 0,1 Gio" : format(value);
  const pct = limit > 0n && amount <= limit ? (amount * 100n / limit).toString() : null;
  const level: ThresholdLevel | null = limit === 0n || amount > limit ? "danger" : thresholdLevel(amount, limit);
  const meter = el("span", "ov-stat ov-quota-meter",
    el("span", "ov-quota-head",
      el("strong", "ov-num", shown(held)),
      pct !== null ? el("span", `ov-quota-pct mono`, `${pct}\u00a0%`) : null),
    el("span", "ov-stat-label", `${label} ${shown(maximum)}`));
  if (level) meter.dataset.level = level;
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
