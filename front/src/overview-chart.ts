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
export type GaugeLevel = ThresholdLevel | "unknown";

export function thresholdLevel(value: bigint, maximum: bigint): ThresholdLevel {
  if (maximum <= 0n || value * 100n >= maximum * 90n) return "danger";
  if (value * 100n >= maximum * 70n) return "warn";
  return "normal";
}

/** Exact BigInt ratio in [0, 1], or null when the denominator is non-positive. */
export function bigIntRatio(value: bigint, maximum: bigint): number | null {
  if (maximum <= 0n) return null;
  if (value <= 0n) return 0;
  if (value >= maximum) return 1;
  return Number(value * 10000n / maximum) / 10000;
}

/** Sleek 120×120 pure-SVG radial donut chart. Renders an honest dashed ring when total is 0 or unreadable. */
export function radialDonut(
  segments: readonly SegmentItem[],
  centerLabel: string,
  centerSub: string,
  ariaLabel: string,
  compact = false,
): SVGSVGElement {
  const svg = svgNode("svg");
  svg.setAttribute("class", compact ? "ov-donut-svg ov-donut-compact" : "ov-donut-svg");
  svg.setAttribute("viewBox", "0 0 120 120");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", ariaLabel);
  svg.dataset.chart = "radial-donut";

  const title = svgNode("title");
  title.textContent = ariaLabel;
  svg.append(title);

  const radius = 46;
  const circumference = 2 * Math.PI * radius;

  const track = svgNode("circle");
  track.setAttribute("cx", "60");
  track.setAttribute("cy", "60");
  track.setAttribute("r", String(radius));
  track.setAttribute("fill", "none");
  track.setAttribute("class", "ov-donut-track");
  svg.append(track);

  const positive = segments.filter((item) => item.count > 0n);
  const total = positive.reduce((sum, item) => sum + item.count, 0n);

  if (total === 0n) {
    const empty = svgNode("circle");
    empty.setAttribute("cx", "60");
    empty.setAttribute("cy", "60");
    empty.setAttribute("r", String(radius));
    empty.setAttribute("fill", "none");
    empty.setAttribute("stroke-dasharray", "4 5");
    empty.setAttribute("class", "ov-donut-empty");
    empty.dataset.empty = "true";
    svg.append(empty);
  } else {
    const gap = positive.length > 1 ? 2.4 : 0;
    let offset = 0;
    positive.forEach((item, index) => {
      const share = Number(item.count * 10000n / total) / 10000;
      const rawLen = index === positive.length - 1 ? Math.max(0, circumference - offset) : share * circumference;
      const arcLen = Math.max(2.5, rawLen - gap);
      const arc = svgNode("circle");
      arc.setAttribute("cx", "60");
      arc.setAttribute("cy", "60");
      arc.setAttribute("r", String(radius));
      arc.setAttribute("fill", "none");
      arc.setAttribute("stroke-linecap", "butt");
      arc.setAttribute("stroke-dasharray", `${arcLen.toFixed(2)} ${circumference.toFixed(2)}`);
      arc.setAttribute("stroke-dashoffset", (-offset).toFixed(2));
      arc.setAttribute("transform", "rotate(-90 60 60)");
      arc.setAttribute("class", `ov-donut-arc ov-arc-${item.tone}`);
      arc.dataset.segment = item.key;
      svg.append(arc);
      offset += rawLen;
    });
  }

  const totalText = svgNode("text");
  totalText.setAttribute("x", "60");
  totalText.setAttribute("y", "57");
  totalText.setAttribute("text-anchor", "middle");
  totalText.setAttribute("class", "ov-donut-total");
  totalText.textContent = centerLabel;
  svg.append(totalText);

  const subText = svgNode("text");
  subText.setAttribute("x", "60");
  subText.setAttribute("y", "73");
  subText.setAttribute("text-anchor", "middle");
  subText.setAttribute("class", "ov-donut-sub");
  subText.textContent = centerSub;
  svg.append(subText);

  return svg;
}

const GAUGE_ARC_PATH = "M 23.63 79 A 42 42 0 1 1 96.37 79";

/** Sleek 240° pure-SVG radial arc gauge with centered readout and honest dashed unknown state. */
export function radialGauge(
  ratio: number | null,
  label: string,
  valueText: string,
  subText: string,
  level: GaugeLevel,
  ariaLabel: string,
): HTMLElement {
  const svg = svgNode("svg");
  svg.setAttribute("class", "ov-gauge-svg");
  svg.setAttribute("viewBox", "0 0 120 88");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", ariaLabel);
  svg.dataset.chart = "radial-gauge";
  svg.dataset.level = level;

  const title = svgNode("title");
  title.textContent = ariaLabel;
  svg.append(title);

  const track = svgNode("path");
  track.setAttribute("d", GAUGE_ARC_PATH);
  track.setAttribute("pathLength", "100");
  track.setAttribute("fill", "none");
  track.setAttribute("stroke-linecap", "round");
  track.setAttribute("class", "ov-gauge-track");
  svg.append(track);

  if (level === "unknown" || ratio === null || !Number.isFinite(ratio)) {
    const unknown = svgNode("path");
    unknown.setAttribute("d", GAUGE_ARC_PATH);
    unknown.setAttribute("pathLength", "100");
    unknown.setAttribute("fill", "none");
    unknown.setAttribute("stroke-dasharray", "4 4");
    unknown.setAttribute("class", "ov-gauge-arc ov-gauge-unknown");
    unknown.dataset.empty = "true";
    svg.append(unknown);
  } else {
    const clamped = Math.max(0, Math.min(1, ratio));
    const pct = clamped === 0 ? 0 : Math.max(2, clamped * 100);
    if (pct > 0) {
      const arc = svgNode("path");
      arc.setAttribute("d", GAUGE_ARC_PATH);
      arc.setAttribute("pathLength", "100");
      arc.setAttribute("fill", "none");
      arc.setAttribute("stroke-linecap", "round");
      arc.setAttribute("stroke-dasharray", `${pct.toFixed(1)} 100`);
      arc.setAttribute("class", `ov-gauge-arc ov-gauge-${level}`);
      svg.append(arc);
    }
  }

  const valNode = svgNode("text");
  valNode.setAttribute("x", "60");
  valNode.setAttribute("y", "62");
  valNode.setAttribute("text-anchor", "middle");
  valNode.setAttribute("class", "ov-gauge-value");
  valNode.textContent = valueText;
  svg.append(valNode);

  const labelEl = el("span", "ov-gauge-label", label);
  const caption = el("figcaption", "ov-gauge-sub", subText);
  const figure = el("figure", "ov-gauge-tile", svg, labelEl, caption);
  figure.dataset.level = level;
  figure.title = ariaLabel;
  return figure;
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
    svg.dataset.empty = "true";
    const empty = svgNode("rect");
    empty.setAttribute("x", "0");
    empty.setAttribute("y", "0");
    empty.setAttribute("width", "1000");
    empty.setAttribute("height", String(height));
    empty.setAttribute("class", "seg-empty");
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
      pct !== null ? el("span", `ov-quota-pct mono`, `${pct}%`) : null),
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
