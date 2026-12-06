// Architectural Nothin’ / OVPT login hero: factual isolation chain diagram in pure native SVG.
// Zero inline styles, zero remote assets, zero invented metrics.
import { el, svgNode } from "./dom.ts";

interface ArchNode {
  x: number;
  title: string;
  sub: string;
  key?: boolean;
}

const ARCH_NODES: readonly ArchNode[] = [
  { x: 18, title: "Identité", sub: "OIDC · Local" },
  { x: 134, title: "Contrôle", sub: "Politique", key: true },
  { x: 250, title: "Sandbox", sub: "Worker isolé" },
  { x: 366, title: "Audit", sub: "Chaîne signée" },
];

/** Pure native SVG architectural isolation flow: Identité → Contrôle → Sandbox → Audit. */
export function loginArchitectureSvg(): SVGSVGElement {
  const svg = svgNode("svg");
  svg.setAttribute("class", "login-arch-svg");
  svg.setAttribute("viewBox", "0 0 472 152");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Chaîne de confinement ai-guard : Identité vers Contrôle, Sandbox isolée et Audit vérifiable");
  svg.dataset.archDiagram = "isolation-chain";

  const title = svgNode("title");
  title.textContent = "Chaîne de confinement ai-guard : Identité → Contrôle → Sandbox → Audit";
  svg.append(title);

  // Subtle geometric editorial grid
  const gridPath = svgNode("path");
  const lines: string[] = [];
  for (let x = 24; x < 472; x += 28) lines.push(`M${x} 8V144`);
  for (let y = 20; y < 152; y += 28) lines.push(`M8 ${y}H464`);
  gridPath.setAttribute("d", lines.join(""));
  gridPath.setAttribute("class", "login-arch-grid");
  gridPath.setAttribute("fill", "none");
  svg.append(gridPath);

  // Single rare citron architectural corner marker (#E2F471 via CSS token)
  const corner = svgNode("rect");
  corner.setAttribute("x", "8");
  corner.setAttribute("y", "8");
  corner.setAttribute("width", "10");
  corner.setAttribute("height", "10");
  corner.setAttribute("rx", "1.5");
  corner.setAttribute("class", "login-arch-citron");
  svg.append(corner);

  // Return audit verification feedback conduit (dashed architectural trace)
  const feedback = svgNode("path");
  feedback.setAttribute("d", "M411 98 V124 Q411 132 403 132 H187 Q179 132 179 124 V98");
  feedback.setAttribute("class", "login-arch-link-dash");
  svg.append(feedback);

  const feedbackLabel = svgNode("text");
  feedbackLabel.setAttribute("x", "295");
  feedbackLabel.setAttribute("y", "143");
  feedbackLabel.setAttribute("text-anchor", "middle");
  feedbackLabel.setAttribute("class", "login-arch-sub");
  feedbackLabel.textContent = "REÇUS & PREUVES DURABLES";
  svg.append(feedbackLabel);

  // Connectors & arrows between adjacent nodes
  const nodeW = 90;
  const nodeY = 42;
  const nodeH = 56;
  const midY = nodeY + nodeH / 2;
  for (let i = 0; i < ARCH_NODES.length - 1; i++) {
    const x1 = ARCH_NODES[i]!.x + nodeW;
    const x2 = ARCH_NODES[i + 1]!.x - 5;
    const link = svgNode("path");
    link.setAttribute("d", `M${x1} ${midY}H${x2}`);
    link.setAttribute("class", "login-arch-link");
    svg.append(link);

    const arrow = svgNode("polygon");
    arrow.setAttribute("points", `${x2 + 5},${midY} ${x2 - 1},${midY - 3.5} ${x2 - 1},${midY + 3.5}`);
    arrow.setAttribute("class", "login-arch-arrow");
    svg.append(arrow);
  }

  // 4 hairline architectural boxes
  for (const node of ARCH_NODES) {
    const rect = svgNode("rect");
    rect.setAttribute("x", String(node.x));
    rect.setAttribute("y", String(nodeY));
    rect.setAttribute("width", String(nodeW));
    rect.setAttribute("height", String(nodeH));
    rect.setAttribute("rx", "4");
    rect.setAttribute("class", node.key ? "login-arch-node-key" : "login-arch-node");
    svg.append(rect);

    if (node.key) {
      const pip = svgNode("rect");
      pip.setAttribute("x", String(node.x + 8));
      pip.setAttribute("y", String(nodeY + 8));
      pip.setAttribute("width", "16");
      pip.setAttribute("height", "3");
      pip.setAttribute("rx", "1.5");
      pip.setAttribute("class", "login-arch-citron");
      svg.append(pip);
    }

    const heading = svgNode("text");
    heading.setAttribute("x", String(node.x + nodeW / 2));
    heading.setAttribute("y", String(nodeY + 28));
    heading.setAttribute("text-anchor", "middle");
    heading.setAttribute("class", "login-arch-title");
    heading.textContent = node.title;
    svg.append(heading);

    const sub = svgNode("text");
    sub.setAttribute("x", String(node.x + nodeW / 2));
    sub.setAttribute("y", String(nodeY + 44));
    sub.setAttribute("text-anchor", "middle");
    sub.setAttribute("class", "login-arch-sub");
    sub.textContent = node.sub;
    svg.append(sub);
  }

  return svg;
}

/** Editorial architectural hero section for the login screen. */
export function loginHeroSection(): HTMLElement {
  const mark = el("div", "login-hero-mark",
    el("span", "login-hero-ovpt", "OVPT"),
    el("span", "login-hero-tag", "ai-guard · contrôle nominatif"));
  mark.setAttribute("aria-hidden", "true");

  const archFrame = el("figure", "login-arch-frame",
    loginArchitectureSvg(),
    el("figcaption", "login-arch-caption", "Confinement · Autorisation explicite · Audit vérifiable"));

  return el(
    "section",
    "login-story",
    el("div", "login-hero-head",
      mark,
      el("h1", "", "Connexion"),
      el("p", "login-lead", "Le contrôle vérifie vos droits et ouvre vos espaces autorisés.")),
    archFrame,
  );
}
