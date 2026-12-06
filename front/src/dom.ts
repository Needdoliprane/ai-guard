export function svgNode<K extends keyof SVGElementTagNameMap>(tag: K): SVGElementTagNameMap[K] {
  return document.createElementNS("http://www.w3.org/2000/svg", tag);
}

export type Child = Node | string | number | null | undefined | false;
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className = "",
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.append(
      child instanceof Node ? child : document.createTextNode(String(child)),
    );
  }
  return node;
}
export function text(node: Node, value: unknown) {
  node.textContent =
    value === null || value === undefined ? "Inconnu" : String(value);
}
export function bdi(value: string, className = ""): HTMLElement {
  return el("bdi", className, value);
}
export function button(
  label: string,
  className: string,
  action: () => void,
  glyph?: string,
): HTMLButtonElement {
  const node = el("button", className, glyph ? icon(glyph) : null, label);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}
const paths: Record<string, string[]> = {
  cube: [
    "m12 3 8 4.6v8.8L12 21l-8-4.6V7.6z",
    "m4 7.6 8 4.6 8-4.6M12 12.2V21M8 5.3l8 4.6",
  ],
  grid: ["M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"],
  agents: [
    "M7 8h10a3 3 0 0 1 3 3v7H4v-7a3 3 0 0 1 3-3zM12 4v4M10 4h4M8 12v2M16 12v2M8 18v3M16 18v3M1 12h3M20 12h3",
  ],
  branch: [
    "M6 3v12a4 4 0 0 0 4 4h8M6 9h8a4 4 0 0 0 4-4V3",
    "M4 3h4M16 3h4M16 17l2 2-2 2",
  ],
  terminal: ["m5 7 5 5-5 5M13 17h6"],
  shield: ["m12 3 8 3v5c0 5-4 8-8 10-4-2-8-5-8-10V6z", "m8 12 3 3 5-6"],
  folder: ["M3 7V5h6l2 3h10v12H3z"],
  box: ["m12 3 9 5-9 5-9-5zM3 8v9l9 5 9-5V8M12 13v9"],
  pulse: ["M2 12h5l3-8 4 16 3-8h5"],
  lock: ["M6 10h12v11H6zM8 10V6a4 4 0 0 1 8 0v4"],
  arrow: ["M5 12h14m-5-5 5 5-5 5"],
  chevron: ["m9 5 7 7-7 7"],
  down: ["M12 3v12m-5-5 5 5 5-5M4 17v4h16v-4"],
  search: ["M16 16 21 21", "M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0"],
  sun: [
    "M12 8a4 4 0 1 1 0 8 4 4 0 0 1 0-8M12 1v3M12 20v3M1 12h3M20 12h3M4 4l2 2M18 18l2 2M4 20l2-2M18 6l2-2",
  ],
  moon: ["M20 15a9 9 0 0 1-11-11A9 9 0 1 0 20 15z"],
  refresh: ["M20 8a9 9 0 1 0 1 7M20 3v6h-6"],
  check: ["m5 12 4 4L19 6"],
  x: ["m6 6 12 12M6 18 18 6"],
  info: ["M12 11v6M12 7h.01", "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0"],
  alert: ["m12 3 10 18H2zM12 9v5M12 17h.01"],
  menu: ["M4 6h16M4 12h16M4 18h16"],
  logout: ["M10 3H4v18h6M9 12h12m-4-4 4 4-4 4"],
  copy: ["M8 8h12v13H8zM16 8V3H3v13h5"],
  clock: ["M12 6v6l4 2", "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0"],
  cpu: [
    "M6 6h12v12H6zM9 9h6v6H9zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4",
  ],
  eye: [
    "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7z",
    "M12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6z",
  ],
  eyeOff: [
    "M3 3l18 18",
    "M10.6 10.6a2 2 0 0 0 2.8 2.8",
    "M9.9 5.2A10.4 10.4 0 0 1 12 5c6.4 0 10 7 10 7a18.5 18.5 0 0 1-3.3 4.3",
    "M6.6 6.6A18.7 18.7 0 0 0 2 12s3.6 7 10 7a10.4 10.4 0 0 0 5.4-1.5",
  ],
  overview: [
    "M3 3h8v10H3z",
    "M14 3h7v6h-7z",
    "M14 12h7v9h-7z",
    "M3 16h8v5H3z",
  ],
  supervision: [
    "M2 12h4l2.5-6 3.5 12 2.5-6H22",
    "M12 3v2M12 19v2",
  ],
  journal: [
    "M5 4h14v16H5z",
    "M8 8h8M8 12h8M8 16h5",
  ],
  sessions: [
    "M4 5h16v14H4z",
    "m8 10 3 2.5-3 2.5M13 15h3",
  ],
  resources: [
    "m12 3 9 4.5-9 4.5-9-4.5z",
    "m3 12 9 4.5 9-4.5",
    "m3 16.5 9 4.5 9-4.5",
  ],
  brokers: [
    "M4 5h16v5H4zM4 14h16v5H4z",
    "M8 7.5h.01M8 16.5h.01M12 10v4",
  ],
  workers: [
    "M7 7h10v10H7z",
    "M10 10h4v4h-4z",
    "M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  ],
  users: [
    "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z",
    "M3 20a6 6 0 0 1 12 0",
    "M16 4.5a3 3 0 0 1 0 5.8M17 14.5a5 5 0 0 1 4 5.5",
  ],
  quotas: [
    "M5 17a8 8 0 1 1 14 0",
    "M12 13l4-4",
    "M12 13a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z",
  ],
  config: [
    "M4 7h16M4 17h16",
    "M9 4v6M15 14v6",
  ],
  contexts: [
    "M8 15a5 5 0 1 1 4.6-7H21v4h-3v3h-3v-3h-2.4A5 5 0 0 1 8 15z",
    "M7.5 10h.01",
  ],
  command: [
    "M15 6v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3V6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3z",
  ],
  shieldCheck: [
    "m12 3 8 3v5c0 5-4 8-8 10-4-2-8-5-8-10V6z",
    "m8.5 12.2 2.4 2.4 4.8-5.2",
  ],
};
export function icon(name: string): SVGSVGElement {
  const node = svgNode("svg");
  node.setAttribute("viewBox", "0 0 24 24");
  node.setAttribute("fill", "none");
  node.setAttribute("stroke", "currentColor");
  node.setAttribute("stroke-width", "1.6");
  node.setAttribute("stroke-linecap", "round");
  node.setAttribute("stroke-linejoin", "round");
  node.setAttribute("aria-hidden", "true");
  node.classList.add("icon");
  for (const value of paths[name] ?? paths.cube!) {
    const path = svgNode("path");
    path.setAttribute("d", value);
    node.append(path);
  }
  return node;
}
