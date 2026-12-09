// Verifies 2026 React + Tailwind v4 + Radix + lucide-react + Recharts packaging,
// offline bundle hygiene (zero CDN/remote fonts), CSP-strict compatibility, and OSS license hygiene.
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const frontRoot = fileURLToPath(new URL("../", import.meta.url));
const pkg = JSON.parse(readFileSync(join(frontRoot, "package.json"), "utf8"));
const lock = JSON.parse(readFileSync(join(frontRoot, "package-lock.json"), "utf8"));

test("la stack 2026 utilise React 19, Tailwind v4, Radix UI, lucide-react et Recharts sans dépendances interdites", () => {
  const deps = pkg.dependencies ?? {};
  const devDeps = pkg.devDependencies ?? {};
  assert.ok(deps.react && deps["react-dom"], "React 19 présent");
  assert.ok(deps["lucide-react"], "lucide-react présent");
  assert.ok(deps.recharts, "recharts présent");
  assert.ok(
    deps["@radix-ui/react-tabs"] && deps["@radix-ui/react-switch"] && deps["@radix-ui/react-tooltip"],
    "primitives Radix accessibles présentes",
  );
  assert.ok(devDeps.tailwindcss && devDeps["@tailwindcss/vite"], "Tailwind CSS v4 présent");
  // @radix-ui/react-select pulls in react-remove-scroll which injects inline <style> tags rejected by strict CSP.
  assert.equal(deps["@radix-ui/react-select"], undefined, "aucun injecteur inline-style interdit sous CSP strict");
});

test("toutes les dépendances verrouillées dans package-lock.json portent une licence permissive compatible V1", () => {
  const allowedTokens = new Set([
    "MIT",
    "Apache-2.0",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "CC0-1.0",
    "BlueOak-1.0.0",
    "Python-2.0",
  ]);
  const isPermissiveSpdx = (expr) => {
    if (typeof expr !== "string" || !expr.trim()) return false;
    const tokens = expr
      .replace(/[()]/g, " ")
      .split(/\s+(?:AND|OR)\s+/i)
      .map((s) => s.trim())
      .filter(Boolean);
    return tokens.length > 0 && tokens.every((tok) => allowedTokens.has(tok));
  };
  const packages = lock.packages ?? {};
  const checked = Object.entries(packages).filter(([k]) => k.startsWith("node_modules/"));
  assert.ok(checked.length >= 20, "package-lock.json contient l’arbre des dépendances");
  for (const [name, meta] of checked) {
    if (meta.dev) continue; // Check every runtime dependency strictly
    assert.ok(
      isPermissiveSpdx(meta.license),
      `Dépendance runtime ${name} avec licence inattendue : ${String(meta.license)}`,
    );
  }
});

test("index.html ne charge aucun CDN, police distante ou script inline", () => {
  const html = readFileSync(join(frontRoot, "index.html"), "utf8");
  assert.doesNotMatch(html, /https?:\/\//i, "aucune URL distante dans index.html");
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, "aucun script inline");
  assert.doesNotMatch(html, /<style\b/i, "aucune balise style inline");
  assert.match(html, /src="\/src\/main\.tsx"/, "point d’entrée React main.tsx");
});

test("si front/dist existe, le bundle compilé est 100 % hors-ligne et sans react-remove-scroll", () => {
  const distDir = join(frontRoot, "dist");
  if (!existsSync(distDir)) return;
  const distHtml = readFileSync(join(distDir, "index.html"), "utf8");
  assert.doesNotMatch(distHtml, /https?:\/\//i, "dist/index.html ne charge aucun CDN");
  const assetsDir = join(distDir, "assets");
  assert.ok(existsSync(assetsDir), "dist/assets présent");
  const assets = readdirSync(assetsDir);
  assert.ok(assets.some((f) => f.endsWith(".css")), "feuille CSS bundlée hors-ligne présente");
  assert.ok(assets.some((f) => f.endsWith(".js")), "bundle JS hors-ligne présent");
  for (const file of assets.filter((f) => /\.(js|css)$/.test(f))) {
    const content = readFileSync(join(assetsDir, file), "utf8");
    assert.doesNotMatch(content, /fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com/i, `${file} sans CDN`);
    assert.doesNotMatch(content, /react-remove-scroll-bar/, `${file} sans injecteur de balise <style>`);
  }
});
