// Guard: the shipped 2026 React bundle is built from front/src only with vetted offline-bundled
// MIT/Apache-2.0/ISC packages (zero CDN, zero fixtures/test doubles). Core model/API/store modules
// remain pure DOM-free TypeScript, and zero view decides rights from raw capabilities lists.
import assert from "node:assert/strict";
import { test } from "node:test";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const source = fileURLToPath(new URL("../src/", import.meta.url));
const files = readdirSync(source, { recursive: true })
  .filter((name) => /\.(tsx?|css)$/.test(String(name)))
  .map((name) => join(source, String(name)));

const ALLOWED_PACKAGES = new Set([
  "react",
  "react-dom",
  "react-dom/client",
  "lucide-react",
  "recharts",
  "clsx",
  "tailwind-merge",
  "@radix-ui/react-dropdown-menu",
  "@radix-ui/react-switch",
  "@radix-ui/react-tabs",
  "@radix-ui/react-tooltip",
  "tailwindcss",
]);

const specifiers = (text) =>
  [
    ...text.matchAll(
      /(?:^|\n)\s*(?:import|export)\s[^;]*?from\s+["']([^"']+)["']|(?:^|\n)\s*import\s+["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)|@import\s+(?:url\()?["']?([^"')]+)["']?\)?/g,
    ),
  ].map((match) => match[1] ?? match[2] ?? match[3] ?? match[4]);

test("aucun fichier de front/src n’importe hors de front/src ou des dépendances hors-ligne validées", () => {
  assert.ok(files.length >= 25, "the 2026 source tree was read");
  for (const file of files) {
    const rel = relative(source, file);
    for (const specifier of specifiers(readFileSync(file, "utf8"))) {
      if (specifier.startsWith("./") || specifier.startsWith("../")) {
        const target = resolve(dirname(file), specifier);
        assert.ok(target.startsWith(source), `${rel} importe ${specifier}, hors de front/src`);
        assert.ok(!/fixture|\.test\.|\/tests\//.test(target), `${rel} importe un fichier de test`);
      } else {
        assert.ok(
          ALLOWED_PACKAGES.has(specifier),
          `${rel} importe ${specifier} : seules les dépendances hors-ligne auditées sont autorisées`,
        );
      }
    }
  }
});

test("les modèles, API, stores et formateurs d’affichage restent sans DOM ni feuille de style", () => {
  const pureModules = [
    "supervision-model.ts",
    "supervision-store.ts",
    "human-model.ts",
    "human-api.ts",
    "guard-telemetry-model.ts",
    "capabilities-model.ts",
    "persistent-sessions-model.ts",
    "export-format.ts",
    "human-display.ts",
    "access-model.ts",
    "summary-model.ts",
    "admin-model.ts",
    "delegation-model.ts",
    "journal-store.ts",
    "journal-trends-model.ts",
    "session-launch-model.ts",
    "session-message-model.ts",
    "session-stop-model.ts",
  ];
  for (const name of pureModules) {
    const text = readFileSync(join(source, name), "utf8");
    assert.ok(
      specifiers(text).every((specifier) => specifier.startsWith(".") && specifier.endsWith(".ts")),
      `${name} n’importe que des modules TypeScript locaux`,
    );
    const code = text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "");
    assert.ok(!/\b(?:document|window)\s*[.[]/.test(code), `${name} ne touche ni document ni window`);
  }
});

test("les sources de front/src n’embarquent aucune donnée d’exemple ni URL distante", () => {
  const nonNilUuid = /(?!00000000-0000-0000-0000-000000000000)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
  for (const file of files) {
    const rel = relative(source, file);
    const text = readFileSync(file, "utf8");
    assert.ok(!/https?:\/\//.test(text), `${rel} ne référence aucune URL distante`);
    // Identifier-shaped literals would be invented rows: every identifier must come from a control read.
    // (The nil UUID sentinel 00000000-0000-0000-0000-000000000000 is allowed exclusively to reject nil UUIDs.)
    assert.ok(!nonNilUuid.test(text), `${rel} ne contient aucun UUID en dur`);
  }
});

test("aucun fichier de front/src ne décide d’un droit à partir de la liste de capacités", () => {
  // Rights come from the operation catalogue of the context. The capability list may be validated by the parser,
  // compared as a whole to detect a changed context, or displayed; it is never searched for one capability.
  const lookup = /\bcapabilities\s*\??\.\s*(?:includes|some|find|findIndex|findLast|indexOf|lastIndexOf|has)\s*\(/;
  const data = {
    "admin-model.ts": "wire of the membership change",
    "delegation-model.ts": "delegation rules of the editors",
  };
  for (const name of Object.keys(data)) {
    assert.ok(files.some((file) => relative(source, file) === name), `${name} exists`);
  }
  for (const file of files.filter((name) => /\.(tsx?)$/.test(name) && !Object.hasOwn(data, relative(source, name)))) {
    const code = readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "");
    assert.doesNotMatch(code, lookup, `${relative(source, file)} cherche une capacité pour décider d’un accès`);
  }
});

test("aucune vue React ne lit localStorage ni n’injecte de HTML brut dangereux", () => {
  const viewFiles = files.filter((f) => /\.(tsx)$/.test(f));
  assert.ok(viewFiles.length >= 15, "React views/components exist");
  for (const file of viewFiles) {
    const rel = relative(source, file);
    const code = readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "");
    assert.doesNotMatch(code, /\blocalStorage\b/, `${rel} ne touche jamais localStorage`);
    assert.doesNotMatch(code, /\bsessionStorage\b/, `${rel} ne touche jamais sessionStorage`);
    assert.doesNotMatch(code, /dangerouslySetInnerHTML/, `${rel} n’injecte jamais de HTML brut`);
  }
});
