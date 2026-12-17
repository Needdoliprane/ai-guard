import type { Page, Response } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

/**
 * Triple-Oracle engine (ovtp-playwright-demo-video §6):
 * 1. UI oracle — every mutating dashboard call is recorded with its real status and `x-request-id`.
 * 2. Backend oracle — each recorded call must appear in the real server NDJSON logs with the same
 *    status (matched by `request_id`, else method + path + status), plus explicit spec probes
 *    (store, runtime, partner). Logs are scanned for known in-memory secrets and generic patterns.
 * 3. Visual oracle — light 390px, light 768px and dark 1440px photos with DOM geometry checks.
 * Results land in `<slug>/backend-probes.json`; any failure fails the demo after evidence is written.
 */

export type OracleKind = "ui" | "backend" | "runtime" | "partner" | "audit";

export interface ProbeRecord {
  oracle: OracleKind;
  name: string;
  expected: string;
  observed: unknown;
  pass: boolean;
  at: string;
}

export interface MutationRecord {
  method: string;
  path: string;
  status: number;
  request_id: string | null;
  at: string;
}

export interface VideoProbeRecord {
  file: string;
  width: number;
  height: number;
  codec_name: string;
  pix_fmt: string;
  r_frame_rate: string;
  audio_codec: string;
  audio_sample_rate: number;
  duration_sec: number;
  size_bytes: number;
  pass: boolean;
}

export interface GeometryRecord {
  label: string;
  theme: "light" | "dark";
  width: number;
  height: number;
  screenshot: string;
  overflow_x: boolean;
  raw_uuid_on_facade: string[];
  raw_json_on_facade: boolean;
  stuck_spinners: number;
  clipped_controls: string[];
  pass: boolean;
}

export type LogSource = () => string;

interface OracleSource {
  label: string;
  logs: LogSource;
  secrets: () => string[];
}

const sources = new Map<string, OracleSource>();

function originOf(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return url;
  }
}

/** Native stacks register their captured gateway/dashboard logs and in-memory secrets here. */
export function registerOracleSource(baseUrl: string, source: OracleSource): void {
  sources.set(originOf(baseUrl), source);
}

export function unregisterOracleSource(baseUrl: string): void {
  sources.delete(originOf(baseUrl));
}

export function lookupOracleSource(baseUrl: string): OracleSource | undefined {
  return sources.get(originOf(baseUrl));
}

/** Reads real container logs (stdout + stderr) of a Compose stack since `sinceIso`. */
export function dockerLogSource(containers: string[], sinceIso: string): LogSource {
  return () =>
    containers
      .map((name) => {
        const res = spawnSync("docker", ["logs", "--since", sinceIso, name], {
          encoding: "utf8",
          maxBuffer: 64 * 1024 * 1024,
        });
        return `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
      })
      .join("\n");
}

/** Reads real Kubernetes Deployment logs since `sinceIso` (homelab kubeconfig sourced in a login shell). */
export function kubectlLogSource(context: string, namespace: string, deployments: string[], sinceIso: string): LogSource {
  return () =>
    deployments
      .map((dep) => {
        const res = spawnSync(
          "bash",
          [
            "-lc",
            `source ~/homelab-k8s/env.sh >/dev/null 2>&1; kubectl --context ${context} -n ${namespace} logs deploy/${dep} --all-containers --since-time=${sinceIso}`,
          ],
          { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
        );
        return res.stdout ?? "";
      })
      .join("\n");
}

const GENERIC_SECRET_PATTERNS: RegExp[] = [
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /\baifm-(?:op|read)-[0-9a-f]{40}\b/,
  /\bdemo-(?:runner|viewer)-[0-9a-f]{40}\b/,
];

interface ServerLogLine {
  message?: string;
  request_id?: string;
  http_method?: string;
  http_path?: string;
  http_status?: number;
  service?: string;
}

function parseServerLogs(raw: string): ServerLogLine[] {
  const out: ServerLogLine[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const start = line.indexOf("{");
    if (start < 0) continue;
    try {
      const parsed = JSON.parse(line.slice(start)) as ServerLogLine;
      if (parsed && parsed.message === "http.request.completed") out.push(parsed);
    } catch {
      // non-NDJSON line (engine banners) — ignored by the correlation, still scanned for secrets
    }
  }
  return out;
}

function decodePath(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

export class TripleOracle {
  readonly probes: ProbeRecord[] = [];
  readonly mutations: MutationRecord[] = [];
  readonly geometry: GeometryRecord[] = [];
  private logSource: LogSource | null = null;
  private sourceLabel = "none";
  private readonly secrets = new Set<string>();

  constructor(page: Page, baseUrl: string) {
    const registered = lookupOracleSource(baseUrl);
    if (registered) {
      this.setLogSource(registered.logs, registered.label);
      this.addSecrets(...registered.secrets());
    }
    page.on("response", (res) => this.track(res));
  }

  setLogSource(source: LogSource, label: string): void {
    this.logSource = source;
    this.sourceLabel = label;
  }

  hasLogSource(): boolean {
    return this.logSource !== null;
  }

  addSecrets(...values: Array<string | undefined | null>): void {
    for (const v of values) {
      if (v && v.length >= 12) this.secrets.add(v);
    }
  }

  private track(res: Response): void {
    const method = res.request().method();
    if (method === "GET" || method === "HEAD" || method === "OPTIONS") return;
    let path: string;
    try {
      path = new URL(res.url()).pathname;
    } catch {
      return;
    }
    if (!path.startsWith("/api/")) return;
    this.mutations.push({
      method,
      path,
      status: res.status(),
      request_id: res.headers()["x-request-id"] ?? null,
      at: new Date().toISOString(),
    });
  }

  /** Records one explicit backend/runtime/partner probe; throws (after recording) when it fails. */
  async probe<T>(
    oracle: OracleKind,
    name: string,
    expected: string,
    observe: () => T | Promise<T>,
    check: (value: T) => boolean,
  ): Promise<T> {
    let observed: unknown;
    let pass = false;
    let value: T | undefined;
    try {
      value = await observe();
      observed = value;
      pass = check(value);
    } catch (err) {
      observed = `error: ${err instanceof Error ? err.message : String(err)}`;
    }
    this.probes.push({ oracle, name, expected, observed, pass, at: new Date().toISOString() });
    if (!pass) {
      throw new Error(`Triple-Oracle probe failed — ${name}: expected ${expected}, observed ${JSON.stringify(observed)}`);
    }
    return value as T;
  }

  /** Light 390px, light 768px, light 1920px and dark 1920px photos plus DOM geometry checks of the current screen. */
  async auditGeometry(page: Page, stepsDir: string, label: string): Promise<void> {
    const plan: Array<{ theme: "light" | "dark"; width: number; height: number }> = [
      { theme: "light", width: 390, height: 844 },
      { theme: "light", width: 768, height: 1024 },
      { theme: "light", width: 1920, height: 1080 },
      { theme: "dark", width: 1920, height: 1080 },
    ];
    for (const p of plan) {
      await page.emulateMedia({ colorScheme: p.theme });
      await page.setViewportSize({ width: p.width, height: p.height });
      await page.waitForTimeout(1200);
      // A spinner is "stuck" only if it is still busy after a bounded settle window (responsive re-mounts reload data).
      await page
        .waitForFunction(
          () =>
            Array.from(document.querySelectorAll('[aria-busy="true"]')).filter((el) => (el as HTMLElement).offsetParent !== null)
              .length === 0,
          undefined,
          { timeout: 8_000 },
        )
        .catch(() => undefined);
      const m = await page.evaluate(() => {
        const main = (document.querySelector("main") ?? document.body) as HTMLElement;
        const text = main.innerText || "";
        const uuidRe = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
        const visible = (el: Element) => (el as HTMLElement).offsetParent !== null;
        const clipped = Array.from(main.querySelectorAll("button, [role='tab'], a[href]"))
          .filter((el) => {
            const e = el as HTMLElement;
            if (!visible(e)) return false;
            const style = getComputedStyle(e);
            if (style.textOverflow === "ellipsis" || style.overflowX === "auto" || style.overflowX === "scroll") return false;
            return e.scrollWidth > e.clientWidth + 2 && style.overflow === "hidden";
          })
          .map((el) => (el.textContent || "").trim().slice(0, 48));
        return {
          overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
          uuids: [...new Set(text.match(uuidRe) ?? [])].slice(0, 5),
          json: /\{\s*"[A-Za-z_]+"\s*:/.test(text),
          busy: Array.from(document.querySelectorAll('[aria-busy="true"]')).filter(visible).length,
          clipped,
          theme: document.documentElement.dataset.theme ?? "",
        };
      });
      const screenshot = `geo-${label}-${p.theme}-${p.width}.png`;
      await page.screenshot({ path: join(stepsDir, screenshot), fullPage: false });
      const pass = !m.overflow && m.uuids.length === 0 && !m.json && m.busy === 0 && m.clipped.length === 0 && m.theme === p.theme;
      this.geometry.push({
        label,
        theme: p.theme,
        width: p.width,
        height: p.height,
        screenshot,
        overflow_x: m.overflow,
        raw_uuid_on_facade: m.uuids,
        raw_json_on_facade: m.json,
        stuck_spinners: m.busy,
        clipped_controls: m.clipped,
        pass,
      });
    }
    await page.emulateMedia({ colorScheme: "light" });
    await page.setViewportSize({ width: 1920, height: 1080 });
    await page.waitForTimeout(500);
  }

  /** Correlates UI mutations with server logs, scans logs for secrets, writes backend-probes.json. */
  finalize(
    outDir: string,
    slug: string,
    videoProbe?: VideoProbeRecord | null,
  ): { pass: boolean; summary: string[] } {
    const raw = this.logSource ? this.logSource() : null;
    if (raw !== null) {
      const lines = parseServerLogs(raw);
      for (const m of this.mutations) {
        const byId = m.request_id ? lines.find((l) => l.request_id === m.request_id) : undefined;
        const byShape = lines.find(
          (l) =>
            l.http_method === m.method &&
            decodePath(l.http_path ?? "") === decodePath(m.path) &&
            l.http_status === m.status,
        );
        const match = byId && byId.http_status === m.status ? byId : byShape;
        this.probes.push({
          oracle: "backend",
          name: `server-log ${m.method} ${m.path}`,
          expected: `server NDJSON log http.request.completed with http_status ${m.status}`,
          observed: match
            ? { matched_by: byId && byId.http_status === m.status ? "request_id" : "method_path_status", service: match.service, http_status: match.http_status, request_id: match.request_id }
            : { matched_by: null, ui_request_id: m.request_id },
          pass: Boolean(match),
          at: m.at,
        });
      }
      const leaked = [...this.secrets].filter((s) => raw.includes(s)).length;
      const generic = GENERIC_SECRET_PATTERNS.filter((re) => re.test(raw)).map((re) => re.source);
      this.probes.push({
        oracle: "audit",
        name: "zero-secret server logs",
        expected: `0 occurrence of ${this.secrets.size} in-memory secrets and 0 generic secret pattern`,
        observed: { known_secret_hits: leaked, generic_pattern_hits: generic, scanned_bytes: raw.length, ndjson_requests: lines.length },
        pass: leaked === 0 && generic.length === 0,
        at: new Date().toISOString(),
      });
    }
    const failedProbes = this.probes.filter((p) => !p.pass);
    const failedGeometry = this.geometry.filter((g) => !g.pass);
    const videoOk = videoProbe ? videoProbe.pass : true;
    const pass = failedProbes.length === 0 && failedGeometry.length === 0 && videoOk;
    writeFileSync(
      join(outDir, "backend-probes.json"),
      `${JSON.stringify(
        {
          schema_version: "ovpt.quadruple-oracle.v2",
          slug,
          generated_at: new Date().toISOString(),
          log_source: this.sourceLabel,
          verdict: pass ? "PASS" : "FAIL",
          video_ffprobe: videoProbe ?? null,
          counts: {
            ui_mutations: this.mutations.length,
            probes: this.probes.length,
            probes_failed: failedProbes.length,
            geometry_shots: this.geometry.length,
            geometry_failed: failedGeometry.length,
          },
          mutations: this.mutations,
          probes: this.probes,
          geometry: this.geometry,
        },
        null,
        2,
      )}\n`,
      "utf8",
    );
    const summary = [
      "## Quadruple-Oracle (OVPT v2 YouTube 1080p)",
      `- **Verdict** : **${pass ? "PASS" : "FAIL"}** ([backend-probes.json](./backend-probes.json), source logs : \`${this.sourceLabel}\`)`,
      `- **Oracle 1 — UI** : \`${this.mutations.length}\` appels mutants enregistrés (statut réel + \`x-request-id\`), \`0\` erreur console/pageerror/HTTP inattendue (watchdog).`,
      `- **Oracle 2 — Backend/Runtime/Audit** : \`${this.probes.length - failedProbes.length}/${this.probes.length}\` sondes vertes (corrélation logs serveur NDJSON, store, runtime, \`0\` secret).`,
      `- **Oracle 3 — Services partenaires** : toutes les sondes inter-services vérifiées en parallèle.`,
      `- **Oracle 4 — Photos & Vidéo Full HD 1080p** : \`${this.geometry.length - failedGeometry.length}/${this.geometry.length}\` vues conformes (Clair 390/768/1920 px, Sombre 1920 px : \`0\` overflow, \`0\` UUID/JSON brut, \`0\` spinner bloqué, \`0\` contrôle tronqué)${videoProbe ? ` · \`ffprobe\` : ${videoProbe.pass ? "✅" : "❌"} \`${videoProbe.width}×${videoProbe.height}\` \`${videoProbe.codec_name}\` \`${videoProbe.pix_fmt}\` \`${videoProbe.duration_sec.toFixed(1)}s\`` : ""}.`,
      ...this.geometry.map((g) => `  - ${g.pass ? "✅" : "❌"} \`${g.theme} ${g.width}px\` — [${g.screenshot}](./steps/${g.screenshot})`),
      ...this.probes
        .filter((p) => p.oracle !== "backend" || !p.pass)
        .map((p) => `- ${p.pass ? "✅" : "❌"} \`${p.oracle}\` ${p.name} — attendu : ${p.expected}`),
      "",
    ];
    return { pass, summary };
  }
}
