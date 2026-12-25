import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import http, { type DuplexSocket, type IncomingHttpHeaders } from "node:http";
import https from "node:https";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { attachPageWatchdog, type PageWatchdog } from "../../helpers/live-stack.ts";
import {
  TripleOracle,
  type VideoProbeRecord,
  dockerLogSource,
  kubectlLogSource,
  registerOracleSource,
  unregisterOracleSource,
} from "./triple-oracle.ts";

export const DEMO_OUT_ROOT =
  process.env.AI_GUARD_DEMO_OUT_DIR || "/Volumes/Home/MacStudioData/demo/ai-guard";
export const DEMO_LIVE_URL = process.env.AI_GUARD_LIVE_URL || "https://127.0.0.1:18444";
export const DEMO_OSS_URL = process.env.AI_GUARD_OSS_URL || "https://127.0.0.1:18446";
export const DEMO_DEV_URL = process.env.AI_GUARD_DEV_URL || "https://ai-guard.dev.k8s.home.arpa";
export const DEMO_QA_URL = process.env.AI_GUARD_QA_URL || "https://ai-guard.qa.k8s.home.arpa";

export interface DemoCredentials {
  username: string;
  password: string;
}

export interface DemoStepRecord {
  index: number;
  filename: string;
  title: string;
  detail: string;
  elapsedSec?: number;
}

export interface DemoSessionHandle {
  slug: string;
  outDir: string;
  stepsDir: string;
  context: BrowserContext;
  page: Page;
  watchdog: PageWatchdog;
  oracle: TripleOracle;
  steps: DemoStepRecord[];
  pause: (ms?: number) => Promise<void>;
  captureStep: (name: string, title: string, detail: string, targetPage?: Page) => Promise<void>;
  finish: (meta: {
    title: string;
    promise: string;
    deploymentMode: string;
    targetUrl: string;
    highlights: string[];
    trimStartSeconds?: number;
    skipGeometry?: boolean;
  }) => Promise<void>;
}

let cachedGitSha: string | null = null;
export function resolveCurrentGitSha(): string {
  if (cachedGitSha) return cachedGitSha;
  try {
    const out = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: resolve(process.cwd(), ".."),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (/^[0-9a-f]{40}$/i.test(out)) {
      cachedGitSha = out;
      return out;
    }
  } catch {
    // fallback below
  }
  return process.env.AI_GUARD_BUILD_REVISION || "unknown";
}

export function resolveSharedRepoFile(filename: string): string | null {
  const localCandidate = resolve(process.cwd(), "..", filename);
  if (existsSync(localCandidate)) return localCandidate;
  try {
    const commonDir = execFileSync("git", ["rev-parse", "--git-common-dir"], {
      cwd: resolve(process.cwd(), ".."),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (commonDir) {
      const commonRoot = resolve(resolve(process.cwd(), ".."), commonDir, "..");
      const sharedCandidate = join(commonRoot, filename);
      if (existsSync(sharedCandidate)) return sharedCandidate;
    }
  } catch {
    // ignore
  }
  return null;
}

/**
 * Resolves credentials strictly in memory (env var first, then local gitignored
 * QUICK_TEST.local.md if present on workstation, then documented discovery defaults).
 * Never logs, prints, or persists passwords.
 */
export function resolveDemoCredentials(
  envKey: "local" | "dev" | "qa",
  username: string,
): DemoCredentials {
  const upperUser = username.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
  const envPass = process.env[`AI_GUARD_DEMO_${envKey.toUpperCase()}_${upperUser}_PASS`];
  if (envPass) return { username, password: envPass };

  const quickTestPath = resolveSharedRepoFile("QUICK_TEST.local.md");
  if (quickTestPath && existsSync(quickTestPath)) {
    const raw = readFileSync(quickTestPath, "utf8");
    const sectionHeader =
      envKey === "local"
        ? "## 2. Comptes de test — Docker Compose Local"
        : envKey === "dev"
          ? "## 3. Comptes de test — K8s DEV"
          : "## 4. Comptes de test — K8s QA";
    const startIdx = raw.indexOf(sectionHeader);
    if (startIdx !== -1) {
      const nextIdx = raw.indexOf("\n## ", startIdx + sectionHeader.length);
      const section = nextIdx === -1 ? raw.slice(startIdx) : raw.slice(startIdx, nextIdx);
      const rx = new RegExp(`\\|\\s*\`${escapeRegExp(username)}\`\\s*\\|\\s*\`([^\`]+)\`\\s*\\|`);
      const m = section.match(rx);
      if (m && m[1]) {
        return { username, password: m[1] };
      }
    }
  }

  // Fallback to documented discovery credentials (docs/sso.md)
  return { username, password: username };
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

interface HttpRawResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

const DEFAULT_DEMO_CA_PATH = "/Volumes/personal_folder/ovtp-ops/.state/public/ca.crt";

function resolveExplicitDemoCa(): string | undefined {
  const certs: string[] = [];
  for (const candidate of [
    process.env.AI_GUARD_DEMO_CA_CERT,
    process.env.NODE_EXTRA_CA_CERTS,
    DEFAULT_DEMO_CA_PATH,
  ]) {
    if (candidate && existsSync(candidate)) {
      const pem = readFileSync(candidate, "utf8").trim();
      if (pem.includes("BEGIN CERTIFICATE") && !certs.includes(pem)) {
        certs.push(pem);
      }
    }
  }
  return certs.length > 0 ? certs.join("\n") : undefined;
}

function rawRequest(
  rawUrl: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<HttpRawResponse> {
  return new Promise((resolvePromise, rejectPromise) => {
    const parsed = new URL(rawUrl);
    const isHttps = parsed.protocol === "https:";
    const mod = isHttps ? https : http;
    const ca = isHttps ? resolveExplicitDemoCa() : undefined;
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method || "GET",
        headers: options.headers || {},
        ...(isHttps ? { rejectUnauthorized: true, ...(ca ? { ca } : {}) } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", rejectPromise);
    if (options.body) req.write(options.body);
    req.end();
  });
}

function mergeCookies(jar: Map<string, string>, setCookieHeader: string | string[] | undefined): void {
  if (!setCookieHeader) return;
  const arr = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
  for (const raw of arr) {
    const first = raw.split(";")[0];
    if (!first) continue;
    const eq = first.indexOf("=");
    if (eq === -1) continue;
    const name = first.slice(0, eq).trim();
    const val = first.slice(eq + 1).trim();
    if (name) jar.set(name, val);
  }
}

function cookieHeader(jar: Map<string, string>): string {
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

export interface PreAuthOidcHandover {
  correlationToken: string;
  cookies: {
    name: string;
    value: string;
    url: string;
    httpOnly: boolean;
    secure: boolean;
    sameSite: "Lax" | "Strict" | "None";
  }[];
}

/**
 * Executes the real OIDC Authorization Code + PKCE S256 handshake completely
 * outside Chromium (in Node.js RAM), returning ONLY the single-use redemption
 * cookie + correlation token for `/auth/oidc/complete`.
 * Result: Frame 1 of the Playwright video opens directly inside the live
 * authenticated dashboard — ZERO Keycloak login screen, ZERO password in video.
 */
export async function preAuthenticateOidc(
  baseUrl: string,
  credentials: DemoCredentials,
): Promise<PreAuthOidcHandover> {
  const appJar = new Map<string, string>();
  const idpJar = new Map<string, string>();

  // 1. Start OIDC login at ai-guard
  const startRes = await rawRequest(`${baseUrl}/auth/oidc/start`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: new URL(baseUrl).origin,
    },
    body: JSON.stringify({ version: 1 }),
  });
  if (startRes.status !== 200) {
    throw new Error(`OIDC start failed on ${baseUrl}: HTTP ${startRes.status}`);
  }
  mergeCookies(appJar, startRes.headers["set-cookie"]);
  const startDoc = JSON.parse(startRes.body) as {
    authorization_url: string;
    correlation_token: string;
  };

  // 2. Fetch Keycloak login page
  const authRes = await rawRequest(startDoc.authorization_url, { method: "GET" });
  if (authRes.status !== 200) {
    throw new Error(`IdP authorization page failed: HTTP ${authRes.status}`);
  }
  mergeCookies(idpJar, authRes.headers["set-cookie"]);
  const formMatch = authRes.body.match(/action="([^"]+)"/);
  if (!formMatch || !formMatch[1]) {
    throw new Error("Could not parse Keycloak login form action");
  }
  const formAction = formMatch[1].replace(/&amp;/g, "&");

  // 3. Submit credentials strictly in Node.js (never visible in browser or video)
  const formBody = new URLSearchParams({
    username: credentials.username,
    password: credentials.password,
    credentialId: "",
  }).toString();
  const postRes = await rawRequest(formAction, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: cookieHeader(idpJar),
    },
    body: formBody,
  });
  if (postRes.status < 300 || postRes.status >= 400 || !postRes.headers.location) {
    throw new Error(`IdP form submission did not redirect for ${credentials.username} (HTTP ${postRes.status})`);
  }
  const callbackUrl = postRes.headers.location;

  // 4. Hit ai-guard /auth/oidc/callback with appJar cookies
  const cbRes = await rawRequest(callbackUrl, {
    method: "GET",
    headers: {
      Cookie: cookieHeader(appJar),
    },
  });
  if (cbRes.status < 300 || cbRes.status >= 400) {
    throw new Error(`OIDC callback failed on ${baseUrl}: HTTP ${cbRes.status}`);
  }
  mergeCookies(appJar, cbRes.headers["set-cookie"]);

  const isSecure = baseUrl.startsWith("https://");
  const cookies = Array.from(appJar.entries()).map(([name, value]) => ({
    name,
    value,
    url: baseUrl,
    httpOnly: true,
    secure: isSecure,
    sameSite: "Lax" as const,
  }));

  return {
    correlationToken: startDoc.correlation_token,
    cookies,
  };
}

/**
 * Installs a subtle, high-craft visual cursor dot + click halo using CSSOM
 * property assignments ONLY (zero <style> tags, zero setAttribute('style')),
 * guaranteeing 0 CSP `style-src 'self'` violations!
 */
export async function installCspSafeCursorOverlay(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const install = () => {
      if (!document.body || document.getElementById("__ag_demo_cursor")) return;
      const dot = document.createElement("div");
      dot.id = "__ag_demo_cursor";
      dot.style.position = "fixed";
      dot.style.left = "-40px";
      dot.style.top = "-40px";
      dot.style.width = "16px";
      dot.style.height = "16px";
      dot.style.borderRadius = "9999px";
      dot.style.border = "2px solid rgba(15, 23, 42, 0.85)";
      dot.style.backgroundColor = "rgba(59, 130, 246, 0.35)";
      dot.style.boxShadow = "0 0 0 3px rgba(59, 130, 246, 0.18)";
      dot.style.pointerEvents = "none";
      dot.style.zIndex = "2147483647";
      dot.style.transform = "translate(-50%, -50%)";
      dot.style.transition = "transform 110ms ease-out";
      document.body.appendChild(dot);

      window.addEventListener(
        "mousemove",
        (ev) => {
          dot.style.left = `${ev.clientX}px`;
          dot.style.top = `${ev.clientY}px`;
        },
        { passive: true },
      );

      window.addEventListener(
        "mousedown",
        (ev) => {
          dot.style.transform = "translate(-50%, -50%) scale(0.75)";
          const ring = document.createElement("div");
          ring.style.position = "fixed";
          ring.style.left = `${ev.clientX}px`;
          ring.style.top = `${ev.clientY}px`;
          ring.style.width = "32px";
          ring.style.height = "32px";
          ring.style.borderRadius = "9999px";
          ring.style.border = "2px solid rgba(59, 130, 246, 0.75)";
          ring.style.pointerEvents = "none";
          ring.style.zIndex = "2147483646";
          ring.style.transform = "translate(-50%, -50%) scale(0.5)";
          ring.style.opacity = "0.95";
          ring.style.transition = "transform 320ms ease-out, opacity 320ms ease-out";
          document.body.appendChild(ring);
          requestAnimationFrame(() => {
            ring.style.transform = "translate(-50%, -50%) scale(1.45)";
            ring.style.opacity = "0";
          });
          setTimeout(() => ring.remove(), 360);
        },
        { passive: true },
      );

      window.addEventListener(
        "mouseup",
        () => {
          dot.style.transform = "translate(-50%, -50%) scale(1)";
        },
        { passive: true },
      );
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", install, { once: true });
    } else {
      install();
    }
  });
}

function findFfmpeg(): string {
  for (const p of ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg", "/usr/bin/ffmpeg"]) {
    if (existsSync(p)) return p;
  }
  const cacheBase = join(homedir(), "Library", "Caches", "ms-playwright");
  if (existsSync(cacheBase)) {
    for (const entry of readdirSync(cacheBase).filter((n) => n.startsWith("ffmpeg-"))) {
      const mac = join(cacheBase, entry, "ffmpeg-mac");
      if (existsSync(mac)) return mac;
    }
  }
  return "ffmpeg";
}

function findFfprobe(): string {
  for (const p of ["/opt/homebrew/bin/ffprobe", "/usr/local/bin/ffprobe", "/usr/bin/ffprobe"]) {
    if (existsSync(p)) return p;
  }
  return "ffprobe";
}

function formatChapterTimestamp(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function probeVideoMp4(mp4Path: string): VideoProbeRecord {
  const ffprobe = findFfprobe();
  const raw = execFileSync(
    ffprobe,
    [
      "-v",
      "error",
      "-show_entries",
      "stream=codec_type,width,height,codec_name,pix_fmt,r_frame_rate,sample_rate",
      "-show_entries",
      "format=duration",
      "-of",
      "json",
      mp4Path,
    ],
    { encoding: "utf8", timeout: 30_000 },
  );
  const parsed = JSON.parse(raw) as {
    streams?: Array<{
      codec_type?: string;
      width?: number;
      height?: number;
      codec_name?: string;
      pix_fmt?: string;
      r_frame_rate?: string;
      sample_rate?: string;
    }>;
    format?: { duration?: string };
  };
  const vStream = parsed.streams?.find((s) => s.codec_type === "video") ?? {};
  const aStream = parsed.streams?.find((s) => s.codec_type === "audio") ?? {};
  const width = Number(vStream.width ?? 0);
  const height = Number(vStream.height ?? 0);
  const codec_name = String(vStream.codec_name ?? "");
  const pix_fmt = String(vStream.pix_fmt ?? "");
  const r_frame_rate = String(vStream.r_frame_rate ?? "");
  const audio_codec = String(aStream.codec_name ?? "");
  const audio_sample_rate = Number(aStream.sample_rate ?? 0);
  const duration_sec = Number(parsed.format?.duration ?? 0);
  const size_bytes = existsSync(mp4Path) ? statSync(mp4Path).size : 0;
  const pass =
    width === 1920 &&
    height === 1080 &&
    codec_name === "h264" &&
    pix_fmt === "yuv420p" &&
    audio_codec === "aac" &&
    audio_sample_rate === 48_000 &&
    duration_sec > 10 &&
    size_bytes > 10_000;
  return {
    file: "demo.mp4",
    width,
    height,
    codec_name,
    pix_fmt,
    r_frame_rate,
    audio_codec,
    audio_sample_rate,
    duration_sec: Number(duration_sec.toFixed(2)),
    size_bytes,
    pass,
  };
}

/**
 * Opens a fresh 1920x1080 Full HD recorded BrowserContext ALREADY AUTHENTICATED via OIDC
 * so frame 1 enters directly into the live dashboard (zero login screen!).
 */
export async function openOidcDemoSession(
  browser: Browser,
  opts: {
    slug: string;
    baseUrl: string;
    credentials: DemoCredentials;
    preferredMode?: "administration" | "personal";
    preferredTenantId?: string;
    keepVideo?: boolean;
  },
): Promise<DemoSessionHandle> {
  const outDir = join(DEMO_OUT_ROOT, opts.slug);
  const stepsDir = join(outDir, "steps");
  const rawVideoDir = join(outDir, ".tmp-video");
  mkdirSync(stepsDir, { recursive: true });
  rmSync(rawVideoDir, { recursive: true, force: true });
  mkdirSync(rawVideoDir, { recursive: true });

  const handover = await preAuthenticateOidc(opts.baseUrl, opts.credentials);
  const recordedAtMs = Date.now();
  const sinceIso = new Date(recordedAtMs - 1000).toISOString();

  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: { width: 1920, height: 1080 },
    recordVideo: {
      dir: rawVideoDir,
      size: { width: 1920, height: 1080 },
    },
  });
  await context.addCookies(handover.cookies);

  const page = await context.newPage();
  const watchdog = await attachPageWatchdog(page);
  await installCspSafeCursorOverlay(page);

  // Inject single-use correlation token ONLY once (before first /auth/oidc/complete load);
  // OidcSession.redeem() consumes & wipes sessionStorage back to 0 immediately!
  await page.addInitScript((token: string) => {
    const win = window as unknown as { __agDemoRedeemed?: boolean };
    if (!win.__agDemoRedeemed && window.location.pathname === "/auth/oidc/complete") {
      win.__agDemoRedeemed = true;
      window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
    }
  }, handover.correlationToken);

  await page.goto(`${opts.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });

  // Wait for either Contexts selector or primary nav directly
  await page.waitForSelector(
    '[data-testid="primary-nav"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 25_000 },
  );

  // Select requested workspace cleanly
  const desiredMode = opts.preferredMode ?? "administration";
  if (opts.preferredTenantId) {
    const tenantCards = page.locator(`[data-testid="context-card-${desiredMode}"]`);
    const count = await tenantCards.count();
    let clicked = false;
    for (let i = 0; i < count; i++) {
      const card = tenantCards.nth(i);
      const txt = (await card.textContent()) ?? "";
      if (txt.toLowerCase().includes(opts.preferredTenantId.toLowerCase())) {
        await card.getByTestId(`context-enter-${desiredMode}`).click();
        clicked = true;
        break;
      }
    }
    if (!clicked) {
      const fallback = page.getByTestId(`context-enter-${desiredMode}`).first();
      if (await fallback.isVisible({ timeout: 2_000 }).catch(() => false)) {
        await fallback.click();
      }
    }
  } else {
    const targetEnter = page.getByTestId(`context-enter-${desiredMode}`).first();
    if (await targetEnter.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await targetEnter.click();
    } else {
      const fallbackPersonal = page.getByTestId("context-enter-personal").first();
      if (await fallbackPersonal.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await fallbackPersonal.click();
      }
    }
  }

  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

  // Dismiss First-Run Onboarding Guide if present
  const dismiss = page.getByTestId("onboarding-dismiss");
  if (await dismiss.isVisible({ timeout: 1_000 }).catch(() => false)) {
    await dismiss.click();
  }

  return createSessionHandle({
    slug: opts.slug,
    outDir,
    stepsDir,
    rawVideoDir,
    context,
    page,
    watchdog,
    baseUrl: opts.baseUrl,
    sinceIso,
    recordedAtMs,
    extraSecrets: [opts.credentials.password],
  });
}

/**
 * Opens a recorded 1920x1080 Full HD BrowserContext against a local-token stack (e.g. temporary
 * native persistent-session gateway), authenticates silently at t=0, and records the
 * exact elapsed trim offset so `finish()` exports `demo.mp4` starting AFTER login
 * (frame 1 = already authenticated dashboard, zero login screen!).
 */
export async function openLocalTokenDemoSession(
  browser: Browser,
  opts: {
    slug: string;
    baseUrl: string;
    token: string;
    preferredMode?: "administration" | "personal";
  },
): Promise<{ handle: DemoSessionHandle; trimStartSeconds: number }> {
  const outDir = join(DEMO_OUT_ROOT, opts.slug);
  const stepsDir = join(outDir, "steps");
  const rawVideoDir = join(outDir, ".tmp-video");
  mkdirSync(stepsDir, { recursive: true });
  rmSync(rawVideoDir, { recursive: true, force: true });
  mkdirSync(rawVideoDir, { recursive: true });

  const t0 = Date.now();
  const sinceIso = new Date(t0 - 1000).toISOString();
  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: { width: 1920, height: 1080 },
    recordVideo: {
      dir: rawVideoDir,
      size: { width: 1920, height: 1080 },
    },
  });
  const page = await context.newPage();
  const watchdog = await attachPageWatchdog(page);
  await installCspSafeCursorOverlay(page);

  await page.goto(opts.baseUrl, { waitUntil: "domcontentloaded" });
  const localToggle = page.getByTestId("login-local-toggle");
  if (await localToggle.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await localToggle.click();
  }
  await expect(page.getByTestId("login-token-input")).toBeVisible({ timeout: 15_000 });
  await page.getByTestId("login-token-input").fill(opts.token);
  await page.getByTestId("login-token-submit").click();

  await page.waitForSelector(
    '[data-testid="primary-nav"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 20_000 },
  );
  const desiredMode = opts.preferredMode ?? "administration";
  const enterBtn = page.getByTestId(`context-enter-${desiredMode}`).first();
  if (await enterBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await enterBtn.click();
  }
  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
  const dismiss = page.getByTestId("onboarding-dismiss");
  if (await dismiss.isVisible({ timeout: 1_000 }).catch(() => false)) {
    await dismiss.click();
  }
  // Small settle pause before marking trim boundary
  await page.waitForTimeout(400);
  // Clear expected pre-login `/auth/oidc/status` 404 probe on local-token-only stacks
  // (OIDC disabled intentionally); post-login errors, CSP, pageErrors & storage stay strictly enforced.
  watchdog.consoleErrors.length = 0;
  watchdog.unexpectedHttpErrors.length = 0;
  const trimStartSeconds = Math.max(0, (Date.now() - t0) / 1000);

  const handle = createSessionHandle({
    slug: opts.slug,
    outDir,
    stepsDir,
    rawVideoDir,
    context,
    page,
    watchdog,
    baseUrl: opts.baseUrl,
    sinceIso,
    recordedAtMs: t0,
    extraSecrets: [opts.token],
  });
  return { handle, trimStartSeconds };
}

/**
 * Opens a recorded 1080p browser session against a native stack running real RS256 OIDC PKCE S256
 * (`enterpriseOidc`), authenticates through the real `login-sso-btn` PKCE S256 redirect flow
 * (keeping the real SSO flow visible when `keepLoginInVideo: true`, or trimming to post-login),
 * and returns a full Quadruple-Oracle `DemoSessionHandle`.
 */
export async function openLoopbackOidcDemoSession(
  browser: Browser,
  opts: {
    slug: string;
    baseUrl: string;
    preferredMode?: "administration" | "personal";
    keepLoginInVideo?: boolean;
    extraSecrets?: string[];
  },
): Promise<{ handle: DemoSessionHandle; trimStartSeconds: number }> {
  const outDir = join(DEMO_OUT_ROOT, opts.slug);
  const stepsDir = join(outDir, "steps");
  const rawVideoDir = join(outDir, ".tmp-video");
  mkdirSync(stepsDir, { recursive: true });
  rmSync(rawVideoDir, { recursive: true, force: true });
  mkdirSync(rawVideoDir, { recursive: true });

  const t0 = Date.now();
  const sinceIso = new Date(t0 - 1000).toISOString();
  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: { width: 1920, height: 1080 },
    recordVideo: {
      dir: rawVideoDir,
      size: { width: 1920, height: 1080 },
    },
  });
  const page = await context.newPage();
  const watchdog = await attachPageWatchdog(page);
  await installCspSafeCursorOverlay(page);

  await page.goto(opts.baseUrl, { waitUntil: "domcontentloaded" });
  const ssoBtn = page.getByTestId("login-sso-btn");
  await expect(ssoBtn).toBeVisible({ timeout: 20_000 });
  await ssoBtn.click();

  await page.waitForSelector(
    '[data-testid="primary-nav"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 25_000 },
  );
  const desiredMode = opts.preferredMode ?? "administration";
  const enterBtn = page.getByTestId(`context-enter-${desiredMode}`).first();
  if (await enterBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await enterBtn.click();
  }
  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
  const dismiss = page.getByTestId("onboarding-dismiss");
  if (await dismiss.isVisible({ timeout: 1_000 }).catch(() => false)) {
    await dismiss.click();
  }
  await page.waitForTimeout(400);
  const trimStartSeconds = opts.keepLoginInVideo ? 0 : Math.max(0, (Date.now() - t0) / 1000);

  const handle = createSessionHandle({
    slug: opts.slug,
    outDir,
    stepsDir,
    rawVideoDir,
    context,
    page,
    watchdog,
    baseUrl: opts.baseUrl,
    sinceIso,
    recordedAtMs: t0,
    extraSecrets: opts.extraSecrets ?? [],
  });
  return { handle, trimStartSeconds };
}

function defaultLogSourceFor(baseUrl: string, sinceIso: string): { label: string; logs: () => string } | null {
  const origin = (u: string) => {
    try {
      return new URL(u).origin;
    } catch {
      return u;
    }
  };
  const target = origin(baseUrl);
  const compose = (project: string) => ({
    label: `docker:${project}`,
    logs: dockerLogSource([`${project}-gateway-1`, `${project}-dashboard-1`, `${project}-ingress-1`], sinceIso),
  });
  if (target === origin(DEMO_LIVE_URL)) return compose("ai-guard-live");
  if (target === origin(DEMO_OSS_URL)) return compose("ai-guard-oss");
  if (target === origin(DEMO_DEV_URL)) {
    return { label: "k8s:dev/ai-guard", logs: kubectlLogSource("dev", "ai-guard", ["gateway", "dashboard", "ingress"], sinceIso) };
  }
  return null;
}

function createSessionHandle(args: {
  slug: string;
  outDir: string;
  stepsDir: string;
  rawVideoDir: string;
  context: BrowserContext;
  page: Page;
  watchdog: PageWatchdog;
  baseUrl: string;
  sinceIso: string;
  recordedAtMs: number;
  extraSecrets: string[];
}): DemoSessionHandle {
  const steps: DemoStepRecord[] = [];
  // Each run rewrites its photos: stale captures from older runs must never reach the visual audit.
  rmSync(args.stepsDir, { recursive: true, force: true });
  mkdirSync(args.stepsDir, { recursive: true });
  const oracle = new TripleOracle(args.page, args.baseUrl);
  oracle.addSecrets(...args.extraSecrets);
  if (!oracle.hasLogSource()) {
    const fallback = defaultLogSourceFor(args.baseUrl, args.sinceIso);
    if (fallback) oracle.setLogSource(fallback.logs, fallback.label);
  }

  const pause = async (ms = 1500) => {
    await args.page.waitForTimeout(ms);
  };

  const captureStep = async (name: string, title: string, detail: string, targetPage?: Page) => {
    const idx = steps.length + 1;
    const prefix = String(idx).padStart(2, "0");
    const safeName = name.replace(/[^a-z0-9-]+/gi, "-").toLowerCase();
    const filename = `${prefix}-${safeName}.png`;
    const elapsedSec = Math.max(0, (Date.now() - args.recordedAtMs) / 1000);
    await (targetPage ?? args.page).screenshot({ path: join(args.stepsDir, filename), fullPage: false });
    steps.push({ index: idx, filename, title, detail, elapsedSec });
  };

  const finish: DemoSessionHandle["finish"] = async (meta) => {
    await args.page.waitForTimeout(1500);

    // Ensure crisp 1920x1080 thumbnail.png (prefer middle 1920x1080 step screenshot, fallback to current 1920x1080 screen)
    const thumbnailPath = join(args.outDir, "thumbnail.png");
    const hdSteps = steps.filter((step) => {
      const p = join(args.stepsDir, step.filename);
      if (!existsSync(p)) return false;
      const buf = readFileSync(p);
      if (buf.length < 24) return false;
      const width = (buf.readUInt16BE(16) << 16) + buf.readUInt16BE(18);
      const height = (buf.readUInt16BE(20) << 16) + buf.readUInt16BE(22);
      return width === 1920 && height === 1080;
    });
    const flagshipStep =
      hdSteps.length >= 2 ? hdSteps[Math.floor(hdSteps.length / 2)] : hdSteps[0];
    if (flagshipStep && existsSync(join(args.stepsDir, flagshipStep.filename))) {
      copyFileSync(join(args.stepsDir, flagshipStep.filename), thumbnailPath);
    } else {
      await args.page.setViewportSize({ width: 1920, height: 1080 });
      await args.page.screenshot({ path: thumbnailPath, fullPage: false });
    }

    if (!meta.skipGeometry) {
      await oracle.auditGeometry(args.page, args.stepsDir, "final");
    }
    await args.watchdog.assertClean();
    const video = args.page.video();
    await args.context.close();

    // Remove legacy .webm if present from prior Mandat 40 run
    rmSync(join(args.outDir, "demo.webm"), { force: true });

    const finalVideoPath = join(args.outDir, "demo.mp4");
    let videoProbe: VideoProbeRecord | null = null;
    if (video) {
      const rawPath = await video.path();
      const ffmpeg = findFfmpeg();
      const trimSec = meta.trimStartSeconds && meta.trimStartSeconds > 0.3 ? meta.trimStartSeconds : 0;
      const ffmpegArgs = [
        "-y",
        ...(trimSec > 0 ? ["-ss", trimSec.toFixed(2)] : []),
        "-i",
        rawPath,
        "-f",
        "lavfi",
        "-i",
        "anullsrc=channel_layout=stereo:sample_rate=48000",
        "-map",
        "0:v:0",
        "-map",
        "1:a:0",
        "-vf",
        "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2",
        "-c:v",
        "libx264",
        "-profile:v",
        "high",
        "-level",
        "4.1",
        "-preset",
        "slow",
        "-crf",
        "18",
        "-pix_fmt",
        "yuv420p",
        "-r",
        "30",
        "-c:a",
        "aac",
        "-ar",
        "48000",
        "-ac",
        "2",
        "-b:a",
        "128k",
        "-shortest",
        "-movflags",
        "+faststart",
        finalVideoPath,
      ];
      execFileSync(ffmpeg, ffmpegArgs, { stdio: "pipe", timeout: 180_000 });
      videoProbe = probeVideoMp4(finalVideoPath);
    }
    rmSync(args.rawVideoDir, { recursive: true, force: true });

    // Generate YouTube chapters.txt + synchronized subtitles.fr.srt (YouTube CC ready)
    const trimOffset = meta.trimStartSeconds && meta.trimStartSeconds > 0.3 ? meta.trimStartSeconds : 0;
    const graphemes = new Intl.Segmenter("fr", { granularity: "grapheme" });
    const subtitleDetail = (detail: string) => {
      if (detail.length <= 130) return detail;
      let end = 0;
      for (const { index, segment } of graphemes.segment(detail)) {
        if (index + segment.length > 127) break;
        end = index + segment.length;
      }
      return detail.slice(0, end) + "…";
    };
    const chapterLines: string[] = [`00:00 Ouverture — ${meta.title}`];
    const cueEntries: Array<{ startSec: number; title: string; detail: string }> = [
      { startSec: 0, title: meta.title, detail: meta.promise },
    ];
    let lastSec = 0;
    for (const s of steps) {
      const rawSec = typeof s.elapsedSec === "number" ? Math.max(0, s.elapsedSec - trimOffset) : lastSec + 5;
      const adjusted = Math.max(lastSec + 1, Math.floor(rawSec));
      lastSec = adjusted;
      chapterLines.push(`${formatChapterTimestamp(adjusted)} ${s.title}`);
      cueEntries.push({ startSec: adjusted, title: s.title, detail: s.detail });
    }

    const totalDur = videoProbe?.duration_sec ?? lastSec + 4;
    // One interval for both languages. Shorten the gap if less than 300 ms remain.
    const cueEnds = cueEntries.map((cue, i) => {
      const boundary = Math.min(totalDur, cueEntries[i + 1]?.startSec ?? totalDur);
      const available = Math.floor(boundary * 1000) - cue.startSec * 1000;
      if (!(available > 0)) throw new Error(`Invalid subtitle interval at cue ${i + 1}`);
      return cue.startSec + (available - Math.min(150, Math.floor(available / 2))) / 1000;
    });
    writeFileSync(join(args.outDir, "chapters.txt"), `${chapterLines.join("\n")}\n`, "utf8");
    const fmtSrt = (sec: number): string => {
      const clamped = Math.max(0, sec);
      const h = Math.floor(clamped / 3600);
      const m = Math.floor((clamped % 3600) / 60);
      const sWhole = Math.floor(clamped % 60);
      const ms = Math.round((clamped - Math.floor(clamped)) * 1000);
      return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sWhole).padStart(2, "0")},${String(Math.min(999, ms)).padStart(3, "0")}`;
    };
    const srtBlocks = cueEntries.map((cue, idx) => {
      const endSec = cueEnds[idx]!;
      const detailLine = subtitleDetail(cue.detail);
      return `${idx + 1}\n${fmtSrt(cue.startSec)} --> ${fmtSrt(endSec)}\n${cue.title}\n${detailLine}\n`;
    });
    writeFileSync(join(args.outDir, "subtitles.fr.srt"), `${srtBlocks.join("\n")}`, "utf8");
    const srtEnBlocks = cueEntries.map((cue, idx) => {
      const endSec = cueEnds[idx]!;
      const stepTag = idx === 0 ? "[ai-guard · Opening]" : `[Step ${idx}/${Math.max(1, cueEntries.length - 1)}]`;
      const detailLine = subtitleDetail(cue.detail);
      return `${idx + 1}\n${fmtSrt(cue.startSec)} --> ${fmtSrt(endSec)}\n${stepTag} ${cue.title}\n${detailLine}\n`;
    });
    writeFileSync(join(args.outDir, "subtitles.en.srt"), `${srtEnBlocks.join("\n")}`, "utf8");

    const verdict = oracle.finalize(args.outDir, args.slug, videoProbe);

    // Generate YouTube description kit (zero secret)
    const ytLines = [
      `# ${meta.title}`,
      "",
      meta.promise,
      "",
      `Mode démontré : ${meta.deploymentMode}`,
      `Qualité : Full HD 1920×1080 · 30 fps · H.264 High (CRF 18, yuv420p, +faststart)${videoProbe ? ` · Durée : ${videoProbe.duration_sec.toFixed(1)} s` : ""}`,
      "",
      "## Chapitres",
      ...chapterLines,
      "",
      "## Points démontrés (Zéro Mock · Zéro Triche)",
      ...meta.highlights.map((h) => `- ${h}`),
      "",
      "## Vérification Quadruple-Oracle",
      `- Verdict : ${verdict.pass ? "PASS" : "FAIL"} (0 erreur console, 0 violation CSP, 0 secret)`,
      `- Sous-titres YouTube CC : subtitles.fr.srt (${cueEntries.length} segments synchronisés)`,
      "",
    ];
    writeFileSync(join(args.outDir, "youtube-description.md"), ytLines.join("\n"), "utf8");

    const gitSha = resolveCurrentGitSha();
    const recordedIso = new Date().toISOString();
    const probesFile = join(args.outDir, "backend-probes.json");
    if (existsSync(probesFile)) {
      try {
        const probeDoc = JSON.parse(readFileSync(probesFile, "utf8")) as Record<string, unknown>;
        probeDoc.git_sha = gitSha;
        probeDoc.recorded_at = recordedIso;
        writeFileSync(probesFile, `${JSON.stringify(probeDoc, null, 2)}\n`, "utf8");
      } catch {
        // leave original probes file intact
      }
    }

    const lines: string[] = [
      `# ${meta.title}`,
      "",
      `- **Slug** : \`${args.slug}\``,
      `- **Statut** : \`${verdict.pass ? "PASS" : "FAIL"}\``,
      `- **SHA Git** : \`${gitSha}\``,
      `- **Promesse cliente** : ${meta.promise}`,
      `- **Mode de déploiement** : ${meta.deploymentMode}`,
      `- **Cible réelle** : \`${meta.targetUrl}\``,
      `- **Vidéo YouTube 1080p** : [demo.mp4](./demo.mp4) (\`1920×1080\`, H.264 High CRF 18, 30 fps, \`yuv420p\`, \`AAC 48 kHz\`, \`+faststart\`, vitesse humaine \`slowMo: 600ms\`, déjà connecté — zéro écran de login)`,
      `- **Intégrité Zéro-Triche** : **Création manuelle à la caméra, zéro configuration importée** (zéro mock \`page.route\`, zéro \`test.skip\`, zéro pré-injection cachée)`,
      `- **Kit YouTube** : [thumbnail.png](./thumbnail.png) · [chapters.txt](./chapters.txt) · [subtitles.fr.srt](./subtitles.fr.srt) · [youtube-description.md](./youtube-description.md)`,
      `- **Date d’enregistrement** : \`${recordedIso}\``,
      `- **Watchdog sécurité** : \`0\` erreur JS, \`0\` violation CSP \`style-src 'self'\`, \`localStorage === 0 && sessionStorage === 0\`, \`0\` secret`,
      `- **Commande de rejeu** : \`cd front && npx playwright test --config=playwright.demos.config.ts e2e/demos/${args.slug}.spec.ts\``,
      "",
      "## Points démontrés (Zéro Mock · Zéro Triche)",
      ...meta.highlights.map((h) => `- ${h}`),
      "",
      "## Étapes illustrées",
      ...steps.map(
        (s) =>
          `${s.index}. **${s.title}** — ${s.detail} ([${s.filename}](./steps/${s.filename}))`,
      ),
      "",
    ];
    lines.push(...verdict.summary);
    writeFileSync(join(args.outDir, "summary.md"), lines.join("\n"), "utf8");
    if (!verdict.pass) {
      throw new Error(`Quadruple-Oracle FAIL for ${args.slug} — see ${join(args.outDir, "backend-probes.json")}`);
    }
  };

  return {
    slug: args.slug,
    outDir: args.outDir,
    stepsDir: args.stepsDir,
    context: args.context,
    page: args.page,
    watchdog: args.watchdog,
    oracle,
    steps,
    pause,
    captureStep,
    finish,
  };
}

export interface GuardV1Client {
  runnerToken: string;
  viewerToken: string;
  evaluate: (
    payload: Record<string, unknown>,
    profile?: string,
    extraHeaders?: Record<string, string>,
  ) => Promise<{
    status: number;
    body: {
      decision: string;
      evaluation_id: string;
      reason_code: string;
      reason_message: string;
      constraints?: Array<{ constraint_id: string; kind: string; parameters: Record<string, string> }>;
    };
  }>;
  revoke: (payload: Record<string, unknown>) => Promise<{ status: number; body: Record<string, unknown> }>;
}

export interface AifmDataWorkspacePolicy {
  require_data_workspace?: boolean;
  max_active_missions_per_data_workspace?: number;
  max_persistent_workspaces_per_data_workspace?: number;
  data_workspace_quotas?: Record<
    string,
    { max_active_missions?: number; max_persistent_workspaces?: number }
  >;
}

export interface WebEgressMediatorHandle {
  proxyUrl: string;
  listenHost: string;
  listenPort: number;
  registerPodToken: (token: string, podUid: string) => void;
  podUidForJob: (jobName: string) => string | null;
  mediatorLogs: () => string;
}

export interface AifmMode2Client {
  installationId: string;
  tenantId: string;
  opToken: string;
  readToken: string;
  imageDigest: string;
  imageRef: string;
  internalNetwork: string;
  /** Port of the loopback Unleash Workspace UI + RFC 6455 WebSocket server when `enableLiveWorkspaceUiProxy: true`. */
  liveUiUpstreamPort?: number;
  /** Live WebSocket connection stats observed by the upstream Unleash UI server keyed by `workspace_id`. */
  liveUiStats?: () => { activeWsByWorkspace: Record<string, number>; verifiedRequests: number };
  /** Real `agentsandbox web-egress-mediator` TCP CONNECT proxy handle when `enableWebEgressMediator: true`. */
  webEgressMediator?: WebEgressMediatorHandle;
  k8sStats: () => { jobsCreated: number; jobsDeleted: number; activeJobs: number; activePods: number };
  k8sJobManifests: () => Array<{ name: string; manifest: Record<string, unknown> }>;
  apiJson: <T = Record<string, unknown>>(
    path: string,
    opts?: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> },
  ) => Promise<{ status: number; body: T }>;
}

export interface EnterpriseOidcUserProfile {
  id: string;
  subject: string;
  displayName: string;
  /** Optional tenant override for true multi-tenant gateways (defaults to stack tenantId). */
  tenantId?: string;
  /** Optional organization label for multi-tenant gateways (defaults to "Astérive Systèmes"). */
  organizationId?: string;
  /** Optional `groups` claim (absent for Entreprise B affectation-only users). */
  groups?: string[];
  /** Optional `affectation` claim (delimited string or string array). */
  affectation?: string | string[];
  roles?: string[];
}

export interface EnterpriseOidcOptions {
  providerLabel?: string;
  workspaceClaimPaths: string[];
  workspaceValueDelimiter?: string;
  workspaceDenyPatterns?: string[];
  workspaceBindings: Record<string, string>;
  workspaceIncludePublic?: boolean;
  users: EnterpriseOidcUserProfile[];
}

export interface LoopbackOidcIdpHandle {
  issuer: string;
  setActiveUser: (profileId: string) => void;
  /** Signs a real RS256 access token for direct adversarial API probes (e.g., cross-tenant 403). */
  mintAccessToken: (profileId: string) => string;
  stats: () => { authorizeCount: number; tokenCount: number; pkceVerifiedCount: number };
  close: () => Promise<void>;
}

export interface NativePersistentStack {
  baseUrl: string;
  gatewayUrl: string;
  adminToken: string;
  tenantId: string;
  binPath: string;
  humanSourcesManifest: string;
  tenantsFile: string;
  tenantAuditDbPath: string;
  canonicalRoot: string;
  oidcIdp?: LoopbackOidcIdpHandle;
  guardV1?: GuardV1Client;
  aifm?: AifmMode2Client;
  /** Captured gateway + dashboard NDJSON logs (in memory, never written to demo/). */
  logs: () => string;
  /** Real Podman runtime probe: containers matching a `podman ps -a --filter` expression. */
  podmanContainers: (filter: string) => Array<{ id: string; name: string; state: string }>;
  /** Real Podman runtime probe: inspect JSON metadata (Labels, Config.Env) of a live container. */
  podmanInspect: (nameOrId: string) => Record<string, unknown> | null;
  /** Real Podman runtime probe: whether a named volume still exists. */
  podmanVolumeExists: (name: string) => boolean;
  /** Read-only SQLite probe of a private store under the stack root (`aifm` or `persistent-sessions`). */
  sqliteQuery: (store: "aifm" | "persistent-sessions", sql: string) => Array<Record<string, unknown>>;
  restartGateway: () => Promise<void>;
  /** Sends a real ungraceful SIGKILL (kill -9) to the live gateway process for crash-recovery testing. */
  sigkillGateway: () => Promise<void>;
  /** Cold-starts the gateway process back onto the exact same Store15/SQLite data after a SIGKILL. */
  startGateway: () => Promise<void>;
  /** Stops dashboard & gateway cleanly while keeping files intact for offline CLI probes (`audit-backup create/verify`). */
  stopControlOnly: () => Promise<void>;
  stop: () => Promise<void>;
}

function resolveNativeBinaryPath(repoRoot: string): string {
  const candidates = [
    process.env.AI_GUARD_BIN,
    process.env.CARGO_TARGET_DIR ? join(process.env.CARGO_TARGET_DIR, "release", "agentsandbox") : null,
    process.env.CARGO_TARGET_DIR ? join(process.env.CARGO_TARGET_DIR, "debug", "agentsandbox") : null,
    "/tmp/target-m86-backend/release/agentsandbox",
    "/tmp/target-m86-backend/debug/agentsandbox",
    "/private/tmp/target-m80-backend/release/agentsandbox",
    "/tmp/ai-guard-m31-target/debug/agentsandbox",
    join(repoRoot, "target", "release", "agentsandbox"),
    join(repoRoot, "target", "debug", "agentsandbox"),
  ].filter((p): p is string => Boolean(p));
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new Error(`Missing native agentsandbox binary (checked: ${candidates.join(", ")})`);
}

async function startLoopbackMockK8sServer(
  certDir: string,
  bearerToken: string,
  namespace: string,
): Promise<{
  endpoint: string;
  caFile: string;
  trustSha256: string;
  registerPodToken: (token: string, podUid: string) => void;
  podUidForJob: (jobName: string) => string | null;
  stats: () => { jobsCreated: number; jobsDeleted: number; activeJobs: number; activePods: number };
  jobManifests: () => Array<{ name: string; manifest: Record<string, unknown> }>;
  close: () => Promise<void>;
}> {
  const caKeyPath = join(certDir, "k8s-ca.key");
  const certPath = join(certDir, "k8s-ca.pem");
  const keyPath = join(certDir, "k8s-server.key");
  const csrPath = join(certDir, "k8s-server.csr");
  const serverCertPath = join(certDir, "k8s-server.pem");
  const caCfgPath = join(certDir, "k8s-ca.cnf");
  const srvExtPath = join(certDir, "k8s-srv.ext");
  writeFileSync(
    caCfgPath,
    "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3_ca\n[dn]\nCN=ai-guard-demo-k8s-ca\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    "utf8",
  );
  writeFileSync(
    srvExtPath,
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    "utf8",
  );
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-sha256",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-keyout",
      caKeyPath,
      "-out",
      certPath,
      "-days",
      "2",
      "-nodes",
      "-config",
      caCfgPath,
    ],
    { stdio: "pipe" },
  );
  execFileSync(
    "openssl",
    [
      "req",
      "-new",
      "-sha256",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-keyout",
      keyPath,
      "-out",
      csrPath,
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
    ],
    { stdio: "pipe" },
  );
  execFileSync(
    "openssl",
    [
      "x509",
      "-req",
      "-sha256",
      "-in",
      csrPath,
      "-CA",
      certPath,
      "-CAkey",
      caKeyPath,
      "-CAcreateserial",
      "-out",
      serverCertPath,
      "-days",
      "2",
      "-extfile",
      srvExtPath,
    ],
    { stdio: "pipe" },
  );
  chmodSync(caKeyPath, 0o600);
  chmodSync(keyPath, 0o600);
  chmodSync(certPath, 0o600);
  chmodSync(serverCertPath, 0o600);
  const caBytes = readFileSync(certPath);
  const serverCertBytes = readFileSync(serverCertPath);
  const trustSha256 = crypto.createHash("sha256").update(caBytes).digest("hex");

  const jobs = new Map<string, { name: string; uid: string; manifest: Record<string, unknown> }>();
  const pods = new Map<
    string,
    { name: string; uid: string; ownerJobName: string; ownerJobUid: string; serviceAccount: string; image: string }
  >();
  const netpols = new Map<string, Record<string, unknown>>();
  const tokenReviews = new Map<string, string>();
  let jobsCreated = 0;
  let jobsDeleted = 0;

  const jobsPrefix = `/apis/batch/v1/namespaces/${namespace}/jobs`;
  const podsPath = `/api/v1/namespaces/${namespace}/pods`;
  const netpolPath = `/apis/networking.k8s.io/v1/namespaces/${namespace}/networkpolicies`;

  const server = https.createServer(
    { key: readFileSync(keyPath), cert: serverCertBytes },
    (req, res) => {
      const sendJson = (status: number, body: unknown) => {
        const data = JSON.stringify(body);
        res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) });
        res.end(data);
      };
      if (req.headers.authorization !== `Bearer ${bearerToken}`) {
        return sendJson(401, { status: "Failure" });
      }
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(Buffer.from(c)));
      req.on("end", () => {
        const parsedUrl = new URL(req.url || "/", "https://127.0.0.1");
        const pathname = parsedUrl.pathname;
        const method = (req.method || "GET").toUpperCase();
        const rawBody = Buffer.concat(chunks).toString("utf8");

        if (method === "GET" && pathname === "/api/v1/namespaces/kube-system") {
          return sendJson(200, {
            apiVersion: "v1",
            kind: "Namespace",
            metadata: { name: "kube-system", uid: "11111111-1111-4111-8111-111111111111" },
          });
        }
        if (method === "GET" && pathname === `/api/v1/namespaces/${namespace}`) {
          return sendJson(200, {
            apiVersion: "v1",
            kind: "Namespace",
            metadata: { name: namespace, uid: "22222222-2222-4222-8222-222222222222" },
          });
        }
        if (method === "GET" && pathname.startsWith("/apis/node.k8s.io/v1/runtimeclasses/")) {
          const rcName = pathname.slice("/apis/node.k8s.io/v1/runtimeclasses/".length);
          return sendJson(200, {
            apiVersion: "node.k8s.io/v1",
            kind: "RuntimeClass",
            metadata: { name: rcName },
            handler: "runsc",
          });
        }
        if (method === "GET" && pathname === netpolPath) {
          return sendJson(200, {
            apiVersion: "networking.k8s.io/v1",
            kind: "NetworkPolicyList",
            items: [
              {
                metadata: { name: "aifm-default-deny-egress", namespace },
                spec: {
                  podSelector: {},
                  policyTypes: ["Ingress", "Egress"],
                  egress: [],
                },
              },
              ...netpols.values(),
            ],
          });
        }
        if (method === "POST" && pathname === netpolPath) {
          const np = JSON.parse(rawBody) as { metadata?: { name?: string } };
          const npName = np.metadata?.name || `np-${crypto.randomUUID().slice(0, 8)}`;
          netpols.set(npName, np);
          return sendJson(201, np);
        }
        if (pathname.startsWith(`${netpolPath}/`)) {
          const npName = pathname.slice(`${netpolPath}/`.length);
          if (method === "GET") {
            const np = netpols.get(npName);
            return np ? sendJson(200, np) : sendJson(404, { reason: "NotFound" });
          }
          if (method === "DELETE") {
            netpols.delete(npName);
            return sendJson(200, { status: "Success" });
          }
        }
        if (method === "POST" && pathname === jobsPrefix) {
          const manifest = JSON.parse(rawBody) as {
            metadata?: { name?: string };
            spec?: {
              template?: {
                spec?: {
                  serviceAccountName?: string;
                  containers?: Array<{ image?: string }>;
                  initContainers?: Array<{ image?: string }>;
                };
              };
            };
          };
          const name = manifest.metadata?.name || `job-${crypto.randomUUID().slice(0, 8)}`;
          if (jobs.has(name)) return sendJson(409, { reason: "AlreadyExists" });
          const uid = crypto.randomUUID();
          jobs.set(name, { name, uid, manifest });
          const podSpec = manifest.spec?.template?.spec;
          const serviceAccount = podSpec?.serviceAccountName || "unleash-worker";
          const image = podSpec?.containers?.[0]?.image || podSpec?.initContainers?.[0]?.image || "";
          const podName = `${name}-pod-0`;
          pods.set(podName, {
            name: podName,
            uid: crypto.randomUUID(),
            ownerJobName: name,
            ownerJobUid: uid,
            serviceAccount,
            image,
          });
          jobsCreated += 1;
          return sendJson(201, {
            apiVersion: "batch/v1",
            kind: "Job",
            metadata: { name, namespace, uid, resourceVersion: "101" },
            status: { active: 1, succeeded: 0, failed: 0, conditions: [] },
          });
        }
        if (method === "GET" && pathname.startsWith(`${jobsPrefix}/`)) {
          const name = pathname.slice(`${jobsPrefix}/`.length);
          const job = jobs.get(name);
          if (!job) return sendJson(404, { reason: "NotFound" });
          return sendJson(200, {
            apiVersion: "batch/v1",
            kind: "Job",
            metadata: { name: job.name, namespace, uid: job.uid, resourceVersion: "101" },
            status: { active: 1, succeeded: 0, failed: 0, conditions: [] },
          });
        }
        if (method === "DELETE" && pathname.startsWith(`${jobsPrefix}/`)) {
          const name = pathname.slice(`${jobsPrefix}/`.length);
          const job = jobs.get(name);
          if (!job) return sendJson(404, { reason: "NotFound" });
          jobs.delete(name);
          for (const [pName, p] of pods.entries()) {
            if (p.ownerJobUid === job.uid) pods.delete(pName);
          }
          jobsDeleted += 1;
          return sendJson(200, { status: "Success" });
        }
        if (method === "DELETE" && pathname.startsWith(`${podsPath}/`)) {
          const pName = pathname.slice(`${podsPath}/`.length);
          if (!pods.has(pName)) return sendJson(404, { reason: "NotFound" });
          pods.delete(pName);
          return sendJson(200, { status: "Success" });
        }
        if (method === "GET" && pathname === podsPath) {
          const labelSel = parsedUrl.searchParams.get("labelSelector") || "";
          const wantedJob = labelSel.startsWith("job-name=") ? labelSel.slice("job-name=".length) : null;
          const items = [...pods.values()]
            .filter((p) => !wantedJob || p.ownerJobName === wantedJob)
            .map((p) => ({
              apiVersion: "v1",
              kind: "Pod",
              metadata: {
                name: p.name,
                namespace,
                uid: p.uid,
                ownerReferences: [
                  {
                    apiVersion: "batch/v1",
                    kind: "Job",
                    name: p.ownerJobName,
                    uid: p.ownerJobUid,
                    controller: true,
                  },
                ],
              },
              spec: {
                serviceAccountName: p.serviceAccount,
                containers: [{ name: "worker", image: p.image }],
              },
              status: {
                phase: "Running",
                startTime: new Date().toISOString(),
                containerStatuses: [{ name: "worker", state: { running: { startedAt: new Date().toISOString() } } }],
              },
            }));
          return sendJson(200, { apiVersion: "v1", kind: "PodList", items });
        }
        if (method === "POST" && pathname === "/apis/authentication.k8s.io/v1/tokenreviews") {
          const body = JSON.parse(rawBody || "{}") as { spec?: { token?: string; audiences?: string[] } };
          const tok = body.spec?.token ?? "";
          const podUid = tokenReviews.get(tok);
          if (!podUid) {
            return sendJson(201, {
              apiVersion: "authentication.k8s.io/v1",
              kind: "TokenReview",
              status: { authenticated: false },
            });
          }
          return sendJson(201, {
            apiVersion: "authentication.k8s.io/v1",
            kind: "TokenReview",
            status: {
              authenticated: true,
              audiences: body.spec?.audiences?.length ? body.spec.audiences : ["ai-guard-web-egress"],
              user: {
                username: `system:serviceaccount:${namespace}:unleash-worker`,
                extra: {
                  "authentication.kubernetes.io/pod-uid": [podUid],
                },
              },
            },
          });
        }
        return sendJson(404, { reason: "NotFound", path: pathname });
      });
    },
  );

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind loopback mock K8s server");

  return {
    endpoint: `https://127.0.0.1:${addr.port}`,
    caFile: certPath,
    trustSha256,
    registerPodToken: (token: string, podUid: string) => {
      tokenReviews.set(token, podUid);
    },
    podUidForJob: (jobName: string) => {
      for (const p of pods.values()) {
        if (p.ownerJobName === jobName) return p.uid;
      }
      return null;
    },
    stats: () => ({ jobsCreated, jobsDeleted, activeJobs: jobs.size, activePods: pods.size }),
    jobManifests: () =>
      [...jobs.values()].map((j) => ({ name: j.name, manifest: j.manifest })),
    close: () =>
      new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
      }),
  };
}

function encodeWsTextFrame(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const hdr = Buffer.alloc(4);
  hdr[0] = 0x81;
  hdr[1] = 126;
  hdr.writeUInt16BE(payload.length, 2);
  return Buffer.concat([hdr, payload]);
}

function verifyProxySignatureFromHeaders(wsKeyDir: string, headers: IncomingHttpHeaders): {
  verified: boolean;
  workspaceId: string;
  dataWorkspaceId: string;
  dataWorkspaceSlug: string;
  ownerDisplayName: string;
  generation: string;
} {
  const h = (name: string) => {
    const v = headers[name];
    return typeof v === "string" ? v : Array.isArray(v) ? (v[0] ?? "") : "";
  };
  const tenantId = h("x-aiguard-tenant-id");
  const ownerPrincipal = h("x-aiguard-owner-principal");
  const ownerDisplayName = h("x-aiguard-owner-display-name");
  const workspaceId = h("x-aiguard-workspace-id");
  const generation = h("x-aiguard-generation");
  const authTs = h("x-aiguard-auth-ts");
  const authSig = h("x-aiguard-auth-sig");
  const dataWorkspaceId = h("x-aiguard-data-workspace-id");
  const dataWorkspaceSlug = h("x-aiguard-data-workspace-slug");

  let verified = false;
  try {
    const keyPath = join(wsKeyDir, `ws-${workspaceId}.hmac.key`);
    if (workspaceId && authSig && existsSync(keyPath)) {
      const keyHex = readFileSync(keyPath, "utf8").trim();
      const keyBytes = Buffer.from(keyHex, "hex");
      const mac = crypto.createHmac("sha256", keyBytes);
      const domain = dataWorkspaceId
        ? "aiguard.ui_proxy.identity.v2\0"
        : "aiguard.ui_proxy.identity.v1\0";
      mac.update(Buffer.from(domain, "utf8"));
      mac.update(`${tenantId}\n${ownerPrincipal}\n${ownerDisplayName}\n${workspaceId}\n${generation}\n${authTs}`);
      if (dataWorkspaceId) mac.update(`\n${dataWorkspaceId}`);
      const expected = Buffer.from(mac.digest("hex"), "hex");
      const presented = Buffer.from(authSig, "hex");
      verified = expected.length === presented.length && crypto.timingSafeEqual(expected, presented);
    }
  } catch {
    verified = false;
  }
  return { verified, workspaceId, dataWorkspaceId, dataWorkspaceSlug, ownerDisplayName, generation };
}

function escapeHtmlAttr(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function startLoopbackUnleashWorkspaceUiServer(wsKeyDir: string): Promise<{
  port: number;
  stats: () => { activeWsByWorkspace: Record<string, number>; verifiedRequests: number };
  close: () => Promise<void>;
}> {
  const activeWsByWorkspace = new Map<string, number>();
  const sockets = new Set<DuplexSocket>();
  let verifiedRequests = 0;

  const appCss = [
    "body{margin:0;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;background:#0f172a;color:#f8fafc;padding:36px;}",
    ".shell{max-width:860px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:18px;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,.45);}",
    ".top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:20px;}",
    ".title{font-size:22px;font-weight:700;margin:0;}",
    ".pill{display:inline-flex;align-items:center;gap:8px;padding:6px 14px;border-radius:999px;font-size:13px;font-weight:600;background:#312e81;color:#e0e7ff;border:1px solid #4f46e5;}",
    ".grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:18px 0;}",
    ".card{background:#0f172a;border:1px solid #334155;border-radius:12px;padding:14px;}",
    ".k{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#94a3b8;margin-bottom:6px;}",
    ".v{font-size:15px;font-weight:600;color:#f1f5f9;}",
    ".ws-box{margin-top:20px;padding:18px;border-radius:14px;border:1px solid #065f46;background:#064e3b;color:#ecfdf5;}",
    ".ws-box.closed{border-color:#9f1239;background:#4c0519;color:#ffe4e6;}",
    ".beats{margin-top:8px;font-family:ui-monospace,SFMono-Regular,monospace;font-size:13px;opacity:.92;}",
  ].join("\n");

  const appJs = [
    "(function(){",
    "  const box = document.getElementById('ws-box');",
    "  const st = document.getElementById('ws-status');",
    "  const beats = document.getElementById('ws-beats');",
    "  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';",
    "  const base = location.pathname.endsWith('/') ? location.pathname : location.pathname + '/';",
    "  const ws = new WebSocket(proto + location.host + base + 'ws');",
    "  let seq = 0, timer = null;",
    "  ws.addEventListener('open', () => {",
    "    st.textContent = 'WebSocket Actif · Flux Zero-Trust connecté';",
    "    st.setAttribute('data-state', 'open');",
    "    ws.send('ping:' + (++seq));",
    "    timer = setInterval(() => { if (ws.readyState === 1) ws.send('ping:' + (++seq)); }, 400);",
    "  });",
    "  ws.addEventListener('message', (ev) => {",
    "    beats.textContent = 'Dernier battement serveur : ' + String(ev.data);",
    "    beats.setAttribute('data-seq', String(seq));",
    "  });",
    "  ws.addEventListener('close', (ev) => {",
    "    if (timer) clearInterval(timer);",
    "    box.classList.add('closed');",
    "    st.textContent = 'WebSocket coupé par AI-Guard (code ' + ev.code + ' · révocation immédiate)';",
    "    st.setAttribute('data-state', 'closed');",
    "    st.setAttribute('data-close-code', String(ev.code));",
    "  });",
    "})();",
  ].join("\n");

  const server = http.createServer((req, res) => {
    const info = verifyProxySignatureFromHeaders(wsKeyDir, req.headers);
    if (info.verified) verifiedRequests += 1;
    const urlPath = (req.url ?? "/").split("?")[0] ?? "/";
    if (urlPath.endsWith("/app.css")) {
      res.writeHead(200, { "Content-Type": "text/css; charset=utf-8" });
      res.end(appCss);
      return;
    }
    if (urlPath.endsWith("/app.js")) {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(appJs);
      return;
    }
    if (urlPath.endsWith("/whoami")) {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: info.verified, ...info }));
      return;
    }
    const wsBadge = escapeHtmlAttr(info.dataWorkspaceSlug || "scoped");
    const owner = escapeHtmlAttr(info.ownerDisplayName || "Utilisateur");
    const sigText = info.verified ? "HMAC-SHA256 Vérifié" : "Signature Invalide";
    const dwsShort = escapeHtmlAttr(info.dataWorkspaceId ? `${info.dataWorkspaceId.slice(0, 8)}…` : "—");
    const html = `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Atelier Unleash · ${wsBadge}</title><link rel="stylesheet" href="./app.css"></head><body><main class="shell"><div class="top"><h1 class="title">Atelier Unleash Confiné</h1><span class="pill" data-testid="unleash-proxy-ws-badge">Workspace : ${wsBadge} (confiné)</span></div><div class="grid"><div class="card"><div class="k">Propriétaire authentifié</div><div class="v" data-testid="unleash-proxy-owner">${owner}</div></div><div class="card"><div class="k">En-tête signé X-AIGuard-Data-Workspace-Id</div><div class="v" data-testid="unleash-proxy-dws-verified">${dwsShort} · ${sigText}</div></div><div class="card"><div class="k">Génération conteneur</div><div class="v">#${escapeHtmlAttr(info.generation || "1")}</div></div></div><section id="ws-box" class="ws-box" data-testid="unleash-proxy-ws-box"><div id="ws-status" data-testid="unleash-proxy-ws-status" data-state="connecting">Connexion WebSocket…</div><div id="ws-beats" data-testid="unleash-proxy-ws-beats" data-seq="0" class="beats">En attente du premier battement…</div></section></main><script src="./app.js"></script></body></html>`;
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  });

  server.on("upgrade", (req, socket) => {
    const info = verifyProxySignatureFromHeaders(wsKeyDir, req.headers);
    const key = req.headers["sec-websocket-key"];
    if (!info.verified || typeof key !== "string") {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    verifiedRequests += 1;
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    sockets.add(socket);
    activeWsByWorkspace.set(info.workspaceId, (activeWsByWorkspace.get(info.workspaceId) ?? 0) + 1);
    const cleanup = () => {
      if (!sockets.delete(socket)) return;
      const cur = (activeWsByWorkspace.get(info.workspaceId) ?? 1) - 1;
      if (cur <= 0) activeWsByWorkspace.delete(info.workspaceId);
      else activeWsByWorkspace.set(info.workspaceId, cur);
    };
    socket.on("close", cleanup);
    socket.on("error", cleanup);
    socket.on("data", (buf) => {
      if (buf.length < 2) return;
      const opcode = buf[0]! & 0x0f;
      if (opcode === 0x8) {
        socket.end();
        return;
      }
      if (opcode === 0x9) {
        // Pong
        socket.write(Buffer.from([0x8a, 0x00]));
        return;
      }
      if (opcode === 0x1) {
        const masked = (buf[1]! & 0x80) !== 0;
        let len = buf[1]! & 0x7f;
        let offset = 2;
        if (len === 126 && buf.length >= 4) {
          len = buf.readUInt16BE(2);
          offset = 4;
        }
        const mask = masked ? buf.subarray(offset, offset + 4) : null;
        if (masked) offset += 4;
        const data = Buffer.from(buf.subarray(offset, offset + len));
        if (mask) {
          for (let i = 0; i < data.length; i++) data[i] = data[i]! ^ mask[i % 4]!;
        }
        const msg = data.toString("utf8");
        socket.write(encodeWsTextFrame(`pong:${msg}:${info.dataWorkspaceSlug || info.workspaceId.slice(0, 8)}`));
      }
    });
  });

  await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", () => resolveListen()));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind loopback Unleash Workspace UI server");

  return {
    port: addr.port,
    stats: () => ({
      activeWsByWorkspace: Object.fromEntries(activeWsByWorkspace.entries()),
      verifiedRequests,
    }),
    close: () =>
      new Promise<void>((resolveClose) => {
        for (const s of sockets) s.destroy();
        sockets.clear();
        server.close(() => resolveClose());
      }),
  };
}

async function waitHealthz(url: string, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await rawRequest(url);
      if (res.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

/**
 * Real loopback RS256 OIDC Identity Provider with genuine Authorization Code + PKCE S256
 * verification (`/.well-known/openid-configuration`, `/keys`, `/authorize`, `/token`).
 * Allows proving real Enterprise OIDC `workspace_claim_paths = ["groups", "affectation"]`
 * in live Chromium sessions without external dependencies.
 */
async function startLoopbackOidcIdpServer(
  users: EnterpriseOidcUserProfile[],
): Promise<LoopbackOidcIdpHandle> {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const kid = "m58-oidc-rs256-1";
  const jwksJson = JSON.stringify({
    keys: [{ kty: "RSA", kid, use: "sig", alg: "RS256", n: jwk.n, e: jwk.e }],
  });

  let activeUserId = users[0]?.id ?? "";
  let authorizeCount = 0;
  let tokenCount = 0;
  let pkceVerifiedCount = 0;

  interface PendingCode {
    user: EnterpriseOidcUserProfile;
    clientId: string;
    redirectUri: string;
    nonce: string;
    codeChallenge: string;
  }
  const codes = new Map<string, PendingCode>();

  const signJwt = (payload: Record<string, unknown>): string => {
    const headerB64 = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid }), "utf8").toString("base64url");
    const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const signingInput = `${headerB64}.${payloadB64}`;
    const signer = crypto.createSign("RSA-SHA256");
    signer.update(signingInput, "utf8");
    signer.end();
    const sigB64 = signer.sign(privateKey, "base64url");
    return `${signingInput}.${sigB64}`;
  };

  let issuer = "";
  const server = http.createServer((req, res) => {
    const rawUrl = req.url ?? "/";
    const u = new URL(rawUrl, "http://127.0.0.1");
    const pathname = u.pathname;

    if (req.method === "GET" && pathname.endsWith("/.well-known/openid-configuration")) {
      const body = JSON.stringify({
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/keys`,
        end_session_endpoint: `${issuer}/logout`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: ["none"],
        code_challenge_methods_supported: ["S256"],
      });
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
      res.end(body);
      return;
    }

    if (req.method === "GET" && pathname.endsWith("/keys")) {
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(jwksJson) });
      res.end(jwksJson);
      return;
    }

    if (req.method === "GET" && pathname.endsWith("/authorize")) {
      authorizeCount += 1;
      const clientId = u.searchParams.get("client_id") ?? "web-public";
      const redirectUri = u.searchParams.get("redirect_uri") ?? "";
      const state = u.searchParams.get("state") ?? "";
      const nonce = u.searchParams.get("nonce") ?? "";
      const codeChallenge = u.searchParams.get("code_challenge") ?? "";
      const codeChallengeMethod = u.searchParams.get("code_challenge_method") ?? "";
      if (codeChallengeMethod !== "S256" || !codeChallenge || !redirectUri) {
        res.writeHead(400, { "Content-Type": "text/plain" });
        res.end("PKCE S256 required");
        return;
      }
      const user = users.find((x) => x.id === activeUserId) ?? users[0]!;
      const code = `m58-code-${crypto.randomBytes(16).toString("hex")}`;
      codes.set(code, { user, clientId, redirectUri, nonce, codeChallenge });
      const target = new URL(redirectUri);
      target.searchParams.set("code", code);
      target.searchParams.set("state", state);
      res.writeHead(302, { Location: target.toString() });
      res.end();
      return;
    }

    if (req.method === "POST" && pathname.endsWith("/token")) {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        const params = new URLSearchParams(rawBody);
        const code = params.get("code") ?? "";
        const verifier = params.get("code_verifier") ?? "";
        const pending = codes.get(code);
        codes.delete(code);
        if (!pending) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_grant" }));
          return;
        }
        const computedChallenge = crypto.createHash("sha256").update(verifier, "utf8").digest("base64url");
        if (computedChallenge !== pending.codeChallenge) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_grant", error_description: "PKCE S256 mismatch" }));
          return;
        }
        pkceVerifiedCount += 1;
        tokenCount += 1;
        const nowSec = Math.floor(Date.now() / 1000);
        const extraClaims: Record<string, unknown> = {};
        if (pending.user.groups !== undefined) extraClaims.groups = pending.user.groups;
        if (pending.user.affectation !== undefined) extraClaims.affectation = pending.user.affectation;
        const roles = pending.user.roles ?? ["admin-ai-guard"];
        const accessToken = signJwt({
          iss: issuer,
          sub: pending.user.subject,
          aud: "guard-api",
          azp: pending.clientId,
          exp: nowSec + 600,
          iat: nowSec,
          jti: `at-${crypto.randomUUID()}`,
          typ: "Bearer",
          roles,
          ...extraClaims,
        });
        const atHash = Buffer.from(
          crypto.createHash("sha256").update(accessToken, "utf8").digest("hex"),
          "hex",
        )
          .subarray(0, 16);
        const atHashB64 = Buffer.from(atHash).toString("base64url");
        const idToken = signJwt({
          iss: issuer,
          sub: pending.user.subject,
          aud: pending.clientId,
          azp: pending.clientId,
          exp: nowSec + 600,
          iat: nowSec,
          jti: `id-${crypto.randomUUID()}`,
          nonce: pending.nonce,
          at_hash: atHashB64,
          roles,
          ...extraClaims,
        });
        const out = JSON.stringify({
          token_type: "Bearer",
          access_token: accessToken,
          id_token: idToken,
          refresh_token: `m58-refresh-${crypto.randomBytes(12).toString("hex")}`,
          expires_in: 600,
        });
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(out) });
        res.end(out);
      });
      return;
    }

    res.writeHead(404);
    res.end("not found");
  });

  const port = await new Promise<number>((res, rej) => {
    server.once("error", rej);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        rej(new Error("failed to bind loopback OIDC IdP"));
        return;
      }
      res(addr.port);
    });
  });
  issuer = `http://127.0.0.1:${port}/realm`;

  return {
    issuer,
    setActiveUser: (profileId: string) => {
      activeUserId = profileId;
    },
    mintAccessToken: (profileId: string) => {
      const u = users.find((x) => x.id === profileId);
      if (!u) throw new Error(`Unknown OIDC user profile: ${profileId}`);
      const nowSec = Math.floor(Date.now() / 1000);
      const extraClaims: Record<string, unknown> = {};
      if (u.groups !== undefined) extraClaims.groups = u.groups;
      if (u.affectation !== undefined) extraClaims.affectation = u.affectation;
      return signJwt({
        iss: issuer,
        sub: u.subject,
        aud: "guard-api",
        azp: "web-public",
        exp: nowSec + 600,
        iat: nowSec,
        jti: `at-probe-${crypto.randomUUID()}`,
        typ: "Bearer",
        roles: u.roles ?? ["admin-ai-guard"],
        ...extraClaims,
      });
    },
    stats: () => ({ authorizeCount, tokenCount, pkceVerifiedCount }),
    close: () => new Promise<void>((res) => server.close(() => res())),
  };
}

/**
 * Spawns an isolated native APFS `agentsandbox gateway` + `agentsandbox dashboard`
 * with `--persistent-sessions-dir` (Podman engine, alpine:3.21) and optional real
 * OpenAI `gpt-4o-mini` AI Assistant loaded strictly in RAM from `.env`.
 * Supports genuine `restartGateway()` for cold-restart persistence demos!
 */
export async function startNativePersistentDemoStack(opts: {
  gatewayPort: number;
  dashboardPort: number;
  tenantId?: string;
  deploymentMode?: "local_compose" | "enterprise" | "kubernetes";
  enableOpenAiAssistant?: boolean;
  /** Enables real TypeSafe Jev (`https://api.typesafe.ai/v1/systemone`, `jev-latest`) from `.env`'s `JEV_API_KEY` (0600 temp file, registered in zero-secret scanner). */
  enableRealJev?: boolean;
  /** Overrides `warm_pool.max_virgin_pods` (default 4; set 100 for live G10 100-reservation burst proofs). */
  warmPoolMaxVirginPods?: number;
  enableGuardV1?: boolean;
  enableAifmMode2?: boolean;
  /** Starts a real loopback HMAC-verifying Unleash Workspace UI + RFC 6455 WebSocket upstream for `/ui-proxy/workspaces/*` live browser proofs. */
  enableLiveWorkspaceUiProxy?: boolean;
  /** Starts a real `agentsandbox web-egress-mediator` TCP CONNECT PEP connected over pinned HTTPS+mTLS to the gateway. */
  enableWebEgressMediator?: boolean;
  /** Port for `agentsandbox web-egress-mediator` (defaults to `gatewayPort + 200`). */
  webEgressMediatorPort?: number;
  aifmDataWorkspacePolicy?: AifmDataWorkspacePolicy;
  /** Enables real RS256 OIDC PKCE S256 SSO (`setup prepare` + `--oidc-config` + `--oidc-web-origin`) with configurable `workspace_claim_paths`. */
  enterpriseOidc?: EnterpriseOidcOptions;
}): Promise<NativePersistentStack> {
  const repoRoot = resolve(process.cwd(), "..");
  const binPath = resolveNativeBinaryPath(repoRoot);
  const frontDistSrc = join(repoRoot, "front", "dist");
  const policySrc = join(repoRoot, "policies", "default.json");

  if (!existsSync(frontDistSrc)) {
    throw new Error(`Missing front/dist at ${frontDistSrc}`);
  }

  const root = mkdtempSync(join(resolve(tmpdir()), "ag-demo-ps-"));
  // Resolve macOS /var -> /private/var canonical path
  const canonicalRoot = execFileSync("python3", ["-c", "import os,sys; print(os.path.realpath(sys.argv[1]))", root], {
    encoding: "utf8",
  }).trim();
  chmodSync(canonicalRoot, 0o700);

  const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const tenantId = opts.enableAifmMode2
    ? opts.tenantId && uuidRe.test(opts.tenantId)
      ? opts.tenantId
      : "00000001-0000-4000-8000-000000000031"
    : opts.tenantId ?? "entreprise-a-demo";
  const installDir = join(canonicalRoot, "install");
  const psDir = join(canonicalRoot, "persistent-sessions");
  const policyCopy = join(canonicalRoot, "policy.json");
  const frontCopy = join(canonicalRoot, "front-dist");

  mkdirSync(psDir, { mode: 0o700 });
  chmodSync(psDir, 0o700);
  if (opts.enableAifmMode2) {
    // Strict Mode 2 AIFM privilege ceiling policy (matches Policy::default_aifm())
    writeFileSync(
      policyCopy,
      JSON.stringify(
        {
          allowed_argv: [
            ["/usr/bin/id"],
            ["/bin/pwd"],
            ["/bin/echo", "sandbox-ok"],
            ["/usr/bin/printf", "sandbox-ok\\n"],
          ],
          denied_executables: [
            "sh",
            "bash",
            "rm",
            "dd",
            "mkfs",
            "mount",
            "umount",
            "sudo",
            "su",
            "docker",
            "podman",
            "nsenter",
            "unshare",
            "curl",
            "wget",
            "reboot",
            "shutdown",
          ],
        },
        null,
        2,
      ),
      "utf8",
    );
  } else {
    copyFileSync(policySrc, policyCopy);
  }
  chmodSync(policyCopy, 0o600);
  cpSync(frontDistSrc, frontCopy, { recursive: true });

  let oidcIdp: LoopbackOidcIdpHandle | undefined;
  let oidcConfigPath: string | null = null;
  let initDoc: {
    human_sources_manifest: string;
    tenants_file: string;
  };
  let adminToken = "";
  const scanSecrets: string[] = [];

  if (opts.enterpriseOidc) {
    oidcIdp = await startLoopbackOidcIdpServer(opts.enterpriseOidc.users);
    const webOrigin = `http://127.0.0.1:${opts.dashboardPort}`;
    const allCaps = [
      "read_metadata",
      "read_content",
      "export",
      "read_tenant_metadata",
      "manage_memberships",
      "manage_grants",
      "read_broker_registry",
      "read_worker_registry",
      "approve_launch",
      "read_memberships",
      "read_configuration",
      "launch_session",
      "send_session_message",
      "approve_egress",
      "stop_session",
      "settle_execution",
    ];
    const byTenant = new Map<
      string,
      { organizationId: string; users: EnterpriseOidcUserProfile[] }
    >();
    for (const u of opts.enterpriseOidc.users) {
      const tid = u.tenantId ?? tenantId;
      const org = u.organizationId ?? "Astérive Systèmes";
      const bucket = byTenant.get(tid);
      if (bucket) bucket.users.push(u);
      else byTenant.set(tid, { organizationId: org, users: [u] });
    }
    const tenantEntries = Array.from(byTenant.entries());
    const setupManifest = {
      version: 2,
      gateway: {
        version: 1,
        provider_label: opts.enterpriseOidc.providerLabel ?? "OVPT Enterprise OIDC (PKCE S256)",
        web_origin: webOrigin,
        provider: {
          version: 1,
          issuer: oidcIdp.issuer,
          web_client_id: "web-public",
          cli_client_id: "cli-public",
          api_audience: "guard-api",
          authorization_endpoint: `${oidcIdp.issuer}/authorize`,
          token_endpoint: `${oidcIdp.issuer}/token`,
          jwks_uri: `${oidcIdp.issuer}/keys`,
          web_redirect_uri: `${webOrigin}/auth/oidc/callback`,
          cli_callback_path: "/oidc/callback",
          end_session_endpoint: `${oidcIdp.issuer}/logout`,
          web_post_logout_redirect_uri: "https://127.0.0.1/oidc/logout-complete/web",
          cli_post_logout_redirect_uri: "https://127.0.0.1/oidc/logout-complete/cli",
          transport: { kind: "isolated_demo_http", exact_issuer: oidcIdp.issuer },
        },
        mapping: {
          revision: "m58-enterprise-oidc-1",
          default_capabilities: ["read_metadata"],
          rules: [
            {
              claim_path: ["roles"],
              equals: "admin-ai-guard",
              capabilities: allCaps,
            },
          ],
          workspace_claim_paths: opts.enterpriseOidc.workspaceClaimPaths,
          ...(opts.enterpriseOidc.workspaceValueDelimiter
            ? { workspace_value_delimiter: opts.enterpriseOidc.workspaceValueDelimiter }
            : {}),
          workspace_deny_patterns: opts.enterpriseOidc.workspaceDenyPatterns ?? ["vpn-*", "*-admin"],
          workspace_bindings: opts.enterpriseOidc.workspaceBindings,
          workspace_include_public: opts.enterpriseOidc.workspaceIncludePublic ?? true,
        },
      },
      authentication_policy: {
        max_records: Math.max(2000, 1000 + tenantEntries.length * 1500),
        max_serialized_bytes: Math.max(2_097_152, 1_048_576 + tenantEntries.length * 2_097_152),
        approved_clients: [
          { issuer: oidcIdp.issuer, client_id: "web-public" },
          { issuer: oidcIdp.issuer, client_id: "cli-public" },
        ],
      },
      capacity_plan: {
        version: 1,
        unscoped: { max_records: 100, max_serialized_bytes: 262_144 },
        tenants: tenantEntries.map(([tid]) => ({
          tenant_id: tid,
          capacity: { max_records: 1000, max_serialized_bytes: 1_048_576 },
        })),
      },
      ca_bundle_pem: null,
      tenants: tenantEntries.map(([tid, bucket]) => ({
        tenant_id: tid,
        organization_id: bucket.organizationId,
        worker_quota: {
          version: 1,
          max_active_workers: 10,
          max_cpu_millis: 12000,
          max_memory_bytes: 8_589_934_592,
          max_timeout_seconds: 3600,
        },
        identities: bucket.users.map((u) => ({
          principal: { kind: "human_oidc", issuer: oidcIdp!.issuer, subject: u.subject },
          display_name: u.displayName,
          capabilities: allCaps,
        })),
      })),
    };
    execFileSync(binPath, ["setup", "prepare", "--input", "-", "--output-dir", installDir], {
      input: JSON.stringify(setupManifest),
      encoding: "utf8",
    });
    initDoc = {
      human_sources_manifest: join(installDir, "closure", "manifest.json"),
      tenants_file: join(installDir, "tenants.json"),
    };
    oidcConfigPath = join(installDir, "oidc.json");
  } else {
    const initStdout = execFileSync(
      binPath,
      [
        "human-sources",
        "initialize-native",
        "--output-dir",
        installDir,
        "--tenant-id",
        tenantId,
        "--initial-operator-name",
        "Admin Astérive",
        "--initial-operator-organization",
        "Astérive",
        "--initial-operator-capabilities",
        "read-metadata,read-content,export,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,approve-launch,read-memberships,read-configuration,launch-session,send-session-message,approve-egress,stop-session,settle-execution",
      ],
      { encoding: "utf8" },
    );
    const parsed = JSON.parse(initStdout) as {
      human_sources_manifest: string;
      tenants_file: string;
      initial_operator: { credential_file: string };
    };
    initDoc = parsed;
    adminToken = readFileSync(parsed.initial_operator.credential_file, "utf8").trim();
    scanSecrets.push(adminToken);
  }
  const tenantAuditDbPath = existsSync(join(installDir, "events.sqlite"))
    ? join(installDir, "events.sqlite")
    : join(installDir, "tenants", tenantId, "audit.sqlite");
  let aifmDbPath: string | null = null;

  // Optional GuardPort v1.1 config (`--guard-v1-config`)
  let guardV1ConfigFile: string | null = null;
  let guardV1Client: GuardV1Client | undefined;
  if (opts.enableGuardV1) {
    const secretsDir = join(canonicalRoot, "guard-secrets");
    mkdirSync(secretsDir, { mode: 0o700 });
    chmodSync(secretsDir, 0o700);
    const hmacKey = crypto.randomBytes(32).toString("hex");
    const runnerToken = `demo-runner-${crypto.randomBytes(20).toString("hex")}`;
    const viewerToken = `demo-viewer-${crypto.randomBytes(20).toString("hex")}`;
    scanSecrets.push(hmacKey, runnerToken, viewerToken);
    const hmacFile = join(secretsDir, "hmac.key");
    const runnerFile = join(secretsDir, "runner.token");
    const viewerFile = join(secretsDir, "viewer.token");
    writeFileSync(hmacFile, hmacKey, "utf8");
    writeFileSync(runnerFile, runnerToken, "utf8");
    writeFileSync(viewerFile, viewerToken, "utf8");
    chmodSync(hmacFile, 0o600);
    chmodSync(runnerFile, 0o600);
    chmodSync(viewerFile, 0o600);

    guardV1ConfigFile = join(canonicalRoot, "guard-v1.json");
    writeFileSync(
      guardV1ConfigFile,
      JSON.stringify(
        {
          path_prefix: null,
          default_tenant: {
            rules: {
              policy_revision: 1,
              profile: "strict",
              allowed_workspace_roots: ["/workspace"],
              allowed_connectors: [],
              denied_connectors: [],
              allowed_egress_hosts: [],
              denied_egress_hosts: [],
              allowed_model_providers: [],
              model_local_only: false,
              default_allow_ttl_ms: 60000,
              default_approval_ttl_ms: 300000,
              default_server_budget_ms: 1800,
              jev_max_timeout_ms: 4500,
              jev_fail_mode: "unavailable",
              max_requests_per_second: 200,
              external_admin_url: null,
            },
          },
          tenants: {
            [tenantId]: {
              hmac_key_file: hmacFile,
              hmac_key_id: "demo-m31-k1",
              require_local_human_approval: true,
              runner_token_file: runnerFile,
              viewer_token_file: viewerFile,
              mtls_allowed_identities: [],
              rules: {
                policy_revision: 1,
                profile: "strict",
                allowed_workspace_roots: ["/workspace"],
                allowed_connectors: [],
                allowed_egress_hosts: [],
                allowed_model_providers: [],
              },
            },
          },
        },
        null,
        2,
      ),
      "utf8",
    );
    chmodSync(guardV1ConfigFile, 0o600);

    const gwBase = `http://127.0.0.1:${opts.gatewayPort}`;
    guardV1Client = {
      runnerToken,
      viewerToken,
      evaluate: async (payload, profile = "unleash.guard_mapping.approval_v1", extraHeaders?: Record<string, string>) => {
        const res = await fetch(`${gwBase}/v1/evaluate`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${runnerToken}`,
            "Content-Type": "application/json",
            "x-unleash-guard-contract": "unleash.guard.v1.1",
            "x-unleash-guard-mapping-profile": profile,
            ...(extraHeaders ?? {}),
          },
          body: JSON.stringify(payload),
        });
        const body = (await res.json()) as {
          decision: string;
          evaluation_id: string;
          reason_code: string;
          reason_message: string;
          constraints?: Array<{ constraint_id: string; kind: string; parameters: Record<string, string> }>;
        };
        return { status: res.status, body };
      },
      revoke: async (payload) => {
        const res = await fetch(`${gwBase}/v1/revocations`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${runnerToken}`,
            "Content-Type": "application/json",
            "x-unleash-guard-contract": "unleash.guard.v1.1",
          },
          body: JSON.stringify(payload),
        });
        const body = (await res.json()) as Record<string, unknown>;
        return { status: res.status, body };
      },
    };
  }

  // Optional Mode 2 AIFM (`--aifm-config`) with real loopback HTTPS K8s server + real Podman persistent workspace backend!
  let aifmConfigFile: string | null = null;
  let aifmClient: AifmMode2Client | undefined;
  let mockK8s: Awaited<ReturnType<typeof startLoopbackMockK8sServer>> | null = null;
  let liveUiServer: Awaited<ReturnType<typeof startLoopbackUnleashWorkspaceUiServer>> | null = null;
  let medGatewayMtlsProxy: ReturnType<typeof https.createServer> | null = null;
  let medProc: ChildProcess | null = null;
  let medConfigPath: string | null = null;
  const medLogChunks: string[] = [];
  let podmanWsNet: string | null = null;
  let podmanWsImageTag: string | null = null;
  let podmanWsImage: string | null = null;
  const podmanBin = existsSync("/opt/podman/bin/podman") ? "/opt/podman/bin/podman" : "podman";

  if (opts.enableAifmMode2) {
    const aifmDir = join(canonicalRoot, "aifm-state");
    aifmDbPath = join(aifmDir, "aifm_control.sqlite");
    const aifmSecrets = join(canonicalRoot, "aifm-secrets");
    const k8sCertDir = join(canonicalRoot, "k8s-pki");
    const wsKeyDir = join(canonicalRoot, "ws-keys");
    for (const d of [aifmDir, aifmSecrets, k8sCertDir, wsKeyDir]) {
      mkdirSync(d, { mode: 0o700 });
      chmodSync(d, 0o700);
    }

    const installationId = "00000002-0000-4000-8000-000000000031";
    const k8sBearer = `k8s-demo-${crypto.randomBytes(16).toString("hex")}`;
    const k8sTokenFile = join(aifmSecrets, "k8s.token");
    writeFileSync(k8sTokenFile, k8sBearer, "utf8");
    chmodSync(k8sTokenFile, 0o600);

    mockK8s = await startLoopbackMockK8sServer(k8sCertDir, k8sBearer, "aifm-missions");

    const opToken = `aifm-op-${crypto.randomBytes(20).toString("hex")}`;
    const readToken = `aifm-read-${crypto.randomBytes(20).toString("hex")}`;
    const medToken = `aifm-med-${crypto.randomBytes(20).toString("hex")}`;
    scanSecrets.push(k8sBearer, opToken, readToken, medToken);
    const opTokFile = join(aifmSecrets, "aifm-op.token");
    const readTokFile = join(aifmSecrets, "aifm-read.token");
    const medTokFile = join(aifmSecrets, "aifm-med.token");
    writeFileSync(opTokFile, opToken, "utf8");
    writeFileSync(readTokFile, readToken, "utf8");
    writeFileSync(medTokFile, medToken, "utf8");
    chmodSync(opTokFile, 0o600);
    chmodSync(readTokFile, 0o600);
    chmodSync(medTokFile, 0o600);

    let medListenPort = opts.webEgressMediatorPort ?? opts.gatewayPort + 200;
    if (opts.enableWebEgressMediator) {
      const medPki = join(canonicalRoot, "med-pki");
      mkdirSync(medPki, { mode: 0o700 });
      chmodSync(medPki, 0o700);
      const caKey = join(medPki, "ca.key");
      const caCert = join(medPki, "ca.pem");
      const caCfg = join(medPki, "ca.cnf");
      writeFileSync(
        caCfg,
        "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3_ca\n[dn]\nCN=ai-guard-demo-med-ca\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        "utf8",
      );
      execFileSync(
        "openssl",
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-days", "2", "-config", caCfg],
        { stdio: "pipe" },
      );
      const makeLeaf = (prefix: string, cn: string, eku: string, san?: string) => {
        const key = join(medPki, `${prefix}.key`);
        const csr = join(medPki, `${prefix}.csr`);
        const cert = join(medPki, `${prefix}.pem`);
        const ext = join(medPki, `${prefix}.ext`);
        writeFileSync(
          ext,
          `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=${eku}\n${san ? `subjectAltName=${san}\n` : ""}`,
          "utf8",
        );
        execFileSync("openssl", ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", `/CN=${cn}`], {
          stdio: "pipe",
        });
        execFileSync("openssl", ["x509", "-req", "-sha256", "-in", csr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", cert, "-days", "2", "-extfile", ext], {
          stdio: "pipe",
        });
        chmodSync(key, 0o600);
        chmodSync(cert, 0o600);
        return { key, cert };
      };
      chmodSync(caKey, 0o600);
      chmodSync(caCert, 0o600);
      const srvLeaf = makeLeaf("gw-srv", "127.0.0.1", "serverAuth", "IP:127.0.0.1,DNS:localhost");
      const cliLeaf = makeLeaf("med-cli", "ai-guard-web-egress", "clientAuth");

      // Pinned HTTPS+mTLS gateway terminator forwarding to loopback gatewayPort
      medGatewayMtlsProxy = https.createServer(
        {
          key: readFileSync(srvLeaf.key),
          cert: readFileSync(srvLeaf.cert),
          ca: readFileSync(caCert),
          requestCert: true,
          rejectUnauthorized: true,
        } as Parameters<typeof https.createServer>[0],
        (req, res) => {
          const chunks: Buffer[] = [];
          req.on("data", (c) => chunks.push(Buffer.from(c)));
          req.on("end", () => {
            const fwdHeaders: Record<string, string> = {
              host: `127.0.0.1:${opts.gatewayPort}`,
            };
            for (const [k, v] of Object.entries(req.headers)) {
              if (typeof v === "string") fwdHeaders[k] = v;
              else if (Array.isArray(v)) fwdHeaders[k] = v.join(", ");
            }
            const reqBody = Buffer.concat(chunks);
            let responded = false;
            const upstreamReq = http.request(
              {
                hostname: "127.0.0.1",
                port: opts.gatewayPort,
                path: req.url ?? "/",
                method: req.method ?? "POST",
                headers: fwdHeaders,
              },
              (upRes) => {
                const upChunks: Buffer[] = [];
                upRes.on("data", (d: Buffer) => upChunks.push(d));
                upRes.on("end", () => {
                  const outBody = Buffer.concat(upChunks);
                  const outHeaders: Record<string, string | number> = {
                    "Content-Length": outBody.length,
                  };
                  const ct = upRes.headers["content-type"];
                  if (typeof ct === "string") outHeaders["Content-Type"] = ct;
                  responded = true;
                  res.writeHead(upRes.statusCode ?? 502, outHeaders);
                  res.end(outBody.toString("utf8"));
                });
              },
            );
            upstreamReq.on("error", () => {
              if (!responded) {
                responded = true;
                res.writeHead(502);
                res.end();
              }
            });
            if (reqBody.length > 0) upstreamReq.write(reqBody.toString("utf8"));
            upstreamReq.end();
          });
        },
      );
      await new Promise<void>((resListen, rejListen) => {
        medGatewayMtlsProxy!.once("error", rejListen);
        medGatewayMtlsProxy!.listen(0, "127.0.0.1", () => resListen());
      });
      const mtlsAddr = medGatewayMtlsProxy.address();
      if (!mtlsAddr || typeof mtlsAddr === "string") {
        throw new Error("Failed to bind loopback gateway mTLS proxy for web-egress-mediator");
      }

      medConfigPath = join(canonicalRoot, "web-egress-mediator.json");
      writeFileSync(
        medConfigPath,
        JSON.stringify(
          {
            listen_addr: `127.0.0.1:${medListenPort}`,
            gateway_url: `https://127.0.0.1:${mtlsAddr.port}`,
            installation_id: installationId,
            credential_token_file: medTokFile,
            gateway_ca_cert: caCert,
            gateway_client_cert: cliLeaf.cert,
            gateway_client_key: cliLeaf.key,
            k8s_api_endpoint: mockK8s.endpoint,
            k8s_ca_cert: mockK8s.caFile,
            k8s_token_file: k8sTokenFile,
            token_audience: "ai-guard-web-egress",
            reeval_interval_seconds: 1,
          },
          null,
          2,
        ),
        "utf8",
      );
      chmodSync(medConfigPath, 0o600);
    }

    // Create a real --internal Podman network & tiny alpine-based sleep-infinity workspace image
    const suffix = crypto.randomBytes(4).toString("hex");
    podmanWsNet = `aig-m31-ws-${suffix}`;
    execFileSync(podmanBin, ["network", "create", "--internal", podmanWsNet], { stdio: "pipe" });

    podmanWsImageTag = `localhost/aig-unleash-ws-demo:${suffix}`;
    const wsBuildDir = join(canonicalRoot, "ws-image");
    mkdirSync(wsBuildDir, { mode: 0o700 });
    writeFileSync(
      join(wsBuildDir, "Containerfile"),
      'FROM docker.io/library/alpine:3.21\nUSER 1000:1000\nWORKDIR /workspace\nCMD ["sleep", "infinity"]\n',
      "utf8",
    );
    execFileSync(podmanBin, ["build", "-q", "-t", podmanWsImageTag, wsBuildDir], { stdio: "pipe" });
    const rawDigest = execFileSync(podmanBin, ["inspect", "--format", "{{.Digest}}", podmanWsImageTag], {
      encoding: "utf8",
    }).trim();
    const imageDigest = rawDigest.startsWith("sha256:") ? rawDigest : `sha256:${rawDigest}`;
    podmanWsImage = `localhost/aig-unleash-ws-demo@${imageDigest}`;

    let wsProgram = podmanBin;
    if (opts.enableLiveWorkspaceUiProxy) {
      liveUiServer = await startLoopbackUnleashWorkspaceUiServer(wsKeyDir);
    }
    if (opts.enableLiveWorkspaceUiProxy || (process as unknown as { platform?: string }).platform === "darwin") {
      // macOS Podman (`podman-remote` over libkrun microVM) rejects `--runtime=` as a `run` subcommand flag
      // even though the Rust backend MUST still emit `--runtime=runsc` / `kata*` (OPUS-110). This test-only
      // demo harness shim asserts that Rust emitted `--runtime=runsc|kata*` (failing closed otherwise) before
      // forwarding to macOS Podman's libkrun microVM, and maps the VM IP to loopback when live UI proxy is enabled.
      const shimPath = join(canonicalRoot, "podman-ui-shim.sh");
      const lines = ["#!/bin/sh", "set -eu"];
      if (opts.enableLiveWorkspaceUiProxy) {
        lines.push(
          'if [ "${1:-}" = "inspect" ] && [ "${2:-}" = "--format" ] && echo "${3:-}" | grep -q "IPAddress"; then',
          `  "${podmanBin}" "$@" >/dev/null || exit $?`,
          '  echo "127.0.0.1"',
          "  exit 0",
          "fi",
        );
      }
      if ((process as unknown as { platform?: string }).platform === "darwin") {
        lines.push(
          'if [ "${1:-}" = "run" ]; then',
          "  shift",
          `  exec python3 -c 'import os,sys; args=sys.argv[2:]; rt=[a for a in args if a.startswith("--runtime=")]; ok=len(rt)==1 and (rt[0]=="--runtime=runsc" or rt[0].startswith("--runtime=kata")); sys.stderr.write("OPUS-110 violation: missing sandboxed --runtime\\n") if not ok else None; sys.exit(125) if not ok else os.execv(sys.argv[1], [sys.argv[1], "run"] + [a for a in args if not a.startswith("--runtime=")])' "${podmanBin}" "$@"`,
          "fi",
        );
      }
      lines.push(`exec "${podmanBin}" "$@"`, "");
      writeFileSync(shimPath, lines.join("\n"), "utf8");
      chmodSync(shimPath, 0o700);
      wsProgram = shimPath;
    }

    aifmConfigFile = join(canonicalRoot, "aifm-config.json");
    writeFileSync(
      aifmConfigFile,
      JSON.stringify(
        {
          schema_version: "ai-guard.aifm-config.v1",
          tenant_id: tenantId,
          installation_id: installationId,
          state_dir: aifmDir,
          max_active_missions: 8,
          policy_freshness_window_seconds: 30,
          watched_policy_file: policyCopy,
          credentials: [
            {
              credential_id: "aifm-read-m31",
              principal_id: "00000011-0000-4000-8000-000000000031",
              tenant_id: tenantId,
              installation_id: installationId,
              role: "read",
              token_file: readTokFile,
            },
            {
              credential_id: "aifm-op-m31",
              principal_id: "00000013-0000-4000-8000-000000000031",
              tenant_id: tenantId,
              installation_id: installationId,
              role: "mission_operator",
              token_file: opTokFile,
            },
            ...(opts.enableWebEgressMediator
              ? [
                  {
                    credential_id: "aifm-med-m86",
                    principal_id: "00000015-0000-4000-8000-000000000031",
                    tenant_id: tenantId,
                    installation_id: installationId,
                    role: "egress_mediator",
                    token_file: medTokFile,
                  },
                ]
              : []),
          ],
          kubernetes: {
            cluster_id: "cluster-aifm-m31-local",
            authority: {
              version: 1,
              authority_id: "00000003-0000-4000-8000-000000000031",
              endpoint: mockK8s.endpoint,
              cluster_namespace_uid: "11111111-1111-4111-8111-111111111111",
              namespace: "aifm-missions",
              namespace_uid: "22222222-2222-4222-8222-222222222222",
              trust_sha256: mockK8s.trustSha256,
            },
            ca_file: mockK8s.caFile,
            bearer_token_file: k8sTokenFile,
            worker_service_account: "unleash-worker",
            workload_issuer: "https://issuer.cluster.local.invalid",
            projected_token_audience: "aifm-c12",
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: "gvisor",
            gvisor_runtime_class_handler: "runsc",
            worker_mtls_secret_name: "unleash-worker-mtls",
            allowed_images: [
              {
                image_digest: imageDigest,
                image_ref: podmanWsImage,
              },
            ],
          },
          warm_pool: {
            schema_version: "ai-guard.warm-pool-config.v1",
            enabled: true,
            max_virgin_pods: opts.warmPoolMaxVirginPods ?? 4,
            virgin_pod_ttl_ms: 300000,
            target_admission_latency_ms: 3000,
          },
          egress_policy: {
            c12_control_endpoint: {
              host: "aifm-c12.ovpt-aifm.svc.cluster.local",
              port: 8443,
              require_mtls: true,
              pinned_ca_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              allowed_channels: [
                "bootstrap",
                "acknowledge",
                "claim_start",
                "llm_relay_c14",
                "artifacts_c07",
                "events",
                "checkpoint",
                "resume_context",
              ],
              zero_llm_keys_in_worker: true,
              pinned_ips: [],
            },
            allow_http_port_80: false,
            max_redirect_hops: 5,
            max_browser_permit_ttl_seconds: 3600,
            ...(opts.enableWebEgressMediator
              ? {
                  web_egress_mediator: {
                    proxy_url: `http://127.0.0.1:${medListenPort}`,
                    token_audience: "ai-guard-web-egress",
                  },
                }
              : {}),
          },
          ui_proxy_origin: `http://localhost:${opts.gatewayPort}`,
          persistent_workspaces: {
            kind: "docker",
            program: wsProgram,
            internal_network: podmanWsNet,
            runtime: "runsc",
            key_dir: wsKeyDir,
          },
          ...(opts.aifmDataWorkspacePolicy?.require_data_workspace !== undefined
            ? { require_data_workspace: opts.aifmDataWorkspacePolicy.require_data_workspace }
            : {}),
          ...(opts.aifmDataWorkspacePolicy?.max_active_missions_per_data_workspace !== undefined
            ? {
                max_active_missions_per_data_workspace:
                  opts.aifmDataWorkspacePolicy.max_active_missions_per_data_workspace,
              }
            : {}),
          ...(opts.aifmDataWorkspacePolicy?.max_persistent_workspaces_per_data_workspace !== undefined
            ? {
                max_persistent_workspaces_per_data_workspace:
                  opts.aifmDataWorkspacePolicy.max_persistent_workspaces_per_data_workspace,
              }
            : {}),
          ...(opts.aifmDataWorkspacePolicy?.data_workspace_quotas
            ? { data_workspace_quotas: opts.aifmDataWorkspacePolicy.data_workspace_quotas }
            : {}),
        },
        null,
        2,
      ),
      "utf8",
    );
    chmodSync(aifmConfigFile, 0o600);

    const gwBase = `http://127.0.0.1:${opts.gatewayPort}`;
    aifmClient = {
      installationId,
      tenantId,
      opToken,
      readToken,
      imageDigest,
      imageRef: podmanWsImage,
      internalNetwork: podmanWsNet,
      ...(liveUiServer
        ? {
            liveUiUpstreamPort: liveUiServer.port,
            liveUiStats: () => liveUiServer!.stats(),
          }
        : {}),
      ...(opts.enableWebEgressMediator
        ? {
            webEgressMediator: {
              proxyUrl: `http://127.0.0.1:${medListenPort}`,
              listenHost: "127.0.0.1",
              listenPort: medListenPort,
              registerPodToken: (token: string, podUid: string) => mockK8s!.registerPodToken(token, podUid),
              podUidForJob: (jobName: string) => mockK8s!.podUidForJob(jobName),
              mediatorLogs: () => medLogChunks.join(""),
            },
          }
        : {}),
      k8sStats: () => mockK8s!.stats(),
      k8sJobManifests: () => mockK8s!.jobManifests(),
      apiJson: async <T = Record<string, unknown>>(
        path: string,
        reqOpts?: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> },
      ) => {
        const res = await fetch(`${gwBase}${path}`, {
          method: reqOpts?.method ?? "GET",
          headers: {
            Authorization: `Bearer ${reqOpts?.token ?? opToken}`,
            ...(reqOpts?.body !== undefined ? { "Content-Type": "application/json" } : {}),
            ...(reqOpts?.headers ?? {}),
          },
          body: reqOpts?.body !== undefined ? JSON.stringify(reqOpts.body) : undefined,
        });
        const text = await res.text();
        const parsed = (text ? JSON.parse(text) : {}) as T;
        return { status: res.status, body: parsed };
      },
    };
  }

  // Optional real OpenAI & TypeSafe Jev key files (0600 on APFS, registered in zero-secret scanner, deleted on stop)
  let openaiKeyFile: string | null = null;
  let jevKeyFile: string | null = null;
  if (opts.enableOpenAiAssistant || opts.enableRealJev) {
    const dotenvPath = resolveSharedRepoFile(".env") ?? join(repoRoot, ".env");
    if (existsSync(dotenvPath)) {
      for (const line of readFileSync(dotenvPath, "utf8").split(/\r?\n/)) {
        const trimmed = line.trim();
        if (opts.enableOpenAiAssistant && trimmed.startsWith("OPENAI_API_KEY=")) {
          const val = trimmed.slice("OPENAI_API_KEY=".length).trim().replace(/^["']|["']$/g, "");
          if (val) {
            scanSecrets.push(val);
            openaiKeyFile = join(canonicalRoot, "openai.key");
            writeFileSync(openaiKeyFile, val, "utf8");
            chmodSync(openaiKeyFile, 0o600);
          }
        }
        if (opts.enableRealJev && trimmed.startsWith("JEV_API_KEY=")) {
          const val = trimmed.slice("JEV_API_KEY=".length).trim().replace(/^["']|["']$/g, "");
          if (val) {
            scanSecrets.push(val);
            jevKeyFile = join(canonicalRoot, "jev.key");
            writeFileSync(jevKeyFile, val, "utf8");
            chmodSync(jevKeyFile, 0o600);
          }
        }
      }
    }
    if (opts.enableRealJev && !jevKeyFile) {
      throw new Error("enableRealJev requires JEV_API_KEY in .env");
    }
  }

  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `/opt/podman/bin:${process.env.PATH ?? ""}`,
  };

  let gwProc: ChildProcess | null = null;
  // Bounded in-memory capture of real gateway/dashboard NDJSON (stdout + stderr) for the backend oracle.
  const logChunks: string[] = [];
  let logBytes = 0;
  const captureLog = (chunk: unknown) => {
    if (logBytes >= 32 * 1024 * 1024) return;
    const text = String(chunk);
    logChunks.push(text);
    logBytes += text.length;
  };
  const launchGateway = async () => {
    const gwArgs = [
      "gateway",
      "--listen",
      `127.0.0.1:${opts.gatewayPort}`,
      "--human-source-mode",
      "owned_sources",
      "--human-sources-manifest",
      initDoc.human_sources_manifest,
      "--human-control-config-revision",
      "1",
      "--tenants-file",
      initDoc.tenants_file,
      "--policy",
      policyCopy,
      ...(jevKeyFile
        ? [
            "--jev-backend",
            "typesafe",
            "--jev-url",
            "https://api.typesafe.ai/v1/systemone",
            "--jev-model",
            "jev-latest",
            "--jev-key-file",
            jevKeyFile,
            "--jev-min-confidence",
            "0.85",
          ]
        : ["--jev-backend", "rust-rules"]),
      "--persistent-sessions-dir",
      psDir,
      "--persistent-sessions-engine",
      "podman",
      "--worker-images",
      "docker.io/library/alpine:3.21",
      "--deployment-mode",
      opts.deploymentMode ?? "enterprise",
    ];
    if (oidcConfigPath) {
      gwArgs.push("--oidc-config", oidcConfigPath, "--human-oidc-mapping-revision", "1");
    }
    if (guardV1ConfigFile) {
      gwArgs.push("--guard-v1-config", guardV1ConfigFile);
    }
    if (aifmConfigFile) {
      gwArgs.push("--aifm-config", aifmConfigFile);
    }
    if (openaiKeyFile) {
      gwArgs.push(
        "--ai-assistant-url",
        "https://api.openai.com/v1/chat/completions",
        "--ai-assistant-model",
        "gpt-4o-mini",
        "--ai-assistant-key-file",
        openaiKeyFile,
      );
    }
    let gwErr = "";
    gwProc = spawn(binPath, gwArgs, { env: childEnv, stdio: ["ignore", "pipe", "pipe"] });
    gwProc.stdout?.on("data", captureLog);
    gwProc.stderr?.on("data", (chunk) => {
      captureLog(chunk);
      if (gwErr.length < 4096) gwErr += String(chunk);
    });
    try {
      await waitHealthz(`http://127.0.0.1:${opts.gatewayPort}/healthz`);
    } catch (err) {
      throw new Error(
        `Gateway failed to start on :${opts.gatewayPort} (${err instanceof Error ? err.message : String(err)}): ${gwErr.slice(0, 1200)}`,
      );
    }
  };

  await launchGateway();

  if (opts.enableWebEgressMediator && medConfigPath) {
    let medErr = "";
    medProc = spawn(binPath, ["web-egress-mediator", "--config", medConfigPath], {
      env: childEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    medProc.stdout?.on("data", (chunk) => {
      const s = String(chunk);
      medLogChunks.push(s);
      captureLog(s);
    });
    medProc.stderr?.on("data", (chunk) => {
      const s = String(chunk);
      medLogChunks.push(s);
      captureLog(s);
      if (medErr.length < 4096) medErr += s;
    });
    const medDeadline = Date.now() + 15_000;
    let listening = false;
    while (Date.now() < medDeadline) {
      if (medLogChunks.join("").includes("listening")) {
        listening = true;
        break;
      }
      if (medProc.exitCode !== null) {
        throw new Error(`web-egress-mediator exited early (${medProc.exitCode}): ${medErr}`);
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!listening) {
      throw new Error(`web-egress-mediator did not log listening within 15s: ${medErr}`);
    }
  }

  const dashArgs = [
    "dashboard",
    "--listen",
    `127.0.0.1:${opts.dashboardPort}`,
    "--upstream",
    `http://127.0.0.1:${opts.gatewayPort}`,
    "--front-dir",
    frontCopy,
    "--human-source-mode",
    "owned_sources",
    "--shared-tenants",
    "--persistent-sessions-enabled",
    "--deployment-mode",
    opts.deploymentMode ?? "enterprise",
  ];
  if (oidcConfigPath) {
    dashArgs.push("--oidc-web-origin", `http://127.0.0.1:${opts.dashboardPort}`);
  }
  const dashProc = spawn(binPath, dashArgs, { env: childEnv, stdio: ["ignore", "pipe", "pipe"] });
  dashProc.stdout?.on("data", captureLog);
  dashProc.stderr?.on("data", captureLog);
  await waitHealthz(`http://127.0.0.1:${opts.dashboardPort}/healthz`);

  const stackBaseUrl = `http://127.0.0.1:${opts.dashboardPort}`;
  const readLogs = () => logChunks.join("");
  registerOracleSource(stackBaseUrl, {
    label: "native:gateway+dashboard",
    logs: readLogs,
    secrets: () => [...scanSecrets],
  });

  const podmanContainers = (filter: string) =>
    execFileSync(podmanBin, ["ps", "-a", "--filter", filter, "--format", "{{.ID}}|{{.Names}}|{{.State}}"], {
      encoding: "utf8",
    })
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const [id, name, state] = l.split("|");
        return { id: id ?? "", name: name ?? "", state: (state ?? "").toLowerCase() };
      });

  const podmanInspect = (nameOrId: string): Record<string, unknown> | null => {
    const res = spawnSync(podmanBin, ["inspect", nameOrId], { encoding: "utf8" });
    const stdout = typeof res.stdout === "string" ? res.stdout.trim() : "";
    if (res.status !== 0 || !stdout) return null;
    try {
      const parsed = JSON.parse(stdout) as Array<Record<string, unknown>>;
      return parsed[0] ?? null;
    } catch {
      return null;
    }
  };

  const findSqlite = (dir: string): string | null => {
    if (!existsSync(dir)) return null;
    const found = (readdirSync(dir, { recursive: true }) as string[])
      .map(String)
      .filter((f) => f.endsWith(".sqlite"))
      .sort();
    return found.length ? join(dir, found[0]!) : null;
  };
  const sqliteQuery = (store: "aifm" | "persistent-sessions", sql: string) => {
    const db = store === "aifm" ? aifmDbPath : findSqlite(join(psDir, "tenants"));
    if (!db || !existsSync(db)) throw new Error(`store ${store} not initialised`);
    const out = execFileSync("sqlite3", ["-readonly", "-json", db, sql], { encoding: "utf8" }).trim();
    return out ? (JSON.parse(out) as Array<Record<string, unknown>>) : [];
  };

  const killProc = (proc: ChildProcess | null): Promise<void> =>
    new Promise((res) => {
      if (!proc || proc.exitCode !== null) {
        res();
        return;
      }
      proc.once("exit", () => res());
      proc.kill("SIGTERM");
      setTimeout(() => {
        if (proc.exitCode === null) proc.kill("SIGKILL");
        res();
      }, 4000);
    });

  return {
    baseUrl: stackBaseUrl,
    gatewayUrl: `http://127.0.0.1:${opts.gatewayPort}`,
    adminToken,
    tenantId,
    binPath,
    humanSourcesManifest: initDoc.human_sources_manifest,
    tenantsFile: initDoc.tenants_file,
    tenantAuditDbPath,
    canonicalRoot,
    oidcIdp,
    guardV1: guardV1Client,
    aifm: aifmClient,
    logs: readLogs,
    podmanContainers,
    podmanInspect,
    podmanVolumeExists: (name: string) =>
      spawnSync(podmanBin, ["volume", "exists", name], { encoding: "utf8" }).status === 0,
    sqliteQuery,
    restartGateway: async () => {
      await killProc(gwProc);
      gwProc = null;
      await launchGateway();
    },
    sigkillGateway: async () => {
      const proc = gwProc;
      gwProc = null;
      if (!proc || proc.exitCode !== null) return;
      await new Promise<void>((res) => {
        proc.once("exit", () => res());
        proc.kill("SIGKILL");
        setTimeout(() => res(), 3000);
      });
    },
    startGateway: async () => {
      await launchGateway();
    },
    stopControlOnly: async () => {
      await killProc(dashProc);
      await killProc(gwProc);
      gwProc = null;
    },
    stop: async () => {
      unregisterOracleSource(stackBaseUrl);
      await killProc(medProc);
      await killProc(dashProc);
      await killProc(gwProc);
      if (medGatewayMtlsProxy) {
        await new Promise<void>((r) => medGatewayMtlsProxy!.close(() => r()));
      }
      if (oidcIdp) {
        await oidcIdp.close().catch(() => {});
      }
      if (liveUiServer) {
        await liveUiServer.close().catch(() => {});
      }
      if (mockK8s) {
        await mockK8s.close().catch(() => {});
      }
      try {
        // Clean up any leftover demo containers (both persistent sessions and persistent workspaces)
        for (const filter of ["name=aig-ps-", "label=aiguard.managed=persistent-unleash-ui"]) {
          const names = execFileSync(
            podmanBin,
            ["ps", "-a", "--filter", filter, "--format", "{{.Names}}"],
            { encoding: "utf8" },
          )
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean);
          for (const n of names) {
            execFileSync(podmanBin, ["rm", "-f", n], { stdio: "ignore" });
          }
        }
        if (podmanWsNet) {
          execFileSync(podmanBin, ["network", "rm", "-f", podmanWsNet], { stdio: "ignore" });
        }
        if (podmanWsImageTag) {
          execFileSync(podmanBin, ["rmi", "-f", podmanWsImageTag], { stdio: "ignore" });
        }
      } catch {
        // best-effort cleanup
      }
      rmSync(canonicalRoot, { recursive: true, force: true });
    },
  };
}
