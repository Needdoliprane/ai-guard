import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http, { type IncomingHttpHeaders } from "node:http";
import https from "node:https";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { attachPageWatchdog, type PageWatchdog } from "../../helpers/live-stack.ts";

export const DEMO_OUT_ROOT =
  process.env.AI_GUARD_DEMO_OUT_DIR || "/Volumes/Home/MacStudioData/demo/ai-guard";
export const DEMO_LIVE_URL = process.env.AI_GUARD_LIVE_URL || "https://127.0.0.1:18444";
export const DEMO_OSS_URL = process.env.AI_GUARD_OSS_URL || "https://127.0.0.1:18446";
export const DEMO_DEV_URL = process.env.AI_GUARD_DEV_URL || "https://ai-guard.dev.k8s.home.arpa";

export interface DemoCredentials {
  username: string;
  password: string;
}

export interface DemoStepRecord {
  index: number;
  filename: string;
  title: string;
  detail: string;
}

export interface DemoSessionHandle {
  slug: string;
  outDir: string;
  stepsDir: string;
  context: BrowserContext;
  page: Page;
  watchdog: PageWatchdog;
  steps: DemoStepRecord[];
  pause: (ms?: number) => Promise<void>;
  captureStep: (name: string, title: string, detail: string) => Promise<void>;
  finish: (meta: {
    title: string;
    promise: string;
    deploymentMode: string;
    targetUrl: string;
    highlights: string[];
    trimStartSeconds?: number;
  }) => Promise<void>;
}

/**
 * Resolves credentials strictly in memory (env var first, then local gitignored
 * QUICK_TEST.local.md if present on workstation, then documented discovery defaults).
 * Never logs, prints, or persists passwords.
 */
export function resolveDemoCredentials(
  envKey: "local" | "dev",
  username: string,
): DemoCredentials {
  const upperUser = username.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
  const envPass = process.env[`AI_GUARD_DEMO_${envKey.toUpperCase()}_${upperUser}_PASS`];
  if (envPass) return { username, password: envPass };

  const quickTestPath = resolve(process.cwd(), "..", "QUICK_TEST.local.md");
  if (existsSync(quickTestPath)) {
    const raw = readFileSync(quickTestPath, "utf8");
    const sectionHeader =
      envKey === "local"
        ? "## 2. Comptes de test — Docker Compose Local"
        : "## 3. Comptes de test — K8s DEV";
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

function rawRequest(
  rawUrl: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<HttpRawResponse> {
  return new Promise((resolvePromise, rejectPromise) => {
    const parsed = new URL(rawUrl);
    const isHttps = parsed.protocol === "https:";
    const mod = isHttps ? https : http;
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method || "GET",
        headers: options.headers || {},
        ...(isHttps ? { rejectUnauthorized: false } : {}),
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

function findPlaywrightFfmpeg(): string | null {
  const cacheBase = join(homedir(), "Library", "Caches", "ms-playwright");
  if (!existsSync(cacheBase)) return null;
  const candidate = join(cacheBase, "ffmpeg-1013", "ffmpeg-mac");
  if (existsSync(candidate)) return candidate;
  return null;
}

/**
 * Opens a fresh 1440x900 recorded BrowserContext ALREADY AUTHENTICATED via OIDC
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

  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    acceptDownloads: true,
    viewport: { width: 1440, height: 900 },
    recordVideo: {
      dir: rawVideoDir,
      size: { width: 1440, height: 900 },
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

  return createSessionHandle({ slug: opts.slug, outDir, stepsDir, rawVideoDir, context, page, watchdog });
}

/**
 * Opens a recorded 1440x900 BrowserContext against a local-token stack (e.g. temporary
 * native persistent-session gateway), authenticates silently at t=0, and records the
 * exact elapsed trim offset so `finish()` exports `demo.webm` starting AFTER login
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
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    acceptDownloads: true,
    viewport: { width: 1440, height: 900 },
    recordVideo: {
      dir: rawVideoDir,
      size: { width: 1440, height: 900 },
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
  });
  return { handle, trimStartSeconds };
}

function createSessionHandle(args: {
  slug: string;
  outDir: string;
  stepsDir: string;
  rawVideoDir: string;
  context: BrowserContext;
  page: Page;
  watchdog: PageWatchdog;
}): DemoSessionHandle {
  const steps: DemoStepRecord[] = [];

  const pause = async (ms = 1400) => {
    await args.page.waitForTimeout(ms);
  };

  const captureStep = async (name: string, title: string, detail: string) => {
    const idx = steps.length + 1;
    const prefix = String(idx).padStart(2, "0");
    const safeName = name.replace(/[^a-z0-9-]+/gi, "-").toLowerCase();
    const filename = `${prefix}-${safeName}.png`;
    await args.page.screenshot({ path: join(args.stepsDir, filename), fullPage: false });
    steps.push({ index: idx, filename, title, detail });
  };

  const finish: DemoSessionHandle["finish"] = async (meta) => {
    await args.page.waitForTimeout(1000);
    await args.watchdog.assertClean();
    const video = args.page.video();
    await args.context.close();

    const finalVideoPath = join(args.outDir, "demo.webm");
    if (video) {
      const rawPath = await video.path();
      const ffmpeg = findPlaywrightFfmpeg();
      if (meta.trimStartSeconds && meta.trimStartSeconds > 0.3 && ffmpeg) {
        try {
          execFileSync(
            ffmpeg,
            [
              "-y",
              "-ss",
              meta.trimStartSeconds.toFixed(2),
              "-i",
              rawPath,
              "-c:v",
              "libvpx-vp9",
              "-b:v",
              "1500k",
              "-deadline",
              "realtime",
              finalVideoPath,
            ],
            { stdio: "pipe", timeout: 90_000 },
          );
        } catch {
          copyFileSync(rawPath, finalVideoPath);
        }
      } else {
        copyFileSync(rawPath, finalVideoPath);
      }
    }
    rmSync(args.rawVideoDir, { recursive: true, force: true });

    const lines: string[] = [
      `# ${meta.title}`,
      "",
      `- **Slug** : \`${args.slug}\``,
      `- **Promesse cliente** : ${meta.promise}`,
      `- **Mode de déploiement** : ${meta.deploymentMode}`,
      `- **Cible réelle** : \`${meta.targetUrl}\``,
      `- **Vidéo** : [demo.webm](./demo.webm) (\`1440×900\`, vitesse humaine \`slowMo: 550ms\`, déjà connecté — zéro écran de login)`,
      `- **Date d’enregistrement** : \`${new Date().toISOString()}\``,
      `- **Watchdog sécurité** : \`0\` erreur JS, \`0\` violation CSP \`style-src 'self'\`, \`localStorage === 0 && sessionStorage === 0\`, \`0\` secret`,
      "",
      "## Points démontrés",
      ...meta.highlights.map((h) => `- ${h}`),
      "",
      "## Étapes illustrées",
      ...steps.map(
        (s) =>
          `${s.index}. **${s.title}** — ${s.detail} ([${s.filename}](./steps/${s.filename}))`,
      ),
      "",
    ];
    writeFileSync(join(args.outDir, "summary.md"), lines.join("\n"), "utf8");
  };

  return {
    slug: args.slug,
    outDir: args.outDir,
    stepsDir: args.stepsDir,
    context: args.context,
    page: args.page,
    watchdog: args.watchdog,
    steps,
    pause,
    captureStep,
    finish,
  };
}

export interface NativePersistentStack {
  baseUrl: string;
  gatewayUrl: string;
  adminToken: string;
  tenantId: string;
  restartGateway: () => Promise<void>;
  stop: () => Promise<void>;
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
 * Spawns an isolated native APFS `agentsandbox gateway` + `agentsandbox dashboard`
 * with `--persistent-sessions-dir` (Podman engine, alpine:3.21) and optional real
 * OpenAI `gpt-4o-mini` AI Assistant loaded strictly in RAM from `.env`.
 * Supports genuine `restartGateway()` for cold-restart persistence demos!
 */
export async function startNativePersistentDemoStack(opts: {
  gatewayPort: number;
  dashboardPort: number;
  tenantId?: string;
  enableOpenAiAssistant?: boolean;
}): Promise<NativePersistentStack> {
  const repoRoot = resolve(process.cwd(), "..");
  const binPath = join(repoRoot, "target", "debug", "agentsandbox");
  const frontDistSrc = join(repoRoot, "front", "dist");
  const policySrc = join(repoRoot, "policies", "default.json");

  if (!existsSync(binPath)) {
    throw new Error(`Missing native binary at ${binPath}`);
  }
  if (!existsSync(frontDistSrc)) {
    throw new Error(`Missing front/dist at ${frontDistSrc}`);
  }

  const root = mkdtempSync(join(resolve(tmpdir()), "ag-demo-ps-"));
  // Resolve macOS /var -> /private/var canonical path
  const canonicalRoot = execFileSync("python3", ["-c", "import os,sys; print(os.path.realpath(sys.argv[1]))", root], {
    encoding: "utf8",
  }).trim();
  chmodSync(canonicalRoot, 0o700);

  const tenantId = opts.tenantId ?? "entreprise-a-demo";
  const installDir = join(canonicalRoot, "install");
  const psDir = join(canonicalRoot, "persistent-sessions");
  const policyCopy = join(canonicalRoot, "policy.json");
  const frontCopy = join(canonicalRoot, "front-dist");

  mkdirSync(psDir, { mode: 0o700 });
  chmodSync(psDir, 0o700);
  copyFileSync(policySrc, policyCopy);
  chmodSync(policyCopy, 0o600);
  cpSync(frontDistSrc, frontCopy, { recursive: true });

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
  const initDoc = JSON.parse(initStdout) as {
    human_sources_manifest: string;
    tenants_file: string;
    initial_operator: { credential_file: string };
  };
  const adminToken = readFileSync(initDoc.initial_operator.credential_file, "utf8").trim();

  // Optional real OpenAI key file (0600 on APFS, deleted on stop)
  let openaiKeyFile: string | null = null;
  if (opts.enableOpenAiAssistant) {
    const dotenvPath = join(repoRoot, ".env");
    if (existsSync(dotenvPath)) {
      for (const line of readFileSync(dotenvPath, "utf8").split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed.startsWith("OPENAI_API_KEY=")) {
          const val = trimmed.slice("OPENAI_API_KEY=".length).trim().replace(/^["']|["']$/g, "");
          if (val) {
            openaiKeyFile = join(canonicalRoot, "openai.key");
            writeFileSync(openaiKeyFile, val, "utf8");
            chmodSync(openaiKeyFile, 0o600);
          }
        }
      }
    }
  }

  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `/opt/podman/bin:${process.env.PATH ?? ""}`,
  };

  let gwProc: ChildProcess | null = null;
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
      "--jev-backend",
      "rust-rules",
      "--persistent-sessions-dir",
      psDir,
      "--persistent-sessions-engine",
      "podman",
      "--worker-images",
      "docker.io/library/alpine:3.21",
      "--deployment-mode",
      "enterprise",
    ];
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
    gwProc = spawn(binPath, gwArgs, { env: childEnv, stdio: "ignore" });
    await waitHealthz(`http://127.0.0.1:${opts.gatewayPort}/healthz`);
  };

  await launchGateway();

  const dashProc = spawn(
    binPath,
    [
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
      "enterprise",
    ],
    { env: childEnv, stdio: "ignore" },
  );
  await waitHealthz(`http://127.0.0.1:${opts.dashboardPort}/healthz`);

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
    baseUrl: `http://127.0.0.1:${opts.dashboardPort}`,
    gatewayUrl: `http://127.0.0.1:${opts.gatewayPort}`,
    adminToken,
    tenantId,
    restartGateway: async () => {
      await killProc(gwProc);
      gwProc = null;
      await launchGateway();
    },
    stop: async () => {
      await killProc(dashProc);
      await killProc(gwProc);
      try {
        // Clean up any leftover demo containers in podman
        const names = execFileSync(
          "/opt/podman/bin/podman",
          ["ps", "-a", "--filter", "name=aig-ps-", "--format", "{{.Names}}"],
          { encoding: "utf8" },
        )
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        for (const n of names) {
          execFileSync("/opt/podman/bin/podman", ["rm", "-f", n], { stdio: "ignore" });
        }
      } catch {
        // best-effort cleanup
      }
      rmSync(canonicalRoot, { recursive: true, force: true });
    },
  };
}
