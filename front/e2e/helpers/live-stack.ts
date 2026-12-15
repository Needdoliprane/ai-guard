import { expect, type Page, type Response, type Route, type TestInfo } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

export const LIVE_BASE_URL = process.env.AI_GUARD_BASE_URL || "https://127.0.0.1:18444";

function lookupQuickTestLocalAccount(username: string): string | null {
  try {
    let quickTestPath = resolve(process.cwd(), "..", "QUICK_TEST.local.md");
    if (!existsSync(quickTestPath)) {
      const commonDir = execFileSync("git", ["rev-parse", "--git-common-dir"], {
        cwd: resolve(process.cwd(), ".."),
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }).trim();
      if (commonDir) {
        quickTestPath = resolve(resolve(process.cwd(), ".."), commonDir, "..", "QUICK_TEST.local.md");
      }
    }
    if (!existsSync(quickTestPath)) return null;
    const raw = readFileSync(quickTestPath, "utf8");
    const header = "## 2. Comptes de test — Docker Compose Local";
    const startIdx = raw.indexOf(header);
    if (startIdx === -1) return null;
    const nextIdx = raw.indexOf("\n## ", startIdx + header.length);
    const section = nextIdx === -1 ? raw.slice(startIdx) : raw.slice(startIdx, nextIdx);
    const escaped = username.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const m = section.match(new RegExp(`\\|\\s*\`${escaped}\`\\s*\\|\\s*\`([^\`]+)\`\\s*\\|`));
    return m?.[1] ?? null;
  } catch {
    return null;
  }
}

const localAdminPass = lookupQuickTestLocalAccount("admin-entreprise-a");
const localUserPass = lookupQuickTestLocalAccount("user1");

export const ADMIN_USER =
  process.env.AI_GUARD_E2E_ADMIN_USER || (localAdminPass ? "admin-entreprise-a" : "admin-ai-guard");
export const ADMIN_PASS =
  process.env.AI_GUARD_E2E_ADMIN_PASS || localAdminPass || "admin-ai-guard";
export const STANDARD_USER =
  process.env.AI_GUARD_E2E_USER || (localUserPass ? "user1" : "user-1");
export const STANDARD_PASS =
  process.env.AI_GUARD_E2E_PASS || localUserPass || "user-1";

export const BANNED_FACADE_PATTERNS: readonly RegExp[] = [
  /\bowned_sources\b/,
  /\bJCS\b/,
  /\bHMAC\b/,
  /\bGuardPort\b/i,
  /\bapproval_v1\b/,
  /\bconnect-permits\b/,
  /\bMode 2\b/i,
  /\bmtls_allowed_identities\b/,
  /\bbearer-only\b/i,
  /\bkill-switch(?:es)?\b/i,
  /\bTenant ceiling\b/i,
  /\bPlafond du tenant\b/i,
];

/**
 * Scrubs bearer tokens, JWTs, OIDC codes, passwords, cookies, and API keys before
 * persisting any diagnostic text on disk (zero secret leakage in failure artifacts).
 */
export function redactSecrets(raw: string): string {
  let out = raw;
  out = out.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]");
  out = out.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]");
  out = out.replace(/((?:Set-)?Cookie\s*[:=]\s*)[^\r\n;]+/gi, "$1[REDACTED]");
  out = out.replace(/(Authorization\s*[:=]\s*)[^\r\n]+/gi, "$1[REDACTED]");
  out = out.replace(/([?&](?:code|state|session_state|id_token|access_token|refresh_token|password|token)=)[^&\s#]+/gi, "$1[REDACTED]");
  out = out.replace(/\b(password|token|secret)\s*[:=]\s*[^\s,;]+/gi, "$1=[REDACTED]");
  out = out.replace(/\b(?:sk-[A-Za-z0-9_-]{12,}|gh[po]_[A-Za-z0-9_]{12,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/g, "[REDACTED_KEY]");
  for (const cred of [ADMIN_PASS, STANDARD_PASS]) {
    if (cred && cred.length >= 6 && cred !== ADMIN_USER && cred !== STANDARD_USER) {
      out = out.split(cred).join("[REDACTED_CRED]");
    }
  }
  return out;
}

export interface PageWatchdog {
  consoleErrors: string[];
  pageErrors: string[];
  cspViolations: string[];
  unexpectedHttpErrors: { status: number; url: string }[];
  api2xxPaths: string[];
  /** Whitelists a single intentional 401 probe (e.g. expired/invalid local token resilience test). */
  allowNextUnauthorized: (pathPrefix: string) => void;
  assertClean: () => Promise<void>;
}

/**
 * Attaches strict zero-regression assertions to a real Playwright page:
 * - 0 console.error messages (except single explicitly whitelisted intentional 401 probe)
 * - 0 uncaught pageerror exceptions
 * - 0 CSP securitypolicyviolation events
 * - 0 unexpected HTTP 404/5xx errors
 * - Bearer strictly in memory (localStorage + sessionStorage === 0)
 */
export async function attachPageWatchdog(page: Page): Promise<PageWatchdog> {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const cspViolations: string[] = [];
  const unexpectedHttpErrors: { status: number; url: string }[] = [];
  const api2xxPaths: string[] = [];
  const allowed401Paths: string[] = [];
  let allowed401ConsoleCount = 0;

  await page.addInitScript(() => {
    const win = window as unknown as { __agCspViolations?: string[] };
    win.__agCspViolations = [];
    document.addEventListener("securitypolicyviolation", (event) => {
      win.__agCspViolations?.push(`${event.violatedDirective}:${event.blockedURI || "inline"}`);
    });
  });

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const text = redactSecrets(msg.text());
      if (allowed401ConsoleCount > 0 && /status of 401\b/i.test(text)) {
        allowed401ConsoleCount -= 1;
        return;
      }
      consoleErrors.push(text);
    }
  });

  page.on("pageerror", (err) => {
    pageErrors.push(redactSecrets(String(err)));
  });

  page.on("response", (res: Response) => {
    const url = res.url();
    const status = res.status();
    const parsed = safeUrlPath(url);
    if (status >= 200 && status < 300 && parsed.startsWith("/api/")) {
      api2xxPaths.push(parsed);
    }
    if (status === 401) {
      const idx = allowed401Paths.findIndex((prefix) => parsed.startsWith(prefix));
      if (idx !== -1) {
        allowed401Paths.splice(idx, 1);
        return;
      }
    }
    if (status === 404 || status >= 500) {
      // Ignore favicon 404 on IdP login page if Keycloak doesn't serve one
      if (parsed.endsWith("/favicon.ico") && !url.startsWith(LIVE_BASE_URL)) return;
      unexpectedHttpErrors.push({ status, url: parsed });
    }
  });

  return {
    consoleErrors,
    pageErrors,
    cspViolations,
    unexpectedHttpErrors,
    api2xxPaths,
    allowNextUnauthorized: (pathPrefix: string) => {
      allowed401Paths.push(pathPrefix);
      allowed401ConsoleCount += 1;
    },
    assertClean: async () => {
      const runtime = await page.evaluate(() => {
        const win = window as unknown as { __agCspViolations?: string[] };
        // Collect visible UI chrome text while excluding operator-authored audit/revocation
        // data nodes (`[data-audit-user-text]`) that faithfully display user-entered reasons.
        const chunks: string[] = [];
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        let node: Node | null;
        while ((node = walker.nextNode())) {
          const parent = node.parentElement;
          if (!parent) continue;
          if (parent.closest("[data-audit-user-text], script, style, noscript, [hidden]")) continue;
          const style = window.getComputedStyle(parent);
          if (style.display === "none" || style.visibility === "hidden") continue;
          const text = node.nodeValue?.trim();
          if (text) chunks.push(text);
        }
        return {
          csp: win.__agCspViolations ?? [],
          localLen: window.localStorage.length,
          sessionLen: window.sessionStorage.length,
          bodyText: chunks.join(" "),
        };
      });
      cspViolations.push(...runtime.csp);

      expect(unexpectedHttpErrors, "Zero unexpected HTTP 404/5xx errors").toEqual([]);
      expect(consoleErrors, "Zero JS console errors").toEqual([]);
      expect(pageErrors, "Zero uncaught page errors").toEqual([]);
      expect(cspViolations, "Zero CSP violations").toEqual([]);
      expect(runtime.localLen, "Zero secrets/tokens in localStorage").toBe(0);
      expect(runtime.sessionLen, "Zero secrets/tokens in sessionStorage").toBe(0);

      for (const rx of BANNED_FACADE_PATTERNS) {
        expect(runtime.bodyText, `Zero banned internal jargon (${rx}) on visible facade`).not.toMatch(rx);
      }
    },
  };
}

/**
 * Writes strictly sanitized diagnostics on test failure (zero headers, zero cookies,
 * zero tokens/passwords, zero raw trace.zip) so CI/local triage never leaks credentials.
 */
export async function saveSanitizedFailureDiagnostics(
  page: Page,
  testInfo: TestInfo,
  watchdog: PageWatchdog,
  caughtError?: unknown,
): Promise<void> {
  if (caughtError === undefined && testInfo.status === testInfo.expectedStatus) return;
  const dir = join("test-results", "e2e-artifacts");
  mkdirSync(dir, { recursive: true });
  const slug = testInfo.title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 64);

  const currentPath = safeUrlPath(page.url());
  const rawError =
    caughtError instanceof Error
      ? caughtError.message
      : caughtError !== undefined
        ? String(caughtError)
        : String(testInfo.error?.message ?? "");
  const report = {
    title: testInfo.title,
    status: caughtError !== undefined ? "failed" : testInfo.status,
    expectedStatus: testInfo.expectedStatus,
    currentPath,
    api2xxPaths: Array.from(new Set(watchdog.api2xxPaths)),
    unexpectedHttpErrors: watchdog.unexpectedHttpErrors,
    consoleErrors: watchdog.consoleErrors.map(redactSecrets),
    pageErrors: watchdog.pageErrors.map(redactSecrets),
    cspViolations: watchdog.cspViolations,
    errorSummary: redactSecrets(rawError),
  };

  writeFileSync(join(dir, `sanitized-${slug || "failure"}.json`), JSON.stringify(report, null, 2), "utf8");

  // Save a failure screenshot ONLY when off the Keycloak IdP login page and after clearing password/token inputs
  if (!page.isClosed() && !currentPath.includes("/realms/")) {
    try {
      await page.evaluate(() => {
        for (const el of Array.from(
          document.querySelectorAll('input[type="password"], [data-testid="login-token-input"]'),
        )) {
          if (el instanceof HTMLInputElement) el.value = "";
        }
      });
      await page.screenshot({ path: join(dir, `sanitized-${slug || "failure"}.png`), fullPage: false });
    } catch {
      // Best-effort diagnostic screenshot; never mask the original test failure.
    }
  }
}

function safeUrlPath(raw: string): string {
  try {
    const u = new URL(raw);
    return u.pathname;
  } catch {
    return raw;
  }
}

/**
 * Captures a real live-stack JSON response body via a one-shot passive `page.route`
 * observer (`route.fetch()` -> `res.text()` -> `route.fulfill()`), preserving 100%
 * real live backend traffic (zero mocks) while preventing Chromium CDP from evicting
 * `Cache-Control: no-store` response buffers streamed via `ReadableStream.getReader()`.
 */
export async function waitForJsonResponse<T>(
  page: Page,
  pathSuffix: string,
  action: () => Promise<unknown>,
  expectedStatus = 200,
  timeoutMs = 20_000,
): Promise<T> {
  let settled = false;
  let resolveJson!: (value: T) => void;
  let rejectJson!: (reason: Error) => void;
  const captured = new Promise<T>((resolve, reject) => {
    resolveJson = resolve;
    rejectJson = reject;
  });

  const timer = setTimeout(() => {
    if (!settled) {
      settled = true;
      rejectJson(new Error(`Timed out waiting for live JSON response ${pathSuffix} (status ${expectedStatus})`));
    }
  }, timeoutMs);

  const matcher = (url: URL) => url.pathname.endsWith(pathSuffix);
  const handler = async (route: Route) => {
    if (settled) {
      await route.continue().catch(() => {});
      return;
    }
    try {
      const res = await route.fetch();
      const text = await res.text();
      const headers = { ...res.headers() };
      delete headers["content-encoding"];
      delete headers["content-length"];
      await route.fulfill({ status: res.status(), headers, body: text });
      if (!settled && res.status() === expectedStatus) {
        settled = true;
        clearTimeout(timer);
        resolveJson(JSON.parse(text) as T);
      }
    } catch (err) {
      await route.abort().catch(() => {});
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        rejectJson(err instanceof Error ? err : new Error(String(err)));
      }
    }
  };

  await page.route(matcher, handler);
  try {
    const [json] = await Promise.all([captured, action()]);
    return json;
  } finally {
    settled = true;
    clearTimeout(timer);
    await page.unroute(matcher, handler).catch(() => {});
  }
}

/**
 * Authenticates a real human user through the live dashboard + real Keycloak OIDC PKCE S256 flow.
 * Never logs or prints passwords or bearer tokens.
 */
export async function loginViaOidc(
  page: Page,
  credentials: { username: string; password: string },
  preferredMode: "administration" | "personal" = "administration",
): Promise<void> {
  await page.goto(LIVE_BASE_URL, { waitUntil: "domcontentloaded" });

  const ssoBtn = page.getByTestId("login-sso-btn");
  await expect(ssoBtn).toBeVisible({ timeout: 15_000 });
  await ssoBtn.click();

  // Wait until EITHER the real Keycloak login form renders (#username) OR an active Keycloak
  // browser session auto-redirects directly back into the authenticated dashboard.
  await page.waitForSelector(
    '#username, [data-testid="header-identity-trigger"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 20_000 },
  );

  if (page.url().includes("/realms/")) {
    const usernameInput = page.locator("#username");
    if (await usernameInput.isVisible({ timeout: 5_000 }).catch(() => false)) {
      await usernameInput.fill(credentials.username);
      await page.locator("#password").fill(credentials.password);
      await page.locator("#kc-login").click();
    }
  }

  // Wait for dashboard post-OIDC identity load
  await page.waitForSelector(
    '[data-testid="header-identity-trigger"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 20_000 },
  );

  // If multiple workspaces are offered, explicitly enter the requested workspace
  const targetEnter = page.getByTestId(`context-enter-${preferredMode}`).first();
  if (await targetEnter.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await targetEnter.click();
  } else {
    const fallbackPersonal = page.getByTestId("context-enter-personal").first();
    if (await fallbackPersonal.isVisible({ timeout: 1_000 }).catch(() => false)) {
      await fallbackPersonal.click();
    }
  }

  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
}

/**
 * Authenticates a real local nominative operator token through the live dashboard login UI.
 * Never logs or persists the token.
 */
export async function loginViaLocalToken(
  page: Page,
  token: string,
  preferredMode: "administration" | "personal" = "administration",
  baseUrl: string = LIVE_BASE_URL,
): Promise<void> {
  await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
  const tokenInput = page.getByTestId("login-token-input");
  if (!(await tokenInput.isVisible({ timeout: 2_000 }).catch(() => false))) {
    const localToggle = page.getByTestId("login-local-toggle");
    if (await localToggle.isVisible({ timeout: 3_000 }).catch(() => false)) {
      await localToggle.click();
    }
  }
  await expect(tokenInput).toBeVisible({ timeout: 15_000 });
  await tokenInput.fill(token);
  await page.getByTestId("login-token-submit").click();

  await page.waitForSelector(
    '[data-testid="header-identity-trigger"], [data-testid="context-enter-administration"], [data-testid="context-enter-personal"]',
    { timeout: 20_000 },
  );
  const targetEnter = page.getByTestId(`context-enter-${preferredMode}`).first();
  if (await targetEnter.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await targetEnter.click();
  }
  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
}

/** Optionally saves a sanitized visual verification screenshot when AI_GUARD_SCREENSHOT_DIR is set. */
export async function maybeSaveEvidenceScreenshot(page: Page, name: string): Promise<void> {
  const dir = process.env.AI_GUARD_SCREENSHOT_DIR;
  if (!dir) return;
  mkdirSync(dir, { recursive: true });
  await page.screenshot({ path: join(dir, `${name}.png`), fullPage: false });
}

/** Asserts zero horizontal overflow at the current viewport size. */
export async function assertNoHorizontalOverflow(page: Page): Promise<void> {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow, "Zero horizontal overflow").toBeLessThanOrEqual(1);
}
