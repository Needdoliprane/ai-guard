import { expect, type Page, type Response } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

export const LIVE_BASE_URL = process.env.AI_GUARD_BASE_URL || "https://127.0.0.1:18444";
export const ADMIN_USER = process.env.AI_GUARD_E2E_ADMIN_USER || "admin-ai-guard";
export const ADMIN_PASS = process.env.AI_GUARD_E2E_ADMIN_PASS || "admin-ai-guard";
export const STANDARD_USER = process.env.AI_GUARD_E2E_USER || "user-1";
export const STANDARD_PASS = process.env.AI_GUARD_E2E_PASS || "user-1";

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

export interface PageWatchdog {
  consoleErrors: string[];
  pageErrors: string[];
  cspViolations: string[];
  unexpectedHttpErrors: { status: number; url: string }[];
  api2xxPaths: string[];
  assertClean: () => Promise<void>;
}

/**
 * Attaches strict zero-regression assertions to a real Playwright page:
 * - 0 console.error messages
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

  await page.addInitScript(() => {
    const win = window as unknown as { __agCspViolations?: string[] };
    win.__agCspViolations = [];
    document.addEventListener("securitypolicyviolation", (event) => {
      win.__agCspViolations?.push(`${event.violatedDirective}:${event.blockedURI || "inline"}`);
    });
  });

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });

  page.on("pageerror", (err) => {
    pageErrors.push(String(err));
  });

  page.on("response", (res: Response) => {
    const url = res.url();
    const status = res.status();
    const parsed = safeUrlPath(url);
    if (status >= 200 && status < 300 && parsed.startsWith("/api/")) {
      api2xxPaths.push(parsed);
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
    assertClean: async () => {
      const runtime = await page.evaluate(() => {
        const win = window as unknown as { __agCspViolations?: string[] };
        return {
          csp: win.__agCspViolations ?? [],
          localLen: window.localStorage.length,
          sessionLen: window.sessionStorage.length,
          bodyText: document.body.innerText || "",
        };
      });
      cspViolations.push(...runtime.csp);

      expect(consoleErrors, "Zero JS console errors").toEqual([]);
      expect(pageErrors, "Zero uncaught page errors").toEqual([]);
      expect(cspViolations, "Zero CSP violations").toEqual([]);
      expect(unexpectedHttpErrors, "Zero unexpected HTTP 404/5xx errors").toEqual([]);
      expect(runtime.localLen, "Zero secrets/tokens in localStorage").toBe(0);
      expect(runtime.sessionLen, "Zero secrets/tokens in sessionStorage").toBe(0);

      for (const rx of BANNED_FACADE_PATTERNS) {
        expect(runtime.bodyText, `Zero banned internal jargon (${rx}) on visible facade`).not.toMatch(rx);
      }
    },
  };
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

  // Keycloak login form (may auto-redirect if Keycloak browser session cookie is still active)
  await page.waitForURL((url) => url.pathname.includes("/realms/") || url.origin === new URL(LIVE_BASE_URL).origin, {
    timeout: 15_000,
  });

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
  const targetEnter = page.getByTestId(`context-enter-${preferredMode}`);
  if (await targetEnter.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await targetEnter.click();
  } else {
    const fallbackPersonal = page.getByTestId("context-enter-personal");
    if (await fallbackPersonal.isVisible({ timeout: 1_000 }).catch(() => false)) {
      await fallbackPersonal.click();
    }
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
