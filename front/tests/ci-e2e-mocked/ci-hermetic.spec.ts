// @ci-hermetic — Lightweight deterministic Playwright E2E suite for CI/CD CVE-Shield.
// Strictly isolated from live Homelab `front/e2e/` (zero-mock). Uses an in-memory
// loopback HTTP stub server serving built `front/dist`, zero external network, zero heavy infra.
import { expect, test } from "@playwright/test";
import { startStubControlServer } from "./stub-control-server.mjs";

let server: Awaited<ReturnType<typeof startStubControlServer>>;

test.beforeAll(async () => {
  server = await startStubControlServer();
});

test.afterAll(async () => {
  await server?.close();
});

test("@ci-hermetic full web journey: login fail-closed, contexts, overview, approvals, egress SSRF/BiDi, views & RBAC isolation", async ({ page }) => {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const serverErrors: string[] = [];
  const externalRequests: string[] = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(String(err)));
  page.on("response", (res) => {
    if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
  });

  // Strict zero-external-egress network barrier: only 127.0.0.1 stub allowed
  await page.route("**/*", (route) => {
    const url = route.request().url();
    if (url.startsWith(server.baseUrl) || url.startsWith("data:") || url.startsWith("blob:")) {
      return route.continue();
    }
    externalRequests.push(url);
    return route.abort();
  });

  // 1. LoginView: BrandMark + BuildIdentityPill + invalid token fail-closed
  await page.goto(server.baseUrl, { waitUntil: "domcontentloaded" });
  await expect(page.getByTestId("login-token-input")).toBeVisible();
  await page.getByTestId("login-token-input").fill("invalid-local-token");
  await page.getByTestId("login-token-submit").click();
  await expect(page.getByRole("alert")).toBeVisible();

  // Valid login -> ContextsView (2 contexts: administration + personal)
  await page.getByTestId("login-token-input").fill(server.validToken);
  await page.getByTestId("login-token-submit").click();
  await expect(page.getByTestId("context-card-administration")).toBeVisible();
  await expect(page.getByTestId("context-card-personal")).toBeVisible();

  // Enter administration context -> OverviewView
  await page.getByTestId("context-enter-administration").click();
  await expect(page.getByTestId("primary-nav")).toBeVisible();

  // 2. Header HealthStatusPill modal + refresh + close, FR/EN & Dark/Light toggles
  await page.getByTestId("header-health-pill").click();
  await expect(page.getByTestId("health-diagnostic-dialog")).toBeVisible();
  await page.getByTestId("health-refresh-btn").click();
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("health-diagnostic-dialog")).toBeHidden();

  await page.getByTestId("header-lang-toggle").click();
  await page.getByTestId("header-theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", /dark|light/);

  // 3. ApprovalsView: inspect pending item, approve with reason, verify state mutation
  await page.getByTestId("nav-approvals").click();
  await expect(page.getByTestId("approvals-view")).toBeVisible();
  await expect(page.getByTestId("approval-pending-card")).toHaveCount(1);
  await page.getByTestId("approval-inspect-btn").first().click();
  await page.keyboard.press("Escape");
  await page.getByTestId("approval-approve-btn").first().click();
  await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
  await page.getByTestId("approval-reason-input").fill("Validated in CI hermetic suite");
  await page.getByTestId("approval-confirm-dialog").getByRole("button").last().click();
  await expect(page.getByTestId("approval-pending-card")).toHaveCount(0);
  expect(server.state.decisionRequests).toBe(1);
  expect(server.state.approvals[0]?.status).toBe("approved");

  // 4. EgressView: client-side hostile BiDi rejection + SSRF block + allowed destination
  await page.getByTestId("nav-egress").click();
  await expect(page.getByTestId("egress-sim-host-input")).toBeVisible();
  // Hostile Trojan-Source BiDi override must be rejected client-side before sending
  await page.getByTestId("egress-sim-host-input").fill("api.\u202egithub.com");
  await page.getByTestId("egress-sim-submit-btn").click();
  await expect(page.getByTestId("egress-sim-error")).toBeVisible();
  await expect(page.getByTestId("egress-sim-error")).toContainText(/BiDi/i);
  // SSRF metadata target must return deny + SSRF badge
  await page.getByTestId("egress-sim-host-input").fill("169.254.169.254");
  await page.getByTestId("egress-sim-submit-btn").click();
  await expect(page.getByTestId("egress-sim-ssrf-badge")).toBeVisible();
  // Allowed policy destination returns allow
  await page.getByTestId("egress-sim-host-input").fill("api.github.com");
  await page.getByTestId("egress-sim-submit-btn").click();
  await expect(page.getByTestId("egress-sim-result")).toContainText("api.github.com:443");
  for (const tabId of ["egress-tab-coverage", "egress-tab-grants", "egress-tab-attempts"]) {
    await page.getByTestId(tabId).click();
  }

  // 5. Navigate across Sessions, Journal, Administration views + CommandPalette
  await page.getByTestId("nav-sessions").click();
  await page.getByTestId("nav-journal").click();
  for (const adminId of ["supervision", "memberships", "usage", "configuration"]) {
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId(`nav-admin-${adminId}`).click();
  }
  await page.getByTestId("header-palette-btn").click();
  await page.keyboard.press("Escape");

  // 6. RBAC Context Switch: personal context hides administration-only navigation
  await page.getByTestId("header-identity-trigger").click();
  await page.getByTestId("switch-context-personal").click();
  await expect(page.getByTestId("nav-admin-menu")).toHaveCount(0);
  await expect(page.getByTestId("nav-memberships")).toHaveCount(0);
  await expect(page.getByTestId("nav-configuration")).toHaveCount(0);

  // Strict zero-error & zero-external-network assertions
  expect(externalRequests, "Zero external requests in @ci-hermetic").toEqual([]);
  expect(pageErrors, "Zero uncaught page errors").toEqual([]);
  expect(serverErrors, "Zero 5xx responses").toEqual([]);
  // Filter out the expected 401 console log from the deliberate invalid-token fail-closed check
  const unexpectedConsole = consoleErrors.filter((e) => !e.includes("401"));
  expect(unexpectedConsole, "Zero unexpected console errors").toEqual([]);
});
