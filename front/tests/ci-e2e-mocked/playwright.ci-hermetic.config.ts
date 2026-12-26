import { defineConfig, devices } from "@playwright/test";
import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

/**
 * Resolves Chromium in CI (Playwright-managed) or offline workstation cache.
 * Strictly isolated from live Homelab `front/playwright.config.ts` (`./e2e`).
 */
function resolveChromiumExecutable(): string | undefined {
  const override = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || process.env.CHROMIUM_PATH;
  if (override && existsSync(override)) return override;

  const cacheDirs = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    join(homedir(), "Library", "Caches", "ms-playwright"),
    join(homedir(), ".cache", "ms-playwright"),
  ].filter((d): d is string => Boolean(d && existsSync(d)));

  for (const dir of cacheDirs) {
    const entries = readdirSync(dir)
      .filter((name) => /^chromium-\d+$/.test(name))
      .sort((a, b) => Number(b.slice("chromium-".length)) - Number(a.slice("chromium-".length)));
    for (const entry of entries) {
      const candidates = [
        join(dir, entry, "chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"),
        join(dir, entry, "chrome-mac", "Chromium.app", "Contents", "MacOS", "Chromium"),
        join(dir, entry, "chrome-linux", "chrome"),
        join(dir, entry, "chrome-linux64", "chrome"),
      ];
      for (const candidate of candidates) {
        if (existsSync(candidate)) return candidate;
      }
    }
  }
  return undefined;
}

const executablePath = resolveChromiumExecutable();

export default defineConfig({
  testDir: ".",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [["list"]],
  outputDir: "../../test-results/ci-hermetic-artifacts",
  use: {
    viewport: { width: 1440, height: 900 },
    acceptDownloads: true,
    trace: "off",
    screenshot: "off",
    video: "off",
    launchOptions: {
      ...(executablePath ? { executablePath } : {}),
    },
  },
  projects: [
    {
      name: "chromium-ci-hermetic",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
    },
  ],
});
