import { defineConfig, devices } from "@playwright/test";
import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { resolvePinnedLocalSpkiArgs } from "./e2e/helpers/local-tls-spki.ts";

/**
 * Resolves a local Chromium executable when Playwright's pinned revision is not
 * yet cached on an offline workstation, while preferring an explicit env override
 * or Playwright's own managed binary when present.
 */
function resolveChromiumExecutable(): string | undefined {
  const override = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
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

const baseURL = process.env.AI_GUARD_BASE_URL || "https://127.0.0.1:18444";
const executablePath = resolveChromiumExecutable();
const spkiArgs = resolvePinnedLocalSpkiArgs(baseURL);

export default defineConfig({
  testDir: "./e2e",
  testMatch: "**/*.spec.ts",
  testIgnore: ["demos/**"],
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  expect: {
    timeout: 12_000,
  },
  reporter: [["list"]],
  outputDir: "test-results/e2e-artifacts",
  use: {
    baseURL,
    acceptDownloads: true,
    viewport: { width: 1440, height: 900 },
    // Strictly disabled: raw Playwright trace.zip and unredacted failure screenshots
    // can record #password input, OIDC authorization codes, Authorization headers, or
    // Set-Cookie values. Every spec writes sanitized failure diagnostics via
    // saveSanitizedFailureDiagnostics() in e2e/helpers/live-stack.ts instead.
    trace: "off",
    screenshot: "off",
    video: "off",
    launchOptions: {
      ...(executablePath ? { executablePath } : {}),
      ...(spkiArgs.length > 0 ? { args: spkiArgs } : {}),
    },
  },
  projects: [
    {
      name: "chromium-live",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
    },
  ],
});
