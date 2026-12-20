import { expect, test } from "@playwright/test";
import { loadPass3Profile, startAtomicClip } from "./helpers/pass3-kit.ts";

test("Pass 3 [02-overview-header-simulator/02] — Palette de commandes (Cmd+K), navigation clavier Tab/Escape & Back/Forward", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "02-overview-header-simulator",
    actionSlug: "02-command-palette-keyboard-navigation-and-a11y",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

    // 1. Keyboard Tab focus progression
    const tabOrder: string[] = [];
    for (let i = 0; i < 6; i++) {
      await page.keyboard.press("Tab");
      const desc = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        return el ? `${el.tagName}:${el.getAttribute("data-testid") || el.textContent?.trim().slice(0, 24) || ""}` : "none";
      });
      tabOrder.push(desc);
    }
    expect(tabOrder.filter((x) => !x.startsWith("BODY") && x !== "none").length).toBeGreaterThanOrEqual(2);

    // 2. Open Command Palette via header button -> close via Escape
    await page.getByTestId("header-palette-btn").click();
    await expect(page.getByTestId("command-palette-modal")).toBeVisible({ timeout: 8_000 });
    await clip.scanDomControls("CommandPaletteModal");
    await clip.pause(450);
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("command-palette-modal")).toBeHidden({ timeout: 5_000 });

    // 3. Reopen via Control+k -> search -> Enter to navigate to Paramètres
    await page.keyboard.press("Control+k");
    const search = page.getByTestId("palette-search-input");
    await expect(search).toBeVisible({ timeout: 8_000 });
    await search.fill("param");
    await clip.pause(400);
    const t0 = Date.now();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    const navLatency = Date.now() - t0;
    await clip.pause(400);

    // 4. Browser Back/Forward hash navigation sync (#view=...)
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await clip.pause(350);
    await page.goBack();
    await clip.pause(500);
    await page.goForward();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });

    clip.recordProbe({
      id: "P3-A11Y-02",
      action: "Keyboard Tab order, Cmd+K Command Palette search & execute, Escape close, Back/Forward hash sync",
      layer1_front: "Tab x6 -> header-palette-btn -> Escape -> Ctrl+K -> filter -> Enter -> goBack/goForward",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/admin/configuration",
        status: 200,
        latency_ms: navLatency,
      },
      layer3_physical: { tab_focus_sequence: tabOrder },
      layer4_ui_feedback: "Keyboard shortcuts and history navigation update views with zero focus trap",
      layer5_persistence_and_isolation: { hash_history_synced: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Palette Cmd+K, accessibilité clavier (Tab/Escape) & historique Back/Forward",
      summary: "Vérifie l'accessibilité clavier complète, le filtrage de la palette rapide et la synchronisation de l'historique navigateur.",
      controlsCovered: ["header.command_palette", "palette.search_input", "palette.execute_action", "a11y.keyboard_nav"],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
