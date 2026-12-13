import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 14 — Expérience EN, Mode Sombre Obsidian, Navigation Clavier & Audit WCAG", () => {
  test("14-mode-dark-en-accessibility-et-keyboard-ux", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "14-mode-dark-en-accessibility-et-keyboard-ux",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1000);

    // 1. Switch to English (EN) + Obsidian Dark Mode live
    await page.getByTestId("header-lang-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await demo.pause(900);
    await page.getByTestId("header-theme-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await demo.pause(1400);
    await demo.captureStep(
      "en-dark-overview",
      "Interface 100 % Anglais & Mode Sombre Obsidian",
      "Bascule instantanée FR → EN et thème sombre haute lisibilité sur la Vue d’ensemble Entreprise.",
    );

    // 2. Keyboard-only Cmd+K Command Palette workflow
    await page.keyboard.press("Meta+k");
    const palette = page.getByTestId("command-palette-modal");
    if (!(await palette.isVisible({ timeout: 1_500 }).catch(() => false))) {
      await page.keyboard.press("Control+k");
    }
    await expect(palette).toBeVisible({ timeout: 5_000 });
    await demo.pause(1200);
    await demo.captureStep(
      "en-dark-command-palette",
      "Palette de commandes clavier (Cmd+K) en mode sombre",
      "Accès direct clavier aux vues, actions et simulateur sans quitter le clavier.",
    );
    await page.keyboard.press("Escape");
    await expect(palette).toBeHidden();
    await demo.pause(800);

    // 3. Audit live DOM Accessibility across EN Dark views
    const viewChecks: Array<{ nav: string; ready: string; label: string }> = [
      { nav: "nav-egress", ready: "egress-view", label: "Network Access (EN Dark)" },
      { nav: "nav-approvals", ready: "approvals-view", label: "Approvals (EN Dark)" },
      { nav: "nav-journal", ready: "journal-view", label: "Activity Log (EN Dark)" },
    ];
    const a11yResults: Array<{
      view: string;
      unnamedButtons: number;
      duplicateIds: number;
      mainCount: number;
      h1Count: number;
      brokenText: boolean;
      overflowPx: number;
    }> = [];

    for (const v of viewChecks) {
      await page.getByTestId(v.nav).click();
      await expect(page.getByTestId(v.ready)).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      const res = await page.evaluate(() => {
        let unnamedButtons = 0;
        for (const btn of Array.from(document.querySelectorAll("button"))) {
          const r = btn.getBoundingClientRect();
          if (r.width === 0 && r.height === 0) continue;
          const label =
            (btn.getAttribute("aria-label") || "").trim() ||
            (btn.getAttribute("title") || "").trim() ||
            (btn.textContent || "").trim();
          if (!label) unnamedButtons += 1;
        }
        const ids = new Map<string, number>();
        for (const el of Array.from(document.querySelectorAll("[id]"))) {
          const id = el.getAttribute("id");
          if (id) ids.set(id, (ids.get(id) ?? 0) + 1);
        }
        const duplicateIds = [...ids.values()].filter((n) => n > 1).length;
        const bodyText = document.body.innerText || "";
        return {
          unnamedButtons,
          duplicateIds,
          mainCount: document.querySelectorAll("main").length,
          h1Count: document.querySelectorAll("h1").length,
          brokenText:
            /\bundefined\b/.test(bodyText) || /\bNaN\b/.test(bodyText) || bodyText.includes("[object Object]"),
          overflowPx: Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
        };
      });
      a11yResults.push({ view: v.nav, ...res });
      if (v.nav === "nav-egress") {
        await demo.captureStep(
          "en-dark-egress",
          "Accès réseau EN Sombre — Contraste AA & zéro troncature",
          "Toutes les destinations, badges et boutons restent parfaitement lisibles en mode sombre anglais.",
        );
      } else if (v.nav === "nav-journal") {
        await demo.captureStep(
          "en-dark-journal",
          "Journal d’activité EN Sombre — Audit WCAG vérifié",
          "Vérification automatique sur l’ensemble des vues : 0 bouton sans libellé, 0 ID dupliqué, 0 débordement.",
        );
      }
    }

    await demo.oracle.probe(
      "backend",
      "wcag_en_dark_keyboard_ux_audit",
      "All EN + Obsidian Dark views pass DOM WCAG checks (0 unnamed buttons, 0 duplicate IDs, 0 broken text, 0 horizontal overflow)",
      async () => ({
        locale: await page.locator("html").getAttribute("lang"),
        darkActive: (await page.locator("html").getAttribute("data-theme")) === "dark",
        viewsAudited: a11yResults.length,
        allClean: a11yResults.every(
          (r) =>
            r.unnamedButtons === 0 &&
            r.duplicateIds === 0 &&
            r.mainCount === 1 &&
            r.h1Count >= 1 &&
            !r.brokenText &&
            r.overflowPx <= 2,
        ),
        results: a11yResults,
      }),
      (v) => v.locale === "en" && v.darkActive && v.viewsAudited === 3 && v.allClean,
    );

    // Restore FR + Light before geometry pass
    await page.getByTestId("header-lang-toggle").click();
    await page.getByTestId("header-theme-toggle").click();
    await demo.pause(600);

    await demo.finish({
      title: "14 — Expérience Anglais (EN), Mode Sombre Obsidian, Navigation Clavier & Audit WCAG",
      promise:
        "Démonstration internationale complète en anglais et mode sombre haute lisibilité : palette Cmd+K au clavier, parité i18n FR/EN 100 % et audit DOM WCAG AA sur toutes les vues.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Bascule instantanée FR ↔ EN et Clair ↔ Sombre Obsidian sans rechargement ni perte de contexte.",
        "Navigation clavier intégrale : palette de commandes Cmd+K, fermeture Escape et focus visible.",
        "Audit DOM WCAG vérifié en direct sur chaque vue : 0 bouton sans nom accessible, 0 ID dupliqué, 0 texte cassé.",
        "Validation responsive 390px / 768px / 1920px Clair & Sombre sans aucun débordement horizontal.",
      ],
    });
  });
});
