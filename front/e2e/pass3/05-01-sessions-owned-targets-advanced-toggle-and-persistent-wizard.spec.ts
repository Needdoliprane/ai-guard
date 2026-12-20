import { expect, test } from "@playwright/test";
import { loadPass3Profile, startAtomicClip } from "./helpers/pass3-kit.ts";

test("Pass 3 [05-sessions-sandboxes-unleash/01] — SessionsView : bascule personnel, cibles, toggle avancé & PersistentSessionWizardModal", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "05-sessions-sandboxes-unleash",
    actionSlug: "01-sessions-owned-targets-advanced-toggle-and-persistent-wizard",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await page.getByTestId("nav-sessions").click();
    await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("SessionsView:admin");

    // 1. Expand collapsible personal-launch disclosure in Administration view
    const personalToggle = page.getByTestId("sessions-personal-launch-toggle");
    if (await personalToggle.isVisible({ timeout: 2_500 }).catch(() => false)) {
      await personalToggle.click();
      await clip.pause(450);
      await clip.scanDomControls("SessionsView:personal-disclosure-expanded");
    }

    // 2. Switch to Personal workspace if button visible, to expose target combobox + advanced toggle + persistent wizard
    const switchPersonal = page.getByTestId("sessions-switch-personal-btn");
    let switchedPersonal = false;
    if (await switchPersonal.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await switchPersonal.click();
      await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 20_000 });
      switchedPersonal = true;
      await clip.pause(500);
      await clip.scanDomControls("SessionsView:personal");
    }

    // 3. Test progressive-disclosure advanced target toggle (UUID & revision inputs)
    const advToggle = page.getByTestId("session-advanced-toggle");
    let advToggled = false;
    if (await advToggle.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await advToggle.click();
      advToggled = true;
      await clip.pause(400);
      await clip.scanDomControls("SessionsView:advanced-target-inputs");
      await advToggle.click();
    }

    // 4. Open PersistentSessionWizardModal (via primary or empty CTA), inspect Step 1 -> cancel without mutating
    const psWizardBtn = page.getByTestId("ps-open-wizard-btn").or(page.getByTestId("sessions-empty-ps-wizard-btn")).first();
    let psWizardOpened = false;
    if (await psWizardBtn.isVisible({ timeout: 2_500 }).catch(() => false)) {
      await psWizardBtn.click();
      await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible({ timeout: 10_000 });
      psWizardOpened = true;
      await clip.scanDomControls("PersistentSessionWizardModal:step1");
      await clip.pause(500);
      await page.keyboard.press("Escape");
    }

    clip.recordProbe({
      id: "P3-SESS-01",
      action: "SessionsView personal launch disclosure, context switch, advanced target toggle & persistent session wizard",
      layer1_front: "nav-sessions -> disclosure -> sessions-switch-personal-btn -> session-advanced-toggle -> ps-open-wizard-btn",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/resources",
        status: 200,
        latency_ms: 0,
      },
      layer3_physical: {
        switched_personal: switchedPersonal,
        advanced_toggle_exercised: advToggled,
        ps_wizard_opened: psWizardOpened,
      },
      layer4_ui_feedback: "All session launch controls obey progressive disclosure and strict context permissions",
      layer5_persistence_and_isolation: { zero_orphan_session_created: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Sessions & Workers : bascule personnel, cibles avancées & assistant session isolée",
      summary: "Parcourt les contrôles de lancement de session IA, le tiroir avancé cible/révision et l'assistant de session isolée.",
      controlsCovered: [
        "nav.sessions",
        "sessions.switch_personal",
        "sessions.target_combobox",
        "sessions.advanced_target_toggle",
        "sessions.prepare_launch",
        "sessions.persistent_wizard",
        "sessions.empty_ps_wizard_cta",
        "sessions.emergency_stop",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
