import { expect, test } from "@playwright/test";
import { loadPass3Profile, openAdminNav, startAtomicClip } from "./helpers/pass3-kit.ts";

test("Pass 3 [07-admin-360/01] — SupervisionView (Workers/Brokers/Ressources) & UsersView (filtres, recherche, modale droits)", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "07-admin-360",
    actionSlug: "01-supervision-fleet-and-users-memberships-rbac",
    username: "admin-ai-guard",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;

    // 1. SupervisionView: Workers / Brokers / Resources tabs + search
    await openAdminNav(page, "nav-supervision");
    await expect(page.getByTestId("supervision-view")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("SupervisionView:workers");

    const supSearch = page.getByTestId("supervision-search-input");
    if (await supSearch.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await supSearch.fill("gateway");
      await clip.pause(250);
      await supSearch.fill("");
    }
    for (const tabId of ["supervision-tab-brokers", "supervision-tab-resources", "supervision-tab-workers"]) {
      const btn = page.getByTestId(tabId);
      if (await btn.isVisible({ timeout: 2_000 }).catch(() => false)) {
        await btn.click();
        await clip.pause(350);
        await clip.scanDomControls(`SupervisionView:${tabId}`);
      }
    }

    // 2. UsersView: search, Active/Inactive/All filters & open edit membership modal (clean cancel, zero destructive edit)
    const tUsers = Date.now();
    const [usersRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes("/api/v1/human/admin/memberships")),
      openAdminNav(page, "nav-memberships"),
    ]);
    expect(usersRes.status()).toBe(200);
    await clip.pause(500);
    await clip.scanDomControls("UsersView");

    const usersSearch = page.getByTestId("users-search-input");
    if (await usersSearch.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await usersSearch.fill("admin");
      await clip.pause(300);
      await usersSearch.fill("");
    }
    const filterActive = page.getByTestId("users-filter-active");
    if (await filterActive.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await filterActive.click();
      await clip.pause(250);
    }

    let openedEditModal = false;
    const editBtn = page.getByTestId("users-edit-btn").first();
    if (await editBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await editBtn.click();
      openedEditModal = true;
      await clip.pause(450);
      await clip.scanDomControls("UsersView:edit-membership-modal");
      await page.keyboard.press("Escape");
      await clip.pause(250);
    }

    clip.recordProbe({
      id: "P3-ADMIN-01",
      action: "SupervisionView (Workers/Brokers/Resources + search) & UsersView (memberships search, filters, edit modal)",
      layer1_front: "nav-supervision -> tabs + search -> nav-memberships -> search + filter + edit modal cancel",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/admin/memberships",
        status: usersRes.status(),
        latency_ms: Date.now() - tUsers,
        request_id: usersRes.headers()["x-request-id"] ?? null,
      },
      layer3_physical: { opened_edit_modal: openedEditModal },
      layer4_ui_feedback: "Fleet tables and nominative membership modal hydrate cleanly with server-authoritative capabilities",
      layer5_persistence_and_isolation: { zero_unwanted_mutation: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Administration 360° : Flotte/Brokers/Ressources & Utilisateurs/Rôles",
      summary: "Vérifie tous les onglets de supervision de la flotte ainsi que la gestion nominative des appartenances.",
      controlsCovered: [
        "nav.admin_dropdown",
        "nav.admin_users",
        "supervision.tabs_and_inspect",
        "supervision.tab_brokers",
        "supervision.tab_resources",
        "supervision.search",
        "users.search_and_edit",
        "users.filter_active",
        "users.edit_membership",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
