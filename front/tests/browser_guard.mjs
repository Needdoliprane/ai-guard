// Browser network guard and teardown helpers shared by Playwright qualification harnesses.
import assert from "node:assert/strict";

class Blocked extends Error {}

export async function installBrowserGuard(browserContext, origins, credentials = []) {
  const allowed = new Set(origins);
  const violations = [];
  let guardedPage;
  if (typeof browserContext.routeWebSocket !== "function")
    throw new Blocked("Playwright avec routeWebSocket est requis pour borner le réseau du test.");
  await browserContext.routeWebSocket("**/*", async (socket) => {
    violations.push({ reason: "websocket", method: "WS" });
    await socket.close();
  });
  await browserContext.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    let reason;
    let requestPage;
    let requestFrame;
    try {
      requestFrame = request.frame();
      requestPage = requestFrame.page();
    } catch { /* Worker sans page : refus. */ }
    if (!guardedPage || requestPage !== guardedPage) reason = "page";
    else if (requestFrame !== guardedPage.mainFrame()) reason = "frame";
    else if (!allowed.has(url.origin)) reason = "origin";
    else if (url.username || url.password) reason = "url-credentials";
    else if (credentials.filter(Boolean).some((token) =>
      [token, encodeURIComponent(token)].some((form) => request.url().includes(form))))
      reason = "token-in-url";
    else if (request.method() !== "GET") reason = "method";
    if (reason) {
      violations.push({ reason, method: request.method() });
      await route.abort("blockedbyclient");
    } else await route.continue();
  });
  return {
    violations,
    async preparePage(candidate) {
      if (guardedPage) throw new Error("Une seule page est autorisée dans le parcours live.");
      let session;
      try {
        session = await browserContext.newCDPSession(candidate);
        session.on("Fetch.requestPaused", async (event) => {
          try {
            if (event.responseStatusCode >= 300 && event.responseStatusCode < 400) {
              violations.push({ reason: "redirect", method: event.request.method });
              await session.send("Fetch.failRequest", {
                requestId: event.requestId, errorReason: "BlockedByClient",
              });
            } else await session.send("Fetch.continueRequest", { requestId: event.requestId });
          } catch {
            if (!event.responseErrorReason && !candidate.isClosed())
              violations.push({ reason: "interception-error", method: "CDP" });
          }
        });
        await session.send("Fetch.enable", { patterns: [{ urlPattern: "*", requestStage: "Response" }] });
      } catch {
        throw new Blocked("Interception des redirections Chromium indisponible ; parcours refusé.");
      }
      guardedPage = candidate;
    },
  };
}

export async function interruptBrowserTransport(browserContext, targetPage) {
  await browserContext.setOffline(true);
  const session = await browserContext.newCDPSession(targetPage);
  try {
    await session.send("Page.stopLoading");
  } finally {
    await session.detach();
  }
}

export async function closeBrowserResources(browserContext, browserInstance) {
  const failures = [];
  try { await browserContext?.close(); } catch (error) { failures.push(String(error?.message ?? error)); }
  try {
    await browserInstance?.close();
    assert.ok(!browserInstance?.isConnected(), "Le navigateur doit être fermé");
  } catch (error) { failures.push(String(error?.message ?? error)); }
  return failures;
}
