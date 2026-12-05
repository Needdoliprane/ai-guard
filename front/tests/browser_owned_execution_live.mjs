// Exercises the installed dashboard through its personal and administration views.
// The private Full3 bench owns its Docker namespace and writes independently inspected engine facts.
import { exerciseConversationComposer } from "./owned_conversation_composer.mjs";
import { escapedInstruction, measureEscapedPost, messageScopeDigest } from "./owned_message_envelope.mjs";
import { assertUncertainDelivery } from "./owned_delivery_uncertain.mjs";
import { createHash } from "node:crypto";
import { mkdir, readFile, realpath, rename, stat, writeFile } from "node:fs/promises";
import { basename, join, relative, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const check = (v, code) => { if (!v) throw new Error(code); };
const uuid = (v) => typeof v === "string" && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const key = (page, k) => page.locator('[data-focus-key="' + k + '"]');
const sizeMatrix = [[1440, 900], [1024, 768], [375, 812], [320, 568], [667, 375]];
const report = { steps: {}, captures: [], requests: [], geometry: [] };
let step = "preflight";
let browser;
let dir;

async function json(name) {
  return JSON.parse(await readFile(join(dir, name + ".json"), "utf8"));
}
async function retainedJson(name) {
  try { return await json(name); }
  catch (error) { if (error.code !== "ENOENT") throw error; return null; }
}
async function publish(name, value) {
  const temp = join(dir, name + ".tmp");
  await writeFile(temp, JSON.stringify(value, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  await rename(temp, join(dir, name + ".json"));
}
async function waitMarker(name, limitMs) {
  const end = Date.now() + limitMs;
  while (Date.now() < end) {
    try { return await json(name); } catch (e) { if (e.code !== "ENOENT") throw e; }
    await sleep(600);
  }
  throw new Error("ENGINE_MARKER_TIMEOUT");
}
// Other hardware qualifications may briefly reserve the same engine for a
// measured load window. Existing workers continue under their own deadlines.
async function waitForLaunchWindow() {
  const marker = process.env.C4_START_GATE;
  if (!marker) return;
  const end = Date.now() + 300000;
  do {
    try { await stat(marker); } catch (error) { if (error.code === "ENOENT") return; throw error; }
    await sleep(500);
  } while (Date.now() < end);
  throw new Error("START_WINDOW_UNAVAILABLE");
}

async function record(name, act) {
  step = name;
  const facts = await act();
  report.steps[name] = facts;
  await publish("browser-report", report);
  process.stdout.write("Observed " + name + "\n");
  return facts;
}
async function observedResponse(page, path, inspectRequest) {
  const req = await page.waitForRequest(r => new URL(r.url()).pathname === "/api/v1/human/" + path);
  if (inspectRequest) await inspectRequest(req);
  const response = await req.response();
  check(response, req.failure()?.errorText === "net::ERR_ABORTED" ? "PRODUCT_REQUEST_ABORTED" : "PRODUCT_REQUEST_FAILED");
  let body;
  try { body = await response.json(); }
  catch (error) {
    throw new Error(error instanceof SyntaxError ? "PRODUCT_INVALID_JSON" : "PRODUCT_RESPONSE_BODY_UNAVAILABLE");
  }
  if (response.status() !== 200) {
    const code = body.error?.code;
    throw new Error("HTTP_" + response.status() + (typeof code === "string" && /^[a-z_]+$/.test(code) ? "_" + code.toUpperCase() : ""));
  }
  return body;
}
async function wire(page, path, act, inspectRequest) {
  try {
    const [body] = await Promise.all([observedResponse(page, path, inspectRequest), act()]);
    return body;
  } catch (error) {
    // A background channel refresh can be superseded after its HTTP headers.
    // Only the read button can be retried, and its next result is authoritative.
    if (!/^owned\/sessions\/[0-9a-f-]{36}\/conversation$/.test(path) ||
      !["PRODUCT_REQUEST_ABORTED", "PRODUCT_RESPONSE_BODY_UNAVAILABLE"].includes(error.message)) throw error;
    report.channel_read_retries ??= [];
    report.channel_read_retries.push({ path, reason: error.message });
    const refresh = key(page, "sc-refresh");
    await refresh.waitFor({ state: "visible" });
    const [body] = await Promise.all([observedResponse(page, path), refresh.click()]);
    return body;
  }
}
async function nav(page, view) {
  const picker = page.getByRole("combobox", { name: "Changer de page" });
  if (await picker.isVisible()) {
    await picker.selectOption(view);
    await page.getByRole("button", { name: "Ouvrir la page sélectionnée" }).click();
  } else {
    await key(page, "human-nav-" + view).click();
  }
}
async function snap(page, name, anchor) {
  await anchor.waitFor({ state: "visible" });
  await anchor.scrollIntoViewIfNeeded();
  const png = await page.screenshot({ animations: "disabled" });
  await writeFile(join(dir, "captures", name + ".png"), png, { mode: 0o600 });
  report.captures.push({ name, sha256: sha256(png) });
}
async function matrix(page, name, anchor) {
  for (const theme of ["light", "dark"]) {
    await page.setViewportSize({ width: 1440, height: 900 });
    if (await page.locator("html").getAttribute("data-theme") !== theme) {
      await page.getByRole("button", { name: theme === "dark" ? "Activer le thème sombre" : "Activer le thème clair", exact: true }).click();
    }
    for (const [width, height] of sizeMatrix) {
      await page.setViewportSize({ width, height });
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      check(overflow <= 1, "HORIZONTAL_OVERFLOW");
      await snap(page, name + "-" + theme + "-" + width, anchor);
      report.geometry.push({ name, width, height, theme, overflow });
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
}
async function signIn(ready, mode) {
  const origin = new URL(ready.dashboard_url);
  check(origin.protocol === "http:" && origin.hostname === "127.0.0.1" && !origin.username && !origin.password, "NONLOCAL_DASHBOARD");
  const file = await realpath(ready.credential_file);
  const fileStat = await stat(file);
  check(resolve(file) === resolve(ready.credential_file) && !relative(dir, file).startsWith("..") &&
    basename(file) !== ".env" && fileStat.isFile() && fileStat.size <= 128 &&
    (fileStat.mode & 0o077) === 0 && fileStat.uid === process.getuid(), "INVALID_PRIVATE_FILE");
  const token = (await readFile(file, "utf8")).trim();
  check(/^aigh1_[0-9a-f]{64}$/.test(token), "INVALID_PERSONAL_ADMISSION");
  const ctx = await browser.newContext({ locale: "fr-FR", reducedMotion: "reduce", viewport: { width: 1440, height: 900 }, serviceWorkers: "block" });
  await ctx.route("**/*", route => new URL(route.request().url()).origin === origin.origin ? route.continue() : route.abort());
  const page = await ctx.newPage();
  page.setDefaultTimeout(45000);
  if (report.message_case === "escaped_8192") {
    page.on("request", request => {
      if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/human/owned/sessions/messages")
        report.message_post_attempts++;
    });
  }
  page.on("response", r => {
    const p = new URL(r.url()).pathname;
    if (p.startsWith("/api/v1/human/") && report.requests.length < 400) report.requests.push({ path: p, status: r.status() });
  });
  const [asset] = await Promise.all([page.waitForResponse(r => /^\/assets\/index-[\w-]+\.js$/.test(new URL(r.url()).pathname) && r.status() === 200), page.goto(origin.origin)]);
  const hash = sha256(await asset.body());
  check(!report.bundle || report.bundle === hash, "BUNDLE_CHANGED");
  report.bundle = hash;
  await page.getByLabel("Jeton d’accès personnel").fill(token);
  const identity = await wire(page, "identity", () => page.getByRole("button", { name: "Ouvrir mon espace" }).click());
  check(identity.contexts.some(c => c.mode === mode), "MISSING_CONTEXT");
  const label = mode === "personal" ? /^Ouvrir personnel ·/ : /^Ouvrir administration ·/;
  await page.getByRole("button", { name: label }).first().click();
  await key(page, "human-nav-resources").waitFor({ state: "visible" });
  return page;
}

async function launch(ready, page, index) {
  const path = "owned/sessions/targets";
  let list = await wire(page, path, () => nav(page, "sessions"));
  const candidate = result => {
    check(Array.isArray(result?.items) && uuid(result.read_receipt?.audit_event_id), "UNREADABLE_TARGET_PAGE");
    const target = result.items.find(i => i.launch_target_id === ready.launch_target_id && i.display_name === ready.display_name);
    check(target, "TARGET_UNAVAILABLE");
    return target;
  };
  let target = candidate(list);
  if (ready.mode !== "batch") {
    const end = Date.now() + 90000;
    while ((!target.conversation || target.conversation_unavailable) && Date.now() < end) {
      await sleep(2500);
      list = await wire(page, path, () => key(page, "sl-target-reread").click());
      target = candidate(list);
    }
    check(target.conversation?.profile === "broker_execution_owned_v2" &&
      target.conversation.protocol === "deterministic_peer_v1" && target.conversation.client_revision === "1" &&
      !target.conversation_unavailable, "CONVERSATION_NOT_NEGOTIATED");
  }
  await key(page, "sl-target-choice").selectOption({ value: target.launch_target_id });
  if (ready.mode !== "batch") await key(page, "sl-conversation-mode").check();
  await writeFile(join(dir, "prepare-intent-" + index), target.launch_target_id, { mode: 0o600, flag: "wx" });
  const prep = await wire(page, "owned/sessions/prepare", () => key(page, "sl-prepare").click());
  check(uuid(prep.operation_id) && prep.launch_target_id === target.launch_target_id, "WRONG_PREPARATION");
  await publish("preparation" + index, { operation_id: prep.operation_id, audit_seq: prep.audit_seq });
  const result = await wire(page, "owned/sessions/launch", () => key(page, "sl-launch").click());
  check(uuid(result.operation_id) && uuid(result.session_id), "WRONG_LAUNCH");
  const facts = { session_id: result.session_id, operation_id: result.operation_id, audit_seq: result.audit_seq, target: target.launch_target_id, prepare_audit_seq: prep.audit_seq };
  await publish("launch" + index, facts);
  return facts;
}

async function workerState(page, session, state, firstRead, deadline) {
  let first = firstRead;
  while (Date.now() < deadline) {
    const enter = first;
    first = false;
    let result;
    try {
      result = await wire(page, "workers", () => enter ? nav(page, "workers") : key(page, "human-refresh").click());
    } catch (error) {
      // Only a named GET is retried. The browser may abort its 15 s read
      // while a debug gateway is verifying the next durable transition.
      if (!["PRODUCT_REQUEST_ABORTED", "PRODUCT_RESPONSE_BODY_UNAVAILABLE"].includes(error.message) &&
        !error.message.startsWith("HTTP_503_")) throw error;
      report.worker_read_retries ??= [];
      report.worker_read_retries.push({ session, state, reason: error.message });
      await sleep(1000);
      continue;
    }
    const matches = result.items.filter(w => w.session_id === session);
    check(matches.length <= 1, "AMBIGUOUS_SESSION_WORKERS");
    const worker = matches[0];
    if (worker?.state === state) {
      check(uuid(worker.attempt_id) && uuid(worker.worker_id) && uuid(result.read_receipt.audit_event_id), "WORKER_IDENTITY");
      return { session_id: session, worker_id: worker.worker_id, attempt_id: worker.attempt_id, revision: worker.revision,
        state, quota_held: worker.quota_held, receipt: result.read_receipt.audit_event_id };
    }
    await sleep(3000);
  }
  throw new Error("WORKER_STATE_TIMEOUT");
}

function launchChannelButton(page) {
  return page.locator(".sl-card").filter({ has: key(page, "sl-launch-receipt") })
    .getByRole("button", { name: "Consulter le canal", exact: true });
}

async function readChannel(page, sessionId) {
  if (!await key(page, "ss-open-" + sessionId).isVisible()) {
    const link = key(page, "resource-conversation-" + sessionId);
    if (!await link.isVisible()) {
      const current = page.locator('.human-tab[aria-current="page"]');
      const action = await current.getAttribute("value") === "resources" ? () => key(page, "human-refresh").click() : () => nav(page, "resources");
      const resources = await wire(page, "resources", action);
      check(resources.items.some(i => i.resource.resource_id === sessionId), "CHANNEL_RESOURCE_MISSING");
    }
    return wire(page, "owned/sessions/" + sessionId + "/conversation", () => link.click());
  }
  const path = "owned/sessions/" + sessionId + "/conversation";
  return wire(page, path, () => launchChannelButton(page).click());
}
async function converse(page, sessionId, mode) {
  const path = "owned/sessions/" + sessionId + "/conversation";
  let channel = await readChannel(page, sessionId);
  const escaped = report.message_case === "escaped_8192";
  const envelopeFile = "message-envelope-" + sessionId;
  const intentFile = join(dir, "message-intent-" + sessionId);
  let retained = false;
  try { await stat(intentFile); retained = true; } catch (error) { if (error.code !== "ENOENT") throw error; }
  let send;
  if (retained) {
    // A previous Chromium process may have lost the response after posting.
    // The following branch only reads; a missing receipt must stay unknown.
    const all = channel.messages ?? [];
    check(!channel.messages_truncated && all.length === 1 && all[0].steps[0]?.state === "queued" &&
      uuid(all[0].operation_id), "MESSAGE_QUEUE_RECEIPT_REQUIRED");
    send = { session_id: sessionId, operation_id: all[0].operation_id, audit_seq: all[0].steps[0].audit_seq };
  } else {
    for (let n = 0; channel.status !== "active" && n < 18; n++) {
      await sleep(1600);
      channel = await wire(page, path, () => key(page, "sc-refresh").click());
    }
    check(channel.status === "active" && channel.session_id === sessionId && channel.protocol === "deterministic_peer_v1", "NO_AUTHENTICATED_CHANNEL");
    await key(page, "sc-select").click();
    const input = key(page, "sm-content");
    if (mode === "conversation") report.composer = await exerciseConversationComposer({ page, input, snap });
    const instruction = escaped ? escapedInstruction : "Confirme la réception.";
    if (escaped) {
      await snap(page, "canal-actif", input);
      await input.focus();
      await page.keyboard.insertText(instruction);
    } else await input.pressSequentially(instruction, { delay: 8 });
    const expectedBytes = Buffer.byteLength(instruction);
    check(await input.evaluate((el, bytes) => el === document.activeElement && el.selectionStart === el.value.length &&
      el.selectionEnd === el.value.length && new TextEncoder().encode(el.value).length === bytes, expectedBytes), "INPUT_FOCUS_OR_BYTES");
    check(await input.inputValue() === instruction &&
      await page.locator("#sm-content-count").textContent() === `${expectedBytes} / 8192 octets`, "INPUT_OR_VISIBLE_COUNT_CHANGED");
    if (!escaped) await snap(page, "canal-actif", input);
    await writeFile(intentFile, String(channel.input_epoch), { mode: 0o600, flag: "wx" });
    const sendButton = key(page, "sm-send");
    if (mode === "conversation") {
      for (let n = 0; n < 6 && !await sendButton.evaluate(el => el === document.activeElement); n++)
        await page.keyboard.press("Tab");
      check(await sendButton.evaluate(el => el === document.activeElement), "SEND_UNREACHABLE_FROM_COMPOSER");
    }
    const inspect = escaped ? async request => {
      check(request.method() === "POST", "MESSAGE_POST_REQUIRED");
      const measurements = measureEscapedPost(request.postDataBuffer(), sessionId, channel.input_epoch);
      await publish(envelopeFile, measurements);
    } : undefined;
    send = await wire(page, "owned/sessions/messages", () => mode === "conversation" ? page.keyboard.press("Enter") : sendButton.click(), inspect);
    if (escaped) {
      const measurements = await json(envelopeFile);
      check(send.input_epoch === channel.input_epoch && send.content_hash === measurements.expected_receipt_content_hash,
        "QUEUE_RECEIPT_CONTENT_OR_EPOCH_CHANGED");
      await publish(envelopeFile, { ...measurements, receipt_content_hash: send.content_hash });
    }
    check(uuid(send.operation_id) && send.session_id === sessionId, "WRONG_QUEUE_RECEIPT");
    if (mode === "conversation") {
      await key(page, "sm-receipt-title").waitFor({ state: "visible" });
      report.focus_after_queue = await page.evaluate(async () => {
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        const active = document.activeElement;
        return { tag: active?.localName ?? null, control: active?.getAttribute("data-focus-key") ?? null };
      });
      check(report.focus_after_queue.tag === "h3" && report.focus_after_queue.control === "sm-receipt-title", "KEYBOARD_FOCUS_LOST_AFTER_QUEUE");
    }
  }
  if (escaped) {
    const measurements = await retainedJson(envelopeFile);
    check(measurements?.content_utf8_bytes === 8192 && measurements.json_bytes > 16 * 1024 &&
      measurements.scope_sha256 === messageScopeDigest(sessionId, channel.input_epoch, send.operation_id) &&
      measurements.receipt_content_hash === measurements.expected_receipt_content_hash, "ORIGINAL_ENVELOPE_RECEIPT_REQUIRED");
    report.message_envelope = measurements;
  }
  if (mode === "uncertain") {
    const result = await assertUncertainDelivery({ page, operationId: send.operation_id,
      refresh: () => wire(page, path, () => key(page, "sc-refresh").click()), capture: matrix });
    return { session_id: sessionId, queue_audit_seq: send.audit_seq, ...result };
  }
  const row = page.locator('[data-conversation-message="' + send.operation_id + '"]');
  for (let n = 0; n < 28; n++) {
    if (await row.locator('[data-delivery-state="turn_result"]').isVisible()) break;
    await sleep(1200);
    await wire(page, path, () => key(page, "sc-refresh").click());
  }
  const finalChannel = await wire(page, path, () => key(page, "sc-refresh").click());
  const message = finalChannel.messages?.find(m => m.operation_id === send.operation_id);
  check(finalChannel.session_id === sessionId && message?.input_epoch === channel.input_epoch, "MESSAGE_SCOPE_CHANGED");
  if (escaped) check(!finalChannel.messages_truncated && finalChannel.messages.length === 1 &&
    report.message_post_attempts === 1, "EXPECTED_ONE_MESSAGE_POST");
  const required = ["queued", "emission_authorized", "transmitted", "acknowledged", "turn_result"];
  const steps = message.steps.map(s => ({ state: s.state, audit_seq: s.audit_seq }));
  check(steps.length === required.length && steps.every((s, i) => s.state === required[i] &&
    Number.isSafeInteger(s.audit_seq) && s.audit_seq > (i ? steps[i-1].audit_seq : 0)) &&
    steps[0].audit_seq === send.audit_seq, "INCOMPLETE_TIMELINE");
  for (const point of steps) {
    await row.locator('[data-delivery-state="' + point.state + '"]').getByText("Reçu " + point.audit_seq, { exact: true }).waitFor();
  }
  await matrix(page, "conversation", row.locator('[data-delivery-state="turn_result"]'));
  return { session_id: sessionId, epoch: channel.input_epoch, protocol: channel.protocol, operation_id: send.operation_id,
    queue_audit_seq: send.audit_seq, steps };

}
async function stop(page, sessionId, index) {
  const retained = await retainedJson("stop" + index);
  if (retained) {
    check(retained.session_id === sessionId && uuid(retained.operation_id), "DIFFERENT_STOP_RECEIPT");
    return retained;
  }
  check(!await retainedJson("stop-intent-" + index), "STOP_REQUIRES_RECEIPT_LOOKUP");
  const button = key(page, "ss-open-" + sessionId);
  if (!await button.isVisible()) {
    const listed = await wire(page, "resources", () => nav(page, "resources"));
    check(listed.items.some(e => e.resource.resource_id === sessionId), "STOP_RESOURCE_MISSING");
    const row = page.locator(".human-resource-row").filter({ hasText: sessionId }).first();
    await wire(page, "events", () => row.getByRole("button", { name: "Métadonnées", exact: true }).click());
  }
  await button.click();
  await writeFile(join(dir, "stop-intent-" + index + ".json"), JSON.stringify({ session_id: sessionId }), { flag: "wx", mode: 0o600 });
  const receipt = await wire(page, "owned/sessions/" + sessionId + "/stop",
    () => page.getByRole("button", { name: "Confirmer l’arrêt", exact: true }).click());
  check(receipt.session_id === sessionId && uuid(receipt.operation_id), "WRONG_STOP");
  const facts = { session_id: sessionId, operation_id: receipt.operation_id, audit_seq: receipt.audit_seq };
  await publish("stop" + index, facts);
  await snap(page, "stop-" + index, key(page, "ss-receipt-title"));
  return facts;
}

async function main() {
  check(process.env.C4_STATE_DIR && process.env.C4_CHROMIUM && process.env.C4_PLAYWRIGHT_MODULE, "BENCH_CONFIG_REQUIRED");
  dir = await realpath(process.env.C4_STATE_DIR);
  check(((await stat(dir)).mode & 0o077) === 0 && process.env.TMPDIR, "PRIVATE_TMP_REQUIRED");
  const ready = await json("ready");
  check(["conversation", "batch", "uncertain"].includes(ready.mode), "UNKNOWN_MODE");
  const messageCase = process.env.C4_MESSAGE_CASE ?? "short";
  check(messageCase === "short" || (messageCase === "escaped_8192" && ready.mode === "conversation"), "UNKNOWN_MESSAGE_CASE");
  const resume = process.env.C4_RESUME === "1";
  if (resume) {
    const retained = await json("browser-report");
    check(retained.mode === ready.mode && (retained.message_case ?? "short") === messageCase &&
      retained.verdict !== "PASS", "WRONG_RESUME_SITE");
    Object.assign(report, retained);
    delete report.failure;
    delete report.verdict;
  }
  report.mode = ready.mode;
  report.message_case = messageCase;
  if (messageCase === "escaped_8192") report.message_post_attempts ??= 0;
  await mkdir(join(dir, "captures"), { mode: 0o700, recursive: true });
  const { chromium } = await import(pathToFileURL(await realpath(process.env.C4_PLAYWRIGHT_MODULE)));
  browser = await chromium.launch({ executablePath: process.env.C4_CHROMIUM, chromiumSandbox: true, headless: true,
    args: ["--disable-background-networking", "--disable-component-update", "--disable-sync"] });
  report.chromium = browser.version();
  for (const index of ready.mode === "uncertain" ? [1] : [1, 2]) {
    step = "login_" + index;
    if (resume && report.steps["allocation_" + index]) continue;
    if (!report.steps["launch_" + index]) await waitForLaunchWindow();
    let page = await signIn(ready, "personal");
    const launchFacts = report.steps["launch_" + index] || await record("launch_" + index, async () => {
      const receipt = await retainedJson("launch" + index);
      if (receipt) {
        check(uuid(receipt.operation_id) && uuid(receipt.session_id) && receipt.target === ready.launch_target_id, "DIFFERENT_LAUNCH_RECEIPT");
        return receipt;
      }
      check(!await retainedJson("preparation" + index), "LAUNCH_REQUIRES_RECEIPT_LOOKUP");
      return launch(ready, page, index);
    });
    const { session_id: session } = launchFacts;
    if (index === 2) check(report.steps.launch_1.session_id !== session, "SECOND_SESSION_REUSED");
    if (ready.mode === "conversation" && index === 1 && !resume) {
      await record("initial_channel", async () => {
        const c = await wire(page, "owned/sessions/" + session + "/conversation",
          () => launchChannelButton(page).click());
        check(c.session_id === session && ["prepared", "active"].includes(c.status) && (c.messages ?? []).length === 0, "INITIAL_CHANNEL_SCOPE");
        if (c.status === "prepared") {
          const label = page.getByText("Préparé · envoi indisponible", { exact: true }).first();
          await label.waitFor({ state: "visible" });
          check(!await key(page, "sc-select").isVisible() && !await key(page, "sm-send").isVisible(), "PREPARED_CHANNEL_ALLOWS_INPUT");
          await snap(page, "attente-liaison", label);
        }
        return { session, input_epoch: c.input_epoch, status: c.status };
      });
      // Keep the idle dashboard from polling throughout native preparation.
      await page.context().close();
      page = null;
    }
    const engine = report.steps["engine_" + index] || await record("engine_" + index, async () => {
      const observed = await waitMarker("engine-live" + index, 600000);
      check(observed.state === "running" && observed.session === session && observed.network === "none" && observed.rootfs_read_only &&
        observed.privileged === false && observed.user === "1000:1000", "RUNTIME_MISMATCH");
      return { session, id: observed.id, operation: observed.operation, network: observed.network, image_id: observed.image_id };
    });
    let admin;
    if (!report.steps["running_" + index]) admin = await signIn(ready, "administration");
    const worker = report.steps["running_" + index] || await record("running_" + index, () => workerState(admin, session, "running", true, Date.now() + 120000));
    check(worker.quota_held && (index === 1 || worker.worker_id !== report.steps.running_1.worker_id), "RUNNING_QUOTA_OR_WORKER");
    if (!resume || !report.steps["stop_" + index]) {
      if (admin) {
        await snap(admin, "running-" + index, admin.getByText(worker.worker_id, { exact: true }).first());
        await page?.context().close();
        page = await signIn(ready, "personal");
      }
      if (ready.mode !== "batch" && index === 1 && !report.steps.conversation) {
        await record("conversation", () => converse(page, session, ready.mode));
      }
      if (ready.mode !== "uncertain") await record("stop_" + index, () => stop(page, session, index));
    }
    if (ready.mode === "conversation" && index === 1) {
      await record("closed_epoch", async () => {
        let c;
        if (await key(page, "sc-refresh").isVisible()) c = await wire(page, "owned/sessions/" + session + "/conversation", () => key(page, "sc-refresh").click());
        else c = await readChannel(page, session);
        check(c.session_id === session && c.status === "closed" && c.closed_reason === "stop" &&
          c.input_epoch === report.steps.conversation.epoch, "EPOCH_OPEN_AFTER_STOP");
        const previous = report.steps.conversation;
        const message = c.messages.find(m => m.operation_id === previous.operation_id);
        check(message?.closed_reason === "stop" && message.input_epoch === previous.epoch &&
          message.steps.length === previous.steps.length &&
          message.steps.every((entry, i) => entry.state === previous.steps[i].state && entry.audit_seq === previous.steps[i].audit_seq),
          "STOP_CHANGED_PRIOR_MESSAGE");
        const label = page.getByText("Fermé", { exact: true }).first();
        await label.waitFor({ state: "visible" });
        check(!await key(page, "sc-select").isVisible() && !await key(page, "sm-send").isVisible(), "CLOSED_CHANNEL_ALLOWS_INPUT");
        await snap(page, "epoque-fermee", label);
        return { session, epoch: c.input_epoch, status: c.status, closed_reason: c.closed_reason, operation_id: message.operation_id, send_available: false };
      });
    }
    await record("exit_" + index, async () => {
      const observed = await waitMarker("engine-exit" + index, 120000);
      const oneStart = observed.restart_count === 0 || (observed.source === "docker_start_and_die_events" && observed.starts_observed === 1);
      check(observed.id === engine.id && observed.session === session && observed.exit === (ready.mode === "uncertain" ? 0 : 137) && oneStart, "WRONG_ENGINE_EXIT");
      return observed;
    });
    await admin?.context().close();
    admin = await signIn(ready, "administration");
    const final = await record("terminal_" + index, () => workerState(admin, session, "terminal", true, Date.now() + 300000));
    check(worker.worker_id === final.worker_id && worker.attempt_id === final.attempt_id && !final.quota_held, "TERMINAL_ATTEMPT_OR_QUOTA");
    await snap(admin, "terminal-" + index, admin.getByText(final.worker_id, { exact: true }).first());
    await record("allocation_" + index, async () => {
      const [quota, usage] = await Promise.all([observedResponse(admin, "admin/quota"), observedResponse(admin, "admin/usage"), nav(admin, "usage")]);
      const rows = usage.items.filter(i => i.worker_id === worker.worker_id && i.attempt_id === worker.attempt_id);
      check(quota.quota.held_workers === "0" && rows.length === 1 && rows[0].billable === false && BigInt(rows[0].duration_ns) > 0n, "UNSETTLED_ALLOCATION");
      const meter = admin.locator(".ov-quota-meter").first().locator("strong");
      await meter.waitFor({ state: "visible" });
      check(/^0(?:\s|$)/.test(await meter.innerText()), "RENDERED_QUOTA");
      await snap(admin, "quota-" + index, meter);
      const allocationRow = admin.locator('tr[data-attempt-id="' + worker.attempt_id + '"]');
      await snap(admin, "allocation-" + index, allocationRow);
      return { session, worker_id: worker.worker_id, attempt_id: worker.attempt_id, held_workers: quota.quota.held_workers,
        billable: rows[0].billable, duration_ns: rows[0].duration_ns, quota_receipt: quota.read_receipt.audit_event_id, usage_receipt: usage.read_receipt.audit_event_id };
    });
    await page.context().close();
    await admin.context().close();
  }
  if (messageCase === "escaped_8192") check(report.message_post_attempts === 1, "EXPECTED_ONE_MESSAGE_POST");
  report.verdict = "PASS";
  if (process.env.C4_KEEP_SERVICES !== "1")
    await writeFile(join(dir, "browser-done"), "", { mode: 0o600, flag: "wx" });
}

try {
  await main();
} catch (error) {
  // Playwright's diagnostics can quote a form value. Keep only a closed code.
  report.verdict = "INCOMPLETE";
  const at = error.stack?.match(/browser_owned_execution_live\.mjs:(\d+):(\d+)/);
  report.failure = { step, line: at ? Number(at[1]) : null, code: /^[A-Z0-9_]{2,100}$/.test(error.message) ? error.message : error.name === "TimeoutError" ? "BROWSER_TIMEOUT" : "BENCH_ERROR" };
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  if (dir) await publish("browser-report", report);
  process.stdout.write(JSON.stringify({ verdict: report.verdict, failure: report.failure }) + "\n");
}
