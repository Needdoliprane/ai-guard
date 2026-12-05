// Transport fixture for the owned dashboard. All HTTP statuses and frames come from the loopback dashboard.
import http from "node:http";
import { setTimeout as delay } from "node:timers/promises";

const streamPath = "/api/v1/human/stream";
const maxFrame = 256 * 1024;
function requireState(condition, code) { if (!condition) throw new Error(code); }
async function waitUntil(check, code) {
  const end = Date.now() + 35000;
  while (Date.now() < end) { if (check()) return; await delay(50); }
  throw new Error(code);
}

function observeStream(body, stream) {
  let pending = Buffer.alloc(0);
  body.on("data", bytes => {
    if (stream.invalid) return;
    if (pending.length + bytes.length > maxFrame) { stream.invalid = true; return; }
    pending = Buffer.concat([pending, bytes]);
    for (;;) {
      const boundary = /\r?\n\r?\n/.exec(pending.toString("latin1"));
      if (!boundary) return;
      const frame = pending.subarray(0, boundary.index).toString("utf8");
      const size = boundary.index + boundary[0].length;
      pending = pending.subarray(size);
      if (frame.startsWith(":")) {
        stream.heartbeatBytes ??= size;
      } else if (/^event:\s*human_audit\s*$/m.test(frame)) {
        const data = frame.split(/\r?\n/).filter(line => line.startsWith("data:")).map(line => line.slice(5).trimStart()).join("\n");
        try {
          const batch = JSON.parse(data);
          requireState(batch.view === "metadata" && Array.isArray(batch.items) && batch.items.length <= 100, "STREAM_METADATA_BATCH");
          for (const item of batch.items) {
            requireState(item.content === null && stream.events.length < 100, "STREAM_METADATA_ONLY");
            stream.events.push({ id: item.metadata.id, kind: item.metadata.kind, read_receipt: batch.read_receipt.audit_event_id });
          }
        } catch { stream.invalid = true; return; }
      }
    }
  });
}

export async function openStreamRelay(dashboard) {
  const origin = new URL(dashboard);
  requireState(origin.protocol === "http:" && origin.hostname === "127.0.0.1" && Number(origin.port) > 0, "RELAY_LOOPBACK_REQUIRED");
  const streams = [];
  let interrupt;
  const server = http.createServer((request, response) => {
    if (!["GET", "HEAD"].includes(request.method) || !request.url.startsWith("/") || request.url.startsWith("//")) { response.destroy(); return; }
    const url = URL.parse(request.url, origin);
    if (!url || url.origin !== origin.origin) { response.destroy(); return; }
    const upstream = http.request({ hostname: origin.hostname, port: origin.port, path: request.url, method: request.method,
      headers: { ...request.headers, host: origin.host }, agent: false }, body => {
      body.on("error", () => response.destroy());
      response.writeHead(body.statusCode, body.headers);
      if (url.pathname === streamPath) {
        // A live stream may wait for its first heartbeat. Ordinary responses send headers with their first bytes.
        response.flushHeaders();
        const stream = { status: body.statusCode, mime: body.headers["content-type"]?.split(";")[0],
          opened_ms: Date.now(), heartbeatBytes: null, events: [], invalid: false };
        streams.push(stream);
        if (streams.length === 1) interrupt = () => { response.destroy(); body.destroy(); upstream.destroy(); };
        observeStream(body, stream);
      }
      body.pipe(response);
    });
    response.on("close", () => upstream.destroy());
    upstream.on("error", () => response.destroy());
    request.pipe(upstream);
  });
  await new Promise((ok, fail) => { server.once("error", fail); server.listen(0, "127.0.0.1", ok); });
  return {
    origin: "http://127.0.0.1:" + server.address().port, streams,
    cut() {
      requireState(interrupt && streams.length === 1 && streams[0].heartbeatBytes, "RELAY_ESTABLISHED_REQUIRED");
      const cutMs = Date.now();
      interrupt(); interrupt = null;
      return cutMs;
    },
    async close() {
      const closed = new Promise(ok => server.close(ok));
      server.closeAllConnections();
      await closed;
    },
  };
}

export async function observeReconnect(context, page, relay, openJournal) {
  const net = await context.newCDPSession(page);
  const responses = [];
  const byRequest = new Map();
  try {
    await net.send("Network.enable");
    net.on("Network.responseReceived", ({ response, requestId }) => {
      if (new URL(response.url).pathname !== streamPath) return;
      const record = { status: response.status, mime: response.mimeType, bytes: 0, ended: false };
      responses.push(record); byRequest.set(requestId, record);
    });
    net.on("Network.dataReceived", ({ requestId, dataLength }) => {
      const record = byRequest.get(requestId);
      if (record) record.bytes += dataLength;
    });
    for (const event of ["Network.loadingFailed", "Network.loadingFinished"]) net.on(event, ({ requestId }) => {
      const record = byRequest.get(requestId); if (record) record.ended = true;
    });
    const body = await openJournal();
    async function heartbeat(index) {
      await waitUntil(() => relay.streams[index]?.heartbeatBytes && responses[index]?.bytes >= relay.streams[index].heartbeatBytes, "BROWSER_HEARTBEAT_MISSING");
      const server = relay.streams[index], browser = responses[index];
      requireState(!server.invalid && server.status === 200 && server.mime === "text/event-stream" &&
        browser.status === server.status && browser.mime === server.mime && !browser.ended, "ESTABLISHED_STREAM_REQUIRED");
      await page.locator('.sv-status [data-state="live"]').filter({ hasText: "Direct connecté" }).waitFor({ timeout: 8000 });
      return { status: browser.status, mime: browser.mime, heartbeat_bytes: server.heartbeatBytes, received_bytes: browser.bytes, opened_ms: server.opened_ms };
    }
    const first = await heartbeat(0);
    const cut_ms = relay.cut();
    await waitUntil(() => responses[0].ended, "BROWSER_CUT_NOT_OBSERVED");
    const second = await heartbeat(1);
    requireState(second.opened_ms >= cut_ms && responses.length === 2 && relay.streams.length === 2, "SSE_AUTOMATIC_RECONNECT_ORDER");
    return { body, proof: { first, cut_ms, second, reconnect_ms: second.opened_ms - cut_ms } };
  } finally { await net.detach(); }
}
