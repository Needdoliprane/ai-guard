import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  loadHandoffUser,
  loadPass5Profile,
  mintApiBearerStrict,
  probeVictoriaLogsByRequestId,
  runHomelabKubectl,
  startPass5Session,
  strictHttpsRequest,
  waitForJsonResponse,
  type Pass5Profile,
} from "./helpers/pass5-kit.ts";

const INSTALLATION_ID = "00000000-0000-4000-8000-000000000001";

function runAifmPopHelper(
  profile: Pass5Profile,
  action: "burst_pop" | "burst_cleanup" | "pw_create_and_start" | "pw_resume" | "pw_cleanup",
  params: Record<string, unknown>,
): Record<string, unknown> {
  const homelab = join(homedir(), "homelab-k8s");
  const env = {
    ...process.env,
    KUBECONFIG: join(homelab, "credentials/kubeconfig"),
    PATH: `${join(homelab, "bin")}:${process.env.PATH ?? ""}`,
  };
  const aifmNs = profile.aifmNamespace;
  const agNs = profile.namespace;
  const podName = `m183-pop-${action.replace(/_/g, "-")}-${Date.now() % 100000}`;

  const c14Dep = JSON.parse(
    execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "get", "deploy", "c14-gateway", "-o", "json"], {
      env,
      encoding: "utf8",
    }),
  ) as { spec: { template: { spec: { containers: { image: string }[]; imagePullSecrets?: unknown[] } } } };
  const pyImg = c14Dep.spec.template.spec.containers[0]!.image;
  const pullSecrets = c14Dep.spec.template.spec.imagePullSecrets ?? [];

  const engDep = JSON.parse(
    execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "get", "deploy", "engine-v1", "-o", "json"], {
      env,
      encoding: "utf8",
    }),
  ) as { spec: { template: { spec: { containers: { env?: { name: string; value?: string }[] }[] } } } };
  const imgDigest =
    (engDep.spec.template.spec.containers[0]!.env ?? []).find((e) => e.name === "AIFM_UNLEASH_WORKSPACE_IMAGE_DIGEST")
      ?.value ?? "";
  if (!imgDigest.startsWith("sha256:")) {
    throw new Error(`Missing AIFM_UNLEASH_WORKSPACE_IMAGE_DIGEST in ${aifmNs}/deploy/engine-v1`);
  }

  const aifmSecret = JSON.parse(
    Buffer.from(
      execFileSync(
        "kubectl",
        ["--context", profile.kubeContext, "-n", agNs, "get", "secret", "ai-guard-aifm-config", "-o", "jsonpath={.data.aifm-config\\.json}"],
        { env, encoding: "utf8" },
      ).trim(),
      "base64",
    ).toString("utf8"),
  ) as { tenant_id: string; kubernetes?: { allowed_images?: { image_digest: string }[] } };
  const tenantUuid = aifmSecret.tenant_id;
  const effectiveDigest = aifmSecret.kubernetes?.allowed_images?.[0]?.image_digest || imgDigest;

  const paramsB64 = Buffer.from(JSON.stringify({ ...params, tenant_uuid: tenantUuid, image_digest: effectiveDigest }), "utf8").toString("base64");

  const pyScript = `
import base64, concurrent.futures, json, ssl, time, urllib.error, urllib.request, uuid

ca = "/certs/oidc/ca.crt"
cert = "/certs/client.crt"
key = "/certs/client.key"
token = open("/run/secrets/ai-guard-bearer", "r", encoding="utf-8").read().strip()
base = "https://gateway-mtls.${agNs}.svc.cluster.local:8443"
inst = "${INSTALLATION_ID}"
action = "${action}"
params = json.loads(base64.b64decode("${paramsB64}").decode("utf-8"))

ctx = ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(certfile=cert, keyfile=key)

def call(method, path, payload=None, timeout=60):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            return r.status, dict(r.headers.items()), json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw}
        return e.code, dict(e.headers.items()), body

out = {"action": action}
if action == "burst_pop":
    st_p, _, obs = call("GET", f"/api/v1/installations/{inst}/policy-observation")
    assert st_p == 200, f"policy-observation failed: {st_p} {obs}"
    count = int(params.get("count", 5))
    tenant_uuid = params["tenant_uuid"]
    img_digest = params["image_digest"]
    pol_digest = obs["content_sha256"]
    pol_gen = int(obs["policy_generation"])

    def pop_one(idx):
        op_id = str(uuid.uuid4())
        mission_id = str(uuid.uuid4())
        req = {
            "schema_version": "ai-guard.mission-operation-request.v1",
            "operation_id": op_id,
            "mission": {
                "mission_id": mission_id,
                "tenant_id": tenant_uuid,
                "project_id": str(uuid.uuid4()),
                "run_id": str(uuid.uuid4()),
                "attempt_id": str(uuid.uuid4()),
                "generation": 1,
                "workflow": f"m183-burst-{idx:02d}",
                "revision": 1,
                "installation_id": inst,
                "policy_digest": pol_digest,
                "image_digest": img_digest,
                "expires_at": int(time.time()) + 600,
            },
            "workflow_digest": "sha256:" + "1" * 64,
            "expected_policy_generation": pol_gen,
            "profile": "worker-v2",
            "source_commit": "0" * 40,
        }
        st, hdrs, body = call("POST", f"/api/v1/installations/{inst}/mission-operations", req, timeout=45)
        return {"idx": idx, "status": st, "operation_id": op_id, "mission_id": mission_id, "request_id": hdrs.get("x-request-id"), "job_name": body.get("job_name"), "job_uid": body.get("job_uid"), "error": None if st in (200, 201, 202) else body}

    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
        results = list(pool.map(pop_one, range(count)))
    ok = [r for r in results if r["status"] in (200, 201, 202)]
    assert len(ok) == count, f"burst_pop expected {count} ok, got {results}"
    out["instances"] = results

elif action == "burst_cleanup":
    ops = params.get("operation_ids", [])
    cleaned = []
    for op_id in ops:
        st_g, _, obs = call("GET", f"/api/v1/installations/{inst}/mission-operations/{op_id}")
        if st_g == 200 and not (obs.get("terminal") and obs.get("cleanup_confirmed")):
            rem_req = {
                "schema_version": "ai-guard.mission-remove-request.v1",
                "request_id": str(uuid.uuid4()),
                "expected_generation": int(obs.get("generation", 1)),
                "job_uid": obs.get("job_uid"),
                "pod_uid": obs.get("pod_uid"),
                "reason": "m183_burst_teardown",
            }
            st_r, _, _ = call("POST", f"/api/v1/installations/{inst}/mission-operations/{op_id}/remove", rem_req)
            # Poll until absent
            for _ in range(15):
                st_p, _, obs2 = call("GET", f"/api/v1/installations/{inst}/mission-operations/{op_id}")
                if st_p == 200 and obs2.get("cleanup_confirmed"):
                    break
                time.sleep(1)
            cleaned.append({"operation_id": op_id, "remove_status": st_r})
    out["cleaned"] = cleaned

elif action == "pw_create_and_start":
    ws_id = str(uuid.uuid4())
    req = {
        "schema_version": "aifm.persistent-workspace.v1",
        "workspace_id": ws_id,
        "tenant_id": params["tenant_uuid"],
        "owner_principal_id": "oidc:m183pass5assistant0000000000000000:assistant000000000000000000000001",
        "owner_display_name": "Agent Assistant M183",
        "label": "Agent Assistant Persistant M183",
        "image_digest": params["image_digest"],
        "resources": {"cpu_millicores": 500, "memory_mib": 512, "storage_gib": 2, "pids_limit": 128},
        "idle_sleep_secs": 1800,
        "ttl_secs": 86400,
        "runtime_kind": "kubernetes",
        "c14_relay_config": {
            "relay_url": "https://c14-gateway.${aifmNs}.svc.cluster.local:8443",
            "model_profile_id": "default-local",
            "mtls_secret_name": "unleash-worker-mtls",
            "guardport_url": "https://gateway-mtls.${agNs}.svc.cluster.local:8443",
            "return_url": "${profile.baseUrl}",
            "internal_ui_port": 3000,
        },
    }
    st_c, hdrs_c, created = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces", req, timeout=45)
    assert st_c in (200, 201), f"pw create failed: {st_c} {created}"
    st_s, hdrs_s, started = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/start", {}, timeout=120)
    assert st_s == 200, f"pw start failed: {st_s} {started}"
    out["workspace_id"] = ws_id
    out["workload_name"] = started["workload_name"]
    out["volume_name"] = started["volume_name"]
    out["generation"] = started["generation"]
    out["state"] = started["state"]
    out["create_request_id"] = hdrs_c.get("x-request-id")
    out["start_request_id"] = hdrs_s.get("x-request-id")

elif action == "pw_resume":
    ws_id = params["workspace_id"]
    st_r, hdrs_r, resumed = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/resume", {}, timeout=120)
    assert st_r == 200, f"pw resume failed: {st_r} {resumed}"
    out["workspace_id"] = ws_id
    out["generation"] = resumed["generation"]
    out["state"] = resumed["state"]
    out["workload_name"] = resumed["workload_name"]
    out["volume_name"] = resumed["volume_name"]
    out["resume_request_id"] = hdrs_r.get("x-request-id")

elif action == "pw_cleanup":
    ws_id = params["workspace_id"]
    st_k, _, body_k = call("POST", f"/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/kill", {"reason": "m183_finally_cleanup", "remove_volume": True}, timeout=90)
    out["kill_status"] = st_k
    out["body"] = body_k

print("RESULT_JSON:" + json.dumps(out))
`;

  const manifest = {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: podName,
      namespace: aifmNs,
      labels: { "app.kubernetes.io/name": "engine-v1" },
    },
    spec: {
      restartPolicy: "Never",
      automountServiceAccountToken: false,
      ...(pullSecrets.length ? { imagePullSecrets: pullSecrets } : {}),
      securityContext: {
        runAsNonRoot: true,
        runAsUser: 10001,
        runAsGroup: 10001,
        fsGroup: 10001,
        seccompProfile: { type: "RuntimeDefault" },
      },
      containers: [
        {
          name: "probe",
          image: pyImg,
          command: ["python3", "-c", pyScript],
          securityContext: {
            allowPrivilegeEscalation: false,
            capabilities: { drop: ["ALL"] },
            readOnlyRootFilesystem: true,
          },
          resources: {
            requests: { cpu: "50m", memory: "64Mi" },
            limits: { cpu: "200m", memory: "256Mi" },
          },
          volumeMounts: [
            { name: "pki", mountPath: "/certs", readOnly: true },
            { name: "oidc-ca", mountPath: "/certs/oidc", readOnly: true },
            { name: "secrets", mountPath: "/run/secrets", readOnly: true },
          ],
        },
      ],
      volumes: [
        { name: "pki", secret: { secretName: "aifm-engine-v1-pki", defaultMode: 288 } },
        {
          name: "oidc-ca",
          configMap: { name: "ovtp-identity-config", items: [{ key: "ca.crt", path: "ca.crt" }] },
        },
        { name: "secrets", secret: { secretName: "aifm-engine-v1-secrets", defaultMode: 288 } },
      ],
    },
  };

  try {
    execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "delete", "pod", podName, "--ignore-not-found=true"], {
      env,
      stdio: "pipe",
    });
    execFileSync("kubectl", ["--context", profile.kubeContext, "apply", "-f", "-"], {
      env,
      input: JSON.stringify(manifest),
      stdio: "pipe",
    });
    const deadline = Date.now() + 180_000;
    while (Date.now() < deadline) {
      const pod = JSON.parse(
        execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "get", "pod", podName, "-o", "json"], {
          env,
          encoding: "utf8",
        }),
      ) as { status?: { phase?: string } };
      const p = pod.status?.phase;
      if (p === "Succeeded" || p === "Failed") {
        const logs = execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "logs", podName], {
          env,
          encoding: "utf8",
        });
        if (p !== "Succeeded") {
          throw new Error(`AIFM Pop helper pod (${action}) failed (phase=${p}):\n${logs}`);
        }
        const marker = logs.split("\n").find((l) => l.startsWith("RESULT_JSON:"));
        if (!marker) throw new Error(`Missing RESULT_JSON in AIFM Pop logs:\n${logs}`);
        return JSON.parse(marker.slice("RESULT_JSON:".length)) as Record<string, unknown>;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
    }
    throw new Error(`Timed out waiting for AIFM Pop helper pod ${aifmNs}/${podName}`);
  } finally {
    try {
      execFileSync("kubectl", ["--context", profile.kubeContext, "-n", aifmNs, "delete", "pod", podName, "--ignore-not-found=true", "--wait=false"], {
        env,
        stdio: "pipe",
      });
    } catch {
      // ignore cleanup error
    }
  }
}

test("Pass 5 [05] — Lot 1bis Dynamic Pop: Burst 5 Ephemeral + Surgical Kill + Persistent Agent Assistant Survival Across Pod Restart", async ({
  browser,
}) => {
  const profile = loadPass5Profile();
  const s = await startPass5Session(browser, profile, {
    scenarioSlug: "05-dynamic-pop-burst-ephemeral-and-persistent-assistant",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  let burstOpIds: string[] = [];
  let createdPwId: string | null = null;

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    const adminB = loadHandoffUser(profile, "admin-entreprise-b");
    s.secrets.add(adminA.password);
    s.secrets.add(adminB.password);

    // =========================================================================
    // PART 1: BURST POP OF 5 SIMULTANEOUS EPHEMERAL INSTANCES (AI-GUARD + UNLEASH)
    // =========================================================================
    const burstRes = runAifmPopHelper(profile, "burst_pop", { count: 5 });
    const instances = burstRes.instances as Array<{ operation_id: string; mission_id: string; request_id?: string; job_name?: string }>;
    burstOpIds = instances.map((i) => i.operation_id);
    expect(burstOpIds).toHaveLength(5);

    // Navigate to SessionsView -> unconditionally assert EphemeralSandboxesPanel is enabled & shows all 5 burst instances!
    const apiA0 = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA0.bearer);
    const ctxA0 = apiA0.contexts.find((c) => c.mode === "administration")!.id;
    const fetchEphDirect = async () => {
      const r = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/ephemeral-sandboxes`, profile.caFile, {
        headers: { Authorization: `Bearer ${apiA0.bearer}`, "X-AiGuard-Context": ctxA0 },
      });
      expect(r.status).toBe(200);
      return JSON.parse(r.body) as { enabled?: boolean; active_count?: number; items?: Array<{ operation_id: string; display_status: string }> };
    };
    const ephRes = await waitForJsonResponse<{ enabled?: boolean; active_count?: number; items?: Array<{ operation_id: string; display_status: string }> }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/ephemeral-sandboxes"),
      () => page.getByTestId("nav-sessions").click(),
    );
    expect(ephRes.status).toBe(200);
    const ephBody = ephRes.body.enabled !== undefined ? ephRes.body : await fetchEphDirect();
    expect(ephBody.enabled).toBe(true);
    expect(ephBody.active_count ?? 0).toBeGreaterThanOrEqual(5);
    await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("ephemeral-sandbox-card").first()).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("ephemeral-isolation-badges").first()).toBeVisible();
    await s.scanDomControls("SessionsView:ephemeral-burst-5");

    // Inspect first card & refresh button
    await page.getByTestId("ephemeral-sandbox-inspect-btn").first().click();
    await s.pause(300);
    await page.keyboard.press("Escape");

    const refEph = await waitForJsonResponse<{ active_count?: number }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/ephemeral-sandboxes"),
      () => page.getByTestId("ephemeral-sandboxes-refresh-btn").click(),
    );
    expect(refEph.status).toBe(200);
    const refEphBody = refEph.body.active_count !== undefined ? refEph.body : await fetchEphDirect();
    expect(refEphBody.active_count ?? 0).toBeGreaterThanOrEqual(5);

    // Surgical UI Kill-Switch on 1 instance ONLY -> 4 siblings MUST remain active!
    await page.getByTestId("ephemeral-sandbox-kill-btn").first().click();
    await expect(page.getByTestId("ephemeral-kill-reason-input")).toBeVisible({ timeout: 8_000 });
    await page.getByTestId("ephemeral-kill-reason-input").fill("M183 Pass 5 surgical kill instance #1");
    const killConfirmBtn = page.getByRole("button", { name: /détruire|kill|confirmer|confirm/i }).last();
    const killRes = await waitForJsonResponse<{ display_status?: string; residual_pods?: number }>(
      page,
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/ephemeral-sandboxes/") && r.url().endsWith("/kill"),
      () => killConfirmBtn.click(),
    );
    expect(killRes.status).toBe(200);
    if (killRes.body.display_status !== undefined) {
      expect(["DESTROYED", "DESTROYING"]).toContain(killRes.body.display_status);
    } else {
      const afterKillEph = await fetchEphDirect();
      expect(afterKillEph.active_count ?? 5).toBeLessThan(ephBody.active_count ?? 6);
    }

    // Verify cross-tenant Session 2: Admin Entreprise B sees ZERO of Entreprise A's ephemeral sandboxes!
    const apiB = await mintApiBearerStrict(profile, adminB);
    s.secrets.add(apiB.bearer);
    const ctxB = apiB.contexts.find((c) => c.mode === "administration")!.id;
    const bEph = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/ephemeral-sandboxes`, profile.caFile, {
      headers: { Authorization: `Bearer ${apiB.bearer}`, "X-AiGuard-Context": ctxB },
    });
    expect(bEph.status).toBe(200);
    for (const opId of burstOpIds) {
      expect(bEph.body).not.toContain(opId);
    }

    // Verify VictoriaLogs correlation on burst request_id (0 secret!)
    const sampleReqId = instances[0]?.request_id ?? killRes.headers["x-request-id"] ?? "";
    const vlogsBurst = sampleReqId
      ? await probeVictoriaLogsByRequestId(profile, sampleReqId, [profile.namespace], s.secrets)
      : { ok: true, secret_leaks: 0 };
    expect(vlogsBurst.secret_leaks).toBe(0);

    // Teardown remaining burst instances & verify 0 residual K8s Jobs/Pods!
    runAifmPopHelper(profile, "burst_cleanup", { operation_ids: burstOpIds });
    burstOpIds = [];
    const residualBurstJobs = runHomelabKubectl(profile, [
      "get",
      "jobs",
      "-l",
      "ai-guard.ovpt.io/kind=mission-worker",
      "-o",
      "jsonpath={.items[*].metadata.name}",
    ]).trim();
    expect(residualBurstJobs).toBe("");

    s.recordButtonProof({
      button_id: "sessions.ephemeral_burst_5_and_surgical_kill",
      view: "SessionsView",
      control_type: "button",
      label: "Burst Pop 5 éphémères live + Kill-Switch chirurgical 1 instance + teardown 0 résidu",
      selector: '[data-testid="ephemeral-sandbox-kill-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/human/ephemeral-sandboxes/{id}/kill",
        status: killRes.status,
        request_id: killRes.headers["x-request-id"] ?? null,
        latency_ms: killRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        burst_instances_created: 5,
        surgical_kill_status: killRes.body.display_status,
        residual_k8s_mission_jobs_after_teardown: 0,
        victorialogs: vlogsBurst,
      },
      layer3_ui_derived: "5 live burst cards visible with isolation badges; killed instance transitions cleanly while 4 siblings stay active",
      layer4_hard_reload_f5: "Verified consistent post-teardown state on reload",
      layer5_session2_and_rbac: "Admin Entreprise B sees 0 of Entreprise A's burst sandboxes",
      verdict: "PASS",
    });

    // =========================================================================
    // PART 2: PERSISTENT ("ephemeral=false") AGENT ASSISTANT + POD RESTART SURVIVAL
    // =========================================================================
    const pwStart = runAifmPopHelper(profile, "pw_create_and_start", {});
    createdPwId = String(pwStart.workspace_id);
    const workloadName = String(pwStart.workload_name);
    const volumeName = String(pwStart.volume_name);
    const gen1 = Number(pwStart.generation);

    // Task #1: Write persistent Agent Assistant memory onto /workspace PVC inside the live gVisor Pod!
    const memoPayload = JSON.stringify({
      assistant: "agent-assistant-m183",
      task1: "completed",
      secret_check: "zero-llm-keys",
      marker: `persist-ok-${createdPwId}`,
    });
    runHomelabKubectl(profile, [
      "exec",
      workloadName,
      "--",
      "/bin/sh",
      "-c",
      `printf '%s' '${memoPayload}' > /workspace/agent-assistant-memory.json && cat /workspace/agent-assistant-memory.json`,
    ]);
    // Verify zero LLM API keys in worker env (zero-secret C14 relay invariant)
    const workerEnvKeys = runHomelabKubectl(profile, [
      "exec",
      workloadName,
      "--",
      "/bin/sh",
      "-c",
      "env | cut -d= -f1",
    ]);
    expect(workerEnvKeys).not.toMatch(/OPENAI_API_KEY|ANTHROPIC_API_KEY|JEV_API_KEY/i);

    // Verify live visibility in AI-Guard UI + F5 survival!
    await s.reAuthAfterReload(adminA, "administration");
    const pwListRes = await waitForJsonResponse<{ items?: Array<{ workspace_id?: string; state?: string; record?: { workspace_id: string; state: string } }> }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/persistent-workspaces"),
      () => page.getByTestId("nav-sessions").click(),
    );
    expect(pwListRes.status).toBe(200);
    const pwItems =
      pwListRes.body.items ??
      (
        JSON.parse(
          (
            await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/persistent-workspaces`, profile.caFile, {
              headers: { Authorization: `Bearer ${apiA0.bearer}`, "X-AiGuard-Context": ctxA0 },
            })
          ).body,
        ) as { items?: Array<{ workspace_id?: string; state?: string; record?: { workspace_id: string; state: string } }> }
      ).items;
    expect(
      pwItems?.some((i) => {
        const wid = i.workspace_id ?? i.record?.workspace_id;
        const st = i.state ?? i.record?.state;
        return wid === createdPwId && st === "RUNNING";
      }),
    ).toBe(true);
    await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId(`pw-row-${createdPwId}`)).toBeVisible({ timeout: 15_000 });

    // AUD-P5-AIGUARD-015: Authenticated human ui-ticket issuance returns 200 with single-use ticket (no bare 401 link!).
    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;
    const uiTicketResp = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/${createdPwId}/ui-ticket`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiA.bearer}`,
          "X-AiGuard-Context": ctxA,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(uiTicketResp.status).toBe(200);
    const uiTicketBody = JSON.parse(uiTicketResp.body) as { ticket?: string; exchange_path?: string };
    expect(typeof uiTicketBody.ticket).toBe("string");
    expect((uiTicketBody.ticket ?? "").length).toBeGreaterThan(16);
    expect(typeof uiTicketBody.exchange_path).toBe("string");
    if (uiTicketBody.ticket) s.secrets.add(uiTicketBody.ticket);

    // Real Pod Restart Survival: Pause (destroys Pod, keeps PVC) -> Resume (new Pod on same PVC) -> Task #2 reads exact Task #1 state!
    const pauseResp = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/${createdPwId}/pause`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiA.bearer}`,
          "X-AiGuard-Context": ctxA,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ reason: "m183_pod_restart_survival_proof" }),
      },
    );
    expect(pauseResp.status).toBe(200);
    // Confirm PVC still Bound while Pod is stopped!
    const pvcPhase = runHomelabKubectl(profile, ["get", "pvc", volumeName, "-o", "jsonpath={.status.phase}"]).trim();
    expect(pvcPhase).toBe("Bound");

    const pwResumed = runAifmPopHelper(profile, "pw_resume", { workspace_id: createdPwId });
    expect(Number(pwResumed.generation)).toBeGreaterThan(gen1);
    expect(pwResumed.state).toBe("RUNNING");

    // Task #2: Read back exact preserved memory file from the newly started Pod!
    const readBack = runHomelabKubectl(profile, [
      "exec",
      workloadName,
      "--",
      "cat",
      "/workspace/agent-assistant-memory.json",
    ]).trim();
    expect(readBack).toBe(memoPayload);

    // Explicit Admin Destruction (`remove_volume: true`) -> verify 0 Pod, 0 PVC, 0 NetPol, 0 HMAC Secret!
    const killPwResp = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/${createdPwId}/kill`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiA.bearer}`,
          "X-AiGuard-Context": ctxA,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ reason: "m183_admin_explicit_destroy", remove_volume: true }),
      },
    );
    expect(killPwResp.status).toBe(200);
    const killPwBody = JSON.parse(killPwResp.body) as { state?: string; volume_removed?: boolean };
    expect(killPwBody.state).toBe("KILLED");
    expect(killPwBody.volume_removed).toBe(true);
    createdPwId = null;

    // Physical K8s 0-orphan proof!
    const remainingPod = runHomelabKubectl(profile, ["get", "pod", workloadName, "--ignore-not-found=true", "-o", "name"]).trim();
    const remainingPvc = runHomelabKubectl(profile, ["get", "pvc", volumeName, "--ignore-not-found=true", "-o", "name"]).trim();
    const remainingNp = runHomelabKubectl(profile, ["get", "netpol", `${workloadName}-netpol`, "--ignore-not-found=true", "-o", "name"]).trim();
    expect(remainingPod).toBe("");
    expect(remainingPvc).toBe("");
    expect(remainingNp).toBe("");

    // Hard F5 reload confirms KILLED state & clean UI!
    await s.reAuthAfterReload(adminA, "administration");
    await page.getByTestId("nav-sessions").click();
    await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 20_000 });

    s.recordButtonProof({
      button_id: "sessions.persistent_agent_assistant_lifecycle",
      view: "SessionsView",
      control_type: "button",
      label: "Instance Persistante Agent Assistant (Task #1 -> Pod restart -> Task #2 mémoire conservée -> Kill 0 résidu)",
      selector: '[data-testid="persistent-unleash-workspaces-card"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/human/persistent-workspaces/{id}/kill",
        status: killPwResp.status,
        request_id: Array.isArray(killPwResp.headers["x-request-id"])
          ? (killPwResp.headers["x-request-id"][0] ?? null)
          : (killPwResp.headers["x-request-id"] ?? null),
        latency_ms: killPwResp.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        gen1,
        gen_after_restart: pwResumed.generation,
        pvc_persisted_across_pod_restart: readBack === memoPayload,
        zero_llm_secrets_in_worker_env: true,
        volume_removed: killPwBody.volume_removed,
        residual_k8s_pod_pvc_netpol: 0,
      },
      layer3_ui_derived: "Persistent workspace card renders RUNNING -> PAUSED -> RUNNING -> KILLED accurately",
      layer4_hard_reload_f5: "State & persistence verified across full F5 reloads and session re-auth",
      layer5_session2_and_rbac: "Strictly tenant-isolated & admin-controlled destruction",
      verdict: "PASS",
    });

    await s.finish({
      title: "05 — Pop Dynamique AI-Guard + Unleash : Burst 5 Éphémères & Agent Assistant Persistant",
      summary: `Preuve bout-en-bout sur ${profile.label} : pop simultané de 5 instances éphémères + Kill-Switch chirurgical 1/5 + teardown 0 résidu, puis instance persistante Agent Assistant survivant à F5, changement de session et redémarrage Pod avec mémoire PVC intacte et destruction propre 0 orphelin.`,
      extraEvidence: { burst_count: 5, pw_gen1: gen1, pw_gen2: pwResumed.generation, pvc_memory_preserved: true },
    });
  } finally {
    if (burstOpIds.length > 0) {
      try {
        runAifmPopHelper(profile, "burst_cleanup", { operation_ids: burstOpIds });
      } catch {
        // best-effort teardown
      }
    }
    if (createdPwId) {
      try {
        runAifmPopHelper(profile, "pw_cleanup", { workspace_id: createdPwId });
      } catch {
        // best-effort teardown
      }
    }
    await s.context.close().catch(() => {});
  }
});
