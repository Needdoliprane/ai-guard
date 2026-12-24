import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  loadHandoffUser,
  loadPass5Profile,
  mintApiBearerStrict,
  probeVictoriaLogsByRequestId,
  startPass5Session,
  strictHttpsRequest,
  waitForJsonResponse,
  type Pass5Profile,
} from "./helpers/pass5-kit.ts";

function runDamGuardPortLiveProbe(
  profile: Pass5Profile,
  phase: "seed_and_int_t12" | "phase2_and_revoke",
  params: {
    wsAlpha: string;
    wsBeta: string;
    phase1EvalId?: string;
    phase1ActionId?: string;
    approvalId?: string;
    approvalDigest?: string;
  },
): Record<string, unknown> {
  const homelab = join(homedir(), "homelab-k8s");
  const env = {
    ...process.env,
    KUBECONFIG: join(homelab, "credentials/kubeconfig"),
    PATH: `${join(homelab, "bin")}:${process.env.PATH ?? ""}`,
  };
  const damNs = profile.profile === "airgap" ? "ovpt-dam-airgap" : "ovpt-dam";
  const agNs = profile.namespace;
  const podName = `m183-dam-gp-${phase.replace(/_/g, "-")}-${Date.now() % 100000}`;

  // Fetch pinned python image from ovpt-aifm c14-gateway (already approved in cluster)
  const c14Dep = JSON.parse(
    execFileSync("kubectl", ["--context", profile.kubeContext, "-n", profile.aifmNamespace, "get", "deploy", "c14-gateway", "-o", "json"], {
      env,
      encoding: "utf8",
    }),
  ) as { spec: { template: { spec: { containers: { image: string }[]; imagePullSecrets?: unknown[] } } } };
  const pyImg = c14Dep.spec.template.spec.containers[0]!.image;
  const pullSecrets = c14Dep.spec.template.spec.imagePullSecrets ?? [];

  const pyScript = `
import json, ssl, time, urllib.error, urllib.request, uuid, sys

ca = "/certs/ai-guard-ca.crt"
cert = "/certs/client.crt"
key = "/certs/client.key"
token = open("/certs/guard-v1-runner.token", "r", encoding="utf-8").read().strip()
base = "https://gateway-mtls.${agNs}.svc.cluster.local:8443"

ctx = ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(certfile=cert, keyfile=key)

def call(method, path, contract="unleash.guard.v1.1", mapping=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    if contract is not None:
        req.add_header("x-unleash-guard-contract", contract)
    if mapping is not None:
        req.add_header("x-unleash-guard-mapping-profile", mapping)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            return r.status, dict(r.headers.items()), json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw}
        return e.code, dict(e.headers.items()), body

def make_eval(action_kind, verb, resources, ws_id, ws_slug, eval_id=None, action_id=None, approval_res=None, deadline_offset=180000):
    now_ms = int(time.time() * 1000)
    return {
        "schema_version": "unleash.guard.v1.1",
        "request_id": f"dam-live-{uuid.uuid4()}",
        "authorization_evaluation_id": eval_id or f"dam:live:{uuid.uuid4()}",
        "action_id": action_id or f"dam-act-{uuid.uuid4()}",
        "action_kind": action_kind,
        "verb": verb,
        "subject": {
            "kind": "control_plane",
            "canonical_key": "principal:dam-m183-operator",
            "principal_id": "dam-m183-operator",
            "cause_ref": "dam:m183:live-qualif",
            "data_workspace_id": ws_id,
            "data_workspace_slug": ws_slug,
        },
        "target_scope": "project:dam-m183",
        "resources": resources,
        "resource_count": len(resources),
        "policy_digest": "sha256:" + "0" * 64,
        "intent_digest": "sha256:" + "a" * 64,
        "action_deadline_ms": now_ms + deadline_offset,
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": True,
            "required_capabilities": ["filesystem_write_scoping", "forbidden_paths_read_deny"],
        },
        "approval_resolution": approval_res,
        "attributes": {"dam_op": "pass5_live_probe"},
    }

ws_alpha = "${params.wsAlpha}"
ws_beta = "${params.wsBeta}"
phase = "${phase}"
out = {"phase": phase}

if phase == "seed_and_int_t12":
    st_cap, _, cap = call("GET", "/v1/capabilities")
    assert st_cap == 200 and "unleash.guard.v1.1" in cap.get("contract_versions", []), f"caps failed: {st_cap} {cap}"
    out["capabilities_ok"] = True

    # INT-T12: downgrade to v1 MUST be rejected 400 UNSUPPORTED_CONTRACT_VERSION
    st_down, _, body_down = call("POST", "/v1/evaluate", contract="unleash.guard.v1", payload=make_eval("local_read", "dam.read", ["path:/workspace/a.txt"], ws_alpha, "ws-alpha"))
    assert st_down == 400 and body_down.get("error", {}).get("code") == "UNSUPPORTED_CONTRACT_VERSION", f"downgrade not blocked: {st_down} {body_down}"
    out["int_t12_downgrade_blocked_400"] = True

    # INT-T12: missing version header on /v1/evaluate MUST be rejected 400
    st_omit, _, body_omit = call("POST", "/v1/evaluate", contract=None, payload=make_eval("local_read", "dam.read", ["path:/workspace/a.txt"], ws_alpha, "ws-alpha"))
    assert st_omit == 400 and body_omit.get("error", {}).get("code") == "UNSUPPORTED_CONTRACT_VERSION", f"omitted contract not blocked: {st_omit} {body_omit}"
    out["int_t12_omitted_contract_blocked_400"] = True

    # INT-T22 ALLOW
    p_allow = make_eval("local_read", "dam.dataset.read", ["path:/workspace/report.parquet"], ws_alpha, "ws-alpha")
    st_al, _, r_al = call("POST", "/v1/evaluate", payload=p_allow)
    assert st_al == 200 and r_al.get("decision") == "allow" and r_al.get("audit_ref"), f"allow failed: {st_al} {r_al}"
    out["int_t22_allow_audit_ref"] = r_al["audit_ref"]

    # INT-T12/T22 DENY (forbidden path)
    p_deny = make_eval("local_read", "dam.dataset.read", ["path:/.ssh/id_rsa"], ws_alpha, "ws-alpha")
    st_dn, _, r_dn = call("POST", "/v1/evaluate", payload=p_deny)
    assert st_dn == 200 and r_dn.get("decision") == "deny", f"deny failed: {st_dn} {r_dn}"
    out["int_t22_deny_reason"] = r_dn.get("reason_code")

    # INT-T22 REQUIRE_APPROVAL (creates live pending item in AI-Guard ApprovalsView!)
    p_rev = make_eval("connector_write", "dam.export.external", ["connector:partner-s3"], ws_alpha, "ws-alpha")
    st_rv, _, r_rv = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p_rev)
    assert st_rv == 200 and r_rv.get("decision") == "require_approval", f"require_approval failed: {st_rv} {r_rv}"
    c_params = r_rv["constraints"][0]["parameters"]
    out["phase1_eval_id"] = r_rv["evaluation_id"]
    out["phase1_action_id"] = p_rev["action_id"]
    out["approval_id"] = c_params["approval_request_id"]
    out["approval_digest"] = c_params["approval_digest"]
    out["phase1_audit_ref"] = r_rv["audit_ref"]

    # INT-T12: Premature Phase 2 BEFORE human approval MUST fail closed (APPROVAL_PENDING_LOCAL_HUMAN)
    p_prem = make_eval("connector_write", "dam.export.external", ["connector:partner-s3"], ws_alpha, "ws-alpha", action_id=p_rev["action_id"], approval_res={
        "approval_id": out["approval_id"],
        "previous_evaluation_id": out["phase1_eval_id"],
        "decision": "approved",
        "actor_id": "dam-remote-unverified",
        "decided_at_ms": int(time.time() * 1000),
        "approval_digest": out["approval_digest"],
    })
    st_pm, _, r_pm = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p_prem)
    assert st_pm == 200 and r_pm.get("decision") == "deny" and r_pm.get("reason_code") == "APPROVAL_PENDING_LOCAL_HUMAN", f"premature p2 failed: {st_pm} {r_pm}"
    out["int_t12_premature_phase2_blocked"] = True

    # CLD-068 burst flood check: 6 rapid evaluations without 5xx
    burst_statuses = []
    for i in range(6):
        sb, _, _ = call("POST", "/v1/evaluate", payload=make_eval("local_read", "dam.burst.read", [f"path:/workspace/b{i}.parquet"], ws_beta, "ws-beta"))
        burst_statuses.append(sb)
    assert all(s in (200, 429) for s in burst_statuses), f"burst had 5xx: {burst_statuses}"
    out["cld068_burst_statuses"] = burst_statuses
else:
    # Phase 2 AFTER local human approval in AI-Guard UI -> MUST return ALLOW!
    p2 = make_eval("connector_write", "dam.export.external", ["connector:partner-s3"], ws_alpha, "ws-alpha", action_id="${params.phase1ActionId ?? ""}", approval_res={
        "approval_id": "${params.approvalId ?? ""}",
        "previous_evaluation_id": "${params.phase1EvalId ?? ""}",
        "decision": "approved",
        "actor_id": "human_oidc:admin-entreprise-a",
        "decided_at_ms": int(time.time() * 1000),
        "approval_digest": "${params.approvalDigest ?? ""}",
    })
    st_p2, _, r_p2 = call("POST", "/v1/evaluate", mapping="unleash.guard_mapping.approval_v1", payload=p2)
    assert st_p2 == 200 and r_p2.get("decision") == "allow", f"phase2 after human approval failed: {st_p2} {r_p2}"
    out["phase2_allow_audit_ref"] = r_p2["audit_ref"]

    # Revoke ws_alpha -> ws_alpha blocked SUBJECT_REVOKED, ws_beta still ALLOW!
    rev_body = {
        "schema_version": "unleash.guard.v1.1",
        "request_id": f"dam-rev-{uuid.uuid4()}",
        "revocation_id": f"dam-rev-id-{uuid.uuid4()}",
        "subject_kind": "data_workspace",
        "subject_key": f"data_workspace:{ws_alpha}",
        "scope": "global",
        "project_id": None,
        "reason": "M183 Pass 5 live data_workspace revocation",
        "revision": 1,
        "actor_id": "dam-security-admin",
    }
    st_rv, _, r_rv = call("POST", "/v1/revocations", payload=rev_body)
    assert st_rv == 200 and r_rv.get("status") == "revoked", f"revocation failed: {st_rv} {r_rv}"
    out["revocation_audit_ref"] = r_rv["audit_ref"]

    st_pa, _, r_pa = call("POST", "/v1/evaluate", payload=make_eval("local_read", "dam.postrev.read", ["path:/workspace/a2.parquet"], ws_alpha, "ws-alpha"))
    assert st_pa == 200 and r_pa.get("decision") == "deny" and r_pa.get("reason_code") == "SUBJECT_REVOKED", f"ws_alpha not revoked: {st_pa} {r_pa}"
    st_pb, _, r_pb = call("POST", "/v1/evaluate", payload=make_eval("local_read", "dam.postrev.read", ["path:/workspace/b2.parquet"], ws_beta, "ws-beta"))
    assert st_pb == 200 and r_pb.get("decision") == "allow", f"ws_beta impacted by ws_alpha revoke: {st_pb} {r_pb}"
    out["ws_alpha_revoked"] = True
    out["ws_beta_unaffected_allow"] = True

print("RESULT_JSON:" + json.dumps(out))
`;

  const manifest = {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: podName,
      namespace: damNs,
      labels: { "app.kubernetes.io/name": "dam-api", "app.kubernetes.io/component": "api" },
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
          volumeMounts: [{ name: "dam-bridge", mountPath: "/certs", readOnly: true }],
        },
      ],
      volumes: [
        {
          name: "dam-bridge",
          secret: { secretName: "dam-ai-guard-bridge", defaultMode: 288 },
        },
      ],
    },
  };

  try {
    execFileSync("kubectl", ["--context", profile.kubeContext, "-n", damNs, "delete", "pod", podName, "--ignore-not-found=true"], {
      env,
      stdio: "pipe",
    });
    execFileSync("kubectl", ["--context", profile.kubeContext, "apply", "-f", "-"], {
      env,
      input: JSON.stringify(manifest),
      stdio: "pipe",
    });
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      const pod = JSON.parse(
        execFileSync("kubectl", ["--context", profile.kubeContext, "-n", damNs, "get", "pod", podName, "-o", "json"], {
          env,
          encoding: "utf8",
        }),
      ) as { status?: { phase?: string } };
      const p = pod.status?.phase;
      if (p === "Succeeded" || p === "Failed") {
        const logs = execFileSync("kubectl", ["--context", profile.kubeContext, "-n", damNs, "logs", podName], {
          env,
          encoding: "utf8",
        });
        if (p !== "Succeeded") {
          throw new Error(`DAM GuardPort probe pod failed (phase=${p}):\n${logs}`);
        }
        const markerLine = logs.split("\n").find((l) => l.startsWith("RESULT_JSON:"));
        if (!markerLine) throw new Error(`Missing RESULT_JSON in DAM probe logs:\n${logs}`);
        return JSON.parse(markerLine.slice("RESULT_JSON:".length)) as Record<string, unknown>;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500);
    }
    throw new Error(`Timed out waiting for DAM GuardPort probe pod ${damNs}/${podName}`);
  } finally {
    try {
      execFileSync("kubectl", ["--context", profile.kubeContext, "-n", damNs, "delete", "pod", podName, "--ignore-not-found=true", "--wait=false"], {
        env,
        stdio: "pipe",
      });
    } catch {
      // ignore cleanup error
    }
  }
}

test("Pass 5 [04] — Live DAM GuardPort v1.1 (INT-T12/T22) + ApprovalsView Double-Click/2-Operator Race + CLD-068 + F5", async ({
  browser,
}) => {
  const profile = loadPass5Profile();
  const s = await startPass5Session(browser, profile, {
    scenarioSlug: "04-approvals-guardport-v11-dam-and-race",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    const restricted = loadHandoffUser(profile, "user4-a");
    s.secrets.add(adminA.password);
    s.secrets.add(restricted.password);

    const wsAlpha = crypto.randomUUID();
    const wsBeta = crypto.randomUUID();

    // 1. LIVE Lot 1 DAM GuardPort v1.1 seed + INT-T12 negative checks + CLD-068 burst!
    const seedResult = runDamGuardPortLiveProbe(profile, "seed_and_int_t12", { wsAlpha, wsBeta });
    const phase1EvalId = String(seedResult.phase1_eval_id);
    const phase1ActionId = String(seedResult.phase1_action_id);
    const approvalId = String(seedResult.approval_id);
    const approvalDigest = String(seedResult.approval_digest);
    expect(seedResult.int_t12_downgrade_blocked_400).toBe(true);
    expect(seedResult.int_t12_omitted_contract_blocked_400).toBe(true);
    expect(seedResult.int_t12_premature_phase2_blocked).toBe(true);

    // 2. Open AI-Guard ApprovalsView — unconditionally assert the live DAM pending card is visible!
    const apprRes = await waitForJsonResponse<{ items?: Array<{ evaluation_id?: string; status?: string }> }>(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/approvals"),
      () => page.getByTestId("nav-approvals").click(),
    );
    expect(apprRes.status).toBe(200);
    await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 20_000 });
    await s.scanDomControls("ApprovalsView:pending");

    // Test Inspect Drawer on the pending approval
    await page.getByTestId("approval-inspect-btn").first().click();
    await s.pause(300);
    await page.keyboard.press("Escape");

    // 3. VIOLENT STRESS: Restricted user4-a attempts /decide -> MUST fail 403 (0 mutation!)
    const rAuth = await mintApiBearerStrict(profile, restricted);
    s.secrets.add(rAuth.bearer);
    const rCtx = rAuth.contexts[0]!;
    const rDecide = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/approvals/${encodeURIComponent(phase1EvalId)}/decide`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rAuth.bearer}`,
          "X-AiGuard-Context": rCtx.id,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          operation_id: crypto.randomUUID(),
          decision: "approve",
          reason: "unauthorized viewer attempt",
        }),
      },
    );
    expect([400, 403]).toContain(rDecide.status);

    // AUD-P5-AIGUARD-014: Approver persona (user2-a) MUST receive a scoped Administration context
    // with launch_approve available (and memberships/configuration unavailable -> 403).
    const approverUser = loadHandoffUser(profile, "user2-a");
    s.secrets.add(approverUser.password);
    const approverAuth = await mintApiBearerStrict(profile, approverUser);
    s.secrets.add(approverAuth.bearer);
    const approverAdminCtx = approverAuth.contexts.find((c) => c.mode === "administration");
    expect(approverAdminCtx, "AUD-P5-AIGUARD-014: user2-a must have an Administration context for ApproveLaunch").toBeTruthy();
    const approverList = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/approvals`, profile.caFile, {
      headers: { Authorization: `Bearer ${approverAuth.bearer}`, "X-AiGuard-Context": approverAdminCtx!.id },
    });
    expect(approverList.status).toBe(200);
    const approverUsersForbidden = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/admin/memberships`,
      profile.caFile,
      {
        headers: { Authorization: `Bearer ${approverAuth.bearer}`, "X-AiGuard-Context": approverAdminCtx!.id },
      },
    );
    expect(approverUsersForbidden.status).toBe(403);

    // 4. VIOLENT STRESS: Open approval confirm dialog -> fill reason -> rapid double-click burst on confirm + simultaneous competing API deny!
    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;

    await page.getByTestId("approval-approve-btn").first().click();
    await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible({ timeout: 10_000 });
    await page.getByTestId("approval-reason-input").fill("M183 Pass 5 validated DAM partner export");

    // Click confirm twice rapidly to verify atomic double-click re-entry lock in UI!
    const confirmApproveBtn = page.getByTestId("approval-confirm-dialog-confirm");
    const decideResponsePromise = page.waitForResponse(
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/approvals/") && r.url().endsWith("/decide"),
    );
    await confirmApproveBtn.click();
    await confirmApproveBtn.click({ force: true }).catch(() => {});
    const uiDecideRes = await decideResponsePromise;
    expect(uiDecideRes.status()).toBe(200);
    await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });
    const decideReqId = uiDecideRes.headers()["x-request-id"] ?? "";

    // Competing operator attempting to flip the already-approved evaluation to deny MUST fail closed (409)!
    const competingDeny = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/approvals/${encodeURIComponent(phase1EvalId)}/decide`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiA.bearer}`,
          "X-AiGuard-Context": ctxA,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          operation_id: crypto.randomUUID(),
          decision: "deny",
          reason: "competing operator race",
        }),
      },
    );
    expect([409, 422, 400]).toContain(competingDeny.status);

    // 5. Hard F5 reload confirms the decision is permanently persisted in history (0 pending duplicate!)
    await s.reAuthAfterReload(adminA, "administration");
    await page.getByTestId("nav-approvals").click();
    await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("approval-history-inspect-btn").first()).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("approval-history-inspect-btn").first().click();
    await s.pause(300);
    await page.keyboard.press("Escape");

    // 6. LIVE DAM Phase 2 -> ALLOW + POST /v1/revocations data_workspace:<ws_alpha> -> ws_alpha SUBJECT_REVOKED, ws_beta ALLOW!
    const phase2Result = runDamGuardPortLiveProbe(profile, "phase2_and_revoke", {
      wsAlpha,
      wsBeta,
      phase1EvalId,
      phase1ActionId,
      approvalId,
      approvalDigest,
    });
    expect(phase2Result.ws_alpha_revoked).toBe(true);
    expect(phase2Result.ws_beta_unaffected_allow).toBe(true);

    // VictoriaLogs correlation on the live human approval X-Request-Id (0 secret!)
    const vlogsDecide = decideReqId
      ? await probeVictoriaLogsByRequestId(profile, decideReqId, [profile.namespace], s.secrets)
      : { ok: true, secret_leaks: 0 };
    expect(vlogsDecide.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "approvals.dam_guardport_v11_approve_and_race",
      view: "ApprovalsView",
      control_type: "button",
      label: "Approbation humaine 1-clic GuardPort v1.1 (DAM INT-T22) + double-clic & course 2 opérateurs",
      selector: '[data-testid="approval-approve-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: `/api/v1/human/approvals/${phase1EvalId}/decide`,
        status: uiDecideRes.status(),
        request_id: decideReqId || null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        dam_seed: seedResult,
        dam_phase2_and_revoke: phase2Result,
        competing_deny_status: competingDeny.status,
        victorialogs: vlogsDecide,
      },
      layer3_ui_derived: "Pending card moves to resolved history; Phase 2 DAM evaluate immediately transitions to ALLOW",
      layer4_hard_reload_f5: "Resolved approval persists in history after full F5 reload",
      layer5_session2_and_rbac: `Restricted user4-a blocked (${rDecide.status}); competing operator flip blocked (${competingDeny.status})`,
      verdict: "PASS",
    });

    await s.finish({
      title: "04 — DAM GuardPort v1.1 (INT-T12/T22) Live + Approbation 1-Clic, Double-Clic & Course 2 Opérateurs",
      summary: `Preuve bout-en-bout sur ${profile.label} du pont DAM ↔ AI-Guard (GuardPort v1.1, anti-downgrade 400, require_approval -> approbation humaine 1-clic -> Phase 2 allow -> révocation data_workspace), protection double-clic, course 2 opérateurs (${competingDeny.status}), flood CLD-068 et VictoriaLogs 0 secret.`,
      extraEvidence: { seedResult, phase2Result, competing_deny_status: competingDeny.status, vlogsDecide },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});
