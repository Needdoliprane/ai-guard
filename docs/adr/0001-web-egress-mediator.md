# ADR 0001 — Off-Pod Web Egress Mediator for `worker-v2-web` (`OPUS-031`)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Scope:** `ai-guard` Mode 2 (`worker-v2-web`), Homelab DEV & QA Kubernetes clusters

## Context

`worker-v2-web` Pods execute untrusted web-research workloads under gVisor/Kata isolation with default-deny egress (`NetworkPolicy` with zero public `ipBlock` rules, enforced by `OPUS-031` G1). Mode 2 policy decision points (`egress/browser-evaluate`, `browser_egress_permits`, `WorkerEgress` kill-switches, and dual-layer anti-SSRF) require an out-of-pod Policy Enforcement Point (PEP) because Mode 2 machine credentials are never injected into worker Pods.

## Decisions (`D2..D7`)

- **D2 — Dedicated off-pod PEP (`ai-guard-web-egress`):**
  Run a dedicated `Deployment` (`ai-guard-web-egress`) in the `ai-guard` namespace from the same signed `ai-guard-control` image via `agentsandbox web-egress-mediator`. The mediator calls the gateway over pinned mTLS (`gateway:8443`). The gateway itself keeps zero public egress so its SQLite/MySQL stores and credentials remain off the internet path.
- **D3 — Worker identity via projected token + `TokenReview` + `pod_uid`:**
  Workers authenticate to the mediator with `Proxy-Authorization: Bearer <projected_token>` bound to the dedicated audience `ai-guard-web-egress`. The mediator calls Kubernetes `TokenReview` (`authentication.k8s.io/v1`) over the pinned TLS transport, extracts `status.user.extra["authentication.kubernetes.io/pod-uid"]`, and forwards `pod_uid` to the gateway. Source IP is never trusted as identity, and C12 tokens are never replayed outside C12.
- **D4 — Server-derived evaluation (`POST /api/v1/installations/{id}/egress/mediated-connect`) & minimal role `egress_mediator`:**
  Introduce the evaluate-only machine role `egress_mediator` (403 on all mission mutations) and `POST /egress/mediated-connect`. The mediator sends only `{ pod_uid, target_url, resolved_ips }`; the gateway derives `(operation_id, mission_id, attempt_id, profile, durable permits)` strictly server-side from the active `worker-v2-web` `mission_operations` row, enforces anti-SSRF, permit validity, revocation, and `WorkerEgress` kill-switches, persists durable audit before returning, and returns `pinned_resolved_ips` that the mediator MUST dial directly (preventing DNS rebinding). `browser-evaluate` remains available as a qualification/direct endpoint.
- **D5 — Bounded tunnel lifetime & ≤ 30 s live revocation:**
  Every HTTP `CONNECT` request is evaluated before dialing. Active tunnels are re-evaluated at most every **30 seconds** and capped at the permit's remaining lifetime; the tunnel is cut immediately on the first denial, revocation, permit expiry, or empty `pinned_resolved_ips`.
- **D6 — Permit issuance in V1:**
  Browser egress permits remain explicitly issued and revoked via Mode 2 (`POST/DELETE /egress/browser-permits`, op 38 / op 39) with strict verification that the target mission has an active `worker-v2-web` operation.
- **D7 — Worker web transport:**
  `worker-v2-web` Pods receive `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (excluding the C12 control host), and a dedicated projected token for audience `ai-guard-web-egress`. Standard `worker-v2` and `worker-v2-j05` Pods never receive web proxy settings or mediator reachability.

## Security & Operational Consequences

- `worker-v2-web` Pods remain refused fail-closed (`503 SANDBOX_NOT_QUALIFIED`, `web_egress_mediator_unavailable`) whenever `egress_policy.web_egress_mediator` is not configured.
- `ai-guard-web-egress` uses a dedicated `ServiceAccount` with minimal `ClusterRole` (`create` on `tokenreviews.authentication.k8s.io` only); the gateway `ServiceAccount` never receives `tokenreviews` permission.
- Under Cilium KPR, both `app: gateway` and `app.kubernetes.io/name: ai-guard-web-egress` require explicit `CiliumNetworkPolicy` `toEntities: ["kube-apiserver"]` on TCP `443` and `6443` because Cilium maps control-plane endpoints to `reserved:kube-apiserver` (`identity=7`) rather than CIDR `ipBlock` rules.
- `ai-guard-worker-v2-web-egress` allows egress strictly to C12 (`8446`), CoreDNS (`53`), and `ai-guard-web-egress` (`3128`) — zero public `ipBlock`.
- `ai-guard-web-egress` egress policy permits TCP `443` to `0.0.0.0/0` excluding RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), and cluster Service CIDRs, plus intra-namespace `gateway:8443` and CoreDNS.
