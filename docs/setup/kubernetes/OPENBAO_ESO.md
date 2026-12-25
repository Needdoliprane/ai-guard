# OpenBao + External Secrets Operator (ESO) — `ai-guard`

This guide documents the declarative OpenBao (`kv-v2` + `pki_int`) and External Secrets Operator
(`external-secrets.io/v1`) integration for `ai-guard` across **Cloud** (`ai-guard`) and **Airgap**
(`ai-guard-airgap`) stacks on **DEV** and **QA**, covering the strictly namespace-scoped Option B
architecture, the `Zero-Secret worker` invariant, the `OPUS-176` `k8s.token` exclusion, Rust
`..data` symlink hot-reload (`<= 60 s`), and the Phase 1 Staging → Phase 2 Cutover procedure.

Declarative Kustomize manifests live under
[`deploy/k8s/eso/`](../../../deploy/k8s/eso/README.md) (`8` validated targets).

## 1. Option B Architecture (Strictly Namespace-Scoped, `0` ClusterRole)

`ai-guard` uses the platform **Option B** architecture: every secret-synchronization boundary is
strictly isolated per namespace and per stack, with **zero cluster-wide RBAC** and **zero direct
OpenBao network access from `ai-guard` application or worker Pods**.

```text
  OpenBao (ns: ovtp-secrets, TCP 8200 TLS pinned via ConfigMap/ovtp-identity-config ca.crt)
       ▲
       │ Kubernetes Auth (`auth/kubernetes`, short-lived TokenRequest on `eso-ai-guard-auth`)
       │   • Cloud  -> role `eso-ai-guard-cloud`  -> policy `ovtp-eso-ai-guard-cloud`  (denies `airgap/*`)
       │   • Airgap -> role `eso-ai-guard-airgap` -> policy `ovtp-eso-ai-guard-airgap` (denies `cloud/*`)
       │
  Dedicated ESO reconciler containers (ns: ovtp-secrets: `eso-ai-guard`, `eso-ai-guard-airgap`)
       │ Namespace-scoped Role/RoleBinding `external-secrets-namespace` (provisioned by platform Ops)
       ▼
  SecretStore/openbao-ai-guard + ExternalSecrets (ns: `ai-guard` or `ai-guard-airgap`)
       │ Reconciles Kubernetes Secrets (`refreshInterval: 15s`)
       ▼
  ai-guard control-plane Pods (`gateway`, Cloud `ai-guard-web-egress`) read-only volume mounts
       ✕ NEVER accessible to gVisor `worker-v2` or `persistent_workspaces` Pods
```

Key architectural invariants:

- **Zero `ClusterRole` / `ClusterRoleBinding` / `ClusterSecretStore`**: all objects in
  [`deploy/k8s/eso/`](../../../deploy/k8s/eso/README.md) are strictly namespace-scoped
  (`ServiceAccount`, `SecretStore`, `ExternalSecret`). Neither `Role` listing `secrets` nor
  cluster-wide RBAC is declared in `ai-guard` manifests; ESO's per-namespace `Role`/`RoleBinding`
  (`external-secrets-namespace`) is provisioned centrally by platform Ops.
- **Dedicated auth `ServiceAccount`**: `ServiceAccount/eso-ai-guard-auth`
  (`automountServiceAccountToken: false`) exists in `ai-guard` and `ai-guard-airgap` solely for
  ESO's `TokenRequest` call (`serviceAccountRef: { name: eso-ai-guard-auth }`). No `ai-guard` Pod
  runs with `eso-ai-guard-auth`.
- **Strict TLS pinning**: `SecretStore/openbao-ai-guard` connects exclusively to
  `https://openbao.ovtp-secrets.svc.cluster.local:8200` (`path: secret`, `version: v2`) and pins
  the cluster CA via `caProvider: { type: ConfigMap, name: ovtp-identity-config, key: ca.crt }`.
- **Strict `dev ≠ qa` and `cloud ≠ airgap` isolation**:
  - DEV manifests extract exclusively from `ovpt/dev/ai-guard/<stack>/*`.
  - QA manifests extract exclusively from `ovpt/qa/ai-guard/<stack>/*`.
  - OpenBao policy `ovtp-eso-ai-guard-cloud` explicitly denies `ai-guard/airgap/*`;
    `ovtp-eso-ai-guard-airgap` explicitly denies `ai-guard/cloud/*`.

## 2. Exact Secret Inventory — Cloud (`7`) vs Airgap (`6`)

### 2.1 Cloud Stack (`namespace: ai-guard`, OpenBao role `eso-ai-guard-cloud`) — 7 `ExternalSecret` Objects

| Live Kubernetes Secret | OpenBao KV v2 Path (`<env>` = `dev` \| `qa`) | Synced Keys (`refreshInterval: 15s`) | Secret Type | Primary Consumer | Phase 2 Step 3b Policy |
| --- | --- | --- | --- | --- | --- |
| `ai-guard-interconnect-tokens` | `ovpt/<env>/ai-guard/cloud/interconnect` | 9 keys: `aifm-mission-operator.token`, `aifm-policy-admin.token`, `aifm-read.token`, `dam-guardport-runner.token`, `egress-mediator.token`, `guard-v1-hmac.key`, `guard-v1-runner.token`, `guard-v1-viewer.token`, `k8s-ca.crt` *(excludes `k8s.token` — see §4)* | `Opaque` | `Deployment/gateway` | **KEEP `Merge`** *(until `k8s.token` moves to projected `TokenRequest`)* |
| `ai-guard-aifm-config` | `ovpt/<env>/ai-guard/cloud/aifm-config` | 2 keys: `aifm-config.json`, `aifm-policy.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `ai-guard-guard-v1-config` | `ovpt/<env>/ai-guard/cloud/guard-v1-config` | 1 key: `guard-v1-config.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `ai-guard-web-egress-config` | `ovpt/<env>/ai-guard/cloud/web-egress` | 2 keys: `egress-mediator.token`, `web-egress-mediator.json` *(Cloud only)* | `Opaque` | `Deployment/ai-guard-web-egress` | `Owner` + `Retain` |
| `dam-guardport-client-auth` | `ovpt/<env>/ai-guard/cloud/dam-guardport` | 2 keys: `dam-guardport-ca.crt`, `dam-guardport-runner.token` | `Opaque` | DAM ↔ GuardPort bridge | `Owner` + `Retain` |
| `unleash-worker-mtls` | `ovpt/<env>/ai-guard/cloud/unleash-worker-mtls` | 3 keys: `ca.crt`, `tls.crt`, `tls.key` *(OPUS-004 worker mTLS bundle)* | `Opaque` | Ephemeral / persistent Unleash workspaces (read-only client cert) | `Owner` + `Retain` |
| `ai-guard-jev-secret` | `ovpt/<env>/ai-guard/cloud/jev` | 1 key: `jev.key` *(Cloud only)* | `Opaque` | `Deployment/gateway` (`JEV_API_KEY_FILE`) | `Owner` + `Retain` |

### 2.2 Airgap Stack (`namespace: ai-guard-airgap`, OpenBao role `eso-ai-guard-airgap`) — 6 `ExternalSecret` Objects

Strict Airgap invariant: **ZERO** `ai-guard-web-egress-config`, **ZERO** `ai-guard-jev-secret`,
**ZERO** `egress-mediator.token`, and **ZERO** Cloud LLM credentials exist in `ai-guard-airgap`
manifests or OpenBao KV `ovpt/<env>/ai-guard/airgap/*`.

| Live Kubernetes Secret | OpenBao KV v2 Path (`<env>` = `dev` \| `qa`) | Synced Keys (`refreshInterval: 15s`) | Secret Type | Primary Consumer | Phase 2 Step 3b Policy |
| --- | --- | --- | --- | --- | --- |
| `ai-guard-interconnect-tokens` | `ovpt/<env>/ai-guard/airgap/interconnect` | 8 keys: `aifm-mission-operator.token`, `aifm-policy-admin.token`, `aifm-read.token`, `dam-guardport-runner.token`, `guard-v1-hmac.key`, `guard-v1-runner.token`, `guard-v1-viewer.token`, `k8s-ca.crt` *(excludes `k8s.token`; **0** `egress-mediator.token`)* | `Opaque` | `Deployment/gateway` | **KEEP `Merge`** *(until `k8s.token` moves to projected `TokenRequest`)* |
| `ai-guard-aifm-config` | `ovpt/<env>/ai-guard/airgap/aifm-config` | 2 keys: `aifm-config.json`, `aifm-policy.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `ai-guard-guard-v1-config` | `ovpt/<env>/ai-guard/airgap/guard-v1-config` | 1 key: `guard-v1-config.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `dam-guardport-client-auth` | `ovpt/<env>/ai-guard/airgap/dam-guardport` | 2 keys: `dam-guardport-ca.crt`, `dam-guardport-runner.token` | `Opaque` | DAM ↔ GuardPort bridge | `Owner` + `Retain` |
| `unleash-worker-mtls` | `ovpt/<env>/ai-guard/airgap/unleash-worker-mtls` | 3 keys: `ca.crt`, `tls.crt`, `tls.key` *(OPUS-004 worker mTLS bundle)* | `Opaque` | Ephemeral / persistent Unleash workspaces (read-only client cert) | `Owner` + `Retain` |
| `ovtp-local-llm-client-tls` | `ovpt/<env>/ai-guard/airgap/local-llm-tls` | 3 keys: `ca.crt`, `tls.crt`, `tls.key` *(Airgap local-llm mTLS client bundle)* | `kubernetes.io/tls` | `Deployment/gateway` (`JEV_*` / `AI_GUARD_AI_ASSISTANT_*`) | `Owner` + `Retain` *(keep `template.type: kubernetes.io/tls`)* |

### 2.3 Intentionally Excluded Objects (Never Synced by ESO)

- **Dynamic per-workspace Secrets (`aig-pw-*-hmac`)**: generated and rotated dynamically by
  `ai-guard` per persistent workspace session.
- **`k8s.token` inside `ai-guard-interconnect-tokens` (`OPUS-176`)**: ephemeral 24 h Kubernetes
  `TokenRequest` credential (see §4).
- **Installation bootstrap `ai-guard-setup-manifest`**: one-time `setup-prepare` seed consumed when
  initializing `/data/installation`.

## 3. Sacred `Zero-Secret Worker` Invariant

Sandboxed execution workloads (`worker-v2` Mode 2 ephemeral Pods and `persistent_workspaces`
Unleash Pods running under `runtimeClassName: gvisor`) MUST NEVER gain access to OpenBao or ESO
identities:

- **Zero egress to `ovtp-secrets:8200`**:
  - Mode 2 worker policies in
    [`components/aifm-worker-v2-egress/networkpolicies.yaml`](../../../deploy/kubernetes/homelab/components/aifm-worker-v2-egress/networkpolicies.yaml)
    restrict `worker-v2` egress strictly to `ovpt-aifm/c12-orchestrator:8446`, `kube-dns:53`, and
    (in `c12-and-web-permits` Cloud mode only) `ai-guard-web-egress:3128`.
  - Persistent workspace policies in
    [`components/persistent-unleash-workspaces/networkpolicy.yaml`](../../../deploy/kubernetes/homelab/components/persistent-unleash-workspaces/networkpolicy.yaml)
    restrict `persistent-unleash-workspace` egress strictly to `gateway:8443`,
    `ovpt-aifm/engine-v1:8447`, and `kube-dns:53`.
  - **No `NetworkPolicy` in `deploy/k8s/eso/`** opens `ovtp-secrets:8200` to any `ai-guard` Pod
    (neither workers nor `gateway`), because OpenBao communication stays confined inside
    `ovtp-secrets` between `external-secrets` and `openbao`.
- **Zero `eso-*` ServiceAccount on workers**: `ServiceAccount/eso-ai-guard-auth` has
  `automountServiceAccountToken: false` and is referenced exclusively by `SecretStore/openbao-ai-guard`.
  Workers never receive an OpenBao Kubernetes auth role, vault token, or `Secret` list/get RBAC.

## 4. `OPUS-176` `k8s.token` Exclusion

`Secret/ai-guard-interconnect-tokens` currently carries `k8s.token`, a short-lived 24 h Kubernetes
`TokenRequest` bearer token (`OPUS-176`) used by `gateway` to manage sandbox Pods. Storing an
ephemeral 24 h API-server token in a static KV store would degrade its security lifecycle and cause
stale-token failures.

Therefore:

1. OpenBao KV `ovpt/<env>/ai-guard/cloud/interconnect` stores **9 keys** (excluding `k8s.token`),
   and `ovpt/<env>/ai-guard/airgap/interconnect` stores **8 keys** (excluding `k8s.token` and
   without `egress-mediator.token`).
2. During Phase 2 Cutover (both **Step 3a** and **Step 3b**),
   `ExternalSecret/ai-guard-interconnect-tokens` **MUST keep `creationPolicy: Merge`** (and
   `deletionPolicy: Retain`). Setting `creationPolicy: Owner` while `k8s.token` is still inside
   `Secret/ai-guard-interconnect-tokens` would cause ESO to prune `k8s.token` on the next
   reconciliation cycle.
3. Transitioning `ai-guard-interconnect-tokens` to `creationPolicy: Owner` is permitted **only
   after** `gateway` consumes `k8s.token` via a native projected `ServiceAccountToken` volume.

## 5. Rust Hot-Reload Compatible with Kubernetes `..data` Symlinks (`<= 60 s`)

### 5.1 Why Legacy Mounts Blocked Zero-Restart Rotation

Previously, `ai-guard` manifests mounted Secret keys either via `subPath` (in
[`base/gateway.yaml`](../../../deploy/kubernetes/homelab/base/gateway.yaml),
[`components/interconnect-aifm-guardport/gateway-mtls-patch.yaml`](../../../deploy/kubernetes/homelab/components/interconnect-aifm-guardport/gateway-mtls-patch.yaml),
and
[`components/airgap-local-llm/gateway-airgap-patch.yaml`](../../../deploy/kubernetes/homelab/components/airgap-local-llm/gateway-airgap-patch.yaml))
or via one-shot `initContainer` copies (`interconnect-prepare` into `/data/interconnect-secrets/`,
and `stage-private` in
[`components/web-egress-mediator/deployment.yaml`](../../../deploy/kubernetes/homelab/components/web-egress-mediator/deployment.yaml)
into `emptyDir/mediator-private`).

Kubernetes **never updates `subPath` Secret mounts in place**, and `initContainers` execute only
once at Pod startup — meaning any Secret rotation in OpenBao previously required a Pod restart.

### 5.2 Atomic Directory Mounts (`..data`) & Rust Hot-Reload

When a Secret is mounted as a **read-only directory** (no `subPath`), kubelet projects each key as
a symlink through an atomic timestamped directory:

```text
/run/interconnect-tokens/aifm-read.token -> ..data/aifm-read.token
/run/interconnect-tokens/..data          -> ..2026_12_25_18_30_00.123456789/
```

When ESO updates the Kubernetes `Secret`, kubelet writes the new snapshot directory and atomically
swaps the `..data` symlink. `ai-guard`'s Rust hot-reload layer
([`src/secret_reload.rs`](../../../src/secret_reload.rs), `SecretFilePolicy`) strictly validates
kubelet `AtomicWriter` `..data` projections (`<mount>/<name> -> ..data/<name>`, single-component
`..data -> ..[0-9A-Za-z._-]+`, `nlink == 1`, owner `root` or effective UID, non-writable secret
modes `0400`/`0440`/`0600`/`0640`, rejecting `0644`, hardlinks, arbitrary symlinks, and empty or
corrupted files fail-closed while preserving the last known-good snapshot atomically in `ArcSwap`
with zeroized/redacted `Debug`), enabling **zero-restart hot-reload (`<= 60 s`)** for:

| Credential Family | Secret & Key(s) | Runtime Path (Phase 2 Hot-Reload) | Consumer |
| --- | --- | --- | --- |
| **AIFM Bearer tokens** | `ai-guard-interconnect-tokens`: `aifm-read.token`, `aifm-policy-admin.token`, `aifm-mission-operator.token` | `/run/interconnect-tokens/*.token` | `gateway` (Mode 2 AIFM auth) |
| **GuardPort Bearer & HMAC** | `ai-guard-interconnect-tokens`: `guard-v1-runner.token`, `guard-v1-viewer.token`, `dam-guardport-runner.token`, `guard-v1-hmac.key` | `/run/interconnect-tokens/*` | `gateway` (Mode 3 GuardPort v1.1) |
| **JEV API key (Cloud only)** | `ai-guard-jev-secret`: `jev.key` | `/run/secrets/jev.key` *(directory mount at `/run/secrets`)* | `gateway` (`JEV_API_KEY_FILE`) |
| **Web Egress Mediator token (Cloud only)** | `ai-guard-interconnect-tokens` & `ai-guard-web-egress-config`: `egress-mediator.token` | `/run/interconnect-tokens/egress-mediator.token` (`gateway`) · `/run/mediator/egress-mediator.token` (`ai-guard-web-egress`) | `gateway` & `ai-guard-web-egress` |

End-to-end rotation latency budget (`<= 60 s`, **0 Pod restart**):
1. Operator updates the secret in OpenBao KV v2.
2. ESO pulls the new version within `refreshInterval: 15s` and patches the Kubernetes `Secret`.
3. Kubelet syncs the projected directory and atomically flips `..data` (typically `10–30 s`).
4. `ai-guard` detects the updated `..data` target / file state and reloads the credential in memory.

Ready-to-apply Phase 2 Strategic Merge patches removing `subPath` / static copies live alongside the
cutover overlays:
- Cloud: [`deploy/k8s/eso/cutover/dev/cloud/gateway-hotreload-patch.yaml`](../../../deploy/k8s/eso/cutover/dev/cloud/gateway-hotreload-patch.yaml),
  [`deploy/k8s/eso/cutover/dev/cloud/web-egress-hotreload-patch.yaml`](../../../deploy/k8s/eso/cutover/dev/cloud/web-egress-hotreload-patch.yaml)
  (and QA equivalents under `deploy/k8s/eso/cutover/qa/cloud/`).
- Airgap: [`deploy/k8s/eso/cutover/dev/airgap/gateway-hotreload-patch.yaml`](../../../deploy/k8s/eso/cutover/dev/airgap/gateway-hotreload-patch.yaml)
  (and QA equivalent under `deploy/k8s/eso/cutover/qa/airgap/`).

## 6. Rollout Procedure: Phase 1 Staging → Phase 2 Cutover (`Merge` → `Owner`)

### Phase 1 — Additive Staging Mirror (`0` Live Impact, `0` Pod Restart)

1. Validate all 4 staging Kustomize targets with server-side dry-run:
   ```sh
   source ~/homelab-k8s/env.sh
   for stack in cloud airgap; do
     kubectl --context dev apply --dry-run=server -k "deploy/k8s/eso/staging/dev/${stack}"
     kubectl --context qa  apply --dry-run=server -k "deploy/k8s/eso/staging/qa/${stack}"
   done
   ```
2. Apply `deploy/k8s/eso/staging/<env>/<stack>` (reconciles only isolated `*-eso-staging` Secrets
   with `creationPolicy: Owner`, `deletionPolicy: Retain`, label
   `ovtp.io/openbao-stage: phase1-staging-mirror`).
3. Confirm `SecretStore/openbao-ai-guard` reports `Ready=True` and every `*-eso-staging`
   `ExternalSecret` (`7/7` Cloud, `6/6` Airgap) reports `Ready=True` (`SecretSynced`) with 100 %
   SHA-256 key-by-key parity against live Secrets (recorded in compliance reports
   `m189-p1-v2-dev.json` and `m189-p1-v2-qa.json`).

### Phase 2 — Live Cutover (Only After Explicit Cutover GO; `DEV` Before `QA`)

1. **Pre-flight server-side dry-run** on the target cutover overlay:
   ```sh
   source ~/homelab-k8s/env.sh
   kubectl --context dev apply --dry-run=server -k deploy/k8s/eso/cutover/dev/cloud
   kubectl --context dev apply --dry-run=server -k deploy/k8s/eso/cutover/dev/airgap
   ```
2. **Step 3a — Safe adoption (`creationPolicy: Merge`, `deletionPolicy: Retain`)**:
   - Apply `deploy/k8s/eso/cutover/<env>/<stack>` (label `ovtp.io/openbao-stage: phase2-cutover-ready`).
   - Verify every live `ExternalSecret` reaches `Ready=True` (`SecretSynced`).
   - Verify `Secret/ai-guard-interconnect-tokens` still retains `k8s.token` (`OPUS-176`) and Airgap
     `Secret/ovtp-local-llm-client-tls` preserves immutable `type: kubernetes.io/tls`.
3. **Step 3b — Ownership transition (`Merge` → `Owner`, keep `deletionPolicy: Retain`)**:
   - Transition ONLY the autonomous Secrets (`6` in Cloud, `5` in Airgap, keeping
     `target.template.type: kubernetes.io/tls` on Airgap `ovtp-local-llm-client-tls`) from
     `creationPolicy: Merge` to `creationPolicy: Owner`.
   - **KEEP `ai-guard-interconnect-tokens` on `creationPolicy: Merge`** until `OPUS-176` `k8s.token`
     is migrated to a native projected `ServiceAccountToken` volume.
4. **Enable `..data` hot-reload directory mounts** (once `ai-guard` pods run the `..data`-compatible
   image and `aifm-config.json` / `guard-v1-config.json` reference `/run/interconnect-tokens/*`):
   - Validate and apply `gateway-hotreload-patch.yaml` (and `web-egress-hotreload-patch.yaml` in
     Cloud), then verify a live token rotation propagates in `<= 60 s` with zero Pod restart.
5. **Cleanup**: once Phase 2 is validated end-to-end (interconnect + Airgap LLM checks passing),
   remove the Phase 1 `*-eso-staging` `ExternalSecret` objects and their mirror `*-eso-staging`
   Secrets.

## 7. Short-Lived mTLS PKI Role (`pki_int/roles/ai-guard-mtls`, TTL 24 h)

OpenBao's intermediate PKI engine (`pki_int`) already defines the dedicated role
`pki_int/roles/ai-guard-mtls` on both DEV and QA with:

| Parameter | Configured Value |
| --- | --- |
| Role path | `pki_int/roles/ai-guard-mtls` |
| Key algorithm | ECDSA P-256 (`key_type: ec`, `key_bits: 256`) |
| Lifetime | `ttl: 24h`, `max_ttl: 24h` |
| Allowed domains | `ai-guard.svc.cluster.local`, `ai-guard-airgap.svc.cluster.local` (`allow_subdomains: true`, `allow_bare_domains: false`) |
| Key usage flags | `server_flag: true`, `client_flag: true`, `require_cn: true` |

In Phase 2+, this 24 h short-lived PKI role backs automated certificate issuance and renewal (via
`cert-manager` Vault/OpenBao `Issuer` or ESO PKI integration) for `gateway-mtls:8443`
(`ai-guard-mtls-server-tls`) and `unleash-worker-mtls`, replacing long-lived static certificates
while preserving the `Zero-Secret worker` boundary (workers never authenticate to OpenBao PKI
directly).

---

Version française : [OPENBAO_ESO.fr.md](OPENBAO_ESO.fr.md) ·
ESO manifests: [deploy/k8s/eso/README.md](../../../deploy/k8s/eso/README.md) ·
HA guide: [HA.md](HA.md) ·
General Kubernetes setup: [README.md](README.md) ·
Homelab deployment: [deploy/kubernetes/homelab/README.md](../../../deploy/kubernetes/homelab/README.md).
