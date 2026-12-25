# OpenBao + External Secrets Operator (`ai-guard`)

Declarative, strictly namespace-scoped Kustomize manifests for synchronizing `ai-guard` secrets
from OpenBao (`kv-v2`) into Kubernetes via External Secrets Operator (`external-secrets.io/v1`),
covering both **Cloud** (`ai-guard`) and **Airgap** (`ai-guard-airgap`) stacks across **DEV** and
**QA** (`8` Kustomize targets total).

Full architecture, security invariants, Rust hot-reload design, and cutover runbook:
- English: [docs/setup/kubernetes/OPENBAO_ESO.md](../../../docs/setup/kubernetes/OPENBAO_ESO.md)
- Français : [docs/setup/kubernetes/OPENBAO_ESO.fr.md](../../../docs/setup/kubernetes/OPENBAO_ESO.fr.md)

## Security Guardrails (Non-Negotiable)

- **Option B strictly namespace-scoped**: **0 `ClusterRole`**, **0 `ClusterRoleBinding`**,
  **0 `ClusterSecretStore`**, and **0 `Role` listing `secrets`** in this tree (per-namespace ESO
  RBAC `Role/external-secrets-namespace` is provisioned centrally by platform Ops in `ovtp-ops`).
- **Zero-Secret worker invariant**: ephemeral gVisor `worker-v2` Pods and `persistent_workspaces`
  Pods NEVER receive a `NetworkPolicy` allowing egress to `ovtp-secrets:8200`, NEVER use
  `ServiceAccount/eso-ai-guard-auth`, and NEVER authenticate to OpenBao.
- **Strict TLS pinning**: `SecretStore/openbao-ai-guard` validates
  `https://openbao.ovtp-secrets.svc.cluster.local:8200` against `ConfigMap/ovtp-identity-config`
  key `ca.crt`.
- **Cloud vs Airgap & DEV vs QA isolation**:
  - Cloud (`ai-guard`, role `eso-ai-guard-cloud`, **7** `ExternalSecret` objects) reads ONLY
    `ovpt/<env>/ai-guard/cloud/*`.
  - Airgap (`ai-guard-airgap`, role `eso-ai-guard-airgap`, **6** `ExternalSecret` objects) reads
    ONLY `ovpt/<env>/ai-guard/airgap/*` — **ZERO** `ai-guard-web-egress-config`, **ZERO**
    `ai-guard-jev-secret`, **ZERO** `egress-mediator.token`, and **ZERO** Cloud LLM credentials.
- **OPUS-176 exclusion**: the ephemeral 24 h Kubernetes `TokenRequest` key `k8s.token` is
  strictly excluded from OpenBao KV `ovpt/<env>/ai-guard/<stack>/interconnect` and remains native
  Kubernetes-managed.

## Kustomize Matrix (`8` Targets)

| Stage | Env | Stack | Namespace | Kustomize Path | Secrets | `creationPolicy` / `deletionPolicy` |
| --- | --- | --- | --- | --- | --- | --- |
| **Phase 1 — Staging mirror** | `dev` | Cloud | `ai-guard` | `deploy/k8s/eso/staging/dev/cloud` | 7 (`*-eso-staging`) | `Owner` / `Retain` |
| **Phase 1 — Staging mirror** | `dev` | Airgap | `ai-guard-airgap` | `deploy/k8s/eso/staging/dev/airgap` | 6 (`*-eso-staging`) | `Owner` / `Retain` |
| **Phase 1 — Staging mirror** | `qa` | Cloud | `ai-guard` | `deploy/k8s/eso/staging/qa/cloud` | 7 (`*-eso-staging`) | `Owner` / `Retain` |
| **Phase 1 — Staging mirror** | `qa` | Airgap | `ai-guard-airgap` | `deploy/k8s/eso/staging/qa/airgap` | 6 (`*-eso-staging`) | `Owner` / `Retain` |
| **Phase 2 — Cutover (NOT applied in Phase 1)** | `dev` | Cloud | `ai-guard` | `deploy/k8s/eso/cutover/dev/cloud` | 7 (live names) | `Merge` / `Retain` |
| **Phase 2 — Cutover (NOT applied in Phase 1)** | `dev` | Airgap | `ai-guard-airgap` | `deploy/k8s/eso/cutover/dev/airgap` | 6 (live names) | `Merge` / `Retain` |
| **Phase 2 — Cutover (NOT applied in Phase 1)** | `qa` | Cloud | `ai-guard` | `deploy/k8s/eso/cutover/qa/cloud` | 7 (live names) | `Merge` / `Retain` |
| **Phase 2 — Cutover (NOT applied in Phase 1)** | `qa` | Airgap | `ai-guard-airgap` | `deploy/k8s/eso/cutover/qa/airgap` | 6 (live names) | `Merge` / `Retain` |

## Phase 2 Ready-to-Apply Hot-Reload Directory Mount Patches (`..data`)

Each `cutover/<env>/<stack>/` directory also ships companion Strategic Merge patch files
(intentionally outside `kustomization.yaml` `resources:` so `kubectl apply -k` only reconciles ESO
objects) that replace static `subPath` / startup-only `initContainer` Secret copies with read-only
directory mounts (`..data` atomic symlink swap) for `<= 60 s` zero-restart Rust hot-reload:

- Cloud (`cutover/{dev,qa}/cloud/`): `gateway-hotreload-patch.yaml`, `web-egress-hotreload-patch.yaml`
- Airgap (`cutover/{dev,qa}/airgap/`): `gateway-hotreload-patch.yaml`

> [!IMPORTANT]
> In Phase 2 Step 3b (`Merge` → `Owner`), transition **only** the autonomous Secrets to
> `creationPolicy: Owner` (preserving `deletionPolicy: Retain` and `template.type: kubernetes.io/tls`
> on Airgap `ovtp-local-llm-client-tls`). **KEEP `ai-guard-interconnect-tokens` on
> `creationPolicy: Merge`** until OPUS-176 `k8s.token` moves to a native projected
> `ServiceAccountToken` volume.

## Server-Side Validation (`--dry-run=server`, Read-Only)

```sh
source ~/homelab-k8s/env.sh
for stage in staging cutover; do
  for stack in cloud airgap; do
    kubectl --context dev apply --dry-run=server -k "deploy/k8s/eso/${stage}/dev/${stack}"
    kubectl --context qa  apply --dry-run=server -k "deploy/k8s/eso/${stage}/qa/${stack}"
  done
done
```

Dry-run validation of the companion Phase 2 hot-reload patches:

```sh
source ~/homelab-k8s/env.sh
for env in dev qa; do
  kubectl --context "$env" -n ai-guard patch deploy gateway --type=strategic --dry-run=server \
    --patch-file "deploy/k8s/eso/cutover/${env}/cloud/gateway-hotreload-patch.yaml"
  kubectl --context "$env" -n ai-guard patch deploy ai-guard-web-egress --type=strategic --dry-run=server \
    --patch-file "deploy/k8s/eso/cutover/${env}/cloud/web-egress-hotreload-patch.yaml"
  kubectl --context "$env" -n ai-guard-airgap patch deploy gateway --type=strategic --dry-run=server \
    --patch-file "deploy/k8s/eso/cutover/${env}/airgap/gateway-hotreload-patch.yaml"
done
```
