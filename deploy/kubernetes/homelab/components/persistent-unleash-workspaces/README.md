# Homelab Component — Persistent Unleash Workspaces (`aifm.persistent-workspace.v1`)

Optional Kustomize component providing the least-privilege RBAC (`ServiceAccount`, namespace-scoped `Role`/`RoleBinding`) and strict default-deny `NetworkPolicy` required when running **Mode 2 Persistent Unleash Workspaces** on Kubernetes (DEV & QA, Talos + PSS `restricted` + `gVisor`/`Kata` `RuntimeClass`).

## Guarantees

1. **Zero direct Ingress / Zero `hostPort`**: `unleash-web` pods listen only on their internal cluster IP (`TCP 3000`), reachable exclusively from `app: gateway` in namespace `ai-guard` via `/ui-proxy/workspaces/{workspace_id}/*`.
2. **Strict Egress isolation**: workspace pods can only reach `gateway:8443` (GuardPort v1.1 mTLS), `ovpt-aifm:8443` (AIFM C14 LLM Relay mTLS), and `kube-system:53` (DNS).
3. **Zero-Secret & PSS `restricted`**: `automountServiceAccountToken: false`, `runAsNonRoot: true`, UID/GID `1000:1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, dedicated `ReadWriteOncePod` PVC per workspace.

## Validation

```bash
kubectl --context dev apply --dry-run=server -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/rbac.yaml -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/networkpolicy.yaml
kubectl --context qa  apply --dry-run=server -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/rbac.yaml -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/networkpolicy.yaml
```
