# Homelab Component — Persistent Unleash Workspaces (`aifm.persistent-workspace.v1`)

This Kustomize component defines least-privilege RBAC, network policies, and wildcard workspace UI Ingress for persistent Unleash workspaces. It is enabled in all four Homelab overlays (`overlays/dev`, `overlays/qa`, `overlays/homelab-dev-airgap`, and `overlays/homelab-qa-airgap`, with Stack 2 Airgap overlays patching the peer namespaces to `ai-guard-airgap`/`ovpt-aifm-airgap` and environment wildcard hosts). The manager role is bound to the `ai-guard-gateway` ServiceAccount, the API identity that ovtp-ops provisions for the gateway; the component never grants rights to the namespace `default` ServiceAccount. The role can read, create, patch and delete a named Secret but cannot list or watch Secrets.

Both DEV and QA platforms (`ovtp-app-baseline` / `ovtp-airgap-baseline`) exclude Pods labelled `ai-guard.ovpt.io/component=persistent-unleash-workspace` from wildcard egress. NetworkPolicies add up: the gateway still verifies every NetworkPolicy in the namespace fail-closed via the native Rust Kubernetes API client before launching any workspace Pod.

## Intended traffic and Pod settings

1. **Zero direct Ingress / Zero `hostPort`**: `unleash-web` pods listen only on their internal cluster IP (`TCP 3000`), reachable exclusively from `app: gateway` in namespace `ai-guard` via `/ui-proxy/workspaces/{workspace_id}/*`.
2. **Per-workspace isolated browser origin (`OPUS-033`)**: `ingress.yaml` publishes the wildcard host `*.ws.ai-guard.<env>.k8s.home.arpa` (`cert-manager.io/cluster-issuer: homelab-ca`, secret `ai-guard-ws-ui-tls`) directly from Traefik to `gateway:8787` (never through the `ingress` binary, which strips `Host` and refuses WebSocket `Upgrade`), paired with `NetworkPolicy/ai-guard-workspace-ui-traefik`. Provision the wildcard DNS record (`*.ws.ai-guard.<env>.k8s.home.arpa` -> Traefik LoadBalancer) and set `"ui_proxy_origin": "https://{workspace}.ws.ai-guard.<env>.k8s.home.arpa"` in `Secret/ai-guard-aifm-config` (never equal to the OIDC `web_origin`, which fails gateway startup closed). Patch the wildcard host in QA overlays when enabling QA.
3. Workspace egress targets `gateway-mtls.ai-guard.svc.cluster.local:8443` (GuardPort), `engine-v1.ovpt-aifm.svc.cluster.local:8447` (workspace relay) and CoreDNS on port 53 (only `k8s-app: kube-dns` Pods in `kube-system`). CoreDNS still forwards external names, so this policy alone does not stop DNS exfiltration. The gateway policy admits local workspace Pods on 8443. AIFM must configure the relay URL, authenticate the workspace caller and admit its traffic at the engine. See the [workspace contract](../../../../../docs/engineering/PERSISTENT_WORKSPACES_V1.md).
4. **Zero-Secret & PSS `restricted`**: `automountServiceAccountToken: false`, `runAsNonRoot: true`, UID/GID `1000:1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, dedicated `ReadWriteOncePod` PVC per workspace.

## Validation

Server dry runs check admission only. A real workspace must also reach GuardPort and invoke the engine's workspace relay over mTLS.

```bash
kubectl --context dev apply --dry-run=server -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/rbac.yaml -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/networkpolicy.yaml -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/ingress.yaml
kubectl --context qa  apply --dry-run=server -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/rbac.yaml -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/networkpolicy.yaml -f deploy/kubernetes/homelab/components/persistent-unleash-workspaces/ingress.yaml
```
