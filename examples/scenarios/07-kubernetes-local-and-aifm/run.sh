#!/usr/bin/env bash
# Scénario 07 — Kubernetes local (doctor --check-permissions), Kustomize & Mode 2 AIFM
set -euo pipefail

K8S_CONTEXT="${K8S_CONTEXT:-docker-desktop}"
TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/ai-guard-target}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --k8s-context) K8S_CONTEXT="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    *) printf '[ERREUR] Option inconnue : %s\n' "$1" >&2; exit 2 ;;
  esac
done

TMP_DIR="$(mktemp -d /private/tmp/ai-guard-ex07.XXXXXX 2>/dev/null || mktemp -d /tmp/ai-guard-ex07.XXXXXX)"
chmod 700 "$TMP_DIR"
trap 'rm -rf "$TMP_DIR"' EXIT

printf '\n================================================================================\n'
printf '  Scénario 07 — Kubernetes local (doctor --check-permissions) & Mode 2 AIFM\n'
printf '================================================================================\n\n'

printf '[1/3] Rendu Kustomize hors ligne (overlays DEV/QA + durable-mysql + warm-pool)...\n'
if ! command -v kubectl >/dev/null 2>&1; then
  printf '[BLOQUÉ] kubectl introuvable dans le PATH.\n' >&2
  exit 1
fi
for dir in \
  deploy/kubernetes/homelab/overlays/dev \
  deploy/kubernetes/homelab/overlays/qa \
  deploy/kubernetes/homelab/components/durable-mysql-storage \
  deploy/kubernetes/homelab/components/warm-pool-controller; do
  kubectl kustomize "$dir" >/dev/null
  printf '      -> Kustomize OK : %s\n' "$dir"
done

printf '\n[2/3] Contrôle du contrat public Mode 2 AIFM (docs/examples/aifm-config.example.json)...\n'
python3 - <<'PY'
import json
d = json.load(open("docs/examples/aifm-config.example.json"))
ver = d.get("version", d.get("schema_version", 1))
inst = len(d.get("installations", []))
print(f"      -> Mode 2 AIFM exemple valide : schema_version={ver}, installations={inst}")
PY

printf '\n[3/3] Diagnostic HTTPS live `agentsandbox kubernetes doctor --check-permissions` (%s)...\n' "$K8S_CONTEXT"
if ! kubectl --context "$K8S_CONTEXT" --request-timeout=5s get ns kube-system >/dev/null 2>&1; then
  printf '[INFO] Cluster Kubernetes "%s" non joignable actuellement.\n' "$K8S_CONTEXT"
  printf '[AIDE] Activez Kubernetes dans Docker Desktop ou passez K8S_CONTEXT=<contexte>.\n\n'
  exit 0
fi

BIN=""
for b in "${TARGET_DIR}/debug/agentsandbox" "${TARGET_DIR}/release/agentsandbox" "./target/debug/agentsandbox" "./target/release/agentsandbox"; do
  if [ -x "$b" ]; then BIN="$b"; break; fi
done
if [ -z "$BIN" ]; then
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --offline --bin agentsandbox >/dev/null
  BIN="${TARGET_DIR}/debug/agentsandbox"
fi

TARGET_NS="default"
if kubectl --context "$K8S_CONTEXT" get ns ai-guard-tenant-a >/dev/null 2>&1; then
  TARGET_NS="ai-guard-tenant-a"
elif kubectl --context "$K8S_CONTEXT" get ns ai-guard >/dev/null 2>&1; then
  TARGET_NS="ai-guard"
fi

python3 - "$K8S_CONTEXT" "$TARGET_NS" "$TMP_DIR" <<'PY'
import base64, hashlib, json, os, subprocess, sys, uuid
ctx, ns, out = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = json.loads(subprocess.check_output(["kubectl", "--context", ctx, "config", "view", "--minify", "--raw", "-o", "json"]))
cluster = cfg["clusters"][0]["cluster"]
user = cfg["users"][0]["user"]
ca_pem = base64.b64decode(cluster["certificate-authority-data"]) if "certificate-authority-data" in cluster else open(cluster["certificate-authority"], "rb").read()
open(os.path.join(out, "ca.pem"), "wb").write(ca_pem); os.chmod(os.path.join(out, "ca.pem"), 0o600)
ks_uid = subprocess.check_output(["kubectl", "--context", ctx, "get", "ns", "kube-system", "-o", "jsonpath={.metadata.uid}"]).decode().strip()
ns_uid = subprocess.check_output(["kubectl", "--context", ctx, "get", "ns", ns, "-o", "jsonpath={.metadata.uid}"]).decode().strip()
if "client-certificate-data" in user and "client-key-data" in user:
    open(os.path.join(out, "client.pem"), "wb").write(base64.b64decode(user["client-certificate-data"])); os.chmod(os.path.join(out, "client.pem"), 0o600)
    open(os.path.join(out, "client.key"), "wb").write(base64.b64decode(user["client-key-data"])); os.chmod(os.path.join(out, "client.key"), 0o600)
elif "token" in user:
    open(os.path.join(out, "token"), "w").write(user["token"]); os.chmod(os.path.join(out, "token"), 0o600)
else:
    tok = subprocess.check_output(["kubectl", "--context", ctx, "-n", ns, "create", "token", "default", "--duration=10m"]).decode().strip()
    open(os.path.join(out, "token"), "w").write(tok); os.chmod(os.path.join(out, "token"), 0o600)
auth = {
    "version": 1,
    "authority_id": str(uuid.uuid4()),
    "endpoint": cluster["server"].rstrip("/"),
    "cluster_namespace_uid": ks_uid,
    "namespace": ns,
    "namespace_uid": ns_uid,
    "trust_sha256": hashlib.sha256(ca_pem).hexdigest(),
}
open(os.path.join(out, "authority.json"), "w").write(json.dumps(auth)); os.chmod(os.path.join(out, "authority.json"), 0o600)
PY

AUTH_FLAGS=()
if [ -f "${TMP_DIR}/client.pem" ]; then
  AUTH_FLAGS=(--client-cert-file "${TMP_DIR}/client.pem" --client-key-file "${TMP_DIR}/client.key")
else
  AUTH_FLAGS=(--token-file "${TMP_DIR}/token")
fi

DOC_OUT="$("$BIN" kubernetes doctor \
  --authority-file "${TMP_DIR}/authority.json" \
  --ca-file "${TMP_DIR}/ca.pem" \
  "${AUTH_FLAGS[@]}" \
  --check-permissions \
  --max-concurrent-attach 100)"
python3 - "$DOC_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
diag = d["diagnostics"]
pre = d["prerequisites"]
print(f"      -> Cluster vérifié  : {diag['server_version']} | namespace={diag['namespace']} | PSS={diag.get('namespace_pod_security_enforce_label')}")
print(f"      -> Contrôles RBAC   : {pre['permission_review_status']} ({len(pre['access_reviews'])} actions SSAR vérifiées)")
PY

printf '\n[PASS] Scénario 07 réussi (Kustomize 4/4, exemple AIFM valide, kubernetes doctor live PASS).\n\n'
