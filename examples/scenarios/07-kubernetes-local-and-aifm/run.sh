#!/usr/bin/env bash
# Scénario 07 — Kubernetes local (doctor --check-permissions), Kustomize & Mode 2 AIFM
set -euo pipefail

K8S_CONTEXT="${K8S_CONTEXT:-docker-desktop}"
TARGET_DIR="${CARGO_TARGET_DIR:-./target}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --k8s-context) K8S_CONTEXT="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    *) printf '[ERREUR] Option inconnue : %s\n' "$1" >&2; exit 2 ;;
  esac
done

printf '\n================================================================================\n'
printf '  Scénario 07 — Kubernetes local (doctor --check-permissions) & Mode 2 AIFM\n'
printf '================================================================================\n\n'

printf '[1/3] Rendu Kustomize hors ligne des overlays DEV/QA...\n'
for tool in kubectl python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf '[NOT_RUN] Prérequis manquant : %s.\n' "$tool" >&2
    exit 2
  fi
done
for dir in \
  deploy/kubernetes/homelab/overlays/dev \
  deploy/kubernetes/homelab/overlays/qa; do
  kubectl kustomize "$dir" >/dev/null
  printf '      -> Kustomize OK : %s\n' "$dir"
done

printf '\n[2/3] Lecture JSON de l’exemple public Mode 2 AIFM...\n'
python3 - <<'PY'
import json
json.load(open("docs/examples/aifm-config.example.json"))
print("      -> JSON parsable ; schéma AIFM et démarrage du service non vérifiés.")
PY

printf '\n[3/3] Diagnostic HTTPS live `agentsandbox kubernetes doctor --check-permissions` (%s)...\n' "$K8S_CONTEXT"
if ! kubectl --context "$K8S_CONTEXT" --request-timeout=5s get ns kube-system >/dev/null 2>&1; then
  printf '[NOT_RUN] Cluster Kubernetes indisponible ou contrôle initial non autorisé.\n' >&2
  exit 2
fi

if [ ! -f "${K8S_AUTHORITY_FILE:-}" ] || [ ! -f "${K8S_CA_FILE:-}" ]; then
  printf '[NOT_RUN] Fournir K8S_AUTHORITY_FILE et K8S_CA_FILE déjà préparés pour doctor.\n' >&2
  exit 2
fi
AUTH_FLAGS=()
if [ -f "${K8S_TOKEN_FILE:-}" ] && [ -z "${K8S_CLIENT_CERT_FILE:-}" ] && [ -z "${K8S_CLIENT_KEY_FILE:-}" ]; then
  AUTH_FLAGS=(--token-file "$K8S_TOKEN_FILE")
elif [ -z "${K8S_TOKEN_FILE:-}" ] && [ -f "${K8S_CLIENT_CERT_FILE:-}" ] && [ -f "${K8S_CLIENT_KEY_FILE:-}" ]; then
  AUTH_FLAGS=(--client-cert-file "$K8S_CLIENT_CERT_FILE" --client-key-file "$K8S_CLIENT_KEY_FILE")
else
  printf '[NOT_RUN] Fournir un token existant OU une paire client existante, par références de fichiers.\n' >&2
  exit 2
fi

BIN=""
for b in "${TARGET_DIR}/debug/agentsandbox" "${TARGET_DIR}/release/agentsandbox" "./target/debug/agentsandbox" "./target/release/agentsandbox"; do
  if [ -x "$b" ]; then BIN="$b"; break; fi
done
if [ -z "$BIN" ]; then
  if ! command -v cargo >/dev/null 2>&1; then
    printf '[NOT_RUN] Binaire agentsandbox absent et Cargo indisponible.\n' >&2
    exit 2
  fi
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --offline --bin agentsandbox >/dev/null
  BIN="${TARGET_DIR}/debug/agentsandbox"
fi

printf '      -> Doctor utilise l’autorité explicite ; aucun credential n’est extrait du contexte kubectl.\n'
if ! DOC_OUT="$("$BIN" kubernetes doctor \
  --authority-file "$K8S_AUTHORITY_FILE" \
  --ca-file "$K8S_CA_FILE" \
  "${AUTH_FLAGS[@]}" \
  --check-permissions \
  --max-concurrent-attach 100)"; then
  printf '[NOT_RUN] Diagnostic Kubernetes non abouti ; aucune qualification acquise.\n' >&2
  exit 2
fi
python3 - "$DOC_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
diag = d["diagnostics"]
pre = d["prerequisites"]
print(f"      -> Version observée : {diag['server_version']} | namespace={diag['namespace']} | PSS={diag.get('namespace_pod_security_enforce_label')}")
print(f"      -> Revues RBAC      : {pre['permission_review_status']} ({len(pre['access_reviews'])} réponses SSAR)")
PY

printf '\n[OBSERVED] Rendus Kustomize 2/2, JSON parsable et rapport doctor obtenus.\n'
printf '[LIMITES] Examiner les refus et écarts du rapport ; doctor ne qualifie pas le runtime.\n'
printf '          Aucun Pod, effet NetworkPolicy, parcours Mode 2 ou refus HTTP 404 n’a été testé.\n\n'
