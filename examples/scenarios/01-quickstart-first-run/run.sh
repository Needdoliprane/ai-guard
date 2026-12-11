#!/usr/bin/env bash
# Scénario 01 — Premier démarrage, découverte & verify-audit (utilisé par `make demo`)
# Délègue 100 % de la logique au gateway Rust et à `agentsandbox verify-audit`.
set -euo pipefail

GATEWAY_PORT="${GATEWAY_PORT:-8787}"
DASHBOARD_PORT="${DASHBOARD_PORT:-4000}"
CONFIG_ROOT="${AIGUARD_CONFIG:-$HOME/.ai-guard-dev}"
TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/ai-guard-target}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --gateway-port) GATEWAY_PORT="$2"; shift 2 ;;
    --dashboard-port) DASHBOARD_PORT="$2"; shift 2 ;;
    --config-root) CONFIG_ROOT="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    *) printf '[ERREUR] Option inconnue : %s\n' "$1" >&2; exit 2 ;;
  esac
done

GW="http://127.0.0.1:${GATEWAY_PORT}"
DB="http://127.0.0.1:${DASHBOARD_PORT}"

printf '\n================================================================================\n'
printf '  Scénario 01 — Découverte ai-guard (santé -> autorisé -> refusé -> audit)\n'
printf '================================================================================\n\n'

printf '[1/5] Vérification de santé Gateway (%s) & Dashboard (%s)...\n' "$GW" "$DB"
if ! curl -sf --max-time 3 "${GW}/healthz" >/dev/null 2>&1; then
  printf '[ERREUR] Le Gateway ne répond pas sur %s.\n' "$GW" >&2
  printf '[AIDE]   Lancez d’abord : make quickstart  (ou make up-native / make up)\n' >&2
  exit 1
fi
printf '      -> Gateway /healthz   : OK\n'
if curl -sf --max-time 3 "${DB}/healthz" >/dev/null 2>&1; then
  printf '      -> Dashboard /healthz : OK (%s)\n' "$DB"
else
  printf '      -> Dashboard /healthz : non joignable sur %s (le Gateway seul reste testable)\n' "$DB"
fi

printf '\n[2/5] Contrôle fail-closed sans jeton & authentification nominative...\n'
noauth_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "${GW}/api/v1/human/identity")"
if [ "$noauth_code" != "401" ]; then
  printf '[ERREUR] Un appel sans jeton a renvoyé HTTP %s (attendu 401).\n' "$noauth_code" >&2
  exit 1
fi
printf '      -> Requête sans jeton : HTTP 401 (refusé fail-closed)\n'

CRED=""
for candidate in \
  "${CONFIG_ROOT}/native-sqlite/native/closure/initial-operator/credential" \
  "${CONFIG_ROOT}/docker-sqlite/native-local/credential" \
  "${CONFIG_ROOT}/broker-docker/native/closure/initial-operator/credential" \
  "${CONFIG_ROOT}/native-aifm/native/closure/initial-operator/credential"; do
  if [ -f "$candidate" ]; then
    CRED="$candidate"
    break
  fi
done
if [ -z "$CRED" ]; then
  printf '[ERREUR] Aucun fichier credential 0600 trouvé sous %s.\n' "$CONFIG_ROOT" >&2
  printf '[AIDE]   Lancez `make quickstart` pour initialiser un opérateur local.\n' >&2
  exit 1
fi

unset TOKEN
TOKEN="$(cat "$CRED")"
authenticated_curl() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -H @- "$@"
}
ID_JSON="$(authenticated_curl -sf --max-time 5 "${GW}/api/v1/human/identity")"
CTX_LINE="$(python3 - "$ID_JSON" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
ctxs = d.get("contexts") or d.get("available_contexts") or []
chosen = next((c for c in ctxs if c.get("mode") == "administration"), ctxs[0] if ctxs else {})
ctx_header = chosen.get("id") or chosen.get("header_value") or chosen.get("context") or ""
principal = (d.get("principal") or {}).get("display_name") or (d.get("identity") or {}).get("display_name") or "opérateur local"
tenant = chosen.get("tenant_id") or d.get("tenant_id") or "tenant-local"
print(f"{ctx_header}|{principal}|{tenant}")
PY
)"
CTX_HEADER="${CTX_LINE%%|*}"
REST="${CTX_LINE#*|}"
OP_NAME="${REST%%|*}"
TENANT="${REST#*|}"
printf '      -> Connecté en tant que : %s (tenant: %s, jeton lu depuis %s)\n' "$OP_NAME" "$TENANT" "$CRED"

printf '\n[3/5] Simulation d’une action AUTORISÉE (lecture /workspace/README.md)...\n'
ALLOW_JSON="$(authenticated_curl -sf --max-time 5 \
  -H "X-AiGuard-Context: ${CTX_HEADER}" \
  -H "Content-Type: application/json" \
  -d '{"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/README.md"}' \
  "${GW}/api/v1/human/policy/simulate")"
python3 - "$ALLOW_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
verdict = str(r.get("verdict") or r.get("decision") or "unknown")
reason = r.get("summary_fr") or r.get("reason_code") or ""
print(f"      -> Décision : {verdict.upper()}  ({reason})")
assert verdict.lower() == "allow", f"attendu allow, reçu {verdict}: {r}"
PY

printf '\n[4/5] Simulation d’actions REFUSÉES (/etc/shadow & SSRF 169.254.169.254)...\n'
DENY_JSON="$(authenticated_curl -sf --max-time 5 \
  -H "X-AiGuard-Context: ${CTX_HEADER}" \
  -H "Content-Type: application/json" \
  -d '{"version":1,"kind":"action","action_kind":"file_read","target":"/etc/shadow"}' \
  "${GW}/api/v1/human/policy/simulate")"
python3 - "$DENY_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
verdict = str(r.get("verdict") or r.get("decision") or "unknown")
reason = r.get("summary_fr") or r.get("reason_code") or ""
print(f"      -> Lecture /etc/shadow        : {verdict.upper()}  ({reason})")
assert verdict.lower() in ("deny", "review", "require_approval"), f"décision inattendue: {verdict}: {r}"
PY

SSRF_JSON="$(authenticated_curl -sf --max-time 5 \
  -H "X-AiGuard-Context: ${CTX_HEADER}" \
  -H "Content-Type: application/json" \
  -d '{"version":1,"kind":"egress_policy_preview","selector":"tenant","destinations":[{"host":"api.github.com","port":443,"protocol":"https"},{"host":"169.254.169.254","port":80,"protocol":"http"}]}' \
  "${GW}/api/v1/human/policy/simulate")"
unset TOKEN
python3 - "$SSRF_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
conflicts = r.get("conflicts") or []
errs = [c for c in conflicts if str(c.get("severity", "")).lower() == "error"]
print(f"      -> Prévisualisation Egress    : api.github.com:443 validé, 169.254.169.254:80 BLOQUÉ ({len(errs)} conflit(s) bloquant(s))")
assert errs, f"SSRF 169.254.169.254 aurait dû produire un conflit bloquant: {r}"
PY

printf '\n[5/5] Vérification cryptographique de la chaîne d’audit (agentsandbox verify-audit)...\n'
BIN=""
for b in "${TARGET_DIR}/debug/agentsandbox" "${TARGET_DIR}/release/agentsandbox" "./target/debug/agentsandbox" "./target/release/agentsandbox"; do
  if [ -x "$b" ]; then BIN="$b"; break; fi
done
if [ -z "$BIN" ]; then
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --offline --bin agentsandbox >/dev/null
  BIN="${TARGET_DIR}/debug/agentsandbox"
fi
AUDIT_OUT="$("$BIN" verify-audit --gateway "$GW" --credential-file "$CRED")"
python3 -c '
import json, sys
a = json.loads(sys.argv[1])
valid = a.get("valid")
count = a.get("event_count", a.get("events_verified", "?"))
print(f"      -> Chaîne d’audit SQLite      : valid={valid} ({count} événements chaînés vérifiés)")
assert valid is True, f"verify-audit non valide: {a}"
' "$AUDIT_OUT"

printf '\n[PASS] Scénario 01 terminé avec succès. Ouvrez le Dashboard : %s\n\n' "$DB"
