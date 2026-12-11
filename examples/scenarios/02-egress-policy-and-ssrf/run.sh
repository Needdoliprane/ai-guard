#!/usr/bin/env bash
# Scénario 02 — Politique Egress P1/G05, simulation & blocage SSRF
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GATEWAY_PORT="${GATEWAY_PORT:-8787}"
CONFIG_ROOT="${AIGUARD_CONFIG:-$HOME/.ai-guard-dev}"
TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/ai-guard-target}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --gateway-port) GATEWAY_PORT="$2"; shift 2 ;;
    --config-root) CONFIG_ROOT="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    *) printf '[ERREUR] Option inconnue : %s\n' "$1" >&2; exit 2 ;;
  esac
done

EPHEMERAL_DIR=""
EPHEMERAL_PID=""
cleanup() {
  if [ -n "$EPHEMERAL_PID" ] && kill -0 "$EPHEMERAL_PID" 2>/dev/null; then
    kill "$EPHEMERAL_PID" 2>/dev/null || true
    wait "$EPHEMERAL_PID" 2>/dev/null || true
  fi
  if [ -n "$EPHEMERAL_DIR" ]; then rm -rf "$EPHEMERAL_DIR"; fi
}
trap cleanup EXIT

find_bin() {
  for b in "${TARGET_DIR}/debug/agentsandbox" "${TARGET_DIR}/release/agentsandbox" "./target/debug/agentsandbox" "./target/release/agentsandbox"; do
    if [ -x "$b" ]; then printf '%s' "$b"; return 0; fi
  done
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --offline --bin agentsandbox >/dev/null
  printf '%s/debug/agentsandbox' "$TARGET_DIR"
}

printf '\n================================================================================\n'
printf '  Scénario 02 — Politique Egress P1/G05 & blocage SSRF\n'
printf '================================================================================\n\n'

GW="http://127.0.0.1:${GATEWAY_PORT}"
CRED=""
for candidate in \
  "${CONFIG_ROOT}/native-sqlite/native/closure/initial-operator/credential" \
  "${CONFIG_ROOT}/docker-sqlite/native-local/credential" \
  "${CONFIG_ROOT}/broker-docker/native/closure/initial-operator/credential"; do
  if [ -f "$candidate" ]; then CRED="$candidate"; break; fi
done

if ! curl -sf --max-time 2 "${GW}/healthz" >/dev/null 2>&1 || [ -z "$CRED" ]; then
  printf '[info] Aucune pile active sur :%s -> démarrage d’un gateway éphémère isolé...\n' "$GATEWAY_PORT"
  BIN="$(find_bin)"
  EPHEMERAL_DIR="$(mktemp -d /private/tmp/ai-guard-ex02.XXXXXX 2>/dev/null || mktemp -d /tmp/ai-guard-ex02.XXXXXX)"
  chmod 700 "$EPHEMERAL_DIR"
  "$BIN" human-sources initialize-native \
    --output-dir "${EPHEMERAL_DIR}/native" \
    --tenant-id tenant-egress-demo \
    --initial-operator-name "Demo Admin" \
    --initial-operator-organization "Demo Org" >/dev/null
  PORT_PAIR="$(python3 -c 'import socket; s1=socket.socket(); s1.bind(("127.0.0.1",0)); p1=s1.getsockname()[1]; s2=socket.socket(); s2.bind(("127.0.0.1",0)); p2=s2.getsockname()[1]; s1.close(); s2.close(); print(f"{p1} {p2}")')"
  P_GW="${PORT_PAIR%% *}"
  P_CTL="${PORT_PAIR##* }"
  cp policies/default.json "${EPHEMERAL_DIR}/policy.json" && chmod 600 "${EPHEMERAL_DIR}/policy.json"
  "$BIN" gateway \
    --listen "127.0.0.1:${P_GW}" \
    --control-listen "127.0.0.1:${P_CTL}" \
    --human-source-mode owned_sources \
    --tenants-file "${EPHEMERAL_DIR}/native/tenants.json" \
    --human-sources-manifest "${EPHEMERAL_DIR}/native/closure/manifest.json" \
    --human-control-config-revision 1 \
    --policy "${EPHEMERAL_DIR}/policy.json" >"${EPHEMERAL_DIR}/gw.log" 2>&1 &
  EPHEMERAL_PID="$!"
  GW="http://127.0.0.1:${P_GW}"
  CRED="${EPHEMERAL_DIR}/native/closure/initial-operator/credential"
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    curl -sf --max-time 1 "${GW}/healthz" >/dev/null 2>&1 && break
    sleep 1
  done
fi

unset TOKEN
TOKEN="$(cat "$CRED")"
authenticated_curl() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -H @- "$@"
}
ID_JSON="$(authenticated_curl -sf --max-time 5 "${GW}/api/v1/human/identity")"
CTX_HEADER="$(python3 - "$ID_JSON" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
ctxs = d.get("contexts") or d.get("available_contexts") or []
chosen = next((c for c in ctxs if c.get("mode") == "administration"), ctxs[0] if ctxs else {})
print(chosen.get("id") or chosen.get("header_value") or "")
PY
)"

printf '[1/3] Simulation liste blanche PROPRE (api.github.com:443, crates.io:443)...\n'
CLEAN_JSON="$(authenticated_curl -sf --max-time 5 \
  -H "X-AiGuard-Context: ${CTX_HEADER}" \
  -H "Content-Type: application/json" \
  -d '{"version":1,"kind":"egress_policy_preview","selector":"tenant","destinations":[{"host":"api.github.com","port":443,"protocol":"https"},{"host":"crates.io","port":443,"protocol":"https"}]}' \
  "${GW}/api/v1/human/policy/simulate")"
python3 - "$CLEAN_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
conflicts = r.get("conflicts") or []
errs = [c for c in conflicts if str(c.get("severity", "")).lower() == "error"]
print(f"      -> Résultat : {len(errs)} erreur(s) bloquante(s) -> liste blanche VALIDE (verdict={r.get('verdict')})")
assert len(errs) == 0, f"erreurs inattendues: {errs}"
PY

printf '\n[2/3] Simulation liste contenant SSRF (169.254.169.254), RFC1918 (10.0.0.1) & loopback (127.0.0.1)...\n'
BAD_JSON="$(authenticated_curl -sf --max-time 5 \
  -H "X-AiGuard-Context: ${CTX_HEADER}" \
  -H "Content-Type: application/json" \
  --data-binary "@${SCRIPT_DIR}/egress-policy.example.json" \
  "${GW}/api/v1/human/policy/simulate")"
python3 - "$BAD_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
conflicts = r.get("conflicts") or []
errs = [c for c in conflicts if str(c.get("severity", "")).lower() == "error"]
for c in errs:
    code = c.get("code") or "blocked"
    msg = c.get("message_fr") or c.get("message_en") or c.get("field") or ""
    print(f"      -> BLOQUÉ [{code}] {msg}")
assert len(errs) >= 3, f"attendu >= 3 blocages SSRF/privé/loopback, reçu {len(errs)}: {r}"
PY

printf '\n[3/3] Simulation connexion réseau vers un domaine inconnu (unapproved.example.test:443)...\n'
UNK_JSON="$(authenticated_curl -sf --max-time 5 \
  -H "X-AiGuard-Context: ${CTX_HEADER}" \
  -H "Content-Type: application/json" \
  -d '{"version":1,"kind":"action","action_kind":"network_connect","target":"unapproved.example.test:443"}' \
  "${GW}/api/v1/human/policy/simulate")"
unset TOKEN
python3 - "$UNK_JSON" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
verdict = str(r.get("verdict") or r.get("decision") or "unknown").lower()
reason = r.get("summary_fr") or r.get("reason_code") or ""
print(f"      -> Décision domaine inconnu : {verdict.upper()}  ({reason})")
assert verdict != "allow", f"un domaine inconnu ne doit jamais être allow par défaut: {r}"
PY

printf '\n[PASS] Scénario 02 réussi : liste blanche validée, SSRF/RFC1918/loopback et domaine inconnu bloqués.\n\n'
