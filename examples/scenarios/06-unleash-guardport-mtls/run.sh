#!/usr/bin/env bash
# Scénario 06 — Unleash GuardPort v1.1 (TLS 1.3 + mTLS + HMAC RFC 8785 JCS + révocation live)
set -euo pipefail

TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/ai-guard-target}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    *) printf '[ERREUR] Option inconnue : %s\n' "$1" >&2; exit 2 ;;
  esac
done

OSSL=""
for p in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl "$(command -v openssl 2>/dev/null || true)"; do
  if [ -n "$p" ] && [ -x "$p" ]; then
    case "$("$p" version 2>/dev/null || true)" in
      "OpenSSL 3."*|"OpenSSL 4."*) OSSL="$p"; break ;;
    esac
  fi
done
if [ -z "$OSSL" ]; then
  printf '[BLOQUÉ] OpenSSL 3+ requis pour la PKI mTLS GuardPort (macOS: `brew install openssl@3`).\n' >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /private/tmp/ai-guard-ex06.XXXXXX 2>/dev/null || mktemp -d /tmp/ai-guard-ex06.XXXXXX)"
chmod 700 "$TMP_DIR"
GW_PID=""
cleanup() {
  if [ -n "$GW_PID" ] && kill -0 "$GW_PID" 2>/dev/null; then
    kill "$GW_PID" 2>/dev/null || true
    wait "$GW_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

BIN=""
for b in "${TARGET_DIR}/debug/agentsandbox" "${TARGET_DIR}/release/agentsandbox" "./target/debug/agentsandbox" "./target/release/agentsandbox"; do
  if [ -x "$b" ]; then BIN="$b"; break; fi
done
if [ -z "$BIN" ]; then
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --offline --bin agentsandbox >/dev/null
  BIN="${TARGET_DIR}/debug/agentsandbox"
fi

printf '\n================================================================================\n'
printf '  Scénario 06 — Mode 3 GuardPort v1.1 (mTLS + HMAC JCS + allow/deny/revoke)\n'
printf '================================================================================\n\n'

umask 077
mkdir -m 700 -p "${TMP_DIR}/pki" "${TMP_DIR}/secrets"

printf '[1/5] Initialisation Store15 + PKI TLS 1.3/mTLS éphémère...\n'
"$BIN" human-sources initialize-native \
  --output-dir "${TMP_DIR}/native" \
  --tenant-id tenant-gp-demo \
  --initial-operator-name "GP Operator" \
  --initial-operator-organization "GP Demo" >/dev/null

printf '%s' "$("$OSSL" rand -hex 32 | tr -d '\r\n')" > "${TMP_DIR}/secrets/hmac.key"
printf 'gp-runner-%s' "$("$OSSL" rand -hex 20 | tr -d '\r\n')" > "${TMP_DIR}/secrets/runner.token"
printf 'gp-viewer-%s' "$("$OSSL" rand -hex 20 | tr -d '\r\n')" > "${TMP_DIR}/secrets/viewer.token"
chmod 600 "${TMP_DIR}/secrets/"*

printf '[req]\ndistinguished_name=dn\n[dn]\n' > "${TMP_DIR}/pki/req.cnf"
"$OSSL" req -config "${TMP_DIR}/pki/req.cnf" -x509 -newkey rsa:2048 -sha256 -days 2 -noenc \
  -subj "/CN=ai-guard-ex06-ca" -keyout "${TMP_DIR}/pki/ca.key" -out "${TMP_DIR}/pki/ca.crt" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
"$OSSL" req -config "${TMP_DIR}/pki/req.cnf" -new -newkey rsa:2048 -sha256 -noenc \
  -subj "/CN=localhost" -keyout "${TMP_DIR}/pki/server.key" -out "${TMP_DIR}/pki/server.csr" >/dev/null 2>&1
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > "${TMP_DIR}/pki/server.ext"
"$OSSL" x509 -req -in "${TMP_DIR}/pki/server.csr" -CA "${TMP_DIR}/pki/ca.crt" -CAkey "${TMP_DIR}/pki/ca.key" -CAcreateserial -days 2 -sha256 \
  -extfile "${TMP_DIR}/pki/server.ext" -out "${TMP_DIR}/pki/server.crt" >/dev/null 2>&1
"$OSSL" req -config "${TMP_DIR}/pki/req.cnf" -new -newkey rsa:2048 -sha256 -noenc \
  -subj "/CN=unleash-demo" -keyout "${TMP_DIR}/pki/client.key" -out "${TMP_DIR}/pki/client.csr" >/dev/null 2>&1
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:unleash-demo\n' > "${TMP_DIR}/pki/client.ext"
"$OSSL" x509 -req -in "${TMP_DIR}/pki/client.csr" -CA "${TMP_DIR}/pki/ca.crt" -CAkey "${TMP_DIR}/pki/ca.key" -CAcreateserial -days 2 -sha256 \
  -extfile "${TMP_DIR}/pki/client.ext" -out "${TMP_DIR}/pki/client.crt" >/dev/null 2>&1
chmod 600 "${TMP_DIR}/pki/"*

cat > "${TMP_DIR}/guard-v1.json" <<EOF
{
  "path_prefix": null,
  "default_tenant": {
    "rules": {
      "policy_revision": 1,
      "profile": "strict",
      "allowed_workspace_roots": ["/workspace"],
      "allowed_connectors": ["linear"],
      "denied_connectors": [],
      "allowed_egress_hosts": ["api.github.com"],
      "denied_egress_hosts": [],
      "allowed_model_providers": ["ollama"],
      "model_local_only": false,
      "default_allow_ttl_ms": 60000,
      "default_approval_ttl_ms": 300000,
      "default_server_budget_ms": 1800,
      "jev_max_timeout_ms": 4500,
      "jev_fail_mode": "unavailable",
      "max_requests_per_second": 200,
      "external_admin_url": null
    }
  },
  "tenants": {
    "tenant-gp-demo": {
      "hmac_key_file": "${TMP_DIR}/secrets/hmac.key",
      "runner_token_file": "${TMP_DIR}/secrets/runner.token",
      "viewer_token_file": "${TMP_DIR}/secrets/viewer.token",
      "mtls_allowed_identities": ["unleash-demo"],
      "rules": {
        "policy_revision": 1,
        "profile": "strict",
        "allowed_workspace_roots": ["/workspace"],
        "allowed_connectors": ["linear"],
        "allowed_egress_hosts": ["api.github.com"],
        "allowed_model_providers": ["ollama"]
      }
    }
  }
}
EOF
chmod 600 "${TMP_DIR}/guard-v1.json"

PORT_PAIR="$(python3 -c 'import socket; s1=socket.socket(); s1.bind(("127.0.0.1",0)); p1=s1.getsockname()[1]; s2=socket.socket(); s2.bind(("127.0.0.1",0)); p2=s2.getsockname()[1]; s1.close(); s2.close(); print(f"{p1} {p2}")')"
GP_PORT="${PORT_PAIR%% *}"
CTL_PORT="${PORT_PAIR##* }"

cp policies/default.json "${TMP_DIR}/policy.json" && chmod 600 "${TMP_DIR}/policy.json"
"$BIN" gateway \
  --listen "127.0.0.1:${GP_PORT}" \
  --control-listen "127.0.0.1:${CTL_PORT}" \
  --tenants-file "${TMP_DIR}/native/tenants.json" \
  --human-sources-manifest "${TMP_DIR}/native/closure/manifest.json" \
  --human-control-config-revision 1 \
  --policy "${TMP_DIR}/policy.json" \
  --jev-backend rust-rules \
  --guard-v1-config "${TMP_DIR}/guard-v1.json" \
  --tls-cert "${TMP_DIR}/pki/server.crt" \
  --tls-key "${TMP_DIR}/pki/server.key" \
  --mtls-ca-cert "${TMP_DIR}/pki/ca.crt" >"${TMP_DIR}/gw.log" 2>&1 &
GW_PID="$!"

BASE="https://127.0.0.1:${GP_PORT}"
RUNNER_TOK="$(cat "${TMP_DIR}/secrets/runner.token")"
ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  if curl -sf --max-time 2 \
    --cacert "${TMP_DIR}/pki/ca.crt" --cert "${TMP_DIR}/pki/client.crt" --key "${TMP_DIR}/pki/client.key" \
    -H "Authorization: Bearer ${RUNNER_TOK}" \
    -H "x-unleash-guard-contract: unleash.guard.v1.1" \
    "${BASE}/v1/health" >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  printf '[ERREUR] GuardPort mTLS n’a pas démarré :\n' >&2
  tail -n 30 "${TMP_DIR}/gw.log" >&2
  exit 1
fi
printf '      -> GuardPort v1.1 mTLS actif sur %s\n' "$BASE"

printf '\n[2/5] Vérification /v1/capabilities (contrat unleash.guard.v1.1 + signature HMAC)...\n'
CAPS="$(curl -sf --max-time 5 \
  --cacert "${TMP_DIR}/pki/ca.crt" --cert "${TMP_DIR}/pki/client.crt" --key "${TMP_DIR}/pki/client.key" \
  -H "Authorization: Bearer ${RUNNER_TOK}" \
  -H "x-unleash-guard-contract: unleash.guard.v1.1" \
  "${BASE}/v1/capabilities")"
python3 - "$CAPS" <<'PY'
import json, sys
c = json.loads(sys.argv[1])
contracts = c.get("contract_versions") or []
profiles = c.get("mapping_profiles") or []
sig = c.get("signature_sha256") or ""
print(f"      -> Contrats : {contracts} | profils : {profiles} | HMAC={sig[:16]}...")
assert "unleash.guard.v1.1" in contracts, f"contrat v1.1 absent: {c}"
assert len(sig) == 64, f"signature HMAC manquante: {c}"
PY

HEALTH_JSON="$(curl -sf --max-time 5 \
  --cacert "${TMP_DIR}/pki/ca.crt" --cert "${TMP_DIR}/pki/client.crt" --key "${TMP_DIR}/pki/client.key" \
  -H "Authorization: Bearer ${RUNNER_TOK}" \
  -H "x-unleash-guard-contract: unleash.guard.v1.1" \
  "${BASE}/v1/health")"
POLICY_DIGEST="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["policy_digest"])' "$HEALTH_JSON")"

AGENT_UUID="0193a8c0-0004-7000-8000-000000000042"
AGENT_KEY="agent:${AGENT_UUID}"
MISSION_REF="mission:0193a8c0-0005-7000-8000-000000000042"

eval_call() {
  local action_kind="$1" verb="$2" resource="$3"
  local body
  body="$(python3 - "$action_kind" "$verb" "$resource" "$POLICY_DIGEST" "$AGENT_UUID" "$AGENT_KEY" "$MISSION_REF" <<'PY'
import hashlib, json, sys, time, uuid
action_kind, verb, resource, policy_digest, agent_uuid, agent_key, mission_ref = sys.argv[1:8]
req_id = str(uuid.uuid4())
eval_id = str(uuid.uuid4())
action_id = str(uuid.uuid4())
intent_digest = "sha256:" + hashlib.sha256(f"{action_kind}:{verb}:{resource}".encode()).hexdigest()
payload = {
    "schema_version": "unleash.guard.v1.1",
    "request_id": req_id,
    "authorization_evaluation_id": eval_id,
    "action_id": action_id,
    "action_kind": action_kind,
    "verb": verb,
    "subject": {
        "kind": "invocation",
        "canonical_key": agent_key,
        "principal_id": "user:demo-operator",
        "cause_ref": mission_ref,
        "agent_id": agent_uuid,
    },
    "target_scope": "project:demo-proj",
    "resources": [f"path:{resource}"],
    "resource_count": 1,
    "policy_digest": policy_digest,
    "intent_digest": intent_digest,
    "action_deadline_ms": int((time.time() + 120) * 1000),
    "isolation_requirements": {
        "mode": "strict",
        "require_process_confinement": True,
        "required_capabilities": ["filesystem_write_scoping"],
    },
    "attributes": {},
}
print(json.dumps(payload))
PY
)"
  local resp code
  resp="$(curl -s --max-time 5 -w '\n%{http_code}' \
    --cacert "${TMP_DIR}/pki/ca.crt" --cert "${TMP_DIR}/pki/client.crt" --key "${TMP_DIR}/pki/client.key" \
    -H "Authorization: Bearer ${RUNNER_TOK}" \
    -H "x-unleash-guard-contract: unleash.guard.v1.1" \
    -H "Content-Type: application/json" \
    -d "$body" \
    "${BASE}/v1/evaluate")"
  code="${resp##*$'\n'}"
  if [ "$code" != "200" ]; then
    printf '[ERREUR] /v1/evaluate HTTP %s : %s\n' "$code" "${resp%$'\n'*}" >&2
    return 1
  fi
  printf '%s' "${resp%$'\n'*}"
}

printf '\n[3/5] POST /v1/evaluate AUTORISÉ (local_read /workspace/README.md)...\n'
R1="$(eval_call "local_read" "fs.read_file" "/workspace/README.md")"
python3 - "$R1" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
print(f"      -> Décision : {d.get('decision')} (reason={d.get('reason_code')}, audit_ref={d.get('audit_ref')}, HMAC={str(d.get('signature_sha256',''))[:16]}...)")
assert d.get("decision") == "allow", f"attendu allow, reçu: {d}"
assert len(d.get("signature_sha256") or "") == 64
PY

printf '\n[4/5] POST /v1/evaluate REFUSÉ (local_read /etc/shadow)...\n'
R2="$(eval_call "local_read" "fs.read_file" "/etc/shadow")"
python3 - "$R2" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
print(f"      -> Décision : {d.get('decision')} (reason={d.get('reason_code')})")
assert d.get("decision") == "deny", f"attendu deny, reçu: {d}"
PY

printf '\n[5/5] POST /v1/revocations (kill-switch live) -> réévaluation bloquée (SUBJECT_REVOKED)...\n'
REV_BODY="$(python3 - "$AGENT_KEY" <<'PY'
import json, sys, uuid
print(json.dumps({
    "schema_version": "unleash.guard.v1",
    "request_id": str(uuid.uuid4()),
    "revocation_id": str(uuid.uuid4()),
    "subject_kind": "agent",
    "subject_key": sys.argv[1],
    "scope": "global",
    "project_id": None,
    "reason": "demo_kill_switch",
    "revision": 1,
    "actor_id": "user:secops-demo",
}))
PY
)"
curl -sf --max-time 5 \
  --cacert "${TMP_DIR}/pki/ca.crt" --cert "${TMP_DIR}/pki/client.crt" --key "${TMP_DIR}/pki/client.key" \
  -H "Authorization: Bearer ${RUNNER_TOK}" \
  -H "x-unleash-guard-contract: unleash.guard.v1" \
  -H "Content-Type: application/json" \
  -d "$REV_BODY" \
  "${BASE}/v1/revocations" >/dev/null
R3="$(eval_call "local_read" "fs.read_file" "/workspace/README.md")"
python3 - "$R3" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
print(f"      -> Après révocation : {d.get('decision')} (reason={d.get('reason_code')})")
assert d.get("decision") == "deny", f"attendu deny après révocation, reçu: {d}"
PY

printf '\n[PASS] Scénario 06 réussi (mTLS TLS 1.3, unleash.guard.v1.1, HMAC JCS, allow, deny, kill-switch live).\n\n'
