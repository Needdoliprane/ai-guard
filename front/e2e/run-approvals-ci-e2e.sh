#!/usr/bin/env bash
# AUD-GUARD-008: Reproducible loopback E2E runner for real Playwright Approvals
# (Phase 1 GuardPort v1.1 -> Dashboard Approve & Deny -> F5 reload -> Phase 2 verification).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/ai-guard-m32-target}"

TMP_DIR="$(mktemp -d /private/tmp/aig-pw-approvals.XXXXXX 2>/dev/null || mktemp -d /tmp/aig-pw-approvals.XXXXXX)"
chmod 700 "$TMP_DIR"
GW_PID=""
DB_PID=""

cleanup() {
  for p in "$DB_PID" "$GW_PID"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

BIN="${AI_GUARD_BIN:-}"
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
  BIN=""
  for b in "${TARGET_DIR}/release/agentsandbox" "${TARGET_DIR}/debug/agentsandbox" "${ROOT_DIR}/target/release/agentsandbox" "${ROOT_DIR}/target/debug/agentsandbox"; do
    if [ -x "$b" ]; then BIN="$b"; break; fi
  done
fi
if [ -z "$BIN" ]; then
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --offline --bin agentsandbox
  BIN="${TARGET_DIR}/debug/agentsandbox"
fi

umask 077
mkdir -m 700 -p "${TMP_DIR}/secrets"

"$BIN" human-sources initialize-native \
  --output-dir "${TMP_DIR}/native" \
  --tenant-id tenant-pw-e2e \
  --initial-operator-name "Admin E2E" \
  --initial-operator-organization "E2E Org" \
  --initial-operator-capabilities "read-metadata,read-content,export,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,approve-launch,read-memberships,read-configuration,launch-session,send-session-message,approve-egress,stop-session,settle-execution" >/dev/null

python3 - "${TMP_DIR}/secrets" <<'PY'
import os, secrets, sys
d = sys.argv[1]
for name, val in [
    ("hmac.key", secrets.token_hex(32)),
    ("runner.token", "pw-runner-" + secrets.token_hex(20)),
    ("viewer.token", "pw-viewer-" + secrets.token_hex(20)),
]:
    p = os.path.join(d, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(val)
    os.chmod(p, 0o600)
PY

cat > "${TMP_DIR}/guard-v1.json" <<EOF
{
  "path_prefix": null,
  "default_tenant": {
    "rules": {
      "policy_revision": 1,
      "profile": "strict",
      "allowed_workspace_roots": ["/workspace"],
      "allowed_connectors": [],
      "denied_connectors": [],
      "allowed_egress_hosts": [],
      "denied_egress_hosts": [],
      "allowed_model_providers": [],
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
    "tenant-pw-e2e": {
      "hmac_key_file": "${TMP_DIR}/secrets/hmac.key",
      "hmac_key_id": "pw-e2e-k1",
      "require_local_human_approval": true,
      "runner_token_file": "${TMP_DIR}/secrets/runner.token",
      "viewer_token_file": "${TMP_DIR}/secrets/viewer.token",
      "mtls_allowed_identities": [],
      "rules": {
        "policy_revision": 1,
        "profile": "strict",
        "allowed_workspace_roots": ["/workspace"],
        "allowed_connectors": [],
        "allowed_egress_hosts": [],
        "allowed_model_providers": []
      }
    }
  }
}
EOF
chmod 600 "${TMP_DIR}/guard-v1.json"
cp "${ROOT_DIR}/policies/default.json" "${TMP_DIR}/policy.json"
chmod 600 "${TMP_DIR}/policy.json"

PORTS="$(python3 -c 'import socket; socks=[socket.socket() for _ in range(3)]; [s.bind(("127.0.0.1",0)) for s in socks]; ps=[s.getsockname()[1] for s in socks]; [s.close() for s in socks]; print(" ".join(map(str,ps)))')"
read -r GW_PORT CTL_PORT DB_PORT <<< "$PORTS"

"$BIN" gateway \
  --listen "127.0.0.1:${GW_PORT}" \
  --control-listen "127.0.0.1:${CTL_PORT}" \
  --human-source-mode owned_sources \
  --tenants-file "${TMP_DIR}/native/tenants.json" \
  --human-sources-manifest "${TMP_DIR}/native/closure/manifest.json" \
  --human-control-config-revision 1 \
  --policy "${TMP_DIR}/policy.json" \
  --jev-backend rust-rules \
  --guard-v1-config "${TMP_DIR}/guard-v1.json" >"${TMP_DIR}/gateway.log" 2>&1 &
GW_PID="$!"

"$BIN" dashboard \
  --listen "127.0.0.1:${DB_PORT}" \
  --upstream "http://127.0.0.1:${GW_PORT}" \
  --human-source-mode owned_sources \
  --shared-tenants \
  --front-dir "${ROOT_DIR}/front/dist" >"${TMP_DIR}/dashboard.log" 2>&1 &
DB_PID="$!"

READY=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if curl -sf --max-time 2 "http://127.0.0.1:${GW_PORT}/healthz" >/dev/null 2>&1 \
     && curl -sf --max-time 2 "http://127.0.0.1:${DB_PORT}/healthz" >/dev/null 2>&1 \
     && curl -sf --max-time 2 "http://127.0.0.1:${DB_PORT}/auth/oidc/status" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done
if [ "$READY" -ne 1 ]; then
  echo "ERROR: gateway or dashboard failed to become ready" >&2
  cat "${TMP_DIR}/gateway.log" >&2 || true
  cat "${TMP_DIR}/dashboard.log" >&2 || true
  exit 1
fi

export AI_GUARD_BASE_URL="http://127.0.0.1:${DB_PORT}"
export AI_GUARD_E2E_GUARDPORT_URL="http://127.0.0.1:${GW_PORT}"
export AI_GUARD_E2E_RUNNER_TOKEN="$(cat "${TMP_DIR}/secrets/runner.token")"
export AI_GUARD_E2E_LOCAL_TOKEN="$(cat "${TMP_DIR}/native/closure/initial-operator/credential")"

cd "${ROOT_DIR}/front"
npx playwright test --config=playwright.config.ts e2e/03-approvals-sessions-journal.spec.ts --grep "AUD-GUARD-008"
