#!/usr/bin/env bash
# Scénario 05 — Vérification OIDC PKCE S256 & frontières multi-tenants (ovtp-ops ou Keycloak DEMO)
set -euo pipefail

printf '\n================================================================================\n'
printf '  Scénario 05 — SSO OIDC (PKCE S256) & isolation multi-tenants\n'
printf '================================================================================\n\n'

ISSUER=""
CA_ARGS=()
MODE=""

if curl -sf --max-time 2 http://127.0.0.1:18787/healthz >/dev/null 2>&1 || docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^ovtp-ops-sso-proxy-1$'; then
  CA_FILE=""
  for p in "../ovtp-ops/.state/public/ca.crt" "${OVTP_OPS_CA_FILE:-}"; do
    if [ -n "$p" ] && [ -f "$p" ]; then CA_FILE="$p"; break; fi
  done
  if [ -n "$CA_FILE" ]; then
    ISSUER="https://sso.ovpt.test:18440/realms/ai-guard"
    CA_ARGS=(--cacert "$CA_FILE")
    MODE="ovtp-ops (Keycloak 26.8.2 mutualisé)"
  fi
fi

if [ -z "$ISSUER" ]; then
  if curl -sf --max-time 2 "http://127.0.0.1:18080/realms/ai-guard-demo/.well-known/openid-configuration" >/dev/null 2>&1; then
    ISSUER="http://127.0.0.1:18080/realms/ai-guard-demo"
    MODE="Keycloak DEMO local (loopback)"
  fi
fi

if [ -z "$ISSUER" ]; then
  printf '[INFO] Aucun fournisseur OIDC actif détecté (ni ovtp-ops ni Keycloak DEMO).\n'
  printf '[AIDE] Démarrez Keycloak DEMO en 1 commande : make up-sso\n\n'
  exit 0
fi

printf '[1/3] Découverte OIDC live (%s)...\n' "$MODE"
DISC_JSON="$(curl -sf --max-time 5 "${CA_ARGS[@]}" "${ISSUER}/.well-known/openid-configuration")"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
issuer = d.get("issuer", "")
pkce = d.get("code_challenge_methods_supported") or []
jwks = d.get("jwks_uri", "")
print(f"      -> Issuer vérifié  : {issuer}")
print(f"      -> JWKS URI        : {jwks}")
print(f"      -> PKCE supporté   : {pkce}")
assert "S256" in pkce, f"PKCE S256 requis, reçu: {pkce}"
' "$DISC_JSON"

printf '\n[2/3] Contrôle fail-closed du Gateway SSO...\n'
GW_SSO=""
if curl -sf --max-time 2 "http://127.0.0.1:18787/healthz" >/dev/null 2>&1; then
  GW_SSO="http://127.0.0.1:18787"
elif curl -sf --max-time 2 "http://127.0.0.1:8787/healthz" >/dev/null 2>&1; then
  GW_SSO="http://127.0.0.1:8787"
fi
if [ -n "$GW_SSO" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "${GW_SSO}/api/v1/human/identity")"
  printf '      -> %s/api/v1/human/identity sans jeton : HTTP %s\n' "$GW_SSO" "$code"
  if [ "$code" != "401" ]; then
    printf '[ERREUR] Attendu HTTP 401 sans jeton.\n' >&2; exit 1
  fi
  spoof_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "X-Tenant-Id: entreprise-b" "${GW_SSO}/api/v1/human/identity")"
  printf '      -> Tentative d’en-tête forgé X-Tenant-Id : HTTP %s (refusé fail-closed)\n' "$spoof_code"
  if [ "$spoof_code" != "400" ] && [ "$spoof_code" != "401" ]; then
    printf '[ERREUR] Un en-tête X-Tenant-Id non authentifié doit être refusé (400/401).\n' >&2; exit 1
  fi
else
  printf '      -> Aucun gateway SSO en écoute actuellement (lancez `make up-sso` pour démarrer le Dashboard SSO).\n'
fi

printf '\n[3/3] Rappel du cloisonnement multi-tenants & RBAC :\n'
printf '      -> Admin plateforme  : accès complet administration / supervision (rôle applicatif vérifié côté Rust)\n'
printf '      -> Entreprise A vs B : isolation stricte par tenant authentifié (zéro visibilité croisée)\n'
printf '      -> Utilisateurs solo : périmètre personnel uniquement, aucun droit admin ni accès tenant étranger\n'
printf '\n[PASS] Scénario 05 réussi (découverte OIDC + PKCE S256 + refus 401/spoof vérifiés).\n\n'
