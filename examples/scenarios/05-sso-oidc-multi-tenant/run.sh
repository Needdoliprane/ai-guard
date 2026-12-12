#!/usr/bin/env bash
# Scénario 05 — Découverte OIDC et refus de requêtes non authentifiées
set -euo pipefail

printf '\n================================================================================\n'
printf '  Scénario 05 — Découverte OIDC & refus sans authentification\n'
printf '================================================================================\n\n'

for tool in curl python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf '[NOT_RUN] Prérequis manquant : %s.\n' "$tool" >&2
    exit 2
  fi
done

CA_FILE="${OVTP_OPS_CA_FILE:-}"
ISSUER="${OIDC_ISSUER:-http://keycloak.ai-guard.test:18080/realms/ai-guard-demo}"
if [ -n "$CA_FILE" ]; then
  if [ ! -f "$CA_FILE" ]; then
    printf '[NOT_RUN] La CA publique explicitement indiquée est indisponible.\n' >&2
    exit 2
  fi
  ISSUER="${OIDC_ISSUER:-https://sso.ovpt.test:18440/realms/ai-guard}"
fi

curl_oidc() {
  if [ -n "$CA_FILE" ]; then
    curl --cacert "$CA_FILE" "$@"
  else
    curl "$@"
  fi
}

printf '[1/2] Découverte OIDC live...\n'
if ! DISC_JSON="$(curl_oidc -sf --max-time 5 "${ISSUER}/.well-known/openid-configuration")"; then
  printf '[NOT_RUN] Fournisseur OIDC indisponible ; vérifier son démarrage, son issuer et sa CA.\n' >&2
  exit 2
fi
if ! DISC_ISSUER="$(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
issuer = d.get("issuer", "")
pkce = d.get("code_challenge_methods_supported") or []
assert "S256" in pkce, f"PKCE S256 requis, reçu: {pkce}"
print(issuer, end="")
' "$DISC_JSON" 2>/dev/null && printf '.')"; then
  printf '[FAIL] Document de découverte illisible ou PKCE S256 non annoncé.\n' >&2
  exit 1
fi
if [ "$DISC_ISSUER" != "${ISSUER}." ]; then
  printf '[FAIL] L’issuer renvoyé diffère de l’issuer demandé.\n' >&2
  exit 1
fi
printf '      -> Issuer identique ; PKCE S256 annoncé par le fournisseur.\n'

printf '\n[2/2] Refus de deux requêtes non authentifiées au gateway...\n'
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
  printf '      -> Requête sans jeton avec X-Tenant-Id : HTTP %s\n' "$spoof_code"
  if [ "$spoof_code" != "400" ] && [ "$spoof_code" != "401" ]; then
    printf '[ERREUR] Un en-tête X-Tenant-Id non authentifié doit être refusé (400/401).\n' >&2; exit 1
  fi
else
  printf '[NOT_RUN] Aucun gateway disponible sur les ports locaux 18787 ou 8787.\n' >&2
  exit 2
fi

printf '\n[PASS] Découverte OIDC et refus sans authentification observés.\n'
printf '[LIMITES] Aucun login PKCE, jeton signé, rôle ni accès entre tenants authentifiés n’a été testé.\n'
printf '          Ces contrôles ne prouvent pas le raccord du gateway à cet issuer.\n\n'
