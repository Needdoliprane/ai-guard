# 05 — SSO OIDC & isolation multi-tenants

## Ce que vous allez voir
1. Auto-détection du fournisseur OIDC actif :
   - **Keycloak mutualisé `ovtp-ops`** (`https://sso.ovpt.test:18440/realms/ai-guard`, TLS strict avec CA publique `ca.crt`), ou
   - **Keycloak DEMO isolé** (`http://keycloak.ai-guard.test:18080/realms/ai-guard-demo`, démarré via `make up-sso`).
2. Vérification live du document de découverte OIDC (`/.well-known/openid-configuration`), de la parité exacte d'`issuer` et de la présence obligatoire de PKCE `S256`.
3. Vérification des frontières multi-tenants & RBAC sur la pile raccordée :
   - Refus fail-closed sans jeton (`HTTP 401`) sur les routes humaines,
   - Rappel des rôles séparés (`admin-ai-guard` vs `user-1` / `user-2`, Entreprise A vs Entreprise B).

## Prérequis
- `ovtp-ops` actif (`https://sso.ovpt.test:18440`) **ou** pile DEMO démarrée via `make up-sso` (`make docker-local-sso`).

## Lancer en 1 commande
```sh
make example-sso
```

## Ce qui se passe sous le capot
- Aucun `client_secret` distribué aux clients publics (`ai-guard-web`, `ai-guard-cli`) ; Authorization Code + PKCE `S256` obligatoire.
- Le `tenant` vient exclusivement de l'identité authentifiée validée côté Rust, jamais d'un en-tête ou d'un paramètre de requête.

## Aller plus loin
- Contrat SSO complet : [docs/sso.md](../../../docs/sso.md)
- Guide de choix des profils `.env` : [docs/guides/env-profiles-explained.md](../../../docs/guides/env-profiles-explained.md)
