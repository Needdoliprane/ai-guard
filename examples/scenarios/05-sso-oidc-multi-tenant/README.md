# 05 — Découverte OIDC et refus sans authentification

## Ce que vous allez voir
1. Lecture du document de découverte OIDC, comparaison exacte de son `issuer` avec l’URL demandée et présence de `S256` dans les méthodes PKCE annoncées.
2. Refus de deux requêtes sans jeton sur `/api/v1/human/identity` : `401` sans en-tête tenant, puis `400` ou `401` avec `X-Tenant-Id`.

Ces observations ne testent ni une connexion Authorization Code + PKCE, ni la validation d’un jeton signé, ni les rôles ou l’isolation entre deux tenants authentifiés. Elles ne prouvent pas non plus que le gateway utilise ce fournisseur. Le nom historique du dossier ne constitue pas une preuve multi-tenant.

## Prérequis
- `curl` et le parseur `python3` déjà utilisé par le scénario.
- Fournisseur actif : par défaut la DEMO à `http://keycloak.ai-guard.test:18080/realms/ai-guard-demo`, dont le nom doit être résolu localement. `OIDC_ISSUER` permet de fournir l’issuer exact d’une autre installation.
- Pour le fournisseur mutualisé `ovtp-ops`, fournir explicitement `OVTP_OPS_CA_FILE` vers sa CA publique approuvée. Sans `OIDC_ISSUER`, cette sélection utilise `https://sso.ovpt.test:18440/realms/ai-guard`. Aucun dossier privé voisin n’est recherché ; TLS reste vérifié.
- Gateway disponible sur `http://127.0.0.1:18787` ou `http://127.0.0.1:8787`.

## Lancer en 1 commande
```sh
make example-sso
```

Le scénario ne démarre aucun service et ne crée aucun credential. Un prérequis, fournisseur ou gateway indisponible produit `NOT_RUN` et un code `2`. Un issuer différent, une découverte invalide ou un refus HTTP inattendu produit un échec non nul. Le code `0` et `PASS` couvrent seulement les deux contrôles ci-dessus.

## Qualification à réaliser séparément

Une preuve multi-tenant nécessite des identités nominatives et memberships préparés, des connexions réelles, puis des accès autorisés et refusés entre A et B. Le contrat exige que Rust déduise le tenant de l’identité authentifiée ; ce script ne qualifie pas cette chaîne.

## Aller plus loin
- Contrat SSO complet : [docs/sso.md](../../../docs/sso.md)
- Guide de choix des profils `.env` : [docs/guides/env-profiles-explained.md](../../../docs/guides/env-profiles-explained.md)
