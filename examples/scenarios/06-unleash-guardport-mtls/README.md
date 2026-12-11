# 06 — Unleash GuardPort v1.1 (TLS 1.3 + mTLS + HMAC RFC 8785 JCS)

## Ce que vous allez voir
1. Démarrage d'un gateway **Mode 3 GuardPort v1.1** éphémère en **TLS 1.3 + mTLS** avec certificats OpenSSL 3 temporaires (`0700`, nettoyés en fin de test).
2. `GET /v1/health` et `GET /v1/capabilities` en mTLS -> négociation `unleash.guard.v1.1` et profil `unleash.guard_mapping.approval_v1` avec signature HMAC-SHA256 RFC 8785 JCS.
3. `POST /v1/evaluate` **autorisé (`allow`)** : lecture `/workspace/README.md`.
4. `POST /v1/evaluate` **refusé (`deny`)** : lecture `/etc/shadow`.
5. `POST /v1/revocations` **kill-switch live** sur une mission -> l'évaluation suivante de la même mission est immédiatement refusée (`deny` / `SUBJECT_REVOKED`).

## Prérequis
- OpenSSL 3 (`brew install openssl@3` sur macOS, natif sur Linux) et binaire `agentsandbox`.

## Lancer en 1 commande
```sh
make example-guardport-unleash
```

## Ce qui se passe sous le capot
- Démarre le vrai `agentsandbox gateway --guard-v1-config ... --tls-cert ... --tls-key ... --mtls-ca-cert ...` sur un port loopback libre, sans toucher à vos piles actives, puis arrête et nettoie tout automatiquement.
- Pour laisser GuardPort v1.1 allumé en continu pour connecter votre propre instance Unleash : `make up-guardport`.

## Aller plus loin
- Spécification complète GuardPort v1/v1.1 : [docs/unleash-guard-v1.fr.md](../../../docs/unleash-guard-v1.fr.md)
- Tester Kubernetes & Mode 2 AIFM : [07 — Kubernetes local & AIFM](../07-kubernetes-local-and-aifm/README.md)
