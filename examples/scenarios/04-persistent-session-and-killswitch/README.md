# 04 — Session longue persistante, checkpoint SHA-256 & kill-switch

## Ce que vous allez voir
1. Création d'une **session longue persistante** isolée pour un tenant et un propriétaire (`agentsandbox persistent-session create`, `--network=none`, UID `1000`, quotas CPU/RAM/PIDs).
2. Exécution de **2 commandes successives** (`exec`) prouvant que l'état `/workspace` persiste entre commandes.
3. Capture d'un **checkpoint SHA-256** vérifié (`checkpoint`).
4. **Détachement** puis **réattachement** (`detach` -> `attach`) en conservant le conteneur vivant.
5. **Preuve d'isolation inter-tenant** : un autre tenant tentant un `exec` sur la session est refusé fail-closed.
6. **Kill-switch instantané** (`revoke --remove-volume`) : arrêt + destruction immédiate du conteneur et du volume, puis refus de toute commande post-révocation.

## Prérequis
- Docker démarré avec une image worker locale (`agentsandbox-worker:local` ou `agentsandbox-worker:k8s-qual`).

## Lancer en 1 commande
```sh
make example-persistent-session
```

## Ce qui se passe sous le capot
- Exécute 100 % du vrai binaire Rust `agentsandbox persistent-session` (`src/persistent_session/`), avec base SQLite d'audit par tenant dans un répertoire `0700` temporaire et nettoyage garanti.

## Aller plus loin
- Essayer le SSO multi-tenants : [05 — SSO OIDC & multi-tenants](../05-sso-oidc-multi-tenant/README.md)
- Piloter GuardPort v1.1 + Unleash : [06 — GuardPort v1.1 mTLS](../06-unleash-guardport-mtls/README.md)
