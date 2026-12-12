# 04 — Session longue persistante, checkpoint SHA-256 & kill-switch

## Ce que vous allez voir
1. Création d'une **session longue persistante** isolée pour un tenant et un propriétaire (`agentsandbox persistent-session create`, `--network=none`, UID `1000`, quotas CPU/RAM/PIDs).
2. Vérification des codes de sortie des deux commandes et des deux lignes attendues dans `/workspace`, sans troncature.
3. Capture d’un checkpoint et contrôle des 64 chiffres hexadécimaux du reçu. Le scénario ne recalcule pas l’empreinte de l’archive.
4. **Détachement** puis **réattachement** (`detach` -> `attach`) en conservant le conteneur vivant.
5. Pour le second tenant, la CLI doit signaler que cette session est introuvable.
6. Après `revoke --remove-volume`, la CLI doit signaler la révocation de cette session. Une erreur technique fait échouer le scénario. La suppression physique du conteneur et du volume et sa durée ne sont pas vérifiées.

## Prérequis
- Docker ou Podman démarré avec une image locale prise en charge par le scénario, par exemple `agentsandbox-worker:local`.

## Lancer en 1 commande
```sh
make example-persistent-session
```

## Ce qui se passe sous le capot
- Le binaire Rust `agentsandbox persistent-session` utilise une base SQLite dans un répertoire temporaire privé. Le scénario tente un nettoyage à la sortie.

## Aller plus loin
- Essayer le SSO multi-tenants : [05 — SSO OIDC & multi-tenants](../05-sso-oidc-multi-tenant/README.md)
- Piloter GuardPort v1.1 + Unleash : [06 — GuardPort v1.1 mTLS](../06-unleash-guardport-mtls/README.md)
