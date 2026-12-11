# Choisir son déploiement `ai-guard`

[Guide 5 min](../quickstart.md) · [Profils `.env`](env-profiles-explained.md) · [Dépannage](troubleshooting.md) · [Glossaire](glossary.md)

`ai-guard` s'adapte à votre environnement sans changer de binaire ni de contrat de sécurité. Choisissez simplement la ligne qui correspond à votre besoin actuel.

## Tableau comparatif

| Mode | Commande `make` | Conteneur requis ? | Stockage | Idéal pour… | Temps de démarrage |
|---|---|---|---|---|---|
| **Local natif (Rust + SQLite)** | `make up-native` (ou `make quickstart`) | Non | SQLite Store15 (`0700`) | Découvrir l'UI, tester politiques/Egress/audit en 2 min | ~1–2 min |
| **Docker Compose SQLite** | `make up` | Docker Desktop / Engine | SQLite Store15 (volume nommé) | Usage quotidien isolé, poste développeur | ~2–4 min |
| **Podman rootless SQLite** | `make podman-local-sqlite` | Podman rootless | SQLite Store15 (volume nommé) | Sécurité rootless stricte sur Linux ou macOS Podman Machine | ~2–5 min |
| **Broker complet + Workers confinés** | `make up-broker` | Docker (ou `broker-podman-local`) | SQLite Store16 + Egress P1/G05 | Exécuter Codex / Claude Code dans un conteneur `network=none` avec export sûr | ~3–5 min |
| **SSO OIDC multi-tenants** | `make up-sso` | Docker + Keycloak | SQLite Store15/16 + OIDC PKCE `S256` | Tester Admin vs Utilisateur et Entreprise A vs Entreprise B | ~2–4 min |
| **Mode 3 GuardPort v1.1 (Unleash)** | `make up-guardport` | Non (binaire natif mTLS) | SQLite Store15 + compagnon GuardPort | Raccorder Unleash en TLS 1.3 + mTLS + HMAC RFC 8785 JCS | ~1 min |
| **Mode 2 AIFM-023** | `make up-aifm` | Non (ou K8s) | SQLite Store15 + `aifm_control.sqlite` | Exposer `/api/v1/installations/*` pour l'orchestration AIFM | ~1 min |
| **Entreprise MySQL 8.4 (TLS/mTLS)** | `make up-mysql` (`MYSQL_MODE=mtls`) | Docker/Podman MySQL 8.4 | MySQL 8.4 owned (formats 14/15 + OIDC + K8s V2) | Déploiement SQL centralisé durci TLSv1.3 / X.509 | ~2–4 min |
| **Kubernetes (Docker Desktop / Homelab)** | `make up-k8s` | Cluster K8s (`kubectl`) | PVC bloc `ReadWriteOncePod` ou MySQL 8.4 TLS | Qualification cluster, PSS `restricted`, NetworkPolicy, workers K8s | ~3–5 min |

## Règle simple pour débuter

1. **Première découverte aujourd'hui ?** Lancez `make quickstart`, puis `make demo`.
2. **Vous voulez exécuter un vrai agent IA sur un dépôt ?** Passez à `make up-broker` (ou `make example-broker-export` / `make example-persistent-session`).
3. **Vous travaillez en équipe ou avec Unleash / AIFM ?** Passez à `make up-sso`, `make up-guardport` ou `make up-aifm`.
4. **Vous déployez sur un cluster Kubernetes ?** Suivez [docs/setup/kubernetes/README.fr.md](../setup/kubernetes/README.fr.md) et [deploy/kubernetes/homelab/README.md](../../deploy/kubernetes/homelab/README.md).
