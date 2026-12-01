# Quick start — ai-guard (V1 native)

Ce parcours part d'un checkout existant et mène à une installation native V1 (sources owned, identité nominative locale, base SQLite Store15 par client, moteur de décision configurable), une première session confinée et un export vérifié vers une destination neuve. Le fonctionnement local n'exige aucun compte cloud. Les premières sessions gardent le réseau coupé (`--network none`).

Lire l'[état courant](engineering/CURRENT_STATE.md), le [registre de validation](engineering/VALIDATION.md) et les [gates G01–G12](engineering/PRODUCTION_READINESS.md) pour connaître le périmètre qualifié par plateforme et runtime.

- **Zéro chemin Legacy :** les anciens credentials techniques partagés `runner`/`viewer` (`secrets/runner`, `secrets/viewer`), les bases SQLite antérieures au format 15 et le mode `--tenants-file` historique ont été supprimés en V1.
- **Identité nominative et SSO facultatif :** le mode local nominatif fonctionne hors ligne et partage le même contrat d'autorisation et d'audit que le SSO OIDC (Keycloak, Entra ID ou autre fournisseur OIDC PKCE S256). Voir le [guide identité locale](setup/identity/README.fr.md), le [guide SSO](setup/sso/README.fr.md) et le [profil Keycloak de démonstration](setup/keycloak/README.fr.md).
- **Environ cinq minutes (essai rapide) :** le démarrage à chaud après construction des images vise quelques minutes tout en conservant le confinement et l'audit ; distinguer le temps initial de construction des images/binaires du temps de démarrage à chaud.
- **Images et déploiement sans Internet :** le client construit et distribue ses propres images depuis les Dockerfiles du dépôt ; aucune image publique préconstruite n'est obligatoire.

## 1. Préparer les outils et compiler la V1

| Outil | Utilité | Nécessaire sur l'hôte |
|---|---|---|
| Rust **1.99.1**, Cargo et rustup | Compiler les binaires Rust du contrôle de confiance (`rust-toolchain.toml`). | Oui. |
| Docker + plugin Compose **ou** Podman rootless + `podman compose` | Construire les images de contrôle/worker et exécuter les workers confinés. | Oui, avec un moteur démarré. |
| Navigateur | Consulter le dashboard unifié 360°. | Pour l'IHM ; la CLI fonctionne aussi sans elle. |
| Node **24** et npm | Développer ou tester `front/` localement (déjà inclus dans le build Docker/Podman). | Uniquement pour le développement front. |
| Codex CLI / Claude Code | Exécuter un agent IA dans un worker avec une version explicitement épinglée. | Facultatif ; aucune clé ou cache hôte n'est repris automatiquement. |

Depuis la racine du dépôt :

```sh
rustup toolchain install 1.99.1 --profile minimal --component rustfmt --component clippy
cargo build --release --locked --bins
AIGUARD_BIN="$PWD/target/release/agentsandbox"
AIGUARD_DIAG="$PWD/target/release/ai-guard-diagnose"
AIGUARD_CONTROL="$HOME/.ai-guard-native"
AIGUARD_PROJECT="/chemin/absolu/vers/votre-projet"
"$AIGUARD_BIN" version --json
```

Choisir un répertoire de contrôle privé (`0700`) **extérieur au projet et au checkout Git**.

## 2. Diagnostiquer les prérequis et initialiser l'installation native

Vérifier passivement le moteur et le compte de contrôle sans lancer de worker :

```sh
"$AIGUARD_DIAG" --runtime docker --json
```

Pour **Podman rootless**, passer `--runtime podman`. Sur **Docker Desktop** (non rootless), passer explicitement l'exception `--allow-rootful-runtime` lorsque requis.

Initialiser l'installation native (base SQLite Store15 dédiée au tenant, espace de noms durable, compte opérateur local nominatif initial et credentials broker owned) :

```sh
"$AIGUARD_BIN" human-sources initialize-native \
  --output-dir "$AIGUARD_CONTROL" \
  --tenant-id default \
  --initial-operator-name "Alice" \
  --initial-operator-organization "local-org"
```

Pour un stockage distant **MySQL 8.4 (TLS ou mTLS)** à la place de SQLite local, voir le [guide MySQL](../tests/e2e/mysql/README.fr.md) et le [contrat de stockage](engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant).

## 3. Démarrer le contrôle (gateway, dashboard et moteur de décision)

Démarrer le gateway en mode natif owned (`--human-source-mode owned_sources`) et le dashboard Rust compilé sur loopback :

```sh
"$AIGUARD_BIN" gateway \
  --listen 127.0.0.1:8787 \
  --human-source-mode owned_sources \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --human-control-config-revision 1 \
  --policy "$PWD/policies/default.json" \
  --jev-backend rust-rules
```

Dans un second terminal (ou via Compose `deploy/docker/compose.yaml` / `deploy/podman/compose.yaml`), démarrer le dashboard :

```sh
"$AIGUARD_BIN" dashboard \
  --listen 127.0.0.1:4000 \
  --gateway http://127.0.0.1:8787 \
  --static-dir "$PWD/front/dist"
```

### Choisir le moteur de décision Jev

Les trois moteurs sont explicitement sélectionnables et audités (sans basculement silencieux en cas de panne) :

| Moteur (`--jev-backend`) | Contrat | Limites |
|---|---|---|
| `rust-rules` | Règles déterministes Rust sans modèle (`policies/default.json` + `--jev-rules-catalog`). | Couverture sémantique déterministe bornée ; les cas inconnus ou `review` échouent fermé. |
| `local-openai` | Petit modèle local conteneurisé (`<= 4B`, `<= 1 Gio` RAM, ex. `Qwen2.5-0.5B-Instruct` via [`deploy/local-ai/compose.yaml`](../deploy/local-ai/compose.yaml)). | Modèle local faillible ; provenance `local_openai` explicite ; limite mémoire appliquée au conteneur. |
| `typesafe` | Jev réel sur `POST https://api.typesafe.ai/v1/systemone` (`--jev-model jev-latest`, `--jev-key-file` privé `0600`). | Conserve le modèle effectivement retourné ; aucune clé Jev n'entre jamais dans un worker. |

Voir les guides dédiés : [Modèle local Jev-like](setup/local-ai/README.fr.md) et [Jev TypeSafe](setup/jev/README.fr.md).

## 4. Ouvrir le dashboard unifié 360°

Ouvrir **[http://127.0.0.1:4000](http://127.0.0.1:4000)** et s'authentifier avec :
- le jeton nominatif local créé lors de `initialize-native` (conservé en mode `0600`, jamais saisi dans une URL ni dans un log), **ou**
- le SSO OIDC si configuré (voir [guide SSO](setup/sso/README.fr.md) ou le [profil Keycloak de découverte](setup/keycloak/README.fr.md) avec ses quatre comptes publics de démonstration opt-in).

Le dashboard unifié regroupe, selon les permissions vérifiées côté Rust pour le tenant authentifié :
- **Synthèse** (état des sources, fraîcheur, périmètre, santé et compteurs réels),
- **Ressources** (sessions personnelles et ressources explicitement partagées),
- **Journal** (événements temps réel SSE avec reçu d'audit durable, mode dégradé explicite en cas de 503 et retrait immédiat sur 403/révocation),
- **Workers**, **Brokers**, **Usage** (allocation `billable=false`), **Accès / Partages** et **Sorties réseau** (pour les rôles autorisés).

## 5. Exécuter une session, comprendre un refus et exporter dans une destination neuve

Le cycle natif d'exécution associe :
1. **Préparation et lancement nominatif** par l'utilisateur authentifié (voir le [guide de contrôle de session](setup/session-control/README.fr.md)),
2. **Décision auditée** par le gateway (`rust-rules`, `local-openai` ou `typesafe`) et **réservation supervisée** par le broker owned,
3. **Copie filtrée** du projet original dans un volume isolé (`.git`, dépendances courantes et `.env` exclus ; l'original n'est jamais monté ni réécrit),
4. **Exécution confinée** (UID/GID non privilégié `1000:1000`, `readonly`, capacités supprimées, `no-new-privileges`, réseau `none` par défaut ou sortie médiée/contrôlée explicitement),
5. **Export vers une destination neuve** hors du projet original, vérifié par empreintes et synchronisé sur disque.

Pour vérifier l'intégrité cryptographique de la chaîne d'audit SQLite Store15 à tout moment :

```sh
"$AIGUARD_BIN" verify-audit --data "$AIGUARD_CONTROL/tenants/default.sqlite"
```

Pour lancer le parcours E2E natif automatisé de bout en bout (initialisation, décision, réservation, conteneur Docker/Podman réel, copie filtrée, export neuf et redémarrage à froid) :

```sh
cargo test --locked --offline --test v1_native_e2e owned_native_rust_rules_decision_backup_and_cold_restart_e2e -- --exact --nocapture
```

Voir [`tests/e2e/README.md`](../tests/e2e/README.md) pour les commandes complètes (moteur Docker/Podman réel, Qwen local, Jev réel, Codex/Claude API borné, MySQL TLS/mTLS, Keycloak OIDC et Kubernetes).

## 6. Utiliser Codex CLI ou Claude Code (API ou abonnement)

Construire l'image worker avec les versions exactes épinglées (aucun `latest` ni plage) :

```sh
"$AIGUARD_BIN" build --runtime docker --codex-version 0.165.0 --claude-code-version 2.1.140
```

Configurer les profils fournisseurs à partir d'un fichier `.env` local privé (`0600`, ignoré par Git et exclu du workspace) contenant uniquement les clés retenues (`OPENAI_API_KEY` et/ou `ANTHROPIC_API_KEY`) :

```sh
"$AIGUARD_BIN" providers init --config-dir "$AIGUARD_CONTROL" --env-file "$AIGUARD_PROJECT/.env"
"$AIGUARD_BIN" providers status --config-dir "$AIGUARD_CONTROL" --json
```

- La sélection explicite prime : un abonnement demandé ne bascule jamais silencieusement vers une clé API facturée.
- Le contrôle ne transmet au worker que le credential minimal du client et du mode retenus, via un handoff privé (`AI_GUARD_PROVIDER_BOOTSTRAP`), jamais le `.env` complet et jamais dans `argv`.
- Pour Claude Code, utiliser explicitement `claude-haiku-5-5` (aucun alias ambigu `haiku`).
- Pour les abonnements OAuth, préparer le credential officiel dans un contexte isolé ; ai-guard n'extrait jamais automatiquement les caches OAuth ou le keychain hôte. Voir le [guide fournisseurs](setup/providers/README.fr.md).

## Aller plus loin

- [Exploitation, sauvegarde et reprise](operations.md)
- [Contrat API](api.md) et [direction d'interface](ui.md)
- [Sécurité et modèle de menace](security.md) et [audits](engineering/AUDIT_RUN_3_20261130.md)
- [Déploiement entreprise](setup/enterprise/README.fr.md), [Kubernetes](setup/kubernetes/README.fr.md) et [Release / SBOM](setup/release/README.fr.md)
- [Stratégie de tests](engineering/TEST_STRATEGY.md) et [gates G01–G12](engineering/PRODUCTION_READINESS.md)
