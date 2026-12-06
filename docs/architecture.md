# Architecture, choix techniques et périmètre

Ce document résume l’architecture V1 et ses frontières de confiance. Autorités : [AGENTS.md](../AGENTS.md), [PROMPT_PRODUCTION.md](../PROMPT_PRODUCTION.md) et [ARCHITECTURE_CONTRACT.md](engineering/ARCHITECTURE_CONTRACT.md). L’état constaté et les preuves figurent dans [V1_DELIVERY.md](engineering/V1_DELIVERY.md), [CURRENT_STATE.md](engineering/CURRENT_STATE.md) et [VALIDATION.md](engineering/VALIDATION.md).

## 1. Principes validés

- **Open source, local first**, avec une déclinaison cloud partageant majoritairement le même code Rust.
- **Rust** pour tout le code applicatif hors frontend (gateway, broker, CLI, collecteur, serveur dashboard, diagnostics et outils hors ligne) ; **TypeScript statique** (`0` dépendance npm d’exécution) servi par le dashboard Rust. Aucun serveur Node en production.
- **Séparation stricte des composants :** dashboard, gateway/collecteur, broker de confiance et workers sont distincts. Aucun conteneur applicatif ne reçoit le socket moteur ni le montage du projet original.
- **Une base par tenant :** SQLite natif **Store15/Store16** par défaut, ou **MySQL 8.4** distant (TLSv1.3 / mTLS X.509) selon la configuration. Le changement de stockage ne transfère aucun historique automatiquement.

## 2. Vue d’ensemble V1

```mermaid
flowchart TD
    U["Navigateur / CLI · identité nominative<br/>(locale ou SSO OIDC PKCE S256)"] --> D["Dashboard Rust + front TS OVPT · :4000"]
    D -->|"Requêtes authentifiées /api/v1/human/*"| G["Gateway / collecteur Rust · :8787<br/>Politique, RBAC & Audit"]
    G --> A[("Store15/16 · Tenant A<br/>SQLite ou MySQL TLS/mTLS")]
    G --> B[("Store15/16 · Tenant B<br/>SQLite ou MySQL TLS/mTLS")]
    G -. "Moteur sélectionnable" .-> J["rust-rules · local-openai · Jev TypeSafe"]
    R["Broker Rust de confiance · Full3"] -->|"Identité broker enrôlée<br/>Admission & audit durables"| G
    R --> E["Runtime Docker / Podman<br/>(K8s Mode 1 : prévol lecture seule)"]
    E --> W["Workers non privilégiés · 1 client chacun<br/>network=none par défaut"]
    W --> V["Volume de session · copie filtrée"]
    V -->|"Export vérifié (broker export)"| X["Destination neuve<br/>Projet original intact"]
```

- Le navigateur et le dashboard n’obtiennent jamais l’autorité broker ni l’accès au moteur de conteneurs.
- Les anciens jetons techniques partagés `runner`/`viewer` et le mode `legacy` ont été supprimés en V1 (`route_gate` bloque toutes les routes historiques avec `503 identity_unavailable`).
- La métadonnée `runtime=kubernetes` et le prévol en lecture seule ne constituent pas un lancement de workers Mode 1 (`execution_available=false` en V1).

## 3. Séparation des fichiers, des identités et des clients

- **Fichiers :** chaque session travaille sur un volume alimenté par copie filtrée (`.env` et fichiers de contrôle exclus) ; le projet original n’est jamais monté ni réécrit. L’export crée une destination **neuve**, extérieure à l’original, avec refus des traversées, liens et fichiers spéciaux.
- **Identités & tenants :** le tenant est toujours dérivé de l’identité authentifiée côté Rust (jamais d’un header libre, query string ou champ JSON) :
  - **Humain nominatif** (compte local `initialize-native` ou OIDC PKCE S256) : accède à ses contextes autorisés (Personnel et/ou Administration).
  - **Broker enrôlé** (`broker-identity enroll`) : soumet admissions, reçus d’exécution, réconciliations et exports pour son périmètre.
  - **Worker borné** : appartient exclusivement à un seul tenant ; aucun accès aux secrets du contrôle ni aux autres tenants.
- **Échelle (G10) :** un tenant peut réserver jusqu’à 100 réservations durables ; la recette locale sur moteur exerce 3 workers (A1/A2 chez A, B1 chez B). Le dimensionnement à 100 workers actifs simultanés relève d’une campagne dédiée. Voir [CLOUD_TENANCY.md](engineering/CLOUD_TENANCY.md).

## 4. Pourquoi Rust et TypeScript sans framework

| Choix | Justification |
|---|---|
| **Rust** | Typage fort, gestion explicite des erreurs, binaire unique déployable sans runtime tiers, empreinte mémoire faible pour gateway, broker, CLI et serveur dashboard. |
| **TypeScript sans framework** | Bundle statique minimal (`0` dépendance npm d’exécution), CSP stricte sans style inline, exécution rapide et maintenance lisible ; Node n’intervient qu’à la compilation (`front/dist`). |
| **Pas de logique métier en scripts** | TOML, YAML, JSON, Dockerfiles et `Makefile` restent déclaratifs ou d’orchestration locale ; toute logique de sécurité et de contrôle vit en Rust. |

## 5. Profils de politique et leurs limites

| Profil | Autorisation au broker | Réseau et portée |
|---|---|---|
| `strict` | Invocation exacte de l’allowlist ; refus du reste. | `none` ; n’intercepte pas individuellement les sous-actions internes d’un interpréteur autorisé. |
| `review` | Allowlist ou approbation explicite liée au hash de la demande ; refus absolus maintenus. | `none` ; l’approbation porte sur cette invocation précise. |
| `observe` | Invocation journalisée, refus directs de politique maintenus. | `none` par défaut (en V1, les profils broker `owned_execution` restent fermés à `none`). |

Un agent ne choisit jamais son profil depuis un worker. Un parseur de logs reste une source déclarative (`declared`), distincte d’une observation runtime (`observed`).

## 6. Cycle d’une action et reprise

1. **Identité vérifiée :** fixe le tenant, la session, la corrélation et les droits effectifs.
2. **Durabilité avant effet :** demande et décision sont persistées avant lancement ; toute panne d’audit bloque le parcours (fail-closed).
3. **Décision :** politique déterministe + moteur Jev configuré (`rust-rules`, `local-openai` ou `typesafe`). Un avis modèle peut durcir ou refuser, jamais lever un refus obligatoire.
4. **Exécution supervisée :** le broker prépare la copie filtrée, lance le conteneur par programme/arguments séparés (`--pull=never`, non privilégié) et observe son démarrage réel côté moteur.
5. **Reprise & idempotence :** un replay identique restitue le reçu existant ; une divergence sous la même identité est refusée en conflit ; une fin non observée reste à réconcilier sans supprimer les volumes.

## 7. Moteurs de décision Jev et fournisseurs

- **Trois moteurs Jev sélectionnables** sans bascule silencieuse en cas d’erreur : `rust-rules` (déterministe Rust), `local-openai` (petit modèle conteneurisé `<= 4B`, `<= 1 Go` RAM, provenance `local_openai`) et `typesafe` (API TypeSafe `POST https://api.typesafe.ai/v1/systemone`, `jev-latest`, clé privée côté contrôle uniquement).
- **Fournisseurs IA :** les contrats d’adaptateurs sont dans [adapters.md](adapters.md), [compatibility.md](compatibility.md) et [sources.md](sources.md). En V1, `agentsandbox build` épingle Codex CLI / Claude Code et `providers init/status/check` valide les profils, tandis que l’exécution brokered sur profils `owned_execution`, les abonnements OAuth interactifs et l’inférence interne restent explicitement hors périmètre V1.

## 8. Audit, usage et qualification

- L’audit chaîné par tenant vit hors de l’autorité du worker et est complété hors ligne par les checkpoints signés Ed25519 (`ai-guard-audit-checkpoint`), la sauvegarde vérifiée (`audit-backup`) et la rétention archivable (`audit-retention` sur Store15).
- Le modèle de données distingue `observed`, `declared` et `inferred`. Les relevés d’allocation CPU/RAM × durée restent **`billable=false`** et ne constituent pas une facturation.
- Le dashboard OVPT 2026 livré couvre les 13 vues utilisateur et administration pilotées par les permissions Rust (voir [docs/ui.md](ui.md) et [docs/sso.md](sso.md)). Les écarts ouverts et conditions de qualification finale sont suivis dans [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md) et [RELEASE_CHECKLIST.md](engineering/RELEASE_CHECKLIST.md).
