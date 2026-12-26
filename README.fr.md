# ai-guard

[English](README.md) · [Français](README.fr.md) · [Guide 5 min](docs/quickstart.md) · [7 Scénarios exécutables](examples/README.fr.md)

**Plan de contrôle open source, local first, pour exécuter des commandes et agents IA supervisés dans des copies de projet isolées** — avec autorisation par politique, filtrage réseau Egress P1/G05, audit cryptographique chaîné par tenant, dashboard unifié OVPT et export vérifié vers une destination neuve.

Développé en **Rust** (gateway, broker, CLI, serveur dashboard) avec une interface **React 19 + TypeScript + Tailwind CSS v4** compilée hors ligne (zéro CDN externe, 100 % licences permissives). Aucun compte cloud ni image publique préconstruite n’est requis.

---

## Démarrer en 3 commandes (5 minutes)

```sh
git clone https://github.com/ovpt-production/ai-guard.git && cd ai-guard
make doctor       # Vérifie Rust, Node, Docker/Podman, OpenSSL 3 et les ports libres
make quickstart   # Initialise en 0700, démarre la pile locale + smoke test verify-audit
make demo         # Action autorisée + SSRF 169.254.169.254 bloqué + chaîne d'audit vérifiée
```

Pour tout arrêter proprement sans perdre vos données ni votre audit : `make down`.  
Besoin d’un pas-à-pas illustré avec les sorties attendues ? Lire **[docs/quickstart.md](docs/quickstart.md)**.

### Aperçu du Dashboard OVPT

Le total des décisions utilise la télémétrie de la période choisie ou le journal complet de cette période. Sans ces données, la répartition indique « Indisponible ». Le graphique d’activité et la carte de latence affichent leur propre période, limitée à sept jours.

<details>
<summary>Lire les graphiques et les compteurs</summary>

- Dans le Journal d’activité, le graphique attend les données de la période choisie.
- Si une page plus ancienne est indisponible, le Journal le signale et garde votre position. Relancez **Charger plus ancien** pour réessayer.
- Au-delà de 1 000 événements, **Charger plus ancien** déplace la fenêtre vers le passé et suspend le direct. Si une arrivée en direct a déjà fait sortir des lignes, la page demandée ouvre une fenêtre séparée. **Revenir aux plus récents** recharge le début du Journal.
- Actualiser le Journal ouvre une nouvelle liste. Une réponse tardive à **Charger plus ancien** ne change plus les lignes ni la position de la page suivante.
- Si le graphique du Journal indique « Indisponible », choisissez **Réessayer** pour relire la période sans recharger la liste des événements. Le bouton conserve le focus pendant la lecture. En cas de succès, le focus passe au graphique si vous ne l’avez pas déplacé.
- Si la liste du Journal est indisponible, choisissez **Réessayer**. La sélection vide est annoncée uniquement après une lecture réussie.
- Les barres du Journal incluent les événements sans décision dans « Sans avis ».
- Le Journal indique combien de lignes chargées correspondent aux filtres. Vous pouvez choisir **Charger plus ancien** même sans résultat. Les exports CSV et Markdown suivent l’ordre des lignes affichées.
- Si aucune ligne chargée ne correspond à l’espace sélectionné après actualisation, choisissez **Tous** pour retirer ce filtre. La recherche et le filtre de décision restent en place.
- Si le chargement des allocations échoue dans **Quotas & consommation**, choisissez **Réessayer**. Une liste vide signifie que la lecture a réussi.
- Si la lecture du quota ou des allocations échoue sans message, la vue indique **Indisponible** et propose **Réessayer**.
- Le quota et la page d’allocations affichent chacun la date de leur dernière lecture confirmée, y compris lorsque la page est vide.
- Réessayer une lecture alors qu’un rechargement du quota ou des allocations est déjà en cours ignore le clic en double et laisse la lecture aboutir.
- Si la relecture des allocations dépasse le délai, la dernière page non vide réapparaît avec sa date et un avertissement, sauf si le quota a échoué pour une autre raison. Choisissez **Réessayer** pour actualiser la page. Quitter la vue efface les lignes.
- Choisissez 1, 10, 25 ou 50 allocations par page. Changer la taille ramène à la première page. En rouvrant la vue, vous retrouvez la dernière page lue dans ce contexte.
- Les durées conservent les fractions de seconde. Les petites réservations apparaissent en Mio ou en octets. Les allocations positives sous 0,1 Gio·s affichent « < 0,1 Gio·s ».
- Les jauges indiquent les dixièmes de pourcentage. Un tiret indique un maximum nul. Une proportion positive inférieure à 0,1 % affiche « < 0,1 % ».
- Les mentions comme « hier » reprennent la date locale de l’infobulle.
- Les compteurs suivent la langue choisie, y compris au singulier pour « 1 session » et « 1 agent ».
- La répartition locale du Journal compte les 25 lignes affichées les plus récentes au maximum, y compris les décisions sans avis. Les exports CSV et Markdown incluent toutes les lignes chargées qui passent les filtres.
- Le rapport Markdown indique les filtres actifs d’espace, de décision et de recherche dans la langue choisie. Les décisions reprennent le libellé des lignes exportées.
- Un point de latence représente une mesure, y compris à zéro. La courbe s’interrompt lorsque la mesure manque.
</details>

| Vue d’ensemble locale | Assistant Egress & simulation anti-SSRF | Simulateur d’actions |
|---|---|---|
| ![Vue d’ensemble locale](docs/evidence/v2-ux-2026-12-09/01-local-compose-overview-desktop.png) | ![Assistant Egress & simulation](docs/evidence/v2-ux-2026-12-09/02-egress-wizard-simulate-ai-desktop.png) | ![Simulateur d’actions](docs/evidence/v2-ux-2026-12-09/03-action-simulator-modal-desktop.png) |

---

## Quel mode choisir ?

Tapez `make help` à tout moment pour voir la liste complète en 1 écran. Sur macOS Docker Desktop, `ALLOW_ROOTFUL=1` et le cache local `CARGO_TARGET_DIR` (sur volume SMB) sont auto-détectés.

| Votre besoin | Commande | Ce que cela démarre |
|---|---|---|
| **Essayer seul en < 5 min** | `make quickstart` (ou `make up-native`) | Mode 1 local SQLite + Dashboard `http://127.0.0.1:4000` + smoke test |
| **Pile conteneurisée recommandée** | `make up` | Docker SQLite Store15 + Gateway + Dashboard (`make help-advanced` pour Podman) |
| **Équipe avec SSO OIDC** | `make up-sso` | Auto-détecte Keycloak `ovtp-ops`, sinon démarre Keycloak DEMO local (PKCE `S256`) |
| **Exécuter des agents confinés (Codex / Claude)** | `make up-broker` | Broker `owned_execution` + workers `network=none` + Egress médié P1/G05 |
| **Piloter Unleash (GuardPort v1.1 mTLS)** | `make up-guardport` | Mode 3 GuardPort v1.1 + TLS 1.3 / mTLS + HMAC RFC 8785 JCS |
| **Intégrer AIFM-023** | `make up-aifm` | Mode 2 `/api/v1/installations/*` + Dashboard |
| **Base SQL entreprise MySQL 8.4** | `make up-mysql` (`MYSQL_MODE=tls\|mtls`) | Démarre la fixture MySQL 8.4 durcie TLSv1.3 / mTLS (préparation owned & ouverture gateway : [guide MySQL](tests/e2e/mysql/README.fr.md)) |
| **Déployer & qualifier sur Kubernetes** | `make up-k8s` | Recette Kubernetes locale (`docker-desktop`) + `kubernetes doctor --check-permissions` |

En mode 2, après échange du ticket, ouvrez [l’interface de l’espace](docs/engineering/PERSISTENT_WORKSPACES_V1.md) à l’adresse `ui_base_path` reçue. Le gateway ajoute une barre oblique finale lors de la navigation HTML pour que les ressources relatives restent dans l’espace.

> **7 scénarios prêts à lancer en 1 commande** (`make examples`) :  
> `make example-quickstart` · `make example-egress` · `make example-broker-export` · `make example-persistent-session` · `make example-sso` · `make example-guardport-unleash` · `make example-k8s-aifm` — voir [examples/README.fr.md](examples/README.fr.md).

---

## Architecture en un coup d’œil

```mermaid
flowchart LR
    U["Opérateur<br/>Jeton local 0600 ou SSO OIDC"] --> D["Dashboard Rust<br/>UI OVPT · :4000"]
    D -->|"API authentifiée /api/v1/human/*"| G["Gateway Rust<br/>Politique, RBAC & Audit · :8787"]
    G --> DB[("Store15/16 par tenant<br/>SQLite ou MySQL TLS/mTLS")]
    G -. "Moteur de décision" .-> J["rust-rules · local-openai · Jev TypeSafe"]
    B["Broker Rust de confiance<br/>Supervision Full3"] -->|"Admission & audit avant effet"| G
    B -->|"Copie filtrée · network=none"| W["Worker confiné<br/>Docker · Podman · Kubernetes"]
    W -->|"Export vérifié"| E["Destination neuve<br/>Projet original intact"]
```

---

## Guides pratiques (nouveaux utilisateurs)

- **[Démarrage pas-à-pas en 5 minutes](docs/quickstart.md)** ([EN](docs/quickstart.en.md)) — Du `git clone` au premier audit vérifié + Top 10 des problèmes fréquents.
- **[Choisir son déploiement](docs/guides/choosing-your-deployment.md)** — Comparatif clair : natif vs Docker vs Podman vs MySQL vs Kubernetes.
- **[Comprendre les profils `.env.exemple.*`](docs/guides/env-profiles-explained.md)** — Quel fichier copier selon votre cas (et pourquoi ne jamais le sourcer dans le shell).
- **[Dépannage (FAQ symptômes)](docs/guides/troubleshooting.md)** — Port occupé, macOS `ALLOW_ROOTFUL`, LibreSSL vs OpenSSL 3, SMB, CA navigateur, `verify-audit`.
- **[Glossaire simple](docs/guides/glossary.md)** — Gateway, Broker, GuardPort, Egress P1/G05, Store15/16, Modes 1/2/3, Session persistante, Kill-switch.

---

## Ce que livre la V1 — et limites explicites

La qualification pour la production reste ouverte (`v0.0.1`, `0` tag Git) ; voir le [bilan de livraison V1](docs/engineering/V1_DELIVERY.md), l’[état d’implémentation](docs/engineering/CURRENT_STATE.md), le [registre de validation](docs/engineering/VALIDATION.md) et les [gates G01–G12](docs/engineering/PRODUCTION_READINESS.md).

| Axe | Livré en V1 | Limites explicites V1 (non revendiquées) |
|---|---|---|
| **Identité & RBAC** | Comptes locaux nominatifs (`initialize-native`, `up --initialize-new`) et SSO OIDC public Authorization Code + PKCE S256 (DEMO Keycloak 4 comptes, Keycloak mutualisé `ovtp-ops`, contrat Entra ID/OIDC), pris en charge sur tenants SQLite owned et MySQL owned. Autorisations appliquées côté Rust ; anciens jetons partagés `runner`/`viewer` supprimés. | `refresh` CLI refusé en `owned_sources` ; qualification d’un IdP d’entreprise tiers ouverte. |
| **Stockage & Audit** | Audit chaîné SQLite **Store15 / Store16** par tenant, `verify-audit`, vérification à la demande dans l’UI (`GET /api/v1/human/admin/integrity`), checkpoints signés Ed25519 hors ligne, sauvegarde vérifiée, rétention SQLite hors ligne et stockage MySQL 8.4 TLS/mTLS owned (formats 14/15 avec OIDC et ledger de sessions Kubernetes V2 event-sourcé sur `ai_guard_audit_event`). | Le stockage MySQL owned est sans CLI de sauvegarde/rétention hors ligne et conserve `owned_mysql_maintenance_unavailable` pour les commandes de maintenance propres à SQLite. |
| **Broker, Workers & Export** | Broker Rust de confiance (`broker serve --enforcer-full3-new`, chargeur production exigeant `version: 2` + `owned_execution: true` et refusant legacy `v1`/`runner_token_file`), copie filtrée du workspace (`.env` et fichiers de contrôle exclus), `--pull=never`, racine en lecture seule, capacités supprimées, `network=none` par défaut, export vérifié vers une destination **neuve** uniquement, Conversation v2, sessions longues persistantes (`persistent-session`), 100 réservations durables (`G10`). | Les commandes directes sans broker (`worker-*`, `export-workspace`) ont été retirées. La matrice `SIGKILL` physique du broker et la fédération multi-brokers sont hors V1. |
| **Décision & IA** | Trois moteurs sélectionnables explicitement sans bascule silencieuse : `rust-rules` (déterministe), `local-openai` (conteneurisé `<= 4B`, `<= 1 Go` RAM) et `typesafe` (Jev TypeSafe réel). Build d’images Codex/Claude épinglées, `providers init/status/check` et exécution `batch` sur broker `owned_execution` qualifiée E2E pour Codex API (`gpt-6-luna`) et Claude Code API (`claude-haiku-5-5`) sur Docker et Podman rootless. | Les abonnements OAuth interactifs (joués par le mainteneur), le mode `conversation` + egress médié, `network: bridge`, `manual_credential_file`, `relay` et l’inférence interne administrée restent fermés/ouverts (`G07`). |
| **Dashboard unifié & Egress** | Un seul dashboard OVPT Rust + React 19 / Tailwind CSS v4 / Radix UI / Recharts / Lucide (compilé hors ligne, zéro CDN, CSP stricte) avec vues RBAC, palette `⌘K`, thèmes Clair/Sombre, SSE temps réel, simulateur d’actions/Egress, et médiation egress `batch` P1/G05 (`broker_proxy_v1` + `egress_resolver` + politiques E1 ; `revoke_requested` distingué de `revoked`, transport `tcp` observé). | CONNECT reste un transport TCP opaque, et le capteur noyau indépendant des tentatives directes (`direct_attempts_unobserved`) reste ouvert (`G05`). |
| **Kubernetes** | Confiance HTTPS explicite, `kubernetes doctor --check-permissions`, CLI workers Mode 1 (`--runtime kubernetes`, `kubernetes session {run,export,stop,reconcile,status}`, `runtimeClassName` vérifié appliqué au `PodSpec`, `execution_available: true` uniquement lorsque les prérequis cluster fail-closed passent), 100 slots streaming concurrents (`1..=256`, contre-pression STDIN découplée), superviseur v3 PTY POSIX + stdin live/`ResizeV3` + `lost+found` racine (`AT_SYMLINK_NOFOLLOW`), contrôleur Warm-Pool Mode 2 (`kubernetes warm-pool-controller`) et qualification Pod réelle sur Docker Desktop K8s (`ReadWriteOncePod`, PSS `restricted`, vérification additive des `NetworkPolicy`, survie pod-kill PVC). | Le patch déclaratif d’extension Talos `siderolabs/gvisor` (`runsc`) pour Homelab DEV/QA (`deploy/kubernetes/homelab/talos-gvisor-patch/`) attend l’accord explicite du mainteneur avant application sur les nœuds (`warm-pool-controller --check-only` échoue en fail-closed jusque-là) ; la charge de 100 workers actifs simultanés reste une limite ouverte V1. |
| **Mode 2 AIFM-023 (opt-in)** | Activé explicitement via `--aifm-config <path>` : plan de contrôle machine par installation (35 routes / 29 modèles de chemins : socle `AIFM-023`, `ADR 0011` suspend/resume, warm-pool, permis browser-egress paginés et `aifm.persistent-workspace.v1` + proxy UI Zero-Trust, SQLite compagnon v2 fail-closed) ([FR](docs/aifm-integration.fr.md) · [EN](docs/aifm-integration.md)). | Désactivé par défaut (`404` opaque uniforme sans en-tête `Allow`) ; strictement séparé des routes humaines. |
| **Mode 3 Unleash GuardPort v1/v1.1 (opt-in)** | Activé explicitement via `--guard-v1-config <path>` (avec TLS/mTLS natif optionnel `--tls-cert`/`--tls-key`/`--mtls-ca-cert`) : façade machine GuardPort ([FR](docs/unleash-guard-v1.fr.md) · [EN](docs/unleash-guard-v1.md)). | Désactivé par défaut (`404` opaque uniforme sans en-tête `Allow`) ; strictement séparé des routes humaines et Mode 2. |

Les [overlays homelab DEV et QA](deploy/kubernetes/homelab/README.md) activent les deux modes sur `gateway-mtls.ai-guard.svc.cluster.local:8443`, tandis que les overlays airgap isolés (`homelab-dev-airgap`, `homelab-qa-airgap`) déploient la Stack 2 dans `ai-guard-airgap` en mTLS strict vers le service d'inférence local compatible OpenAI, sans egress Internet ; les overlays additifs de démo publique QA (`qa-demo`, `homelab-qa-airgap-demo`) les étendent pour `ai-guard.{cloud,airgap}.demo.ovpt.ai` (`ovtp-demo-identity-config`, PKCE public) tout en préservant les routes internes `*.qa.k8s.home.arpa`. L'image du plan de contrôle (`images/control.Dockerfile`) repose sur un runtime distroless zéro-shell `gcr.io/distroless/cc-debian13:nonroot`, des `initContainers` natifs `agentsandbox container-init`, `preStop.sleep`, des politiques Cilium L7 `toFQDNs` / `egressDeny: [world]` et `runtimeClassName: gvisor` sur les services stateless (`ingress`, `dashboard`, `ai-guard-web-egress`, `warm-pool-controller`), tandis que `images/worker.Dockerfile` et `images/unleash-worker.Dockerfile` restent des exceptions documentées de workers confinés. Vérifier le stockage durable et provisionner les configurations privées de `--aifm-config` et `--guard-v1-config` avant tout remplacement de passerelle.

---

## Diagnostic opérateur & parcours CLI manuel

Le [diagnostic opérateur](docs/setup/diagnostics/README.fr.md) fonctionne en lecture seule et hors ligne par défaut : il ne lance rien, décrit par leurs métadonnées les fichiers que les fichiers inspectés désignent comme credential, signale tout fichier ouvert avant identification de son rôle et indique ce qui n’a pas été vérifié (ajouter `--json` pour la sortie structurée).

> **Règles de sécurité essentielles :** les exemples ne contiennent que des valeurs publiques — les copier dans un nouveau fichier privé `0600` sous un dossier `0700` avant modification. Compose lit les fichiers env uniquement via `--env-file` ; la CLI Rust ne source jamais `.env`. Aucun secret dans `argv`, Git, captures d’écran ou workspace exporté.

---

## Carte de la documentation

Consulter l’[index complet du manuel](docs/setup/README.fr.md) et le [catalogue d’exemples](examples/README.fr.md).

| Thème | Guides |
|---|---|
| **Démarrer & Exécuter** | [Quick Start 5 min](docs/quickstart.md) · [Choisir son déploiement](docs/guides/choosing-your-deployment.md) · [Profils `.env`](docs/guides/env-profiles-explained.md) · [Dépannage](docs/guides/troubleshooting.md) · [Glossaire](docs/guides/glossary.md) · [Poste local](docs/setup/local/README.fr.md) · [Broker de confiance](docs/setup/broker/README.fr.md) · [Contrôle de session](docs/setup/session-control/README.fr.md) · [Diagnostic opérateur](docs/setup/diagnostics/README.fr.md) |
| **Identité & Accès** | [Identité locale](docs/setup/identity/README.fr.md) · [Configuration SSO](docs/setup/sso/README.fr.md) · [DEMO Keycloak](docs/setup/keycloak/README.fr.md) · [Supervision unifiée](docs/setup/supervision/README.fr.md) · [Contrat d’identité](docs/sso.md) |
| **IA & Décision** | [Fournisseurs IA (Codex / Claude)](docs/setup/providers/README.fr.md) · [IA locale (Qwen)](docs/setup/local-ai/README.fr.md) · [TLS IA locale](docs/setup/local-ai/TLS.md) |
| **Audit, Entreprise & K8s** | [Checkpoints signés](docs/setup/audit-signatures/README.fr.md) · [Rétention d’audit](docs/setup/audit-retention/README.fr.md) · [Entreprise](docs/setup/enterprise/README.fr.md) · [Kubernetes](docs/setup/kubernetes/README.fr.md) · [Secrets OpenBao + ESO](docs/setup/kubernetes/OPENBAO_ESO.fr.md) · [Runtime Kubernetes V2/V3](docs/setup/kubernetes-runtime/README.fr.md) · [Mode 2 AIFM-023](docs/aifm-integration.fr.md) · [Mode 3 GuardPort v1.1](docs/unleash-guard-v1.fr.md) |
| **Référence & Release** | [Architecture](docs/architecture.md) · [Sécurité](docs/security.md) · [API](docs/api.md) · [Exploitation](docs/operations.md) · [Direction UI](docs/ui.md) · [Métadonnées release](docs/setup/release/README.fr.md) · [Installer depuis une release GitHub](docs/setup/release/install.fr.md) · [Recettes E2E](tests/e2e/README.md) |

---

## Contribuer & sécurité

- **Contribuer :** le code applicatif hors `front/` est en Rust. Lire [CONTRIBUTING.fr.md](CONTRIBUTING.fr.md) et [AGENTS.md](AGENTS.md). Tout changement de comportement met à jour les guides EN/FR et les exemples ensemble.
- **Sécurité :** signaler toute vulnérabilité en privé via GitHub Security Advisories — voir [SECURITY.fr.md](SECURITY.fr.md) ([EN](SECURITY.md)).
- **Licence :** [Apache-2.0](LICENSE).
- **Veille CVE-Watch :** [`.github/workflows/cve-watch.yml`](.github/workflows/cve-watch.yml) s'exécute via le pool isolé `CI_RELEASE_RUNS_ON` (worker dédié `self-hosted`/`nas-release`, fallback `ubuntu-24.04`, `CLD-066`) toutes les 6 h (`20 0,6,12,18 * * *` UTC) à partir de [`.github/cve-watch.json`](.github/cve-watch.json). Les PR issues de forks sont strictement exclues et ne reçoivent aucun secret (`CVE_BOT_TOKEN`, `DOCKERHUB_*`). [`.github/workflows/cve-auto-tag.yml`](.github/workflows/cve-auto-tag.yml) calcule le prochain candidat CalVer aligné `vYY.MM.DD.FIX` et nettoie `sec/cve-watch` sans pousser de tag solitaire.
