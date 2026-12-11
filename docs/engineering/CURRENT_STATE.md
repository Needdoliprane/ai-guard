# Synthèse courante — 6 décembre 2026

La branche d’intégration Cible A (`claude/v1-integration-20261121`, base `408882ba` + synchronisation documentaire et UI/UX 2026) réunit la clôture de l’audit sécurité `run-3`, le retrait intégral du Legacy (`owned_sources` unique, Store15/Store16 SQLite et MySQL 8.4 TLS/mTLS à périmètre restreint), les intégrations `run-4` à `run-18`, la remédiation de clôture V1 (`408882ba`) et la modernisation UI/UX 2026 des 13 surfaces OVPT. **La qualification production globale reste ouverte : aucune étiquette « production-ready » n’est revendiquée au-delà des preuves datées.**

### Delta prouvé et clôture V1 — 3 au 6 décembre 2026 (`run-10` à `run-18`, `408882ba` et synchronisation docs/UI)

Détails complets dans [`VALIDATION.md`](VALIDATION.md#5-décembre-2026--intégration-run-18-protocole-conversationnel-v2-réconciliation-full3-post-stop-preuve-orphelin-c2-conflit-409sse-c7-et-clôture-dhorloge-expiry_fence-claudev1-integration-20261121) :
- **Intégrations `run-10` à `run-18` (3–5 décembre 2026)** :
  - **Durcissement stockage & charge (`run-13` / `run-14` / `run-16`)** : `PRAGMA integrity_check` et comparaison temps-constant des digests d’authentification, clôture `R14-04` par tourniquet FIFO `FairTurnstile` et exécution broker possédée sur `store_io::Lane::Control` (`broker_presence_cli` sous charge 4-installations et double stress 8 gateways / 10 brokers : **5/5 + 5/5 PASS**, zéro `503` amont), clôture reprise à froid `09-013`, workflow multi-plateforme `.github/workflows/release.yaml` et garde `release_workflow_guard` (**19/19 PASS**).
  - **Cibles nominatives, recherche serveur & tendances (`run-17`)** : `GET /api/v1/human/owned/sessions/targets`, recherche serveur bornée `q=` (`1–64` car. NFC) sur 4 registres (`owned/brokers`, `workers`, `resources`, `admin/memberships`), tendances UTC `GET /api/v1/human/journal/trends` (`1h/6h/24h/7j`), contenu/export Store15/16 et streaming SHA-256 accéléré (`release_metadata_verify` `9/9 PASS` en `35,12 s`).
  - **Protocole conversationnel v2 & réconciliation Full3 post-STOP (`run-18`)** : `broker_execution_owned_v2` (époque d’entrée scellée, reçus distincts `queued`/`emission_authorized`/`transmitted`/`acknowledged`/`turn_result`/`delivery_uncertain`/`interrupted_by_stop`/`late_acknowledgement`, `ResponseWithheld` sur échec SQLite), réconciliation Full3 post-STOP (`cancelled_recovery_tests` **17/17 PASS**), preuve directe orphelin pré-watcher C2 (`full3_prewatcher_orphan` **1/1 PASS**), conflit `409`/SSE C7 et barrière `expiry_fence` (`5/5 PASS`).
  - **Audit global du 5 décembre 2026 sur `434ed459` (macOS ARM64)** : `cargo fmt` PASS, `cargo clippy --all-targets -D warnings` PASS (avec et sans `mysql-storage`), `diagnose_cli` **85/85 PASS**, `v1_native_e2e` PASS, MySQL 8.4.13 TLS/mTLS **3/3 PASS** (dont longue chaîne `2 048 × 30 KiB`), K8s `docker-desktop` v1.36.1 NetPol TCP + PVC RWOP PASS local, Jev TypeSafe `jev-1.14.0` + Codex `gpt-6-luna` API + Claude `claude-haiku-5-5` API PASS (harnais bornés), `front/` `459 PASS / 0 FAIL / 7 SKIP`, `third_party_notices --for-release` **337 crates**, `release verify --source-only` SOURCE MATCH (`1 031` fichiers).
- **Remédiation de clôture V1 (`408882ba`, 5 décembre 2026)** :
  - **`TEST-01`** : alignement du test `dashboard.rs:787` sur `SESSION_MESSAGE_BODY_MAX_BYTES = 50 176`.
  - **`SEC-01`** : barrière durable `expiry::has_committed_expiry` dans `Channel::open`, `owned_launch_material_in` et `owned_launch_inbox` empêchant toute réouverture de conversation expirée sur recul d’horloge (+ régression).
  - **`INFRA-01`** : `read_gateway_secret_file` accepte sous `gateway --container-listen` les secrets projetés en lecture seule `0444`/`0400`/`0600` sous `/run/secrets/*` (réparant `deploy/docker/compose.jev.example.yaml` sans affaiblir le contrôle strict `0600` sur l’hôte).
  - **Supply chain & hygiène CI** : mise à niveau `pin-project-lite 0.2.17 → 0.2.19` (**0 vulnérabilité, 0 crate yanked** dans `cargo audit`), relèvement de `ci.yaml` `rust-check` `timeout-minutes: 90`, ajout de `pull_policy: never` sur `keycloak-demo-ingress` dans `deploy/keycloak-demo/compose.yaml`, correction du message de démarrage MySQL.
- **Modernisation UI/UX 2026 OVPT & synchronisation documentaire V1 (6 décembre 2026)** :
  - Consolidation des **13 surfaces OVPT** (`front/`, `0` dépendance npm runtime) avec bandeau 4 KPIs, graphiques SVG natifs à seuils `BigInt`, Command Deck 2 colonnes + stepper horizontal Conversation v2, et branchement de la carte à la demande **Intégrité de l’audit** sur `GET /api/v1/human/admin/integrity` dans **Configuration** (`front/src/admin-views.ts`, `front/src/admin-model.ts`, `front/src/human-api.ts`).
  - Alignement complet V1 de `README.md`, `README.fr.md`, `docs/{api,sso,ui,quickstart,operations}.md`, `docs/setup/**`, `.env.exemple.local*` (`COMPOSE_PROJECT_NAME=agentsandbox`), `config/tenants.example.json` et des exemples JSON (zéro commande CLI retirée copiable, zéro lien ou ancre interne cassé).
- **Lot `feat/broker-owned-providers-egress` — Broker `owned_execution` + fournisseurs gérés (`providers_file`) + egress médié P1/G05 (6 décembre 2026, branche `dev`, `v0.0.1`)** :
  - Ouverture encadrée des profils `owned_execution: true` au couple `managed_clients: true` + `providers_file` + `policy_profile: "observe"` + `network: "none"` + `broker_proxy_v1` + `egress_resolver` ([arbitrages du 6 décembre](DECISIONS.md#6-décembre-2026--broker-owned_execution-avec-fournisseurs-gérés-providers_file-et-egress-médié-p1g05-network-none)). `network: "bridge"`, `manual_credential_file`, `relay` et `conversation + egress` demeurent explicitement refusés fail-closed.
  - Ajout du staging éphémère anti-collision (`provider_binding_id`) pour relances répétées, attente idempotente d’approbation E1 session (`admit_owned_egress`), réconciliation terminale Full3 sur arrêt/échéance held-egress (`JoinedPrearmedStop` dans `bootstrap_stdin.rs`), verrou de démarrage de livraison d’activité (`DeliveryGate` éliminant la course `409 owned_execution_state_conflict`), tolérance full-duplex `Credit` croisant `HalfClose` (`Admission::Stale` dans `src/egress/protocol.rs`) et isolement par flux de `FrontendError::Timeout` (`src/egress/channel_helper.rs`), ainsi que les helpers CLI Rust `broker init-local` / `broker allow-egress` et les cibles `Makefile` `broker-docker-local` / `broker-podman-local` / `broker-allow-session-egress` / `down-broker-*`.
  - Preuves E2E réelles exécutées sur macOS ARM64 (`agentsandbox-worker:local` `sha256:f5db3510...`, Codex `0.174.0`, Claude Code `2.1.337`, `network=none` + `broker_proxy_v1`, voir [`VALIDATION.md`](VALIDATION.md#6-décembre-2026--parcours-broker-owned--fournisseurs-gérés--egress-médié-p1g05-featbroker-owned-providers-egress)) : **2/2 refus domaine non approuvé PASS** (Docker & Podman rootless, 0 coût API, 9 `egress.decision` `deny` chacun, `allow=0`, `permits=0`), **4/4 exécutions API réelles PASS** — Codex `gpt-6-luna` (Docker + Podman rootless) et Claude Code `claude-haiku-5-5` exact (Docker + Podman rootless) avec `exit_code=0`, `egress.channel.opened`, `egress.decision` (`allow` + `deny` de télémétrie), `egress.connect.permit`, `egress.connection`, activité observée (`19–22` événements, 0 `state=blocked`), export audité vérifié, source intacte, quota 0, 0 fuite de secret et `verify-audit` `valid=true` — ainsi que la vérification E2E complète des cibles `Makefile` Docker & Podman (dont redémarrage idempotent `preserved`).

**Limites et écarts explicitement ouverts (`BLOCKED` / `NOT_RUN`, non revendiqués qualifiés)** :
1. **Clients IA gérés Codex/Claude sur broker owned (`G07`)** : le mode **`batch` API** (`gpt-6-luna` et `claude-haiku-5-5` exact) sur `owned_execution` + `broker_proxy_v1` (`network: none`) est qualifié sur Docker et Podman rootless macOS ARM64 ; les **abonnements OAuth interactifs** Codex/Claude (joués par le mainteneur), le couplage **`conversation` (`SendSessionMessage`) + egress médié**, l’**inférence interne** administrée et la matrice Linux x86_64/ARM64 restent ouverts.
2. **Couverture egress complète (`G05`)** : la médiation TCP opaque `broker_proxy_v1` en mode `batch` + politiques E1 CLI/API (`/api/v1/egress/policies/{inspect,replace,revoke}` + `broker allow-egress`) est qualifiée sur Docker et Podman rootless ; les **7 opérations UI navigateur `egress_*`** (`NotInThisBuild`), le **capteur noyau indépendant des tentatives directes** (`direct_attempts_unobserved`), la qualification sur **Kubernetes** et la médiation en mode **conversation** restent ouverts.
3. **Kubernetes Mode 1 (`G11`)** : le lancement de Pods workers reste indisponible (`execution_available=false`) et aucun cluster de production avec `RuntimeClass` gVisor + CNI de production n’est qualifié sur Cible A.
4. **MySQL owned (`G04`/`G06`)** : admission OIDC raccordée au store MySQL, recette sur serveur réel à mener, pas de rétention ni backup hors ligne, et surface UI limitée à `ResourcesRead` + `EventsReadMetadata`.
5. **Résilience physique, fédération & publication (`G01`/`G02`/`G09`/`G12`)** : panne broker physique `SIGKILL` avec worker vivant + double STOP simultané (`G09`), fédération physique multi-brokers distants (`G08`), rejeu multi-plateforme Linux x86_64/ARM64 + Podman rootless (`G01`/`G02`/`G10`), et consolidation `main` + run CI vert sur `main` + test brouillon GitHub Security Advisories + `release.yaml` (`G12`).

## Synthèse datée — 2 décembre 2026

La branche d’intégration `claude/v1-integration-20261121` intègre la clôture de
l’audit sécurité `run-3` ([`AUDIT_RUN_3_20261130.md`](AUDIT_RUN_3_20261130.md)),
le retrait des parcours d’exécution, de présence et de stockage Legacy (>11 700
lignes supprimées : zéro `SelectedPresence::Legacy`, zéro présence legacy, zéro
format SQLite 14 et zéro migration ascendante dans les binaires livrés ; les
gardes de rejet internes qui refusent explicitement les anciens formats restent
en place), ainsi que la remédiation complète des constats du contre-audit
indépendant Codex Astra 6.2 (Tours 1 et 2).

### Delta prouvé au 2 décembre 2026 (remédiation Tour 2 Astra 6.2, macOS ARM64, `owned_sources`)

Détails complets dans [`VALIDATION.md`](VALIDATION.md#2-décembre-2026--remédiation-contre-audit-astra-62-tour-2-et-durcissement-du-parcours-broker-natif-claudev1-integration-20261121) :
- **Autorité nominative d’export, scan tar et parcours CLI réel (`broker serve` → `execute-launch` → `broker export`)** :
  - `require_current_for_export` impose désormais **à la fois** `LaunchSession` et `Export` (ainsi que le plafond OIDC live) sur `request_export`, `arm_execution(Export)` et `claim_helper_start(Export)` ; `read_workspace_archive_scanned` inspecte les noms d’entrées tar (bruts et normalisés) en plus des blocs de contenu.
  - Preuve E2E réelle sur le binaire `--release` (`owned_native_cli_export_authority_and_replay_e2e`, Docker réel `agentsandbox-worker:local`, `335,18 s`) : refus confirmé avec `LaunchSession` seul (0 fichier créé), export réussi avec `LaunchSession` + `Export` (`files=3`, `.env` exclu, `manifest_digest` vérifié), rejeu exact idempotent, refus sur destination divergente et arbre source intact.
  - Sept défauts réels du parcours broker natif `owned_sources` mis au jour et corrigés par cet E2E : réconciliation de retraite owned sur `ExecutionControlV1::Owned`, timeout HTTP broker `20 s`/`25 s`, validation de `owned_subject` sur `SupervisionOperationV1::Admission`, `StopJournal` sur réservation en vol (`Busy` au lieu d’`Interrupted`) + réutilisation de `VerifiedPrefix`, pile worker Tokio portée à `8 Mio` (`src/main.rs`), acceptation de la commande exacte admise sur `broker.batch.result` et ajout de `workspace.export.policy` dans `owned_execution_event`, et alignement des délais `WRITER_TIMEOUT` (`60 s`) / IPC `Export` (`300 s`).
- **Parité proxy dashboard & matrice OIDC** : `GET /api/v1/human/admin/integrity` renvoie `401` sans authentification (parité gateway), `POST /api/v1/human/owned/sessions/{id}/stop` est relayé (`200`), et les 29 couples hors allowlist OIDC passent sans `503 audit_unavailable` (`MAX_EPOCH_TIME = 12 s`, `MAX_TRANSITION_GATE_WAIT = 12,5 s`).
- **Dashboard 360°, UX P2 & 6/6 modes Chromium officiels** : suppression du reçu périmé et de l’état `loading` figé lors d’un changement de période 360°, alignement du filtre de période Journal sur `evaluated_at` (borne haute appliquée aussi en période roulante manuelle), validation stricte de la durée dans `parseHumanSummary`, projection `decisions` résistante au recul d’horloge (`src/audit/human_summary.rs`), 4 correctifs UX P2 (`UX3-01` à `UX3-04` : focus `h1` visible au changement de vue, barre mobile scrollable dès 4 destinations, bouton de reprise de contexte intact sur mobile, bouton « Réessayer » SSO focalisable sur `503` répété) ; `npm test` **358 PASS / 0 FAIL / 7 SKIP**, `npm run build` vert, **4/4 régressions UX P2 Chromium PASS** et **6/6 modes Chromium officiels PASS**.
- **Surface publique, CLI OIDC & index SQLite** : retrait de `owned_close_debt` de `GET /auth/oidc/cli-profile` anonyme (invariance sous dette couverte par test), refus local de `refresh` en mode `owned_sources` sans fermer une session valide, délai de contrôle OIDC CLI porté à `20 s / 25 s` (**2/2 régressions OIDC CLI live PASS**), et index partiels d’expression `supervision_exports_destination` et `supervision_cleanups_helper` vérifiés sans balayage complet (`FullscanStep == 0`) sur Store15 et Store16 aux volumes et cardinalités mesurés (le coût SQL croissant avec le nombre de correspondances).
- **Décision locale `Qwen2.5-0.5B-Instruct`** : préparation `/health` en `2 070 ms`, aller-retour décision gateway en **`3 564 ms`** (`status="evaluated"`, `outcome="deny"`, `model="qwen2.5-0.5b-q4km"`), mémoire cgroup **`318,7 Mio / 953,7 Mio`** (`MemLimit=1 Go`, `ReadonlyRootfs=true`, `OOMKilled=false`).
- **`docs/quickstart.md`, hygiène documentaire & tests de cas limites** : commandes de `docs/quickstart.md` alignées (prérequis `front/dist`, `doctor --allow-rootful-runtime`, `ai-guard-diagnose --tenants-file`, `AIGUARD_OPERATOR_CREDENTIAL`, `--oidc-web-origin`) et vérifiées sur le binaire `--release`, alignement des guides `session-control`, `broker` (`WRITER_TIMEOUT = 60 s`) et `sso` (retrait des exemples `migrate-authentication`), nettoyage de volumes Docker strictement borné aux préfixes `aig-<namespace>-*-work` propres au test dans `tests/v1_native_e2e.rs` (`3/3`), `tests/workspace_edges.rs` (`3/3`), et `0` lien/ancre interne cassé dans la documentation active.

## Synthèse datée — 1er décembre 2026

Résultats prouvés sur le chemin natif V1 (`owned_sources`, macOS ARM64) au
1er décembre 2026 ([détails dans `VALIDATION.md`](VALIDATION.md#1er-décembre-2026--campagne-e2e-v1-native-et-remédiation-audit-astra-62-claudev1-integration-20261121)) :
- **Qualité** : `cargo fmt`, Clippy strict (`-D warnings`) avec et sans
  `mysql-storage` à 0 avertissement ; `npm test` 350 PASS / 0 FAIL / 7 SKIP,
  `npm run build` vert ; `tests/diagnose_cli.rs` **84/84 PASS** ; 6 binaires
  release compilés sans avertissement.
- **G10 natif** : `g10_hundred_durable_owned_reservations_survive_cold_restart_with_tenant_isolation`
  **2/2 PASS consécutifs** (100 réservations durables après redémarrage à froid
  et isolation A/B, zéro `human_authority_epoch_expired`).
- **OIDC natif (Keycloak 26.8.1 DEMO réel)** : DTO partagé `OidcCliProfileV1`
  (`owned_close_debt` cloisonné par tenant), 22 routes OIDC admises (dont 360°),
  **Web 4/4 comptes PASS** (`admin-ai-guard`, `user-1`, **`user-2`** sans 503,
  `admin` refusé) et **CLI PKCE S256 + redémarrage gateway PASS**.
- **G06/G03/G08** : sauvegarde vérifiée et checkpoints signés acceptent
  **Store15 et Store16** (108/108 PASS) ; MySQL 8.4.13 TLS/mTLS 5/5 PASS sur
  préparation/publication owned ; `BrokerCommandV1::Export` admis avec scan
  anti-fuite inter-blocs ; **6/6 modes Chromium 360° PASS**.
- **G07 fournisseurs & 3 moteurs Jev** : `rust-rules`, `Qwen2.5-0.5B-Instruct`
  conteneurisé (pic 311,8 Mio / 1000 Mo, 0 OOM) et Jev TypeSafe réel (`jev-latest`
  → `jev-1.14.0`) **3/3 PASS** ; canal d’activité obligatoire offline **PASS**
  (exit 2 fail-closed sans canal, exit 0 avec `open_activity_channel`) ;
  **Codex CLI 0.165.0 (`gpt-6-luna`)** et **Claude Code 2.1.140 (`claude-haiku-5-5`)**
  en mode API réel **PASS** chacun avec les 6 hooks capturés et 0 fuite de secret.
- **G12 & découverte** : `third_party_notices --for-release` (337 crates),
  manifeste + SBOM CycloneDX 1.6 (417 composants), archive macOS ARM64
  `release verify-archive` PASS + rejet altération 1 octet (`DIVERGENT`),
  parcours découverte natif à chaud en **`5,04 s`** (hors construction d’image).

**Écarts restant explicitement ouverts (`BLOCKED` / `NOT_RUN`, non revendiqués qualifiés)** :
abonnements OAuth manuels Codex/Claude, transport runtime du proxy egress broker
(`require_retained_egress_runtime`), exécution complète de pods Kubernetes et
filtrage CNI applicatif (G11 `execution_available=false`), panne broker physique
avec worker vivant + double STOP simultané (G09), archives Linux x86_64 et
transfert de release GitHub après fusion sur `main` (G12).

## Synthèse historique — 29 novembre 2026

Deux rejeux Linux ciblés ont corrigé quatorze échecs du premier run
et validé le témoin de rebind. Les correctifs sont intégrés, y compris
l’oracle du refus du runner à l’amorçage. Sur le gel public `b485c29a`,
la CI frontend passe et la suite Rust garde 13 échecs dans quatre
cibles. Le relevé est rattaché à ce gel.
[Rejeu Linux](VALIDATION.md#29-novembre-2026--rejeu-linux-ciblé-des-corrections-de-fixtures) · [CI complète](https://github.com/Needdoliprane/ai-guard/actions/runs/46245636838).

Les mutations d'identité du contrôle de confiance sur les formats natifs
sont attribuées à l'acteur déclaré `TrustedControl`, lié à une origine
native vérifiée par la chaîne. L'opérateur initial reçoit un jeu exact
de capacités d'administration (R13, lane-check `46286949693` PASS sur
`1e74ee8f`). La création en ligne de comptes et de credentials par un
humain reste un écart ouvert : ils sont provisionnés hors ligne par le
contrôle de confiance.

L’archive Linux x86-64 `1c9e8e01` passe le parcours Docker rootful
depuis le CLI installé et vérifié, avec export audité et inventaire
des ressources rétabli. Sur Podman rootless Jammy, le stockage privé
et le socket passent le prévol. La recette s’arrête à la construction
de l’image d’essai.
[Recette de l’archive](VALIDATION.md#29-novembre-2026--export-docker-linux-depuis-le-cli-archivé).

Sur le candidat d’intégration, le profil CLI OIDC et l’intention
éphémère utilisent l’epoch Auth5 du propriétaire courant. Le test
du routeur après préparation SQLite neuve et réouverture passe sur
`8da66068`. Le test d’admission après preuve de l’IdP échoue sur
`aede27b6` puis sur `2a8dba41` à l’expiration de l’epoch pendant la
lecture auditée du profil. Le donneur `aa1acab8` réutilise le contrôle
du propriétaire sous le même bail et passe les quatre tests logiciels
sur Linux x86-64. Le port exact `a232ed47` passe les mêmes quatre cas.
[Validation Auth5](VALIDATION.md#29-novembre-2026--admission-auth5-sur-linux-x86-64).

Sur `aa41c2bc`, la reprise logicielle à froid conserve un effet unique
et son reçu durable au deuxième tick. Le test rejoint `85918d8c`.
Handoff échoue pendant l’attente du témoin de réponse perdue. Au
dernier relevé, zéro demande de claim est observée côté contrôle et le
broker attend le workload émis. Le terminal Full3 garde sa recette
propre.
[Validation G09](VALIDATION.md#29-novembre-2026--reprise-logicielle-à-froid-et-relais-handoff).

La vue Supervision distingue une fenêtre Workers indisponible, une
page effectivement vide et une page conservée après échec. L’action
depuis un broker suit les filtres réellement applicables et le détail
indique la portée de l’inventaire. Les tests du rendu de fixture et
TypeScript passent sur `ab3ca43d`.
[Validation G08](VALIDATION.md#29-novembre-2026--visibilité-des-associations-de-workers).

Le contrôle de cohérence MySQL History vérifie la référence de
l’incarnation Review dans le journal du tenant. Le sélecteur
exact passe sur `203da743` avec des lignes synthétiques. Le même
gel passe la publication et le rejeu sur deux bases neuves MySQL
8.4.13 en TLS et mTLS. Le premier usage audité par le gateway et
la réouverture restent ouverts.
[Validation History](VALIDATION.md#29-novembre-2026--validation-de-la-référence-review-dans-mysql-history) · [Raccord du gateway](G06_MYSQL_OWNED_GATEWAY_PROPOSAL.md).

Sur Docker Desktop ARM64, le CSI épinglé est inscrit, les 88 revues
RBAC concordent et un PVC jetable ReadWriteOncePod est provisionné
puis retiré. La recette locale garde son pilote, sa classe et ses
namespaces. G11 attend la preuve d’exécution du produit sous identité
broker et l’application réseau sur le périmètre de la session.
[Le protocole R2](VALIDATION.md#29-novembre-2026--observation-du-workspace-kubernetes-depuis-le-cli)
indique la capacité d’effets lorsque le tenant a sa politique et son
registre durable. Les deux sélecteurs de recette passent sur `2a8dba41`.
Le donneur d’autorité `8c57bb26` ne contient pas le registre d’effets V2.
Le démarrage direct de Source17 exige une genèse et un catalogue arrêtés
avant la recette Kubernetes sous ce format.
[Préparation Kubernetes locale](VALIDATION.md#29-novembre-2026--prérequis-de-la-recette-kubernetes-locale).

Sur `d1bac22b`, le Journal passe cinq sélecteurs du vrai gateway
Rust et le rejeu d’une réponse paginée et de refus dans le client
TypeScript. Les sept tests de notices et de gardes de publication
passent sur le même gel. La recette Chromium de reprise de pagination
passe avec le navigateur complet après le blocage du shell Chromium
à la connexion. La publication reste à qualifier.
[Validation](VALIDATION.md#29-novembre-2026--journal-http-et-contrôle-des-notices-de-publication).

Le candidat intègre aussi le harnais de révocation validé sous
Chromium complet. La réduction des droits retire les données qui ne
sont plus autorisées et ferme le flux du Journal. La révocation du
credential local ramène à la connexion.
[Validation de la révocation](VALIDATION.md#29-novembre-2026--révocation-en-cours-de-consultation).

Le harnais fournisseur conserve l’état de vérification de la chaîne
du tenant après un échec TTY associé au worker exact. Sur `ff75a314`,
21 tests de prévol et de conduite du broker et l’auto-test du pilote
PTY passent hors ligne. Le TTY Claude Code réel et les parcours
d’abonnement gardent leurs preuves propres.
[Validation du harnais TTY](VALIDATION.md#29-novembre-2026--preuve-daudit-après-un-échec-tty-fournisseur).

Le candidat intègre l’installation OIDC HTTPS sur sources SQLite neuves.
Le gel `7963cb65` passe quatre scénarios de préparation et de reprise et
trois scénarios du vrai CLI de diagnostic. Le HTTPS exige une AC
explicite avant création. La découverte Keycloak réelle et le gateway
déployé avec l’IdP HTTPS restent à qualifier sur ce candidat.
[Validation HTTPS](VALIDATION.md#29-novembre-2026--installation-https-neuve-et-diagnostic-cli).

Le gel `be79a9f1` passe l’installation SQLite neuve et la réouverture
sur Docker Desktop ARM64 et Podman rootless ARM64. Sur chaque volume,
le CLI confirme l’identité sur le gateway et le dashboard. Le témoin
retrouve les événements des lectures avant et après changement d’instance.
Les deux piles dédiées sont arrêtées.
[Validation Compose](VALIDATION.md#29-novembre-2026--installation-et-réouverture-sqlite-sur-docker-et-podman).

Sur SQLite local, deux identités nominatives de recette conservent leurs
droits sur la même base après redémarrage du gateway. Le premier compte
reçoit un reçu de lecture. Le second s’authentifie et conserve le refus
de lecture lié à ses permissions. Le raccord Store15 de `verify-audit`
est intégré. Le viewer configuré vérifie la chaîne locale du tenant
après réouverture. Trois tests ciblés passent, dont les contrôles de
compatibilité Store14 et du CLI historique.
[Validation des deux comptes](VALIDATION.md#29-novembre-2026--deux-identités-après-réouverture-sqlite).
[Vérification de la chaîne](VALIDATION.md#29-novembre-2026--vérification-de-la-chaîne-après-réouverture-store15).

L’observation terminale Full3 après STOP est intégrée. Les tests à
sélecteur exact vérifient la jointure du lecteur à l’arrêt et le rejeu
du STOP après réouverture du journal de fixture. Le dernier verdict
moteur G09 est FAIL.
[Validation de l’arrêt Full3](VALIDATION.md#29-novembre-2026--arrêt-du-lecteur-terminal-full3).

## Relevé du 28 novembre 2026

Le candidat local `660da49b` vérifie l’empreinte d’incarnation
Review et rejoue les neuf colonnes des bindings dans l’instantané
MySQL. Les profils 14/TLS et 15/mTLS passent sur MySQL 8.4.13,
y compris les refus de divergences et la reprise du verrou depuis
une connexion indépendante. L’admission MySQL en écriture par le
gateway reste ouverte.
[Validation MySQL](VALIDATION.md#rejeu-des-bindings-review-dans-linstantané-mysql).

G09 relie le transport Full3 vivant à son claim START exact. Les
cinq oracles G09 passent avec une fixture. Le succès natif de START
reste inconnu après crash, avec STOP maintenu et quota retenu.
[Validation du transport](VALIDATION.md#liaison-du-transport-start-attaché).

La V1 part désormais d'une base neuve. Le chantier de stockage porte
sur la création directe du schéma, le premier usage sur le gateway et
la réouverture de la même base. La migration SQLite 15→16 et sa reprise
à froid sont des travaux historiques. Les résultats de canari sur
`ea7ed2af` et `3b0419eb` décrivent le chemin de migration testé.
Ils restent disponibles pour ce périmètre.
[Décision](DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1) ·
[Validation Source16](VALIDATION.md#activation-privée-du-gateway-et-cli-source16).

La pile de développement Podman a été réinitialisée sur le même volume
et relancée avec son image actuelle. Le gateway recrée directement une
base au schéma 2. Elle contient seulement la genèse et passe le contrôle
d'intégrité SQLite. Le démarrage du schéma cible de la V1 reste en cours
d'implémentation. [Recette locale](VALIDATION.md#28-novembre-2026--remise-à-zéro-de-la-base-locale-podman)

G10 est validé sur son gel, dix gates restent bloqués et G09 conserve
l’échec de reprise sur moteur. [Grille de qualification](PRODUCTION_READINESS.md).

## Relevé du 26 novembre 2026

Le candidat `16dd21b9` intègre la préparation et le lancement depuis le
dashboard owned, le relais d’envoi de consigne et la reprise après
perte de réponse. Les six sélecteurs backend ciblés et le parcours
Chromium avec gateway de fixture passent. Le raccord de la consigne
au broker supervisé et le dialogue fournisseur restent ouverts.
[Preuve du parcours dashboard](VALIDATION.md#26-novembre-2026--parcours-session-du-dashboard-owned).

Sur `8e16237b`, MySQL 8.4.13 confirme sous TLS les 94 et 120 contraintes
des deux formats owned. La préparation Rust sous verrou, la publication,
l’admission et le profil mTLS gardent leur propre qualification.
[Résultats MySQL](VALIDATION.md#26-novembre-2026--contraintes-mysql-owned-14-et-15-sous-tls).

## Relevé du 25 novembre 2026

Le candidat local intègre la projection d’audit Claude Code, ses
régressions de compaction, les témoins Jev sur loopback et la recette
de migration et de restauration SQLite via le CLI. Le gel `4411e705`
apporte douze résultats ciblés réussis. Le gel `379265e8` vérifie
que le refus du CLI expose la règle et le motif audités. Le
candidat `0585be3c` reprend les sources et les tests du correctif.
[Résultats exacts et limites](VALIDATION.md).

Le candidat `d8c7846f` intègre les deux tests réussis de `2d400f42`.
Le CLI explique le refus audité après approbation. Le bootstrap
Claude Code ajoute l'option de remontée du texte des sous-agents
sur une entrée d'aide complète.
[Résultats exacts](VALIDATION.md#25-novembre-2026--refus-audité-après-approbation-et-aide-claude-code).

G10 est validé au périmètre V1 sur `48f81d20`. Le quota accepte
100 réservations durables pour un tenant et la recette physique
utilise A1/A2 chez A et B1 chez B. G09 conserve son échec moteur.
Dix autres gates restent ouverts. [Grille de qualification](PRODUCTION_READINESS.md).

Le gel `28af5740` reproduit une course G09 en fixture. Une
réservation annulée pendant l'échange de capacités atteint quand même
le gardien Legacy. Le correctif intégré en `e0ca4f4c` passe le
témoin d'annulation et le cas nominal sur `b7ba4276`. L'origine
de l'échec Docker Linux reste ouverte.
[Résultats exacts](VALIDATION.md#25-novembre-2026--reproduction-legacy-g09).

Le premier échec Full3 conservé laisse `CreateIssued` confirmé
dans SQLite et en attente dans le journal. Sur le rejeu instrumenté
`b7ba4276`, le journal confirme son acquittement. Le claim attendu
n'arrive toujours pas. Un diagnostic SQLite confirme l'expiration
de la relecture stricte de `Created` avant `Arm`. Le témoin intégré
en `8d0d4036` reproduit un délai en file contrôlé. Le nouvel essai E3
expire après READY du helper, avant l'observation du commit d’ouverture.
[Témoin Writer et E3](VALIDATION.md#25-novembre-2026--témoin-de-file-writer-et-frontière-douverture-e3) · [Décision E3](DECISIONS.md#25-novembre-2026--g05e3-libération-du-fournisseur-par-le-broker).

## Synthèse courante — 17 novembre 2026

## 17 novembre — contribution D7 intégrée, qualification ouverte

Le code D7 provient du commit `6a32771` : propriétaires STOP natifs réservés avant acquittement, capacité explicite et admission de reprise fermée ; un Pending déjà confirmé est relu strictement sans publier une révision vide. Les [preuves EN/FR et les FQN](evidence/2026-11-17/d7-native-stop-owners/README.fr.md) séparent chaque source : le gel Legacy R5 `6c5554cd…` (2 964 fichiers) passe check toutes cibles, build libtest puis **16 cas lib exacts PASS**, chacun invoqué une fois, aucun ignoré. Clippy toutes cibles rend **RC0 non strict, 561 émissions d’avertissement, zéro erreur** ; la gate stricte reste ouverte.

Le gel R4 `5b82fdd` conserve ses **4 PASS / 1 FAIL / 15 NOT_RUN**, dont un vrai ancien binaire V1 explicitement invoqué et réussi. Ces PASS ne sont pas transférés à R5 ; les erreurs antérieures restent datées. Réouverture métier froide, Pending sans owner retenu, retraite/Q Legacy, libération de quota, STOP physique, moteurs réels et capacité 100 restent ouverts. **Aucun fingerprint global d’audit ni aucun des 12 gates n’est clos.**

## 17 novembre — relevé runtime et finalisation tardive D1

[Douze cas logiciels ciblés](evidence/2026-11-17/runtime-observation-and-d1-late-finalizer/README.fr.md) passent sur le gel `c755fb52…db3b9`, dont quatre vrais CLI/Gateway/SQLite avec moteur Rust de fixture : terminal unique, faute Managed tardive et quota/instance conservés pour Created/Unknown. Le relevé facultatif est borné, sans attente dans STOP, et ne remplace pas l’audit durable. Le précédent FAIL de sonde reste historique ; la régression lit désormais la capture dans son véritable propriétaire d’erreur. Compilation des trois tests et six listes vérifiées ; Clippy toutes cibles de cette révision RC0 non strict, 528 émissions d’avertissement, 0 erreur ; 21 émissions supplémentaires restent suivies. Ni moteur réel, reprise froide, fournisseur, scénario A1/A2/B1 complet ni capacité 100 ne sont qualifiés. **0/12 gates clos**.

**G10 passe au périmètre V1 sur `48f81d20`.** G09 conserve son FAIL et les dix autres gates restent ouverts selon la grille de qualification. La V1 reste à qualifier. [Gates et écarts](PRODUCTION_READINESS.md).

Base de l’intégration D1 : `961045788784b277a7a9eaa5e8f411275d7147e0`, dont le code produit avant D1 est celui de `a3981316d5a0ff1678dee7d943971fa845991e84`. Ce changement intègre les huit fichiers Rust D1. Clippy D1 toutes cibles sur la source composée `74d60de1…b7b` : **RC0 non strict, 507 émissions d’avertissement et 0 erreur**. Reçu `dc43ad33…0e0a2` ; gate strict ouvert. Les 324 395 octets de l’ancien suivi restent intacts dans l’[archive adjacente](CURRENT_STATE_HISTORY_20261116.md), SHA-256 `3dfd04cc353bb1f3455ad4eb066778abe0c79862cd197927abdb1077f8eda254`. Les preuves détaillées restent dans [VALIDATION.md](VALIDATION.md).

## Relevé antérieur du 17 novembre — D7 et Native17 privés

Au relevé `2773bb2`, le code public restait `e794e45`. Les [gels privés et leurs reçus](evidence/2026-11-17/d7-native17-progress/README.fr.md) ne constituent pas du code livré sur cette branche : D7 R5 `653e2abe…` passe check/build libtest puis **28 PASS / 1 FAIL de pile / 5 NOT_RUN** ; R6 `8d174676…`, test-only, apporte **un nouveau PASS du seul cas 9**, sans transfert des 28 PASS. Le check Legacy Native+Ports R1 `0dce799c…` échoue RC101 sur un E0599 de fixture ; la correction `07c9679` n’est pas recompilée, les tests restent NOT_RUN et l’ancien cas 9 est obsolète.

Le commun Native17 R5 `a3e9ca09…` passe check toutes cibles et build libtest, puis ses deux diagnostics réels donnent **0 PASS / 2 FAIL RC101** sur l’époque inchangée de 2 s. La cause du backup est désormais typée et retenue ; OIDC refuse à `TransactionMutations`, 1 999 ms. Ces durées ne mesurent ni CPU ni attente de verrou. Deux remédiations étaient alors en cours, sans correction publique ni qualification déduite. Clippy strict reste ouvert ; **0/12 gates clos**.

## Faits vérifiés et portée — 16 novembre 2026

| Périmètre | État constaté et source |
|---|---|
| Composition publique R2 runtime/Kubernetes | **26 PASS**, une invocation par cas sur son gel propre ; format et Clippy toutes cibles RC0, **505 avertissements, non strict**. Deux binaires et sources revérifiés. Preuve logicielle : ni nouvel essai moteur, ni délai physique d’arrêt, ni cluster. [Relevé R2 et historiques séparés](evidence/2026-11-16/runtime-kubernetes-batch-composition/README.md). |
| Audit D1 pré-démarrage | Correctif logiciel : **14 PASS** sur la source `74d60de1…b7b` (2 932 fichiers), dont quatre vrais CLI ai-guard/Gateway/SQLite avec moteur Rust de fixture. La faute GET 429 passe de `starts=1` dans la baseline RED à `starts=0` dans le correctif, audits valides. Les huit Rust D1 sont exacts à cette source ; les deux fichiers D7 cfg(test) ne sont pas destinés au commit D1. Clippy toutes cibles **RC0 non strict, 507 émissions d’avertissement, 0 erreur** ; gate strict ouvert. Verdict primaire historique inchangé ; qualification globale ouverte. [Preuve, causes et limites](evidence/2026-11-16/control-monitor-prestart-fix/README.md). |
| Native17 configuré — privé | Source privée R2 `b13d6bdd…c0d2` : **11 PASS / 1 FAIL** sur 12 cas distincts ; le heartbeat du Broker enrôlé refuse avec une cause opaque. Reçu privé `84bc809ad25fd54308fd0bc61c171e4a0cb48165584bc02ec9430068c1a511f2`. Ni intégré ni qualifié ; aucun transfert au public, à Full ou au runtime réel. |
| D7 capacité de reprise | Ouvert. Phase R1 : setup TMPDIR/UDS en échec avant oracle, conservé. Après correction de cette seule configuration de harnais, R2 : canari cap2 **PASS RC0**, Restore cap1 **RED RC101 au vrai oracle ACK sans STOP/Cancel** ; troisième cas NOT_RUN. Reçu Root `5634d050…c487`. Aucun correctif produit D7 inclus dans D1. |

## Écarts ouverts et travaux privés

La faute tardive Managed jusqu’au finalizer Store/quota est désormais couverte logiciellement par les quatre CLI/Gateway/SQLite inclus dans les douze PASS du 17 novembre. Le vrai TTY interactif, les moteurs réels et les garanties d’abandon/reprise froide restent ouverts ; les unités Managed et PTY ne les qualifient pas. Les résultats Native17 privés restent séparés ; heartbeat/self ne remplace pas le checkpoint **Full**, son installation/profil, la reprise ou la supersession.

La cible V1 conserve les parcours complets, le contrôle réseau Rust, l’audit, l’arrêt/reprise, la restauration, les quatre parcours Codex CLI et Claude Code, Docker/Podman/Kubernetes et TLS. Pour G10, la recette moteur A1/A2 chez A et B1 chez B et les 100 réservations durables chez A sans lancement sont attestées sur `48f81d20`. [Mandat](../../AGENTS.md), [contrat d’architecture](ARCHITECTURE_CONTRACT.md), [identité et configuration](../sso.md), [gates](PRODUCTION_READINESS.md), [CI G10](https://github.com/Needdoliprane/ai-guard/actions/runs/45344259411).

## Priorités de qualification

1. Qualifier les parcours D1 encore ouverts : moteurs réels, vrai TTY, abandon et reprise. Conserver la preuve logicielle du finalizer Store/quota, les causes, la possession, la révocation et le drainage.
2. Analyser les deux refus d’époque du commun Native17 R5 et vérifier les remédiations privées sur leurs propres sources, puis qualifier séparément les parcours restants et Full ; aucun ancien PASS n’est transféré.
3. Relier chaque lot relu à ses preuves réelles et qualifier les plateformes requises. Les [audits run-2](AUDIT_RUN_2_20261110.md), le [plan](IMPLEMENTATION_PLAN.md) et la [stratégie de tests](TEST_STRATEGY.md) gardent leurs fonctions distinctes.

## Index de compatibilité historique — gel bf31a743

Les titres ci-dessous reprennent exactement le texte, le niveau et l’ordre des 193 titres ATX historiques, H1 inclus, afin de conserver leurs repères entrants. Chaque renvoi ouvre le corps intégral dans l’archive ; les anciennes conclusions y restent datées. L’archive est dans le même dossier, ce qui conserve la base de ses liens relatifs.

# État constaté — suivi du développement

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — audit D1 : déclencheur pré-démarrage reproduit

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — R2 runtime/Kubernetes : 26 cas de composition vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — Native17 R6 : prérequis configuré toujours en échec

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — Native17 compilable, prérequis configuré encore en échec

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — bornes HTTP vérifiées logiciellement

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — défauts mesurés au démarrage et sur Docker

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — callback SSO CLI borné

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — création avec image locale préparée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — lot logiciel Kubernetes dédié intégré

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — tests natifs exécutés et raccords en correction

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 16 novembre — composition native : compilation réussie, comportements à vérifier

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 15 novembre — compilation du successeur natif R10

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 15 novembre — compilation du noyau natif complet R9

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 15 novembre — preuves ciblées et intégration native en cours

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 15 novembre — Kubernetes/fédération Claude : 19 tests logiciels vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 14 novembre — version 0.0.1 et identité commune des builds validées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 14 novembre — fédération C3 composée : 44 parents logiciels vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 14 novembre — broker : convergence chaude Submitted/Pending vérifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 14 novembre — inspection du registre et préparation CLI : composition vérifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 14 novembre — attach Kubernetes composé : 11 PASS ciblés sur `1e30e5e`

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 14 novembre — A1 : API/CLI du registre egress, 74 PASS sur une source exacte

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — A0 : diagnostic réservé, 37 PASS ciblés sur `0114013`

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — lectures owned de métadonnées et interface vérifiées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — sources humaines possédées et bootstrap opérateur

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — validation des sources humaines, composition publique réduite

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — noyau et protocole egress, tranche logicielle vérifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — expiration du contrôle d’identité : erreur temporaire explicite

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — contrôle réseau : accord de développement, réalisation en cours

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — garanties opérateur : documentation corrigée, écarts produit conservés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre, 21:24 UTC — lecteur historique des événements : correction ciblée vérifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — namespaces d'événements : admission validée, lecteur historique encore ouvert

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — rapport de couverture final reçu, suivi obligatoire créé

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — ports Store retenus : 22 tests et contrat séparé de cinq tests PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — sources humaines : cinq compléments physiques et temporels PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — union A+B+Auth : 17 régressions de migration et démarrage PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — profil tenant14 : onze régressions de migration et replay PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — reprise du relais : deux consommateurs sur composition courante vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre — stockage AuthLedger5 : 17 régressions logicielles PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre, 07:07 UTC — socle humain/SQLite composé : 61 parents logiciels PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre, 03:58 UTC — candidats privés : 47 parents Core et deux reprises du relais

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre, 03:04 UTC — diagnostic opérateur E : validation logicielle composée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 12 novembre, 00:12 UTC — ApproveLaunch préparatoire : quatre parents logiciels PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre, 22:44 UTC — maintenance des sources : 19 parents logiciels PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre, 21:47 UTC — primitives d'autorité : 34 parents logiciels PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre, 20:33 UTC — reprise Kubernetes stricte : cinq parents r8 PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre, 18:00 UTC — sources build/Compose : 14 parents logiciels PASS

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre, 17:17 UTC — essai Core/schema13 arrêté et diagnostic ciblé

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre, 15:44 UTC — compatibilité held-CREATE sous schéma12 corrigée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre,15:04 UTC — reprise du relais composée et vérifiée localement

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre — historique Core/API/SDK validé, retrait local R2 vérifié séparément

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre — deux écarts de reprise du propriétaire relais en correction

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre — refus SendV2 publiés dans le client et les composants stdio

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre — stockage durable et rétention du relais publiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre — credential viewer explicite pour verify-audit

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre — supervision Web publiée, backend et quatre parcours navigateur vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 11 novembre — relais durable et refus typés vérifiés en composition

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — checkpoints d’audit signés : six parents ciblés vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — frontend B : validations Node d'un candidat non fusionné

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — composition Kubernetes : cinq parents R1 et un parent R2

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — part native du registre OIDC bornée par tenant

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — préparation SetupV2 vérifiée en logiciel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — demande Resume Core/HTTP vérifiée en logiciel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — parts finies AuthV4 vérifiées en logiciel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — source checkpoint du service fédération vérifiée en logiciel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — rétention SSE bornée, D3 logiciel vérifié

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — capacité OIDC et sortie du propriétaire corrigées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — capacité OIDC vérifiée, reprise complémentaire à corriger

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — répartition D8 intégrée et OIDC reproduit

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — première validation D8 et reprise du harnais

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — broker r3, capacité humaine et capture privée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 10 novembre — réserve terminale OIDC et corrections parallèles

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 9 novembre — historique des audits conservé et suites parallèles attribuées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 9 novembre — Core12 et composition fédération/bootstrap vérifiés en logiciel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 9 novembre — Full3 reste en échec, frontière mieux observée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 9 novembre — correctifs C1/C2 vérifiés sur le candidat D5

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 9 novembre — composition D5 après S2 et fermeture des worktrees du lot

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 9 novembre — récupération centrale S2 raccordée et vérifiée en logiciel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre, 23:32 UTC — défaut de drainage S2 reproduit

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre, 23:20 UTC — S2 compilé, scénario de cycle de vie non concluant

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — stockage S1 et migration CLI11 intégrés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — B1 historique reproduit ; mesure broker terminée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — consommateurs du schéma 11 intégrés, six validateurs vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — baseline de migration 11 reproduite, implémentation autorisée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — AC privée du client broker intégrée et vérifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — Full3 progresse, mais échoue aussi sur observation de 60 secondes

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — C4 progresse jusqu'à l'observation du helper ; handoff toujours en échec

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — cinq régressions composées passent ; pile d'import encore ouverte

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — profil Kubernetes V2 intégré ; défaut d'arrêt reproduit

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — Kubernetes V2 autorisé ; relais95 toujours FAIL

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — claim helper corrigé sur94b, parent Export vérifié

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — Export atteint le journal ; relais encore en débordement de pile

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — cadres D5 réduits ; deux diagnostics fonctionnels encore ouverts

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — lectures de métadonnées voisines corrigées et intégrées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — sept régressions K passent ; raccord relais compilé, tests fonctionnels ouverts

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — deux défauts du candidat K reproduits ; trois travaux indépendants actifs

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — composition logicielle du relais validée ; audit K et D5 prioritaires

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 8 novembre — admission du relais intégrée, raccord broker en cours

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — réserve d'audit intégrée, composition D5 et raccord relais en validation

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — interface fédérée et helper relais publiés ; diagnostic D5 en correction

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — permission préflight Kubernetes vérifiée et raccord relais approuvé

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — API fédérée vérifiée, interface et reprises encore en qualification

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — client relais et reprise Kubernetes composés sur le gel27

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — client relais intégré, reprise Kubernetes et fédération en cours

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — composition du contrôle, de la reprise et du SSO validée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — contrôle H/I/L composé, reprise et SSO en validation

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 7 novembre — export filtré et modes observés, lot J

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — récupération du Store après pénurie de descripteurs

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — cohérence des guides local, Keycloak et SSO

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — reprise de présence après panne temporaire du gateway

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — confiance HTTPS explicite du CLI humain

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — confirmation des ACK en quarantaine

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — registre workers pour les identités humaines

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — propriétaires Full et admission avant accusé de réception

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — projection centrale workers et brokers

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — prérequis Kubernetes consommés par le CLI

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — drainage des propriétaires d'audit à l'arrêt normal

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — propriétaire authentifié de l'audit retenu

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 6 novembre — ACK retenu sur l'acteur Stops

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — cohérence des faits terminaux retenus

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — capacité logique pour l'audit V4 retenu

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — bornes HTTP pendant une lecture en flux

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — admissions bornées du writer

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — reçu HTTP exact pour l'audit retenu

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — client broker HTTP et reprise du résultat Kubernetes

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — autorités distinctes dans la vue des workers

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — décisions Kubernetes V2 et six routes centrales authentifiées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — format d'audit Kubernetes 9 et sauvegardes compatibles

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — politique Kubernetes centrale chargée par tenant

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — refus de résultat durable et provenance vérifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — rétention et reprise communes des résultats Kubernetes

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — permission et transport CREATE vérifiés sur TLS local

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — fondation d'admission Kubernetes hors cluster, en cours

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — réconciliation après annulation, périmètre logiciel vérifié

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 5 novembre — documentation alignée sur les accès humains existants

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — direction Kubernetes locale approuvée, aucune admission ajoutée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — autorisations broker depuis le CLI

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — build refusé avant moteur si le paquet est incomplet

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — canal de relais étudié, primitives Docker observées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — diagnostic d'un journal de récupération absent

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — coût mesuré et relecture redondante retirée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — publisher possédé par le service broker

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — portée courante authentifiée du broker

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — cible Kubernetes locale préparée en lecture

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — opérations CLI des identités techniques

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — parcours natif SSO vérifié dans son périmètre Linux

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — déconnexion OIDC explicite

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 4 novembre — découverte des jobs en récupération

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Vue humaine des brokers — composition partiellement validée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Correctifs initiaux de l'audit en cours

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Chantiers parallèles après les correctifs F

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Historique du 2 novembre — D5 et SSO

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Préparation SSO locale — intégrée, recette complète ouverte

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## G09 — essai courant refusé avant lancement

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## SSO Web/CLI — lots parallèles en intégration

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Image de contrôle — permissions publiques vérifiées

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Lots parallèles ouverts — identité, dashboard et registre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Diagnostic Jev — validation logicielle ciblée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Identité humaine — domaine et stockage vérifiés

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Accès humain local — validation logicielle ciblée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Dashboard — navigation liée vérifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## S0 — durée de vie du verrou gardien, correctif natif vérifié

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Qualification Docker du juge TLS — démarrage en échec, 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Récupération STOP3 et worktrees — 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Moteurs Jev et masquage d'audit — 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Transport d'arrêt restreint — chantier en validation, 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Dashboard — refus de session, 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

### Cycle des worktrees — inventaire du 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Authentification du gardien — 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Diagnostic CLI du contrôle — 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Manuel et configurations — lot publié du 1er novembre

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Dernier lot vérifié — générateur PKI local

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Lot précédent — journal et contrats canoniques

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Exigences d'identité et de configuration — statut au 1er novembre 2026

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Indicateur de pilotage — 30 octobre 2026

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Derniers lots — fournisseurs dynamiques et décision locale

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Candidat QA courant — journal moteur désactivé, 30 octobre 2026

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Lot sécurité précédent — SQLite privé, 30 octobre 2026

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Dernier lot visuel vérifié — OVPT et sombre, 30 octobre 2026

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Inventaire initial

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Cinq écarts prioritaires initiaux

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Avancement du premier cycle

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## P1 gelé — logiciel, réel ciblé et rejeux QA PASS au périmètre nommé

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## Lot courant après le gel 147 — intégration du registre, non qualifiée

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

### Progrès du même lot — preuves intermédiaires distinctes

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

### Gel intégré 209 et nouveau déploiement QA

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

### Audit indépendant reçu après ce gel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

### Gel261 — invocation du moteur et compatibilité des sessions

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

### 30 octobre — chantier filesystem en intégration

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

### Gel302 et refonte éditoriale — déployés en QA

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — registre de politiques egress, Store15 logiciel

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — broker/Full3, settlement normal sur public+E1

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).

## 13 novembre — composition des livraisons Claude Kubernetes V2 et release

[Texte archivé](CURRENT_STATE_HISTORY_20261116.md).
