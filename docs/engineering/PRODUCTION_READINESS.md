# Gates de qualification production

Les exigences détaillées G01–G12 sont conservées dans le [document racine](../../PRODUCTION_READINESS.md). Ses anciennes affirmations d'implémentation multi-client ont été contredites par l'inventaire du checkout ; elles ne constituent pas des preuves. L'[état courant](CURRENT_STATE.md) et les [résultats exécutés](VALIDATION.md) font autorité sur l'avancement.

> **Mise à jour datée du 17 décembre 2026 — Mandat Actif 86 (`main@dc7e28afe702`, `sha-dc7e28afe702@sha256:02fab16b...`, `0` tag Git)** —
> Clôture complète de l'Audit « Résilience » `ai-guard` (`RES-011`, `RES-012` réconciliés dans `UsageView`, `787f87ffc`, `PREC-015..022, 029, 024, 031` déjà intégrés en M80), du démarrage `ai-guard-web-egress` en OVPT NDJSON canonique + documentation exacte de la frontière fail-closed E3 EOF `stdin` (`e00268128`), et de la matrice complète 100 % réelle (`PR #35` → `dev@33d0bbb22` CI NAS `9/9 PASS` `49956427739`, `PR #36` → `main@dc7e28afe702` `publish-oci-control.yaml` `10/10 PASS` `49967416565`, `SLSA v1`, `SPDX-2.3`, Docker Scout pré- & post-push **`0C 0H 0M 0L`**, réplication Harbor DEV `0` rebuild, `DEV 4/4 == QA 7/7` exact `imageID`). `13/13` reçus JSON `0` secret archivés dans `docs/engineering/evidence/2026-12-16-m86/` : SQLite Store15/16 (Ed25519 + backup tamper `rc=2`), MySQL 8.4.13 TLS + mTLS owned (2 tenants + refus trigger étranger `rc=1` + grant excessif `rc=1` + CA mTLS non fiable `rc=1`), 3/3 moteurs Jev (`rust-rules`, Qwen2.5-0.5B-Instruct `317.7 MiB / 953.7 MiB` `OOMKilled=false` + timeout 1s fail-closed, TypeSafe `jev-latest → jev-1.14.0`), Podman rootless Codex `gpt-6-luna` + Claude `claude-haiku-5-5`, inférence interne AC privée TLS strict (`4/4`), `Unleash sha-3944a34e@sha256:0ce7e8a9...` autorisé dans `ai-guard-aifm-config` DEV & QA (`L7/L8/L9` PASS par sondes HTTPS `CONNECT` + TLS directes dans le Pod gVisor `worker-v2-web`, coupure `15.01 s`, `4/4` anti-SSRF, kill-switch `202→403`), session persistante `B ≠ D`, G10 (`2/2` `--release` `313.20 s` + MySQL 8.4 `4×25` TLS `100/100` en `0.44 s`), `verify-k8s-interconnect --require-worker-v2` **`14/14` PASS** DEV & QA, `verify-k8s-ha` QA **`PASS=24 / EXEMPT=5 / GAP=0 / TOTAL=29`**, `verify-k8s-logs` `ns=ai-guard` **`3000/3000 100.0 % JSON / invalid=0 / leaks=0`** DEV & QA (`11/11` pods `non_json=0`), `22/22` E2E live uniques PASS (`0` fail, `0` skip global), `71/71` MP4s 1080p `AAC 48 kHz` (`66` démos incl. `59..62` + `5` reels, `0` `.webm`, `0` secret). Voir [`docs/V1-SIGN-OFF-REPORT.md`](../V1-SIGN-OFF-REPORT.md), [`docs/providers-backends-matrix.md`](../providers-backends-matrix.md) et [`docs/deployments-matrix.md`](../deployments-matrix.md) pour le verdict honnête et les actions humaines/limites ouvertes restantes.
>
> **Mise à jour datée du 16 décembre 2026 — Mandat Actif 80 (`main@777ba799d`, `sha-777ba799def4@sha256:d96dca4e...`, `0` tag Git)** —
> Clôture complète des chantiers techniques `ai-guard` (`PR #31` / `PR #32`, CI NAS `9/9 PASS`, OCI `10/10 PASS`, Docker Scout `0C 0H 0M 0L`, `14/14` reçus `0` secret dans `docs/engineering/evidence/2026-12-16/`, audit indépendant `@verifier-m80` **APPROVED**) : Audit Précision `11/11` (`PREC-015..022, 029, 024, 031`), `G05`/`OPUS-031` Phase 2 (`ADR 0001`, `G3..G9b`, médiateur `ai-guard-web-egress` `DEV 4/4 == QA 7/7`, 7 vues UI `egress_*` + Démo 58 1080p, capteur direct `direct_sensor.rs`), `G11` `L6..L10` **PASS DEV & QA** (`POST /mission-operations` `202`, coupure tunnel `15.01 s`, `verify-k8s-ha` QA **`PASS=24 / EXEMPT=5 / GAP=0`**), `G01–G03`/`G09-A/B`/`G10` 3-workers **PASS dual-runtime** (Docker Desktop `29.10.2` + Podman rootless, récupération automatique Full3 post-`SIGKILL`), `G07` conversation 2 tours + API 2 tours (`gpt-6-luna`/`claude-haiku-5-5`) + inférence interne AC privée + `make qualify-g07-oauth`, `G12` dry-run `907bbdb97` PASS. Voir [`docs/V1-SIGN-OFF-REPORT.md`](../V1-SIGN-OFF-REPORT.md) §2B pour les 3 seuls points humains/externes restants avant le tag `v1.0.0`.
>
> **Mise à jour datée du 11 décembre 2026 — Mandat 27 : clôture des limites workers Kubernetes (`feat/k8s-workers-full-closure`, `v0.0.1`, `0` tag Git)** —
> - **G11 (Kubernetes workers & confinement)** : ouverture complète du runtime workers Mode 1 (`--runtime kubernetes` + `agentsandbox kubernetes session {run,export,stop,reconcile,status}`, `execution_available: true` uniquement lorsque les prérequis cluster HTTPS fail-closed passent) ; superviseur v3 enrichi du PTY POSIX non-root (`openpty` + `setsid` + `TIOCSCTTY` + `BrokerControlV3::Resize` `TIOCSWINSZ`) et de la tolérance stricte du seul `lost+found` racine (`AT_SYMLINK_NOFOLLOW`, `st_uid == 0`, vide ou `0700 EACCES`) ; contrôleur Warm-Pool Mode 2 cluster-side (`src/aifm/warm_pool_controller.rs`, CLI `agentsandbox kubernetes warm-pool-controller`, composant Kustomize `deploy/kubernetes/homelab/components/warm-pool-controller/`). **Preuves live réelles (zéro mock)** : `agentsandbox kubernetes doctor --check-permissions` PASS sur Docker Desktop K8s (`v1.36.4`), Homelab DEV (`v1.37.4`) et Homelab QA (`v1.37.4`) ; qualification Pod worker réelle (`agentsandbox-worker:k8s-qual`, `ReadWriteOncePod`, PSS `restricted`, `UID=1000`, `SA_TOKEN_ABSENT`, `ZERO_SECRET_ENV`, `READONLY_ROOTFS`, `K8S_POD_POSIX_PTY_RESIZE=ok (42 132)`, `ai-guard-relay serve-egress-v1 --port 3128`, 3/3 sondes négatives `NetworkPolicy/ai-guard-default-deny` bloquées, démarrage PID 1 `ai-guard-provider kubernetes-session-v3`, appel OpenAI borné `gpt-4o-mini` depuis le plan de contrôle uniquement, `0` orphelin) ; survie pod-kill (`kubectl delete pod --force --grace-period=0`) sur PVC `ReadWriteOncePod` (`subPath: private`, `fsGroupChangePolicy: OnRootMismatch`, `chmod 00700 && chmod g-s`) vérifiée `ai-guard-audit-checkpoint verify` `verdict=verified` (`event_count=23`, même `head_hash`). **Écart externe restant pour clore G11 en production** : les nœuds Talos Homelab DEV & QA n'exposent pas encore `RuntimeClass` `gVisor`/`Kata` (`warm-pool-controller --check-only` échoue fail-closed `runtime_class_qualified: false` sur DEV & QA) ; le patch déclaratif `deploy/kubernetes/homelab/talos-gvisor-patch/` est prêt et attend l'accord explicite du mainteneur avant toute modification des nœuds Talos.
> - **G10 (Concurrence streaming & backpressure)** : plafond fixe `2` levé à **`100`** sessions streaming simultanées (configurable `1..=256` via `--max-concurrent-attach`), prouvé par `streaming_attach_supports_100_concurrent_sessions_without_deadlock_or_503` (100 sessions TLS WebSocket simultanées en `1,95s`, 101e refusée `AttachCapacity`, `0` fuite) et isolation STDIN (`silent_provider_flooded_with_stdin_still_delivers_egress_and_stop` `< 1s` sous flood 1,5 Mio). La charge de 100 conteneurs actifs sur cluster réel reste une limite ouverte publiée.
> - **G04/G06 (MySQL owned + OIDC + Kubernetes)** : refus `owned_mysql_oidc_unavailable` levé (`gateway_config::human_sources::tests` 16/16 PASS), ledger de sessions Kubernetes V2 event-sourcé ACID ajouté sur `MysqlAuditStore` (`control.kubernetes.session.mysql.*`, zéro DDL runtime, formats 14/15), et composant Kustomize `deploy/kubernetes/homelab/components/durable-mysql-storage/` validé `kubectl --context dev apply --dry-run=server`.
> - **G05 (Egress Kubernetes)** : 3/3 sondes négatives directes (`1.1.1.1:443`, `169.254.169.254:80`, `10.96.0.1:443`) bloquées sous `NetworkPolicy/ai-guard-default-deny` dans un vrai Pod PSS `restricted` avec `ai-guard-relay serve-egress-v1 --port 3128` actif fail-closed.
> - **Verdict honnête inchangé** : produit maintenu à **`v0.0.1`** (`0` tag Git), **non déclaré « production-ready »** tant que l'extension Talos `gVisor`/`Kata`, la charge 100 workers actifs sur cluster et les gates externes ouverts (OAuth manuel, matrice Linux x86_64/ARM64 complète) demeurent ouverts.
>
> **Mise à jour datée du 6 décembre 2026 — lot `feat/broker-owned-providers-egress` (`dev`, `v0.0.1`, macOS ARM64, Docker & Podman rootless)** — Conformément aux [7 arbitrages du 6 décembre 2026](DECISIONS.md#6-décembre-2026--broker-owned_execution-avec-fournisseurs-gérés-providers_file-et-egress-médié-p1g05-network-none) et aux [preuves datées](VALIDATION.md#6-décembre-2026--parcours-broker-owned--fournisseurs-gérés--egress-médié-p1g05-featbroker-owned-providers-egress), le parcours natif **`broker serve` (`owned_execution: true`) + `managed_clients: true` + `providers_file` + egress médié P1/G05 (`network: none`, `broker_proxy_v1`, `egress_resolver`)** en mode **`batch`** est implémenté et qualifié de bout en bout sur Docker Desktop (`ALLOW_ROOTFUL=1`) et Podman 6.1.4 rootless : **2/2 refus domaine non approuvé PASS** (0 coût API, 9 `deny`, 0 `allow`/`permit`), **4/4 exécutions API réelles PASS** — Codex (`gpt-6-luna`) et Claude Code (`claude-haiku-5-5` exact) sur Docker et Podman rootless avec export audité vérifié, activité observée (`DeliveryGate`, 0 `409`), réconciliation terminale Full3 (`JoinedPrearmedStop`), tolérance full-duplex `Credit`/`HalfClose`, 0 fuite de secret, `quota_held=0` et `verify-audit` `valid=true` — ainsi que les cibles clés en main `Makefile` (`broker-docker-local`, `broker-podman-local`, `broker-allow-session-egress`, `down-broker-*`, dont redémarrage idempotent `preserved`). `network: bridge`, `manual_credential_file`, `relay` et `conversation + egress` demeurent refusés fail-closed sur `owned_execution: true`. **Verdict honnête inchangé : `G05` et `G07` progressent sans être clos (`BLOCKED`)** — restent ouverts les abonnements OAuth manuels (mainteneur), le mode `conversation` + egress médié, les 7 vues UI navigateur `egress_*`, le capteur noyau indépendant des tentatives directes (`direct_attempts_unobserved`), l'inférence interne, la matrice Linux x86_64/ARM64, **G09** `SIGKILL` physique + double STOP, **G11** Kubernetes réel/gVisor et **G12** publication sur `main`.
>
> **Mise à jour datée du 6 décembre 2026 (`claude/v1-integration-20261121`, base `408882ba` + clôture docs/UI V1, macOS ARM64)** — Après les intégrations `run-10` à `run-18` (5 déc., [`VALIDATION.md`](VALIDATION.md#5-décembre-2026--intégration-run-18-protocole-conversationnel-v2-réconciliation-full3-post-stop-preuve-orphelin-c2-conflit-409sse-c7-et-clôture-dhorloge-expiry_fence-claudev1-integration-20261121)) et la remédiation de clôture `408882ba` : **`TEST-01`** corrigé (`dashboard.rs:787` → `SESSION_MESSAGE_BODY_MAX_BYTES = 50 176`), **`SEC-01`** corrigé (`expiry::has_committed_expiry` contre réouverture après recul d’horloge), **`INFRA-01`** corrigé (projection `0444`/`0400`/`0600` `/run/secrets/*` acceptée sous `gateway --container-listen` pour `compose.jev.example.yaml`, sans affaiblir l’exigence hôte `0600`), **`pin-project-lite` `0.2.17 → 0.2.19`** (`0` vulnérabilité, `0` crate yanked dans `cargo audit`), **`ci.yaml` `timeout-minutes: 90`**, **`deploy/keycloak-demo/compose.yaml` `pull_policy: never`**, modernisation UI/UX 2026 des 13 surfaces OVPT avec carte à la demande **Intégrité de l’audit** (`GET /api/v1/human/admin/integrity`), et synchronisation complète V1 de la documentation et des exemples (`0` lien cassé, `0` bloc CLI retiré copiable, `.env.exemple.local*` alignés sur `COMPOSE_PROJECT_NAME=agentsandbox`). **Verdict honnête :** aucun gate physique multi-plateforme non rejoué sur Linux/gVisor n’est fermé ; les limites V1 assumées restent ouvertes (`G01`/`G02`/`G03` matrice Linux ARM64/x86_64 et Podman rootless sur SHA final, `G04` OIDC indisponible sur MySQL owned, `G05` transport sidecar egress runtime et vues `egress_*` `NotInThisBuild`, `G07` absence d’exécution brokered Codex/Claude sur profils `owned_execution` + abonnements OAuth + inférence interne hors V1, `G08` fédération physique multi-brokers hors V1, `G09` panne broker physique `SIGKILL` avec worker vivant + double STOP simultané, `G11` cluster prod gVisor/CNI + lancement worker Mode 1 `execution_available=false`, `G12` consolidation `main` + run `ci.yaml` vert sur `main` + test brouillon GitHub Security Advisories + `release.yaml`).
>
> **Mise à jour datée du 2 décembre 2026 (`claude/v1-integration-20261121`, macOS ARM64, chemin natif `owned_sources`)** — Consulter la [remédiation du contre-audit Astra 6.2 (Tour 2) et intégration `run-4`](VALIDATION.md#2-décembre-2026--remédiation-contre-audit-astra-62-tour-2-et-durcissement-du-parcours-broker-natif-claudev1-integration-20261121). En complément des preuves du 1er décembre ci-dessous, sont désormais prouvés **PASS** : **G03/G04** autorité nominative `Export` (`LaunchSession` + `Export`, révocation locale et OIDC), scan anti-fuite des noms d’entrées tar, cas limites workspace (`3/3`) et parcours CLI `--release` réel `broker serve` → `execute-launch` → `broker export` sur Docker (`owned_native_cli_export_authority_and_replay_e2e`, `335,18 s`, refus sans `Export`, export + rejeu exact + rejet conflit avec `Export`, avec 7 correctifs broker natif et nettoyage volumes borné aux préfixes `aig-<namespace>-*-work`) ; **G08** parité proxy dashboard (`admin/integrity` `401`, `owned/sessions/{id}/stop` `200`), matrice des 29 refus OIDC sans `503`, projection 360° résistante au recul d’horloge, 4 correctifs UX P2 (`4/4` Chromium), **6/6 modes Chromium officiels** et `358` tests front ; **G06** retrait de `owned_close_debt` de `/auth/oidc/cli-profile` anonyme (invariance sous dette) et index SQLite sans balayage complet (`FullscanStep == 0`) sur Store15/Store16 aux cardinalités mesurées (le travail SQL croissant avec le nombre de correspondances) ; **G07** décision locale `Qwen2.5-0.5B-Instruct` via le gateway en **`3 564 ms`** (`/health` `2 070 ms`, `status="evaluated"`, **`318,7 Mio / 953,7 Mio`**, `OOMKilled=false`) ; **G12** refus local de `refresh` sans clôture de session et délai OIDC CLI `20 s / 25 s` (`2/2` régressions live), exécution directe de `docs/quickstart.md` sur le binaire `--release` (`verify-audit` `valid=true`), alignement des guides `session-control`/`broker`/`sso` et `0` lien/ancre interne cassé dans la doc active. Les éléments **`BLOCKED` / `NOT_RUN`** listés ci-dessous restent inchangés.
>
> **Mise à jour datée du 1er décembre 2026 (`claude/v1-integration-20261121`, macOS ARM64, chemin natif `owned_sources`)** — Consulter la [campagne E2E V1 native et remédiation Astra 6.2](VALIDATION.md#1er-décembre-2026--campagne-e2e-v1-native-et-remédiation-audit-astra-62-claudev1-integration-20261121) et l'[audit sécurité run-3](AUDIT_RUN_3_20261130.md). Sont désormais prouvés **PASS** sur le chemin natif V1 macOS ARM64 : retrait des parcours Legacy (0 présence legacy livrée, 0 SQLite 14), **G10** (100 réservations durables natives après redémarrage à froid + isolation A/B, 2/2 consécutifs), **G06** SQLite Store15 + Store16 (sauvegarde vérifiée + checkpoints signés, 108/108) et MySQL 8.4.13 TLS/mTLS (préparation/publication owned 5/5), **G04/G08** OIDC Keycloak 26.8.1 DEMO Web (4/4 comptes dont `user-2`, 360° `HTTP 200`) + CLI PKCE S256 + redémarrage gateway, **G08** 6/6 modes Chromium 360° natifs + 350 tests front, **G03** `BrokerCommandV1::Export` natif + scan anti-fuite inter-blocs, **G07** 3/3 moteurs Jev (`rust-rules`, `Qwen2.5-0.5B-Instruct` 311,8 Mio / 1000 Mo 0 OOM, TypeSafe `jev-1.14.0`) + canal d’activité obligatoire + Codex `gpt-6-luna` et Claude `claude-haiku-5-5` réels API (6/6 hooks, 0 fuite), **G12** manifeste + SBOM CycloneDX 1.6 (417 composants) + archive macOS ARM64 (`verify-archive` + rejet altération 1 octet) + découverte native à chaud en `5,04 s` + `diagnose_cli` 84/84. Restent explicitement **`BLOCKED` / `NOT_RUN`** pour la qualification complète multi-plateforme : abonnements OAuth manuels fournisseurs (G07), transport runtime sidecar egress broker (`require_retained_egress_runtime`, G05), exécution de pods Kubernetes + CNI applicatif (`execution_available=false`, G11), panne broker physique avec worker vivant + double STOP simultané (G09), archives Linux x86_64 officielles et transfert GitHub Release après fusion sur `main` (G12). Le tableau historique ci-dessous conserve ses preuves antérieures datées.

La [reprise de l’audit fonctionnel du 18 novembre](VALIDATION.md#18-novembre-2026--reprise-de-laudit-fonctionnel) consigne les résultats du checkout principal et les écarts encore ouverts. Les états de qualification ci-dessous restent ouverts.

Pour le stockage V1, appliquer la [décision d'initialisation native](DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1). Le démarrage SQLite Store15 et la connexion nominative après réouverture ont un premier résultat processus sur `7e14109b`. Les profils de distribution et E2 gardent leurs recettes propres. Les résultats de migration ci-dessous conservent leur portée historique. [Validation du démarrage](VALIDATION.md#28-novembre-2026--démarrage-sqlite-natif-et-connexion-locale-après-redémarrage)

| Gate | Exigence | État de qualification courant |
|---|---|---|
| G01 | Contrats et matrice des plateformes/artefacts | BLOCKED. Sur `99cb885e`, la construction locale sans tag et l’installation temporaire de l’archive macOS ARM64 passent avec six binaires, notices, BUILD-INFO, empreinte vérifiée et identité du CLI installé. Le CLI installé depuis cette archive passe aussi le parcours nominal Docker Desktop 29.9.3 ARM64 avec un worker strict, réseau coupé, export neuf et audit valide. L’inventaire moteur revient à sa valeur initiale. Le même CLI passe le parcours nominal en Podman 6.1.4 rootless avec les mêmes assertions. Les ressources créées sont retirées et les ressources préexistantes préservées. L’installation temporaire de l’archive Linux x86-64 passe sur `1c9e8e01`. La recette d’export Docker Linux x86-64 passe sur le gel distinct `ca3c161b`. Le premier diagnostic hors ligne des paquets macOS `84971de6` et Linux `1c9e8e01` passe, avec refus d’un dossier absent et du mode 0640 sur le credential de recette. Le diagnostic Linux a été exécuté sous émulation amd64. [Diagnostic des paquets](VALIDATION.md#24-novembre-2026--premier-diagnostic-avec-le-paquet-macos) La recette Docker rootful passe aussi sur Linux x86-64 avec le CLI installé depuis l’archive `1c9e8e01`. Le même CLI reste à qualifier sur Podman rootless. [Export depuis l’archive](VALIDATION.md#29-novembre-2026--export-docker-linux-depuis-le-cli-archivé) [Installation Linux](https://github.com/Needdoliprane/ai-guard/actions/runs/45348160190) · [Export Docker Linux](https://github.com/Needdoliprane/ai-guard/actions/runs/45347625066) |
| G02 | Confinement et isolation tenant | BLOCKED. Les recettes physiques à trois workers sur Docker Desktop ARM64 et Podman rootful/rootless vérifient deux tenants, trois volumes distincts et les refus HTTP 404 des détails hors tenant. Le dashboard vérifie aussi ces refus dans la recette terminale Podman rootless. Avec le CLI macOS archivé `99cb885e`, Podman 6.1.4 rootless et Docker Desktop 29.9.3 en mode rootful explicitement autorisé rendent chacun `HostConfig.ReadonlyRootfs=true` pour le conteneur que le registre durable rattache au worker nominal actif. Les reçus d’inspection couvrent la configuration rapportée par les moteurs. La lecture du montage racine dans les workers Podman rootless et Docker Desktop est attestée ci-dessous. La qualification complète du confinement et les autres plateformes restent ouvertes. [Recette Docker](evidence/2026-11-19/functional/native17-and-local-workers.md#trois-workers-a1-a2-et-b1-après-redémarrage) · [Podman rootful](evidence/2026-11-19/functional/native17-and-local-workers.md#podman-rootful-à-trois-workers-sur-deux-tenants) · [Podman rootless](evidence/2026-11-19/functional/native17-and-local-workers.md#parcours-cli-et-dashboard-terminal-sur-podman-rootless) |
| G03 | Copie/export sûrs et séparés par tenant | BLOCKED. Sur `ca3c161b`, le parcours Docker Linux x86-64 rootful passe la copie filtrée, le worker audité et l’export vers une destination neuve. L’original reste intact et le retrait des ressources est attesté. [Export Docker](https://github.com/Needdoliprane/ai-guard/actions/runs/45347625066) Sur `f0f76763`, la recette Podman rootless Linux ARM64 sous libkrun passe les trois exports A1/A2 chez A et B1 chez B. Les exports concordent avec les sources, les trois lectures hors tenant renvoient 404 et les trois conteneurs workers identifiés ont été retirés. Les volumes de travail sont encore présents au relevé après essai. Le prévol Ubuntu x86-64 reste ouvert. Les trois workers Docker Desktop ARM64 et Podman rootful/rootless ont des volumes et exports distincts. La soumission, l’audit et l’export par CLI passent aussi pour un worker Podman rootful, avec source intacte et exclusion du `.env` de recette. Sur Podman rootless ARM64, le worker produit construit sur `df835eea` passe l’export audité avec source intacte, quota libéré et inventaires restaurés. [Export Podman](VALIDATION.md#24-novembre-2026--image-worker-native-et-export-audité-sur-podman-rootless) Sur macOS, le chemin Rust d’export publie un seul résultat complet pour deux demandes simultanées et refuse un `ENOSPC` natif avant publication. La source reste intacte et les répertoires temporaires sont retirés dans les deux cas. [Reçu local](evidence/2026-11-24/g03-local-export-filesystem.md) Les cinq tests des barrières d’écriture passent sur `936165d2`, y compris les erreurs injectées avant et après publication. Les erreurs natives de synchronisation et la matrice des autres plateformes restent à qualifier. [Recette Docker](evidence/2026-11-19/functional/native17-and-local-workers.md#trois-workers-a1-a2-et-b1-après-redémarrage) · [CLI Podman](evidence/2026-11-19/functional/native17-and-local-workers.md#podman--soumission-et-export-par-le-vrai-cli) · [Podman rootless](evidence/2026-11-19/functional/native17-and-local-workers.md#parcours-cli-et-dashboard-terminal-sur-podman-rootless) Historique candidat : publication avec barrières fichiers/répertoires/parent et ascendance UID/modes/ACL vérifiée au gel du 31 octobre. |
| G04 | Autorisation, identité, quotas | BLOCKED. Le plan durci après STOP et l’Arm privé du helper de vérification ont chacun une recette ciblée. [Writer et Store](VALIDATION.md#28-novembre-2026--plan-nominatif-et-arm-de-vérification-de-limport) Sur `ca3c161b`, Keycloak DEMO Web et CLI passent. Le CLI de `user-1` renouvelle sa session de 1 à 2, retrouve le reçu de lecture dans l’audit durable et enregistre la déconnexion. [Recette Keycloak](https://github.com/Needdoliprane/ai-guard/actions/runs/45346854856) Sur Podman rootless ARM64, les Compose `c78784eb` passent la découverte Web avec quatre comptes et la connexion CLI macOS `84971de6`, avec reçu de lecture vérifié dans SQLite. [Reçus Podman](VALIDATION.md#24-novembre-2026--découverte-keycloak-web-et-cli-sur-podman-rootless) Le même profil vérifie aussi le refus serveur du contexte d’administration pour deux comptes ordinaires et les trois déconnexions Web dans le journal durable. [Refus et audit Web](VALIDATION.md#24-novembre-2026--refus-de-contexte-et-audit-durable-keycloak-web) Les quotas actifs, leur libération et la portée des viewers passent avec trois workers réels sur Docker Desktop ARM64 et sur Podman rootful dans le parcours CLI. Le registre, les CAS et les claims ont leurs contrôles ciblés. Keycloak DEMO vérifie les rôles Web et la lecture CLI personnelle avec audit. La lecture locale nominative avec le paquet macOS `84971de6` retrouve son reçu durable. Le test CLI sur `c8d6d225` refuse de publier ou reprendre un export après révocation entre deux lots. [Identité locale et export](VALIDATION.md#24-novembre-2026--identité-locale-et-export-nominatif-interrompu) Sur `e64fb406`, six tests qualifient le socle de sélection et d’autorisation de la cible. La préparation durable, les routes du lancement nominatif et la reprise sur moteur restent à qualifier. [Preuve du socle](VALIDATION.md#25-novembre-2026--inventaire-writer-et-autorisation-de-cible-g04) [Décision sur l’admission nominative](G04_NAMED_ADMISSION_PROPOSAL.md) [Recette Docker](evidence/2026-11-19/functional/native17-and-local-workers.md#trois-workers-a1-a2-et-b1-après-redémarrage) · [Découverte Keycloak](evidence/2026-11-18/functional/v1-keycloak-discovery-control-and-journal.json) · [Recette Podman à trois workers](evidence/2026-11-19/functional/native17-and-local-workers.md#podman-rootful-à-trois-workers-sur-deux-tenants) |
| G05 | Réseau, secrets et relais contrôlé | BLOCKED. Le témoin E3 `4c46dd1c` vérifie sous SQLite que le flux reste retenu jusqu’à la réponse d’ouverture et à l’acquittement de l’intention, puis reçoit la trame exacte avec runtime simulé. [Témoin des deux acquittements](VALIDATION.md#25-novembre-2026--e3-libération-après-acquittements-du-gateway-et-du-writer) L’entrée Rust et une partie des restrictions runtime sont vérifiées sur Docker Desktop. Les fixtures SQLite vérifient la corrélation durable des observations et le Journal rend les décisions, les observations et la fermeture du canal selon les droits de métadonnées. Le rendu de fermeture passe sur `233a91cb` dans le test ciblé et la compilation de production. Le scénario Chromium `a4745250` montre la fermeture synthétique en clair sur ordinateur et en sombre sur mobile, avec la provenance et la couverture attendues, et confirme son absence chez le lecteur sans partage. Le reçu durable versionné et le canal séparant READY de l’ouverture passent cinq tests ciblés chacun. Le prévol stdin passe sur Docker Desktop et Podman rootless. Le rejeu logiciel `2e497796` décode le retour Running, puis déclenche STOP avant tout acquittement Writer observé. Le bootstrap reçoit un EOF vide. Le raccordement au superviseur et la preuve du signal unique restent ouverts. [Frontière du rejeu E3](VALIDATION.md#25-novembre-2026--e3-entre-le-retour-running-et-lacquittement-writer) [Preuve du canal](VALIDATION.md#25-novembre-2026--préparation-et-ouverture-du-canal-e3) [Proposition E3](G05_E3_BOOTSTRAP_PROPOSAL.md) · [Preuve du reçu](VALIDATION.md#25-novembre-2026--reçu-durable-douverture-e3) Le contrôle du réseau et du relais sur des workers réels et la qualification cloud restent ouverts. [Résultats et limites](VALIDATION.md#19-novembre-2026--native17-et-recette-locale-à-trois-workers) Historique candidat : identités/grants/relais HTTP et SQLite vérifiés au 4 novembre ; transport réel worker et cloud non qualifiés. |
| G06 | Audit et usage durables, initialisation native et sauvegarde vérifiée | BLOCKED. La V1 livre la sauvegarde vérifiée, sans migration ni remise en service d’une copie restaurée ; les preuves Legacy et de migration ci-dessous gardent leur portée historique et ne qualifient pas le chemin natif ([décision du 29 novembre](DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)). L’installation SQLite locale sur volume neuf et la réouverture du même Store15 passent sur Docker Desktop ARM64 et Podman rootless ARM64. [Recette physique SQLite](VALIDATION.md#29-novembre-2026--installation-et-réouverture-sqlite-sur-docker-et-podman) L’installation de MySQL owned V1 part d’une base dédiée neuve. La préparation sous verrou sans publication passe sur les formats 14 et 15 en TLS et mTLS. La publication unique sur base neuve passe en TLS et mTLS pour les deux formats, avec refus à la réentrée. [Publication MySQL](VALIDATION.md#27-novembre-2026--publication-unique-mysql-owned-14-et-15) Le lecteur History vérifie sur MySQL 8.4.13 l’empreinte d’incarnation Review à la séquence exacte en 14/TLS et 15/mTLS. [Recette History](VALIDATION.md#liaison-de-lempreinte-dincarnation-review-à-lhistorique-mysql) L’admission gateway reste à qualifier ; la restauration owned n’est pas retenue pour la V1. [Décision MySQL](DECISIONS.md#25-novembre-2026--g06-initialisation-mysql-owned-sur-base-neuve) Le dictionnaire MySQL 8.4.13 du socle owned passe sur les formats 14 et 15 avec refus de la règle CASCADE. Une recette TLS distincte confirme aussi les trois projections de réservation worker en 14 et 15. Le libtest sur le manifeste étendu a échoué en TLS à la comparaison des contraintes SQL. Sur `8e16237b`, le dictionnaire corrigé concorde sous TLS pour les deux formats. [Préparation Rust TLS et mTLS](VALIDATION.md#26-novembre-2026--préparation-rust-mysql-owned-sous-verrou). [Contraintes 14 et 15](VALIDATION.md#26-novembre-2026--contraintes-mysql-owned-14-et-15-sous-tls) [Témoin du dictionnaire](VALIDATION.md#25-novembre-2026--dictionnaire-mysql-owned-des-projections-non-publiées) Sur le CLI SQLite archivé `7e1f9cb1`, la recette R1 confirme un seul segment et un reçu idempotent après perte de la sortie du commit. [Rétention après perte du reçu](VALIDATION.md#25-novembre-2026--rétention-sqlite-après-perte-du-reçu-de-commit) La révocation Legacy confirme un seul commit et le rejeu du même reçu sous TLS et mTLS, avec refus après perte d’autorité. [Recette MySQL Legacy](VALIDATION.md#25-novembre-2026--révocation-workload-mysql-legacy-sur-tls-et-mtls) Les six oracles SQLite owned 14/15 et le témoin R2 passent hors ligne sur le gel `bc59cf6b`, soit sept tests. En fixture, la restauration préserve les faits durables. Après réadoption, une nouvelle incarnation rend le même reçu de claim consommé et refuse un démarrage pré-claim, avec quota et audit préservés. Sur le même gel, le témoin R2 restitue sur une copie SQLite le reçu d’autorisation d’export, conserve le quota et vérifie l’archive d’audit. Sur `4c141f25`, le CLI Store15 refuse une copie d’identité physique différente au chargement de la clôture précédente. Le test vérifie que les deux fichiers SQLite, l’activation et la destination restent intacts. Un processus confiné macOS ne peut accéder à l’ancre avancée de la recette SQLite. La vérification confirme une copie récente et refuse une copie antérieure, y compris avec l’ancre sur un volume APFS distinct. [Validation de l’ancre](VALIDATION.md#24-novembre-2026--ancre-daudit-protégée-au-niveau-du-processus) Le retour arrière SQLite Legacy après migration 1 → 2 passe sur une copie neuve, avec vérification de la tête et ajout d’un événement via le gateway macOS précédent. [Reprise Legacy](VALIDATION.md#24-novembre-2026--restauration-de-la-sauvegarde-avant-migration-sqlite) Le gateway macOS archivé redémarre après migration de l’audit OIDC de V3 à V4 si le plan de capacité correspond au plan durable. Le gateway précédent redémarre avec une copie de la sauvegarde V3. [Migration et retour arrière OIDC](VALIDATION.md#24-novembre-2026--redémarrage-oidc-après-migration-de-laudit-vers-v4) La séparation administrative reste à qualifier ; le parcours de restauration et de remise en service proposé n’est pas retenu pour la V1. [Proposition non retenue](G06_OWNED_SQLITE_RESTORE_PROPOSAL.md) La restauration MySQL Legacy après claim commité passe sur les deux profils TLS/mTLS sur `5c3ecae5` sur Docker Desktop ARM64 et sur `decb2d34` en CI. [Reçu local SQL-05](evidence/2026-11-24/g06-mysql-legacy-restore.json) [MySQL Legacy CI](https://github.com/Needdoliprane/ai-guard/actions/runs/45344891924) Les deux chaînes d’audit et les allocations non facturables des trois workers passent sur Docker Desktop ARM64 et sur Podman rootful dans le parcours CLI. Les migrations et sauvegardes internes ont des preuves ciblées. La reprise après saturation, le refus après erreur d’E/S injectée après commit et la validation du préfixe durable passent sur des bases SQLite de recette. La réconciliation d’un claim Kubernetes après perte d’ACK passe sur libtest archivé et SQLite, dont deux parcours HTTP loopback. La sauvegarde vérifiée du format V1 et les pannes physiques restent à qualifier. Les deux prévols MySQL 8.4.13 passent sur Docker Desktop ARM64. Le diagnostic Rust passe 12 cas réels dans le worktree SQL. L’audit ordinaire passe la recette Rust sur les deux profils MySQL, avec droits d’écriture limités, concurrence, rejeu et refus d’un préfixe raccourci ou divergent sur la même instance. La décision et son reçu indexé passent aussi sur les deux profils, avec rejeu et rollback après refus d’insertion du reçu. Le contrôle de la réserve des décisions par nombre d’événements et par octets passe sur les deux profils. Le Store Rust prolonge l’historique déjà présent sur les deux profils MySQL. La réservation concurrente et le cycle de vie V2 passent sur les deux profils, avec observations synthétiques, rollback d’allocation, maintien puis libération du quota et rejeu. Le vrai CLI refuse une sélection ambiguë et neuf régressions HTTP SQLite passent sur la composition antérieure au lot de réservation. La lecture paginée de l’audit passe sur les deux profils, avec refus d’une première page si le journal diverge plus loin. Le bootstrap atomique du marqueur de supervision passe sur les deux profils et la réouverture du Store reste sans témoin d’origine. La lecture d’admissions supervisées préparées, la vérification des quotas et l’ajout d’un événement sans réécriture de l’historique passent sur les deux profils MySQL. Sur les deux profils, le Store réserve sous le témoin d’origine, restitue le reçu après réouverture et reprend le même appel après un rollback confirmé. La présence d’une liaison humaine sur deux bases MySQL et les six régressions Store15 passent dans leurs gels respectifs. Le DDL workload s’installe sur les deux profils physiques. Cinq scénarios du Store passent sur les deux profils MySQL. La synthèse du dashboard rejoint la collision des projections, la réserve de contrôle, l’intégrité et les entités. [Synthèse MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#synthèse-overview-sur-mysql-tls-et-mtls) Le détail et la pagination des workers passent sur les deux profils du Store MySQL. Les pages d’usage non facturable et les reçus d’opération par UUID passent également en TLS et mTLS. [Usage et reçus MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#usage-des-workers-et-reçus-dopération-sur-mysql) La sonde de registre vérifie les deux projections d’identité sur TLS et mTLS et constate leur absence avec un refus. [Sonde stricte MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#sonde-stricte-des-projections-didentité-mysql) [Lectures MySQL des workers](evidence/2026-11-19/functional/native17-and-local-workers.md#détail-et-pagination-des-workers-sur-mysql) La reprise de l’autorité de réservation, le quota Kubernetes et l’intégration au gateway restent ouverts. [Rejeu physique du Store MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#quatre-scénarios-du-store-mysql-sous-tls-et-mtls) [Recette Docker](evidence/2026-11-19/functional/native17-and-local-workers.md#trois-workers-a1-a2-et-b1-après-redémarrage) · [Saturation](evidence/2026-11-18/functional/v1-release-archive-and-control-recovery.json) · [Recette Podman à trois workers](evidence/2026-11-19/functional/native17-and-local-workers.md#podman-rootful-à-trois-workers-sur-deux-tenants) · [Injections de panne SQLite](evidence/2026-11-19/functional/native17-and-local-workers.md#rejeu-ciblé-des-pannes-du-store-daudit) · [Réconciliation des claims](evidence/2026-11-19/functional/native17-and-local-workers.md#réconciliation-des-claims-kubernetes-sous-sqlite) · [Écriture sur la cible SQLite](evidence/2026-11-19/functional/native17-and-local-workers.md#écriture-dans-la-base-sqlite-configurée) · [Prévol MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#prévol-des-deux-profils-mysql-réels) · [Diagnostic Rust](evidence/2026-11-19/functional/native17-and-local-workers.md#transport-mysql-du-diagnostic-rust) · [Audit ordinaire MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#droits-décriture-et-préfixe-confirmé-sur-les-deux-profils-mysql) · [Transaction de décision MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#transaction-de-décision-et-reçu-sur-mysql) · [Réserve des décisions](evidence/2026-11-19/functional/native17-and-local-workers.md#réserve-des-décisions-sur-mysql) · [Écriture et réservation MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#écriture-sur-cible-mysql-préparée-et-réservation-de-worker) · [Cycle V2 MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#cycle-de-vie-v2-sur-mysql) · [Lecture paginée MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#lecture-paginée-de-laudit-mysql) · [Origine de supervision MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#bootstrap-de-lorigine-de-supervision-mysql) · [Admission supervisée préparée](evidence/2026-11-19/functional/native17-and-local-workers.md#admission-supervisée-et-format-partagé) · [Réservation supervisée](evidence/2026-11-19/functional/native17-and-local-workers.md#réservation-supervisée-mysql-et-reprise-après-rollback) · [Projection humaine sur MySQL](evidence/2026-11-19/functional/native17-and-local-workers.md#présence-dune-liaison-humaine-sur-deux-bases-mysql) · [Six régressions Store15](evidence/2026-11-19/functional/native17-and-local-workers.md#six-régressions-store15-sur-le-gel-post-intégration) · [Matrice SQL](TEST_STRATEGY.md#stockage-sql-configurable--à-qualifier) Historique candidat : schéma v2/ledger non facturable, migration/backup privés et gel 327 PASS. |
| G07 | Fournisseurs et limites d'observation | BLOCKED. Le test SessionStart confirme l’acquittement après inscription dans le spool sur une image worker Docker Linux bâtie sans clients fournisseurs. [Recette d’image](VALIDATION.md#28-novembre-2026--acquittement-sessionstart-dans-limage-worker) Sur `70668b05`, `providers check` passe hors ligne pour Codex abonnement et Claude API avec référence de credential absente ou présente mais non vérifiée. Ces essais couvrent le résultat du prévol CLI sans authentification ni appel fournisseur. [CI du prévol](https://github.com/Needdoliprane/ai-guard/actions/runs/45353536913) Codex 0.165.0 et Claude 2.1.140 passent en batch API manuel. Claude/API batch géré dispose d’une preuve ciblée sur une image ARM64 avec demande Haiku 5.5. Le cas Codex/API supervisé avec CLI 0.170.0 rend FAIL après la décision `Allow` durable et avant toute admission enregistrée. L’appel au fournisseur reste indéterminé. Un canari hors ligne passe sur un gel archivé pour distinguer le retour Writer et le contrôle de génération. Le premier rejeu synthétique du vrai `broker submit` inscrit une admission supervisée et un worker réservé. Le second isole `broker status` en `NeedsReconciliation` avant le refus de recette. Les deux nettoyages sont confirmés. [Défaut de statut V3](evidence/2026-11-19/functional/native17-and-local-workers.md#défaut-de-statut-du-broker-sur-un-checkpoint-v3) Le rejeu synthétique après correction passe avec le vrai CLI et la réponse de statut vérifiée. [Rejeu corrigé](evidence/2026-11-19/functional/native17-and-local-workers.md#rejeu-synthétique-après-correction-du-statut-v3) [Rejeu broker submit](evidence/2026-11-19/functional/native17-and-local-workers.md#premier-rejeu-du-broker-submit-codex-api-synthétique) [Canari du batch Codex](evidence/2026-11-19/functional/native17-and-local-workers.md#retour-writer-et-contrôle-de-génération-du-batch-codex) Les scénarios navigateur TypeSafe et modèle local simulés passent sous Linux ARM64. Une réponse synthétique de six secondes réussit en direct et reçoit HTTP 504 via le relais Qwen. Avec le nouveau réglage de huit secondes, une autre recette TLS accepte la réponse de six secondes et refuse celle de neuf secondes. Une décision Qwen réelle passe sur Docker Desktop ARM64 via le relais TLS, avec reçu et rejeu CLI, export Chromium et pic cgroup de 323 Mo. Le déploiement Compose complet du juge, Podman, Kubernetes et la reprise à froid restent à qualifier. Les autres combinaisons gérées et les TTY deux tours restent à qualifier, ainsi que les paramètres adverses, le refresh, la collecte native et la médiation. [Cas Codex/API](evidence/2026-11-19/functional/native17-and-local-workers.md#prévol-codex-avec-le-vrai-compagnon-de-diagnostic) · [Décisions simulées et relais Qwen](evidence/2026-11-19/functional/native17-and-local-workers.md#décisions-simulées-dans-chromium-et-délai-du-relais-qwen) · [Décision Qwen réelle](evidence/2026-11-19/functional/native17-and-local-workers.md#décision-qwen-réelle-sur-docker-du-cli-à-chromium) Le TTY API Codex Luna avec 03a3 passe sur le CLI et le bundle P6b archivés. Claude Code API TTY échoue avant le premier reçu. Les abonnements restent manuels. [TTY API réels](evidence/2026-11-19/functional/native17-and-local-workers.md#tty-api-réels-avec-le-conducteur-intégré) Le scénario TTY partagé passe sur Docker et Podman rootless. [Rejeu Docker partagé](evidence/2026-11-19/functional/native17-and-local-workers.md#rejeu-docker-du-scénario-tty-partagé) Le rejeu Podman est également vérifié dans Chromium. [Échéance TTY Podman et Chromium](evidence/2026-11-19/functional/native17-and-local-workers.md#échéance-tty-sur-podman-rootless-et-chromium) Le nouveau témoin Full3 local expire avant le premier claim durable. L’ACK conjoint du journal et de SQLite situe l’écart à `created_exchange_reload`. [Rejeu exact](VALIDATION.md#25-novembre-2026--premier-claim-full3-rejeu-synthétique) Le rejeu terminal `21695ce9` confirme `CreateIssued`, puis échoue à `ownership_commit` après l’inspection du worker par le runtime simulé. [Rejeu terminal Full3](VALIDATION.md#25-novembre-2026--terminal-full3-et-publication-de-la-possession) |
| G08 | API, dashboard et sécurité HTTP/SSE | BLOCKED (fédération multi-brokers physiques hors V1). **État natif V1 (6 déc. 2026) :** 13 surfaces OVPT livrées (`front/`, `0` dépendance npm runtime, modernisation UI/UX 2026 dont carte à la demande **Intégrité de l’audit** sur `GET /api/v1/human/admin/integrity`), `TEST-01` corrigé (`408882ba`), `run-17`/`run-18` (découverte cibles, recherche serveur `q=`, tendances Journal, Conversation v2, conflit 409/SSE C7), `459 PASS / 0 FAIL / 7 SKIP` en `run-18` (`VALIDATION.md`), `FairTurnstile` + `Lane::Control` (`0` erreur `503` sous charge présence 4-installations / double stress). Preuves historiques datées conservées ci-dessous : après portage du harnais, Chrome affiche A1/A2 chez A et B1 chez B sur Docker Desktop ARM64 (`adceee90`) et Podman rootless ARM64 (`219a1755`). Les inspections natives après rendu, les deux déconnexions et la fermeture passent sur les deux moteurs locaux, chacun avec un seul gateway. [Recettes Chrome](VALIDATION.md#24-novembre-2026--rendu-et-déconnexion-chrome-avec-trois-workers) Le dashboard terminal passe sur des données réelles Docker et Podman rootful et dans la recette intégrée Podman rootless. Le conducteur documenté sur `42f93bb7` passe les assertions de changement de contexte et de déconnexion avec Chrome 158. [Isolation A/B](VALIDATION.md#24-novembre-2026--retrait-des-données-ab-dans-chrome) Sur `242ebe39`, la révocation des droits en cours de session ferme le SSE et efface les lignes, puis la révocation du credential renvoie au formulaire. [Révocation](VALIDATION.md#24-novembre-2026--révocation-des-droits-avec-chrome-connecté) Sur les piles Compose locales Docker et Podman rootless, la coupure SIGKILL du gateway ferme le flux et la reprise au dernier curseur restitue les événements attendus. L’agrégation avec plusieurs brokers physiques et les transports distants restent hors périmètre V1. [Reçu SSE Compose](evidence/2026-11-24/g08-compose-sse-abrupt-cut.json) |
| G09 | Résilience et exploitation | PARTIAL / BLOCKED (panne broker physique `SIGKILL` avec worker vivant + double STOP simultané ouverts). **État natif V1 (6 déc. 2026) :** reprise à froid `09-013` close (`run-13`), orphelin pré-watcher C2 prouvé (`full3_prewatcher_orphan` `1/1 PASS`, `run-14`/`run-18`), réconciliation observationnelle Full3 post-STOP (`cancelled_recovery_tests` `17/17 PASS`, `broker_relay_full3` `3/3 PASS`, C4 Docker/Chromium `run-18` avec quota 0 et allocation non facturable en `32,6 s`), `SEC-01` barrière d’expiration sur recul d’horloge (`408882ba`). **Écarts physiques ouverts :** panne broker physique (`SIGKILL`) avec worker vivant et double STOP simultané sur moteur réel. Preuves historiques datées conservées : [Diagnostic 28 nov.](VALIDATION.md#28-novembre-2026--arrêt-après-redémarrage-full3) · [Reprise des reçus](VALIDATION.md#24-novembre-2026--reprise-de-lecture-et-dannulation-du-broker) · [Diagnostic Legacy](G09_LEGACY_RESERVATION_DIAGNOSTIC.md) · [Rejeux instrumentés](evidence/2026-11-19/functional/native17-and-local-workers.md#g09-docker-avec-instrumentation-du-claim) · [Échéance historique](evidence/2026-11-18/functional/docker-crash-autonomous-deadline.json). |
| G10 | Capacité et ressources | PASS (logiciel natif V1) / rejeu moteur 3-workers sur SHA final ouvert. **État natif V1 (1er–6 déc. 2026) :** `g10_hundred_durable_owned_reservations_survive_cold_restart_with_tenant_isolation` **2/2 PASS consécutifs** (100 réservations durables après redémarrage à froid + refus 101e + isolation tenant A/B sur chemin natif `owned_sources`), `owned_supervised_reservation_enforces_configured_stricter_and_higher_g10_tenant_quotas` PASS, `audit_load` PASS. **Écart ouvert :** rejeu moteur 3-workers A1/A2 chez A et B1 chez B sur le SHA final consolidé. Preuves historiques datées sur chemin Legacy conservées pour mémoire (`48f81d20` [Reçus du gel](https://github.com/Needdoliprane/ai-guard/actions/runs/45344259411), [Docker](evidence/2026-11-19/functional/native17-and-local-workers.md#trois-workers-a1-a2-et-b1-après-redémarrage), [Podman rootful](evidence/2026-11-19/functional/native17-and-local-workers.md#podman-rootful-à-trois-workers-sur-deux-tenants), [Podman rootless](evidence/2026-11-19/functional/native17-and-local-workers.md#parcours-cli-et-dashboard-terminal-sur-podman-rootless)). |
| G11 | Infrastructure, transport et PKI conditionnels | BLOCKED. Sur `4c46dd1c`, le premier endpoint A reste indisponible. Annulation acquittée, quota retenu et fermeture de la fixture indéterminée. [Rejeu G11](VALIDATION.md#25-novembre-2026--canari-g11-et-annulation-du-premier-relais) Le canari logiciel `a39cfa86` confirme le retrait du helper d’import et l’ACK du nettoyage. L’endpoint de A reste indisponible à l’échéance de recette. [Preuve G11](VALIDATION.md#25-novembre-2026--canari-g11-après-acquittement-du-nettoyage-dimport) Le CLI Kubernetes passe la réservation et son abandon rejouable avant effet sur un gateway Rust de recette. Le 21 novembre, Docker Desktop était en démarrage, avec 2 701 sondes en échec vers l’origine du kubeconfig et un EOF à la négociation TLS de `/readyz`. [Relevé Kubernetes](evidence/2026-11-19/functional/native17-and-local-workers.md#disponibilité-kubernetes-docker-desktop-le-21-novembre) Le 24 novembre, Docker Desktop Kubernetes v1.36.1 répond `ok` sur `/readyz` et le nœud est `Ready`. Le relevé en lecture seule sur `f0f76763` confirme la classe `ai-guard-rwop`, le pilote CSI enregistré et les politiques de refus déclarées. La CLI s’arrête avant effet et le driver de session n’est pas raccordé à un lancement opérateur. [Proposition de raccordement Source17](G11_SOURCE17_KUBERNETES_PROPOSAL.md) Les revues Kubernetes `can-i` sur `ab97129e` confirment pour chacun des deux brokers 15 opérations autorisées, 29 refus du contrat et 5 refus supplémentaires de listes globales. Sur `30ceede5`, le CLI valide l’admission à blanc avec un jeton court de recette, deux événements d’audit corrélés et zéro pod avant et après. Les ressources de recette sont retirées. Sur `3be925ba`, le PVC et le PV de recette sur `ai-guard-rwop` deviennent `Bound` en `ReadWriteOncePod` avec 1 Mi. Le retrait du PVC entraîne celui du PV selon la politique `Delete`, sans pod créé. La recette locale suivante confirme le montage RWOP exclusif. A écrit la sentinelle, B reste `Pending` tant qu’A possède le PVC, puis B relit la sentinelle après le retrait d’A. L’image BusyBox épinglée utilise `IfNotPresent`. [Montage RWOP](VALIDATION.md#24-novembre-2026--montage-rwop-exclusif-sur-kubernetes-local) Sur le même cluster, la NetworkPolicy `deny-all` bloque les requêtes HTTP entre deux pods de recette. [Refus HTTP](VALIDATION.md#24-novembre-2026--refus-http-par-networkpolicy-sur-kubernetes-local) Le prévol du 25 novembre confirme de nouveau `/readyz`, le nœud `Ready` et la classe RWOP. [Relevé du 25 novembre](VALIDATION.md#25-novembre-2026--disponibilité-locale-kubernetes) Les suites de prévol hors cluster passent 11 tests sur `116eaf11`. Le CLI macOS `84971de6` refuse le transport vers l’API locale avec une AC étrangère. [Prévol et confiance TLS](VALIDATION.md#24-novembre-2026--prévol-kubernetes-du-candidat) L’identité d’un workload ai-guard en exécution, le lancement raccordé à Source17, les politiques complètes de ce parcours, les transports et le déploiement cloud restent à qualifier. [Preuve opérateur](evidence/2026-11-18/functional/v1-setup-recovery-operator-contracts.json) · [Disponibilité locale](evidence/2026-11-19/functional/native17-and-local-workers.md#disponibilité-de-kubernetes-docker-desktop) **Note datée du 4 décembre 2026 (`AIFM-023`, branche `feat/aifm-023-k8s-unleash`, remédiation `fable-audit-1` / `12-B`)** : les spécifications canoniques Mode 2 AIFM ([EN](../aifm-integration.md) · [FR](../aifm-integration.fr.md)), l'[exemple public `AifmConfigV1`](../examples/aifm-config.example.json) et la [fiche de retour AIFM-023](AIFM_023_HANDOFF_RETURN.md) cadrent l'activation opt-in `--aifm-config` (binaire unique `agentsandbox`, fermeture Mode 1 uniforme `404` sans `Allow`, store compagnon `aifm_control.sqlite` sans changement DDL sur Store15/16, découplage strict vis-à-vis du `--policy` humain, **10** routes machine `/api/v1/installations/{installation_id}/...`, 3 profils canoniques `j05` / `readiness-probe` / `bootstrap-abc-v1`, backend `batch/v1` Job + `core/v1` Pod + prévol `RuntimeClass` gVisor et `NetworkPolicy` `j05` -> `503 SANDBOX_NOT_QUALIFIED` `retryable=false` avec 0 Job créé, intégrité démarrage + ancre d'audit anti-troncature, interop AIFM C12 `ab422e31` et Unleash `c6ce57da`). Les tests logiciels utilisant des **mocks loopback locaux** (`tests/aifm_023_integration.rs`) de la [matrice d'acceptation AIFM-023](TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation) ne prouvent ni l'isolation noyau gVisor (`runsc`), ni l'application des `NetworkPolicy` par un CNI réel, ni l'exécution sur un vrai cluster : **G11 reste explicitement `BLOCKED`** jusqu'à qualification exécutée sur cluster Kubernetes réel avec gVisor, CNI effectif et interopérabilité inter-machines C12/Unleash. |
| G12 | Publication OSS, supply chain et preuves de release | BLOCKED (consolidation `main`, run `ci.yaml` vert sur `main` avec base RustSec live, test brouillon GitHub Security Advisories et exécution officielle `release.yaml` en attente). **État natif V1 (6 déc. 2026, `408882ba`) :** Apache-2.0 + `NOTICE` (`Copyright 2026 Needdoliprane`), workflow multi-plateforme `release.yaml` (`platforms=core|all`), `release_workflow_guard` **19/19 PASS**, `release_metadata` **12/12 PASS**, `release_metadata_verify` **9/9 PASS**, `third_party_notices check --for-release` **337 crates** (0 exception `no-text:`), `release verify --source-only` SOURCE MATCH (`1 031` fichiers, CycloneDX 1.6), `pin-project-lite 0.2.19` (`0` vulnérabilité, `0` crate yanked dans `cargo audit`), `ci.yaml` `timeout-minutes: 90`, `0` lien interne cassé. Preuves historiques datées (`1c9e8e01`, 24 nov.) conservées : [Bascule Linux émulée](VALIDATION.md#24-novembre-2026--activation-de-larchive-linux-x86-64-sous-émulation) · [Contrôle des archives natives](VALIDATION.md#24-novembre-2026--structure-des-archives-natives-de-release) · [Transfert](https://github.com/Needdoliprane/ai-guard/actions/runs/45344993418) · [Installation](https://github.com/Needdoliprane/ai-guard/actions/runs/45348160190) · [Procédure de signalement](../../SECURITY.md) · [Périmètre de provenance](RELEASE_CHECKLIST.md) · [Contrôle natif Podman](VALIDATION.md#24-novembre-2026--image-de-contrôle-native-sous-podman-rootless). |

Le TTY générique Docker Desktop ARM64 atteint sa borne d'exécution avec le CLI lié de la candidate. Le test rapproche l'arrêt acquitté, la sortie du worker, le quota libéré et le terminal restauré. Chromium relit le même événement observé depuis la copie de la base et le dashboard Rust correspondant. Cette preuve G07/G08 couvre la sonde générique sur ce moteur. [Rejeu du CLI et de Chromium](evidence/2026-11-19/functional/native17-and-local-workers.md#rejeu-docker-de-léchéance-tty-sur-le-cli-lié-de-la-candidate)

Le scénario Chromium général passe sur le bundle de la candidate avec la fixture HTTP locale. Le contrôle d'identité confirme douze réponses ou événements du tenant précédent et deux refus tardifs après la connexion du suivant. La suite Node passe 255 cas avec seize réponses de backends Rust archivés. Les captures HTTP du backend courant sont détaillées ci-dessous. Les parcours d’administration et la composition sur plusieurs brokers réels restent ouverts. [Bascule viewer et suite Node](evidence/2026-11-19/functional/native17-and-local-workers.md#bascule-viewer-avec-réponses-tardives-sous-chromium)

Le scénario local de garde des archives natives G12 confirme la présence et le type des six binaires Cargo de la candidate. Les 36 cas de brouillon simulé couvrent notamment le refus des archives incomplètes et la reprise d'un dépôt partiel. Les archives de livraison restent à qualifier. [Garde des compagnons](evidence/2026-11-19/functional/native17-and-local-workers.md#contrôle-des-compagnons-dans-les-archives-de-release)

Un statut porte uniquement sur la preuve nommée. Un lot logiciel réussi ne clôture pas les gates d'effets runtime. La publication production exige tous les gates applicables PASS, ou NOT_APPLICABLE justifié avant essais. Les quatre combinaisons Docker/Podman × Linux x86_64/macOS ARM64 restent exigées ; Kubernetes reste une cible complète distincte.

**G04 — acteur `TrustedControl` et opérateur initial (R13).** Sur
les formats natifs, les mutations d'identité du contrôle de confiance
sont attribuées à l'acteur déclaré `TrustedControl`. Cet acteur est lié
à une origine native vérifiée par la chaîne et n'est jamais un
credential. L'opérateur initial reçoit un jeu exact de capacités
d'administration. Lane-check `46286949693` PASS sur `1e74ee8f` après
relance, et revues traitées ; la suite complète après intégration reste
à exécuter. **Écart ouvert** : aucun humain ne peut encore créer en
ligne un compte ou un credential. Ils sont provisionnés hors ligne par
le contrôle de confiance.

**G04 — CLI local nominatif.** Sur `689583f6`, deux tests passent
avec le gateway Rust sur loopback et SQLite. Le
témoin schéma v6 (`tests/human_cli_workload_schema.rs`, retiré lors du retrait Legacy V1) contrôle
la mise en service, la reprise et la révocation de l’identité locale.
Le [témoin opérateur](../../tests/human_cli.rs) contrôle le contexte
autorisé, l’export privé et la prise en compte de la révocation.
Reçus privés `g04-human-cli-689583f6`, manifeste SHA-256
`2eb4b9a7c80716196b8fa8a2ef728fb8e43b9aeafb8bfd8fb50b7e1fa465cb21`.
Le premier lancement de worker attribué à l’identité nominative
est qualifié sur le parcours natif V1 (`tests/v1_native_e2e.rs`).

**G03/G10 — recette physique A1/A2/B1 et réservations durables.**
Sur `886d5667`, le parcours CLI historique (`tests/runtime_user_journey.rs`, remplacé en V1 par `tests/v1_native_e2e.rs`)
passe sur Docker Desktop 29.9.3 ARM64. Il observe deux workers du
tenant A et un du tenant B simultanément pendant 20,05 s, trois refus
HTTP 404 hors tenant, trois exports, l’audit des deux tenants et le
quota final nul. Le nettoyage retire les trois volumes attribués. Les
inventaires de conteneurs, volumes et images reviennent à leur état
initial. Reçu privé `g03-docker-886d5667/run.log`, SHA-256
`7c028e0cf0eca47ead022d2dd414620c3b502bd458ac9b167acee064428f02b2`.

Sur le gel distinct `35690caa`, le
[test de réservation](../../tests/gateway_tenancy.rs) confirme la
persistance des 100 réservations de A après redémarrage du gateway,
le refus par quota de la 101e et l’indépendance du quota de B. Le test
ne démarre aucun worker. Reçu privé `g10-sqlite-35690caa/run.log`,
SHA-256 `26eebf9e606d0d696b0bfdc6b5fd65069a35f03e32e141c6dac64405a8b33df9`.

Le test HTTP `configured_worker_quota_at_hundred_survives_gateway_restart` passe aussi sur le candidat `d3e9acf9` (macOS ARM64, 1 test, 12,16 s). Il vérifie la pagination des 100 réservations, la tête de chaîne après arrêt du gateway et une réservation indépendante de B. Aucun worker n’est démarré.

**G09 — arrêt explicite d’A1.** Sur `57144fcc`, le
[parcours CLI](../../tests/runtime_user_journey.rs) passe en 55,26 s
sur Docker Desktop ARM64. Le CLI reçoit `stopping` pour A1, puis le
journal atteste son état terminal et la libération de sa réservation.
Le quota passe de deux à un pour A tandis que B reste à un. A2 et B1
terminent normalement, puis les deux quotas reviennent à zéro. Les
trois volumes attribués sont retirés et les inventaires moteur reviennent
à leur état initial. Reçu `g09-a1-stop-57144fcc/run.log`, SHA-256
`847f343abf50c15e2c1caf4f7fbd73f6393626e2d0ebefb62a376754ea551746`.
Après l’arrêt, Chromium relit le journal via un gateway et un dashboard
Rust issus du CLI macOS `7e1f9cb1`, avec le bundle `2a0d7054` et des
copies SQLite. Le rendu brut de l’événement `command.failed` concorde
avec la réponse HTTP à la séquence 32, dont la sortie 137 et
`timed_out=false`. Les têtes d’audit des copies et des originaux
concordent après la relecture. Reçu `g09-a1-browser-replay/run.log`,
SHA-256 `a81ac54e82130e02b503fe585b07ef9d13730f8e0b418421c15288b78fd9e94a`.
Le rendu en direct pendant l’arrêt et l’arrêt automatique à échéance
restent ouverts.

Avec l’image worker produit `e61e61f18373`, Podman rootless ARM64
passe le même arrêt sélectif, les trois exports et le retour des deux
quotas à zéro. Les six volumes attribués sont retirés et l’inventaire
du moteur est restauré.
[Reçu Podman](VALIDATION.md#24-novembre-2026--arrêt-da1-avec-le-worker-produit-podman-rootless).

**G09 — résumé du CLI après arrêt à échéance.** Sur `18640fdf`,
Docker Desktop et Podman rootless émettent le résumé JSON après
l’arrêt confirmé à l’échéance originale. La commande conserve son
diagnostic et son code non nul. L’audit et le résumé concordent, le
quota est libéré et les inventaires moteur sont restaurés. Le champ
`timed_out` garde la provenance du transport, distincte de
`control_deadline`. Reçus `g09-direct-summary-fix`, manifeste SHA-256
`e095abc4d8d489b4a0eaa22e3ee9af5656124472be251b61baa6c2c68ac1881a`.
Ce parcours CLI direct laisse ouverte la reprise après crash du broker.

Sur le candidat intégré `94cc224f`, les deux
[tests du pilote d’échéance](../../src/runtime/deadline_driver_tests.rs)
passent. Le test parent démarre sa fixture enfant. La progression de
l’arrêt et la conservation des causes tardives sont vérifiées hors
moteur. Reçu `g09-deadline-driver-94cc224f/test.log`, SHA-256
`8423da0c7e31dcd8af0425e3827b609cec34aee8a4b46521678f4904069a6fd7`.

**G09 — témoin d’échéance avant lecture du résultat.** Sur `905e79db`,
le [harnais Docker](../../tests/broker_runtime.rs) cherche les événements
de démarrage, de signal et de terminal du CID d’origine dès l’observation
centrale, avant la lecture du statut de l’exécuteur et du résultat.
La sonde peut prendre jusqu’à cinq secondes dans la borne globale.
Le retrait est vérifié séparément. L’oracle d’événements et le test de
budget passent sur fixture. La recette moteur reste à rejouer et le
FAIL sur `c7f6c966` reste le dernier résultat physique.
Reçu `g09-terminal-oracle-905e79db.log`, SHA-256
`9aca0a3a7a318f2a7e0f9fd4844b66531acd9c06cd417cd0f9ab85bc81e0c8be`.

**G05/G11 — politique réseau Kubernetes locale.** Sur Kindnet ARM64,
un appel HTTP entre deux pods réussit avant la politique, puis échoue
trois fois après le refus ingress/egress, serveur toujours sain.
[Reçu HTTP](VALIDATION.md#24-novembre-2026--refus-http-par-networkpolicy-sur-kubernetes-local).

**G11 — montage RWOP local.** Sur Kubernetes Docker Desktop ARM64,
un second pod est bloqué pendant le montage du premier. Le même pod
peut lire la sentinelle après libération du PVC. Le namespace et le PV
de recette sont retirés. [Reçu RWOP](VALIDATION.md#24-novembre-2026--montage-rwop-exclusif-sur-kubernetes-local).

**G12 — contexte de construction Podman.** Le build direct avec
`.dockerignore` écarte des sources imbriquées sur Podman rootless ARM64.
Sur `7529ac0c`, le vrai CLI construit les deux recettes sentinelles depuis
un contexte préparé, avec les sources imbriquées et sans fichiers privés
synthétiques. [Reçus](VALIDATION.md#24-novembre-2026--filtrage-du-contexte-de-construction-podman).

**G12 — images corrigées et audit des dépendances.** Le contrôle
`fdf780c3` est construit sous Docker ARM64 et son image démarre sur
Docker et Podman rootless. Le worker `7e45828f` est construit sous
Docker ARM64 sans client fournisseur et passe l’export audité.
Le transfert a été interrompu faute d’espace. Une construction
native distincte du worker `df835eea` passe sous Podman rootless
ARM64 avec l’export audité et le retrait des volumes de recette.
[Recette Podman](VALIDATION.md#24-novembre-2026--image-worker-native-et-export-audité-sur-podman-rootless)
Le relevé Debian du worker Podman retrouve les mêmes 102 couples
source/version et les mêmes avis que le relevé Docker de référence.
Leur applicabilité reste à examiner.
[Inventaire Debian](VALIDATION.md#inventaire-debian-du-worker-podman)
Les mises à niveau `url` et `jsonwebtoken` retirent deux avis RustSec du
graphe. L’avis `rsa 0.9.10`, le suivi de maintenance de `chrono`
et la qualification des artefacts publiables restent ouverts.
[Validation des images](VALIDATION.md#24-novembre-2026--image-worker-docker-arm64-7e45828f)
· [Checklist de publication](RELEASE_CHECKLIST.md).

**G01/G09/G12 — CLI macOS ARM64 installé du gel `e2796ac1`.**
L’archive locale comporte six binaires vérifiés. Le CLI installé
déclare la révision exacte et vérifie les quatre artefacts du manifeste
local. Le parcours copie, worker strict sans réseau, audit et export
passe sous Docker Desktop et Podman rootless avec ce même CLI.
Le parcours d’échéance directe passe aussi sur les deux moteurs.
Sur Docker, stdout fermé conserve le diagnostic et le code non nul.
Les quotas sont libérés et les inventaires moteur reviennent à leur
état initial. Reçus privés `g12-macos-e2796ac1`, archive SHA-256
`b8b325a556ee707f796bb4a137e9a5d315c32571f92709878b8043ef56843b7c`.
La matrice Linux x86-64, la reprise après crash du broker et la
publication restent à qualifier.

**G01/G12 — archive macOS ARM64 du gel `7e1f9cb1`.** Le build local
release verrouillé hors ligne produit une archive contenant les six
binaires ARM64 attendus, LICENSE, les notices et BUILD-INFO. Le CLI
vérifie les membres de l’archive. L’installation en destination neuve
conserve les octets et le CLI installé déclare la version `0.0.1` et la
révision complète attendue. Archive privée
`g12-macos-7e1f9cb1`, SHA-256
`18a0ea20ad0b55c768e36f0f2c62acdba1648f85fc46bcb6b8c20cd9f7a5db4b`.

Le [parcours nominal](../../tests/runtime_user_journey.rs) vérifie
l’empreinte du CLI installé, puis lance un worker par moteur pour
contrôler l’audit, la copie et l’export. Docker Desktop 29.9.3 passe en
11,55 s et Podman 6.1.4 rootless en 15,27 s. Les inventaires des
conteneurs, volumes et images reviennent à leur état initial sur
chaque moteur. Reçus privés `g01-macos-7e1f9cb1`, journaux Docker et
Podman SHA-256 respectifs
`2680439c7c51c9ce04e8bda1fd1e35afd60c9c3bc7c96363e0c06c430eef3a6f`
et `3faeb01dc79a507064711988c7b3bc488106e6ce2c88d3f1e28ee451c36c9ea0`.
La matrice Linux x86-64 et le lot de release complet restent ouverts.

**G12 — manifeste local du gel `7e1f9cb1`.** Le CLI issu de
l’archive macOS vérifie les membres de trois archives, macOS ARM64,
frontend et métadonnées. Depuis les métadonnées extraites, il vérifie
l’inventaire de source et les deux lockfiles. Le SBOM détaché correspond
octet pour octet au SBOM embarqué. Un second manifeste lie les trois
archives et le SBOM détaché à la source et rend `MATCH`, 4/4 artefacts.
Reçu privé `g12-metadata-7e1f9cb1/verify.log`, SHA-256
`e451b070e01bece451cdd4f936e529b713071836e1cce8ff56cccb0fbab7b30d`.
Le frontend a été compilé hors ligne sur macOS avec Node 25.6.1. Le
job Linux avec Node 24.22.2, l’archive Linux x86-64 et la publication
restent à qualifier pour ce gel.

**G12 — contrôle local du lot historique.** Le bloc local de vérification
du brouillon sur `6456e7cc` passe avec les octets du transfert
`1c9e8e01`. Le CLI macOS archivé `99cb885e` vérifie les membres des
quatre archives. Le bloc compare la licence, le BUILD-INFO, les
empreintes, le SBOM CycloneDX détaché et le SBOM embarqué. Les fichiers
et le reçu sont archivés dans `g12-bundle-1c9e8e01`. Reçu SHA-256
`4f8a8cc7fc7a5ee6d671acc955626e14e6c22c040aed503bd83513204f9a3da6`.
Aucun brouillon n’est créé. Le contrôle du lot de la candidate reste ouvert.

**G01 — harnais d’export avec un CLI installé.** Sur `c16ca486`, le
[témoin nominal](../../tests/runtime_user_journey.rs) passe sur Docker
Desktop ARM64 et Podman rootless avec le même CLI extrait de l’archive
macOS `99cb885e`. L’empreinte du CLI est vérifiée avant le prévol.
Le parcours confirme l’audit, les reprises et l’export en destination
neuve. Les volumes attribués aux recettes sont retirés et les deux
inventaires retrouvent leur état initial. Reçus de test
`g01-harness-macos-c16ca486/run.log` et
`g01-harness-podman-c16ca486/run.log`, SHA-256 respectifs
`d59636a9552c4d11cfbb0413ee6f1a3e10c772ddd5278cd378a3082667640266`
et `f1b96120b44724d43c1905a7c76bd0844356bcee1d844016e5b008aa5b3bb4e2`.
L’exécution du harnais avec l’archive Linux x86-64 reste à qualifier.

Le [workflow Linux x86-64](../../.github/workflows/g01-linux-archive-runtime.yaml)
et le [transfert d’archives G12](../../.github/workflows/g12-transfer.yaml)
sont des contrôles réutilisables lancés manuellement depuis `main`. Le
transfert construit les archives depuis un commit source exact, ancêtre de
`main`, puis revérifie chaque octet après un téléchargement indépendant et
publie un reçu `g12-transfer-receipt` (sommes, source, run, empreinte du
CLI Linux). Le workflow G01 accepte l’identifiant d’un run de transfert
réussi et le commit source ; il vérifie le chemin du workflow, lie
l’archive Linux et l’empreinte du CLI au reçu, puis exécute ce binaire
pour Docker rootful et Podman rootless avec le retour des inventaires de
conteneurs et volumes, le retrait de l’étiquette d’image QA et le relevé
des images de base ajoutées. La variante historique à reçus datés figés
(run `45344993418`, source `1c9e8e01`, intégrée depuis `5063391f`) est
remplacée : ses artefacts expirent après sept jours et son fichier de
transfert avait été retiré du dépôt. Les contrôles locaux de syntaxe YAML
et Bash passent sur la variante courante. Aucun job Linux de cette
variante n’a été exécuté ; les reçus datés du 24 novembre restent attachés
à leurs révisions. Le prévol Podman doit confirmer le mode rootless sur un
runner compatible avant tout lancement.

**G02 — montage racine observé dans le worker.** Avec le CLI macOS archivé
`99cb885e` sur Podman 6.1.4 rootless ARM64, la commande auditée
`findmnt --noheadings --output OPTIONS --target /` lit le jeton `ro` pour
la racine du worker strict, sans jeton `rw`. Le processus sort avec le
code 0, l’audit est valide, le quota est libéré et l’inventaire moteur
retrouve ses trois conteneurs et 26 volumes préexistants. Le témoin traite
le montage racine de ce worker, sans tentative d’écriture. La qualification
complète du confinement reste ouverte.
Reçu `g02-podman-findmnt-99cb885e.txt`, SHA-256
`d07bdd9ae43449212272f5ad7c62fa7b0cf6c3547bb7944904e72b19c11498d1`.

Le même CLI et la même image passent le témoin sous Docker Desktop 29.9.3
ARM64 avec l’exception rootful explicite. La commande auditée lit le jeton
`ro` sans `rw` pour `/`. Le gateway est fermé, le quota est nul
et les inventaires avant et après sont identiques (aucun conteneur, trois
volumes préexistants). Reçu `g02-docker-findmnt-99cb885e.txt`, SHA-256
`beffec4f888c2b9d6356da1bed16385673fbc473733f70069ea8821de8de4c39`.

Deux exécutions distinctes sur le même CLI et la même image lisent le
jeton `rw` sans `ro` pour `/workspace` sur Docker Desktop et Podman
rootless, sans écriture de sonde. Les audits sont valides, les quotas
sont libérés et les inventaires de chaque moteur retrouvent leur état
initial. Reçus `g02-docker-workspace-99cb885e.txt` et
`g02-podman-workspace-99cb885e.txt`, SHA-256 respectifs
`0e6a2d8e07fdeb556ae16bfb27cb8f6c6da7be5beac6f2654fce683e2ef13f69`
et `dc78dbc22b6b4178103bb0b6a8369c77e2a6617418bf9d730a42f980fd0ecbe0`.

Sur les deux moteurs, un worker rejoue la lecture auditée des fichiers
cgroup v2 et observe `memory.max=1073741824`, `pids.max=256` et
`cpu.max=200000 100000`. Les audits sont valides, les quotas reviennent
à zéro et les inventaires retrouvent leur état initial. Ces lectures
établissent les limites exposées au worker. Les effets à saturation
restent à qualifier. Reçus `g02-docker-cgroup-99cb885e.txt` et
`g02-podman-cgroup-99cb885e.txt`, SHA-256 respectifs
`0e8d57a5db996096552b5535c3f3589a57f6cd8d21dd4e51132c7b72e79d1e18`
et `ac11c2ccc1097d297a7021aa9f8b9040137f072ec91e8f80811e2a856c21a02c`.

Sur les mêmes deux moteurs et le même CLI, une commande auditée lit
`/proc/self/status` dans un worker strict sans réseau. Les quatre
valeurs UID et GID sont à 1000, les cinq masques de capacités sont nuls,
`NoNewPrivs=1` et seccomp est en mode filtre (`Seccomp=2`). Les audits
sont valides et les inventaires reviennent à leur état initial. Reçus
`g02-docker-proc-99cb885e.txt` et `g02-podman-proc-99cb885e.txt`, SHA-256
respectifs `51c458b1efe32d2856baafb41cc13d0a8ec381900ddd966b6bb3a4b51ba6aaed`
et `b9a52f4baf2547ff048dd5d12bf513733e208803ddb36739f4156d3f5aa5ff78`.

Une lecture auditée des tables réseau des workers en mode `none` sur
`99cb885e` observe zéro route IPv4 et zéro route IPv6 via une interface
autre que loopback sur les deux moteurs. Le premier oracle Docker exigeait
aussi l’absence d’autres interfaces et a échoué sur neuf interfaces de
tunnel. La relecture hors ligne de la même sortie confirme le résultat
sur les routes et conserve l’échec initial. Le témoin Podman ne voit que
loopback. Aucun trafic émis. Audits valides, quotas libérés et inventaires
inchangés. Reçus de relecture `g02-docker-netnone-route-recheck-99cb885e.txt`
et `g02-podman-netnone-route-recheck-99cb885e.txt`, SHA-256 respectifs
`50cc7243f0164fa46fc82901bcb3fa3b649571f16aa46085d4b090a33ad009d0`
et `7a59d6ffdbc0434b4bf55efbe7f037885252a4f71e71fa288c9840f0fb292967`.

**G05 — ordre de décision et de connexion E2.** Sur `1c03e01f`, le
[témoin E2](../../src/broker/egress_owner/channel_tests.rs) passe 1/1
en 0,61 s avec le gateway Rust, SQLite et une destination TCP loopback.
Une seconde connexion SQLite en lecture seule voit la décision durable
pour la même tentative pendant que la réponse du gateway est retenue.
Le listener accepte zéro connexion avant la libération de la réponse,
puis une seule. Après jonction des tâches, l’observation est corrélée à
la décision et la clôture d’audit est acquittée sans perte. Le canal
utilise un duplex de recette. Le raccord E3 et les effets en worker
sur moteur restent ouverts. Reçu `g05-e2-1c03e01f.log`, SHA-256
`a917e619afbd7c54c9ebd3741d797ab7ddb35f6fe075282040165bc833b6ef8d`.

**G05 — Journal Chromium et reçus SQLite.** Sur `01bdcdc9`,
le [parcours egress owned](../../front/tests/browser_owned_snapshot.mjs)
passe sous Chromium en sandbox, avec le gateway Rust sur loopback.
Le Journal affiche le remplacement de politique et la demande de
révocation. Cinq réponses HTTP concordent avec cinq reçus SQLite.
Le navigateur ne constate aucune destination externe ni erreur de page.
Reçu privé `g05-browser-egress-01bdcdc9/summary.json`, SHA-256
`e0bba373d73ef18b73a936ccba4212b71f067cabedfbcde17ee0e18aa38e5452`.
L’application de la politique aux connexions d’un worker réel reste ouverte.

**G05 — décision durable sur le candidat intégré.** Sur `94cc224f`,
deux [tests SQLite](../../src/audit/egress_decisions_tests.rs) passent.
Ils vérifient la liaison de l’autorisation au worker en cours, la
relecture idempotente et la revue durable d’une destination inconnue
sans autorisation. Aucun socket n’est ouvert. Reçu
`g05-egress-decisions-94cc224f/test.log`, SHA-256
`2935609a0e8ae5e84402a5c03b7cb4b1a278f9f6c3c8120647d6cd4d455925bd`.
Le raccord au lancement et les effets sur moteur restent à qualifier.

**G06 — rejeu d’un reçu de rétention.** Sur `4c05dd6b`, les dix
[tests de rétention SQLite](../../tests/audit_retention.rs) passent. Le
témoin simule la perte du premier reçu après commit, ferme proprement
le Store, puis rejoue le même plan. Le résultat JSON est identique,
la tête reste inchangée et le registre ne contient qu’un segment.
Reçu privé `g06-retention-4c05dd6b/run.log`, SHA-256
`aa3dbaa5f73d8b2ccc0b292c5520b899780ff74a46217a7bb3a9302e74a1f051`.
Sur `362dc8e0`, les 11 tests passent. Le témoin supplémentaire
interrompt par SIGKILL le seul processus enfant après le commit du
Store. La réouverture retrouve le même reçu, une tête inchangée et
un seul segment. La chaîne de la base et de l’archive se vérifie.
Reçu `g06-retention-process-stop/run.log`, SHA-256
`b9e75a59ecc152400709e2a327f65655529c0afd4d67e9429ef78bbc57e1e715`.
L’interruption du CLI lors de la remise du reçu et les pannes physiques
restent à qualifier.

**G06/G08 — témoins de migration et de démarrage local (historique).** Le
harnais de migration historique (`tests/broker_registry_migration.rs`, retiré lors du retrait Legacy V1)
comparait deux bases SQLite v5 à capacité égale. Une place disponible de
plus permet la migration v6. Au seuil suivant, le refus d’audit laisse
la sauvegarde vérifiable et le schéma et la tête d’origine intacts.
Le [test de démarrage](../../tests/broker_registry_cli_config.rs) vérifie
la première ligne `Gateway`, les deux diagnostics d’audit et l’empreinte
de la politique workload résolue. Après arrêt du CLI, le schéma v5 et
la tête sont inchangés. Ces témoins de recette s’exécutent localement
sur des bases privées temporaires.

**G06 — refus d’une copie SQLite Store14.** Sur `fc8dba50`, le
[témoin CLI](../../tests/human_sources_bootstrap.rs) lit le tenant A avec
la base originale et ferme le gateway. Après une sauvegarde SQLite Online
Backup en destination neuve et substitution au chemin attendu, la même
commande refuse la copie d’identité physique différente. Les deux bases
et les fichiers d’activation surveillés restent intacts. Le test ciblé
passe en 8,86 s et deux régressions des fonctions communes passent. La remise
en service d’une copie restaurée reste ouverte. Reçu
`g06-store14-fc8dba50/store14.log`, SHA-256
`a24c79d8d9defcefc3020083075950404e2f5cc6c773298ec663d0395b723c30`.

**G07 — sélection et préparation hors ligne.** Sur `5063391f`, le
[prévol de recette](../../tests/e2e/test_run_provider_preflight.py) passe
13 tests dont 16 sous-cas du compagnon de diagnostic macOS installé
`99cb885e` (quatre couples client/mode, deux transports, référence
synthétique présente ou absente). Le
[test Rust de préparation](../../tests/provider_bootstrap.rs) passe 1/1
et couvre les huit plans, les répertoires privés et le choix exclusif du
mode d’authentification. Aucun fournisseur ou terminal réel n’est lancé.
Les connexions et conversations réelles restent à qualifier. Reçus
`g07-provider-preflight-5063391f.log` et `g07-bootstrap-5063391f.log`,
SHA-256 respectifs `bcaac8ceb80871fca69fc70b281a3d4c30319667a56d639388d5b4625d75a1e3`
et `3f39a706000723482cd4643197d5e23c660ed55b30ddf231b6a396063887e8cf`.

Le prochain témoin Codex API vise une soumission batch supervisée bornée.
Le résultat doit lier, pour la même tentative, l’autorisation durable,
l’admission, le démarrage inspecté, la décision réseau précédant la
connexion, puis le terminal et la libération du quota. La recette attend
le raccord du canal au superviseur et l’arbitrage E3 de G05. Le profil
réseau `none` et la médiation approuvée sont exigés sur le moteur choisi.
Ce témoin n’a pas été lancé sur `5a6cd5c3`.

**G07 — provenance et transport des moteurs de décision.** Sur
`6256c967`, les [tests backend](../../tests/jev_backends.rs) et
[diagnostics](../../tests/jev_diagnostics.rs) passent 11/11 en loopback.
Ils vérifient la provenance enregistrée dans l’audit, la limite au
point d’accès configuré en cas d’erreur et la distinction des phases
de transport observées. Reçu privé `g07-jev-6256c967/jev-tests.log`,
SHA-256 `b01cd6734309728966c3c5b2cde4c7599db85a540e0925636272c0f76ea098b0`.
Le 24 novembre, le CLI macOS ARM64 installé depuis l’archive
`e2796ac1` soumet une demande synthétique au service TypeSafe. Le modèle
demandé `jev-latest` répond avec `jev-1.14.0` et une décision `allow`.
L’événement SQLite correspond à la réponse et la chaîne est valide.
La recette s’arrête à la décision, sans lancement de worker. La
qualification de bout en bout reste ouverte.
[Reçu Jev TypeSafe](evidence/2026-11-24/g07-installed-macos-typesafe.json).

**G07 — Compose HTTP du moteur local.** Le 24 novembre, avec les mêmes
images épinglées sur Docker Desktop ARM64 et Podman rootless, le relais
Rust sur loopback restitue un avis Qwen `deny` et la décision effective
`deny`. La chaîne SQLite est vérifiée sur les deux moteurs. Les pics
cgroup atteignent respectivement 707 788 800 et 318 668 800 octets,
sans swap ni OOM, sous la même limite effective de 999 997 440 octets.
[Reçu Qwen](evidence/2026-11-24/g07-installed-macos-qwen.json).
Le corpus ciblé de quatre invocations bénignes admises par la politique
locale donne quatre avis `deny`. L’utilité de ce modèle sur ce corpus
et la qualification globale G07 restent ouvertes.

**G07 — Compose TLS du moteur local.** Le profil à volumes neufs
exerce un verdict Qwen sur Docker Desktop ARM64 et Podman rootless
avec validation HTTPS, décision effective et vérification SQLite.
Les deux overrides Podman alignent les consommateurs de volumes
avec le mappage du préparateur. Le binaire corrigé est aussi rejoué
sur Docker pour le provisionnement. [Reçus TLS](evidence/2026-11-24/g07-local-tls-volumes-health.json).
La preuve est locale et couvre une demande synthétique par moteur.

**G07 — moteur Rust déterministe sur Docker Desktop et Podman rootless.** Le CLI macOS
installé `7e1f9cb1` sélectionne `rust-rules` et audite l’autorisation
d’une invocation connue avant le terminal d’un worker strict sans
réseau. Le quota est libéré et les inventaires moteur sont restaurés.
Une invocation admise par la politique générale mais inconnue du
catalogue donne un avis `review` et un refus effectif audité. Le registre
reste vide, le quota nul et les inventaires inchangés.
Reçus privés `g07-rust-rules-runtime-7e1f9cb1` et
`g07-rust-rules-deny-7e1f9cb1`. La couverture du catalogue est bornée.
Sur Podman rootless, la même archive macOS atteste aussi le lien entre
la décision et le terminal du worker sans réseau, et le retour du quota
et des inventaires à leur état initial. Le volume de travail et le
marqueur d’autorité sont retirés après rapprochement des labels et de
la liaison locale. Reçu `g07-rust-rules-podman-7e1f9cb1/run.log`, SHA-256
`8a54781cfc2f1ff1dc43ebdd341d32d78747eb1c1de567cc8ce0f5e25e5ec3e0`.

**G08 — navigateur et workers Docker actifs.** Sur `dddc7613`, le
[parcours](../../tests/runtime_user_journey.rs) passe en 56,14 s sous
Docker Desktop ARM64 avec le dashboard Rust. Chromium rend deux lignes
pour A et une pour B. L’inspection après rendu confirme que les trois
conteneurs tournent avec le réseau coupé. Les deux déconnexions
navigateur, trois refus hors tenant et trois exports sont attestés.
Les inventaires moteur reviennent à leur état initial. Reçu
`g08-live-docker-dddc7613/run.log`, SHA-256
`0eb2da220c20d88ed7914d9d8b17fe39601b5655b2225e824cd509df7e316794`.
Le scénario utilise un moteur et un broker logique par tenant.

**G08 — réponses HTTP Rust et décodeurs frontend.** Sur `2a0d7054`,
le [conducteur](../../front/tests/run_rust_wire.mjs) passe 11 tests Rust
et 8 tests Node sur les réponses HTTP capturées, avec SQLite synthétique
sur loopback. Il couvre la fédération et la séparation des tenants, la
pagination de 120 workers synthétiques, les droits par ressource, un
registre vide lu avec succès, les contrats historiques du registre
et la pagination du Journal. Reçu privé `g08-wire-2a0d7054/wire.log`,
SHA-256 `8795ed222deeb1c544c8f17c3f96fa72c6105ee175f76e773d8f4a46b9adcc10`.
La composition navigateur avec plusieurs brokers réels reste à
qualifier. Des recettes distinctes traversent l’ingress Compose sur
Docker Desktop et Podman rootless après SIGKILL du gateway et
reprennent les deux événements attendus par moteur.
Les essais Docker Desktop et Podman rootless avec un lecteur SSE
suspendu mesurent une contre-pression TCP tout en préservant la
lecture indépendante et l’intégrité. Portée locale, un lecteur lent
par moteur. [Reçus Compose SSE](evidence/2026-11-24/g08-compose-sse-abrupt-cut.json).

**G08 — composition du registre.** Sur `26e19e84`, le
[test d’agrégation du gateway](../../tests/supervision_stack_api.rs) passe
1/1 en 21,09 s avec SQLite. Le parcours restitue les 120 lignes synthétiques
du tenant A sur plusieurs pages sans doublon, montre ses trois brokers
(`current`, `revoked`, `unseen`) et exclut les lignes de B. La couverture
reste `partial` et l’inventaire runtime `unknown`. Aucun broker ou worker
réel n’est lancé.
Reçu archivé `g08-aggregation-26e19e84.log`, SHA-256
`75b57c868e93320aa414f7fe355238aa434de494b4d886497e32a69a07b00e9f`.

Sur `07e13386`, le [test des deux brokers](../../tests/broker_presence_cli.rs)
confirme deux présences durables `current` dans une même lecture humaine
Rust pendant que les deux processus `broker serve` sont actifs. Il vérifie
leur sortie et la libération des verrous des gardiens. La suite de présence
passe 4/4 avec `TMPDIR=/private/tmp` sous macOS. Avec le répertoire macOS
par défaut, les trois cas préexistants échouent avant disponibilité. Les
workers ne sont pas lancés et l’inventaire runtime reste `unknown`.
L’agrégation de workers observés par plusieurs brokers reste à qualifier.
Reçu PASS `g08-presence-suite-short-tmp-07e13386.log`, SHA-256
`248531ff2f99a4b1803952a9d5773dde421f7cded7b684b01604b4e2e2180cef`.

Sur `987315fd`, le [témoin SSE TLS](../../tests/human_gateway_trust.rs)
utilise le gateway Rust local, une CA de recette explicitement approuvée
et un lecteur humain authentifié. Après une déconnexion, la reprise au
dernier curseur livre les deux événements attendus dans l’ordre. Le test
conserve le tampon pour détecter un doublon dans le même fragment et
vérifie la libération des deux corps SSE et l’arrêt du serveur TLS.
Sélecteur 1/1 et suite TLS 5/5. La preuve porte sur le gateway local.
L’ingress déployé et la pression réseau restent à qualifier. Reçu
`g08-sse-tls-987315fd/suite.log`, SHA-256
`83df2f8fa2b3859c054a1cbbca9872fa79395f28643afd33bca87dcd8a9db1f1`.

Sur `69fe6d28`, le même oracle passe avec une terminaison TLS de recette
devant le routeur ingress Rust et un amont gateway HTTP loopback. Le
lecteur reprend au dernier curseur, lit les deux événements dans l’ordre
et les deux listeners se ferment. Le témoin TLS direct passe sur le même
binaire. Le déploiement et la contre-pression restent à qualifier.
Reçu `g08-ingress-tls-sse-69fe6d28/ingress.log`, SHA-256
`0f92593ec3056a5184b93f1a88bb630f20a30bb030a4481d081e93ee17169ce6`.

Le frontend extrait de `9c2cfdc7` compile hors ligne sous Node 25.6.1.
Sa suite donne 363 PASS et 8 SKIP pour les captures Rust absentes.
Aucun nouveau parcours navigateur n’est exécuté. Reçu
`v1-front-9c2cfdc7/test.log`, SHA-256
`ad6cc4a816062d3fb26ed985dfd365b25bf55743ec31c4c232b4cb81ba59abe5`.

Compléments explicites du mainteneur,30octobre : G07 exige Codex CLI et Claude Code, chacun avec abonnement et clé API, sélection dynamique annoncée, aucun repli silencieux vers une API facturée et aucun cache OAuth extrait implicitement. G08 exige une vue Web unique de tous les agents/workers du tenant sur ses brokers/hôtes/runtimes, avec provenance, fraîcheur et états partiels ; pas un dashboard par worker. G04/G06/G10 couvrent les quotas et le comptage globaux du tenant. Pour G10, l’arbitrage du 24 novembre porte sur 100 réservations durables chez A et une recette sur moteur avec A1/A2 chez A et B1 chez B. Aucun de ces compléments n'est clôturé par sa seule inscription ou par le `.env` local créé.

Le gateway distingue désormais API TypeSafe, règles Rust et modèle local consultatif. Un premier essai historique Qwen 0,5B a renvoyé `allow` pour une suppression, ce qui maintient le candidat hors qualification pour autoriser une exécution. Le parcours actuel évalue un avis via Rust, maintient le veto impératif et permet une relecture durable après arrêt du modèle. Cette preuve couvre un gateway natif avec modèle Docker Desktop. Une seconde recette vérifie une décision Qwen avec gateway et relais TLS conteneurisés ainsi que son reçu et son export dans Chromium. Le corpus modèle, Podman, Kubernetes et le déploiement Compose complet relèvent de G04/G07/G10. [Essai historique](evidence/2026-10-30/local-judge/README.md) · [Essai intégré](evidence/2026-11-18/functional/qwen-local-gateway.json)

Compléments du 31 octobre : le [contrat canonique d'identité et de configuration](../sso.md) et les [vues selon les permissions](../ui.md#vues-utilisateur-et-administration-unifiée--cible-à-livrer) s'ajoutent aux critères ci-dessus. **À implémenter et qualifier**, sans modification des résultats historiques :

| Gates concernés | Preuves obligatoires supplémentaires |
|---|---|
| G04 | Identité locale nominative hors ligne ou OIDC public PKCE S256, mapping configurable des claims vérifiés, permissions et périmètres côté Rust, délégations sans élévation ; les anciennes clés ne prouvent pas l'identité humaine |
| G05/G07/G11 | Inférence interne avec URL/modèle/format exact/adaptation Claude, credential minimal et chaîne publique d'AC, TLS validé et réseau interne approuvé sans repli cloud ; combinaisons incompatibles explicitement refusées |
| G06/G07 | Causalité individuelle, couverture réelle d'observation, audit indépendant protégé, durable, vérifiable et exportable avec points de contrôle signés ; limites et pertes déclarées |
| G08 | Parcours Web/CLI et vues utilisateur/administration à 360° du seul périmètre autorisé, agrégation Rust et retrait des données après changement de droits/contexte |
| G09/G12 | Installation documentée depuis les Dockerfiles, construction/distribution des images par le client sans image publique obligatoire, profil Keycloak local opt-in à quatre comptes et procédure de raccordement entreprise ; parcours réel chronométré, sans garantie des cinq minutes |

Le produit doit qualifier son support SSO même si une installation le laisse désactivé. La [matrice de tests](TEST_STRATEGY.md#identité-individuelle-sso-et-découverte--à-qualifier) couvre les axes indépendants et leurs interactions critiques ; elle ne promet pas toutes les combinaisons. Cette mise à jour documentaire ne ferme aucun gate.

## Preuves datées de la candidate — 15 au 17 novembre 2026

Entrées conservées de la candidate V1 intégrée. L'état de qualification courant est celui du tableau ci-dessus ; ces entrées restent attachées à leurs gels, sources et environnements et ne le contredisent pas.

### 17 novembre — D7 : preuve logicielle supplémentaire

La [contribution D7](evidence/2026-11-17/d7-native-stop-owners/README.fr.md) intègre le code issu de `6a32771`, avec 16 tests lib ciblés PASS sur son gel et Clippy RC0 **non strict** (561 émissions). Elle ne clôture aucun gate : reprise froide/retirement, quota, STOP physique, Docker/Podman/Kubernetes et dimensionnement restent ouverts. Les résultats de sources antérieures restent séparés. **0/12 gates clos** ; aucune release qualifiée.

### 17 novembre — relevé runtime et finalisation tardive D1

[Douze cas logiciels ciblés](evidence/2026-11-17/runtime-observation-and-d1-late-finalizer/README.fr.md) passent sur le gel `c755fb52…db3b9`, dont quatre vrais CLI/Gateway/SQLite avec moteur Rust de fixture : terminal unique, faute Managed tardive et quota/instance conservés pour Created/Unknown. Le relevé facultatif est borné, sans attente dans STOP, et ne remplace pas l’audit durable. Le précédent FAIL de sonde reste historique ; la régression lit désormais la capture dans son véritable propriétaire d’erreur. Compilation des trois tests et six listes vérifiées ; Clippy toutes cibles de cette révision RC0 non strict, 528 émissions d’avertissement, 0 erreur ; 21 émissions supplémentaires restent suivies. Ni moteur réel, reprise froide, fournisseur, scénario A1/A2/B1 complet ni capacité 100 ne sont qualifiés. **0/12 gates clos**.

### 16 novembre — D1 : quatorze PASS logiciels, aucune qualification globale

Le [lot D1](evidence/2026-11-16/control-monitor-prestart-fix/README.md) corrige l’admission préstart au premier effet et conserve le propriétaire, les causes/captures et le terminal natif connu. **14 PASS** vérifient quatre vrais CLI ai-guard/Gateway/SQLite avec moteur Rust de fixture et dix unités/voisins Managed, PTY et deadline sur leur source exacte. La fenêtre post-ACK reste 60 s ; aucun réglage de sûreté n’a été réduit. Les deux fichiers D7 cfg(test) de la composition sont exclus du commit D1.

Clippy D1 toutes cibles sur la source composée `74d60de1…b7b` : **RC0 non strict, 507 émissions d’avertissement et 0 erreur**. Reçu `dc43ad33…0e0a2` ; gate strict ouvert. Faute tardive exacte jusqu’au Store/quota, vrai TTY interactif, abandon/reprise froide, Docker/Podman, fournisseurs et cluster restent non qualifiés. Le verdict primaire D1 n’est pas réécrit ; D7 reste ouvert : le premier setup avant oracle est préservé ; après correction de la seule configuration TMPDIR, cap2 PASS et cap1 RED au vrai oracle de couverture sont vérifiés, sans correctif produit D7 ni qualification runtime. **0/12 gates G01–G12 clos**, G09 conserve son FAIL ; aucune release ni qualification production n’est déduite de ces tests.

### 16 novembre — R2 runtime/Kubernetes : preuve logicielle ciblée, gates ouverts

La [composition publique R2](evidence/2026-11-16/runtime-kubernetes-batch-composition/README.md) passe format, Clippy toutes cibles **non strict (505 diagnostics d'avertissement)**, build et **26 cas exacts**, vérifiés sur ses sources et binaires propres. R1 et son Clippy FAIL restent historiques ; les PASS standalone ne sont pas transférés.

**0/12 gates G01–G12 clos ; aucune activation de production.** Aucun nouveau moteur, délai physique, Native17/S5, cluster ou capacité100 qualifié. MetadataFD reste FAIL avec quatre dépendants NOT_RUN ; l'audit D1 reste ouvert.

### 16 novembre — Native17 R6 reste non qualifié

Le contrôle R6 du démarrage configuré échoue ; la réussite du build ne qualifie pas le comportement et la rétention durable n’est pas établie. Aucun gate G01–G12 n’est clos (**0/12**). [Preuve R6 et périmètre](evidence/2026-11-16/startup-runtime-failures/README.md#native17-r6-one-configured-startup-oracle-remains-failing).


### 16 novembre — startup Native17 toujours non qualifié

La [preuve R11](evidence/2026-11-16/startup-runtime-failures/README.md#successors-r10-and-r11-software-results-remain-separate) ajoute 18 régressions réussies mais conserve un refus du démarrage configuré et six cas non exécutés. Les 13 cas DATA/FS ne qualifient pas la construction complète. Un nœud Kubernetes Ready ne qualifie pas les workers ni leurs frontières. **0/12 gates clos.**

### 16 novembre — contribution logicielle aux bornes HTTP

Le [lot des listeners](evidence/2026-11-16/http-listener-bounds/README.md) apporte 11 régressions réussies et ses guides EN/FR. G08 reste ouvert : seuils 128/15s non dimensionnés, streams HTTP/2 suivants et disponibilité déployée non qualifiés ; aucune clôture automatique des constats NV-07/V4. **0/12 gates clos.**

### 16 novembre — qualifications startup/runtime encore en échec

Le [lot de mesures](evidence/2026-11-16/startup-runtime-failures/README.md) laisse le démarrage Native17 et le cas Docker générique en échec. Le refus post-COMMIT et le délai d’arrêt exigent leurs corrections et régressions. Les observations positives de profil/nettoyage ne qualifient pas le cas complet ; export, recette A1/A2/B1 et autres moteurs restent ouverts. **0/12 gates clos.**

### 16 novembre — résilience locale du callback OIDC

Le [lot NV-09](evidence/2026-11-16/oidc-callback-correlation/README.md) vérifie corrélation, bornes et continuité d’une tentative CLI sur macOS. G04 et les autres gates restent ouverts : le SSO réel, Native17, les autres principals et plateformes ne sont pas qualifiés par ces 14 cas.

### 16 novembre — contribution logicielle aux contrôles runtime

Le [lot image locale](evidence/2026-11-16/runtime-local-image-policy/README.md) apporte des régressions du builder. Il ne qualifie pas le moteur, les sorties réseau ou la chaîne de livraison et ne clôture aucun gate G01–G12.

### 16 novembre — lot logiciel Kubernetes dédié intégré

Le [lot lifecycle/attach isolé](evidence/2026-11-16/kubernetes-dedicated-integration/README.md) passe son check toutes cibles et son build libtest, puis **17/17 tests logiciels exacts** sur `1d274954`. Après correction du formatage seul (`cb1ca7f`), le contrôle de format des 18 fichiers Rust et un nouveau check toutes cibles passent ; les 17 tests ne sont pas réexécutés. La revue indépendante ne signale aucun blocage confirmé dans ce périmètre pré-effet. Seuls les 21 chemins dédiés sont repris, avec la garde canonique de replay conservée. Native17/S5, le vrai cluster et la qualification complète restent ouverts : **0/12 gates clos**.

### 16 novembre — tests natifs exécutés et raccords en correction

Le [build natif macOS R16](evidence/2026-11-16/session-control/TARGETED_NATIVE_BUILD_R14_R16.md#native-macos-r16-successor--actually-executed) réussit, puis les 12 tests ciblés donnent **9 diagnostics PASS et 3 sauvegardes FAIL**, sans timeout ni relance. Les trois refus surviennent avant l’oracle de sauvegarde : `human_authority_epoch_expired` au démarrage ; leur cause reste à corriger ou expliquer. La composition suivante Config/E2, revue puis appliquée localement, échoue à son check toutes cibles avec **40 erreurs de compilation** ; ses 55 nouveaux tests sont NOT_RUN. Les preuves restent liées à chaque source. **0/12 gates clos ; aucun pourcentage fonctionnel fiable.**

### 16 novembre — compilation native R13

La [compilation R13](evidence/2026-11-15/session-control/COMPOSED_FULL_NATIVE_CHECK_R9.md#r11r13-successor-checks-2026-11-1516) est **PASS** sur son gel exact, avec 2 065 avertissements. Les tests de comportement, parcours sessions, OIDC/configuration/reprise, runtime et fournisseurs restent à prouver. Cette étape ne ferme aucun gate : **0/12 G01–G12 clos**.

### 15 novembre — compilation du successeur natif R10

Le [successeur corrigé R10](evidence/2026-11-15/session-control/COMPOSED_FULL_NATIVE_CHECK_R9.md#r10-successor-check-2026-11-15), 3 307 fichiers, a subi un nouveau check toutes cibles : **FAIL, RC 101, 7 erreurs codées**, 2 notes de résumé sans code et 60 avertissements. Une seule invocation Cargo a été exécutée ; aucun test. Collecte, gardes, source/cache et fermeture du CID exact sont vérifiées, sans hausse des compteurs OOM.

La compilation reste **FAIL** sur le seul gel `1c75fb67…`. Les postchecks et la fermeture réussis qualifient la collecte de cette campagne, sans clôturer une exigence produit. Les tests, le formatage, Clippy, les parcours natifs, la reprise et les moteurs/fournisseurs réels restent non qualifiés par R10. **0/12 gates G01–G12 clos** ; aucun pourcentage global et aucune qualification production n’en découlent.

### 15 novembre — compilation du noyau natif complet R9

Le [gel complet réellement appliqué R9](evidence/2026-11-15/session-control/COMPOSED_FULL_NATIVE_CHECK_R9.md), 3 291 fichiers, a été compilé une fois : **FAIL, RC 101, 64 erreurs codées**, 2 résumés distincts et 62 avertissements. Il expose des dépendances et raccords encore incomplets, sur un périmètre plus large que R3. Collecte, source/cache et fermeture sont vérifiées, sans OOM observée. Aucun test exécuté par cette campagne.

Trois lots corrigent séparément configuration, runtime/conversation et audit. Le correctif relu des trois agrégations d’authentification est appliqué après le gel R9, avec échéance inchangée et propriétaires retenus ; sa compilation et ses quatre régressions restent NOT_RUN. Les parcours natifs, OIDC, reprise réseau et configuration restent à terminer et qualifier. **0/12 gates production clos** ; pas de pourcentage fonctionnel fiable.

### 15 novembre — preuves ciblées et intégration native en cours

Le [frontend natif de nouvelle autorisation](evidence/2026-11-15/session-control/FRONTEND_NATIVE17_QA_R1.md) a réellement passé 7 nouvelles régressions et 46 canaris : **53 PASS, 0 FAIL**, build TypeScript/Vite PASS. Navigateur et parcours gateway/broker/fournisseur restent NOT_RUN pour ce delta.

Deux contrôles Rust distincts restent **FAIL** : le [baseline réparé R2](evidence/2026-11-15/session-control/COMPOSED_BASELINE_CHECK_R2.md), avec 4 erreurs codées, et le [candidat courant R3](evidence/2026-11-15/session-control/COMPOSED_LIVE_CHECK_R3.md), avec 11 erreurs de raccordement sur un périmètre plus large. Les correctifs de tailles/financement et d’API sont relus et appliqués après ce dernier gel, sans crédit de recompilation. Collecte, source/cache et fermeture des QA sont vérifiées ; aucune OOM observée lors de ces deux checks.

Le [lot Kubernetes lifecycle/attach](evidence/2026-11-15/session-control/KUBERNETES_LIFECYCLE_QA_R4_R5.md) a réellement passé son check toutes cibles et 16 de ses 17 cas logiciels sur le premier gel ; le cas restant échouait dans sa fixture. Après correction de cette seule fixture, le retest ciblé du successeur passe **2/2**, dont un canari inter-tenant. Les 16 PASS historiques ne sont pas transférés comme une suite réexécutée. Formatage et Clippy restent NOT_RUN, ainsi que tout essai cluster. Le noyau natif, le contrôle réseau et les parcours de session restent à composer puis vérifier. La révocation du sender après autorisation avant émission reste un écart explicite du contrat. **0/12 gates production clos** ; aucun pourcentage fonctionnel fiable n’est établi. Ce commit documentaire ne qualifie ni les candidats privés ni la branche publiée.

Fédération C3 composée du 14 novembre : 44 parents logiciels uniques PASS sur
`f117ceae016049b7274708197c3702218148e56b`, compilation fraîche, 14 listes
réelles et check toutes cibles RC0. Rotation/réconciliation, floors/journal
partagés, proxy/routes, page humaine Store14 réellement auditée avec refus,
canaris legacy et neuf B9 chauds sont testés dans ce seul run.
[Preuve bornée et historiques](evidence/2026-11-14/federation-composition/README.md).
Les 2876 sources restent exactes après run ; fixtures, OOM0, fermeture du CID
exact et flush séparé sont vérifiés. 50 postimages de format lié (49 historiques + 1 fixture)
et helper check courant ; 34/168 warnings lib/check conservés, Clippy strict
NOT_RUN. R1 compile 101/E0308 et R2 9 PASS/2 FAIL/33 NOT_RUN restent inchangés.
Le positif humain ne qualifie pas Store15/16. D5/fencing global, reprise froide,
Source16/E2 distinct, multi-hôtes, réseau et workers/moteurs/fournisseurs/cluster
réels, navigateur, capacité 100 et suite complète restent hors preuve.
Aucune nouvelle UI ou version 0.0.1 qualifiée ; `f117` reste le gel 0.1.0 testé.
G09 demeure FAIL ; aucun gate G01–G12 n'est clos (0/12).

Broker Submitted/Pending du 14 novembre : neuf parents logiciels uniques PASS
sur `a4340c4f`, format courant des trois sources, compilation et check toutes
cibles RC0, 169 avertissements hors des trois fichiers modifiés. Source après
exécution, fixtures, fermeture exacte/OOM0 et flush Root vérifiés ;
[preuve bornée](evidence/2026-11-14/broker-submitted-pending/README.md).
L'original retenu converge de Pending+Q vers Final puis retrait local sans
nouveau start/claim ni retransmission de RetireUnused. Le RED initial,
l'abort134 de R1 et la sonde de pile restent
leurs résultats datés ; la variation test-only qui rétablit le canari ne
démontre pas une correction de pile du produit. Clippy strict, Unsubmitted
audité, reprise froide complète, D5/fencing, familles namespace/restauration
et NativeResume, moteurs et capacité100 restent ouverts. Aucun terminal
worker ou quota libéré n'en découle ; G09 FAIL, 0/12 gates globaux clos.

Diagnostic opérateur E du 12 novembre : neuf parités binaires et 85 cas CLI
normaux PASS sur le gel composé `c2b907a8…`, check toutes cibles RC 0,
export vivant exact et fermeture RC 0/OOM 0. L’exporteur manuel ignoré reste
`NOT_RUN` dans cette campagne ; sa régénération séparée et la promotion des
neuf exemples ont leurs propres preuves. [Sources et limites](evidence/2026-11-12/operator-diagnostics/README.md).
Ce diagnostic passif, avec découverte OIDC explicitement demandée testée sur
loopback seulement, améliore les procédures opérateur sans qualifier leur
exécution réelle : moteurs, fournisseurs, IdP réel, macOS natif, image/release,
Clippy strict et suite complète restent hors de ce lot. Aucun gate G01–G12
fermé ; G09 conserve son FAIL et G12 reste BLOCKED.

Récupération centrale S2 du 9 novembre : 50 parents ciblés PASS sur leurs deux
gels et check toutes cibles RC0, revues traitées et sources composées vérifiées.
[Preuves et limites](evidence/2026-11-08/gateway-session-recovery/README.md#targeted-green-and-integration).
Ce raccord avant effet n'active ni Pod, bootstrap, worker, transport ou reprise
physique. Warnings/Clippy, D5, moteurs et autres qualifications restent ouverts.
G09 FAIL, aucun des 12 gates globaux fermé.

Profil descriptif Kubernetes V2 du8novembre : `c4d0cd6` composé dans `9af5e99`,
onze fonctions et check toutes cibles PASS sur k2, revue traitée.
[Preuves et portée](evidence/2026-11-08/kubernetes-session-profile-v2/README.md).
Activation, bootstrap, identité/stockage réels, lifecycle et Clippy k2 restent
ouverts ; aucun gate global fermé, G09 FAIL. Le RED préclaim98 a aussi révélé
une libération de lease avant la fin de l'audit : correctif et GREEN requis.

Réserve d'audit du7novembre : `1bb3bba` composé dans `d550c34`,19 fonctions
uniques et toutes cibles vérifiées, revue indépendante. [Preuves](evidence/2026-11-07/d5-control-audit-reserve/README.md).
Clippy strict est désormais exécuté : **FAIL89 diagnostics**, sans analyse
réussie des cibles suivantes ou suppression de lint. G12 demeure ouvert.
Les diagnostics V1/V2 et les deux consumers D5 passent dans une composition
séparée, mais Export n'a pas encore atteint son oracle. Owner/exec du relais
restent des composants privés à raccorder ; aucun transport runtime qualifié.
G09 FAIL,0/12 gates globaux clos.

Export du 7 novembre : filtrage renforcé, modes observés et compatibilité fermée V1
intégrés après RED et revue. 49 fonctions ciblées passent sur leurs gels et toutes
cibles du gel 03 compilent ; [preuves](evidence/2026-11-07/workspace-export/README.md).
Le harnais de reprise corrigé ne change aucun délai produit. APFS, moteurs réels,
migration de processus et pannes physiques restent NOT_RUN dans ce lot. Le contenu
exporté reste non fiable et les avertissements/Clippy ouverts. G09 FAIL, 0/12 gates clos.

Reprise FD du6novembre : dix fonctions Store ciblées, compilation et revues
passent ; [preuves](evidence/2026-11-06/store-resource-recovery/README.md).
Ce résultat ne qualifie ni disponibilité TCP sous pression, ni workers/moteurs,
ni autres plateformes. G06/G08 restent ouverts, G09 FAIL,0/12 gates clos.

Reprise de présence du6novembre : même acteur/Pending après panne temporaire,
dix-sept fonctions et check lot/composition toutes cibles PASS, revue traitée.
[Preuves](evidence/2026-11-06/presence-recovery/README.md). Cette disponibilité
de déclaration ne qualifie ni fédération physique, worker, runtime ou fencing.
Observation de coût ignorée NOT_RUN, G12 warnings/Clippy ouverts ; G09 FAIL,
0/12 gates globaux clos.

Confiance gateway du CLI humain du6novembre : option CA publique explicite,
snapshot local/OIDC immuable, reprise export liée au bundle, dix fonctions
ciblées et check toutes cibles PASS, revue traitée. Les
[preuves](evidence/2026-11-06/human-gateway-trust/README.md) restent logicielles
sur TLS/SQLite locaux. Aucune qualification G08/G11 d'IdP réel, navigateur,
PKI entreprise ou transport multi-hôtes ; G12 conserve avertissements et
Clippy absent, G09 FAIL et0/12 gates globaux clos.

Confirmation de quarantaine du 6 novembre : seize fonctions ciblées PASS sur
leurs gels, vraie boucle service, revue indépendante traitée et check toutes
cibles RC0,118 avertissements lib/3 lib-test. [Preuves](VALIDATION.md#6-novembre--confirmation-de-quarantaine-sans-republication).
Le refus d'une publication non scellée reste fermé ; la fin d'une pagination
n'empêche plus les autres profils d'avancer. Aucun nouveau droit d'exécution,
checkpoint publié, HTTP ou arrêt runtime n'est déduit d'une confirmation.
Perte de processus, reprise froide complète, D5/fencing et moteurs restent
ouverts ; G09 FAIL, aucun gate global clos.

Registre workers humain du 6 novembre : permission explicite, migration9→10,
projection/audit/curseurs et vue administrative intégrés. Quarante-cinq fonctions
Rust et quarante-six Node uniques PASS sur leurs gels, tsc et check de composition
RC0, revue indépendante traitée. [Preuves](VALIDATION.md#6-novembre--registre-workers-humain).
Le navigateur/build frontend complet restent BLOCKED ; aucune permission ou
preuve de transport distant, propriété personnelle, capacité100 ou moteur réel
n'est déduite. Attribution initiateur/délégation et parcours cloud complet restent
ouverts. G09 FAIL, aucun gate global clos.

Propriétaires Full du 6 novembre : quatre parents Full et cinq canaris Cold
PASS, compilation toutes cibles RC0 et revue indépendante traitée. Le refus de
capacité précède les mutations/ACK ; les futurs acceptés restent possédés pendant
l'arrêt normal. [Preuves](VALIDATION.md#6-novembre--propriétaires-full-et-admission-avant-ack).
Aucune borne maximale d'arrêt, observation terminale runtime, mort de processus,
reprise froide ou garantie D5/fencing n'en découle. La qualification des moteurs
réels reste obligatoire ; G09 FAIL, aucun gate global clos.

Projection centrale du 6 novembre :4 parents Rust (dont vrai worker refusé),
wire Rust→TS,24 fonctions Node et tsc PASS ; revue traitée, check toutes cibles
RC0 après augmentation du budget mémoire de la QA. Les PASS ne qualifient pas
la connexion multi-hôtes, le navigateur ni la vue SSO humaine.
[Preuves et limites](VALIDATION.md#6-novembre--projection-fédérée-du-registre).
P1 obligatoire supplémentaire : contrôle des destinations réseau depuis le
périmètre Rust de confiance, révocation et audit avant connexion, avec
qualifications Docker/Podman/Kubernetes et couverture G05/G07/G11. Ce contrôle
n'est pas livré par bridge, une variable proxy ou la seule politique Jev.
G09 FAIL,0/12 gates clos.

Prérequis Kubernetes du 6 novembre : CLI opt-in, avis SSAR bornés et refus des
namespaces non actifs raccordés au préflight/CREATE retenu. Vingt-deux fonctions
ciblées PASS, reprise du parent d'oracles corrigés PASS, revue source et check
toutes cibles. [Périmètre et preuves](VALIDATION.md#6-novembre--prérequis-kubernetes-explicites).
Ni SSAR ni peer TLS ne qualifient le cluster Docker Desktop, les sessions ou
le confinement. Sessions V2, permissions effectives et stockage exclusif
restent ouverts ; G09 FAIL,0/12 gates clos.

Drainage des owners d'audit du 6 novembre : six fonctions ciblées PASS,
compilation toutes cibles RC0 et revue indépendante traitée. Cette preuve
sur le même helper d'arrêt que serve ne qualifie ni SIGTERM/processus, ni
runtime réel, ni le drainage des exécutions Full. [Résultats](VALIDATION.md#6-novembre--drainage-des-propriétaires-daudit).
Sortie de quarantaine, D5/fencing et qualifications réelles restent ouverts.
G09 FAIL,0/12 gates globaux clos ; Clippy absent et avertissements inchangés.

Raccord du propriétaire authentifié du 6 novembre : deux parents finaux PASS,
compilation toutes cibles RC0 et revue indépendante traitée. Vraie boucle et
ACK partiel sont vérifiés avec HTTP/SQLite et moteur de seed synthétique.
118 avertissements bibliothèque/3 lib-test et Clippy absent restent ouverts.
[Preuves](VALIDATION.md#6-novembre--propriétaire-authentifié-et-boucle-audit-restreinte).
Le drainage ciblé figure ci-dessus ; sortie de quarantaine, D5/fencing et qualifications réelles
restent ouverts. G09 FAIL,0/12 gates globaux clos.

ACK retenu Stops du 6 novembre : 12 parents métadonnées et 5 acteur PASS,
compilation composée toutes cibles RC0, revue indépendante traitée. Les erreurs
de harnais ne sont pas créditées au comportement. Client/ServiceCold ont depuis
le raccord ciblé ci-dessus ; sortie de quarantaine et qualifications restent
ouvertes ; réserve logique sans
garantie physique. [Preuves](VALIDATION.md#6-novembre--ack-retenu-composé-au-writer-stops).
162 avertissements bibliothèque/6 lib-test et Clippy absent restent ouverts.
G09 FAIL, 0/12 gates globaux clos ; aucune qualification de release.

Contrôle des faits terminaux du 5 novembre : parent ciblé PASS après RED et
trois contre-exemples de revue corrigés, compilation toutes cibles RC0 et revue
traitée. Contrôle pur descriptif, sans identité ni droit d'ACK ; ServiceCold et
fencing ouverts. [Preuves](VALIDATION.md#5-novembre--cohérence-pure-des-faits-terminaux-retenus).
181 avertissements bibliothèque/8 lib-test et Clippy absent restent ouverts ;
G09 FAIL, 0/12 gates globaux clos, aucune qualification runtime nouvelle.

Préparation de capacité d'audit du 5 novembre : 7 parents ciblés PASS et compilation
toutes cibles RC0, revue indépendante sans blocage dans ce périmètre. Réserve
logique seulement ; writer/identité/terminal/ACK et boucle froide à composer.
Les 170 avertissements bibliothèque et 5 lib-test restent ouverts, Clippy absent.
[Preuves](VALIDATION.md#5-novembre--capacité-logique-de-laudit-v4-retenu).
G09 FAIL, 0/12 gates globaux clos ; aucune qualification runtime supplémentaire.

Admissions du writer du5novembre :8parents ciblés PASS, compilation toutes
cibles RC0, revue indépendante traitée ;139avertissements bibliothèque/3lib-test
restent ouverts. La réserve de queue n'est pas une réserve durable ni une
reprise froide. [Preuves](VALIDATION.md#5-novembre--admissions-raii-et-réservation-de-queue-du-writer).
G09 FAIL, aucun gate global clos ; aucun runtime supplémentaire qualifié.

Port HTTP d'audit retenu du5novembre :3nouveaux parents et1canari existant
PASS après RED, compilation toutes cibles RC0, revue indépendante traitée.
Les133avertissements bibliothèque/3lib-test et Clippy absent restent ouverts.
Ce port descriptif et son reçu exact ne sont pas encore composés au writer ;
la boucle froide reproduit toujours l'absence de publication de2événementsV4.
[Preuves et limites](VALIDATION.md#5-novembre--port-http-exact-de-laudit-retenu).
Aucun gate global clos ; G09 reste FAIL, aucun runtime ou cluster qualifié.

Raccord broker HTTP Kubernetes du5novembre :17fonctions ciblées uniques PASS
sur leurs gels, ACK live privé, journal borné et reprise exacte après perte
de lecture de réponse centrale. La vue workers distingue aussi les autorités
de lancement/inspection,15fonctions Node/API et contrôle TypeScript PASS.
[Preuves et limites](VALIDATION.md) ; ces lots ne ferment aucun gate global.
Le peer Kubernetes reste déclaré, activation/session de production fermées,
reprise froide/fencing, relais runtime et vraie fédération multi-hôtes ouverts.
Compilation composée toutes cibles PASS,115warnings bibliothèque et3lib-test,
garde sans avertissement non satisfaite ; Clippy Linux BLOCKED (composant absent).
G09 reste FAIL,0/12 gates globaux clos ; aucune qualification de release.

Réconciliation après annulation, 5 novembre : quatre parents fonctionnels
et deux canaris PASS, compilation toutes cibles et format ciblé PASS, revue
indépendante traitée. Le terminal retenu et sa publication convergent sans
nouveau start ; [preuves et limites](VALIDATION.md#5-novembre--réconciliation-logicielle-après-annulation).
La fixture métier choisit 60 s ; la fiabilité du Writer produit à 10 s reste
ouverte. Ni reprise froide, D5/fencing, runtime réel ou capacité qualifiés.
G09 reste FAIL, 0/12 gates clos ; Clippy Linux BLOCKED.

Grants broker depuis le CLI,4novembre : préparation/rejeu durable, contrôle
de périmètre, CAS, révocation et normalisation des reçus ; 11 fonctions
ciblées uniques, format et compilation toutes cibles PASS, revue traitée.
[Preuves et limites](VALIDATION.md#4-novembre--grants-broker-durables-depuis-le-cli).
Cela complète un parcours opérateur du registre, sans qualifier la fédération
multi-hôtes, le transport worker, Kubernetes ou les pannes réelles.
G09 reste FAIL,0/12 gates clos ; Clippy Linux BLOCKED.

Diagnostic broker du 4 novembre : journal requis absent distingué d'une
entrée invalide, sans création en récupération ; sept fonctions ciblées et
compilation toutes cibles PASS après RED, revue indépendante et guides EN/FR.
[Preuves et limites](VALIDATION.md#4-novembre--journal-requis-absent-et-diagnostic-de-récupération).
Ce résultat logiciel ne qualifie ni restauration, ni réactivation, ni runtime.
G09 reste FAIL, 0/12 gates globaux clos ; Clippy Linux BLOCKED.

Coût publisher du4novembre : compteur d'ancêtres corrigé après RED, sept
parents ciblés uniques PASS sur les gels reliés et all-targets final PASS.
Le getter non autorisant évite un scan ; les contrôles avant effet restent
complets. À N32,262→198 sync fichiers et831→634 sync répertoires observés
sur tmpfs, sans qualification de latence physique, rétention soutenue ou
capacité100. [Preuves](VALIDATION.md#4-novembre--compteurs-de-durabilité-et-snapshot-du-publisher).
G09 FAIL,0/12 gates clos ; aucun résultat runtime nouveau.

Publisher du4novembre :21 fonctions uniques ciblées PASS sur les gels
reliés (19bibliothèque,2vraies CLI), puis compilation composée PASS.
Les défauts de reprise/capacité/historique trouvés
en revue ont leurs RED et corrections. Au gel initial, l'historique était relu/synchronisé
quatre fois par cycle ; durée soutenue, rétention et effet runtime ne sont
pas qualifiés. [Preuves](VALIDATION.md#4-novembre--présence-émise-par-le-service-broker).
G09 FAIL,0/12 gates globaux clos.

Complément Broker du4novembre : portée de la même preuve serveur, transaction
unique et refus de réponse contenant un secret intégrés en87e902d ; six
fonctions ciblées et all-targets PASS, revue traitée. Le profil Kubernetes
local de lecture est provisionné avec sept décisions RBAC opérateur vérifiées,
sans Pod/token ni sonde produit. Longue durée du publisher, fédération, runtime, Clippy
et qualifications restantes conservent leurs écarts ; aucun gate clos.

Complément CLI workload du4novembre : préparation/clé privées et reprise
exacte via les API existantes,17fonctions ciblées uniques PASS, all-targets
et release PASS, revue source traitée, guides/exemples EN/FR.
L'état courant reste inconnu après un reçu historique ; aucune activation
ou transmission de clé n'est implicite. Les Store/TLS et sujets Worker
sont vérifiés dans des fixtures logicielles, sans worker réel. Clippy Linux
est BLOCKED, fautes physiques/publication et transport/handoff/fédération
restent ouverts. [Preuves](VALIDATION.md#4-novembre--cli-durable-des-identités-techniques).
G09 FAIL,0/12 gates globaux clos ; aucune qualification de release.

Mise à jour de la branche de validation au4novembre : l'inventaire STOP du
broker et le préflight Kubernetes audité sont intégrés, avec48fonctions
uniques ciblées PASS sur leurs gels et compilation composée96bf8ed PASS.
Le préflight inclut un POST dry-run autorisé/audité, sans lancement de pod ;
il ne se limite plus au diagnostic GET. La qualification du cluster Desktop,
les dix écarts d'admission et la reprise de vrais workers restent ouverts.
[Preuves et périmètres](VALIDATION.md#4-novembre--préflight-kubernetes-audité).

Le CLI réel avec Keycloak local a atteint login/PKCE, identité/contexte et
lecture autorisée au gel F ; son logout restait non qualifié. Le gel G refuse
plus tôt un cookie dans le harnais ; son résultat ne remplace pas F. Une
compatibilité de cookie quoté est reproduite puis corrigée hors ligne et
le raccord d'accusé de déconnexion passe27tests ciblés, avec profils/guides
EN/FR relus, trois profils validés et compilation composée PASS. Le setup
stdin passe ; son chemin fichier échoue sans cause établie. Aucun nouveau
fait IdP n'est déduit de ces contrôles logiciels. Séparément, la recette H
passe sur le vrai Keycloak local : connexion, lectures, refresh/rotation,
logout et audits durables,13phases après17tests du harnais. Le périmètre
LinuxARM64 isolé ne qualifie pas Web composé/macOS/TTY/entreprise ou runtime.
[Preuve réelle et limites](VALIDATION.md#4-novembre--sso-cli-réel-renouvellement-et-déconnexion).
Les paragraphes suivants conservent leurs résultats historiques ; ils ne
redéfinissent pas ces portées. G09 FAIL,0/12 gates globaux clos.

Le 4 novembre, le [backend workload/registre/relais](VALIDATION.md#4-novembre--backend-workload-registre-et-relais-intégré)
est intégré après86tests ciblés, revues et compilation composée sans
avertissement. Migrations, autorisation, budgets et échanges HTTP/SQLite
ont leurs preuves logicielles ; au gel correspondant, le [diagnostic Kubernetes](../setup/kubernetes/README.fr.md)
restait en lecture seule. Aucun transport worker, fédération ou confinement
runtime n'est qualifié par ces résultats. G09 FAIL,0/12 gates globaux clos.
La commande `kubernetes doctor` est désormais raccordée :
[quatre tests CLI/TLS ciblés, all-targets et revue PASS](VALIDATION.md#4-novembre--commande-cli-de-diagnostic-kubernetes).
Ce résultat n'ajoute aucune admission ni qualification de cluster.

Mise à jour du4novembre : la composition humaine9ee05cc conserve les preuves
logicielles ciblées, sans build/navigateur/Clippy qualifiés. Le DNS hôte
`keycloak.ai-guard.test` est résolu depuis le2novembre et revalidé en lecture
seule ; les mentions `BLOCKED DNS hôte/admin` des gels ci-dessous restent
historiques. Le CLI natif macOS n'est toujours pas qualifié. Un essai CLI
Linux avec Keycloak temporaire était alors préparé, **NOT_RUN** ; ni l'ancien Web,
ni l'inventaire d'images ne le remplacent. [État et prérequis actuels](VALIDATION.md#4-novembre--composition-conservée-et-prérequis-sso-cli).

Préparateur SSO intégré par `586c17e` : configuration Rust hors ligne, reprise durable, profils locaux et guides EN/FR. [Validation ciblée](VALIDATION.md#2-novembre--préparateur-sso-privé-et-profils-de-lancement) et revues passent dans leurs portées documentées. Après les échecs Web historiques, [image 72bfb911 depuis 96fe9be et recettes Keycloak réelles](VALIDATION.md#2-novembre--sso-web-réel-sur-la-page-de-fin-corrigée) : build/rollout RC0 sans réinitialiser le volume, user-1 PASS 7/7/RC0, user-2 PASS 8/8 dans la première recette de rôles, puis admin PASS 13/13/RC0 sur la même image ; connexion, lecture autorisée et logout prouvés pour les trois comptes. Les trois échecs administratifs antérieurs restent FAIL ; seul le prédicat impossible de la troisième capture est démontré/corrigé dans le harness privé. DNS limité au navigateur dédié, CLI natif BLOCKED DNS hôte/admin ; refus adverses de permissions, refresh/révocation, délégation et qualification SSO globale ouverts. G09 FAIL, 0/12 gates clos. Les paragraphes suivants conservent les gels précédents.

Dernier essai G09 sur d6cb136 : [FAIL avant claim](VALIDATION.md#2-novembre--g09-release-courant-refus-avant-claim), worker Created, Arm5s expirée avant première vérification Ready. Aucun Running ni SIGKILL au point prévu ; effet d'arrêt autonome NOT_RUN, pas de fail-open démontré. Release courante et preuves conservées, instrumentation du chemin d'armement prioritaire. Aucun gate clos par cette nouvelle tentative.

État logiciel SSO consigné dans d6cb136, le2novembre : les24tests CLI SSO passent ensemble après corrections d'admission/rotation et de préparation des fixtures ; revues de ces correctifs traitées, fmt et Clippy strict finaux PASS. Le test transport exact passe après correction de sa fixture, sans rejeu de la suite entière ; les autres résultats restent attachés à leurs gels. Image worker générique Docker construite/inspectée, aucun worker lancé par ce build. Qualification réelle SSO/runtime encore ouverte ; aucun gate global clos. [Chronologie](VALIDATION.md#2-novembre--composition-sso-résultats-comportementaux-et-revues).

Autres preuves du2novembre : la [recette humaine réelle Docker API/CLI A/B](VALIDATION.md#2-novembre--recette-humaine-réelle-docker-apicli-ab) passe sur l'image7afdd43, avec migrations sauvegardées3→4→5, permissions/contenu/export, restart et révocation hors ligne. Navigateur NOT_RUN, aucun worker lancé. Les cibles humain14, audit24, gateway3+7 de la [composition OIDC candidate](VALIDATION.md#2-novembre--composition-sso-résultats-comportementaux-et-revues) restent PASS sur leurs gels. Les résultats intermédiaires transport15/16 et CLI19/21 sont historiques : leurs défauts connus sont corrigés et vérifiés dans la portée finale ci-dessus. Keycloak réel, bootstrap, délégation et fédération restent non qualifiés ; les travaux SSO/setup du worktree distinct ne sont pas intégrés à ce gel. Les mentions historiques « absent » ci-dessous portent sur leurs gels datés. G09 demeure FAIL,0/12 gates globaux clos.

Historique du1er novembre : [accès humain local, API/CLI et dashboard](VALIDATION.md#1er-novembre--accès-humain-local-apicli-et-dashboard) vérifiés dans les gels logiciels ciblés, migrations/audit/permissions et revues traitées. À ce gel, nouvelle image/parcours humain réel, OIDC/PKCE et délégation restent ouverts ; la recette humaine du2novembre ci-dessus apporte depuis une preuve supplémentaire, sans fermer G04 ou G08. Le trajet HTTPS du modèle local et sa panne/reprise santé passent, mais l'unique tentative d'évaluation reste FAIL_MODEL de cause fine inconnue. G09 reste FAIL et aucun gate global n'est clos.

Le [générateur PKI local](evidence/2026-11-01/demo-pki/README.md) a ses trois tests ciblés, TLS réel et checks statiques PASS. Il fournit des certificats de test ; G11 reste BLOCKED pour les identités/transports et le cycle PKI des déploiements. Aucun gate n'est clos par ce lot.

Complément du1er novembre : [mesures du journal et factorisation canonique](evidence/2026-11-01/journal-cost/README.md#résultats-finaux-du-lot), neuf fonctions uniques et fmt/Clippy strict/release PASS, revue traitée,160 sources et binaires vérifiés. Deux FAIL de caller outbox sont conservés ; seule l'attente du test fonctionnel512 change, aucun délai produit. Le probe avant/après sur31 révisions ne démontre aucun gain de latence, performance CPU release, capacité100 ou cause H10 ; FS exact NOT_RECORDED. Les contrôles et compteurs de durabilité restent inchangés. L'observation passive précédente d'un gardien ne donne ni coût global ni permission de disarm. G09 reste FAIL, D5 ouvert et0/12 gates clos ; aucun résultat ci-dessous n'est élargi.

### Compléments datés du 31 octobre et du 1er novembre

Complément H10/S3/S4/frontend du31octobre : H10 expire à600,04s avec FailureObserved locale avant Created/Arm/claim worker mais sans diagnostic public. Nettoyage de cache concomitant et inventaire37→3, cause exacte non établie ; aucun Running ni faute au point prévu. Le lot logiciel suivant publie un rapport fermé même sans provenance spécialisée, avec effet inconnu et limites de livraison explicites :8 tests Rust et checks stricts/release PASS. Frontend modèle12/12 et build statique PASS ; erreurs visibles dans Actions et résumé détaillé, sans qualification navigateur/visuelle ou Node24. Revues indépendantes traitées, aucune nouvelle preuve moteur du comportement. [État, RED et limites](evidence/2026-10-31/broker-runtime/README.md#h10--échec-local-durable-sans-diagnostic-public). Les analyses des slots et des sources Moby n'autorisent aucun disarm : D5, coût durable, reprise et qualification demeurent ouverts. G09 FAIL,0/12 gates clos.

Complément H8/H9/S1/S2 du31octobre : H8 expire pendant l'observation, H9 obtient réellement le premier `broker.batch.failure` durable (`slot_phase_mismatch` avant claim, sans sample local). Aucun Running ni faute au point prévu, aucune expiration native démontrée. S1 retire la seule relecture caller après Register via un Draft confirmé au head, sans permission ni suppression de barrières, et ajoute l'origine helper du snapshot d'erreur.20 fonctions ciblées PASS ; S2 corrige le seul lint d'assertion de test puis fmt/Clippy strict/release passent, sans replay de tests ou code applicatif modifié. Son effet runtime est NOT_RUN. Le budget global de test devient600s à la demande du mainteneur, Arm worker5s inchangée. [Preuves et suite](evidence/2026-10-31/broker-runtime/README.md). G09 reste FAIL,0/12 gates clos ; D5, reprise réelle, multi-workers et SSO restent ouverts.

Complément historique du31octobre, gels D3/PR4 avant H8/H9 : [verticale broker Docker H4–H7 et diagnostics](evidence/2026-10-31/broker-runtime/README.md). H4/H5 échouent après Arm/claim durables, H6 atteint une borne du harnais pendant la préparation, H7 enregistre un échec avant claim après Arm worker ACKée. Aucun Running ni faute au point prévu ; les causes H4/H5/H7 restent ouvertes. D3 a ses huit fonctions logicielles uniques ; le complément préclaim/adaptation lifecycle a16 fonctions ciblées, fmt/Clippy/release PASS et une régression partielle RED/GREEN corrigée en revue. À ces gels, son émission réelle et son effet temporel sont NOT_RUN. Ni correction de la deadline, ni disarm D5 qualifié ; G09 reste FAIL et0/12 gates sont clos. SSO/Keycloak/PKCE demeure absent et sa qualification NOT_RUN.

Complément logiciel du31octobre : [acteur STOP restreint et diagnostic](evidence/2026-10-31/stop-only-actor/README.md),33 fonctions ciblées et revue traitée, fmt/Clippy strict/release PASS. Premier Cancel sans blob, journal partiel, Unknown/replay, transfert continu de lease et rejets sont vérifiés dans leur périmètre logiciel ; vraie auth HTTP/A/B et refus vide sur connexion Unix inclus. Aucun worker ni échéance moteur n'est qualifié par ces preuves : G09 conserve son FAIL et0/12 gates sont fermés. Les limites de pile du harnais et de connexion restent explicites dans le dossier.

Trois approches Jev exigées : API réelle, règles Rust explicitement incomplètes, petit modèle local configurable Docker/Podman ≤4B et cible 500 Mo–1 Go. Le premier essai local 0,5B respecte 1 Go sur Docker Desktop (pic 777 912 320 octets) mais échoue sémantiquement sur une suppression ; candidat refusé pour autoriser des actions. Cela ne clôture ni G04 ni G07/G10. Sélection commune et adaptateur local restent à livrer ; refus impératifs et confinement indépendants. [Preuves et limites](evidence/2026-10-30/local-judge/README.md).

Le [smoke de réutilisation du1er novembre](evidence/2026-11-01/local-inference/README.md) confirme un seul appel Chat Completions et un pic788877312 octets sans OOM, après correction du probe fragmenté et refus tronqué/silence. Le serveur est arrêté ; le jugement de sécurité reste FAIL. Aucun adaptateur produit, client Codex/Claude, transport TLS ou déploiement entreprise n'est qualifié par ce résultat ; aucun gate clos.

La déclinaison [technique OIDC/PKCE](SSO_OIDC.md) exige aussi les preuves de découverte/JWKS et de transport IdP bornés (G05/G11), de renouvellement/expiration/logout/révocation et fin SSE (G08). Les migrations et la préservation des identités historiques ne relèvent plus de la V1 (décisions du 28 et du 29 novembre). Le gateway propriétaire de la transaction Web est approuvé le1er novembre ; au2novembre, son implémentation candidate possède les preuves logicielles ciblées ci-dessus. La qualification IdP réel/navigateur et les scénarios de déploiement restent NOT_RUN ; les écarts de qualification restants ne sont pas transformés en succès par cette mise à jour.
