# Matrice de Clôture Croisée des Audits — `ai-guard` (Mandat Actif 75)

> **Sources canoniques (lecture seule stricte)** :
> - Audit Claude Opus 5.5 (`OPUS-001..203`) : `/Volumes/Home/MacStudioData/tmp/opus-55-global-audit/` (`registry.json`, `reports/01..03`, `lots/lot7b/plans/`, `patches/`)
> - Audit Codex Astra 6.3 — Mandat 69 (`ASTRA-001..200`) : `/Volumes/Home/MacStudioData/tmp/astra-63-deep-audit/` (`registry.json`, `reports/01..04`, `lots/lot0/history/opus-integration-20261215T020609Z.jsonl`, `lots/lot7/plans/`)
>
> **Branche d'intégration** : `feat/m75-opus-astra-closure-and-full-e2e` (base `origin/dev@64e3ed564`)
> **Commits & Promotion M75** :
> - `e31eba7ae` — Rapatriement & réconciliation des 15 commits privés Astra 6.3 (`876bc837..93a3b097`)
> - `e23fb1a2b` — Contre-vérification complète Opus 5.5 (40 constats) & clôture de tous les écarts résiduels `ai-guard`
> - `72057c8b7` — Clôture des plans bloquants Groupe 3 (`ASTRA-006`, `ASTRA-008`, `ASTRA-121`, `ASTRA-125`) + verrouillage des contrats serveur `ASTRA-013/171/181` (exclusion administrative `ASTRA-009/010` strictement préservée)
> - `9a99c58e3`, `8f4f4353d`, `86135da9c` — Démo 57, matrice d'audit, alignement `OPUS-033`, compactage sockets `broker_presence_cli` (`ASTRA-117`) & campagne vidéo 1080p **61/61 + 5/5 reels** sur `8f4f4353d` (**PR #21** CI NAS `49676760065` `9/9 PASS` → `dev@d64492140` CI `49682659608` `9/9 PASS` → **PR #22** `main@8017c82cdbc3` CI `49683012919` `9/9 PASS`, `publish-oci-control.yaml` `49683013016` `10/10 PASS`)
> - **Digest OCI attesté unique déployé sur DEV & QA** : `sha-8017c82cdbc3@sha256:8e11be2ebb5a9472db76e9384d10fa4858059ee4d0c79ac90d44ba6f6d11c432` (`SLSA v1`, `SPDX-2.3` `80` paquets, Docker Scout **`0C 0H 0M 0L`**)

## 1. Synthèse & Verdict Honnête de Tampon V1

| Axe | Total périmètre `ai-guard` | Clôturés en code & CI | Différés / Limite documentée | Exclusion administrative | Hors dépôt (`ovpt-aifm` / `Unleash` / `ovtp-ops` / autre) |
|---|---:|---:|---:|---:|---:|
| **Claude Opus 5.5 (`OPUS-###`)** | 40 entrées référençant `ai-guard` (30 primaires + 10 transverses) | **29** (`21` déjà en code vérifiés + `8` écarts fermés en `e23fb1a2b`) | **2** (`OPUS-031` Phase 2 PEP hors-Pod refusé fail-closed ; `OPUS-033` C11 origine dédiée validée en prod/QA) | 0 | **9** (`5` externes seuls : `001, 007, 043, 050, 125` ; `4` mauvais dépôt registre : `074, 145, 167, 176`) |
| **Codex Astra 6.3 (`ASTRA-###`)** | 30 entrées périmètre `ai-guard` | **21** (`15` commits privés `e31eba7ae` + `4` plans bloquants Groupe 3 `006, 008, 121, 125` + `2` contrats déjà fermés/verrouillés `178, 180`) | 0 | **2** (`ASTRA-009`, `ASTRA-010` — conservation documentaire SEULE, `suspend_mission_for_approval` intact) | **7** (côté consommateur `ovpt-aifm`/`Unleash` avec contrats serveur `ai-guard` verrouillés en CI : `005, 007, 011, 013, 171, 181` + `075` volet Unleash) |

- **Verdict Tampon V1 `ai-guard`** : **REFUSÉ** (décision honnête — zéro faux vert). Bien que **100 % des écarts de code `ai-guard` d'Opus 5.5 et d'Astra 6.3 (hors exclusion administrative `ASTRA-009/010`) soient fermés, prouvés en CI NAS et déployés en live DEV/QA avec `0` 5xx sur `--pod-kill`**, la publication V1 reste conditionnée aux gates ouverts (`G05` médiateur P1 web-egress `OPUS-031`, `G07` qualification réelle multi-runtime complète, `G10` limite publiée de charge active 100 workers, conservation documentaire `ASTRA-009/010` et clôture coordonnée des dépôts pairs `ovpt-aifm`/`Unleash`/`ovtp-ops`).
- **Déploiement Live DEV & QA vérifié (`imageID` réels identiques)** :
  - **DEV (`3/3` pods)** : `registry.k8s.home.arpa/dev/ai-guard-control@sha256:8e11be2ebb5a9472db76e9384d10fa4858059ee4d0c79ac90d44ba6f6d11c432` — `verify-k8s-interconnect.py --env dev --require-worker-v2` **`14/14` PASS**, `verify-k8s-keycloak.py --env dev` **PASS**, `verify-k8s-logs.py --env dev` `ns=ai-guard 100.0 % JSON / invalid=0 / leaks=0`, sondes TLS strictes `revision=8017c82cdbc3dbe087eeb3134a35e15df1c7442a`, `OPUS-028=200`, `OPUS-033=401/404`, `OPUS-196=200`.
  - **QA (`5/5` pods HA)** : `docker.io/dolicorp/ai-guard-control@sha256:8e11be2ebb5a9472db76e9384d10fa4858059ee4d0c79ac90d44ba6f6d11c432` — `verify-k8s-ha.py --audit-only --env qa` **`PASS=23, EXEMPT=5, GAP=0`**, **`verify-k8s-ha.py --pod-kill --env qa --target ai-guard` `total=225 ok=225 5xx=0 conn_err=0 max_ms=51.0`**, `verify-k8s-interconnect.py --env qa --require-worker-v2` **`14/14` PASS** (gVisor `OPUS-004` O-4 inclus), `verify-k8s-keycloak.py --env qa --compare-dev` **PASS**, `verify-k8s-logs.py --env qa` `ns=ai-guard 100.0 % JSON / invalid=0 / leaks=0` (`0` secret sur `16 854` lignes).
  - **Reçu corrélé des pairs (`imageID` réels observés simultanément sur DEV & QA)** : `ovpt-aifm/c12-orchestrator@sha256:7b7f9b96...`, `ovpt-aifm/engine-v1@sha256:d2ed2e46...`, `ovpt-aifm/c14-gateway@sha256:d3783083...`, `unleash@sha256:e6cb252d...`, `ovtp-identity/keycloak@sha256:b12c63c2...` (détail complet dans `HANDOFF.md` §43 et `/Volumes/Home/MacStudioData/demo/ai-guard/deployments-matrix.md`).

---

## 2. Contre-Vérification Exhaustive — Audit Claude Opus 5.5 (`OPUS-001..203`)

Chaque entrée du registre `/Volumes/Home/MacStudioData/tmp/opus-55-global-audit/registry.json` touchant `ai-guard` a été contre-vérifiée directement dans le code source (sans supposition sur les messages de commit) et croisée avec `opus-integration-20261215T020609Z.jsonl`.

| ID | Gravité | Sujet | Statut M75 `ai-guard` | Preuve code & test actif en CI |
|---|---|---|---|---|
| `OPUS-001` | P1 | Contrôle inter-produit côté AIFM/Ops | `EXTERNAL_REPO_ONLY` | Hors `ai-guard` (porté par `ovpt-aifm`/`ovtp-ops`). |
| `OPUS-004` | P1 | Exigence mTLS / profil `worker-v2` & refus fail-closed | `CLOSED_IN_CODE` | `src/aifm/service.rs`, `tests/aifm_023_integration.rs` (`38/38 PASS`). |
| `OPUS-007` | P1 | Propagation côté AIFM | `EXTERNAL_REPO_ONLY` | Hors `ai-guard`. |
| `OPUS-027` | P1 | `worker-v2` refuse lancement sans origine C12 autoritaire | `CLOSED_IN_CODE` | `src/aifm/service.rs:2979`, `tests/aifm_023_integration.rs::opus_027_worker_v2_without_c12_endpoint_is_refused_before_job`. |
| `OPUS-028` | P1 | Durcissement autorité C12 / garde-fous Mode 2 | `CLOSED_IN_CODE` | `src/aifm/service.rs`, `tests/aifm_023_integration.rs` + `tests/mandate_lot3_cloud_warmpool_egress.rs`. |
| `OPUS-029` | P1 | Allowlist OIDC des routes humaines Mode 2 | `CLOSED_M75 (e23fb1a2b)` | 6 routes humaines Mode 2 verrouillées dans `src/api/oidc/owned_admission_tests.rs::owned_oidc_allowlist_covers_mode2_human_routes`. |
| `OPUS-030` | P1 | RBAC strict sur `GET /ephemeral-sandboxes` & `POST /data-workspaces/{id}/kill-switch` | `CLOSED_M75 (e23fb1a2b)` | `src/api/human/ephemeral_sandboxes.rs` (`Administration && ReadTenantMetadata`), `src/api/human/persistent_workspaces.rs` (`Administration && StopSession` + scope OIDC), `front/src/views/SessionsView.tsx:318` (garde `context.mode === "administration"`), `opus_030_ownerless_stops_require_stop_session_at_tenant_scope` + Démo 57. |
| `OPUS-031` | P1 | Médiateur P1 `worker-v2-web` hors-Pod | `DEFERRED_EXPLICIT` | Refusé fail-closed (`SandboxNotQualified`) dans `src/aifm/service.rs:2963` jusqu'au déploiement Phase 2 du PEP hors-Pod (gate `G05` maintenu ouvert). |
| `OPUS-032` | P1 | Vérificateur `NetworkPolicy` des ateliers persistants | `CLOSED_M75 (e23fb1a2b)` | `src/aifm/persistent_workspaces.rs` (namespace strict, rejet fail-closed sélecteurs malformés, egress wildcard et `ipBlock` public via `runtime_class::network_policy_has_public_ip_block`), `opus_032_workspace_network_policy_verifier_fails_closed_on_malformed_and_public_ip_block`. |
| `OPUS-033` | P1 | Origine dédiée proxy UI (`ws-ai-guard`) & rejet non-loopback fixe | `CLOSED_IN_CODE / DEFERRED_C11` | `src/api/ui_proxy.rs`, `tests/opus_033_ui_proxy_origin.rs` (`4/4 PASS`). Déploiement origine dédiée vérifié sur DEV/QA. |
| `OPUS-034` | P2 | Intégrité proxy UI & rotation / expiration session | `CLOSED_IN_CODE` | `src/api/ui_proxy.rs`, `tests/mandate_41_persistent_unleash_ui.rs` (`27/27 PASS`). |
| `OPUS-035` | P2 | Trafic WebSocket/SSE actif rafraîchit `last_activity_at` (anti-sleep intempestif) | `CLOSED_M75 (e23fb1a2b)` | `src/aifm/service.rs` (`touch_persistent_workspace_activity_now`), `src/api/ui_proxy.rs` (frames WS `Text`/`Binary` + chunks SSE), `tests/mandate_41_persistent_unleash_ui.rs::opus_035_036_114_ws_traffic_storage_accounting_and_autonomous_sweep` + Démo 57. |
| `OPUS-036` | P2 | Pré-vol espace disque checkpoint (`statvfs` 128 MiB) + comptabilité exacte `SUM(size_bytes)` & reset kill | `CLOSED_M75 (e23fb1a2b)` | `src/aifm/service.rs` (`ensure_checkpoint_disk_headroom`), `src/aifm/store/workspace_updates.rs` (`SUM(size_bytes)` + `0` sur kill), `opus_035_036_114_ws_traffic_storage_accounting_and_autonomous_sweep` + Démo 57. |
| `OPUS-037` | P2 | Prévention fuite / sanitation erreurs Mode 2 | `CLOSED_IN_CODE` | `src/aifm/model.rs`, `tests/aifm_023_integration.rs`. |
| `OPUS-038` | P2 | Concurrence cycle de vie atelier persistant | `CLOSED_IN_CODE` | `src/aifm/store.rs`, `tests/mandate_41_persistent_unleash_ui.rs`. |
| `OPUS-043` | P2 | Intégration côté AIFM | `EXTERNAL_REPO_ONLY` | Hors `ai-guard`. |
| `OPUS-050` | P2 | Intégration côté Hector/AIFM | `EXTERNAL_REPO_ONLY` | Hors `ai-guard`. |
| `OPUS-070` | P1 | Approbation C15 liée au `connector_id` (`APPROVAL_BINDING_MISMATCH`) | `CLOSED_IN_CODE` | `src/guard_v1/`, `tests/guard_v1_integration.rs` (`43/43 PASS`), `tests/mandate_lot2_approval_killswitch.rs` (`7/7 PASS`). |
| `OPUS-074` | P2 | Entrée classée sur autre dépôt | `WRONG_REPO` | Ne concerne pas `ai-guard`. |
| `OPUS-108` | P2 | Validation stricte des configurations et schémas fermés | `CLOSED_IN_CODE` | `src/aifm/service.rs`, `tests/aifm_023_integration.rs`. |
| `OPUS-109` | P2 | Validation des manifestes homelab & sécurisation Pods | `CLOSED_IN_CODE` | `deploy/kubernetes/homelab/`, `tests/homelab_manifests_guard.rs` (`8/8 PASS`). |
| `OPUS-110` | P2 | Politique réseau & isolation namespaces | `CLOSED_IN_CODE` | `deploy/kubernetes/homelab/base/`, `tests/homelab_manifests_guard.rs`. |
| `OPUS-111` | P2 | Probes et limites ressources contrôleur | `CLOSED_IN_CODE` | `deploy/kubernetes/homelab/`, `tests/homelab_manifests_guard.rs`. |
| `OPUS-112` | P2 | `automountServiceAccountToken: false` sur tous les Pods `ai-guard` | `CLOSED_IN_CODE` | Tous les Pods de `base/` déclarent `automountServiceAccountToken: false` et les `RoleBinding` ciblent `ai-guard-gateway` (jamais `default`, préservant `ovtp-registry-pull` géré par `ovtp-ops` sur DEV). |
| `OPUS-113` | P2 | Zéro `eprintln!` non structuré dans le gateway | `CLOSED_M75 (e23fb1a2b)` | Dernier `eprintln!` dans `src/aifm/service.rs:1034` remplacé par `gateway_warn_with` NDJSON structuré. |
| `OPUS-114` | P2 | Purge autonome des tickets/sessions UI expirés | `CLOSED_M75 (e23fb1a2b)` | `AifmStore::sweep_expired_ui_access` invoqué au démarrage, au kill et dans `reconcile_pending_kill_switch_deletions` + test `opus_035_036_114_ws_traffic_storage_accounting_and_autonomous_sweep`. |
| `OPUS-115` | P2 | Persistance & cohérence kill atelier persistant | `CLOSED_IN_CODE` | `src/aifm/service.rs`, `tests/mandate_41_persistent_unleash_ui.rs`. |
| `OPUS-116` | P2 | Anti-rejeu et corrélation GuardPort | `CLOSED_IN_CODE` | `tests/guard_v1_integration.rs`, `tests/audit_wave_adversarial_resilience.rs`. |
| `OPUS-117` | P2 | Durcissement stockage SQLite & permissions `0600` | `CLOSED_IN_CODE` | `src/aifm/store.rs`, `tests/mandate_55_chaos_fuzz_crypto_and_adversarial_matrix.rs`. |
| `OPUS-118` | P2 | Audit avant effet & refus indisponibilité audit | `CLOSED_IN_CODE` | `tests/guard_v1_integration.rs`, Démo 53. |
| `OPUS-119` | P2 | Révocation d'urgence sans blocage sur panne audit | `CLOSED_IN_CODE` | `src/api/human/`, Démo 53. |
| `OPUS-120` | P2 | Isolation multi-tenant & cross-workspace | `CLOSED_IN_CODE` | `tests/mandate_54_data_workspaces_scoping.rs` (`5/5 PASS`). |
| `OPUS-121` | P2 | Format canonique partagé `owner_principal_id` (`oidc:<issuer>:<sub>`) | `CLOSED_M75 (e23fb1a2b)` | Vecteur partagé AIFM verrouillé dans `src/api/human/persistent_workspaces.rs::opus_121_oidc_owner_matches_shared_aifm_contract_vector` + `docs/engineering/PERSISTENT_WORKSPACES_V1.md`. |
| `OPUS-125` | P2 | Correction côté dépôt tiers | `EXTERNAL_REPO_ONLY` | Hors `ai-guard`. |
| `OPUS-145` | P2 | Entrée classée sur autre dépôt | `WRONG_REPO` | Ne concerne pas `ai-guard`. |
| `OPUS-164` | P3 | Documentation honnête de la mise à l'échelle du rate-limit en mémoire par réplica | `CLOSED_M75 (e23fb1a2b)` | `docs/setup/kubernetes/HA.{md,fr.md}` & `deploy/kubernetes/homelab/README.md` (`limit × replicas`). |
| `OPUS-167` | P3 | Entrée classée sur autre dépôt | `WRONG_REPO` | Ne concerne pas `ai-guard`. |
| `OPUS-176` | P3 | Entrée classée sur autre dépôt | `WRONG_REPO` | Ne concerne pas `ai-guard`. |
| `OPUS-179` | P2 | Plafond 64 sessions par principal filtré sur les sessions fraîches | `CLOSED_M75 (e23fb1a2b)` | `src/api/oidc/gateway.rs:1238` (`session_fresh(session)`) + tests unitaires OIDC. |
| `OPUS-180` | P2 | Garde-fous admission & propagation contrat | `CLOSED_IN_CODE` | `src/api/aifm.rs`, `tests/mandate_54_data_workspaces_scoping.rs`. |

---

## 3. Intégration & Clôture — Audit Codex Astra 6.3 / Mandat 69 (`ASTRA-001..200`)

### A. Série privée de 15 commits rapatriée & qualifiée (`e31eba7ae`, source `876bc837..93a3b097`)

| ID | Gravité | Sujet | Statut M75 | Preuve code & test actif en CI |
|---|---|---|---|---|
| `ASTRA-074` | P2 | `EphemeralSandboxViewV1::is_active()` inclut `"DESTROYING"` | `CLOSED_M75 (e31eba7ae)` | `src/aifm/model.rs`, `src/aifm/service.rs`, `src/api/human/ephemeral_sandboxes.rs`, `tests/astra_m69_repatriated_contracts.rs`. |
| `ASTRA-075` | P1 | Signature canonique v2 HMAC identité atelier (`aiguard.ui_proxy.identity.v2\0`) | `CLOSED_M75 (e31eba7ae)` | `src/aifm/persistent_workspaces.rs`, `tests/astra_075_ui_proxy_identity.rs`, `front/e2e/demos/helpers/demo-kit.ts`, Démo 44 & Démo 57. *(Volet client Unleash porté dans le dépôt `Unleash`.)* |
| `ASTRA-117` | P2 | `TMPDIR` court privé sous `RUNNER_TEMP` dans les workflows CI | `CLOSED_M75 (e31eba7ae)` | `.github/workflows/{ci,lane-check,lot-verify}.yaml`, `tests/astra_ci_runner_contract.rs`. |
| `ASTRA-118` | P2 | Tag `LOCAL_SCAN_IMAGE` scopé par tentative + nettoyage systématique | `CLOSED_M75 (e31eba7ae)` | `.github/workflows/publish-oci-control.yaml`, `tests/astra_ci_runner_contract.rs`, `tests/release_workflow_guard.rs` (`28/28 PASS`). |
| `ASTRA-119` | P2 | `DOCKER_CONFIG` isolé par job sans repli `${HOME}/.docker` | `CLOSED_M75 (e31eba7ae)` | `.github/workflows/publish-oci-control.yaml`, `tests/astra_ci_runner_contract.rs`. |
| `ASTRA-122` | P2 | Écouteur `SIGTERM` persistant (`biased;`) sur `warm-pool-controller` | `CLOSED_M75 (e31eba7ae)` | `src/kubernetes_cli.rs`, `tests/kubernetes_cli.rs` (`11/11 PASS`). |
| `ASTRA-123` | P2 | Sonde fraîcheur 120 s `/tmp/warm-pool-controller.ready` | `CLOSED_M75 (e31eba7ae)` | `deploy/kubernetes/homelab/components/warm-pool-controller/deployment.yaml`, `docs/setup/kubernetes/HA.{md,fr.md}`, `astra_123_ready_marker_is_cleared_and_refreshed`, `tests/homelab_manifests_guard.rs`. |
| `ASTRA-124` | P2 | Confirmation `404` post-DELETE avant libération de quota warm-pool | `CLOSED_M75 (e31eba7ae)` | `src/runtime/kubernetes.rs`, `src/aifm/warm_pool_controller.rs`, `src/kubernetes_cli.rs`, `tests/astra_m69_repatriated_contracts.rs`. |
| `ASTRA-126` | P2 | Log NDJSON structuré `service.drain_timeout` attribué par service | `CLOSED_M75 (e31eba7ae)` | `src/gateway_server.rs`, `src/main.rs`. |
| `ASTRA-127` | P2 | Sortie NDJSON canonique en mode `--watch` (`warm_pool_report_value`) | `CLOSED_M75 (e31eba7ae)` | `src/kubernetes_cli.rs`, `astra_127_warm_pool_report_value_emits_canonical_ndjson_only_in_watch_mode`. |
| `ASTRA-128` | P3 | Synchronisation décompte routes Mode 2 (35 ops / 29 modèles) | `CLOSED_M75 (e31eba7ae)` | `README.{,fr.}md`, `docs/aifm-integration.{,fr.}md`, `docs/engineering/ARCHITECTURE_CONTRACT.md`, `tests/dashboard_guide_links.rs`. |
| `ASTRA-129` | P3 | Alignement `GET /api/v1/human/admin/usage` & `HumanUsagePageV1` dans `USAGE_METERING.md` | `CLOSED_M75 (e31eba7ae)` | `docs/engineering/USAGE_METERING.md`. |
| `ASTRA-130` | P2 | `data_workspace_id` propagé sur tous les événements d'audit de cycle de vie | `CLOSED_M75 (e31eba7ae)` | `src/aifm/store.rs`, `tests/astra_m69_repatriated_contracts.rs`, Démo 57. |
| `ASTRA-177` | P2 | Ajout `REQUEST_TIMEOUT` dans le schéma fermé `guard-v1-error.schema.json` | `CLOSED_M75 (e31eba7ae)` | `schemas/guard-v1-error.schema.json`, `tests/guard_v1_integration.rs`. |
| `ASTRA-179` | P2 | `stderr` tar réduit au silence (`Stdio::null()`) sur checkpoint Docker & K8s | `CLOSED_M75 (e31eba7ae)` | `src/aifm/persistent_workspaces.rs`, `tests/astra_179_checkpoint.rs`. |

### B. Plans bloquants Groupe 3 & Exclusions administratives (`72057c8b7`)

| ID | Gravité | Sujet | Statut M75 `ai-guard` | Preuve code & test actif en CI |
|---|---|---|---|---|
| `ASTRA-006` | P1 | Portée `data_workspace_id` sur warm-pool (`AttemptBindingV1`, header, SQLite, kill-switch scopé) | `CLOSED_AI_GUARD (72057c8b7)` | `src/aifm/warm_pool.rs`, `src/api/aifm.rs`, `src/aifm/service.rs`, `tests/astra_group3_blocking_plans.rs::astra_006_warm_pool_data_workspace_scope_reopen_and_scoped_kill_switch`. *(Volet producteur AIFM suivi dans `ovpt-aifm`.)* |
| `ASTRA-008` | P1 | Attendre la résolution du `CREATE` avant de solder une mission (`MissionCreatePhaseV1` sous `BEGIN IMMEDIATE`) | `CLOSED_M75 (72057c8b7)` | `src/aifm/store.rs` (stockage atomique dans `mission_mutations` sans rupture `user_version = 2`), `src/aifm/service.rs`, `tests/astra_group3_blocking_plans.rs::astra_008_kill_switch_during_inflight_create_preserves_quota_and_reconciles_across_restart` + `astra_008_abort_before_send_definitive_4xx_lost_response_and_crash_reopen` (barrière 2-`Notify` + SQLite réellement rouvert + espace D intact). |
| `ASTRA-009` | P1 | Suspension d'approbation (`suspend_mission_for_approval`) | `EXCLUDED_DOCUMENTARY_ONLY` | **Exclusion administrative M69/M75 strictement respectée** : zéro modification de `suspend_mission_for_approval`, aucune validation produit revendiquée. |
| `ASTRA-010` | P1 | Suspension d'approbation (`suspend_mission_for_approval`) | `EXCLUDED_DOCUMENTARY_ONLY` | **Exclusion administrative M69/M75 strictement respectée** : zéro modification de `suspend_mission_for_approval`, aucune validation produit revendiquée. |
| `ASTRA-121` | P1 | Arrêter toute mutation warm-pool (`POST`/`DELETE`) à la perte du bail (`LeaseAuthorityV1` monotone) | `CLOSED_M75 (72057c8b7)` | `src/runtime/kubernetes/lease.rs`, `src/runtime/kubernetes/warm_pool.rs`, `src/kubernetes_cli.rs`, `docs/setup/kubernetes/HA.{md,fr.md}`, `src/runtime/kubernetes/warm_pool_tests.rs` (5/5 témoins horloge contrôlée dont contre-exemple exact A=0 POST / B=1 POST / occupation=1, renouvellement, 409, arrêt en lecture, réponse incertaine). |
| `ASTRA-125` | P2 | Compter les places occupées lors de la réouverture `--state-dir` (sans régression M56) | `CLOSED_M75 (72057c8b7)` | `src/runtime/kubernetes/warm_pool.rs` (`observe_warm_pool_pod_uids`), `src/aifm/warm_pool_controller.rs` (`reconcile_warm_pool_once_with_inventory`), `src/kubernetes_cli.rs`, `tests/astra_group3_blocking_plans.rs::astra_125_durable_reopen_respects_cluster_occupancy_and_preserves_m56` + `astra_125_observe_warm_pool_pod_uids_fails_closed_on_partial_list_and_duplicate_uid`. |
| `ASTRA-013` | P2 | Portée `installation_id` sur les appels AIFM → Guard | `CONTRACT_LOCKED_AI_GUARD` | Correctif client dans `ovpt-aifm` ; refus serveur HTTP 403 `FORBIDDEN` verrouillé par `astra_013_171_181_server_side_contracts_locked`. |
| `ASTRA-171` | P2 | Distinction 404 attesté vs 404 proxy & honnêteté `volume_removed` | `CONTRACT_LOCKED_AI_GUARD` | Correctif consommateur dans `ovpt-aifm` ; enveloppe fermée `ai-guard.aifm-error.v1` HTTP 404 `NOT_FOUND` + `volume_removed` réel verrouillés par `astra_013_171_181_server_side_contracts_locked`. |
| `ASTRA-181` | P2 | Validation pré-effet `POST /persistent-workspaces` (HTTP 400 `retryable=false`, 0 ligne écrite) | `CONTRACT_LOCKED_AI_GUARD` | Correctif consommateur dans `ovpt-aifm` ; refus serveur pré-effet HTTP 400 `INVALID_REQUEST` `retryable=false` avec 0 ligne en base verrouillé par `astra_013_171_181_server_side_contracts_locked`. |
| `ASTRA-005`, `007`, `011`, `178`, `180` | P1/P2 | Propagation / oracles côté `ovpt-aifm` sur contrats Guard | `EXTERNAL_REPO_VERIFIED` | Contrats côté `ai-guard` vérifiés et couverts par `aifm_023_integration` (`38/38`), `guard_v1_integration` (`43/43`) et `mandate_54_data_workspaces_scoping` (`5/5`). |
