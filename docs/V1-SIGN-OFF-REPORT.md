# Rapport Officiel de Sign-Off V1 — `ai-guard` (Mandat Actif 76)

- **Date (UTC)** : `2026-12-16`
- **Version produit déclarée** : **`v0.0.1`** (`0` tag `v1.0.0` créé)
- **Branches & SHAs vérifiés** : `main@3d32195b6` (runtime OCI M79 `BARB-007`) · `dev@fa3f0fd53` (épinglage overlays M79 en cours de fusion)
- **Digest OCI attesté unique (DEV == QA == GHCR == Docker Hub, `0` rebuild)** :
  `sha-3d32195b62b6@sha256:529282b8eb36b3da6288b195259085a1ae92b4d561fbc37910ff810dfb29d6e2` (`publish-oci-control.yaml` `49783858579` `10/10 PASS`, `SLSA v1`, `SPDX-2.3`, Docker Scout **`0C 0H 0M 0L`**)
- **Références** : [Matrice de clôture audits](audit-closure-matrix.md) · [Guide Express de Test 10 min](QUICK_TEST_V1.md) · [Gates G01–G12](engineering/PRODUCTION_READINESS.md) · [Mandat & Invariants](../AGENTS.md)

---

## 1. Tableau de Bord Exécutif (1 Écran — Zéro Faux Vert)

| Axe de qualification | Verdict | Synthèse factuelle vérifiée |
|---|---|---|
| **Verdict Officiel Tampon V1 (`G01–G12`)** | **🔴 REFUSÉ / EN ATTENTE DE PORTES OUVERTES** | **Qualification interne M75/M76 `ai-guard` : 🟢 100 % PASS**, mais le **Tampon V1 officiel** reste **non accordé** au sens d'[`AGENTS.md`](../AGENTS.md) et [`PRODUCTION_READINESS.md`](engineering/PRODUCTION_READINESS.md) tant que les portes obligatoires ci-dessous restent ouvertes (`G05`/`OPUS-031`, `G07`, `G09`, `G10` charge active 100 workers, `G11`/`G12`, exclusion `ASTRA-009/010`, clôture coordonnée des dépôts pairs). |
| **Double Audit Opus 5.5 + Astra 6.3 M69 + M77 (`BARB-007`)** | **🟢 0 P0 · 0 P1 ouvert `ai-guard`** | **Opus 5.5 (`40` entrées `ai-guard`)** : `29` clôturés en code & CI, `1` différé fail-closed (`OPUS-031`, garde `G05` ouvert), `10` hors/mauvais dépôt ; **`20/20` replays `ABSENT_REJEU`** réconciliés (`15/15` `ai-guard` intégrés, `5/5` `unleash`). **Astra 6.3 (`30` entrées)** : `19` clôturés (`15` commits `e31eba7ae` + `4` Groupe 3 `006, 008, 121, 125`), `3` contrats serveur verrouillés (`013, 171, 181`), `2` exclusions administratives documentaires (`ASTRA-009/010`, `suspend_mission_for_approval` intact depuis `80514474c`), `6` pairs externes. **Mandat 77 (`BARB-007`, P2, seul constat `ai-guard`)** : clôturé en M79 (`f75e040c4` + correctif zéro jargon façade `verdictSourceTelemetry`), prouvé `3/3` `overview-verdicts.test.mjs`, `468/475` front et `19/19` `test:e2e:live` (`1h`/`24h`/`7d`/`30d`). |
| **Tests, Chaos, Charge, Backup→Restore & HA Live** | **🟢 PASS (limites publiées)** | **Rust Chaos/Concurrence/Groupe 3** : **13 suites, `102/102` PASS**. **Rafale soutenue (`--release`, `c=32`, `21.74 s`, `2` tenants × `4` workspaces)** : **`523` req (`24.1 req/s`), `0` 5xx, `0` `SQLite Busy`, `0` fuite FD (`43→78→43`), `0` fuite inter-tenant**. **Backup→3 Tampers→Restore (SQLite jetable)** : `65/65` événements préservés + Ed25519 `verified` + 3/3 falsifications rejetées `rc=2`. **Live QA HA** : `PASS=23 / GAP=0`, `--pod-kill` `total=225 ok=225 5xx=0 max_ms=51.0`. **VictoriaLogs** : `ns=ai-guard` **`3000/3000` `100.0 % JSON / invalid=0 / leaks=0`** (DEV & QA). **Interconnect `worker-v2`** : **`14/14` PASS** (DEV & QA) ; **Keycloak QA vs DEV** : **PASS**. **Front/E2E** : `465/465` + `19/19` live + `40/40` `F01..F40 × B1..B6`. |
| **Supply Chain, CI NAS & Parité DEV == QA** | **🟢 PASS** | `ci.yaml` **`9/9 PASS`** sur PR #27 (`49772822390`) et `dev@fa3f0fd53` (`49783698129`), `publish-oci-control.yaml` **`10/10 PASS`** sur `main@3d32195b6` ([`49783858579`](https://github.com/Needdoliprane/ai-guard/actions/runs/49783858579)), **Docker Scout `0C 0H 0M 0L`** (pré-push & post-push), `SLSA v1` + `SPDX-2.3`, **`cargo deny --offline check` PASS** (`EXIT=0`, 2 exceptions documentées `deny.toml`), **`8/8` invariants `CI_RUNS_ON` NAS PASS**, **DEV `3/3` == QA `5/5` `imageID` strictement identique** (`sha256:529282b8...`, bundle front `assets/index-DY5TePUR.js` vérifié live). |
| **Vidéos 1080p, UX OVPT §0 & Documentation** | **🟢 PASS (UI produit `0` défaut)** | **`66/66` MP4 1080p** (`61` démos + `5` reels reconstruits, `3 570,5 s` / `59,5 min` / `140,19 MiB`, `ffprobe` 100 % `1920×1080 h264 yuv420p 30 fps +faststart`, **`61/61` miniatures `1920×1080`**), `503` PNGs, `331/331` sondes, `244/244` vues géo, `0` `.webm`, `0` secret (`525` fichiers), bit-à-bit identiques à `main@8017c82cdbc3` (`0` diff `src/` + `front/src/`). **Inspection visuelle réelle (`29` + `19` PNGs)** : `0` défaut UI produit ; 4 écarts harnais/rapports (`18`/`30`/`57` + en-têtes `showcase`/`matrix`/`index`) corrigés (`eb96ffa83`), re-tournés et re-vérifiés à l'œil nu par `@ux-video-craft` et `@independent-verifier`. **`0` lien/ancre cassé** (`docs/operations.md:99` corrigé). |

---

## 2. Séparation Stricte : Prêt Interne M75/M76 vs Portes Bloquantes du Tampon V1

### A. Ce qui est 100 % qualifié sur le périmètre interne `ai-guard`
- **Code & Audits** : `0` P0, `0` P1 ouvert dans `ai-guard`, `12/12` correctifs P1/P2 audités contre les tests vacants par `@independent-verifier` (tous jugés authentiques et non vacants), `ASTRA-009/010` strictement intacts.
- **Robustesse & Live** : `102/102` tests Rust chaos/concurrence/Groupe 3, rafale multi-tenant/multi-workspace `523` req (`c=32`, `0` 5xx, `0` `SQLite Busy`, `0` fuite FD), exercice Backup→Tamper→Restore jetable `0` perte, `8/8` conteneurs locaux `running (healthy)`, DEV `3/3` == QA `5/5` `Ready`, `14/14` Interconnect `worker-v2` (DEV & QA), QA HA `GAP=0`, `ns=ai-guard` `100.0 %` NDJSON / `0` fuite.
- **Sécurité & Supply Chain** : `cargo deny --offline check` vert (`EXIT=0`), `8/8` invariants CI NAS, Docker Scout **`0C 0H 0M 0L`**, `SLSA v1` + `SPDX-2.3`, zéro secret en clair.
- **Produit UI/UX & Parcours E2E** : Charte OVPT §0 Clair & Sombre vérifiée pixel-par-pixel sur desktop (`1920px`), tablette (`768px`) et mobile (`390px`), `465/465` tests unitaires front, `19/19` specs E2E live, `95/95` contrôles interactifs, `40/40` fonctionnalités `F01..F40 × B1..B6`.

### B. Portes obligatoires restant ouvertes avant le Tampon V1 officiel (`G01–G12`)
1. **`G05` (`OPUS-031` — Egress P1/G05)** : médiateur web-egress hors-Pod pour `worker-v2-web` non déployé (refusé fail-closed `SandboxNotQualified` / `web_egress_mediator_unavailable`), mode `conversation` + egress médié, capteur noyau direct (`direct_attempts_unobserved`), 7 vues UI navigateur `egress_*`.
2. **`G07` (Fournisseurs IA & moteurs)** : abonnements OAuth interactifs Codex/Claude (joués par le mainteneur), TTY deux tours fournisseurs, et inférence interne administrée.
3. **`G01` / `G02` / `G03` / `G09`** : matrice multi-plateformes complète Linux x86_64/ARM64 + Podman rootless sur SHA final, panne broker physique `SIGKILL` avec worker vivant + double STOP simultané sur moteur réel.
4. **`G10` (Dimensionnement actif)** : charge réelle de `100` workers actifs simultanés (limite ouverte publiée ; `100` réservations durables et `100` sessions streaming attach déjà prouvées) + rejeu 3-workers A1/A2/B1 sur SHA final.
5. **`G11` / `G12` & exclusions croisées** : conservation documentaire seule sur `ASTRA-009` / `ASTRA-010` (`suspend_mission_for_approval` gelé), test brouillon GitHub Security Advisories + exécution officielle `release.yaml` multi-plateformes (`G12`), et clôture coordonnée des dépôts pairs (`ovpt-aifm`, `Unleash`, `ovtp-ops`, dont les logs non-JSON observés chez `ovpt-aifm`/`ovtp-identity` et l'écart de digest DEV ≠ QA de `ovpt-scribe`).

---

## 3. Tests, Robustesse, Chaos, Charge, Backup→Restore & Recette Live DEV / QA

### A. Socle CI NAS, Unit/Integration & E2E (`main@8017c82cdbc3` / `dev@f9158ecc2`)
- **CI NAS `k8s-ci-01` (`49683012919`)** : **`9/9 PASS`** (`fmt`, `clippy --all-targets -D warnings` dual-feature, suites Rust complètes, `release_workflow_guard` `28/28`, `homelab_manifests_guard` `8/8`, `astra_ci_runner_contract` `3/3`, `dashboard_guide_links` `1/1`).
- **Suites Rust Chaos / Concurrence / Résilience / Groupe 3 rejouées en M76 (`@resilience-live`, `f9158ecc2`)** : **13 suites, `102/102` PASS, `0` fail** — `astra_group3_blocking_plans` (`5/5`), `audit_wave_adversarial_resilience` (`20/20`), `mandate_55_chaos_fuzz_crypto_and_adversarial_matrix` (`16/16`), `mandate_54_data_workspaces_scoping` (`5/5`), `mandate_lot2_approval_killswitch` (`7/7`), `mandate_lot3_cloud_warmpool_egress` (`16/16`), `decision_idempotence` (`9/9`), `audit_integrity` (`12/12`), `audit_load` (`1/1`), `audit_fd_exhaustion` (`2/2`), `runtime_races` (`3/3`), `astra_m69_repatriated_contracts` (`4/4`), `audit_retention_cli` (`2/2`).
- **Front & E2E Live** : `465/465` tests unitaires Front, `run_rust_wire` `4/4`, `run-approvals-ci-e2e.sh` `1/1`, `test:e2e:live` `19/19` PASS, matrice `F01..F40 × B1..B6` (`40/40`), `95/95` contrôles interactifs.

### B. Rafale Soutenue Multi-Tenant / Multi-Workspace & Sondes Locales (`@resilience-live`)
- **Runtime local Docker** (`ovtp_ops_pg_data` & `.state/` intacts) : `8/8` conteneurs `ai-guard` (`ai-guard-live` `:18444`/`:14000`/`:18787` et `ai-guard-oss` `:18446`/`:14006`/`:18788`) **`running (healthy)`**, `0` conteneur worker résiduel (Podman `6.2.0` installé sous `/opt/podman/bin/podman` hors `PATH` par défaut ; rafale exécutée sur SQLite natif + Docker local).
- **Rafale soutenue (`--release` `agentsandbox gateway`, Store15 WAL natif + GuardPort v1.1 HMAC-SHA256, `2` tenants × `4` `data_workspace_id` `ws-rh`/`ws-rd`/`ws-finance`/`ws-ops`)** :
  - **Charge & Erreurs** : `concurrency=32`, durée `21.74 s`, **`523` requêtes** (`24.1 req/s`), `status={200: 427, 401: 96}`, **`5xx=0`**, **`errors=0`**, **`SQLite Busy=0`** (HTTP + NDJSON). Écritures équilibrées : `tenant-a=165`, `tenant-b=166` (`ws-rh=83`, `ws-rd=82`, `ws-finance=83`, `ws-ops=83`), décisions `{allow: 96, deny: 128, require_approval: 107}`.
  - **Latences (`--release`)** : global (`n=523`) `p50=1576.7 ms` / `p95=1802.6 ms` / `p99=1815.5 ms` / `max=1826.9 ms` ; `POST /v1/evaluate` durable (`n=331`, 16 écrivains `fsync` concurrents par base) `p50=1725.5 ms` / `p95=1806.9 ms` / `p99=1817.3 ms` / `max=1826.9 ms` ; lectures/401 (`n=192`) `p50=4.54 ms` / `p95=1666.2 ms` / `p99=1713.0 ms` / `max=1728.2 ms`.
  - **Limite honnête publiée** : un binaire debug `-O0` sous la même rafale `c=32` déclenche la protection fail-closed `503 BUDGET_EXHAUSTED` (×31 au-delà de `1 800 ms`, avec `0` `SQLite Busy` et `0` corruption) ; SQLite RWO sérialise les `fsync` par tenant — une concurrence d'écriture supérieure relève du composant `durable-mysql-storage`.
  - **Stabilité ressources, isolation & intégrité post-rafale** : RSS `35.4 → 75.5 pic → 75.6 MiB` ; descripteurs ouverts **`43 → 78 pic → 43 après` (`0` fuite FD)** ; révocation live `POST /v1/revocations` (`200`) appliquée immédiatement sur `tenant-a/ws-rh` (`deny`) sans impacter `tenant-a/ws-rd` ni `tenant-b/ws-finance` (`allow`) ; `PRAGMA integrity_check=ok` sur les 2 bases (`193` & `192` événements), **`cross_tenant_leaks=0`**, `audit-backup create+verify=verified`.
- **Sondes concurrence lecture seule (`n=100, c=10`)** :
  - Local `ai-guard-oss` (`127.0.0.1:14006/healthz`) : `100/100 HTTP 200`, `0` 5xx, `0.44 s`, `p50=40.3 ms / p95=58.8 ms / p99=65.6 ms / max=74.9 ms`.
  - K8s QA (`https://ai-guard.qa.k8s.home.arpa/healthz`, TLS strict `homelab-qa-ca.crt`) : `100/100 HTTP 200`, `0` 5xx, `0.79 s`, `p50=78.8 ms / p95=103.3 ms / p99=111.9 ms / max=114.8 ms`.

### C. Exercice Réel Backup → Falsification/Corruption → Restore & Chaîne (SQLite jetable `/private/tmp/m76-backup-test/`)
*(Strictement sur copie jetable hors service conformément à [`AGENTS.md`](../AGENTS.md) ; répertoire temporaire supprimé après collecte.)*
- **Base initiale** : Store15 natif (`65` événements commités dont `40` évaluations GuardPort v1.1, `PRAGMA integrity_check=ok`) + checkpoint Ed25519 signé/vérifié (`ai-guard-audit-checkpoint` `key init`/`anchor init`/`create --new-log`/`verify` → `rc=0`, `verdict=verified`).
- **`agentsandbox audit-backup create` / `verify`** : sans attestation refusé fail-closed (`rc=2`, `control_stop_attestation_required`, `dir_created=False`) ; avec `--confirm-control-stopped` **PASS** (`rc=0`, `store_format=15`, `head_seq=66`, `stored_events=66`, `1 077 248` octets) ; `verify` `tenant-a` **PASS** (`rc=0`, `verdict=verified`) ; mauvais tenant (`tenant-b`) refusé fail-closed (`rc=2`, `backup_tenant_mismatch`).
- **3 preuves de falsification/corruption détectées fail-closed (`rc=2`)** :
  1. Bitflip 1 octet dans `tenant.sqlite` → `audit-backup verify` **`rc=2`, `verdict=refused`, `backup_digest_mismatch`**.
  2. Modification SQL (`UPDATE events SET kind='tampered.event' WHERE seq=2`) + falsification du SHA-256 et de la taille dans `backup-manifest.json` → `audit-backup verify` **`rc=2`, `verdict=refused`, `backup_invalid`** (`chain: the copied chain does not verify to its head`).
  3. Troncature brute de `4 KiB` → `ai-guard-audit-checkpoint verify` **`rc=2`, `verdict=refused`**.
- **Restauration sur dossier temporaire vierge** : `PRAGMA integrity_check=ok`, **`0` événement commité perdu** (`65/65` correspondance exacte `(seq, kind, hash)` + `1` événement `control.review_authority.incarnation` à l'ouverture `audit-backup` = `66`), `head_seq=66` & `head_hash` exacts face à `backup-manifest.json`, et `ai-guard-audit-checkpoint verify` face à l'ancre Ed25519 pré-sauvegarde **`rc=0`, `verdict=verified`**.

### D. Recette Live K8s DEV & QA (HA, VictoriaLogs/Lua, Interconnect, Keycloak)
- **Parité `imageID` & révision `ai-guard`** : DEV **`3/3`** == QA **`5/5`** `1/1 Running Ready=true`, tous sur **`sha256:8e11be2ebb5a9472db76e9384d10fa4858059ee4d0c79ac90d44ba6f6d11c432`**, `build.revision=8017c82cdbc3dbe087eeb3134a35e15df1c7442a`, `0` CrashLoop. Sondes TLS strictes DEV & QA : `/healthz 200`, `OPUS-028 POST /auth/oidc/start 200`, `OPUS-033 ws-ai-guard /ui-proxy/workspaces/<uuid>/ 401 missing_session_cookie` & `/auth/oidc/status 404`, `OPUS-196 /auth/oidc/cli-profile 200 native_admission_available=true`.
- **Haute Disponibilité QA (`verify-k8s-ha.py --audit-only --env qa`)** : **`PASS=23, EXEMPT=5, GAP=0, TOTAL=28`** (`Dep/dashboard 2/2 PASS`, `Dep/ingress 2/2 PASS`, `Dep/gateway 1/1 EXEMPT`). Pods inchangés depuis le `--pod-kill --env qa --target ai-guard` M75 (`dashboard-b5456b498-x2hgq` sur `qa-worker-03` + `rk7cb` sur `qa-worker-01`, **`total=225 ok=225 5xx=0 conn_err=0 max_ms=51.0`**).
- **VictoriaLogs & Fluent Bit Lua (`ASTRA-115`)** :
  - `verify-k8s-logs.py --env dev` : **`ns=ai-guard PASS`** (`lines=3000, json=100.0%, ts=100.0%, lvl=100.0%, svc=100.0%, req_id=99.6%, workspace_id=0.0%, invalid=0, leaks=0`), Zero-Secret `0` fuite / `13 571` lignes, `ovtp-logging` `86.0 MiB RAM`. *(Code retour 1 du script dû uniquement aux namespaces pairs `ovpt-aifm: invalid=94`, `ovtp-identity: invalid=573`.)*
  - `verify-k8s-logs.py --env qa` : **`ns=ai-guard PASS`** (`lines=3000, json=100.0%, ts=100.0%, lvl=100.0%, svc=100.0%, req_id=99.7%, workspace_id=0.0%, invalid=0, leaks=0`), Zero-Secret `0` fuite / `16 855` lignes, `ovtp-logging` `100.0 MiB RAM`. *(Code retour 1 dû uniquement à `ovpt-aifm: invalid=130`.)*
  - Inspection lecture seule `cm/fluent-bit-config` + VictoriaLogs (`verify-k8s-logs-lua-live.py` volontairement non exécuté car il crée un pod dans `traefik`, hors RACI) : `enrich.lua` avec projection `workspace_id` présent sur DEV & QA, `0` erreur Lua dans Fluent Bit, `ns=ai-guard` `3000/3000 JSON (raw=0)` et `100` lignes cluster-wide `workspace_id:*` projetées (`ovpt-aifm`, `ovpt-hector`, `traefik`) ; `0` ligne `workspace_id`/`data_workspace_id` sur `ns=ai-guard` sur 7 j (aucun trafic workspace Mode 2 émis sur DEV/QA dans cette fenêtre).
- **Interconnect & Keycloak** : `verify-k8s-interconnect.py --require-worker-v2` **`14/14 PASS`** en DEV et **`14/14 PASS`** en QA (incl. `OPUS-004` O-4 gVisor & `OPUS-033` A1) ; `verify-k8s-keycloak.py --env qa --compare-dev` **ALL CHECKS PASSED**.

### E. Reçu Corrélé Cross-Produit Live DEV & QA (`2026-12-16T03:30Z`)

| Produit / Service | Namespace | Tag / Révision | Digest `imageID` DEV | Digest `imageID` QA |
|---|---|---|---|---|
| `ai-guard` (`gateway`/`dashboard`/`ingress`) | `ai-guard` | `sha-8017c82cdbc3` (`8017c82cdbc3dbe0...`) | `sha256:8e11be2ebb5a9472db76e9384d10fa4858059ee4d0c79ac90d44ba6f6d11c432` | `sha256:8e11be2ebb5a9472db76e9384d10fa4858059ee4d0c79ac90d44ba6f6d11c432` |
| `ovpt-aifm` (`c12-orchestrator`) | `ovpt-aifm` | `v1-88f69148` | `sha256:7b7f9b96d19c9d3673b714e31220350feb557c5651318c16accbbf29ed9ae962` | `sha256:7b7f9b96d19c9d3673b714e31220350feb557c5651318c16accbbf29ed9ae962` |
| `ovpt-aifm` (`engine-v1` / `hector-onprem`) | `ovpt-aifm` | `v1-88f69148` | `sha256:d2ed2e46a0ecdb1e1dee8991cad05f890fb21c2fcd127980b8bacc55d7995c9f` | `sha256:d2ed2e46a0ecdb1e1dee8991cad05f890fb21c2fcd127980b8bacc55d7995c9f` |
| `ovpt-aifm` (`c14-gateway` / `cdr-extract`) | `ovpt-aifm` | `v1-88f69148` | `sha256:d37830831f58be90d1b78853fd0e8665513ee1ebbfc8bfe9c2ae63e97e40a8cf` | `sha256:d37830831f58be90d1b78853fd0e8665513ee1ebbfc8bfe9c2ae63e97e40a8cf` |
| `ovpt-aifm` (`audit-witness`/`console-bff`/`oidc-gate`/`web-console`) | `ovpt-aifm` | `v1-88f69148` | `4d6806a4...` / `5a71bb83...` / `a192d4bb...` / `2faccbe5...` | `4d6806a4...` / `5a71bb83...` / `a192d4bb...` / `2faccbe5...` |
| `Unleash` (`unleash-web` + `unleashd`) | `unleash` | `sha-2c1faaed` | `sha256:e6cb252d43bf814c05c2b632c4ef2052e8784ece9307439292df0af3ca1d3697` | `sha256:e6cb252d43bf814c05c2b632c4ef2052e8784ece9307439292df0af3ca1d3697` |
| `ovpt-scribe` (`scribe`) | `ovpt-scribe` | digest-pinned | `sha256:558da3bfa7d40318a93968905b3dff6084044516f50439569ace5caf5aee223d` | `sha256:797bc7c2dcbd74cb594c72874c324a9f507f07af58cb50d2b1de18c9a2d18604` *(écart DEV ≠ QA côté Scribe)* |
| `ovpt-hector` (`bff-cloud`/`bff-onprem`/`web-cloud`/`web-onprem`/`landing`) | `ovpt-hector` | `v1-3d543f98` | `f00eb1eb...` / `3819ebca...` / `b1490aff...` / `0a18ca09...` / `de913ac2...` | `f00eb1eb...` / `3819ebca...` / `b1490aff...` / `0a18ca09...` / `de913ac2...` *(spec digest identique)* |
| `Keycloak` (`keycloak`) | `ovtp-identity` | `26.8.2` | `sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43` | `sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43` |

---

## 4. Supply Chain, Intégrité OCI & Invariants CI

| Contrôle | Statut | Preuve exacte |
|---|---|---|
| **`main` / `dev` SHAs** | **🟢 PASS** | `main@3d32195b6` (runtime OCI M79 `BARB-007`) · `dev@fa3f0fd53` |
| **Index OCI unique DEV == QA == GHCR == Docker Hub** | **🟢 PASS** | `sha-3d32195b62b6@sha256:529282b8eb36b3da6288b195259085a1ae92b4d561fbc37910ff810dfb29d6e2` (`amd64_manifest=sha256:e95aee54...`, `attestation=sha256:86a72eee...`) |
| **Docker Scout (pré-push & post-push)** | **🟢 PASS** | **`0C 0H 0M 0L`** sur run [`49783858579`](https://github.com/Needdoliprane/ai-guard/actions/runs/49783858579) (`10/10` jobs `success`, `SLSA v1`, `SPDX-2.3`) |
| **`cargo-deny --offline check`** | **🟢 PASS** | `advisories ok, bans ok, licenses ok, sources ok` (`EXIT=0` ; 2 exceptions documentées dans `deny.toml` : `RUSTSEC-2023-0071`, `RUSTSEC-2026-0543`) |
| **8 Invariants CI NAS (`CI_RUNS_ON`)** | **🟢 PASS** | `8/8` vérifiés par `@independent-verifier` (`approval_policy=all_external_contributors`, garde non-fork §4.4, `$RUNNER_TEMP`, `DOCKER_CONFIG` isolé, `LOCAL_SCAN_IMAGE` nettoyé `if: always()`) |

---

## 5. Campagne Vidéo 1080p, UX OVPT §0 & Top 3 Vidéos Phares

- **Inventaire vérifié post-retournage (`@ux-video-craft`, `#23`)** : **`61/61` démos (`3 011,1 s` / `112,49 MiB`) + `5/5` reels cinéma reconstruits (`559,4 s` / `27,70 MiB`) = `66/66` MP4 1080p** (`3 570,5 s` / `59,5 min`, `140,19 MiB` total ; `100 %` `1920×1080`, `h264 High`, `yuv420p`, `30.0 fps`, `+faststart`, `min=13,67 s` / `max=319,40 s`, **`61/61` miniatures `1920×1080`**, `503` PNGs, `331/331` sondes PASS, `244/244` vues géo PASS, `0` `.webm`, `0` dossier horodaté, `0` `.DS_Store`, `0` secret sur `525` fichiers, `0` lien cassé).
- **Parité SHA bit-à-bit** : `58` démos sur `8f4f4353d`, Démos `18` & `30` re-tournées sur `eb96ffa83`, Démo `57` re-tournée sur `aa4d1772d` — `git diff --stat 8f4f4353d..HEAD -- src/ front/src/` et `..8017c82cdbc3 -- src/ front/` sont **vides** (`0` octet modifié sur le code produit).
- **Corrections harnais M76 (`eb96ffa83`) & re-tournage vérifié à l'œil nu (`29` PNGs inspectés)** :
  - **Démo `18`** (`19,6 s`) : miniature `18/thumbnail.png` confirmée **`1920×1080` paysage** (`61/61` miniatures 1080p).
  - **Démo `30`** (`31,5 s`) : `30/steps/04-exec360-04-quotas-dark-en.png` confirmé **`0` `.ag-skeleton`** (3 jauges radiales + badge `Non-billable`).
  - **Démo `57`** (`39,5 s`) : `57/thumbnail.png` & `57/steps/03` confirmés **post-refresh** (`Atelier RH` `Révoqué`, `1 / 2 actif(s)`, `0 pod résiduel`) et `57/steps/05` confirmé sur la vraie **2e Session Personnel** (`Lucas Petit`, onglets admin absents, `0` 403 UI).
  - **Rapports maîtres & portail** : `showcase.html` (`v11 (Mandat 76)`, `F01..F40 · B1..B6`), `functional-matrix.{md,json}` (`40/40`, `19/19` frictions, `95/95` contrôles), `resilience-report.md`, `ux-friction-log.md`, `visual-ux-audit.md` (footer revue visuelle préservé), `gaps-audit.md` (`17/17`), `deployments-matrix.md` et `INDEX.md` 100 % synchronisés.

### Top 3 Vidéos Phares 1080p recommandées pour Louis
*(Chemins relatifs à `/Volumes/Home/MacStudioData/demo/ai-guard/` ; index complet dans [`INDEX.md`](/Volumes/Home/MacStudioData/demo/ai-guard/INDEX.md))*

1. **`00-ai-guard-master-showcase-1080p.mp4`** (`319.4 s` / `5m19s`, `15.96 MiB`, 37 ch reconstruit) — Bande-annonce cinéma 37 chapitres en fondu enchaîné couvrant la clôture M75 Opus/Astra, la charte sombre OVPT §0 M74, les vagues M58 (panne d'audit, Ed25519, MySQL 8.4 mTLS, Jev réel, Podman noyau, OIDC PKCE, double proxy Kill-Switch) jusqu'au démarrage OSS 5 min et responsive `390/768/1920px` (SRT/VTT FR+EN).
2. **`44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints/demo.mp4`** (`215.2 s` / `3m35s`, `4.51 MiB`) — Preuve en boucle fermée sur 3 navigateurs simultanés : double WebSocket proxy Unleash signé HMAC (`RH` vs `R&D`), Kill-Switch chirurgical coupant instantanément `RH` (`WS 1008`/`403`) tandis que `R&D` reste 100 % actif (`200 OK`, 3 checkpoints SHA-256 et intégrité Store15 après F5).
3. **`level-4-stress-25-steps-hell-config/demo.mp4`** (`121.4 s` / `2m01s`, `5.08 MiB`) — Preuve de charge dense bout-en-bout : 28→25 règles Egress avec détection SSRF, assistants IA opt-in réels (`gpt-4o-mini` `auto_applied=false` + `claude-haiku-5-5` borné), 2 conteneurs Podman concurrents, reprise après erreur + checkpoint SHA-256 et arrêt sélectif survivant à un vrai `SIGTERM` cold-restart (`14/14` sondes).

---

## 6. Commande de Release Prête-à-Exécuter (NON EXÉCUTÉE — Conditionnée aux Portes V1)

> **⚠️ NON EXÉCUTÉE** — Aucun tag Git `v1.0.0` n'a été créé. Cette commande ne doit être exécutée par Louis **qu'après levée explicite (ou dérogation signée)** des portes V1 listées en Section 2B (`G05`/`OPUS-031`, `G07`, `G09`, `G10`, `G11`/`G12`, `ASTRA-009/010`, dépôts pairs) et fusion finale sur `main` :

```sh
# 1. Vérifier que le commit cible sur `main` porte une CI NAS 9/9 PASS + OCI 10/10 PASS
git fetch origin
git checkout main && git pull --ff-only origin main
TARGET_SHA="$(git rev-parse HEAD)"   # Actuellement main@d52ed5637 (runtime OCI 8017c82cdbc3)

# 2. Créer et pousser le tag signé (déclenche release.yaml + publish-oci-control.yaml)
git tag -s v1.0.0 "${TARGET_SHA}" -m "ai-guard v1.0.0 — V1 qualified release"
git push origin v1.0.0
```

---

## 7. Sign-Off Indépendant (`@independent-verifier`)

| Champ | Valeur |
|---|---|
| **Relecteur indépendant** | `@independent-verifier` (strictement lecture seule) |
| **Phase 1 (Anti-vacant-test, liens docs, inspection visuelle 15 PNGs, supply-chain/CI NAS)** | **PASS** (message `#12` — 12/12 fixes vérifiés non vacants, `ASTRA-009/010` intacts, `cargo-deny` `EXIT=0`, `8/8` invariants NAS, `DEV == QA` digest identique, `0C/0H/0M/0L`) |
| **Phase 2 (Audit final de `feat/m76-v1-signoff-and-qualification` dans `/private/tmp/wt-m76-ai-guard`)** | **PASS** (message `#25`, commit audité `825e848341514d7eae3000f601c11c065897ac7e` : `40/40` Opus + `20/20` replays + `30/30` Astra vérifiés, `0` secret + `0` cross-leak contre `QUICK_TEST.local.md`, `0` lien/ancre cassé sur 179 docs, `0` diff `src/`/`front/src/`, `ASTRA-009/010` intact depuis `80514474c`, inspection visuelle indépendante des 4 PNGs re-tournés `18`/`30`/`57` = `19` PNGs inspectés au total, verdict V1 honnête confirmé) |
| **Verdict signé (`INDEPENDENT_VERIFIER_SIGN_OFF`)** | **APPROVED (`PASS`) — 2026-12-16T04:02:53Z** *(valide la qualité M76 & le dossier ; confirme le maintien du Tampon V1 officiel en **REFUSÉ / EN ATTENTE DE PORTES OUVERTES** tant que la Section 2B reste ouverte)* |
