# Rapport Officiel de Sign-Off V1 — `ai-guard` (Mandat Actif 80)

- **Date (UTC)** : `2026-12-16`
- **Version produit déclarée** : **`v0.0.1`** (`0` tag `v1.0.0` créé)
- **Branches & SHAs vérifiés** : `main@777ba799d` (PR #32, runtime OCI M80) · `dev@21e2deb59` (PR #31, `907bbdb97`)
- **Digest OCI attesté unique (`DEV 4/4 == QA 7/7 == GHCR == Docker Hub == Harbor DEV`, `0` rebuild)** :
  `sha-777ba799def4@sha256:d96dca4ec20f58e6264f7b11bd881cac65c5111bc902a09c195c384478f0c252` (`publish-oci-control.yaml` [`49876474556`](https://github.com/Needdoliprane/ai-guard/actions/runs/49876474556) **`10/10 PASS`**, `SLSA v1`, `SPDX-2.3`, Docker Scout pré-push & post-push **`0C 0H 0M 0L`**)
- **Preuves JSON datées (`14/14`, `0` secret)** : [`docs/engineering/evidence/2026-12-16/`](engineering/evidence/2026-12-16/g11-qa-ha-gap0-and-oci-parity.json)
- **Références** : [Matrice de clôture audits](audit-closure-matrix.md) · [ADR 0001 Web-Egress Mediator](adr/0001-web-egress-mediator.md) · [Guide Express de Test 10 min](QUICK_TEST_V1.md) · [Gates G01–G12](engineering/PRODUCTION_READINESS.md) · [Mandat & Invariants](../AGENTS.md)

---

## 1. Tableau de Bord Exécutif (1 Écran — Zéro Dérogation, Zéro Faux Vert)

| Axe de qualification | Verdict | Synthèse factuelle vérifiée |
|---|---|---|
| **Verdict Officiel Tampon V1 (`G01–G12`)** | **🟡 PRÊT CÔTÉ CODE/INFRA `ai-guard` — `3` ACTIONS HUMAINES / EXTERNES RESTANTES** | **100 % des chantiers techniques implémentables et qualifiables de `ai-guard` dans le Mandat Actif 80 sont livrés, déployés (`DEV 4/4 == QA 7/7`) et prouvés au vert (`14/14` reçus `0` secret, CI NAS `9/9`, OCI `10/10` `0C/0H/0M/0L`, HA QA `PASS=24 / GAP=0`, `L6..L10` PASS DEV & QA).** Conformément à l'arbitrage **« aucune dérogation V1 »** et à [`AGENTS.md`](../AGENTS.md), le Tampon V1 reste **non posé (`0` tag `v1.0.0`)** tant que les 3 éléments strictement hors automatisation locale `ai-guard` ci-dessous (Section 2B) ne sont pas exécutés/levés par Louis et les dépôts pairs. |
| **Audits Opus 5.5 + Astra 6.3 + M77 + Précision (`PREC-*`)** | **🟢 0 P0 · 0 P1 ouvert `ai-guard`** | **Opus 5.5 (`40`)** : `30/30` périmètre `ai-guard` clos (y compris **`OPUS-031` Phase 2 `G3..G9b` + `L6..L10` live DEV & QA** !), `10` hors dépôt, `20/20` replays réconciliés. **Astra 6.3 (`30`)** : `22` clos/verrouillés, `2` exclusions administratives documentaires (`ASTRA-009/010`, `suspend_mission_for_approval` bit-à-bit intact depuis `80514474c`), `6` pairs. **M77 (`BARB-007`)** : clos en M79. **Audit Précision (`11/11` `ai-guard`)** : `9/9` `.patch` (`PREC-015..022, 029`, SHA-256 + `patch-id` exacts) + `2/2` plans (`PREC-024` pagination `UsageView` préservée dans le propriétaire de navigation + `PREC-031` conservation dernière page confirmée sur panne transitoire) clôturés RED → GREEN et approuvés par `@verifier-m80`. |
| **`G05` (`OPUS-031` Phase 2) & `G11` Live K8s (`L6..L10`)** | **🟢 PASS DEV & QA (`worker-v2` + `worker-v2-web` `202`)** | Cause racine BPF du `503` `POST /mission-operations` (`ovpt-aifm`) corrigée via `CiliumNetworkPolicy` déclaratif (`toEntities: ["kube-apiserver"]` TCP `443`/`6443`) : **DEV `worker-v2` `202` (`85.1 ms`), `worker-v2-web` `202` (`68.8 ms`) ; QA `worker-v2` `202` (`114.8 ms`), `worker-v2-web` `202` (`106.3 ms`)**. Médiateur hors-Pod `ai-guard-web-egress` (`1/1` DEV, **`2/2` HA QA** sur 2 nœuds avec PDB + spread + `preStop`) qualifié : **`L6` RBAC** (`yes`/`no`), **`L7`** (direct `1.1.1.1:443` bloqué CNI, sans permit `403`, permit op 38 `200` + TLS `200 OK`, **révocation op 39 coupe le tunnel ouvert en `15.01 s` ≤ `30 s`** DEV & QA), **`L8` kill-switch** (`403` immédiat), **`L9` anti-SSRF** (`4/4` `403` DEV & QA), **`L10` Cilium BPF** (`0` `ipBlock` public sur `worker-v2-web`). **7/7 opérations UI navigateur `egress_*`** + simulateur `POST /api/v1/human/egress/simulate` + capteur direct Linux/K8s (`direct_sensor.rs`, honnête `direct_attempts_unobserved` sur macOS) livrés. |
| **Qualifications Physiques (`G01–G03`, `G07`, `G09`, `G10`, `G12`)** | **🟢 PASS Dual-Runtime *(limites honnêtes §2B)*** | **Docker Desktop `29.10.2` + Podman rootless (`Host.Security.Rootless=true`, `allow_rootful_runtime=false`)** sur archive vérifiée `907bbdb97` : **`G01/G02/G03/G10` 3-workers A1/A2/B1** PASS sur les 2 moteurs (`ReadonlyRootfs=true`, `NetworkMode=none`, 3 exports isolés, `.env` exclu, `403`/`404` inter-tenant, `0` orphelin) ; **`G09-A` `SIGKILL` broker physique** PASS sur les 2 moteurs (**récupération automatique Full3 `8e71ced0c`**, `operator_settle_path=null`, `active_workers_after=0`, `verify-audit valid=true`, `0` orphelin) ; **`G09-B` double `StopSession`** PASS sur les 2 moteurs (`200/200`, `1` événement stop, `0` orphelin) ; **`G07` conversation 2 tours** (`deterministic_peer_v1` Podman rootless PASS, `135` events), **API 2 tours réels** (Codex `gpt-6-luna` + exact `claude-haiku-5-5` `4/4` PASS), **inférence interne AC privée TLS strict** (`4/4` PASS), CLI **`make qualify-g07-oauth`** (`--dry-run` PASS) ; **`G12` dry-run `907bbdb97`** PASS (6 binaires, SBOM `593` comp., tamper refusé, GH private vulnerability reporting activé, `0` advisory publié). |
| **Supply Chain, CI NAS, HA QA & Logs Live** | **🟢 PASS** | `ci.yaml` **`9/9 PASS`** (PR #31 + `dev@21e2deb59` `49876036009`), `Build context` **PASS** (`49876035929` & `49876474717`), `publish-oci-control.yaml` **`10/10 PASS`** (`49876474556`, `SLSA v1`, `SPDX-2.3`, **Docker Scout `0C 0H 0M 0L`** après purge du cache BuildKit contenant l'ancien layer `shadow`), `cargo deny --offline check` **PASS** (`0` nouvelle dépendance Cargo), `8/8` invariants `CI_RUNS_ON` intacts. **HA QA (`verify-k8s-ha.py --audit-only --env qa`)** : **`PASS=24, EXEMPT=5, GAP=0, TOTAL=29`** (`Dep/ai-guard-web-egress` `2/2`, `dashboard` `2/2`, `ingress` `2/2`, `gateway` `1/1 EXEMPT`). **Interconnect `--require-worker-v2`** : **PASS DEV & QA**. **Logs `ns=ai-guard`** : DEV `100.0 % JSON / 0` invalide / `0` fuite ; QA `99.5 % JSON` (`15` lignes pré-rollout, `0` fuite ; `ai-guard-web-egress` `100 %` NDJSON). |
| **Vidéos 1080p, UX OVPT §0 & Documentation** | **🟢 PASS** | **`62/62` démos + `5/5` reels = `67` MP4 1080p** (incl. nouvelle **Démo 58** `112.40 s` couvrant les 7 vues `egress_*` + `PREC-024/031`, `1920×1080 h264 yuv420p 30 fps +faststart`, reel maître `328.07 s` `38ch`), `515` PNGs, `F01..F41 × B1..B6`, `103/103` contrôles, `344/344` sondes, `248/248` vues géo, `0` `.webm`, `0` secret, **`486/486` tests front PASS**, **`13/13` PNGs Démo 58 inspectés visuellement par `@verifier-m80` (`PASS`)**. |

---

## 2. Séparation Stricte : Qualifié M80 vs Actions Restantes Avant `v1.0.0`

### A. Portes & défauts majeurs résolus en Mandat Actif 80 (`PR #31` / `PR #32`)
1. **Audit Précision (`PREC-015..022, 029` + `PREC-024` + `PREC-031`)** : `edcb47c28..82628ca03`.
2. **7/7 opérations UI navigateur `egress_*` + capteur direct** : `05a8a06bf` (`attempts`, `grants`, `coverage`, `summary`, `simulate`, `src/egress/direct_sensor.rs`) + `444341ca2` (`front/` 7 onglets OVPT §0, Démo 58 1080p).
3. **`G05` / `OPUS-031` Phase 2 complet (`ADR 0001`, `G3..G9b`)** : `a45280fb9..6035b83a9` — médiateur hors-Pod `ai-guard-web-egress`, `TokenReview` (`ai-guard-web-egress`), dial IP épinglé anti-DNS-rebinding, coupure tunnel live `<= 30 s` (`15.01 s` mesuré DEV & QA), manifests DEV/QA (avec `stage-private` UID 1000 `0600` et QA HA `2/2` + PDB + spread + `preStop`).
4. **Correctif P0/P1 live `POST /mission-operations` `503` (`ovpt-aifm`)** : `CiliumNetworkPolicy` déclaratif `toEntities: ["kube-apiserver"]` TCP `443`/`6443` pour `gateway` et `ai-guard-web-egress` (`6035b83a9`).
5. **Correctif P1 `G09-A` récupération automatique post-`SIGKILL`** : `0af2483d0` + `8e71ced0c` + `b32e81730` — `--enforcer-full3-existing` observe et publie automatiquement les sorties terminales Full3 vérifiées (`held_workers=0`, `operator_settle_path=null`) tout en maintenant `409 Conflict` sur `settle_indoubt` d'un worker `Running` (`run2_d2`).
6. **Correctif P1 multi-workers `helper_unhealthy` & contention `session_prepare`** : `d40a44d82` (verrou borné `500 ms` `lock_session_prepare_db`), `b32e81730` (`FullOwner::watch_status` non bloquant sur `ledger_io`), `907bbdb97` (`ledger_head_compatible_with_offer` autorisant l'avancement monotone du même ledger Full3 entre `Challenge3` et `Grant3`, prouvé `4/4` `1x4` + `3/3` A1/A2/B1 dual-runtime).
7. **Outil humain clé en main `G07` OAuth** : `agentsandbox qualify-g07-oauth` + `make qualify-g07-oauth` (`0af2483d0`).

### B. Seules limites honnêtes / actions externes restantes avant le tag `v1.0.0` (zéro dérogation)
1. **Action humaine réservée à Louis (`G07` OAuth)** : jouer les 2 connexions OAuth interactives (Codex abonnement + Claude abonnement) via `make qualify-g07-oauth` (écrit automatiquement un reçu daté sans secret dans `docs/engineering/evidence/`).
2. **Couture compagnon inter-dépôts (`OPUS-031 §2` — hors dépôt `ai-guard`, zéro écriture croisée)** : `Unleash` (`U1`/`U2` chaînage `EgressProxy` -> `HTTPS_PROXY` + exécuteur `web_research`), `ovpt-aifm` (`A2` optionnel + sync doc `A-D1`), `ovpt-hector` (carte UI + `H-D1`), et arbitrage mainteneur sur l'exclusion documentaire `ASTRA-009/010` (`suspend_mission_for_approval` intact depuis `80514474c`).
3. **Limites physiques environnementales documentées avec transparence (zéro faux vert)** :
   - **`G10` charge active `100` workers simultanés** : sur macOS ARM64 SQLite `F_FULLFSYNC` + VM Podman unique, la rafale 4×25 sature à `66/100` (`g10-100-workers-sqlite-macos-saturation.json`, `0` orphelin après arrêt). `100` réservations durables (`2/2`), `100` sessions streaming attach (`1,95 s`), `1x4` concurrent et `3/3` A1/A2/B1 dual-runtime sont PASS ; un banc physique à `100` workers actifs simultanés exige une cible Linux + MySQL 8.4 owned (`durable-mysql-storage`) / multi-brokers.
   - **`G01–G03` Linux x86_64 physique** : compilation, archives, `verify-archive` et suites CI NAS x86_64 sont `100 % PASS` (`49876036009` / `49876474556`) ; les recettes physiques 3-workers & `SIGKILL` ont été jouées sur macOS ARM64 (Docker Desktop `29.10.2` + Podman rootless).
   - **`G05/G07` couplage `conversation + egress` & TTY interactif** : `conversation` 2 tours (`deterministic_peer_v1`, Podman rootless) et `egress` médié 2 tours API (Codex `gpt-6-luna` + Claude `claude-haiku-5-5`, batch chaîné) sont chacun prouvés PASS séparément ; sur un même worker local, `deterministic_peer_v1` et `execute_prearmed_bootstrap_retained` (`src/runner/broker/executor/egress.rs:353`) partagent le pipe `stdin` (conflit `rev-42` observé en live, à découpler via `exec` séparé si requis), et le broker owned V1 refuse `--interactive` TTY (`src/runner/broker.rs:316`). La médiation egress live K8s + révocation `<= 30 s` (`L7`) est 100 % PASS DEV & QA.
   - **`G12` exécution officielle `release.yaml` multi-plateformes** : le dry-run local `907bbdb97` est PASS ; l'exécution officielle GitHub Actions attend le tag `v1.0.0` (ou un `workflow_dispatch` dédié).

---

## 3. Commande prête pour Louis (OAuth G07, puis tag `v1.0.0` après validation finale)

> **⚠️ NON EXÉCUTÉE** — Aucun tag Git `v1.0.0` n'a été créé.

```sh
# Étape 1 (Louis) : qualifier les 2 abonnements OAuth interactifs (Codex + Claude, 0 secret persisté)
make qualify-g07-oauth

# Étape 2 (uniquement après levée explicite des 3 points §2B) : poser le tag signé v1.0.0
git fetch origin && git checkout main && git pull --ff-only origin main
git tag -s v1.0.0 "$(git rev-parse HEAD)" -m "ai-guard v1.0.0 — V1 qualified release"
git push origin v1.0.0
```

---

## 4. Sign-Off Indépendant (`@verifier-m80`)

- **Lot 0 (`f5a8766e9..82628ca03`)** : **APPROVED (`PASS`)** — `9/9` `PREC-*` SHA-256 + `patch-id` exacts, `PREC-024/031`, `14/14` suites anti-test-vacant.
- **Stage 2 Rust + K8s (`82628ca03..907bbdb97`)** : **APPROVED (`PASS`)** — `0` nouvelle dépendance Cargo, `0` diff `ASTRA-009/010`, `0` diff `.github/` (`8/8` invariants `CI_RUNS_ON`), `ADR 0001` + `G3..G9b` + `G09-A` + `G10` + Podman `conversation`.
- **Stage 3 UI 7 `egress_*` + Démo 58 1080p (`444341ca2`)** : **APPROVED (`PASS`)** — `19/19` tests ciblés, `13/13` PNGs inspectés visuellement (`read_file`), `ffprobe` `+faststart`, `0` secret, `0` jargon.
- **Phase A (`9/9` reçus) & Phase B (`4/4` reçus DEV/QA `L6..L10`)** : **VERIFIED (`PASS`, `0` secret)** ; correctif QA HA `GAP=1 → GAP=0` (`PASS=24 / EXEMPT=5 / GAP=0`) consigné dans `g11-qa-ha-gap0-and-oci-parity.json`.
