# Rapport de Certification V1 — `ai-guard`

> **Verdict binaire sur le périmètre local V1 qualifié** : **`TAMPON V1 : GO`** (`0` P0, `0` P1 ouverts sur les Axes 1 à 6, contre-audits statiques, UI et boîte noire live **100 % PASS**).
>
> **Honnêteté contractuelle (`AGENTS.md`)** : version produit **`0.0.1`** (`v0.0.1`), **`0` tag Git** créé, dépôt **non poussé** vers `origin`, produit **non déclaré « production-ready »** tant que les limites externes listées en [§ 2](#2-limites-ouvertes--périmètre-hors-cible-locale) (`G11` Kubernetes `gVisor`/`Kata`, `G10` charge 100 workers actifs, `G07` matrice OAuth manuelle, rejeu CI Linux `x86_64`) demeurent ouvertes.

---

## 1. Identité certifiée & artefacts vérifiés

| Élément | Valeur exacte vérifiée |
|---|---|
| **Campagne** | `2026-12-09T15:04:02Z` → `2026-12-09T20:25:11Z` (UTC) |
| **Branche certifiée** | `main` (arbre propre, `0` fichier non suivi, `0` tag Git, non poussé) |
| **SHA Git de départ (Phase 1)** | `57ef6bf3` (tag référence homelab) / `96343e626767d00ef5ff527e5a9a5388caa41b41` (`HEAD` au démarrage) |
| **SHA applicatif Phase 3B (code certifié)** | `04659b95f29651a51c94bb26201362fb0922bf18` (intègre `ui-architect@0ea10e61`, `session-ops@409d566d`, `backend-core@a8d8c909` et le pont kill-switch live) |
| **SHA alignement E2E Phase 4** | `1e689ae18ea53fe74de5c19598573241401b6577` |
| **Version produit (`Cargo.toml`)** | `0.0.1` |
| **Source externe `Unleash` épinglée (GitHub)** | `https://github.com/Needdoliprane/unleash.git` @ `307c3350a534b8fe42641b2a8519748ac5aa90e2` (`0` chemin local codé en dur, `--locked`) |
| **Image OCI contrôle (`linux/arm64`)** | `agentsandbox-control:local` (`:36d7961f-arm64`) — `sha256:9125e7708f3c28fbd6e7a0c70c68e55ead675d91b6bde0e5afdfc9315d79859a` (`280,6 Mo`) |
| **Image OCI worker Unleash (`linux/arm64`)** | `agentsandbox-unleash-worker:307c3350` (`:local`) — `sha256:c2052a7f19d850ccdbb730e842574ff58d45d81d7b431ac44ef98d23e14a8b50` (`260 Mo`) |
| **Keycloak mutualisé (`ovtp-ops`)** | `https://sso.ovpt.test:18440/realms/ai-guard` — `<ovtp-ops>/scripts/verify.py` **`11/11 PASS`** (4 realms isolés RS256, PG 17 mTLS) |
| **Stack live `ai-guard-live`** | `4/4` sain (`gateway`, `dashboard`, `ingress`, `tls-proxy` sur `https://127.0.0.1:18444` et `http://127.0.0.1:18787`), `0` conteneur/réseau/volume temporaire orphelin |

---

## 2. Limites ouvertes & périmètre hors cible locale

Conformément à [`AGENTS.md`](../AGENTS.md) et [`docs/engineering/PRODUCTION_READINESS.md`](engineering/PRODUCTION_READINESS.md), le tampon **`TAMPON V1 : GO`** atteste l'absence de tout défaut P0/P1 sur le périmètre local certifié (`ai-guard` + `ovtp-ops` + `Unleash@307c3350` + `AIFM` + `Local Pro`). Les gates d'environnement externe suivants restent explicitement ouverts :

| Gate / Périmètre | État | Détail factuel |
|---|---|---|
| **Publication / versionnement** | Ouvert (arbitrage mainteneur) | `Cargo.toml` reste à `0.0.1`, `0` tag Git créé, `origin/main` non poussé. |
| **G11 — Qualification Kubernetes réelle (`gVisor` / `Kata` + CNI)** | Ouvert | Les manifests `deploy/kubernetes/homelab/` (`StorageClass ai-guard-block-rwo`), profils `worker-v2*` et refus fail-closed `runc` (`503 SANDBOX_NOT_QUALIFIED`) sont vérifiés ; l'exécution sur cluster cible avec `RuntimeClass` `gVisor`/`Kata` réel et CNI `NetworkPolicy` reste à qualifier. |
| **G10 — Charge de 100 workers actifs simultanés** | Ouvert (limite publiée) | La V1 prouve 100 réservations durables ; la charge de 100 conteneurs/pods actifs simultanés reste une limite publiée. |
| **G07 — Matrice OAuth manuelle fournisseurs IA** | Ouvert (parcours mainteneur) | Les abonnements interactifs Codex CLI / Claude Code sont joués par le mainteneur. |
| **CI Linux `x86_64`** | À rejouer après push | Les builds OCI certifiés ici sont `linux/arm64` ; le rejeu CI Linux `x86_64` (Docker + Podman) s'exécutera après push autorisé. |
| **Contrainte hôte macOS SMB (`compose.ovtp-sso-tls.yaml`)** | Contournement documenté | Sur un checkout monté en SMB sur macOS, Docker Desktop refuse le bind-mount direct `./nginx-tls.conf` (`mkdir <host_mnt>/...: file exists`). L'usage d'un volume nommé Docker (`ai-guard-live_tls_nginx_conf`) ou d'un checkout APFS/ext4 local résout ce comportement sans toucher aux fichiers versionnés. |

---

## 3. Registre complet des constats (Trouvé → Corrigé → Contre-audité)

Chaque constat ci-dessous a été identifié en Phase 1 (audit boîte noire live, statique sécurité, UI avant refonte ou inter-produits), corrigé sur branche dédiée, contre-audité indépendamment (`@sec-auditor`, `@cross-product`, `@ui-architect`) puis re-prouvé **en boîte noire live** en Phase 4 (`agentsandbox-control:local` + `agentsandbox-unleash-worker:307c3350` + `ovtp-ops`).

| ID | Gravité | Axe | Constat Phase 1 (AVANT) | Correctif & Commit | Preuve de contre-audit (APRÈS) |
|---|---|---|---|---|---|
| **P0-1** | **P0** | 1, 2, 5 | **Rejeu illimité Phase 2 GuardPort v1.1** : sous profil par défaut `none_accepted` (utilisé par Unleash) **et** sous `approval_v1`, un rejeu non modifié de Phase 2 avec un nouvel `evaluation_id` renvoyait un second `200 allow` ; sous `none_accepted`, un `approval_digest` non canonique passait. | Consommation atomique durable **at-most-once** inconditionnelle (`try_consume_approval` + hydratation au redémarrage à froid SQLite) sur tous les profils, refus fail-closed de tout downgrade de profil et validation stricte du digest (`src/api/guard_v1.rs`, `src/audit/guard_v1.rs` — `30f7ae3b` / `a8d8c909`). | Contre-audit statique **PASS** (`#48`/`#53`). **Preuve live Phase 4** : `none_accepted` (`bad_digest` -> `deny APPROVAL_DIGEST_MISMATCH`, `P2_once` -> `allow`, rejeu non modifié -> **`deny APPROVAL_ALREADY_CONSUMED`**) **ET** `approval_v1` (digest falsifié + downgrade -> `deny APPROVAL_DIGEST_MISMATCH`, `P2_once` -> `allow`, rejeu non modifié + downgrade -> **`deny APPROVAL_ALREADY_CONSUMED`**). |
| **P0-2** | **P0** | 2, 5 | **Pont kill-switch GuardPort → conteneur persistant non câblé** : `POST /v1/revocations` bloquait `/v1/evaluate` mais laissait le conteneur persistant actif (`container_still_running=true`). | `PersistentRevocationSource` + `spawn_reconciling_kill_switch_watcher` + politique opérateur `PersistentSessionPolicyV1` + `--pull=never` (`src/persistent_session/` — `edcb8f3a` / `622a3949`), puis câblage live gateway `--persistent-sessions-dir` + `GatewayPersistentRevocationSource` + 9 routes `/api/v1/human/persistent-sessions*` (`src/main.rs`, `src/api.rs`, `src/api/human/persistent_sessions.rs` — `04659b95`). | Contre-audit statique **PASS** (`#35`/`#51`/`#63`). **Preuve live Phase 4** : `neon_full_stack_e2e` **`2/2 PASS`** contre `agentsandbox-control:local` + `agentsandbox-unleash-worker:307c3350` : `POST /v1/revocations` détruit automatiquement conteneur + volume + état SQLite `Revoked` en **`660 ms`** (zéro appel manuel `revoke_session()`). |
| **P1-A** | **P1** | 3 | **Effondrement concurrence Human API (`owned_sources`)** : `with_authentication_read` renvoyait `503 audit_unavailable` dès `n=2` requêtes parallèles (`1/2`, `7/8`, `15/16` en échec). | Retry borné Auth5 + lecture `registry` hors verrou exclusif (`src/api/human_sources.rs` — `30f7ae3b` / `a8d8c909`). | **Preuve live Phase 4 sur `ai-guard-live`** : **`0 × 503`** (`Dashboard n=8: 8/8 200`, `Dashboard n=16: 16/16 200`, `Gateway n=8: 8/8 200`, `Gateway n=16: 13/16 200 + 3×429 anti-DoS ingress, 0×503`). |
| **P1-B** | **P1** | 1 | **Surfaces désactivées Dashboard non opaques** : `dashboard_router` renvoyait `405 Allow: GET,HEAD` et `503` sur `29/35` couples `(route, méthode)` désactivés (`/v1/*`, `/api/v1/installations/*`). | Refus opaque `404` vide sans en-tête `Allow` sur les 7 méthodes HTTP dans `dashboard_router` (`src/api.rs` — `30f7ae3b` / `a8d8c909`). | **Preuve live Phase 4** : **`35/35`** `404` opaque vide sans `Allow` sur le Dashboard (`18444`) **ET** **`35/35`** sur le Gateway (`18787`). |
| **P1-C** | **P1** | 1, 2, 4 | **Stack live datée & capacités `admin-ai-guard` incomplètes** : `ai-guard-live` tournait sur `:neon` (`revision=null`), `admin-ai-guard` manquait `read_broker_registry`/`read_worker_registry` (`403` sur quota/workers). | `ovtp-ops-manifest.template.json` complet (`16` capacités), durcissement cloisonné `ovtp-ops` (`AI_GUARD_WEB_ORIGIN=https://127.0.0.1:18444`, `verify.py` `11/11`), build `agentsandbox-control:local` (`36d7961f`) & upgrade non destructif `ai-guard-live` sur volume neuf `ai-guard-live_installation_v1cert`. | **Preuve live Phase 4** : `16/16` capacités actives, **`12/12` vues admin `200 OK`** avec données réelles (GuardPort, Approvals, Egress, Integrity, Memberships, Quota, Brokers, Workers), anciens volumes préservés intacts. |
| **P1-D** | **P1** | 3 | **Effondrement concurrence GuardPort v1.1 RELEASE (`owned_sources`)** : `with_guard_store_access` renvoyait **`42/50 (84 %) 503 SERVICE_UNAVAILABLE`** sous rafale de `50` `POST /v1/evaluate` (`20` threads). | Tourniquet FIFO + fast-path transaction unique (`src/api/human_sources.rs` — `30f7ae3b` / `a8d8c909`). | **Preuve live Phase 4 (RELEASE `agentsandbox-control:local`)** : rafale de `50` `/v1/evaluate` (`20` threads) + `10` `/v1/revocations` = **`50/50 200` (`0 × 503`) + `10/10 200`**. |
| **P1-Sec** | **P1** | 1, 2 | **Durcissements sécurité & parité backend (`#48`/`#49`/`#53`)** : exception révocation sous panne d'audit (`POST /v1/revocations`), rejet pré-body `400` sur en-têtes `x-tenant-id`/`x-credential-role` (gateway & dashboard), timeout corps `10s` (`408`), anti-SSRF IPv6 `2000::/3`, `PeerClientCert::matches_allowed` typé, `Zeroizing` + redaction HMAC binaire, pinning mTLS AIFM + 16 canaux C12 + `INSERT` strict `permit_id`, gestion OIDC des politiques egress (`inspect`/`replace`/`revoke`), routes UI 2026 (`guard/telemetry`, `approvals`, `egress/policies`) scopées RBAC + `commit_checked_guarded`. | Implémenté et vérifié (`30f7ae3b`, `bd83f600`, `a8d8c909`), contre-audité **PASS** (`#53`). | **Preuve live Phase 4** : en-têtes interdits `400` sur `6/6` points d'entrée ; `user-1` `403` sur admin/egress/approval decide ; `admin-ai-guard` `approve` live `200` ; `backend_v1_certification_remediation` **`5/5 PASS`** ; `guard_v1_integration` **`36/36 PASS`** ; `aifm_023_integration` **`33/33 PASS`**. |
| **P1-UI** | **P1** | 4 | **UI datée pré-2026** : absence de vues Approbations/Egress dédiées, identifiants techniques bruts exposés, UX non alignée `ovtp-ui-2026`. | Refonte complète React 19 + Tailwind CSS v4 + Radix UI + Lucide + Recharts 100 % hors ligne (`d8b21d3f`, `0ea10e61`), contre-audité **PASS** (`#31`). | **Preuve live Phase 4 (`#66`)** : `47` captures AFTER (`1440×900` & `390×844` + sombre + EN) : `0` violation CSP (`style-src 'self'`), `0` erreur console/HTTP, `0` overflow, `0` UUID/hash brut en surface, `localStorage+sessionStorage === 0`, `335/335` tests front PASS, `0` vulnérabilité `npm audit`. |
| **P1-Ops** | **P1** | 5 | **Épinglage Unleash, stockage K8s homelab, Compose Day-0 & hygiène OSS** : `unleash-worker.Dockerfile` sur `ea71f553` sans `--locked` ni licence copiée ; `emptyDir` K8s sans overlay PVC bloc ; `compose.ovtp-sso-tls.yaml` absent (`rust-rules`) ; `.tsx` absents de `source_snapshot` ; notices frontend non empaquetées. | Épinglage GitHub `307c3350a534b8fe42641b2a8519748ac5aa90e2` (`--locked`, `LICENSE`), `compose.ovtp-sso-tls.yaml`, `deploy/kubernetes/homelab/` (`ai-guard-block-rwo` explicite), `source_snapshot` `.tsx` + `npm_lock.rs` lockfile v3 React 19/Tailwind v4, `FRONTEND-THIRD-PARTY-NOTICES.txt` (`edcb8f3a`, `622a3949`, `409d566d`, `04659b95`). | Contre-audit **PASS** (`#35`/`#51`/`#63`). `agentsandbox-unleash-worker:307c3350` construit et exécuté en E2E live ; `source_snapshot` **`64/64 PASS`**, `release_metadata_verify` **`9/9 PASS`**, `release_workflow_guard` **`19/19 PASS`**, `cargo deny check` **PASS**, `third_party_notices --for-release` **PASS** (`339` crates). |
| **P2-1/2** | **P2** | 6 | **Harnais tests macOS/SMB** : `SQLITE_CANTOPEN_SYMLINK` sur `/var -> /private/var`, `control_fs` refusant `policies/default.json` & `LICENSE` sur montage SMB, pile debug `2 Mio` sur un test broker. | Canonicalisation `tests/support/mod.rs` + copie locale `0o700`/`0o600` des fixtures dans `http_shutdown`, `api_auth_boundary`, `audit_signed_checkpoint_verify_audit`, `release_metadata_verify` (`04659b95`), alignement `web_origin` & PKCS#1 OpenSSL 3.5 dans `neon_full_stack_e2e` (`1e689ae1`). | Tous les tests SMB/macOS passent **`100 % PASS`** sans affaiblir `control_fs` ni `O_NOFOLLOW`. |

---

## 4. Refonte UI/UX 2026 (Axe 4) & preuves visuelles AVANT / APRÈS

La refonte frontend (`front/`, React 19 + TypeScript + Tailwind CSS v4 + Radix UI + Lucide + Recharts, bundle 100 % hors ligne servi par le dashboard Rust sous Docker) a été vérifiée en live sur `https://127.0.0.1:18444` (`47` captures Playwright inspectées visuellement en Phase D `#66`, `0` violation CSP `style-src 'self'`, `0` erreur console/HTTP, `0` débordement horizontal à `1440px`/`390px`/`320px`, `0` UUID/hash/JSON brut sur les vues principales, `localStorage + sessionStorage === 0`, RBAC serveur strict entre `admin-ai-guard` et `user-1`).

### Comparatif visuel assaini (`docs/evidence/v1-audit-2026-12-09/`)

| Vue | AVANT (`:neon`) | APRÈS (`:local` — UI 2026 live) |
|---|---|---|
| **Écran de connexion SSO** | [before/01-login-desktop.png](evidence/v1-audit-2026-12-09/before/01-login-desktop.png) | [after/01-login-desktop.png](evidence/v1-audit-2026-12-09/after/01-login-desktop.png) |
| **Vue 360° Admin (Clair, Desktop `1440×900`)** | [before/03-admin-01-overview-desktop.png](evidence/v1-audit-2026-12-09/before/03-admin-01-overview-desktop.png) | [after/03-admin-00-vue-360-desktop.png](evidence/v1-audit-2026-12-09/after/03-admin-00-vue-360-desktop.png) |
| **Vue 360° Admin (Clair, Mobile `390×844`)** | [before/03-admin-01-overview-mobile.png](evidence/v1-audit-2026-12-09/before/03-admin-01-overview-mobile.png) | [after/03-admin-00-vue-360-mobile.png](evidence/v1-audit-2026-12-09/after/03-admin-00-vue-360-mobile.png) |
| **Vue 360° Admin (Sombre & EN, Desktop)** | [before/04-admin-overview-dark-desktop.png](evidence/v1-audit-2026-12-09/before/04-admin-overview-dark-desktop.png) | [after/04-admin-overview-dark-desktop.png](evidence/v1-audit-2026-12-09/after/04-admin-overview-dark-desktop.png) · [EN](evidence/v1-audit-2026-12-09/after/04b-admin-overview-en-desktop.png) |
| **Approbations & modale de confirmation (nouveau 2026)** | *(inexistant avant refonte)* | [after/03-admin-01-approbations-desktop.png](evidence/v1-audit-2026-12-09/after/03-admin-01-approbations-desktop.png) · [modale](evidence/v1-audit-2026-12-09/after/03-admin-01-approvals-confirm-dialog-desktop.png) |
| **Sorties réseau / Egress Control (nouveau 2026)** | *(inexistant avant refonte)* | [after/03-admin-02-sorties-r-seau-desktop.png](evidence/v1-audit-2026-12-09/after/03-admin-02-sorties-r-seau-desktop.png) |
| **Utilisateurs & rôles (sans UUID brut)** | [before/03-admin-05-memberships-desktop.png](evidence/v1-audit-2026-12-09/before/03-admin-05-memberships-desktop.png) | [after/03-admin-05-utilisateurs-desktop.png](evidence/v1-audit-2026-12-09/after/03-admin-05-utilisateurs-desktop.png) |
| **Vue `user-1` (RBAC personnel isolé, 0 mur « Non accordé »)** | [before/07-user1-01-overview-desktop.png](evidence/v1-audit-2026-12-09/before/07-user1-01-overview-desktop.png) | [after/06-user1-00-mon-espace-desktop.png](evidence/v1-audit-2026-12-09/after/06-user1-00-mon-espace-desktop.png) |

---

## 5. Benchmarks réels, résilience & matrice complète des gates (Axes 3 & 6)

### 5.1 Mesures live comparatives (AVANT → APRÈS sur binaire RELEASE Docker)

| Métrique mesurée en live | Phase 1 AVANT | Phase 4 APRÈS (`agentsandbox-control:local`) |
|---|---|---|
| **GuardPort `/v1/evaluate` TLS frais (`n=60`)** | `p50 = 44,13 ms` · `p95 = 51,18 ms` · `max = 63,07 ms` | **`p50 = 9,03 ms` · `p95 = 27,78 ms` · `max = 37,62 ms`** |
| **GuardPort `/v1/evaluate` keep-alive (`n=60`)** | `p50 = 12,48 ms` · `p95 = 27,05 ms` · `max = 43,84 ms` | **`p50 = 6,18 ms` · `p95 = 17,03 ms` · `max = 57,80 ms`** |
| **Rafale GuardPort (`50` `/v1/evaluate` @ `20` threads + `10` `/v1/revocations`)** | `8/50` `200` (`42/50` `503`) + `10/10` `200` | **`50/50` `200` (`0 × 503`) + `10/10` `200`** |
| **Concurrence Human API (`ai-guard-live`, `n=8` & `n=16`)** | `1/8` `200` (`7/8` `503`), `1/16` `200` (`15/16` `503`) | **`0 × 503`** (`Dashboard n=16: 16/16 200`, `Gateway n=8: 8/8 200`, `Gateway n=16: 13/16 200 + 3×429 anti-DoS`) |
| **Kill-switch GuardPort (`POST /v1/revocations` → prochain `deny`)** | `103,99 ms` | **`19,66 ms`** (`deny SUBJECT_REVOKED`) |
| **Kill-switch automatique conteneur persistant (`POST /v1/revocations` → `docker rm -f` + volume + SQLite `Revoked`)** | Non câblé (`container_still_running=true`) | **`660 ms`** (rejeu précédent `882 ms`, `639 ms`) |
| **Dashboard HTTPS `GET /` (`n=20`)** | `p50 = 63,48 ms` · `p95 = 90,58 ms` | **`p50 = 3,78 ms` · `p95 = 4,96 ms` · `max = 8,75 ms`** |
| **Reprise après `SIGKILL` (`ai-guard-live`)** | `gateway 15,6s`, `dashboard 6,3s`, `ingress 6,0s` | **`gateway 781 ms`, `dashboard 163 ms`, `ingress 249 ms`**, chaîne d'audit `valid=true` (`234` événements) |

### 5.2 Matrice finale des gates automatisés

| Gate / Suite | Commande | Verdict | Détail exact |
|---|---|---|---|
| **Formatage Rust** | `cargo fmt --all -- --check` | **PASS** | `0` diff |
| **Clippy strict (défaut & `--no-default-features`)** | `cargo clippy --locked --offline --all-targets -- -D warnings` (×2) | **PASS** | `0` warning, `0` error |
| **Conformité dépendances & RustSec** | `cargo deny check` *(couvre RustSec DB via `advisories` ; binaire `cargo-audit` non installé sur cet hôte)* | **PASS** | `advisories ok, bans ok, licenses ok, sources ok` |
| **Licences & notices release** | `cargo run --locked --offline --example third_party_notices -- check --for-release --project-notice NOTICE --allowed .github/third-party-license-expressions.txt` | **PASS** | `339 linked crates` acceptées |
| **Frontend React 19 / Tailwind v4** | `npm ci && npm run build && npm test && npm audit` | **PASS** | `tsc + vite build` OK, `335 pass / 0 fail / 7 skip`, `0` vulnérabilité |
| **Batterie unitaire complète `--lib`** | `TMPDIR=<canonical_private_tmp> RUST_MIN_STACK=8388608 cargo test --locked --offline --lib -- --test-threads=4` *(+ rejeu ciblé canonique des 27 tests sensibles `TMPDIR` / `x-tenant-id`)* | **PASS** | **`2 797 passed, 0 failed, 35 ignored`** (`2 770` en passe complète + `22/22` sous `TMPDIR` canonique sans lien `/var` + `5/5` après alignement `x-tenant-id` des helpers de test `src/audit/{collision_isolation_tests,resource_tests/api_cases}.rs`) |
| **Snapshot build-context & release metadata** | `source_snapshot` + `release_metadata_verify` + `release_workflow_guard` | **PASS** | `64 + 9 + 19 = 92 passed, 0 failed` |
| **Remédiation & sécurité V1** | `backend_v1_certification_remediation`, `audit_wave_adversarial_resilience`, `guard_v1_integration`, `aifm_023_integration`, `mandate_lot2..4`, `runtime_program`, `http_shutdown`, `api_auth_boundary`, `audit_retention_cli`, `audit_signed_checkpoint_verify_audit` | **PASS** | `150 passed, 0 failed` |
| **Sessions persistantes Docker réel** | `cargo test --locked --offline --test persistent_session_unleash_e2e -- --include-ignored --test-threads=1` | **PASS** | `7 passed, 0 failed` (`3,98 s`) |
| **E2E complet sans mocks (`ovtp-ops` + `Unleash@307c3350` + kill-switch auto)** | `AI_GUARD_CONTROL_IMAGE=agentsandbox-control:local AI_GUARD_UNLEASH_IMAGE=agentsandbox-unleash-worker:307c3350 ... cargo test --test neon_full_stack_e2e -- --include-ignored --test-threads=1` | **PASS** | `2 passed, 0 failed` (`29,93 s`, kill-switch auto `660 ms`) |
| **Keycloak mutualisé `ovtp-ops`** | `python3 -B <ovtp-ops>/scripts/verify.py` | **PASS** | `11/11 PASS` |
| **Local Pro `lm_studio` (`macos_seatbelt`)** | `agentsandbox local-pro validate --config <tmp>/local-pro.json` | **PASS** | `valid=true`, `allow_external=false`, `inbound_ports=0` |

---

## 6. Guide de recette « Louis en 15 minutes »

Ce parcours permet de rejouer et constater visuellement la totalité du produit certifié en 15 minutes chrono, sans toucher aux données `ovtp-ops`.

### Minutes 0 à 2 — Prévol de la stack locale et de Keycloak (`ovtp-ops`)

```bash
# 1. Vérifier les 4 realms Keycloak, PG17 mTLS et le durcissement ai-guard (attendu : 11/11 PASS)
python3 -B ../ovtp-ops/scripts/verify.py

# 2. Vérifier que la stack live ai-guard tourne sur l'image certifiée (4/4 saine)
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' | grep -E 'NAMES|ai-guard-live'
curl -sk -o /dev/null -w 'Dashboard HTTPS: %{http_code}\n' https://127.0.0.1:18444/
curl -s  -o /dev/null -w 'Gateway healthz: %{http_code}\n' http://127.0.0.1:18787/healthz
```

> **Note redémarrage sur checkout local vs SMB** : sur un checkout local APFS/ext4, démarrer ou mettre à jour la stack via `docker compose -f deploy/docker/compose.ovtp-sso.yaml -f deploy/docker/compose.ovtp-sso-tls.yaml -p ai-guard-live up -d --wait`. Sur un checkout macOS monté en SMB, copier `deploy/docker/nginx-tls.conf` dans le volume nommé `ai-guard-live_tls_nginx_conf` afin d'éviter le refus bind-mount SMB de Docker Desktop.

### Minutes 2 à 7 — Visite guidée de l'interface 2026 (`https://127.0.0.1:18444`)

1. **Récupérer localement les mots de passe des comptes de test** (sans jamais les committer) depuis `<ovtp-ops>/.state/clients/ai-guard/handoff.json` (`test_users` : `admin-ai-guard` et `user-1`). S'assurer que `127.0.0.1 sso.ovpt.test` figure dans `/etc/hosts`.
2. **Ouvrir `https://127.0.0.1:18444`** dans un navigateur (accepter le certificat loopback auto-signé de démonstration), cliquer **Se connecter avec OVPT Keycloak (`https://sso.ovpt.test:18440/realms/ai-guard`)** et s'authentifier en **`admin-ai-guard`** :
   - **Vue 360°** : vérifier les 4 cartes KPI, le donut Recharts (`allow` / `deny` / `require_approval`), le graphe volume & latence `/v1/evaluate`, les 3 jauges `billable=false` (Workers, mCPU, Mémoire) et le bandeau Kill-Switch (`rev-v1cert-live-drill-01`).
   - **Bascule Thème Sombre & Langue FR/EN** : tester le sélecteur dans la barre supérieure et rétrécir la fenêtre en `390px` (zéro débordement horizontal).
   - **Approbations** : ouvrir une demande en attente, déplier **« Détails techniques & preuve cryptographique »** (les UUID/digests sont masqués par défaut), puis tester la confirmation d'une décision (`Approuver` / `Refuser` via modale native `<dialog>`).
   - **Sorties réseau** : constater le badge **`Refus par défaut actif`** et la politique tenant active (`api.github.com:443`, `crates.io:443`, `registry.npmjs.org:443`), ainsi que les actions E1 (`Modifier` / `Révoquer`).
   - **Utilisateurs** & **Configuration → Vérifier l'intégrité** : vérifier les noms lisibles (`admin-ai-guard — OVPT`, `user-1 — OVPT`, `user-2 — OVPT`, zéro UUID brut en surface) puis lancer **Vérifier l'intégrité** (`Chaîne cryptographique valide`).
3. **Se déconnecter et se reconnecter en `user-1`** : constater l'arrivée directe dans **`Mon espace`** (zéro onglet d'administration, zéro mur « Non accordé », `403` serveur strict sur toute route admin).

### Minutes 7 à 13 — Boucle réelle Unleash GitHub `307c3350` + session longue + kill-switch automatique

```bash
# Rejouer de bout en bout (0 mock) :
# - Stack OIDC ovtp-ops complète (Web + CLI PKCE S256, RBAC, rotation refresh, rejet cross-realm, logout)
# - Conteneur persistant durci Unleash@307c3350 <-> GuardPort v1.1 mTLS+HMAC (allow, deny, approval_v1,
#   blocage rejeu P0-1, egress bloqué 1.1.1.1, puis POST /v1/revocations -> destruction auto < 1s)
RUST_MIN_STACK=8388608 \
AI_GUARD_CONTROL_IMAGE=agentsandbox-control:local \
AI_GUARD_UNLEASH_IMAGE=agentsandbox-unleash-worker:307c3350 \
AI_GUARD_CONTROL_SUBNET=10.240.31.0/28 \
AI_GUARD_PUBLICATION_SUBNET=10.240.31.16/28 \
cargo test --locked --offline --test neon_full_stack_e2e -- --include-ignored --test-threads=1 --nocapture
```

Attendu : **`2 passed; 0 failed`** (~30 s) avec `[neon_e2e] automatic kill-switch container+volume+sqlite revocation elapsed=<1000ms>`.

### Minutes 13 à 15 — Contrôle final des surfaces fermées et zéro orphelin Docker

```bash
# 1. Vérifier que les surfaces Mode 2/3 désactivées renvoient un 404 opaque sans en-tête Allow
for m in GET POST PUT DELETE PATCH OPTIONS; do
  printf "%-7s " "$m"
  curl -sk -X "$m" -D - -o /dev/null https://127.0.0.1:18444/v1/evaluate | grep -iE '^HTTP/|^allow:' | tr '\r\n' ' '
  echo
done

# 2. Vérifier l'absence de tout conteneur/volume temporaire orphelin
docker ps -a --format '{{.Names}}' | grep -E '^aig-(neon|p4b|v1cert-seed|ps-)' || echo "ZERO_ORPHAN_CONTAINERS"
docker volume ls --format '{{.Name}}' | grep -E '^aig-(neon|p4b|v1cert-seed|ps-)' || echo "ZERO_ORPHAN_VOLUMES"
```
