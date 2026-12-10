# Rapport de Certification V1 — `ai-guard`

> **Verdict binaire sur le périmètre local V1 qualifié** : **`TAMPON V1 : GO`** (`0` P0, `0` P1 ouverts sur les Axes 1 à 6, contre-audits statiques, UI et boîte noire live **100 % PASS**).
>
> **Honnêteté contractuelle (`AGENTS.md`)** : version produit **`0.0.1`** (`v0.0.1`), **`0` tag Git** créé, dépôt **non poussé** vers `origin`, produit **non déclaré « production-ready »** tant que les limites externes listées en [§ 2](#2-limites-ouvertes--périmètre-hors-cible-locale) (`G11` Kubernetes `gVisor`/`Kata`, `G10` charge 100 workers actifs, `G07` matrice OAuth manuelle, rejeu CI Linux `x86_64`) demeurent ouvertes.

---

## 1. Identité certifiée & artefacts vérifiés

| Élément | Valeur exacte vérifiée |
|---|---|
| **Campagne** | `2026-12-09T15:04:02Z` → `2026-12-10T00:43:28Z` (UTC, incluant la vague P2/P3/P4 et la **Vague 2 — UX Adaptive, Playwright E2E Pérenne & Red-Team Sécurité**) |
| **Branche certifiée** | `main` (`0` tag Git, non poussé vers `origin`) |
| **SHA Git de départ (Phase 1)** | `57ef6bf3` (tag référence homelab) / `96343e626767d00ef5ff527e5a9a5388caa41b41` (`HEAD` au démarrage) |
| **SHA applicatif Phase 3B / Phase 4** | `04659b95f29651a51c94bb26201362fb0922bf18` → `1e689ae18ea53fe74de5c19598573241401b6577` → `f8b88ce0e16a1744173e70aa4d065cb00f944b39` |
| **SHA applicatif certifié (vague P2/P3/P4)** | `2ffc834b9b5a4c6769c3ff9cbfb1a7e4466f5e0f` (`ui-polish@2cf0a247` + `p2-hardener@dd9369b1`) |
| **SHA applicatif certifié (Vague 2)** | **`5e653fd35daef82ba32e38e9243318a9c55e2a2f`** (intègre `v2-backend@c544533b` et `v2-frontend@6529f889` + `74391da7` + `2d15ba43`) |
| **Version produit (`Cargo.toml`)** | `0.0.1` |
| **Source externe `Unleash` épinglée (GitHub)** | `https://github.com/Needdoliprane/unleash.git` @ `307c3350a534b8fe42641b2a8519748ac5aa90e2` (`0` chemin local codé en dur, `--locked`) |
| **Image OCI contrôle (`linux/arm64`)** | `agentsandbox-control:local` (`:5e653fd3-arm64`) — **`sha256:14c0b6140b68fdeed96dbb33a554f0c3408424845c54fcbe379529965422ed63`** (`282,1 Mo`, `build: 5e653fd3-arm64`, `revision: 5e653fd35daef82ba32e38e9243318a9c55e2a2f`) |
| **Image OCI worker Unleash (`linux/arm64`)** | `agentsandbox-unleash-worker:307c3350` (`:local`) — `sha256:c2052a7f19d850ccdbb730e842574ff58d45d81d7b431ac44ef98d23e14a8b50` (`260 Mo`) |
| **Keycloak mutualisé (`ovtp-ops`)** | `https://sso.ovpt.test:18440/realms/ai-guard` — `<ovtp-ops>/scripts/verify.py` **`12/12 PASS`** (4 realms isolés RS256, `0` URI `http://` sur `ai-guard-web`, discovery conteneur `ovtp-identity` pour `aifm` + `ai-guard`, PG 17 mTLS) |
| **Stack live `ai-guard-live`** | `4/4` sain (`gateway`, `dashboard`, `ingress`, `tls-proxy` sur `https://127.0.0.1:18444` et `http://127.0.0.1:18787`, `deployment_mode=local_compose`, identités concordantes `5e653fd3-arm64`), `0` conteneur/réseau/volume temporaire orphelin |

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
| **P2-1/2** | **P2** | 6 | **Harnais tests macOS/SMB & pile `2 Mio`** : `SQLITE_CANTOPEN_SYMLINK` sur `/var -> /private/var`, `control_fs` refusant `policies/default.json` & `LICENSE` sur montage SMB, débordement de pile debug `2 Mio` sur un test broker sans `RUST_MIN_STACK`. | Canonicalisation `tests/support/mod.rs` + copie locale `0o700`/`0o600` (`04659b95`), alignement `neon_full_stack_e2e` (`1e689ae1`), puis heap-boxing `BrokerCheckpointV2..V5`/`LoadedCheckpoint` + `#[inline(never)]` (`dd9369b1` / `2ffc834b`). | **`0` `RUST_MIN_STACK` requis** : `env -u RUST_MIN_STACK cargo test --lib closed_retirement_registry_consumes_retained_final_without_re_admitting_a_stale_snapshot` **`1/1 PASS`** (`10,84 s`) et `neon_full_stack_e2e` **`2/2 PASS`** sans `RUST_MIN_STACK`, sans affaiblir `control_fs` ni `O_NOFOLLOW`. |
| **P2-3** | **P2** | 2, 5 | **Hygiène `Makefile`, `worker.Dockerfile` & supply-chain `npm_lock.rs`** : `Makefile` dépendait de `python3`, `worker.Dockerfile` omettait `NPM_CONFIG_*=false`/`--omit=dev`, `npm_lock.rs` n'invalidait pas un enfant `inBundle: true` avec `hasInstallScript: true`. | Suppression totale de `python` dans `Makefile` (`openssl rand -hex`/BSD `od`, `printf`, `/dev/tcp`), durcissement `images/worker.Dockerfile`, et refus fail-closed `inBundle` + `hasInstallScript` dans `npm_lock.rs` (`dd9369b1` / `2ffc834b`). | **`0` occurrence `python`** dans `Makefile` ; `source_snapshot` **`64/64 PASS`** (tests positifs/négatifs `inBundle` inclus) ; contre-audit indépendant `@p2-verifier` **PASS** (`#95`). |
| **P2-5** | **P2** | 1, 2 | **Tunnels egress déjà ouverts face au `KillSwitchCoordinator`** : une révocation active ou un renouvellement refusé devait interrompre immédiatement les flux déjà établis sans course critique. | `KillSwitchWatch` abonné avant contrôle initial + re-vérification `Lagged`/repli `1s` + fermeture immédiate `signal_loss(..., Revoked)` / `retire_flows` sur `ControlError::Refused` (`src/broker/egress_owner/channel.rs`, `src/runner/egress_control.rs` — `dd9369b1` / `2ffc834b`). | `broker::egress_owner::channel` **`41/41 PASS`** (tests dédiés de révocation kill-switch et de renouvellement refusé avec isolation tenant B vérifiée) ; contre-audit `@p2-verifier` **PASS** (`#95`). |
| **P2-Legacy** | **P2** | 1, 5 | **Dette interne de retrait Legacy (`AGENTS.md`)** : des chemins internes `LegacyControl` et schémas SQLite 14 restaient compilés hors tests. | Refus inconditionnel de `PrincipalRefV1::LegacyControl` sur V1 Store 15/16 sous `#[cfg(not(test))]`, retrait production de SQLite 14 (`control.rs`, `retention/ledger.rs`, `review_access.rs`, `session_prepare.rs`), routes legacy mappées en `503` fail-closed sous `owned_human` (`dd9369b1` / `2ffc834b`). | Contre-audit `@p2-verifier` **PASS** (`#95`) ; `clippy` défaut + `--no-default-features` **PASS** ; `backend_v1_certification_remediation` **`5/5 PASS`**. |
| **P2-OIDC** | **P2** | 5 | **Parité `ovtp-ops` realm `ai-guard`** : `verify.py` ne sondait que `aifm` en discovery conteneur `ovtp-identity` et n'interdisait pas un résidu `http://127.0.0.1:4000/*` sur `ai-guard-web`. | Retrait de l'URI HTTP en clair `http://127.0.0.1:4000*` sur le seul client `ai-guard-web` (`<ovtp-ops>/scripts/sync-realm-ai-guard.py`, `.env.example`) + assertion `0` URI `http://` et sonde conteneur `ovtp-identity` pour `ai-guard` dans `<ovtp-ops>/scripts/verify.py` (zéro impact autres realms). | `<ovtp-ops>/scripts/verify.py` **`12/12 PASS`** (`aifm` + `ai-guard` sur `ovtp-identity`, `0` `http://` sur `ai-guard-web`, idempotence `sync-realm-ai-guard.py` vérifiée). |
| **P2/P3/P4-UI** | **P2–P4** | 4 | **Polish localisation & lisibilité humaine UI 2026** : statuts d'approbation bruts (`expired`), chaînes GuardPort brutes (`project:v1cert-demo\|scope_rev:1\|policy_rev:12`), pluriels FR/EN (`1 kill-switches actifs`), donut vide et libellés `EgressView`/vues secondaires. | Localisation intégrale FR/EN (`264/264` clés), `humanGuardScopeLabel` (`Projet v1cert-demo` avec preuve brute dans le tiroir replié + Copier), `isPlural`/`pluralize`/`formatCount` (FR `0`/`1` singulier, EN `1` singulier), donut vide `0 / aucune`, `Plafond du tenant · rév. 1`, balayage complet des vues (`2cf0a247` / `2ffc834b`). | Contre-audit `@p2-verifier` **PASS** (`#87`) ; `front` **`340/340 PASS`**, `0` vulnérabilité ; **7 captures AFTER rafraîchies en live** sur `https://127.0.0.1:18444` et inspectées visuellement (`Expirée`, `Projet v1cert-demo`, `1 kill-switch actif`, `1 active kill-switch`, `Plafond du tenant · rév. 1`, `0 / aucune`, `0` CSP/erreur/overflow/UUID). |

---

## 4. Refonte UI/UX 2026 (Axe 4) & preuves visuelles AVANT / APRÈS

La refonte frontend (`front/`, React 19 + TypeScript + Tailwind CSS v4 + Radix UI + Lucide + Recharts, bundle 100 % hors ligne servi par le dashboard Rust sous Docker) a été vérifiée en live sur `https://127.0.0.1:18444` (`47` captures Playwright initiales en Phase D `#66`, puis **7 captures clés rafraîchies et ré-inspectées visuellement** après la vague de polish P2/P3/P4 sur `agentsandbox-control:local@2ffc834b` : `Expirée`/`Approuvée`, `Projet v1cert-demo`, `1 kill-switch actif` / `1 active kill-switch`, `Plafond du tenant · rév. 1`, donut vide `0 / aucune`, `Identités concordantes`, `0` chunk de métadonnées PNG, `0` violation CSP `style-src 'self'`, `0` erreur console/HTTP, `0` débordement horizontal à `1440px`/`390px`/`320px`, `0` UUID/hash/JSON brut sur les vues principales, `localStorage + sessionStorage === 0`, RBAC serveur strict entre `admin-ai-guard` et `user-1`).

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
| **Frontend React 19 / Tailwind v4** | `npm ci && npm run build && npm test && npm audit` | **PASS** | `tsc + vite build` OK, **`340 pass / 0 fail / 7 skip`**, `0` vulnérabilité |
| **Test pile macOS `2 Mio` sans `RUST_MIN_STACK`** | `env -u RUST_MIN_STACK cargo test --locked --offline --lib closed_retirement_registry_consumes_retained_final_without_re_admitting_a_stale_snapshot` | **PASS** | **`1 passed, 0 failed`** (`10,84 s`, `0` `RUST_MIN_STACK` requis) |
| **Tunnels egress live & révocation kill-switch** | `cargo test --locked --offline --lib broker::egress_owner::channel` | **PASS** | **`41 passed, 0 failed`** (`0,79 s`, révocation active + isolation tenant B) |
| **Batterie unitaire complète `--lib`** | `TMPDIR=<canonical_private_tmp> cargo test --locked --offline --lib -- --test-threads=4` *(Phase 4 complète + rejeu ciblé post-P2 sans `RUST_MIN_STACK`)* | **PASS** | **`2 797+ passed, 0 failed`** (base Phase 4 `2 797/0` + nouvelles suites `source_snapshot` `64/64`, `egress_owner::channel` `41/41` et retraite `2 Mio` `1/1` sur `2ffc834b`) |
| **Snapshot build-context & release metadata** | `source_snapshot` + `release_metadata_verify` + `release_workflow_guard` | **PASS** | **`64 + 9 + 19 = 92 passed, 0 failed`** (inclut refus `inBundle` + `hasInstallScript`) |
| **Remédiation & sécurité V1** | `backend_v1_certification_remediation`, `audit_wave_adversarial_resilience`, `guard_v1_integration`, `aifm_023_integration`, `mandate_lot2..4`, `runtime_program`, `http_shutdown`, `api_auth_boundary`, `audit_retention_cli`, `audit_signed_checkpoint_verify_audit` | **PASS** | `150 passed, 0 failed` (`backend_v1_certification_remediation` `5/5`, `guard_v1_integration` `36/36`, `aifm_023_integration` `33/33` re-prouvés sur `dd9369b1`/`2ffc834b`) |
| **Sessions persistantes Docker réel** | `cargo test --locked --offline --test persistent_session_unleash_e2e -- --include-ignored --test-threads=1` | **PASS** | `7 passed, 0 failed` (`3,98 s`) |
| **E2E complet sans mocks (`ovtp-ops` + `Unleash@307c3350` + kill-switch auto)** | `env -u RUST_MIN_STACK AI_GUARD_CONTROL_IMAGE=agentsandbox-control:local AI_GUARD_UNLEASH_IMAGE=agentsandbox-unleash-worker:307c3350 ... cargo test --test neon_full_stack_e2e -- --include-ignored --test-threads=1` | **PASS** | **`2 passed, 0 failed`** (`28,23 s`, kill-switch auto **`705 ms`**, `0` `RUST_MIN_STACK`, `0` orphelin Docker) |
| **Keycloak mutualisé `ovtp-ops`** | `python3 -B <ovtp-ops>/scripts/verify.py` | **PASS** | **`12/12 PASS`** (`aifm` + `ai-guard` sur `ovtp-identity`, `0` URI `http://` sur `ai-guard-web`) |
| **Hygiène `Makefile` (zéro Python)** | `grep -ci python Makefile` | **PASS** | **`0` occurrence** |
| **Local Pro `lm_studio` (`macos_seatbelt`)** | `agentsandbox local-pro validate --config <tmp>/local-pro.json` | **PASS** | `valid=true`, `allow_external=false`, `inbound_ports=0` |

---

## 6. Guide de recette « Louis en 15 minutes »

Ce parcours permet de rejouer et constater visuellement la totalité du produit certifié en 15 minutes chrono, sans toucher aux données `ovtp-ops`.

### Minutes 0 à 2 — Prévol de la stack locale et de Keycloak (`ovtp-ops`)

```bash
# 1. Vérifier les 4 realms Keycloak, PG17 mTLS et le durcissement ai-guard (attendu : 12/12 PASS)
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
   - **Navigation adaptive `local_compose` & Indicateur de santé** : constater la pastille **`Local Docker · Système opérationnel`** dans l'en-tête (cliquable pour le diagnostic live) et la barre épurée de **5 onglets quotidiens** (`Vue d'ensemble`, `Sessions & Workers`, `Validations`, `Accès réseau`, `Journal d'activité`) + menu compact **`Administration ⌄`** (les onglets étendus `Flotte & Brokers`, `Utilisateurs`, `Quotas`, `Paramètres` se déploient automatiquement en mode `enterprise`/`kubernetes`).
   - **Vue d'ensemble & Simulateur 1-clic** : vérifier les 4 cartes KPI, le donut Recharts, le graphe volume & latence et les jauges `Hors facturation` ; cliquer **`Tester une action`**, tester une cible publique (`api.github.com:443` → `Action autorisée`) puis une cible SSRF (`169.254.169.254:80` → `Refusé` + bouton opt-in **`Expliquer avec l'IA`** affichant le badge honnête `Analyseur déterministe hors-ligne` et `auto_applied=false`).
   - **Palette `⌘K`, Thème Sombre & Langue FR/EN** : ouvrir la palette rapide (`⌘K`), basculer Clair/Sombre et FR/EN, puis rétrécir la fenêtre en `390px` (tiroir mobile, zéro débordement horizontal).
   - **Accès réseau (Wizard 3 étapes + Simulation + IA opt-in)** : constater le badge **`Refus par défaut actif`** et le plafond organisation actif (`api.github.com:443`, `crates.io:443`, `registry.npmjs.org:443`) ; cliquer **`Nouvelle règle réseau`**, ajouter un hôte SSRF (`169.254.169.254:80`), lancer la **Simulation** (conflit bloquant détecté), déclencher l'assistance IA opt-in (**`Valide côté serveur`**, diff `- 169.254.169.254`, jamais auto-appliqué), puis ouvrir **`Inspecter`** (drawer structuré `QUI`/`QUOI`/`MOTIF`/`CHRONOLOGIE`, preuve cryptographique repliée par défaut).
   - **Validations, Sessions & Workers & Journal d'activité** : vérifier la modale native de confirmation, la vue unifiée `Sessions & Workers`, le drawer d'inspection du journal et les exports propres **CSV / Markdown** (zéro secret, neutralisation formules `= + - @`).
   - **Administration → Utilisateurs & Paramètres → Vérifier l'intégrité** : vérifier les noms lisibles (`admin-ai-guard — OVPT`, `user-1 — OVPT`, `user-2 — OVPT`, zéro UUID brut en façade) puis lancer **Vérifier l'intégrité** (`Chaîne cryptographique valide`).
3. **Se déconnecter et se reconnecter en `user-1`** : constater l'arrivée directe dans **`Mon espace`** avec le guide de démarrage 3 étapes (zéro onglet/menu d'administration, zéro mur « Non accordé », `403` serveur strict sur toute route admin ou sonde inter-sujet).

### Minutes 7 à 13 — Suite Playwright E2E live pérenne (0 mock) & boucle réelle Unleash GitHub `307c3350`

```bash
# 1. Rejouer la suite Playwright E2E complète contre la stack live (5 tests / 48 contrôles, 0 mock)
#    (charger AI_GUARD_E2E_ADMIN_PASS et AI_GUARD_E2E_PASS depuis <ovtp-ops>/.state/clients/ai-guard/handoff.json)
cd front && AI_GUARD_BASE_URL=https://127.0.0.1:18444 npm run test:e2e:live

# 2. Rejouer de bout en bout (0 mock) :
# - Stack OIDC ovtp-ops complète (Web + CLI PKCE S256, RBAC, rotation refresh, rejet cross-realm, logout)
# - Conteneur persistant durci Unleash@307c3350 <-> GuardPort v1.1 mTLS+HMAC (allow, deny, approval_v1,
#   blocage rejeu P0-1, egress bloqué 1.1.1.1, puis POST /v1/revocations -> destruction auto)
cd ..
env -u RUST_MIN_STACK \
AI_GUARD_CONTROL_IMAGE=agentsandbox-control:local \
AI_GUARD_UNLEASH_IMAGE=agentsandbox-unleash-worker:307c3350 \
AI_GUARD_CONTROL_SUBNET=10.240.31.0/28 \
AI_GUARD_PUBLICATION_SUBNET=10.240.31.16/28 \
cargo test --locked --offline --test neon_full_stack_e2e -- --include-ignored --test-threads=1 --nocapture
```

Attendu : **`5 passed`** (~35 s, idempotent sur 2 runs consécutifs) pour Playwright E2E, et **`2 passed; 0 failed`** (~38 s) pour `neon_full_stack_e2e` avec révocation automatique conteneur+volume+SQLite.

### Minutes 13 à 15 — Contrôle final des surfaces fermées et zéro orphelin Docker

```bash
# 1. Vérifier que les surfaces Mode 2/3 désactivées et variantes de chemin renvoient un 404 opaque sans Allow
for p in /v1/evaluate //v1/evaluate /V1/evaluate /api/v1/Installations/test /api/v1/human/persistent-sessions; do
  for m in GET POST PUT DELETE OPTIONS; do
    printf "%-7s %-38s " "$m" "$p"
    curl -sk --path-as-is -X "$m" -D - -o /dev/null "https://127.0.0.1:18444${p}" | grep -iE '^HTTP/|^allow:' | tr '\r\n' ' '
    echo
  done
done

# 2. Vérifier l'absence de tout conteneur/réseau/volume temporaire orphelin
docker ps -a --format '{{.Names}}' | grep -E '^aig-(rt|neon|p4b|v1cert-seed|ps-)' || echo "ZERO_ORPHAN_CONTAINERS"
docker volume ls --format '{{.Name}}' | grep -E '^aig-(rt|neon|p4b|v1cert-seed|ps-)' || echo "ZERO_ORPHAN_VOLUMES"
```

---

## 7. Vague 2 — UX Adaptive, Suite Playwright E2E Pérenne & Campagne Red-Team Sécurité

La Vague 2 (`main@5e653fd35daef82ba32e38e9243318a9c55e2a2f`, image `agentsandbox-control:5e653fd3-arm64@sha256:14c0b614...`) ajoute une campagne hostile Red-Team & Chaos complète, l'interface adaptive par mode de déploiement (`local_compose` / `enterprise` / `kubernetes`) avec outils de simulation et assistance IA opt-in revalidée serveur, ainsi qu'une suite Playwright E2E live pérenne couvrant 100 % des contrôles interactifs.

### 7.1 Matrice Red-Team & Chaos Engineering (13 classes d'attaque hostiles sur stack live)

| # | Classe d'attaque hostile | Cible réelle attaquée | Attendu | Observé live | Verdict |
|---|---|---|---|---|---|
| 1 | **AuthZ & isolation complète (8 principaux × 100 % routes)** | `GW:18787` + `DASH:18444` (`Anonymous`, `user-1`, `user-2`, `admin-ai-guard`, `Viewer` forgé, `Runner` legacy, jeton `user-2` révoqué par `/auth/oidc/logout`, **3 vrais JWT RS256 cross-realm** `unleash`/`aifm`/`hector`) | Rejet `401` sur cross-realm/révoqué/anonyme/forged, `403` sur vol de contexte `X-AIGuard-Context` & RBAC | `866+` sondes Phase 1 + `12/12` nouvelles routes Vague 2 : 100 % `401`/`403` exacts, `0` fuite inter-tenant | **PASS** |
| 2 | **mTLS strict & RBAC GuardPort v1.1 + AIFM Mode 2** | Conteneur `agentsandbox-control:local` TLS 1.3 strict | Rejet sans cert / CA étrangère / mauvaise identité / cross-tenant / Viewer écritures / AIFM `read` | `15/15` contrôles bloqués (`TLS reject` / `403 MTLS_IDENTITY_MISMATCH` / `403 FORBIDDEN_ROLE`) | **PASS** |
| 3 | **Mutation 1-octet `approval_v1` + HMAC-SHA256 RFC 8785 JCS + Rejeu** | GuardPort v1.1 live (`resources`, `attributes`, `approval_digest`, `intent_digest`) | Refus fail-closed `deny APPROVAL_DIGEST_MISMATCH` et `APPROVAL_ALREADY_CONSUMED` (incl. post-`SIGKILL`) | `4/4` mutations 1-octet refusées, HMAC-SHA256 JCS vérifié indépendamment, rejeu immédiat & post-`SIGKILL` bloqués | **PASS** |
| 4 | **Canonicalisation JSON, injections & schéma fermé** | GuardPort, AIFM, Egress, Approvals, `/capabilities`, `/policy/{simulate,explain}` | Rejet `400` sur clés JSON dupliquées, champs inconnus, float `1.0`, entier `>2^53-1`, octets NUL, JSON 512 niveaux, en-têtes/query identité | `35/35` Phase 1 + `20/20` OIDC + `10/10` Human GETs + `7/7` Vague 2 = `400` / `413` exacts ; `/\u0065tc/shadow` = `deny` | **PASS** |
| 5 | **Opacité `404` & traversées de chemin** | `DASH:14000` & `DASH:18444` (`//v1`, `/V1`, `/api/v1/Installations/*`, `/persistent-sessions*` désactivé, `TRACE`/`MKCOL`/`PROPFIND`/`PUT`/`DELETE`/`OPTIONS`) | `404` vide sans `Allow`, `0` fuite `401`/`405`/`503` | Après correctif **RT-01** (`c544533b`) : **`26/26` `404` opaque vide sans `Allow`** | **PASS** |
| 6 | **Isolation inter-tenant & montages sessions persistantes** | Docker réel (`agentsandbox-unleash-worker:307c3350` + gateway `--persistent-sessions-dir`) | Refus cross-tenant (`tenant-b`/`user-2`) & cross-owner, refus montages `aig-ps-*` / `ai-guard-live_jev_secret_vol`, refus secret env HTTP | `13/13` attaques cross-tenant/owner bloquées (`rc=1`, session A intacte), `4/4` montages interdits refusés, `400 forbidden_secret_env`, **RT-06** CLI fail-closed `rc=2` | **PASS** |
| 7 | **Audit Zero-Secret Worker réel** | Conteneur actif `agentsandbox-unleash-worker:307c3350` | `1000:1000`, ROFS, `CapDrop=ALL`, `no-new-privileges`, `0` secret dans `/proc/1/environ`, `/run`, `/tmp`, mounts | Vérifié en direct : `user=1000:1000`, `ROFS=true`, `CapDrop=["ALL"]`, `512 MiB`/`128 PIDs`, `/proc/1/environ=[HOME,HOSTNAME,LANG,PATH]`, **`0` secret**, `0` fichier `/run` & `/tmp` | **PASS** |
| 8 | **Exfiltration & SSRF réel depuis l'intérieur du conteneur** | `egress-probe` en conteneur (`--network=none` & `--internal`) + Egress Policy + GuardPort `network_egress` + `/policy/simulate` | Blocage `127.0.0.1`, `[::1]`, `169.254.169.254`, `[64:ff9b::169.254.169.254]`, `host.docker.internal`, RFC 1918, redirection HTTP 302 & DNS rebinding | `12/12` (`--network=none`) + `6/6` (`--internal`) `reachable=false`, `10/10` Egress Policy `400`, `10/10` GuardPort `deny POLICY_DENY_NETWORK`, `5/5` `/policy/simulate` `deny` + IPv4/NAT64 IPv6 signalés invalides | **PASS** |
| 9 | **Kill-Switch live + persistance après `SIGKILL` cold-restart** | Conteneur persistant actif Unleash + gateway `--persistent-sessions-dir` | Destruction automatique du conteneur actif + maintien du blocage après `SIGKILL` gateway | Destruction auto en **`239 ms`** ; après `SIGKILL` + restart : `re-exec=403`, `re-attach=403`, `re-eval=deny(SUBJECT_REVOKED)`, `admin/integrity valid=true` | **PASS** |
| 10 | **XSS stocké, bidi spoofing & CSP strict (Playwright Chromium)** | `15` payloads XSS (`<script>`, `<img onerror>`, `javascript:`, `<svg onload>`, `\u202E`) en SQLite + UI live `https://127.0.0.1:18444` | `window.__xss === undefined`, `0` violation CSP, `0` erreur JS, `storage === 0`, rejet bidi `U+202E` | `15/15` rendus échappés (`saw_escaped_xss=true`, `window.__xss===undefined`, `0` CSP, `storage===0`) ; après **RT-05** : `3/3` `400` sur `\u202E` | **PASS** |
| 11 | **Anti-DoS & Fuzzing (corps, Slowloris, trickle, rafales)** | GuardPort + `ai-guard-live` (`18787` / `18444`) | `>256 Kio` CL/chunked -> `413` (`>64 Kio` Vague 2 -> `413`), Slowloris isolé, trickle 1 B/s -> `408`, rafales sans `503` | `413` CL & chunked, 20 TLS Slowloris -> `/v1/health 200` en `10,7 ms`, trickle -> `408` (`10,0 s`/`5,5 s`), rafale `40 eval + 10 revoc` = `40/40 200 + 10/10 200` (`0×503`) | **PASS** |
| 12 | **Chaos Engineering `SIGKILL` en vol & reprise** | `SIGKILL` GuardPort mid-evaluate (`319` reqs), `SIGKILL` conteneur persistant mid-exec, `SIGKILL ai-guard-live-gateway-1`, `docker restart ovtp-ops-keycloak-1` mid-OIDC | Fail-closed immédiat, zéro corruption d'audit, reprise propre | `319` reqs fail-closed + persistance révocations/approbations ; conteneur stoppé sans fuite ; `gateway` rétabli en `10,16 s` ; `keycloak` fail-closed `502`/`400` puis rétabli en `44,6 s` ; `admin/integrity valid=true` partout | **PASS** |
| 13 | **Sécurité nouvelles routes Vague 2 (`/capabilities`, `/policy/simulate`, `/policy/explain`)** | `ai-guard-live@5e653fd3` (`GW:18787` & `DASH:18444`) | Isolation rôle/tenant, zéro fuite allowlist à `user-1`, refus `subject_key` non-admin, Zero-Secret `400 secret_rejected`, `auto_applied===false` | `user-1` `subject_key` -> `403 permission_denied` ; `egress_policy_preview` -> `403` (`0` fuite) ; Zero-Secret `4/4` `400 secret_rejected` ; `/policy/explain` `auto_applied=false`, `source=deterministic_analyzer`, `server_valid=true` | **PASS** |

### 7.2 Registre des constats Red-Team Vague 2 (`RT-01`..`RT-06` : RED → GREEN)

| ID | Gravité | Constat Red-Team Phase 1 (RED) | Correctif intégré (`main@5e653fd3`) | Preuve live Phase 2 (GREEN) |
|---|---|---|---|---|
| **RT-01** | **HIGH** | Dashboard (`14000`/`18444`) fuyait `405 Allow: GET,HEAD`, `401` et `503` sur `//v1/evaluate`, `/V1/evaluate`, `/api/v1/Installations/*` et `/api/v1/human/persistent-sessions*` désactivé. | Normalisation casse/doubles barres + opacité `404` vide sans `Allow` sur toutes méthodes (`src/api.rs` — `c544533b`). | **`26/26` sondes sur `14000` & `18444`** = `404` opaque vide, `0 Allow`, `0` fuite `401`/`405`/`503`. |
| **RT-02** | **MEDIUM** | 4 GETs Human (`identity`, `admin/configuration`, `admin/integrity`, `admin/quota`) acceptaient `?tenant=evil&credential_role=admin` en `200` (sans élévation). | Rejet strict `400` sur paramètres de requête inattendus sur tous les GETs Human incluant `/capabilities` (`src/api/human.rs`, `src/api/human/admin.rs` — `c544533b`). | **`10/10` `400`** sur les 5 GETs (`GW` & `DASH`). |
| **RT-03** | **MEDIUM** | `/auth/oidc/{status,start}` n'appliquaient pas le rejet pré-corps `400` des 5 en-têtes d'identité interdits. | Rejet pré-corps `400` étendu à `/auth/oidc/*` (`src/api.rs`, `src/api/oidc.rs` — `c544533b`). | **`20/20` `400`** (`status` & `start` × 5 en-têtes sur `GW` & `DASH`). |
| **RT-04** | **LOW/MED** | `GET /api/v1/human/admin/grants` sans paramètre de requête renvoyait `400` avant contrôle contexte/RBAC `403`. | Contrôle authentification/contexte/RBAC déplacé avant parsing query (`src/api/human/admin.rs` — `c544533b`). | `user-1` = **`403`**, contexte volé = **`403`** sans query string. |
| **RT-05** | **LOW/MED** | Caractères Unicode bidi (`U+202E`/`U+202C`) acceptés `200` dans les raisons d'audit/approbation/révocation (risque spoofing visuel). | Rejet `400` des contrôles bidi côté Rust (`approvals/decide`, `policy/simulate`, `policy/explain`, GuardPort — `c544533b`) + assainissement défensif front (`2d15ba43`). | **`3/3` `400`** sur `approvals/decide`, `policy/simulate` & `policy/explain`. |
| **RT-06** | **LOW/MED** | CLI `persistent-session create --public-ca-volume` sans `--network` basculait silencieusement en `mode=none`. | Dépendance Clap stricte `requires = "network"` (`src/persistent_session/cli.rs` — `c544533b`). | Refus fail-closed immédiat **`rc=2`** (`required arguments were not provided`). |

### 7.3 UX Adaptive (`local_compose` vs `enterprise`) & preuves visuelles assainies (`docs/evidence/v2-ux-2026-12-09/`)

Toutes les 8 captures ont été générées en direct contre `agentsandbox-control:local` (`0` chunk de métadonnée PNG, mode Git `100644`, `0` secret/jeton, `0` débordement horizontal) et inspectées visuellement :

| Preuve visuelle assainie | Parcours vérifié |
|---|---|
| [01-local-compose-overview-desktop.png](evidence/v2-ux-2026-12-09/01-local-compose-overview-desktop.png) · [mobile `390×844`](evidence/v2-ux-2026-12-09/01-local-compose-overview-mobile.png) | Mode **`Local Docker`** (`local_compose`) : barre compacte **5 onglets + `Administration ⌄`**, pastille `Local Docker · Système opérationnel`, CTA `Tester une action`, zéro overflow mobile. |
| [02-egress-wizard-simulate-ai-desktop.png](evidence/v2-ux-2026-12-09/02-egress-wizard-simulate-ai-desktop.png) | **Wizard Accès réseau — Étape 2 Simulation & IA opt-in** : conflit bloquant anti-SSRF (`169.254.169.254`), badge honnête `Analyseur déterministe hors-ligne`, revalidation **`Valide côté serveur`**, diff `- 169.254.169.254`, bouton confirmation bloqué jusqu'à action humaine explicite. |
| [03-action-simulator-modal-desktop.png](evidence/v2-ux-2026-12-09/03-action-simulator-modal-desktop.png) | **Simulateur d'action 1-clic** (`Cette action serait-elle autorisée ?`) : Combobox filtrables + verdict détaillé sur les 5 couches de contrôle (`Simulation sans effet`). |
| [04-structured-inspection-drawer-desktop.png](evidence/v2-ux-2026-12-09/04-structured-inspection-drawer-desktop.png) | **Drawer d'inspection structuré** : cartes `QUI` / `QUOI` / `MOTIF` / `CHRONOLOGIE`, zéro JSON brut en façade, preuve cryptographique repliée par défaut. |
| [05-sessions-wizard-desktop.png](evidence/v2-ux-2026-12-09/05-sessions-wizard-desktop.png) | **Vue unifiée `Sessions & Workers`** : lancement guidé `1. Cible -> 2. Préparation -> 3. Lancement`, canal de consignes et pastille `Identités concordantes`. |
| [06-user1-local-isolation-desktop.png](evidence/v2-ux-2026-12-09/06-user1-local-isolation-desktop.png) | **Isolation stricte `user-1`** : `Mon espace`, 4 onglets utilisateur seuls (`0` menu/onglet admin), guide premier démarrage 3 étapes. |
| [07-extended-enterprise-nav-desktop.png](evidence/v2-ux-2026-12-09/07-extended-enterprise-nav-desktop.png) | **Navigation étendue `enterprise`** (aperçu éphémère vérifié puis démonté -> `0` orphelin) : pastille `Entreprise · Système opérationnel` + onglets `Flotte & Brokers`, `Utilisateurs`, `Quotas`, `Paramètres` dépliés dynamiquement par `/api/v1/human/capabilities`. |

### 7.4 Suite Playwright E2E live pérenne (`48/48` contrôles + idempotence prouvée ×2)

- **Inventaire exhaustif synchronisé** : [`front/e2e/interactive-coverage.md`](../front/e2e/interactive-coverage.md) & [`front/e2e/interactive-coverage.json`](../front/e2e/interactive-coverage.json) (**48 contrôles interactifs**, vérifiés statiquement contre les sélecteurs réels dans `front/tests/`).
- **Preuve live 2× consécutives (0 mock, `https://127.0.0.1:18444` + `ovtp-ops` Keycloak réel)** :
  - **Run #1** (`npm run test:e2e:live`) : **`5 passed (34,6 s)`**, exit `0`.
  - **Run #2** (consécutif immédiat) : **`5 passed (35,9 s)`**, exit `0`.
  - **Invariants vérifiés à chaque spec** : `0` erreur console JS, `0` `pageerror`, `0` violation CSP, `0` erreur HTTP `404`/`429`/`5xx`, `localStorage.length === 0 && sessionStorage.length === 0`, `0` jargon technique banni sur la façade UI, `0` overflow `1440×900` & `390×844`, persistance réelle après `F5` + reconnexion OIDC, nettoyage idempotent, cas « utilisateur maladroit » (double-clic, règle vide/invalide/loopback, Back/Forward, `F5` mid-wizard, rejet jeton expiré `401`, déconnexion propre).
  - **Défaut live découvert et corrigé par la suite E2E** : la montée en charge parallèle de `OverviewView` + `/capabilities` dépassait la limite stricte backend `Lane::Read = 4` (`src/api/store_io.rs:30`), provoquant des `429 capacity_exhausted` en console ; corrigé sans toucher aux bornes anti-DoS serveur par une file de concurrence client `max 2` priorisant les `POST` et purgeant les `GET` annulés (`front/src/human-api.ts` — `74391da7`), puis transmission `data-testid` dans `Badge.tsx` et capture JSON passive zéro-mock (`2d15ba43`).

### 7.5 Matrice finale des gates Vague 2 sur `main@5e653fd3`

| Gate / Suite | Commande | Verdict | Résultat exact observé |
|---|---|---|---|
| **Formatage Rust** | `cargo fmt --all -- --check` | **PASS** | `0` diff |
| **Clippy strict (défaut & `--no-default-features`)** | `cargo clippy --locked --offline --all-targets -- -D warnings` (×2) | **PASS** | `0` warning, `0` error |
| **Conformité dépendances & RustSec** | `cargo deny check` | **PASS** | `advisories ok, bans ok, licenses ok, sources ok` |
| **Licences & notices release** | `cargo run --locked --offline --example third_party_notices -- check --for-release --project-notice NOTICE --allowed .github/third-party-license-expressions.txt` | **PASS** | **`339 linked crates`** acceptées |
| **Frontend React 19 / Tailwind v4 / E2E TS** | `npm run build && npm run typecheck:e2e && npm test && npm audit` | **PASS** | `tsc + vite build` OK (`2,02 s`), `typecheck:e2e` OK, **`353 pass / 0 fail / 7 skip`**, **`0` vulnérabilité** |
| **Playwright E2E live (0 mock, ×2 consécutifs)** | `npm run test:e2e:live` (Run #1 + Run #2) | **PASS** | **Run #1 `5/5 PASS (34,6 s)`**, **Run #2 `5/5 PASS (35,9 s)`** (100 % idempotent) |
| **Contre-attaque Red-Team live Vague 2** | Matrice live `RT-01`..`RT-06` + `/capabilities` + `/policy/{simulate,explain}` | **PASS** | **`17/17 PASS, 0 FAIL`** sur `5e653fd3` |
| **Snapshot build-context & release metadata/workflow** | `source_snapshot` + `release_metadata_verify` + `release_workflow_guard` | **PASS** | **`64 + 9 + 19 = 92 passed, 0 failed`** |
| **Outils politique Vague 2 & régressions RT-01..RT-04** | `cargo test --locked --offline --test wave2_policy_tools` | **PASS** | **`4 passed, 0 failed`** (`34,85 s`) |
| **Remédiation certification backend V1** | `cargo test --locked --offline --test backend_v1_certification_remediation` | **PASS** | **`5 passed, 0 failed`** (`26,90 s`) |
| **E2E complet sans mocks (`ovtp-ops` + `Unleash@307c3350` + kill-switch auto)** | `env -u RUST_MIN_STACK AI_GUARD_CONTROL_IMAGE=agentsandbox-control:local AI_GUARD_UNLEASH_IMAGE=agentsandbox-unleash-worker:307c3350 ... cargo test --test neon_full_stack_e2e -- --include-ignored --test-threads=1` | **PASS** | **`2 passed, 0 failed`** (`38,53 s`, kill-switch auto `1 566 ms`, `0` `RUST_MIN_STACK`) |
| **Keycloak mutualisé `ovtp-ops`** | `python3 -B <ovtp-ops>/scripts/verify.py` | **PASS** | **`12/12 PASS`** |
| **Hygiène stack live & Docker** | `ai-guard-live` + contrôle orphelins | **PASS** | **`4/4` healthy** (`5e653fd3-arm64`), **`0` conteneur / réseau / volume temporaire orphelin** |
