# HANDOFF — `ai-guard`

> **Statut honnête** : Version produit `0.0.1` (`v0.0.1`, aucun tag publié, non déclaré « production-ready »). Document vivant maintenu selon la règle globale [`AGENTS.md`](AGENTS.md#règle-globale--handoff--traçabilité-obligatoire) et `.claude/rules/handoff-traceability.md` (règle locale ignorée par `.gitignore`).

## 1. Identité d'exécution

- **Date / heure ISO-8601 (démarrage → clôture)** : `2026-12-07T21:02:23+01:00` → `2026-12-07T21:58:00+01:00`
- **Auteur** : Agent Neon (`ai-guard`, périmètre exclusif `ai-guard` + écriture partagée strictement additive et cloisonnée sur le seul client `ai-guard-web` du realm `ai-guard` dans `ovtp-ops`)
- **Branche active** : `feat/neon-stack-persistent-unleash` (issue de `feat/audit-wave-tests`)
- **SHA Git de départ** : `e2f278be` (`dev`, `origin/dev`, `main` et `origin/main` inchangés sur `ef82b3cd9cc6ce02b28ca721325efdf6754ca53c`)
- **SHA Git applicatif (code, Dockerfiles, Compose, tests E2E)** : `a493eebe375cb0e6defdad9e316fab662f607420` (suivi du commit de clôture `HANDOFF.md` + `WORK_TRACKING.md`)
- **Source externe `Unleash` (GitHub)** : `https://github.com/Needdoliprane/unleash.git` @ `ea71f5531bbbba56dbd8bbb09aad6e123d1c8625` (`refs/heads/dev`, vérifié via `git ls-remote`, zéro chemin local codé en dur ; mode air-gap optionnel par `UNLEASH_ARCHIVE_URL` + `UNLEASH_ARCHIVE_SHA256`)
- **Keycloak mutualisé (`ovtp-ops`)** :
  - Issuer unique : `https://sso.ovpt.test:18440/realms/ai-guard`
  - Clients : `ai-guard-api` (bearer-only, rôle `admin-ai-guard`), `ai-guard-web` (public PKCE `S256`), `ai-guard-cli` (public PKCE `S256`)
  - Réseau externe Docker : `ovtp-identity` · volume CA publique `:ro` : `ovtp_ops_public_ca` (SHA-256 `5499c42cc16ba17bf4759ef0b1846df6880ad7f10893e93c4b9083bdf2d18cf5`)
- **Images OCI construites localement (Linux ARM64)** :
  - `agentsandbox-control:neon` = `sha256:8b51cc677c13b9a9b6f396682db849b93b021f586e32f85803db1de98cd80051`
  - `agentsandbox-unleash-worker:ea71f553` = `sha256:dd7e4cb0442bb91b164d407dda2589de5b320b5fcfb90efd314fc0e9f8df97c4`

## 2. Journal chronologique des actions & décisions

1. **2026-12-07T21:03+01:00 — Phase 0 (Gouvernance & Prévol)** :
   - Prévol Docker Desktop `29.9.3 aarch64`, validation initiale `ovtp-ops/scripts/verify.py` (**PASS 10/10** sur les 4 realms `ai-guard`, `unleash`, `aifm`, `hector`) et résolution `git ls-remote https://github.com/Needdoliprane/unleash.git refs/heads/dev` (`ea71f5531bbbba56dbd8bbb09aad6e123d1c8625`).
   - Création de la branche `feat/neon-stack-persistent-unleash` depuis `e2f278be`.
   - Ancrage permanent de la règle « Handoff & Traçabilité obligatoire » dans [`AGENTS.md`](AGENTS.md), [`CLAUDE.md`](CLAUDE.md) et `.claude/rules/handoff-traceability.md` ; création de [`HANDOFF.md`](HANDOFF.md) et mise à jour de [`docs/progress.md`](docs/progress.md).

2. **2026-12-07T21:11+01:00 — Phase B (Sessions longues en conteneur persistant)** :
   - Implémentation complète 100% Rust dans [`src/persistent_session/`](src/persistent_session/) (`mod.rs`, `store.rs`, `runtime.rs`, `cli.rs`), câblée dans [`src/lib.rs`](src/lib.rs) et [`src/main.rs`](src/main.rs) (`agentsandbox persistent-session {create,list,inspect,exec,detach,attach,checkpoint,destroy,reap}`).
   - Invariants appliqués en code et vérifiés sur Docker réel :
     - **Isolation stricte** : `1 conteneur = 1 tenant + 1 propriétaire`, volume workspace dédié `aig-ps-vol-<tenant>-<session>`, contrôle croisé tenant/propriétaire fail-closed.
     - **Durcissement conteneur** : `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user 1000:1000`, tmpfs `/tmp` `nosuid,nodev,noexec`, limites CPU / RAM / PIDs, scrubbing **Zero-Secret** des variables d'environnement (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_SECRET_ACCESS_KEY`, etc. refusés fail-closed).
     - **Cycle de vie durable** : registre SQLite WAL dédié (`persistent_sessions.sqlite`), reprise multi-étapes (`/workspace` persistant), `detach`/`attach`, snapshot `.tar.gz` avec empreinte `sha256`, TTL absolu + timeout d'inactivité (`reap`), quota par tenant.
     - **Kill-switch temps réel** : branchement sur `KillSwitchCoordinator::subscribe()` (révocation GuardPort `/v1/revocations` -> destruction `docker rm -f` immédiate du conteneur persistant + trace durable).
   - Documentation d'architecture et d'exploitation dans [`docs/engineering/PERSISTENT_SESSIONS.md`](docs/engineering/PERSISTENT_SESSIONS.md) et suite [`tests/persistent_session_unleash_e2e.rs`](tests/persistent_session_unleash_e2e.rs).

3. **2026-12-07T21:18+01:00 — Phase C (Intégration portable d'Unleash depuis GitHub)** :
   - Création de [`images/unleash-worker.Dockerfile`](images/unleash-worker.Dockerfile) : récupère directement `https://github.com/Needdoliprane/unleash.git` au SHA 40 caractères épinglé `ea71f5531bbbba56dbd8bbb09aad6e123d1c8625` (avec contrôle strict `git rev-parse HEAD == UNLEASH_GIT_SHA`, ou mode air-gap optionnel `UNLEASH_ARCHIVE_URL` + `UNLEASH_ARCHIVE_SHA256`), zéro chemin local codé en dur.
   - Création de [`images/unleash-guard-runner/`](images/unleash-guard-runner/) (`#![forbid(unsafe_code)]`), client headless Rust lié directement aux crates GitHub `unleash-guard-adapter` (`HttpGuardAdapter`), `unleash-action-broker` et `unleash-domain` (car `unleashd` Linux exige D-Bus SecretService en mode desktop), compilé aux côtés des binaires `unleash`, `unleashd` et `unleash-process-host` dans l'image durcie non-root `1000:1000` `agentsandbox-unleash-worker:ea71f553`.

4. **2026-12-07T21:24+01:00 — Phase A (Stack `ai-guard` & migration OIDC `ovtp-ops`)** :
   - Construction de `agentsandbox-control:neon` (`images/control.Dockerfile` : build `front/` sous Node 24 + binaire Rust `--release --locked`).
   - Validation `front/` `npm test` sous image épinglée `node:24-bookworm-slim` : **473 PASS / 0 FAIL / 7 SKIP** (Node hôte v22 incompatible avec `--test-isolation=none`).
   - Création de [`deploy/docker/compose.ovtp-sso.yaml`](deploy/docker/compose.ovtp-sso.yaml) (stack complète `setup` + `gateway` sur `ovtp-identity` + `ovtp_ops_public_ca:ro` + `dashboard` + `ingress`, sous-réseaux IPAM dédiés `10.240.30.0/28` et `10.240.30.16/28` pour éviter toute saturation du pool bridge Docker) et du gabarit non-secret [`docs/setup/sso/examples/ovtp-ops-manifest.template.json`](docs/setup/sso/examples/ovtp-ops-manifest.template.json).
   - **Arbitrage strict `OidcTransportModeV1::HttpsOnly`** : `ai-guard` impose un `web_origin` HTTPS (`https://127.0.0.1:4000`) et le cookie `__Host-aiguard_oidc; Secure; HttpOnly; SameSite=Lax`. Conformément aux règles de gouvernance `ovtp-ops/README.md` §3, ajout strictement additif et idempotent dans `ovtp-ops` (`scripts/sync-realm-ai-guard.py` + parité `scripts/provision.py` sur le **seul** client `ai-guard-web` du realm `ai-guard`, 0 impact sur `unleash`, `aifm`, `hector`, la CA et `ovtp_ops_pg_data`, journalisé dans `ovtp-ops/HANDOFF.md` §5).

5. **2026-12-07T21:41+01:00 — Phase D (Campagne E2E complète sans mocks & non-régression)** :
   - Création et exécution de [`tests/neon_full_stack_e2e.rs`](tests/neon_full_stack_e2e.rs) (2 suites complètes sans mocks) :
     1. `e2e_ovtp_ops_oidc_real_stack_web_cli_rbac_cross_realm_refresh_logout` : `setup prepare` + Compose complet (`gateway` + `dashboard` + `ingress`), `GET /auth/oidc/cli-profile`, `GET /`, non-régression Mode 1 (`404` sans `Allow` sur `/v1/health`), login Web Authorization Code + PKCE `S256` réel (`admin-ai-guard`, `user-1`, `user-2`) avec cookie `__Host-aiguard_oidc; Secure`, RBAC réel (`admin-ai-guard` contexte `administration` -> `200 OK` sur `/api/v1/human/admin/configuration` ; `user-1`/`user-2` -> zéro contexte `administration` et `403 Forbidden`), rotation Web refresh token (`generation` 1 → 2), rejet cross-realm (`unleash` -> `401 Unauthorized`), login CLI PKCE `S256` (`ai-guard-cli`) + `/auth/oidc/native-intent` + `/auth/oidc/admit` (`201 Created`) + `/api/v1/human/identity` (`200 OK`), logout avec révocation immédiate (`401` post-logout) et re-vérification `ovtp-ops/scripts/verify.py`.
     2. `e2e_unleash_github_persistent_container_vs_live_ai_guard_mtls_guardport_v1_1` : gateway réel `agentsandbox-control:neon` (`--guard-v1-config`, TLS 1.3 + mTLS strict, HMAC RFC 8785 JCS) + conteneur persistant durci `agentsandbox-unleash-worker:ea71f553` (réseau `--internal` `10.240.30.32/28`), `probe` mTLS réel (`unleash.guard.v1.1`), `allow` + persistance `/workspace` inter-`exec`, `deny` (`path:/etc/shadow`) + lecture signée `GET /v1/audit/{ref}`, boucle `approval_v1` Phase 1 (`require_approval`) → Phase 2 (`allow` + écriture unique) → rejeu falsifié refusé fail-closed (`409 APPROVAL_STATE_CONFLICT`), oracle négatif Egress Control (`https://1.1.1.1` bloqué), puis `POST /v1/revocations` réel déclenchant la destruction instantanée du conteneur persistant via `KillSwitchCoordinator`.
   - Exécution complète de `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` (défaut et `--no-default-features`), et de toute la batterie de non-régression (Modes 1/2/3/4, Wave 1/2, release guard).

## 3. Preuves vérifiées (`PASS` / limites ouvertes)

| Contrôle | Commande exacte | Statut | Résultat exact |
|---|---|---|---|
| Synchronisation additive `ovtp-ops` (`ai-guard-web` seul) | `python3 -B -m py_compile <ovtp-ops>/scripts/{provision,sync-realm-ai-guard}.py && python3 -B <ovtp-ops>/scripts/sync-realm-ai-guard.py` (×2) | **PASS** | `[UPDATED]` puis `[OK] already synchronized (idempotent)` |
| Validation globale `ovtp-ops` | `docker compose -f <ovtp-ops>/compose.yaml config --quiet && python3 -B <ovtp-ops>/scripts/verify.py` | **PASS** | `10/10` checks PASS (4 realms verts, mTLS PG, isolation RS256) |
| Build image Unleash GitHub | `docker build -f images/unleash-worker.Dockerfile -t agentsandbox-unleash-worker:ea71f553 .` | **PASS** | `ea71f5531bbbba56dbd8bbb09aad6e123d1c8625` vérifié, digest `sha256:dd7e4cb0...` |
| Build image contrôle `ai-guard` | `docker build -f images/control.Dockerfile -t agentsandbox-control:neon .` | **PASS** | Node 24 `front/` + Rust `--release --locked`, digest `sha256:8b51cc67...` |
| Validation Compose OIDC `ovtp-ops` | `docker compose -f deploy/docker/compose.ovtp-sso.yaml config --quiet` | **PASS** | Schéma Compose valide |
| Tests frontend `front/` (Node 24 épinglé) | `tar -cf - front \| docker run --rm -i node:24-bookworm-slim@sha256:dc26ae92... sh -c "... npm test"` | **PASS** | `473 passed; 0 failed; 7 skipped` (5,5 s) |
| Session persistante unit + Docker E2E | `cargo test --lib -- persistent_session::` & `cargo test --test persistent_session_unleash_e2e -- --include-ignored` | **PASS** | `1/1` lib + `3/3` intégration/Docker réel (1,87 s) |
| E2E complet sans mocks (`ovtp-ops` + Unleash GitHub + GuardPort v1.1 mTLS) | `cargo test --locked --offline --test neon_full_stack_e2e -- --include-ignored --test-threads=1` | **PASS** | `2 passed; 0 failed` (29,69 s) + rejeu portable `1/1` (20,20 s) |
| Formatage & Clippy strict | `cargo fmt --all -- --check` + `cargo clippy --locked --offline --all-targets -- -D warnings` (défaut & `--no-default-features`) | **PASS** | `0 warning`, `0 error` |
| Non-régression Rust (Modes 1/2/3/4, Wave 1/2, release guard) | `cargo test --locked --offline --test {aifm_023_integration,audit_wave_adversarial_resilience,guard_v1_integration,mandate_lot2_approval_killswitch,mandate_lot3_cloud_warmpool_egress,mandate_lot4_hector_local_pro,persistent_session_unleash_e2e,release_workflow_guard}` | **PASS** | `30 + 16 + 36 + 7 + 13 + 13 + 2 (+1 Docker) + 19 = 136 passed; 0 failed` |

### Limites ouvertes (non clôturées par ce lot)
- Aucun tag publié (`v0.0.1`), produit non déclaré « production-ready ».
- Qualification Kubernetes réelle (`G11`), charge 100 workers actifs (`G10`), matrice fournisseurs OAuth manuels (`G07`), et rejeu CI Linux `x86_64` restent ouverts selon [`docs/engineering/PRODUCTION_READINESS.md`](docs/engineering/PRODUCTION_READINESS.md).
- Sur macOS, ajouter `127.0.0.1 sso.ovpt.test` dans `/etc/hosts` (action manuelle opérateur unique) pour tester directement dans un navigateur macOS sans résolution programmatique.

## 4. État des tâches

### Terminées et prouvées
- **Phase 0** : règle globale Handoff & Traçabilité ancrée (`AGENTS.md`, `CLAUDE.md`, `.claude/rules/handoff-traceability.md`, `HANDOFF.md`, `docs/progress.md`).
- **Phase A** : stack complète `ai-guard` (`agentsandbox-control:neon`) raccordée au Keycloak mutualisé `ovtp-ops` (`compose.ovtp-sso.yaml`, `ovtp-ops-manifest.template.json`, `sync-realm-ai-guard.py` idempotent, Mode 1 & Mode 3 non-régressés).
- **Phase B** : sessions longues en conteneur persistant (`src/persistent_session/`, CLI `persistent-session`, `PERSISTENT_SESSIONS.md`, durcissement Docker réel, isolation tenant/propriétaire, checkpoint SHA-256, quotas, kill-switch live).
- **Phase C** : image `agentsandbox-unleash-worker:ea71f553` construite de façon autonome et portable depuis GitHub (`ea71f5531bbbba56dbd8bbb09aad6e123d1c8625`) + `unleash-guard-runner` headless Rust `#![forbid(unsafe_code)]`.
- **Phase D** : campagne E2E sans mocks (`neon_full_stack_e2e` 2/2 PASS + `persistent_session_unleash_e2e` 3/3 PASS) + non-régression Rust (136/136 PASS) + `front/` (473/473 PASS) + Clippy strict (défaut et `--no-default-features`).

### En cours
- Aucune tâche en cours sur `feat/neon-stack-persistent-unleash` (prêt pour revue et intégration vers `dev`).

### Restantes / Prochaines étapes recommandées
- Revue indépendante et merge `feat/neon-stack-persistent-unleash` → `dev` (après feu vert mainteneur), puis rejeu CI Linux `x86_64` / ARM64.
- Banc croisé sans mocks `ovpt-aifm` (`C12`/`C15`) + `ai-guard` + `Unleash` sur `ovtp-identity`.

## 5. Ressources actives

- **Stack live #1 (`ai-guard-live` — Docker Compose, Keycloak `ovtp-ops` SSO + Jev Réel)** :
  - Dashboard HTTPS TLS : `https://127.0.0.1:18444` (`ai-guard-live-tls-proxy-1`, Nginx durci non-root `101:101`)
  - Gateway API loopback : `http://127.0.0.1:18787` (`ai-guard-live-gateway-1` sur `ovtp-identity` + `ovtp_ops_public_ca:ro` + `jev_egress`, moteur `engine=jev_typesafe` / `jev-latest`, clé Jev isolée dans `ai-guard-live_jev_secret_vol`)
  - Override Compose versionné : [`deploy/docker/compose.ovtp-sso-tls-jev.yaml`](deploy/docker/compose.ovtp-sso-tls-jev.yaml)
  - Broker hôte owned associé (`registry.json` `0600` + `worker-providers.env` OpenAI/Anthropic sans Jev)
- **Stack live #2 (`ai-guard-broker-live` — Broker Owned E1 Egress P1/G05 + OpenAI Codex `gpt-6-luna` + Claude Code `claude-haiku-5-5` + Jev Réel)** :
  - Dashboard UI : `http://127.0.0.1:14001` · Gateway API : `http://127.0.0.1:18797` · Proxy Egress P1/G05 : `127.0.0.1:18889`
  - Preuve E2E réelle exécutée : session Codex OpenAI `a675e26f-d67e-80f7-8f17-cc9c6868159a` (`worker_id=7df49f8e-c258-46e6-b821-484665e63277`, `network=none`, `exit_code=0`, `quota_held=false`, `cleanup_removed=true`, `199` événements d'audit dont `egress.connect.permit=1`, `egress.connection=1`, `security.decision=1`, `jev_typesafe` actif)
- **Images OCI conservées volontairement** :
  - `agentsandbox-control:neon` (`sha256:6c89bb2fbf4d3d68c288145bf8baa486770145...`)
  - `agentsandbox-worker:local` (`sha256:4b4fad54fff7e8cbd9dad828f63e611ff7ffd4d97fbe4faa32ce53048a3c051b`, `codex-cli 0.174.0` + `2.1.337 (Claude Code)`)
- **Infrastructure externe préexistante (intacte)** : pile Keycloak mutualisée `ovtp-ops` (`ovtp-ops-keycloak-1`, `ovtp-ops-postgres-1`, `ovtp-ops-sso-proxy-1` sur `127.0.0.1:18440`, `ovtp-ops-sso-admin-1` sur `127.0.0.1:18441`, réseau `ovtp-identity`, volume CA `ovtp_ops_public_ca`, `verify.py` **PASS 10/10**).

---

## 6. Complément amont ADR 0011 / `worker-missions.v2`, promotion locale `main` & qualification live (`2026-12-08`)

- **Date / heure ISO-8601** : `2026-12-08T19:59:04+01:00` → `2026-12-08T23:16:00+01:00`
- **Branches alignées & SHA promu** : `main`, `dev` et `feat/neon-stack-persistent-unleash` alignées en fast-forward linéaire sur le commit code **`4bd4978fffec37c5e165bf8a7e2788f7a1f1f9ae`** (suivi du commit documentaire de clôture ; inclut `feat/audit-wave-tests@e2f278be` + Neon `f243289e` + delta `12eb4dd8` `worker-v2*`/10 canaux C12/normalisation `sha256:` + durcissement sécurité `4bd4978f` sur les labels `batch.kubernetes.io/*`/`controller-uid`, `namespaceSelector: {}`+`podSelector`, `kubernetes.io/metadata.name: Exists`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, audience API K8s FQDN/port/`http://`/path et cohérence docs EN/FR ; `origin/main` et `origin/dev` laissés intacts en attente d'arbitrage push mainteneur)
- **Version produit** : `0.0.1` (`v0.0.1`, aucun tag créé, non déclaré « production-ready »)
- **Image OCI Linux ARM64 reconstruite depuis `main@4bd4978f`** (`images/control.Dockerfile`, `AI_GUARD_VERSION=0.0.1`, `AI_GUARD_BUILD_REVISION=4bd4978fffec37c5e165bf8a7e2788f7a1f1f9ae`) :
  - `agentsandbox-control:4bd4978f-arm64` & `agentsandbox-control:local` = **`sha256:59c3da0b628cf000f1dc24ab790ad3021e3e9f8aa06e9e82e4d2814fb278b0c2`** (`278MB`, Linux ARM64 ; build Linux `x86_64` non cross-compilé sur cet hôte ARM64, à produire sur runner CI Linux `x86_64`)

### Modifications réalisées
1. **Profils Kubernetes `worker-v2*` (`src/runtime/kubernetes/job.rs`, `src/runtime/kubernetes/runtime_class.rs`, `src/runtime/kubernetes.rs`, `src/aifm/service.rs`)** :
   - Ajout des 3 profils canoniques `worker-v2`, `worker-v2-j05` et `worker-v2-web` dans `MissionResourceProfileV1` (zéro alias non documenté ; `j05`, `readiness-probe` et `bootstrap-abc-v1` strictement préservés inchangés).
   - Montage en lecture seule (`0400`) dans le conteneur principal `worker` (zéro `initContainer` bootstrap, `automountServiceAccountToken: false`, zéro secret LLM/OAuth) du jeton ServiceAccount court projeté (`/run/aifm/identity/token`, rotation kubelet, audience AIFM hors API Kubernetes avec refus pré-réservation y compris variantes `/`/`:443`/`:6443`, `AIGUARD_BEARER_TOKEN_PATH`) et du Secret mTLS fermé `WorkerMtlsIdentitySpec` (`/run/aifm/mtls/{tls.crt,tls.key,ca.crt}` seuls, `optional: false`, `kubernetes.worker_mtls_secret_name` validé sous-domaine DNS RFC-1123 `1..=253`, chemins de montage isolés sans chevauchement ni sous-arborescence `/tmp`/`/workspace`/`/home/agent`).
   - Prévol fail-closed (`503 SANDBOX_NOT_QUALIFIED`, 0 Job) imposant une `RuntimeClass` `gVisor`/`Kata` allowlistée (`runsc`/`gvisor`/`kata`/`kata-*` ; `runc` refusé), `worker_mtls_secret_name` configuré et une `NetworkPolicy` `Egress` `deny-all` ou C12 fermée sans règle wildcard (évaluation complète des `matchExpressions` négatifs `DoesNotExist`/`NotIn`, labels dynamiques `worker-v2*`, `policyTypes` omis avec `spec.egress`, chevauchements CIDR IPv4/IPv6 supernets & métadonnées `0.0.0.0/1`/`128.0.0.0/1`/`169.252.0.0/14`/`2000::/3`/`fd00:0ec2::0254/128`/`::ffff:0:0/96`, `namespaceSelector`/`podSelector` nuls ou négatifs, `endPort` wildcard et clés `peer` inconnues).
2. **Complétude des 10 canaux `C12ChannelV1` (`src/egress/browser_profile.rs`)** :
   - Ajout de `tool_proxy_execute` (`/internal/v1/worker-missions/tool-proxy/execute`) et des 3 routes ADR 0012 `shard_context` (`/internal/v1/worker-missions/shard-context`), `item_commit` (`/internal/v1/worker-missions/item-commit`) et `batch_report` (`/internal/v1/worker-missions/batch-report`), avec durcissement strict anti-traversée (refus `.`, `..`, `%`, `;`, `//`, espaces, `\`, `?`, `#`, non-ASCII).
3. **Normalisation SHA-256 sur `egress/{browser-evaluate,c12-evaluate}` (`src/egress/browser_profile.rs`, `src/egress.rs`)** :
   - Ajout de `parse_aifm_sha256_digest` (câblé par désérialisation serde sur `pinned_ca_sha256`, `presented_ca_sha256` et `resolution_digest`) acceptant à la fois `sha256:<64 hex minuscules>` (`ovpt-aifm` / `worker-missions.v2`) et `<64 hex minuscules>` (`DigestV1`), normalisés octet pour octet vers `DigestV1` (rejet `400 INVALID_REQUEST` sur majuscules, double préfixe, préfixe inconnu ou longueur invalide ; `broker_proxy_v1` `src/egress/ids.rs` conservé strictement à `<64 hex>`).
4. **Documentation & exemple synchronisés EN/FR** :
   - [`docs/aifm-integration.md`](docs/aifm-integration.md), [`docs/aifm-integration.fr.md`](docs/aifm-integration.fr.md), [`docs/examples/aifm-config.example.json`](docs/examples/aifm-config.example.json) (validé directement par test via `AifmConfigV1::validate()`), [`docs/engineering/AIFM_031_HANDOFF.md`](docs/engineering/AIFM_031_HANDOFF.md), [`docs/engineering/WORK_TRACKING.md`](docs/engineering/WORK_TRACKING.md).

### Preuves vérifiées (`2026-12-08` sur `main@4bd4978f` & `agentsandbox-control:4bd4978f-arm64`)
| Contrôle | Commande / banc exécuté | Statut | Résultat exact |
|---|---|---|---|
| Formatage & Clippy strict (toutes cibles, défaut & `--no-default-features`) | `cargo fmt --all -- --check` + `cargo clippy --locked --offline --all-targets -- -D warnings` (défaut & `--no-default-features`) | **PASS** | `0 warning`, `0 error` |
| Tests unitaires & 8 suites d'intégration Rust | `runtime::kubernetes::{runtime_class,job}` (`11`), `aifm_023_integration` (`33`), `audit_wave_adversarial_resilience` (`17`), `guard_v1_integration` (`36`), `mandate_lot2_approval_killswitch` (`7`), `mandate_lot3_cloud_warmpool_egress` (`15`), `mandate_lot4_hector_local_pro` (`13`), `persistent_session_unleash_e2e` (`2` + `1` Docker ignoré hors flag), `release_workflow_guard` (`19`) | **PASS** | `142 passed; 0 failed` (`+ 11/11` unitaires k8s) |
| Build OCI Linux ARM64 depuis `main@4bd4978f` | `docker build --platform linux/arm64 -f images/control.Dockerfile -t agentsandbox-control:4bd4978f-arm64 -t agentsandbox-control:local .` | **PASS** | `sha256:59c3da0b628cf000f1dc24ab790ad3021e3e9f8aa06e9e82e4d2814fb278b0c2` (`278MB`) |
| Banc live croisé `ovpt-aifm` Wave 4C (`--network none`, `ovpt-aifm` en lecture seule) | `test_aifm032_live_aiguard_e2f278be.py` contre `agentsandbox-control:4bd4978f-arm64` + `PG 17` (`FORCE RLS`) + cold restart `docker rm -f` | **PASS** | **`10/10 PASS — 0 skip`** (`3/3` C12→C21 + `5/5` Lot 3/resume/quota/kill-switch + `2/2` cold restart) |
| Banc live croisé `ovpt-aifm` `AIFM-031` (`--network none`, `ovpt-aifm` en lecture seule) | `test_aifm031_real_aiguard_bench.py` contre `agentsandbox-control:4bd4978f-arm64` (Mode 2+3 mTLS + Mode 1 Standalone) + `PG 17` + cold restart `docker rm -f` | **PASS** | **`8/8 PASS — 0 skip`** (`6/6` unifié + `2/2` cold restart SQLite) |
| Banc live triple-pile (`--network none`, `ovpt-aifm` en lecture seule) | `test_aifm031_triple_stack_live.py` contre `agentsandbox-control:4bd4978f-arm64` + vrais binaires `Unleash@ea71f553` + `NATS 2.10` mTLS SPIFFE + `PG 17` + `AIFM C12/C14/C15` | **PASS** | **`5/5 PASS — 0 skip`** |
| Sonde live dédiée `4bd4978f` sur conteneur mTLS (`--network none`) | Profils K8s `worker-v2` / `worker-v2-j05` / `worker-v2-web` + fail-closed `runc` (`503 SANDBOX_NOT_QUALIFIED`, `0 Job`) + 4 contournements `NetworkPolicy` wildcard live (`batch.kubernetes.io/job-name: Exists`, `namespaceSelector: {} + podSelector`, `kubernetes.io/metadata.name: Exists`, NAT64 `64:ff9b::/96`) + audience API K8s FQDN à point final + `10/10` canaux `C12ChannelV1` + refus traversée `../admin` & `%2e%2e` + normalisation verbatim `sha256:<64hex>` / `<64hex>` + refus `400` digests malformés | **PASS** | **`6/6 PASS`** (tous conteneurs/volumes temporaires nettoyés ; piles live `ovtp-ops`/`ai-guard-live` intactes) |

### Restantes / Limites ouvertes
- Contrôleur cluster-side de pré-alimentation automatique des Pods vierges Warm-Pool et qualification Kubernetes/CNI complète (`G11` / `G05` avec `RuntimeClass` `gVisor`/`Kata` réel sur cluster cible) : restent ouverts.

---

## 7. CI Linux `x86_64` (`4f2a8b76`) & Déploiement Kubernetes Docker Desktop (`2026-12-09`)

- **Date / heure ISO-8601** : `2026-12-09T02:16:00+01:00` → `2026-12-09T02:56:00+01:00`
- **Branches alignées & poussées (`origin/dev` & `origin/main`)** : `4f2a8b76c08307890ae7d32fb16f62d7122a7a89` (suivi du présent commit documentaire ; version maintenue à `0.0.1`, `0` tag créé)

### 7.1 Correctifs CI Linux `x86_64` et digests vérifiés
1. **Synchronisation build-context (`images/unleash-guard-runner/{Cargo.toml,src/main.rs}`)** : alignement de `.github/workflows/build-context.yaml`, `src/operations/source_snapshot/capture.rs` (`Scope::selects_file` + `Scope::selects_directory`) et `src/operations/source_snapshot/tests.rs` (64/64 PASS) sans modifier `.dockerignore` (`aa0c8469...`).
2. **Correctif `dependency-audit` (`RUSTSEC-2026-0649`)** : mise à jour chirurgicale dans `Cargo.lock` de `serde_json 1.0.154 → 1.0.157` et `serde`/`serde_core`/`serde_derive` `1.0.229 → 1.0.230`.
3. **Preuves CI GitHub Actions (`main@4f2a8b76`)** :
   - `build-context.yaml` (run `48205497524`) : **PASS 100 %** (`context (docker)` 13m04s PASS, `context (podman)` 22m56s PASS, `compare the two engines` 9s PASS, `1067/1067` fichiers vérifiés) :
     - **Docker `28.0.4` Linux `x86_64`** : `control_image_id=sha256:04f980cfdd61d75dad46e444240c6c55e598ec4f1e525d2d5b9b4dbc79eca9fe`, `worker_image_id=sha256:6f3a0f47827dc6c8c2fba57ef5d80a96a7a4dcc489976a3ae3db42c1522057e0`.
     - **Podman rootless `3.4.4` Linux `x86_64`** : `control_image_id=sha256:7e50cb713220774ed942b87d80a5fe934f60fda2096c9a2a2d502c4a73f1a9ee`, `worker_image_id=sha256:139e3bd6ec2423405f22def9e4a9b6570a3ec24e9730b43c785a35a25cd80cd4`.
   - `ci.yaml` (run `48205496424`) : `dependency-audit` **PASS**, `frontend-check` **PASS**, `rust-check` validé localement (`cargo fmt`, `clippy -D warnings` défaut + `--no-default-features`, `source_snapshot` 64/64, `release_workflow_guard` 19/19) et en cours de finalisation CI.

### 7.2 Déploiement & Recette E2E Kubernetes Docker Desktop (`v1.36.4`, 4 nœuds `Ready`)
- **Recette multi-tenant officielle (`deploy/kubernetes/docker-desktop/`)** :
  - `ai-guard-csi-hostpath` (`hostpath.csi.k8s.io`) `1/1 Ready`, `StorageClass ai-guard-rwop` (`ReadWriteOncePod` vérifié), `ai-guard-control` (`ResourceQuota pods=0` vérifié), `ai-guard-tenant-a` et `ai-guard-tenant-b` (PSA `restricted v1.36`, `NetworkPolicy ai-guard-default-deny`, RBAC isolé), `agentsandbox kubernetes doctor` **PASS** sur les deux tenants.
- **Plan de contrôle complet (`namespace ai-guard-stack`, Pod Security Standard `restricted v1.36`)** :
  - Images importées localement dans `containerd` des 3 nœuds workers (`agentsandbox-control:4bd4978f-arm64`, `agentsandbox-tls-proxy:nginx-pinned`, `imagePullPolicy: Never`).
  - PVC `ai-guard-installation-data` (`StorageClass ai-guard-rwop`, `ReadWriteOncePod`, `1Gi`) préparé via `agentsandbox setup prepare` (`web_origin=https://127.0.0.1:18445`), CA publique `ovtp-public-ca`, secret Jev monté uniquement dans `gateway` (`/run/secrets/jev.key`, mode `0444` vérifié par `read_projected_compose_secret_in`).
  - 4 déploiements `1/1 Running` (`0` restart) : `gateway` (`JEV_BACKEND=typesafe`, `jev-latest`, `hostAliases: sso.ovpt.test`), `dashboard`, `ingress` (`LoadBalancer 18789`), `tls-proxy` (`LoadBalancer 18445`, TLS 1.2/1.3).
  - Ajout strictement additif et idempotent de `https://127.0.0.1:18445` sur le seul client `ai-guard-web` dans `ovtp-ops` (`verify.py` **10/10 PASS**, 4 realms verts, journalisé dans `ovtp-ops/HANDOFF.md` §5).
  - **Recette E2E live Kubernetes (8/8 PASS)** : UI TLS `https://127.0.0.1:18445/` `200`, `/auth/oidc/cli-profile` `enabled=true`, `/api/v1/human/identity` sans jeton `401`, Mode 2/3 désactivés `404` opaque sans `Allow`, login Web OIDC Authorization Code + PKCE `S256` réel (`admin-ai-guard`, `user-1`, `user-2`, cookie `__Host-aiguard_oidc; Secure`), `admin/configuration` confirmant `engine=jev_typesafe` / `oidc_transport=https_only` / `product_version=0.0.1` / `store_format=15`, `user-1` & `user-2` `403 Forbidden` sur admin, logout + révocation immédiate (`401` post-logout).

---

## 8. Déploiement Homelab K8s DEV & QA (`Talos v1.14.7` / `K8s v1.37.4`, `2026-12-09`)

- **Démarrage → clôture session** : `2026-12-09T15:15:00+01:00` → `2026-12-09T15:53:00+01:00`
- **Autorisation mainteneur** : déploiement **DEV** (`ai-guard.dev.k8s.home.arpa`) puis promotion **QA** (`ai-guard.qa.k8s.home.arpa`) validée par Louis (`go pour lé deploiement dev et qualif`), publication OCI `linux/amd64` sur GHCR, Mode 1 Standalone (`OIDC ovtp-ops` + `Jev Réel`) + surfaces Mode 2 AIFM / Mode 3 GuardPort v1.1 préparées.
- **Pré-vérification CI `ci.yaml`** (`48205496424` sur `main@4f2a8b76`) : **100 % PASS** (`dependency-audit`, `rust-check`, `frontend-check`).
- **Image OCI `linux/amd64` immuable publiée et exécutée en DEV & QA** : `ghcr.io/needdoliprane/ai-guard-control:sha-57ef6bf3bafc@sha256:3a5d470c8d332220cae85e81e54b82ebd3de6bfb313baa788db9fca4b81d2f34` (GitHub Actions run `48321991196`, pull anonyme GHCR vérifié HTTP 200).

### Tableau d'avancement continu (Homelab DEV & QA)

| Étape | Statut | Horodatage | Cible & Preuves |
|---|---|---|---|
| 8.1 Publication image OCI `linux/amd64` sur GHCR | **DONE** | `2026-12-09T15:39:00+01:00` | Workflow `.github/workflows/publish-oci-control.yaml` (`57ef6bf3`), run `48321991196` **PASS** sur `ubuntu-24.04` ; `ghcr.io/needdoliprane/ai-guard-control:sha-57ef6bf3bafc@sha256:3a5d470c8d332220cae85e81e54b82ebd3de6bfb313baa788db9fca4b81d2f34` pullable anonymement (`HTTP 200` tag + digest, vérifié sur `dev-worker-02`). |
| 8.2 Arbitrage stockage `control_fs` & manifests Kustomize `deploy/kubernetes/homelab/` | **DONE** | `2026-12-09T15:46:38+01:00` | Sonde réelle : `src/control_fs.rs` refuse volontairement NFS (`0x6969`, `truenas-nfs-{dev,qa}`) et `v0.0.1` refuse MySQL owned + OIDC (`owned_mysql_oidc_unavailable`). Option A retenue sans affaiblir `control_fs.rs` : `emptyDir` local Talos XFS (`512Mi`) + `initContainers` `mkprivate` & `setup-prepare` (`subPath: private` `0700 1000:1000`, `Secret/ai-guard-setup-manifest` non monté dans `gateway`). Audit manifests **PASS** (zéro secret, zéro chemin hôte, PSA `restricted`, zéro `:latest`), `kubectl --context dev\|qa apply --dry-run=server` **PASS** (dont `qa-immutable-images`). |
| 8.3 Déploiement & E2E complet sur K8s DEV (`ai-guard.dev.k8s.home.arpa`) | **DONE** | `2026-12-09T15:49:47+01:00` | **100 % PASS** (TLS strict `homelab-dev-ca.crt` via `192.168.1.215`) : 3/3 Deployments `1/1 Ready`, `0` restart, digest `@sha256:3a5d470c...` sur les 3 Pods + 2 initContainers ; `Certificate` `ai-guard-dashboard-tls` & `ai-guard-mtls-server` `Ready=True` (`homelab-ca`) ; `Service/gateway-mtls:8443` & `NetworkPolicy/ai-guard-interconnect-mtls` ; `GET /` `200` + en-têtes sécurité ; `/api/v1/human/identity` sans jeton `401` ; Mode 2/3 désactivés `404` opaque sans `Allow` ; OIDC Auth Code + PKCE `S256` réel (`sso.dev.k8s.home.arpa`, `__Host-aiguard_oidc; Secure`) : `admin-ai-guard` (`administration`+`personal`, `engine=jev_typesafe`, `oidc_transport=https_only`, `product_version=0.0.1`, `store_format=15`, `3` identités), `user-1`/`user-2` (`personal` seul, `403` admin), logout + `401` post-logout. |
| 8.4 Promotion par digest `@sha256:...` & E2E complet sur K8s QA (`ai-guard.qa.k8s.home.arpa`) | **DONE** | `2026-12-09T15:51:45+01:00` | **100 % PASS** (TLS strict `homelab-qa-ca.crt` via `192.168.1.230`) : 3/3 Deployments `1/1 Ready`, `0` restart, même digest exact `@sha256:3a5d470c...` sur tous les Pods/initContainers ; 2 Certificates `Ready=True` ; secrets/CA/Keycloak QA strictement indépendants de DEV ; même suite E2E OIDC PKCE `S256` + RBAC + Mode 2/3 `404` + logout **100 % PASS** ; **isolation cryptographique DEV ≠ QA prouvée** (jeton `admin-ai-guard` DEV `200` sur DEV rejeté **`401`** par QA) ; non-régression Docker local `ovtp-ops` (`verify.py`) **10/10 PASS**. |
| 8.5 Clôture documentaire & vérification non-régression | **DONE** | `2026-12-09T15:53:00+01:00` | `HANDOFF.md`, `docs/engineering/AIFM_031_HANDOFF.md` et `deploy/kubernetes/homelab/README.md` mis à jour ; contrôle zéro secret / zéro chemin hôte / `0` tag Git / `Cargo.toml` `0.0.1` ; alignement fast-forward `dev`, `main` et `feat/neon-stack-persistent-unleash` et push `origin dev main`. |

### Limite ouverte explicite (persistance stockage K8s DEV & QA)
- En **Option A**, DEV et QA exécutent `/data/installation` sur un **`emptyDir` local Talos XFS (`512Mi`, `0` PVC)** : les bases SQLite (`audit.sqlite`, `authentication.sqlite`) sont **éphémères** (effacées à la recréation du Pod ou au redémarrage de nœud ; aucune remise en service depuis une copie NFS). Cette frontière découle du refus volontaire de NFS (`0x6969`) par `src/control_fs.rs` et de `owned_mysql_oidc_unavailable` en `v0.0.1`.
- Deux trajectoires propres vers la persistance durable restent ouvertes : (1) une `StorageClass` bloc `ext4`/`xfs` (ex. CSI iSCSI TrueNAS, soumise à validation plateforme de Louis), ou (2) le lot Rust `MySQL owned + OIDC` (en conservant `emptyDir` `subPath: private` pour les fichiers de contrôle locaux).
