# Fiche de remise Lot 1 (`AIFM-031`) — Socle unifié `ai-guard` pour le premier banc réel sans mocks

**Date** : 9 décembre 2026 (mise à jour `main@4f2a8b76`, digests OCI Linux `x86_64` CI & recette Kubernetes Docker Desktop)  
**Destinataires** : Équipes `ovpt-aifm` (`AIFM-031`, `AIFM-032`), `Unleash` (`ADR-25` / `worker-missions.v2`) et coordination d'intégration  
**Autorité** : [ADR — Socle d'exécution universel AI-Guard + Unleash](ADR_UNIVERSAL_EXECUTION_V2.md) · [Décision du 6 décembre 2026](DECISIONS.md#6-décembre-2026--socle-dexécution-universel-ai-guard--unleash-aifm-hector-b2cb2b-et-local-pro)  
**Références externes co-ancrées** :
- `ovpt-aifm@0a2d7c5c2e3a27ddb61e09cd7e02cf1b5084f5b4` (`docs/adr/0011-socle-execution-ai-guard-unleash.md`, `docs/specs/worker-execution-v2.md`, `AIFM-031`, `AIFM-032`)
- `ovpt-hector@b7c015d1a374c9384c84b14ff68029e38408a42e` (`docs/adr/0007-hector-front-b2c-sur-aifm.md`)
- `Unleash@ea71f5531bbbba56dbd8bbb09aad6e123d1c8625` (`.claude/architecture/adr/ADR-25-universal-aifm-hector-execution.md`, `.claude/specs/worker-missions-v2.md`)

> **Statut honnête** : Version produit `v0.0.1` (aucun tag de release créé). Cette fiche livre la remise technique du **socle unifié `agentsandbox`** promu et poussé sur `origin/dev` et `origin/main` (`4f2a8b76c08307890ae7d32fb16f62d7122a7a89`, intégrant le code applicatif `4bd4978f` + la synchronisation d'allowlist build-context `unleash-guard-runner` et le correctif `serde_json 1.0.157` / `RUSTSEC-2026-0649`), qualifié en live sans mocks contre `ovpt-aifm` (`PG 17`, `C12/C14/C15/C21`, `NATS 2.10` mTLS et vrais binaires `Unleash@ea71f553`) sur image Linux ARM64, et compilé sur runners GitHub Actions Linux `x86_64` (Docker `28.0.4` et Podman rootless `3.4.4`, run `48205497524` **PASS**). Elle ne constitue **pas** une déclaration « production-ready » : les bancs `ovpt-aifm` Docker `--network none` utilisent une frontière API Kubernetes TLS épinglée simulée ; la qualification Kubernetes/CNI complète (`G11` avec `gVisor`/`Kata` et sonde CNI sur `worker-v2*`) et le contrôleur cluster-side de pré-alimentation Warm-Pool restent ouverts ([WORK_TRACKING.md](WORK_TRACKING.md)).

---

## 1. Empreintes de livraison Lot 1 (fusion `main` & image Linux ARM64)

| Artefact | Valeur |
|---|---|
| Version produit `Cargo.toml` | `0.0.1` (`v0.0.1`, aucun tag créé par ce lot) |
| Binaire unique livré | `agentsandbox` (Rust ; Apache-2.0 ; Mode 1 Standalone intact sans `--aifm-config` ni `--guard-v1-config` ni `local-pro`) |
| Commit code promu et poussé sur `origin/dev` et `origin/main` | `4f2a8b76c08307890ae7d32fb16f62d7122a7a89` (code `4bd4978f` + correctifs CI `build-context` & `serde_json 1.0.157` / `RUSTSEC-2026-0649`) |
| Digest image OCI Linux ARM64 (`agentsandbox-control:4bd4978f-arm64`, `images/control.Dockerfile`) | `sha256:59c3da0b628cf000f1dc24ab790ad3021e3e9f8aa06e9e82e4d2814fb278b0c2` |
| Digest image OCI Linux `x86_64` — Docker `28.0.4` CI (`main@4f2a8b76`, GitHub Actions run `48205497524`, `1067/1067` fichiers vérifiés) | `control_image_id`: `sha256:04f980cfdd61d75dad46e444240c6c55e598ec4f1e525d2d5b9b4dbc79eca9fe` · `worker_image_id`: `sha256:6f3a0f47827dc6c8c2fba57ef5d80a96a7a4dcc489976a3ae3db42c1522057e0` |
| Digest image OCI Linux `x86_64` — Podman rootless `3.4.4` CI (`main@4f2a8b76`, GitHub Actions run `48205497524`, `compare the two engines` PASS) | `control_image_id`: `sha256:7e50cb713220774ed942b87d80a5fe934f60fda2096c9a2a2d502c4a73f1a9ee` · `worker_image_id`: `sha256:139e3bd6ec2423405f22def9e4a9b6570a3ec24e9730b43c785a35a25cd80cd4` |
| Image OCI `linux/amd64` publiée sur GHCR & déployée en K8s Homelab DEV/QA (GitHub Actions run `48321991196`, `2026-12-09`) | `ghcr.io/needdoliprane/ai-guard-control:sha-57ef6bf3bafc@sha256:3a5d470c8d332220cae85e81e54b82ebd3de6bfb313baa788db9fca4b81d2f34` — live en **DEV** (`https://ai-guard.dev.k8s.home.arpa`) et promue par digest identique en **QA** (`https://ai-guard.qa.k8s.home.arpa`), Mode 1 OIDC + Jev Réel **100 % E2E PASS** (isolation DEV ≠ QA prouvée `401`), surface interne prête pour interconnexion `ovpt-aifm`/`unleash` : `gateway-mtls.ai-guard.svc.cluster.local:8443` + `Certificate/ai-guard-mtls-server` (`homelab-ca`) + `NetworkPolicy/ai-guard-interconnect-mtls` (stockage éphémère pod-local Talos XFS `emptyDir` en attente d'une `StorageClass` bloc ou du lot `MySQL owned + OIDC`). |
| Surfaces intégrées et promues sur `main@4bd4978f` | **Exposées au runtime HTTP/CLI** : Mode 1 Standalone (`owned_sources`, `broker serve` `owned_execution` + `providers_file` + `managed_clients` + `broker_proxy_v1`, `persistent-session`), Mode 2 AIFM (`src/aifm/`, `src/api/aifm.rs`, **6 profils K8s canoniques** `j05` / `readiness-probe` / `bootstrap-abc-v1` + `worker-v2` / `worker-v2-j05` / `worker-v2-web` montant le jeton court projeté `/run/aifm/identity/token` et le Secret mTLS fermé `/run/aifm/mtls/{tls.crt,tls.key,ca.crt}` dans le conteneur `worker` sous `gVisor`/`Kata` + `NetworkPolicy` par défaut `deny-all` / C12 fermée, `suspend-for-approval`/`resume` avec manifeste K8s `JobResumeContextV1` sans secret sur Pod 2 et auto-cleanup sur `pod_uid_reused_across_resume`, garde quota M0, routes Lot 3 `warm-pool/*` adossées à `aifm_warm_pool.sqlite` et `egress/{browser-evaluate,c12-evaluate}` avec les **10 canaux `C12ChannelV1`** incluant `tool_proxy_execute`, `shard_context`, `item_commit`, `batch_report` et normalisation canonique `sha256:<64hex>` / `<64hex>`), Mode 3 GuardPort v1/v1.1 (`src/guard_v1/`, `src/api/guard_v1.rs`, `src/guard_v1/approval.rs`, `src/guard_v1/kill_switch.rs` avec réhydratation SQLite au redémarrage à froid, callback live vers `AifmService`/warm-pool et canal push `subscribe()`), Egress Control Plane (`src/api/egress_policy.rs` + routes broker owned `/api/v1/owned/brokers/workers/{id}/egress-*` câblées au kill-switch), Confinement local `Hector Local Pro` (`agentsandbox local-pro {validate,plan,run}`), Multi-tenancy (`src/tenancy.rs`). *(Notes honnêtes : la boucle contrôleur cluster-side de pré-alimentation automatique des Pods vierges K8s, la qualification cluster/CNI réelle `G11` et le build Linux `x86_64` restent ouverts.)* |

### 1.1 Profils Kubernetes `worker-v2`, canaux `C12ChannelV1` et normalisation des digests

| Contrat | Spécification exacte (sans alias non documenté) |
|---|---|
| **Profils K8s `worker-missions.v2`** (`src/runtime/kubernetes/job.rs`) | **`worker-v2`** (`2 CPU / 2048 MiB / 4096 MiB / 600 s`, `egress-mode=c12-only`), **`worker-v2-j05`** (`2 CPU / 4096 MiB / 10240 MiB / 300 s`, `egress-mode=c12-only`), **`worker-v2-web`** (`2 CPU / 4096 MiB / 4096 MiB / 600 s`, `egress-mode=c12-and-web-permits`). Prérequis fail-closed (`503 SANDBOX_NOT_QUALIFIED`, 0 Job) : `RuntimeClass` `gVisor`/`Kata` allowlistée (`runsc`, `gvisor`, `kata`, `kata-qemu`, `kata-clh`, `kata-fc`, `kata-dragonball`, `kata-stratovirt`, `kata-remote` ; `runc` refusé), `NetworkPolicy` `Egress` `deny-all` ou C12 fermée sans règle wildcard, et `kubernetes.worker_mtls_secret_name` configuré. Monte en lecture seule (`0400`) dans le conteneur principal `worker` (zéro `initContainer` bootstrap, `automountServiceAccountToken=false`, zéro secret LLM/OAuth) : jeton court projeté (`/run/aifm/identity/token`, `AIGUARD_BEARER_TOKEN_PATH`) + Secret mTLS fermé (`tls.crt`, `tls.key`, `ca.crt` seuls sous `/run/aifm/mtls`, `optional: false`). Préserve strictement `j05`, `readiness-probe` et `bootstrap-abc-v1` inchangés (`AIFM-023`). |
| **Canaux mTLS `C12ChannelV1`** (`src/egress/browser_profile.rs`) | 10 canaux fermés alignés 1:1 sur `worker-missions-v2.openapi.yaml` + `ADR 0012` : `bootstrap` (`/fetch`), `llm_relay_c14` (`/llm-relay`), `artifacts_c07` (`/artifacts`), `events` (`/events`), `checkpoint` (`/checkpoint`), `resume_context` (`/resume-context`), `tool_proxy_execute` (`/tool-proxy/execute`), `shard_context` (`/shard-context`), `item_commit` (`/item-commit`), `batch_report` (`/batch-report`), avec contrôle strict de préfixe et refus des traversées (`..`, `.`, `%2e`, `%2f`, `%5c`, `\`, `?`, `#`). |
| **Normalisation SHA-256 sur `egress/{browser-evaluate,c12-evaluate}`** | `pinned_ca_sha256`, `presented_ca_sha256` et `resolution_digest` acceptent désormais à la fois le format canonique `ovpt-aifm` (`sha256:<64 hex minuscules>`) et le format `DigestV1` (`<64 hex minuscules>`), normalisés octet pour octet vers `DigestV1` (rejet fail-closed `400 INVALID_REQUEST` sur majuscules, double préfixe, préfixe inconnu ou longueur invalide). Le protocole broker interne `broker_proxy_v1` (`src/egress/ids.rs`) conserve son format strict `<64 hex minuscules>`. |

---

## 2. Origines HTTPS privées de recette et surfaces exposées

Le binaire `agentsandbox gateway` accepte simultanément `--aifm-config`, `--guard-v1-config` et la terminaison native `tokio-rustls` TLS 1.2+/1.3 + mTLS strict (`--tls-cert`, `--tls-key`, `--mtls-ca-cert`), avec fusion des secrets dans `Redactor` avant ouverture des stores (`SEC-02`, `src/main.rs`).

| Surface | Origine privée de recette | Routes exactes | Authentification & transport |
|---|---|---|---|
| **GuardPort v1 / v1.1 (Mode 3)** | `https://127.0.0.1:8443` (défaut `GUARDPORT_PORT=8443`, `GUARDPORT_TLS=1`) | `GET /v1/health`, `GET /v1/capabilities`, `POST /v1/evaluate`, `POST /v1/revocations`, `GET /v1/revocations/{revocation_id}`, `GET /v1/policy/summary`, `GET /v1/audit/{audit_ref}` (+ préfixe optionnel `--guard-v1-prefix`) | TLS 1.2+/1.3 + mTLS strict (`WebPkiClientVerifier` + `mtls_allowed_identities`) + Bearer (`Runner` / `Viewer`) + signature JCS RFC 8785 / HMAC-SHA256. En-têtes : `x-unleash-guard-contract: unleash.guard.v1.1`, `x-unleash-request-id`, `x-unleash-timeout-ms`. |
| **Mode 2 — Contrôle AIFM** | `https://127.0.0.1:8443/api/v1/installations/{installation_id}/*` (mode unifié TLS/mTLS) ou `http://127.0.0.1:8787/api/v1/installations/{installation_id}/*` (`make native-local-aifm`) | 18 routes : `PUT/GET /policy-revisions/{revision}`, `POST /policy-activations`, `GET /policy-activations/{operation_id}`, `GET /policy-observation`, `POST /mission-operations`, `GET /mission-operations/{operation_id}`, `GET /missions/{mission_id}/admission`, `POST /mission-operations/{operation_id}/suspend-for-approval`, `POST /mission-operations/{operation_id}/resume`, `POST /mission-operations/{operation_id}/cancel`, `POST /mission-operations/{operation_id}/remove`, `GET /warm-pool/status`, `POST /warm-pool/virgin-pods`, `POST /warm-pool/claim`, `POST /warm-pool/pods/{pod_uid}/terminate`, `POST /egress/browser-evaluate`, `POST /egress/c12-evaluate` | Credentials machine par fichier `0600` (`read`, `policy_admin`, `mission_operator`) liés au couple `(tenant_id, installation_id)` ; aucune query string acceptée (`400`) ; store SQLite compagnon `<state_dir>/aifm_control.sqlite` (+ `<state_dir>/aifm_warm_pool.sqlite` si `warm_pool` configuré) isolé de Store15/16 ; libération immédiate de Pod 1 + quota sur `SUSPENDED_FOR_APPROVAL`, nouvel `Pod UID` + contexte `JobResumeContextV1` (`AIGUARD_EXECUTION_MODE=resume`, sans secret) sur `resume`, kill-switch bidirectionnel + callback live câblés à `src/guard_v1/kill_switch.rs`. |
| **Egress Control Plane** | `https://127.0.0.1:8443/api/v1/owned/brokers/*` & `/api/v1/egress/policies/*` | En mode production `owned_sources` (`--human-sources-manifest`) : routes broker owned `/api/v1/owned/brokers/workers/{id}/egress-{channel-openings,connect-permits,decisions,observations,renewals}` (câblées au `KillSwitchCoordinator`) + administration politique nominative `POST /api/v1/egress/policies/{inspect,replace,revoke}` (`src/api/egress_policy.rs`). *(Note : les routes historiques `RunnerIdentity` `/api/v1/egress/{channel-openings,connect-permits,decisions,observations,renewals}` restent intentionnellement fermées en `503 identity_unavailable` sous `owned_sources`.)* | Décisions durables commises dans l'audit du tenant avant réponse (`503` fail-closed si audit indisponible) ; administration par identité humaine nominative (`ApproveEgress`). |
| **Mode 1 — Standalone (baseline)** | `http://127.0.0.1:8787` (gateway) · `http://127.0.0.1:4000` (dashboard) | `/healthz`, `/api/v1/status`, `/api/v1/human/*`, `/auth/oidc/*`, `/api/v1/owned/brokers/*` | Sans `--aifm-config` ni `--guard-v1-config`, `/api/v1/installations/*` et `/v1/*` renvoient `404` uniforme sans en-tête `Allow`. |

---

## 3. Commandes de démarrage exactes (CLI unifié et `Makefile`)

### 3.1 Démarrage unifié CLI (Mode 1 + Mode 2 AIFM + Mode 3 GuardPort v1.1 en HTTPS mTLS sur `127.0.0.1:8443`)

Initialiser d'abord un store SQLite natif (`owned_sources`, Store15) dans un répertoire privé `0700` hors dépôt (`$BENCH_DIR`, par exemple `/var/lib/ai-guard/bench-aifm-031` ou `$HOME/.ai-guard-dev/bench-aifm-031`) :

```sh
umask 077
# Ne PAS pré-créer "$BENCH_DIR/native" : initialize-native exige une destination neuve.
mkdir -m 0700 -p "$BENCH_DIR"/{state,secrets,pki,k8s}

agentsandbox human-sources initialize-native \
  --output-dir "$BENCH_DIR/native" \
  --tenant-id "$TENANT_ID" \
  --initial-operator-name "Bench Operator" \
  --initial-operator-organization "OVPT Bench" \
  --initial-operator-capabilities "read-metadata,read-content,export,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,approve-launch,read-memberships,read-configuration,launch-session,send-session-message,approve-egress,stop-session,settle-execution"
```

Démarrer ensuite le gateway unifié exposant simultanément Mode 2 (`/api/v1/installations/{installation_id}/*`), Mode 3 GuardPort v1/v1.1 (`/v1/*`) et l'Egress Control Plane (`/api/v1/owned/brokers/workers/{id}/egress-*` et `/api/v1/egress/policies/*`) sur `https://127.0.0.1:8443` en TLS 1.3 + mTLS strict :

```sh
agentsandbox gateway \
  --listen 127.0.0.1:8443 \
  --tenants-file "$BENCH_DIR/native/tenants.json" \
  --human-sources-manifest "$BENCH_DIR/native/closure/manifest.json" \
  --human-control-config-revision 1 \
  --policy "$BENCH_DIR/policy.json" \
  --jev-backend rust-rules \
  --aifm-config "$BENCH_DIR/aifm-config.json" \
  --guard-v1-config "$BENCH_DIR/guard-v1.json" \
  --tls-cert "$BENCH_DIR/pki/server.crt" \
  --tls-key "$BENCH_DIR/pki/server.key" \
  --mtls-ca-cert "$BENCH_DIR/pki/ca.crt"
```

*(Pour activer le juge Jev TypeSafe réel à la place de `rust-rules`, remplacer `--jev-backend rust-rules` par `--jev-backend typesafe` avec la référence de clé Bearer conforme au contrat Jev et `jev_max_timeout_ms <= 4500` dans `guard-v1.json`.)*

Vérifications rapides en mTLS après démarrage (jetons Bearer passés par `stdin` via `curl -K -`, jamais en `argv`) :

```sh
# 1. Santé GuardPort v1.1 (mTLS + Bearer Runner via stdin)
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$BENCH_DIR/secrets/runner.token")" \
  | curl -sS -K - --cacert "$BENCH_DIR/pki/ca.crt" \
    --cert "$BENCH_DIR/pki/client.crt" --key "$BENCH_DIR/pki/client.key" \
    -H "x-unleash-guard-contract: unleash.guard.v1.1" \
    https://127.0.0.1:8443/v1/health

# 2. Observation live de la politique Mode 2 AIFM (mTLS + Bearer aifm-read via stdin)
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$BENCH_DIR/secrets/aifm-read.token")" \
  | curl -sS -K - --cacert "$BENCH_DIR/pki/ca.crt" \
    --cert "$BENCH_DIR/pki/client.crt" --key "$BENCH_DIR/pki/client.key" \
    "https://127.0.0.1:8443/api/v1/installations/$AIFM_INSTALLATION_ID/policy-observation"
```

### 3.2 Cibles `Makefile` de recette locale rapide

Le `Makefile` racine délègue exclusivement aux binaires Rust (`agentsandbox`, `ai-guard-diagnose`), à `kubectl` et à Compose, avec matériel privé sous `$AIGUARD_CONFIG` (défaut `$HOME/.ai-guard-dev`, mode `0700`) :

| Cible `Makefile` | Usage sur le banc local | Arrêt propre |
|---|---|---|
| `make native-local-guardport` | Démarre Mode 3 GuardPort v1/v1.1 + PKI TLS 1.3 / mTLS sur `https://127.0.0.1:8443` (`GUARDPORT_PORT=8443`, `GUARDPORT_TLS=1`) | `make down-native-local-guardport` |
| `make k8s-local-up` | Provisionne la recette Kubernetes locale multi-tenant (CSI + RWOP + autorités K8s + `agentsandbox kubernetes doctor`) | `make down-k8s-local` |
| `make native-local-aifm` | Démarre Mode 2 AIFM (`/api/v1/installations/{id}/*` sur `127.0.0.1:8787`) + dashboard (`127.0.0.1:4000`), couplé au cluster K8s si `k8s-local-up` a été exécuté | `make down-native-local-aifm` |
| `make native-local-sqlite` | Baseline Mode 1 Standalone (SQLite Store15 + dashboard 2026, zéro dépendance AIFM/K8s) | `make down-native-local-sqlite` |
| `make status` / `make verify-audit` | Contrôle d'état multi-environnements et vérification cryptographique de la chaîne SQLite | — |

---

## 4. Matériel mTLS, jetons et CA requis (`0600` strict, hors dépôt Git)

Tous les fichiers ci-dessous doivent résider dans un répertoire privé `0700` hors dépôt Git (permissions fichiers **`0600`** ; jamais de secret inline dans `aifm-config.json` ni `guard-v1.json`, jamais de clé API LLM ni de token OAuth utilisateur dans l'environnement ou le système de fichiers d'un worker) :

| Catégorie | Chemin relatif sous `$BENCH_DIR` | Mode | Rôle / contrainte |
|---|---|---|---|
| **PKI TLS 1.3 / mTLS** | `pki/ca.crt`, `pki/ca.key` | `0600` | CA privée du banc (`basicConstraints=CA:TRUE,pathlen:0`) ; `ca.key` ne quitte jamais le contrôle. |
| **Certificat serveur** | `pki/server.crt`, `pki/server.key` | `0600` | `extendedKeyUsage=serverAuth`, `subjectAltName=DNS:localhost,IP:127.0.0.1` (ou hôte privé du banc). |
| **Certificat client mTLS** | `pki/client.crt`, `pki/client.key` | `0600` | `extendedKeyUsage=clientAuth`, SAN DNS/URI ou CN déclaré dans `mtls_allowed_identities` de `guard-v1.json`. |
| **Config & secrets GuardPort** | `guard-v1.json`, `secrets/hmac.key`, `secrets/runner.token`, `secrets/viewer.token` | `0600` | Schéma fermé `GuardV1Config` ; `hmac.key` partagé avec `unleash-guard-adapter` pour signature RFC 8785 JCS + HMAC-SHA256. |
| **Config & secrets Mode 2 AIFM** | `aifm-config.json`, `policy.json`, `state/aifm_control.sqlite`, `secrets/aifm-read.token`, `secrets/aifm-policy-admin.token`, `secrets/aifm-mission-operator.token` | `0600` | Schéma fermé `ai-guard.aifm-config.v1` ([exemple public](../examples/aifm-config.example.json)) ; credentials machine strictement chargés via `token_file`. |
| **Autorité Kubernetes Mode 2** | `k8s/authority.json`, `k8s/ca.pem`, `k8s/api.token` | `0600` | `authority.json` épinglé par `trust_sha256` (empreinte SHA-256 de `k8s/ca.pem`) ; jeton ServiceAccount dédié au contrôle (jamais monté dans les workers). |
| **Sources humaines `owned_sources`** | `native/tenants.json`, `native/closure/manifest.json`, `native/closure/initial-operator/credential` | `0600` | Store15/16 SQLite natif initialisé par `agentsandbox human-sources initialize-native`. |

---

## 5. Les 5 oracles d'acceptation croisée sans mocks (`AIFM-031` / `AIFM-032`)

Bancs réels exécutés le **8 décembre 2026** dans un espace réseau Docker Linux ARM64 air-gappé (`--network none`, **0 skip**, dépôt `ovpt-aifm` consommé strictement en lecture seule) contre l'image `agentsandbox-control:4bd4978f-arm64` (`sha256:59c3da0b628cf000f1dc24ab790ad3021e3e9f8aa06e9e82e4d2814fb278b0c2`), `PostgreSQL 17` (`FORCE RLS`), `NATS JetStream 2.10` mTLS (`spiffe://aifm.internal/c12`), vrai serveur `AIFM C12/C14/C15/C21` et vrais binaires `Unleash@ea71f553` (`unleashd`, `unleash`). *Frontière simulée déclarée : l'API Kubernetes est une frontière HTTPS TLS locale épinglée par `trust_sha256` et Bearer ServiceAccount (aucun cluster Kubernetes/CNI réel dans `--network none` ; `G11` reste ouvert sur cluster réel).*

- `test_aifm032_live_aiguard_e2f278be.py` : **10/10 PASS — 0 skip** (`3/3` pont organique C12→C21 PG 17 + `5/5` Lot 3 warm-pool/egress/Pod 2 resume/quota M0/kill-switch push + `2/2` redémarrage à froid SQLite après `docker rm -f`).
- `test_aifm031_real_aiguard_bench.py` : **8/8 PASS — 0 skip** (`6/6` banc unifié Mode 2 + Mode 3 `approval_v1` + Mode 1 Standalone `404` uniforme sans `Allow` + `pod_uid_reused_across_resume` + `2/2` redémarrage à froid SQLite).
- `test_aifm031_triple_stack_live.py` : **5/5 PASS — 0 skip** (`agentsandbox-control:4bd4978f-arm64` + `Unleash@ea71f553` + `NATS 2.10` mTLS + `PG 17` + `AIFM C12/C14/C15`).
- Sonde live dédiée `4bd4978f` sur conteneur mTLS : **6/6 PASS** (`worker-v2`, `worker-v2-j05`, `worker-v2-web` avec jeton projeté + Secret mTLS fermé `0400` + `0 initContainers`, refus fail-closed `503 SANDBOX_NOT_QUALIFIED` / `0 Job` sur `runc`, sur les 4 vecteurs live `NetworkPolicy` wildcard `batch.kubernetes.io/job-name: Exists` / `namespaceSelector: {} + podSelector` / `kubernetes.io/metadata.name: Exists` / NAT64 `64:ff9b::/96` et sur l'audience API K8s FQDN à point final, `10/10` canaux `C12ChannelV1` + refus traversée `../admin` & `%2e%2e`, normalisation verbatim `sha256:<64hex>` / `<64hex>` sur `/egress/{browser-evaluate,c12-evaluate}` et refus `400` sur digests malformés).

| # | Oracle croisé sans mocks | Critère de succès observable | Dépendance / état |
|---|---|---|---|
| **1** | **Exécution nominale `worker-missions.v2` & Worker Zero-Secret (Relais `C14` + Artefact `C07`)** | `ai-guard` admet la mission, observe un `Pod UID` réel vérifié par `ownerReferences` ; le worker `Unleash` exécute la mission via le relais LLM mTLS `AIFM C14` décompté sur le budget `C11` (**zéro clé API LLM et zéro token OAuth** dans l'environnement, la mémoire ou le système de fichiers du Pod) ; le livrable est déposé avec empreinte SHA-256 dans `C07`. | **PASS live sur banc Docker `--network none`** (`test_aifm031_real_aiguard_bench` `test_02`, `test_aifm031_triple_stack_live` `test_01..03,05`, sonde `worker-v2*` sur `4bd4978f`) ; *cluster Kubernetes réel `G11` ouvert* |
| **2** | **Boucle `require_approval` (`GuardPort v1.1 / approval_v1`) → Checkpoint `C12` → Destruction prouvée du Pod 1 (`HREQ-28`)** | `Unleash ActionBroker` interroge `POST /v1/evaluate` (`unleash.guard.v1.1`) ; `ai-guard` renvoie `require_approval` lié au digest canonique de l'action et corrélé à `AIFM C15` ; `Unleash` persiste son checkpoint dans `C12` ; `ai-guard` exécute la transition `SUSPENDED_FOR_APPROVAL`, **arrête et détruit effectivement le Pod 1** (absence confirmée côté Kubernetes) et libère immédiatement les quotas CPU/RAM/worker du tenant. | **PASS live sur banc Docker `--network none`** (`test_aifm031_real_aiguard_bench` `test_03,06`, `test_aifm031_triple_stack_live` `test_04`, `test_aifm032_live_aiguard_e2f278be` `test_03,04` sur `4bd4978f`) ; *cluster Kubernetes réel `G11` ouvert* |
| **3** | **Approbation humaine `C15` → Création Pod 2 (nouvel `Pod UID`) → Exécution unique via Tool Proxy** | Après approbation humaine dans Hector / Console AIFM (`C15`, revalidation courante `C04`, digest canonique inchangé et non expiré), `C12` soumet une nouvelle tentative ; `ai-guard` crée un **Pod 2 éphémère vierge** avec un **nouvel `Pod UID` distinct** ; `Unleash` reprend au checkpoint (`unleash worker resume`) et exécute l'effet approuvé **au plus une fois** via le Tool Proxy `C15`/Hector (zéro token OAuth dans le Pod ; toute perte de réponse tierce bascule explicitement en `UNKNOWN` réconciliable). | **PASS live sur banc Docker `--network none`** (`test_aifm031_real_aiguard_bench` `test_03,06`, `test_aifm032_live_aiguard_e2f278be` `test_03`, `test_aifm031_triple_stack_live` `test_04` sur `4bd4978f` ; rejet & auto-cleanup `pod_uid_reused_across_resume` vérifiés) ; *cluster Kubernetes réel `G11` ouvert* |
| **4** | **Refus egress non autorisé & Kill-switch réel sur révocation** | (a) Toute sortie réseau du worker hors `connect-permits`/politique (y compris tentatives SSRF vers RFC1918/loopback/métadonnées) est bloquée et auditée par `ai-guard` ; (b) une révocation émise pendant la mission (`POST /v1/revocations` et/ou `POST /api/v1/installations/{id}/mission-operations/{op}/cancel`) déclenche un **kill-switch effectif** qui termine le Job/Pod actif et rejette immédiatement tout `connect-permit` egress ou appel `GuardPort` tardif (`SUBJECT_REVOKED`), y compris après redémarrage à froid du gateway. | **PASS live sur banc Docker `--network none`** (`test_aifm032_live_aiguard_e2f278be` `test_02,05` + cold restart `2/2`, `test_aifm031_real_aiguard_bench` `test_04` + cold restart `2/2`, sonde live `10/10` canaux C12 + `sha256:` + 4 contournements `NetworkPolicy` wildcard sur `4bd4978f`) ; *CNI/Kubernetes réel `G05`/`G11` ouvert* |
| **5** | **Non-régression stricte Mode 1 Standalone Apache-2.0** | Sans `--aifm-config` ni `--guard-v1-config` ni `local-pro`, le même binaire `agentsandbox` conserve intactes les bases `owned_sources` (SQLite Store15/16 & MySQL owned 14/15), répond `404` uniforme sans en-tête `Allow` sur `/api/v1/installations/*` et `/v1/*`, et passe la suite autonome hors réseau sans aucune dépendance AIFM, Hector ou Kubernetes. | **PASS live & local** (`test_aifm031_real_aiguard_bench` `test_05` sur `agentsandbox-control:4bd4978f-arm64` + `142/142` tests d'intégration + `11/11` tests unitaires k8s & `clippy -D warnings` défaut / `--no-default-features`) |

---

## 6. Références complémentaires dans `ai-guard`

- Spécification Mode 2 AIFM : [docs/aifm-integration.md](../aifm-integration.md) · [docs/aifm-integration.fr.md](../aifm-integration.fr.md) · [fiche historique AIFM-023](AIFM_023_HANDOFF_RETURN.md)
- Spécification Mode 3 GuardPort v1/v1.1 : [docs/unleash-guard-v1.md](../unleash-guard-v1.md) · [docs/unleash-guard-v1.fr.md](../unleash-guard-v1.fr.md) · [fiche historique GuardPort v1](UNLEASH_GUARD_V1_HANDOFF.md)
- Contrat Egress Control : [docs/engineering/EGRESS_CONTROL.md](EGRESS_CONTROL.md)
- Stratégie de tests et gates : [docs/engineering/TEST_STRATEGY.md](TEST_STRATEGY.md) · [docs/engineering/PRODUCTION_READINESS.md](PRODUCTION_READINESS.md)
