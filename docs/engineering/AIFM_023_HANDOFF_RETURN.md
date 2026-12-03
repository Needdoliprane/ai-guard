# Fiche de retour à l'équipe AIFM — Ticket AIFM-023

Date : 2 décembre 2026 (lot de spécification et cadrage sur branche `feat/aifm-023-k8s-unleash`).
Autorité : [décision du mainteneur du 2 décembre 2026](DECISIONS.md#2-décembre-2026--intégration-aifm-023-kubernetes-unleash-et-dualité-standalone--composant-aifm) et [spécification canonique Mode 1 / Mode 2](../aifm-integration.md).

> **Portée honnête de cette fiche** : ce document consigne les contrats, frontières de confiance, exemples expurgés, écarts explicités et prérequis de coordination du lot `AIFM-023`. Il ne constitue pas une preuve d'exécution sur cluster Kubernetes réel ni une qualification inter-machines. Le gate **G11 reste explicitement `BLOCKED`** dans [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md).

## 1. Construction, origine et architecture duale

| Champ | Valeur de référence |
|---|---|
| Ticket / lot | `AIFM-023` — Intégration ai-guard comme composant AIFM sur Kubernetes & Unleash |
| Dépôt et branche ai-guard | `ai-guard`, branche `feat/aifm-023-k8s-unleash` |
| Binaire unique livré | `agentsandbox` (Rust ; aucune logique métier en script Python/JS/shell hors frontend) |
| Mode 1 — Standalone (« PC de Michel ») | Mode par défaut lorsque `--aifm-config` est omis (`GatewayState.aifm == None`). Zéro dépendance à AIFM ou Kubernetes ; SQLite Store15/16 et MySQL owned 14/15 **100 % intacts** ; toutes les routes `/api/v1/installations/{installation_id}/...` échouent fermé (`404` / indisponible) |
| Mode 2 — Composant d'AIFM | Opt-in explicite sur le même binaire gateway via `--aifm-config <path>`, adossé à un **store SQLite compagnon Mode 2** dédié (zéro changement DDL sur Store15/16) |
| Référence AIFM C12 | `ab422e31` (`POST /internal/v1/worker-missions/fetch`, `.../acknowledge`, `.../acknowledgement` + contrat prévu `claim-start` `emit_once` / `already_consumed`) |
| Référence Unleash | `c6ce57da` (relectures daemon `Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion` ; distinction release AIFM `7` vs version initiale `1` d'un daemon neuf ; fixture synthétique J05 `format_lot` `LOT07 -> LOT-07`) |

## 2. Endpoints exposés et frontières de confiance

Les 8 routes Mode 2 sont servies exclusivement sous `/api/v1/installations/{installation_id}` lorsque `--aifm-config` est fourni. Aucun alias `/api/...` n'est ouvert.

| # | Route | Rôle machine requis | Frontière de confiance appliquée |
|---|---|---|---|
| 1 | `PUT /api/v1/installations/{installation_id}/policy-revisions/{revision}` | `PolicyAdmin` | Auth avant parsing ; stockage immuable ; recalcul SHA-256 du décodage Base64 ; grammaire et plafond de privilèges |
| 2 | `POST /api/v1/installations/{installation_id}/policy-activations` | `PolicyAdmin` | CAS strict sur `expected_generation` ; commit durable puis bascule mémoire `ArcSwap` ; réconciliation au redémarrage |
| 3 | `GET /api/v1/installations/{installation_id}/policy-observation` | `Read`, `PolicyAdmin`, `MissionOperator` | Lecture en direct de l'autorité en mémoire (`fresh`, `instance_id`, `policy_generation`) ; bloque tout démarrage si périmée/divergente |
| 4 | `POST /api/v1/installations/{installation_id}/mission-operations` | `MissionOperator` | Schéma fermé `ai-guard.mission-operation-request.v1` ; auth/scope, expiration, politique, digest image `@sha256:...`, quota, gVisor (`503 SANDBOX_NOT_QUALIFIED` si absent pour J05, 0 Job créé) ; pré-CREATE durable |
| 5 | `GET /api/v1/installations/{installation_id}/mission-operations/{operation_id}` | `Read`, `MissionOperator` | Schéma fermé `ai-guard.mission-observation.v1` ; `job_uid`/`pod_uid` `null` avant observation Kubernetes réelle ; détection de remplacement de Pod |
| 6 | `GET /api/v1/installations/{installation_id}/missions/{mission_id}/admission` | `Read`, `MissionOperator` | Schéma fermé `ai-guard.mission-admission.v1` consommé par `observe_admission(mission_id)` côté C12 ; `identity.instance_id` = `pod_uid` observé ; `accepted: false` dès révocation/annulation/remplacement/expiration |
| 7 | `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/cancel` | `MissionOperator` | UUID d'idempotence distinct ; révocation immédiate d'admission + terminaison préconditionnée par UID ; `cancel_requested` distinct d'un terminal observé |
| 8 | `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/remove` | `MissionOperator` | `DELETE batch/v1/jobs/{name}` avec `preconditions.uid` ; observation d'absence finale du Job et des Pods dépendants ; quota libéré **uniquement** après nettoyage confirmé |

### Frontières de sécurité non négociables

- **Credentials machine séparés** : `Read`, `PolicyAdmin` et `MissionOperator` sont scopés chacun à un unique couple `(tenant_id, installation_id)` résolu côté serveur. Ils ne remplacent jamais les anciens credentials `runner`/`viewer` (retirés le 29 novembre 2026), ne donnent aucun accès aux routes humaines `/api/v1/human/*` et ne sont jamais transmis aux workers.
- **Isolation inter-tenants** : toute tentative sur un `installation_id` ou une ressource appartenant à un autre tenant retourne un **`404` opaque**.
- **Confinement Kubernetes** : `parallelism: 1`, `completions: 1`, `backoffLimit: 0`, `restartPolicy: Never`, `automountServiceAccountToken: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, image épinglée par digest `@sha256:...`.
- **Séparation des contextes de sécurité** :
  - **Bootstrap** (`bootstrap-abc-v1`) : egress limité à l'origine privée C12 + jeton ServiceAccount projeté court avec audience dédiée AIFM.
  - **Code métier** (`j05`) : réseau coupé (`deny-all`), aucun jeton projeté, `RuntimeClass` gVisor obligatoire (`2 CPU`, `4096 MiB RAM`, `10240 MiB` disque, `300 s`).
  - **Sonde** (`readiness-probe`) : `2 CPU`, `1 GiB RAM`, `256 PID`.

## 3. Contrats livrés et différences par rapport aux routes proposées

| Sujet | Contrat retenu dans ai-guard Mode 2 | Précision / différence par rapport à un raccord générique |
|---|---|---|
| Stockage contrôle | Base SQLite compagnon Mode 2 dédiée, distincte de Store15/16 | Zéro modification DDL sur Store15/16 afin de préserver intégralement le Mode 1 Standalone (« PC de Michel ») |
| Activation Mode 2 | Flag explicite `--aifm-config <path>` (`GatewayState.aifm == None` par défaut) | En l'absence de ce flag, les 8 routes répondent `404` / indisponible fail-closed ; aucun couplage implicite à Kubernetes |
| Authentification machine | Rôles séparés `Read`, `PolicyAdmin`, `MissionOperator` scopés `(tenant_id, installation_id)` | Aucune réutilisation des jetons legacy `runner`/`viewer` ni des sessions humaines/OIDC |
| Observation des UIDs | `job_uid: null` et `pod_uid: null` tant que non observés réellement via Kubernetes | Jamais de fabrication d'UID à partir du seul appel `POST .../jobs` ; un nouveau `pod_uid` invalide immédiatement l'ancien holder |
| Contrat `observe_admission` | `GET .../missions/{mission_id}/admission` renvoie `ai-guard.mission-admission.v1` | Inclut `mission` complet (`Assignment`), `identity` vérifiée (`instance_id = pod_uid`), `admission_id`, `accepted`, `revocation_reason`, `revoked_at` |
| Annulation vs nettoyage | Deux routes distinctes : `POST .../cancel` (UUID propre, révocation immédiate) et `POST .../remove` (`preconditions.uid`, libération quota après absence observée) | Évite toute libération prématurée du quota avant confirmation d'absence et protège tout autre objet recréé sous le même nom |
| Qualification gVisor | Contrôle explicite de `RuntimeClass` avant création pour `j05` | En l'absence de gVisor : **`503 SANDBOX_NOT_QUALIFIED` et 0 Job créé** (aucun repli silencieux vers `runc`) |
| Rejet des champs inconnus | Tous les DTO Mode 2 sont fermés (`deny_unknown_fields`) | Tout champ supplémentaire, dupliqué ou mal typé entraîne un rejet `400`/`422` avant tout effet |

## 4. Exemples JSON expurgés (nominal, refus, reprise)

> Les exemples ci-dessous sont des **formes synthétiques et expurgées** illustrant les schémas fermés. Ils ne contiennent aucun secret réel et ne constituent pas des requêtes exécutables telles quelles.

### 4.1 Parcours nominal

#### Publication et activation de politique (`PUT policy-revisions` + `POST policy-activations`)

```json
{
  "content_base64": "<BASE64_POLICY_REDACTED>",
  "content_sha256": "1111111111111111111111111111111111111111111111111111111111111111"
}
```

```json
{
  "operation_id": "00000000-0000-4000-8000-000000000101",
  "revision": "rev-abc-008",
  "content_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "expected_generation": 7
}
```

#### Observation en direct de la politique (`GET policy-observation`)

```json
{
  "installation_id": "inst-aifm-demo-01",
  "revision": "rev-abc-008",
  "content_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "policy_generation": 8,
  "observed_at": "2026-12-02T14:00:00Z",
  "instance_id": "gw-00000000-0000-4000-8000-000000000999",
  "freshness_window_seconds": 60,
  "fresh": true
}
```

#### Soumission d'une mission (`POST mission-operations` — `ai-guard.mission-operation-request.v1`)

```json
{
  "schema_version": "ai-guard.mission-operation-request.v1",
  "operation_id": "00000006-abcd-4abc-8123-000000000001",
  "mission": {
    "mission_id": "11111111-1111-4111-8111-111111111111",
    "tenant_id": "00000001-abcd-4abc-8123-000000000001",
    "project_id": "00000002-abcd-4abc-8123-000000000001",
    "run_id": "00000003-abcd-4abc-8123-000000000001",
    "attempt_id": "22222222-2222-4222-8222-222222222222",
    "generation": 1,
    "workflow": "abc",
    "revision": 7,
    "installation_id": "00000004-abcd-4abc-8123-000000000001",
    "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "image_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "expires_at": 1893456000
  },
  "workflow_digest": "sha256:47b8b4ac6ba49097d669aaa4856c7ca886422b8797260c3da623cf1411b47e73",
  "expected_policy_generation": 3,
  "profile": "bootstrap-abc-v1",
  "source_commit": "cccccccccccccccccccccccccccccccccccccccc"
}
```

#### Observation d'opération (`GET mission-operations/{operation_id}` — `ai-guard.mission-observation.v1`)

```json
{
  "schema_version": "ai-guard.mission-observation.v1",
  "operation_id": "00000006-abcd-4abc-8123-000000000001",
  "admission_id": "44444444-4444-4444-8444-444444444444",
  "accepted": true,
  "state": "pod_observed",
  "generation": 1,
  "policy_generation": 3,
  "cluster_id": "cluster-recette",
  "namespace": "aifm-recette",
  "job_name": "aig-m-11111111-22222222-g1",
  "job_uid": "00000007-abcd-4abc-8123-000000000001",
  "pod_name": "aig-m-11111111-22222222-g1-xxxxx",
  "pod_uid": "00000005-abcd-4abc-8123-000000000001",
  "pod_replacement_detected": false,
  "identity": {
    "issuer": "https://issuer.cluster.example.invalid",
    "subject": "system:serviceaccount:aifm-recette:unleash-worker",
    "tenant_id": "00000001-abcd-4abc-8123-000000000001",
    "installation_id": "00000004-abcd-4abc-8123-000000000001",
    "instance_id": "00000005-abcd-4abc-8123-000000000001"
  },
  "observed_at": 1893455700,
  "terminal_reason": null,
  "cleanup_confirmed": false,
  "revocation_reason": null,
  "revoked_at": null
}
```

#### Admission consommée par AIFM C12 (`GET missions/{mission_id}/admission` — `ai-guard.mission-admission.v1`)

```json
{
  "schema_version": "ai-guard.mission-admission.v1",
  "admission_id": "44444444-4444-4444-8444-444444444444",
  "accepted": true,
  "mission": {
    "mission_id": "11111111-1111-4111-8111-111111111111",
    "tenant_id": "00000001-abcd-4abc-8123-000000000001",
    "project_id": "00000002-abcd-4abc-8123-000000000001",
    "run_id": "00000003-abcd-4abc-8123-000000000001",
    "attempt_id": "22222222-2222-4222-8222-222222222222",
    "generation": 1,
    "workflow": "abc",
    "revision": 7,
    "installation_id": "00000004-abcd-4abc-8123-000000000001",
    "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "image_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "expires_at": 1893456000
  },
  "identity": {
    "issuer": "https://issuer.cluster.example.invalid",
    "subject": "system:serviceaccount:aifm-recette:unleash-worker",
    "tenant_id": "00000001-abcd-4abc-8123-000000000001",
    "installation_id": "00000004-abcd-4abc-8123-000000000001",
    "instance_id": "00000005-abcd-4abc-8123-000000000001"
  },
  "policy_generation": 3,
  "state": "pod_observed",
  "observed_at": 1893455700,
  "revocation_reason": null,
  "revoked_at": null
}
```

### 4.2 Refus (gVisor absent, dérive de politique, quota, inter-tenant)

Toutes les erreurs Mode 2 renvoient une enveloppe fermée versionnée `ai-guard.aifm-error.v1` avec `code`, `retryable` et `correlation_id` expurgé (aucun manifeste, secret ni détail interne).

#### Refus `503 SANDBOX_NOT_QUALIFIED` (RuntimeClass gVisor absente pour `j05` — 0 Job créé)

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "SANDBOX_NOT_QUALIFIED",
  "retryable": true,
  "correlation_id": "99999999-9999-4999-8999-999999999999"
}
```

#### Refus `409 CONFLICT` (dérive ou conflit d'idempotence) et `429 QUOTA_EXCEEDED`

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "CONFLICT",
  "retryable": false,
  "correlation_id": "99999999-9999-4999-8999-999999999998"
}
```

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "QUOTA_EXCEEDED",
  "retryable": true,
  "correlation_id": "99999999-9999-4999-8999-999999999997"
}
```

Un accès inter-tenants renvoie un `404` opaque (`"code": "NOT_FOUND"`) sans révéler l'existence ni le tenant réel de la ressource.

### 4.3 Annulation, révocation et nettoyage préconditionné

#### Requête `POST cancel` et `POST remove` (`ai-guard.mission-mutation-request.v1`)

```json
{
  "schema_version": "ai-guard.mission-mutation-request.v1",
  "mutation_id": "00000000-0000-4000-8000-000000000301",
  "expected_generation": 1,
  "expected_job_uid": "00000007-abcd-4abc-8123-000000000001",
  "expected_pod_uid": "00000005-abcd-4abc-8123-000000000001",
  "reason": "operator_cancel"
}
```

Après `cancel`, `GET .../missions/{mission_id}/admission` répond immédiatement avec `accepted: false`, `revocation_reason: "operator_cancel"` et `revoked_at` renseigné, tandis que l'état terminal et le retrait effectif dans `mission-observation.v1` attendent la constatation Kubernetes.

## 5. Matrice de vérification (simulé/mocké exécuté vs cluster réel)

La distinction entre **vérification logicielle simulée/mockée** et **qualification sur cluster Kubernetes réel + inter-machines** est obligatoire. Les 12 tests d'intégration `tests/aifm_023_integration.rs` (serveur API Kubernetes HTTPS/rustls mocké + serveur AIFM C12 mTLS mocké appelant le vrai routeur Axum `ai-guard` + daemon/bootstrap Unleash mocké) et les 7 tests unitaires ciblés (`runtime_class`, `job`, `auth`, `live_policy_handle`, `modern_route_matrix`) ont été exécutés sur macOS ARM64 (`--locked --offline`, zéro crate externe ajoutée, `cargo fmt` et deux `clippy -D warnings` propres).

| # | Scénario d'acceptation AIFM-023 | Statut tests simulés / mockés (`tests/aifm_023_integration.rs`) | Statut cluster réel + inter-machines (G11) |
|---|---|---|---|
| 0 | Mode 1 Standalone (`--aifm-config` absent) : non-interférence, routes `/api/v1/installations/...` fermées `404` et Store15/16 intact | **PASS (SIMULÉ)** — `case_01_mode1_standalone_non_interference`, `case_12_aifm_config_file_loading_and_token_redaction` | N/A (qualifié localement via V1 Standalone) |
| 1 | Dérive de politique (`expected_policy_generation` / digest, dérive disque/réplica, politique périmée, reprise après redémarrage) | **PASS (SIMULÉ)** — `case_02_policy_drift_divergence_stale_cas_and_restart` | `NOT_RUN / BLOCKED` |
| 2 | Refus d'authentification (`401`), de rôle (`Read`/`PolicyAdmin`/`MissionOperator`), inter-tenant (`404` opaque) et quota (`429`) | **PASS (SIMULÉ)** — `case_03_auth_rbac_tenant_isolation_and_quota` | `NOT_RUN / BLOCKED` |
| 3 | Rejeu idempotent (`202`/`200`), conflit de contenu divergent (`409`) et durcissement manifeste Job | **PASS (SIMULÉ)** — `case_04_idempotent_submit_divergent_conflict_and_manifest_hardening` | `NOT_RUN / BLOCKED` |
| 4 | Réconciliation d'une réponse CREATE perdue avant tout second lancement | **PASS (SIMULÉ)** — `case_05_lost_create_response_reconciliation` | `NOT_RUN / BLOCKED` |
| 5 | Pod `Pending` (`pod_uid: null`) puis observé puis remplacé (invalidation immédiate de l'ancien détenteur, zéro double détenteur) | **PASS (SIMULÉ)** — `case_06_pod_pending_observed_and_replacement_zero_double_holder` | `NOT_RUN / BLOCKED` |
| 6 | Refus TLS mTLS invalide, jeton invalide, mauvaise audience, mauvais issuer, mission expirée ou admission révoquée | **PASS (SIMULÉ)** — `case_07_invalid_tls_token_audience_issuer_expired_and_revoked` | `NOT_RUN / BLOCKED` |
| 7 | Publication de `abc@8` après attribution de `abc@7` : `fetch` sert les octets exacts de `abc@7` et Unleash confirme sa version locale `1` | **PASS (SIMULÉ)** — `case_08_abc7_stable_after_abc8_and_unleash_local_version_1` | `NOT_RUN / BLOCKED` |
| 8 | Perte d'ACK C12, ACK concurrent divergent et barrière `claim-start` (`emit_once` / `already_consumed`, compteur métier `0` avant confirmation puis `1`) | **PASS (SIMULÉ)** — `case_09_lost_ack_conflicting_ack_and_emit_once_claim` | `NOT_RUN / BLOCKED` |
| 9 | Annulation (`cancel`), révocation immédiate d'admission et suppression `remove` avec `preconditions.uid` (préservation d'un objet recréé sous le même nom, libération quota après absence confirmée) | **PASS (SIMULÉ)** — `case_10_cancel_uid_precondition_conflict_and_confirmed_remove_quota_release` | `NOT_RUN / BLOCKED` |
| 10 | gVisor absent (`503 SANDBOX_NOT_QUALIFIED`, 0 Job créé), OOM, deadline et parcours nominal J05 `format_lot` (`LOT07` échoue 1/2 code 1 → diff `LOT-07` réussit 2/2 code 0, 0 UID résiduel) | **PASS (SIMULÉ)** — `case_11_j05_gvisor_qualification_failure_modes_and_nominal_format_lot_e2e` | `NOT_RUN / BLOCKED` |

Commandes de rejeu exécutées :
- `cargo fmt --all -- --check` : **PASS**
- `cargo test --locked --offline --test aifm_023_integration` : **12 passed, 0 failed, 0 ignored** (`2,74 s`)
- `cargo test --locked --offline --lib -- aifm runtime::kubernetes::job runtime::kubernetes::runtime_class modern_route_matrix_closes_before_body_extractors_and_store live_policy_handle` : **7 passed, 0 failed, 0 ignored**
- `cargo clippy --locked --offline --all-targets --features mysql-storage -- -D warnings` : **PASS (0 avertissement)**
- `cargo clippy --locked --offline --all-targets --no-default-features -- -D warnings` : **PASS (0 avertissement)**

## 6. Points de coordination inter-équipes restants

1. **AIFM C12 (`ab422e31`) — gel du contrat `claim-start`** : livrer et figer côté C12 la route `claim-start` distinguant `emit_once` et `already_consumed` en complément des routes existantes `fetch`, `acknowledge` et `acknowledgement`, et valider le client `observe_admission(mission_id)` contre `ai-guard.mission-admission.v1`.
2. **AIFM ↔ ai-guard — gel de l'objet `Assignment` et des claims d'identité** : confirmer la liste exacte des champs requis dans `mission` (`Assignment`), l'audience dédiée AIFM du jeton ServiceAccount projeté et la politique d'expiration (`expires_at`, `freshness_window_seconds`).
3. **Infrastructure Kubernetes cible (G11)** : provisionner un cluster réel muni d'une `RuntimeClass` gVisor qualifiée, d'un CNI appliquant `deny-all` sur le contexte métier `j05` et l'egress restreint vers C12 sur `bootstrap-abc-v1`, d'un registre privé d'images épinglées `@sha256:...` et des chaînes d'AC privées.
4. **Unleash (`c6ce57da`) — concordance de numérotation** : confirmer dans le harnais inter-machines le mapping entre release AIFM (ex. `abc@7` / `abc@8`) et version initiale `1` d'un daemon Unleash neuf lors des relectures `Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion`.
5. **Qualification inter-machines réelle** : planifier la campagne conjointe ai-guard + AIFM C12 + Unleash sur cluster réel pour passer les 11 scénarios de [TEST_STRATEGY.md](TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation) hors mocks ; **G11 reste `BLOCKED`** d'ici là.
