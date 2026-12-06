# Fiche de retour à l'équipe AIFM — Ticket AIFM-023

Date : 4 décembre 2026 (mise à jour de remédiation `fable-audit-1` / `12-B` sur branche `feat/aifm-023-k8s-unleash`, base `86d71265` fusionnée avec `claude/v1-integration-20261121`).
Autorité : [décision du mainteneur du 2 décembre 2026](DECISIONS.md#2-décembre-2026--intégration-aifm-023-kubernetes-unleash-et-dualité-standalone--composant-aifm), [spécification canonique EN](../aifm-integration.md) et [spécification canonique FR](../aifm-integration.fr.md).

> Les tests de ce lot utilisent deux serveurs sur loopback. `MockK8sServer` sert l'API Kubernetes en HTTPS. `MockC12Server` demande un certificat client et appelle le routeur d'admission dans le processus de test. `MockUnleashDaemon` simule la publication et la relecture Unleash en mémoire. La fonction Rust `run_j05_format_lot_suite` calcule le résultat de formatage J05 dans le même processus. Le gate G11 reste `BLOCKED` pour le cluster réel, gVisor, le CNI et les services inter-machines. [Tests du lot](../../tests/aifm_023_integration.rs) · [Qualification G11](PRODUCTION_READINESS.md)

## 1. Construction, origine et architecture duale

| Champ | Valeur de référence |
|---|---|
| Ticket / lot | `AIFM-023` — Intégration ai-guard comme composant AIFM sur Kubernetes & Unleash |
| Dépôt et branche ai-guard | `ai-guard`, branche `feat/aifm-023-k8s-unleash` |
| Binaire unique livré | `agentsandbox` (Rust ; aucune logique métier en script Python/JS/shell hors frontend) |
| Exemple de configuration public | [docs/examples/aifm-config.example.json](../examples/aifm-config.example.json) (`schema_version: "ai-guard.aifm-config.v1"`, `#[serde(deny_unknown_fields)]`, zéro secret inline ni chemin hôte) |
| Mode 1 — Standalone | Mode par défaut lorsque `--aifm-config` est omis (`GatewayState.aifm == None`). Zéro dépendance à AIFM ou Kubernetes ; SQLite Store15/16 et MySQL owned 14/15 **100 % intacts** ; toute requête sous `/api/v1/installations/...` reçoit un **`404 NOT_FOUND` uniforme opaque sur toutes les méthodes HTTP sans en-tête `Allow`** |
| Mode 2 — Composant d'AIFM | Opt-in explicite sur le même binaire gateway via `--aifm-config <path>`, adossé à son **store SQLite compagnon Mode 2** dédié (`<state_dir>/aifm_control.sqlite`, zéro changement DDL sur Store15/16) |
| Découplage des politiques (`12B-001` / `11-050`) | Les politiques machine Mode 2 gérées par `policy_admin` sont **strictement isolées** dans le `LivePolicyHandle` propre à `AifmService` et **ne remplacent ni n'altèrent jamais `--policy`** utilisé par les lancements humains `owned_sources` |
| Référence AIFM C12 | `ab422e31` (`POST /internal/v1/worker-missions/fetch`, `.../acknowledge`, `.../acknowledgement` + contrat prévu `claim-start` `emit_once` / `already_consumed`) |
| Référence Unleash | `c6ce57da` (relectures daemon `Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion` ; distinction release AIFM `7` vs version initiale `1` d'un daemon neuf ; fixture synthétique `j05` `format_lot` `LOT07 -> LOT-07`) |

## 2. Les 10 endpoints exposés et frontières de confiance

Les **10** routes Mode 2 sont servies exclusivement sous `/api/v1/installations/{installation_id}` lorsque `--aifm-config` est fourni. Aucun alias `/api/...` n'est ouvert et toute chaîne de requête inattendue est rejetée (`400 INVALID_REQUEST`).

| # | Méthode et route sous `/api/v1/installations/{installation_id}` | Rôles machine requis | Frontière de confiance appliquée |
|---|---|---|---|
| 1 | `PUT /policy-revisions/{revision}` | `policy_admin` | Auth avant parsing ; corps `<= 2 Mio` ; Base64 canonique strict + SHA-256 ; `Policy::parse_strict_aifm` ; `201 Created` nouveau, `200 OK` rejeu idempotent même `revision` + même SHA-256 canonique (y compris autre `operation_id`), `409 CONFLICT` contenu divergent |
| 2 | `GET /policy-revisions/{revision}` | `read`, `policy_admin` | Lecture de `ai-guard.policy-revision-observation.v1` (`200 OK`, `404 NOT_FOUND` ; `403 FORBIDDEN` pour `mission_operator`) |
| 3 | `POST /policy-activations` | `policy_admin` | CAS strict sur `expected_generation` (**démarre à `1`, jamais `0`**) ; commit durable + `ArcSwap` isolé dans `AifmService` ; `200 OK` sur activation fraîche ou rejeu idempotent sûr **sans rétrograder** la politique active |
| 4 | `GET /policy-activations/{operation_id}` | `read`, `policy_admin` | Lecture de `ai-guard.policy-activation-observation.v1` (`200 OK`, `404 NOT_FOUND` ; `403 FORBIDDEN` pour `mission_operator`) |
| 5 | `GET /policy-observation` | `read`, `policy_admin`, `mission_operator` | Lecture live de `ai-guard.policy-observation.v1` (`fresh`, `replica_divergent`, `instance_id`, `policy_generation`) ; bloque tout démarrage (`503 POLICY_DIVERGENT`) si périmée ou divergente |
| 6 | `POST /mission-operations` | `mission_operator` | Schéma fermé `ai-guard.mission-operation-request.v1` ; 3 profils canoniques seuls (`j05`, `readiness-probe`, `bootstrap-abc-v1`) ; `202 Accepted` Job créé (`200 OK` rejeu exact), `429 QUOTA_EXCEEDED` (`retryable=true`), `503 SANDBOX_NOT_QUALIFIED` (`retryable=false`, gVisor ou `NetworkPolicy` `j05` absent, 0 Job créé), `503 SERVICE_UNAVAILABLE` (`retryable=true`) ; intention pré-CREATE durable |
| 7 | `GET /mission-operations/{operation_id}` | `read`, `mission_operator` | Schéma fermé `ai-guard.mission-observation.v1` ; `job_uid`/`pod_uid` `null` avant observation Kubernetes réelle vérifiée par `ownerReferences` ; détection de remplacement de Pod (`accepted: false`) |
| 8 | `GET /missions/{mission_id}/admission` | `read`, `mission_operator` | Schéma fermé `ai-guard.mission-admission.v1`. Le gateway lie `identity.instance_id` au Pod observé et revérifie l’expiration. Le raccord de C12 à ce schéma est suivi en section 6. |
| 9 | `POST /mission-operations/{operation_id}/cancel` | `mission_operator` | Schéma fermé `ai-guard.mission-cancel-request.v1` (`request_id`, `expected_generation`, `job_uid`/`pod_uid` optionnels, `reason` optionnel masqué par `Redactor` avant persistance) ; retourne `202 Accepted` (`200 OK` rejeu) ; révocation immédiate d'admission sans libérer le quota |
| 10 | `POST /mission-operations/{operation_id}/remove` | `mission_operator` | Schéma fermé `ai-guard.mission-remove-request.v1` (`request_id`, `expected_generation`, `job_uid`/`pod_uid` optionnels, `reason` masqué) ; retourne `202 Accepted` (`200 OK` rejeu) ; propage `503 SERVICE_UNAVAILABLE` si le `GET` K8s échoue avec `job_uid` inconnu ; `DELETE` avec `preconditions.uid` réconciliant sans dommage un Job recréé d'UID étranger ; libération quota uniquement après absence confirmée |

### Frontières de sécurité non négociables

- **Credentials machine séparés et exclusivement par fichier** : `read`, `policy_admin` et `mission_operator` doivent correspondre exactement au couple servi `(tenant_id, installation_id)` de `AifmConfigV1` et charger leur secret depuis un fichier privé `0600` (`token_file`, **jamais de `token` inline**). Ils ne remplacent jamais les anciens credentials `runner`/`viewer`, ne donnent aucun accès aux routes humaines `/api/v1/human/*` et ne sont jamais transmis aux workers. Les refus `401`/`403` sont audités sous plafond de débit (`11-008`).
- **Périmètre, cadrage et erreurs fermées** : un accès inter-tenant, un mauvais `{installation_id}`, un rôle insuffisant, un `administrator_id != principal_id`, une mission expirée, une image non approuvée ou une violation du plafond de privilèges renvoient **`403 FORBIDDEN`**. Toute query inattendue renvoie `400 INVALID_REQUEST`, un corps trop lent `408`, un `Content-Length` excessif `413` (`> 64 Kio` ou `> 2 Mio` sur `PUT /policy-revisions/{revision}`). Le quota de missions actives renvoie `429 QUOTA_EXCEEDED`. La limite de concurrence par credential renvoie `429 TOO_MANY_REQUESTS`. Les deux réponses indiquent `retryable: true`.
- **Séparation plafond de privilèges / constructeur Kubernetes (`11-003`)** :
  - `Policy::parse_strict_aifm` contrôle le schéma fermé (`allowed_argv`, `denied_executables`), bloque shells, wrappers, interpréteurs et binaires d'escalade sur `allowed_executables` et l'ensemble d'`argv`, impose le plancher de `denied_executables` et rejette wildcards et chemins relatifs.
  - Le constructeur de Job Kubernetes (`KubernetesJobBackend` / `JobLaunchSpec`) applique indépendamment la qualification `RuntimeClass` gVisor, le prévol `NetworkPolicy` `deny-all` pour `j05`, l'allowlist d'images épinglées `@sha256:...`, `automountServiceAccountToken: false`, non-root, rootfs en lecture seule, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `parallelism: 1`, `completions: 1`, `backoffLimit: 0`, `restartPolicy: Never`.
- **Uniquement les 3 profils canoniques (`11-011`, `11-016`)** :
  - `j05` : **zéro jeton projeté**, **zéro `initContainer` `bootstrap`**, prévol obligatoire `RuntimeClass` gVisor + `NetworkPolicy` `deny-all` (`503 SANDBOX_NOT_QUALIFIED`, `retryable: false`, 0 Job créé si absent), variables non secrètes `AIGUARD_MISSION_ID` / `AIGUARD_ATTEMPT_ID` / `AIGUARD_OPERATION_ID`, limites `2 CPU / 4096 MiB RAM / 10240 MiB disque / 300 s`.
  - `readiness-probe` : **zéro jeton projeté**, **zéro `initContainer` `bootstrap`**, `2 CPU / 1024 MiB RAM / 1024 MiB disque / 120 s / cible 256 PID`.
  - `bootstrap-abc-v1` : projette un jeton court (`identite-aifm`, `600..=3600 s`) **uniquement dans l'`initContainer` `bootstrap`** (jamais dans `worker`), egress restreint vers C12, `2 CPU / 2048 MiB RAM / 2048 MiB disque / 300 s`.
- **Intégrité au démarrage et graine `--policy` (`11-007`, `11-017`)** : au redémarrage Mode 2, `aifm_control.sqlite` vérifie `active_policy_sha256`, son recoupement `policy_revisions`, `Policy::parse_strict_aifm` et l'ancre anti-troncature `(audit_head_seq, audit_head_hash)` de `aifm_audit_events`. Si la source durable vaut `"file"` et que `--policy` change sur disque, le démarrage refuse fail-closed avec diagnostic explicite ; si la source durable vaut `"api"`, le démarrage annonce explicitement que `--policy` est une graine initiale supplantée par la révision API durable.

## 3. Contrats livrés et précisions clés

| Sujet | Contrat retenu dans ai-guard Mode 2 | Précision / évolution `fable-audit-1` & `12-B` |
|---|---|---|
| Stockage contrôle | Base SQLite compagnon Mode 2 dédiée (`<state_dir>/aifm_control.sqlite`), distincte de Store15/16 | Zéro modification DDL sur Store15/16 ; ancre anti-troncature `(audit_head_seq, audit_head_hash)` et revalidation politique au démarrage (`11-007`) |
| Découplage politique | `AifmService` possède son propre `LivePolicyHandle` | `policy_admin` ne remplace ni n'altère jamais `--policy` utilisé par les lancements humains `owned_sources` (`12B-001` / `11-050`) |
| Activation Mode 1 / Mode 2 | Flag explicite `--aifm-config <path>` (`AifmConfigV1` strict `deny_unknown_fields`, `token_file` `0600`) | En Mode 1 (`aifm == None`), `404` uniforme opaque sur toutes les méthodes HTTP sans en-tête `Allow` (`11-009`, `12B-002`) |
| Surface complète | **10** routes servies (inclut `GET /policy-revisions/{revision}` et `GET /policy-activations/{operation_id}`) | Aucune query string admise (`400`) ; rejeu `PUT /policy-revisions` idempotent sur même `revision` + SHA-256 canonique même avec autre `operation_id` ; `expected_generation` démarre à `1` ; rejeu `POST /policy-activations` ne rétrograde jamais la politique active |
| Contrat `observe_admission` | `GET .../missions/{mission_id}/admission` renvoie `MissionAdmissionViewV1` avec `schema_version: "ai-guard.mission-admission.v1"` | Corrige `11-014` (ancienne sérialisation `mission-observation.v1`) ; `identity.instance_id = pod_uid` vérifié par `ownerReferences` |
| Annulation et nettoyage | `POST .../cancel` (`ai-guard.mission-cancel-request.v1`) et `POST .../remove` (`ai-guard.mission-remove-request.v1`) avec `request_id`, `job_uid`/`pod_uid` optionnels et `reason` masqué | Retournent `202 Accepted` (`200 OK` rejeu) ; `remove` propage `503` si le `GET` K8s échoue avec `job_uid` inconnu et réconcilie sûrement un Job recréé d'UID étranger |
| Enveloppe d'erreur & `retryable` | `{ schema_version, code, message, retryable, correlation_id }` | `503 SANDBOX_NOT_QUALIFIED` porte `retryable: false` ; `429 QUOTA_EXCEEDED` et `503 SERVICE_UNAVAILABLE` portent `retryable: true` (`11-016`) |
| Profils canoniques | Strictement `j05`, `readiness-probe`, `bootstrap-abc-v1` | `j05` et `readiness-probe` sans jeton projeté ni `initContainer` bootstrap ; `j05` exige prévol gVisor + `NetworkPolicy` `deny-all` (`11-011`, `11-016`) |

## 4. Exemples JSON fermés expurgés (alignés sur `src/aifm/model.rs`)

> Les exemples ci-dessous sont des **formes synthétiques et expurgées** alignées sur les DTO Rust fermés (`#[serde(deny_unknown_fields)]`). Ils ne contiennent aucun secret réel ni chemin hôte.

### 4.1 Parcours nominal

#### Publication de révision (`PUT /policy-revisions/8` — `ai-guard.policy-revision-request.v1`)

```json
{
  "schema_version": "ai-guard.policy-revision-request.v1",
  "operation_id": "00000000-0000-4000-8000-000000000100",
  "revision": 8,
  "content_base64": "eyJhbGxvd2VkX2FyZ3YiOltbIi91c3IvbG9jYWwvYmluL2FpZm0tdW5sZWFzaC1yZWFkaW5lc3MiXV0sImRlbmllZF9leGVjdXRhYmxlcyI6WyJzaCIsImJhc2giLCJzdWRvIiwic3UiLCJybSIsImRkIiwibWtmcyIsImN1cmwiLCJ3Z2V0IiwiZG9ja2VyIiwicG9kbWFuIiwibnNlbnRlciIsInVuc2hhcmUiLCJtb3VudCIsInVtb3VudCJdfQ==",
  "content_sha256": "sha256:71783f580b0d2501705b655a11c3bcee327684843233041eda1736cc9743fad2",
  "profile": "readiness-probe",
  "administrator_id": "00000012-0000-4000-8000-000000000001"
}
```

#### Activation CAS (`POST /policy-activations` — `ai-guard.policy-activation-request.v1`)

> `expected_generation` **démarre toujours à `1`** (la politique amorcée initiale occupe la génération `1`, jamais `0`). L'exemple ci-dessous illustre une transition de la génération `1` vers `2`.

```json
{
  "schema_version": "ai-guard.policy-activation-request.v1",
  "operation_id": "00000000-0000-4000-8000-000000000101",
  "revision": 8,
  "content_sha256": "sha256:71783f580b0d2501705b655a11c3bcee327684843233041eda1736cc9743fad2",
  "expected_generation": 1,
  "administrator_id": "00000012-0000-4000-8000-000000000001"
}
```

#### Observation live de la politique (`GET /policy-observation` — `ai-guard.policy-observation.v1`)

```json
{
  "schema_version": "ai-guard.policy-observation.v1",
  "installation_id": "00000004-abcd-4abc-8123-000000000001",
  "revision": 8,
  "content_sha256": "sha256:71783f580b0d2501705b655a11c3bcee327684843233041eda1736cc9743fad2",
  "policy_generation": 2,
  "observed_at": 1893455700,
  "instance_id": "00000000-0000-4000-8000-000000000999",
  "freshness_window_seconds": 30,
  "fresh": true,
  "replica_divergent": false
}
```

Lorsque `replica_divergent` vaut `true`, la réponse inclut aussi `durable_policy_generation`, la génération enregistrée dans la base SQLite compagnon.

#### Soumission d'une mission (`POST /mission-operations` — `ai-guard.mission-operation-request.v1`)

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
    "policy_digest": "sha256:71783f580b0d2501705b655a11c3bcee327684843233041eda1736cc9743fad2",
    "image_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "expires_at": 1893456000
  },
  "workflow_digest": "sha256:47b8b4ac6ba49097d669aaa4856c7ca886422b8797260c3da623cf1411b47e73",
  "expected_policy_generation": 2,
  "profile": "bootstrap-abc-v1",
  "source_commit": "cccccccccccccccccccccccccccccccccccccccc"
}
```

#### Observation d'opération (`GET /mission-operations/{operation_id}` — `ai-guard.mission-observation.v1`)

```json
{
  "schema_version": "ai-guard.mission-observation.v1",
  "operation_id": "00000006-abcd-4abc-8123-000000000001",
  "admission_id": "44444444-4444-4444-8444-444444444444",
  "accepted": true,
  "state": "pod_observed",
  "generation": 1,
  "policy_generation": 2,
  "cluster_id": "cluster-recette",
  "namespace": "aifm-recette",
  "job_name": "aig-m-0123456789abcdef01234567",
  "job_uid": "00000007-abcd-4abc-8123-000000000001",
  "pod_name": "aig-m-0123456789abcdef01234567-xxxxx",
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
    "policy_digest": "sha256:71783f580b0d2501705b655a11c3bcee327684843233041eda1736cc9743fad2",
    "image_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "expires_at": 1893456000
  },
  "tenant_id": "00000001-abcd-4abc-8123-000000000001",
  "installation_id": "00000004-abcd-4abc-8123-000000000001",
  "workflow_digest": "sha256:47b8b4ac6ba49097d669aaa4856c7ca886422b8797260c3da623cf1411b47e73",
  "profile": "bootstrap-abc-v1",
  "source_commit": "cccccccccccccccccccccccccccccccccccccccc",
  "last_request_id": "00000006-abcd-4abc-8123-000000000001",
  "last_request_action": "submit",
  "terminal": false,
  "terminal_reason": null,
  "resources_absent": false,
  "cleanup_confirmed": false,
  "revocation_reason": null,
  "revoked_at": null
}
```

#### Réponse destinée à AIFM C12 (`GET /missions/{mission_id}/admission` — `ai-guard.mission-admission.v1`)

```json
{
  "schema_version": "ai-guard.mission-admission.v1",
  "operation_id": "00000006-abcd-4abc-8123-000000000001",
  "admission_id": "44444444-4444-4444-8444-444444444444",
  "accepted": true,
  "state": "pod_observed",
  "generation": 1,
  "policy_generation": 2,
  "cluster_id": "cluster-recette",
  "namespace": "aifm-recette",
  "job_name": "aig-m-0123456789abcdef01234567",
  "job_uid": "00000007-abcd-4abc-8123-000000000001",
  "pod_name": "aig-m-0123456789abcdef01234567-xxxxx",
  "pod_uid": "00000005-abcd-4abc-8123-000000000001",
  "pod_replacement_detected": false,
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
    "policy_digest": "sha256:71783f580b0d2501705b655a11c3bcee327684843233041eda1736cc9743fad2",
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
  "observed_at": 1893455700,
  "revocation_reason": null,
  "revoked_at": null
}
```

### 4.2 Enveloppe d'erreur fermée (`ai-guard.aifm-error.v1`)

Toutes les erreurs applicatives Mode 2 renvoient `{ "schema_version": "ai-guard.aifm-error.v1", "code": "UPPER_SNAKE_CASE", "message": "...", "retryable": true|false, "correlation_id": "<uuid>" }` (sans manifeste, secret, chemin hôte ni corps Kubernetes brut).

#### Refus `503 SANDBOX_NOT_QUALIFIED` (`retryable: false`, gVisor ou `NetworkPolicy` `j05` absent — 0 Job créé)

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "SANDBOX_NOT_QUALIFIED",
  "message": "gVisor RuntimeClass or j05 deny-all NetworkPolicy is not qualified",
  "retryable": false,
  "correlation_id": "99999999-9999-4999-8999-999999999999"
}
```

#### Conflit, quota de missions, concurrence par credential et indisponibilité temporaire

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "CONFLICT",
  "message": "request conflicts with current durable state or policy generation",
  "retryable": false,
  "correlation_id": "99999999-9999-4999-8999-999999999998"
}
```

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "QUOTA_EXCEEDED",
  "message": "active mission quota reached",
  "retryable": true,
  "correlation_id": "99999999-9999-4999-8999-999999999997"
}
```

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "TOO_MANY_REQUESTS",
  "message": "credential concurrency limit reached",
  "retryable": true,
  "correlation_id": "99999999-9999-4999-8999-999999999995"
}
```

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "SERVICE_UNAVAILABLE",
  "message": "transient Kubernetes transport or companion store unavailability",
  "retryable": true,
  "correlation_id": "99999999-9999-4999-8999-999999999996"
}
```

Un accès inter-tenant, un mauvais `{installation_id}`, un rôle insuffisant ou une mission expirée renvoie `403 FORBIDDEN` (`retryable: false`). En Mode 1 Standalone (`--aifm-config` absent), toutes les méthodes HTTP sous `/api/v1/installations/...` renvoient un `404 NOT_FOUND` uniforme opaque sans en-tête `Allow`.

### 4.3 Annulation (`cancel`) et suppression préconditionnée (`remove`)

#### Requête `POST /cancel` (`ai-guard.mission-cancel-request.v1`)

```json
{
  "schema_version": "ai-guard.mission-cancel-request.v1",
  "request_id": "00000000-0000-4000-8000-000000000301",
  "expected_generation": 1,
  "job_uid": "00000007-abcd-4abc-8123-000000000001",
  "pod_uid": "00000005-abcd-4abc-8123-000000000001",
  "reason": "operator_cancel"
}
```

#### Requête `POST /remove` (`ai-guard.mission-remove-request.v1`)

```json
{
  "schema_version": "ai-guard.mission-remove-request.v1",
  "request_id": "00000000-0000-4000-8000-000000000302",
  "expected_generation": 1,
  "job_uid": "00000007-abcd-4abc-8123-000000000001",
  "pod_uid": null,
  "reason": "nominal_complete"
}
```

Le champ optionnel `reason` accepte jusqu’à 256 octets UTF-8. `Redactor` masque les données sensibles avant toute persistance SQLite/audit. Après `POST /cancel` (`202 Accepted`), `GET .../missions/{mission_id}/admission` répond immédiatement avec `accepted: false`, `revocation_reason` et `revoked_at` renseignés, tandis que l'état terminal et le retrait effectif dans `mission-observation.v1` attendent la constatation Kubernetes. Sur `POST /remove` (`202 Accepted`), si `job_uid` est inconnu et que le `GET` Kubernetes échoue, le gateway propage `503 SERVICE_UNAVAILABLE` ; si un Job d'UID étranger a été recréé sous le même nom, la précondition `preconditions.uid` le préserve intact et la réconciliation filtre strictement par `job_uid` d'origine.

## 5. Matrice de vérification : mocks loopback locaux vs cluster réel (G11)

Les lignes ci-dessous indiquent ce qui a effectivement été exercé le 2 décembre. L'application des politiques réseau par le CNI, la projection kubelet et l'isolation gVisor doivent être observées sur le cluster de qualification.

### 5.1 Scénarios d'acceptation AIFM-023

| # | Scénario d'acceptation AIFM-023 | Vérification logicielle sur mocks loopback (`tests/aifm_023_integration.rs`, base datée `86d71265` du 2 déc. 2026) | Qualification cluster réel + gVisor + inter-machines (G11) |
|---|---|---|---|
| 0 | Mode 1 Standalone, fermeture des routes Mode 2 et schéma du Store | Sur `86d71265`, `case_01_mode1_standalone_non_interference` vérifiait les méthodes prévues sur le routeur de test historique et l’absence de tables AIFM. Les assertions sur le routeur owned, les autres méthodes et l’en-tête `Allow` figurent dans `ffdc5759`. Leur résultat doit être rattaché à une exécution de ce gel. | Vérification locale du Mode 1 |
| 1 | Dérive de politique (`expected_policy_generation >= 1`, digest, dérive disque/réplica, politique périmée, reprise après redémarrage) | **PASS (MOCK LOOPBACK)** — `case_02_policy_drift_divergence_stale_cas_and_restart` | `NOT_RUN / BLOCKED` |
| 2 | Refus d'authentification (`401`), de rôle (`read`/`policy_admin`/`mission_operator`), scope (`403`) et quota (`429 QUOTA_EXCEEDED`, `retryable=true`) | **PASS (MOCK LOOPBACK)** — `case_03_auth_rbac_tenant_isolation_and_quota` | `NOT_RUN / BLOCKED` |
| 3 | Rejeu idempotent (`202`/`200`), conflit de contenu divergent (`409`) et durcissement manifeste Job | **PASS (MOCK LOOPBACK)** — `case_04_idempotent_submit_divergent_conflict_and_manifest_hardening` | `NOT_RUN / BLOCKED` |
| 4 | Réconciliation d'une réponse CREATE perdue avant tout second lancement | **PASS (MOCK LOOPBACK)** — `case_05_lost_create_response_reconciliation` | `NOT_RUN / BLOCKED` |
| 5 | Pod `Pending` (`pod_uid: null`) puis observé (`ownerReferences`) puis remplacé (zéro double détenteur) | **PASS (MOCK LOOPBACK)** — `case_06_pod_pending_observed_and_replacement_zero_double_holder` | `NOT_RUN / BLOCKED` |
| 6 | TLS/mTLS, jeton, audience, issuer, expiration et révocation | `case_07_invalid_tls_token_audience_issuer_expired_and_revoked` vérifie les refus du serveur C12 de test et consulte le routeur ai-guard pour l'admission. | `NOT_RUN / BLOCKED` |
| 7 | Attribution de `abc@7` suivie d’une publication `abc@8` | `case_08_abc7_stable_after_abc8_and_unleash_local_version_1` vérifie les octets servis par le serveur C12 de test. Le simulateur Unleash calcule la version locale `1` en mémoire. | `NOT_RUN / BLOCKED` |
| 8 | Perte d’ACK, ACK divergent et barrière `claim-start` | `case_09_lost_ack_conflicting_ack_and_emit_once_claim` exerce le serveur C12 de test. Un compteur en mémoire enregistre l’émission simulée. | `NOT_RUN / BLOCKED` |
| 9 | Annulation (`cancel`), révocation immédiate d'admission et suppression `remove` avec `preconditions.uid` (préservation d'un Job recréé d'UID étranger, libération quota après absence confirmée) | **PASS (MOCK LOOPBACK)** — `case_10_cancel_uid_precondition_conflict_and_confirmed_remove_quota_release` | `NOT_RUN / BLOCKED` |
| 10 | Prévol gVisor, OOM, échéance et résultat J05 | `case_11_j05_gvisor_qualification_failure_modes_and_nominal_format_lot_e2e` traite les réponses du simulateur Kubernetes. La transformation `LOT07` vers `LOT-07` est calculée par la fonction de test `run_j05_format_lot_suite`. | `NOT_RUN / BLOCKED` |

> **Rappel d'honnêteté sur les preuves** : la passe historique datée du 2 décembre 2026 (`86d71265`) a exécuté 12 cas mockés dans `tests/aifm_023_integration.rs` et 7 tests unitaires ciblés. Les correctifs et régressions `fable-audit-1` / `12-B` listés en section 5.2 doivent être exécutés et consignés sur le commit intégré final avant toute affirmation de PASS sur la branche mise à jour ; **aucune exécution mockée ne ferme G11**.

### 5.2 Registre de remédiation `fable-audit-1` / `12-B` (Cible B)

| Constat | Sujet et remédiation appliquée | Couverture de régression logicielle attendue (mocks loopback / unités) | Portée cluster réel (G11) |
|---|---|---|---|
| `12B-001` / `11-050` | **Découplage strict des politiques** : `AifmService` conserve son propre `LivePolicyHandle` isolé et ne remplace jamais `--policy` utilisé par les lancements humains `owned_sources` | Régression vérifiant qu'une activation `policy_admin` en Mode 2 laisse `--policy` humain inchangé | `NOT_RUN / BLOCKED` |
| `12B-002` | **Fermeture Mode 1 uniforme et cadrage HTTP** : `404 NOT_FOUND` uniforme opaque sans en-tête `Allow` sur toutes les méthodes HTTP en Mode 1 ; rejet `400` sur query strings inattendues, `408` corps lent, `413` `Content-Length` excessif, `429` concurrence par credential | Régressions HTTP/routeur sur méthodes variées en Mode 1, query string, timeout corps, `Content-Length` et limite de concurrence | N/A (contrat HTTP gateway) |
| `11-003` | **Plafond de privilèges `parse_strict_aifm` vs constructeur Job K8s** : blocage shells/wrappers/interpréteurs/escalade sur `allowed_executables` et tout `argv`, plancher `denied_executables`, rejet wildcards/chemins relatifs ; documentation exacte du rôle distinct du constructeur Job K8s | Tests unitaires `Policy::parse_strict_aifm` couvrant wrappers, interpréteurs, `argv` imbriqués, wildcards et chemins relatifs | `NOT_RUN / BLOCKED` pour gVisor/CNI réel |
| `11-007` | **Intégrité politique & ancre anti-troncature au démarrage** : vérification SHA-256 + `policy_revisions` + `parse_strict_aifm` de `active_policy_json` et vérification de l'ancre `(audit_head_seq, audit_head_hash)` dans `aifm_meta` à l'ouverture de `aifm_control.sqlite` | Régressions d'altération SQLite (politique modifiée, troncature de queue `aifm_audit_events`) refusées fail-closed au démarrage | `NOT_RUN / BLOCKED` |
| `11-008` | **Audit plafonné des refus `401`/`403` et expurgation `reason`** : enregistrement durable borné en débit des refus `401`/`403` et masquage `Redactor` de `reason` sur `cancel`/`remove` avant persistance | Régressions d'audit `401`/`403` sous rafale et canari secret dans `reason` absent du fichier SQLite brut | `NOT_RUN / BLOCKED` |
| `11-009` | **Contrat exact `AifmConfigV1`, 10 routes et exemple public** : retrait de toutes les clés obsolètes, création de `docs/examples/aifm-config.example.json` (`token_file` `0600` strict, zéro `token` inline, credentials alignés sur `(tenant_id, installation_id)`), documentation complète des 10 endpoints et sync EN/FR | Test de désérialisation `AifmConfigV1` + refus `token` inline et credentials hors scope ; contrôle liens/ancres Python (`0` lien cassé) | `NOT_RUN / BLOCKED` |
| `11-010` | **Requalification honnête mocks vs G11** : séparation explicite entre tests sur mocks loopback locaux et qualification cluster réel Kubernetes + gVisor + CNI dans `AIFM_023_HANDOFF_RETURN.md`, `TEST_STRATEGY.md`, `PRODUCTION_READINESS.md` et `aifm-integration{,.fr}.md` | Audit documentaire et cohérence croisée avec `PRODUCTION_READINESS.md` (G11 `BLOCKED`) | `NOT_RUN / BLOCKED` |
| `11-011` | **3 profils canoniques stricts et isolation `j05`/`readiness-probe`** : suppression des alias non canoniques ; `j05` et `readiness-probe` sans jeton projeté ni `initContainer` bootstrap ; `j05` reçoit `AIGUARD_MISSION_ID`/`AIGUARD_ATTEMPT_ID`/`AIGUARD_OPERATION_ID` et exige prévol `NetworkPolicy` `deny-all` ; `bootstrap-abc-v1` projette `identite-aifm` uniquement dans `bootstrap` | Régressions de rendu manifeste par profil, rejet des noms non canoniques et prévol `NetworkPolicy` `j05` | `NOT_RUN / BLOCKED` (CNI réel requis) |
| `11-014` | **En-tête schéma `ai-guard.mission-admission.v1` et idempotences politiques/remove** : `MissionAdmissionViewV1` émet `schema_version: "ai-guard.mission-admission.v1"` ; `PUT /policy-revisions` idempotent même avec autre `operation_id` ; rejeu `POST /policy-activations` sans rétrogradation ; `POST /remove` propage `503` si `GET` K8s échoue avec `job_uid` inconnu et réconcilie sûrement un Job étranger recréé | Régressions sur `GET /missions/{id}/admission`, rejeu `PUT` multi-`operation_id`, non-rétrogradation d'activation et `remove` sur erreur `GET` / UID étranger | `NOT_RUN / BLOCKED` |
| `11-016` | **Enveloppe d'erreur fermée et flags `retryable`** : ajout du champ `message` fermé dans `ai-guard.aifm-error.v1` ; `503 SANDBOX_NOT_QUALIFIED` avec `retryable: false`, `429 QUOTA_EXCEEDED` et `503 SERVICE_UNAVAILABLE` avec `retryable: true` | Régressions vérifiant `schema_version`, `code`, `message`, `retryable` et statut HTTP sur chaque classe d'erreur | `NOT_RUN / BLOCKED` |
| `11-017` | **Sémantique de redémarrage `--policy`** : refus fail-closed si source durable `"file"` et `--policy` modifié sur disque ; annonce explicite que `--policy` est graine initiale supplantée si source durable `"api"` | Régressions de redémarrage Mode 2 couvrant les deux cas `"file"` modifié et `"api"` actif | `PASS` (`aifm_023_integration`) |
| `SEC-02` *(6 déc. 2026)* | **Couverture `Redactor` Mode 2 → Mode 1 (`owned_sources`)** : chargement de `--aifm-config` et fusion de ses secrets dans `redactor` avant `resolve_owned_gateway_sources`/`open_owned_gateway` (`src/main.rs`), vérification fail-closed `owned_redaction_covers(&merged)` dans `GatewayState::with_aifm` (`src/api.rs`) et filtrage `state.redactor.preserves_session_message` dans `POST /api/v1/human/owned/sessions/messages` (`src/api/human.rs`) | `reg_sec02_owned_mode1_rejects_unredacted_aifm_attachment_and_screens_aifm_tokens` (`aifm_023_integration`) | `PASS` (logiciel local) ; G11 prod reste `BLOCKED` |

## 6. Points de coordination inter-équipes restants

Sur OVPT AIFM `17300b33`, `infra/orchestration/guard_client.py` attend `ai-guard.mission-observation.v1` dans `GuardClient.observe_admission`. Un reçu valide du gateway renvoie donc `GuardUnavailable` chez ce client. L’équipe C12 doit vérifier le discriminant propre à l’endpoint d’admission et conserver les contrôles de mission, de fraîcheur et de Pod. Sur cette même révision, le client classe les erreurs par statut HTTP avant de lire l’enveloppe. Les deux causes de 429 sont visibles dans la réponse du gateway. Les mutations qui les reçoivent entrent en réconciliation avec leur identifiant d’origine.

1. **AIFM C12 (`ab422e31`) — gel du contrat `claim-start`** : livrer et figer côté C12 la route `claim-start` distinguant `emit_once` et `already_consumed` en complément de `fetch`, `acknowledge` et `acknowledgement`, et valider le client `observe_admission(mission_id)` contre `schema_version: "ai-guard.mission-admission.v1"`.
2. **AIFM ↔ ai-guard — gel de l'objet `Assignment` et des claims d'identité** : confirmer la liste exacte des champs de `mission` (`MissionAssignmentV1`), `projected_token_audience`, `workload_issuer` et les bornes `expires_at` / `policy_freshness_window_seconds`.
3. **Infrastructure Kubernetes cible (G11)** : provisionner un cluster réel muni d'une `RuntimeClass` gVisor (`runsc`) qualifiée, d'un CNI appliquant réellement `deny-all` sur `j05` et l'egress restreint vers C12 sur `bootstrap-abc-v1`, d'un registre privé d'images épinglées `@sha256:...` et des chaînes d'AC privées.
4. **Unleash (`c6ce57da`) — concordance de numérotation** : confirmer dans le harnais inter-machines le mapping entre release AIFM (ex. `abc@7` / `abc@8`) et version initiale `1` d'un daemon Unleash neuf lors des relectures `Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion`.
5. **Qualification inter-machines réelle** : exécuter la campagne conjointe ai-guard Mode 2 + cluster Kubernetes gVisor/CNI réel + AIFM C12 + Unleash pour qualifier les 11 scénarios de [TEST_STRATEGY.md](TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation) hors mocks ; **G11 reste `BLOCKED`** jusqu'à cette qualification.
