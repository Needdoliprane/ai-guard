# Intégration AIFM-023 (Kubernetes, Unleash) et dualité de déploiement

[English](aifm-integration.md) · [Français](aifm-integration.fr.md) · [Exemple `AifmConfigV1`](examples/aifm-config.example.json)

Décision du mainteneur du 2 décembre 2026 (ticket `AIFM-023`), mise à jour avec la remédiation sécurité et contrats `fable-audit-1` / `12-B` et `ADR 0011` (`worker-missions.v2`). **Contrat produit canonique et spécification d'architecture.** Ce document définit la dualité de déploiement d'ai-guard depuis l'unique binaire Rust `agentsandbox` (Mode 1 Standalone autonome et Mode 2 Composant d'AIFM sur Kubernetes), les **10** routes socles `AIFM-023` de contrôle machine scopées par installation (étendues par les routes `ADR 0011` suspend/resume, warm-pool et évaluation egress documentées dans [`AIFM_031_HANDOFF.md`](engineering/AIFM_031_HANDOFF.md)), les schémas JSON fermés et l'enveloppe d'erreur, la configuration `AifmConfigV1`, le découplage strict vis-à-vis du `--policy` humain, le périmètre exact du plafond de privilèges face au constructeur de Job Kubernetes, les **6** profils canoniques (`j05`, `readiness-probe`, `bootstrap-abc-v1`, `worker-v2`, `worker-v2-j05`, `worker-v2-web`), l'intégrité au démarrage et de l'audit compagnon, la séquence d'interopérabilité AIFM C12 / Unleash, ainsi que la frontière stricte entre tests logiciels mockés en loopback local et qualification sur cluster réel.

Ce document décrit des contrats et invariants ; sa rédaction ne prouve ni l'exécution des tests logiciels ni la qualification sur cluster réel. Le gate **G11 reste explicitement `BLOCKED`** tant qu'une qualification sur cluster Kubernetes réel avec gVisor, CNI effectif et exécution inter-machines AIFM C12 / Unleash n'a pas été exécutée et consignée dans [VALIDATION.md](engineering/VALIDATION.md).

Références liées :
- [Consignes de développement](../AGENTS.md)
- [Exemple public exécutable `AifmConfigV1`](examples/aifm-config.example.json)
- [Contrat d'architecture — dualité Standalone / AIFM](engineering/ARCHITECTURE_CONTRACT.md#dualité-de-déploiement--standalone-local-et-composant-aifm-aifm-023)
- [Décision datée du 2 décembre 2026](engineering/DECISIONS.md#2-décembre-2026--intégration-aifm-023-kubernetes-unleash-et-dualité-standalone--composant-aifm)
- [Contrat API — routes Mode 2 AIFM](api.md#mode-2--contrôle-machine-aifm-par-installation--aifm-023)
- [Matrice d'acceptation AIFM-023](engineering/TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation)
- [Gates de qualification production (G11)](engineering/PRODUCTION_READINESS.md)
- [Fiche de retour à l'équipe AIFM](engineering/AIFM_023_HANDOFF_RETURN.md)

## Dualité de déploiement depuis un binaire unique (`agentsandbox`)

ai-guard fonctionne selon **deux modes explicites** portés par le **même binaire Rust** (`agentsandbox`), en conservant l'intégralité des invariants V1 de sûreté, d'isolation multi-tenant, de durabilité et d'audit obligatoire. Aucun fork produit, aucune compilation conditionnelle séparée et aucune régression du Mode 1 ne sont admis.

| Dimension | Mode 1 — Standalone (poste local autonome / V1 owned) | Mode 2 — Composant d'AIFM (`AIFM-023`, Kubernetes & Unleash) |
|---|---|---|
| Activation | Par défaut lorsque `--aifm-config` est omis (`GatewayState.aifm == None`) | Opt-in explicite au démarrage du gateway via `--aifm-config <path>` |
| Dépendances externes | **Zéro dépendance à AIFM ou Kubernetes** | API Kubernetes (`batch/v1`, `core/v1`, `node.k8s.io/v1`, `networking.k8s.io/v1`), interopérabilité AIFM C12 et Unleash |
| Stockage | `owned_sources` V1 : SQLite Store15/16 ou MySQL owned 14/15 (**100 % inchangé**, aucun DDL modifié) | Store SQLite compagnon Mode 2 dédié (`<state_dir>/aifm_control.sqlite`) ; Store15/16 reste strictement intact |
| Autorité de politique | `--policy` opérateur utilisé par les lancements humains `owned_sources` | `LivePolicyHandle` isolé appartenant exclusivement à `AifmService` ; **ne remplace ni n'altère jamais `--policy` humain** |
| Identité | Identité humaine locale nominative hors ligne ou SSO OIDC public PKCE S256 ; binding broker owned | Credentials machine dédiés liés au couple servi `(tenant_id, installation_id)` avec rôles fermés `read`, `policy_admin`, `mission_operator` |
| Surface HTTP | API owned V1 et dashboard 360° ; tout appel sous `/api/v1/installations/...` reçoit un **`404` uniforme opaque sur toutes les méthodes HTTP sans en-tête `Allow`** | Expose les **35** routes (**29** modèles de chemins) de contrôle machine sous `/api/v1/installations/{installation_id}/...` (10 socles `AIFM-023` + 8 extensions `ADR 0011` suspend/resume, warm-pool et évaluation egress + 4 permis browser-egress + 11 routes `aifm.persistent-workspace.v1` et 2 opérations de l’espace métier, plus `/ui-proxy/workspaces/{workspace_id}/*` uniquement sur une `ui_proxy_origin` dédiée distincte de `oidc.web_origin`, jamais sous l'origine admin, `OPUS-033`) sans alias `/api/...` |
| Runtime d'exécution | Broker local Docker, Podman rootless ou Mode 1 Kubernetes explicite fail-closed (`--runtime kubernetes`) | Backend Kubernetes `batch/v1` Job + `core/v1` Pod + prévol `RuntimeClass` gVisor/Kata et `NetworkPolicy` `j05` + contrôleur Warm-Pool cluster-side (`agentsandbox kubernetes warm-pool-controller`) |

### Lire le rapport du gestionnaire de warm-pool

Lors d’une réconciliation avec `--state-dir`, `virgin_pods_registered` compte les pods sans affectation dans la file du gestionnaire. Celui-ci reçoit leurs noms et UID sans les conditions de disponibilité Kubernetes. La valeur de `virgin_pods_ready` est donc `null`. Une file pleine peut limiter les créations même si la disponibilité reste inconnue. Vérifier la condition Ready des pods avant d’annoncer la capacité disponible.

### Invariants communs, non-régression Mode 1 et découplage strict des politiques

- **Fermeture uniforme par défaut en Mode 1** : lorsque `--aifm-config` est omis, `GatewayState.aifm` vaut `None`, aucun client Kubernetes n'est initialisé, aucune base SQLite compagnon Mode 2 n'est ouverte, et toute requête visant `/api/v1/installations/...` — quelle que soit la méthode HTTP (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`, etc.) — reçoit un **`404 NOT_FOUND` uniforme opaque sans en-tête `Allow`** et sans effet de bord.
- **Découplage strict des politiques (`12B-001` / `11-050`)** : les politiques machine Mode 2 publiées et activées par `policy_admin` vivent exclusivement dans le `LivePolicyHandle` propre à `AifmService`. L'activation ou la mise à jour d'une politique AIFM **ne remplace, n'écrase et n'altère jamais** le `--policy` du gateway utilisé par les lancements humains `owned_sources`. Les plans de politique humain et machine restent strictement isolés.
- **Séparation stricte du stockage** : le Mode 2 persiste les révisions de politiques, activations CAS, décisions de mission, intentions pré-CREATE, observations Kubernetes, vues d'admission et reçus de nettoyage dans sa propre base SQLite compagnon privée (`<state_dir>/aifm_control.sqlite`, répertoire `0700`, fichier régulier à lien unique `0600`, `O_NOFOLLOW`, `WAL`, `synchronous=FULL`, `foreign_keys=ON`, `trusted_schema=OFF`). Aucune table, colonne ou migration DDL n'est ajoutée à Store15/16 ni au catalogue MySQL owned 14/15.
- **Sélection explicite au démarrage** : le Mode 2 n'est jamais activé par un header HTTP, un paramètre de requête, un champ JSON, un `kubeconfig` ambiant ou une auto-découverte d'environnement.
- **Préservation des invariants V1** : aucun secret dans les workers, aucun socket moteur dans les conteneurs applicatifs, aucune réintroduction des credentials legacy retirés `runner`/`viewer`, fail-closed si audit/store/politique/qualification indisponible, et séparation stricte entre demande, décision, intention, exécution observée et nettoyage confirmé.

## Identité machine Mode 2 et frontières de confiance

Les routes Mode 2 authentifient les appelants via des **credentials Bearer machine dédiés et bornés**, distincts des identités humaines locales ou OIDC et distincts des credentials techniques legacy `runner`/`viewer` retirés par la [décision du 29 novembre 2026](engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright).

### Rôles machine scopés

Chaque credential déclaré dans `--aifm-config` doit correspondre exactement au couple servi `(tenant_id, installation_id)` de premier niveau (toute divergence est refusée au démarrage), lire son secret strictement depuis un fichier privé `0600` (`token_file`, jamais un `token` inline), porter un `principal_id` UUID non nul et détenir exactement un rôle fermé (`snake_case` dans le JSON de configuration) :

| Rôle (`role` dans la config) | Routes autorisées sous `/api/v1/installations/{installation_id}` | Interdictions explicites |
|---|---|---|
| `read` (`Read`) | `GET /policy-revisions/{revision}`, `GET /policy-activations/{operation_id}`, `GET /policy-observation`, `GET /mission-operations`, `GET /mission-operations/{operation_id}`, `GET /missions/{mission_id}/admission`, `GET /warm-pool/status` | Aucune écriture/activation de politique ; aucune soumission, annulation, suspension, reprise, suppression de mission ; aucune opération de mutation warm-pool ni évaluation egress |
| `policy_admin` (`PolicyAdmin`) | `PUT /policy-revisions/{revision}`, `GET /policy-revisions/{revision}`, `POST /policy-activations`, `GET /policy-activations/{operation_id}`, `GET /policy-observation` | Aucune lecture/admission/soumission/annulation/suppression de mission ; aucun accès warm-pool ni évaluation egress ; **ne modifie jamais `--policy` humain** |
| `egress_mediator` (`EgressMediator`) | `POST /egress/mediated-connect`, `POST /egress/browser-evaluate` (`pod_uid` strict obligatoire lié à une opération `worker-v2-web` active) | Toutes les routes politique, mission, warm-pool, mutation de permis et workspaces (`403 FORBIDDEN`) |
| `mission_operator` (`MissionOperator`) | `GET /policy-observation`, `POST /mission-operations`, `GET /mission-operations`, `GET /mission-operations/{operation_id}`, `GET /missions/{mission_id}/admission`, `POST /mission-operations/{operation_id}/cancel`, `POST /mission-operations/{operation_id}/remove`, `POST /mission-operations/{operation_id}/suspend-for-approval`, `POST /mission-operations/{operation_id}/resume`, `GET /warm-pool/status`, `POST /warm-pool/virgin-pods`, `POST /warm-pool/claim`, `POST /warm-pool/pods/{pod_uid}/terminate`, `POST /egress/browser-evaluate`, `POST /egress/mediated-connect`, `POST /egress/c12-evaluate`, `POST /data-workspaces/{data_workspace_id}/kill-switch` | Aucune lecture/écriture de révision ni d'activation de politique |

### Règles de frontière de confiance

1. **Authentification avant parsing** : sur l'ensemble des 35 routes Mode 2, l'extraction du Bearer, la comparaison SHA-256 en temps constant et le contrôle optionnel d'épinglage d'identité client mTLS (`mtls_allowed_identities`, validé contre `PeerClientCert` avec préfixes typés `spiffe://`/`uri:`/`dns:`/`cn:`/`sha256:`) s'exécutent **avant** la validation des paramètres de chemin et avant la lecture/désérialisation du corps. Tout en-tête `Authorization` absent, malformé, inconnu ou dupliqué renvoie `401 UNAUTHORIZED` ; tout certificat client absent ou non autorisé par `mtls_allowed_identities` renvoie `403 FORBIDDEN`.
2. **Périmètre et rôles imposés côté serveur** : `(tenant_id, installation_id, principal_id, role)` proviennent exclusivement du credential authentifié côté Rust. Tout en-tête de surcharge interdit (`tenant`, `tenant_id`, `x-tenant-id`, `credential_role`, `x-credential-role`) est rejeté (`400 INVALID_REQUEST`). Tout accès inter-tenant ou sur un mauvais `{installation_id}`, tout rôle insuffisant, toute divergence `administrator_id != principal_id`, toute mission expirée, toute image non approuvée ou toute violation du plafond de privilèges renvoie **`403 FORBIDDEN`**.
3. **Audit plafonné des refus (`11-008`) et audit durable avant effet** : les refus `401 UNAUTHORIZED` et `403 FORBIDDEN` ainsi que toute évaluation egress (`browser-evaluate`, `c12-evaluate`) sont enregistrés durablement dans `aifm_audit_events` (expurgés par `Redactor`) avant le retour de la réponse ; les permis browser-egress fournis dans le corps de requête sont vérifiés contre le store SQLite durable `browser_egress_permits` (aucun permis forgé dans le corps n'est accepté). `browser-evaluate` et `c12-evaluate` sont uniquement des points de décision sans point d'application déployé hors pod (le relais C12 est contrôlé directement par C12).
4. **Étanchéité vis-à-vis des workers** : aucun credential machine Mode 2 (`read`, `policy_admin`, `mission_operator`), aucun credential d'accès à l'API Kubernetes et aucun secret de contrôle ai-guard n'est jamais injecté dans un Pod worker (ni par variable d'environnement, ni par argument, ni par Secret/ConfigMap monté). Chaque jeton Bearer configuré est enregistré dans le `Redactor` du gateway et effacé de la mémoire (`zeroize`).
5. **Absence d'escalade** : un credential machine Mode 2 n'accorde aucun accès aux routes humaines `/api/v1/human/*`, au dashboard 360° ni aux routes broker Standalone. Réciproquement, une identité humaine locale/OIDC n'accorde aucun accès aux 35 routes machine Mode 2.
6. **Cadrage HTTP/JSON fermé** : chaque route Mode 2 refuse toute chaîne de requête inattendue (`400 INVALID_REQUEST`), impose `Content-Type: application/json` sur les mutations, rejette les clés JSON dupliquées à toute profondeur, borne la profondeur JSON (`32`), impose des DTO fermés `#[serde(deny_unknown_fields)]`, borne le délai de lecture du corps (`408 REQUEST_TIMEOUT` en cas de corps lent), borne la taille / `Content-Length` (`413 PAYLOAD_TOO_LARGE` au-delà de `64 Kio` sur les routes de contrôle ou `2 Mio` sur `PUT /policy-revisions/{revision}`), et applique une limite de concurrence par credential (`429 TOO_MANY_REQUESTS`).

## Surface HTTP Mode 2 — les 35 routes servies (29 modèles de chemins)

Les **35** routes ci-dessous (**10** socles `AIFM-023` + **8** extensions `ADR 0011` suspend/resume, warm-pool et évaluation egress + **4** permis browser-egress + **11** routes `aifm.persistent-workspace.v1` et **2** opérations de l’espace métier, couvrant les **16** canaux C12 officiels de `c12-orchestrator`) sont exposées exclusivement sous `/api/v1/installations/{installation_id}` lorsque le gateway démarre avec `--aifm-config <path>`. Aucun alias `/api/...` n'est exposé. Les paramètres de requête admis sont `?limit=&cursor=&mission_id=` sur `GET /egress/browser-permits` (`CDX-GUARD-024`) et `?data_workspace_id=` sur `GET /mission-operations` et `GET /persistent-workspaces`. Un paramètre inattendu renvoie `400 INVALID_REQUEST`. `AifmConfigV1` accepte également `warm_pool`, `persistent_workspaces` (`docker` avec `runtime` obligatoire `runsc`/`kata*`, `kubernetes` avec `runtime_class_name` `gvisor`/`kata*` ; refus `runc`) et impose `egress_policy` (`c12_control_endpoint` fail-closed). Le format compagnon SQLite est `AIFM_SCHEMA_VERSION = 2` (toute base pré-V1 `user_version = 1` est refusée en lecture seule sans modifier un seul octet sur disque, `CDX-GUARD-022`).

| # | Méthode et route sous `/api/v1/installations/{installation_id}` | Rôles admis | Schéma requête / réponse | Statuts HTTP clés |
|---|---|---|---|---|
| 1 | `PUT /policy-revisions/{revision}` | `policy_admin` | `ai-guard.policy-revision-request.v1` -> `ai-guard.policy-revision-observation.v1` | `201`, `200` (rejeu), `400`, `403`, `409`, `413` |
| 2 | `GET /policy-revisions/{revision}` | `read`, `policy_admin` | (aucun) -> `ai-guard.policy-revision-observation.v1` | `200`, `400`, `403`, `404`, `503` |
| 3 | `POST /policy-activations` | `policy_admin` | `ai-guard.policy-activation-request.v1` -> `ai-guard.policy-activation-observation.v1` | `200`, `400`, `403`, `404`, `409`, `503` |
| 4 | `GET /policy-activations/{operation_id}` | `read`, `policy_admin` | (aucun) -> `ai-guard.policy-activation-observation.v1` | `200`, `400`, `403`, `404`, `503` |
| 5 | `GET /policy-observation` | `read`, `policy_admin`, `mission_operator` | (aucun) -> `ai-guard.policy-observation.v1` | `200`, `400`, `403`, `503` |
| 6 | `POST /mission-operations` | `mission_operator` | `ai-guard.mission-operation-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (rejeu), `400`, `403`, `409`, `429`, `503` |
| 7 | `GET /mission-operations/{operation_id}` | `read`, `mission_operator` | (aucun) -> `ai-guard.mission-observation.v1` | `200`, `400`, `403`, `404`, `503` |
| 8 | `GET /missions/{mission_id}/admission` | `read`, `mission_operator` | (aucun) -> `ai-guard.mission-admission.v1` | `200`, `400`, `403`, `404`, `503` |
| 9 | `POST /mission-operations/{operation_id}/cancel` | `mission_operator` | `ai-guard.mission-cancel-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (rejeu), `400`, `403`, `404`, `409`, `503` |
| 10 | `POST /mission-operations/{operation_id}/remove` | `mission_operator` | `ai-guard.mission-remove-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (rejeu), `400`, `403`, `404`, `409`, `503` |
| 11 | `POST /mission-operations/{operation_id}/suspend-for-approval` | `mission_operator` | `ai-guard.mission-suspend-for-approval-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (rejeu), `400`, `403`, `404`, `409`, `503` |
| 12 | `POST /mission-operations/{operation_id}/resume` | `mission_operator` | `ai-guard.mission-resume-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (rejeu), `400`, `403`, `404`, `409`, `503` |
| 13 | `GET /warm-pool/status` | `read`, `mission_operator` | (aucun) -> `WarmPoolStatusSnapshotV1` | `200`, `400`, `403`, `503` |
| 14 | `POST /warm-pool/virgin-pods` | `mission_operator` | `VirginPodCandidateV1` -> `{ pod_uid, state }` | `201`, `400`, `403`, `409`, `429`, `503` |
| 15 | `POST /warm-pool/claim` | `mission_operator` | `AttemptBindingV1` (`data_workspace_id` optionnel + `X-AIGuard-Data-Workspace-Id`, obligatoire si `require_data_workspace = true`) -> `WarmPoolClaimReceiptV1` | `200`, `400`, `403`, `404`, `409`, `503` |
| 16 | `POST /warm-pool/pods/{pod_uid}/terminate` | `mission_operator` | `WarmPoolTerminateRequestV1` -> `{ pod_uid, state, destroyed_confirmed }` | `200`, `400`, `403`, `404`, `409`, `503` |
| 17 | `POST /egress/browser-evaluate` | `mission_operator`, `egress_mediator` | `BrowserEgressEvaluateRequestV1` -> `BrowserEgressDecisionV1` (exige `worker-v2-web` actif ; `pod_uid` obligatoire pour `egress_mediator`) | `200`, `400`, `403`, `503` |
| 17b | `POST /egress/mediated-connect` | `egress_mediator`, `mission_operator` | `MediatedConnectRequestV1` (`pod_uid`, `target_url`, `resolved_ips`) -> `MediatedConnectDecisionV1` (`allowed`, `pinned_resolved_ips`, `permit_expires_at_ms` ; dérive mission/attempt/profil/permis côté serveur, ADR 0001 / OPUS-031) | `200`, `400`, `403`, `503` |
| 18 | `POST /egress/c12-evaluate` | `mission_operator` | `C12EgressEvaluateRequestV1` -> `BrowserEgressDecisionV1` | `200`, `400`, `403`, `503` |
| 19 | `POST /egress/browser-permits` | `mission_operator` | `IssueBrowserEgressPermitRequestV1` -> `DurableConnectPermitV1` (`mission_kind == "web_research"` imposé strictement, anti-SSRF, plafonds port/TTL, mission active, audit avant effet) | `201`, `400`, `403`, `409`, `503` |
| 20 | `GET /egress/browser-permits` | `read`, `mission_operator` | Paramètres fermés `?limit=&cursor=&mission_id=` -> `BrowserEgressPermitListResponseV1` (pagination `next_cursor`) | `200`, `400`, `403`, `503` |
| 21 | `GET /egress/browser-permits/{permit_id}` | `read`, `mission_operator` | (aucun) -> `DurableConnectPermitV1` (relecture directe du reçu par ID) | `200`, `400`, `403`, `404`, `503` |
| 22 | `DELETE /egress/browser-permits/{permit_id}` | `mission_operator` | (aucun) -> `BrowserEgressPermitRevokeResponseV1` (révocation durable auditée avant effet ; `404` sur ID inconnu sans événement d'audit parasite) | `200`, `400`, `403`, `404`, `503` |
| 23–33 | `/persistent-workspaces` (`POST`, `GET`), `/persistent-workspaces/{workspace_id}` (`GET`, `DELETE`), `/persistent-workspaces/{workspace_id}/{start,resume,pause,sleep,checkpoint,ui-ticket,kill}` (`POST`) | `read` (`GET` seul), `mission_operator` (`GET`/`POST`/`DELETE`) | `aifm.persistent-workspace.v1` (voir [`PERSISTENT_WORKSPACES_V1.md`](engineering/PERSISTENT_WORKSPACES_V1.md)) | `200`, `201`, `400`, `403`, `404`, `409`, `503` |
| 34 | `GET /mission-operations` | `read`, `mission_operator` | Filtre facultatif `?data_workspace_id=` → liste de `MissionObservationV1` (200 éléments au plus) | `200`, `400`, `403`, `503` |
| 35 | `POST /data-workspaces/{data_workspace_id}/kill-switch` | `mission_operator` | `DataWorkspaceKillSwitchRequestV1` facultative → `DataWorkspaceKillSwitchResponseV1` | `200`, `400`, `403`, `503` |

> **Autorité serveur de politique egress (`AUD-GUARD-005` / Arbitrage A18)** : `AifmConfigV1` **exige** dès le décodage JSON un bloc `egress_policy` faisant autorité avec un `c12_control_endpoint` validé (`host`, `port`, `pinned_ca_sha256`, `pinned_ips`). `POST /egress/browser-evaluate`, `POST /egress/c12-evaluate` et `POST /egress/browser-permits` échouent fermé (`503`) en son absence, rejettent toute divergence de l'endpoint C12 fourni par l'appelant (`403`), dérivent le couple autoritaire `(operation_id, pod_uid)` depuis les `mission_operations` actives non terminales (empêchant le contournement d'un kill-switch `WorkerEgress` par omission) et imposent `mission_kind == "web_research"` sur chaque permis browser persisté (`AUD-GUARD-003`). `browser-evaluate` et `c12-evaluate` sont actuellement des points de décision sans point d'application déployé hors pod (C12 contrôle lui-même son relais) ; le profil `worker-v2-web` est donc refusé fail-closed (`503 SANDBOX_NOT_QUALIFIED`, `reason: "web_egress_mediator_unavailable"`) tant qu'aucun médiateur hors pod n'est câblé (OPUS-031). Les admissions warm-pool via `POST /warm-pool/virgin-pods` sont auditées avec `"attestation_source": "caller_declared_unobserved"`.
>
> **Concurrence & précision des workspaces persistants (`aifm.persistent-workspace.v1`)** : `POST /persistent-workspaces/{workspace_id}/start` (et `/resume`) autorise les états `PROVISIONING`/`PAUSED`, refuse `RUNNING`/`KILLED` ainsi que tout démarrage concurrent du même workspace sur la même instance avec `409 Conflict` avant tout appel moteur, conserve la précision exacte au millicœur (`0.256` / `256m`) et en mémoire (`1152 MiB`) entre Docker, Kubernetes et le dashboard, et reconfirme la révocation UI avant et après commit SQLite. Le dashboard vérifie la correspondance `workspace_id` / `volume_removed` des reçus `pause`/`kill` et rafraîchit l'état durable en cas d'erreur moteur.
>
> **Confinement par Workspace métier (`ovpt.workspaces.v1`, Mandat 54)** : les runs éphémères (`POST /mission-operations`), les ateliers persistants (`POST /persistent-workspaces`), les tickets du proxy UI (`/ui-proxy/workspaces/{workspace_id}/*`), GuardPort v1.1 (`POST /v1/evaluate`, `POST /v1/revocations`), la chaîne d'audit signée et les logs NDJSON (`ovtp-logging`) prennent en charge un lien immuable `(tenant_id, data_workspace_id, data_workspace_slug)` (`data_workspace_id` UUID, optionnel par défaut, obligatoire si `require_data_workspace = true` dans `AifmConfigV1`, strictement distinct de `workspace_id` / `AIGUARD_WORKSPACE_ID`). Toute commande cross-workspace (`resume`, `cancel`, `suspend-for-approval`, `pause`, `checkpoint`, `ui-ticket`, `exchange`, `kill`) est refusée (`403 FORBIDDEN`) même pour un même utilisateur d'un même tenant. Les conteneurs/Pods reçoivent `AIGUARD_DATA_WORKSPACE_ID`, `AIGUARD_DATA_WORKSPACE_SLUG` et le label `ovpt.io/data-workspace-id` ; le Proxy UI transmet `X-AIGuard-Data-Workspace-Id` signé HMAC. Le Kill-Switch scopé (`POST /api/v1/installations/{installation_id}/data-workspaces/{data_workspace_id}/kill-switch`, `POST /api/v1/human/data-workspaces/{data_workspace_id}/kill-switch`, ou GuardPort `subject_kind = "data_workspace"`) coupe immédiatement les WebSockets/SSE et runs du workspace révoqué sans toucher aux autres workspaces du tenant. Les quotas par workspace (`max_active_missions_per_data_workspace`, `max_persistent_workspaces_per_data_workspace`, `data_workspace_quotas`) restent bornés par le quota global du tenant, et les routes de liste acceptent `?data_workspace_id=<uuid>`.

Le proxy UI signe l’identité d’un atelier lié avec `aiguard.ui_proxy.identity.v2` et inclut l’UUID de l’espace métier. Pour un atelier sans liaison, il utilise `aiguard.ui_proxy.identity.v1`.

### 1. `PUT /api/v1/installations/{installation_id}/policy-revisions/{revision}`

- **Rôle requis** : `policy_admin`. Plafond de corps : `2 Mio` (`MAX_POLICY_REVISION_BYTES`).
- **Requête fermée (`ai-guard.policy-revision-request.v1`)** : `schema_version`, `operation_id` (UUID non nul), `revision` (entier positif `1..=i64::MAX`, égal au `{revision}` du chemin), `content_base64` (Base64 standard canonique strict, `<= 512 Kio`, politique décodée `<= 256 Kio`), `content_sha256` (`sha256:<64 hex minuscules>`), `profile` (identifiant valide), `administrator_id` (UUID non nul égal au `principal_id` du credential).
- **Réponse fermée (`ai-guard.policy-revision-observation.v1`)** : `schema_version`, `operation_id`, `revision`, `content_sha256`, `administrator_id`, `profile`, `state` (`"stored"`), `replayed` (`bool`, `false` à la première écriture, `true` sur rejeu idempotent), `observed_at` (horodatage Unix `i64`).
- **Vérifications côté Rust** :
  1. Décodage Base64 canonique strict (le ré-encodage doit correspondre octet pour octet à `content_base64`) et recalcul indépendant du SHA-256 canonique contre `content_sha256` (`400 INVALID_REQUEST` en cas de divergence).
  2. Validation complète de la grammaire et du plafond de privilèges via `Policy::parse_strict_aifm` (`400 INVALID_REQUEST` sur erreur de syntaxe/schéma ; `403 FORBIDDEN` sur violation du plafond de privilèges, avec refus audité).
- **Idempotence et conflits** :
  - Première persistance durable de `{revision}` : **`201 Created`**.
  - Rejeu idempotent pour la **même `{revision}` et le même `content_sha256` canonique** (y compris avec un autre `operation_id`) : **`200 OK`** retournant l'observation enregistrée sans écriture dupliquée.
  - Même `{revision}` avec contenu/digest divergent (ou réutilisation d'un `operation_id` existant pour une autre révision) : **`409 CONFLICT`**, sans jamais écraser la révision stockée.

### 2. `GET /api/v1/installations/{installation_id}/policy-revisions/{revision}`

- **Rôles requis** : `read` ou `policy_admin` (`mission_operator` reçoit `403 FORBIDDEN`).
- **Réponse** : `200 OK` avec `ai-guard.policy-revision-observation.v1` pour la révision stockée, ou `404 NOT_FOUND` si absente.

### 3. `POST /api/v1/installations/{installation_id}/policy-activations`

- **Rôle requis** : `policy_admin`.
- **Requête fermée (`ai-guard.policy-activation-request.v1`)** : `schema_version`, `operation_id` (UUID non nul), `revision` (`>= 1`), `content_sha256` (`sha256:<64 hex>`), `expected_generation` (**démarre à `1`, JAMAIS à `0`**, car la politique initiale amorcée occupe la génération `1`), `administrator_id` (égal au `principal_id` du credential).
- **Réponse fermée (`ai-guard.policy-activation-observation.v1`)** : `schema_version`, `operation_id`, `revision`, `content_sha256`, `administrator_id`, `expected_generation`, `state` (`"activated"`), `instance_id` (UUID d'instance du processus gateway), `policy_generation` (`expected_generation + 1` sur activation fraîche), `activated_at` (Unix `i64`), `observed_at` (Unix `i64`).
- **Atomicité CAS et rejeu idempotent sûr** :
  1. Une transaction durable `IMMEDIATE` dans `aifm_control.sqlite` vérifie l'existence de `{revision}`, la concordance de son digest avec `content_sha256` et l'égalité `aifm_meta.active_policy_generation == expected_generation`.
  2. Incrémente `active_policy_generation = expected_generation + 1`, positionne `active_policy_source = "api"`, enregistre l'activation et l'événement d'audit, puis valide le commit.
  3. Seulement après commit durable, `AifmService` bascule atomiquement son `LivePolicyHandle` **isolé** (`ArcSwap`) — sans jamais toucher le `--policy` humain du gateway.
  4. **Rejeu idempotent sûr (`200 OK`)** : rejouer un `operation_id` d'activation déjà enregistré avec des paramètres identiques retourne le reçu historique `PolicyActivationObservationV1` (`200 OK`) **sans rétrograder** la politique active en mémoire ou dans SQLite si une génération plus récente est déjà active.
  5. Révision inconnue -> `404 NOT_FOUND` ; `expected_generation` périmée, divergence de digest ou `operation_id` divergent -> `409 CONFLICT`.

### 4. `GET /api/v1/installations/{installation_id}/policy-activations/{operation_id}`

- **Rôles requis** : `read` ou `policy_admin` (`mission_operator` reçoit `403 FORBIDDEN`).
- **Réponse** : `200 OK` avec `ai-guard.policy-activation-observation.v1`, ou `404 NOT_FOUND` si absente.

### 5. `GET /api/v1/installations/{installation_id}/policy-observation`

- **Rôles requis** : `read`, `policy_admin` ou `mission_operator`.
- **Réponse fermée (`ai-guard.policy-observation.v1`)** :
  - `schema_version` : `"ai-guard.policy-observation.v1"`
  - `installation_id` : UUID d'installation authentifié
  - `revision` : révision active (`u64`, `>= 1`)
  - `content_sha256` : empreinte canonique `"sha256:<64 hex>"` de la politique active
  - `policy_generation` : génération monotone active (`u64`, `>= 1`)
  - `durable_policy_generation` : génération enregistrée dans la base SQLite compagnon. Ce champ est présent uniquement lorsque `replica_divergent` vaut `true`.
  - `observed_at` : horodatage Unix (`i64`) de l'observation live en mémoire
  - `instance_id` : UUID unique généré par instance vivante du processus gateway
  - `freshness_window_seconds` : fenêtre de fraîcheur configurée (`1..=300`)
  - `fresh` : booléen vérifiant `observed_at <= now` et `now - observed_at <= freshness_window_seconds`
  - `replica_divergent` : booléen signalant toute divergence entre `LivePolicyHandle`, `aifm_meta` dans `aifm_control.sqlite` ou (lorsque `active_policy_source == "file"`) le fichier surveillé sur disque
- **Garde fail-closed** : dès que `fresh == false` ou `replica_divergent == true`, tout nouveau `POST /mission-operations` est refusé avec `503 POLICY_DIVERGENT` (`retryable: true`) avant tout appel Kubernetes.

### 6. `POST /api/v1/installations/{installation_id}/mission-operations`

- **Rôle requis** : `mission_operator`.
- **Requête fermée (`ai-guard.mission-operation-request.v1`)** :
  - `schema_version` : `"ai-guard.mission-operation-request.v1"`
  - `operation_id` : UUID canonique non nul
  - `mission` (`MissionAssignmentV1`) : `mission_id`, `tenant_id`, `project_id`, `run_id`, `attempt_id`, `generation` (`>= 1`), `workflow` (nom valide), `revision` (`>= 1`), `installation_id`, `policy_digest` (`sha256:<64 hex>`), `image_digest` (`sha256:<64 hex>`), `expires_at` (Unix `i64` positif)
  - `workflow_digest` : `sha256:<64 hex>`
  - `expected_policy_generation` : entier positif (`>= 1`)
  - `profile` : strictement l'un des 6 profils canoniques (`"j05"`, `"readiness-probe"`, `"bootstrap-abc-v1"`, `"worker-v2"`, `"worker-v2-j05"`, `"worker-v2-web"`)
  - `source_commit` : SHA Git 40 caractères hexadécimaux minuscules
- **Chaîne d'admission fail-closed (avant tout CREATE Kubernetes)** :
  1. Vérifie que `mission.installation_id` concorde avec le credential authentifié et que `mission.tenant_id` est autorisé (`mission.tenant_id == cred.tenant_id`, ou membre d'`allowed_tenant_ids` lorsque l'appel utilise le credential du tenant primaire ; si l'en-tête `x-aiguard-tenant-id` est fourni, il doit concorder avec `mission.tenant_id` ; `403 FORBIDDEN` + refus audité sinon).
  2. Contrôle le rejeu idempotent sur `operation_id` par SHA-256 JSON canonique : rejeu identique -> réconciliation et `200 OK` sans créer de second Job ; contenu divergent -> `409 CONFLICT`.
  3. Vérifie `now < mission.expires_at` (`403 FORBIDDEN` si expirée).
  4. Vérifie que `profile` est l'un des 6 profils canoniques (`400 INVALID_REQUEST` sinon) et que `mission.image_digest` figure dans `kubernetes.allowed_images` (`403 FORBIDDEN` sinon).
  5. Évalue la politique AIFM active : `fresh == false` ou `replica_divergent == true` -> `503 POLICY_DIVERGENT` (`retryable: true`) ; écart sur `expected_policy_generation` ou `mission.policy_digest` -> `409 CONFLICT`.
  6. **Prévol de qualification sandbox** : vérifie la `RuntimeClass` `node.k8s.io/v1` (`gVisor` obligatoire pour `j05` ; handler `gVisor`/`Kata` allowlisté obligatoire pour `worker-v2*`), la `NetworkPolicy` dans le namespace cible (`deny-all` pour `j05` ; `deny-all` ou C12 fermée sans règle wildcard ni `ipBlock` public pour `worker-v2*`, en modélisant les labels Pod dont `ovpt.io/data-workspace-id`, un `ipBlock` plus large qu'un `/24` IPv4 ou un `/64` IPv6 comptant comme wildcard ; les overlays homelab fournissent `components/aifm-worker-v2-egress`), ainsi que `worker_mtls_secret_name`, `egress_policy.c12_control_endpoint` et une audience `projected_token_audience` hors API Kubernetes pour `worker-v2*`. Le profil `worker-v2-web` est refusé fail-closed (`web_egress_mediator_unavailable`) tant qu'aucun médiateur d'egress Web hors pod n'est câblé. Toute ressource manquante, divergente, wildcard ou en suppression renvoie **`503 SANDBOX_NOT_QUALIFIED` (`retryable: false`)** avec **0 Job créé**. Une erreur transitoire de transport/saturation Kubernetes renvoie **`503 SERVICE_UNAVAILABLE` (`retryable: true`)**.
  7. Revérifie `now < mission.expires_at` après le prévol asynchrone.
  8. **Réservation durable pré-CREATE et quota** : réserve atomiquement le quota `max_active_missions` (`429 QUOTA_EXCEEDED`, `retryable: true` si saturé) et persiste le nom de Job déterministe (`aig-m-<24 hex>`) dans `aifm_control.sqlite` **avant** d'émettre `POST /apis/batch/v1/namespaces/{ns}/jobs?fieldValidation=Strict`.
- **Issues** : `202 Accepted` sur Job créé (retourne `ai-guard.mission-observation.v1`), `200 OK` sur rejeu exact, `409 CONFLICT` sur payload ou politique divergente, `429 QUOTA_EXCEEDED` (`retryable: true`), `503 SANDBOX_NOT_QUALIFIED` (`retryable: false`), ou `503 SERVICE_UNAVAILABLE` (`retryable: true`, conservant l'intention pré-CREATE durable et réconciliable sans jamais lancer de second Job).

### 7. `GET /api/v1/installations/{installation_id}/mission-operations/{operation_id}`

- **Rôles requis** : `read` ou `mission_operator`.
- **Réponse fermée (`ai-guard.mission-observation.v1`)** : `schema_version`, `operation_id`, `admission_id`, `accepted`, `state` (`accepted` | `pod_observed` | `refused` | `failed` | `cancelled` | `removed`), `generation`, `policy_generation`, `cluster_id`, `namespace`, `job_name`, `job_uid` (nullable), `pod_name` (nullable), `pod_uid` (nullable), `pod_replacement_detected`, `identity` (`WorkloadIdentityV1` nullable), `observed_at` (Unix `i64`), `mission`, `tenant_id`, `installation_id`, `workflow_digest`, `profile`, `source_commit`, `last_request_id`, `last_request_action`, `terminal`, `terminal_reason` (nullable), `resources_absent`, `cleanup_confirmed`, `revocation_reason` (nullable), `revoked_at` (Unix `i64` nullable).
- **Garanties d'observation indépendante** :
  - `job_uid` et `pod_uid` restent `null` tant qu'ils n'ont pas été indépendamment observés via l'API Kubernetes (`GET .../jobs/{job_name}` et `GET .../pods?labelSelector=job-name={job_name}`).
  - Les Pods ne sont retenus **que** lorsque `metadata.namespace` correspond ET que `metadata.ownerReferences` contient un propriétaire contrôleur (`controller: true`, `apiVersion: "batch/v1"`, `kind: "Job"`, `job_name` et `job_uid` exacts).
  - **Détection de remplacement de Pod** : l'observation de plus d'un Pod possédé ou d'un `pod_uid` distinct du `pod_uid` déjà lié bascule immédiatement `pod_replacement_detected: true` et révoque l'admission (`accepted: false`, `revocation_reason: "pod_replacement_detected"`).

### 8. `GET /api/v1/installations/{installation_id}/missions/{mission_id}/admission`

- **Rôles requis** : `read` ou `mission_operator`.
- **Réponse fermée (`MissionAdmissionViewV1`, `schema_version: "ai-guard.mission-admission.v1"`)** :
  - `schema_version` : `"ai-guard.mission-admission.v1"`
  - `operation_id`, `admission_id`, `accepted`, `state`, `generation`, `policy_generation`, `cluster_id`, `namespace`, `job_name`, `job_uid`, `pod_name`, `pod_uid`, `pod_replacement_detected`
  - `mission` : objet complet `MissionAssignmentV1`
  - `identity` : `WorkloadIdentityV1` vérifiée (`issuer`, `subject`, `tenant_id`, `installation_id`, `instance_id = pod_uid observé`), ou `null` avant observation du Pod
  - `observed_at` (Unix `i64`), `revocation_reason` (nullable), `revoked_at` (Unix `i64` nullable)
- Le gateway revérifie l'expiration de la mission après réconciliation Kubernetes et renvoie le schéma fermé `ai-guard.mission-admission.v1` attendu par `GuardClient.observe_admission` dans OVPT AIFM C12.

### 9. `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/cancel`

- **Rôle requis** : `mission_operator`.
- **Requête fermée (`ai-guard.mission-cancel-request.v1` / `MissionMutationRequestV1`)** :
  - `schema_version` : `"ai-guard.mission-cancel-request.v1"`
  - `request_id` : UUID canonique non nul distinct de `operation_id`
  - `expected_generation` : entier positif (`>= 1`)
  - `job_uid` : UUID canonique optionnel (`string | null`)
  - `pod_uid` : UUID canonique optionnel (`string | null`)
  - `reason` : texte optionnel non vide, limité à 256 octets UTF-8, sans caractère de contrôle — **masqué par `Redactor` avant toute persistance SQLite/audit**
- **Comportement et réponse** :
  - Persiste la demande d'annulation et **révoque immédiatement l'admission** (`accepted: false`, `revocation_reason`, `revoked_at`) afin que `observe_admission(mission_id)` côté C12 refuse immédiatement le worker.
  - Émet une suppression Kubernetes préconditionnée par UID dès que `job_uid` est connu.
  - Retourne **`202 Accepted`** sur annulation fraîche (`200 OK` sur rejeu idempotent exact du même `request_id` ; `409 CONFLICT` sur payload divergent ou conflit de précondition UID).
  - Maintient `cancel_requested` explicitement distinct de l'état terminal observé et **ne libère pas le quota**.
  - L’accusé de réception porte `state: "accepted"` et `accepted: false`, y compris au rejeu. Relire la même opération par `GET /mission-operations/{operation_id}` pour confirmer `cancelled` ou `removed`. Si l’état reste en attente, signaler que l’annulation reste à confirmer.

### 10. `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/remove`

- **Rôle requis** : `mission_operator`.
- **Requête fermée (`ai-guard.mission-remove-request.v1` / `MissionMutationRequestV1`)** :
  - `schema_version` : `"ai-guard.mission-remove-request.v1"`
  - `request_id` : UUID canonique non nul distinct de `operation_id`
  - `expected_generation` : entier positif (`>= 1`)
  - `job_uid` : UUID canonique optionnel (`string | null`)
  - `pod_uid` : UUID canonique optionnel (`string | null`)
  - `reason` : texte optionnel non vide, limité à 256 octets UTF-8, sans caractère de contrôle — **masqué par `Redactor` avant toute persistance SQLite/audit**
- **Garanties de suppression sûre et de réconciliation** :
  1. Si `job_uid` est encore inconnu (réponse CREATE perdue), interroge d'abord Kubernetes via `GET .../jobs/{job_name}`. **Si ce `GET` Kubernetes échoue alors que `job_uid` est inconnu, le handler propage `503 SERVICE_UNAVAILABLE` (`retryable: true`)** — il ne suppose jamais l'absence du Job.
  2. Appelle `DELETE /apis/batch/v1/namespaces/{ns}/jobs/{job_name}` avec `DeleteOptions` `{ "apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions", "preconditions": { "uid": "<job_uid>" }, "propagationPolicy": "Background" }`.
  3. Si un **Job d'UID étranger** a été recréé sous le même nom, Kubernetes refuse la précondition UID (`409`/`412`), ai-guard préserve intact ce Job étranger, audite le conflit, renvoie `409 CONFLICT`, et la réconciliation suivante filtre strictement par `job_uid` d'origine sans confondre le Job étranger avec la mission initiale.
  4. Retourne **`202 Accepted`** sur demande fraîche (`200 OK` sur rejeu exact).
  5. Le quota n'est libéré (`quota_held = false`, `cleanup_confirmed = true`, `state = "removed"`) **qu'une fois** l'observation ultérieure (`GET /mission-operations/{operation_id}`) ayant confirmé l'absence du `job_uid` exact et de tous ses Pods possédés.

### Enveloppe d'erreur JSON exacte, statuts HTTP et indicateur `retryable`

Toutes les réponses d'erreur applicatives Mode 2 utilisent l'enveloppe JSON fermée `ai-guard.aifm-error.v1` avec `code` en `UPPER_SNAKE_CASE`, un `message` diagnostique statique expurgé (sans secret, chemin hôte, trace interne ni corps Kubernetes brut), un booléen `retryable` explicite et un `correlation_id` UUID :

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "SANDBOX_NOT_QUALIFIED",
  "message": "gVisor RuntimeClass or j05 deny-all NetworkPolicy is not qualified",
  "retryable": false,
  "correlation_id": "99999999-9999-4999-8999-999999999999"
}
```

| Statut HTTP | `code` fermé | `retryable` | Signification |
|---|---|---|---|
| `400` | `INVALID_REQUEST` | `false` | Chaîne de requête inattendue, `Content-Type` non JSON, JSON malformé/clés dupliquées/profondeur dépassée, champ inconnu, UUID/révision/Base64/SHA-256 invalide, profil inconnu ou syntaxe politique invalide |
| `401` | `UNAUTHORIZED` | `false` | En-tête `Authorization: Bearer` absent, malformé, inconnu ou dupliqué (contrôlé avant chemin/corps ; audit plafonné) |
| `403` | `FORBIDDEN` | `false` | Accès inter-tenant ou mauvais `{installation_id}`, rôle machine insuffisant, `administrator_id != principal_id`, mission expirée (`expires_at <= now`), image non approuvée ou violation du plafond de privilèges (audit plafonné) |
| `404` | `NOT_FOUND` | `false` | **Mode 1 Standalone** : `404` uniforme opaque sur toutes les méthodes HTTP **sans en-tête `Allow`**. **Mode 2** : révision, activation, opération ou mission absente dans l'installation authentifiée |
| `408` | `REQUEST_TIMEOUT` (délai corps lent) | `true` | Lecture du corps de requête trop lente au-delà de la borne configurée |
| `409` | `CONFLICT` | `false` | Même `revision` politique avec contenu divergent, payload divergent pour un `operation_id`/`request_id` existant, écart CAS `expected_generation`, dérive génération/digest de politique à la soumission ou conflit `preconditions.uid` Kubernetes |
| `413` | `PAYLOAD_TOO_LARGE` (`Content-Length` / corps excessif) | `false` | Corps dépassant `64 Kio` sur les routes de contrôle ou `2 Mio` sur `PUT /policy-revisions/{revision}` |
| `429` | `QUOTA_EXCEEDED` | `true` | Quota de missions actives (`max_active_missions`) atteint |
| `429` | `TOO_MANY_REQUESTS` | `true` | Le nombre de requêtes simultanées a atteint la limite de ce credential |
| `503` | `SANDBOX_NOT_QUALIFIED` | `false` | `RuntimeClass` à isolation noyau (`node.k8s.io/v1`) absente, divergente, non allowlistée ou en suppression, `NetworkPolicy` manquante/wildcard pour `j05`/`worker-v2*`, ou `worker_mtls_secret_name` absent / audience API K8s interdite pour `worker-v2*` (**0 Job créé**) |
| `503` | `POLICY_DIVERGENT` | `true` | Politique active périmée (`fresh: false`) ou divergente entre mémoire, store SQLite compagnon et fichier surveillé (`replica_divergent: true`) |
| `503` | `SERVICE_UNAVAILABLE` | `true` | Erreur transitoire de transport/saturation/délai API Kubernetes, store SQLite compagnon indisponible ou échec du `GET` Kubernetes avec `job_uid` inconnu lors d'un `remove` |

## Périmètre du plafond de privilèges vs constructeur de Job Kubernetes

Deux couches de contrôle distinctes et complémentaires protègent les exécutions Mode 2 ; aucune ne se substitue à l'autre :

| Couche d'application | Ce qu'elle applique réellement | Ne peut pas être contournée par |
|---|---|---|
| **Plafond de privilèges des révisions politiques** (`Policy::parse_strict_aifm`, `src/policy.rs`) | Valide le schéma JSON fermé (`allowed_argv`, `denied_executables`, `deny_unknown_fields`, sans clés dupliquées, `<= 256 Kio`, `<= 256` entrées) ; impose le plancher obligatoire de `denied_executables` (`sh`, `bash`, `sudo`, `su`, `rm`, `dd`, `mkfs`, `curl`, `wget`, `docker`, `podman`, `nsenter`, `unshare`, `mount`, `umount`) ; bloque tous les shells, wrappers, interpréteurs (y compris préfixes versionnés), outils réseau/conteneur et binaires d'escalade de privilèges sur `allowed_executables` (`argv[0]`) **et sur l'ensemble d'`argv`** ; rejette les wildcards, chemins relatifs/hors répertoires système approuvés, traversées `..`, NUL et caractères de contrôle | `PUT /policy-revisions/{revision}` ou altération de `active_policy_json` dans SQLite (recontrôlé au démarrage) |
| **Constructeur de Job Kubernetes et prévol** (`KubernetesJobBackend` / `JobLaunchSpec`, `src/runtime/kubernetes/job.rs`) | Vérifie la `RuntimeClass` gVisor `node.k8s.io/v1` (nom, handler attendu, hors suppression) et le prévol `NetworkPolicy` `deny-all` pour `j05` ; impose des images épinglées `@sha256:...` présentes dans `kubernetes.allowed_images` ; impose `automountServiceAccountToken: false`, `enableServiceLinks: false`, `hostNetwork/hostPID/hostIPC/shareProcessNamespace: false`, `runAsNonRoot: true`, UID/GID `1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, volumes `emptyDir` bornés, `parallelism: 1`, `completions: 1`, `backoffLimit: 0`, `restartPolicy: Never`, `activeDeadlineSeconds` par profil et étanchéité stricte du jeton projeté | Une révision `PolicyAdmin` (le DTO politique ne dispose d'aucun champ permettant d'affaiblir gVisor, la NetworkPolicy, l'allowlist d'images, le montage ServiceAccount ou le contexte de sécurité Pod) |

## Profils canoniques de ressources et de sécurité (`AIFM-023` + `worker-missions.v2`)

Le Mode 2 accepte **exclusivement** les **6 noms de profil canoniques** suivants sur `POST /mission-operations` (toute autre chaîne ou alias non documenté est refusé par `400 INVALID_REQUEST`). Les 3 profils `AIFM-023` (`j05`, `readiness-probe`, `bootstrap-abc-v1`) demeurent strictement inchangés ; les 3 profils `worker-v2*` portent `worker-missions.v2` :

| Profil canonique | Contexte de sécurité | CPU / RAM / Disque éphémère / Deadline | Jeton ServiceAccount projeté et montage mTLS | Réseau et prévol `RuntimeClass` | Variables d'environnement conteneur |
|---|---|---|---|---|---|
| `j05` | Code métier isolé (`AIFM-023`) | `2 CPU` / `4096 MiB` / `10240 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `300 s` | **Zéro jeton projeté**, **zéro Secret mTLS**, **zéro `initContainer` `bootstrap`** (uniquement le conteneur `worker` durci) | **`RuntimeClass` gVisor obligatoire** + **`NetworkPolicy` `deny-all` vérifiée obligatoire** dans le namespace (`503 SANDBOX_NOT_QUALIFIED`, `retryable: false`, 0 Job créé si absent/divergent) | Uniquement les variables de corrélation non secrètes : `AIGUARD_MISSION_ID`, `AIGUARD_ATTEMPT_ID`, `AIGUARD_OPERATION_ID`, `AIGUARD_EXECUTION_MODE` |
| `readiness-probe` | Sonde de préparation bornée (`AIFM-023`) | `2 CPU` / `1024 MiB` (`1 GiB`) / `1024 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `120 s` (cible `256 PID`) | **Zéro jeton projeté**, **zéro Secret mTLS**, **zéro `initContainer` `bootstrap`** | Refus réseau par défaut ; `RuntimeClass` optionnelle si configurée | Aucun secret, aucun jeton projeté |
| `bootstrap-abc-v1` | Bootstrap AIFM C12 + Unleash (`AIFM-023`) | `2 CPU` / `2048 MiB` / `2048 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `300 s` | Projette un jeton ServiceAccount court (`identite-aifm`, monté en lecture seule sous `/run/aifm/identity/token`, mode `0400`, audience `projected_token_audience`, TTL `600..=3600 s`) **uniquement dans l'`initContainer` `bootstrap`** — JAMAIS dans `worker` ; **zéro Secret mTLS** | Egress restreint par NetworkPolicy cluster vers l'origine privée AIFM C12 (AC privée explicite) ; `RuntimeClass` optionnelle si configurée | Aucun credential de contrôle ai-guard ni d'API Kubernetes |
| `worker-v2` | `worker-missions.v2` (`workflow_run`, `automation_replay`, `commit_review` v2) | `2 CPU` / `2048 MiB` / `4096 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `600 s` | Jeton court projeté (`identite-aifm`, `/run/aifm/identity/token`, mode `0400`, rotation kubelet, audience AIFM hors API K8s) + Secret mTLS fermé (`identite-mtls-worker`, `/run/aifm/mtls/{tls.crt,tls.key,ca.crt}` seuls, mode `0400`, `optional: false`) montés **en lecture seule dans le conteneur `worker` principal** ; zéro `initContainer` `bootstrap` | **`RuntimeClass` `gVisor` ou `Kata` obligatoire** (`runsc`/`gvisor`/`kata`/`kata-*` ; `runc` refusé) + **`NetworkPolicy` `deny-all` ou C12 fermée obligatoire** (egress wildcard et `ipBlock` public refusés) + `worker_mtls_secret_name` et `egress_policy.c12_control_endpoint` requis (`503 SANDBOX_NOT_QUALIFIED`, 0 Job) | Commande `args: ["worker","mission"]` (`ENTRYPOINT` image conservé) ; corrélation non secrète + `AIGUARD_INSTALLATION_ID`, `AIGUARD_IMAGE_DIGEST`, `AIGUARD_ACTIVE_DEADLINE_SECONDS`, `AIGUARD_C12_BASE_URL`, `AIGUARD_POLICY_DIGEST`, `AIGUARD_BEARER_TOKEN_PATH`, `AIGUARD_WORKER_MTLS_{CERT,KEY,CA}_PATH`, `AIGUARD_WORKER_EGRESS_MODE=c12-only` (+ variables resume sur Pod 2) ; **zéro secret LLM/OAuth** |
| `worker-v2-j05` | `worker-missions.v2` diagnostic code isolé (`code_diagnostic_j05`) | `2 CPU` / `4096 MiB` / `10240 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `300 s` | Même montage lecture seule jeton projeté + Secret mTLS fermé dans le conteneur `worker` principal que `worker-v2` | Même prévol obligatoire `gVisor`/`Kata` + `NetworkPolicy` `deny-all`/C12 fermée + `worker_mtls_secret_name` + `egress_policy.c12_control_endpoint` que `worker-v2` | Mêmes `args` et variables non secrètes que `worker-v2` (`AIGUARD_WORKER_EGRESS_MODE=c12-only`) ; **zéro secret LLM/OAuth** |
| `worker-v2-web` | `worker-missions.v2` recherche Web (`web_research` / `unleash-browser`) | `2 CPU` / `4096 MiB` / `4096 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `600 s` | Même montage lecture seule jeton projeté + Secret mTLS fermé dans le conteneur `worker` principal que `worker-v2`, PLUS jeton projeté dédié (`web-egress-token`, `/run/aifm/web-egress/token`, audience `ai-guard-web-egress`) pour le médiateur CONNECT hors pod | **Médié hors pod** via `agentsandbox web-egress-mediator` (`POST /egress/mediated-connect`, dial sur IP épinglée, latence de révocation ≤ 30 s, ADR 0001 / OPUS-031) ; **refusé fail-closed** (`503 SANDBOX_NOT_QUALIFIED`, `reason: "web_egress_mediator_unavailable"`, 0 Job) si `egress_policy.web_egress_mediator` n'est pas configuré ; tout `ipBlock` public sur les workers est toujours refusé | Mêmes `args` et variables non secrètes que `worker-v2` (`AIGUARD_WORKER_EGRESS_MODE=c12-and-web-permits`) PLUS `HTTPS_PROXY`/`HTTP_PROXY` vers le médiateur et `NO_PROXY` pour C12 ; **zéro secret LLM/OAuth** |

## Schéma exact de configuration `AifmConfigV1` (`--aifm-config`)

Le Mode 2 s'active exclusivement par `--aifm-config <path>`, désignant un **fichier régulier privé en mode `0600`** (`<= 256 Kio`, hors Git, hors workspace et hors conteneurs workers). Chaque objet applique `#[serde(deny_unknown_fields)]`, refuse les clés JSON dupliquées à toute profondeur et limite la profondeur d'imbrication à `32`. Voir l'exemple public exécutable [docs/examples/aifm-config.example.json](examples/aifm-config.example.json).

### Clés de premier niveau (`AifmConfigV1`)

| Clé | Type et bornes | Description |
|---|---|---|
| `schema_version` | chaîne (exacte) | Doit valoir `"ai-guard.aifm-config.v1"` |
| `tenant_id` | UUID canonique non nul | Tenant primaire servi par cette instance gateway Mode 2 (ancré dans `aifm_meta.tenant_id` ; cible par défaut lorsqu'une requête omet `tenant_id`) |
| `allowed_tenant_ids` | tableau optionnel d'UUID (`0..=64`, défaut `[]`) | Liste blanche optionnelle d'UUID canoniques non nuls de tenants supplémentaires servis par cette installation (refuse `Uuid::nil()`, les doublons et `> 64` entrées ; le `tenant_id` primaire peut y figurer une fois). Chaque ressource, quota, volume, révocation, session UI proxy et entrée d'audit reste strictement isolé sous son tenant effectif ; le credential machine du tenant primaire peut cibler un tenant secondaire autorisé via `tenant_id` dans le corps ou l'en-tête optionnel `x-aiguard-tenant-id`, tandis qu'un credential secondaire reste strictement épinglé à son propre `tenant_id` et ne peut pas modifier la politique d'installation ni appeler `suspend-for-approval` (gel `ASTRA-009/010`). |
| `installation_id` | UUID canonique non nul | Unique installation servie par cette instance gateway Mode 2 |
| `state_dir` | chemin | Répertoire privé `0700` contenant la base compagnon `aifm_control.sqlite` (`0600`) |
| `checkpoint_budget_bytes` | entier optionnel `>= 67108864` (défaut `268435456`) | Plafond des archives de capture des ateliers persistants dans `state_dir` ; chaque capture en cours compte pour 64 Mio. Une capture qui le dépasserait renvoie `503` avant de démarrer. À garder sous la taille du volume d'état : sous un `emptyDir`, `statvfs` lit le disque du nœud et non `sizeLimit` (CLD-094). |
| `max_active_missions` | entier `1..=1000` | Plafond de missions actives simultanées appliqué atomiquement avant CREATE Kubernetes |
| `policy_freshness_window_seconds` | entier `1..=300` (défaut `30`) | Âge maximal d'`observed_at` avant passage de `fresh` à `false` et blocage des lancements |
| `watched_policy_file` | chemin optionnel | Fichier de politique surveillé pour la détection de dérive disque (utilise `--policy` par défaut s'il est omis) |
| `credentials` | tableau (`1..=256`) | Credentials machine scopés (`AifmMachineCredentialConfig`) |
| `kubernetes` | objet | Autorité Kubernetes, confiance TLS, credentials, identité workload, gVisor et allowlist d'images (`AifmKubernetesConfigV1`) |

### `credentials[]` (`AifmMachineCredentialConfig`)

| Clé | Type et bornes | Description |
|---|---|---|
| `credential_id` | chaîne (`1..=128`, `[A-Za-z0-9._-]`, unique) | Identifiant stable d'audit du credential |
| `principal_id` | UUID canonique non nul | Principal machine (pour `policy_admin`, doit égaler `administrator_id` dans les mutations de politique) |
| `tenant_id` | UUID canonique non nul | **Doit appartenir à `{tenant_id} ∪ allowed_tenant_ids`** (refusé au démarrage sinon) |
| `installation_id` | UUID canonique non nul | **Doit égaler `installation_id` de premier niveau** (refusé au démarrage sinon) |
| `role` | `"read"` \| `"policy_admin"` \| `"mission_operator"` | Rôle RBAC machine fermé |
| `token_file` | chemin (fichier régulier privé `0600`) | Secret Bearer lu strictement depuis un fichier (`16..=4096` octets ASCII imprimables, distincts entre entrées). **Un `token` inline n'est jamais accepté dans les fichiers de configuration.** |
| `mtls_allowed_identities` | tableau optionnel de chaînes (défaut `[]`) | Identités client mTLS autorisées pour ce credential (préfixes typés `spiffe://`/`uri:`, `dns:`, `cn:`, `sha256:`). Si non vide, tout appel sans certificat client mTLS correspondant est refusé (`403 FORBIDDEN`). |

### `kubernetes` (`AifmKubernetesConfigV1`) et `kubernetes.authority` (`KubernetesAuthorityV1`)

| Clé | Type et bornes | Description |
|---|---|---|
| `cluster_id` | chaîne (`1..=128`, sans contrôle) | Identifiant logique de cluster restitué dans les observations |
| `authority.version` | entier (exact `1`) | Version de schéma de `KubernetesAuthorityV1` |
| `authority.authority_id` | UUID canonique non nul | Identifiant immuable de l'autorité de contrôle |
| `authority.endpoint` | URL HTTPS (`<= 2048`, chemin `"/"`, sans query/fragment/userinfo) | Origine privée explicite de l'API Kubernetes (redirections et proxys d'environnement désactivés ; zéro découverte `kubeconfig`) |
| `authority.cluster_namespace_uid` | UUID canonique non nul | UID provisionné du namespace `kube-system` ancrant l'identité du cluster |
| `authority.namespace` | label DNS RFC-1123 (`<= 63`) | Namespace dédié aux missions (refuse `default`, `kube-system`, `kube-public`, `kube-node-lease`) |
| `authority.namespace_uid` | UUID canonique non nul (`!= cluster_namespace_uid`) | UID provisionné du namespace cible |
| `authority.trust_sha256` | 64 caractères hex minuscules (sans préfixe `sha256:`) | Empreinte SHA-256 du fichier CA privé épinglé (`ca_file`) |
| `ca_file` | chemin (privé `0600`, `<= 64 Kio`) | Chaîne PEM d'AC privée vérifiant le serveur API Kubernetes |
| `bearer_token_file` | chemin optionnel (privé `0600`, `<= 8 Kio`) | Mutuellement exclusif avec `client_cert_file` + `client_key_file` : jeton Bearer statique pour l'API Kubernetes |
| `client_cert_file` / `client_key_file` | chemins optionnels (privés `0600`, `<= 64 Kio` / `<= 16 Kio`) | Mutuellement exclusif avec `bearer_token_file` : certificat et clé client mTLS pour l'API Kubernetes |
| `worker_service_account` | label DNS RFC-1123 (`1..=63`) | Nom du `ServiceAccount` Kubernetes des Pods de mission (`automountServiceAccountToken: false`) |
| `workload_issuer` | chaîne (`1..=512`) | Émetteur OIDC/ServiceAccount attendu publié dans `WorkloadIdentityV1` |
| `projected_token_audience` | chaîne (`1..=128`, ASCII imprimable) | Audience AIFM dédiée des jetons projetés `bootstrap-abc-v1` et `worker-v2*` (jamais l'audience de l'API Kubernetes ; refusé fail-closed sur `worker-v2*`) |
| `projected_token_expiration_seconds` | entier `600..=3600` (défaut `600`) | Durée de vie courte du jeton projeté pour `bootstrap-abc-v1` et `worker-v2*` |
| `gvisor_runtime_class_name` | label DNS RFC-1123 optionnel | Nom de la `RuntimeClass` `node.k8s.io/v1` configurée (obligatoire pour `j05` et `worker-v2*`, ex. `"gvisor"` ou `"kata-containers"`) |
| `gvisor_runtime_class_handler` | chaîne optionnelle (`1..=128`, ASCII imprimable) | `RuntimeClass.handler` attendu (obligatoire pour `j05` et `worker-v2*` ; `worker-v2*` n'accepte que la liste blanche gVisor/Kata `runsc`/`gvisor`/`kata`/`kata-*`) |
| `worker_mtls_secret_name` | sous-domaine DNS RFC-1123 optionnel (`1..=253`) | Secret Kubernetes portant le triplet mTLS worker fermé (`tls.crt`, `tls.key`, `ca.crt`) monté en lecture seule (`0400`, `optional: false`) sous `/run/aifm/mtls` dans les Pods `worker-v2*` (**obligatoire pour `worker-v2*`**, jamais monté dans `j05`, `readiness-probe` ni `bootstrap-abc-v1`) |
| `allowed_images` | tableau (`1..=64`) de `{ image_digest, image_ref }` | Liste fermée d'images immuables où `image_digest` vaut `"sha256:<64 hex>"` et `image_ref` (`<= 256` car.) se termine par `@<image_digest>` |

## Intégrité au démarrage, redémarrage `--policy` et audit compagnon

### Comportement de la graine `--policy` au redémarrage Mode 2 (`11-017`)

À la première initialisation de `aifm_control.sqlite`, `--policy` amorce la révision `1` / génération `1` avec une source durable `active_policy_source = "file"` (lorsqu'un fichier surveillé est attaché) ou `"bootstrap"`. Lors de tout redémarrage Mode 2 ultérieur sur ce store compagnon existant :

- **Source durable `"file"`** : si `--policy` (ou `watched_policy_file`) a changé sur disque par rapport à l'`active_policy_sha256` durable, **le démarrage échoue fermé (fail-closed)** avec un diagnostic explicite afin d'interdire toute dérive silencieuse entre disque et état durable.
- **Source durable `"api"`** : dès qu'un `policy_admin` a activé une révision via `POST /policy-activations`, le démarrage conserve la révision API durable comme seule autorité et **annonce explicitement que `--policy` est une graine initiale désormais supplantée par la révision API durable** (sans jamais rétrograder la politique AIFM active vers le fichier initial, tandis que les lancements humains `owned_sources` continuent d'utiliser `--policy`).

### Intégrité du store compagnon au démarrage et ancre anti-troncature (`11-007`, `11-008`)

À chaque réouverture de `aifm_control.sqlite` en Mode 2 :
1. **Liaison installation/tenant** : vérifie la concordance stricte de `aifm_meta.{installation_id, tenant_id}` avec `--aifm-config`.
2. **Intégrité de la politique active** : recalcule le SHA-256 canonique de `aifm_meta.active_policy_json` contre `active_policy_sha256`, recoupe la ligne correspondante de `policy_revisions` et revalide la politique par `Policy::parse_strict_aifm` — avec refus fail-closed en cas d'altération ou de violation du plafond de privilèges.
3. **Ancre d'audit anti-troncature** : rejoue l'intégralité de la chaîne de hachage append-only `aifm_audit_events` depuis `seq = 1` (`prev_hash = GENESIS_HASH`), recalcule chaque lien SHA-256 et vérifie que le couple final `(seq, hash)` concorde avec l'ancre `(audit_head_seq, audit_head_hash)` conservée dans `aifm_meta` — détectant toute troncature, suppression ou réécriture silencieuse.
4. **Audit plafonné des refus `401`/`403`** : les refus d'authentification et d'autorisation sont journalisés durablement dans `aifm_audit_events` (expurgés par `Redactor`) sous un plafond de débit borné.
5. **Rétention** : la passerelle ne supprime jamais de ligne de `aifm_audit_events` ; le journal dure autant que `aifm_control.sqlite` et sort de la rétention d'audit du Store. Les tickets et sessions UI sont purgés une heure après leur expiration, à l'émission de ticket suivante (voir [`PERSISTENT_WORKSPACES_V1.md`](engineering/PERSISTENT_WORKSPACES_V1.md)).

## Séquence d'interopérabilité AIFM C12 et Unleash

Références d'interopérabilité figées pour ce lot :
- **AIFM C12** : révision `ab422e31` — routes internes existantes `POST /internal/v1/worker-missions/fetch`, `POST /internal/v1/worker-missions/acknowledge`, `POST /internal/v1/worker-missions/acknowledgement`, et contrat prévu `claim-start` distinguant `emit_once` et `already_consumed`.
- **Unleash** : révision `c6ce57da` — relectures daemon `Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion`.

```mermaid
sequenceDiagram
    participant Op as "AIFM Control (policy_admin / mission_operator)"
    participant AG as "ai-guard Gateway Mode 2"
    participant K8s as "Kubernetes API (batch/v1, core/v1, node.k8s.io/v1)"
    participant Pod as "Worker Pod (bootstrap-abc-v1 / j05)"
    participant C12 as "AIFM C12 (ab422e31)"
    participant Unl as "Unleash Daemon (c6ce57da)"

    Op->>AG: "PUT /policy-revisions/{rev} + POST /policy-activations (expected_generation>=1)"
    Op->>AG: "GET /policy-observation (fresh=true, replica_divergent=false)"
    Op->>AG: "POST /mission-operations (ai-guard.mission-operation-request.v1)"
    AG->>AG: "Contrôle auth, scope, politique, image, quota, gVisor/NetworkPolicy + pré-CREATE"
    AG->>K8s: "POST batch/v1 Jobs (backoffLimit=0, automountServiceAccountToken=false)"
    AG->>K8s: "Observe Job UID et Pod UID vérifié par ownerReferences indépendamment"
    Op->>AG: "GET /mission-operations/{op_id} (job_uid, pod_uid)"
    Pod->>C12: "POST /internal/v1/worker-missions/fetch (jeton projeté bootstrap-abc-v1)"
    C12->>AG: "GET /missions/{mission_id}/admission (observe_admission)"
    AG-->>C12: "ai-guard.mission-admission.v1 (accepted=true, identity.instance_id=pod_uid)"
    Pod->>C12: "claim-start (prévu) -> emit_once | already_consumed"
    Note over Pod,Unl: "Zéro tâche métier avant confirmation emit_once"
    Pod->>Unl: "Hello / GetWorkflowValidation / PublishWorkflowVersion / GetWorkflowVersion"
    Pod->>C12: "POST /internal/v1/worker-missions/acknowledge & acknowledgement"
    Op->>AG: "POST /cancel (révocation immédiate) puis POST /remove (preconditions.uid)"
    AG->>K8s: "DELETE batch/v1 Jobs (preconditions.uid) + observation d'absence"
    AG->>AG: "Persiste cleanup_confirmed=true et libère le quota"
```

### Invariants de coordination C12 et Unleash

1. C12 doit consulter l’endpoint d’admission décrit en section 8 et vérifier `accepted == true`, `identity.instance_id == pod_uid observé`, `issuer`, `subject`, `tenant_id`, `installation_id` et `mission` avant de remettre la mission au worker.
2. **Barrière `emit_once` / `already_consumed`** : aucune tâche métier ne démarre avant réception explicite d'`emit_once` sur le contrat prévu `claim-start` ; un rejeu après perte d'ACK reçoit `already_consumed` et interdit tout double démarrage.
3. **Séparation des versions AIFM vs Unleash (`c6ce57da`)** : une release AIFM (ex. `abc@7`) est distincte de la version locale initiale (`1`) d'un daemon Unleash neuf. La publication de `abc@8` après attribution de `abc@7` laisse intacts les octets `fetch` de `abc@7` et bloque toute resoumission régressive tardive.
4. **Fixture synthétique `j05`** : le parcours nominal `j05` exerce `format_lot` (`LOT07 -> LOT-07`) dans un conteneur isolé gVisor, réseau `deny-all`, sans jeton projeté et sans `initContainer` `bootstrap`.

## Règles d'incident, d'arrêt et de reprise

Les archives de workspace portent le nom `ws-{workspace_id}-{unix_seconds}-{checkpoint_id}.tar.gz`. L’identifiant correspond au reçu, ce qui conserve deux fichiers distincts pour deux captures dans la même seconde. Seules les cinq archives les plus récentes de chaque espace sont conservées : les plus anciennes sont supprimées à l’enregistrement d’une nouvelle capture. L’ensemble des archives de l’installation, plus 64 Mio par capture en cours, reste sous `checkpoint_budget_bytes` (256 Mio par défaut) : au-delà, une capture renvoie `503` et les archives existantes sont conservées. Un kill confirmé efface toutes les archives de capture de l’espace et leurs reçus, et remet à NULL `latest_checkpoint_sha256` et `latest_checkpoint_bytes` ; le volume suit `remove_volume`.

Une lecture interrompue reprend au dernier octet copié. Le reçu exige une copie complète dans la limite de 64 Mio et la fin normale de la commande de capture.

1. **Dérive ou péremption de politique** : un écart sur `expected_policy_generation`/`policy_digest` renvoie `409 CONFLICT` ; une politique périmée ou divergente (`fresh: false` ou `replica_divergent: true`) renvoie `503 POLICY_DIVERGENT` (`retryable: true`) avec 0 Job créé. Relire `GET /policy-observation` avant de réessayer.
2. **Redémarrage du gateway Mode 2** : recharge la politique active durable depuis `aifm_control.sqlite` (en appliquant SHA-256, recoupement `policy_revisions`, `parse_strict_aifm`, ancre d'audit et règles `--policy`) et publie un nouvel `instance_id`. Les missions en cours restent lisibles et réconciliables.

Le compteur d’activité porte sur les espaces visibles et inclut les sandboxes dont la destruction est en cours.

## Vue Dashboard « Sandboxes Éphémères & Preuves d’Isolation »

Lorsque le Mode 2 (`--aifm-config`) est actif, le dashboard humain authentifié expose deux routes strictement bornées au tenant de l’identité vérifiée (`X-AI-Guard-Context`) :

- `GET /api/v1/human/ephemeral-sandboxes` (`ai-guard.ephemeral-sandboxes.v1`) : exige un contexte `Administration` doté de `ReadTenantMetadata` (OPUS-030), et liste au plus les 100 dernières opérations du tenant (`PROVISIONING`, `RUNNING`, `AWAITING_APPROVAL`, `RESUMING`, `DESTROYING`, `DESTROYED`) avec leur durée de vie restante et les observations de nettoyage. Les badges décrivent le profil déclaré par le service. Le blocage par défaut, le relais C14, les restrictions système et la `RuntimeClass` exigent une vérification distincte sur le pod. Les filtres et les compteurs portent sur ces lignes. `residual_pods_total` compte les opérations dont l’absence de ressources reste à confirmer. Le nombre exact de pods nécessite un inventaire distinct.
- `POST /api/v1/human/ephemeral-sandboxes/{operation_id}/kill` exige un contexte `Administration` doté de `StopSession` (une mission n’a pas de propriétaire humain), avec revalidation du contexte PNC-G4. Une demande d’arrêt peut encore renvoyer `DESTROYING`. `DESTROYED` exige `resources_absent`, `cleanup_confirmed` et zéro pod résiduel. La seule fin de mission laisse le nettoyage incertain.

Si la lecture échoue, le panneau propose de réessayer et retire les compteurs, les détails et les commandes jusqu’à la prochaine lecture réussie.

En Mode 1 autonome (sans `--aifm-config`), `enabled` vaut `false` et le panneau reste masqué pour préserver une interface locale épurée.
3. **`POST /mission-operations` incertain (réponse CREATE perdue)** : l'appelant rejoue exactement la même requête avec le **même `operation_id`** ou interroge `GET /mission-operations/{operation_id}`. Le contrôle inspecte Kubernetes par `job_name` déterministe avant toute décision et ne crée jamais un second Job.
4. **Pod `Pending` ou remplacé** : `pod_uid` reste `null` jusqu'à observation. Si un second `pod_uid` apparaît, l'admission bascule immédiatement à `accepted: false` (`pod_replacement_detected: true`).
5. **Arrêt ordonné (`cancel` puis `remove`)** : appeler `POST /cancel` avec un `request_id` distinct pour révoquer immédiatement l'admission (`202 Accepted`), puis `POST /remove` (`202 Accepted`) pour la suppression préconditionnée par UID. Si le `GET` Kubernetes échoue alors que `job_uid` est inconnu, `remove` propage `503 SERVICE_UNAVAILABLE` au lieu de présumer l'absence. Le quota est libéré **uniquement** après que `GET /mission-operations/{operation_id}` confirme l'absence du `job_uid` exact et de tous ses Pods possédés.

## Frontière de qualification : mocks loopback locaux vs cluster réel (G11)

Conformément à [AGENTS.md](../AGENTS.md), les tests logiciels avec mocks et la qualification sur cluster réel sont strictement séparés :

- **Niveau 1 — Tests d'intégration logiciels avec mocks loopback locaux (`tests/aifm_023_integration.rs`)** :
  - Les tests appellent le routeur Axum dans leur processus et exercent le store SQLite Mode 2, la politique en mémoire et le client Kubernetes. `MockK8sServer` écoute en HTTPS sur loopback. `MockC12Server` exige un certificat client sur son écouteur HTTPS et interroge le routeur d'admission dans le processus. `MockUnleashDaemon` calcule le résultat de publication en mémoire. La fonction Rust `run_j05_format_lot_suite` produit les deux résultats de formatage J05 dans le processus de test. [Source du test d’intégration](../tests/aifm_023_integration.rs)
  - Les assertions couvrent la fermeture des routes Mode 2, les permissions machine, l'activation et le rejeu de politique, les réponses d'erreur, les contrôles de schéma, la réservation et la libération des missions. Le test de découplage appelle `/api/v1/decide` sur le routeur du harnais avant et après une activation Mode 2. Le lancement humain authentifié sur un gateway owned demande sa propre preuve d’exécution.
  - **Ne prouve PAS** : le confinement noyau Linux gVisor (`runsc`) réel, l'application effective des `NetworkPolicy` par un CNI réel, la projection réelle de jeton par kubelet/apiserver, la tenue physique CPU/RAM/OOM/PID/disque sur nœud Linux, ni l'interopérabilité réseau inter-machines contre un vrai service AIFM C12 et un vrai daemon Unleash.
- **Niveau 2 — Qualification sur cluster Kubernetes réel + gVisor + inter-machines (requise pour G11)** :
  - Exige un cluster Kubernetes réel avec `RuntimeClass` gVisor active, CNI appliquant `deny-all` sur `j05` et egress C12 restreint sur `bootstrap-abc-v1`, vrais services AIFM C12 (`ab422e31` + `claim-start`) et Unleash (`c6ce57da`), chaînes d'AC privées et images épinglées par digest.
  - **État actuel : `NOT_RUN` — le gate G11 demeure explicitement `BLOCKED`** dans [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md). Voir la matrice complète dans [TEST_STRATEGY.md](engineering/TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation).
