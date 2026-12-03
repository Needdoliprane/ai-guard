# Intégration AIFM-023 (Kubernetes, Unleash) et dualité de déploiement

Décision du mainteneur du 2 décembre 2026 (ticket `AIFM-023`). **Contrat produit canonique, cible à implémenter et qualifier.** Il définit la dualité de déploiement d'ai-guard depuis l'unique binaire Rust `agentsandbox` (Mode 1 Standalone autonome et Mode 2 Composant d'AIFM sur Kubernetes), les huit routes de contrôle machine scopées par installation, les schémas JSON fermés, le confinement `batch/v1` Job / `core/v1` Pod avec gVisor, la séquence d'interopérabilité avec AIFM C12 et Unleash, ainsi que la séparation stricte entre tests simulés/mockés et qualification sur cluster réel.

Ce document décrit un contrat cible et ses invariants ; sa rédaction ne prouve ni l'exécution des tests logiciels ni la qualification sur cluster réel. Le gate **G11 reste explicitement `BLOCKED`** tant qu'une qualification sur cluster Kubernetes réel avec gVisor et exécution inter-machines AIFM C12 / Unleash n'a pas été exécutée et prouvée dans [VALIDATION.md](engineering/VALIDATION.md).

Références liées :
- [Consignes de développement](../AGENTS.md)
- [Contrat d'architecture — dualité Standalone / AIFM](engineering/ARCHITECTURE_CONTRACT.md#dualité-de-déploiement--standalone-local-et-composant-aifm-aifm-023)
- [Décision datée du 2 décembre 2026](engineering/DECISIONS.md#2-décembre-2026--intégration-aifm-023-kubernetes-unleash-et-dualité-standalone--composant-aifm)
- [Contrat API — routes Mode 2 AIFM](api.md#mode-2--contrôle-machine-aifm-par-installation--aifm-023)
- [Matrice d'acceptation AIFM-023](engineering/TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation)
- [Gates de qualification production (G11)](engineering/PRODUCTION_READINESS.md)
- [Fiche de retour à l'équipe AIFM](engineering/AIFM_023_HANDOFF_RETURN.md)

## Dualité de déploiement depuis un binaire unique (`agentsandbox`)

ai-guard fonctionne selon **deux modes explicites** portés par le **même binaire Rust** (`agentsandbox`), en conservant l'intégralité des invariants V1 de sûreté, d'isolation multi-tenant, de durabilité et d'audit obligatoire. Aucun fork produit, aucune compilation conditionnelle séparée et aucune régression du mode autonome ne sont admis.

| Dimension | Mode 1 — Standalone (« PC de Michel » / poste local autonome) | Mode 2 — Composant d'AIFM (AIFM-023, Kubernetes & Unleash) |
|---|---|---|
| Activation | Par défaut lorsque `--aifm-config` est omis (`GatewayState.aifm == None`) | Opt-in explicite au démarrage du gateway via `--aifm-config <path>` |
| Dépendances externes | **Zéro dépendance à AIFM ou Kubernetes** | API Kubernetes (`batch/v1`, `core/v1`, `node.k8s.io/v1`), interopérabilité AIFM C12 et Unleash |
| Stockage | `owned_sources` V1 : SQLite Store15/16 ou MySQL owned 14/15 (**100 % inchangé**, aucun DDL modifié) | **Store SQLite compagnon Mode 2 dédié** au contrôle AIFM ; Store15/16 reste strictement intact |
| Identité | Identité humaine locale nominative hors ligne ou SSO OIDC public PKCE S256 ; binding broker owned | Credentials machine dédiés scopés à `(tenant_id, installation_id)` avec rôles `Read`, `PolicyAdmin`, `MissionOperator` |
| Surface HTTP | API owned V1 et dashboard 360° ; toutes les routes `/api/v1/installations/{installation_id}/...` **échouent fermé (`404` / indisponible)** | Expose les 8 routes de contrôle machine `/api/v1/installations/{installation_id}/...` en complément des invariants gateway |
| Runtime d'exécution | Broker local Docker ou Podman rootless (`docker_minimal` / `podman_minimal`) | Backend Kubernetes `batch/v1` Job + `core/v1` Pod + vérification `RuntimeClass` gVisor |
| Guides et parcours existants | Guides opérateur Standalone et Store15/16 inchangés | Spécification présente et [fiche de retour AIFM-023](engineering/AIFM_023_HANDOFF_RETURN.md) |

### Invariants communs et non-régression Mode 1

- **Fermeture par défaut en Mode 1** : lorsque `--aifm-config` n'est pas fourni, `GatewayState.aifm` vaut `None`, aucun client Kubernetes n'est initialisé, aucun store compagnon Mode 2 n'est ouvert, et tout appel sous `/api/v1/installations/{installation_id}/...` reçoit un refus fermé (`404` / indisponible) sans effet de bord.
- **Séparation stricte du stockage** : le Mode 2 utilise sa propre base SQLite compagnon dédiée au contrôle des révisions de politiques, activations, décisions de mission, intentions pré-CREATE, observations, admissions et reçus de nettoyage. Aucune table, colonne ou migration DDL n'est ajoutée à Store15/16 ni au catalogue MySQL owned 14/15.
- **Sélection explicite au démarrage** : le Mode 2 n'est jamais activé par un header HTTP, un paramètre de requête, un champ JSON ou une découverte automatique d'environnement/kubeconfig.
- **Respect des invariants V1** : aucun secret dans les workers, aucun socket moteur dans les conteneurs applicatifs, aucune réintroduction des credentials legacy retirés `runner` et `viewer`, fail-closed sur audit/store/politique/qualification indisponibles, et séparation stricte entre demande, décision, intention, exécution observée et nettoyage confirmé.

## Identité machine Mode 2 et frontières de confiance

Les routes Mode 2 sont authentifiées par des **credentials machine dédiés et bornés**, distincts des identités humaines locales ou OIDC et distincts des credentials techniques legacy `runner`/`viewer` retirés par la [décision du 29 novembre 2026](engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright).

### Rôles machine scopés à `(tenant_id, installation_id)`

Chaque credential machine configuré dans `--aifm-config` est lié côté serveur à exactement un couple `(tenant_id, installation_id)` et à exactement un rôle fermé :

| Rôle machine | Routes autorisées | Interdictions explicites |
|---|---|---|
| `Read` | `GET .../policy-observation`, `GET .../mission-operations/{operation_id}`, `GET .../missions/{mission_id}/admission` | Aucune publication/activation de politique, aucun lancement, aucune annulation, aucune suppression |
| `PolicyAdmin` | `PUT .../policy-revisions/{revision}`, `POST .../policy-activations`, `GET .../policy-observation` | Aucun lancement, aucune annulation, aucune suppression de mission |
| `MissionOperator` | `POST .../mission-operations`, `GET .../mission-operations/{operation_id}`, `GET .../missions/{mission_id}/admission`, `POST .../cancel`, `POST .../remove`, `GET .../policy-observation` | Aucune publication ni activation de révision de politique |

### Règles de frontière de confiance

1. **Authentification avant parsing** : sur les 8 routes Mode 2, l'extraction et la validation du credential machine s'effectuent avant la validation des paramètres `Path` et avant la lecture/désérialisation JSON du corps (`401` si absent/invalide, `403` si rôle insuffisant).
2. **Périmètre imposé par le contrôle** : le `(tenant_id, installation_id)` de référence provient exclusivement du credential authentifié côté Rust. Toute divergence avec `{installation_id}` dans le chemin ou avec les identifiants du corps est refusée ; toute tentative d'accès aux ressources d'un autre tenant renvoie un **`404` opaque** afin de ne pas divulguer l'existence de la ressource.
3. **Étanchéité vis-à-vis des workers** : aucun credential machine (`Read`, `PolicyAdmin`, `MissionOperator`), aucun credential d'accès à l'API Kubernetes et aucune clé de contrôle ai-guard ne sont jamais injectés dans un Pod worker (ni par variable d'environnement, ni par argument, ni par Secret/ConfigMap monté).
4. **Absence d'escalade vers les routes humaines ou broker** : un credential machine Mode 2 n'accorde aucun accès aux routes humaines `/api/v1/human/*`, au dashboard 360°, ni aux routes broker Standalone. Réciproquement, une identité humaine locale/OIDC n'accorde aucun accès implicite aux 8 routes machine Mode 2.
5. **Rejet des schémas ouverts** : tous les corps JSON Mode 2 sont des schémas fermés (`deny_unknown_fields`), bornés en taille et profondeur, sans membres dupliqués ni données résiduelles, avec masquage des secrets avant toute persistance ou réponse d'erreur.

## Routes de contrôle machine Mode 2

Toutes les routes ci-dessous sont exposées sous le préfixe exact `/api/v1/installations/{installation_id}` uniquement lorsque le gateway démarre avec `--aifm-config <path>`. Aucun alias `/api/...` n'est exposé.

| # | Méthode et route sous `/api/v1/installations/{installation_id}` | Rôles admis | Rôle métier principal | Statuts nominaux / clés |
|---|---|---|---|---|
| 1 | `PUT /policy-revisions/{revision}` | `PolicyAdmin` | Enregistrement immuable d'une révision de politique vérifiée | `201`, `200` (replay), `400`/`422`, `409` |
| 2 | `POST /policy-activations` | `PolicyAdmin` | Activation CAS (`expected_generation`) atomique durable + `ArcSwap` | `200`, `404`, `409`, `503` |
| 3 | `GET /policy-observation` | `Read`, `PolicyAdmin`, `MissionOperator` | Observation en direct de l'autorité active en mémoire et de sa fraîcheur | `200`, `503` |
| 4 | `POST /mission-operations` | `MissionOperator` | Admission fermée (`ai-guard.mission-operation-request.v1`), pré-CREATE et lancement Job | `202`, `200` (replay), `404`, `409`, `429`, `503` |
| 5 | `GET /mission-operations/{operation_id}` | `Read`, `MissionOperator` | Observation durable + UIDs Kubernetes indépendants (`ai-guard.mission-observation.v1`) | `200`, `404`, `503` |
| 6 | `GET /missions/{mission_id}/admission` | `Read`, `MissionOperator` | Contrat d'admission consommé par AIFM C12 (`ai-guard.mission-admission.v1`) | `200`, `404`, `503` |
| 7 | `POST /mission-operations/{operation_id}/cancel` | `MissionOperator` | Révocation immédiate d'admission + demande de terminaison préconditionnée | `200`, `202`, `404`, `409`, `503` |
| 8 | `POST /mission-operations/{operation_id}/remove` | `MissionOperator` | Suppression préconditionnée par UID, observation d'absence et libération quota | `200`, `404`, `409`, `503` |

### 1. `PUT /api/v1/installations/{installation_id}/policy-revisions/{revision}`

- **Rôle requis** : `PolicyAdmin`.
- **Objet** : stocker de façon immuable une révision nommée `{revision}` pour l'installation authentifiée.
- **Corps fermé** : contient le contenu encodé en Base64 (`content_base64`), l'empreinte attendue (`content_sha256`, 64 caractères hexadécimaux minuscules) et les métadonnées versionnées de révision.
- **Vérifications côté Rust** :
  1. Décodage strict de `content_base64` et recalcul indépendant du SHA-256 ; toute divergence avec `content_sha256` est refusée (`400`/`422`).
  2. Validation complète de la grammaire de politique.
  3. Vérification du **plafond de privilèges** : une révision ne peut jamais désactiver le confinement gVisor pour `j05`, autoriser des images non épinglées par digest, ouvrir le réseau du contexte métier, autoriser `automountServiceAccountToken: true`, ni lever un invariant de sécurité V1.
- **Idempotence et conflits** :
  - Première persistance durable de `{revision}` : **`201 Created`**.
  - Rejeu exact (même `{revision}`, même contenu décodé / même `content_sha256`) : **`200 OK`** sans écriture dupliquée.
  - Même `{revision}` avec un contenu ou digest divergent : **`409 Conflict`**, sans écraser la révision existante.

### 2. `POST /api/v1/installations/{installation_id}/policy-activations`

- **Rôle requis** : `PolicyAdmin`.
- **Objet** : promouvoir une révision déjà stockée comme autorité de politique active via un **Compare-And-Swap (CAS)** strict sur `expected_generation`.
- **Corps fermé** : `revision`, `content_sha256`, `expected_generation` (entier monotone ; `0` pour la première activation), et identifiant d'opération d'idempotence.
- **Atomicité et bascule mémoire** :
  1. Transaction durable dans le store compagnon Mode 2 vérifiant l'existence de la révision exacte, la concordance de son `content_sha256` et l'égalité exacte de la génération courante avec `expected_generation`.
  2. Incrément monotone vers `policy_generation = expected_generation + 1` et écriture durable de l'activation.
  3. Mise à jour atomique en mémoire de l'autorité active via **`ArcSwap`** uniquement après validation du commit durable.
- **Réconciliation au redémarrage** : au redémarrage du gateway Mode 2, le processus recharge l'état d'activation durable depuis le store compagnon, vérifie l'intégrité du digest de la révision active et génère un nouvel `instance_id` de processus. Un store incohérent ou illisible maintient l'autorité indisponible (fail-closed).
- **Réponse** : retourne notamment `installation_id`, `revision`, `content_sha256`, `policy_generation` (nouvelle génération), `activated_at` et `instance_id`. Une `expected_generation` périmée ou un contenu divergent renvoie **`409 Conflict`**.

### 3. `GET /api/v1/installations/{installation_id}/policy-observation`

- **Rôles requis** : `Read`, `PolicyAdmin` ou `MissionOperator`.
- **Objet** : exposer l'observation en direct de l'autorité de politique effectivement détenue en mémoire par cette instance de gateway.
- **Champs fermés de la réponse** :
  - `installation_id` : identifiant d'installation authentifié.
  - `revision` : révision de politique actuellement active.
  - `content_sha256` : empreinte SHA-256 vérifiée du contenu actif.
  - `policy_generation` : génération monotone active.
  - `observed_at` : horodatage UTC RFC3339 de l'observation.
  - `instance_id` : identifiant unique de l'instance vivante du gateway.
  - `freshness_window_seconds` : fenêtre de fraîcheur configurée.
  - `fresh` : booléen attestant que l'autorité observée en mémoire concorde avec le store durable et demeure dans sa fenêtre de fraîcheur.
- **Règle fail-closed** : si aucune politique n'est activée, si la politique en mémoire diverge du store durable ou si `fresh` vaut `false`, tout nouveau lancement sur `POST /mission-operations` est **refusé** avant tout appel Kubernetes.

### 4. `POST /api/v1/installations/{installation_id}/mission-operations`

- **Rôle requis** : `MissionOperator`.
- **Schéma fermé d'entrée** : `ai-guard.mission-operation-request.v1`.
- **Champs clés contrôlés** : `schema` (`"ai-guard.mission-operation-request.v1"`), `operation_id` (UUID canonique), `mission_id`, `tenant_id`, `installation_id`, `profile` (`bootstrap-abc-v1` | `j05` | `readiness-probe`), `expected_policy_generation`, `expected_policy_sha256`, `expires_at`, `image` (digest épinglé `@sha256:...`), `service_identity` (issuer/subject/audience attendus), et `assignment` (payload de mission structuré).
- **Chaîne de validation fail-closed (avant toute création Kubernetes)** :
  1. Validation de l'identité de service et concordance stricte avec `(tenant_id, installation_id)` authentifié (`404` opaque si tenant étranger, `403`/`400` sur discordance de périmètre ou d'identité).
  2. Vérification de l'expiration (`expires_at` non dépassé, horloge valide).
  3. Relecture de l'autorité active en mémoire et durable : `fresh == true`, `policy_generation == expected_policy_generation` et `content_sha256 == expected_policy_sha256` (sinon **`409`** pour dérive de politique ou **`503`** si politique indisponible/périmée).
  4. Vérification de la conformité du profil (`bootstrap-abc-v1`, `j05`, `readiness-probe`), des bornes de ressources et de l'épinglage par digest `@sha256:...` de l'image demandée.
  5. Vérification du **quota** disponible pour l'installation/tenant (**`429`** si saturé).
  6. Vérification de la qualification **`RuntimeClass` gVisor** : pour `j05` (et tout profil exigeant gVisor), contrôle que la `RuntimeClass` gVisor configurée est qualifiée et présente sur le cluster cible ; en son absence, refus immédiat **`503 SANDBOX_NOT_QUALIFIED`** avec **0 Job créé**.
  7. **Persistance durable avant effet** : tout refus métier/sécurité est enregistré durablement comme décision de refus ; toute acceptation engage atomiquement la décision, le quota et l'intention pré-CREATE (incluant le nom déterministe du Job) dans le store compagnon **avant** l'émission du `POST /apis/batch/v1/namespaces/{ns}/jobs`.
- **Idempotence et conflits** :
  - Première acceptation : **`202 Accepted`**.
  - Rejeu exact du même `operation_id` avec contenu canonique identique : **`200 OK`** (ou reprise idempotente de l'état/reçu existant sans créer un second Job).
  - Même `operation_id` avec contenu divergent : **`409 Conflict`**.

### 5. `GET /api/v1/installations/{installation_id}/mission-operations/{operation_id}`

- **Rôles requis** : `Read` ou `MissionOperator`.
- **Schéma fermé de sortie** : `ai-guard.mission-observation.v1`.
- **Contenu garanti** :
  - Décision durable (`decision`, `policy_generation`, `policy_sha256`, `operation_id`, `mission_id`, `profile`) et intention pré-CREATE (`job_name`, `namespace`, `state`).
  - Observation Kubernetes indépendante : **`job_uid` et `pod_uid` valent explicitement `null`** tant que l'objet correspondant n'a pas été réellement observé via l'API Kubernetes (un `POST .../jobs` envoyé ou en cours ne fabrique jamais un UID).
  - **Détection de remplacement de Pod** : si l'observation Kubernetes relève un `pod_uid` différent du `pod_uid` précédemment lié à la mission, le contrôle marque immédiatement l'ancien détenteur comme remplacé/invalidé et révoque son admission (`accepted: false`).
  - Reçus distincts : état d'annulation demandée (`cancel_requested`), reçu terminal observé (`terminal_receipt`), et reçu de nettoyage confirmé (`cleanup_receipt`).
- **Isolation** : un `operation_id` inexistant ou appartenant à un autre tenant/installation retourne **`404`** de façon indiscernable.

### 6. `GET /api/v1/installations/{installation_id}/missions/{mission_id}/admission`

- **Rôles requis** : `Read` ou `MissionOperator`.
- **Schéma fermé de sortie** : `ai-guard.mission-admission.v1`.
- **Consommateur cible** : directement consommable par **`observe_admission(mission_id)`** d'AIFM C12.
- **Structure fermée** :
  - `schema`: `"ai-guard.mission-admission.v1"`.
  - `admission_id`: identifiant stable de l'admission liée à cette tentative.
  - `mission`: objet complet `Assignment` de la mission admise.
  - `identity`: identité d'exécution vérifiée contenant exactement `issuer`, `subject`, `tenant_id`, `installation_id`, et `instance_id` (égal au **`pod_uid` observé** ; jamais un nom logique ou une déclaration du worker).
  - `accepted`: booléen d'autorité courante. Vaut `true` uniquement lorsque la décision est active, le Pod observé correspond au détenteur unique courant, la mission n'est ni expirée, ni annulée, ni révoquée, ni remplacée.
  - `revocation_reason` (chaîne fermée ou `null`) et `revoked_at` (RFC3339 UTC ou `null`) : renseignés dès que `accepted` passe à `false` (annulation explicite, remplacement de Pod, expiration, révocation opérateur ou terminaison).

### 7. `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/cancel`

- **Rôle requis** : `MissionOperator`.
- **Objet** : révoquer immédiatement l'admission d'une mission et déclencher sa terminaison Kubernetes préconditionnée.
- **Corps fermé** :
  - `cancel_operation_id` : UUID canonique distinct d'idempotence propre à l'annulation.
  - `expected_generation` : génération/révision attendue de l'opération.
  - `known_job_uid` / `known_pod_uid` : UIDs connus pour préconditionner l'effet (ou `null` si l'annulation survient avant observation).
  - `reason` : motif fermé ou borné de l'annulation.
- **Séquence atomique** :
  1. Persistance durable de la demande d'annulation et **révocation immédiate de l'admission** (`accepted = false`, `revocation_reason`, `revoked_at`) afin qu'un appel `observe_admission(mission_id)` par AIFM C12 refuse immédiatement le worker.
  2. Émission de la terminaison Kubernetes préconditionnée par UID connu (sans toucher un autre objet portant le même nom).
  3. **Séparation demandée vs observée** : l'état `cancel_requested` reste explicitement distinct de l'état terminal réellement constaté (`observed_terminal`) ; le quota n'est **pas** libéré par le seul `cancel`.
- **Idempotence** : le rejeu du même `cancel_operation_id` avec contenu identique renvoie le reçu d'annulation conservé ; un contenu divergent renvoie `409 Conflict`.

### 8. `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/remove`

- **Rôle requis** : `MissionOperator`.
- **Objet** : supprimer de manière sûre les ressources Kubernetes d'une tentative précise et libérer le quota uniquement après absence confirmée.
- **Corps fermé** : `remove_operation_id` (UUID canonique d'idempotence), `expected_job_uid` (obligatoire dès lors qu'un Job UID a été observé) et `expected_generation`.
- **Exécution préconditionnée** :
  1. Appelle `DELETE /apis/batch/v1/namespaces/{ns}/jobs/{name}` avec `preconditions.uid = expected_job_uid` (et `propagationPolicy` adaptée pour retirer les Pods dépendants).
  2. Si un autre objet ou une nouvelle tentative existe sous le même nom avec un UID différent, la précondition UID échoue côté API Kubernetes et **préserve intact** cet autre objet.
  3. Observe explicitement l'absence finale du Job exact et de ses Pods dépendants.
  4. Persiste le reçu durable de nettoyage (`cleanup_receipt`) et **libère le quota uniquement après cette confirmation durable**. Un nettoyage incomplet ou ambigu conserve le quota retenu (fail-closed).

### Synthèse des codes HTTP et erreurs fermées Mode 2

Les réponses d'erreur Mode 2 utilisent une enveloppe JSON fermée `{ "error": { "code": "...", "message": "..." } }`, sans trace interne, sans chemin système, sans corps Kubernetes brut et sans fuite de secret.

| Statut HTTP | Code fermé représentatif | Signification |
|---|---|---|
| `400` / `422` | `invalid_request`, `invalid_policy`, `privilege_ceiling_exceeded`, `unpinned_image_digest`, `expired_request` | Schéma fermé non respecté, champ inconnu/dupliqué, Base64/SHA-256 invalide, grammaire/plafond politique violé, image non épinglée `@sha256:...` ou requête expirée |
| `401` | `authentication_required` | Credential machine absent, malformé ou invalide (avant lecture du corps) |
| `403` | `forbidden`, `role_insufficient`, `service_identity_rejected` | Rôle machine insuffisant (`Read` sur mutation, `PolicyAdmin` sur mission, etc.) ou identité de service non admise |
| `404` | `not_found` | Ressource absente, route Mode 2 désactivée en Mode 1 (`--aifm-config` absent), ou ressource appartenant à un autre tenant/installation (refus opaque) |
| `409` | `idempotency_conflict`, `policy_generation_conflict`, `policy_digest_mismatch`, `state_conflict`, `uid_precondition_failed` | Même identité d'opération/révision avec contenu divergent, CAS périmé, dérive de politique active ou précondition UID non satisfaite |
| `429` | `quota_exceeded`, `rate_limited` | Plafond de missions/ressources simultanées atteint pour l'installation/tenant ou limite d'admission dépassée |
| `503` | `SANDBOX_NOT_QUALIFIED`, `policy_stale`, `policy_unavailable`, `store_unavailable`, `kubernetes_unavailable` | `RuntimeClass` gVisor absente/non qualifiée pour `j05` (0 Job créé), autorité de politique absente/périmée/divergente, store compagnon ou API Kubernetes indisponible |

## Backend Kubernetes `batch/v1` Job, `core/v1` Pod et confinement gVisor

### Nommage déterministe, pré-CREATE et réconciliation

- **Nom de Job déterministe** : dérivé de façon canonique de l'installation et de la tentative/opération (`aig-<hash-borné>` conforme DNS-1123 ≤ 63 caractères), afin que toute reprise puisse inspecter exactement l'objet ciblé.
- **Intention durable pré-CREATE** : avant tout envoi HTTP `POST /apis/batch/v1/namespaces/{ns}/jobs`, le store compagnon enregistre durablement l'intention (`job_name`, `namespace`, `operation_id`, `mission_id`, digest image, digest politique, profil, quota réservé).
- **Réconciliation d'un CREATE perdu** : si la réponse HTTP de l'API Kubernetes est perdue ou expire après l'envoi du CREATE, ai-guard interdit tout second lancement aveugle. La reprise lit d'abord `GET /apis/batch/v1/namespaces/{ns}/jobs/{name}` (et les Pods associés par sélecteur/ownerReference), corrèle l'annotation/label d'opération exact et enregistre le `job_uid`/`pod_uid` réellement observés — ou confirme l'absence avant toute décision ultérieure.

### Durcissement des spécifications Job et Pod

Chaque Job `batch/v1` créé par ai-guard Mode 2 applique les contraintes minimales suivantes :

- **Cycle de vie unique sans relance automatique** :
  - `spec.parallelism: 1`
  - `spec.completions: 1`
  - `spec.backoffLimit: 0`
  - `spec.template.spec.restartPolicy: Never`
  - `spec.activeDeadlineSeconds` borné selon le profil (`300` s pour `j05`).
- **Identité Pod et jeton ServiceAccount** :
  - `automountServiceAccountToken: false` systématique sur le Pod.
  - Aucun montage automatique du jeton Kubernetes API par défaut.
  - Uniquement pour le contexte **bootstrap** autorisé : volume `projected` contenant un jeton `serviceAccountToken` à durée courte avec l'**audience dédiée AIFM** (jamais l'audience de l'API Kubernetes) et la chaîne publique d'AC privée requise.
- **Isolation conteneur** :
  - `runAsNonRoot: true`, UID/GID non privilégiés explicites.
  - `readOnlyRootFilesystem: true` (seuls des volumes `emptyDir` explicitement bornés en taille sont montés si le profil l'exige).
  - `allowPrivilegeEscalation: false`.
  - `capabilities.drop: ["ALL"]`.
  - `seccompProfile.type: RuntimeDefault`.
  - Image exclusivement référencée par digest immuable `@sha256:...` (`imagePullPolicy: IfNotPresent` ou politique de registre privé épinglée).

### Qualification `RuntimeClass` gVisor

- Pour le profil `j05` (exécution de code métier isolé), le Pod spécifie explicitement la `runtimeClassName` gVisor configurée (ex. `gvisor`).
- Avant toute création de Job `j05`, le contrôle vérifie la qualification de cette `RuntimeClass` sur le cluster cible (objet `node.k8s.io/v1` `RuntimeClass` existant et conforme à la politique d'installation).
- Si la `RuntimeClass` gVisor est absente, illisible ou non qualifiée, le gateway répond immédiatement **`503 SANDBOX_NOT_QUALIFIED`**, persiste le refus durable et **ne crée aucun Job (0 Job créé)**. Aucun repli vers `runc` ou le runtime par défaut du nœud n'est jamais autorisé.

### Profils de ressources et séparation des contextes de sécurité

| Profil | Contexte de sécurité | CPU | Mémoire | Disque / PID / Durée | Réseau et jeton | `RuntimeClass` |
|---|---|---|---|---|---|---|
| `j05` | **Code métier** | `2 CPU` | `4096 MiB` | `10240 MiB` disque éphémère, `300 s` deadline | **Réseau coupé (`deny-all`)**, **aucun jeton projeté** | **gVisor obligatoire** (`503 SANDBOX_NOT_QUALIFIED` si absent) |
| `readiness-probe` | Sonde de préparation | `2 CPU` | `1 GiB` | `256 PID`, durée courte bornée | Réseau coupé par défaut, aucun jeton métier | Selon politique d'installation |
| `bootstrap-abc-v1` | **Bootstrap** | Borné par politique | Borné par politique | Borné par politique | **Egress restreint à l'origine privée AIFM C12**, jeton ServiceAccount projeté court à audience AIFM dédiée | Selon politique d'installation |

La séparation entre les deux contextes de sécurité est impérative :
1. **Contexte bootstrap** : peut atteindre exclusivement l'origine privée AIFM C12 sur TLS vérifié (AC privée explicite) en présentant son jeton ServiceAccount projeté à audience dédiée AIFM ; il n'exécute pas de code métier arbitraire.
2. **Contexte code métier** : réseau intégralement refusé (`deny-all` par NetworkPolicy et politique d'exécution), aucun jeton ServiceAccount projeté, aucun accès à C12, Unleash, l'API Kubernetes ou au gateway ai-guard.

## Séquence d'interopérabilité AIFM C12 et Unleash

Références d'interopérabilité figées pour ce lot :
- **AIFM C12** : révision `ab422e31` — routes internes existantes `POST /internal/v1/worker-missions/fetch`, `POST /internal/v1/worker-missions/acknowledge`, `POST /internal/v1/worker-missions/acknowledgement`, et contrat prévu `claim-start` distinguant `emit_once` et `already_consumed`.
- **Unleash** : révision `c6ce57da` — relectures daemon `Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion`.

```mermaid
sequenceDiagram
    participant Op as "AIFM Control (PolicyAdmin / MissionOperator)"
    participant AG as "ai-guard Gateway Mode 2"
    participant K8s as "Kubernetes API (batch/v1, core/v1)"
    participant Pod as "Worker Pod (bootstrap / j05)"
    participant C12 as "AIFM C12 (ab422e31)"
    participant Unl as "Unleash Daemon (c6ce57da)"

    Op->>AG: "PUT policy-revisions/{rev} + POST policy-activations (CAS)"
    Op->>AG: "GET policy-observation (fresh=true, generation, sha256)"
    Op->>AG: "POST mission-operations (ai-guard.mission-operation-request.v1)"
    AG->>AG: "Valide auth, policy, digest, quota, gVisor + persiste pre-CREATE"
    AG->>K8s: "POST batch/v1 Jobs (backoffLimit=0, automount=false)"
    AG->>K8s: "Observe Job UID et Pod UID indépendamment"
    Op->>AG: "GET mission-operations/{op_id} (job_uid, pod_uid observés)"
    Pod->>C12: "POST /internal/v1/worker-missions/fetch (jeton projeté audience AIFM)"
    C12->>AG: "GET /missions/{mission_id}/admission (observe_admission)"
    AG-->>C12: "ai-guard.mission-admission.v1 (accepted=true, instance_id=pod_uid)"
    Pod->>C12: "claim-start (prévu) -> emit_once | already_consumed"
    Note over Pod,Unl: "Zéro tâche métier avant confirmation emit_once"
    Pod->>Unl: "Hello / GetWorkflowValidation / PublishWorkflowVersion / GetWorkflowVersion"
    Pod->>C12: "POST /internal/v1/worker-missions/acknowledge & acknowledgement"
    Op->>AG: "POST cancel (si arrêt) puis POST remove (preconditions.uid)"
    AG->>K8s: "DELETE batch/v1 Jobs (preconditions.uid) + observation absence"
    AG->>AG: "Persiste cleanup_receipt et libère quota"
```

### Invariants de coordination C12 et Unleash

1. **Vérification d'admission par C12** : AIFM C12 ne fait jamais confiance à une auto-déclaration du worker ; il appelle `observe_admission(mission_id)` sur `GET /api/v1/installations/{installation_id}/missions/{mission_id}/admission` et vérifie `accepted == true`, la correspondance `identity.instance_id == pod_uid` observé, ainsi que `issuer`, `subject`, `tenant_id`, `installation_id` et `mission`.
2. **Barrière `emit_once` / `already_consumed`** : aucune tâche métier (ni publication de workflow, ni transformation J05) ne démarre avant réception explicite d'une confirmation `emit_once` sur le contrat `claim-start` prévu. En cas de perte d'ACK suivie d'un rejeu, la réponse `already_consumed` interdit un second démarrage métier.
3. **Distinction de versions AIFM vs Unleash (`c6ce57da`)** : une release AIFM nommée (ex. `abc@7`) est distincte du compteur interne d'un daemon Unleash fraîchement initialisé (version `1` sur première publication). Une tentative tardive ou régressive d'exécuter `abc@7` après activation/progression vers `abc@8` est refusée par contrôle de révision/génération.
4. **Fixture synthétique J05** : le parcours nominal J05 exerce le cas synthétique `format_lot` transformant `LOT07 -> LOT-07` dans un contexte code métier confiné gVisor (réseau coupé, aucun jeton projeté), avec relectures daemon Unleash (`Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion`) distinctes de l'exécution métier isolée.

## Paramètres opérationnels Mode 2

Le fichier privé désigné par `--aifm-config <path>` (mode strictement privé `0600`, hors dépôt Git, hors workspace et hors conteneurs workers) regroupe les paramètres d'exploitation suivants :

| Catégorie | Paramètre | Exigence et bornes |
|---|---|---|
| Activation | `--aifm-config <path>` | Absent en Mode 1 (`GatewayState.aifm == None`) ; obligatoire en Mode 2. Refus au démarrage si fichier illisible, lien symbolique interdit ou champ inconnu |
| Stockage compagnon | `companion_sqlite_path` | Base SQLite dédiée Mode 2 sur stockage local fiable du contrôle ; distincte de Store15/16 (zéro partage de fichier ni modification DDL de Store15/16) |
| Origines privées | `k8s_api_origin`, `aifm_c12_origin` (référence de politique), `unleash_daemon_origin` (si applicable au harnais) | Origines HTTPS privées explicites ; redirections et proxys d'environnement désactivés ; zéro découverte implicite de kubeconfig |
| Confiance TLS | `k8s_ca_pem_file`, chaînes d'AC privées explicites | Vérification stricte de la chaîne d'AC et du nom SAN/DNS ; aucune désactivation TLS, aucune clé privée d'AC distribuée, exclusion des racines WebPKI publiques non approuvées |
| Credentials machine | Références privées de fichiers par `(tenant_id, installation_id, role)` | Rôles `Read`, `PolicyAdmin`, `MissionOperator` ; secrets lus depuis fichiers privés dédiés (jamais inline dans des logs ou événements), bornés en taille |
| Politique et fraîcheur | `freshness_window_seconds` | Fenêtre bornée de validité de l'observation mémoire ; expiration de la fenêtre -> `fresh: false` et blocage des nouvelles missions |
| Horloge et délais | Délais connect/read HTTP, tolérance de dérive d'horloge, `activeDeadlineSeconds` | Délais bornés (aucune attente infinie) ; recul d'horloge détecté fail-closed ; `j05` plafonné à `300 s` |
| Kubernetes & gVisor | `namespace`, `runtime_class_gvisor`, `service_account_bootstrap`, `aifm_token_audience`, `token_ttl_seconds` | Namespace dédié lié à l'installation ; `RuntimeClass` gVisor vérifiée avant tout Job `j05` ; TTL court pour le jeton projeté bootstrap uniquement |
| Quotas | Plafonds par `(tenant_id, installation_id)` : missions actives, CPU, mémoire | Appliqués atomiquement avant CREATE ; libérés uniquement après `remove` confirmé |

## Règles d'arrêt, d'incident et de reprise

1. **Dérive ou péremption de politique** : si `expected_policy_generation` ou `expected_policy_sha256` ne correspond plus à la politique active, ou si `fresh == false`, `POST /mission-operations` échoue fermé (`409` ou `503`) sans toucher Kubernetes. L'opérateur relit `GET /policy-observation` avant toute nouvelle soumission.
2. **Redémarrage du gateway Mode 2** : à la réouverture, le gateway recharge la dernière activation durable depuis le store compagnon, vérifie son empreinte et publie un nouvel `instance_id`. Les opérations en cours restent lisibles et réconciliables ; aucune activation implicite n'est inventée.
3. **Perte de réponse sur `POST /mission-operations` (CREATE incertain)** : l'appelant rejoue exactement la même requête avec le **même `operation_id`** ou consulte `GET /mission-operations/{operation_id}`. Le contrôle inspecte le nom de Job déterministe côté Kubernetes pour réconcilier un CREATE perdu avant toute autre action ; aucun second Job n'est créé pour la même opération.
4. **Pod en attente (`Pending`) ou remplacé** : tant que le Pod n'est pas observé, `pod_uid` reste `null`. Si un second `pod_uid` apparaît pour la même tentative, l'ancien `pod_uid` est immédiatement invalidé et l'admission bascule à `accepted: false` avec motif explicite.
5. **Perte d'ACK côté AIFM C12** : lors d'une coupure après `claim-start` ou `acknowledge`, la reprise interroge l'état durable C12 ; `already_consumed` interdit de relancer le traitement métier.
6. **Arrêt ordonné et nettoyage (`cancel` puis `remove`)** :
   - Appeler `POST /cancel` avec son propre `cancel_operation_id` pour révoquer immédiatement `GET /missions/{mission_id}/admission` (`accepted: false`) et demander la terminaison préconditionnée par UID.
   - Attendre ou constater la fin, puis appeler `POST /remove` avec `expected_job_uid`. Le gateway émet `DELETE` avec `preconditions.uid`, vérifie l'absence du Job exact et de ses Pods dépendants, persiste le reçu de nettoyage et libère alors seulement le quota.
7. **Indisponibilité du store compagnon ou de l'API Kubernetes** : toute ouverture d'accès ou nouveau lancement est bloqué fail-closed (`503`). Conformément au [contrat d'architecture](engineering/ARCHITECTURE_CONTRACT.md#audit-indisponible-et-retrait-daccès), une révocation/annulation priorise le retrait d'accès immédiat en mémoire tout en signalant explicitement l'indisponibilité de durabilité afin que la réconciliation rattrape la clôture.

## Frontière de qualification : simulé/mocké vs cluster réel

Conformément aux règles d'honnêteté d'[AGENTS.md](../AGENTS.md), deux niveaux de preuve sont strictement séparés et ne sont jamais confondus :

- **Niveau 1 — Tests d'intégration logiciels simulés / mockés (hors cluster)** :
  - Utilisent le vrai binaire/routeur Rust `agentsandbox`, le vrai store SQLite compagnon Mode 2 et des pairs HTTP/TLS locaux **simulés/mockés** pour l'API Kubernetes, AIFM C12 et Unleash.
  - Prouvent : fermeture des routes Mode 2 en Mode 1 (`404`), intégrité inchangée de Store15/16, authentification/rôles/isolation inter-tenants, validation des politiques et CAS `ArcSwap`, idempotence et conflits `409`, quotas `429`, persistance pré-CREATE et réconciliation d'un CREATE perdu, détection de remplacement de Pod, refus `503 SANDBOX_NOT_QUALIFIED` sans création de Job, précondition `preconditions.uid` sur `remove`, et séquence logique C12/Unleash (`emit_once`/`already_consumed`, `abc@7` après `abc@8`, `LOT07 -> LOT-07`).
  - **Ne prouvent PAS** : l'isolation noyau gVisor effective, l'application des NetworkPolicies par un CNI réel, la projection réelle de jeton par kubelet/apiserver, la tenue physique CPU/RAM/OOM/PID/disque sur nœud Linux, ni l'interopérabilité réseau inter-machines avec un vrai service AIFM C12 et un vrai daemon Unleash.
- **Niveau 2 — Qualification sur cluster Kubernetes réel + inter-machines (requis pour G11)** :
  - Exige un cluster Kubernetes réel muni d'une `RuntimeClass` gVisor active, d'un CNI appliquant `deny-all` sur le contexte métier et l'egress restreint sur le contexte bootstrap, de vrais services AIFM C12 (`ab422e31` + `claim-start`) et Unleash (`c6ce57da`), et d'images épinglées par digest `@sha256:...`.
  - **État actuel : `NOT_RUN` — le gate G11 demeure explicitement `BLOCKED`** dans [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md). La matrice complète des 11 scénarios d'acceptation est tenue dans [TEST_STRATEGY.md](engineering/TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation).
