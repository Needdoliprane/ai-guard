# Contrat API locale — produit 0.0.1

En V1 native, le gateway fonctionne exclusivement en mode de sources possédées (`owned_sources`, profil par défaut et seul profil admis ; le mode `legacy`, les clés techniques partagées `runner`/`viewer` et les formats SQLite antérieurs à Store15 ont été retirés). Les routes humaines nominatives `/api/v1/human/*`, les routes OIDC `/auth/oidc/*`, les routes de politique egress `/api/v1/egress/policies/*`, les routes broker possédées `/api/v1/owned/brokers/*` et les sondes publiques `/healthz`, `/api/v1/status` et `/api/v1/gateway/status` constituent la surface active. Les anciennes routes techniques legacy listées plus bas à titre historique sont bloquées en amont par `route_gate` (`503 identity_unavailable`). Le gateway peut charger plusieurs identités et bases avec `--tenants-file` ; le [contrat multi-client](engineering/CLOUD_TENANCY.md) documente la configuration, la liaison durable et les limites. Les identifiants envoyés dans les requêtes ne choisissent jamais le tenant.

Gateway par défaut : `http://127.0.0.1:8787`. Le dashboard relaie les routes humaines et OIDC autorisées sous `http://127.0.0.1:4000`. La gateway et le dashboard ne fournissent aucune route d'exécution directe de commande moteur : seul le broker Rust de confiance pilote Docker/Podman. Pour la façade opt-in **Mode 3 — Unleash GuardPort v1 / v1.1** (`/v1/*`, TLS/mTLS natif, HMAC-SHA256 JCS, révocations et audit), voir [docs/unleash-guard-v1.md](unleash-guard-v1.md) · [docs/unleash-guard-v1.fr.md](unleash-guard-v1.fr.md).

<a id="build-status"></a>

## Identité publique du build / Public build identity

La version produit `0.0.1` est distincte des versions de protocole `/api/v1`,
DTO, Store et journaux. Les endpoints publics ci-dessous sont actifs dans le
gateway et le dashboard V1 (`front/src/build-identity.ts`). Les preuves datées
conservent leurs sources et leurs versions.

| Serveur joint / Server reached | GET/HEAD exact | Composant décrit / Reported component |
|---|---|---|
| Gateway | `/api/v1/status` | `gateway`, identité locale compilée / local compiled identity |
| Dashboard | `/api/v1/status` | `dashboard`, identité locale compilée / local compiled identity |
| Dashboard | `/api/v1/gateway/status` | `gateway`, lu depuis son upstream configuré fixe / read from its fixed configured upstream |

Ces GET/HEAD sont publics, sans Bearer, y compris dans le profil owned. Aucun alias
`/api/status` ou `/api/gateway/status` n'est déclaré. Le handler local ne lit
ni configuration, ni Store, ni audit ; il ne teste pas le gateway voisin.
Les protections HTTP/Origin communes restent appliquées. Une réponse décrit
le binaire qui répond, sans prouver santé, autorisation, compatibilité des
données, audit disponible ou readiness. `/healthz` conserve son contrat actuel.

These GET/HEAD requests disclose only static build metadata. Local dashboard status does
not describe its gateway. The dashboard's gateway-status read uses its one
configured upstream, fixes the path to `/api/v1/status`, drops query/fragment,
and forwards no caller credential, cookie or header. A query cannot select
another destination. Redirects and environment proxies are disabled. The whole
send/read/decode is bounded to 5 seconds and 8192 bytes, requires HTTP 200,
JSON and the exact gateway component; unavailable, old/incompatible or invalid
upstream responses produce **502**, without a guessed identity or fallback.
Responses use `Cache-Control: no-store` under the common HTTP protections.

Le DTO fermé `BuildStatusV1` a exactement cette forme ; l'exemple représente
un build sans annotation, pas une observation d'installation :

```json
{"schema_version":1,"product":"ai-guard","version":"0.0.1","component":"gateway","build":{"id":null,"revision":null}}
```

`schema_version=1`, `product=ai-guard`, `version` (SemVer ASCII borné à 64
caractères) et `component` sont obligatoires. `build.id` et `build.revision`
sont toujours présents, chaîne ou `null`. Un ID valide a 1–64 caractères
ASCII `[A-Za-z0-9._+-]` ; une révision valide a exactement 40 ou 64 caractères
hexadécimaux. Le lecteur refuse les champs inconnus, manquants, les formes
non objet et une identité de composant inattendue ; une version différente
mais valide reste sa vraie version. Les métadonnées de compilation absentes
ou malformées sont publiées comme `null`, jamais reconstituées depuis Git,
une horloge ou un serveur voisin.

All fields are required, including explicit nullable build fields. Metadata
is descriptive and public, not a signature, image digest, compatibility
certificate, execution permission or update notification. The normal Rust
build plan derives one common ID from its captured source for all components;
manual unannotated builds can report unknown. Compare the frontend bundle,
dashboard and gateway separately; never replace an older or missing identity
with a newer component's value. See the [English version/update guide](setup/release/README.md#versions-and-updates)
and [French guide](setup/release/README.fr.md#versions-and-updates).

## Identités

En V1 (`owned_sources`), les routes métier actives exigent `Authorization: Bearer <secret>` :
- **Identité humaine nominative** (credential local ou session OIDC admise) sur `/api/v1/human/*` et `/api/v1/egress/policies/*` (avec `X-AiGuard-Context` pour les routes de contexte).
- **Identité broker possédée** (credential enrôlé via `broker-identity enroll`) sur `/api/v1/owned/brokers/*`.
- **Exceptions publiques sans Bearer** : `GET`/`HEAD` `/healthz`, `/api/v1/status`, `/api/v1/gateway/status` ([décrits ci-dessus](#build-status)) et les sondes OIDC publiques (`GET /auth/oidc/status`, `GET /auth/oidc/cli-profile`, `POST /auth/oidc/start`, `GET /auth/oidc/callback`, `POST /auth/oidc/tokens`, `POST /auth/oidc/native-intent`). Aucun paramètre d'URL ne transporte un jeton métier.

Les anciens credentials techniques partagés `runner` et `viewer` (`--viewer-token-file`, `runner_token_file`, `viewer_token_file`) ont été **retirés en V1** : la configuration de démarrage les refuse (`OwnedTechnicalCredentialRefused`) et `route_gate` bloque toutes les anciennes routes techniques legacy ci-dessous avec `503 identity_unavailable` avant lecture du corps. Le dashboard (`dashboard --shared-tenants --human-source-mode owned_sources`) relaie uniquement les routes nominatives `/api/v1/human/*` et `/auth/oidc/*` de sa liste fermée.

Gateway et proxy dashboard refusent les champs `Authorization` multiples, y compris identiques. La syntaxe exacte `Bearer ` est conservée. **Les routes humaines et les handlers OIDC** utilisent un parseur Bearer borné à 1–16 384 octets, sans caractère de contrôle ni espace blanc. Le format local nominatif reste plus étroit. La configuration OIDC peut imposer une borne `max_token_bytes` inférieure, appliquée aux jetons fournisseur validés et aux jetons privés du corps de refresh/rotate. Le proxy d'authentification dashboard borne le header `Authorization` à 16 391 octets, préfixe compris ; le gateway valide ensuite le Bearer. Le profil `owned_sources` conserve la couverture de son index complet de démarrage et la revalidation de sa propre source, sans scan SQL voisin à chaque requête.

### Routes actives V1 (résumé) / Active V1 routes (summary)

| Famille / Family | Méthode et route | Identité / Identity | Rôle / Purpose |
|---|---|---|---|
| Public | `GET`/`HEAD` `/healthz`, `/api/v1/status`, `/api/v1/gateway/status` (dashboard) | Aucune / None | Santé mémoire et identité de build statique `BuildStatusV1` |
| OIDC | `GET /auth/oidc/{status,cli-profile,callback}`, `POST /auth/oidc/{start,tokens,refresh,logout,native-intent,admit,rotate}` | Public / session OIDC | Connexion Web/CLI PKCE S256 (SQLite owned ; indisponible sur MySQL owned) |
| Humain — identité & synthèse | `GET /api/v1/human/{identity,summary,resources,events,events/recent,events/{id},journal/trends,export,stream}` | Humain local ou OIDC | Contextes, Vue 360°, ressources, journal, tendances UTC, export et flux SSE métadonnées |
| Humain — registres | `GET /api/v1/human/workers`, `GET /api/v1/human/owned/brokers` | Humain local ou OIDC (Administration) | Registres workers et brokers possédés (`q=` recherche serveur 1–64 car.) |
| Humain — administration (lectures) | `GET /api/v1/human/admin/{quota,usage,memberships,grants,configuration,integrity}` | Humain local ou OIDC (Administration) | Quotas, allocations `billable=false`, appartenances, partages, config effective, vérification d'intégrité Store15/16 |
| Humain — administration (mutations) | `POST /api/v1/human/owned/admin/{memberships/{id},grants,workers/{id}/settle}` | Humain local (Administration) | Appartenances, partages délégués et règlement opérateur `settle_execution` (local uniquement) |
| Humain — sessions & conversation v2 | `GET /api/v1/human/owned/sessions/{targets,preparations/{op},messages/{op},{session_id}/conversation}`, `POST /api/v1/human/owned/sessions/{prepare,launch,messages,{session_id}/stop}` | Humain local ou OIDC (Personnel) | Découverte des cibles, préparation/lancement, consignes v2, timeline et arrêt STOP |
| Politiques egress (E1) | `POST /api/v1/egress/policies/{inspect,replace,revoke}` | Humain local (Administration) | Inspection (`approve_egress` ou `read_tenant_metadata`) et remplacement/révocation (`approve_egress`) des politiques E1 tenant/session utilisées par le broker `owned_execution` en mode `batch` (`broker_proxy_v1`, `network=none`) ; vues UI navigateur `egress_*` `NotInThisBuild` |
| Broker possédé | `/api/v1/owned/brokers/*` (`identity`, `self`, `heartbeats*`, `checkpoints*`, `launch-inbox`, `stop-inbox`, `launches/{op}*`, `supervised-reservations`, `workers/{id}/{arms*,armed-start-claims,transitions,settlements,events,provider-activity,export-requests,conversation-*,helper-*,egress-*}`, `relay-*`, `kubernetes/session-reservations*`) | Broker enrôlé (`owned_execution`) | Cycle complet de supervision Full3, conversation v2, relais et activité |

> **Routes techniques historiques (retirées en V1) :** Les routes ci-dessous appartenaient au profil `legacy` (`runner`/`viewer`) et renvoient toutes **`503 identity_unavailable`** en mode V1 `owned_sources` via `route_gate` (`src/api/human_sources.rs`) : `/api/{events,decide,identity,overview,agents,sandboxes,stream,export,integrity,workers*,quota,usage}`, `/api/v1/{events,events/batch,control/events,decide,identity,overview,agents,sandboxes,stream,export,integrity,workers*,quota,usage,federation/workers,brokers/*,relay/*,workload-bindings/*,kubernetes/session-reservations/*/control-recovery}` et `/api/v1/human/{brokers,federation/workers}`. Pour vérifier l'intégrité d'audit sur Store15/16 en V1, utiliser **`GET /api/v1/human/admin/integrity`** (contexte `Administration` avec `read_tenant_metadata`, local ou OIDC ; reçu durable obligatoire `read_receipt`, ou `agentsandbox verify-audit --credential-file …`).

<details>
<summary>Tableau historique pré-V1 (routes bloquées 503 en V1 <code>owned_sources</code>)</summary>

| Méthode et route (historique pré-V1) | Ancienne identité | Remplacement V1 |
|---|---|---|
| `POST /api/events`, `/api/v1/events/batch`, `/api/v1/control/events` | Runner (retiré) | `/api/v1/owned/brokers/workers/{id}/{events,provider-activity}` (broker possédé) |
| `POST /api/decide` | Runner (retiré) | `POST /api/v1/owned/brokers/launches/{operation_id}/decision` (broker possédé) |
| `GET /api/{events,stream,overview,agents,sandboxes,export}` | Viewer/Runner (retiré) | `/api/v1/human/{summary,resources,events,events/recent,journal/trends,stream,export}` |
| `GET /api/integrity`, `GET /api/v1/integrity` | Viewer/Runner (retiré) | `GET /api/v1/human/admin/integrity` (Administration + `read_tenant_metadata`) |
| `POST /api/workers/reservations`, `.../transitions` | Runner (retiré) | `/api/v1/owned/brokers/{supervised-reservations,workers/{id}/transitions}` |
| `GET /api/workers*`, `/api/quota`, `/api/usage` | Viewer/Runner (retiré) | `/api/v1/human/workers`, `/api/v1/human/admin/{quota,usage}` |

</details>

## Identités workload, registre et relais / Workload identities, registry and relay

Le schéma6 ajoute les bindings de credentials workload, le registre des brokers
et les échanges dirigés entre workers. Ces nouvelles routes existent uniquement
sous `/api/v1`, sans alias `/api`. Le [guide français](setup/workloads/README.fr.md)
et le [guide anglais](setup/workloads/README.md) donnent les routes, DTO, limites,
reçus, erreurs et procédures de migration/configuration. Le tenant vient de la
preuve authentifiée ; un credential humain, worker ou broker ne devient pas
une clé runner. Les collisions lisibles entre classes sont refusées, y compris
pour les anciennes empreintes workload conservées.

Schema6 introduces workload credential bindings, broker registration and directed
worker messaging. These routes are available only under `/api/v1`; see the
[English contract and operator guide](setup/workloads/README.md). The gateway
persists authorized operations and mandatory audit, and does not execute container
commands. Broker heartbeat assertions are separate from runtime observations.
The HTTP backend alone does not connect a `network:none` worker, deliver remote
federation or qualify a unified cloud dashboard. Those paths require their own
transport, authorization and runtime evidence.

### Admission du canal runtime / Runtime channel admission

Ces routes V1 sont réservées au runner authentifié du contrôle. Le tenant vient
de son identité ; aucun champ du corps ne choisit un tenant. Le transport
`/control` les classe dans la voie runner, sans les ajouter aux trois routes worker.

| Méthode / Method | Route | Entrée / Input | Effet durable / Durable effect |
|---|---|---|---|
| POST | `/api/v1/relay/channels/admissions` | `RelayChannelAdmissionV1` | Réserve sans permis exec / Reserves without an exec permit |
| POST | `/api/v1/relay/channels/{channel_id}/claims` | `RelayChannelClaimV1` | Claim exec unique / One-shot exec claim |
| POST | `/api/v1/relay/channels/{channel_id}/transitions` | `RelayChannelTransitionV1` | Transition de cycle / Lifecycle transition |
| POST | `/api/v1/relay/channels/{channel_id}/reconcile` | `RelayChannelReconcileV1` | Lecture historique exacte / Exact historical lookup |

Admission et claim frais répondent 201 ; leurs rejeux identiques répondent 200.
Une transition répond 200. Ces trois mutations renvoient des
`RelayChannelResultV1` fermés.
Le binding courant, l'instance worker, son Arm et l'audit durable sont recoupés
avant acceptation. Une réservation ou un reçu rejoué ne donne aucun nouveau
permis moteur. Une erreur de persistance refuse l'acceptation.

Fresh admission and claim return 201; identical replays return 200, as do lifecycle
transitions. A reservation does not authorize exec, and replay never issues
another fresh capability. Runner authentication precedes body parsing. The
current workload binding, worker incarnation, original Arm and mandatory audit
must agree. These control APIs alone do not connect a worker to the relay.
See the [typed contract](engineering/RELAY_ADMISSION.md),
[English guide](setup/relay/README.md#trusted-control-admission) and
[French guide](setup/relay/README.fr.md#admission-par-le-contrôle-de-confiance).

Le rapprochement répond 200 avec un `RelayChannelReconciliationV1` fermé.
Sa requête versionnée contient l'admission immuable exacte et, facultativement,
le claim ou la transition pendante exacte : type, UUID d'opération, contenu/hash
canonique et CAS. Ces champs servent uniquement à comparer les faits conservés.
Le `channel_id` du chemin est un UUID canonique non nul égal à celui de
l'admission ; aucun alias `/api`, query ou sélecteur de tenant n'est admis.
Tenant et namespace sont recoupés côté serveur dans le snapshot vérifié.

L'enveloppe porte `version`, `tenant_id`, `control_namespace_uuid`,
`admission_input_hash`, `audit_seq`, `audit_hash` et `outcome`. Le pending est
fermé par `kind:claim|transition` et `request`. Pour l'outcome `historical`, la
réponse sépare `admission_receipt` du résultat du pending : `recorded` porte son
propre reçu réel ; `inapplicable_cas` exige son absence et une révision du même
canal strictement supérieure à son CAS ; `inapplicable_state` exige son absence,
la révision exactement attendue et un état incompatible selon les mêmes règles
que les mutations. Un changement d'état augmente toujours la révision : une
ancienne Close au CAS1 face à Reserved/rev1 ne pourra donc jamais s'appliquer.
`unresolved` conserve l'intention inconnue lorsque ces preuves manquent.
Les résultats et résolutions utilisent un discriminant `kind`. Un UUID
enregistré avec un autre type ou contenu produit un conflit, jamais une
résolution sans effet. La tête d'audit seq/hash accompagne les faits du même
snapshot ; elle ne constitue ni nouveau reçu de mutation ni signature.

Reconciliation returns a closed `RelayChannelReconciliationV1` with HTTP 200.
It compares the exact immutable admission and optional typed pending claim or
transition, without applying either. An exact recorded pending returns its own
historical receipt. An absent pending is `inapplicable_cas` only when the same
verified snapshot has a channel revision strictly above its expected revision.
At the exact expected revision, an incompatible state yields `inapplicable_state`
using the mutation's shared state rules. Every state change advances the revision,
so a retained Close at CAS1 against Reserved/rev1 cannot later apply. Without
either proof it remains `unresolved`. A divergent operation identity is a conflict.
Preserve the original intention and persist its receipt or deterministic
resolution before replacing it. With no admission, `admission_unresolved` leaves
the owner `Unknown`. Only `admission_never_recorded_exact_terminal` establishes
that the exact admission was not recorded and can no longer be accepted: the
same checked transaction verifies the same worker/attempt/session, inspection,
StartedAt and durable terminal observation. It returns the real
`MutationReceiptV1` of that observation with the admission/channel/epoch/endpoint
identities and worker revision; it fabricates no channel receipt. A later
Reserve requires Running, and a terminal worker cannot be revived by Observe.
Incomplete or mismatched terminal evidence leaves `admission_unresolved`.
HTTP 404, an unavailable route, lost response or failed verification supplies
no such proof.

Cette lecture technique étroite de métadonnées suit le régime de
`worker_operation` : transaction et contrôles d'intégrité existants, sans créer
de fait de canal, de claim ou de reçu d'accès. Ce régime ne s'étend pas aux
lectures humaines ni à l'inbox. Elle reste
accessible après terminal, expiration/révocation du workload ou désactivation de
l'admission du namespace, avec un runner toujours authentifié et autorisé.
Les requêtes/réponses du SDK sont bornées à 16 Kio ; le SDK déduit le tenant de
l'identité de supervision et ne prend aucun tenant libre. Aucun repli vers
Reserve, Claim, une autre route ou une autre identité n'est effectué.

This metadata read requires a currently authenticated, authorized runner and
remains historical after workload termination, expiry or revocation. Inactive
namespace admission is not revoked runner authentication. It creates no channel
fact or exec capability, opens no transport, renews no deadline, releases no
quota and proves no local process join. Active admission/claim/dispatch methods
keep their existing checks. The SDK bounds request and response bodies to
16 KiB and never falls back to an active mutation or another identity.

### Projection workers et brokers / Worker and broker projection

> **Historique (retiré en V1) :** `GET /api/v1/federation/workers` était une lecture technique `viewer`/`runner` pré-V1. En V1 `owned_sources`, cette route renvoie `503 identity_unavailable` via `route_gate`. Utiliser les routes nominatives V1 `GET /api/v1/human/workers` et `GET /api/v1/human/owned/brokers` (ainsi que la vue **Supervision** du dashboard).

En pré-V1, `GET /api/v1/federation/workers` exposait l'enveloppe version 1 `tenant_worker_broker_registry` (`WorkerV1` + `launch_broker` / `observation_broker` descriptifs, sans inventaire runtime). Les [DTO Rust](../src/broker_registry/federation.rs) restent la référence de ces champs descriptifs repris par la projection nominative `GET /api/v1/human/workers`.

### Identité du broker / Broker identity

`GET /api/v1/brokers/identity` utilise exclusivement le Bearer Broker courant,
sans sélecteur de tenant. Son DTO fermé version1 contient `version`,
`tenant_id`, `control_namespace_uuid`, `schema_version`, `broker_id`,
`incarnation_id`, `credential_id`, `binding_revision`, `grant_revision`.
Le Store sélectionné par l'authentification revalide ces faits dans une même
transaction avec l'horloge et le grant. Les autres rôles n'accèdent pas à
cette route ; une lease heartbeat périmée ne révoque pas à elle seule une
identité dont binding et grant sont encore valides.

This is a current server-authenticated scope snapshot, separate from the
non-deserializable internal authority proof. It does not issue a credential,
publish a heartbeat, renew a lease, prove runtime health or authorize a later
POST. Compare the expected tenant, control namespace and revisions using the
same Broker proof; a successful runner request under another key is not a
substitute. Clock rollback, invalid Store state and revoked/expired authority
fail closed. See the [operator guide](setup/workloads/README.md#read-the-authenticated-broker-scope)
for lifecycle limits and the [French guide](setup/workloads/README.fr.md#lire-le-périmètre-authentifié-du-broker).
An envelope containing retained credential material is refused as opaque
`503 identity_unavailable`, without masked identifiers or a partial snapshot.

### Checkpoints déclarés des brokers / Declared broker checkpoints

Le schéma12 ajoute deux routes réservées au Bearer **Broker** courant, sans
alias `/api`. Elles sont également admises sur le transport `/control` de la
même origine ; aucun credential du relais n'est ajouté.

| Route canonique / Canonical route | Demande / Request | Réponse / Response |
|---|---|---|
| `POST /api/v1/brokers/checkpoints` | `BrokerCheckpointV1`, au plus32768 octets / at most32768 bytes | `200 BrokerCheckpointResultV1`, première écriture ou replay exact / first write or exact replay |
| `GET /api/v1/brokers/checkpoints/self` | Aucun corps / No body | `200 BrokerCheckpointViewV1`, publication optionnelle / optional publication |

Le DTO fermé de demande contient `version:1`, `operation_id`, `incarnation_id`,
`previous_sequence`, `sequence` et `snapshot`. Le snapshot fermé contient
`version:1`, `authority`, `jobs` et `has_more` ; chaque job comporte `job_id`,
`revision`, `checkpoint_hash`. Les UUID sont canoniques, les hashes sont64
caractères hexadécimaux minuscules et les références sont triées, uniques et
limitées à100. La séquence vaut exactement précédente+1. Tenant, broker,
credential, binding et grant proviennent de l'identité vérifiée, jamais du
corps ; même tenant ne permet pas de publier pour un autre broker.

The Store revalidates the current binding/grant before an exact replay and
commits the operation with mandatory workload audit. The same operation with
different content conflicts. An ACK loss preserves the same Pending and sequence;
it does not authorize replacement identity or a new operation. The response
contains the submitted checkpoint, its receipt and `replayed`. The self view
contains `version:1`, the broker view and optional checkpoint observation with
receipt, reception/expiry timestamps, freshness, `in_current_grant`, provenance
and `coverage:declared_partial`, including when `has_more:false`.

Ces références sont des métadonnées déclarées de têtes locales confirmées,
pas un inventaire runtime, une preuve de zéro activité ou les points de contrôle
signés exigés par le contrat global. Leur réception est observée ; elles ne
renouvellent ni heartbeat, grant, quota, durée d'exécution ou permission.
Une source indisponible n'est pas remplacée par un snapshot vide.

Known credentials in input, authenticated scope or commitment are refused
before mutation. Both response envelopes are checked with the current proof's
redactor; unsafe retained output returns generic `503 broker_checkpoint_unavailable`
without substituting identifiers/hashes. A withheld POST response does not prove
rollback: reconcile that same operation. A wrong role or revoked authority is
refused; body bounds, conflicts and tenant workload budgets remain enforced.
See [EN](setup/broker/CHECKPOINTS.md)/[FR](setup/broker/CHECKPOINTS.fr.md) for
configuration and migration, and the [software evidence](engineering/evidence/2026-11-09/control-12-federation-bootstrap/README.md)
for exact tested sources and remaining service/runtime qualification.

## Kubernetes held-CREATE HTTP v1

Les six routes suivantes du gateway exigent une preuve Bearer **broker**
courante et un schéma de 9 à 13 ; elles n'ont aucun alias `/api`. Le tenant est résolu
par l'authentification, puis identité/grant sont revérifiés dans le segment
Store borné. Aucun header, query ou champ de corps ne sélectionne tenant,
politique ou quota ; les queries sont refusées. Ces routes contrôlent des
transactions SQLite, sans credentials Kubernetes ni appel cluster au gateway.

These six gateway routes require a current **broker** bearer proof and schema
9 through 13, with no `/api` alias. Authentication selects the tenant; the bounded Store
segment revalidates identity and grant. No header, query or body field selects
tenant, policy or quota; queries are refused. The gateway performs control
transactions, holds no Kubernetes credentials and makes no cluster request.

| Méthode et route / Method and route | Entrée / Input | Réponse / Response |
|---|---|---|
| `GET /api/v1/brokers/kubernetes/held-create-protocol` | Aucun corps / No body | `200 KubernetesHeldCreateProtocolV1` |
| `POST /api/v1/brokers/kubernetes/held-creates` | `KubernetesCreateIntentV1` | `201` première réservation, `200` replay exact / first reservation, exact replay ; `KubernetesCreateMutationResponseV1` |
| `POST /api/v1/brokers/kubernetes/held-creates/{create_id}/claims` | `KubernetesCreateClaimV1` | `201` premier claim encore éligible, sinon `200` / first eligible claim, otherwise `200` ; `KubernetesCreateClaimResponseV1` |
| `GET /api/v1/brokers/kubernetes/held-creates/{create_id}/claims/{operation_id}` | IDs canoniques, aucun corps / Canonical IDs, no body | `200 KubernetesCreateClaimResponseV1`, toujours / always `observe_only` |
| `POST /api/v1/brokers/kubernetes/held-creates/{create_id}/results` | `KubernetesCreateResultV1` | `200 KubernetesCreateResultResponseV1`, ACK exact / exact ACK |
| `POST /api/v1/brokers/kubernetes/held-creates/{create_id}/cancellations` | `KubernetesCreateCancelV1` | `200 KubernetesCreateMutationResponseV1` |

DTO fermés : [intent/claim/result/cancel et reçu/snapshot](../src/control/kubernetes_admission.rs),
[enveloppes HTTP](../src/control/kubernetes_admission/http.rs). Les POST exigent
un seul `Content-Type: application/json` (paramètres MIME admis), au plus
64 Kio de corps, profondeur 64, sans membre dupliqué à aucune profondeur ni
contenu après le JSON. Champ inconnu, forme invalide ou borne dépassée donne
un refus fermé `400 invalid_held_create_request` ; les désaccords path/body
utilisent `400 invalid_workload_request`. La lecture du corps est bornée à 5 s
et ne conserve pas de slot Store pendant l'upload.

Closed DTOs are linked above. POST requires one JSON Content-Type header,
a body up to 64 KiB and depth 64, with no duplicate members at any depth or
trailing content. Unknown fields, malformed/oversized input fail with closed
`400 invalid_held_create_request`; path/body mismatches use
`400 invalid_workload_request`. Body upload has a five-second bound without
holding a Store slot.

Les réponses fermées portent `version:1` : mutation =
`{version,receipt,snapshot,replayed}`, claim =
`{version,receipt,snapshot,disposition}`, résultat = `{version,receipt,snapshot}`.
Le snapshot appartient au reçu de l'opération, pas nécessairement à l'état
courant. Le protocole contient schéma/tenant/namespace/broker/incarnation,
révisions binding/grant, `admission_policy_configured` et les opérations
`reserve|claim|observe_claim|result|cancel`, complétées sur 13 par
`recover|observe_recovery`. Ce booléen indique une configuration,
pas une admission garantie. Claim `201` exige une preuve Store Fresh du premier
commit, liée aux claim/reçu/snapshot exacts, et une fenêtre encore valide avant
restitution ; sinon `200 observe_only`. Replay/GET ne rendent jamais Fresh.
Les reçus JSON ne reconstruisent aucune capacité runtime.

Responses use the version-1 shapes above; snapshots belong to the operation's
receipt and may be historical. Protocol metadata reports configured policy,
not admission availability. Claim `201` requires a matching first-commit Store
Fresh proof and a live emission window at response preparation; otherwise it
returns `200 observe_only`. Replays/GETs never issue Fresh. A JSON receipt is
not a consumable runtime capability, nor a guarantee of arrival before expiry.

Reserve/Claim obtiennent une décision V2 Admission depuis politique et quota
COURANTS du `TenantState`, après authentification ; pas de politique fournie
par le broker. Lookup/résultat/annulation obtiennent chacun une nouvelle V2
Reconcile liée au Reserve ORIGINAL exact et au grant/quota courants, même
après retrait de politique, baisse de quota ou réouverture inactive. Révocation,
scope divergent et incarnation différente restent refusés. La provenance de
politique est un snapshot déclaré de configuration, pas une approbation humaine
nominative. Les capacités mémoire V1 sont refusées sur 9 avant replay ; une
V2 appropriée peut relire un reçu/snapshot V1 exact sans append ni Fresh.

Reserve/Claim use the current server-resolved tenant policy/quota. Each
lookup/result/cancel obtains a separate Reconcile decision from the exact
original Reserve and current grant/quota; policy withdrawal, lower quota or
inactive supervision alone do not block it. Revoked/divergent identities stay
refused. Policy provenance is declared configuration, not named human approval.
V1 in-memory capabilities are refused on 9; an appropriate V2 can return an
exact historical V1 receipt/snapshot without appending or issuing Fresh.

Entrées et sorties sont criblées avec les secrets connus, dont le Bearer
broker courant, clés JSON comprises. Le même dictionnaire couvre les données
Store dérivées avant persistance. Toute modification nécessaire d'une réponse
exacte ou réponse dépassant 128 Kio donne `503 held_create_unavailable`, sans
troncature, masque de substitution ou corps partiel. Le commit peut déjà être
durable : une erreur ou perte HTTP ne prouve pas son absence. Garder identités,
candidat et CAS exacts pour la reprise autorisée, sans fabriquer un nouvel état.

Input/output screening includes the current broker bearer and JSON keys;
derived Store data uses the same secret set before persistence. A response
requiring redaction or exceeding 128 KiB is refused with
`503 held_create_unavailable`, never truncated or replaced with masked facts.
A commit can precede that refusal or loss of its HTTP ACK; preserve the exact
operation/candidate/CAS for authorized recovery.

Erreurs typées de ces handlers / Typed handler errors :

| HTTP | Code fermé / Closed code |
|---|---|
| `401` | `authentication_required` |
| `403` | `held_create_forbidden` ou / or `workload_forbidden` |
| `404` | `held_create_not_found` |
| `409` | `held_create_conflict`, `stale_epoch`, `stale_revision` |
| `429` | `held_create_quota_exceeded` ; limites I/O/audit via leurs codes existants / existing I/O/audit limit codes |
| `503` | `held_create_unavailable` ; les erreurs d'authentification/Store héritées gardent leur mapping opaque / inherited authentication/Store failures keep their opaque mapping |

Les erreurs de contrôle ont `{error:{code,message}}` ; les fallbacks d'audit
existants peuvent avoir `{error:message}`. Aucun corps Kubernetes, chemin ou
chaîne d'erreur brute n'est exposé. Source effective du mapping :
[`api/kubernetes.rs`](../src/api/kubernetes.rs) et
[`api/workload.rs`](../src/api/workload.rs), pas un `500` générique supposé.
Control errors have a closed code/message envelope; existing audit fallbacks
may use an opaque error string. Neither format exposes raw error chains.

Le client HTTP broker/ACK live et le coordinateur interne sont raccordés ;
l'activation et la qualification cluster restent ouvertes. Ces routes ne
livrent ni workspace, ni session Kubernetes, ni permission d'activation.
The broker HTTP/live-ACK client and internal coordinator are connected;
activation and real runtime qualification remain open.
Voir les guides [EN](setup/kubernetes/README.md) / [FR](setup/kubernetes/README.fr.md).

### Close-only held-CREATE recovery v3 / Récupération sans effet

Ces deux routes exigent la migration explicite et sauvegardée 12→13 et une
identité **broker courante**. Aucun droit runner, worker, CREATE, inspection,
suppression ou activation Kubernetes n'est accordé. Le serveur déduit tenant,
acteur et quota ; le corps ne contient aucune preuve d'autorité.
These routes require the explicit backed-up 12→13 migration and a current
**broker** identity. They grant no runner, worker or Kubernetes runtime right.
Tenant, actor and quota come from authenticated server state.

| Method / méthode | Request / requête | Response / réponse |
|---|---|---|
| `POST /api/v1/brokers/kubernetes/held-creates/{create_id}/recoveries` | `KubernetesCreateRecoveryV3` | `201` first close / première fermeture, `200` exact replay / rejeu exact ; `KubernetesCreateRecoveryResultV3` |
| `GET /api/v1/brokers/kubernetes/held-creates/{create_id}/recoveries/{operation_id}` | No body or query / aucun corps ni query | `200 KubernetesCreateRecoveryResultV3`, `replayed=true` ; absent `404`, never a mutation / jamais une mutation |

Le POST fermé contient exactement / the closed POST contains exactly :

```json
{
  "version": 3,
  "operation_id": "00000000-0000-4000-8000-000000000002",
  "create_id": "00000000-0000-4000-8000-000000000001",
  "intent_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "expected_revision": 1,
  "expected_create_epoch": 1
}
```

Ces valeurs sont illustratives : retenir les vrais UUID/hash de la réservation
et une identité d'opération unique avant l'échange. UUID canoniques, non nuls
et distincts ; create_id du path et du corps égaux. Champs inconnus/dupliqués,
query ou forme invalide sont refusés avec les limites JSON et erreurs fermées
ci-dessus. Le résultat est `{version:3,recovery,receipt,snapshot,replayed}`.
Le reçu reste V1, descriptif, sans fenêtre d'émission. Le snapshot exact est
`cancelled_before_emission`, révision/epoch2, quota libéré, sans claim/résultat,
avec le `last_cancel` descriptif équivalent.

Values above are illustrative. Retain the real reservation IDs/hash and one
operation UUID before exchange. Canonical nonnil UUIDs must differ and body/path
create IDs must agree. The strict JSON bounds, timeouts and typed errors above
apply. The version-3 result carries the exact request, a descriptive V1 receipt
without an emission window and the cancelled snapshot at revision/epoch2.
It cannot reconstruct Fresh or runtime authority.

Seul l'état initial complet, prouvé par le Reserve durable et son historique,
peut être fermé : aucun claim, fenêtre, résultat ni annulation antérieure.
Le broker courant peut être le créateur ou son successeur du **même broker
stable**, tenant, namespace et authority autorisée ; l'intention et son
incarnation historique restent inchangées. Reconcile V1/V2 demeure strict.
Un claim concurrent, un contenu divergent ou un autre broker est refusé.
Révocation, remplacement ou expiration sont revérifiés avant tout ancien reçu.
L'audit obligatoire utilise le budget workload du broker ; une capacité épuisée
refuse l'opération en conservant le quota, sans réserve implicite ni édition SQLite.

Only the complete original never-claimed reservation can close. A current
creator or successor must retain the same stable broker, tenant, control
namespace and authorized historical authority. The original intent/incarnation
remains historical; legacy Reconcile is unchanged. A concurrent claim or
conflicting request denies recovery. Current identity, grant, binding and
expiry are revalidated before replay. Mandatory workload-audit failure denies
the close and preserves quota; no hidden reserve or database repair is used.

Après perte d'ACK, conserver **la même requête et le même operation_id**. GET
lit son reçu exact ; POST identique retrouve le reçu avant le test d'état
initial, sans quota ni événement de fermeture supplémentaire. GET absent ne
crée rien. Le client Rust interne expose `recover(intent,request)` et
`observe_recovery(intent,request)` sur ces routes fixes, valide entièrement
le résultat et ne génère aucun UUID en reprise. Aucune commande CLI nouvelle ;
`reconcile-held-create` garde son contrat historique.

After an uncertain ACK, retain **the same request and operation_id**. GET reads
that receipt; exact POST replays it without another close event or quota release.
Missing GET never mutates. Internal Rust methods `recover(intent,request)` and
`observe_recovery(intent,request)` use only these fixed routes and validate the
whole descriptive result. No recovery UUID is regenerated and no new CLI is
introduced. The existing `reconcile-held-create` command remains unchanged.

Validation dynamique de ce nouveau raccord : **NOT_RUN** à sa livraison source ;
QA composée et revue indépendante requises. This source delivery is not a
runtime qualification or closure of audit run-2 D6.

## Récupération contrôle des réservations Kubernetes V2 / Kubernetes session control recovery V2

La route fixe est **`POST /api/v1/kubernetes/session-reservations/{id}/control-recovery`**,
sans alias `/api`. Elle exige le Bearer **runner technique partagé** du contrôle,
pas une identité humaine/OIDC, viewer, broker ou worker. Dans le handler,
l'authentification précède validation du Path et lecture du corps ; elle choisit
le tenant et le Store exact, puis est revérifiée après admission Store et avant
chaque usage.
Aucun header, query, label ou corps ne choisit tenant, rôle, politique ou sujet
à facturer. Le contrôle requiert le schéma 11, l'historique Reserve validé et
la permission actuelle pour son broker créateur historique, même après
décommission de toutes ses autorités. Ce chemin ne réactive aucun grant.

The fixed route above has **no `/api` alias**. Its credential is the control's
**shared technical runner**, never a human/OIDC, viewer, broker or worker
identity. Within the handler, authentication precedes Path validation and body
consumption, selects the tenant and exact Store, and is repeated after Store
admission and before each use. No caller input chooses tenant, role, policy or
charged principal.
Schema 11, validated original Reserve history and current policy permission for
its historical creator broker are required; an active successor broker is not.
This path does not reactivate a grant.

### Corps fermé et résultats / Closed body and results

`{id}` est un UUID non nul canonique en minuscules. Un seul
`Content-Type: application/json` est requis (paramètres MIME admis), sans query.
Le corps UTF-8 fait au plus 81920 octets (80 Kio), profondeur 64, sans membre
dupliqué à aucune profondeur, champ inconnu ou contenu après le JSON.
La lecture directe du handler est bornée à 5 secondes sans slot Store retenu
pendant l'upload. Tous les champs `version` valent 2. Les hashes sont 64 hex
minuscules ; `operation_id` est un UUID canonique non nul distinct de `{id}`.
Ces trois exemples publics de forme ne sont pas des opérations à exécuter :
reprendre le vrai hash de réservation et conserver les IDs/opérations exacts.

`{id}` is a canonical lowercase non-nil UUID. Require one JSON Content-Type
header (MIME parameters allowed), no query, at most 81920 UTF-8 body bytes,
depth 64, no duplicate members, unknown fields or trailing JSON content. Direct
handler body reading has a five-second bound without holding Store slots.
Every `version` is 2; hashes are 64 lowercase hexadecimal characters. A canonical
non-nil `operation_id` must differ from `{id}`. The shared public shape examples
below are not runnable operations: use the retained reservation hash and exact
operation identities.

```json
{
  "action": "observe_reserved",
  "version": 2,
  "reservation_input_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

```json
{
  "action": "close_before_effect",
  "version": 2,
  "close": {
    "version": 2,
    "operation_id": "22222222-2222-4222-8222-222222222222",
    "reservation_id": "11111111-1111-4111-8111-111111111111",
    "reservation_input_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "expected_revision": 1,
    "reason": "operator_cancelled"
  }
}
```

```json
{
  "action": "lookup_close_receipt",
  "version": 2,
  "reservation_input_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "close_input_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "operation_id": "22222222-2222-4222-8222-222222222222"
}
```

Pour Close, `close.reservation_id` correspond exactement au Path,
`expected_revision` vaut exactement 1 et `reason` vaut
`operator_cancelled|preparation_abandoned`. Les actions sont distinctes :
Observe vise seulement Reserved/révision 1/quota tenu avec
`effect_fence:{state:"never_issued",revision:0}` et aucune identité legacy liée.
Close peut alors engager ClosedBeforeEffect/révision 2/quota libéré une fois.
Lookup exige le Close exact déjà retenu. Observe n'autorise pas Close et ne
relit pas une réservation fermée. Aucun de ces JSON ou reçus ne donne Reserve,
CREATE, start, credential workload, workspace, transport ou effet Kubernetes.

Close requires the exact Path reservation ID, `expected_revision:1`, and one
of the two reasons above. Observe requires Reserved/revision 1/held quota,
NeverIssued revision 0 and no linked legacy identity. Close then commits
ClosedBeforeEffect/revision 2 and releases allocation once. Lookup requires the
exact retained Close. Observe grants no Close and cannot observe closed state.
These requests/receipts grant no Reserve, CREATE, start, workload credential,
workspace, transport or Kubernetes effect.

| Action | HTTP 200 et objet exact / HTTP 200 exact shape |
|---|---|
| `observe_reserved` | `KubernetesSessionReservationCurrentV2` = `{version,snapshot,last_event_seq,last_event_hash}` |
| `close_before_effect` | `KubernetesSessionReservationMutationResponseV2` = `{version,receipt,snapshot,replayed}` ; `false` au premier Close, `true` au replay exact / first Close, exact replay |
| `lookup_close_receipt` | Même mutation, `replayed:true` / Same mutation shape, always replayed |

Le reçu contient `{version,operation,operation_id,input_hash,control_namespace_uuid,audit_seq,audit_hash}`,
avec `operation:"close_before_effect"` et `input_hash:K` pour Close. Le snapshot
porte `{version,intent,input_hash,session_hash,attempt_hash,profile_hash,state}` ;
`state` contient `{state,revision,quota_held,effect_fence,last_close}`. Les types
réels sont dans [kubernetes_session.rs](../src/control/kubernetes_session.rs).
Une réponse exacte dépassant 131072 octets (128 Kio) ou nécessitant un masquage
est refusée sans troncature, avec le code partagé réel `held_create_unavailable`.
Une entrée nécessitant masquage est refusée. Aucun secret/digest runner n'est
ajouté aux réponses, engagements ou traces descriptives.

The receipt and snapshot contain exactly the fields above. Close receipts use
`operation:"close_before_effect"` and `input_hash:K`. Exact responses exceeding
131072 bytes or requiring redaction fail without truncation under the shared
serializer's actual `held_create_unavailable` code. Input requiring redaction
is refused. No runner secret/digest is added to responses, commitments or
descriptive evidence.

### Reprise, politiques et engagements / Retry, policies and commitments

Après perte de réponse, réauthentifier et soumettre le même Close ou son Lookup
exact R/K/operation_id. Le contrôle revalide les permissions actuelles et rend
le reçu/snapshot historiques, sans append, seconde libération ou nouveau débit.
Un UUID réutilisé avec contenu divergent est un conflit ; ne modifier ni CAS,
motif, ID ou hash pour forcer le replay. Le reçu n'a pas de champ `actor` :
`audit_seq/audit_hash` désignent l'événement original, qui conserve acteur et
créateur sans réattribution au runner de la reprise. L'acteur contrôle
`control_shared_runner` est une origine technique observée, pas une personne ;
le créateur reste le broker historique. Close consomme son budget workload
broker+tenant cumulé ; audit indisponible ou saturé bloque Close.

After a lost response, authenticate anew and submit the same Close or exact
R/K/operation_id Lookup. Current permissions still apply. Replay returns the
historical receipt/snapshot with no append, second allocation release or new
charge. A reused operation UUID with divergent content conflicts; do not edit
CAS, reason, IDs or hashes to force replay. The receipt has no `actor` field:
its audit sequence/hash refer to the original event, preserving its actor and
creator rather than assigning them to the retry's runner. `control_shared_runner`
is observed technical authentication, not a named human; the creator remains
the historical broker. Close consumes that broker's cumulative tenant/workload
budget and cannot bypass unavailable/full mandatory audit.

Les trois politiques serveur sont indépendantes, immuables au démarrage et
chargées depuis l'entrée tenant de confiance `--tenants-file`, jamais depuis
ce corps :
`session_reservation_policy` (approbations exactes des huit champs),
`session_recovery_policy` (broker courant de même ID historique) et
`session_control_recovery_policy` (runner partagé et broker historique autorisé).
Absente/null, chaque politique est désactivée ; une liste vide ne donne rien.
Version 2, TTL 1–60 secondes, au plus 64 entrées distinctes et 16384 octets canoniques
s'appliquent à chacune. Voir les détails/exemples/migration hors ligne dans les
guides [EN](setup/kubernetes/README.md#configure-session-reservation-v2-policies)
/ [FR](setup/kubernetes/README.fr.md#configurer-les-politiques-de-réservation-de-session-v2).
Une capacité est bornée par le TTL policy et les échéances UTC/monotone de
l'authentification (au plus 60 secondes), recontrôlées à l'usage. Ni fichier modifié
sur disque ni ancien reçu ne révoque ou ne renouvelle un contexte vivant.

The three independent startup-immutable server policies above come from trusted
tenant configuration, never this body. Missing/null disables each; empty lists
grant nothing. Each uses version 2, a 1–60 second TTL, at most 64 distinct entries
and 16384 canonical bytes. Reservation, broker recovery and shared-runner recovery
remain distinct permissions. The linked guides specify their fields and offline
migration. Capabilities obey policy TTL and both UTC/monotonic authentication
deadlines (at most 60 seconds), checked again at use. Editing files or replaying
old receipts neither revokes nor renews a live authentication context.

`C(x)` est le JSON UTF-8 compact canonique : clés d'objets triées récursivement,
ordre des tableaux conservé, sans flottants. `H` est SHA-256 hex minuscule et
`\0` ci-dessous désigne **un octet NUL**, pas deux caractères. `S/A/P` viennent
du snapshot/intent validé (session, tentative, profil) ; `F` est l'empreinte
d'autorité. `C(x)` is compact canonical UTF-8 JSON with recursively sorted object
keys, retained array order and no floating numbers; `H` is lowercase SHA-256.
`\0` denotes one NUL byte. `S/A/P` are validated session/attempt/profile hashes;
`F` is the authority fingerprint. Exact request-relevant preimages:

```text
R = H(b"ai-guard:kubernetes-session-reservation:v2\0" ||
      C([2,reservation_id,worker_id,1,S,A,F,P]))
K = H(b"ai-guard:kubernetes-session-reservation-close:v2\0" ||
      C([2,operation_id,reservation_id,R,1,reason]))
Qctrl = H(b"ai-guard:kubernetes-session-control-recovery-policy:v2\0" || C(policy_canonicalized))
```

Les preuves mémoire ne sont ni reçues ni reconstruites depuis ces hashes.
L'engagement interne BeforeEffect lie acteur/namespace/créateur, Reserve
historique, R/S/A/P, head, état Reserved1/NeverIssued0, action/cible,
snapshot/hash de politique et dates. L'engagement ReceiptLookup distinct lie
acteur/namespace/créateur, R/K, séquence/hash du Close, head, hash de politique
et dates ; un lookup n'est pas une autorisation Close. Les domaines exacts sont
`ai-guard:kubernetes-session-control-recover-before-effect:v2\0` et
`ai-guard:kubernetes-session-control-recovery-receipt:v2\0` ; préimages ordonnées
dans [control_recovery.rs](../src/audit/kubernetes_session/control_recovery.rs).
Ces engagements décrivent l'audit ; le replay ne recrée aucune autorité passée.

Hashes cannot construct/restore memory authority. BeforeEffect commits actor,
namespace, creator, historical Reserve, R/S/A/P, head, Reserved1/NeverIssued0,
action/target, policy snapshot/hash and dates. The separate ReceiptLookup
commitment binds actor, namespace, creator, R/K, Close sequence/hash, head,
policy hash and dates. Their distinct domains and ordered source preimages
are linked above; lookup is no Close authorization. Replay validates historical
evidence without recreating past authority.

### Erreurs et accès publiés / Errors and published access

| HTTP | Code ou forme réelle / Actual code or shape |
|---|---|
| `400` | `invalid_session_control_recovery_request` : Path/body/JSON/version/hash/UUID/borne/délai/query invalides / invalid protected input, bounds or body deadline |
| `401` | Bearer absent/invalide/ambigu, humain/broker/worker ; garde héritée `{error:message}` / inherited control guard |
| `403` | `session_control_recovery_forbidden`, ou garde runner/époque héritée `{error:message}` / current policy/scope refusal or inherited runner/epoch guard |
| `404` | `session_control_recovery_not_found` dans le seul tenant authentifié / only in the authenticated tenant |
| `409` | `session_control_recovery_conflict` : contenu/état exact divergent / conflicting retained content/state |
| `429` | `session_control_recovery_quota_exceeded`, `audit_workload_budget_exhausted`, autres budgets I/O/audit existants / existing I/O/audit budget codes |
| `503` | Audit/Store/schéma/identité indisponible via garde opaque héritée ; encodage exact : `held_create_unavailable` / inherited opaque unavailability; exact serializer code |

Les erreurs typées ont `{error:{code,message}}` ; les gardes héritées peuvent
avoir `{error:message}` et les budgets un `retry_action`. Aucun détail brut
d'audit ou secret ne sort. Un commit peut précéder une perte HTTP ou un refus
d'encodage : aucune erreur de réponse ne prouve rollback. Typed errors use the
code/message envelope; inherited guards may use an opaque string and budget
errors may add `retry_action`. HTTP loss/encoding refusal can follow a commit;
preserve the exact operation for authenticated reconciliation.

**Accès par le transport contrôle** : sur l'origine gateway publiée par les
profils Compose Docker/Podman standard et SSO, utiliser
`POST /control/api/v1/kubernetes/session-reservations/{id}/control-recovery`.
Le relais retire le préfixe de transport `/control` et cible le listener
contrôle fixe du gateway. La liste fermée de
[control_transport.rs](../src/control_transport.rs) classe cette seule forme
POST v1 avec UUID canonique dans la voie Runner ; le classifieur ne prouve
aucune identité. Le vrai gateway refuse anonyme/worker avec 401 et viewer
avec 403 avant lecture du corps. Le listener contrôle dédié reçoit le chemin
`/api/v1/...` ; `gateway_router` propose aussi le préfixe `/control`.
Un runner authentifié atteint les trois DTOs fermés et reçoit 403
`session_control_recovery_forbidden` si la politique manque. L'UUID nil reste
classable syntaxiquement mais donne 400 dans le handler de session.

Le chemin ordinaire `/api/v1/...` reste exposé par `gateway_router` : l'ingress
public lit alors le corps avant l'authentification gateway et applique ses
budgets publics. Il ne donne pas la réserve de la voie contrôle et ne garantit
pas son ordre authentification/corps. Le raccord logiciel ne qualifie pas
un déploiement Compose ou un cluster réel.
Cette mutation runner exige une requête directe au gateway.
Les profils standard utilisent `--data` sans ces politiques ; les profils SSO
utilisent leur registre tenant. Aucun profil livré ne les active par défaut :
la configuration explicite et la migration11 restent des prérequis séparés.

**Control transport access**: on the published gateway origin of standard/SSO
Docker and Podman Compose profiles, use the exact prefixed POST above. The relay
removes `/control` and targets the fixed gateway control listener. The closed
allowlist classifies only this v1 POST with a canonical UUID as Runner;
classification proves no identity. The real gateway refuses anonymous/worker
credentials with 401 and viewers with 403 before reading the body. The dedicated
control listener receives `/api/v1/...`; `gateway_router` also supplies the
`/control` transport prefix. An authenticated runner reaches all three closed
DTOs and receives 403 `session_control_recovery_forbidden` when policy is absent.
Canonical nil remains syntactically classifiable but receives 400 from the
session handler.

The ordinary `/api/v1/...` gateway route remains exposed: public ingress reads
its body before gateway authentication and applies public budgets. That path
does not supply reserved control capacity or the control path's authentication
ordering. Software routing does not qualify a real Compose deployment or
cluster. The dashboard's business proxy remains GET-only and does not open
the runner mutation.
Standard profiles use `--data` without these policies; SSO profiles use their
tenant registry. Distributed profiles do not enable them by default: explicit
configuration and migration11 remain separate prerequisites.

Sources : [handler/DTO](../src/api/kubernetes_sessions.rs),
[authentification](../src/api/auth/control_recovery.rs),
[routeurs gateway/dashboard](../src/api.rs), [relais contrôle](../src/ingress/control.rs).
Ce contrat n'est ni une preuve d'arrêt/drainage, de qualification HTTP réelle,
de lancement/confinement Kubernetes ou de release production. This contract
provides no evidence of shutdown/draining, live HTTP qualification, Kubernetes
launch/confinement or production release readiness.

## Authentification OIDC Web et CLI / Web and CLI OIDC authentication

### Profil HTTPS natif Store15/Auth5 / Native Store15/Auth5 HTTPS profile

Sur une installation SQLite V1 en mode `owned_sources` avec OIDC configuré (Store15/16 + Auth5), le CLI lit `GET /auth/oidc/cli-profile` directement sur le gateway ou via le dashboard owned qui relaie les routes natives (déploiement Kubernetes). Avec le fournisseur lié à Auth5, la réponse contient `version:1`, `enabled:true`, `provider`, `ca_bundle_pem` et **`native_admission_available:true`** (`src/api/oidc.rs`). Les 10 routes `/auth/oidc/*` sont ouvertes lorsque OIDC est configuré : `GET /auth/oidc/status`, `GET /auth/oidc/cli-profile`, `GET /auth/oidc/callback`, `POST /auth/oidc/start`, `POST /auth/oidc/tokens`, `POST /auth/oidc/refresh` (Web), `POST /auth/oidc/logout`, `POST /auth/oidc/native-intent`, `POST /auth/oidc/admit` et `POST /auth/oidc/rotate`. Le renouvellement interactif CLI (`refresh` via `native-intent`) reste explicitement refusé en mode `owned_sources` (`503`). **Limite MySQL V1 :** OIDC est explicitement refusé au démarrage dès qu'un tenant MySQL est présent dans l'union (`OwnedMysqlOidcUnavailable`).

On a V1 SQLite `owned_sources` installation with OIDC configured (Store15/16 + Auth5), the CLI reads `GET /auth/oidc/cli-profile` directly from the gateway, or via the owned dashboard relaying the native routes (Kubernetes deployment). With the provider bound to Auth5, the response contains `version:1`, `enabled:true`, `provider`, `ca_bundle_pem` and **`native_admission_available:true`** (`src/api/oidc.rs`). All 10 `/auth/oidc/*` routes are open when OIDC is configured (`GET /status`, `GET /cli-profile`, `GET /callback`, `POST /start`, `POST /tokens`, `POST /refresh` for Web, `POST /logout`, `POST /native-intent`, `POST /admit`, `POST /rotate`). Interactive CLI `refresh` remains explicitly refused in `owned_sources` mode (`503`). **V1 MySQL limit:** OIDC is explicitly refused at startup whenever any MySQL tenant is present in the union (`OwnedMysqlOidcUnavailable`).

`POST /auth/oidc/native-intent` accepte `action.kind=login` pour un ticket anonyme en mémoire, puis `action.kind=finish` avec son `intent_id` et l’issue `cancelled` ou `failed`. Les routes POST OIDC refusent toute chaîne de requête (`400 invalid_request`) et exigent leur méthode exacte. Le ticket expire après 300 secondes et un redémarrage l’invalide. `finish` le consomme une fois ; un second `finish` reçoit `409 session_conflict`. Sans fournisseur OIDC lié au gateway, `GET /auth/oidc/status` et `GET /auth/oidc/cli-profile` renvoient `enabled:false` (si Auth5 n'est pas sélectionné), sinon les routes OIDC renvoient `503 identity_unavailable`.

### Session OIDC native admise sur un profil owned / Admitted native OIDC session on an owned profile

En V1 (`native_admission_available:true`), une session OIDC admise (Web via `/start`→`/callback`→`/tokens`, ou CLI via `/native-intent`→`/admit`) est acceptée exclusivement sur la liste fermée **`OWNED_OIDC_ROUTES` (25 routes, `src/api/human.rs`)** :

| Famille / Family | Routes admises (25 routes `OWNED_OIDC_ROUTES`) |
|---|---|
| Identité, synthèse & ressources | `GET /api/v1/human/identity`, `GET /api/v1/human/summary`, `GET /api/v1/human/resources` |
| Journal, tendances, export & direct | `GET /api/v1/human/events`, `GET /api/v1/human/events/recent`, `GET /api/v1/human/events/{id}`, `GET /api/v1/human/journal/trends`, `GET /api/v1/human/export`, `GET /api/v1/human/stream` |
| Registres infrastructure | `GET /api/v1/human/workers`, `GET /api/v1/human/owned/brokers` |
| Administration (lectures) | `GET /api/v1/human/admin/quota`, `GET /api/v1/human/admin/usage`, `GET /api/v1/human/admin/memberships`, `GET /api/v1/human/admin/grants`, `GET /api/v1/human/admin/configuration`, `GET /api/v1/human/admin/integrity` |
| Sessions, conversation v2 & STOP | `GET /api/v1/human/owned/sessions/targets`, `GET /api/v1/human/owned/sessions/preparations/{operation_id}`, `POST /api/v1/human/owned/sessions/prepare`, `POST /api/v1/human/owned/sessions/launch`, `POST /api/v1/human/owned/sessions/messages`, `GET /api/v1/human/owned/sessions/messages/{operation_id}`, `GET /api/v1/human/owned/sessions/{session_id}/conversation`, `POST /api/v1/human/owned/sessions/{session_id}/stop` |

`HEAD` n’y figure pas et renvoie `503 identity_unavailable` pour un bearer OIDC. Les mutations d'administration (`POST /api/v1/human/owned/admin/memberships/{id}`, `POST /api/v1/human/owned/admin/grants`, `POST /api/v1/human/owned/admin/workers/{id}/settle`) et les routes de politiques egress (`/api/v1/egress/policies/*`) restent **réservées au credential local nominatif** en V1 (un bearer OIDC reçoit `503 identity_unavailable`). Un bearer de forme OIDC sans session admise dans ce processus (inconnu, expiré, fermé ou après redémarrage) reçoit `401 credential_invalid`, décidé en mémoire sans lire de source.

L’identité OIDC porte `authentication.method:"oidc_access_token"`, n’expose pas `read_profiles` et indique `contexts_complete:false` dès qu’un tenant configuré est hors de la session admise. Dans chaque contexte, les **16 opérations** adossées à `OWNED_OIDC_ROUTES` (`resources_read`, `events_read_metadata`, `events_read_content`, `events_export`, `events_stream`, `journal_trends_read`, `summary_read`, `workers_read`, `brokers_read`, `quota_read`, `usage_read`, `memberships_read`, `configuration_read`, `session_launch_prepare`, `session_launch`, `session_message_send`) peuvent porter `availability:"available"` selon les permissions du contexte et le plafond du mapping des claims ; toute autre opération disponible en mode local porte `availability:"profile_unavailable"`. Un compte vérifié sans appartenance approuvée et capacité mappée reçoit `403 membership_required`. Un contexte d’une autre session reçoit `403 context_invalid`.

Préparation, lancement, envoi de consigne et arrêt STOP appliquent la même autorisation que le mode local : contexte personnel, appartenance revalidée dans la transaction, plafond des claims conservé à la revalidation, capacité requise (`LaunchSession`, `SendSessionMessage`, propriétaire/partage `stop_session`), ACL de la cible et audit durable avant effet. Juste avant le COMMIT, le gateway revérifie que le contexte est vivant et que la session admise est toujours enregistrée : une déconnexion achevée entre-temps annule l’effet (`403 context_revoked`) ; une session retirée du registre alors que ses contextes ne le sont pas encore reçoit `401 oidc_session_closed`, sans rien inscrire. Ce contrôle est le point de linéarisation : une déconnexion qui intervient pendant le COMMIT lui-même ne défait pas cette seule opération validée et ferme toutes les suivantes. Une préparation n’est relue ou consommée que par son initiateur (`403 permission_denied`). Une préparation OIDC appartient à la session admise qui l’a faite : son identifiant d’authentification et sa génération sont inscrits dans l’événement de préparation, et seule cette session peut la relire, la rejouer ou la consommer (`403 permission_denied` pour une autre session de la même personne, par exemple après une déconnexion). Son expiration retenue est la plus proche de celle demandée, de l’expiration du contexte et de l’échéance de la session ; le reçu indique la valeur retenue. Le lancement inscrit cette session dans son événement. Le grant lancé peut survivre à la session humaine, mais aucun effet broker n’a lieu sans la session OIDC courante.

La déconnexion native (`POST /auth/oidc/logout`) retire d’abord l’accès : la session et ses contextes sont supprimés, et la clôture est inscrite comme due dans le même passage du registre, avant toute tentative durable. Elle attend au plus 250 ms, équitablement, l’epoch d’écriture exclusif ; pendant cette attente, une lecture owned qui rencontre l’epoch retenu est refusée comme toute lecture face à un epoch occupé (`503 identity_unavailable`) : la relancer. Elle n’est jamais bloquée par un audit indisponible ni par cet epoch occupé, et répond alors `audit:"unavailable"`. Chaque session admise réserve dès son admission, dans la part du tenant qui lui est imputée, sa propre clôture : deux enregistrements et la borne supérieure exacte de ses deux entrées de clôture, calculée depuis sa propre identité et les variantes les plus longues. Une part pleine, en enregistrements ou en octets, n’empêche donc pas cette clôture ; la borne n’autorise jamais une écriture, et une clôture réelle qui la dépasserait échouerait fermée au lieu de dépasser la part (tests de borne et de variantes). La clôture due garde la liaison exacte et une intention à identifiant stable ; elle est inscrite une seule fois par la déconnexion elle-même, puis au mieux par la prochaine admission ou déconnexion owned. Trois clôtures existent : déconnexion (`logout`, `user_requested`), expiration d’une session admise qui n’est plus valide — expiration du jeton, âge de 3 600 s ou 900 s sans usage — (`expiration`, `expired`), et session restée durablement `Active` sans admission dans ce processus (`expiration`, résultat `unknown`, `interrupted`). Au démarrage, chaque session durablement `Active` laissée par un processus précédent est due ainsi, puis au plus 256 de ces clôtures sont inscrites avant de servir ; ce qui reste est signalé et inscrit ensuite. L’expiration n’est rendue durable que paresseusement : une session expirée reste `Active` dans Auth5, son bearer étant refusé en mémoire (`401 credential_invalid`), jusqu’à la prochaine admission owned d’un de ses tenants, la prochaine déconnexion owned ou le prochain démarrage ; chaque admission retire au plus 16 sessions expirées imputées à ses propres tenants et inscrit au plus 16 de leurs clôtures dues ; chaque déconnexion qui inscrit sa propre clôture en fait autant pour tous les tenants, et une déconnexion dont la clôture reste due ne retire ni n’inscrit rien d’autre. Une session durable déjà `Closed` solde la dette ; tout autre état la conserve. La dette est attachée au tenant dont la part porte la session, relu dans Auth5 à l’admission (une seconde lecture en cas d’échec, puis l’unique appartenance de la session s’il n’y en a qu’une) : seules les admissions owned dont les appartenances comprennent ce tenant sont refusées (`503 audit_unavailable`), avant leur intention durable, de sorte qu’un refus n’écrit rien. Une clôture non attribuée (tenant illisible et plusieurs appartenances) ne retient aucune admission : elle est signalée et inscrite par la prochaine déconnexion ou le prochain démarrage. La dette est bornée à 4 352 clôtures, partagées à parts égales entre les tenants du plan et les clôtures non attribuées ; au-delà de sa part, seul le tenant concerné est verrouillé et refuse ses admissions owned jusqu’au redémarrage, dont la réconciliation reprend ses sessions restées `Active`, et une clôture non attribuée au-delà de sa part est comptée comme abandonnée. Le profil anonyme `GET /auth/oidc/cli-profile` n’expose aucun champ `owned_close_debt` (aucun état de dette global ni inter-tenant observable sans authentification). Le détail strictement filtré par tenant, sans session ni personne, est réservé à l’administrateur autorisé de `GET /api/v1/human/admin/configuration` (clés de l’axe `identity` ci-dessous).

In V1 (`native_admission_available:true`), an admitted OIDC session (Web or CLI) is accepted exclusively on the closed 25-route allowlist `OWNED_OIDC_ROUTES` listed above (advertising 16 `Available` operations in the context `operations` catalogue, bounded by active membership and verified-claim mapping ceiling). `HEAD` is refused (`503 identity_unavailable`). Local-only administration mutations (`memberships/{id}`, `grants`, `workers/{id}/settle`) and egress policy routes (`/api/v1/egress/policies/*`) remain local-credential only (`503` for OIDC bearers). Unknown, expired, closed, or post-restart OIDC bearers return `401 credential_invalid` in memory. Prepare, launch, session messages, conversation reads and STOP enforce the same personal-context authorization, pre-commit session/context linearization and durable audit checks as local mode; native logout removes access first (`audit:"unavailable"` if audit is unavailable) and tracks owed closes strictly per tenant in `GET /api/v1/human/admin/configuration` (never anonymously on `/cli-profile`).

### Contrats détaillés des 10 routes `/auth/oidc/*` / Detailed `/auth/oidc/*` route contracts

Les routes OIDC ont le préfixe fixe `/auth/oidc`, sans alias `/api` ou `/api/v1`. Les guides SSO [français](setup/sso/README.fr.md) et [anglais](setup/sso/README.md) décrivent configuration, profil signé accepté, memberships et exploitation. Les [routes Rust](../src/api/oidc.rs) et leurs [handlers](../src/api/oidc/gateway.rs) font autorité sur ces DTO. La qualification d'un IdP d'entreprise externe et d'un déploiement production reste ouverte.

Aucun champ caller ne sélectionne tenant, issuer ou client. Le gateway possède PKCE, callback et échange Web ; le dashboard owned avec proxy OIDC relaie les dix routes ci-dessous vers son gateway fixe. Le Web utilise le client public `web_client_id` configuré ; le CLI joint le gateway ou, en Kubernetes, l'origine publiée du dashboard (relais sans `Origin`), et ses admissions/rotations exigent le client public distinct `cli_client_id`. `/auth/oidc/complete` sert seulement la page frontend du dashboard ; ce n'est pas un endpoint JSON du gateway.

| Méthode et suffixe / Method and suffix | Accès / Access | Requête / Request | Réponse / Response |
|---|---|---|---|
| `GET /status` | Public ; proxy dashboard / Public; dashboard proxy | Aucun Bearer ; aucun cookie requis / No bearer; no cookie required | `200 {version:1,enabled:false}` ou / or `{version:1,enabled:true,issuer,provider_label}` (sans `Set-Cookie` / no `Set-Cookie`). |
| `GET /cli-profile` | Public ; gateway ou proxy dashboard owned (relais sans `Origin`) / Public; gateway or owned dashboard proxy (Origin-less relay) | Aucun Bearer / No bearer | `200 {version:1,enabled:false}` ou / or `{version:1,enabled:true,provider,ca_bundle_pem?,native_admission_available:true}`. |
| `POST /start` | Web ; proxy dashboard / Web; dashboard proxy | `{version:1}` (tout cookie préalable ignoré) / `{version:1}` (any prior cookie ignored) | `200 {version:1,authorization_url,correlation_token}` + `Set-Cookie: __Host-aiguard_oidc` neuf en HTTPS (`aiguard_oidc` en loopback HTTP) / fresh `Set-Cookie: __Host-aiguard_oidc` on HTTPS (`aiguard_oidc` on loopback HTTP). |
| `GET /callback` | Retour IdP ; proxy dashboard / IdP return; dashboard proxy | Cookie émis par `/start`, `state` et `code` ou `error` / Cookie issued by `/start`, `state` and `code` or `error` | `303 Location: /auth/oidc/complete` après résultat corrélé / after a correlated result. |
| `POST /tokens` | Web ; proxy dashboard / Web; dashboard proxy | `{version:1,correlation_token}` ; même cookie neuf / same fresh cookie | `200 TokenDelivery` ou erreur corrélée à usage unique / one-shot correlated error. |
| `POST /refresh` | Web ; proxy dashboard / Web; dashboard proxy | Bearer Web admis + `{version:1,authentication_id,generation,refresh_token}` / Admitted Web bearer plus body | `200 TokenDelivery`. |
| `POST /native-intent` | Natif ; gateway ou proxy dashboard owned (relais sans `Origin`) / Native; gateway or owned dashboard proxy (Origin-less relay) | `{version:1,action}` ; variantes ci-dessous / variants below | `200 {version:1,intent_id,expires_at}` ou / or `{version:1,status:"finished"}`. |
| `POST /admit` | Natif ; gateway ou proxy dashboard owned (relais sans `Origin`) / Native; gateway or owned dashboard proxy (Origin-less relay) | Nouveau Bearer CLI + `{version:1,intent_id}` / New CLI bearer plus body | `201 Session`. |
| `POST /rotate` | Natif ; gateway ou proxy dashboard owned (relais sans `Origin`) / Native; gateway or owned dashboard proxy (Origin-less relay) | Ancien Bearer admis + `{version:1,intent_id,authentication_id,generation,access_token}` / Old admitted bearer plus new access token in body | `200 Session`. |
| `POST /logout` | Type de la session ; proxy dashboard (laisse passer un appel natif sans `Origin` ni Fetch Metadata ; le gateway applique la règle de la session) / Session kind; dashboard proxy (forwards Origin-less native calls; gateway enforces session kind) | Bearer admis + `{version:1,authentication_id,generation}` / Admitted bearer plus body | `200 {version:1,local_session,provider_logout,audit}`. |

Les objets POST refusent les champs inconnus et exigent `version:1`, sans querystring. Un unique Content-Type vaut exactement `application/json` ou `application/json; charset=utf-8` ; corps limité à 35 000 octets et lecture à 5 s. Ces limites d'authentification ne remplacent pas les limites des API métier. Les réponses applicatives portent `Cache-Control: no-store` et `Referrer-Policy: no-referrer`.

Web POSTs require one exact configured `Origin`. Optional Fetch Metadata must be `Sec-Fetch-Site: same-origin` and `Sec-Fetch-Mode: cors|same-origin`, without duplicate fields. Native routes reject any Origin and accept absent Fetch Site or `none`; native logout follows the same rule for a known CLI session. The configured GET callback alone accepts the cross-site IdP return, then enforces correlation. Other routes retain their existing HTTP guards.

`GET /status` et `/cli-profile` ne demandent aucune identité et ne sondent pas l'IdP : `enabled:true` ne prouve pas sa disponibilité. Le profil CLI est une projection publique allowlistée du provider (`OidcConfigV1`) et, si configuré, des seuls certificats d'AC publics ; il ne publie ni mapping, configuration privée, chemin, clé ou audit. Le dashboard sans proxy OIDC configuré refuse ses routes d'authentification avec `503 oidc_not_configured`, même si le gateway dispose d'un statut public. Un dashboard owned sans proxy OIDC ne relaie que `GET /status` ; `cli-profile` et les routes natives y répondent `503 identity_unavailable`.

Le statut Web activé accepte Origin absent ou exactement configuré ; Fetch Site absent, `same-origin` ou `none`, et n'émet aucun `Set-Cookie`. `POST /start` valide syntaxiquement un éventuel `Cookie`, ignore toute valeur préalable et génère toujours côté serveur un nouveau cookie privé : en HTTPS, `__Host-aiguard_oidc` (32 octets CSPRNG en 64 hex minuscules, `Path=/`, `HttpOnly`, `SameSite=Lax`, durée 300 s, `Secure`, sans `Domain`) ; en loopback HTTP local, `aiguard_oidc` (`Path=/auth/oidc`, `HttpOnly`, `SameSite=Lax`, durée 300 s), ainsi qu'un secret pré-remise indépendant `correlation_token` (64 hex minuscules, dont seul le condensat SHA-256 est conservé côté serveur). En HTTPS, tout cookie non préfixé `aiguard_oidc` est ignoré/refusé (aucun repli). Un cookie dupliqué/malformé ou un champ Cookie de plus de 4096 octets est refusé `400 invalid_request`. Ce cookie corrèle une transaction ; il n'authentifie aucune API métier.

Browser login binds start, callback and token handoff to the fresh server-rotated correlation cookie issued by `POST /start` (`__Host-aiguard_oidc` with `Path=/; Secure` and no `Domain` on HTTPS; `aiguard_oidc` with `Path=/auth/oidc` on loopback HTTP); any caller-supplied cookie value on `/start` is ignored and overwritten, and an unprefixed shadow `aiguard_oidc` cookie is never accepted on HTTPS. Callback accepts one `state`, exactly one of `code`/`error`, and only the optional parameters `error_description`, `error_uri`, `session_state`, `iss`; duplicate/unknown parameters are refused and a supplied issuer must match. A matching transaction is consumed before provider exchange. Uncorrelated callbacks cannot replace another pending result. The 303 redirect carries no code/state query. `POST /tokens` requires both the rotated cookie and `{version:1,correlation_token}` matching the transaction's SHA-256 digest in constant time; a mismatched `correlation_token` returns `401 credential_invalid` without evicting the pending delivery, while a matching request consumes the result once within 30 s and clears the exact mode cookie, including on a correlated failure; provider error text is never reflected. Web PKCE lifetime is configured and capped at 300 s.

`TokenDelivery` contient `version:1`, `authentication_id`, `generation`, `token_type:"Bearer"`, `access_token`, `refresh_token` facultatif, `expires_at` RFC3339 et `expires_in_seconds`. Aucun ID token n'est livré. `Session` contient seulement `version:1`, `authentication_id`, `generation`, `expires_at`. La référence d'authentification est un UUID opaque, jamais un credential ou un choix de tenant. La génération est un entier positif `u32`, initialement 1 ; une rotation conserve la référence et incrémente sans boucler. À épuisement, la session est fermée et une nouvelle connexion explicite est requise. L'admission est bornée par l'expiration du token, 1 h absolue et 15 min d'inactivité ; refresh n'allonge pas l'échéance absolue.

`native-intent.action` vaut `{kind:"login"}`, `{kind:"refresh",authentication_id,generation}` ou `{kind:"finish",intent_id,outcome:"cancelled"|"failed"}`. Login ne requiert aucun Bearer et réserve en mémoire une intention bornée, expirable, de durée nominale 300 s avant les appels natifs au fournisseur ; ce TTL ne garantit pas le délai de connexion de bout en bout. `/admit` consomme cette intention et vérifie le nouveau token signé pour le client CLI configuré ; l'intention d'authentification n'est enregistrée durablement qu'après cette preuve vérifiée. Refresh exige l'ancien Bearer CLI encore valide et marque durablement la génération pending avant l'appel fournisseur natif ; son intention et sa complétion sont bornées à 15 s. Finish consomme une intention abandonnée ; pour refresh, il exige aussi l'ancien Bearer exact et ferme l'admission, tandis qu'une intention login ne requiert aucun Bearer et ne persiste rien avant preuve. Le résultat d'audit inconnu/interrompu concerne le refresh authentifié ; une déclaration CLI ne constitue pas une observation de PKCE, nonce ou échange fournisseur par le gateway.

A native refresh begun while valid may complete within its retained 15 s deadline after the old token expires, solely to validate/install a new signed access token of the same principal, issuer and client. `/rotate` consumes that exact intent and old generation/bearer; this exception grants no human read or new refresh under an expired bearer. The final install rechecks the deadline. Refresh pending blocks reads/SSE for the old generation. Successful refresh/rotation replaces it, revalidates memberships/mapping and requires fresh human contexts/cursors. Once refresh is pending, failure, cancellation, expiry or an ambiguous exchange closes local admission; no automatic exchange retry or fallback occurs.

Logout distingue trois résultats : `local_session:"closed"|"unknown"`, `provider_logout:"accepted"|"failed"|"unavailable"|"unsupported"|"not_attempted"` et `audit:"recorded"|"unavailable"`. Seuls référence, génération et Bearer exacts d'une session en mémoire permettent sa fermeture ; un token expiré peut servir à cette seule fermeture connue. Une session inconnue ou une preuve divergente renvoie `unknown/not_attempted/unavailable`, sans appel fournisseur. La fermeture locale précède l'audit/appel IdP ; le client efface aussi son état local avant son appel réseau. Logout natif ne contacte pas l'IdP. `accepted` décrit la réponse de l'endpoint pris en charge, sans promesse de révocation globale des JWT ou des autres sessions.

Les démarrages de connexion initiaux Web et CLI réservent uniquement un état volatil, borné et expirable ; cookie et intention native ne prouvent pas une identité. Avant preuve vérifiée par access token, démarrage, annulation, refus et expiration ne consomment pas l’audit d’authentification durable. Après vérification, une intention doit être durable avant consultation du compte/memberships et admission. Si cette intention ne peut pas être enregistrée, le gateway renvoie `503 audit_unavailable`, sans admission ni audit de lecture de profil tenant. Refresh authentifié, logout et expiration de session conservent leurs audits obligatoires. Ce comportement ne purge ni ne répare un audit déjà plein : conservez sa base et sa politique originales. Un redémarrage perd les tentatives en attente ; recommencez la connexion.

Initial Web/CLI login attempts reserve only bounded, expiring volatile state; a cookie or native intent is not identity proof. Start, cancellation, rejection and expiry before verified access-token proof do not consume durable authentication audit capacity. After verification, a durable intention is required before account/membership reads and admission. If that intention cannot be recorded, the gateway returns `503 audit_unavailable`, without admission or tenant profile-read audit. Authenticated refresh, logout and session expiry keep their mandatory auditing. Existing full ledgers are neither purged nor repaired; preserve their databases and original policy. Restart discards pending login attempts: begin again.

Verified authentication intentions, outcomes and token fingerprints are durable in a separate operator-private audit, not tenant business events or a public HTTP audit feed. Audit failure blocks admission/refresh; logout still reports local closure separately if its audit cannot be recorded. Gateway restart loses all private live admissions, transactions and handoffs. A durable `active` record cannot reconstruct a token owner: sign in again with a newly issued access token. Previously admitted access-token fingerprints remain remembered across restart and cannot be re-admitted/rotated as fresh authority. Tokens themselves are not recoverable from that audit; provider exchange and local audit are not one external transaction.

Les erreurs OIDC suivent `{error:{code,message,retry_action}}`, avec texte prédéfini :400 `invalid_request`,401 `credential_invalid`,403 `origin_denied|permission_denied`,409 `session_conflict`,429 `capacity_exhausted`,503 `oidc_not_configured|audit_unavailable|identity_unavailable|provider_unavailable`. `429 capacity_exhausted` ne signale plus un seau anonyme plein (qui recycle FIFO son plus ancien start non vérifié, OPUS-028), mais reste renvoyé pour les plafonds de débit et de capacité globale. La remise corrélée `/tokens` utilise401 pour ses échecs sauf403 `permission_denied` et503 `audit_unavailable` ; elle peut notamment nommer `credential_expired` ou `login_cancelled`. Les refus HTTP en amont gardent leur propre contrat ; ne pas déduire un statut global à partir du seul code corrélé.

Le gateway réserve avant mutation une capacité distincte de complétion/nettoyage du refresh. Si le traitement d'un refresh par le gateway est annulé, la génération `pending`/`rotating` reste refusée pendant le nettoyage différé. Celui-ci vérifie session, génération, opération et reçu exacts ; il ne peut fermer une rotation plus récente. La réserve couvre aussi les tâches bloquantes en attente. Un arrêt du runtime peut empêcher l'exécution d'une tâche encore en queue : aucune clôture durable n'est garantie par l'annulation, et aucun accès SQLite synchrone de secours n'est exécuté sur Tokio. Un ancien `pending` ne redevient pas une autorisation ; après redémarrage, reconnectez-vous avec un nouveau token, sans réutiliser l'ancienne génération.

The gateway reserves separate refresh completion/cleanup capacity before mutation. If gateway processing of a refresh is cancelled, the `pending`/`rotating` generation remains refused while deferred cleanup runs. Cleanup checks the exact session, generation, operation and receipt, so it cannot close a newer rotation. The reservation also covers queued blocking tasks. Runtime shutdown can prevent a queued task from running: cancellation does not guarantee durable terminal closure, and performs no synchronous SQLite fallback on Tokio. An old pending record never restores authority; after restart, sign in with a new token rather than reusing the old generation.

## Consultation humaine nominative / Named human reads

### Profil owned / Owned source profile

En V1 native, **`owned_sources` est le mode par défaut et l'unique profil admis** (`--human-source-mode legacy`, `--human-sources-activation` et les anciennes sous-commandes d'adoption en place `human-sources prepare|check|apply|resume|upgrade-egress|human-rights` ont été supprimés et sont refusés au démarrage). Les bases SQLite natives V1 utilisent les formats **Store15 et Store16** (le format 14 a été retiré). L'initialisation se fait via `agentsandbox human-sources initialize-native`, `agentsandbox up --initialize-new` ou `agentsandbox setup prepare`.

Le gateway sert les lectures humaines **GET `/api/v1/human/identity`, `/api/v1/human/resources`, `/api/v1/human/events`, `/api/v1/human/events/recent`, `/api/v1/human/events/{id}`, `/api/v1/human/journal/trends`, `/api/v1/human/export`, `/api/v1/human/stream`** (métadonnées), **`/api/v1/human/summary`, `/api/v1/human/workers`, `/api/v1/human/owned/brokers`**, les lectures et mutations d'administration (**`GET /api/v1/human/admin/{quota,usage,memberships,grants,configuration,integrity}`**, **`POST /api/v1/human/owned/admin/{memberships/{id},grants,workers/{id}/settle}`**) ainsi que le contrôle nominatif des sessions (**`GET /api/v1/human/owned/sessions/{targets,preparations/{operation_id},messages/{operation_id},{session_id}/conversation}`**, **`POST /api/v1/human/owned/sessions/{prepare,launch,messages,{session_id}/stop}`**). Sur un tenant **MySQL** en mode `owned_sources`, seules les deux opérations `resources_read` et `events_read_metadata` sont servies (les autres portent `availability:"profile_unavailable"`, et OIDC est refusé au démarrage par `OwnedMysqlOidcUnavailable`). La source retenue et authentifiée détermine l’autorité, jamais un tenant fourni dans la requête.

La découverte vérifie sa propre source. Si un autre Store tenant est volontairement non consulté, `contexts_complete=false` signifie que ses appartenances restent inconnues même s’il est sain. Sans autre source tenant à consulter, `true` reste possible. Les contextes sont opaques ; les ressources portent un reçu durable. Un Store propre occupé renvoie 503 et un budget de lecture épuisé conserve 429, sans repli legacy ni SQL voisin.

Pour `GET /api/v1/human/events/{id}?view=metadata` (ou `view=content` avec le droit correspondant), fournir l’UUID canonique de l’événement en minuscules avec tirets et le contexte opaque proposé par l’identité dans `X-AiGuard-Context`. Le détail opère sur les Stores SQLite owned **15 et 16**. Il applique les mêmes contrôles de source authentifiée, d’epoch, de contexte et de permission que la liste, dont les ACL de la ressource. Le `200` conserve l’enveloppe `HumanPageV1` avec une seule entrée, `has_more:false` et `next_cursor:null`. Le `read_receipt` référence une écriture durable `control.identity.access` pour l’action `event`. Un événement absent ou hors périmètre produit `404 not_found` sans entrée ni reçu dans la réponse.

Les méthodes connues des routes retirées sont refusées `503 identity_unavailable` avant les extracteurs Store ; `HEAD` sur les routes humaines GET en preuve locale renvoie `405 Method Not Allowed` (`Allow: GET`, sans ouvrir le Store), et `503 identity_unavailable` en bearer OIDC. Les chemins/méthodes inconnus gardent le routage 404/405. `GET`/`HEAD` `/healthz` et `/api/v1/status` sont des observations mémoire. Sans OIDC, les GET `/auth/oidc/status` et `/auth/oidc/cli-profile` annoncent `enabled:false`. Avec OIDC lié à Auth5, les 10 routes `/auth/oidc/*` et les 25 routes `OWNED_OIDC_ROUTES` sont ouvertes. Sur SQLite natif 15/16, une lecture de contenu exige une sélection de ressource ou un UUID d’événement exact. L’export des événements exige une ressource explicite et un historique vivant complet. Une sélection avec préfixe archivé est refusée par `409 archived_selection`. Un flux `view=content` est refusé `503 identity_unavailable` avant l’authentification, le contexte et tout accès au Store. Le catalogue propose `events_read_content` et `events_export` sur les sources SQLite natives 15/16. Les permissions nominatives et les partages effectifs bornent chaque lecture. Le direct reste en métadonnées. Le dashboard owned relaie les GET humains autorisés ainsi que les POST délégués et de session (`memberships`, `grants`, `sessions/prepare`, `sessions/launch`, `sessions/messages`, `sessions/{id}/stop`). [Limites opérateur](setup/identity/OWNED_SOURCES.fr.md) · [Preuves logicielles](engineering/evidence/2026-11-13/human-sources-operator/README.fr.md).

Pour `events/recent` owned, l’enveloppe version1 porte `view:"metadata"` et `order:"newest_first"`. La première page scelle un `live_cursor` opaque, accepté par `/api/v1/human/stream` avec exactement la même `limit`, la même vue et la même ressource : le flux part strictement après la borne de cette page, sans rejouer l’historique. Les pages plus anciennes portent `live_cursor:null`. Les curseurs older restent opaques et liés au contexte, à la vue, à la limite, à la ressource et à la borne. Le même sélecteur checked conserve ACL avant LIMIT, masquage, bornes et reçu `events` durable avant publication. Identité et contexte sont revérifiés après commit, sans SQL voisin. Le marqueur historique `stream_mode:"snapshot_only"` n’est plus émis (29 novembre 2026).

Le flux owned `GET /api/v1/human/stream?view=metadata&cursor=…` lit la source retenue de la preuve locale ou OIDC admise. Il exige une position scellée : le `live_cursor` d’une première page récente ou l’`id` du dernier lot livré ; sans `cursor`, il est refusé `400 invalid_cursor`, car un départ au début rejouerait tout l’historique autorisé, lot après lot. Avant chaque lecture, la route vérifie le contexte enregistré et sa révision ; la transaction checked revalide l’appartenance, la révision d’autorisation et les ACL de chaque ressource, et chaque lot non vide lu y laisse un reçu durable `stream` avant toute publication. Une lecture vide n’écrit rien. Avant de publier un lot, la route réauthentifie la preuve et revérifie le contexte et sa révision ; un lot lu puis retenu garde son reçu. Une révocation de l’appartenance ou du contexte, ou un changement de la révision d’autorisation du tenant (compteur unique : tout changement d’identité du tenant ferme chaque flux owned ouvert), termine le flux par un événement SSE `error` (`context_revoked`) puis la fin du corps. Un changement d’identité fait hors du gateway en service rend la source indisponible (`503 identity_unavailable`, `contact_operator`) jusqu’à sa reconstruction. Une révocation validée après la dernière vérification d’un lot publié est constatée à la lecture suivante, environ une seconde plus tard. Tant que le gateway reste sain, une lecture du flux refusée `503` ne publie rien et se répète ; après dix refus de suite, le flux se termine par le dernier refus, avec sa propre classe : `retry` pour un verrou du propriétaire occupé, déconnexion à rouvrir depuis le dernier `id` livré, `contact_operator` pour un défaut persistant. Un Store retenu occupé ne bascule vers aucun autre stockage. Le dashboard owned relaie seulement ce GET en métadonnées.

Sur le profil owned, l'arbitrage de verrou du propriétaire repose sur un mécanisme équitable avec **priorité explicite aux écrivains** (`FairTurnstile` / `write_epoch_blocking`, `src/api/human_sources.rs`) : les écrivains (mutations déléguées, préparation, lancement, consigne, STOP, politiques egress) attendent jusqu'à **`WRITER_GATE_WAIT = 5 000 ms`** (`5 ms` de pas) et signalent leur attente afin que les nouveaux appels `try_read_epoch` (notamment les polls SSE) cèdent immédiatement (`GateBusy`) sans affamer les mutations ni les STOP. La borne de contention lecture/Store interne est **`READ_CONTENTION_WAIT = 10 000 ms`**. Au-delà de la borne, un écrivain répond `503 identity_unavailable` (`retry_action:"retry"`) — ou `egress_policy_busy` (`retry_action:"resume_same_operation"`) pour les politiques egress — sans effet, et la même opération peut être rejouée. Après une validation, une indisponibilité à la vérification finale de la preuve répond `503 retry` : rejouer la même opération avec le même `operation_id` rend le reçu d'origine sans second effet.

In native V1, **`owned_sources` is the default and only admitted mode** (`legacy`, `--human-sources-activation`, and pre-V1 in-place adoption commands are removed and rejected at startup). Native SQLite stores use **Store15 and Store16** (format 14 is removed). On owned **MySQL** tenants, only `resources_read` and `events_read_metadata` are served (others report `availability:"profile_unavailable"`, and OIDC is refused via `OwnedMysqlOidcUnavailable`). Owner-lock arbitration uses writer-priority signaling (`WRITER_GATE_WAIT = 5,000 ms`, `READ_CONTENTION_WAIT = 10,000 ms`, `FairTurnstile`) so SSE stream polls back off rather than starving mutations or STOP requests.

### Routes V1 de sessions, conversation v2, tendances, brokers possédés et règlement / V1 session, conversation v2, trends, owned broker & settlement routes

| Méthode et route / Method & route | Contexte & identité | Contrat et bornes / Contract & bounds |
|---|---|---|
| `GET /api/v1/human/journal/trends?window=1h\|6h\|24h\|7d` | Personnel ou Administration (`journal_trends_read`) · local ou OIDC | Tranches UTC (`12×5m`, `12×30m`, `24×1h`, `7×24h`), plafond 4 096 positions du journal ; couverture indéterminée explicite en cas de troncature ou d'archive ; reçu durable obligatoire. |
| `GET /api/v1/human/owned/brokers` | Administration (`read_broker_registry`) · local ou OIDC | Projection owned `profile:"human_broker_registry_owned_v1"` ; `limit` (1–100), `cursor` scellé, recherche serveur `q=` (1–64 car. NFC) ; heartbeat et checkpoint datés indépendamment ; `/api/v1/human/brokers` reste fermé `503`. |
| `GET /api/v1/human/admin/integrity` | Administration (`read_tenant_metadata`) · local ou OIDC | Vérification à la demande de la chaîne SQLite Store15/16 (`OwnedAuditIntegrity` : `tenant_id`, `valid`, `event_count`, `head_hash`, `error`, `stored_events`, `retention`, `read_receipt` durable). Utilisé par `agentsandbox verify-audit` et par la carte **Intégrité de l'audit** de la vue **Configuration**. |
| `GET /api/v1/human/owned/sessions/targets` | Personnel (`launch_session`) · local ou OIDC | Découverte paginée (`limit`, `cursor`, ≤ 256 cibles examinées par page) des cibles actives autorisées (`LaunchChoice` : `target_id`, `target_revision`, `display_name`, profil conversationnel, révision client) avec reçu durable. |
| `POST /api/v1/human/owned/sessions/prepare` | Personnel (`launch_session`) · local ou OIDC | Corps JSON fermé ≤ **4 096 octets** ; valide la cible, l'ACL et la capacité sans lancer de worker ; renvoie le reçu de préparation et son `operation_id`. |
| `GET /api/v1/human/owned/sessions/preparations/{operation_id}` | Personnel (`launch_session`) · local ou OIDC | Relecture du reçu de préparation par son initiateur (en OIDC : même session d'authentification et génération). |
| `POST /api/v1/human/owned/sessions/launch` | Personnel (`launch_session`) · local ou OIDC | Corps JSON fermé ≤ **4 096 octets** ; confirme la préparation retenue et enregistre l'intention durable consommable par le broker possédé. |
| `POST /api/v1/human/owned/sessions/messages` | Personnel (`send_session_message`) · local ou OIDC | Corps JSON fermé ≤ **50 176 octets** (`SESSION_MESSAGE_BODY_MAX_BYTES`), contenu texte décodé ≤ **8 192 octets UTF-8**, lié à l'époque d'entrée `input_epoch` et à un `operation_id` idempotent ; barrière durable `expiry_fence` contre toute réouverture après expiration (y compris en cas de recul d'horloge). |
| `GET /api/v1/human/owned/sessions/messages/{operation_id}` | Personnel (`send_session_message`) · local ou OIDC | Relecture du reçu durable d'une consigne envoyée par son initiateur. |
| `GET /api/v1/human/owned/sessions/{session_id}/conversation` | Personnel (`send_session_message` ou lecture autorisée) · local ou OIDC | Timeline Conversation v2 par époque : distingue explicitement `queued`, `emission_authorized`, `transmitted`, `acknowledged`, `turn_result`, `delivery_uncertain`, `interrupted_by_stop` et `late_acknowledgement`. |
| `POST /api/v1/human/owned/admin/workers/{id}/settle` | Administration (`settle_execution`) · **local uniquement** | Corps JSON fermé ≤ **8 192 octets** (`OPERATOR_SETTLE_BODY_MAX_BYTES`) ; règle un worker owned jamais réclamé dont l'incarnation de broker ne peut plus se présenter, en enregistrant la preuve déclarée (`declared`) et le reçu durable. |

> **Transport broker possédé (`/api/v1/owned/brokers/*`) :** Les brokers enrôlés (`broker-identity enroll`, `broker serve --enforcer-full3-new <role>`) communiquent avec le gateway exclusivement via la famille `/api/v1/owned/brokers/*` (authentifiée par le Bearer broker courant, sans clé `runner`) : `identity`, `self`, `heartbeats`, `heartbeats/reconcile`, `checkpoints`, `checkpoints/reconcile`, `checkpoints/self`, `launch-inbox`, `stop-inbox`, `launches/{operation_id}`, `launches/{operation_id}/decision`, `supervised-reservations`, `workers/{id}/{arms,arms/{arm_id},armed-start-claims,transitions,settlements,events,provider-activity,export-requests,conversation-open,conversation-reserve,conversation-observe,conversation-state,helper-*,egress-*}`, `relay-{grants,prunes,retention,revokes}` et `kubernetes/session-reservations*`.

### Arrêt humain d'une session native / Human STOP of a native session

`POST /api/v1/human/owned/sessions/{session_id}/stop`, avec l'en-tête `X-AiGuard-Context` d'un contexte personnel (preuve **locale ou OIDC admise** — route incluse dans `OWNED_OIDC_ROUTES`) et le corps `{"version":1,"operation_id":"<uuid>"}` (au plus 1 Kio, `application/json`). L'appelant est le propriétaire du grant de la session, c'est-à-dire son initiateur, ou détient `stop_session` avec un partage `metadata` sur ce grant, dans le même tenant et la même organisation. `200` rend `SessionStopReceiptV1` : `operation_id` et `basis` (`owner` ou `stop_session`) du premier STOP, `stop_id`, `session_id`, `launch_operation_id`, `audit_seq`, `audit_hash`, `replayed`. Une session a un seul STOP : une nouvelle demande d'un appelant autorisé rend le même reçu avec `replayed:true`. `400 invalid_request` pour un UUID de session non canonique, une version autre que 1, une opération nulle ou un champ inconnu ; `404 not_found` à l'identique pour une session absente, d'un autre tenant ou que l'appelant ne peut pas arrêter ; `503 audit_unavailable` quand l'événement d'audit qui porte le STOP ne peut pas être ajouté, et rien n'est demandé. Le repli est alors le STOP local d'urgence du broker ([contrôle de session](engineering/SESSION_CONTROL.fr.md#arrêter-une-session-native)). Après un STOP, `POST /api/v1/human/owned/sessions/messages` répond `409 session_closed` et un message déjà en file n'est jamais émis. Un contexte d'administration est refusé `403 permission_denied`.

`POST /api/v1/human/owned/sessions/{session_id}/stop`, with the `X-AiGuard-Context` header of a personal context (**local or admitted OIDC proof** — included in `OWNED_OIDC_ROUTES`) and the body `{"version":1,"operation_id":"<uuid>"}` (at most 1 KiB, `application/json`). The caller owns the session grant, as its initiator, or holds `stop_session` with a `metadata` share on that grant, in the same tenant and organization. `200` returns `SessionStopReceiptV1`: the first STOP's `operation_id` and `basis` (`owner` or `stop_session`), `stop_id`, `session_id`, `launch_operation_id`, `audit_seq`, `audit_hash`, `replayed`. A session has one STOP: a new request from an authorized caller returns the same receipt with `replayed:true`. `400 invalid_request` for a non-canonical session UUID, a version other than 1, a nil operation or an unknown field; `404 not_found`, identical, for an absent session, another tenant's session or one the caller may not stop; `503 audit_unavailable` when the audit event that carries the STOP cannot be appended, and nothing is requested. The fallback is then the broker's local emergency STOP ([session control](engineering/SESSION_CONTROL.md#stopping-a-native-session)). After a STOP, `POST /api/v1/human/owned/sessions/messages` answers `409 session_closed` and a message already queued is never emitted. An administration context is refused `403 permission_denied`.

### Contrat commun de l'enveloppe et des catalogues humains / Common human envelope & catalogue contract


Le [guide local](setup/identity/README.fr.md) et son [équivalent anglais](setup/identity/README.md) décrivent provisioning, fichiers privés, migration explicite vers5 et reprise ; les guides SSO ci-dessus couvrent l'autre méthode humaine. La preuve humaine est vérifiée à chaque requête/lot ; elle ne donne aucun rôle runner/worker/viewer. Le contrôle propose les contextes issus des memberships durables. Hors `/identity`, fournir un unique `X-AiGuard-Context` proposé ; aucun tenant libre ne choisit le périmètre. Le dashboard relaie les GET humains répertoriés et le changement d’appartenance sur le profil owned.

Human credentials are verified on every request/batch and never become runner/worker/viewer authority. The control offers contexts from durable memberships; all routes except identity require one offered `X-AiGuard-Context`. The dashboard forwards the listed human GETs and the delegated membership change on the owned profile. No caller-supplied tenant chooses scope and no failed human login falls back to technical reads.

`HumanIdentityV1` conserve son enveloppe `version:1` et exige le booléen `contexts_complete`, en plus de la liste `contexts`. `true` indique que toutes les consultations des profils des tenants configurés pour cette réponse ont réussi ; `false` indique qu’au moins une source est indisponible. La liste contient alors seulement les contextes établis par les sources consultables, sans nommer les tenants indisponibles ni deviner des appartenances. Une liste vide avec `contexts_complete:false` n’est pas une preuve d’absence de droits ou de révocation. Le dashboard affiche l’état partiel et propose **Actualiser les contextes** ; la CLI expose le même champ dans sa réponse `identity`.

`HumanIdentityV1` retains its `version:1` envelope and requires the boolean `contexts_complete` alongside `contexts`. `true` means all configured tenant profile lookups for this response succeeded; `false` means at least one source is unavailable. Only contexts established from readable sources are offered; unavailable tenant identifiers and guessed memberships are not disclosed. An empty partial list proves neither absent access nor revocation. The dashboard displays the partial state with **Actualiser les contextes** (refresh contexts); the CLI exposes the same field in its `identity` response.

Ce contrat s’applique aux credentials locaux nominatifs comme aux preuves OIDC admises. Une panne voisine ne sélectionne aucun périmètre. Le store source d’un credential local et le store de chaque contexte sélectionné restent obligatoirement vérifiés ; leur indisponibilité donne `503`, jamais un profil vide. En OIDC, une appartenance active et autorisée établie dans une source saine permet l’admission ; si aucune ne peut être établie et qu’une source est indisponible, le résultat est `503`, pas un refus définitif d’appartenance. Une absence établie sur des sources toutes consultables reste `403`.

The same contract applies to named local credentials and admitted OIDC proofs. A neighboring failure never chooses a scope. A local credential's source store and each selected context's own store must still be checked; their unavailability returns `503`, not an empty profile. OIDC admission may use an approved active membership established in a healthy source. If none is established while a source is unavailable, it returns `503` rather than asserting absent membership; a definitive absence across readable sources remains `403`.

Une saturation de l'admission d'un profil voisin produit aussi cette couverture partielle. La consultation sautée ne réconcilie pas le voisin comme un profil vide et ne révoque pas ses contextes déjà émis. Le store source d'un credential local et le store du contexte sélectionné restent soumis à leurs propres vérifications et limites : leur saturation renvoie `429`, sans produire de liste vide.

A neighboring profile's admission saturation also produces partial coverage. Skipping its lookup neither reconciles it as an empty profile nor revokes its previously issued contexts. A local credential's source store and the selected context's own store still enforce their checks and admission bounds: their saturation returns `429`, never an empty list.

Mettre à jour ensemble gateway, dashboard compilé et CLI natif pour ce contrat : un nouveau client strict refuse le champ manquant ou mal typé, et un ancien client strict peut refuser le champ supplémentaire. Cette évolution de réponse n’ajoute aucune migration de base. Deploy matching gateway, built dashboard and native CLI versions together: a new strict client rejects a missing or malformed field, while an older strict client may reject the added field. This response update introduces no database migration.

`identity.authentication` contient `method`, `credential_id` opaque et `expires_at` RFC3339 ou `null`. `method:"local_credential"` correspond au principal `human_local` et au credential nominatif durable ; `method:"oidc_access_token"` correspond au principal `human_oidc` vérifié `(issuer,subject)` et à une admission OIDC vivante. Dans ce dernier cas, `credential_id` est la même référence opaque que `authentication_id`, pas le token, et l'expiration est celle de l'admission effective. La génération figure dans les DTO d'authentification OIDC ; `/human/identity` ne la publie pas comme un droit supplémentaire. Dans l'audit d'identité, l'acteur `trusted_control` (composants `installer` et `session_launch`, avec l'installation et l'UID local effectif) est une attribution déclarée (`declared`) au contrôle de l'installation qui a créé le tenant : jamais un principal authentifié, un credential ou une approbation humaine.

Human identity explicitly distinguishes local credentials from admitted OIDC access tokens. A signed token without a live admission is insufficient. OIDC capabilities are the intersection of the configured mapping over verified access claims and active control-side memberships, then context mode and resource permissions. Account names, realm administration and a token's caller-supplied tenant claim confer no authority. The mapping never creates a membership; its revision and capability ceiling remain bound during Store revalidation. In the identity audit, the `trusted_control` actor (components `installer` and `session_launch`, with the installation and the effective local UID) is a declared (`declared`) attribution to the control of the installation that created the tenant: never an authenticated principal, a credential or a human approval.

Chaque contexte proposé porte aussi `operations`, le catalogue fermé des opérations nominatives établi par le contrôle pour ce contexte : une entrée par opération, dont `resources_read`, `events_read_metadata`, `events_read_content`, `events_export`, `events_stream`, `journal_trends_read`, `summary_read`, `brokers_read`, `workers_read`, `quota_read`, `usage_read`, `memberships_read`, `configuration_read`, `memberships_manage`, `grants_manage`, `session_launch_prepare`, `session_launch`, `session_message_send` (actives en V1 SQLite selon les droits du contexte et le plafond OIDC), tandis que `launch_approve`, `session_messages_read`, `session_attribution_read` et les sept opérations UI `egress_*` restent explicitement **`not_in_this_build`** en V1 (`src/identity/operations.rs`). Sur un tenant **MySQL** possédé, seules `resources_read` et `events_read_metadata` sont servies (`profile_unavailable` pour les autres). Chaque entrée contient `operation`, `permission` (`granted`, `not_granted`, `requires_administration`, `requires_personal`), `scope` exactement pour une opération accordée (`own_and_shared`, `organization` ou `tenant`) et `availability` (`available`, `profile_unavailable`, `not_in_this_build`). Ce catalogue décrit l’offre ; il n’autorise rien. Chaque route revalide membership, plafond OIDC et permissions de ressource, et une lecture peut encore être refusée (`429`, `503`) au moment de la requête. Le dashboard construit navigation et commandes depuis ce catalogue, sans déduire de droit d’une liste de capacités. Un changement de membership, de version d’autorisation ou d’expiration produit un nouveau contexte et un nouveau catalogue.

Each offered context also carries `operations`, the closed catalogue of named-human operations established by the control for that context: the V1 SQLite active operations above (gated by context rights and OIDC ceiling), while `launch_approve`, `session_messages_read`, `session_attribution_read` and the seven `egress_*` UI operations remain explicitly **`not_in_this_build`** in V1 (`src/identity/operations.rs`). On owned **MySQL** tenants, only `resources_read` and `events_read_metadata` are served (`profile_unavailable` for others). The catalogue describes the offer and authorizes nothing: every route revalidates membership, OIDC ceiling and resource permissions, and a read can still be refused (`429`, `503`) at request time. The dashboard builds navigation and commands from this catalogue and never derives a right from a capability list. A membership, authorization-version or expiry change yields a new context and a new catalogue.

| GET `/api/v1/human/…` | Paramètres / Parameters | Résultat / Result |
|---|---|---|
| `identity` | Aucun / None | Principal, authentification, `contexts_complete` et contextes proposés / Principal, authentication, `contexts_complete` and offered contexts. |
| `resources` | `limit`, `cursor` | Ressources explicitement autorisées, propriétaire et droits distincts / Explicitly authorized resources, owner and separate permissions. |
| `events` | `view`, `resource_kind`, `resource_id`, `limit`, `cursor` | Événements de la sélection autorisée / Events from the authorized selection. |
| `events/recent` | Mêmes paramètres que events / Same as events | Mêmes événements, du plus récent au plus ancien, avec `order`, et `live_cursor` sur la première page / Same events, newest first, with `order`, and `live_cursor` on the first page; contrat ci-dessous / contract below. |
| `events/{event_id}` | `view` | Événement autorisé ou404 uniforme / Authorized event or uniform404. |
| `export` | Mêmes paramètres que events / Same as events | Page autorisée, droit export supplémentaire / Authorized page requiring additional export rights. |
| `stream` | Mêmes filtres et curseur opaque / Same filters and opaque cursor | SSE `human_audit`, page JSON, reprise opaque dans `id` / JSON pages with opaque resumption IDs. |
| `brokers` | Seulement `limit`, `cursor` / Only `limit`, `cursor` | Projection d'infrastructure du tenant, administration `read_broker_registry`, schéma7 / Tenant infrastructure projection, administration `read_broker_registry`, schema7; contrat distinct ci-dessous / separate contract below. |

`view` vaut `metadata|content` et `resource_kind` vaut `session|sandbox|agent|project`. Une page de ressources/événements/export contient `version:1`, `context_id`, `authorization_version` opaque64hex, `items`, `next_cursor`, `has_more`, `coverage:"authorized_selection"` et `read_receipt`. Les pages événements ajoutent `view`, l'export ajoute `selection_complete`. Les révisions d'objets autorisés sont des chaînes décimales ; la version d'autorisation est opaque et ne publie pas le compteur global. Aucun total ni position globale n'est déduit de la pagination. Après le [marqueur des droits humains](setup/identity/README.fr.md#activer-les-capacités-des-droits-humains), la première liaison d’une ressource par l’opérateur n’ajoute que des droits et garde `authorization_version` : une sélection relue sous la même version peut gagner des lignes, jamais en perdre ; un retrait, un tombstone ou une nouvelle liaison change la version.

Resource kinds and views are closed enums. Resource/event/export pages contain the fields above; event pages add their view and export adds `selection_complete`. Revisions of authorized objects are decimal strings, while `authorization_version` is an opaque64hex value, never a global revision counter. Metadata excludes commands, result/data and free-text decision reasons. Content requires content permission; export additionally requires export permission. The typed DTOs are in [identity/access.rs](../src/identity/access.rs). After the [human rights marker](setup/identity/README.md#enable-the-human-rights-capabilities), an operator's first binding of a resource only adds rights and keeps `authorization_version`: a selection re-read under the same version, including one reported `selection_complete`, may gain rows additively but never lose any; a withdrawal, a tombstone or a re-binding changes the version.

Les limites sont1–100 éléments et256KiB pour l'enveloppe complète ; export serveur16MiB/1000pages/300s par branche. Pour l'export, les clients CLI/Web appliquent aussi25pages/4MiB/60s. Le registre est limité à4096 contextes,64 par credential/principal, durée absolue au plus300s et bornée par l'expiration de la preuve, sans éviction vivante. Les curseurs AEAD conservent précédents/retries pendant leur contexte, sans corps mis en cache ; ils restent liés à la sélection, à la limite, à l'identité et aux droits. Un retry peut produire un autre curseur et un nouveau reçu d'audit. Ces budgets ne sont pas un quota contre les relectures.

Limits apply to the complete envelope, not just items. For export, CLI/Web clients additionally cap traversal at25pages/4MiB/60s; those client export limits do not apply to broker registry pages. Contexts and cursor positions expire or are revoked; restarting the gateway invalidates them. SSE advances its resumption ID only after a complete validated frame. Retries may duplicate events; possession proves neither receipt nor download. Each returned batch requires durable nominative audit before restitution. Revocation does not retract bytes already emitted. A stream error is terminal; an empty poll invents no business receipt.

`GET /api/v1/human/events/recent` lit la même sélection autorisée que `events`, du plus récent au plus ancien dans l'ordre de réception par le contrôle. La query fermée accepte `limit` (défaut25,1–100), `view` (`metadata` par défaut, ou `content`), `resource_kind` et `resource_id` (les deux ou aucun) et `cursor` opaque ; aucun corps, aucun autre champ. La page ajoute `order:"newest_first"` et `live_cursor` à l'enveloppe des pages événements ; `has_more` vaut `next_cursor != null` et signale des événements autorisés plus anciens. La première page (sans `cursor`) fixe une borne à la tête de l'audit lue dans sa transaction : les pages suivantes lisent strictement sous le plus ancien élément rendu, sans trou ni répétition, et un événement enregistré pendant la pagination n'y entre pas. `live_cursor` n'existe que sur cette première page : `stream` l'accepte avec exactement les mêmes `limit`, `view` et ressource, et ne livre alors que les événements enregistrés après cette borne, sans rejouer l'historique. Aucune position d'audit n'est publiée. Un curseur est lié à sa route : `next_cursor` de `events/recent` est refusé par `events`, `export` et `stream`, leurs curseurs sont refusés par `events/recent`, et `live_cursor` n'est accepté que par `stream` ; toute autre limite, vue ou ressource répond400 `invalid_cursor`.

Autorisation, masquage et bornes sont ceux de `events` :1–100 éléments,256KiB pour l'enveloppe complète, une page pouvant porter moins d'éléments que `limit` avec `has_more:true`. Le budget de traversée (1000pages,16MiB, durée du contexte) vaut **par traversée**, c'est-à-dire par chaîne de curseurs, comme pour `events` : une requête sans `cursor` ouvre une nouvelle traversée et `live_cursor` une traversée de flux neuve. Ce budget n'est donc pas un plafond par contexte ; la borne cumulée est le budget de reçus de lecture humaine du principal, avec la fréquence et les places de lecture du tenant. Son dépassement répond429 `capacity_exhausted`, action `select_context`.

Autorisation, projection et reçu durable `control.identity.access` d'action `events` partagent une transaction du Store, page vide comprise ; le reçu compte dans les budgets humains et ne distingue pas cette lecture de la lecture `events`. La route réauthentifie avant publication. Un reçu peut subsister lorsqu'un refus postérieur à cette transaction (révocation, expiration, budget de traversée) empêche la publication : il ne prouve pas une remise. Erreurs :400 `invalid_request|invalid_cursor` ;401 ;403 `context_required|context_invalid|context_expired|context_revoked` (action `select_context`) ou `permission_denied` ;404 `not_found` lorsque la ressource filtrée est absente ou non accordée ;429 `capacity_exhausted|audit_read_budget_exhausted` ;503. Après une mutation d'identité du tenant, une révocation ou une expiration, la route, un `next_cursor` déjà émis et un `live_cursor` déjà émis sont refusés sans élément, et un flux ouvert se termine par une erreur. Route additive, sans migration : un gateway qui ne la sert pas répond404 `not_found` (`recent` n'est pas un identifiant d'événement). Le dashboard la relaie à ce chemin exact.

`GET /api/v1/human/events/recent` reads the same authorized selection as `events`, newest first in the order the control received the events. The closed query accepts `limit` (default25,1–100), `view` (`metadata` by default, or `content`), `resource_kind` with `resource_id` (both or neither) and an opaque `cursor`; no body and no other field. The page adds `order:"newest_first"` and `live_cursor` to the event page envelope; `has_more` equals `next_cursor != null` and reports older authorized events. The first page (no `cursor`) fixes a bound at the audit head read in its transaction: later pages read strictly below the oldest returned item, without gap or repeat, and an event recorded during pagination never enters them. `live_cursor` exists on that first page only: `stream` accepts it with exactly the same `limit`, `view` and resource, then delivers only events recorded after that bound, without replaying history. No audit position is published. A cursor is bound to its route: a `next_cursor` of `events/recent` is refused by `events`, `export` and `stream`, their cursors are refused by `events/recent`, and `live_cursor` is accepted by `stream` only; any other limit, view or resource returns400 `invalid_cursor`.

Authorization, masking and bounds are those of `events`:1–100 items and256KiB for the complete envelope, so a page may carry fewer items than `limit` with `has_more:true`. The traversal budget (1000pages,16MiB, context lifetime) applies **per traversal**, that is per cursor chain, as for `events`: a request without `cursor` starts a new traversal and `live_cursor` a fresh stream traversal. It is therefore not a per-context ceiling; the cumulative bound is the principal's human read receipt budget, with the tenant's read frequency and read slots. Exceeding it returns429 `capacity_exhausted` with `select_context`.

Authorization, projection and the durable `control.identity.access` receipt with action `events` share one Store transaction, including for an empty page; the receipt counts against the human budgets and does not distinguish this read from the `events` read. The route reauthenticates before publication. A receipt may remain when a refusal after that transaction (revocation, expiry, traversal budget) prevents publication: it does not prove delivery. Errors:400 `invalid_request|invalid_cursor`;401;403 `context_required|context_invalid|context_expired|context_revoked` (`select_context`) or `permission_denied`;404 `not_found` when the filtered resource is absent or not granted;429 `capacity_exhausted|audit_read_budget_exhausted`;503. After an identity mutation of the tenant, a revocation or an expiry, the route, an issued `next_cursor` and an issued `live_cursor` are refused without any item, and an open stream ends with an error. Additive route, no migration: a gateway that does not serve it returns404 `not_found` (`recent` is not an event identifier). The dashboard forwards it at this exact path.

Les flux SSE humains partagent une limite de 4 par principal canonique et
24 par tenant, dans le total de 32 flux techniques/humains de ce tenant.
Changer de credential ou de contexte ne crée aucune nouvelle part. Un refus
renvoie `429 capacity_exhausted` avec `retry_action:"close_unused_streams"` ;
fermer les flux inutiles avant reprise. Un échec interne d'admission renvoie
`503 stream_admission_unavailable`, action `contact_operator`. Les permis
restent dans le Body admis jusqu'à son drop, même après erreur terminale/EOF.
Un client non pollé peut retenir sa part. Ces permis ne sont pas ceux des
segments I/O Store et ne bornent pas tous les sockets HTTP.

Human SSE shares a limit of 4 streams per canonical principal and 24 per
tenant, within that tenant's shared total of 32 technical/human streams.
Changing credential or context does not create another share. Rejection is
`429 capacity_exhausted` with `retry_action:"close_unused_streams"`; close
unused streams before reconnecting. Internal admission failure returns
`503 stream_admission_unavailable` with `contact_operator`. The admitted Body
retains its permits until drop, including after a terminal error/EOF. An
unpolled client can occupy its share. These permits are separate from Store
I/O segments and do not bound all HTTP sockets.

Les reçus humains ont aussi un budget cumulatif par tenant et principal,
distinct des limites de pages, de flux et de fréquence. Identité, page vide
REST, export et lot SSE livré consomment chacun un reçu ; un poll SSE vide
n'en consomme pas. Le coût est celui du payload préparé persisté, compté en
événements et octets UTF-8. Rotation, contexte neuf et redémarrage ne rendent
aucun crédit. Une lecture refusée pour budget reçoit
`429 {error:{code:"audit_read_budget_exhausted",message:...,retry_action:"contact_operator"}}`,
sans données ni `Retry-After`. Les nouvelles écritures ordinaires devant la
réserve d'identité reçoivent de même `audit_write_budget_exhausted`. Une base
physiquement pleine reste503. Les profils voisins suivent encore le contrat
partiel ci-dessus ; en OIDC, si aucun profil n'est lisible, la réponse peut
rester503. Voir les
[budgets et procédures EN](setup/identity/README.md#audit-budgets-and-stream-capacity)
et [FR](setup/identity/README.fr.md#budgets-daudit-et-capacité-des-flux).

Human receipts also have cumulative tenant/principal budgets, separate from
page, stream and frequency limits. Identity, an empty REST page, export and a
delivered SSE batch each consume a receipt; an empty SSE poll does not. Cost
is the exact prepared stored payload, in events and UTF-8 bytes. Rotation,
new contexts and restart do not replenish usage. Budget rejection returns
`429 {error:{code:"audit_read_budget_exhausted",message:...,retry_action:"contact_operator"}}`
without data or `Retry-After`. New ordinary writes reaching the identity
reserve similarly return `audit_write_budget_exhausted`. Physical exhaustion
remains503. Neighboring profiles retain the partial-coverage contract above;
OIDC with no readable profile can still return503. Follow the linked budget
configuration/recovery guides instead of retrying a cumulative refusal.

Les contextes/curseurs lient aussi méthode d'authentification, empreinte de la preuve, référence et révision/génération, révision du mapping OIDC, membership, organisation, mode et version d'autorisation. Chaque poll SSE revérifie l'admission et ces droits avant restitution : refresh pending, rotation, logout, expiration ou révocation termine l'ancien flux avec erreur. La nouvelle génération impose de demander `/identity` et sélectionner un contexte neuf ; aucun curseur ni export de l'ancienne génération ne se transfère. SSE and context bindings preserve the OIDC capability ceiling; a new generation cannot reuse the previous authorized view.

Les erreurs humaines sont `{error:{code,message,retry_action}}`.401 ferme la session humaine, même après changement local de contexte ;403 de contexte retire ses données/curseurs et exige une nouvelle sélection ; un refus de ressource ne déconnecte pas toute la session.404 ne distingue pas objet absent et inaccessible.400 refuse entrée/curseur,429 indique capacité,503 contrôle/audit indisponible ; `migration_required`503 demande `contact_operator`, sans repli viewer. Les actions sont `authenticate|select_context|review_permissions|reduce_page|retry|contact_operator|close_unused_streams`.

Human errors use the envelope above.401 closes the human session independently of a previous context change or an unreadable response body. Context revocation/expiry clears that context; an individual resource refusal does not log out the whole session.404 hides absence versus inaccessibility. Capacity and storage/migration failures remain explicit; neither is an empty result or a viewer fallback.

Pour les routes métier `/api/*`, le dashboard relaie les lectures de sa liste explicite, dont les workers, quotas, allocations et la projection humaine brokers. Sur le profil owned, le POST de changement d’appartenance complète cette liste. La consultation technique des reçus d’opérations du broker utilise le gateway. Les opérations d'authentification OIDC suivent leur allowlist distincte ci-dessus. Les lectures paginées workers/usage acceptent uniquement `cursor` (UUID canonique) et `limit` (1 à 100, 50 par défaut). Le curseur est le dernier worker ou la dernière tentative de la page. Un paramètre inconnu est refusé `400` ; le client ne choisit pas le tenant.

## Registre brokers humain / Human broker registry

> **Route active V1 :** en mode V1 `owned_sources`, la lecture du registre brokers utilise **`GET /api/v1/human/owned/brokers`** (`profile:"human_broker_registry_owned_v1"`, avec recherche serveur facultative `q=` de 1 à 64 caractères NFC, admis en preuve locale et OIDC). L'ancienne route `GET /api/v1/human/brokers` reste fermée (`503 identity_unavailable`) par `route_gate`.

`GET /api/v1/human/owned/brokers` exige une preuve humaine locale/OIDC admise et un unique `X-AiGuard-Context` proposé par `/human/identity`. Le contexte doit être `administration` et porter `read_broker_registry`. Cette capacité explicite vise l'infrastructure de tout le tenant authentifié ; l'ancien `read_tenant_metadata` garde sa portée ressources filtrée par organisation. Aucune promotion des anciens grants/mappings, aucun rôle IdP implicite et aucun credential technique ne donnent cette lecture humaine. OIDC exige membership actif **et** plafond explicite sur claims vérifiés. Seul le contrôle de confiance authentifié/hors ligne peut ajouter/réactiver ce droit ; un administrateur d'organisation peut le conserver dormant ou le retirer, jamais l'ajouter/réactiver. Principal et organisation du membership restent immuables.

This human GET requires an admitted local/OIDC proof and one offered `X-AiGuard-Context`, with administration mode and explicit `read_broker_registry`. It covers infrastructure metadata for the authenticated tenant; historical organization-scoped resource permissions stay unchanged. Existing accounts/mappings gain nothing automatically. OIDC needs both an active local membership and an explicitly configured verified-claim ceiling. Organization administrators cannot introduce/reactivate the right; trusted control/offline authority is required. No technical credential or caller tenant selector replaces the human proof.

La query fermée accepte seulement `limit` (défaut25,1–100) et `cursor` opaque facultatif. Aucun corps, filtre tenant/organisation, `view`, `resource_kind`, `after` ou accès de détail/export/stream brokers. Champs inconnus/curseur invalide sont refusés. Le dashboard relaie ce GET vers son gateway fixe et transmet preuve/contexte ; il ne contacte aucun moteur Docker/Podman/Kubernetes.

The closed query accepts only optional `limit` (default25,1–100) and opaque `cursor`. There is no broker detail, export or stream endpoint in this human slice. Unknown query fields are refused. The dashboard forwards this GET with human proof/context to its fixed gateway; it neither receives runner keys nor accesses an engine.

| Champ / Field | Contrat / Contract |
|---|---|
| `version` | `1` ; enveloppe fermée / closed envelope. |
| `context_id`, `authorization_version` | Chaînes opaques64hex correspondant au contexte courant / Opaque64hex strings matching the current selected context. |
| `source`, `consistency`, `runtime_inventory` | Exactement / Exactly `"tenant_broker_registry"`, `"live_keyset"`, `"unknown"`. |
| `evaluated_at` | Heure RFC3339 d'évaluation du registre par le serveur / Server registry evaluation time, RFC3339. |
| `items` | Au plus100 projections `HumanBrokerItemV1` / At most100 typed broker projections. |
| `has_more`, `next_cursor` | Booléen et chaîne opaque si suite, sinon `null` / Boolean and opaque continuation string, otherwise `null`. |
| `read_receipt` | Objet fermé `request_id`, `audit_event_id` (UUIDs), `received_at` (RFC3339) / Closed object with read request/event UUIDs and receipt time. |

Chaque ligne contient seulement `broker_id`, `incarnation_id`, `grant_revision`, `heartbeat_revision`, `state`, `authorities`, `granted_at`, `not_after`, `revoked_at` et `last_heartbeat`. Révisions et séquence heartbeat sont des **chaînes décimales canoniques**, pas des nombres flottants ; `heartbeat_revision` peut être `"0"`. Les IDs broker/incarnation sont des UUIDs canoniques. `authorities` contient1–16 objets fermés `{authority_id,runtime_kind,authority_id_redacted}` : runtime `docker|podman|kubernetes`, ID texte avec `false`, ou `null` avec `true` si masqué. Un identifiant obligatoire ou timestamp nécessitant masquage bloque la restitution au lieu d'être remplacé par une identité inventée.

Each row contains only the named fields above. Grant/heartbeat revisions and heartbeat sequence are canonical decimal **strings**; heartbeat revision may be `"0"`. `authorities` contains1–16 closed records with runtime `docker|podman|kubernetes`. A masked authority ID is `null` with `authority_id_redacted:true`; required identity/time fields that need redaction fail closed. Raw grants, credential IDs/digests, paths, secrets and arbitrary configuration are excluded.

`revoked_at` vaut RFC3339 ou `null`. `last_heartbeat` vaut `null` ou l'objet fermé `{incarnation_id,sequence,received_at,lease_expires_at,heartbeat_provenance:"declared",reception_provenance:"observed"}`. Les timestamps décrivent la réception du contrôle et le bail enregistré ; un heartbeat d'une ancienne incarnation reste visible et ne devient pas celui de l'incarnation courante. Les états du registre sont :

`revoked_at` is RFC3339 or `null`. The optional closed heartbeat object above separates the broker's declaration from observed control reception. An older incarnation's last heartbeat remains visible; it is not reassigned to the new incarnation.

| `state` | Interprétation / Interpretation |
|---|---|
| `unseen` | Aucun heartbeat de l'incarnation courante / No heartbeat for the current incarnation. |
| `current` | Bail enregistré courant / Recorded lease is current. |
| `stale` | Bail non courant / Lease is stale. |
| `expired` | Autorisation expirée / Grant expired. |
| `revoked` | Autorisation révoquée / Grant revoked. |
| `clock_uncertain` | Évaluation incompatible avec l'horloge / Clock prevents a reliable lease evaluation. |

Aucun de ces états n'est une observation d'exécution, d'arrêt, de nombre de workers, de consommation ou de quota libéré. `runtime_inventory:"unknown"` reste obligatoire. Une autorité `kubernetes` est déclarée, sans lancement de pod ou adaptateur qualifié déduit. Les lignes sont celles des vraies mutations du registre ; l'ingestion d'événements ne constitue pas un enregistrement de broker.

None of these states observes a running/stopped worker, usage or quota release. Runtime inventory stays unknown. A declared Kubernetes authority proves no pod launch or qualified adapter. Only real authorized registry operations create rows; audit-event ingestion is no registration substitute.

La lecture trie les IDs broker en ordre croissant et utilise une pagination **live keyset**, sans snapshot, watermark global ou total. Une réponse complète est bornée à256Kio et peut contenir moins que `limit` pour respecter les octets. Un registre/page vide réussi est distinct d'une erreur. Le curseur brokers a son domaine typé et reste lié à la preuve, contexte, version d'autorisation et limite ; il ne s'utilise pas pour ressources, événements, export ou SSE. Une traversée est bornée à1000pages/16Mio et à l'expiration absolue du contexte (au plus300s). Un retry produit son propre reçu ; aucun curseur/reçu ne prouve livraison ou complétude.

Paging uses ascending broker IDs and a **live keyset**: rows may change between pages. There is no snapshot or total. The complete response is bounded to256KiB and may contain fewer rows than the requested limit. Broker cursors cannot be reused on resource/event/export/stream routes or with another proof/context/version/limit. A traversal is bounded to1000pages/16MiB within the context's maximum300s lifetime. Retries have their own receipts and establish no delivery/completeness proof.

Le Store revalide l'autorisation, construit la projection bornée et engage le reçu obligatoire `control.identity.brokers.access` dans une transaction. La route revérifie preuve, mapping, membership et contexte avant publication. Un reçu durable peut donc subsister si une révocation interdit ensuite la restitution ; il ne certifie pas une livraison atomique. Les budgets humains F1 tenant/principal sont partagés avec identité/ressources, même pour une page vide. Panne d'audit, masquage impossible ou stockage indisponible ⇒ aucune page. Le reçu n'est ni une signature externe ni une preuve runtime.

Authorization, bounded projection and mandatory durable `control.identity.brokers.access` receipt share one Store transaction; the route reauthenticates before publication. A receipt may remain when a subsequent revocation prevents publication; this is not atomic delivery. Empty pages share the existing tenant/principal human F1 budgets. Mandatory audit/storage failure returns no page. The receipt is neither an external signature nor runtime evidence.

| Résultat / Result | Action |
|---|---|
| `403 permission_denied` | Droit administration absent ; faire vérifier membership/plafond, sans repli / Verify explicit membership/ceiling; no fallback. |
| `401` ou contexte refusé / or refused context | Effacer les données concernées, se reconnecter/sélectionner un contexte proposé / Clear affected data, authenticate/select an offered context. |
| `503 migration_required`, `contact_operator` | Migration6→7 hors ligne sauvegardée / Explicit backed-up offline6→7 migration. |
| `429 audit_read_budget_exhausted`, `contact_operator` | Refus cumulatif ; arrêter les retries, conserver base/politique/reçus et réparer la capacité / Cumulative refusal; stop retries, preserve database/policy/receipts and repair capacity. |
| Autre429 / Other429 | Limite temporaire d'admission ou traversée ; suivre son `retry_action` / Temporary admission or traversal bound; follow its action. |
| `503 audit_unavailable` / source indisponible | Réparer le stockage obligatoire ; jamais une liste vide / Repair mandatory storage; never an empty list. |

La migration explicite6→7 conserve la même SQLite, vérifie un backup neuf et ajoute atomiquement son marqueur chaîné de capacité. Les nouveaux lecteurs acceptent encore5/6 ; le nouveau droit et cette lecture sont refusés avant7. Aucune activation ni attribution implicite. Les guides [EN](setup/workloads/README.md#enable-named-broker-registry-reads)/[FR](setup/workloads/README.fr.md#activer-la-lecture-nominative-du-registre-brokers) couvrent5→6→7 depuis setup5. Le registre humain ne qualifie ni fédération, transport brokers/workers, agrégation complète, capacité100 ou production ; l'usage non observé reste inconnu et `billable=false` inchangé.

Explicit6→7 migration verifies a fresh backup and atomically adds the capability marker in the same tenant SQLite. New readers retain5/6 compatibility, but the new right/read requires7. No automatic activation or grant occurs. Follow the linked EN/FR procedures, including setup5. This view qualifies no federation, broker/worker transport, complete aggregation, capacity100 or production release; unknown usage and the existing nonbillable contract remain unchanged.

### Santé et provenance du juge / Health and judge provenance

Le gateway conserve la réponse saine `200 {status:"ok",service:"gateway",version:...}`. Il renvoie `503` avec `status:"unavailable"` et `reason:"configuration_or_audit_unavailable"` si ses credentials sont invalides, aucun Store n'est utilisable ou un échec d'intégrité a déjà été verrouillé. Ce contrôle mémoire ne lance ni requête Jev ni vérification complète du stockage. Un juge configuré n'est pas déclaré joignable par cette sonde.

The gateway preserves its healthy `200` response. Invalid credentials, no usable Store or an already latched audit failure produce `503` with the fixed reason above. This in-memory probe does not contact a judge or perform a fresh durability/integrity scan; configured does not mean reachable.

Le gateway attache à ses Stores une vue immuable réunissant les masques du contrôle, du backend et des Stores configurés. Le Store original fourni par l'appelant n'est pas modifié ; les événements déjà persistés ne sont ni remasqués ni réécrits. The gateway uses immutable Store siblings with the combined redaction dictionary; caller-owned Store instances and previously persisted events remain unchanged.

La réponse de décision et son événement durable portent une métadonnée `jev` additive, ou `null` sans juge supplémentaire. Les replays rendent l'ancienne métadonnée, sans réévaluation ni réattribution. Les nouvelles évaluations distinguent :

| Champ / Field | Contrat / Contract |
|---|---|
| `backend` | `typesafe`, `rust_rules`, `local_openai` ; les sélecteurs CLI des deux derniers utilisent des tirets |
| `selection_source` | `cli`, `environment`, `legacy` ou `programmatic` |
| `status` | `configured`, `skipped_local_policy`, `evaluated` ou `unavailable_or_invalid` ; aucune preuve d'effet runtime |
| `config_sha256`, `configuration` | Empreinte et paramètres non secrets résolus ; aucun chemin de credential ni valeur de clé |
| `requested_model`, `model` | Modèle demandé et modèle déclaré par la réponse, distincts ; `null` lorsque non disponible |
| `confidence`, `usage` | Données fournisseur validées ou `null` ; Rust/local n'inventent aucun score, une inconnue ne devient pas zéro |
| `provider_outcome`, `outcome` | Pour le modèle local, avis fourni et résultat effectif distincts ; Allow consultatif devient Review, puis refus API |

Decision responses and their durable events carry the additive metadata above; historical replays preserve the original record. Provider-reported scores/tokens do not become observed resource consumption or a bill. The mandatory Rust policy runs first. Unknown Rust-catalogue input, local advisory uncertainty and judge errors cannot authorize execution.

Le transport TypeSafe valide les doublons de champs décisionnels/score/usage avant conversion en JSON générique. Son usage réseau est normalisé aux compteurs connus entrée/sortie, chacun entier non négatif ou `null` ; les extensions non utilisées ne sont pas restituées. Le type public Rust `JevAnswer.usage` reste un `Value`. Le helper historique `parse_answer(Value)` conserve cette valeur fournie par l'appelant, mais ne peut retrouver des doublons déjà éliminés en amont. Pour la configuration et les limites, voir [le guide FR](setup/providers/README.fr.md#choisir-le-moteur-de-décision) et [the English guide](setup/providers/README.md#choose-the-decision-engine).

L'ingestion `POST /api/events` (et son alias `/api/v1/events`) refuse avec `403` les racines `security.decision`, `control`, `worker` et `usage.allocation`, ainsi que leurs descendants séparés par un point. Les décisions centrales sont produites par `/decide` ; un événement fourni par le runner ne peut créer une autorisation en cache. Les déclarations fournisseurs telles que `usage.reported` restent admises. Ce contrôle s'applique aux nouvelles ingestions : il ne permet pas d'authentifier rétroactivement un événement usurpé dans une ancienne base. L'historique n'est ni supprimé ni réécrit automatiquement ; une future admission d'exécution ne doit pas convertir ces anciens événements en droits de lancement.

## Diagnostic de transport Jev / Jev transport diagnostics

Le champ historique `jev.error` reste inchangé. Certains refus `transport_unavailable` ajoutent `jev.diagnostic` : `hop:"configured_endpoint"`, `phase:"send"|"response_body"`, `kind:"timeout"|"connection_error"|"http_status"|"transport_error"` et, si observé, `http_status`. Aucun corps, URL, header ou erreur reqwest brute n'y est conservé. Un502 reçu d'un relais décrit ce relais, pas nécessairement le statut ou la cause du modèle derrière lui. L'absence de diagnostic n'autorise aucune conclusion de succès.

The legacy error code is preserved. Optional diagnostics report only the configured endpoint's observed failure phase/category/status, without upstream bodies or secret-bearing details. They do not establish a model's hidden cause, successful evaluation, or resource usage. Existing decision replays retain their original metadata; they are not diagnosed again.

Pour le backend local, configuration/fingerprint incluent les paramètres fixes effectivement envoyés (256tokens maximum, température0, sans streaming, formatJSON) et le hash du prompt. Une collision de masque avec une clé/rôle/prompt/paramètre fixe refuse avec `invalid_configuration` avant POST. Les données utilisateur restent masquées normalement. Le délai de connexion est de 2 secondes. Le délai de requête entière vaut 5 secondes par défaut et peut être fixé de 1 à 12 secondes pour le backend local. La configuration auditée contient le délai effectif dans `jev.configuration.transport.timeout_seconds`. L’appel reste sans relance ni repli et l’avis ne dépasse pas Review. For an admitted local call, the fixed-frame mask check keeps the recorded prompt hash consistent with the sent prompt; it never disables redaction to obtain a response.

## Demande de décision

```json
{
  "request_id": "0169b1de-e9d3-4eed-8f27-af2f5fd97493",
  "profile": "strict",
  "command": {"argv": ["/usr/bin/id"], "cwd": "/workspace"},
  "project_id": "project-example",
  "sandbox_id": "sandbox-example",
  "agent_id": "agent-example",
  "session_id": "session-example",
  "correlation_id": "correlation-example",
  "trace_id": "trace-example",
  "human_approved": false,
  "approval_hash": null
}
```

Une approbation conserve cette demande, ses IDs, son profil et sa commande. Seuls `human_approved` et `approval_hash` changent. Le hash est calculé sur la représentation sérialisée de la demande avec ces deux champs remis à leurs valeurs neutres. Le CLI utilise la même fonction Rust que la gateway. Ne pas recalculer le hash en supposant qu'un JSON réordonné est équivalent au format canonique du type Rust.

Le contrat du checkout ajoute `execution_mode` facultatif : absent signifie batch et conserve exactement les JSON/hashes historiques ; la seule valeur présente reconnue est `"interactive_tty_v1"`. Elle fait partie du hash de demande et de l'événement durable `security.decision`. Une approbation batch ne peut donc pas autoriser un canal interactif. Modifier ce mode sous la même identité constitue un conflit, pas une nouvelle décision implicite. Les valeurs inconnues sont refusées. Ce nouveau transport reste [en qualification](engineering/evidence/2026-10-30/interactive-cli/README.md), distinct du candidat batchv2 déployé en QA.

`provider_resolution` est un second champ facultatif, réservé à la sélection fournisseur gérée. **Son omission** conserve les octets/hashes historiques ; **`null` explicite est refusé**, comme une structure ou une variante inconnue. Exemple de résolution publique, sans credential :

```json
{
  "version": 1,
  "client": "claude_code",
  "auth_mode": "api",
  "transport": "batch",
  "profile_id": "claude-api",
  "profile_revision": 1,
  "model": "claude-haiku-5-5",
  "credential_binding_id": "ccaf8b98-84f5-4346-a030-c30246145821",
  "credential_names": ["AI_GUARD_PROVIDER_BOOTSTRAP"],
  "invocation_preset_version": 1,
  "provenance": {"client": "cli", "auth_mode": "cli", "profile": "profile", "model": "cli"}
}
```

Les clients sérialisés sont `codex` et `claude_code`, les modes `api` et `subscription`, les transports `batch` et `interactive_tty`. Les provenances sont `cli`, `profile`, `default_profile` ou `auto`. Le modèle est facultatif et omis lorsqu'il n'est pas fixé. Le binding est un UUID opaque ; ni source privée ni digest de credential ne figurent dans cette structure. L'argv autorisé est celui du bootstrap Rust avec ses seules options publiques ; le prompt en fait partie et ne doit contenir aucun secret.

La résolution entière participe au hash, à l'événement durable et à la vérification de l'admission ; un changement client/mode/transport/profil/révision/modèle/binding exige une nouvelle demande. Le rejeu d'audit relit ce type strict sans rétrograder une valeur invalide en demande historique. L'identité tenant runner/viewer reste indépendante de l'authentification fournisseur. Les [commandes et profils livrés](engineering/PROVIDER_AUTH.md#état-livré-et-limites--30-octobre-2026-après-revue) ne constituent pas une nouvelle API HTTP de secrets ou de lancement.

La réponse est de la forme :

```json
{
  "decision": {"outcome": "allow", "engine": "deterministic", "rule": "exact_allowlist", "reason": "Invocation exacte présente dans la politique locale."},
  "request_hash": "<sha256>",
  "jev": null,
  "audit_seq": 12,
  "audit_hash": "<sha256>",
  "receipt": {
    "version": 1,
    "request_id": "0169b1de-e9d3-4eed-8f27-af2f5fd97493",
    "request_hash": "<sha256>",
    "phase": "initial",
    "audit_seq": 12,
    "audit_hash": "<sha256>"
  }
}
```

Le broker refuse une réponse sans acquittement d'audit durable ou ne correspondant pas au hash demandé. Un refus n'est pas transformé en autorisation par une confirmation humaine. La gateway n'exécute jamais le contenu du champ `command`.

Une demande possède une identité durable `request_id` dans la base de son tenant. Répéter le même contenu et la même phase (`human_approved=false` ou `true`) restitue la décision, le résultat Jev et `audit_seq` du premier événement engagé, y compris après redémarrage ou concurrence. Modifier le contenu en conservant cette identité renvoie `409`. Pour une nouvelle évaluation, créer une nouvelle demande avec un nouvel UUID ; une décision déjà engagée n'est pas réévaluée implicitement après changement de politique ou indisponibilité Jev.

La phase approuvée exige une décision initiale `review` déjà durable et antérieure à l'approbation, ainsi que son hash exact. L'absence de revue ou un faux hash renvoie `403`, même si une autorisation approuvée existe déjà en cache. La phase initiale répétée continue à restituer la revue initiale ; seule la phase approuvée peut restituer la décision approuvée. Un historique ancien contenant plusieurs décisions pour une même phase ou des métadonnées incomplètes renvoie `409`, sans fusion ni modification des preuves.

Une décision déjà durable peut être relue lorsque la capacité d'audit est pleine ; une nouvelle décision reste refusée `503`. Un audit corrompu, un schéma inattendu ou une substitution du fichier bloque aussi les reprises. Une identité dont les métadonnées seraient altérées par le masquage des secrets est refusée `400` avant persistance. La réponse idempotente n'est pas un ticket de lancement : l'admission ci-dessous exige une nouvelle vérification.

## Admission et cycle de vie des workers

Les contrats sérialisés stricts font autorité dans [src/control.rs](../src/control.rs). Une réservation `AdmissionV1` contient `version:1`, un `operation_id` UUID, la demande de décision originale, son `receipt` exact et une spécification `launch` complète. Cette dernière lie session, commande/profil, autorité et type de runtime, référence et SHA-256 de l'image, réseau, ressources, durée, profil de sûreté, absence de restart, empreinte du manifeste de copie, version d'import, fournisseur et noms de credentials. Elle ne transporte aucune valeur de secret. Le profil livré fixe actuellement 2 CPU, 1 Gio et 256 PID ; il ne prétend pas offrir des limites arbitraires.

Pour un fournisseur géré, `launch.provider_resolution` est exactement égal à celui de `decision_request`, avec omission historique ou refus de `null` explicite selon la même règle. `launch.credential_binding_id` et `launch.credential_names` doivent correspondre à la résolution, les noms étant exactement `["AI_GUARD_PROVIDER_BOOTSTRAP"]`. `launch.provider` conserve le normaliseur (`codex` ou `claude`). Client, mode, transport, modèle et forme canonique de l'argv sont vérifiés côté serveur ; observe + bridge sont exigés. La validation refuse une nouvelle admission gérée en presetv1 et exige NoLogs avec batchv2 ou TTYv3 cohérent avec le transport. Une invocation dont `argv[0]` est le chemin canonique `/usr/local/bin/ai-guard-provider` sans résolution gérée est également refusée ; ce test textuel n'atteste pas l'identité de tous les alias ou programmes transitifs.

Le champ `launch.security_preset` accepte `fixed_sandbox_v1`, `fixed_sandbox_v2` et, dans le nouveau contrat interactif, `fixed_sandbox_interactive_v3` ; toute autre valeur est refusée. Les nouveaux lancements batch préparés par le broker utilisent `fixed_sandbox_v2`. Ce preset conserve le sandbox batch sans terminal ni entrée standard (`Tty=false`, `OpenStdin=false`, `StdinOnce=false`) et exige que le moteur ait désactivé son journal de sorties (`LogConfig.Type=none`). Le broker inspecte cette configuration avant le démarrage et lors des observations ; l'inspection publique porte le même `security_preset` que la spécification autorisée. L'admission seule n'est pas une preuve de cette configuration moteur. La capture de sorties demandée au broker reste un mécanisme distinct du journal moteur.

Le preset interactif exige la correspondance exacte avec `execution_mode=interactive_tty_v1`, `capture_output=false`, TERM fixé par le contrôle et aucun credential nommé TERM. TTY/stdin sont ouverts, journal moteur désactivé ; Docker attend `StdinOnce=true`, différence établie sur CLI29.2.1, et la forme Podman attend false sans qualification moteur acquise. Le fingerprint privév3 lie ces faits et TERM sans diffuser les autres valeurs Env ; les algorithmes v1/v2 restent inchangés. Aucune route HTTP de terminal n'est créée : le transport appartient au CLI de confiance. Les frappes et écrans ne sont pas des événements d'audit ; les compteurs stdout/stderr séparés sont inconnus (`null`) et les événements fournisseur TUI indisponibles. Lifecycle et diff conservent leur provenance générique.

`AdmissionV1`, `LaunchSpecV1`, les observations et les routes restent en version 1. La sérialisation et les hashes historiques de `fixed_sandbox_v1` sont conservés, sans migration de base ni réécriture de worker. L'API de contrôle accepte encore une admission explicite v1 d'un runner de confiance **sans résolution fournisseur gérée** ; le nouveau broker refuse son premier démarrage. Les workers v1 déjà démarrés restent observables, arrêtables et finalisables. Une tentative de changer le preset d'une opération déjà admise est un conflit `409`, pas une mise à niveau implicite.

La garantie de désactivation du journal moteur requiert un preset qui l'exige (batchv2 ou interactifv3) et un broker/moteur ayant effectué l'inspection correspondante. Elle ne couvre pas un ancien broker ou client de contrôle utilisant le preset v1. Les composants de contrôle doivent donc être mis à jour ensemble avant une publication revendiquant cette garantie ; une lecture d'historique v1 n'atteste pas rétroactivement l'absence de sorties dans le journal moteur. La preuve Docker batchv2 reste distincte de la qualification TTYv3 encore ouverte.

L'enveloppe version1 est conservée avec variantes explicitement versionnées. Un ancien serveur qui ne connaît pas le champ/mode/preset interactif le refuse ; aucun repli batch n'est autorisé. Coordonner la mise à jour du gateway et du broker. Le réattachement TTY après claim consommé n'est pas implémenté : refus explicite, sans start/restart/exec ; observation et arrêt restent les procédures disponibles. Cette limite et celle du timeout après mort du broker restent des écarts obligatoires de production.

Une nouvelle admission réévalue la politique courante et, si configuré, Jev ; un ancien `allow` n'autorise pas à lui seul le lancement. L'audit, le worker et la réservation sont engagés dans une transaction. La réponse `AdmissionResultV1` contient `accepted`, `refusal`, `worker`, `receipt` et `replayed`. Première acceptation : `201` ; replay identique : `200` ; refus politique durable : `403` ; refus quota durable : `429`. Même `operation_id` avec contenu divergent : `409`. Rejouer un refus restitue son résultat ; une nouvelle tentative exige une nouvelle identité d'opération.

Le contrôle attribue les identités du worker/de tentative et les noms du conteneur/volume ; un nom de session fourni par le client ne sélectionne pas un volume existant. Une mutation `WorkerMutationV1` porte `version:1`, `operation_id`, `worker_id`, `attempt_id`, `expected_revision` et `transition` avec discriminant `action`. Les actions sont `prepare`, `create_issued`, `created`, `start_claim`, `observe`, `unknown`, `stop`, `cancel_reserved`, `cleanup_result`. Le worker et son audit évoluent ensemble. Une révision périmée ou un état incompatible est refusé `409`.

Le claim de démarrage renvoie `disposition:emit_once` seulement lors de sa consommation initiale durable. Son replay renvoie `already_consumed` : il ne permet jamais de réémettre un start. Les états `reserved`, `preparing`, `created`, `start_issued`, `running`, `stopping`, `terminal`, `in_doubt`, `cancelled` distinguent les preuves connues. `in_doubt` conserve sa réservation ; un timeout de lease ne constitue pas une preuve d'arrêt. Une observation terminale complète et cohérente produit atomiquement l'allocation non facturable et la libération du quota. Les données manquantes, redémarrages ou écarts de configuration restent à réconcilier.

Ces API sont des contrats du contrôle de confiance ; une déclaration par le runner ne prouve pas à elle seule un confinement. Le broker inspecte le vrai moteur avant start et lors des observations. La qualification du parcours, les limites de reprise et les obligations encore ouvertes sont dans [CURRENT_STATE.md](engineering/CURRENT_STATE.md). Les anciennes bases v1 restent lisibles mais les routes du registre renvoient `503` avec `migration_required` jusqu'à une migration explicite sauvegardée ; voir [les opérations](operations.md).

Les schémas3 à7 conservent le protocole `broker_supervision_v1` ; les routes ci-dessous exposent les transactions du Store Rust. Le schéma par défaut reste2. Les [migrations CLI explicites](setup/broker/README.fr.md#mettre-à-jour-le-stockage-explicitement) progressent d'une version avec sauvegarde neuve ; elles ne sont pas une route d'activation ou une installation de service OS. Une base3 à7 rouverte/restaurée est en maintenance : les effets frais sont refusés avec `503 supervision_inactive`. La capacité d'origine neuve est non sérialisée ; le numéro de schéma seul n'autorise aucun start. Réactivation après restart et migration des anciens Created restent des exigences ouvertes, sans repli legacy. [Preuves historiques du schéma3 et limites du Store](engineering/evidence/2026-10-30/supervision-store/README.md).

### Reçu d’ouverture réseau E3 / E3 egress opening receipt

Le POST `/api/v1/egress/channel-openings` exige un `runner` de
confiance et utilise le Store SQLite de son tenant authentifié. Le
contrat candidat `EgressChannelOpeningRequestV1` porte `version: 1`,
`observation_id` et le `binding` exact du canal. Une insertion neuve
requiert un worker `Running` avec egress et la même tentative. La
modification du contenu pour le même `observation_id` est un conflit.

Le reçu `EgressChannelOpeningReceiptV1` porte `version: 1`,
`observation_id`, `binding`, `disposition` et le reçu d’audit
`receipt`. `fresh` atteste une insertion par cette transaction.
`replayed` restitue le reçu initial pour le même contenu, y compris
après STOP, avec zéro ajout au journal. Le POST
`/api/v1/egress/observations` conserve le reçu historique
`EgressReceiptV1`. La libération du fournisseur suit sa garde et
ses preuves propres. [Décision E3](engineering/DECISIONS.md#25-novembre-2026--g05e3-libération-du-fournisseur-par-le-broker)

The POST to `/api/v1/egress/channel-openings` requires a trusted
runner and uses its authenticated tenant's SQLite Store. The
candidate `EgressChannelOpeningRequestV1` carries `version: 1`,
`observation_id`, and the exact channel binding. A new observation
requires a `Running` worker with egress and the same attempt.
Changing the content for a reused `observation_id` is a conflict.

`EgressChannelOpeningReceiptV1` carries `version: 1`,
`observation_id`, `binding`, `disposition`, and the audit receipt
in `receipt`. `fresh` confirms an insertion by this transaction.
`replayed` returns the original receipt for identical content,
including after STOP, with zero additional journal entries.
`POST /api/v1/egress/observations` keeps its existing
`EgressReceiptV1` receipt. Provider release has its own guard and
evidence. [E3 decision](engineering/DECISIONS.md#25-novembre-2026--g05e3-libération-du-fournisseur-par-le-broker)

<a id="owned-control-a0"></a>

### Diagnostic technique owned A0 / Owned technical diagnostic A0

**Contrat candidat A0, 13 novembre 2026 — code et schéma JSON alignés ; validation logicielle ciblée sur `0114013` : 37 tests réussis sans échec ni test ignoré, compilation et vérification toutes cibles réussies.** Ces résultats logiciels ne qualifient ni l’isolation runtime ni un déploiement en production. Les preuves déjà publiées des lectures humaines de métadonnées conservent leur source et leur périmètre ; elles ne qualifient pas A0.

Le raccord candidat admet seulement le GET exact `/control/api/v1/control/protocol` sur le transport de contrôle réservé existant, sans query. La classification provient du gateway ; un header client ne peut pas la fabriquer. Le GET public `/api/v1/control/protocol`, HEAD sur ce diagnostic et les mutateurs owned connus restent fermés. Les chemins et méthodes inconnus conservent leurs refus de routage 404/405. Le mode legacy et ses rôles existants sont conservés ; aucun listener, endpoint ou flag de démarrage n’est ajouté.

L’acteur technique `runner` est issu du vrai `CredentialIndex` et du `ReviewCredentialRegistry` privé effectivement retenu. L’entrée doit être technique et unique dans l’index complet de démarrage ; collisions, credentials humains/viewer/workload, état périmé, source absente ou binding refusé ne deviennent pas une identité de contrôle. Tenant, source, namespace et génération viennent de cette autorité, sans choix de tenant par le caller. `HumanSourceAccess` prouve l’accès à une source, pas l’identité d’un acteur ; aucun DTO humain ou diagnostic ne devient un permis.

Le vrai binding est vérifié avant lecture des faits, dans la même transaction checked `Business` sur le Store retenu. Le lecteur partagé conserve les vérifications du Store, l’entrée propre sans attente et la restauration du timeout SQLite antérieur ; aucun SQL voisin ni repli legacy n’est utilisé. Le binding est revalidé avant commit, puis credential, source et epoch avant publication. Usage accepté et permis d’opération/IO restent attachés au travail réel jusqu’à sa fin, y compris si le futur HTTP est abandonné ; cette propriété est couverte par la validation logicielle ciblée. Le diagnostic conserve son contrat d’audit existant : aucun nouveau record, événement ou reçu d’audit n’est ajouté.

La réponse reste `ControlProtocolV1`, `version:1`, avec les seuls faits `schema_version`, `control_namespace_uuid`, `tenant_id`, `role`, `protocols` et `active`. Dans le source A0 candidat, le validateur Rust et le schéma JSON décrivent les formats 1–15, dont 14/15 pour ce raccord owned. `active` reste le fait réel de la lease, sans activation forcée, champ Ready ou permission implicite. Un futur diagnostic 200 décodé par `AuditClient::control_supervision_identity` ne qualifierait pas le broker : sa garde 3–13 conserve `IncompatibleControl` pour 14/15, avant les effets de lifecycle ; la garde du relais 6–13 ne change pas. Aucun lancement humain, worker, egress ou permis de connexion n’est adopté.

La couverture W0 reste bornée à l’index complet construit au démarrage et à la génération du seul Store sélectionné, comparée au snapshot de découverte dans la transaction. Une divergence impose `require_rebuild`, ferme l’admission et exige une reconstruction contrôlée ; elle ne signifie ni identité absente ni autorisation de repli. Les writers HTTP owned restent fermés. Les ports internes à `WriteEpoch`/source, notamment `mutate_identity_scoped`, `provision_local_human_scoped`, `provision_review_binding` et `revoke_review_binding`, restent de vrais writers ; aucun caller serveur post-démarrage n’y est raccordé dans cette source. Un futur writer qui modifie les credentials, workloads ou leur couverture doit fermer l’admission avec `require_rebuild` **avant l’effet**, puis reconstruire l’union complète. Une lecture de B ne devine pas une nouvelle collision chez A sans producteur d’invalidation global. La révocation du binding propre est, elle, relue à chaque diagnostic. Ce contrat ne garantit aucune cohérence multiprocessus.

**A0 candidate contract, 13 November 2026 — code and JSON Schema aligned; targeted software validation on `0114013`: 37 tests passed with no failures or ignored tests, and compilation and all-target checking passed.** These software results do not qualify runtime isolation or production deployment. Existing published human-metadata evidence retains its own source and scope and does not qualify A0.

The candidate admits only exact GET `/control/api/v1/control/protocol` on the existing reserved control transport, with no query. Gateway classification cannot be minted by a client header. Public GET `/api/v1/control/protocol`, HEAD on this diagnostic and known owned mutations remain closed. Unknown paths/methods retain ordinary 404/405 routing. Legacy and its existing roles remain unchanged; no listener, endpoint or startup flag is added.

The technical `runner` actor comes from the actual `CredentialIndex` and retained private `ReviewCredentialRegistry`. Its entry must be the unique technical candidate in the complete startup index. Collisions, human/viewer/workload credentials, stale state, a missing source or refused binding cannot become control identity. Tenant, source, namespace and generation come from that authority, never caller selection. `HumanSourceAccess` proves source access, not actor identity; neither a human DTO nor a diagnostic becomes a permit.

The real binding is verified before reading facts in the same checked `Business` transaction on the retained Store. The shared reader keeps Store checks, own-source no-wait entry and prior SQLite timeout restoration, with no neighboring SQL or legacy fallback. Binding revalidation precedes commit; credential, source and epoch are revalidated before publication. Accepted usage and operation/IO permits stay with the actual work until it finishes, including after HTTP-future abandonment; this behavior is covered by the targeted software validation. Existing diagnostic auditing is retained without adding an audit record, event or receipt.

The response remains `ControlProtocolV1`, `version:1`, with only `schema_version`, `control_namespace_uuid`, `tenant_id`, `role`, `protocols` and `active` facts. In the candidate A0 source, the Rust validator and JSON Schema describe formats 1–15, including 14/15 for this owned path. `active` remains the actual lease fact, with no forced activation, Ready field or implied permission. A future 200 diagnostic decoded by `AuditClient::control_supervision_identity` would not qualify the broker: its 3–13 gate still returns `IncompatibleControl` for 14/15 before lifecycle effects, and the relay 6–13 gate is unchanged. No human launch, worker, egress or connection permit is adopted.

W0 coverage remains the complete startup index plus the selected Store's own generation, compared with the discovery snapshot in the transaction. A mismatch requires `require_rebuild`, closed admission and controlled reconstruction, never an absent-identity interpretation or fallback. Owned HTTP writers remain closed. Internal source/`WriteEpoch` ports such as `mutate_identity_scoped`, `provision_local_human_scoped`, `provision_review_binding` and `revoke_review_binding` remain real writers, with no post-startup server caller connected in this source. Any future writer changing credentials, workloads or candidate coverage must call `require_rebuild` **before the effect** and reconstruct the complete union. A read from B cannot discover a new collision in A without a global invalidation producer. Its own binding revocation is still reread on every diagnostic. This is not a multiprocess consistency guarantee.

<a id="owned-policy-a1"></a>

### Administration owned du registre de politiques A1 / Owned policy-registry administration A1

**Contrat V1 du registre de politiques egress (`src/api/egress_policy.rs`).** Les routes d'inspection, de remplacement et de révocation des politiques de sorties réseau sont montées sous `/api/v1/egress/policies/*` et authentifiées par **identité humaine nominative locale** en contexte **`Administration`** (`X-AiGuard-Context`, jamais par un ancien credential technique `runner`/`viewer`, retiré en V1 ; les bearers OIDC restent refusés `503` sur ces routes). Les mutations restent strictement de portée **`policy_registry_only`** : **le transport sidecar egress runtime (`require_retained_egress_runtime`) et les vues UI `egress_*` ne sont pas livrés dans la V1** (`NotInThisBuild`). Le [parcours opérateur](setup/identity/OWNED_SOURCES.fr.md#owned-policy-a1-operator) acquiert explicitement les métadonnées par `inspect`, puis dérive localement une requête avec `prepare --inspection-dir`.

**V1 egress policy-registry contract (`src/api/egress_policy.rs`).** Policy inspection, replacement and revocation routes are mounted at `/api/v1/egress/policies/*` and authenticated by a **local nominative human identity** in an **`Administration`** context (`X-AiGuard-Context`, never a retired `runner`/`viewer` technical token; OIDC bearers stay refused `503`). Mutations remain strictly **`policy_registry_only`**: **runtime egress sidecar transport (`require_retained_egress_runtime`) and `egress_*` UI operations are outside V1 scope** (`NotInThisBuild`).

| Méthode et cible exactes / Exact method and target | Identité / Identity | Corps / Body | Succès / Success |
|---|---|---|---|
| `POST /api/v1/egress/policies/inspect` | Humain local · Administration (`approve_egress` ou `read_tenant_metadata`) | `EgressPolicyInspectionRequestV1` | `200`, métadonnées canoniques historiques / canonical historical metadata |
| `POST /api/v1/egress/policies/replace` | Humain local · Administration (`approve_egress`) | `EgressReplacePolicyRequestV1` | `200`, reçu E1 canonique / canonical E1 receipt |
| `POST /api/v1/egress/policies/revoke` | Humain local · Administration (`approve_egress`) | `EgressRevokePolicyRequestV1` | `200`, même format de reçu / same receipt format |

<a id="owned-policy-inspection"></a>

#### Inspection réservée des métadonnées / Reserved metadata inspection

Parcours composé vérifié sur `45179db` : [preuve FR](engineering/evidence/2026-11-14/owned-policy-inspection/README.fr.md) / [EN evidence](engineering/evidence/2026-11-14/owned-policy-inspection/README.md) ; passage à l'authentification nominative humaine vérifié dans `src/api/egress_policy.rs`. Les limites de ces preuves logicielles restent distinctes des garanties d'exécution réseau / Software evidence does not establish network execution or enforcement.

`POST /api/v1/egress/policies/inspect`, sans query, est une lecture distincte des writers replace/revoke. Elle exige un credential humain local nominatif, un contexte `Administration` portant `approve_egress` ou `read_tenant_metadata`, la source retenue saine et un **Store15 ou Store16** (le format 14 a été retiré en V1). Aucun alias `/control`, GET/HEAD ou champ client ne fournit cette autorité. L'identité, le contexte et la capacité sont vérifiés **avant** le contrôle `Content-Type: application/json`, `Content-Length` (`413`) et la lecture du corps (borné à 65 536 octets).

The exact `POST /api/v1/egress/policies/inspect` (no query) requires a local nominative human credential, an `Administration` context carrying `approve_egress` or `read_tenant_metadata`, a healthy retained source and **Store15 or Store16** (format 14 removed in V1). Identity, context and live capability checks precede `Content-Type: application/json`, `Content-Length` (`413`) and body buffering (capped at 65,536 bytes).

Le corps ne porte que `version:1` et `selector`. Tenant ne sélectionne que la politique du tenant authentifié ; Session porte un UUID canonique non nul. Tenant/scope/principal/acteur/clock/operation_id/CAS/plafond et champs inconnus sont refusés. The body has only version and selector; neither variant selects another authenticated tenant. Session UUID must be canonical and nonnil; unknown or authority/CAS fields are refused.

Exemples de forme uniquement ; remplacer l’UUID Session par celui réellement choisi. Wire-shape examples only; use the actual selected Session UUID.

```json
{"version":1,"selector":{"kind":"tenant"}}
```

```json
{"version":1,"selector":{"kind":"session","session_id":"11111111-1111-4111-8111-111111111111"}}
```

`200` fournit uniquement `EgressPolicyInspectionV1` canonique, ≤4 096 octets, `Content-Type: application/json`, `Cache-Control: no-store`. Les champs suivent cet ordre canonique : `version`, `schema_version`, `scope`, `selector`, `head`, `tenant_ceiling`, `session_resource`, `observed_at`, `coverage`, `historical`. The closed canonical response is metadata only, bounded to4,096bytes with both exact headers; version is1, schema_version15, coverage `policy_registry_metadata`, historical true.

| Champ / Field | Forme fermée et sens / Closed shape and meaning |
|---|---|
| `scope` | Vrais tenant_id du Store authentifié et control_namespace_uuid durable / Actual authenticated Store tenant and durable namespace, using `EgressPolicyExpectedScopeV1`. |
| `selector` | Exactement celui de la requête / Exact requested selector. |
| `head` | `{"presence":"absent"}` ou/or `{"presence":"present","revision":…, "epoch":…, "state":"active"}` ; state peut aussi être/may also be `revoke_requested`. Révision/époque présentes positives≤i64::MAX / Present counters positive≤i64::MAX. |
| `tenant_ceiling` | Tenant : `{"status":"not_applicable"}`. Session : `{"status":"absent"}`, `{"status":"inactive","revision":…, "epoch":…}` ou/or `{"status":"active","revision":…, "epoch":…, "digest":"<lowercase64hex>"}`. Compteurs présents positifs≤i64::MAX / Present counters positive≤i64::MAX. |
| `session_resource` | **Chaîne/string**, jamais objet/never object. Tenant : `"not_applicable"`. Session : `"active"`, `"inactive"` ou/or `"absent"`, issu du grant d’identité courant / from the current identity grant, never runtime status. |
| `observed_at` | Horloge du contrôle dans la même transaction, UTC RFC3339 canonique en millisecondes / Control time from the same transaction, canonical UTC RFC3339 milliseconds. |

Exemple structurel uniquement, sans preuve d’installation ni valeur à réutiliser / Structural example only, not installation evidence or values to reuse:

```json
{"version":1,"schema_version":15,"scope":{"tenant_id":"example-tenant","control_namespace_uuid":"22222222-2222-4222-8222-222222222222"},"selector":{"kind":"tenant"},"head":{"presence":"absent"},"tenant_ceiling":{"status":"not_applicable"},"session_resource":"not_applicable","observed_at":"2026-11-14T00:00:00.000Z","coverage":"policy_registry_metadata","historical":true}
```

`active`/`revoke_requested` décrivent le registre, sans prouver validité temporelle, autorisation effective ou filtrage. Aucun corps de politique, DNS/destination, credential, owner, binding ou reçu n’est retourné ; seul le plafond actif expose son digest nécessaire au CAS Session. Une absence est réellement lue, jamais déduite d’un refus. La transaction checked `Business` vérifie source/audit/binding/découverte et utilise le replay borné. Elle n’ajoute ni événement/reçu d’audit par lecture, ni mutation de politique ou avancement du clock floor. Après vrai commit et restitution SQLite/epoch, credential/source/binding/génération sont revalidés sans rafraîchir le head. Le travail accepté conserve ses permis après abandon de l’observateur jusqu’à sa fin réelle. Une génération périmée exige reconstruction admission fermée, jamais une réponse partielle utilisable.

Registry states do not establish interval eligibility, effective authorization or filtering. No full policy, DNS/destination, credential, owner, binding or receipt is returned; only an active tenant ceiling exposes its required Session CAS digest. Absence is observed, never inferred from a refusal. The checked Business transaction requires healthy source/audit/binding/discovery and bounded replay, without a per-read audit event/receipt, policy mutation or clock-floor advancement. After actual commit and SQLite/epoch release, final identity/source/generation checks do not refresh the observed head. Accepted work retains permits until completion after observer loss. Stale discovery requires closed-admission rebuilding; no partial usable observation is returned.

Les refus HTTP de la table ci-dessous s’appliquent aussi à l’inspection, avec409 `egress_policy_migration_required` pour format14 ; les conflits scope/CAS concernent les mutations A1 finales. Les classes SDK Transport/InvalidResponse ne sont pas des statuts HTTP. Le SDK d’inspection impose15s/requête et3s/connexion, vérifie les deux en-têtes, bornes, octets canoniques et corrélation du sélecteur, sans proxy/redirect/retry/fallback. Une enveloppe d’erreur héritée peut encore porter `retry_action:"resume_same_operation"` : elle ne crée **aucune opération d’inspection à reprendre**. L’utilisateur peut demander une nouvelle inspection explicite, sans réparation automatique.

The refusal table below also applies to inspection: its format14 refusal is migration_required409; scope/CAS conflicts belong to final A1 mutations. Transport/InvalidResponse are SDK classes, not HTTP statuses. The inspection SDK keeps15s/request,3s/connect, exact headers, size/canonical/selector validation and no proxy/redirect/retry/fallback. An inherited error-envelope resume_same_operation marker creates **no resumable inspection operation**. A new inspection must be explicitly requested; none repairs a retained request.

Le [parcours CLI](setup/identity/OWNED_SOURCES.fr.md#owned-policy-a1-operator) conserve quatre records privés avec `kind:"policy_inspection"`, origine canonique sans slash racine et hashes requête/observation. Ce rapport est historique, non signé et modifiable localement ; il ne fournit ni permission, identité humaine, reçu d’audit ou garantie de fraîcheur. Préparer depuis ce rapport reste local ; le POST A1 final revalide scope/CAS et, seulement pour un remplacement Session, le plafond tenant. La révocation garde ses contrôles d’autorité/scope/CAS/horloge, sans exiger de ressource Session/plafond actif ni d’ancienne politique non expirée. The [CLI guide](setup/identity/OWNED_SOURCES.md#owned-policy-a1-operator) describes the closed private report and local derivation. Its owner-editable hashes confer no authority; final A1 submission rechecks scope/CAS and the tenant ceiling only for Session replacement. Revocation retains authority/scope/CAS/clock checks without requiring an active Session resource/ceiling or an unexpired former policy. `status` remains operation history, not inspection or server-head refresh.

#### Autorité, corps et transaction / Authority, body and transaction

En V1 (`src/api/egress_policy.rs`), ces trois routes `POST /api/v1/egress/policies/{inspect,replace,revoke}` exigent une **identité humaine nominative locale** en contexte **`Administration`** (`X-AiGuard-Context`) : capacité `approve_egress` pour `replace`/`revoke`, et `approve_egress` ou `read_tenant_metadata` pour `inspect`. Aucun ancien credential technique `runner`/`viewer`, aucun bearer OIDC et aucun champ JSON ne confère cette autorité. L'identité, le contexte, la capacité durable et la source retenue (format **15 ou 16**, le format 14 étant retiré en V1) sont vérifiés **avant** le contrôle `Content-Type: application/json`, `Content-Length` (`413`) et le buffering du corps (plafonné à **65 536 octets**). **Rappel de portée V1 :** ces mutations enregistrent uniquement l'état du registre (`policy_registry_only`) ; le transport sidecar egress runtime et les opérations UI `egress_*` ne sont pas livrés en V1.

Les deux corps contiennent `version:1`, `expected_scope`, `operation_id`, `selector`, `expected_revision` et `expected_epoch`. `expected_scope` est obligatoire, non null et fermé : `tenant_id` canonique (1–128 caractères ASCII alphanumériques, `-` ou `_`) et `control_namespace_uuid` UUID canonique minuscule non nul. `operation_id` est aussi un UUID canonique non nul ; une autre orthographe est refusée, pas convertie en nouvelle opération. Le sélecteur existant est `{"kind":"tenant"}` ou `{"kind":"session","session_id":"<UUID canonique non nul>"}`. Les compteurs restent dans les bornes SQLite `i64`, avec incréments vérifiés.

Replace ajoute `policy` et `tenant_ceiling`. Son CAS doit être une paire cohérente issue du vrai head/préfixe contrôlé, avec les règles distinctes de création et de modification du DTO ; aucune valeur d’amorçage par défaut n’est fournie. `policy` porte `not_before_ms`, `expires_at_ms`, `destinations` (0–128 autorités DNS exactes sans doublon, nom ≤ 253 octets, port valide, transport `connect_tcp_opaque`), `max_destinations` (1–128) et `max_resolution_ips` (1–16). La fenêtre doit être valide ; le tableau vide reste deny-all. Révision et digest de politique sont dérivés, jamais des champs fournis dans policy. Le plafond tenant est absent/null pour Tenant et obligatoire pour Session : révision/époque positives et digest lowercase64hex exacts de la politique tenant retenue. Le Store vérifie la Session active et ce plafond ; aucun lancement de Session/worker n’est impliqué. Revoke ne porte ni policy, plafond, ancien reçu ni digest attendu ; son CAS est strictement positif.

`expected_scope` est une **assertion comparée**, jamais un sélecteur de Store/source/tenant ou une preuve d’autorité. Après lecture bornée, une vraie WriteEpoch fraîche et la transaction checked `IdentityAuthority15` comparent tenant du Store authentifié et namespace durable de cette même transaction avant replay/recherche d’opération/CAS/clock, puis avant commit, y compris sur rejeu exact. Un tuple bien formé divergent produit `409 egress_policy_scope_conflict` sans mutation de cette opération, ni SQL voisin, ni invalidation causée par la seule mauvaise assertion. Une vraie génération périmée demeure un autre refus : rollback et reconstruction admission fermée. Réserves, horloge durable, limites, audit, binding, tenant ceiling et `commit_authorized` restent côté contrôle.

Entrée propre sans attente et restauration du timeout SQLite précédent sont conservées. La WriteEpoch est acquise dans le vrai travail après corps/queue, sans epoch/SQLite retenus sur un await HTTP ; le gate global peut refuser même si le Store voisin est disponible. Usage accepté, registre/source et permis opération/IO restent attachés au travail réel après abandon de l’observateur. Après commit et restitution SQLite/epoch, credential, source, binding et génération sont revalidés avant réponse. Perdre cette réponse n’annule pas le commit. W0 ne devient ni génération universelle des writers ni cohérence multiprocessus ; les writers d’identité/workload restent fermés.

In V1 (`src/api/egress_policy.rs`), these three `POST /api/v1/egress/policies/{inspect,replace,revoke}` routes require a **local nominative human identity** in an **`Administration`** context (`X-AiGuard-Context`): `approve_egress` for `replace`/`revoke`, and `approve_egress` or `read_tenant_metadata` for `inspect`. Retired technical `runner`/`viewer` keys and OIDC bearers are refused. Identity, context, live capability and retained source (**Store15 or Store16**; format 14 is removed in V1) are checked **before** `Content-Type: application/json`, `Content-Length` (`413`) and body buffering (capped at **65,536 bytes**). **V1 scope note:** mutations record policy-registry state only (`policy_registry_only`); runtime egress sidecar enforcement and `egress_*` UI views are outside V1 scope.

Both requests carry version 1, mandatory non-null closed expected_scope, canonical nonnil operation UUID, the existing Tenant/Session selector and expected revision/epoch. Scope has canonical tenant_id (1–128 ASCII alphanumeric/`-`/`_`) and lowercase canonical nonnil namespace UUID. Alternate UUID spelling is refused rather than becoming a new operation. Counters fit SQLite i64 with checked increments. Replace requires a coherent CAS pair from real controlled head/prefix evidence, with the DTO’s distinct creation/update rules and no default bootstrap value supplied here; it adds policy and the tenant ceiling iff Session. Policy has a valid not-before/expiry window, 0–128 exact DNS authorities (≤ 253 bytes/name, valid port, `connect_tcp_opaque`), max_destinations 1–128 and max_resolution_ips 1–16. Empty remains deny-all; revision/digest are derived. Session replacement requires its active resource and the actual tenant ceiling revision/epoch/lowercase64hex digest. Revoke requires positive CAS and carries no policy, ceiling, prior receipt or expected digest.

expected_scope is a comparison assertion, never Store/source/tenant selection or authority. After the bounded body, a real fresh WriteEpoch and checked IdentityAuthority15 transaction compare authenticated Store tenant and that transaction's durable namespace before replay/operation lookup/CAS/clock and again before commit, including exact retry. Well-formed mismatch returns scope_conflict 409 without this operation's mutation, neighboring SQL or invalidation caused solely by the wrong assertion. Actual stale generation instead rolls back and requires closed-admission rebuilding. Reserves, durable clock, limits, audit/binding/ceiling checks and commit_authorized remain control-owned.

Own-source no-wait entry and prior SQLite timeout restoration remain. The actual job acquires WriteEpoch after body/queue, retaining no epoch/SQLite across HTTP awaits; its shared gate may refuse despite a neighboring Store being free. Usage, registry/source and operation/IO permits follow real work after observer loss. Credential/source/binding/generation revalidation follows actual commit and SQLite/epoch release before response; a lost response does not undo a commit. W0 gains neither universal writer generation nor multiprocess coherence, and identity/workload writers remain closed.

#### Reçus A1, erreurs et reprise / A1 receipts, errors and recovery

Le `200` de replace/revoke retourne seulement les octets canoniques E1 existants, ≤ **4 096 octets**, `Content-Type: application/json`, `Cache-Control: no-store` : `version`, `operation_id`, `action`, `selector`, `revision`, `policy_digest`, `before_epoch`, `after_epoch`, `state`, `event_id`, `event_seq`, `event_hash`, `received_at`. Aucun champ replayed, expected_scope ou autorité n’est ajouté. Le rejeu exact rend le reçu d’origine, sans nouvel événement ni nouvelle décision d’effet ; le même UUID avec un autre contenu est un conflit. Source/binding/clock et scope courants sont encore vérifiés avant ce rejeu.

Le SDK garde un timeout de 15 s/connexion 3 s, sans retry, redirect, proxy ou repli public/legacy. Il valide les octets canoniques, action/opération/sélecteur, event_id égal à l’UUID, séquence positive, hash et timestamp canoniques et époque+1. Replace exige révision+1, Active et digest recalculé depuis l’entrée validée. Revoke garde la révision, exige RevokeRequested et ne valide **que la forme** lowercase64hex du digest : aucune corrélation de valeur, politique distante ou ancien reçu n’est inventé. `revoke_requested` signifie demande de révocation du registre, pas fermeture runtime constatée.

For replace/revoke, a 200 contains only existing canonical E1 receipt bytes (≤4,096), application/json and no-store, with the fields above and no replayed/expected_scope/authority addition. Exact retry returns the original receipt without another event/effect decision; changed content under the same UUID conflicts, with current source/binding/clock/scope checked before replay. The SDK keeps its 15 s request/3 s connect bounds with no retry, redirect, proxy or public/legacy fallback. Correlation covers canonical bytes, action/op/selector, event_id, positive sequence, hashes/time and epoch+1. Replace adds revision+1/Active and recomputed digest equality. Revoke retains revision, requires RevokeRequested and checks digest **shape only**: no value expectation, extra policy read or prior receipt. It does not attest runtime closure.

| Statut / Status | Causes bornées / Bounded causes |
|---|---|
| 400 | Cible/framing/corps/Content-Type invalide : `invalid_control_target`, `control_body_incomplete` ou `egress_policy_invalid_request` selon la couche / Invalid target/framing/body/type or closed DTO, with the corresponding layer code. |
| 401 / 403 | Guards d’authentification/rôle existants / Existing authentication/role guards. |
| 408 / 413 | `control_body_timeout` / `control_body_too_large` ; pas d’exception à la borne / Upload deadline/body limit. |
| 409 | `egress_policy_scope_conflict`, `egress_policy_conflict`, `egress_policy_migration_required` ; pas de réparation CAS/scope / No CAS/scope repair. |
| 429 | `control_operation_capacity_exhausted` : places d’opération du transport / transport-operation slots ; `capacity_exhausted` : admission I/O partagée/tenant de la lane Control / shared/tenant Control-lane I/O admission ; `egress_policy_capacity_exhausted` : capacité E1 Store/audit / E1 Store/audit capacity. Enveloppes distinctes ; le SDK classe tout 429 Capacity / Distinct envelopes; SDK maps every 429 to Capacity. |
| 503 | `egress_policy_busy`, `egress_policy_clock_unavailable`, `egress_policy_unavailable`, ou refus de couverture existant / Busy, clock, source/binding/audit/coverage unavailable. |

Les enveloppes historiques des gates pré-body ne sont pas toutes l’enveloppe E1. Les erreurs E1 fermées portent `error.code`, `outcome:"unresolved"`, `retry_action:"resume_same_operation"`, sans body/credential/chemin ou scope réel recopié. Le SDK ne transforme ni un409 inconnu/malformé ni une réponse non canonique en succès ; Transport/InvalidResponse sont des classes client, sans statut HTTP inventé. Timeout/ACK perdu/erreur après commit peuvent laisser un effet durable : conserver la préparation et reprendre explicitement la **même** opération. Un refus récent n’efface pas l’ambiguïté d’un ancien essai. Ni rollback, ni contrôle réseau, permis de connexion, arrêt de runtime, approbation humaine ou qualification production ne se déduit d’un reçu.

Historical pre-body gate envelopes are not all the E1 envelope. Closed E1 errors carry code/unresolved/resume_same_operation without copying bodies, credentials, paths or actual scope. Unknown/malformed 409 or noncanonical responses cannot become SDK success; Transport/InvalidResponse are client classifications, not invented HTTP statuses. Lost ACK, timeout or post-commit error may leave a durable effect: preserve preparation and explicitly resume the **same** operation. A later refusal does not erase earlier ambiguity. A receipt proves neither rollback nor network enforcement, connection permit, runtime stop, human approval or production qualification.

Guide opérateur / operator guide : [EN](setup/identity/OWNED_SOURCES.md#owned-policy-a1-operator) · [FR](setup/identity/OWNED_SOURCES.fr.md#owned-policy-a1-operator). [Contrat E1](engineering/EGRESS_POLICY_STORE.fr.md) · [E1 contract](engineering/EGRESS_POLICY_STORE.md) · [DTO/validators](../src/control/egress_policy.rs) · [SDK](../src/runner/egress_policy.rs) · [DTO inspection](../src/control/egress_policy/inspection.rs) · [SDK inspection](../src/runner/egress_policy/inspection.rs).

### Supervision centrale — protocole v1

Le tableau ci-dessous décrit le lifecycle legacy. Le profil owned garde ces mutations fermées ; ses routes techniques adoptées sont décrites séparément sous [A0](#owned-control-a0) et [A1](#owned-policy-a1). The table below describes legacy lifecycle behavior. Owned keeps these mutations closed; its adopted technical routes are documented separately under A0 and A1.

Ces routes du gateway exigent les mêmes guards d'identité que les routes historiques, avant l'extraction du chemin et du corps. Elles ne sont pas ajoutées à l'alias `/api` ni à la liste de relais du dashboard. Elles n'appellent aucun moteur : un reçu ou une permission centrale ne prouve pas un effet Docker/Podman.

| Méthode et route sous `/api/v1` | Identité | Corps de requête | Réponse |
|---|---|---|---|
| `GET /control/protocol` | Viewer ou runner | Aucun | `200 ControlProtocolV1` |
| `POST /workers/supervised-reservations` | Runner | `SupervisedAdmissionV1` | `AdmissionResultV1` ; première acceptation201, replay200, refus politique403 ou quota429 |
| `POST /workers/{id}/arms` | Runner | `ArmV1` | `200 ArmResultV1` ; `replayed` explicite |
| `GET /workers/{id}/arms/{arm_id}` | Viewer ou runner | Aucun | `200 ArmResultV1`, `replayed:true` ; absence ou autre parent404 |
| `POST /workers/{id}/armed-start-claims` | Runner | `ArmedStartClaimV1` | `200 MutationResultV1` |
| `POST /workers/{id}/helper-start-claims` | Runner | `HelperStartClaimV1` | `200 HelperClaimResultV1` |
| `POST /workers/{id}/helper-observations` | Runner | `HelperObservationV1` | `200 MutationReceiptV1` |
| `POST /workers/{id}/helper-cleanup` | Runner | `HelperCleanupV1` | `200 MutationReceiptV1` |
| `POST /workers/{id}/export-requests` | Runner | `ExportRequestV1` | `200 MutationReceiptV1` |

Les types et leur validation sont définis dans [src/control/supervision.rs](../src/control/supervision.rs). Les objets JSON refusent les champs inconnus. Les sept POST normalisent les rejets JSON en `400 invalid_worker_request`, sans reproduire le corps ni l'erreur détaillée du parseur. Ils appliquent le limiteur d'écriture du tenant. Aucun champ tenant, credential, chemin de configuration privé ou programme de moteur n'est accepté par ces contrats.

`ControlProtocolV1` ajoute `tenant_id` et `role` de l'identité authentifiée aux seuls faits du Store : `version`, `schema_version`, `control_namespace_uuid`, `protocols`, `active`. Son [schéma JSON](../schemas/supervision-protocol.schema.json) décrit cette réponse de lecture ; les autres contrats restent les types Rust stricts. Une base2 renvoie `active:false` et `protocols:[]`. Le schéma3 peut annoncer `broker_supervision_v1` tout en restant inactif. `active:true` n'atteste ni ordonnanceur, ni horloge native, ni confinement runtime : c'est la capacité transactionnelle de cette origine vivante.

Le validateur Rust et le schéma JSON décrivent `schema_version` 1–16 ; en V1 native `owned_sources`, seuls les **Store15 et Store16** sont ouverts par le gateway (le format 14 a été retiré ; Store16 exige `source16_egress_limits` configuré), et 17 ou au-delà reste refusé. Pour 3–16, `control_namespace_uuid` est requis et `protocols` vaut `["broker_supervision_v1"]`, même lorsque `active:false`. Les méthodes Store privées scoped doivent recevoir l’owner, la source retenue et l’epoch réels ; les anciens callers legacy ont été retirés en V1.

The Rust validator and JSON Schema describe schema versions 1–16; in native V1 `owned_sources`, only **Store15 and Store16** are opened by the gateway (format 14 is removed; Store16 requires `source16_egress_limits`), and 17 or later stays refused. Private scoped Store methods require the real retained owner/source and borrowed epoch; legacy callers are retired in V1.

`SupervisedAdmissionV1` contient `version:1`, `protocol:"broker_supervision_v1"`, un `intent_hash` SHA-256 et l'objet `admission:AdmissionV1` complet. Son autorité est un UUID ; les nouveaux presets exigent NoLogs. Le serveur valide forme, taille et absence de masquage nécessaire avant l'évaluation externe. Il recherche d'abord l'opération durable ; un replay n'appelle pas Jev. Une demande fraîche vérifie d'abord la compatibilité du schéma3 à7 et l'activation ; leur refus connu ne déclenche pas d'appel Jev. Les quotas dynamiques et la décision fraîche sont revérifiés dans la transaction du Store : cette prélecture ne remplace ni la réservation atomique ni son refus durable. Les champs et hashes historiques de l'admission, de la résolution fournisseur et de la spécification restent inchangés.

Un `ArmV1` lie worker/tentative/intention, inspection déclarée, empreintes d'autorité/configuration, horloge d'hôte et échéance absolue. Un replay conserve exactement ces octets, l'échéance et le reçu. Les nanosecondes sont des chaînes décimales canoniques vérifiées sans débordement ; le serveur ne prouve pas qu'un caller a réellement lu cette horloge. Pour un helper, `inspection.spec_hash` doit être le hash de la politique helper dérivée côté Rust, pas celui du worker. Le Store exige une importation puis une vérification exacte avant création/claim du worker ; un helper de vérification encore pending, inconnu ou divergent bloque la continuation.

Le chemin `{id}` est comparé au worker réel de l'arm chargé dans le Store de l'identité, notamment pour les helpers ; le `worker_id` d'un reçu JSON n'est pas une preuve de parenté. Une arm d'un autre tenant ou d'un autre parent n'est pas diffusée. Les reçus, permissions et observations sont ensuite vérifiés transactionnellement. La première consommation d'un claim renvoie `emit_once` ; son replay exact renvoie uniquement `already_consumed`. Cela ne signifie pas « effet moteur exactement une fois ».

Après réouverture ou restauration, la maintenance permet de relire les arms/reçus et de rejouer un claim déjà consommé, sans nouvelle permission. Les observations/cleanup conservateurs restent soumis à leurs preuves. Nouvelle admission, arm, claim ou destination d'export renvoie `503 supervision_inactive` avant append lorsque l'origine est inactive ; schéma antérieur non migré renvoie `503 migration_required`. Un JSON ou reçu invalide peut être refusé plus tôt en400 ; une identité réutilisée avec un autre contenu renvoie409. Il n'existe aucune route de fresh Bind d'un ancien Created. Les parcours de fencing, reprise après panne, broker/IPC/gardien et qualification moteur restent ouverts.

Le plan privév3 fige la sélection avant décision. Approbation et reprise réutilisent ses octets privés sans nouvelle résolution ni rotation implicite ; un binding modifié bloque un premier démarrage. Les plans1/2 ne se convertissent pas en plans3 et un claim consommé ne permet jamais un second start. Ce plan et son dictionnaire de masquage ne sont pas des ressources HTTP publiques. Le build et les sondes sans credential de la nouvelle image bootstrap ont passé sur Docker Desktop/macOS ARM64, puis un [Claude/API batch géré réel](engineering/evidence/2026-10-30/provider-auth/managed-claude/real-run.md) a produit/exporté le fichier exact avec audit valide après restart. Les autres authentifications, TUI et réglages adverses restent non qualifiés. Les anciennes preuves QA ne leur sont pas transférées.

## Adaptateur Jev réel optionnel

Le gateway peut consulter TypeSafe avec `POST https://api.typesafe.ai/v1/systemone`, un modèle explicite tel que `jev-latest` et une question `choice`. L'enveloppe contient `model`, `state` et `questions`; chaque question décrit `type`, `instructions` et `criteria`. Ces formes sont documentées dans [System One](https://docs.typesafe.ai/api/system-one) et [Choice](https://docs.typesafe.ai/primitives/choice).

L'adaptateur Rust envoie la question `execution_policy` avec les choix `allow`, `deny`, `review`. Son état minimal expurgé contient profil, commande, identifiant de projet et portée du workspace copié ; il n'atteste pas les effets transitifs. Il exige `answers.execution_policy.type="choice"`, un choix reconnu, une confidence valide atteignant le seuil configuré et un `model` de réponse présent. Il conserve le modèle retourné et l'usage déclaré. Une erreur, une réponse inconnue ou incertaine bloque le lancement ; une réponse favorable ne lève aucun refus local ni contrôle d'audit.

`jev-latest` est un alias qui peut évoluer ; le modèle retourné reste la provenance de la réponse. Le client livré n'ajoute pas le header `TypeSafe-Danger-Zone-Long-Context`, donc n'active pas Long Context implicitement. Voir [modèles et Long Context](https://docs.typesafe.ai/models). Le seuil configuré ne démontre pas une calibration indépendante d'ai-guard.

La clé Jev est un secret du contrôle, distinct des credentials runner/viewer et absent des workers. Le produit lit un fichier brut désigné par `JEV_API_KEY_FILE` (`--jev-key-file`), pas un fichier dotenv complet. Les appellations `JEV_API_KEY` et `TYPESAFE_API_KEY` peuvent désigner la même clé de service dans la documentation des comptes ; elles ne créent aucun alias de configuration automatique dans ce gateway. Voir [l'activation explicite](operations.md#jev-optionnel).

## Événements

Le format brut de cette section est réservé aux routes techniques. Les routes humaines projettent seulement les champs autorisés de leur DTO et n'exposent ni `seq`, ni hashes de chaîne globale. This raw event format applies to technical routes only; human DTOs do not expose global sequence or chain hashes.

Le schéma d'ingestion est dans `schemas/event.schema.json`. Les champs optionnels sont absents ou `null`. Le stockage ajoute :

| Champ | Sens |
|---|---|
| `seq` | Séquence monotone locale utilisée pour pagination et reprise SSE |
| `received_at` | Horloge UTC du collecteur à l'enregistrement |
| `prev_hash` | Hash du précédent événement de la chaîne |
| `hash` | SHA-256 de la séquence, réception, hash précédent et payload masqué |

`command.requested`, `security.decision`, `runtime.submitted`, `command.started`, `command.completed` et `command.failed` désignent des étapes différentes. Un `tool.result` de provider n'est pas une observation indépendante du noyau ; sa provenance reste `declared`.

`result` peut contenir `exit_code`, `duration_ms`, `timed_out`, `oom_killed`, tailles et indicateurs de troncature. `stdout` et `stderr` n'apparaissent que si la capture a été demandée. Les fichiers portent des empreintes avant/après, jamais une attribution automatique à un sous-agent.

### Ingestion et faits du contrôle / Ingestion and control facts

`POST /api/events` et `/api/v1/events` partagent un budget d'ingestion de **200 écritures par fenêtre d'une seconde et par tenant**. `POST /api/v1/control/events`, décisions et mutations du contrôle utilisent un autre budget de **200 écritures par seconde et par tenant**. La route choisit le budget ; des valeurs `kind`, `source` ou `provenance` imitant le contrôle dans `/events` ne changent pas cette affectation. Ces budgets de débit ne réservent ni espace d'audit durable ni disponibilité sous charge.

`POST /api/events` and `/api/v1/events` share an ingestion budget of **200 writes per one-second window per tenant**. `POST /api/v1/control/events`, decisions and control mutations use a separate **200-write window per tenant**. The route selects the budget; worker-controlled `kind`, `source` or `provenance` values in `/events` cannot promote a request to the control budget. These rate budgets reserve neither durable audit space nor availability under load.

<a id="provider-activity-event-batch"></a>

#### Lot d'événements de l'activité fournisseur / Provider activity event batch

`POST /api/v1/events/batch` (anciennement `runner` en mode legacy) est retiré en V1 et renvoie `503 identity_unavailable` avant lecture du corps. Son remplacement V1, le membre `ProviderActivity` du profil d'exécution owned (`POST /api/v1/owned/brokers/workers/{worker_id}/provider-activity`), est servi par le gateway owned sur **Store15 et Store16** (format 14 retiré) et adopté côté broker sur `OwnedExecutionClient::post_worker` (`OwnedActivitySink`, avec `DeliveryGate` libéré après l'engagement durable de `StartClaim`). **Périmètre actuel (lot du 6 décembre 2026) :** les profils broker `owned_execution` admettent désormais les lancements `batch` gérés (`managed_clients: true` + `providers_file` + `policy_profile: "observe"` + `network: "none"` + egress médié P1/G05 `broker_proxy_v1` + `egress_resolver`), qualifiés E2E pour Codex API (`gpt-6-luna`) et Claude Code API (`claude-haiku-5-5` exact) sur Docker et Podman rootless ; `network: bridge`, `manual_credential_file`, `relay` et `conversation + egress` demeurent refusés fail-closed. Avant le Store, un lot invalide pour le worker de la route ou contenant le bearer du broker ou un secret du gateway est refusé `owned_execution_invalid_request`, puis chaque événement prend une place du budget d'ingestion du tenant (`owned_execution_unavailable` s'il est épuisé). Corps cible `{"version":1,"attempt_id":…,"events":[{"seq":…,"event":Event}]}`, 1 à 64 événements dans 256 Kio, positions strictement croissantes. Le tenant vient du credential du broker ; la session et les champs `project_id`, `sandbox_id`, `agent_id`, `correlation_id` et `trace_id` viennent de la décision admise du worker ; chaque `id` vaut l'identité de spool de cette session et de `seq`. Seuls les événements d'adaptateur Claude Code et Codex `declared` (couverture `native`) et les faits `activity.channel`, `activity.loss` et `activity.coverage` du collecteur, à forme fermée, sont admis ; ni `command`, ni `decision`, ni `parent_agent_id`. La tentative doit avoir démarré : un worker jamais démarré ou annulé est refusé `owned_execution_state_conflict`. Un lot se termine à son bilan `activity.coverage` ; un événement qui le suit est refusé `owned_execution_invalid_request`. Avant l'enregistrement, chaque chaîne de plus de 32 Kio est coupée et suivie du marqueur explicite `…[truncated]` ; un événement qui dépasse encore 128 Kio après masquage est refusé `owned_execution_invalid_request`, sans rien enregistrer du lot. Réponse après commit `{"version":1,"worker_id","attempt_id","session_id","broker_id","stored":[{"seq","id","audit_seq"}]}` dans l'ordre du lot ; chaque événement stocké porte `data.delivery.broker_id`. Les refus suivent l'enveloppe fermée du profil d'exécution.

`POST /api/v1/events/batch` (formerly legacy `runner`) is retired in V1 and returns `503 identity_unavailable` before reading the body. Its V1 replacement is `POST /api/v1/owned/brokers/workers/{worker_id}/provider-activity` on SQLite **Store15 and Store16** (`OwnedActivitySink` gated by `DeliveryGate` until durable `StartClaim` commits, 1 to 64 events within 256 KiB, closed adapter/collector facts, 32 KiB string truncation and 128 KiB post-redaction event cap). **Current scope (6 December 2026 lot):** `owned_execution` broker profiles now admit managed `batch` launches (`managed_clients: true` + `providers_file` + `policy_profile: "observe"` + `network: "none"` + mediated P1/G05 egress `broker_proxy_v1` + `egress_resolver`), qualified E2E for Codex API (`gpt-6-luna`) and Claude Code API (`claude-haiku-5-5` exact) on Docker and Podman rootless; `network: bridge`, `manual_credential_file`, `relay`, and `conversation + egress` remain refused fail-closed. [Adapters and live collection](adapters.md#collecte-live).

#### Namespaces réservés / Reserved namespaces

On both ordinary ingestion aliases, reserved namespace checks ignore **ASCII case** and match only the namespace root or a descendant separated by `.`. An otherwise valid event such as `Control.relay.x`, `SECURITY.decision` or `Relay_Channel.v1` is refused with `403` before an audit write. Authentication, event validation and rate limits still apply.

Sur les deux alias d'ingestion ordinaire, la comparaison des namespaces réservés ignore la **casse ASCII** et reconnaît uniquement la racine ou un descendant séparé par `.`. Un événement par ailleurs valide tel que `Control.relay.x`, `SECURITY.decision` ou `Relay_Channel.v1` reçoit `403` avant écriture dans l'audit. L'authentification, la validation de l'événement et les limites de débit restent applicables.

| Frontière / Boundary | Namespaces réservés / Reserved namespaces |
|---|---|
| `POST /api/events`, `POST /api/v1/events`, `POST /api/v1/events/batch` | `security.decision`, `control`, `worker`, `usage.allocation`, `relay_channel` |
| Écriture générique interne / Internal generic `Store::append` | `control`, `relay_channel` |

The Store guard is deliberately narrower than the API guard: it does not copy the API's deny-list onto internal security, worker or usage writers. Separately, ordinary HTTP ingestion rejects the four exact D5 kinds listed below, while `Store::append` retains its exact `broker.retirement.resume.requested` guard. These literal checks remain case-sensitive; namespace matching alone ignores ASCII case. The closed kind list on `/api/v1/control/events` remains exact; a similar name grants no control authority.

La garde du Store est volontairement plus étroite que celle de l'API : elle n'applique pas la liste de refus HTTP aux écrivains internes de sécurité, workers ou usage. Séparément, l'ingestion HTTP ordinaire refuse les quatre littéraux D5 exacts ci-dessous, tandis que `Store::append` conserve sa garde exacte `broker.retirement.resume.requested`. Ces comparaisons littérales restent sensibles à la casse ; seule la comparaison des namespaces ignore la casse ASCII. La liste fermée de `/api/v1/control/events` exige toujours un nom exact ; une ressemblance ne confère aucune autorité du contrôle.

This comparison never normalizes `Event.kind`. Ordinary names such as `Fixture.MixedCase`, `ControlPlane.relay.x` and `Security.decision_reported` retain their bytes and case, subject to the existing event contract. The dot boundary leaves `control_extra` and `control-other` outside the `control` namespace. This adds no route, configuration flag or tenant access. It governs admission of new events; historical-reader compatibility is a separate check and performs no implicit history rewrite or repair. [Evidence and open limits](engineering/evidence/2026-11-12/event-kind-namespace/README.md).

Cette comparaison ne normalise jamais `Event.kind`. Les noms ordinaires tels que `Fixture.MixedCase`, `ControlPlane.relay.x` et `Security.decision_reported` conservent leurs octets et leur casse, selon le contrat existant. La frontière `.` laisse `control_extra` et `control-other` hors du namespace `control`. Aucune route, option de configuration ou autorisation de tenant n'est ajoutée. Cette garde porte sur l'admission des nouveaux événements ; la compatibilité du lecteur historique se vérifie séparément, sans réécriture ni réparation implicite de l'historique. [Preuves et limites ouvertes](engineering/evidence/2026-11-12/event-kind-namespace/README.md).

La route `/api/v1/control/events` exige `runner` **avant la lecture du JSON** : viewer → `403`, credential absent/invalide ou workload worker → `401`. Le tenant vient de cette identité, jamais des métadonnées de session. Le corps suit le même schéma `Event` et le succès renvoie le même `StoredEvent` que l'ingestion. Le `kind` doit appartenir exactement à la liste suivante ; tout autre genre donne `403`. Cette écriture descriptive n'accorde aucun droit de lancement et ne remplace pas les mutations typées de décision/worker/usage.

`/api/v1/control/events` requires `runner` **before parsing JSON**: viewers receive `403`; absent, invalid or worker-workload credentials receive `401`. The authenticated identity selects the tenant. It accepts the same `Event` schema and returns the same `StoredEvent` receipt as ingestion. Only the exact kinds below are accepted; other kinds receive `403`. This descriptive write grants no launch authority and does not replace typed decision, worker or usage mutations.

| Groupe / Group | Genres admis / Accepted kinds |
|---|---|
| Commande / Command | `command.requested`, `command.started`, `command.completed`, `command.failed` |
| Runtime | `runtime.submitted`, `runtime.invocation.bound`, `runtime.terminal.attach.authorized`, `runtime.cleanup.failed` |
| Import | `workspace.import.requested`, `workspace.import.created`, `workspace.import.started`, `workspace.import.completed`, `workspace.import.recovered`, `workspace.import.cleanup.failed` |
| Scan | `workspace.scan.requested`, `workspace.scan.created`, `workspace.scan.started`, `workspace.scan.completed` |
| Export | `workspace.export.requested`, `workspace.export.completed` |
| Bilan / Summary | `workspace.diff.completed`, `observer.coverage` |
| Retrait D5 / D5 retirement | `broker.abandon-before-claim.requested`, `broker.retirement.pending`, `broker.retirement.final`, `broker.retirement.resume.requested` |

Les quatre faits D5 sont refusés `403` sur l'ingestion ordinaire, même pour un runner.
Leur nom ne promeut aucun viewer/worker et leur reçu ne prouve pas le retrait.
En schéma5–10, l'ingestion ordinaire préserve les réserves contrôle et identité ;
les écritures de contrôle authentifiées et les mutations typées peuvent utiliser
la part contrôle en préservant l'identité. Événements et octets persistés sont
bornés séparément. Un rejeu exact ne consomme pas une nouvelle admission durable,
même après réouverture ; le débit HTTP reste appliqué. Aucun reset ni migration
de l'historique n'est implicite. Voir les [budgets EN](setup/identity/README.md#audit-budgets-and-stream-capacity)
et [FR](setup/identity/README.fr.md#budgets-daudit-et-capacité-des-flux).

The four D5 facts receive `403` on ordinary ingestion, including for a runner.
Their names promote no viewer/worker and their receipt does not prove retirement.
On schema5–10, ordinary ingestion preserves control and identity reserves;
authenticated control writes and typed mutations may use the control share while
preserving identity capacity. Persisted events and bytes have independent limits.
Exact replay costs no new durable admission, including after reopening; HTTP rate
admission still applies. No history reset or migration is implicit. See the
[EN budgets](setup/identity/README.md#audit-budgets-and-stream-capacity)
and [FR budgets](setup/identity/README.fr.md#budgets-daudit-et-capacité-des-flux).

`file.*` et les déclarations fournisseurs restent dans l'ingestion. Le nouveau CLI refuse un gateway dépourvu de cette route (`404`) à sa première trace `command.requested`, avant lancement ; aucun repli silencieux vers `/events`. Les anciens clients conservent leurs alias d'ingestion. Un même ID avec le même contenu permet le rejeu ; un contenu divergent reste refusé par le Store (`503` actuel pour un conflit d'événement, distinct du `409` des demandes de décision).

`file.*` and provider declarations remain on ingestion. A new CLI refuses an older gateway missing this route (`404`) at its first `command.requested`, before launch, without falling back to `/events`. Existing ingestion aliases remain available to older clients. Exact event replays retain their ID and content; divergent content is refused by the Store (currently `503` for event conflicts, distinct from decision-request `409` responses).

Un refus de **débit d'écriture** porte uniquement cette preuve de reprise : HTTP `429`, `error.code: "write_rate_limited"` et un unique `Retry-After: 1`. Le texte de `message` n'est pas un discriminant. Les écritures d'événements rejouables du CLI conservent exactement leurs octets, ID et timestamp : au plus trois tentatives, 15 s par requête, deux pauses d'une seconde, borne totale de 47 s. L'accusé obligatoire `command.started` utilise **une seule tentative de 15 s**, sans attendre une fenêtre supplémentaire ; son refus reste un échec du callback de démarrage. Les transitions workers ne reçoivent pas ce retry d'événements.

A **write-rate** refusal is retryable only with HTTP `429`, `error.code: "write_rate_limited"` and exactly one `Retry-After: 1` header. Diagnostic text is not a discriminator. Replayable CLI event writes retain their exact bytes, ID and timestamp: at most three attempts, 15 seconds per request and two one-second pauses, within 47 seconds overall. The mandatory `command.started` acknowledgement uses **one 15-second attempt** without a rate retry window; refusal still fails the start callback. Worker transitions do not acquire this event retry policy.

Un `429` générique, un refus de quota, `capacity_exhausted` ou `audit_write_budget_exhausted` ne satisfait pas ce contrat de retry. Les erreurs d'authentification, de transport ou d'audit ne sont pas réessayées par ce mécanisme. Les réserves cumulatives et l'intégrité de l'audit restent indépendantes ; conserver les données lorsqu'elles refusent une écriture.

Generic `429`, quota, `capacity_exhausted` and `audit_write_budget_exhausted` responses do not meet this retry contract. Authentication, transport and audit errors are not retried by this mechanism. Cumulative audit capacity and integrity remain separate constraints; preserve the data when they refuse a write.

### Couverture des fichiers et de la capture / File and capture coverage

Pour le parcours direct `run`/`worker-resume`, le scan fiable et le préfixe de `file.*` précèdent les déclarations du worker. `workspace.diff.completed` donne `changed_files`, `emitted_changes`, `omitted_changes`, `truncated` et `omission_reasons`. Le préfixe est limité à 200 événements et au journal privé de 3 Mio, avec 128 Kio réservés à sa croissance ; des noms fortement échappés peuvent donc réduire ce préfixe avant 200. Le client borne chaque événement à 120 Kio, en dessous du plafond HTTP de 256 Kio. Le bilan ne transforme jamais les changements omis en zéro changement.

For direct `run`/`worker-resume`, trusted scanning and the retained `file.*` prefix precede worker declarations. `workspace.diff.completed` reports `changed_files`, `emitted_changes`, `omitted_changes`, `truncated` and `omission_reasons`. The prefix is bounded by 200 events and the 3 MiB private journal, with 128 KiB reserved for later journal growth; escaped names can shorten it before 200. The client limits each event to 120 KiB, below the 256 KiB HTTP limit. Omitted changes never become zero changes.

Chaque nouveau `file.*` porte `data.change_id`, l'UUID opaque de son événement, ainsi que `path_redacted` et `path_display_ambiguous`. Deux chemins masqués peuvent partager le même affichage sans fusionner leurs changements. L'ambiguïté est calculée sur le préfixe retenu ; elle ne décrit pas les fichiers omis. Aucun nom brut ou hash de nom n'est ajouté pour résoudre cette collision. Les anciens batches à chemins affichés uniques restent lisibles sans ces champs.

New `file.*` events carry `data.change_id`, their opaque event UUID, plus `path_redacted` and `path_display_ambiguous`. Equal masked display paths do not merge distinct changes. Ambiguity is calculated within the retained prefix, not over omitted files. No raw name or name hash is added to resolve it. Older batches with unique display paths remain readable without these fields.

`observer.coverage.data.postprocessing_complete` décrit la livraison des données **retenues et bornées**, pas une couverture exhaustive. `trusted_diff: "complete"` signifie que le bilan du diff est acquitté. `file_delivery` version1 distingue `prepared_changes` du curseur durable `acknowledged_changes` ; les deux restent `null` sans batch préparé. Ses phases sont `not_prepared`, `files_pending`, `summary_pending` et `complete`. Un événement peut être dans SQLite après perte de réponse sans compter comme ACK reçu. `trusted_diff_changed_files` et `trusted_diff_events_truncated` donnent le total connu et sa portée, ou restent `null`. Une livraison bornée peut finir avec `coverage: "partial"`, par exemple si des fichiers ou du stdout sont tronqués.

`observer.coverage.data.postprocessing_complete` describes delivery of the **retained, bounded data**, not exhaustive coverage. `trusted_diff: "complete"` means the diff summary was acknowledged. Version1 `file_delivery` separates `prepared_changes` from the durable `acknowledged_changes` cursor; both remain `null` before preparation. Its phases are `not_prepared`, `files_pending`, `summary_pending` and `complete`. SQLite may contain an event after a lost response without a received acknowledgement. `trusted_diff_changed_files` and `trusted_diff_events_truncated` expose the known total and scope, or stay `null`. Bounded delivery may finish with `coverage: "partial"`, including when file events or stdout were truncated.

Les nouvelles couvertures n'émettent plus `trusted_diff_emitted_changes`. Sa présence dans une ancienne couverture ne prouve pas un compteur d'ACK. Un événement ancien ou déjà retenu est rejoué à l'identique ; une nouvelle révision porte le nouveau bilan, sans réécrire l'ancien.

New coverage events no longer emit `trusted_diff_emitted_changes`. Its presence in older coverage is not proof of an acknowledgement count. Historical or already retained events replay unchanged; a new revision carries the updated summary.

La collecte déclarée distingue ACK connus, événements omis, livraison inconnue et événements non tentés. Après interruption sans capture retenue, son état est `unavailable_after_interruption` et les compteurs non établis restent `null` ; la collecte fournisseur en TTY reste `unavailable_for_tty`. Un échec de post-traitement conserve `postprocessing_error` et un code CLI en erreur. Une couverture refusée reste à rejouer localement : si l'audit central est indisponible, aucun marqueur central n'est garanti. Voir la [reprise EN](setup/local/README.md#reconcile-the-recorded-worker)/[FR](setup/local/README.fr.md#réconcilier-le-worker-enregistré). Les événements historiques et les formats stricts des plans 1/2/3 ne sont pas réécrits.

Declared collection distinguishes known acknowledgements, omitted events, unknown delivery and unattempted events. After interruption without retained capture, its state is `unavailable_after_interruption` and unestablished counters stay `null`; TTY collection remains `unavailable_for_tty`. Postprocessing failure retains `postprocessing_error` and a failing CLI status. A refused coverage event stays locally pending; an unavailable central audit cannot guarantee a central marker. See the linked recovery guides. Historical events and strict plan formats 1/2/3 are not rewritten.

## Recherche, filtres, reprise

Cette section concerne uniquement les lectures techniques `/api/events`, `/api/stream`, `/api/export` et leurs alias versionnés techniques. Elle ne s'applique pas à `/api/v1/human/*`, qui utilise ses DTO filtrés, limites et curseurs opaques décrits plus haut. This section applies only to technical reads and their technical versioned aliases, not human routes.

Paramètres de lecture : `q`, `project_id`, `sandbox_id`, `agent_id`, `kind`, `decision`, `before`, `after`, `from`, `to`, `limit`, `order`. `before` et `after` sont exclusifs ; `from` et `to` s'appliquent au temps de réception et doivent être RFC3339. Ordre par défaut décroissant, `order=asc` pour l'ordre croissant. `limit` est borné entre1 et1000. La recherche texte est une recherche littérale, pas une expression SQL ou regex.

Le flux SSE accepte `Last-Event-ID` ou `after`. Sans curseur, il commence après la tête actuelle. Un client charge d'abord l'historique, conserve son dernier `seq`, puis se connecte avec ce curseur. Au maximum 32 flux par tenant, partagés avec les flux humains ; le navigateur doit reconnecter avec temporisation et dédoublonner par séquence.

L'export accepte les mêmes filtres et `format=jsonl` ou `format=json`. Il fixe une tête de lecture au début afin que les nouvelles écritures n'allongent pas indéfiniment l'export. Une erreur interrompt le flux ; le client doit signaler l'échec et ne pas présenter un export interrompu comme complet.

## Erreurs et limites

Les codes et la rotation ci-dessous décrivent les routes/clés techniques. Le contrat d'erreur typé, l'expiration et la révocation des accès humains sont définis dans leur section dédiée. The following legacy errors/key lifecycle do not replace the typed human error and expiry contract above.

`401` : jeton absent/invalide. `403` : rôle insuffisant, origine refusée ou approbation sans revue/hash valable. `400/422` : paramètres ou JSON invalides. `409` : contenu divergent pour une identité de demande, ou historique ambigu. `413` : corps de plus de256Kio. `429` : admission de travail, débit d'écriture ou nombre de flux dépassé. `503` : audit indisponible, plein pour une nouvelle écriture ou déclaré incohérent. Le dashboard renvoie `502` si son collecteur est inaccessible. Le contenu renvoyé ne doit pas être rendu comme HTML.

Les accès Store des handlers HTTP, lectures, mutations et contrôles d'authentification/audit compris, s'exécutent dans des tâches bloquantes hors des workers Tokio. L'admission n'attend pas de permis : une saturation refuse le nouveau segment avec `429 capacity_exhausted`. L'identité et les autorisations sont revérifiées dans le segment au point d'I/O, après son éventuelle attente dans le pool bloquant. Chaque poll SSE/page d'export repasse ses vérifications ; les permis d'I/O sont libérés avant le transport au client. Annuler une requête ne libère pas le permis d'un segment déjà lancé avant sa fin réelle et n'annule pas un commit durable.

Le lease est lié au Store exact et à la classe de travail. Read couvre profils/pages et source humaine connue, y compris son authentification après résolution et sa revalidation ; si source et contexte diffèrent, les deux leases sont nécessaires, sinon le même permis vivant est réutilisé. Les sondes initiales de résolution/collision utilisent une lane Discovery distincte sur chaque tenant consulté. Un lookup refusé reste indisponible, jamais une absence de binding ; les collisions lisibles restent vérifiées dynamiquement, sans index d'autorité figé au démarrage. Le runner déjà résolu utilise Control pour son propre Store, et Discovery pour les sondes voisines : saturer Discovery sur sa source ne retire pas sa réserve Control.

Leases bind the exact Store and work class. Read covers profiles/pages and a known human source, including authentication after resolution and later revalidation. Distinct source/context Stores need both leases; an identical Store reuses its live permit. Initial resolution/collision probes use a separate Discovery lane on each consulted tenant. A refused lookup remains unavailable, never an absent binding; readable collisions are checked dynamically without a startup authority index. An already-resolved runner uses Control for its own Store and Discovery for neighboring probes, preserving its Control reserve when its source's Discovery lane is saturated.

Les bornes internes actuelles sont définies dans [l'admission Rust](../src/api/store_io.rs) et [le gateway OIDC](../src/api/oidc.rs). Elles sont distinctes des options fournisseur `provider.limits` :

| Travail admis / Admitted work | Borne actuelle / Current bound |
|---|---|
| Lease Read du Store / Store Read lease | 4 par tenant pour profils/pages et source humaine connue / 4 per tenant for profiles/pages and known human source |
| Tâches de consultation partagées / Shared read tasks | 32 par gateway ; les phases initiales/OIDC ont leurs classes ci-dessous / 32 per gateway; initial/OIDC phases use their classes below |
| Fréquence des lectures coûteuses / Expensive read frequency | 200 admissions par fenêtre d'une seconde et par tenant ; segments, pas requêtes HTTP / 200 admissions per one-second window per tenant; segments, not HTTP requests |
| Contrôle runner / Runner control | Voie distincte, 128 segments simultanés partagés / Separate lane, 128 shared concurrent segments |
| Métadonnées d'identité du Store / Store identity metadata | Discovery : 4 sondes simultanées par tenant / Discovery: 4 concurrent probes per tenant |
| Authentification/découverte humaine ou OIDC partagée / Shared human or OIDC authentication/discovery | 16 segments simultanés par gateway ; les profils consultés prennent aussi Read sur leur Store / 16 concurrent segments per gateway; consulted profiles also acquire their Store's Read lease |
| Complétion/nettoyage de refresh / Refresh completion/cleanup | Réserve distincte de 32 obligations par gateway, tâches en queue incluses / Separate reserve of 32 obligations per gateway, including queued tasks |

Ces classes ne sont pas un plafond unique de quatre I/O d'authentification par tenant. Les profils OIDC lus dans une tâche d'authentification ou de complétion prennent leur propre lease Read, en plus de la borne partagée de cette tâche. These classes are not one four-I/O authentication ceiling per tenant. OIDC profiles read inside authentication/completion work acquire their own Read lease in addition to that task's shared bound.

Discovery16 borne le pool initial partagé. Les sondes Discovery voisines effectuées depuis Control, Read ou cleanup conservent la borne globale de leur segment appelant ; elles ne réacquièrent pas ce pool initial. Leur borne Discovery4 par Store reste applicable. Discovery16 bounds the shared initial pool. Neighboring Discovery probes made from Control, Read or cleanup retain their caller's global bound and do not reacquire that initial pool; their per-Store Discovery4 bound still applies.

HTTP Store reads, mutations and authentication/audit checks run in blocking tasks outside Tokio workers. Admission takes no permit waiters; saturation refuses new work with `429 capacity_exhausted`. Identity and authorization are rechecked inside the segment at I/O, after any blocking-pool queueing. SSE polls/export pages repeat their checks and release I/O permits before client transport. Cancelling a request does not release a running segment's slot before it finishes, or undo a durable commit.

Réduisez les lectures/flux concurrents et leur fréquence, puis réessayez explicitement une lecture refusée. Un flux ou un export déjà commencé peut être interrompu avec erreur ; son contenu reste partiel et suit sa procédure de reprise. Un refresh ambigu exige une nouvelle connexion, sans retry automatique. Ces bornes ne garantissent ni disponibilité, ni latence, ni capacité de 100 workers. Elles ne réparent pas un audit plein : `503 audit_unavailable` impose de préserver l'audit et de traiter sa cause, selon les [guides SSO EN](setup/sso/README.md#diagnose-and-recover)/[FR](setup/sso/README.fr.md#diagnostiquer-et-reprendre).

Reduce concurrent reads/streams and their frequency, then retry a refused read explicitly. An already-started stream/export may terminate with an error; treat its content as partial and follow its recovery procedure. An ambiguous refresh requires a new sign-in without automatic retry. These bounds guarantee neither availability, latency nor 100-worker capacity. They do not repair a full audit: preserve it and diagnose `503 audit_unavailable` under the linked SSO recovery guides.

Les clés techniques runner/viewer actuelles n'ont pas d'expiration automatique ; c'est une limite à traiter selon le profil annoncé, particulièrement pour une exposition distante. Leur rotation est explicite sur les fichiers de secrets, suivie du redémarrage des services concernés. Les credentials humains ont leur propre état/expiration et leurs contextes une durée bornée : ne pas leur appliquer cette règle des clés techniques. Ne pas mélanger rotation et suppression de l'audit. Cette limite ne dispense pas des exigences d'identité, de révocation et de transport des [gates de qualification](engineering/PRODUCTION_READINESS.md). Technical runner/viewer keys have no automatic expiry; human credential expiry/revocation and bounded contexts are separate.

## Synthèse humaine à 360° / Human 360° summary

`GET /api/v1/human/summary?window=24h|7d|30d|all` exige une preuve humaine locale/OIDC admise et un `X-AiGuard-Context` proposé dont le catalogue porte `summary_read` accordé et disponible. `window` est le seul paramètre ; toute autre clé est refusée (`400`). La base du tenant doit porter le [marqueur des droits humains](setup/identity/README.fr.md#activer-les-capacités-des-droits-humains), sinon `503 migration_required`. Un contexte personnel doit détenir `read_metadata`. Un contexte d’administration doit détenir au moins une capacité d’administration.

Le profil de sources possédées lit cette synthèse dans le **Store 15 ou 16** retenu par la preuve locale ou OIDC admise. Une source occupée ou indisponible, ou un audit indisponible, entraîne un refus `503`. L’épuisement du budget de lecture conserve son refus `429`. La section `workers` présente les états et réservations durables si le contexte d’administration possède `read_worker_registry`. Son inventaire runtime est `unknown`. Avec ce même droit, `quota` affiche la politique et les réservations du tenant. `usage` compte les allocations observées dont `finished_at` appartient à la période, bornes incluses. La borne basse est absente pour `all`. Les points d’attention autorisés se limitent aux faits observés du registre des brokers.

Le Store revalide le contexte et calcule toutes les sections dans **une seule transaction** (`consistency: "transaction_snapshot"`), puis ajoute le reçu de lecture `summary` avant toute publication ; le gateway relit credential, membership et version d'autorisation avant de répondre. Chaque section vaut `{"status":"ready","coverage":…,"data":…}`, `{"status":"not_granted"}` lorsque le contexte n'en porte pas la capacité, ou `{"status":"unavailable","code":"profile_unavailable|migration_required|capacity_exceeded"}`. Une section non accordée n'est jamais omise ni présentée comme zéro.

| Section | Capacité du contexte | Couverture | Contenu |
|---|---|---|---|
| `resources` | `read_metadata`, ou administration + `read_tenant_metadata` | `authorized_selection` | Comptes par type `session`, `agent`, `sandbox`, `project` |
| `decisions` | idem | `verified_journal` | Décisions `allow`, `deny`, `review` reçues dans la période, au plus 20 000 lignes ; `complete:false` et `oldest_counted_at` lorsque ce budget arrête le décompte |
| `workers` | administration + `read_worker_registry` | `complete_registry` | Comptes par état durable, `quota_held`, groupes par autorité de lancement joints au registre brokers par identifiant exact (au plus 100, `groups_complete`), `runtime_inventory:"unknown"` |
| `brokers` | administration + `read_broker_registry` | `complete_registry` | Comptes par état du bail à l'évaluation |
| `quota`, `usage` | administration + `read_worker_registry` | `complete_registry` | Politique et réservations ; allocations terminales finies dans la période, sommes décimales exactes, méthode 1, `billable:false` |
| `attention` | administration + un registre | `complete_registry` | Points dérivés des seuls états durables (worker incertain, allocation incohérente, arrêt mémoire, broker sans heartbeat, bail périmé, autorisation expirée ou révoquée, horloge incertaine), comptes complets par type et au plus 50 éléments récents |
| `memberships` | administration + `read_memberships` | `authorized_selection` | Appartenances de l’organisation du contexte : `by_state` (`active`, `inactive`) et `inactive_accounts`, nombre d’appartenances actives dont le compte est désactivé ; aucun nom ni principal (29 novembre 2026) |

Tous les comptes sont des chaînes décimales. Ils décrivent ce que le contrôle a enregistré, pas un inventaire runtime ni une consommation ou un montant facturé. Les deux lecteurs refusent un champ inconnu ou une section manquante : le gateway et le dashboard sont mis à jour ensemble.

`GET /api/v1/human/summary?window=24h|7d|30d|all` requires an admitted local/OIDC human proof and one offered `X-AiGuard-Context` whose catalogue carries `summary_read` granted and available. `window` is the only parameter; any other key is refused (`400`). The tenant store must carry the [human rights marker](setup/identity/README.md#enable-the-human-rights-capabilities), otherwise `503 migration_required`. A personal context requires `read_metadata`. An administration context requires at least one administration capability.

The owned source profile reads this summary from the retained **Store 15 or 16** selected by the local or admitted OIDC proof. A busy or unavailable source, or an unavailable audit, returns `503`. An exhausted read budget still returns `429`. The `workers` section reports durable states and reservations when the administration context has `read_worker_registry`. Runtime inventory is `unknown`. The same permission gives access to the tenant policy and reservations in `quota`. The `usage` section counts observed allocations whose `finished_at` falls in the inclusive period. The `all` window has no lower bound. Authorized attention items draw only on facts observed in the broker registry.

The Store revalidates the context and computes every section in **one transaction**, then appends the `summary` read receipt before publication; the gateway re-reads credential, membership and authorization version before answering. Each section is `ready` with its coverage and data, `not_granted` when the context lacks its capability, or `unavailable` with a closed code; a section is never omitted or shown as zero. The table above lists the capability, coverage and content of each section. Since 29 November 2026, `memberships` (administration with `read_memberships`, `authorized_selection`) counts the memberships of the context's organization in `by_state` (`active`, `inactive`) and in `inactive_accounts`, the active memberships whose account is deactivated; it carries no name or principal. Both readers refuse an unknown field or a missing section: update the gateway and the dashboard together. Every count is a decimal string describing what the control recorded, not a runtime inventory, a consumption or a billed amount.

## Lectures d’administration humaines / Human administration reads

Ces routes exigent une preuve humaine locale ou OIDC admise, un `X-AiGuard-Context` d’administration proposé dont le catalogue accorde et sert l’opération correspondante, et une base SQLite native **Store15 ou Store16** (portant le marqueur des droits humains). Toutes ces lectures sont servies en preuve locale et en session OIDC admise (`OWNED_OIDC_ROUTES`), transmises par le dashboard owned, et accompagnées d'un reçu durable `control.identity.access` avant publication ; le gateway relit credential, membership et version d'autorisation avant de répondre. Les curseurs sont scellés au contexte et à la route ; `memberships` accepte également la recherche serveur `q=` (1–64 caractères NFC).

| GET | Opération / capacité | Contenu |
|---|---|---|
| `/api/v1/human/admin/quota` | `quota_read` / `read_worker_registry` | Politique du tenant et réservations durables (`held_*`), chaînes décimales ; pas une consommation |
| `/api/v1/human/admin/usage?limit=1..100&cursor=` | `usage_read` / `read_worker_registry` | Allocations terminales observées, méthode 1, `billable:false`, produits décimaux exacts |
| `/api/v1/human/admin/memberships?limit=1..100&cursor=&q=` | `memberships_read` / `read_memberships` | Appartenances de l’organisation du contexte : principal, nom, capacités, révision, état, métadonnées des credentials locaux (identifiant, état, expiration ; jamais d’empreinte) et `own` pour l’appartenance du lecteur |
| `/api/v1/human/admin/configuration` | `configuration_read` / `read_configuration` | Types et modes seulement, par axe (version, topologie, identité, stockage, décision, runtimes, sorties réseau, clients IA), avec provenance `configured`, `default`, `derived`, `declared` ou `unknown` ; aucune adresse, aucun chemin, credential ou contenu de fichier |
| `/api/v1/human/admin/integrity` | Administration + `read_tenant_metadata` | Vérification à la demande de la chaîne SQLite Store15/16 (`OwnedAuditIntegrity` : `tenant_id`, `valid`, `event_count`, `head_hash`, `error`, `stored_events`, `retention`, `read_receipt` durable). Consommé par `verify-audit` et la carte **Intégrité de l'audit** dans la vue **Configuration**. |

These routes require an admitted local or OIDC human proof, one offered administration `X-AiGuard-Context` whose catalogue grants and serves the matching operation (or `read_tenant_metadata` for `integrity`), and a native **Store15 or Store16** SQLite store. Each GET writes a durable read receipt before publication; the gateway re-reads credential, membership and authorization version before answering. Cursors are sealed to the context and route (`memberships` also supports server-side `q=` search of 1–64 NFC characters). Quota reservations are not consumption, usage is method 1 with `billable:false`, memberships never carry a credential digest, configuration carries kinds and modes only with provenance, and `integrity` returns the verified chain head and retention ledger snapshot on demand.

Pour `GET /api/v1/human/admin/configuration`, la clé `oidc` de l’axe `identity` porte la valeur `native_intent_only` lorsque le fournisseur OIDC est lié à Auth5 en mode owned (`src/api/human/admin.rs:314`), `selected_unavailable` si Auth5 est retenu sans fournisseur lié au gateway, ou `disabled` sans OIDC (provenance `configured`). Sur le profil owned avec OIDC, six clés de l’axe `identity` décrivent les clôtures dues de ce processus gateway, avec la provenance `derived` : `oidc_close_debt` (`none`, `owed` ou `latched`), `oidc_close_debt_count`, `oidc_close_debt_unattributed`, `oidc_close_debt_unattributed_dropped` (nombres décimaux), `oidc_close_debt_oldest_age_seconds` (secondes ou `none`) et `oidc_close_debt_last_failure` (`write_gate_busy`, `source_unavailable`, `audit_unavailable`, `durable_state_unsettled` ou `none`). Hors de ce profil elles valent `not_applicable` ; un registre illisible donne `unknown` avec la provenance `unknown`.

For `GET /api/v1/human/admin/configuration`, the `oidc` key on the `identity` axis emits `native_intent_only` when an OIDC provider is bound to Auth5 on the owned gateway (`src/api/human/admin.rs:314`), `selected_unavailable` when Auth5 is retained with no bound provider, or `disabled` without OIDC (`configured` provenance). On the owned profile with OIDC, six `identity` keys describe the owed closes of this gateway process (`derived` provenance): `oidc_close_debt` (`none`, `owed` or `latched`), `oidc_close_debt_count`, `oidc_close_debt_unattributed`, `oidc_close_debt_unattributed_dropped`, `oidc_close_debt_oldest_age_seconds` and `oidc_close_debt_last_failure`. Outside that profile they are `not_applicable`; an unreadable registry gives `unknown` with `unknown` provenance.

### Changement délégué d’appartenance / Delegated membership change

`POST /api/v1/human/admin/memberships/{membership_id}` (opération `memberships_manage`, capacités `manage_memberships` et `read_memberships` dans le contexte d’administration, marqueur des droits humains requis). Corps fermé, au plus 4 Kio : `{"operation_id":"<uuid>","expected_revision":"<décimal>","capabilities":[…],"active":true|false}`. Principal, tenant et organisation viennent de l’appartenance enregistrée, jamais du corps. L’administrateur authentifié est l’acteur de la mutation d’identité, durable avec son audit avant la réponse `HumanMembershipChangeReceiptV1` (`operation_id`, `membership_id`, `membership_revision`, `authorization_revision`, `audit_seq`, chaînes décimales).

Règles de délégation, appliquées côté Rust avant tout effet : aucun changement de sa propre appartenance ; une capacité peut être conservée ou retirée, mais ajoutée ou réactivée seulement si l’acteur la détient dans la même organisation **et** dans son contexte effectif (plafond OIDC compris) ; une capacité réservée au contrôle (`read_broker_registry`, `read_worker_registry`, `read_memberships`, `read_configuration`, `launch_session`, `send_session_message`) n’est jamais introduite ni réactivée par un humain. La création de comptes et d’appartenances reste une opération de l’opérateur (CLI). Le changement crée une nouvelle révision d’autorisation : les contextes ouverts sont refusés (`403 context_revoked`) et l’identité suivante ne propose plus un droit retiré. Une reprise exacte rend le même reçu ; le même `operation_id` pour un autre changement, ou une révision périmée, rend `409 conflict` (`retry_action:"reread"`). Refus : `400` corps, `403 permission_denied`, `404` appartenance d’une autre organisation, `503` marqueur, audit ou source indisponible. Sur le profil possédé, le changement s’exécute sous l’époque d’écriture de la source, sans attente ; une indisponibilité après validation se reprend avec le même `operation_id`. Le dashboard configuré en `owned_sources` accepte ce POST exact avec l’UUID canonique de l’appartenance et un seul contexte authentifié. Le gateway reçoit la requête sur `/api/v1/human/owned/admin/memberships/{membership_id}` et exige le profil owned avant l’extraction du corps. Le catalogue annonce `memberships_manage` avec la portée `organization` lorsque l’Administration détient les deux droits. Le marqueur des droits humains reste requis. Après une réponse perdue, la reprise dans la même session requiert un contexte courant équivalent et l’envoi du même changement avec le même UUID.

The closed body above (at most 4 KiB) changes one existing membership of the context's organization; principal, tenant and organization come from the stored membership. The authenticated administrator is the actor; the identity mutation and its audit are durable before the receipt. Delegation rules, enforced in Rust before any effect: never one's own membership; a capability may be kept or removed, but added or reactivated only when the actor holds it in the same organization and in its effective context (OIDC ceiling included); a control-only capability is never introduced or reactivated by a human. Account and membership creation stays an operator (CLI) operation. The change is a new authorization revision: open contexts are refused (`403 context_revoked`) and the next identity no longer offers a removed right. An exact replay returns the same receipt; the same `operation_id` for another change, or a stale revision, returns `409 conflict`. On the owned profile the change runs under the source's write epoch without waiting; an unavailability after validation is retried with the same `operation_id`. The dashboard configured for `owned_sources` accepts this exact POST with the canonical membership UUID and one authenticated context. The gateway receives it at `/api/v1/human/owned/admin/memberships/{membership_id}` and requires the owned profile before extracting the body. The catalogue grants `memberships_manage` with `organization` scope when the Administration context has both rights. The human rights marker is required. After a lost response, recovery in the same session requires an equivalent current context and submits the original change with the same UUID.

### Partages délégués / Delegated shares

`GET /api/v1/human/admin/grants?resource_kind=<kind>&resource_id=<id>` et `POST /api/v1/human/admin/grants` (opération `grants_manage`, capacités `manage_grants` **et** `read_memberships` dans le contexte d’administration, marqueur des droits humains requis) : la liste de partages nomme des membres de l’organisation, que seul un lecteur des appartenances peut voir. La lecture rend `HumanGrantV1` (ressource, propriétaire et son nom, révision décimale, état, partages avec nom et permissions) et ajoute le reçu `grants`. Le changement, corps fermé d’au plus 32 Kio `{"operation_id","resource","expected_revision","shares":[{"principal","permissions"}]}` (au plus 64 partages, aucune permission vide), remplace la liste de partages d’une ressource **déjà liée** par l’opérateur ; propriétaire, organisation et état restent ceux du grant enregistré. Règles appliquées côté Rust avant effet : aucun partage à soi-même, aucun changement de propriétaire, une permission conservée ou retirée librement, ajoutée seulement si le contexte effectif détient la capacité correspondante (`metadata` ← `read_metadata` ou `read_tenant_metadata`, `content` ← `read_content`, `export` ← `export`). Réponse `HumanGrantChangeReceiptV1` ; reprise exacte, `409 conflict`, `403`, `404` (ressource non liée ou d’une autre organisation) et profil possédé comme pour les appartenances. Un partage retiré quitte les vues du membre à sa prochaine lecture. Le dashboard en mode `owned_sources` transmet le `POST` exact et un contexte authentifié unique à `/api/v1/human/owned/admin/grants`. Le gateway vérifie son profil avant d’authentifier et de lire le corps. Le catalogue sert `grants_manage` avec la portée `organization` sur ce profil avec le marqueur des droits humains. Après une réponse perdue, la reprise explicite dans la même session exige un contexte courant équivalent et soumet les mêmes données avec le même UUID.

The grant read returns one resource of the context's organization with its share list and appends the `grants` receipt. The change replaces the share list of a resource the operator already bound; owner, organization and state stay those of the stored grant. Rust enforces before any effect: no share to oneself, no owner change, a permission may be kept or removed freely and added only when the effective context holds its capability (`metadata` ← `read_metadata` or `read_tenant_metadata`, `content` ← `read_content`, `export` ← `export`). Replay, `409 conflict`, `403`, `404` (unbound resource or another organization) and the owned profile behave as for memberships. A removed share leaves the member's views on its next read. In `owned_sources` mode, the dashboard forwards the exact `POST` and one authenticated context to `/api/v1/human/owned/admin/grants`. The gateway checks its profile before authentication and body parsing. The catalogue serves `grants_manage` with `organization` scope on this profile with the human rights marker. After a lost response, explicit recovery in the same session requires an equivalent current context and sends the original data with the same UUID.

## Registre workers humain / Human worker registry

`GET /api/v1/human/workers` requires an admitted local/OIDC human proof and one offered `X-AiGuard-Context` in administration mode with explicit `read_worker_registry`. Active control membership and the OIDC verified-claim ceiling both apply. The right covers infrastructure metadata of that authenticated tenant; `read_metadata`, `read_tenant_metadata`, `read_broker_registry`, an IdP role alone and technical credentials confer no access. Only trusted control/offline authority introduces/reactivates it. La lecture humaine exige les mêmes conditions côté Rust ; aucun tenant appelant ni droit historique n’élargit cette portée.

Owned SQLite formats **15 and 16** serve the same GET, page and receipt for an admitted local or OIDC human proof (`OWNED_OIDC_ROUTES`). `read_profiles.worker_registry` announces `human_worker_registry_owned_v1` independently of context permissions. The gateway requires an offered Administration context granting `workers_read` with `read_worker_registry`. It retains the source epoch during the audited read. The exact GET is also accepted by the dashboard proxy. The retired federation route is unavailable on V1.

Les formats SQLite owned **15 et 16** (format 14 retiré) servent cette lecture après authentification humaine locale ou OIDC admise. La query fermée accepte `limit` (défaut 25, 1–100), `cursor` opaque et recherche serveur facultative `q=` (1–64 caractères NFC). Le contrôle revérifie la permission du contexte avant et après le reçu. La route de fédération historique est retirée en V1.

The closed query accepts `limit` (default 25, 1–100), opaque `cursor`, and optional server-side search `q=` (1–64 NFC characters). Guides [EN](setup/identity/WORKERS.md)/[FR](setup/identity/WORKERS.fr.md) cover local/OIDC approval, restart and restore.

The closed `HumanWorkerRegistryPageV1` contains `version:1`, opaque64hex `context_id`/`authorization_version`, `source:"tenant_worker_broker_registry"`, `consistency:"snapshot_per_page"`, RFC3339 `evaluated_at`, `runtime_inventory:"unknown"`, `registry_status:"available"`, `items`, `has_more`, opaque `next_cursor` or null, and a closed `read_receipt` with request/audit UUIDs and received time. One page uses one checked snapshot; successive ascending worker-ID keyset pages are live and provide neither a frozen traversal nor a global total. La réponse entière est bornée à256Kio ; traversée1000pages/16Mio dans un contexte au plus300s. Les curseurs Workers refusent autre route, preuve, contexte, version d’autorisation ou limite.

Each closed item contains `worker_id`, `request_id`, `attempt_id`, decimal-string `revision`, `state`, `quota_held`, `session_id`, `session_provenance:"declared"`, `runtime_kind`, `cpu_millis`, decimal-string `memory_bytes`, `pids_limit`, `timeout_seconds`, `network`, nullable `observed_started_at` with `observed_started_at_status`, `allocation_inconsistent`, nullable `cleanup_removed`, optional `last_observation`, `launch_broker` and `observation_broker`. The last observation contains only `observed_at`/`observed_at_status`, status, nullable running/start/finish/exit/OOM/restart fields, `started_at_status`/`finished_at_status` and `provenance:"observed"`; exit is a canonical decimal string. Association objects retain the technical federation's closed descriptive association shape, without raw authority identifiers. They may postdate worker facts and never prove which physical broker/incarnation performed launch/inspection. Aucun `WorkerV1` brut, argv/env/commande/contenu, référence/nom de credential, chemin/nom hôte/volume/conteneur ou erreur arbitraire n’est restitué. Un identifiant obligatoire nécessitant masquage bloque la page.

Mandatory `control.identity.workers.access` receipts share durable human F1 tenant/principal budgets, including empty pages. Authorization/revision/ceiling revalidation, projection and receipt commit in one transaction; credentials/mapping/membership/context are rechecked before publication. A receipt may remain when revocation prevents publication and proves no delivery/runtime effect. Audit, redaction or storage failure returns no page. Refus:401 identity;403 permission/context (no implied authority);400 query/cursor;429 durable budget/traversal;503 migration/audit/unavailable. Les refus d’identité/contexte/permission retirent données, détails et curseurs ; les erreurs de transport gardent seulement la dernière lecture autorisée datée/périmée. Polling visible au plus30s, aucun SSE worker implicite ni délai de notification garanti.

The personal worker view is an obligatory open gap until an authenticated initiator/request/delegation/admission chain establishes ownership. `launch.session_id` alone is declared and cannot do so. Cette tranche administrative ne qualifie pas le parcours cloud/personnel complet, les transports brokers distants, les runtimes réels, la capacité100 ou une release ; consommation inconnue et `billable=false` restent inchangés.

### Compatibilité des valeurs workers / Worker value compatibility

The human worker/request/attempt/session IDs and Workers cursor position accept canonical UUIDs including nil, as the historical control contract does. Broker, credential, context and read-receipt validation is independent. The human DTO does not impose the broker registry's nonnil UUID constraint on worker facts. Les quatre identifiants de faits workers et leur curseur conservent le contrat UUID canonique historique.

Each runtime date has a typed state: item `observed_started_at_status` and observation `observed_at_status`, `started_at_status`, `finished_at_status`, using `known|absent|unknown`. Values are canonical UTC with nanoseconds preserved when known, null for absent/unknown. The mandatory raw `observed_at` uses the original Observe RFC3339 contract without a new epoch bound: malformed raw input remains a storage error. Its human value is nullable, with `observed_at_status` limited to `known|unknown`, never `absent`. `known` also requires a four-digit UTC RFC3339 rendering that roundtrips the same instant and nanoseconds; an otherwise valid source outside that output domain is null/unknown, never clipped. Start values use the historical credible-start interpretation (`timestamp>0`); invalid or unset starts are null/unknown. A valid RFC3339 finish at epoch0 remains known. Known means interpretable supplied value, not chronological consistency or a proven terminal effect. La provenance `observed` reste distincte de ces états de validité ; un intervalle contradictoire ne devient aucune durée calculée ou réussite. Les valeurs invalides brutes ne sont pas diffusées ; les états InDoubt/quota restent ceux du contrôle.

Human `exit_code` is `null` or a canonical signed-i64 decimal **string**, bounded inclusively by `-9223372036854775808` and `9223372036854775807`; plus signs, leading zeroes and negative zero are rejected. Frontend validation uses BigInt and preserves the exact string for display, including `9007199254740993`. Les types et observations techniques WorkerV1/Observe historiques restent inchangés ; cette projection de lecture ne réécrit pas leur stockage.

## Composition humaine workers/brokers / Human federation registry composition

> **Retiré en V1 :** `GET /api/v1/human/federation/workers` et l'onglet historique **Fédération** ont été retirés en V1 (`route_gate` renvoie `503 identity_unavailable` au gateway, le proxy dashboard la bloque dans `src/api.rs` et le parseur frontend l'a supprimée en lot D-6). En V1, consulter séparément `GET /api/v1/human/workers` et `GET /api/v1/human/owned/brokers`, ou utiliser la vue **Supervision** du dashboard nominatif qui compose les sources autorisées côté client selon le catalogue `operations` servi par Rust.

> **Retired in V1:** `GET /api/v1/human/federation/workers` and the legacy **Fédération** tab were removed in V1 (`route_gate` returns `503 identity_unavailable` on the gateway, `dashboard_proxy` blocks it, and the frontend removed it in D-6). Use `GET /api/v1/human/workers` and `GET /api/v1/human/owned/brokers`, or the unified **Supervision** view in the nominative dashboard. Les [preuves historiques sur fixtures](engineering/evidence/2026-11-07/federated-worker-ui/README.md) conservent leur portée datée. La fédération multi-brokers physiques distants reste hors périmètre V1.

## Mode 2 — Contrôle machine AIFM par installation / AIFM-023

Ce groupe de **10** routes constitue la surface **Mode 2 — Composant d'AIFM** du même binaire Rust `agentsandbox`, activée exclusivement par l'option opt-in `--aifm-config <path>` ([spécification EN](aifm-integration.md) · [spécification FR](aifm-integration.fr.md) · [exemple `AifmConfigV1`](examples/aifm-config.example.json) · [fiche de retour AIFM-023](engineering/AIFM_023_HANDOFF_RETURN.md)).

- **Mode 1 — Standalone (défaut)** : lorsque `--aifm-config` est omis (`GatewayState.aifm == None`), toute requête sous `/api/v1/installations/...` reçoit un **`404 NOT_FOUND` uniforme opaque sur toutes les méthodes HTTP sans en-tête `Allow`**, sans dépendance à AIFM ou Kubernetes et sans modification de Store15/16.
- **Mode 2 — Opt-in (`--aifm-config <path>`)** : adossé à son propre store SQLite compagnon Mode 2 dédié (`<state_dir>/aifm_control.sqlite`, zéro changement DDL sur Store15/16), sans alias `/api/...` et sans chaîne de requête admise (`400 INVALID_REQUEST`). Les politiques machine activées par `policy_admin` sont **strictement isolées** dans le `LivePolicyHandle` propre à `AifmService` et ne remplacent ni n'altèrent jamais `--policy` utilisé par les lancements humains `owned_sources`. L'authentification utilise des credentials machine dédiés chargés depuis `token_file` (`0600`, jamais inline) liés au couple servi `(tenant_id, installation_id)` avec trois rôles fermés (`read`, `policy_admin`, `mission_operator`), distincts des identités humaines, absents des workers et ne réintroduisant pas les jetons legacy retirés `runner`/`viewer`. L'authentification précède le parsing du chemin et du corps (`401 UNAUTHORIZED`) ; tout accès inter-tenant, rôle insuffisant, `administrator_id != principal_id`, mission expirée, image non approuvée ou violation du plafond de privilèges renvoie `403 FORBIDDEN` (refus `401`/`403` audités sous plafond de débit).

These **10** installation-scoped machine control routes return a **uniform opaque `404 NOT_FOUND` across all HTTP methods with no `Allow` header** in default Mode 1 Standalone when `--aifm-config` is omitted (`GatewayState.aifm == None`), keeping Store15/16 and Standalone operation completely untouched. When explicitly enabled in Mode 2 via `--aifm-config <path>`, they run on a dedicated Mode 2 companion SQLite store with strictly decoupled machine policy state (never altering human `--policy`), file-backed scoped machine credentials (`read`, `policy_admin`, `mission_operator` — never leaked to workers and never reviving retired `runner`/`viewer` tokens), no `/api` alias, and no query strings (`400 INVALID_REQUEST`).

| # | Méthode et route sous `/api/v1/installations/{installation_id}` | Rôles admis | Schéma / effet principal |
|---|---|---|---|
| 1 | `PUT /policy-revisions/{revision}` | `policy_admin` | `ai-guard.policy-revision-request.v1` -> `ai-guard.policy-revision-observation.v1` ; Base64 strict, SHA-256 canonique et `Policy::parse_strict_aifm` ; `201 Created` nouveau, `200 OK` rejeu idempotent même `revision` + même SHA-256 canonique (y compris avec un autre `operation_id`), `409 CONFLICT` contenu divergent (corps <= `2 Mio`) |
| 2 | `GET /policy-revisions/{revision}` | `read`, `policy_admin` | Lecture de `ai-guard.policy-revision-observation.v1` (`200 OK`, `404 NOT_FOUND`) |
| 3 | `POST /policy-activations` | `policy_admin` | `ai-guard.policy-activation-request.v1` -> `ai-guard.policy-activation-observation.v1` ; CAS sur `expected_generation` (**démarre à `1`, jamais `0`**), commit durable + `ArcSwap` isolé ; `200 OK` sur activation fraîche ou rejeu idempotent sûr **sans rétrograder** la politique active ; `404`/`409`/`503` |
| 4 | `GET /policy-activations/{operation_id}` | `read`, `policy_admin` | Lecture de `ai-guard.policy-activation-observation.v1` (`200 OK`, `404 NOT_FOUND`) |
| 5 | `GET /policy-observation` | `read`, `policy_admin`, `mission_operator` | `ai-guard.policy-observation.v1` (`installation_id`, `revision`, `content_sha256`, `policy_generation`, `observed_at`, `instance_id`, `freshness_window_seconds`, `fresh`, `replica_divergent`) ; périmée/divergente bloque tout démarrage (`503 POLICY_DIVERGENT`) |
| 6 | `POST /mission-operations` | `mission_operator` | `ai-guard.mission-operation-request.v1` -> `ai-guard.mission-observation.v1` ; 3 profils canoniques seuls (`j05`, `readiness-probe`, `bootstrap-abc-v1`) ; `202 Accepted` Job créé, `200 OK` rejeu exact, `403` scope/expiré/image, `409` conflit/dérive politique, `429 QUOTA_EXCEEDED` (`retryable=true`), `503 SANDBOX_NOT_QUALIFIED` (`retryable=false`, gVisor ou `NetworkPolicy` `j05` absent, 0 Job créé), `503 SERVICE_UNAVAILABLE` (`retryable=true`) |
| 7 | `GET /mission-operations/{operation_id}` | `read`, `mission_operator` | `ai-guard.mission-observation.v1` ; observation indépendante `job_uid`/`pod_uid` (`null` avant observation, `ownerReferences` vérifiées), détection de remplacement de Pod (`accepted=false`), états terminaux et `cleanup_confirmed` |
| 8 | `GET /missions/{mission_id}/admission` | `read`, `mission_operator` | `MissionAdmissionViewV1` (`schema_version: "ai-guard.mission-admission.v1"`) consommé par `observe_admission(mission_id)` côté AIFM C12 (`mission`, `identity` avec `instance_id = pod_uid`, `admission_id`, `accepted`, `revocation_reason`, `revoked_at`) |
| 9 | `POST /mission-operations/{operation_id}/cancel` | `mission_operator` | `ai-guard.mission-cancel-request.v1` (`request_id`, `expected_generation`, `job_uid`/`pod_uid` optionnels, `reason` optionnel masqué par `Redactor` avant persistance) ; retourne `202 Accepted` (`200 OK` rejeu), révoque immédiatement l'admission (`accepted=false`), ne libère pas le quota |
| 10 | `POST /mission-operations/{operation_id}/remove` | `mission_operator` | `ai-guard.mission-remove-request.v1` (`request_id`, `expected_generation`, `job_uid`/`pod_uid` optionnels, `reason` masqué) ; retourne `202 Accepted` (`200 OK` rejeu), propage `503 SERVICE_UNAVAILABLE` si le `GET` K8s échoue avec `job_uid` inconnu, émet `DELETE` avec `preconditions.uid` (réconcilie sans dommage un Job recréé d'UID étranger) et libère le quota uniquement après absence confirmée |

**Enveloppe d'erreur Mode 2 / Mode 2 error envelope** : `{ "schema_version": "ai-guard.aifm-error.v1", "code": "UPPER_SNAKE_CASE", "message": "...", "retryable": true|false, "correlation_id": "<uuid>" }`. Statuts clés : `400 INVALID_REQUEST` (y compris query inattendue), `401 UNAUTHORIZED`, `403 FORBIDDEN` (inter-tenant/rôle/expiré/plafond), `404 NOT_FOUND` (uniforme opaque sans `Allow` en Mode 1), `408` (corps lent), `409 CONFLICT`, `413` (`Content-Length` > `64 Kio` / `2 Mio`), `429 QUOTA_EXCEEDED` (`retryable: true`, quota ou concurrence par credential), `503 SANDBOX_NOT_QUALIFIED` (`retryable: false`), `503 POLICY_DIVERGENT` (`retryable: true`), `503 SERVICE_UNAVAILABLE` (`retryable: true`).

La spécification complète ([EN](aifm-integration.md) / [FR](aifm-integration.fr.md)) détaille le schéma `AifmConfigV1`, les règles de redémarrage `--policy`, l'intégrité du store compagnon, le confinement Kubernetes/gVisor et l'interopérabilité AIFM C12 (`ab422e31`) + Unleash (`c6ce57da`). La matrice des scénarios d'acceptation (distinguant mocks loopback locaux et qualification cluster réel) est dans [TEST_STRATEGY.md](engineering/TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation) ; le gate **G11 demeure `BLOCKED`** dans [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md).
