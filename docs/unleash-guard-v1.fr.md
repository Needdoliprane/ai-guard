# Intégration Unleash ↔ AI-Guard (`GuardPort v1` / `EXT-GUARD`)

[English](unleash-guard-v1.md) · [Français](unleash-guard-v1.fr.md)

Ce document décrit le contrat HTTP/TLS, le modèle de sécurité, l'exploitation et les limites connues de la façade **Unleash GuardPort v1 / v1.1** (`EXT-GUARD`) exposée par la passerelle `agentsandbox gateway`.

## 1. Coexistence avec les surfaces V1

La façade dédiée `/v1/*` coexiste sans régression avec l'ensemble des surfaces actives de `agentsandbox gateway` en mode nominal V1 (`owned_sources`) :

- `/healthz`, `/api/v1/status`, `/api/v1/gateway/status` (sondes et identité publique du build)
- `/api/v1/human/*`, `/auth/oidc/*`, `/api/v1/egress/policies/*`, `/api/v1/owned/brokers/*` (surface V1 nominative `owned_sources`)
- `/api/v1/installations/{installation_id}/*` (surface opt-in Mode 2 AIFM-023, activée uniquement avec `--aifm-config`)

*(Note V1 : les routes legacy historiques `/api/v1/decide` et `/api/decide` sont bloquées `503 identity_unavailable` en mode `owned_sources` ; aucune route `/api/v1/supervision/*` n'existe — la vue Supervision consomme les routes `/api/v1/human/*`.)*

En mode `owned_sources` (mode nominal V1 de `agentsandbox gateway`), la façade `/v1/*` est **fermée par défaut (`404 Not Found`)** tant que `--guard-v1-config <fichier>` n'est pas fourni explicitement. Un préfixe optionnel (`--guard-v1-prefix /tenant-a` ou `path_prefix` dans le fichier de configuration) peut être monté en complément de `/v1/*`.

En mode autonome, le gateway renvoie un `404` vide, sans en-tête `Allow`, pour les deux familles désactivées (`/v1/*` et `/api/v1/installations/*`). Cette fermeture intervient avant les vérifications d'origine du navigateur. Les routes actives gardent leur contrôle d'origine.

## 2. Endpoints `/v1/*` et matrice d'autorisation

| Route | `Runner` | `Viewer` | Sans jeton |
|---|---|---|---|
| `GET /v1/health` | `200` | `200` | `401 UNAUTHORIZED` |
| `GET /v1/capabilities` | `200` | `200` | `401 UNAUTHORIZED` |
| `POST /v1/evaluate` | `200` | `403 FORBIDDEN_ROLE` | `401 UNAUTHORIZED` |
| `POST /v1/revocations` | `200` | `403 FORBIDDEN_ROLE` | `401 UNAUTHORIZED` |
| `GET /v1/revocations/{revocation_id}` | `200` | `200` | `401 UNAUTHORIZED` |
| `GET /v1/policy/summary` | `200` | `200` | `401 UNAUTHORIZED` |
| `GET /v1/audit/{audit_ref}` | `200` | `200` | `401 UNAUTHORIZED` |

L'authentification Bearer et le contrôle éventuel du certificat mTLS s'exécutent **avant** la lecture du corps JSON et la résolution des paramètres de route. Le `tenant_id` provient exclusivement du jeton authentifié (jamais du payload). Le gateway refuse les attributs réservés `tenant`, `tenant_id` et `credential_role` avec `400 INVALID_REQUEST` avant tout enregistrement de décision.

### Versionnement négocié (`v1` fermé vs `v1.1` étendu)

- `x-unleash-guard-contract: unleash.guard.v1` (ou absent) : réponses strictement fermées sans aucun champ racine supplémentaire sur `GET /v1/health` (6 champs max) et `POST /v1/evaluate` (10 champs max), compatibles bit à bit avec `#[serde(deny_unknown_fields)]` dans `unleash-guard-adapter`.
- `x-unleash-guard-contract: unleash.guard.v1.1` : enveloppe structurée étendue (`policy_revision`, `policy_digest`, `capabilities`, `subject`, `isolation_requirements`, `approval_resolution`, `reasons[]`, `audit_ref`, `request_hash`).
- Toute version inconnue ou incohérente entre l'en-tête et `schema_version` renvoie `400 UNSUPPORTED_CONTRACT_VERSION`.

Les `POST` vérifient l'accord entre la version du corps et celle de l'en-tête. Les deux contrats ont des réponses distinctes pour `health` et `evaluate`. Les ressources communes conservent leur schéma v1 et leur domaine HMAC. Sur une route active, les paramètres de requête inattendus, une méthode non prise en charge et les refus HTTP du gateway donnent une erreur structurée. Le contrôle des rôles et du type de contenu précède la lecture des 256 Kio autorisés. Les échecs de négociation TLS interviennent avant HTTP. Une réponse `HEAD` ne contient aucun corps.

### Schémas JSON Draft 2020-12 et vecteurs cryptographiques

Tous les schémas fermés (`additionalProperties: false`) et vecteurs canoniques RFC 8785 JCS + HMAC-SHA256 sont versionnés sous [`schemas/`](../schemas/) :

- [guard-v1-health.schema.json](../schemas/guard-v1-health.schema.json)
- [guard-v1-capabilities.schema.json](../schemas/guard-v1-capabilities.schema.json)
- [guard-v1-evaluate-request.schema.json](../schemas/guard-v1-evaluate-request.schema.json)
- [guard-v1-evaluate-response.schema.json](../schemas/guard-v1-evaluate-response.schema.json)
- [guard-v1-evaluate-v1_1-request.schema.json](../schemas/guard-v1-evaluate-v1_1-request.schema.json)
- [guard-v1-evaluate-v1_1-response.schema.json](../schemas/guard-v1-evaluate-v1_1-response.schema.json)
- [guard-v1-revocation.schema.json](../schemas/guard-v1-revocation.schema.json)
- [guard-v1-policy-summary.schema.json](../schemas/guard-v1-policy-summary.schema.json)
- [guard-v1-audit-reference.schema.json](../schemas/guard-v1-audit-reference.schema.json)
- [guard-v1-error.schema.json](../schemas/guard-v1-error.schema.json)
- [guard-v1-jcs-hmac-vectors.json](../schemas/guard-v1-jcs-hmac-vectors.json)

Les deux côtés utilisent `serde_jcs 0.2.0` pour produire les octets à signer suivant le RFC 8785. Les nombres du protocole qui représentent une révision, un compteur ou un temps doivent rester des entiers exacts entre −(2⁵³−1) et 2⁵³−1. Une réponse historique hors de cet intervalle est refusée, que la signature HMAC soit activée ou non. Une échéance absente est omise du document signé. La forme signée de `deny` diffère ainsi de celle d'un `allow` avec une échéance.

## 3. Transport TLS 1.2+ / TLS 1.3 et mTLS natif

La passerelle `agentsandbox gateway` accepte les drapeaux natifs `tokio-rustls` (sans dépendance OpenSSL système, TLS < 1.2 interdit) :

```bash
agentsandbox gateway \
  --listen 127.0.0.1:8443 \
  --tenants-file /etc/ai-guard/tenants.json \
  --human-sources-manifest /etc/ai-guard/manifest.json \
  --human-control-config-revision 1 \
  --policy /etc/ai-guard/policy.json \
  --guard-v1-config /etc/ai-guard/guard-v1.json \
  --tls-cert /etc/ai-guard/pki/gateway.crt \
  --tls-key /etc/ai-guard/pki/gateway.key \
  --mtls-ca-cert /etc/ai-guard/pki/ca.crt
```

- `--tls-cert` et `--tls-key` activent TLS 1.3 / TLS 1.2 sur le listener public.
- `--mtls-ca-cert` active `WebPkiClientVerifier` obligatoire dès la poignée de main TLS : tout client sans certificat valide signé par cette CA est rejeté au niveau transport.
- Si `mtls_allowed_identities` est défini pour un tenant dans `--guard-v1-config`, la passerelle vérifie que le certificat client présenté correspond par SAN DNS, SAN URI, CN ou empreinte `sha256:<64hex>` ; tout écart renvoie `403 MTLS_IDENTITY_MISMATCH`.

Le listener applique la même échéance à la négociation TLS et à la réception des en-têtes. Un arrêt demandé interrompt aussi une négociation en cours. Les identités DNS et URI restent distinctes lors de la lecture du certificat. Un CN issu d'un RDN multivalué ou encodé en BMPString est décodé avant comparaison avec la configuration du tenant.

### Format de `--guard-v1-config`

```json
{
  "path_prefix": null,
  "default_tenant": {
    "rules": {
      "policy_revision": 12,
      "profile": "strict",
      "allowed_workspace_roots": ["/workspace"],
      "allowed_connectors": ["linear"],
      "denied_connectors": [],
      "allowed_egress_hosts": ["api.github.com"],
      "denied_egress_hosts": [],
      "allowed_model_providers": ["ollama"],
      "model_local_only": false,
      "default_allow_ttl_ms": 60000,
      "default_approval_ttl_ms": 300000,
      "default_server_budget_ms": 1800,
      "jev_max_timeout_ms": 4500,
      "jev_fail_mode": "unavailable",
      "max_requests_per_second": 200,
      "external_admin_url": null
    }
  },
  "tenants": {
    "tenant-a": {
      "hmac_key_file": "/run/secrets/tenant-a-hmac.key",
      "runner_token_file": "/run/secrets/tenant-a-runner.token",
      "viewer_token_file": "/run/secrets/tenant-a-viewer.token",
      "mtls_allowed_identities": ["unleash-tenant-a"],
      "rules": {
        "policy_revision": 12,
        "profile": "strict",
        "allowed_workspace_roots": ["/workspace", "/projects/alpha"]
      }
    }
  }
}
```

Les fichiers secrets référencés (`hmac_key_file`, `runner_token_file`, `viewer_token_file`, ainsi que les `peer_credentials[].token_file` optionnels) sont lus par `control_fs::read_trusted_projected_file` et fusionnés dans le `Redactor` avant ouverture des bases SQLite ; `GatewayState::with_guard_v1` vérifie de manière fail-closed que les `Store` `owned_sources` couvrent l'ensemble de ces secrets. Chaque entrée `peer_credentials` associe un `peer_id` unique, un rôle (`runner` ou `viewer`), un `token_file`, une liste blanche mTLS propre au pair (`mtls_allowed_identities`) et une version de contrat minimale optionnelle (`required_contract_version`, par exemple `"unleash.guard.v1.1"` pour `ovpt-dam`, refusant en `400 UNSUPPORTED_CONTRACT_VERSION` toute rétrogradation explicite en `unleash.guard.v1` ou omission d'en-tête sur les routes opérationnelles). En `unleash.guard.v1.1`, l'objet fermé `subject` de `schemas/guard-v1-evaluate-v1_1-request.schema.json` porte les champs optionnels canoniques `data_workspace_id` (UUID non nul) et `data_workspace_slug` (`^[a-z0-9][a-z0-9-]{0,62}$`) sans jamais relâcher `additionalProperties: false`.

Les règles de chemin comparent des segments POSIX. Une racine et un nom voisin restent distincts. En profil ou isolation stricte, un inventaire de ressources incomplet impose une revue après vérification des refus obligatoires sur les ressources connues. Une adresse IPv6 avec port se note entre crochets. Le classement réseau porte sur le nom ou l'adresse déclarés. La décision sur une ressource ne prouve ni résolution DNS ni connexion effective. Le profil de modèle local accepte la valeur `local_only` d'Unleash et la valeur historique `local`.

## 4. Stockage SQLite, migration et intégrité (`Store::validate_schema`)

AI-Guard utilise le mécanisme natif de **famille de capacités activée par événement genesis** (sans imposer de migration destructive ni casser les formats existants `user_version` 2..=16) :

1. Tant qu'aucune écriture GuardPort v1 n'a eu lieu sur un tenant, son schéma SQLite reste strictement identique (aucune table ajoutée, aucune régression `validate_schema`).
2. Lors de la première évaluation `/v1/evaluate` ou révocation `/v1/revocations` sur un tenant, une unique transaction atomique :
   - ajoute l'événement chaîné `control.guard_v1.genesis` dans `events` (chaîne `agentsandbox:audit:v1\0`),
   - crée les tables `guard_v1_meta`, `guard_v1_evaluations`, `guard_v1_revocations` et les index `guard_v1_evaluations_action`, `guard_v1_revocations_subject`,
   - enregistre l'événement `control.guard_v1.evaluate` ou `control.guard_v1.revocation` dans `events` et sa projection indexée.
3. À chaque ouverture ultérieure (ouverture possédée pour Store15/Store16) et à chaque `GET /v1/audit/{audit_ref}` :
   - `Store::validate_schema` vérifie la liste blanche exacte des tables, index explicites et auto-index SQLite, la concordance `guard_v1_meta.genesis_seq/hash`, et l'égalité exacte du nombre de lignes entre `events` et les projections `guard_v1_*`.
   - `audit::control::validate_projections` rejoue chaque événement `control.guard_v1.*` contre sa projection.
   - `GET /v1/audit/{audit_ref}` exécute `PRAGMA integrity_check` et vérifie l'intégrité complète de la chaîne `prev_hash`/`hash` ; toute altération renvoie `500 AUDIT_INTEGRITY_ERROR` et fait passer `GET /v1/health` à `"status": "unavailable"`.

L'ouverture du Store rejoue les projections. Une lecture réutilise la validation du snapshot courant et la renouvelle après un changement détecté. La consultation du reçu contrôle aussi l'intégrité SQLite et la chaîne. Un Store occupé ou sans autorité de lecture entraîne une indisponibilité. Une incohérence d'audit constatée donne une erreur d'intégrité.

Le contrôle compare les colonnes métier de chaque projection Guard à son événement. Pour une nouvelle évaluation, l'événement engage aussi les octets de la réponse conservée. Les événements antérieurs à cette empreinte permettent de vérifier la décision et son motif principal. La restitution des raisons détaillées utilise les données effectivement vérifiables. La sauvegarde du Store16 inclut les événements historiques et les projections.

Sur un Store16 natif, `audit-retention plan` vérifie l'origine de la base et consulte le catalogue hérité au format 15. Avec un historique de moins de 24 heures, la commande a renvoyé le code de sortie `2` et `nothing_to_reclaim`. La phase `reclaim_segment` de `apply` contrôle le format physique et refuse le format 16. La purge effective de ce format reste hors qualification.

## 5. Budgets de timeout (Unleash vs Jev) et rate limiting

- **Sans Jev LLM distant** : le budget par défaut `evaluate_timeout_ms = 2000` côté Unleash et `default_server_budget_ms = 1800` côté AI-Guard conviennent directement.
- **Avec Jev LLM distant (`--jev-backend typesafe`)** : configurer **`evaluate_timeout_ms = 6000`** côté Unleash et, côté gateway, un budget serveur de `5000 ms` avec `jev_max_timeout_ms <= 4500`. L'adaptateur Unleash au gel `503d7a5c` applique son timeout local et omet l'en-tête de budget. Dans ce cas, le serveur utilise sa configuration et l'échéance de l'action.
- Pour chaque requête `POST /v1/evaluate`, AI-Guard calcule un budget serveur borné par `x-unleash-timeout-ms` (marge de `200 ms`) et par `action_deadline_ms - now_ms - 100 ms`. L'appel Jev reçoit un timeout dynamique `min(jev_max_timeout_ms, remaining_ms - 150 ms)` ; en dessous de `200 ms`, aucun appel Jev n'est lancé (`503 BUDGET_EXHAUSTED` en mode `unavailable`, ou `require_approval` en mode `require_approval`). La dernière vérification de budget précède l'admission au COMMIT SQLite. La durée du fsync, de la sérialisation et du transit reste distincte. Un reçu favorable déjà expiré est consultable dans l'audit et ne peut plus autoriser un nouveau départ.
- **Reprise après coupure TCP** : Unleash peut rejouer avec le même `request_id` ou le même `evaluation_id` (l'idempotence duale renvoie la décision commise sans nouvel appel Jev) ou consulter `GET /v1/audit/eval:<evaluation_id>` / `GET /v1/audit/req:<request_id>`.
- **Backpressure `429`** : tout dépassement de `max_requests_per_second` retourne `429 RATE_LIMITED` avec en-tête obligatoire `Retry-After` entier dans `1..=60` et ne crée jamais de décision `deny`.

Le rapprochement par `req:` couvre à la fois le `request_id` de première écriture et tout `request_id` secondaire admis lors d'un rejeu idempotent par `evaluation_id` ou `revocation_id` (lié de façon durable dans la chaîne d'audit via `control.guard_v1.request_alias`, sans dupliquer l'événement de décision ou de révocation). Après redémarrage, `GET /v1/audit/req:<request_id>`, `eval:` et `rev:` résolvent le même reçu engagé, et toute réutilisation ultérieure d'un `request_id` secondaire sur une autre opération ou un payload divergent échoue en `409 IDEMPOTENCY_CONFLICT`.

Une autorisation de deuxième phase exige un contexte d'action et de politique engagé par la première phase. Une approbation antérieure à cet engagement nécessite une nouvelle évaluation avant un accord. L'acteur indiqué dans la résolution est une déclaration du Runner authentifié. La comparaison d'identité au gateway et le dispatch local unique d'Unleash relèvent de deux contrôles distincts.

## 6. Capacités exposées et limites connues

| Capacité (`GET /v1/capabilities`) | Valeur V1 | Justification / Limite connue |
|---|---|---|
| `supports_revocation` | `true` | Révocations durables SQLite (`agent`, `invocation`, `replay_worker`, `principal`, `role_version`, `skill_version`, `control_plane`, `mission`, `data_workspace`, `tenant`) survivant aux redémarrages. En cas d'indisponibilité temporaire du stockage d'audit durable, la révocation reste activée en mémoire et émet le champ optionnel `"audit": "unavailable"` (couvert par la signature HMAC et borné par `schemas/guard-v1-revocation.schema.json` ; omis au nominal ; `null`, valeur inconnue et propriété supplémentaire refusés). |
| `supports_remote_approval` | `true` | Flux d'approbation en deux phases autoritaire : par défaut (`require_local_human_approval: true`), la phase 2 exige une décision humaine locale `approve` enregistrée via `POST /api/v1/human/approvals/{id}/decide` (profils `approval_v1` et `none_accepted`), vérifiée atomiquement dans SQLite face aux refus concurrents (`deny`), révocations, expirations et consommations à usage unique (`APPROVAL_PENDING_LOCAL_HUMAN`, `APPROVAL_DENIED`, `APPROVAL_ALREADY_CONSUMED`). Chaque réponse `/v1/health`, `/v1/capabilities`, `/v1/policy/summary` et `/v1/evaluate` publie `x-aiguard-approval-authority` (`local_human_required` ou `remote_delegation_opt_in`), `x-aiguard-approval-correlation: previous_evaluation_id` et `x-aiguard-approval-endpoint` lorsque l'accord humain local est requis (`CDX-SYS-008`). Chaque réponse signée et chaque rejeu idempotent émet `x-unleash-guard-key-id` quand `hmac_key_id` est configuré, et toutes les clés de rotation `hmac_previous_keys` sont enregistrées dans le `Redactor` (`CDX-GUARD-019`). Les identifiants (`evaluation_id`, `authorization_evaluation_id`, `previous_evaluation_id`) et `intent_digest` sont bornés à `1..=128` caractères ASCII (`CDX-GUARD-018`). |
| `supports_policy_summary` | `true` | `GET /v1/policy/summary` signé HMAC (avec `x-unleash-guard-key-id`). |
| `supports_audit_reference` | `true` | `GET /v1/audit/{audit_ref}` (`audit:<t>:seq:<n>`, `eval:<uuid>`, `req:<uuid>`, `rev:<uuid>`) avec contrôle d'intégrité SQLite et `x-unleash-guard-key-id`. |
| `supported_obligations` | `[]` | Profil initial `unleash.guard_mapping.none_accepted.v1` : tout `allow` émet `constraints: []`. |
| `supports_suspend_resume` | `true` si `--aifm-config` est actif, sinon `false` | Reflète l'activation effective du Mode 2 AIFM (`POST .../suspend-for-approval` et `.../resume`) sur la passerelle. |
| `supports_execute_authorized_action` | `false` | Exécution déléguée hors périmètre V1 (`ADR-10` : Unleash exécute localement). |
| `supports_remote_policy_write` | `false` | Les politiques restent administrées côté opérateur AI-Guard (lecture seule distante). |
| Stockage MySQL pour `/v1/*` | Non activé en V1 | La façade `/v1/*` requiert un `Store` SQLite par tenant ; un tenant MySQL retourne `503 SERVICE_UNAVAILABLE` (fail-closed). |
| Arbitrage Jev sur `rust-rules` / `local-openai` | `review` conservateur | Pour les 10 classes d'effets GuardPort v1, seul le backend TypeSafe évalue l'état structuré multi-effets ; les backends locaux retournent `review` (`require_approval`) par prudence. |

L'adaptateur Unleash au gel `503d7a5c` implémente la santé et l'évaluation signées. Le `POST` de révocation, la lecture de politique et la lecture d'audit demandent un appel HTTP dédié. Le broker résout localement ses approbations et conserve un cache d'autorisations borné par la durée de validité. Une révocation reçue par le gateway s'applique au prochain appel distant. Les identités disponibles pour la révocation dépendent des champs réellement transmis par l'adaptateur.
