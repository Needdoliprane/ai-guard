# Retour d'intégration Unleash ↔ AI-Guard (`GuardPort v1` / `EXT-GUARD`)

**Date** : 4 décembre 2026  
**Branche de livraison AI-Guard** : `feat/unleash-guard-v1` (base `322eac43608c42666e296f663e7bd14c4dfdc662`)  
**Référence Unleash vérifiée en lecture seule** : mandat `d5ed90abeade0ead80de0af2b4d9ca262c4f837e`, checkout E2E réel `503d7a5ca7fde3afe8e5ad7f19d864d1da03bb7b` (`crates/unleash-guard-adapter`, `crates/unleash-action-broker`)  
**Dépendances externes ajoutées** : **0** (purement Rust sur `Cargo.lock` existant)

---

## Rectificatif du 6 décembre 2026 — Consolidation V1 GA (`SEC-02`, `pin-project-lite 0.2.19`, parité EN/FR)

- `SEC-02` clôturé symétriquement sur Mode 2 (`GatewayState::with_aifm`) et Mode 3 (`GatewayState::with_guard_v1`) : les secrets `--guard-v1-config` et `--aifm-config` sont fusionnés dans `Redactor` **avant** l'ouverture des `Store` `owned_sources` (`src/main.rs`), et l'attachement sur `owned_human.is_some()` échoue fail-closed si un `Store` ne couvre pas ces secrets (`src/api.rs`).
- `Cargo.lock` aligné sur `pin-project-lite 0.2.19` (`0` vulnérabilité, `0` crate yanked dans `cargo audit`), `339` crates liées dans `third_party_notices check --for-release` (`350` dans `Cargo.lock`, incluant `serde_jcs 0.2.0` et `ryu-js 0.2.2`).
- Parité documentaire EN/FR complétée : [docs/unleash-guard-v1.md](../unleash-guard-v1.md) (EN) et [docs/unleash-guard-v1.fr.md](../unleash-guard-v1.fr.md) (FR) corrigent la section 1 de coexistence V1 (`owned_sources`).

## Rectificatif du 4 décembre 2026 pour le gel `110938ea`

Le journal historique ci-dessous désigne le stockage créé par `human-sources initialize-native` comme un Store16. Au gel, cette commande sélectionne `FreshTenantProfile::Store15` dans `src/gateway_config/human_sources.rs`. Le format constaté par `PRAGMA user_version` est 15. Les résultats de cette recette concernent le Store15. Une recette Store16 doit demander explicitement `FreshTenantProfile::Store16` au constructeur de sources possédées, contrôler la version 16 et son événement de genèse sur la base créée, puis démarrer le gateway avec ces sources.

Les nombres de dépendances et de tests des sections suivantes se rapportent à la livraison initiale. La série de remédiation aligne l’encodeur avec `serde_jcs 0.2.0` du client et ajoute sa dépendance transitive `ryu-js 0.2.2` au verrou. Les tests de conformité étendent les huit vecteurs publiés à des nombres dont la représentation décimale diffère entre encodeurs.

## 1. Résumé de l'implémentation livrée

| Domaine | Fichiers créés / modifiés | Résumé |
|---|---|---|
| **Protocole, JCS/HMAC & politique multi-effets** | `src/guard_v1/{mod,jcs,wire,policy}.rs`, `src/lib.rs` | DTO fermés `#[serde(deny_unknown_fields)]` `unleash.guard.v1` (zéro champ extra) + profil négocié `unleash.guard.v1.1`, RFC 8785 JCS pur Rust + HMAC-SHA256 avec séparateurs `\0`, filtre anti-secrets aligné `wire.rs` + `Redactor`, moteur multi-effets couvrant les 10 `EffectsClass` + `local_read` + anti-SSRF + `model_local_only`. |
| **Façade HTTP `/v1/*` & RBAC** | `src/api/guard_v1.rs`, `src/api.rs`, `src/api/human_sources.rs` | Routes `/v1/health`, `/v1/capabilities`, `/v1/evaluate`, `/v1/revocations`, `/v1/revocations/{revocation_id}`, `/v1/policy/summary`, `/v1/audit/{audit_ref}` + préfixe optionnel (`--guard-v1-prefix`). Auth Bearer + contrôle mTLS avant lecture corps, RBAC `Runner` vs `Viewer`, idempotence duale `(tenant_id, request_id)` et `(tenant_id, evaluation_id)` avec `409 IDEMPOTENCY_CONFLICT`, workflow `require_approval` 2 phases, `429 RATE_LIMITED` + `Retry-After: 1..=60`. Fermé `404` par défaut en mode `owned_sources` sans `--guard-v1-config`. |
| **Audit SQLite chaîné & validation** | `src/audit/guard_v1.rs`, `src/audit.rs`, `src/audit/control.rs` | Famille de capacités `control.guard_v1.genesis` compatible `user_version` 2..=16 (y compris Store16 `owned_sources`) : tables `guard_v1_meta`, `guard_v1_evaluations`, `guard_v1_revocations` et index validés dans `Store::validate_schema`, rejoués dans `audit::control`, et revérifiés (`PRAGMA integrity_check` + chaîne `prev_hash`/`hash`) sur `GET /v1/audit/{audit_ref}` (`500 AUDIT_INTEGRITY_ERROR` en cas d'altération). |
| **Transport TLS 1.2+ / 1.3 & mTLS natif** | `src/tls.rs`, `src/http_listener_bounds.rs`, `src/gateway_server.rs`, `src/main.rs` | Flags CLI `--tls-cert`, `--tls-key`, `--mtls-ca-cert`, `--guard-v1-config`, `--guard-v1-prefix`. Terminaison `tokio-rustls` TLS 1.3 / TLS 1.2 + `WebPkiClientVerifier` obligatoire + extraction `PeerClientCert` (SAN DNS/URI, CN, empreinte SHA-256) pour binding tenant (`403 MTLS_IDENTITY_MISMATCH`). |
| **Budget timeout Jev dynamique** | `src/jev/transport.rs`, `src/jev.rs`, `src/jev/backend.rs` | `post_with_timeout` / `evaluate_guard_with_timeout` bornant chaque requête Jev au budget restant dérivé de `x-unleash-timeout-ms` et `action_deadline_ms` (`503 BUDGET_EXHAUSTED` sans `allow` fantôme si budget insuffisant ou expiré). |
| **Schémas JSON & vecteurs canoniques** | `schemas/guard-v1-*.schema.json` (10 fichiers), `schemas/guard-v1-jcs-hmac-vectors.json` | 10 schémas Draft 2020-12 (`additionalProperties: false`) + 8 vecteurs JCS/HMAC-SHA256 déterministes vérifiés par les deux dépôts. |
| **Tests & documentation** | `tests/guard_v1_integration.rs`, `docs/unleash-guard-v1.md`, `docs/api.md`, `docs/engineering/VALIDATION.md` | Suite `AIG-V1-01`..`AIG-V1-13` + vérification schémas/vecteurs + documentation d'exploitation et migration. |

---

## 2. Preuves d'exécution réelles (macOS ARM64, Rust 1.99.1, zéro appel payant)

### 2.1 Qualité statique et tests côté AI-Guard

- `cargo fmt --all -- --check` : **PASS**
- `cargo clippy --locked --offline --all-targets --features mysql-storage -- -D warnings` : **PASS (`0` avertissement)**
- `cargo clippy --locked --offline --all-targets --no-default-features -- -D warnings` : **PASS (`0` avertissement)**
- `cargo test --locked --offline --test guard_v1_integration` : **14 passed, 0 failed (`1,07 s`)** — couvre `AIG-V1-01` à `AIG-V1-13` (y compris TLS 1.3 + mTLS réel + corruption SQLite + Jev lent 3 s borné sous 800 ms + redémarrage complet) + validation des 10 schémas Draft 2020-12 et des 8 vecteurs JCS/HMAC.
- `cargo test --locked --offline --lib -- guard_v1::` : **4 passed, 0 failed** (tri UTF-16 RFC 8785, Unicode supplémentaire, roundtrip/tamper HMAC, anti-SSRF).
- **Non-régression complète** :
  - `aifm_023_integration` : **28 passed, 0 failed**
  - `api_security` : **4 passed, 0 failed**
  - `decision_event_authority` : **3 passed, 0 failed**
  - `decision_idempotence` : **9 passed, 0 failed**
  - `jev_contract` : **3 passed, 0 failed**
  - `release_metadata_verify` : **9 passed, 0 failed**
  - `release_workflow_guard` : **14 passed, 0 failed**
  - `api::human_sources::tests::modern_route_matrix_closes_before_body_extractors_and_store` : **1 passed, 0 failed**

### 2.2 Preuve d'intégration croisée réelle contre Unleash (`HttpGuardAdapter` & `ActionBroker`)

Exécutée depuis un banc temporaire isolé (supprimé après capture, **zéro modification** dans le dépôt Unleash `503d7a5c`) en lançant le vrai binaire `agentsandbox gateway` initialisé par `agentsandbox human-sources initialize-native` (Store16 `owned_sources`, `--tls-cert`, `--tls-key`, `--mtls-ca-cert`, `--guard-v1-config` avec clés de test éphémères non secrètes) :

1. **Parité cryptographique JCS + HMAC-SHA256** : les 3 vecteurs `v1` de [`schemas/guard-v1-jcs-hmac-vectors.json`](../../schemas/guard-v1-jcs-hmac-vectors.json) (`health_v1_healthy`, `evaluate_v1_allow_with_expiry`, `evaluate_v1_deny_omits_expires_at_ms`) ont été vérifiés octet par octet par `unleash_guard_adapter::wire::GuardHealthResponse::verify_hmac` et `GuardEvaluateResponse::verify_hmac` (`serde_jcs 0.2.0`).
2. **`probe_health_wire` & `check_health` sur mTLS réel** : `status=Healthy`, `policy_revision=Some(Revision(12))`, `protocol=unleash.guard.v1`, signature HMAC validée.
3. **`evaluate_action` sur les 10 `EffectsClass`** : 16/16 scénarios (`local_write`, `process_exec`, `terminal_input`, `git_local_write`, `git_remote`, `connector_read`, `connector_write`, `browser_action`, `model_dispatch`, `network_egress`) validés en mTLS + HMAC (`allow` avec `expires_at_ms > now` et `constraints == []`, `deny`, `require_approval`).
4. **`ActionBroker` `GuardRequired` vs `GuardOptional` + arrêt + `429`** :
   - `GuardRequired` : `local_write` autorisé & mis en cache ; `/etc/passwd` refusé `GuardDenied` ; gateway arrêtée → `local_write` refusé fail-closed tandis que `local_read` reste autorisé localement.
   - `GuardOptional` : refus explicite `/etc/passwd` bloqué `GuardDenied` (aucun contournement par fallback).
   - Rafale dépassant `max_requests_per_second: 1` → HTTP `429 RATE_LIMITED` + `Retry-After: 1` traduit en `Err(GuardPortError::Unavailable { .. })` (jamais `Deny`).
5. **Révocation distante durable + redémarrage complet du processus `agentsandbox gateway`** : `POST /v1/revocations` sur `agent:<uuid>` commis dans Store16, processus gateway tué puis relancé sur la même base SQLite → appel `HttpGuardAdapter::evaluate_action` suivant immédiatement refusé `Deny(SUBJECT_REVOKED)`.

---

## 3. Note de migration, exploitation et limites connues

Voir [docs/unleash-guard-v1.md](../unleash-guard-v1.md) pour le guide opérateur complet :

- **SQLite (`Store::validate_schema`)** : aucune migration destructive ni rupture des formats 2..=16 ; la famille de capacités `control.guard_v1.genesis` s'active atomiquement à la première écriture GuardPort v1 du tenant.
- **CLI TLS / mTLS** : `--tls-cert <pem> --tls-key <pem> [--mtls-ca-cert <ca.pem>] --guard-v1-config <json> [--guard-v1-prefix </prefix>]`.
- **Budgets de timeout** : conserver `evaluate_timeout_ms = 2000` côté Unleash sans Jev distant ; relever à `evaluate_timeout_ms = 6000` côté Unleash avec `jev_max_timeout_ms <= 4500` côté AI-Guard lorsque `--jev-backend typesafe` est activé.
- **Capacités annoncées `false` dans `GET /v1/capabilities`** : `supports_suspend_resume`, `supports_execute_authorized_action`, `supports_remote_policy_write` ; `supported_obligations: []` (`unleash.guard_mapping.none_accepted.v1`).
- **Limites explicites** : stockage `/v1/*` limité aux tenants SQLite en V1 (un tenant MySQL répond `503 SERVICE_UNAVAILABLE`) ; l'arbitrage Jev sur les 10 classes d'effets n'est actif qu'avec le backend TypeSafe (les backends locaux `rust-rules`/`local-openai` renvoient prudemment `review` / `require_approval`) ; l'interconnexion sur infrastructure réelle distribuée avec `unleash-daemon` complet reste à qualifier côté programme Unleash lors du goal d'intégration finale.
