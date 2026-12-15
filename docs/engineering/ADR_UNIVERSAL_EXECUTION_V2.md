# ADR — Socle d'exécution universel AI-Guard + Unleash (`worker-missions.v2`)

**Date de décision** : 6 décembre 2026 (décision du mainteneur, arbitrage complet `/grill-me`, 6 branches).  
**Statut** : Gouvernance et contrat d'architecture cible pré-V1 acceptés (`v0.0.1`, aucun tag créé). **Ce document est un contrat d'architecture, pas une preuve de qualification runtime ni une revendication « production-ready ».** Les gates `G05` et `G11` ainsi que les bancs croisés sans mocks restent explicitement ouverts (`BLOCKED` / `NOT_RUN`) jusqu'aux preuves réelles.

## 1. Ancrages de gouvernance multi-dépôts

Les quatre dépôts (`ovpt-aifm`, `ovpt-hector`, `ai-guard`, `Unleash`) demeurent strictement séparés et synchronisés par contrats versionnés. La présente ADR co-ancre dans `ai-guard` la décision du 6 décembre 2026 aux empreintes exactes suivantes :

| Dépôt | Référence / SHA ancré | Documents de référence |
|---|---|---|
| `ovpt-aifm` | `ovpt-aifm@0a2d7c5c2e3a27ddb61e09cd7e02cf1b5084f5b4` | `docs/adr/0011-socle-execution-ai-guard-unleash.md`, `docs/specs/worker-execution-v2.md`, `AIFM-031`, `AIFM-032`, `docs/agents/prompt-ai-guard-execution-v2.md` |
| `ovpt-hector` | `ovpt-hector@b7c015d1a374c9384c84b14ff68029e38408a42e` | `docs/adr/0007-hector-front-b2c-sur-aifm.md` |
| `Unleash` | `Unleash@0c11887f56e8e0aad28d39539d306565909e4da7` | `.claude/architecture/adr/ADR-25-universal-aifm-hector-execution.md`, `.claude/specs/worker-missions-v2.md` |
| `ai-guard` | Ce dépôt (version `v0.0.1`, sans tag) | [DECISIONS.md](DECISIONS.md#6-décembre-2026--socle-dexécution-universel-ai-guard--unleash-aifm-hector-b2cb2b-et-local-pro), [ARCHITECTURE_CONTRACT.md](ARCHITECTURE_CONTRACT.md#socle-dexécution-universel-ai-guard--unleash-décision-du-6-décembre-2026), [AIFM_031_HANDOFF.md](AIFM_031_HANDOFF.md) |

## 2. Finalité et routage adaptatif à deux voies

`ai-guard` et `Unleash` forment le **socle universel d'exécution agentique, de sandboxing, de décision d'actions (`GuardPort v1.1` + Jev) et de contrôle réseau (`Egress Control`)** commun à :

1. **AIFM On-Premise & `Hector On-Premise`** (`edition-aifm-onprem`, cluster client souverain, air-gap / egress fermé) ;
2. **AIFM Cloud & `Hector Cloud B2C`** (`edition-cloud-b2c`, pool multi-tenant strict + instances single-tenant dédiées managées) ;
3. **Compagnon desktop `Hector Local Pro`** (`edition-cloud-b2c`, `HCT-098`..`100`, confinement local sur le poste utilisateur).

Côté `AIFM`, les demandes entrantes sont routées selon deux voies exclusives :

- **Voie rapide directe (zéro Pod `AI-Guard`/`Unleash`, cible `< 2 s`)** : Q&A RAG simple (`POST /engine/v1/ask`), résumés documentaires et Salons/Conseils purement conversationnels sans outil ni code, traités directement par `AIFM C10/C11/C14`.
- **Voie exécution confinée (`AIFM C12 → AI-Guard → Unleash`, contrat `worker-missions.v2`)** : activée dès qu'une mission mobilise `workflow_run` (`unleash.workflow.v1.2`), `automation_replay` (`F019`), `code_diagnostic_j05` (`unleash-process-host`, `AIFM-021`), `web_research` (`unleash-browser` + `connect-permits` egress `AI-Guard`) ou `commit_review` (continuité `AIFM-023`).

## 3. Invariants `AGENTS.md` strictement préservés

Cette décision n'affaiblit aucun invariant de [AGENTS.md](../../AGENTS.md) ni aucun contrat V1 :

1. **Autonomie open-source Mode 1 Standalone (Apache-2.0)** : sans `--aifm-config` ni `--guard-v1-config`, `agentsandbox` conserve intégralement son comportement autonome local-first (`owned_sources` SQLite Store15/16 et MySQL owned 14/15 sans aucun changement DDL, zéro dépendance AIFM/Kubernetes/Unleash). Les familles de routes `/api/v1/installations/*` et `/v1/*` échouent fermé (`404` uniforme opaque sans en-tête `Allow`).
2. **Worker Zero-Secret** : aucune clé API de fournisseur LLM (OpenRouter, BYOM client) ni aucun token OAuth ou secret utilisateur (Gmail, Outlook, Drive, Slack, GitLab, etc.) n'est jamais injecté, monté ou persisté dans un Pod ou worker `Unleash` :
   - Les appels LLM passent exclusivement par le relais mTLS `AIFM C14` décompté dans `C11`.
   - Les lectures documentaires et dépôts d'artefacts transitent par `AIFM C12/C07` (SHA-256, scan, contrôle `C04`).
   - Les effets externes hors `local_read` traversent `Unleash ActionBroker → AI-Guard GuardPort v1.1 (politique + Jev) + Egress Control (connect-permits) → Tool Proxy C15/Hector` (seul détenteur des tokens OAuth externes).
3. **Audit avant effet & zéro Legacy pré-V1** : aucune réintroduction des jetons techniques partagés retirés (`runner`/`viewer` Mode 1), ni de format ou migration Legacy ; les secrets `--aifm-config` et `--guard-v1-config` sont fusionnés dans `Redactor` avant ouverture des stores (`SEC-02`).
4. **Honnêteté de qualification et conservation historique** : les enregistrements et preuves datés (`DECISIONS.md`, `CURRENT_STATE.md`, `VALIDATION.md`, `AIFM_023_HANDOFF_RETURN.md`, `UNLEASH_GUARD_V1_HANDOFF.md`) restent intacts avec leur portée exacte. Aucun composant n'est annoncé « production-ready » ; la version produit demeure `v0.0.1` sans création de tag.

## 4. État constaté du binaire unifié `agentsandbox`

Sur la base intégrée courante de `ai-guard`, le binaire Rust unique `agentsandbox` réunit déjà les briques de contrôle suivantes (co-activables dans le même processus `agentsandbox gateway`, cf. `src/main.rs`) :

| Capacité | Modules présents dans `agentsandbox` | Surface & comportement |
|---|---|---|
| **Mode 1 — Standalone V1** | `src/api/human*.rs`, `src/api/owned_*.rs`, `src/audit/`, `src/broker/` | Défaut sans `--aifm-config` ni `--guard-v1-config` ; `owned_sources` SQLite Store15/16 & MySQL owned 14/15, identité nominative locale/OIDC, dashboard 360°, brokers Docker/Podman rootless. |
| **Mode 2 — Contrôle AIFM** | `src/aifm/`, `src/api/aifm.rs` | Opt-in `--aifm-config <path>` ; 10 routes machine sous `/api/v1/installations/{installation_id}/*`, base compagnon `<state_dir>/aifm_control.sqlite` (zéro DDL sur Store15/16), `LivePolicyHandle` découplé de `--policy`, `mission-admission.v1`, `mission-observation.v1`, cycle de vie Jobs/Pods K8s. |
| **Mode 3 — GuardPort v1 / v1.1** | `src/guard_v1/` (dont `approval.rs`), `src/api/guard_v1.rs`, `src/tls.rs` | Opt-in `--guard-v1-config <path>` + TLS 1.2+/1.3 & mTLS natif (`--tls-cert`, `--tls-key`, `--mtls-ca-cert`) ; 7 routes `/v1/*`, contrat fermé `unleash.guard.v1` et étendu `unleash.guard.v1.1`, JCS RFC 8785 + HMAC-SHA256, `approval_v1` (`context_hash` canonique), budget Jev dynamique. |
| **Egress Control Plane** | `src/api/egress.rs`, `src/api/egress_policy.rs`, `src/control/egress_*.rs` | Routes `/api/v1/egress/{channel-openings,connect-permits,decisions,observations,renewals,events}` et administration `/api/v1/egress/policies/{inspect,replace,revoke}` (décisions durables et audit chaîné par tenant). |
| **Multi-tenancy** | `src/tenancy.rs`, `src/tenant_store.rs` | Périmètre tenant issu exclusivement de l'identité authentifiée, bases SQL et audit isolés par tenant, quotas workers/missions indépendants. |

## 5. Feuille de route en 4 lots (`ai-guard`)

| Lot | Périmètre et livrables cibles | Ticket / référence amont |
|---|---|---|
| **Lot 1 — Unification & remise `AIFM-031`** | Aligner la gouvernance (`ADR`, `DECISIONS`, `ARCHITECTURE_CONTRACT`, `WORK_TRACKING`), livrer la [fiche de remise `AIFM-031`](AIFM_031_HANDOFF.md) (orig. HTTPS privées, démarrage unifié CLI/`Makefile`, matériel `0600`, 5 oracles sans mocks) et publier le SHA `main` fusionné + digest d'image ARM64 pour débloquer le premier banc réel sans mocks (`AIFM C12` + `ai-guard` + `Unleash`). | `AIFM-031` (Priorité #1) |
| **Lot 2 — Boucle `approval_v1 ↔ C15` & Kill-switch réel** | Raccorder `GuardPort v1.1 (approval_v1)` à `AIFM C15` (`require_approval` lié au digest canonique) ; exposer la transition de cycle de vie **`SUSPENDED_FOR_APPROVAL`** assurant la **destruction confirmée du Pod 1** et la libération immédiate des quotas tenant (`HREQ-28`), suivie de l'admission d'un **Pod 2 éphémère** (nouvel `Pod UID` attesté) à la reprise post-approbation ; garantir un **kill-switch réel sur révocation** (`/v1/revocations` et annulation Mode 2 `/cancel`) terminant le Job/Pod actif et fermant immédiatement tout `connect-permit` egress ou évaluation `GuardPort` tardive. | `AIFM-031`, `HREQ-28` |
| **Lot 3 — Cloud multi-tenant, Warm-Pool vierge & Egress `unleash-browser` / `C14`** | Appliquer par construction **`1 Pod éphémère = 1 tentative d'un seul tenant`** (zéro réutilisation inter-tenants, vérification `RuntimeClass` `gVisor`/`Kata`, quotas et audit strictement isolés par tenant) ; supporter un **warm-pool optionnel de Pods vierges** (aucune donnée, aucun secret, aucune identité avant spécialisation à l'admission pour `< 2–3 s`, destruction au terminal) ; qualifier le profil egress pour **`unleash-browser` (`web_research`)** et le relais **`C14`** (accès exclusif à `C12` + destinations `connect-permits` durables, protection anti-SSRF stricte bloquant RFC1918/loopback/métadonnées cloud). | `AIFM-032`, `HREQ-03` |
| **Lot 4 — Confinement local `Hector Local Pro`** | Qualifier un profil de confinement local non interactif invocable par le compagnon desktop **`Hector Local Pro`** (macOS Apple Silicon + Linux) via Docker/Podman rootless ou confinement OS strict (`Seatbelt` / `bubblewrap+seccomp`), garantissant **`allow_external=false`** (blocage de toute sortie vers des API LLM cloud) tout en autorisant uniquement le canal mTLS sortant vers Hector/AIFM et le runtime local `Ollama`/`llama.cpp` configuré. | `AIFM-032`, `HCT-098`..`100` |

## 6. Critères d'acceptation croisés

Les preuves réelles attendues pour qualifier l'intégration croisée (sans mocks, consignées ultérieurement avec empreintes et portée exactes) sont détaillées dans [AIFM_031_HANDOFF.md](AIFM_031_HANDOFF.md#5-les-5-oracles-dacceptation-croisée-sans-mocks-aifm-031--aifm-032).

1. Exécution nominale `worker-missions.v2` via relais `C14` (zéro secret LLM/OAuth dans le Pod) et dépôt d'artefact `C07` ;
2. Verdict `require_approval` (`approval_v1`) → checkpoint `C12` → `SUSPENDED_FOR_APPROVAL` et destruction prouvée du Pod 1 ;
3. Approbation humaine `C15` → création Pod 2 avec nouvel `Pod UID` → exécution au plus une fois via Tool Proxy (`UNKNOWN` réconciliable) ;
4. Refus egress non autorisé et kill-switch réel sur révocation coupant le worker et toute requête tardive ;
5. Non-régression complète du Mode 1 Standalone Apache-2.0.
