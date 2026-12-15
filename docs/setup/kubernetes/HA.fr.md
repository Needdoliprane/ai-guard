# Haute Disponibilité Interne Kubernetes (HA) — `ai-guard`

Ce guide définit l'architecture de Haute Disponibilité (HA) interne Kubernetes d'`ai-guard`
(survie au crash applicatif, à l'OOMKill, au rolling update, à l'éviction et à la perte d'un
nœud worker QA). Il distingue strictement les niveaux **actif-actif stateless**, **coordinateur
actif-passif par Lease** et **reprise à chaud mono-écrivain**, sans aucune promesse non prouvée.

## 1. Matrice HA par composant (QA & Production)

| Composant | Niveau | Profil QA (`overlays/qa`) | Profil DEV (`overlays/dev`) | Bascule / Reprise |
|---|---|---|---|---|
| `dashboard` | `HA-Stateless` | `replicas: 2`, `topologySpreadConstraints` (`maxSkew: 1`, `DoNotSchedule`), `PodDisruptionBudget` (`minAvailable: 1`), `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`), `preStop: sleep 5`, arrêt gracieux `SIGTERM`, `terminationGracePeriodSeconds: 30` | `replicas: 1` (économie RAM) | **0 erreur 5xx / 0 coupure** sur perte d'un Pod |
| `ingress` | `HA-Stateless` | `replicas: 2`, `topologySpreadConstraints` (`maxSkew: 1`, `DoNotSchedule`), `PodDisruptionBudget` (`minAvailable: 1`), `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`), `preStop: sleep 5`, arrêt gracieux `SIGTERM`, `terminationGracePeriodSeconds: 30`, `.pool_max_idle_per_host(0)` | `replicas: 1` | **0 erreur 5xx / 0 coupure** sur perte d'un Pod |
| `warm-pool-controller` | `HA-Coordinator` | `replicas: 2` actif-passif via `Lease` Kubernetes natif (`coordination.k8s.io/v1` `ai-guard-warm-pool-leader`, `leaseDurationSeconds: 15`, `renew: 5s`), `PDB` (`minAvailable: 1`), `topologySpreadConstraints`, `preStop: sleep 5`, `readinessProbe` (`/tmp/warm-pool-controller.ready`), libération gracieuse sur `SIGTERM` | Composant opt-in | Bascule leader **< 15 s** (~2 s sur `SIGTERM`), **0 double création de Pod vierge** |
| `gateway` (SQLite RWO par défaut) | `HA-Warm-Recovery` | `replicas: 1`, `strategy: Recreate`, PVC RWO, audit SQLite chaîné durable (exemption explicite `HA-Warm-Recovery` dans `verify-k8s-ha.py`) | `replicas: 1`, `Recreate` | **0 perte d'audit**, coupure ~10–15 s au redémarrage |
| `gateway` (MySQL 8.4 TLS + `ha-gateway-mysql`) | `HA-Warm-Recovery` (1 schéma) / `HA-Active` partitionné (schémas disjoints) | Composants opt-in [`components/durable-mysql-storage`](../../../deploy/kubernetes/homelab/components/durable-mysql-storage/kustomization.yaml) + [`components/ha-gateway-mysql`](../../../deploy/kubernetes/homelab/components/ha-gateway-mysql/README.md) (`replicas: 1`, `strategy: Recreate`, `startupProbe`, `preStop`, `emptyDir` sans attachement RWO ni PDB mono-réplica) | Composant opt-in | Reprise à chaud rapide (~3–5 s) ; voir §3 ci-dessous |

## 2. Élection de leader actif-passif `warm-pool-controller` (`Lease`)

`agentsandbox kubernetes warm-pool-controller` implémente l'élection de leader native sur
`coordination.k8s.io/v1` `Lease` :

```text
--watch
--lease-name ai-guard-warm-pool-leader
--lease-holder "$(POD_NAME)"
--lease-duration-secs 15
--lease-renew-secs 5
--ready-file /tmp/warm-pool-controller.ready
```

- **Concurrence optimiste (CAS)** : `GET` → `404` `POST` ou `200` `PUT` avec
  `metadata.resourceVersion` exact ; un `409 Conflict` renvoie en veille (`standby`) fail-closed
  afin que deux réplicas ne réconcilient jamais simultanément le même namespace.
- **Disponibilité du standby** : le réplica passif met à jour `--ready-file` à chaque sondage
  sain sans créer ni supprimer de Pod, avec une cadence de sondage `min(2s, lease_renew_secs)`.
- **Arrêt gracieux `SIGTERM`** : le leader libère `spec.holderIdentity` via CAS et supprime
  `--ready-file` afin que le standby reprenne la main dès le sondage suivant (~2 s). En cas
  de crash brutal (`SIGKILL` ou perte de nœud), le Lease expire en **≤ 15 s**.

- **Contrôle monotone du bail avant chaque mutation de Pod (`ASTRA-121`)** : les échéances
  d'expiration et de renouvellement sont calculées à partir de l'horloge monotone relevée **avant**
  chaque requête sur le `Lease`. La boucle sans état local comme les callbacks de la variante
  durable `--state-dir` revérifient l'autorité du namespace, l'absence de demande d'arrêt et la
  validité monotone du bail immédiatement avant chaque `POST` ou `DELETE` de Pod, renouvellent
  proactivement pendant les cycles longs et basculent en veille (`standby`) dès qu'une
  expiration, un `409 Conflict` ou un changement de transition survient. *Limite honnête* : le
  contrôle local ne rend pas atomiques la lecture du `Lease` et l'écriture distante du Pod côté
  API Kubernetes ; une création en vol dont la réponse est perdue retourne `EffectUncertain` et
  suspend toute mutation supplémentaire jusqu'à réconciliation de l'inventaire sous un bail valide.
- **Réconciliation d'occupation durable `--state-dir` (`ASTRA-125`)** : lorsque `--state-dir` est
  activé, chaque cycle observe les UID réels des Pods warm-pool dans le namespace (fail-closed
  sur liste partielle `metadata.continue` ou doublon d'UID), les déduplique avec les allocations
  SQLite actives ou en attente et plafonne le réapprovisionnement par
  `max_ready.saturating_sub(occupied)` sans réadmettre aveuglément un Pod antérieur dans la file
  vierge.

Le contrôleur efface le marqueur au démarrage. Les deux sondes exigent un marqueur actualisé dans les 120 dernières secondes. Les observations du bail maintiennent les réplicas passifs prêts. Les étapes de réconciliation vérifiées actualisent le marqueur pendant les cycles longs.

## 3. Modes de stockage `gateway` & Frontière honnête mono-propriétaire

### Mode A — Profil léger SQLite RWO (`HA-Warm-Recovery`, défaut Homelab QA)

- `replicas: 1`, `strategy: Recreate`, PVC RWO (`gateway-data`).
- Garantit la persistance intégrale de la chaîne d'audit SHA-256 sans perte ; la coupure au
  redémarrage correspond au ré-attachement du PVC et au démarrage (~10–15 s).

### Mode B — Stockage durable MySQL 8.4 TLS (`components/durable-mysql-storage` + `components/ha-gateway-mysql`)

- Remplace le PVC RWO SQLite par MySQL 8.4 TLS (`emptyDir` sur `gateway`, suppression du
  délai de détachement/ré-attachement RWO).
- **Invariant d'architecture (`src/mysql_storage/owned_origin.rs`)** : chaque schéma tenant
  MySQL possédé prend un verrou exclusif (`SELECT GET_LOCK(sha256(server_uuid, schema), 0)`)
  garantissant l'unicité d'écriture de la chaîne d'audit `ai_guard_audit_state`. De plus,
  `HumanAccessState::contexts`, les slots volatils `OidcGateway`, le store compagnon Mode 2
  `aifm_control.sqlite` (`workspace_starts`, `workspace_ui_revocations`) et le spool Mode 3
  `guard_v1_revocation_debt.sqlite` / `KillSwitchCoordinator` restent locaux au processus.
- **Conséquence d'exploitation** :
  - Ne **pas** démarrer deux Pods `gateway` actifs sur le **même** schéma tenant MySQL (le
    second échoue fail-closed avec `"MySQL owned audit target is already held"`).
  - En déploiement **mono-tenant** sur MySQL, utiliser `replicas: 1` (`strategy: Recreate`)
    pour une reprise rapide (~3–5 s sans RWO) adossée à un MySQL HA.
  - En déploiement **multi-tenant**, partitionner des ensembles disjoints de tenants sur des
    Déploiements `gateway` distincts derrière les façades stateless HA `ingress` et `dashboard`
    (`replicas: 2`).
- **Plafonds de débit et d'équité par réplica (`OPUS-164`)** : les plafonds d'équité/concurrence
  d'`ingress` (`StreamFairness`, `MAX_CONCURRENT`, `MAX_UPLOADS*`, `MAX_SSE_EXCHANGES`,
  `MAX_STREAMS_PER_KEY`) et le limiteur L7 de `gateway` (`l7_rate_limit_middleware`) sont locaux
  en mémoire par Pod. Avec `replicas: N` (ex. `replicas: 2` sur `ingress` QA), le plafond agrégé
  effectif est `limite × N` (aucun compteur partagé externe n'est requis).

## 4. Commandes de qualification

- Audit déclaratif & live QA (`0 GAP` requis sur `ai-guard`) :
  ```bash
  python3 -B /Volumes/personal_folder/ovtp-ops/scripts/verify-k8s-ha.py --audit-only --env qa
  ```
- Test de panne contrôlée (`--pod-kill`) sous rafale HTTPS continue (`0` erreur 5xx, `0` erreur de connexion) :
  ```bash
  python3 -B /Volumes/personal_folder/ovtp-ops/scripts/verify-k8s-ha.py --pod-kill --env qa --target ai-guard
  ```
- Preuves automatisées Rust :
  - `cargo test --test kubernetes_cli warm_pool_lease_election_prevents_split_brain_and_fails_over_on_leader_loss`
  - `cargo test --test homelab_manifests_guard mandate_23_ha_manifests_enforce_qa_stateless_warmpool_lease_and_mysql_profile`

English version: [HA.md](HA.md). Guide Kubernetes : [README.fr.md](README.fr.md) ·
Déploiement Homelab : [deploy/kubernetes/homelab/README.md](../../../deploy/kubernetes/homelab/README.md).
