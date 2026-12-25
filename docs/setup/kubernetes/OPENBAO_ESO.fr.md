# OpenBao + External Secrets Operator (ESO) — `ai-guard`

Ce guide documente l'intégration déclarative OpenBao (`kv-v2` + `pki_int`) et External Secrets
Operator (`external-secrets.io/v1`) pour `ai-guard` sur les piles **Cloud** (`ai-guard`) et
**Airgap** (`ai-guard-airgap`) en **DEV** et **QA** : architecture Option B strictement
namespace-scoped, invariant sacré `Zero-Secret worker`, exclusion `OPUS-176` de `k8s.token`,
rechargement à chaud Rust compatible symlink Kubernetes `..data` (`<= 60 s`) et procédure complète
Phase 1 Staging → Phase 2 Cutover.

Les manifests Kustomize déclaratifs se trouvent sous
[`deploy/k8s/eso/`](../../../deploy/k8s/eso/README.md) (`8` cibles validées).

## 1. Architecture Option B (strictement namespace-scoped, `0` ClusterRole)

`ai-guard` applique l'architecture plateforme **Option B** : chaque frontière de synchronisation de
secrets est strictement isolée par namespace et par pile, avec **zéro RBAC cluster-wide** et
**zéro accès réseau direct à OpenBao depuis les Pods applicatifs ou workers `ai-guard`**.

```text
  OpenBao (ns : ovtp-secrets, TCP 8200 TLS épinglé via ConfigMap/ovtp-identity-config ca.crt)
       ▲
       │ Auth Kubernetes (`auth/kubernetes`, TokenRequest courte durée sur `eso-ai-guard-auth`)
       │   • Cloud  -> rôle `eso-ai-guard-cloud`  -> politique `ovtp-eso-ai-guard-cloud`  (refuse `airgap/*`)
       │   • Airgap -> rôle `eso-ai-guard-airgap` -> politique `ovtp-eso-ai-guard-airgap` (refuse `cloud/*`)
       │
  Conteneurs contrôleurs ESO dédiés (ns : ovtp-secrets : `eso-ai-guard`, `eso-ai-guard-airgap`)
       │ Role/RoleBinding namespace-scoped `external-secrets-namespace` (provisionné par Ops plateforme)
       ▼
  SecretStore/openbao-ai-guard + ExternalSecrets (ns : `ai-guard` ou `ai-guard-airgap`)
       │ Réconcilie les Secrets Kubernetes (`refreshInterval: 15s`)
       ▼
  Pods plan de contrôle ai-guard (`gateway`, Cloud `ai-guard-web-egress`) montés en lecture seule
       ✕ JAMAIS accessible aux Pods gVisor `worker-v2` ni `persistent_workspaces`
```

Invariants d'architecture clés :

- **Zéro `ClusterRole` / `ClusterRoleBinding` / `ClusterSecretStore`** : l'ensemble des objets sous
  [`deploy/k8s/eso/`](../../../deploy/k8s/eso/README.md) est strictement namespace-scoped
  (`ServiceAccount`, `SecretStore`, `ExternalSecret`). Aucun `Role` listant `secrets` ni aucun droit
  cluster n'est déclaré dans `ai-guard` ; le `Role`/`RoleBinding` par namespace
  (`external-secrets-namespace`) est provisionné de manière centralisée par Ops plateforme.
- **`ServiceAccount` d'authentification dédié** : `ServiceAccount/eso-ai-guard-auth`
  (`automountServiceAccountToken: false`) existe dans `ai-guard` et `ai-guard-airgap` uniquement
  pour l'appel `TokenRequest` d'ESO (`serviceAccountRef: { name: eso-ai-guard-auth }`). Aucun Pod
  `ai-guard` ne s'exécute avec `eso-ai-guard-auth`.
- **Épinglage TLS strict** : `SecretStore/openbao-ai-guard` cible exclusivement
  `https://openbao.ovtp-secrets.svc.cluster.local:8200` (`path: secret`, `version: v2`) et épingle
  l'autorité de certification du cluster via
  `caProvider: { type: ConfigMap, name: ovtp-identity-config, key: ca.crt }`.
- **Isolation stricte `dev ≠ qa` et `cloud ≠ airgap`** :
  - Les manifests DEV lisent exclusivement `ovpt/dev/ai-guard/<stack>/*`.
  - Les manifests QA lisent exclusivement `ovpt/qa/ai-guard/<stack>/*`.
  - La politique OpenBao `ovtp-eso-ai-guard-cloud` interdit explicitement `ai-guard/airgap/*` ;
    `ovtp-eso-ai-guard-airgap` interdit explicitement `ai-guard/cloud/*`.

## 2. Inventaire exact des secrets — Cloud (`7`) vs Airgap (`6`)

### 2.1 Pile Cloud (`namespace: ai-guard`, rôle OpenBao `eso-ai-guard-cloud`) — 7 objets `ExternalSecret`

| Secret Kubernetes live | Chemin OpenBao KV v2 (`<env>` = `dev` \| `qa`) | Clés synchronisées (`refreshInterval: 15s`) | Type Secret | Consommateur principal | Politique Phase 2 Étape 3b |
| --- | --- | --- | --- | --- | --- |
| `ai-guard-interconnect-tokens` | `ovpt/<env>/ai-guard/cloud/interconnect` | 9 clés : `aifm-mission-operator.token`, `aifm-policy-admin.token`, `aifm-read.token`, `dam-guardport-runner.token`, `egress-mediator.token`, `guard-v1-hmac.key`, `guard-v1-runner.token`, `guard-v1-viewer.token`, `k8s-ca.crt` *(exclut `k8s.token` — voir §4)* | `Opaque` | `Deployment/gateway` | **CONSERVER `Merge`** *(tant que `k8s.token` n'a pas basculé sur `TokenRequest` projeté)* |
| `ai-guard-aifm-config` | `ovpt/<env>/ai-guard/cloud/aifm-config` | 2 clés : `aifm-config.json`, `aifm-policy.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `ai-guard-guard-v1-config` | `ovpt/<env>/ai-guard/cloud/guard-v1-config` | 1 clé : `guard-v1-config.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `ai-guard-web-egress-config` | `ovpt/<env>/ai-guard/cloud/web-egress` | 2 clés : `egress-mediator.token`, `web-egress-mediator.json` *(Cloud uniquement)* | `Opaque` | `Deployment/ai-guard-web-egress` | `Owner` + `Retain` |
| `dam-guardport-client-auth` | `ovpt/<env>/ai-guard/cloud/dam-guardport` | 2 clés : `dam-guardport-ca.crt`, `dam-guardport-runner.token` | `Opaque` | Pont DAM ↔ GuardPort | `Owner` + `Retain` |
| `unleash-worker-mtls` | `ovpt/<env>/ai-guard/cloud/unleash-worker-mtls` | 3 clés : `ca.crt`, `tls.crt`, `tls.key` *(bundle mTLS worker OPUS-004)* | `Opaque` | Workspaces Unleash éphémères / persistants (certificat client lecture seule) | `Owner` + `Retain` |
| `ai-guard-jev-secret` | `ovpt/<env>/ai-guard/cloud/jev` | 1 clé : `jev.key` *(Cloud uniquement)* | `Opaque` | `Deployment/gateway` (`JEV_API_KEY_FILE`) | `Owner` + `Retain` |

### 2.2 Pile Airgap (`namespace: ai-guard-airgap`, rôle OpenBao `eso-ai-guard-airgap`) — 6 objets `ExternalSecret`

Invariant Airgap strict : **ZÉRO** `ai-guard-web-egress-config`, **ZÉRO** `ai-guard-jev-secret`,
**ZÉRO** `egress-mediator.token` et **ZÉRO** clé LLM Cloud n'existent dans les manifests
`ai-guard-airgap` ni dans le KV OpenBao `ovpt/<env>/ai-guard/airgap/*`.

| Secret Kubernetes live | Chemin OpenBao KV v2 (`<env>` = `dev` \| `qa`) | Clés synchronisées (`refreshInterval: 15s`) | Type Secret | Consommateur principal | Politique Phase 2 Étape 3b |
| --- | --- | --- | --- | --- | --- |
| `ai-guard-interconnect-tokens` | `ovpt/<env>/ai-guard/airgap/interconnect` | 8 clés : `aifm-mission-operator.token`, `aifm-policy-admin.token`, `aifm-read.token`, `dam-guardport-runner.token`, `guard-v1-hmac.key`, `guard-v1-runner.token`, `guard-v1-viewer.token`, `k8s-ca.crt` *(exclut `k8s.token` ; **0** `egress-mediator.token`)* | `Opaque` | `Deployment/gateway` | **CONSERVER `Merge`** *(tant que `k8s.token` n'a pas basculé sur `TokenRequest` projeté)* |
| `ai-guard-aifm-config` | `ovpt/<env>/ai-guard/airgap/aifm-config` | 2 clés : `aifm-config.json`, `aifm-policy.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `ai-guard-guard-v1-config` | `ovpt/<env>/ai-guard/airgap/guard-v1-config` | 1 clé : `guard-v1-config.json` | `Opaque` | `Deployment/gateway` | `Owner` + `Retain` |
| `dam-guardport-client-auth` | `ovpt/<env>/ai-guard/airgap/dam-guardport` | 2 clés : `dam-guardport-ca.crt`, `dam-guardport-runner.token` | `Opaque` | Pont DAM ↔ GuardPort | `Owner` + `Retain` |
| `unleash-worker-mtls` | `ovpt/<env>/ai-guard/airgap/unleash-worker-mtls` | 3 clés : `ca.crt`, `tls.crt`, `tls.key` *(bundle mTLS worker OPUS-004)* | `Opaque` | Workspaces Unleash éphémères / persistants (certificat client lecture seule) | `Owner` + `Retain` |
| `ovtp-local-llm-client-tls` | `ovpt/<env>/ai-guard/airgap/local-llm-tls` | 3 clés : `ca.crt`, `tls.crt`, `tls.key` *(bundle mTLS client local-llm Airgap)* | `kubernetes.io/tls` | `Deployment/gateway` (`JEV_*` / `AI_GUARD_AI_ASSISTANT_*`) | `Owner` + `Retain` *(conserver `template.type: kubernetes.io/tls`)* |

### 2.3 Objets volontairement exclus (jamais synchronisés par ESO)

- **Secrets dynamiques par workspace (`aig-pw-*-hmac`)** : générés et renouvelés dynamiquement par
  `ai-guard` pour chaque session d'atelier persistant.
- **`k8s.token` dans `ai-guard-interconnect-tokens` (`OPUS-176`)** : jeton Kubernetes `TokenRequest`
  éphémère 24 h (voir §4).
- **Bootstrap d'installation `ai-guard-setup-manifest`** : manifest d'initialisation unique lu par
  `setup-prepare` lors de la création de `/data/installation`.

## 3. Invariant sacré `Zero-Secret worker`

Les charges confinées sous gVisor (`worker-v2` éphémères Mode 2 et ateliers persistants
`persistent_workspaces` avec `runtimeClassName: gvisor`) ne doivent **JAMAIS** obtenir d'accès à
OpenBao ni d'identité ESO :

- **Zéro egress vers `ovtp-secrets:8200`** :
  - Les politiques Mode 2 dans
    [`components/aifm-worker-v2-egress/networkpolicies.yaml`](../../../deploy/kubernetes/homelab/components/aifm-worker-v2-egress/networkpolicies.yaml)
    cantonnent strictement les Pods `worker-v2` vers `ovpt-aifm/c12-orchestrator:8446`,
    `kube-dns:53` et (en mode Cloud `c12-and-web-permits` uniquement) `ai-guard-web-egress:3128`.
  - Les politiques d'ateliers persistants dans
    [`components/persistent-unleash-workspaces/networkpolicy.yaml`](../../../deploy/kubernetes/homelab/components/persistent-unleash-workspaces/networkpolicy.yaml)
    cantonnent strictement `persistent-unleash-workspace` vers `gateway:8443`,
    `ovpt-aifm/engine-v1:8447` et `kube-dns:53`.
  - **Aucune `NetworkPolicy` sous `deploy/k8s/eso/`** n'ouvre `ovtp-secrets:8200` aux Pods `ai-guard`
    (ni aux workers ni à `gateway`), car le trafic OpenBao reste confiné dans `ovtp-secrets` entre
    `external-secrets` et `openbao`.
- **Zéro ServiceAccount `eso-*` sur les workers** : `ServiceAccount/eso-ai-guard-auth` impose
  `automountServiceAccountToken: false` et n'est référencé que par `SecretStore/openbao-ai-guard`.
  Aucun worker ne reçoit de rôle Kubernetes OpenBao, de jeton Vault ni de RBAC de lecture `secrets`.

## 4. Exclusion `OPUS-176` de `k8s.token`

`Secret/ai-guard-interconnect-tokens` contient actuellement `k8s.token`, un jeton Bearer Kubernetes
`TokenRequest` éphémère de 24 h (`OPUS-176`) utilisé par `gateway` pour piloter les Pods sandbox.
Stocker un jeton API Kubernetes éphémère 24 h dans un KV statique dégraderait son cycle de vie et
provoquerait des expirations silencieuses.

En conséquence :

1. Le KV OpenBao `ovpt/<env>/ai-guard/cloud/interconnect` stocke **9 clés** (hors `k8s.token`), et
   `ovpt/<env>/ai-guard/airgap/interconnect` stocke **8 clés** (hors `k8s.token`, et sans
   `egress-mediator.token`).
2. Lors de la bascule Phase 2 (**Étape 3a** comme **Étape 3b**),
   `ExternalSecret/ai-guard-interconnect-tokens` **DOIT conserver `creationPolicy: Merge`** (avec
   `deletionPolicy: Retain`). Passer à `creationPolicy: Owner` tant que `k8s.token` réside dans
   `Secret/ai-guard-interconnect-tokens` provoquerait la suppression de `k8s.token` par ESO dès la
   réconciliation suivante.
3. Le passage de `ai-guard-interconnect-tokens` en `creationPolicy: Owner` n'est autorisé
   **qu'après** la bascule de `k8s.token` vers un volume projeté natif `ServiceAccountToken`.

## 5. Rechargement à chaud Rust compatible symlink K8s `..data` (`<= 60 s`)

### 5.1 Pourquoi les montages historiques bloquaient la rotation sans redémarrage

Jusqu'ici, les manifests `ai-guard` montaient les clés de Secrets soit via `subPath` (dans
[`base/gateway.yaml`](../../../deploy/kubernetes/homelab/base/gateway.yaml),
[`components/interconnect-aifm-guardport/gateway-mtls-patch.yaml`](../../../deploy/kubernetes/homelab/components/interconnect-aifm-guardport/gateway-mtls-patch.yaml)
et
[`components/airgap-local-llm/gateway-airgap-patch.yaml`](../../../deploy/kubernetes/homelab/components/airgap-local-llm/gateway-airgap-patch.yaml)),
soit via des copies uniques en `initContainer` (`interconnect-prepare` vers
`/data/interconnect-secrets/`, et `stage-private` dans
[`components/web-egress-mediator/deployment.yaml`](../../../deploy/kubernetes/homelab/components/web-egress-mediator/deployment.yaml)
vers `emptyDir/mediator-private`).

Kubernetes **ne met jamais à jour en place les montages `subPath`**, et les `initContainers` ne
s'exécutent qu'au démarrage du Pod : toute rotation dans OpenBao imposait donc un redémarrage.

### 5.2 Montages répertoire atomiques (`..data`) et rechargement à chaud Rust

Lorsqu'un Secret est monté comme **répertoire en lecture seule** (sans `subPath`), kubelet projette
chaque clé via un lien symbolique atomique vers un répertoire horodaté :

```text
/run/interconnect-tokens/aifm-read.token -> ..data/aifm-read.token
/run/interconnect-tokens/..data          -> ..2026_12_25_18_30_00.123456789/
```

Dès qu'ESO met à jour le `Secret` Kubernetes, kubelet écrit le nouveau répertoire instantané et
bascule atomiquement le symlink `..data`. La couche Rust de rechargement à chaud d'`ai-guard`
([`src/secret_reload.rs`](../../../src/secret_reload.rs), `SecretFilePolicy`) valide strictement
les projections `AtomicWriter` `..data` de kubelet (`<mount>/<name> -> ..data/<name>`, cible
mono-composant `..data -> ..[0-9A-Za-z._-]+`, `nlink == 1`, propriétaire `root` ou UID effectif,
permissions non-inscriptibles `0400`/`0440`/`0600`/`0640`, rejet fail-closed des fichiers `0644`,
hardlinks, symlinks arbitraires ou payloads vides/corrompus tout en préservant atomiquement le
dernier instantané valide via `ArcSwap` avec `Debug` masqué et effacement mémoire `Zeroizing`),
autorisant une **rotation à chaud sans redémarrage (`<= 60 s`)** pour :

| Famille de secrets | Secret & clé(s) | Chemin runtime (Phase 2 hot-reload) | Consommateur |
| --- | --- | --- | --- |
| **Jetons Bearer AIFM** | `ai-guard-interconnect-tokens` : `aifm-read.token`, `aifm-policy-admin.token`, `aifm-mission-operator.token` | `/run/interconnect-tokens/*.token` | `gateway` (auth AIFM Mode 2) |
| **Bearer & clé HMAC GuardPort** | `ai-guard-interconnect-tokens` : `guard-v1-runner.token`, `guard-v1-viewer.token`, `dam-guardport-runner.token`, `guard-v1-hmac.key` | `/run/interconnect-tokens/*` | `gateway` (GuardPort v1.1 Mode 3) |
| **Clé API JEV (Cloud uniquement)** | `ai-guard-jev-secret` : `jev.key` | `/run/secrets/jev.key` *(montage répertoire sur `/run/secrets`)* | `gateway` (`JEV_API_KEY_FILE`) |
| **Jeton Web Egress Mediator (Cloud uniquement)** | `ai-guard-interconnect-tokens` & `ai-guard-web-egress-config` : `egress-mediator.token` | `/run/interconnect-tokens/egress-mediator.token` (`gateway`) · `/run/mediator/egress-mediator.token` (`ai-guard-web-egress`) | `gateway` & `ai-guard-web-egress` |

Budget de latence de rotation bout-en-bout (`<= 60 s`, **0 redémarrage de Pod**) :
1. L'opérateur met à jour le secret dans OpenBao KV v2.
2. ESO récupère la nouvelle version sous `refreshInterval: 15s` et met à jour le `Secret` Kubernetes.
3. Kubelet synchronise le répertoire projeté et bascule atomiquement `..data` (généralement `10–30 s`).
4. `ai-guard` détecte la nouvelle cible `..data` / révision et recharge le secret en mémoire.

Des patches Strategic Merge prêts-à-appliquer en Phase 2 (supprimant `subPath` et les copies
statiques) accompagnent chaque overlay cutover :
- Cloud : [`deploy/k8s/eso/cutover/dev/cloud/gateway-hotreload-patch.yaml`](../../../deploy/k8s/eso/cutover/dev/cloud/gateway-hotreload-patch.yaml),
  [`deploy/k8s/eso/cutover/dev/cloud/web-egress-hotreload-patch.yaml`](../../../deploy/k8s/eso/cutover/dev/cloud/web-egress-hotreload-patch.yaml)
  (et équivalents QA sous `deploy/k8s/eso/cutover/qa/cloud/`).
- Airgap : [`deploy/k8s/eso/cutover/dev/airgap/gateway-hotreload-patch.yaml`](../../../deploy/k8s/eso/cutover/dev/airgap/gateway-hotreload-patch.yaml)
  (et équivalent QA sous `deploy/k8s/eso/cutover/qa/airgap/`).

## 6. Procédure de déploiement : Phase 1 Staging → Phase 2 Cutover (`Merge` → `Owner`)

### Phase 1 — Miroir Staging additif (`0` impact live, `0` redémarrage)

1. Valider les 4 cibles Kustomize Staging via `--dry-run=server` :
   ```sh
   source ~/homelab-k8s/env.sh
   for stack in cloud airgap; do
     kubectl --context dev apply --dry-run=server -k "deploy/k8s/eso/staging/dev/${stack}"
     kubectl --context qa  apply --dry-run=server -k "deploy/k8s/eso/staging/qa/${stack}"
   done
   ```
2. Appliquer `deploy/k8s/eso/staging/<env>/<stack>` (ne réconcilie que les Secrets isolés
   `*-eso-staging` avec `creationPolicy: Owner`, `deletionPolicy: Retain`, label
   `ovtp.io/openbao-stage: phase1-staging-mirror`).
3. Vérifier `SecretStore/openbao-ai-guard` `Ready=True` et chaque `ExternalSecret` `*-eso-staging`
   (`7/7` Cloud, `6/6` Airgap) `Ready=True` (`SecretSynced`) avec parité SHA-256 à 100 % clé par
   clé face aux Secrets live (rapports de conformité `m189-p1-v2-dev.json` et `m189-p1-v2-qa.json`).

### Phase 2 — Bascule live Cutover (uniquement après GO explicite ; `DEV` avant `QA`)

1. **Contrôle préalable `--dry-run=server`** sur la cible cutover :
   ```sh
   source ~/homelab-k8s/env.sh
   kubectl --context dev apply --dry-run=server -k deploy/k8s/eso/cutover/dev/cloud
   kubectl --context dev apply --dry-run=server -k deploy/k8s/eso/cutover/dev/airgap
   ```
2. **Étape 3a — Adoption sans coupure (`creationPolicy: Merge`, `deletionPolicy: Retain`)** :
   - Appliquer `deploy/k8s/eso/cutover/<env>/<stack>` (label `ovtp.io/openbao-stage: phase2-cutover-ready`).
   - Vérifier que tous les `ExternalSecret` live passent `Ready=True` (`SecretSynced`).
   - Confirmer que `Secret/ai-guard-interconnect-tokens` conserve `k8s.token` (`OPUS-176`) et que
     `Secret/ovtp-local-llm-client-tls` en Airgap préserve son type immuable `kubernetes.io/tls`.
3. **Étape 3b — Prise de propriété (`Merge` → `Owner`, conserver `deletionPolicy: Retain`)** :
   - Basculer UNIQUEMENT les Secrets autonomes (`6` en Cloud, `5` en Airgap, en conservant
     `target.template.type: kubernetes.io/tls` sur `ovtp-local-llm-client-tls` Airgap) de
     `creationPolicy: Merge` vers `creationPolicy: Owner`.
   - **CONSERVER `ai-guard-interconnect-tokens` en `creationPolicy: Merge`** tant que `k8s.token`
     `OPUS-176` n'a pas migré vers un volume projeté natif `ServiceAccountToken`.
4. **Activation des montages répertoire `..data` hot-reload** (une fois les Pods `ai-guard` sur
   l'image compatible `..data` et les chemins de `aifm-config.json` / `guard-v1-config.json` pointés
   vers `/run/interconnect-tokens/*`) :
   - Valider puis appliquer `gateway-hotreload-patch.yaml` (et `web-egress-hotreload-patch.yaml` en
     Cloud), puis vérifier qu'une rotation réelle de jeton se propage en `<= 60 s` sans redémarrage.
5. **Nettoyage** : une fois la Phase 2 validée de bout en bout (interconnexion + tests LLM Airgap),
   supprimer les `ExternalSecret` Phase 1 `*-eso-staging` et leurs Secrets miroirs `*-eso-staging`.

## 7. Rôle PKI mTLS courte durée (`pki_int/roles/ai-guard-mtls`, TTL 24 h)

Le moteur PKI intermédiaire d'OpenBao (`pki_int`) dispose déjà du rôle dédié
`pki_int/roles/ai-guard-mtls` configuré sur DEV et QA :

| Paramètre | Valeur configurée |
| --- | --- |
| Chemin du rôle | `pki_int/roles/ai-guard-mtls` |
| Algorithme de clé | ECDSA P-256 (`key_type: ec`, `key_bits: 256`) |
| Durée de vie | `ttl: 24h`, `max_ttl: 24h` |
| Domaines autorisés | `ai-guard.svc.cluster.local`, `ai-guard-airgap.svc.cluster.local` (`allow_subdomains: true`, `allow_bare_domains: false`) |
| Usages autorisés | `server_flag: true`, `client_flag: true`, `require_cn: true` |

En Phase 2+, ce rôle PKI 24 h permet l'émission et le renouvellement automatiques des certificats
courte durée (via un `Issuer` Vault/OpenBao `cert-manager` ou l'intégration PKI ESO) pour
`gateway-mtls:8443` (`ai-guard-mtls-server-tls`) et `unleash-worker-mtls`, en remplaçant les
certificats longue durée tout en préservant l'invariant `Zero-Secret worker` (les workers ne
s'authentifient jamais directement auprès de la PKI OpenBao).

---

English version: [OPENBAO_ESO.md](OPENBAO_ESO.md) ·
Manifests ESO : [deploy/k8s/eso/README.md](../../../deploy/k8s/eso/README.md) ·
Guide HA : [HA.fr.md](HA.fr.md) ·
Guide Kubernetes : [README.fr.md](README.fr.md) ·
Déploiement Homelab : [deploy/kubernetes/homelab/README.md](../../../deploy/kubernetes/homelab/README.md).
