# Déploiement `ai-guard` sur Kubernetes Homelab (DEV & QA)

Manifests Kustomize déclaratifs (zéro secret) pour déployer le plan de contrôle `ai-guard` (`gateway`, `dashboard`, `ingress`) dans le namespace `ai-guard` pré-provisionné sur les clusters Talos **DEV** et **QA** :

- **PodSecurity `restricted`** sur 100 % des Pods (`runAsNonRoot: true`, UID `1000:1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`).
- **Stratégie 2 registres `linux/amd64` immuables (zéro `:latest`)** :
  - **DEV (`overlays/dev`)** : registre Harbor LAN **`registry.k8s.home.arpa/dev/ai-guard-control:<tag>`** (TLS strict `homelab-management-ca.crt` sur les nœuds Talos DEV, `Secret/ovtp-registry-pull` déjà attaché au `ServiceAccount/default` du namespace `ai-guard`, rétention auto des 5 derniers tags).
  - **QA (`overlays/qa`)** : registre Docker Hub **PUBLIC** (`is_private: false`) **`docker.io/dolicorp/ai-guard-control:<tag>@sha256:...`** (organisation Docker Hub `orgname=dolicorp`, `full_name=ovpt` ; aucun `imagePullSecret` requis en QA ; compatible `ValidatingAdmissionPolicy qa-immutable-images`).
  - **CI/CD double publication & Supply Chain (`.github/workflows/publish-oci-control.yaml`)** : déclenché automatiquement sur `push` de tags `v*`, `release: [published]` (tag immuable `<tag>`, jamais `:latest`), `push` sur `main` filtré par chemins de build (`images/control.Dockerfile`, `.dockerignore`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `src/**`, `crates/**`, `schema/**`, `front/**`, `policies/**`, `LICENSE`, `NOTICE`, workflow — tag `sha-<12hex>`), ainsi que `workflow_dispatch`. Utilise `docker/setup-buildx-action`, `docker/login-action` et `docker/build-push-action` épinglés par SHA 40 caractères avec cache GHA (`type=gha,scope=ai-guard-control`), compile nativement sur `ubuntu-24.04` (`Linux/x86_64`), exécute un gate CVE fail-closed pré-publication (`docker scout cves --platform linux/amd64 --only-severity critical,high --only-fixed --exit-code` en `DOCKER_CONFIG` isolé lorsque les secrets Hub/Scout sont configurés ; Trivy épinglé fail-closed sinon), publie sur GHCR (`ghcr.io/needdoliprane/ai-guard-control:<tag>`) avec attestations **`--provenance=mode=max --sbom=true`**, vérifie la parité anti-TOCTOU entre le `config.digest` scanné et le manifeste poussé + la présence effective des prédicats in-toto SPDX SBOM (`https://spdx.dev/Document`) et SLSA Provenance (`https://slsa.dev/provenance/*`) liés au digest `linux/amd64`, réplique le même index OCI attesté (`docker buildx imagetools create`) sur `docker.io/dolicorp/ai-guard-control:<tag>` (digest et attestations strictement identiques), vérifie anonymement l'index et le manifeste d'attestation SPDX/SLSA sur Docker Hub public puis exécute la gate Docker Scout bloquante post-push sur la référence épinglée `@sha256:...`.
  - **Secrets GitHub Actions requis pour la publication Docker Hub** :
    - `DOCKERHUB_USERNAME` : `dolicorp` obligatoire lorsque `DOCKERHUB_TOKEN` est un Organization Access Token (`dckr_oat_*`, contrôlé fail-closed par le workflow).
    - `DOCKERHUB_TOKEN` : jeton *Read & Write* scopé sur l'organisation `dolicorp`.
    - Variable optionnelle `vars.DOCKERHUB_NAMESPACE` (défaut : `dolicorp`). Le dépôt `docker.io/dolicorp/ai-guard-control` est **public** (`is_private: false`) : aucun `imagePullSecret` n'est requis sur le cluster Kubernetes QA.
  - **Push local Mac vers Harbor DEV** :
    ```bash
    security find-generic-password -s homelab-harbor-dev-push -a 'robot$dev+mac-push' -w \
      | docker login registry.k8s.home.arpa -u 'robot$dev+mac-push' --password-stdin
    docker buildx build --platform linux/amd64 -f images/control.Dockerfile \
      --provenance=mode=max --sbom=true \
      -t registry.k8s.home.arpa/dev/ai-guard-control:sha-<12hex> --push .
    ```
- **Persistance durable (`PersistentVolumeClaim` `gateway-data`, `ReadWriteOnce`, `2Gi`) + bootstrap strictement idempotent** : `/data` est monté depuis la PVC `gateway-data` (`subPath: private`, `fsGroup: 1000`, `fsGroupChangePolicy: OnRootMismatch`, `strategy: Recreate`), garantissant que les stores SQLite par tenant (chaîne d'audit, révocations GuardPort et approbations consommées) survivent à tout redémarrage/upgrade de Pod. L'initContainer `mkprivate` prépare `/vol/private` en `00700` sans bit `setgid` (`chmod 00700 /vol/private && chmod g-s /vol/private`) sans détruire l'existant, et `setup-prepare` vérifie la présence de `/data/installation/closure/manifest.json` : s'il existe déjà, le bootstrap est sauté (aucun `rm -rf`) ; si `/data/installation` existe dans un état partiel sans manifeste, l'initContainer échoue fail-closed afin d'éviter toute perte de données.
  - **Garde-fou `storageClassName` bloc obligatoire (`control_fs`)** : `src/control_fs.rs` exige un système de fichiers bloc POSIX-ACL (`ext4`, `xfs`, `btrfs`, etc.) et refuse fail-closed NFS (`0x6969`, dont `truenas-nfs-dev` et `truenas-nfs-qa`). Pour empêcher Kubernetes de lier silencieusement la PVC à une `StorageClass` par défaut NFS, `base/gateway-pvc.yaml` et `overlays/{dev,qa}/gateway-pvc-patch.yaml` épinglent explicitement `storageClassName: ai-guard-block-rwo` (`volumeMode: Filesystem`) au lieu de l'omettre : en l'absence d'une `StorageClass` bloc provisionnée ou patchée, la PVC reste en `Pending` au lieu de se monter sur NFS. Avant `kubectl apply`, vérifier la `StorageClass` bloc CSI disponible (`kubectl --context <dev|qa> get storageclass`) et renseigner son nom validé (ex. CSI bloc `ext4`/`xfs`, jamais `truenas-nfs-*`) dans `overlays/{dev,qa}/gateway-pvc-patch.yaml`.
  - **Composant opt-in stockage durable MySQL 8.4 TLS (`components/durable-mysql-storage/`)** : `StatefulSet` MySQL 8.4.4 TLS durci PSS `restricted` + `Service` + `NetworkPolicy` (compatible PVC RWO/NFS lorsque les nœuds ne disposent pas encore d'une `StorageClass` bloc POSIX-ACL pour SQLite). Validé `kubectl --context dev apply --dry-run=server`.
- **OIDC mutualisé (`ovtp-identity-config`)** : `https://sso.{dev,qa}.k8s.home.arpa/realms/ai-guard` (PKCE `S256`, `OidcTransportModeV1::HttpsOnly`, `__Host-aiguard_oidc; Secure`, CA publique `homelab-ca`).
- **Jev Réel** : `JEV_BACKEND=typesafe` (`jev-latest`) avec clé isolée dans le Secret `ai-guard-jev-secret` monté uniquement dans `gateway` à `/run/secrets/jev.key` (`subPath: jev.key`, mode `0444`).
- **Interconnexion Mode 2 AIFM & Mode 3 GuardPort v1.1** : composant Kustomize opt-in `components/interconnect-aifm-guardport/` préparant le `Service` interne `gateway-mtls:8443`, le `Certificate` `homelab-ca` (`ai-guard-mtls-server-tls`) et la `NetworkPolicy` restreinte aux seuls namespaces `ovpt-aifm` et `unleash`. Tant que `--aifm-config` et `--guard-v1-config` ne sont pas activés sur `gateway`, `/v1/*` et `/api/v1/installations/*` restent fermés en `404` opaque sans en-tête `Allow`.
- **Contrôleur Warm-Pool Mode 2 & patch déclaratif Talos gVisor (`components/warm-pool-controller/`, `talos-gvisor-patch/`)** :
  - `components/warm-pool-controller/` déploie le contrôleur cluster-side `agentsandbox kubernetes warm-pool-controller` en PSS `restricted` (Zero-Secret, RBAC minimal, fail-closed sur `RuntimeClass` `gvisor`/`runsc` ou `kata*`). Validé `kubectl --context dev apply --dry-run=server`.
  - `talos-gvisor-patch/` fournit le schéma Talos Image Factory (`siderolabs/gvisor`) et la `RuntimeClass/gvisor` (`handler: runsc`) prêts pour validation explicite du mainteneur (**jamais appliqués automatiquement sur les nœuds Talos DEV/QA sans accord explicite**). Tant que la `RuntimeClass` est absente sur DEV/QA, `warm-pool-controller --check-only` retourne `runtime_class_qualified: false` (exit `1`, fail-closed).

## Validation locale des manifests

```bash
kubectl --context dev kustomize deploy/kubernetes/homelab/overlays/dev >/dev/null
kubectl --context qa  kustomize deploy/kubernetes/homelab/overlays/qa  >/dev/null
kubectl --context qa  apply --dry-run=server -k deploy/kubernetes/homelab/overlays/qa
```

## Séparation DEV / QA

- Aucune donnée ni aucun secret n'est copié entre DEV et QA.
- Créer séparément dans chaque cluster un Secret `ai-guard-jev-secret` (`jev.key`) et un Secret `ai-guard-setup-manifest` (`manifest.json` propre à l'environnement DEV ou QA), puis promouvoir en QA le **même digest `@sha256:...`** qualifié en DEV.
