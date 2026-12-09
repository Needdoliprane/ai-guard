# Déploiement `ai-guard` sur Kubernetes Homelab (DEV & QA)

Manifests Kustomize déclaratifs (zéro secret) pour déployer le plan de contrôle `ai-guard` (`gateway`, `dashboard`, `ingress`) dans le namespace `ai-guard` pré-provisionné sur les clusters Talos **DEV** et **QA** :

- **PodSecurity `restricted`** sur 100 % des Pods (`runAsNonRoot: true`, UID `1000:1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`).
- **Images immuables `linux/amd64`** (`ghcr.io/needdoliprane/ai-guard-control@sha256:...`, zéro `:latest`, compatible `ValidatingAdmissionPolicy qa-immutable-images`). Mettre à jour le digest épinglé dans `overlays/{dev,qa}/kustomization.yaml` lors de la promotion d'une nouvelle image certifiée.
- **Persistance durable (`PersistentVolumeClaim` `gateway-data`, `ReadWriteOnce`, `2Gi`) + bootstrap strictement idempotent** : `/data` est monté depuis la PVC `gateway-data` (`subPath: private`, `fsGroup: 1000`, `strategy: Recreate`), garantissant que les stores SQLite par tenant (chaîne d'audit, révocations GuardPort et approbations consommées) survivent à tout redémarrage/upgrade de Pod. L'initContainer `mkprivate` prépare `/vol/private` en `0700` sans détruire l'existant, et `setup-prepare` vérifie la présence de `/data/installation/closure/manifest.json` : s'il existe déjà, le bootstrap est sauté (aucun `rm -rf`) ; si `/data/installation` existe dans un état partiel sans manifeste, l'initContainer échoue fail-closed afin d'éviter toute perte de données.
  - **Garde-fou `storageClassName` bloc obligatoire (`control_fs`)** : `src/control_fs.rs` exige un système de fichiers bloc POSIX-ACL (`ext4`, `xfs`, `btrfs`, etc.) et refuse fail-closed NFS (`0x6969`, dont `truenas-nfs-dev` et `truenas-nfs-qa`). Pour empêcher Kubernetes de lier silencieusement la PVC à une `StorageClass` par défaut NFS, `base/gateway-pvc.yaml` et `overlays/{dev,qa}/gateway-pvc-patch.yaml` épinglent explicitement `storageClassName: ai-guard-block-rwo` (`volumeMode: Filesystem`) au lieu de l'omettre : en l'absence d'une `StorageClass` bloc provisionnée ou patchée, la PVC reste en `Pending` au lieu de se monter sur NFS. Avant `kubectl apply`, vérifier la `StorageClass` bloc CSI disponible (`kubectl --context <dev|qa> get storageclass`) et renseigner son nom validé (ex. CSI bloc `ext4`/`xfs`, jamais `truenas-nfs-*`) dans `overlays/{dev,qa}/gateway-pvc-patch.yaml`.
- **OIDC mutualisé (`ovtp-identity-config`)** : `https://sso.{dev,qa}.k8s.home.arpa/realms/ai-guard` (PKCE `S256`, `OidcTransportModeV1::HttpsOnly`, `__Host-aiguard_oidc; Secure`, CA publique `homelab-ca`).
- **Jev Réel** : `JEV_BACKEND=typesafe` (`jev-latest`) avec clé isolée dans le Secret `ai-guard-jev-secret` monté uniquement dans `gateway` à `/run/secrets/jev.key` (`subPath: jev.key`, mode `0444`).
- **Interconnexion Mode 2 AIFM & Mode 3 GuardPort v1.1** : composant Kustomize opt-in `components/interconnect-aifm-guardport/` préparant le `Service` interne `gateway-mtls:8443`, le `Certificate` `homelab-ca` (`ai-guard-mtls-server-tls`) et la `NetworkPolicy` restreinte aux seuls namespaces `ovpt-aifm` et `unleash`. Tant que `--aifm-config` et `--guard-v1-config` ne sont pas activés sur `gateway`, `/v1/*` et `/api/v1/installations/*` restent fermés en `404` opaque sans en-tête `Allow`.

## Validation locale des manifests

```bash
kubectl --context dev kustomize deploy/kubernetes/homelab/overlays/dev >/dev/null
kubectl --context qa  kustomize deploy/kubernetes/homelab/overlays/qa  >/dev/null
kubectl --context qa  apply --dry-run=server -k deploy/kubernetes/homelab/overlays/qa
```

## Séparation DEV / QA

- Aucune donnée ni aucun secret n'est copié entre DEV et QA.
- Créer séparément dans chaque cluster un Secret `ai-guard-jev-secret` (`jev.key`) et un Secret `ai-guard-setup-manifest` (`manifest.json` propre à l'environnement DEV ou QA), puis promouvoir en QA le **même digest `@sha256:...`** qualifié en DEV.
