# Déploiement `ai-guard` sur Kubernetes Homelab (DEV & QA)

Manifests Kustomize déclaratifs (zéro secret) pour déployer le plan de contrôle `ai-guard` (`gateway`, `dashboard`, `ingress`) dans le namespace `ai-guard` pré-provisionné sur les clusters Talos **DEV** et **QA** :

- **PodSecurity `restricted`** sur 100 % des Pods (`runAsNonRoot: true`, UID `1000:1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`).
- **Images immuables `linux/amd64`** (`ghcr.io/needdoliprane/ai-guard-control@sha256:...`, zéro `:latest`, compatible `ValidatingAdmissionPolicy qa-immutable-images`).
- **Pod-local XFS (`emptyDir`, `512Mi`) + `control_fs` (stockage éphémère)** : `src/control_fs.rs` impose un système de fichiers local POSIX-ACL (`ext*`, `XFS`, `Btrfs`, `tmpfs`, `overlayfs`, `ramfs`, `F2FS`) et refuse NFS (`0x6969`, `truenas-nfs-{dev,qa}`) ; de plus `v0.0.1` refuse l'association MySQL owned + OIDC (`owned_mysql_oidc_unavailable`). Les `initContainers` `mkprivate` (crée `/vol/private` en `1000:1000` mode `0700`) et `setup-prepare` (lit le Secret `ai-guard-setup-manifest`, non monté dans le conteneur `gateway`) préparent `/data/installation` sur un `emptyDir` local Talos XFS monté via `subPath: private`, sans affaiblir `control_fs.rs`.
  - **Limite ouverte explicite** : cet `emptyDir` est **éphémère** (effacé lors de toute suppression/reprogrammation du Pod ou redémarrage de nœud ; aucune remise en service depuis une copie NFS). Deux trajectoires propres vers la persistance durable restent ouvertes : (1) une `StorageClass` bloc `ext4`/`xfs` (ex. CSI iSCSI TrueNAS, soumise à validation plateforme), ou (2) le lot Rust `MySQL owned + OIDC` (levée de `owned_mysql_oidc_unavailable`, en conservant `emptyDir` `subPath: private` pour les fichiers de contrôle locaux).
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
