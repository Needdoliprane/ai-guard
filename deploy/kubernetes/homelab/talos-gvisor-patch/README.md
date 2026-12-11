# Patch déclaratif Talos / Omni — Extension `siderolabs/gvisor` (`RuntimeClass: gvisor / runsc`)

> [!IMPORTANT]
> **NE JAMAIS APPLIQUER SUR TALOS / OMNI SANS ACCORD EXPLICITE DE LOUIS.**
> Ce répertoire contient les artefacts déclaratifs prêts à l'emploi pour activer l'isolation noyau `gVisor` (`runsc`) sur les nœuds workers Talos `v1.14.7` des clusters Homelab **DEV** et **QA**, afin de lever le refus fail-closed `503 SANDBOX_NOT_QUALIFIED` sur les profils Mode 2 `worker-v2*` et le Warm-Pool cluster-side.

## Constat d'audit lecture seule (`2026-12-11`)

- Clusters audités : **DEV** (`192.168.1.211..213`, Talos `v1.14.7`, `containerd://2.3.7`) et **QA** (`192.168.1.221..226`, Talos `v1.14.7`, `containerd://2.3.7`).
- Schéma Image Factory actif actuel : `1c72f92e93851e5997d4771c2d12387f202adf823758c2130276364309eded21`.
- Extensions système actuelles : `iscsi-tools v0.2.0`, `qemu-guest-agent 11.1.1`, `util-linux-tools 2.42.2`.
- `kubectl --context dev|qa get runtimeclass` → `No resources found`.
- Comportement `ai-guard` : **fail-closed conservé** (`runc` toujours refusé sur `worker-v2*` et Warm-Pool).

## Procédure d'application (après validation explicite de Louis)

1. Soumettre `talos-image-factory-gvisor-schematic.yaml` à Sidero Image Factory (ou dans la Template Omni `worker` des clusters DEV puis QA) pour obtenir le nouveau Schematic ID incluant `siderolabs/gvisor` en conservant les 3 extensions existantes.
2. Mettre à jour les workers DEV en rolling upgrade via Omni, vérifier :
   ```bash
   source ~/homelab-k8s/env.sh
   talosctl --context dev -n 192.168.1.212 get extensions | grep gvisor
   ```
3. Appliquer la `RuntimeClass` déclarative (`runtimeclass-gvisor.yaml`) sur DEV puis QA :
   ```bash
   source ~/homelab-k8s/env.sh
   kubectl --context dev apply -f deploy/kubernetes/homelab/talos-gvisor-patch/runtimeclass-gvisor.yaml
   kubectl --context dev get runtimeclass gvisor -o wide
   ```
4. Activer le composant Kustomize `components/warm-pool-controller/` dans `overlays/dev` puis `overlays/qa`.
