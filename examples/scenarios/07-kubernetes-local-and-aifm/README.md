# 07 — Kubernetes local, `doctor --check-permissions` & Mode 2 AIFM

## Ce que vous allez voir
1. Validation hors ligne des manifests Kustomize (`deploy/kubernetes/homelab/overlays/{dev,qa}` + composants `durable-mysql-storage` et `warm-pool-controller`).
2. Exécution live de `agentsandbox kubernetes doctor --check-permissions --max-concurrent-attach 100` contre votre cluster Kubernetes local (`K8S_CONTEXT=docker-desktop` par défaut) avec une autorité HTTPS épinglée temporaire (`0600`, détruite en fin de script).
3. Validation du contrat Mode 2 AIFM (`docs/examples/aifm-config.example.json`) et vérification de l'isolation Mode 1 (routes `/api/v1/installations/*` fermées en `404` opaque par défaut).

## Prérequis
- `kubectl` installé et cluster Kubernetes actif (ex. Docker Desktop Kubernetes ou `kind`/`k3s` via `K8S_CONTEXT=...`).

## Lancer en 1 commande
```sh
make example-k8s-aifm
# ou avec un contexte précis :
make example-k8s-aifm K8S_CONTEXT=docker-desktop
```

## Ce qui se passe sous le capot
- Aucune mutation sur le cluster : lecture seule (`kube-system`, namespace cible, `/version`, `SelfSubjectAccessReview`) et rendu Kustomize hors ligne.
- Pour provisionner la recette multi-tenant complète (CSI RWOP + NetworkPolicy + tenant A/B) : `make up-k8s`.

## Aller plus loin
- Guide Kubernetes complet : [docs/setup/kubernetes/README.fr.md](../../../docs/setup/kubernetes/README.fr.md)
- Intégration Mode 2 AIFM : [docs/aifm-integration.fr.md](../../../docs/aifm-integration.fr.md)
