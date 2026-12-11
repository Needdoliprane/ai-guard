# 03 — Worker confiné (`network=none`), inspection des diffs & export sécurisé

## Ce que vous allez voir
1. Copie filtrée d'un projet d'exemple (`sample-project/`) dans un espace de travail isolé temporaire (le projet source n'est jamais monté dans le worker).
2. Exécution d'une tâche dans un conteneur confiné (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, non-root UID `1000`, `--pids-limit=128`) :
   - Preuve que le réseau sortant est coupé (`1.1.1.1` injoignable),
   - Modification d'un fichier uniquement dans la copie de session.
3. Inspection claire du `diff -u` entre le projet original et la sortie du worker.
4. Export vers une **destination neuve** (jamais d'écrasement du projet source) + preuve par empreinte SHA-256 que `sample-project/` est resté **100 % intact**.

## Prérequis
- Docker (ou Podman) démarré avec une image worker locale (`agentsandbox-worker:local` ou `agentsandbox-worker:k8s-qual`, construite via `make build-images-docker`).

## Lancer en 1 commande
```sh
make example-broker-export
```

## Ce qui se passe sous le capot
- Illustre l'invariant fondamental d'ai-guard : **jamais de montage direct du dépôt source**, copie filtrée avant lancement, réseau coupé par défaut (`network=none`) et export vers une destination neuve exclusive.
- En mode complet avec clients IA managés (Codex / Claude Code) et politique Egress P1/G05, utilisez `make up-broker`.

## Aller plus loin
- Lancer le broker complet : `make up-broker`
- Tester une session longue persistante avec checkpoint : [04 — Session persistante & kill-switch](../04-persistent-session-and-killswitch/README.md)
