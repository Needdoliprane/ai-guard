# 07 — Précontrôles Kubernetes et exemple Mode 2 AIFM

## Ce que vous allez voir
1. Rendu hors ligne des deux overlays Kustomize `deploy/kubernetes/homelab/overlays/{dev,qa}`. Les composants opt-in ne sont pas rendus séparément comme des installations autonomes.
2. Lecture de `docs/examples/aifm-config.example.json` : un JSON parsable ne prouve ni la conformité du schéma AIFM ni le démarrage du service.
3. Diagnostic HTTPS `agentsandbox kubernetes doctor --check-permissions --max-concurrent-attach 100` avec une autorité explicitement préparée. Son rapport peut contenir des permissions refusées et des prérequis manquants ; obtenir le rapport ne qualifie pas l’exécution Kubernetes. La valeur `100` règle une borne d’attach, sans lancer ni tester 100 workers.

## Prérequis
- `kubectl`, `python3` et le binaire `agentsandbox` ; s’il manque dans la cible sélectionnée, le script conserve la compilation Cargo hors ligne existante.
- Contexte Kubernetes autorisé et joignable (`K8S_CONTEXT=docker-desktop` par défaut), avec accès à la lecture initiale du namespace `kube-system`.
- Références de fichiers privés déjà préparés selon le [guide Kubernetes](../../../docs/setup/kubernetes/README.fr.md) : `K8S_AUTHORITY_FILE`, `K8S_CA_FILE`, et soit `K8S_TOKEN_FILE`, soit la paire `K8S_CLIENT_CERT_FILE` / `K8S_CLIENT_KEY_FILE`.

L’autorité explicite détermine l’endpoint HTTPS et le namespace contrôlés par `doctor`. Elle doit désigner la cible approuvée et un namespace admissible ; aucun repli sur `default` n’est effectué. `K8S_CONTEXT` sert uniquement au contrôle initial par `kubectl` et ne fabrique pas cette autorité.

## Lancer en 1 commande
```sh
make example-k8s-aifm
# ou avec un contexte précis :
make example-k8s-aifm K8S_CONTEXT=docker-desktop
```

Les variables de références ci-dessus doivent déjà être fournies dans l’environnement. Aucun contenu de credential ne doit être placé dans ces variables.

## Ce qui se passe sous le capot

- Aucun jeton n’est créé, extrait du kubeconfig ou copié. Le script ne prépare aucune clé, CA ou autorité temporaire ; il transmet seulement les références existantes à `doctor`.
- Le diagnostic effectue des lectures HTTPS et des `SelfSubjectAccessReview` par POST ; il ne crée ni workload ni permission.
- Un outil, cluster ou fichier de référence manquant donne `NOT_RUN` avec un code non nul. Un diagnostic qui n’aboutit pas conserve ce statut. `OBSERVED` et le code `0` indiquent seulement que les rendus, la lecture JSON et le rapport ont été obtenus.

## Qualification à réaliser séparément

Ce scénario ne démarre aucun Pod et ne vérifie ni l’effet réel des NetworkPolicy, ni le runtime isolé, ni les parcours Mode 2 AIFM, ni les réponses `404` des routes Mode 1. Une qualification complète exige les parcours et preuves du guide Kubernetes ; aucun de ces critères n’est déclaré acquis ici. Note : bien que `aifm-sample.json` cite les profils canoniques, `worker-v2-web` est refusé fail-closed (`503 SANDBOX_NOT_QUALIFIED`, raison `web_egress_mediator_unavailable`) tant qu’aucun médiateur d’egress Web hors pod n’est câblé (OPUS-031).

## Aller plus loin
- Guide Kubernetes complet : [docs/setup/kubernetes/README.fr.md](../../../docs/setup/kubernetes/README.fr.md)
- Intégration Mode 2 AIFM : [docs/aifm-integration.fr.md](../../../docs/aifm-integration.fr.md)
