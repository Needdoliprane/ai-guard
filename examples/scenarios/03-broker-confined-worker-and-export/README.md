# 03 — Conteneur, diff et export temporaire

## Ce que vous allez voir
1. Copie intégrale de la fixture `sample-project/` dans un volume temporaire,
   sans filtrage. Le projet source n'est pas monté dans le conteneur.
2. Exécution directe par Docker ou Podman, sans broker, avec notamment
   `--network=none`, une racine en lecture seule et un workspace inscriptible.
   Une sonde tente une connexion externe : si aucun outil de sonde n'est
   disponible, le scénario affiche `NOT_RUN` et échoue. Une connexion non
   observée par cette sonde ne qualifie pas le confinement réseau.
3. Comparaison de `hello.txt` avec sa copie modifiée et export vers une
   destination neuve temporaire. Seule l'empreinte du `hello.txt` source est
   comparée avant et après ; cela ne vérifie pas l'intégrité de toute la fixture.

Le nettoyage du volume et du dossier temporaire est tenté à la sortie ; le
message de réussite ne garantit pas que ce nettoyage a réussi. L'export est
temporaire et destiné à l'inspection pendant l'exécution.

## Prérequis
- Docker ou Podman démarré et une image worker locale ou Alpine 3.21 locale.

## Lancer en 1 commande
```sh
make example-broker-export
```

## Aller plus loin
- Lancer le broker complet : `make up-broker`
- Tester une session longue persistante avec checkpoint : [04 — Session persistante & kill-switch](../04-persistent-session-and-killswitch/README.md)
