# 02 — Politique Egress P1/G05 & blocage SSRF

## Ce que vous allez voir
1. Prévisualisation d'une liste blanche Egress (`api.github.com:443`, `crates.io:443`) validée par le moteur Rust.
2. Refus fail-closed immédiat sur :
   - **Métadonnée cloud SSRF** : `169.254.169.254:80`
   - **IP privée RFC 1918** : `10.0.0.1:443`
   - **Loopback local** : `127.0.0.1:8787`
3. Simulation d'une tentative de connexion réseau vers un domaine inconnu (`unapproved.example.test:443`) -> refusée par défaut (`deny` / `review`).

## Prérequis
- Pile locale active (`make quickstart`) **ou** binaire `agentsandbox` compilé (si la pile n'est pas démarrée, le scénario démarre un gateway éphémère sur un port libre puis l'arrête proprement).

## Lancer en 1 commande
```sh
make example-egress
```

## Ce qui se passe sous le capot
- `POST /api/v1/human/policy/simulate` avec `kind: "egress_policy_preview"` exécute le validateur anti-SSRF Rust réel côté serveur (`src/api/human/policy_tools.rs`), sans jamais modifier la politique active.
- Aucun secret, aucun appel réseau externe et aucun effet sur vos autres piles.

## Aller plus loin
- Exécuter un worker réellement coupé du réseau (`network=none`) : [03 — Worker confiné & export](../03-broker-confined-worker-and-export/README.md)
- Contrat Egress complet : [docs/engineering/EGRESS_CONTROL.md](../../../docs/engineering/EGRESS_CONTROL.md)
