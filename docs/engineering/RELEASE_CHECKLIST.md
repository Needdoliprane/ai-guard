# Checklist de qualification et de publication

Cette checklist prépare une décision sur une candidate identifiée ; elle ne déclare aucun gate réussi et n'autorise pas une publication. Le périmètre global reste le produit complet local-first/cloud. Une preuve locale restreinte n'autorise pas à annoncer cloud, Kubernetes ou capacité 100 qualifiés. Autorités : [AGENTS.md](../../AGENTS.md), [gates G01–G12](PRODUCTION_READINESS.md), [stratégie de tests](TEST_STRATEGY.md), [état courant](CURRENT_STATE.md) et [preuves courantes](VALIDATION.md).

> **Relevé du 6 décembre 2026 (`claude/v1-integration-20261121`, base `408882ba`, macOS ARM64)** : remédiation de clôture V1 intégrée (`TEST-01`, `SEC-01`, `INFRA-01`, `pin-project-lite 0.2.17 → 0.2.19` → **0 vulnérabilité et 0 crate yanked** dans `cargo audit`, `ci.yaml` `timeout-minutes: 90`, `deploy/keycloak-demo/compose.yaml` `pull_policy: never`), `third_party_notices check --for-release` PASS (**337 crates**, 0 exception `no-text:`), `release_workflow_guard` **19/19 PASS**, `release_metadata` **12/12 PASS**, `release_metadata_verify` **9/9 PASS**, `release manifest` + `release verify --source-only` SOURCE MATCH (`1 031` fichiers, SBOM CycloneDX 1.6), 6 binaires livrés (`ai-guard-demo-pki` exclu par `EXCLUDED_BINARIES`), `NOTICE` (`Copyright 2026 Needdoliprane`), et synchronisation documentaire V1 (`0` lien interne cassé, `0` bloc CLI retiré copiable). Restent en attente de la décision du mainteneur sur `main` : consolidation sur `main`, run `ci.yaml` vert sur le SHA exact (avec base RustSec rafraîchie), test d’un avis privé brouillon GitHub Security Advisories, puis exécution manuelle de `release.yaml` pour les archives officielles. ([Preuves `run-18`](VALIDATION.md#5-décembre-2026--intégration-run-18-protocole-conversationnel-v2-réconciliation-full3-post-stop-preuve-orphelin-c2-conflit-409sse-c7-et-clôture-dhorloge-expiry_fence-claudev1-integration-20261121) · [Relevé du 1er déc.](VALIDATION.md#1er-décembre-2026--campagne-e2e-v1-native-et-remédiation-audit-astra-62-claudev1-integration-20261121))

## Dossier de candidate

Le [programme V1](V1_DELIVERY.md) regroupe les travaux, les matrices et les vérifications d’audit qui alimentent cette checklist.

- [ ] Identifier révision/empreinte, date UTC, responsables réels, artefacts distribués, checksums, versions/digests et entrées de build.
- [ ] Vérifier Dockerfiles et instructions de construction/distribution par le client, y compris préparation/import hors Internet selon le profil annoncé. Aucune image publique préconstruite du projet n'est obligatoire ; traçabilité, versions et preuves concernent les images réellement construites et testées.
- [ ] Fixer les profils annoncés et la matrice Docker/Podman × Linux x86_64/macOS ARM64 ; consigner la recette moteur A1/A2/B1 et les 100 réservations durables de G10. Suivre Kubernetes/cloud et le dimensionnement à 100 workers physiques dans leurs périmètres respectifs.
- [ ] Lier chaque exigence à sa procédure, son résultat attendu/constaté, ses artefacts masqués, sa revue et ses limites. Les comptes/accès externes sont autorisés, jamais inventés.
- [ ] Vérifier les parcours d'installation, diagnostic, identité, lancement/refus, observation, examen/export, arrêt et reprise ; erreurs, données inconnues/périmées, accessibilité et lisibilité sous charge font partie de l'acceptation.

## Revue des gates

| Gate | Preuve à examiner avant décision |
|---|---|
| G01 | Contrats communs, versions supportées et identité des artefacts effectivement testés. |
| G02 | Confinement réel, restrictions effectives et isolation des clients/volumes/autorités. |
| G03 | Original inchangé, copie/export sûrs, destination neuve, concurrence et erreurs de filesystem. |
| G04 | Identité authentifiée, rôles, quotas, approbation unique, refus et panne d'audit sans effet. |
| G05 | Réseau et secrets réels, grants dirigés/révocables, refus inter-client et contournements. |
| G06 | Audit et usage durables, idempotence, conflits, saturation, genèse native, refus d’un schéma incompatible avant mutation, sauvegarde et restauration du format V1, rétention. Allocation `billable=false` pendant la qualification. [Décision de stockage V1](DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1) · [Trois profils SQL](TEST_STRATEGY.md#stockage-sql-configurable--à-qualifier) |
| G07 | Fournisseurs versionnés et sessions réelles, sous-agents réellement exposés, provenance et limites de médiation visibles. |
| G08 | API et dashboard réels, permissions/clients, sécurité HTTP/SSE, export, états d'erreur et accessibilité. |
| G09 | Pannes/reprises gateway, dashboard, broker et moteur ; réconciliation sans perte silencieuse ni suppression de preuves. |
| G10 | 100 réservations durables chez A, refus de la 101e, persistance après redémarrage et quota indépendant chez B. Recette sur moteur avec A1/A2 chez A et B1 chez B. |
| G11 | Infrastructure et transports applicables, identités de workload, TLS/mTLS et réseau cloud effectivement appliqués ; documentation conforme au [guide PKI](INFRASTRUCTURE_PKI.md) incluant procédure d'intervention et rollback. |
| G12 | Licence, notices, redistribution, maintenance, contribution/support, canal privé de signalement des vulnérabilités, dépendances/SBOM/provenance et procédures install/upgrade/rollback. |

Le [contrat canonique d'identité et de configuration](../sso.md) et les [vues par permissions](../ui.md#vues-utilisateur-et-administration-unifiée--cible-à-livrer) font partie de cette revue : identité locale nominative hors ligne, support OIDC public PKCE S256 qualifié même si désactivé à l'installation, mapping et périmètres côté Rust, délégations/audit vérifiable, administration à 360° autorisée et inférence interne sans repli cloud. Examiner leurs [preuves spécifiques](TEST_STRATEGY.md#identité-individuelle-sso-et-découverte--à-qualifier), le profil Keycloak opt-in à quatre comptes et les procédures de découverte/raccordement entreprise. Les clés partagées et les fixtures ne satisfont pas ces exigences.

## Conditions de publication

Le dépôt est public pour les validations GitHub Actions. Le mainteneur décide de publier `v0.0.1` sur une candidate identifiée après réussite des parcours exigés et des gates applicables. Un parcours obligatoire en échec, bloqué ou sans preuve suspend la décision de publier.

- [ ] Chaque gate applicable porte `PASS` avec preuve acceptable ; toute non-applicabilité est justifiée pour le profil avant essais. `FAIL`, `BLOCKED`, `NOT_RUN` et test ignoré ne sont pas des succès.
- [ ] Les défauts bloquants des revues indépendantes sont traités et les régressions pertinentes rejouées. Aucun mock permanent, document de fonction future ou total de tests ne remplace une fonction exigée.
- [ ] Les limites et écarts du périmètre publié sont cohérents entre README, contrats, installation et preuves ; aucun ancien découpage MVP/V2 ne retire une obligation.
- [ ] Le texte [Apache-2.0](../../LICENSE), retenu par le mainteneur, les notices et droits de redistribution sont vérifiés sur les artefacts. Le mainteneur a nommé le titulaire le 29 novembre 2026 : `Copyright 2026 Needdoliprane` dans [NOTICE](../../NOTICE). L'annexe de `LICENSE` reste le texte Apache-2.0 d'origine ; les notices tierces des archives restent `THIRD-PARTY-NOTICES`.
- [ ] Le job de métadonnées vérifie le `NOTICE` du commit choisi avant le tag. Toutes les archives sélectionnées contiennent ce fichier. Le transfert vérifie ses octets dans chacune contre le SHA-256 calculé sur ce commit.
- [ ] Le contrôle avant création du tag et la génération des notices natives refusent toute exception `no-text:`. Pour chaque crate sans texte de licence dans le paquet Cargo, vérifier dans les archives la présence du texte amont, du titulaire de copyright et de l'option retenue pour une licence alternative. [Liste des licences tierces](../../.github/third-party-license-expressions.txt)
- [ ] Vérifier le canal GitHub Security Advisories de la réception à la réponse. L’API GitHub a confirmé l’activation du signalement privé le 22 novembre 2026. Avant publication, tester l’ouverture d’un avis de recette en brouillon, l’invitation d’un rapporteur et la réponse avec les comptes autorisés. [SECURITY.md](../../SECURITY.md) · [FR](../../SECURITY.fr.md)
- [ ] La décision finale nomme ses responsables réels, sa candidate et son périmètre, sans mention « production-ready » au-delà des preuves. La publication et les opérations externes disposent du mandat correspondant.

Les rapports historiques restent conservés et identifiés. Le dossier final indique changements, commandes/résultats constatés, critères acceptés, limites et blocages précis, sans joindre de secrets ni de clés privées.

## CI GitHub et brouillon de release

- Les pushes sur `dev` et `main` lancent la vérification du format (`cargo fmt --all -- --check`), les tests unitaires Rust et frontend, les régressions de l’agrégateur fournisseur, l’autotest du conducteur TTY, les tests de prévol `ai-guard-diagnose`, le garde des licences tierces (`examples/third_party_notices.rs`, liste d’expressions relue dans `.github/third-party-license-expressions.txt`) et la compilation du frontend. Le job Rust exécute aussi Clippy sur toutes les cibles avec les fonctionnalités par défaut (`mysql-storage`), puis avec `--no-default-features`. Les deux passages imposent `-D warnings`. La CI vérifie la version Cargo et la révision déclarées par `agentsandbox version --json` avant qu’un run vert puisse autoriser un tag. [CI](../../.github/workflows/ci.yaml) · [Recettes locales](LOCAL_CLOUD_TESTS.md)
- Depuis **Actions → Build tag and prepare GitHub Release → Run workflow**, choisir soit un **tag Git existant** (`refs/tags/vX.Y.Z` ou `vX.Y.Z-rc.1`), soit la branche `main` (en fournissant `tag` ou `version`). Les entrées manuelles couvrent `tag`, `version`, `release_name`, `prerelease` (`auto` détecte un suffixe `-`, ou `true`/`false`), `draft` (`true` par défaut ; `false` publie uniquement après vérification complète des archives, sommes et du tag), `release_notes` (au plus 8192 octets UTF-8) et `platforms` (`all` : Linux x86_64/ARM64 + macOS ARM64/Intel ; `core` : Linux x86_64 + macOS ARM64). La CI du dernier push sur le commit exact doit être terminée avec succès (`main`, ou `dev` pour un tag pre-release existant). La version doit correspondre à Cargo et au frontend du commit. Sur `main`, le workflow crée le tag annoté après `metadata`, puis construit depuis sa référence ; sur un tag existant, il vérifie que la référence pointe vers le commit exact sans recréer de tag. Un push Git de tag ne lance aucun build dans ce workflow. [Workflow manuel](../../.github/workflows/release.yaml) · [Déclenchement manuel GitHub](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)
- Le tag créé depuis `main` est annoté et lie le nom, le commit et l’identifiant du run. Si l’accusé de création de la référence est perdu, relancer le job du même run. Le retry retrouve l’objet exact et vérifie l’annotation. Pour un lancement sur un tag existant, la référence peut être légère et désigner directement le commit, ou annotée et désigner un objet de ce nom qui pointe directement sur le commit. Le build épingle le SHA de l’objet et celui du commit. Le brouillon contrôle aussi le SHA de l’objet avant sa création et chaque envoi. Une réponse perdue avant la création de la référence peut laisser un objet annoté sans référence. [API des tags GitHub](https://docs.github.com/en/rest/git/tags)
- Pour empêcher aussi la création des tags depuis Git par des comptes disposant de droits d’écriture, configurer une règle de dépôt qui réserve le préfixe de release à l’autorité autorisée. La configuration du workflow borne le chemin de build à son lancement manuel. [Règles de tags GitHub](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#restrict-creations)
- Avant de créer une archive native, le workflow exécute `agentsandbox version --json` sur le binaire copié. Il vérifie le composant, la version demandée et la révision embarquée. Avant de créer ou de modifier le brouillon, son job vérifie localement les sommes SHA-256, `BUILD-INFO` et la concordance des octets de `LICENSE` de chaque archive avec le commit vérifié. Chaque archive native doit contenir une entrée régulière, non vide et exécutable par le propriétaire pour chaque binaire Cargo retenu pour la distribution après application de `EXCLUDED_BINARIES` au commit vérifié. Le job en lecture seule `archive_checks` réutilise le CLI construit par `metadata` et exécute `agentsandbox release verify-archive` sur toutes les archives sélectionnées, soit six avec `platforms=all` et quatre avec `platforms=core`, frontend et métadonnées compris. Il exige un seul répertoire racine et des chemins uniques. Le brouillon compare l’empreinte du fichier de sommes qu’il recalcule à celle du job de vérification avant les appels GitHub. Chaque membre est un fichier ordinaire ou un répertoire. Tout parent est un répertoire présent dans l’archive. L’empaquetage désactive les entrées AppleDouble ajoutées par le tar de macOS (`COPYFILE_DISABLE=1`). L’archive frontend doit contenir `index.html`, au moins un fichier JavaScript sous `assets/`, le fichier `licenses/vite-LICENSE.md` copié depuis le paquet Vite verrouillé et `licenses/FRONTEND-THIRD-PARTY-NOTICES.txt` agrégeant les notices des dépendances runtime empaquetées. Le brouillon reçoit ces archives, le SBOM autonome et `SHA256SUMS`. Le brouillon indique le commit et le lien du run CI. La publication demande la revue de la présente checklist.
- **Provenance, signatures Cosign (`COMP-041`) et politique CalVer / macOS (`FIAB-049`).** Le job `metadata` doit réussir avant le job `tag`. Si le manifeste ou le SBOM ne peuvent pas être produits, le workflow s’arrête avant toute création de tag. Il construit le CLI depuis le commit vérifié, lance `agentsandbox release manifest` puis `release verify --source-only`, et publie `release-manifest.json`, `sbom.cdx.json` et la somme propre à l’outil dans l’archive `…-release-metadata.tar.gz`, avec le SBOM CycloneDX 1.6 isolé. Le `SHA256SUMS` / `SHA256SUMS.txt` de la release couvre toutes les archives et le SBOM. Chaque archive porte un `BUILD-INFO` avec tag, commit, run et dépôt (et la cible pour les archives natives) que le brouillon compare octet par octet. Les archives natives contiennent `THIRD-PARTY-NOTICES` (crates de `Cargo.lock`, textes de licence), vérifié non vide. Le générateur d’AC de démonstration (`ai-guard-demo-pki`) est exclu des archives par la liste `EXCLUDED_BINARIES` du job `verify` (il reste compilable localement) ; la liste des binaires livrés est dérivée de Cargo moins cette exclusion, et un test Rust refuse une exclusion périmée. Les releases live attachent une attestation de provenance SLSA v1 (`actions/attest-build-provenance`) et signent/vérifient les digests OCI `ai-guard-control` (GHCR et Docker Hub) avec **Cosign `v3.1.7`** épinglé par SHA-256 (auto-test `sign-blob`/`verify-blob` vérifié également en `dry_run`). Le train de tags suit strictement **CalVer grégorien `vYY.MM.DD.FIX[-rc.N]`** (les dates invalides telles que `v26.02.29.0` et les tags SemVer hérités tels que `v1.2.3` sont refusés ; `Cargo.toml` reste fixé à `1.0.0`). **Politique macOS strictement monotone** : `ai-guard` distribue exclusivement des archives CLI `.tar.gz` (`aarch64-apple-darwin`, `x86_64-apple-darwin`), sans bundle `.app`/`.dmg`/`Info.plist` ; si un bundle macOS devait être introduit ultérieurement, le mapping verrouillé est `CFBundleShortVersionString = "{yy}.{mm*100+dd}.{fix}"` et `CFBundleVersion = "{yy}.{mm*100+dd}.{fix*100_000 + offset}"` (`offset = 1 + rc` pour `-rc.<rc>`, `99999` pour stable), strictement croissant sur 2 jours, 2 correctifs, passages de mois/année, `rc < stable`, et strictement supérieur à l'historique `1.0.0`. Le test Rust `tests/release_workflow_guard.rs` et `tests/release/test_ovpt_release_pipeline.py` verrouillent ces invariants sans appeler GitHub.
- **Notices tierces.** Au 22 novembre 2026, les quatre paquets Cargo sans texte de licence ont un texte amont enregistré à la révision exacte du paquet. Les notices natives indiquent que la distribution retient l’option MIT pour `r-efi` 5.3.0 et 6.0.0. Leurs fichiers `AUTHORS` contiennent le texte MIT et les titulaires. `rsqlite-vfs` 0.2.0 reprend la licence MIT de la racine du workspace. `keyed_priority_queue` 0.4.2 reprend son fichier `LICENSE.md`. Pour chaque ligne `supplement:`, le garde vérifie l’empreinte SHA-256 et exige un texte UTF-8 non blanc de 256 Kio au plus. Le garde refuse les expressions sans revue et les crates sans expression ni texte. Le job `metadata` et la génération des notices natives passent `--for-release` et refusent toute entrée `no-text:` avant de lire les dépendances. Les commandes de développement sans cette option conservent les exceptions revues. [Liste et provenance des textes](../../.github/third-party-license-expressions.txt)

Les métadonnées ont un inventaire fermé de six fichiers. La racine contient
`BUILD-INFO`, `LICENSE` et `NOTICE`. Le répertoire `manifest/` contient
`release-manifest.json`, `sbom.cdx.json` et `SHA256SUMS`. Dans les archives
de métadonnées et du frontend, tout fichier ordinaire a ses trois bits
d’exécution à zéro. Les répertoires conservent leurs droits de traversée.

Le frontend conserve ces trois fichiers de racine, `index.html`,
`licenses/vite-LICENSE.md` et `licenses/FRONTEND-THIRD-PARTY-NOTICES.txt`. Les éditions du bundle peuvent aussi fournir
`favicon.svg`, `favicon.ico` et `apple-touch-icon.png`. Sous `assets/`, le CLI
accepte les fichiers JS et CSS nommés par Vite (`nom-XXXXXXXX.js` ou
`nom-XXXXXXXX.css`, avec huit caractères alphanumériques ASCII, tiret ou
tiret bas), ainsi que le nom de compatibilité `app.js`. Au moins un fichier JS
est requis. Les noms et les tailles établissent la conformité de structure.
Pour vérifier la liste exacte des fichiers générés et leurs octets pour un
build donné, comparer l’archive à son empreinte SHA-256 obtenue par un canal
de confiance. [Vérifier le téléchargement](../setup/release/install.fr.md)

La recette locale sur les archives CI de `1c9e8e01` vérifie que le
`LICENSE` Linux x86-64 correspond au commit et que les notices Linux
et macOS ARM64 sont identiques. Les quatre textes complémentaires
figurent dans leurs blocs attribués et les deux choix MIT pour
`r-efi` sont explicites. Le reçu de contenu ne couvre pas la revue
des droits de redistribution.


**Dépendances Rust et frontend.** Le garde de licence de `26743398`
accepte les expressions et textes des 337 crates liées et produit
les notices natives. Le manifeste source et son SBOM reflètent
`jsonwebtoken 12.0.0` et `crypto-bigint 0.7.11`. Sur la base RustSec
`1d328b6b`, `RUSTSEC-2023-0071` reste signalé pour `rsa 0.9.10` via
`openidconnect`. La revue du chemin OIDC a identifié la vérification
par clé publique et le client public. L’avertissement de maintenance
sur `chrono` reste ouvert. L’audit npm du lockfile frontend inchangé
ne signale aucun avis au relevé du 24 novembre 2026.
[Source RustSec](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)


Le 24 novembre, `openidconnect 4.1.0` et la tête amont
`e20ddbb01ca68356f2979bc125f5613ab45b4e7e` déclarent encore la
contrainte RSA 0.9. Le graphe normal toutes fonctionnalités de
`eb456941` attribue `rsa 0.9.10` à ce seul parent. Une mise à
niveau compatible jusqu’à RSA 0.10 reste à obtenir de l’amont.
Une décision de release sur cet avis doit s’appuyer sur la revue
de portée du client public et de la vérification RS256, avec mandat
explicite pour toute exception. Un changement de bibliothèque ou
un fork requiert une décision séparée et le rejeu des parcours OIDC.
[Manifeste amont](https://github.com/ramosbugs/openidconnect-rs/blob/e20ddbb01ca68356f2979bc125f5613ab45b4e7e/Cargo.toml)

**Décision du 26 novembre 2026 — exception bornée RUSTSEC-2023-0071.**
La recherche crates.io du 26 novembre confirme qu'`openidconnect 4.1.0`
(31 octobre 2026) est la dernière publication et exige encore `rsa ^0.9.2` ;
`rsa 0.10.0` (8 novembre 2026) est la série corrigée mais aucune version
d'openidconnect ne l'utilise : la migration n'a pas de cible amont. Le claim
clé publique est revérifié sur la base `426b5aaf` : client public sans secret
(`src/oidc/login.rs`, `CoreClient::from_provider_metadata(..., None)`, PKCE
S256, vérificateur d'ID token limité à RS256, ni private_key_jwt ni objet de
requête signé) ; l'import JWKS refuse tout champ de clé privée `d`, `p`, `q`,
`dp`, `dq`, `qi`, `oth`, `k` (`src/oidc/keys.rs`) ; la vérification de
signature construit `rsa::RsaPublicKey` et appelle `verify`
(openidconnect `core/crypto.rs`) ; les ID tokens chiffrés JWE sont rejetés
comme non supportés (`verification/mod.rs`), sans chemin de déchiffrement
RSA ; les access tokens sont vérifiés par `jsonwebtoken 12.0.0`, déjà sur
`rsa 0.10.0` corrigé. Aucun usage de `RsaPrivateKey`, de JWK privée ou de
`ClientSecret` dans `src/`, `tests/` ni `examples/`. L'attaque Marvin ciblant
les opérations à clé privée, le risque n'est pas atteignable dans ce produit.
`.cargo/audit.toml` porte l'ignore borné à cet advisory pour
`cargo audit`, avec justification datée et conditions de revue ; le pin
`=4.1.0` est conservé et `Cargo.lock` reste inchangé. L'exception doit être
retirée dès qu'une version d'openidconnect exige `rsa >= 0.10` ; elle ne
couvre ni un futur usage private_key_jwt/JWE, ni un nouvel advisory sur le
chemin de vérification. Le job `dependency-audit` de la [CI](../../.github/workflows/ci.yaml)
installe `cargo-audit 0.23.0` avec son verrou et exécute
`cargo audit --file Cargo.lock` à la racine avec la base RustSec rafraîchie.
Le job fait partie du succès de CI exigé par le workflow de release sur
le commit exact. Les suites Rust et frontend ont leurs propres jobs et
résultats. Consigner le résultat de l’audit sur la candidate de release.
Relevé du 26 novembre 2026 : `cargo-audit 0.23.0`, base RustSec `b9b8a3c2c`,
348 dépendances du lockfile. Sans config effective, l'avis rsa 0.9.10 est
signalé et la commande échoue ; avec `.cargo/audit.toml`, `cargo audit` sort
en code 0 et ne conserve que l'avertissement informatif `chrono` non maintenu
(RUSTSEC-2026-0543), qui reste ouvert. `cargo-audit 0.23` lit
`.cargo/audit.toml` ou `~/.cargo/audit.toml`, pas un `audit.toml` à la racine.
Mise à jour du 5–6 décembre 2026 (`408882ba`, Cible A, `337` crates liées, `348`
entrées `Cargo.lock` ; branche superset Cible C `feat/unleash-guard-v1` : `339`
crates liées, `350` entrées `Cargo.lock` incluant `serde_jcs 0.2.0` et
`ryu-js 0.2.2`) : l'avertissement `pin-project-lite 0.2.17` (yanked) relevé
au 5 décembre a été soldé par la mise à niveau vers `pin-project-lite 0.2.19`
(`0` vulnérabilité, `0` crate yanked hors avertissement informatif `chrono` et
exception bornée `RUSTSEC-2023-0071`). Le job `dependency-audit` sur `main`
confirmera le verrou contre la base RustSec live avant tout tag.

**Paquets système de l’image de contrôle.** Le rapprochement du 24
novembre 2026 couvre 65 paquets source Debian Bookworm installés dans
l’image ARM64 de `7e3a6166`. Pour les entrées résolues avec version
corrective, aucune version installée n’est inférieure à cette version
selon `dpkg --compare-versions`. Le relevé contient 126 entrées
ouvertes et une indéterminée à examiner pour les binaires embarqués.
Les bases épinglées et les paquets résolus par APT au build sont des
entrées distinctes. Refaire le relevé sur les images finales par rôle
et architecture pour un gel de release.
[Debian Security Tracker](https://security-tracker.debian.org/tracker/)

- **Recette Linux x86_64 manuelle.** Le workflow [linux-qualification](../../.github/workflows/linux-qualification.yaml) lance, sur des runners GitHub `ubuntu-24.04`, les sélecteurs ignorés de la recette trois workers A1/A2/B1, de l’arrêt explicite, de l’export (Docker), du confinement (Docker) et de la persistance du terminal, avec Docker rootless et Podman rootless séparés. Pour l’AppArmor d’Ubuntu 24.04 il charge d’abord un profil `userns` limité aux binaires du moteur et ne bascule sur le sysctl `kernel.apparmor_restrict_unprivileged_userns=0` qu’en cas d’échec, en consignant avant/après. Il téléverse uniquement une liste blanche de fichiers (inventaire du moteur, reçus JSON nommés, journaux, `status.json` avec `sysctl_fallback_used`), après un balayage qui refuse tout motif de jeton ou de clé ; jamais l’arborescence des fixtures. L’entrée facultative `release_tag` n’accepte qu’une release **publiée** (un brouillon n’est pas visible du jeton en lecture), validée par la même expression que le workflow de release, et refuse de s’exécuter si le tag ne pointe pas sur le commit lancé. Non couvert : confinement Podman (marqueur d’autorité à admettre séparément), fournisseurs, MySQL, Kubernetes, macOS. Aucune exécution n’a eu lieu à la date de cette modification ; un run vert ne vaut preuve que pour sa révision, son runner et ses versions consignées.
- **Transfert d’archives et recette Linux archivée.** Le workflow [g12-transfer](../../.github/workflows/g12-transfer.yaml) se lance manuellement depuis `main` avec un commit source ancêtre de `main` ; il construit les quatre archives et le SBOM depuis ce commit exact, refuse toute altération après téléchargement indépendant et publie un reçu `g12-transfer-receipt` (sommes, source, run, empreinte du CLI Linux). Aucun tag ni release n’est créé ; le générateur d’AC de démonstration reste exclu par `EXCLUDED_BINARIES`. Le workflow [g01-linux-archive-runtime](../../.github/workflows/g01-linux-archive-runtime.yaml) prend l’identifiant d’un run de transfert réussi et le commit source ; il vérifie le chemin du workflow, lie l’archive et le CLI au reçu, puis qualifie le CLI archivé sur Docker rootful et Podman rootless. Les artefacts de recette expirent après sept jours : une qualification exige un run frais, et les reçus datés (`45344993418`, `45348160190` sur `1c9e8e01`) ne qualifient pas une autre révision.
- Si le build ou le dépôt d’archives échoue après création du tag, relancer les jobs échoués du même run dans le délai de rétention de sept jours. Un nouveau lancement depuis `main` refuse de créer un tag déjà présent. Un lancement sur la référence du tag suit la procédure de vérification du tag existant. Pour le brouillon de ce run, la reprise vérifie le tag, le commit et le marqueur du run, compare les fichiers déjà présents aux artefacts vérifiés, puis joint les fichiers absents à l’ID exact du brouillon sur `uploads.github.com`. Publier après la fin du run. Une publication manuelle du même brouillon pendant une requête de dépôt peut la devancer et sera détectée au contrôle suivant. Un brouillon étranger, une release déjà publiée lors du contrôle, un dépôt incomplet portant déjà le nom attendu ou un fichier divergent bloque la reprise. Dans ces cas, conserver le brouillon et les preuves du run pour inspection.
