# Installer depuis une release GitHub

[English](install.md) · [Métadonnées de release et mises à jour](README.fr.md) · [Index d'installation](../README.fr.md) · [Politique de sécurité](../../../SECURITY.fr.md)

Ce guide explique comment télécharger une release d'ai-guard, vérifier ce que vous avez reçu, l'installer à côté d'une version précédente et revenir en arrière. Remplacez `vX.Y.Z` par le tag choisi. Les archives sont construites par le [workflow de release](../../../.github/workflows/release.yaml) et publiées d'abord en brouillon ; un mainteneur le publie.

**État.** Rien de ceci n'a encore été exécuté sur une release publiée. La procédure décrit le workflow livré ; la première release en sera la première preuve. Une archive de release n'est pas un build qualifié pour la production : voir les [gates de préparation à la production](../../engineering/PRODUCTION_READINESS.md).

## Contenu d'une release

| Fichier | Contenu |
|---|---|
| `ai-guard-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | Binaires natifs (`bin/`, sans le générateur d'AC de démonstration, qui reste un outil local), `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES`, `BUILD-INFO`. Construite sur Ubuntu 22.04. |
| `ai-guard-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz` | Idem pour Linux ARM64 (inclus par défaut avec `platforms=all`). Construite sur Ubuntu 24.04 ARM64. |
| `ai-guard-vX.Y.Z-aarch64-apple-darwin.tar.gz` | Idem pour macOS sur puce Apple. Construite sur macOS 15. |
| `ai-guard-vX.Y.Z-x86_64-apple-darwin.tar.gz` | Idem pour macOS Intel (inclus par défaut avec `platforms=all`). Construite sur macOS 15 Intel. |
| `ai-guard-vX.Y.Z-frontend.tar.gz` | Le bundle compilé du dashboard, `LICENSE`, `NOTICE` et la licence de Vite. |
| `ai-guard-vX.Y.Z-release-metadata.tar.gz` | `manifest/release-manifest.json`, `manifest/sbom.cdx.json`, le `manifest/SHA256SUMS` propre à l'outil, `BUILD-INFO`, `LICENSE`, `NOTICE`. |
| `ai-guard-vX.Y.Z-sbom.cdx.json` | Le même inventaire CycloneDX 1.6, isolé. |
| `SHA256SUMS` | SHA-256 de tous les fichiers ci-dessus. |

Windows n'a pas d'archive. Lorsque le workflow est lancé avec `platforms=core`, seules les archives natives Linux x86_64 et macOS puce Apple sont jointes avec le frontend et les métadonnées.

## Télécharger et vérifier

```sh
TAG=vX.Y.Z
mkdir -p "$HOME/ai-guard-download/$TAG" && cd "$HOME/ai-guard-download/$TAG"
gh release download "$TAG" --repo Needdoliprane/ai-guard
```

Un brouillon n'est visible que des comptes disposant des droits d'écriture ; un téléchargement par navigateur convient aussi. Vérifiez ensuite chaque fichier conservé contre `SHA256SUMS` :

```sh
FILE=ai-guard-$TAG-x86_64-unknown-linux-gnu.tar.gz   # ou l'archive aarch64-apple-darwin
grep -F "  $FILE" SHA256SUMS | shasum -a 256 -c -      # Linux : sha256sum -c -
```

`shasum -a 256 -c SHA256SUMS` fonctionne aussi, mais signale comme manquants tous les fichiers non téléchargés.

### Ce que ces vérifications prouvent, et ce qu'elles ne prouvent pas

**Rien n'est signé cryptographiquement.** Il n'y a ni signature, ni attestation de build, ni provenance SLSA. `SHA256SUMS` est publié à côté des archives qu'il décrit : il détecte une corruption ou une confusion de fichiers, pas une page de release compromise, car qui peut modifier la release peut modifier les deux. Pour contrôler une archive binaire téléchargée avec une valeur indépendante, obtenez le SHA-256 de cette archive ou du fichier `SHA256SUMS` à la racine de la release auprès d’un mainteneur par un canal de confiance distinct. Comparez directement l’empreinte de l’archive, ou validez d’abord l’empreinte de cette liste puis l’entrée de l’archive. Le fichier `release-manifest.json` distribué décrit la source et le SBOM et ne liste aucune archive compilée. Utilisez [`release verify --source-only`](README.fr.md#verify) pour vérifier ces métadonnées source.

Chaque archive contient un fichier `BUILD-INFO`. Après extraction, vérifiez qu'il désigne le tag, le commit indiqué dans les notes de release et le run du workflow de release :

```sh
tar -xzf "$FILE"
cat "${FILE%.tar.gz}/BUILD-INFO"
```

Champs : `tag`, `commit`, `target` (archives natives seulement), `run`, `repository`. Les notes de release indiquent le même commit et le run CI qui a réussi dessus.

Vérifiez que le binaire annonce la même identité :

```sh
"${FILE%.tar.gz}/bin/agentsandbox" version --json
```

`build.revision` doit être égal à `commit`, et `version` au tag sans le `v`. C'est une identité déclarée, embarquée à la compilation, pas une attestation.

### Inventaire et notices

- `ai-guard-vX.Y.Z-sbom.cdx.json` est un inventaire CycloneDX 1.6 de ce que déclarent `Cargo.lock`, `front/package-lock.json` et les recettes d'images (cycle de vie `pre-build`). Ce n'est pas l'inventaire du binaire compilé.
- `THIRD-PARTY-NOTICES`, dans chaque archive native, liste les crates Rust liées aux binaires avec leurs textes de licence. Il couvre toutes les crates atteignables sur n'importe quelle plateforme et avec toutes les fonctionnalités, et peut donc en lister plus qu'un binaire n'en utilise. Il ne couvre ni la bibliothèque C de votre système ni la bibliothèque standard de Rust.
- Pour re-dériver le manifeste et le SBOM depuis les sources du tag, extrayez le tag, construisez le CLI et lancez `agentsandbox release verify --source . --manifest <dossier extrait>/manifest --source-only`. Un CLI modifié peut tout afficher : cette vérification vaut ce que vaut le CLI que vous avez construit.

## Notes par plateforme

**Linux x86_64 et ARM64.** Les binaires sont liés dynamiquement à la glibc. Les archives Linux `x86_64` sont construites sur Ubuntu 22.04 (plancher glibc 2.35) et les archives Linux `aarch64` sur `ubuntu-24.04-arm` (plancher glibc 2.39). Ces planchers n'ont pas été mesurés exhaustivement sur toutes les distributions dans ce dépôt ; contrôlez votre système avec `ldd --version`, et l'exigence réelle d'un binaire avec `objdump -T bin/agentsandbox | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1`. Les distributions dont la glibc est plus ancienne doivent construire depuis les sources.

**macOS (puce Apple et Intel).** Les binaires (`aarch64-apple-darwin` et `x86_64-apple-darwin`) ne portent que la signature ad hoc par défaut de l'éditeur de liens (aucune signature d'éditeur Apple Developer ID / `TeamIdentifier`) et ne sont pas notarisés. Un fichier téléchargé avec un navigateur porte un indicateur de quarantaine, et Gatekeeper refusera de l'exécuter. Après avoir vérifié l'empreinte, retirez l'indicateur du dossier extrait (remplacer `aarch64-apple-darwin` par `x86_64-apple-darwin` sur Mac Intel) :

```sh
xattr -dr com.apple.quarantine "ai-guard-$TAG-aarch64-apple-darwin"
```

Les fichiers récupérés avec `gh` ou `curl` ne portent normalement pas cet indicateur. Ne désactivez pas Gatekeeper globalement.

**Moteur de conteneurs.** Les archives ne contiennent que les programmes de contrôle. Les images de contrôle et de worker sont construites par vous avec `agentsandbox build` ; voir le [guide local](../local/README.fr.md).

## Installer en conservant la version précédente

Extrayez chaque version dans son propre dossier et faites pointer un lien vers celle en service : revenir en arrière revient alors à changer le lien.

```sh
PREFIX=/opt/ai-guard
RELEASE="$PREFIX/${FILE%.tar.gz}"
sudo install -d "$PREFIX" &&
  sudo mkdir "$RELEASE" &&
  sudo tar -xzf "$FILE" -C "$RELEASE" --strip-components 1 &&
  "$RELEASE/bin/agentsandbox" version --json
```

Après vérification de la version, activez la release avec la commande suivante. Elle prépare le lien sous le même préfixe d’installation et remplace `current` en un seul renommage. Exécutez une seule installation ou activation à la fois. Si le dossier de release existe déjà, choisissez une nouvelle destination et inspectez le dossier existant avant de réessayer.

```sh
sudo sh -eu -c '
  prefix=$1
  release=$2
  current="$prefix/current"
  test -x "$release/bin/agentsandbox"
  test ! -e "$current" || test -L "$current"
  swap=$(mktemp -d "$prefix/.current.XXXXXX")
  ln -s "$release" "$swap/link"
  case "$(uname -s)" in
    Darwin) mv -fh "$swap/link" "$current" ;;
    Linux)  mv -fT "$swap/link" "$current" ;;
    *)      exit 1 ;;
  esac
  rmdir "$swap"
' sh "$PREFIX" "$RELEASE" &&
  "$PREFIX/current/bin/agentsandbox" version --json
```

Pour une installation utilisateur, choisissez un dossier qui vous appartient et omettez `sudo`. Aucun service ni outil de mise à jour n’est installé.

## Mettre à jour

1. Lisez les notes de release et [Version du produit, identité de build et mises à jour manuelles](README.fr.md#versions-and-updates).
2. Arrêtez les services et redémarrages automatiques qui utilisent les données, puis faites une sauvegarde privée cohérente de tous les stockages, de la configuration, des références de credentials et des ancres d'audit, selon la [procédure de reprise entreprise](../enterprise/README.fr.md#exploiter-et-reprendre).
3. Installez la nouvelle version à côté de l'ancienne, vérifiez-la comme ci-dessus et changez le lien.
4. Reconstruisez vos images avec le nouveau CLI, appliquez-les par votre procédure de déploiement habituelle, puis vérifiez versions des composants, santé, refus et continuité de l'audit avant de rouvrir les admissions.

Les migrations sont des commandes explicites, une étape à la fois ; la version 0.0.1 n'en applique aucune automatiquement.

## Revenir en arrière

1. Arrêtez les services de contrôle concernés et leurs redémarrages automatiques. Conservez la base existante ainsi que la sauvegarde vérifiée produite avant la mise à jour avec `agentsandbox audit-backup create`.
2. Vérifiez la sauvegarde hors ligne (`agentsandbox audit-backup verify --backup-dir <BACKUP_DIR> --tenant-id <TENANT_ID>`). Basculez le lien de release installée (`RELEASE` pointant vers le dossier précédent) et vérifiez `agentsandbox version --json`.
3. Respectez la frontière de maintenance V1 native : `audit-backup` produit et vérifie une copie probante indépendante (`tenant.sqlite` + `backup-manifest.json`), et une clôture SQLite possédée lie les chemins physiques exacts et les incarnations de démarrage. N’écrasez jamais une base vivante sur place et ne pointez pas une clôture active vers une copie non vérifiée ; suivez le [contrat sauvegarde/restauration V1](../human-sources-maintenance/README.fr.md#v1-backup-restore) et la [procédure de reprise entreprise](../enterprise/README.fr.md#exploiter-et-reprendre) avant de rouvrir les admissions.

**Ne rétrogradez jamais une base migrée**, ne modifiez pas son `user_version` et ne la rouvrez pas avec un binaire plus ancien. Sans sauvegarde vérifiée, conservez les données et utilisez les canaux du [guide de contribution](../../../CONTRIBUTING.md).

## Signaler un problème de release

Pour une vulnérabilité suspectée, utilisez le canal privé de la [politique de sécurité](../../../SECURITY.fr.md). Pour le reste, ouvrez une issue en joignant `agentsandbox version --json` et le contenu de `BUILD-INFO`.
