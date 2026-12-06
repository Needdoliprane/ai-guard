# Sécurité : mécanismes, périmètres et vérifications (V1)

## Modèle de menace

Les entrées d’un agent, son stdout/stderr, ses sorties JSON et le projet importé sont non fiables. Le poste ou le service de contrôle, l’opérateur authentifié, les binaires Rust de contrôle (`agentsandbox` / gateway / broker), la politique, les images choisies et le moteur de conteneurs appartiennent au domaine de confiance. Un administrateur de l’hôte ou du moteur peut modifier ce domaine ; ai-guard ne prétend pas le neutraliser.

**Objectifs :** protéger le projet original et les fichiers personnels, empêcher un worker d’obtenir une autorité sur le moteur de conteneurs ou le contrôle, conserver un audit durable indépendant du worker, refuser toute exécution sans autorisation tracée et distinguer explicitement faits observés et déclarations. Les failles du noyau, du moteur de conteneurs ou des images exigent leur propre maintenance et, si nécessaire, une isolation par VM dédiée.

---

## Contrôles mis en œuvre en V1

| Contrôle | Mécanisme réel V1 | Périmètre | Vérification |
|---|---|---|---|
| **Authentification API** | Identités humaines nominatives (locale `initialize-native` ou OIDC public PKCE S256), identités `broker` enrôlées (`broker-identity enroll`) et identités `worker` bornées ; comparaison temps constant ; anciens jetons techniques partagés `runner`/`viewer` **supprimés** (`route_gate` renvoie `503 identity_unavailable`). | Le tenant et les permissions viennent uniquement de l’identité vérifiée côté Rust (jamais d’un header ou champ libre). | Tests `api_security`, `human_sources_*`, `oidc_*`, `expiry_fence`. |
| **Authentification IHM & RBAC** | Jeton nominatif local en mémoire navigateur ou session OIDC (`HttpOnly`, `SameSite=Lax`, vérifiée côté gateway) ; barrière d’expiration (`SEC-01`) ; séparation stricte des contextes Personnel et Administration. | Toutes les restrictions de rôle et de tenant sont appliquées côté Rust ; retrait immédiat des données et fermeture SSE sur `403`/révocation. | Tests front (`473` tests) + vérifications navigateur live (aucun jeton en URL ni `localStorage`). |
| **Secrets de contrôle** | Dossiers privés `0700`, credentials `0600`, projections de montage dédiées (`mounted-secrets/native-binding`) ; sources privées jamais montées dans un worker. | Le dashboard ne détient aucune clé broker/worker ; un worker ne reçoit ni identité humaine/broker ni socket moteur. | Tests `runtime_operations`, `runtime_security` et inspection des montages. |
| **Ports** | Publication explicite sur loopback `127.0.0.1:4000` (dashboard) et `127.0.0.1:8787` (gateway). | Hôte local par défaut. | Inspection Compose / `lsof` / `ss`. |
| **TLS externe & stockage** | HTTPS `rustls` vérifié pour Jev TypeSafe et OIDC (refus des URLs HTTP distantes et redirections) ; MySQL 8.4 durci TLSv1.3 (`REQUIRE SSL`) et mTLS X.509 (`REQUIRE X509`). | Appels Jev/OIDC distants et stockage MySQL distant. | Tests TLS/mTLS (`tests/e2e/mysql/`, `local-ai/TLS.fr.md`). |
| **Transport interne local** | HTTP sur réseau interne dédié et loopback local par défaut (sans prétendre au chiffrement de ce tronçon local). | Stack locale uniquement ; toute exposition distante exige TLS/mTLS dédié. | Audit de topologie réseau et configuration ingress. |
| **Confinement worker** | UID/GID non privilégié (`1000:1000`), `--pull=never`, toutes capacités retirées, `no-new-privileges`, racine en lecture seule (`readonly`). | Processus et descendants du worker. | `docker/podman inspect` + tests runtime. |
| **Isolation moteur** | Aucun socket Docker/Podman monté ; aucun mode `privileged`, `host PID` ni `host network`. | Tous les conteneurs applicatifs. | Inspection mounts, `cap_add`, `privileged`, `network_mode`. |
| **Isolation projet & chemins** | Volume de session alimenté par copie filtrée (`.env` et fichiers de contrôle exclus) ; original jamais monté ; refus des traversées, liens symboliques et entrées spéciales ; export sur descripteurs de répertoire vers une destination **neuve** (`0644`, bits d’exécution retirés). | Import de workspace et export `broker export`. | Tests `runtime_security`, `runtime_races`, `audit_workspace_export`. |
| **Réseau worker** | `network=none` par défaut ; profils broker V1 `owned_execution` fermés à `network=none`. | Tous les workers V1. | Un essai réseau échoue en `none` ; le sidecar egress runtime est hors V1. |
| **Ressources** | Limites CPU, RAM, PID, `tmpfs` et échéance durable (`broker` Full3). | Chaque worker. | Inspection conteneur + tests de saturation. |
| **Audit indépendant & masquage** | Base par tenant (SQLite **Store15/Store16** ou MySQL) hors de portée du worker ; masquage des secrets reconnus avant persistance et diffusion SSE. | Gateway et flux temps réel. | Tests de masquage (des secrets arbitraires inconnus ne sont pas universellement détectables). |
| **Durcissement front** | Rendu DOM textuel (`textContent`), zéro dépendance npm runtime, zéro style inline, CSP stricte incluant `form-action 'none'`. | Protection XSS et injection depuis les logs/sorties agents. | Tests front + en-têtes HTTP dashboard. |
| **Saturation & intégrité** | Plafond fail-closed avant exécution ; chaînage cryptographique SQLite vérifié au démarrage et à la demande (`verify-audit`, `GET /api/v1/human/admin/integrity`) ; verrouillage sur corruption. | Détection d’altération partielle. | Tests d’altération + `verify-audit`. |
| **Checkpoints & rétention** | Signature hors ligne Ed25519 et détection anti-rollback avec ancre externe (`ai-guard-audit-checkpoint`) ; sauvegarde vérifiée (`audit-backup`) et archivage/rétention hors ligne sans rupture de chaîne (`audit-retention` sur Store15). | Stores SQLite natifs sur chemins hôte. | Tests `audit_signed_checkpoint_cli`, `audit_retention_cli`. |

---

## Limites explicites

- **Ce qu’une politique ne garantit pas :** une regex sur `rm` n’est pas une sandbox ; un interpréteur peut effectuer la même action autrement. L’allowlist `strict` porte sur des invocations exactes, et les parseurs de sortie restent déclaratifs (ils n’interceptent aucun syscall). Voir [compatibility.md](compatibility.md).
- **Secrets de fournisseurs :** un worker ne reçoit jamais automatiquement les identifiants ou caches OAuth/keychain du poste. Les secrets transmis explicitement restent accessibles au code exécuté dans ce worker ; le masquage réduit les fuites dans les logs sans remplacer l’isolation.
- **Corruption et reprise :** en cas de corruption détectée, conserver une copie de diagnostic et ne jamais régénérer automatiquement la base ni les clés. Le redémarrage du dashboard n’interrompt ni les contrôles ni la persistance d’audit. Une panne d’audit bloque toute nouvelle exécution (fail-closed, sans repli non journalisé).

## Signaler une vulnérabilité

Ne pas ouvrir d’issue publique. Signaler toute faille en privé via les GitHub Security Advisories : voir [SECURITY.fr.md](../SECURITY.fr.md) ([EN](../SECURITY.md)).
