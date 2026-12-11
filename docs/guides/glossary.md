# Glossaire simple `ai-guard`

[Guide 5 min](../quickstart.md) · [Choisir son déploiement](choosing-your-deployment.md) · [Dépannage](troubleshooting.md)

Les termes clés du projet expliqués sans jargon inutile.

| Terme | En clair (1 à 2 phrases) |
|---|---|
| **Gateway** | Le cerveau central en Rust (`:8787`). Il authentifie les utilisateurs, applique les politiques de sécurité/RBAC, évalue les demandes d'actions et écrit l'audit avant tout effet. |
| **Dashboard** | L'interface Web OVPT servie par Rust (`:4000`). Elle parle uniquement aux API autorisées du Gateway, ne stocke aucun secret du contrôle et s'adapte automatiquement à vos droits. |
| **Broker** | L'exécutant de confiance en Rust côté hôte. Il copie votre projet de manière filtrée (sans `.env`), lance le worker confiné (`network=none`), supervise son cycle de vie et exporte le résultat vers un dossier neuf. |
| **Worker** | Le conteneur ou Pod isolé où tourne un agent IA (Codex, Claude Code, Unleash) ou une commande. Il n'a **aucun secret du contrôle**, pas d'accès réseau par défaut et jamais de montage direct de votre dépôt original. |
| **Egress P1/G05** | Le filtrage strict des sorties réseau des workers : tout est bloqué par défaut (IP privées, métadonnées cloud `169.254.169.254`, hôte, domaines inconnus), seules les destinations explicitement autorisées passent via le relais médié (`connect-permits`). |
| **Store15 / Store16** | Les formats natifs de base SQLite par tenant : chaque événement d'audit est chaîné cryptographiquement au précédent (détection de falsification via `verify-audit` et checkpoints signés Ed25519). Store16 ajoute la politique Egress native. |
| **Mode 1 — Standalone** | Le mode par défaut d'`ai-guard` : plan de contrôle autonome local ou entreprise avec UI 360°, comptes locaux ou SSO OIDC, broker Docker/Podman/Kubernetes. |
| **Mode 2 — AIFM-023** | Façade machine opt-in (`--aifm-config`) exposant `/api/v1/installations/*` pour orchestrer des Jobs Kubernetes durcis et un Warm-Pool de Pods vierges pour AIFM. Fermée en `404` opaque si non activée. |
| **Mode 3 — GuardPort v1.1** | Façade machine opt-in (`--guard-v1-config`) en TLS 1.3 + mTLS + HMAC RFC 8785 JCS permettant à **Unleash** de demander une autorisation (`allow` / `deny` / `require_approval`) avant chaque action sensible. |
| **Session longue persistante** | Un conteneur dédié à un seul tenant et un seul propriétaire (`agentsandbox persistent-session`), conservant son `/workspace` entre plusieurs commandes, avec checkpoints SHA-256, détachement/réattachement et révocation instantanée. |
| **Kill-switch / Révocation** | Mécanisme d'arrêt d'urgence immédiat (`POST /v1/revocations` ou `persistent-session revoke`) : coupe instantanément les permis réseau, bloque toute future évaluation et détruit le conteneur/Pod concerné, en survivant même à un redémarrage à froid. |
| **Fail-closed (échec fermé)** | Principe de sécurité fondamental : si l'audit, la politique, un certificat ou une autorisation est indisponible ou ambigu, l'action est **refusée** (jamais autorisée par défaut). Seule exception : la révocation/déconnexion qui retire un accès n'est jamais bloquée. |
