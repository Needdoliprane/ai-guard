# Guide Express de Test V1 — `ai-guard` (10 Minutes Chrono)

> **Règle Zéro-Secret stricte** : ce guide commité dans Git ne contient **aucun mot de passe, jeton, clé privée ni secret**. Les identifiants privés de recette sont lus exclusivement depuis vos fichiers locaux non versionnés (`QUICK_TEST.local.md` à la racine du dépôt et `/Volumes/personal_folder/ovtp-ops/.state/`).
> **Référence vidéos 1080p** : chaque parcours renvoie vers les vidéos Full HD 1080p (`66` démos incl. 4 nouvelles démos phares M86 `59..62` 100 % manuelles + `5` reels cinéma = **`71/71` MP4 `1920×1080` H.264 High 30 fps `AAC 48 kHz` stéréo `+faststart`**, `66/66` miniatures `1920×1080`, `555` PNGs, `0` `.webm`, `0` secret sur `566` fichiers) répertoriées dans [`/Volumes/Home/MacStudioData/demo/ai-guard/INDEX.md`](/Volumes/Home/MacStudioData/demo/ai-guard/INDEX.md) et consultables hors ligne dans [`SHOWCASE.html`](/Volumes/Home/MacStudioData/demo/ai-guard/SHOWCASE.html) ([`showcase.html`](/Volumes/Home/MacStudioData/demo/ai-guard/showcase.html)).
>
> **Top 3 Vidéos Phares 1080p recommandées pour un tour express** :
> 1. **[Master Product Showcase v13 (6m02s · 42 chapitres · AAC 48 kHz)](/Volumes/Home/MacStudioData/demo/ai-guard/00-ai-guard-master-showcase-1080p.mp4)** (`362.7 s`) — Vue panoramique complète incluant M86 (`59..62`), M80 (7 vues `egress_*`), M75 Opus/Astra, M74 OVPT §0, panne d'audit, Ed25519, MySQL 8.4 mTLS, 3 moteurs Jev, Podman rootless, OIDC PKCE et Kill-Switch chirurgical.
> 2. **[Démo 59 — Blocage de site prouvé en direct, médiateur `web-egress-mediator`, révocation & `RES-011/012` (1m46s)](/Volumes/Home/MacStudioData/demo/ai-guard/59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012/demo.mp4)** (`106.1 s`) — Politique egress saisie à la main, refus SSRF & proxy live, autorisation temporaire, révocation, kill-switch et horodatages distincts `quota-read-at` / `allocation-read-at`.
> 3. **[Démo 60 — MySQL 8.4 TLS + mTLS owned vs SQLite Store15 (1m10s)](/Volumes/Home/MacStudioData/demo/ai-guard/60-m86-mysql84-centralized-tls-mtls-owned-vs-sqlite-store15-live/demo.mp4)** (`70.1 s`) *(voir aussi [Démo 61 — Clients IA & 3 moteurs Jev](/Volumes/Home/MacStudioData/demo/ai-guard/61-m86-all-ai-clients-claude-codex-unleash-ws-and-3-jev-engines-live/demo.mp4) et [Démo 62 — Tous les déploiements](/Volumes/Home/MacStudioData/demo/ai-guard/62-m86-full-deployments-oss-docker-podman-rootless-k8s-dev-qa-and-g09-g10/demo.mp4))* — Stockage centralisé MySQL 8.4 TLS/mTLS + refus trigger étranger fail-closed vs SQLite Store15.

---

## 1. Tableau des URLs Live (Local, K8s DEV & K8s QA)

| Environnement | Service / Surface | URL exacte | Notes d'accès & TLS |
|---|---|---|---|
| **Local Complet (`ai-guard-live`)** | Dashboard OVPT HTTPS (OIDC + Jev Réel) | `https://127.0.0.1:18444/` | PKCE S256 via `ovtp-ops` ; loopback HTTP interne `http://127.0.0.1:14000/`, Gateway `http://127.0.0.1:18787/healthz` |
| **Local OSS (`ai-guard-oss`)** | Dashboard OVPT HTTPS (`rust-rules`, 0 clé cloud) | `https://127.0.0.1:18446/` | Édition open-source autonome ; loopback HTTP `http://127.0.0.1:14006/`, Gateway `http://127.0.0.1:18788/healthz` |
| **Local SSO (`ovtp-ops`)** | Keycloak OIDC (realm `ai-guard`) | `https://sso.ovpt.test:18440/realms/ai-guard` | Console admin loopback uniquement : `https://sso.ovpt.test:18441/admin/` |
| **K8s DEV** (`LB 192.168.1.215`) | Dashboard OVPT `ai-guard` | `https://ai-guard.dev.k8s.home.arpa/` | `4/4` pods (`gateway`, `dashboard`, `ingress`, `ai-guard-web-egress`) · Harbor LAN `sha-f66f0928e647@sha256:4a28b27c...` (`v1.0.0`) · CA `homelab-dev-ca.crt` |
| **K8s DEV** | Proxy UI Workspace dédié (`OPUS-033`) | `https://ws-ai-guard.dev.k8s.home.arpa/` | Origine strictement distincte du dashboard admin (composant wildcard opt-in : `https://w-<uuid>.ws.ai-guard.dev.k8s.home.arpa/`) |
| **K8s DEV Airgap** (`ai-guard-airgap`) | Dashboard OVPT `ai-guard` **Stack 2 Airgap B2B** | `https://ai-guard-airgap.dev.k8s.home.arpa/` | `3/3` pods (`gateway`, `dashboard`, `ingress`), `0` egress Internet, `0` port `53` L4 (`CLD-011`), IA locale mTLS `nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-2GB` (`ovtp-local-llm:8443`) · Harbor LAN `sha-f66f0928e647@sha256:4a28b27c...` (`v1.0.0`) |
| **K8s DEV Airgap** (`ai-guard-airgap`) | Proxy UI Workspace dédié Airgap (`OPUS-033`) | `https://ws-ai-guard-airgap.dev.k8s.home.arpa/` | Origine dédiée Stack 2 (`401` sans cookie sur `/ui-proxy/workspaces/<uuid>/`, `404` sur `/auth/oidc/status`) |
| **K8s DEV** | Keycloak OIDC DEV (`ai-guard`) | `https://sso.dev.k8s.home.arpa/realms/ai-guard` | Console admin : `https://sso-admin.dev.k8s.home.arpa/admin/` |
| **K8s DEV** | Services pairs (Scribe / AIFM) | `https://scribe.dev.k8s.home.arpa/` · `https://aifm.dev.k8s.home.arpa/` | Même realm/CA `homelab-dev-ca.crt` |
| **K8s DEV** | VictoriaLogs (`ovtp-logging`) | `http://127.0.0.1:9428/select/vmui/` *(via port-forward)* | Service interne uniquement : `kubectl --context dev -n ovtp-logging port-forward svc/victoria-logs 9428:9428` |
| **K8s QA** (`LB 192.168.1.230`) | Dashboard OVPT `ai-guard` (**HA 2 réplicas**) | `https://ai-guard.qa.k8s.home.arpa/` | `7/7` pods (`dashboard 2/2`, `ingress 2/2`, `ai-guard-web-egress 2/2`, `gateway 1/1`) · Docker Hub public `sha-f66f0928e647@sha256:4a28b27c...` (`v1.0.0`) |
| **K8s QA** | Proxy UI Workspace dédié (`OPUS-033`) | `https://ws-ai-guard.qa.k8s.home.arpa/` | Retourne `401 missing_session_cookie` sur `/ui-proxy/workspaces/` sans cookie et `404` sur `/auth/oidc/status` |
| **K8s QA Airgap** (`ai-guard-airgap`) | Dashboard OVPT `ai-guard` **Stack 2 Airgap B2B (HA 2 réplicas)** | `https://ai-guard-airgap.qa.k8s.home.arpa/` | `5/5` pods (`dashboard 2/2`, `ingress 2/2`, `gateway 1/1`), `0` egress Internet, `0` port `53` L4 (`CLD-011`), IA locale mTLS `nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-2GB` · Docker Hub `sha-f66f0928e647@sha256:4a28b27c...` (`v1.0.0`, même digest que DEV et Stack 1) |
| **K8s QA Airgap** (`ai-guard-airgap`) | Proxy UI Workspace dédié Airgap (`OPUS-033`) | `https://ws-ai-guard-airgap.qa.k8s.home.arpa/` | Origine dédiée Stack 2 (`401` sans cookie sur `/ui-proxy/workspaces/<uuid>/`, `404` sur `/auth/oidc/status`) |
| **K8s QA** | Keycloak OIDC QA (**HA 2 réplicas**) | `https://sso.qa.k8s.home.arpa/realms/ai-guard` | Console admin : `https://sso-admin.qa.k8s.home.arpa/admin/` |
| **K8s QA** | Services pairs (Scribe / AIFM) | `https://scribe.qa.k8s.home.arpa/` · `https://aifm.qa.k8s.home.arpa/` | CA `homelab-qa-ca.crt` |
| **K8s QA** | VictoriaLogs (`ovtp-logging`) | `http://127.0.0.1:9428/select/vmui/` *(via port-forward)* | `kubectl --context qa -n ovtp-logging port-forward svc/victoria-logs 9428:9428` (`POST /select/logsql/query`) |

### Rappel `/etc/hosts` local macOS (si non déjà présent)

```text
127.0.0.1     sso.ovpt.test
192.168.1.215 ai-guard.dev.k8s.home.arpa ws-ai-guard.dev.k8s.home.arpa ai-guard-airgap.dev.k8s.home.arpa ws-ai-guard-airgap.dev.k8s.home.arpa sso.dev.k8s.home.arpa sso-admin.dev.k8s.home.arpa scribe.dev.k8s.home.arpa aifm.dev.k8s.home.arpa
192.168.1.230 ai-guard.qa.k8s.home.arpa  ws-ai-guard.qa.k8s.home.arpa  ai-guard-airgap.qa.k8s.home.arpa  ws-ai-guard-airgap.qa.k8s.home.arpa  sso.qa.k8s.home.arpa  sso-admin.qa.k8s.home.arpa  scribe.qa.k8s.home.arpa  aifm.qa.k8s.home.arpa
```

---

## 2. Carte des Comptes de Test, Rôles & Workspaces (Zéro Mot de Passe en Clair)

> **Où récupérer les mots de passe en local** :
> - Pack local non versionné : `QUICK_TEST.local.md` (à la racine du dépôt `ai-guard`, ignoré par Git)
> - Recettes Ops par environnement : `/Volumes/personal_folder/ovtp-ops/.state/recipe-local.json`, `/Volumes/personal_folder/ovtp-ops/.state/recipe-dev.json`, `/Volumes/personal_folder/ovtp-ops/.state/recipe-qa.json`
> - Identifiants d'administration Keycloak : `/Volumes/personal_folder/ovtp-ops/.state/admin-credentials.json`

| Périmètre / Tenant | Login(s) | Rôle applicatif (`ai-guard-api`) | Workspaces métier (`ovpt.workspaces.v1`) | Cas d'usage à tester |
|---|---|---|---|---|
| **Administration globale** | `admin`, `admin-ai-guard` | `admin-ai-guard` (Administration + Personal) | Tous les workspaces du tenant courant | Vue 360°, intégrité d'audit, quotas, kill-switch, Egress |
| **Entreprise A** (*Astérive Instruments*, mapping OIDC `groups`) | `admin-entreprise-a` | `admin-ai-guard` | Tenant Entreprise A | Gouvernance Entreprise A, approbations, isolation vs B |
| **Entreprise A** — Pack rôles 1..5 | `user1-a` (Éditeur), `user2-a` (Relecteur), `user3-a` (Opérateur), `user4-a` (Lecteur), `user5-a` (Restreint) | Standard (sans `admin-ai-guard`) | Tenant Entreprise A | Vérifier l'absence d'escalade (`OPUS-030` : 0 vue/kill admin en mode personnel) |
| **Entreprise A** — Multi-workspaces (`groups`) | `ent-a-ws-multi` | Standard | **`W ∈ {Commun (public), B (ws-rh), D (ws-rd)}`** · **Refus strict sur `C (ws-finance)`** | Filtrage workspaces sur 4 vues, kill-switch chirurgical B coupé / D intact |
| **Entreprise A** — Workspace C isolé (`groups`) | `ent-a-ws-finance` | Standard | **`{Commun (public), C (ws-finance)}`** · **Refus strict sur `B`/`D`** | Étanchéité C vs B/D et refus `403` proxy UI croisé |
| **Entreprise B** (*Boréal / Béryl Conseil*, mapping OIDC `affectation`, zéro `groups`) | `admin-entreprise-b` | `admin-ai-guard` | Tenant Entreprise B | Isolation absolue inter-tenant A ↔ B (0 fuite, 404/403 croisés) |
| **Entreprise B** — Pack rôles 1..5 | `user1-b`, `user2-b`, `user3-b`, `user4-b`, `user5-b` | Standard | Tenant Entreprise B | RBAC non-admin sur Entreprise B |
| **Entreprise B** — Multi-workspaces (`affectation`) | `ent-b-ws-multi` (`RH-B`, `Operations-B`), `ent-b-ws-direction` (`Direction-B`) | Standard | Résolution par attribut `affectation` (zéro claim `groups`) + règle `Deny-Wins` | Compatibilité annuaire entreprise sans `groups` |
| **Individuels B2C** | `user1`, `user2`, `user3`, `user4`, `user5` | Standard | Espace personnel autonome `individuel-userN` | Étanchéité B2C (hors Entreprise A et Entreprise B) |
| **Comptes automatisés préservés** | `user-1`, `user-2` | Standard (ne pas supprimer) | Realm `ai-guard` | Recettes CI / OIDC CLI `OPUS-196` |

---

## 3. Cinq Parcours Navigateur « 10 Minutes Chrono »

### Parcours 1 (2 min) — Vue 360°, Charte OVPT §0, `⌘K` & Intégrité Cryptographique à la Demande

1. Ouvrir `https://ai-guard.qa.k8s.home.arpa/` (ou `https://127.0.0.1:18444/`) et se connecter via Keycloak avec `admin` (ou `admin-entreprise-a`), puis choisir **Administration**.
2. Observer la vue d'ensemble 360° (palette OVPT `#FAFAF8` / `#161714` / `#E2F471` / `#5555FF`, 0 bloc vide, 0 UUID brut en façade).
3. Basculer **Clair ↔ Sombre Obsidian** et **FR ↔ EN**, puis appuyer sur **`⌘K` / `Ctrl+K`** pour naviguer vers **Journal d'audit** et **Gouvernance / Configuration**.
4. Cliquer sur **Vérifier l'intégrité de l'audit** (`GET /api/v1/human/admin/integrity`) → constater le verdict cryptographique vert (chaîne Store15 intacte, `0` rupture).
- **Vidéos 1080p correspondantes** : [Démo 01 — Vue locale OSS](/Volumes/Home/MacStudioData/demo/ai-guard/01-local-opensource-overview/demo.mp4) · [Démo 08 — Audit chaîné](/Volumes/Home/MacStudioData/demo/ai-guard/08-audit-chain-and-signed-checkpoints/demo.mp4) · [Démo 14 — Dark Obsidian & EN](/Volumes/Home/MacStudioData/demo/ai-guard/14-mode-dark-en-accessibility-et-keyboard-ux/demo.mp4) · [Démo 22 — Palette ⌘K](/Volumes/Home/MacStudioData/demo/ai-guard/22-command-palette-keyboard-workflows-et-navigation-rapide/demo.mp4)

### Parcours 2 (2 min) — Politique Egress P1/G05, Blocage SSRF `169.254.169.254` & Simulateur 1 Clic

1. Depuis la barre latérale, ouvrir **Sorties réseau (Egress)** puis lancer l'assistant / éditeur de règles.
2. Ouvrir le **Simulateur d'action / Egress** et tester successivement :
   - une destination approuvée (ex. `api.openai.com:443`) → décision **`ALLOW`** motivée ;
   - une cible SSRF cloud metadata **`169.254.169.254:80`** (ou IPv6 loopback `[::1]:8080`) → blocage **`DENY`** fail-closed immédiat avec motif lisible.
3. Tester la passerelle **Simulateur → Egress** et, sur `ai-guard-live` (`:18444`), déclencher une explication IA Opt-in (sans jamais basculer silencieusement de moteur).
- **Vidéos 1080p correspondantes** : [Palier 1 — Egress & Simulateur](/Volumes/Home/MacStudioData/demo/ai-guard/level-1-simple-egress-and-simulator/demo.mp4) · [Démo 04 — 16 règles & anti-SSRF](/Volumes/Home/MacStudioData/demo/ai-guard/04-egress-control-and-simulator/demo.mp4) · [Démo 33 — Matrice Allow/Review/Deny](/Volumes/Home/MacStudioData/demo/ai-guard/33-action-simulator-live-decision-matrix-allow-review-deny/demo.mp4) · [Démo 56 — Passerelle Simulateur & Pagination](/Volumes/Home/MacStudioData/demo/ai-guard/56-m74-owned-session-launch-send-instruction-simulator-handoff-and-journal-pagination/demo.mp4)

### Parcours 3 (2 min) — Isolation Multi-Tenant (A vs B) & Multi-Workspaces (`groups` vs `affectation`, `W ∈ {Commun, B, D}` vs `C`)

1. Ouvrir deux fenêtres privées en parallèle :
   - Fenêtre 1 : se connecter en **`admin-entreprise-a`** (ou **`user1-a`**) → vérifier que seules les données d'**Entreprise A** apparaissent (et que `user1-a` ne voit aucune action d'administration `OPUS-030`).
   - Fenêtre 2 : se connecter en **`admin-entreprise-b`** → vérifier l'isolation totale vis-à-vis d'Entreprise A (zéro ressource partagée).
2. Se connecter ensuite avec **`ent-a-ws-multi`** (`groups`: B `ws-rh` + D `ws-rd` + `public`) puis **`ent-a-ws-finance`** (`C` `ws-finance`) : vérifier les badges/filtres de workspace sur les vues **Sessions**, **Journal**, **Approbations** et **Ateliers** — **`C` reste strictement invisible** depuis `ent-a-ws-multi`.
3. Se connecter avec **`ent-b-ws-multi`** (attribut `affectation` sans claim `groups`) : confirmer la résolution des workspaces Entreprise B et la précédence `Deny-Wins`.
- **Vidéos 1080p correspondantes** : [Démo 26 — Bi-Tenant A vs B](/Volumes/Home/MacStudioData/demo/ai-guard/26-multi-tenant-simultaneous-live-side-by-side-isolation/demo.mp4) · [Démo 37 — Filtres Workspaces 4 vues](/Volumes/Home/MacStudioData/demo/ai-guard/37-data-workspaces-scoping-badges-and-filters-across-4-views/demo.mp4) · [Démo 45 — OIDC `groups` vs `affectation` & Deny-Wins](/Volumes/Home/MacStudioData/demo/ai-guard/45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins/demo.mp4) · [Démo 51 — Replay Cross-Tenant 403](/Volumes/Home/MacStudioData/demo/ai-guard/51-m58-live-multi-tenant-a-vs-b-isolation-cross-tenant-403-and-ux13-14-15/demo.mp4)

### Parcours 4 (2 min) — Ateliers Persistants Unleash, Proxy UI Zero-Trust (`ws-ai-guard`, HMAC v2 `ASTRA-075`) & Kill-Switch Chirurgical

1. Vérifier directement l'isolation d'origine `OPUS-033` en QA/DEV :
   - `https://ws-ai-guard.qa.k8s.home.arpa/ui-proxy/workspaces/` → doit répondre **`401`** (`missing_session_cookie`), jamais la page admin ;
   - `https://ws-ai-guard.qa.k8s.home.arpa/auth/oidc/status` → doit répondre **`404`** (aucune route admin exposée sur l'origine workspace).
2. Dans **Sessions / Ateliers persistants** (en local sur `ai-guard-live` `:18444` ou via le rejeu Démo 44/57), observer :
   - le stockage exact des checkpoints (`SUM(size_bytes)`, `OPUS-036`) remis à `0` après destruction ;
   - le **Kill-Switch chirurgical sur le workspace `B`** : la session WebSocket du workspace `B` coupe immédiatement (`1008` / `403`) tandis que le workspace `D` reste 100 % opérationnel ;
   - la propagation de `data_workspace_id` (`ASTRA-130`) dans le Journal d'audit.
- **Vidéos 1080p correspondantes** : [Démo 03 — Atelier persistant & Proxy UI](/Volumes/Home/MacStudioData/demo/ai-guard/03-persistent-long-session-unleash/demo.mp4) · [Démo 38 — Kill-Switch B coupé / D actif](/Volumes/Home/MacStudioData/demo/ai-guard/38-surgical-data-workspace-killswitch-b-cut-d-alive/demo.mp4) · [Démo 44 — Double Proxy Live & 3 Checkpoints](/Volumes/Home/MacStudioData/demo/ai-guard/44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints/demo.mp4) · [Démo 57 — Clôture Opus 5.5 + Astra 6.3](/Volumes/Home/MacStudioData/demo/ai-guard/57-m75-opus-astra-closure-v2-proxy-and-resilience/demo.mp4)

### Parcours 5 (2 min) — Approbations Humaines GuardPort v1.1, Résilience Fail-Closed & VictoriaLogs QA

1. Ouvrir **Approbations** : examiner une demande corrélée GuardPort v1.1 (ou rejouer le scénario 6 local `make example-guardport-unleash`), approuver ou refuser et constater la trace immuable immédiate dans **Journal d'audit**.
2. Vérifier en 10 secondes la santé K8s QA & les logs NDJSON structurés (zéro secret, `100 %` JSON) :
   ```sh
   source ~/homelab-k8s/env.sh
   kubectl --context qa -n ai-guard get pods -o wide
   python3 -B /Volumes/personal_folder/ovtp-ops/scripts/verify-k8s-ha.py --audit-only --env qa
   python3 -B /Volumes/personal_folder/ovtp-ops/scripts/verify-k8s-logs.py --env qa
   ```
3. *(Optionnel)* Ouvrir VictoriaLogs QA en local (`kubectl --context qa -n ovtp-logging port-forward svc/victoria-logs 9428:9428` → `http://127.0.0.1:9428/select/vmui/`) et filtrer `k8s_namespace:="ai-guard"` pour constater les lignes NDJSON structurées (`OPUS-113` / `ASTRA-126` / `ASTRA-130`).
- **Vidéos 1080p correspondantes** : [Démo 05 — Approbation GuardPort & Jev](/Volumes/Home/MacStudioData/demo/ai-guard/05-human-approval-and-jev/demo.mp4) · [Démo 28 — Crypto, Tamper & Anti-Rejeu](/Volumes/Home/MacStudioData/demo/ai-guard/28-guardport-v11-crypto-replay-tamper-et-approval-race/demo.mp4) · [Démo 53 — Panne Audit 503 Fail-Closed & Révocation d'Urgence](/Volumes/Home/MacStudioData/demo/ai-guard/53-m58-live-audit-outage-fail-closed-and-emergency-revocation-recovery/demo.mp4) · [Palier 4 — « Config de l'Enfer » 25 étapes](/Volumes/Home/MacStudioData/demo/ai-guard/level-4-stress-25-steps-hell-config/demo.mp4)

---

## 4. Commandes Express de Prise en Main Locale (Hors Homelab)

Si vous testez sur un poste neuf sans homelab K8s, 3 commandes suffisent ([guide complet](quickstart.md) · [EN](quickstart.en.md)) :

```sh
make doctor       # Vérifie Rust, Node, Docker/Podman, OpenSSL 3 et ports libres
make quickstart   # Initialise en 0700, démarre pile locale + smoke test verify-audit
make demo         # Action autorisée + SSRF 169.254.169.254 bloqué + audit cryptographique
```

Pour découvrir les 7 scénarios exécutables en une commande : `make examples` ([catalogue FR](../examples/README.fr.md) · [EN](../examples/README.md)).
Pour arrêter proprement sans perdre vos données ni votre audit : `make down`.
