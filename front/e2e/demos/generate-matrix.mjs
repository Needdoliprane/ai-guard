#!/usr/bin/env node
/** Observations v2 de la campagne et inventaire historique M86. */
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..", "..");
import { requireDemoEvidence } from "./demo-evidence.mjs";
const DEMO_ROOT = process.env.AI_GUARD_DEMO_OUT_DIR || "/Volumes/Home/MacStudioData/demo/ai-guard";
const COVERAGE_PATH = join(REPO_ROOT, "front", "e2e", "interactive-coverage.json");

function loadProbes() {
  const dirs = readdirSync(DEMO_ROOT, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  const out = [];
  for (const slug of dirs) {
    const p = join(DEMO_ROOT, slug, "backend-probes.json");
    if (!existsSync(p)) throw new Error(`Missing demo report for ${slug}`);
    out.push({ slug, data: requireDemoEvidence(slug, JSON.parse(readFileSync(p, "utf8"))) });
  }
  return out;
}

function main() {
  const coverage = JSON.parse(readFileSync(COVERAGE_PATH, "utf8"));
  const probes = loadProbes();
  if (!probes.length) throw new Error("No demo reports to summarize");
  const nowIso = new Date().toISOString();

  const totalControls = coverage.controls.length;
  const totalDemos = probes.length;
  const passingDemos = probes.filter((p) => p.data.verdict === "PASS").length;
  const totalOracleProbes = probes.reduce((s, p) => s + (p.data.counts?.probes ?? 0), 0);
  const failedOracleProbes = probes.reduce((s, p) => s + (p.data.counts?.probes_failed ?? 0), 0);
  const totalGeoShots = probes.reduce((s, p) => s + (p.data.counts?.geometry_shots ?? 0), 0);
  const failedGeoShots = probes.reduce((s, p) => s + (p.data.counts?.geometry_failed ?? 0), 0);
  const mp4Verified = probes.filter((p) => p.data.video_ffprobe?.pass === true).length;

  const features = [
    {
      id: "F01",
      feature: "Mode local Open-Source épuré & adaptatif",
      zero_cheat: true,
      branches: {
        B1_nominal: "01-local-opensource-overview (1080p) + e2e/01-admin-adaptive-ux",
        B2_edit_delete: "Changement contexte + réinitialisation onboarding + thème Clair/Sombre",
        B3_validation_unicode: "Saisie jeton local + rejet token expiré/invalide + recherche Unicode",
        B4_rbac_isolation: "Masquage adaptatif des sections Entreprise/K8s non activées",
        B5_resilience: "F5 purge bearer mémoire (localStorage===0, sessionStorage===0)",
        B6_workspaces_hybrides: "Mode Local OSS (`local_compose`) 100 % épuré : 0 sélecteur/filtre/panneau workspace entreprise parasite (Demos 40 & 42)",
      },
      oracles: ["UI", "Backend NDJSON", "Docker Compose OSS", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F02",
      feature: "Contrôle d'egress manuel (16+ règles), anti-SSRF, assistant IA & simulateur 1 clic",
      zero_cheat: true,
      branches: {
        B1_nominal: "04-egress-control-and-simulator + 42-m58-manual-egress (16 règles saisies à la main à l'écran) + level-1 + level-2",
        B2_edit_delete: "Édition à chaud, retrait de règle, révocation politique & import en masse dédié (level-4)",
        B3_validation_unicode: "Blocage SSRF 169.254.169.254:80, loopback 127.0.0.1:22, RFC1918 10.0.0.5:443 + champs vides",
        B4_rbac_isolation: "Politique scopée tenant strict (refus cross-tenant 403, non-admin lecture seule)",
        B5_resilience: "auto_applied=false (0 auto-application IA), persistance serveur & double-clic protégé",
        B6_workspaces_hybrides: "Politique egress appliquée au périmètre `(tenant_id, data_workspace_id)` + filtre journal egress par workspace (Demo 42 + M54)",
      },
      oracles: ["UI", "Backend /api/v1/human/egress/policies", "OpenAI + Anthropic RAM", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F03",
      feature: "Sandboxes Éphémères & Preuves d'Isolation (Mode 2 AIFM + GuardPort v1.1)",
      zero_cheat: true,
      branches: {
        B1_nominal: "12-interconnexion-aifm-mode2 + 43-m58-fluid-ephemeral-and-persistent (PROVISIONING -> RUNNING -> AWAITING_APPROVAL -> RESUMING -> DESTROYING -> DESTROYED)",
        B2_edit_delete: "Arrêt d'urgence depuis le Dashboard + InspectionDrawer + filtres cycle de vie & workspace",
        B3_validation_unicode: "Génération périmée 409, payload divergent 409, digest/profil invalide 400",
        B4_rbac_isolation: "Approbation humaine locale obligatoire (Allow = 1 effet, Deny/rejeu = 0 effet), refus policy_admin 403",
        B5_resilience: "Pod 1 détruit pendant attente humaine, Pod 2 UID distinct, 0 pod résiduel confirmé SQLite + K8s + F5",
        B6_workspaces_hybrides: "Scoping immuable `(tenant_id, data_workspace_id)` (`ws-rh` → `RH` vs `ws-rd` → `R&D`), labels `ovpt.io/data-workspace-id` & refus cross-workspace 403 (Demo 43)",
      },
      oracles: ["UI Stepper 6 étapes", "SQLite aifm_control", "GuardPort v1.1 + K8s TLS", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F04",
      feature: "Sessions longues persistantes & Workspaces Unleash Zero-Trust",
      zero_cheat: true,
      branches: {
        B1_nominal: "03-persistent-long-session-unleash + 43-m58-fluid-ephemeral-and-persistent + 44-m58-surgical-killswitch",
        B2_edit_delete: "Pause -> Reprise Gen #2 -> 3 checkpoints SHA-256 consécutifs -> Arrêt & suppression volume",
        B3_validation_unicode: "Commandes vides/guillemets non fermés rejetées avant envoi + nom UTF-8 Élodie Préférences",
        B4_rbac_isolation: "Isolation tenant/propriétaire stricte (Entreprise B 403), proxy cookie __Secure- + 7 en-têtes HMAC signés",
        B5_resilience: "Double-clic Démarrer/Pause/Arrêter -> 1 seul effet, brouillons isolés par session+epoch, coupure WS+SSE immédiate",
        B6_workspaces_hybrides: "Moindre privilège B ≠ D : ticket proxy UI lié à `(tenant_id, data_workspace_id, actor_id, persistent_workspace_id)` + en-tête HMAC `X-AIGuard-Data-Workspace-Id` (Demos 39, 43, 44)",
      },
      oracles: ["UI", "SQLite + Podman runtime (0 résidu)", "Unleash proxy HTTP/WS/SSE", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F05",
      feature: "Approbations humaines locales & arbitrage Jev (Rust-rules + Jev réel + OpenAI/Anthropic)",
      zero_cheat: true,
      branches: {
        B1_nominal: "05-human-approval-and-jev + 43-m58 + level-2 + aud_guard_001_and_006 (Rust APFS)",
        B2_edit_delete: "Décision Approuver vs Refuser avec motif obligatoire + révocation immédiate",
        B3_validation_unicode: "evaluation_id > 128 chars / caractères spéciaux isolés + libellés humanisés UX-02 (`Publication Git distante`)",
        B4_rbac_isolation: "Approbation locale humaine autoritaire (0 élévation depuis lecture/viewer)",
        B5_resilience: "Atomicité SQLite face à la course approve vs deny + consommation at-most-once",
        B6_workspaces_hybrides: "Événements GuardPort v1.1 scopés `data_workspace_id` : badge lisible (`RH`/`R&D`) visible en attente et historique + révocation `data_workspace:<id>` (Demos 39, 42, 43)",
      },
      oracles: ["UI", "SQLite GuardPort + audit chaîné", "Jev Réel + GuardPort v1.1", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F06",
      feature: "Kill-Switch temps réel & révocation (y compris sous indisponibilité d'audit)",
      zero_cheat: true,
      branches: {
        B1_nominal: "06-live-kill-switch-and-revocation + 44-m58-surgical-killswitch + hyp_sys_022_073 (audit=unavailable signé HMAC)",
        B2_edit_delete: "Révocation agent/session/workspace + fermeture immédiate WS/SSE + reprise ultérieure",
        B3_validation_unicode: "Schéma fermé guard-v1-revocation.schema.json rejette null, valeurs inconnues et champs extra",
        B4_rbac_isolation: "Seul rôle autorisé révoque son périmètre ; Session B non impactée par arrêt Session A",
        B5_resilience: "Survie au cold-restart SQLite + coupure instantanée flux lents /slow-http et WebSockets RFC 6455",
        B6_workspaces_hybrides: "Deny-Wins chirurgical par `(tenant_id, data_workspace_id)` : B coupé instantanément (WS code 1008 + HTTP 403), D 100 % vivant sur Session 2 (Demos 38 & 44)",
      },
      oracles: ["UI", "SQLite + KillSwitchCoordinator", "Unleash GuardPort + Proxy", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F07",
      feature: "Isolation multi-tenants, quotas & gouvernance RBAC (Entreprise A vs B + Individuel)",
      zero_cheat: true,
      branches: {
        B1_nominal: "07-multi-tenant-isolation-and-quotas + 11-rbac-memberships-and-governance + level-3",
        B2_edit_delete: "Édition appartenances/capacités/partages + rafraîchissement post-mutation UsersView",
        B3_validation_unicode: "Refus capacité réservée contrôle + pagination curseur opaque",
        B4_rbac_isolation: "Entreprise B (Boréal) 403 sur Astérive (0 fuite, 0 mutation), user-1 isolé en vue personnelle",
        B5_resilience: "Révocation droits en direct retire immédiatement les données devenues interdites",
        B6_workspaces_hybrides: "Quotas par `(tenant_id, data_workspace_id)` bornés au tenant + mapping OIDC `workspace_claim_paths = [\"groups\", \"affectation\"]` sans jamais affaiblir `tenant_id` (Demos 40 & 42)",
      },
      oracles: ["UI", "Keycloak OIDC PKCE S256 + SQLite", "Multi-tenants A/B", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F08",
      feature: "Chaîne d'audit SHA-256 signée, checkpoints, export & journaux NDJSON OVPT",
      zero_cheat: true,
      branches: {
        B1_nominal: "08-audit-chain-and-signed-checkpoints + 44-m58 + audit_signed_checkpoint (51/51 Rust)",
        B2_edit_delete: "Rotation clé endossée, export paginé + gestion d'erreur pagination JournalView",
        B3_validation_unicode: "Détection falsification / rollback / fork + 0 secret dans logs NDJSON",
        B4_rbac_isolation: "Export audité et borné aux droits effectifs du contexte",
        B5_resilience: "Intégrité vérifiée après redémarrage à froid + verify-k8s-logs.py DEV & QA 100.0% JSON",
        B6_workspaces_hybrides: "Chaque entrée Store15 signée + logs NDJSON `ovtp-logging` portent `data_workspace_id` + filtre audit & exports OWASP par workspace (Demos 37, 41, 44)",
      },
      oracles: ["UI", "SQLite + Ed25519 checkpoints + VictoriaLogs", "DEV & QA K8s", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F09",
      feature: "Stockage Entreprise SQLite vs MySQL 8.4 TLS, Kubernetes DEV/QA & Local Pro",
      zero_cheat: true,
      branches: {
        B1_nominal: "02-auto-provisioning-cloud-k8s + 09-enterprise-storage-mysql-vs-sqlite + 10-local-pro-confinement",
        B2_edit_delete: "Provisionnement K8s, bascule warm-pool Lease, profil ha-gateway-mysql Recreate",
        B3_validation_unicode: "Refus RuntimeClass runc, refus symlink/traversal workspace, exclusion GET_LOCK MySQL 8.4.13",
        B4_rbac_isolation: "Local Pro allow_external=false (Seatbelt macOS + seccomp-BPF Linux)",
        B5_resilience: "HA QA scorecard GAP=0 (dashboard 2/2, ingress 2/2, gateway HA-Warm-Recovery)",
        B6_workspaces_hybrides: "Parité schéma SQLite 15/16 + MySQL 14/15 (`data_workspace_id`, `data_workspace_slug`, filtre SQL `mysql_event_selection_filters_by_data_workspace_id`) & labels Pod K8s gVisor (Demo 44)",
      },
      oracles: ["UI", "SQLite + MySQL 8.4.13 + Seatbelt", "Homelab K8s DEV & QA", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F10",
      feature: "Résilience globale (Concurrence, Double-clics, F5, Back/Forward, Coupure réseau, Stress 28 règles)",
      zero_cheat: true,
      branches: {
        B1_nominal: "13-resilience-concurrence-double-clic-et-reprise + level-4-stress-25-steps-hell-config + e2e/08 (setOffline)",
        B2_edit_delete: "Reprise propre après coupure réseau réelle (setOffline), annulation modale, F5 en cours de parcours",
        B3_validation_unicode: "28 destinations (16 manuelles + 9 import + 3 pièges) filtrées sans freeze",
        B4_rbac_isolation: "0 fuite inter-contexte lors des bascules rapides A/B/A",
        B5_resilience: "Double-clic Démarrer/Pause/Arrêter = 1 seul effet, Back/Forward propre, cold-restart SQLite",
        B6_workspaces_hybrides: "3 checkpoints concurrents SQLite/MySQL + double session navigateur B vs D + F5 dur préservant exactement l'état `REVOKED` de B et `RUNNING` de D (Demo 44)",
      },
      oracles: ["UI", "SQLite + Podman + NDJSON logs", "OpenAI + Anthropic + GuardPort", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F11",
      feature: "Internationalisation EN/FR, Mode Sombre Obsidian, WCAG AA Clavier & Responsive 390/768/1920",
      zero_cheat: true,
      branches: {
        B1_nominal: "14-mode-dark-en-accessibility-et-keyboard-ux + 18-responsive-mobile-tablet-et-navigation-adaptive + e2e/09",
        B2_edit_delete: "Bascule FR↔EN instantanée, thème Clair↔Sombre (data-theme), Cmd+K palette & tiroir mobile",
        B3_validation_unicode: "0 débordement horizontal sur 5 vues × 2 viewports (390×844 & 768×1024) × 2 thèmes, 0 label manquant",
        B4_rbac_isolation: "Navigation adaptative respectant exactement les capacités serveur en mobile, tablette et desktop",
        B5_resilience: "Focus visible WCAG AA, fermeture Échap propre, zéro style inline TSX (audit statique 100 %)",
        B6_workspaces_hybrides: "Barres de filtres Workspace accessibles (`aria-pressed`, compteurs `(N)`, cible tactile ≥ 28 px, 0 UUID brut, `RH`/`R&D` lisibles en Clair & Sombre, UX-03 & UX-06)",
      },
      oracles: ["UI (1080p + 768 + 390)", "Static CSS/CSP Audit (m53 unit)", "Live Stack EN/FR + Dark", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F12",
      feature: "Défense Red-Team Adversariale, Exports Durcis OWASP & Matrice Profonde Protocole/Concurrence Rust",
      zero_cheat: true,
      branches: {
        B1_nominal: "15-exports-owasp-audit-et-conformite + 17-adversarial-red-team + 21-full-lifecycle-zero-to-hero",
        B2_edit_delete: "Exports CSV/Markdown anti-formule OWASP (=,+,-,@,Tab,CR) + export JSON egress + intégrité Config",
        B3_validation_unicode: "Rejet Bidi Unicode GuardPort (src/guard_v1/wire.rs), CIDR/SSRF IPv6, path traversal C12, schémas fermés",
        B4_rbac_isolation: "Cross-tenant 403/NotFound (Boréal vs Astérive), anti-CSWSH Origin tierce, Zero-Secret env/redactor",
        B5_resilience: "Course 16 threads Warm-Pool (1 seul gagnant), rejeu 409, cold-restart SQLite, 48/48 démos + 5 Reels Cinéma",
        B6_workspaces_hybrides: "Anti-énumération & refus 403 croisé même utilisatrice (W dans D tentant B), rejet Bidi Trojan-Source scopé workspace & exports OWASP par workspace (Demos 39, 41, 44)",
      },
      oracles: ["UI + Red-Team Live", "Rust M52 (4/4) & M53 (8/8) + Front M52/M53", "GuardPort v1.1 + AIFM + Keycloak", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F13",
      feature: "Productivité Clavier Cmd+K, CRUD Egress Complet, Parcours Utilisateur Standard & Parallélisme 3 Contextes",
      zero_cheat: true,
      branches: {
        B1_nominal: "22-command-palette-keyboard-workflows + 24-rbac-personal-user + 25-egress-wizard-bulk-edit-duplicate-and-revoke + 26-multi-tenant-live",
        B2_edit_delete: "Création Egress 2 hôtes -> Duplication & édition à chaud 3 hôtes -> Inspection -> Révocation retour refus par défaut",
        B3_validation_unicode: "Raccourci ControlOrMeta+k Clair/Sombre, fermeture Échap, simulateur 1 clic, déconnexion zéro-résidu stockage",
        B4_rbac_isolation: "3 contextes live simultanés (Admin A Astérive, Admin B Boréal, Personnel user1) sans aucune fuite croisée",
        B5_resilience: "e2e/10 & e2e/11 PASS (17/17 specs live), Store15 indépendant par tenant, 0 erreur JS/CSP",
        B6_workspaces_hybrides: "Navigation clavier + double session navigateur (Admin + Session 2 vérificatrice) sur espaces `ws-rh` et `ws-rd` (Demos 43 & 44)",
      },
      oracles: ["UI (3 contextes parallèles)", "Keycloak OIDC PKCE S256 + Store15", "Live Stack + Native Binary", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F14",
      feature: "Cryptographie Ed25519, Plafond AIFM CAS 16 Threads, Précédence Kill-Switch, NDJSON OVPT & Cycle Pod 1 → Pod 2",
      zero_cheat: true,
      branches: {
        B1_nominal: "23-session-lifecycle-suspend-resume-pod2-et-quarantine + mandate_54_crypto_audit_policy_and_supervision_matrix (12/12 Rust)",
        B2_edit_delete: "Suspend-for-approval (Pod 1 détruit, 0 résidu) -> Approbation Dashboard -> Reprise Pod 2 UID distinct -> Clôture F5",
        B3_validation_unicode: "Refus tamper 1 octet Ed25519, RFC 8785 JCS + HMAC constant-time, anti-log-forging W3C traceparent, Local Pro loopback strict",
        B4_rbac_isolation: "Plafond privilèges Policy::parse_strict_aifm (blocage shells/interpréteurs/wrappers), isolation croisée Store15 & KillSwitch",
        B5_resilience: "Stress 16 threads CAS LivePolicyHandle & KillSwitchCoordinator, Front Unit 461+ PASS + 4/4 TAP wire",
        B6_workspaces_hybrides: "Préservation du couple `(tenant_id, data_workspace_id)` de Pod 1 à Pod 2 sans élévation ni changement de workspace en reprise (Demo 43 + M54)",
      },
      oracles: ["UI Mode 2 + GuardPort v1.1", "Rust M54 (12/12) + Front Unit", "Ed25519 + SQLite + K8s TLS Emulator", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F15",
      feature: "Résilience Chaos (Offline/Online), GuardPort v1.1 Anti-Forge/Anti-Rejeu, IA Opt-In & Tour Exécutif 360° Obsidian EN",
      zero_cheat: true,
      branches: {
        B1_nominal: "27-chaos-resilience-offline-recovery + 28-guardport-v11-crypto-replay-tamper + 29-ai-assistant-optin-explain + 30-full-enterprise-admin-tour-360",
        B2_edit_delete: "Coupure Chromium setOffline(true) -> reprise sans crash -> remédiation SSRF IA opt-in (auto_applied=false) -> publication propre",
        B3_validation_unicode: "Approbation forgée prématurée bloquée, rejeu post-consommation bloqué fail-closed, 3 checkpoints SHA-256 consécutifs (31 & 44)",
        B4_rbac_isolation: "Sondes API négatives 401/403 anti-CSRF Origin tierce (e2e/13), comptage quotas billable=false, Store15 vérifié après coupure",
        B5_resilience: "e2e/12 & e2e/13 PASS (17/17 specs live), 48/48 démos + 5 Reels Cinéma xfade (53 MP4s 1080p) + WebVTT FR/EN",
        B6_workspaces_hybrides: "Rejeu & forge GuardPort rejetés à l'intérieur du workspace + révocation `data_workspace:<id>` isolée de D (Demos 39, 41, 44)",
      },
      oracles: ["UI (FR/EN + Light/Dark)", "Chromium CDP Offline + GuardPort v1.1 + AI Opt-In", "Live Stack + Native Binary", "Photos 390/768/1920 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F16",
      feature: "Couverture Extrême Property/Fuzz/Chaos/Crypto/K8s/Docker (533 SSRF, 204 JCS, 5 Tamper SQLite, 32 Threads & 461+ Tests Front)",
      zero_cheat: true,
      branches: {
        B1_nominal: "mandate_55_chaos_fuzz_crypto_and_adversarial_matrix (16/16 Rust) + m55-magic-fuzz-contracts-and-state-machine",
        B2_edit_delete: "Durcissement RED->GREEN Redactor Rust (Slack xox[baprs]-, Docker OAT dckr_oat_, HuggingFace hf_) + 5 attaques tamper SQLite Store15",
        B3_validation_unicode: "533 vecteurs IPv4/IPv6/CIDR/mapped/CGNAT/multicast, 204 objets JCS RFC 8785 UTF-16, 100 payloads NDJSON CRLF/ANSI/Bidi, 500 événements SSE",
        B4_rbac_isolation: "HMAC 7 en-têtes proxy UI (mutation de chaque champ rejetée), durcissement Docker & K8s PVC/NetPol/Pod PSS restricted, 35 shells & 60 hôtes Local Pro bloqués",
        B5_resilience: "32 threads Warm-Pool quota ceiling + tombstones cold-restart SQLite, 32 threads KillSwitch chaos, 0 secret & 0 mock",
        B6_workspaces_hybrides: "HMAC 7 en-têtes incluant `X-AIGuard-Data-Workspace-Id` vérifié en temps constant sur serveur proxy Unleash réel (Demo 44 + M54)",
      },
      oracles: ["Rust M55 (16/16)", "Front Unit (461+ PASS + 4/4 TAP wire)", "Ed25519 + SQLite + Docker/K8s Manifests", "Quadruple-Oracle + showcase.html v6"],
      status: "PASS",
    },
    {
      id: "F17",
      feature: "Workspace Anti-Trojan-Source Bidi (CVE-2021-42574), Copie Filtrée & Export Non-Destructif",
      zero_cheat: true,
      branches: {
        B1_nominal: "mandate_56_workspace_relay_provider_broker_and_protocol_fuzz (m56_workspace_*) + durcissement RED->GREEN src/workspace.rs:validate_relative_path",
        B2_edit_delete: "Export vers destination neuve vérifié (diff_manifests), refus d’écrasement destination existante et refus absolu d’écrasement du projet original",
        B3_validation_unicode: "Rejet fail-closed de 12 contrôles Unicode Bidi Trojan Source (RLO/LRO/LRI/RLI/FSI/PDI/LRM/RLM/ALM), traversal ../, backslash, NUL, >4096 octets",
        B4_rbac_isolation: "Exclusion stricte .env & .git, refus fail-closed des symlinks hôtes (/etc/hosts) et blocage d’export contenant tout secret du contrôle sans jamais l’afficher",
        B5_resilience: "Destination rejetée jamais publiée ; noms Unicode légitimes (français, CJK) préservés sans faux-positif",
        B6_workspaces_hybrides: "Contrôles Bidi & non-PII appliqués aux slugs `data_workspace_slug` et actions GuardPort scopées workspace (Demo 41 + M54)",
      },
      oracles: ["Rust M56 (workspace RED->GREEN)", "workspace::tests", "Archive tar + Secret Guard", "Zero-Secret Audit"],
      status: "PASS",
    },
    {
      id: "F18",
      feature: "Fuzzing Protocoles Bas Niveau : HTTP CONNECT Smuggling, Authority 40-Vecteurs, ActivityChannel, Adapters & Providers 4 Modes",
      zero_cheat: true,
      branches: {
        B1_nominal: "mandate_56_workspace_relay_provider_broker_and_protocol_fuzz (HTTP CONNECT, Authority, EgressPolicyV1, ActivityWire, Adapters, Provider, Jev, Policy, Relay)",
        B2_edit_delete: "Intersection tenant∩session EgressPolicyV1, expiration exacte, ValidatedResolution anti-IP privée mixte, 24 threads CAS LivePolicyHandle + divergence réplica",
        B3_validation_unicode: "18 vecteurs smuggling CONNECT (LF/CR nu, Host spoof/dupliqué, Content-Length/TE/Auth, données prématurées, horloge arrière), 40 contournements hex/octal/IDN/port",
        B4_rbac_isolation: "Zéro bascule silencieuse abonnement → API facturée (Codex & Claude), séparation stricte clé Jev vs contrôle, RelaySendV1 anti-spoof tenant/source",
        B5_resilience: "FrameReader async tronqué/poisoned, bounded_payload UTF-8 multi-octets sûr, 30 commandes destructives bloquées par rust-rules, domain-separated HMAC v1 vs v1.1",
        B6_workspaces_hybrides: "Médiation réseau & relais strictement cloisonnés par tenant + workspace, sans jamais relâcher les invariants egress ou d’audit",
      },
      oracles: ["Rust M56 (18/18)", "Front Unit (461+ PASS + 4/4 TAP wire)", "Egress Frontend + Activity Wire + Relay", "clippy -D warnings + cargo deny"],
      status: "PASS",
    },
    {
      id: "F19",
      feature: "Prise en Main 5 Min, Simulateur d’Action Live, Supervision Flotte 360° & Tiroirs Techniques Clavier",
      zero_cheat: true,
      branches: {
        B1_nominal: "32-onboarding-guided-wizard + 33-action-simulator-live-decision-matrix + 34-broker-fleet-supervision (0 squelette UX-05) + e2e/14 & e2e/15",
        B2_edit_delete: "Simulateur d’action multi-cibles (cible légitime vs SSRF 169.254.169.254:80), explication IA opt-in auto_applied=false, 3 onglets supervision",
        B3_validation_unicode: "Concordance build 0.0.1, raccourcis clavier Escape/Cmd+K, filtres supervision, annuaire nominatif et quotas billable=false",
        B4_rbac_isolation: "Tests unitaires Front complets (access-model, delegation ChangeFlow, admin-model, build-identity, human-continuity, oidc-session, session-stop-model)",
        B5_resilience: "0 erreur console/CSP/HTTP et 0 squelette `.ag-skeleton` sur les captures Oracle 4 (UX-05)",
        B6_workspaces_hybrides: "Supervision unifiée compatible multi-workspaces : visibilité des réservations & comptages `billable=false` par périmètre autorisé",
      },
      oracles: ["Playwright E2E Live (17/17)", "Front Unit (461+ PASS)", "Demos 32..34 1080p (0 squelette)", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F20",
      feature: "Preuve Capacité G10 (100 Pods Vierges Durables + Refus 101e), Playbook Incident SOC & Studio Cinéma",
      zero_cheat: true,
      branches: {
        B1_nominal: "35-g10-100-durable-reservations + 36-full-incident-response-detect-isolate-revoke-export-verify + m56_g10_100_durable_warm_pool_pods",
        B2_edit_delete: "Playbook SOC complet : détection workspace actif → snapshot forensique SHA-256 → arrêt d’urgence (remove_volume=false) → intégrité Store15 intacte",
        B3_validation_unicode: "Refus fail-closed 101e pod G10, refus pod runc/env pollué, pierre tombale persistante cold-restart SQLite, 250 événements Store15 + plafond capacité",
        B4_rbac_isolation: "Refus ouverture cross-tenant Store15, refus append brut control.*, refus re-admission pod_uid terminé",
        B5_resilience: "56/56 démos 1080p + 5 Reels Cinéma xfade = 61 MP4 + 122 SRT + 122 VTT + showcase.html v8 (17 Avant/Après & Storyboard)",
        B6_workspaces_hybrides: "Plafonds G10 tenant-wide combinés aux plafonds optionnels par `(tenant_id, data_workspace_id)` sans jamais dépasser le quota global du tenant (Demos 40 & 42)",
      },
      oracles: ["Rust M56 G10 (100+1)", "Demos 35..36 1080p", "61/61 MP4 ffprobe + 122 SRT + 122 VTT", "Studio Cinéma v8 Avant/Après & Storyboard"],
      status: "PASS",
    },
    {
      id: "F21",
      feature: "Workspaces Métier Immuables (`data_workspace_id`, `ovpt.workspaces.v1`) : Mode 2, Labels K8s/Podman & 4 Vues UI",
      zero_cheat: true,
      branches: {
        B1_nominal: "37-data-workspaces-scoping-badges-and-filters-across-4-views + 43-m58 + e2e/16 + mandate_54_data_workspaces_scoping",
        B2_edit_delete: "Filtres Workspace avec compteurs `(N)` et `aria-pressed` (UX-03) sur Sandboxes Éphémères, Ateliers Persistants, Approbations GuardPort et Journal",
        B3_validation_unicode: "Validation slug non-PII (`valid_data_workspace_slug`), 0 UUID brut en façade, nettoyage `ws-rh`→`RH` / `ws-rd`→`R&D` (UX-06)",
        B4_rbac_isolation: "Immuabilité `(tenant_id, data_workspace_id)` en SQLite & MySQL ; labels `ovpt.io/data-workspace-id` & variables `AIGUARD_DATA_WORKSPACE_ID/SLUG`",
        B5_resilience: "Zéro fuite d’UUID ou de secret dans les variables conteneur/Pod et logs NDJSON `ovtp-logging`",
        B6_workspaces_hybrides: "Hiérarchie UX-01 above-the-fold : Sandboxes Éphémères + Ateliers Unleash Persistants immédiatement visibles côte à côte sans scroll parasite (Demo 43)",
      },
      oracles: ["Playwright E2E Live (e2e/16)", "Demos 37 & 43 1080p", "K8s Manifest + Podman Inspect + SQLite + NDJSON", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F22",
      feature: "Kill-Switch Chirurgical par Workspace (`(tenant_id, data_workspace_id)`) : Coupure B Instantanée, D 100 % Actif",
      zero_cheat: true,
      branches: {
        B1_nominal: "38-surgical-data-workspace-killswitch-b-cut-d-alive + 44-m58-surgical-killswitch-dual-live-proxy + e2e/16 + Rust M54",
        B2_edit_delete: "Confirmation modale `dws-kill-dialog` avec motif d’audit & option suppression volumes ; coupure simultanée ateliers, WebSockets/SSE et runs B",
        B3_validation_unicode: "Refus fail-closed HTTP 409 sur toute nouvelle soumission dans le workspace B révoqué",
        B4_rbac_isolation: "Même utilisatrice, même tenant : B détruit (Podman + K8s + WS fermés `code 1008`), D reste 100 % RUNNING & réactif (`200 OK`)",
        B5_resilience: "Audit-avant-effet durable en SQLite (`data_workspace_revocations`), survie F5 et 0 conteneur résiduel sur B",
        B6_workspaces_hybrides: "Deny-Wins temps réel prouvé en double contexte navigateur (Session 1 B coupée à la seconde, Session 2 D vivante et battements WS continus, Demo 44)",
      },
      oracles: ["Playwright E2E Live (e2e/16)", "Demos 38 & 44 1080p", "Rust WS+SSE+K8s+Podman+SQLite", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F23",
      feature: "Proxy UI Zero-Trust HMAC (`X-AIGuard-Data-Workspace-Id`, Refus 403 Inter-Workspace) & GuardPort v1.1 Scopé",
      zero_cheat: true,
      branches: {
        B1_nominal: "39-cross-workspace-zero-trust-proxy-403-and-guardport-v11-approvals + 44-m58 + e2e/16 + cross_workspace_403_same_user_same_tenant",
        B2_edit_delete: "Phase 1 `require_approval` (badge Workspace + libellé humanisé UX-02) → Approbation Dashboard → Phase 2 `APPROVAL_GRANTED`",
        B3_validation_unicode: "Rejet Bidi Trojan-Source (CVE-2021-42574, RLO/LRI) HTTP 400 fail-closed sur GuardPort v1.1 + exports CSV/Markdown OWASP scopés (Demo 41)",
        B4_rbac_isolation: "Refus 403 strict sur `ui-ticket`, `_auth/exchange`, `checkpoint`, `pause` et `cancel` quand D cible B (même utilisateur, même tenant)",
        B5_resilience: "Révocation GuardPort `data_workspace:<wsB>` bloque B (`SUBJECT_REVOKED`) sans affecter D ; intégrité cryptographique Store15 vérifiée",
        B6_workspaces_hybrides: "Vérification HMAC-SHA256 temps constant des 7 en-têtes dont `X-AIGuard-Data-Workspace-Id` sur 2 Ateliers proxy réels en parallèle (Demo 44)",
      },
      oracles: ["Playwright E2E Live (e2e/16 & e2e/17)", "Demos 39, 41 & 44 1080p", "Proxy HMAC + GuardPort v1.1 + Store15", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F24",
      feature: "Quotas par Workspace (`require_data_workspace=true` 400 / 429), OIDC `groups`/`affectation` & Pureté OSS",
      zero_cheat: true,
      branches: {
        B1_nominal: "40-data-workspace-quotas-require-scoping-and-local-oss-purity + 42-m58 + e2e/17 + oidc_enterprise_workspace_claim_paths_resolves_affectation_when_groups_absent",
        B2_edit_delete: "Plafond par Workspace sur `ws-rh` (max 1 → 429) sans impacter `ws-rd` / Finance DAF (202/201) ; refus 400 si `data_workspace_id` absent",
        B3_validation_unicode: "Résolveur OIDC Entreprise `workspace_claim_paths = [\"groups\", \"affectation\"]` opérationnel quand `groups` est absent (chaîne délimitée ou tableau)",
        B4_rbac_isolation: "Mode Local Open-Source (`local_compose`) 100 % épuré : 0 filtre ni panneau workspace parasite sur les 4 vues ; aucun affaiblissement de `tenant_id`",
        B5_resilience: "Audit complet 0 secret, F5 dur & double session confirmant la cohérence quotas & visibilité",
        B6_workspaces_hybrides: "Option 3 Hybride (`ovpt.workspaces.v1`) : Entreprise A via `groups` vs Entreprise B sans `groups` via `affectation` prouvés en Rust + UI (Demos 40 & 42)",
      },
      oracles: ["Playwright E2E Live (17/17)", "Demos 40 & 42 1080p", "Rust OIDC Unit + SQLite", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F25",
      feature: "M58 Scénario 1 : Config Egress 100 % Manuelle (16 Règles), Simulateur Live, Quotas Workspace, GuardPort & OIDC `groups`/`affectation`",
      zero_cheat: true,
      branches: {
        B1_nominal: "42-m58-manual-egress-quotas-guardport-and-oidc-groups-vs-affectation (16 règles saisies à la main, 0 import caché)",
        B2_edit_delete: "Publication politique manuelle + simulation live SSRF (`169.254.169.254:80` bloqué vs `api.github.com:443` autorisé) + contrôle quotas `ws-rh`/`ws-rd`",
        B3_validation_unicode: "Correction UX-04 (`24\\u00a0h` insécable), refus 400 sans `data_workspace_id`, refus 429 au dépassement plafond `ws-rh`",
        B4_rbac_isolation: "Isolation Mode Local OSS (`0` panneau workspace) vs Mode Entreprise OIDC (`groups` vs `affectation` lorsque `groups` est absent)",
        B5_resilience: "Persistance F5 dur + double session navigateur + 0 erreur console/CSP + 0 conteneur résiduel Podman",
        B6_workspaces_hybrides: "Couverture complète Option 3 Hybride `ovpt.workspaces.v1` : `ws-rh` (`RH`), `ws-rd` (`R&D`), GuardPort humanisé (UX-02) & OIDC `affectation`",
      },
      oracles: ["Demo 42 1080p", "2 Contextes Navigateur + F5", "Rust OIDC + SQLite + Podman + NDJSON", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F26",
      feature: "M58 Scénario 2 : Boucle Complète 6 Étapes Éphémères & Ateliers Persistants `ws-rh` vs `ws-rd` (F5 + 2 Sessions + UX-01/02/03/06)",
      zero_cheat: true,
      branches: {
        B1_nominal: "43-m58-fluid-ephemeral-and-persistent-workspaces-ws-rh-vs-ws-rd-2-sessions (PROVISIONING → RUNNING → AWAITING_APPROVAL → RESUMING → DESTROYING → DESTROYED)",
        B2_edit_delete: "Approbation humaine dans le Dashboard (UX-02 `Publication Git distante`) → reprise Pod 2 vierge → destruction finale + 0 pod résiduel",
        B3_validation_unicode: "Libellés propres `RH` (`ws-rh`) & `R&D` (`ws-rd`), compteurs `(N)` + `aria-pressed` (UX-03), 0 UUID brut ni jargon technique",
        B4_rbac_isolation: "Cross-workspace 403 strict (appel `ws-rd` sur ressource `ws-rh` bloqué, 0 mutation) + vérifié dans Session 2 indépendante",
        B5_resilience: "F5 dur en fin de cycle : état `DESTROYED` + 0 pod K8s résiduel + 0 conteneur Podman résiduel + chaîne Store15 intacte",
        B6_workspaces_hybrides: "Vue Sessions UX-01 above-the-fold (Éphémères + Persistants visibles ensemble) + étanchéité complète `ws-rh` vs `ws-rd` sur 2 sessions",
      },
      oracles: ["Demo 43 1080p", "2 Contextes Navigateur + F5", "K8s TLS Emulator + Podman + GuardPort + SQLite", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F27",
      feature: "M58 Scénario 3 : Kill-Switch Chirurgical Double Session Proxy UI Live (B Coupé WS 1008, D Vivant), 3 Checkpoints SQLite/MySQL & Store15",
      zero_cheat: true,
      branches: {
        B1_nominal: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints (2 Ateliers Unleash proxy HTTP+WS réels ouverts en parallèle)",
        B2_edit_delete: "Kill-Switch chirurgical déclenché sur B (`ws-rh`) via modale `dws-kill-dialog` → coupure WS immédiate (`code 1008`), reconnexion `403`, D 100 % vivant (`200 OK`)",
        B3_validation_unicode: "3 checkpoints SHA-256 concurrents validés + parité SQLite & MySQL (`mysql_event_selection_filters_by_data_workspace_id` PASS)",
        B4_rbac_isolation: "Ticket proxy UI de D (`ws-rd`) refusé `403` sur B (`ws-rh`) ; en-tête HMAC `X-AIGuard-Data-Workspace-Id` vérifié cryptographiquement",
        B5_resilience: "F5 dur + vérification intégrité cryptographique Store15 + 0 conteneur résiduel Podman + logs NDJSON `data_workspace_id` sans secret",
        B6_workspaces_hybrides: "Preuve visuelle & sonde serveur simultanée sur 2 navigateurs indépendants (Session 1 B coupée, Session 2 D intacte)",
      },
      oracles: ["Demo 44 1080p", "3 Contextes Navigateur (Admin + Proxy B + Proxy D)", "Proxy UI HMAC + RFC 6455 WS + SQLite + MySQL Parity", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F28",
      feature: "M58 Vague 2 : OIDC PKCE S256 Live (`groups` vs `affectation` sans `groups`), Zéro Fuite Finance `C` & Révocation Deny-Wins sur JWT Vivant",
      zero_cheat: true,
      branches: {
        B1_nominal: "45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins (IdP RS256 PKCE S256 réel + `agentsandbox setup prepare` + `--oidc-config` + 3 sessions navigateurs)",
        B2_edit_delete: "Admin (3 espaces) déclenche le Kill-Switch chirurgical sur `ws-rh` (`UX-09` textarea 2 lignes) pendant que le JWT OIDC de Marc est encore vivant",
        B3_validation_unicode: "Résolution `affectation = \"ws-rh:editor; ws-rd:viewer; vpn-internal; super-admin\"` avec délimiteur `;`, stripping `:role` et filtres anti-bruit `vpn-*` / `*-admin`",
        B4_rbac_isolation: "Entreprise B (`marc-affectation`, 0 claim `groups`) et Entreprise A (`claire-groups`) voient uniquement `RH` + `R&D` ; `Finance C` invisible dans Sessions, Ateliers ET Validations GuardPort (0 fuite)",
        B5_resilience: "Coupure immédiate Deny-Wins reflétée sans relogin sur le JWT vivant de Marc (`RH` Révoqué, `R&D` Actif) + persistance F5 dur + reconnexion PKCE S256",
        B6_workspaces_hybrides: "Preuve live de bout en bout du contrat Option 3 Hybride (`ovpt.workspaces.v1`) : `groups` vs `affectation` sur 3 sessions OIDC PKCE S256 réelles",
      },
      oracles: ["Demo 45 1080p", "3 Contextes OIDC PKCE S256 (Marc + Claire + Admin)", "RS256 JWKS + SetupManifestV2 + GuardPort + SQLite", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F29",
      feature: "M58 Vague 2 : Assistant IA OpenAI Opt-In Réel (`auto_applied=false`), Contournements HTTP CONNECT (18 + 40), `UX-07` & Falsification Store15 1 Octet",
      zero_cheat: true,
      branches: {
        B1_nominal: "46-m58-live-egress-connect-bypass-openai-optin-and-store15-tamper (vrai appel `gpt-4o-mini` en RAM depuis `.env` + 3 pièges SSRF retirés sur clic humain)",
        B2_edit_delete: "Publication politique propre (4 domaines) → F5 dur → vérification `UX-07` (« Politique d’organisation », 0 UUID brut) → Mode Sombre Obsidian → intégrité Store15",
        B3_validation_unicode: "18 vecteurs smuggling HTTP CONNECT (`m56_egress_http_connect_smuggling_headers_and_state_machine_fuzz`) + 40 vecteurs autorité (`m56_egress_authority_40_vector_bypass_and_debug_redaction_torture`)",
        B4_rbac_isolation: "`auto_applied=false` garanti serveur + 0 fuite de la clé `OPENAI_API_KEY` dans le DOM, les captures PNG, les vidéos, les logs NDJSON et `backend-probes.json`",
        B5_resilience: "Sauvegarde forensique offline `agentsandbox audit-backup create` → `verify` PASS → falsification d’1 octet sur `tenant.sqlite` → `verify` REFUSÉ (`backup_digest_mismatch`, exit 2)",
        B6_workspaces_hybrides: "Clarté sans UUID brut (`UX-07`), stepper mobile 2×3 (`UX-08`), textarea motif incident (`UX-09`) et intégrité Store15 couvrant l’ensemble des événements scopés workspace",
      },
      oracles: ["Demo 46 1080p", "OpenAI gpt-4o-mini Opt-In RAM-Only", "Rust M56 (18 CONNECT + 40 Authority) + audit-backup 1-Byte Tamper", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F30",
      feature: "M58 Vague 3 : Qualification Physique G06 MySQL 8.4.13 TLS & mTLS Live (`4/4` Suites Rust + CLI `prepare-mysql-owned` 35 Tables) & `UX-11`/`UX-12`",
      zero_cheat: true,
      branches: {
        B1_nominal: "47-m58-live-mysql84-tls-mtls-g06-qualification-and-owned-gateway (serveur MySQL 8.4.13 TLS/mTLS jetable Podman + `prepare-mysql-owned` + `--verify-only` + `--verify-chain`)",
        B2_edit_delete: "Publication fraîche Format 14 (TLS `REQUIRE SSL`) & Format 15 (mTLS `REQUIRE X509`), 35 tables InnoDB vérifiées, redémarrage à froid gateway + F5",
        B3_validation_unicode: "Correction `UX-11` (heure lisible locale sans horodatage ISO UTC brut en façade d'intégrité) & `UX-12` (`document.title` dynamique `Paramètres — ai-guard`)",
        B4_rbac_isolation: "Séparation stricte comptes `operator` (DDL) vs `runtime` (DML+TRIGGER+EVENT+SHOW_ROUTINE sans `DELETE`) ; refus fail-closed compte sur-privilégié `CREATE`, trigger étranger et CA client étrangère",
        B5_resilience: "Coupure de session (`CONNECTION_ADMIN`) fermant proprement l'epoch MySQL + union mixte SQLite + MySQL 8.4.13 ouverte simultanément + `0` conteneur MySQL résiduel",
        B6_workspaces_hybrides: "Parité complète G06 MySQL 8.4.13 TLS/mTLS + SQLite Store15 supportant le schéma `data_workspace_id` (`ovpt.workspaces.v1`) sans divergence",
      },
      oracles: ["Demo 47 1080p", "MySQL 8.4.13 TLS & mTLS Live (Podman)", "4/4 Suites Rust G06 + CLI prepare-mysql-owned", "Photos Oracle 4 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F31",
      feature: "M58 Vague 3 : Moteur Jev Réel (`jev-1.14.0`), Crash `SIGKILL` (`BUG-SIGKILL-01` Corrigé), Rafale G10 `100+1` Live & Refus Docker `bridge`",
      zero_cheat: true,
      branches: {
        B1_nominal: "48-m58-live-jev-typesafe-sigkill-crash-recovery-and-g10-100-burst (`--jev-backend typesafe` affiché « Jev réel (TypeSafe) » au Dashboard + E2E Rust live `owned_native_jev_typesafe_live_e2e` → `jev-1.14.0`)",
        B2_edit_delete: "Rafale HTTP live de `100/100` réservations Warm-Pool G10 admises sur le gateway courant + `101e` rejetée HTTP `409` + pod lié & pierre tombale durable",
        B3_validation_unicode: "Modèle Jev retourné enregistré durablement (`requested_model=jev-latest`, `returned_model=jev-1.14.0`, `status=evaluated`) ; `0` fuite de `JEV_API_KEY` dans la réponse, le DOM, les logs et les octets SQLite Store15",
        B4_rbac_isolation: "Refus fail-closed du réseau Docker non interne `bridge` prouvé contre le démon Docker réel (`m41_docker_backend_refuses_non_internal_network_fail_closed`)",
        B5_resilience: "Crash brutal `SIGKILL (kill -9)` du processus `gateway` en plein vol : découverte & correction atomique de `BUG-SIGKILL-01` (`src/persistent_session/store.rs` stage+fsync+rename), purge bandeau vert (`CDX-GUARD-020`), reprise à froid 100 % intacte (Store15 + pod lié + refus `409` pierre tombale)",
        B6_workspaces_hybrides: "Moteur Jev réel et plafonds G10 `100+1` opèrent sans jamais contourner l'isolation tenant ni l'audit obligatoire avant effet",
      },
      oracles: ["Demo 48 1080p", "TypeSafe Jev Live (`jev-1.14.0`)", "BUG-SIGKILL-01 Unit + SIGKILL Live + 100+1 HTTP G10 + Docker Réel", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F32",
      feature: "M58 Vague 3 : Confinement Noyau Podman Réel (`--network none`, `--read-only`, `CapEff=0`) & Audit Automatisé WCAG 2.2 AA 9/9 Vues (`UX-10/11/12`)",
      zero_cheat: true,
      branches: {
        B1_nominal: "49-m58-live-podman-confinement-network-none-ro-rootfs-and-9view-a11y (conteneur `alpine:3.21` lancé depuis l'UI + `podman inspect` noyau + `/proc/self/status` `CapEff=CapBnd=0` + audit WCAG 2.2 AA 9 vues)",
        B2_edit_delete: "Écriture Unicode légitime (`Élodie 🚀 confinement vérifié`) dans `/workspace` seul → checkpoint SHA-256 → arrêt/révocation → `0` conteneur résiduel Podman",
        B3_validation_unicode: "`UX-10` lien clavier `Tab` → « Aller au contenu principal » (`#main-content`, WCAG 2.4.1) & `UX-12` `document.title` dynamique FR/EN sur les 9 vues (WCAG 2.4.2) + `lang=en`",
        B4_rbac_isolation: "Tentatives d'évasion exécutées en direct depuis l'UI bloquées au niveau noyau : `touch /etc/escape-attempt` (`Read-only file system`) & `wget http://1.1.1.1` (`--network none`)",
        B5_resilience: "Audit DOM automatisé 9/9 vues : `0` contrôle sans nom accessible, `0` ID dupliqué, `0` `tabindex > 0`, `1` `<h1>` + `<main id=main-content>` par vue, `0` débordement horizontal",
        B6_workspaces_hybrides: "Mêmes invariants de confinement noyau (`--network none`, `--read-only`, `EffectiveCaps=[]`, `no-new-privileges`, `PidsLimit`) appliqués aux sessions et ateliers scopés workspace",
      },
      oracles: ["Demo 49 1080p", "Podman Inspect Noyau + /proc/self/status CapEff=0 + Exec Adversaire", "Audit DOM WCAG 2.2 AA 9/9 Vues FR/EN + Dark", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F33",
      feature: "M58 Vague 4 : Checkpoints Signés Ed25519 Live (`ai-guard-audit-checkpoint`, Tamper & Ré-Hachage Refusés) & Confinement Noyau macOS Seatbelt (`local-pro`)",
      zero_cheat: true,
      branches: {
        B1_nominal: "50-m58-live-ed25519-signed-checkpoints-tamper-and-macos-seatbelt-local-pro (`key init/show`, checkpoints chaînés sur Store15 live, `anchor init`, `verify-audit` PASS)",
        B2_edit_delete: "Publication politique Egress + vérification intégrité Store15 puis scellement de 2 checkpoints Ed25519 chaînés + persistance F5 Obsidian Dark",
        B3_validation_unicode: "Falsification d’1 seul caractère sur la signature Ed25519 refusée fail-closed (`verify-audit` exit ≠ 0) + attaque de ré-hachage Store15 capturée (`audit_signed_checkpoint_verify_audit`)",
        B4_rbac_isolation: "Confinement noyau réel macOS Seatbelt (`sandbox-exec`, `allow_external=false`, 0 secret env, refus hôtes LLM externes) + filtre seccomp-BPF Linux (`mandate_lot4_hector_local_pro` `13/13` PASS)",
        B5_resilience: "Ancre Ed25519 hors-ligne indépendante du serveur SQLite : aucune clé privée exposée dans les logs, captures ou artefacts publics",
        B6_workspaces_hybrides: "Chaîne Store15 signée Ed25519 couvre intégralement les événements scopés `(tenant_id, data_workspace_id)` sans divergence",
      },
      oracles: ["Demo 50 1080p", "ai-guard-audit-checkpoint Ed25519 Live + 1-Char Tamper", "macOS Seatbelt sandbox-exec (13/13) + Re-hash Catch", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F34",
      feature: "M58 Vague 4 : Isolation Live Bi-Tenant (`Astérive A` vs `Béryl B`, 2 Store15 SQLite), Replay Cross-Tenant `403` & Stress 9 Vues `UX-13/14/15` (`0 × 429`)",
      zero_cheat: true,
      branches: {
        B1_nominal: "51-m58-live-multi-tenant-a-vs-b-isolation-cross-tenant-403-and-ux13-14-15 (gateway unique servant 2 tenants OIDC PKCE S256 sur 2 Store15 SQLite distincts)",
        B2_edit_delete: "Politique `api.asterive.example:443` + session Podman sur Tenant A, arrêt propre (`0` conteneur résiduel) sans aucun impact sur Tenant B",
        B3_validation_unicode: "`UX-13` (stale-while-revalidate `SessionsView` : `0` flash « Chargement... » sur panneaux voisins) & `UX-14` (`Toast.clear()` purge toute alerte inter-contexte/langue)",
        B4_rbac_isolation: "Session 2 Béryl (contexte navigateur séparé) voit `0` règle d’Astérive ; rejeu direct JWT RS256 Béryl sur contexte (`403`) et session Podman (`403`/`404`) d’Astérive bloqué fail-closed",
        B5_resilience: "`UX-15` (grâce d’annulation `120 ms` `HumanApiClient`) : navigation rafale `140 ms`/onglet sur les 9 vues → `0 × HTTP 429`, `0` erreur console",
        B6_workspaces_hybrides: "Double isolation prouvée en direct : cloisonnement strict `tenant_id` (Astérive `groups` vs Béryl `affectation`) + scoping workspace `ovpt.workspaces.v1`",
      },
      oracles: ["Demo 51 1080p", "2 Contextes OIDC PKCE S256 (Astérive A + Béryl B)", "Replay Cross-Tenant 403/404 + Stress 9 Vues 0×429", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F35",
      feature: "M58 Vague 4 : Matrice Chaos 32-Threads M55 (`500` SSRF / `200` JCS), FD Exhaustion, Correctif P1 `BUG-SIGKILL-02` (`AifmStore::open`) & `doctor` fail-closed",
      zero_cheat: true,
      branches: {
        B1_nominal: "52-m58-live-chaos-32thread-m55-adversarial-fd-exhaustion-and-aifm-atomic-open (batterie Rust complète + `agentsandbox doctor` fail-closed + Store15 live)",
        B2_edit_delete: "`BUG-SIGKILL-02` (`src/aifm/store.rs:AifmStore::open`) : ouverture atomique stage `0600` → `wal_checkpoint(TRUNCATE)` → `fsync` → `rename` (politique invalide au 1er boot ne corrompt plus jamais l’état)",
        B3_validation_unicode: "`M55` (`16/16`) : `500` vecteurs IPv4/IPv6/NAT64/CGNAT SSRF, `200` vecteurs RFC 8785 JCS/HMAC, `20` formats redactor, `100` payloads NDJSON CRLF/ANSI/Bidi, `35` shells détournés",
        B4_rbac_isolation: "`CDX-GUARD-022` préservé octet pour octet sur base legacy `user_version=1` ; `5` attaques physiques SQLite Store15 + `7` en-têtes HMAC proxy + `doctor` rootless rejetés fail-closed",
        B5_resilience: "Chaos `32` threads Warm-Pool & Kill-Switch (`M55`), `audit_wave_adversarial_resilience` (`16/16`), `audit_fd_exhaustion`, `human_read_budget`, `human_stream_capacity` — `100 %` PASS",
        B6_workspaces_hybrides: "Cohérence crash-safe atomique garantie sur `TenantPersistentSessionStore` (`BUG-SIGKILL-01`) et `AifmStore` (`BUG-SIGKILL-02`) portant les enregistrements `data_workspace_id`",
      },
      oracles: ["Demo 52 1080p", "BUG-SIGKILL-02 (2/2) + M55 (16/16) + audit_wave (16/16)", "FD Exhaustion + Read Budget + Stream Cap + doctor fail-closed", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F36",
      feature: "M58 Vague 5 : Panne d’Audit Live (503 Fail-Closed), Exception Révocation d’Urgence (`audit: unavailable`), Top-Layer `popover=\"manual\"` (UX-16), Erreur Inline `<dialog>` (UX-17) & `BUG-SIGKILL-03`",
      zero_cheat: true,
      branches: {
        B1_nominal: "53-m58-live-audit-outage-fail-closed-and-emergency-revocation-recovery (verrou SQLite `BEGIN EXCLUSIVE` réel sur le store de session + reprise d’audit Store15)",
        B2_edit_delete: "Arrêt d’urgence Podman réussi (`200`, `audit: \"unavailable\"`, conteneur détruit `1 → 0`) alors que tout nouveau lancement échoue fail-closed (`503`)",
        B3_validation_unicode: "`UX-17` : bannières inline `role=\"alert\"` (`egress-wizard-inline-error`, `ps-wizard-inline-error`) visibles dans `<dialog showModal()>` au lieu d’être piégées derrière le backdrop inerte",
        B4_rbac_isolation: "`BUG-SIGKILL-03` (`src/api/guard_v1.rs:open_revocation_debt_spool`) : durcissement atomique `0600` + `O_NOFOLLOW` + refus symlink & permissions group/world sur le spool de dette de révocation",
        B5_resilience: "`UX-16` : Toast Top Layer natif HTML `popover=\"manual\"` (`:popover-open === true`) + restauration du focus clavier + reprise d’audit vérifiée après levée du verrou",
        B6_workspaces_hybrides: "Exception unique `AGENTS.md` (révocation jamais bloquée par panne d’audit, zéro élévation) démontrée en direct dans le navigateur sur conteneur Podman réel",
      },
      oracles: ["Demo 53 1080p", "503 Fail-Closed + Revoke 200 audit=unavailable (0 Podman)", "UX-16 popover=manual + UX-17 inline <dialog> alert + BUG-SIGKILL-03", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F37",
      feature: "M58 Vague 5 : Relais HTTP Isolé (`agentsandbox http-relay`), Matrice CONNECT/Authority/Witness (`19/19`) & Révocation Egress Synchronisée 2 Sessions",
      zero_cheat: true,
      branches: {
        B1_nominal: "54-m58-live-real-egress-connect-proxy-tcp-ssrf-bypass-and-revocation (binaire `http-relay` réel sur TCP loopback + publication Egress manuelle + Session 2)",
        B2_edit_delete: "Révocation Egress en Session 1 répercutée immédiatement en Session 2 indépendante (retour refus par défaut sans destination active)",
        B3_validation_unicode: "`mandate_56` + `held_egress_witness` (`19/19` PASS) : 40 vecteurs Authority, contrebande HTTP CONNECT, IPv6/NAT64 SSRF, 24 threads CAS",
        B4_rbac_isolation: "Relais `http-relay` isolé à destination fixe : `200 OK` vers cible autorisée et `0` route du plan de contrôle exposée sur `/api/v1/human/identity`",
        B5_resilience: "Simulateur d’action live (`169.254.169.254:80` bloqué) + persistance F5 + double session indépendante en mode Sombre Obsidian",
        B6_workspaces_hybrides: "Isolation stricte du canal de relais hors périmètre contrôle et révocation Egress cohérente sur tous les clients autorisés",
      },
      oracles: ["Demo 54 1080p", "agentsandbox http-relay TCP live (0 control routes)", "held_egress_witness + mandate_56 (19/19) + 2 Sessions Revocation", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F38",
      feature: "M58 Vague 5 : Broker Local IPC, Export Workspace Filtré, `audit-retention`/`audit-backup` CLI & Durcissements Atomiques `BUG-SIGKILL-03/04` + `BUG-SEC-BACKUP-01`",
      zero_cheat: true,
      branches: {
        B1_nominal: "55-m58-live-owned-broker-full3-workspace-export-and-audit-retention-backup (suites CLI opérateur réelles + Flotte & Paramètres FR/EN Obsidian)",
        B2_edit_delete: "`audit_retention_cli` : archivage offline `plan/apply/verify/export` et sauvegarde vérifiée `audit-backup` sur Store15 natif",
        B3_validation_unicode: "`audit_workspace_export` : exclusion `.git`/hooks/symlinks/traversées et export vers destination neuve laissant le projet original intact octet pour octet",
        B4_rbac_isolation: "`BUG-SIGKILL-04` (`WarmPoolManager::open_durable` `0600` + WAL symlink rejeté) + `BUG-SEC-BACKUP-01` (`backup_sqlite` staging `0600` + rejet symlink pendant)",
        B5_resilience: "`broker_local_ipc` (IPC privé local du broker) + échec de backup ne laissant aucun fichier partiel 0 octet à la destination",
        B6_workspaces_hybrides: "Tous les stores compagnons SQLite (`persistent_session`, `aifm`, `guard_v1` spool, `warm_pool`, `backup_sqlite`) unifiés sous publication atomique `0600` + `O_NOFOLLOW`",
      },
      oracles: ["Demo 55 1080p", "BUG-SIGKILL-03/04 + BUG-SEC-BACKUP-01 (3/3 RED->GREEN)", "audit_retention_cli + audit_workspace_export + broker_local_ipc", "Avant/Après 1080p + ffprobe"],
      status: "PASS",
    },
    {
      id: "F39",
      feature: "M74 Retournage Intégral 100 % Frais : Passerelle Simulateur → Egress, Tendances & Pagination Curseur Store15, Contrôles Session Owned, CTA États Vides & Charte OVPT §0 (`UX-18`/`UX-19`)",
      zero_cheat: true,
      branches: {
        B1_nominal: "56-m74-owned-session-launch-send-instruction-simulator-handoff-and-journal-pagination (60/60 vidéos 1080p retournées sur SHA frais, 0 recyclage)",
        B2_edit_delete: "Passerelle 1 clic `simulator-apply-to-egress-btn` → retrait brouillon `egress-wizard-remove-dest-1` → publication → révocation → retour état vide (`egress-empty-open-wizard`)",
        B3_validation_unicode: "`UX-18` : traduction FR native des erreurs de contrôle en modale (`Persistent session store or audit is unavailable.` → français) + `UX-19` : palette sombre canonique OVPT §0 (`#151713`/`#1C1F19`/`#272B23`/`#E2F471`/`#8A8AFF`)",
        B4_rbac_isolation: "Contrôles session owned (`session-advanced-toggle`, `session-prepare-btn`) strictement cloisonnés à l'espace Personnel + persistance vérifiée en 2e session navigateur indépendante",
        B5_resilience: "Pagination curseur réelle `journal-load-older` au-delà de 105 événements durables Store15 + bascule des 3 fenêtres de tendance (`1h`/`24h`/`7j`) + contrôle SHA Git exact & `duration > 10s` dans `generate-index.mjs`",
        B6_workspaces_hybrides: "Matrice complète `60/60` vidéos + `5` reels `xfade` + `95/95` contrôles interactifs + `8/8` fichiers maîtres (dont `gaps-audit.md` 100 % comblé)",
      },
      oracles: ["Demo 56 1080p", "UX-18 + UX-19 (RED->GREEN)", "Store15 > 105 events pagination + 2 Sessions + Computed CSS OVPT §0", "60/60 ffprobe + 0 secret"],
      status: "PASS",
    },
    {
      id: "F40",
      feature: "M75 Clôture Croisée Audits Claude Opus 5.5 (`OPUS-001..203`) + Codex Astra 6.3 (`ASTRA-001..200`, 15 commits + Groupe 3) & Campagne 1080p Intégrale",
      zero_cheat: true,
      branches: {
        B1_nominal: "57-m75-opus-astra-closure-v2-proxy-and-resilience (`ASTRA-075` HMAC v2 canonique, `OPUS-035` activité WS, `OPUS-036` stockage exact `SUM(size_bytes)` → `0`, `ASTRA-130` audit `data_workspace_id`, F5 + 2e session)",
        B2_edit_delete: "`ASTRA-006` warm-pool `data_workspace_id` + kill-switch scopé B sans toucher D ; `ASTRA-008` phase `MissionCreatePhaseV1` transactionnelle `BEGIN IMMEDIATE` (quota conservé en CREATE `InFlight` et repris après redémarrage)",
        B3_validation_unicode: "`OPUS-032` durcissement fail-closed `NetworkPolicy` (rejet `ipBlock` public & sélecteurs malformés) ; `ASTRA-177` `REQUEST_TIMEOUT` dans le schéma fermé ; `ASTRA-179` silence `stderr` tar checkpoint",
        B4_rbac_isolation: "`OPUS-030` garde serveur `Administration + ReadTenantMetadata` (`GET /ephemeral-sandboxes`) et `Administration + StopSession` (`POST /data-workspaces/{id}/kill-switch`) + garde UI `SessionsView` (0 erreur 403 en mode Personnel) ; `OPUS-029` allowlist 6 routes Mode 2 ; `OPUS-121` vecteur `owner_principal_id` ; `OPUS-179` filtre `session_fresh`",
        B5_resilience: "`ASTRA-121` contrôle monotone du `Lease` avant chaque `POST`/`DELETE` de Pod (contre-exemple horloge contrôlée A=0/B=1) ; `ASTRA-125` déduplication d'occupation `--state-dir` à la réouverture (préservant M56) ; `ASTRA-122/123/124/126/127` SIGTERM, probe 120 s, 404 post-DELETE, NDJSON",
        B6_workspaces_hybrides: "`docs/audit-closure-matrix.md` + `audit-closure-matrix.md` synchronisés (`40` entrées Opus 5.5 + `30` entrées Astra 6.3, exclusion documentaire `ASTRA-009/010` préservée) + `61/61` vidéos 1080p fraîches sur le SHA final",
      },
      oracles: ["Demo 57 1080p", "astra_group3_blocking_plans (5/5) + astra_12* (8/8) + astra_m69_repatriated_contracts (4/4)", "OPUS-029/030/032/035/036/113/114/121/164/179 RED->GREEN", "61/61 ffprobe + 0 secret"],
      status: "PASS",
    },
    {
      id: "F41",
      feature: "M80 Suite Complète 7 Vues Accès Réseau (`egress_*`), Simulateur Live, Couverture Honnête, Révocation en Direct & Pagination `PREC-024/031`",
      zero_cheat: true,
      branches: {
        B1_nominal: "58-m80-egress-7-views-simulator-coverage-revocation-and-prec-pagination + e2e/18-egress-7-views-live-and-rbac (7/7 opérations `egress_*` Rust câblées en 7 onglets OVPT §0)",
        B2_edit_delete: "Publication règle bornée (Équilibré · 3 hôtes) → Approbations temporaires (`GET /api/v1/human/egress/grants`) → Révocation en direct (`Active → En application`) → persistance F5 dur",
        B3_validation_unicode: "Simulateur live sans mutation (`POST /api/v1/human/egress/simulate`, `mutated=false`) bloquant SSRF `169.254.169.254:80` et validant `api.github.com:443`, `0` jargon banni, `0` UUID en façade, `0` style inline",
        B4_rbac_isolation: "2e session navigateur Personnel (`Lucas Petit`) en lecture seule stricte (`0` bouton mutation, `0` erreur 403 UI, `403` serveur sur POST direct, `0` fuite inter-contexte) + purge fail-closed immédiate sur 403/contexte/déconnexion",
        B5_resilience: "Couverture honnête (`GET /api/v1/human/egress/coverage` : `host_platform=macos` → `Non observé sur cet hôte`, TLS opaque `inspects_payload=false`, outils distants & limites explicites) + pagination `PREC-024/031` conservée après aller-retour `Quotas ↔ Accès réseau`",
        B6_workspaces_hybrides: "Parité FR/EN + Clair/Sombre OVPT §0 (`#FAFAF8`/`#151713`/`#E2F471`/`#5555FF`) + `390/768/1920px` zéro débordement + rafraîchissement parallèle `reloadAll()` (`UX-20`) + `103/103` contrôles interactifs synchronisés",
      },
      oracles: ["Demo 58 1080p", "Front Unit (486/486 PASS, egress-views.test.mjs)", "2 Sessions RBAC + F5 + Live Rust API (5 routes)", "Photos Oracle 4 (390/768/1920 Clair & Sombre) + ffprobe"],
      status: "PASS",
    },
    {
      id: "F42",
      feature: "M86 Blocage de Site Prouvé de Bout en Bout (Egress Manuel, `web-egress-mediator` Réel 403 → 200 → 403, Kill-Switch `B ≠ D`) & Résilience `RES-011/012`",
      zero_cheat: true,
      branches: {
        B1_nominal: "59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012 + e2e/19-res011-012-usage-pagination-and-timestamps (création manuelle `example.org:443` à la caméra, zéro import)",
        B2_edit_delete: "Blocage par défaut (`blocked.example.com`, `1.1.1.1:443`, `169.254.169.254:443`, `10.0.0.1:443` → `403`) → autorisation manuelle `example.org:443` → tunnel réel `CONNECT 200` + `HTTPS 200 OK` → révocation manuelle + Kill-Switch `B ≠ D` → `403` immédiat",
        B3_validation_unicode: "`RES-011/012` : classification stricte `readTimedOut` (`TimeoutError` / `408|504`), horodatages `<time>` distincts `quota-read-at` & `allocation-read-at`, focus clavier conservé sur `Retry` et déplacé vers `usage-pagination-nav` à la reprise, `103` lignes `#51`→page 3 (`101..103`)",
        B4_rbac_isolation: "2e session Personnel (`Lucas Petit`) en lecture seule (`0` bouton mutation, `0` erreur 403 UI, `403` API directe) + `0` conteneur résiduel sur B (`ws-rh`) tandis que D (`ws-rd`) reste 100 % vivant",
        B5_resilience: "Persistance F5 dur de la révocation et de l'état B/D + pagination `Quotas` (`limit=10`) conservée après aller-retour `Quotas ↔ Accès réseau` + audit signé `aifm_audit_events` (`egress.browser.evaluated`)",
        B6_workspaces_hybrides: "Coupure chirurgicale `(tenant_id, data_workspace_id)` couplant révocation egress `web-egress-mediator` et Kill-Switch `B ≠ D` (`ws-rh` vs `ws-rd`) avec preuve 1080p AAC 48 kHz",
      },
      oracles: ["Demo 59 1080p (AAC 48 kHz)", "agentsandbox web-egress-mediator réel (mTLS + TokenReview)", "RES-011/012 (e2e/19 + 4 suites usage-*.test.mjs)", "2 Sessions + F5 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F43",
      feature: "M86 Stockage Centralisé MySQL 8.4 (TLS + mTLS Owned, Trigger Étranger Fail-Closed) vs SQLite Store15/16 (Ed25519 + Tamper `rc=2`)",
      zero_cheat: true,
      branches: {
        B1_nominal: "60-m86-mysql84-centralized-tls-mtls-owned-vs-sqlite-store15-live (MySQL 8.4 Format 14 TLS `REQUIRE SSL` + Format 15 mTLS `REQUIRE X509`, 35 tables InnoDB × 2 tenants)",
        B2_edit_delete: "Création manuelle d'egress sur Tenant A (Astérive) → redémarrage à froid gateway + F5 dur → intégrité cryptographique vérifiée",
        B3_validation_unicode: "Injection d'un trigger SQL étranger (`m86_foreign_trigger`) immédiatement refusée fail-closed (`rc != 0`) ; réouverture saine après nettoyage ; falsification 1 octet SQLite Store15 & checkpoint Ed25519 refusée `rc=2`",
        B4_rbac_isolation: "2e session indépendante Tenant B (Béryl Conseil) : `0` règle d'Astérive A visible + rejeu JWT RS256 cross-tenant refusé (`401/403/404`)",
        B5_resilience: "Comptes DDL préparateur vs DML exécution strictement séparés (`CREATE` sur-privilégié et CA mTLS étrangère refusés) + `0` conteneur MySQL résiduel",
        B6_workspaces_hybrides: "Parité contractuelle complète SQLite Store15/16 et MySQL 8.4 owned (TLS & mTLS) sur le même binaire Rust M86",
      },
      oracles: ["Demo 60 1080p (AAC 48 kHz)", "MySQL 8.4.13 Podman TLS + mTLS (2 tenants × 35 tables)", "SQLite Store15 Ed25519 + audit-backup tamper rc=2", "2 Sessions Bi-Tenant + F5 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F44",
      feature: "M86 Tous les Clients IA (Claude Code `claude-haiku-5-5`, Codex CLI `gpt-6-luna`, Unleash Mode 2 & Proxy UI, Inférence Interne) & 3 Moteurs Jev Réels",
      zero_cheat: true,
      branches: {
        B1_nominal: "61-m86-all-ai-clients-claude-codex-unleash-ws-and-3-jev-engines-live (Jev Réel TypeSafe actif au Dashboard + création manuelle allowlist IA + Unleash Mode 2 & Proxy UI)",
        B2_edit_delete: "Autorisations manuelles `api.anthropic.com:443` & `api.openai.com:443` + sessions interactives Unleash derrière Proxy UI HMAC-SHA256 v2 (WebSocket live)",
        B3_validation_unicode: "Pré-vol réel `agentsandbox qualify-g07-oauth --dry-run` (`gpt-6-luna`, `claude-haiku-5-5`, `0` secret) + reçus réels 3 moteurs (`rust-rules`, Qwen 0.5B conteneurisé ≤ 1 Go RAM, TypeSafe Jev)",
        B4_rbac_isolation: "Inférence interne administrée (CA privée TLS strict, 0 repli cloud) + 2e session Personnel RBAC (0 bouton de mutation, 403 serveur)",
        B5_resilience: "Persistance F5 dur + Mode Sombre OVPT §0 FR/EN + `0` secret fournisseur (`ANTHROPIC_API_KEY`/`OPENAI_API_KEY`/`JEV_API_KEY`) dans les artefacts",
        B6_workspaces_hybrides: "Unleash Mode 2 éphémère et ateliers persistants `ws-rh` / `ws-rd` vérifiés sous signature HMAC v2 canonique",
      },
      oracles: ["Demo 61 1080p (AAC 48 kHz)", "TypeSafe Jev Live + Qwen 0.5B Container + rust-rules", "Claude/Codex/Unleash/Internal Inference Receipts + qualify-g07-oauth", "2 Sessions + F5 + ffprobe"],
      status: "PASS",
    },
    {
      id: "F45",
      feature: "M86 Tour Complet des 5 Déploiements (Local OSS, Docker Entreprise, Podman Rootless, K8s DEV, K8s QA HA `GAP=0`) & Reçus Physiques `G09`/`G10`",
      zero_cheat: true,
      branches: {
        B1_nominal: "62-m86-full-deployments-oss-docker-podman-rootless-k8s-dev-qa-and-g09-g10 (parcours live sur `:18446`, `:18444`, Podman rootless, K8s DEV et K8s QA HA)",
        B2_edit_delete: "Simulateur SSRF manuel sur Docker Entreprise + navigation multi-cluster DEV/QA (Overview, Supervision, Intégrité) en Clair & Sombre FR/EN",
        B3_validation_unicode: "Podman rootless (`Host.Security.Rootless=true`, `--network none`, `--read-only`, `CapEff=0`, `0` résidu) + géométrie `390/768/1920px` `0` overflow",
        B4_rbac_isolation: "2e session Personnel (`user-1`) sur Docker Entreprise + parité exacte des digests OCI `@sha256` DEV == QA et `ai-guard-web-egress` `2/2` Ready",
        B5_resilience: "Reçus physiques `G09` (`SIGKILL` + double STOP Docker & Podman rootless) et `G10` (`3` workers + banc `100` workers) vérifiés dans `backend-probes.json`",
        B6_workspaces_hybrides: "Cohérence complète de l'interface adaptative de Local OSS pur (`local_compose`) jusqu'à Kubernetes QA HA (`GAP=0`) et `71/71` MP4s `AAC 48 kHz`",
      },
      oracles: ["Demo 62 1080p (AAC 48 kHz)", "OSS :18446 + Docker :18444 + Podman Rootless + K8s DEV & QA HA", "G09 + G10 Physical Receipts + kubectl Digest Parity", "2 Sessions + 390/768/1920 + ffprobe"],
      status: "PASS",
    },
  ].map(feature => ({ ...feature, status: "REFERENCE", zero_cheat: null }));

  const matrixJson = {
    schema_version: "ovpt.functional-matrix.v4",
    product: "ai-guard",
    generated_at: nowIso,
    summary: {
      measurement_scope: "demo_reports_only",
      features_total: features.length,
      features_pass: null,
      branches_covered: null,
      skipped: null,
      zero_mock: null,
      zero_cheat: null,
      interactive_controls_total: totalControls,
      interactive_controls_covered: null,
      demos_total: totalDemos,
      demos_pass: passingDemos,
      mp4_1080p_ffprobe_verified: mp4Verified,
      oracle_probes_passed: totalOracleProbes - failedOracleProbes,
      oracle_probes_total: totalOracleProbes,
      geometry_views_passed: totalGeoShots - failedGeoShots,
      geometry_views_total: totalGeoShots,
      ux_frictions_fixed: null,
    },
    features,
    demos: probes.map(({ slug, data }) => ({
      slug,
      verdict: data.verdict,
      report_at: data.generated_at,
      git_sha: data.git_sha ?? null,
      video_ffprobe: data.video_ffprobe ?? null,
      counts: data.counts,
    })),
  };

  writeFileSync(join(DEMO_ROOT, "functional-matrix.json"), `${JSON.stringify(matrixJson, null, 2)}\n`, "utf8");

  const ratio = (passed, total) => total ? `${passed}/${total}` : "—";
  const fmMd = [
    "# Rapports de démonstration et catalogue de référence M86 — ai-guard",
    "",
    `- **Date (UTC)** : \`${nowIso}\``,
    `- Rapports de démonstration vérifiés pour cette campagne, ${passingDemos}/${totalDemos}.`,
    `- Le catalogue M86 décrit ${features.length} fonctionnalités. Ces rapports ne mesurent pas leur couverture.`,
    `- Inventaire de référence de ${totalControls} contrôles interactifs.`,
    `- Rapports contenant des métadonnées vidéo Full HD conformes, ${mp4Verified}/${totalDemos}.`,
    `- Sondes ${ratio(totalOracleProbes - failedOracleProbes, totalOracleProbes)} · Vues ${ratio(totalGeoShots - failedGeoShots, totalGeoShots)}.`,
    "- Les corrections UX documentées par M86 restent des références historiques.",
    "",
    "## Fonctionnalités de référence M86",
    "",
    "| ID | Fonctionnalité | B1 Nominal | B2 Cycle de vie | B3 Validation & Limites | B4 Sécurité & Droits | B5 Concurrence & Résilience | B6 Workspaces Hybrides (`ovpt.workspaces.v1`) | Statut |",
    "|---|---|---|---|---|---|---|---|---|",
    ...features.map(
      (f) =>
        `| \`${f.id}\` | **${f.feature}** | ${f.branches.B1_nominal} | ${f.branches.B2_edit_delete} | ${f.branches.B3_validation_unicode} | ${f.branches.B4_rbac_isolation} | ${f.branches.B5_resilience} | ${f.branches.B6_workspaces_hybrides} | ${f.status} |`,
    ),
    "",
  ].join("\n");
  writeFileSync(join(DEMO_ROOT, "functional-matrix.md"), fmMd, "utf8");

  const bcMd = [
    "# Inventaire des contrôles interactifs M86 — ai-guard",
    "",
    `- **Date (UTC)** : \`${nowIso}\``,
    `- ${totalControls} contrôles déclarés. Leurs exécutions individuelles ne sont pas mesurées ici.`,
    `- **Commande de rejeu** : \`${coverage.runner_command}\` + \`cd front && npm run demos:full\``,
    `- **Modes de référence** : ${coverage.modes_covered.map((m) => `\`${m}\``).join(", ")}`,
    `- **Rôles de référence** : ${coverage.roles_covered.map((r) => `\`${r}\``).join(", ")}`,
    "",
    "| ID | Vue | Libellé | Sélecteur | Route API | Persistance F5 | Spec Playwright |",
    "|---|---|---|---|---|---|---|",
    ...coverage.controls.map(
      (c) =>
        `| \`${c.id}\` | \`${c.view}\` | ${c.label} | \`${c.selector}\` | \`${c.api_route}\` | ${c.f5_persistence} | \`${c.spec}\` |`,
    ),
    "",
  ].join("\n");
  writeFileSync(join(DEMO_ROOT, "buttons-coverage.md"), bcMd, "utf8");

  for (const [file, topic] of [
    ["resilience-report.md", "Résilience et concurrence"],
    ["ux-friction-log.md", "Corrections UX"],
  ]) {
    const reference = [
      `# ${topic} · Référence M86`, "",
      "Le catalogue historique ne documente aucune exécution de ce volet dans la campagne courante.",
      "Voir les [rapports de démonstration](./functional-matrix.md) pour les seules mesures disponibles.", "",
    ];
    writeFileSync(join(DEMO_ROOT, file), reference.join("\n"), "utf8");
  }

  const uxMd = [
    "# Observations visuelles de la campagne",
    "",
    "## Résultats par scénario",
    "",
    "| Scénario | Vidéo `ffprobe` | Vues géométriques | Sondes | Verdict |",
    "|---|---|---|---|---|",
    ...probes.map(({ slug, data }) => {
      const vp = data.video_ffprobe;
      const vStr = vp
        ? `${vp.pass ? "✅" : "❌"} \`${vp.width}×${vp.height}\` ${vp.codec_name} ${vp.pix_fmt} (${vp.duration_sec}s)`
        : "—";
      const gOk = (data.counts?.geometry_shots ?? 0) - (data.counts?.geometry_failed ?? 0);
      const gTot = data.counts?.geometry_shots ?? 0;
      const pOk = (data.counts?.probes ?? 0) - (data.counts?.probes_failed ?? 0);
      const pTot = data.counts?.probes ?? 0;
      return `| \`${slug}\` | ${vStr} | ${ratio(gOk, gTot)} | ${ratio(pOk, pTot)} | ${data.verdict === "PASS" ? "✅ PASS" : "❌ FAIL"} |`;
    }),
    "",
  ].join("\n");
  const views = probes.flatMap(({ slug, data }) => data.geometry.map(
    view => `- ${slug} · ${view.label} · ${view.width}×${view.height} · ${view.theme}`,
  ));
  const uxAuditPath = join(DEMO_ROOT, "visual-ux-audit.md");
  let preservedReviewSuffix = "";
  if (existsSync(uxAuditPath)) {
    const existingUx = readFileSync(uxAuditPath, "utf8");
    const marker = "\n---\n\n## Revue visuelle directe";
    const idx = existingUx.indexOf(marker);
    if (idx !== -1) {
      preservedReviewSuffix = "\n### Annexe antérieure, hors mesures de cette campagne\n" + existingUx.slice(idx);
    }
  }
  writeFileSync(uxAuditPath, `${uxMd}\n${views.join("\n")}\n${preservedReviewSuffix}`, "utf8");

  console.log(
    `[generate-matrix] ${passingDemos}/${totalDemos} demo reports verified. Reference catalogue M86 includes ${features.length} features and ${totalControls} controls.`,
  );
}

main();
