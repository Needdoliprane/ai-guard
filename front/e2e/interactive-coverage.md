# Registre de couverture interactive E2E — ai-guard (Wave 2)

Commande reproductible unique contre la vraie stack locale (zéro mock backend) :

```bash
cd front && npm run test:e2e:live
```

Cible par défaut : `https://127.0.0.1:18444` (`AI_GUARD_BASE_URL` configurable) avec authentification SSO OIDC réelle (`admin-ai-guard` et `user-1`).

## Invariants vérifiés systématiquement à chaque spec

- `0` erreur console JS (`console.error`) et `0` exception non interceptée (`pageerror`)
- `0` violation CSP (`securitypolicyviolation` — `style-src 'self'`, zéro `style={{...}}`, zéro CDN)
- `0` erreur HTTP `404` / `5xx` inattendue et vérification explicite des réponses `2xx` API
- `localStorage.length === 0` et `sessionStorage.length === 0` (jeton bearer strictement en mémoire)
- `0` jargon interne banni en façade (`owned_sources`, `JCS`, `HMAC`, `GuardPort`, `approval_v1`, `connect-permits`, `Mode 2`, `mtls_allowed_identities`, `bearer-only`, `kill-switch`, `Tenant ceiling`)
- `0` débordement horizontal en Desktop (`1440×900`) et Mobile (`390×844`)
- Scénarios « utilisateur maladroit » : double-clic rapide, règle réseau vide/contradictoire, navigation Back/Forward, `F5` en plein wizard, jeton expiré/invalide (`401` propre + vidage immédiat du champ) et déconnexion propre
- Diagnostics d'échec strictement assainis (`trace: "off"`, zéro capture de `#password`, `Authorization`, `Cookie` ou code OIDC)

## Inventaire exhaustif des contrôles interactifs (`local_compose` & mode étendu)

| ID | Vue | Contrôle | Sélecteur stable | Modes | Rôles | Route API | Persistance F5 / Invariant | Spec Playwright |
|---|---|---|---|---|---|---|---|---|
| `login.sso_connect` | LoginView | Connexion SSO (PKCE S256) | `[data-testid="login-sso-btn"]` | Tous | Anonyme | `POST /auth/oidc/start` → `complete` | Jeton en mémoire effacé au F5 ; reconnexion OIDC propre | `e2e/01-admin-adaptive-ux.spec.ts` |
| `login.local_token_toggle` | LoginView | Bascule jeton local | `[data-testid="login-local-toggle"]` | Tous | Anonyme | `GET /api/v1/human/identity` | `localStorage + sessionStorage === 0` | `e2e/01-admin-adaptive-ux.spec.ts` |
| `login.token_input_submit` | LoginView | Saisie jeton personnel | `[data-testid="login-token-input"]` | Tous | Anonyme | `GET /api/v1/human/identity` | Champ vidé immédiatement après envoi | `e2e/01-admin-adaptive-ux.spec.ts` |
| `contexts.enter_admin` | ContextsView | Ouvrir espace Administration | `[data-testid="context-enter-administration"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/capabilities` | Sélection explicite serveur | `e2e/01-admin-adaptive-ux.spec.ts` |
| `contexts.enter_personal` | ContextsView | Ouvrir espace Personnel | `[data-testid="context-enter-personal"]` | Tous | `admin-ai-guard`, `user-1` | `GET /api/v1/human/capabilities` | Isolation stricte non-admin | `e2e/04-user-isolation-and-clumsy-user.spec.ts` |
| `contexts.refresh_identity` | ContextsView | Relire mes accès | `[data-testid="context-refresh-btn"]` | Tous | Tous | `GET /api/v1/human/identity` | Relecture autoritaire côté Rust | `e2e/01-admin-adaptive-ux.spec.ts` |
| `header.identity_switcher` | AppHeader | Sélecteur identité & contexte | `[data-testid="header-identity-trigger"]` | Tous | Tous | `GET /api/v1/human/capabilities` | Purge des données précédentes au changement | `e2e/01-admin-adaptive-ux.spec.ts` |
| `header.health_indicator` | AppHeader | Indicateur santé & mode (`Local Docker` / `Entreprise` / `Kubernetes`) | `[data-testid="header-health-pill"]` | Tous | Tous | `GET /api/v1/status`, `/api/v1/gateway/status` | Relecture à l'ouverture et actualisation manuelle | `e2e/01-admin-adaptive-ux.spec.ts` |
| `header.health_refresh` | HealthStatusPill | Actualiser diagnostic santé | `[data-testid="health-refresh-btn"]` | Tous | Tous | `GET /api/v1/status`, `/api/v1/gateway/status` | Borné, zéro polling infini | `e2e/01-admin-adaptive-ux.spec.ts` |
| `header.command_palette` | AppHeader | Palette rapide `Cmd+K` | `[data-testid="header-palette-btn"]` | Tous | Tous | Navigation / Modales | Raccourci clavier + recherche filtrée | `e2e/01-admin-adaptive-ux.spec.ts` |
| `header.locale_toggle` | AppHeader | Bascule FR / EN | `[data-testid="header-lang-toggle"]` | Tous | Tous | — | Met à jour `html[lang]` et tous les libellés | `e2e/01-admin-adaptive-ux.spec.ts` |
| `header.theme_toggle` | AppHeader | Bascule thème clair / sombre | `[data-testid="header-theme-toggle"]` | Tous | Tous | — | `data-theme` sans style inline | `e2e/01-admin-adaptive-ux.spec.ts` |
| `header.signout` | AppHeader | Déconnexion | `[data-testid="header-signout-btn"]` | Tous | Tous | `POST /auth/oidc/logout` | Purge totale du jeton et des flux SSE | `e2e/04-user-isolation-and-clumsy-user.spec.ts` |
| `nav.overview` | PrimaryNav | Vue d'ensemble | `[data-testid="nav-overview"]` | Tous | Tous | `GET /api/v1/human/summary`, `/guard/telemetry` | Synchronisé avec Back/Forward (`#view=overview`) | `e2e/01-admin-adaptive-ux.spec.ts` |
| `nav.sessions` | PrimaryNav | Sessions & Workers | `[data-testid="nav-sessions"]` | Tous | Tous | `GET /api/v1/human/resources`, `/persistent-sessions` | Unifie sessions, sandboxes isolés et workers | `e2e/03-approvals-sessions-journal.spec.ts` |
| `nav.approvals` | PrimaryNav | Validations | `[data-testid="nav-approvals"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/approvals` | Masqué si droit absent | `e2e/03-approvals-sessions-journal.spec.ts` |
| `nav.egress` | PrimaryNav | Accès réseau | `[data-testid="nav-egress"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/egress/policies` | Persistance vérifiée après F5 | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `nav.journal` | PrimaryNav | Journal d'activité | `[data-testid="nav-journal"]` | Tous | Tous | `GET /api/v1/human/events/recent`, `/stream` | Audit durable persistant côté serveur | `e2e/03-approvals-sessions-journal.spec.ts` |
| `nav.admin_dropdown` | PrimaryNav | Menu compact Administration | `[data-testid="nav-admin-menu"]` | `local_compose` | `admin-ai-guard` | — | Masqué pour `user-1` ; déplié en mode `enterprise`/`kubernetes` | `e2e/01-admin-adaptive-ux.spec.ts` |
| `nav.admin_users` | PrimaryNav | Administration → Utilisateurs | `[data-testid="nav-admin-memberships"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/admin/memberships` | Absent pour `user-1` | `e2e/01-admin-adaptive-ux.spec.ts` |
| `nav.admin_usage` | PrimaryNav | Administration → Quotas | `[data-testid="nav-admin-usage"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/admin/quota`, `/usage` | Absent pour `user-1` | `e2e/01-admin-adaptive-ux.spec.ts` |
| `nav.admin_configuration` | PrimaryNav | Administration → Paramètres | `[data-testid="nav-admin-configuration"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/admin/configuration` | Absent pour `user-1` ; K8s masqué si inactif | `e2e/01-admin-adaptive-ux.spec.ts` |
| `nav.mobile_drawer` | PrimaryNav | Menu tiroir mobile | `[data-testid="mobile-menu-open"]` | Tous | Tous | — | Zéro débordement à `390×844` | `e2e/01-admin-adaptive-ux.spec.ts` |
| `overview.open_simulator` | OverviewView | CTA 1-clic Tester une action | `[data-testid="open-action-simulator"]` | Tous | Tous | `POST /api/v1/human/policy/simulate` | Simulation sans effet | `e2e/01-admin-adaptive-ux.spec.ts` |
| `overview.period_filter` | OverviewView | Périodes (1h / 24h / 7j / 30j) | `[data-testid="overview-period-7d"]` | Tous | Tous | `GET /api/v1/human/summary`, `/guard/telemetry` | Mise à jour immédiate des KPIs & graphiques | `e2e/01-admin-adaptive-ux.spec.ts` |
| `overview.onboarding_dismiss` | OnboardingGuide | Guide premier démarrage 3 étapes | `[data-testid="onboarding-dismiss"]` | Tous | Tous | — | Affiché si espace vierge, masquable sans `localStorage` | `e2e/01-admin-adaptive-ux.spec.ts` |
| `simulator.action_kind_combobox` | ActionSimulatorModal | Combobox filtrable Type d'action | `[data-testid="simulator-action-kind"]` | Tous | Tous | `GET /api/v1/human/capabilities` | Alimenté par le catalogue serveur | `e2e/01-admin-adaptive-ux.spec.ts` |
| `simulator.run` | ActionSimulatorModal | Exécuter la simulation | `[data-testid="simulator-run-btn"]` | Tous | Tous | `POST /api/v1/human/policy/simulate` | Reçu d'audit durable ; résiste au double-clic | `e2e/01-admin-adaptive-ux.spec.ts` |
| `simulator.ai_explain` | ActionSimulatorModal | Assistance IA opt-in (blocage) | `[data-testid="simulator-ai-explain-btn"]` | Tous | Tous | `POST /api/v1/human/policy/explain` | `auto_applied: false`, badge source honnête | `e2e/01-admin-adaptive-ux.spec.ts` |
| `egress.open_wizard` | EgressView | Ouvrir Wizard Règle réseau | `[data-testid="egress-open-wizard"]` | Tous | `admin-ai-guard` | `POST /api/v1/human/policy/simulate` | Création guidée 3 étapes | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `egress.wizard_host_combobox` | EgressPolicyWizardModal | Combobox Domaines connus | `[data-testid="egress-wizard-host-combobox"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/capabilities` | Filtrage instantané + saisie personnalisée | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `egress.wizard_simulate` | EgressPolicyWizardModal | Simuler / Tester la règle | `[data-testid="egress-wizard-simulate-btn"]` | Tous | `admin-ai-guard` | `POST /api/v1/human/policy/simulate` | Détecte SSRF/conflits ; F5 en plein wizard = 0 mutation | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `egress.wizard_ai_explain_and_apply` | EgressPolicyWizardModal | Expliquer / Corriger avec l'IA + Appliquer | `[data-testid="egress-wizard-apply-ai-btn"]` | Tous | `admin-ai-guard` | `POST /api/v1/human/policy/explain` | Revalidé serveur (`Valide côté serveur`), zéro auto-apply | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `egress.wizard_confirm` | EgressPolicyWizardModal | Confirmer et enregistrer | `[data-testid="egress-wizard-confirm-btn"]` | Tous | `admin-ai-guard` | `POST /api/v1/egress/policies/replace` | Persistance prouvée après `F5` + reconnexion | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `egress.duplicate_rule` | EgressView | Dupliquer règle en 1 clic | `[data-testid="egress-duplicate-btn"]` | Tous | `admin-ai-guard` | Pré-remplit le Wizard | Zéro mutation avant confirmation | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `egress.inspect_drawer` | EgressView | Inspection structurée règle réseau | `[data-testid="egress-inspect-btn"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/egress/policies` | Preuve cryptographique repliée par défaut | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `egress.revoke_rule` | EgressView | Révoquer règle réseau | `[data-testid="egress-revoke-btn"]` | Tous | `admin-ai-guard` | `POST /api/v1/egress/policies/revoke` | Révocation durable & nettoyage idempotent | `e2e/02-egress-wizard-and-persistence.spec.ts` |
| `approvals.decide_and_inspect` | ApprovalsView | Valider / Refuser & Inspection | `[data-testid="approval-approve-btn"]` | Tous | `admin-ai-guard` | `POST /api/v1/human/approvals/{id}/decide` | Modale de confirmation + reçu d'audit durable | `e2e/03-approvals-sessions-journal.spec.ts` |
| `sessions.persistent_wizard` | SessionsView | Wizard Session isolée persistante | `[data-testid="ps-open-wizard-btn"]` | Tous | Autorisés | `POST /api/v1/human/persistent-sessions` | Affiché si `persistent_sessions_enabled: true` | `e2e/03-approvals-sessions-journal.spec.ts` |
| `sessions.target_combobox` | SessionsView | Combobox Cible autorisée | `[data-testid="session-target-combobox"]` | Tous | Autorisés | `GET /api/v1/human/owned/sessions/targets` | Recherche instantanée sans UUID brut | `e2e/03-approvals-sessions-journal.spec.ts` |
| `sessions.emergency_stop` | SessionsView | Arrêt d'urgence de session | `[data-testid="session-emergency-stop-btn"]` | Tous | Autorisés | `POST /api/v1/human/owned/sessions/{id}/stop` | Ordre durable audité avant effet | `e2e/03-approvals-sessions-journal.spec.ts` |
| `journal.search_and_verdict_filter` | JournalView | Recherche & filtres Journal | `[data-testid="journal-search-input"]` | Tous | Tous | `GET /api/v1/human/events/recent` | Filtrage instantané + flux SSE direct | `e2e/03-approvals-sessions-journal.spec.ts` |
| `journal.inspection_drawer` | JournalView | Drawer d'inspection structuré | `[data-testid="journal-inspect-btn"]` | Tous | Tous | `GET /api/v1/human/events/recent` | Qui/Quoi/Décision/Motif + preuve crypto repliée | `e2e/03-approvals-sessions-journal.spec.ts` |
| `journal.export_csv` | JournalView | Export CSV propre | `[data-testid="journal-export-csv"]` | Tous | Tous | Formatage client vérifié | Neutralise `= + - @`, zéro secret | `e2e/03-approvals-sessions-journal.spec.ts` |
| `journal.export_markdown` | JournalView | Export Markdown | `[data-testid="journal-export-md"]` | Tous | Tous | Formatage client vérifié | Tableau échappé, zéro secret | `e2e/03-approvals-sessions-journal.spec.ts` |
| `users.search_and_edit` | UsersView | Recherche & délégation droits | `[data-testid="users-search-input"]` | Tous | `admin-ai-guard` | `GET/POST /api/v1/human/admin/memberships` | Masqué pour `user-1` | `e2e/01-admin-adaptive-ux.spec.ts` |
| `config.verify_integrity` | ConfigurationView | Vérifier l'intégrité d'audit | `[data-testid="config-verify-integrity-btn"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/admin/integrity` | Vérification à la demande + reçu durable | `e2e/01-admin-adaptive-ux.spec.ts` |
| `supervision.tabs_and_inspect` | SupervisionView | Flotte Workers / Brokers / Ressources | `[data-testid="supervision-tab-workers"]` | Tous | `admin-ai-guard` | `GET /api/v1/human/{workers,owned/brokers,resources}` | Inspection structurée zéro UUID en façade | `e2e/01-admin-adaptive-ux.spec.ts` |
