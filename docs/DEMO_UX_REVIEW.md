# Revue UX & Critique Visuelle — `ai-guard` (Avant → Après)

Date : 2026-12-11
Branche : `feat/push-product-4-levels-ux-demo`
Périmètre inspecté : Console Web `ai-guard` (`1440×900` desktop et `390×844` mobile) sur `ai-guard-live` (`https://127.0.0.1:18444`), mode Local Open Source (`https://127.0.0.1:18446`) et mode Kubernetes (`9` onglets de navigation).

---

## Méthode d’évaluation

Chaque vue principale (`Vue d’ensemble`, `Sessions & Workers`, `Validations`, `Accès réseau`, `Assistant règle réseau`, `Supervision de la flotte`, `Journal d’activité`, `Utilisateurs`, `Paramètres`, menu mobile) a été capturée en conditions réelles puis évaluée sur 5 critères stricts :

1. Finalité réelle immédiatement lisible en moins de 3 secondes.
2. Aucun bloc vide occupant la moitié ou les trois quarts de l’écran (anti-vide-mort).
3. Absence de débordement horizontal, de troncature ou de recouvrement de navigation (`1440×900` et `390×844`).
4. Passage à l’échelle sans friction sur les configurations denses (25 à 30 destinations réseau, sessions multiples).
5. Données lisibles par un humain : zéro UUID ou JSON brut en façade, zéro style inline (CSP `style-src 'self'`), zéro jargon interne banni.

---

## Journal Avant → Constat critique → Après

### 1. Barre de navigation principale (`front/src/App.tsx`) — Mode Kubernetes (9 onglets)

- **Avant** : À `1440px`, lorsque la détection automatique expose les 9 onglets du mode Kubernetes, l’onglet le plus à droite (`Paramètres`) pouvait venir buter ou se faire rogner contre le bouton `Actualiser`.
- **Constat critique** : Le conteneur de navigation (`max-w-[1280px]`) et l’espacement fixe (`px-3 gap-2`) ne s’adaptaient pas au nombre d’onglets affichés.
- **Après** : Conteneur élargi à `max-w-[1400px]` avec densité adaptative (`gap-1.5 px-2.5` dès que `primaryNavItems.length > 6`), vérifié sans chevauchement ni débordement (`scrollWidth - innerWidth === 0`).

### 2. `Sessions & Workers` (`front/src/views/SessionsView.tsx`) — Panneau droit vide & liste multi-sessions

- **Avant** : Sans session active et en contexte `Administration`, le panneau droit (`xl:col-span-7`) affichait un `EmptyState` isolé dans une grande carte vide (près des 3/4 de l’écran) tandis que le sélecteur de cible à gauche restait grisé (`Aucune cible disponible`) sans explication. De plus, aucune recherche n’existait lorsque plusieurs sessions isolées persistantes étaient lancées.
- **Constat critique** : Un nouvel opérateur ne savait pas pourquoi la liste de cibles était désactivée ni comment démarrer sa première session.
- **Après** :
  - Explication explicite sous le sélecteur en mode `Administration` (*« Le lancement nominatif s’effectue depuis votre espace personnel. »*).
  - Remplacement du vide droit par un **Guide de démarrage & Confinement** avec bouton direct **`Basculer vers l’espace Personnel`** (et raccourci `Nouvelle session isolée` lorsque disponible) + 3 cartes synthétiques (`1. Cible vérifiée`, `2. Confinement strict`, `3. Arrêt immédiat`).
  - Ajout d’une barre de recherche/filtrage (`ps-search-input`) dès `>= 2` sessions isolées persistantes, avec rendu virtuel progressif (`.ag-cv-auto`).

### 3. `Validations` (`front/src/views/ApprovalsView.tsx`) — Écran vide à 75 %

- **Avant** : Quand aucune approbation humaine n’était en attente, la page n’affichait qu’une petite boîte centrée au milieu d’un grand espace blanc.
- **Constat critique** : Aucune action proposée pour tester le cycle d’approbation ni explication de son fonctionnement.
- **Après** : Ajout de deux actions rapides en 1 clic (**`Tester une action sensible`** ouvrant le simulateur + **`Configurer l’accès réseau`**) et d’un triptyque numéroté *Cycle de validation humaine* (`01 Interception avant effet`, `02 Décision nominative auditée`, `03 Consommation unique & traçabilité`).

### 4. `Supervision de la flotte` (`front/src/views/SupervisionView.tsx`) — États vides sans relance

- **Avant** : Sur une installation fraîche ou sans worker actif, les onglets `Workers`, `Brokers` et `Ressources` n’offraient aucun lien vers l’action suivante.
- **Constat critique** : Impasse de navigation et grande surface vide sous la barre d’onglets.
- **Après** : Bouton direct **`Ouvrir Sessions & Workers →`** (et `Voir la configuration` sur `Brokers`) + 3 cartes *Posture d’exécution supervisée* (`1. Isolation par conteneur`, `2. Quotas CPU / RAM / PID`, `3. Arrêt d’urgence garanti`).

### 5. `Accès réseau` & Assistant (`EgressView.tsx` + `EgressPolicyWizardModal.tsx`) — Passage à l’échelle (25–30 destinations)

- **Avant** :
  - L’état vide ne proposait pas de profil de démarrage en 1 clic.
  - Les politiques chargées n’avaient ni recherche de domaine, ni filtre de protocole, ni repliement au-delà de quelques destinations, ni export JSON.
  - L’assistant n’offrait que 3 profils basiques et imposait d’ajouter les hôtes un par un ; à 25 destinations, la liste débordait verticalement la modale.
- **Constat critique** : Sur une configuration dense de 25 à 30 destinations (« Config de l’Enfer »), l’édition et la relecture devenaient fastidieuses et la modale s’étirait excessivement.
- **Après** :
  - **État vide enrichi** : 3 cartes de démarrage en 1 clic (`Strict 0`, `Équilibré 3`, `Développement IA 8`) ouvrant l’assistant pré-rempli.
  - **Barre haute densité dans `EgressView`** : recherche instantanée de destinations (`egress-dest-search`), filtre protocole (`Tous`, `HTTPS`, `HTTP`, `TCP`), repliement/dépliement automatique au-delà de 8 destinations (`egress-toggle-expand`), export JSON portable zéro-secret en 1 clic (`egress-export-btn`).
  - **Assistant enrichi (`EgressPolicyWizardModal`)** : 2 nouveaux profils prêts à l’emploi (`Développement IA` 8 hôtes + `Entreprise (25 hôtes)`), **Import en masse / JSON** multi-lignes (`host`, `host:port`, URL ou export JSON avec déduplication), filtre interne du brouillon dès `> 6` hôtes (`egress-wizard-dest-filter`), bouton `Tout vider`, et conteneur défilant borné (`max-h-52`) utilisant `.ag-cv-auto`.

### 6. Responsive Mobile (`390×844`)

- **Vérification** : `document.documentElement.scrollWidth - window.innerWidth === 0` sur mobile et desktop. Les cartes d’onboarding, filtres et tableaux empilés (`ag-table-stack`) restent lisibles sans troncature ni débordement.

---

## Preuves automatisées associées

- Build production TypeScript + Vite (`tsc --noEmit && vite build`) : **PASS** (`0` erreur, `1,98 s`).
- Tests unitaires front (`cd front && npm test`) : **353/353 PASS** (incluant `zéro style inline`, `zéro jargon banni sur les façades`, `zéro URL distante en dur`, `interactive-coverage.json` synchronisé).
- Captures Avant / Après vérifiées visuellement sur `1440×900` et `390×844`.
