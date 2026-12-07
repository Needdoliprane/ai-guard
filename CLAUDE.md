# ai-guard — entrée Claude Code

@AGENTS.md

Points propres à Claude Code ; tout le reste est dans `AGENTS.md`.

- La session Claude Code principale, désignée par le mainteneur, est le coordinateur unique (`AGENTS.md`, §Méthode de travail) : elle seule affecte, intègre, pousse, tient le registre canonique dans le checkout principal et ferme les ressources. Un sous-agent ou une session secondaire ouvre le registre à chaque reprise, n'y écrit pas et ne pousse pas ; il transmet au coordinateur ses changements d'état et leurs preuves.
- Les règles `.claude/rules/*.md` se chargent automatiquement. `storage.md` résume le [contrat de stockage](docs/engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant), qui fait foi, règles MySQL owned comprises. `handoff-traceability.md` impose la **Règle globale : Handoff & Traçabilité obligatoire** (mise à jour systématique et auditable de `HANDOFF.md` à la racine et de `docs/progress.md` avec identité d'exécution, journal chronologique, preuves vérifiées, état des tâches et ressources actives, sans aucun secret ni chemin personnel).
- Les skills sont dans `.claude/skills/` et s'invoquent avec `/nom`. La correspondance des rôles de modèle (tests économes, déblocage technique) est dans `AGENTS.md`, §Notes par outil ; le mandat nomme le modèle choisi.
- Interdiction absolue, jusqu'à la V1 disponible, du Legacy, de l'historique et de la compatibilité dans le produit (`AGENTS.md`, §Périmètre V1) : la rappeler dans chaque mandat et refuser tout lot qui en ajoute ou en dépend.
- Transmettre le mandat de `AGENTS.md`, §Délégation, à chaque sous-agent avant son premier outil, sans supposer qu'il a reçu les consignes ou les réglages.
- Mémoire de session, réglages personnels et aides locales (créneaux Cargo, profils QA) relèvent de la configuration locale et ne s'inscrivent pas dans les consignes communes.
