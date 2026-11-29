# Skills Matt Pocock dans ai-guard

Le projet intègre les 27 skills des groupes `engineering` et `productivity` distribués par le plugin amont 1.3.2. Chaque import comprend ses fichiers de référence et ses métadonnées Codex lorsqu'elles existent. [Révision amont `abeeaf95660ba9e8b7c753eb38f441ca707a8823`](https://github.com/mattpocock/skills/tree/abeeaf95660ba9e8b7c753eb38f441ca707a8823) · [Licence MIT de Matt Pocock](../../.agents/skills/LICENSE.mattpocock)

Les fichiers sont disponibles depuis ce checkout sous [`.agents/skills/`](../../.agents/skills/) pour Codex et [`.claude/skills/`](../../.claude/skills/) pour Claude Code. Utiliser par exemple `$tdd` dans Codex ou `/tdd` dans Claude Code. En cas d'homonyme ou d'absence du skill dans la liste du client, indiquer le chemin du `SKILL.md` du projet.

Aucun skill propre à ai-guard n'existe. Les procédures de vérification, de qualification runtime, de revue de sécurité et de revue de release sont dans la [stratégie de tests](../engineering/TEST_STRATEGY.md), les [tests locaux cloud](../engineering/LOCAL_CLOUD_TESTS.md), le [suivi des audits](../engineering/AUDIT_FOLLOWUP.md) et la [liste de publication](../engineering/RELEASE_CHECKLIST.md).

Constat daté, à rapprocher de la version installée : la découverte des 27 skills a été vérifiée hors réseau dans Codex CLI 0.170.0 et Claude Code 2.1.330, et `/code-review` résolvait alors le skill du projet.

| Besoin | Skills |
|---|---|
| Isoler un défaut et conserver la recette | `diagnosing-bugs`, `tdd` |
| Clarifier un contrat ou découper une fonctionnalité | `grill-with-docs`, `to-spec`, `to-tickets` |
| Avancer par lots indépendants et coordonner l'intégration | `implement-spec`, `implement` |
| Relire un lot par rapport au besoin et aux règles du dépôt | `code-review` |
| Reprendre un travail entamé par un autre agent | `handoff` |

La configuration du projet est définie dans les guides [tickets](issue-tracker.md), [triage](triage-labels.md) et [domaine](domain.md). Les workflows d'implémentation respectent les propriétaires des lots et préservent les worktrees des tâches en cours. Tests, revues, affectations et worktrees suivent [`AGENTS.md`](../../AGENTS.md) (méthode de travail, délégation, cycle de vie) et le [cycle de vie des ressources](../engineering/WORKSPACE_LIFECYCLE.md). Pour une régression utilisateur, réutiliser le script CLI ou navigateur reproductible qui exerce le comportement concerné ; une revue de conformité se fonde sur le contrat et la candidate effectivement testée.

Les opérations Git et les scripts proposés par les skills suivent le périmètre de la demande et les règles du dépôt. Seul le coordinateur pousse, vers le distant configuré, les lots cohérents, validés et relus, comme le demande le mainteneur (`AGENTS.md`, §Documentation, configuration et publication) ; un skill ou un sous-agent ne pousse pas. Une pull request, une issue ou toute autre action sur GitHub ou GitLab requiert une autorisation explicite du mainteneur, même si le workflow amont la prévoit.

Pour mettre à jour, choisir un commit amont explicite, relire les instructions et scripts qui changent, importer les mêmes dossiers dans les deux emplacements et actualiser la référence de provenance. `diff -qr .agents/skills .claude/skills` vérifie la parité, qui doit rester complète.
