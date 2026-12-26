# Sessions longues en conteneur persistant (`ai-guard.persistent-session.v1`)

> Contrat technique et d'exploitation du module [`src/persistent_session/`](../../src/persistent_session/mod.rs) et de la CLI `agentsandbox persistent-session`.

## 1. Objectif et distinction avec les exécutions éphémères 1-shot

En complément des workers jetables 1-shot (`broker serve` / Jobs Kubernetes éphémères), `ai-guard` propose un mode explicite de **session longue en conteneur persistant dédié**, conçu pour exécuter une séquence d'opérations conservant un état `/workspace` entre commandes, détachements et reconnexions — sans affaiblir l'isolation ni le kill-switch.

### Pagination V2

La requête `GET /api/v1/human/persistent-sessions/pages` accepte de 0 à 200 lignes par segment, avec 50 par défaut. Au moins une des limites `active_limit` et `history_limit` doit être positive.

The session page accepts 0 to 200 rows per segment and defaults to 50. At least one of `active_limit` and `history_limit` must be positive.

### Activité et expiration / Activity and expiry

SQLite conserve la date d’activité la plus récente. Une commande qui se termine en retard ne raccourcit pas le délai d’inactivité. La durée de vie absolue reste inchangée.

SQLite keeps the latest activity timestamp. A late command completion cannot shorten the idle timeout. The absolute lifetime is unchanged.

Si un arrêt est enregistré avant le rattachement ou le détachement, la tentative tardive échoue. La session conserve la date et le motif de l’arrêt. Même si le moteur signale entre-temps que le conteneur est arrêté, le journal ne contient ni deuxième arrêt ni succès pour cette tentative.

If a stop commits before an attach or detach transition, the late attempt fails. The session keeps the original stop time and reason. Even if the runtime reports that the container has stopped, the log records neither a second stop nor a successful transition for that attempt.

### Captures concurrentes / Concurrent checkpoints

Chaque capture écrit dans `ckpt-<checkpoint_id>.tar.gz`. Le même identifiant relie la demande au résultat dans le journal. `created_at_ms` date la demande. SQLite attribue les générations dans l’ordre d’enregistrement des archives, même si les captures se terminent dans l’ordre inverse.

Each checkpoint writes to `ckpt-<checkpoint_id>.tar.gz`. The same ID links the request to its result in the tenant’s SQLite audit log. `created_at_ms` records the request time. SQLite assigns generations in registration order, even when snapshots finish in reverse order.

Après une interruption entre la demande et le début de la capture, la réouverture conserve la demande sans lui attribuer de génération. La prochaine capture réussie prend le numéro qui suit la dernière archive enregistrée.

After an interruption between the request and the start of a snapshot, reopening preserves the request without assigning it a generation. The next successful checkpoint takes the number after the last registered archive.

Une lecture interrompue (`EINTR`) reprend sans recompter les octets déjà copiés. Une erreur persistante ou un dépassement de la limite interrompt la capture sans reçu de réussite.

An interrupted read (`EINTR`) resumes without counting the same bytes twice. A persistent error or a size limit overrun stops the capture without a success receipt.

## 2. Invariants de sécurité non négociables (fail-closed)

| Invariant | Mécanisme appliqué |
|---|---|
| **Isolation stricte 1:1** | 1 conteneur persistant = 1 seul `tenant_id` et 1 seule identité propriétaire (`owner_principal_id`). Tout accès `exec`, `checkpoint`, `detach`, `attach`, `status` ou `stop` par un autre tenant ou un autre propriétaire est refusé et inscrit dans l'audit chaîné (`access_denied`). |
| **Persistance maîtrisée** | Volume nommé dédié par session (`aig-ps-<tenant_hash>-<session_short>-work`) monté sur `/workspace`. Aucun bind mount de projet hôte ni socket moteur. Snapshots `/workspace` horodatés en archive `.tar.gz` privée `0600` avec empreinte SHA-256 durable en SQLite. Chaque capture utilise son propre `checkpoint_id` pour le nom d'archive (`ckpt-<checkpoint_id>.tar.gz`) et pour relier demande et résultat ; SQLite attribue atomiquement la génération dans l'ordre d'enregistrement sans recul de compteur lors de captures concurrentes. |
| **Durcissement conteneur** | Non-root (`uid != 0`, défaut `1000:1000`), `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit` borné (`16..=512`), `--memory` + `--memory-swap` égaux (`64..=8192 MiB`), `--cpus` borné (`0.1..=8.0`), `--tmpfs /tmp:rw,nosuid,nodev,noexec`. |
| **Zero-Secret** | Filtrage strict de l'environnement (`validate_zero_secret_env` + `verify_worker_zero_llm_secrets`) bloquant clés LLM, jetons OAuth/OIDC, clés privées CA, mots de passe DB et `DOCKER_HOST`. |
| **Réseau & Egress** | `--network=none` par défaut. En mode `controlled_internal`, rattachement exclusif à un réseau interne isolé (refus de `host`, `bridge`, `default`, `slirp4netns`, `pasta`) + volume CA public `:ro` + proxy Egress Control Plane (`connect-permits`). |
| **Quotas & Expiration** | Quotas par tenant contrôlés atomiquement en transaction SQLite (`max_active_sessions`, `max_total_memory_mb`, `max_total_cpus_millicores`). TTL absolu (`60s..=7j`) et `idle_timeout_secs` (`30s..=24h`) appliqués à chaque opération et par `reap`. Lors d'opérations concurrentes, `last_activity_at_ms` conserve toujours la plus récente des dates fournies (`MAX(...)`) afin qu'une fin tardive ne rapproche jamais l'expiration. |
| **Kill-switch instantané** | `PersistentSessionManager::spawn_kill_switch_watcher` s'abonne en temps réel à `KillSwitchCoordinator::subscribe()` (et `handle_kill_switch_record` agit en synchrone). Toute révocation GuardPort `/v1/revocations` (tenant, mission ou sujet) marque la session `revoked` en SQLite et exécute immédiatement `docker rm -f` / `podman rm -f`. |
| **Audit durable chaîné** | Un registre SQLite par tenant sous `tenants/tenant-<empreinte>.sqlite` (`0600`, `WAL`, `synchronous=FULL`, `O_NOFOLLOW`) avec chaîne SHA-256 vérifiée à l'ouverture (`verify_audit_chain`). |

## 3. Commandes CLI (`agentsandbox persistent-session`)

Ces commandes supposent un opérateur local de confiance (`--trusted-control-local`), un répertoire privé `STATE_DIR` (`0700`) et une image disponible localement. Pour `exec`, vérifiez `exit_code` ainsi que `stdout_truncated` et `stderr_truncated` : un flux est marqué incomplet dès qu'il dépasse 256 Kio ou subit une erreur de lecture définitive (une interruption temporaire `EINTR` est réessayée).

```sh
# 1. Créer une session longue persistante (réseau coupé par défaut)
agentsandbox persistent-session --trusted-control-local --state-dir "$STATE_DIR" create \
  --tenant-id tenant-a --owner user:alice \
  --image agentsandbox-unleash-worker:ea71f553 \
  --ttl-secs 3600 --idle-timeout-secs 900

# 2. Exécuter des commandes structurées (sans shell hôte) conservant l'état /workspace
agentsandbox persistent-session --trusted-control-local --state-dir "$STATE_DIR" exec \
  --session-id "$SID" --tenant-id tenant-a --owner user:alice -- /usr/bin/id

# 3. Créer un checkpoint SHA-256 du workspace
agentsandbox persistent-session --trusted-control-local --state-dir "$STATE_DIR" checkpoint \
  --session-id "$SID" --tenant-id tenant-a --owner user:alice

# 4. Détacher puis réattacher proprement
agentsandbox persistent-session --trusted-control-local --state-dir "$STATE_DIR" detach \
  --session-id "$SID" --tenant-id tenant-a --owner user:alice
agentsandbox persistent-session --trusted-control-local --state-dir "$STATE_DIR" attach \
  --session-id "$SID" --tenant-id tenant-a --owner user:alice

# 5. Révoquer la session et demander la suppression de son volume de test
agentsandbox persistent-session --trusted-control-local --state-dir "$STATE_DIR" revoke \
  --session-id "$SID" --tenant-id tenant-a --actor user:secops --reason emergency --remove-volume
```

## 4. Commandes dans le dashboard

Pour une commande, une capture, un rattachement, un détachement, un arrêt ou une révocation, le tableau de bord vérifie que le reçu désigne la session demandée. Un reçu d’une autre session laisse l’action sans confirmation.

For commands, checkpoints, attach, detach, stop and revoke, the dashboard checks the session ID in the receipt. A reply for a different session leaves the action unconfirmed.

Chaque session active conserve son brouillon en mémoire dans la vue. La réponse d’une commande efface uniquement la saisie envoyée. Une nouvelle saisie, même identique, reste disponible au retour dans la session.

The dashboard keeps a draft in memory for each active session while the view is open. A command reply clears only the submitted edit. New input, even if identical, is still available when you return to that session.

Après une réponse perdue, le tableau de bord relit les sessions sans renvoyer la demande. Changer de contexte annule cette reprise. Si la lecture échoue, les actions disparaissent et « Réessayer » relance la lecture. L’état d’une session ne confirme pas à lui seul le résultat d’une commande.

After a lost reply, the dashboard reloads the sessions without resending the request. Switching context cancels this recovery. If the read fails, the actions disappear and “Retry” repeats the read. The session state alone cannot confirm a command’s outcome.

Le champ de la session sélectionnée sépare les arguments sur les espaces hors guillemets. Les guillemets simples ou doubles regroupent le texte ; après le nom du programme, `""` et `''` conservent chacun un argument vide. Un programme vide ou un guillemet non fermé bloque l'envoi avant requête. Le résultat distingue `exit_code` et l'état incomplet de chaque flux (`stdout` / `stderr`), conserve chaque brouillon attaché à sa session, et une erreur de lecture de la liste reste affichée avec bouton « Réessayer ».
