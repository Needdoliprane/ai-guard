# Contract — Persistent Unleash Workspaces & Zero-Trust Web UI Proxy (`aifm.persistent-workspace.v1`)

> **Status**: Qualification contract for Mandat 41, version `0.0.1`. The gateway still needs a persistent backend at startup. Until one is attached, start and resume return a service-unavailable error.
> **Coordinated mandates**: Mandat 41 (`ai-guard`), Mandat 42 (`Unleash`), Mandat 43 (`ovpt-aifm`), Mandat 44 (`ovpt-hector`).

## 1. Purpose & Security Model

In addition to ephemeral one-shot sandboxes, Mode 2 AIFM (`--aifm-config`) supports **persistent Unleash interactive workspaces** where a dedicated volume (`/workspace`) persists across pause/resume cycles while every UI interaction traverses AI-Guard's authenticated reverse proxy.

### Non-negotiable invariants

1. **Strict isolation (`1 workspace = 1 tenant + 1 owner`)**: no cross-tenant or cross-owner workspace sharing; IDOR on `workspace_id` returns `403 Forbidden`.
2. **Zero host port / Zero direct Ingress**: worker containers/Pods NEVER expose a host port or direct Ingress. All HTTP, SSE, and WebSocket traffic passes through `/ui-proxy/workspaces/{workspace_id}/*`.
3. **Zero-Secret workers**: LLM API keys and OAuth tokens are forbidden in worker env and mounts (`verify_worker_zero_llm_secrets`). Every LLM call traverses AIFM C14 mTLS (`UNLEASH_C14_RELAY_URL`) and every sensitive action traverses GuardPort v1.1 mTLS (`UNLEASH_GUARD_URL`, `UNLEASH_GUARD_MODE=required_fail_closed`).
4. **Hardened Docker & Kubernetes**:
   - Docker: `--runtime=<runtime>` from the required `runtime` setting (gVisor `runsc` or Kata `kata*` registered in the daemon; `runc` and any other value are refused at startup, and an unregistered runtime makes start return `503`), `--pull=never`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user 1000:1000`, `--pids-limit`, `--memory`, `--cpus`, `--tmpfs /tmp:rw,noexec,nosuid,size=128m`, verified `Internal == true` network, dedicated volume `aig-pw-<tenant8>-<ws8>`. All Docker workspaces of one gateway join that same network: a workspace can reach another workspace's UI port, and only the per-workspace HMAC key of the `x-aiguard-*` proxy headers separates them. The backend `program` must accept `run --runtime` (Docker Engine, or native Podman on Linux); the Podman remote client (`podman machine` on macOS and Windows) has no `--runtime` flag, so every start fails closed with `503` there.
   - Kubernetes requires a `ReadWriteOncePod` PVC, PSS `restricted`, a qualified `RuntimeClass` (`gvisor` or `kata*`) and `automountServiceAccountToken: false`. **CLD-077**: before any mutation, `start` reads `storage_class_name` and refuses default cluster classes (`is-default-class=true`), missing/unreadable classes, and shared-export classes unless either (a) its provisioner is listed in `capacity_enforcing_provisioners` (which rejects `nfs.csi.k8s.io`, `smb.csi.k8s.io`, `nfs-subdir-external-provisioner`, `rancher.io/local-path`), or (b) cluster-admin labelled the non-default erasing class `ovtp.io/purpose=ai-guard-workspaces` on an isolated workspace dataset (e.g. `truenas-nfs-{dev,qa}-workspaces` with dedicated ZFS `refquota`). An existing PVC whose `storageClassName` or `requests.storage` mismatches is refused fail-closed. Additionally, `AifmConfigV1.max_total_workspace_storage_gib` (default `100` GiB) bounds aggregate `storage_gib` across non-killed persistent workspaces on both `create` and `start`, releasing capacity on `kill`. The [homelab policies](../../deploy/kubernetes/homelab/components/persistent-unleash-workspaces/README.md) restrict UI access to the gateway and workspace egress to GuardPort, the workspace relay and DNS.
5. **Single-use `ui-ticket` -> Cryptographically bound cookie & mandatory origin isolation (`OPUS-033`)**: tickets are stored only as `SHA-256(ticket)` in `aifm_control.sqlite`, consumed atomically inside `BEGIN IMMEDIATE`, and exchanged via `POST /_auth/exchange` into `__Secure-aiguard_ws_ui` (`Path=/ui-proxy/workspaces/{workspace_id}; Secure; HttpOnly; SameSite=Strict`) bound to `(tenant_id, owner_principal_id, workspace_id, generation)`. `ui_proxy_origin` is **required** whenever `persistent_workspaces` is configured, must use a host distinct from the gateway's OIDC `web_origin` (refused at boot otherwise), and supports the per-workspace template `https://{workspace}.<suffix>` (deriving `https://w-<uuid-simple>.<suffix>` for `UiTicketResponseV1.ui_origin`, dashboard links, and `UNLEASH_WEB_PUBLIC_ORIGIN`). Without a configured `ui_proxy_origin`, `/ui-proxy/workspaces/*` returns opaque `404 Not Found` and never falls back to `oidc.web_origin`.
6. **Live Kill-Switch & Pause tear-down**: `pause`, `kill`, `DELETE`, and tenant-wide GuardPort `/v1/revocations` immediately revoke SQLite UI sessions and push on broadcast channels (`AifmService::subscribe_workspace_ui_revocations` + `KillSwitchCoordinator::subscribe`) to close active WebSockets (`CloseCode::Policy 1008`) and SSE streams instantaneously. GuardPort revocations of the workspace owner (`principal:<owner_principal_id>`) or of the control plane (`control_plane:*`) follow the persistent-session rules: they close live streams, and ticket issuance, ticket exchange and every proxied request return `403` while active. Project-scoped revocations do not apply, since a workspace has no project.
7. **Audit before effect**: every lifecycle transition (`created`, `started`, `paused`, `checkpointed`, `ui_ticket_issued`, `ui_session_started`, `killed`) appends a redacted hash-chained event to `aifm_audit_events` before committing state.
8. **Mode 1 Standalone untouched**: when `--aifm-config` is omitted (`state.aifm == None`), `/api/v1/installations/*` and `/ui-proxy/workspaces/*` return opaque `404 Not Found`.

---

## 2. Mode 2 Control-Plane API (`/api/v1/installations/{installation_id}/persistent-workspaces`)

All Mode 2 routes require `AifmAuthenticated` (Bearer + pinned mTLS identity when configured), reject query strings (`400 INVALID_REQUEST`), and enforce `#[serde(deny_unknown_fields)]`.

| Method & Path | Role | Status | Description |
|---|---|---|---|
| `POST /persistent-workspaces` | `mission_operator` | `201` | Create persistent workspace metadata & dedicated HMAC key (`image_digest` allowlisted). |
| `GET /persistent-workspaces` | `read` / `mission_operator` | `200` | List workspaces of the installation (optional header `x-aiguard-owner-principal` filter). |
| `GET /persistent-workspaces/{workspace_id}` | `read` / `mission_operator` | `200` | Inspect one workspace (optional `x-aiguard-owner-principal` enforces `403` on mismatch). |
| `POST /persistent-workspaces/{workspace_id}/start` (alias `/resume`) | `mission_operator` | `200` | Start or resume container/Pod on its persistent volume (`generation += 1`, state `RUNNING`). A request observing `RUNNING` or overlapping with an in-flight `start`/`resume` for the same workspace on the same service instance returns `409 Conflict` before contacting the backend. |
| `POST /persistent-workspaces/{workspace_id}/pause` (alias `/sleep`) | `mission_operator` | `200` | Cut live UI sessions/WS, stop container/Pod (`SIGTERM`), keep `/workspace` intact (`PAUSED`). |
| `POST /persistent-workspaces/{workspace_id}/checkpoint` | `mission_operator` | `200` | Create verified `.tar.gz` snapshot (<= 64 MiB), record SHA-256 + `audit_seq`/`audit_hash`. Keeps the five newest archives per workspace. |
| `POST /persistent-workspaces/{workspace_id}/ui-ticket` | `mission_operator` | `201` | Issue single-use UI ticket (`ttl_seconds` in `10..=120`, default `60`). Enforces exact `owner_principal_id` (`403` otherwise). |
| `POST /persistent-workspaces/{workspace_id}/kill` | `mission_operator` | `200` | Live Kill-Switch: revoke all UI sessions, cut WS/SSE, destroy workload. Volume deleted ONLY if `remove_volume: true`. A confirmed kill deletes every checkpoint archive of the workspace and its receipt. |
| `DELETE /persistent-workspaces/{workspace_id}` | `mission_operator` | `200` | Alias of `/kill` (optional JSON body `{ "remove_volume": true, "reason": "..." }`). |

Start and resume recheck the workspace deadline inside the final write transaction. At or after expiry the service returns `409` and requests cleanup without deleting the volume. It does not publish `RUNNING` or advance the generation. Cleanup still requires runtime confirmation.

Le démarrage et la reprise revérifient l’échéance dans la transaction finale. Dès l’expiration, le service renvoie `409` et demande le nettoyage en conservant le volume. Il ne publie pas `RUNNING` et ne change pas la génération. Le moteur doit encore confirmer le nettoyage.

Overlapping checkpoints retain separate archives. The summary selects the newest capture time, breaking ties by the durable audit sequence. A slow earlier capture cannot move the workspace timestamp backwards.

Les captures concurrentes conservent des archives distinctes. Le résumé retient la date de capture la plus récente, puis la séquence d’audit durable en cas d’égalité. Une capture antérieure terminée en retard ne fait pas reculer l’horodatage de l’espace.

The gateway keeps the five newest checkpoints of each workspace. Before capture, the archives already in `persistent-workspace-checkpoints`, plus 64 MiB for each capture in flight and for the new one, must fit `checkpoint_budget_bytes` (default 256 MiB, half the 512Mi `emptyDir` of DEV/QA, where `statvfs` reports the node disk); otherwise the checkpoint returns `503`. Recording a new one deletes the older rows in the same transaction and lists them in `pruned_checkpoint_ids` of the `persistent_workspace.checkpointed` audit event. Their archives are removed after commit. An archive whose receipt could not be recorded is removed as well. A confirmed kill deletes the workspace's checkpoint receipts in its transaction, sets `latest_checkpoint_sha256` and `latest_checkpoint_bytes` to NULL, counts the receipts in `checkpoints_purged` of the `persistent_workspace.killed` audit event, then removes every archive after commit; the volume follows `remove_volume`. A checkpoint that completes after the kill returns `409` and removes its own archive.

La passerelle conserve les cinq captures les plus récentes de chaque espace. Avant la capture, les archives déjà présentes dans `persistent-workspace-checkpoints`, plus 64 Mio par capture en cours et pour la nouvelle, doivent tenir dans `checkpoint_budget_bytes` (256 Mio par défaut, la moitié de l’`emptyDir` de 512Mi en DEV/QA, où `statvfs` lit le disque du nœud) ; sinon la capture renvoie `503`. L’enregistrement d’une nouvelle capture supprime les lignes plus anciennes dans la même transaction et les cite dans `pruned_checkpoint_ids` de l’événement d’audit `persistent_workspace.checkpointed`. Leurs archives sont effacées après validation. Une archive dont le reçu n’a pas pu être enregistré est aussi effacée. Un kill confirmé supprime les reçus de capture de l’espace dans sa transaction, remet à NULL `latest_checkpoint_sha256` et `latest_checkpoint_bytes`, compte les reçus dans `checkpoints_purged` de l’événement d’audit `persistent_workspace.killed`, puis efface toutes les archives après validation ; le volume suit `remove_volume`. Une capture terminée après le kill renvoie `409` et efface sa propre archive.

Each UI ticket issuance deletes, in its transaction, the UI tickets and sessions that expired more than one hour earlier, together with the owner identifier and display name they carry. Expired rows remain until the next issuance. A token whose row has been deleted gets `401`, as an expired one does. Workspace records, `KILLED` ones included, keep the owner identifier and display name as the stop receipt. The gateway never purges `aifm_audit_events`: the chain is anchored in `aifm_meta`, so any deletion makes startup fail. Its workspace events keep workspace, principal and actor identifiers, labels and reasons, not `owner_display_name`, for the life of `aifm_control.sqlite`. The Store audit retention does not cover this file.

Chaque émission de ticket UI supprime, dans sa transaction, les tickets et sessions UI expirés depuis plus d’une heure, avec l’identifiant et le nom d’affichage du propriétaire qu’ils portent. Les lignes expirées restent jusqu’à l’émission suivante. Un jeton dont la ligne a été supprimée reçoit `401`, comme un jeton expiré. Les fiches d’espace, `KILLED` comprises, conservent l’identifiant et le nom d’affichage du propriétaire comme reçu d’arrêt. La passerelle ne purge jamais `aifm_audit_events` : la chaîne est ancrée dans `aifm_meta` et toute suppression fait échouer le démarrage. Ses événements d’espace conservent les identifiants d’espace, de principal et d’acteur, les libellés et les motifs, sans `owner_display_name`, pendant toute la vie de `aifm_control.sqlite`. La rétention d’audit du Store ne couvre pas ce fichier.

HTTP, SSE and WebSocket forwarding share the session deadline and revocation signal. At cutoff the proxy stops reading its response queue, including data still buffered for a slow reader. Bytes already handed to the transport cannot be recalled.

Le proxy HTTP, SSE et WebSocket applique l’échéance et le signal de révocation de la session. À la coupure, il cesse de lire sa file de réponses, y compris les données encore en attente pour un lecteur lent. Les octets déjà remis au transport ne peuvent pas être rappelés.

Pause and start (including resume) share a per-workspace reservation on the service instance. While one is running, a competing operation returns `409` before runtime I/O. Other workspaces and emergency kill remain independent.

La pause et le démarrage (reprise comprise) partagent une réservation par espace sur l’instance de service. Si une opération est en cours, sa concurrente renvoie `409` avant tout appel au moteur. Les autres espaces et l’arrêt d’urgence restent indépendants.

Once a kill request is recorded, both a fresh start and completion of an in-flight start return `409` while destruction is pending. A failed kill can be retried. The in-flight start then destroys what it launched, including the volume when the kill removes it, so a `volume_removed: true` receipt stays true.

Dès l’enregistrement d’une demande d’arrêt définitif, tout nouveau démarrage et toute finalisation d’un démarrage en cours renvoient `409` pendant la destruction. L’arrêt peut être retenté en cas d’échec. Le démarrage en cours détruit alors ce qu’il a lancé, volume compris quand l’arrêt le supprime : un reçu `volume_removed: true` reste exact.

Pause and kill require a successful backend response before recording `PAUSED` or `KILLED`. An unavailable backend returns `503` even when keeping the volume. Access already revoked by the kill request stays revoked.

La pause et l’arrêt exigent une réponse positive du moteur avant d’enregistrer `PAUSED` ou `KILLED`. Un moteur indisponible entraîne un `503`, même si le volume est conservé. Les accès déjà révoqués par la demande d’arrêt restent révoqués.

On Kubernetes, `remove_volume: true` deletes the PVC and attests `volume_removed: true` (`volume_erasure_status: "deleted"`) ONLY when both its StorageClass (`reclaimPolicy: Delete`, `onDelete != retain|archive`, `archiveOnDelete != true`) AND its bound PersistentVolume (`persistentVolumeReclaimPolicy: Delete`, `csi.volumeHandle` suffix not `#retain`/`#archive`) actually erase data, verified via least-privilege `GET /api/v1/persistentvolumes/{volumeName}` (with `LIST` fallback if unbound) until the PV disappears within 5 s (**CLD-087**). Otherwise the kill succeeds, the PVC remains bound, and the receipt honestly reports `volume_removed: false` (`volume_erasure_status: "retained_or_purge_pending"`).

Sous Kubernetes, `remove_volume: true` ne supprime la PVC et n’atteste `volume_removed: true` (`volume_erasure_status: "deleted"`) que si sa StorageClass ET son PersistentVolume lié effacent effectivement les données (vérifiés par `GET /api/v1/persistentvolumes/{volumeName}` à moindre privilège, avec repli `LIST` si non lié, jusqu’à disparition du PV sous 5 s — **CLD-087**). Sinon l’arrêt aboutit, la PVC reste liée et le reçu atteste honnêtement `volume_removed: false` (`volume_erasure_status: "retained_or_purge_pending"`).

A start that fails in the backend destroys any workload already launched, keeps the volume unless a concurrent kill removes it, and returns `503`; state and generation are unchanged. On Kubernetes the backend waits up to 60 s for the Pod to be `Ready` before reading its IP.

Un démarrage en échec côté moteur détruit la charge déjà lancée, conserve le volume, sauf si un arrêt concurrent le supprime, et renvoie `503` ; l’état et la génération ne changent pas. Sous Kubernetes, le moteur attend jusqu’à 60 s que le Pod soit `Ready` avant de lire son IP.

On Kubernetes, the start lists the namespace NetworkPolicies before applying anything. Policies add up, so the start fails with `503` while another policy that may select the workspace Pod opens wildcard egress, such as the shared Ops `ovtp-app-baseline` in QA. The Pod mounts only `tls.crt`, `tls.key` and `ca.crt` from the worker mTLS Secret.

Sous Kubernetes, le démarrage liste les NetworkPolicy du namespace avant toute application. Les politiques s’additionnent : le démarrage échoue en `503` tant qu’une autre politique pouvant sélectionner le Pod du workspace ouvre un egress générique, comme le socle Ops partagé `ovtp-app-baseline` en QA. Le Pod ne monte que `tls.crt`, `tls.key` et `ca.crt` du Secret mTLS du worker.

Retrying a confirmed stop preserves its timestamp, reason and generation. Each retry remains audited and can still request volume removal.

La répétition d’un arrêt confirmé conserve son horodatage, son motif et sa génération. Chaque nouvelle demande reste auditée et peut encore demander la suppression du volume.

### Create Request (`aifm.persistent-workspace.v1`)

This Kubernetes example gives the target service addresses. AI-Guard forwards `relay_url` unchanged as `UNLEASH_C14_RELAY_URL`. AIFM and Unleash must agree on how to build `POST /engine/v1/workspaces/unleash/{workspace_id}/c14-relay` and supply the caller identity. The separate C12 worker-mission route uses a different contract.

```json
{
  "schema_version": "aifm.persistent-workspace.v1",
  "owner_principal_id": "oidc-sub-alice",
  "owner_display_name": "Alice Martin",
  "label": "Audit Sécurité Tâche X-Y",
  "image_digest": "sha256:...",
  "runtime_kind": "kubernetes",
  "resources": {
    "cpu_millicores": 1000,
    "memory_mib": 1024,
    "storage_gib": 10,
    "pids_limit": 256
  },
  "idle_sleep_secs": 1800,
  "ttl_secs": 604800,
  "c14_relay_config": {
    "relay_url": "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
    "model_profile_id": "claude-sonnet-managed",
    "mtls_secret_name": "unleash-worker-mtls",
    "guardport_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
    "return_url": "https://hector.dev.ovpt.test/workspaces",
    "internal_ui_port": 3000
  }
}
```

---

## 3. Zero-Trust Web UI Proxy (`/ui-proxy/workspaces/{workspace_id}/*`)

### 3.1 Ticket Exchange (POST-only, Anti-Login-CSRF & Origin Isolation)

- `POST /ui-proxy/workspaces/{workspace_id}/_auth/exchange` with JSON body `{ "ticket": "<opaque>" }`
  - `GET /_auth/exchange` is explicitly refused (`405 Method Not Allowed`) to prevent cross-site GET login-CSRF and ticket leakage in URLs/referrers/logs.
  - Enforces exact browser `Origin` + `Sec-Fetch-Site: same-origin` against the workspace's dedicated `ui_proxy_origin` (fixed origin or `https://{workspace}.<suffix>` template resolving to `https://w-<uuid-simple>.<suffix>`). Never falls back to `oidc.web_origin` (`/ui-proxy/workspaces/*` returns `404` without `ui_proxy_origin`, and boot fails if `ui_proxy_origin` shares the host of `oidc.web_origin`). Any request targeting `/auth/*` or `/api/v1/human/*` with a workspace `Host` (fixed or matching `.<suffix>`) is rejected with `403 Forbidden`.
  - Upstream response headers are filtered by an explicit allowlist (`content-*`, `accept-ranges`, `cache-control`, `etag`, `last-modified`, `expires`, `vary`, `retry-after`, and `location` only when staying inside `/ui-proxy/workspaces/{workspace_id}/`): origin-wide headers (`Service-Worker-Allowed`, `Clear-Site-Data`, `Access-Control-*`, `Refresh`, `Link`, `Set-Cookie`, CSP/XFO) are never relayed, and requests carrying `Service-Worker` are refused with `403 Forbidden`.
  - `POST .../ui-ticket` exposes the derived absolute browser origin in `ui_origin`, and the dashboard renders workspace links strictly as `${ui_origin}${ui_base_path}` (hiding the link when `ui_origin` is absent). Both Docker and Kubernetes persistent workspace backends inject `UNLEASH_WEB_PUBLIC_ORIGIN` derived from `ui_proxy_origin`.
  - Consumes `ticket` atomically once, sets `Set-Cookie: __Secure-aiguard_ws_ui=<token>; Path=/ui-proxy/workspaces/{workspace_id}; Secure; HttpOnly; SameSite=Strict; Max-Age=28800`, and responds `200 OK` JSON.
- Open the returned `ui_base_path` on `ui_origin` in the same browser. After session validation, a root `GET` accepting `text/html` receives a `307` to the same path with a trailing slash and the original query. The browser resolves `./assets/…` inside the workspace. The gateway strips the public workspace prefix before forwarding requests to Unleash. WebSocket upgrades skip this redirect.
- Replay or expiration -> `401 Unauthorized`. Wrong `workspace_id`, origin mismatch, paused/killed workspace, or an active GuardPort revocation of the tenant, the owner or the control plane -> `403 Forbidden`.
- WebSocket upgrades (`Sec-Fetch-Mode: websocket`) require the same exact `Origin` and `Sec-Fetch-Site: same-origin` (anti-CSWSH).

When the browser sends several `__Secure-aiguard_ws_ui` cookies, for example one planted by a sibling origin with a longer `Path` or a parent `Domain` (sent first), the gateway validates the first 32 non-empty values and keeps the first valid session for this workspace. Otherwise it returns the refusal of the first value. Beyond 32 planted cookies, access stays refused: a registrable domain distinct from the other services for `ui_proxy_origin` remains the structural defence.

Quand le navigateur envoie plusieurs cookies `__Secure-aiguard_ws_ui`, par exemple un cookie posé par une origine sœur avec un `Path` plus long ou un `Domain` parent (envoyé en premier), la passerelle valide les 32 premières valeurs non vides et retient la première session valide pour cet espace. Sinon, elle renvoie le refus de la première valeur. Au-delà de 32 cookies posés, l'accès reste refusé : un domaine enregistrable distinct des autres services pour `ui_proxy_origin` reste la parade de fond.

Each accepted UI request (ticket exchange, HTTP request, SSE opening or WebSocket upgrade) and active WebSocket/SSE application traffic (text/binary frames or non-empty SSE chunks, throttled to at most once per minute or `idle_sleep_secs / 2`, OPUS-035) advances the workspace `last_active_at`. A refused request or an idle open stream carrying zero traffic does not advance it. AIFM compares this value with `idle_sleep_secs` before an automatic pause.

Chaque requête UI acceptée (échange de ticket, requête HTTP, ouverture SSE ou upgrade WebSocket) ainsi que le trafic applicatif actif sur un flux WebSocket ou SSE (trames texte/binaires ou morceaux SSE non vides, limité à au plus une fois par minute ou `idle_sleep_secs / 2`, OPUS-035) avance `last_active_at` de l’espace. Une requête refusée ou un flux ouvert inactif sans trafic ne l’avance pas. AIFM compare cette valeur à `idle_sleep_secs` avant une mise en veille automatique.

The ticket exchange, the trailing-slash redirect and every relayed HTTP or SSE response carry `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and a CSP set by the gateway, which replaces the `unleash-web` one. This CSP is no weaker than the `unleash-web` one: `connect-src 'self'` (same-origin WebSocket and SSE only), `style-src 'self'` plus the hash of React Aria's static `usePress` style, without `'unsafe-inline'`, `img-src 'self' data:`, `font-src 'self'`, `frame-ancestors 'none'`.

L’échange de ticket, la redirection vers la racine avec `/` et chaque réponse HTTP ou SSE relayée portent `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` et une CSP posée par la passerelle, qui remplace celle d’`unleash-web`. Cette CSP n’est pas plus permissive que celle d’`unleash-web` : `connect-src 'self'` (WebSocket et SSE de même origine seulement), `style-src 'self'` plus le hash du style statique `usePress` de React Aria, sans `'unsafe-inline'`, `img-src 'self' data:`, `font-src 'self'`, `frame-ancestors 'none'`.

### 3.2 Signed Identity Headers for `unleash-web` (Mandat 42 Verification Spec)

AI-Guard strips ALL incoming `Cookie`, `Authorization`, `Host`, and client-supplied `x-aiguard-*` headers before injecting these 7 headers on every forwarded HTTP request, SSE connection, and WebSocket upgrade:

- `x-aiguard-tenant-id`: canonical UUID string
- `x-aiguard-owner-principal`: owner principal string
- `x-aiguard-owner-display-name`: human display name
- `x-aiguard-workspace-id`: canonical UUID string
- `x-aiguard-generation`: unsigned decimal integer (`u64`)
- `x-aiguard-auth-ts`: Unix seconds (`i64`)
- `x-aiguard-auth-sig`: lowercase hex `HMAC-SHA256(key, canonical_message)`

Where `key` is the 32-byte key mounted read-only (`0400`) at `/run/secrets/ui-proxy-hmac.key` (hex-encoded file) and `canonical_message` is:

```text
"aiguard.ui_proxy.identity.v1\0"
  || tenant_id || "\n"
  || owner_principal_id || "\n"
  || owner_display_name || "\n"
  || workspace_id || "\n"
  || generation || "\n"
  || ts_unix
```

For a workspace linked to a business workspace, AI-Guard also injects `x-aiguard-data-workspace-id`. The canonical message uses the domain `aiguard.ui_proxy.identity.v2\0` and appends `\n` followed by the canonical data workspace UUID after `ts_unix`. Unlinked workspaces use the v1 message above.

`unleash-web` MUST verify `x-aiguard-auth-sig` in constant time, reject timestamps older than ±60 s, and attribute all actions to `(x-aiguard-tenant-id, x-aiguard-owner-principal)`.

### 3.3 Environment Injected Into Confined Worker (Zero-Secret)

`UNLEASH_MODE=persistent_confined_ui`, `UNLEASH_WEB_BASE_PATH=/ui-proxy/workspaces/<workspace_id>`, `UNLEASH_WEB_PORT=<port>`, `UNLEASH_STATE_DIR=/workspace/.unleash-state`, `UNLEASH_GUARD_URL`, `UNLEASH_GUARD_MODE=required_fail_closed`, `UNLEASH_C14_RELAY_URL`, `UNLEASH_MODEL_PROFILE`, optional `UNLEASH_RETURN_URL`, `AIGUARD_WORKSPACE_ID`, `AIGUARD_TENANT_ID`, `AIGUARD_OWNER_PRINCIPAL_ID`, `AIGUARD_PROXY_AUTH_KEY_FILE=/run/secrets/ui-proxy-hmac.key`, `TMPDIR=/tmp`.

---

## 4. Dashboard Human Control Routes

- `GET /api/v1/human/persistent-workspaces` — returns workspaces scoped to the authenticated human's tenant (filtered to `owner_principal_id` in personal mode; full tenant in `Administration` mode; empty list when Mode 2 is inactive).
  - **Canonical `owner_principal_id` contract (`OPUS-121`)**: in personal mode, AI-Guard compares the stored `owner_principal_id` byte-for-byte against `local:{installation_id}:{account_id}` for local human accounts or `oidc:{hex(sha256(issuer)[..16])}:{hex(sha256(subject)[..16])}` for OIDC humans (70 ASCII chars; trailing slashes on `issuer` produce a distinct hash). Machine callers (e.g. AIFM) wishing personal-mode owners to see and control their own workspaces MUST submit this exact canonical identifier and share the same trusted OIDC issuer; under isolated product realms, operators manage workspaces through AIFM or an AI-Guard `Administration` context.
- `POST /api/v1/human/persistent-workspaces/{workspace_id}/pause` — pauses a running workspace (requires `StopSession`; an `Administration` context extends it to every workspace of the tenant; re-verifies active context before mutating).
- `POST /api/v1/human/persistent-workspaces/{workspace_id}/kill` — activates live Kill-Switch (revokes UI sessions/WebSockets and destroys container/Pod). Same authorization as pause.
- `POST /api/v1/human/data-workspaces/{data_workspace_id}/kill-switch` — activates a live Kill-Switch scoped to one business/data workspace `(tenant_id, data_workspace_id)` (`ovpt.workspaces.v1`), immediately revoking its persistent ateliers, WebSockets/SSE, and ephemeral runs without affecting sibling workspaces of the same tenant. Requires an `Administration` context holding `StopSession` (and workspace authorization when OIDC-scoped, OPUS-030).

The dashboard confirms an emergency stop only when the receipt identifies the requested workspace, reports `KILLED` and matches the volume removal choice. A conflicting receipt leaves the outcome unconfirmed.

Le tableau de bord confirme un arrêt d’urgence uniquement si le reçu désigne l’espace demandé, indique `KILLED` et respecte le choix de suppression du volume. Un reçu contradictoire laisse le résultat incertain. En mode local open-source (aucun `data_workspace_id` présent), aucun filtre ni bouton Kill-Switch par workspace métier n'est affiché afin de préserver une interface épurée.
