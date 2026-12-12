# `ha-gateway-mysql` — Opt-in Gateway HA Profile (MySQL 8.4 TLS)

This Kustomize component overlays `Deployment/gateway` with HA Kubernetes controls
(`replicas: 2`, `RollingUpdate` with `maxUnavailable: 0` / `maxSurge: 1`,
`topologySpreadConstraints`, `PodDisruptionBudget` `minAvailable: 1`, `startupProbe`,
`lifecycle.preStop` `sleep 5`, `terminationGracePeriodSeconds: 45`, and an `emptyDir`
replacing the single-node SQLite RWO PVC) when paired with `components/durable-mysql-storage`
(or an external HA MySQL 8.4 TLS database).

## Honest Single-Owner vs Multi-Replica Boundary

By design (`src/mysql_storage/owned_origin.rs`), each owned MySQL tenant schema
acquires an exclusive advisory lock (`SELECT GET_LOCK(sha256(server_uuid, schema), 0)`)
to guarantee strict monotonic hash-chaining of `ai_guard_audit_state`. In addition,
the following process-local states are not yet replicated across independent gateway
processes:

- `HumanAccessState::contexts` (`x-aiguard-context` volatile handle cache),
- `OidcGateway` volatile admission slots,
- Mode 2 AIFM companion store (`aifm_control.sqlite`), `workspace_starts` mutex, and
  `workspace_ui_revocations` broadcast channel,
- Mode 3 GuardPort revocation debt spool (`guard_v1_revocation_debt.sqlite`) and
  in-memory `KillSwitchCoordinator`.

Consequently:

1. **Same tenant schema**: two gateway Pods pointing at the **same** owned MySQL
   tenant schema will fail-closed on the second Pod (`"MySQL owned audit target is
   already held"`). For single-tenant installations on MySQL, keep `replicas: 1` with
   `strategy: Recreate` (no RWO volume attach/detach delay → fast warm recovery) until
   multi-writer coordination is approved by an ADR.
2. **Multi-tenant sharding**: partition tenants across disjoint gateway Deployments
   (each owning a disjoint set of MySQL tenant schemas), behind the stateless HA
   `ingress` (`replicas: 2`) and `dashboard` (`replicas: 2`) facades.

See [`docs/setup/kubernetes/HA.md`](../../../../../docs/setup/kubernetes/HA.md) and
[`docs/setup/kubernetes/HA.fr.md`](../../../../../docs/setup/kubernetes/HA.fr.md) for the
complete comparison between **SQLite RWO (`HA-Warm-Recovery`)** and **MySQL HA**.
