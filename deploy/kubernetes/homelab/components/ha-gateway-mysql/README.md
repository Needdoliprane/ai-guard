# `ha-gateway-mysql` — Opt-in Gateway Warm-Recovery Profile (MySQL 8.4 TLS)

This Kustomize component overlays `Deployment/gateway` with single-writer
`HA-Warm-Recovery` Kubernetes controls (`replicas: 1`, `strategy: Recreate`,
`startupProbe`, `readinessProbe`, `livenessProbe`, `lifecycle.preStop` `sleep 5`,
`terminationGracePeriodSeconds: 45`, and an `emptyDir` replacing the single-node
SQLite RWO PVC — with **no** single-replica `PodDisruptionBudget` that would block
node drains) when paired with `components/durable-mysql-storage` (or an external HA
MySQL 8.4 TLS database).

## Honest Single-Owner vs Multi-Replica Boundary (`HYP-GRD-007`)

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
   tenant schema fail closed on the second Pod (`"MySQL owned audit target is
   already held"`), and `RollingUpdate` (`maxSurge: 1`) deadlocks rollouts on a
   single schema. This component therefore intentionally enforces `replicas: 1` and
   `strategy: Recreate` (no RWO volume attach/detach delay → fast warm recovery)
   until multi-writer coordination is approved by an ADR.
2. **Multi-tenant sharding**: partition tenants across disjoint gateway Deployments
   (each owning a disjoint set of MySQL tenant schemas), behind the stateless HA
   `ingress` (`replicas: 2`, `PDB minAvailable: 1`) and `dashboard` (`replicas: 2`,
   `PDB minAvailable: 1`) facades, plus the Lease-coordinated `warm-pool-controller`
   (`replicas: 2`, `PDB minAvailable: 1`).

See [`docs/setup/kubernetes/HA.md`](../../../../../docs/setup/kubernetes/HA.md) and
[`docs/setup/kubernetes/HA.fr.md`](../../../../../docs/setup/kubernetes/HA.fr.md) for the
complete comparison between **SQLite RWO (`HA-Warm-Recovery`)** and **MySQL Warm-Recovery / Sharded HA**.
