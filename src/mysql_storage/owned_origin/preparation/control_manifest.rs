//! Exact MySQL 8.4 metadata for the three owned control projections.
//! The DDL is shared with the prepared Legacy readers.

use super::{
    audit_manifest::{ExpectedColumn, ExpectedConstraint, ExpectedForeignKey, ExpectedIndex},
    worker_manifest::table_ddl,
};

const IDENTITY_META: &str = "ai_guard_identity_meta";
const IDENTITY_ACCOUNTS: &str = "ai_guard_identity_accounts";
const IDENTITY_CREDENTIALS: &str = "ai_guard_identity_credentials";
const IDENTITY_MEMBERSHIPS: &str = "ai_guard_identity_memberships";
const IDENTITY_RESOURCES: &str = "ai_guard_identity_resources";
const IDENTITY_SHARES: &str = "ai_guard_identity_shares";
const IDENTITY_OPERATIONS: &str = "ai_guard_identity_operations";

const WORKLOAD_META: &str = "ai_guard_workload_meta";
const WORKLOAD_BINDINGS: &str = "ai_guard_workload_bindings";
const WORKLOAD_BINDING_HISTORY: &str = "ai_guard_workload_binding_history";
const WORKLOAD_DIGESTS: &str = "ai_guard_workload_digests";
const WORKLOAD_OPERATIONS: &str = "ai_guard_workload_operations";
const WORKLOAD_WORKER_ENDPOINTS: &str = "ai_guard_workload_worker_endpoints";

const BROKER_META: &str = "ai_guard_broker_registry_meta";
const BROKER_BROKERS: &str = "ai_guard_broker_registry_brokers";
const BROKER_AUTHORITIES: &str = "ai_guard_broker_registry_authorities";
const BROKER_INCARNATIONS: &str = "ai_guard_broker_registry_incarnations";
const BROKER_OPERATIONS: &str = "ai_guard_broker_registry_operations";

/// A covariant collection: the caller chains it with statements of a shorter lifetime.
pub(super) fn ddl() -> Option<Vec<&'static str>> {
    let identity = table_ddl(
        include_str!("../../../../schema/mysql/identity-v1.sql"),
        [
            IDENTITY_META,
            IDENTITY_ACCOUNTS,
            IDENTITY_CREDENTIALS,
            IDENTITY_MEMBERSHIPS,
            IDENTITY_RESOURCES,
            IDENTITY_SHARES,
            IDENTITY_OPERATIONS,
        ],
    )?;
    let workload = table_ddl(
        include_str!("../../../../schema/mysql/workload-v1.sql"),
        [
            WORKLOAD_META,
            WORKLOAD_BINDINGS,
            WORKLOAD_BINDING_HISTORY,
            WORKLOAD_DIGESTS,
            WORKLOAD_OPERATIONS,
            WORKLOAD_WORKER_ENDPOINTS,
        ],
    )?;
    let broker = table_ddl(
        include_str!("../../../../schema/mysql/broker-registry-v1.sql"),
        [
            BROKER_META,
            BROKER_BROKERS,
            BROKER_AUTHORITIES,
            BROKER_INCARNATIONS,
            BROKER_OPERATIONS,
        ],
    )?;
    Some(identity.into_iter().chain(workload).chain(broker).collect())
}

pub(super) const COLUMNS: [ExpectedColumn; 75] = [
    column(IDENTITY_META, "singleton", "tinyint"),
    column(IDENTITY_META, "authorization_revision", "bigint"),
    column(IDENTITY_META, "genesis_seq", "bigint"),
    column(IDENTITY_META, "genesis_hash", "binary(64)"),
    column(IDENTITY_ACCOUNTS, "principal_key", "binary(64)"),
    column(IDENTITY_ACCOUNTS, "payload_json", "mediumblob"),
    column(IDENTITY_ACCOUNTS, "event_seq", "bigint"),
    column(IDENTITY_CREDENTIALS, "credential_id", "varbinary(36)"),
    column(IDENTITY_CREDENTIALS, "principal_key", "binary(64)"),
    column(IDENTITY_CREDENTIALS, "digest", "binary(64)"),
    column(IDENTITY_CREDENTIALS, "active", "tinyint"),
    column(IDENTITY_CREDENTIALS, "payload_json", "mediumblob"),
    column(IDENTITY_CREDENTIALS, "event_seq", "bigint"),
    column(IDENTITY_MEMBERSHIPS, "membership_id", "varbinary(36)"),
    column(IDENTITY_MEMBERSHIPS, "principal_key", "binary(64)"),
    column(IDENTITY_MEMBERSHIPS, "organization_scope", "varbinary(128)"),
    column(IDENTITY_MEMBERSHIPS, "active", "tinyint"),
    column(IDENTITY_MEMBERSHIPS, "payload_json", "mediumblob"),
    column(IDENTITY_MEMBERSHIPS, "event_seq", "bigint"),
    column(IDENTITY_RESOURCES, "resource_key", "binary(64)"),
    column(IDENTITY_RESOURCES, "resource_kind", "varbinary(16)"),
    column(IDENTITY_RESOURCES, "resource_id", "varbinary(256)"),
    column(IDENTITY_RESOURCES, "owner_key", "binary(64)"),
    column(IDENTITY_RESOURCES, "active", "tinyint"),
    column(IDENTITY_RESOURCES, "payload_json", "mediumblob"),
    column(IDENTITY_RESOURCES, "event_seq", "bigint"),
    column(IDENTITY_SHARES, "resource_key", "binary(64)"),
    column(IDENTITY_SHARES, "principal_key", "binary(64)"),
    column(IDENTITY_SHARES, "permissions_json", "mediumblob"),
    column(IDENTITY_OPERATIONS, "operation_id", "varbinary(36)"),
    column(IDENTITY_OPERATIONS, "input_hash", "binary(64)"),
    column(IDENTITY_OPERATIONS, "event_seq", "bigint"),
    column(WORKLOAD_META, "singleton", "tinyint"),
    column(WORKLOAD_META, "genesis_seq", "bigint"),
    column(WORKLOAD_META, "genesis_hash", "binary(64)"),
    column(WORKLOAD_BINDINGS, "credential_id", "binary(36)"),
    column(WORKLOAD_BINDINGS, "revision", "bigint"),
    column(WORKLOAD_BINDINGS, "sha256_digest", "binary(64)"),
    column(WORKLOAD_BINDINGS, "subject_key", "binary(64)"),
    column(WORKLOAD_BINDINGS, "payload_json", "mediumblob"),
    column(WORKLOAD_BINDINGS, "event_seq", "bigint"),
    column(WORKLOAD_BINDING_HISTORY, "credential_id", "binary(36)"),
    column(WORKLOAD_BINDING_HISTORY, "revision", "bigint"),
    column(WORKLOAD_BINDING_HISTORY, "payload_json", "mediumblob"),
    column(WORKLOAD_BINDING_HISTORY, "event_seq", "bigint"),
    column(WORKLOAD_DIGESTS, "sha256_digest", "binary(64)"),
    column(WORKLOAD_DIGESTS, "credential_id", "binary(36)"),
    column(WORKLOAD_OPERATIONS, "operation_id", "binary(36)"),
    column(WORKLOAD_OPERATIONS, "input_hash", "binary(64)"),
    column(WORKLOAD_OPERATIONS, "event_seq", "bigint"),
    column(WORKLOAD_OPERATIONS, "credential_id", "binary(36)"),
    column(WORKLOAD_OPERATIONS, "revision", "bigint"),
    column(WORKLOAD_WORKER_ENDPOINTS, "worker_id", "binary(36)"),
    column(WORKLOAD_WORKER_ENDPOINTS, "attempt_id", "binary(36)"),
    column(WORKLOAD_WORKER_ENDPOINTS, "generation", "bigint"),
    column(WORKLOAD_WORKER_ENDPOINTS, "event_seq", "bigint"),
    column(BROKER_META, "singleton", "tinyint"),
    column(BROKER_META, "genesis_seq", "bigint"),
    column(BROKER_META, "genesis_hash", "binary(64)"),
    column(BROKER_BROKERS, "broker_id", "binary(36)"),
    column(BROKER_BROKERS, "grant_revision", "bigint"),
    column(BROKER_BROKERS, "heartbeat_revision", "bigint"),
    column(BROKER_BROKERS, "payload_json", "mediumblob"),
    column(BROKER_BROKERS, "event_seq", "bigint"),
    column(BROKER_AUTHORITIES, "authority_id", "varbinary(256)"),
    column(BROKER_AUTHORITIES, "broker_id", "binary(36)"),
    column(BROKER_AUTHORITIES, "runtime_kind", "varbinary(10)"),
    column(BROKER_INCARNATIONS, "incarnation_id", "binary(36)"),
    column(BROKER_INCARNATIONS, "broker_id", "binary(36)"),
    column(BROKER_INCARNATIONS, "event_seq", "bigint"),
    column(BROKER_OPERATIONS, "operation_id", "binary(36)"),
    column(BROKER_OPERATIONS, "input_hash", "binary(64)"),
    column(BROKER_OPERATIONS, "event_seq", "bigint"),
    column(BROKER_OPERATIONS, "broker_id", "binary(36)"),
    column(BROKER_OPERATIONS, "result_json", "mediumblob"),
];

const fn column(table: &'static str, name: &'static str, ty: &'static str) -> ExpectedColumn {
    (table, name, ty, "NO", 1)
}

pub(super) const INDEXES: [ExpectedIndex; 53] = [
    primary_index(IDENTITY_META, "singleton"),
    unique_index(IDENTITY_META, "genesis_seq"),
    primary_index(IDENTITY_ACCOUNTS, "principal_key"),
    covering_index(IDENTITY_ACCOUNTS, "event_seq"),
    primary_index(IDENTITY_CREDENTIALS, "credential_id"),
    unique_index(IDENTITY_CREDENTIALS, "digest"),
    covering_index(IDENTITY_CREDENTIALS, "event_seq"),
    covering_index(IDENTITY_CREDENTIALS, "principal_key"),
    primary_index(IDENTITY_MEMBERSHIPS, "membership_id"),
    covering_index(IDENTITY_MEMBERSHIPS, "event_seq"),
    unique_index(IDENTITY_MEMBERSHIPS, "principal_key"),
    index(
        IDENTITY_MEMBERSHIPS,
        "principal_key",
        "organization_scope",
        2,
        0,
    ),
    primary_index(IDENTITY_RESOURCES, "resource_key"),
    covering_index(IDENTITY_RESOURCES, "event_seq"),
    covering_index(IDENTITY_RESOURCES, "owner_key"),
    unique_index(IDENTITY_RESOURCES, "resource_kind"),
    index(IDENTITY_RESOURCES, "resource_kind", "resource_id", 2, 0),
    primary_index(IDENTITY_SHARES, "resource_key"),
    index(IDENTITY_SHARES, "PRIMARY", "principal_key", 2, 0),
    covering_index(IDENTITY_SHARES, "principal_key"),
    primary_index(IDENTITY_OPERATIONS, "operation_id"),
    unique_index(IDENTITY_OPERATIONS, "event_seq"),
    primary_index(WORKLOAD_META, "singleton"),
    unique_index(WORKLOAD_META, "genesis_seq"),
    primary_index(WORKLOAD_BINDINGS, "credential_id"),
    index(
        WORKLOAD_BINDINGS,
        "ai_guard_workload_bindings_subject",
        "subject_key",
        1,
        1,
    ),
    covering_index(WORKLOAD_BINDINGS, "event_seq"),
    unique_index(WORKLOAD_BINDINGS, "sha256_digest"),
    primary_index(WORKLOAD_BINDING_HISTORY, "credential_id"),
    index(WORKLOAD_BINDING_HISTORY, "PRIMARY", "revision", 2, 0),
    index(
        WORKLOAD_BINDING_HISTORY,
        "ai_guard_workload_binding_history_prefix",
        "credential_id",
        1,
        1,
    ),
    index(
        WORKLOAD_BINDING_HISTORY,
        "ai_guard_workload_binding_history_prefix",
        "event_seq",
        2,
        1,
    ),
    unique_index(WORKLOAD_BINDING_HISTORY, "event_seq"),
    primary_index(WORKLOAD_DIGESTS, "sha256_digest"),
    covering_index(WORKLOAD_DIGESTS, "credential_id"),
    primary_index(WORKLOAD_OPERATIONS, "operation_id"),
    unique_index(WORKLOAD_OPERATIONS, "event_seq"),
    primary_index(WORKLOAD_WORKER_ENDPOINTS, "worker_id"),
    unique_index(WORKLOAD_WORKER_ENDPOINTS, "attempt_id"),
    unique_index(WORKLOAD_WORKER_ENDPOINTS, "event_seq"),
    primary_index(BROKER_META, "singleton"),
    unique_index(BROKER_META, "genesis_seq"),
    primary_index(BROKER_BROKERS, "broker_id"),
    covering_index(BROKER_BROKERS, "event_seq"),
    primary_index(BROKER_AUTHORITIES, "authority_id"),
    covering_index(BROKER_AUTHORITIES, "broker_id"),
    primary_index(BROKER_INCARNATIONS, "incarnation_id"),
    covering_index(BROKER_INCARNATIONS, "broker_id"),
    unique_index(BROKER_INCARNATIONS, "event_seq"),
    primary_index(BROKER_OPERATIONS, "operation_id"),
    index(
        BROKER_OPERATIONS,
        "ai_guard_broker_registry_operations_prefix",
        "broker_id",
        1,
        1,
    ),
    index(
        BROKER_OPERATIONS,
        "ai_guard_broker_registry_operations_prefix",
        "event_seq",
        2,
        1,
    ),
    unique_index(BROKER_OPERATIONS, "event_seq"),
];

const fn index(
    table: &'static str,
    name: &'static str,
    column: &'static str,
    position: u8,
    non_unique: u8,
) -> ExpectedIndex {
    (table, name, Some(column), position, non_unique, 1)
}

const fn primary_index(table: &'static str, column: &'static str) -> ExpectedIndex {
    index(table, "PRIMARY", column, 1, 0)
}

const fn unique_index(table: &'static str, column: &'static str) -> ExpectedIndex {
    index(table, column, column, 1, 0)
}

const fn covering_index(table: &'static str, column: &'static str) -> ExpectedIndex {
    index(table, column, column, 1, 1)
}

const CHECKS: [ExpectedConstraint<'static>; 15] = [
    check(
        BROKER_BROKERS,
        "ai_guard_broker_registry_brokers_chk_1",
        "(`grant_revision` > 0)",
    ),
    check(
        BROKER_BROKERS,
        "ai_guard_broker_registry_brokers_chk_2",
        "(`heartbeat_revision` >= 0)",
    ),
    check(
        BROKER_BROKERS,
        "ai_guard_broker_registry_brokers_chk_3",
        "(length(`payload_json`) between 1 and 131072)",
    ),
    check(
        BROKER_META,
        "ai_guard_broker_registry_meta_chk_1",
        "(`singleton` = 1)",
    ),
    check(
        BROKER_OPERATIONS,
        "ai_guard_broker_registry_operations_chk_1",
        "(length(`result_json`) between 1 and 131072)",
    ),
    check(
        IDENTITY_CREDENTIALS,
        "ai_guard_identity_credentials_chk_1",
        "(`active` in (0,1))",
    ),
    check(
        IDENTITY_MEMBERSHIPS,
        "ai_guard_identity_memberships_chk_1",
        "(`active` in (0,1))",
    ),
    check(
        IDENTITY_META,
        "ai_guard_identity_meta_chk_1",
        "(`singleton` = 1)",
    ),
    check(
        IDENTITY_META,
        "ai_guard_identity_meta_chk_2",
        "(`authorization_revision` >= 0)",
    ),
    check(
        IDENTITY_RESOURCES,
        "ai_guard_identity_resources_chk_1",
        "(`active` in (0,1))",
    ),
    check(
        WORKLOAD_BINDINGS,
        "ai_guard_workload_bindings_chk_1",
        "(`revision` > 0)",
    ),
    check(
        WORKLOAD_BINDING_HISTORY,
        "ai_guard_workload_binding_history_chk_1",
        "(`revision` > 0)",
    ),
    check(
        WORKLOAD_META,
        "ai_guard_workload_meta_chk_1",
        "(`singleton` = 1)",
    ),
    check(
        WORKLOAD_OPERATIONS,
        "ai_guard_workload_operations_chk_1",
        "(`revision` > 0)",
    ),
    check(
        WORKLOAD_WORKER_ENDPOINTS,
        "ai_guard_workload_worker_endpoints_chk_1",
        "(`generation` > 0)",
    ),
];

const fn check(
    table: &'static str,
    name: &'static str,
    clause: &'static str,
) -> ExpectedConstraint<'static> {
    (table, name, "CHECK", "YES", Some(clause))
}

// Each unique index contributes exactly one constraint, including PRIMARY.
// All the foreign keys in these DDL files have one column.
pub(super) fn constraints() -> Vec<ExpectedConstraint<'static>> {
    let mut constraints = CHECKS.to_vec();
    constraints.extend(INDEXES.into_iter().filter_map(
        |(table, name, _, position, non_unique, _)| {
            let kind = if name == "PRIMARY" {
                "PRIMARY KEY"
            } else {
                "UNIQUE"
            };
            (position == 1 && non_unique == 0).then_some((table, name, kind, "YES", None))
        },
    ));
    constraints.extend(
        FOREIGN_KEYS
            .iter()
            .map(|&(table, name, ..)| (table, name, "FOREIGN KEY", "YES", None)),
    );
    constraints.sort_unstable_by_key(|row| (row.0, row.1));
    constraints
}

const AUDIT_EVENT: &str = "ai_guard_audit_event";

pub(super) const FOREIGN_KEYS: [ExpectedForeignKey; 26] = [
    audit_link(
        IDENTITY_META,
        "ai_guard_identity_meta_ibfk_1",
        "genesis_seq",
    ),
    audit_link(
        IDENTITY_ACCOUNTS,
        "ai_guard_identity_accounts_ibfk_1",
        "event_seq",
    ),
    reference(
        IDENTITY_CREDENTIALS,
        "ai_guard_identity_credentials_ibfk_1",
        "principal_key",
        "ai_guard_identity_accounts",
        "principal_key",
    ),
    audit_link(
        IDENTITY_CREDENTIALS,
        "ai_guard_identity_credentials_ibfk_2",
        "event_seq",
    ),
    reference(
        IDENTITY_MEMBERSHIPS,
        "ai_guard_identity_memberships_ibfk_1",
        "principal_key",
        "ai_guard_identity_accounts",
        "principal_key",
    ),
    audit_link(
        IDENTITY_MEMBERSHIPS,
        "ai_guard_identity_memberships_ibfk_2",
        "event_seq",
    ),
    reference(
        IDENTITY_RESOURCES,
        "ai_guard_identity_resources_ibfk_1",
        "owner_key",
        "ai_guard_identity_accounts",
        "principal_key",
    ),
    audit_link(
        IDENTITY_RESOURCES,
        "ai_guard_identity_resources_ibfk_2",
        "event_seq",
    ),
    reference(
        IDENTITY_SHARES,
        "ai_guard_identity_shares_ibfk_1",
        "resource_key",
        "ai_guard_identity_resources",
        "resource_key",
    ),
    reference(
        IDENTITY_SHARES,
        "ai_guard_identity_shares_ibfk_2",
        "principal_key",
        "ai_guard_identity_accounts",
        "principal_key",
    ),
    audit_link(
        IDENTITY_OPERATIONS,
        "ai_guard_identity_operations_ibfk_1",
        "event_seq",
    ),
    audit_link(
        WORKLOAD_META,
        "ai_guard_workload_meta_ibfk_1",
        "genesis_seq",
    ),
    audit_link(
        WORKLOAD_BINDINGS,
        "ai_guard_workload_bindings_ibfk_1",
        "event_seq",
    ),
    audit_link(
        WORKLOAD_BINDING_HISTORY,
        "ai_guard_workload_binding_history_ibfk_1",
        "event_seq",
    ),
    reference(
        WORKLOAD_DIGESTS,
        "ai_guard_workload_digests_ibfk_1",
        "credential_id",
        "ai_guard_workload_bindings",
        "credential_id",
    ),
    audit_link(
        WORKLOAD_OPERATIONS,
        "ai_guard_workload_operations_ibfk_1",
        "event_seq",
    ),
    reference(
        WORKLOAD_WORKER_ENDPOINTS,
        "ai_guard_workload_worker_endpoints_ibfk_1",
        "worker_id",
        "ai_guard_worker",
        "worker_id",
    ),
    reference(
        WORKLOAD_WORKER_ENDPOINTS,
        "ai_guard_workload_worker_endpoints_ibfk_2",
        "attempt_id",
        "ai_guard_worker_attempt",
        "attempt_id",
    ),
    audit_link(
        WORKLOAD_WORKER_ENDPOINTS,
        "ai_guard_workload_worker_endpoints_ibfk_3",
        "event_seq",
    ),
    audit_link(
        BROKER_META,
        "ai_guard_broker_registry_meta_ibfk_1",
        "genesis_seq",
    ),
    audit_link(
        BROKER_BROKERS,
        "ai_guard_broker_registry_brokers_ibfk_1",
        "event_seq",
    ),
    reference(
        BROKER_AUTHORITIES,
        "ai_guard_broker_registry_authorities_ibfk_1",
        "broker_id",
        "ai_guard_broker_registry_brokers",
        "broker_id",
    ),
    reference(
        BROKER_INCARNATIONS,
        "ai_guard_broker_registry_incarnations_ibfk_1",
        "broker_id",
        "ai_guard_broker_registry_brokers",
        "broker_id",
    ),
    audit_link(
        BROKER_INCARNATIONS,
        "ai_guard_broker_registry_incarnations_ibfk_2",
        "event_seq",
    ),
    reference(
        BROKER_OPERATIONS,
        "ai_guard_broker_registry_operations_ibfk_1",
        "broker_id",
        "ai_guard_broker_registry_brokers",
        "broker_id",
    ),
    audit_link(
        BROKER_OPERATIONS,
        "ai_guard_broker_registry_operations_ibfk_2",
        "event_seq",
    ),
];

const fn audit_link(
    table: &'static str,
    name: &'static str,
    column: &'static str,
) -> ExpectedForeignKey {
    reference(table, name, column, AUDIT_EVENT, "seq")
}

const fn reference(
    table: &'static str,
    name: &'static str,
    column: &'static str,
    parent: &'static str,
    target: &'static str,
) -> ExpectedForeignKey {
    (table, name, column, parent, target, 1, 1)
}
