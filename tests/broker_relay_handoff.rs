//! Software composition tests, not engine or provider qualification.
//! Real service IPC, durable SQLite Core, workload CLI, owner, runtime exec port
//! and helper are used. Only engine observations and an empty workspace are
//! supplied by the explicitly selected std-only runtime witness.
#![cfg(unix)]

// The shared harness also serves broker_submit_admission.rs; its entry points
// that this file no longer calls are not dead product code.
#[allow(dead_code)]
#[path = "support/broker_relay_handoff.rs"]
mod harness;

use anyhow::Result;

// The software_broker_* compositions ran the Legacy gateway (for_tenants with
// runner/viewer tokens, schema 4-6 migrations), the OwnedLegacyGuardian and
// the enforcer protocol. They are NOT_APPLICABLE for V1 under the 29 November
// 2026 decision and were removed; native relay coverage is R5.

#[test]
fn software_runtime_witness_refuses_contradictory_create_flags_before_mutation() -> Result<()> {
    harness::contradictory_create_flags_are_refused_before_fixture_mutation()
}
