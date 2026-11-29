//! Product composition: real Full3 CLI, service IPC, Core HTTP/SQLite and helper.
//! Engine observations come only from the strict software witness.
#![cfg(unix)]
// The shared harness also serves the Fresh import gate (macOS); its entry
// points that this composition does not call are not dead product code.
#[allow(dead_code)]
#[path = "support/broker_relay_full3.rs"]
mod harness;

use anyhow::Result;

// The software_full3_* compositions ran the Legacy gateway (for_tenants with
// runner/viewer tokens, schema 4-6 migrations, a Legacy guardian role). They
// are NOT_APPLICABLE for V1 under the 29 November 2026 decision and were
// removed; native relay coverage is R5. The cases below exercise native Full3
// journal and import code, and the software witness shared with
// broker_import_result_gate.rs.

#[test]
fn shared_software_runtime_refuses_contradictory_create_flags_before_mutation() -> Result<()> {
    harness::contradictory_create_flags_are_refused_before_fixture_mutation()
}

#[test]
fn full3_history_hash_checks_real_journal_frames_and_refuses_unknown_or_mismatched_heads()
-> Result<()> {
    harness::history_hash_checks_real_journal_frames()
}

#[test]
fn full3_timeout_import_outcomes_preserve_unknowns_without_private_text() -> Result<()> {
    harness::timeout_import_outcome_projection()
}
