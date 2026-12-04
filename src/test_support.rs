//! Test-only support shared by tests of several modules of this crate.
pub(crate) mod owned_gateway;

use crate::{
    audit::Store,
    control::*,
    model::{CommandSpec, DecisionRequest},
    policy::{self, Policy},
    redaction::Redactor,
    relay::RelayEndpointV1,
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use uuid::Uuid;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

#[cfg(unix)]
#[path = "../tests/support/broker_ipc_tempdir.rs"]
pub(crate) mod broker_ipc_tempdir;

#[path = "../tests/support/mod.rs"]
pub(crate) mod support;

#[path = "../tests/support/relay_admission_fixture.rs"]
pub(crate) mod relay_admission_fixture;
