//! Nonblocking observations on one exact Store instance, for execution tests.
//!
//! There is no wait, callback or altered Store result in the observed path.
//! An unbounded channel send never waits for the receiving test. Tests attach
//! only after setup and consume the finite observations after each operation.

use super::Store;
use std::{
    sync::{OnceLock, mpsc},
    thread::{self, ThreadId},
};

/// Closed diagnostic for fixture assertions. Never format a general Error,
/// SQLite message, bound value or report from a provider.
pub(crate) fn error_class(error: &anyhow::Error) -> String {
    use super::{
        authentication::{AuthenticationAuditFailureV1, AuthenticationSourceFailure},
        review_access::ReviewAccessFailure,
        review_authority::ReviewAuthorityFailure,
    };
    use crate::{human_authority::HumanAuthorityFailure, identity::IdentityFailureV1};
    if let Some(failure) = error.downcast_ref::<HumanAuthorityFailure>() {
        return format!("owner/{failure:?}");
    }
    if let Some(failure) = error.downcast_ref::<AuthenticationSourceFailure>() {
        return format!("authentication_source/{failure:?}");
    }
    if let Some(failure) = error.downcast_ref::<AuthenticationAuditFailureV1>() {
        return format!("authentication_audit/{failure:?}");
    }
    if let Some(failure) = error.downcast_ref::<ReviewAccessFailure>() {
        return format!("store_access/{failure:?}");
    }
    if let Some(failure) = error.downcast_ref::<ReviewAuthorityFailure>() {
        return format!("store_source/{failure:?}");
    }
    if let Some(failure) = error.downcast_ref::<super::AuditCapacityFailureV1>() {
        return format!("store_capacity/{failure:?}");
    }
    if let Some(failure) = error.downcast_ref::<IdentityFailureV1>() {
        return format!("identity/{failure:?}");
    }
    if error.is::<super::HumanDiscoveryStale>() {
        return "discovery_stale".into();
    }
    if let Some(rusqlite::Error::SqliteFailure(code, _)) = error.downcast_ref::<rusqlite::Error>() {
        return format!("sqlite/{:?}", code.code);
    }
    if let Some(failure) = error.downcast_ref::<std::io::Error>() {
        return format!("io/{:?}", failure.kind());
    }
    if let Some(failure) = error.downcast_ref::<serde_json::Error>() {
        return format!("json/{:?}", failure.classify());
    }
    "unclassified".into()
}

pub(crate) fn outcome<T>(result: &anyhow::Result<T>) -> String {
    match result {
        Ok(_) => "confirmed".into(),
        Err(error) => error_class(error),
    }
}

#[derive(Debug, Default)]
pub(crate) struct OwnedAdmissionObservation {
    pub(crate) audited_profile: Option<String>,
    pub(crate) owner_epoch_failure: Option<String>,
    pub(crate) refusal_receipt: Option<String>,
    pub(crate) admission_receipt: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    BeginChecked,
    Integrity,
    Metadata,
}

#[derive(Debug)]
pub(crate) struct Observation {
    pub(crate) call: Call,
    pub(crate) thread: ThreadId,
}

#[derive(Default)]
pub(super) struct ReadTestObserver {
    sender: OnceLock<mpsc::Sender<Observation>>,
}

impl ReadTestObserver {
    pub(super) fn record(&self, call: Call) {
        if let Some(sender) = self.sender.get() {
            let _ = sender.send(Observation {
                call,
                thread: thread::current().id(),
            });
        }
    }
}

pub(crate) fn observe(store: &Store) -> mpsc::Receiver<Observation> {
    let (sender, receiver) = mpsc::channel();
    assert!(
        store.read_test_observer.sender.set(sender).is_ok(),
        "a Store execution observer must be attached only once"
    );
    receiver
}
