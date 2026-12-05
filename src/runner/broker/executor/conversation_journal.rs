//! Private, fsynced journal for one immutable conversation attempt. Only the
//! holder of its local lease can prepare evidence or change the current page.
use crate::{
    control::owned_conversation::*,
    control_fs::{Directory, PrivateFile},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(super) const JOURNAL_BOUND: u64 = 8192;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Destination {
    pub(super) namespace: Uuid,
    pub(super) operation: Uuid,
    pub(super) launch: Uuid,
    pub(super) incarnation: Uuid,
    pub(super) session: Uuid,
    pub(super) worker: Uuid,
    pub(super) attempt: Uuid,
    pub(super) selection: ConversationSelectionV2,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) destination: Destination,
    pub(super) open: ConversationOpenV2,
    pub(super) link: Option<ConversationLinkV2>,
    pub(super) reservation: Option<Reservation>,
    pub(super) close: Option<ConversationStateV2>,
    pub(super) settled: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reservation {
    pub(super) intent: Uuid,
    pub(super) message: Uuid,
    pub(super) writing: bool,
    pub(super) observations: Vec<ConversationObserveV2>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JournalPage {
    pub(super) previous_sha256: Option<String>,
    pub(super) record: Record,
}

impl Record {
    fn verify(&self, destination: &Destination, runtime: &str) -> Result<()> {
        ensure!(
            &self.destination == destination
                && self.open.runtime_instance == runtime
                && self.open.session_id == destination.session
                && self.open.launch_operation_id == destination.launch
                && self.open.attempt_id == destination.attempt
                && self.open.incarnation_id == destination.incarnation
                && self.open.selection == destination.selection,
            "conversation journal differs from the retained attempt"
        );
        OwnedConversationRequestV2::Open(self.open.clone()).validate()?;
        if let Some(link) = &self.link {
            ensure!(
                link.binding_id == self.open.operation_id
                    && link.session_id == destination.session
                    && link.input_epoch > 0,
                "conversation journal link differs"
            );
        }
        if let Some(close) = &self.close {
            ensure!(
                Some(&close.link) == self.link.as_ref() && close.close.is_some(),
                "invalid closure scope"
            );
            OwnedConversationRequestV2::State(close.clone()).validate()?;
        }
        ensure!(
            !self.settled || self.close.is_some(),
            "conversation closure was not recorded"
        );
        if let Some(r) = &self.reservation {
            ensure!(
                self.link.is_some()
                    && !r.message.is_nil()
                    && !r.intent.is_nil()
                    && r.observations.len() <= 4,
                "invalid conversation reservation"
            );
            for o in &r.observations {
                ensure!(
                    Some(&o.link) == self.link.as_ref()
                        && o.message_operation_id == r.message
                        && o.intent_id == r.intent,
                    "invalid conversation observation scope"
                );
                OwnedConversationRequestV2::Observe(o.clone()).validate()?;
            }
        }
        Ok(())
    }
}

pub(super) struct Journal {
    pub(super) directory: Directory,
    lease: PrivateFile,
    pub(super) record: Record,
    pub(super) synchronized: bool,
}

impl Journal {
    /// Returning an existing record never grants fresh I/O. The original owner
    /// either holds the exclusive lock or has lost its only pipe pair.
    pub(super) async fn acquire(
        root: Directory,
        initial: Record,
        fresh: bool,
    ) -> Result<Option<Self>> {
        tokio::task::spawn_blocking(move || {
            let Some(parent) = root.persistent_child("owned-conversations", fresh)? else {
                return Ok(None);
            };
            let Some(operation) =
                parent.persistent_child(&initial.destination.operation.to_string(), fresh)?
            else {
                return Ok(None);
            };
            let Some(directory) =
                operation.persistent_child(&initial.destination.attempt.to_string(), fresh)?
            else {
                return Ok(None);
            };
            let lease = match directory.persistent_read("owner.lock", 0, &[])? {
                Some(lease) => lease,
                None if fresh => directory.persistent_create("owner.lock", &[])?,
                None => anyhow::bail!("conversation lock unavailable"),
            };
            if !lease.persistent_try_lock()? {
                ensure!(!fresh, "conversation has a live owner");
                return Ok(None);
            }
            let current = directory.persistent_read("current.json", JOURNAL_BOUND, &[])?;
            let record = if fresh {
                ensure!(
                    current.is_none(),
                    "conversation attempt was previously opened"
                );
                initial.verify(&initial.destination, &initial.open.runtime_instance)?;
                let bytes = serde_json::to_vec(&JournalPage {
                    previous_sha256: None,
                    record: initial.clone(),
                })?;
                directory
                    .persistent_create("current.json", &bytes)?
                    .persistent_sync()?;
                directory.sync()?;
                initial
            } else {
                let Some(current) = current else {
                    return Ok(None);
                };
                let page: JournalPage = serde_json::from_slice(current.bytes())?;
                page.record
                    .verify(&initial.destination, &initial.open.runtime_instance)?;
                if let Some(staged) =
                    directory.persistent_read("current-next.json", JOURNAL_BOUND, &[])?
                {
                    let next: JournalPage = serde_json::from_slice(staged.bytes())?;
                    ensure!(
                        next.previous_sha256.as_deref() == Some(current.digest())
                            && next.record.open == page.record.open
                            && page.record.link.as_ref().is_none_or(|link| next
                                .record
                                .link
                                .as_ref()
                                == Some(link)),
                        "unrelated conversation journal successor"
                    );
                    next.record
                        .verify(&initial.destination, &initial.open.runtime_instance)?;
                    directory.persistent_publish(&staged, &current, "current.json")?;
                    next.record
                } else {
                    current.persistent_sync()?;
                    directory.sync()?;
                    page.record
                }
            };
            if record.settled {
                ensure!(record.close.is_some(), "unconfirmed conversation closure");
                return Ok(None);
            }
            Ok(Some(Self {
                directory,
                lease,
                record,
                synchronized: true,
            }))
        })
        .await?
    }

    pub(super) async fn persist(&mut self) -> Result<()> {
        ensure!(self.synchronized, "conversation journal requires reopening");
        self.synchronized = false;
        let record = self.record.clone();
        let directory = self.directory.clone();
        let lease = self.lease.clone();
        tokio::task::spawn_blocking(move || {
            lease.persistent_revalidate()?;
            let current = directory
                .persistent_read("current.json", JOURNAL_BOUND, &[])?
                .context("conversation journal missing")?;
            let bytes = serde_json::to_vec(&JournalPage {
                previous_sha256: Some(current.digest().to_owned()),
                record,
            })?;
            ensure!(
                bytes.len() as u64 <= JOURNAL_BOUND,
                "conversation journal exceeds its bound"
            );
            let next = directory.persistent_create("current-next.json", &bytes)?;
            directory.persistent_publish(&next, &current, "current.json")
        })
        .await??;
        self.synchronized = true;
        Ok(())
    }

    pub(super) fn link(&self) -> Result<&ConversationLinkV2> {
        self.record
            .link
            .as_ref()
            .context("conversation link not acknowledged")
    }

    pub(super) async fn prepare_observation(
        &mut self,
        evidence: ConversationObservationV2,
    ) -> Result<ConversationObserveV2> {
        let link = self.link()?.clone();
        let turn = self
            .record
            .reservation
            .as_mut()
            .context("conversation reservation missing")?;
        if let Some(existing) = turn.observations.iter().find(|r| r.observation == evidence) {
            return Ok(existing.clone());
        }
        ensure!(
            turn.observations.len() < 4,
            "conversation evidence exceeds its bound"
        );
        let request = ConversationObserveV2 {
            operation_id: Uuid::new_v4(),
            link,
            message_operation_id: turn.message,
            intent_id: turn.intent,
            observation: evidence,
        };
        turn.observations.push(request.clone());
        self.persist().await?;
        Ok(request)
    }
}
