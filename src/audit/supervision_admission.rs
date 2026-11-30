//! Shared record codec for a supervised admission. Storage owns authority and projections.
pub(crate) use super::control::supervision::{Input, Record};
use super::worker_admission::{self, ControlRecord};
use crate::{
    broker_registry::owned_reservation::{
        OwnedReservationAttributionV1, OwnedSettlementV1, OwnedSupervisedReservationRequestV1,
    },
    control::{
        AdmissionResultV1, ControlFailure, MutationReceiptV1, QuotaPolicyV1, SupervisedAdmissionV1,
        conflict, invalid,
    },
    model::{Event, StoredEvent},
    redaction::Redactor,
};
use anyhow::Result;

pub(crate) const ACTION: &str = "supervised_admit";
pub(crate) const KIND: &str = "control.supervision.transition";

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub(crate) worker_id: String,
    pub(crate) intent_hash: String,
    pub(crate) input: Input,
}

pub(crate) fn admission_input(
    request: &SupervisedAdmissionV1,
    quota: &QuotaPolicyV1,
) -> Result<Input> {
    request.validate()?;
    quota.validate()?;
    Ok(Input::Admission(Box::new(request.clone())))
}

pub(crate) fn validate_input(input: &Input, redactor: &Redactor) -> Result<String> {
    let input_hash = input.hash()?;
    let value = serde_json::to_value(input)?;
    invalid(redactor.value(&value) == value && serde_json::to_vec(&value)?.len() <= 65536)?;
    Ok(input_hash)
}

/// Verify an exact replay after storage looks up the operation in its checked transaction.
pub(crate) fn require_replay(record: &Record, input: &Input, input_hash: &str) -> Result<()> {
    conflict(record.input.hash()? == input_hash && record.input.action() == input.action())
}

/// Record version of every historical supervision input.
pub(crate) const RECORD_VERSION: u32 = 2;
/// Record version of the owned rail: a reservation, the only input that
/// carries a durable attribution, and a settlement.
pub(crate) const OWNED_RECORD_VERSION: u32 = 3;

impl Record {
    pub(crate) fn new(input: Input, worker_record: Option<ControlRecord>) -> Self {
        Self {
            version: RECORD_VERSION,
            input,
            worker_record,
            attribution: None,
        }
    }

    /// The owned reservation record: its exact request, the worker mutation
    /// and the attribution written in the same event.
    // The owned reservation route is pending (native-session lot).
    #[allow(dead_code)]
    pub(crate) fn owned(
        request: OwnedSupervisedReservationRequestV1,
        worker_record: ControlRecord,
        attribution: OwnedReservationAttributionV1,
    ) -> Self {
        Self {
            version: OWNED_RECORD_VERSION,
            input: Input::OwnedAdmission(Box::new(request)),
            worker_record: Some(worker_record),
            attribution: Some(attribution),
        }
    }

    /// The owned settlement record: its input (request and presenter) and the
    /// worker mutation written in the same event. It carries no attribution:
    /// the reservation's attribution stays the single source of it.
    pub(crate) fn owned_settlement(
        settlement: OwnedSettlementV1,
        worker_record: Option<ControlRecord>,
    ) -> Self {
        Self {
            version: OWNED_RECORD_VERSION,
            input: Input::OwnedSettlement(Box::new(settlement)),
            worker_record,
            attribution: None,
        }
    }

    /// Exactly one closed pairing: version 3 with an attribution for an owned
    /// reservation, version 3 without one for an owned settlement, version 2
    /// without one for every other input.
    pub(crate) fn version_matches(&self) -> bool {
        match (&self.input, &self.attribution) {
            (Input::OwnedAdmission(_), Some(_)) => self.version == OWNED_RECORD_VERSION,
            (Input::OwnedSettlement(_), None) => self.version == OWNED_RECORD_VERSION,
            (Input::OwnedAdmission(_), None) | (_, Some(_)) => false,
            (_, None) => self.version == RECORD_VERSION,
        }
    }

    /// The supervised admission of a runner or owned reservation, checked
    /// against its inner worker mutation.
    pub(crate) fn supervised_admission(&self) -> Result<(&SupervisedAdmissionV1, &ControlRecord)> {
        match &self.input {
            Input::Admission(_) => self.admission(),
            Input::OwnedAdmission(_) => {
                let (request, legacy, _) = self.owned_admission()?;
                Ok((&request.admission, legacy))
            }
            _ => Err(ControlFailure::InvalidRequest.into()),
        }
    }

    /// The owned request, its worker mutation and its attribution, with the
    /// attribution bound to the request hash, operation, session, authority
    /// and to the reserved worker and attempt (none for a durable refusal).
    pub(crate) fn owned_admission(
        &self,
    ) -> Result<(
        &OwnedSupervisedReservationRequestV1,
        &ControlRecord,
        &OwnedReservationAttributionV1,
    )> {
        let (Input::OwnedAdmission(request), Some(attribution)) = (&self.input, &self.attribution)
        else {
            return Err(ControlFailure::InvalidRequest.into());
        };
        invalid(self.version == OWNED_RECORD_VERSION)?;
        let legacy = self.check_admission(&request.admission)?;
        attribution.validate()?;
        let launch = &request.admission.admission.launch;
        let worker = legacy.worker.as_ref();
        invalid(
            attribution.request_hash == request.input_hash()?
                && attribution.runtime_kind
                    == crate::broker_registry::BrokerRuntimeKindV1::for_launch(launch.runtime_kind)
                && attribution.decision_receipt_seq
                    == request.admission.admission.receipt.audit_seq
                && attribution.decision_receipt_hash
                    == request.admission.admission.receipt.audit_hash
                && attribution.operation_id == request.operation_id()
                && attribution.subject() == request.subject
                && attribution.session_id == launch.session_id
                && attribution.authority_id == launch.authority_id
                && attribution.worker_id.as_deref() == worker.map(|w| w.worker_id.as_str())
                && attribution.attempt_id.as_deref()
                    == worker.map(|w| w.attempt.attempt_id.as_str())
                && request.launch_operation_id.is_none_or(|op| {
                    attribution.launch_operation_id.as_deref() == Some(op.to_string().as_str())
                        && attribution.launch_material_hash == request.launch_material_hash
                })
                && (launch.egress.is_some()
                    || (attribution.egress_tenant_policy_digest.is_none()
                        && attribution.egress_session_policy_digest.is_none()))
                && (worker.is_none()
                    || launch.egress.is_none()
                    || (attribution.egress_tenant_policy_digest.is_some()
                        && attribution.egress_session_policy_digest.is_some())),
        )?;
        Ok((request, legacy, attribution))
    }

    /// Check the inner worker mutation against the outer supervised request.
    /// Decision, quota, worker projection and intent uniqueness are checked in storage.
    pub(crate) fn admission(&self) -> Result<(&SupervisedAdmissionV1, &ControlRecord)> {
        let Input::Admission(request) = &self.input else {
            return Err(ControlFailure::InvalidRequest.into());
        };
        Ok((request, self.check_admission(request)?))
    }

    fn check_admission(&self, request: &SupervisedAdmissionV1) -> Result<&ControlRecord> {
        let legacy = self
            .worker_record
            .as_ref()
            .ok_or(ControlFailure::InvalidRequest)?;
        invalid(
            legacy.action == "admit"
                && legacy.input_hash == request.admission.input_hash()?
                && legacy.operation_id == request.admission.operation_id,
        )?;
        if let Some(worker) = &legacy.worker {
            invalid(
                serde_json::to_value(&worker.launch)?
                    == serde_json::to_value(&request.admission.launch)?
                    && serde_json::to_value(&worker.receipt)?
                        == serde_json::to_value(&request.admission.receipt)?,
            )?;
        }
        Ok(legacy)
    }
}

pub(crate) fn event(record: &Record, session_id: Option<&str>) -> Result<Event> {
    let mut event = Event::new(record.input.kind());
    event.data = serde_json::to_value(record)?;
    event.session_id = session_id.map(str::to_owned);
    Ok(event)
}

pub(crate) fn require_prepared(
    prepared: &Event,
    record: &Record,
    redactor: &Redactor,
) -> Result<()> {
    let mut expected = serde_json::to_value(record)?;
    if let Some(policy) = expected.pointer_mut("/worker_record/admission_policy") {
        *policy = redactor.value(policy);
    }
    invalid(prepared.data == expected)
}

/// Strict decoding of a supervision record from its event data. The optional
/// attribution is absent from every other record; an explicit `null` is
/// refused rather than read as absent.
pub(crate) fn record_from(data: &serde_json::Value) -> Result<Record> {
    invalid(data.get("attribution") != Some(&serde_json::Value::Null))?;
    Ok(serde_json::from_value(data.clone())?)
}

/// Decode and verify the existing envelope. The caller checks the supervision boundary.
pub(crate) fn decode(stored: &StoredEvent) -> Result<Record> {
    let record = record_from(&stored.event.data)?;
    invalid(
        record.version_matches()
            && stored.event.kind == record.input.kind()
            && stored.event.source == "gateway"
            && stored.event.provenance == "observed",
    )?;
    Ok(record)
}

pub(crate) fn receipt_for(
    stored: &StoredEvent,
    record: &Record,
) -> anyhow::Result<MutationReceiptV1> {
    Ok(MutationReceiptV1 {
        operation_id: record.input.operation_id().into(),
        worker_id: record.input.worker_id(record).map(str::to_owned),
        revision: record
            .worker_record
            .as_ref()
            .and_then(|r| r.worker.as_ref())
            .map(|w| w.revision),
        input_hash: record.input.hash()?,
        audit_seq: stored.seq,
        audit_hash: stored.hash.clone(),
    })
}

pub(crate) fn result(
    stored: &StoredEvent,
    record: &Record,
    replayed: bool,
) -> Result<AdmissionResultV1> {
    let (_, legacy) = record.supervised_admission()?;
    let mut result = worker_admission::admission_result(stored, legacy);
    result.receipt = receipt_for(stored, record)?;
    result.replayed = replayed;
    Ok(result)
}
