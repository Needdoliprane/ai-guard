//! Owned broker port of the Kubernetes V2 session operations (G11, Source17
//! decision of 25 November 2026). The requests, responses, receipts and
//! replay rules are those of the R2 broker routes; only the transport and
//! the authority differ. The operation is chosen by the exact server route,
//! never by a request field, and the tenant and broker come from the owned
//! broker proof authenticated before any body is read.
//!
//! Classifying a target grants nothing. A gateway without an owned source
//! refuses these targets before any extractor, and the owned Store entries
//! keep every capability gate of the native catalog.
use super::lifecycle::MAX_REQUEST_BYTES;
use serde::{Deserialize, Serialize};

/// Gateway-root prefix after the control relay removed exactly `/control`.
pub(crate) const OWNED_PREFIX: &str = "/api/v1/owned/brokers/kubernetes";

/// Closed operation set of the owned Kubernetes session port, including
/// same-incarnation pre-effect abandonment and audited uncertain-create resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OwnedKubernetesSessionOperationV2 {
    Protocol,
    Reserve,
    Observe,
    Confirm,
    Abandon,
    ClaimEffect,
    EffectState,
    EffectResult,
    ResolveUncertain,
    Terminal,
    Settle,
}

/// One classified target: the operation and, for a reservation route, its
/// canonical reservation identifier taken from the exact path segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnedKubernetesSessionTargetV2 {
    pub(crate) operation: OwnedKubernetesSessionOperationV2,
    pub(crate) reservation_id: Option<String>,
}

impl OwnedKubernetesSessionOperationV2 {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 11] = [
        Self::Protocol,
        Self::Reserve,
        Self::Observe,
        Self::Confirm,
        Self::Abandon,
        Self::ClaimEffect,
        Self::EffectState,
        Self::EffectResult,
        Self::ResolveUncertain,
        Self::Terminal,
        Self::Settle,
    ];

    pub(crate) const fn method(self) -> &'static str {
        match self {
            Self::Protocol | Self::Observe | Self::EffectState => "GET",
            Self::Reserve
            | Self::Confirm
            | Self::Abandon
            | Self::ClaimEffect
            | Self::EffectResult
            | Self::ResolveUncertain
            | Self::Terminal
            | Self::Settle => "POST",
        }
    }

    /// Route template inside the `/api/v1` router nest.
    pub(crate) const fn router_path(self) -> &'static str {
        match self {
            Self::Protocol => "/owned/brokers/kubernetes/session-reservation-protocol",
            Self::Reserve => "/owned/brokers/kubernetes/session-reservations",
            Self::Observe => "/owned/brokers/kubernetes/session-reservations/{id}",
            Self::Confirm => "/owned/brokers/kubernetes/session-reservations/{id}/confirmations",
            Self::Abandon => "/owned/brokers/kubernetes/session-reservations/{id}/abandonments",
            Self::ClaimEffect | Self::EffectState => {
                "/owned/brokers/kubernetes/session-reservations/{id}/effects"
            }
            Self::EffectResult => {
                "/owned/brokers/kubernetes/session-reservations/{id}/effect-results"
            }
            Self::ResolveUncertain => {
                "/owned/brokers/kubernetes/session-reservations/{id}/uncertain-resolutions"
            }
            Self::Terminal => "/owned/brokers/kubernetes/session-reservations/{id}/terminals",
            Self::Settle => "/owned/brokers/kubernetes/session-reservations/{id}/settlements",
        }
    }

    /// Route template at the gateway root, as Axum reports the matched path.
    pub(crate) fn matched_path(self) -> String {
        format!("/api/v1{}", self.router_path())
    }

    /// Only these entries can append to the tenant journal. A refusal after
    /// one of them is withheld for reconciliation of the same operation.
    pub(crate) const fn mutating(self) -> bool {
        matches!(
            self,
            Self::Reserve
                | Self::Abandon
                | Self::ClaimEffect
                | Self::EffectResult
                | Self::ResolveUncertain
                | Self::Terminal
                | Self::Settle
        )
    }

    /// Maximum request body; zero means a bodyless GET.
    pub(crate) const fn request_limit(self) -> usize {
        match self {
            Self::Protocol | Self::Observe | Self::EffectState => 0,
            Self::Reserve
            | Self::Confirm
            | Self::Abandon
            | Self::ClaimEffect
            | Self::EffectResult
            | Self::ResolveUncertain
            | Self::Terminal
            | Self::Settle => MAX_REQUEST_BYTES,
        }
    }

    /// Exact classification: no decoding, no normalization, no query, no
    /// HEAD alias and a canonical non-nil UUID for every reservation segment.
    pub(crate) fn classify(method: &str, path: &str) -> Option<OwnedKubernetesSessionTargetV2> {
        let rest = path.strip_prefix(OWNED_PREFIX)?.strip_prefix('/')?;
        let segments: Vec<&str> = rest.split('/').collect();
        let (operation, reservation_id) = match (method, segments.as_slice()) {
            ("GET", ["session-reservation-protocol"]) => (Self::Protocol, None),
            ("POST", ["session-reservations"]) => (Self::Reserve, None),
            ("GET", ["session-reservations", id]) => (Self::Observe, Some(*id)),
            ("POST", ["session-reservations", id, "confirmations"]) => (Self::Confirm, Some(*id)),
            ("POST", ["session-reservations", id, "abandonments"]) => (Self::Abandon, Some(*id)),
            ("POST", ["session-reservations", id, "effects"]) => (Self::ClaimEffect, Some(*id)),
            ("GET", ["session-reservations", id, "effects"]) => (Self::EffectState, Some(*id)),
            ("POST", ["session-reservations", id, "effect-results"]) => {
                (Self::EffectResult, Some(*id))
            }
            ("POST", ["session-reservations", id, "uncertain-resolutions"]) => {
                (Self::ResolveUncertain, Some(*id))
            }
            ("POST", ["session-reservations", id, "terminals"]) => (Self::Terminal, Some(*id)),
            ("POST", ["session-reservations", id, "settlements"]) => (Self::Settle, Some(*id)),
            _ => return None,
        };
        if let Some(id) = reservation_id
            && !uuid::Uuid::parse_str(id).is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string() == id)
        {
            return None;
        }
        Some(OwnedKubernetesSessionTargetV2 {
            operation,
            reservation_id: reservation_id.map(str::to_owned),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "4f1b2a3c-5d6e-4f70-8a91-b2c3d4e5f607";

    #[test]
    fn every_operation_classifies_only_its_exact_method_and_canonical_target() {
        for operation in OwnedKubernetesSessionOperationV2::ALL {
            let path = operation.matched_path().replace("{id}", ID);
            let target = OwnedKubernetesSessionOperationV2::classify(operation.method(), &path)
                .unwrap_or_else(|| panic!("{operation:?} does not classify"));
            assert_eq!(target.operation, operation);
            assert_eq!(
                target.reservation_id.is_some(),
                operation.router_path().contains("{id}")
            );
            let other = if operation.method() == "GET" {
                "POST"
            } else {
                "GET"
            };
            assert!(
                OwnedKubernetesSessionOperationV2::classify(other, &path)
                    .is_none_or(|other| other.operation != operation)
            );
            assert!(OwnedKubernetesSessionOperationV2::classify("HEAD", &path).is_none());
            assert!(!operation.mutating() || operation.request_limit() > 0);
            assert_eq!(operation.request_limit() == 0, operation.method() == "GET");
        }
        for refused in [
            format!("{OWNED_PREFIX}/session-reservations/{}", ID.to_uppercase()),
            format!("{OWNED_PREFIX}/session-reservations/00000000-0000-0000-0000-000000000000"),
            format!("{OWNED_PREFIX}/session-reservations/{ID}/"),
            format!("{OWNED_PREFIX}/session-reservations/{ID}/unknown-member"),
            format!("{OWNED_PREFIX}/session-reservations/%7B{ID}%7D"),
            format!("{OWNED_PREFIX}/session-reservations/../{ID}"),
            format!("{OWNED_PREFIX}//session-reservations"),
            "/api/v1/brokers/kubernetes/session-reservations".to_owned(),
        ] {
            assert!(
                OwnedKubernetesSessionOperationV2::classify("GET", &refused).is_none()
                    && OwnedKubernetesSessionOperationV2::classify("POST", &refused).is_none(),
                "{refused}"
            );
        }
    }
}
