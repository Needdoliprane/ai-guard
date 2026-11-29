//! Legacy in-place identity-marker migration types retained fail-closed until
//! `human_authority::migration` is removed in the sibling `legacy-removal` lane.
//! Native V1 Store15/Store16 creation installs every capability at genesis.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum InPlaceIdentityMarkerV1 {
    #[serde(rename = "human_rights_v2")]
    HumanRightsV2,
    #[serde(rename = "session_prepare_v1")]
    SessionPrepareV1,
    #[serde(rename = "session_prepare_catalog_upgrade_v1")]
    SessionPrepareCatalogUpgradeV1,
}

impl InPlaceIdentityMarkerV1 {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::HumanRightsV2 => "human_rights_v2",
            Self::SessionPrepareV1 => "session_prepare_v1",
            Self::SessionPrepareCatalogUpgradeV1 => "session_prepare_catalog_upgrade_v1",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct IdentityMarkerReceiptV1 {
    pub marker: InPlaceIdentityMarkerV1,
    pub seq: i64,
    pub hash: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentityMarkersFailure {
    AlreadyInstalled,
    Conflict,
}

impl std::fmt::Display for IdentityMarkersFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AlreadyInstalled => {
                "every in-place identity marker is already installed on this store; nothing was changed"
            }
            Self::Conflict => "in-place identity marker migration was removed in V1",
        })
    }
}

impl std::error::Error for IdentityMarkersFailure {}
