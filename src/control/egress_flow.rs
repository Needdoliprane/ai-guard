use serde::{Deserialize, Deserializer, Serialize};

/// Explicit limits from the private configuration of one tenant Store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Source16EgressLimitsV1 {
    pub(crate) max_open_flows: u32,
    pub(crate) max_retained_flows: u32,
}

impl Source16EgressLimitsV1 {
    pub(crate) fn validate(self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=4_096).contains(&self.max_open_flows),
            "max_open_flows must be between 1 and 4096"
        );
        anyhow::ensure!(
            (self.max_open_flows..=100_000).contains(&self.max_retained_flows),
            "max_retained_flows must be between max_open_flows and 100000"
        );
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Source16EgressLimitsV1 {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            max_open_flows: u32,
            max_retained_flows: u32,
        }
        let fields: Fields = super::egress_decision::deserialize_object(input)?;
        let limits = Self {
            max_open_flows: fields.max_open_flows,
            max_retained_flows: fields.max_retained_flows,
        };
        limits.validate().map_err(serde::de::Error::custom)?;
        Ok(limits)
    }
}
