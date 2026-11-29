//! Public configuration fingerprints shared by the gateway and offline preparation.
use crate::{
    api::OidcGatewayConfigV1,
    audit::authentication::{AuthenticationAuditPolicyV1, AuthenticationCapacityPlanV1},
    control_fs::PrivateFile,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// The five public values covered by the V1 OIDC configuration fingerprint.
#[derive(Clone, Serialize)]
pub struct ResolvedHumanOidcPublicV1 {
    gateway: OidcGatewayConfigV1,
    authentication_policy: AuthenticationAuditPolicyV1,
    capacity_plan: AuthenticationCapacityPlanV1,
    mapping_revision: u64,
    trust_bundle_sha256: String,
}

impl ResolvedHumanOidcPublicV1 {
    /// The hash protocol appends one NUL byte to the domain before the canonical JSON.
    pub const DIGEST_DOMAIN: &'static str = "ai-guard/human-oidc-public/v1";

    /// The caller validates the installation policy and the enclosing configuration version.
    /// The trust fingerprint comes from the retained file that supplied the bundle.
    pub fn from_retained_trust(
        gateway: &OidcGatewayConfigV1,
        authentication_policy: &AuthenticationAuditPolicyV1,
        capacity_plan: Option<&AuthenticationCapacityPlanV1>,
        mapping_revision: u64,
        trust: &PrivateFile,
    ) -> Result<Self> {
        trust.revalidate()?;
        let public = Self {
            gateway: gateway.clone(),
            authentication_policy: authentication_policy.clone(),
            capacity_plan: capacity_plan
                .cloned()
                .context("owned OIDC capacity plan required")?,
            mapping_revision,
            trust_bundle_sha256: trust.digest().to_owned(),
        };
        public_oidc_digest_v1(&public)?;
        Ok(public)
    }

    pub fn capacity_plan(&self) -> &AuthenticationCapacityPlanV1 {
        &self.capacity_plan
    }

    pub fn mapping_revision(&self) -> u64 {
        self.mapping_revision
    }
}

fn canonical(value: Value) -> Result<Value> {
    Ok(match value {
        Value::Object(object) => {
            let sorted = object
                .into_iter()
                .map(|(key, value)| Ok((key, canonical(value)?)))
                .collect::<Result<BTreeMap<_, _>>>()?;
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(values) => {
            Value::Array(values.into_iter().map(canonical).collect::<Result<_>>()?)
        }
        Value::Number(number) => {
            ensure!(
                number.as_i64().is_some() || number.as_u64().is_some(),
                "public configuration numbers must be integers"
            );
            Value::Number(number)
        }
        value => value,
    })
}

/// Compact, key-sorted UTF-8 for the V1 public configuration digests.
pub fn canonical_public_json_v1(value: Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&canonical(value)?)?)
}

pub fn public_oidc_digest_v1(input: &ResolvedHumanOidcPublicV1) -> Result<String> {
    input.gateway.validate()?;
    input.capacity_plan.validate()?;
    ensure!(
        input.mapping_revision > 0
            && input.trust_bundle_sha256.len() == 64
            && input
                .trust_bundle_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid public OIDC configuration"
    );
    crate::control::content_hash(
        ResolvedHumanOidcPublicV1::DIGEST_DOMAIN,
        &canonical(serde_json::to_value(input)?)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_fs::Directory;
    use std::{fs::Permissions, os::unix::fs::PermissionsExt};

    #[test]
    fn retained_oidc_fingerprint_matches_the_five_frozen_public_fields() -> Result<()> {
        let input: Value = serde_json::from_str(include_str!(
            "../../docs/setup/sso/examples/gateway.https.json"
        ))?;
        let gateway = serde_json::from_value(input["gateway"].clone())?;
        let policy = serde_json::from_value(input["authentication_audit"]["policy"].clone())?;
        let capacity =
            serde_json::from_value(input["authentication_audit"]["capacity_plan"].clone())?;
        let temporary = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let directory = Directory::open_existing(temporary.path())?;
        let trust_bytes = b"synthetic public bundle bytes for fingerprinting";
        let trust = directory.persistent_create("trust", trust_bytes)?;
        let public = ResolvedHumanOidcPublicV1::from_retained_trust(
            &gateway,
            &policy,
            Some(&capacity),
            9,
            &trust,
        )?;
        // V1 includes the resolved provider limits and the retained bundle's SHA-256.
        assert_eq!(
            public_oidc_digest_v1(&public)?,
            "c7fa933d18c6d66680fa6482f919e261b535e088f7df1762a2da42b4b040c818"
        );
        Ok(())
    }
}
