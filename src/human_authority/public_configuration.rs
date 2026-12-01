//! Public configuration fingerprints shared by the gateway and offline preparation.
use crate::{
    api::OidcGatewayConfigV1,
    audit::{
        AuditCapacityPolicyV1, WorkloadAuditPolicyV1,
        authentication::{AuthenticationAuditPolicyV1, AuthenticationCapacityPlanV1},
    },
    control::{
        QuotaPolicyV1, Source16EgressLimitsV1,
        kubernetes_admission::KubernetesHeldCreatePolicyV1,
        kubernetes_session::{
            KubernetesSessionControlRecoveryPolicyV2, KubernetesSessionRecoveryPolicyV2,
            KubernetesSessionReservationPolicyV2,
        },
    },
    control_fs::PrivateFile,
    relay::RelayRetentionPolicyV1,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// The public values covered by the V1 OIDC configuration fingerprint.
/// HTTPS providers carry a mandatory retained trust bundle SHA-256;
/// opt-in `isolated_demo_http` loopback demo providers carry none.
#[derive(Clone, Serialize)]
pub struct ResolvedHumanOidcPublicV1 {
    gateway: OidcGatewayConfigV1,
    authentication_policy: AuthenticationAuditPolicyV1,
    capacity_plan: AuthenticationCapacityPlanV1,
    mapping_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_bundle_sha256: Option<String>,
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
        Self::from_retained(
            gateway,
            authentication_policy,
            capacity_plan,
            mapping_revision,
            Some(trust),
        )
    }

    /// Resolve public OIDC configuration for either HTTPS (`Some(trust)` required)
    /// or explicit `isolated_demo_http` (`None` required).
    pub fn from_retained(
        gateway: &OidcGatewayConfigV1,
        authentication_policy: &AuthenticationAuditPolicyV1,
        capacity_plan: Option<&AuthenticationCapacityPlanV1>,
        mapping_revision: u64,
        trust: Option<&PrivateFile>,
    ) -> Result<Self> {
        let trust_bundle_sha256 = match (&gateway.provider.transport, trust) {
            (crate::oidc::OidcTransportModeV1::HttpsOnly, Some(file)) => {
                file.revalidate()?;
                Some(file.digest().to_owned())
            }
            (crate::oidc::OidcTransportModeV1::IsolatedDemoHttp { .. }, None) => None,
            (crate::oidc::OidcTransportModeV1::HttpsOnly, None) => {
                anyhow::bail!("owned HTTPS OIDC requires an explicit retained public trust bundle")
            }
            (crate::oidc::OidcTransportModeV1::IsolatedDemoHttp { .. }, Some(_)) => {
                anyhow::bail!("isolated demo HTTP OIDC refuses a TLS trust bundle")
            }
        };
        let public = Self {
            gateway: gateway.clone(),
            authentication_policy: authentication_policy.clone(),
            capacity_plan: capacity_plan
                .cloned()
                .context("owned OIDC capacity plan required")?,
            mapping_revision,
            trust_bundle_sha256,
        };
        public_oidc_digest_v1(&public)?;
        Ok(public)
    }

    pub fn requires_trust_bundle(&self) -> bool {
        self.trust_bundle_sha256.is_some()
    }

    pub fn capacity_plan(&self) -> &AuthenticationCapacityPlanV1 {
        &self.capacity_plan
    }

    pub fn mapping_revision(&self) -> u64 {
        self.mapping_revision
    }

    pub(crate) fn gateway_with_trust(
        &self,
        trust: Option<&PrivateFile>,
    ) -> Result<(OidcGatewayConfigV1, Option<String>)> {
        match (
            &self.gateway.provider.transport,
            &self.trust_bundle_sha256,
            trust,
        ) {
            (crate::oidc::OidcTransportModeV1::HttpsOnly, Some(expected), Some(file)) => {
                file.revalidate()?;
                ensure!(
                    file.digest() == expected.as_str(),
                    "owned OIDC trust bundle differs"
                );
                Ok((
                    self.gateway.clone(),
                    Some(std::str::from_utf8(file.bytes())?.to_owned()),
                ))
            }
            (crate::oidc::OidcTransportModeV1::IsolatedDemoHttp { .. }, None, None) => {
                Ok((self.gateway.clone(), None))
            }
            _ => anyhow::bail!("owned OIDC trust bundle differs from configured transport"),
        }
    }
}

/// The V1 fingerprint's tenant inputs, before resolving the audit and retention defaults.
#[derive(Clone, Copy)]
pub struct HumanTenantPublicPoliciesV1<'a> {
    pub tenant_id: &'a str,
    pub worker_quota: &'a QuotaPolicyV1,
    pub audit_capacity_policy: Option<&'a AuditCapacityPolicyV1>,
    pub workload_audit_policy: Option<&'a WorkloadAuditPolicyV1>,
    pub relay_retention_policy: Option<&'a RelayRetentionPolicyV1>,
    pub source16_egress_limits: Option<Source16EgressLimitsV1>,
    pub held_create_policy: Option<&'a KubernetesHeldCreatePolicyV1>,
    pub session_reservation_policy: Option<&'a KubernetesSessionReservationPolicyV2>,
    pub session_recovery_policy: Option<&'a KubernetesSessionRecoveryPolicyV2>,
    pub session_control_recovery_policy: Option<&'a KubernetesSessionControlRecoveryPolicyV2>,
}

#[derive(Clone, Serialize)]
struct ResolvedHumanTenantPublicV1 {
    tenant_id: String,
    worker_quota: QuotaPolicyV1,
    audit_capacity_policy: AuditCapacityPolicyV1,
    workload_audit_policy: WorkloadAuditPolicyV1,
    relay_retention_policy: RelayRetentionPolicyV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    source16_egress_limits: Option<Source16EgressLimitsV1>,
    held_create_policy: Option<KubernetesHeldCreatePolicyV1>,
    session_reservation_policy: Option<KubernetesSessionReservationPolicyV2>,
    session_recovery_policy: Option<KubernetesSessionRecoveryPolicyV2>,
    session_control_recovery_policy: Option<KubernetesSessionControlRecoveryPolicyV2>,
}

/// The complete public control configuration covered by the V1 fingerprint.
#[derive(Clone, Serialize)]
pub struct ResolvedHumanControlPublicV1 {
    version: u32,
    human_source_mode: &'static str,
    control_config_revision: u64,
    max_events: u64,
    tenants: Vec<ResolvedHumanTenantPublicV1>,
    oidc: Option<ResolvedHumanOidcPublicV1>,
}

impl ResolvedHumanControlPublicV1 {
    pub const DIGEST_DOMAIN: &'static str = "ai-guard/human-control-public/v1";

    /// Resolves each tenant against the same event limit included in the fingerprint.
    /// The caller verifies retained file bindings and the OIDC tenant capacity union.
    pub fn resolve<'a>(
        revision: u64,
        max_events: u64,
        tenants: impl IntoIterator<Item = HumanTenantPublicPoliciesV1<'a>>,
        oidc: Option<ResolvedHumanOidcPublicV1>,
    ) -> Result<Self> {
        let mut public = Vec::new();
        for tenant in tenants {
            crate::tenancy::validate_tenant_id(tenant.tenant_id)?;
            tenant.worker_quota.validate()?;
            let capacity = tenant
                .audit_capacity_policy
                .cloned()
                .unwrap_or_else(|| AuditCapacityPolicyV1::resolved(max_events));
            capacity.validate(max_events)?;
            let workload = tenant
                .workload_audit_policy
                .cloned()
                .unwrap_or_else(|| WorkloadAuditPolicyV1::resolved(max_events, &capacity));
            workload.validate(max_events, &capacity)?;
            let retention = tenant.relay_retention_policy.cloned().unwrap_or_default();
            retention.validate()?;
            if let Some(limits) = tenant.source16_egress_limits {
                limits.validate()?;
            }
            public.push(ResolvedHumanTenantPublicV1 {
                tenant_id: tenant.tenant_id.to_owned(),
                worker_quota: tenant.worker_quota.clone(),
                audit_capacity_policy: capacity,
                workload_audit_policy: workload,
                relay_retention_policy: retention,
                source16_egress_limits: tenant.source16_egress_limits,
                held_create_policy: tenant
                    .held_create_policy
                    .map(KubernetesHeldCreatePolicyV1::canonicalized)
                    .transpose()?,
                session_reservation_policy: tenant
                    .session_reservation_policy
                    .map(KubernetesSessionReservationPolicyV2::canonicalized)
                    .transpose()?,
                session_recovery_policy: tenant
                    .session_recovery_policy
                    .map(KubernetesSessionRecoveryPolicyV2::canonicalized)
                    .transpose()?,
                session_control_recovery_policy: tenant
                    .session_control_recovery_policy
                    .map(KubernetesSessionControlRecoveryPolicyV2::canonicalized)
                    .transpose()?,
            });
        }
        public.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
        let result = Self {
            version: 1,
            human_source_mode: "owned_sources",
            control_config_revision: revision,
            max_events,
            tenants: public,
            oidc,
        };
        canonical_control_bytes(&result)?;
        Ok(result)
    }

    pub fn oidc(&self) -> Option<&ResolvedHumanOidcPublicV1> {
        self.oidc.as_ref()
    }

    pub fn tenant_store_policies(
        &self,
        tenant_id: &str,
    ) -> Option<(
        &AuditCapacityPolicyV1,
        &WorkloadAuditPolicyV1,
        &RelayRetentionPolicyV1,
    )> {
        let tenant = self
            .tenants
            .iter()
            .find(|tenant| tenant.tenant_id == tenant_id)?;
        Some((
            &tenant.audit_capacity_policy,
            &tenant.workload_audit_policy,
            &tenant.relay_retention_policy,
        ))
    }
}

fn checked_control_value(input: &ResolvedHumanControlPublicV1) -> Result<Value> {
    ensure!(
        input.version == 1
            && input.human_source_mode == "owned_sources"
            && input.control_config_revision > 0
            && (1..=1_000_000).contains(&input.max_events),
        "invalid public control configuration"
    );
    let mut input = input.clone();
    input.tenants.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
    ensure!(
        !input.tenants.is_empty()
            && !input
                .tenants
                .windows(2)
                .any(|pair| pair[0].tenant_id == pair[1].tenant_id),
        "ambiguous public tenant configuration"
    );
    Ok(serde_json::to_value(input)?)
}

pub fn canonical_control_bytes(input: &ResolvedHumanControlPublicV1) -> Result<Vec<u8>> {
    canonical_public_json_v1(checked_control_value(input)?)
}

pub fn public_control_digest_v1(input: &ResolvedHumanControlPublicV1) -> Result<String> {
    crate::control::content_hash(
        ResolvedHumanControlPublicV1::DIGEST_DOMAIN,
        &canonical(checked_control_value(input)?)?,
    )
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
    let trust_valid = match (
        &input.gateway.provider.transport,
        &input.trust_bundle_sha256,
    ) {
        (crate::oidc::OidcTransportModeV1::HttpsOnly, Some(digest)) => {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        (crate::oidc::OidcTransportModeV1::IsolatedDemoHttp { .. }, None) => true,
        _ => false,
    };
    ensure!(
        input.mapping_revision > 0 && trust_valid,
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

    fn retained_oidc_fixture() -> Result<ResolvedHumanOidcPublicV1> {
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
        ResolvedHumanOidcPublicV1::from_retained_trust(
            &gateway,
            &policy,
            Some(&capacity),
            9,
            &trust,
        )
    }

    #[test]
    fn retained_oidc_fingerprint_matches_the_five_frozen_public_fields() -> Result<()> {
        let public = retained_oidc_fixture()?;
        // V1 includes the resolved provider limits and the retained bundle's SHA-256.
        assert_eq!(
            public_oidc_digest_v1(&public)?,
            "c7fa933d18c6d66680fa6482f919e261b535e088f7df1762a2da42b4b040c818"
        );
        Ok(())
    }

    #[test]
    fn control_fingerprint_binds_resolved_tenants_with_and_without_oidc() -> Result<()> {
        let quota_a = QuotaPolicyV1::default();
        let tenant_a = HumanTenantPublicPoliciesV1 {
            tenant_id: "tenant-a",
            worker_quota: &quota_a,
            audit_capacity_policy: None,
            workload_audit_policy: None,
            relay_retention_policy: None,
            source16_egress_limits: None,
            held_create_policy: None,
            session_reservation_policy: None,
            session_recovery_policy: None,
            session_control_recovery_policy: None,
        };
        let quota_b = QuotaPolicyV1 {
            max_active_workers: 9,
            ..QuotaPolicyV1::default()
        };
        let retention_b = RelayRetentionPolicyV1 {
            release_on_ack: true,
            ..RelayRetentionPolicyV1::default()
        };
        let recovery_b = KubernetesSessionRecoveryPolicyV2 {
            version: 2,
            decision_ttl_seconds: 17,
            allowed_broker_ids: [2, 1]
                .map(|id| uuid::Uuid::from_u128(id).to_string())
                .to_vec(),
        };
        let tenant_b = HumanTenantPublicPoliciesV1 {
            tenant_id: "tenant-b",
            worker_quota: &quota_b,
            relay_retention_policy: Some(&retention_b),
            session_recovery_policy: Some(&recovery_b),
            ..tenant_a
        };
        for (oidc, expected) in [
            (
                Some(retained_oidc_fixture()?),
                "3a1221437597e19fc454141954c24cae36f79e8330f6c77ee782e7c9d286cd81",
            ),
            (
                None,
                "56e34463227d1991b17ed1835c7e6c3f1f60acc3128de60117cb987ea165fd06",
            ),
        ] {
            let public =
                ResolvedHumanControlPublicV1::resolve(7, 10_000, [tenant_b, tenant_a], oidc)?;
            assert_eq!(public_control_digest_v1(&public)?, expected);
            let (_, _, retention) = public
                .tenant_store_policies("tenant-b")
                .context("tenant-b missing")?;
            assert_eq!(retention, &retention_b);
        }
        let limits = Some(Source16EgressLimitsV1 {
            max_open_flows: 2,
            max_retained_flows: 5,
        });
        let for_a = ResolvedHumanControlPublicV1::resolve(
            7,
            10_000,
            [
                tenant_b,
                HumanTenantPublicPoliciesV1 {
                    source16_egress_limits: limits,
                    ..tenant_a
                },
            ],
            None,
        )?;
        let for_b = ResolvedHumanControlPublicV1::resolve(
            7,
            10_000,
            [
                HumanTenantPublicPoliciesV1 {
                    source16_egress_limits: limits,
                    ..tenant_b
                },
                tenant_a,
            ],
            None,
        )?;
        assert_ne!(
            public_control_digest_v1(&for_a)?,
            public_control_digest_v1(&for_b)?
        );
        Ok(())
    }
}
