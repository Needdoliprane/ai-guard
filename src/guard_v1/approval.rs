//! Context agreed by phase one and a favorable approval resolution, plus
//! deterministic GuardPort v1.1 `approval_v1` ↔ AIFM `C15` correlation.

use super::{
    APPROVAL_V1_PROFILE_ID, NONE_ACCEPTED_PROFILE_ID, jcs,
    policy::{GuardV1PolicyRules, NormalizedEvaluateInput},
    wire::GuardConstraintV1,
};
use crate::policy::ActivePolicySnapshot;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// HTTP header used to negotiate the GuardPort mapping profile (`none_accepted` vs `approval_v1`).
pub const HEADER_MAPPING_PROFILE: &str = "x-unleash-guard-mapping-profile";

/// Closed `GuardConstraintV1.kind` used when `approval_v1` returns `require_approval`.
pub const APPROVAL_V1_CONSTRAINT_KIND: &str = "unleash.approval_v1.request";

/// Domain separator for canonical `approval_v1` action digests.
pub const DOMAIN_APPROVAL_ACTION_DIGEST_V1: &[u8] = b"ai-guard.approval_v1.action_digest.v1\0";

/// Domain separator for deterministic `approval_request_id` derivation (`AIFM C15` correlation).
pub const DOMAIN_APPROVAL_REQUEST_ID_V1: &[u8] = b"ai-guard.approval_v1.request_id.v1\0";

/// Negotiated GuardPort mapping profile on `/v1/evaluate`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MappingProfile {
    #[default]
    NoneAccepted,
    ApprovalV1,
}

impl MappingProfile {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            NONE_ACCEPTED_PROFILE_ID => Some(Self::NoneAccepted),
            APPROVAL_V1_PROFILE_ID => Some(Self::ApprovalV1),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoneAccepted => NONE_ACCEPTED_PROFILE_ID,
            Self::ApprovalV1 => APPROVAL_V1_PROFILE_ID,
        }
    }
}

/// Deterministic `approval_v1` correlation emitted on `require_approval` and verified
/// on post-approval Phase 2 re-evaluation and AIFM `C15` suspend/resume transitions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalV1Correlation {
    pub approval_request_id: String,
    pub approval_digest: String,
    pub evaluation_id: String,
    pub tenant_id: String,
    pub subject_key: String,
    pub expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_slug: Option<String>,
}

impl ApprovalV1Correlation {
    pub fn compute(
        tenant_id: &str,
        input: &NormalizedEvaluateInput,
        rules: &GuardV1PolicyRules,
        policy: &ActivePolicySnapshot,
        expires_at_ms: i64,
    ) -> anyhow::Result<Self> {
        let approval_digest =
            canonical_action_approval_digest(tenant_id, input, rules, policy, expires_at_ms)?;
        let approval_request_id = deterministic_approval_request_id(
            tenant_id,
            &input.authorization_evaluation_id,
            &approval_digest,
        )?;
        let subject_key = primary_subject_key(input);
        Ok(Self {
            approval_request_id,
            approval_digest,
            evaluation_id: input.authorization_evaluation_id.clone(),
            tenant_id: tenant_id.to_owned(),
            subject_key,
            expires_at_ms,
            mission_id: input.mission_id.clone(),
            data_workspace_id: input.data_workspace_id.map(|id| id.to_string()),
            data_workspace_slug: input.data_workspace_slug.clone(),
        })
    }

    /// Encode this correlation inside a closed `GuardConstraintV1` item (included in the
    /// canonical JCS payload signed with HMAC-SHA256).
    pub fn to_guard_constraint(&self) -> GuardConstraintV1 {
        let mut parameters = BTreeMap::new();
        parameters.insert("profile".to_owned(), APPROVAL_V1_PROFILE_ID.to_owned());
        parameters.insert(
            "approval_request_id".to_owned(),
            self.approval_request_id.clone(),
        );
        parameters.insert("approval_digest".to_owned(), self.approval_digest.clone());
        parameters.insert("evaluation_id".to_owned(), self.evaluation_id.clone());
        parameters.insert("tenant_id".to_owned(), self.tenant_id.clone());
        parameters.insert("subject_key".to_owned(), self.subject_key.clone());
        parameters.insert("expires_at_ms".to_owned(), self.expires_at_ms.to_string());
        if let Some(mission_id) = &self.mission_id {
            parameters.insert("mission_id".to_owned(), mission_id.clone());
        }
        if let Some(dws_id) = &self.data_workspace_id {
            parameters.insert("data_workspace_id".to_owned(), dws_id.clone());
        }
        if let Some(dws_slug) = &self.data_workspace_slug {
            parameters.insert("data_workspace_slug".to_owned(), dws_slug.clone());
        }
        GuardConstraintV1 {
            constraint_id: self.approval_request_id.clone(),
            kind: APPROVAL_V1_CONSTRAINT_KIND.to_owned(),
            parameters,
            contradiction_group: None,
            continuous: false,
        }
    }

    pub fn from_guard_constraint(constraint: &GuardConstraintV1) -> Option<Self> {
        if constraint.kind != APPROVAL_V1_CONSTRAINT_KIND {
            return None;
        }
        if constraint.parameters.get("profile").map(String::as_str) != Some(APPROVAL_V1_PROFILE_ID)
        {
            return None;
        }
        let approval_request_id = constraint.parameters.get("approval_request_id")?.clone();
        if constraint.constraint_id != approval_request_id {
            return None;
        }
        let approval_digest = constraint.parameters.get("approval_digest")?.clone();
        let evaluation_id = constraint.parameters.get("evaluation_id")?.clone();
        let tenant_id = constraint.parameters.get("tenant_id")?.clone();
        let subject_key = constraint.parameters.get("subject_key")?.clone();
        let expires_at_ms = constraint
            .parameters
            .get("expires_at_ms")?
            .parse::<i64>()
            .ok()?;
        let mission_id = constraint.parameters.get("mission_id").cloned();
        let data_workspace_id = constraint.parameters.get("data_workspace_id").cloned();
        let data_workspace_slug = constraint.parameters.get("data_workspace_slug").cloned();
        Some(Self {
            approval_request_id,
            approval_digest,
            evaluation_id,
            tenant_id,
            subject_key,
            expires_at_ms,
            mission_id,
            data_workspace_id,
            data_workspace_slug,
        })
    }

    pub fn from_constraints(constraints: &[GuardConstraintV1]) -> Option<Self> {
        constraints.iter().find_map(Self::from_guard_constraint)
    }
}

fn extra_action_attributes(input: &NormalizedEvaluateInput) -> BTreeMap<&String, &String> {
    input
        .attributes
        .iter()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "evaluation_id"
                    | "action_deadline_ms"
                    | "verb"
                    | "subject_kind"
                    | "principal_id"
                    | "cause_ref"
                    | "invocation_id"
                    | "attempt_id"
                    | "replay_worker_id"
                    | "agent_id"
                    | "mission_id"
                    | "role_id"
                    | "role_version"
                    | "skill_id"
                    | "skill_version"
                    | "isolation_mode"
                    | "resource_count"
                    | "previous_evaluation_id"
                    | "approval_id"
                    | "approval_decision"
                    | "approval_actor_id"
                    | "approval_digest"
                    | "approval_decided_at_ms"
                    | "approval_note"
            ) && !key
                .strip_prefix("resource_ref_")
                .is_some_and(|s| s.parse::<usize>().is_ok())
        })
        .collect()
}

fn primary_subject_key(input: &NormalizedEvaluateInput) -> String {
    if let Some(id) = &input.agent_id {
        format!("agent:{id}")
    } else if let Some(id) = &input.replay_worker_id {
        format!("replay_worker:{id}")
    } else if let Some(id) = &input.invocation_id {
        format!("invocation:{id}")
    } else {
        format!("principal:{}", input.principal_id)
    }
}

/// Canonical `approval_v1` digest binding target, arguments/attributes, approval
/// deadline, tenant, subject, isolation, and active policy snapshot.
pub fn canonical_action_approval_digest(
    tenant_id: &str,
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
    policy: &ActivePolicySnapshot,
    expires_at_ms: i64,
) -> anyhow::Result<String> {
    let extra = extra_action_attributes(input);
    let capabilities: BTreeSet<_> = input.required_capabilities.iter().collect();
    let mut payload = json!({
        "profile": APPROVAL_V1_PROFILE_ID,
        "tenant_id": tenant_id,
        "deadline_ms": expires_at_ms,
        "action": {
            "id": input.action_id,
            "kind": input.action_kind,
            "verb": input.verb,
            "intent_digest": input.intent_digest,
            "target_scope": input.target_scope,
            "resources": input.resources,
            "resource_count": input.resource_count.to_string(),
        },
        "arguments": extra,
        "subject": {
            "kind": input.subject_kind,
            "principal": input.principal_id,
            "cause": input.cause_ref,
            "invocation": input.invocation_id,
            "attempt": input.attempt_id,
            "replay_worker": input.replay_worker_id,
            "agent": input.agent_id,
            "mission": input.mission_id,
            "role": input.role_id,
            "role_version": input.role_version.map(|v| v.to_string()),
            "skill": input.skill_id,
            "skill_version": input.skill_version.map(|v| v.to_string()),
        },
        "isolation": {
            "mode": input.isolation_mode,
            "process_confinement": input.require_process_confinement,
            "required_capabilities": capabilities,
        },
        "policy": {
            "client_digest": input.policy_digest,
            "guard_rules": rules.policy_digest()?,
            "base_digest": policy.content_sha256,
            "base_revision": policy.revision,
            "base_generation": policy.generation.to_string(),
            "installation": policy.installation_id,
        },
    });
    if let Some(dws_id) = input.data_workspace_id {
        payload["subject"]["data_workspace_id"] = json!(dws_id.to_string());
    }
    jcs::domain_jcs_sha256_prefixed(DOMAIN_APPROVAL_ACTION_DIGEST_V1, &payload)
}

/// Deterministic `approval_request_id` derived from `(tenant_id, evaluation_id, approval_digest)`.
pub fn deterministic_approval_request_id(
    tenant_id: &str,
    evaluation_id: &str,
    approval_digest: &str,
) -> anyhow::Result<String> {
    let prefixed = jcs::domain_jcs_sha256_prefixed(
        DOMAIN_APPROVAL_REQUEST_ID_V1,
        &json!({
            "tenant_id": tenant_id,
            "evaluation_id": evaluation_id,
            "approval_digest": approval_digest,
        }),
    )?;
    let hex_part = prefixed.strip_prefix("sha256:").unwrap_or(&prefixed);
    Ok(format!("appr_v1_{}", &hex_part[..32]))
}

pub(crate) fn context_hash(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
    policy: &ActivePolicySnapshot,
) -> anyhow::Result<String> {
    // Both wire contracts carry the same normalized fields. Preserve every
    // additional attribute by default, including executable and command.
    let extra = extra_action_attributes(input);
    let capabilities: BTreeSet<_> = input.required_capabilities.iter().collect();
    let context = json!({
        "action": {
            "id": input.action_id, "kind": input.action_kind, "verb": input.verb,
            "intent_digest": input.intent_digest, "target_scope": input.target_scope,
            "resources": input.resources, "resource_count": input.resource_count.to_string(),
        },
        "subject": {
            "kind": input.subject_kind, "principal": input.principal_id, "cause": input.cause_ref,
            "invocation": input.invocation_id, "attempt": input.attempt_id, "replay_worker": input.replay_worker_id,
            "agent": input.agent_id, "mission": input.mission_id, "role": input.role_id,
            "role_version": input.role_version.map(|v| v.to_string()), "skill": input.skill_id,
            "skill_version": input.skill_version.map(|v| v.to_string()),
            "data_workspace": input.data_workspace_id,
        },
        "isolation": {
            "mode": input.isolation_mode, "process_confinement": input.require_process_confinement,
            "required_capabilities": capabilities,
        },
        "policy": {
            "client_digest": input.policy_digest, "guard_rules": rules.policy_digest()?,
            "base_digest": policy.content_sha256, "base_revision": policy.revision,
            "base_generation": policy.generation.to_string(), "installation": policy.installation_id,
        },
        "attributes": extra,
    });
    jcs::domain_jcs_sha256_prefixed(b"ai-guard.approval_context.v1\0", &context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        guard_v1::{CONTRACT_V1_1, wire::GuardEvaluateRequestV1_1},
        policy::{LivePolicyHandle, Policy},
        redaction::Redactor,
    };

    #[test]
    fn approval_context_tracks_the_subject_effects_and_policy_independently_of_transport() {
        let body = json!({
            "schema_version": CONTRACT_V1_1, "request_id": "req", "authorization_evaluation_id": "eval",
            "action_id": "action", "action_kind": "local_write", "verb": "fs.write_file",
            "subject": {"kind":"invocation","principal_id":"sample","canonical_key":"principal:sample","cause_ref":"mission:sample"},
            "target_scope": "project:one", "resources":["path:/workspace/one"], "resource_count":1,
            "policy_digest": "rule", "intent_digest":"intent","action_deadline_ms":1000,
            "isolation_requirements":{"mode":"strict","require_process_confinement":true,"required_capabilities":[]},
        });
        let req: GuardEvaluateRequestV1_1 = serde_json::from_value(body).unwrap();
        let input = NormalizedEvaluateInput::from_v1_1(&req, &Redactor::new(vec![])).unwrap();
        let rules = GuardV1PolicyRules::default();
        let policy = LivePolicyHandle::static_from(Policy::default(), None).load_full();
        let digest = |i: &NormalizedEvaluateInput| context_hash(i, &rules, &policy).unwrap();
        let original = digest(&input);
        let mut transport = input.clone();
        transport.request_id = "another-request".to_owned();
        transport.authorization_evaluation_id = "another-evaluation".to_owned();
        transport.action_deadline_ms += 100;
        assert_eq!(digest(&transport), original);

        let mut subject = input.clone();
        subject.principal_id = "second".to_owned();
        let mut resources = input.clone();
        resources.resources.push("path:/workspace/two".to_owned());
        let mut isolation = input.clone();
        isolation
            .required_capabilities
            .push("clean_environment".to_owned());
        let mut attributes = input.clone();
        attributes
            .attributes
            .insert("executable".to_owned(), "document".to_owned());
        for changed in [subject, resources, isolation, attributes] {
            assert_ne!(digest(&changed), original);
        }
        let updated = GuardV1PolicyRules {
            policy_revision: 2,
            ..rules
        };
        assert_ne!(context_hash(&input, &updated, &policy).unwrap(), original);
    }

    #[test]
    fn approval_context_binds_data_workspace_id_against_cross_workspace_replay() {
        let ws_a = uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let ws_b = uuid::Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let body = json!({
            "schema_version": CONTRACT_V1_1, "request_id": "req", "authorization_evaluation_id": "eval",
            "action_id": "action", "action_kind": "local_write", "verb": "fs.write_file",
            "subject": {
                "kind":"invocation","principal_id":"sample","canonical_key":"principal:sample",
                "cause_ref":"mission:sample","data_workspace_id": ws_a
            },
            "target_scope": "project:one", "resources":["path:/workspace/one"], "resource_count":1,
            "policy_digest": "rule", "intent_digest":"intent","action_deadline_ms":1000,
            "isolation_requirements":{"mode":"strict","require_process_confinement":true,"required_capabilities":[]},
        });
        let req: GuardEvaluateRequestV1_1 = serde_json::from_value(body).unwrap();
        let input_a = NormalizedEvaluateInput::from_v1_1(&req, &Redactor::new(vec![])).unwrap();
        let mut input_b = input_a.clone();
        input_b.data_workspace_id = Some(ws_b);
        let mut input_none = input_a.clone();
        input_none.data_workspace_id = None;
        let rules = GuardV1PolicyRules::default();
        let policy = LivePolicyHandle::static_from(Policy::default(), None).load_full();
        let hash_a = context_hash(&input_a, &rules, &policy).unwrap();
        let hash_b = context_hash(&input_b, &rules, &policy).unwrap();
        let hash_none = context_hash(&input_none, &rules, &policy).unwrap();
        assert_ne!(
            hash_a, hash_b,
            "Phase 2 under data_workspace B must never match Phase 1 context hash for A"
        );
        assert_ne!(
            hash_a, hash_none,
            "Dropping data_workspace_id in Phase 2 must never match Phase 1 context hash"
        );
    }

    #[test]
    fn approval_v1_correlation_binds_tenant_deadline_target_arguments_and_subject_deterministically()
     {
        let body = json!({
            "schema_version": CONTRACT_V1_1, "request_id": "req-1", "authorization_evaluation_id": "eval-1",
            "action_id": "act-1", "action_kind": "connector_write", "verb": "email.send",
            "subject": {
                "kind":"invocation",
                "principal_id":"user:alice",
                "canonical_key":"agent:worker-1",
                "cause_ref":"mission:11111111-1111-4111-8111-111111111111",
                "agent_id":"worker-1",
                "mission_id":"11111111-1111-4111-8111-111111111111"
            },
            "target_scope": "project:proj-1", "resources":["connector:mail:recipient@example.invalid"], "resource_count":1,
            "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "intent_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "action_deadline_ms": 1_800_000_000_000_i64,
            "isolation_requirements":{"mode":"strict","require_process_confinement":true,"required_capabilities":[]},
            "attributes": {"arg_subject": "Quarterly report"}
        });
        let req: GuardEvaluateRequestV1_1 = serde_json::from_value(body).unwrap();
        let input = NormalizedEvaluateInput::from_v1_1(&req, &Redactor::new(vec![])).unwrap();
        let rules = GuardV1PolicyRules::default();
        let policy = LivePolicyHandle::static_from(Policy::default(), None).load_full();
        let deadline = 1_800_000_060_000_i64;

        let c1 =
            ApprovalV1Correlation::compute("tenant-a", &input, &rules, &policy, deadline).unwrap();
        let c2 =
            ApprovalV1Correlation::compute("tenant-a", &input, &rules, &policy, deadline).unwrap();
        assert_eq!(c1, c2);
        assert!(c1.approval_request_id.starts_with("appr_v1_"));
        assert!(c1.approval_digest.starts_with("sha256:"));

        // Round-trip through GuardConstraintV1
        let constraint = c1.to_guard_constraint();
        assert_eq!(
            ApprovalV1Correlation::from_guard_constraint(&constraint),
            Some(c1.clone())
        );

        // Changing tenant, deadline, arguments, target, or subject changes the digest & request ID
        let diff_tenant =
            ApprovalV1Correlation::compute("tenant-b", &input, &rules, &policy, deadline).unwrap();
        assert_ne!(diff_tenant.approval_digest, c1.approval_digest);
        assert_ne!(diff_tenant.approval_request_id, c1.approval_request_id);

        let diff_deadline =
            ApprovalV1Correlation::compute("tenant-a", &input, &rules, &policy, deadline + 1)
                .unwrap();
        assert_ne!(diff_deadline.approval_digest, c1.approval_digest);

        let mut diff_arg = input.clone();
        diff_arg
            .attributes
            .insert("arg_subject".into(), "Tampered report".into());
        assert_ne!(
            ApprovalV1Correlation::compute("tenant-a", &diff_arg, &rules, &policy, deadline)
                .unwrap()
                .approval_digest,
            c1.approval_digest
        );
    }
}
