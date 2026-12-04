//! Context agreed by phase one and a favorable approval resolution.

use super::{
    jcs,
    policy::{GuardV1PolicyRules, NormalizedEvaluateInput},
};
use crate::policy::ActivePolicySnapshot;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn context_hash(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
    policy: &ActivePolicySnapshot,
) -> anyhow::Result<String> {
    // Both wire contracts carry the same normalized fields. Preserve every
    // additional attribute by default, including executable and command.
    let extra: BTreeMap<_, _> = input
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
        .collect();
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
}
