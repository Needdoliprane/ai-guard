//! Supplemental nominative egress policy inspection regressions.
use super::owned_policy_inspection_tests::{
    Fixture, INSPECT, Server, raw, replacement, selector, snapshot, tenant,
};
use crate::{
    api::{gateway_router, store_io},
    control::egress_policy::{
        EgressPolicyInspectionRequestV1, EgressPolicyObservedCeilingV1, EgressPolicyObservedHeadV1,
        EgressPolicyObservedSessionResourceV1, EgressPolicySelectorV1, EgressPolicyStateV1,
        EgressRevokePolicyRequestV1,
    },
    runner::AuditClient,
};
use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    http::{StatusCode, header},
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tower::ServiceExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_inspection_reports_stored_revoke_head_without_writing() -> Result<()> {
    let fixture = Fixture::new(15);
    let mut server = Server::new(&fixture.state).await?;
    let outcome: Result<()> = async {
        let (admin_ctx, _) = server.admin_context(&fixture.operator_token, "A").await?;
        let sdk = AuditClient::new(&server.origin, &fixture.operator_token)?;
        let request = EgressPolicyInspectionRequestV1::new(EgressPolicySelectorV1::Tenant)?;
        let before = snapshot(&fixture)?;
        let absent = sdk.egress_inspect_policy(&admin_ctx, &request).await?;
        ensure!(
            absent.scope() == &fixture.scope()
                && absent.head() == &EgressPolicyObservedHeadV1::Absent
                && absent.tenant_ceiling() == &EgressPolicyObservedCeilingV1::NotApplicable
                && absent.session_resource()
                    == EgressPolicyObservedSessionResourceV1::NotApplicable
                && absent.historical()
                && absent.coverage() == "policy_registry_metadata",
            "SDK altered actual empty metadata"
        );
        ensure!(
            snapshot(&fixture)? == before,
            "SDK inspection wrote empty metadata"
        );
        sdk.egress_replace_policy(&admin_ctx, &replacement(&fixture, 0, 0))
            .await?;
        sdk.egress_revoke_policy(
            &admin_ctx,
            &EgressRevokePolicyRequestV1::new(
                uuid::Uuid::new_v4(),
                fixture.scope(),
                EgressPolicySelectorV1::Tenant,
                1,
                1,
            )?,
        )
        .await?;
        let before = snapshot(&fixture)?;
        let revoked = sdk.egress_inspect_policy(&admin_ctx, &request).await?;
        ensure!(
            revoked.head()
                == &EgressPolicyObservedHeadV1::Present {
                    revision: 1,
                    epoch: 2,
                    state: EgressPolicyStateV1::RevokeRequested,
                },
            "stored revoke_requested head was omitted or relabeled"
        );
        revoked.validate_for(&request)?;
        ensure!(
            snapshot(&fixture)? == before,
            "SDK inspection wrote revoked metadata"
        );
        Ok(())
    }
    .await;
    let close = server.close().await;
    let drain = fixture.drain().await;
    close?;
    drain?;
    outcome
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inspection_closes_nested_selectors_and_respects_read_capacity() -> Result<()> {
    let fixture = Fixture::new(15);
    let mut server = Server::new(&fixture.state).await?;
    let outcome: Result<()> = async {
        let (admin_ctx, _) = server.admin_context(&fixture.operator_token, "A").await?;
        let sdk = AuditClient::new(&server.origin, &fixture.operator_token)?;
        sdk.egress_inspect_policy(
            &admin_ctx,
            &EgressPolicyInspectionRequestV1::new(EgressPolicySelectorV1::Tenant)?,
        )
        .await?;
        let before = snapshot(&fixture)?;
        for selected in [
            json!({"kind": "tenant", "session_id": "11000000-0000-4000-8000-000000000103"}),
            json!({"kind": "tenant", "principal": "synthetic-untrusted"}),
            json!({"kind": "session", "session_id": "11000000-0000-4000-8000-000000000103", "tenant_id": "B"}),
        ] {
            let (status, _, bytes) = raw(
                &server.origin,
                "POST",
                INSPECT,
                Some(&fixture.operator_token),
                Some(&admin_ctx),
                json!({"version": 1, "selector": selected}),
            )
            .await?;
            ensure!(
                status == 400
                    && serde_json::from_slice::<serde_json::Value>(&bytes)?
                        .get("head")
                        .is_none(),
                "nested selector authority was accepted"
            );
        }
        let tenant_io = &fixture.state.tenants[tenant(&fixture.state, "A")].io;
        let read_sem = Arc::clone(
            tenant_io
                .admit(store_io::Lane::Read, false)
                .unwrap()
                .semaphore(),
        );
        let available = u32::try_from(read_sem.available_permits())?;
        let held = Arc::clone(&read_sem).try_acquire_many_owned(available)?;
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(INSPECT)
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", fixture.operator_token),
            )
            .header("x-aiguard-context", &admin_ctx)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({"version": 1, "selector": selector(None)}))?,
            ))?;
        let response = tokio::time::timeout(
            Duration::from_secs(120),
            gateway_router(fixture.state.clone()).oneshot(request),
        )
        .await
        .context("read capacity watchdog is not a refusal")??;
        ensure!(
            response.status() == StatusCode::TOO_MANY_REQUESTS,
            "full read capacity admitted inspection: {}",
            response.status()
        );
        drop(response);
        drop(held);
        ensure!(
            snapshot(&fixture)? == before,
            "invalid/capacity refusal changed registry"
        );
        sdk.egress_inspect_policy(
            &admin_ctx,
            &EgressPolicyInspectionRequestV1::new(EgressPolicySelectorV1::Tenant)?,
        )
        .await?;
        let (_, _, bytes) = raw(
            &server.origin,
            "POST",
            INSPECT,
            Some(&fixture.operator_token),
            Some(&admin_ctx),
            json!({"version": 1, "selector": selector(None)}),
        )
        .await?;
        ensure!(
            serde_json::from_slice::<serde_json::Value>(&bytes)?["head"]
                == json!({"presence": "absent"}),
            "capacity release did not recover exact empty metadata"
        );
        Ok(())
    }
    .await;
    let close = server.close().await;
    let drain = fixture.drain().await;
    close?;
    drain?;
    outcome
}
