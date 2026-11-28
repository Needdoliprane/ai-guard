use super::{AuthorityReceiptV1, Connection, MAX_HISTORY, SuffixFailure, exact};
use crate::control::{ArmV1, HostClockMethodV1, HostClockSampleV1};

/// Check each recorded floor against its actual native sample, the preceding
/// Arm and the Review configuration at emission. This does not authenticate a
/// missing/older delivery or prove the originating channel and its reporter.
pub(super) fn verify_projected_samples(
    db: &Connection,
    genesis: &AuthorityReceiptV1,
) -> anyhow::Result<()> {
    let mut query = db.prepare(
        "WITH evidence AS (
           SELECT f.*, e.kind, json_extract(e.payload,'$.data') AS record,
                  CASE WHEN e.kind GLOB 'control.egress_flow.*'
                       THEN json_extract(e.payload,'$.data.key.context')
                       WHEN e.kind GLOB 'control.egress_channel.*'
                       THEN json_extract(e.payload,'$.data.context') END AS context,
                  CASE WHEN length(CAST(a.payload_json AS BLOB)) BETWEEN 1 AND 131072 THEN a.payload_json END AS arm,
                  json_extract(g.payload,'$.data') AS origin
           FROM egress_native_clock_floors f
           LEFT JOIN events e ON e.seq=f.event_seq AND e.seq>?1
           LEFT JOIN execution_arms a ON a.arm_id=f.arm_id AND a.worker_id=f.worker_id
                                     AND a.attempt_id=f.attempt_id AND a.event_seq<e.seq
           JOIN events g ON g.seq=?1 AND g.hash=?2
         )
         SELECT boot_id,method,continuous_ns,json_extract(record,'$.native_delivery.sample'),arm,
                COALESCE(json_extract(record,'$.route')='emission'
                  AND json_extract(record,'$.native_delivery.version')=1
                  AND json_extract(record,'$.native_delivery.arm_id')=arm_id
                  AND json_extract(context,'$.source.source_id')=source_id
                  AND source_id=json_extract(origin,'$.source_id')
                  AND json_extract(context,'$.source.tenant_id')=json_extract(origin,'$.tenant_id')
                  AND json_extract(context,'$.source.control_namespace_uuid')=json_extract(origin,'$.namespace')
                  AND json_extract(context,'$.source.selected_storage_profile_id')='local_posix_flock_v1'
                  AND json_extract(context,'$.source.feature_contract_version')=json_extract(origin,'$.feature_contract')
                  AND json_extract(context,'$.source.configuration_digest')=(
                      SELECT json_extract(r.payload,'$.data.record.control_config_public_digest') FROM events r
                      WHERE r.kind='control.review_authority.incarnation' AND r.seq<evidence.event_seq
                      ORDER BY r.seq DESC LIMIT 1)
                  AND json_extract(context,'$.broker.broker_id')=broker_id
                  AND json_extract(context,'$.broker.incarnation_id')=incarnation_id
                  AND CASE WHEN kind GLOB 'control.egress_flow.*' THEN
                         json_extract(context,'$.binding.worker_id')=worker_id
                         AND json_extract(context,'$.binding.attempt_id')=attempt_id
                      ELSE json_extract(context,'$.worker_id')=worker_id
                         AND json_extract(context,'$.attempt_id')=attempt_id
                         AND json_extract(context,'$.arm_id')=arm_id END, 0),
                arm_id,worker_id,attempt_id
         FROM evidence",
    )?;
    let mut rows = query.query(rusqlite::params![genesis.seq, genesis.hash])?;
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        count += 1;
        anyhow::ensure!(count <= MAX_HISTORY, SuffixFailure::IncompleteHistory);
        exact(row.get(5)?)?;
        let sample: HostClockSampleV1 = serde_json::from_str(row.get_ref(3)?.as_str()?)?;
        let arm: ArmV1 = serde_json::from_str(row.get_ref(4)?.as_str()?)?;
        arm.validate()?;
        let ns = sample.continuous_ns()?;
        let method = match sample.method {
            HostClockMethodV1::LinuxBoottimeV1 => "linux_boottime_v1",
            HostClockMethodV1::DarwinMachContinuousV1 => "darwin_mach_continuous_v1",
        };
        exact(
            sample.observed_utc.is_none()
                && sample.boot_id == row.get_ref(0)?.as_str()?
                && method == row.get_ref(1)?.as_str()?
                && ns.to_string() == row.get_ref(2)?.as_str()?
                && arm.operation_id == row.get_ref(6)?.as_str()?
                && arm.worker_id == row.get_ref(7)?.as_str()?
                && arm.attempt_id == row.get_ref(8)?.as_str()?
                && arm.clock.boot_id == sample.boot_id
                && arm.clock.method == sample.method
                && arm.clock.continuous_ns()? <= ns
                && ns < arm.deadline_ns_decimal.parse::<u128>()?,
        )?;
    }
    Ok(())
}
