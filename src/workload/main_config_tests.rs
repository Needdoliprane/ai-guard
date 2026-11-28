use super::*;

#[test]
fn workload_policy_file_is_local() {
    assert!(
        Cli::try_parse_from([
            "agentsandbox",
            "gateway",
            "--workload-audit-file",
            "workload.json"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "agentsandbox",
            "gateway",
            "--workload-audit-file",
            "workload.json",
            "--tenants-file",
            "tenants.json"
        ])
        .is_err()
    );
}
