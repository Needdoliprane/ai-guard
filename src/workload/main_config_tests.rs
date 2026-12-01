use super::*;

#[test]
fn workload_policy_file_is_removed_from_v1_gateway_cli() {
    assert!(
        Cli::try_parse_from([
            "agentsandbox",
            "gateway",
            "--workload-audit-file",
            "workload.json"
        ])
        .is_err()
    );
}
