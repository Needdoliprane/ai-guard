use super::BrokerArgs;
use clap::Parser;

#[derive(Parser)]
struct BaselineCli {
    #[command(flatten)]
    _args: BrokerArgs,
}

#[test]
fn broker_policy_status_is_parsed_without_opening_an_operation() {
    let removed = BaselineCli::try_parse_from([
        "broker",
        "control-info",
        "--gateway",
        "http://127.0.0.1:1",
        "--token-file",
        "/synthetic/a1-unopened-runner-token",
    ]);
    assert!(
        removed.is_err(),
        "removed legacy control-info subcommand must be rejected"
    );

    let parsed = BaselineCli::try_parse_from([
        "broker",
        "policy",
        "status",
        "--operation-dir",
        "/synthetic/a1-unopened-operation",
    ]);
    assert!(
        parsed.is_ok(),
        "A1_CLI_POLICY_STATUS_MUST_PARSE error_kind={:?}",
        parsed.as_ref().err().map(|error| error.kind())
    );
}
