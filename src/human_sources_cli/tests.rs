use super::*;
use clap::{CommandFactory, Parser};

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    sources: HumanSourcesArgs,
}

#[test]
fn v1_omits_legacy_human_source_adoption_and_review_binding_subcommands() {
    let removed = [
        "prepare",
        "resume-prepare",
        "apply",
        "resume",
        "check",
        "upgrade-egress",
        "human-rights",
        "provision-review-binding",
    ];
    let help = Cli::command().render_long_help().to_string();
    let lists = |name: &str| {
        help.lines()
            .any(|line| line.split_whitespace().next() == Some(name))
    };
    for command in removed {
        let Err(error) = Cli::try_parse_from(["agentsandbox", command]) else {
            panic!("obsolete subcommand accepted: {command}");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
        assert!(!lists(command), "obsolete subcommand in help: {command}");
    }
    #[cfg(unix)]
    {
        assert!(lists("initialize-native"));
        assert!(!lists("initialize-local-volume"));
        assert!(Cli::try_parse_from(["agentsandbox", "initialize-local-volume"]).is_ok());
    }
    assert!(lists("broker-identity"));
}

#[test]
fn broker_identity_accepts_explicit_owned_source_options_without_envelope() {
    let parsed = Cli::try_parse_from([
        "agentsandbox",
        "broker-identity",
        "status",
        "--tenant-id",
        "tenant-a",
        "--broker-id",
        "22ccb16d-39a4-4d38-a2fc-3dc23c7370ed",
        "--human-sources-manifest",
        "manifest.json",
        "--tenants-file",
        "tenants.json",
        "--human-control-config-revision",
        "1",
        "--confirm-control-stopped",
    ])
    .expect("explicit broker identity options must parse without an envelope");
    assert!(matches!(
        parsed.sources.command,
        HumanSourcesCommand::BrokerIdentity(_)
    ));
}

#[tokio::test]
async fn broker_identity_explicitly_refuses_removed_human_credentials_envelope() {
    let parsed = Cli::try_parse_from([
        "agentsandbox",
        "broker-identity",
        "status",
        "--tenant-id",
        "tenant-a",
        "--broker-id",
        "22ccb16d-39a4-4d38-a2fc-3dc23c7370ed",
        "--human-sources-manifest",
        "manifest.json",
        "--human-credentials-envelope",
        "credentials.json",
        "--tenants-file",
        "tenants.json",
        "--human-control-config-revision",
        "1",
        "--confirm-control-stopped",
    ])
    .expect("removed envelope flag remains parseable so it fails closed explicitly");
    let error = run(parsed.sources).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("technical_credentials_envelope_removed"),
        "unexpected error: {error}"
    );
}
