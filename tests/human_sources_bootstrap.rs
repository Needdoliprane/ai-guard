//! Process-level checks for the retained gateway activation arguments.
use std::{fs, process::Command};

#[test]
fn activation_contradictory_cli_options_refuse_before_sqlite_or_file_creation() {
    let directory = tempfile::tempdir().unwrap();
    for flag in [
        "--human-source-mode",
        "--tenants-file",
        "--max-events",
        "--data",
        "--runner-token-file",
        "--audit-capacity-file",
    ] {
        let value = if flag == "--human-source-mode" {
            "owned_sources"
        } else if flag == "--max-events" {
            "100000"
        } else {
            "unused"
        };
        let output = Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
            .env_clear()
            .current_dir(directory.path())
            .args([
                "gateway",
                "--human-sources-activation",
                "activation.json",
                flag,
                value,
            ])
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{diagnostic}");
        assert!(output.stdout.is_empty());
        assert!(
            diagnostic.contains("cannot be used with")
                && diagnostic.contains("--human-sources-activation")
                && diagnostic.contains(flag),
            "unexpected refusal for {flag}: {diagnostic}"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }
}
