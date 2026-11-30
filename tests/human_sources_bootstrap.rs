//! Process-level argument checks for the removed adoption route.
use std::{fs, process::Command};

#[test]
fn legacy_owned_activation_option_is_rejected_before_file_access() {
    let directory = tempfile::tempdir().unwrap();
    for command in [
        &["gateway"][..],
        &["human-sources", "broker-identity", "status"][..],
    ] {
        let binary = || {
            let mut process = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
            process
                .env_clear()
                .current_dir(directory.path())
                .args(command);
            process
        };
        let help = binary().arg("--help").output().unwrap();
        assert!(help.status.success());
        let help = String::from_utf8(help.stdout).unwrap();
        assert!(help.contains("--human-sources-manifest"));
        assert!(!help.contains("--human-credentials-envelope"));
        assert!(!help.contains("--human-sources-activation"));

        let refused = binary()
            .args(["--human-sources-activation", "activation.json"])
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{diagnostic}");
        assert!(refused.stdout.is_empty());
        assert!(diagnostic.contains("unexpected argument"), "{diagnostic}");
        assert!(
            diagnostic.contains("--human-sources-activation"),
            "{diagnostic}"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);

        let envelope_refused = binary()
            .args(["--human-credentials-envelope", "technical-credentials.json"])
            .output()
            .unwrap();
        assert!(
            !envelope_refused.status.success(),
            "removed --human-credentials-envelope must fail closed"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }
}
