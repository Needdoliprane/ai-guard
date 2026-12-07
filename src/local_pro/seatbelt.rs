//! macOS Apple Sandbox (Seatbelt / SBPL) confinement profile generator and preflight verifier
//! for `Hector Local Pro` (`MacosSeatbelt`).
//!
//! Security properties:
//! - Starts from `(version 1)` and `(deny default)`.
//! - Denies all inbound network (`(deny network-inbound)`, `(deny network-bind)`).
//! - Denies all outbound network EXCEPT:
//!   (a) the explicitly configured local loopback inference port (`localhost:<port>`), and
//!   (b) the pinned local mTLS relay Unix socket or loopback port for Hector / AIFM (never wildcard `*:<port>`!).
//! - Restricts filesystem writes strictly to the canonicalized `workspace_root`, `private_temp_dir`, and `/dev/null`.
//! - Places explicit `(deny file-read* ...)` and `(deny file-write* ...)` rules LAST (last match wins in SBPL)
//!   to block `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/Library/Keychains`, `~/.kube`, `~/.docker`, `~/.claude`, `~/.codex`,
//!   `.env*` files anywhere (even inside the workspace), and the mTLS `client_key_path`.

use crate::local_pro::{
    config::{LocalProBackendV1, ValidatedLocalProConfig, normalize_no_traversal},
    confinement::BackendAvailabilityV1,
};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

/// Auditable macOS Seatbelt SBPL confinement profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatbeltProfileV1 {
    pub sandbox_exec_path: String,
    pub sbpl: String,
    pub sbpl_sha256: String,
    pub allowed_outbound_rules: Vec<String>,
    pub writable_paths: Vec<String>,
    pub denied_sensitive_paths: Vec<String>,
}

/// Sensitive path regexes denied across the entire filesystem (last-match-wins in SBPL).
/// Case-insensitive POSIX ERE classes are used because macOS APFS is case-insensitive by
/// default while Seatbelt `regex` matching is case-sensitive.
const SENSITIVE_PATH_REGEXES: &[&str] = &[
    r"/\.[sS][sS][hH]($|/)",
    r"/\.[aA][wW][sS]($|/)",
    r"/\.[gG][nN][uU][pP][gG]($|/)",
    r"/[lL][iI][bB][rR][aA][rR][yY]/[kK][eE][yY][cC][hH][aA][iI][nN][sS]($|/)",
    r"/\.[kK][uU][bB][eE]($|/)",
    r"/\.[dD][oO][cC][kK][eE][rR]($|/)",
    r"/\.[cC][oO][nN][fF][iI][gG]/[gG][cC][lL][oO][uU][dD]($|/)",
    r"/\.[aA][zZ][uU][rR][eE]($|/)",
    r"/\.[cC][lL][aA][uU][dD][eE]($|/)",
    r"/\.[cC][oO][dD][eE][xX]($|/)",
    r"/\.[nN][eE][tT][rR][cC]$",
    r"/\.[nN][pP][mM][rR][cC]$",
    r"/\.[pP][yY][pP][iI][rR][cC]$",
    r"/\.[gG][iI][tT]-[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]$",
    r"/\.[eE][nN][vV]($|/|\.|[rR][cC]$|[-a-zA-Z0-9_])",
    r"\.[eE][nN][vV]$",
    r"/[iI][dD]_[rR][sS][aA]($|\.)",
    r"/[iI][dD]_[eE][dD]25519($|\.)",
];

/// Sensitive home-relative paths explicitly denied by literal subpath when `$HOME` is known.
const SENSITIVE_HOME_SUBPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    "Library/Keychains",
    ".kube",
    ".docker",
    ".config/gcloud",
    ".azure",
    ".claude",
    ".codex",
    ".netrc",
    ".npmrc",
    ".pypirc",
];

/// Generate a strict, deterministic, auditable macOS Seatbelt SBPL profile.
pub fn generate_seatbelt_profile(validated: &ValidatedLocalProConfig) -> Result<SeatbeltProfileV1> {
    let workspace = ensure_sbpl_safe_path(&validated.workspace_root)?;
    let temp_dir = ensure_sbpl_safe_path(&validated.private_temp_dir)?;
    let client_key = ensure_sbpl_safe_path(&validated.client_key_path)?;

    // Channel (b): exact local loopback inference port
    let inference_port = validated.local_inference_endpoint.port;
    let inference_rule =
        format!(r#"(allow network-outbound (remote tcp "localhost:{inference_port}"))"#);

    // Channel (a): pinned Hector / AIFM mTLS channel via local relay socket, local relay port,
    // or direct loopback (in local integration testing). Wildcard `*:<port>` is strictly forbidden.
    let hector_rule = if let Some(sock) = &validated.local_relay_socket {
        let sock_str = ensure_sbpl_safe_path(sock)?;
        format!(r#"(allow network-outbound (remote unix-socket (path-literal "{sock_str}")))"#)
    } else if let Some(relay_port) = validated.config.hector_channel.local_relay_port {
        format!(r#"(allow network-outbound (remote tcp "localhost:{relay_port}"))"#)
    } else if validated.hector_endpoint.is_loopback {
        let hector_port = validated.hector_endpoint.port;
        format!(r#"(allow network-outbound (remote tcp "localhost:{hector_port}"))"#)
    } else {
        bail!(
            "refused fail-closed: macos_seatbelt cannot allow wildcard remote TCP for non-loopback Hector endpoint; configure hector_channel.local_relay_socket or local_relay_port"
        );
    };

    let mut allowed_outbound_rules = vec![inference_rule.clone()];
    if hector_rule != inference_rule {
        allowed_outbound_rules.push(hector_rule.clone());
    }

    let writable_paths = vec![workspace.clone(), temp_dir.clone(), "/dev/null".to_owned()];

    let mut denied_sensitive_paths: Vec<String> = SENSITIVE_PATH_REGEXES
        .iter()
        .map(|r| (*r).to_owned())
        .collect();

    let mut explicit_home_denies = Vec::new();
    if let Some(home_os) = std::env::var_os("HOME")
        && let Ok(norm_home) = normalize_no_traversal(&PathBuf::from(home_os))
    {
        for rel in SENSITIVE_HOME_SUBPATHS {
            let candidate = norm_home.join(rel);
            if let Ok(safe) = ensure_sbpl_safe_path(&candidate) {
                denied_sensitive_paths.push(safe.clone());
                explicit_home_denies.push(safe);
            }
        }
    }
    denied_sensitive_paths.push(client_key.clone());

    let mut lines = Vec::new();
    lines.push("(version 1)".to_owned());
    lines.push(";; Hector Local Pro (AIFM-032 / HCT-098..100) strict Seatbelt profile".to_owned());
    lines.push(
        ";; Invariant: allow_external=false, zero inbound network, zero host secrets".to_owned(),
    );
    lines.push("(deny default)".to_owned());
    lines.push("(allow process-exec)".to_owned());
    lines.push("(allow process-fork)".to_owned());
    lines.push("(allow signal (target self))".to_owned());
    lines.push("(allow sysctl-read)".to_owned());
    lines.push(
        r#"(allow mach-lookup (global-name "com.apple.system.logger") (global-name "com.apple.bsd.dirhelper"))"#
            .to_owned(),
    );

    // Minimal read-only OS runtime + authorized workspace & private temp dir.
    // Never grant `(subpath "/dev")` (which would expose `/dev/ttys*` terminals) or
    // broad `/private/var/db` (only timezone & dyld shared cache subpaths are needed).
    lines.push("(allow file-read-metadata)".to_owned());
    lines.push(format!(
        r#"(allow file-read* (literal "/") (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System") (subpath "/Library/Preferences") (subpath "/private/var/db/timezone") (subpath "/private/var/db/dyld") (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/dtracehelper") (subpath "{workspace}") (subpath "{temp_dir}"))"#
    ));

    // Writes strictly restricted to authorized workspace, private temp dir, and /dev/null
    lines.push(format!(
        r#"(allow file-write* (subpath "{workspace}") (subpath "{temp_dir}") (literal "/dev/null"))"#
    ));

    // Network confinement: deny all inbound & bind; allow ONLY the two authorized outbound rules
    lines.push("(deny network-inbound)".to_owned());
    lines.push("(deny network-bind)".to_owned());
    for rule in &allowed_outbound_rules {
        lines.push(rule.clone());
    }

    // Explicit sensitive-path denies placed LAST (last matching rule wins in SBPL)
    lines.push(format!(r#"(deny file-read* (literal "{client_key}"))"#));
    lines.push(format!(r#"(deny file-write* (literal "{client_key}"))"#));
    for home_sensitive in &explicit_home_denies {
        lines.push(format!(r#"(deny file-read* (subpath "{home_sensitive}"))"#));
        lines.push(format!(
            r#"(deny file-write* (subpath "{home_sensitive}"))"#
        ));
    }
    for regex in SENSITIVE_PATH_REGEXES {
        lines.push(format!(r#"(deny file-read* (regex #"{regex}"))"#));
        lines.push(format!(r#"(deny file-write* (regex #"{regex}"))"#));
    }

    let sbpl = format!("{}\n", lines.join("\n"));
    let sbpl_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(sbpl.as_bytes())));

    Ok(SeatbeltProfileV1 {
        sandbox_exec_path: SANDBOX_EXEC_PATH.to_owned(),
        sbpl,
        sbpl_sha256,
        allowed_outbound_rules,
        writable_paths,
        denied_sensitive_paths,
    })
}

fn ensure_sbpl_safe_path(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Seatbelt path must be valid UTF-8"))?;
    ensure!(
        path.is_absolute()
            && !s.is_empty()
            && !s.chars().any(char::is_control)
            && !s.contains('"')
            && !s.contains('\\')
            && !s.contains('(')
            && !s.contains(')'),
        "path contains characters unsafe for SBPL profile rendering: {s}"
    );
    Ok(s.to_owned())
}

/// Preflight check for macOS Seatbelt (`sandbox-exec`) availability (fail-closed).
pub fn check_seatbelt_availability() -> BackendAvailabilityV1 {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let path = Path::new(SANDBOX_EXEC_PATH);
        match std::fs::symlink_metadata(path) {
            Ok(meta)
                if meta.is_file()
                    && !meta.file_type().is_symlink()
                    && (meta.mode() & 0o111) != 0 =>
            {
                BackendAvailabilityV1 {
                    backend: LocalProBackendV1::MacosSeatbelt,
                    available: true,
                    program_path: Some(SANDBOX_EXEC_PATH.to_owned()),
                    detail: "macOS Seatbelt (/usr/bin/sandbox-exec) verified executable".to_owned(),
                }
            }
            Ok(_) => BackendAvailabilityV1 {
                backend: LocalProBackendV1::MacosSeatbelt,
                available: false,
                program_path: Some(SANDBOX_EXEC_PATH.to_owned()),
                detail: "/usr/bin/sandbox-exec is not a regular executable file".to_owned(),
            },
            Err(err) => BackendAvailabilityV1 {
                backend: LocalProBackendV1::MacosSeatbelt,
                available: false,
                program_path: Some(SANDBOX_EXEC_PATH.to_owned()),
                detail: format!("/usr/bin/sandbox-exec unavailable: {err}"),
            },
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        BackendAvailabilityV1 {
            backend: LocalProBackendV1::MacosSeatbelt,
            available: false,
            program_path: None,
            detail: "macos_seatbelt backend is only available on macOS hosts".to_owned(),
        }
    }
}
