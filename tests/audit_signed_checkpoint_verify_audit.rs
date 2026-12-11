//! `agentsandbox verify-audit` and the signed audit checkpoints, through the
//! real binaries: a native owned gateway child on loopback, the operator
//! command, and `ai-guard-audit-checkpoint` for the key, the records and the
//! anchor.
//!
//! Without the checkpoint options the command prints the gateway answer and
//! nothing else. With them it also prints the signed verdict, and a refusal or
//! an unreadable anchor makes it fail.

#![cfg(unix)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    ffi::{OsStr, OsString},
    io::{BufRead, BufReader},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

const TENANT: &str = "local";

fn private_dir(path: &Path) -> PathBuf {
    std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    path.to_owned()
}

/// One local native owned installation: the Store15 database, the private
/// registry/manifest, the initial operator credential, the signing area and
/// the directory of the anchor holder.
struct Site {
    _root: tempfile::TempDir,
    database: PathBuf,
    tenants_file: PathBuf,
    manifest: PathBuf,
    revision: u64,
    credential_file: PathBuf,
    key_dir: PathBuf,
    log_dir: PathBuf,
    holder: PathBuf,
}

impl Site {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap();
        let installation_dir = root.path().join("installation");
        let initialized = agentsandbox()
            .args([
                "human-sources",
                "initialize-native",
                "--tenant-id",
                TENANT,
                "--initial-operator-name",
                "Fixture Operator",
                "--initial-operator-organization",
                "fixture",
                "--output-dir",
            ])
            .arg(&installation_dir)
            .output()
            .unwrap();
        assert!(
            initialized.status.success(),
            "native initialization failed: {}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        let document: Value = serde_json::from_slice(&initialized.stdout).unwrap();
        let signing = private_dir(&root.path().join("signing"));
        Self {
            database: installation_dir.join("events.sqlite"),
            tenants_file: PathBuf::from(document["tenants_file"].as_str().unwrap()),
            manifest: PathBuf::from(document["human_sources_manifest"].as_str().unwrap()),
            revision: document["human_control_config_revision"].as_u64().unwrap(),
            credential_file: PathBuf::from(
                document["initial_operator"]["credential_file"]
                    .as_str()
                    .unwrap(),
            ),
            key_dir: signing.join("key-1"),
            log_dir: signing.join("checkpoints"),
            holder: private_dir(&root.path().join("holder")),
            _root: root,
        }
    }
}

/// Arguments of mixed kinds (words and paths) as one argument vector.
fn arguments(parts: &[&dyn AsRef<OsStr>]) -> Vec<OsString> {
    parts.iter().map(|part| part.as_ref().to_owned()).collect()
}

fn agentsandbox() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    command
}

struct Gateway {
    child: Child,
    url: String,
    stopped: bool,
    _policy_dir: tempfile::TempDir,
}

impl Gateway {
    fn stop(mut self) {
        if let Ok(pid) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: this test still owns the live, unreaped gateway child PID.
            if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    if let Ok(Some(_)) = self.child.try_wait() {
                        self.stopped = true;
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.stopped = true;
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn start_gateway(site: &Site) -> Gateway {
    let mut command = agentsandbox();
    command
        .args([
            "gateway",
            "--human-source-mode",
            "owned_sources",
            "--jev-backend",
            "rust-rules",
        ])
        .arg("--tenants-file")
        .arg(&site.tenants_file)
        .arg("--human-sources-manifest")
        .arg(&site.manifest)
        .arg("--human-control-config-revision")
        .arg(site.revision.to_string());
    start_gateway_command(command)
}

fn start_gateway_command(mut command: Command) -> Gateway {
    let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
    let policy_dir = tempfile::Builder::new()
        .prefix("aig-ckpt-policy-")
        .tempdir_in(base)
        .expect("create private policy tempdir");
    std::fs::set_permissions(policy_dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("set private permissions on policy tempdir");
    let policy = policy_dir.path().join("default-policy.json");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/default.json"),
        &policy,
    )
    .expect("copy default policy into local tempdir");
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600))
        .expect("set private permissions on local policy");
    let child = command
        .args(["--listen", "127.0.0.1:0"])
        .arg("--policy")
        .arg(&policy)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the gateway");
    // Own the child before any startup assertion: a timeout or malformed
    // announcement must still kill and reap this test's gateway.
    let mut gateway = Gateway {
        child,
        url: String::new(),
        stopped: false,
        _policy_dir: policy_dir,
    };
    // The startup NDJSON line on stdout announces the bound address; the rest
    // is drained so that the child never blocks on a full pipe.
    let stdout = BufReader::new(gateway.child.stdout.take().unwrap());
    let (announce, announced) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            let _ = announce.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let address = loop {
        let line = announced
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("the gateway announces its address");
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line)
            && v.get("message").and_then(|m| m.as_str()) == Some("service.started")
            && let Some(address) = v.get("listen").and_then(|l| l.as_str())
        {
            break address
                .parse::<SocketAddr>()
                .expect("a gateway socket address");
        }
        if let Some(address) = line
            .strip_prefix("Gateway ")
            .and_then(|rest| rest.split_whitespace().next())
        {
            break address
                .parse::<SocketAddr>()
                .expect("a gateway socket address");
        }
    };
    assert!(
        address.ip().is_loopback(),
        "the gateway must bind to loopback"
    );
    let url = format!("http://{address}");
    let healthy = (0..100).any(|_| {
        let probe = agentsandbox()
            .args(["healthcheck", "--url", &format!("{url}/healthz")])
            .output()
            .unwrap();
        probe.status.success() || {
            std::thread::sleep(Duration::from_millis(100));
            false
        }
    });
    assert!(healthy, "the gateway did not become healthy");
    gateway.url = url;
    gateway
}

fn verify_audit<I, S>(site: &Site, gateway: &Gateway, extra: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    verify_audit_command(&site.credential_file, gateway)
        .args(extra)
        .output()
        .unwrap()
}

fn verify_audit_command(credential_file: &Path, gateway: &Gateway) -> Command {
    let mut command = agentsandbox();
    command
        .arg("verify-audit")
        .arg("--credential-file")
        .arg(credential_file)
        .arg("--gateway")
        .arg(&gateway.url);
    command
}

/// The JSON documents printed on standard output, in order.
fn documents(output: &Output) -> Vec<Value> {
    serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<Value>()
        .map(|document| document.expect("standard output holds JSON documents only"))
        .collect()
}

fn checkpoint<I, S>(arguments: I) -> Value
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = Command::new(env!("CARGO_BIN_EXE_ai-guard-audit-checkpoint"))
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{document}");
    document
}

fn create(site: &Site, new_log: bool) -> Value {
    let mut command = arguments(&[
        &"create",
        &"--tenant-id",
        &TENANT,
        &"--data",
        &site.database,
        &"--key-dir",
        &site.key_dir,
        &"--checkpoint-dir",
        &site.log_dir,
    ]);
    if new_log {
        command.push("--new-log".into());
    }
    checkpoint(command)
}

fn chain_digest(seq: i64, received_at: &str, previous: &str, payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agentsandbox:audit:v1\0");
    hasher.update(seq.to_be_bytes());
    for part in [received_at, previous, payload] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

/// Rewrite the last Store15 audited event coherently, as an actor with write
/// access to the stopped database would: a payload field changes with exact
/// same byte length and the public chain digest is recomputed, so the unkeyed
/// reader still finds an intact chain and quota.
fn rewrite_last_note(database: &Path) {
    let db = rusqlite::Connection::open(database).unwrap();
    let (seq, received_at, previous, payload): (i64, String, String, String) = db
        .query_row(
            "SELECT seq,received_at,prev_hash,payload FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    let parsed: Value = serde_json::from_str(&payload).unwrap();
    let original_request_id = parsed["data"]["request_id"]
        .as_str()
        .expect("last Store15 audit event carries data.request_id");
    let replacement = uuid::Uuid::new_v4().to_string();
    assert_eq!(replacement.len(), original_request_id.len());
    assert_ne!(replacement, original_request_id);
    let from = format!("\"request_id\":\"{original_request_id}\"");
    let to = format!("\"request_id\":\"{replacement}\"");
    assert!(payload.contains(&from));
    let rewritten = payload.replacen(&from, &to, 1);
    assert_eq!(rewritten.len(), payload.len());
    let hash = chain_digest(seq, &received_at, &previous, &rewritten);
    db.execute(
        "UPDATE events SET payload=?1,hash=?2 WHERE seq=?3",
        rusqlite::params![rewritten, hash, seq],
    )
    .unwrap();
}

#[test]
fn verify_audit_renders_the_signed_verdict_only_when_asked() {
    let site = Site::new();
    let gateway = start_gateway(&site);

    // Without the checkpoint options: the gateway answer, pretty-printed, and
    // nothing else, exactly as before.
    let plain = verify_audit(&site, &gateway, [] as [&OsStr; 0]);
    assert!(plain.status.success(), "{plain:?}");
    let answers = documents(&plain);
    assert_eq!(answers.len(), 1, "{plain:?}");
    assert_eq!(answers[0]["valid"], true);
    let rendered = String::from_utf8(plain.stdout.clone()).unwrap();
    assert!(
        rendered.ends_with('\n') && rendered.trim_end().contains('\n'),
        "expected multi-line pretty JSON ending with newline: {rendered:?}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&rendered).unwrap(),
        answers[0]
    );
    assert!(answers[0].get("verdict").is_none(), "{answers:?}");
    assert!(answers[0].get("code").is_none(), "{answers:?}");
    assert!(plain.stderr.is_empty(), "{plain:?}");

    // The operator signs a first checkpoint while the gateway runs, and the
    // anchor holder approves the key by its fingerprint.
    let key = checkpoint(arguments(&[&"key", &"init", &"--key-dir", &site.key_dir]));
    let public_key = site.holder.join("key-1.public-key.json");
    checkpoint(arguments(&[
        &"key",
        &"show",
        &"--key-dir",
        &site.key_dir,
        &"--out",
        &public_key,
    ]));
    let first = create(&site, true);
    let anchor = site.holder.join("anchor-1.json");
    checkpoint(arguments(&[
        &"anchor",
        &"init",
        &"--tenant-id",
        &TENANT,
        &"--expect-key-id",
        &key["key_id"].as_str().unwrap(),
        &"--namespace-uuid",
        &first["namespace_uuid"].as_str().unwrap(),
        &"--public-key",
        &public_key,
        &"--out",
        &anchor,
    ]));
    let signed = |anchor: &Path| {
        arguments(&[
            &"--checkpoint-dir",
            &site.log_dir,
            &"--anchor",
            &anchor,
            &"--data",
            &site.database,
        ])
    };

    // With them: the same first document, then the signed verdict.
    let verified = verify_audit(&site, &gateway, signed(&anchor));
    assert!(verified.status.success(), "{verified:?}");
    let both = documents(&verified);
    assert_eq!(both.len(), 2, "{verified:?}");
    assert_eq!(both[0]["valid"], true);
    let stdout = String::from_utf8(verified.stdout.clone()).unwrap();
    assert!(stdout.contains("\n}\n{"), "{verified:?}");
    assert!(both[0].get("verdict").is_none() && both[0].get("code").is_none());
    assert_eq!(
        both[1]["format"],
        "ai-guard.audit.checkpoint-verification.v1"
    );
    assert_eq!(both[1]["verdict"], "verified");
    assert_eq!(both[1]["database"]["compared"], true);
    assert_eq!(both[1]["verified_through_log_index"], 1);

    // One option without the other is a usage error, before any request.
    let partial = verify_audit(
        &site,
        &gateway,
        arguments(&[&"--checkpoint-dir", &site.log_dir]),
    );
    assert!(!partial.status.success());
    assert!(partial.stdout.is_empty(), "{partial:?}");

    // An anchor that is not there: the gateway answer, then a structured
    // error, and a failing status.
    let missing = verify_audit(&site, &gateway, signed(&site.holder.join("no-anchor.json")));
    assert!(!missing.status.success(), "{missing:?}");
    let both = documents(&missing);
    assert_eq!(both.len(), 2, "{missing:?}");
    assert_eq!(both[0]["valid"], true);
    assert_eq!(both[1]["errors"][0]["code"], "anchor_unavailable");

    // Append one more real audited Store15 event through the live gateway,
    // stop cleanly, sign the 2nd checkpoint, then rewrite that last event
    // coherently in the stopped database.
    let appended = verify_audit(&site, &gateway, [] as [&OsStr; 0]);
    assert!(appended.status.success(), "{appended:?}");
    gateway.stop();
    assert_eq!(create(&site, false)["log_index"], 2);
    rewrite_last_note(&site.database);

    // The restarted gateway finds its unkeyed chain intact, and the plain
    // command still succeeds: this is what the signed verdict is for.
    let gateway = start_gateway(&site);
    let plain = verify_audit(&site, &gateway, [] as [&OsStr; 0]);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(documents(&plain)[0]["valid"], true);

    let refused = verify_audit(&site, &gateway, signed(&anchor));
    assert!(!refused.status.success(), "{refused:?}");
    let both = documents(&refused);
    assert_eq!(both.len(), 2, "{refused:?}");
    assert_eq!(both[0]["valid"], true);
    assert_eq!(both[1]["verdict"], "refused");
    assert_eq!(both[1]["errors"][0]["code"], "database_diverged");
    assert_eq!(both[1]["errors"][0]["detail"]["signed_at_log_index"], 2);
}
