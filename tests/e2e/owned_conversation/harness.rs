//! Runs the native Full3 Docker and Chromium fixture in a fresh private installation.
use serde_json::{Value, json};
use std::os::unix::fs::MetadataExt;
use std::{
    env, fs,
    io::{BufRead, BufReader, Error, Read, Write},
    net::TcpListener,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const TITLE: &str = "Atelier de conversation";
const ORG: &str = "atelier";
const TENANT: &str = "atelier-natif";
const CAPS: &str = "read-metadata,read-content,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,read-memberships,read-configuration,launch-session,send-session-message,stop-session,settle-execution,export";
fn value(v: &Value, pointer: &str) -> Result<String> {
    v.pointer(pointer)
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| Error::other(format!("missing field {pointer}")).into())
}
fn checked(out: Output, phase: &str) -> Result<Vec<u8>> {
    if !out.status.success() {
        return Err(Error::other(format!("{phase} failed ({})", out.status)).into());
    }
    Ok(out.stdout)
}
fn run(cmd: &mut Command, phase: &str) -> Result<Vec<u8>> {
    checked(cmd.output()?, phase)
}
fn uuid() -> Result<String> {
    Ok(
        String::from_utf8(run(&mut Command::new("/usr/bin/uuidgen"), "uuid")?)?
            .trim()
            .to_lowercase(),
    )
}
fn write_new(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn publish(path: &str, v: Value) -> Result<()> {
    let tmp = format!("{path}.pending");
    write_new(&tmp, &serde_json::to_vec(&v)?)?;
    fs::rename(tmp, path)?;
    Ok(())
}
fn read_json(path: impl AsRef<Path>) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn port(key: &str) -> Result<String> {
    let candidate = env::var(key)
        .unwrap_or_else(|_| "127.0.0.1:0".to_owned())
        .parse::<std::net::SocketAddr>()?;
    if !candidate.ip().is_loopback() {
        return Err("only loopback addresses can be selected".into());
    }
    Ok(TcpListener::bind(candidate)?.local_addr()?.to_string())
}
struct Control {
    cli: String,
    base: String,
    tmp: String,
}
impl Control {
    fn path(&self, name: &str) -> String {
        format!("{}/{name}", self.base)
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.cli);
        c.args(args)
            .current_dir(&self.base)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("TMPDIR", &self.tmp)
            .env("HOME", &self.base)
            .stdin(Stdio::null());
        c
    }
    fn json(&self, args: &[&str], phase: &str) -> Result<Value> {
        Ok(serde_json::from_slice(&run(&mut self.cmd(args), phase)?)?)
    }
    fn service(&self, args: &[&str]) -> Result<Service> {
        let inspect = args.starts_with(&["broker", "serve"]);
        let diagnostics = if inspect {
            Some(
                fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(self.path("import-diagnostics.jsonl"))?,
            )
        } else {
            None
        };
        let mut child = self
            .cmd(args)
            .stdout(Stdio::null())
            .stderr(if inspect {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .spawn()?;
        if let (Some(mut records), Some(stderr)) = (diagnostics, child.stderr.take()) {
            thread::spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut truncated = false;
                loop {
                    let mut line = Vec::new();
                    match (&mut reader).take(2048).read_until(b'\n', &mut line) {
                        Ok(0) | Err(_) => break,
                        _ => {}
                    }
                    if line.last() != Some(&b'\n') {
                        truncated = true;
                        continue;
                    }
                    if std::mem::take(&mut truncated) {
                        continue;
                    }
                    let Some(payload) = line.strip_prefix(b"broker import verification failure: ")
                    else {
                        continue;
                    };
                    let Ok(marker) = serde_json::from_slice::<Value>(payload) else {
                        continue;
                    };
                    let stage = marker["stage"]
                        .as_str()
                        .filter(|s| {
                            matches!(
                                *s,
                                "claim_exchange"
                                    | "generation_before_prepare"
                                    | "prepare"
                                    | "unknown"
                            )
                        })
                        .unwrap_or("unknown");
                    let reason = marker["enforcer_reason"].as_str().filter(|s| {
                        s.len() <= 48 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    });
                    let _ = writeln!(
                        records,
                        "{}",
                        json!({"stage":stage,"enforcer_reason":reason,"runtime_effect":"unknown"})
                    );
                }
            });
        }
        Ok(Service(Some(child)))
    }
}
struct Service(Option<Child>);
impl Service {
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            if matches!(c.try_wait(), Ok(None)) {
                let _ = Command::new("/bin/kill")
                    .args(["-TERM", &c.id().to_string()])
                    .status();
                let end = Instant::now() + Duration::from_secs(12);
                while matches!(c.try_wait(), Ok(None)) && Instant::now() < end {
                    thread::sleep(Duration::from_millis(100));
                }
                if matches!(c.try_wait(), Ok(None)) {
                    let _ = c.kill();
                }
            }
            let _ = c.wait();
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.stop();
    }
}
fn http(origin: &str, path: &str, credential: &str, context: Option<&str>) -> Result<Value> {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_clear()
        .args([
            "--disable",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "90",
            "--header",
            "@-",
        ])
        .arg(format!("{origin}{path}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    {
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| Error::other("curl stdin"))?;
        let bearer = fs::read_to_string(credential)?;
        writeln!(input, "Authorization: Bearer {}", bearer.trim())?;
        if let Some(ctx) = context {
            writeln!(input, "x-aiguard-context: {ctx}")?;
        }
    }
    Ok(serde_json::from_slice(&checked(
        child.wait_with_output()?,
        "scoped HTTP request",
    )?)?)
}
fn await_identity(origin: &str, credential: &str) -> Result<Value> {
    let end = Instant::now() + Duration::from_secs(180);
    loop {
        if let Ok(v) = http(origin, "/api/v1/human/identity", credential, None) {
            return Ok(v);
        }
        if Instant::now() >= end {
            return Err(Error::other("gateway did not admit its initial operator").into());
        }
        thread::sleep(Duration::from_millis(350));
    }
}
fn admin_context(id: &Value) -> Result<String> {
    let ctx = id["contexts"]
        .as_array()
        .and_then(|v| v.iter().find(|c| c["mode"] == "administration"))
        .ok_or_else(|| Error::other("no administration context"))?;
    value(ctx, "/id")
}
// Inspect only this campaign namespace and the application worker, not import/export helpers.
fn observe_docker(
    docker: &str,
    endpoint: &str,
    namespace: &str,
    session: &str,
) -> Result<Option<Value>> {
    let name = format!("name=aig-{}-", namespace.replace('-', ""));
    let found = String::from_utf8(run(
        Command::new(docker).args([
            "--host",
            endpoint,
            "ps",
            "--no-trunc",
            "--filter",
            &name,
            "--filter",
            "label=agentsandbox.purpose=run",
            "--filter",
            &format!("label=agentsandbox.session={session}"),
            "--format",
            "{{.ID}}",
        ]),
        "list running session worker",
    )?)?;
    let ids: Vec<_> = found.lines().filter(|s| !s.is_empty()).collect();
    if ids.is_empty() {
        return Ok(None);
    }
    if ids.len() != 1 {
        return Err("unexpected worker count in fresh C4 namespace".into());
    }
    let fmt = concat!(
        r#"{"name":{{json .Name}},"session":{{json (index .Config.Labels "agentsandbox.session")}},"#,
        r#""operation":{{json (index .Config.Labels "agentsandbox.operation")}},"#,
        r#""purpose":{{json (index .Config.Labels "agentsandbox.purpose")}},"state":{{json .State.Status}},"#,
        r#""id":{{json .Id}},"image_id":{{json .Image}},"network":{{json .HostConfig.NetworkMode}},"#,
        r#""user":{{json .Config.User}},"privileged":{{json .HostConfig.Privileged}},"#,
        r#""rootfs_read_only":{{json .HostConfig.ReadonlyRootfs}},"memory_bytes":{{json .HostConfig.Memory}},"#,
        r#""pids_limit":{{json .HostConfig.PidsLimit}},"cap_drop":{{json .HostConfig.CapDrop}},"#,
        r#""options":{{json .HostConfig.SecurityOpt}},"#,
        r#""mounts": [{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"type":{{json $m.Type}},"#,
        r#""name":{{json $m.Name}},"destination":{{json $m.Destination}}}{{end}}]}"#,
    );
    let out = run(
        Command::new(docker).args([
            "--host",
            endpoint,
            "inspect",
            "--type",
            "container",
            "--format",
            fmt,
            ids[0],
        ]),
        "inspect running session worker",
    )?;
    let info: Value = serde_json::from_slice(&out)?;
    if info["state"] != "running" {
        return Ok(None);
    }
    Ok(Some(info))
}
fn namespace_resources(docker: &str, endpoint: &str, ns: &str) -> Result<Value> {
    let name = format!("name=aig-{}-", ns.replace('-', ""));
    let list = |args: &[&str]| -> Result<Vec<String>> {
        let data = String::from_utf8(run(
            Command::new(docker).args(["--host", endpoint]).args(args),
            "list campaign namespace",
        )?)?;
        Ok(data.lines().map(str::to_owned).collect())
    };
    Ok(
        json!({"namespace":ns,"containers":list(&["ps","-a","--no-trunc","--filter",&name,"--format","{{.ID}} {{.Names}}"])?,
        "volumes":list(&["volume","ls","--filter",&name,"--format","{{.Name}}"])?}),
    )
}
fn acknowledged_heartbeats(dir: &str) -> Result<usize> {
    let mut count = 0;
    for row in fs::read_dir(dir)? {
        let row = row?;
        if row.file_name().to_string_lossy().starts_with("op-")
            && row.path().join("ack.json").is_file()
        {
            count += 1;
        }
    }
    Ok(count)
}

fn gateway(ctl: &Control, listen: &str, sources: [&str; 6]) -> Result<Service> {
    let p = ctl.path("policy.json");
    let r = ctl.path("rules.json");
    let mut a = vec![
        "gateway",
        "--listen",
        &listen,
        "--human-source-mode",
        "owned_sources",
        "--policy",
        &p,
        "--jev-backend",
        "rust-rules",
        "--jev-rules-catalog",
        &r,
    ];
    a.extend(sources);
    ctl.service(&a)
}

fn dashboard(ctl: &Control, listen: &str, origin: &str, front: &str) -> Result<Service> {
    ctl.service(&[
        "dashboard",
        "--listen",
        listen,
        "--upstream",
        origin,
        "--front-dir",
        front,
        "--shared-tenants",
        "--human-source-mode",
        "owned_sources",
    ])
}

fn prepare(ctl: &Control) -> Result<()> {
    let listen = port("C4_GATEWAY_LISTEN")?;
    let origin = format!("http://{listen}");
    let ui = port("C4_DASHBOARD_LISTEN")?;
    let ui_origin = format!("http://{ui}");
    let ins = ctl.path("install");
    let init = ctl.json(
        &[
            "human-sources",
            "initialize-native",
            "--output-dir",
            &ins,
            "--tenant-id",
            TENANT,
            "--initial-operator-name",
            "Opérateur de qualification",
            "--initial-operator-organization",
            ORG,
            "--initial-operator-capabilities",
            CAPS,
        ],
        "initialize owned sources",
    )?;
    let registry = value(&init, "/tenants_file")?;
    let manifest = value(&init, "/human_sources_manifest")?;
    let rev = init["human_control_config_revision"]
        .as_u64()
        .ok_or_else(|| Error::other("missing revision"))?
        .to_string();
    let credential = value(&init, "/initial_operator/credential_file")?;
    let sources = [
        "--tenants-file",
        &registry,
        "--human-sources-manifest",
        &manifest,
        "--human-control-config-revision",
        &rev,
    ];
    let operate = |start: &[&str], end: &[&str], phase: &str| {
        let mut a = start.to_vec();
        a.extend(sources);
        a.extend(end);
        ctl.json(&a, phase)
    };
    let backup = ctl.path("backup");
    let created = operate(
        &["audit-backup", "create"],
        &[
            "--tenant-id",
            TENANT,
            "--backup-dir",
            &backup,
            "--confirm-control-stopped",
        ],
        "backup",
    )?;
    let verified = ctl.json(
        &[
            "audit-backup",
            "verify",
            "--tenant-id",
            TENANT,
            "--backup-dir",
            &backup,
        ],
        "verify backup",
    )?;
    if verified["verdict"] != "verified" {
        return Err("unverified backup".into());
    }
    let plan = ctl.path("plan");
    let until = String::from_utf8(run(
        Command::new("/bin/date").args(["-u", "-v+1d", "+%Y-%m-%dT%H:%M:%SZ"]),
        "grant deadline",
    )?)?;
    let enrolled = operate(
        &["human-sources", "broker-identity", "enroll"],
        &[
            "--confirm-control-stopped",
            "--tenant-id",
            TENANT,
            "--new-broker",
            "--authority-id",
            &uuid()?,
            "--runtime-kind",
            "docker",
            "--lease-seconds",
            "60",
            "--grant-not-after",
            until.trim(),
            "--gateway-origin",
            &origin,
            "--plan-dir",
            &plan,
            "--backup-file",
            &ctl.path("backup/tenant.sqlite"),
            "--backup-sha256",
            &value(&created, "/manifest/database_sha256")?,
        ],
        "enroll broker",
    )?;
    let broker_id = value(&enrolled, "/broker_id")?;
    let enrollment = read_json(ctl.path("plan/enrollment.json"))?;
    let namespace = value(&enrollment, "/subject/control_namespace_uuid")?;
    publish(
        "namespace.json",
        json!({"control_namespace_uuid":namespace,"broker_id":broker_id}),
    )?;

    let argv = if conversation()? {
        json!(["/usr/local/bin/ai-guard-conversation-peer"])
    } else {
        json!(["/usr/bin/sleep", "450"])
    };
    publish(
        "policy.json",
        json!({"allowed_argv":[argv], "denied_executables":[]}),
    )?;
    publish(
        "rules.json",
        json!({"version":1,"allow_argv":[argv],"deny_argv":[]}),
    )?;
    let mut discovery = gateway(ctl, &listen, sources)?;
    let id = await_identity(&origin, &credential)?;
    discovery.stop();
    publish(
        "prep.json",
        json!({"listen":listen,"origin":origin,"ui":ui,"ui_origin":ui_origin,"registry":registry,
        "manifest":manifest,"revision":rev,"credential_file":credential,"operator_principal":id["principal"],
        "installation_id":enrollment["subject"]["installation_id"],"broker_id":broker_id,"namespace":namespace}),
    )?;
    Ok(())
}
fn conversation() -> Result<bool> {
    match env::var("C4_MODE").as_deref() {
        Ok("conversation" | "uncertain") => Ok(true),
        Ok("batch") => Ok(false),
        _ => Err("choose batch, conversation or uncertain in C4_MODE".into()),
    }
}
fn serve(ctl: &Control) -> Result<()> {
    let setup = read_json("prep.json")?;
    let tenant = value(
        &read_json(ctl.path("plan/enrollment.json"))?,
        "/subject/tenant_id",
    )?;
    let listen = value(&setup, "/listen")?;
    let origin = value(&setup, "/origin")?;
    let ui = value(&setup, "/ui")?;
    let ui_origin = value(&setup, "/ui_origin")?;
    let registry = value(&setup, "/registry")?;
    let manifest = value(&setup, "/manifest")?;
    let rev = value(&setup, "/revision")?;
    let credential = value(&setup, "/credential_file")?;
    let broker_id = value(&setup, "/broker_id")?;
    let namespace = value(&setup, "/namespace")?;
    let argv = read_json("policy.json")?["allowed_argv"][0].clone();
    let sources = [
        "--tenants-file",
        &registry,
        "--human-sources-manifest",
        &manifest,
        "--human-control-config-revision",
        &rev,
    ];
    let operate = |start: &[&str], end: &[&str], phase: &str| {
        let mut a = start.to_vec();
        a.extend(sources);
        a.extend(end);
        ctl.json(&a, phase)
    };
    let docker = env::var("C4_DOCKER")?;
    let endpoint = env::var("C4_DOCKER_ENDPOINT")?;
    let front = env::var("C4_FRONT_DIR")?;
    let image = env::var("C4_IMAGE")?;
    if !endpoint.starts_with("unix:///") {
        return Err("a local Docker Unix endpoint is required".into());
    }
    if image.is_empty() || image.starts_with('-') || image.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err("an explicit local worker image is required".into());
    }
    let image_id = String::from_utf8(run(
        Command::new(&docker).args([
            "--host", &endpoint, "image", "inspect", "--format", "{{.Id}}", &image,
        ]),
        "read existing worker image",
    )?)?
    .trim()
    .to_string();
    if !image_id.starts_with("sha256:") || image_id.len() != 71 {
        return Err("invalid worker image digest".into());
    }

    let cfg = ctl.path("cfg/registry.json");
    let initial = namespace_resources(&docker, &endpoint, &namespace)?;
    if initial["volumes"] != json!([]) || initial["containers"] != json!([]) {
        return Err("pre-existing objects for enrolled namespace".into());
    }
    let cadence = 20;
    publish("docker-namespace-before.json", initial)?;
    for dir in ["sources", "sources/project", "exports", "b", "cfg", "p"] {
        fs::create_dir(ctl.path(dir))?;
    }
    write_new(
        ctl.path("sources/project/README.md"),
        b"Projet de qualification C4.\n",
    )?;
    let target = uuid()?;
    let presence = json!({
        "version": 2,
        "profile": "broker_supervision_owned_v2",
        "enrollment_file": ctl.path("plan/enrollment.json"),
        "bearer_file": ctl.path("plan/bearer"),
        "interval_seconds": cadence,
        "heartbeat_journal": {
            "state_dir": ctl.path("p"),
            "max_operations": 64,
            "max_state_bytes": 1048576,
        },
    });
    write_new(
        ctl.path("cfg/presence.json"),
        &serde_json::to_vec(&presence)?,
    )?;
    let profile = json!({
        "id": "local",
        "gateway": origin,
        "tenant_id": tenant,
        "control_namespace_uuid": namespace,
        "config_dir": ctl.path("cfg"),
        "owned_execution": true,
        "runner_token_file": null,
        "launch_sources": [{"launch_target_id":target, "source":ctl.path("sources/project")}],
        "runtime": "docker",
        "runtime_program": docker,
        "runtime_endpoint": endpoint,
        "image": image,
        "policy_profile": "strict",
        "network": "none",
        "allow_rootful_runtime": true,
        "max_timeout_seconds": 600,
        "allow_capture_output": false,
        "managed_clients": false,
        "providers_file": null,
        "manual_credential_file": null,
        "source_roots": [ctl.path("sources")],
        "export_roots": [ctl.path("exports")],
        "prearmed_start_profile": {"version":1, "mode":"docker_minimal"},
        "presence_file": ctl.path("cfg/presence.json")
    });
    let config = json!({
        "version": 2,
        "installation_id": setup["installation_id"],
        "root": ctl.path("b"),
        "max_enforcer_slots": 2,
        "profiles": [profile],
        "additional_control_secret_files": [],
    });
    write_new(&cfg, &serde_json::to_vec(&config)?)?;
    let source = ctl.json(
        &[
            "broker",
            "source-identity",
            "--broker-config",
            &cfg,
            "--profile",
            "local",
            "--launch-target-id",
            &target,
        ],
        "source identity",
    )?;
    let mut template = json!({
        "version": 1,
        "command": {"argv":argv, "cwd":"/workspace"},
        "profile": "strict",
        "runtime_kind": "docker",
        "image_ref": image,
        "image_id": image_id,
        "network": "none",
        "security_preset": "fixed_sandbox_v2",
        "cpu_millis": 2000,
        "memory_bytes": 1073741824u64,
        "pids_limit": 256,
        "timeout_seconds": 600,
        "restart_policy": "no",
        "workspace_import_policy_version": 1,
        "capture_output": false,
        "provider": "generic",
        "egress": null,
        "provider_resolution": null,
    });
    if conversation()? {
        template["conversation"] = json!({
            "profile": "broker_execution_owned_v2",
            "protocol": "deterministic_peer_v1",
            "client_revision": "1",
        });
    }
    publish(
        "target.json",
        json!({
            "version": 1,
            "operation_id": uuid()?,
            "expected_revision": 0,
            "target": {
                "version": 2,
                "display_name": TITLE,
                "launch_target_id": target,
                "revision": 1,
                "tenant_id": tenant,
                "organization_scope": ORG,
                "active": true,
                "launchers": [setup["operator_principal"]],
                "execution": {
                    "version": 1,
                    "broker_id": broker_id,
                    "broker_profile_id": "local",
                    "source_identity_hash": source["source_identity_hash"],
                    "template": template,
                },
            },
        }),
    )?;
    operate(
        &["human-sources", "provision-session-target"],
        &[
            "--confirm-control-stopped",
            "--target-file",
            &ctl.path("target.json"),
        ],
        "publish launch target",
    )?;
    let _gateway = gateway(ctl, &listen, sources)?;
    let id = await_identity(&origin, &credential)?;
    let admin = admin_context(&id)?;
    let _dashboard = dashboard(ctl, &ui, &origin, &front)?;
    let _broker = ctl.service(&[
        "broker",
        "serve",
        "--config",
        &cfg,
        "--enforcer-full3-new",
        "guard",
    ])?;
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        if acknowledged_heartbeats(&ctl.path("p"))? > 0 {
            let page = http(
                &origin,
                "/api/v1/human/owned/brokers",
                &credential,
                Some(&admin),
            )?;
            if page["items"].as_array().is_some_and(|items| {
                items.iter().any(|b| {
                    b["broker_id"] == broker_id
                        && b["heartbeat"]["revision"]
                            .as_str()
                            .is_some_and(|r| r != "0")
                })
            }) {
                break;
            }
        }
        if Instant::now() >= end {
            return Err("no acknowledged heartbeat".into());
        }
        thread::sleep(Duration::from_secs(1));
    }
    publish(
        "ready.json",
        json!({"dashboard_url":ui_origin,"credential_file":credential,"display_name":TITLE,"launch_target_id":target,"mode":env::var("C4_MODE")?}),
    )?;
    watch(&docker, &endpoint, &namespace, &image_id)?;
    for index in 1..=2 {
        let marker = format!("engine-live{index}.json");
        if !Path::new(&marker).is_file() {
            continue;
        }
        let live = read_json(marker)?;
        let operation = value(&live, "/operation")?;
        if let Ok(status) = ctl.json(
            &[
                "broker",
                "status",
                "--broker-config",
                &cfg,
                "--profile",
                "local",
                "--operation-id",
                &operation,
            ],
            "final broker observation",
        ) {
            let job = &status["status"]["status"];
            publish(
                &format!("broker-final{index}.json"),
                json!({
                    "worker_state": job["worker_state"],
                    "executor_error": job["executor_error"],
                    "executor_task_running": job["executor_task_running"],
                    "head_revision": job["head_revision"],
                    "cancel_requested": job["cancel_requested"],
                    "quota_held": job["quota_held"]
                }),
            )?;
        }
    }
    Ok(())
}

fn subscribe(
    docker: &str,
    endpoint: &str,
    launch: &str,
    session: &str,
    log: &str,
) -> Result<Service> {
    let epoch = std::time::UNIX_EPOCH;
    let since = fs::metadata(launch)?
        .modified()?
        .duration_since(epoch)?
        .as_secs()
        .saturating_sub(2)
        .to_string();
    let until = (std::time::SystemTime::now()
        .duration_since(epoch)?
        .as_secs()
        + 1800)
        .to_string();
    let fmt = concat!(
        r#"{"id":{{json .Actor.ID}},"name":{{json (index .Actor.Attributes "name")}},"action":{{json .Action}},"#,
        r#""purpose":{{json (index .Actor.Attributes "agentsandbox.purpose")}},"#,
        r#""session":{{json (index .Actor.Attributes "agentsandbox.session")}},"#,
        r#""code":{{json (index .Actor.Attributes "exitCode")}},"time_nano":{{json .TimeNano}}}"#,
    );
    let output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(log)?;
    let child = Command::new(docker)
        .args([
            "--host",
            endpoint,
            "events",
            "--since",
            &since,
            "--until",
            &until,
            "--filter",
            "type=container",
            "--filter",
            &format!("label=agentsandbox.session={session}"),
            "--format",
            fmt,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output)
        .spawn()?;
    Ok(Service(Some(child)))
}
fn retired_exit(live: &Value, log: &str) -> Result<Option<Value>> {
    let id = value(live, "/id")?;
    let session = value(live, "/session")?;
    if fs::metadata(log)?.len() > 1024 * 1024 {
        return Err("session engine event stream too large".into());
    }
    let out = fs::read_to_string(log)?;
    let mut started = None;
    let mut died = None;
    for row in out
        .split_inclusive('\n')
        .filter_map(|row| row.strip_suffix('\n'))
    {
        let v: Value = serde_json::from_str(row)?;
        if v["session"] != session {
            return Err("engine event scope changed".into());
        }
        if v["id"] != id || v["purpose"] != "run" {
            continue;
        }
        match v["action"].as_str() {
            Some("start") if started.is_some() => {
                return Err("second start on retired container".into());
            }
            Some("start") => started = Some(v["time_nano"].clone()),
            Some("die") if died.is_some() => return Err("second exit on retired container".into()),
            Some("die") => died = Some(v),
            _ => {}
        }
    }
    let Some((start, exit)) = started.zip(died) else {
        return Ok(None);
    };
    let code = value(&exit, "/code")?.parse::<u16>()?;
    Ok(Some(
        json!({"id":id,"session":session,"state":"exited","exit":code,
        "source":"docker_start_and_die_events","starts_observed":1,"started_unix_nano":start,"ended_unix_nano":exit["time_nano"]}),
    ))
}

fn watch(docker: &str, endpoint: &str, namespace: &str, image_id: &str) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(1800);
    let mut subscriptions: [Option<Service>; 2] = [None, None];
    while !Path::new("browser-done").exists() {
        for (index, suffix) in ["1", "2"].into_iter().enumerate() {
            let file = |s: &str| format!("{s}{suffix}.json");
            if !Path::new(&file("launch")).is_file() {
                continue;
            }
            let log = format!("engine-events{suffix}.jsonl");
            if subscriptions[index].is_none() {
                let session = value(&read_json(file("launch"))?, "/session_id")?;
                subscriptions[index] = Some(subscribe(
                    docker,
                    endpoint,
                    &file("launch"),
                    &session,
                    &log,
                )?);
            }
            if !Path::new(&file("engine-live")).is_file() {
                let launch = read_json(file("launch"))?;
                let session = value(&launch, "/session_id")?;
                if let Some(obs) = observe_docker(docker, endpoint, namespace, &session)? {
                    if obs["session"] != session
                        || obs["image_id"] != image_id
                        || obs["network"] != "none"
                        || obs["privileged"] != false
                        || obs["rootfs_read_only"] != true
                        || obs["user"] != "1000:1000"
                    {
                        return Err("observed worker differed from scoped launch".into());
                    }
                    publish(&file("engine-live"), obs)?;
                }
            } else if !Path::new(&file("engine-exit")).is_file() {
                let live = read_json(file("engine-live"))?;
                let id = value(&live, "/id")?;
                let fmt = concat!(
                    r#"{"id":{{json .Id}},"session":{{json (index .Config.Labels "agentsandbox.session")}},"#,
                    r#""state":{{json .State.Status}},"started":{{json .State.StartedAt}},"#,
                    r#""ended":{{json .State.FinishedAt}},"exit":{{.State.ExitCode}},"restart_count":{{.RestartCount}}}"#,
                );
                if let Ok(bytes) = run(
                    Command::new(docker).args([
                        "--host",
                        endpoint,
                        "inspect",
                        "--type",
                        "container",
                        "--format",
                        fmt,
                        &id,
                    ]),
                    "inspect bound worker",
                ) {
                    let facts: Value = serde_json::from_slice(&bytes)?;
                    if facts["state"] == "exited"
                        && facts["id"] == id
                        && facts["session"] == live["session"]
                    {
                        publish(&file("engine-exit"), facts)?;
                    }
                } else if let Some(exit) = retired_exit(&live, &log)? {
                    publish(&file("engine-exit"), exit)?;
                }
            }
        }
        if Instant::now() >= end {
            return Err("browser did not finish in time".into());
        }
        thread::sleep(Duration::from_millis(450));
    }
    Ok(())
}
// Bind every removal to the empty initial inventory, authenticated enrollment,
// central worker attempt, canonical engine name, authority and session.
fn cleanup() -> Result<()> {
    let endpoint = env::var("C4_DOCKER_ENDPOINT")?;
    if !endpoint.starts_with("unix:///") {
        return Err("a local Docker Unix endpoint is required".into());
    }
    let docker = env::var("C4_DOCKER")?;
    let namespace = value(&read_json("namespace.json")?, "/control_namespace_uuid")?;
    let authority = value(
        &read_json("plan/enrollment.json")?,
        "/authority/authority_id",
    )?;
    let pre = read_json("docker-namespace-before.json")?;
    if pre["namespace"] != namespace
        || pre["volumes"] != json!([])
        || pre["containers"] != json!([])
    {
        return Err("unverified initial namespace".into());
    }
    let engine = |args: &[&str]| {
        run(
            Command::new(&docker).args(["--host", &endpoint]).args(args),
            "scoped docker",
        )
    };
    let list = namespace_resources(&docker, &endpoint, &namespace)?;
    let database = if Path::new("install/events.sqlite-wal").try_exists()? {
        "file:install/events.sqlite?mode=ro"
    } else {
        // The gateway closed and checkpointed the database. A read-only
        // sqlite3 client cannot create WAL sidecars in this mode.
        "file:install/events.sqlite?mode=ro&immutable=1"
    };
    let table = run(Command::new("/usr/bin/sqlite3").args(["-readonly","-json",database,
        "select w.session_id, w.worker_id, a.attempt_id, a.stable_name, a.volume_name, a.authority_id from workers w join worker_attempts a on a.worker_id=w.worker_id"]), "read native ownership")?;
    let owners: Vec<Value> = if table.iter().all(u8::is_ascii_whitespace) {
        Vec::new()
    } else {
        serde_json::from_slice(&table)?
    };
    let mut sessions = Vec::new();
    for suffix in ["1", "2"] {
        let path = format!("launch{suffix}.json");
        if Path::new(&path).is_file() {
            sessions.push(value(&read_json(path)?, "/session_id")?);
        }
    }
    for o in &owners {
        if !sessions.contains(&value(o, "/session_id")?)
            || o["authority_id"] != authority
            || o["stable_name"]
                != format!(
                    "aig-{}-{}",
                    namespace.replace('-', ""),
                    value(o, "/worker_id")?.replace('-', "")
                )
        {
            return Err("unrecognized worker attempt".into());
        }
    }
    let mut removals = Vec::<Value>::new();
    for row in list["containers"]
        .as_array()
        .ok_or("invalid container list")?
    {
        let (id, name) = row
            .as_str()
            .ok_or("invalid container")?
            .split_once(' ')
            .ok_or("invalid container identity")?;
        let fmt = concat!(
            r#"{"id":{{json .Id}},"name":{{json .Name}},"state":{{json .State.Status}},"#,
            r#""session":{{json (index .Config.Labels "agentsandbox.session")}},"#,
            r#""operation":{{json (index .Config.Labels "agentsandbox.operation")}},"#,
            r#""purpose":{{json (index .Config.Labels "agentsandbox.purpose")}}}"#,
        );
        let info: Value = serde_json::from_slice(&engine(&[
            "inspect",
            "--type",
            "container",
            "--format",
            fmt,
            id,
        ])?)?;
        let owner = owners
            .iter()
            .find(|o| o["session_id"] == info["session"])
            .ok_or("container session not owned")?;
        let stable = value(owner, "/stable_name")?;
        let op = value(&info, "/operation")?.replace('-', "");
        let proper_name = match info["purpose"].as_str() {
            Some("run") => name == stable,
            Some("import" | "import_verification" | "export") => name == format!("{stable}-h-{op}"),
            _ => false,
        };
        if !proper_name || info["name"] != format!("/{name}") || info["id"] != id {
            return Err("divergent owned container".into());
        }
        removals.push(json!({"container":id,"session":owner["session_id"],"worker":owner["worker_id"],"attempt":owner["attempt_id"],"state":info["state"]}));
    }
    for row in list["volumes"].as_array().ok_or("invalid volume list")? {
        let name = row.as_str().ok_or("invalid volume")?;
        let owner = owners
            .iter()
            .find(|o| o["volume_name"] == name)
            .ok_or("volume missing from durable attempt")?;
        let fmt = concat!(
            r#"{"name":{{json .Name}},"namespace":{{json (index .Labels "agentsandbox.namespace")}},"#,
            r#""worker":{{json (index .Labels "agentsandbox.worker")}},"#,
            r#""authority":{{json (index .Labels "agentsandbox.authority")}}}"#,
        );
        let info: Value =
            serde_json::from_slice(&engine(&["volume", "inspect", "--format", fmt, name])?)?;
        if info["name"] != name
            || info["namespace"] != namespace.replace('-', "")
            || info["authority"] != authority
            || info["worker"] != owner["worker_id"]
            || name != format!("{}-work", value(owner, "/stable_name")?)
        {
            return Err("divergent owned volume labels".into());
        }
        removals.push(json!({"volume":name,"namespace":namespace,"worker":owner["worker_id"],"attempt":owner["attempt_id"]}));
    }
    publish(
        "cleanup-plan.json",
        json!({"namespace":namespace,"items":removals}),
    )?;
    for item in &removals {
        if let Some(id) = item["container"].as_str() {
            engine(&["container", "rm", "--force", id])?;
        }
        if let Some(name) = item["volume"].as_str() {
            engine(&["volume", "rm", name])?;
        }
    }
    let final_inventory = namespace_resources(&docker, &endpoint, &namespace)?;
    if final_inventory["containers"] != json!([]) || final_inventory["volumes"] != json!([]) {
        return Err("namespace not empty after cleanup".into());
    }
    publish(
        "cleanup.json",
        json!({"namespace":namespace,"removed":removals,"final":final_inventory}),
    )
}
fn main() -> Result<()> {
    let base = fs::canonicalize(env::var("C4_STATE_DIR")?)?;
    if fs::metadata(&base)?.mode() & 0o077 != 0 {
        return Err("private installation required".into());
    }
    env::set_current_dir(&base)?;
    if env::args().nth(1).as_deref() == Some("cleanup") {
        return cleanup();
    }
    let ctl = Control {
        cli: env::var("C4_CLI")?,
        base: base.to_string_lossy().to_string(),
        tmp: env::var("TMPDIR")?,
    };
    match env::args().nth(1).as_deref() {
        Some("prepare") => {
            if fs::read_dir(&base)?.next().is_some() {
                return Err("prepare requires an empty private installation directory".into());
            }
            prepare(&ctl)
        }
        Some("serve") => serve(&ctl),
        _ => Err("select prepare or serve".into()),
    }
}
