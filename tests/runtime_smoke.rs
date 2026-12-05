//! Requires a pre-provisioned V1 owned broker bench and a deliberately selected
//! real engine. Kept ignored in normal CI: unit tests are not runtime proof.
//! The smoke reads the engine endpoint from the private broker profile and
//! observes the same target before and after the documented policy refusal.
use agentsandbox::runtime::{Runtime, RuntimeKind};
use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
    process::{Command, Output},
    sync::OnceLock,
    time::Duration,
};

const COMPILED_CLI: &str = env!("CARGO_BIN_EXE_agentsandbox");
static SELECTED_CLI: OnceLock<PathBuf> = OnceLock::new();

fn selected_cli() -> &'static PathBuf {
    SELECTED_CLI.get_or_init(|| {
        use sha2::{Digest, Sha256};
        let Some(path) = std::env::var_os("AGENTSANDBOX_TEST_CLI") else {
            return PathBuf::from(COMPILED_CLI);
        };
        let path = PathBuf::from(path);
        assert!(path.is_absolute(), "release CLI override must be absolute");
        let expected = std::env::var("AGENTSANDBOX_TEST_CLI_SHA256")
            .expect("release CLI override requires AGENTSANDBOX_TEST_CLI_SHA256");
        let bytes = fs::read(&path).expect("read release CLI override");
        let actual = hex::encode(Sha256::digest(&bytes));
        assert_eq!(actual, expected, "release CLI override sha256 mismatch");
        path
    })
}

fn local_gateway(value: &str) -> bool {
    reqwest::Url::parse(value).is_ok_and(|url| {
        ["http", "https"].contains(&url.scheme())
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            })
    })
}

#[test]
fn smoke_gateway_is_a_loopback_origin_before_any_credentials_are_loaded() {
    for value in [
        "http://127.0.0.1:8787",
        "http://[::1]:8787",
        "https://localhost:8787",
    ] {
        assert!(local_gateway(value));
    }
    for value in [
        "",
        "https://example.invalid",
        "http://192.0.2.1",
        "http://127.0.0.1@external.invalid",
        "http://user@localhost",
        "http://localhost/api",
        "http://localhost/?token=x",
        "http://localhost/#x",
    ] {
        assert!(!local_gateway(value));
    }
}

fn runtime_probe_target(
    runtime: RuntimeKind,
    endpoint: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let Some(endpoint) = endpoint.or((runtime == RuntimeKind::Podman).then_some("local")) else {
        return Ok(Vec::new());
    };
    if runtime == RuntimeKind::Podman && endpoint == "local" {
        anyhow::ensure!(
            cfg!(any(target_os = "linux", target_os = "freebsd")),
            "Podman local mode requires a native engine; select an explicit Unix socket"
        );
        return Ok(vec!["--remote=false".into()]);
    }
    let path = endpoint.strip_prefix("unix://").map(Path::new);
    anyhow::ensure!(
        path.is_some_and(|path| path.is_absolute()
            && !path.components().any(|part| part == Component::ParentDir))
            && endpoint.len() <= 4096
            && !endpoint.chars().any(char::is_control)
            && !endpoint.contains(['?', '#', '@']),
        "runtime smoke endpoint must be an absolute local Unix socket"
    );
    Ok(match runtime {
        RuntimeKind::Docker => vec!["--host".into(), endpoint.into()],
        RuntimeKind::Podman => vec!["--remote".into(), "--url".into(), endpoint.into()],
    })
}

async fn session_containers(
    engine: &Runtime,
    target: &[String],
    session_id: uuid::Uuid,
) -> BTreeSet<String> {
    let mut args = target.to_vec();
    args.extend([
        "ps".into(),
        "--all".into(),
        "--filter".into(),
        format!("label=agentsandbox.session={session_id}"),
        "--format".into(),
        "{{.ID}}".into(),
    ]);
    let out = engine
        .cli(&args, Duration::from_secs(15))
        .await
        .unwrap_or_else(|_| panic!("session-scoped container query failed"));
    assert!(!out.truncated);
    String::from_utf8(out.bytes)
        .unwrap_or_else(|_| panic!("session-scoped container response was not UTF-8"))
        .lines()
        .map(str::to_owned)
        .collect()
}

async fn authority_volumes(
    engine: &Runtime,
    target: &[String],
    namespace: uuid::Uuid,
    authority: uuid::Uuid,
) -> BTreeSet<String> {
    let mut args = target.to_vec();
    args.extend([
        "volume".into(),
        "ls".into(),
        "--filter".into(),
        format!("label=agentsandbox.namespace={}", namespace.simple()),
        "--filter".into(),
        format!("label=agentsandbox.authority={authority}"),
        "--format".into(),
        "{{.Name}}".into(),
    ]);
    let out = engine
        .cli(&args, Duration::from_secs(15))
        .await
        .unwrap_or_else(|_| panic!("session-scoped volume query failed"));
    assert!(!out.truncated);
    String::from_utf8(out.bytes)
        .unwrap_or_else(|_| panic!("authority-scoped volume response was not UTF-8"))
        .lines()
        .map(str::to_owned)
        .collect()
}

async fn launch_session_id(
    client: &reqwest::Client,
    gateway: &str,
    broker_bearer: &str,
    launch_operation_id: &str,
) -> uuid::Uuid {
    let url = format!("{gateway}/control/api/v1/owned/brokers/launches/{launch_operation_id}");
    let response = client
        .get(url)
        .bearer_auth(broker_bearer)
        .send()
        .await
        .unwrap_or_else(|_| panic!("owned launch material request failed"));
    assert!(
        response.status().is_success(),
        "owned launch material unavailable"
    );
    let material: serde_json::Value = response
        .json()
        .await
        .unwrap_or_else(|_| panic!("owned launch material invalid"));
    assert!(
        material["launch_operation_id"] == launch_operation_id,
        "owned launch material did not match requested operation"
    );
    uuid::Uuid::parse_str(
        material["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("owned launch material omitted session id")),
    )
    .unwrap_or_else(|_| panic!("owned launch material had invalid session id"))
}

async fn broker_authority_id(
    client: &reqwest::Client,
    gateway: &str,
    broker_bearer: &str,
) -> uuid::Uuid {
    let response = client
        .get(format!("{gateway}/control/api/v1/owned/brokers/self"))
        .bearer_auth(broker_bearer)
        .send()
        .await
        .unwrap_or_else(|_| panic!("owned broker identity request failed"));
    assert!(
        response.status().is_success(),
        "owned broker identity unavailable"
    );
    let identity: serde_json::Value = response
        .json()
        .await
        .unwrap_or_else(|_| panic!("owned broker identity invalid"));
    let value = identity["view"]["broker"]["authorities"][0]["authority_id"]
        .as_str()
        .unwrap_or_else(|| panic!("owned broker authority missing"));
    uuid::Uuid::parse_str(value).unwrap_or_else(|_| panic!("owned broker authority invalid"))
}

fn env_metadata(path: &Path) -> (bool, u64, Option<std::time::SystemTime>) {
    let metadata = fs::symlink_metadata(path).expect("inspect private .env fixture metadata");
    (
        metadata.file_type().is_file(),
        metadata.len(),
        metadata.modified().ok(),
    )
}

#[test]
fn smoke_runtime_probes_use_the_selected_local_target() {
    let endpoint = "unix:///private/qa/engine.sock";
    assert_eq!(
        runtime_probe_target(RuntimeKind::Docker, Some(endpoint)).unwrap(),
        ["--host", endpoint]
    );
    assert_eq!(
        runtime_probe_target(RuntimeKind::Podman, Some(endpoint)).unwrap(),
        ["--remote", "--url", endpoint]
    );
    assert!(
        runtime_probe_target(RuntimeKind::Docker, None)
            .unwrap()
            .is_empty()
    );
    for endpoint in [None, Some("local")] {
        let target = runtime_probe_target(RuntimeKind::Podman, endpoint);
        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            assert_eq!(target.unwrap(), ["--remote=false"]);
        } else {
            assert!(target.is_err());
        }
    }
    for endpoint in [
        "",
        "local",
        "tcp://127.0.0.1:2375",
        "unix:///qa/../engine.sock",
    ] {
        assert!(runtime_probe_target(RuntimeKind::Docker, Some(endpoint)).is_err());
    }
}

#[tokio::test]
#[ignore = "requires a private pre-provisioned V1 owned broker bench and a deliberately selected local engine"]
async fn real_owned_broker_execution_denial_and_export() {
    use serde_json::Value;

    fn required_path(name: &str) -> PathBuf {
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("set {name}")))
    }
    fn required_uuid(name: &str) -> String {
        let value = std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
        uuid::Uuid::parse_str(&value)
            .unwrap_or_else(|_| panic!("{name} must be a UUID"))
            .to_string()
    }
    fn cli(args: &[String], config: &Path) -> Output {
        let private_home = config.parent().expect("broker config directory");
        let path = std::env::var_os("PATH").expect("test runner supplies a non-personal PATH");
        Command::new(selected_cli())
            .env_clear()
            .env("PATH", path)
            .env("HOME", private_home)
            .env("TMPDIR", private_home)
            .args(args)
            .output()
            .unwrap_or_else(|_| panic!("could not spawn agentsandbox CLI"))
    }
    fn success(args: &[String], phase: &str, config: &Path) -> Value {
        let output = cli(args, config);
        assert!(
            output.status.success(),
            "{phase} failed with process exit code {:?}",
            output.status.code()
        );
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{phase} returned invalid JSON"))
    }
    fn broker_args(config: &Path, profile: &str, operation: &str, command: &str) -> Vec<String> {
        vec![
            "broker".into(),
            command.into(),
            "--broker-config".into(),
            config.display().to_string(),
            "--profile".into(),
            profile.into(),
            "--operation-id".into(),
            operation.into(),
        ]
    }
    async fn settled_status(
        config: &Path,
        profile: &str,
        operation: &str,
        deadline: tokio::time::Instant,
    ) -> Value {
        let args = broker_args(config, profile, operation, "status");
        loop {
            let response = success(&args, "broker status", config);
            let status = &response["status"]["status"];
            match status["executor_task_running"].as_bool() {
                Some(false) => return response,
                Some(true) => assert!(
                    tokio::time::Instant::now() < deadline,
                    "broker executor did not finish after publication of its result"
                ),
                None => panic!("broker status omitted its executor state"),
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    fn broker_list_args(config: &Path, profile: &str) -> Vec<String> {
        vec![
            "broker".into(),
            "list".into(),
            "--broker-config".into(),
            config.display().to_string(),
            "--profile".into(),
            profile.into(),
        ]
    }

    let config = required_path("AGENTSANDBOX_TEST_BROKER_CONFIG");
    let profile =
        std::env::var("AGENTSANDBOX_TEST_BROKER_PROFILE").unwrap_or_else(|_| "local".into());
    let allowed_launch = required_uuid("AGENTSANDBOX_TEST_ALLOWED_LAUNCH_OPERATION_ID");
    let denied_launch = required_uuid("AGENTSANDBOX_TEST_DENIED_LAUNCH_OPERATION_ID");
    let source = required_path("AGENTSANDBOX_TEST_SOURCE");
    let exports_root = required_path("AGENTSANDBOX_TEST_EXPORT_ROOT");
    let destination = exports_root.join(format!("runtime-smoke-{}", uuid::Uuid::new_v4()));
    assert!(config.is_file() && source.is_dir() && exports_root.is_dir());
    let original = fs::read(source.join("original.txt")).expect("read source sentinel");
    let env_identity = env_metadata(&source.join(".env"));
    assert!(env_identity.0 && env_identity.1 > 0);
    assert!(!destination.exists());

    // Exercise a prepared policy denial first and observe only this session's
    // engine objects; unrelated broker and worker activity is outside the oracle.
    let cfg: Value = serde_json::from_slice(&fs::read(&config).expect("read broker config"))
        .expect("parse broker config");
    let selected = cfg["profiles"]
        .as_array()
        .and_then(|profiles| profiles.iter().find(|item| item["id"] == profile))
        .expect("selected broker profile");
    assert!(
        local_gateway(selected["gateway"].as_str().expect("gateway origin")),
        "owned runtime smoke requires a loopback gateway origin"
    );
    let runtime = match selected["runtime"].as_str().expect("runtime") {
        "docker" => RuntimeKind::Docker,
        "podman" => RuntimeKind::Podman,
        other => panic!("unsupported runtime {other}"),
    };
    let endpoint = selected["runtime_endpoint"]
        .as_str()
        .expect("runtime endpoint");
    let program = PathBuf::from(
        selected["runtime_program"]
            .as_str()
            .expect("runtime program"),
    );
    let target = runtime_probe_target(runtime, Some(endpoint)).expect("local engine target");
    let engine = agentsandbox::runtime::Runtime::with_program(runtime, &program)
        .unwrap_or_else(|_| panic!("selected runtime program was not usable"));
    let presence_path = PathBuf::from(
        selected["presence_file"]
            .as_str()
            .unwrap_or_else(|| panic!("broker presence file path missing")),
    );
    let presence: Value = serde_json::from_slice(
        &fs::read(presence_path).unwrap_or_else(|_| panic!("private presence config unavailable")),
    )
    .unwrap_or_else(|_| panic!("private presence config invalid"));
    let bearer_path = PathBuf::from(
        presence["bearer_file"]
            .as_str()
            .unwrap_or_else(|| panic!("broker bearer file path missing")),
    );
    let broker_bearer = fs::read_to_string(bearer_path)
        .unwrap_or_else(|_| panic!("private broker bearer unavailable"))
        .trim()
        .to_owned();
    let gateway = selected["gateway"]
        .as_str()
        .unwrap_or_else(|| panic!("gateway origin missing"));
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| panic!("HTTP client initialization failed"));
    let denied_session = launch_session_id(&http, gateway, &broker_bearer, &denied_launch).await;
    let allowed_session = launch_session_id(&http, gateway, &broker_bearer, &allowed_launch).await;
    assert_ne!(denied_session, allowed_session);
    let namespace = uuid::Uuid::parse_str(
        selected["control_namespace_uuid"]
            .as_str()
            .unwrap_or_else(|| panic!("broker control namespace missing")),
    )
    .unwrap_or_else(|_| panic!("broker control namespace invalid"));
    let authority = broker_authority_id(&http, gateway, &broker_bearer).await;
    let containers_before = session_containers(&engine, &target, denied_session).await;
    let volumes_before = authority_volumes(&engine, &target, namespace, authority).await;
    assert!(
        containers_before.is_empty(),
        "denied session already has a container"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    let (denied_operation, denied_result, allowed_operation, allowed_result) = loop {
        let listing = success(&broker_list_args(&config, &profile), "broker list", &config);
        let entries = listing["page"]["entries"]
            .as_array()
            .unwrap_or_else(|| panic!("broker list omitted its entries page"));
        assert!(
            entries.len() <= 2,
            "private smoke broker has unexpected extra jobs"
        );
        let mut denied = None;
        let mut allowed = None;
        for entry in entries {
            let operation = entry["operation_id"]
                .as_str()
                .unwrap_or_else(|| panic!("broker list entry omitted operation id"))
                .to_owned();
            let result = success(
                &broker_args(&config, &profile, &operation, "result"),
                "broker result",
                &config,
            );
            let outcome = &result["result"]["result"]["outcome"];
            match outcome["state"].as_str().unwrap_or_default() {
                "pending" => {}
                "refused"
                    if outcome["reason"]["kind"] == "decision"
                        && outcome["reason"]["decision"]["outcome"] == "deny" =>
                {
                    denied = Some((operation, result));
                }
                "terminal" if outcome["result"]["exit_code"] == 0 => {
                    allowed = Some((operation, result));
                }
                _ => panic!("owned poller produced an unexpected launch outcome"),
            }
        }
        if let (Some((denied_op, denied_res)), Some((allowed_op, allowed_res))) = (denied, allowed)
        {
            break (denied_op, denied_res, allowed_op, allowed_res);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "owned poller did not settle both launches before the deadline"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let denied_outcome = &denied_result["result"]["result"]["outcome"];
    assert_eq!(denied_outcome["state"], "refused");
    assert_eq!(denied_outcome["reason"]["kind"], "decision");
    assert_eq!(denied_outcome["reason"]["decision"]["outcome"], "deny");
    let denied_status = settled_status(&config, &profile, &denied_operation, deadline).await;
    assert_eq!(
        denied_status["status"]["status"]["last_decision"]["outcome"],
        "deny"
    );
    assert!(denied_status["status"]["status"]["worker_state"].is_null());
    assert!(
        denied_status["status"]["status"]["quota_held"].is_null()
            || denied_status["status"]["status"]["quota_held"] == false
    );
    assert!(
        containers_before == session_containers(&engine, &target, denied_session).await,
        "denial changed the refused session's container set"
    );
    let terminal = &allowed_result["result"]["result"]["outcome"]["result"];
    assert_eq!(
        terminal["session_id"],
        allowed_session.to_string(),
        "the terminal receipt must identify the authorized session"
    );
    let authorized_volume = terminal["volume"]
        .as_str()
        .expect("the terminal receipt must identify the authorized worker volume");
    let volumes_after = authority_volumes(&engine, &target, namespace, authority).await;
    // The poller may have created the allowed volume before the first observation.
    // The private authority must retain exactly the volume named by its terminal receipt.
    let expected_volumes = BTreeSet::from([authorized_volume.to_owned()]);
    assert!(
        volumes_before.is_subset(&expected_volumes),
        "the initial authority inventory contained an unrelated volume"
    );
    assert_eq!(volumes_after, expected_volumes);
    let allowed_status = settled_status(&config, &profile, &allowed_operation, deadline).await;
    assert_eq!(
        allowed_status["status"]["status"]["worker_state"],
        "terminal"
    );
    assert_eq!(allowed_status["status"]["status"]["quota_held"], false);
    assert_eq!(terminal["exit_code"], 0);
    assert_eq!(
        fs::read(source.join("original.txt")).unwrap(),
        original,
        "source changed"
    );

    let command_id = uuid::Uuid::new_v4().to_string();
    let mut export = broker_args(&config, &profile, &allowed_operation, "export");
    export.extend([
        "--command-id".into(),
        command_id,
        "--destination".into(),
        destination.display().to_string(),
    ]);
    let receipt = success(&export, "broker export", &config);
    assert!(receipt["export_acknowledged"]["manifest_digest"].is_string());
    assert_eq!(receipt["export_acknowledged"]["files"], 4);
    assert!(
        destination.join("worker-uid.txt").is_file(),
        "worker UID witness missing from export"
    );
    assert_eq!(
        fs::read_to_string(destination.join("worker-uid.txt"))
            .unwrap()
            .trim(),
        "1000"
    );
    assert_eq!(
        fs::read(source.join("original.txt")).unwrap(),
        original,
        "source changed after export"
    );
    assert_eq!(env_metadata(&source.join(".env")), env_identity);
    assert!(!destination.join(".env").exists(), ".env was exported");
    assert!(
        destination.join("exported-by-worker.txt").is_file(),
        "worker effect missing"
    );
    assert_eq!(
        fs::read_to_string(destination.join("exported-by-worker.txt")).unwrap(),
        "CLI-EXPORT-OK\n"
    );
    assert_eq!(
        fs::read_to_string(destination.join("filtered-copy.txt")).unwrap(),
        "source .env was not copied\n"
    );
}
