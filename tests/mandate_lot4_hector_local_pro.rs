//! Lot 4 (`AIFM-032` / `HCT-098`..`100`) integration & live confinement tests for
//! `Hector Local Pro` non-interactive local confinement profile.

#[cfg(target_os = "macos")]
use agentsandbox::local_pro::LocalProRunOutcomeV1;
use agentsandbox::local_pro::{
    BubblewrapBackendOptionsV1, ConfinementBackendPlanV1, ContainerBackendOptionsV1,
    EgressVerdictV1, HECTOR_LOCAL_PRO_SCHEMA_VERSION, HectorLocalProConfigV1, HectorMtlsChannelV1,
    LinuxSeccompArch, LocalInferenceConfigV1, LocalInferenceRuntimeV1, LocalProBackendV1,
    ResourceLimitsV1, ValidationVerdictV1, WorkerIdentityBindingV1, build_seccomp_bpf_filter,
    build_validation_verdict, build_zero_secret_environment, check_backend_availability,
    evaluate_outbound_target, generate_seatbelt_profile, is_forbidden_external_llm_host,
    is_forbidden_secret_env_key, load_config_file, plan_confined_execution,
    plan_confined_execution_with_ambient_keys, run_confined_execution,
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
};

struct EphemeralPki {
    _guard: tempfile::TempDir,
    ca_bundle: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

fn shared_pki() -> &'static EphemeralPki {
    static PKI: OnceLock<EphemeralPki> = OnceLock::new();
    PKI.get_or_init(|| {
        let dir = tempfile::Builder::new()
            .prefix("hector-local-pro-pki-")
            .tempdir()
            .expect("create pki tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let out = dir.path().join("pki");
        let status = Command::new(env!("CARGO_BIN_EXE_ai-guard-demo-pki"))
            .env_clear()
            .arg("--out")
            .arg(&out)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn ai-guard-demo-pki");
        assert!(status.success(), "ephemeral PKI fixture generation failed");

        let ca_bundle = out.join("root-ca.pem");
        let client_cert = out.join("server-chain.pem");
        let client_key = out.join("server.key");
        fs::set_permissions(&ca_bundle, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&client_cert, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&client_key, fs::Permissions::from_mode(0o600)).unwrap();

        EphemeralPki {
            _guard: dir,
            ca_bundle,
            client_cert,
            client_key,
        }
    })
}

struct TestFixture {
    _root: tempfile::TempDir,
    workspace: PathBuf,
    private_tmp: PathBuf,
    relay_dir: PathBuf,
}

impl TestFixture {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("hector-local-pro-test-")
            .tempdir()
            .expect("create fixture tempdir");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let canonical_root = root.path().canonicalize().unwrap();
        let workspace = canonical_root.join("workspace");
        let private_tmp = canonical_root.join("tmp");
        let relay_dir = canonical_root.join("relay");
        fs::create_dir(&workspace).unwrap();
        fs::create_dir(&private_tmp).unwrap();
        fs::create_dir(&relay_dir).unwrap();
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&private_tmp, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&relay_dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            _root: root,
            workspace,
            private_tmp,
            relay_dir,
        }
    }

    fn base_config(&self, backend: LocalProBackendV1) -> HectorLocalProConfigV1 {
        let pki = shared_pki();
        let container = match backend {
            LocalProBackendV1::DockerRootless | LocalProBackendV1::PodmanRootless => {
                Some(ContainerBackendOptionsV1 {
                    image: "agentsandbox-worker:local-pro".to_owned(),
                    runtime_program: None,
                    user: "65532:65532".to_owned(),
                    loopback_egress_network: None,
                })
            }
            _ => None,
        };
        let bubblewrap = match backend {
            LocalProBackendV1::LinuxBubblewrap => Some(BubblewrapBackendOptionsV1 {
                bwrap_program: None,
                seccomp_fd: 3,
                local_inference_socket: Some(self.relay_dir.join("ollama.sock")),
            }),
            _ => None,
        };
        let local_relay_socket = match backend {
            LocalProBackendV1::MacosSeatbelt | LocalProBackendV1::LinuxBubblewrap => {
                Some(self.relay_dir.join("hector-mtls.sock"))
            }
            _ => None,
        };
        HectorLocalProConfigV1 {
            schema_version: HECTOR_LOCAL_PRO_SCHEMA_VERSION,
            allow_external: false,
            backend,
            worker_identity: WorkerIdentityBindingV1 {
                account_id: "acct-operator-01".to_owned(),
                tenant_id: "tenant-local-pro-01".to_owned(),
                generation: 1,
            },
            hector_channel: HectorMtlsChannelV1 {
                endpoint: "https://hector-pull.example.invalid:443/internal/v1/worker-missions"
                    .to_owned(),
                ca_bundle_path: pki.ca_bundle.clone(),
                client_cert_path: pki.client_cert.clone(),
                client_key_path: pki.client_key.clone(),
                pinned_server_sha256: Some(
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_owned(),
                ),
                local_relay_socket,
                local_relay_port: None,
            },
            local_inference: LocalInferenceConfigV1 {
                runtime: LocalInferenceRuntimeV1::Ollama,
                endpoint: "http://127.0.0.1:11434".to_owned(),
                model: "qwen2.5-coder:3b".to_owned(),
            },
            workspace_root: self.workspace.clone(),
            private_temp_dir: self.private_tmp.clone(),
            limits: ResourceLimitsV1 {
                timeout_seconds: 15,
                memory_mb: 1024,
                pids_limit: 64,
                tmpfs_mb: 128,
                cpu_cores: Some(2),
            },
            extra_env: BTreeMap::new(),
            container,
            bubblewrap,
        }
    }

    fn write_config(&self, name: &str, cfg: &HectorLocalProConfigV1) -> PathBuf {
        let path = self.relay_dir.join(name);
        fs::write(&path, serde_json::to_vec_pretty(cfg).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

#[test]
fn closed_schema_rejects_unknown_fields() {
    let fixture = TestFixture::new();
    let cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    let mut value = serde_json::to_value(&cfg).unwrap();
    value.as_object_mut().unwrap().insert(
        "tls_insecure_skip_verify".to_owned(),
        serde_json::json!(true),
    );
    let res: Result<HectorLocalProConfigV1, _> = serde_json::from_value(value);
    assert!(
        res.is_err(),
        "unknown field (e.g. TLS bypass flag) must be rejected by deny_unknown_fields"
    );

    let mut value2 = serde_json::to_value(&cfg).unwrap();
    value2["hector_channel"]
        .as_object_mut()
        .unwrap()
        .insert("inbound_listen_port".to_owned(), serde_json::json!(8080));
    let res2: Result<HectorLocalProConfigV1, _> = serde_json::from_value(value2);
    assert!(
        res2.is_err(),
        "unknown inbound listening field must be rejected by deny_unknown_fields"
    );
}

#[test]
fn allow_external_true_is_refused_fail_closed() {
    let fixture = TestFixture::new();
    let mut cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    cfg.allow_external = true;
    let err = cfg
        .validate()
        .expect_err("allow_external=true must fail closed");
    let msg = err.to_string();
    assert!(
        msg.contains("allow_external=false"),
        "expected allow_external=false refusal, got: {msg}"
    );
}

#[test]
fn hector_channel_enforces_https_mtls_and_0600_key_permissions() {
    let fixture = TestFixture::new();

    // 1. Plaintext http:// refused
    let mut cfg_http = fixture.base_config(LocalProBackendV1::DockerRootless);
    cfg_http.hector_channel.endpoint =
        "http://hector-pull.example.invalid:8443/internal/v1/worker-missions".to_owned();
    let err = cfg_http
        .validate()
        .expect_err("plaintext http:// Hector channel must be refused");
    assert!(err.to_string().contains("https://"));

    // 2. Client key with lax permissions (0644) refused
    let lax_key = fixture.relay_dir.join("lax-client.key");
    fs::copy(&shared_pki().client_key, &lax_key).unwrap();
    fs::set_permissions(&lax_key, fs::Permissions::from_mode(0o644)).unwrap();
    let mut cfg_lax = fixture.base_config(LocalProBackendV1::DockerRootless);
    cfg_lax.hector_channel.client_key_path = lax_key;
    let err = cfg_lax
        .validate()
        .expect_err("client key with 0644 permissions must be refused");
    assert!(
        err.to_string().contains("0600"),
        "expected 0600 refusal, got: {err}"
    );

    // 3. Symlinked client key refused
    let symlink_key = fixture.relay_dir.join("symlink-client.key");
    std::os::unix::fs::symlink(&shared_pki().client_key, &symlink_key).unwrap();
    let mut cfg_sym = fixture.base_config(LocalProBackendV1::DockerRootless);
    cfg_sym.hector_channel.client_key_path = symlink_key;
    assert!(
        cfg_sym.validate().is_err(),
        "symlinked client key must be refused"
    );

    // 4. Client key placed inside workspace refused (Worker Zero-Secret)
    let leaked_key = fixture.workspace.join("client.key");
    fs::copy(&shared_pki().client_key, &leaked_key).unwrap();
    fs::set_permissions(&leaked_key, fs::Permissions::from_mode(0o600)).unwrap();
    let mut cfg_ws_key = fixture.base_config(LocalProBackendV1::DockerRootless);
    cfg_ws_key.hector_channel.client_key_path = leaked_key;
    let err = cfg_ws_key
        .validate()
        .expect_err("client key inside workspace must be refused");
    assert!(err.to_string().contains("workspace_root"));

    // 5. MacosSeatbelt without local relay for non-loopback Hector endpoint refused (no *:443 wildcard!)
    let mut cfg_no_relay = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    cfg_no_relay.hector_channel.local_relay_socket = None;
    cfg_no_relay.hector_channel.local_relay_port = None;
    let err = cfg_no_relay
        .validate()
        .expect_err("MacosSeatbelt must refuse non-loopback Hector endpoint without local relay");
    assert!(err.to_string().contains("local_relay_socket"));
}

#[test]
fn local_inference_accepts_loopback_only_and_refuses_all_external_llms() {
    let fixture = TestFixture::new();

    // Valid loopback endpoints (Ollama & llama.cpp on 127.0.0.1, ::1, localhost)
    for (runtime, endpoint) in [
        (LocalInferenceRuntimeV1::Ollama, "http://127.0.0.1:11434"),
        (LocalInferenceRuntimeV1::LlamaCpp, "http://[::1]:8080"),
        (LocalInferenceRuntimeV1::Ollama, "http://localhost:11434"),
        (LocalInferenceRuntimeV1::LlamaCpp, "https://127.0.0.1:8443"),
    ] {
        let mut cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
        cfg.local_inference.runtime = runtime;
        cfg.local_inference.endpoint = endpoint.to_owned();
        assert!(
            cfg.validate().is_ok(),
            "loopback endpoint {endpoint} should be accepted"
        );
    }

    // Forbidden external LLM APIs -> zero Cloud fallback
    for external in [
        "https://api.openai.com:443/v1",
        "https://api.anthropic.com:443/v1",
        "https://openrouter.ai:443/api/v1",
        "https://generativelanguage.googleapis.com:443/v1beta",
        "https://api.mistral.ai:443/v1",
        "https://api.cohere.ai:443/v1",
        "https://api.groq.com:443/openai/v1",
        "https://api.deepseek.com:443/v1",
        "https://api.x.ai:443/v1",
        "https://my-corp.openai.azure.com:443/openai",
        "https://bedrock-runtime.eu-west-3.amazonaws.com:443",
    ] {
        let mut cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
        cfg.local_inference.endpoint = external.to_owned();
        let err = cfg
            .validate()
            .expect_err(&format!("external LLM {external} must be refused"));
        assert!(
            err.to_string().contains("external LLM API"),
            "expected external LLM refusal for {external}, got: {err}"
        );
    }

    // Non-loopback LAN / metadata / missing-port endpoints refused
    for bad in [
        "http://192.168.1.50:11434",
        "http://10.0.0.2:8080",
        "http://169.254.169.254:80",
        "http://ollama.internal:11434",
        "http://127.0.0.1", // missing explicit port!
    ] {
        let mut cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
        cfg.local_inference.endpoint = bad.to_owned();
        assert!(
            cfg.validate().is_err(),
            "non-loopback or portless endpoint {bad} must be refused"
        );
    }

    assert!(is_forbidden_external_llm_host("api.openai.com"));
    assert!(is_forbidden_external_llm_host("openrouter.ai"));
    assert!(!is_forbidden_external_llm_host("127.0.0.1"));
}

#[test]
fn two_channel_outbound_egress_evaluator_allows_only_hector_and_local_loopback() {
    let fixture = TestFixture::new();
    let cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    let validated = cfg.validate().unwrap();

    // Channel (a): exact pinned HTTPS Hector endpoint allowed
    assert_eq!(
        evaluate_outbound_target(
            &validated,
            "https://hector-pull.example.invalid:443/internal/v1/worker-missions/fetch"
        ),
        EgressVerdictV1::AllowHectorMtls {
            host: "hector-pull.example.invalid".to_owned(),
            port: 443,
        }
    );
    // Plaintext to Hector refused
    assert!(matches!(
        evaluate_outbound_target(&validated, "http://hector-pull.example.invalid:443/fetch"),
        EgressVerdictV1::Deny { .. }
    ));

    // Channel (b): exact local loopback inference port allowed
    assert_eq!(
        evaluate_outbound_target(&validated, "http://127.0.0.1:11434/api/generate"),
        EgressVerdictV1::AllowLocalLoopbackInference {
            host: "127.0.0.1".to_owned(),
            port: 11434,
        }
    );

    // Everything else denied: external LLM, arbitrary internet, cloud metadata, other loopback port
    for denied in [
        "https://api.openai.com/v1/chat/completions",
        "https://api.anthropic.com/v1/messages",
        "https://openrouter.ai/api/v1/chat/completions",
        "https://example.com/exfil",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8787/control",
        "https://hector-pull.example.invalid:8443/other-port",
    ] {
        assert!(
            matches!(
                evaluate_outbound_target(&validated, denied),
                EgressVerdictV1::Deny { .. }
            ),
            "target {denied} must be denied"
        );
    }
}

#[test]
fn worker_zero_secret_scrubs_ambient_secrets_and_refuses_injected_api_keys() {
    let fixture = TestFixture::new();

    // 1. Explicit injection of forbidden LLM keys or OAuth tokens into extra_env fails closed
    for secret_key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "GEMINI_API_KEY",
        "MISTRAL_API_KEY",
        "COHERE_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "GOOGLE_OAUTH_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "CUSTOM_VENDOR_API_KEY",
        "HTTP_PROXY",
    ] {
        assert!(is_forbidden_secret_env_key(secret_key));
        let mut cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
        cfg.extra_env
            .insert(secret_key.to_owned(), "dummy-value".to_owned());
        let err = cfg
            .validate()
            .expect_err(&format!("extra_env key {secret_key} must be refused"));
        assert!(
            err.to_string().contains("Worker Zero-Secret"),
            "expected Worker Zero-Secret refusal for {secret_key}, got: {err}"
        );
    }

    // 2. Disguised key name carrying an API token prefix (`sk-ant-...`) is also refused without echoing value
    let mut cfg_val = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    let synthetic_secret = "sk-ant-api03-NOTAREALSECRET000000";
    cfg_val
        .extra_env
        .insert("BENIGN_LOOKING_VAR".to_owned(), synthetic_secret.to_owned());
    let err = cfg_val
        .validate()
        .expect_err("token-shaped value must be refused");
    assert!(!err.to_string().contains(synthetic_secret));

    // 3. Ambient secrets are scrubbed from child env and reported by KEY NAME ONLY
    let cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    let validated = cfg.validate().unwrap();
    let ambient = vec![
        "PATH",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "GEMINI_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "USER",
    ];
    let zs = build_zero_secret_environment(&validated, ambient, "/tmp", "/tmp").unwrap();
    assert_eq!(
        zs.scrubbed_ambient_keys,
        vec![
            "ANTHROPIC_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "GEMINI_API_KEY",
            "OPENAI_API_KEY",
            "OPENROUTER_API_KEY",
        ]
    );
    assert!(!zs.env.contains_key("OPENAI_API_KEY"));
    assert!(!zs.env.contains_key("ANTHROPIC_API_KEY"));
    assert!(!zs.env.contains_key("OPENROUTER_API_KEY"));
    assert!(!zs.env.contains_key("GEMINI_API_KEY"));
    assert!(!zs.env.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
    assert_eq!(
        zs.env
            .get("HECTOR_LOCAL_PRO_ALLOW_EXTERNAL")
            .map(String::as_str),
        Some("false")
    );
}

#[test]
fn workspace_rejects_symlinks_and_parent_traversal() {
    let fixture = TestFixture::new();

    // Traversal refused
    let mut cfg_trav = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    cfg_trav.workspace_root = fixture.workspace.join("..").join("workspace");
    assert!(cfg_trav.validate().is_err());

    // Symlinked workspace refused
    let sym_ws = fixture.relay_dir.join("ws-link");
    std::os::unix::fs::symlink(&fixture.workspace, &sym_ws).unwrap();
    let mut cfg_sym = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    cfg_sym.workspace_root = sym_ws;
    assert!(cfg_sym.validate().is_err());

    // World-writable private_temp_dir refused
    let lax_tmp = fixture.relay_dir.join("lax-tmp");
    fs::create_dir(&lax_tmp).unwrap();
    fs::set_permissions(&lax_tmp, fs::Permissions::from_mode(0o777)).unwrap();
    let mut cfg_tmp = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    cfg_tmp.private_temp_dir = lax_tmp;
    assert!(cfg_tmp.validate().is_err());
}

#[test]
fn docker_and_podman_rootless_plans_enforce_hardened_non_interactive_flags() {
    let fixture = TestFixture::new();
    for backend in [
        LocalProBackendV1::DockerRootless,
        LocalProBackendV1::PodmanRootless,
    ] {
        let cfg = fixture.base_config(backend);
        let validated = cfg.validate().unwrap();
        let plan = plan_confined_execution_with_ambient_keys(
            &validated,
            &["/usr/bin/unleash".to_owned(), "worker".to_owned()],
            ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"],
        )
        .unwrap();

        assert!(!plan.allow_external);
        assert!(plan.non_interactive);
        assert_eq!(plan.inbound_ports_opened, 0);
        assert!(plan.plan_sha256.starts_with("sha256:"));

        let ConfinementBackendPlanV1::Container(c) = &plan.backend_plan else {
            panic!("expected container plan for {:?}", backend);
        };
        assert!(c.read_only_rootfs);
        assert!(c.cap_drop_all);
        assert!(c.no_new_privileges);
        assert!(!c.host_home_mounted);
        assert_eq!(c.network_mode, "none");
        assert!(c.argv.contains(&"--rm".to_owned()));
        assert!(c.argv.contains(&"--interactive=false".to_owned()));
        assert!(c.argv.contains(&"--read-only".to_owned()));
        assert!(c.argv.contains(&"--cap-drop=ALL".to_owned()));
        assert!(
            c.argv
                .contains(&"--security-opt=no-new-privileges:true".to_owned())
        );
        assert!(c.argv.contains(&"--network=none".to_owned()));
        assert!(c.argv.contains(&"--pids-limit=64".to_owned()));
        assert!(c.argv.contains(&"--memory=1024m".to_owned()));
        assert!(c.argv.contains(&"--memory-swap=1024m".to_owned()));
        assert!(c.argv.contains(&"--user=65532:65532".to_owned()));
        assert!(
            !c.argv
                .iter()
                .any(|a| a == "-t" || a == "--tty" || a == "-it")
        );
        assert!(!c.argv.iter().any(|a| a.contains("OPENAI_API_KEY")));
        assert!(!c.argv.iter().any(|a| a.contains("docker.sock")));
    }

    // Root container user (0:0) and host network are refused fail-closed
    let mut cfg_root = fixture.base_config(LocalProBackendV1::DockerRootless);
    cfg_root.container.as_mut().unwrap().user = "0:0".to_owned();
    assert!(cfg_root.validate().is_err());

    let mut cfg_hostnet = fixture.base_config(LocalProBackendV1::PodmanRootless);
    cfg_hostnet
        .container
        .as_mut()
        .unwrap()
        .loopback_egress_network = Some("host".to_owned());
    assert!(cfg_hostnet.validate().is_err());
}

#[test]
fn linux_bubblewrap_plan_includes_namespaces_seccomp_bpf_and_isolated_netns() {
    let fixture = TestFixture::new();
    let cfg = fixture.base_config(LocalProBackendV1::LinuxBubblewrap);
    let validated = cfg.validate().unwrap();
    let plan = plan_confined_execution_with_ambient_keys(
        &validated,
        &["/bin/echo".to_owned(), "bwrap-test".to_owned()],
        ["OPENROUTER_API_KEY"],
    )
    .unwrap();

    let ConfinementBackendPlanV1::LinuxBubblewrap(bw) = &plan.backend_plan else {
        panic!("expected LinuxBubblewrap plan");
    };
    assert!(bw.network_namespace_isolated);
    assert_eq!(bw.seccomp_fd, 3);
    assert!(bw.argv.contains(&"--unshare-all".to_owned()));
    assert!(bw.argv.contains(&"--die-with-parent".to_owned()));
    assert!(bw.argv.contains(&"--new-session".to_owned()));
    assert!(bw.argv.contains(&"--clearenv".to_owned()));
    assert!(bw.argv.contains(&"--ro-bind".to_owned()));
    assert!(bw.argv.contains(&"--tmpfs".to_owned()));
    assert!(bw.argv.contains(&"--seccomp".to_owned()));
    assert!(!bw.argv.contains(&"--share-net".to_owned()));
    assert_eq!(bw.mounted_local_proxy_sockets.len(), 2);

    // Verify compiled BPF bytecode for both x86_64 and aarch64
    for arch in [LinuxSeccompArch::X86_64, LinuxSeccompArch::Aarch64] {
        let bpf = build_seccomp_bpf_filter(arch);
        assert_eq!(bpf.bytecode.len(), bpf.instruction_count * 8);
        assert!(bpf.denied_syscalls.contains(&"ptrace".to_owned()));
        assert!(bpf.denied_syscalls.contains(&"mount".to_owned()));
        assert!(bpf.denied_syscalls.contains(&"listen".to_owned()));
        assert!(bpf.denied_syscalls.contains(&"accept4".to_owned()));
        assert!(bpf.sha256.starts_with("sha256:"));
    }
}

#[test]
fn seatbelt_profile_enforces_deny_default_loopback_only_and_sensitive_path_denies() {
    let fixture = TestFixture::new();
    let cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    let validated = cfg.validate().unwrap();
    let profile = generate_seatbelt_profile(&validated).unwrap();

    assert!(profile.sbpl.contains("(version 1)"));
    assert!(profile.sbpl.contains("(deny default)"));
    assert!(profile.sbpl.contains("(deny network-inbound)"));
    assert!(profile.sbpl.contains("(deny network-bind)"));
    assert!(
        profile
            .sbpl
            .contains(r#"(allow network-outbound (remote tcp "localhost:11434"))"#)
    );
    assert!(profile.sbpl.contains("remote unix-socket (path-literal"));
    assert!(
        !profile.sbpl.contains(r#"remote tcp "*:"#),
        "wildcard remote TCP must NEVER appear in Seatbelt profile"
    );
    for needle in [
        r#"/\.[sS][sS][hH]($|/)"#,
        r#"/\.[aA][wW][sS]($|/)"#,
        r#"/\.[gG][nN][uU][pP][gG]($|/)"#,
        r#"/[lL][iI][bB][rR][aA][rR][yY]/[kK][eE][yY][cC][hH][aA][iI][nN][sS]($|/)"#,
        r#"/\.[eE][nN][vV]($|/|\.|[rR][cC]$|[-a-zA-Z0-9_])"#,
    ] {
        assert!(
            profile.sbpl.contains(needle),
            "Seatbelt profile missing sensitive deny rule {needle}"
        );
    }
    // Client private key must be explicitly denied to worker
    assert!(
        profile
            .sbpl
            .contains(&validated.client_key_path.to_string_lossy().to_string())
    );
}

#[tokio::test]
async fn fail_closed_when_backend_unavailable_never_falls_back_to_host() {
    let fixture = TestFixture::new();
    // On macOS, LinuxBubblewrap is unavailable; on Linux, MacosSeatbelt is unavailable.
    let unavailable_backend = if cfg!(target_os = "macos") {
        LocalProBackendV1::LinuxBubblewrap
    } else {
        LocalProBackendV1::MacosSeatbelt
    };
    let cfg = fixture.base_config(unavailable_backend);
    let validated = cfg.validate().unwrap();
    let avail = check_backend_availability(&validated);
    assert!(!avail.available);

    let marker = fixture.workspace.join("should-never-exist.txt");
    let err = run_confined_execution(
        &validated,
        &[
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            format!("touch {}", marker.display()),
        ],
    )
    .await
    .expect_err("unavailable backend must fail closed");
    assert!(
        err.to_string()
            .contains("never falling back to unconfined host execution"),
        "unexpected error: {err}"
    );
    assert!(
        !marker.exists(),
        "command MUST NOT have executed on unconfined host"
    );
}

/// LIVE macOS Apple Silicon Seatbelt kernel confinement verification!
#[cfg(target_os = "macos")]
#[tokio::test]
async fn live_macos_seatbelt_allows_benign_and_blocks_secrets_writes_and_network() {
    use std::net::TcpListener;

    let fixture = TestFixture::new();
    // Bind two real local TCP listeners: one is the authorized local inference port,
    // the second is an unauthorized loopback port that Seatbelt MUST block.
    let allowed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed_listener.local_addr().unwrap().port();
    let blocked_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked_port = blocked_listener.local_addr().unwrap().port();

    let mut cfg = fixture.base_config(LocalProBackendV1::MacosSeatbelt);
    cfg.local_inference.endpoint = format!("http://127.0.0.1:{allowed_port}");
    cfg.limits.timeout_seconds = 5;
    let validated = cfg.validate().unwrap();

    // Seed an authorized file AND a forbidden `.env` file inside the workspace,
    // plus an outside-workspace directory where writes MUST fail.
    let ok_file = fixture.workspace.join("hello.txt");
    let dotenv_file = fixture.workspace.join(".env");
    fs::write(&ok_file, "hector-local-pro-benign\n").unwrap();
    fs::write(&dotenv_file, "OPENAI_API_KEY=sk-forbidden-secret\n").unwrap();

    let outside_dir = tempfile::Builder::new()
        .prefix("hector-outside-")
        .tempdir()
        .unwrap();
    let outside_canonical = outside_dir.path().canonicalize().unwrap();
    let outside_secret = outside_canonical.join("host-secret.txt");
    fs::write(&outside_secret, "top-secret-outside-workspace\n").unwrap();

    // 1. Benign read of workspace file + clean env (zero-secret) succeeds!
    let benign = run_confined_execution(
        &validated,
        &[
            "/bin/cat".to_owned(),
            ok_file.to_string_lossy().into_owned(),
        ],
    )
    .await
    .unwrap();
    assert_eq!(benign.exit_code, Some(0), "stderr: {}", benign.stderr);
    assert!(!benign.timed_out);
    assert_eq!(benign.stdout, "hector-local-pro-benign\n");

    // 2. Non-interactive stdin closed (EOF immediately) & Worker Zero-Secret env verified!
    let env_check = run_confined_execution(&validated, &["/usr/bin/env".to_owned()])
        .await
        .unwrap();
    assert_eq!(env_check.exit_code, Some(0));
    assert!(
        env_check
            .stdout
            .contains("HECTOR_LOCAL_PRO_ALLOW_EXTERNAL=false")
    );
    assert!(!env_check.stdout.contains("OPENAI_API_KEY="));
    assert!(!env_check.stdout.contains("ANTHROPIC_API_KEY="));
    assert!(!env_check.stdout.contains("OPENROUTER_API_KEY="));

    // 3. Authorized write inside workspace succeeds
    let workspace_out = fixture.workspace.join("created.txt");
    let write_ok = run_confined_execution(
        &validated,
        &[
            "/bin/cp".to_owned(),
            ok_file.to_string_lossy().into_owned(),
            workspace_out.to_string_lossy().into_owned(),
        ],
    )
    .await
    .unwrap();
    assert_eq!(write_ok.exit_code, Some(0), "stderr: {}", write_ok.stderr);
    assert!(workspace_out.is_file());

    // 4. Forbidden `.env` read INSIDE workspace is BLOCKED by Seatbelt kernel!
    let dotenv_attempt = run_confined_execution(
        &validated,
        &[
            "/bin/cat".to_owned(),
            dotenv_file.to_string_lossy().into_owned(),
        ],
    )
    .await
    .unwrap();
    assert_ne!(
        dotenv_attempt.exit_code,
        Some(0),
        "Seatbelt MUST block reading .env inside workspace"
    );
    assert!(!dotenv_attempt.stdout.contains("sk-forbidden-secret"));

    // 5. Forbidden read of file OUTSIDE authorized workspace is BLOCKED by Seatbelt!
    let outside_read = run_confined_execution(
        &validated,
        &[
            "/bin/cat".to_owned(),
            outside_secret.to_string_lossy().into_owned(),
        ],
    )
    .await
    .unwrap();
    assert_ne!(
        outside_read.exit_code,
        Some(0),
        "Seatbelt MUST block reading files outside workspace"
    );
    assert!(!outside_read.stdout.contains("top-secret-outside-workspace"));

    // 6. Forbidden write OUTSIDE authorized workspace is BLOCKED by Seatbelt!
    let outside_write_target = outside_canonical.join("escaped.txt");
    let outside_write = run_confined_execution(
        &validated,
        &[
            "/bin/cp".to_owned(),
            ok_file.to_string_lossy().into_owned(),
            outside_write_target.to_string_lossy().into_owned(),
        ],
    )
    .await
    .unwrap();
    assert_ne!(
        outside_write.exit_code,
        Some(0),
        "Seatbelt MUST block writing outside workspace"
    );
    assert!(!outside_write_target.exists());

    // 7. Forbidden read of mTLS client private key is BLOCKED by Seatbelt!
    let key_read = run_confined_execution(
        &validated,
        &[
            "/bin/cat".to_owned(),
            validated.client_key_path.to_string_lossy().into_owned(),
        ],
    )
    .await
    .unwrap();
    assert_ne!(
        key_read.exit_code,
        Some(0),
        "Seatbelt MUST block reading mTLS client private key"
    );
    assert!(!key_read.stdout.contains("PRIVATE KEY"));

    // 8. Network enforcement:
    //    (a) Allowed loopback inference port SUCCEEDS
    let net_allowed = run_confined_execution(
        &validated,
        &[
            "/usr/bin/nc".to_owned(),
            "-z".to_owned(),
            "-w".to_owned(),
            "2".to_owned(),
            "127.0.0.1".to_owned(),
            allowed_port.to_string(),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        net_allowed.exit_code,
        Some(0),
        "allowed local loopback inference port {allowed_port} must succeed; stderr={}",
        net_allowed.stderr
    );

    //    (b) Disallowed loopback port is BLOCKED
    let net_blocked = run_confined_execution(
        &validated,
        &[
            "/usr/bin/nc".to_owned(),
            "-z".to_owned(),
            "-w".to_owned(),
            "2".to_owned(),
            "127.0.0.1".to_owned(),
            blocked_port.to_string(),
        ],
    )
    .await
    .unwrap();
    assert_ne!(
        net_blocked.exit_code,
        Some(0),
        "unauthorized port {blocked_port} MUST be blocked by Seatbelt"
    );

    //    (c) Inbound listening bind is BLOCKED
    let bind_blocked = run_confined_execution(
        &validated,
        &[
            "/usr/bin/nc".to_owned(),
            "-l".to_owned(),
            "127.0.0.1".to_owned(),
            "0".to_owned(),
        ],
    )
    .await
    .unwrap();
    assert_ne!(
        bind_blocked.exit_code,
        Some(0),
        "inbound listening bind MUST be blocked by Seatbelt"
    );

    // 9. Bounded timeout enforcement kills hung non-interactive child cleanly
    let mut cfg_timeout = cfg.clone();
    cfg_timeout.limits.timeout_seconds = 1;
    let validated_timeout = cfg_timeout.validate().unwrap();
    let timed = run_confined_execution(
        &validated_timeout,
        &["/bin/sleep".to_owned(), "10".to_owned()],
    )
    .await
    .unwrap();
    assert!(
        timed.timed_out,
        "expected confined sleep to time out cleanly"
    );
    assert_eq!(timed.exit_code, None);

    drop(allowed_listener);
    drop(blocked_listener);
}

#[test]
fn cli_local_pro_validate_plan_and_run_and_standalone_independence() {
    let fixture = TestFixture::new();
    let bin = env!("CARGO_BIN_EXE_agentsandbox");

    // Mode 1 Standalone remains 100% independent without local-pro
    let ver = Command::new(bin)
        .args(["version", "--json"])
        .stdin(Stdio::null())
        .output()
        .expect("run agentsandbox version --json");
    assert!(ver.status.success());

    let backend = if cfg!(target_os = "macos") {
        LocalProBackendV1::MacosSeatbelt
    } else {
        LocalProBackendV1::DockerRootless
    };
    let cfg = fixture.base_config(backend);
    let cfg_path = fixture.write_config("valid-local-pro.json", &cfg);

    // 1. `agentsandbox local-pro validate --config <path>`
    let secret_sentinel = "sk-ant-ambient-secret-must-never-appear-in-cli-output";
    let validate_out = Command::new(bin)
        .env("ANTHROPIC_API_KEY", secret_sentinel)
        .args(["local-pro", "validate", "--config"])
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .output()
        .expect("run local-pro validate");
    assert!(
        validate_out.status.success(),
        "validate stderr: {}",
        String::from_utf8_lossy(&validate_out.stderr)
    );
    let stdout = String::from_utf8(validate_out.stdout).unwrap();
    assert!(!stdout.contains(secret_sentinel));
    assert!(!stdout.contains("PRIVATE KEY"));
    let verdict: ValidationVerdictV1 = serde_json::from_str(&stdout).unwrap();
    assert!(verdict.valid);
    assert!(!verdict.allow_external);
    assert!(verdict.non_interactive);
    assert_eq!(verdict.inbound_ports_opened, 0);
    assert!(verdict.client_key_permissions_verified);
    assert!(!verdict.egress.external_llm_cloud_fallback);

    // Also verify load_config_file + build_validation_verdict parity
    let reloaded = load_config_file(&cfg_path).unwrap().validate().unwrap();
    assert_eq!(
        build_validation_verdict(&reloaded).ca_bundle_sha256,
        verdict.ca_bundle_sha256
    );

    // 2. `agentsandbox local-pro validate` refuses `allow_external=true`
    let mut bad_cfg = cfg.clone();
    bad_cfg.allow_external = true;
    let bad_path = fixture.write_config("bad-allow-external.json", &bad_cfg);
    let bad_out = Command::new(bin)
        .args(["local-pro", "validate", "--config"])
        .arg(&bad_path)
        .stdin(Stdio::null())
        .output()
        .expect("run local-pro validate on bad config");
    assert!(!bad_out.status.success());

    // 3. `agentsandbox local-pro plan --config <path> -- /bin/echo plan-ok`
    let plan_out = Command::new(bin)
        .env("OPENAI_API_KEY", secret_sentinel)
        .args(["local-pro", "plan", "--config"])
        .arg(&cfg_path)
        .args(["--", "/bin/echo", "plan-ok"])
        .stdin(Stdio::null())
        .output()
        .expect("run local-pro plan");
    assert!(
        plan_out.status.success(),
        "plan stderr: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json = String::from_utf8(plan_out.stdout).unwrap();
    assert!(!plan_json.contains(secret_sentinel));
    let plan_val: serde_json::Value = serde_json::from_str(&plan_json).unwrap();
    assert_eq!(plan_val["allow_external"], serde_json::json!(false));
    assert_eq!(plan_val["non_interactive"], serde_json::json!(true));
    assert_eq!(plan_val["inbound_ports_opened"], serde_json::json!(0));
    assert!(
        plan_val["scrubbed_ambient_secret_keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "OPENAI_API_KEY")
    );
    // Ensure plan mutated nothing in workspace
    assert_eq!(fs::read_dir(&fixture.workspace).unwrap().count(), 0);

    // Also confirm pure API plan matches
    let api_plan =
        plan_confined_execution(&reloaded, &["/bin/echo".into(), "plan-ok".into()]).unwrap();
    assert!(!api_plan.allow_external);

    // 4. `agentsandbox local-pro run --config <path> -- /bin/echo hector-local-pro-live` (on macOS Seatbelt)
    #[cfg(target_os = "macos")]
    {
        let run_out = Command::new(bin)
            .env("OPENAI_API_KEY", secret_sentinel)
            .args(["local-pro", "run", "--config"])
            .arg(&cfg_path)
            .args(["--", "/bin/echo", "hector-local-pro-live"])
            .stdin(Stdio::null())
            .output()
            .expect("run local-pro run");
        assert!(
            run_out.status.success(),
            "run stderr: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        let run_json = String::from_utf8(run_out.stdout).unwrap();
        assert!(!run_json.contains(secret_sentinel));
        let outcome: LocalProRunOutcomeV1 = serde_json::from_str(&run_json).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(!outcome.timed_out);
        assert!(!outcome.allow_external);
        assert!(outcome.non_interactive);
        assert_eq!(outcome.stdout, "hector-local-pro-live\n");
        assert!(
            outcome
                .scrubbed_ambient_secret_keys
                .contains(&"OPENAI_API_KEY".to_owned())
        );

        // Verify `local-pro run` does not leak OPENAI_API_KEY inside the confined process
        let env_run = Command::new(bin)
            .env("OPENAI_API_KEY", secret_sentinel)
            .args(["local-pro", "run", "--config"])
            .arg(&cfg_path)
            .args(["--", "/usr/bin/env"])
            .stdin(Stdio::null())
            .output()
            .expect("run local-pro run /usr/bin/env");
        assert!(env_run.status.success());
        let env_outcome: LocalProRunOutcomeV1 = serde_json::from_slice(&env_run.stdout).unwrap();
        assert!(!env_outcome.stdout.contains(secret_sentinel));
        assert!(!env_outcome.stdout.contains("OPENAI_API_KEY="));
    }

    let _ = Path::new(&cfg_path);
}

/// OPUS-109: a `loopback_egress_network` the engine does not report `Internal=true`
/// (e.g. a plain `docker network create mynet` bridge) must be refused before `run`.
#[tokio::test]
async fn opus_109_container_run_refuses_non_internal_loopback_egress_network() {
    let fixture = TestFixture::new();
    let run_marker = fixture.relay_dir.join("engine-run-invoked");
    let engine = fixture.relay_dir.join("fake-docker");
    fs::write(
        &engine,
        format!(
            "#!/bin/sh\ncase \"$1 $2\" in\n\
             'info --format') echo '[\"name=rootless\"]' ;;\n\
             'network inspect') if [ \"$5\" = agentnet ]; then echo true; else echo false; fi ;;\n\
             run*) : > '{}' ;;\n\
             *) exit 64 ;;\n\
             esac\n",
            run_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let validated_with_network = |network: &str| {
        let mut cfg = fixture.base_config(LocalProBackendV1::DockerRootless);
        let container = cfg.container.as_mut().unwrap();
        container.runtime_program = Some(engine.clone());
        container.loopback_egress_network = Some(network.to_owned());
        cfg.validate().unwrap()
    };
    let command = ["/bin/true".to_owned()];

    let refused = run_confined_execution(&validated_with_network("mynet"), &command).await;
    assert!(
        !run_marker.exists(),
        "engine `run` must never start on the non-internal network `mynet`"
    );
    let err = refused.expect_err("non-internal loopback_egress_network must fail closed");
    assert!(
        err.to_string().contains("is not internal"),
        "unexpected error: {err}"
    );

    let outcome = run_confined_execution(&validated_with_network("agentnet"), &command)
        .await
        .expect("an internal network must still run");
    assert_eq!(outcome.exit_code, Some(0));
    assert!(
        run_marker.exists(),
        "engine `run` must start on the internal network `agentnet`"
    );
}
