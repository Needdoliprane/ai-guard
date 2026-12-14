//! Closed, strictly opt-in configuration schema for `Hector Local Pro` (`AIFM-032` / `HCT-098`..`100`).
//!
//! `Mode 1 Standalone` (Apache-2.0) remains 100% independent when `local-pro` is not invoked.
//! Every invariant here fails closed:
//! - `allow_external` MUST be `false` (any `true` value is refused).
//! - Outbound network is restricted exclusively to:
//!   (a) the pinned outbound mTLS channel to Hector / AIFM (`https://...`, explicit CA + client cert + `0600` key, zero inbound listening port), and
//!   (b) the local loopback inference runtime (`Ollama` or `llama.cpp`, strictly `127.0.0.1`, `::1`, or `localhost` on an explicit port — zero external LLM APIs, zero Cloud fallback).
//! - Worker environment is strictly zero-secret (external LLM API keys & OAuth tokens refused).
//! - Execution is strictly non-interactive (`stdin` null/closed, no TTY, bounded timeout/memory/pids, symlink-free workspace).

use crate::local_pro::egress::{
    ExternalLlmBlockReason, ParsedHectorEndpoint, ParsedLocalInferenceEndpoint,
    validate_extra_env_zero_secret, validate_hector_https_endpoint,
    validate_local_inference_endpoint,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, pem::PemObject};

pub const HECTOR_LOCAL_PRO_SCHEMA_VERSION: u32 = 1;
pub const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;
const MAX_CERT_FILE_BYTES: u64 = 64 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;

pub const MAX_TIMEOUT_SECONDS: u64 = 3600;
pub const MIN_MEMORY_MB: u64 = 64;
pub const MAX_MEMORY_MB: u64 = 65_536;
pub const MIN_PIDS_LIMIT: u32 = 8;
pub const MAX_PIDS_LIMIT: u32 = 2048;
pub const MAX_TMPFS_MB: u64 = 4096;

/// Supported local confinement backends for `Hector Local Pro`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalProBackendV1 {
    DockerRootless,
    PodmanRootless,
    MacosSeatbelt,
    LinuxBubblewrap,
}

impl LocalProBackendV1 {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DockerRootless => "docker_rootless",
            Self::PodmanRootless => "podman_rootless",
            Self::MacosSeatbelt => "macos_seatbelt",
            Self::LinuxBubblewrap => "linux_bubblewrap",
        }
    }
}

/// Supported local-only inference runtimes (`ADR-17` / `HCT-098`..`100`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalInferenceRuntimeV1 {
    Ollama,
    LlamaCpp,
    LmStudio,
}

impl LocalInferenceRuntimeV1 {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ollama => "ollama",
            Self::LlamaCpp => "llama_cpp",
            Self::LmStudio => "lm_studio",
        }
    }
}

/// Paired personal worker identity bound by one-click pairing (`HCT-098`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerIdentityBindingV1 {
    pub account_id: String,
    pub tenant_id: String,
    pub generation: u64,
}

/// Pinned outbound-only mTLS channel to Hector Cloud B2C / AIFM C12.
/// Zero inbound listening ports are permitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HectorMtlsChannelV1 {
    /// Pinned `https://` pull endpoint (e.g. `https://hector.example.com:443/internal/v1/worker-missions`).
    pub endpoint: String,
    /// Explicit PEM CA bundle authenticating the Hector / AIFM server.
    pub ca_bundle_path: PathBuf,
    /// Explicit PEM client certificate chain bound to `(account_id, tenant_id, generation)`.
    pub client_cert_path: PathBuf,
    /// Explicit PEM client private key; MUST have Unix mode `0600` and MUST NOT be a symlink.
    pub client_key_path: PathBuf,
    /// Optional SHA-256 fingerprint pin (`sha256:<64 lowercase hex>`) for the server certificate.
    #[serde(default)]
    pub pinned_server_sha256: Option<String>,
    /// Optional Unix domain socket of the trusted local mTLS relay (outside the worker sandbox).
    #[serde(default)]
    pub local_relay_socket: Option<PathBuf>,
    /// Optional loopback TCP port of the trusted local mTLS relay (mutually exclusive with `local_relay_socket`).
    #[serde(default)]
    pub local_relay_port: Option<u16>,
}

/// Explicitly configured local loopback inference runtime (`Ollama` or `llama.cpp`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalInferenceConfigV1 {
    pub runtime: LocalInferenceRuntimeV1,
    /// Loopback URL (`http://127.0.0.1:<port>`, `http://[::1]:<port>`, `http://localhost:<port>`, or `https://` loopback).
    /// Non-loopback hosts and external LLM APIs are unconditionally refused.
    pub endpoint: String,
    /// Explicit local model identifier (non-empty, bounded, no control characters).
    pub model: String,
}

/// Bounded execution resource limits (non-interactive, fail-closed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimitsV1 {
    pub timeout_seconds: u64,
    pub memory_mb: u64,
    pub pids_limit: u32,
    #[serde(default = "default_tmpfs_mb")]
    pub tmpfs_mb: u64,
    #[serde(default)]
    pub cpu_cores: Option<u32>,
}

fn default_tmpfs_mb() -> u64 {
    256
}

/// Optional container-backend settings (used only when backend is `docker_rootless` or `podman_rootless`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerBackendOptionsV1 {
    /// Pinned local worker container image (e.g. `agentsandbox-worker@sha256:...` or explicit local tag).
    pub image: String,
    /// Explicit path to `docker` or `podman` binary (optional; resolved safely if omitted).
    #[serde(default)]
    pub runtime_program: Option<PathBuf>,
    /// Non-root `uid:gid` inside container (defaults to `65532:65532`; `0` / `root` refused).
    #[serde(default = "default_container_user")]
    pub user: String,
    /// Optional pre-configured loopback-only egress proxy network name.
    /// When omitted (default), `--network=none` is enforced. `host`, `bridge`, `default`, `container:*` are refused.
    /// Before each `run`, the engine must report it `Internal=true` (`network inspect`);
    /// otherwise the run is refused fail-closed.
    #[serde(default)]
    pub loopback_egress_network: Option<String>,
}

fn default_container_user() -> String {
    "65532:65532".to_owned()
}

/// Optional Linux bubblewrap backend settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BubblewrapBackendOptionsV1 {
    /// Explicit absolute path to `bwrap` binary (defaults to `/usr/bin/bwrap`).
    #[serde(default)]
    pub bwrap_program: Option<PathBuf>,
    /// File descriptor number passed to `--seccomp <fd>` (defaults to `3`, range `3..=31`).
    #[serde(default = "default_seccomp_fd")]
    pub seccomp_fd: u32,
    /// Optional local Unix socket for the local inference loopback proxy mounted into the isolated netns.
    #[serde(default)]
    pub local_inference_socket: Option<PathBuf>,
}

fn default_seccomp_fd() -> u32 {
    3
}

/// Closed top-level configuration for `Hector Local Pro` (`HCT-098`..`100`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HectorLocalProConfigV1 {
    pub schema_version: u32,
    /// Non-negotiable invariant: MUST be `false`. Any `true` value is refused fail-closed.
    pub allow_external: bool,
    pub backend: LocalProBackendV1,
    pub worker_identity: WorkerIdentityBindingV1,
    pub hector_channel: HectorMtlsChannelV1,
    pub local_inference: LocalInferenceConfigV1,
    /// Authorized workspace root directory (absolute, real directory, no symlinks or parent traversal).
    pub workspace_root: PathBuf,
    /// Dedicated private temporary directory (absolute, real `0700`/`0750` directory, no symlinks).
    pub private_temp_dir: PathBuf,
    pub limits: ResourceLimitsV1,
    /// Optional non-secret extra environment variables for the worker.
    /// Any key resembling an LLM API key, OAuth token, or credential is refused fail-closed.
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
    #[serde(default)]
    pub container: Option<ContainerBackendOptionsV1>,
    #[serde(default)]
    pub bubblewrap: Option<BubblewrapBackendOptionsV1>,
}

/// Validated, canonicalized configuration ready for planning or execution.
/// Never stores private key material in memory.
#[derive(Clone, Debug)]
pub struct ValidatedLocalProConfig {
    pub config: HectorLocalProConfigV1,
    pub workspace_root: PathBuf,
    pub private_temp_dir: PathBuf,
    pub ca_bundle_path: PathBuf,
    pub client_cert_path: PathBuf,
    pub client_key_path: PathBuf,
    pub ca_bundle_sha256: String,
    pub client_cert_sha256: String,
    pub local_relay_socket: Option<PathBuf>,
    pub local_inference_socket: Option<PathBuf>,
    pub hector_endpoint: ParsedHectorEndpoint,
    pub local_inference_endpoint: ParsedLocalInferenceEndpoint,
}

/// Load a closed JSON `HectorLocalProConfigV1` from disk with bounded size and regular-file checks.
pub fn load_config_file(path: &Path) -> Result<HectorLocalProConfigV1> {
    let abs = normalize_no_traversal(path)?;
    let meta = fs::symlink_metadata(&abs)
        .with_context(|| format!("local-pro config file not accessible: {}", abs.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "local-pro config must be a regular non-symlink file"
    );
    ensure!(
        meta.len() > 0 && meta.len() <= MAX_CONFIG_FILE_BYTES,
        "local-pro config file size must be between 1 and {MAX_CONFIG_FILE_BYTES} bytes"
    );
    let mut file = fs::File::open(&abs).context("failed to open local-pro config file")?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .context("failed to read local-pro config file")?;
    ensure!(
        buf.len() as u64 <= MAX_CONFIG_FILE_BYTES,
        "local-pro config exceeds maximum size"
    );
    let config: HectorLocalProConfigV1 =
        serde_json::from_slice(&buf).context("invalid HectorLocalProConfigV1 JSON")?;
    Ok(config)
}

impl HectorLocalProConfigV1 {
    /// Validate every `Hector Local Pro` invariant fail-closed.
    pub fn validate(&self) -> Result<ValidatedLocalProConfig> {
        ensure!(
            self.schema_version == HECTOR_LOCAL_PRO_SCHEMA_VERSION,
            "unsupported HectorLocalProConfigV1 schema_version {} (expected {})",
            self.schema_version,
            HECTOR_LOCAL_PRO_SCHEMA_VERSION
        );

        // Non-negotiable invariant: allow_external MUST be false!
        ensure!(
            !self.allow_external,
            "refused fail-closed: Hector Local Pro enforces allow_external=false with zero cloud fallback"
        );

        validate_worker_identity(&self.worker_identity)?;
        validate_limits(&self.limits)?;

        // Validate channel (a): pinned outbound mTLS to Hector / AIFM
        let hector_endpoint = validate_hector_https_endpoint(&self.hector_channel.endpoint)?;
        if let Some(pin) = &self.hector_channel.pinned_server_sha256 {
            validate_sha256_pin(pin)?;
        }
        ensure!(
            !(self.hector_channel.local_relay_socket.is_some()
                && self.hector_channel.local_relay_port.is_some()),
            "hector_channel.local_relay_socket and local_relay_port are mutually exclusive"
        );
        if let Some(port) = self.hector_channel.local_relay_port {
            ensure!(
                port > 0,
                "hector_channel.local_relay_port must be in 1..=65535"
            );
        }
        let local_relay_socket = match &self.hector_channel.local_relay_socket {
            Some(socket_path) => Some(validate_safe_socket_path(socket_path)?),
            None => None,
        };

        let (ca_bundle_path, ca_bundle_sha256) =
            validate_pem_cert_file(&self.hector_channel.ca_bundle_path, "ca_bundle_path")?;
        let (client_cert_path, client_cert_sha256) =
            validate_pem_cert_file(&self.hector_channel.client_cert_path, "client_cert_path")?;
        let client_key_path = validate_pem_key_file(&self.hector_channel.client_key_path)?;

        ensure!(
            client_key_path != ca_bundle_path && client_key_path != client_cert_path,
            "client_key_path must be distinct from ca_bundle_path and client_cert_path"
        );

        // Validate channel (b): local loopback inference runtime ONLY
        validate_model_name(&self.local_inference.model)?;
        let local_inference_endpoint = validate_local_inference_endpoint(
            &self.local_inference.endpoint,
        )
        .map_err(|reason| match reason {
            ExternalLlmBlockReason::ForbiddenExternalProvider(host) => anyhow::anyhow!(
                "refused fail-closed: external LLM API host '{host}' is forbidden in Hector Local Pro (allow_external=false, zero cloud fallback)"
            ),
            ExternalLlmBlockReason::NonLoopbackHost(host) => anyhow::anyhow!(
                "refused fail-closed: local_inference endpoint host '{host}' is not loopback (only 127.0.0.1, ::1, or localhost permitted)"
            ),
            ExternalLlmBlockReason::InvalidEndpoint(msg) => {
                anyhow::anyhow!("invalid local_inference endpoint: {msg}")
            }
        })?;

        // Validate workspace_root and private_temp_dir (no symlinks, no traversal, safe boundaries)
        let workspace_root = validate_workspace_dir(&self.workspace_root)?;
        let private_temp_dir = validate_private_temp_dir(&self.private_temp_dir)?;
        ensure!(
            !paths_equal_or_nested(&workspace_root, &private_temp_dir)
                && !paths_equal_or_nested(&private_temp_dir, &workspace_root),
            "private_temp_dir must be distinct from and non-overlapping with workspace_root"
        );
        ensure!(
            !paths_equal_or_nested(&client_key_path, &workspace_root),
            "client_key_path must never reside inside workspace_root (Worker Zero-Secret)"
        );
        ensure!(
            !paths_equal_or_nested(&client_key_path, &private_temp_dir),
            "client_key_path must never reside inside private_temp_dir (Worker Zero-Secret)"
        );

        // Validate Worker Zero-Secret on extra_env
        validate_extra_env_zero_secret(&self.extra_env)?;

        // Validate backend-specific options
        let mut local_inference_socket = None;
        match self.backend {
            LocalProBackendV1::DockerRootless | LocalProBackendV1::PodmanRootless => {
                let container = self.container.as_ref().context(
                    "container options (image) are required for docker_rootless / podman_rootless backends",
                )?;
                validate_container_options(container)?;
                ensure!(
                    self.bubblewrap.is_none(),
                    "bubblewrap options must not be set for container backends"
                );
            }
            LocalProBackendV1::MacosSeatbelt => {
                ensure!(
                    self.container.is_none(),
                    "container options must not be set for macos_seatbelt backend"
                );
                ensure!(
                    self.bubblewrap.is_none(),
                    "bubblewrap options must not be set for macos_seatbelt backend"
                );
                // Seatbelt SBPL cannot filter arbitrary remote TCP hostnames/IPs (only `*` or `localhost`).
                // Never weaken `allow_external=false` with `*:443`: require a local relay when Hector endpoint is non-loopback.
                ensure!(
                    local_relay_socket.is_some()
                        || self.hector_channel.local_relay_port.is_some()
                        || hector_endpoint.is_loopback,
                    "refused fail-closed: macos_seatbelt requires hector_channel.local_relay_socket or local_relay_port for non-loopback Hector/AIFM endpoints (wildcard remote TCP is forbidden)"
                );
            }
            LocalProBackendV1::LinuxBubblewrap => {
                ensure!(
                    self.container.is_none(),
                    "container options must not be set for linux_bubblewrap backend"
                );
                if let Some(bw) = &self.bubblewrap {
                    local_inference_socket = validate_bubblewrap_options(bw)?;
                }
            }
        }

        Ok(ValidatedLocalProConfig {
            config: self.clone(),
            workspace_root,
            private_temp_dir,
            ca_bundle_path,
            client_cert_path,
            client_key_path,
            ca_bundle_sha256,
            client_cert_sha256,
            local_relay_socket,
            local_inference_socket,
            hector_endpoint,
            local_inference_endpoint,
        })
    }
}

fn validate_worker_identity(id: &WorkerIdentityBindingV1) -> Result<()> {
    validate_identifier("worker_identity.account_id", &id.account_id)?;
    validate_identifier("worker_identity.tenant_id", &id.tenant_id)?;
    ensure!(
        id.generation > 0,
        "worker_identity.generation must be positive (>= 1)"
    );
    Ok(())
}

fn validate_identifier(field: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')),
        "{field} must be 1..=128 ASCII identifier characters [A-Za-z0-9._:-]"
    );
    Ok(())
}

fn validate_model_name(model: &str) -> Result<()> {
    ensure!(
        !model.trim().is_empty()
            && model.len() <= 128
            && !model.chars().any(char::is_control)
            && !model.chars().any(char::is_whitespace),
        "local_inference.model must be a non-empty identifier (<= 128 chars, no whitespace or control chars)"
    );
    Ok(())
}

fn validate_sha256_pin(pin: &str) -> Result<()> {
    let hex_part = pin
        .strip_prefix("sha256:")
        .context("pinned_server_sha256 must start with 'sha256:'")?;
    ensure!(
        hex_part.len() == 64
            && hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "pinned_server_sha256 must be 'sha256:' followed by 64 lowercase hexadecimal characters"
    );
    Ok(())
}

fn validate_limits(limits: &ResourceLimitsV1) -> Result<()> {
    ensure!(
        (1..=MAX_TIMEOUT_SECONDS).contains(&limits.timeout_seconds),
        "limits.timeout_seconds must be in 1..={MAX_TIMEOUT_SECONDS}"
    );
    ensure!(
        (MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&limits.memory_mb),
        "limits.memory_mb must be in {MIN_MEMORY_MB}..={MAX_MEMORY_MB}"
    );
    ensure!(
        (MIN_PIDS_LIMIT..=MAX_PIDS_LIMIT).contains(&limits.pids_limit),
        "limits.pids_limit must be in {MIN_PIDS_LIMIT}..={MAX_PIDS_LIMIT}"
    );
    ensure!(
        (16..=MAX_TMPFS_MB).contains(&limits.tmpfs_mb),
        "limits.tmpfs_mb must be in 16..={MAX_TMPFS_MB}"
    );
    if let Some(cpus) = limits.cpu_cores {
        ensure!(
            (1..=64).contains(&cpus),
            "limits.cpu_cores must be in 1..=64"
        );
    }
    Ok(())
}

fn validate_container_options(opts: &ContainerBackendOptionsV1) -> Result<()> {
    ensure!(
        !opts.image.trim().is_empty()
            && opts.image.len() <= 256
            && !opts.image.chars().any(char::is_control)
            && !opts.image.chars().any(char::is_whitespace)
            && !opts.image.starts_with('-'),
        "container.image must be a valid non-empty image reference"
    );
    if let Some(prog) = &opts.runtime_program {
        let _ = normalize_no_traversal(prog)?;
        ensure!(
            prog.is_absolute(),
            "container.runtime_program must be an absolute path"
        );
    }
    validate_non_root_container_user(&opts.user)?;
    if let Some(net) = &opts.loopback_egress_network {
        let lower = net.to_ascii_lowercase();
        ensure!(
            !net.is_empty()
                && net.len() <= 64
                && !matches!(
                    lower.as_str(),
                    "host" | "bridge" | "default" | "slirp4netns" | "pasta" | "podman" | "private"
                )
                && !lower.starts_with("container:")
                && !lower.starts_with("ns:")
                && net
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "container.loopback_egress_network '{net}' is invalid or forbidden (host/bridge/default/pasta/podman/private refused)"
        );
    }
    Ok(())
}

fn validate_non_root_container_user(user: &str) -> Result<()> {
    let (uid_str, gid_str) = user
        .split_once(':')
        .context("container.user must have numeric 'uid:gid' format (e.g. '65532:65532')")?;
    let uid: u32 = uid_str
        .parse()
        .context("container.user uid must be numeric")?;
    let gid: u32 = gid_str
        .parse()
        .context("container.user gid must be numeric")?;
    ensure!(
        uid > 0 && gid > 0,
        "container.user must be non-root (uid > 0 and gid > 0)"
    );
    Ok(())
}

fn validate_bubblewrap_options(opts: &BubblewrapBackendOptionsV1) -> Result<Option<PathBuf>> {
    ensure!(
        (3..=31).contains(&opts.seccomp_fd),
        "bubblewrap.seccomp_fd must be in 3..=31"
    );
    if let Some(prog) = &opts.bwrap_program {
        let _ = normalize_no_traversal(prog)?;
        ensure!(
            prog.is_absolute(),
            "bubblewrap.bwrap_program must be an absolute path"
        );
    }
    let normalized_socket = match &opts.local_inference_socket {
        Some(sock) => Some(validate_safe_socket_path(sock)?),
        None => None,
    };
    Ok(normalized_socket)
}

/// Normalize a path without following symlinks; refuses parent traversal (`..`), control chars,
/// quotes, backslashes, and container `--mount` CSV delimiters (`,` / `=`).
pub(crate) fn normalize_no_traversal(path: &Path) -> Result<PathBuf> {
    let text = path.to_str().context("path must be valid UTF-8")?;
    ensure!(
        !text.is_empty()
            && !text.chars().any(char::is_control)
            && !text.contains('"')
            && !text.contains('\\')
            && !text.contains(',')
            && !text.contains('='),
        "path contains forbidden control characters, quotes, backslashes, commas, or '='"
    );
    let joined = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .context("current working directory unavailable")?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::Normal(name) => normalized.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                bail!("path must not contain parent traversal ('..') or unsupported prefix")
            }
        }
    }
    #[cfg(target_os = "macos")]
    for alias in ["var", "tmp", "etc"] {
        let prefix = Path::new("/").join(alias);
        if let Ok(suffix) = normalized.strip_prefix(&prefix) {
            normalized = Path::new("/private").join(alias).join(suffix);
            break;
        }
    }
    ensure!(normalized.is_absolute(), "normalized path must be absolute");
    Ok(normalized)
}

/// Ensure no component along `normalized` is a symlink.
fn reject_any_symlink_component(normalized: &Path) -> Result<()> {
    let mut cursor = PathBuf::new();
    for comp in normalized.components() {
        match comp {
            Component::RootDir => cursor.push(comp.as_os_str()),
            Component::Normal(part) => {
                cursor.push(part);
                let meta = fs::symlink_metadata(&cursor).with_context(|| {
                    format!("path component not accessible: {}", cursor.display())
                })?;
                ensure!(
                    !meta.file_type().is_symlink(),
                    "symlink component refused fail-closed: {}",
                    cursor.display()
                );
            }
            _ => bail!("invalid component in normalized path"),
        }
    }
    Ok(())
}

fn validate_safe_socket_path(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "local socket path must be absolute");
    let normalized = normalize_no_traversal(path)?;
    // Parent directory must exist without symlinks; socket itself may not be created yet during plan/validate.
    let parent = normalized
        .parent()
        .context("local socket path must have a parent directory")?;
    reject_any_symlink_component(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    ensure!(
        parent_meta.is_dir(),
        "local socket parent must be an existing directory"
    );
    if let Ok(leaf_meta) = fs::symlink_metadata(&normalized) {
        ensure!(
            !leaf_meta.file_type().is_symlink(),
            "local socket path must not be a symlink"
        );
    }
    Ok(normalized)
}

/// Case-aware path containment check: returns `true` when `child` equals `parent`
/// or resides inside `parent` (case-insensitive on macOS APFS).
fn paths_equal_or_nested(child: &Path, parent: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let child_comps: Vec<String> = child
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let parent_comps: Vec<String> = parent
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        child_comps.len() >= parent_comps.len()
            && child_comps[..parent_comps.len()] == parent_comps[..]
    }
    #[cfg(not(target_os = "macos"))]
    {
        child == parent || child.starts_with(parent)
    }
}

fn validate_workspace_dir(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "workspace_root must be an absolute path"
    );
    let normalized = normalize_no_traversal(path)?;
    reject_any_symlink_component(&normalized)?;
    let meta = fs::symlink_metadata(&normalized)
        .with_context(|| format!("workspace_root does not exist: {}", normalized.display()))?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "workspace_root must be an existing non-symlink directory"
    );
    // Refuse dangerous root/system/home paths as workspace_root
    let forbidden_exact: &[&str] = &[
        "/",
        "/etc",
        "/private/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/proc",
        "/sys",
        "/dev",
        "/root",
        "/Users",
        "/home",
    ];
    let norm_str = normalized.to_string_lossy();
    ensure!(
        !forbidden_exact.iter().any(|p| {
            #[cfg(target_os = "macos")]
            {
                norm_str.eq_ignore_ascii_case(p)
            }
            #[cfg(not(target_os = "macos"))]
            {
                norm_str == *p
            }
        }),
        "workspace_root refuses system or top-level root directory: {}",
        normalized.display()
    );
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && let Ok(norm_home) = normalize_no_traversal(&home)
    {
        ensure!(
            !(paths_equal_or_nested(&normalized, &norm_home)
                && paths_equal_or_nested(&norm_home, &normalized)),
            "workspace_root must not be the user's HOME directory directly"
        );
        for sensitive in [
            ".ssh",
            ".aws",
            ".gnupg",
            "Library/Keychains",
            ".kube",
            ".docker",
        ] {
            let blocked = norm_home.join(sensitive);
            ensure!(
                !paths_equal_or_nested(&normalized, &blocked),
                "workspace_root must not target sensitive directory: {}",
                blocked.display()
            );
        }
    }
    Ok(normalized)
}

fn validate_private_temp_dir(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "private_temp_dir must be an absolute path"
    );
    let normalized = normalize_no_traversal(path)?;
    reject_any_symlink_component(&normalized)?;
    let meta = fs::symlink_metadata(&normalized)
        .with_context(|| format!("private_temp_dir does not exist: {}", normalized.display()))?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "private_temp_dir must be an existing non-symlink directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o7777;
        ensure!(
            mode & 0o027 == 0,
            "private_temp_dir must not be group-writable or world-accessible (found mode {:04o}; expected 0700 or 0750)",
            mode
        );
    }
    Ok(normalized)
}

fn validate_pem_cert_file(path: &Path, field: &str) -> Result<(PathBuf, String)> {
    ensure!(
        path.is_absolute(),
        "hector_channel.{field} must be absolute"
    );
    let normalized = normalize_no_traversal(path)?;
    reject_any_symlink_component(&normalized)?;
    let meta = fs::symlink_metadata(&normalized)
        .with_context(|| format!("hector_channel.{field} not accessible"))?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "hector_channel.{field} must be a regular non-symlink file"
    );
    ensure!(
        meta.len() > 0 && meta.len() <= MAX_CERT_FILE_BYTES,
        "hector_channel.{field} size must be 1..={MAX_CERT_FILE_BYTES} bytes"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.nlink() == 1,
            "hector_channel.{field} must be a single-link regular file"
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "hector_channel.{field} must not be group- or world-writable"
        );
    }
    let bytes = read_bounded_file(&normalized, MAX_CERT_FILE_BYTES)?;
    crate::tls::certificates(&bytes).map_err(|_| {
        anyhow::anyhow!("hector_channel.{field} is not a valid PEM X.509 certificate")
    })?;
    let sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
    Ok((normalized, sha256))
}

fn validate_pem_key_file(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "hector_channel.client_key_path must be absolute"
    );
    let normalized = normalize_no_traversal(path)?;
    reject_any_symlink_component(&normalized)?;
    let meta = fs::symlink_metadata(&normalized)
        .context("hector_channel.client_key_path not accessible")?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "hector_channel.client_key_path must be a regular non-symlink file"
    );
    ensure!(
        meta.len() > 0 && meta.len() <= MAX_KEY_FILE_BYTES,
        "hector_channel.client_key_path size must be 1..={MAX_KEY_FILE_BYTES} bytes"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.nlink() == 1,
            "hector_channel.client_key_path must be a single-link regular file"
        );
        let perm = meta.mode() & 0o7777;
        ensure!(
            perm == 0o600,
            "hector_channel.client_key_path must have strict Unix permissions 0600 (found {:04o})",
            perm
        );
    }
    let mut bytes = read_bounded_file(&normalized, MAX_KEY_FILE_BYTES)?;
    let parsed = PrivateKeyDer::from_pem_slice(&bytes).map_err(|_| {
        anyhow::anyhow!("hector_channel.client_key_path is not a valid PEM private key")
    });
    // Scrub private key bytes from memory before releasing the buffer (never stored, logged, or echoed).
    for byte in &mut bytes {
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    drop(bytes);
    let _parsed = parsed?;
    Ok(normalized)
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path).context("failed to open file")?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .context("failed to read file")?;
    ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= max_bytes,
        "file length outside allowed bounds"
    );
    Ok(bytes)
}
