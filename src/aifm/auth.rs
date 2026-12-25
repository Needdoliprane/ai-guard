//! Machine authentication and RBAC for the AIFM-023 Mode 2 control plane.
//!
//! Tokens are compared in constant time via SHA-256 digests without
//! short-circuiting, duplicate `Authorization` headers are rejected, and every
//! configured token is registered into the gateway `Redactor`.
//! Mounted token files support atomic hot-reload (including Kubernetes `..data`
//! symlink swaps) with fail-closed preservation on empty or corrupted rotations.
use crate::{
    control_fs,
    redaction::Redactor,
    secret_reload::{FileStamp, SecretFilePolicy, probe_secret_file_stamp, read_secret_file},
};
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use axum::http::{HeaderMap, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_AIFM_TOKEN_BYTES: usize = 4096;
const MIN_AIFM_TOKEN_BYTES: usize = 16;
const MAX_AIFM_CREDENTIALS: usize = 256;
const MAX_RETAINED_REDACTION_TOKENS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AifmMachineRole {
    Read,
    PolicyAdmin,
    MissionOperator,
    EgressMediator,
}

impl AifmMachineRole {
    pub fn can_observe_policy(self) -> bool {
        true
    }

    pub fn can_read_policy_admin(self) -> bool {
        matches!(self, Self::Read | Self::PolicyAdmin)
    }

    pub fn can_write_policy(self) -> bool {
        matches!(self, Self::PolicyAdmin)
    }

    pub fn can_read_mission(self) -> bool {
        matches!(self, Self::Read | Self::MissionOperator)
    }

    pub fn can_operate_mission(self) -> bool {
        matches!(self, Self::MissionOperator)
    }

    /// OPUS-031 (G5a): evaluate-only capability for off-pod web-egress mediators
    /// (and mission operators on qualification endpoints); never grants mission mutations.
    pub fn can_evaluate_egress(self) -> bool {
        matches!(self, Self::MissionOperator | Self::EgressMediator)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::PolicyAdmin => "policy_admin",
            Self::MissionOperator => "mission_operator",
            Self::EgressMediator => "egress_mediator",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmMachineCredentialConfig {
    pub credential_id: String,
    pub principal_id: Uuid,
    pub tenant_id: Uuid,
    pub installation_id: Uuid,
    pub role: AifmMachineRole,
    pub token_file: PathBuf,
    /// Optional allowed client certificate identities (`spiffe://...`, `uri:...`,
    /// `dns:...`, `cn:...`, or `sha256:<64hex>`) enforced against `PeerClientCert`
    /// on mTLS listeners.
    #[serde(default)]
    pub mtls_allowed_identities: Vec<String>,
}

impl fmt::Debug for AifmMachineCredentialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AifmMachineCredentialConfig")
            .field("credential_id", &self.credential_id)
            .field("principal_id", &self.principal_id)
            .field("tenant_id", &self.tenant_id)
            .field("installation_id", &self.installation_id)
            .field("role", &self.role)
            .field("token_file", &self.token_file)
            .field("mtls_allowed_identities", &self.mtls_allowed_identities)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AifmMachineIdentity {
    pub credential_id: String,
    pub principal_id: Uuid,
    pub tenant_id: Uuid,
    pub installation_id: Uuid,
    pub role: AifmMachineRole,
    pub mtls_allowed_identities: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AifmAuthError {
    Unauthorized,
}

struct StoredCredential {
    digest: Zeroizing<[u8; 32]>,
    identity: AifmMachineIdentity,
}

struct AifmCredentialSource {
    identity: AifmMachineIdentity,
    token_file: PathBuf,
}

struct AifmAuthSnapshot {
    entries: Vec<StoredCredential>,
    tokens_for_redaction: Vec<Zeroizing<String>>,
    stamps: Vec<FileStamp>,
    sha256s: Vec<[u8; 32]>,
}

pub struct AifmAuthenticator {
    sources: Vec<AifmCredentialSource>,
    snapshot: ArcSwap<AifmAuthSnapshot>,
    reload_lock: Mutex<()>,
}

impl fmt::Debug for AifmAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AifmAuthenticator")
            .field("credential_count", &self.sources.len())
            .finish()
    }
}

impl AifmAuthenticator {
    pub fn from_configs(configs: &[AifmMachineCredentialConfig]) -> Result<Self> {
        Self::from_configs_inner(configs, None)
    }

    pub fn from_configs_for_scope(
        configs: &[AifmMachineCredentialConfig],
        expected_tenant_id: Uuid,
        expected_installation_id: Uuid,
    ) -> Result<Self> {
        Self::from_configs_for_tenants(configs, &[expected_tenant_id], expected_installation_id)
    }

    pub fn from_configs_for_tenants(
        configs: &[AifmMachineCredentialConfig],
        expected_tenant_ids: &[Uuid],
        expected_installation_id: Uuid,
    ) -> Result<Self> {
        ensure!(
            !expected_tenant_ids.is_empty()
                && expected_tenant_ids.iter().all(|id| !id.is_nil())
                && !expected_installation_id.is_nil(),
            "AIFM expected scope UUIDs must be non-nil"
        );
        Self::from_configs_inner(
            configs,
            Some((expected_tenant_ids, expected_installation_id)),
        )
    }

    fn from_configs_inner(
        configs: &[AifmMachineCredentialConfig],
        expected_scope: Option<(&[Uuid], Uuid)>,
    ) -> Result<Self> {
        ensure!(
            !configs.is_empty() && configs.len() <= MAX_AIFM_CREDENTIALS,
            "AIFM machine credentials must contain between 1 and {MAX_AIFM_CREDENTIALS} entries"
        );
        let mut seen_ids = HashSet::new();
        let mut sources = Vec::with_capacity(configs.len());

        for config in configs {
            ensure!(
                !config.credential_id.is_empty()
                    && config.credential_id.len() <= 128
                    && config
                        .credential_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid AIFM credential_id"
            );
            ensure!(
                seen_ids.insert(config.credential_id.clone()),
                "duplicate AIFM credential_id"
            );
            ensure!(
                !config.principal_id.is_nil()
                    && !config.tenant_id.is_nil()
                    && !config.installation_id.is_nil(),
                "AIFM credential UUIDs must be non-nil"
            );
            if let Some((expected_tenants, expected_installation)) = expected_scope {
                ensure!(
                    expected_tenants.contains(&config.tenant_id)
                        && config.installation_id == expected_installation,
                    "AIFM credential '{}' scope does not match served tenant_id/installation_id",
                    config.credential_id
                );
            }

            for allowed in &config.mtls_allowed_identities {
                ensure!(
                    !allowed.trim().is_empty()
                        && allowed.len() <= 512
                        && !allowed.chars().any(char::is_control),
                    "invalid AIFM mTLS allowed identity"
                );
            }

            let abs_path = control_fs::absolute_path(&config.token_file)
                .context("AIFM credential token_file path is invalid")?;
            sources.push(AifmCredentialSource {
                identity: AifmMachineIdentity {
                    credential_id: config.credential_id.clone(),
                    principal_id: config.principal_id,
                    tenant_id: config.tenant_id,
                    installation_id: config.installation_id,
                    role: config.role,
                    mtls_allowed_identities: config.mtls_allowed_identities.clone(),
                },
                token_file: abs_path,
            });
        }

        let initial_snapshot = load_snapshot_from_sources(&sources, &[])?;

        Ok(Self {
            sources,
            snapshot: ArcSwap::from_pointee(initial_snapshot),
            reload_lock: Mutex::new(()),
        })
    }

    pub fn credential_ids(&self) -> impl Iterator<Item = &str> {
        self.sources
            .iter()
            .map(|source| source.identity.credential_id.as_str())
    }

    pub fn credential_roles(&self) -> impl Iterator<Item = (&str, AifmMachineRole)> {
        self.sources
            .iter()
            .map(|source| (source.identity.credential_id.as_str(), source.identity.role))
    }

    pub fn extend_redactor(&self, base: &Redactor) -> Redactor {
        let snap = self.snapshot.load();
        base.with_secrets(
            snap.tokens_for_redaction
                .iter()
                .map(|s| s.as_str().to_owned()),
        )
    }

    /// Force a fail-closed reload of all configured AIFM machine token files.
    ///
    /// Returns `Ok(true)` if any token rotated and was atomically swapped in,
    /// `Ok(false)` if unchanged, or `Err(_)` fail-closed while preserving the
    /// last known-good snapshot intact.
    pub fn reload_now(&self) -> Result<bool> {
        let _guard = self
            .reload_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("AIFM authenticator reload lock poisoned"))?;
        let current = self.snapshot.load();
        let next = load_snapshot_from_sources(&self.sources, &current.tokens_for_redaction)?;
        if next.stamps == current.stamps && next.sha256s == current.sha256s {
            return Ok(false);
        }
        let changed = next.sha256s != current.sha256s || next.stamps != current.stamps;
        self.snapshot.store(Arc::new(next));
        Ok(changed)
    }

    fn refresh_if_changed(&self) {
        let current = self.snapshot.load();
        let unchanged = self
            .sources
            .iter()
            .zip(&current.stamps)
            .all(|(src, stamp)| probe_secret_file_stamp(&src.token_file).as_ref() == Some(stamp));
        if unchanged {
            return;
        }
        if self.reload_now().is_err() {
            crate::observability::gateway_warn_with(
                "aifm.auth.secret_hot_reload_rejected",
                None,
                None,
            );
        }
    }

    pub fn authenticate_headers(
        &self,
        headers: &HeaderMap,
    ) -> std::result::Result<AifmMachineIdentity, AifmAuthError> {
        self.refresh_if_changed();
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(first) = values.next() else {
            return Err(AifmAuthError::Unauthorized);
        };
        // Reject duplicate Authorization headers even if the first is valid.
        if values.next().is_some() {
            return Err(AifmAuthError::Unauthorized);
        }
        let Ok(raw) = first.to_str() else {
            return Err(AifmAuthError::Unauthorized);
        };
        let Some(token) = raw.strip_prefix("Bearer ") else {
            return Err(AifmAuthError::Unauthorized);
        };
        if !valid_bearer_token(token) {
            return Err(AifmAuthError::Unauthorized);
        }
        let received: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let snapshot = self.snapshot.load();
        let mut matched: Option<&AifmMachineIdentity> = None;
        for entry in &snapshot.entries {
            if constant_time_eq_32(&entry.digest, &received) {
                matched = Some(&entry.identity);
            }
        }
        matched.cloned().ok_or(AifmAuthError::Unauthorized)
    }
}

fn load_snapshot_from_sources(
    sources: &[AifmCredentialSource],
    previous_redaction_tokens: &[Zeroizing<String>],
) -> Result<AifmAuthSnapshot> {
    let mut seen_digests = HashSet::with_capacity(sources.len());
    let mut entries = Vec::with_capacity(sources.len());
    let mut tokens_for_redaction = Vec::with_capacity(sources.len());
    let mut stamps = Vec::with_capacity(sources.len());
    let mut sha256s = Vec::with_capacity(sources.len());

    for source in sources {
        let (token, stamp, file_sha) = resolve_token_path(&source.token_file)?;
        ensure!(
            valid_bearer_token(&token),
            "AIFM bearer token must be {MIN_AIFM_TOKEN_BYTES}..={MAX_AIFM_TOKEN_BYTES} printable ASCII characters without whitespace"
        );
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        ensure!(
            seen_digests.insert(digest),
            "AIFM machine credentials must have distinct bearer tokens"
        );
        tokens_for_redaction.push(token);
        stamps.push(stamp);
        sha256s.push(file_sha);
        entries.push(StoredCredential {
            digest: Zeroizing::new(digest),
            identity: source.identity.clone(),
        });
    }

    // Retain previously active rotated tokens (bounded) for redaction continuity.
    for prev in previous_redaction_tokens {
        if tokens_for_redaction.len() >= MAX_RETAINED_REDACTION_TOKENS {
            break;
        }
        if !tokens_for_redaction
            .iter()
            .any(|cur| cur.as_str() == prev.as_str())
        {
            tokens_for_redaction.push(prev.clone());
        }
    }

    Ok(AifmAuthSnapshot {
        entries,
        tokens_for_redaction,
        stamps,
        sha256s,
    })
}

fn resolve_token_path(abs_path: &Path) -> Result<(Zeroizing<String>, FileStamp, [u8; 32])> {
    let read = read_secret_file(
        abs_path,
        (MAX_AIFM_TOKEN_BYTES + 2) as u64,
        SecretFilePolicy::PrivateOrK8sAtomicData,
    )
    .context("AIFM credential token_file must be a private 0600 file or verified Kubernetes ..data projection")?;
    let raw =
        std::str::from_utf8(read.bytes()).context("AIFM credential token_file must be UTF-8")?;
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    Ok((
        Zeroizing::new(trimmed.to_owned()),
        read.stamp().clone(),
        *read.sha256(),
    ))
}

fn valid_bearer_token(token: &str) -> bool {
    (MIN_AIFM_TOKEN_BYTES..=MAX_AIFM_TOKEN_BYTES).contains(&token.len())
        && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for index in 0..32 {
        diff |= left[index] ^ right[index];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    fn write_private_token(dir: &std::path::Path, name: &str, token: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("{token}\n")).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn private_tempdir() -> tempfile::TempDir {
        let mut builder = tempfile::Builder::new();
        builder.prefix("aifm-auth-test-");
        #[cfg(unix)]
        builder.permissions(std::fs::Permissions::from_mode(0o700));
        builder
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap()
    }

    #[test]
    fn authenticator_rejects_duplicate_authorization_and_registers_redactor() {
        let dir = private_tempdir();
        let token = "secret-aifm-machine-token-000000000001";
        let token_file = write_private_token(dir.path(), "op.token", token);
        let tenant_id = Uuid::new_v4();
        let installation_id = Uuid::new_v4();
        let auth = AifmAuthenticator::from_configs_for_scope(
            &[AifmMachineCredentialConfig {
                credential_id: "cred-1".into(),
                principal_id: Uuid::new_v4(),
                tenant_id,
                installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            }],
            tenant_id,
            installation_id,
        )
        .unwrap();

        let mut single = HeaderMap::new();
        single.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let id = auth.authenticate_headers(&single).unwrap();
        assert_eq!(id.role, AifmMachineRole::MissionOperator);
        assert!(id.role.can_operate_mission());
        assert!(!id.role.can_write_policy());

        let mut dup = HeaderMap::new();
        dup.append(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        dup.append(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        assert_eq!(
            auth.authenticate_headers(&dup),
            Err(AifmAuthError::Unauthorized)
        );

        let redactor = auth.extend_redactor(&Redactor::new(vec![]));
        assert!(!redactor.text(token).contains(token));

        // 11-016: mismatched scope MUST be refused at startup.
        assert!(
            AifmAuthenticator::from_configs_for_scope(
                &[AifmMachineCredentialConfig {
                    credential_id: "cred-bad-scope".into(),
                    principal_id: Uuid::new_v4(),
                    tenant_id: Uuid::new_v4(),
                    installation_id,
                    role: AifmMachineRole::Read,
                    token_file,
                    mtls_allowed_identities: Vec::new(),
                }],
                tenant_id,
                installation_id,
            )
            .is_err()
        );

        // Secondary allowed tenant is accepted by `from_configs_for_tenants`, while unlisted tenant is rejected.
        let allowed_secondary = Uuid::new_v4();
        let unlisted = Uuid::new_v4();
        let secondary_file = dir.path().join("secondary.token");
        std::fs::write(&secondary_file, "aifm-secondary-token-0123456789abcdef").unwrap();
        std::fs::set_permissions(&secondary_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            AifmAuthenticator::from_configs_for_tenants(
                &[AifmMachineCredentialConfig {
                    credential_id: "cred-secondary".into(),
                    principal_id: Uuid::new_v4(),
                    tenant_id: allowed_secondary,
                    installation_id,
                    role: AifmMachineRole::Read,
                    token_file: secondary_file.clone(),
                    mtls_allowed_identities: Vec::new(),
                }],
                &[tenant_id, allowed_secondary],
                installation_id,
            )
            .is_ok()
        );
        assert!(
            AifmAuthenticator::from_configs_for_tenants(
                &[AifmMachineCredentialConfig {
                    credential_id: "cred-unlisted".into(),
                    principal_id: Uuid::new_v4(),
                    tenant_id: unlisted,
                    installation_id,
                    role: AifmMachineRole::Read,
                    token_file: secondary_file,
                    mtls_allowed_identities: Vec::new(),
                }],
                &[tenant_id, allowed_secondary],
                installation_id,
            )
            .is_err()
        );

        // 11-016: inline "token" in JSON config MUST be refused.
        let inline_json = serde_json::json!({
            "credential_id": "cred-inline",
            "principal_id": Uuid::new_v4(),
            "tenant_id": tenant_id,
            "installation_id": installation_id,
            "role": "read",
            "token": token
        });
        assert!(serde_json::from_value::<AifmMachineCredentialConfig>(inline_json).is_err());
    }
}
