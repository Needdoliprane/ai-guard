//! Machine authentication and RBAC for the AIFM-023 Mode 2 control plane.
//!
//! Tokens are compared in constant time via SHA-256 digests without
//! short-circuiting, duplicate `Authorization` headers are rejected, and every
//! configured token is registered into the gateway `Redactor`.
use crate::{control_fs, redaction::Redactor};
use anyhow::{Context, Result, ensure};
use axum::http::{HeaderMap, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fmt, path::PathBuf};
use uuid::Uuid;

const MAX_AIFM_TOKEN_BYTES: usize = 4096;
const MIN_AIFM_TOKEN_BYTES: usize = 16;
const MAX_AIFM_CREDENTIALS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AifmMachineRole {
    Read,
    PolicyAdmin,
    MissionOperator,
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

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::PolicyAdmin => "policy_admin",
            Self::MissionOperator => "mission_operator",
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
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing)]
    pub token: Option<String>,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AifmAuthError {
    Unauthorized,
}

struct StoredCredential {
    digest: [u8; 32],
    identity: AifmMachineIdentity,
}

pub struct AifmAuthenticator {
    entries: Vec<StoredCredential>,
    tokens_for_redaction: Vec<String>,
}

impl fmt::Debug for AifmAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AifmAuthenticator")
            .field("credential_count", &self.entries.len())
            .finish()
    }
}

impl AifmAuthenticator {
    pub fn from_configs(configs: &[AifmMachineCredentialConfig]) -> Result<Self> {
        ensure!(
            !configs.is_empty() && configs.len() <= MAX_AIFM_CREDENTIALS,
            "AIFM machine credentials must contain between 1 and {MAX_AIFM_CREDENTIALS} entries"
        );
        let mut seen_ids = HashSet::new();
        let mut seen_digests = HashSet::new();
        let mut entries = Vec::with_capacity(configs.len());
        let mut tokens_for_redaction = Vec::with_capacity(configs.len());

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

            let token = resolve_token(config)?;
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
            entries.push(StoredCredential {
                digest,
                identity: AifmMachineIdentity {
                    credential_id: config.credential_id.clone(),
                    principal_id: config.principal_id,
                    tenant_id: config.tenant_id,
                    installation_id: config.installation_id,
                    role: config.role,
                },
            });
        }

        Ok(Self {
            entries,
            tokens_for_redaction,
        })
    }

    pub fn extend_redactor(&self, base: &Redactor) -> Redactor {
        base.with_secrets(self.tokens_for_redaction.iter().cloned())
    }

    pub fn authenticate_headers(
        &self,
        headers: &HeaderMap,
    ) -> std::result::Result<AifmMachineIdentity, AifmAuthError> {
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
        let mut matched: Option<&AifmMachineIdentity> = None;
        for entry in &self.entries {
            if constant_time_eq_32(&entry.digest, &received) {
                matched = Some(&entry.identity);
            }
        }
        matched.cloned().ok_or(AifmAuthError::Unauthorized)
    }
}

fn resolve_token(config: &AifmMachineCredentialConfig) -> Result<String> {
    match (&config.token_file, &config.token) {
        (Some(path), None) => {
            let abs = control_fs::absolute_path(path)
                .context("AIFM credential token_file path is invalid")?;
            let private = control_fs::PrivateFile::open(&abs, (MAX_AIFM_TOKEN_BYTES + 2) as u64)
                .context("AIFM credential token_file must be a private 0600 regular file")?;
            let raw = std::str::from_utf8(private.bytes())
                .context("AIFM credential token_file must be UTF-8")?;
            let trimmed = raw
                .strip_suffix("\r\n")
                .or_else(|| raw.strip_suffix('\n'))
                .unwrap_or(raw);
            Ok(trimmed.to_owned())
        }
        (None, Some(token)) => Ok(token.clone()),
        (Some(_), Some(_)) => {
            anyhow::bail!("AIFM credential cannot specify both token_file and token")
        }
        (None, None) => anyhow::bail!("AIFM credential requires token_file or token"),
    }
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

    #[test]
    fn authenticator_rejects_duplicate_authorization_and_registers_redactor() {
        let token = "secret-aifm-machine-token-000000000001";
        let auth = AifmAuthenticator::from_configs(&[AifmMachineCredentialConfig {
            credential_id: "cred-1".into(),
            principal_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            installation_id: Uuid::new_v4(),
            role: AifmMachineRole::MissionOperator,
            token_file: None,
            token: Some(token.into()),
        }])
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
    }
}
