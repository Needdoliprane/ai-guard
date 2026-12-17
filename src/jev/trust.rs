use super::JevError;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};
use tokio_rustls::rustls::pki_types::CertificateDer;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
pub struct JevTrust {
    ca: Option<Arc<ExplicitTrust>>,
    client_identity: Option<Arc<ExplicitClientIdentity>>,
}
struct ExplicitTrust {
    certificates: Vec<CertificateDer<'static>>,
    digest: String,
}
struct ExplicitClientIdentity {
    pem: Zeroizing<Vec<u8>>,
    cert_sha256: String,
}
impl JevTrust {
    /// Only certificates and whitespace are accepted. No private key, skipped
    /// PEM section, ambient OS trust or network lookup is involved.
    pub fn from_ca_pem(bytes: &[u8]) -> Result<Self, JevError> {
        let certificates =
            crate::tls::certificates(bytes).map_err(|_| JevError::InvalidConfiguration)?;
        Ok(Self {
            ca: Some(Arc::new(ExplicitTrust {
                certificates,
                digest: hex::encode(Sha256::digest(bytes)),
            })),
            client_identity: None,
        })
    }
    pub fn from_ca_file(path: &Path) -> Result<Self, JevError> {
        let bytes =
            crate::tls::read_material(path, 65_536).map_err(|_| JevError::InvalidConfiguration)?;
        Self::from_ca_pem(&bytes)
    }
    /// Attach a strictly verified mTLS client certificate chain and matching
    /// private key. Extra PEM sections and mismatched keys are rejected.
    pub fn with_client_identity_pem(
        mut self,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<Self, JevError> {
        crate::tls::ServerIdentity::from_pem(cert_pem, key_pem)
            .map_err(|_| JevError::InvalidConfiguration)?;
        let mut combined = Zeroizing::new(Vec::with_capacity(cert_pem.len() + 1 + key_pem.len()));
        combined.extend_from_slice(cert_pem);
        combined.push(b'\n');
        combined.extend_from_slice(key_pem);
        reqwest::Identity::from_pem(&combined).map_err(|_| JevError::InvalidConfiguration)?;
        self.client_identity = Some(Arc::new(ExplicitClientIdentity {
            pem: combined,
            cert_sha256: hex::encode(Sha256::digest(cert_pem)),
        }));
        Ok(self)
    }
    /// Read and validate an mTLS client certificate and private key from
    /// trusted regular projected files (rejecting directory symlinks / `..data`).
    pub fn with_client_identity_files(
        self,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Self, JevError> {
        let cert_pem = crate::tls::read_material(cert_path, 65_536)
            .map_err(|_| JevError::InvalidConfiguration)?;
        let key_pem = Zeroizing::new(
            crate::tls::read_material(key_path, 16_384)
                .map_err(|_| JevError::InvalidConfiguration)?,
        );
        self.with_client_identity_pem(&cert_pem, &key_pem)
    }
    /// Apply this trust to a separately bounded diagnostic client. Explicit
    /// trust replaces built-in roots; the default preserves reqwest's WebPKI.
    pub fn apply_to_client(
        &self,
        mut builder: reqwest::ClientBuilder,
    ) -> Result<reqwest::ClientBuilder, JevError> {
        if let Some(trust) = &self.ca {
            builder = builder.tls_built_in_root_certs(false);
            for certificate in &trust.certificates {
                builder = builder.add_root_certificate(
                    reqwest::Certificate::from_der(certificate.as_ref())
                        .map_err(|_| JevError::InvalidConfiguration)?,
                );
            }
        }
        if let Some(identity) = &self.client_identity {
            builder = builder.identity(
                reqwest::Identity::from_pem(&identity.pem)
                    .map_err(|_| JevError::InvalidConfiguration)?,
            );
        }
        Ok(builder)
    }
    pub(crate) fn is_explicit(&self) -> bool {
        self.ca.is_some()
    }
    pub(crate) fn has_client_identity(&self) -> bool {
        self.client_identity.is_some()
    }
    pub(super) fn configuration(&self) -> Value {
        let mut value = match &self.ca {
            Some(trust) => {
                json!({"mode":"explicit_ca_bundle","ca_bundle_sha256":trust.digest,"certificate_count":trust.certificates.len()})
            }
            None => {
                json!({"mode":"embedded_webpki","ca_bundle_sha256":null,"certificate_count":null})
            }
        };
        if let (Some(identity), Some(object)) = (&self.client_identity, value.as_object_mut()) {
            object.insert(
                "mtls_client_cert_sha256".into(),
                json!(identity.cert_sha256),
            );
        }
        value
    }
}
