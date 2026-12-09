//! Bounded TLS material and listener for trusted transports. No
//! authentication, tenant authority, system trust installation or automatic reload.
use std::{
    future::Future,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{Instant, Sleep},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
    server::TlsStream,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsError;
impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TLS material or configuration is invalid or unavailable")
    }
}
impl std::error::Error for TlsError {}

const MAX_CERT_BYTES: usize = 65_536;
const MAX_KEY_BYTES: usize = 16_384;

/// Accept only the declared PEM sections and whitespace. PemObject's normal
/// iterator skips unrelated sections, which is unsuitable for a trust file.
fn sections<'a>(bytes: &'a [u8], labels: &[&str], limit: usize) -> Result<Vec<&'a [u8]>, TlsError> {
    if bytes.is_empty() || bytes.len() > limit || !bytes.is_ascii() {
        return Err(TlsError);
    }
    let mut remaining = bytes;
    let mut blocks = Vec::new();
    while !remaining.is_empty() {
        remaining = remaining.trim_ascii_start();
        if remaining.is_empty() {
            break;
        }
        let label = labels
            .iter()
            .find(|label| remaining.starts_with(format!("-----BEGIN {label}-----").as_bytes()))
            .ok_or(TlsError)?;
        let begin = format!("-----BEGIN {label}-----");
        if !matches!(remaining.get(begin.len()), Some(b'\n' | b'\r')) {
            return Err(TlsError);
        }
        let end = format!("-----END {label}-----");
        let offset = remaining
            .windows(end.len())
            .position(|value| value == end.as_bytes())
            .ok_or(TlsError)?;
        let body = remaining.get(begin.len()..offset).ok_or(TlsError)?;
        // The typed PEM iterator can reset at a nested BEGIN and skip a
        // different section. Pass it exactly one base64-only body instead:
        // no marker, comment or other material can be silently discarded.
        if !body.iter().any(|byte| !byte.is_ascii_whitespace())
            || body.iter().any(|byte| {
                !(byte.is_ascii_alphanumeric()
                    || byte.is_ascii_whitespace()
                    || matches!(byte, b'+' | b'/' | b'='))
            })
        {
            return Err(TlsError);
        }
        let boundary = offset + end.len();
        if remaining
            .get(boundary)
            .is_some_and(|byte| !byte.is_ascii_whitespace())
        {
            return Err(TlsError);
        }
        blocks.push(&remaining[..boundary]);
        if blocks.len() > 8 {
            return Err(TlsError);
        }
        remaining = &remaining[boundary..];
    }
    if blocks.is_empty() {
        return Err(TlsError);
    }
    Ok(blocks)
}

pub(crate) fn certificates(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut store = rustls::RootCertStore::empty();
    sections(bytes, &["CERTIFICATE"], MAX_CERT_BYTES)?
        .into_iter()
        .map(|block| {
            let certificate = CertificateDer::from_pem_slice(block).map_err(|_| TlsError)?;
            store.add(certificate.clone()).map_err(|_| TlsError)?;
            Ok(certificate)
        })
        .collect()
}
pub(crate) fn read_material(path: &Path, maximum: usize) -> Result<Vec<u8>, TlsError> {
    crate::control_fs::read_trusted_projected_file(path, maximum as u64).map_err(|_| TlsError)
}

/// Immutable, explicit client roots. Loading never changes system or IdP trust.
#[derive(Clone, Default)]
pub(crate) struct ClientTrust(Option<Arc<ExplicitClientTrust>>);
struct ExplicitClientTrust {
    certificates: Vec<CertificateDer<'static>>,
    digest: String,
}
impl ClientTrust {
    pub(crate) fn from_ca_file(path: &Path) -> Result<Self, TlsError> {
        use sha2::{Digest, Sha256};
        let bytes = read_material(path, MAX_CERT_BYTES)?;
        Ok(Self(Some(Arc::new(ExplicitClientTrust {
            certificates: certificates(&bytes)?,
            digest: hex::encode(Sha256::digest(&bytes)),
        }))))
    }
    pub(crate) fn digest(&self) -> Option<&str> {
        self.0.as_ref().map(|trust| trust.digest.as_str())
    }
    pub(crate) fn apply_to_client(
        &self,
        mut builder: reqwest::ClientBuilder,
    ) -> Result<reqwest::ClientBuilder, TlsError> {
        if let Some(trust) = &self.0 {
            builder = builder.tls_built_in_root_certs(false);
            for certificate in &trust.certificates {
                builder = builder.add_root_certificate(
                    reqwest::Certificate::from_der(certificate.as_ref()).map_err(|_| TlsError)?,
                );
            }
        }
        Ok(builder)
    }
}

/// Verified client leaf certificate identity extracted on an mTLS connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerClientCert {
    pub sha256_prefixed: String,
    pub common_names: Vec<String>,
    pub san_dns: Vec<String>,
    pub san_uris: Vec<String>,
}

impl PeerClientCert {
    /// Parse leaf certificate DER bytes to extract SHA-256 fingerprint, Subject CNs,
    /// and SubjectAltName DNS / URI entries without external ASN.1 crates.
    pub fn from_der(der: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        let sha256_prefixed = format!("sha256:{}", hex::encode(Sha256::digest(der)));
        let (common_names, san_dns, san_uris) = parse_x509_identities(der).unwrap_or_default();
        Self {
            sha256_prefixed,
            common_names,
            san_dns,
            san_uris,
        }
    }

    pub fn matches_allowed(&self, allowed: &str) -> bool {
        if allowed.is_empty() {
            return false;
        }
        if let Some(hex_part) = allowed.strip_prefix("sha256:") {
            return !hex_part.is_empty()
                && self
                    .sha256_prefixed
                    .strip_prefix("sha256:")
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(hex_part));
        }
        if let Some(uri) = allowed.strip_prefix("uri:") {
            return !uri.is_empty() && self.san_uris.iter().any(|candidate| candidate == uri);
        }
        if let Some(dns) = allowed.strip_prefix("dns:") {
            return !dns.is_empty()
                && self
                    .san_dns
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(dns));
        }
        if let Some(cn) = allowed.strip_prefix("cn:") {
            return !cn.is_empty() && self.common_names.iter().any(|candidate| candidate == cn);
        }
        if allowed.starts_with("spiffe://") || allowed.contains("://") {
            return self.san_uris.iter().any(|candidate| candidate == allowed);
        }
        // Unprefixed legacy-free hostname/CN allowlist entry: matches SAN DNS
        // or Subject CN only (never SAN URIs, preventing CN/URI type confusion).
        self.common_names.iter().any(|cn| cn == allowed)
            || self
                .san_dns
                .iter()
                .any(|dns| dns.eq_ignore_ascii_case(allowed))
    }
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &first_len = input.get(1)?;
    let (len, header_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = input.get(2..2 + count)?;
        if len_bytes[0] == 0 || (count == 1 && len_bytes[0] < 128) {
            return None;
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, value, rest))
}

fn parse_x509_identities(der: &[u8]) -> Option<(Vec<String>, Vec<String>, Vec<String>)> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, cert_body, trailing) = read_der_tlv(der)?;
    if tag != 0x30 || !trailing.is_empty() {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xa0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber, signature, issuer, validity
    for _ in 0..4 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // subject (SEQUENCE)
    let (subj_tag, subject_der, mut rest) = read_der_tlv(tbs)?;
    let mut common_names = Vec::new();
    if subj_tag != 0x30 {
        return None;
    }
    extract_cns_from_name(subject_der, &mut common_names)?;
    // subjectPublicKeyInfo
    if let Some((_, _, after_spki)) = read_der_tlv(rest) {
        rest = after_spki;
    }
    // Scan optional [1], [2], [3] EXPLICIT extensions
    let mut san_dns = Vec::new();
    let mut san_uris = Vec::new();
    while !rest.is_empty() {
        let (field_tag, field_val, next) = read_der_tlv(rest)?;
        rest = next;
        if field_tag == 0xa3
            && let Some((0x30, mut exts, _)) = read_der_tlv(field_val)
        {
            while !exts.is_empty() {
                let (ext_tag, mut ext_body, next_ext) = read_der_tlv(exts)?;
                exts = next_ext;
                if ext_tag != 0x30 {
                    continue;
                }
                let (oid_tag, oid_bytes, after_oid) = read_der_tlv(ext_body)?;
                ext_body = after_oid;
                // OID 2.5.29.17 (id-ce-subjectAltName) = 55 1d 11
                if oid_tag != 0x06 || oid_bytes != [0x55, 0x1d, 0x11] {
                    continue;
                }
                // Optional critical BOOLEAN (0x01)
                if ext_body.first() == Some(&0x01) {
                    let (_, _, after_crit) = read_der_tlv(ext_body)?;
                    ext_body = after_crit;
                }
                // extnValue OCTET STRING (0x04) wrapping GeneralNames SEQUENCE (0x30)
                if let Some((0x04, octets, _)) = read_der_tlv(ext_body)
                    && let Some((0x30, mut names, _)) = read_der_tlv(octets)
                {
                    while !names.is_empty() {
                        let (gn_tag, gn_val, next_gn) = read_der_tlv(names)?;
                        names = next_gn;
                        if gn_val.is_ascii()
                            && let Ok(text) = std::str::from_utf8(gn_val)
                            && !text.is_empty()
                            && !text.chars().any(char::is_control)
                        {
                            match gn_tag {
                                0x82 => san_dns.push(text.to_owned()),
                                0x86 => san_uris.push(text.to_owned()),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
    Some((common_names, san_dns, san_uris))
}

fn extract_cns_from_name(mut name_der: &[u8], out: &mut Vec<String>) -> Option<()> {
    while !name_der.is_empty() {
        let (0x31, mut rdn, next_rdn) = read_der_tlv(name_der)? else {
            return None;
        };
        name_der = next_rdn;
        while !rdn.is_empty() {
            let (0x30, atv, next_atv) = read_der_tlv(rdn)? else {
                return None;
            };
            rdn = next_atv;
            let (0x06, oid, after_oid) = read_der_tlv(atv)? else {
                return None;
            };
            // OID 2.5.4.3 (commonName) = 55 04 03
            if oid == [0x55, 0x04, 0x03]
                && let (tag, val, []) = read_der_tlv(after_oid)?
                && let Some(text) = common_name_text(tag, val)
            {
                out.push(text);
            }
        }
    }
    Some(())
}

fn common_name_text(tag: u8, value: &[u8]) -> Option<String> {
    // X.520 DirectoryString. IA5 is also accepted for existing ASCII CNs.
    // Teletex is unambiguous here only for the ASCII subset.
    let text = match tag {
        0x0c => std::str::from_utf8(value).ok()?.to_owned(),
        0x13 | 0x14 | 0x16 if value.is_ascii() => std::str::from_utf8(value).ok()?.to_owned(),
        0x1e => {
            let (units, []) = value.as_chunks::<2>() else {
                return None;
            };
            units
                .iter()
                .map(|&unit| char::from_u32(u16::from_be_bytes(unit).into()))
                .collect::<Option<String>>()?
        }
        0x1c => {
            let (units, []) = value.as_chunks::<4>() else {
                return None;
            };
            units
                .iter()
                .map(|&unit| char::from_u32(u32::from_be_bytes(unit)))
                .collect::<Option<String>>()?
        }
        _ => return None,
    };
    (!text.is_empty() && !text.chars().any(char::is_control)).then_some(text)
}

#[derive(Clone)]
pub struct ServerIdentity {
    config: Arc<rustls::ServerConfig>,
    client_auth_required: bool,
}
impl ServerIdentity {
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, TlsError> {
        Self::from_pem_with_client_ca(chain, key, None)
    }

    /// Build a strict TLS 1.2+ / TLS 1.3 server identity, optionally requiring
    /// verified mTLS client certificates signed by `client_ca`.
    pub fn from_pem_with_client_ca(
        chain: &[u8],
        key: &[u8],
        client_ca: Option<&[u8]>,
    ) -> Result<Self, TlsError> {
        let chain = certificates(chain)?;
        let key_blocks = sections(
            key,
            &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
            MAX_KEY_BYTES,
        )?;
        if key_blocks.len() != 1 {
            return Err(TlsError);
        }
        let key = PrivateKeyDer::from_pem_slice(key_blocks[0]).map_err(|_| TlsError)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| TlsError)?;
        let (config, client_auth_required) = if let Some(ca_pem) = client_ca {
            let ca_certs = certificates(ca_pem)?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in ca_certs {
                roots.add(cert).map_err(|_| TlsError)?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .map_err(|_| TlsError)?;
            let cfg = builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain, key)
                .map_err(|_| TlsError)?;
            (cfg, true)
        } else {
            let cfg = builder
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .map_err(|_| TlsError)?;
            (cfg, false)
        };
        Ok(Self {
            config: Arc::new(config),
            client_auth_required,
        })
    }

    pub fn from_files(chain: &Path, key: &Path) -> Result<Self, TlsError> {
        Self::from_files_with_client_ca(chain, key, None)
    }

    pub fn from_files_with_client_ca(
        chain: &Path,
        key: &Path,
        client_ca: Option<&Path>,
    ) -> Result<Self, TlsError> {
        let chain_bytes = read_material(chain, MAX_CERT_BYTES)?;
        let key_bytes = read_material(key, MAX_KEY_BYTES)?;
        let ca_bytes = match client_ca {
            Some(path) => Some(read_material(path, MAX_CERT_BYTES)?),
            None => None,
        };
        Self::from_pem_with_client_ca(&chain_bytes, &key_bytes, ca_bytes.as_deref())
    }

    pub fn requires_client_auth(&self) -> bool {
        self.client_auth_required
    }

    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::clone(&self.config))
    }
}

struct ForcedClose {
    closed: AtomicBool,
    changed: Arc<Notify>,
}
struct CloseOnDrop(Arc<ForcedClose>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}
impl ForcedClose {
    async fn wait(&self) {
        let changed = self.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if !self.closed.load(Ordering::Acquire) {
            changed.await;
        }
    }
}
async fn bound_exchange(
    axum::extract::State(force): axum::extract::State<Arc<ForcedClose>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    tokio::select! {
        _=force.wait()=>axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
        response=next.run(request)=>response,
    }
}
type Closed = std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>;
struct Connection {
    stream: TlsStream<TcpStream>,
    _permit: OwnedSemaphorePermit,
    idle: std::pin::Pin<Box<Sleep>>,
    force: Arc<ForcedClose>,
    changed: Closed,
}
impl Connection {
    fn check(&mut self, cx: &mut std::task::Context<'_>) -> std::io::Result<()> {
        if self.force.closed.load(Ordering::Acquire) {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        if self.changed.as_mut().poll(cx).is_ready() || self.idle.as_mut().poll(cx).is_ready() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        if self.force.closed.load(Ordering::Acquire) {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
    fn activity(&mut self) {
        self.idle
            .as_mut()
            .reset(Instant::now() + Duration::from_secs(30));
    }
}
impl AsyncRead for Connection {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Err(error) = self.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        let before = buffer.filled().len();
        let result = std::pin::Pin::new(&mut self.stream).poll_read(cx, buffer);
        if result.is_ready() && buffer.filled().len() > before {
            self.activity();
        }
        result
    }
}
impl AsyncWrite for Connection {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if let Err(error) = self.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        let result = std::pin::Pin::new(&mut self.stream).poll_write(cx, bytes);
        if matches!(result, std::task::Poll::Ready(Ok(count)) if count > 0) {
            self.activity();
        }
        result
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Err(error) = self.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Err(error) = self.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
struct Listener {
    socket: TcpListener,
    acceptor: TlsAcceptor,
    connections: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    pending: JoinSet<Option<(Connection, SocketAddr)>>,
    force: Arc<ForcedClose>,
}
impl axum::serve::Listener for Listener {
    type Io = Connection;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                complete = self.pending.join_next(), if !self.pending.is_empty() => {
                    if let Some(Ok(Some(connection))) = complete { return connection; }
                }
                accepted = self.socket.accept() => {
                    let Ok((stream, address)) = accepted else { tokio::time::sleep(Duration::from_millis(100)).await; continue; };
                    let Ok(permit) = self.connections.clone().try_acquire_owned() else { continue; };
                    let Ok(handshake) = self.handshakes.clone().try_acquire_owned() else { continue; };
                    let acceptor = self.acceptor.clone();
                    let force = self.force.clone();
                    self.pending.spawn(async move {
                        let result = tokio::time::timeout(Duration::from_secs(2), acceptor.accept(stream)).await;
                        drop(handshake);
                        let Ok(Ok(stream)) = result else { return None; };
                        Some((Connection { stream, _permit: permit, idle: Box::pin(tokio::time::sleep(Duration::from_secs(30))), changed: Box::pin(force.changed.clone().notified_owned()), force }, address))
                    });
                }
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.socket.local_addr()
    }
}

/// Owns pending handshakes and forces active IO closed after a bounded drain.
/// The material is retained in memory; changing its source files is not reload.
pub async fn serve(
    listener: TcpListener,
    router: axum::Router,
    identity: ServerIdentity,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    use futures_util::FutureExt;
    let force = Arc::new(ForcedClose {
        closed: AtomicBool::new(false),
        changed: Arc::new(Notify::new()),
    });
    let _close_on_drop = CloseOnDrop(force.clone());
    let router = router.layer(axum::middleware::from_fn_with_state(
        force.clone(),
        bound_exchange,
    ));
    let listener = Listener {
        socket: listener,
        acceptor: identity.acceptor(),
        connections: Arc::new(Semaphore::new(32)),
        handshakes: Arc::new(Semaphore::new(8)),
        pending: JoinSet::new(),
        force: force.clone(),
    };
    let shutdown = shutdown.shared();
    let axum_shutdown = {
        let shutdown = shutdown.clone();
        let force = force.clone();
        async move {
            // Axum owns a forwarding task for this signal. It must also
            // finish when this serving owner is dropped, so its Shared
            // cannot retain the caller's Pending shutdown/resources forever.
            tokio::select! { _ = shutdown => {}, _ = force.wait() => {} }
        }
    };
    let serving = axum::serve(listener, router)
        .with_graceful_shutdown(axum_shutdown)
        .into_future();
    tokio::pin!(serving);
    tokio::select! {
        result = &mut serving => result,
        _ = shutdown => {
            match tokio::time::timeout(Duration::from_secs(5), &mut serving).await {
                Ok(result) => result,
                Err(_) => {
                    force.closed.store(true, Ordering::Release);
                    force.changed.notify_waiters();
                    // Axum owns connection tasks; forced IO wakes their reads
                    // and writes. This future remains owned until they join.
                    serving.await
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
