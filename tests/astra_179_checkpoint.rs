#![cfg(unix)]

use agentsandbox::{
    aifm::{
        DockerPersistentWorkspaceBackend, KubernetesPersistentWorkspaceBackend,
        PersistentWorkspaceBackend, PersistentWorkspaceRecordV1,
    },
    control_fs::PrivateFile,
    runtime::kubernetes::{KubernetesAuthorityV1, KubernetesCredentials},
};
use base64::Engine as _;
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::protocol::{Message, Role},
};
use uuid::Uuid;

const K8S_TOKEN: &str = "astra179-k8s-checkpoint-bearer-token-000000000000001";
const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn generate_loopback_tls(dir: &Path) -> (PathBuf, PathBuf, PathBuf, String) {
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_crt = dir.join("srv.crt");
    let srv_ext = dir.join("srv.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_crt.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        "/CN=astra179-k8s-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    run(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=127.0.0.1",
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-extfile",
        srv_ext.to_str().unwrap(),
        "-out",
        srv_crt.to_str().unwrap(),
        "-days",
        "2",
    ]);
    fs::set_permissions(&ca_crt, fs::Permissions::from_mode(0o600)).unwrap();
    let ca_sha = hex::encode(Sha256::digest(fs::read(&ca_crt).unwrap()));
    (ca_crt, srv_crt, srv_key, ca_sha)
}

async fn start_mock_exec_server(dir: &Path) -> (String, PathBuf, String, JoinHandle<()>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (ca_crt, srv_crt, srv_key, ca_sha) = generate_loopback_tls(dir);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&srv_crt)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(&srv_key).unwrap();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let target = req_line.split_whitespace().nth(1).unwrap_or("").to_owned();
                let mut headers = BTreeMap::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                let key = headers
                    .get("sec-websocket-key")
                    .cloned()
                    .unwrap_or_default();
                let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
                ctx.update(key.as_bytes());
                ctx.update(WEBSOCKET_GUID);
                let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish());
                let mut stream = reader.into_inner();
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
                );
                if stream.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;

                // Always emit 512 KiB of diagnostic stderr (ASTRA-179).
                let stderr_chunk = vec![b'd'; 64 * 1024];
                for _ in 0..8 {
                    let mut frame = Vec::with_capacity(1 + stderr_chunk.len());
                    frame.push(2u8);
                    frame.extend_from_slice(&stderr_chunk);
                    if ws.send(Message::Binary(frame.into())).await.is_err() {
                        return;
                    }
                }

                if target.contains("/pods/fixture-large/exec") {
                    let chunk = vec![b'a'; 512 * 1024];
                    for _ in 0..128 {
                        let mut frame = Vec::with_capacity(1 + chunk.len());
                        frame.push(1u8);
                        frame.extend_from_slice(&chunk);
                        if ws.send(Message::Binary(frame.into())).await.is_err() {
                            return;
                        }
                    }
                    let _ = ws.send(Message::Binary(vec![1u8, b'x'].into())).await;
                } else {
                    let mut frame = vec![1u8];
                    frame.extend_from_slice(b"fixture archive");
                    if ws.send(Message::Binary(frame.into())).await.is_err() {
                        return;
                    }
                }

                let status_json = if target.contains("/pods/fixture-fail/exec") {
                    json!({"metadata":{},"status":"Failure","reason":"NonZeroExitCode"})
                } else {
                    json!({"metadata":{},"status":"Success"})
                };
                let mut st_frame = vec![3u8];
                st_frame.extend_from_slice(&serde_json::to_vec(&status_json).unwrap());
                let _ = ws.send(Message::Binary(st_frame.into())).await;
                let _ = ws.send(Message::Close(None)).await;
                let _ = ws.next().await;
            });
        }
    });

    (
        format!("https://127.0.0.1:{}", addr.port()),
        ca_crt,
        ca_sha,
        handle,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_completion_survives_diagnostics_and_keeps_archive_guards() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let producer = root.join("archive-producer");
    fs::write(
        &producer,
        r#"#!/bin/sh
exec python3 -I -B -c '
import os, signal, sys
signal.alarm(15 if "fixture-large" in sys.argv else 3)
os.write(2, b"d" * (512 * 1024))
if "fixture-large" in sys.argv:
    for _ in range(64):
        payload = memoryview(b"a" * (1024 * 1024))
        while payload:
            payload = payload[os.write(1, payload):]
    os.write(1, b"x")
else:
    os.write(1, b"fixture archive")
sys.exit(7 if "fixture-fail" in sys.argv else 0)
' "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&producer, fs::Permissions::from_mode(0o700)).unwrap();

    let docker = DockerPersistentWorkspaceBackend::new(
        producer,
        "synthetic".into(),
        "runsc".into(),
        root.clone(),
        None,
    );

    let (endpoint, ca_crt, ca_sha, server_handle) = start_mock_exec_server(&root).await;
    let tok_path = root.join("k8s.token");
    fs::write(&tok_path, K8S_TOKEN).unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
    let authority = KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        &endpoint,
        "11111111-1111-4111-8111-111111111111",
        "synthetic",
        "22222222-2222-4222-8222-222222222222",
        &ca_sha,
    )
    .unwrap();
    let kubernetes = KubernetesPersistentWorkspaceBackend::connect(
        &authority,
        KubernetesCredentials::bearer(
            PrivateFile::open(&ca_crt, 65_536).unwrap(),
            PrivateFile::open(&tok_path, 8192).unwrap(),
        ),
        "synthetic".into(),
        "synthetic".into(),
        "synthetic".into(),
        "gvisor".into(),
        None,
    )
    .unwrap();

    let record: PersistentWorkspaceRecordV1 = serde_json::from_value(json!({
        "schema_version": "aifm.persistent-workspace.v1",
        "workspace_id": "00000000-0000-0000-0000-000000000001",
        "installation_id": "00000000-0000-0000-0000-000000000002",
        "tenant_id": "00000000-0000-0000-0000-000000000003",
        "owner_principal_id": "fixture",
        "owner_display_name": "Fixture",
        "label": "Fixture",
        "state": "RUNNING",
        "generation": 1,
        "runtime_kind": "docker",
        "image_digest": "synthetic",
        "image_ref": "synthetic",
        "volume_name": "synthetic",
        "workload_name": "fixture-ok",
        "ui_base_path": "/",
        "resources": {},
        "idle_sleep_secs": 60,
        "ttl_secs": 300,
        "c14_relay_config": {
            "relay_url": "https://relay.example.invalid",
            "model_profile_id": "synthetic",
            "guardport_url": "https://guard.example.invalid"
        },
        "storage_bytes_used": 0,
        "created_at": 1,
        "updated_at": 1,
        "last_active_at": 1,
        "expires_at": 300
    }))
    .unwrap();
    for (name, backend) in [
        ("docker", &docker as &dyn PersistentWorkspaceBackend),
        ("kubernetes", &kubernetes as &dyn PersistentWorkspaceBackend),
    ] {
        let path = root.join(format!("{name}.archive"));
        let receipt = backend.checkpoint_workspace(&record, &path);
        let (_, size) =
            receipt.expect("small checkpoint completes despite ordinary diagnostic output");
        assert_eq!(size, 15);
        assert_eq!(fs::read(&path).unwrap(), b"fixture archive");
        assert!(backend.checkpoint_workspace(&record, &path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"fixture archive");
        let failure = root.join(format!("{name}.partial"));
        for (marker, message, retryable) in [
            ("fixture-fail", "checkpoint tar exited non-zero", true),
            ("fixture-large", "checkpoint exceeds 64 MiB limit", false),
        ] {
            let mut failing = record.clone();
            failing.workload_name = marker.into();
            let error = backend
                .checkpoint_workspace(&failing, &failure)
                .unwrap_err();
            assert_eq!(error.message, message);
            assert_eq!(error.retryable, retryable);
            assert!(!failure.exists());
        }
    }
    server_handle.abort();
}
