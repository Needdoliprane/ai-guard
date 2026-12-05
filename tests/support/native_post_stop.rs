//! Oracle for one real owned service. All reads and the personal STOP enter the
//! gateway, with a read-only query on the fixture's database for start IDs.
use super::*;
use agentsandbox::control::session_control::SessionLaunchReceiptV1;
use rusqlite::{Connection, OpenFlags};

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

type TerminalExchange = ([u8; 32], [u8; 32]);

/// Bound only to the fixture's loopback origin. After the real gateway has
/// committed its first successful terminal transition, drop precisely that
/// response body. Other methods keep the production request and response.
pub(super) struct ReplyCut {
    service: tokio::task::JoinHandle<()>,
    terminal_replies: Arc<Mutex<Vec<TerminalExchange>>>,
}

impl Drop for ReplyCut {
    fn drop(&mut self) {
        self.service.abort();
    }
}

impl ReplyCut {
    pub(super) async fn start(address: std::net::SocketAddr, upstream: String) -> Result<Self> {
        ensure!(address.ip().is_loopback());
        let client = http_client()?;
        let terminal_replies = Arc::new(Mutex::new(Vec::new()));
        let records = Arc::clone(&terminal_replies);
        let fixture = axum::Router::new().fallback(move |request: Request<Body>| {
            let client = client.clone();
            let origin = upstream.clone();
            let records = Arc::clone(&records);
            async move {
                let forward = async {
                    let (parts, body) = request.into_parts();
                    let bytes = to_bytes(body, 4 * 1024 * 1024).await?;
                    let target = parts.uri.path_and_query().context("missing target")?;
                    let terminal = parts.uri.path().ends_with("/transitions")
                        && serde_json::from_slice::<Value>(&bytes)
                            .ok()
                            .is_some_and(|v| {
                                v.pointer("/transition/observation/status")
                                    .and_then(Value::as_str)
                                    == Some("exited")
                            });
                    let input = Sha256::digest(&bytes);
                    let response = client
                        .request(parts.method, format!("{origin}{target}"))
                        .headers(parts.headers)
                        .body(bytes)
                        .send()
                        .await?;
                    let status = response.status();
                    let headers = response.headers().clone();
                    let bytes = response.bytes().await?;
                    if terminal && status.is_success() {
                        let drop_reply = {
                            let mut replies = records
                                .lock()
                                .map_err(|_| anyhow::anyhow!("terminal reply mutex"))?;
                            replies.push((input.into(), Sha256::digest(&bytes).into()));
                            replies.len() == 1
                        };
                        if drop_reply {
                            let broken = futures_util::stream::once(std::future::ready(Err::<
                                axum::body::Bytes,
                                _,
                            >(
                                std::io::Error::from(std::io::ErrorKind::ConnectionReset),
                            )));
                            return Ok::<Response, anyhow::Error>(Response::new(
                                Body::from_stream(broken),
                            ));
                        }
                    }
                    Ok((status, headers, bytes).into_response())
                };
                forward
                    .await
                    .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
            }
        });
        let listener = tokio::net::TcpListener::bind(address).await?;
        let service = tokio::spawn(async move {
            let _ = axum::serve(listener, fixture).await;
        });
        Ok(Self {
            service,
            terminal_replies,
        })
    }

    pub(super) async fn verify(
        &self,
        client: &reqwest::Client,
        origin: &str,
        bearer: &str,
        launch: &SessionLaunchReceiptV1,
        database: &Path,
    ) -> Result<()> {
        let get = |path: &'static str| async move {
            let (_, admin) = human_contexts(client, origin, bearer).await?;
            Ok::<Value, anyhow::Error>(
                client
                    .get(format!("{origin}/api/v1/human/{path}"))
                    .bearer_auth(bearer)
                    .header("x-aiguard-context", admin)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<Value>()
                    .await?,
            )
        };
        let worker_page = |page: Value| -> Option<Value> {
            page["items"]
                .as_array()?
                .iter()
                .find(|row| row["session_id"] == launch.session_id)
                .cloned()
        };
        let wait = |state: &'static str, seconds: u64| async move {
            let until = tokio::time::Instant::now() + Duration::from_secs(seconds);
            loop {
                let item = worker_page(get("workers?limit=10").await?);
                if let Some(worker) = &item
                    && worker["state"] == state
                {
                    return Ok::<_, anyhow::Error>(worker.clone());
                }
                ensure!(
                    tokio::time::Instant::now() < until,
                    "worker did not reach {state}: state={} quota_held={}",
                    item.as_ref().map(|w| &w["state"]).unwrap_or(&Value::Null),
                    item.as_ref()
                        .map(|w| &w["quota_held"])
                        .unwrap_or(&Value::Null),
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        let before = wait("running", 600).await?;
        ensure!(before["quota_held"] == true);
        let worker = before["worker_id"].as_str().context("missing worker id")?;
        let attempt = before["attempt_id"]
            .as_str()
            .context("missing attempt id")?;
        let identity = || -> Result<(String, String, String, String)> {
            let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            Ok(db.query_row(
            "SELECT container_id,volume_name,start_operation_id,start_emitter_id FROM worker_attempts WHERE worker_id=?1 AND attempt_id=?2",
            [worker, attempt],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?)
        };
        let original = identity()?;
        eprintln!(
            "owned_post_stop running worker={worker} attempt={attempt} cid={} volume={}",
            original.0, original.1
        );
        let operation = Uuid::new_v4();
        let (personal, _) = human_contexts(client, origin, bearer).await?;
        let receipt: Value = client
            .post(format!(
                "{origin}/api/v1/human/owned/sessions/{}/stop",
                launch.session_id
            ))
            .bearer_auth(bearer)
            .header("x-aiguard-context", personal)
            .json(&json!({"version":1,"operation_id":operation}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(
            receipt["operation_id"] == operation.to_string()
                && receipt["launch_operation_id"] == launch.operation_id.to_string()
        );
        eprintln!(
            "owned_post_stop personal_stop receipt={}",
            receipt["audit_seq"]
        );
        let after = wait("terminal", 360).await?;
        ensure!(
            after["worker_id"] == worker
                && after["attempt_id"] == attempt
                && after["quota_held"] == false
        );
        ensure!(after["last_observation"]["exit_code"] == "137");
        ensure!(
            after["last_observation"]["restart_count"] == 0
                && after["observed_started_at"] == before["observed_started_at"]
        );
        ensure!(identity()? == original, "start or runtime identity changed");
        ensure!(get("admin/quota").await?["quota"]["held_workers"] == "0");
        let usage = get("admin/usage?limit=10").await?;
        let rows = usage["items"]
            .as_array()
            .context("missing allocation list")?;
        ensure!(
            rows.len() == 1
                && rows[0]["attempt_id"] == attempt
                && rows[0]["worker_id"] == worker
                && rows[0]["source"]["container_id"] == original.0
                && rows[0]["billable"] == false
        );
        let until = tokio::time::Instant::now() + Duration::from_secs(300);
        loop {
            {
                let acknowledgements = self
                    .terminal_replies
                    .lock()
                    .map_err(|_| anyhow::anyhow!("terminal reply mutex"))?;
                if acknowledgements.len() >= 2 {
                    ensure!(
                        acknowledgements.len() == 2 && acknowledgements[0] == acknowledgements[1],
                        "replayed terminal request or receipt diverged"
                    );
                    eprintln!(
                        "owned_post_stop terminal_replay exchanges=2 request_sha256={} response_sha256={}",
                        hex::encode(acknowledgements[0].0),
                        hex::encode(acknowledgements[0].1)
                    );
                    break;
                }
            }
            ensure!(
                tokio::time::Instant::now() < until,
                "committed terminal response was never replayed"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let terminal_id = rows[0]["terminal_observation_id"]
            .as_str()
            .context("missing terminal operation")?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(420);
        let audit_order = loop {
            let sequences = {
                let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                let terminal: (i64, Option<i64>) = db.query_row(
                    "SELECT count(*),min(seq) FROM events WHERE kind='control.worker.transition'
                     AND json_extract(payload,'$.data.operation_id')=?1
                     AND json_extract(payload,'$.data.worker.worker_id')=?2
                     AND json_extract(payload,'$.data.worker.attempt.attempt_id')=?3",
                    [terminal_id, worker, attempt],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let result: (i64, Option<i64>) = db.query_row(
                    "SELECT count(*),min(seq) FROM events WHERE kind='broker.batch.result'
                     AND json_extract(payload,'$.data.worker_id')=?1
                     AND json_extract(payload,'$.data.attempt_id')=?2",
                    [worker, attempt],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let retirement: (i64, Option<i64>, Option<i64>) = db.query_row(
                    "SELECT count(*),min(p.seq),min(f.seq) FROM events p JOIN events f ON
                     json_extract(p.payload,'$.data.identity_hash')=json_extract(f.payload,'$.data.identity_hash')
                     WHERE p.kind='broker.retirement.pending' AND f.kind='broker.retirement.final'
                     AND json_extract(p.payload,'$.session_id')=?1 AND json_extract(f.payload,'$.session_id')=?1
                     AND p.seq>?2", rusqlite::params![launch.session_id,result.1], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
                ensure!(
                    terminal.0 == 1
                        && (0..=1).contains(&result.0)
                        && (0..=1).contains(&retirement.0),
                    "ambiguous terminal, publication or retirement"
                );
                match (terminal.1, result.1, retirement.1, retirement.2) {
                    (Some(t), Some(o), Some(p), Some(f)) if t < o && o < p && p < f => {
                        Some((t, o, p, f))
                    }
                    _ => None,
                }
            };
            if let Some(ordered) = sequences {
                break ordered;
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "acknowledged result or Full3 retirement missing"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        };
        eprintln!(
            "owned_post_stop audit terminal={} result={} retirement_pending={} retirement_final={}",
            audit_order.0, audit_order.1, audit_order.2, audit_order.3
        );
        // Allow a second periodic service pass; the original observation and
        // allocation must keep their identities, revisions and amounts.
        tokio::time::sleep(Duration::from_secs(7)).await;
        let again = wait("terminal", 10).await?;
        ensure!(again["revision"] == after["revision"] && identity()? == original);
        ensure!(get("admin/usage?limit=10").await?["items"] == usage["items"]);
        eprintln!(
            "owned_post_stop terminal=137 held_workers=0 allocations=1 billable=false original_start=true stable_second_read=true terminal_ack_lost_then_replayed=true"
        );
        Ok(())
    }
}

/// STOP keeps the container for observation. The harness removes only the
/// exact ID recorded by its fresh installation, after comparing Docker's
/// name and ID to the namespace-scoped journaled identity.
pub(super) async fn remove_fixture_worker(
    docker: &str,
    endpoint: &str,
    namespace: Uuid,
    database: &Path,
) -> Result<()> {
    let owned = {
        let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut query = db.prepare(
            "SELECT container_id,stable_name FROM worker_attempts WHERE container_id IS NOT NULL",
        )?;
        query
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for (cid, name) in owned {
        ensure!(
            cid.len() == 64
                && cid.bytes().all(|b| b.is_ascii_hexdigit())
                && name.starts_with(&format!("aig-{}-", namespace.simple()))
        );
        let identified = Command::new(docker)
            .args([
                "--host",
                endpoint,
                "ps",
                "-a",
                "--no-trunc",
                "--filter",
                &format!("id={cid}"),
                "--format",
                "{{.ID}} {{.Names}}",
            ])
            .output()
            .await?;
        ensure!(identified.status.success());
        let present = String::from_utf8(identified.stdout)?;
        if present.trim().is_empty() {
            continue;
        }
        ensure!(present.trim() == format!("{cid} {name}"));
        let removed = Command::new(docker)
            .args(["--host", endpoint, "rm", "--force", &cid])
            .output()
            .await?;
        ensure!(removed.status.success(), "test-owned worker cleanup failed");
    }
    Ok(())
}
