//! Kernel-bound custody for the Full3 guardian of the disposable STOP installation.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use agentsandbox::{broker::local_ipc::EndpointRecordV1, control_fs::Directory};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::path::Path;
use uuid::Uuid;

#[cfg(target_os = "macos")]
#[path = "owned_darwin.rs"]
#[allow(
    dead_code,
    reason = "The legacy restart harness also uses this identity's reap checks"
)]
mod owned_darwin;
#[cfg(target_os = "macos")]
use owned_darwin::DarwinIdentity as NativeIdentity;
#[cfg(target_os = "linux")]
#[path = "owned_linux.rs"]
mod owned_linux;
#[cfg(target_os = "linux")]
use owned_linux::LinuxIdentity as NativeIdentity;

pub(super) struct NativeGuardian {
    endpoints: Directory,
    endpoint: EndpointRecordV1,
    identity: NativeIdentity,
}

impl NativeGuardian {
    pub(super) async fn capture(
        broker_root: &Path,
        installation: Uuid,
        broker_pid: u32,
        executable: &Path,
    ) -> Result<Self> {
        let role = Directory::open_existing(&broker_root.join("guard"))?;
        let retirement = Directory::open_existing(&role.path().join("retirement"))?;
        let genesis = retirement.read_private_file("genesis.json", 4096)?;
        let record: Value = serde_json::from_slice(genesis.bytes())?;
        ensure!(
            record["installation_id"] == installation.to_string(),
            "unexpected Full3 fixture installation"
        );
        let announcements = Directory::open_existing(&role.path().join("announcements"))?;
        let publication = announcements.read_private_file("e-0001.json", 4096)?;
        let record: Value = serde_json::from_slice(publication.bytes())?;
        ensure!(
            record["version"] == 1 && record["sequence"] == 1,
            "unexpected fresh Full3 endpoint"
        );
        let endpoint: EndpointRecordV1 = serde_json::from_value(record["endpoint"].clone())?;
        let endpoints = Directory::open_existing(&role.path().join("endpoints"))?;
        let stream = endpoint.connect_checked(&endpoints).await?;
        let identity = NativeIdentity::capture(&stream, broker_pid, executable)?;
        role.revalidate()?;
        genesis.revalidate()?;
        publication.revalidate()?;
        Ok(Self {
            endpoints,
            endpoint,
            identity,
        })
    }

    pub(super) async fn close(self) -> Result<()> {
        if self.identity.exited()? {
            return Ok(());
        }
        let signalled = async {
            let stream = self.endpoint.connect_checked(&self.endpoints).await?;
            self.identity.signal_retained_peer(&stream)
        }
        .await;
        // The guardian may have exited normally between the first observation
        // and reconnecting. Only its original kernel identity can confirm this.
        if self.identity.exited()? {
            return Ok(());
        }
        signalled?;
        self.identity.wait_exit().await
    }
}
