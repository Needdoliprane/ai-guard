//! Restrictive existing Legacy reconnection.
use super::*;

impl EnforcerClient {
    pub(in crate::broker::enforcer::client) async fn connect_existing_legacy_mode(
        root: &Directory,
        executable: &Path,
        slots: u32,
        recovery: u32,
        auto_recovery: bool,
    ) -> EnforcerResult<Self> {
        if !(1..=MAX_SLOTS).contains(&slots) || recovery > MAX_SLOTS || !executable.is_absolute() {
            return Err(EnforcerError::InvalidInput);
        }
        root.revalidate()
            .map_err(|_| EnforcerError::UnsafeFilesystem)?;
        // Existing/cold never bootstraps missing auth, lock or namespaces.
        let secret = capability(root, false)?;
        if let Some(endpoint) = load_endpoint(root)? {
            match Self::connect(
                root,
                executable,
                endpoint,
                secret,
                slots,
                recovery,
                auto_recovery,
            )
            .await
            {
                Ok(client) => return Ok(client),
                Err(ConnectFailure::Absent) => {}
                Err(ConnectFailure::Other(error)) => return Err(error),
            }
        }
        let lease = RoleLease::acquire_existing(root)?;
        drop(lease);
        spawn_helper_config(
            root,
            executable,
            slots,
            HelperMode::LegacyExisting {
                max_recovery_stop_owners: recovery,
            },
        )?;
        let expires = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(endpoint) = load_endpoint(root)? {
                match Self::connect(
                    root,
                    executable,
                    endpoint,
                    secret,
                    slots,
                    recovery,
                    auto_recovery,
                )
                .await
                {
                    Ok(client) => return Ok(client),
                    Err(ConnectFailure::Absent) => {}
                    Err(ConnectFailure::Other(error)) => return Err(error),
                }
            }
            if Instant::now() >= expires {
                return Err(EnforcerError::Unavailable);
            }
            tokio::time::sleep(POLL).await;
        }
    }
}
