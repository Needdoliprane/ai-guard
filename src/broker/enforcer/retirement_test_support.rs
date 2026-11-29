//! Shared private fixture for writer/guardian composition tests only.
//!
//! The caller supplies its actual test Journal/control Arm and receipt in the
//! registration. The sole runtime substitution is the explicitly SYNTHETIC
//! Ready hook already authorized for the native actor IPC regression tests.
//! Registration auth, original capability, revoke, writer/audit authorization,
//! actual native join and verified Q all use their real producers.

use super::{super::client::EnforcerFullClientV3, tests::OriginalIpcFixture};
use crate::broker::enforcer::{
    CancelGeneration, EnforcedSlot, EnforcerError, EnforcerResult, ProspectiveRegistrationV1,
    RegistrationV1,
};
use uuid::Uuid;

/// Retains the real private role, listener, native handles and cleanup owner.
/// No live witness or authorization can be constructed from fixture data.
pub(crate) struct OriginalUnusedFixture {
    fixture: Option<OriginalIpcFixture>,
}

/// Real private/native prospective factory with synthetic Ready only after
/// binding. It never invokes a motor or provider for the fixture's live Arm.
pub(crate) struct ProspectiveFixture {
    fixture: Option<OriginalIpcFixture>,
}
impl ProspectiveFixture {
    pub(crate) async fn start(installation_id: Uuid, max_slots: u32) -> Self {
        Self {
            fixture: Some(
                OriginalIpcFixture::start_with_capacity(installation_id, max_slots).await,
            ),
        }
    }
    pub(crate) async fn client(&self) -> EnforcerFullClientV3 {
        self.fixture.as_ref().unwrap().client().await
    }
    pub(crate) fn install(&mut self, prospective: &ProspectiveRegistrationV1) {
        self.fixture
            .as_mut()
            .unwrap()
            .install_arm(prospective.arm_id(), false);
    }
    /// The real executor allocates its Arm UUID. Select the synthetic runtime
    /// by its already known physical operation and the fixture's native epoch.
    pub(crate) fn install_for_operation(&mut self, physical: Uuid) {
        self.fixture.as_mut().unwrap().install_target(
            super::tests::SyntheticTarget::PhysicalOperation(physical),
            true,
        );
    }
    pub(crate) async fn stop_client(
        &self,
    ) -> EnforcerResult<crate::broker::enforcer::EnforcerStopClient> {
        self.fixture.as_ref().unwrap().stop_client().await
    }
    fn worker(
        &self,
        operation: Uuid,
    ) -> EnforcerResult<(
        &super::tests::SyntheticReadyControl,
        std::sync::Arc<super::FullActor>,
    )> {
        let (_, control) = self
            .fixture
            .as_ref()
            .unwrap()
            .controls
            .iter()
            .find(|(target, _)| {
                *target == super::tests::SyntheticTarget::PhysicalOperation(operation)
            })
            .ok_or(EnforcerError::NotReady)?;
        let actor = control
            .actor
            .lock()
            .unwrap()
            .upgrade()
            .ok_or(EnforcerError::NotReady)?;
        if actor.registration.owned.handle.operation_id() != operation
            || !matches!(
                &actor.registration.arm.subject,
                crate::control::ArmSubjectV1::Worker
            )
        {
            return Err(EnforcerError::Conflict);
        }
        Ok((control, actor))
    }
    pub(crate) fn worker_anchor(&self, operation: Uuid) -> EnforcerResult<(Uuid, String)> {
        let (_, actor) = self.worker(operation)?;
        Ok((
            actor.key.epoch,
            actor.registration.arm.deadline_ns_decimal.clone(),
        ))
    }
    pub(crate) fn on_missing_worker_sample(
        &self,
        operation: Uuid,
        probe: impl FnOnce() + Send + 'static,
    ) -> EnforcerResult<()> {
        let (control, _) = self.worker(operation)?;
        *control.missing_sample.lock().unwrap() = Some(Box::new(probe));
        Ok(())
    }
    pub(crate) fn supply_worker_sample(
        &self,
        operation: Uuid,
        command: Uuid,
        started: chrono::DateTime<chrono::FixedOffset>,
    ) -> EnforcerResult<()> {
        let (control, actor) = self.worker(operation)?;
        *control.sample.lock().unwrap() = Some((command, started));
        actor.wake.notify_all();
        Ok(())
    }
    pub(crate) async fn finish(mut self) {
        if let Some(fixture) = self.fixture.take() {
            fixture.finish().await;
        }
    }
}

impl OriginalUnusedFixture {
    pub(crate) async fn register(
        installation_id: Uuid,
        registration: RegistrationV1,
    ) -> EnforcerResult<(Self, EnforcerFullClientV3, EnforcedSlot)> {
        Self::register_with_generation(installation_id, registration, CancelGeneration::new()).await
    }

    /// Share the caller's actual cancellation owner with the registered slot.
    pub(crate) async fn register_with_generation(
        installation_id: Uuid,
        registration: RegistrationV1,
        generation: CancelGeneration,
    ) -> EnforcerResult<(Self, EnforcerFullClientV3, EnforcedSlot)> {
        if installation_id.is_nil() {
            return Err(EnforcerError::InvalidInput);
        }
        let mut fixture = OriginalIpcFixture::start_for_installation(installation_id).await;
        // The hook runs only after NativeOwners owns the actual registered
        // thread. It may return normally only after that actor's real T/exit.
        fixture.install(&registration, true);
        let client = fixture.client().await;
        match fixture
            .register_new(&client, registration, generation)
            .await
        {
            Ok(slot) => Ok((
                Self {
                    fixture: Some(fixture),
                },
                client,
                slot,
            )),
            Err(error) => {
                fixture.finish().await;
                Err(error)
            }
        }
    }

    /// Connect the real restricted client to this fixture's existing role.
    pub(crate) async fn stop_client(
        &self,
    ) -> EnforcerResult<crate::broker::enforcer::EnforcerStopClient> {
        self.fixture
            .as_ref()
            .ok_or(EnforcerError::Unavailable)?
            .stop_client()
            .await
    }

    /// Close the normal owned listener after the caller's real revoke, without
    /// changing or restoring any namespace or granting new authority.
    pub(crate) async fn stop_listener_preserving_endpoint(&mut self) -> EnforcerResult<()> {
        self.fixture
            .as_mut()
            .ok_or(EnforcerError::Unavailable)?
            .stop_listener_preserving_endpoint()
            .await
    }

    /// Join all owned native/support work after collecting the test result.
    /// An unhealthy anchor is preserved instead of unlinked from a live lease.
    pub(crate) async fn finish(mut self) {
        if let Some(fixture) = self.fixture.take() {
            fixture.finish().await;
        }
    }
}
