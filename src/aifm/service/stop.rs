use crate::aifm::{AifmErrorCodeV1, AifmServiceError, PersistentWorkspaceBackendError};

pub(super) fn confirmed<T>(
    outcome: Option<Result<T, PersistentWorkspaceBackendError>>,
) -> Result<T, AifmServiceError> {
    outcome
        .and_then(Result::ok)
        .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))
}

#[test]
fn stopping_requires_a_backend_reply_even_when_retaining_the_volume() {
    let pause = confirmed::<()>(None);
    let kill = confirmed::<bool>(None);
    assert!(
        pause.is_err() && kill.is_err(),
        "pause={pause:?} kill={kill:?}"
    );
    let failure = PersistentWorkspaceBackendError::new("unavailable", true);
    for error in [
        pause.unwrap_err(),
        kill.unwrap_err(),
        confirmed::<bool>(Some(Err(failure))).unwrap_err(),
    ] {
        assert_eq!(error.status_code().as_u16(), 503);
    }
    confirmed(Some(Ok(()))).unwrap();
    assert!(!confirmed(Some(Ok(false))).unwrap());
    assert!(confirmed(Some(Ok(true))).unwrap());
}
