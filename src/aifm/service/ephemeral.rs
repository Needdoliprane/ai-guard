pub(super) fn cleanup_status(ending: bool, absent: bool, confirmed: bool) -> Option<&'static str> {
    if absent && confirmed {
        Some("DESTROYED")
    } else if ending || absent || confirmed {
        Some("DESTROYING")
    } else {
        None
    }
}

#[test]
fn terminal_mission_requires_both_observations_before_claiming_destruction() {
    assert_eq!(cleanup_status(false, false, false), None);
    for (absent, confirmed) in [(false, false), (true, false), (false, true)] {
        assert_eq!(cleanup_status(true, absent, confirmed), Some("DESTROYING"));
    }
    assert_eq!(cleanup_status(true, true, true), Some("DESTROYED"));
}
