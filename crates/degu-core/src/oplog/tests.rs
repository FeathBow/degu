use super::*;

fn identity_for_test() -> ObjectIdentity {
    ObjectIdentity {
        kind: ObjectKind::Directory,
        device: 1,
        inode: 2,
        ctime_seconds: 3,
        ctime_nanoseconds: 4,
    }
}

#[test]
fn moved_pending_accepts_only_the_same_stable_object() {
    let expected = identity_for_test();
    let moved = ObjectIdentity {
        ctime_nanoseconds: 5,
        ..expected
    };
    let replaced = ObjectIdentity { inode: 6, ..moved };
    let cases = [
        (moved, PendingState::Moved),
        (replaced, PendingState::AmbiguousIdentity),
    ];

    for (destination, state) in cases {
        assert_eq!(
            reconcile_pending_move(
                PendingProbe::Missing,
                PendingProbe::Present(destination),
                Some(expected),
            ),
            state
        );
    }
}

#[test]
fn pending_layout_and_source_identity_are_fail_closed() {
    let expected = identity_for_test();
    let changed_source = ObjectIdentity {
        ctime_nanoseconds: 7,
        ..expected
    };
    let cases = [
        (
            PendingProbe::Present(expected),
            PendingProbe::Missing,
            Some(expected),
            PendingState::NotMoved,
        ),
        (
            PendingProbe::Present(changed_source),
            PendingProbe::Missing,
            Some(expected),
            PendingState::AmbiguousIdentity,
        ),
        (
            PendingProbe::Present(expected),
            PendingProbe::Present(expected),
            None,
            PendingState::AmbiguousBothExist,
        ),
        (
            PendingProbe::Missing,
            PendingProbe::Missing,
            None,
            PendingState::AmbiguousBothMissing,
        ),
        (
            PendingProbe::Failed,
            PendingProbe::Missing,
            Some(expected),
            PendingState::AmbiguousIdentity,
        ),
    ];

    for (source, destination, identity, state) in cases {
        assert_eq!(reconcile_pending_move(source, destination, identity), state);
    }
}

fn identified(moved_by_path: bool, expected: ObjectIdentity) -> OpRecord {
    OpRecord {
        ts: String::new(),
        tool_version: String::new(),
        command: "clean".into(),
        action: OpAction::Trash,
        path: "/source".into(),
        bytes_allocated: 0,
        inodes: 0,
        trash_entry: None,
        reclamation_id: None,
        expected_identity: Some(expected),
        destination_parent: None,
        moved_by_path,
        outcome: OpOutcome::Ok,
    }
}

const RECORDED: ObjectIdentity = ObjectIdentity {
    kind: ObjectKind::Directory,
    device: 7,
    inode: 42,
    ctime_seconds: 100,
    ctime_nanoseconds: 1,
};

#[test]
fn by_path_identifies_inode() {
    let record = identified(true, RECORDED);
    assert!(record.identifies(&RECORDED));
    let rewritten = ObjectIdentity {
        device: 8,
        ctime_seconds: 200,
        ..RECORDED
    };
    assert!(record.identifies(&rewritten));
    assert!(!record.identifies(&ObjectIdentity {
        inode: 43,
        ..RECORDED
    }));
    assert!(!record.identifies(&ObjectIdentity {
        kind: ObjectKind::File,
        ..RECORDED
    }));
}

#[test]
fn unmarked_identifies_exactly() {
    let record = identified(false, RECORDED);
    assert!(record.identifies(&RECORDED));
    assert!(!record.identifies(&ObjectIdentity {
        ctime_seconds: 200,
        ..RECORDED
    }));
    assert!(!record.identifies(&ObjectIdentity {
        device: 8,
        ..RECORDED
    }));
}

// An older log has no marker, and a sealed or exact record must read as exact.
#[test]
fn marker_defaults_absent() {
    let mut value = serde_json::to_value(identified(false, RECORDED)).unwrap();
    assert!(value.get("moved_by_path").is_none());
    value.as_object_mut().unwrap().remove("moved_by_path");
    let read: OpRecord = serde_json::from_value(value).unwrap();
    assert!(!read.moved_by_path);
}
