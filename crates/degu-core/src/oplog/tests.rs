use super::*;
use std::path::Path;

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
        object_handle: None,
        parent_handle: None,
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

/// With nothing to compare by, a marker buys nothing: this is overlay, or a record
/// from before handles, and an inode alone could be a successor's.
#[test]
fn no_handle_identifies_exactly() {
    let path = Path::new("/nonexistent");
    for moved_by_path in [true, false] {
        let record = identified(moved_by_path, RECORDED);
        assert!(record.identifies(&RECORDED, path));
        for changed in [
            ObjectIdentity {
                ctime_seconds: 200,
                ..RECORDED
            },
            ObjectIdentity {
                device: 8,
                ..RECORDED
            },
            ObjectIdentity {
                inode: 43,
                ..RECORDED
            },
        ] {
            assert!(!record.identifies(&changed, path), "{changed:?}");
        }
    }
}

/// A pending record's rename moves the ctime. A sealed record can allow for that, with
/// a WAL behind it. One moved by path with no handle has nothing else to go on, so it
/// stays exact and the entry stays ambiguous: a new object can hold the inode by now.
#[test]
fn no_handle_pending_needs_exact() {
    let path = Path::new("/nonexistent");
    let renamed = ObjectIdentity {
        ctime_seconds: 200,
        ..RECORDED
    };
    assert!(identified(false, RECORDED).pending_identifies(&renamed, path));
    assert!(!identified(true, RECORDED).pending_identifies(&renamed, path));
    assert!(identified(true, RECORDED).pending_identifies(&RECORDED, path));
    for moved_by_path in [true, false] {
        assert!(!identified(moved_by_path, RECORDED).pending_identifies(
            &ObjectIdentity {
                inode: 43,
                ..RECORDED
            },
            path
        ));
    }
}

/// A directory's ctime moves with every child, so it needs something else that does
/// not. A later directory holding the same path differs in it, handle or not.
#[test]
fn generation_tells_directories_apart() {
    let root = tempfile::tempdir().unwrap();
    let (first, second) = (root.path().join("first"), root.path().join("second"));
    std::fs::create_dir(&first).unwrap();
    let opened = std::fs::File::open(&first).unwrap();
    let Some(before) = ObjectHandle::directory_generation(&opened) else {
        return;
    };
    std::fs::write(first.join("child"), b"changes the ctime").unwrap();
    assert_eq!(
        ObjectHandle::directory_generation(&opened).as_ref(),
        Some(&before)
    );
    std::fs::rename(&first, &second).unwrap();
    assert_eq!(
        ObjectHandle::directory_generation(&opened).as_ref(),
        Some(&before)
    );
    std::fs::create_dir(&first).unwrap();
    let later = std::fs::File::open(&first).unwrap();
    assert_ne!(
        ObjectHandle::directory_generation(&later).as_ref(),
        Some(&before)
    );
}

#[test]
fn failed_record_authorizes_nothing() {
    let path = Path::new("/nonexistent");
    let mut record = identified(true, RECORDED);
    assert!(record.authorizes(&RECORDED, path));
    record.outcome = OpOutcome::Pending;
    assert!(record.authorizes(&RECORDED, path));
    record.outcome = OpOutcome::Failed {
        reason: "no".into(),
    };
    assert!(!record.authorizes(&RECORDED, path));
}

/// A handle stands in for the rest of the identity, but only on a marked record: the
/// same fields on a sealed record leave it exact. Nothing here depends on what this
/// filesystem gives, since `/nonexistent` has no handle to match.
#[test]
fn handle_needs_marker() {
    let path = Path::new("/nonexistent");
    let forged = Some(ObjectHandle {
        handle_type: 1,
        hex: "00".into(),
    });
    let sealed = OpRecord {
        object_handle: forged.clone(),
        ..identified(false, RECORDED)
    };
    assert!(sealed.identifies(&RECORDED, path));
    let by_path = OpRecord {
        object_handle: forged,
        ..identified(true, RECORDED)
    };
    assert!(!by_path.identifies(&RECORDED, path));
    assert!(!by_path.pending_identifies(&RECORDED, path));
}

/// The promises the rule rests on. They were measured on NFSv4.2 and Lustre too, and
/// a filesystem here with no handles has nothing to show.
#[test]
fn handle_survives_change() {
    let root = tempfile::tempdir().unwrap();
    let (first, second) = (root.path().join("first"), root.path().join("second"));
    std::fs::create_dir(&first).unwrap();
    let Some(before) = ObjectHandle::capture(&first) else {
        return;
    };
    std::fs::write(first.join("child"), b"late").unwrap();
    assert_eq!(ObjectHandle::capture(&first).as_ref(), Some(&before));
    std::fs::rename(&first, &second).unwrap();
    assert_eq!(ObjectHandle::capture(&second).as_ref(), Some(&before));
    let opened = std::fs::File::open(&second).unwrap();
    assert_eq!(ObjectHandle::of_fd(&opened).as_ref(), Some(&before));
    std::fs::create_dir(&first).unwrap();
    assert_ne!(ObjectHandle::capture(&first).as_ref(), Some(&before));
    assert_eq!(ObjectHandle::capture(&root.path().join("absent")), None);
}

/// A final symlink is an object of its own, as it is to the rest of the identity.
#[test]
fn handle_stops_at_symlink() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    let link = root.path().join("link");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let (Some(target), Some(link)) = (ObjectHandle::capture(&target), ObjectHandle::capture(&link))
    else {
        return;
    };
    assert_ne!(target, link);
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
