use std::io::Write;

use super::*;

fn purge_record(path: &Path) -> OpRecord {
    super::purge_record(PurgeRecord {
        command: "trash purge",
        entry: path,
        reclamation_id: Some("run"),
        outcome: OpOutcome::Ok,
    })
}

#[test]
fn append_isolates_a_partial_tail_from_the_next_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state/ops.jsonl");
    let log = OperationLog::at(path.clone());
    let first = purge_record(Path::new("/trash/first"));
    let second = purge_record(Path::new("/trash/second"));

    log.append(&first).unwrap();
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(b"{broken-\xe2").unwrap();
    drop(file);
    log.append(&second).unwrap();

    let records = log.read().unwrap();
    assert_eq!(records, vec![first, second]);
}

// A restore that may not have finished is compared the way its entry was staged. The
// parent handle has done its job by then, and a restore does not need it again.
#[test]
fn restore_keeps_object_handle() {
    let handle = degu_core::oplog::ObjectHandle {
        handle_type: 1,
        hex: "ab".into(),
    };
    let path = Path::new("/entry");
    let mut target = purge_record(path);
    target.moved_by_path = true;
    target.object_handle = Some(handle.clone());
    target.parent_handle = Some(handle.clone());
    let record = restore_record(RestoreRecord {
        target: &target,
        trash_entry: path,
        reclamation_id: None,
        expected_identity: None,
        outcome: OpOutcome::Pending,
    });
    assert!(record.moved_by_path);
    assert_eq!(record.object_handle, Some(handle));
    assert_eq!(record.parent_handle, None);
}
