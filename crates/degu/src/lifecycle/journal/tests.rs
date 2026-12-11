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

fn identity(inode: u64) -> ObjectIdentity {
    ObjectIdentity {
        kind: degu_core::oplog::ObjectKind::Directory,
        device: 7,
        inode,
        ctime_seconds: 11,
        ctime_nanoseconds: 13,
    }
}

fn handle(hex: &str) -> ObjectHandle {
    ObjectHandle {
        handle_type: 1,
        hex: hex.into(),
    }
}

/// The line a record is written as, without the two fields that change by run.
fn line(mut record: OpRecord) -> String {
    assert!(
        record.ts.parse::<jiff::Timestamp>().is_ok(),
        "{}",
        record.ts
    );
    assert_eq!(record.tool_version, env!("CARGO_PKG_VERSION"));
    record.ts = "T".into();
    record.tool_version = "V".into();
    serde_json::to_string(&record).unwrap()
}

// Every constructor with every input it takes set to a value of its own. The log is
// read by later versions and by undo, so the lines are the contract: a constructor
// that drops or invents a field changes what a restore may trust.
#[test]
fn constructors_write_these_lines() {
    let finding = crate::lifecycle::stage::finding_for_test(PathBuf::from("/found"), 4096, 3);
    let staged = trash_record(TrashRecord {
        finding: &finding,
        path: Path::new("/source"),
        trash_entry: Some(PathBuf::from("/trash/0001-source")),
        reclamation_id: Some("100-1".into()),
        expected_identity: Some(identity(21)),
        destination_parent: Some(identity(22)),
        moved_by_path: true,
        object_handle: Some(handle("aa")),
        parent_handle: Some(handle("bb")),
        outcome: OpOutcome::Pending,
    });
    let restored = restore_record(RestoreRecord {
        target: &staged,
        trash_entry: Path::new("/trash/0001-source"),
        reclamation_id: Some("100-1".into()),
        expected_identity: Some(identity(23)),
        outcome: OpOutcome::Ok,
    });
    let lines = [
        line(staged),
        line(repair_record(RepairRecord {
            path: PathBuf::from("/source"),
            bytes_allocated: 4096,
            inodes: 3,
            trash_entry: PathBuf::from("/trash/0001-source"),
            reclamation_id: "100-1".into(),
            expected_identity: identity(21),
            destination_parent: Some(identity(22)),
        })),
        line(purge_record(Path::new("/trash/0001-source"))),
        line(verified_purge_record(VerifiedPurgeRecord {
            command: "clean",
            entry: Path::new("/trash/0001-source"),
            reclamation_id: "100-1",
        })),
        line(verified_restore_record(VerifiedRestoreRecord {
            path: Path::new("/source"),
            trash_entry: Path::new("/trash/0001-source"),
            reclamation_id: "100-1",
            outcome: OpOutcome::Ok,
        })),
        line(restored),
    ];
    assert_eq!(lines, EXPECTED_LINES, "\n{}", lines.join("\n"));
}

const EXPECTED_LINES: [&str; 6] = [
    r#"{"ts":"T","tool_version":"V","command":"clean","action":"trash","path":"/source","bytes_allocated":4096,"inodes":3,"trash_entry":"/trash/0001-source","reclamation_id":"100-1","expected_identity":{"kind":"directory","device":7,"inode":21,"ctime_seconds":11,"ctime_nanoseconds":13},"destination_parent":{"kind":"directory","device":7,"inode":22,"ctime_seconds":11,"ctime_nanoseconds":13},"moved_by_path":true,"object_handle":{"handle_type":1,"hex":"aa"},"parent_handle":{"handle_type":1,"hex":"bb"},"outcome":"pending"}"#,
    r#"{"ts":"T","tool_version":"V","command":"clean","action":"trash","path":"/source","bytes_allocated":4096,"inodes":3,"trash_entry":"/trash/0001-source","reclamation_id":"100-1","expected_identity":{"kind":"directory","device":7,"inode":21,"ctime_seconds":11,"ctime_nanoseconds":13},"destination_parent":{"kind":"directory","device":7,"inode":22,"ctime_seconds":11,"ctime_nanoseconds":13},"outcome":"ok"}"#,
    r#"{"ts":"T","tool_version":"V","command":"trash purge","action":"purge","path":"/trash/0001-source","bytes_allocated":0,"inodes":0,"trash_entry":null,"reclamation_id":"run","outcome":"ok"}"#,
    r#"{"ts":"T","tool_version":"V","command":"clean","action":"purge","path":"/trash/0001-source","bytes_allocated":0,"inodes":0,"trash_entry":null,"reclamation_id":"100-1","outcome":"ok"}"#,
    r#"{"ts":"T","tool_version":"V","command":"undo","action":"restore","path":"/source","bytes_allocated":0,"inodes":0,"trash_entry":"/trash/0001-source","reclamation_id":"100-1","outcome":"ok"}"#,
    r#"{"ts":"T","tool_version":"V","command":"undo","action":"restore","path":"/source","bytes_allocated":4096,"inodes":3,"trash_entry":"/trash/0001-source","reclamation_id":"100-1","expected_identity":{"kind":"directory","device":7,"inode":23,"ctime_seconds":11,"ctime_nanoseconds":13},"moved_by_path":true,"object_handle":{"handle_type":1,"hex":"aa"},"outcome":"ok"}"#,
];
