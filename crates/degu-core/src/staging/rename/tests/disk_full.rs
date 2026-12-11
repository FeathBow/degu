//! A full disk or quota while a check writes its private scratch. The check has
//! learned nothing about the tree, so nothing durable may say it did, and the
//! same check must pass once there is room.

use super::*;
use crate::backend::held::RESIDENT_ENTRY_BYTES;
use crate::seal::sidecar::{
    SCRATCH_MEMORY, ScratchFault, ScratchStep, TreeSidecarError, arm_fault, at_fault, disarm_fault,
    disarm_sweep_sync, fail_sweep_sync,
};
use crate::staging::recovery::{BASE_BYTES, BEFORE_RESIDENT_CHECK, MEMORY_HEADROOM};
use crate::staging::{ReadyStagingEngine, VerifiedPurgeError, VerifiedUndoError};

const FULL: [i32; 2] = [libc::ENOSPC, libc::EDQUOT];
const WRITES: [ScratchStep; 3] = [ScratchStep::Create, ScratchStep::Write, ScratchStep::Finish];
const ROOT: TransactionId = TransactionId([0xf1; 16]);

fn fault(step: ScratchStep, run: u32, errno: i32) -> ScratchFault {
    ScratchFault { step, run, errno }
}

/// Leaves a purge no in-memory check to turn to, so a full disk has to refuse it.
struct NoMemory;

impl NoMemory {
    fn hold() -> Self {
        MEMORY_HEADROOM.with(|headroom| headroom.set(Some(0)));
        Self
    }
}

impl Drop for NoMemory {
    fn drop(&mut self) {
        MEMORY_HEADROOM.with(|headroom| headroom.set(None));
    }
}

fn reopen(fixture: &Fixture) -> ReadyStagingEngine {
    let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
    engine
        .recover_startup(report, |_, _| Ok(fixture.raw_anchors()))
        .unwrap()
        .0
}

fn scratch_left(fixture: &Fixture) -> usize {
    std::fs::read_dir(fixture.base.join("wal-store"))
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".tree-scratch-v1-")
        })
        .count()
}

fn request_purge(
    ready: &mut ReadyStagingEngine,
    fixture: &Fixture,
) -> Result<(), VerifiedPurgeError> {
    ready
        .request_verified_purge(verified_purge_request(fixture, ROOT, "undo-group"))
        .map(drop)
}

fn run_undo(ready: &mut ReadyStagingEngine, fixture: &Fixture) -> Result<(), VerifiedUndoError> {
    let token = ready.verified_undo_token(ROOT, "undo-group").unwrap();
    ready
        .undo_verified(token, verified_undo_request(fixture))
        .map(drop)
}

fn finish_purge(ready: &mut ReadyStagingEngine, fixture: &Fixture, label: &str) {
    let authority = ready
        .request_verified_purge(verified_purge_request(fixture, ROOT, "undo-group"))
        .expect(label);
    ready.execute_verified_purge(authority).expect(label);
    assert_eq!(ready.state(ROOT), Some(TransactionState::Purged), "{label}");
    assert!(!fixture.destination_root.exists(), "{label}");
}

fn assert_restored(fixture: &Fixture, label: &str) {
    assert!(!fixture.destination_root.exists(), "{label}");
    assert_eq!(mode(&fixture.source_root), 0o770, "{label}");
    assert_eq!(mode(&fixture.source_root.join("child")), 0o770, "{label}");
    assert_eq!(
        std::fs::read(fixture.source_root.join("child/data")).unwrap(),
        b"sealed staging",
        "{label}"
    );
}

/// Walks every run the check starts. Each pass stages afresh, fails one run, and
/// asserts in `at_run`; it stops at the first run index the check never reaches.
fn each_run(
    budget: Option<usize>,
    step: ScratchStep,
    errno: i32,
    mut at_run: impl FnMut(Fixture, u32) -> bool,
) -> u32 {
    let mut run = 0;
    loop {
        let Some(fixture) = Fixture::new() else {
            return u32::MAX;
        };
        SCRATCH_MEMORY.with(|memory| memory.set(budget));
        let reached = at_run(fixture, run);
        SCRATCH_MEMORY.with(|memory| memory.set(None));
        assert!(!disarm_fault(), "a pass must consume or report its fault");
        if !reached {
            return run;
        }
        run += 1;
        assert!(run < 200, "{step:?} {errno}: the walk never ended");
    }
}

fn purge_pass(budget: Option<usize>, step: ScratchStep, errno: i32) -> u32 {
    each_run(budget, step, errno, |fixture, run| {
        let label = format!("purge {budget:?} {step:?} errno {errno} run {run}");
        SCRATCH_MEMORY.with(|memory| memory.set(None));
        let mut ready = stage_production(&fixture, ROOT);
        SCRATCH_MEMORY.with(|memory| memory.set(budget));
        arm_fault(fault(step, run, errno));
        let result =
            ready.request_verified_purge(verified_purge_request(&fixture, ROOT, "undo-group"));
        if disarm_fault() {
            result.expect(&label);
            return false;
        }
        let Err(error) = result else {
            panic!("{label}: the failed run must refuse");
        };
        assert_eq!(
            error.disposition(),
            VerifiedPurgeFailureDisposition::NotStarted,
            "{label}: {error}"
        );
        assert!(error.is_disk_full(), "{label}: {error}");
        assert_eq!(
            ready.state(ROOT),
            Some(TransactionState::VerifiedCommitted),
            "{label}"
        );
        assert!(
            fixture.destination_root.join("child/data").is_file(),
            "{label}"
        );

        // What matters is what a later process reads back.
        drop(ready);
        SCRATCH_MEMORY.with(|memory| memory.set(None));
        let mut ready = reopen(&fixture);
        assert_eq!(
            ready.state(ROOT),
            Some(TransactionState::VerifiedCommitted),
            "{label}"
        );
        assert_eq!(scratch_left(&fixture), 0, "{label}");
        finish_purge(&mut ready, &fixture, &label);
        true
    })
}

#[test]
fn purge_stays_committed() {
    let _memory = NoMemory::hold();
    // Manifest, hardlink, structure and purge-plan runs of one small tree.
    for errno in FULL {
        for step in WRITES {
            let runs = purge_pass(None, step, errno);
            if runs != u32::MAX {
                assert_eq!(runs, 4, "{step:?} {errno}");
            }
        }
    }
}

#[test]
fn purge_spill_stays() {
    let _memory = NoMemory::hold();
    // With almost no sort memory every record spills while its producer is still
    // running, which is the only way a large tree's structure walk can fail here.
    for errno in FULL {
        let runs = purge_pass(Some(1), ScratchStep::Create, errno);
        if runs != u32::MAX {
            assert!(runs > 8, "only {runs} runs with no sort memory");
        }
    }
}

#[test]
fn undo_retries_cleanly() {
    // The first check runs before anything has changed; the second after the
    // modes are restored. Neither may leave anything but a retry behind.
    for errno in FULL {
        let mut before_intent = 0;
        let mut after_modes = 0;
        let runs = each_run(None, ScratchStep::Create, errno, |fixture, run| {
            let label = format!("undo errno {errno} run {run}");
            let mut ready = stage_production(&fixture, ROOT);
            arm_fault(fault(ScratchStep::Create, run, errno));
            let result = run_undo(&mut ready, &fixture);
            if disarm_fault() {
                result.expect(&label);
                assert_restored(&fixture, &label);
                return false;
            }
            let error = result.expect_err(&label);
            assert!(error.is_disk_full(), "{label}: {error}");
            assert!(!fixture.source_root.exists(), "{label}");
            assert!(fixture.destination_root.is_dir(), "{label}");
            match error.disposition() {
                VerifiedUndoFailureDisposition::NotStarted => {
                    before_intent += 1;
                    assert!(!error.waits_for_room(), "{label}");
                    assert_eq!(
                        ready.state(ROOT),
                        Some(TransactionState::VerifiedCommitted),
                        "{label}"
                    );
                    assert_eq!(mode(&fixture.destination_root), 0o750, "{label}");
                    drop(ready);
                    let mut ready = reopen(&fixture);
                    assert_eq!(
                        ready.state(ROOT),
                        Some(TransactionState::VerifiedCommitted),
                        "{label}"
                    );
                    run_undo(&mut ready, &fixture).expect(&label);
                }
                VerifiedUndoFailureDisposition::RecoveryBlocked => {
                    after_modes += 1;
                    assert!(error.waits_for_room(), "{label}");
                    assert_eq!(
                        ready.state(ROOT),
                        Some(TransactionState::UndoModesRestored),
                        "{label}"
                    );
                    drop(ready);
                    // Still no room when the next process starts: it waits again.
                    let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
                    arm_fault(fault(ScratchStep::Create, 0, errno));
                    let waited = engine.recover_startup(report, |_, _| Ok(fixture.raw_anchors()));
                    assert!(waited.is_err(), "{label}");
                    assert!(!disarm_fault(), "{label}");
                    drop(waited);
                    let ready = reopen(&fixture);
                    assert_eq!(
                        ready.state(ROOT),
                        Some(TransactionState::Restored),
                        "{label}"
                    );
                }
                other => panic!("{label}: {other:?}"),
            }
            assert_restored(&fixture, &label);
            true
        });
        if runs != u32::MAX {
            assert_eq!(before_intent, 3, "manifest, hardlink, structure");
            assert_eq!(after_modes, 3, "manifest, hardlink, structure");
        }
    }
}

fn stage_awaiting(
    fixture: &Fixture,
    step: ScratchStep,
    run: u32,
    errno: i32,
) -> Option<(ReadyStagingEngine, ForwardFailureDisposition)> {
    set_mode(&fixture.source_parent, 0o700);
    let mut ready = fixture.ready_engine();
    let association = ProductionAssociation::new("undo-group".into()).unwrap();
    AFTER_RENAME.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || arm_fault(fault(step, run, errno))));
    });
    let result = ready.stage_to_verified_commit(
        ROOT,
        fixture
            .forward_request("root", "staged")
            .with_production_association(association)
            .with_recovery_anchor(fixture.base.clone()),
    );
    if disarm_fault() {
        result.unwrap();
        return None;
    }
    Some((ready, result.err().unwrap().disposition()))
}

#[test]
fn staged_awaits_room() {
    // After the rename, no room to check must not quarantine: the entry would
    // stay in the trash for good, neither restorable nor purgeable.
    for errno in FULL {
        for step in WRITES {
            let runs = each_run(None, step, errno, |fixture, run| {
                let label = format!("staged {step:?} errno {errno} run {run}");
                let Some((ready, disposition)) = stage_awaiting(&fixture, step, run, errno) else {
                    return false;
                };
                assert_eq!(
                    disposition,
                    ForwardFailureDisposition::AwaitingRoom,
                    "{label}"
                );
                assert_eq!(
                    ready.state(ROOT),
                    Some(TransactionState::StagedUnverified),
                    "{label}"
                );
                assert!(!fixture.source_root.exists(), "{label}");
                assert!(fixture.destination_root.is_dir(), "{label}");
                drop(ready);

                let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
                arm_fault(fault(step, 0, errno));
                let waited = engine.recover_startup(report, |_, _| Ok(fixture.raw_anchors()));
                assert!(waited.is_err(), "{label}");
                assert!(!disarm_fault(), "{label}");
                drop(waited);

                let mut ready = reopen(&fixture);
                assert_eq!(
                    ready.state(ROOT),
                    Some(TransactionState::VerifiedCommitted),
                    "{label}"
                );
                assert_eq!(mode(&fixture.source_parent), 0o700, "{label}");
                run_undo(&mut ready, &fixture).expect(&label);
                assert_restored(&fixture, &label);
                true
            });
            if runs != u32::MAX {
                assert_eq!(runs, 3, "{step:?} {errno}");
            }
        }
    }
}

#[test]
fn parent_stays_writable() {
    // Waiting holds the source parent's seal, which keeps its owner's write and
    // search bits and only takes write from group and other. So a program of the
    // owner's can go on writing beside the staged entry, and doing so does not
    // stop the check from finishing later.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let (ready, disposition) =
        stage_awaiting(&fixture, ScratchStep::Create, 0, libc::EDQUOT).unwrap();
    assert_eq!(disposition, ForwardFailureDisposition::AwaitingRoom);
    drop(ready);

    assert_eq!(mode(&fixture.source_parent) & 0o700, 0o700);
    std::fs::write(fixture.source_parent.join("sibling"), b"still writable").unwrap();
    std::fs::create_dir(&fixture.source_root).unwrap();
    std::fs::write(fixture.source_root.join("fresh"), b"a new cache").unwrap();

    let mut ready = reopen(&fixture);
    assert_eq!(ready.state(ROOT), Some(TransactionState::VerifiedCommitted));
    assert_eq!(mode(&fixture.source_parent), 0o700);
    finish_purge(&mut ready, &fixture, "entry");
    assert_eq!(
        std::fs::read(fixture.source_root.join("fresh")).unwrap(),
        b"a new cache"
    );
}

/// Changes the committed tree the way an outside writer or a damaged store could.
fn drift(fixture: &Fixture, kind: &str) {
    drift_at(&fixture.destination_root, &fixture.base, kind);
}

fn drift_at(root: &Path, base: &Path, kind: &str) {
    let child = root.join("child");
    match kind {
        "content" => std::fs::write(child.join("data"), b"evil!! staging").unwrap(),
        "mode" => set_mode(&child, 0o700),
        "name" => {
            let sealed = mode(&child);
            set_mode(&child, 0o700);
            std::fs::rename(child.join("data"), child.join("renamed")).unwrap();
            set_mode(&child, sealed);
        }
        "hardlink" => {
            std::fs::hard_link(child.join("data"), base.join("alias")).unwrap();
        }
        "sidecar" => {
            let store = base.join("wal-store");
            let sidecar = std::fs::read_dir(&store)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| {
                    path.extension()
                        .is_some_and(|extension| extension == "sidecar")
                })
                .unwrap();
            let bytes = std::fs::read(&sidecar).unwrap();
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&sidecar)
                .unwrap();
            file.set_len(bytes.len() as u64 - 1).unwrap();
        }
        other => panic!("{other}"),
    }
}

const DRIFTS: [&str; 5] = ["content", "mode", "name", "hardlink", "sidecar"];

#[test]
fn purge_retry_rejects() {
    let _memory = NoMemory::hold();
    // A refusal for lack of room earns no trust: what changes while it waits is
    // caught by the retry, and nothing is deleted.
    for kind in DRIFTS {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let mut ready = stage_production(&fixture, ROOT);
        arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
        request_purge(&mut ready, &fixture).expect_err(kind);
        assert_eq!(
            ready.state(ROOT),
            Some(TransactionState::VerifiedCommitted),
            "{kind}"
        );
        drift(&fixture, kind);
        let error = request_purge(&mut ready, &fixture).expect_err(kind);
        assert!(!error.is_disk_full(), "{kind}");
        assert_eq!(
            ready.state(ROOT),
            Some(TransactionState::RecoveryRequired),
            "{kind}"
        );
        assert!(fixture.destination_root.is_dir(), "{kind}");
    }
}

#[test]
fn undo_retry_rejects() {
    for kind in DRIFTS {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let mut ready = stage_production(&fixture, ROOT);
        arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
        run_undo(&mut ready, &fixture).expect_err(kind);
        drift(&fixture, kind);
        let error = run_undo(&mut ready, &fixture).expect_err(kind);
        assert!(!error.is_disk_full(), "{kind}");
        assert!(!fixture.source_root.exists(), "{kind}");
        assert!(fixture.destination_root.is_dir(), "{kind}");
    }
}

#[test]
fn staged_retry_quarantines() {
    // The wait does not excuse the check: a tree that changed is quarantined when
    // the check finally runs, and the source parent still gets its mode back.
    for kind in ["content", "name", "hardlink"] {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let (ready, disposition) =
            stage_awaiting(&fixture, ScratchStep::Create, 0, libc::ENOSPC).unwrap();
        assert_eq!(
            disposition,
            ForwardFailureDisposition::AwaitingRoom,
            "{kind}"
        );
        drop(ready);
        drift(&fixture, kind);
        let ready = reopen(&fixture);
        assert_eq!(
            ready.state(ROOT),
            Some(TransactionState::Quarantined),
            "{kind}"
        );
        assert!(fixture.destination_root.is_dir(), "{kind}");
    }
    // A changed directory mode stops the rebind before the check, as it does
    // after a crash at this point. Nothing commits and nothing moves.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let (ready, _) = stage_awaiting(&fixture, ScratchStep::Create, 0, libc::ENOSPC).unwrap();
    drop(ready);
    drift(&fixture, "mode");
    let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
    assert!(
        engine
            .recover_startup(report, |_, _| Ok(fixture.raw_anchors()))
            .is_err()
    );
    assert!(fixture.destination_root.is_dir());
}

#[test]
fn removal_stays_committed() {
    let _memory = NoMemory::hold();
    // Removing the scratch when nothing is wrong: the check could not finish
    // tidying up, so the entry stays committed and the leftovers go at the next open.
    for errno in FULL {
        let runs = each_run(None, ScratchStep::Remove, errno, |fixture, run| {
            let label = format!("removal errno {errno} run {run}");
            let mut ready = stage_production(&fixture, ROOT);
            arm_fault(fault(ScratchStep::Remove, run, errno));
            let result = request_purge(&mut ready, &fixture);
            if disarm_fault() {
                result.expect(&label);
                return false;
            }
            let error = result.expect_err(&label);
            assert_eq!(
                error.disposition(),
                VerifiedPurgeFailureDisposition::NotStarted,
                "{label}: {error}"
            );
            drop(ready);
            let mut ready = reopen(&fixture);
            assert_eq!(scratch_left(&fixture), 0, "{label}");
            finish_purge(&mut ready, &fixture, &label);
            true
        });
        if runs != u32::MAX {
            assert!(runs >= 3, "only {runs} removals");
        }
    }
}

#[test]
fn tree_outranks_removal() {
    // A check that found a difference and then could not tidy up for lack of room
    // still reports the difference: otherwise purge would not record the block.
    for errno in FULL {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let mut ready = stage_production(&fixture, ROOT);
        drift(&fixture, "content");
        arm_fault(fault(ScratchStep::Remove, 0, errno));
        let error = request_purge(&mut ready, &fixture).unwrap_err();
        assert!(!disarm_fault(), "the removal must have failed");
        assert!(!error.is_disk_full(), "{error}");
        assert_eq!(
            error.disposition(),
            VerifiedPurgeFailureDisposition::Terminal(TransactionState::RecoveryRequired)
        );
    }
}

#[test]
fn structure_outranks_removal() {
    // The same when the difference only shows in the structure comparison, whose
    // scratch is the third one removed.
    for errno in FULL {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let mut ready = stage_production(&fixture, ROOT);
        let child = fixture.destination_root.join("child");
        crate::staging::recovery::before_structure_walk(move || set_mode(&child, 0o700));
        arm_fault(fault(ScratchStep::Remove, 2, errno));
        let error = request_purge(&mut ready, &fixture).unwrap_err();
        assert!(!disarm_fault(), "the removal must have failed");
        assert!(!error.is_disk_full(), "{error}");
        assert_eq!(
            error.disposition(),
            VerifiedPurgeFailureDisposition::Terminal(TransactionState::RecoveryRequired)
        );
    }
}

#[test]
fn damage_outranks_difference() {
    // A damaged scratch proves nothing about the tree, so it keeps priority over
    // a difference read from it, and an undo still records the block.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    let child = fixture.destination_root.join("child");
    crate::staging::recovery::before_structure_walk(move || set_mode(&child, 0o700));
    arm_fault(fault(ScratchStep::Corrupt, 2, 0));
    let error = run_undo(&mut ready, &fixture).unwrap_err();
    assert!(!disarm_fault(), "the run must have been damaged");
    assert!(!error.is_disk_full(), "{error}");
    assert_eq!(ready.state(ROOT), Some(TransactionState::RecoveryRequired));
    assert!(fixture.destination_root.is_dir());
}

#[test]
fn other_errors_unchanged() {
    // The exemption is for a full disk alone: every other errno keeps the outcome
    // each path gave it before.
    let eio = libc::EIO;
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    arm_fault(fault(ScratchStep::Create, 0, eio));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    assert_eq!(
        error.disposition(),
        VerifiedPurgeFailureDisposition::Terminal(TransactionState::RecoveryRequired),
        "a purge check's I/O failure is recorded"
    );

    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    arm_fault(fault(ScratchStep::Create, 3, eio));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    assert_eq!(
        error.disposition(),
        VerifiedPurgeFailureDisposition::NotStarted,
        "a purge plan's failure has always been retryable"
    );
    assert_eq!(ready.state(ROOT), Some(TransactionState::VerifiedCommitted));
    finish_purge(&mut ready, &fixture, "plan");

    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    arm_fault(fault(ScratchStep::Create, 0, eio));
    run_undo(&mut ready, &fixture).unwrap_err();
    assert_eq!(
        ready.state(ROOT),
        Some(TransactionState::RecoveryRequired),
        "an undo check's sidecar failure is recorded"
    );

    // A spill during the structure walk read as the tree having changed, which an
    // undo does not record.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    SCRATCH_MEMORY.with(|memory| memory.set(Some(1)));
    // Runs 0 to 4 are the manifest's and the hardlinks'; 5 spills the structure.
    arm_fault(fault(ScratchStep::Create, 5, eio));
    let error = run_undo(&mut ready, &fixture).unwrap_err();
    SCRATCH_MEMORY.with(|memory| memory.set(None));
    assert!(!disarm_fault(), "the spill must have failed");
    assert_eq!(
        error.disposition(),
        VerifiedUndoFailureDisposition::NotStarted,
        "{error}"
    );
    assert_eq!(ready.state(ROOT), Some(TransactionState::VerifiedCommitted));

    let Some(fixture) = Fixture::new() else {
        return;
    };
    let (ready, disposition) = stage_awaiting(&fixture, ScratchStep::Create, 0, eio).unwrap();
    assert_eq!(
        disposition,
        ForwardFailureDisposition::Terminal(TransactionState::Quarantined),
        "a staged check's other failures still quarantine"
    );
    assert_eq!(ready.state(ROOT), Some(TransactionState::Quarantined));
}

/// A build merges every eight runs of a level as it goes, so a scratch only has
/// more runs than one merge takes when it ends on seven at the bottom with at least
/// two above them: 23 records. The tree has three entries already, and a hardlink
/// scratch adds its sentinel and counts only files, so 20 more files brings the
/// manifest and structure to 23 and 21 brings the hardlinks there.
const SPILLED_TREES: [usize; 2] = [20, 21];

fn grow_tree(fixture: &Fixture, files: usize) {
    for file in 0..files {
        std::fs::write(
            fixture.source_root.join(format!("child/more-{file}")),
            b"more",
        )
        .unwrap();
    }
}

/// Another process with the same UID changes a run while the disk is full.
fn damage_run_later(fixture: &Fixture) {
    let store = fixture.base.join("wal-store");
    at_fault(move || {
        let run = std::fs::read_dir(&store)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(".tree-scratch-v1-"))
            })
            .expect("a failing scratch step has a run to damage");
        set_mode(&run, 0o644);
    });
}

fn is_unsafe_scratch(source: Option<&(dyn std::error::Error + 'static)>) -> bool {
    matches!(
        source.and_then(|source| source.downcast_ref::<RecoveryRebindError>()),
        Some(
            RecoveryRebindError::Sidecar(TreeSidecarError::Unsafe { .. })
                | RecoveryRebindError::PurgePlan(TreeSidecarError::Unsafe { .. })
        )
    )
}

/// One purge with a full disk at `step` and a damaged run found afterwards. Says
/// whether the armed step was reached, and whether the store recorded the damage.
fn damaged_purge(files: usize, step: ScratchStep, run: u32, errno: i32) -> Option<bool> {
    let fixture = Fixture::new()?;
    grow_tree(&fixture, files);
    let label = format!("purge {files} files {step:?} {run} errno {errno}");
    let mut ready = stage_production(&fixture, ROOT);
    SCRATCH_MEMORY.with(|memory| memory.set(Some(1)));
    arm_fault(fault(step, run, errno));
    damage_run_later(&fixture);
    let result = request_purge(&mut ready, &fixture);
    SCRATCH_MEMORY.with(|memory| memory.set(None));
    if disarm_fault() {
        result.expect(&label);
        return None;
    }
    let error = result.expect_err(&label);
    assert!(!error.is_disk_full(), "{label}: {error}");
    assert!(
        is_unsafe_scratch(std::error::Error::source(&error)),
        "{label}: {error}"
    );
    assert!(
        fixture.destination_root.join("child/data").is_file(),
        "{label}"
    );
    match ready.state(ROOT) {
        Some(TransactionState::RecoveryRequired) => {
            assert_eq!(
                error.disposition(),
                VerifiedPurgeFailureDisposition::Terminal(TransactionState::RecoveryRequired),
                "{label}"
            );
            Some(true)
        }
        // A purge plan's failures have always been retryable, and that is all
        // this one is once the tree itself has passed.
        Some(TransactionState::VerifiedCommitted) => {
            assert_eq!(
                error.disposition(),
                VerifiedPurgeFailureDisposition::NotStarted,
                "{label}"
            );
            Some(false)
        }
        other => panic!("{label}: {other:?}"),
    }
}

#[test]
fn damage_outranks_full() {
    // A merge's output fails for lack of room before the merge reads its inputs,
    // so the sweep after it is the only thing that finds the damage. It must not
    // be read as a full disk, on the merges of any scratch.
    for files in SPILLED_TREES {
        for errno in FULL {
            let mut recorded = 0;
            let mut plan = 0;
            let mut run = 0;
            while let Some(found) = damaged_purge(files, ScratchStep::CreateMerged, run, errno) {
                if found {
                    recorded += 1;
                } else {
                    plan += 1;
                }
                run += 1;
                assert!(run < 100, "the walk never ended");
            }
            if run != 0 {
                assert!(recorded >= 6, "only {recorded} recorded");
                assert!(plan >= 1, "no plan merge");
            }
        }
    }
}

#[test]
fn removal_damage_outranks() {
    // The same when removing a run is what ran out of room.
    let mut recorded = 0;
    let mut run = 0;
    while let Some(found) = damaged_purge(SPILLED_TREES[1], ScratchStep::Remove, run, libc::EDQUOT)
    {
        recorded += usize::from(found);
        run += 1;
        assert!(run < 400, "the walk never ended");
    }
    if run != 0 {
        assert!(recorded >= 6, "only {recorded} recorded");
    }
}

#[test]
fn undo_damage_outranks() {
    for (files, errno) in SPILLED_TREES
        .into_iter()
        .flat_map(|files| FULL.map(|errno| (files, errno)))
    {
        let mut run = 0;
        loop {
            let Some(fixture) = Fixture::new() else {
                return;
            };
            grow_tree(&fixture, files);
            let label = format!("undo {files} files merge {run} errno {errno}");
            let mut ready = stage_production(&fixture, ROOT);
            SCRATCH_MEMORY.with(|memory| memory.set(Some(1)));
            arm_fault(fault(ScratchStep::CreateMerged, run, errno));
            damage_run_later(&fixture);
            let result = run_undo(&mut ready, &fixture);
            SCRATCH_MEMORY.with(|memory| memory.set(None));
            if disarm_fault() {
                result.expect(&label);
                assert!(run >= 6, "only {run} merges");
                break;
            }
            let error = result.expect_err(&label);
            assert!(!error.is_disk_full(), "{label}: {error}");
            assert!(
                is_unsafe_scratch(std::error::Error::source(&error)),
                "{label}: {error}"
            );
            assert_eq!(
                ready.state(ROOT),
                Some(TransactionState::RecoveryRequired),
                "{label}"
            );
            assert!(!fixture.source_root.exists(), "{label}");
            assert!(
                fixture.destination_root.join("child/data").is_file(),
                "{label}"
            );
            run += 1;
            assert!(run < 100, "the walk never ended");
        }
    }
}

#[test]
fn staged_damage_quarantines() {
    // Damage found while the check waits for room is not waiting for room.
    for (files, errno) in SPILLED_TREES
        .into_iter()
        .flat_map(|files| FULL.map(|errno| (files, errno)))
    {
        let mut run = 0;
        loop {
            let Some(fixture) = Fixture::new() else {
                return;
            };
            grow_tree(&fixture, files);
            let label = format!("staged {files} files merge {run} errno {errno}");
            set_mode(&fixture.source_parent, 0o700);
            let mut ready = fixture.ready_engine();
            let association = ProductionAssociation::new("undo-group".into()).unwrap();
            let store = fixture.base.join("wal-store");
            AFTER_RENAME.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    SCRATCH_MEMORY.with(|memory| memory.set(Some(1)));
                    arm_fault(fault(ScratchStep::CreateMerged, run, errno));
                    at_fault(move || {
                        let damaged = std::fs::read_dir(&store)
                            .unwrap()
                            .map(|entry| entry.unwrap().path())
                            .find(|path| {
                                path.file_name().is_some_and(|name| {
                                    name.to_string_lossy().starts_with(".tree-scratch-v1-")
                                })
                            })
                            .expect("a merge has inputs to damage");
                        set_mode(&damaged, 0o644);
                    });
                }));
            });
            let result = ready.stage_to_verified_commit(
                ROOT,
                fixture
                    .forward_request("root", "staged")
                    .with_production_association(association)
                    .with_recovery_anchor(fixture.base.clone()),
            );
            SCRATCH_MEMORY.with(|memory| memory.set(None));
            if disarm_fault() {
                result.expect(&label);
                assert!(run >= 6, "only {run} merges");
                break;
            }
            let Err(error) = result else {
                panic!("{label}: the damage must stop the staging");
            };
            assert_eq!(
                error.disposition(),
                ForwardFailureDisposition::Terminal(TransactionState::Quarantined),
                "{label}"
            );
            assert_eq!(
                ready.state(ROOT),
                Some(TransactionState::Quarantined),
                "{label}"
            );
            assert!(
                fixture.destination_root.join("child/data").is_file(),
                "{label}"
            );
            run += 1;
            assert!(run < 100, "the walk never ended");
        }
    }
}

#[test]
fn plan_finding_outranks() {
    // A plan that failed for a real reason and then could not tidy up for lack of
    // room is not a full disk either, though both only refuse.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    crate::staging::recovery::PURGE_PLAN_FAIL_AFTER_SCRATCH_BUILD.with(|fail| fail.set(true));
    // The removals before it belong to the check's three scratches.
    arm_fault(fault(ScratchStep::Remove, 3, libc::EDQUOT));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    crate::staging::recovery::PURGE_PLAN_FAIL_AFTER_SCRATCH_BUILD.with(|fail| fail.set(false));
    assert!(!disarm_fault(), "the removal must have failed");
    assert!(!error.is_disk_full(), "{error}");
    assert_eq!(
        error.disposition(),
        VerifiedPurgeFailureDisposition::NotStarted
    );
}

#[test]
fn undo_waits_occupied() {
    // Room alone does not finish a waiting undo: something created at the original
    // path has to be moved aside first, and nothing is lost until it is.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    // The first check's three scratches pass; the second's first one fails.
    arm_fault(fault(ScratchStep::Create, 3, libc::EDQUOT));
    let error = run_undo(&mut ready, &fixture).unwrap_err();
    assert_eq!(
        error.disposition(),
        VerifiedUndoFailureDisposition::RecoveryBlocked
    );
    assert_eq!(ready.state(ROOT), Some(TransactionState::UndoModesRestored));
    drop(ready);

    std::fs::create_dir(&fixture.source_root).unwrap();
    for _ in 0..2 {
        let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
        let waited = engine
            .recover_startup(report, |_, _| Ok(fixture.raw_anchors()))
            .err()
            .expect("the original path is occupied");
        assert!(waited.to_string().contains("occupied"), "{waited}");
        assert!(fixture.destination_root.join("child/data").is_file());
    }

    std::fs::rename(&fixture.source_root, fixture.base.join("moved-aside")).unwrap();
    let ready = reopen(&fixture);
    assert_eq!(ready.state(ROOT), Some(TransactionState::Restored));
    assert_restored(&fixture, "moved aside");
}

/// Removing a run runs out of room, then the sweep after it removes what is left
/// and its directory sync fails. Nothing remains for a later sweep to sync, so this
/// is the only moment that failure can be seen.
fn arm_sync_failure(run: u32, errno: i32) {
    arm_fault(fault(ScratchStep::Remove, run, errno));
    at_fault(|| fail_sweep_sync(libc::EIO));
}

fn is_failed_sync(source: Option<&(dyn std::error::Error + 'static)>) -> bool {
    let scratch = match source.and_then(|source| source.downcast_ref::<RecoveryRebindError>()) {
        Some(RecoveryRebindError::Sidecar(error) | RecoveryRebindError::PurgePlan(error)) => error,
        _ => return false,
    };
    matches!(
        scratch,
        TreeSidecarError::Io { source, .. } if source.raw_os_error() == Some(libc::EIO)
    )
}

#[test]
fn sync_outranks_full() {
    // The check's three scratches, then the purge plan's: the first three record
    // the failure, and the plan's stays as retryable as it has always been.
    for errno in FULL {
        let mut outcomes = Vec::new();
        for run in 0.. {
            let Some(fixture) = Fixture::new() else {
                return;
            };
            let label = format!("purge removal {run} errno {errno}");
            let mut ready = stage_production(&fixture, ROOT);
            arm_sync_failure(run, errno);
            let result = request_purge(&mut ready, &fixture);
            if disarm_fault() {
                result.expect(&label);
                disarm_sweep_sync();
                break;
            }
            assert!(!disarm_sweep_sync(), "{label}: the sync must have failed");
            let error = result.expect_err(&label);
            assert!(!error.is_disk_full(), "{label}: {error}");
            assert!(
                is_failed_sync(std::error::Error::source(&error)),
                "{label}: {error}"
            );
            assert!(
                fixture.destination_root.join("child/data").is_file(),
                "{label}"
            );
            outcomes.push(error.disposition());
            assert_eq!(
                ready.state(ROOT),
                Some(match error.disposition() {
                    VerifiedPurgeFailureDisposition::NotStarted =>
                        TransactionState::VerifiedCommitted,
                    _ => TransactionState::RecoveryRequired,
                }),
                "{label}"
            );
        }
        if !outcomes.is_empty() {
            let recorded =
                VerifiedPurgeFailureDisposition::Terminal(TransactionState::RecoveryRequired);
            assert_eq!(
                outcomes,
                [
                    recorded,
                    recorded,
                    recorded,
                    VerifiedPurgeFailureDisposition::NotStarted
                ],
                "manifest, hardlink, structure, purge plan"
            );
        }
    }
}

#[test]
fn undo_sync_outranks() {
    // The first check's manifest, hardlink and structure scratches.
    for errno in FULL {
        for run in 0..3 {
            let Some(fixture) = Fixture::new() else {
                return;
            };
            let label = format!("undo removal {run} errno {errno}");
            let mut ready = stage_production(&fixture, ROOT);
            arm_sync_failure(run, errno);
            let error = run_undo(&mut ready, &fixture).expect_err(&label);
            assert!(!disarm_fault(), "{label}: the removal must have failed");
            assert!(!disarm_sweep_sync(), "{label}: the sync must have failed");
            assert!(!error.is_disk_full(), "{label}: {error}");
            assert!(!error.waits_for_room(), "{label}: {error}");
            assert!(
                is_failed_sync(std::error::Error::source(&error)),
                "{label}: {error}"
            );
            assert_eq!(
                ready.state(ROOT),
                Some(TransactionState::RecoveryRequired),
                "{label}"
            );
            assert!(!fixture.source_root.exists(), "{label}");
            assert!(
                fixture.destination_root.join("child/data").is_file(),
                "{label}"
            );
        }
    }
}

/// The WAL fills at each write an undo makes in turn. This is no scratch failure, so
/// `is_disk_full` does not see it. Once the intent is durable, startup recovery has to
/// deal with the undo before anything else can start, so nothing may offer a purge.
#[test]
fn undo_wal_full_waits() {
    let (mut before_intent, mut finished, mut unknown) = (0, 0, 0);
    for write in 0.. {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let label = format!("write {write}");
        let mut ready = stage_production(&fixture, ROOT);
        crate::seal::wal::FAIL_WRITE_AFTER.with(|next| next.set(Some((write, libc::ENOSPC))));
        let result = run_undo(&mut ready, &fixture);
        if crate::seal::wal::FAIL_WRITE_AFTER
            .with(std::cell::Cell::take)
            .is_some()
        {
            result.expect(&label);
            assert_restored(&fixture, &label);
            break;
        }
        let error = result.expect_err(&label);
        assert!(!error.is_disk_full(), "{label}: {error}");
        if error.disposition() == VerifiedUndoFailureDisposition::NotStarted {
            // The intent never landed: nothing is pending, and a purge could run.
            before_intent += 1;
            assert!(!error.waits_for_room(), "{label}: {error}");
            assert_eq!(
                ready.state(ROOT),
                Some(TransactionState::VerifiedCommitted),
                "{label}"
            );
            drop(ready);
            let mut ready = reopen(&fixture);
            run_undo(&mut ready, &fixture).expect(&label);
            assert_restored(&fixture, &label);
            continue;
        }
        assert_eq!(
            error.disposition(),
            VerifiedUndoFailureDisposition::RecoveryBlocked,
            "{label}"
        );
        assert!(error.waits_for_room(), "{label}: {error}");
        drop(ready);
        let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
        match engine.recover_startup(report, |_, _| Ok(fixture.raw_anchors())) {
            Ok((ready, _)) => {
                finished += 1;
                assert_eq!(
                    ready.state(ROOT),
                    Some(TransactionState::Restored),
                    "{label}"
                );
                assert_restored(&fixture, &label);
            }
            // The rename ran and the frame saying so did not land. Recovery has no
            // authority to guess which side it is on, so room alone does not settle
            // this one, and its message has to leave room for that. Nothing is lost.
            Err(error) => {
                unknown += 1;
                assert!(
                    error.to_string().contains("RenameOutcomeUnknown"),
                    "{label}: {error}"
                );
                assert!(fixture.source_root.join("child/data").is_file(), "{label}");
            }
        }
    }
    assert_eq!(before_intent, 1);
    assert!(finished > 0);
    assert_eq!(unknown, 1);
}

/// A failure that is not a shortage is not waiting for room, whichever frame it hits.
#[test]
fn undo_wal_eio_stays() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    crate::staging::recovery::AFTER_UNDO_MODES_RESTORED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            crate::seal::wal::FAIL_WRITE_AFTER.with(|next| next.set(Some((0, libc::EIO))));
        }));
    });
    let error = run_undo(&mut ready, &fixture).unwrap_err();
    assert_eq!(
        error.disposition(),
        VerifiedUndoFailureDisposition::RecoveryBlocked
    );
    assert!(!error.waits_for_room(), "{error}");
}

#[test]
fn staged_sync_quarantines() {
    // A failed sync is not waiting for room either, whichever scratch it follows.
    for errno in FULL {
        for run in 0..3 {
            let Some(fixture) = Fixture::new() else {
                return;
            };
            let label = format!("staged removal {run} errno {errno}");
            set_mode(&fixture.source_parent, 0o700);
            let mut ready = fixture.ready_engine();
            let association = ProductionAssociation::new("undo-group".into()).unwrap();
            AFTER_RENAME.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || arm_sync_failure(run, errno)));
            });
            let result = ready.stage_to_verified_commit(
                ROOT,
                fixture
                    .forward_request("root", "staged")
                    .with_production_association(association)
                    .with_recovery_anchor(fixture.base.clone()),
            );
            assert!(!disarm_fault(), "{label}: the removal must have failed");
            assert!(!disarm_sweep_sync(), "{label}: the sync must have failed");
            let Err(error) = result else {
                panic!("{label}: the failed sync must stop the staging");
            };
            assert_eq!(
                error.disposition(),
                ForwardFailureDisposition::Terminal(TransactionState::Quarantined),
                "{label}"
            );
            assert_eq!(
                ready.state(ROOT),
                Some(TransactionState::Quarantined),
                "{label}"
            );
            assert!(
                fixture.destination_root.join("child/data").is_file(),
                "{label}"
            );
        }
    }
}

/// Stages, makes run `run` of the check fail, and asks for the purge. `None` once
/// the check never reaches that run.
fn purge_past_fault(budget: Option<usize>, step: ScratchStep, run: u32, errno: i32) -> Option<u32> {
    let fixture = Fixture::new()?;
    let label = format!("{budget:?} {step:?} run {run} errno {errno}");
    let mut ready = stage_production(&fixture, ROOT);
    SCRATCH_MEMORY.with(|memory| memory.set(budget));
    arm_fault(fault(step, run, errno));
    let authority = ready
        .request_verified_purge(verified_purge_request(&fixture, ROOT, "undo-group"))
        .expect(&label);
    SCRATCH_MEMORY.with(|memory| memory.set(None));
    if disarm_fault() {
        return Some(run);
    }
    assert_eq!(scratch_left(&fixture), 0, "{label}");
    ready.execute_verified_purge(authority).expect(&label);
    assert_eq!(ready.state(ROOT), Some(TransactionState::Purged), "{label}");
    assert!(!fixture.destination_root.exists(), "{label}");
    // A later process finds a finished transaction, not one to recover.
    drop(ready);
    assert_eq!(reopen(&fixture).state(ROOT), Some(TransactionState::Purged));
    None
}

#[test]
fn no_room_purges() {
    // Whichever of the check's runs finds no room, the purge finishes in memory.
    for errno in FULL {
        for step in WRITES {
            let mut run = 0;
            let reached = loop {
                if Fixture::new().is_none() {
                    return;
                }
                if let Some(past_the_last) = purge_past_fault(None, step, run, errno) {
                    break past_the_last;
                }
                run += 1;
                assert!(run < 200);
            };
            assert_eq!(reached, 4, "{step:?} {errno}");
        }
    }
}

#[test]
fn spill_still_purges() {
    // A run failing while its producer is still walking the tree.
    for run in [0, 1, 5] {
        if Fixture::new().is_none() {
            return;
        }
        assert_eq!(
            purge_past_fault(Some(1), ScratchStep::Create, run, libc::EDQUOT),
            None,
            "run {run}"
        );
    }
}

#[test]
fn removal_still_purges() {
    // The check read everything and could not tidy up. The purge goes ahead in
    // memory, and what it left behind goes at the next open.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    arm_fault(fault(ScratchStep::Remove, 0, libc::EDQUOT));
    let authority = ready
        .request_verified_purge(verified_purge_request(&fixture, ROOT, "undo-group"))
        .unwrap();
    assert!(!disarm_fault(), "the streamed check must have failed");
    ready.execute_verified_purge(authority).unwrap();
    assert!(!fixture.destination_root.exists());
    drop(ready);
    assert_eq!(reopen(&fixture).state(ROOT), Some(TransactionState::Purged));
    assert_eq!(scratch_left(&fixture), 0);
}

#[test]
fn no_room_links() {
    // Hard links, a symlink and an xattr-free file, staged and then purged with
    // no room: what the streamed check accepts, the in-memory one accepts.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let child = fixture.source_root.join("child");
    std::fs::hard_link(child.join("data"), child.join("alias")).unwrap();
    std::os::unix::fs::symlink("data", child.join("link")).unwrap();
    let mut ready = stage_production(&fixture, ROOT);
    arm_fault(fault(ScratchStep::Create, 0, libc::ENOSPC));
    let authority = ready
        .request_verified_purge(verified_purge_request(&fixture, ROOT, "undo-group"))
        .unwrap();
    assert!(!disarm_fault(), "the streamed check must have failed");
    ready.execute_verified_purge(authority).unwrap();
    assert_eq!(ready.state(ROOT), Some(TransactionState::Purged));
    assert!(!fixture.destination_root.exists());
}

#[test]
fn no_room_drift() {
    // Each change to the tree is refused the same way by both checks, and nothing
    // is deleted. Some would stop the streamed check before it writes anything, so
    // here each one lands after it has run out of room, for the in-memory check to
    // find. A full disk must not be a way past either of them.
    for kind in ["content", "mode", "name", "hardlink"] {
        let mut outcomes = Vec::new();
        for full in [false, true] {
            let Some(fixture) = Fixture::new() else {
                return;
            };
            let mut ready = stage_production(&fixture, ROOT);
            if full {
                let (root, base) = (fixture.destination_root.clone(), fixture.base.clone());
                BEFORE_RESIDENT_CHECK.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || drift_at(&root, &base, kind)));
                });
                arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
            } else {
                drift(&fixture, kind);
            }
            let error = request_purge(&mut ready, &fixture).expect_err(kind);
            assert!(!disarm_fault(), "{kind}");
            assert!(
                BEFORE_RESIDENT_CHECK.with(|hook| hook.borrow().is_none()),
                "{kind}: the in-memory check must have run"
            );
            assert!(!error.is_disk_full(), "{kind}: {error}");
            assert!(fixture.destination_root.is_dir(), "{kind}");
            outcomes.push((error.disposition(), ready.state(ROOT)));
        }
        assert_eq!(outcomes[0], outcomes[1], "{kind}");
        assert_eq!(
            outcomes[1].1,
            Some(TransactionState::RecoveryRequired),
            "{kind}"
        );
    }
}

fn truncate_sidecar(store: &Path) {
    let sidecar = std::fs::read_dir(store)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|name| name == "sidecar"))
        .unwrap();
    let length = std::fs::metadata(&sidecar).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&sidecar)
        .unwrap()
        .set_len(length - 1)
        .unwrap();
}

#[test]
fn no_room_baseline() {
    // The in-memory check proves the tree against the WAL's manifest and never
    // reads the sidecar, so it has to ask whether the baseline survived. A store
    // that lost it is one the streamed check would have stopped, and it stops
    // here before walking the tree.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    let store = fixture.base.join("wal-store");
    let turned = std::rc::Rc::new(std::cell::Cell::new(false));
    let walked = std::rc::Rc::new(std::cell::Cell::new(false));
    let (marks, seen) = (turned.clone(), walked.clone());
    let _hook = crate::backend::held::install_regular_link_observation_test_hook(move |_| {
        seen.set(seen.get() || marks.get());
    });
    BEFORE_RESIDENT_CHECK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            turned.set(true);
            truncate_sidecar(&store);
        }));
    });
    arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    assert!(!disarm_fault(), "the streamed check must have failed");
    assert!(BEFORE_RESIDENT_CHECK.with(|hook| hook.borrow().is_none()));
    assert!(
        !walked.get(),
        "a damaged baseline should stop it before the walk"
    );
    assert!(!error.is_disk_full(), "{error}");
    assert_eq!(ready.state(ROOT), Some(TransactionState::RecoveryRequired));
    assert!(fixture.destination_root.is_dir());
}

#[test]
fn baseline_lost_midcheck() {
    // The walk reads every file and can take minutes. The streamed check asks about
    // the baseline again on its way out, so a sidecar lost during the walk has to
    // stop this one before anything is authorized too.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    let store = fixture.base.join("wal-store");
    let turned = std::rc::Rc::new(std::cell::Cell::new(false));
    let damaged = std::rc::Rc::new(std::cell::Cell::new(false));
    let (marks, done) = (turned.clone(), damaged.clone());
    let _hook = crate::backend::held::install_regular_link_observation_test_hook(move |_| {
        if marks.get() && !done.replace(true) {
            truncate_sidecar(&store);
        }
    });
    BEFORE_RESIDENT_CHECK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || turned.set(true)));
    });
    arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    assert!(!disarm_fault(), "the streamed check must have failed");
    assert!(damaged.get(), "the in-memory walk must have reached a file");
    assert!(!error.is_disk_full(), "{error}");
    assert_eq!(ready.state(ROOT), Some(TransactionState::RecoveryRequired));
    assert!(fixture.destination_root.join("child/data").is_file());
}

#[test]
fn budget_refuses_cleanly() {
    // Room for the three entries the manifest counts and nothing for their paths.
    // The walk finds out from what it holds, and stopping says nothing about the
    // tree: nothing is recorded, and the streamed check passes once there is room.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    MEMORY_HEADROOM.with(|room| room.set(Some(BASE_BYTES + 3 * RESIDENT_ENTRY_BYTES)));
    arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    MEMORY_HEADROOM.with(|room| room.set(None));
    assert!(!disarm_fault(), "the streamed check must have failed");
    assert!(error.is_disk_full(), "{error}");
    assert_eq!(ready.state(ROOT), Some(TransactionState::VerifiedCommitted));
    assert!(fixture.destination_root.join("child/data").is_file());
    let authority = ready
        .request_verified_purge(verified_purge_request(&fixture, ROOT, "undo-group"))
        .unwrap();
    ready.execute_verified_purge(authority).unwrap();
    assert!(!fixture.destination_root.exists());
}

#[test]
fn budget_outruns_growth() {
    // A tree that grew while it waited is held to what fits, not to the count in
    // its manifest. Running out of room for it is not news about the tree, and the
    // streamed check still finds the change once it can run.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    let child = fixture.destination_root.join("child");
    BEFORE_RESIDENT_CHECK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            for index in 0..64 {
                std::fs::write(child.join(format!("grew{index}")), b"x").unwrap();
            }
        }));
    });
    MEMORY_HEADROOM.with(|room| room.set(Some(BASE_BYTES + 32 * RESIDENT_ENTRY_BYTES)));
    arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    MEMORY_HEADROOM.with(|room| room.set(None));
    assert!(!disarm_fault(), "the streamed check must have failed");
    assert!(BEFORE_RESIDENT_CHECK.with(|hook| hook.borrow().is_none()));
    assert!(error.is_disk_full(), "{error}");
    assert_eq!(ready.state(ROOT), Some(TransactionState::VerifiedCommitted));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    assert!(!error.is_disk_full(), "{error}");
    assert_eq!(ready.state(ROOT), Some(TransactionState::RecoveryRequired));
    assert!(fixture.destination_root.join("child/data").is_file());
}

/// Authorizes a purge by either check, changes the root's metadata, and asks for
/// the deletion. Identity is untouched, so only the full record can notice.
#[allow(clippy::disallowed_methods)] // emptying its own source tree before staging
fn purge_changed_root(
    full: bool,
    empty: bool,
    change: fn(&Path),
) -> Option<(
    crate::staging::VerifiedPurgeFailureDisposition,
    Option<TransactionState>,
)> {
    let fixture = Fixture::new()?;
    if empty {
        std::fs::remove_dir_all(fixture.source_root.join("child")).unwrap();
    }
    let mut ready = stage_production(&fixture, ROOT);
    if full {
        arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
    }
    let authority = ready
        .request_verified_purge(verified_purge_request(&fixture, ROOT, "undo-group"))
        .unwrap();
    if full {
        assert!(!disarm_fault(), "the streamed check must have failed");
    }
    change(&fixture.destination_root);
    let error = ready.execute_verified_purge(authority).unwrap_err();
    assert!(fixture.destination_root.is_dir(), "the root must survive");
    Some((error.disposition(), ready.state(ROOT)))
}

fn change_root_mode(root: &Path) {
    set_mode(root, mode(root) ^ 0o050);
}

fn change_root_group(root: &Path) {
    let current = std::fs::metadata(root).unwrap().gid();
    let other = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .map(rustix::process::Gid::as_raw)
        .find(|group| *group != current)
        .unwrap();
    rustix::fs::chown(root, None, Some(rustix::process::Gid::from_raw(other))).unwrap();
}

#[test]
fn root_drift_refused() {
    // Removing the children changes the root's timestamps and nothing else, so the
    // record of its owner, group and mode still has to hold at the final rmdir, on
    // both routes and whether or not the root had anything in it.
    let has_other_group = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .any(|group| group != rustix::process::getegid());
    let mut changes: Vec<fn(&Path)> = vec![change_root_mode];
    if has_other_group {
        changes.push(change_root_group);
    }
    for change in changes {
        for empty in [true, false] {
            let Some(streamed) = purge_changed_root(false, empty, change) else {
                return;
            };
            let in_memory = purge_changed_root(true, empty, change).unwrap();
            assert_eq!(streamed, in_memory, "empty root: {empty}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn no_room_xattr() {
    // No proof covers a directory's extended attributes, so the in-memory check
    // retains such a tree just as the streamed one does, and it stays undoable.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    plant_xattr(&fixture.destination_root.join("child"), b"x");
    arm_fault(fault(ScratchStep::Create, 0, libc::EDQUOT));
    let error = request_purge(&mut ready, &fixture).unwrap_err();
    assert!(!disarm_fault(), "the streamed check must have failed");
    assert!(error.is_unsupported_directory_xattrs(), "{error}");
    assert_eq!(
        error.disposition(),
        VerifiedPurgeFailureDisposition::NotStarted
    );
    assert_eq!(ready.state(ROOT), Some(TransactionState::VerifiedCommitted));
    assert!(fixture.destination_root.is_dir());
}

#[cfg(target_os = "linux")]
#[test]
fn wal_tail_reserved() {
    // Blocks set aside past EOF, without EOF moving, on open and after a staging.
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let reserved = |label: &str| {
        use std::os::unix::fs::MetadataExt;
        let wal = std::fs::metadata(fixture.base.join("wal-store/seal.wal")).unwrap();
        let allocated = wal.blocks() * 512;
        assert!(
            allocated >= wal.len() + crate::seal::wal::WAL_TAIL_RESERVE,
            "{label}: {allocated} allocated for {} bytes",
            wal.len()
        );
        wal.len()
    };
    let opened = fixture.ready_engine();
    let empty = reserved("opened");
    drop(opened);
    let ready = stage_production(&fixture, ROOT);
    let staged = reserved("staged");
    assert!(staged > empty);
    drop(ready);
    // The blocks past EOF are invisible to replay.
    assert_eq!(
        reopen(&fixture).state(ROOT),
        Some(TransactionState::VerifiedCommitted)
    );
    assert_eq!(reserved("reopened"), staged);
}

/// A stage that cannot write its scratch leaves none behind, whichever run of
/// whichever pass it was. The walk that fills the manifest scratch runs before the
/// tree is sealed and again after, and each sweeps what it wrote before the error
/// leaves.
#[test]
fn failed_stage_sweeps_scratch() {
    let mut refused = Vec::new();
    let runs = each_run(None, ScratchStep::Write, libc::ENOSPC, |fixture, run| {
        let label = format!("stage write run {run}");
        set_mode(&fixture.source_parent, 0o700);
        let mut ready = fixture.ready_engine();
        let association = ProductionAssociation::new("undo-group".into()).unwrap();
        arm_fault(fault(ScratchStep::Write, run, libc::ENOSPC));
        let result = ready.stage_to_verified_commit(
            ROOT,
            fixture
                .forward_request("root", "staged")
                .with_production_association(association)
                .with_recovery_anchor(fixture.base.clone()),
        );
        if disarm_fault() {
            result.expect(&label);
            return false;
        }
        assert!(result.is_err(), "{label}");
        refused.push((run, ready.state(ROOT), scratch_left(&fixture)));
        true
    });
    if runs == u32::MAX {
        return;
    }
    assert!(
        runs >= 2,
        "the walk runs before the seal and after: {refused:?}"
    );
    for (run, state, left) in &refused {
        assert_eq!(*left, 0, "run {run} in {state:?}: {refused:?}");
    }
}
