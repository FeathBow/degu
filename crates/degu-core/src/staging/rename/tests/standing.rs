//! What `degu doctor` reports about a store, and that its answer is the one the
//! engine itself would act on, read without touching anything.

use super::*;
use crate::seal::wal::{StandingTransaction, TransactionStanding};

const ROOT: TransactionId = TransactionId([0xe7; 16]);

fn wal_path(fixture: &Fixture) -> std::path::PathBuf {
    fixture
        .base
        .join("wal-store")
        .join(crate::seal::store::WAL_FILE_NAME)
}

fn standing(fixture: &Fixture) -> Vec<StandingTransaction> {
    fixture.store.standing_transactions().unwrap()
}

fn quarantine(fixture: &Fixture) -> crate::staging::ReadyStagingEngine {
    let destination = fixture.destination_root.clone();
    AFTER_RENAME.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::write(destination.join("unexpected"), b"mismatch").unwrap();
        }));
    });
    let mut ready = fixture.ready_engine();
    ready
        .stage_to_verified_commit(ROOT, fixture.forward_request("root", "staged"))
        .unwrap_err();
    assert_eq!(ready.state(ROOT), Some(TransactionState::Quarantined));
    ready
}

// A committed entry is nothing to report, and neither is what follows it.
#[test]
fn settled_reports_nothing() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    assert!(standing(&fixture).is_empty());
    let mut ready = stage_production(&fixture, ROOT);
    assert!(standing(&fixture).is_empty());
    let token = ready.verified_undo_token(ROOT, "undo-group").unwrap();
    ready
        .undo_verified(token, verified_undo_request(&fixture))
        .unwrap();
    assert_eq!(ready.state(ROOT), Some(TransactionState::Restored));
    assert!(standing(&fixture).is_empty());
}

// The report has to be the engine's answer: RecoveryRequired stops the next open,
// so a reader told the store is blocked finds exactly that.
#[test]
fn recovery_required_blocks() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    ready.engine.wal.transition_recovery_required(ROOT).unwrap();
    drop(ready);

    assert_eq!(
        standing(&fixture),
        vec![StandingTransaction {
            id: ROOT,
            state: TransactionState::RecoveryRequired,
            standing: TransactionStanding::BlocksStore,
            entry: Some("staged".into()),
        }]
    );
    let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
    let error = engine
        .recover_startup(report, |_, _| Ok(fixture.raw_anchors()))
        .err()
        .expect("a recorded RecoveryRequired stops startup");
    assert!(
        error.to_string().contains("manual recovery block"),
        "{error}"
    );
}

// Quarantine holds its own entry and nothing else: the next open reaches a ready
// engine, and a new staging begins beside it.
#[test]
fn quarantine_holds_entry() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    drop(quarantine(&fixture));

    assert_eq!(
        standing(&fixture),
        vec![StandingTransaction {
            id: ROOT,
            state: TransactionState::Quarantined,
            standing: TransactionStanding::HoldsEntry,
            entry: Some("staged".into()),
        }]
    );
    let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
    let ready = engine
        .recover_startup(report, |_, _| Ok(fixture.raw_anchors()))
        .unwrap()
        .0;
    assert!(ready.engine.wal.can_begin_staging_transaction());
}

// Quarantined is durable before its seals are reversed. A process that stops between
// the two leaves work startup has to do, so this is not yet "the rest of the store
// keeps working": if the work cannot run, no session gets past it. The report says
// settled only once the seals are back.
#[test]
fn unreversed_quarantine_unsettled() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let destination = fixture.destination_root.clone();
    AFTER_RENAME.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::write(destination.join("unexpected"), b"mismatch").unwrap();
        }));
    });
    crate::staging::AFTER_FORWARD_QUARANTINE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| std::panic::resume_unwind(Box::new(()))));
    });
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut ready = fixture.ready_engine();
        let _ = ready.stage_to_verified_commit(ROOT, fixture.forward_request("root", "staged"));
    }));
    assert!(stopped.is_err(), "the session never reached the window");

    let listed = standing(&fixture);
    assert_eq!(listed[0].state, TransactionState::Quarantined);
    assert_eq!(listed[0].standing, TransactionStanding::Unsettled);

    // The engine agrees: without its anchors this startup goes nowhere.
    let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
    assert!(!report.candidates().is_empty());
    let refused = engine.recover_startup(report, |_, _| Err(std::io::Error::other("unmounted")));
    assert!(refused.is_err(), "startup passed work it could not do");
    assert_eq!(
        standing(&fixture)[0].standing,
        TransactionStanding::Unsettled
    );

    // With them it reverses the seals, and only now is one entry all that is held.
    let (engine, report) = SealedStagingEngine::open(&fixture.store).unwrap();
    let ready = engine
        .recover_startup(report, |_, _| Ok(fixture.raw_anchors()))
        .unwrap()
        .0;
    assert!(ready.engine.wal.can_begin_staging_transaction());
    assert_eq!(
        standing(&fixture)[0].standing,
        TransactionStanding::HoldsEntry
    );
}

// Interrupted and still running are one thing to a reader without the lease, so
// this is reported as neither blocked nor fine.
#[test]
fn interrupted_is_unsettled() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let destination = fixture.destination_root.clone();
    BEFORE_RENAME.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::create_dir(&destination).unwrap();
        }));
    });
    let (mut engine, _) = SealedStagingEngine::open(&fixture.store).unwrap();
    assert!(matches!(
        engine.stage_prepared_root(ROOT, fixture.prepare()),
        Err(StagingRenameError::ConfirmedNotApplied(_))
    ));
    drop(engine);

    let listed = standing(&fixture);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].standing, TransactionStanding::Unsettled);
    assert_eq!(listed[0].state, TransactionState::RenameIntent);
}

/// Reading changes nothing. A torn tail is left out of the answer, as replay leaves
/// it out, and stays in the file byte for byte, where only a lease may repair it.
/// No scratch or temporary name appears beside the WAL either.
#[test]
fn reading_repairs_nothing() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    ready.engine.wal.transition_recovery_required(ROOT).unwrap();
    drop(ready);
    let wal = wal_path(&fixture);
    std::io::Write::write_all(
        &mut std::fs::OpenOptions::new().append(true).open(&wal).unwrap(),
        b"DSWL torn",
    )
    .unwrap();
    let names = || {
        let mut names = std::fs::read_dir(fixture.base.join("wal-store"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    let before = (std::fs::read(&wal).unwrap(), names());
    let modified = std::fs::metadata(&wal).unwrap().modified().unwrap();

    assert_eq!(
        standing(&fixture)[0].state,
        TransactionState::RecoveryRequired
    );

    assert_eq!((std::fs::read(&wal).unwrap(), names()), before);
    assert_eq!(
        std::fs::metadata(&wal).unwrap().modified().unwrap(),
        modified
    );
    assert!(before.0.ends_with(b"DSWL torn"));
}

// A session holding the lease is the ordinary case: the read neither waits for it
// nor fails, and it sees what that session has made durable.
#[test]
fn reads_beside_lease() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let mut ready = stage_production(&fixture, ROOT);
    assert!(standing(&fixture).is_empty());
    ready.engine.wal.transition_recovery_required(ROOT).unwrap();
    assert_eq!(
        standing(&fixture)[0].state,
        TransactionState::RecoveryRequired
    );
    drop(ready);
}

// A corrupt WAL is not an empty one: that would be a report of "ready" over a store
// no session can open.
#[test]
fn corrupt_wal_refuses() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    drop(stage_production(&fixture, ROOT));
    let wal = wal_path(&fixture);
    let mut bytes = std::fs::read(&wal).unwrap();
    bytes[20] ^= 0xff;
    std::fs::write(&wal, bytes).unwrap();
    assert!(fixture.store.standing_transactions().is_err());
}
