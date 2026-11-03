use super::*;
use crate::authority::PersistentRecoveryEvidence;
use crate::backend::CertifiedLocalBackend;
use crate::seal::wal::{
    ApplicationStatus, DurablePermission, DurableSourceParentStrategy, DurableTreeManifest,
    ObjectIncarnation, PermissionIntent, StagingLocator, StrongObjectIdentity,
    active_permission_seals_by_scan, permission_workload_by_scan,
};
use std::ffi::OsString;
use std::path::PathBuf;

fn identity(inode: u64) -> StrongObjectIdentity {
    StrongObjectIdentity::new_with_mount(1, inode, ObjectIncarnation::new(inode + 1000), 7)
}

fn captured_identity(path: &std::path::Path) -> StrongObjectIdentity {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    strong_identity_fd(&fd).unwrap()
}

fn metadata() -> StagingTransactionMetadata {
    StagingTransactionMetadata::new(
        StagingLocator::new(PathBuf::from("source-parent"), "fs".into()).unwrap(),
        identity(10),
        OsString::from("root"),
        identity(11),
        StagingLocator::new(PathBuf::from("trash-parent"), "fs".into()).unwrap(),
        identity(12),
        OsString::from("staged"),
        CertifiedLocalBackend::Ext4,
        DurableSourceParentStrategy::PermissionSeal,
    )
    .unwrap()
}

#[test]
fn forward_identity_probe_distinguishes_match_mismatch_and_uncertainty() {
    let temp = crate::secure_test_tempdir().unwrap();
    let directory = temp.path().join("directory");
    let file = temp.path().join("file");
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(&file, b"not a directory").unwrap();
    let expected = captured_identity(&directory);

    assert_eq!(
        probe_forward_directory_identity(&directory, expected),
        ForwardDirectoryIdentityProbe::Match
    );
    assert_eq!(
        probe_forward_directory_identity(&file, expected),
        ForwardDirectoryIdentityProbe::Mismatch
    );
    assert_eq!(
        probe_forward_directory_identity(&temp.path().join("missing"), expected),
        ForwardDirectoryIdentityProbe::Mismatch
    );
    let oversized = temp.path().join("x".repeat(8192));
    assert!(matches!(
        probe_forward_directory_identity(&oversized, expected),
        ForwardDirectoryIdentityProbe::Uncertain(_)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn forward_identity_probe_does_not_require_directory_read_permission() {
    use std::os::unix::fs::PermissionsExt;

    let temp = crate::secure_test_tempdir().unwrap();
    let directory = temp.path().join("execute-only");
    std::fs::create_dir(&directory).unwrap();
    let expected = captured_identity(&directory);
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o100)).unwrap();

    assert_eq!(
        probe_forward_directory_identity(&directory, expected),
        ForwardDirectoryIdentityProbe::Match
    );
}

#[test]
fn startup_removes_only_canonical_unpublished_sidecar_temps() {
    use std::os::unix::fs::PermissionsExt;

    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let unpublished = store_path.join(format!(
        ".tree-sidecar-v1-{}-{}-1.tmp",
        "ab".repeat(16),
        std::process::id()
    ));
    std::fs::write(&unpublished, b"partial unpublished bytes").unwrap();
    std::fs::set_permissions(&unpublished, std::fs::Permissions::from_mode(0o600)).unwrap();
    let unrelated = store_path.join("unrelated");
    std::fs::write(&unrelated, b"keep").unwrap();
    std::fs::set_permissions(&unrelated, std::fs::Permissions::from_mode(0o600)).unwrap();
    let corrupt_final = store_path.join(format!("tree-{}.sidecar", "cd".repeat(16)));
    std::fs::write(&corrupt_final, b"not a complete sidecar").unwrap();
    std::fs::set_permissions(&corrupt_final, std::fs::Permissions::from_mode(0o600)).unwrap();

    let (engine, report) = SealedStagingEngine::open(&store).unwrap();
    assert!(report.is_empty());
    assert!(!unpublished.exists());
    assert!(unrelated.exists());
    assert!(
        corrupt_final.exists(),
        "an unreferenced but corrupt final must be retained rather than guessed away"
    );
    drop(engine);
}

#[test]
fn startup_validation_durably_rejects_a_self_consistent_non_manifest_sidecar() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store =
        SealWalStore::open_or_create(&temp.path().canonicalize().unwrap().join("wal-store"))
            .unwrap();
    let sidecars = store.tree_sidecar_store().unwrap();
    let transaction = TransactionId([0x7f; 16]);
    let transaction_metadata = metadata();
    let parent_identity = transaction_metadata.source_parent_identity();
    let mut recovery = store.try_lease().unwrap();
    recovery.replay_and_repair().unwrap();
    let mut wal = recovery.resume().unwrap();
    wal.begin_staging(transaction, transaction_metadata)
        .unwrap();
    wal.transition_staging_for_test(transaction, TransactionState::ParentSealIntent)
        .unwrap();
    wal.apply_staging_permission_mutation(
        PermissionIntent {
            transaction,
            mutation_id: 1,
            evidence: PersistentRecoveryEvidence::new(
                PathBuf::from("source-parent"),
                Some("fs".into()),
                parent_identity.device(),
                parent_identity.inode(),
                Some(parent_identity.incarnation().get()),
                0o500,
            )
            .unwrap(),
            pre_mode: 0o770,
            expected_mode: 0o500,
            reverses_mutation_id: None,
        },
        || Ok(()),
    )
    .unwrap();
    wal.transition_staging_for_test(transaction, TransactionState::ParentSealed)
        .unwrap();
    wal.transition_staging_for_test(transaction, TransactionState::TreeSealIntent)
        .unwrap();
    let commitment = sidecars
        .publish_stream(&mut wal, transaction, |emit| {
            emit(1, b"not-a-v3-manifest-record")
        })
        .unwrap();
    wal.complete_tree_manifest_with_sidecar(
        transaction,
        DurableTreeManifest {
            schema_version: 3,
            entry_count: 1,
            sha256: [0x7f; 32],
        },
        commitment,
    )
    .unwrap();
    wal.transition_staging_for_test(transaction, TransactionState::TreeSealed)
        .unwrap();
    drop(wal);

    assert!(sidecars.verify(commitment).is_ok());
    let (engine, report) = SealedStagingEngine::open(&store).unwrap();
    assert_eq!(report.candidates().len(), 1);
    assert_eq!(
        engine.state(transaction),
        Some(TransactionState::RecoveryRequired)
    );
    drop(engine);

    let mut recovery = store.try_lease().unwrap();
    assert_eq!(
        recovery.replay_and_repair().unwrap().transactions[&transaction].state,
        TransactionState::RecoveryRequired
    );
}

#[test]
fn bare_transaction_without_staging_provenance_is_rejected() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store =
        SealWalStore::open_or_create(&temp.path().canonicalize().unwrap().join("wal-store"))
            .unwrap();
    {
        let mut lease = store.try_lease().unwrap();
        lease.replay_and_repair().unwrap();
        let mut wal = lease.resume().unwrap();
        wal.begin(TransactionId([0x80; 16])).unwrap();
    }
    assert!(matches!(
        SealedStagingEngine::open(&store),
        Err(StagingEngineError::InsufficientRecoveryIdentity(
            "transaction has no atomic staging metadata"
        ))
    ));
}

#[test]
fn high_level_open_owns_staging_begin_and_blocks_parallel_transaction() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let (mut engine, report) = SealedStagingEngine::open(&store).unwrap();
    assert!(report.candidates.is_empty());
    let first = TransactionId([81; 16]);
    engine.begin_transaction(first, metadata()).unwrap();
    assert_eq!(engine.state(first), Some(TransactionState::Prepared));
    assert!(
        engine
            .begin_transaction(TransactionId([82; 16]), metadata())
            .is_err()
    );
}

#[test]
fn invalid_metadata_is_rejected_without_poisoning_runtime_or_reopen() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let invalid_transaction = TransactionId([86; 16]);
    {
        let (mut engine, report) = SealedStagingEngine::open(&store).unwrap();
        assert!(report.candidates.is_empty());
        let mut invalid = metadata();
        invalid.invalidate_for_test();
        assert!(matches!(
            engine.begin_transaction(invalid_transaction, invalid),
            Err(StagingEngineError::Wal(AppendError::InvalidState(
                "staging metadata invariants are invalid"
            )))
        ));
        assert_eq!(engine.state(invalid_transaction), None);
    }

    let (mut reopened, report) = SealedStagingEngine::open(&store).unwrap();
    assert!(report.candidates.is_empty());
    let valid_transaction = TransactionId([87; 16]);
    reopened
        .begin_transaction(valid_transaction, metadata())
        .unwrap();
    assert_eq!(
        reopened.state(valid_transaction),
        Some(TransactionState::Prepared)
    );
}

#[test]
fn reopen_blocks_new_mutation_when_staging_recovery_is_incomplete() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    {
        let (mut engine, _) = SealedStagingEngine::open(&store).unwrap();
        engine
            .begin_transaction(TransactionId([83; 16]), metadata())
            .unwrap();
    }
    let (mut engine, report) = SealedStagingEngine::open(&store).unwrap();
    assert_eq!(report.candidates.len(), 1);
    assert_eq!(report.candidates[0].transaction(), TransactionId([83; 16]));
    assert!(
        engine
            .begin_transaction(TransactionId([84; 16]), metadata())
            .is_err()
    );
}

#[test]
fn recovery_candidate_cannot_cross_engine_generation() {
    let first_temp = crate::secure_test_tempdir().unwrap();
    let first_store =
        SealWalStore::open_or_create(&first_temp.path().canonicalize().unwrap().join("wal-store"))
            .unwrap();
    let transaction = TransactionId([0x91; 16]);
    {
        let (mut engine, _) = SealedStagingEngine::open(&first_store).unwrap();
        engine.begin_transaction(transaction, metadata()).unwrap();
    }
    let (_first_engine, mut first_report) = SealedStagingEngine::open(&first_store).unwrap();
    let candidate = first_report.candidates.pop().unwrap();

    let second_temp = crate::secure_test_tempdir().unwrap();
    let second_store =
        SealWalStore::open_or_create(&second_temp.path().canonicalize().unwrap().join("wal-store"))
            .unwrap();
    let (second_engine, _) = SealedStagingEngine::open(&second_store).unwrap();
    assert!(matches!(
        second_engine.validate_recovery_candidate(&candidate),
        Err(RecoveryRebindError::CandidateFromAnotherEngine)
    ));
}

#[test]
fn active_seals_in_quarantine_block_runtime_and_reopen() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let transaction = TransactionId([88; 16]);
    {
        let (mut engine, _) = SealedStagingEngine::open(&store).unwrap();
        let metadata = metadata();
        let parent_identity = metadata.source_parent_identity();
        let root_identity = metadata.root_identity();
        engine
            .begin_transaction(transaction, metadata.clone())
            .unwrap();
        engine
            .wal
            .transition_staging_for_test(transaction, TransactionState::ParentSealIntent)
            .unwrap();
        engine
            .wal
            .apply_staging_permission_mutation(
                PermissionIntent {
                    transaction,
                    mutation_id: 1,
                    evidence: PersistentRecoveryEvidence::new(
                        PathBuf::from("source-parent"),
                        Some("fs".into()),
                        parent_identity.device(),
                        parent_identity.inode(),
                        Some(parent_identity.incarnation().get()),
                        0o500,
                    )
                    .unwrap(),
                    pre_mode: 0o770,
                    expected_mode: 0o500,
                    reverses_mutation_id: None,
                },
                || Ok(()),
            )
            .unwrap();
        engine
            .wal
            .transition_staging_for_test(transaction, TransactionState::ParentSealed)
            .unwrap();
        engine
            .wal
            .transition_staging_for_test(transaction, TransactionState::TreeSealIntent)
            .unwrap();
        engine
            .wal
            .apply_staging_permission_mutation(
                PermissionIntent {
                    transaction,
                    mutation_id: 2,
                    evidence: PersistentRecoveryEvidence::new(
                        PathBuf::from("source-parent/root"),
                        Some("fs".into()),
                        root_identity.device(),
                        root_identity.inode(),
                        Some(root_identity.incarnation().get()),
                        0o500,
                    )
                    .unwrap(),
                    pre_mode: 0o770,
                    expected_mode: 0o500,
                    reverses_mutation_id: None,
                },
                || Ok(()),
            )
            .unwrap();
        engine
            .wal
            .complete_tree_manifest(
                transaction,
                DurableTreeManifest {
                    schema_version: 3,
                    entry_count: 1,
                    sha256: [0x88; 32],
                },
            )
            .unwrap();
        engine
            .wal
            .transition_staging_for_test(transaction, TransactionState::TreeSealed)
            .unwrap();
        engine.wal.record_rename_intent(transaction).unwrap();
        engine
            .wal
            .record_applied_rename_for_test(transaction)
            .unwrap();
        engine
            .wal
            .transition_staging_for_test(transaction, TransactionState::StagedUnverified)
            .unwrap();
        engine
            .wal
            .transition_staging_for_test(transaction, TransactionState::Quarantined)
            .unwrap();

        assert!(
            engine
                .begin_transaction(TransactionId([89; 16]), metadata)
                .is_err()
        );
    }

    let (mut reopened, report) = SealedStagingEngine::open(&store).unwrap();
    assert_eq!(report.candidates.len(), 1);
    assert_eq!(report.candidates[0].transaction(), transaction);
    assert!(
        reopened
            .begin_transaction(TransactionId([90; 16]), metadata())
            .is_err()
    );
}

/// A snapshot of the transaction these records would make. Validation reads
/// only the measurement, so the records are measured and let go.
fn workload_snapshot(permissions: Vec<DurablePermission>) -> ReplayedTransaction {
    ReplayedTransaction {
        id: TransactionId([0xd1; 16]),
        state: TransactionState::TreeSealIntent,
        staging_schema_version: Some(4),
        permission_workload: permission_workload_by_scan(permissions.iter()),
        staging: Some(metadata()),
        tree_manifest: None,
        tree_sidecar: None,
        rename_outcome: None,
        undo_rename_outcome: None,
        purge_removed_entries: 0,
        purge_last_path: None,
    }
}

fn tree_seal(mutation_id: u64, reverses_mutation_id: Option<u64>) -> DurablePermission {
    tree_seal_at(
        PathBuf::from("source-parent/root"),
        mutation_id,
        reverses_mutation_id,
    )
}

fn tree_seal_at(
    path: PathBuf,
    mutation_id: u64,
    reverses_mutation_id: Option<u64>,
) -> DurablePermission {
    DurablePermission {
        mutation_id,
        phase: if reverses_mutation_id.is_some() {
            TransactionState::UndoIntent
        } else {
            TransactionState::TreeSealIntent
        },
        evidence: PersistentRecoveryEvidence::new(path, Some("fs".into()), 1, 2, Some(3), 0o500)
            .unwrap(),
        pre_mode: 0o700,
        expected_mode: 0o500,
        reverses_mutation_id,
        application: ApplicationStatus::Applied,
    }
}

/// Recovery refuses no transaction for how many permissions it holds; the WAL
/// that holds them bounds them. Far past the counts it once refused, 4,096
/// records and 1,024 live seals, a workload whose paths are in bounds passes.
#[test]
fn record_counts_pass() {
    let records = (0..10_000)
        .map(|index| tree_seal(index, None))
        .collect::<Vec<_>>();
    let snapshot = workload_snapshot(records);
    assert_eq!(snapshot.permission_workload.active_seals, 10_000);
    assert!(validate_recovery_workload(&snapshot).is_ok());
}

/// A path can be too deep without being too long, so each bound needs a record
/// only it refuses.
#[test]
fn a_permission_path_above_the_component_limit_is_refused() {
    let deep = (0..=MAX_RECOVERY_PATH_COMPONENTS)
        .map(|index| format!("d{index}"))
        .collect::<PathBuf>();
    assert_eq!(deep.components().count(), MAX_RECOVERY_PATH_COMPONENTS + 1);
    assert!(deep.as_os_str().as_bytes().len() < MAX_RECOVERY_PATH_BYTES);
    let snapshot = workload_snapshot(vec![tree_seal_at(deep, 2, None)]);
    assert!(validate_recovery_workload(&snapshot).is_err());
}

#[test]
fn a_permission_path_above_the_byte_limit_is_refused() {
    let long = PathBuf::from("d").join("n".repeat(MAX_RECOVERY_PATH_BYTES));
    assert!(long.components().count() < MAX_RECOVERY_PATH_COMPONENTS);
    assert!(long.as_os_str().as_bytes().len() > MAX_RECOVERY_PATH_BYTES);
    let snapshot = workload_snapshot(vec![tree_seal_at(long, 2, None)]);
    assert!(validate_recovery_workload(&snapshot).is_err());
}

#[test]
fn oversized_candidate_set_is_rejected_before_anchor_acquisition() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    {
        let (mut engine, _) = SealedStagingEngine::open(&store).unwrap();
        for index in 0..=MAX_RECOVERY_TRANSACTIONS {
            let mut bytes = [0_u8; 16];
            bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
            engine
                .wal
                .begin_staging(TransactionId(bytes), metadata())
                .unwrap();
        }
    }

    let (engine, report) = SealedStagingEngine::open(&store).unwrap();
    let calls = std::cell::Cell::new(0);
    let error = engine
        .recover_startup(report, |_, _| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::other("provider must not run"))
        })
        .err()
        .unwrap();
    assert_eq!(error.stage(), "recovery workload budget");
    assert_eq!(calls.get(), 0);
}

#[test]
fn recovery_candidate_order_is_deterministic_by_transaction_id() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    {
        let (mut engine, report) = SealedStagingEngine::open(&store).unwrap();
        assert!(report.is_empty());
        engine
            .wal
            .begin_staging(TransactionId([0xf2; 16]), metadata())
            .unwrap();
        engine
            .wal
            .begin_staging(TransactionId([0x12; 16]), metadata())
            .unwrap();
    }

    let (_engine, report) = SealedStagingEngine::open(&store).unwrap();
    assert_eq!(
        report
            .candidates()
            .iter()
            .map(StartupRecoveryCandidate::transaction)
            .collect::<Vec<_>>(),
        vec![TransactionId([0x12; 16]), TransactionId([0xf2; 16])]
    );
}

#[test]
fn report_omission_duplication_and_reordering_fail_before_provider_or_wal_change() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let first = TransactionId([0x31; 16]);
    let second = TransactionId([0x32; 16]);
    {
        let (mut engine, _) = SealedStagingEngine::open(&store).unwrap();
        engine.wal.begin_staging(second, metadata()).unwrap();
        engine.wal.begin_staging(first, metadata()).unwrap();
    }

    for mutation in ["omit", "duplicate", "reorder"] {
        let (engine, mut report) = SealedStagingEngine::open(&store).unwrap();
        match mutation {
            "omit" => {
                report.candidates.pop();
            }
            "duplicate" => {
                let transaction = report.candidates[0].transaction;
                let generation = report.candidates[0].generation;
                report.candidates.push(StartupRecoveryCandidate {
                    transaction,
                    generation,
                });
            }
            "reorder" => report.candidates.reverse(),
            _ => unreachable!(),
        }
        let calls = std::cell::Cell::new(0);
        let error = engine
            .recover_startup(report, |_, _| {
                calls.set(calls.get() + 1);
                Err(std::io::Error::other("provider must not run"))
            })
            .err()
            .unwrap();
        assert_eq!(error.stage(), "report validation");
        assert_eq!(calls.get(), 0);

        let (reopened, report) = SealedStagingEngine::open(&store).unwrap();
        assert_eq!(reopened.state(first), Some(TransactionState::Prepared));
        assert_eq!(reopened.state(second), Some(TransactionState::Prepared));
        assert_eq!(report.candidates().len(), 2);
        drop(reopened);
    }
}

#[test]
fn cross_generation_report_fails_before_provider_or_wal_change() {
    let first_temp = crate::secure_test_tempdir().unwrap();
    let first_store =
        SealWalStore::open_or_create(&first_temp.path().canonicalize().unwrap().join("wal-store"))
            .unwrap();
    let transaction = TransactionId([0x41; 16]);
    {
        let (mut engine, _) = SealedStagingEngine::open(&first_store).unwrap();
        engine.begin_transaction(transaction, metadata()).unwrap();
    }
    let (_first_engine, report) = SealedStagingEngine::open(&first_store).unwrap();

    let second_temp = crate::secure_test_tempdir().unwrap();
    let second_store =
        SealWalStore::open_or_create(&second_temp.path().canonicalize().unwrap().join("wal-store"))
            .unwrap();
    let (second_engine, _) = SealedStagingEngine::open(&second_store).unwrap();
    let calls = std::cell::Cell::new(0);
    let error = second_engine
        .recover_startup(report, |_, _| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::other("provider must not run"))
        })
        .err()
        .unwrap();
    assert_eq!(error.stage(), "report validation");
    assert_eq!(calls.get(), 0);
}

#[test]
fn recovery_step_exhaustion_never_mints_readiness() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let transaction = TransactionId([0xe1; 16]);
    let (mut engine, _) = SealedStagingEngine::open(&store).unwrap();
    engine.begin_transaction(transaction, metadata()).unwrap();
    let mut provider = |_, _: &StagingTransactionMetadata| {
        Err(std::io::Error::other(
            "provider must not run after exhaustion",
        ))
    };

    let error = engine
        .recover_transaction_with_step_limit_for_test(transaction, &mut provider, 0)
        .unwrap_err();
    assert_eq!(error.transaction(), Some(transaction));
    assert_eq!(error.stage(), "step exhaustion");
    assert_eq!(engine.state(transaction), Some(TransactionState::Prepared));
    assert!(
        engine
            .begin_transaction(TransactionId([0xe2; 16]), metadata())
            .is_err()
    );
}

#[test]
fn manual_recovery_block_never_requests_filesystem_anchors() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let transaction = TransactionId([0xe3; 16]);
    {
        let (mut engine, _) = SealedStagingEngine::open(&store).unwrap();
        engine.begin_transaction(transaction, metadata()).unwrap();
        engine
            .wal
            .transition_staging_for_test(transaction, TransactionState::RecoveryRequired)
            .unwrap();
    }

    let (engine, report) = SealedStagingEngine::open(&store).unwrap();
    let calls = std::cell::Cell::new(0);
    let error = engine
        .recover_startup(report, |_, _| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::other("anchor lookup must be forbidden"))
        })
        .err()
        .unwrap();
    assert_eq!(error.stage(), "manual recovery block");
    assert_eq!(calls.get(), 0);
}

#[test]
fn raw_state_transition_cannot_mint_object_bound_purge_authority() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_path = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&store_path).unwrap();
    let (mut engine, _) = SealedStagingEngine::open(&store).unwrap();
    let transaction = TransactionId([85; 16]);
    engine.begin_transaction(transaction, metadata()).unwrap();
    for state in [TransactionState::Purgeable, TransactionState::Purged] {
        assert!(
            engine
                .wal
                .transition_staging_for_test(transaction, state)
                .is_err()
        );
    }
    assert_eq!(engine.state(transaction), Some(TransactionState::Prepared));
}

/// A store whose WAL holds two terminal staging transactions worth reclaiming
/// and one mid-protocol transaction that must survive. Returns the live WAL
/// length.
fn store_with_terminal_staging_transactions(root: &std::path::Path) -> u64 {
    use crate::seal::wal::{PermissionIntent, SealWal};

    let evidence = |path: &str, mode: u32| {
        PersistentRecoveryEvidence::new(
            PathBuf::from(format!(
                "registry/src/index.crates.io-1949cf8c6b5b557f/{path}"
            )),
            Some("fs".to_string()),
            11,
            22,
            Some(33),
            mode,
        )
        .unwrap()
    };
    let mut wal = SealWal::new(crate::MemoryWal::default()).unwrap();
    let parent_identity = metadata().source_parent_identity();
    // The one permission the parent-seal phase accepts is the exact
    // metadata-bound source parent, so every transaction starts the same way.
    let seal_the_parent = |wal: &mut SealWal<crate::MemoryWal>, transaction| {
        wal.transition_staging_for_test(transaction, TransactionState::ParentSealIntent)
            .unwrap();
        wal.apply_staging_permission_mutation(
            PermissionIntent {
                transaction,
                mutation_id: 0,
                evidence: PersistentRecoveryEvidence::new(
                    PathBuf::from("source-parent"),
                    Some("fs".into()),
                    parent_identity.device(),
                    parent_identity.inode(),
                    Some(parent_identity.incarnation().get()),
                    0o500,
                )
                .unwrap(),
                pre_mode: 0o770,
                expected_mode: 0o500,
                reverses_mutation_id: None,
            },
            || Ok(()),
        )
        .unwrap();
        wal.transition_staging_for_test(transaction, TransactionState::ParentSealed)
            .unwrap();
        wal.transition_staging_for_test(transaction, TransactionState::TreeSealIntent)
            .unwrap();
    };

    let kept = TransactionId([200; 16]);
    wal.begin_staging(kept, metadata()).unwrap();
    seal_the_parent(&mut wal, kept);
    // Two terminal transactions large enough to pay for the rewrite, each seal
    // with the applied inverse a terminal restore requires.
    for index in 0..2_u8 {
        let dropped = TransactionId([index; 16]);
        wal.begin_staging(dropped, metadata()).unwrap();
        seal_the_parent(&mut wal, dropped);
        for id in 1..=2_000 {
            wal.apply_staging_permission_mutation(
                PermissionIntent {
                    transaction: dropped,
                    mutation_id: id,
                    evidence: evidence(&format!("gone-{index}-{id}"), 0o500),
                    pre_mode: 0o770,
                    expected_mode: 0o500,
                    reverses_mutation_id: None,
                },
                || Ok(()),
            )
            .unwrap();
        }
        wal.transition_staging_for_test(dropped, TransactionState::RestoreIntent)
            .unwrap();
        for id in 1..=2_000 {
            wal.apply_staging_permission_mutation(
                PermissionIntent {
                    transaction: dropped,
                    mutation_id: 2_000 + id,
                    evidence: evidence(&format!("gone-{index}-{id}"), 0o770),
                    pre_mode: 0o500,
                    expected_mode: 0o770,
                    reverses_mutation_id: Some(id),
                },
                || Ok(()),
            )
            .unwrap();
        }
        // The parent seal needs its inverse for the same reason.
        wal.apply_staging_permission_mutation(
            PermissionIntent {
                transaction: dropped,
                mutation_id: 4_001,
                evidence: PersistentRecoveryEvidence::new(
                    PathBuf::from("source-parent"),
                    Some("fs".into()),
                    parent_identity.device(),
                    parent_identity.inode(),
                    Some(parent_identity.incarnation().get()),
                    0o770,
                )
                .unwrap(),
                pre_mode: 0o500,
                expected_mode: 0o770,
                reverses_mutation_id: Some(0),
            },
            || Ok(()),
        )
        .unwrap();
        wal.transition_staging_for_test(dropped, TransactionState::Restored)
            .unwrap();
    }
    crate::overwrite_test_wal(root, &wal.into_inner().bytes)
}

/// Opening the engine actually compacts: without this, removing the call would
/// leave every compaction test still passing and the feature unreachable.
#[test]
fn opening_the_engine_reclaims_terminal_transactions() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    let before = store_with_terminal_staging_transactions(&root);

    let (engine, _report) = SealedStagingEngine::open(&store).unwrap();
    let after = std::fs::metadata(root.join(crate::seal::store::WAL_FILE_NAME))
        .unwrap()
        .len();
    assert!(
        after < before,
        "opening the engine must reclaim the terminal frames: {before} -> {after}"
    );
    assert_eq!(
        engine.state(TransactionId([200; 16])),
        Some(TransactionState::TreeSealIntent)
    );
    assert_eq!(engine.state(TransactionId([0; 16])), None);
    drop(engine);
}

/// A compaction that cannot complete must not cost the caller its engine. The
/// disk filling up is the condition compaction runs in -- it writes a second
/// copy of a large WAL -- so a rewrite failure that turned into an open
/// failure would mean no clean could run at all, on a store that was perfectly
/// usable before compaction existed.
#[test]
fn a_failed_compaction_still_opens_the_engine() {
    for damage in [
        crate::seal::store::CompactionDamage::Empty,
        crate::seal::store::CompactionDamage::TruncateOneByte,
    ] {
        let temp = crate::secure_test_tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().join("wal-store");
        let store = SealWalStore::open_or_create(&root).unwrap();
        let before = store_with_terminal_staging_transactions(&root);

        crate::seal::store::DAMAGE_COMPACTION.set(Some(damage));
        let opened = SealedStagingEngine::open(&store);
        crate::seal::store::DAMAGE_COMPACTION.set(None);

        let (engine, _report) = match opened {
            Ok(opened) => opened,
            Err(error) => panic!("a failed compaction must not fail the open: {error}"),
        };
        assert_eq!(
            std::fs::metadata(root.join(crate::seal::store::WAL_FILE_NAME))
                .unwrap()
                .len(),
            before,
            "the live WAL must be untouched by a failed rewrite"
        );
        // Every transaction is still there, including the ones compaction
        // would have dropped had it succeeded.
        assert_eq!(
            engine.state(TransactionId([0; 16])),
            Some(TransactionState::Restored)
        );
        assert_eq!(
            engine.state(TransactionId([200; 16])),
            Some(TransactionState::TreeSealIntent)
        );
        drop(engine);
    }
}

/// The contract the ledger's `active_seals` is measured against, pinned on the
/// scan that expresses it. The cases are chosen for the clauses the predicate
/// has to get right, including two no ledger can reach: every scenario in
/// `seal::wal::tests::permission_ledger` compares the ledger to this same scan
/// over the histories it can.
#[test]
fn an_active_seal_is_an_applied_seal_no_applied_inverse_reversed() {
    fn permission(
        mutation_id: u64,
        reverses_mutation_id: Option<u64>,
        application: ApplicationStatus,
    ) -> DurablePermission {
        DurablePermission {
            mutation_id,
            phase: TransactionState::TreeSealIntent,
            evidence: PersistentRecoveryEvidence::new(
                PathBuf::from(format!("dir-{mutation_id}")),
                Some("fs".into()),
                1,
                mutation_id + 100,
                Some(mutation_id + 200),
                0o755,
            )
            .unwrap(),
            pre_mode: 0o775,
            expected_mode: 0o755,
            reverses_mutation_id,
            application,
        }
    }
    let applied = |mutation_id| permission(mutation_id, None, ApplicationStatus::Applied);
    let inverse =
        |mutation_id, reverses| permission(mutation_id, Some(reverses), ApplicationStatus::Applied);
    let unknown_inverse = |mutation_id, reverses| {
        permission(
            mutation_id,
            Some(reverses),
            ApplicationStatus::IntentDurableApplicationUnknown,
        )
    };

    let cases: Vec<(&str, Vec<DurablePermission>, usize)> = vec![
        ("nothing recorded", vec![], 0),
        (
            "three seals, none undone",
            vec![applied(1), applied(2), applied(3)],
            3,
        ),
        (
            "one seal undone by its applied inverse",
            vec![applied(1), applied(2), inverse(3, 1)],
            1,
        ),
        (
            // The inverse's own application is unknown, so the seal it names
            // may still stand: recovery must still count it.
            "an inverse whose application is unknown undoes nothing yet",
            vec![applied(1), unknown_inverse(2, 1)],
            1,
        ),
        (
            "an unresolved seal is not active either",
            vec![permission(
                1,
                None,
                ApplicationStatus::IntentDurableApplicationUnknown,
            )],
            0,
        ),
        (
            "an inverse naming a mutation that was never applied",
            vec![applied(1), inverse(2, 99)],
            1,
        ),
        (
            "two inverses naming the same seal",
            vec![applied(1), applied(2), inverse(3, 1), inverse(4, 1)],
            1,
        ),
        (
            "every seal undone",
            vec![applied(1), applied(2), inverse(3, 1), inverse(4, 2)],
            0,
        ),
    ];

    for (name, permissions, expected) in cases {
        assert_eq!(
            active_permission_seals_by_scan(&permissions.iter().collect::<Vec<_>>()),
            expected,
            "scan disagrees with the contract: {name}"
        );
    }
}

/// An abandoned rewrite is reported, not just skipped. The store is usable
/// either way, but one that keeps failing to shrink will eventually refuse
/// every clean, and a reader who only saw that refusal would have no route
/// back to the cause.
#[test]
fn an_abandoned_compaction_is_reported_on_the_startup_report() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    store_with_terminal_staging_transactions(&root);

    crate::seal::store::DAMAGE_COMPACTION.set(Some(crate::seal::store::CompactionDamage::Empty));
    let (engine, report) = SealedStagingEngine::open(&store).unwrap();
    crate::seal::store::DAMAGE_COMPACTION.set(None);

    let reason = report
        .abandoned_compaction()
        .expect("an abandoned rewrite must say why");
    assert!(
        reason.contains("seal WAL") || reason.contains("compact"),
        "the reason must name what failed, got {reason:?}"
    );
    drop(engine);

    // A lease that had nothing to reclaim reports nothing.
    let quiet = crate::secure_test_tempdir().unwrap();
    let quiet_root = quiet.path().canonicalize().unwrap().join("wal-store");
    let quiet_store = SealWalStore::open_or_create(&quiet_root).unwrap();
    let (engine, report) = SealedStagingEngine::open(&quiet_store).unwrap();
    assert_eq!(report.abandoned_compaction(), None);
    drop(engine);
}

fn strong_identity(device: u64, inode: u64) -> StrongObjectIdentity {
    StrongObjectIdentity::new_with_mount(
        device,
        inode,
        crate::seal::wal::ObjectIncarnation::new(1),
        device,
    )
}

// NFS reports no birth time, so a strong identity cannot be had there. A different
// device or inode needs none to be told apart.
#[test]
fn other_object_needs_no_strong_identity() {
    let probe = probe_identity_with((9, 9), strong_identity(1, 2), || {
        Err(crate::staging::recovery::RecoveryRebindError::StrongIdentityUnavailable)
    });
    assert_eq!(probe, ForwardDirectoryIdentityProbe::Mismatch);
}

// The same device and inode is what only a strong identity can settle.
#[test]
fn same_object_stays_uncertain() {
    let probe = probe_identity_with((1, 2), strong_identity(1, 2), || {
        Err(crate::staging::recovery::RecoveryRebindError::StrongIdentityUnavailable)
    });
    assert!(matches!(probe, ForwardDirectoryIdentityProbe::Uncertain(_)));
    let expected = strong_identity(1, 2);
    assert_eq!(
        probe_identity_with((1, 2), expected, || Ok(expected)),
        ForwardDirectoryIdentityProbe::Match
    );
}
