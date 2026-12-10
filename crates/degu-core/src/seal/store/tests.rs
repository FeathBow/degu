use super::*;
use crate::authority::TransactionState;
use crate::seal::wal::{RecoveryLockError, TransactionId};
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn transaction(byte: u8) -> TransactionId {
    TransactionId([byte; 16])
}

fn temp_path(temp: &tempfile::TempDir) -> PathBuf {
    temp.path().canonicalize().unwrap()
}

fn store(temp: &tempfile::TempDir) -> SealWalStore {
    SealWalStore::open_or_create(&temp_path(temp).join("wal-store")).unwrap()
}

#[test]
fn creates_private_store_and_exact_wal_modes() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    let lease = store.try_lease().unwrap();

    let directory = std::fs::metadata(&root).unwrap();
    let wal = std::fs::metadata(root.join(WAL_FILE_NAME)).unwrap();
    assert_eq!(directory.permissions().mode() & 0o7777, 0o700);
    assert_eq!(wal.permissions().mode() & 0o7777, 0o600);
    assert!(wal.is_file());
    assert_eq!(wal.nlink(), 1);
    drop(lease);
}

#[test]
fn store_initialization_publishes_the_wal_before_any_lease() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    drop(SealWalStore::open_or_create(&root).unwrap());

    let wal = std::fs::metadata(root.join(WAL_FILE_NAME)).unwrap();
    assert!(wal.is_file());
    assert_eq!(wal.permissions().mode() & 0o7777, 0o600);
    assert_eq!(wal.len(), 0);
}

#[test]
fn existing_only_open_never_creates_a_missing_store() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");

    assert!(matches!(
        SealWalStore::open_existing(&root),
        Err(StoreError::MissingStore { path }) if path == root
    ));
    assert!(!root.exists());
}

#[test]
fn existing_store_without_wal_is_never_reinitialized() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(matches!(
        SealWalStore::open_or_create(&root),
        Err(StoreError::MissingWal { path }) if path == root.join(WAL_FILE_NAME)
    ));
    assert!(!root.join(WAL_FILE_NAME).exists());
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates out-of-protocol authority loss
fn deleted_wal_is_lost_authority_not_an_empty_store() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    drop(SealWalStore::open_or_create(&root).unwrap());
    rustix::fs::unlinkat(
        rustix::fs::CWD,
        root.join(WAL_FILE_NAME),
        rustix::fs::AtFlags::empty(),
    )
    .unwrap();

    assert!(matches!(
        SealWalStore::open_or_create(&root),
        Err(StoreError::MissingWal { .. })
    ));
}

#[test]
fn existing_directory_retries_uncertain_parent_durability() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let first_syncs = std::cell::Cell::new(0);
    let first = SealWalStore::open_or_create_with_sync(&root, |_| {
        let call = first_syncs.get();
        first_syncs.set(call + 1);
        if call == 4 {
            Err(io::Error::other("injected parent sync failure"))
        } else {
            Ok(())
        }
    });
    assert!(matches!(first, Err(StoreError::Io { .. })));
    assert!(root.is_dir());

    let retry_syncs = std::cell::Cell::new(0);
    let store = SealWalStore::open_or_create_with_sync(&root, |_| {
        retry_syncs.set(retry_syncs.get() + 1);
        Ok(())
    })
    .unwrap();
    assert_eq!(retry_syncs.get(), 3);
    drop(store.try_lease().unwrap());
}

#[test]
fn every_store_initialization_sync_failure_reopens_without_empty_wal_recreation() {
    let temp = crate::secure_test_tempdir().unwrap();
    for failed_sync in 0..5 {
        let root = temp_path(&temp).join(format!("wal-store-{failed_sync}"));
        let calls = std::cell::Cell::new(0);
        let first = SealWalStore::open_or_create_with_sync(&root, |_| {
            let call = calls.get();
            calls.set(call + 1);
            if call == failed_sync {
                Err(io::Error::other("injected initialization sync failure"))
            } else {
                Ok(())
            }
        });
        assert!(matches!(first, Err(StoreError::Io { .. })));
        if failed_sync < 2 {
            assert!(!root.exists());
            assert!(unpublished_initializer_exists(&root));
        } else {
            assert!(root.join(WAL_FILE_NAME).is_file());
        }

        let retry = SealWalStore::open_or_create_with_sync(&root, |_| Ok(())).unwrap();
        drop(retry.try_lease().unwrap());
    }
}

#[test]
fn final_store_name_is_published_only_after_wal_and_directory_sync() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let observations = std::cell::RefCell::new(Vec::new());
    let store = SealWalStore::open_or_create_with_sync(&root, |_| {
        observations.borrow_mut().push(root.exists());
        Ok(())
    })
    .unwrap();
    assert_eq!(&*observations.borrow(), &[false, false, true, true, true]);
    drop(store.try_lease().unwrap());
}

#[test]
fn abandoned_unpublished_initializers_never_become_missing_wal_authority() {
    let temp = crate::secure_test_tempdir().unwrap();
    let parent = temp_path(&temp);
    let root = parent.join("wal-store");
    let abandoned_empty = parent.join(".degu-seal-store-initializing-old-empty");
    let abandoned_partial = parent.join(".degu-seal-store-initializing-old-partial");
    std::fs::create_dir(&abandoned_empty).unwrap();
    std::fs::create_dir(&abandoned_partial).unwrap();
    std::fs::write(abandoned_partial.join(WAL_FILE_NAME), b"").unwrap();

    let store = SealWalStore::open_or_create(&root).unwrap();
    assert!(root.join(WAL_FILE_NAME).is_file());
    assert!(abandoned_empty.is_dir());
    assert!(abandoned_partial.is_dir());
    drop(store.try_lease().unwrap());
}

#[test]
fn safe_owned_and_root_ancestor_chain_is_accepted() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("owned").join("wal-store");
    std::fs::create_dir(temp_path(&temp).join("owned")).unwrap();
    std::fs::set_permissions(
        temp_path(&temp).join("owned"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();

    drop(SealWalStore::open_or_create(&root).unwrap());
}

#[test]
fn rejects_nonsticky_foreign_writable_parent() {
    let temp = crate::secure_test_tempdir().unwrap();
    let shared = temp_path(&temp).join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();

    assert!(matches!(
        SealWalStore::open_or_create(&shared.join("wal-store")),
        Err(StoreError::UnsafeDirectory {
            reason: "non-sticky parent grants non-owner write and search",
            ..
        })
    ));
    assert!(!shared.join("wal-store").exists());
}

#[test]
fn rejects_relative_and_parent_traversal_store_paths() {
    assert!(matches!(
        SealWalStore::open_or_create(Path::new("relative/store")),
        Err(StoreError::InvalidPath(_))
    ));
    assert!(matches!(
        SealWalStore::open_or_create(Path::new("/tmp/../tmp/store")),
        Err(StoreError::InvalidPath("parent traversal is not allowed"))
    ));
}

#[test]
fn rejects_symlink_in_ancestor_chain() {
    let temp = crate::secure_test_tempdir().unwrap();
    let real = temp_path(&temp).join("real-parent");
    let alias = temp_path(&temp).join("alias-parent");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &alias).unwrap();

    assert!(matches!(
        SealWalStore::open_or_create(&alias.join("wal-store")),
        Err(StoreError::UnsafeDirectory {
            reason: "ancestor is not a no-follow directory",
            ..
        })
    ));
}

#[test]
fn rejects_store_binding_replaced_after_open() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let moved = temp_path(&temp).join("moved-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::UnsafeDirectory {
            reason: "opened directory is not the exact store entry",
            ..
        })
    ));
    assert!(moved.join(WAL_FILE_NAME).is_file());
    assert!(!root.join(WAL_FILE_NAME).exists());
}

#[test]
fn rejects_store_mode_drift_before_lease() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::UnsafeDirectory {
            reason: "directory mode is not exactly 0700",
            ..
        })
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn rejects_store_acl_drift_before_lease() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    let status = std::process::Command::new("chmod")
        .args(["+a", "everyone allow readattr"])
        .arg(&root)
        .status()
        .unwrap();
    assert!(status.success());

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::UnsafeDirectory {
            reason: super::DIRECTORY_ACL_PRESENT_REASON,
            ..
        })
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn rejects_wal_acl_drift_after_lockable_creation() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    drop(store.try_lease().unwrap());
    let wal = root.join(WAL_FILE_NAME);
    let status = std::process::Command::new("chmod")
        .args(["+a", "everyone allow readattr"])
        .arg(&wal)
        .status()
        .unwrap();
    assert!(status.success());

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::UnsafeWal {
            reason: "WAL ACL is present or could not be verified absent",
            ..
        })
    ));
}

#[test]
fn rejects_permissive_existing_directory() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(matches!(
        SealWalStore::open_or_create(&root),
        Err(StoreError::UnsafeDirectory {
            reason: "directory mode is not exactly 0700",
            ..
        })
    ));
}

#[test]
fn rejects_symlink_store_and_wal_without_following_them() {
    let temp = crate::secure_test_tempdir().unwrap();
    let real = temp_path(&temp).join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let linked_store = temp_path(&temp).join("linked-store");
    std::os::unix::fs::symlink(&real, &linked_store).unwrap();
    assert!(SealWalStore::open_or_create(&linked_store).is_err());

    let root = temp_path(&temp).join("wal-store");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let victim = temp_path(&temp).join("victim");
    std::fs::write(&victim, b"must remain unchanged").unwrap();
    std::os::unix::fs::symlink(&victim, root.join(WAL_FILE_NAME)).unwrap();

    assert!(SealWalStore::open_or_create(&root).is_err());
    assert_eq!(std::fs::read(victim).unwrap(), b"must remain unchanged");
}

#[test]
fn rejects_permissive_existing_wal() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store = store(&temp);
    drop(store.try_lease().unwrap());
    let wal = temp_path(&temp).join("wal-store").join(WAL_FILE_NAME);
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644)).unwrap();

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::UnsafeWal {
            reason: "WAL mode is not exactly 0600",
            ..
        })
    ));
}

#[test]
fn rejects_hardlinked_wal() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store = store(&temp);
    drop(store.try_lease().unwrap());
    let wal = temp_path(&temp).join("wal-store").join(WAL_FILE_NAME);
    std::fs::hard_link(&wal, temp_path(&temp).join("alias")).unwrap();

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::UnsafeWal {
            reason: "WAL link count is not exactly one",
            ..
        })
    ));
}

#[test]
fn directory_creation_lock_closes_the_pre_fsync_publication_window() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store = store(&temp);
    let directory = File::open(temp_path(&temp).join("wal-store")).unwrap();
    directory.try_lock().unwrap();

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::Lease(RecoveryLockError::Busy))
    ));
}

#[test]
fn lease_excludes_recovery_and_append_for_writer_lifetime() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store = store(&temp);
    let writer = store.try_lease().unwrap().into_new_wal().unwrap();

    assert!(matches!(
        store.try_lease(),
        Err(StoreError::Lease(RecoveryLockError::Busy))
    ));
    drop(writer);
    store.try_lease().unwrap();
}

#[test]
fn resume_requires_replay_from_the_same_session() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store = store(&temp);
    let error = match store.try_lease().unwrap().resume() {
        Ok(_) => panic!("resume without replay must fail"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        crate::seal::wal::AppendError::InvalidState(_)
    ));
    store.try_lease().unwrap();
}

#[test]
fn replay_repair_and_resume_are_bound_to_one_locked_descriptor() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store_a = store(&temp);
    let root_b = temp_path(&temp).join("other-store");
    let store_b = SealWalStore::open_or_create(&root_b).unwrap();

    let mut writer = store_a.try_lease().unwrap().into_new_wal().unwrap();
    writer.begin(transaction(1)).unwrap();
    drop(writer);
    drop(store_b.try_lease().unwrap().into_new_wal().unwrap());

    // Add a physically partial final header to A. Recovery must repair A only;
    // there is no API that accepts a second file descriptor.
    let wal_a = temp_path(&temp).join("wal-store").join(WAL_FILE_NAME);
    let mut raw = OpenOptions::new().append(true).open(&wal_a).unwrap();
    raw.write_all(b"DS").unwrap();
    raw.sync_all().unwrap();
    drop(raw);

    let mut lease = store_a.try_lease().unwrap();
    let replay = lease.replay_and_repair().unwrap();
    assert_eq!(replay.tail_repair.unwrap().truncated_bytes, 2);
    let mut writer = lease.resume().unwrap();
    writer
        .transition(transaction(1), TransactionState::ParentSealIntent)
        .unwrap();

    assert!(matches!(
        store_a.try_lease(),
        Err(StoreError::Lease(RecoveryLockError::Busy))
    ));
    drop(writer);

    let mut lease = store_a.try_lease().unwrap();
    let replay = lease.replay_and_repair().unwrap();
    assert_eq!(
        replay.transactions[&transaction(1)].state,
        TransactionState::ParentSealIntent
    );
    assert_eq!(
        std::fs::metadata(root_b.join(WAL_FILE_NAME)).unwrap().len(),
        0
    );
}

/// A store whose WAL holds `terminal` transactions that compaction may drop
/// and one mid-protocol transaction that it must keep.
fn fill_with_terminal_transactions(root: &Path, terminal: u8, seals: u64) -> u64 {
    use crate::authority::PersistentRecoveryEvidence;
    use crate::seal::wal::{PermissionIntent, SealWal};

    fn evidence(path: &str, mode: u32) -> PersistentRecoveryEvidence {
        PersistentRecoveryEvidence::new(
            PathBuf::from(format!(
                "registry/src/index.crates.io-1949cf8c6b5b557f/{path}"
            )),
            Some("local-fs".to_string()),
            11,
            22,
            Some(33),
            mode,
        )
        .unwrap()
    }

    let mut wal = SealWal::new(crate::MemoryWal::default()).unwrap();
    let seal = |wal: &mut SealWal<crate::MemoryWal>,
                transaction,
                mutation_id,
                path: &str,
                pre_mode,
                expected_mode,
                reverses| {
        wal.apply_permission_mutation(
            PermissionIntent {
                transaction,
                mutation_id,
                evidence: evidence(path, expected_mode),
                pre_mode,
                expected_mode,
                reverses_mutation_id: reverses,
            },
            || Ok(()),
        )
        .unwrap();
    };

    // The one transaction that must survive, left mid-protocol.
    let kept = transaction(200);
    wal.begin(kept).unwrap();
    wal.transition(kept, TransactionState::ParentSealIntent)
        .unwrap();
    for id in 1..=seals {
        seal(
            &mut wal,
            kept,
            id,
            &format!("kept-{id}"),
            0o770,
            0o500,
            None,
        );
    }
    for index in 0..terminal {
        let dropped = transaction(index);
        wal.begin(dropped).unwrap();
        wal.transition(dropped, TransactionState::ParentSealIntent)
            .unwrap();
        for id in 1..=seals {
            seal(
                &mut wal,
                dropped,
                id,
                &format!("gone-{index}-{id}"),
                0o770,
                0o500,
                None,
            );
        }
        // A terminal restore is refused unless every applied seal has an
        // applied inverse, so reaching Restored costs a second record each.
        wal.transition(dropped, TransactionState::RestoreIntent)
            .unwrap();
        for id in 1..=seals {
            seal(
                &mut wal,
                dropped,
                seals + id,
                &format!("gone-{index}-{id}"),
                0o500,
                0o770,
                Some(id),
            );
        }
        wal.transition(dropped, TransactionState::Restored).unwrap();
    }
    crate::overwrite_test_wal(root, &wal.into_inner().bytes)
}

/// The whole replace protocol on a real store: the file shrinks, the surviving
/// transaction replays to exactly what it did before, and the compacted WAL is
/// still appendable at its new length.
#[test]
fn compaction_reclaims_terminal_transactions_and_leaves_an_appendable_wal() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    // Two terminal transactions of 2,000 seals each, every seal with its undo
    // inverse: about four fifths of the file, which clears the byte floor and
    // the share rule together.
    let before = fill_with_terminal_transactions(&root, 2, 2_000);
    assert!(
        before / 5 * 4 > 1024 * 1024,
        "four fifths of the fixture must clear the 1 MiB floor, got {before} bytes"
    );

    let mut lease = store.try_lease().unwrap();
    let original = lease.replay_and_repair().unwrap().transactions.clone();
    assert_eq!(original.len(), 3);

    let Compaction::Done(compacted) = store.compact_terminal_transactions(&lease).unwrap() else {
        panic!("a fixture over both thresholds must compact");
    };
    drop(lease);

    let after = std::fs::metadata(root.join(WAL_FILE_NAME)).unwrap().len();
    assert!(
        after < before,
        "the WAL must shrink: {before} -> {after} bytes"
    );
    let replay = compacted.replay().expect("a compacted lease has replayed");
    assert_eq!(
        replay.transactions.keys().copied().collect::<Vec<_>>(),
        vec![transaction(200)],
        "only the mid-protocol transaction survives"
    );
    assert_eq!(
        replay.transactions[&transaction(200)],
        original[&transaction(200)],
        "a surviving transaction must replay to exactly what it did before"
    );
    assert_eq!(replay.committed_len, after);
    assert!(replay.tail_repair.is_none());

    // The new file is a WAL, not just bytes: it still accepts appends, and it
    // accepts them at the compacted length rather than the old one.
    let mut wal = compacted.resume().unwrap();
    wal.transition(transaction(200), TransactionState::ParentSealed)
        .unwrap();
    drop(wal);
    let grown = std::fs::metadata(root.join(WAL_FILE_NAME)).unwrap().len();
    assert!(grown > after && grown < before);

    // And the compacted state is what a fresh lease sees.
    let mut reopened = store.try_lease().unwrap();
    let replayed = reopened.replay_and_repair().unwrap();
    assert_eq!(
        replayed.transactions[&transaction(200)].state,
        TransactionState::ParentSealed
    );
    assert_eq!(replayed.transactions.len(), 1);
    assert!(!root.join(".seal.wal.compacting").exists());
}

/// Below the thresholds the live WAL is left exactly as it was, byte for byte.
#[test]
fn compaction_leaves_a_small_wal_untouched() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    fill_with_terminal_transactions(&root, 1, 2);
    let before = std::fs::read(root.join(WAL_FILE_NAME)).unwrap();
    let inode = std::fs::metadata(root.join(WAL_FILE_NAME)).unwrap().ino();

    let mut lease = store.try_lease().unwrap();
    lease.replay_and_repair().unwrap();
    assert!(
        matches!(
            store.compact_terminal_transactions(&lease).unwrap(),
            Compaction::NotAttempted
        ),
        "a tiny reclaim must not pay for a rewrite"
    );
    drop(lease);

    assert_eq!(std::fs::read(root.join(WAL_FILE_NAME)).unwrap(), before);
    assert_eq!(
        std::fs::metadata(root.join(WAL_FILE_NAME)).unwrap().ino(),
        inode,
        "a skipped compaction must not replace the entry"
    );
}

/// A leftover entry from an interrupted compaction is replaced, not trusted:
/// it is never renamed into place without being written and verified first.
#[test]
fn compaction_replaces_a_leftover_entry_from_an_interrupted_run() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    fill_with_terminal_transactions(&root, 2, 2_000);
    // Whatever an interrupted run left behind, including bytes that would
    // replay to something else entirely.
    std::fs::write(root.join(".seal.wal.compacting"), b"leftover from a crash").unwrap();
    std::fs::set_permissions(
        root.join(".seal.wal.compacting"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let mut lease = store.try_lease().unwrap();
    lease.replay_and_repair().unwrap();
    let Compaction::Done(compacted) = store.compact_terminal_transactions(&lease).unwrap() else {
        panic!("a leftover entry must not prevent compaction");
    };
    drop(lease);

    assert_eq!(
        compacted
            .replay()
            .unwrap()
            .transactions
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![transaction(200)]
    );
    assert!(!root.join(".seal.wal.compacting").exists());
}

/// Compaction is best-effort: without the store directory lock it cannot
/// replace the entry safely, so it declines rather than proceeding.
#[test]
fn compaction_declines_without_the_store_directory_lock() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    fill_with_terminal_transactions(&root, 2, 2_000);
    let before = std::fs::read(root.join(WAL_FILE_NAME)).unwrap();

    let mut lease = store.try_lease().unwrap();
    lease.replay_and_repair().unwrap();
    // Another participant holds the directory lock the replace protocol needs.
    let directory = File::open(&root).unwrap();
    let held = crate::seal::wal::ExclusiveFileLock::try_acquire(directory).unwrap();

    assert!(
        matches!(
            store.compact_terminal_transactions(&lease).unwrap(),
            Compaction::NotAttempted
        ),
        "compaction must decline rather than replace the entry unprotected"
    );
    drop(held);
    drop(lease);
    assert_eq!(std::fs::read(root.join(WAL_FILE_NAME)).unwrap(), before);
}

/// A leftover the store's own checks reject is not forced out of the way:
/// compaction declines instead, leaving a correct WAL behind.
#[test]
fn compaction_declines_when_a_leftover_entry_cannot_be_validated() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    fill_with_terminal_transactions(&root, 2, 2_000);
    let before = std::fs::read(root.join(WAL_FILE_NAME)).unwrap();
    // A directory at the compaction name cannot be opened as a WAL, so it can
    // neither be written nor removed through the validated deletion seam.
    std::fs::create_dir(root.join(".seal.wal.compacting")).unwrap();

    let mut lease = store.try_lease().unwrap();
    lease.replay_and_repair().unwrap();
    assert!(
        matches!(
            store.compact_terminal_transactions(&lease).unwrap(),
            Compaction::Abandoned(_)
        ),
        "an unusable compaction entry is reported as abandoned, not forced"
    );
    drop(lease);
    assert_eq!(std::fs::read(root.join(WAL_FILE_NAME)).unwrap(), before);
    assert!(root.join(".seal.wal.compacting").is_dir());
}

/// The compaction entry is verified before it replaces anything, so a rewrite
/// that would not replay correctly leaves the live WAL exactly as it was --
/// and is reported as a skip, not an error. A failure here is a failure of an
/// optimisation over an untouched WAL, and the disk being full is the
/// condition compaction runs in, so turning it into an error would take the
/// store away exactly when it is needed. Both halves of the check get their
/// own damage, because a wrong transaction set and a trailing partial frame
/// are caught by different clauses.
#[test]
fn compaction_refuses_an_entry_that_would_not_replay_correctly() {
    for damage in [CompactionDamage::Empty, CompactionDamage::TruncateOneByte] {
        let temp = crate::secure_test_tempdir().unwrap();
        let root = temp_path(&temp).join("wal-store");
        let store = SealWalStore::open_or_create(&root).unwrap();
        fill_with_terminal_transactions(&root, 2, 2_000);
        let before = std::fs::read(root.join(WAL_FILE_NAME)).unwrap();

        let mut lease = store.try_lease().unwrap();
        lease.replay_and_repair().unwrap();
        DAMAGE_COMPACTION.set(Some(damage));
        let outcome = store.compact_terminal_transactions(&lease);
        DAMAGE_COMPACTION.set(None);
        assert!(
            matches!(outcome, Ok(Compaction::Abandoned(_))),
            "a damaged entry is an abandoned rewrite carrying its reason, not a failed lease"
        );
        drop(lease);

        assert_eq!(
            std::fs::read(root.join(WAL_FILE_NAME)).unwrap(),
            before,
            "the live WAL must be untouched"
        );
        assert!(
            !root.join(".seal.wal.compacting").exists(),
            "the rejected entry must be abandoned"
        );
        // And the store is still usable afterwards.
        let mut reopened = store.try_lease().unwrap();
        assert_eq!(
            reopened.replay_and_repair().unwrap().transactions.len(),
            3,
            "a refused compaction changes nothing"
        );
    }
}

/// The decision is answered from the replay the lease already has, not from a
/// fresh read of the WAL. Reading and parsing it again to answer "is this
/// worth a rewrite?" measured at about the cost of the open itself, and on a
/// store merely holding a few dead frames the answer is no every time.
///
/// Observed by making the two sources disagree: the lease replays a WAL with
/// a sliver of reclaimable space, and the file is then replaced with one that
/// is mostly reclaimable. A decision that re-read the file would compact; one
/// that uses the replay declines. Production cannot diverge like this -- the
/// lease is exclusive -- so the divergence is the instrument, not a case.
#[test]
fn compaction_decides_without_reading_the_wal_again() {
    let temp = crate::secure_test_tempdir().unwrap();
    let root = temp_path(&temp).join("wal-store");
    let store = SealWalStore::open_or_create(&root).unwrap();
    fill_with_terminal_transactions(&root, 1, 2);

    let mut lease = store.try_lease().unwrap();
    let replayed = lease.replay_and_repair().unwrap();
    assert!(
        replayed.committed_len < 1024 * 1024,
        "the replayed WAL must be far below the reclaim floor"
    );

    // Everything the lease would see on a second read says "compact me", and
    // says it about the one transaction the stale replay already calls
    // terminal, so a re-read would clear both the floor and the share rule on
    // that transaction alone.
    let swapped = fill_with_terminal_transactions(&root, 1, 4_000);
    assert!(
        swapped / 3 * 2 > 1024 * 1024,
        "a re-read must comfortably clear the floor, got {swapped} bytes"
    );
    let on_disk = std::fs::read(root.join(WAL_FILE_NAME)).unwrap();

    assert!(
        matches!(
            store.compact_terminal_transactions(&lease).unwrap(),
            Compaction::NotAttempted
        ),
        "the decision must come from the replay, not from the file"
    );
    drop(lease);
    assert_eq!(
        std::fs::read(root.join(WAL_FILE_NAME)).unwrap(),
        on_disk,
        "nothing was rewritten"
    );
}

/// A busy directory lock and a broken one are different answers. Another
/// participant holding it is the ordinary case; failing to even ask is
/// something the caller should be able to say.
#[test]
fn a_broken_directory_lock_is_reported_and_a_busy_one_is_not() {
    assert!(matches!(
        compaction_without_the_directory_lock(StoreError::Lease(RecoveryLockError::Busy)),
        Compaction::NotAttempted
    ));
    assert!(matches!(
        compaction_without_the_directory_lock(StoreError::Lease(RecoveryLockError::Io(
            io::Error::from_raw_os_error(5)
        ))),
        Compaction::Abandoned(_)
    ));
    assert!(matches!(
        compaction_without_the_directory_lock(StoreError::UnsafeDirectory {
            path: PathBuf::from("store"),
            reason: "store backend or device changed",
        }),
        Compaction::Abandoned(_)
    ));
}

/// Taking the lease syncs the WAL, so frames a process wrote and died before
/// syncing, as it may inside a deferral scope, are durable before the next
/// process replays them. A replay with no tail to repair adds no sync.
#[test]
fn lease_syncs_once() {
    let temp = crate::secure_test_tempdir().unwrap();
    let store = store(&temp);
    let syncs = || crate::seal::wal::SESSION_SYNCS.with(std::cell::Cell::get);
    let before = syncs();
    let mut lease = store.try_lease().unwrap();
    assert_eq!(syncs(), before + 1);
    let replay = lease.replay_and_repair().unwrap();
    assert!(replay.tail_repair.is_none());
    assert_eq!(syncs(), before + 1);
}

// A read that lands inside a session's append or compaction is asked again.
#[test]
fn settled_read_retries() {
    let mut reads = 0;
    let answer = read_settled(|| {
        reads += 1;
        if reads < 2 {
            Err(crate::seal::wal::WalRoomError::Io(std::io::Error::other(
                "caught part way through",
            )))
        } else {
            Ok(7)
        }
    });
    assert_eq!(answer.unwrap(), 7);
    assert_eq!(reads, 2);
}

// A failure that survives the moment is the WAL's own, and it is reported.
#[test]
fn settled_read_gives_up() {
    let mut reads = 0;
    let answer = read_settled::<()>(|| {
        reads += 1;
        Err(crate::seal::wal::WalRoomError::Io(std::io::Error::other(
            "still broken",
        )))
    });
    assert!(answer.is_err());
    assert_eq!(reads, UNLEASED_READ_ATTEMPTS);
}

#[test]
fn backend_refusal_is_definite() {
    use crate::backend::{CertificationError, CertifiedLocalBackend};
    let path = Path::new("/");
    assert!(!backend_refused(Ok(CertifiedLocalBackend::Ext4), path).unwrap());
    assert!(backend_refused(Err(CertificationError::UnsupportedFilesystem), path).unwrap());
    assert!(backend_refused(Err(CertificationError::UnsupportedPlatform), path).unwrap());
    // Could not tell is not "unsupported": it must not open the path-based route.
    assert!(backend_refused(Err(CertificationError::MountInfoMissing), path).is_err());
}

// A chain that runs out names nothing below the part that exists. The tail of this
// path does not exist, so the walk has only the real directories above it to ask.
#[test]
fn chain_stops_at_missing() {
    let dir = tempfile::tempdir().unwrap();
    let above = chain_leaves_certified(dir.path()).unwrap();
    let below = chain_leaves_certified(&dir.path().join("absent/deeper")).unwrap();
    assert_eq!(above, below);
}
