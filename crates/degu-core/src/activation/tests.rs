use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    anchor: ActivationAnchorLocator,
    store: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with_provisioned_anchor(true)
    }

    fn without_anchor() -> Self {
        Self::with_provisioned_anchor(false)
    }

    fn with_provisioned_anchor(provision: bool) -> Self {
        let temp = crate::secure_test_tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let anchor_path = home.join("system-anchor");
        if provision {
            std::fs::create_dir(&anchor_path).unwrap();
            std::fs::set_permissions(&anchor_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let state = home.join("state/degu");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(home.join("state"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = state.join("sealed-staging");
        Self {
            _temp: temp,
            home,
            anchor: ActivationAnchorLocator {
                path: anchor_path,
                kind: AnchorKind::Test,
            },
            store,
        }
    }

    fn authority(&self) -> PathBuf {
        self.anchor.as_path().to_path_buf()
    }
}

#[test]
fn record_empty_anchor_support_probe_does_not_create_a_store() {
    let fixture = Fixture::new();
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::NeverActivated
    );
    assert!(fixture.authority().is_dir());
    assert!(!fixture.store.exists());
}

#[test]
fn missing_anchor_blocks_without_creating_anchor_or_store() {
    let fixture = Fixture::without_anchor();
    assert!(matches!(
        discover_store_activation(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::AnchorNotProvisioned { path })
            if path == fixture.authority()
    ));
    assert!(!fixture.authority().exists());
    assert!(!fixture.store.exists());
    assert!(matches!(
        activate_or_resume_store(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::AnchorNotProvisioned { .. })
    ));
    assert!(!fixture.authority().exists());
    assert!(!fixture.store.exists());
}

#[test]
fn record_empty_anchor_reaches_injected_unsupported_lease_without_state_creation() {
    for reason in [
        CertificationError::UnsupportedPlatform,
        CertificationError::UnsupportedFilesystem,
    ] {
        let fixture = Fixture::new();
        let mut probes = 0;
        let outcome =
            activate_store_for_mutation_with_probe(&fixture.anchor, &fixture.store, |_| {
                probes += 1;
                Err(StoreActivationError::Backend(reason.clone()))
            })
            .unwrap();
        assert!(matches!(
            outcome,
            MutationStoreActivation::UnsupportedNeverActivated(_)
        ));
        assert_eq!(probes, 1);
        assert!(fixture.authority().is_dir());
        assert!(!fixture.store.exists());
    }
}

#[test]
fn production_adapter_activates_then_follows_the_recorded_store_across_xdg_drift() {
    let fixture = Fixture::new();
    let activated = activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap();
    let MutationStoreActivation::Activated(activated) = activated else {
        panic!("supported first use did not converge to Activated")
    };
    assert_eq!(activated.locator(), fixture.store);
    let (engine, report) = activated
        .open_staging()
        .expect("activated store must open its exact authority-bound WAL engine");
    assert!(report.is_empty());
    assert!(matches!(
        activate_store_for_mutation(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::Io { .. })
    ));
    drop(engine);

    let changed = fixture.home.join("state/degu/changed-store");
    let activated = activate_store_for_mutation(&fixture.anchor, &changed).unwrap();
    let MutationStoreActivation::Activated(activated) = activated else {
        panic!("activated discovery did not return the recorded store")
    };
    assert_eq!(activated.locator(), fixture.store);
    assert!(!changed.exists());
}

#[test]
fn unsupported_legacy_lease_holds_the_anchor_lock_until_session_end() {
    let fixture = Fixture::new();
    let lease = activate_store_for_mutation_with_probe(&fixture.anchor, &fixture.store, |_| {
        Err(StoreActivationError::Backend(
            CertificationError::UnsupportedFilesystem,
        ))
    })
    .unwrap();
    assert!(matches!(
        lease,
        MutationStoreActivation::UnsupportedNeverActivated(_)
    ));
    assert!(!fixture.store.exists());
    assert!(matches!(
        open_activation_anchor(&fixture.anchor),
        Err(StoreActivationError::Io { .. })
    ));
    drop(lease);
    assert!(open_activation_anchor(&fixture.anchor).is_ok());
    assert!(
        std::fs::read_dir(fixture.authority())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates out-of-protocol whole-store loss
fn production_adapter_never_recreates_lost_or_corrupt_store() {
    let fixture = Fixture::new();
    drop(activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap());
    std::fs::remove_dir_all(&fixture.store).unwrap();
    assert!(matches!(
        activate_store_for_mutation(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::NotResumable)
    ));
    assert!(!fixture.store.exists());
}

#[test]
fn discovery_follows_activation_records_without_a_desired_store_probe() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let state =
        discover_store_activation(&fixture.anchor, Path::new("/ignored/desired/store")).unwrap();
    assert_eq!(state.kind(), StoreActivationKind::Activated);
}

#[test]
fn platform_anchor_is_derived_only_from_platform_and_euid() {
    let anchor = ActivationAnchorLocator::for_current_euid().unwrap();
    let expected = Path::new(if cfg!(target_os = "linux") {
        "/var/lib/degu/store-activation"
    } else {
        "/private/var/db/degu/store-activation"
    })
    .join(rustix::process::geteuid().as_raw().to_string());
    assert_eq!(anchor.as_path(), expected);
}

#[test]
fn a_home_relative_authority_trap_is_ignored() {
    let fixture = Fixture::new();
    let trap = fixture.home.join(".degu-store-authority");
    std::fs::create_dir(&trap).unwrap();
    std::fs::set_permissions(&trap, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::NeverActivated
    );
    assert!(!fixture.store.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn real_tmpfs_desired_store_is_explicitly_unsupported_when_available() {
    let fixture = Fixture::new();
    let Ok(temp) = tempfile::Builder::new()
        .prefix("degu-activation-unsupported-")
        .tempdir_in("/dev/shm")
    else {
        return;
    };
    let parent = temp.path().canonicalize().unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = parent.join("sealed-staging");

    assert!(matches!(
        activate_store_for_mutation(&fixture.anchor, &store).unwrap(),
        MutationStoreActivation::UnsupportedNeverActivated(_)
    ));
    assert!(fixture.authority().is_dir());
    assert!(!store.exists());
    assert!(matches!(
        activate_or_resume_store(&fixture.anchor, &store),
        Err(StoreActivationError::Backend(
            CertificationError::UnsupportedFilesystem | CertificationError::UnsupportedPlatform
        ))
    ));
    assert!(!store.exists());
}

#[test]
fn v1_record_codecs_round_trip_without_a_policy_format_change() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let prepare_bytes = std::fs::read(fixture.authority().join(PREPARING_RECORD_NAME)).unwrap();
    let active_bytes = std::fs::read(fixture.authority().join(ACTIVE_RECORD_NAME)).unwrap();
    assert!(prepare_bytes.starts_with(MAGIC_PREPARE));
    assert!(active_bytes.starts_with(MAGIC_ACTIVE));
    assert_eq!(
        encode_prepare(&decode_prepare(&prepare_bytes).unwrap()).unwrap(),
        prepare_bytes
    );
    assert_eq!(
        encode_active(&decode_active(&active_bytes).unwrap()).unwrap(),
        active_bytes
    );
}

#[test]
fn activation_publishes_private_bidirectional_records() {
    let fixture = Fixture::new();
    let activated = activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap();
    assert_eq!(activated.locator(), fixture.store);
    drop(activated);

    let authority = fixture.authority();
    let prepare = authority.join(PREPARING_RECORD_NAME);
    let active = authority.join(ACTIVE_RECORD_NAME);
    let binding = fixture.store.join(STORE_BINDING_NAME);
    assert_eq!(
        std::fs::metadata(&authority).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    for record in [&prepare, &active, &binding] {
        let metadata = std::fs::metadata(record).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }
    assert_eq!(
        std::fs::read(&active).unwrap(),
        std::fs::read(binding).unwrap()
    );
    assert_ne!(
        std::fs::read(&active).unwrap(),
        std::fs::read(&prepare).unwrap()
    );
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Activated
    );
}

#[test]
fn durable_prepare_is_distinct_and_resume_ignores_changed_xdg() {
    let fixture = Fixture::new();
    // Anchor/parent validation is 0/1 and the authority claim publication is
    // 2/3; prepare becomes visible at its publication sync boundary 5.
    inject_sync_failure(Some(5));
    assert!(matches!(
        activate_or_resume_store(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::SyncUncertain("preparing record"))
    ));
    inject_sync_failure(None);
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Preparing
    );

    let changed = fixture.home.join("state/degu/changed-store");
    let activated = activate_or_resume_store(&fixture.anchor, &changed).unwrap();
    assert_eq!(activated.locator(), fixture.store);
    assert!(fixture.store.is_dir());
    assert!(!changed.exists());
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates loss after durable prepare publication
fn store_loss_while_preparing_is_lost_not_recreated() {
    let fixture = Fixture::new();
    inject_sync_failure(Some(5));
    assert!(activate_or_resume_store(&fixture.anchor, &fixture.store).is_err());
    inject_sync_failure(None);
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Preparing
    );
    std::fs::remove_dir_all(&fixture.store).unwrap();

    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Lost
    );
    assert!(matches!(
        activate_or_resume_store(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::NotResumable)
    ));
    assert!(!fixture.store.exists());
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates out-of-protocol whole-store loss
fn whole_store_loss_is_never_reinitialized() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::remove_dir_all(&fixture.store).unwrap();

    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Lost
    );
    assert!(!fixture.store.exists());
    assert!(matches!(
        activate_or_resume_store(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::NotResumable)
    ));
    assert!(!fixture.store.exists());
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates loss of the locator ancestor
fn missing_store_ancestor_is_structured_lost() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::remove_dir_all(fixture.home.join("state/degu")).unwrap();
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Lost
    );
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates loss plus environment drift
fn xdg_drift_cannot_rediscover_a_new_empty_store() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::remove_dir_all(&fixture.store).unwrap();
    let changed = fixture.home.join("state/degu/new-xdg-store");
    drop(SealWalStore::open_or_create(&changed).unwrap());

    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Lost
    );
    assert!(changed.join(crate::seal::store::WAL_FILE_NAME).is_file());
}

#[test]
fn exact_store_replacement_is_corrupt_or_replaced() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let old = fixture.home.join("state/degu/old-store");
    std::fs::rename(&fixture.store, &old).unwrap();
    drop(SealWalStore::open_or_create(&fixture.store).unwrap());

    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

#[test]
fn missing_or_changed_reciprocal_binding_is_corrupt() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::write(fixture.store.join(STORE_BINDING_NAME), b"wrong").unwrap();
    std::fs::set_permissions(
        fixture.store.join(STORE_BINDING_NAME),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

#[test]
fn active_record_symlink_is_never_followed() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let active = fixture.authority().join(ACTIVE_RECORD_NAME);
    let saved = fixture.authority().join("saved-active");
    std::fs::rename(&active, &saved).unwrap();
    std::os::unix::fs::symlink(&saved, &active).unwrap();

    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

#[test]
fn foreign_writable_parent_and_unsafe_anchor_mode_fail_closed() {
    let fixture = Fixture::new();
    std::fs::set_permissions(&fixture.home, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(
        discover_store_activation(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::UnsafeAnchor(_))
    ));

    std::fs::set_permissions(&fixture.home, std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::set_permissions(fixture.authority(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        discover_store_activation(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::UnsafeAnchor(_))
    ));
}

#[test]
fn anchor_symlink_and_regular_file_are_unsafe_and_never_followed() {
    for regular_file in [false, true] {
        let fixture = Fixture::without_anchor();
        if regular_file {
            std::fs::write(fixture.anchor.as_path(), b"not an anchor").unwrap();
        } else {
            let target = fixture.home.join("anchor-target");
            std::fs::create_dir(&target).unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::os::unix::fs::symlink(&target, fixture.anchor.as_path()).unwrap();
        }
        assert!(matches!(
            discover_store_activation(&fixture.anchor, &fixture.store),
            Err(StoreActivationError::UnsafeAnchor(_))
        ));
        assert!(!fixture.store.exists());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn authority_acl_drift_fails_closed() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let status = std::process::Command::new("chmod")
        .args(["+a", "everyone allow readattr"])
        .arg(fixture.authority())
        .status()
        .unwrap();
    assert!(status.success());

    assert!(discover_store_activation(&fixture.anchor, &fixture.store).is_err());
}

#[test]
fn anchor_is_fsynced_on_every_open_and_retry() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());

    // Anchor validation is the first activation-owned sync. A failed attempt
    // must not let retry skip that same boundary.
    inject_sync_failure(Some(0));
    assert!(matches!(
        discover_store_activation(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::SyncUncertain(
            "activation anchor directory after validation"
        ))
    ));
    inject_sync_failure(Some(0));
    assert!(discover_store_activation(&fixture.anchor, &fixture.store).is_err());
    inject_sync_failure(None);
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Activated
    );
}

#[test]
fn every_activation_sync_boundary_fail_before_and_after_converges() {
    let baseline = Fixture::new();
    inject_sync_failure(None);
    drop(activate_or_resume_store(&baseline.anchor, &baseline.store).unwrap());
    let boundaries = SYNC_COUNT.with(std::cell::Cell::get);
    assert!(
        boundaries >= 8,
        "unexpectedly weak sync protocol: {boundaries}"
    );

    for after in [false, true] {
        for boundary in 0..boundaries {
            let fixture = Fixture::new();
            if after {
                inject_sync_failure_after(boundary);
            } else {
                inject_sync_failure(Some(boundary));
            }
            let first = activate_or_resume_store(&fixture.anchor, &fixture.store);
            assert!(
                first.is_err(),
                "boundary {boundary}, after={after} did not inject"
            );
            inject_sync_failure(None);
            let state = discover_store_activation(&fixture.anchor, &fixture.store).unwrap();
            assert_ne!(state.kind(), StoreActivationKind::Lost);
            assert_ne!(state.kind(), StoreActivationKind::CorruptOrReplaced);
            drop(state);
            let activated = activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap();
            assert_eq!(activated.locator(), fixture.store);
            drop(activated);
            assert_eq!(
                discover_store_activation(&fixture.anchor, &fixture.store)
                    .unwrap()
                    .kind(),
                StoreActivationKind::Activated,
                "boundary {boundary}, after={after} did not converge"
            );
        }
    }
    inject_sync_failure(None);
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates loss of one redundant record
fn missing_active_recovers_from_permanent_prepare_without_xdg_recreation() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::remove_file(fixture.authority().join(ACTIVE_RECORD_NAME)).unwrap();

    let changed = fixture.home.join("state/degu/changed-after-active-loss");
    assert_eq!(
        discover_store_activation(&fixture.anchor, &changed)
            .unwrap()
            .kind(),
        StoreActivationKind::Preparing
    );
    let recovered = activate_or_resume_store(&fixture.anchor, &changed).unwrap();
    assert_eq!(recovered.locator(), fixture.store);
    assert!(!changed.exists());
    assert!(fixture.authority().join(PREPARING_RECORD_NAME).is_file());
    assert!(fixture.authority().join(ACTIVE_RECORD_NAME).is_file());
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates out-of-protocol record tampering
fn authority_record_hardlink_mode_and_directory_tampering_are_corrupt() {
    for tamper in 0..3 {
        let fixture = Fixture::new();
        drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
        let active = fixture.authority().join(ACTIVE_RECORD_NAME);
        match tamper {
            0 => {
                std::fs::hard_link(&active, fixture.authority().join("active-hardlink")).unwrap();
            }
            1 => {
                std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o640)).unwrap();
            }
            2 => {
                std::fs::remove_file(&active).unwrap();
                std::fs::create_dir(&active).unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(
            discover_store_activation(&fixture.anchor, &fixture.store)
                .unwrap()
                .kind(),
            StoreActivationKind::CorruptOrReplaced,
            "tamper case {tamper}"
        );
    }
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates out-of-protocol record loss
fn missing_reciprocal_record_is_corrupt() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::remove_file(fixture.store.join(STORE_BINDING_NAME)).unwrap();
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates out-of-protocol record loss
fn missing_permanent_prepare_is_corrupt_not_activated() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    std::fs::remove_file(fixture.authority().join(PREPARING_RECORD_NAME)).unwrap();
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

#[test]
fn record_fstat_and_statat_io_are_errors_not_corruption() {
    for step in [RecordValidationStep::Fstat, RecordValidationStep::Statat] {
        let fixture = Fixture::new();
        drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
        set_record_validation_failure(Some(step));
        let result = discover_store_activation(&fixture.anchor, &fixture.store);
        set_record_validation_failure(None);
        assert!(matches!(
            result,
            Err(StoreActivationError::Io { source, .. })
                if source.raw_os_error() == Some(libc::EIO)
        ));
    }
}

#[test]
fn record_acl_probe_unknown_is_inspection_error_not_corruption() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    set_record_acl_unknown(true);
    let result = discover_store_activation(&fixture.anchor, &fixture.store);
    set_record_acl_unknown(false);
    assert!(matches!(
        result,
        Err(StoreActivationError::RecordInspection {
            reason: CertificationError::AclProbeUnknown,
            ..
        })
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn real_record_acl_tamper_is_corrupt() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let status = std::process::Command::new("chmod")
        .args(["+a", "everyone allow readattr"])
        .arg(fixture.authority().join(ACTIVE_RECORD_NAME))
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

#[test]
fn busy_store_parent_is_returned_as_error_not_corrupt_state() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let parent = std::fs::File::open(fixture.store.parent().unwrap()).unwrap();
    parent.try_lock().unwrap();
    assert!(matches!(
        discover_store_activation(&fixture.anchor, &fixture.store),
        Err(StoreActivationError::Store(StoreError::Lease(
            crate::seal::wal::RecoveryLockError::Busy
        )))
    ));
    drop(parent);
}

#[test]
fn authority_guard_drop_unlocks_an_inherited_open_file_description() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let held = open_activation_anchor(&fixture.anchor).unwrap();
    let inherited = held._lock.as_ref().unwrap().as_file().try_clone().unwrap();

    drop(held);
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Activated
    );

    drop(inherited);
}

#[test]
fn concurrent_authority_user_is_a_blocking_error_not_a_state() {
    let fixture = Fixture::new();
    drop(activate_or_resume_store(&fixture.anchor, &fixture.store).unwrap());
    let held = open_activation_anchor(&fixture.anchor).unwrap();
    let anchor = fixture.anchor.clone();
    let store = fixture.store.clone();
    let result = std::thread::spawn(move || discover_store_activation(&anchor, &store))
        .join()
        .unwrap();
    assert!(matches!(result, Err(StoreActivationError::Io { .. })));
    drop(held);
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Activated
    );
}

struct SelectorFixture {
    _temp: tempfile::TempDir,
    system: ActivationAnchorLocator,
    self_managed: ActivationAnchorLocator,
    store: PathBuf,
}

impl SelectorFixture {
    fn new(system: bool, self_managed: bool) -> Self {
        let temp = crate::secure_test_tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let locator = |name: &str| ActivationAnchorLocator {
            path: root.join(name),
            // Both test candidates live below an EUID-owned temporary parent.
            // The selector still labels the first candidate administrator-
            // hardened and the second self-managed.
            kind: AnchorKind::Test,
        };
        let system_locator = locator("system");
        let self_locator = locator("self");
        for candidate in [
            system.then_some(&system_locator),
            self_managed.then_some(&self_locator),
        ]
        .into_iter()
        .flatten()
        {
            std::fs::create_dir(candidate.as_path()).unwrap();
            std::fs::set_permissions(candidate.as_path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let state = root.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            _temp: temp,
            system: system_locator,
            self_managed: self_locator,
            store: state.join("sealed-staging"),
        }
    }

    fn select(&self) -> Result<AuthoritySelection, StoreActivationError> {
        select_authority_pair(self.system.clone(), self.self_managed.clone())
    }
}

#[test]
fn selector_truth_table_never_falls_back_from_activation_evidence() {
    use StoreActivationKind::{Activated, CorruptOrReplaced, Lost, NeverActivated, Preparing};
    let cases = [
        (Some(NeverActivated), None, Ok(AuthorityChoice::System)),
        (None, Some(NeverActivated), Ok(AuthorityChoice::SelfManaged)),
        (
            Some(NeverActivated),
            Some(NeverActivated),
            Ok(AuthorityChoice::System),
        ),
        (
            Some(Activated),
            Some(NeverActivated),
            Ok(AuthorityChoice::System),
        ),
        (
            Some(NeverActivated),
            Some(Preparing),
            Ok(AuthorityChoice::SelfManaged),
        ),
        (Some(Preparing), Some(Activated), Err(())),
        (
            Some(Lost),
            Some(NeverActivated),
            Ok(AuthorityChoice::System),
        ),
        (
            Some(NeverActivated),
            Some(CorruptOrReplaced),
            Ok(AuthorityChoice::SelfManaged),
        ),
        (Some(CorruptOrReplaced), Some(Lost), Err(())),
    ];
    for (system, self_managed, expected) in cases {
        assert_eq!(choose_authority(system, self_managed), expected);
    }
}

#[test]
fn selector_handles_missing_and_record_empty_candidates_without_creating_state() {
    let neither = SelectorFixture::new(false, false);
    assert!(matches!(
        neither.select(),
        Err(StoreActivationError::NoAuthority { system, self_managed })
            if system == neither.system.path && self_managed == neither.self_managed.path
    ));
    assert!(!neither.store.exists());

    let system_only = SelectorFixture::new(true, false);
    let selected = system_only.select().unwrap();
    assert_eq!(
        selected.mode,
        ActivationAuthorityMode::AdministratorHardened
    );
    assert_eq!(selected.selected.authority.path, system_only.system.path);
    assert_eq!(
        selected.selected.state.kind(),
        StoreActivationKind::NeverActivated
    );
    drop(selected);

    let self_only = SelectorFixture::new(false, true);
    let selected = self_only.select().unwrap();
    assert_eq!(selected.mode, ActivationAuthorityMode::SelfManaged);
    assert_eq!(
        selected.selected.authority.path,
        self_only.self_managed.path
    );
    drop(selected);

    let both = SelectorFixture::new(true, true);
    let selected = both.select().unwrap();
    assert_eq!(
        selected.mode,
        ActivationAuthorityMode::AdministratorHardened
    );
    assert_eq!(selected.selected.authority.path, both.system.path);
    assert!(selected.peer.is_some());
    drop(selected);
    assert!(!both.store.exists());
}

#[test]
fn existing_evidence_wins_over_an_empty_peer_and_two_evidence_roots_block() {
    let self_active = SelectorFixture::new(true, true);
    drop(activate_or_resume_store(&self_active.self_managed, &self_active.store).unwrap());
    let selected = self_active.select().unwrap();
    assert_eq!(selected.mode, ActivationAuthorityMode::SelfManaged);
    assert_eq!(
        selected.selected.state.kind(),
        StoreActivationKind::Activated
    );
    drop(selected);

    let system_active = SelectorFixture::new(true, true);
    drop(activate_or_resume_store(&system_active.system, &system_active.store).unwrap());
    let selected = system_active.select().unwrap();
    assert_eq!(
        selected.mode,
        ActivationAuthorityMode::AdministratorHardened
    );
    drop(selected);

    let split = SelectorFixture::new(true, true);
    let second_store = split.store.parent().unwrap().join("second-store");
    drop(activate_or_resume_store(&split.system, &split.store).unwrap());
    drop(activate_or_resume_store(&split.self_managed, &second_store).unwrap());
    assert!(matches!(
        split.select(),
        Err(StoreActivationError::SplitAuthority { system, self_managed })
            if system == split.system.path && self_managed == split.self_managed.path
    ));
}

#[test]
fn unsafe_system_candidate_blocks_instead_of_falling_back_to_self() {
    let fixture = SelectorFixture::new(true, true);
    drop(activate_or_resume_store(&fixture.self_managed, &fixture.store).unwrap());
    std::fs::set_permissions(
        fixture.system.as_path(),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    assert!(matches!(
        fixture.select(),
        Err(StoreActivationError::UnsafeAnchor(_))
    ));
}

#[test]
fn mutation_result_retains_selected_and_peer_locks_for_the_session() {
    let fixture = SelectorFixture::new(true, true);
    drop(activate_or_resume_store(&fixture.self_managed, &fixture.store).unwrap());
    let activated =
        activate_authority_selection_with_probe(fixture.select().unwrap(), &fixture.store, |_| {
            panic!("recorded activation must bypass the desired-store probe")
        })
        .unwrap();
    let MutationStoreActivation::Activated(activated) = activated else {
        panic!("recorded self authority did not remain activated")
    };
    for locator in [&fixture.system, &fixture.self_managed] {
        assert!(matches!(
            open_activation_anchor(locator),
            Err(StoreActivationError::Io { .. })
        ));
    }
    drop(activated);
    assert!(open_activation_anchor(&fixture.system).is_ok());
    assert!(open_activation_anchor(&fixture.self_managed).is_ok());
}

#[test]
fn runtime_waits_for_the_self_provisioning_commit_lock() {
    let temp = crate::secure_test_tempdir().unwrap();
    let product = temp.path().canonicalize().unwrap().join("degu");
    let store_parent = product.join("store-activation");
    let anchor_path = store_parent.join(rustix::process::geteuid().as_raw().to_string());
    let provisioning_lock = product.join(crate::provision::PROVISIONING_LOCK_NAME);
    for path in [&product, &store_parent, &anchor_path, &provisioning_lock] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let locator = ActivationAnchorLocator {
        path: anchor_path,
        kind: AnchorKind::SelfManaged,
    };
    let held =
        ExclusiveFileLock::try_acquire(std::fs::File::open(&provisioning_lock).unwrap()).unwrap();
    assert!(matches!(
        open_activation_anchor(&locator),
        Err(StoreActivationError::Io { .. })
    ));
    drop(held);
    assert!(open_activation_anchor(&locator).is_ok());
}

#[test]
fn runtime_rejects_an_anchor_without_its_flavor_provisioning_lock() {
    let temp = crate::secure_test_tempdir().unwrap();
    let product = temp.path().canonicalize().unwrap().join("degu");
    let store_parent = product.join("store-activation");
    let anchor_path = store_parent.join(rustix::process::geteuid().as_raw().to_string());
    for path in [&product, &store_parent, &anchor_path] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let locator = ActivationAnchorLocator {
        path: anchor_path,
        kind: AnchorKind::SelfManaged,
    };
    assert!(open_activation_anchor(&locator).is_err());
}

#[test]
fn preparing_with_a_mismatched_reciprocal_binding_is_corrupt() {
    let fixture = Fixture::new();
    // Authority-claim validation syncs are 0/1 and anchor/parent validation
    // syncs are 2/3; prepare publication becomes visible at boundary 5 and
    // leaves the transaction resumably preparing.
    inject_sync_failure(Some(5));
    assert!(activate_or_resume_store(&fixture.anchor, &fixture.store).is_err());
    inject_sync_failure(None);
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::Preparing
    );
    std::fs::write(fixture.store.join(STORE_BINDING_NAME), b"mismatched").unwrap();
    std::fs::set_permissions(
        fixture.store.join(STORE_BINDING_NAME),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        discover_store_activation(&fixture.anchor, &fixture.store)
            .unwrap()
            .kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates out-of-protocol selected-anchor loss
fn peer_witness_blocks_reactivation_after_selected_authority_loss() {
    let fixture = SelectorFixture::new(true, true);
    let activated =
        activate_authority_selection_with_probe(fixture.select().unwrap(), &fixture.store, |_| {
            Ok(())
        })
        .unwrap();
    drop(activated);
    assert!(fixture.system.path.join(AUTHORITY_RECORD_NAME).is_file());
    assert!(
        fixture
            .self_managed
            .path
            .join(AUTHORITY_RECORD_NAME)
            .is_file()
    );

    std::fs::remove_dir_all(&fixture.system.path).unwrap();
    assert!(matches!(
        fixture.select(),
        Err(StoreActivationError::SelectedAuthorityLost { selected, witness })
            if selected == fixture.system.path && witness == fixture.self_managed.path
    ));
    let changed = fixture.store.parent().unwrap().join("changed-store");
    assert!(!changed.exists());
}

#[test]
fn an_unclaimed_self_anchor_cannot_activate_without_initial_declaration() {
    let fixture = SelectorFixture::new(false, true);
    let result =
        activate_authority_selection_with_probe(fixture.select().unwrap(), &fixture.store, |_| {
            panic!("undeclared self authority must block before probing the store")
        });
    assert!(matches!(
        result,
        Err(StoreActivationError::SelfInitializationRequired)
    ));
    assert!(!fixture.store.exists());
    assert!(
        !fixture
            .self_managed
            .path
            .join(AUTHORITY_RECORD_NAME)
            .exists()
    );
}

#[test]
fn declared_self_authority_activates_and_backfills_an_empty_system_witness() {
    let fixture = SelectorFixture::new(true, true);
    // Model the atomic post-provision declaration performed by `degu init`.
    let self_candidate = open_authority_candidate(&fixture.self_managed)
        .unwrap()
        .unwrap();
    ensure_authority_claim(&self_candidate.authority, None, None).unwrap();
    drop(self_candidate);

    let selection = fixture.select().unwrap();
    assert_eq!(selection.mode, ActivationAuthorityMode::SelfManaged);
    let activated =
        activate_authority_selection_with_probe(selection, &fixture.store, |_| Ok(())).unwrap();
    drop(activated);
    let self_claim = std::fs::read(fixture.self_managed.path.join(AUTHORITY_RECORD_NAME)).unwrap();
    let system_claim = std::fs::read(fixture.system.path.join(AUTHORITY_RECORD_NAME)).unwrap();
    assert_eq!(system_claim, self_claim);
}

#[test]
fn mismatched_durable_authority_claims_are_split_authority() {
    let fixture = SelectorFixture::new(true, true);
    for locator in [&fixture.system, &fixture.self_managed] {
        let candidate = open_authority_candidate(locator).unwrap().unwrap();
        ensure_authority_claim(&candidate.authority, None, None).unwrap();
    }
    assert!(matches!(
        fixture.select(),
        Err(StoreActivationError::SplitAuthority { .. })
    ));
}

#[test]
fn authority_record_codec_round_trips_selected_identity() {
    let fixture = SelectorFixture::new(false, true);
    let candidate = open_authority_candidate(&fixture.self_managed)
        .unwrap()
        .unwrap();
    let claim = ensure_authority_claim(&candidate.authority, None, None).unwrap();
    let bytes = std::fs::read(fixture.self_managed.path.join(AUTHORITY_RECORD_NAME)).unwrap();
    assert!(bytes.starts_with(MAGIC_AUTHORITY));
    assert_eq!(decode_authority(&bytes), Some(claim));
}

#[test]
fn self_initialization_reports_a_new_declaration_as_mutation() {
    let outcome = SelfAuthorityInitializationOutcome {
        provisioning: crate::provision::ActivationAnchorProvisioningOutcome {
            path: PathBuf::from("/fixed/self/anchor"),
            uid: 1000,
            backend: CertifiedLocalBackend::Ext4,
            status: crate::provision::ActivationAnchorProvisioningStatus::AlreadyProvisioned,
        },
        declared: true,
    };
    assert!(outcome.mutated());
}

fn test_provisioning_outcome(
    path: PathBuf,
) -> crate::provision::ActivationAnchorProvisioningOutcome {
    crate::provision::ActivationAnchorProvisioningOutcome {
        path,
        uid: 1000,
        backend: CertifiedLocalBackend::Ext4,
        status: crate::provision::ActivationAnchorProvisioningStatus::Created,
    }
}

#[test]
fn post_provision_system_race_retains_the_committed_anchor_outcome() {
    let fixture = SelectorFixture::new(true, true);
    let provisioning = test_provisioning_outcome(fixture.self_managed.path.clone());
    let error = complete_provisioned_self_authority_with(
        provisioning.clone(),
        &fixture.system,
        &fixture.self_managed,
        |_| Ok(()),
        |_, _| panic!("claim publication must not run after the system recheck fails"),
    )
    .unwrap_err();
    let SelfAuthorityInitializationError::PostProvision(error) = error else {
        panic!("expected a post-provision error");
    };
    assert_eq!(error.provisioning(), &provisioning);
    assert_eq!(
        error.authority_claim(),
        AuthorityClaimPublicationState::NotAttempted
    );
    assert!(matches!(
        error.authority_error(),
        StoreActivationError::SystemAuthorityPresent { path }
            if path == &fixture.system.path
    ));
    assert!(fixture.self_managed.path.is_dir());
}

#[test]
fn real_claim_publication_boundary_classifies_post_provision_failure() {
    for (fail_at, expected_state, expected_visible) in [
        (0, AuthorityClaimPublicationState::NotAttempted, false),
        (1, AuthorityClaimPublicationState::MayHavePublished, true),
    ] {
        let fixture = SelectorFixture::new(false, true);
        let provisioning = test_provisioning_outcome(fixture.self_managed.path.clone());
        let error = complete_provisioned_self_authority_with(
            provisioning,
            &fixture.system,
            &fixture.self_managed,
            |_| Ok(()),
            |candidate, on_published| {
                inject_sync_failure(Some(fail_at));
                let result = ensure_authority_claim_observed(
                    &candidate.authority,
                    None,
                    candidate.claim.as_ref(),
                    on_published,
                )
                .map(drop);
                inject_sync_failure(None);
                result
            },
        )
        .unwrap_err();
        let SelfAuthorityInitializationError::PostProvision(error) = error else {
            panic!("expected a post-provision error");
        };
        assert_eq!(error.authority_claim(), expected_state);
        assert!(matches!(
            error.authority_error(),
            StoreActivationError::SyncUncertain("selected authority claim")
        ));
        assert_eq!(
            fixture
                .self_managed
                .path
                .join(AUTHORITY_RECORD_NAME)
                .is_file(),
            expected_visible
        );
    }
}

#[test]
fn existing_claim_remains_published_when_revalidation_sync_fails() {
    let fixture = SelectorFixture::new(false, true);
    let candidate = open_authority_candidate(&fixture.self_managed)
        .unwrap()
        .unwrap();
    ensure_authority_claim(&candidate.authority, None, None).unwrap();
    drop(candidate);

    let provisioning = test_provisioning_outcome(fixture.self_managed.path.clone());
    let error = complete_provisioned_self_authority_with(
        provisioning,
        &fixture.system,
        &fixture.self_managed,
        |_| Ok(()),
        |candidate, on_published| {
            inject_sync_failure(Some(0));
            let result = ensure_authority_claim_observed(
                &candidate.authority,
                None,
                candidate.claim.as_ref(),
                on_published,
            )
            .map(drop);
            inject_sync_failure(None);
            result
        },
    )
    .unwrap_err();
    let SelfAuthorityInitializationError::PostProvision(error) = error else {
        panic!("expected a post-provision error");
    };
    assert_eq!(
        error.authority_claim(),
        AuthorityClaimPublicationState::Published
    );
    assert!(
        fixture
            .self_managed
            .path
            .join(AUTHORITY_RECORD_NAME)
            .is_file()
    );
}

#[test]
fn post_claim_account_drift_retains_published_disposition() {
    let fixture = SelectorFixture::new(false, true);
    let provisioning = test_provisioning_outcome(fixture.self_managed.path.clone());
    let checks = std::cell::Cell::new(0_u8);
    let error = complete_provisioned_self_authority_with(
        provisioning.clone(),
        &fixture.system,
        &fixture.self_managed,
        |expected| {
            let check = checks.get();
            checks.set(check + 1);
            if check == 2 {
                return Err(StoreActivationError::AccountBaseChanged {
                    expected: expected.to_path_buf(),
                    actual: PathBuf::from("/changed/self/anchor"),
                });
            }
            Ok(())
        },
        |candidate, on_published| {
            ensure_authority_claim_observed(
                &candidate.authority,
                None,
                candidate.claim.as_ref(),
                on_published,
            )
            .map(drop)
        },
    )
    .unwrap_err();
    let SelfAuthorityInitializationError::PostProvision(error) = error else {
        panic!("expected a post-provision error");
    };
    assert_eq!(checks.get(), 3);
    assert_eq!(error.provisioning(), &provisioning);
    assert_eq!(
        error.authority_claim(),
        AuthorityClaimPublicationState::Published
    );
    assert!(matches!(
        error.authority_error(),
        StoreActivationError::AccountBaseChanged { expected, actual }
            if expected == &fixture.self_managed.path
                && actual == Path::new("/changed/self/anchor")
    ));
    assert!(fixture.self_managed.path.is_dir());
    assert!(
        fixture
            .self_managed
            .path
            .join(AUTHORITY_RECORD_NAME)
            .is_file()
    );
}

#[test]
#[allow(clippy::disallowed_methods)] // simulates selected loss after a crash boundary
fn peer_first_claim_crash_still_witnesses_selected_authority_loss() {
    let fixture = SelectorFixture::new(true, true);
    // Candidate-open syncs are 0..=3. The peer witness file sync is 4 and its
    // publication-directory sync is 5; inject after that durable boundary and
    // before the selected claim is published.
    inject_sync_failure_after(5);
    assert!(matches!(
        activate_authority_selection_with_probe(fixture.select().unwrap(), &fixture.store, |_| Ok(
            ()
        )),
        Err(StoreActivationError::SyncUncertain(
            "peer authority witness"
        ))
    ));
    inject_sync_failure(None);
    assert!(
        fixture
            .self_managed
            .path
            .join(AUTHORITY_RECORD_NAME)
            .is_file()
    );
    assert!(!fixture.system.path.join(AUTHORITY_RECORD_NAME).exists());

    // The selected candidate inherits the authenticated peer claim in memory,
    // so retry completes the selected record with the same selection ID.
    let retry = fixture.select().unwrap();
    assert!(retry.selected.claim.is_some());
    drop(activate_authority_selection_with_probe(retry, &fixture.store, |_| Ok(())).unwrap());
    assert!(fixture.system.path.join(AUTHORITY_RECORD_NAME).is_file());

    std::fs::remove_dir_all(&fixture.system.path).unwrap();
    assert!(matches!(
        fixture.select(),
        Err(StoreActivationError::SelectedAuthorityLost { selected, witness })
            if selected == fixture.system.path && witness == fixture.self_managed.path
    ));
}

#[test]
fn missing_leaf_still_observes_an_in_progress_provisioning_lock() {
    let temp = crate::secure_test_tempdir().unwrap();
    let product = temp.path().canonicalize().unwrap().join("degu");
    let provisioning_lock = product.join(crate::provision::PROVISIONING_LOCK_NAME);
    std::fs::create_dir(&product).unwrap();
    std::fs::create_dir(&provisioning_lock).unwrap();
    for path in [&product, &provisioning_lock] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let locator = ActivationAnchorLocator {
        path: product
            .join("store-activation")
            .join(rustix::process::geteuid().as_raw().to_string()),
        kind: AnchorKind::SelfManaged,
    };
    let held =
        ExclusiveFileLock::try_acquire(std::fs::File::open(&provisioning_lock).unwrap()).unwrap();
    assert!(matches!(
        open_authority_candidate(&locator),
        Err(StoreActivationError::Io { .. })
    ));
    drop(held);
    assert!(open_authority_candidate(&locator).unwrap().is_none());
}

#[test]
fn account_home_handoff_cannot_declare_a_different_locator() {
    let expected = PathBuf::from("/account-a/.local/state/degu/store-activation/1000");
    let actual = PathBuf::from("/account-b/.local/state/degu/store-activation/1000");
    assert!(matches!(
        require_current_self_path_with(&expected, || Ok(actual.clone())),
        Err(StoreActivationError::AccountBaseChanged {
            expected: observed_expected,
            actual: observed_actual,
        }) if observed_expected == expected && observed_actual == actual
    ));
    assert!(require_current_self_path_with(&expected, || Ok(expected.clone())).is_ok());
}

/// A look at the room neither waits on a clean nor makes one wait. While a
/// mutation session holds the anchor, another exclusive selection is refused,
/// but the look still finds the store and measures it; it syncs nothing on the
/// way, so a sync set to fail is never reached; and while a look is open, a
/// mutation session can still take the anchor.
#[test]
fn room_look_holds_nothing() {
    let fixture = Fixture::new();
    let held = activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap();
    assert!(matches!(
        selection_for_locator(&fixture.anchor),
        Err(StoreActivationError::Io { .. })
    ));
    let store_syncs = || crate::seal::store::EXISTING_STORE_SYNCS.with(std::cell::Cell::get);
    let before = store_syncs();
    inject_sync_failure(Some(0));
    let look = selection_for_locator_with(&fixture.anchor, AnchorAccess::ReadOnly);
    inject_sync_failure(None);
    assert_eq!(store_syncs(), before, "the look synced the store it opened");
    let room = room_from(look.unwrap()).unwrap();
    assert_eq!(room, crate::seal::wal::WalRoom::empty());
    drop(held);

    let look = selection_for_locator_with(&fixture.anchor, AnchorAccess::ReadOnly).unwrap();
    let before = store_syncs();
    assert!(selection_for_locator(&fixture.anchor).is_ok());
    assert!(
        store_syncs() > before,
        "an exclusive selection no longer syncs the store"
    );
    drop(look);
}

/// `degu doctor` reads this way, so a clean holding the anchor neither makes it
/// fail nor sees the anchor as busy because of it.
#[test]
fn inspection_holds_nothing() {
    let fixture = Fixture::new();
    let held = activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap();
    let MutationStoreActivation::Activated(_) = &held else {
        panic!("the fixture store is certified");
    };
    assert!(matches!(
        selection_for_locator(&fixture.anchor),
        Err(StoreActivationError::Io { .. })
    ));
    let look = selection_for_locator_with(&fixture.anchor, INSPECTION_ACCESS).unwrap();
    let inspection = inspection_from(look).unwrap();
    assert_eq!(
        inspection.readiness.activation(),
        StoreActivationKind::Activated
    );
    assert_eq!(inspection.transactions.unwrap(), Vec::new());
    drop(held);

    let look = selection_for_locator_with(&fixture.anchor, INSPECTION_ACCESS).unwrap();
    assert!(selection_for_locator(&fixture.anchor).is_ok());
    drop(look);
}

/// Replaces the store's WAL the way a compaction does, whenever a descriptor has
/// just been opened on it, up to `times` replacements. Returns the count made.
fn replace_wal_on_open(store: &Path, times: u32) -> std::rc::Rc<std::cell::Cell<u32>> {
    let wal = store.join(crate::seal::store::WAL_FILE_NAME);
    let made = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = made.clone();
    crate::seal::store::AFTER_WAL_OPEN.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            if counter.get() < times {
                counter.set(counter.get() + 1);
                let next = wal.with_extension("next");
                std::fs::write(&next, std::fs::read(&wal).unwrap()).unwrap();
                std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o600)).unwrap();
                std::fs::rename(&next, &wal).unwrap();
            }
        }));
    });
    made
}

fn stop_replacing_wal() {
    crate::seal::store::AFTER_WAL_OPEN.with(|hook| *hook.borrow_mut() = None);
}

/// A compaction between opening the WAL and checking the descriptor leaves it naming
/// a file that is gone. To one read that is a replaced store, so a look reads again
/// and finds the store as it is. A session never meets this: it holds the anchor, so
/// no compaction can run beside it.
#[test]
fn look_outlasts_compaction() {
    let fixture = Fixture::new();
    drop(activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap());
    let made = replace_wal_on_open(&fixture.store, 1);
    let look = selection_for_locator_with(&fixture.anchor, INSPECTION_ACCESS);
    stop_replacing_wal();
    assert_eq!(made.get(), 1, "the WAL was never replaced under the look");
    assert_eq!(
        look.unwrap().selected.state.kind(),
        StoreActivationKind::Activated
    );
}

/// The same replacement read from the bytes, after the store was already found.
#[test]
fn transactions_outlast_compaction() {
    let fixture = Fixture::new();
    drop(activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap());
    let look = selection_for_locator_with(&fixture.anchor, INSPECTION_ACCESS).unwrap();
    let made = replace_wal_on_open(&fixture.store, 1);
    let inspection = inspection_from(look).unwrap();
    stop_replacing_wal();
    assert_eq!(made.get(), 1, "the WAL was never replaced under the read");
    assert_eq!(inspection.transactions.unwrap(), Vec::new());
}

/// If the WAL never holds still there is no observation to report. That must read as
/// uncertainty and never as a store that is damaged for good.
#[test]
fn unsteady_wal_stays_uncertain() {
    let fixture = Fixture::new();
    drop(activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap());
    let made = replace_wal_on_open(&fixture.store, u32::MAX);
    let look = selection_for_locator_with(&fixture.anchor, INSPECTION_ACCESS);
    stop_replacing_wal();
    assert_eq!(made.get(), LOOK_ATTEMPTS);
    assert!(
        matches!(
            look,
            Err(StoreActivationError::Store(StoreError::Io { .. }))
        ),
        "{:?}",
        look.err()
    );
}

/// Damage that holds still is damage: the retries do not talk a look out of it.
#[test]
fn steady_damage_stays_corrupt() {
    let fixture = Fixture::new();
    drop(activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap());
    let wal = fixture.store.join(crate::seal::store::WAL_FILE_NAME);
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o666)).unwrap();
    let look = selection_for_locator_with(&fixture.anchor, INSPECTION_ACCESS).unwrap();
    assert_eq!(
        look.selected.state.kind(),
        StoreActivationKind::CorruptOrReplaced
    );
}

/// A provisioned self-managed anchor as the real locator finds it, with the
/// provisioning lock beside it. Test locators skip that lock altogether.
fn provisioned_anchor(kind: AnchorKind) -> (tempfile::TempDir, ActivationAnchorLocator, PathBuf) {
    let temp = crate::secure_test_tempdir().unwrap();
    let product = temp.path().canonicalize().unwrap().join("degu");
    let store_parent = product.join("store-activation");
    let anchor = store_parent.join(rustix::process::geteuid().as_raw().to_string());
    let lock = product.join(crate::provision::PROVISIONING_LOCK_NAME);
    for path in [&product, &store_parent, &anchor, &lock] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let locator = ActivationAnchorLocator { path: anchor, kind };
    (temp, locator, lock)
}

fn anchor_refusal(
    locator: &ActivationAnchorLocator,
    access: AnchorAccess,
) -> Option<std::mem::Discriminant<StoreActivationError>> {
    open_activation_anchor_with(locator, access)
        .err()
        .map(|error| std::mem::discriminant(&error))
}

/// Whatever a session refuses about the provisioning lock, a look refuses the same
/// way. Otherwise doctor says ready over a store every clean is turned away from.
#[test]
#[allow(clippy::disallowed_methods)] // simulates a lock replaced by a regular file
fn look_authenticates_provisioning_lock() {
    let (_temp, locator, _lock) = provisioned_anchor(AnchorKind::SelfManaged);
    assert_eq!(anchor_refusal(&locator, INSPECTION_ACCESS), None);
    assert_eq!(anchor_refusal(&locator, AnchorAccess::Exclusive), None);

    type Spoiler = (&'static str, fn(&Path));
    let spoilers: [Spoiler; 3] = [
        ("group and world readable", |lock| {
            std::fs::set_permissions(lock, std::fs::Permissions::from_mode(0o755)).unwrap();
        }),
        ("a regular file", |lock| {
            std::fs::remove_dir(lock).unwrap();
            std::fs::write(lock, b"").unwrap();
        }),
        ("a symlink", |lock| {
            let real = lock.with_extension("real");
            std::fs::rename(lock, &real).unwrap();
            std::os::unix::fs::symlink(&real, lock).unwrap();
        }),
    ];
    for (name, spoil) in spoilers {
        let (_temp, locator, lock) = provisioned_anchor(AnchorKind::SelfManaged);
        spoil(&lock);
        let session = anchor_refusal(&locator, AnchorAccess::Exclusive);
        assert!(
            session.is_some(),
            "a session accepted a lock that is {name}"
        );
        assert_eq!(
            anchor_refusal(&locator, INSPECTION_ACCESS),
            session,
            "a look and a session disagree about a lock that is {name}"
        );
    }
}

/// The system flavor wants root's lock, which an ordinary owner's is not. Its anchor
/// wants root too, so the refusal has to be the lock's to prove the lock was asked.
#[test]
fn look_checks_lock_owner() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_temp, locator, _lock) = provisioned_anchor(AnchorKind::System);
    for access in [AnchorAccess::Exclusive, INSPECTION_ACCESS] {
        let error = open_activation_anchor_with(&locator, access)
            .err()
            .expect("an ordinary owner's lock is refused");
        assert!(
            error.to_string().contains("provisioning lock"),
            "{access:?}: {error}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn look_checks_lock_acl() {
    let (_temp, locator, lock) = provisioned_anchor(AnchorKind::SelfManaged);
    let status = std::process::Command::new("chmod")
        .args(["+a", "everyone allow readattr"])
        .arg(&lock)
        .status()
        .unwrap();
    assert!(status.success());
    let session = anchor_refusal(&locator, AnchorAccess::Exclusive);
    assert!(session.is_some());
    assert_eq!(anchor_refusal(&locator, INSPECTION_ACCESS), session);
}

/// A store whose WAL cannot be read is not an empty one. The authority's answer
/// still stands beside the failure, and the failure reaches the report.
#[test]
fn inspection_reports_unreadable() {
    let fixture = Fixture::new();
    drop(activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap());
    let look = selection_for_locator_with(&fixture.anchor, INSPECTION_ACCESS).unwrap();
    let wal = fixture.store.join(crate::seal::store::WAL_FILE_NAME);
    std::fs::rename(&wal, wal.with_extension("aside")).unwrap();
    let inspection = inspection_from(look).unwrap();
    assert_eq!(
        inspection.readiness.activation(),
        StoreActivationKind::Activated
    );
    assert!(inspection.transactions.is_err());
}

/// A look opens only a store that is already published, so it takes no part
/// in publication and leaves alone the lock on the store's parent that
/// publishers and every exclusive open serialize on. While another process
/// holds that lock, an exclusive selection is refused as busy and the look
/// still measures the store.
#[test]
fn look_skips_store_lock() {
    let fixture = Fixture::new();
    drop(activate_store_for_mutation(&fixture.anchor, &fixture.store).unwrap());
    let parent = std::fs::File::open(fixture.store.parent().unwrap()).unwrap();
    parent.try_lock().unwrap();
    assert!(matches!(
        selection_for_locator(&fixture.anchor),
        Err(StoreActivationError::Store(StoreError::Lease(_)))
    ));
    let look = selection_for_locator_with(&fixture.anchor, AnchorAccess::ReadOnly).unwrap();
    assert_eq!(room_from(look).unwrap(), crate::seal::wal::WalRoom::empty());
    parent.unlock().unwrap();
}

/// A self-managed anchor nobody has claimed has to be initialized before
/// anything is staged. Readiness refuses it, and the room does too, rather than
/// offering all of a WAL that cannot be written yet. A system anchor never
/// activated is simply empty.
#[test]
fn unclaimed_room_refused() {
    let fixture = SelectorFixture::new(false, true);
    assert!(matches!(
        room_from(fixture.select().unwrap()),
        Err(WalRoomInspectionError::Activation(
            StoreActivationError::SelfInitializationRequired
        ))
    ));
    let fixture = SelectorFixture::new(true, false);
    assert_eq!(
        room_from(fixture.select().unwrap()).unwrap(),
        crate::seal::wal::WalRoom::empty()
    );
}

fn directory_fd(path: &Path) -> OwnedFd {
    std::fs::File::open(path).unwrap().into()
}

/// Rewrites every identity in the records of an account activated on the
/// system anchor, with the self-managed anchor as its witness. `renamed` gets
/// the directory a record names and returns what the record is to say.
fn rewrite_record_identities(
    fixture: &SelectorFixture,
    renamed: impl Fn(&Path) -> StrongObjectIdentity,
) {
    let anchor = &fixture.system.path;
    for witness in [anchor, &fixture.self_managed.path] {
        let path = witness.join(AUTHORITY_RECORD_NAME);
        let mut claim = decode_authority(&std::fs::read(&path).unwrap()).unwrap();
        claim.selected_identity = renamed(anchor);
        std::fs::write(&path, encode_authority(&claim).unwrap()).unwrap();
    }
    let path = anchor.join(PREPARING_RECORD_NAME);
    let mut prepare = decode_prepare(&std::fs::read(&path).unwrap()).unwrap();
    prepare.authority_identity = renamed(anchor);
    prepare.store_identity = renamed(&fixture.store);
    std::fs::write(&path, encode_prepare(&prepare).unwrap()).unwrap();
    let active = encode_active(&ActiveRecord { prepare }).unwrap();
    std::fs::write(anchor.join(ACTIVE_RECORD_NAME), &active).unwrap();
    std::fs::write(fixture.store.join(STORE_BINDING_NAME), &active).unwrap();
}

fn activate_fixture(fixture: &SelectorFixture) -> Result<(), StoreActivationError> {
    let activated =
        activate_authority_selection_with_probe(fixture.select()?, &fixture.store, |_| Ok(()))?;
    assert!(matches!(activated, MutationStoreActivation::Activated(_)));
    Ok(())
}

/// A new account's records hold the identity that survives a remount. On
/// macOS that is not the kernel's device number, which is given out again at
/// every mount.
#[test]
fn records_name_the_volume() {
    let fixture = SelectorFixture::new(true, true);
    activate_fixture(&fixture).unwrap();
    let anchor = volume_identity_fd(&directory_fd(&fixture.system.path)).unwrap();
    let store = volume_identity_fd(&directory_fd(&fixture.store)).unwrap();
    for witness in [&fixture.system.path, &fixture.self_managed.path] {
        let claim =
            decode_authority(&std::fs::read(witness.join(AUTHORITY_RECORD_NAME)).unwrap()).unwrap();
        assert_eq!(claim.selected_identity, anchor);
    }
    let prepare =
        decode_prepare(&std::fs::read(fixture.system.path.join(PREPARING_RECORD_NAME)).unwrap())
            .unwrap();
    assert_eq!(prepare.authority_identity, anchor);
    assert_eq!(prepare.store_identity, store);
    #[cfg(target_os = "macos")]
    {
        let kernel = kernel_identity_fd(&directory_fd(&fixture.system.path)).unwrap();
        assert_ne!(anchor.device() & VOLUME_NUMBER_BIT, 0);
        assert_eq!(kernel.device() & VOLUME_NUMBER_BIT, 0);
        assert_eq!(anchor.mount_id(), anchor.device());
        assert_eq!(
            (anchor.inode(), anchor.incarnation()),
            (kernel.inode(), kernel.incarnation())
        );
    }
    activate_fixture(&fixture).unwrap();
}

/// Records written with the kernel's device number, which is every record an
/// earlier release wrote, still open while that number is the same, and are
/// left as they were.
#[test]
fn kernel_numbered_records_open() {
    let fixture = SelectorFixture::new(true, true);
    activate_fixture(&fixture).unwrap();
    rewrite_record_identities(&fixture, |directory| {
        kernel_identity_fd(&directory_fd(directory)).unwrap()
    });
    let claim = fixture.system.path.join(AUTHORITY_RECORD_NAME);
    let before = std::fs::read(&claim).unwrap();
    activate_fixture(&fixture).unwrap();
    assert_eq!(std::fs::read(&claim).unwrap(), before);
}

/// The same records after the device was given another number: the anchor is
/// still the directory they name by inode and creation time, and the refusal
/// says that the number changed. A different inode is a different directory,
/// and stays an invalid claim.
#[test]
fn renumbered_device_is_named() {
    let renumbered = |directory: &Path, inode_offset: u64| {
        let kernel = kernel_identity_fd(&directory_fd(directory)).unwrap();
        let device = kernel.device() + 1;
        let mount = if kernel.mount_id() == kernel.device() {
            device
        } else {
            kernel.mount_id()
        };
        StrongObjectIdentity::new_with_mount(
            device,
            kernel.inode() + inode_offset,
            kernel.incarnation(),
            mount,
        )
    };
    let fixture = SelectorFixture::new(true, true);
    activate_fixture(&fixture).unwrap();
    let current = kernel_identity_fd(&directory_fd(&fixture.system.path))
        .unwrap()
        .device();

    rewrite_record_identities(&fixture, |directory| renumbered(directory, 0));
    assert!(matches!(
        activate_fixture(&fixture),
        Err(StoreActivationError::AuthorityRenumbered { path, recorded, current: found })
            if path == fixture.system.path && recorded == current + 1 && found == current
    ));

    rewrite_record_identities(&fixture, |directory| renumbered(directory, 1));
    assert!(matches!(
        activate_fixture(&fixture),
        Err(StoreActivationError::AuthorityClaimInvalid { .. })
    ));
}

/// The view a command enters follows the anchor's records: volume numbers for
/// an account with no records or with records that hold them, the kernel's
/// for an account an earlier release claimed.
#[cfg(target_os = "macos")]
#[test]
fn view_follows_claim() {
    use super::selection::device_view_of;
    use crate::device::DeviceView;
    let fixture = SelectorFixture::new(true, true);
    let locators = [fixture.system.clone(), fixture.self_managed.clone()];
    assert_eq!(device_view_of(&locators), DeviceView::Volume);
    activate_fixture(&fixture).unwrap();
    assert_eq!(device_view_of(&locators), DeviceView::Volume);
    rewrite_record_identities(&fixture, |directory| {
        kernel_identity_fd(&directory_fd(directory)).unwrap()
    });
    assert_eq!(device_view_of(&locators), DeviceView::Kernel);
    assert_eq!(device_view_of(&locators[1..]), DeviceView::Kernel);
    assert_eq!(device_view_of(&[]), DeviceView::Volume);
}

/// Records as an earlier release wrote them, read after the device got
/// another number. `inode_offset` makes them name another directory instead.
#[cfg(target_os = "macos")]
fn renumbered_identity(directory: &Path, inode_offset: u64) -> StrongObjectIdentity {
    let kernel = kernel_identity_fd(&directory_fd(directory)).unwrap();
    StrongObjectIdentity::new_with_mount(
        kernel.device() + 1,
        kernel.inode() + inode_offset,
        kernel.incarnation(),
        kernel.device() + 1,
    )
}

/// An account whose device was renumbered is refused until it adopts the
/// number its records hold, and opens after. The adoption is one record in
/// the anchor; a second adoption finds nothing to do, and the account's view
/// then gives the anchor's volume its recorded number.
#[cfg(target_os = "macos")]
#[test]
fn adopted_account_opens() {
    use super::selection::{adopt_device_numbers_in, device_view_of};
    use crate::device::DeviceView;
    let fixture = SelectorFixture::new(true, true);
    let locators = [fixture.system.clone(), fixture.self_managed.clone()];
    activate_fixture(&fixture).unwrap();
    assert_eq!(
        adopt_device_numbers_in(&locators).unwrap(),
        DeviceAdoption::NothingToAdopt
    );
    rewrite_record_identities(&fixture, |directory| renumbered_identity(directory, 0));
    assert!(matches!(
        activate_fixture(&fixture),
        Err(StoreActivationError::AuthorityRenumbered { .. })
    ));
    assert_eq!(device_view_of(&locators), DeviceView::Kernel);

    let kernel = kernel_identity_fd(&directory_fd(&fixture.system.path)).unwrap();
    let volume = volume_identity_fd(&directory_fd(&fixture.system.path)).unwrap();
    assert_eq!(
        adopt_device_numbers_in(&locators).unwrap(),
        DeviceAdoption::Adopted {
            path: fixture.system.path.clone(),
            recorded: kernel.device() + 1,
            current: kernel.device(),
        }
    );
    assert!(fixture.system.path.join(DEVICE_RECORD_NAME).is_file());
    assert!(!fixture.self_managed.path.join(DEVICE_RECORD_NAME).exists());
    activate_fixture(&fixture).unwrap();
    let adopted = AdoptedDevices::new(&[(volume.device(), kernel.device() + 1)]).unwrap();
    assert_eq!(device_view_of(&locators), DeviceView::Adopted(adopted));
    assert_eq!(
        adopt_device_numbers_in(&locators).unwrap(),
        DeviceAdoption::NothingToAdopt
    );
    activate_fixture(&fixture).unwrap();
}

/// Adoption accepts a changed number and nothing else. An anchor that is
/// another directory has nothing to adopt and stays an invalid claim; a store
/// that is another directory stops the adoption before it writes anything;
/// and an adoption made under another claim counts for nothing.
#[cfg(target_os = "macos")]
#[test]
fn adoption_checks_directories() {
    use super::selection::{adopt_device_numbers_in, device_view_of};
    use crate::device::DeviceView;
    let renumbered = |fixture: &SelectorFixture, anchor_offset, store_offset| {
        rewrite_record_identities(fixture, |directory| {
            let offset = if directory == fixture.store {
                store_offset
            } else {
                anchor_offset
            };
            renumbered_identity(directory, offset)
        });
    };

    let fixture = SelectorFixture::new(true, true);
    let locators = [fixture.system.clone(), fixture.self_managed.clone()];
    activate_fixture(&fixture).unwrap();
    renumbered(&fixture, 1, 0);
    assert_eq!(
        adopt_device_numbers_in(&locators).unwrap(),
        DeviceAdoption::NothingToAdopt
    );
    assert!(matches!(
        activate_fixture(&fixture),
        Err(StoreActivationError::AuthorityClaimInvalid { .. })
    ));

    renumbered(&fixture, 0, 1);
    assert!(matches!(
        adopt_device_numbers_in(&locators),
        Err(StoreActivationError::AuthorityClaimInvalid { .. })
    ));
    assert!(!fixture.system.path.join(DEVICE_RECORD_NAME).exists());

    renumbered(&fixture, 0, 0);
    let kernel = kernel_identity_fd(&directory_fd(&fixture.system.path)).unwrap();
    let volume = volume_identity_fd(&directory_fd(&fixture.system.path)).unwrap();
    let foreign = encode_devices(&DeviceRecord {
        selection_id: [9; ACTIVATION_ID_LEN],
        adopted: AdoptedDevices::new(&[(volume.device(), kernel.device() + 1)]).unwrap(),
    });
    let record = fixture.system.path.join(DEVICE_RECORD_NAME);
    std::fs::write(&record, &foreign).unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        decode_devices(&foreign).unwrap().selection_id,
        [9; ACTIVATION_ID_LEN]
    );
    assert_eq!(device_view_of(&locators), DeviceView::Kernel);
    assert!(matches!(
        activate_fixture(&fixture),
        Err(StoreActivationError::AuthorityRenumbered { .. })
    ));
}
