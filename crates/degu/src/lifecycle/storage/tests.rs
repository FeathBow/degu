#[cfg(target_os = "linux")]
use super::path_mount_id;
use super::{
    TRASHROOTS_FILE, ensure_managed_trash_root, ensure_managed_trash_root_with_sync,
    existing_directory, is_state_trash_root, prospective_directory, prospective_trash_dir,
    read_registered_trash_roots, register_trash_root, register_trash_root_with_sync,
    resolve_existing_trash_dir, resolve_mount_owner_anchor_with, trash_dir_state, trash_roots,
};
use degu_core::ecosystem::DetectCtx;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[test]
fn fresh_state_trash_root_uses_lexical_identity_until_its_parent_exists() {
    let home = tempfile::tempdir().unwrap();
    let base = tempfile::tempdir().unwrap();
    let state = base.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let ctx = DetectCtx::for_test(
        home.path().to_path_buf(),
        [("XDG_STATE_HOME".to_owned(), state.as_os_str().to_owned())],
    );
    let root = trash_dir_state(&ctx);

    assert!(!root.parent().unwrap().exists());
    assert!(is_state_trash_root(&ctx, &root));
}

#[test]
fn mount_anchor_walk_keeps_the_last_confirmed_anchor_after_probe_failure() {
    let dir = tempfile::tempdir().unwrap();
    let accepted = dir.path().join("accepted");
    let source = accepted.join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::set_permissions(&accepted, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut probed = Vec::new();

    let anchor = resolve_mount_owner_anchor_with(&source, 77, |current| {
        probed.push(current.to_path_buf());
        if current == accepted {
            Ok(77)
        } else {
            Err("injected mount inspection failure".to_string())
        }
    })
    .unwrap();

    assert_eq!(anchor, accepted);
    assert_eq!(probed, vec![accepted, dir.path().to_path_buf()]);
}

#[cfg(target_os = "linux")]
#[test]
fn mount_identity_probe_does_not_require_directory_read_permission() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

    let result = path_mount_id(&path);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(result.is_ok(), "{result:?}");
}

/// The trash is private; the namespace it sits in is the one setup publishes
/// the activation anchor under.
///
/// `<state>/degu` is both, and provisioning requires exactly 0755 of it.
/// Creating it private blocks setup for good, because provisioning is
/// create-only and never repairs. Privacy belongs to the entries inside,
/// which carry their own modes.
#[test]
fn the_trash_is_private_inside_a_namespace_setup_can_publish_under() {
    let dir = tempfile::tempdir().unwrap();
    let root = ensure_managed_trash_root(&dir.path().join("degu/trash"), "trash").unwrap();

    let mode = std::fs::symlink_metadata(&root).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o700, "the trash itself stays owner-only");
    let parent_mode = std::fs::symlink_metadata(root.parent().unwrap())
        .unwrap()
        .mode()
        & 0o777;
    assert_eq!(
        parent_mode, 0o755,
        "provisioning requires this component to be exactly 0755"
    );
}

/// An account an earlier version left at 0700 is migrated, not refused.
///
/// Provisioning wants this component to be exactly 0755. Creating it private
/// blocks setup for good, because provisioning is create-only and never
/// repairs, so the namespace has to be brought forward here. The entries
/// inside are narrowed before it widens, never after.
#[test]
fn an_existing_private_namespace_is_migrated_and_its_entries_narrowed_first() {
    let base = tempfile::tempdir().unwrap();
    let parent = base.path().join("degu");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["lock", "ops.jsonl", "trashroots"] {
        std::fs::write(parent.join(name), b"").unwrap();
        std::fs::set_permissions(parent.join(name), std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }

    super::validation::ensure_state_parent(&parent).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&parent).unwrap().mode() & 0o777,
        0o755,
        "the namespace must reach the mode provisioning requires"
    );
    for name in ["lock", "ops.jsonl", "trashroots"] {
        assert_eq!(
            std::fs::symlink_metadata(parent.join(name)).unwrap().mode() & 0o777,
            0o600,
            "{name} must not stay readable inside a published namespace"
        );
    }
}

/// A base an account could plausibly have, satisfying the two things about a base that
/// are not about the namespace at all.
///
/// It is owner-only: `tempfile` creates its directory with the ambient umask, the Linux
/// suite runs under `umask 002`, and a group-writable base is one provisioning refuses,
/// so every assertion below would hold because nothing was reached rather than because
/// nothing was published. And it is named by a path with no symlink in it, because
/// provisioning requires the lexical path to resolve without following one and the
/// macOS temporary directory sits under `/var`, which is a link. Provisioning's own
/// tests canonicalize for the same reason.
struct AccountHome {
    _guard: tempfile::TempDir,
    path: std::path::PathBuf,
}

impl AccountHome {
    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

fn account_home() -> AccountHome {
    use rustix::fs::{Mode, OFlags};

    let guard = tempfile::tempdir().unwrap();
    std::fs::set_permissions(guard.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = guard.path().canonicalize().unwrap();
    let held = rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    // Said here rather than left to one puzzling assertion failure: provisioning takes
    // only a certified local backend, so a temporary directory on anything else makes
    // every test below report that nothing was published.
    assert!(
        degu_core::backend::certify_held_fd_backend(&held).is_ok(),
        "these tests need the temporary directory on a certified local backend \
         (ext4, xfs or apfs); a container's overlayfs is not one"
    );
    AccountHome {
        _guard: guard,
        path,
    }
}

/// Every directory in a chain made one the trusted walk accepts, so the mode a test
/// sets after this is the only thing that can stop it. The umask leaves them
/// group-writable, and a refusal any of them could have caused says nothing about the
/// one under test.
fn owner_only<P: AsRef<std::path::Path>>(directories: impl IntoIterator<Item = P>) {
    for directory in directories {
        std::fs::set_permissions(directory.as_ref(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }
}

/// Below the account base a symlink is not a legitimate component, and following one
/// would reach a namespace outside the chain provisioning will authenticate. The link
/// target here holds a namespace that would otherwise be migrated, so the assertions
/// fail if the walk ever follows it.
#[test]
fn publishing_through_a_symlinked_ancestor_creates_and_changes_nothing() {
    let base = account_home();
    let elsewhere = base.path().join("elsewhere");
    let state = elsewhere.join("state");
    let victim = state.join("degu");
    std::fs::create_dir_all(&victim).unwrap();
    let lock = victim.join("lock");
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    owner_only([&victim, &state, &elsewhere]);
    let local = base.path().join(".local");
    std::os::unix::fs::symlink(&elsewhere, &local).unwrap();

    super::validation::publish_existing_namespace(base.path(), &local.join("state").join("degu"))
        .unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&victim).unwrap().mode() & 0o777,
        0o700,
        "a namespace reachable only through the link may not be published"
    );
    assert_eq!(
        std::fs::symlink_metadata(&lock).unwrap().mode() & 0o777,
        0o644,
        "nor may its entries be narrowed through one"
    );
}

/// The trusted walk admits a symlink whose chain authenticates, so it hands this base
/// back. Runtime consumes the lexical path and provisioning refuses a symlink anywhere
/// in it, which makes the namespace underneath one the migration must leave alone.
#[test]
fn publishing_under_a_symlinked_account_home_changes_nothing() {
    let outer = account_home();
    let real = outer.path().join("real");
    let namespace = real.join("degu");
    std::fs::create_dir_all(&namespace).unwrap();
    owner_only([&namespace, &real]);
    let home = outer.path().join("home");
    std::os::unix::fs::symlink(&real, &home).unwrap();

    super::validation::publish_existing_namespace(&home, &home.join("degu")).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&namespace).unwrap().mode() & 0o777,
        0o700,
        "a base the lexical runtime path cannot reach is not a base to publish under"
    );
}

/// The mode is what tells provisioning anyone could have written here, and
/// provisioning refuses the namespace for it. Widening it would take that evidence
/// away and leave the namespace looking like one an earlier version had merely kept
/// private.
#[test]
fn publishing_a_shared_writable_namespace_leaves_its_mode_as_evidence() {
    let base = account_home();
    let namespace = base.path().join("degu");
    std::fs::create_dir(&namespace).unwrap();
    let lock = namespace.join("lock");
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&namespace, std::fs::Permissions::from_mode(0o777)).unwrap();

    super::validation::publish_existing_namespace(base.path(), &namespace).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&namespace).unwrap().mode() & 0o7777,
        0o777,
        "a namespace anyone can write to is not one to publish"
    );
    assert_eq!(
        std::fs::symlink_metadata(&lock).unwrap().mode() & 0o777,
        0o644,
        "and its entries are not ours to narrow either"
    );
}

/// The path above an account base is authenticated too, as part of the base contract: a
/// directory anyone can write to up there could have the base replaced under it, so
/// nothing below it is a namespace to publish.
#[test]
fn publishing_below_a_shared_writable_directory_above_the_base_changes_nothing() {
    let outer = account_home();
    let home = outer.path().join("home");
    let namespace = home.join("degu");
    std::fs::create_dir_all(&namespace).unwrap();
    std::fs::set_permissions(&namespace, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o777)).unwrap();

    super::validation::publish_existing_namespace(&home, &namespace).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&namespace).unwrap().mode() & 0o777,
        0o700,
        "a base reached through a directory anyone can write to is not authenticated"
    );
}

/// Provisioning permits no shared write at all on a component it manages, not even on
/// a sticky one, so neither does this: the sticky bit decides who may remove an entry,
/// not who may add one. This is the case the shared `directory_grants_foreign_mutation`
/// predicate would have let through.
#[test]
fn publishing_under_a_sticky_shared_writable_ancestor_changes_nothing() {
    let base = account_home();
    let local = base.path().join(".local");
    let state = local.join("state");
    let namespace = state.join("degu");
    std::fs::create_dir_all(&namespace).unwrap();
    owner_only([&namespace, &state, &local]);
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o1777)).unwrap();

    super::validation::publish_existing_namespace(base.path(), &namespace).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&namespace).unwrap().mode() & 0o777,
        0o700,
        "a sticky bit does not make an ancestor anyone can write to publishable"
    );
}

/// Provisioning authenticates the whole chain and refuses a group-writable ancestor.
/// The migration runs first, so it has to reach that refusal with the namespace as it
/// found it rather than published inside a directory the account does not control
/// alone.
#[test]
fn publishing_under_a_shared_writable_ancestor_changes_nothing() {
    let base = account_home();
    let local = base.path().join(".local");
    let state = local.join("state");
    let namespace = state.join("degu");
    std::fs::create_dir_all(&namespace).unwrap();
    owner_only([&namespace, &state, &local]);
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o770)).unwrap();

    super::validation::publish_existing_namespace(base.path(), &namespace).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&namespace).unwrap().mode() & 0o777,
        0o700,
        "an ancestor provisioning will refuse must not have had the namespace widened under it"
    );
}

/// An absent namespace is provisioning's to create, which it does at the published
/// mode with private ancestors. Creating it here by pathname would publish ancestors
/// at whatever the ambient umask allows, and provisioning refuses a group-writable
/// ancestor — so a fresh account under `umask 002` would be blocked by directories
/// account setup had just created for it.
#[test]
fn publishing_an_absent_namespace_creates_nothing() {
    let base = account_home();
    let namespace = base.path().join(".local").join("state").join("degu");

    super::validation::publish_existing_namespace(base.path(), &namespace).unwrap();

    assert!(
        !base.path().join(".local").exists(),
        "no ancestor was created"
    );
}

/// The case that made account setup fail: the namespace is there, owner-only, and
/// provisioning requires it at exactly 0755.
#[test]
fn publishing_an_existing_private_namespace_reaches_the_published_mode() {
    let base = account_home();
    let namespace = base.path().join("degu");
    std::fs::create_dir(&namespace).unwrap();
    std::fs::set_permissions(&namespace, std::fs::Permissions::from_mode(0o700)).unwrap();
    let lock = namespace.join("lock");
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();

    super::validation::publish_existing_namespace(base.path(), &namespace).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&namespace).unwrap().mode() & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::symlink_metadata(&lock).unwrap().mode() & 0o077,
        0,
        "the lock relied on a private parent for its privacy"
    );
}

/// A link where the namespace belongs is refused before anything is chmodded.
#[test]
fn a_symlinked_namespace_is_refused_before_its_entries_are_touched() {
    let base = tempfile::tempdir().unwrap();
    let elsewhere = base.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let victim = elsewhere.join("ops.jsonl");
    std::fs::write(&victim, b"").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    let parent = base.path().join("degu");
    std::os::unix::fs::symlink(&elsewhere, &parent).unwrap();

    assert!(super::validation::ensure_state_parent(&parent).is_err());
    assert_eq!(
        std::fs::symlink_metadata(&victim).unwrap().mode() & 0o777,
        0o644,
        "the refusal must come before anything through the link is changed"
    );
}

#[test]
fn unsafe_cross_device_parent_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    let root = dir.path().join(".degu-trash");

    let error = ensure_managed_trash_root(&root, ".degu-trash").unwrap_err();

    assert!(error.to_string().contains("without the sticky bit"));
}

#[test]
fn group_writable_trash_root_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("trash");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o770)).unwrap();

    let error = ensure_managed_trash_root(&root, "trash").unwrap_err();

    assert!(error.to_string().contains("group- or world-writable"));
}

#[test]
fn registration_refuses_a_corrupt_registry_line() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let registry = state.join(TRASHROOTS_FILE);
    std::fs::create_dir_all(registry.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        registry.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let original = b"\"/not-trash\"\n";
    std::fs::write(&registry, original).unwrap();
    let root = dir.path().join(".degu-trash");

    let error = register_trash_root(&state, &root).unwrap_err();

    assert!(
        error.to_string().contains("corrupt trash registry line 1"),
        "{error:#}"
    );
    assert_eq!(std::fs::read(&registry).unwrap(), original);
}

/// A state directory whose ancestors are owner-only, because the mutation lock and
/// the registry both go through the namespace validation that refuses a shared-writable
/// parent, and `tempfile` creates with the ambient umask.
fn registry_fixture() -> (tempfile::TempDir, DetectCtx, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(state.join("degu")).unwrap();
    for path in [dir.path(), state.as_path(), state.join("degu").as_path()] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let ctx = DetectCtx::for_test(
        dir.path().to_path_buf(),
        [("XDG_STATE_HOME".to_owned(), state.as_os_str().to_owned())],
    );
    let registry = state.join(TRASHROOTS_FILE);
    (dir, ctx, registry)
}

/// The registration goes, and nothing else does: the other registration stays, and
/// the operation log is not rewritten on the way past.
#[test]
fn forgetting_an_absent_root_drops_only_its_registration() {
    let (dir, ctx, registry) = registry_fixture();
    let gone = dir.path().join("gone/.degu-trash");
    let kept = dir.path().join("kept/.degu-trash");
    register_trash_root(&ctx.xdg_state(), &gone).unwrap();
    register_trash_root(&ctx.xdg_state(), &kept).unwrap();
    let ops = registry.parent().unwrap().join("ops.jsonl");
    std::fs::write(&ops, b"{\"kept\":true}\n").unwrap();

    super::forget_trash_root(&ctx, &gone).unwrap();

    assert_eq!(
        read_registered_trash_roots(&registry).unwrap(),
        vec![kept],
        "only the named registration may go"
    );
    assert_eq!(
        std::fs::read(&ops).unwrap(),
        b"{\"kept\":true}\n",
        "the operation log is not this command's business"
    );
    assert!(
        !registry
            .parent()
            .unwrap()
            .join("trashroots.rewriting")
            .exists(),
        "the rewrite leaves nothing behind"
    );
}

/// A root that is still there is reachable, and its registration is how degu reaches
/// it. Dropping that would hide staged entries rather than a dead pointer.
#[test]
fn forgetting_refuses_a_root_that_is_still_there() {
    let (dir, ctx, registry) = registry_fixture();
    let parent = dir.path().join("present");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = parent.join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    register_trash_root(&ctx.xdg_state(), &root).unwrap();

    let error = super::forget_trash_root(&ctx, &root).unwrap_err();

    assert!(
        format!("{error}").contains("is still there"),
        "the refusal must be about the root being present: {error}"
    );
    assert_eq!(
        read_registered_trash_roots(&registry).unwrap(),
        vec![root],
        "a refused forget changes nothing"
    );
}

/// Absent is narrower than unreachable. A parent that cannot be searched makes the
/// root unreadable, which is not evidence that it is gone, and the data under it may
/// be exactly what someone is trying to recover.
#[test]
fn forgetting_refuses_a_root_it_cannot_inspect() {
    let (dir, ctx, registry) = registry_fixture();
    let parent = dir.path().join("sealed");
    std::fs::create_dir_all(&parent).unwrap();
    let root = parent.join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    register_trash_root(&ctx.xdg_state(), &root).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).unwrap();

    let result = super::forget_trash_root(&ctx, &root);

    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = result.unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("failed to inspect"),
        "an unreadable root must refuse as unreadable, not as absent: {message}"
    );
    assert_eq!(
        read_registered_trash_roots(&registry).unwrap(),
        vec![root],
        "a refused forget changes nothing"
    );
}

/// Nothing to drop, and saying so is not the same as dropping nothing: a typo should
/// not report success.
#[test]
fn forgetting_refuses_a_root_that_was_never_registered() {
    let (dir, ctx, registry) = registry_fixture();
    let registered = dir.path().join("kept/.degu-trash");
    register_trash_root(&ctx.xdg_state(), &registered).unwrap();

    let error = super::forget_trash_root(&ctx, &dir.path().join("typo/.degu-trash")).unwrap_err();

    assert!(
        format!("{error}").contains("is not a registered trash root"),
        "{error}"
    );
    assert_eq!(
        read_registered_trash_roots(&registry).unwrap(),
        vec![registered]
    );
}

#[test]
fn registration_seals_a_valid_unterminated_tail_before_appending() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let registry = state.join(TRASHROOTS_FILE);
    std::fs::create_dir_all(registry.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        registry.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(&registry, b"\"/old/.degu-trash\"").unwrap();
    let root = dir.path().join(".degu-trash");

    register_trash_root(&state, &root).unwrap();

    let encoded = serde_json::to_string(root.to_str().unwrap()).unwrap();
    let expected = format!("\"/old/.degu-trash\"\n{encoded}\n");
    assert_eq!(std::fs::read(&registry).unwrap(), expected.as_bytes());
    assert_eq!(
        read_registered_trash_roots(&registry).unwrap(),
        vec![std::path::PathBuf::from("/old/.degu-trash"), root]
    );
}

#[test]
fn lexical_aliases_of_one_trash_root_resolve_to_a_single_root() {
    let home = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();

    let base = home.path().join("cache");
    std::fs::create_dir_all(&base).unwrap();
    let sub = base.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    for path in [home.path(), base.as_path(), sub.as_path()] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let real = base.join(".degu-trash");
    ensure_managed_trash_root(&real, ".degu-trash").unwrap();

    let alias = base.join("sub/../.degu-trash");
    let state_dir = state.path().join("degu");
    register_trash_root(state.path(), &real).unwrap();
    register_trash_root(state.path(), &alias).unwrap();
    assert_eq!(
        read_registered_trash_roots(&state_dir.join("trashroots"))
            .unwrap()
            .len(),
        2
    );

    let ctx = DetectCtx::for_test(
        home.path().to_path_buf(),
        [(
            "XDG_STATE_HOME".to_owned(),
            state.path().as_os_str().to_owned(),
        )],
    );
    let roots = trash_roots(&ctx).unwrap();
    let cross_device = roots
        .iter()
        .filter(|root| root.file_name() == Some(std::ffi::OsStr::new(".degu-trash")))
        .count();
    assert_eq!(cross_device, 1, "aliases must fold to one root: {roots:?}");
}

#[test]
fn registration_frames_line_breaks_in_a_root() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let root = dir.path().join("line\nbreak/.degu-trash");

    register_trash_root(&state, &root).unwrap();

    assert_eq!(
        read_registered_trash_roots(&state.join(TRASHROOTS_FILE)).unwrap(),
        vec![root]
    );
}

#[test]
fn trash_root_parent_sync_failure_blocks_before_staging_admission() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().join(".degu-trash");
    let mut calls = 0;
    let error = ensure_managed_trash_root_with_sync(&root, ".degu-trash", |_| {
        calls += 1;
        if calls == 2 {
            Err(std::io::Error::from_raw_os_error(libc::EIO))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(error.to_string().contains("trash-root parent"));
    assert!(root.is_dir());
}

#[test]
fn registry_parent_sync_failure_retries_without_duplicate_record() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let root = dir.path().join(".degu-trash");
    let mut calls = 0;
    let error = register_trash_root_with_sync(&state, &root, |_| {
        calls += 1;
        if calls == 2 {
            Err(std::io::Error::from_raw_os_error(libc::EIO))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(error.to_string().contains("registry parent"));

    register_trash_root(&state, &root).unwrap();
    assert_eq!(
        read_registered_trash_roots(&state.join(TRASHROOTS_FILE)).unwrap(),
        vec![root]
    );
}

/// A directory that exists resolves as it would for staging.
#[test]
fn prospective_existing_directory() {
    let temp = tempfile::tempdir().unwrap();
    assert_eq!(
        prospective_directory(temp.path()).unwrap(),
        existing_directory(temp.path()).unwrap()
    );
}

/// A directory a clean has yet to make resolves to where making it puts it:
/// under its nearest existing ancestor's canonical path, through any symlink on
/// the way there, and on that ancestor's mount.
#[test]
fn prospective_missing_directory() {
    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = temp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (resolved, mount) = prospective_directory(&link.join("state/degu")).unwrap();
    let (real, real_mount) = existing_directory(&real).unwrap();
    assert_eq!(resolved, real.join("state/degu"));
    assert_eq!(mount, real_mount);
}

/// A missing name that is not a plain component is refused rather than
/// guessed at.
#[test]
fn prospective_parent_refused() {
    let temp = tempfile::tempdir().unwrap();
    assert!(prospective_directory(&temp.path().join("missing/..")).is_err());
}

/// A preview on an account whose state home a clean has yet to create routes
/// the trash where that clean will, once it has made the state home.
#[test]
fn prospective_trash_routing() {
    let home = tempfile::tempdir().unwrap();
    let source = home.path().join("cache");
    std::fs::create_dir(&source).unwrap();
    let state = home.path().join("missing/state");
    let ctx = DetectCtx::for_test(
        home.path().to_path_buf(),
        [("XDG_STATE_HOME".to_owned(), state.as_os_str().to_owned())],
    );
    let prospective = prospective_trash_dir(&ctx, &source).unwrap();
    assert!(resolve_existing_trash_dir(&ctx, &source).is_err());
    std::fs::create_dir_all(&state).unwrap();
    assert_eq!(
        prospective,
        resolve_existing_trash_dir(&ctx, &source).unwrap()
    );
}

// The lock is a file beside the root, where a listing of the root does not see it,
// and it is the session that lets it go.
#[test]
fn trash_root_lock_excludes() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    let locks = super::TrashRootLocks::unlocked();
    super::hold_trash_root_lock(&root).unwrap();
    // A second ask from this session is the lock it already has.
    super::hold_trash_root_lock(&root).unwrap();
    let lock = parent.path().join(".degu-trash.lock");
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());
    let other = std::fs::File::open(&lock).unwrap();
    assert!(other.try_lock().is_err());

    drop(locks);
    other.try_lock().unwrap();
    drop(other);
}

// Someone else holding it is not the same as it being impossible to take. That stops
// a session, and an unreachable root is left to whatever needs it to say so.
#[test]
fn busy_root_stops_session() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    let state = tempfile::tempdir().unwrap();
    let ctx = DetectCtx::for_test(
        parent.path().to_path_buf(),
        [(
            "XDG_STATE_HOME".to_owned(),
            state.path().as_os_str().to_owned(),
        )],
    );
    let degu = state.path().join("degu");
    std::fs::create_dir_all(&degu).unwrap();
    std::fs::set_permissions(&degu, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    register_trash_root(state.path(), &root).unwrap();
    let held = std::fs::File::create(parent.path().join(".degu-trash.lock")).unwrap();
    held.try_lock().unwrap();
    let error = super::lock_trash_roots(&ctx).err().unwrap();
    assert!(error.to_string().contains("holds the lock"), "{error:#}");
    drop(held);

    std::fs::rename(&root, parent.path().join("aside")).unwrap();
    assert!(super::lock_trash_roots(&ctx).is_ok());
}

// A symlink planted at the name is not followed, wherever it points.
#[test]
fn root_lock_refuses_symlink() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    let elsewhere = parent.path().join("elsewhere");
    std::os::unix::fs::symlink(&elsewhere, parent.path().join(".degu-trash.lock")).unwrap();
    assert!(super::hold_trash_root_lock(&root).is_err());
    assert!(!elsewhere.exists());
}

fn root_fixture() -> (tempfile::TempDir, DetectCtx, std::path::PathBuf) {
    let parent = tempfile::tempdir().unwrap();
    let state = parent.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let ctx = DetectCtx::for_test(
        parent.path().to_path_buf(),
        [("XDG_STATE_HOME".to_owned(), state.as_os_str().to_owned())],
    );
    let root = std::fs::canonicalize(parent.path())
        .unwrap()
        .join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    (parent, ctx, root)
}

// A root this state directory has not heard of may hold anything: another state
// directory's entries, or this one's from before its registry was lost.
#[test]
fn new_root_needs_evidence() {
    let (_parent, ctx, root) = root_fixture();
    assert_eq!(super::unproven_new_root(&ctx, &root), None);
    let foreign = root.join("0001-foreign");
    std::fs::create_dir(&foreign).unwrap();
    let refusal = super::unproven_new_root(&ctx, &root).unwrap();
    assert!(refusal.contains("0001-foreign"), "{refusal}");
}

// The record a session writes from the WAL names a sealed entry, so it is not what
// shows an object was moved by path. The same record carrying the by-path mark is,
// which is what says the refusal is about the mark and not about the fixture.
#[test]
fn repaired_record_proves_nothing() {
    use crate::lifecycle::journal::{OperationLog, RepairRecord, repair_record};
    let (_parent, ctx, root) = root_fixture();
    let object = root.join("0001-pip");
    std::fs::create_dir(&object).unwrap();
    let repaired = repair_record(RepairRecord {
        path: ctx.home.join(".cache/pip"),
        bytes_allocated: 0,
        inodes: 1,
        trash_entry: object.clone(),
        reclamation_id: "repaired".to_owned(),
        expected_identity: degu_core::oplog::ObjectIdentity::capture(&object).unwrap(),
        destination_parent: None,
    });
    let log = OperationLog::new(&ctx);
    log.append(&repaired).unwrap();
    let refusal = super::unproven_new_root(&ctx, &root).unwrap();
    assert!(refusal.contains("0001-pip"), "{refusal}");

    let mut by_path = repaired;
    by_path.moved_by_path = true;
    log.append(&by_path).unwrap();
    assert_eq!(super::unproven_new_root(&ctx, &root), None);
}

// One already registered passed the session's gate and need not be asked again per
// finding, which is what keeps a long plan from reading the log each time.
#[test]
fn known_root_is_session_gated() {
    let (_parent, ctx, root) = root_fixture();
    std::fs::create_dir(root.join("0001-foreign")).unwrap();
    register_trash_root(&ctx.xdg_state(), &root).unwrap();
    assert_eq!(super::unproven_new_root(&ctx, &root), None);
}
