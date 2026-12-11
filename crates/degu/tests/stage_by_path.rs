//! The path-based lifecycle, and the route that decides when it applies.
//!
//! NFS and Lustre refuse `RENAME_NOREPLACE` and report no certified backend, and
//! neither can be arranged here, so debug-only seams stand in for them: one forces
//! the rename fallback, one makes the account's anchor impossible, one names the
//! sources that cannot be sealed, and on macOS one stands in for file handles.
//! Permanent deletion is covered here because the real filesystems have only run the
//! reversible half.

#[path = "support/mod.rs"]
mod support;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CLAIMS: &str = "DEGU_INTEGRATION_TEST_NO_RENAME_FLAG";
const NO_ANCHOR: &str = "DEGU_INTEGRATION_TEST_NO_ANCHOR";
const CANNOT_SEAL: &str = "DEGU_INTEGRATION_TEST_CANNOT_SEAL";
const FILE_HANDLES: &str = "DEGU_INTEGRATION_TEST_FILE_HANDLES";
const NO_HANDLES: &str = "DEGU_INTEGRATION_TEST_NO_FILE_HANDLES";

/// The legacy lifecycle under the integration anchor, with the fallback forced.
fn degu(home: &Path, state: &Path, args: &[&str]) -> Output {
    let output = support::isolated_degu()
        .env("HOME", home)
        .env("XDG_STATE_HOME", state)
        .env(CLAIMS, "1")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn make_cache(home: &Path, name: &str) -> PathBuf {
    let cache = support::platform_cache_dir(home, name);
    std::fs::create_dir_all(cache.join("http-v2/a")).unwrap();
    std::fs::write(cache.join("http-v2/a/body"), b"cached").unwrap();
    support::make_tree_non_shared_writable(home).unwrap();
    cache
}

#[test]
fn claimed_lifecycle_round_trips() {
    let home = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let cache = make_cache(home.path(), "pip");
    let inode = std::fs::metadata(&cache).unwrap().ino();

    degu(
        home.path(),
        state.path(),
        &["clean", "--only", "pip", "--yes"],
    );
    assert!(!cache.exists());
    let staged = state.path().join("degu/trash/0001-pip");
    assert_eq!(std::fs::metadata(&staged).unwrap().ino(), inode);
    // Legacy Clean's lines are the ones written before the by-path route existed,
    // and the fixtures that stand for old records rely on that shape.
    let log = std::fs::read_to_string(state.path().join("degu/ops.jsonl")).unwrap();
    assert!(log.contains("\"action\":\"trash\""), "{log}");
    assert!(!log.contains("\"moved_by_path\":true"), "{log}");

    degu(home.path(), state.path(), &["undo"]);
    assert!(!staged.exists());
    assert_eq!(std::fs::metadata(&cache).unwrap().ino(), inode);
    assert_eq!(
        std::fs::read(cache.join("http-v2/a/body")).unwrap(),
        b"cached"
    );
}

#[test]
fn claimed_purge_deletes() {
    let home = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    make_cache(home.path(), "pip");

    degu(
        home.path(),
        state.path(),
        &["clean", "--only", "pip", "--yes"],
    );
    let staged = state.path().join("degu/trash/0001-pip");
    assert!(staged.exists());
    degu(home.path(), state.path(), &["trash", "purge", "--yes"]);
    assert!(!staged.exists());

    let cache = make_cache(home.path(), "pip");
    degu(
        home.path(),
        state.path(),
        &["clean", "--only", "pip", "--purge", "--yes"],
    );
    assert!(!cache.exists());
    assert_eq!(
        std::fs::read_dir(state.path().join("degu/trash"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name() != ".claims")
            .count(),
        0
    );
}

/// An account whose filesystems cannot hold an anchor at all.
struct Anchorless {
    home: tempfile::TempDir,
    state: tempfile::TempDir,
    no_handles: Option<&'static str>,
}

impl Anchorless {
    fn new() -> Self {
        let this = Self {
            home: tempfile::tempdir().unwrap(),
            state: tempfile::tempdir().unwrap(),
            no_handles: None,
        };
        for directory in [this.home.path(), this.state.path()] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        this
    }

    /// Home and state under no shared directory this user owns. A source then routes
    /// to `.degu-trash`, as one on another mount does, and `/var/tmp` is how to get
    /// that from one mount: nobody owns it who would run this. Running as its owner
    /// there is nothing to show.
    fn apart() -> Option<Self> {
        let shared = Path::new("/var/tmp");
        if std::fs::metadata(shared).ok()?.uid() == rustix::process::geteuid().as_raw() {
            return None;
        }
        let this = Self {
            home: tempfile::tempdir_in(shared).ok()?,
            state: tempfile::tempdir_in(shared).ok()?,
            no_handles: None,
        };
        for directory in [this.home.path(), this.state.path()] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Some(this)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(self.state.path(), args).output().unwrap()
    }

    fn command(&self, state: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("degu"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.home.path())
            .env("XDG_STATE_HOME", state)
            .env("XDG_CONFIG_HOME", support::isolated_config_home())
            .env("LOGNAME", support::isolated_config_home())
            .env(NO_ANCHOR, "1")
            .env(CLAIMS, "1")
            .env(FILE_HANDLES, "1")
            .args(args);
        if let Some(level) = self.no_handles {
            command.env(NO_HANDLES, level);
        }
        command
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn refused(&self, args: &[&str], reason: &str) {
        let output = self.run(args);
        // A whole command refused says so on stderr, and one entry refused in a report.
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "{args:?} was not refused");
        assert!(said.contains(reason), "{args:?}: {said}");
    }

    fn staged(&self) -> PathBuf {
        self.state.path().join("degu/trash/0001-pip")
    }

    /// As if a root's registration went missing, or was forgotten while it was unmounted.
    fn forget_roots(&self) {
        std::fs::write(self.state.path().join("degu/trashroots"), b"").unwrap();
    }

    /// Something at the lock's name that cannot be opened as one.
    fn block_root_lock(&self) {
        let lock = self.home.path().join(".degu-trash.lock");
        if lock.exists() {
            std::fs::rename(&lock, self.home.path().join("lock-aside")).unwrap();
        }
        std::fs::create_dir(lock).unwrap();
    }

    /// A cross-mount root this account has registered, as a clean would have left it.
    fn register_root(&self) -> PathBuf {
        let root = std::fs::canonicalize(self.home.path())
            .unwrap()
            .join(".degu-trash");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let degu = self.state.path().join("degu");
        std::fs::create_dir_all(&degu).unwrap();
        support::make_tree_non_shared_writable(self.state.path()).unwrap();
        std::fs::write(
            degu.join("trashroots"),
            format!("{}\n", serde_json::to_string(&root).unwrap()),
        )
        .unwrap();
        root
    }

    fn ops(&self) -> PathBuf {
        self.state.path().join("degu/ops.jsonl")
    }

    /// Rewrite every op log line through `edit`, as another environment might have.
    fn edit_ops(&self, edit: impl Fn(&mut serde_json::Value)) {
        edit_log(&self.ops(), edit);
    }

    /// Whether this filesystem gave the last entry a handle. Overlay does not, and
    /// what follows from having one cannot be shown there.
    fn has_handles(&self) -> bool {
        handle_recorded(&self.ops())
    }

    /// Mutations are refused, for the reason given, and the object stays.
    fn stranded(&self, object: &Path, reason: &str) {
        self.refused(&["clean", "--only", "pip", "--yes"], reason);
        self.refused(&["undo"], reason);
        self.refused(&["trash", "purge", "--yes"], reason);
        let doctor = self.run(&["doctor", "--json"]);
        assert!(!doctor.status.success());
        let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
        assert_eq!(report["status"], "recovery_required", "{report:#}");
        assert!(
            object.symlink_metadata().is_ok(),
            "{object:?} must stay where it is"
        );
    }
}

fn edit_log(log: &Path, edit: impl Fn(&mut serde_json::Value)) {
    let text = std::fs::read_to_string(log).unwrap();
    let mut lines = String::new();
    for line in text.lines() {
        let mut record: serde_json::Value = serde_json::from_str(line).unwrap();
        edit(&mut record);
        lines.push_str(&record.to_string());
        lines.push('\n');
    }
    std::fs::write(log, lines).unwrap();
}

/// Whether the last record has a handle. On macOS the stand-in always gives one, so
/// there a record without one means staging stopped recording it.
fn handle_recorded(log: &Path) -> bool {
    let text = std::fs::read_to_string(log).unwrap();
    let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    let recorded = last["object_handle"].is_object() && last["parent_handle"].is_object();
    assert!(recorded || !cfg!(target_vendor = "apple"), "{last:#}");
    recorded
}

/// Leave the log as a crash between the move and its final record would.
fn keep_pending_line(log: &Path) {
    let text = std::fs::read_to_string(log).unwrap();
    let pending = text.lines().next().unwrap();
    assert!(pending.contains("\"outcome\":\"pending\""), "{pending}");
    std::fs::write(log, format!("{pending}\n")).unwrap();
}

/// What a reused inode number looks like to a log: the identity it recorded still
/// reads back, and the handle does not.
fn forge_handle(record: &mut serde_json::Value) {
    if record["object_handle"].is_object() {
        record["object_handle"]["hex"] = "00".into();
    }
}

/// Make every record in the log older than the seven days expiry waits for.
fn age_records(record: &mut serde_json::Value) {
    record["ts"] = "2020-01-01T00:00:00Z".into();
}

#[test]
fn anchorless_account_needs_no_setup() {
    let account = Anchorless::new();
    let report: serde_json::Value =
        serde_json::from_str(&account.ok(&["doctor", "--json"])).unwrap();
    assert_eq!(report["status"], "path_based", "{report:#}");
    assert!(account.ok(&["init"]).contains("No setup needed"));
    assert!(!account.state.path().join("degu/sealed-staging").exists());
}

#[test]
fn anchorless_preview_matches_clean() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    let preview: serde_json::Value =
        serde_json::from_str(&account.ok(&["clean", "-n", "--only", "pip", "--json"])).unwrap();
    assert_eq!(
        preview["staging_preflight"][0]["status"], "path_based",
        "{preview:#}"
    );

    account.ok(&["clean", "--only", "pip", "--yes"]);
    assert!(!cache.exists());
    assert!(account.staged().is_dir());
    let record: serde_json::Value = serde_json::from_str(
        std::fs::read_to_string(account.ops())
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(record["moved_by_path"], true, "{record:#}");

    account.ok(&["undo"]);
    assert_eq!(
        std::fs::read(cache.join("http-v2/a/body")).unwrap(),
        b"cached"
    );
}

/// A job that held the tree open keeps writing into it after the move. That moves
/// the root's ctime, and the entry is still the one that was staged.
#[test]
fn late_write_still_restores() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    std::fs::write(account.staged().join("late"), b"written after the move").unwrap();

    account.ok(&["undo"]);
    assert_eq!(
        std::fs::read(cache.join("late")).unwrap(),
        b"written after the move"
    );
}

/// Another client numbers its devices for itself, so a record staged there names a
/// device this node has never heard of, and the parent's too.
#[test]
fn other_device_still_restores() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    account.edit_ops(|record| {
        for field in ["expected_identity", "destination_parent"] {
            if record[field].is_object() {
                record[field]["device"] = 4242.into();
            }
        }
    });

    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// What is relaxed is the ctime and the device. A different object at the entry's
/// path is still not the object that was staged, and nothing gets restored over it.
#[test]
fn replaced_entry_stays_refused() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    std::fs::rename(account.staged(), account.state.path().join("moved-aside")).unwrap();
    std::fs::create_dir(account.staged()).unwrap();

    account.stranded(&account.staged(), "not shown by this account's log");
    assert!(!cache.exists());
}

/// A handle is what tells an object from one that took over its inode number. With
/// the inode the same and the handle not, the log vouches for nothing.
#[test]
fn reused_inode_strands_account() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    account.edit_ops(forge_handle);

    account.stranded(&account.staged(), "not shown by this account's log");
    assert!(!cache.exists());
}

/// The directory an entry goes back into is held to its handle too, so a new one made
/// at the same path gets nothing put in it.
#[test]
fn replaced_parent_refuses() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    let parent = cache.parent().unwrap();
    std::fs::rename(parent, account.home.path().join("parent-aside")).unwrap();
    std::fs::create_dir_all(parent).unwrap();

    let output = account.run(&["undo"]);
    assert!(!output.status.success());
    assert!(!cache.exists());
    assert!(account.staged().is_dir());
}

/// A crash can leave only the pending line. It is compared by handle too, so another
/// node numbering the device differently does not stop the restore.
#[test]
fn pending_other_device_restores() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    keep_pending_line(&account.ops());
    account.edit_ops(|record| {
        for field in ["expected_identity", "destination_parent"] {
            if record[field].is_object() {
                record[field]["device"] = 4242.into();
            }
        }
    });

    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// An object the log says nothing about may be sealed, and the absence of a sealed
/// record is not evidence: its projection may be what went missing.
#[test]
fn unrecorded_object_strands_account() {
    let account = Anchorless::new();
    make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.ok(&["undo"]);
    let unrecorded = account.state.path().join("degu/trash/0009-other");
    std::fs::create_dir(&unrecorded).unwrap();

    account.stranded(&unrecorded, "not shown by this account's log");
}

/// With no log at all, nothing in the trash has been shown to be anything.
#[test]
fn missing_log_strands_account() {
    let account = Anchorless::new();
    make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    std::fs::rename(account.ops(), account.state.path().join("ops-aside")).unwrap();

    account.stranded(&account.staged(), "not shown by this account's log");
}

/// A line that cannot be read may be the one that says otherwise, so reading on past
/// it, which is fine for a report, is not good enough to authorize a mutation.
#[test]
fn corrupt_line_strands_account() {
    for garbage in [&b"{\"not\": \"a record\"}\n"[..], &b"\xff\xfe\n"[..]] {
        let account = Anchorless::new();
        make_cache(account.home.path(), "pip");
        account.ok(&["clean", "--only", "pip", "--yes"]);
        let mut log = std::fs::read(account.ops()).unwrap();
        log.extend_from_slice(garbage);
        std::fs::write(account.ops(), log).unwrap();

        account.stranded(&account.staged(), "could not be read to rule out");
    }
}

/// A torn line from an old crash proves nothing about an empty trash, so looking at
/// the account stays possible. A clean is another matter: every undo after it would
/// have to read past that line, so it stops first, with nothing moved, and what it
/// says to do works.
#[test]
fn corrupt_line_stops_clean() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.ok(&["undo"]);
    let mut log = std::fs::read(account.ops()).unwrap();
    log.extend_from_slice(b"{\"torn\"\n");
    std::fs::write(account.ops(), log).unwrap();

    account.ok(&["doctor", "--json"]);
    account.ok(&["clean", "-n", "--only", "pip"]);
    account.refused(&["clean", "--only", "pip", "--yes"], "aside");
    assert!(cache.exists());

    std::fs::rename(account.ops(), account.state.path().join("ops-aside")).unwrap();
    account.ok(&["clean", "--only", "pip", "--yes"]);
    assert!(!cache.exists());
    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// A line saying the last entry of this name was restored says nothing about an
/// object that has that name now.
#[test]
fn restored_line_proves_nothing() {
    let account = Anchorless::new();
    make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.ok(&["undo"]);
    std::fs::create_dir(account.staged()).unwrap();

    account.stranded(&account.staged(), "not shown by this account's log");
}

/// Not even when it is the same object, carrying the handle the line names. The log
/// says this object left the trash, so it says nothing about how it got back.
#[test]
fn restored_object_proves_nothing() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.ok(&["undo"]);
    std::fs::rename(&cache, account.staged()).unwrap();

    account.stranded(&account.staged(), "not shown by this account's log");
}

/// The same state directory reached by another spelling is the same log and the same
/// trash. A scratch path that is a symlink on some login nodes reads this way, and
/// the entry it staged is still shown by the line that spelled it differently.
#[test]
fn state_spelling_changes() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    let link = account.home.path().join("state-link");
    std::os::unix::fs::symlink(account.state.path(), &link).unwrap();
    let staged = account
        .command(&link, &["clean", "--only", "pip", "--yes"])
        .output()
        .unwrap();
    assert!(staged.status.success(), "{staged:?}");
    let text = std::fs::read_to_string(account.ops()).unwrap();
    assert!(text.contains("state-link"), "{text}");

    account.ok(&["doctor", "--json"]);
    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// A root registered under this state directory counts: its objects are listed and
/// need the same evidence, and one this log knows nothing of is refused.
#[test]
fn registered_root_needs_evidence() {
    let account = Anchorless::new();
    make_cache(account.home.path(), "pip");
    let root = account.register_root();
    let other = root.join("0001-from-elsewhere");
    std::fs::create_dir(&other).unwrap();

    account.stranded(&other, "not shown by this account's log");
}

/// What the gate lists is the roots this account has registered, and a log line can
/// name another, with the registration lost or forgotten while the root was unmounted.
/// So undo asks of each entry it picks. A line with no marker may be the projection of
/// a sealed entry, and moving that would go around the WAL.
#[test]
fn unlisted_sealed_line_stays() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.edit_ops(|record| {
        record.as_object_mut().unwrap().remove("moved_by_path");
    });
    account.forget_roots();
    let entry = account.home.path().join(".degu-trash/0001-pip");

    account.ok(&["doctor", "--json"]);
    account.refused(&["undo"], "was not staged by path");
    assert!(entry.is_dir());
    assert!(!cache.exists());
}

/// Authorizing needs the whole log there too: a bad line may say something about it.
#[test]
fn unlisted_needs_whole_log() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.forget_roots();
    let mut log = std::fs::read(account.ops()).unwrap();
    log.extend_from_slice(b"{\"torn\"\n");
    std::fs::write(account.ops(), log).unwrap();

    account.refused(&["undo"], "is corrupt");
    assert!(!cache.exists());
}

/// A line that does vouch for its entry restores, once it holds that root's lock. It
/// had no chance of taking it at the session start, not knowing the root.
#[test]
fn unlisted_entry_takes_lock() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    account.forget_roots();
    let held = std::fs::File::create(account.home.path().join(".degu-trash.lock")).unwrap();
    held.try_lock().unwrap();

    account.refused(&["undo"], "holds the lock on trash root");
    assert!(!cache.exists());

    drop(held);
    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// `trash purge` chooses from what it lists, so naming an entry in a root this account
/// does not know gets nowhere near it. Nothing in the log can talk it round.
#[test]
fn named_purge_stays_listed() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.forget_roots();
    let entry = std::fs::canonicalize(account.home.path())
        .unwrap()
        .join(".degu-trash/0001-pip");

    account.refused(
        &[
            "trash",
            "purge",
            "--yes",
            "--entry",
            entry.to_str().unwrap(),
        ],
        "not a managed entry",
    );
    assert!(entry.is_dir());
}

/// A log line can spell a root another way than the registry does, through a symlink a
/// scratch path has on some nodes. It is still one lock, and a second open of the file
/// would refuse this session against itself.
#[test]
fn root_spelling_changes() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    let link = account.state.path().join("home-link");
    std::os::unix::fs::symlink(account.home.path(), &link).unwrap();
    let spelled = link.join(".degu-trash/0001-pip");
    account.edit_ops(|record| {
        if record["trash_entry"].is_string() {
            record["trash_entry"] = spelled.to_str().unwrap().into();
        }
    });

    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// A root that cannot be locked is no reason to stop a session that does nothing there,
/// but nothing happens in it either. Without the lock a restore's source is not private,
/// and another node could be reusing the name it is about to unlink.
#[test]
fn unlockable_root_stops_work() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.block_root_lock();
    let entry = account.home.path().join(".degu-trash/0001-pip");
    let reason = "failed to open trash root lock";

    account.refused(&["undo"], reason);
    assert!(!cache.exists());
    assert!(entry.is_dir());
    account.refused(&["trash", "purge", "--yes"], reason);
    assert!(entry.is_dir());
    account.edit_ops(age_records);
    let other = make_cache(account.home.path(), "go-build");
    let output = account.run(&["clean", "--only", "go-build", "--yes"]);
    assert!(!output.status.success());
    assert!(entry.is_dir(), "expiry went ahead with no lock");
    assert!(other.exists(), "staged into a root it could not lock");
}

/// And one that has nothing to do with this clean does not get in its way.
#[test]
fn unused_unlockable_root_passes() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.register_root();
    std::fs::create_dir(account.home.path().join(".degu-trash.lock")).unwrap();

    account.ok(&["clean", "--only", "pip", "--yes"]);
    assert!(account.staged().is_dir());
    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// With no handle a clean and an undo still work, the object held to its exact identity
/// and its directory to its birth time.
#[test]
fn no_handle_round_trips() {
    let mut account = Anchorless::new();
    account.no_handles = Some("handles");
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    let text = std::fs::read_to_string(account.ops()).unwrap();
    assert!(!text.contains("object_handle"), "{text}");
    assert!(text.contains("parent_handle"), "{text}");
    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// A directory with neither handle nor birth time could not be told from a later one
/// at its path. Staging would leave an undo that has to refuse, so it does not start.
#[test]
fn no_generation_stays_put() {
    let mut account = Anchorless::new();
    account.no_handles = Some("generations");
    let cache = make_cache(account.home.path(), "pip");

    let output = account.run(&["clean", "--only", "pip", "--yes"]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{said}");
    assert!(said.contains("no file handle or birth time"), "{said}");
    assert!(cache.join("http-v2/a/body").is_file());
}

/// Device and inode are not enough for the directory, on a record with no generation.
#[test]
fn missing_parent_handle_refuses() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    if !account.has_handles() {
        return;
    }
    account.edit_ops(|record| {
        record.as_object_mut().unwrap().remove("parent_handle");
    });

    let output = account.run(&["undo"]);
    assert!(!output.status.success());
    assert!(!cache.exists());
    assert!(account.staged().is_dir());
}

/// The first clean to use a cross-mount root takes it on trust from nothing: this
/// state directory's gate has never listed it. Staying out leaves both accounts' own
/// entries restorable, where joining would strand them behind each other.
#[test]
fn new_root_proves_objects() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    let root = account.home.path().join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let foreign = root.join("0001-from-elsewhere");
    std::fs::create_dir(&foreign).unwrap();

    let output = account.run(&["clean", "--only", "pip", "--yes"]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{said}");
    assert!(said.contains("not shown by this account's log"), "{said}");
    assert!(cache.exists());
    assert!(foreign.is_dir());
    let registry = account.state.path().join("degu/trashroots");
    assert!(!std::fs::read_to_string(registry).is_ok_and(|text| text.contains(".degu-trash")));
}

/// Staging into a root takes its lock even when the session had not heard of it.
#[test]
fn first_stage_takes_lock() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    let held = std::fs::File::create(account.home.path().join(".degu-trash.lock")).unwrap();
    held.try_lock().unwrap();

    let output = account.run(&["clean", "--only", "pip", "--yes"]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{said}");
    assert!(said.contains("holds the lock on trash root"), "{said}");
    assert!(cache.exists());
}

/// All of it on a root that really is apart from the state directory.
#[test]
fn apart_root_round_trips() {
    let Some(account) = Anchorless::apart() else {
        return;
    };
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    assert!(account.home.path().join(".degu-trash/0001-pip").is_dir());
    assert!(account.home.path().join(".degu-trash.lock").is_file());
    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// A session under another state directory shares no mutation lock with this one,
/// so it is the lock beside the shared root that keeps them apart.
#[test]
fn held_root_lock_refuses() {
    let account = Anchorless::new();
    make_cache(account.home.path(), "pip");
    let root = account.register_root();
    let lock = account.home.path().join(".degu-trash.lock");
    let other_session = std::fs::File::create(&lock).unwrap();
    other_session.try_lock().unwrap();
    for args in [
        &["clean", "--only", "pip", "--yes"][..],
        &["undo"][..],
        &["trash", "purge", "--yes"][..],
    ] {
        account.refused(args, "holds the lock on trash root");
    }
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());

    drop(other_session);
    account.ok(&["clean", "--only", "pip", "--yes"]);
}

/// An older record has no marker, so it stays held to the exact identity.
#[test]
fn unmarked_record_stays_exact() {
    let home = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let cache = make_cache(home.path(), "pip");
    degu(
        home.path(),
        state.path(),
        &["clean", "--only", "pip", "--yes"],
    );
    std::fs::write(state.path().join("degu/trash/0001-pip/late"), b"late").unwrap();

    let output = support::isolated_degu()
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", state.path())
        .args(["undo"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!cache.exists());
}

/// Not seeing an anchor does not show one never existed. A store that is there says
/// otherwise, whichever command asks.
#[test]
fn visible_store_strands_account() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    std::fs::create_dir_all(account.state.path().join("degu/sealed-staging")).unwrap();
    support::make_tree_non_shared_writable(account.state.path()).unwrap();

    let doctor = account.run(&["doctor", "--json"]);
    assert!(!doctor.status.success());
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(report["status"], "recovery_required", "{report:#}");

    account.refused(&["clean", "--only", "pip", "--yes"], "sealed-staging");
    account.refused(&["undo"], "sealed-staging");
    account.refused(&["init"], "sealed-staging");
    assert!(cache.exists());
    let preview: serde_json::Value =
        serde_json::from_str(&account.ok(&["clean", "-n", "--only", "pip", "--json"])).unwrap();
    assert_ne!(
        preview["staging_preflight"][0]["status"], "path_based",
        "{preview:#}"
    );
}

/// An entry the log does not say was moved by path may be sealed. Whatever staged it
/// has an authority this session cannot see, so this session keeps its hands off.
#[test]
fn unmarked_entry_strands_account() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.edit_ops(|record| {
        record.as_object_mut().unwrap().remove("moved_by_path");
    });

    account.stranded(&account.staged(), "not shown by this account's log");
    assert!(!cache.exists());
}

/// A name is reused once its entry is gone. Lines from before the marker existed,
/// about an entry long since restored, say nothing about the entry there now.
#[test]
fn old_line_leaves_reused_name() {
    let account = Anchorless::new();
    let cache = make_cache(account.home.path(), "pip");
    account.ok(&["clean", "--only", "pip", "--yes"]);
    account.ok(&["undo"]);
    account.edit_ops(|record| {
        record.as_object_mut().unwrap().remove("moved_by_path");
    });

    account.ok(&["clean", "--only", "pip", "--yes"]);
    assert!(account.staged().is_dir());
    account.ok(&["undo"]);
    assert!(cache.join("http-v2/a/body").is_file());
}

/// A long name has to be refused before anything moves, on this route as on the
/// sealed one. It used to be asked only after the backend, which refused first.
#[test]
fn long_name_refused_by_path() {
    let account = Anchorless::new();
    let cache = account.home.path().join("p".repeat(252));
    std::fs::create_dir_all(cache.join("http-v2/a")).unwrap();
    std::fs::write(cache.join("http-v2/a/body"), b"cached").unwrap();
    std::fs::write(
        cache.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    support::make_tree_non_shared_writable(account.home.path()).unwrap();
    let output = Command::new(assert_cmd::cargo::cargo_bin("degu"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", account.home.path())
        .env("XDG_STATE_HOME", account.state.path())
        .env("XDG_CONFIG_HOME", support::isolated_config_home())
        .env("LOGNAME", support::isolated_config_home())
        .env(NO_ANCHOR, "1")
        .env("PIP_CACHE_DIR", &cache)
        .args(["clean", "-n", "--only", "pip", "--json"])
        .output()
        .unwrap();
    let preview: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        preview["staging_preflight"][0]["kind"], "trash_name_too_long",
        "{preview:#}"
    );
}

/// An account with a sealed store and a source that cannot be sealed.
struct Mixed {
    home: tempfile::TempDir,
    state: tempfile::TempDir,
    anchor: PathBuf,
    no_handles: Option<&'static str>,
}

impl Mixed {
    fn new() -> Option<Self> {
        let home = tempfile::tempdir().unwrap();
        support::require_sealed_fixture_backend(home.path())?;
        let state = tempfile::tempdir_in(home.path()).unwrap();
        let anchor = state.path().join("degu-integration-activation-anchor");
        std::fs::create_dir_all(&anchor).unwrap();
        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();
        let anchor = std::fs::canonicalize(&anchor).unwrap();
        Some(Self {
            home,
            state,
            anchor,
            no_handles: None,
        })
    }

    /// As [`Anchorless::apart`]: a source routes to `.degu-trash`, with the anchor and
    /// the store where they are.
    fn apart() -> Option<Self> {
        let shared = Path::new("/var/tmp");
        if std::fs::metadata(shared).ok()?.uid() == rustix::process::geteuid().as_raw() {
            return None;
        }
        let home = tempfile::tempdir_in(shared).ok()?;
        let state = tempfile::tempdir_in(shared).ok()?;
        support::require_sealed_fixture_backend(state.path())?;
        let anchor = state.path().join("degu-integration-activation-anchor");
        std::fs::create_dir_all(&anchor).unwrap();
        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();
        // A parent the ambient umask left group-writable could rename the anchor.
        support::make_tree_non_shared_writable(state.path()).unwrap();
        let anchor = std::fs::canonicalize(&anchor).unwrap();
        Some(Self {
            home,
            state,
            anchor,
            no_handles: None,
        })
    }

    fn seed(&self, name: &str) -> PathBuf {
        let cache = support::platform_cache_dir(self.home.path(), name);
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("blob.bin"), vec![0u8; 4096]).unwrap();
        support::make_tree_non_shared_writable(self.home.path()).unwrap();
        // Findings carry canonical paths, and the seam compares against those.
        std::fs::canonicalize(cache).unwrap()
    }

    /// Cleans and checks each location took the route this test is about, so a
    /// fixture that drifted to one route cannot pass for testing the other.
    fn clean(&self, by_path: &Path, sources: &[&str], expected: &[(&Path, &str)]) {
        let mut args = vec!["clean", "--yes"];
        for source in sources {
            args.extend(["--only", source]);
        }
        let report = self.run(by_path, &args);
        for (path, authority) in expected {
            let row = report["executed"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["path"].as_str() == path.to_str())
                .unwrap_or_else(|| panic!("{path:?} not in {report:#}"));
            assert_eq!(row["restore_authority"], *authority, "{report:#}");
        }
    }

    fn run(&self, by_path: &Path, args: &[&str]) -> serde_json::Value {
        let output = self.output(by_path, args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn undo_output(&self, by_path: &Path) -> Output {
        self.output(by_path, &["undo"])
    }

    /// As a filesystem that gives no handle: overlay, or a FUSE mount.
    fn without_handles(mut self) -> Self {
        self.no_handles = Some("handles");
        self
    }

    fn output(&self, by_path: &Path, args: &[&str]) -> Output {
        self.command(by_path, args).arg("--json").output().unwrap()
    }

    /// What a clean says before it runs, in the form a person reads.
    fn said(&self, by_path: &Path, args: &[&str]) -> String {
        let output = self.command(by_path, args).output().unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn command(&self, by_path: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("degu"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.home.path())
            .env("XDG_STATE_HOME", self.state.path())
            .env("XDG_CONFIG_HOME", support::isolated_config_home())
            .env("LOGNAME", support::isolated_config_home())
            .env("DEGU_INTEGRATION_TEST_ANCHOR", &self.anchor)
            .env(CANNOT_SEAL, by_path)
            .env(FILE_HANDLES, "1")
            .args(args);
        if let Some(level) = self.no_handles {
            command.env(NO_HANDLES, level);
        }
        command
    }

    fn ops(&self) -> PathBuf {
        self.state.path().join("degu/ops.jsonl")
    }

    fn undo(&self, by_path: &Path) -> Vec<String> {
        let report = self.run(by_path, &["undo"]);
        report["restored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["path"].as_str().unwrap().to_owned())
            .collect()
    }
}

/// One clean, two routes: each moves as a group of its own, because an undo answers
/// to one authority at a time, and both come back.
#[test]
fn mixed_clean_restores_both() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let sealed = account.seed("pip");
    let by_path = account.seed("go-build");
    account.clean(
        &by_path,
        &["pip", "go-build"],
        &[(&sealed, "seal_wal"), (&by_path, "operation_log")],
    );
    assert!(!sealed.exists());
    assert!(!by_path.exists());

    let first = account.undo(&by_path);
    assert_eq!(first.len(), 1, "{first:?}");
    let second = account.undo(&by_path);
    assert_eq!(second.len(), 1, "{second:?}");
    assert!(sealed.join("blob.bin").is_file());
    assert!(by_path.join("blob.bin").is_file());
}

/// The plan's sentence promises the seal's guarantees for what is sealed and for
/// nothing else. It used to follow the session, so a plan with a location moved by
/// path said legacy cleanup could not delete it, and a purge of one claimed
/// object-bound authority.
#[test]
fn plan_sentence_follows_routes() {
    let Some(account) = Mixed::new() else {
        return;
    };
    const SEALED_ONLY: &str = "Legacy path-based cleanup cannot delete it.";
    const SEALED_PART: &str = "Legacy path-based cleanup cannot delete the sealed locations.";
    let by_path = account.seed("go-build");
    account.seed("pip");

    let said = account.said(&by_path, &["clean", "--yes", "--only", "pip"]);
    assert!(said.contains(SEALED_ONLY), "{said}");

    account.seed("pip");
    let args = ["clean", "--yes", "--only", "pip", "--only", "go-build"];
    let said = account.said(&by_path, &args);
    assert!(said.contains(SEALED_PART), "{said}");
    assert!(!said.contains(SEALED_ONLY), "{said}");

    account.seed("go-build");
    let said = account.said(&by_path, &["clean", "--yes", "--only", "go-build"]);
    assert!(said.contains("restorable with degu undo"), "{said}");
    assert!(!said.contains("Legacy path-based cleanup"), "{said}");

    account.seed("go-build");
    let args = ["clean", "--purge", "--yes", "--only", "go-build"];
    let said = account.said(&by_path, &args);
    assert!(
        said.contains("staged and permanently deleted; not restorable."),
        "{said}"
    );
    assert!(!said.contains("object-bound"), "{said}");

    account.seed("pip");
    let said = account.said(&by_path, &["clean", "--purge", "--yes", "--only", "pip"]);
    assert!(
        said.contains(
            "sealed, staged, and permanently deleted through exact object-bound authority"
        ),
        "{said}"
    );
}

/// Undo restores the newest group whichever authority holds it. Going to the WAL
/// first would skip a newer group moved by path.
#[test]
fn undo_takes_newest_group() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    let sealed = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&sealed, "seal_wal")]);
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);

    account.undo(&by_path);
    assert!(
        by_path.exists(),
        "the newer group moved by path comes first"
    );
    assert!(!sealed.exists());
    account.undo(&by_path);
    assert!(sealed.exists());
}

/// Which came last is what the log says, under the lock. The ids carry each node's
/// clock, and this one ran behind the node that staged first.
#[test]
fn slow_clock_stays_newest() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    let sealed = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&sealed, "seal_wal")]);
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    edit_log(&account.ops(), |record| {
        let group = record["reclamation_id"].as_str().unwrap_or_default();
        if group.ends_with("-path") {
            record["reclamation_id"] = "1-1-path".into();
        }
    });

    account.undo(&by_path);
    assert!(by_path.exists(), "the group staged last comes first");
    assert!(!sealed.exists());
}

/// With the anchor there, the gate that strands an anchorless account does not run,
/// and the comparison itself has to hold: same inode, other handle, not the object.
/// So undo will not restore it, and expiry will not delete it.
#[test]
fn reused_inode_stays_put() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    if !handle_recorded(&account.ops()) {
        return;
    }
    edit_log(&account.ops(), forge_handle);
    let entry = staged_entry(&account.ops());

    let refused = account.undo_output(&by_path);
    assert!(!by_path.exists(), "{refused:?}");
    assert!(entry.exists());

    edit_log(&account.ops(), age_records);
    let pip = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&pip, "seal_wal")]);
    assert!(
        entry.exists(),
        "expiry deleted an object it could not identify"
    );
}

/// Nothing but the exact identity to go on, and a rename that moved the ctime, so a
/// pending line cannot say whether this is the object or one holding its inode number
/// since. It stays ambiguous: undo will not restore it and expiry will not delete it.
#[test]
fn no_handle_pending_stays() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let account = account.without_handles();
    let by_path = account.seed("go-build");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    let entry = staged_entry(&account.ops());
    keep_pending_line(&account.ops());

    let refused = account.undo_output(&by_path);
    assert!(!by_path.exists(), "{refused:?}");
    assert!(entry.exists());

    edit_log(&account.ops(), age_records);
    let pip = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&pip, "seal_wal")]);
    assert!(entry.exists(), "expiry took an ambiguous entry as staged");
}

/// The same with the inode really coming back, which is what the rule is for.
#[cfg(target_os = "linux")]
#[test]
fn pending_inode_returns() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let account = account.without_handles();
    let by_path = account.seed("go-build");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    let entry = staged_entry(&account.ops());
    keep_pending_line(&account.ops());
    if !take_over_inode(&entry, account.state.path()) {
        return;
    }
    std::fs::write(entry.join("successor"), b"not what was staged").unwrap();

    let refused = account.undo_output(&by_path);
    assert!(!by_path.exists(), "{refused:?}");

    edit_log(&account.ops(), age_records);
    let pip = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&pip, "seal_wal")]);
    assert_eq!(
        std::fs::read(entry.join("successor")).unwrap(),
        b"not what was staged"
    );
}

/// The directory it restores into, gone and replaced by one holding its inode number.
/// With no handle its birth time is what differs, and device and inode would not.
#[cfg(target_os = "linux")]
#[test]
fn parent_inode_returns() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let account = account.without_handles();
    let by_path = account.seed("go-build");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    let parent = by_path.parent().unwrap().to_path_buf();
    if !take_over_inode(&parent, account.state.path()) {
        return;
    }

    let refused = account.undo_output(&by_path);
    assert!(!by_path.exists(), "{refused:?}");
    assert!(staged_entry(&account.ops()).exists());
}

/// A sealed entry in a cross-mount root needs that root's lock too, for an undo and for
/// a purge, and gets on with both once it can have it.
#[test]
fn sealed_needs_root_lock() {
    let Some(account) = Mixed::apart() else {
        return;
    };
    let by_path = account.seed("go-build");
    let sealed = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&sealed, "seal_wal")]);
    let lock = account.home.path().join(".degu-trash.lock");
    std::fs::rename(&lock, account.home.path().join("lock-aside")).unwrap();
    std::fs::create_dir(&lock).unwrap();

    let refused = account.undo_output(&by_path);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(!sealed.exists());
    let refused = account.output(&by_path, &["trash", "purge", "--yes"]);
    assert!(!refused.status.success(), "{refused:?}");
    let entry = staged_entry(&account.ops());
    assert!(entry.exists());

    std::fs::rename(&lock, account.home.path().join("lock-dir-aside")).unwrap();
    account.undo(&by_path);
    assert!(sealed.exists());
}

/// An anchor that exists says what is sealed, so a root this session has not heard of
/// has nothing to prove to it. The refusal is for an account with no anchor to ask.
#[test]
fn anchored_root_needs_nothing() {
    let Some(account) = Mixed::apart() else {
        return;
    };
    let by_path = account.seed("go-build");
    let root = std::fs::canonicalize(account.home.path())
        .unwrap()
        .join(".degu-trash");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(root.join("0001-other")).unwrap();

    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    assert!(root.join("0002-go-build").exists());
    assert!(!by_path.exists());
}

/// With only the pending line, the same: the comparison a crash leaves to reconcile
/// must not take the object found for the object staged.
#[test]
fn pending_forged_stays() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    if !handle_recorded(&account.ops()) {
        return;
    }
    let entry = staged_entry(&account.ops());
    keep_pending_line(&account.ops());
    edit_log(&account.ops(), forge_handle);

    let refused = account.undo_output(&by_path);
    assert!(!by_path.exists(), "{refused:?}");
    assert!(entry.exists());

    edit_log(&account.ops(), age_records);
    let pip = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&pip, "seal_wal")]);
    assert!(
        entry.exists(),
        "expiry took an unidentified object as staged"
    );
}

/// The same aged entry with its own handle does expire, so the test above shows the
/// comparison and not an expiry that never ran.
#[test]
fn matching_handle_expires() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    if !handle_recorded(&account.ops()) {
        return;
    }
    let entry = staged_entry(&account.ops());
    edit_log(&account.ops(), age_records);
    let pip = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&pip, "seal_wal")]);
    assert!(!entry.exists());
}

/// The same with no rewriting: the object is gone, a new one has its inode number,
/// and the handle is what tells them apart. Only a filesystem that hands numbers back
/// can show this, and ext4 does. Anything else leaves it to the rewritten record.
#[cfg(target_os = "linux")]
#[test]
fn inode_really_returns() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    if !handle_recorded(&account.ops()) {
        return;
    }
    let entry = staged_entry(&account.ops());
    if !take_over_inode(&entry, account.state.path()) {
        return;
    }
    std::fs::write(entry.join("successor"), b"not what was staged").unwrap();

    let refused = account.undo_output(&by_path);
    assert!(!by_path.exists(), "{refused:?}");

    edit_log(&account.ops(), age_records);
    let pip = account.seed("pip");
    account.clean(&by_path, &["pip"], &[(&pip, "seal_wal")]);
    assert_eq!(
        std::fs::read(entry.join("successor")).unwrap(),
        b"not what was staged"
    );
}

/// Replaces `entry` with a new directory holding the same inode number, if this
/// filesystem will hand it back. The other numbers tried go somewhere out of the way.
#[cfg(target_os = "linux")]
fn take_over_inode(entry: &Path, aside: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let inode = entry.symlink_metadata().unwrap().ino();
    // The point of the fixture: the staged object has to really be gone.
    #[allow(clippy::disallowed_methods)]
    std::fs::remove_dir_all(entry).unwrap();
    let trial = entry.with_file_name("trial");
    for attempt in 0..4096 {
        std::fs::create_dir(&trial).unwrap();
        if trial.symlink_metadata().unwrap().ino() == inode {
            std::fs::rename(&trial, entry).unwrap();
            return true;
        }
        std::fs::rename(&trial, aside.join(format!("spacer-{attempt}"))).unwrap();
    }
    false
}

fn staged_entry(log: &Path) -> PathBuf {
    let text = std::fs::read_to_string(log).unwrap();
    let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    PathBuf::from(last["trash_entry"].as_str().unwrap())
}

/// And the other way about: a newer sealed group still comes before an older group
/// moved by path.
#[test]
fn undo_takes_newest_sealed() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    let sealed = account.seed("pip");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    account.clean(&by_path, &["pip"], &[(&sealed, "seal_wal")]);

    account.undo(&by_path);
    assert!(sealed.exists());
    assert!(!by_path.exists());
    account.undo(&by_path);
    assert!(by_path.exists());
}

/// A location on a filesystem with no birth time cannot produce a strong identity.
/// That is no reason to block it beside an unrelated sealed entry.
#[test]
fn sealed_entry_leaves_path_entry() {
    let Some(account) = Mixed::new() else {
        return;
    };
    let by_path = account.seed("go-build");
    let sealed = account.seed("pip");
    account.clean(&by_path, &["go-build"], &[(&by_path, "operation_log")]);
    account.clean(&by_path, &["pip"], &[(&sealed, "seal_wal")]);

    let report = account.run(&by_path, &["trash", "list"]);
    assert_eq!(
        report["entries"].as_array().map(Vec::len),
        Some(2),
        "{report:#}"
    );
    account.undo(&by_path);
    let restored = account.undo(&by_path);
    assert_eq!(restored.len(), 1, "{restored:?}");
    assert!(by_path.join("blob.bin").is_file());
}
