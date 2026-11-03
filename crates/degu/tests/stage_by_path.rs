//! The path-based lifecycle, and the route that decides when it applies.
//!
//! NFS and Lustre refuse `RENAME_NOREPLACE` and report no certified backend, and
//! neither can be arranged here, so three debug-only seams stand in for them: one
//! forces the rename fallback, one makes the account's anchor impossible, and one
//! names the sources that cannot be sealed. Permanent deletion is covered here
//! because the real filesystems have only run the reversible half.

#[path = "support/mod.rs"]
mod support;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CLAIMS: &str = "DEGU_INTEGRATION_TEST_RENAME_CLAIMS";
const NO_ANCHOR: &str = "DEGU_INTEGRATION_TEST_NO_ANCHOR";
const CANNOT_SEAL: &str = "DEGU_INTEGRATION_TEST_CANNOT_SEAL";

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
}

impl Anchorless {
    fn new() -> Self {
        let this = Self {
            home: tempfile::tempdir().unwrap(),
            state: tempfile::tempdir().unwrap(),
        };
        for directory in [this.home.path(), this.state.path()] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        this
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(assert_cmd::cargo::cargo_bin("degu"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.home.path())
            .env("XDG_STATE_HOME", self.state.path())
            .env("XDG_CONFIG_HOME", support::isolated_config_home())
            .env("LOGNAME", support::isolated_config_home())
            .env(NO_ANCHOR, "1")
            .env(CLAIMS, "1")
            .args(args)
            .output()
            .unwrap()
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
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?} was not refused");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
    }

    fn staged(&self) -> PathBuf {
        self.state.path().join("degu/trash/0001-pip")
    }

    fn ops(&self) -> PathBuf {
        self.state.path().join("degu/ops.jsonl")
    }

    /// Rewrite every op log line through `edit`, as another environment might have.
    fn edit_ops(&self, edit: impl Fn(&mut serde_json::Value)) {
        let text = std::fs::read_to_string(self.ops()).unwrap();
        let mut lines = String::new();
        for line in text.lines() {
            let mut record: serde_json::Value = serde_json::from_str(line).unwrap();
            edit(&mut record);
            lines.push_str(&record.to_string());
            lines.push('\n');
        }
        std::fs::write(self.ops(), lines).unwrap();
    }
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

    let output = account.run(&["undo"]);
    assert!(!output.status.success());
    assert!(!cache.exists());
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

    account.refused(&["undo"], "not staged by path");
    account.refused(&["trash", "purge", "--yes"], "not staged by path");
    let doctor = account.run(&["doctor", "--json"]);
    assert!(!doctor.status.success());
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(report["status"], "recovery_required", "{report:#}");
    assert!(account.staged().is_dir());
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
        let output = Command::new(assert_cmd::cargo::cargo_bin("degu"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.home.path())
            .env("XDG_STATE_HOME", self.state.path())
            .env("XDG_CONFIG_HOME", support::isolated_config_home())
            .env("LOGNAME", support::isolated_config_home())
            .env("DEGU_INTEGRATION_TEST_ANCHOR", &self.anchor)
            .env(CANNOT_SEAL, by_path)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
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
    std::thread::sleep(std::time::Duration::from_millis(5));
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
    std::thread::sleep(std::time::Duration::from_millis(5));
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
    std::thread::sleep(std::time::Duration::from_millis(5));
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
