//! `degu doctor` against a real account's real store, through the binary.
//!
//! Doctor deliberately ignores every test seam for its authority, so nothing else in
//! the suite can put an activated store in front of it. This test takes over an
//! account's `~/.local/state/degu` and `~/.cache`, so it runs only in an account made
//! to be thrown away: `tests/doctor_account.sh` makes one and is what CI runs. Run
//! anywhere else it does nothing, and it refuses outright unless the home it was
//! told about is this account's home and carries the marker that script writes.

#![cfg(target_os = "linux")]

use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MARKER: &str = ".degu-disposable-account";
/// Where a real provisioning leaves its lock, beside the anchors' parent.
const PROVISIONING_LOCK: &str = ".anchor-provisioning-lock";

struct Account {
    home: PathBuf,
    degu: PathBuf,
}

/// The account's home from the account database, the only home doctor listens to.
fn account_home() -> PathBuf {
    let uid = rustix::process::geteuid().as_raw().to_string();
    let output = Command::new("/usr/bin/getent")
        .args(["passwd", &uid])
        .output()
        .unwrap();
    assert!(output.status.success());
    let record = String::from_utf8(output.stdout).unwrap();
    PathBuf::from(record.trim_end().split(':').nth(5).unwrap())
}

impl Account {
    fn claim() -> Option<Self> {
        let home = PathBuf::from(std::env::var_os("DEGU_TEST_DISPOSABLE_HOME")?);
        assert_eq!(home, account_home(), "not this account's home");
        assert!(home.join(MARKER).is_file(), "not a disposable account");
        let degu = std::env::var_os("DEGU_TEST_BIN")
            .map_or_else(|| assert_cmd::cargo::cargo_bin("degu"), PathBuf::from);
        Some(Self { home, degu })
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.degu);
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.home);
        command
    }

    fn degu(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    fn must(&self, args: &[&str]) {
        let output = self.degu(args);
        assert!(output.status.success(), "{args:?}: {}", text(&output));
    }

    fn state(&self) -> PathBuf {
        self.home.join(".local/state/degu")
    }

    fn store(&self) -> PathBuf {
        self.state().join("sealed-staging")
    }

    fn anchor(&self) -> PathBuf {
        let uid = rustix::process::geteuid().as_raw().to_string();
        self.state().join("store-activation").join(uid)
    }

    fn cache(&self) -> PathBuf {
        self.home.join(".cache/pip")
    }

    /// Everything degu or this test put in the account, gone, sealed modes or not.
    #[allow(
        clippy::disallowed_methods,
        reason = "clears the fixture of an account made to be thrown away"
    )]
    fn reset(&self) {
        for root in [self.home.join(".local"), self.home.join(".cache")] {
            if root.exists() {
                open_every_directory(&root);
                std::fs::remove_dir_all(&root).unwrap();
            }
        }
    }

    fn make_cache(&self, directories: usize) {
        let cache = self.cache();
        for index in 0..directories {
            let directory = cache.join(format!("http-v2/{index}"));
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("body"), [index as u8; 64]).unwrap();
        }
    }

    fn doctor(&self) -> (Value, bool) {
        let output = self.degu(&["doctor", "--json"]);
        let report = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", text(&output)));
        (report, output.status.success())
    }

    /// What doctor must leave exactly as it found it.
    fn untouched(&self) -> (Vec<u8>, std::time::SystemTime, Vec<String>) {
        let wal = self.store().join(degu_core::seal::store::WAL_FILE_NAME);
        let mut names = Vec::new();
        for root in [self.store(), self.anchor(), self.state()] {
            for entry in std::fs::read_dir(root).unwrap() {
                names.push(entry.unwrap().path().display().to_string());
            }
        }
        names.sort();
        (
            std::fs::read(&wal).unwrap(),
            std::fs::metadata(&wal).unwrap().modified().unwrap(),
            names,
        )
    }
}

fn open_every_directory(root: &Path) {
    if root.symlink_metadata().unwrap().is_dir() {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        for entry in std::fs::read_dir(root).unwrap() {
            open_every_directory(&entry.unwrap().path());
        }
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn healthy_store_is_ready(account: &Account) {
    account.reset();
    account.must(&["init"]);
    account.make_cache(3);
    account.must(&["clean", "--yes", "--only", "pip"]);
    let (report, ok) = account.doctor();
    assert!(ok, "{report}");
    assert_eq!(report["status"], "ready");
    assert_eq!(report["schema_version"], 4);
    assert_eq!(report["store_transactions"], Value::Array(Vec::new()));
}

/// A sidecar that no longer verifies turns into `RecoveryRequired` on the next open,
/// which is the way the fixed binary can still get here. Doctor has to say what the
/// store then does, and must not disturb it, torn tail included.
fn blocked_store_is_reported(account: &Account) {
    account.reset();
    account.must(&["init"]);
    account.make_cache(3);
    account.must(&["clean", "--yes", "--only", "pip"]);
    let sidecar = std::fs::read_dir(account.store())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == "sidecar")
        })
        .expect("a staged tree has a sidecar");
    let mut bytes = std::fs::read(&sidecar).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&sidecar, bytes).unwrap();
    assert!(!account.degu(&["undo"]).status.success());

    let (report, ok) = account.doctor();
    assert!(!ok, "{report}");
    assert_eq!(report["status"], "recovery_required");
    let listed = &report["store_transactions"][0];
    assert_eq!(listed["state"], "recovery_required");
    assert_eq!(listed["standing"], "blocks_store");
    assert_eq!(listed["entry"], "0001-pip");
    assert_eq!(listed["id"].as_str().unwrap().len(), 32);
    let human = text(&account.degu(&["doctor"]));
    assert!(
        human.contains("blocks every clean, undo, and purge"),
        "{human}"
    );
    assert!(
        human.contains("every clean, undo, and purge on this account"),
        "{human}"
    );

    // The report is the truth about the store: all of these refuse, and listing works.
    for args in [
        &["clean", "--yes", "--only", "pip"][..],
        &["undo"],
        &["trash", "purge", "--yes"],
    ] {
        assert!(!account.degu(args).status.success(), "{args:?}");
    }
    account.must(&["trash", "list"]);

    let wal = account.store().join(degu_core::seal::store::WAL_FILE_NAME);
    let mut torn = std::fs::read(&wal).unwrap();
    torn.extend_from_slice(b"DSWL torn");
    std::fs::write(&wal, torn).unwrap();
    let before = account.untouched();
    account.doctor();
    account.degu(&["doctor"]);
    assert_eq!(account.untouched(), before, "doctor changed the store");
}

/// The binary only quarantines when the tree changes under the check, so the test
/// build's seam changes it. One entry stays; the rest of the store goes on working.
fn quarantined_entry_is_reported(account: &Account) {
    account.reset();
    account.must(&["init"]);
    account.make_cache(3);
    let staged = account.state().join("trash/0001-pip/unexpected");
    let clean = account
        .command()
        .env("DEGU_INTEGRATION_TEST_WRITE_AFTER_RENAME", &staged)
        .args(["clean", "--yes", "--only", "pip"])
        .output()
        .unwrap();
    assert!(!clean.status.success(), "{}", text(&clean));
    assert!(text(&clean).contains("quarantined"), "{}", text(&clean));

    let (report, ok) = account.doctor();
    assert!(!ok, "{report}");
    assert_eq!(report["status"], "recovery_required");
    let listed = &report["store_transactions"][0];
    assert_eq!(listed["state"], "quarantined");
    assert_eq!(listed["standing"], "holds_entry");
    assert_eq!(listed["entry"], "0001-pip");
    let human = text(&account.degu(&["doctor"]));
    assert!(
        human.contains("the rest of the store keeps working"),
        "{human}"
    );
    assert!(!human.contains("blocks every"), "{human}");

    // What the next step promises.
    account.make_cache(3);
    account.must(&["clean", "--yes", "--only", "pip"]);
    account.must(&["undo"]);
    assert!(account.cache().exists());
    account.must(&["clean", "--yes", "--only", "pip"]);
    assert!(!account.degu(&["trash", "purge", "--yes"]).status.success());
    let other = account.state().join("trash/0002-pip");
    assert!(other.exists());
    account.must(&[
        "trash",
        "purge",
        "--yes",
        "--entry",
        other.to_str().unwrap(),
    ]);
    assert!(!other.exists());
}

/// A session holds the anchor for as long as it runs. Doctor must not read that as
/// trouble, and a session must not find the anchor busy because doctor looked.
fn held_anchor_is_no_trouble(account: &Account) {
    account.reset();
    account.must(&["init"]);
    account.make_cache(3);
    account.must(&["clean", "--yes", "--only", "pip"]);
    let anchor = std::fs::File::open(account.anchor()).unwrap();
    // SAFETY: flock takes a descriptor this function holds open and no pointers.
    assert_eq!(
        unsafe { libc::flock(anchor.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let (report, ok) = account.doctor();
    assert!(ok, "{report}");
    assert_eq!(report["status"], "ready");
    drop(anchor);
}

fn doctor_runs_beside_clean(account: &Account) {
    account.reset();
    account.must(&["init"]);
    account.make_cache(400);
    let mut clean = account
        .command()
        .args(["clean", "--yes", "--only", "pip"])
        .spawn()
        .unwrap();
    let mut looks = 0;
    let finished = loop {
        let (report, ok) = account.doctor();
        looks += 1;
        assert!(ok, "doctor beside a running clean: {report}");
        assert_eq!(report["status"], "ready", "{report}");
        if let Some(status) = clean.try_wait().unwrap() {
            break status;
        }
    };
    assert!(finished.success());
    assert!(looks > 1, "the clean finished before doctor looked twice");
}

/// A lock a session would refuse has to be one doctor refuses too.
fn spoiled_lock_is_refused(account: &Account) {
    account.reset();
    account.must(&["init"]);
    account.make_cache(3);
    account.must(&["clean", "--yes", "--only", "pip"]);
    let lock = account.state().join(PROVISIONING_LOCK);
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (report, ok) = account.doctor();
    assert!(!ok, "{report}");
    assert_eq!(report["status"], "unsafe");
    assert!(!account.degu(&["undo"]).status.success());
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (report, ok) = account.doctor();
    assert!(ok, "{report}");
}

#[test]
fn account_lifecycle() {
    let Some(account) = Account::claim() else {
        eprintln!("skipped: no disposable account");
        return;
    };
    healthy_store_is_ready(&account);
    blocked_store_is_reported(&account);
    quarantined_entry_is_reported(&account);
    held_anchor_is_no_trouble(&account);
    doctor_runs_beside_clean(&account);
    spoiled_lock_is_refused(&account);
    account.reset();
    eprintln!("ran every scene");
}
