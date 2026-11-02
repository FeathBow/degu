//! The path-based lifecycle with its rename fallback forced, which is what runs on
//! NFS and Lustre, where the kernel refuses `RENAME_NOREPLACE`. Permanent deletion
//! is covered here because the real filesystems have only run the reversible half.

mod support;

use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn degu(home: &Path, state: &Path, args: &[&str]) -> std::process::Output {
    let output = support::isolated_degu()
        .env("HOME", home)
        .env("XDG_STATE_HOME", state)
        .env("DEGU_INTEGRATION_TEST_RENAME_CLAIMS", "1")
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

fn make_cache(home: &Path) -> std::path::PathBuf {
    let cache = support::platform_cache_dir(home, "pip");
    std::fs::create_dir_all(cache.join("http-v2/a")).unwrap();
    std::fs::write(cache.join("http-v2/a/body"), b"cached").unwrap();
    support::make_tree_non_shared_writable(home).unwrap();
    cache
}

#[test]
fn claimed_lifecycle_round_trips() {
    let home = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let cache = make_cache(home.path());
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
    let cache = make_cache(home.path());

    degu(
        home.path(),
        state.path(),
        &["clean", "--only", "pip", "--yes"],
    );
    let staged = state.path().join("degu/trash/0001-pip");
    assert!(staged.exists());
    degu(home.path(), state.path(), &["trash", "purge", "--yes"]);
    assert!(!staged.exists());

    let cache = {
        let _ = &cache;
        make_cache(home.path())
    };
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
