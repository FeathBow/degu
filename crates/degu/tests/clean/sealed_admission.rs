use super::support::*;
use assert_cmd::Command;
#[cfg(target_os = "linux")]
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[test]
fn clean_tree_preview_assessment_does_not_activate_or_create_lifecycle_state() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    fixture.assert_preview_assessed();
}

/// A dry run says what room the seal WAL leaves and what each item's whole
/// life needs from it. Staging the item then takes no more than that, on an
/// account that has never cleaned as well as on one with an entry in the trash.
#[test]
fn room_bounds_staging() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let preview = || -> serde_json::Value {
        let output = fixture.run(&["clean", "-n", "--json"]);
        assert_output_success(&output);
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let held = |report: &serde_json::Value| {
        let figure = |name| {
            report["wal_room"][name]
                .as_u64()
                .unwrap_or_else(|| panic!("{report:#}"))
        };
        assert_eq!(
            figure("available"),
            figure("limit") - figure("committed") - figure("reserved")
        );
        // Nothing staged here has finished, so a lease has nothing to compact.
        assert_eq!(figure("reclaimable"), 0);
        figure("committed") + figure("reserved")
    };
    let stage = || {
        let output = fixture.run(&[
            "clean",
            "--yes",
            "--json",
            "--path",
            fixture.cache.to_str().unwrap(),
        ]);
        assert_output_success(&output);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["executed"][0]["state"], "staged", "{report:#}");
        std::fs::create_dir(&fixture.cache).unwrap();
        std::fs::write(fixture.cache.join("wheel.whl"), [0u8; 2048]).unwrap();
        crate::common::make_tree_non_shared_writable(fixture.home.path()).unwrap();
    };

    let needed = |report: &serde_json::Value| {
        report["staging_preflight"][0]["wal_needed"]
            .as_u64()
            .unwrap_or_else(|| panic!("{report:#}"))
    };
    let fresh = preview();
    assert_eq!(held(&fresh), 0, "{fresh:#}");
    let needed_fresh = needed(&fresh);
    stage();
    let before = preview();
    let held_before = held(&before);
    assert!(
        0 < held_before && held_before <= needed_fresh,
        "the first staging took {held_before} bytes of the {needed_fresh} the preview set aside"
    );
    let needed = needed(&before);
    stage();
    let grown = held(&preview()) - held_before;
    assert!(
        0 < grown && grown <= needed,
        "staging took {grown} bytes of the {needed} the preview set aside"
    );
}

#[test]
fn internal_hardlink_pair_previews_stages_and_fresh_process_undo_preserves_inode() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let original = fixture.cache.join("wheel.whl");
    let alias = fixture.cache.join("wheel-alias.whl");
    std::fs::hard_link(&original, &alias).unwrap();

    let preview = fixture.run(&["clean", "-n", "--json"]);
    assert_output_success(&preview);
    let report: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let preflight = &report["staging_preflight"][0];
    assert_eq!(preflight["status"], "tree_policy_assessed", "{report:#}");
    assert_eq!(preflight["requested_action"], "stage", "{report:#}");
    assert_eq!(preflight["contains_internal_hardlinks"], true);
    assert_eq!(
        preflight["regular_hard_links"]["topology"],
        "internal_complete"
    );
    assert_eq!(preflight["regular_hard_links"]["multi_link_groups"], 1);
    assert_eq!(preflight["regular_hard_links"]["linked_entries"], 2);
    assert_eq!(preflight["purge_admission"]["supported"], true);
    let human = fixture.run(&["clean", "-n"]);
    assert_output_success(&human);
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("last name for each inode"), "{human}");
    assert!(
        !human.contains("permanent deletion are all supported"),
        "the hardlink note must not claim purge support: {human}"
    );

    let clean = fixture.run(&[
        "clean",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert_output_success(&clean);
    let report: serde_json::Value = serde_json::from_slice(&clean.stdout).unwrap();
    assert_eq!(report["executed"][0]["state"], "staged", "{report:#}");
    let trash = PathBuf::from(report["executed"][0]["trash_entry"].as_str().unwrap());
    let first = std::fs::metadata(trash.join("wheel.whl")).unwrap();
    let second = std::fs::metadata(trash.join("wheel-alias.whl")).unwrap();
    assert_eq!(first.ino(), second.ino());
    assert_eq!(first.nlink(), 2);
    assert!(!fixture.cache.exists());

    // `run` starts a new CLI process and therefore exercises WAL reopen and
    // committed-tree rebind before exact undo.
    let undo = fixture.run(&["undo", "--json"]);
    assert_output_success(&undo);
    let first = std::fs::metadata(&original).unwrap();
    let second = std::fs::metadata(&alias).unwrap();
    assert_eq!(first.ino(), second.ino());
    assert_eq!(first.nlink(), 2);
    assert_eq!(second.nlink(), 2);
}

#[test]
fn internal_hardlink_purge_deletes_every_alias_because_the_proof_binds_the_link_count() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let original = fixture.cache.join("wheel.whl");
    let alias = fixture.cache.join("wheel-alias.whl");
    std::fs::hard_link(&original, &alias).unwrap();

    let preview = fixture.run(&["clean", "-n", "--purge", "--json"]);
    assert_output_success(&preview);
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let assessed = &preview["staging_preflight"][0];
    assert_eq!(assessed["requested_action"], "purge");
    assert_eq!(assessed["contains_internal_hardlinks"], true);
    assert_eq!(
        assessed["regular_hard_links"]["topology"],
        "internal_complete"
    );
    assert_eq!(assessed["purge_admission"]["supported"], true);
    assert!(
        assessed["purge_admission"]["limitation"].is_null(),
        "{preview:#}"
    );

    let human = fixture.run(&["clean", "-n", "--purge"]);
    assert_output_success(&human);
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(
        !human.contains("not permanently delete"),
        "a supported topology must not be reported as retained: {human}"
    );
    // The one thing left to say about an alias group is that the deleted
    // amount is not the freed amount while a name outside the tree remains.
    assert!(human.contains("last name for each inode"), "{human}");

    let clean = fixture.run(&[
        "clean",
        "--purge",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert_output_success(&clean);
    let report: serde_json::Value = serde_json::from_slice(&clean.stdout).unwrap();
    let item = &report["executed"][0];
    assert_eq!(item["purged"], true, "{report:#}");
    assert!(!original.exists(), "{report:#}");
    assert!(!alias.exists(), "{report:#}");
}

/// What the preview says the fixture's regular files already carry, as degu counts
/// it. Zero when it reports none, which is the whole answer on a host that attaches
/// nothing or let the fixture clear what it did.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn xattr_totals(fixture: &Fixture) -> (i64, i64) {
    let preview = fixture.run(&["clean", "-n", "--json"]);
    assert_output_success(&preview);
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let preflight = &preview["staging_preflight"][0];
    if preflight["contains_ordinary_regular_xattrs"] != true {
        return (0, 0);
    }
    (
        preflight["regular_xattrs"]["attributes"]
            .as_i64()
            .unwrap_or_else(|| panic!("{preview:#}")),
        preflight["regular_xattrs"]["value_bytes"]
            .as_i64()
            .unwrap_or_else(|| panic!("{preview:#}")),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ordinary_regular_xattr_previews_stages_and_fresh_process_undo_preserves_value() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let file = fixture.cache.join("wheel.whl");
    // Measured, not assumed: a host may attach an attribute to every file it writes
    // and refuse to let the owner remove it, so what this test adds is one more than
    // whatever is already there rather than the only one there is.
    let (baseline_attributes, baseline_value_bytes) = xattr_totals(&fixture);
    set_ordinary_xattr(&file, b"proof-bound");

    let preview = fixture.run(&["clean", "-n", "--json"]);
    assert_output_success(&preview);
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let preflight = &preview["staging_preflight"][0];
    assert_eq!(preflight["status"], "tree_policy_assessed", "{preview:#}");
    assert_eq!(preflight["contains_ordinary_regular_xattrs"], true);
    assert_eq!(preflight["regular_xattrs"]["entries"], 1);
    assert_eq!(
        preflight["regular_xattrs"]["attributes"],
        baseline_attributes + 1
    );
    assert_eq!(
        preflight["regular_xattrs"]["value_bytes"],
        baseline_value_bytes + i64::try_from("proof-bound".len()).unwrap()
    );
    assert_eq!(preflight["regular_xattrs"]["proof_schema"], 3);
    // Proof schema v3 binds these names and values into the content manifest a purge
    // verifies before it unlinks anything, so they do not refuse a permanent deletion.
    // Directory metadata is what no proof covers, and this tree has none.
    assert_eq!(preflight["directory_xattrs_block_purge"], false);
    assert_eq!(preflight["purge_admission"]["supported"], true);

    let clean = fixture.run(&[
        "clean",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert_output_success(&clean);
    let report: serde_json::Value = serde_json::from_slice(&clean.stdout).unwrap();
    let trash = PathBuf::from(report["executed"][0]["trash_entry"].as_str().unwrap());
    assert_eq!(
        read_ordinary_xattr(&trash.join("wheel.whl")),
        b"proof-bound"
    );

    let undo = fixture.run(&["undo", "--json"]);
    assert_output_success(&undo);
    assert_eq!(read_ordinary_xattr(&file), b"proof-bound");
}

/// The capability #170 asked for: a cache whose regular files carry ordinary extended
/// attributes is staged and then permanently deleted. Schema v3 binds those names and
/// values into the content manifest, and this purge verifies that manifest exactly
/// before it unlinks anything, so there is nothing about the tree it has not proven.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ordinary_regular_xattr_purge_completes_because_the_proof_binds_the_values() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let file = fixture.cache.join("wheel.whl");
    set_ordinary_xattr(&file, b"keep");

    let clean = fixture.run(&[
        "clean",
        "--purge",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert_output_success(&clean);
    let report: serde_json::Value = serde_json::from_slice(&clean.stdout).unwrap();
    let item = &report["executed"][0];
    assert_eq!(item["state"], "purged", "{report:#}");
    assert_eq!(item["purged"], true, "{report:#}");
    let trash = PathBuf::from(item["trash_entry"].as_str().unwrap());
    assert!(!trash.exists(), "the purged entry is still in the trash");
    assert!(!file.exists(), "the source file survived a purge");
}

/// Directory metadata is the one thing no proof covers, so it is the one extended
/// attribute that still refuses a permanent deletion. A refusal here arrives after the
/// tree is staged and verified and before any purge authority exists, so the tree stays
/// undoable — the same contract regular-file xattrs used to get.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn directory_xattr_purge_is_gated_after_stage_and_remains_undoable() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let file = fixture.cache.join("wheel.whl");
    let nested = fixture.cache.join("wheels");
    std::fs::create_dir_all(&nested).unwrap();
    // Pin the mode instead of inheriting the ambient umask: under the umask CI
    // runs, this directory would be group-writable and the ancestor-namespace
    // guard would report the whole cache instead of staging it.
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(nested.join("inner.whl"), b"inner").unwrap();
    set_ordinary_xattr(&nested, b"on-a-directory");

    let preview = fixture.run(&["clean", "-n", "--purge", "--json"]);
    assert_output_success(&preview);
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let preflight = &preview["staging_preflight"][0];
    assert_eq!(
        preflight["directory_xattrs_block_purge"], true,
        "{preview:#}"
    );
    assert_eq!(
        preflight["purge_admission"]["supported"], false,
        "{preview:#}"
    );
    assert!(
        preflight["purge_admission"]["limitation"]
            .as_str()
            .unwrap()
            .contains("directory extended attributes"),
        "{preview:#}"
    );

    let clean = fixture.run(&[
        "clean",
        "--purge",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert!(!clean.status.success());
    let report: serde_json::Value = serde_json::from_slice(&clean.stdout).unwrap();
    let item = &report["executed"][0];
    assert_eq!(item["state"], "staged", "{report:#}");
    assert_eq!(item["purged"], false, "{report:#}");
    assert!(
        item["outcome"]["failed"]["reason"]
            .as_str()
            .unwrap()
            .contains("does not support a tree containing directory extended attributes"),
        "{report:#}"
    );

    let undo = fixture.run(&["undo", "--json"]);
    assert_output_success(&undo);
    assert!(file.exists(), "the refused purge did not stay undoable");
    assert!(nested.join("inner.whl").exists(), "the subtree was lost");
}

/// macOS attaches `com.apple.provenance` by itself, including to directories a cache
/// creates. It records where bytes came from and grants nothing, so a directory
/// restored without it is restricted exactly as it was. Counting it would have put
/// permanent deletion out of reach on this platform rather than making it safer.
#[cfg(target_os = "macos")]
#[test]
fn a_directory_carrying_only_provenance_stays_purgeable() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let nested = fixture.cache.join("wheels");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(nested.join("inner.whl"), b"inner").unwrap();
    set_provenance_xattr(&nested);

    let preview = fixture.run(&["clean", "-n", "--purge", "--json"]);
    assert_output_success(&preview);
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    let preflight = &preview["staging_preflight"][0];
    assert_eq!(
        preflight["directory_xattrs_block_purge"], false,
        "{preview:#}"
    );
    assert_eq!(
        preflight["purge_admission"]["supported"], true,
        "{preview:#}"
    );
}

/// Cargo marks the root of its registry so that File Provider does not sync it and
/// Time Machine does not back it up, and macOS adds provenance below it. None of the
/// three grants anything, so the tree is deleted like one without them. One more
/// attribute under a name nobody has read keeps the same tree in the trash.
#[cfg(target_os = "macos")]
#[test]
fn marked_directories_are_purged() {
    for (unread, purged) in [(false, true), (true, false)] {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let nested = fixture.cache.join("src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(nested.join("lib.rs"), b"inner").unwrap();
        set_macos_xattr(&fixture.cache, c"com.apple.fileprovider.ignore#P", b"1");
        set_macos_xattr(
            &fixture.cache,
            c"com.apple.metadata:com_apple_backup_excludeItem",
            b"bplist00_\x10\x11com.apple.backupd",
        );
        set_provenance_xattr(&nested);
        if unread {
            set_macos_xattr(&nested, c"com.apple.fileprovider.ignore", b"1");
        }

        let preview = fixture.run(&["clean", "-n", "--purge", "--json"]);
        assert_output_success(&preview);
        let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
        let preflight = &preview["staging_preflight"][0];
        assert_eq!(
            preflight["directory_xattrs_block_purge"], !purged,
            "{preview:#}"
        );
        assert_eq!(
            preflight["purge_admission"]["supported"], purged,
            "{preview:#}"
        );

        let purge = fixture.run(&["clean", "--purge", "--yes", "--json"]);
        let report: serde_json::Value = serde_json::from_slice(&purge.stdout).unwrap();
        assert_eq!(report["executed"][0]["purged"], purged, "{report:#}");
        assert_eq!(purge.status.success(), purged, "{report:#}");
        assert!(!fixture.cache.exists(), "{report:#}");
    }
}

/// What a restart can change must not be on disk. macOS numbers a device when
/// it mounts it, so after a clean on a new account nothing the account keeps
/// holds that number: not the anchor's records, the seal log, a sidecar or the
/// operation log. Each holds the volume's number, and the entry is undone by
/// it.
#[cfg(target_os = "macos")]
#[test]
fn kernel_number_unrecorded() {
    fn files_under(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                files_under(&path, found);
            } else if kind.is_file() {
                found.push(path);
            }
        }
    }
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let kernel = std::fs::metadata(&fixture.cache).unwrap().dev();
    let volume = degu_core::device::recorded(kernel);
    assert_ne!(volume & degu_core::device::VOLUME_NUMBER_BIT, 0);

    let clean = fixture.run(&["clean", "--yes", "--json"]);
    assert_output_success(&clean);
    assert!(!fixture.cache.exists());

    let mut kept = Vec::new();
    files_under(fixture.state.path(), &mut kept);
    files_under(fixture.home.path(), &mut kept);
    let (mut in_bytes, mut in_text) = (0, 0);
    for path in kept {
        let bytes = std::fs::read(&path).unwrap();
        let holds = |number: u64| {
            bytes
                .windows(8)
                .any(|window| window == number.to_be_bytes())
        };
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !holds(kernel),
            "{} holds the kernel's number",
            path.display()
        );
        assert!(
            !text.contains(&format!("\"device\":{kernel}")),
            "{} holds the kernel's number as text",
            path.display()
        );
        assert!(
            !text.contains("fsid-v1:"),
            "{} holds an fsid",
            path.display()
        );
        in_bytes += usize::from(holds(volume));
        in_text += usize::from(text.contains(&format!("\"device\":{volume}")));
    }
    assert!(
        in_bytes >= 2,
        "the records and the seal log name the volume"
    );
    assert!(in_text >= 1, "the operation log names the volume");

    let undo = fixture.run(&["undo", "--json"]);
    assert_output_success(&undo);
    assert!(fixture.cache.join("wheel.whl").is_file());
}

/// An account as an earlier release left it, after a restart gave its device
/// another number: the anchor's records and the store's copy of them hold a
/// kernel number that is no longer the device's. A clean is refused, the
/// adoption is one explicit command, and after it the account cleans and
/// undoes again. A second adoption finds nothing to do.
#[cfg(target_os = "macos")]
#[test]
fn renumbered_account_adopts() {
    let json = |output: &std::process::Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let kernel = std::fs::metadata(&fixture.cache).unwrap().dev();
    let volume = degu_core::device::recorded(kernel);
    // Activate the account and leave nothing staged.
    assert_output_success(&fixture.run(&["clean", "--yes", "--json"]));
    assert_output_success(&fixture.run(&["undo", "--json"]));
    assert!(fixture.cache.join("wheel.whl").is_file());

    let store = fixture.state.path().join("degu/sealed-staging");
    let mut rewritten = 0;
    for record in [
        fixture.anchor.join("sealed-staging.authority"),
        fixture.anchor.join("sealed-staging.prepare"),
        fixture.anchor.join("sealed-staging.active"),
        store.join("store.activation"),
    ] {
        let mut bytes = std::fs::read(&record).unwrap();
        let mut at = 0;
        while at + 8 <= bytes.len() {
            if bytes[at..at + 8] == volume.to_be_bytes() {
                bytes[at..at + 8].copy_from_slice(&(kernel + 1).to_be_bytes());
                rewritten += 1;
                at += 8;
            } else {
                at += 1;
            }
        }
        std::fs::write(&record, bytes).unwrap();
    }
    assert!(rewritten >= 8, "{rewritten}");

    // The test anchor is opened alone, without the selector that words the
    // refusal for a real account, so only the refusal itself is checked here.
    let refused = fixture.run(&["clean", "--yes", "--json"]);
    assert!(!refused.status.success());
    assert!(fixture.cache.join("wheel.whl").is_file());
    assert!(!fixture.anchor.join("sealed-staging.devices").exists());

    let adopted = fixture.run(&["init", "--adopt-device-number", "--json"]);
    assert_output_success(&adopted);
    let adopted = json(&adopted);
    assert_eq!(adopted["status"], "adopted", "{adopted:#}");
    assert_eq!(adopted["recorded_device"], kernel + 1, "{adopted:#}");
    assert_eq!(adopted["current_device"], kernel, "{adopted:#}");
    assert!(fixture.anchor.join("sealed-staging.devices").is_file());

    assert_output_success(&fixture.run(&["clean", "--yes", "--json"]));
    assert!(!fixture.cache.exists());
    // What the account writes from now on names the device as its records
    // always did, not as the kernel does today.
    let log = std::fs::read_to_string(fixture.state.path().join("degu/ops.jsonl")).unwrap();
    assert!(log.contains(&format!("\"device\":{}", kernel + 1)), "{log}");
    assert!(!log.contains(&format!("\"device\":{kernel},")), "{log}");
    assert_output_success(&fixture.run(&["undo", "--json"]));
    assert!(fixture.cache.join("wheel.whl").is_file());

    let again = fixture.run(&["init", "--adopt-device-number", "--json"]);
    assert_output_success(&again);
    assert_eq!(json(&again)["status"], "not_needed");
    assert_eq!(json(&again)["mutated"], false);
}

/// The human preview has to promise what execution will do. A tree whose only extended
/// attributes are on regular files is now deleted, so the preview that used to say it
/// would not be must say it will.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn xattr_only_human_purge_preview_promises_the_deletion_it_will_perform() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    set_ordinary_xattr(&fixture.cache.join("wheel.whl"), b"keep");

    let preview = fixture.run(&["clean", "-n", "--purge"]);
    assert_output_success(&preview);
    let preview = String::from_utf8(preview.stdout).unwrap();
    assert!(
        !preview.contains("not permanently delete"),
        "the preview still refuses a deletion execution now performs: {preview}"
    );
    assert!(!preview.contains("multi-link"), "{preview}");
    assert!(
        !preview.contains("ordinary regular-file xattrs"),
        "the preview still names regular-file xattrs as a purge limitation: {preview}"
    );

    let purge = fixture.run(&["clean", "--purge", "--yes", "--json"]);
    assert_output_success(&purge);
    let report: serde_json::Value = serde_json::from_slice(&purge.stdout).unwrap();
    assert_eq!(report["executed"][0]["purged"], true, "{report:#}");
}

/// The retained-entry contract still exists; directory metadata is what
/// triggers it now that a complete internal hardlink group does not. The
/// property under test is unchanged — one retained entry must not stop the
/// unrelated ones — and the hardlink group here is inside the retained entry,
/// so it stays put with it. A hardlink entry of its own is purged, which
/// `internal_hardlink_purge_deletes_every_alias_because_the_proof_binds_the_link_count`
/// is what shows.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn trash_purge_retains_a_directory_xattr_entry_and_continues_the_unrelated_entry() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let original = fixture.cache.join("wheel.whl");
    let alias = fixture.cache.join("wheel-alias.whl");
    std::fs::hard_link(&original, &alias).unwrap();
    // The entry that must be retained carries the one thing no proof covers.
    let nested = fixture.cache.join("wheels");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(nested.join("inner.whl"), b"inner").unwrap();
    set_ordinary_xattr(&nested, b"on-a-directory");
    let staged = fixture.run(&[
        "clean",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert_output_success(&staged);
    let staged: serde_json::Value = serde_json::from_slice(&staged.stdout).unwrap();
    let retained = PathBuf::from(staged["executed"][0]["trash_entry"].as_str().unwrap());
    let retained_name = retained.file_name().unwrap().to_string_lossy();
    let legacy = retained
        .parent()
        .unwrap()
        .join(format!("{retained_name}-legacy-after"));
    std::fs::create_dir(&legacy).unwrap();
    std::fs::write(legacy.join("payload"), b"legacy").unwrap();
    assert!(
        retained < legacy,
        "hardlink entry must precede the unrelated entry in the real plan"
    );

    let purge = fixture.run(&["trash", "purge", "--yes", "--json"]);
    assert!(!purge.status.success());
    let report: serde_json::Value = serde_json::from_slice(&purge.stdout).unwrap();
    assert_eq!(report["purged"].as_array().unwrap().len(), 1, "{report:#}");
    assert!(
        report["purged"][0]
            .as_str()
            .unwrap()
            .ends_with(legacy.file_name().unwrap().to_str().unwrap())
    );
    assert_eq!(report["failed"].as_array().unwrap().len(), 1, "{report:#}");
    assert!(
        report["failed"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with(retained.file_name().unwrap().to_str().unwrap())
    );
    let reason = report["failed"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("retained"), "{reason}");
    assert!(reason.contains("remains undoable"), "{reason}");
    assert!(retained.is_dir());
    assert!(!legacy.exists(), "unrelated legacy entry was not purged");

    let undo = fixture.run(&["undo", "--json"]);
    assert_output_success(&undo);
    assert_eq!(
        std::fs::metadata(&original).unwrap().ino(),
        std::fs::metadata(&alias).unwrap().ino()
    );
}

/// Expiry's continue-past-a-retained-entry contract, re-pointed at the one
/// topology that still refuses a permanent deletion now that a complete
/// internal hardlink group does not. The others continued past are the
/// unrelated legacy entries; the hardlink group is inside the retained entry.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn expiry_retains_a_middle_directory_xattr_entry_and_continues_the_unrelated_ones() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let original = fixture.cache.join("wheel.whl");
    let alias = fixture.cache.join("wheel-alias.whl");
    std::fs::hard_link(&original, &alias).unwrap();
    // The middle entry must be one purge still refuses.
    let nested = fixture.cache.join("wheels");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(nested.join("inner.whl"), b"inner").unwrap();
    set_ordinary_xattr(&nested, b"on-a-directory");
    let staged = fixture.run(&[
        "clean",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert_output_success(&staged);
    let staged: serde_json::Value = serde_json::from_slice(&staged.stdout).unwrap();
    let retained = PathBuf::from(staged["executed"][0]["trash_entry"].as_str().unwrap());
    age_operation_log(fixture.state.path());
    let before = retained.parent().unwrap().join("0000-aaa-before");
    let after = retained.parent().unwrap().join("9999-zzz-after");
    for legacy in [&before, &after] {
        std::fs::create_dir(legacy).unwrap();
        std::fs::write(legacy.join("payload"), b"legacy").unwrap();
        append_aged_trash_record(fixture.state.path(), legacy);
    }
    assert!(
        before < retained && retained < after,
        "hardlink entry must be between the unrelated entries in the real plan"
    );
    let preview = fixture.run(&["clean", "--dry-run", "--json"]);
    assert_output_success(&preview);
    let preview_report: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(
        preview_report["expiry"]["planned"]
            .as_array()
            .unwrap()
            .len(),
        3,
        "preview: {preview_report:#}; oplog: {}",
        std::fs::read_to_string(fixture.state.path().join("degu/ops.jsonl")).unwrap()
    );

    let expiry = fixture.run(&["clean", "--yes", "--json"]);
    assert!(!expiry.status.success());
    let report: serde_json::Value = serde_json::from_slice(&expiry.stdout).unwrap();
    assert!(
        report["planned"].as_array().unwrap().is_empty(),
        "{report:#}"
    );
    let purged = report["expiry"]["purged"].as_array().unwrap();
    assert_eq!(purged.len(), 2, "{report:#}");
    for expected in [&before, &after] {
        assert!(purged.iter().any(|path| {
            path.as_str()
                .unwrap()
                .ends_with(expected.file_name().unwrap().to_str().unwrap())
        }));
    }
    assert_eq!(report["expiry"]["failed"].as_array().unwrap().len(), 1);
    assert!(
        report["expiry"]["failed"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with(retained.file_name().unwrap().to_str().unwrap())
    );
    let reason = report["expiry"]["failed"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("retained"), "{reason}");
    assert!(reason.contains("remains undoable"), "{reason}");
    assert!(!before.exists());
    assert!(retained.is_dir());
    assert!(!after.exists());
    restore_retained_trash_path(fixture.state.path(), &retained);

    let undo = fixture.run(&["undo", "--json"]);
    assert_output_success(&undo);
    assert_eq!(
        std::fs::metadata(&original).unwrap().ino(),
        std::fs::metadata(&alias).unwrap().ino()
    );
}

#[test]
fn trash_purge_recovery_blocker_stops_later_legacy_entry() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let staged = fixture.run(&[
        "clean",
        "--yes",
        "--json",
        "--path",
        fixture.cache.to_str().unwrap(),
    ]);
    assert_output_success(&staged);
    let staged: serde_json::Value = serde_json::from_slice(&staged.stdout).unwrap();
    let blocked = PathBuf::from(staged["executed"][0]["trash_entry"].as_str().unwrap());
    std::fs::write(blocked.join("wheel.whl"), b"changed after sealing").unwrap();
    let blocked_name = blocked.file_name().unwrap().to_string_lossy();
    let legacy = blocked
        .parent()
        .unwrap()
        .join(format!("{blocked_name}-legacy-after"));
    std::fs::create_dir(&legacy).unwrap();
    std::fs::write(legacy.join("payload"), b"legacy").unwrap();
    assert!(blocked < legacy);

    let purge = fixture.run(&["trash", "purge", "--yes", "--json"]);
    assert!(!purge.status.success());
    let report: serde_json::Value = serde_json::from_slice(&purge.stdout).unwrap();
    assert!(
        report["purged"].as_array().unwrap().is_empty(),
        "{report:#}"
    );
    assert_eq!(report["failed"].as_array().unwrap().len(), 2, "{report:#}");
    let reasons = report["failed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["reason"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("RecoveryRequired")),
        "{report:#}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("no later claim, deletion, or housekeeping")),
        "{report:#}"
    );
    assert!(blocked.is_dir());
    assert!(legacy.is_dir(), "recovery blocker did not stop later work");
}

fn restore_retained_trash_path(state: &Path, retained: &Path) {
    let path = state.join("degu/ops.jsonl");
    let restored = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| {
            let mut record: serde_json::Value = serde_json::from_str(line).unwrap();
            if record["action"] == "trash"
                && record["trash_entry"]
                    .as_str()
                    .is_some_and(|entry| Path::new(entry).file_name() == retained.file_name())
            {
                record["trash_entry"] = serde_json::json!(retained);
            }
            serde_json::to_string(&record).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(path, format!("{restored}\n")).unwrap();
}

fn lifecycle_visible_path(path: &Path) -> PathBuf {
    path.strip_prefix("/private")
        .map(|relative| Path::new("/").join(relative))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn append_aged_trash_record(state: &Path, entry: &Path) {
    use std::io::Write;
    let identity = degu_core::oplog::ObjectIdentity::capture(entry).unwrap();
    let record = serde_json::json!({
        "ts": "2000-01-01T00:00:00Z",
        "tool_version": "0.0.0",
        "command": "clean",
        "action": "trash",
        "path": format!("/legacy/{}", entry.file_name().unwrap().to_string_lossy()),
        "bytes_allocated": 6,
        "inodes": 2,
        "trash_entry": lifecycle_visible_path(entry),
        "expected_identity": identity,
        "outcome": "ok",
    });
    writeln!(
        std::fs::OpenOptions::new()
            .append(true)
            .open(state.join("degu/ops.jsonl"))
            .unwrap(),
        "{record}"
    )
    .unwrap();
}

fn age_operation_log(state: &Path) {
    let path = state.join("degu/ops.jsonl");
    let aged = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| {
            let mut record: serde_json::Value = serde_json::from_str(line).unwrap();
            record["ts"] = serde_json::json!("2000-01-01T00:00:00Z");
            if let Some(entry) = record["trash_entry"].as_str() {
                record["trash_entry"] = serde_json::json!(lifecycle_visible_path(Path::new(entry)));
            }
            serde_json::to_string(&record).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(path, format!("{aged}\n")).unwrap();
}

#[test]
fn preview_reports_external_or_unenumerated_hardlink_exactly() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let outside = fixture.home.path().join("outside-hardlink");
    std::fs::write(&outside, b"outside").unwrap();
    std::fs::hard_link(&outside, fixture.cache.join("external-alias")).unwrap();
    fixture.assert_preview_blocked(
        "external_or_unenumerated_hard_link",
        "external or unenumerated hard link encountered",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn preview_non_utf8_internal_alias_is_assessed_without_exposing_a_path() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let first_name = OsString::from_vec(vec![0xfe]);
    let second_name = OsString::from_vec(vec![0xff]);
    let first = fixture.cache.join(&first_name);
    let second = fixture.cache.join(&second_name);
    std::fs::write(&first, b"internal aliases").unwrap();
    std::fs::hard_link(&first, &second).unwrap();

    let output = fixture.run(&["clean", "-n", "--json"]);
    assert_output_success(&output);
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "invalid JSON output: {error}; stdout: {}; stderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let preflight = &report["staging_preflight"][0];
    assert_eq!(preflight["status"], "tree_policy_assessed", "{report:#}");
    assert_eq!(preflight["contains_internal_hardlinks"], true);
    assert_eq!(preflight["regular_hard_links"]["multi_link_groups"], 1);
    assert_eq!(preflight["regular_hard_links"]["linked_entries"], 2);
    assert!(preflight.get("relative_path").is_none());
    fixture.assert_no_activation_or_created_lifecycle_state();
    assert_eq!(std::fs::metadata(&first).unwrap().nlink(), 2);
}

#[test]
fn ordinary_full_scope_keeps_per_item_admission() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let rejected = fixture.home.path().join(".npm");
    std::fs::create_dir_all(&rejected).unwrap();
    let content = rejected.join("content");
    std::fs::write(&content, [0_u8; 4096]).unwrap();
    let external_peer = fixture.home.path().join(".npm-external-peer");
    std::fs::hard_link(&content, &external_peer).unwrap();
    crate::common::make_tree_non_shared_writable(fixture.home.path()).unwrap();
    let eligible_path = std::fs::canonicalize(&fixture.cache).unwrap();
    let rejected_path = std::fs::canonicalize(&rejected).unwrap();

    let output = fixture.run(&["clean", "--yes", "--json"]);
    assert!(
        !output.status.success(),
        "mixed full-scope clean unexpectedly succeeded"
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["planned"].as_array().unwrap().len(), 2, "{report:#}");
    let executed = report["executed"].as_array().unwrap();
    assert_eq!(executed.len(), 2, "{report:#}");
    let staged = executed
        .iter()
        .find(|item| item["path"].as_str() == Some(eligible_path.to_string_lossy().as_ref()))
        .unwrap_or_else(|| panic!("missing staged pip result: {report:#}"));
    let failed = executed
        .iter()
        .find(|item| item["path"].as_str() == Some(rejected_path.to_string_lossy().as_ref()))
        .unwrap_or_else(|| panic!("missing rejected npm result: {report:#}"));
    assert_eq!(staged["state"], "staged", "{report:#}");
    assert_eq!(failed["state"], "stage_failed", "{report:#}");
    assert!(!fixture.cache.exists(), "admissible item was not staged");
    assert!(content.is_file(), "rejected item was mutated");
    assert!(external_peer.is_file(), "external peer was mutated");
    assert_activation_and_wal(&fixture.anchor, fixture.state.path());
    assert_eq!(
        visible_trash_entries(&fixture.state.path().join("degu/trash")).len(),
        1,
        "rejected item created a trash entry"
    );
}

#[test]
fn explicit_review_reaches_sealed_preflight_before_mutation() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let review = fixture
        .home
        .path()
        .join(".cache/huggingface/hub/models--org--name");
    std::fs::create_dir_all(review.join("snapshots/main")).unwrap();
    let model = review.join("snapshots/main/model.bin");
    std::fs::write(&model, [0_u8; 4096]).unwrap();
    let external_peer = review.parent().unwrap().join("model-external-peer.bin");
    std::fs::hard_link(&model, &external_peer).unwrap();
    crate::common::make_tree_non_shared_writable(fixture.home.path()).unwrap();

    let output = fixture.run(&[
        "clean",
        "--yes",
        "--json",
        "--review",
        review.to_str().unwrap(),
    ]);
    assert_rejected(&output, "external or unenumerated hard link encountered");
    assert!(model.is_file());
    assert!(external_peer.is_file());
    assert!(!fixture.state.path().join("degu/trash").exists());
    assert!(
        !fixture
            .state
            .path()
            .join("degu/sealed-staging/.claims")
            .exists()
    );
}

#[test]
fn explicit_path_batch_rejects_before_any_item_mutates() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let rejected = fixture.home.path().join(".npm");
    std::fs::create_dir_all(&rejected).unwrap();
    let content = rejected.join("content");
    std::fs::write(&content, [0_u8; 4096]).unwrap();
    let external_peer = fixture.home.path().join(".npm-external-peer");
    std::fs::hard_link(&content, &external_peer).unwrap();
    crate::common::make_tree_non_shared_writable(fixture.home.path()).unwrap();

    let eligible_arg = fixture.cache.to_str().unwrap();
    let rejected_arg = rejected.to_str().unwrap();
    let run = || {
        fixture.run(&[
            "clean",
            "--yes",
            "--json",
            "--path",
            eligible_arg,
            "--path",
            rejected_arg,
        ])
    };

    let first = run();
    assert_atomic_batch_rejected_without_source_mutation(&first, &fixture.cache, &rejected);
    assert_activation_and_wal(&fixture.anchor, fixture.state.path());
    let store = fixture.state.path().join("degu/sealed-staging");
    let wal = store.join("seal.wal");
    let wal_len_after_startup = std::fs::metadata(&wal).unwrap().len();
    assert!(!fixture.state.path().join("degu/trash").exists());
    assert!(!store.join(".claims").exists());

    let second = run();
    assert_atomic_batch_rejected_without_source_mutation(&second, &fixture.cache, &rejected);
    assert_eq!(
        std::fs::metadata(&wal).unwrap().len(),
        wal_len_after_startup,
        "rejected explicit batch appended a transaction frame"
    );
    assert!(!fixture.state.path().join("degu/trash").exists());
    assert!(!store.join(".claims").exists());
    assert!(external_peer.is_file());
}

/// A reservation names a trash entry by its sequence, at least four digits, a
/// dash and the source's own name. A source the trash cannot hold under that
/// name is blocked in the preview and refused before a clean prepares any
/// trash, alone or in an explicit batch. One byte shorter, it is staged.
#[test]
fn trash_name_limit() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let trash = fixture.state.path().join("degu/trash");
    for (length, fits) in [(251, false), (250, true)] {
        let cache = fixture
            .home
            .path()
            .join("relocated")
            .join("p".repeat(length));
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(
            cache.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        std::fs::write(cache.join("wheel.whl"), [0u8; 2048]).unwrap();
        strip_extended_attributes(fixture.home.path()).unwrap();
        crate::common::make_tree_non_shared_writable(fixture.home.path()).unwrap();
        let run = |args: &[&str]| -> serde_json::Value {
            let output = fixture
                .command(args)
                .env("PIP_CACHE_DIR", &cache)
                .output()
                .unwrap();
            assert_eq!(output.status.success(), fits || args.contains(&"-n"));
            serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
                panic!("{}", String::from_utf8_lossy(&output.stderr));
            })
        };

        let preview = run(&["clean", "-n", "--json"]);
        let preflight = &preview["staging_preflight"][0];
        assert_eq!(
            preview["planned"].as_array().unwrap().len(),
            1,
            "{preview:#}"
        );
        if fits {
            assert_eq!(preflight["status"], "tree_policy_assessed", "{preview:#}");
            let staged = run(&["clean", "--yes", "--json"]);
            assert_eq!(staged["executed"][0]["state"], "staged", "{staged:#}");
            assert!(trash.join(format!("0001-{}", "p".repeat(length))).is_dir());
            assert!(!cache.exists());
            continue;
        }
        assert_eq!(preflight["status"], "blocked", "{preview:#}");
        assert_eq!(preflight["kind"], "trash_name_too_long", "{preview:#}");
        assert_eq!(preflight["category"], "resource_limit", "{preview:#}");
        for args in [
            &["clean", "--yes", "--json"][..],
            &[
                "clean",
                "--yes",
                "--json",
                "--path",
                cache.to_str().unwrap(),
            ],
        ] {
            let refused = run(args);
            let item = &refused["executed"][0];
            assert_eq!(item["state"], "stage_failed", "{refused:#}");
            assert!(
                item["outcome"]["failed"]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("too long for the trash"),
                "{refused:#}"
            );
            assert!(cache.join("wheel.whl").is_file());
            assert!(!trash.exists(), "a refused name prepared the trash");
        }
    }
}

/// A batch reserves its items one after another, so each takes the trash's
/// next sequence counted past the items ahead of it in the same trash. With
/// the trash at 9998, a short name ahead of a 250-byte one takes 9999 and
/// leaves the 250-byte one 10000, a name 256 bytes long. The batch is refused
/// before either is staged. A clean of every finding stages the short name
/// at 9999 and refuses the 250-byte one at its own preflight, before its
/// reservation, for the sequence it would take.
#[test]
fn batch_sequence_limit() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    // A first staging makes the trash the way a clean makes it.
    assert_output_success(&fixture.run(&["clean", "--yes", "--json"]));
    let trash = fixture.state.path().join("degu/trash");
    let filler = trash.join("9998-filler");
    std::fs::create_dir(&filler).unwrap();
    std::fs::set_permissions(&filler, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A plan runs its largest item first, so the short name is the larger.
    let short = fixture.home.path().join(".npm");
    std::fs::create_dir_all(&short).unwrap();
    std::fs::write(short.join("content"), [0_u8; 65_536]).unwrap();
    let long = fixture.home.path().join("relocated").join("p".repeat(250));
    std::fs::create_dir_all(&long).unwrap();
    std::fs::write(
        long.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(long.join("wheel.whl"), [0u8; 2048]).unwrap();
    strip_extended_attributes(fixture.home.path()).unwrap();
    crate::common::make_tree_non_shared_writable(fixture.home.path()).unwrap();

    let output = fixture
        .command(&[
            "clean",
            "--yes",
            "--json",
            "--path",
            short.to_str().unwrap(),
            "--path",
            long.to_str().unwrap(),
        ])
        .env("PIP_CACHE_DIR", &long)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!output.status.success(), "{report:#}");
    let executed = report["executed"].as_array().unwrap();
    let state = |path: &Path| {
        let name = path.file_name().unwrap().to_str().unwrap();
        executed
            .iter()
            .find(|item| {
                item["path"]
                    .as_str()
                    .unwrap()
                    .ends_with(&format!("/{name}"))
            })
            .unwrap_or_else(|| panic!("{report:#}"))
            .clone()
    };
    assert_eq!(state(&short)["state"], "not_attempted", "{report:#}");
    let refused = state(&long);
    assert_eq!(refused["state"], "stage_failed", "{report:#}");
    assert!(
        refused["outcome"]["failed"]["reason"]
            .as_str()
            .unwrap()
            .contains("too long for the trash"),
        "{report:#}"
    );
    assert!(short.join("content").is_file());
    assert!(long.join("wheel.whl").is_file());
    let entries = std::fs::read_dir(&trash)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| !name.starts_with('.'))
        .count();
    assert_eq!(entries, 2, "a refused batch staged an item");

    let output = fixture
        .command(&["clean", "--yes", "--json"])
        .env("PIP_CACHE_DIR", &long)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!output.status.success(), "{report:#}");
    assert!(trash.join("9999-.npm").is_dir(), "{report:#}");
    let refused = &report["executed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["state"] == "stage_failed")
        .unwrap_or_else(|| panic!("{report:#}"))["outcome"]["failed"]["reason"];
    assert!(
        refused.as_str().unwrap().contains("too long for the trash"),
        "{report:#}"
    );
    assert!(long.join("wheel.whl").is_file());
}

fn assert_atomic_batch_rejected_without_source_mutation(
    output: &std::process::Output,
    eligible: &Path,
    rejected: &Path,
) {
    assert!(
        !output.status.success(),
        "rejected batch unexpectedly succeeded"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "invalid JSON output: {error}; stdout: {}; stderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert_eq!(report["planned"].as_array().unwrap().len(), 2, "{report:#}");
    let executed = report["executed"].as_array().unwrap();
    assert_eq!(executed.len(), 2, "{report:#}");
    let mut states = executed
        .iter()
        .map(|item| item["state"].as_str().unwrap())
        .collect::<Vec<_>>();
    states.sort_unstable();
    assert_eq!(states, ["not_attempted", "stage_failed"], "{report:#}");
    assert!(eligible.join("wheel.whl").is_file());
    assert!(rejected.join("content").is_file());
    assert_eq!(
        std::fs::metadata(rejected.join("content")).unwrap().nlink(),
        2
    );
}

struct Fixture {
    home: tempfile::TempDir,
    state: tempfile::TempDir,
    cache: PathBuf,
    anchor: PathBuf,
}

impl Fixture {
    fn new() -> Option<Self> {
        let home = tempfile::tempdir().unwrap();
        let backend = match certify_backend(home.path()) {
            Ok(backend) => backend,
            #[cfg(target_os = "linux")]
            Err(degu_core::backend::CertificationError::UnsupportedFilesystem) => {
                eprintln!(
                    "skipping sealed-admission characterization: fixture filesystem is not certified native ext4/XFS"
                );
                return None;
            }
            Err(reason) => {
                #[cfg(target_os = "macos")]
                panic!("macOS integration fixtures are expected to be on APFS: {reason:?}");
                #[cfg(not(target_os = "macos"))]
                panic!("native fixture certification failed unexpectedly: {reason:?}");
            }
        };
        #[cfg(target_os = "macos")]
        assert_eq!(backend, degu_core::backend::CertifiedLocalBackend::Apfs);

        let (cache, state) = fake_pip_cache(&home, ".cache/pip");
        // Some filesystems attach an extended attribute to every file a process
        // writes, macOS provenance among them. These tests count attributes and
        // assert what a purge admits, so the fixture says what it starts with rather
        // than inheriting whatever the host put there.
        strip_extended_attributes(home.path()).unwrap();
        assert_eq!(certify_backend(&cache).unwrap(), backend);
        assert_eq!(certify_backend(state.path()).unwrap(), backend);
        assert_eq!(
            std::fs::metadata(&cache).unwrap().dev(),
            std::fs::metadata(state.path()).unwrap().dev(),
            "source and state must have the same device identity; sealed production admission proves the mount binding"
        );
        let anchor = state.path().join("degu-integration-activation-anchor");
        std::fs::create_dir_all(&anchor).unwrap();
        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();
        let anchor = std::fs::canonicalize(anchor).unwrap();
        Some(Self {
            home,
            state,
            cache,
            anchor,
        })
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        self.command(args).output().unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("degu"));
        command
            .env_clear()
            .env("HOME", self.home.path())
            .env("LOGNAME", test_config_home())
            .env("XDG_CONFIG_HOME", test_config_home())
            .env("XDG_STATE_HOME", self.state.path())
            .env("DEGU_INTEGRATION_TEST_ANCHOR", &self.anchor)
            // Intentionally omit DEGU_INTEGRATION_TEST_LEGACY_CLEAN.
            .args(args);
        command
    }

    fn assert_preview_assessed(&self) {
        let parent = self.cache.parent().unwrap();
        let parent_mode = std::fs::metadata(parent).unwrap().mode();
        self.assert_no_activation_or_created_lifecycle_state();
        let output = self.run(&["clean", "-n", "--json"]);
        assert_output_success(&output);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["planned"].as_array().unwrap().len(), 1, "{report:#}");
        let preflight = report["staging_preflight"].as_array().unwrap();
        assert_eq!(preflight.len(), 1, "{report:#}");
        assert_eq!(preflight[0]["status"], "tree_policy_assessed");
        assert_eq!(preflight[0]["contains_internal_hardlinks"], false);
        assert_eq!(
            preflight[0]["pending_validation"],
            serde_json::json!({
                "source_parent_seal": "requires_execution",
                "regular_file_content_read_and_proof": "requires_execution",
                "runtime_revalidation": "requires_execution",
            })
        );
        assert!(preflight[0].get("kind").is_none());
        assert_eq!(std::fs::metadata(parent).unwrap().mode(), parent_mode);
        self.assert_no_activation_or_created_lifecycle_state();
    }

    /// Returns the JSON report it checked, for a caller with more to check in it.
    fn assert_preview_blocked(&self, kind: &str, reason: &str) -> serde_json::Value {
        let parent = self.cache.parent().unwrap();
        let parent_mode = std::fs::metadata(parent).unwrap().mode();
        self.assert_no_activation_or_created_lifecycle_state();

        let output = self.run(&["clean", "-n", "--json"]);
        assert_output_success(&output);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let planned = report["planned"].as_array().unwrap();
        assert_eq!(
            planned.len(),
            1,
            "preview did not retain fixture: {report:#}"
        );
        assert_eq!(
            planned[0]["path"],
            std::fs::canonicalize(&self.cache)
                .unwrap()
                .to_string_lossy()
                .as_ref()
        );
        assert_eq!(planned[0]["disposition"]["mode"], "eligible");
        let preflight = report["staging_preflight"].as_array().unwrap();
        assert_eq!(preflight.len(), 1, "{report:#}");
        assert_eq!(preflight[0]["path"], planned[0]["path"]);
        assert_eq!(preflight[0]["status"], "blocked");
        assert_eq!(preflight[0]["kind"], kind);
        assert!(preflight[0]["category"].is_string());
        assert!(
            preflight[0]["reason"].as_str().unwrap().contains(reason),
            "{report:#}"
        );

        let human = self.run(&["clean", "-n"]);
        assert_output_success(&human);
        let stdout = String::from_utf8(human.stdout).unwrap();
        assert!(
            stdout.contains("Blocked by sealed staging preflight"),
            "{stdout}"
        );
        assert!(stdout.contains(reason), "{stdout}");
        assert!(!stdout.contains("Eligible to clean"), "{stdout}");
        assert!(!stdout.contains("Would move"), "{stdout}");
        assert!(stdout.contains("pip"), "{stdout}");

        assert_eq!(std::fs::metadata(parent).unwrap().mode(), parent_mode);
        self.assert_no_activation_or_created_lifecycle_state();
        assert!(self.cache.is_dir());
        report
    }

    // This is intentionally a mutation/activation assertion, not a claim that
    // the whole dry-run avoids lifecycle reads: expiry preview may inspect
    // existing operation and trash state.
    fn assert_no_activation_or_created_lifecycle_state(&self) {
        let degu_state = self.state.path().join("degu");
        assert!(!degu_state.exists(), "dry-run created XDG state");
        assert!(
            !degu_state.join("trash").exists(),
            "dry-run created trash state"
        );
        assert!(
            !degu_state.join("sealed-staging/seal.wal").exists(),
            "dry-run created or activated the sealed WAL"
        );
        for name in [
            "sealed-staging.authority",
            "sealed-staging.prepare",
            "sealed-staging.active",
        ] {
            assert!(!self.anchor.join(name).exists(), "dry-run created {name}");
        }
    }
}

fn assert_rejected(output: &std::process::Output, expected: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "rejected clean unexpectedly succeeded"
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["planned"].as_array().unwrap().len(), 1, "{report:#}");
    let executed = report["executed"].as_array().unwrap();
    assert_eq!(executed.len(), 1, "{report:#}");
    assert_eq!(executed[0]["state"], "stage_failed");
    assert_eq!(executed[0]["purged"], false);
    assert!(executed[0]["trash_entry"].is_null());
    let reason = executed[0]["outcome"]["failed"]["reason"].as_str().unwrap();
    assert!(
        reason.contains("sealed batch preflight rejected"),
        "{reason}"
    );
    assert!(reason.contains(expected), "{reason}");
    assert!(
        stderr.contains("one or more clean locations failed"),
        "{stderr}"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_ordinary_xattr(path: &Path) -> Vec<u8> {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(path).unwrap();
    #[cfg(target_os = "linux")]
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"user.degu-proof-v3".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    #[cfg(target_os = "macos")]
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"com.apple.quarantine".as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    assert!(size >= 0, "failed to size ordinary xattr");
    let mut value = vec![0_u8; size as usize];
    #[cfg(target_os = "linux")]
    let read = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"user.degu-proof-v3".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    #[cfg(target_os = "macos")]
    let read = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"com.apple.quarantine".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    assert_eq!(read, size, "failed to read ordinary xattr");
    value
}

/// A plan holding both a purgeable hardlink group and a retained
/// directory-xattr entry is where the two were conflated. The surface a reader
/// actually sees for this is the dry-run plan — the execution-path mechanism
/// line has no preview assessment to consult, which is why its "some entries
/// are retained" variants were unreachable and were deleted rather than
/// reworded. So this pins the dry run: the retained thing is named by what
/// retains it, and no surface describes the hardlink group as retained.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_mixed_plan_names_only_what_it_retains() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let original = fixture.cache.join("wheel.whl");
    let alias = fixture.cache.join("wheel-alias.whl");
    std::fs::hard_link(&original, &alias).unwrap();
    let nested = fixture.cache.join("wheels");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(nested.join("inner.whl"), b"inner").unwrap();
    set_ordinary_xattr(&nested, b"on-a-directory");

    let json = fixture.run(&["clean", "-n", "--purge", "--json"]);
    assert_output_success(&json);
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let assessed = &json["staging_preflight"][0];
    assert_eq!(assessed["contains_internal_hardlinks"], true, "{json:#}");
    assert_eq!(assessed["directory_xattrs_block_purge"], true, "{json:#}");
    assert_eq!(assessed["purge_admission"]["supported"], false, "{json:#}");
    assert_eq!(
        assessed["purge_admission"]["limitation"],
        "directory extended attributes may be staged and undone, but sealed purge is unsupported",
        "the limitation must name what causes it: {json:#}"
    );

    let human = fixture.run(&["clean", "-n", "--purge"]);
    assert_output_success(&human);
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.contains("directory extended attributes"),
        "the retained reason must be named: {human}"
    );
    // The contradiction this guards is in the conjunction, not in either half:
    // the same location claimed "permanent deletion are all supported" for its
    // hardlink groups while the plan line said it would not be permanently
    // deleted. Asserting each half on its own could not see it.
    let claims_supported = human.contains("permanent deletion are all supported")
        || human.contains("permanently deleted through exact object-bound authority");
    let claims_unsupported = human.contains("not permanently delete");
    assert!(
        !(claims_supported && claims_unsupported),
        "one plan said both that it would and would not permanently delete: {human}"
    );
    assert!(
        claims_unsupported,
        "a plan whose only location is retained must say so: {human}"
    );
}
