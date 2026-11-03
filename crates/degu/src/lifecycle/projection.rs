//! Bringing the operation log up to what the WAL already says is staged.
//!
//! An entry can reach `VerifiedCommitted` with no record in the log: the check that
//! commits it can finish in a later run than the one that moved it, and the append
//! itself can fail on the disk that made the move hard. The listing, `degu ops` and
//! an origin selector read only the log, so such an entry would have no origin there
//! for as long as it stayed staged. The WAL holds the mapping, so the record is
//! written from it. The log stays a projection: undo and purge take their authority
//! from the WAL whatever is written here, and a record this module writes names
//! nothing the WAL has not already authenticated.
//!
//! A repaired record is stamped when it is written, because the WAL keeps no time.
//! Expiry counts from there, so the entry is retained longer than it would have been
//! and never shorter.

use std::path::Path;

use degu_core::authority::TransactionState;
use degu_core::ecosystem::DetectCtx;
use degu_core::oplog::ObjectIdentity;
use degu_core::staging::{
    ForwardDirectoryIdentityProbe, ProductionStagingEntry, probe_forward_directory_identity,
};

use super::identity;
use super::journal::{OperationLog, RepairRecord, repair_record};
use super::mount;
use super::reconcile::{RecordedTrash, reconciled_trash_info};
use super::undo::projected_paths;

/// Best effort at every step: the store is sound without this, a full disk is the
/// likeliest reason it fails, and the next session tries again.
pub(super) fn repair_committed(ctx: &DetectCtx, entries: &[ProductionStagingEntry]) {
    let committed = entries
        .iter()
        .filter(|entry| {
            matches!(
                entry.state(),
                TransactionState::VerifiedCommitted | TransactionState::Purgeable
            )
        })
        .collect::<Vec<_>>();
    if committed.is_empty() {
        return;
    }
    let log = OperationLog::new(ctx);
    let recorded = match log.read() {
        Ok(records) => reconciled_trash_info(&records),
        Err(error) => {
            tracing::warn!(target: "degu", %error, "could not read the operation log to repair it");
            return;
        }
    };
    for entry in committed {
        if let Err(error) = repair_entry(ctx, &log, &recorded, entry) {
            tracing::warn!(
                target: "degu",
                %error,
                transaction = ?entry.transaction(),
                "could not record a staged entry in the operation log; the WAL remains authoritative"
            );
        }
    }
}

fn repair_entry(
    ctx: &DetectCtx,
    log: &OperationLog,
    recorded: &RecordedTrash,
    entry: &ProductionStagingEntry,
) -> std::io::Result<()> {
    let anchor = mount::entry_anchor(&ctx.home, entry)?;
    let (original, trash_entry) = projected_paths(&anchor, entry);
    if recorded.get(&trash_entry).is_some() {
        return Ok(());
    }
    // The record states what is at that path, so it is written only for the object
    // the WAL names. A stranger there is for the listing to show as unexplained.
    if !matches!(
        probe_forward_directory_identity(&trash_entry, entry.root_identity()),
        ForwardDirectoryIdentityProbe::Match
    ) {
        return Ok(());
    }
    let expected_identity = ObjectIdentity::capture(&trash_entry)?;
    let (bytes_allocated, inodes) = measured(&trash_entry);
    log.append(&repair_record(RepairRecord {
        path: original.clone(),
        bytes_allocated,
        inodes,
        trash_entry,
        reclamation_id: entry.reclamation_id().to_owned(),
        expected_identity,
        // The parent's identity only helps a restore that WAL authority does not
        // use, and the source's parent may be gone by now.
        destination_parent: original
            .parent()
            .and_then(|parent| identity::capture_parent_following(parent).ok()),
    }))
}

/// A size is reporting only, so one that cannot be measured is left at zero rather
/// than costing the entry its origin.
fn measured(path: &Path) -> (u64, u64) {
    degu_walk::measure(path, &degu_walk::WalkOptions::default())
        .map_or((0, 0), |stats| (stats.bytes_allocated, stats.inodes))
}
