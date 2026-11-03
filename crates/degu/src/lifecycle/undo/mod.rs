mod report;
mod restore;
mod selection;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use degu_core::authority::TransactionState;
use degu_core::ecosystem::DetectCtx;
use degu_core::oplog::OpOutcome;
use degu_core::staging::{
    ProductionStagingEntry, ReadyStagingEngine, VerifiedUndoFailureDisposition, VerifiedUndoRequest,
};

use super::failure::{root_cause, transaction_hex};
use super::journal::{OperationLog, VerifiedRestoreRecord, verified_restore_record};
use super::mount;
use restore::restore_selection;
use selection::select_actionable_undo_group;

pub(crate) use report::{
    UndoAmbiguousEntry, UndoEntry, UndoFailedEntry, UndoLogFailure, UndoReport,
};

/// Restore one reclamation group: the one `wanted` names, or the latest that can
/// still be undone.
pub(crate) fn undo_group(
    ctx: &DetectCtx,
    engine: Option<&mut ReadyStagingEngine>,
    blocker: &dyn Fn(&Path) -> Option<String>,
    wanted: Option<&str>,
) -> Result<Option<UndoReport>> {
    let log = OperationLog::new(ctx);
    let records = log.read()?;
    let legacy_selection = match wanted {
        // Finding the named group is not the same as being able to undo it: a
        // group whose staging never moved is still recorded, and acting on it
        // would report a restore of nothing.
        Some(id) => selection::select_actionable_undo_group_named(&records, id)
            .filter(|group| group.actionable)
            .map(|group| group.selection),
        None => select_actionable_undo_group(&records),
    };

    // Read before the engine is consumed: the reporting log is a projection, and a
    // group the WAL can still restore may have no record in it at all.
    let sealed_groups = engine
        .as_deref()
        .map(sealed_undoable_groups)
        .unwrap_or_default();

    if let Some(engine) = engine
        && let Some(report) = undo_group_verified(ctx, &log, &records, engine, wanted)?
    {
        return Ok(Some(report));
    }

    let Some(selection) = legacy_selection else {
        if let Some(id) = wanted {
            return Err(no_such_undoable_group(&records, &sealed_groups, id));
        }
        return Ok(None);
    };
    let reclamation_label = selection
        .reclamation_id
        .clone()
        .unwrap_or_else(|| "-".to_string());
    let span = tracing::info_span!(target: "degu", "undo", reclamation_id = %reclamation_label);
    let _guard = span.enter();
    let report = restore_selection(&log, selection, blocker)?;
    trace_summary(&report, &reclamation_label);
    Ok(Some(report))
}

fn undo_group_verified(
    ctx: &DetectCtx,
    log: &OperationLog,
    records: &[degu_core::oplog::OpRecord],
    engine: &mut ReadyStagingEngine,
    wanted: Option<&str>,
) -> Result<Option<UndoReport>> {
    let entries = engine.production_entries();
    let Some(latest) = entries.iter().rev().find(|entry| {
        sealed_undo_active(entry.state()) && wanted.is_none_or(|id| entry.reclamation_id() == id)
    }) else {
        return Ok(None);
    };
    let reclamation_id = latest.reclamation_id().to_owned();
    let sealed_paths = entries
        .iter()
        .filter(|entry| entry.reclamation_id() == reclamation_id)
        .map(|entry| {
            mount::entry_anchor(&ctx.home, entry)
                .map(|anchor| projected_paths(&anchor, entry))
                .with_context(|| {
                    format!(
                        "failed to project mount-domain mapping for transaction {:?}",
                        entry.transaction()
                    )
                })
        })
        .collect::<Result<HashSet<_>>>()?;
    let group = entries
        .iter()
        .filter(|entry| {
            entry.reclamation_id() == reclamation_id && sealed_undo_active(entry.state())
        })
        .map(|entry| {
            mount::entry_anchor(&ctx.home, entry)
                .map(|anchor| (entry, anchor))
                .with_context(|| {
                    format!(
                        "failed to reopen mount-domain anchor for verified undo transaction {:?}",
                        entry.transaction()
                    )
                })
        })
        .collect::<Result<Vec<_>>>()?;

    let same_group_selection =
        selection::select_actionable_undo_group_named(records, &reclamation_id)
            .map(|group| group.selection);
    if let Some(blocked) = block_mixed_group(
        &reclamation_id,
        &sealed_paths,
        same_group_selection.as_ref(),
    ) {
        trace_summary(&blocked, &reclamation_id);
        return Ok(Some(blocked));
    }

    let mut report = UndoReport::new(Some(reclamation_id.clone()));
    let mut recovery_blocked = false;
    for (entry, anchor) in group {
        let (original, trash_entry) = projected_paths(&anchor, entry);
        if entry.state() == TransactionState::UndoConflict {
            report.ambiguous.push(UndoAmbiguousEntry {
                path: original,
                trash_entry,
                reclamation_id: Some(reclamation_id.clone()),
            });
            continue;
        }
        if recovery_blocked {
            report.failed.push(UndoFailedEntry {
                path: original,
                trash_entry,
                reason: "an earlier verified undo in this group requires startup recovery; no later item was attempted".into(),
            });
            continue;
        }
        let Some(token) = engine.verified_undo_token(entry.transaction(), &reclamation_id) else {
            report.failed.push(UndoFailedEntry {
                path: original,
                trash_entry,
                reason:
                    "the exact leased WAL could not mint this mapping's one-use verified undo token"
                        .into(),
            });
            continue;
        };
        let request = match mount::open_pair_fds(&anchor) {
            Ok((source, destination)) => VerifiedUndoRequest::new(source, destination),
            Err(error) => {
                report.failed.push(UndoFailedEntry {
                    path: original,
                    trash_entry,
                    reason: format!("failed to open verified undo mount-domain anchors: {error}"),
                });
                continue;
            }
        };

        match engine.undo_verified(token, request) {
            Ok(commit) => {
                debug_assert_eq!(commit.transaction(), entry.transaction());
                report.restored.push(UndoEntry {
                    path: original.clone(),
                    trash_entry: trash_entry.clone(),
                });
                let projection = verified_restore_record(VerifiedRestoreRecord {
                    path: &original,
                    trash_entry: &trash_entry,
                    reclamation_id: &reclamation_id,
                    outcome: OpOutcome::Ok,
                });
                if let Err(error) = log.append(&projection) {
                    report.log_failures.push(UndoLogFailure {
                        path: original,
                        trash_entry,
                        reason: format!(
                            "verified undo completed durably, but the non-authoritative operation log append failed: {error}"
                        ),
                        restored: true,
                    });
                }
            }
            Err(error) => {
                recovery_blocked = matches!(
                    error.disposition(),
                    VerifiedUndoFailureDisposition::RecoveryBlocked
                );
                report.awaiting_room |= error.waits_for_room();
                if matches!(
                    error.disposition(),
                    VerifiedUndoFailureDisposition::Terminal(TransactionState::UndoConflict)
                ) {
                    report.ambiguous.push(UndoAmbiguousEntry {
                        path: original,
                        trash_entry,
                        reclamation_id: Some(reclamation_id.clone()),
                    });
                } else {
                    report.failed.push(UndoFailedEntry {
                        path: original,
                        trash_entry,
                        reason: undo_failure_reason(&error),
                    });
                }
            }
        }
    }
    trace_summary(&report, &reclamation_id);
    Ok(Some(report))
}

/// A named group that nothing can act on is worth spelling out. The reader chose
/// an identifier, so answering "nothing to undo" would read as though that group
/// had already been restored.
/// The groups the WAL can still restore, which is authority rather than report.
fn sealed_undoable_groups(engine: &ReadyStagingEngine) -> Vec<String> {
    let mut groups = engine
        .production_entries()
        .iter()
        .filter(|entry| sealed_undo_active(entry.state()))
        .map(|entry| entry.reclamation_id().to_owned())
        .collect::<Vec<_>>();
    groups.sort_unstable();
    groups.dedup();
    groups
}

fn no_such_undoable_group(
    records: &[degu_core::oplog::OpRecord],
    sealed_groups: &[String],
    wanted: &str,
) -> anyhow::Error {
    let mut available = crate::lifecycle::reconcile::active_trash_state(records)
        .indices
        .into_iter()
        .filter_map(|index| records[index].reclamation_id.clone())
        .collect::<Vec<_>>();
    available.sort_unstable();
    available.dedup();
    // Naming a group that cannot be undone is the mistake this message exists to
    // correct, so offering one here would repeat it.
    available.retain(|id| {
        selection::select_actionable_undo_group_named(records, id)
            .is_some_and(|group| group.actionable)
    });
    available.extend(sealed_groups.iter().cloned());
    available.sort_unstable();
    available.dedup();
    // The claim stays on the identifier that was asked for. Saying nothing at all
    // can be undone would be a claim about the WAL made from the reporting log,
    // and a detached log leaves every staged group restorable.
    if available.is_empty() {
        return anyhow::anyhow!("nothing that can be undone is recorded as reclamation {wanted}");
    }
    anyhow::anyhow!(
        "nothing that can be undone is recorded as reclamation {wanted}; these can be undone: {}",
        available.join(", ")
    )
}

fn block_mixed_group(
    reclamation_id: &str,
    sealed_paths: &HashSet<(PathBuf, PathBuf)>,
    legacy_selection: Option<&selection::UndoSelection>,
) -> Option<UndoReport> {
    let selection = legacy_selection?;
    if selection.reclamation_id.as_deref() != Some(reclamation_id) {
        return None;
    }
    let selected = selection.targets.iter().chain(&selection.ambiguous);
    if selected.clone().all(|record| {
        record
            .trash_entry
            .as_ref()
            .is_some_and(|trash| sealed_paths.contains(&(record.path.clone(), trash.clone())))
    }) {
        return None;
    }

    let reason = "reclamation group mixes legacy/unmapped and WAL-sealed entries; whole-group authority is ambiguous, so no entry was moved";
    let mut report = UndoReport::new(Some(reclamation_id.to_owned()));
    for record in selection.targets.iter().chain(&selection.ambiguous) {
        if let Some(trash_entry) = &record.trash_entry {
            report.failed.push(UndoFailedEntry {
                path: record.path.clone(),
                trash_entry: trash_entry.clone(),
                reason: reason.into(),
            });
        }
    }
    for (path, trash_entry) in sealed_paths {
        if !selection
            .targets
            .iter()
            .chain(&selection.ambiguous)
            .any(|record| record.path == *path && record.trash_entry.as_ref() == Some(trash_entry))
        {
            report.failed.push(UndoFailedEntry {
                path: path.clone(),
                trash_entry: trash_entry.clone(),
                reason: reason.into(),
            });
        }
    }
    Some(report)
}

pub(super) fn projected_paths(home: &Path, entry: &ProductionStagingEntry) -> (PathBuf, PathBuf) {
    (
        home.join(entry.source_parent().relative_path())
            .join(entry.source_basename()),
        home.join(entry.destination_parent().relative_path())
            .join(entry.destination_basename()),
    )
}

fn sealed_undo_active(state: TransactionState) -> bool {
    matches!(
        state,
        TransactionState::VerifiedCommitted | TransactionState::UndoConflict
    )
}

/// What stopped this undo, as something the reader can act on where there is an
/// action. An occupied original is the ordinary case -- a cache cleaned and then
/// refilled by its own tool -- and naming a transaction for it would offer the reader
/// the one fact they cannot use. Everything else is a real failure, where the
/// transaction and the stage are what a report would be chased by.
fn undo_failure_reason(error: &degu_core::staging::VerifiedUndoError) -> String {
    if error.is_disk_full() {
        return if matches!(
            error.disposition(),
            VerifiedUndoFailureDisposition::NotStarted
        ) {
            format!(
                "no room to check the staged copy, so nothing was restored and it stays in the trash; free some space and undo again: {}",
                root_cause(error)
            )
        } else {
            format!(
                "no room to finish checking the staged copy; its directory modes are already restored and it has not moved. The next degu run with room finishes the undo, as long as nothing has been created at the original path: anything there has to be moved aside first: {}",
                root_cause(error)
            )
        };
    }
    // The log itself filled once the undo was under way. How far it got is what a
    // failed append cannot say, so this claims neither a restore nor its absence.
    if error.waits_for_room() {
        return format!(
            "ran out of room writing the log, so this undo stopped and has not settled whether it moved. Free some space: the next degu command settles it before doing anything else, and says so if it cannot: {}",
            root_cause(error)
        );
    }
    if error.is_destination_occupied() {
        return "the original location already holds something, so the staged copy was left where it is; move what is there aside and undo again, or purge the entry to accept the deletion".to_owned();
    }
    format!(
        "verified undo transaction {} failed during {}: {}",
        transaction_hex(error.transaction()),
        error.stage(),
        root_cause(error)
    )
}

fn trace_summary(report: &UndoReport, reclamation_label: &str) {
    tracing::info!(
        target: "degu",
        restored = report.restored.len(),
        failed = report.failure_count(),
        log_failures = report.log_failures.len(),
        gone = report.gone.len(),
        ambiguous = report.ambiguous.len(),
        reclamation_id = %reclamation_label,
        "undo summary"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use degu_core::oplog::{OpAction, OpRecord};

    /// A detached reporting log leaves every staged group restorable from the WAL,
    /// so the refusal may neither hide those groups nor deny that any exist.
    #[test]
    fn a_detached_log_does_not_deny_what_the_wal_still_holds() {
        let staged = ["1790000000000-1".to_owned()];
        let message = format!("{}", no_such_undoable_group(&[], &staged, "unknown"));
        assert!(message.contains("unknown"), "{message}");
        assert!(
            message.contains("these can be undone: 1790000000000-1"),
            "{message}"
        );

        let nothing = format!("{}", no_such_undoable_group(&[], &[], "unknown"));
        assert!(nothing.contains("unknown"), "{nothing}");
        assert!(
            !nothing.contains("no staged clean can be undone"),
            "the refusal may not answer for the WAL from the log: {nothing}"
        );
    }

    fn record(path: &str, trash: &str) -> OpRecord {
        OpRecord {
            ts: "2026-01-01T00:00:00Z".into(),
            tool_version: "test".into(),
            command: "clean".into(),
            action: OpAction::Trash,
            path: PathBuf::from(path),
            bytes_allocated: 1,
            inodes: 1,
            trash_entry: Some(PathBuf::from(trash)),
            reclamation_id: Some("group".into()),
            expected_identity: None,
            destination_parent: None,
            outcome: OpOutcome::Ok,
        }
    }

    #[test]
    fn terminal_wal_mapping_does_not_make_active_same_group_look_legacy() {
        let terminal = record("/source/old", "/trash/old");
        let active = record("/source/current", "/trash/current");
        let selection = selection::UndoSelection {
            targets: vec![terminal.clone(), active.clone()],
            ambiguous: Vec::new(),
            reclamation_id: Some("group".into()),
        };
        let sealed_paths = [
            (terminal.path.clone(), terminal.trash_entry.clone().unwrap()),
            (active.path.clone(), active.trash_entry.clone().unwrap()),
        ]
        .into_iter()
        .collect();
        assert!(block_mixed_group("group", &sealed_paths, Some(&selection)).is_none());
    }
}
