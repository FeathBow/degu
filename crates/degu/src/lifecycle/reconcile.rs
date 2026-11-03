use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use degu_core::oplog::{
    ObjectIdentity, OpAction, OpOutcome, OpRecord, PendingProbe, PendingState,
    reconcile_pending_move,
};

pub(crate) struct TrashOplogInfo {
    pub(crate) staged_at: Option<jiff::Timestamp>,
    pub(crate) original: PathBuf,
    /// The recorded operation state or object identity cannot be confirmed.
    pub(crate) ambiguous: bool,
    /// The group one clean staged this entry as part of, when the record named
    /// one. `degu undo` acts on a whole group, so this is what selects it.
    pub(crate) reclamation_id: Option<String>,
}

/// Recorded trash entries, matched against the ones a walk finds.
///
/// A record names where an entry went when it was staged, and a later run may reach
/// that same directory under another spelling — a symlinked state directory is the
/// same state directory. Both sides are resolved before they are compared, and one
/// type owns that rule: a lookup site that compared the spellings instead would
/// silently lose every origin and group the log had recorded.
pub(crate) struct RecordedTrash {
    by_resolved: HashMap<PathBuf, TrashOplogInfo>,
}

impl RecordedTrash {
    pub(crate) fn get(&self, entry: &Path) -> Option<&TrashOplogInfo> {
        self.by_resolved.get(&resolved(entry))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&PathBuf, &TrashOplogInfo)> {
        self.by_resolved.iter()
    }

    /// Build one from recorded entries, resolving them the way the log's own
    /// records are resolved, so a test cannot accidentally key it by spelling.
    #[cfg(test)]
    pub(crate) fn from_recorded(
        entries: impl IntoIterator<Item = (PathBuf, TrashOplogInfo)>,
    ) -> Self {
        Self {
            by_resolved: entries
                .into_iter()
                .map(|(entry, info)| (resolved(&entry), info))
                .collect(),
        }
    }
}

/// Indexing resolves like `get`, so a caller cannot reach a record by a spelling
/// that `get` would have missed.
impl std::ops::Index<&Path> for RecordedTrash {
    type Output = TrashOplogInfo;

    fn index(&self, entry: &Path) -> &Self::Output {
        self.get(entry)
            .unwrap_or_else(|| panic!("no recorded trash entry at {}", entry.display()))
    }
}

/// As much of a path as the filesystem can resolve, and the path itself otherwise:
/// a recorded entry whose object is gone still has to compare equal to itself.
fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn reconciled_trash_info(records: &[OpRecord]) -> RecordedTrash {
    let ActiveTrashState {
        indices,
        ambiguous_restores,
    } = active_trash_state(records);
    let by_resolved = indices
        .into_iter()
        .filter_map(|index| reconciled_record_info(&records[index]))
        .map(|(entry, mut info)| {
            info.ambiguous |= ambiguous_restores.contains(&entry);
            (resolved(&entry), info)
        })
        .collect();
    RecordedTrash { by_resolved }
}

pub(crate) fn reconciled_record_info(record: &OpRecord) -> Option<(PathBuf, TrashOplogInfo)> {
    let entry = record.trash_entry.clone()?;
    let ambiguous = match record.outcome {
        OpOutcome::Ok => match recorded_entry_state(record, &entry) {
            RecordedEntryState::Match => false,
            RecordedEntryState::Missing => return None,
            RecordedEntryState::Ambiguous => true,
        },
        OpOutcome::Pending => pending_ambiguity(record, &entry)?,
        OpOutcome::Failed { .. } if probe_exists_no_follow(&entry) => true,
        OpOutcome::Failed { .. } => return None,
    };
    let info = TrashOplogInfo {
        staged_at: record.ts.parse::<jiff::Timestamp>().ok(),
        original: record.path.clone(),
        reclamation_id: record.reclamation_id.clone(),
        ambiguous,
    };
    Some((entry, info))
}

fn pending_ambiguity(record: &OpRecord, entry: &Path) -> Option<bool> {
    match reconcile_pending_record(record, entry) {
        PendingState::Moved => Some(false),
        PendingState::AmbiguousBothExist | PendingState::AmbiguousIdentity => Some(true),
        PendingState::NotMoved | PendingState::AmbiguousBothMissing => None,
    }
}

#[cfg(test)]
pub(crate) fn active_trash_indices(records: &[OpRecord]) -> Vec<usize> {
    active_trash_state(records).indices
}

pub(crate) struct ActiveTrashState {
    pub(crate) indices: Vec<usize>,
    pub(crate) ambiguous_restores: HashSet<PathBuf>,
}

pub(crate) fn active_trash_state(records: &[OpRecord]) -> ActiveTrashState {
    let mut scan = ActiveTrashScan::default();
    for (index, record) in records.iter().enumerate().rev() {
        scan.visit(index, record);
    }
    ActiveTrashState {
        indices: scan.active,
        ambiguous_restores: scan.ambiguous_restores,
    }
}

#[derive(Default)]
struct ActiveTrashScan {
    named_later: HashSet<PathBuf>,
    restored: HashSet<PathBuf>,
    purged: HashSet<PathBuf>,
    named_restore_later: HashSet<PathBuf>,
    ambiguous_restores: HashSet<PathBuf>,
    active: Vec<usize>,
}

impl ActiveTrashScan {
    fn visit(&mut self, index: usize, record: &OpRecord) {
        match (&record.action, &record.outcome, &record.trash_entry) {
            (OpAction::Restore, outcome, Some(entry)) => self.visit_restore(RestoreVisit {
                record,
                entry,
                outcome,
            }),
            (OpAction::Purge, OpOutcome::Ok, None) => {
                self.purged.insert(record.path.clone());
            }
            (OpAction::Trash, outcome, Some(entry)) => self.visit_trash(TrashVisit {
                index,
                entry,
                outcome,
            }),
            _ => {}
        }
    }

    fn visit_restore(&mut self, visit: RestoreVisit<'_>) {
        if self.named_later.contains(visit.entry) {
            return;
        }
        if !self.named_restore_later.insert(visit.entry.to_path_buf()) {
            return;
        }
        match visit.outcome {
            OpOutcome::Ok => {
                self.restored.insert(visit.entry.to_path_buf());
            }
            OpOutcome::Pending => match reconcile_pending_restore(visit.record, visit.entry) {
                PendingState::Moved => {
                    self.restored.insert(visit.entry.to_path_buf());
                }
                PendingState::AmbiguousBothExist
                | PendingState::AmbiguousBothMissing
                | PendingState::AmbiguousIdentity => {
                    self.ambiguous_restores.insert(visit.entry.to_path_buf());
                }
                PendingState::NotMoved => {}
            },
            OpOutcome::Failed { .. } => {}
        }
    }

    fn visit_trash(&mut self, visit: TrashVisit<'_>) {
        let active = matches!(visit.outcome, OpOutcome::Pending | OpOutcome::Ok)
            || matches!(visit.outcome, OpOutcome::Failed { .. })
                && probe_exists_no_follow(visit.entry);
        if active
            && !self.named_later.contains(visit.entry)
            && !self.restored.contains(visit.entry)
            && !self.purged.contains(visit.entry)
        {
            self.active.push(visit.index);
        }
        self.named_later.insert(visit.entry.to_path_buf());
    }
}

struct RestoreVisit<'a> {
    record: &'a OpRecord,
    entry: &'a Path,
    outcome: &'a OpOutcome,
}

struct TrashVisit<'a> {
    index: usize,
    entry: &'a Path,
    outcome: &'a OpOutcome,
}

pub(crate) fn reconcile_pending_record(record: &OpRecord, entry: &Path) -> PendingState {
    reconcile_pending(record, &record.path, entry)
}

fn reconcile_pending(record: &OpRecord, source: &Path, destination: &Path) -> PendingState {
    let (source_probe, destination_probe) = (identity_probe(source), identity_probe(destination));
    let expected = comparable_expected(
        record,
        [(source_probe, source), (destination_probe, destination)],
    );
    reconcile_pending_move(source_probe, destination_probe, expected)
}

/// What a pending record can be compared against on this node. An entry moved by
/// path with a handle is identified by that handle: when the object found carries
/// it, its device and ctime are whatever they read now, since another client numbers
/// devices for itself and a job still writing moves the ctime. When it does not,
/// nothing can match. A record with no handle is compared as it stands.
fn comparable_expected(
    record: &OpRecord,
    probes: [(PendingProbe, &Path); 2],
) -> Option<ObjectIdentity> {
    let expected = record.expected_identity?;
    if !record.moved_by_path || record.object_handle.is_none() {
        return Some(expected);
    }
    let Some((observed, path)) = probes.into_iter().find_map(|(probe, path)| match probe {
        PendingProbe::Present(identity) => Some((identity, path)),
        _ => None,
    }) else {
        return Some(expected);
    };
    record
        .pending_identifies(&observed, path)
        .then_some(observed)
}

fn identity_probe(path: &Path) -> PendingProbe {
    match ObjectIdentity::capture(path) {
        Ok(identity) => PendingProbe::Present(identity),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => PendingProbe::Missing,
        Err(_) => PendingProbe::Failed,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecordedEntryState {
    Match,
    Missing,
    Ambiguous,
}

pub(crate) fn recorded_entry_state(record: &OpRecord, entry: &Path) -> RecordedEntryState {
    match ObjectIdentity::capture(entry) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RecordedEntryState::Missing,
        Err(_) => RecordedEntryState::Ambiguous,
        Ok(actual) if record.identifies(&actual, entry) => RecordedEntryState::Match,
        Ok(_) => RecordedEntryState::Ambiguous,
    }
}

fn reconcile_pending_restore(record: &OpRecord, entry: &Path) -> PendingState {
    reconcile_pending(record, entry, &record.path)
}

pub(crate) fn probe_exists_no_follow(path: &Path) -> bool {
    // Probe errors must remain ambiguous rather than authorize restore or expiry.
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests;
