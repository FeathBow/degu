//! What to say when a filesystem or a quota has run out: where room can come from,
//! without promising how much of it a run would need. The sizes that have been
//! measured describe one tree on one filesystem, so no number here claims to be
//! enough.

use crate::lifecycle::{Lifecycle, TrashEntry, WaitingForRoom};
use crate::presentation::human_bytes;
use degu_core::ecosystem::DetectCtx;
use degu_core::finding::Finding;
use degu_core::room::{ran_out_of_room, says_out_of_room};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// Below these a preview says the room is short. They decide only whether to
/// mention it: a run can still fit under them or fail above them.
const LOW_BYTES: u64 = 16 * 1024 * 1024;
const LOW_INODES: u64 = 64;
const NATIVE_CAP: usize = 3;
const PROBE_CAP: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Case {
    Clean,
    Undo,
    Purge,
    Init,
}

/// A batch's closing error, for a batch whose items said they ran out of room in
/// their own reasons. `waiting` is when one of them left an entry whose check or log
/// the next session has to finish, which every other command then waits behind.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct ItemsShort {
    message: &'static str,
    waiting: bool,
}

/// The error a batch closes with: its items keep their reasons as text, so a shortage
/// is read back from those, and only then does the close carry advice.
pub(crate) fn batch_failure<'a>(
    message: &'static str,
    mut reasons: impl Iterator<Item = &'a str>,
    waiting: bool,
) -> anyhow::Error {
    if reasons.any(says_out_of_room) {
        ItemsShort { message, waiting }.into()
    } else {
        anyhow::anyhow!(message)
    }
}

/// Carries the advice up to where the error is printed, so it reads after the
/// failure it is about. It displays as the error it wraps and nothing more.
#[derive(Debug)]
pub(crate) struct Advised {
    error: anyhow::Error,
    lines: Vec<String>,
}

impl Advised {
    pub(crate) fn text(&self) -> String {
        self.lines.join("\n")
    }
}

impl fmt::Display for Advised {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, formatter)
    }
}

impl std::error::Error for Advised {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

/// A tool's own cleanup command and how much that tool holds here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Native {
    tool: String,
    command: &'static str,
    bytes: u64,
}

/// What `degu trash purge` could reach.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrashTotal {
    bytes: u64,
    entries: usize,
    shared: bool,
    lower_bound: bool,
}

/// The tightest room seen across the filesystems a run would write to.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Left {
    bytes: Option<u64>,
    inodes: Option<u64>,
}

fn is_short(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<ItemsShort>() || ran_out_of_room(cause))
}

/// `error`, with what to do about it when it is a shortage of room; any other
/// failure comes back untouched, because freeing space would not help it.
pub(crate) fn advise(
    error: anyhow::Error,
    case: Case,
    ctx: Option<&DetectCtx>,
    natives: &[Native],
) -> anyhow::Error {
    if !is_short(&error) {
        return error;
    }
    // Purge cannot be offered past an entry it has to wait behind, and it would be
    // measuring that same entry.
    let lines = if is_waiting(&error) {
        waiting_lines(natives)
    } else {
        advice_lines(case, ctx.and_then(trash_total), natives)
    };
    anyhow::Error::new(Advised { error, lines })
}

fn is_waiting(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<WaitingForRoom>()
            || cause
                .downcast_ref::<ItemsShort>()
                .is_some_and(|short| short.waiting)
    })
}

fn trash_total(ctx: &DetectCtx) -> Option<TrashTotal> {
    // Best effort: this is said beside a failure, and must not become one.
    let entries = Lifecycle::new(ctx).trash_entries().ok()?;
    total_of(&entries)
}

fn total_of(entries: &[TrashEntry]) -> Option<TrashTotal> {
    if entries.is_empty() {
        return None;
    }
    Some(TrashTotal {
        bytes: entries.iter().fold(0, |total, entry| {
            total.saturating_add(entry.bytes_allocated)
        }),
        entries: entries.len(),
        shared: entries.iter().any(|entry| entry.bytes_hardlinked > 0),
        lower_bound: entries.iter().any(|entry| entry.lower_bound),
    })
}

impl TrashTotal {
    fn amount(self) -> String {
        let bytes = human_bytes(self.bytes);
        // Purging a hardlink-shared file frees nothing while another name holds
        // it, so that total is a ceiling however it was measured.
        let size = if self.shared {
            format!("up to {bytes}")
        } else if self.lower_bound {
            format!("at least {bytes}")
        } else {
            bytes
        };
        let noun = if self.entries == 1 {
            "entry"
        } else {
            "entries"
        };
        format!("{size} across {} {noun}", self.entries)
    }
}

/// The findings' tools that have a cleanup command of their own, largest first.
pub(crate) fn native_commands<'a>(findings: impl Iterator<Item = &'a Finding>) -> Vec<Native> {
    let mut held = BTreeMap::<String, u64>::new();
    for finding in findings {
        let bytes = held.entry(finding.ecosystem().to_owned()).or_default();
        *bytes = bytes.saturating_add(finding.bytes_allocated());
    }
    let mut natives = degu_adapters::all()
        .iter()
        .filter_map(|adapter| {
            let bytes = *held.get(adapter.id())?;
            let command = adapter.ecosystem().native_cleanup_command()?;
            (bytes > 0).then(|| Native {
                tool: adapter.id().to_owned(),
                command,
                bytes,
            })
        })
        .collect::<Vec<_>>();
    natives.sort_by(|left, right| {
        right
            .bytes
            .cmp(&left.bytes)
            .then_with(|| left.tool.cmp(&right.tool))
    });
    natives.truncate(NATIVE_CAP);
    natives
}

fn native_line(native: &Native) -> String {
    format!(
        "`{}` is {}'s own way to shrink its {}. It runs without degu and has no undo.",
        native.command,
        native.tool,
        human_bytes(native.bytes)
    )
}

/// "Can", because a tree too large for the in-memory check still needs room, and an
/// entry waiting on its own check holds every purge back.
fn purge_line(trash: TrashTotal) -> String {
    format!(
        "`degu trash purge` can free {}, permanently, and can run with no room left.",
        trash.amount()
    )
}

fn waiting_lines(natives: &[Native]) -> Vec<String> {
    let mut lines = vec![
        "An entry is waiting on a check that needs room of its own, and \
         `degu trash purge` and `degu undo` wait for it too."
            .to_owned(),
    ];
    lines.extend(natives.iter().map(native_line));
    lines.push(
        "So free some space by hand first; the next clean, undo or trash purge finishes the \
         check. `degu scan` and `degu quota` work with no room."
            .to_owned(),
    );
    lines
}

fn advice_lines(case: Case, trash: Option<TrashTotal>, natives: &[Native]) -> Vec<String> {
    let mut lines = Vec::new();
    match case {
        Case::Clean => {
            lines.push(
                "This clean needs room for its log and sidecar, and moving a cache frees \
                 nothing until it is purged."
                    .to_owned(),
            );
            lines.extend(trash.map(purge_line));
            lines.extend(natives.iter().map(native_line));
            lines.push(
                "Otherwise free some space by hand and run this again. `degu scan` and \
                 `degu quota` work with no room."
                    .to_owned(),
            );
        }
        Case::Undo => {
            lines.push(
                "Undo has to check the staged copy first, and restoring it frees nothing."
                    .to_owned(),
            );
            if let Some(trash) = trash {
                lines.push(format!(
                    "`degu trash purge` can free {}, but that permanently deletes what undo \
                     would restore.",
                    trash.amount()
                ));
            }
            lines.push("To keep it, free space somewhere else and undo again.".to_owned());
        }
        Case::Purge => {
            lines.push("Free some space somewhere else and purge again.".to_owned());
        }
        Case::Init => {
            lines.push(
                "Setup needs room for a few small files. `degu scan` and `degu quota` work \
                 without it. Free some space and run `degu init` again."
                    .to_owned(),
            );
        }
    }
    lines
}

/// What the room looks like from `paths`, across their filesystems and the
/// quotas on them. A probe that cannot answer leaves that dimension as it was.
pub(crate) fn room_left(paths: &[PathBuf]) -> Left {
    let mut left = Left::default();
    let mut devices = Vec::new();
    for path in paths {
        let Some(existing) = nearest_existing(path) else {
            continue;
        };
        if devices.len() == PROBE_CAP {
            break;
        }
        let Ok(stat) = rustix::fs::stat(&existing) else {
            continue;
        };
        if devices.contains(&stat.st_dev) {
            continue;
        }
        devices.push(stat.st_dev);
        left.observe_filesystem(&existing);
        left.observe_quota(&existing);
    }
    left
}

fn nearest_existing(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find_map(|ancestor| std::fs::canonicalize(ancestor).ok())
}

impl Left {
    fn observe_filesystem(&mut self, path: &Path) {
        let Ok(stat) = rustix::fs::statvfs(path) else {
            return;
        };
        self.lower_bytes(stat.f_bavail.saturating_mul(stat.f_frsize));
        // A filesystem with no fixed inode table reports zero of everything.
        if stat.f_files > 0 {
            self.lower_inodes(stat.f_favail);
        }
    }

    fn observe_quota(&mut self, path: &Path) {
        let Ok(snapshot) = crate::quota::probe(path) else {
            return;
        };
        if let Some(bytes) = snapshot.space.headroom_to_hard_limit {
            self.lower_bytes(bytes);
        }
        if let Some(inodes) = snapshot.inodes.headroom_to_hard_limit {
            self.lower_inodes(inodes);
        }
    }

    fn lower_bytes(&mut self, bytes: u64) {
        self.bytes = Some(self.bytes.map_or(bytes, |known| known.min(bytes)));
    }

    fn lower_inodes(&mut self, inodes: u64) {
        self.inodes = Some(self.inodes.map_or(inodes, |known| known.min(inodes)));
    }

    fn is_low(self) -> bool {
        self.bytes.is_some_and(|bytes| bytes < LOW_BYTES)
            || self.inodes.is_some_and(|inodes| inodes < LOW_INODES)
    }

    /// Only the dimension that is short: the other one is not news.
    fn phrase(self) -> String {
        let bytes = self
            .bytes
            .filter(|bytes| *bytes < LOW_BYTES)
            .map(|bytes| format!("{} left", human_bytes(bytes)));
        let inodes = self
            .inodes
            .filter(|inodes| *inodes < LOW_INODES)
            .map(|inodes| format!("{inodes} inodes left"));
        bytes
            .into_iter()
            .chain(inodes)
            .collect::<Vec<_>>()
            .join(" and ")
    }
}

/// What a dry run adds when the real run may not fit.
pub(crate) fn preview_lines(
    left: Left,
    trash: Option<TrashTotal>,
    natives: &[Native],
) -> Vec<String> {
    if !left.is_low() {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "Little room here: {}. A clean needs room for its log and sidecar, and moving a cache \
         frees nothing until it is purged.",
        left.phrase()
    )];
    // A preview reads no WAL, so it cannot say this purge will not have to wait.
    lines.extend(trash.map(|trash| {
        format!(
            "`degu trash purge` can free {}, permanently.",
            trash.amount()
        )
    }));
    lines.extend(natives.iter().map(native_line));
    lines
}

/// What a clean adds when staging worked and the filesystem is still nearly full.
pub(crate) fn staged_lines(left: Left, trash: Option<TrashTotal>) -> Vec<String> {
    if !left.is_low() {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "Staging moved it and freed nothing, so room is still short: {}.",
        left.phrase()
    )];
    lines.extend(trash.map(purge_line));
    lines
}

pub(crate) fn preview_hint(ctx: &DetectCtx, paths: &[PathBuf], natives: &[Native]) -> Vec<String> {
    let left = room_left(paths);
    if !left.is_low() {
        return Vec::new();
    }
    preview_lines(left, trash_total(ctx), natives)
}

pub(crate) fn staged_hint(ctx: &DetectCtx, paths: &[PathBuf]) -> Vec<String> {
    let left = room_left(paths);
    if !left.is_low() {
        return Vec::new();
    }
    staged_lines(left, trash_total(ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn trash() -> TrashTotal {
        TrashTotal {
            bytes: 4 * MIB,
            entries: 2,
            shared: false,
            lower_bound: false,
        }
    }

    fn pip() -> Native {
        Native {
            tool: "pip".to_owned(),
            command: "pip cache purge",
            bytes: MIB,
        }
    }

    fn low() -> Left {
        Left {
            bytes: Some(MIB),
            inodes: Some(1_000),
        }
    }

    fn joined(lines: &[String]) -> String {
        lines.join("\n")
    }

    #[test]
    fn clean_names_sources() {
        let text = joined(&advice_lines(Case::Clean, Some(trash()), &[pip()]));
        assert!(text.contains("moving a cache frees nothing"), "{text}");
        assert!(text.contains("`degu trash purge` can free"), "{text}");
        assert!(text.contains("4.0 MiB across 2 entries"), "{text}");
        assert!(text.contains("`pip cache purge`"), "{text}");
        assert!(text.contains("has no undo"), "{text}");
        assert!(text.contains("can run with no room left"), "{text}");
    }

    // An entry waiting on its check holds purge and undo back, so offering either
    // sends the reader to a second failure, and the trash total would count that
    // same entry.
    #[test]
    fn waiting_offers_no_purge() {
        let waiting = |error: anyhow::Error| {
            let advised = advise(error, Case::Clean, None, &[pip()]);
            advised
                .downcast_ref::<Advised>()
                .map(Advised::text)
                .expect("advised")
        };
        let items = anyhow::Error::new(ItemsShort {
            message: "one or more clean locations failed",
            waiting: true,
        });
        for text in [waiting(items), joined(&waiting_lines(&[pip()]))] {
            assert!(text.contains("wait for it too"), "{text}");
            assert!(!text.contains("can free"), "{text}");
            assert!(text.contains("free some space by hand"), "{text}");
            assert!(text.contains("`pip cache purge`"), "{text}");
        }
    }

    // An empty trash has nothing to offer, and a tool with no command of its own
    // has nothing to name, so neither gets a line that would read as an option.
    #[test]
    fn clean_omits_absent_sources() {
        let text = joined(&advice_lines(Case::Clean, None, &[]));
        assert!(!text.contains("trash purge"), "{text}");
        assert!(!text.contains("has no undo"), "{text}");
        assert!(text.contains("free some space by hand"), "{text}");
    }

    // The one option that destroys what the reader was trying to get back has to
    // say so where it is offered.
    #[test]
    fn undo_warns_about_purge() {
        let text = joined(&advice_lines(Case::Undo, Some(trash()), &[]));
        assert!(text.contains("permanently deletes what undo"), "{text}");
        assert!(!text.contains("runs with no room left"), "{text}");
    }

    #[test]
    fn purge_offers_no_purge() {
        let text = joined(&advice_lines(Case::Purge, Some(trash()), &[pip()]));
        assert!(!text.contains("trash purge"), "{text}");
        assert!(text.contains("purge again"), "{text}");
    }

    #[test]
    fn nothing_promises_bytes() {
        for case in [Case::Clean, Case::Undo, Case::Purge, Case::Init] {
            let text = joined(&advice_lines(case, None, &[]));
            assert!(!text.contains("KiB") && !text.contains("MiB"), "{text}");
        }
    }

    #[test]
    fn shared_trash_is_ceiling() {
        let total = TrashTotal {
            shared: true,
            lower_bound: true,
            ..trash()
        };
        assert_eq!(total.amount(), "up to 4.0 MiB across 2 entries");
        let measured = TrashTotal {
            lower_bound: true,
            ..trash()
        };
        assert_eq!(measured.amount(), "at least 4.0 MiB across 2 entries");
        let one = TrashTotal {
            entries: 1,
            ..trash()
        };
        assert_eq!(one.amount(), "4.0 MiB across 1 entry");
    }

    // A preview on a roomy filesystem says nothing, and one a clean might not fit
    // on says the same things a failed clean would.
    #[test]
    fn preview_speaks_when_low() {
        let roomy = Left {
            bytes: Some(LOW_BYTES),
            inodes: Some(LOW_INODES),
        };
        assert!(preview_lines(roomy, Some(trash()), &[pip()]).is_empty());
        assert!(preview_lines(Left::default(), Some(trash()), &[pip()]).is_empty());
        let text = joined(&preview_lines(low(), Some(trash()), &[pip()]));
        assert!(text.contains("1.0 MiB left"), "{text}");
        assert!(!text.contains("inodes left"), "{text}");
        assert!(text.contains("`degu trash purge`"), "{text}");
        assert!(text.contains("`pip cache purge`"), "{text}");
        // It read no WAL, so it cannot say the purge will not have to wait.
        assert!(!text.contains("no room left"), "{text}");
    }

    #[test]
    fn inode_shortage_counts() {
        let short = Left {
            bytes: Some(10 * LOW_BYTES),
            inodes: Some(LOW_INODES - 1),
        };
        assert!(short.is_low());
        assert_eq!(short.phrase(), "63 inodes left");
    }

    #[test]
    fn staged_says_nothing_freed() {
        let text = joined(&staged_lines(low(), Some(trash())));
        assert!(text.contains("freed nothing"), "{text}");
        assert!(text.contains("`degu trash purge`"), "{text}");
        assert!(staged_lines(Left::default(), Some(trash())).is_empty());
    }

    #[test]
    fn other_errors_pass_through() {
        let error = anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EIO));
        let advised = advise(error, Case::Clean, None, &[]);
        assert!(advised.downcast_ref::<Advised>().is_none());
    }

    // The wrapper must not change a word of the error it carries.
    #[test]
    fn advice_keeps_the_error() {
        let plain = || {
            anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EDQUOT))
                .context("failed to create /state")
        };
        let advised = advise(plain(), Case::Clean, None, &[]);
        assert_eq!(format!("{advised:#}"), format!("{:#}", plain()));
        let text = advised.downcast_ref::<Advised>().map(Advised::text);
        assert!(text.is_some_and(|text| text.contains("log and sidecar")));
    }

    // A batch that failed for another reason must not be told to free space, and
    // one of several failures being a shortage is enough for the advice to apply.
    #[test]
    fn batch_reads_its_reasons() {
        const FAILED: &str = "one or more clean locations failed";
        let short = std::io::Error::from_raw_os_error(libc::EDQUOT).to_string();
        let other = std::io::Error::from_raw_os_error(libc::EIO).to_string();
        let plain = batch_failure(FAILED, [other.as_str()].into_iter(), false);
        let plain = advise(plain, Case::Clean, None, &[]);
        assert_eq!(format!("{plain:#}"), FAILED);
        assert!(plain.downcast_ref::<Advised>().is_none());

        let mixed = [other.as_str(), short.as_str()];
        let advised = advise(
            batch_failure(FAILED, mixed.into_iter(), true),
            Case::Clean,
            None,
            &[],
        );
        let text = advised.downcast_ref::<Advised>().map(Advised::text);
        assert!(text.is_some_and(|text| text.contains("wait for it too")));
    }

    #[test]
    fn items_short_counts() {
        const FAILED: &str = "one or more clean locations failed";
        let short = std::io::Error::from_raw_os_error(libc::ENOSPC).to_string();
        let error = batch_failure(FAILED, [short.as_str()].into_iter(), false);
        let advised = advise(error, Case::Clean, None, &[]);
        assert_eq!(format!("{advised:#}"), "one or more clean locations failed");
        let text = advised.downcast_ref::<Advised>().map(Advised::text);
        assert!(text.is_some_and(|text| text.contains("log and sidecar")));
    }

    fn entry(bytes_allocated: u64, bytes_hardlinked: u64, lower_bound: bool) -> TrashEntry {
        TrashEntry {
            entry: PathBuf::from("/trash/0001-cache"),
            original: None,
            bytes_allocated,
            bytes_hardlinked,
            age_days: 0,
            ambiguous: false,
            interrupted_purge: false,
            reclamation_id: None,
            expiring: false,
            lower_bound,
        }
    }

    #[test]
    fn total_reads_the_entries() {
        assert_eq!(total_of(&[]), None);
        assert_eq!(
            total_of(&[entry(MIB, 0, false), entry(2 * MIB, 0, false)]),
            Some(TrashTotal {
                bytes: 3 * MIB,
                entries: 2,
                shared: false,
                lower_bound: false,
            })
        );
        let total = total_of(&[entry(MIB, 0, false), entry(MIB, 4096, true)]).expect("a total");
        assert!(total.shared && total.lower_bound);
    }

    fn finding(ecosystem: &str, bytes: u64) -> Finding {
        use degu_core::finding::{
            FindingCandidate, FindingKind, FindingSource, Ownership, Recovery, RegenCost,
            finalize_findings,
        };
        let candidate = FindingCandidate {
            ecosystem: ecosystem.to_owned(),
            path: PathBuf::from(format!("/cache/{ecosystem}")),
            kind: FindingKind::PackageCache,
            bytes_apparent: bytes,
            bytes_allocated: bytes,
            age_days: Some(1),
            bytes_hardlinked: 0,
            inodes: 2,
            skipped: 0,
            truncated: false,
            unvisited_dirs: 0,
            shared_writable_dirs: 0,
            parent_grants_foreign_mutation: false,
            protected_boundaries: 0,
            protected_credential_boundaries: 0,
            recovery: Recovery::Regenerable {
                cost: RegenCost::Costly,
            },
            ownership: Ownership::Standalone,
            hazard: None,
            rationale: "room advice fixture".to_owned(),
        };
        finalize_findings(vec![candidate], FindingSource::WellKnownRoot)
            .pop()
            .expect("one finding")
    }

    // Only what the adapter really knows: cargo has no entry, so it gets no line
    // however large it is, and the largest three of the rest are named.
    #[test]
    fn natives_only_when_known() {
        let findings = [
            finding("cargo", 900 * MIB),
            finding("pip", MIB),
            finding("pip", 2 * MIB),
            finding("uv", 8 * MIB),
            finding("conda", 4 * MIB),
            finding("npm", 16 * MIB),
            finding("ccache", 0),
        ];
        let natives = native_commands(findings.iter());
        let named = natives
            .iter()
            .map(|native| (native.command, native.bytes))
            .collect::<Vec<_>>();
        assert_eq!(
            named,
            [
                ("npm cache clean --force", 16 * MIB),
                ("uv cache prune", 8 * MIB),
                ("conda clean --all", 4 * MIB),
            ]
        );
        let summed = native_commands(findings[1..3].iter());
        assert_eq!(summed[0].bytes, 3 * MIB);
    }

    #[test]
    fn missing_path_reaches_ancestor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("not/made/yet");
        let found = nearest_existing(&path).expect("an ancestor exists");
        assert_eq!(found, std::fs::canonicalize(dir.path()).expect("canonical"));
    }

    #[test]
    fn real_filesystem_answers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let left = room_left(&[dir.path().to_path_buf()]);
        assert!(left.bytes.is_some());
    }
}
