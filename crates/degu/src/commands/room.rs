//! What to say when a filesystem or a quota has run out: where room can come from,
//! without promising how much of it a run would need. The sizes that have been
//! measured describe one tree on one filesystem, so no number here claims to be
//! enough.

use crate::lifecycle::{Lifecycle, TrashEntry, WaitingForRoom};
use crate::presentation::human_bytes;
use degu_core::ecosystem::{CleanupHint, DetectCtx};
use degu_core::finding::{Finding, Recovery};
use degu_core::room::{ran_out_of_room, says_out_of_room};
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

/// A tool's own cleanup command and how much of what it reaches is here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Native {
    tool: String,
    hint: CleanupHint,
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
        let noun = if self.entries == 1 {
            "entry"
        } else {
            "entries"
        };
        let across = format!("across {} {noun}", self.entries);
        // Purging a hardlink-shared file frees nothing while another name holds it,
        // so a complete measure is a ceiling. A truncated one without shared bytes
        // is a floor. With both it is neither: what went unmeasured can outweigh
        // what is shared.
        match (self.shared, self.lower_bound) {
            (true, true) => format!("an unknown amount {across} ({bytes} measured)"),
            (true, false) => format!("up to {bytes} {across}"),
            (false, true) => format!("at least {bytes} {across}"),
            (false, false) => format!("{bytes} {across}"),
        }
    }
}

/// The findings' tools that have a cleanup command of their own, largest first.
pub(crate) fn native_commands<'a>(findings: impl Iterator<Item = &'a Finding>) -> Vec<Native> {
    let findings = findings.collect::<Vec<_>>();
    let mut natives = degu_adapters::all()
        .iter()
        .filter_map(|adapter| {
            let hint = adapter.ecosystem().cleanup_hint()?;
            let bytes = findings
                .iter()
                .filter(|finding| finding.ecosystem() == adapter.id() && reaches(hint, finding))
                .fold(0, |total: u64, finding| {
                    total.saturating_add(finding.bytes_allocated())
                });
            (bytes > 0).then(|| Native {
                tool: adapter.id().to_owned(),
                hint,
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

/// Not an environment or anything else that cannot be regenerated, and not a
/// directory other accounts can write to: a tool's own command removes what is there
/// for everyone using it, and degu has declined to judge that.
fn reaches(hint: CleanupHint, finding: &Finding) -> bool {
    finding.kind() == hint.covers
        && !matches!(finding.recovery(), Recovery::UserAsset)
        && !finding.has_authority_constraint()
}

fn native_line(native: &Native) -> String {
    format!(
        "`{}` is {}'s own way to shrink its {}: {}. It runs without degu and has no undo.",
        native.hint.command,
        native.tool,
        human_bytes(native.bytes),
        native.hint.effect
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
        "So free some space by hand first; the next clean, undo or trash purge tries to \
         finish it, and says so if it cannot. `degu scan` and `degu quota` work with no room."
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
    use degu_core::finding::{
        FindingCandidate, FindingKind, FindingSource, Ownership, RegenCost, finalize_findings,
    };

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
            hint: CleanupHint {
                command: "pip cache purge",
                covers: FindingKind::PackageCache,
                effect: "the next install downloads it again",
            },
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
    fn trash_amount_is_honest() {
        let shared = TrashTotal {
            shared: true,
            ..trash()
        };
        assert_eq!(shared.amount(), "up to 4.0 MiB across 2 entries");
        let measured = TrashTotal {
            lower_bound: true,
            ..trash()
        };
        assert_eq!(measured.amount(), "at least 4.0 MiB across 2 entries");
        // Shared bytes make it no floor and the unmeasured part makes it no ceiling.
        let both = TrashTotal {
            shared: true,
            lower_bound: true,
            ..trash()
        };
        assert_eq!(
            both.amount(),
            "an unknown amount across 2 entries (4.0 MiB measured)"
        );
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

    struct Facts {
        kind: FindingKind,
        recovery: Recovery,
        shared_writable_dirs: u64,
    }

    fn cache_facts(kind: FindingKind) -> Facts {
        Facts {
            kind,
            recovery: Recovery::Regenerable {
                cost: RegenCost::Costly,
            },
            shared_writable_dirs: 0,
        }
    }

    fn found(ecosystem: &str, bytes: u64, facts: Facts) -> Finding {
        let candidate = FindingCandidate {
            ecosystem: ecosystem.to_owned(),
            path: PathBuf::from(format!("/cache/{ecosystem}")),
            kind: facts.kind,
            bytes_apparent: bytes,
            bytes_allocated: bytes,
            age_days: Some(1),
            bytes_hardlinked: 0,
            inodes: 2,
            skipped: 0,
            truncated: false,
            unvisited_dirs: 0,
            shared_writable_dirs: facts.shared_writable_dirs,
            parent_grants_foreign_mutation: false,
            protected_boundaries: 0,
            protected_credential_boundaries: 0,
            recovery: facts.recovery,
            ownership: Ownership::Standalone,
            hazard: None,
            rationale: "room advice fixture".to_owned(),
        };
        finalize_findings(vec![candidate], FindingSource::WellKnownRoot)
            .pop()
            .expect("one finding")
    }

    fn finding(ecosystem: &str, bytes: u64) -> Finding {
        found(ecosystem, bytes, cache_facts(FindingKind::PackageCache))
    }

    fn named(findings: &[Finding]) -> Vec<(&'static str, u64)> {
        native_commands(findings.iter())
            .iter()
            .map(|native| (native.hint.command, native.bytes))
            .collect()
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
        assert_eq!(
            named(&findings),
            [
                ("npm cache clean --force", 16 * MIB),
                ("uv cache prune", 8 * MIB),
                ("conda clean --tarballs --index-cache", 4 * MIB),
            ]
        );
        assert_eq!(named(&findings[1..3])[0].1, 3 * MIB);
    }

    // An environment is not something `conda clean` can shrink. Counting one would
    // name the command for an account with no cache at all, and would push out a
    // tool that really could help.
    #[test]
    fn natives_skip_environments() {
        let environment = || {
            found(
                "conda",
                900 * MIB,
                Facts {
                    recovery: Recovery::UserAsset,
                    ..cache_facts(FindingKind::Environment)
                },
            )
        };
        assert_eq!(named(&[environment()]), []);
        assert_eq!(
            named(&[environment(), finding("conda", 2 * MIB)]),
            [("conda clean --tarballs --index-cache", 2 * MIB)]
        );
        let crowded = [
            environment(),
            finding("conda", MIB),
            finding("pip", 2 * MIB),
            finding("uv", 3 * MIB),
            finding("npm", 4 * MIB),
        ];
        assert_eq!(
            named(&crowded),
            [
                ("npm cache clean --force", 4 * MIB),
                ("uv cache prune", 3 * MIB),
                ("pip cache purge", 2 * MIB),
            ]
        );
    }

    // The same kind can still be out of reach: anything regenerable by nothing, and
    // a cache other accounts write to, which a tool's own command would empty for
    // all of them.
    #[test]
    fn natives_skip_unreachable() {
        let of = |facts| found("ccache", 8 * MIB, facts);
        let asset = of(Facts {
            recovery: Recovery::UserAsset,
            ..cache_facts(FindingKind::BuildArtifact)
        });
        assert_eq!(named(&[asset]), []);
        let shared = of(Facts {
            shared_writable_dirs: 1,
            ..cache_facts(FindingKind::BuildArtifact)
        });
        assert!(shared.has_authority_constraint());
        assert_eq!(named(&[shared]), []);
        let wrong_kind = of(cache_facts(FindingKind::PackageCache));
        assert_eq!(named(&[wrong_kind]), []);
        let own = of(cache_facts(FindingKind::BuildArtifact));
        assert!(!own.has_authority_constraint());
        assert_eq!(named(&[own]), [("ccache --clear", 8 * MIB)]);
    }

    // The line has to carry what running it costs, not only that it has no undo.
    #[test]
    fn native_line_states_cost() {
        let line = native_line(&pip());
        assert!(line.contains("`pip cache purge`"), "{line}");
        assert!(
            line.contains("the next install downloads it again"),
            "{line}"
        );
        assert!(line.contains("has no undo"), "{line}");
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
