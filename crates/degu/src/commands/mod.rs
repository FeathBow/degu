use crate::cli::{JsonArgs, ScanLimitArgs};
use crate::runtime::OutputColors;
use std::num::NonZeroUsize;
use std::time::Duration;

pub(crate) mod adapters;
pub(crate) mod admin;
pub(crate) mod clean;
pub(crate) mod completions;
pub(crate) mod config;
pub(crate) mod doctor;
pub(crate) mod guidance;
pub(crate) mod init;
pub(crate) mod man;
pub(crate) mod ops;
pub(crate) mod prompt;
pub(crate) mod quota;
pub(crate) mod reclaim;
mod regions;
pub(crate) mod relocate;
pub(crate) mod room;
pub(crate) mod scan;
mod scope;
mod setup;
pub(crate) mod trash;
pub(crate) mod tui;
pub(crate) mod undo;

pub(crate) struct CollectionRunOptions {
    pub(crate) json: bool,
    pub(crate) indicator_color_enabled: bool,
    pub(crate) max_concurrency: Option<NonZeroUsize>,
    pub(crate) budget: Option<Duration>,
}

impl CollectionRunOptions {
    pub(crate) fn new(output: JsonArgs, limits: ScanLimitArgs, colors: OutputColors) -> Self {
        Self {
            json: output.json,
            indicator_color_enabled: colors.stderr,
            max_concurrency: limits.max_concurrency,
            budget: limits.budget,
        }
    }
}

pub(crate) fn purge_outcome(
    report: &crate::lifecycle::PurgeReport,
) -> crate::native::StartedActionOutcome {
    use crate::native::StartedActionOutcome;
    if report.unpurged().next().is_none() {
        StartedActionOutcome::Success
    } else if report.purged.is_empty() {
        StartedActionOutcome::Failure
    } else {
        StartedActionOutcome::Partial
    }
}
