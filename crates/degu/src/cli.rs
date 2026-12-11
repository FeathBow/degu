use crate::cli::parsers::{parse_duration, parse_max_concurrency, parse_size};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

mod color;
mod help;
mod parsers;
pub(crate) use color::{ColorPolicy, ColorWhen};
use help::TOP_LEVEL_HELP_TEMPLATE;

const TOP_LEVEL_EXAMPLES: &str = "Daily workflow after account setup:
  degu scan
  degu clean -n
  degu clean

After staging, choose one outcome:
  degu undo
  degu trash purge

First mutation on this account? Run 'degu doctor'; if setup is missing,
run 'degu init'; it refuses when this account's store was already activated.
Run 'degu <command> --help' for command details.";

const SCAN_EXAMPLES: &str = "Examples:
  degu scan .
      Scan known caches and include build artifacts under the current project
  degu scan --only artifacts .
      Scan only build artifacts under the current project
  degu scan --json | jq .
      Emit machine-readable data";

const QUOTA_EXAMPLES: &str = "Examples:
  degu quota
      Inspect the current user's quota for HOME
  degu quota /scratch/$USER
      Inspect the filesystem containing one path
  degu quota --json | jq .
      Emit authoritative quota data as JSON";

const INIT_EXAMPLES: &str = "Example:
  degu init
      Provision and declare this non-root account's fixed authority
  degu init --json | jq .
      Emit the provisioning outcome as JSON
  degu init --adopt-device-number
      After 'degu doctor' reports a renumbered device, keep the records

This command accepts no UID or path. It refuses when the sealed-staging store
this environment names already carries an activation record, which means an
earlier authority was lost rather than never made. It does not activate a
store, repair an unsafe namespace, migrate authority, or clear recovery state.

--adopt-device-number does one other thing and no setup. macOS numbers a
device when it mounts it, and an account set up by an earlier release has
that number in its records. When the number changes, and the anchor and the
store are still the recorded directories by inode and creation time, this
writes one record saying which number the account's records hold. Nothing
else is rewritten.";

const DOCTOR_EXAMPLES: &str = "Examples:
  degu doctor
      Check this account's authority selection and recorded activation state
  degu doctor --json | jq .
      Emit the same readiness result as JSON

This command is read-only. It never creates or repairs system state.";

const RELOCATE_EXAMPLES: &str = "Examples:
  degu relocate /scratch/$USER
      Print shell exports for future cache writes";

const RECLAIM_EXAMPLES: &str = "Examples:
  degu reclaim uv -x /usr/local/bin/uv -c /scratch/$USER/uv -n
      Validate an audited uv release and the selected cache namespace, then preview the fixed prune action
  degu reclaim uv -x /usr/local/bin/uv -c /scratch/$USER/uv
      Show the irreversible plan, then require typing 'prune' on a terminal
  degu reclaim uv -x /usr/local/bin/uv -c /scratch/$USER/uv -y --json
      Execute without prompting and emit one final JSON result

Safety note:
  Validation creates a private temporary snapshot and starts the selected binary
  with only -V. The fixed ordinary prune bypasses degu trash and cannot be undone.
  The selected binary is not sandboxed.";

const ADMIN_SETUP_EXAMPLES: &str = "Example:
  /usr/local/sbin/degu admin setup --uid 1000 --initial
      Provision initial account setup from an administrator-owned, separately verified binary

This command must run with effective UID 0. Never elevate a binary under the
target user's home or another user-writable prefix. Quiesce every degu init and
lifecycle process for the target UID first. --initial asserts that no self
candidate exists, no setup is concurrent, and the UID has never declared or
activated an authority; this is not repair, migration, or recovery.";

const MAN_EXAMPLES: &str = "Examples:
  degu man
      Print the top-level page
  degu man scan
      Print the scan page
  degu man trash purge
      Print a nested command page";

const CLEAN_HELP: &str = "Safety:
  Clean also selects trash entries at least seven days old for permanent
  deletion. Dry runs preview both the clean plan and expired trash without
  changing either. A mutating run displays and authorizes the fixed expiry
  plan before deleting it.

Examples:
  degu clean -n
      Preview cleanup without changing files
  degu clean -dn --review ~/.cache/huggingface/datasets
      Preview one Needs review location
  degu clean ~/code -n
      Include project build artifacts";

const MAX_CONCURRENCY_HELP: &str = "Override the per-filesystem directory-read limit (1-256)";

#[cfg(target_os = "linux")]
const RUNTIME_HELP: &str = "Include /dev/shm and temporary-directory diagnostics. Findings are Not managed and never join cache totals.";

#[cfg(not(target_os = "linux"))]
const RUNTIME_HELP: &str = "Include temporary-directory diagnostics. Shared-memory diagnostics are available on Linux only. Findings are Not managed and never join cache totals.";

#[derive(Parser)]
#[command(
    name = "degu",
    version,
    about = env!("CARGO_PKG_DESCRIPTION"),
    help_template = TOP_LEVEL_HELP_TEMPLATE,
    after_help = TOP_LEVEL_EXAMPLES
)]
pub(crate) struct Cli {
    /// Log verbosity (-v info, -vv debug, -vvv trace); simple RUST_LOG directives override
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub(crate) verbose: u8,
    /// Colorize human output: auto, always, or never
    #[arg(long, value_enum, default_value = "auto", global = true)]
    pub(crate) color: ColorWhen,
    #[command(subcommand)]
    pub(crate) command: Command,
}

pub(crate) fn parse() -> Cli {
    let args = std::env::args_os().collect::<Vec<_>>();
    let matches = Cli::command()
        .styles(color::help_styles())
        .color(color::clap_color_choice(&args))
        .get_matches_from(args);
    Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit())
}

#[derive(Args)]
pub(crate) struct JsonArgs {
    /// Emit machine-readable JSON to stdout
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Copy, Default)]
pub(crate) struct ScanLimitArgs {
    #[arg(
        long,
        value_name = "N",
        help = MAX_CONCURRENCY_HELP,
        value_parser = parse_max_concurrency
    )]
    pub(crate) max_concurrency: Option<NonZeroUsize>,
    /// Stop starting new scan work after this wall-clock budget; in-flight filesystem operations may finish (bare integer seconds, or Ns/Nm/Nh)
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) budget: Option<Duration>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Report known cache sources and, when project roots are available, build artifacts (read-only)
    #[command(after_help = SCAN_EXAMPLES)]
    Scan(ScanArgs),
    /// Review findings interactively and clean what you choose
    Tui(TuiArgs),
    /// Check whether required account setup is ready (read-only)
    #[command(after_help = DOCTOR_EXAMPLES)]
    Doctor {
        #[command(flatten)]
        output: JsonArgs,
    },
    /// Provision or validate this account's fixed self-managed activation anchor
    #[command(after_help = INIT_EXAMPLES)]
    Init {
        /// Keep using this account's records after macOS gave its device
        /// another number, instead of setting anything up
        #[arg(long)]
        adopt_device_number: bool,
        #[command(flatten)]
        output: JsonArgs,
    },
    /// Report the current user's authoritative filesystem quota for one path
    #[command(after_help = QUOTA_EXAMPLES)]
    Quota(QuotaArgs),
    /// Preview or execute a cleanup plan
    #[command(after_help = CLEAN_HELP)]
    Clean(CleanArgs),
    /// Restore the latest staged clean operation
    Undo {
        /// Restore this reclamation group instead of the latest one; read it from
        /// `degu trash list --json`, `degu ops --json`, or an earlier undo
        #[arg(long, value_name = "ID")]
        reclamation_id: Option<String>,
        #[command(flatten)]
        output: JsonArgs,
    },
    /// Inspect or permanently purge degu trash
    Trash {
        #[command(subcommand)]
        command: TrashCommand,
    },
    /// Preview or execute an advanced irreversible tool-native cache action
    #[command(after_help = RECLAIM_EXAMPLES)]
    Reclaim {
        #[command(subcommand)]
        command: ReclaimCommand,
    },
    /// Print shell config directing future cache writes at TARGET; existing data stays in place, no shell profile is modified
    #[command(after_help = RELOCATE_EXAMPLES)]
    Relocate(RelocateArgs),
    /// Perform an explicit root-only administrative operation
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Show recorded clean, restore, and purge operations
    Ops {
        #[command(flatten)]
        output: JsonArgs,
    },
    /// List adapter IDs accepted by --only and configuration, plus the built-in source IDs accepted by --only
    Adapters,
    /// Show the effective configuration, where each value came from, and
    /// whether an advisor was found
    Config(JsonArgs),
    /// Print shell completion script to stdout
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the man page for degu or one command path to stdout
    #[command(after_help = MAN_EXAMPLES)]
    Man {
        /// Command path to render, for example `scan` or `trash purge`
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminCommand {
    /// Provision initial account setup for one numeric UID
    #[command(after_help = ADMIN_SETUP_EXAMPLES)]
    Setup(AccountSetupArgs),
}

#[derive(Args)]
pub(crate) struct AccountSetupArgs {
    /// Decimal numeric UID that has never activated a degu store
    #[arg(long, value_name = "DECIMAL_UID", value_parser = parse_decimal_uid)]
    pub(crate) uid: u32,
    /// Assert that this numeric UID has never activated a store
    #[arg(long, required = true)]
    pub(crate) initial: bool,
    #[command(flatten)]
    pub(crate) output: JsonArgs,
}

fn parse_decimal_uid(value: &str) -> Result<u32, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("UID must contain decimal digits only".to_owned());
    }
    let uid = value
        .parse::<u32>()
        .map_err(|_| "UID is outside the supported numeric range".to_owned())?;
    if uid == 0 || uid == u32::MAX {
        return Err(
            "UID 0 and the reserved maximum UID are not valid account setup targets".to_owned(),
        );
    }
    Ok(uid)
}

/// What a scan looks at and how far it goes. `scan` reports and `tui` decides,
/// but both choose the same locations by the same rules, so these live in one
/// place rather than drifting apart in two copies.
#[derive(Args)]
pub(crate) struct ScanSelectionArgs {
    #[command(flatten)]
    pub(crate) limits: ScanLimitArgs,
    /// Keep only findings using at least this much space on disk (bytes, K, M, G, T)
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub(crate) min_size: Option<u64>,
    /// Keep only the N largest findings; applies per section (cache findings and node-runtime findings are filtered independently)
    #[arg(long, value_name = "N")]
    pub(crate) top: Option<usize>,
    /// Keep only findings untouched for at least this many days
    #[arg(long, value_name = "DAYS")]
    pub(crate) older_than: Option<u64>,
    /// Show only findings from this source ID; repeatable
    #[arg(long)]
    pub(crate) only: Vec<String>,
    #[arg(long, help = RUNTIME_HELP)]
    pub(crate) runtime: bool,
    /// Project roots whose build artifacts are added to the usual cache scan
    pub(crate) roots: Vec<PathBuf>,
}

#[derive(Args)]
pub(crate) struct ScanArgs {
    #[command(flatten)]
    pub(crate) output: JsonArgs,
    /// Show each finding with its full absolute path, kind, rationale, and cleanup reason; ignored by --json
    #[arg(short, long)]
    pub(crate) details: bool,
    /// Group findings by source instead of listing individual paths
    #[arg(long)]
    pub(crate) summary: bool,
    #[command(flatten)]
    pub(crate) selection: ScanSelectionArgs,
}

/// The interactive review draws its own output, so `scan`'s output options
/// have nothing to act on here. Accepting `--json`, `--details` or `--summary`
/// would promise a rendering this command never produces.
#[derive(Args)]
pub(crate) struct TuiArgs {
    #[command(flatten)]
    pub(crate) selection: ScanSelectionArgs,
}

impl From<TuiArgs> for ScanArgs {
    fn from(args: TuiArgs) -> Self {
        Self {
            output: JsonArgs { json: false },
            details: false,
            summary: false,
            selection: args.selection,
        }
    }
}

#[derive(Args)]
pub(crate) struct QuotaArgs {
    #[command(flatten)]
    pub(crate) output: JsonArgs,
    /// Path whose containing filesystem should be queried; defaults to HOME
    pub(crate) path: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct CleanArgs {
    #[command(flatten)]
    pub(crate) output: JsonArgs,
    #[command(flatten)]
    pub(crate) limits: ScanLimitArgs,
    /// Show each finding with its full absolute path, kind, rationale, and cleanup reason; ignored by --json
    #[arg(short, long)]
    pub(crate) details: bool,
    /// Project roots explicitly authorized for this clean; configured scan roots are excluded
    pub(crate) roots: Vec<PathBuf>,
    /// Include Needs review findings in the clean plan after inspecting them
    #[arg(long, conflicts_with = "review")]
    pub(crate) include_review: bool,
    /// Select one Needs review path; shorthand for --include-review --path PATH
    #[arg(long, value_name = "PATH", conflicts_with_all = ["include_review", "path"])]
    pub(crate) review: Option<PathBuf>,
    /// Proceed without prompting
    #[arg(short = 'y', long)]
    pub(crate) yes: bool,
    /// Show the plan without staging findings or purging expired trash
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
    /// Stage then immediately purge clean items; use with --yes in non-interactive runs
    #[arg(long)]
    pub(crate) purge: bool,
    /// Keep only findings untouched for at least this many days
    #[arg(long, value_name = "DAYS")]
    pub(crate) older_than: Option<u64>,
    /// Restrict the clean plan to this source ID; repeatable
    #[arg(long)]
    pub(crate) only: Vec<String>,
    /// Keep only findings using at least this much space on disk (bytes, K, M, G, T)
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub(crate) min_size: Option<u64>,
    /// Keep only the N largest findings
    #[arg(long, value_name = "N")]
    pub(crate) top: Option<usize>,
    /// Keep only findings at or under this path; repeatable
    #[arg(long)]
    pub(crate) path: Vec<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum ReclaimCommand {
    /// Validate, preview, or execute the fixed ordinary cache prune of uv 0.11.21 through 0.13.14
    #[command(after_help = RECLAIM_EXAMPLES)]
    Uv(ReclaimUvArgs),
}

#[derive(Args)]
pub(crate) struct ReclaimUvArgs {
    #[command(flatten)]
    pub(crate) output: JsonArgs,
    /// Absolute, lexically normalized path to the exact uv native binary to probe
    #[arg(short = 'x', long, value_name = "ABSOLUTE_UV")]
    pub(crate) executable: PathBuf,
    /// Absolute, lexically normalized path to the active uv cache root
    #[arg(short = 'c', long, value_name = "ABSOLUTE_CACHE_DIR")]
    pub(crate) cache_dir: PathBuf,
    /// Validate and preview without running prune; creates a private snapshot and starts the selected binary with -V
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
    /// Execute the irreversible fixed prune action without prompting; has no effect in a dry run
    #[arg(short = 'y', long)]
    pub(crate) yes: bool,
}

#[derive(Args)]
pub(crate) struct RelocateArgs {
    #[command(flatten)]
    pub(crate) output: JsonArgs,
    /// Safely create the relocated cache roots and their CACHEDIR.TAG files (the target's parent must already exist)
    #[arg(long)]
    pub(crate) init: bool,
    /// Absolute scratch/cache target
    pub(crate) target: PathBuf,
}

#[derive(Subcommand)]
pub(crate) enum TrashCommand {
    /// List trash entries
    List {
        #[command(flatten)]
        output: JsonArgs,
    },
    /// Permanently remove trash entries; all entries unless a selector is given
    Purge(TrashPurgeArgs),
    /// Forget a registration whose trash root is absent; the root and both logs are untouched
    Forget(TrashForgetArgs),
}

#[derive(Args)]
pub(crate) struct TrashForgetArgs {
    /// Absolute path of the registered trash root to forget
    pub(crate) root: PathBuf,
    /// Proceed without prompting
    #[arg(short = 'y', long)]
    pub(crate) yes: bool,
}

#[derive(Args)]
pub(crate) struct TrashPurgeArgs {
    #[command(flatten)]
    pub(crate) output: JsonArgs,
    /// Proceed without prompting
    #[arg(long)]
    pub(crate) yes: bool,
    /// Keep only entries staged from at or under this original path, resolved the way the origin was recorded; repeatable
    #[arg(long, conflicts_with = "entry")]
    pub(crate) path: Vec<PathBuf>,
    /// Select the exact managed trash entry shown by trash list; repeatable
    #[arg(long, conflicts_with = "path")]
    pub(crate) entry: Vec<PathBuf>,
}
