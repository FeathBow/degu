//! degu command-line implementation (`degu` and the short alias `dg` are both
//! one-line shells over this).
//!
//! Output discipline: stdout carries command data only; diagnostics and logs go to stderr so machine-readable output remains pipe-safe.

#[cfg(target_os = "macos")]
mod acl;
mod advisory;
mod cli;
mod collection;
mod commands;
mod configuration;
mod findings;
#[cfg(test)]
mod fork_gate;
mod lifecycle;
mod native;
mod output;
mod presentation;
mod quota;
mod runtime;
mod selection;
mod tui;
mod uv;

use anyhow::Result;
use cli::{Cli, ColorPolicy, Command};
use std::io::IsTerminal;
use std::process::ExitCode;

pub fn entrypoint() -> ExitCode {
    let Cli {
        verbose,
        color,
        command,
    } = cli::parse();
    let policy = ColorPolicy::current(color);
    let colors = runtime::OutputColors {
        stdout: policy.enabled(std::io::stdout().is_terminal()),
        stderr: policy.enabled(std::io::stderr().is_terminal()),
    };
    match run(verbose, command, policy) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if output::is_stdout_closed(&error) => ExitCode::SUCCESS,
        Err(error) => {
            presentation::print_stderr_note(
                presentation::Severity::Error,
                &render_error(&error),
                colors,
            );
            if let Some(advised) = error.downcast_ref::<commands::room::Advised>() {
                presentation::print_stderr_note(
                    presentation::Severity::Note,
                    &advised.text(),
                    colors,
                );
            }
            ExitCode::FAILURE
        }
    }
}

/// Multi-line sub-errors (a TOML parse error with caret lines, say) keep
/// their line structure: controls are escaped per line and the newlines
/// survive for [`presentation::print_stderr_note`] to indent.
fn render_error(error: &anyhow::Error) -> String {
    format!("{error:#}")
        .trim_end_matches('\n')
        .lines()
        .map(presentation::escape_terminal_controls)
        .collect::<Vec<_>>()
        .join("\n")
}

fn run(verbose: u8, command: Command, policy: ColorPolicy) -> Result<()> {
    let ui = runtime::initialize(verbose, policy)?;

    match command {
        Command::Completions { shell } => commands::completions::run(shell),
        Command::Man { command } => commands::man::run(command),
        Command::Adapters => commands::adapters::run(),
        Command::Admin { command } => commands::admin::run(command),
        command => {
            runtime::enforce_root_policy(ui.colors)?;
            // Held until the command returns: every record it reads or writes
            // names a device the way this account's records already do.
            let _device_view =
                degu_core::device::enter(degu_core::activation::current_euid_device_view());
            dispatch(command, ui)
        }
    }
}

fn dispatch(command: Command, ui: runtime::Ui) -> Result<()> {
    match command {
        Command::Scan(args) => commands::scan::run(args, ui),
        Command::Tui(args) => commands::tui::run(args, ui),
        Command::Init {
            adopt_device_number,
            output,
        } => commands::init::run(output.json, adopt_device_number),
        Command::Admin { .. } => unreachable!("handled by dedicated root-only dispatch"),
        Command::Config(output) => commands::config::run(output.json),
        Command::Doctor { output } => commands::doctor::run(output.json),
        Command::Quota(args) => commands::quota::run(args, ui),
        Command::Reclaim { command } => commands::reclaim::run(command, ui),
        Command::Clean(args) => commands::clean::run(args, ui),
        Command::Trash { command } => commands::trash::run(command, ui),
        Command::Ops { output } => commands::ops::run(output.json, ui),
        Command::Undo {
            reclamation_id,
            output,
        } => commands::undo::run(output.json, ui, reclamation_id.as_deref()),
        Command::Relocate(args) => {
            commands::relocate::run(args.output.json, args.init, args.target)
        }
        Command::Completions { .. } | Command::Man { .. } | Command::Adapters => {
            unreachable!("handled before guarded run")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::render_error;

    #[test]
    fn top_level_errors_escape_raw_terminal_controls_but_keep_newlines() {
        let error = anyhow::anyhow!("path /cache\u{1b}[31m\nsecond\tline\n");
        let rendered = render_error(&error);

        assert!(
            !rendered
                .chars()
                .any(|character| character.is_control() && character != '\n')
        );
        assert_eq!(rendered, "path /cache\\u{1b}[31m\nsecond\\tline");
    }
}
