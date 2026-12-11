use super::output;
use super::preparation::PreparedClean;
use crate::commands::guidance::{
    self, CleanPreviewState, CleanResultState, OutputMode, Request, Workflow,
};
use crate::commands::prompt::{confirm_permanent_delete, confirm_required};
use crate::commands::room;
use crate::lifecycle::{
    CleanExecution, CleanExecutionFailure, ExpiryPlan, Lifecycle, MutationSession, PurgeReport,
};
use crate::native::{
    ActionKind, ActionResultOwner, NotStartedReason, QuotaActionReport, StartedActionOutcome,
    coordinate, not_attempted_action, planned_action,
};
use anyhow::Result;
use degu_core::finding::Finding;
use std::path::PathBuf;

pub(super) struct ExpiryExecution {
    pub(super) plan: ExpiryPlan,
    pub(super) report: Option<PurgeReport>,
    pub(super) observation: QuotaActionReport,
}

pub(super) struct CleanQuotaObservations {
    pub(super) direct_purge: QuotaActionReport,
}

pub(super) fn run(prepared: PreparedClean) -> Result<()> {
    let ctx = prepared.ctx.clone();
    let natives = native_commands(&prepared);
    let result = if prepared.settings.json {
        run_json(prepared)
    } else {
        run_human(prepared)
    };
    result.map_err(|error| room::advise(error, room::Case::Clean, Some(&ctx), &natives))
}

/// Tools degu will not touch here still have commands of their own, and they are
/// often the ones with room to give.
fn native_commands(prepared: &PreparedClean) -> Vec<room::Native> {
    room::native_commands(
        prepared
            .plan
            .items()
            .iter()
            .chain(prepared.exclusions.policy_visible()),
    )
}

fn room_paths(prepared: &PreparedClean) -> Vec<PathBuf> {
    std::iter::once(prepared.ctx.xdg_state())
        .chain(
            prepared
                .plan
                .items()
                .iter()
                .map(|finding| finding.path().to_path_buf()),
        )
        .collect()
}

fn print_room_lines(prepared: &PreparedClean, lines: &[String]) -> Result<()> {
    for line in lines {
        crate::output::stdoutln!(
            "{}",
            prepared.settings.ui.toned_prose(
                0,
                line,
                crate::presentation::semantic::Tone::Secondary
            )
        )?;
    }
    Ok(())
}

/// A hung-up stdout means the invoker walked away; stop before the irreversible
/// mutation so `clean` never stages a delete no one asked to keep watching.
/// Checked at the mutation boundary (not just via earlier writes) so a kernel
/// send buffer that briefly accepts writes cannot race past the guard.
fn stop_if_stdout_closed() -> Result<()> {
    if crate::output::stdout_consumer_gone() {
        return Err(crate::output::stdout_closed_error());
    }
    Ok(())
}

fn boundary_recheck(prepared: &PreparedClean) -> impl Fn(&Finding) -> Result<(), String> + '_ {
    move |finding| {
        prepared
            .recheck_finding(finding)
            .map_err(|error| error.to_string())
    }
}

fn run_json(prepared: PreparedClean) -> Result<()> {
    if prepared.settings.dry_run {
        // Expiry preview intentionally reads existing operation/trash state.
        // Dry-run forbids mutation; it does not suppress this lifecycle view.
        let plan = Lifecycle::new(&prepared.ctx).plan_expired()?;
        let expiry_observation = not_attempted_action(
            ActionResultOwner::CleanCommand,
            ActionKind::ExpiryPurge,
            "clean:expiry-purge",
            plan.trash_roots().map(PathBuf::from),
            NotStartedReason::DryRun,
        )
        .map_err(|error| anyhow::anyhow!("invalid expiry observation contract: {error:?}"))?;
        let expiry = ExpiryExecution {
            plan,
            report: None,
            observation: expiry_observation,
        };
        let direct_purge = not_attempted_action(
            ActionResultOwner::CleanCommand,
            ActionKind::DirectPurge,
            "clean:direct-purge",
            [],
            NotStartedReason::DryRun,
        )
        .map_err(|error| anyhow::anyhow!("invalid direct observation contract: {error:?}"))?;
        return output::print_json(
            &prepared,
            &[],
            &expiry,
            &CleanQuotaObservations { direct_purge },
        );
    }
    let mut session = prepared.lock()?;
    output::validate_json_prepared(&prepared)?;
    let plan = session.plan_expired()?;
    output::validate_json_expiry(&plan)?;
    prepared.revalidate(&session)?;
    stop_if_stdout_closed()?;
    let recheck = boundary_recheck(&prepared);
    let (executed, direct_purge) = execute_clean(&prepared, &mut session, &recheck)?;
    let clean_failed = executed.iter().any(CleanExecution::failed);
    let expiry = execute_expiry(&mut session, plan, clean_failed)?;
    let direct_purge = match direct_purge {
        Some(observation) => observation,
        None => not_attempted_action(
            ActionResultOwner::CleanCommand,
            ActionKind::DirectPurge,
            "clean:direct-purge",
            [],
            NotStartedReason::Empty,
        )
        .map_err(|error| anyhow::anyhow!("invalid direct observation contract: {error:?}"))?,
    };
    let observations = CleanQuotaObservations { direct_purge };
    crate::native::print_warnings(&observations.direct_purge, prepared.settings.ui.colors);
    crate::native::print_warnings(&expiry.observation, prepared.settings.ui.colors);
    let output_result = output::print_json(&prepared, &executed, &expiry, &observations);
    ensure_clean_success(&executed)?;
    ensure_expiry_success(&expiry)?;
    output_result
}

fn run_human(prepared: PreparedClean) -> Result<()> {
    if prepared.settings.dry_run {
        return run_human_preview(&prepared);
    }
    if prepared.plan.items().is_empty()
        && !Lifecycle::new(&prepared.ctx)
            .plan_expired()?
            .has_housekeeping_scope()
    {
        return output::print_plan(&prepared);
    }
    let session = prepared.lock()?;
    let expiry_plan = session.plan_expired()?;
    output::print_plan(&prepared)?;
    output::print_mutation_scope(
        &prepared,
        &expiry_plan,
        session.uses_sealed_staging_for_clean(),
    )?;
    if prepared.plan.items().is_empty() && !expiry_plan.has_housekeeping_scope() {
        return Ok(());
    }
    let permanent = permanent_deletion_planned(&prepared, &expiry_plan);
    if !confirm_execution(&prepared, &expiry_plan)? {
        let output_result = output::print_cancelled(prepared.settings.ui, permanent);
        if permanent {
            anyhow::bail!(
                "permanent deletion cancelled; nothing was cleaned and this clean deleted nothing permanently"
            );
        }
        return output_result;
    }
    prepared.revalidate(&session)?;
    execute_human_plan(prepared, session, expiry_plan)
}

fn run_human_preview(prepared: &PreparedClean) -> Result<()> {
    // Keep the existing read-only expiry preview in human dry-runs too.
    let expiry_plan = Lifecycle::new(&prepared.ctx).plan_expired()?;
    output::print_plan(prepared)?;
    output::print_expiry_plan(&expiry_plan, prepared, true)?;
    print_room_lines(
        prepared,
        &room::preview_hint(
            &prepared.ctx,
            &room_paths(prepared),
            &native_commands(prepared),
        ),
    )?;
    print_preview_next(prepared)
}

fn print_preview_next(prepared: &PreparedClean) -> Result<()> {
    guidance::print(Request {
        output: OutputMode::Human(prepared.settings.ui),
        workflow: Workflow::CleanPreview(CleanPreviewState {
            scope: &prepared.scope,
            planned: prepared.preview_tree_policy_assessed().len(),
            direct_purge_requested: prepared.settings.purge,
            account_refused: prepared.account_refusal.is_some(),
        }),
        home: Some(&prepared.ctx.home),
    })
}

fn confirm_execution(prepared: &PreparedClean, expiry: &ExpiryPlan) -> Result<bool> {
    if !prepared.settings.yes
        && !confirm_required("clean requires --yes or --dry-run when stdin is not a terminal")?
    {
        return Ok(false);
    }
    if prepared.settings.yes || !permanent_deletion_planned(prepared, expiry) {
        return Ok(true);
    }
    confirm_permanent_delete(prepared.settings.ui.colors)
}

fn permanent_deletion_planned(prepared: &PreparedClean, expiry: &ExpiryPlan) -> bool {
    (prepared.settings.purge && !prepared.plan.items().is_empty())
        || expiry.entries().next().is_some()
}

fn execute_human_plan(
    prepared: PreparedClean,
    mut session: MutationSession,
    plan: ExpiryPlan,
) -> Result<()> {
    stop_if_stdout_closed()?;
    let started = std::time::Instant::now();
    let recheck = boundary_recheck(&prepared);
    let (executed, direct_purge) = execute_clean(&prepared, &mut session, &recheck)?;
    let elapsed = started.elapsed();
    let failed = executed.iter().any(CleanExecution::failed);
    let expiry = execute_expiry(&mut session, plan, failed)?;
    let output_result = output::print_execution(&prepared, &executed, Some(elapsed))
        .and_then(|()| {
            if let Some(observation) = &direct_purge {
                crate::native::print_human(observation, prepared.settings.ui.colors)?;
            }
            if failed {
                Ok(())
            } else {
                output::print_expiry(&expiry, prepared.settings.ui.colors)?;
                crate::native::print_human(&expiry.observation, prepared.settings.ui.colors)?;
                if !prepared.settings.purge && !executed.is_empty() {
                    let lines = room::staged_hint(&prepared.ctx, &room_paths(&prepared));
                    print_room_lines(&prepared, &lines)?;
                }
                Ok(())
            }
        })
        .and_then(|()| print_result_next(&prepared, &executed));
    ensure_clean_success(&executed)?;
    ensure_expiry_success(&expiry)?;
    output_result
}

/// The caller has completed final batch revalidation and the stdout boundary.
/// The per-finding recheck stays inside lifecycle execution immediately before
/// each mutation; moving it before the pre probe would only widen its race.
fn direct_observation_request(
    source: &std::path::Path,
    resolved: std::result::Result<PathBuf, String>,
) -> PathBuf {
    resolved
        .map(|root| root.parent().unwrap_or(&root).to_path_buf())
        .unwrap_or_else(|_| source.parent().unwrap_or(source).to_path_buf())
}

fn execute_clean(
    prepared: &PreparedClean,
    session: &mut MutationSession,
    recheck: &dyn Fn(&Finding) -> Result<(), String>,
) -> Result<(Vec<CleanExecution>, Option<QuotaActionReport>)> {
    if !prepared.settings.purge || prepared.plan.items().is_empty() {
        return Ok((
            session.execute_clean(&prepared.plan, prepared.settings.purge, recheck)?,
            None,
        ));
    }
    let lifecycle = Lifecycle::new(&prepared.ctx);
    let anchors = prepared
        .plan
        .items()
        .iter()
        .map(|finding| {
            // Observation discovery is reporting-only. A resolver failure must
            // not upgrade lifecycle's per-item failure into a batch setup
            // failure; retain a non-authoritative source-side request.
            direct_observation_request(finding.path(), lifecycle.resolve_trash_dir(finding.path()))
        })
        .collect::<Vec<_>>();
    let action = planned_action(
        ActionResultOwner::CleanCommand,
        ActionKind::DirectPurge,
        "clean:direct-purge",
        anchors,
    )
    .map_err(|error| anyhow::anyhow!("invalid direct-purge observation contract: {error:?}"))?;
    let mut probe = crate::quota::probe;
    let (executed, completed) = coordinate(action, &mut probe, || {
        let executed = session.execute_clean(&prepared.plan, true, recheck);
        let outcome = executed
            .as_deref()
            .map_or(StartedActionOutcome::Failure, clean_outcome);
        (executed, outcome)
    });
    Ok((executed?, Some(QuotaActionReport::Attempted(completed))))
}

fn execute_expiry(
    session: &mut MutationSession,
    plan: ExpiryPlan,
    clean_failed: bool,
) -> Result<ExpiryExecution> {
    if clean_failed {
        let observation = not_attempted_action(
            ActionResultOwner::CleanCommand,
            ActionKind::ExpiryPurge,
            "clean:expiry-purge",
            plan.trash_roots().map(PathBuf::from),
            NotStartedReason::PrerequisiteFailed,
        )
        .map_err(|error| anyhow::anyhow!("invalid expiry observation contract: {error:?}"))?;
        return Ok(ExpiryExecution {
            report: None,
            plan,
            observation,
        });
    }
    if !plan.has_housekeeping_scope() {
        let observation = not_attempted_action(
            ActionResultOwner::CleanCommand,
            ActionKind::ExpiryPurge,
            "clean:expiry-purge",
            [],
            NotStartedReason::Empty,
        )
        .map_err(|error| anyhow::anyhow!("invalid expiry observation contract: {error:?}"))?;
        return Ok(ExpiryExecution {
            report: Some(PurgeReport::default()),
            plan,
            observation,
        });
    }
    let action = planned_action(
        ActionResultOwner::CleanCommand,
        ActionKind::ExpiryPurge,
        "clean:expiry-purge",
        plan.trash_roots().map(PathBuf::from),
    )
    .map_err(|error| anyhow::anyhow!("invalid expiry observation contract: {error:?}"))?;
    let mut probe = crate::quota::probe;
    let (report, completed) = coordinate(action, &mut probe, || {
        let report = session.execute_expiry(&plan);
        let outcome = crate::commands::purge_outcome(&report);
        (report, outcome)
    });
    Ok(ExpiryExecution {
        plan,
        report: Some(report),
        observation: QuotaActionReport::Attempted(completed),
    })
}

fn clean_outcome(executed: &[CleanExecution]) -> StartedActionOutcome {
    let failures = executed.iter().filter(|item| item.failed()).count();
    match failures {
        0 => StartedActionOutcome::Success,
        count if count == executed.len() => StartedActionOutcome::Failure,
        _ => StartedActionOutcome::Partial,
    }
}

fn print_result_next(
    prepared: &PreparedClean,
    executed: &[crate::lifecycle::CleanExecution],
) -> Result<()> {
    let trash_locations = executed
        .iter()
        .filter(|item| item.has_trash_location())
        .count();
    guidance::print(Request {
        output: OutputMode::Human(prepared.settings.ui),
        workflow: Workflow::CleanResult(CleanResultState { trash_locations }),
        home: None,
    })
}

fn ensure_clean_success(executed: &[CleanExecution]) -> Result<()> {
    const FAILED: &str = "one or more clean locations failed";
    if !executed.iter().any(CleanExecution::failed) {
        return Ok(());
    }
    let waiting = executed.iter().any(|item| {
        matches!(
            item.failure(),
            Some(
                CleanExecutionFailure::AwaitingRoom { .. }
                    | CleanExecutionFailure::RecoveryBlocked { .. }
            )
        )
    });
    let reasons = executed
        .iter()
        .filter(|item| item.failed())
        .filter_map(CleanExecution::failure_reason);
    Err(room::batch_failure(FAILED, reasons, waiting))
}

fn ensure_expiry_success(expiry: &ExpiryExecution) -> Result<()> {
    const FAILED: &str = "one or more expired trash entries failed to purge";
    let Some(report) = &expiry.report else {
        return Ok(());
    };
    if report.unpurged().next().is_none() {
        return Ok(());
    }
    let reasons = report.unpurged().map(|(_, reason)| reason.as_str());
    Err(room::batch_failure(FAILED, reasons, false))
}

#[cfg(test)]
mod tests {
    use super::direct_observation_request;
    use std::path::{Path, PathBuf};

    #[test]
    fn direct_observation_discovery_keeps_failed_and_valid_items_in_the_batch() {
        let requests = [
            direct_observation_request(
                Path::new("/source/failed/cache"),
                Err("resolver failed".to_owned()),
            ),
            direct_observation_request(
                Path::new("/source/valid/cache"),
                Ok(PathBuf::from("/persistent/trash")),
            ),
        ];
        assert_eq!(
            requests,
            [
                PathBuf::from("/source/failed"),
                PathBuf::from("/persistent")
            ]
        );
    }
}
