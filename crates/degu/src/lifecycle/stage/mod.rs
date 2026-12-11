mod execution;
pub(crate) mod feasibility;
mod plan;
mod policy;
mod production;
mod purge;
mod route;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(in crate::lifecycle) use tests::finding_for_test;

use crate::lifecycle::trash::Trash;
use degu_core::ecosystem::DetectCtx;
use degu_core::finding::Finding;
use route::PlanRoutes;
use std::path::{Path, PathBuf};

use super::EntryIdentity;
use super::claims::prepare_claims_dir;
use super::journal::OperationLog;
use super::storage::AccountRoute;
use super::storage::{
    ensure_managed_trash_root, is_state_trash_root, register_trash_root, resolve_trash_dir,
};
use execution::{CleanFailure, StageRequest, record_clean_failure, stage_finding_with_log};

pub(crate) use execution::{CleanExecution, CleanExecutionFailure, cleaned_resources};
pub(crate) use plan::CapturedCleanPlan;
pub(in crate::lifecycle) use route::path_group_beside;
pub(crate) use route::{Sealing, StageRoute};

pub(crate) fn execute_clean(
    ctx: &DetectCtx,
    plan: &CapturedCleanPlan,
    purge: bool,
    recheck: &dyn Fn(&Finding) -> Result<(), String>,
    sealed_staging: Option<&mut degu_core::staging::ReadyStagingEngine>,
) -> anyhow::Result<Vec<CleanExecution>> {
    let reclamation_id = reclamation_id();
    let routes = PlanRoutes::decide(plan, sealed_staging.is_some());
    let by_path = CleanRun {
        ctx,
        log: OperationLog::new(ctx),
        reclamation_id: routes.path_group(&reclamation_id),
        anchorless: sealed_staging.is_none()
            && matches!(super::storage::account_route(ctx), AccountRoute::Anchorless),
        purge,
        recheck,
    };
    if by_path.anchorless {
        require_readable_log(&by_path.log)?;
    }
    // Legacy Clean has never had a batch preflight.
    if routes.session() != StageRoute::Legacy
        && plan.requires_atomic_batch_preflight()
        && let Some(rejected) = production::batch_preflight(ctx, plan, &routes)
    {
        return Ok(rejected);
    }
    let Some(engine) = sealed_staging else {
        return Ok(plan
            .items_with_identities()
            .enumerate()
            .map(|(index, (finding, identity))| {
                execute_finding(&by_path, finding, identity, routes.of(index))
            })
            .collect());
    };
    let mut run = production::ProductionRun {
        ctx,
        log: OperationLog::new(ctx),
        reclamation_id,
        recheck,
        engine,
        purge,
    };
    let mut executed = Vec::with_capacity(plan.items().len());
    let mut blocked = false;
    for (index, (finding, identity)) in plan.items_with_identities().enumerate() {
        if blocked {
            // A prior item poisoned the WAL lease for the rest of this run;
            // report each remaining finding as not attempted rather than
            // silently dropping it from the results.
            executed.push(CleanExecution::not_attempted(
                finding,
                "sealed-staging recovery was blocked earlier in this run; not attempted"
                    .to_string(),
            ));
            continue;
        }
        let route = routes.of(index);
        if route != StageRoute::Sealed {
            executed.push(execute_finding(&by_path, finding, identity, route));
            continue;
        }
        let outcome = production::execute(&mut run, finding, identity);
        blocked = outcome.recovery_blocked;
        executed.push(outcome.execution);
    }
    Ok(executed)
}

pub(super) fn sealing_of(plan: &CapturedCleanPlan, sealed: bool) -> Sealing {
    PlanRoutes::decide(plan, sealed).sealing()
}

/// On this route every undo and every later mutation needs the whole log, so a line
/// that cannot be read would turn the first entry staged after it into one nothing can
/// restore. Better to stop while everything is still where it was. Getting this far
/// means the trash this account knows is empty, so nothing depends on the old lines.
fn require_readable_log(log: &OperationLog) -> anyhow::Result<()> {
    log.read_strict().map(|_| ()).map_err(|error| {
        anyhow::anyhow!(
            "{error:#}; nothing was moved, because a clean here could not be undone past that line. The trash this account knows is empty, so nothing depends on the old lines: move {} aside and clean again",
            log.path().display()
        )
    })
}

struct CleanRun<'a> {
    ctx: &'a DetectCtx,
    log: OperationLog,
    reclamation_id: String,
    /// No authority can exist for this account, so the log is all there is.
    anchorless: bool,
    purge: bool,
    recheck: &'a dyn Fn(&Finding) -> Result<(), String>,
}

fn execute_finding(
    run: &CleanRun<'_>,
    finding: &Finding,
    identity: &EntryIdentity,
    route: StageRoute,
) -> CleanExecution {
    let span = tracing::info_span!(target: "degu", "clean", path = %finding.path().display());
    let _guard = span.enter();
    let trash_root = match prepare_trash_root(run.ctx, finding.path(), run.anchorless) {
        Ok(root) => root,
        Err(reason) => return record_failure(run, finding, reason),
    };
    let trash = Trash::new(trash_root.clone());
    let entry = match trash.reserve(finding.path()) {
        Ok(entry) => entry,
        Err(err) => return record_failure(run, finding, err.to_string()),
    };
    let mut append = |record: &degu_core::oplog::OpRecord| run.log.append(record);
    let request = StageRequest {
        trash: &trash,
        finding,
        identity,
        entry,
        moved_by_path: route.moved_by_path(),
        reclamation_id: &run.reclamation_id,
    };
    let staged = stage_finding_with_log(request, &mut append, run.recheck);
    let item = if run.purge {
        purge::execute(run.ctx, staged)
    } else {
        staged.finish()
    };
    trace_execution(&item);
    item
}

fn prepare_trash_root(ctx: &DetectCtx, path: &Path, anchorless: bool) -> Result<PathBuf, String> {
    let trash_root = resolve_trash_dir(ctx, path)?;
    let cross_device = !is_state_trash_root(ctx, &trash_root);
    let expected_name = if cross_device { ".degu-trash" } else { "trash" };
    let trash_root =
        ensure_managed_trash_root(&trash_root, expected_name).map_err(|error| error.to_string())?;
    if cross_device {
        super::storage::hold_trash_root_lock(&trash_root).map_err(|error| format!("{error:#}"))?;
    }
    prepare_claims_dir(&trash_root).map_err(|error| error.to_string())?;
    if cross_device {
        if anchorless && let Some(refusal) = super::storage::unproven_new_root(ctx, &trash_root) {
            return Err(refusal);
        }
        register_trash_root(&ctx.xdg_state(), &trash_root).map_err(|err| {
            format!(
                "failed to register trash root {}: {err}",
                trash_root.display()
            )
        })?;
    }
    Ok(trash_root)
}

fn record_failure(run: &CleanRun<'_>, finding: &Finding, reason: String) -> CleanExecution {
    record_clean_failure(CleanFailure {
        log: &run.log,
        finding,
        reason,
        reclamation_id: Some(run.reclamation_id.clone()),
    })
}

fn trace_execution(item: &CleanExecution) {
    let outcome = if item.failed() { "failed" } else { "ok" };
    tracing::info!(
        target: "degu",
        path = %item.path().display(),
        bytes_allocated = item.bytes_allocated(),
        outcome,
        final_log_append_failed = item.final_log_append_failed(),
        "clean item executed"
    );
}

fn reclamation_id() -> String {
    format!(
        "{}-{}",
        jiff::Timestamp::now().as_millisecond(),
        std::process::id()
    )
}

/// The longest reclamation id a clean starting now could take. The id names the
/// process that cleans, which a preview is not, so the process id is counted at
/// the most one can have.
pub(super) fn reclamation_id_bound() -> usize {
    format!("{}-{}", jiff::Timestamp::now().as_millisecond(), u32::MAX).len()
}

/// The shortest reclamation id a clean starting now could take: its process id
/// has at least one digit.
pub(super) fn reclamation_id_floor() -> usize {
    format!("{}-{}", jiff::Timestamp::now().as_millisecond(), 0).len()
}
