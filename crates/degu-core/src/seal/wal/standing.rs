//! What a WAL's transactions stop, read without a lease.
//!
//! `degu doctor` reports on a store it must not touch, so this works the way the
//! room measure does: on bytes already read. Only committed frames count, a torn
//! tail stays in the file for a lease to repair, and a session holding the lease
//! waits for nothing.

use super::*;

/// How much of an account one transaction stops.
///
/// The two lasting answers are not two names for one thing. `RecoveryRequired`
/// fails startup recovery, so no session reaches a clean, undo, or purge at all.
/// `Quarantined` with its seals reversed is a safe terminal state: startup passes
/// it and new stagings begin beside it, and only its own entry can be neither
/// restored nor purged. Until they are reversed it is neither of these: a process
/// that stopped between the two steps left startup recovery work, and if that work
/// cannot run, no session gets past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionStanding {
    /// Every clean, undo, and purge refuses until this is resolved.
    BlocksStore,
    /// This entry stays in the trash; the rest of the store keeps working.
    HoldsEntry,
    /// Part way through. A session may be running it now or may have stopped
    /// there, which nothing read here can tell apart, and the next session's
    /// startup recovery finishes it or reports why it cannot.
    Unsettled,
}

/// One transaction a reader of the store should hear about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingTransaction {
    pub id: TransactionId,
    pub state: TransactionState,
    pub standing: TransactionStanding,
    /// Its name in the trash, once it got far enough to be given one.
    pub entry: Option<std::ffi::OsString>,
}

fn standing_of(transaction: &ReplayedTransaction) -> Option<TransactionStanding> {
    match transaction.state {
        TransactionState::VerifiedCommitted
        | TransactionState::Purgeable
        | TransactionState::Purged
        | TransactionState::Restored
        | TransactionState::UndoConflict
        | TransactionState::RolledBack => None,
        TransactionState::RecoveryRequired => Some(TransactionStanding::BlocksStore),
        TransactionState::Quarantined
            if quarantined_transaction_retains_active_permission_seals(transaction) =>
        {
            Some(TransactionStanding::Unsettled)
        }
        TransactionState::Quarantined => Some(TransactionStanding::HoldsEntry),
        TransactionState::Prepared
        | TransactionState::ParentSealIntent
        | TransactionState::ParentSealed
        | TransactionState::TreeSealIntent
        | TransactionState::TreeSealed
        | TransactionState::RenameIntent
        | TransactionState::StagedUnverified
        | TransactionState::SourceParentRestoreIntent
        | TransactionState::SourceParentRestored
        | TransactionState::StagedSealed
        | TransactionState::UndoIntent
        | TransactionState::UndoModesRestored
        | TransactionState::UndoRenameIntent
        | TransactionState::PurgeIntent
        | TransactionState::PurgeOutcome
        | TransactionState::RollbackIntent
        | TransactionState::RestoreIntent => Some(TransactionStanding::Unsettled),
    }
}

/// The transactions worth reporting in WAL bytes already read, oldest first.
pub(crate) fn standing_in(bytes: &[u8]) -> Result<Vec<StandingTransaction>, ReplayError> {
    if bytes.len() as u64 > MAX_WAL_LEN {
        return Err(ReplayError::TooLarge { limit: MAX_WAL_LEN });
    }
    let parsed = parse_frames(bytes)?;
    let replay = replay_records(parsed.records, bytes)?;
    Ok(replay
        .transaction_order
        .iter()
        .filter_map(|id| replay.transactions.get(id))
        .filter_map(|transaction| {
            Some(StandingTransaction {
                id: transaction.id,
                state: transaction.state,
                standing: standing_of(transaction)?,
                entry: transaction
                    .staging
                    .as_ref()
                    .map(|metadata| metadata.destination_basename().to_os_string()),
            })
        })
        .collect())
}
