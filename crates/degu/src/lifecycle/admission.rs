//! Whether this account can run a clean, asked before the reader decides anything.
//!
//! The review asks when it opens, and the preview asks of the read it already made
//! for the WAL's room. Both answer from one rule, so a state the review turns `c`
//! off for is one the preview names instead of ending on a clean command.

use degu_core::activation::{StoreActivationError, StoreActivationKind, WalRoomInspectionError};
use degu_core::seal::wal::WalRoom;

/// A missing authority is only a block where a mutation would need one: where this
/// account moves everything by path, `c` runs what `degu clean` runs.
pub(crate) fn blocked_by(
    activation: Result<StoreActivationKind, &StoreActivationError>,
    stages_by_path: bool,
) -> bool {
    match activation {
        Ok(kind) => matches!(
            kind,
            StoreActivationKind::Lost | StoreActivationKind::CorruptOrReplaced
        ),
        Err(StoreActivationError::NoAuthority { .. }) => !stages_by_path,
        Err(_) => true,
    }
}

/// Why a previewed clean would be refused before it staged anything, and what
/// `degu doctor` says to do about it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) reason: String,
    pub(crate) remedy: &'static str,
}

/// The preview's answer, from its own read-only look at the store.
///
/// A WAL that could not be measured says nothing about the account, so that alone
/// is not a refusal: the JSON report still carries it as `wal_room.unavailable`.
pub(crate) fn preview_refusal(
    room: &Result<WalRoom, WalRoomInspectionError>,
    stages_by_path: bool,
) -> Option<Refusal> {
    let (activation, remedy) = match room {
        Ok(_) | Err(WalRoomInspectionError::Room(_)) => return None,
        Err(WalRoomInspectionError::Activation(error)) => (
            Err(error),
            crate::commands::doctor::activation_remedy(error),
        ),
        Err(WalRoomInspectionError::Unavailable(kind)) => (
            Ok(*kind),
            crate::commands::doctor::UNAUTHENTICATED_STORE_REMEDY,
        ),
    };
    if !blocked_by(activation, stages_by_path) {
        return None;
    }
    let reason = room.as_ref().err()?.to_string();
    Some(Refusal { reason, remedy })
}

#[cfg(test)]
mod tests {
    use super::{blocked_by, preview_refusal};
    use degu_core::activation::{
        StoreActivationError, StoreActivationKind, WalRoomInspectionError,
    };
    use degu_core::seal::wal::WalRoom;

    fn no_authority() -> StoreActivationError {
        StoreActivationError::NoAuthority {
            system: "/system".into(),
            self_managed: "/self".into(),
        }
    }

    #[test]
    fn path_session_can_clean() {
        assert!(!blocked_by(Err(&no_authority()), true));
        assert!(blocked_by(Err(&no_authority()), false));
    }

    // Moving by path answers a missing authority and nothing else.
    #[test]
    fn other_failures_still_block() {
        let lost = StoreActivationError::NotResumable;
        assert!(blocked_by(Err(&lost), true));
        assert!(blocked_by(Ok(StoreActivationKind::Lost), true));
        assert!(!blocked_by(Ok(StoreActivationKind::Activated), false));
    }

    // The preview and the review part company the moment one of them reads the
    // store's state its own way, so each state is asked of both.
    #[test]
    fn preview_agrees_with_review() {
        let unavailable = |kind| Err(WalRoomInspectionError::Unavailable(kind));
        for by_path in [false, true] {
            assert_eq!(preview_refusal(&Ok(WalRoom::empty()), by_path), None);
            for kind in [
                StoreActivationKind::NeverActivated,
                StoreActivationKind::Preparing,
                StoreActivationKind::Activated,
                StoreActivationKind::Lost,
                StoreActivationKind::CorruptOrReplaced,
            ] {
                assert_eq!(
                    preview_refusal(&unavailable(kind), by_path).is_some(),
                    blocked_by(Ok(kind), by_path),
                    "{kind:?}"
                );
            }
            for error in [no_authority(), StoreActivationError::NotResumable] {
                let blocked = blocked_by(Err(&error), by_path);
                let refusal = preview_refusal(&Err(error.into()), by_path);
                assert_eq!(refusal.is_some(), blocked);
            }
        }
    }

    // The reason is the selector's own words, which is what the JSON report prints.
    #[test]
    fn refusal_names_the_state() {
        let error = WalRoomInspectionError::from(StoreActivationError::NotResumable);
        let said = error.to_string();
        let refusal = preview_refusal(&Err(error), false).unwrap();
        assert_eq!(refusal.reason, said);
        assert!(!refusal.remedy.is_empty());
    }
}
