//! How each location in a clean is staged, decided once.
//!
//! The rule is short: a session takes one route for everything, except that a
//! location sealed staging positively cannot seal moves by path whatever the
//! session. It used to be asked again by the batch preflight, the execution loop
//! and the request that wrote the record, and each asked the filesystem for itself.

use super::plan::CapturedCleanPlan;
use std::path::Path;

/// How one location is staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageRoute {
    /// Sealed where it lies and recorded in the seal WAL, which is its authority.
    Sealed,
    /// Moved by path, under a record that says so and carries the object's handles.
    ByPath,
    /// Moved by path as Legacy Clean did, with nothing recorded to tell the object
    /// from a successor. Only a debug build can ask for this.
    Legacy,
}

impl StageRoute {
    /// The form the route takes in an Operation Log record.
    pub(super) fn moved_by_path(self) -> bool {
        self == Self::ByPath
    }
}

/// The route of every item of one plan, in the plan's order.
pub(crate) struct PlanRoutes {
    session: StageRoute,
    items: Box<[StageRoute]>,
}

impl PlanRoutes {
    /// `sealed` is whether this clean holds a sealed-staging engine.
    pub(super) fn decide(plan: &CapturedCleanPlan, sealed: bool) -> Self {
        Self::decide_with(plan, sealed, &source_cannot_seal)
    }

    fn decide_with(
        plan: &CapturedCleanPlan,
        sealed: bool,
        cannot_seal: &dyn Fn(&Path) -> bool,
    ) -> Self {
        let session = if sealed {
            StageRoute::Sealed
        } else if crate::lifecycle::integration_test_legacy_clean() {
            StageRoute::Legacy
        } else {
            StageRoute::ByPath
        };
        let items = plan
            .items()
            .iter()
            .map(|finding| item_route(session, finding.path(), cannot_seal))
            .collect();
        Self { session, items }
    }

    /// The route everything takes unless its own filesystem says otherwise.
    pub(super) fn session(&self) -> StageRoute {
        self.session
    }

    pub(super) fn of(&self, index: usize) -> StageRoute {
        self.items[index]
    }

    /// The reclamation group the items moved by path record under.
    ///
    /// Beside a sealed group they take one of their own: an undo answers to one
    /// authority at a time, and a group that mixes the two is refused whole, because
    /// it could be a WAL entry the log has lost track of.
    pub(super) fn path_group(&self, reclamation_id: &str) -> String {
        if self.session == StageRoute::Sealed {
            path_group_beside(reclamation_id)
        } else {
            reclamation_id.to_owned()
        }
    }

    /// How much of the plan is sealed, for the sentence that says what will happen.
    pub(crate) fn sealing(&self) -> Sealing {
        let sealed = self
            .items
            .iter()
            .filter(|route| **route == StageRoute::Sealed)
            .count();
        if sealed == 0 {
            Sealing::Nothing
        } else if sealed == self.items.len() {
            Sealing::Everything
        } else {
            Sealing::Part
        }
    }
}

/// How much of a plan sealed staging takes. A sentence about the whole plan may
/// promise the seal's guarantees only for that much of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sealing {
    Everything,
    Part,
    Nothing,
}

/// The group of the by-path half of the clean whose sealed half is `sealed_group`.
pub(in crate::lifecycle) fn path_group_beside(sealed_group: &str) -> String {
    format!("{sealed_group}-path")
}

fn item_route(session: StageRoute, path: &Path, cannot_seal: &dyn Fn(&Path) -> bool) -> StageRoute {
    match session {
        StageRoute::ByPath => StageRoute::ByPath,
        StageRoute::Sealed | StageRoute::Legacy if cannot_seal(path) => StageRoute::ByPath,
        StageRoute::Sealed | StageRoute::Legacy => session,
    }
}

/// Whether `path`'s parent is positively on a filesystem sealed staging refuses.
/// An account can have a store on its ext4 home and caches on Lustre scratch, and
/// a source there moves by path while the rest of the plan seals. Anything short
/// of that definite answer stays with sealed staging, which decides for itself.
fn source_cannot_seal(path: &Path) -> bool {
    use degu_core::backend::CertificationError;
    use rustix::fs::{Mode, OFlags};
    #[cfg(debug_assertions)]
    if let Some(prefix) = std::env::var_os("DEGU_INTEGRATION_TEST_CANNOT_SEAL") {
        return path.starts_with(prefix);
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(parent) = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    matches!(
        degu_core::backend::certify_held_fd_backend(&parent),
        Err(CertificationError::UnsupportedFilesystem | CertificationError::UnsupportedPlatform)
    )
}

#[cfg(test)]
mod tests {
    use super::{StageRoute, item_route, path_group_beside};
    use std::path::Path;

    // A session that moves everything by path never asks the filesystem.
    #[test]
    fn path_session_asks_nothing() {
        let asked = std::cell::Cell::new(false);
        let cannot_seal = |_: &Path| {
            asked.set(true);
            false
        };
        let route = item_route(StageRoute::ByPath, Path::new("/a/b"), &cannot_seal);
        assert_eq!(route, StageRoute::ByPath);
        assert!(!asked.get());
    }

    // Only a definite refusal takes a location off its session's route.
    #[test]
    fn unsealable_source_goes_by_path() {
        for session in [StageRoute::Sealed, StageRoute::Legacy] {
            let on = |refused: bool| item_route(session, Path::new("/a/b"), &|_| refused);
            assert_eq!(on(true), StageRoute::ByPath);
            assert_eq!(on(false), session);
        }
    }

    #[test]
    fn only_by_path_is_recorded() {
        assert!(StageRoute::ByPath.moved_by_path());
        assert!(!StageRoute::Sealed.moved_by_path());
        assert!(!StageRoute::Legacy.moved_by_path());
    }

    #[test]
    fn path_group_is_suffixed() {
        assert_eq!(path_group_beside("100-2"), "100-2-path");
    }
}
