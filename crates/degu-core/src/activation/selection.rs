//! Deterministic system/self selection, durable peer witnessing, and explicit self initialization.

use super::*;

/// Internal fixed locator. Public callers can neither construct one nor
/// activate an individual authority outside the system/self selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationAuthorityMode {
    AdministratorHardened,
    SelfManaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AnchorKind {
    System,
    SelfManaged,
    #[cfg(test)]
    Test,
    #[cfg(feature = "integration-test-anchor")]
    IntegrationTest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActivationAnchorLocator {
    pub(super) path: PathBuf,
    pub(super) kind: AnchorKind,
}

impl ActivationAnchorLocator {
    pub(super) fn for_current_euid() -> Result<Self, StoreActivationError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let path = crate::provision::system_anchor_root()
                .join(rustix::process::geteuid().as_raw().to_string());
            Ok(Self {
                path,
                kind: AnchorKind::System,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(StoreActivationError::Backend(
                CertificationError::UnsupportedPlatform,
            ))
        }
    }

    pub(super) fn for_current_euid_self() -> Result<Self, StoreActivationError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            Ok(Self {
                path: crate::provision::current_self_anchor_path()
                    .map_err(StoreActivationError::AccountBase)?,
                kind: AnchorKind::SelfManaged,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(StoreActivationError::Backend(
                CertificationError::UnsupportedPlatform,
            ))
        }
    }

    pub(super) fn as_path(&self) -> &Path {
        &self.path
    }

    #[cfg(any(test, feature = "integration-test-anchor"))]
    pub(super) fn mode(&self) -> ActivationAuthorityMode {
        match self.kind {
            AnchorKind::System => ActivationAuthorityMode::AdministratorHardened,
            AnchorKind::SelfManaged => ActivationAuthorityMode::SelfManaged,
            #[cfg(test)]
            AnchorKind::Test => ActivationAuthorityMode::AdministratorHardened,
            #[cfg(feature = "integration-test-anchor")]
            AnchorKind::IntegrationTest => ActivationAuthorityMode::AdministratorHardened,
        }
    }
}

/// Authenticated result of the deterministic current-account authority selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentEuidAuthorityReadiness {
    mode: ActivationAuthorityMode,
    path: PathBuf,
    backend: ActivationAnchorBackend,
    activation: StoreActivationKind,
    store: Option<PathBuf>,
}

impl CurrentEuidAuthorityReadiness {
    /// A readiness answer for a test of what a caller does with one. Readiness has
    /// no other public constructor, because it speaks for the real account.
    #[cfg(feature = "integration-test-anchor")]
    #[doc(hidden)]
    pub fn for_integration_test(
        mode: ActivationAuthorityMode,
        path: PathBuf,
        backend: CertifiedLocalBackend,
        activation: StoreActivationKind,
        store: Option<PathBuf>,
    ) -> Self {
        Self {
            mode,
            path,
            backend: ActivationAnchorBackend::certified_local(backend),
            activation,
            store,
        }
    }

    pub fn mode(&self) -> ActivationAuthorityMode {
        self.mode
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backend(&self) -> CertifiedLocalBackend {
        self.backend.local_backend()
    }

    /// The store this account's authority records, once activation authenticated
    /// it. `None` until then, so a caller cannot mistake an unauthenticated path
    /// for the recorded one.
    pub fn store(&self) -> Option<&Path> {
        self.store.as_deref()
    }

    pub fn activation(&self) -> StoreActivationKind {
        self.activation
    }
}

/// [`inspect_euid_authority`]'s answer.
pub struct CurrentEuidInspection {
    pub readiness: CurrentEuidAuthorityReadiness,
    pub transactions:
        Result<Vec<crate::seal::wal::StandingTransaction>, crate::seal::wal::WalRoomError>,
}

pub(super) struct AuthorityCandidate {
    pub(super) authority: AuthorityRoot,
    pub(super) state: StoreActivationState,
    pub(super) claim: Option<AuthorityRecord>,
}

pub(super) struct AuthoritySelection {
    pub(super) mode: ActivationAuthorityMode,
    pub(super) selected: AuthorityCandidate,
    pub(super) peer: Option<AuthorityCandidate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthorityChoice {
    System,
    SelfManaged,
}

fn state_has_activation_evidence(kind: StoreActivationKind) -> bool {
    !matches!(kind, StoreActivationKind::NeverActivated)
}

pub(super) fn choose_authority(
    system: Option<StoreActivationKind>,
    self_managed: Option<StoreActivationKind>,
) -> Result<AuthorityChoice, ()> {
    match (system, self_managed) {
        (Some(_), None) => Ok(AuthorityChoice::System),
        (None, Some(_)) => Ok(AuthorityChoice::SelfManaged),
        (Some(system), Some(self_managed)) => {
            let system_has_evidence = state_has_activation_evidence(system);
            let self_has_evidence = state_has_activation_evidence(self_managed);
            match (system_has_evidence, self_has_evidence) {
                (true, true) => Err(()),
                (false, true) => Ok(AuthorityChoice::SelfManaged),
                (true, false) | (false, false) => Ok(AuthorityChoice::System),
            }
        }
        (None, None) => unreachable!("missing authorities are classified with their fixed paths"),
    }
}

/// Where a system authority already claims this account, read-only.
///
/// `initialize_current_euid_self_authority` refuses when one exists, and it does
/// so before it provisions anything. A caller that has its own work to do before
/// provisioning needs the same answer first: every refusal belongs ahead of the
/// first mutation, not between two of them.
pub fn current_euid_system_authority() -> Result<Option<PathBuf>, StoreActivationError> {
    let locator = ActivationAnchorLocator::for_current_euid()?;
    Ok(open_authority_candidate(&locator)?.map(|candidate| candidate.authority.path))
}

pub(super) fn open_authority_candidate(
    locator: &ActivationAnchorLocator,
) -> Result<Option<AuthorityCandidate>, StoreActivationError> {
    open_authority_candidate_with(locator, AnchorAccess::Exclusive)
}

fn open_authority_candidate_with(
    locator: &ActivationAnchorLocator,
    access: AnchorAccess,
) -> Result<Option<AuthorityCandidate>, StoreActivationError> {
    let authority = match open_activation_anchor_with(locator, access) {
        Ok(authority) => authority,
        Err(StoreActivationError::AnchorNotProvisioned { .. }) => return Ok(None),
        Err(error) => return Err(error),
    };
    let claim = read_optional_authority(&authority).map_err(store_error_from_record_read)?;
    let state = discover_with_authority(&authority)?;
    Ok(Some(AuthorityCandidate {
        authority,
        state,
        claim,
    }))
}

fn claim_matches_candidate_activation(
    candidate: &AuthorityCandidate,
    claim: &AuthorityRecord,
) -> Result<bool, StoreActivationError> {
    let prepare =
        read_optional_prepare(&candidate.authority).map_err(store_error_from_record_read)?;
    Ok(prepare
        .as_ref()
        .is_none_or(|prepare| prepare.activation_id == claim.selection_id))
}

fn claimed_authority_choice(
    system: &Option<AuthorityCandidate>,
    self_managed: &Option<AuthorityCandidate>,
    system_path: &Path,
    self_path: &Path,
) -> Result<Option<AuthorityChoice>, StoreActivationError> {
    let system_claim = system
        .as_ref()
        .and_then(|candidate| candidate.claim.as_ref());
    let self_claim = self_managed
        .as_ref()
        .and_then(|candidate| candidate.claim.as_ref());
    let claim = match (system_claim, self_claim) {
        (None, None) => return Ok(None),
        (Some(system), Some(self_managed)) if system != self_managed => {
            return Err(StoreActivationError::SplitAuthority {
                system: system_path.to_path_buf(),
                self_managed: self_path.to_path_buf(),
            });
        }
        (Some(claim), _) | (_, Some(claim)) => claim,
    };

    let (choice, selected, peer) = if claim.selected_locator == system_path {
        (AuthorityChoice::System, system, self_managed)
    } else if claim.selected_locator == self_path {
        (AuthorityChoice::SelfManaged, self_managed, system)
    } else {
        let witness = system_claim
            .map(|_| system_path)
            .or_else(|| self_claim.map(|_| self_path))
            .unwrap_or(system_path);
        return Err(StoreActivationError::AuthorityClaimInvalid {
            path: witness.to_path_buf(),
        });
    };
    let Some(selected) = selected.as_ref() else {
        let witness = system_claim
            .map(|_| system_path)
            .or_else(|| self_claim.map(|_| self_path))
            .unwrap_or(system_path);
        return Err(StoreActivationError::SelectedAuthorityLost {
            selected: claim.selected_locator.clone(),
            witness: witness.to_path_buf(),
        });
    };
    if selected.authority.backend == claim.selected_backend
        && selected
            .authority
            .was_renumbered_since(claim.selected_identity)
    {
        return Err(StoreActivationError::AuthorityRenumbered {
            path: selected.authority.path.clone(),
            recorded: claim.selected_identity.device(),
            current: selected.authority.identity.device(),
        });
    }
    if !selected.authority.is_named_by(claim.selected_identity)
        || selected.authority.backend != claim.selected_backend
        || !claim_matches_candidate_activation(selected, claim)?
    {
        return Err(StoreActivationError::AuthorityClaimInvalid {
            path: selected.authority.path.clone(),
        });
    }
    if let Some(peer) = peer.as_ref()
        && state_has_activation_evidence(peer.state.kind())
    {
        return Err(StoreActivationError::SplitAuthority {
            system: system_path.to_path_buf(),
            self_managed: self_path.to_path_buf(),
        });
    }
    Ok(Some(choice))
}

#[cfg(test)]
pub(super) fn select_authority_pair(
    system_locator: ActivationAnchorLocator,
    self_locator: ActivationAnchorLocator,
) -> Result<AuthoritySelection, StoreActivationError> {
    select_authority_pair_with(system_locator, self_locator, AnchorAccess::Exclusive)
}

fn select_authority_pair_with(
    system_locator: ActivationAnchorLocator,
    self_locator: ActivationAnchorLocator,
    access: AnchorAccess,
) -> Result<AuthoritySelection, StoreActivationError> {
    // Every selector acquires the system anchor first and the self anchor
    // second. Holding both locks through the mutation session prevents two
    // selector users from publishing competing activation evidence.
    let system = open_authority_candidate_with(&system_locator, access)?;
    let self_managed = open_authority_candidate_with(&self_locator, access)?;
    if system.is_none() && self_managed.is_none() {
        return Err(StoreActivationError::NoAuthority {
            system: system_locator.path,
            self_managed: self_locator.path,
        });
    }
    let inherited_claim = system
        .as_ref()
        .and_then(|candidate| candidate.claim.clone())
        .or_else(|| {
            self_managed
                .as_ref()
                .and_then(|candidate| candidate.claim.clone())
        });
    let choice = match claimed_authority_choice(
        &system,
        &self_managed,
        &system_locator.path,
        &self_locator.path,
    )? {
        Some(choice) => choice,
        None => choose_authority(
            system.as_ref().map(|candidate| candidate.state.kind()),
            self_managed
                .as_ref()
                .map(|candidate| candidate.state.kind()),
        )
        .map_err(|()| StoreActivationError::SplitAuthority {
            system: system_locator.path.clone(),
            self_managed: self_locator.path.clone(),
        })?,
    };

    match choice {
        AuthorityChoice::System => {
            let mut selected = system.expect("choice requires a system authority");
            if selected.claim.is_none() {
                selected.claim = inherited_claim;
            }
            Ok(AuthoritySelection {
                mode: ActivationAuthorityMode::AdministratorHardened,
                selected,
                peer: self_managed,
            })
        }
        AuthorityChoice::SelfManaged => {
            let mut selected = self_managed.expect("choice requires a self-managed authority");
            if selected.claim.is_none() {
                selected.claim = inherited_claim;
            }
            Ok(AuthoritySelection {
                mode: ActivationAuthorityMode::SelfManaged,
                selected,
                peer: system,
            })
        }
    }
}

fn select_current_euid_authority_with(
    access: AnchorAccess,
) -> Result<AuthoritySelection, StoreActivationError> {
    #[cfg(feature = "integration-test-anchor")]
    if std::env::var_os(INTEGRATION_TEST_NO_ANCHOR_ENV).is_some() {
        return Err(no_anchor_for_test());
    }
    select_authority_pair_with(
        ActivationAnchorLocator::for_current_euid()?,
        ActivationAnchorLocator::for_current_euid_self()?,
        access,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfAuthorityInitializationOutcome {
    pub provisioning: crate::provision::ActivationAnchorProvisioningOutcome,
    pub declared: bool,
}

impl SelfAuthorityInitializationOutcome {
    pub fn mutated(&self) -> bool {
        self.provisioning.mutated() || self.declared
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityClaimPublicationState {
    NotAttempted,
    MayHavePublished,
    Published,
}

impl AuthorityClaimPublicationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAttempted => "not_attempted",
            Self::MayHavePublished => "may_have_published",
            Self::Published => "published",
        }
    }
}

impl std::fmt::Display for AuthorityClaimPublicationState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error(
    "self-managed authority initialization failed after activation-anchor provisioning committed; authority claim publication is {authority_claim}: {source}"
)]
pub struct SelfAuthorityInitializationPostProvisionError {
    provisioning: crate::provision::ActivationAnchorProvisioningOutcome,
    authority_claim: AuthorityClaimPublicationState,
    #[source]
    source: StoreActivationError,
}

impl SelfAuthorityInitializationPostProvisionError {
    pub fn provisioning(&self) -> &crate::provision::ActivationAnchorProvisioningOutcome {
        &self.provisioning
    }

    pub fn authority_claim(&self) -> AuthorityClaimPublicationState {
        self.authority_claim
    }

    pub fn authority_error(&self) -> &StoreActivationError {
        &self.source
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SelfAuthorityInitializationError {
    #[error(transparent)]
    Provision(#[from] crate::provision::ActivationAnchorProvisioningError),
    #[error(transparent)]
    Authority(#[from] StoreActivationError),
    #[error(transparent)]
    PostProvision(#[from] SelfAuthorityInitializationPostProvisionError),
}

pub(super) fn require_current_self_path_with<F>(
    expected: &Path,
    lookup: F,
) -> Result<(), StoreActivationError>
where
    F: FnOnce() -> Result<PathBuf, crate::provision::AccountBaseError>,
{
    let actual = lookup().map_err(StoreActivationError::AccountBase)?;
    if actual != expected {
        return Err(StoreActivationError::AccountBaseChanged {
            expected: expected.to_path_buf(),
            actual,
        });
    }
    Ok(())
}

fn require_current_self_path(expected: &Path) -> Result<(), StoreActivationError> {
    require_current_self_path_with(expected, crate::provision::current_self_anchor_path)
}

/// Provision and durably declare the current non-root account's self-managed
/// authority. Create-only: it is never repair, migration, or recovery
/// permission, and it refuses an authority that already exists. Deciding
/// whether an earlier one was lost belongs to the caller, which reads the
/// store for an activation record before asking for this.
pub fn initialize_current_euid_self_authority()
-> Result<SelfAuthorityInitializationOutcome, SelfAuthorityInitializationError> {
    let system_locator = ActivationAnchorLocator::for_current_euid()?;
    if let Some(system) = open_authority_candidate(&system_locator)? {
        return Err(StoreActivationError::SystemAuthorityPresent {
            path: system.authority.path,
        }
        .into());
    }

    let outcome = crate::provision::provision_current_euid_self_activation_anchor()?;
    let self_locator = ActivationAnchorLocator {
        path: outcome.path.clone(),
        kind: AnchorKind::SelfManaged,
    };
    complete_provisioned_self_authority_with(
        outcome,
        &system_locator,
        &self_locator,
        require_current_self_path,
        |candidate, on_published| {
            ensure_authority_claim_observed(
                &candidate.authority,
                None,
                candidate.claim.as_ref(),
                on_published,
            )
            .map(drop)
        },
    )
}

pub(super) fn complete_provisioned_self_authority_with<F, P>(
    provisioning: crate::provision::ActivationAnchorProvisioningOutcome,
    system_locator: &ActivationAnchorLocator,
    self_locator: &ActivationAnchorLocator,
    mut revalidate_self_path: F,
    publish_claim: P,
) -> Result<SelfAuthorityInitializationOutcome, SelfAuthorityInitializationError>
where
    F: FnMut(&Path) -> Result<(), StoreActivationError>,
    P: FnOnce(&AuthorityCandidate, &mut dyn FnMut()) -> Result<(), StoreActivationError>,
{
    let expected_self_path = provisioning.path.clone();
    let mut authority_claim = AuthorityClaimPublicationState::NotAttempted;
    let post_provision = (|| -> Result<bool, StoreActivationError> {
        revalidate_self_path(&expected_self_path)?;
        // Recheck system after publication. A concurrently provisioned system
        // root prevents the self claim; the committed empty self leaf remains
        // safe and non-authoritative, but must be reported to the caller.
        if let Some(system) = open_authority_candidate(system_locator)? {
            return Err(StoreActivationError::SystemAuthorityPresent {
                path: system.authority.path,
            });
        }
        let Some(self_managed) = open_authority_candidate(self_locator)? else {
            return Err(StoreActivationError::AnchorNotProvisioned {
                path: self_locator.path.clone(),
            });
        };
        if matches!(
            self_managed.state,
            StoreActivationState::Lost | StoreActivationState::CorruptOrReplaced
        ) {
            return Err(StoreActivationError::NotResumable);
        }
        if self_managed.claim.is_none()
            && !matches!(self_managed.state, StoreActivationState::NeverActivated)
        {
            return Err(StoreActivationError::AuthorityClaimInvalid {
                path: self_managed.authority.path,
            });
        }
        let declared = self_managed.claim.is_none();
        revalidate_self_path(&expected_self_path)?;
        if !declared {
            authority_claim = AuthorityClaimPublicationState::Published;
        }
        let publish_result = {
            let mut on_published = || {
                if declared {
                    authority_claim = AuthorityClaimPublicationState::MayHavePublished;
                }
            };
            publish_claim(&self_managed, &mut on_published)
        };
        publish_result?;
        authority_claim = AuthorityClaimPublicationState::Published;
        revalidate_self_path(&expected_self_path)?;
        Ok(declared)
    })();

    match post_provision {
        Ok(declared) => Ok(SelfAuthorityInitializationOutcome {
            provisioning,
            declared,
        }),
        Err(source) => Err(SelfAuthorityInitializationPostProvisionError {
            provisioning,
            authority_claim,
            source,
        }
        .into()),
    }
}

/// Inspect and select the current account's existing authority without creating
/// an anchor, store, or activation record.
///
/// Reports the platform authority this account really has, which is what
/// `doctor` is for, so it reads the account database and ignores the
/// mutation-only test seam.
/// How an inspection opens the anchor. Named so that a test holding the anchor
/// through a mutation session asks with exactly what `degu doctor` asks with.
pub(super) const INSPECTION_ACCESS: AnchorAccess = AnchorAccess::ReadOnly;

/// What the account's authority selector answers, and what its store holds.
///
/// `degu doctor` asks this. It is read-only all the way down, so it neither waits
/// on a clean nor makes one see the anchor as busy, and a store that cannot be read
/// is reported beside the readiness rather than instead of it.
pub fn inspect_euid_authority() -> Result<CurrentEuidInspection, StoreActivationError> {
    inspection_from(select_current_euid_authority_with(INSPECTION_ACCESS)?)
}

pub(super) fn inspection_from(
    selection: AuthoritySelection,
) -> Result<CurrentEuidInspection, StoreActivationError> {
    let transactions = match &selection.selected.state {
        StoreActivationState::Activated(activated) => activated.store.standing_transactions(),
        _ => Ok(Vec::new()),
    };
    Ok(CurrentEuidInspection {
        readiness: readiness_from(selection)?,
        transactions,
    })
}

/// The same question, asked about the anchor a mutation would open.
///
/// Anything deciding whether to offer a cleanup has to ask about the authority
/// the cleanup will actually reach, not the one the account database names.
/// Where nothing redirects the anchor the two answers are identical, which is
/// every real account; they part only under the mutation seam, and answering
/// from the account database there refuses work that would have succeeded.
/// Why the room in the current EUID's seal WAL could not be measured.
#[derive(Debug, thiserror::Error)]
pub enum WalRoomInspectionError {
    #[error(transparent)]
    Activation(#[from] StoreActivationError),
    /// The store is part way through activation, lost, or replaced, so there
    /// is no WAL to measure and staging would be refused before reaching one.
    #[error("the sealed-staging store is {0:?}, so its room cannot be measured")]
    Unavailable(StoreActivationKind),
    #[error(transparent)]
    Room(#[from] crate::seal::wal::WalRoomError),
}

/// The room the current EUID's seal WAL leaves for a new staging, for a
/// preview that must not change anything to learn it.
///
/// The store is found the way readiness finds it, but read-only: no anchor is
/// locked and nothing is synced, so a clean running alongside never sees the
/// anchor or the store as busy because a preview was looking. The WAL is then
/// measured without a lease. A store never activated holds nothing yet, and
/// its room is all of it, except where readiness would refuse first: a
/// self-managed anchor with no authority claimed has to be initialized before
/// anything is staged, and the room is no answer to that.
pub fn current_euid_wal_room() -> Result<crate::seal::wal::WalRoom, WalRoomInspectionError> {
    room_from(production_authority_selection_with(AnchorAccess::ReadOnly)?)
}

pub(super) fn room_from(
    selection: AuthoritySelection,
) -> Result<crate::seal::wal::WalRoom, WalRoomInspectionError> {
    match &selection.selected.state {
        StoreActivationState::Activated(activated) => Ok(activated.store.room()?),
        StoreActivationState::NeverActivated
            if selection.mode == ActivationAuthorityMode::SelfManaged
                && selection.selected.claim.is_none() =>
        {
            Err(StoreActivationError::SelfInitializationRequired.into())
        }
        StoreActivationState::NeverActivated => Ok(crate::seal::wal::WalRoom::empty()),
        other => Err(WalRoomInspectionError::Unavailable(other.kind())),
    }
}

pub fn check_current_euid_mutation_readiness()
-> Result<CurrentEuidAuthorityReadiness, StoreActivationError> {
    readiness_from(production_authority_selection()?)
}

fn readiness_from(
    selection: AuthoritySelection,
) -> Result<CurrentEuidAuthorityReadiness, StoreActivationError> {
    if selection.mode == ActivationAuthorityMode::SelfManaged
        && selection.selected.claim.is_none()
        && matches!(
            selection.selected.state,
            StoreActivationState::NeverActivated
        )
    {
        return Err(StoreActivationError::SelfInitializationRequired);
    }
    let store = match &selection.selected.state {
        StoreActivationState::Activated(store) => Some(store.locator().to_path_buf()),
        _ => None,
    };
    Ok(CurrentEuidAuthorityReadiness {
        mode: selection.mode,
        path: selection.selected.authority.path.clone(),
        backend: selection.selected.authority.backend,
        activation: selection.selected.state.kind(),
        store,
    })
}

#[cfg(test)]
pub(super) fn selection_for_locator(
    locator: &ActivationAnchorLocator,
) -> Result<AuthoritySelection, StoreActivationError> {
    selection_for_locator_with(locator, AnchorAccess::Exclusive)
}

#[cfg(any(test, feature = "integration-test-anchor"))]
pub(super) fn selection_for_locator_with(
    locator: &ActivationAnchorLocator,
    access: AnchorAccess,
) -> Result<AuthoritySelection, StoreActivationError> {
    let authority = open_activation_anchor_with(locator, access)?;
    let claim = read_optional_authority(&authority).map_err(store_error_from_record_read)?;
    let state = discover_with_authority(&authority)?;
    Ok(AuthoritySelection {
        mode: locator.mode(),
        selected: AuthorityCandidate {
            authority,
            state,
            claim,
        },
        peer: None,
    })
}

#[cfg(feature = "integration-test-anchor")]
fn no_anchor_for_test() -> StoreActivationError {
    StoreActivationError::NoAuthority {
        system: PathBuf::from("/integration-test/system"),
        self_managed: PathBuf::from("/integration-test/self"),
    }
}

/// Which numbers the current account's records hold for a device.
///
/// A command enters this view before it reads or writes any record. An
/// account whose anchor was claimed by an earlier release holds the kernel's
/// numbers throughout, and goes on being read and written that way; any other
/// account, including one with no anchor yet, holds volume numbers. Nothing is
/// locked or changed to find out, and an anchor that cannot be read counts as
/// holding none: whatever is wrong with it is reported by the command itself.
pub fn current_euid_device_view() -> crate::device::DeviceView {
    if cfg!(not(target_os = "macos")) {
        return crate::device::DeviceView::Volume;
    }
    #[cfg(feature = "integration-test-anchor")]
    if std::env::var_os(INTEGRATION_TEST_NO_ANCHOR_ENV).is_some() {
        return crate::device::DeviceView::Volume;
    }
    #[cfg(feature = "integration-test-anchor")]
    if let Some(path) = std::env::var_os(INTEGRATION_TEST_ANCHOR_ENV) {
        return device_view_of(&[ActivationAnchorLocator {
            path: PathBuf::from(path),
            kind: AnchorKind::IntegrationTest,
        }]);
    }
    let locators = [
        ActivationAnchorLocator::for_current_euid(),
        ActivationAnchorLocator::for_current_euid_self(),
    ];
    device_view_of(&locators.into_iter().flatten().collect::<Vec<_>>())
}

pub(super) fn device_view_of(locators: &[ActivationAnchorLocator]) -> crate::device::DeviceView {
    let holds_kernel_numbers = |locator: &ActivationAnchorLocator| {
        let Ok(authority) = open_activation_anchor_with(locator, AnchorAccess::ReadOnly) else {
            return None;
        };
        let claim = read_optional_authority(&authority)
            .ok()
            .flatten()
            .map(|claim| claim.selected_identity);
        let prepare = read_optional_prepare(&authority)
            .ok()
            .flatten()
            .map(|prepare| prepare.authority_identity);
        [claim, prepare]
            .into_iter()
            .flatten()
            .any(|identity| identity.device() & crate::device::VOLUME_NUMBER_BIT == 0)
            .then_some(authority.adopted)
    };
    match locators.iter().find_map(holds_kernel_numbers) {
        Some(adopted) if adopted.pairs().next().is_some() => {
            crate::device::DeviceView::Adopted(adopted)
        }
        Some(_) => crate::device::DeviceView::Kernel,
        None => crate::device::DeviceView::Volume,
    }
}

/// What [`adopt_current_euid_device_numbers`] found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceAdoption {
    /// No anchor of this account is recorded under a number the kernel has
    /// since changed.
    NothingToAdopt,
    /// The anchor at `path` now keeps the numbers its records hold.
    Adopted {
        path: PathBuf,
        /// The number the records hold for the anchor's device.
        recorded: u64,
        /// The number the kernel gives that device now.
        current: u64,
    },
}

/// Lets an account claimed by an earlier release go on using its records
/// after the kernel gave its device another number.
///
/// This is the one step that accepts a changed device number, and nothing
/// takes it implicitly. It is taken only when the anchor is the directory its
/// claim records by inode and creation time on the recorded kind of
/// filesystem, and when the store its records name, if it is still there, is
/// likewise the recorded directory. It writes one record into the anchor,
/// saying which number the account's records hold for each volume, and
/// changes no other record. From then on those volumes answer to their
/// recorded numbers whatever the kernel calls them.
pub fn adopt_current_euid_device_numbers() -> Result<DeviceAdoption, StoreActivationError> {
    #[cfg(feature = "integration-test-anchor")]
    if std::env::var_os(INTEGRATION_TEST_NO_ANCHOR_ENV).is_some() {
        return Ok(DeviceAdoption::NothingToAdopt);
    }
    #[cfg(feature = "integration-test-anchor")]
    if let Some(path) = std::env::var_os(INTEGRATION_TEST_ANCHOR_ENV) {
        return adopt_device_numbers_in(&[ActivationAnchorLocator {
            path: PathBuf::from(path),
            kind: AnchorKind::IntegrationTest,
        }]);
    }
    adopt_device_numbers_in(&[
        ActivationAnchorLocator::for_current_euid()?,
        ActivationAnchorLocator::for_current_euid_self()?,
    ])
}

pub(super) fn adopt_device_numbers_in(
    locators: &[ActivationAnchorLocator],
) -> Result<DeviceAdoption, StoreActivationError> {
    // Only macOS gives a volume a number of its own to keep an old one under.
    if cfg!(not(target_os = "macos")) {
        return Ok(DeviceAdoption::NothingToAdopt);
    }
    // Every anchor that exists is locked before any is changed, as a mutation
    // session would lock them.
    let mut authorities = Vec::new();
    for locator in locators {
        match open_activation_anchor_with(locator, AnchorAccess::Exclusive) {
            Ok(authority) => authorities.push(authority),
            Err(StoreActivationError::AnchorNotProvisioned { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    for authority in &authorities {
        let invalid = || StoreActivationError::AuthorityClaimInvalid {
            path: authority.path.clone(),
        };
        let Some(claim) =
            read_optional_authority(authority).map_err(store_error_from_record_read)?
        else {
            continue;
        };
        // A peer holds a copy of the claim as a witness; only the anchor the
        // claim selects is the one it records.
        if claim.selected_locator != authority.path
            || claim.selected_backend != authority.backend
            || !authority.was_renumbered_since(claim.selected_identity)
        {
            continue;
        }
        let mut pairs = vec![(
            authority.persistent.device(),
            claim.selected_identity.device(),
        )];
        if let Some(prepare) =
            read_optional_prepare(authority).map_err(store_error_from_record_read)?
        {
            if prepare.activation_id != claim.selection_id
                || prepare.authority_identity != claim.selected_identity
                || prepare.authority_backend != authority.backend
            {
                return Err(invalid());
            }
            match open_recorded_store(&prepare.store_locator, AnchorAccess::ReadOnly)? {
                RecordedStore::Open(store) => {
                    let volume = volume_identity_fd(store.directory_fd())
                        .map_err(|_| StoreActivationError::Identity)?;
                    let kernel = kernel_identity_fd(store.directory_fd())
                        .map_err(|_| StoreActivationError::Identity)?;
                    let recorded = prepare.store_identity;
                    if recorded.inode() != kernel.inode()
                        || recorded.incarnation() != kernel.incarnation()
                        || store.certified_backend() != prepare.store_backend
                    {
                        return Err(invalid());
                    }
                    if recorded != kernel && recorded != volume {
                        pairs.push((volume.device(), recorded.device()));
                    }
                }
                // A store that is gone or unreadable is reported by the
                // session that looks for it; it adds nothing to adopt.
                RecordedStore::Lost | RecordedStore::Corrupt => {}
            }
        }
        let adopted = crate::device::AdoptedDevices::new(&pairs).ok_or_else(invalid)?;
        publish_record(
            &authority.directory,
            &authority.path,
            DEVICE_RECORD_NAME,
            &encode_devices(&DeviceRecord {
                selection_id: claim.selection_id,
                adopted,
            }),
            "adopted device numbers",
        )?;
        return Ok(DeviceAdoption::Adopted {
            path: authority.path.clone(),
            recorded: claim.selected_identity.device(),
            current: authority.identity.device(),
        });
    }
    Ok(DeviceAdoption::NothingToAdopt)
}

pub(super) fn production_authority_selection() -> Result<AuthoritySelection, StoreActivationError> {
    production_authority_selection_with(AnchorAccess::Exclusive)
}

fn production_authority_selection_with(
    access: AnchorAccess,
) -> Result<AuthoritySelection, StoreActivationError> {
    #[cfg(feature = "integration-test-anchor")]
    if std::env::var_os(INTEGRATION_TEST_NO_ANCHOR_ENV).is_some() {
        return Err(no_anchor_for_test());
    }
    #[cfg(feature = "integration-test-anchor")]
    if let Some(path) = std::env::var_os(INTEGRATION_TEST_ANCHOR_ENV) {
        return selection_for_locator_with(
            &ActivationAnchorLocator {
                path: PathBuf::from(path),
                kind: AnchorKind::IntegrationTest,
            },
            access,
        );
    }
    select_current_euid_authority_with(access)
}

/// Select the fixed current-account authority and activate or resume
/// `desired_store` only when the authenticated selector state permits it.
///
/// This is the sole public mutation adapter. It holds every existing candidate
/// lock through the returned lifecycle lease; callers cannot activate one
/// locator independently and create split authority.
pub fn activate_current_euid_store(
    desired_store: &Path,
) -> Result<MutationStoreActivation, StoreActivationError> {
    let selection = match production_authority_selection() {
        Err(error @ StoreActivationError::NoAuthority { .. }) => {
            return match anchorless_route(desired_store) {
                SessionRoute::ByPathAnchorless => {
                    Ok(MutationStoreActivation::UnsupportedNeverActivated(
                        UnsupportedNeverActivatedLease { _authorities: None },
                    ))
                }
                SessionRoute::Stranded(store) => Err(StoreActivationError::StrandedStore { store }),
                SessionRoute::Sealed | SessionRoute::ByPath => Err(error),
            };
        }
        selection => selection?,
    };
    activate_authority_selection_with_probe(selection, desired_store, probe_desired_store_support)
}

/// What a mutation session in this environment would stand on, asked without
/// locking or writing anything, so that a preview, a review and `doctor` give the
/// answer the mutation will act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRoute {
    /// An authority exists or can exist. Sealed staging decides, per location.
    Sealed,
    /// An authenticated, record-empty authority over a store that cannot be sealed.
    ByPath,
    /// No anchor can exist on this account's filesystems, and none of a store shows.
    ByPathAnchorless,
    /// No anchor can exist here, yet something of a store does. Not seeing an anchor
    /// does not show one never existed, so this refuses rather than falling back.
    Stranded(PathBuf),
}

/// See [`SessionRoute`].
pub fn current_euid_route(desired_store: &Path) -> SessionRoute {
    match production_authority_selection_with(AnchorAccess::ReadOnly) {
        Ok(selection) => route_from(&selection, desired_store),
        Err(StoreActivationError::NoAuthority { .. }) => anchorless_route(desired_store),
        // Whatever this is, the mutation will report it.
        Err(_) => SessionRoute::Sealed,
    }
}

fn route_from(selection: &AuthoritySelection, desired_store: &Path) -> SessionRoute {
    let unclaimed = selection.mode == ActivationAuthorityMode::SelfManaged
        && selection.selected.claim.is_none();
    if !unclaimed
        && matches!(
            selection.selected.state,
            StoreActivationState::NeverActivated
        )
        && nearest_backend_refused(desired_store)
    {
        SessionRoute::ByPath
    } else {
        SessionRoute::Sealed
    }
}

/// The desired store's backend, read from the nearest directory that exists: a
/// preview runs on accounts whose state directory a clean has yet to create.
fn nearest_backend_refused(desired_store: &Path) -> bool {
    let mut parent = desired_store.parent();
    while let Some(directory) = parent {
        if let Ok(opened) = rustix::fs::open(
            directory,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            return matches!(
                crate::backend::certify_held_fd_backend(&opened),
                Err(CertificationError::UnsupportedPlatform
                    | CertificationError::UnsupportedFilesystem)
            );
        }
        parent = directory.parent();
    }
    false
}

fn anchorless_route(desired_store: &Path) -> SessionRoute {
    if !anchor_chain_unsupported() {
        return SessionRoute::Sealed;
    }
    match std::fs::symlink_metadata(desired_store) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            SessionRoute::ByPathAnchorless
        }
        // Present, or not known to be absent. Neither shows it was never activated.
        _ => SessionRoute::Stranded(desired_store.to_path_buf()),
    }
}

/// Whether the self-managed anchor could never be created. Only a definite answer
/// counts: an ancestor that could not be inspected is not one.
fn anchor_chain_unsupported() -> bool {
    #[cfg(feature = "integration-test-anchor")]
    if std::env::var_os(INTEGRATION_TEST_NO_ANCHOR_ENV).is_some() {
        return true;
    }
    let Ok(locator) = ActivationAnchorLocator::for_current_euid_self() else {
        return false;
    };
    chain_rules_out_anchor(crate::seal::store::chain_leaves_certified(
        locator.as_path(),
    ))
}

/// A chain that could not be read says nothing, and neither does one that stayed on
/// certified filesystems. Reading either as "no anchor could exist" would take an
/// ordinary account off sealed staging.
fn chain_rules_out_anchor(probe: Result<bool, StoreError>) -> bool {
    matches!(probe, Ok(true))
}

pub(super) fn ensure_authority_claim(
    authority: &AuthorityRoot,
    peer: Option<&AuthorityCandidate>,
    existing: Option<&AuthorityRecord>,
) -> Result<AuthorityRecord, StoreActivationError> {
    ensure_authority_claim_observed(authority, peer, existing, || {})
}

pub(super) fn ensure_authority_claim_observed<F>(
    authority: &AuthorityRoot,
    peer: Option<&AuthorityCandidate>,
    existing: Option<&AuthorityRecord>,
    on_selected_published: F,
) -> Result<AuthorityRecord, StoreActivationError>
where
    F: FnOnce(),
{
    let prepare = read_optional_prepare(authority).map_err(store_error_from_record_read)?;
    let selection_id = match (existing, prepare.as_ref()) {
        (Some(claim), Some(prepare)) if claim.selection_id != prepare.activation_id => {
            return Err(StoreActivationError::AuthorityClaimInvalid {
                path: authority.path.clone(),
            });
        }
        (Some(claim), _) => claim.selection_id,
        (None, Some(prepare)) => prepare.activation_id,
        (None, None) => {
            let mut id = [0_u8; ACTIVATION_ID_LEN];
            getrandom::fill(&mut id).map_err(StoreActivationError::Random)?;
            id
        }
    };
    // A new claim holds the persistent identity. One that is already there may
    // hold the kernel's, or the number this account adopted, and is then
    // republished as it stands.
    let claim_naming = |selected_identity| AuthorityRecord {
        selection_id,
        selected_locator: authority.path.clone(),
        selected_identity,
        selected_backend: authority.backend,
    };
    let adopted = adopted_identity(authority.adopted, authority.persistent, authority.identity);
    let Some(expected) = [
        Some(authority.persistent),
        Some(authority.identity),
        adopted,
    ]
    .into_iter()
    .flatten()
    .map(claim_naming)
    .find(|candidate| existing.is_none_or(|claim| claim == candidate)) else {
        return Err(StoreActivationError::AuthorityClaimInvalid {
            path: authority.path.clone(),
        });
    };
    if let Some(peer) = peer
        && peer.claim.as_ref().is_some_and(|claim| claim != &expected)
    {
        return Err(StoreActivationError::AuthorityClaimInvalid {
            path: peer.authority.path.clone(),
        });
    }
    let bytes = encode_authority(&expected)?;
    // Publish the witness first. A crash can therefore leave either no claim
    // or a witness that names the selected root; it can never leave a newly
    // selected root whose existing peer has no loss evidence.
    if let Some(peer) = peer {
        publish_record(
            &peer.authority.directory,
            &peer.authority.path,
            AUTHORITY_RECORD_NAME,
            &bytes,
            "peer authority witness",
        )?;
    }
    publish_record_observed(
        &authority.directory,
        &authority.path,
        AUTHORITY_RECORD_NAME,
        &bytes,
        "selected authority claim",
        on_selected_published,
    )?;
    Ok(expected)
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn only_definite_chain_counts() {
        assert!(chain_rules_out_anchor(Ok(true)));
        assert!(!chain_rules_out_anchor(Ok(false)));
        assert!(!chain_rules_out_anchor(Err(
            StoreError::BackendInspection {
                path: "/".into(),
                reason: CertificationError::MountInfoMissing,
            }
        )));
    }
}
