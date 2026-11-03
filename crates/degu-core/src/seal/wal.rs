//! Durable, authority-neutral WAL for seal transactions.
//!
//! This module records recovery evidence and emits typed recovery work; neither
//! a path nor `(device, inode)` evidence is an authority token, and this module
//! performs no
//! permission or namespace mutation.

use crate::authority::{PersistentRecoveryEvidence, TransactionState};
use crate::backend::CertifiedLocalBackend;
use crate::backend::roles::StagingMountBackend;
pub use crate::seal::sidecar::TreeSidecarCommitment;
use crate::seal::sidecar::validate_tree_sidecar_commitment;
use crate::staging::recovery::{
    ExactPurgeVerification, ExactSourceParentRestoreIntent, ExactSourceParentRestored,
    ExactStagedVerification, ExactVerifiedCommit,
};
use crate::staging::rename::{FreshlyConfirmedSourceResident, ParentsSyncedAppliedRename};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::num::NonZeroU32;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod allowance;
mod permission_ledger;
mod room;
mod standing;
pub use allowance::AllowanceError;
pub use allowance::{
    BeginProjection, StagingShape, TreeProjection, TreeShape, project_begin, project_tree,
};
pub use permission_ledger::PermissionWorkload;
use permission_ledger::{PermissionLedger, PhaseTally, SealCoverage};
pub(crate) use room::room_in;
pub use room::{WalRoom, WalRoomError};
pub(crate) use standing::standing_in;
pub use standing::{StandingTransaction, TransactionStanding};

const MAGIC: &[u8; 4] = b"DSWL";
const VERSION: u16 = 13;
const LEGACY_CONTENT_PROOF_MANIFEST_VERSION: u16 = 2;
const CONTENT_PROOF_MANIFEST_VERSION: u16 = 3;
/// The first version whose stagings publish a held-tree sidecar.
const SIDECAR_VERSION: u16 = 12;
const HEADER_LEN: usize = 20;
const MAX_PAYLOAD_LEN: usize = 1024 * 1024;
pub(crate) const MAX_WAL_LEN: u64 = 64 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    /// Lowers the append limit of every WAL this thread resumes, so a test can
    /// meet a nearly full WAL without writing 64 MiB to reach one.
    pub(crate) static WAL_LIMIT_FOR_TEST: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
    /// How many permission records this thread has read back out of a WAL.
    pub(crate) static PERMISSION_RECORD_READS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
    /// How many times a leased WAL has synced on this thread, for a frame or
    /// for the lease.
    pub(crate) static SESSION_SYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The errno the next frame sync of a leased WAL on this thread fails with.
    pub(crate) static FAIL_NEXT_SYNC: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    /// How many more writes of a leased WAL on this thread succeed, and the errno the
    /// one after them fails with, having written nothing.
    pub(crate) static FAIL_WRITE_AFTER: std::cell::Cell<Option<(u32, i32)>> =
        const { std::cell::Cell::new(None) };
}

/// The append limit a resumed WAL is held to.
fn resumed_wal_limit() -> u64 {
    #[cfg(test)]
    if let Some(limit) = WAL_LIMIT_FOR_TEST.with(std::cell::Cell::get) {
        return limit;
    }
    MAX_WAL_LEN
}
/// Well past the frames one purge writes before it has freed anything, while a
/// rounding error against any quota it could be charged to.
pub(crate) const WAL_TAIL_RESERVE: u64 = 64 * 1024;
/// How much a compaction must reclaim before its rewrite pays for itself.
const COMPACTION_MIN_RECLAIMED_BYTES: u64 = 1024 * 1024;
/// ...and what share of the file, as a divisor, so a long-lived store is not
/// rewritten on every lease to recover a few stale frames.
const COMPACTION_MIN_RECLAIMED_SHARE: u64 = 4;
/// Above this length the share rule is dropped. The file is close enough to
/// refusing every append that any reclaimable byte is worth the rewrite.
const COMPACTION_PRESSURE_LEN: u64 = MAX_WAL_LEN / 4 * 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransactionId(pub [u8; 16]);

/// Non-authoritative lifecycle grouping carried atomically by the first WAL
/// frame. The surrounding staging metadata binds the exact transaction,
/// destination locator, and root identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionAssociation {
    reclamation_id: String,
}

impl ProductionAssociation {
    pub fn new(reclamation_id: String) -> Option<Self> {
        (!reclamation_id.is_empty() && reclamation_id.len() <= 4096)
            .then_some(Self { reclamation_id })
    }

    pub fn reclamation_id(&self) -> &str {
        &self.reclamation_id
    }
}

/// Mandatory strong incarnation component used to reject inode reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectIncarnation(u64);

impl ObjectIncarnation {
    pub fn new(generation_or_btime: u64) -> Self {
        Self(generation_or_btime)
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrongObjectIdentity {
    device: u64,
    inode: u64,
    incarnation: ObjectIncarnation,
    mount_id: u64,
}

impl StrongObjectIdentity {
    /// A zero mount id is insufficient for live startup recovery.
    pub fn new(device: u64, inode: u64, incarnation: ObjectIncarnation) -> Self {
        Self::new_with_mount(device, inode, incarnation, 0)
    }

    pub fn new_with_mount(
        device: u64,
        inode: u64,
        incarnation: ObjectIncarnation,
        mount_id: u64,
    ) -> Self {
        Self {
            device,
            inode,
            incarnation,
            mount_id,
        }
    }

    pub fn device(self) -> u64 {
        self.device
    }

    pub fn inode(self) -> u64 {
        self.inode
    }

    pub fn incarnation(self) -> ObjectIncarnation {
        self.incarnation
    }

    pub fn mount_id(self) -> u64 {
        self.mount_id
    }
}

/// Confined path evidence beneath a separately authenticated filesystem anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingLocator {
    relative_path: PathBuf,
    filesystem_id: String,
}

impl StagingLocator {
    pub fn new(relative_path: PathBuf, filesystem_id: String) -> Option<Self> {
        (staging_path_is_confined(&relative_path) && !filesystem_id.is_empty()).then_some(Self {
            relative_path,
            filesystem_id,
        })
    }

    pub fn relative_path(&self) -> &std::path::Path {
        &self.relative_path
    }

    pub fn filesystem_id(&self) -> &str {
        &self.filesystem_id
    }
}

fn staging_path_is_confined(path: &std::path::Path) -> bool {
    path.as_os_str().is_empty()
        || path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

fn purge_progress_path_is_confined(path: &std::path::Path) -> bool {
    path.as_os_str().is_empty()
        || path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

/// Immutable evidence for an already-exclusive source parent. There is no
/// public constructor: held-parent preparation must mint this only from
/// an authenticated live parent capability. Replay can decode the durable proof,
/// but durable evidence never recreates execution authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableAlreadyExclusiveParent {
    source_parent: StagingLocator,
    source_parent_identity: StrongObjectIdentity,
    observed_mode: u32,
}

/// Immutable source-parent strategy selected before staging begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurableSourceParentStrategy {
    /// The exact metadata-bound source parent must have an applied permission
    /// seal and a matching applied inverse before source-parent restoration.
    PermissionSeal,
    /// Zero parent mutation is permitted only with a non-vacuous, exact-parent
    /// proof minted by held-parent preparation.
    AlreadyExclusive(DurableAlreadyExclusiveParent),
}

/// Immutable namespace, object, and source-parent strategy binding written in
/// the transaction's first durable frame. Locators are relative to separately
/// authenticated anchors; basenames are single normal components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingTransactionMetadata {
    source_parent: StagingLocator,
    source_parent_identity: StrongObjectIdentity,
    source_basename: std::ffi::OsString,
    root_identity: StrongObjectIdentity,
    destination_parent: StagingLocator,
    destination_parent_identity: StrongObjectIdentity,
    destination_basename: std::ffi::OsString,
    backend: StagingMountBackend,
    source_parent_strategy: DurableSourceParentStrategy,
    production_association: Option<ProductionAssociation>,
    recovery_anchor: Option<PathBuf>,
}

impl StagingTransactionMetadata {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        source_parent: StagingLocator,
        source_parent_identity: StrongObjectIdentity,
        source_basename: std::ffi::OsString,
        root_identity: StrongObjectIdentity,
        destination_parent: StagingLocator,
        destination_parent_identity: StrongObjectIdentity,
        destination_basename: std::ffi::OsString,
        backend: CertifiedLocalBackend,
        source_parent_strategy: DurableSourceParentStrategy,
    ) -> Option<Self> {
        let metadata = Self {
            source_parent,
            source_parent_identity,
            source_basename,
            root_identity,
            destination_parent,
            destination_parent_identity,
            destination_basename,
            backend: StagingMountBackend::certified_local(backend),
            source_parent_strategy,
            production_association: None,
            recovery_anchor: None,
        };
        metadata.invariants_hold().then_some(metadata)
    }

    pub fn source_parent(&self) -> &StagingLocator {
        &self.source_parent
    }

    pub fn source_parent_identity(&self) -> StrongObjectIdentity {
        self.source_parent_identity
    }

    pub fn source_basename(&self) -> &std::ffi::OsStr {
        &self.source_basename
    }

    pub fn root_identity(&self) -> StrongObjectIdentity {
        self.root_identity
    }

    pub fn destination_parent(&self) -> &StagingLocator {
        &self.destination_parent
    }

    pub fn destination_parent_identity(&self) -> StrongObjectIdentity {
        self.destination_parent_identity
    }

    pub fn destination_basename(&self) -> &std::ffi::OsStr {
        &self.destination_basename
    }

    pub fn backend(&self) -> CertifiedLocalBackend {
        self.backend.local_backend()
    }

    pub fn source_parent_strategy(&self) -> &DurableSourceParentStrategy {
        &self.source_parent_strategy
    }

    /// Adds the production lifecycle grouping before metadata is placed in the
    /// atomic first WAL frame.
    pub fn with_production_association(mut self, association: ProductionAssociation) -> Self {
        self.production_association = Some(association);
        self
    }

    pub fn production_association(&self) -> Option<&ProductionAssociation> {
        self.production_association.as_ref()
    }

    /// Adds the canonical mount-domain pathname used only to reopen candidate
    /// anchor descriptors after restart. Fresh held-FD identity and mount checks
    /// remain the recovery authority.
    pub fn with_recovery_anchor(mut self, path: PathBuf) -> Option<Self> {
        if !recovery_anchor_path_is_normal(&path) {
            return None;
        }
        self.recovery_anchor = Some(path);
        self.invariants_hold().then_some(self)
    }

    pub fn recovery_anchor(&self) -> Option<&std::path::Path> {
        self.recovery_anchor.as_deref()
    }

    pub fn filesystem_id(&self) -> &str {
        self.source_parent.filesystem_id()
    }

    fn invariants_hold(&self) -> bool {
        let normal_name = |name: &std::ffi::OsStr| {
            let path = std::path::Path::new(name);
            let mut components = path.components();
            matches!(components.next(), Some(std::path::Component::Normal(_)))
                && components.next().is_none()
        };
        let locator_is_valid = |locator: &StagingLocator| {
            staging_path_is_confined(&locator.relative_path) && !locator.filesystem_id.is_empty()
        };
        let strategy_is_bound = match &self.source_parent_strategy {
            DurableSourceParentStrategy::PermissionSeal => true,
            DurableSourceParentStrategy::AlreadyExclusive(proof) => {
                proof.source_parent == self.source_parent
                    && proof.source_parent_identity == self.source_parent_identity
                    && mode_is_exclusive_parent(proof.observed_mode)
            }
        };
        locator_is_valid(&self.source_parent)
            && locator_is_valid(&self.destination_parent)
            && self.source_parent.filesystem_id == self.destination_parent.filesystem_id
            && self.source_parent_identity.mount_id != 0
            && self.source_parent_identity.mount_id == self.root_identity.mount_id
            && self.root_identity.mount_id == self.destination_parent_identity.mount_id
            && normal_name(&self.source_basename)
            && normal_name(&self.destination_basename)
            && (self.source_parent.relative_path != self.destination_parent.relative_path
                || self.source_basename != self.destination_basename)
            && strategy_is_bound
            && self
                .recovery_anchor
                .as_ref()
                .is_none_or(|path| recovery_anchor_path_is_normal(path))
            && self
                .production_association
                .as_ref()
                .is_none_or(|association| {
                    !association.reclamation_id.is_empty()
                        && association.reclamation_id.len() <= 4096
                })
    }

    #[cfg(test)]
    pub(crate) fn invalidate_for_test(&mut self) {
        self.source_basename = std::ffi::OsString::from("../invalid");
    }
}

fn recovery_anchor_path_is_normal(path: &std::path::Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut components = path.components();
    if !matches!(components.next(), Some(std::path::Component::RootDir)) {
        return false;
    }
    components.all(|component| matches!(component, std::path::Component::Normal(_)))
}

fn mode_is_exclusive_parent(mode: u32) -> bool {
    mode & !0o7777 == 0 && mode & 0o300 == 0o300 && mode & 0o030 != 0o030 && mode & 0o003 != 0o003
}

/// Completion marker for the exact sealed tree selected by held-tree inventory.
/// The digest algorithm is fixed by this schema to SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableTreeManifest {
    /// Version 1 committed only namespace metadata. Version 2 additionally
    /// commits held-FD content/freshness evidence for every non-directory.
    /// Version 3 also commits admitted ordinary regular-file xattr names and values.
    pub schema_version: u16,
    pub entry_count: u64,
    pub sha256: [u8; 32],
}

impl DurableTreeManifest {
    pub(crate) fn has_content_proof(self) -> bool {
        matches!(
            self.schema_version,
            LEGACY_CONTENT_PROOF_MANIFEST_VERSION | CONTENT_PROOF_MANIFEST_VERSION
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableRenameOutcome {
    /// The root is at the destination and both source and destination parent
    /// directory fsyncs completed successfully.
    AppliedAndParentsSynced(StrongObjectIdentity),
    /// The root remains at the source; no namespace mutation was applied.
    ConfirmedNotAppliedAtSource(StrongObjectIdentity),
}

/// Durable result of the independently authorized rename-back. This is kept
/// separate from the forward outcome so replay can never confuse rename sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableUndoRenameOutcome {
    AppliedAndParentsSynced(StrongObjectIdentity),
    ConfirmedCollisionAtStaged(StrongObjectIdentity),
}

/// Durable projection of the exact committed object verified before purge
/// admission. This is replay evidence only; it never recreates held-descriptor
/// authority after restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurablePurgeCommitment {
    destination_parent: StagingLocator,
    destination_parent_identity: StrongObjectIdentity,
    destination_basename: std::ffi::OsString,
    root_identity: StrongObjectIdentity,
    manifest: DurableTreeManifest,
}

impl DurablePurgeCommitment {
    fn exact(metadata: &StagingTransactionMetadata, manifest: DurableTreeManifest) -> Self {
        Self {
            destination_parent: metadata.destination_parent.clone(),
            destination_parent_identity: metadata.destination_parent_identity,
            destination_basename: metadata.destination_basename.clone(),
            root_identity: metadata.root_identity,
            manifest,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // durable schema favors explicit, allocation-free records
pub enum SealRecord {
    State {
        transaction: TransactionId,
        state: TransactionState,
    },
    PermissionIntent {
        transaction: TransactionId,
        mutation_id: u64,
        evidence: PersistentRecoveryEvidence,
        pre_mode: u32,
        expected_mode: u32,
        reverses_mutation_id: Option<u64>,
    },
    PermissionApplied {
        transaction: TransactionId,
        mutation_id: u64,
    },
    PermissionNotApplied {
        transaction: TransactionId,
        mutation_id: u64,
    },
    StagingBegin {
        transaction: TransactionId,
        metadata: StagingTransactionMetadata,
    },
    /// Legacy manifest-only completion. This record is decoded byte-for-byte
    /// only from WAL versions 3 through 11 and is never emitted by v12.
    TreeManifestComplete {
        transaction: TransactionId,
        manifest: DurableTreeManifest,
    },
    /// Atomic v12 binding of the tree manifest to its exact published sidecar.
    /// `commitment.transaction` is implied by the single encoded transaction id.
    TreeManifestSidecarComplete {
        transaction: TransactionId,
        manifest: DurableTreeManifest,
        commitment: TreeSidecarCommitment,
    },
    RenameIntent {
        transaction: TransactionId,
    },
    RenameOutcome {
        transaction: TransactionId,
        outcome: DurableRenameOutcome,
    },
    UndoRenameOutcome {
        transaction: TransactionId,
        outcome: DurableUndoRenameOutcome,
    },
    /// Explicit proof-gated transition. A generic State frame is never accepted
    /// for `Purgeable`.
    PurgeAuthorized {
        transaction: TransactionId,
        commitment: DurablePurgeCommitment,
    },
    /// Durable lease-bound claim written before the first unlink. The repeated
    /// commitment makes the crash boundary self-authenticating rather than
    /// promoting a `.claims` pathname to authority.
    PurgeClaimed {
        transaction: TransactionId,
        commitment: DurablePurgeCommitment,
    },
    /// Deletion progress. From v13, one frame per purge, written once the whole
    /// tree and its root are gone, carrying the manifest's entry count and an
    /// empty path. Before v13, one frame per unlink or rmdir in postorder, each
    /// one past the last, whose paths are diagnostics and never replay
    /// authority.
    PurgeProgress {
        transaction: TransactionId,
        removed_entries: u64,
        last_path: PathBuf,
    },
}

impl SealRecord {
    fn transaction(&self) -> TransactionId {
        match self {
            Self::State { transaction, .. }
            | Self::PermissionIntent { transaction, .. }
            | Self::PermissionApplied { transaction, .. }
            | Self::PermissionNotApplied { transaction, .. }
            | Self::StagingBegin { transaction, .. }
            | Self::TreeManifestComplete { transaction, .. }
            | Self::TreeManifestSidecarComplete { transaction, .. }
            | Self::RenameIntent { transaction }
            | Self::RenameOutcome { transaction, .. }
            | Self::UndoRenameOutcome { transaction, .. }
            | Self::PurgeAuthorized { transaction, .. }
            | Self::PurgeClaimed { transaction, .. }
            | Self::PurgeProgress { transaction, .. } => *transaction,
        }
    }
}

/// Where one frame sits in the WAL it was written to.
///
/// A frame is at most `HEADER_LEN + MAX_PAYLOAD_LEN` bytes and the whole file
/// at most `MAX_WAL_LEN`, which is 64 MiB against the 4 GiB a `u32` holds, so
/// both fields fit with room to spare. [`FrameExtent::new`] is the only
/// constructor and refuses anything outside those bounds, so an extent cannot
/// name bytes no WAL could hold.
///
/// The length is a [`NonZeroU32`] because a frame always carries at least its
/// own header. That makes `Option<FrameExtent>` the same eight bytes as an
/// extent, which matters: the ledger keeps one per admitted intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameExtent {
    start: u32,
    len: NonZeroU32,
}

impl FrameExtent {
    fn new(start: usize, len: usize) -> Option<Self> {
        let end = start.checked_add(len)?;
        if !(HEADER_LEN..=HEADER_LEN + MAX_PAYLOAD_LEN).contains(&len) || end as u64 > MAX_WAL_LEN {
            return None;
        }
        Some(Self {
            start: start.try_into().ok()?,
            len: NonZeroU32::new(len.try_into().ok()?)?,
        })
    }

    fn start(self) -> u64 {
        u64::from(self.start)
    }

    fn len(self) -> usize {
        self.len.get() as usize
    }

    /// The frame this extent names, out of the bytes it is an offset into.
    ///
    /// `None` when those bytes do not reach the whole extent, which a caller
    /// turns into a refusal: an extent that overruns the bytes it is read
    /// against names a frame nobody committed.
    fn of(self, bytes: &[u8]) -> Option<&[u8]> {
        let start = usize::try_from(self.start()).ok()?;
        bytes.get(start..start.checked_add(self.len())?)
    }
}

/// Why a permission record could not be read back out of the WAL.
///
/// Every variant is a refusal, never a fallback: a decision that asked for a
/// record and did not get the exact one it indexed must not continue on a
/// record it decoded from somewhere else.
#[derive(Debug, thiserror::Error)]
pub enum PermissionReadError {
    #[error("permission intent {mutation_id} was never framed and cannot be read back")]
    Unframed { mutation_id: u64 },
    #[error("reading the frame of permission intent {mutation_id} failed: {source}")]
    Io {
        mutation_id: u64,
        #[source]
        source: io::Error,
    },
    #[error("the frame recorded for permission intent {mutation_id} does not hold it: {reason}")]
    Mismatch {
        mutation_id: u64,
        reason: &'static str,
    },
}

/// Decodes the permission intent a ledger entry points at, and refuses any
/// frame that is not the one the entry indexed.
///
/// The verification is the point. An extent is an offset into a file that
/// appends, so a wrong or stale one still lands on a valid, checksummed frame;
/// without checking what came back, a decision would silently act on another
/// mutation's record. The frame names its own transaction and mutation id, and
/// no two admitted frames share that pair.
///
/// Phase and resolution come from the entry because no intent frame carries
/// them: the phase is the transaction state the intent was admitted under, and
/// the resolution arrives in a later `PermissionApplied` or
/// `PermissionNotApplied` frame.
fn decode_indexed_intent(
    frame: &[u8],
    transaction: TransactionId,
    mutation_id: u64,
    entry: &permission_ledger::PermissionEntry,
) -> Result<DurablePermission, PermissionReadError> {
    let mismatch = |reason| PermissionReadError::Mismatch {
        mutation_id,
        reason,
    };
    // The checks replay applied when it indexed this frame, applied again: the
    // bytes are read back later, and a header that changed in between would
    // otherwise be read here and refused by the next replay.
    let CheckedFrame { version, payload } = check_frame(frame, 0)
        .map_err(|_| mismatch("frame fails the checks replay applies"))?
        .filter(|checked| HEADER_LEN + checked.payload.len() == frame.len())
        .ok_or(mismatch(
            "frame's declared length does not match its extent",
        ))?;
    let record =
        decode_record(payload, 0, version).map_err(|_| mismatch("payload is malformed"))?;
    let SealRecord::PermissionIntent {
        transaction: framed_transaction,
        mutation_id: framed_mutation_id,
        evidence,
        pre_mode,
        expected_mode,
        reverses_mutation_id,
    } = record
    else {
        return Err(mismatch("frame is not a permission intent"));
    };
    // Append refuses a duplicate mutation id and replay refuses a duplicate
    // intent, so at most one admitted frame carries this pair. Checking it is
    // therefore enough to identify the frame; checking the inverse binding on
    // top of it could never fail, and a check that cannot fail is not a check.
    if framed_transaction != transaction || framed_mutation_id != mutation_id {
        return Err(mismatch("frame belongs to another mutation"));
    }
    Ok(DurablePermission {
        mutation_id,
        phase: entry.phase,
        evidence,
        pre_mode,
        expected_mode,
        reverses_mutation_id,
        application: entry.application,
    })
}

/// Reads one indexed permission intent out of WAL bytes already in memory.
///
/// Replay reads this way because it has no writer: the bytes it is replaying
/// are the file. The [`SealWal`] reads the same frames through its writer, and
/// both answer with [`decode_indexed_intent`], so a record is verified against
/// its extent the same way whichever side asked.
fn read_framed_intent(
    frames: &[u8],
    transaction: TransactionId,
    mutation_id: u64,
    entry: &permission_ledger::PermissionEntry,
) -> Result<DurablePermission, PermissionReadError> {
    let extent = entry
        .frame
        .ok_or(PermissionReadError::Unframed { mutation_id })?;
    let frame = extent.of(frames).ok_or(PermissionReadError::Io {
        mutation_id,
        source: short_committed_read(),
    })?;
    decode_indexed_intent(frame, transaction, mutation_id, entry)
}

/// The durability surface needed by [`SealWal`]. Tests can inject short writes
/// and sync failures without making filesystem mutations.
pub trait DurableWrite: Write {
    fn sync_record(&mut self) -> io::Result<()>;
    /// Positions this writer at its physical EOF and returns that length.
    fn prepare_append(&mut self) -> io::Result<u64>;
    /// Fills `into` from the already-committed bytes beginning at `start`.
    ///
    /// Takes `&self` and leaves the append position alone, so a frame can be
    /// read back while the WAL is borrowed immutably and without disturbing the
    /// writer an append is about to use. A short read is an error: a caller asks
    /// for the exact extent of a frame it already knows is committed.
    fn read_committed(&self, start: u64, into: &mut [u8]) -> io::Result<()>;
    /// Asks the filesystem to set aside blocks past `from` without moving EOF.
    /// A writer with no file has nothing to ask.
    fn reserve_blocks(&self, _from: u64, _bytes: u64) {}
}

/// Reads `extent` out of `bytes`, for the writers that keep the WAL in memory:
/// the read-only view a room is measured on, and the fixtures. [`File`] and
/// [`RecoverySession`] are the only writers that append.
pub(crate) fn read_committed_from_memory(
    bytes: &[u8],
    start: u64,
    into: &mut [u8],
) -> io::Result<()> {
    let start = usize::try_from(start).map_err(|_| short_committed_read())?;
    let end = start
        .checked_add(into.len())
        .ok_or_else(short_committed_read)?;
    let frame = bytes.get(start..end).ok_or_else(short_committed_read)?;
    into.copy_from_slice(frame);
    Ok(())
}

/// What a reader says when the bytes it was given stop inside a frame extent.
fn short_committed_read() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "WAL holds fewer bytes than the frame extent names",
    )
}

impl DurableWrite for File {
    fn sync_record(&mut self) -> io::Result<()> {
        self.sync_all()
    }

    fn prepare_append(&mut self) -> io::Result<u64> {
        self.seek(SeekFrom::End(0))
    }

    fn read_committed(&self, start: u64, into: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, into, start)
    }

    fn reserve_blocks(&self, from: u64, bytes: u64) {
        // Nothing depends on this having worked, and a full disk is exactly when
        // it will not. Length, replay and the WAL's limits all read EOF.
        #[cfg(target_os = "linux")]
        let _ = rustix::fs::fallocate(self, rustix::fs::FallocateFlags::KEEP_SIZE, from, bytes);
        #[cfg(not(target_os = "linux"))]
        let _ = (from, bytes);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppendError {
    #[error("WAL append failed: {0}")]
    Io(#[source] io::Error),
    #[error("WAL cannot be reused after a failed append or sync")]
    Poisoned,
    #[error("invalid WAL transaction operation: {0}")]
    InvalidState(&'static str),
    #[error("WAL record cannot be framed: {0}")]
    Frame(#[from] FrameError),
    #[error("WAL would exceed its {limit} byte limit")]
    TotalSize { limit: u64 },
}

/// Append-only writer. Every successful append is synced before it returns,
/// except a `PermissionApplied` frame inside `SealWal::with_deferred_applied`,
/// which the next sync carries. Any write/sync error poisons the handle so bytes
/// after an uncertain tail are never appended in the same session.
pub struct SealWal<W> {
    writer: W,
    poisoned: bool,
    /// Inside [`SealWal::with_deferred_applied`].
    deferring: bool,
    /// How much of `committed_len` the last sync carried.
    synced_len: u64,
    states: HashMap<TransactionId, TransactionState>,
    staging_schema_versions: HashMap<TransactionId, u16>,
    ledgers: HashMap<TransactionId, PermissionLedger>,
    staging: HashMap<TransactionId, StagingTransactionMetadata>,
    manifests: HashMap<TransactionId, DurableTreeManifest>,
    sidecars: HashMap<TransactionId, TreeSidecarCommitment>,
    rename_outcomes: HashMap<TransactionId, DurableRenameOutcome>,
    undo_rename_outcomes: HashMap<TransactionId, DurableUndoRenameOutcome>,
    purge_progress: HashMap<TransactionId, (u64, PathBuf)>,
    transaction_order: Vec<TransactionId>,
    committed_len: u64,
    max_wal_len: u64,
    /// Each settled transaction's allowance, with the state it was measured
    /// in. See [`SealWal::remaining_allowance`].
    allowances: std::cell::RefCell<HashMap<TransactionId, (TransactionState, u64)>>,
}

impl<W: DurableWrite> SealWal<W> {
    #[cfg(test)]
    pub(crate) fn new(mut writer: W) -> Result<Self, AppendError> {
        let committed_len = writer.prepare_append().map_err(AppendError::Io)?;
        if committed_len != 0 {
            return Err(AppendError::InvalidState(
                "new WAL writer is not empty; use resume with validated replay",
            ));
        }
        Ok(Self::from_validated(writer, 0, MAX_WAL_LEN))
    }

    fn from_validated(writer: W, committed_len: u64, max_wal_len: u64) -> Self {
        Self {
            writer,
            poisoned: false,
            deferring: false,
            synced_len: committed_len,
            states: HashMap::new(),
            staging_schema_versions: HashMap::new(),
            ledgers: HashMap::new(),
            staging: HashMap::new(),
            manifests: HashMap::new(),
            sidecars: HashMap::new(),
            rename_outcomes: HashMap::new(),
            undo_rename_outcomes: HashMap::new(),
            purge_progress: HashMap::new(),
            transaction_order: Vec::new(),
            committed_len,
            max_wal_len,
            allowances: std::cell::RefCell::default(),
        }
    }

    #[cfg(test)]
    fn new_with_limit(mut writer: W, max_wal_len: u64) -> Result<Self, AppendError> {
        if writer.prepare_append().map_err(AppendError::Io)? != 0 {
            return Err(AppendError::InvalidState("test WAL writer is not empty"));
        }
        Ok(Self::from_validated(writer, 0, max_wal_len))
    }

    /// Sets blocks aside past EOF, while there is room, for the frames a purge
    /// has to write before it has freed anything. Those land in the last block
    /// the WAL already has, and without this one purge in ten on a 4 KiB block
    /// finds them crossing into a block a full quota will not give it.
    ///
    /// This is a best effort, not a promise: an account full since before its
    /// last session has none, truncating a torn tail or compacting into a new file
    /// loses them until the next call, and other frames can use them first.
    pub(crate) fn reserve_tail(&self) {
        self.writer
            .reserve_blocks(self.committed_len, WAL_TAIL_RESERVE);
    }

    fn append_synced(&mut self, record: &SealRecord) -> Result<(), AppendError> {
        self.append_synced_at(record).map(|_| ())
    }

    /// Appends like [`Self::append_synced`] and says where the frame landed.
    ///
    /// Only the permission intent asks: it is the one record a later decision
    /// reads back, so its extent is what the ledger indexes instead of keeping
    /// the record itself. The extent is known exactly here and nowhere else --
    /// the frame starts at the length this append is committing from.
    fn append_synced_at(&mut self, record: &SealRecord) -> Result<FrameExtent, AppendError> {
        self.append_at(record, true)
    }

    /// Writes `record` and leaves it for the next sync to carry. Only
    /// [`Self::with_deferred_applied`] makes this reachable.
    fn append_deferred(&mut self, record: &SealRecord) -> Result<(), AppendError> {
        self.append_at(record, false).map(|_| ())
    }

    fn append_at(&mut self, record: &SealRecord, sync: bool) -> Result<FrameExtent, AppendError> {
        if self.poisoned {
            return Err(AppendError::Poisoned);
        }
        let frame = encode_frame(record)?;
        let next_len =
            self.committed_len
                .checked_add(frame.len() as u64)
                .ok_or(AppendError::TotalSize {
                    limit: self.max_wal_len,
                })?;
        if next_len > self.max_wal_len {
            return Err(AppendError::TotalSize {
                limit: self.max_wal_len,
            });
        }
        // `max_wal_len` is at most `MAX_WAL_LEN` and a frame at most
        // `HEADER_LEN + MAX_PAYLOAD_LEN`, which is exactly what a `FrameExtent`
        // admits, so the extent is built before the write rather than being
        // reported as uncertain after it.
        let extent = usize::try_from(self.committed_len)
            .ok()
            .and_then(|start| FrameExtent::new(start, frame.len()))
            .ok_or(AppendError::TotalSize {
                limit: self.max_wal_len,
            })?;
        let result = self.writer.write_all(&frame).and_then(|()| {
            if sync {
                self.writer.sync_record()
            } else {
                Ok(())
            }
        });
        if let Err(error) = result {
            self.poisoned = true;
            return Err(AppendError::Io(error));
        }
        self.committed_len = next_len;
        // A sync carries every byte written before it, not only this frame's.
        if sync {
            self.synced_len = next_len;
        }
        Ok(extent)
    }

    /// Syncs what [`Self::append_deferred`] left unsynced, if anything.
    pub(crate) fn settle(&mut self) -> Result<(), AppendError> {
        if self.synced_len == self.committed_len {
            return Ok(());
        }
        if self.poisoned {
            return Err(AppendError::Poisoned);
        }
        if let Err(error) = self.writer.sync_record() {
            self.poisoned = true;
            return Err(AppendError::Io(error));
        }
        self.synced_len = self.committed_len;
        Ok(())
    }

    /// What a power loss now would leave of the WAL.
    #[cfg(test)]
    pub(crate) fn synced_len(&self) -> u64 {
        self.synced_len
    }

    /// Runs `body` with the `PermissionApplied` frame of each mutation made
    /// through [`Self::apply_deferred_mutation`] left for the next sync to
    /// carry, then syncs what is left before returning `body`'s result with
    /// that sync's.
    ///
    /// A mode change is applied only once its intent is synced, and that sync
    /// carries the applied frame of the mutation before it. So a power loss
    /// leaves a WAL that ends at an intent whose mode changed with no frame
    /// saying so, which is the state a crash between `fchmod` and the applied
    /// frame's own sync used to leave and which recovery settles by reading
    /// the mode, or that ends past it. Nothing may change on disk inside
    /// `body` but these mutations and the frames before them, and nothing
    /// changes outside it until the settle, so no other step can come to
    /// depend on an applied frame that a power loss took back. A process that
    /// dies loses nothing, since the bytes are already in the file and the
    /// next lease syncs them before its replay reads them.
    ///
    /// What is wider is the tail a power loss can tear. The applied frame and
    /// the next intent are written before one sync, so a filesystem that keeps
    /// the later bytes and not the earlier ones leaves a frame that is fully
    /// present but invalid inside the WAL, which replay refuses rather than
    /// repairs, as it refuses a lone frame torn the same way.
    pub(crate) fn with_deferred_applied<T>(
        &mut self,
        body: impl FnOnce(&mut Self) -> T,
    ) -> (T, Result<(), AppendError>) {
        let outer = std::mem::replace(&mut self.deferring, true);
        let result = body(self);
        self.deferring = outer;
        let settled = if outer { Ok(()) } else { self.settle() };
        (result, settled)
    }

    pub fn into_inner(self) -> W {
        self.writer
    }

    /// Hydrates append-side validation from a fail-closed replay. The caller
    /// must supply a writer positioned for append to the same validated WAL.
    fn resume(mut writer: W, replay: Replay) -> Result<Self, AppendError> {
        let actual_len = writer.prepare_append().map_err(AppendError::Io)?;
        if actual_len != replay.committed_len || actual_len > MAX_WAL_LEN {
            return Err(AppendError::InvalidState(
                "writer length does not match validated replay",
            ));
        }
        let Replay {
            transactions,
            transaction_order,
            mut ledgers,
            ..
        } = replay;
        let mut wal = Self::from_validated(writer, actual_len, resumed_wal_limit());
        for transaction_id in &transaction_order {
            let transaction = transactions
                .get(transaction_id)
                .ok_or(AppendError::InvalidState(
                    "replay transaction order is inconsistent",
                ))?;
            wal.transaction_order.push(transaction.id);
            wal.states.insert(transaction.id, transaction.state);
            if let Some(version) = transaction.staging_schema_version {
                wal.staging_schema_versions.insert(transaction.id, version);
            }
            if let Some(metadata) = &transaction.staging {
                wal.staging.insert(transaction.id, metadata.clone());
            }
            if let Some(manifest) = transaction.tree_manifest {
                wal.manifests.insert(transaction.id, manifest);
            }
            if let Some(commitment) = transaction.tree_sidecar {
                wal.sidecars.insert(transaction.id, commitment);
            }
            if let Some(outcome) = transaction.rename_outcome {
                wal.rename_outcomes.insert(transaction.id, outcome);
            }
            if let Some(outcome) = transaction.undo_rename_outcome {
                wal.undo_rename_outcomes.insert(transaction.id, outcome);
            }
            if transaction.purge_removed_entries != 0 {
                wal.purge_progress.insert(
                    transaction.id,
                    (
                        transaction.purge_removed_entries,
                        transaction.purge_last_path.clone().unwrap_or_default(),
                    ),
                );
            }
            // Moved, not rebuilt. Replay fed this ledger through the same two
            // entry points the append path uses, so a resumed WAL's derived
            // counts already come from one implementation. Re-deriving the
            // ledger from its own records would run that implementation twice
            // and hold a second copy of every record while it did.
            wal.ledgers.insert(
                transaction.id,
                ledgers.remove(&transaction.id).unwrap_or_default(),
            );
        }
        Ok(wal)
    }

    pub fn begin(&mut self, transaction: TransactionId) -> Result<(), AppendError> {
        if self.states.contains_key(&transaction) {
            return Err(AppendError::InvalidState("transaction already exists"));
        }
        self.append_synced(&SealRecord::State {
            transaction,
            state: TransactionState::Prepared,
        })?;
        self.states.insert(transaction, TransactionState::Prepared);
        self.transaction_order.push(transaction);
        Ok(())
    }

    /// Atomically begins a staging transaction with its immutable namespace and
    /// strong source-identity binding in the first durable frame.
    pub(crate) fn begin_staging(
        &mut self,
        transaction: TransactionId,
        metadata: StagingTransactionMetadata,
    ) -> Result<(), AppendError> {
        if self.states.contains_key(&transaction) {
            return Err(AppendError::InvalidState("transaction already exists"));
        }
        if !metadata.invariants_hold() {
            return Err(AppendError::InvalidState(
                "staging metadata invariants are invalid",
            ));
        }
        if metadata.production_association().is_some() && metadata.recovery_anchor().is_none() {
            return Err(AppendError::InvalidState(
                "v11+ production staging metadata requires a recovery anchor",
            ));
        }
        self.append_synced(&SealRecord::StagingBegin {
            transaction,
            metadata: metadata.clone(),
        })?;
        self.states.insert(transaction, TransactionState::Prepared);
        self.transaction_order.push(transaction);
        self.staging.insert(transaction, metadata);
        self.staging_schema_versions.insert(transaction, VERSION);
        Ok(())
    }

    pub(crate) fn staging_metadata(
        &self,
        transaction: TransactionId,
    ) -> Option<&StagingTransactionMetadata> {
        self.staging.get(&transaction)
    }

    pub(crate) fn transaction_state(&self, transaction: TransactionId) -> Option<TransactionState> {
        self.states.get(&transaction).copied()
    }

    pub(crate) fn tree_sidecar_commitment(
        &self,
        transaction: TransactionId,
    ) -> Option<TreeSidecarCommitment> {
        self.sidecars.get(&transaction).copied()
    }

    /// Whether this transaction was staged by a writer that publishes a tree
    /// sidecar, which v12 began. A v11 staging carries its v3 manifest alone,
    /// so a sidecar it lacks was never written rather than lost.
    fn binds_sidecar(&self, transaction: TransactionId) -> bool {
        self.staging_schema_versions
            .get(&transaction)
            .is_some_and(|version| *version >= SIDECAR_VERSION)
    }

    /// Whether recovery verifies this transaction's tree against its
    /// published sidecar. A v11 staging sealed its v3 manifest before sidecars
    /// existed, so it is verified by the resident walk, as it was when it was
    /// sealed.
    pub(crate) fn streams_v3(&self, transaction: TransactionId, schema_version: u16) -> bool {
        schema_version == CONTENT_PROOF_MANIFEST_VERSION && self.binds_sidecar(transaction)
    }

    /// Exact in-memory projection of the transaction held by this leased WAL.
    /// Recovery must derive work from this snapshot rather than caller-provided
    /// permission subsets or durable-path guesses.
    pub(crate) fn recovery_snapshots(&self) -> Vec<ReplayedTransaction> {
        self.transaction_order
            .iter()
            .copied()
            .filter_map(|transaction| self.recovery_snapshot(transaction))
            .collect()
    }

    pub(crate) fn recovery_snapshot(
        &self,
        transaction: TransactionId,
    ) -> Option<ReplayedTransaction> {
        let state = self.states.get(&transaction).copied()?;
        let ledger = self.ledgers.get(&transaction);
        Some(ReplayedTransaction {
            id: transaction,
            state,
            staging_schema_version: self.staging_schema_versions.get(&transaction).copied(),
            permission_workload: ledger.map(PermissionLedger::workload).unwrap_or_default(),
            staging: self.staging.get(&transaction).cloned(),
            tree_manifest: self.manifests.get(&transaction).copied(),
            tree_sidecar: self.sidecars.get(&transaction).copied(),
            rename_outcome: self.rename_outcomes.get(&transaction).copied(),
            undo_rename_outcome: self.undo_rename_outcomes.get(&transaction).copied(),
            purge_removed_entries: self.purge_progress.get(&transaction).map_or(0, |v| v.0),
            purge_last_path: self.purge_progress.get(&transaction).map(|v| v.1.clone()),
        })
    }

    /// Reads one indexed permission intent back out of the WAL.
    ///
    /// The read is positioned and takes `&self`, so it neither moves the append
    /// position nor needs the WAL mutably: asking for a record is a question
    /// about bytes that are already durable.
    fn read_permission_record(
        &self,
        transaction: TransactionId,
        mutation_id: u64,
        entry: &permission_ledger::PermissionEntry,
    ) -> Result<DurablePermission, PermissionReadError> {
        let extent = entry
            .frame
            .ok_or(PermissionReadError::Unframed { mutation_id })?;
        #[cfg(test)]
        PERMISSION_RECORD_READS.with(|reads| reads.set(reads.get() + 1));
        let mut frame = vec![0; extent.len()];
        self.writer
            .read_committed(extent.start(), &mut frame)
            .map_err(|source| PermissionReadError::Io {
                mutation_id,
                source,
            })?;
        decode_indexed_intent(&frame, transaction, mutation_id, entry)
    }

    /// This transaction's durable permission intents, by mutation id.
    ///
    /// Separate from [`Self::recovery_snapshot`] because most recovery
    /// decisions never reach a record: a committed trash entry is preserved on
    /// its state alone, and a snapshot that carried the records charged every
    /// such decision for a copy of them.
    ///
    /// Each record is decoded from the frame it was written as. The ledger
    /// holds no copy to fall back on, which is the point: a transaction's
    /// records cost what their frames cost and nothing resident.
    ///
    /// A record that cannot be read back is an error rather than an omission:
    /// a caller handed a short list would read it as a transaction holding
    /// fewer permissions than it does.
    ///
    /// This list is what a transaction's records cost to act on, and the WAL
    /// bounds it rather than a count. Each record is an intent frame, and
    /// replay refuses a WAL longer than [`MAX_WAL_LEN`]. A record holds
    /// `size_of::<DurablePermission>()` bytes, 128, besides its path and
    /// filesystem id; its frame carries 80 besides the same two. So the list
    /// is at most 1.6 times the WAL bytes its intents take, and never above
    /// 1.6 × 64 MiB. It is allocated once, at the ledger's length: collected
    /// through a `Result`, it doubled as it grew and could hold twice that.
    pub(crate) fn permission_records(
        &self,
        transaction: TransactionId,
    ) -> Result<Vec<DurablePermission>, PermissionReadError> {
        let Some(ledger) = self.ledgers.get(&transaction) else {
            return Ok(Vec::new());
        };
        let mut records = Vec::with_capacity(ledger.permissions.len());
        for (mutation_id, entry) in ledger.entries() {
            records.push(self.read_permission_record(transaction, mutation_id, entry)?);
        }
        Ok(records)
    }

    /// This transaction's applied tree seals, indexed by the path each one names.
    ///
    /// A projection of the already-resident leased-WAL state, not new authority.
    /// It replaces a per-directory scan of every permission: the pass that
    /// consumes it asks once per directory, so the scan was quadratic in the
    /// number of sealed directories. Duplicate or mismatched evidence still
    /// fails closed, in the query rather than the build.
    pub(crate) fn applied_tree_seal_modes(
        &self,
        transaction: TransactionId,
    ) -> Result<AppliedTreeSealModes, PermissionReadError> {
        Ok(AppliedTreeSealModes::from_permissions(
            self.permission_records(transaction)?.iter(),
        ))
    }

    /// Allocates the next transaction-local mutation id for startup recovery.
    /// IDs are never reused across original seals, failed intents, or inverses.
    #[allow(dead_code)] // consumed by the startup recovery execution seam
    pub(crate) fn next_recovery_mutation_id(&self, transaction: TransactionId) -> Option<u64> {
        self.ledgers
            .get(&transaction)
            .and_then(|ledger| ledger.highest_mutation_id)
            .map_or(Some(0), |id| id.checked_add(1))
    }

    #[cfg(test)]
    pub(crate) fn poison_for_test(&mut self) {
        self.poisoned = true;
    }

    pub(crate) fn can_begin_staging_transaction(&self) -> bool {
        !self.poisoned
            && self.states.iter().all(|(transaction, state)| {
                matches!(
                    state,
                    TransactionState::VerifiedCommitted
                        | TransactionState::Purgeable
                        | TransactionState::Purged
                        | TransactionState::Restored
                        | TransactionState::UndoConflict
                        | TransactionState::RolledBack
                ) || (*state == TransactionState::Quarantined
                    && self
                        .ledgers
                        .get(transaction)
                        .is_none_or(|ledger| !ledger.retains_active_seals()))
            })
    }

    /// Authority-neutral transition. Staging transactions are deliberately
    /// excluded and can be advanced only by the crate-private high-level engine.
    pub fn transition(
        &mut self,
        transaction: TransactionId,
        next: TransactionState,
    ) -> Result<(), AppendError> {
        if self.staging.contains_key(&transaction) {
            return Err(AppendError::InvalidState(
                "staging transitions require the high-level engine",
            ));
        }
        self.transition_inner(transaction, next)
    }

    fn transition_staging(
        &mut self,
        transaction: TransactionId,
        next: TransactionState,
    ) -> Result<(), AppendError> {
        if !self.staging.contains_key(&transaction) {
            return Err(AppendError::InvalidState("transaction is not staged"));
        }
        self.transition_inner(transaction, next)
    }

    /// Restricted staging transitions. Verification, source-parent commit,
    /// verified commit, and purge states require separate unforgeable evidence.
    pub(crate) fn transition_staging_foundation(
        &mut self,
        transaction: TransactionId,
        next: TransactionState,
    ) -> Result<(), AppendError> {
        if !matches!(
            next,
            TransactionState::ParentSealIntent
                | TransactionState::ParentSealed
                | TransactionState::TreeSealIntent
                | TransactionState::TreeSealed
                | TransactionState::StagedUnverified
                | TransactionState::RestoreIntent
                | TransactionState::Restored
                | TransactionState::Quarantined
                | TransactionState::RecoveryRequired
        ) {
            return Err(AppendError::InvalidState(
                "staging state requires an unavailable authority proof",
            ));
        }
        self.transition_staging(transaction, next)
    }

    pub(crate) fn record_staged_sealed(
        &mut self,
        proof: ExactStagedVerification,
    ) -> Result<(), AppendError> {
        self.transition_staging(proof.transaction(), TransactionState::StagedSealed)
    }

    pub(crate) fn record_source_parent_restore_intent(
        &mut self,
        proof: ExactSourceParentRestoreIntent,
    ) -> Result<(), AppendError> {
        self.transition_staging(
            proof.transaction(),
            TransactionState::SourceParentRestoreIntent,
        )
    }

    pub(crate) fn record_source_parent_restored(
        &mut self,
        proof: ExactSourceParentRestored,
    ) -> Result<(), AppendError> {
        self.transition_staging(proof.transaction(), TransactionState::SourceParentRestored)
    }

    pub(crate) fn record_verified_committed(
        &mut self,
        proof: ExactVerifiedCommit,
    ) -> Result<(), AppendError> {
        self.transition_staging(proof.transaction(), TransactionState::VerifiedCommitted)?;
        // A staging can use a whole reservation, and the next session may be the
        // one that finds the account full.
        self.reserve_tail();
        Ok(())
    }

    pub(crate) fn record_purgeable(
        &mut self,
        proof: ExactPurgeVerification,
    ) -> Result<(), AppendError> {
        let transaction = proof.transaction();
        if self.transaction_state(transaction) != Some(TransactionState::VerifiedCommitted) {
            return Err(AppendError::InvalidState(
                "purge admission requires VerifiedCommitted",
            ));
        }
        let metadata = self
            .staging
            .get(&transaction)
            .ok_or(AppendError::InvalidState(
                "purge admission lacks staging metadata",
            ))?;
        if metadata.production_association().is_none() {
            return Err(AppendError::InvalidState(
                "purge admission requires a production association",
            ));
        }
        let manifest =
            self.manifests
                .get(&transaction)
                .copied()
                .ok_or(AppendError::InvalidState(
                    "purge admission lacks a durable manifest",
                ))?;
        if !manifest.has_content_proof() || manifest != proof.manifest() {
            return Err(AppendError::InvalidState(
                "purge admission proof differs from the committed content manifest",
            ));
        }
        let commitment = DurablePurgeCommitment::exact(metadata, manifest);
        self.append_synced(&SealRecord::PurgeAuthorized {
            transaction,
            commitment,
        })?;
        self.states.insert(transaction, TransactionState::Purgeable);
        Ok(())
    }

    pub(crate) fn record_purge_intent(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        if self.transaction_state(transaction) != Some(TransactionState::Purgeable) {
            return Err(AppendError::InvalidState("purge claim requires Purgeable"));
        }
        let metadata = self
            .staging
            .get(&transaction)
            .ok_or(AppendError::InvalidState(
                "purge claim lacks staging metadata",
            ))?;
        let manifest =
            self.manifests
                .get(&transaction)
                .copied()
                .ok_or(AppendError::InvalidState(
                    "purge claim lacks durable manifest",
                ))?;
        let commitment = DurablePurgeCommitment::exact(metadata, manifest);
        self.append_synced(&SealRecord::PurgeClaimed {
            transaction,
            commitment,
        })?;
        self.states
            .insert(transaction, TransactionState::PurgeIntent);
        Ok(())
    }

    /// Records that a purge removed its whole tree, once, after the root is gone
    /// and the retained trash parent is synced.
    ///
    /// The count is the manifest's entry count or nothing is written. Before v13
    /// a purge recorded one frame per entry it unlinked, but nothing read them:
    /// an interrupted purge is `RecoveryRequired` whatever its progress, and the
    /// outcome needed only the count. Those frames cost a sync per entry and,
    /// for a large tree, a share of the WAL that no other step of its life does.
    pub(crate) fn record_purge_removed(
        &mut self,
        transaction: TransactionId,
        removed_entries: u64,
    ) -> Result<(), AppendError> {
        if self.transaction_state(transaction) != Some(TransactionState::PurgeIntent) {
            return Err(AppendError::InvalidState(
                "purge progress requires PurgeIntent",
            ));
        }
        let expected = self
            .manifests
            .get(&transaction)
            .map(|m| m.entry_count)
            .ok_or(AppendError::InvalidState(
                "purge progress lacks durable manifest",
            ))?;
        if self.purge_progress.contains_key(&transaction) || removed_entries != expected {
            return Err(AppendError::InvalidState(
                "purge progress is recorded once, for the whole tree",
            ));
        }
        self.append_synced(&SealRecord::PurgeProgress {
            transaction,
            removed_entries,
            last_path: PathBuf::new(),
        })?;
        self.purge_progress
            .insert(transaction, (removed_entries, PathBuf::new()));
        Ok(())
    }

    pub(crate) fn record_purge_outcome(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        let expected = self
            .manifests
            .get(&transaction)
            .map(|m| m.entry_count)
            .ok_or(AppendError::InvalidState(
                "purge outcome lacks durable manifest",
            ))?;
        let removed = self.purge_progress.get(&transaction).map_or(0, |v| v.0);
        if removed != expected {
            return Err(AppendError::InvalidState(
                "purge outcome precedes complete durable progress",
            ));
        }
        self.transition_staging(transaction, TransactionState::PurgeOutcome)
    }

    pub(crate) fn record_purged(&mut self, transaction: TransactionId) -> Result<(), AppendError> {
        self.transition_staging(transaction, TransactionState::Purged)
    }

    pub(crate) fn record_verified_undo_intent(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        self.transition_staging(transaction, TransactionState::UndoIntent)
    }

    pub(crate) fn record_undo_modes_restored(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        self.transition_staging(transaction, TransactionState::UndoModesRestored)
    }

    pub(crate) fn record_undo_rename_intent(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        self.transition_staging(transaction, TransactionState::UndoRenameIntent)
    }

    pub(crate) fn record_undo_rename_outcome(
        &mut self,
        transaction: TransactionId,
        outcome: DurableUndoRenameOutcome,
    ) -> Result<(), AppendError> {
        if self.transaction_state(transaction) != Some(TransactionState::UndoRenameIntent)
            || self.undo_rename_outcomes.contains_key(&transaction)
        {
            return Err(AppendError::InvalidState(
                "undo rename outcome is duplicate or outside undo rename intent",
            ));
        }
        let expected = self
            .staging
            .get(&transaction)
            .ok_or(AppendError::InvalidState(
                "undo transaction lacks staging metadata",
            ))?
            .root_identity();
        let actual = match outcome {
            DurableUndoRenameOutcome::AppliedAndParentsSynced(identity)
            | DurableUndoRenameOutcome::ConfirmedCollisionAtStaged(identity) => identity,
        };
        if actual != expected {
            return Err(AppendError::InvalidState(
                "undo rename outcome identity differs from the bound root",
            ));
        }
        self.append_synced(&SealRecord::UndoRenameOutcome {
            transaction,
            outcome,
        })?;
        self.undo_rename_outcomes.insert(transaction, outcome);
        Ok(())
    }

    pub(crate) fn record_undo_terminal(
        &mut self,
        transaction: TransactionId,
        state: TransactionState,
    ) -> Result<(), AppendError> {
        if !matches!(
            state,
            TransactionState::Restored | TransactionState::UndoConflict
        ) {
            return Err(AppendError::InvalidState("invalid verified undo terminal"));
        }
        self.transition_staging(transaction, state)
    }

    #[cfg(test)]
    pub(crate) fn transition_staging_for_test(
        &mut self,
        transaction: TransactionId,
        next: TransactionState,
    ) -> Result<(), AppendError> {
        self.transition_staging(transaction, next)
    }

    /// Fail-closed transition shared by authority-neutral and staging executors.
    pub(crate) fn transition_recovery_required(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        self.transition_inner(transaction, TransactionState::RecoveryRequired)
    }

    fn transition_inner(
        &mut self,
        transaction: TransactionId,
        next: TransactionState,
    ) -> Result<(), AppendError> {
        let Some(current) = self.states.get(&transaction).copied() else {
            return Err(AppendError::InvalidState("transaction has not begun"));
        };
        if next == TransactionState::RenameIntent {
            return Err(AppendError::InvalidState(
                "rename intent requires its explicit durable record",
            ));
        }
        if next == TransactionState::Purgeable {
            return Err(AppendError::InvalidState(
                "purgeable requires its explicit proof-gated durable record",
            ));
        }
        let ledger = self.ledgers.get(&transaction);
        let coverage = ledger.map_or_else(SealCoverage::default, |ledger| ledger.coverage);
        if next != TransactionState::RecoveryRequired
            && ledger.is_some_and(PermissionLedger::has_unresolved)
        {
            return Err(AppendError::InvalidState(
                "transaction has an unresolved permission intent",
            ));
        }
        if !phase_completion_is_recorded(ledger, current, next) {
            return Err(AppendError::InvalidState(
                "seal phase contains a permission intent not durably applied",
            ));
        }
        if current == TransactionState::ParentSealIntent
            && next == TransactionState::ParentSealed
            && !staging_parent_strategy_is_recorded(self.staging.get(&transaction), ledger)
        {
            return Err(AppendError::InvalidState(
                "source-parent strategy lacks its required durable proof",
            ));
        }
        if next == TransactionState::SourceParentRestored
            && !coverage.every_applied_parent_seal_is_restored()
        {
            return Err(AppendError::InvalidState(
                "source-parent restoration requires applied inverses",
            ));
        }
        if matches!(
            next,
            TransactionState::Restored | TransactionState::RolledBack
        ) && !coverage.every_applied_seal_is_reversed()
        {
            return Err(AppendError::InvalidState(
                "terminal restore requires an applied inverse for every applied seal",
            ));
        }
        // The tree-specific count, which is what the scan here asked for.
        // Reaching undo means passing SourceParentRestored, which already
        // required every applied parent seal restored, and the restore,
        // rollback and quarantine phases that could reverse a tree seal
        // without undoing it have no edge to VerifiedCommitted -- so the
        // whole-transaction count cannot differ here. The specific one is
        // still the one asked, because that is the claim being made.
        if next == TransactionState::UndoModesRestored
            && !coverage.every_applied_tree_seal_is_undone()
        {
            return Err(AppendError::InvalidState(
                "verified undo requires every committed tree seal inverse",
            ));
        }
        if current == TransactionState::UndoRenameIntent {
            match (self.undo_rename_outcomes.get(&transaction), next) {
                (
                    Some(DurableUndoRenameOutcome::AppliedAndParentsSynced(_)),
                    TransactionState::Restored,
                )
                | (
                    Some(DurableUndoRenameOutcome::ConfirmedCollisionAtStaged(_)),
                    TransactionState::UndoConflict,
                )
                | (_, TransactionState::RecoveryRequired) => {}
                _ => {
                    return Err(AppendError::InvalidState(
                        "undo terminal lacks a matching durable rename outcome",
                    ));
                }
            }
        }
        if current == TransactionState::TreeSealIntent
            && next == TransactionState::TreeSealed
            && (!self.manifests.contains_key(&transaction)
                || (self.binds_sidecar(transaction) && !self.sidecars.contains_key(&transaction)))
        {
            return Err(AppendError::InvalidState(
                "tree seal completion requires a durable manifest and v12 sidecar binding",
            ));
        }
        if current == TransactionState::RenameIntent {
            match (self.rename_outcomes.get(&transaction), next) {
                (
                    Some(DurableRenameOutcome::AppliedAndParentsSynced(_)),
                    TransactionState::StagedUnverified,
                )
                | (
                    Some(DurableRenameOutcome::ConfirmedNotAppliedAtSource(_)),
                    TransactionState::RestoreIntent,
                )
                | (_, TransactionState::RecoveryRequired) => {}
                _ => {
                    return Err(AppendError::InvalidState(
                        "rename transition lacks a matching durable outcome",
                    ));
                }
            }
        }
        if !valid_transition(current, next) {
            return Err(AppendError::InvalidState("invalid transaction transition"));
        }
        self.append_synced(&SealRecord::State {
            transaction,
            state: next,
        })?;
        self.states.insert(transaction, next);
        Ok(())
    }

    /// Test-only state-machine seam. Production completion requires the opaque
    /// commitment returned by the durable sidecar publisher.
    #[cfg(test)]
    pub(crate) fn complete_tree_manifest(
        &mut self,
        transaction: TransactionId,
        manifest: DurableTreeManifest,
    ) -> Result<(), AppendError> {
        self.complete_tree_manifest_with_sidecar(
            transaction,
            manifest,
            TreeSidecarCommitment {
                transaction,
                segment_count: 1,
                record_count: manifest.entry_count,
                payload_bytes: 0,
                file_bytes: 136,
                root_sha256: [0; 32],
            },
        )
    }

    /// Atomically binds the exact completed tree manifest and the opaque
    /// commitment minted only after exact sidecar publication and directory
    /// durability. The commitment's fields are not constructible by callers in
    /// staging code.
    pub(crate) fn complete_tree_manifest_with_sidecar(
        &mut self,
        transaction: TransactionId,
        manifest: DurableTreeManifest,
        commitment: TreeSidecarCommitment,
    ) -> Result<(), AppendError> {
        if self.states.get(&transaction).copied() != Some(TransactionState::TreeSealIntent) {
            return Err(AppendError::InvalidState(
                "tree manifest is outside tree seal intent",
            ));
        }
        if !self.binds_sidecar(transaction) || !self.staging.contains_key(&transaction) {
            return Err(AppendError::InvalidState(
                "v12 sidecar completion requires v12 staging metadata",
            ));
        }
        if manifest.schema_version != CONTENT_PROOF_MANIFEST_VERSION {
            return Err(AppendError::InvalidState(
                "v12 tree manifest lacks the current content-proof schema",
            ));
        }
        if commitment.transaction != transaction {
            return Err(AppendError::InvalidState(
                "sidecar commitment belongs to a different transaction",
            ));
        }
        if commitment.record_count != manifest.entry_count {
            return Err(AppendError::InvalidState(
                "sidecar record count differs from the tree manifest",
            ));
        }
        validate_tree_sidecar_commitment(commitment).map_err(AppendError::InvalidState)?;
        let ledger = self.ledgers.get(&transaction);
        if self.manifests.contains_key(&transaction)
            || self.sidecars.contains_key(&transaction)
            || ledger.is_some_and(PermissionLedger::has_unresolved)
            || ledger
                .is_some_and(|ledger| !ledger.phase(TransactionState::TreeSealIntent).is_complete())
        {
            return Err(AppendError::InvalidState(
                "tree completion is duplicate or permission work is unresolved",
            ));
        }
        self.append_synced(&SealRecord::TreeManifestSidecarComplete {
            transaction,
            manifest,
            commitment,
        })?;
        self.manifests.insert(transaction, manifest);
        self.sidecars.insert(transaction, commitment);
        Ok(())
    }

    /// Atomically transitions TreeSealed to RenameIntent using an explicit WAL
    /// record. Actual namespace authority remains outside this module.
    #[allow(dead_code)] // consumed by the held-tree coordinator seam
    pub(crate) fn record_rename_intent(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        if self.states.get(&transaction).copied() != Some(TransactionState::TreeSealed)
            || !self.staging.contains_key(&transaction)
            || !self.manifests.contains_key(&transaction)
            || (self.binds_sidecar(transaction) && !self.sidecars.contains_key(&transaction))
        {
            return Err(AppendError::InvalidState(
                "rename intent requires staging metadata and a complete v12 sidecar-bound tree",
            ));
        }
        self.append_synced(&SealRecord::RenameIntent { transaction })?;
        self.states
            .insert(transaction, TransactionState::RenameIntent);
        Ok(())
    }

    pub(crate) fn record_applied_synced_rename(
        &mut self,
        transaction: TransactionId,
        proof: ParentsSyncedAppliedRename,
    ) -> Result<(), AppendError> {
        self.record_rename_outcome(
            transaction,
            DurableRenameOutcome::AppliedAndParentsSynced(proof.identity()),
        )
    }

    pub(crate) fn record_confirmed_not_applied_rename(
        &mut self,
        transaction: TransactionId,
        proof: FreshlyConfirmedSourceResident,
    ) -> Result<(), AppendError> {
        self.record_rename_outcome(
            transaction,
            DurableRenameOutcome::ConfirmedNotAppliedAtSource(proof.identity()),
        )
    }

    /// Private codec/state validation behind the two proof-consuming writers.
    fn record_rename_outcome(
        &mut self,
        transaction: TransactionId,
        outcome: DurableRenameOutcome,
    ) -> Result<(), AppendError> {
        if self.states.get(&transaction).copied() != Some(TransactionState::RenameIntent)
            || self.rename_outcomes.contains_key(&transaction)
        {
            return Err(AppendError::InvalidState(
                "rename outcome is outside a unique rename intent",
            ));
        }
        let identity = self
            .staging
            .get(&transaction)
            .ok_or(AppendError::InvalidState("transaction is not staged"))?
            .root_identity;
        let outcome_identity = match outcome {
            DurableRenameOutcome::AppliedAndParentsSynced(identity)
            | DurableRenameOutcome::ConfirmedNotAppliedAtSource(identity) => identity,
        };
        if outcome_identity != identity {
            return Err(AppendError::InvalidState(
                "rename outcome does not bind the staged root identity",
            ));
        }
        self.append_synced(&SealRecord::RenameOutcome {
            transaction,
            outcome,
        })?;
        self.rename_outcomes.insert(transaction, outcome);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn record_applied_rename_for_test(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(), AppendError> {
        let identity = self
            .staging
            .get(&transaction)
            .ok_or(AppendError::InvalidState("transaction is not staged"))?
            .root_identity;
        self.record_rename_outcome(
            transaction,
            DurableRenameOutcome::AppliedAndParentsSynced(identity),
        )
    }

    /// Durably records intent before invoking `mutate`, then durably records
    /// applied only after the mutation reports success.
    pub fn apply_permission_mutation<F>(
        &mut self,
        intent: PermissionIntent,
        mutate: F,
    ) -> Result<(), MutationAppendError>
    where
        F: FnOnce() -> io::Result<()>,
    {
        if self.staging.contains_key(&intent.transaction) {
            return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                "staging permission mutation requires the high-level engine",
            )));
        }
        self.apply_permission_mutation_inner(intent, mutate, false)
    }

    #[allow(dead_code)] // crate-private held-tree execution seam
    pub(crate) fn apply_staging_permission_mutation<F>(
        &mut self,
        intent: PermissionIntent,
        mutate: F,
    ) -> Result<(), MutationAppendError>
    where
        F: FnOnce() -> io::Result<()>,
    {
        if !self.staging.contains_key(&intent.transaction) {
            return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                "transaction is not staged",
            )));
        }
        self.apply_permission_mutation_inner(intent, mutate, false)
    }

    /// [`Self::apply_staging_permission_mutation`], whose `PermissionApplied`
    /// frame waits for the next sync inside [`Self::with_deferred_applied`].
    /// Outside one it is synced as usual.
    pub(crate) fn apply_deferred_mutation<F>(
        &mut self,
        intent: PermissionIntent,
        mutate: F,
    ) -> Result<(), MutationAppendError>
    where
        F: FnOnce() -> io::Result<()>,
    {
        if !self.staging.contains_key(&intent.transaction) {
            return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                "transaction is not staged",
            )));
        }
        self.apply_permission_mutation_inner(intent, mutate, true)
    }

    fn apply_permission_mutation_inner<F>(
        &mut self,
        intent: PermissionIntent,
        mutate: F,
        defer_applied: bool,
    ) -> Result<(), MutationAppendError>
    where
        F: FnOnce() -> io::Result<()>,
    {
        let transaction = intent.transaction;
        let mutation_id = intent.mutation_id;
        let phase = self.states.get(&transaction).copied();
        if !matches!(
            phase,
            Some(
                TransactionState::ParentSealIntent
                    | TransactionState::TreeSealIntent
                    | TransactionState::RestoreIntent
                    | TransactionState::SourceParentRestoreIntent
                    | TransactionState::RollbackIntent
                    | TransactionState::UndoIntent
                    | TransactionState::Quarantined
            )
        ) {
            return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                "permission mutation is outside an intent phase",
            )));
        }
        if phase == Some(TransactionState::TreeSealIntent)
            && self.manifests.contains_key(&transaction)
        {
            return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                "tree permission membership is frozen by the manifest",
            )));
        }
        if let Some(metadata) = self.staging.get(&transaction) {
            if intent.evidence.filesystem_id() != Some(metadata.filesystem_id())
                || intent.evidence.generation_or_btime().is_none()
            {
                return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                    "staging permission evidence lacks the bound filesystem or strong incarnation",
                )));
            }
            if phase == Some(TransactionState::ParentSealIntent)
                && (!matches!(
                    metadata.source_parent_strategy,
                    DurableSourceParentStrategy::PermissionSeal
                ) || !evidence_is_exact_source_parent(&intent.evidence, metadata))
            {
                return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                    "parent seal evidence is not the exact metadata-bound source parent",
                )));
            }
        }
        if intent.expected_mode != intent.evidence.expected_mode()
            || intent.pre_mode & !0o7777 != 0
            || intent.expected_mode & !0o7777 != 0
        {
            return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                "permission modes are invalid or inconsistent with recovery evidence",
            )));
        }
        let reverse = intent.reverses_mutation_id;
        match (phase.unwrap(), reverse) {
            (TransactionState::ParentSealIntent | TransactionState::TreeSealIntent, None) => {}
            (
                TransactionState::RestoreIntent
                | TransactionState::SourceParentRestoreIntent
                | TransactionState::RollbackIntent
                | TransactionState::UndoIntent
                | TransactionState::Quarantined,
                Some(original_id),
            ) => {
                let Some(entry) = self
                    .ledgers
                    .get(&transaction)
                    .and_then(|ledger| ledger.entry(original_id))
                    .copied()
                else {
                    return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                        "permission inverse references no durable mutation",
                    )));
                };
                // The seal this intent claims to reverse is read back out of
                // its own frame. Nothing resident holds its evidence or its
                // modes, so the comparison below is against what was written,
                // not against a copy that was kept to make it cheap.
                let original = self.read_permission_record(transaction, original_id, &entry)?;
                if original.application != ApplicationStatus::Applied
                    || !matches!(
                        original.phase,
                        TransactionState::ParentSealIntent | TransactionState::TreeSealIntent
                    )
                    || (phase == Some(TransactionState::SourceParentRestoreIntent)
                        && original.phase != TransactionState::ParentSealIntent)
                    || (phase == Some(TransactionState::UndoIntent)
                        && original.phase != TransactionState::TreeSealIntent)
                    || !same_recovery_object(&original.evidence, &intent.evidence)
                    || (original.phase == TransactionState::ParentSealIntent
                        && self.staging.get(&transaction).is_some_and(|metadata| {
                            !evidence_is_exact_source_parent(&intent.evidence, metadata)
                        }))
                    || intent.pre_mode != original.expected_mode
                    || intent.expected_mode != original.pre_mode
                    || self
                        .ledgers
                        .get(&transaction)
                        .is_some_and(|ledger| ledger.active_inverses.contains_key(&original_id))
                {
                    return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                        "permission inverse does not match its applied seal mutation",
                    )));
                }
            }
            _ => {
                return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                    "seal and inverse permission intents are inconsistent with their phase",
                )));
            }
        }
        if self
            .ledgers
            .get(&transaction)
            .is_some_and(|ledger| ledger.entry(mutation_id).is_some())
        {
            return Err(MutationAppendError::IntentWal(AppendError::InvalidState(
                "duplicate permission mutation id",
            )));
        }
        // The ledger takes the intent only once its frame is durable, so a
        // failed append leaves the mutation id unused instead of needing to be
        // taken back out of an index that already counted it.
        let frame = self
            .append_synced_at(&intent.clone().into_record())
            .map_err(MutationAppendError::IntentWal)?;
        self.ledgers.entry(transaction).or_default().record_intent(
            DurablePermission {
                mutation_id,
                phase: phase.unwrap(),
                evidence: intent.evidence,
                pre_mode: intent.pre_mode,
                expected_mode: intent.expected_mode,
                reverses_mutation_id: intent.reverses_mutation_id,
                application: ApplicationStatus::IntentDurableApplicationUnknown,
            },
            Some(frame),
        );
        mutate().map_err(MutationAppendError::Mutation)?;
        let applied = SealRecord::PermissionApplied {
            transaction,
            mutation_id,
        };
        if defer_applied && self.deferring {
            self.append_deferred(&applied)
        } else {
            self.append_synced(&applied)
        }
        .map_err(|source| MutationAppendError::AppliedWal {
            source,
            mutation_applied: true,
        })?;
        self.ledgers
            .entry(transaction)
            .or_default()
            .record_resolution(mutation_id, PermissionResolution::Applied);
        Ok(())
    }

    /// Resolves a durable intent only after caller-supplied, live-authorized
    /// recovery establishes whether the mutation is applied. This method does
    /// not perform chmod or infer identity from the recorded evidence.
    pub fn resolve_unresolved_permission<F>(
        &mut self,
        transaction: TransactionId,
        mutation_id: u64,
        resolve: F,
    ) -> Result<PermissionResolution, ResolveError>
    where
        F: FnOnce(&DurablePermission) -> io::Result<PermissionResolution>,
    {
        if self.staging.contains_key(&transaction) {
            return Err(ResolveError::WrongPhase);
        }
        self.resolve_unresolved_permission_inner(transaction, mutation_id, resolve)
    }

    #[allow(dead_code)] // crate-private authorized staging-recovery seam
    pub(crate) fn resolve_staging_permission<F>(
        &mut self,
        transaction: TransactionId,
        mutation_id: u64,
        resolve: F,
    ) -> Result<PermissionResolution, ResolveError>
    where
        F: FnOnce(&DurablePermission) -> io::Result<PermissionResolution>,
    {
        if !self.staging.contains_key(&transaction) {
            return Err(ResolveError::WrongPhase);
        }
        self.resolve_unresolved_permission_inner(transaction, mutation_id, resolve)
    }

    fn resolve_unresolved_permission_inner<F>(
        &mut self,
        transaction: TransactionId,
        mutation_id: u64,
        resolve: F,
    ) -> Result<PermissionResolution, ResolveError>
    where
        F: FnOnce(&DurablePermission) -> io::Result<PermissionResolution>,
    {
        let entry = self
            .ledgers
            .get(&transaction)
            .and_then(|ledger| ledger.entry(mutation_id))
            .copied()
            .filter(|entry| entry.application == ApplicationStatus::IntentDurableApplicationUnknown)
            .ok_or(ResolveError::NotUnresolved)?;
        if self.states.get(&transaction).copied() != Some(entry.phase) {
            return Err(ResolveError::WrongPhase);
        }
        // Both refusals above are answered from what the ledger keeps resident,
        // so a frame is read only once this intent is known to be the one being
        // resolved, and only because the resolver is handed the whole record.
        let permission = self.read_permission_record(transaction, mutation_id, &entry)?;
        let resolution = resolve(&permission).map_err(ResolveError::Recovery)?;
        let record = match resolution {
            PermissionResolution::Applied => SealRecord::PermissionApplied {
                transaction,
                mutation_id,
            },
            PermissionResolution::ConfirmedNotApplied => SealRecord::PermissionNotApplied {
                transaction,
                mutation_id,
            },
        };
        self.append_synced(&record).map_err(ResolveError::Wal)?;
        self.ledgers
            .entry(transaction)
            .or_default()
            .record_resolution(mutation_id, resolution);
        Ok(resolution)
    }
}

#[derive(Debug, Clone)]
pub struct PermissionIntent {
    pub transaction: TransactionId,
    pub mutation_id: u64,
    pub evidence: PersistentRecoveryEvidence,
    pub pre_mode: u32,
    pub expected_mode: u32,
    pub reverses_mutation_id: Option<u64>,
}

impl PermissionIntent {
    fn into_record(self) -> SealRecord {
        SealRecord::PermissionIntent {
            transaction: self.transaction,
            mutation_id: self.mutation_id,
            evidence: self.evidence,
            pre_mode: self.pre_mode,
            expected_mode: self.expected_mode,
            reverses_mutation_id: self.reverses_mutation_id,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MutationAppendError {
    #[error("permission intent was not durably recorded: {0}")]
    IntentWal(#[source] AppendError),
    #[error("permission mutation failed after durable intent: {0}")]
    Mutation(#[source] io::Error),
    #[error("mutation succeeded but its applied record was not durable: {source}")]
    AppliedWal {
        #[source]
        source: AppendError,
        mutation_applied: bool,
    },
    /// The seal an inverse claims to reverse could not be read back out of the
    /// WAL, so there is nothing to validate the inverse against. Refusing is
    /// the only answer: the alternative is admitting an inverse whose original
    /// was never confirmed to match it.
    #[error("the seal this permission inverse reverses could not be read back: {0}")]
    PermissionRecord(#[from] PermissionReadError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationStatus {
    Applied,
    ConfirmedNotApplied,
    IntentDurableApplicationUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionResolution {
    Applied,
    ConfirmedNotApplied,
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("permission intent is not unresolved")]
    NotUnresolved,
    #[error("permission intent cannot be resolved outside its recorded phase")]
    WrongPhase,
    #[error("authorized recovery probe or mutation failed: {0}")]
    Recovery(#[source] io::Error),
    #[error("permission resolution record was not durable: {0}")]
    Wal(#[source] AppendError),
    /// The intent being resolved could not be read back out of the WAL, so the
    /// authorized resolver has no record to decide on.
    #[error("the permission intent being resolved could not be read back: {0}")]
    PermissionRecord(#[from] PermissionReadError),
}

/// One applied tree seal, as the index holds it.
struct AppliedTreeSeal {
    device: u64,
    inode: u64,
    incarnation: Option<u64>,
    pre_mode: u32,
    expected_mode: u32,
}

/// The applied tree seals of one transaction, answering the same question the
/// per-directory scan answered, from one pass over the permissions.
pub(crate) struct AppliedTreeSealModes {
    by_path: HashMap<PathBuf, Vec<AppliedTreeSeal>>,
}

impl AppliedTreeSealModes {
    /// Built from the permissions themselves, so the index and the scan it
    /// replaced can be compared on the same input. Both are given one
    /// transaction's permissions: which transaction owns a permission is now
    /// settled by which ledger holds it.
    fn from_permissions<'a>(permissions: impl Iterator<Item = &'a DurablePermission>) -> Self {
        let mut by_path: HashMap<PathBuf, Vec<AppliedTreeSeal>> = HashMap::new();
        for permission in permissions {
            if permission.phase != TransactionState::TreeSealIntent
                || permission.application != ApplicationStatus::Applied
                || permission.reverses_mutation_id.is_some()
                || permission.evidence.expected_mode() != permission.expected_mode
            {
                continue;
            }
            by_path
                .entry(permission.evidence.relative_path().to_path_buf())
                .or_default()
                .push(AppliedTreeSeal {
                    device: permission.evidence.device(),
                    inode: permission.evidence.inode(),
                    incarnation: permission.evidence.generation_or_btime(),
                    pre_mode: permission.pre_mode,
                    expected_mode: permission.expected_mode,
                });
        }
        AppliedTreeSealModes { by_path }
    }

    /// The scan this index replaced, kept as the oracle its tests compare
    /// against. Five of its clauses fail closed and none of them was reachable
    /// from the suite, so equivalence is asserted directly rather than inferred
    /// from the tests that happened to pass.
    #[cfg(test)]
    fn mode_by_scan<'a>(
        permissions: impl Iterator<Item = &'a DurablePermission>,
        relative_path: &Path,
        device: u64,
        inode: u64,
        incarnation: u64,
        pre_mode: u32,
    ) -> Option<u32> {
        let mut matched = None;
        for permission in permissions {
            if permission.phase != TransactionState::TreeSealIntent
                || permission.application != ApplicationStatus::Applied
                || permission.reverses_mutation_id.is_some()
                || permission.evidence.relative_path() != relative_path
                || permission.evidence.device() != device
                || permission.evidence.inode() != inode
                || permission.evidence.generation_or_btime() != Some(incarnation)
                || permission.pre_mode != pre_mode
                || permission.evidence.expected_mode() != permission.expected_mode
            {
                continue;
            }
            if matched.replace(permission.expected_mode).is_some() {
                return None;
            }
        }
        matched
    }

    /// The exact executor-reported applied mode for one original tree seal.
    /// Zero matches and more than one both answer `None`, as the scan did.
    pub(crate) fn mode(
        &self,
        relative_path: &Path,
        device: u64,
        inode: u64,
        incarnation: u64,
        pre_mode: u32,
    ) -> Option<u32> {
        let mut matched = None;
        for seal in self.by_path.get(relative_path)?.iter().filter(|seal| {
            seal.device == device
                && seal.inode == inode
                && seal.incarnation == Some(incarnation)
                && seal.pre_mode == pre_mode
        }) {
            if matched.replace(seal.expected_mode).is_some() {
                return None;
            }
        }
        matched
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurablePermission {
    pub mutation_id: u64,
    pub phase: TransactionState,
    pub evidence: PersistentRecoveryEvidence,
    pub pre_mode: u32,
    pub expected_mode: u32,
    pub reverses_mutation_id: Option<u64>,
    pub application: ApplicationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedTransaction {
    pub id: TransactionId,
    pub state: TransactionState,
    /// Schema version of the transaction's atomic `StagingBegin` frame.
    /// Legacy-version state fixtures do not weaken v4 staging metadata.
    pub staging_schema_version: Option<u16>,
    /// What this transaction's permissions amount to, measured while the frames
    /// were admitted. Recovery validation reads this rather than the records,
    /// which is what makes its cost independent of how many a transaction
    /// holds. The records themselves live on the leased WAL, which the few
    /// decisions that need them ask. A resume is handed the ledger its replay
    /// built, so it never asks for the records that ledger was built from.
    pub permission_workload: PermissionWorkload,
    pub staging: Option<StagingTransactionMetadata>,
    pub tree_manifest: Option<DurableTreeManifest>,
    /// Exact authority-neutral sidecar commitment bound atomically with the manifest.
    pub tree_sidecar: Option<TreeSidecarCommitment>,
    pub rename_outcome: Option<DurableRenameOutcome>,
    pub undo_rename_outcome: Option<DurableUndoRenameOutcome>,
    /// Number of exact postorder removals durably acknowledged by the WAL.
    pub purge_removed_entries: u64,
    /// Diagnostic path of the last acknowledged removal; never authority.
    pub purge_last_path: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub struct Replay {
    pub transactions: BTreeMap<TransactionId, ReplayedTransaction>,
    /// First-frame order, retained so production grouping never depends on
    /// random transaction-id sorting or the JSONL projection.
    pub transaction_order: Vec<TransactionId>,
    pub tail_repair: Option<TailRepair>,
    pub committed_len: u64,
    /// Committed frame bytes per transaction, from the parse the replay
    /// already performed. One entry per transaction rather than per frame, so
    /// it lets compaction decide whether a rewrite is worth it without reading
    /// or parsing the WAL a second time -- which measured at roughly the cost
    /// of the whole open.
    pub frame_bytes: BTreeMap<TransactionId, u64>,
    /// The permission ledger each transaction's frames built, which the resume
    /// takes ownership of. Private, and the replay is not [`Clone`], so the
    /// ledgers reach a WAL by being moved rather than derived a second time
    /// from records nothing else reads.
    ledgers: BTreeMap<TransactionId, PermissionLedger>,
}

impl Replay {
    /// A transaction's recovered permission intents, by mutation id.
    ///
    /// Test-only: production moves these ledgers into the WAL and asks the WAL
    /// ([`SealWal::permission_records`]). Reading records off a replay is what
    /// a test does when it exercises replay without resuming one.
    ///
    /// `frames` is the bytes the replay was given, because a replay holds no
    /// writer and the records are the frames.
    #[cfg(test)]
    pub(crate) fn permission_records(
        &self,
        transaction: TransactionId,
        frames: &[u8],
    ) -> Result<Vec<DurablePermission>, PermissionReadError> {
        let Some(ledger) = self.ledgers.get(&transaction) else {
            return Ok(Vec::new());
        };
        ledger
            .entries()
            .map(|(mutation_id, entry)| read_framed_intent(frames, transaction, mutation_id, entry))
            .collect()
    }
}

/// Committed frame bytes per transaction, from a parse.
fn frame_bytes(spans: &[FrameSpan]) -> BTreeMap<TransactionId, u64> {
    spans.iter().fold(BTreeMap::new(), |mut totals, span| {
        *totals.entry(span.transaction).or_default() += (span.end - span.start) as u64;
        totals
    })
}

/// What a lease's compaction takes back from a replay that drops `dropped`:
/// their frames, if that pays for the rewrite, and otherwise nothing.
///
/// Decided from the parse the replay already did. Reading and parsing the WAL
/// again to answer "is this worth a rewrite?" measured at about the cost of
/// the open itself, and on a store that is merely holding a few dead frames
/// the answer is no every single time.
fn compaction_reclaim(replay: &Replay, dropped: &HashSet<TransactionId>) -> u64 {
    let reclaimed = dropped
        .iter()
        .filter_map(|id| replay.frame_bytes.get(id))
        .sum();
    if compaction_is_worthwhile(reclaimed, replay.committed_len) {
        reclaimed
    } else {
        0
    }
}

/// What a compacted WAL would hold, decided from the bytes and their replay
/// alone. Separated from reading the file so the thresholds and the frame
/// selection can be exercised without a store on disk.
fn plan_compaction_from(
    bytes: &[u8],
    replay: &Replay,
    dropped: &HashSet<TransactionId>,
) -> Result<Option<CompactionPlan>, ReplayError> {
    let parsed = parse_frames(bytes)?;
    // The authoritative measurement, over the bytes that will actually be
    // copied. `plan_compaction` gates on the replay's own per-transaction
    // totals first, which is what spares a skipped rewrite the second read.
    let measured = compaction_measure(&parsed, dropped);
    // Decided before anything is copied. A store with a few stale frames is
    // leased often, and building the surviving copy only to discard it would
    // charge every one of those opens for a rewrite that never happens.
    if measured.reclaimed == 0 || !compaction_is_worthwhile(measured.reclaimed, measured.committed)
    {
        return Ok(None);
    }
    Ok(Some(CompactionPlan {
        bytes: compaction_surviving_bytes(bytes, &parsed, dropped),
        surviving: replay
            .transactions
            .iter()
            .filter(|(id, _)| !dropped.contains(id))
            .map(|(id, transaction)| (*id, transaction.state))
            .collect(),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MeasuredFrames {
    reclaimed: u64,
    committed: u64,
}

/// What a compaction of this frame sequence would reclaim, without copying
/// anything.
fn compaction_measure(parsed: &ParsedFrames, dropped: &HashSet<TransactionId>) -> MeasuredFrames {
    MeasuredFrames {
        reclaimed: parsed
            .spans
            .iter()
            .filter(|span| dropped.contains(&span.transaction))
            .map(|span| (span.end - span.start) as u64)
            .sum(),
        committed: parsed.committed_len as u64,
    }
}

/// The committed frames that do not belong to a dropped transaction, in file
/// order and with their exact bytes. Keeping the bytes rather than re-encoding
/// the records is what makes a compacted WAL incapable of differing from the
/// original by an encoding.
fn compaction_surviving_bytes(
    bytes: &[u8],
    parsed: &ParsedFrames,
    dropped: &HashSet<TransactionId>,
) -> Vec<u8> {
    let measured = compaction_measure(parsed, dropped);
    let mut kept =
        Vec::with_capacity(measured.committed.saturating_sub(measured.reclaimed) as usize);
    for span in &parsed.spans {
        if !dropped.contains(&span.transaction) {
            kept.extend_from_slice(&bytes[span.start..span.end]);
        }
    }
    kept
}

/// Whether reclaiming this much of a WAL this long is worth a full rewrite.
///
/// Below the share rule a long-lived store would be rewritten on every lease
/// to recover a few stale frames. Above `COMPACTION_PRESSURE_LEN` the share
/// rule is dropped: the file is close enough to refusing every append that any
/// reclaimable byte is worth the rewrite, and holding out for a quarter would
/// be how a store reaches the wall with space it declined to take.
fn compaction_is_worthwhile(reclaimed: u64, committed: u64) -> bool {
    if committed >= COMPACTION_PRESSURE_LEN {
        return reclaimed > 0;
    }
    reclaimed >= COMPACTION_MIN_RECLAIMED_BYTES
        && reclaimed.saturating_mul(COMPACTION_MIN_RECLAIMED_SHARE) >= committed
}

/// The transactions a compaction would drop from this replay.
///
/// A terminal state is not enough on its own. Verified undo answers "is this
/// path sealed-managed at all?" over **every** member of a reclamation group,
/// terminal ones included, and refuses the whole group when an operation-log
/// record it selected has no sealed mapping. Dropping one member of a group
/// that still has something to undo would turn that record into an unmapped
/// one and block the siblings. So a terminal transaction is dropped only once
/// its whole group is terminal. A transaction with no production association
/// never appears in that mapping, so it is droppable on its own.
fn compaction_dropped_transactions(replay: &Replay) -> HashSet<TransactionId> {
    let unfinished_groups = replay
        .transactions
        .values()
        .filter(|transaction| !compaction_drops_state(transaction.state))
        .filter_map(reclamation_group)
        .collect::<HashSet<_>>();
    replay
        .transactions
        .iter()
        .filter(|(_, transaction)| compaction_drops_state(transaction.state))
        .filter(|(_, transaction)| {
            reclamation_group(transaction).is_none_or(|group| !unfinished_groups.contains(&group))
        })
        .map(|(id, _)| *id)
        .collect()
}

/// The reclamation group this transaction belongs to in the staging-entry
/// mapping verified undo reads, if it appears there at all.
fn reclamation_group(transaction: &ReplayedTransaction) -> Option<&str> {
    Some(
        transaction
            .staging
            .as_ref()?
            .production_association()?
            .reclamation_id(),
    )
}

/// A compacted WAL's exact bytes and the transactions it must replay to.
pub(crate) struct CompactionPlan {
    pub(crate) bytes: Vec<u8>,
    pub(crate) surviving: BTreeMap<TransactionId, TransactionState>,
}

/// The states whose frames carry no remaining authority of their own: nothing
/// restores, purges, undoes, or reports them.
///
/// This is necessary but not sufficient for dropping a transaction. Verified
/// undo reads the staging entries for group **membership** rather than for
/// their state, so a terminal member's mapping is still load-bearing while its
/// group has undo left -- see `compaction_dropped_transactions`. ADR-0005
/// records both halves.
fn compaction_drops_state(state: TransactionState) -> bool {
    matches!(
        state,
        TransactionState::Purged | TransactionState::Restored | TransactionState::RolledBack
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TailRepair {
    pub truncated_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("failed to access seal WAL: {0}")]
    Io(#[from] io::Error),
    #[error("malformed committed WAL frame at byte {offset}: {reason}")]
    Malformed { offset: u64, reason: &'static str },
    #[error(
        "unsupported legacy WAL version {version} at byte {offset}; supported legacy versions are 1 and 3 through 11"
    )]
    UnsupportedLegacyVersion { offset: u64, version: u16 },
    #[error("WAL header checksum mismatch at byte {offset}")]
    HeaderChecksum { offset: u64 },
    #[error("WAL payload checksum mismatch at byte {offset}")]
    Checksum { offset: u64 },
    #[error("invalid transaction history: {0}")]
    InvalidHistory(&'static str),
    #[error("seal WAL exceeds the {limit} byte startup-recovery limit")]
    TooLarge { limit: u64 },
    /// A record this replay had to read again could not be read back out of
    /// the frames it was given. Distinct from [`Self::InvalidHistory`] so a
    /// history that is sound but unreadable cannot be reported as one that is
    /// unsound.
    #[error("a record this replay had to read again could not be read back: {0}")]
    PermissionRecord(#[from] PermissionReadError),
}

#[derive(Debug, thiserror::Error)]
pub enum RecoveryLockError {
    #[error("another startup recovery process holds the WAL recovery lock")]
    Busy,
    #[error("failed to acquire WAL recovery lock: {0}")]
    Io(#[source] io::Error),
}

/// Shared logical lifetime for one exact `flock` open-file description. Its
/// private duplicate exists solely so the final in-process owner can explicitly
/// unlock even if an unrelated fork inherited another descriptor.
struct RecoveryLeaseLifetime {
    file: File,
}

impl Drop for RecoveryLeaseLifetime {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Exclusive, nonblocking `flock` guard with an explicit logical lifetime.
///
/// A deliberately minted authority guard shares `lifetime`; an unrelated fork
/// does not. The final logical owner unlocks through `RecoveryLeaseLifetime`,
/// while the writer descriptor remains private to replay and append operations.
pub(crate) struct ExclusiveFileLock {
    file: File,
    lifetime: Arc<RecoveryLeaseLifetime>,
}

impl ExclusiveFileLock {
    pub(crate) fn try_acquire(file: File) -> Result<Self, RecoveryLockError> {
        match file.try_lock() {
            Ok(()) => {
                let lifetime_file = file.try_clone().map_err(|error| {
                    let _ = file.unlock();
                    RecoveryLockError::Io(error)
                })?;
                Ok(Self {
                    file,
                    lifetime: Arc::new(RecoveryLeaseLifetime {
                        file: lifetime_file,
                    }),
                })
            }
            Err(std::fs::TryLockError::WouldBlock) => Err(RecoveryLockError::Busy),
            Err(std::fs::TryLockError::Error(error)) => Err(RecoveryLockError::Io(error)),
        }
    }

    pub(crate) fn as_file(&self) -> &File {
        &self.file
    }

    fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    fn duplicate_guard(&self) -> RecoveryLeaseGuard {
        RecoveryLeaseGuard {
            lifetime: Arc::clone(&self.lifetime),
        }
    }
}

/// Authority-lifetime share of one exact recovery lease. It exposes no file,
/// replay, append, or unlock operation.
pub(crate) struct RecoveryLeaseGuard {
    #[allow(dead_code)]
    lifetime: Arc<RecoveryLeaseLifetime>,
}

/// Exclusive, nonblocking lease on the exact WAL descriptor.
///
/// The descriptor is intentionally private: replay, tail repair, and append can
/// only operate on the file that carries this lease. Moving the session into a
/// [`SealWal`] keeps the lock held for the complete writer lifetime.
pub struct RecoverySession {
    lock: ExclusiveFileLock,
    replay: Option<Replay>,
}

impl RecoverySession {
    /// The caller must securely open and validate the WAL and its private parent
    /// directory. [`crate::seal::store::SealWalStore`] is the supported path-based
    /// constructor.
    pub(crate) fn try_acquire(file: File) -> Result<Self, RecoveryLockError> {
        Ok(Self {
            lock: ExclusiveFileLock::try_acquire(file)?,
            replay: None,
        })
    }

    pub(crate) fn as_file(&self) -> &File {
        self.lock.as_file()
    }

    /// Reads committed frames and repairs only a physically partial final frame.
    /// Fully present bad checksums, unknown versions, and malformed interior
    /// records fail closed without truncation.
    pub fn replay_and_repair(&mut self) -> Result<&Replay, ReplayError> {
        let file = self.lock.as_file_mut();
        if file.metadata()?.len() > MAX_WAL_LEN {
            return Err(ReplayError::TooLarge { limit: MAX_WAL_LEN });
        }
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.take(MAX_WAL_LEN + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_WAL_LEN {
            return Err(ReplayError::TooLarge { limit: MAX_WAL_LEN });
        }
        let parsed = parse_frames(&bytes)?;
        let frame_bytes = frame_bytes(&parsed.spans);
        let mut replay = replay_records(parsed.records, &bytes)?;
        replay.frame_bytes = frame_bytes;
        if parsed.committed_len < bytes.len() {
            file.set_len(parsed.committed_len as u64)?;
            file.sync_all()?;
            replay.tail_repair = Some(TailRepair {
                truncated_bytes: (bytes.len() - parsed.committed_len) as u64,
            });
        }
        replay.committed_len = parsed.committed_len as u64;
        file.seek(SeekFrom::Start(parsed.committed_len as u64))?;
        self.replay = Some(replay);
        Ok(self.replay.as_ref().unwrap())
    }

    /// The bytes a compacted WAL would hold, or `None` when there is nothing
    /// worth reclaiming. Pure computation: it reads and parses, and changes
    /// nothing. See ADR-0005 for why these transactions can be dropped.
    pub(crate) fn plan_compaction(&self) -> Result<Option<CompactionPlan>, ReplayError> {
        let Some(replay) = self.replay.as_ref() else {
            return Ok(None);
        };
        let dropped = compaction_dropped_transactions(replay);
        if compaction_reclaim(replay, &dropped) == 0 {
            return Ok(None);
        }
        let file = self.lock.as_file();
        let len = file.metadata()?.len();
        if len > MAX_WAL_LEN {
            return Err(ReplayError::TooLarge { limit: MAX_WAL_LEN });
        }
        let mut bytes = vec![0_u8; len as usize];
        std::os::unix::fs::FileExt::read_exact_at(file, &mut bytes, 0)?;
        plan_compaction_from(&bytes, replay, &dropped)
    }

    /// The replay this session already performed. A compacted session returns
    /// from `compact_terminal_transactions` already replayed, so a caller that
    /// compacts never reads the WAL a second time.
    pub(crate) fn replay(&self) -> Option<&Replay> {
        self.replay.as_ref()
    }

    /// Takes the replay out of the session, leaving it unable to resume.
    /// Test-only: production hands the replay straight to [`Self::resume`],
    /// which is what owns the ledgers it carries.
    #[cfg(test)]
    pub(crate) fn take_replay(&mut self) -> Option<Replay> {
        self.replay.take()
    }

    /// The committed bytes this session replayed.
    ///
    /// Test-only: production resumes the session into a [`SealWal`] and asks
    /// the WAL for a record, which reads these same bytes through this same
    /// lease. A test that drives a replay without resuming it needs the bytes
    /// in hand, because the records are the frames.
    #[cfg(test)]
    pub(crate) fn committed_frames(&self) -> io::Result<Vec<u8>> {
        let committed = self
            .replay
            .as_ref()
            .map_or(0, |replay| replay.committed_len);
        let mut frames = vec![0; usize::try_from(committed).map_err(io::Error::other)?];
        self.read_committed(0, &mut frames)?;
        Ok(frames)
    }

    /// Reads back a synced compaction entry and confirms it replays to exactly
    /// the transactions and states that were meant to survive, with no partial
    /// trailing frame. A compaction that cannot prove this never replaces the
    /// live WAL.
    pub(crate) fn compaction_entry_replays_to<Fd: rustix::fd::AsFd>(
        fd: Fd,
        surviving: &BTreeMap<TransactionId, TransactionState>,
    ) -> Result<(), ReplayError> {
        let stat = rustix::fs::fstat(fd.as_fd()).map_err(io::Error::from)?;
        let len = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        if len > MAX_WAL_LEN {
            return Err(ReplayError::TooLarge { limit: MAX_WAL_LEN });
        }
        let mut bytes = vec![0_u8; len as usize];
        let mut read = 0_usize;
        while read < bytes.len() {
            let got = rustix::io::pread(fd.as_fd(), &mut bytes[read..], read as u64)
                .map_err(io::Error::from)?;
            if got == 0 {
                return Err(ReplayError::Malformed {
                    offset: read as u64,
                    reason: "compaction entry is shorter than its own size",
                });
            }
            read += got;
        }
        let parsed = parse_frames(&bytes)?;
        if parsed.committed_len != bytes.len() {
            return Err(ReplayError::Malformed {
                offset: parsed.committed_len as u64,
                reason: "compaction entry ends in a partial frame",
            });
        }
        let replayed = replay_records(parsed.records, &bytes)?;
        let states = replayed
            .transactions
            .iter()
            .map(|(id, transaction)| (*id, transaction.state))
            .collect::<BTreeMap<_, _>>();
        if &states != surviving {
            return Err(ReplayError::InvalidHistory(
                "compaction entry does not replay to the surviving transactions",
            ));
        }
        Ok(())
    }

    /// Test-only empty-WAL constructor. Production must replay and resume the
    /// exact leased descriptor before a concrete `SealWal<RecoverySession>` exists.
    #[cfg(test)]
    pub(crate) fn into_new_wal(self) -> Result<SealWal<Self>, AppendError> {
        SealWal::new(self)
    }

    /// Resumes the replayed WAL on this exact descriptor while retaining the
    /// exclusive lease for the writer's complete lifetime. Replay evidence is
    /// stored inside the session, so evidence from another WAL cannot be passed.
    pub(crate) fn resume(mut self) -> Result<SealWal<Self>, AppendError> {
        let replay = self.replay.take().ok_or(AppendError::InvalidState(
            "WAL lease has not completed validated replay",
        ))?;
        SealWal::resume(self, replay)
    }
}

impl RecoverySession {
    /// Retains this exact open-file-description lease without reopening the WAL
    /// pathname. The duplicate is authority lifetime only and cannot append.
    pub(crate) fn duplicate_lease_guard(&self) -> RecoveryLeaseGuard {
        self.lock.duplicate_guard()
    }
}

impl Write for RecoverySession {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        match FAIL_WRITE_AFTER.with(std::cell::Cell::take) {
            Some((0, errno)) => return Err(io::Error::from_raw_os_error(errno)),
            Some((left, errno)) => {
                FAIL_WRITE_AFTER.with(|next| next.set(Some((left - 1, errno))));
            }
            None => {}
        }
        self.lock.as_file_mut().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.lock.as_file_mut().flush()
    }
}

impl SealWal<RecoverySession> {
    pub(crate) fn duplicate_lease_guard(&self) -> RecoveryLeaseGuard {
        self.writer.duplicate_lease_guard()
    }

    /// Identity of the exact replay-completed WAL writer. Requiring a mutable
    /// `SealWal<RecoverySession>` at sidecar mutation call sites both proves
    /// replay/resume occurred and serializes sidecar work with WAL append.
    pub(crate) fn exact_lease_identity(&self) -> io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = self.writer.lock.as_file().metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
}

impl DurableWrite for RecoverySession {
    fn sync_record(&mut self) -> io::Result<()> {
        #[cfg(test)]
        SESSION_SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
        #[cfg(test)]
        if let Some(errno) = FAIL_NEXT_SYNC.with(std::cell::Cell::take) {
            return Err(io::Error::from_raw_os_error(errno));
        }
        self.lock.as_file().sync_all()
    }

    fn prepare_append(&mut self) -> io::Result<u64> {
        self.lock.as_file_mut().seek(SeekFrom::End(0))
    }

    fn read_committed(&self, start: u64, into: &mut [u8]) -> io::Result<()> {
        self.lock.as_file().read_committed(start, into)
    }

    fn reserve_blocks(&self, from: u64, bytes: u64) {
        self.lock.as_file().reserve_blocks(from, bytes);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryIdentity {
    Reestablished,
    Insufficient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryWork {
    Nothing,
    RestoreBeforeRename {
        transaction: TransactionId,
        permissions: Vec<DurablePermission>,
    },
    VerifyOrQuarantineAfterRename {
        transaction: TransactionId,
        permissions: Vec<DurablePermission>,
    },
    RestoreSourceParentAfterRename {
        transaction: TransactionId,
        permissions: Vec<DurablePermission>,
    },
    RestoreQuarantinedSeals {
        transaction: TransactionId,
        permissions: Vec<DurablePermission>,
    },
    ResolveUncertainPermissions {
        transaction: TransactionId,
        permissions: Vec<DurablePermission>,
    },
    PreserveCommittedSeal {
        transaction: TransactionId,
        state: TransactionState,
    },
    PreserveQuarantine {
        transaction: TransactionId,
    },
    FinalizeVerifiedCommit {
        transaction: TransactionId,
    },
    /// Continue a separately admitted verified undo using exact staged-side FDs.
    ResumeVerifiedUndo {
        transaction: TransactionId,
        permissions: Vec<DurablePermission>,
    },
    FinalizeVerifiedUndo {
        transaction: TransactionId,
        outcome: DurableUndoRenameOutcome,
    },
    PreserveUndoConflict {
        transaction: TransactionId,
    },
    /// Parent sync and deletion outcome are durable; only the terminal state
    /// projection remains. No filesystem lookup or anchor is required.
    FinalizePurge {
        transaction: TransactionId,
    },
    RecoveryRequired {
        transaction: TransactionId,
        reason: RecoveryRequiredReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRequiredReason {
    InsufficientPersistentIdentity,
    RenameOutcomeUnknown,
    RecordedRecoveryRequired,
    LegacySchemaMissingMountIdentity {
        version: u16,
    },
    /// Purge may have partially removed the bounded tree. No pathname-side
    /// inference is permitted, and no durable record says how far it got, so
    /// recovery fails closed rather than guess.
    InterruptedPurge,
}

/// Whether a quarantined transaction still holds a mode no applied inverse has
/// given back. The seals are counted as the frames are admitted, so the answer
/// no longer costs this transaction's permissions.
pub(crate) fn quarantined_transaction_retains_active_permission_seals(
    transaction: &ReplayedTransaction,
) -> bool {
    transaction.state == TransactionState::Quarantined
        && transaction.permission_workload.active_seals > 0
}

fn staging_recovery_needs_mount_authority(transaction: &ReplayedTransaction) -> bool {
    match transaction.state {
        TransactionState::VerifiedCommitted
        | TransactionState::Restored
        | TransactionState::RolledBack
        | TransactionState::Purged
        | TransactionState::Purgeable
        | TransactionState::PurgeOutcome
        | TransactionState::UndoConflict
        | TransactionState::RecoveryRequired => false,
        TransactionState::Quarantined => {
            quarantined_transaction_retains_active_permission_seals(transaction)
        }
        _ => true,
    }
}

/// Converts durable state into work only. The caller must independently obtain
/// live, authority-bearing handles before any chmod/rename/quarantine action.
///
/// `records` is called at most once, and only by the states that decide from
/// the permissions themselves. Every state that settles on the snapshot alone
/// returns first, a committed trash entry among them, so handing this function
/// the records up front charged those decisions for a copy of every record the
/// transaction holds.
pub fn decide_recovery<F, R>(
    transaction: &ReplayedTransaction,
    records: R,
    identity: F,
) -> Result<RecoveryWork, PermissionReadError>
where
    F: Fn(&PersistentRecoveryEvidence) -> RecoveryIdentity,
    R: FnOnce() -> Result<Vec<DurablePermission>, PermissionReadError>,
{
    if let Some(version @ 0..=3) = transaction.staging_schema_version
        && staging_recovery_needs_mount_authority(transaction)
    {
        return Ok(RecoveryWork::RecoveryRequired {
            transaction: transaction.id,
            reason: RecoveryRequiredReason::LegacySchemaMissingMountIdentity { version },
        });
    }
    if transaction.state == TransactionState::PurgeOutcome {
        return Ok(RecoveryWork::FinalizePurge {
            transaction: transaction.id,
        });
    }
    if transaction.state == TransactionState::PurgeIntent {
        return Ok(RecoveryWork::RecoveryRequired {
            transaction: transaction.id,
            reason: RecoveryRequiredReason::InterruptedPurge,
        });
    }
    if transaction.state == TransactionState::RecoveryRequired {
        return Ok(RecoveryWork::RecoveryRequired {
            transaction: transaction.id,
            reason: RecoveryRequiredReason::RecordedRecoveryRequired,
        });
    }
    if matches!(
        transaction.state,
        TransactionState::VerifiedCommitted
            | TransactionState::Purgeable
            | TransactionState::Purged
    ) {
        return Ok(RecoveryWork::PreserveCommittedSeal {
            transaction: transaction.id,
            state: transaction.state,
        });
    }
    if transaction.state == TransactionState::UndoConflict {
        return Ok(RecoveryWork::PreserveUndoConflict {
            transaction: transaction.id,
        });
    }
    if matches!(
        transaction.state,
        TransactionState::Restored | TransactionState::RolledBack
    ) {
        return Ok(RecoveryWork::Nothing);
    }
    // Every state that reaches here decides from the records, and every state
    // above returned without them, which is why they are read behind a closure
    // rather than handed in.
    Ok(decide_from_records(transaction, records()?, identity))
}

/// The half of the decision that reads the transaction's permission records.
///
/// Split from [`decide_recovery`] so the boundary is in the types: the states
/// above cannot reach a record, and this half cannot fail, because by the time
/// it runs the records have already been read.
fn decide_from_records<F>(
    transaction: &ReplayedTransaction,
    records: Vec<DurablePermission>,
    identity: F,
) -> RecoveryWork
where
    F: Fn(&PersistentRecoveryEvidence) -> RecoveryIdentity,
{
    let uncertain = records
        .iter()
        .filter(|permission| {
            permission.application == ApplicationStatus::IntentDurableApplicationUnknown
        })
        .cloned()
        .collect::<Vec<_>>();
    if !uncertain.is_empty() {
        return RecoveryWork::ResolveUncertainPermissions {
            transaction: transaction.id,
            permissions: uncertain,
        };
    }
    // The applied inverses, indexed once. Asking the whole permission list for
    // each permission made every decision below quadratic in the number of
    // sealed directories, and this runs on every startup.
    let reversed: HashSet<u64> = records
        .iter()
        .filter(|permission| permission.application == ApplicationStatus::Applied)
        .filter_map(|permission| permission.reverses_mutation_id)
        .collect();
    let is_active = |permission: &DurablePermission| {
        permission.application == ApplicationStatus::Applied
            && permission.reverses_mutation_id.is_none()
            && !reversed.contains(&permission.mutation_id)
    };
    let active_permissions = || {
        records
            .iter()
            .filter(|permission| is_active(permission))
            .cloned()
            .collect::<Vec<_>>()
    };
    if transaction.state == TransactionState::UndoRenameIntent {
        return match transaction.undo_rename_outcome {
            Some(outcome) => RecoveryWork::FinalizeVerifiedUndo {
                transaction: transaction.id,
                outcome,
            },
            None => RecoveryWork::RecoveryRequired {
                transaction: transaction.id,
                reason: RecoveryRequiredReason::RenameOutcomeUnknown,
            },
        };
    }
    if matches!(
        transaction.state,
        TransactionState::UndoIntent | TransactionState::UndoModesRestored
    ) {
        // Moved, not copied: this branch owns the records and returns, so
        // nothing below reads them again.
        let mut permissions = records;
        sort_permissions_deepest_first(&mut permissions);
        return RecoveryWork::ResumeVerifiedUndo {
            transaction: transaction.id,
            permissions,
        };
    }
    if transaction.state == TransactionState::Quarantined {
        let mut permissions = active_permissions();
        if permissions.is_empty() {
            return RecoveryWork::PreserveQuarantine {
                transaction: transaction.id,
            };
        }
        sort_permissions_deepest_first(&mut permissions);
        return RecoveryWork::RestoreQuarantinedSeals {
            transaction: transaction.id,
            permissions,
        };
    }
    if transaction.state == TransactionState::RenameIntent && transaction.rename_outcome.is_none() {
        // No durable outcome exists from which to choose a side of the rename.
        // The WAL has no filesystem authority with which to infer the location.
        return RecoveryWork::RecoveryRequired {
            transaction: transaction.id,
            reason: RecoveryRequiredReason::RenameOutcomeUnknown,
        };
    }
    if records
        .iter()
        .filter(|permission| is_active(permission))
        .any(|permission| identity(&permission.evidence) == RecoveryIdentity::Insufficient)
    {
        return RecoveryWork::RecoveryRequired {
            transaction: transaction.id,
            reason: RecoveryRequiredReason::InsufficientPersistentIdentity,
        };
    }
    if transaction.state == TransactionState::RenameIntent {
        return match transaction.rename_outcome {
            Some(DurableRenameOutcome::AppliedAndParentsSynced(_)) => {
                RecoveryWork::VerifyOrQuarantineAfterRename {
                    transaction: transaction.id,
                    permissions: active_permissions(),
                }
            }
            Some(DurableRenameOutcome::ConfirmedNotAppliedAtSource(_)) => {
                let mut permissions = active_permissions();
                sort_permissions_deepest_first(&mut permissions);
                RecoveryWork::RestoreBeforeRename {
                    transaction: transaction.id,
                    permissions,
                }
            }
            None => unreachable!("missing rename outcome handled before identity gating"),
        };
    }
    if matches!(
        transaction.state,
        TransactionState::StagedSealed | TransactionState::SourceParentRestoreIntent
    ) {
        return RecoveryWork::RestoreSourceParentAfterRename {
            transaction: transaction.id,
            permissions: active_permissions()
                .into_iter()
                .filter(|permission| permission.phase == TransactionState::ParentSealIntent)
                .collect(),
        };
    }
    if transaction.state == TransactionState::SourceParentRestored {
        return RecoveryWork::FinalizeVerifiedCommit {
            transaction: transaction.id,
        };
    }
    if matches!(
        transaction.state,
        TransactionState::StagedUnverified | TransactionState::RollbackIntent
    ) {
        RecoveryWork::VerifyOrQuarantineAfterRename {
            transaction: transaction.id,
            permissions: active_permissions(),
        }
    } else {
        let mut permissions = active_permissions();
        sort_permissions_deepest_first(&mut permissions);
        RecoveryWork::RestoreBeforeRename {
            transaction: transaction.id,
            permissions,
        }
    }
}

fn sort_permissions_deepest_first(permissions: &mut [DurablePermission]) {
    // Evidence paths are confined beneath one recovery anchor. Restoring
    // deepest objects first keeps every recorded source parent after its
    // descendants; ties retain deterministic mutation-id order.
    permissions.sort_by(|left, right| {
        right
            .evidence
            .relative_path()
            .components()
            .count()
            .cmp(&left.evidence.relative_path().components().count())
            .then_with(|| left.mutation_id.cmp(&right.mutation_id))
    });
}

#[derive(Debug)]
struct VersionedRecord {
    version: u16,
    record: SealRecord,
    /// Where the frame this record was decoded from sits in the file. `None`
    /// for a record a fixture built in memory, which was never framed and so
    /// cannot be read back.
    frame: Option<FrameExtent>,
}

trait IntoVersionedRecord {
    fn into_versioned(self) -> VersionedRecord;
}

impl IntoVersionedRecord for VersionedRecord {
    fn into_versioned(self) -> VersionedRecord {
        self
    }
}

#[cfg(test)]
impl IntoVersionedRecord for SealRecord {
    fn into_versioned(self) -> VersionedRecord {
        // Logical record-vector tests predate v12 and model the legacy v11
        // schema unless they explicitly use the new sidecar completion. Real
        // bytes always carry their decoded frame version.
        let version = if matches!(self, SealRecord::TreeManifestSidecarComplete { .. }) {
            VERSION
        } else {
            11
        };
        VersionedRecord {
            version,
            record: self,
            frame: None,
        }
    }
}

struct ParsedFrames {
    records: Vec<VersionedRecord>,
    /// Each committed frame's transaction and its exact byte range, in file
    /// order. Compaction copies the surviving ranges verbatim, so it cannot
    /// introduce an encoding difference the way re-encoding records would.
    spans: Vec<FrameSpan>,
    committed_len: usize,
}

#[derive(Debug, Clone, Copy)]
struct FrameSpan {
    transaction: TransactionId,
    start: usize,
    end: usize,
}

/// One frame that passed [`check_frame`].
struct CheckedFrame<'a> {
    version: u16,
    payload: &'a [u8],
}

/// Checks the frame that starts at `offset`: its magic, header checksum, a
/// version this binary reads, clear reserved bits, a declared length within
/// bounds, and its payload checksum.
///
/// `Ok(None)` is a frame the bytes end inside of. Replay reads that as an
/// uncommitted tail; a read of one indexed frame reads it as a declared length
/// that overruns the extent.
fn check_frame(bytes: &[u8], offset: usize) -> Result<Option<CheckedFrame<'_>>, ReplayError> {
    if bytes.len() - offset < HEADER_LEN {
        return Ok(None);
    }
    let header = &bytes[offset..offset + HEADER_LEN];
    if &header[..4] != MAGIC {
        return Err(ReplayError::Malformed {
            offset: offset as u64,
            reason: "bad frame magic",
        });
    }
    let expected_header_crc = u32::from_le_bytes(header[12..16].try_into().unwrap());
    if crc32(&header[4..12]) != expected_header_crc {
        return Err(ReplayError::HeaderChecksum {
            offset: offset as u64,
        });
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    if !matches!(
        version,
        1 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | VERSION
    ) {
        return Err(ReplayError::UnsupportedLegacyVersion {
            offset: offset as u64,
            version,
        });
    }
    if header[6] != 0 || header[7] != 0 {
        return Err(ReplayError::Malformed {
            offset: offset as u64,
            reason: "nonzero reserved header bits",
        });
    }
    let payload_len = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(ReplayError::Malformed {
            offset: offset as u64,
            reason: "frame exceeds maximum size",
        });
    }
    let frame_len = HEADER_LEN + payload_len;
    if bytes.len() - offset < frame_len {
        return Ok(None);
    }
    let expected = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let payload = &bytes[offset + HEADER_LEN..offset + frame_len];
    if crc32(payload) != expected {
        return Err(ReplayError::Checksum {
            offset: offset as u64,
        });
    }
    Ok(Some(CheckedFrame { version, payload }))
}

/// Every purge progress frame these bytes hold for one transaction, in order.
///
/// Test-only: a purge's tests drive the real deletion and then need to see what
/// it wrote, which a replay folds into one count.
#[cfg(test)]
pub(crate) fn purge_progress_frames(
    bytes: &[u8],
    transaction: TransactionId,
) -> Result<Vec<(u64, PathBuf)>, ReplayError> {
    Ok(parse_frames(bytes)?
        .records
        .into_iter()
        .filter_map(|versioned| match versioned.record {
            SealRecord::PurgeProgress {
                transaction: framed,
                removed_entries,
                last_path,
            } if framed == transaction => Some((removed_entries, last_path)),
            _ => None,
        })
        .collect())
}

fn parse_frames(bytes: &[u8]) -> Result<ParsedFrames, ReplayError> {
    let mut records = Vec::new();
    let mut spans = Vec::new();
    let mut offset = 0;
    let mut last_version = None;
    while offset < bytes.len() {
        let Some(CheckedFrame { version, payload }) = check_frame(bytes, offset)? else {
            break;
        };
        let frame_len = HEADER_LEN + payload.len();
        let record = decode_record(payload, offset as u64, version)?;
        if last_version.is_some_and(|previous| version < previous) {
            return Err(ReplayError::InvalidHistory("WAL frame version regressed"));
        }
        last_version = Some(version);
        spans.push(FrameSpan {
            transaction: record.transaction(),
            start: offset,
            end: offset + frame_len,
        });
        records.push(VersionedRecord {
            version,
            record,
            // The parse has just validated this frame's header, length and
            // payload checksum at this offset, so the extent names bytes the
            // file is known to hold. `FrameExtent::new` cannot refuse a frame
            // `parse_frames` admitted, and a refusal here would mean the loop
            // above let through a frame no WAL could contain.
            frame: FrameExtent::new(offset, frame_len),
        });
        offset += frame_len;
    }
    Ok(ParsedFrames {
        records,
        spans,
        committed_len: offset,
    })
}

#[derive(Default)]
struct ReplayBuilding {
    state: Option<TransactionState>,
    staging_schema_version: Option<u16>,
    ledger: PermissionLedger,
    staging: Option<StagingTransactionMetadata>,
    tree_manifest: Option<DurableTreeManifest>,
    tree_sidecar: Option<TreeSidecarCommitment>,
    rename_outcome: Option<DurableRenameOutcome>,
    undo_rename_outcome: Option<DurableUndoRenameOutcome>,
    purge_removed_entries: u64,
    purge_last_path: Option<PathBuf>,
}

/// Replays records into transaction state, reading back whatever earlier
/// record a later one has to be validated against.
///
/// `frames` is the WAL bytes these records were parsed out of. Replay holds no
/// writer, so a record it needs again comes from here rather than from a
/// resident copy; records a fixture built without framing them carry no extent
/// and a replay that needs one of those refuses.
fn replay_records<R: IntoVersionedRecord>(
    records: Vec<R>,
    frames: &[u8],
) -> Result<Replay, ReplayError> {
    let mut transactions: BTreeMap<TransactionId, ReplayBuilding> = BTreeMap::new();
    let mut transaction_order = Vec::new();
    for record in records {
        let versioned = record.into_versioned();
        let record = versioned.record;
        let id = record.transaction();
        let tx = transactions.entry(id).or_default();
        match record {
            SealRecord::StagingBegin { metadata, .. } => {
                tx.staging_schema_version = Some(versioned.version);
                transaction_order.push(id);
                if tx.state.is_some() || tx.staging.is_some() {
                    return Err(ReplayError::InvalidHistory(
                        "staging transaction has a duplicate or noninitial begin",
                    ));
                }
                tx.state = Some(TransactionState::Prepared);
                tx.staging = Some(metadata);
            }
            SealRecord::TreeManifestComplete { manifest, .. } => {
                if versioned.version >= SIDECAR_VERSION
                    || tx
                        .staging_schema_version
                        .is_some_and(|version| version >= SIDECAR_VERSION)
                {
                    return Err(ReplayError::InvalidHistory(
                        "legacy tree manifest completion cannot complete a v12 transaction",
                    ));
                }
                if !matches!(
                    manifest.schema_version,
                    1 | LEGACY_CONTENT_PROOF_MANIFEST_VERSION | CONTENT_PROOF_MANIFEST_VERSION
                ) {
                    return Err(ReplayError::InvalidHistory(
                        "tree manifest uses an unsupported proof schema",
                    ));
                }
                if tx.state != Some(TransactionState::TreeSealIntent)
                    || tx.tree_manifest.is_some()
                    || tx.tree_sidecar.is_some()
                    || tx.ledger.has_unresolved()
                    || !tx
                        .ledger
                        .phase(TransactionState::TreeSealIntent)
                        .is_complete()
                {
                    return Err(ReplayError::InvalidHistory(
                        "tree manifest is duplicate, unordered, or has unresolved permissions",
                    ));
                }
                tx.tree_manifest = Some(manifest);
            }
            SealRecord::TreeManifestSidecarComplete {
                manifest,
                commitment,
                ..
            } => {
                if versioned.version < SIDECAR_VERSION
                    || tx
                        .staging_schema_version
                        .is_none_or(|version| version < SIDECAR_VERSION)
                    || tx.staging.is_none()
                    || manifest.schema_version != CONTENT_PROOF_MANIFEST_VERSION
                    || commitment.transaction != id
                    || commitment.record_count != manifest.entry_count
                    || validate_tree_sidecar_commitment(commitment).is_err()
                {
                    return Err(ReplayError::InvalidHistory(
                        "v12 tree completion has an invalid manifest or sidecar commitment",
                    ));
                }
                if tx.state != Some(TransactionState::TreeSealIntent)
                    || tx.tree_manifest.is_some()
                    || tx.tree_sidecar.is_some()
                    || tx.ledger.has_unresolved()
                    || !tx
                        .ledger
                        .phase(TransactionState::TreeSealIntent)
                        .is_complete()
                {
                    return Err(ReplayError::InvalidHistory(
                        "tree completion is duplicate, unordered, or has unresolved permissions",
                    ));
                }
                tx.tree_manifest = Some(manifest);
                tx.tree_sidecar = Some(commitment);
            }
            SealRecord::RenameIntent { .. } => {
                if tx.state != Some(TransactionState::TreeSealed)
                    || tx.staging.is_none()
                    || tx.tree_manifest.is_none()
                    || (tx
                        .staging_schema_version
                        .is_some_and(|version| version >= SIDECAR_VERSION)
                        && tx.tree_sidecar.is_none())
                {
                    return Err(ReplayError::InvalidHistory(
                        "rename intent lacks staging metadata or a completed sidecar-bound tree",
                    ));
                }
                tx.state = Some(TransactionState::RenameIntent);
            }
            SealRecord::RenameOutcome { outcome, .. } => {
                if tx.state != Some(TransactionState::RenameIntent) || tx.rename_outcome.is_some() {
                    return Err(ReplayError::InvalidHistory(
                        "rename outcome is duplicate or outside rename intent",
                    ));
                }
                let expected = tx
                    .staging
                    .as_ref()
                    .ok_or(ReplayError::InvalidHistory(
                        "rename outcome has no staging metadata",
                    ))?
                    .root_identity;
                let actual = match outcome {
                    DurableRenameOutcome::AppliedAndParentsSynced(identity)
                    | DurableRenameOutcome::ConfirmedNotAppliedAtSource(identity) => identity,
                };
                if actual != expected {
                    return Err(ReplayError::InvalidHistory(
                        "rename outcome identity differs from the bound root",
                    ));
                }
                tx.rename_outcome = Some(outcome);
            }
            SealRecord::PurgeAuthorized { commitment, .. } => {
                if tx.state != Some(TransactionState::VerifiedCommitted) {
                    return Err(ReplayError::InvalidHistory(
                        "purge authorization is outside VerifiedCommitted",
                    ));
                }
                let metadata = tx.staging.as_ref().ok_or(ReplayError::InvalidHistory(
                    "purge authorization lacks staging metadata",
                ))?;
                let manifest = tx.tree_manifest.ok_or(ReplayError::InvalidHistory(
                    "purge authorization lacks a durable manifest",
                ))?;
                if metadata.production_association().is_none()
                    || !manifest.has_content_proof()
                    || commitment != DurablePurgeCommitment::exact(metadata, manifest)
                {
                    return Err(ReplayError::InvalidHistory(
                        "purge authorization does not bind the exact committed object",
                    ));
                }
                tx.state = Some(TransactionState::Purgeable);
            }
            SealRecord::PurgeClaimed { commitment, .. } => {
                let metadata = tx.staging.as_ref().ok_or(ReplayError::InvalidHistory(
                    "purge claim lacks staging metadata",
                ))?;
                let manifest = tx.tree_manifest.ok_or(ReplayError::InvalidHistory(
                    "purge claim lacks a durable manifest",
                ))?;
                if tx.state != Some(TransactionState::Purgeable)
                    || commitment != DurablePurgeCommitment::exact(metadata, manifest)
                {
                    return Err(ReplayError::InvalidHistory(
                        "purge claim is not bound to the exact authorized object",
                    ));
                }
                tx.state = Some(TransactionState::PurgeIntent);
            }
            SealRecord::PurgeProgress {
                removed_entries,
                last_path,
                ..
            } => {
                let limit = tx
                    .tree_manifest
                    .ok_or(ReplayError::InvalidHistory(
                        "purge progress lacks a durable manifest",
                    ))?
                    .entry_count;
                // From v13 a purge records its progress once, for the whole tree;
                // before it, once per entry, each one step past the last.
                let exact = if versioned.version >= 13 {
                    tx.purge_removed_entries == 0
                        && removed_entries == limit
                        && last_path.as_os_str().is_empty()
                } else {
                    removed_entries == tx.purge_removed_entries.saturating_add(1)
                        && removed_entries <= limit
                        && purge_progress_path_is_confined(&last_path)
                };
                if tx.state != Some(TransactionState::PurgeIntent) || !exact {
                    return Err(ReplayError::InvalidHistory(
                        "purge progress is not exact, bounded, and monotonic",
                    ));
                }
                tx.purge_removed_entries = removed_entries;
                tx.purge_last_path = Some(last_path);
            }
            SealRecord::State { state, .. } => {
                if let Some(previous) = tx.state {
                    if state == TransactionState::RenameIntent {
                        return Err(ReplayError::InvalidHistory(
                            "rename intent must use its explicit record",
                        ));
                    }
                    if state == TransactionState::Purgeable {
                        return Err(ReplayError::InvalidHistory(
                            "purgeable must use its explicit authorization record",
                        ));
                    }
                    if state == TransactionState::PurgeIntent && versioned.version >= 10 {
                        return Err(ReplayError::InvalidHistory(
                            "purge intent must use its exact durable claim record",
                        ));
                    }
                    if state == TransactionState::PurgeOutcome
                        && versioned.version >= 10
                        && tx.purge_removed_entries
                            != tx
                                .tree_manifest
                                .map_or(u64::MAX, |manifest| manifest.entry_count)
                    {
                        return Err(ReplayError::InvalidHistory(
                            "purge outcome precedes complete durable progress",
                        ));
                    }
                    if state != TransactionState::RecoveryRequired && tx.ledger.has_unresolved() {
                        return Err(ReplayError::InvalidHistory(
                            "state advanced with an unresolved permission intent",
                        ));
                    }
                    if !phase_completion_is_recorded(Some(&tx.ledger), previous, state) {
                        return Err(ReplayError::InvalidHistory(
                            "seal phase contains a permission intent not durably applied",
                        ));
                    }
                    if previous == TransactionState::ParentSealIntent
                        && state == TransactionState::ParentSealed
                        && !staging_parent_strategy_is_recorded(
                            tx.staging.as_ref(),
                            Some(&tx.ledger),
                        )
                    {
                        return Err(ReplayError::InvalidHistory(
                            "source-parent strategy lacks its required durable proof",
                        ));
                    }
                    if state == TransactionState::SourceParentRestored
                        && !tx.ledger.coverage.every_applied_parent_seal_is_restored()
                    {
                        return Err(ReplayError::InvalidHistory(
                            "source-parent restoration lacks applied inverses",
                        ));
                    }
                    if matches!(
                        state,
                        TransactionState::Restored | TransactionState::RolledBack
                    ) && !tx.ledger.coverage.every_applied_seal_is_reversed()
                    {
                        return Err(ReplayError::InvalidHistory(
                            "terminal restore lacks an applied inverse for an applied seal",
                        ));
                    }
                    if previous == TransactionState::TreeSealIntent
                        && state == TransactionState::TreeSealed
                        && (tx.tree_manifest.is_none()
                            || (tx
                                .staging_schema_version
                                .is_some_and(|version| version >= SIDECAR_VERSION)
                                && tx.tree_sidecar.is_none()))
                    {
                        return Err(ReplayError::InvalidHistory(
                            "tree seal completed without its required manifest and sidecar",
                        ));
                    }
                    if previous == TransactionState::RenameIntent {
                        match (tx.rename_outcome, state) {
                            (
                                Some(DurableRenameOutcome::AppliedAndParentsSynced(_)),
                                TransactionState::StagedUnverified,
                            )
                            | (
                                Some(DurableRenameOutcome::ConfirmedNotAppliedAtSource(_)),
                                TransactionState::RestoreIntent,
                            )
                            | (_, TransactionState::RecoveryRequired) => {}
                            _ => {
                                return Err(ReplayError::InvalidHistory(
                                    "rename transition lacks a matching durable outcome",
                                ));
                            }
                        }
                    }
                    if previous == TransactionState::UndoRenameIntent {
                        match (tx.undo_rename_outcome, state) {
                            (
                                Some(DurableUndoRenameOutcome::AppliedAndParentsSynced(_)),
                                TransactionState::Restored,
                            )
                            | (
                                Some(DurableUndoRenameOutcome::ConfirmedCollisionAtStaged(_)),
                                TransactionState::UndoConflict,
                            )
                            | (_, TransactionState::RecoveryRequired) => {}
                            _ => {
                                return Err(ReplayError::InvalidHistory(
                                    "undo terminal lacks a matching durable rename outcome",
                                ));
                            }
                        }
                    }
                    if state == TransactionState::UndoModesRestored
                        && !tx.ledger.coverage.every_applied_tree_seal_is_undone()
                    {
                        return Err(ReplayError::InvalidHistory(
                            "verified undo mode restoration lacks applied tree inverses",
                        ));
                    }
                    if !valid_transition(previous, state) {
                        return Err(ReplayError::InvalidHistory(
                            "invalid transaction transition",
                        ));
                    }
                } else if state != TransactionState::Prepared {
                    return Err(ReplayError::InvalidHistory(
                        "transaction does not start prepared",
                    ));
                }
                tx.state = Some(state);
            }
            SealRecord::PermissionIntent {
                mutation_id,
                evidence,
                pre_mode,
                expected_mode,
                reverses_mutation_id,
                ..
            } => {
                let Some(phase) = tx.state else {
                    return Err(ReplayError::InvalidHistory(
                        "intent precedes prepared state",
                    ));
                };
                if !matches!(
                    phase,
                    TransactionState::ParentSealIntent
                        | TransactionState::TreeSealIntent
                        | TransactionState::RestoreIntent
                        | TransactionState::SourceParentRestoreIntent
                        | TransactionState::RollbackIntent
                        | TransactionState::UndoIntent
                        | TransactionState::Quarantined
                ) {
                    return Err(ReplayError::InvalidHistory(
                        "permission intent is outside a permission-intent phase",
                    ));
                }
                if phase == TransactionState::TreeSealIntent && tx.tree_manifest.is_some() {
                    return Err(ReplayError::InvalidHistory(
                        "tree permission membership changed after manifest completion",
                    ));
                }
                if let Some(metadata) = &tx.staging {
                    if evidence.filesystem_id() != Some(metadata.filesystem_id())
                        || evidence.generation_or_btime().is_none()
                    {
                        return Err(ReplayError::InvalidHistory(
                            "staging permission lacks bound filesystem or strong incarnation",
                        ));
                    }
                    if phase == TransactionState::ParentSealIntent
                        && (!matches!(
                            metadata.source_parent_strategy,
                            DurableSourceParentStrategy::PermissionSeal
                        ) || !evidence_is_exact_source_parent(&evidence, metadata))
                    {
                        return Err(ReplayError::InvalidHistory(
                            "parent seal evidence differs from the metadata-bound source parent",
                        ));
                    }
                }
                if evidence.relative_path().as_os_str().is_empty() {
                    let exact_v11_parent = versioned.version >= 11
                        && tx
                            .staging_schema_version
                            .is_some_and(|version| version >= 11)
                        && tx.staging.as_ref().is_some_and(|metadata| {
                            evidence_is_exact_source_parent(&evidence, metadata)
                        })
                        && match reverses_mutation_id {
                            None => phase == TransactionState::ParentSealIntent,
                            Some(original) => tx.ledger.entry(original).is_some_and(|entry| {
                                entry.phase == TransactionState::ParentSealIntent
                            }),
                        };
                    if !exact_v11_parent {
                        return Err(ReplayError::InvalidHistory(
                            "empty permission evidence is not the exact v11 source parent",
                        ));
                    }
                }
                if tx.ledger.entry(mutation_id).is_some() {
                    return Err(ReplayError::InvalidHistory("duplicate permission intent"));
                }
                validate_replayed_inverse(
                    &tx.ledger,
                    frames,
                    id,
                    tx.staging.as_ref(),
                    phase,
                    &evidence,
                    pre_mode,
                    expected_mode,
                    reverses_mutation_id,
                )?;
                tx.ledger.record_intent(
                    DurablePermission {
                        mutation_id,
                        phase,
                        evidence,
                        pre_mode,
                        expected_mode,
                        reverses_mutation_id,
                        application: ApplicationStatus::IntentDurableApplicationUnknown,
                    },
                    versioned.frame,
                );
            }
            SealRecord::UndoRenameOutcome { outcome, .. } => {
                if tx.state != Some(TransactionState::UndoRenameIntent)
                    || tx.undo_rename_outcome.is_some()
                {
                    return Err(ReplayError::InvalidHistory(
                        "undo rename outcome is duplicate or outside undo rename intent",
                    ));
                }
                let expected = tx
                    .staging
                    .as_ref()
                    .ok_or(ReplayError::InvalidHistory(
                        "undo rename outcome has no staging metadata",
                    ))?
                    .root_identity;
                let actual = match outcome {
                    DurableUndoRenameOutcome::AppliedAndParentsSynced(identity)
                    | DurableUndoRenameOutcome::ConfirmedCollisionAtStaged(identity) => identity,
                };
                if actual != expected {
                    return Err(ReplayError::InvalidHistory(
                        "undo rename outcome identity differs from the bound root",
                    ));
                }
                tx.undo_rename_outcome = Some(outcome);
            }
            SealRecord::PermissionApplied { mutation_id, .. } => {
                resolve_replayed_permission(tx, mutation_id, PermissionResolution::Applied)?
            }
            SealRecord::PermissionNotApplied { mutation_id, .. } => resolve_replayed_permission(
                tx,
                mutation_id,
                PermissionResolution::ConfirmedNotApplied,
            )?,
        }
    }
    let mut ledgers: BTreeMap<TransactionId, PermissionLedger> = BTreeMap::new();
    let transactions: BTreeMap<TransactionId, ReplayedTransaction> = transactions
        .into_iter()
        .map(|(id, tx)| {
            let state = tx
                .state
                .ok_or(ReplayError::InvalidHistory("transaction has no state"))?;
            let permission_workload = tx.ledger.workload();
            ledgers.insert(id, tx.ledger);
            Ok((
                id,
                ReplayedTransaction {
                    id,
                    state,
                    staging_schema_version: tx.staging_schema_version,
                    permission_workload,
                    staging: tx.staging,
                    tree_manifest: tx.tree_manifest,
                    tree_sidecar: tx.tree_sidecar,
                    rename_outcome: tx.rename_outcome,
                    undo_rename_outcome: tx.undo_rename_outcome,
                    purge_removed_entries: tx.purge_removed_entries,
                    purge_last_path: tx.purge_last_path,
                },
            ))
        })
        .collect::<Result<_, ReplayError>>()?;
    if transaction_order.len() != transactions.len() {
        // Authority-neutral legacy transactions begin with a State record.
        for id in transactions.keys() {
            if !transaction_order.contains(id) {
                transaction_order.push(*id);
            }
        }
    }
    Ok(Replay {
        frame_bytes: BTreeMap::new(),
        transactions,
        ledgers,
        transaction_order,
        tail_repair: None,
        committed_len: 0,
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_replayed_inverse(
    ledger: &PermissionLedger,
    frames: &[u8],
    transaction: TransactionId,
    staging: Option<&StagingTransactionMetadata>,
    phase: TransactionState,
    evidence: &PersistentRecoveryEvidence,
    pre_mode: u32,
    expected_mode: u32,
    reverses_mutation_id: Option<u64>,
) -> Result<(), ReplayError> {
    match (phase, reverses_mutation_id) {
        (TransactionState::ParentSealIntent | TransactionState::TreeSealIntent, None) => Ok(()),
        (
            TransactionState::RestoreIntent
            | TransactionState::SourceParentRestoreIntent
            | TransactionState::RollbackIntent
            | TransactionState::UndoIntent
            | TransactionState::Quarantined,
            Some(original_id),
        ) => {
            let entry = *ledger
                .entry(original_id)
                .ok_or(ReplayError::InvalidHistory(
                    "permission inverse references no mutation in its transaction",
                ))?;
            // Read back out of the frame the seal was written as, for the same
            // reason the append path does: the evidence and modes an inverse is
            // checked against are in the WAL, not in the ledger.
            let original = read_framed_intent(frames, transaction, original_id, &entry)?;
            if original.application != ApplicationStatus::Applied
                || original.reverses_mutation_id.is_some()
                || (phase == TransactionState::SourceParentRestoreIntent
                    && original.phase != TransactionState::ParentSealIntent)
                || (phase == TransactionState::UndoIntent
                    && original.phase != TransactionState::TreeSealIntent)
                || !same_recovery_object(&original.evidence, evidence)
                || (original.phase == TransactionState::ParentSealIntent
                    && staging.is_some_and(|metadata| {
                        !evidence_is_exact_source_parent(evidence, metadata)
                    }))
                || pre_mode != original.expected_mode
                || expected_mode != original.pre_mode
                || ledger.active_inverses.contains_key(&original_id)
            {
                return Err(ReplayError::InvalidHistory(
                    "permission inverse does not match its applied seal mutation",
                ));
            }
            Ok(())
        }
        _ => Err(ReplayError::InvalidHistory(
            "seal and inverse permission intents are inconsistent with their phase",
        )),
    }
}

fn resolve_replayed_permission(
    transaction: &mut ReplayBuilding,
    mutation_id: u64,
    resolution: PermissionResolution,
) -> Result<(), ReplayError> {
    let Some(entry) = transaction.ledger.entry(mutation_id) else {
        return Err(ReplayError::InvalidHistory(
            "permission resolution has no intent",
        ));
    };
    if transaction.state != Some(entry.phase) {
        return Err(ReplayError::InvalidHistory(
            "permission resolution is outside its intent phase",
        ));
    }
    if entry.application != ApplicationStatus::IntentDurableApplicationUnknown {
        return Err(ReplayError::InvalidHistory(
            "duplicate permission resolution",
        ));
    }
    transaction
        .ledger
        .record_resolution(mutation_id, resolution);
    Ok(())
}

fn evidence_is_exact_source_parent(
    evidence: &PersistentRecoveryEvidence,
    metadata: &StagingTransactionMetadata,
) -> bool {
    evidence.relative_path() == metadata.source_parent.relative_path()
        && evidence.filesystem_id() == Some(metadata.source_parent.filesystem_id())
        && evidence.device() == metadata.source_parent_identity.device
        && evidence.inode() == metadata.source_parent_identity.inode
        && evidence.generation_or_btime() == Some(metadata.source_parent_identity.incarnation.get())
}

/// Whether the recorded source-parent work matches the strategy the staging
/// metadata bound, read from the ledger's parent-phase tally.
fn staging_parent_strategy_is_recorded(
    metadata: Option<&StagingTransactionMetadata>,
    ledger: Option<&PermissionLedger>,
) -> bool {
    let Some(metadata) = metadata else {
        return true;
    };
    let parent = ledger.map_or_else(PhaseTally::default, |ledger| {
        ledger.phase(TransactionState::ParentSealIntent)
    });
    match metadata.source_parent_strategy {
        DurableSourceParentStrategy::PermissionSeal => parent.recorded != 0 && parent.is_complete(),
        DurableSourceParentStrategy::AlreadyExclusive(_) => parent.recorded == 0,
    }
}

/// The intent phase a transition completes, if it completes one. Shared by the
/// ledger's answer and the scan it replaced so only the predicate differs.
fn completed_phase(from: TransactionState, to: TransactionState) -> Option<TransactionState> {
    match (from, to) {
        (TransactionState::ParentSealIntent, TransactionState::ParentSealed) => {
            Some(TransactionState::ParentSealIntent)
        }
        (TransactionState::TreeSealIntent, TransactionState::TreeSealed) => {
            Some(TransactionState::TreeSealIntent)
        }
        (TransactionState::SourceParentRestoreIntent, TransactionState::SourceParentRestored) => {
            Some(TransactionState::SourceParentRestoreIntent)
        }
        (TransactionState::UndoIntent, TransactionState::UndoModesRestored) => {
            Some(TransactionState::UndoIntent)
        }
        _ => None,
    }
}

/// Whether every permission of the phase this transition completes resolved
/// the way that phase requires.
fn phase_completion_is_recorded(
    ledger: Option<&PermissionLedger>,
    from: TransactionState,
    to: TransactionState,
) -> bool {
    completed_phase(from, to)
        .is_none_or(|phase| ledger.is_none_or(|ledger| ledger.phase(phase).is_complete()))
}

/// The scan the parent-strategy tally replaced, kept as the oracle its tests
/// compare against.
#[cfg(test)]
fn staging_parent_strategy_is_complete<'a>(
    metadata: Option<&StagingTransactionMetadata>,
    permissions: impl Iterator<Item = &'a DurablePermission>,
) -> bool {
    let Some(metadata) = metadata else {
        return true;
    };
    let parent_permissions = permissions
        .filter(|permission| permission.phase == TransactionState::ParentSealIntent)
        .collect::<Vec<_>>();
    match metadata.source_parent_strategy {
        DurableSourceParentStrategy::PermissionSeal => {
            !parent_permissions.is_empty()
                && parent_permissions
                    .iter()
                    .all(|permission| permission.application == ApplicationStatus::Applied)
        }
        DurableSourceParentStrategy::AlreadyExclusive(_) => parent_permissions.is_empty(),
    }
}

fn same_recovery_object(
    left: &PersistentRecoveryEvidence,
    right: &PersistentRecoveryEvidence,
) -> bool {
    left.filesystem_id() == right.filesystem_id()
        && left.device() == right.device()
        && left.inode() == right.inode()
        && left.generation_or_btime() == right.generation_or_btime()
}

/// The scan the phase tally replaced, kept as the oracle its tests compare
/// against.
#[cfg(test)]
fn phase_completion_is_valid<'a>(
    permissions: impl Iterator<Item = &'a DurablePermission>,
    from: TransactionState,
    to: TransactionState,
) -> bool {
    completed_phase(from, to).is_none_or(|phase| {
        permissions
            .filter(|permission| permission.phase == phase)
            .all(|permission| {
                permission.application == ApplicationStatus::Applied
                    || (matches!(
                        phase,
                        TransactionState::SourceParentRestoreIntent | TransactionState::UndoIntent
                    ) && permission.application == ApplicationStatus::ConfirmedNotApplied)
            })
    })
}

/// The scan the parent-seal restoration coverage counts replaced, kept as the oracle its
/// tests compare against.
#[cfg(test)]
fn all_applied_parent_seals_have_applied_inverse<'a>(
    permissions: impl Iterator<Item = &'a DurablePermission>,
) -> bool {
    let permissions = permissions.collect::<Vec<_>>();
    permissions.iter().all(|seal| {
        seal.application != ApplicationStatus::Applied
            || seal.phase != TransactionState::ParentSealIntent
            || permissions.iter().any(|inverse| {
                inverse.application == ApplicationStatus::Applied
                    && inverse.phase == TransactionState::SourceParentRestoreIntent
                    && inverse.reverses_mutation_id == Some(seal.mutation_id)
            })
    })
}

/// An applied seal no applied inverse has reversed, by the nested lookup
/// recovery validation used before the ledger counted them. The one definition
/// of the predicate every test compares `active_seals` against.
#[cfg(test)]
pub(crate) fn active_permission_seals_by_scan(permissions: &[&DurablePermission]) -> usize {
    permissions
        .iter()
        .filter(|seal| {
            seal.application == ApplicationStatus::Applied
                && seal.reverses_mutation_id.is_none()
                && !permissions.iter().any(|inverse| {
                    inverse.application == ApplicationStatus::Applied
                        && inverse.reverses_mutation_id == Some(seal.mutation_id)
                })
        })
        .count()
}

/// The scans `PermissionLedger::workload` replaced, kept as the oracle its
/// tests compare against.
#[cfg(test)]
pub(crate) fn permission_workload_by_scan<'a>(
    permissions: impl Iterator<Item = &'a DurablePermission>,
) -> PermissionWorkload {
    let permissions = permissions.collect::<Vec<_>>();
    PermissionWorkload {
        active_seals: active_permission_seals_by_scan(&permissions) as u64,
        deepest_path_components: permissions
            .iter()
            .map(|permission| permission.evidence.relative_path().components().count() as u32)
            .max()
            .unwrap_or(0),
        longest_path_bytes: permissions
            .iter()
            .map(|permission| {
                permission
                    .evidence
                    .relative_path()
                    .as_os_str()
                    .as_bytes()
                    .len() as u32
            })
            .max()
            .unwrap_or(0),
    }
}

/// The scan `PermissionLedger::retains_active_seals` replaced, kept as the
/// oracle its tests compare against.
#[cfg(test)]
fn retains_active_permission_seals<'a>(
    permissions: impl Iterator<Item = &'a DurablePermission>,
) -> bool {
    !all_applied_seals_have_applied_inverse(permissions)
}

/// The scan the committed tree-seal undo coverage counts replaced, kept as the oracle its
/// tests compare against.
#[cfg(test)]
fn all_applied_tree_seals_have_applied_inverse<'a>(
    permissions: impl Iterator<Item = &'a DurablePermission>,
) -> bool {
    let permissions = permissions.collect::<Vec<_>>();
    permissions.iter().all(|seal| {
        seal.application != ApplicationStatus::Applied
            || seal.phase != TransactionState::TreeSealIntent
            || permissions.iter().any(|inverse| {
                inverse.application == ApplicationStatus::Applied
                    && inverse.phase == TransactionState::UndoIntent
                    && inverse.reverses_mutation_id == Some(seal.mutation_id)
            })
    })
}

/// The scan the terminal restore coverage counts replaced, kept as the oracle its
/// tests compare against.
#[cfg(test)]
fn all_applied_seals_have_applied_inverse<'a>(
    permissions: impl Iterator<Item = &'a DurablePermission>,
) -> bool {
    let permissions = permissions.collect::<Vec<_>>();
    permissions.iter().all(|seal| {
        seal.application != ApplicationStatus::Applied
            || !matches!(
                seal.phase,
                TransactionState::ParentSealIntent | TransactionState::TreeSealIntent
            )
            || permissions.iter().any(|inverse| {
                inverse.application == ApplicationStatus::Applied
                    && inverse.reverses_mutation_id == Some(seal.mutation_id)
            })
    })
}

fn valid_transition(from: TransactionState, to: TransactionState) -> bool {
    use TransactionState as S;
    matches!(
        (from, to),
        // Happy path.
        (S::Prepared, S::ParentSealIntent)
            | (S::ParentSealIntent, S::ParentSealed)
            | (S::ParentSealed, S::TreeSealIntent)
            | (S::TreeSealIntent, S::TreeSealed)
            | (S::TreeSealed, S::RenameIntent)
            | (S::RenameIntent, S::StagedUnverified)
            | (S::StagedUnverified, S::StagedSealed)
            | (S::StagedSealed, S::SourceParentRestoreIntent)
            | (S::SourceParentRestoreIntent, S::SourceParentRestored)
            | (S::SourceParentRestored, S::VerifiedCommitted)
            // Verified undo is an independent committed-tree protocol.
            | (S::VerifiedCommitted, S::UndoIntent | S::Purgeable)
            // Purge execution is admitted only after the exact object-bound
            // authorization. Parent-sync completion is durable before Purged.
            | (S::Purgeable, S::PurgeIntent)
            | (S::PurgeIntent, S::PurgeOutcome)
            | (S::PurgeOutcome, S::Purged)
            | (S::UndoIntent, S::UndoModesRestored)
            | (S::UndoModesRestored, S::UndoRenameIntent)
            | (S::UndoRenameIntent, S::Restored | S::UndoConflict)
            // Rollback is meaningful only after rename may have happened.
            | (S::StagedUnverified | S::StagedSealed, S::RollbackIntent)
            | (S::RollbackIntent, S::RolledBack)
            // Restore addresses pre-rename seals. RolledBack is terminal.
            | (
                S::Prepared
                    | S::ParentSealIntent
                    | S::ParentSealed
                    | S::TreeSealIntent
                    | S::TreeSealed
                    | S::RenameIntent,
                S::RestoreIntent
            )
            | (S::RestoreIntent, S::Restored)
            // Quarantine is confined to an unverified staged object.
            | (
                S::StagedUnverified
                    | S::StagedSealed
                    | S::SourceParentRestoreIntent
                    | S::SourceParentRestored
                    | S::RollbackIntent,
                S::Quarantined
            )
            // Any nonterminal state that may still require recovery may stop
            // fail-closed. Terminal outcomes have no outgoing exception edge.
            | (
                S::Prepared
                    | S::ParentSealIntent
                    | S::ParentSealed
                    | S::TreeSealIntent
                    | S::TreeSealed
                    | S::RenameIntent
                    | S::StagedUnverified
                    | S::StagedSealed
                    | S::SourceParentRestoreIntent
                    | S::SourceParentRestored
                    | S::RollbackIntent
                    | S::RestoreIntent
                    | S::Quarantined
                    | S::UndoIntent
                    | S::UndoModesRestored
                    | S::UndoRenameIntent
                    | S::VerifiedCommitted
                    | S::Purgeable
                    | S::PurgeIntent,
                S::RecoveryRequired
            )
    )
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("record field exceeds framing limit")]
    FieldTooLarge,
    #[error("record payload exceeds {limit} bytes")]
    PayloadTooLarge { limit: usize },
    #[error("legacy tree-manifest tag 6 cannot be emitted by WAL v12 or later")]
    LegacyTreeManifest,
}

fn encode_frame(record: &SealRecord) -> Result<Vec<u8>, FrameError> {
    if matches!(record, SealRecord::TreeManifestComplete { .. }) {
        return Err(FrameError::LegacyTreeManifest);
    }
    frame_payload(VERSION, &encode_record(record)?)
}

/// Frames an encoded record at `version`. Only tests frame below `VERSION`.
fn frame_payload(version: u16, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLarge {
        limit: MAX_PAYLOAD_LEN,
    })?;
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&version.to_le_bytes());
    frame.extend_from_slice(&0_u16.to_le_bytes());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    let header_checksum = crc32(&frame[4..12]);
    frame.extend_from_slice(&header_checksum.to_le_bytes());
    frame.extend_from_slice(&crc32(payload).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// The WAL a v11 writer would have left for the same history: every frame at
/// version 11, each tree manifest without the sidecar commitment v12 added.
/// v0.1.7 wrote these, so tests stand its stagings up from one made now.
#[cfg(test)]
pub(crate) fn frames_as_v11(bytes: &[u8]) -> Vec<u8> {
    let parsed = parse_frames(bytes).expect("a WAL this process wrote parses");
    let mut rewritten = Vec::with_capacity(bytes.len());
    for versioned in parsed.records {
        let record = match versioned.record {
            SealRecord::TreeManifestSidecarComplete {
                transaction,
                manifest,
                ..
            } => SealRecord::TreeManifestComplete {
                transaction,
                manifest,
            },
            record => record,
        };
        let payload = encode_record(&record).expect("a replayed record encodes");
        rewritten
            .extend_from_slice(&frame_payload(11, &payload).expect("a replayed record frames"));
    }
    rewritten
}

fn encode_record(record: &SealRecord) -> Result<Vec<u8>, FrameError> {
    let mut bytes = Vec::new();
    match record {
        SealRecord::State { transaction, state } => {
            bytes.push(1);
            bytes.extend_from_slice(&transaction.0);
            bytes.push(encode_state(*state));
        }
        SealRecord::PermissionIntent {
            transaction,
            mutation_id,
            evidence,
            pre_mode,
            expected_mode,
            reverses_mutation_id,
        } => {
            bytes.push(2);
            bytes.extend_from_slice(&transaction.0);
            bytes.extend_from_slice(&mutation_id.to_le_bytes());
            put_bytes(&mut bytes, evidence.relative_path().as_os_str().as_bytes())?;
            put_optional_bytes(&mut bytes, evidence.filesystem_id().map(str::as_bytes))?;
            bytes.extend_from_slice(&evidence.device().to_le_bytes());
            bytes.extend_from_slice(&evidence.inode().to_le_bytes());
            put_optional_u64(&mut bytes, evidence.generation_or_btime());
            bytes.extend_from_slice(&evidence.expected_mode().to_le_bytes());
            bytes.extend_from_slice(&pre_mode.to_le_bytes());
            bytes.extend_from_slice(&expected_mode.to_le_bytes());
            put_optional_u64(&mut bytes, *reverses_mutation_id);
        }
        SealRecord::PermissionApplied {
            transaction,
            mutation_id,
        } => {
            bytes.push(3);
            bytes.extend_from_slice(&transaction.0);
            bytes.extend_from_slice(&mutation_id.to_le_bytes());
        }
        SealRecord::PermissionNotApplied {
            transaction,
            mutation_id,
        } => {
            bytes.push(4);
            bytes.extend_from_slice(&transaction.0);
            bytes.extend_from_slice(&mutation_id.to_le_bytes());
        }
        SealRecord::StagingBegin {
            transaction,
            metadata,
        } => {
            bytes.push(5);
            bytes.extend_from_slice(&transaction.0);
            encode_staging_metadata(&mut bytes, metadata)?;
        }
        SealRecord::TreeManifestComplete {
            transaction,
            manifest,
        } => {
            // Kept byte-for-byte for construction of legacy test/golden frames.
            // `encode_frame` rejects this variant for the current WAL version.
            bytes.push(6);
            bytes.extend_from_slice(&transaction.0);
            bytes.extend_from_slice(&manifest.schema_version.to_le_bytes());
            bytes.extend_from_slice(&manifest.entry_count.to_le_bytes());
            bytes.extend_from_slice(&manifest.sha256);
        }
        SealRecord::TreeManifestSidecarComplete {
            transaction,
            manifest,
            commitment,
        } => {
            bytes.push(13);
            bytes.extend_from_slice(&transaction.0);
            bytes.extend_from_slice(&manifest.schema_version.to_le_bytes());
            bytes.extend_from_slice(&manifest.entry_count.to_le_bytes());
            bytes.extend_from_slice(&manifest.sha256);
            // The transaction is encoded exactly once above.
            bytes.extend_from_slice(&commitment.segment_count.to_le_bytes());
            bytes.extend_from_slice(&commitment.record_count.to_le_bytes());
            bytes.extend_from_slice(&commitment.payload_bytes.to_le_bytes());
            bytes.extend_from_slice(&commitment.file_bytes.to_le_bytes());
            bytes.extend_from_slice(&commitment.root_sha256);
        }
        SealRecord::RenameIntent { transaction } => {
            bytes.push(7);
            bytes.extend_from_slice(&transaction.0);
        }
        SealRecord::RenameOutcome {
            transaction,
            outcome,
        } => {
            bytes.push(8);
            bytes.extend_from_slice(&transaction.0);
            match outcome {
                DurableRenameOutcome::AppliedAndParentsSynced(identity) => {
                    bytes.push(1);
                    encode_strong_identity(&mut bytes, *identity);
                }
                DurableRenameOutcome::ConfirmedNotAppliedAtSource(identity) => {
                    bytes.push(2);
                    encode_strong_identity(&mut bytes, *identity);
                }
            }
        }
        SealRecord::UndoRenameOutcome {
            transaction,
            outcome,
        } => {
            bytes.push(9);
            bytes.extend_from_slice(&transaction.0);
            match outcome {
                DurableUndoRenameOutcome::AppliedAndParentsSynced(identity) => {
                    bytes.push(1);
                    encode_strong_identity(&mut bytes, *identity);
                }
                DurableUndoRenameOutcome::ConfirmedCollisionAtStaged(identity) => {
                    bytes.push(2);
                    encode_strong_identity(&mut bytes, *identity);
                }
            }
        }
        SealRecord::PurgeAuthorized {
            transaction,
            commitment,
        } => {
            bytes.push(10);
            bytes.extend_from_slice(&transaction.0);
            encode_locator(&mut bytes, &commitment.destination_parent)?;
            encode_strong_identity(&mut bytes, commitment.destination_parent_identity);
            put_bytes(&mut bytes, commitment.destination_basename.as_bytes())?;
            encode_strong_identity(&mut bytes, commitment.root_identity);
            bytes.extend_from_slice(&commitment.manifest.schema_version.to_le_bytes());
            bytes.extend_from_slice(&commitment.manifest.entry_count.to_le_bytes());
            bytes.extend_from_slice(&commitment.manifest.sha256);
        }
        SealRecord::PurgeClaimed {
            transaction,
            commitment,
        } => {
            bytes.push(11);
            bytes.extend_from_slice(&transaction.0);
            encode_locator(&mut bytes, &commitment.destination_parent)?;
            encode_strong_identity(&mut bytes, commitment.destination_parent_identity);
            put_bytes(&mut bytes, commitment.destination_basename.as_bytes())?;
            encode_strong_identity(&mut bytes, commitment.root_identity);
            bytes.extend_from_slice(&commitment.manifest.schema_version.to_le_bytes());
            bytes.extend_from_slice(&commitment.manifest.entry_count.to_le_bytes());
            bytes.extend_from_slice(&commitment.manifest.sha256);
        }
        SealRecord::PurgeProgress {
            transaction,
            removed_entries,
            last_path,
        } => {
            bytes.push(12);
            bytes.extend_from_slice(&transaction.0);
            bytes.extend_from_slice(&removed_entries.to_le_bytes());
            put_bytes(&mut bytes, last_path.as_os_str().as_bytes())?;
        }
    }
    if bytes.len() > MAX_PAYLOAD_LEN {
        return Err(FrameError::PayloadTooLarge {
            limit: MAX_PAYLOAD_LEN,
        });
    }
    Ok(bytes)
}

fn decode_record(payload: &[u8], offset: u64, version: u16) -> Result<SealRecord, ReplayError> {
    let mut cursor = Cursor::new(payload, offset);
    let tag = cursor.u8()?;
    let transaction = TransactionId(cursor.array_16()?);
    let record = match tag {
        1 => SealRecord::State {
            transaction,
            state: decode_state(cursor.u8()?, offset, version)?,
        },
        2 => {
            let mutation_id = cursor.u64()?;
            let relative_path = PathBuf::from(std::ffi::OsString::from_vec(cursor.bytes()?));
            let filesystem_id = cursor
                .optional_bytes()?
                .map(String::from_utf8)
                .transpose()
                .map_err(|_| ReplayError::Malformed {
                    offset,
                    reason: "filesystem id is not UTF-8",
                })?;
            let device = cursor.u64()?;
            let inode = cursor.u64()?;
            let generation_or_btime = cursor.optional_u64()?;
            let evidence_mode = cursor.u32()?;
            let pre_mode = cursor.u32()?;
            let expected_mode = cursor.u32()?;
            let reverses_mutation_id = cursor.optional_u64()?;
            if evidence_mode != expected_mode {
                return Err(ReplayError::Malformed {
                    offset,
                    reason: "evidence and intent modes disagree",
                });
            }
            if pre_mode & !0o7777 != 0 || expected_mode & !0o7777 != 0 {
                return Err(ReplayError::Malformed {
                    offset,
                    reason: "permission mode exceeds the supported mode-bit schema",
                });
            }
            let evidence = if version >= 11 {
                PersistentRecoveryEvidence::new_staging(
                    relative_path,
                    filesystem_id,
                    device,
                    inode,
                    generation_or_btime,
                    evidence_mode,
                )
            } else {
                PersistentRecoveryEvidence::new(
                    relative_path,
                    filesystem_id,
                    device,
                    inode,
                    generation_or_btime,
                    evidence_mode,
                )
            }
            .ok_or(ReplayError::Malformed {
                offset,
                reason: "recovery path is not confined",
            })?;
            SealRecord::PermissionIntent {
                transaction,
                mutation_id,
                evidence,
                pre_mode,
                expected_mode,
                reverses_mutation_id,
            }
        }
        3 => SealRecord::PermissionApplied {
            transaction,
            mutation_id: cursor.u64()?,
        },
        4 => SealRecord::PermissionNotApplied {
            transaction,
            mutation_id: cursor.u64()?,
        },
        5 if version >= 3 => SealRecord::StagingBegin {
            transaction,
            metadata: decode_staging_metadata(&mut cursor, offset, version)?,
        },
        6 if (3..SIDECAR_VERSION).contains(&version) => SealRecord::TreeManifestComplete {
            transaction,
            manifest: DurableTreeManifest {
                schema_version: if version >= 7 { cursor.u16()? } else { 1 },
                entry_count: cursor.u64()?,
                sha256: cursor.array_32()?,
            },
        },
        7 if version >= 3 => SealRecord::RenameIntent { transaction },
        8 if version >= 3 => {
            let kind = cursor.u8()?;
            let identity = decode_strong_identity(&mut cursor, version)?;
            let outcome = match kind {
                1 => DurableRenameOutcome::AppliedAndParentsSynced(identity),
                2 => DurableRenameOutcome::ConfirmedNotAppliedAtSource(identity),
                _ => {
                    return Err(ReplayError::Malformed {
                        offset,
                        reason: "unknown rename outcome",
                    });
                }
            };
            SealRecord::RenameOutcome {
                transaction,
                outcome,
            }
        }
        9 if version >= 6 => {
            let kind = cursor.u8()?;
            let identity = decode_strong_identity(&mut cursor, version)?;
            let outcome = match kind {
                1 => DurableUndoRenameOutcome::AppliedAndParentsSynced(identity),
                2 => DurableUndoRenameOutcome::ConfirmedCollisionAtStaged(identity),
                _ => {
                    return Err(ReplayError::Malformed {
                        offset,
                        reason: "unknown undo rename outcome",
                    });
                }
            };
            SealRecord::UndoRenameOutcome {
                transaction,
                outcome,
            }
        }
        10 if version >= 8 => SealRecord::PurgeAuthorized {
            transaction,
            commitment: DurablePurgeCommitment {
                destination_parent: decode_locator(&mut cursor, offset, version)?,
                destination_parent_identity: decode_strong_identity(&mut cursor, version)?,
                destination_basename: std::ffi::OsString::from_vec(cursor.bytes()?),
                root_identity: decode_strong_identity(&mut cursor, version)?,
                manifest: DurableTreeManifest {
                    schema_version: cursor.u16()?,
                    entry_count: cursor.u64()?,
                    sha256: cursor.array_32()?,
                },
            },
        },
        11 if version >= 10 => SealRecord::PurgeClaimed {
            transaction,
            commitment: DurablePurgeCommitment {
                destination_parent: decode_locator(&mut cursor, offset, version)?,
                destination_parent_identity: decode_strong_identity(&mut cursor, version)?,
                destination_basename: std::ffi::OsString::from_vec(cursor.bytes()?),
                root_identity: decode_strong_identity(&mut cursor, version)?,
                manifest: DurableTreeManifest {
                    schema_version: cursor.u16()?,
                    entry_count: cursor.u64()?,
                    sha256: cursor.array_32()?,
                },
            },
        },
        12 if version >= 10 => SealRecord::PurgeProgress {
            transaction,
            removed_entries: cursor.u64()?,
            last_path: PathBuf::from(std::ffi::OsString::from_vec(cursor.bytes()?)),
        },
        13 if version >= SIDECAR_VERSION => SealRecord::TreeManifestSidecarComplete {
            transaction,
            manifest: DurableTreeManifest {
                schema_version: cursor.u16()?,
                entry_count: cursor.u64()?,
                sha256: cursor.array_32()?,
            },
            commitment: TreeSidecarCommitment {
                transaction,
                segment_count: cursor.u64()?,
                record_count: cursor.u64()?,
                payload_bytes: cursor.u64()?,
                file_bytes: cursor.u64()?,
                root_sha256: cursor.array_32()?,
            },
        },
        _ => {
            return Err(ReplayError::Malformed {
                offset,
                reason: "unknown record kind",
            });
        }
    };
    if !cursor.is_empty() {
        return Err(ReplayError::Malformed {
            offset,
            reason: "trailing record bytes",
        });
    }
    Ok(record)
}

fn decode_strong_identity(
    cursor: &mut Cursor<'_>,
    version: u16,
) -> Result<StrongObjectIdentity, ReplayError> {
    Ok(StrongObjectIdentity {
        device: cursor.u64()?,
        inode: cursor.u64()?,
        incarnation: ObjectIncarnation::new(cursor.u64()?),
        mount_id: if version >= 4 { cursor.u64()? } else { 0 },
    })
}

fn decode_locator(
    cursor: &mut Cursor<'_>,
    offset: u64,
    version: u16,
) -> Result<StagingLocator, ReplayError> {
    let path = PathBuf::from(std::ffi::OsString::from_vec(cursor.bytes()?));
    let filesystem_id = String::from_utf8(cursor.bytes()?).map_err(|_| ReplayError::Malformed {
        offset,
        reason: "staging filesystem id is not UTF-8",
    })?;
    if version < 11 && path.as_os_str().is_empty() {
        return Err(ReplayError::Malformed {
            offset,
            reason: "legacy staging locator is empty",
        });
    }
    StagingLocator::new(path, filesystem_id).ok_or(ReplayError::Malformed {
        offset,
        reason: "staging locator is invalid",
    })
}

fn decode_staging_metadata(
    cursor: &mut Cursor<'_>,
    offset: u64,
    version: u16,
) -> Result<StagingTransactionMetadata, ReplayError> {
    let source_parent = decode_locator(cursor, offset, version)?;
    let source_parent_identity = decode_strong_identity(cursor, version)?;
    let source_basename = std::ffi::OsString::from_vec(cursor.bytes()?);
    let root_identity = decode_strong_identity(cursor, version)?;
    let destination_parent = decode_locator(cursor, offset, version)?;
    let destination_parent_identity = decode_strong_identity(cursor, version)?;
    let destination_basename = std::ffi::OsString::from_vec(cursor.bytes()?);
    let backend = match cursor.u8()? {
        1 => CertifiedLocalBackend::Ext4,
        2 => CertifiedLocalBackend::Xfs,
        3 => CertifiedLocalBackend::Apfs,
        _ => {
            return Err(ReplayError::Malformed {
                offset,
                reason: "unknown staging backend",
            });
        }
    };
    let source_parent_strategy = match cursor.u8()? {
        1 => DurableSourceParentStrategy::PermissionSeal,
        2 => DurableSourceParentStrategy::AlreadyExclusive(DurableAlreadyExclusiveParent {
            source_parent: decode_locator(cursor, offset, version)?,
            source_parent_identity: decode_strong_identity(cursor, version)?,
            observed_mode: cursor.u32()?,
        }),
        _ => {
            return Err(ReplayError::Malformed {
                offset,
                reason: "unknown source-parent strategy",
            });
        }
    };
    let production_association = if version >= 5 {
        match cursor.u8()? {
            0 => None,
            1 => {
                let reclamation_id =
                    String::from_utf8(cursor.bytes()?).map_err(|_| ReplayError::Malformed {
                        offset,
                        reason: "production reclamation id is not UTF-8",
                    })?;
                Some(
                    ProductionAssociation::new(reclamation_id).ok_or(ReplayError::Malformed {
                        offset,
                        reason: "production reclamation id is invalid",
                    })?,
                )
            }
            _ => {
                return Err(ReplayError::Malformed {
                    offset,
                    reason: "invalid production association tag",
                });
            }
        }
    } else {
        None
    };
    let recovery_anchor = if version >= 11 {
        match cursor.u8()? {
            0 => None,
            1 => Some(PathBuf::from(std::ffi::OsString::from_vec(cursor.bytes()?))),
            _ => {
                return Err(ReplayError::Malformed {
                    offset,
                    reason: "invalid recovery anchor tag",
                });
            }
        }
    } else {
        None
    };
    let metadata = StagingTransactionMetadata {
        source_parent,
        source_parent_identity,
        source_basename,
        root_identity,
        destination_parent,
        destination_parent_identity,
        destination_basename,
        backend: StagingMountBackend::certified_local(backend),
        source_parent_strategy,
        production_association,
        recovery_anchor,
    };
    if version >= 11
        && metadata.production_association.is_some()
        && metadata.recovery_anchor.is_none()
    {
        return Err(ReplayError::Malformed {
            offset,
            reason: "v11+ production staging metadata lacks a recovery anchor",
        });
    }
    let valid = if version >= 4 {
        metadata.invariants_hold()
    } else if metadata.source_parent_identity.mount_id != 0
        || metadata.root_identity.mount_id != 0
        || metadata.destination_parent_identity.mount_id != 0
    {
        false
    } else {
        // Validate every non-mount invariant without inventing mount authority in
        // the replayed value. The promoted clone is discarded immediately.
        let mut promoted = metadata.clone();
        promoted.source_parent_identity.mount_id = 1;
        promoted.root_identity.mount_id = 1;
        promoted.destination_parent_identity.mount_id = 1;
        if let DurableSourceParentStrategy::AlreadyExclusive(proof) =
            &mut promoted.source_parent_strategy
        {
            proof.source_parent_identity.mount_id = 1;
        }
        promoted.invariants_hold()
    };
    valid.then_some(metadata).ok_or(ReplayError::Malformed {
        offset,
        reason: "staging metadata is inconsistent",
    })
}

fn encode_strong_identity(output: &mut Vec<u8>, identity: StrongObjectIdentity) {
    output.extend_from_slice(&identity.device.to_le_bytes());
    output.extend_from_slice(&identity.inode.to_le_bytes());
    output.extend_from_slice(&identity.incarnation.get().to_le_bytes());
    output.extend_from_slice(&identity.mount_id.to_le_bytes());
}

fn encode_locator(output: &mut Vec<u8>, locator: &StagingLocator) -> Result<(), FrameError> {
    put_bytes(output, locator.relative_path().as_os_str().as_bytes())?;
    put_bytes(output, locator.filesystem_id().as_bytes())
}

fn encode_staging_metadata(
    output: &mut Vec<u8>,
    metadata: &StagingTransactionMetadata,
) -> Result<(), FrameError> {
    encode_locator(output, &metadata.source_parent)?;
    encode_strong_identity(output, metadata.source_parent_identity);
    put_bytes(output, metadata.source_basename.as_bytes())?;
    encode_strong_identity(output, metadata.root_identity);
    encode_locator(output, &metadata.destination_parent)?;
    encode_strong_identity(output, metadata.destination_parent_identity);
    put_bytes(output, metadata.destination_basename.as_bytes())?;
    output.push(match metadata.backend.local_backend() {
        CertifiedLocalBackend::Ext4 => 1,
        CertifiedLocalBackend::Xfs => 2,
        CertifiedLocalBackend::Apfs => 3,
    });
    match &metadata.source_parent_strategy {
        DurableSourceParentStrategy::PermissionSeal => output.push(1),
        DurableSourceParentStrategy::AlreadyExclusive(proof) => {
            output.push(2);
            encode_locator(output, &proof.source_parent)?;
            encode_strong_identity(output, proof.source_parent_identity);
            output.extend_from_slice(&proof.observed_mode.to_le_bytes());
        }
    }
    match &metadata.production_association {
        Some(association) => {
            output.push(1);
            put_bytes(output, association.reclamation_id.as_bytes())?;
        }
        None => output.push(0),
    }
    match &metadata.recovery_anchor {
        Some(path) => {
            output.push(1);
            put_bytes(output, path.as_os_str().as_bytes())?;
        }
        None => output.push(0),
    }
    Ok(())
}

fn put_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), FrameError> {
    let len = u32::try_from(bytes.len()).map_err(|_| FrameError::FieldTooLarge)?;
    output.extend_from_slice(&len.to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn put_optional_bytes(output: &mut Vec<u8>, bytes: Option<&[u8]>) -> Result<(), FrameError> {
    match bytes {
        Some(bytes) => {
            output.push(1);
            put_bytes(output, bytes)?;
        }
        None => output.push(0),
    }
    Ok(())
}

fn put_optional_u64(output: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(value) => {
            output.push(1);
            output.extend_from_slice(&value.to_le_bytes());
        }
        None => output.push(0),
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: u64,
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], offset: u64) -> Self {
        Self {
            bytes,
            offset,
            position: 0,
        }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], ReplayError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(ReplayError::Malformed {
                offset: self.offset,
                reason: "record length overflow",
            })?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(ReplayError::Malformed {
                offset: self.offset,
                reason: "record payload is truncated",
            })?;
        self.position = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, ReplayError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ReplayError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, ReplayError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, ReplayError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn array_16(&mut self) -> Result<[u8; 16], ReplayError> {
        Ok(self.take(16)?.try_into().unwrap())
    }

    fn array_32(&mut self) -> Result<[u8; 32], ReplayError> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    fn bytes(&mut self) -> Result<Vec<u8>, ReplayError> {
        let len = self.u32()? as usize;
        if len > MAX_PAYLOAD_LEN {
            return Err(ReplayError::Malformed {
                offset: self.offset,
                reason: "field exceeds maximum size",
            });
        }
        Ok(self.take(len)?.to_vec())
    }

    fn optional_bytes(&mut self) -> Result<Option<Vec<u8>>, ReplayError> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.bytes().map(Some),
            _ => Err(ReplayError::Malformed {
                offset: self.offset,
                reason: "invalid optional field tag",
            }),
        }
    }

    fn optional_u64(&mut self) -> Result<Option<u64>, ReplayError> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.u64().map(Some),
            _ => Err(ReplayError::Malformed {
                offset: self.offset,
                reason: "invalid optional integer tag",
            }),
        }
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

fn encode_state(state: TransactionState) -> u8 {
    use TransactionState as S;
    match state {
        S::Prepared => 0,
        S::ParentSealIntent => 1,
        S::ParentSealed => 2,
        S::TreeSealIntent => 3,
        S::TreeSealed => 4,
        S::RenameIntent => 5,
        S::StagedUnverified => 6,
        S::StagedSealed => 7,
        S::VerifiedCommitted => 8,
        S::Purgeable => 9,
        S::Purged => 10,
        S::RollbackIntent => 11,
        S::RolledBack => 12,
        S::RestoreIntent => 13,
        S::Restored => 14,
        S::Quarantined => 15,
        S::RecoveryRequired => 16,
        S::SourceParentRestoreIntent => 17,
        S::SourceParentRestored => 18,
        S::UndoIntent => 19,
        S::UndoModesRestored => 20,
        S::UndoRenameIntent => 21,
        S::UndoConflict => 22,
        S::PurgeIntent => 23,
        S::PurgeOutcome => 24,
    }
}

fn decode_state(
    value: u8,
    offset: u64,
    frame_version: u16,
) -> Result<TransactionState, ReplayError> {
    use TransactionState as S;
    let state = match value {
        0 => S::Prepared,
        1 => S::ParentSealIntent,
        2 => S::ParentSealed,
        3 => S::TreeSealIntent,
        4 => S::TreeSealed,
        5 => S::RenameIntent,
        6 => S::StagedUnverified,
        7 => S::StagedSealed,
        8 => S::VerifiedCommitted,
        9 => S::Purgeable,
        10 => S::Purged,
        11 => S::RollbackIntent,
        12 => S::RolledBack,
        13 => S::RestoreIntent,
        14 => S::Restored,
        15 => S::Quarantined,
        16 => S::RecoveryRequired,
        17 if frame_version >= 5 => S::SourceParentRestoreIntent,
        18 if frame_version >= 5 => S::SourceParentRestored,
        19 if frame_version >= 6 => S::UndoIntent,
        20 if frame_version >= 6 => S::UndoModesRestored,
        21 if frame_version >= 6 => S::UndoRenameIntent,
        22 if frame_version >= 6 => S::UndoConflict,
        23 if frame_version >= 9 => S::PurgeIntent,
        24 if frame_version >= 9 => S::PurgeOutcome,
        _ => {
            return Err(ReplayError::Malformed {
                offset,
                reason: "transaction state is unknown for this frame version",
            });
        }
    };
    Ok(state)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320_u32 & 0_u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

#[cfg(test)]
mod tests;
