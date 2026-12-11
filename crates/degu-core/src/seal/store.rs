//! Secure, exact-file storage for the seal transaction WAL.
//!
//! This module owns one fixed WAL entry in one private directory and returns a
//! lease over the same descriptor used for replay, repair, and subsequent append.
//!
//! The authority boundary excludes malicious same-EUID and root processes: they
//! can already enter 0700/0600 state and modify it. Descriptor-relative ancestor
//! validation plus fail-closed ACL absence prevents a foreign UID from gaining
//! namespace authority and detaching the durable WAL.

use crate::backend::roles::WalStoreBackend;
use crate::backend::{
    HeldLocalBackendEvidence, certify_held_fd, certify_held_fd_backend, require_held_fd_acl_absent,
};
use crate::seal::sidecar::TreeSidecarStore;
use crate::seal::wal::{
    CompactionPlan, ExclusiveFileLock, MAX_WAL_LEN, RecoveryLockError, RecoverySession,
    StandingTransaction, WalRoom, WalRoomError, room_in, standing_in,
};
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{FileType, Mode, OFlags, RenameFlags};
use std::ffi::OsString;
use std::fs::File;
use std::io;
#[cfg(test)]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The mandatory fixed entry managed by [`SealWalStore`]. Durable tree
/// sidecars use transaction-derived sibling names and can never replace it.
pub const WAL_FILE_NAME: &str = "seal.wal";
/// What one compaction attempt did.
///
/// `Abandoned` left the live WAL untouched, so it is not an error the caller
/// has to fail on -- but it carries its reason, because a store whose rewrites
/// keep failing stays usable only until the WAL fills, and that is exactly when
/// someone needs to know why it stopped shrinking. This is the one place that
/// argument is written out; the callers point here.
pub(crate) enum Compaction {
    /// Nothing worth reclaiming, or the store directory lock was unavailable.
    NotAttempted,
    /// Attempted and abandoned. The live WAL is exactly as it was.
    Abandoned(StoreError),
    /// The WAL was replaced, and this lease covers the new one.
    Done(RecoverySession),
}

/// Damages the bytes a compaction is about to write, so the read-back
/// verification can be observed refusing them and leaving the live WAL alone.
/// The checks it exercises are otherwise only reachable through a write or
/// planning bug.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum CompactionDamage {
    /// Replays cleanly to the wrong set of transactions.
    Empty,
    /// Replays to a trailing partial frame.
    TruncateOneByte,
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static DAMAGE_COMPACTION: std::cell::Cell<Option<CompactionDamage>> =
        const { std::cell::Cell::new(None) };
    /// How many syncs this thread's opens of an existing store have made.
    pub(crate) static EXISTING_STORE_SYNCS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
std::thread_local! {
    /// Runs once a WAL descriptor is open and before anything checks it, the window
    /// in which a session's compaction can replace the file under a lock-free look.
    pub(crate) static AFTER_WAL_OPEN: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_wal_open() {
    AFTER_WAL_OPEN.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
}

/// How many times a lease-free read of the WAL is tried before its failure stands.
const UNLEASED_READ_ATTEMPTS: u32 = 3;

/// Where a compaction assembles the next WAL before it replaces the live one.
/// Fixed, because the store directory lock makes the name uncontended, and a
/// leftover from an interrupted compaction is removed rather than enumerated.
const WAL_COMPACTION_NAME: &str = ".seal.wal.compacting";

const DIRECTORY_MODE: Mode = Mode::RWXU;
const WAL_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
const OPEN_DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const OPEN_WAL: OFlags = OFlags::RDWR.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
const READ_WAL: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const MAX_INITIALIZER_NAMES: usize = 128;
static NEXT_INITIALIZER_NAME: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("seal WAL store path is invalid: {0}")]
    InvalidPath(&'static str),
    #[error("failed to access seal WAL store at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("unsafe seal WAL store directory at {path}: {reason}")]
    UnsafeDirectory { path: PathBuf, reason: &'static str },
    #[error("unsafe seal WAL entry at {path}: {reason}")]
    UnsafeWal { path: PathBuf, reason: &'static str },
    #[error("seal WAL store parent backend could not be certified at {path}: {reason:?}")]
    ParentBackend {
        path: PathBuf,
        reason: crate::backend::CertificationError,
    },
    #[error("seal WAL store backend inspection was uncertain at {path}: {reason:?}")]
    BackendInspection {
        path: PathBuf,
        reason: crate::backend::CertificationError,
    },
    #[error("activated seal WAL store is missing at {path}")]
    MissingStore { path: PathBuf },
    #[error("existing seal WAL store is missing its durable WAL entry at {path}")]
    MissingWal { path: PathBuf },
    #[error(transparent)]
    Lease(#[from] RecoveryLockError),
}

/// An EUID-owned, exact-mode directory containing exactly addressed WAL and
/// optional transaction-bound sidecar state.
///
/// Opening the store never relaxes an existing directory's permissions. A new
/// store is populated under an unpublished sibling and atomically renamed to
/// the final component beneath an already-open parent directory.
pub struct SealWalStore {
    parent: OwnedFd,
    name: OsString,
    directory: OwnedFd,
    backend: WalStoreBackend,
    device: u64,
    path: PathBuf,
}

impl SealWalStore {
    /// Opens `path`, creating only its final directory component when absent.
    /// Production construction stays inside the activation selector.
    ///
    /// ```compile_fail,E0624
    /// let _ = degu_core::seal::store::SealWalStore::open_or_create(
    ///     std::path::Path::new("/tmp/unbound-store"),
    /// );
    /// ```
    pub(crate) fn open_or_create(path: &Path) -> Result<Self, StoreError> {
        Self::open_or_create_with_sync(path, |fd| rustix::fs::fsync(fd).map_err(io::Error::from))
    }

    #[cfg(feature = "integration-test-anchor")]
    #[doc(hidden)]
    pub fn open_or_create_for_integration_test(path: &Path) -> Result<Self, StoreError> {
        Self::open_or_create(path)
    }

    /// Opens already-published store authority without ever recreating it.
    /// This is the only safe discovery operation after whole-store activation.
    pub(crate) fn open_existing(path: &Path) -> Result<Self, StoreError> {
        Self::open_with_sync(path, Publication::Serialized { create: false }, |fd| {
            #[cfg(test)]
            EXISTING_STORE_SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
            rustix::fs::fsync(fd).map_err(io::Error::from)
        })
        .map_err(|error| match error {
            // Any absent component makes the exact recorded whole-store locator
            // absent. Normalize it before activation classifies state.
            StoreError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound => {
                StoreError::MissingStore {
                    path: path.to_path_buf(),
                }
            }
            error => error,
        })
    }

    /// Opens already-published store authority without recreating it, without
    /// syncing anything and without taking the parent's lock, for a read-only
    /// look that changes nothing and makes nobody wait.
    pub(crate) fn open_existing_unsynced(path: &Path) -> Result<Self, StoreError> {
        Self::open_with_sync(path, Publication::Unlocked, |_| Ok(())).map_err(|error| match error {
            StoreError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound => {
                StoreError::MissingStore {
                    path: path.to_path_buf(),
                }
            }
            error => error,
        })
    }

    fn open_or_create_with_sync<F>(path: &Path, sync: F) -> Result<Self, StoreError>
    where
        F: FnMut(&OwnedFd) -> io::Result<()>,
    {
        Self::open_with_sync(path, Publication::Serialized { create: true }, sync)
    }

    fn open_with_sync<F>(
        path: &Path,
        publication: Publication,
        mut sync: F,
    ) -> Result<Self, StoreError>
    where
        F: FnMut(&OwnedFd) -> io::Result<()>,
    {
        let (parent, name, parent_path) = open_authenticated_parent(path)?;
        validate_parent_for_creation(&parent, &parent_path)?;
        // All protocol participants serialize publication through the held
        // parent. The final name is never visible until an exact WAL and its
        // unpublished directory have both been synced, so a look, which opens
        // only that name, has nothing to serialize with and takes no lock.
        let (parent_lock, create) = match publication {
            Publication::Serialized { create } => (Some(try_lock_directory(&parent)?), create),
            Publication::Unlocked => (None, false),
        };
        let directory = match rustix::fs::openat(&parent, &name, OPEN_DIRECTORY, Mode::empty()) {
            Ok(directory) => directory,
            Err(rustix::io::Errno::NOENT) if create => {
                initialize_unpublished_store(&parent, &name, path, &mut sync)?
            }
            Err(rustix::io::Errno::NOENT) => {
                return Err(StoreError::MissingStore {
                    path: path.to_path_buf(),
                });
            }
            Err(error) => return Err(io_error(path, error.into())),
        };

        validate_directory(&directory, path)?;
        let certified = certify_directory(&directory, path)?;
        let backend = WalStoreBackend::certified_local(certified.backend());
        let device = certified.device();
        validate_store_binding(
            &parent,
            &name,
            &directory,
            backend,
            device,
            path,
            &parent_path,
        )?;

        // A published store must already contain its WAL. Missing state is lost
        // authority, while an interrupted unpublished initializer is resumed by
        // `initialize_unpublished_store` before the final-name rename.
        let wal_path = path.join(WAL_FILE_NAME);
        let wal = match rustix::fs::openat(&directory, WAL_FILE_NAME, OPEN_WAL, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                return Err(StoreError::MissingWal { path: wal_path });
            }
            Err(error) => return Err(io_error(&wal_path, error.into())),
        };
        #[cfg(test)]
        after_wal_open();
        validate_wal(&wal, backend, device, &wal_path)?;
        validate_entry_binding(&directory, &wal, &wal_path)?;

        // Repeat the full chain on every open. This completes a prior publisher
        // that renamed the prepared directory but crashed before parent fsync.
        sync(&wal).map_err(|error| io_error(&wal_path, error))?;
        sync(&directory).map_err(|error| io_error(path, error))?;
        sync(&parent).map_err(|error| io_error(&parent_path, error))?;
        drop(parent_lock);
        Ok(Self {
            parent,
            name,
            directory,
            backend,
            device,
            path: path.to_path_buf(),
        })
    }

    /// Internal descriptor seam for the reciprocal activation marker. It grants
    /// no authority outside this crate and remains bound by `revalidate_binding`.
    pub(crate) fn directory_fd(&self) -> &OwnedFd {
        &self.directory
    }

    pub(crate) fn certified_backend(&self) -> WalStoreBackend {
        self.backend
    }

    /// Duplicates the authenticated store binding for future sidecar work. All
    /// namespace mutation methods additionally require a matching WAL lease.
    pub(crate) fn tree_sidecar_store(&self) -> Result<TreeSidecarStore, StoreError> {
        self.revalidate_binding()?;
        let parent = rustix::io::fcntl_dupfd_cloexec(&self.parent, 0)
            .map_err(|error| io_error(&self.path, error.into()))?;
        let directory = rustix::io::fcntl_dupfd_cloexec(&self.directory, 0)
            .map_err(|error| io_error(&self.path, error.into()))?;
        let wal_path = self.path.join(WAL_FILE_NAME);
        let wal = rustix::fs::openat(&self.directory, WAL_FILE_NAME, OPEN_WAL, Mode::empty())
            .map_err(|error| io_error(&wal_path, error.into()))?;
        validate_wal(&wal, self.backend, self.device, &wal_path)?;
        validate_entry_binding(&self.directory, &wal, &wal_path)?;
        let stat = rustix::fs::fstat(&wal).map_err(|error| io_error(&wal_path, error.into()))?;
        // Compared only with the lease's own look at the same file in this
        // run, so the kernel's number is the one both sides hold.
        #[cfg(target_vendor = "apple")]
        let wal_device = u64::try_from(stat.st_dev).map_err(|_| StoreError::UnsafeWal {
            path: wal_path.clone(),
            reason: "WAL device identity is invalid",
        })?;
        #[cfg(not(target_vendor = "apple"))]
        let wal_device = stat.st_dev;
        Ok(TreeSidecarStore::from_validated_store(
            parent,
            self.name.clone(),
            directory,
            self.backend,
            self.device,
            wal_device,
            stat.st_ino,
            self.path.clone(),
        ))
    }

    pub(crate) fn revalidate_binding(&self) -> Result<(), StoreError> {
        let parent_path = self.path.parent().unwrap_or_else(|| Path::new("/"));
        validate_store_binding(
            &self.parent,
            &self.name,
            &self.directory,
            self.backend,
            self.device,
            &self.path,
            parent_path,
        )
    }

    /// Opens the mandatory exact WAL entry and acquires a nonblocking exclusive
    /// lock on that same descriptor. A missing entry in an existing store is
    /// lost authority, never permission to initialize an empty WAL.
    /// The room this store's WAL leaves for a new staging, measured without a
    /// lease: no lock is taken, no torn tail is repaired, nothing is compacted.
    /// The WAL entry is read under the binding checks a lease applies, and
    /// only its committed frames are measured.
    ///
    /// A process holding the lease may be appending as this reads. A frame it
    /// has only begun is left out the way a torn tail is; one caught part way
    /// through its bytes fails its checksum, which is an error here rather than
    /// a guess. Either way the measure is advice, since staging measures again
    /// under the lease before it writes anything.
    pub fn room(&self) -> Result<WalRoom, WalRoomError> {
        room_in(self.read_unleased()?)
    }

    /// The transactions in this WAL that a reader should hear about, read the way
    /// [`Self::room`] reads, so nothing is repaired and nobody waits.
    ///
    /// Unlike the room this is the only answer its caller gets, and a session
    /// running alongside is the ordinary case rather than a race, so a read that
    /// lands inside an append or a compaction is asked again before it is
    /// reported as what the store holds.
    pub fn standing_transactions(&self) -> Result<Vec<StandingTransaction>, WalRoomError> {
        read_settled(|| Ok(standing_in(&self.read_unleased()?)?))
    }

    fn read_unleased(&self) -> Result<Vec<u8>, WalRoomError> {
        let wal_path = self.path.join(WAL_FILE_NAME);
        let parent_path = self.path.parent().unwrap_or_else(|| Path::new("/"));
        validate_store_binding(
            &self.parent,
            &self.name,
            &self.directory,
            self.backend,
            self.device,
            &self.path,
            parent_path,
        )?;
        let fd = match rustix::fs::openat(&self.directory, WAL_FILE_NAME, READ_WAL, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                return Err(StoreError::MissingWal { path: wal_path }.into());
            }
            Err(error) => return Err(io_error(&wal_path, error.into()).into()),
        };
        #[cfg(test)]
        after_wal_open();
        validate_wal(&fd, self.backend, self.device, &wal_path)?;
        validate_entry_binding(&self.directory, &fd, &wal_path)?;
        let mut bytes = Vec::new();
        io::Read::read_to_end(
            &mut io::Read::take(File::from(fd), MAX_WAL_LEN + 1),
            &mut bytes,
        )?;
        Ok(bytes)
    }

    pub(crate) fn try_lease(&self) -> Result<RecoverySession, StoreError> {
        let wal_path = self.path.join(WAL_FILE_NAME);
        let parent_path = self.path.parent().unwrap_or_else(|| Path::new("/"));
        validate_store_binding(
            &self.parent,
            &self.name,
            &self.directory,
            self.backend,
            self.device,
            &self.path,
            parent_path,
        )?;
        // Serialize protocol participants across the create/publish durability
        // window. A fresh open file description is required: locking the store's
        // shared directory descriptor would not exclude another call in-process.
        let creation_lock = try_lock_directory(&self.directory)?;
        // Recheck after serialization so a replacement that raced the first
        // observation cannot redirect WAL replay or append into a detached store.
        validate_store_binding(
            &self.parent,
            &self.name,
            &self.directory,
            self.backend,
            self.device,
            &self.path,
            parent_path,
        )?;

        let fd = match rustix::fs::openat(&self.directory, WAL_FILE_NAME, OPEN_WAL, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => {
                return Err(StoreError::MissingWal { path: wal_path });
            }
            Err(error) => return Err(io_error(&wal_path, error.into())),
        };
        validate_wal(&fd, self.backend, self.device, &wal_path)?;
        let file = File::from(fd);
        let lease = RecoverySession::try_acquire(file)?;
        // Bind the locked descriptor back to the exact directory entry. A
        // malicious same-EUID or root process is the explicit trust boundary;
        // foreign UIDs have no mode or ACL namespace authority.
        validate_wal(lease.as_file(), self.backend, self.device, &wal_path)?;
        validate_entry_binding(&self.directory, lease.as_file(), &wal_path)?;
        // The exact WAL lease is already held. A second protocol participant
        // cannot append before both the inode and its directory entry are
        // durable. Sync existing entries too: this safely completes a previous
        // creator whose file or directory fsync returned an error, and makes
        // durable the frames a process that died inside
        // `SealWal::with_deferred_applied` wrote and never synced, before replay
        // reads them. Any failure drops the lease on return.
        #[cfg(test)]
        crate::seal::wal::SESSION_SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
        lease
            .as_file()
            .sync_all()
            .map_err(|error| io_error(&wal_path, error))?;
        rustix::fs::fsync(&self.directory).map_err(|error| io_error(&self.path, error.into()))?;
        // Final delivery check: exact store mode/owner/backend/ACL and the locked
        // WAL mode/owner/device/ACL/binding must still hold after durability.
        validate_store_binding(
            &self.parent,
            &self.name,
            &self.directory,
            self.backend,
            self.device,
            &self.path,
            parent_path,
        )?;
        validate_wal(lease.as_file(), self.backend, self.device, &wal_path)?;
        validate_entry_binding(&self.directory, lease.as_file(), &wal_path)?;
        drop(creation_lock);
        Ok(lease)
    }
}

impl SealWalStore {
    /// Rewrites the WAL without the frames of transactions that have nothing
    /// left to restore, purge, undo, or report, and returns a fresh lease over
    /// the new file. Any other answer means the live WAL was not changed and
    /// the caller's lease still stands.
    ///
    /// Compaction is best-effort by design: it is attempted only when it would
    /// reclaim enough to pay for the rewrite, and **every** failure up to and
    /// including the rename is a skip rather than an error. Until the rename
    /// the live WAL has not been touched, so there is nothing that refusing
    /// the caller its lease would improve -- and refusing it would deny every
    /// clean. Writing a second copy of a nearly full WAL can exhaust the disk,
    /// which is the condition compaction runs in, so that is the ordinary case
    /// rather than a remote one.
    ///
    /// An error is returned only for a failure that is not about the rewrite:
    /// a live WAL that no longer parses or no longer passes the store's own
    /// checks, and anything after the rename, where the live entry has already
    /// changed. See ADR-0005.
    pub(crate) fn compact_terminal_transactions(
        &self,
        lease: &RecoverySession,
    ) -> Result<Compaction, StoreError> {
        let wal_path = self.path.join(WAL_FILE_NAME);
        let temp_path = self.path.join(WAL_COMPACTION_NAME);
        let parent_path = self.path.parent().unwrap_or_else(|| Path::new("/"));
        // Parsing cannot fail here: the caller already replayed this exact
        // locked descriptor. If it does, the file changed under an exclusive
        // lock, which is not a skippable precondition.
        let Some(plan) = lease
            .plan_compaction()
            .map_err(|error| io_error(&wal_path, io::Error::other(error)))?
        else {
            return Ok(Compaction::NotAttempted);
        };
        // The lease is a lock on the WAL's own descriptor, so replacing the
        // entry would let another participant lock the new one while this lease
        // still holds the old, now-unlinked inode. Every participant acquires
        // the store directory lock before it opens the WAL, so holding it here
        // excludes them by the mechanism the lease already relies on. Both
        // acquisitions are non-blocking, so the reverse order cannot deadlock:
        // it can only fail, and failing means skipping.
        let creation_lock = match try_lock_directory(&self.directory) {
            Ok(lock) => lock,
            Err(error) => return Ok(compaction_without_the_directory_lock(error)),
        };
        validate_store_binding(
            &self.parent,
            &self.name,
            &self.directory,
            self.backend,
            self.device,
            &self.path,
            parent_path,
        )?;
        validate_wal(lease.as_file(), self.backend, self.device, &wal_path)?;
        validate_entry_binding(&self.directory, lease.as_file(), &wal_path)?;

        if let Err(error) = self.swap_in_compacted_entry(plan, &temp_path, &wal_path) {
            return Ok(Compaction::Abandoned(error));
        }
        // Past here the live entry has changed, so a failure is no longer one
        // the caller can be spared.
        let fresh = self.lease_compacted_entry(&wal_path)?;
        drop(creation_lock);
        Ok(Compaction::Done(fresh))
    }

    /// Writes the compacted frames, proves they replay to what was meant to
    /// survive, and renames them over the live entry.
    ///
    /// Every failure here leaves the live WAL exactly as it was, which is why
    /// the caller reports rather than propagates them: a write that ran out of
    /// disk and a read-back that does not replay are answered the same way.
    /// The safety property is that an unverified entry never replaces the WAL,
    /// and abandoning the attempt keeps it.
    fn swap_in_compacted_entry(
        &self,
        plan: CompactionPlan,
        temp_path: &Path,
        wal_path: &Path,
    ) -> Result<(), StoreError> {
        let temp = self.open_fresh_compaction_entry(temp_path)?;
        #[allow(unused_mut)] // only the test damage seam rewrites these bytes
        let mut bytes = plan.bytes;
        #[cfg(test)]
        match DAMAGE_COMPACTION.with(std::cell::Cell::take) {
            Some(CompactionDamage::Empty) => bytes.clear(),
            Some(CompactionDamage::TruncateOneByte) => {
                bytes.pop();
            }
            None => {}
        }
        let written = write_and_sync_compaction(&temp, &bytes, temp_path).and_then(|()| {
            // Verify what was written rather than what was meant to be: a read
            // back of the synced entry covers the write itself as well.
            RecoverySession::compaction_entry_replays_to(&temp, &plan.surviving)
                .map_err(|error| io_error(temp_path, io::Error::other(error)))
        });
        let failed = written.err().or_else(|| {
            rustix::fs::renameat(
                &self.directory,
                WAL_COMPACTION_NAME,
                &self.directory,
                WAL_FILE_NAME,
            )
            .err()
            .map(|error| io_error(wal_path, error.into()))
        });
        match failed {
            Some(error) => {
                let _ = self.remove_validated_compaction_entry(&temp, temp_path);
                Err(error)
            }
            None => Ok(()),
        }
    }

    /// Takes the lease over the entry a compaction just put in place, under the
    /// same checks `try_lease` applies, and replays it so the caller receives a
    /// session it never has to read twice.
    ///
    /// The store directory lock must still be held: this reopens the entry by
    /// name, and the old lease covers an inode that is no longer it.
    fn lease_compacted_entry(&self, wal_path: &Path) -> Result<RecoverySession, StoreError> {
        rustix::fs::fsync(&self.directory).map_err(|error| io_error(&self.path, error.into()))?;
        let fd = rustix::fs::openat(&self.directory, WAL_FILE_NAME, OPEN_WAL, Mode::empty())
            .map_err(|error| io_error(wal_path, error.into()))?;
        validate_wal(&fd, self.backend, self.device, wal_path)?;
        let mut fresh = RecoverySession::try_acquire(File::from(fd))?;
        validate_wal(fresh.as_file(), self.backend, self.device, wal_path)?;
        validate_entry_binding(&self.directory, fresh.as_file(), wal_path)?;
        fresh
            .replay_and_repair()
            .map_err(|error| io_error(wal_path, io::Error::other(error)))?;
        Ok(fresh)
    }

    /// An empty compaction entry at the fixed name, replacing whatever an
    /// interrupted run left there. An error means no clean entry could be
    /// established, which abandons the rewrite rather than forcing an entry
    /// that will not pass the store's own checks.
    fn open_fresh_compaction_entry(&self, temp_path: &Path) -> Result<OwnedFd, StoreError> {
        let flags = OPEN_WAL | OFlags::CREATE | OFlags::EXCL;
        let fd = match rustix::fs::openat(&self.directory, WAL_COMPACTION_NAME, flags, WAL_MODE) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::EXIST) => {
                let stale = rustix::fs::openat(
                    &self.directory,
                    WAL_COMPACTION_NAME,
                    OPEN_WAL,
                    Mode::empty(),
                )
                .map_err(|error| io_error(temp_path, error.into()))?;
                self.remove_validated_compaction_entry(&stale, temp_path)?;
                rustix::fs::openat(&self.directory, WAL_COMPACTION_NAME, flags, WAL_MODE)
                    .map_err(|error| io_error(temp_path, error.into()))?
            }
            Err(error) => return Err(io_error(temp_path, error.into())),
        };
        // A fresh entry inherits the umask, so the mode is set rather than
        // assumed before it is held to the WAL's own contract. An entry that
        // cannot be brought up to that contract is abandoned, not forced.
        let established = rustix::fs::fchmod(&fd, WAL_MODE)
            .map_err(|error| io_error(temp_path, error.into()))
            .and_then(|()| validate_wal(&fd, self.backend, self.device, temp_path))
            .and_then(|()| {
                validate_entry_binding_named(&self.directory, &fd, WAL_COMPACTION_NAME, temp_path)
            });
        if let Err(error) = established {
            let _ = self.remove_validated_compaction_entry(&fd, temp_path);
            return Err(error);
        }
        Ok(fd)
    }

    /// Removes this module's own compaction entry, and only after revalidating
    /// the exact open descriptor and its directory binding at the deletion
    /// seam rather than trusting an earlier observation. This is the store
    /// namespace's verified fd-relative deletion seam; no user-supplied path
    /// can reach it, and it can name nothing but the compaction entry.
    #[allow(clippy::disallowed_methods)]
    fn remove_validated_compaction_entry<Fd: AsFd>(
        &self,
        fd: Fd,
        temp_path: &Path,
    ) -> Result<(), StoreError> {
        validate_wal(fd.as_fd(), self.backend, self.device, temp_path)?;
        validate_entry_binding_named(&self.directory, fd, WAL_COMPACTION_NAME, temp_path)?;
        rustix::fs::unlinkat(
            &self.directory,
            WAL_COMPACTION_NAME,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|error| io_error(temp_path, error.into()))
    }
}

/// What a compaction does when it cannot take the store directory lock.
///
/// Another participant holding it is the ordinary case and says nothing about
/// this store, so there is nothing to report. Failing to even ask does say
/// something, and reporting it is the difference between a store that declined
/// to shrink and one that could not try.
fn compaction_without_the_directory_lock(error: StoreError) -> Compaction {
    match error {
        StoreError::Lease(RecoveryLockError::Busy) => Compaction::NotAttempted,
        error => Compaction::Abandoned(error),
    }
}

fn write_and_sync_compaction<Fd: AsFd>(
    fd: Fd,
    bytes: &[u8],
    path: &Path,
) -> Result<(), StoreError> {
    let mut offset = 0;
    while offset < bytes.len() {
        let written = rustix::io::write(fd.as_fd(), &bytes[offset..])
            .map_err(|error| io_error(path, error.into()))?;
        if written == 0 {
            return Err(io_error(
                path,
                io::Error::other("compaction write made no progress"),
            ));
        }
        offset += written;
    }
    rustix::fs::fsync(fd.as_fd()).map_err(|error| io_error(path, error.into()))
}

fn initialize_unpublished_store<F>(
    parent: &OwnedFd,
    final_name: &std::ffi::OsStr,
    final_path: &Path,
    sync: &mut F,
) -> Result<OwnedFd, StoreError>
where
    F: FnMut(&OwnedFd) -> io::Result<()>,
{
    let mut prepared = None;
    for _ in 0..MAX_INITIALIZER_NAMES {
        let sequence = NEXT_INITIALIZER_NAME.fetch_add(1, Ordering::Relaxed);
        let init_name = OsString::from_vec(
            format!(
                ".degu-seal-store-initializing-{}-{sequence}",
                std::process::id()
            )
            .into_bytes(),
        );
        match rustix::fs::mkdirat(parent, &init_name, DIRECTORY_MODE) {
            Ok(()) => {
                prepared = Some(init_name);
                break;
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => return Err(io_error(final_path, error.into())),
        }
    }
    let init_name = prepared.ok_or(StoreError::UnsafeDirectory {
        path: final_path.to_path_buf(),
        reason: "unpublished store initializer names are exhausted",
    })?;
    let init_path = final_path.with_file_name(&init_name);
    let directory = rustix::fs::openat(parent, &init_name, OPEN_DIRECTORY, Mode::empty())
        .map_err(|error| io_error(&init_path, error.into()))?;
    // The initializer is not published authority. Tightening its umask-filtered
    // modes and abandoning it on any crash cannot overwrite or recreate a live
    // WAL at the final name.
    rustix::fs::fchmod(&directory, DIRECTORY_MODE)
        .map_err(|error| io_error(&init_path, error.into()))?;
    validate_directory(&directory, &init_path)?;
    let certified = certify_directory(&directory, &init_path)?;

    let init_wal_path = init_path.join(WAL_FILE_NAME);
    let wal = rustix::fs::openat(
        &directory,
        WAL_FILE_NAME,
        OPEN_WAL | OFlags::CREATE | OFlags::EXCL,
        WAL_MODE,
    )
    .map_err(|error| io_error(&init_wal_path, error.into()))?;
    rustix::fs::fchmod(&wal, WAL_MODE).map_err(|error| io_error(&init_wal_path, error.into()))?;
    validate_wal(
        &wal,
        WalStoreBackend::certified_local(certified.backend()),
        certified.device(),
        &init_wal_path,
    )?;
    validate_entry_binding(&directory, &wal, &init_wal_path)?;
    sync(&wal).map_err(|error| io_error(&init_wal_path, error))?;
    sync(&directory).map_err(|error| io_error(&init_path, error))?;

    rustix::fs::renameat_with(
        parent,
        &init_name,
        parent,
        final_name,
        RenameFlags::NOREPLACE,
    )
    .map_err(|error| io_error(final_path, error.into()))?;
    Ok(directory)
}

#[cfg(test)]
fn unpublished_initializer_exists(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let prefix = b".degu-seal-store-initializing-";
    std::fs::read_dir(parent).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().as_bytes().starts_with(prefix) && entry.path().is_dir())
    })
}

/// How an open takes part in publishing a store.
#[derive(Clone, Copy)]
enum Publication {
    /// Under the parent's lock, which every publisher and every open that may
    /// complete one holds; and creating the store when `create` says so.
    Serialized { create: bool },
    /// Without the lock, opening only a name that is already published.
    Unlocked,
}

fn try_lock_directory(directory: &OwnedFd) -> Result<ExclusiveFileLock, StoreError> {
    let lock_fd = rustix::fs::openat(directory, ".", OPEN_DIRECTORY, Mode::empty())
        .map_err(|error| StoreError::Lease(RecoveryLockError::Io(error.into())))?;
    Ok(ExclusiveFileLock::try_acquire(File::from(lock_fd))?)
}

/// Asks `read` until it answers, a few times over a moment. What a session writes
/// settles in far less than that, so a failure that survives it is the WAL's own.
fn read_settled<T>(mut read: impl FnMut() -> Result<T, WalRoomError>) -> Result<T, WalRoomError> {
    let mut attempts = 1;
    loop {
        match read() {
            Err(_) if attempts < UNLEASED_READ_ATTEMPTS => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            answer => return answer,
        }
    }
}

pub(crate) fn probe_store_parent_backend(path: &Path) -> Result<WalStoreBackend, StoreError> {
    let (parent, _, parent_path) = open_authenticated_parent(path)?;
    validate_parent_for_creation(&parent, &parent_path)?;
    require_directory_acl_absent(&parent, &parent_path)?;
    let duplicate = rustix::io::fcntl_dupfd_cloexec(&parent, 0)
        .map_err(|error| io_error(&parent_path, error.into()))?;
    certify_held_fd(duplicate)
        .map(|evidence| WalStoreBackend::certified_local(evidence.backend()))
        .map_err(|reason| StoreError::ParentBackend {
            path: parent_path,
            reason,
        })
}

/// Support-only desired-store probe. It structurally traverses no-follow so a
/// real NFS/FUSE/tmpfs parent can be classified as definitively unsupported,
/// but grants no mutation authority. A supported exact parent is repeated
/// through the fully certified path before support is reported.
pub(crate) fn probe_store_parent_backend_for_activation_support(
    path: &Path,
) -> Result<WalStoreBackend, StoreError> {
    let (parent, _, parent_path) = open_parent(path, false)?;
    validate_parent_structure(&parent, &parent_path)?;
    match certify_held_fd_backend(&parent) {
        Err(
            reason @ (crate::backend::CertificationError::UnsupportedPlatform
            | crate::backend::CertificationError::UnsupportedFilesystem),
        ) => Err(StoreError::ParentBackend {
            path: parent_path,
            reason,
        }),
        Err(reason) => Err(StoreError::BackendInspection {
            path: parent_path,
            reason,
        }),
        Ok(_) => probe_store_parent_backend(path),
    }
}

/// Whether a directory that exists on the way to `path` is positively outside the
/// certified filesystems, so that nothing could ever be anchored at `path`.
///
/// This is what lets a session run with no authority at all, so a wrong `true` takes
/// an account off sealed staging. A caller has to check there is no sign of a store
/// before acting on it, and only a definite answer counts here: a component that
/// cannot be opened or inspected is an error rather than a guess.
///
/// Asks each directory about its backend and nothing else. Authentication asks
/// about ACLs first, and an NFSv4 mount answers that with `EOPNOTSUPP`, which is
/// no answer about the backend at all. A component that does not exist yet ends
/// the walk, since what is above it decided the question.
pub(crate) fn chain_leaves_certified(path: &Path) -> Result<bool, StoreError> {
    // Following symlinks: a home reached through a link lives on whatever the link
    // leads to, and that is what could or could not hold an anchor.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut current_path = PathBuf::from("/");
    let mut current = rustix::fs::open("/", flags, Mode::empty())
        .map_err(|error| io_error(Path::new("/"), error.into()))?;
    if backend_refused(certify_held_fd_backend(&current), &current_path)? {
        return Ok(true);
    }
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let child_path = current_path.join(name);
        current = match rustix::fs::openat(&current, name, flags, Mode::empty()) {
            Ok(opened) => opened,
            Err(rustix::io::Errno::NOENT) => return Ok(false),
            Err(error) => return Err(io_error(&child_path, error.into())),
        };
        if backend_refused(certify_held_fd_backend(&current), &child_path)? {
            return Ok(true);
        }
        current_path = child_path;
    }
    Ok(false)
}

fn backend_refused(
    certified: Result<crate::backend::CertifiedLocalBackend, crate::backend::CertificationError>,
    path: &Path,
) -> Result<bool, StoreError> {
    match certified {
        Ok(_) => Ok(false),
        Err(
            crate::backend::CertificationError::UnsupportedPlatform
            | crate::backend::CertificationError::UnsupportedFilesystem,
        ) => Ok(true),
        Err(reason) => Err(StoreError::BackendInspection {
            path: path.to_path_buf(),
            reason,
        }),
    }
}

pub(crate) fn open_authenticated_parent(
    path: &Path,
) -> Result<(OwnedFd, OsString, PathBuf), StoreError> {
    open_parent(path, true)
}

fn open_parent(
    path: &Path,
    certify_ancestors: bool,
) -> Result<(OwnedFd, OsString, PathBuf), StoreError> {
    if !path.is_absolute() {
        return Err(StoreError::InvalidPath(
            "an absolute dedicated store path is required",
        ));
    }
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => names.push(name.to_os_string()),
            Component::ParentDir => {
                return Err(StoreError::InvalidPath("parent traversal is not allowed"));
            }
            Component::CurDir | Component::Prefix(_) => {
                return Err(StoreError::InvalidPath(
                    "only absolute normal path components are allowed",
                ));
            }
        }
    }
    let name = names.pop().ok_or(StoreError::InvalidPath(
        "a dedicated directory with a final component is required",
    ))?;
    let mut current_path = PathBuf::from("/");
    let mut current = rustix::fs::open("/", OPEN_DIRECTORY, Mode::empty())
        .map_err(|error| io_error(Path::new("/"), error.into()))?;
    if certify_ancestors {
        validate_directory_controller(&current, &current_path)?;
    } else {
        validate_directory_controller_structure(&current, &current_path)?;
    }

    for component in names {
        let child_path = current_path.join(&component);
        let entry = rustix::fs::statat(&current, &component, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| io_error(&child_path, error.into()))?;
        let parent_stat =
            rustix::fs::fstat(&current).map_err(|error| io_error(&current_path, error.into()))?;
        validate_binding_policy(&parent_stat, entry.st_uid, &current_path)?;
        if FileType::from_raw_mode(entry.st_mode) != FileType::Directory {
            return Err(StoreError::UnsafeDirectory {
                path: child_path,
                reason: "ancestor is not a no-follow directory",
            });
        }
        let opened = rustix::fs::openat(&current, &component, OPEN_DIRECTORY, Mode::empty())
            .map_err(|error| io_error(&child_path, error.into()))?;
        let opened_stat =
            rustix::fs::fstat(&opened).map_err(|error| io_error(&child_path, error.into()))?;
        require_same_entry(
            &entry,
            &opened_stat,
            &child_path,
            "ancestor binding changed",
        )?;
        if certify_ancestors {
            validate_directory_controller(&opened, &child_path)?;
        } else {
            validate_directory_controller_structure(&opened, &child_path)?;
        }
        current = opened;
        current_path = child_path;
    }
    Ok((current, name, current_path))
}

fn validate_parent_for_creation(fd: &OwnedFd, path: &Path) -> Result<(), StoreError> {
    validate_directory_controller(fd, path)?;
    validate_parent_structure(fd, path)
}

fn validate_parent_structure(fd: &OwnedFd, path: &Path) -> Result<(), StoreError> {
    let stat = rustix::fs::fstat(fd).map_err(|error| io_error(path, error.into()))?;
    validate_directory_controller_structure(fd, path)?;
    if nonowner_write_and_search(raw_mode_u32(stat.st_mode))
        && raw_mode_u32(stat.st_mode) & 0o1000 == 0
    {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "non-sticky parent grants non-owner write and search",
        });
    }
    Ok(())
}

fn validate_directory_controller(fd: &OwnedFd, path: &Path) -> Result<(), StoreError> {
    certify_directory(fd, path)?;
    validate_directory_controller_structure(fd, path)
}

fn validate_directory_controller_structure(fd: &OwnedFd, path: &Path) -> Result<(), StoreError> {
    let stat = rustix::fs::fstat(fd).map_err(|error| io_error(path, error.into()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "ancestor is not a directory",
        });
    }
    let euid = rustix::process::geteuid().as_raw();
    if stat.st_uid != euid && stat.st_uid != 0 {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "ancestor has a foreign non-root owner",
        });
    }
    Ok(())
}

fn validate_binding_policy(
    parent: &rustix::fs::Stat,
    child_uid: u32,
    path: &Path,
) -> Result<(), StoreError> {
    let euid = rustix::process::geteuid().as_raw();
    if parent.st_uid != euid && parent.st_uid != 0 {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "parent has a foreign non-root owner",
        });
    }
    if nonowner_write_and_search(raw_mode_u32(parent.st_mode)) {
        if raw_mode_u32(parent.st_mode) & 0o1000 == 0 {
            return Err(StoreError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: "non-sticky parent grants non-owner write and search",
            });
        }
        if child_uid != euid {
            return Err(StoreError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: "sticky shared parent does not bind an EUID-owned child",
            });
        }
    }
    Ok(())
}

fn nonowner_write_and_search(mode: u32) -> bool {
    mode & 0o030 == 0o030 || mode & 0o003 == 0o003
}

pub(super) fn validate_store_binding(
    parent: &OwnedFd,
    name: &OsString,
    directory: &OwnedFd,
    expected_backend: WalStoreBackend,
    expected_device: u64,
    path: &Path,
    parent_path: &Path,
) -> Result<(), StoreError> {
    validate_directory_controller(parent, parent_path)?;
    validate_directory(directory, path)?;
    let certified = certify_directory(directory, path)?;
    if certified.backend() != expected_backend.local_backend()
        || certified.device() != expected_device
    {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "store backend or device changed",
        });
    }
    let parent_stat =
        rustix::fs::fstat(parent).map_err(|error| io_error(parent_path, error.into()))?;
    let entry = rustix::fs::statat(parent, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|error| io_error(path, error.into()))?;
    validate_binding_policy(&parent_stat, entry.st_uid, parent_path)?;
    let opened = rustix::fs::fstat(directory).map_err(|error| io_error(path, error.into()))?;
    require_same_entry(
        &entry,
        &opened,
        path,
        "opened directory is not the exact store entry",
    )?;
    if FileType::from_raw_mode(entry.st_mode) != FileType::Directory {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "store entry is not a directory",
        });
    }
    Ok(())
}

fn require_same_entry(
    expected: &rustix::fs::Stat,
    actual: &rustix::fs::Stat,
    path: &Path,
    reason: &'static str,
) -> Result<(), StoreError> {
    if expected.st_dev != actual.st_dev
        || expected.st_ino != actual.st_ino
        || FileType::from_raw_mode(expected.st_mode) != FileType::from_raw_mode(actual.st_mode)
    {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason,
        });
    }
    Ok(())
}

pub(crate) const DIRECTORY_ACL_PRESENT_REASON: &str =
    "directory ACL is present or could not be verified absent";
pub(crate) const DIRECTORY_UNSUPPORTED_BACKEND_REASON: &str =
    "directory backend is outside the certified filesystem set";
pub(crate) const DIRECTORY_BACKEND_MISMATCH_REASON: &str =
    "directory backend definitively mismatches the certified contract";

fn require_directory_acl_absent(fd: &OwnedFd, path: &Path) -> Result<(), StoreError> {
    match require_held_fd_acl_absent(fd) {
        Ok(()) => Ok(()),
        Err(crate::backend::CertificationError::AclPresent) => Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: DIRECTORY_ACL_PRESENT_REASON,
        }),
        Err(reason) => Err(StoreError::BackendInspection {
            path: path.to_path_buf(),
            reason,
        }),
    }
}

fn certify_directory(fd: &OwnedFd, path: &Path) -> Result<HeldLocalBackendEvidence, StoreError> {
    require_directory_acl_absent(fd, path)?;
    let duplicate =
        rustix::io::fcntl_dupfd_cloexec(fd, 0).map_err(|error| io_error(path, error.into()))?;
    certify_held_fd(duplicate).map_err(|reason| {
        if reason == crate::backend::CertificationError::UnsupportedFilesystem {
            StoreError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: DIRECTORY_UNSUPPORTED_BACKEND_REASON,
            }
        } else if backend_failure_is_definite(&reason) {
            StoreError::UnsafeDirectory {
                path: path.to_path_buf(),
                reason: DIRECTORY_BACKEND_MISMATCH_REASON,
            }
        } else {
            StoreError::BackendInspection {
                path: path.to_path_buf(),
                reason,
            }
        }
    })
}

fn backend_failure_is_definite(reason: &crate::backend::CertificationError) -> bool {
    matches!(
        reason,
        crate::backend::CertificationError::UnsupportedFilesystem
            | crate::backend::CertificationError::FilesystemMagicMismatch
            | crate::backend::CertificationError::NotDirectory
            | crate::backend::CertificationError::AclPresent
    )
}

pub(crate) fn validate_directory(fd: &OwnedFd, path: &Path) -> Result<(), StoreError> {
    let stat = rustix::fs::fstat(fd).map_err(|error| io_error(path, error.into()))?;
    require_directory_acl_absent(fd, path)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "entry is not a directory",
        });
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "directory is not owned by the effective user",
        });
    }
    if raw_mode_u32(stat.st_mode) & 0o7777 != raw_mode_u32(DIRECTORY_MODE.bits()) {
        return Err(StoreError::UnsafeDirectory {
            path: path.to_path_buf(),
            reason: "directory mode is not exactly 0700",
        });
    }
    Ok(())
}

pub(super) fn validate_entry_binding<Fd: AsFd>(
    directory: &OwnedFd,
    fd: Fd,
    path: &Path,
) -> Result<(), StoreError> {
    validate_entry_binding_named(directory, fd, WAL_FILE_NAME, path)
}

/// The same binding check for an entry this module owns under another name,
/// so a compaction entry is held to the WAL's own standard before it can
/// replace the WAL.
fn validate_entry_binding_named<Fd: AsFd>(
    directory: &OwnedFd,
    fd: Fd,
    name: &str,
    path: &Path,
) -> Result<(), StoreError> {
    let opened = rustix::fs::fstat(fd).map_err(|error| io_error(path, error.into()))?;
    let entry = rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|error| io_error(path, error.into()))?;
    if opened.st_dev != entry.st_dev
        || opened.st_ino != entry.st_ino
        || FileType::from_raw_mode(entry.st_mode) != FileType::RegularFile
    {
        return Err(StoreError::UnsafeWal {
            path: path.to_path_buf(),
            reason: "locked descriptor is not the exact WAL directory entry",
        });
    }
    Ok(())
}

pub(super) fn validate_wal<Fd: AsFd>(
    fd: Fd,
    expected_backend: WalStoreBackend,
    expected_device: u64,
    path: &Path,
) -> Result<(), StoreError> {
    let stat = rustix::fs::fstat(&fd).map_err(|error| io_error(path, error.into()))?;
    match require_held_fd_acl_absent(&fd) {
        Ok(()) => {}
        Err(crate::backend::CertificationError::AclPresent) => {
            return Err(StoreError::UnsafeWal {
                path: path.to_path_buf(),
                reason: "WAL ACL is present or could not be verified absent",
            });
        }
        Err(reason) => {
            return Err(StoreError::BackendInspection {
                path: path.to_path_buf(),
                reason,
            });
        }
    }
    let backend = certify_held_fd_backend(&fd).map_err(|reason| {
        if backend_failure_is_definite(&reason) {
            StoreError::UnsafeWal {
                path: path.to_path_buf(),
                reason: "WAL backend definitively mismatches the certified contract",
            }
        } else {
            StoreError::BackendInspection {
                path: path.to_path_buf(),
                reason,
            }
        }
    })?;
    if backend != expected_backend.local_backend() {
        return Err(StoreError::UnsafeWal {
            path: path.to_path_buf(),
            reason: "WAL backend does not match the certified store backend",
        });
    }
    let device = crate::device::recorded_dev(stat.st_dev).ok_or_else(|| StoreError::UnsafeWal {
        path: path.to_path_buf(),
        reason: "WAL device identity is invalid",
    })?;
    if device != expected_device {
        return Err(StoreError::UnsafeWal {
            path: path.to_path_buf(),
            reason: "WAL device does not match the certified store backend",
        });
    }
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StoreError::UnsafeWal {
            path: path.to_path_buf(),
            reason: "entry is not a regular file",
        });
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(StoreError::UnsafeWal {
            path: path.to_path_buf(),
            reason: "WAL is not owned by the effective user",
        });
    }
    if raw_mode_u32(stat.st_mode) & 0o7777 != raw_mode_u32(WAL_MODE.bits()) {
        return Err(StoreError::UnsafeWal {
            path: path.to_path_buf(),
            reason: "WAL mode is not exactly 0600",
        });
    }
    if stat.st_nlink != 1 {
        return Err(StoreError::UnsafeWal {
            path: path.to_path_buf(),
            reason: "WAL link count is not exactly one",
        });
    }
    Ok(())
}

fn io_error(path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(target_vendor = "apple")]
fn raw_mode_u32(mode: rustix::fs::RawMode) -> u32 {
    u32::from(mode)
}

#[cfg(not(target_vendor = "apple"))]
fn raw_mode_u32(mode: rustix::fs::RawMode) -> u32 {
    mode
}

#[cfg(test)]
mod tests;
