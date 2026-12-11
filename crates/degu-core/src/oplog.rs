use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// One write-ahead intent or final outcome in the append-only operation history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpRecord {
    /// RFC3339 timestamp supplied by the application.
    pub ts: String,
    pub tool_version: String,
    /// Logical command name, such as `clean` or `trash purge`.
    pub command: String,
    pub action: OpAction,
    pub path: PathBuf,
    pub bytes_allocated: u64,
    pub inodes: u64,
    /// Trash path involved in a staged mutation; None when no trash path exists.
    pub trash_entry: Option<PathBuf>,
    /// Groups records associated with one reclamation; None for legacy or
    /// unassociated records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclamation_id: Option<String>,
    /// Object identity used to reconcile this record with filesystem state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_identity: Option<ObjectIdentity>,
    /// Identity of the directory that must hold the restored entry, resolved
    /// through ancestor symlinks at stage time. Absent on legacy records, which
    /// restore refuses because the destination parent cannot be authenticated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_parent: Option<ObjectIdentity>,
    /// Staged by path on a filesystem degu cannot seal, or in a session with no
    /// sealed store. Absent on older records and on sealed ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub moved_by_path: bool,
    /// The staged object's file handle, on a filesystem that gives one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_handle: Option<ObjectHandle>,
    /// The handle of the directory it restores into.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_handle: Option<ObjectHandle>,
    pub outcome: OpOutcome,
}

impl OpRecord {
    /// Whether the object at `path`, whose identity is `actual`, is the one this
    /// record staged.
    ///
    /// A sealed entry cannot change, so anything but the exact identity is a
    /// different object. An entry moved by path can: a job that held the tree open
    /// goes on writing, which moves its ctime, and a network client numbers its
    /// devices for itself. Its file handle does neither, and it comes from the
    /// filesystem with a generation in it, so unlike an inode it does not come back
    /// when the object is gone. Where no handle was to be had, the exact identity
    /// is all there is, marker or not.
    pub fn identifies(&self, actual: &ObjectIdentity, path: &Path) -> bool {
        let Some(expected) = self.expected_identity else {
            return false;
        };
        self.handle_matches(&expected, actual, path)
            .unwrap_or(expected == *actual)
    }

    /// [`Self::identifies`] for a record whose rename may or may not have happened,
    /// which moves the ctime of the object it is about.
    ///
    /// A sealed record can tolerate that, because a WAL stands behind it. A record
    /// moved by path with no handle has nothing else that tells this object from one
    /// holding its inode number since, so it stays exact. After a real rename that
    /// fails, and the entry stays ambiguous, which is what keeps expiry off it.
    pub fn pending_identifies(&self, actual: &ObjectIdentity, path: &Path) -> bool {
        let Some(expected) = self.expected_identity else {
            return false;
        };
        match self.handle_matches(&expected, actual, path) {
            Some(matches) => matches,
            None if self.moved_by_path => expected == *actual,
            None => expected.same_object(actual),
        }
    }

    /// Whether this record vouches for the object at `path` as what it says it is.
    pub fn authorizes(&self, actual: &ObjectIdentity, path: &Path) -> bool {
        match self.outcome {
            OpOutcome::Ok => self.identifies(actual, path),
            OpOutcome::Pending => self.pending_identifies(actual, path),
            OpOutcome::Failed { .. } => false,
        }
    }

    fn handle_matches(
        &self,
        expected: &ObjectIdentity,
        actual: &ObjectIdentity,
        path: &Path,
    ) -> Option<bool> {
        let handle = self.object_handle.as_ref().filter(|_| self.moved_by_path)?;
        Some(expected.kind == actual.kind && ObjectHandle::capture(path).as_ref() == Some(handle))
    }
}

/// An object's handle from `name_to_handle_at`: issued by the filesystem, carrying
/// a generation, and the same on every client and across renames, new children and
/// mode changes. Measured on NFSv4.2 and Lustre across login nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectHandle {
    pub handle_type: i32,
    pub hex: String,
}

impl ObjectHandle {
    /// The handle of what `path` names, without following a final symlink. `None`
    /// where the filesystem has none to give, as overlay does.
    pub fn capture(path: &Path) -> Option<Self> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        handle_of(libc::AT_FDCWD, &path, 0)
    }

    /// The handle of an open directory or file.
    pub fn of_fd<Fd: std::os::fd::AsFd>(fd: &Fd) -> Option<Self> {
        use std::os::fd::AsRawFd;
        handle_of(fd.as_fd().as_raw_fd(), c"", EMPTY_PATH_FLAG)
    }

    /// What tells a directory from a later one at the same path. Its ctime cannot:
    /// that moves with every child, starting with the one this stages. So a handle
    /// if the filesystem gives one, and otherwise its inode and birth time. `None`
    /// means it has neither, and nothing about this directory could be shown later.
    pub fn directory_generation<Fd: std::os::fd::AsFd>(fd: &Fd) -> Option<Self> {
        if handles_disabled(DISABLE_GENERATIONS) {
            return None;
        }
        Self::of_fd(fd).or_else(|| birth_token(fd))
    }
}

/// Set to [`DISABLE_HANDLES`] or [`DISABLE_GENERATIONS`], a debug build behaves as a
/// filesystem that gives no handle, or no handle and no birth time, does. Linux has
/// handles nearly everywhere, and this is how a test reaches the code for where not.
#[cfg(debug_assertions)]
const NO_HANDLES_SEAM: &str = "DEGU_INTEGRATION_TEST_NO_FILE_HANDLES";
const DISABLE_HANDLES: &str = "handles";
const DISABLE_GENERATIONS: &str = "generations";

#[cfg(debug_assertions)]
fn handles_disabled(level: &str) -> bool {
    match std::env::var(NO_HANDLES_SEAM).as_deref() {
        Ok(DISABLE_GENERATIONS) => true,
        Ok(DISABLE_HANDLES) => level == DISABLE_HANDLES,
        _ => false,
    }
}

#[cfg(not(debug_assertions))]
fn handles_disabled(_level: &str) -> bool {
    false
}

const BIRTH_TOKEN_TYPE: i32 = -2;

fn birth_handle(inode: u64, seconds: i64, nanoseconds: u32) -> ObjectHandle {
    ObjectHandle {
        handle_type: BIRTH_TOKEN_TYPE,
        hex: format!("{inode:016x}{seconds:016x}{nanoseconds:08x}"),
    }
}

#[cfg(target_os = "linux")]
fn birth_token<Fd: std::os::fd::AsFd>(fd: &Fd) -> Option<ObjectHandle> {
    use rustix::fs::{AtFlags, StatxFlags, statx};
    let stat = statx(fd, c"", AtFlags::EMPTY_PATH, StatxFlags::BTIME).ok()?;
    StatxFlags::from_bits_retain(stat.stx_mask)
        .contains(StatxFlags::BTIME)
        .then(|| birth_handle(stat.stx_ino, stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec))
}

#[cfg(target_vendor = "apple")]
fn birth_token<Fd: std::os::fd::AsFd>(fd: &Fd) -> Option<ObjectHandle> {
    let stat = rustix::fs::fstat(fd).ok()?;
    Some(birth_handle(
        stat.st_ino,
        stat.st_birthtime,
        u32::try_from(stat.st_birthtime_nsec).ok()?,
    ))
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn birth_token<Fd: std::os::fd::AsFd>(_fd: &Fd) -> Option<ObjectHandle> {
    None
}

#[cfg(target_os = "linux")]
const EMPTY_PATH_FLAG: i32 = libc::AT_EMPTY_PATH;
#[cfg(not(target_os = "linux"))]
const EMPTY_PATH_FLAG: i32 = 0;

#[cfg(target_os = "linux")]
fn handle_of(dir: i32, path: &std::ffi::CStr, flags: i32) -> Option<ObjectHandle> {
    const MAX_HANDLE_BYTES: usize = 128;
    if handles_disabled(DISABLE_HANDLES) {
        return None;
    }
    #[repr(C)]
    struct FileHandle {
        handle_bytes: u32,
        handle_type: i32,
        bytes: [u8; MAX_HANDLE_BYTES],
    }
    let mut handle = FileHandle {
        handle_bytes: MAX_HANDLE_BYTES as u32,
        handle_type: 0,
        bytes: [0; MAX_HANDLE_BYTES],
    };
    let mut mount_id = 0_i32;
    // SAFETY: `path` is a valid C string, and `handle` and `mount_id` are writable
    // for the call. `handle_bytes` states how many bytes the kernel may write.
    let status = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            dir,
            path.as_ptr(),
            &raw mut handle,
            &raw mut mount_id,
            flags,
        )
    };
    if status != 0 {
        return None;
    }
    let bytes = handle.bytes.get(..handle.handle_bytes as usize)?;
    Some(ObjectHandle {
        handle_type: handle.handle_type,
        hex: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
    })
}

/// No platform but Linux has this. A debug build on macOS can stand one in, from the
/// inode and birth time, so the rule that compares handles runs under test there.
#[cfg(not(target_os = "linux"))]
fn handle_of(dir: i32, path: &std::ffi::CStr, _flags: i32) -> Option<ObjectHandle> {
    #[cfg(all(debug_assertions, target_vendor = "apple"))]
    if std::env::var_os("DEGU_INTEGRATION_TEST_FILE_HANDLES").is_some()
        && !handles_disabled(DISABLE_HANDLES)
    {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `stat` is writable storage and `path` a valid C string.
        let status = unsafe {
            if path.is_empty() {
                libc::fstat(dir, stat.as_mut_ptr())
            } else {
                libc::lstat(path.as_ptr(), stat.as_mut_ptr())
            }
        };
        if status != 0 {
            return None;
        }
        // SAFETY: a successful call initialized the structure.
        let stat = unsafe { stat.assume_init() };
        return Some(ObjectHandle {
            handle_type: -1,
            hex: format!("{:x}.{:x}", stat.st_ino, stat.st_birthtime),
        });
    }
    let _ = (dir, path);
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectIdentity {
    pub kind: ObjectKind,
    pub device: u64,
    pub inode: u64,
    pub ctime_seconds: i64,
    pub ctime_nanoseconds: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Directory,
    File,
    Symlink,
    Other,
}

impl ObjectIdentity {
    pub fn capture(path: &Path) -> std::io::Result<Self> {
        let metadata = std::fs::symlink_metadata(path)?;
        Ok(Self::from_metadata(&metadata))
    }

    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        let file_type = metadata.file_type();
        let kind = if file_type.is_dir() {
            ObjectKind::Directory
        } else if file_type.is_file() {
            ObjectKind::File
        } else if file_type.is_symlink() {
            ObjectKind::Symlink
        } else {
            ObjectKind::Other
        };
        Self {
            kind,
            // The log outlives the mount, so this is the number a record holds.
            device: crate::device::recorded(metadata.dev()),
            inode: metadata.ino(),
            ctime_seconds: metadata.ctime(),
            ctime_nanoseconds: metadata.ctime_nsec(),
        }
    }

    pub fn same_object(&self, other: &Self) -> bool {
        self.kind == other.kind && self.device == other.device && self.inode == other.inode
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpAction {
    Trash,
    Purge,
    Restore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpOutcome {
    Pending,
    Ok,
    Failed { reason: String },
}

/// Filesystem-derived state of a pending rename whose final record never
/// made it into the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingState {
    /// Source gone, destination present: the rename completed.
    Moved,
    /// Source present, destination gone: the rename never happened.
    NotMoved,
    /// Both paths exist, so the rename outcome cannot be inferred.
    AmbiguousBothExist,
    /// Both paths are missing, so the rename outcome cannot be inferred.
    AmbiguousBothMissing,
    /// The recorded identity was absent, could not be probed, or no longer
    /// matches the object at its inferred location.
    AmbiguousIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingProbe {
    Missing,
    Present(ObjectIdentity),
    Failed,
}

pub fn reconcile_pending_move(
    source: PendingProbe,
    destination: PendingProbe,
    expected: Option<ObjectIdentity>,
) -> PendingState {
    let probes = PendingMoveProbes {
        source,
        destination,
        expected,
    };
    probes.verify_identity(probes.infer_layout())
}

#[derive(Clone, Copy)]
struct PendingMoveProbes {
    source: PendingProbe,
    destination: PendingProbe,
    expected: Option<ObjectIdentity>,
}

impl PendingMoveProbes {
    fn infer_layout(self) -> PendingState {
        match (self.source.exists(), self.destination.exists()) {
            (Some(false), Some(true)) => PendingState::Moved,
            (Some(true), Some(false)) => PendingState::NotMoved,
            (Some(true), Some(true)) => PendingState::AmbiguousBothExist,
            (Some(false), Some(false)) => PendingState::AmbiguousBothMissing,
            _ => PendingState::AmbiguousIdentity,
        }
    }

    fn verify_identity(self, state: PendingState) -> PendingState {
        match (state, self.source, self.destination, self.expected) {
            (PendingState::Moved, _, PendingProbe::Present(actual), Some(expected))
                if expected.same_object(&actual) =>
            {
                state
            }
            (PendingState::NotMoved, PendingProbe::Present(actual), _, Some(expected))
                if expected == actual =>
            {
                state
            }
            (PendingState::Moved | PendingState::NotMoved, _, _, _) => {
                PendingState::AmbiguousIdentity
            }
            _ => state,
        }
    }
}

impl PendingProbe {
    fn exists(self) -> Option<bool> {
        match self {
            Self::Missing => Some(false),
            Self::Present(_) => Some(true),
            Self::Failed => None,
        }
    }
}

#[cfg(test)]
mod tests;
