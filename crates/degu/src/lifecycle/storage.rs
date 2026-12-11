use anyhow::{Context, Result};
use degu_core::ecosystem::DetectCtx;
use degu_core::finding::Finding;
use degu_core::safety::Guard;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const TRASHROOTS_FILE: &str = "degu/trashroots";
const TRASHROOTS_MAX_BYTES: usize = 1024 * 1024;
const TRASHROOT_RECORD_MAX_BYTES: usize = 64 * 1024;
const STATE_TRASH_NAME: &str = "trash";
const CROSS_DEVICE_TRASH_NAME: &str = ".degu-trash";
const SEALED_STAGING_STORE_NAME: &str = "sealed-staging";

#[cfg(test)]
mod tests;
mod validation;
pub(crate) use validation::ensure_managed_trash_root;
#[cfg(test)]
use validation::ensure_managed_trash_root_with_sync;
pub(crate) use validation::publish_existing_namespace;
use validation::{ensure_state_parent, validate_existing_trash_root};

use super::journal::isolate_partial_tail;

pub(crate) fn trash_dir_state(ctx: &DetectCtx) -> PathBuf {
    ctx.xdg_state().join("degu/trash")
}

pub(crate) fn is_state_trash_root(ctx: &DetectCtx, root: &Path) -> bool {
    let canonical_root = root
        .parent()
        .zip(root.file_name())
        .and_then(|(parent, name)| {
            std::fs::canonicalize(parent)
                .ok()
                .map(|parent| parent.join(name))
        });
    match (std::fs::canonicalize(ctx.xdg_state()), canonical_root) {
        (Ok(state), Some(root)) => state.join("degu/trash") == root,
        _ => trash_dir_state(ctx) == root,
    }
}

pub(crate) fn add_resolved_trash_roots_to_guard(
    ctx: &DetectCtx,
    findings: &[Finding],
    guard: &mut Guard,
) -> Result<()> {
    let mut seen = HashSet::new();
    for finding in findings {
        let root = resolve_trash_dir(ctx, finding.path()).map_err(|reason| {
            anyhow::anyhow!(
                "failed to resolve trash root for {} before guard check: {reason}",
                finding.path().display()
            )
        })?;
        if seen.insert(root.clone()) {
            guard.add(root)?;
        }
    }
    Ok(())
}

pub(crate) fn resolve_trash_dir(
    ctx: &DetectCtx,
    path: &Path,
) -> std::result::Result<PathBuf, String> {
    let state_dir = ensure_state_dir(ctx).map_err(|err| {
        format!(
            "failed to prepare state dir {}: {err}",
            ctx.xdg_state().display()
        )
    })?;
    resolve_trash_dir_with_state(ctx, path, &state_dir, existing_directory)
}

/// Read-only trash routing for sealed admission after mutation-session
/// activation. Unlike the legacy resolver, this never creates the state root.
pub(crate) fn resolve_existing_trash_dir(
    ctx: &DetectCtx,
    path: &Path,
) -> std::result::Result<PathBuf, String> {
    resolve_trash_dir_with_state(ctx, path, &ctx.xdg_state(), existing_directory)
}

/// The trash a clean would route `path` to, for a preview on an account whose
/// state directory a clean has yet to create. See [`prospective_directory`].
pub(crate) fn prospective_trash_dir(
    ctx: &DetectCtx,
    path: &Path,
) -> std::result::Result<PathBuf, String> {
    resolve_trash_dir_with_state(ctx, path, &ctx.xdg_state(), prospective_directory)
}

/// A directory's canonical path and the mount it is on. The caller says which
/// directory failed to resolve; the error says why.
pub(crate) type DirectoryResolution = fn(&Path) -> std::result::Result<(PathBuf, u64), String>;

/// [`DirectoryResolution`] for a directory that has to exist.
pub(crate) fn existing_directory(path: &Path) -> std::result::Result<(PathBuf, u64), String> {
    let canonical = std::fs::canonicalize(path).map_err(|err| err.to_string())?;
    let mount = path_mount_id(&canonical)?;
    Ok((canonical, mount))
}

/// [`DirectoryResolution`] for a directory that may not exist yet: where it
/// resolves once made, and the mount it will be on. That is its nearest
/// existing ancestor, canonical, with the missing names appended, and that
/// ancestor's mount, which is what creating the missing directories produces
/// unless something is put in their way first. A name that is not a plain
/// component is refused rather than resolved.
pub(crate) fn prospective_directory(path: &Path) -> std::result::Result<(PathBuf, u64), String> {
    let mut existing = path;
    let mut missing = Vec::new();
    loop {
        match std::fs::canonicalize(existing) {
            Ok(mut canonical) => {
                let mount = path_mount_id(&canonical)?;
                canonical.extend(missing.iter().rev());
                return Ok((canonical, mount));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
                    return Err(err.to_string());
                };
                missing.push(name);
                existing = parent;
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn resolve_trash_dir_with_state(
    ctx: &DetectCtx,
    path: &Path,
    state_dir: &Path,
    resolve: DirectoryResolution,
) -> std::result::Result<PathBuf, String> {
    let canonical = std::fs::canonicalize(path)
        .map_err(|err| format!("failed to canonicalize {}: {err}", path.display()))?;
    let source_mount = path_mount_id(&canonical)?;
    let mount_owner_anchor = resolve_mount_owner_anchor(&canonical, source_mount)?;
    let (state_dir, state_mount) = resolve(state_dir).map_err(|err| {
        format!(
            "failed to canonicalize existing state dir {}: {err}",
            state_dir.display()
        )
    })?;

    if source_mount == state_mount && state_dir.starts_with(&mount_owner_anchor) {
        return Ok(trash_dir_state(ctx));
    }

    Ok(mount_owner_anchor.join(".degu-trash"))
}

fn ensure_state_dir(ctx: &DetectCtx) -> std::io::Result<PathBuf> {
    let dir = ctx.xdg_state();
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// What a mutation session for this account would stand on, asked without locking
/// or writing, so that `doctor`, `init`, the preview, the review and the mutation
/// all give the one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccountRoute {
    /// An authority exists or can exist, and sealed staging decides per location.
    Sealed,
    /// Everything moves by path, under an authority that records no store.
    ByPath,
    /// Everything moves by path, and no authority could exist here.
    Anchorless,
    /// No authority can exist here, but something staged another way is visible.
    Stranded(String),
}

impl AccountRoute {
    pub(crate) fn stages_by_path(&self) -> bool {
        matches!(self, Self::ByPath | Self::Anchorless)
    }
}

pub(crate) fn account_route(ctx: &DetectCtx) -> AccountRoute {
    use degu_core::activation::SessionRoute;
    match degu_core::activation::current_euid_route(&sealed_staging_store_path(ctx)) {
        SessionRoute::Sealed => AccountRoute::Sealed,
        SessionRoute::ByPath => AccountRoute::ByPath,
        SessionRoute::Stranded(store) => AccountRoute::Stranded(format!(
            "a sealed-staging store exists at {}, but no anchor can exist on this account's filesystems, so nothing can authenticate it",
            store.display()
        )),
        SessionRoute::ByPathAnchorless => match unproven_trash_object(ctx) {
            Some(refusal) => AccountRoute::Stranded(refusal),
            None => AccountRoute::Anchorless,
        },
    }
}

/// The first object in the trash this account cannot show was moved by path.
///
/// With no anchor there is no authority to say what is sealed, and a projection of
/// the WAL that is missing or torn would look exactly like one that names nothing.
/// So the absence of a sealed record proves nothing, and each object has to prove
/// the opposite: an active by-path record naming it, whose identity it carries. A
/// log that cannot be read in full cannot do that, and neither can an old line about
/// a name since reused, which is why this reads each entry's last record only.
///
/// A trash with nothing in it has nothing to prove, so the log is not asked. Purge
/// claims are not objects here: only a session that already passed this makes them.
fn unproven_trash_object(ctx: &DetectCtx) -> Option<String> {
    match trash_roots(ctx).and_then(|roots| listed_objects(&roots)) {
        Ok(objects) => first_unproven(ctx, objects),
        Err(error) => Some(unreadable_trash(&error)),
    }
}

/// The same question of a cross-mount root a clean is about to start using. The
/// session's gate listed the roots this state directory knows of, and this is not
/// one: another state directory may have staged there, or this one's registry may be
/// what got lost. What is in it has to prove itself before anything joins it, since
/// after that this account's own entries are stuck behind it too.
pub(crate) fn unproven_new_root(ctx: &DetectCtx, root: &Path) -> Option<String> {
    let registered = match read_registered_trash_roots(&trashroots_registry(ctx)) {
        Ok(registered) => registered,
        Err(error) => return Some(unreadable_trash(&error)),
    };
    if registered.iter().any(|known| known == root) {
        return None;
    }
    match listed_objects(std::slice::from_ref(&root.to_path_buf())) {
        Ok(objects) => first_unproven(ctx, objects),
        Err(error) => Some(unreadable_trash(&error)),
    }
}

fn unreadable_trash(error: &anyhow::Error) -> String {
    format!("the trash could not be read to rule out sealed entries: {error:#}")
}

fn first_unproven(ctx: &DetectCtx, objects: Vec<PathBuf>) -> Option<String> {
    if objects.is_empty() {
        return None;
    }
    let records = match super::journal::OperationLog::new(ctx).read_strict() {
        Ok(records) => records,
        Err(error) => {
            return Some(format!(
                "the operation log could not be read to rule out sealed entries: {error:#}"
            ));
        }
    };
    let active = super::reconcile::active_trash_state(&records);
    let mut canonical_parents = HashMap::new();
    let by_entry = active
        .indices
        .iter()
        .map(|&index| &records[index])
        .filter_map(|record| {
            let entry = record.trash_entry.as_deref()?;
            Some((canonical_entry(entry, &mut canonical_parents), record))
        })
        .collect::<HashMap<_, _>>();
    objects.into_iter().find_map(|object| {
        let key = canonical_entry(&object, &mut canonical_parents);
        let proven = by_entry
            .get(&key)
            .is_some_and(|record| proves_by_path(record, &object));
        (!proven).then(|| {
            format!(
                "{} is not shown by this account's log to have been staged by path, so it may be sealed, and no anchor can exist on this account's filesystems to authenticate it",
                object.display()
            )
        })
    })
}

fn listed_objects(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut objects = Vec::new();
    for root in roots {
        objects.extend(
            super::trash::Trash::new(root.clone())
                .entries_matching(|_, _| true)
                .with_context(|| format!("failed to list trash in {}", root.display()))?,
        );
    }
    Ok(objects)
}

fn proves_by_path(record: &degu_core::oplog::OpRecord, object: &Path) -> bool {
    record.moved_by_path
        && super::identity::EntryIdentity::capture(object)
            .is_ok_and(|actual| record.authorizes(&actual.oplog_identity(), object))
}

/// The spelling a log line and a directory listing can both be compared in: one may
/// have come through `/var` and the other through what it links to.
fn canonical_entry(entry: &Path, parents: &mut HashMap<PathBuf, PathBuf>) -> PathBuf {
    let (Some(parent), Some(name)) = (entry.parent(), entry.file_name()) else {
        return entry.to_path_buf();
    };
    parents
        .entry(parent.to_path_buf())
        .or_insert_with(|| resolved(parent))
        .join(name)
}

pub(crate) fn sealed_staging_store_path(ctx: &DetectCtx) -> PathBuf {
    ctx.xdg_state().join("degu").join(SEALED_STAGING_STORE_NAME)
}

/// Discover the whole-store authority from the fixed current-EUID anchor, or
/// durably activate the current state-store locator. Once activated, the
/// recorded locator wins over XDG drift and is opened without recreation. Only
/// an authenticated, record-empty anchor whose desired store backend is
/// explicitly unsupported may keep the strict legacy lifecycle dormant.
pub(crate) fn sealed_staging_store_for_mutation(
    ctx: &DetectCtx,
) -> Result<degu_core::activation::MutationStoreActivation> {
    sealed_staging_store_for_mutation_with(ctx, degu_core::activation::activate_current_euid_store)
}

pub(super) fn sealed_staging_store_for_mutation_with<F>(
    ctx: &DetectCtx,
    activate: F,
) -> Result<degu_core::activation::MutationStoreActivation>
where
    F: FnOnce(
        &Path,
    ) -> std::result::Result<
        degu_core::activation::MutationStoreActivation,
        degu_core::activation::StoreActivationError,
    >,
{
    let lexical = sealed_staging_store_path(ctx);
    let lexical_parent = lexical.parent().ok_or_else(|| {
        anyhow::anyhow!("sealed-staging store has no parent: {}", lexical.display())
    })?;
    // Resolve the already-created platform spelling once (notably macOS
    // `/var -> /private/var`); core reopens every resulting component no-follow.
    let parent = std::fs::canonicalize(lexical_parent).with_context(|| {
        format!(
            "failed to canonicalize sealed-staging store parent {}",
            lexical_parent.display()
        )
    })?;
    let desired = parent.join(SEALED_STAGING_STORE_NAME);

    let activation = activate(&desired).map_err(|error| {
        // Nothing has been staged before a store exists, and the doctor's advice
        // to resolve the state does not say that room is what it wants.
        if degu_core::room::ran_out_of_room(&error) {
            return anyhow::Error::new(error)
                .context("no room to set up the sealed-staging store, so nothing was moved");
        }
        // The state is the same one `degu doctor` reports, so say what doctor
        // says. Without this the reader gets two paths and no way forward.
        let remedy = crate::commands::doctor::activation_remedy(&error);
        anyhow::Error::new(error)
            .context(remedy)
            .context("failed to discover or activate the current account sealed-staging store")
    })?;
    if let degu_core::activation::MutationStoreActivation::UnsupportedNeverActivated(lease) =
        &activation
        && lease.holds_no_authority()
        && let Some(refusal) = unproven_trash_object(ctx)
    {
        anyhow::bail!("{refusal}");
    }
    Ok(activation)
}

pub(crate) fn acquire_mutation_lock(ctx: &DetectCtx) -> Result<std::fs::File> {
    let dir = ctx.xdg_state().join("degu");
    ensure_state_parent(&dir)?;
    let path = dir.join("lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        // Owner-only in its own right: the directory above is the published
        // anchor namespace and is not private.
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("failed to open mutation lock {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
            "another degu operation holds the mutation lock (a clean, undo, or purge is running); retry when it finishes"
        ),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(err).with_context(|| format!("failed to lock mutation lock {}", path.display()))
        }
    }
}

/// Cross-mount trash roots this process has locked, until its session ends.
static TRASH_ROOT_LOCKS: std::sync::Mutex<BTreeMap<PathBuf, std::fs::File>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Takes a lock beside a cross-mount trash root, for as long as this session lasts.
///
/// The mutation lock lives in the state directory, and two state directories can
/// route to one `.degu-trash`: an `XDG_STATE_HOME` set per node, say, on a home they
/// all share. What a session assumes of its trash needs a lock they all see. Beside
/// the root rather than in it, where a listing would take it for an object.
pub(crate) fn hold_trash_root_lock(root: &Path) -> Result<()> {
    // One root, however it is spelled: `flock` excludes a second open of the same file
    // even from this process, and a log line and the registry can spell it differently.
    let root = std::fs::canonicalize(root)
        .with_context(|| format!("failed to resolve trash root {}", root.display()))?;
    let mut held = TRASH_ROOT_LOCKS
        .lock()
        .map_err(|_| anyhow::anyhow!("a previous trash root lock attempt panicked"))?;
    if held.contains_key(&root) {
        return Ok(());
    }
    let path = trash_root_lock_path(&root);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .with_context(|| format!("failed to open trash root lock {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {
            held.insert(root, file);
            Ok(())
        }
        Err(std::fs::TryLockError::WouldBlock) => Err(TrashRootBusy(root).into()),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("failed to lock trash root lock {}", path.display()))
        }
    }
}

/// Another session, possibly under another state directory, is working in this root.
#[derive(Debug, thiserror::Error)]
#[error(
    "another degu operation holds the lock on trash root {}; retry when it finishes",
    .0.display()
)]
struct TrashRootBusy(PathBuf);

fn trash_root_lock_path(root: &Path) -> PathBuf {
    let mut name = root.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// The lock anything that changes `root` needs first. A restore, a claim, its rollback,
/// a deletion and housekeeping all count, and when the lock cannot be had they do not
/// happen in that root. Only a cross-mount root has one: the state trash sits under the
/// mutation lock, in the same state directory.
pub(crate) fn require_root_lock(root: &Path) -> Result<()> {
    if root.file_name() == Some(std::ffi::OsStr::new(CROSS_DEVICE_TRASH_NAME)) {
        return hold_trash_root_lock(root);
    }
    Ok(())
}

/// [`require_root_lock`] for the root an entry sits in.
pub(crate) fn require_entry_lock(entry: &Path) -> Result<()> {
    entry.parent().map_or(Ok(()), require_root_lock)
}

/// Lets go of the trash root locks when a mutation session ends.
pub(crate) struct TrashRootLocks(());

#[cfg(test)]
impl TrashRootLocks {
    pub(crate) fn unlocked() -> Self {
        Self(())
    }
}

impl Drop for TrashRootLocks {
    fn drop(&mut self) {
        if let Ok(mut held) = TRASH_ROOT_LOCKS.lock() {
            held.clear();
        }
    }
}

/// Locks every cross-mount root this account has registered, so that a session that
/// only reads or restores there still excludes one working in it from elsewhere.
///
/// Only someone else holding a lock stops the session here. A root that cannot be
/// locked for any other reason, because it is unmounted, read-only or on a filesystem
/// with no `flock`, need not matter to a session that does nothing there. Whatever
/// does something there asks again through [`require_root_lock`] and does not go on.
pub(crate) fn lock_trash_roots(ctx: &DetectCtx) -> Result<TrashRootLocks> {
    let locks = TrashRootLocks(());
    let registered = read_registered_trash_roots(&trashroots_registry(ctx)).unwrap_or_default();
    for root in registered {
        if !root.is_dir() {
            continue;
        }
        if let Err(error) = hold_trash_root_lock(&root) {
            if error.is::<TrashRootBusy>() {
                return Err(error);
            }
            tracing::debug!(
                target: "degu",
                root = %root.display(),
                error = %format!("{error:#}"),
                "trash root could not be locked at session start"
            );
        }
    }
    Ok(locks)
}

pub(crate) fn path_mount_id(path: &Path) -> std::result::Result<u64, String> {
    #[cfg(target_os = "linux")]
    let flags = rustix::fs::OFlags::PATH
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;

    let fd = rustix::fs::open(path, flags, rustix::fs::Mode::empty()).map_err(|error| {
        format!(
            "failed to open mount identity path {}: {error}",
            path.display()
        )
    })?;
    degu_core::staging::forward_mount_id(&fd).map_err(|error| {
        format!(
            "failed to inspect mount identity at {}: {error}",
            path.display()
        )
    })
}

pub(crate) fn resolve_mount_owner_anchor(
    path: &Path,
    mount_id: u64,
) -> std::result::Result<PathBuf, String> {
    resolve_mount_owner_anchor_with(path, mount_id, path_mount_id)
}

fn resolve_mount_owner_anchor_with<F>(
    path: &Path,
    mount_id: u64,
    mut inspect_mount: F,
) -> std::result::Result<PathBuf, String>
where
    F: FnMut(&Path) -> std::result::Result<u64, String>,
{
    let euid = rustix::process::geteuid().as_raw();
    let mut current = path.parent().ok_or_else(|| {
        format!(
            "{} has no parent for cross-device trash anchor",
            path.display()
        )
    })?;
    let mut anchor = None;

    while let Ok(meta) = std::fs::symlink_metadata(current) {
        if !meta.is_dir() {
            break;
        }
        let current_mount = match inspect_mount(current) {
            Ok(mount) => mount,
            Err(_) if anchor.is_some() => break,
            Err(error) => return Err(error),
        };
        if current_mount != mount_id
            || meta.uid() != euid
            || rustix::fs::access(current, rustix::fs::Access::WRITE_OK).is_err()
        {
            break;
        }
        anchor = Some(current.to_path_buf());

        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent;
    }

    anchor.ok_or_else(|| {
        format!(
            "no writable owned same-device anchor found above {}",
            path.display()
        )
    })
}

pub(crate) fn register_trash_root(state_dir: &Path, root: &Path) -> Result<()> {
    register_trash_root_with_sync(state_dir, root, |path| {
        std::fs::File::open(path)?.sync_all()
    })
}

fn register_trash_root_with_sync<F>(state_dir: &Path, root: &Path, mut sync: F) -> Result<()>
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    if !is_registered_trash_root(root) {
        anyhow::bail!(
            "trash root {} must be absolute and end in {CROSS_DEVICE_TRASH_NAME}",
            root.display()
        );
    }
    let root_line = encode_trash_root(root)?;

    let registry = state_dir.join(TRASHROOTS_FILE);
    let registered = read_registered_trash_roots(&registry)?;
    let already_registered = registered.iter().any(|registered| registered == root);

    if let Some(parent) = registry.parent() {
        ensure_state_parent(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        // Owner-only in its own right, like the lock and the operation log:
        // the directory above is the published anchor namespace, and this
        // names every absolute trash root this account uses.
        .mode(0o600)
        .open(&registry)
        .with_context(|| format!("failed to open {}", registry.display()))?;
    isolate_partial_tail(&mut file)
        .with_context(|| format!("failed to inspect {}", registry.display()))?;
    if !already_registered {
        writeln!(file, "{root_line}")
            .with_context(|| format!("failed to write {}", registry.display()))?;
    }
    file.flush()
        .with_context(|| format!("failed to flush {}", registry.display()))?;
    sync(&registry).with_context(|| format!("failed to sync {}", registry.display()))?;
    let parent = registry
        .parent()
        .ok_or_else(|| anyhow::anyhow!("trash registry has no parent: {}", registry.display()))?;
    sync(parent)
        .with_context(|| format!("failed to sync trash registry parent {}", parent.display()))?;
    Ok(())
}

/// Drops one trash root's registration, leaving the root itself and both logs alone.
///
/// Only a registration whose root is absent can be dropped, and absent is narrower
/// than unreachable: `validate_existing_trash_root` answers `None` for `NotFound`
/// alone and returns every other error, so a permission failure or an I/O error
/// refuses here rather than being read as absence. What an absent root holds may
/// still be there — an unmounted filesystem looks exactly like this — so this drops
/// a pointer and claims nothing about what it pointed at.
///
/// Matching is lexical, because a path that is not there cannot be canonicalized and
/// the registry records what was written.
pub(crate) fn forget_trash_root(ctx: &DetectCtx, root: &Path) -> Result<()> {
    // The whole read-modify-write runs under the lock every other mutation takes, so
    // a clean registering a root cannot interleave with this rewrite.
    let _lock = acquire_mutation_lock(ctx)?;
    let registry = trashroots_registry(ctx);
    let registered = read_registered_trash_roots(&registry)?;
    if !registered.iter().any(|candidate| candidate == root) {
        anyhow::bail!(
            "{} is not a registered trash root; 'degu trash list' reaches the ones that are",
            root.display()
        );
    }
    if validate_existing_trash_root(root, CROSS_DEVICE_TRASH_NAME)?.is_some() {
        anyhow::bail!(
            "{} is still there, and its registration is how degu reaches what it holds; purge or undo its entries instead",
            root.display()
        );
    }
    let retained = registered
        .iter()
        .filter(|candidate| candidate.as_path() != root)
        .map(|candidate| encode_trash_root(candidate))
        .collect::<Result<Vec<_>>>()?;
    rewrite_trash_registry(&registry, &retained)
}

/// Replaces the registry with exactly these lines.
///
/// A rewrite is new here: registration only appends, and a torn append is handled by
/// sealing the partial tail on the next write. Removal cannot work that way, so the
/// file is written beside itself, synced, and renamed over, and the directory is
/// synced after so the rename survives too. A run that fails before the rename
/// leaves the old registry untouched.
fn rewrite_trash_registry(registry: &Path, lines: &[String]) -> Result<()> {
    let parent = registry
        .parent()
        .ok_or_else(|| anyhow::anyhow!("trash registry has no parent: {}", registry.display()))?;
    ensure_state_parent(parent)?;
    // One fixed name is enough while the mutation lock is held, and it is created
    // truncating, so a file left by an interrupted rewrite is overwritten rather
    // than read.
    let staging = parent.join("trashroots.rewriting");
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&staging)
            .with_context(|| format!("failed to open {}", staging.display()))?;
        for line in lines {
            writeln!(file, "{line}")
                .with_context(|| format!("failed to write {}", staging.display()))?;
        }
        file.flush()
            .with_context(|| format!("failed to flush {}", staging.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", staging.display()))?;
    }
    std::fs::rename(&staging, registry).with_context(|| {
        format!(
            "failed to replace {} with {}",
            registry.display(),
            staging.display()
        )
    })?;
    std::fs::File::open(parent)
        .and_then(|parent| parent.sync_all())
        .with_context(|| format!("failed to sync trash registry parent {}", parent.display()))?;
    Ok(())
}

fn encode_trash_root(root: &Path) -> Result<String> {
    let encoded = root
        .to_str()
        .with_context(|| format!("trash root {} is not valid UTF-8", root.display()))?;
    serde_json::to_string(encoded).map_err(Into::into)
}

/// Why a listing or purge plan may not account for everything this account staged.
///
/// `trash_roots` enumerates the current state directory and its registry, while an
/// activated store is recorded against an anchor the account database names. Point
/// the state directory elsewhere and the two part company: the listing is complete
/// for what it enumerated and empty for what the account actually staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreCoverage {
    /// Either no store is activated, or the recorded one is this environment's.
    Complete,
    /// A store is activated somewhere this environment does not enumerate.
    Elsewhere,
    /// The selector could not answer. Not the same as complete, and not to be
    /// reported as it.
    Unknown,
}

impl StoreCoverage {
    pub(crate) fn is_complete(self) -> bool {
        self == Self::Complete
    }

    /// What an incomplete view has to say about itself. Kept beside the answer so
    /// every surface that shows staged entries says the same thing about coverage.
    pub(crate) fn note(self) -> Option<&'static str> {
        match self {
            Self::Complete => None,
            Self::Elsewhere => Some(
                "this account's activated sealed-staging store is not the one this state directory holds, so what follows covers only the trash this environment enumerates; run 'degu doctor' for the recorded authority, and use the state directory the store was activated against to reach its entries",
            ),
            Self::Unknown => Some(
                "this account's authority could not be read, so whether what follows covers everything it staged is unknown rather than settled; run 'degu doctor' before treating an empty result as an empty account",
            ),
        }
    }

    /// What a view with no rows may say instead of calling the trash empty.
    ///
    /// Only a complete view can make that claim. The note above says why this one
    /// is not complete, and an empty-trash line under it would take that back.
    pub(crate) fn unverified_empty(self) -> Option<&'static str> {
        match self {
            Self::Complete => None,
            Self::Elsewhere | Self::Unknown => Some(
                "No staged entries were found in this listing; that does not show this account's trash is empty.",
            ),
        }
    }
}

/// Asked of the anchor a mutation would open, which is the store staging reaches.
///
/// The comparison is against the locator the activation authenticated, not against
/// a file's presence: a `store.activation` copied into another state directory
/// would satisfy presence while naming a store that is not there.
pub(crate) fn activated_store_coverage(ctx: &DetectCtx) -> StoreCoverage {
    let readiness = match degu_core::activation::check_current_euid_mutation_readiness() {
        Ok(readiness) => readiness,
        // These two say no authority has been established, so there is no store
        // this environment could be missing. Every other refusal leaves the
        // question open, and an open question is not coverage.
        Err(
            degu_core::activation::StoreActivationError::NoAuthority { .. }
            | degu_core::activation::StoreActivationError::SelfInitializationRequired,
        ) => return StoreCoverage::Complete,
        Err(_) => return StoreCoverage::Unknown,
    };
    let Some(recorded) = readiness.store() else {
        return StoreCoverage::Complete;
    };
    if holds_the_recorded_store(recorded, ctx) {
        StoreCoverage::Complete
    } else {
        StoreCoverage::Elsewhere
    }
}

/// The state directory an activated store belongs to.
///
/// A store locator is `<state>/degu/sealed-staging`, so its state directory is two
/// levels up. Named once because two answers depend on it: whether this environment
/// holds the store, and which directory `degu doctor` should send a reader to.
pub(crate) fn state_home_of(store: &Path) -> Option<&Path> {
    store.parent().and_then(Path::parent)
}

/// Whether two spellings name the same directory, as far as the filesystem can say.
///
/// An unresolvable path compares as itself, so a directory that is gone still equals
/// its own spelling rather than silently matching another.
pub(crate) fn same_directory(left: &Path, right: &Path) -> bool {
    resolved(left) == resolved(right)
}

/// Whether this environment's state directory is the one the recorded store lives
/// under.
///
/// The state directories are compared, not the store paths: a `sealed-staging`
/// symlinked at the recorded store resolves to the same file while the trash this
/// environment enumerates is still a different directory — and coverage is about
/// the trash. A state directory that is itself a symlink to the recorded one does
/// enumerate that trash, which is why the comparison resolves the directory and
/// then rebuilds the store path lexically.
fn holds_the_recorded_store(recorded: &Path, ctx: &DetectCtx) -> bool {
    let Some(recorded_state) = state_home_of(recorded) else {
        return false;
    };
    same_directory(recorded_state, &ctx.xdg_state())
}

fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn trash_roots(ctx: &DetectCtx) -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    let state = trash_dir_state(ctx);
    match validate_existing_trash_root(&state, STATE_TRASH_NAME)? {
        Some(root) => {
            seen.insert(root.canonical);
            roots.push(root.lexical);
        }
        None => {
            // A never-created state root cannot alias another; keep its lexical
            // path so enumeration still probes the expected location.
            roots.push(state);
        }
    }

    for root in read_registered_trash_roots(&trashroots_registry(ctx))? {
        match validate_existing_trash_root(&root, CROSS_DEVICE_TRASH_NAME)? {
            Some(validated) => {
                if seen.insert(validated.canonical) {
                    roots.push(validated.lexical);
                }
            }
            // Absent is not the same as gone: a filesystem that is not mounted
            // looks exactly like this, and what the root holds may still be there.
            // So the warning says what degu can see and names both ways forward.
            None => tracing::warn!(
                target: "degu",
                root = %root.display(),
                "registered trash root is not there; reconnect the filesystem it is on to reach what it holds, or 'degu trash forget' the registration once it is no longer needed"
            ),
        }
    }

    Ok(roots)
}

fn read_registered_trash_roots(registry: &Path) -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    let limits =
        super::records::StateReadLimits::new(TRASHROOTS_MAX_BYTES, TRASHROOT_RECORD_MAX_BYTES);
    super::records::visit_bounded_state_lines(registry, limits, |line_no, line| {
        let line = std::str::from_utf8(line).with_context(|| {
            format!(
                "failed to read {}: trash registry line {line_no} is not valid UTF-8",
                registry.display()
            )
        })?;
        roots.push(parse_registered_trash_root(line, registry, line_no)?);
        Ok(())
    })?;
    Ok(roots)
}

fn parse_registered_trash_root(line: &str, registry: &Path, line_no: usize) -> Result<PathBuf> {
    let (root, legacy) = match serde_json::from_str::<PathBuf>(line) {
        Ok(root) => (root, false),
        Err(_) => (PathBuf::from(line), true),
    };
    if !is_registered_trash_root(&root) {
        anyhow::bail!(
            "failed to read {}: corrupt trash registry line {line_no}",
            registry.display()
        );
    }
    if legacy {
        tracing::warn!(
            target: "degu",
            path = %registry.display(),
            line = line_no,
            "using legacy unquoted trash registry line"
        );
    }
    Ok(root)
}

fn is_registered_trash_root(root: &Path) -> bool {
    root.is_absolute() && root.file_name() == Some(std::ffi::OsStr::new(CROSS_DEVICE_TRASH_NAME))
}

fn trashroots_registry(ctx: &DetectCtx) -> PathBuf {
    ctx.xdg_state().join(TRASHROOTS_FILE)
}
