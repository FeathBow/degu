//! Whether checking a tree in memory is safe to attempt right now.
//!
//! The check needs memory in proportion to the tree. An allocator counting
//! requested bytes measured a peak of 0.9 to 1.3 KiB per entry across trees of
//! 10,000 to 100,000 entries, short and long paths and all-directory trees alike,
//! so `HeldTreeLimits`' 100,000 entries came to 84 to 122 MiB. Asking for more
//! than the process may have does not reliably return an error: a cgroup limit
//! can end in the kernel killing this process or a job beside it. So the room is
//! looked up first, and refusing leaves the purge to wait for disk room instead.

/// Above the worst measured 1.3 KiB, for allocator overhead the count leaves out.
const BYTES_PER_ENTRY: u64 = 1536;
/// What the walk needs regardless of the tree's size.
const BASE_BYTES: u64 = 8 * 1024 * 1024;

#[cfg(test)]
std::thread_local! {
    /// Stands in for what the host reports, so a test can say there is no memory.
    pub(crate) static MEMORY_HEADROOM: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// A host that reports nothing has told us of no limit, and the check's own
/// cost is bounded by `HeldTreeLimits`, so that answer lets it run.
pub(super) fn resident_check_fits(entries: u64) -> bool {
    #[cfg(test)]
    let reported = MEMORY_HEADROOM
        .with(std::cell::Cell::get)
        .or_else(headroom_bytes);
    #[cfg(not(test))]
    let reported = headroom_bytes();
    reported.is_none_or(|headroom| needed_bytes(entries) <= headroom)
}

fn needed_bytes(entries: u64) -> u64 {
    entries
        .saturating_mul(BYTES_PER_ENTRY)
        .saturating_add(BASE_BYTES)
}

#[cfg(target_os = "linux")]
fn headroom_bytes() -> Option<u64> {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let available = read("/proc/meminfo").and_then(|text| meminfo_available(&text));
    let cgroup = read("/proc/self/cgroup").and_then(|text| {
        cgroup_headroom(&text, |path| {
            std::fs::read_to_string(std::path::Path::new("/sys/fs/cgroup").join(path)).ok()
        })
    });
    let address_space = address_space_headroom(read("/proc/self/statm").as_deref());
    [available, cgroup, address_space]
        .into_iter()
        .flatten()
        .min()
}

#[cfg(not(target_os = "linux"))]
fn headroom_bytes() -> Option<u64> {
    None
}

#[cfg(any(target_os = "linux", test))]
fn meminfo_available(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let kib = line.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(kib.saturating_mul(1024))
}

/// The tightest limit on this process's cgroup or any cgroup above it, in the
/// unified or the legacy hierarchy, counting page cache as room because the kernel
/// reclaims it before it kills anything.
#[cfg(any(target_os = "linux", test))]
fn cgroup_headroom(
    membership: &str,
    read: impl Fn(&std::path::Path) -> Option<String>,
) -> Option<u64> {
    let mut tightest = None;
    for line in membership.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (root, limit, usage, cache) = if controllers.is_empty() {
            ("", "memory.max", "memory.current", "file")
        } else if controllers.split(',').any(|name| name == "memory") {
            (
                "memory",
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                "total_cache",
            )
        } else {
            continue;
        };
        let leaf = std::path::Path::new(root).join(path.trim_start_matches('/'));
        for directory in leaf.ancestors() {
            let room = (|| {
                let limit = read(&directory.join(limit))?.trim().parse::<u64>().ok()?;
                let usage = read(&directory.join(usage))?.trim().parse::<u64>().ok()?;
                let cache = read(&directory.join("memory.stat"))
                    .and_then(|stat| stat_field(&stat, cache))
                    .unwrap_or(0);
                Some(limit.saturating_sub(usage.saturating_sub(cache)))
            })();
            if let Some(room) = room {
                tightest = Some(tightest.map_or(room, |seen: u64| seen.min(room)));
            }
        }
    }
    tightest
}

#[cfg(any(target_os = "linux", test))]
fn stat_field(stat: &str, name: &str) -> Option<u64> {
    stat.lines().find_map(|line| {
        let (key, value) = line.split_once(' ')?;
        (key == name).then(|| value.trim().parse().ok()).flatten()
    })
}

/// `ulimit -v`, common on login nodes, makes an allocation fail and the process
/// abort. Nothing durable has happened by then, but it is still no way to refuse.
#[cfg(target_os = "linux")]
fn address_space_headroom(statm: Option<&str>) -> Option<u64> {
    let limit = rustix::process::getrlimit(rustix::process::Resource::As).current?;
    let pages = statm?.split_whitespace().next()?.parse::<u64>().ok()?;
    // SAFETY: querying the page size takes no pointers.
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    let used = pages.saturating_mul(page);
    Some(limit.saturating_sub(used))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn files(entries: &[(&str, &str)]) -> impl Fn(&Path) -> Option<String> + use<> {
        let files = entries
            .iter()
            .map(|(path, text)| (PathBuf::from(path), (*text).to_owned()))
            .collect::<BTreeMap<_, _>>();
        move |path| files.get(path).cloned()
    }

    #[test]
    fn ceiling_within_budget() {
        // The worst measurement at the entry ceiling has to clear the estimate.
        assert!(needed_bytes(100_000) > 122 * 1024 * 1024);
        MEMORY_HEADROOM.with(|room| room.set(Some(needed_bytes(100_000))));
        assert!(resident_check_fits(100_000));
        assert!(!resident_check_fits(100_001));
        MEMORY_HEADROOM.with(|room| room.set(None));
    }

    #[test]
    fn meminfo_reads_available() {
        let text = "MemTotal: 100 kB\nMemFree: 2 kB\nMemAvailable:   50 kB\n";
        assert_eq!(meminfo_available(text), Some(50 * 1024));
        assert_eq!(meminfo_available("MemTotal: 100 kB\n"), None);
        assert_eq!(meminfo_available("MemAvailable: lots kB\n"), None);
    }

    #[test]
    fn unified_counts_ancestors() {
        let read = files(&[
            ("user/job/memory.max", "max\n"),
            ("user/job/memory.current", "900\n"),
            ("user/memory.max", "1000\n"),
            ("user/memory.current", "950\n"),
            ("user/memory.stat", "anon 500\nfile 200\n"),
        ]);
        // The leaf says unlimited, and the parent's limit still binds: 1000
        // minus the 750 that page cache cannot give back.
        assert_eq!(cgroup_headroom("0::/user/job\n", read), Some(250));
    }

    #[test]
    fn legacy_reads_memory() {
        let read = files(&[
            ("memory/slurm/memory.limit_in_bytes", "1000\n"),
            ("memory/slurm/memory.usage_in_bytes", "900\n"),
            ("memory/slurm/memory.stat", "cache 1\ntotal_cache 300\n"),
        ]);
        let membership = "4:cpu,cpuacct:/other\n3:memory:/slurm\n";
        assert_eq!(cgroup_headroom(membership, read), Some(400));
    }

    #[test]
    fn no_limit_reports() {
        let read = files(&[("memory.max", "max\n"), ("memory.current", "9\n")]);
        assert_eq!(cgroup_headroom("0::/\n", read), None);
        assert_eq!(cgroup_headroom("", files(&[])), None);
    }

    #[test]
    fn usage_over_limit() {
        let read = files(&[("memory.max", "10\n"), ("memory.current", "20\n")]);
        assert_eq!(cgroup_headroom("0::/\n", read), Some(0));
    }
}
