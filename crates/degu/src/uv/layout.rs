//! The uv releases whose ordinary `cache prune` this build has read, and the
//! cache buckets each of them names.
//!
//! A release is accepted only when three things were read in its source and
//! match what [`crate::uv::root`] verifies and [`crate::uv::plan`] parses: the
//! buckets `CacheBucket::iter` yields, because prune removes every other
//! top-level directory; the buckets prune walks; and the summary it prints.
//! From 0.11.21 through 0.12.5 the last two do not change, so a layout is the
//! list of bucket names and the first release that uses it.

use crate::uv::UvVersion;

/// Before this release prune removed what a link in the cache pointed at
/// (through 0.11.19), or removed `python-v0` as an unused bucket (0.11.20).
pub(crate) const FIRST_AUDITED_UV: UvVersion = UvVersion::new(0, 11, 21);
/// 0.12.6 prints the removed size in another form, and 0.12.8 prunes a
/// `files-v0` bucket that the cache-root proof does not verify.
pub(crate) const LAST_AUDITED_UV: UvVersion = UvVersion::new(0, 12, 5);

const FIRST_WITHOUT_LINK_FOLLOWING: UvVersion = UvVersion::new(0, 11, 20);

/// Present in every audited layout, and created with the cache. A root
/// without it is not a cache these releases made.
pub(crate) const SCAFFOLD_BUCKET: &str = "sdists-v9";

/// Ordinary, non-`--ci` prune descends into these buckets: source pruning and
/// reference collection walk sdists/wheels; prune directly reads environments
/// and archives. The remaining known buckets are recognized but not traversed.
pub(crate) const TRAVERSED_BUCKETS: [&str; 4] =
    ["sdists-v9", "wheels-v6", "archive-v0", "environments-v2"];

/// The `CacheBucket::to_str` values of one run of releases. A present bucket
/// must be a real, private directory even when prune does not descend into it.
#[derive(Debug)]
pub(crate) struct PruneLayout {
    first: UvVersion,
    buckets: [&'static str; 12],
}

impl PruneLayout {
    pub(crate) fn buckets(&self) -> &[&'static str] {
        &self.buckets
    }

    pub(crate) fn names(&self, directory: &str) -> bool {
        self.buckets.contains(&directory)
    }
}

/// Ordered by first release. Each list was read at the tag named beside it,
/// and the lists of every tag between two entries were compared with the
/// earlier one.
const LAYOUTS: [PruneLayout; 3] = [
    // 0.11.21 through 0.11.26.
    layout(UvVersion::new(0, 11, 21), "flat-index-v2", "simple-v21"),
    // 0.11.27 through 0.11.29.
    layout(UvVersion::new(0, 11, 27), "flat-index-v3", "simple-v22"),
    // 0.11.30 through 0.12.5, read at 507230998c9541d67814b57463ac00e454ff6991
    // (tag 0.12.3).
    layout(UvVersion::new(0, 11, 30), "flat-index-v4", "simple-v24"),
];

const fn layout(first: UvVersion, flat_index: &'static str, simple: &'static str) -> PruneLayout {
    PruneLayout {
        first,
        buckets: [
            "sdists-v9",
            flat_index,
            "git-v0",
            "interpreter-v4",
            simple,
            "wheels-v6",
            "archive-v0",
            "builds-v0",
            "environments-v2",
            "python-v0",
            "binaries-v0",
            "osv-v0",
        ],
    }
}

/// Why a release that answered the version probe still cannot be pruned.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum UnauditedUv {
    #[error(
        "uv {found} removes what a link in its cache points at, which may lie outside the cache; this build prunes with uv {FIRST_AUDITED_UV} through {LAST_AUDITED_UV}"
    )]
    FollowsLinks { found: UvVersion },
    #[error(
        "uv {found} removes its own `python-v0` bucket as unused; this build prunes with uv {FIRST_AUDITED_UV} through {LAST_AUDITED_UV}"
    )]
    RemovesPythonBucket { found: UvVersion },
    #[error(
        "uv {found} is later than uv {LAST_AUDITED_UV}, the last release whose prune this build has read; from 0.12.6 uv reports what it removed in another form"
    )]
    Later { found: UvVersion },
}

pub(crate) fn audited_layout(version: UvVersion) -> Result<&'static PruneLayout, UnauditedUv> {
    if version < FIRST_WITHOUT_LINK_FOLLOWING {
        return Err(UnauditedUv::FollowsLinks { found: version });
    }
    if version < FIRST_AUDITED_UV {
        return Err(UnauditedUv::RemovesPythonBucket { found: version });
    }
    if version > LAST_AUDITED_UV {
        return Err(UnauditedUv::Later { found: version });
    }
    Ok(LAYOUTS
        .iter()
        .rev()
        .find(|layout| layout.first <= version)
        .expect("the first layout starts at the first audited release"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buckets(major: u64, minor: u64, patch: u64) -> Vec<&'static str> {
        audited_layout(UvVersion::new(major, minor, patch))
            .unwrap()
            .buckets()
            .to_vec()
    }

    /// Each boundary is the release that renamed a bucket upstream. A layout
    /// one release too early or too late leaves a directory uv removes
    /// unverified, so both sides of every boundary are pinned.
    #[test]
    fn layout_changes_at_each_boundary() {
        for (last_before, first_after, flat_index, simple) in [
            ((0, 11, 26), (0, 11, 27), "flat-index-v3", "simple-v22"),
            ((0, 11, 29), (0, 11, 30), "flat-index-v4", "simple-v24"),
        ] {
            let before = buckets(last_before.0, last_before.1, last_before.2);
            let after = buckets(first_after.0, first_after.1, first_after.2);
            assert!(!before.contains(&flat_index) && !before.contains(&simple));
            assert!(after.contains(&flat_index) && after.contains(&simple));
        }
        assert!(buckets(0, 11, 21).contains(&"simple-v21"));
        assert_eq!(buckets(0, 11, 33), buckets(0, 12, 5));
        assert_eq!(buckets(0, 12, 0), buckets(0, 12, 3));
    }

    #[test]
    fn every_layout_holds_what_prune_walks() {
        for layout in &LAYOUTS {
            assert!(layout.names(SCAFFOLD_BUCKET));
            for traversed in TRAVERSED_BUCKETS {
                assert!(layout.names(traversed), "{traversed} in {layout:?}");
            }
        }
        assert!(LAYOUTS.is_sorted_by(|earlier, later| earlier.first < later.first));
        assert_eq!(LAYOUTS[0].first, FIRST_AUDITED_UV);
    }

    #[test]
    fn refusal_names_the_difference() {
        assert_eq!(
            audited_layout(UvVersion::new(0, 11, 19)).unwrap_err(),
            UnauditedUv::FollowsLinks {
                found: UvVersion::new(0, 11, 19)
            }
        );
        assert_eq!(
            audited_layout(UvVersion::new(0, 11, 20)).unwrap_err(),
            UnauditedUv::RemovesPythonBucket {
                found: UvVersion::new(0, 11, 20)
            }
        );
        let later = audited_layout(UvVersion::new(0, 12, 6)).unwrap_err();
        assert_eq!(
            later,
            UnauditedUv::Later {
                found: UvVersion::new(0, 12, 6)
            }
        );
        assert_eq!(
            later.to_string(),
            "uv 0.12.6 is later than uv 0.12.5, the last release whose prune this build has read; from 0.12.6 uv reports what it removed in another form"
        );
        assert!(audited_layout(UvVersion::new(1, 0, 0)).is_err());
    }
}
