//! The uv releases whose ordinary `cache prune` this build has read, and the
//! cache buckets each of them names.
//!
//! A release is accepted only when three things were read in its source and
//! match what [`crate::uv::root`] verifies and [`crate::uv::plan`] parses: the
//! buckets `CacheBucket::iter` yields, because prune removes every other
//! top-level directory; the buckets prune walks or empties; and the summary it
//! prints. A layout is those bucket names and the first release that uses them.

use crate::uv::UvVersion;

/// Before this release prune removed what a link in the cache pointed at
/// (through 0.11.19), or removed `python-v0` as an unused bucket (0.11.20).
pub(crate) const FIRST_AUDITED_UV: UvVersion = UvVersion::new(0, 11, 21);
/// The newest release that had been published when the layouts were read.
pub(crate) const LAST_AUDITED_UV: UvVersion = UvVersion::new(0, 13, 14);

const FIRST_WITHOUT_LINK_FOLLOWING: UvVersion = UvVersion::new(0, 11, 20);

const ARCHIVE: &str = "archive-v0";
const BUILDS: &str = "builds-v0";
const ENVIRONMENTS: &str = "environments-v2";
const BINARIES: &str = "binaries-v0";
const FILES: &str = "files-v0";

/// The `CacheBucket::to_str` values of one run of releases, and which of them
/// its ordinary, non-`--ci` prune enters. A present bucket must be a real,
/// private directory even when prune does not descend into it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PruneLayout {
    first: UvVersion,
    sdists: &'static str,
    flat_index: &'static str,
    git: &'static str,
    interpreter: &'static str,
    simple: &'static str,
    wheels: &'static str,
    python: &'static str,
    osv: &'static str,
    /// From 0.12.8 the cache has a `files-v0` bucket, and prune removes the
    /// files in it that nothing else links to.
    files: bool,
    /// From 0.12.24 prune empties `builds-v0`.
    empties_builds: bool,
}

impl PruneLayout {
    pub(crate) fn buckets(&self) -> Vec<&'static str> {
        let mut buckets = vec![
            self.sdists,
            self.flat_index,
            self.git,
            self.interpreter,
            self.simple,
            self.wheels,
            ARCHIVE,
            BUILDS,
            ENVIRONMENTS,
            self.python,
            BINARIES,
            self.osv,
        ];
        if self.files {
            buckets.push(FILES);
        }
        buckets
    }

    pub(crate) fn names(&self, directory: &str) -> bool {
        self.buckets().contains(&directory)
    }

    /// Source pruning and reference collection walk sdists and wheels; prune
    /// reads environments and archives directly, and in later releases the
    /// files and builds buckets. The other buckets are recognised and left
    /// alone.
    pub(crate) fn walks(&self, directory: &str) -> bool {
        directory == self.sdists
            || directory == self.wheels
            || directory == ARCHIVE
            || directory == ENVIRONMENTS
            || (self.files && directory == FILES)
            || (self.empties_builds && directory == BUILDS)
    }

    /// Created with the cache. A root without it is not a cache this release
    /// made.
    pub(crate) fn scaffold(&self) -> &'static str {
        self.sdists
    }
}

const FIRST_LAYOUT: PruneLayout = PruneLayout {
    first: FIRST_AUDITED_UV,
    sdists: "sdists-v9",
    flat_index: "flat-index-v2",
    git: "git-v0",
    interpreter: "interpreter-v4",
    simple: "simple-v21",
    wheels: "wheels-v6",
    python: "python-v0",
    osv: "osv-v0",
    files: false,
    empties_builds: false,
};

/// Ordered by first release; each entry states what changed from the one
/// before it. The bucket list of every tag from the first to the last audited
/// release was compared with its entry, and prune was read at each tag where
/// its source differs from the tag before.
const LAYOUTS: [PruneLayout; 12] = {
    let a = FIRST_LAYOUT;
    let b = PruneLayout {
        first: UvVersion::new(0, 11, 27),
        flat_index: "flat-index-v3",
        simple: "simple-v22",
        ..a
    };
    // Read at 507230998c9541d67814b57463ac00e454ff6991 (tag 0.12.3).
    let c = PruneLayout {
        first: UvVersion::new(0, 11, 30),
        flat_index: "flat-index-v4",
        simple: "simple-v24",
        ..b
    };
    let d = PruneLayout {
        first: UvVersion::new(0, 12, 8),
        files: true,
        ..c
    };
    let e = PruneLayout {
        first: UvVersion::new(0, 12, 13),
        flat_index: "flat-index-v5",
        simple: "simple-v25",
        ..d
    };
    let f = PruneLayout {
        first: UvVersion::new(0, 12, 19),
        git: "git-v1",
        ..e
    };
    let g = PruneLayout {
        first: UvVersion::new(0, 12, 24),
        empties_builds: true,
        ..f
    };
    let h = PruneLayout {
        first: UvVersion::new(0, 13, 0),
        sdists: "sdists-v10",
        flat_index: "flat-index-v6",
        simple: "simple-v26",
        wheels: "wheels-v7",
        python: "python-v1",
        osv: "osv-v1",
        ..g
    };
    let i = PruneLayout {
        first: UvVersion::new(0, 13, 2),
        flat_index: "flat-index-v7",
        simple: "simple-v27",
        ..h
    };
    let j = PruneLayout {
        first: UvVersion::new(0, 13, 8),
        interpreter: "interpreter-v5",
        ..i
    };
    let k = PruneLayout {
        first: UvVersion::new(0, 13, 9),
        sdists: "sdists-v11",
        git: "git-v2",
        simple: "simple-v28",
        wheels: "wheels-v8",
        ..j
    };
    let l = PruneLayout {
        first: UvVersion::new(0, 13, 10),
        interpreter: "interpreter-v6",
        ..k
    };
    [a, b, c, d, e, f, g, h, i, j, k, l]
};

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
        "uv {found} is later than uv {LAST_AUDITED_UV}, the last release whose prune this build has read; a later release may name its cache buckets differently or prune more of them"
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

    fn at(major: u64, minor: u64, patch: u64) -> &'static PruneLayout {
        audited_layout(UvVersion::new(major, minor, patch)).unwrap()
    }

    /// Each boundary is the release that renamed or added a bucket upstream. A
    /// layout one release too early or too late leaves a directory uv removes
    /// unverified, so both sides of every boundary are pinned by a name that
    /// only one side has.
    #[test]
    fn layout_changes_at_each_boundary() {
        for (last_before, first_after, only_after) in [
            ((0, 11, 26), (0, 11, 27), "simple-v22"),
            ((0, 11, 29), (0, 11, 30), "simple-v24"),
            ((0, 12, 7), (0, 12, 8), "files-v0"),
            ((0, 12, 12), (0, 12, 13), "simple-v25"),
            ((0, 12, 18), (0, 12, 19), "git-v1"),
            ((0, 12, 24), (0, 13, 0), "sdists-v10"),
            ((0, 13, 1), (0, 13, 2), "simple-v27"),
            ((0, 13, 7), (0, 13, 8), "interpreter-v5"),
            ((0, 13, 8), (0, 13, 9), "sdists-v11"),
            ((0, 13, 9), (0, 13, 10), "interpreter-v6"),
        ] {
            let before = at(last_before.0, last_before.1, last_before.2);
            let after = at(first_after.0, first_after.1, first_after.2);
            assert!(!before.names(only_after), "{only_after} before");
            assert!(after.names(only_after), "{only_after} after");
        }
        assert!(at(0, 11, 21).names("simple-v21"));
        assert_eq!(at(0, 11, 33), at(0, 12, 7));
        assert_eq!(at(0, 13, 10), at(0, 13, 14));
    }

    /// What prune enters decides what the cache-root proof walks. The files
    /// bucket is entered from the release that adds it and the builds bucket
    /// from 0.12.24, with the same names on both sides of that release.
    #[test]
    fn walked_buckets_follow_the_release() {
        for layout in &LAYOUTS {
            for walked in [layout.scaffold(), layout.wheels, ARCHIVE, ENVIRONMENTS] {
                assert!(layout.names(walked) && layout.walks(walked), "{walked}");
            }
            for left_alone in [layout.simple, layout.git, layout.python, BINARIES] {
                assert!(layout.names(left_alone) && !layout.walks(left_alone));
            }
        }
        assert!(!at(0, 12, 7).walks(FILES) && at(0, 12, 8).walks(FILES));
        assert!(!at(0, 12, 23).walks(BUILDS) && at(0, 12, 24).walks(BUILDS));
        assert_eq!(at(0, 12, 23).buckets(), at(0, 12, 24).buckets());
        assert!(at(0, 13, 14).walks("sdists-v11") && !at(0, 13, 14).walks("sdists-v9"));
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
        let later = audited_layout(UvVersion::new(0, 13, 15)).unwrap_err();
        assert_eq!(
            later,
            UnauditedUv::Later {
                found: UvVersion::new(0, 13, 15)
            }
        );
        assert_eq!(
            later.to_string(),
            "uv 0.13.15 is later than uv 0.13.14, the last release whose prune this build has read; a later release may name its cache buckets differently or prune more of them"
        );
        assert!(audited_layout(UvVersion::new(1, 0, 0)).is_err());
    }
}
