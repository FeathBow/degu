//! Pure policy for deciding whether entry content has enough evidence to be
//! admitted to a held-tree content proof.
//!
//! This module deliberately owns no filesystem handles and grants no mutation
//! authority. Callers collect facts; this module only explains whether the
//! current content-proof format can represent them. Regular-file hard-link
//! topology is finalized at tree scope. Ordinary regular-file xattrs are admitted
//! only when their names and values are committed by proof schema v3.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EntryKind {
    Directory,
    Regular,
    Symlink,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Evidence {
    Absent,
    Present,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum XattrPlatform {
    #[cfg(any(target_os = "linux", test))]
    Linux,
    #[cfg(any(target_os = "macos", test))]
    MacOs,
    #[cfg(any(not(any(target_os = "linux", target_os = "macos")), test))]
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::enum_variant_names)] // A platform build retains only that platform taxonomy.
pub(crate) enum XattrNameClass {
    #[cfg(any(target_os = "linux", test))]
    LinuxUser,
    #[cfg(any(target_os = "linux", test))]
    LinuxSystem,
    #[cfg(any(target_os = "linux", test))]
    LinuxTrusted,
    #[cfg(any(target_os = "linux", test))]
    LinuxSecurityCapability,
    #[cfg(any(target_os = "linux", test))]
    LinuxSecurity,
    #[cfg(any(target_os = "linux", test))]
    LinuxOther,
    #[cfg(any(target_os = "macos", test))]
    MacOsQuarantine,
    #[cfg(any(target_os = "macos", test))]
    MacOsProvenance,
    #[cfg(any(target_os = "macos", test))]
    MacOsMetadata,
    #[cfg(any(target_os = "macos", test))]
    MacOsLastUsedDate,
    #[cfg(any(target_os = "macos", test))]
    MacOsFinderInfo,
    #[cfg(any(target_os = "macos", test))]
    MacOsResourceFork,
    #[cfg(any(target_os = "macos", test))]
    MacOsOther,
    #[cfg(any(not(any(target_os = "linux", target_os = "macos")), test))]
    OtherPlatform,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Xattrs<'a> {
    /// The complete name list is known. An empty slice proves absence.
    Names(&'a [&'a [u8]]),
    /// Listing failed, was truncated, or is unsupported.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EntryFacts<'a> {
    pub(crate) kind: EntryKind,
    pub(crate) acl: Evidence,
    pub(crate) xattr_platform: XattrPlatform,
    pub(crate) xattrs: Xattrs<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RejectReason<'a> {
    UnsupportedEntryKind,
    AclPresent,
    AclUnknown,
    ExtendedAttributePresent {
        name: &'a [u8],
        class: XattrNameClass,
    },
    ExtendedAttributesUnknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admission<'a> {
    Admit,
    Reject(RejectReason<'a>),
}

/// Whether proof schema v3 may bind this ordinary regular-file xattr by name
/// and value. Authority-bearing, platform-unknown, and directory/symlink xattrs
/// are deliberately outside this allowlist.
pub(crate) fn ordinary_regular_xattr_is_admitted(platform: XattrPlatform, name: &[u8]) -> bool {
    match classify_xattr(platform, name) {
        #[cfg(any(target_os = "linux", test))]
        XattrNameClass::LinuxUser => true,
        #[cfg(any(target_os = "macos", test))]
        XattrNameClass::MacOsQuarantine
        | XattrNameClass::MacOsProvenance
        | XattrNameClass::MacOsMetadata
        | XattrNameClass::MacOsLastUsedDate
        | XattrNameClass::MacOsFinderInfo
        | XattrNameClass::MacOsResourceFork => true,
        _ => false,
    }
}

/// Whether a directory attribute leaves a purge with something it cannot prove.
///
/// No manifest records directory attributes, so a purge refuses a tree carrying
/// one. [`MACOS_DIRECTORY_MARKERS`] are the exception.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn directory_xattr_blocks_purge(platform: XattrPlatform, name: &[u8]) -> bool {
    !(matches!(platform, XattrPlatform::MacOs) && MACOS_DIRECTORY_MARKERS.contains(&name))
}

/// The directory attributes a purge deletes without a proof of them.
///
/// Each is a note to a system service about the directory and gives nobody
/// access to it, so a directory that lost one is restricted exactly as it was,
/// and what the purge cannot prove is a marker the owner of the cache writes
/// again. macOS attaches `com.apple.provenance` on its own to record where
/// bytes came from. The other two ask File Provider not to sync the directory
/// and Time Machine not to back it up; Cargo sets both on the root of its
/// registry and of its git checkouts. Counting any of them puts permanent
/// deletion of such a cache out of reach without making anything safer.
///
/// The names are exact. `com.apple.metadata:` as a prefix also carries where a
/// download came from, and an unknown name could mean anything.
#[cfg(any(target_os = "macos", test))]
const MACOS_DIRECTORY_MARKERS: [&[u8]; 3] = [
    b"com.apple.provenance",
    b"com.apple.fileprovider.ignore#P",
    b"com.apple.metadata:com_apple_backup_excludeItem",
];

#[cfg(not(any(target_os = "macos", test)))]
pub(crate) fn directory_xattr_blocks_purge(_platform: XattrPlatform, _name: &[u8]) -> bool {
    true
}

/// Apply the current, deliberately conservative content-proof policy.
///
/// Directory metadata is outside this policy's scope: held-tree directory
/// authority is certified separately. Regular-file link topology is classified
/// only after the bounded traversal has a complete stable set of per-entry
/// observations. Non-directory ACL and xattr uncertainty fails closed here.
pub(crate) fn assess_content<'a>(facts: &EntryFacts<'a>) -> Admission<'a> {
    match facts.kind {
        EntryKind::Directory => Admission::Admit,
        EntryKind::Other => Admission::Reject(RejectReason::UnsupportedEntryKind),
        EntryKind::Regular | EntryKind::Symlink => assess_non_directory_metadata(facts),
    }
}

fn assess_non_directory_metadata<'a>(facts: &EntryFacts<'a>) -> Admission<'a> {
    let xattr_admission = match facts.xattrs {
        Xattrs::Names([]) => None,
        Xattrs::Names(names) => {
            let name = names
                .iter()
                .copied()
                .min()
                .expect("a non-empty xattr name list has a minimum");
            Some(Admission::Reject(RejectReason::ExtendedAttributePresent {
                name,
                class: classify_xattr(facts.xattr_platform, name),
            }))
        }
        Xattrs::Unknown => Some(Admission::Reject(RejectReason::ExtendedAttributesUnknown)),
    };
    if let Some(admission) = xattr_admission {
        return admission;
    }

    match facts.acl {
        Evidence::Absent => Admission::Admit,
        Evidence::Present => Admission::Reject(RejectReason::AclPresent),
        Evidence::Unknown => Admission::Reject(RejectReason::AclUnknown),
    }
}

/// Classify names now so future policy can admit selected digest-backed xattrs
/// without collapsing security-bearing and unknown namespaces together.
pub(crate) fn classify_xattr(platform: XattrPlatform, name: &[u8]) -> XattrNameClass {
    match platform {
        #[cfg(any(target_os = "linux", test))]
        XattrPlatform::Linux => classify_linux_xattr(name),
        #[cfg(any(target_os = "macos", test))]
        XattrPlatform::MacOs => classify_macos_xattr(name),
        #[cfg(any(not(any(target_os = "linux", target_os = "macos")), test))]
        XattrPlatform::Other => XattrNameClass::OtherPlatform,
    }
}

#[cfg(any(target_os = "linux", test))]
fn classify_linux_xattr(name: &[u8]) -> XattrNameClass {
    if name == b"security.capability" {
        XattrNameClass::LinuxSecurityCapability
    } else if name.starts_with(b"user.") {
        XattrNameClass::LinuxUser
    } else if name.starts_with(b"system.") {
        XattrNameClass::LinuxSystem
    } else if name.starts_with(b"trusted.") {
        XattrNameClass::LinuxTrusted
    } else if name.starts_with(b"security.") {
        XattrNameClass::LinuxSecurity
    } else {
        XattrNameClass::LinuxOther
    }
}

#[cfg(any(target_os = "macos", test))]
fn classify_macos_xattr(name: &[u8]) -> XattrNameClass {
    match name {
        b"com.apple.quarantine" => XattrNameClass::MacOsQuarantine,
        b"com.apple.provenance" => XattrNameClass::MacOsProvenance,
        b"com.apple.lastuseddate#PS" => XattrNameClass::MacOsLastUsedDate,
        b"com.apple.FinderInfo" => XattrNameClass::MacOsFinderInfo,
        b"com.apple.ResourceFork" => XattrNameClass::MacOsResourceFork,
        _ if name.starts_with(b"com.apple.metadata:") => XattrNameClass::MacOsMetadata,
        _ => XattrNameClass::MacOsOther,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_XATTR: &[&[u8]] = &[b"user.example"];
    const NO_XATTRS: &[&[u8]] = &[];

    #[test]
    fn policy_matrix_is_exhaustive_and_fail_closed() {
        let kinds = [
            EntryKind::Directory,
            EntryKind::Regular,
            EntryKind::Symlink,
            EntryKind::Other,
        ];
        let acls = [Evidence::Absent, Evidence::Present, Evidence::Unknown];
        let xattrs = [
            Xattrs::Names(NO_XATTRS),
            Xattrs::Names(ONE_XATTR),
            Xattrs::Unknown,
        ];

        let mut cases = 0;
        for kind in kinds {
            for acl in acls {
                for xattrs in xattrs {
                    cases += 1;
                    let facts = EntryFacts {
                        kind,
                        acl,
                        xattr_platform: XattrPlatform::Linux,
                        xattrs,
                    };
                    assert_eq!(
                        assess_content(&facts),
                        expected(kind, acl, xattrs),
                        "{facts:?}"
                    );
                }
            }
        }
        assert_eq!(cases, 36);
    }

    fn expected<'a>(kind: EntryKind, acl: Evidence, xattrs: Xattrs<'a>) -> Admission<'a> {
        if kind == EntryKind::Directory {
            return Admission::Admit;
        }
        if kind == EntryKind::Other {
            return Admission::Reject(RejectReason::UnsupportedEntryKind);
        }
        match xattrs {
            Xattrs::Names([]) => {}
            Xattrs::Names(names) => {
                return Admission::Reject(RejectReason::ExtendedAttributePresent {
                    name: names[0],
                    class: XattrNameClass::LinuxUser,
                });
            }
            Xattrs::Unknown => {
                return Admission::Reject(RejectReason::ExtendedAttributesUnknown);
            }
        }
        match acl {
            Evidence::Present => Admission::Reject(RejectReason::AclPresent),
            Evidence::Unknown => Admission::Reject(RejectReason::AclUnknown),
            Evidence::Absent => Admission::Admit,
        }
    }

    #[test]
    fn only_markers_pass_the_purge_gate() {
        for marker in [
            &b"com.apple.provenance"[..],
            &b"com.apple.fileprovider.ignore#P"[..],
            &b"com.apple.metadata:com_apple_backup_excludeItem"[..],
        ] {
            assert!(
                !directory_xattr_blocks_purge(XattrPlatform::MacOs, marker),
                "{marker:?}"
            );
            // The same bytes on another platform are a name nobody has read.
            assert!(
                directory_xattr_blocks_purge(XattrPlatform::Linux, marker),
                "{marker:?}"
            );
        }
        for blocking in [
            &b"com.apple.quarantine"[..],
            &b"com.apple.FinderInfo"[..],
            &b"com.apple.metadata:kMDItemWhereFroms"[..],
            &b"com.apple.metadata:com_apple_backup_excludeItem2"[..],
            &b"com.apple.fileprovider.ignore"[..],
            &b"com.apple.fileprovider.fpfs#P"[..],
            &b"com.apple.unknown"[..],
        ] {
            assert!(
                directory_xattr_blocks_purge(XattrPlatform::MacOs, blocking),
                "{blocking:?}"
            );
        }
        for blocking in [&b"user.comment"[..], &b"system.posix_acl_access"[..]] {
            assert!(
                directory_xattr_blocks_purge(XattrPlatform::Linux, blocking),
                "{blocking:?}"
            );
        }
    }

    #[test]
    fn linux_namespace_taxonomy_is_table_driven() {
        let cases: &[(&[u8], XattrNameClass)] = &[
            (b"user.comment", XattrNameClass::LinuxUser),
            (b"system.posix_acl_access", XattrNameClass::LinuxSystem),
            (b"trusted.overlay.opaque", XattrNameClass::LinuxTrusted),
            (
                b"security.capability",
                XattrNameClass::LinuxSecurityCapability,
            ),
            (b"security.selinux", XattrNameClass::LinuxSecurity),
            (b"security.unknown", XattrNameClass::LinuxSecurity),
            (b"vendor.attribute", XattrNameClass::LinuxOther),
            (b"\xffnon-utf8", XattrNameClass::LinuxOther),
        ];
        for &(name, expected) in cases {
            assert_eq!(
                classify_xattr(XattrPlatform::Linux, name),
                expected,
                "{name:?}"
            );
        }
    }

    #[test]
    fn macos_namespace_taxonomy_is_table_driven() {
        let cases: &[(&[u8], XattrNameClass)] = &[
            (b"com.apple.quarantine", XattrNameClass::MacOsQuarantine),
            (b"com.apple.provenance", XattrNameClass::MacOsProvenance),
            (
                b"com.apple.metadata:kMDItemWhereFroms",
                XattrNameClass::MacOsMetadata,
            ),
            (
                b"com.apple.lastuseddate#PS",
                XattrNameClass::MacOsLastUsedDate,
            ),
            (b"com.apple.FinderInfo", XattrNameClass::MacOsFinderInfo),
            (b"com.apple.ResourceFork", XattrNameClass::MacOsResourceFork),
            (b"com.apple.unknown", XattrNameClass::MacOsOther),
            (b"vendor.attribute", XattrNameClass::MacOsOther),
        ];
        for &(name, expected) in cases {
            assert_eq!(
                classify_xattr(XattrPlatform::MacOs, name),
                expected,
                "{name:?}"
            );
        }
    }

    #[test]
    fn every_named_xattr_class_is_rejected_by_the_current_policy() {
        let cases: &[(XattrPlatform, &[u8], XattrNameClass)] = &[
            (
                XattrPlatform::Linux,
                b"user.comment",
                XattrNameClass::LinuxUser,
            ),
            (
                XattrPlatform::Linux,
                b"system.posix_acl_access",
                XattrNameClass::LinuxSystem,
            ),
            (
                XattrPlatform::Linux,
                b"trusted.overlay.opaque",
                XattrNameClass::LinuxTrusted,
            ),
            (
                XattrPlatform::Linux,
                b"security.capability",
                XattrNameClass::LinuxSecurityCapability,
            ),
            (
                XattrPlatform::Linux,
                b"security.selinux",
                XattrNameClass::LinuxSecurity,
            ),
            (
                XattrPlatform::Linux,
                b"vendor.attribute",
                XattrNameClass::LinuxOther,
            ),
            (
                XattrPlatform::MacOs,
                b"com.apple.quarantine",
                XattrNameClass::MacOsQuarantine,
            ),
            (
                XattrPlatform::MacOs,
                b"com.apple.provenance",
                XattrNameClass::MacOsProvenance,
            ),
            (
                XattrPlatform::MacOs,
                b"com.apple.metadata:kMDItemWhereFroms",
                XattrNameClass::MacOsMetadata,
            ),
            (
                XattrPlatform::MacOs,
                b"com.apple.lastuseddate#PS",
                XattrNameClass::MacOsLastUsedDate,
            ),
            (
                XattrPlatform::MacOs,
                b"com.apple.FinderInfo",
                XattrNameClass::MacOsFinderInfo,
            ),
            (
                XattrPlatform::MacOs,
                b"com.apple.ResourceFork",
                XattrNameClass::MacOsResourceFork,
            ),
            (
                XattrPlatform::MacOs,
                b"com.apple.unknown",
                XattrNameClass::MacOsOther,
            ),
            (
                XattrPlatform::Other,
                b"user.comment",
                XattrNameClass::OtherPlatform,
            ),
        ];

        for &(platform, name, class) in cases {
            let names = [name];
            let facts = EntryFacts {
                kind: EntryKind::Symlink,
                acl: Evidence::Absent,
                xattr_platform: platform,
                xattrs: Xattrs::Names(&names),
            };
            assert_eq!(
                assess_content(&facts),
                Admission::Reject(RejectReason::ExtendedAttributePresent { name, class }),
                "{platform:?} {name:?}",
            );
        }
    }

    #[test]
    fn ordinary_v3_allowlist_excludes_authority_and_unknown_namespaces() {
        let admitted: &[(XattrPlatform, &[u8])] = &[
            (XattrPlatform::Linux, b"user.comment"),
            (XattrPlatform::MacOs, b"com.apple.quarantine"),
            (XattrPlatform::MacOs, b"com.apple.provenance"),
            (
                XattrPlatform::MacOs,
                b"com.apple.metadata:kMDItemWhereFroms",
            ),
            (XattrPlatform::MacOs, b"com.apple.lastuseddate#PS"),
            (XattrPlatform::MacOs, b"com.apple.FinderInfo"),
            (XattrPlatform::MacOs, b"com.apple.ResourceFork"),
        ];
        for &(platform, name) in admitted {
            assert!(
                ordinary_regular_xattr_is_admitted(platform, name),
                "{name:?}"
            );
        }

        let rejected: &[(XattrPlatform, &[u8])] = &[
            (XattrPlatform::Linux, b"system.posix_acl_access"),
            (XattrPlatform::Linux, b"trusted.overlay.opaque"),
            (XattrPlatform::Linux, b"security.capability"),
            (XattrPlatform::Linux, b"security.selinux"),
            (XattrPlatform::Linux, b"vendor.attribute"),
            (XattrPlatform::MacOs, b"com.apple.unknown"),
            (XattrPlatform::Other, b"user.comment"),
        ];
        for &(platform, name) in rejected {
            assert!(
                !ordinary_regular_xattr_is_admitted(platform, name),
                "{name:?}"
            );
        }
    }

    #[test]
    fn unsupported_platform_xattrs_remain_distinct_and_rejected() {
        assert_eq!(
            classify_xattr(XattrPlatform::Other, b"user.example"),
            XattrNameClass::OtherPlatform
        );
        let facts = EntryFacts {
            kind: EntryKind::Regular,
            acl: Evidence::Absent,
            xattr_platform: XattrPlatform::Other,
            xattrs: Xattrs::Names(&[b"user.example"]),
        };
        assert_eq!(
            assess_content(&facts),
            Admission::Reject(RejectReason::ExtendedAttributePresent {
                name: b"user.example",
                class: XattrNameClass::OtherPlatform,
            })
        );
    }

    #[test]
    fn rejection_precedence_is_stable() {
        let facts = EntryFacts {
            kind: EntryKind::Regular,
            acl: Evidence::Unknown,
            xattr_platform: XattrPlatform::Linux,
            xattrs: Xattrs::Unknown,
        };
        assert_eq!(
            assess_content(&facts),
            Admission::Reject(RejectReason::ExtendedAttributesUnknown)
        );
    }

    #[test]
    fn xattr_rejection_is_independent_of_enumeration_order() {
        let first = [b"user.comment".as_slice(), b"security.selinux".as_slice()];
        let reversed = [b"security.selinux".as_slice(), b"user.comment".as_slice()];
        let facts = |names| EntryFacts {
            kind: EntryKind::Symlink,
            acl: Evidence::Absent,
            xattr_platform: XattrPlatform::Linux,
            xattrs: Xattrs::Names(names),
        };
        let expected = Admission::Reject(RejectReason::ExtendedAttributePresent {
            name: b"security.selinux",
            class: XattrNameClass::LinuxSecurity,
        });
        assert_eq!(assess_content(&facts(&first)), expected);
        assert_eq!(assess_content(&facts(&reversed)), expected);
    }

    #[test]
    fn directory_metadata_is_deliberately_outside_content_admission() {
        let facts = EntryFacts {
            kind: EntryKind::Directory,
            acl: Evidence::Present,
            xattr_platform: XattrPlatform::Other,
            xattrs: Xattrs::Unknown,
        };
        assert_eq!(assess_content(&facts), Admission::Admit);
    }

    #[test]
    fn xattr_rejection_precedes_acl_rejection() {
        let names = [b"user.example".as_slice()];
        let facts = EntryFacts {
            kind: EntryKind::Regular,
            acl: Evidence::Present,
            xattr_platform: XattrPlatform::Linux,
            xattrs: Xattrs::Names(&names),
        };
        assert_eq!(
            assess_content(&facts),
            Admission::Reject(RejectReason::ExtendedAttributePresent {
                name: b"user.example",
                class: XattrNameClass::LinuxUser,
            })
        );
    }
}
