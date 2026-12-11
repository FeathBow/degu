//! uv-specific reclaim authority built on `crate::native`: the executable
//! version proof, the audited prune layouts, the sealed cache-root traversal authority, the exact prune
//! plan and its consuming execution. Submodules
//! are private; callers use `crate::uv`.

mod executable;
mod layout;
mod plan;
mod root;
mod xattr;

#[cfg(target_os = "macos")]
pub(crate) use crate::acl::grants_mutation;
pub(crate) use executable::*;
pub(crate) use layout::*;
pub(crate) use plan::*;
pub(crate) use root::*;
