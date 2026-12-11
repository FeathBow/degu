//! The number a record holds for a filesystem.
//!
//! A record names an object by device, inode and creation time, and has to
//! name it again after a restart. On Linux the kernel's device number does
//! that. On macOS the kernel numbers a device when it mounts it, so the same
//! volume can come back under another number. Every device number that is
//! compared with a record, or written to one, therefore goes through
//! [`recorded`], which on macOS answers with a number made from the volume's
//! UUID.
//!
//! An account whose records were written with the kernel's numbers is read
//! under [`DeviceView::Kernel`], where [`recorded`] changes nothing. Once the
//! kernel has renumbered a volume of such an account, the account can adopt
//! the change: under [`DeviceView::Adopted`] that volume goes on answering to
//! the number its records hold.

use std::cell::Cell;
use std::marker::PhantomData;

/// Set in a number made from a volume's UUID, and clear in every number the
/// kernel hands out, so a record says which of the two it holds.
pub const VOLUME_NUMBER_BIT: u64 = 1 << 63;

/// Which number stands for a device in this thread's records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceView {
    /// The kernel's own number, as every record of an earlier release has it.
    Kernel,
    /// The volume's number where the platform has one.
    Volume,
    /// The kernel's number, except that each listed volume keeps the number
    /// the account's records already hold for it, whatever the kernel calls
    /// it now.
    Adopted(AdoptedDevices),
}

/// The most volumes one account can keep an old number for.
pub const MAX_ADOPTED_DEVICES: usize = 4;

/// For each of a few volumes, the kernel number an account's records hold
/// for it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdoptedDevices([Option<(u64, u64)>; MAX_ADOPTED_DEVICES]);

impl AdoptedDevices {
    /// `pairs` are a volume's number and the kernel number recorded for it.
    /// Fails when there are too many, when either number is of the wrong
    /// kind, or when one volume or one recorded number appears twice with
    /// different partners.
    pub fn new(pairs: &[(u64, u64)]) -> Option<Self> {
        let mut adopted = Self::default();
        for &(volume, recorded) in pairs {
            if volume & VOLUME_NUMBER_BIT == 0 || recorded & VOLUME_NUMBER_BIT != 0 {
                return None;
            }
            if adopted.pairs().any(|pair| pair == (volume, recorded)) {
                continue;
            }
            if adopted
                .pairs()
                .any(|(other, number)| other == volume || number == recorded)
            {
                return None;
            }
            *adopted.0.iter_mut().find(|slot| slot.is_none())? = Some((volume, recorded));
        }
        Some(adopted)
    }

    pub fn pairs(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.0.iter().flatten().copied()
    }

    /// The number the account's records hold for the device the kernel calls
    /// `raw`, which is on `volume` if it is on a volume at all.
    ///
    /// A device that is not listed keeps the kernel's number, unless that
    /// number is one a listed volume is recorded under. Two filesystems must
    /// never share a number, so such a device gets one no record holds.
    fn recorded(&self, raw: u64, volume: Option<u64>) -> u64 {
        if let Some((_, recorded)) = self.pairs().find(|(listed, _)| Some(*listed) == volume) {
            return recorded;
        }
        if self.pairs().any(|(_, recorded)| recorded == raw) {
            return volume.unwrap_or(!raw);
        }
        raw
    }
}

thread_local! {
    static VIEW: Cell<DeviceView> = const { Cell::new(DeviceView::Volume) };
}

/// Restores the view it replaced when dropped. Scopes nest and are dropped in
/// the reverse of the order they were entered.
#[must_use = "the view lasts only while the scope is held"]
pub struct DeviceViewScope {
    previous: DeviceView,
    /// A view belongs to the thread that entered it.
    _thread: PhantomData<*const ()>,
}

impl Drop for DeviceViewScope {
    fn drop(&mut self) {
        VIEW.set(self.previous);
    }
}

/// Reads and writes this thread's records under `view` until the scope drops.
pub fn enter(view: DeviceView) -> DeviceViewScope {
    DeviceViewScope {
        previous: VIEW.replace(view),
        _thread: PhantomData,
    }
}

/// The view this thread's records are read under.
pub fn current() -> DeviceView {
    VIEW.get()
}

/// The number a record holds for the device the kernel calls `raw`.
///
/// A device with no volume number keeps the kernel's. Only a filesystem this
/// crate certifies is ever recorded, and on macOS each of those has a UUID.
pub fn recorded(raw: u64) -> u64 {
    match current() {
        DeviceView::Kernel => raw,
        DeviceView::Volume => volume_number(raw).unwrap_or(raw),
        DeviceView::Adopted(adopted) => adopted.recorded(raw, volume_number(raw)),
    }
}

/// [`recorded`] for a device number as `stat` gives it on this platform.
#[cfg(target_vendor = "apple")]
pub fn recorded_dev(device: i32) -> Option<u64> {
    u64::try_from(device).ok().map(recorded)
}

/// [`recorded`] for a device number as `stat` gives it on this platform.
#[cfg(not(target_vendor = "apple"))]
pub fn recorded_dev(device: u64) -> Option<u64> {
    Some(recorded(device))
}

/// The number of the volume mounted as device `raw`, the same at every mount.
#[cfg(not(target_os = "macos"))]
pub fn volume_number(_raw: u64) -> Option<u64> {
    None
}

/// The number of the volume mounted as device `raw`, the same at every mount.
///
/// The answer comes from the mount table. The sealed system volume is mounted
/// under a device number of its own there, though `stat` gives what it holds
/// the data volume's number; a record is never about anything on it.
#[cfg(target_os = "macos")]
pub fn volume_number(raw: u64) -> Option<u64> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static KNOWN: Mutex<Option<HashMap<u64, Option<u64>>>> = Mutex::new(None);
    let mut known = KNOWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(number) = known.as_ref().and_then(|known| known.get(&raw)) {
        return *number;
    }
    // A device not seen before may have been mounted since the last look.
    let mut table = macos::mounted_volumes();
    let number = table.get(&raw).copied().flatten();
    table.entry(raw).or_insert(None);
    match known.as_mut() {
        Some(known) => known.extend(table),
        None => *known = Some(table),
    }
    number
}

#[cfg(target_os = "macos")]
mod macos {
    use super::VOLUME_NUMBER_BIT;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::ffi::CStr;

    pub(super) const UUID_BYTES: usize = 16;

    /// The kernel writes the length of what it returns, then the attribute.
    #[repr(C)]
    pub(super) struct VolumeUuid {
        pub(super) length: u32,
        pub(super) uuid: [u8; UUID_BYTES],
    }

    pub(super) fn uuid_request() -> libc::attrlist {
        libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: 0,
            volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        }
    }

    pub(super) fn number_from(reply: &VolumeUuid) -> Option<u64> {
        if reply.length as usize != std::mem::size_of::<VolumeUuid>()
            || reply.uuid == [0; UUID_BYTES]
        {
            return None;
        }
        let mut digest = Sha256::new();
        digest.update(b"degu-volume-number-v1\0");
        digest.update(reply.uuid);
        let digest = digest.finalize();
        let mut number = [0_u8; 8];
        number.copy_from_slice(&digest[..8]);
        Some(u64::from_be_bytes(number) | VOLUME_NUMBER_BIT)
    }

    fn uuid_number_at(mount_point: &CStr) -> Option<u64> {
        let request = uuid_request();
        let mut reply = VolumeUuid {
            length: 0,
            uuid: [0; UUID_BYTES],
        };
        // SAFETY: the path is NUL-terminated, the request and the reply are
        // live for the call, and the reply is plain bytes of the stated size.
        let status = unsafe {
            libc::getattrlist(
                mount_point.as_ptr(),
                std::ptr::from_ref(&request).cast_mut().cast(),
                std::ptr::from_mut(&mut reply).cast(),
                std::mem::size_of::<VolumeUuid>(),
                libc::FSOPT_NOFOLLOW,
            )
        };
        (status == 0).then(|| number_from(&reply)).flatten()
    }

    /// Every local mount's device number and its volume's number. A device
    /// number that more than one mount reports maps to nothing.
    pub(super) fn mounted_volumes() -> HashMap<u64, Option<u64>> {
        let mut by_device = HashMap::new();
        for mount in mounts() {
            if mount.f_flags & libc::MNT_LOCAL as u32 == 0 {
                continue;
            }
            // SAFETY: an fsid is two plain 32-bit integers, and the first is
            // the device number `stat` reports for what the mount holds.
            let fsid: [i32; 2] = unsafe { std::mem::transmute(mount.f_fsid) };
            let Ok(raw) = u64::try_from(fsid[0]) else {
                continue;
            };
            // SAFETY: the kernel NUL-terminates the mount point it reports.
            let mount_point = unsafe { CStr::from_ptr(mount.f_mntonname.as_ptr()) };
            by_device
                .entry(raw)
                .and_modify(|number| *number = None)
                .or_insert_with(|| uuid_number_at(mount_point));
        }
        by_device
    }

    fn mounts() -> Vec<libc::statfs> {
        // SAFETY: a null buffer asks only for the number of mounts.
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        let Ok(count) = usize::try_from(count) else {
            return Vec::new();
        };
        // Room for mounts that appear between the two calls.
        let capacity = count + 8;
        let mut mounts = Vec::<libc::statfs>::with_capacity(capacity);
        let Ok(bytes) = libc::c_int::try_from(capacity * std::mem::size_of::<libc::statfs>())
        else {
            return Vec::new();
        };
        // SAFETY: the buffer holds `capacity` entries and the kernel writes
        // at most `bytes` bytes of whole entries into it.
        let filled = unsafe { libc::getfsstat(mounts.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        let Ok(filled) = usize::try_from(filled) else {
            return Vec::new();
        };
        // SAFETY: the kernel initialised the first `filled` entries.
        unsafe { mounts.set_len(filled.min(capacity)) };
        mounts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scope changes what `recorded` answers and puts the old view back.
    #[test]
    fn scope_restores_the_view() {
        assert_eq!(current(), DeviceView::Volume);
        {
            let _kernel = enter(DeviceView::Kernel);
            assert_eq!(current(), DeviceView::Kernel);
            assert_eq!(recorded(7), 7);
            {
                let _volume = enter(DeviceView::Volume);
                assert_eq!(current(), DeviceView::Volume);
            }
            assert_eq!(current(), DeviceView::Kernel);
        }
        assert_eq!(current(), DeviceView::Volume);
    }

    /// An adopted volume answers to the number recorded for it. A device left
    /// out keeps the kernel's number, unless that is the very number a listed
    /// volume is recorded under: then it gets another, so that two filesystems
    /// never look like one.
    #[test]
    fn adopted_numbers_stay_apart() {
        let volume = VOLUME_NUMBER_BIT | 5;
        let other = VOLUME_NUMBER_BIT | 6;
        let adopted = AdoptedDevices::new(&[(volume, 40)]).unwrap();
        assert_eq!(adopted.recorded(41, Some(volume)), 40);
        assert_eq!(adopted.recorded(41, Some(other)), 41);
        assert_eq!(adopted.recorded(41, None), 41);
        assert_eq!(adopted.recorded(40, Some(other)), other);
        assert_eq!(adopted.recorded(40, None), !40);
        assert_eq!(adopted.recorded(40, Some(volume)), 40);

        assert_eq!(
            AdoptedDevices::new(&[(volume, 40), (volume, 40)]),
            Some(adopted)
        );
        assert_eq!(AdoptedDevices::new(&[(volume, 40), (volume, 41)]), None);
        assert_eq!(AdoptedDevices::new(&[(volume, 40), (other, 40)]), None);
        assert_eq!(AdoptedDevices::new(&[(5, 40)]), None);
        assert_eq!(AdoptedDevices::new(&[(volume, volume)]), None);
        let many = (0..=MAX_ADOPTED_DEVICES as u64)
            .map(|index| (VOLUME_NUMBER_BIT | index, index))
            .collect::<Vec<_>>();
        assert_eq!(AdoptedDevices::new(&many), None);
        assert!(AdoptedDevices::new(&many[1..]).is_some());
    }

    /// Two volumes get two numbers, each marked as a volume's. A reply that is
    /// not a whole UUID, or is the empty one, gives none.
    #[cfg(target_os = "macos")]
    #[test]
    fn number_follows_uuid() {
        let reply = |uuid, length| macos::VolumeUuid { length, uuid };
        let whole = std::mem::size_of::<macos::VolumeUuid>() as u32;
        let first = macos::number_from(&reply([1; macos::UUID_BYTES], whole)).unwrap();
        let second = macos::number_from(&reply([2; macos::UUID_BYTES], whole)).unwrap();
        assert_ne!(first, second);
        assert_ne!(first & VOLUME_NUMBER_BIT, 0);
        assert_ne!(second & VOLUME_NUMBER_BIT, 0);
        assert_eq!(
            macos::number_from(&reply([1; macos::UUID_BYTES], whole)),
            Some(first)
        );
        assert_eq!(
            macos::number_from(&reply([0; macos::UUID_BYTES], whole)),
            None
        );
        assert_eq!(
            macos::number_from(&reply([1; macos::UUID_BYTES], whole - 4)),
            None
        );
    }

    /// The mount table gives a directory's device the number its own volume
    /// reports through the descriptor.
    #[cfg(target_os = "macos")]
    #[test]
    fn table_agrees_with_descriptor() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let directory = std::fs::File::open(temp.path()).unwrap();
        let request = macos::uuid_request();
        let mut reply = macos::VolumeUuid {
            length: 0,
            uuid: [0; macos::UUID_BYTES],
        };
        // SAFETY: the request and the reply are live for the call and the
        // reply is plain bytes of the stated size.
        let status = unsafe {
            libc::fgetattrlist(
                directory.as_raw_fd(),
                std::ptr::from_ref(&request).cast_mut().cast(),
                std::ptr::from_mut(&mut reply).cast(),
                std::mem::size_of::<macos::VolumeUuid>(),
                0,
            )
        };
        assert_eq!(status, 0);
        let raw = directory.metadata().unwrap().dev();
        let number = macos::number_from(&reply).unwrap();
        assert_ne!(number & VOLUME_NUMBER_BIT, 0);
        assert_eq!(raw & VOLUME_NUMBER_BIT, 0);
        assert_eq!(volume_number(raw), Some(number));
        assert_eq!(recorded(raw), number);
        let _kernel = enter(DeviceView::Kernel);
        assert_eq!(recorded(raw), raw);
    }
}
