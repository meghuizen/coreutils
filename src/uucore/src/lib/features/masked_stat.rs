// This file is part of the uutils coreutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.
//
// spell-checker:ignore statx dirfd AUTOMOUNT NOFOLLOW DONT btime gvisor seccomp
// spell-checker:ignore squashfs procfs sysfs autofs NOSYS NOTSUP unrequested

//! Stat a file asking the kernel only for the fields the caller will read.
//!
//! `std::fs::metadata` always asks for everything. On Linux it becomes a
//! `statx()` call with a `STATX_ALL` request mask, so a filesystem that has to
//! do extra work for a field does that work even when the caller throws the
//! value away. `statx()` was designed so the caller can name the fields it
//! wants; `std` has no API for that, `rustix` does.
//!
//! On Linux this module calls `statx()` with a mask built from [`StatMask`].
//! On every other target it calls `std::fs::metadata` /
//! `std::fs::symlink_metadata`, exactly as before, and simply drops the fields
//! that were not asked for.
//!
//! The `AT_*` flags are the ones `std` already uses: `AT_STATX_SYNC_AS_STAT`,
//! plus `AT_SYMLINK_NOFOLLOW` when not following. `AT_NO_AUTOMOUNT` is not set
//! (it would stop autofs mounts from being triggered) and `AT_STATX_DONT_SYNC`
//! is not set (it would hand back stale data on a network filesystem). Only
//! the request mask differs from what `std` does.

use std::fs::{self, Metadata};
use std::io;
use std::path::Path;
use std::time::SystemTime;

use crate::fsext::{MetadataTimeField, metadata_get_time};

/// Whether to follow a symbolic link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Follow {
    /// Follow it, like `std::fs::metadata`.
    Yes,
    /// Stat the link itself, like `std::fs::symlink_metadata`.
    No,
}

/// The fields a caller wants. Anything left `false` is not requested.
#[derive(Clone, Copy, Debug, Default)]
pub struct StatMask {
    /// Whether the file is a directory.
    pub file_type: bool,
    /// The size in bytes.
    pub size: bool,
    /// The number of 512-byte blocks allocated.
    pub blocks: bool,
    /// The inode number and the device it lives on.
    pub id: bool,
    /// One timestamp, or `None` for no timestamp at all.
    pub time: Option<MetadataTimeField>,
}

/// What the kernel answered.
///
/// A field is `None` when it was not asked for. A field that *was* asked for is
/// `Some`, with two documented exceptions:
///
/// * `time` is `None` when the filesystem does not store that timestamp. Birth
///   time is the usual case: squashfs, procfs and sysfs do not have one, and
///   `Metadata::created()` cannot do better.
/// * `blocks`, `inode` and `device` are always `None` off Unix, because
///   `std::fs::Metadata` does not carry them there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatFields {
    /// `true` for a directory.
    pub is_dir: Option<bool>,
    /// The size in bytes.
    pub size: Option<u64>,
    /// The number of 512-byte blocks allocated.
    pub blocks: Option<u64>,
    /// The inode number.
    pub inode: Option<u64>,
    /// The device the file lives on.
    pub device: Option<u64>,
    /// The timestamp named by `StatMask::time`.
    pub time: Option<SystemTime>,
}

/// Stat `path`, reading only the fields in `mask`.
#[cfg(target_os = "linux")]
pub fn stat(path: &Path, follow: Follow, mask: StatMask) -> io::Result<StatFields> {
    match linux::try_statx(path, follow, mask) {
        Some(fields) => fields,
        None => stat_with_std(path, follow, mask),
    }
}

/// Stat `path`, reading only the fields in `mask`.
///
/// Off Linux there is no field mask to pass, so this is `std::fs::metadata`.
#[cfg(not(target_os = "linux"))]
pub fn stat(path: &Path, follow: Follow, mask: StatMask) -> io::Result<StatFields> {
    stat_with_std(path, follow, mask)
}

/// The path `std` has always taken: one full-fat stat, then keep what was asked
/// for. Used on every non-Linux target, and on Linux when `statx` is unusable.
fn stat_with_std(path: &Path, follow: Follow, mask: StatMask) -> io::Result<StatFields> {
    let metadata = match follow {
        Follow::Yes => fs::metadata(path)?,
        Follow::No => fs::symlink_metadata(path)?,
    };
    Ok(StatFields::from_metadata(&metadata, mask))
}

impl StatFields {
    /// Keep only the fields in `mask` from a `Metadata` the caller already has,
    /// for example one a `DirEntry` carried along.
    pub fn from_metadata(metadata: &Metadata, mask: StatMask) -> Self {
        let (blocks, inode, device) = unix_fields(metadata, mask);
        Self {
            is_dir: mask.file_type.then(|| metadata.is_dir()),
            size: mask.size.then_some(metadata.len()),
            blocks,
            inode,
            device,
            time: mask
                .time
                .and_then(|field| metadata_get_time(metadata, field)),
        }
    }
}

#[cfg(unix)]
fn unix_fields(metadata: &Metadata, mask: StatMask) -> (Option<u64>, Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    (
        mask.blocks.then(|| metadata.blocks()),
        mask.id.then(|| metadata.ino()),
        mask.id.then(|| metadata.dev()),
    )
}

#[cfg(not(unix))]
fn unix_fields(_metadata: &Metadata, _mask: StatMask) -> (Option<u64>, Option<u64>, Option<u64>) {
    // `std::fs::Metadata` carries no block count, inode or device number here.
    (None, None, None)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Follow, StatFields, StatMask};
    use crate::fsext::MetadataTimeField;
    use rustix::fs::{AtFlags, FileType, Statx, StatxFlags, makedev};
    use rustix::io::Errno;
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// Set once the kernel has told us there is no `statx` here. Old kernels,
    /// gVisor, some seccomp profiles and qemu-user answer every call the same
    /// way, so remember it rather than paying a failing syscall per file.
    static NO_STATX: AtomicBool = AtomicBool::new(false);

    /// The `AT_*` flags `std` itself passes. Deliberately not
    /// `AT_NO_AUTOMOUNT` and not `AT_STATX_DONT_SYNC`: both would change what
    /// the caller sees. Only the request mask differs from `std`.
    fn at_flags(follow: Follow) -> AtFlags {
        let mut flags = AtFlags::STATX_SYNC_AS_STAT;
        if follow == Follow::No {
            flags |= AtFlags::SYMLINK_NOFOLLOW;
        }
        flags
    }

    /// The `STATX_*` bits to ask for.
    pub(super) fn request_mask(mask: StatMask) -> StatxFlags {
        let mut want = StatxFlags::empty();
        if mask.file_type {
            want |= StatxFlags::TYPE;
        }
        if mask.size {
            want |= StatxFlags::SIZE;
        }
        if mask.blocks {
            want |= StatxFlags::BLOCKS;
        }
        // There is no `STATX_` bit for the device number; `statx` always fills
        // it in, so asking for the inode covers both halves of `id`.
        if mask.id {
            want |= StatxFlags::INO;
        }
        want | time_bit(mask.time)
    }

    /// The bits we insist on seeing in `stx_mask`.
    ///
    /// `stx_mask` is the kernel's answer, not our request, and filesystems do
    /// return less than was asked for. A missing birth time is a real answer -
    /// squashfs, procfs and sysfs have none, and `Metadata::created()` cannot
    /// do better - so it is reported as absent. Anything else missing means we
    /// did not get what we asked for, and the caller takes the `std` path.
    pub(super) fn required_mask(mask: StatMask) -> StatxFlags {
        request_mask(mask) - StatxFlags::BTIME
    }

    fn time_bit(field: Option<MetadataTimeField>) -> StatxFlags {
        match field {
            Some(MetadataTimeField::Access) => StatxFlags::ATIME,
            Some(MetadataTimeField::Modification) => StatxFlags::MTIME,
            Some(MetadataTimeField::Change) => StatxFlags::CTIME,
            Some(MetadataTimeField::Birth) => StatxFlags::BTIME,
            None => StatxFlags::empty(),
        }
    }

    /// `None` means `statx` could not answer and the caller should fall back.
    pub(super) fn try_statx(
        path: &Path,
        follow: Follow,
        mask: StatMask,
    ) -> Option<io::Result<StatFields>> {
        if NO_STATX.load(Ordering::Relaxed) {
            return None;
        }
        match rustix::fs::statx(rustix::fs::CWD, path, at_flags(follow), request_mask(mask)) {
            Ok(answer) => {
                let got = StatxFlags::from_bits_retain(answer.stx_mask);
                if got.contains(required_mask(mask)) {
                    Some(Ok(from_statx(&answer, mask, got)))
                } else {
                    // Fewer fields than requested. Do not invent the rest.
                    None
                }
            }
            Err(Errno::NOSYS | Errno::NOTSUP | Errno::PERM) => {
                NO_STATX.store(true, Ordering::Relaxed);
                None
            }
            Err(e) => Some(Err(e.into())),
        }
    }

    fn from_statx(answer: &Statx, mask: StatMask, got: StatxFlags) -> StatFields {
        StatFields {
            is_dir: mask.file_type.then(|| {
                FileType::from_raw_mode(u32::from(answer.stx_mode)) == FileType::Directory
            }),
            size: mask.size.then_some(answer.stx_size),
            blocks: mask.blocks.then_some(answer.stx_blocks),
            inode: mask.id.then_some(answer.stx_ino),
            device: mask
                .id
                .then(|| makedev(answer.stx_dev_major, answer.stx_dev_minor)),
            time: mask.time.and_then(|field| {
                let stamp = match field {
                    MetadataTimeField::Access => &answer.stx_atime,
                    MetadataTimeField::Modification => &answer.stx_mtime,
                    MetadataTimeField::Change => &answer.stx_ctime,
                    MetadataTimeField::Birth => &answer.stx_btime,
                };
                got.contains(time_bit(Some(field)))
                    .then(|| to_system_time(stamp.tv_sec, stamp.tv_nsec))
            }),
        }
    }

    /// Same arithmetic `std` uses: the nanoseconds are always added forward,
    /// even when the seconds are before the epoch.
    fn to_system_time(secs: i64, nanos: u32) -> SystemTime {
        let magnitude = Duration::from_secs(secs.unsigned_abs());
        let nanos = Duration::from_nanos(u64::from(nanos));
        if secs >= 0 {
            UNIX_EPOCH + magnitude + nanos
        } else {
            UNIX_EPOCH - magnitude + nanos
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    const EVERYTHING: StatMask = StatMask {
        file_type: true,
        size: true,
        blocks: true,
        id: true,
        time: Some(MetadataTimeField::Modification),
    };

    /// Every requested field must match what `fs::metadata` reports.
    #[test]
    fn matches_std_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        File::create(&file).unwrap().write_all(b"hello").unwrap();

        let expected = fs::metadata(&file).unwrap();
        let got = stat(&file, Follow::Yes, EVERYTHING).unwrap();

        assert_eq!(got, StatFields::from_metadata(&expected, EVERYTHING));
        assert_eq!(got.is_dir, Some(false));
        assert_eq!(got.size, Some(5));
        assert!(got.time.is_some());
    }

    /// A field that was not requested is not reported as present.
    #[test]
    fn unrequested_fields_are_absent() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        File::create(&file).unwrap();

        let only_size = StatMask {
            size: true,
            ..StatMask::default()
        };
        let got = stat(&file, Follow::Yes, only_size).unwrap();

        assert_eq!(got.size, Some(0));
        assert_eq!(got.is_dir, None);
        assert_eq!(got.blocks, None);
        assert_eq!(got.inode, None);
        assert_eq!(got.device, None);
        assert_eq!(got.time, None);
    }

    /// A missing file is still an error, not an empty answer.
    #[test]
    fn missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(stat(&dir.path().join("nope"), Follow::Yes, EVERYTHING).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn follow_matches_metadata_and_no_follow_matches_symlink_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        File::create(&target)
            .unwrap()
            .write_all(b"abcdefgh")
            .unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let followed = stat(&link, Follow::Yes, EVERYTHING).unwrap();
        assert_eq!(
            followed,
            StatFields::from_metadata(&fs::metadata(&link).unwrap(), EVERYTHING)
        );
        assert_eq!(followed.size, Some(8));

        let not_followed = stat(&link, Follow::No, EVERYTHING).unwrap();
        assert_eq!(
            not_followed,
            StatFields::from_metadata(&fs::symlink_metadata(&link).unwrap(), EVERYTHING)
        );
        assert_ne!(followed.inode, not_followed.inode);
    }

    /// The kernel is allowed to answer with fewer fields than were requested.
    /// Anything but a missing birth time sends the caller to the `std` path.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_short_answer_only_tolerates_a_missing_birth_time() {
        use rustix::fs::StatxFlags;

        let with_birth = StatMask {
            file_type: true,
            size: true,
            time: Some(MetadataTimeField::Birth),
            ..StatMask::default()
        };
        assert!(linux::request_mask(with_birth).contains(StatxFlags::BTIME));
        assert!(!linux::required_mask(with_birth).contains(StatxFlags::BTIME));

        // A filesystem that answers with basic stats but no birth time - what
        // squashfs, procfs and sysfs actually do - still satisfies us.
        let basic_only = StatxFlags::BASIC_STATS;
        assert!(basic_only.contains(linux::required_mask(with_birth)));

        // Losing the size does not.
        let no_size = StatxFlags::BASIC_STATS - StatxFlags::SIZE;
        assert!(!no_size.contains(linux::required_mask(with_birth)));
    }

    /// procfs has no birth time. Asking for it there must report it absent, and
    /// must still return the fields procfs does have.
    #[cfg(target_os = "linux")]
    #[test]
    fn birth_time_absent_on_a_filesystem_without_one() {
        let want = StatMask {
            size: true,
            id: true,
            time: Some(MetadataTimeField::Birth),
            ..StatMask::default()
        };
        let got = stat(Path::new("/proc/self/stat"), Follow::Yes, want).unwrap();

        assert_eq!(got.time, None);
        assert!(got.inode.is_some());
        assert!(got.size.is_some());
    }
}
