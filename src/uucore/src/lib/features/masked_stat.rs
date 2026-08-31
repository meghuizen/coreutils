// This file is part of the uutils coreutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.
//
// spell-checker:ignore statx statat dirfd AUTOMOUNT NOFOLLOW DONT btime gvisor seccomp
// spell-checker:ignore squashfs procfs sysfs autofs NOSYS NOTSUP unrequested
// spell-checker:ignore uring getdents errno NAME sqe cqe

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

#[cfg(unix)]
use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::io;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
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
    /// `true` for a symbolic link. Always `false` with [`Follow::Yes`], which
    /// stats what the link points at.
    pub is_symlink: Option<bool>,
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
    match linux::try_statx(rustix::fs::CWD, path, follow, mask) {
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

/// Stat every name in `names` inside the directory `dir` refers to, reading
/// only the fields in `mask`.
///
/// There is one answer per name, in the order the names were given. A name
/// that cannot be stat'd gets its own `Err`; the other names are still
/// answered.
///
/// On Linux, and with the `io-uring` feature on, the whole list is handed to
/// the kernel at once: one `IORING_OP_STATX` per name and a single
/// `io_uring_enter` for all of them, instead of one `statx` syscall each.
/// A ring is not always available - Docker's default seccomp profile blocks
/// `io_uring_setup`, hardened kernels set `kernel.io_uring_disabled`, gVisor
/// does not implement io_uring, Android and ChromeOS switch it off - and that
/// is not an error. When there is no ring, the loop below is used and nothing
/// is printed about it.
#[cfg(unix)]
pub fn stat_batch(
    dir: BorrowedFd<'_>,
    names: &[OsString],
    follow: Follow,
    mask: StatMask,
) -> Vec<io::Result<StatFields>> {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(answers) = uring::stat_batch(dir, names, follow, mask) {
        return answers;
    }
    stat_one_by_one(dir, names, follow, mask)
}

/// What [`stat_batch`] does when there is no ring: an ordinary `statx` per
/// name. Also what the unit tests compare the ring against.
#[cfg(unix)]
fn stat_one_by_one(
    dir: BorrowedFd<'_>,
    names: &[OsString],
    follow: Follow,
    mask: StatMask,
) -> Vec<io::Result<StatFields>> {
    names
        .iter()
        .map(|name| stat_at(dir, name, follow, mask))
        .collect()
}

/// Stat `name` inside the directory `dir` refers to, reading only `mask`.
#[cfg(unix)]
pub fn stat_at(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    follow: Follow,
    mask: StatMask,
) -> io::Result<StatFields> {
    #[cfg(target_os = "linux")]
    if let Some(fields) = linux::try_statx(dir, name, follow, mask) {
        return fields;
    }
    // No `statx` here, and `std` cannot stat relative to a directory fd, so
    // this is a full `fstatat` with the unwanted fields dropped afterwards.
    let mut flags = rustix::fs::AtFlags::empty();
    if follow == Follow::No {
        flags |= rustix::fs::AtFlags::SYMLINK_NOFOLLOW;
    }
    let answer = rustix::fs::statat(dir, name, flags)?;
    Ok(StatFields::from_stat(&answer, mask))
}

#[cfg(unix)]
impl StatFields {
    /// Keep only the fields in `mask` from an `fstatat` answer.
    ///
    /// `struct stat` carries no birth time, so `time` is `None` when the birth
    /// time was asked for - the same answer a filesystem without one gives.
    #[allow(clippy::unnecessary_cast)]
    fn from_stat(answer: &rustix::fs::Stat, mask: StatMask) -> Self {
        use rustix::fs::{FileType, RawMode};

        let file_type = FileType::from_raw_mode(answer.st_mode as RawMode);
        let stamp = mask.time.and_then(|field| match field {
            MetadataTimeField::Access => Some((answer.st_atime, answer.st_atime_nsec)),
            MetadataTimeField::Modification => Some((answer.st_mtime, answer.st_mtime_nsec)),
            MetadataTimeField::Change => Some((answer.st_ctime, answer.st_ctime_nsec)),
            MetadataTimeField::Birth => None,
        });
        Self {
            is_dir: mask.file_type.then(|| file_type == FileType::Directory),
            is_symlink: mask.file_type.then(|| file_type == FileType::Symlink),
            size: mask.size.then_some(answer.st_size as u64),
            blocks: mask.blocks.then_some(answer.st_blocks as u64),
            inode: mask.id.then_some(answer.st_ino as u64),
            device: mask.id.then_some(answer.st_dev as u64),
            time: stamp.map(|(secs, nanos)| to_system_time(secs as i64, nanos as u32)),
        }
    }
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
            is_symlink: mask.file_type.then(|| metadata.is_symlink()),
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

/// Same arithmetic `std` uses: the nanoseconds are always added forward, even
/// when the seconds are before the epoch.
#[cfg(unix)]
fn to_system_time(secs: i64, nanos: u32) -> SystemTime {
    use std::time::{Duration, UNIX_EPOCH};

    let magnitude = Duration::from_secs(secs.unsigned_abs());
    let nanos = Duration::from_nanos(u64::from(nanos));
    if secs >= 0 {
        UNIX_EPOCH + magnitude + nanos
    } else {
        UNIX_EPOCH - magnitude + nanos
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Follow, StatFields, StatMask, to_system_time};
    use crate::fsext::MetadataTimeField;
    use rustix::fs::{AtFlags, FileType, Statx, StatxFlags, makedev};
    use rustix::io::Errno;
    use std::io;
    use std::os::fd::BorrowedFd;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Set once the kernel has told us there is no `statx` here. Old kernels,
    /// gVisor, some seccomp profiles and qemu-user answer every call the same
    /// way, so remember it rather than paying a failing syscall per file.
    static NO_STATX: AtomicBool = AtomicBool::new(false);

    /// The `AT_*` flags `std` itself passes. Deliberately not
    /// `AT_NO_AUTOMOUNT` and not `AT_STATX_DONT_SYNC`: both would change what
    /// the caller sees. Only the request mask differs from `std`.
    pub(super) fn at_flags(follow: Follow) -> AtFlags {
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
    pub(super) fn try_statx<P: rustix::path::Arg>(
        dir: BorrowedFd<'_>,
        path: P,
        follow: Follow,
        mask: StatMask,
    ) -> Option<io::Result<StatFields>> {
        if NO_STATX.load(Ordering::Relaxed) {
            return None;
        }
        match rustix::fs::statx(dir, path, at_flags(follow), request_mask(mask)) {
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

    pub(super) fn from_statx(answer: &Statx, mask: StatMask, got: StatxFlags) -> StatFields {
        StatFields {
            is_dir: mask.file_type.then(|| {
                FileType::from_raw_mode(u32::from(answer.stx_mode)) == FileType::Directory
            }),
            is_symlink: mask
                .file_type
                .then(|| FileType::from_raw_mode(u32::from(answer.stx_mode)) == FileType::Symlink),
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
}

/// The io_uring path: one `IORING_OP_STATX` per name, one `io_uring_enter`
/// for the lot.
///
/// Stat is the only thing worth batching here. There is no `getdents` opcode
/// upstream, so reading the directory stays an ordinary syscall, and the
/// utilities that stream bytes already use `splice` and `copy_file_range`.
///
/// It does not currently pay off. On a walk of `/usr` (84,535 entries, ext4)
/// this turns 84,535 `statx` calls into 7,214 `io_uring_enter` calls, and du
/// still takes about 620 ms instead of about 256 ms. The kernel cannot do a
/// path lookup without blocking, so every `IORING_OP_STATX` is handed to an
/// io-wq worker thread; that handoff costs more than the syscall it saves.
/// The feature is off by default for that reason - see the commit that added
/// it for the numbers.
///
/// Nothing in here ever reports an error to the user. A ring that cannot be
/// created, or a round that cannot be finished, means "use the plain loop".
#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod uring {
    use super::{Follow, StatFields, StatMask, linux};
    use io_uring::{IoUring, Probe, opcode, types};
    use rustix::fs::{Statx, StatxFlags};
    use std::ffi::{OsStr, OsString};
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::sync::{Mutex, OnceLock};

    /// How many requests fit in the ring, and so how many `statx` calls one
    /// `io_uring_enter` replaces. A larger directory takes several rounds.
    const REQUESTS_PER_ROUND: usize = 256;

    /// `NAME_MAX` plus the terminating NUL: no directory entry is longer.
    const NAME_BUFFER: usize = 256;

    /// How many times one round may wait before giving up. A wait can come
    /// back early - a signal is enough - so one is not always enough.
    const MAX_WAITS: usize = 16;

    /// One request in flight: the name the kernel reads, and the answer it
    /// writes. Both live in `RING` and are never freed, see [`Batcher`].
    struct Slot {
        name: [u8; NAME_BUFFER],
        answer: Statx,
    }

    impl Slot {
        fn new() -> Self {
            Self {
                name: [0; NAME_BUFFER],
                // SAFETY: `Statx` is a plain C struct of integers, and the
                // kernel overwrites it before anything reads it.
                answer: unsafe { std::mem::zeroed() },
            }
        }

        /// Copy a name in, NUL-terminated. `false` when the name does not
        /// fit, which a real directory entry always does.
        fn set_name(&mut self, name: &OsStr) -> bool {
            let bytes = name.as_bytes();
            if bytes.len() >= self.name.len() || bytes.contains(&0) {
                return false;
            }
            self.name[..bytes.len()].copy_from_slice(bytes);
            self.name[bytes.len()] = 0;
            true
        }
    }

    /// The process-wide ring, together with the memory the kernel writes into.
    ///
    /// One ring is created for the whole process, on first use, and reused for
    /// every directory. The slots are deliberately never freed: if a round
    /// ever gives up while requests are still in flight, the kernel may write
    /// into them afterwards, so the only safe thing to do is keep them and
    /// stop using the ring - which is what `usable` is for.
    struct Batcher {
        ring: IoUring,
        slots: Vec<Slot>,
        usable: bool,
    }

    /// `None` once we know this process is not getting a ring.
    static RING: OnceLock<Option<Mutex<Batcher>>> = OnceLock::new();

    /// Run once. Anything that goes wrong means there is no ring, quietly.
    fn open_ring() -> Option<Mutex<Batcher>> {
        let ring = IoUring::new(REQUESTS_PER_ROUND as u32).ok()?;
        let mut probe = Probe::new();
        ring.submitter().register_probe(&mut probe).ok()?;
        if !probe.is_supported(opcode::Statx::CODE) {
            return None;
        }
        Some(Mutex::new(Batcher {
            ring,
            slots: (0..REQUESTS_PER_ROUND).map(|_| Slot::new()).collect(),
            usable: true,
        }))
    }

    /// `None` means the ring could not answer and the caller should loop.
    pub(super) fn stat_batch(
        dir: BorrowedFd<'_>,
        names: &[OsString],
        follow: Follow,
        mask: StatMask,
    ) -> Option<Vec<io::Result<StatFields>>> {
        if names.is_empty() {
            return Some(Vec::new());
        }
        let mut state = RING.get_or_init(open_ring).as_ref()?.lock().ok()?;
        let mut answers = Vec::with_capacity(names.len());
        for round in names.chunks(REQUESTS_PER_ROUND) {
            answers.append(&mut one_round(&mut state, dir, round, follow, mask)?);
        }
        Some(answers)
    }

    /// One `io_uring_enter` for up to `REQUESTS_PER_ROUND` names.
    fn one_round(
        state: &mut Batcher,
        dir: BorrowedFd<'_>,
        names: &[OsString],
        follow: Follow,
        mask: StatMask,
    ) -> Option<Vec<io::Result<StatFields>>> {
        if !state.usable {
            return None;
        }
        let Batcher {
            ring,
            slots,
            usable,
        } = state;

        // Nothing has been handed to the kernel yet, so giving up is free
        // until the submit below.
        for (slot, name) in slots.iter_mut().zip(names) {
            if !slot.set_name(name) {
                return None;
            }
        }

        let flags = linux::at_flags(follow).bits() as i32;
        let wanted = linux::request_mask(mask).bits();
        for (index, slot) in slots[..names.len()].iter_mut().enumerate() {
            let request = opcode::Statx::new(
                types::Fd(dir.as_raw_fd()),
                slot.name.as_ptr().cast(),
                (&raw mut slot.answer).cast(),
            )
            .flags(flags)
            .mask(wanted)
            .build()
            .user_data(index as u64);
            // SAFETY: the name and the answer buffer this request points at
            // live in `RING`, which is never dropped, so they outlive the
            // request however this round ends.
            if unsafe { ring.submission().push(&request) }.is_err() {
                return None;
            }
        }

        // From here on the kernel owns those slots until every request has
        // come back, so there is no early return: a round that cannot be
        // finished retires the ring rather than reusing the slots.
        let mut codes = vec![None; names.len()];
        let mut reaped = 0;
        for _ in 0..MAX_WAITS {
            if ring.submit_and_wait(names.len() - reaped).is_err() {
                break;
            }
            // Completions arrive in whatever order they finish; `user_data`
            // says which name each one belongs to.
            for completion in ring.completion() {
                if let Some(code) = codes.get_mut(completion.user_data() as usize) {
                    *code = Some(completion.result());
                    reaped += 1;
                }
            }
            if reaped == names.len() {
                return collect(&codes, &slots[..names.len()], mask);
            }
        }
        *usable = false;
        None
    }

    /// Turn the completions into the answers the non-batched helper gives.
    ///
    /// `None` sends the whole batch back to the plain loop, which is what
    /// `stat` does when the kernel answers with fewer fields than were asked
    /// for.
    fn collect(
        codes: &[Option<i32>],
        slots: &[Slot],
        mask: StatMask,
    ) -> Option<Vec<io::Result<StatFields>>> {
        codes
            .iter()
            .zip(slots)
            .map(|(code, slot)| match code {
                Some(0) => {
                    let got = StatxFlags::from_bits_retain(slot.answer.stx_mask);
                    got.contains(linux::required_mask(mask))
                        .then(|| Ok(linux::from_statx(&slot.answer, mask, got)))
                }
                // A completion carries a negative errno, the way the syscall
                // would have returned one.
                Some(errno) if *errno < 0 => Some(Err(io::Error::from_raw_os_error(-errno))),
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    #[cfg(unix)]
    use std::os::fd::AsFd;

    const EVERYTHING: StatMask = StatMask {
        file_type: true,
        size: true,
        blocks: true,
        id: true,
        time: Some(MetadataTimeField::Modification),
    };

    /// The tests below all stat the same handful of names through a directory
    /// fd. This is the fd, and the names, in the order they are asked for.
    #[cfg(unix)]
    fn sample_dir() -> (tempfile::TempDir, Vec<OsString>) {
        let dir = tempfile::tempdir().unwrap();
        File::create(dir.path().join("one"))
            .unwrap()
            .write_all(b"1")
            .unwrap();
        File::create(dir.path().join("two"))
            .unwrap()
            .write_all(b"22")
            .unwrap();
        fs::create_dir(dir.path().join("three")).unwrap();
        let names = ["one", "two", "three", "missing"]
            .iter()
            .map(OsString::from)
            .collect();
        (dir, names)
    }

    /// `io::Error` is not comparable, so compare what the caller can see.
    #[cfg(unix)]
    fn describe(answer: &io::Result<StatFields>) -> Result<StatFields, i32> {
        match answer {
            Ok(fields) => Ok(*fields),
            Err(e) => Err(e.raw_os_error().unwrap_or(-1)),
        }
    }

    /// A batch answers every name, in order, with the same values one call per
    /// name would give - including the error for the name that is not there.
    #[cfg(unix)]
    #[test]
    fn a_batch_matches_stating_each_name_on_its_own() {
        let (dir, names) = sample_dir();
        let handle = File::open(dir.path()).unwrap();

        let batched = stat_batch(handle.as_fd(), &names, Follow::No, EVERYTHING);
        let one_at_a_time: Vec<_> = names
            .iter()
            .map(|name| stat_at(handle.as_fd(), name, Follow::No, EVERYTHING))
            .collect();

        assert_eq!(batched.len(), names.len());
        for (batched, single) in batched.iter().zip(&one_at_a_time) {
            assert_eq!(describe(batched), describe(single));
        }

        // And the order really is the order the names were given in.
        assert_eq!(batched[0].as_ref().unwrap().size, Some(1));
        assert_eq!(batched[1].as_ref().unwrap().size, Some(2));
        assert_eq!(batched[2].as_ref().unwrap().is_dir, Some(true));
        assert!(batched[3].is_err());
    }

    /// A name that is not there fails in its own slot and leaves the rest
    /// alone.
    #[cfg(unix)]
    #[test]
    fn a_missing_name_only_fails_its_own_slot() {
        let (dir, names) = sample_dir();
        let handle = File::open(dir.path()).unwrap();

        let answers = stat_batch(handle.as_fd(), &names, Follow::No, EVERYTHING);

        assert_eq!(
            answers[3].as_ref().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(answers[0].is_ok());
        assert!(answers[1].is_ok());
        assert!(answers[2].is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn an_empty_batch_is_an_empty_answer() {
        let dir = tempfile::tempdir().unwrap();
        let handle = File::open(dir.path()).unwrap();
        assert!(stat_batch(handle.as_fd(), &[], Follow::No, EVERYTHING).is_empty());
    }

    /// The batch and `stat` on the full path have to agree, or `du` would
    /// report different numbers depending on which traversal it took.
    #[cfg(unix)]
    #[test]
    fn a_batch_matches_stat_on_the_full_path() {
        let (dir, names) = sample_dir();
        let handle = File::open(dir.path()).unwrap();

        let answers = stat_batch(handle.as_fd(), &names[..3], Follow::No, EVERYTHING);
        for (name, answer) in names.iter().zip(&answers) {
            let expected = stat(&dir.path().join(name), Follow::No, EVERYTHING).unwrap();
            assert_eq!(answer.as_ref().unwrap(), &expected);
        }
    }

    /// The io_uring path and the plain loop must produce the same thing. Both
    /// are run here, so the comparison is real and not a no-op on a machine
    /// where the ring happens to be unavailable.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[test]
    fn the_ring_and_the_loop_agree() {
        let (dir, names) = sample_dir();
        let handle = File::open(dir.path()).unwrap();

        let looped = stat_one_by_one(handle.as_fd(), &names, Follow::No, EVERYTHING);
        let Some(ringed) = uring::stat_batch(handle.as_fd(), &names, Follow::No, EVERYTHING) else {
            // No ring here (a container, a hardened kernel). Nothing to
            // compare, and that is not a failure.
            return;
        };

        assert_eq!(ringed.len(), looped.len());
        for (ringed, looped) in ringed.iter().zip(&looped) {
            assert_eq!(describe(ringed), describe(looped));
        }
    }

    /// More names than fit in one ring, so the batch has to take several
    /// rounds and still keep the order.
    #[cfg(unix)]
    #[test]
    fn a_batch_larger_than_one_round_keeps_its_order() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<OsString> = (0..600u32)
            .map(|i| {
                let name = OsString::from(format!("f{i}"));
                File::create(dir.path().join(&name))
                    .unwrap()
                    .write_all(&vec![b'x'; i as usize])
                    .unwrap();
                name
            })
            .collect();
        let handle = File::open(dir.path()).unwrap();

        let answers = stat_batch(handle.as_fd(), &names, Follow::No, EVERYTHING);

        assert_eq!(answers.len(), names.len());
        for (i, answer) in answers.iter().enumerate() {
            assert_eq!(answer.as_ref().unwrap().size, Some(i as u64));
        }
    }

    /// `Follow` has to reach the batch: with `Follow::No` a link is a link,
    /// with `Follow::Yes` it is whatever it points at.
    #[cfg(unix)]
    #[test]
    fn a_batch_follows_links_only_when_asked_to() {
        let dir = tempfile::tempdir().unwrap();
        File::create(dir.path().join("target"))
            .unwrap()
            .write_all(b"abcdefgh")
            .unwrap();
        std::os::unix::fs::symlink("target", dir.path().join("link")).unwrap();
        let handle = File::open(dir.path()).unwrap();
        let names = vec![OsString::from("link")];

        let not_followed = stat_batch(handle.as_fd(), &names, Follow::No, EVERYTHING);
        assert_eq!(not_followed[0].as_ref().unwrap().is_symlink, Some(true));

        let followed = stat_batch(handle.as_fd(), &names, Follow::Yes, EVERYTHING);
        assert_eq!(followed[0].as_ref().unwrap().is_symlink, Some(false));
        assert_eq!(followed[0].as_ref().unwrap().size, Some(8));
    }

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
