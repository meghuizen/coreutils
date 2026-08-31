// This file is part of the uutils coreutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

// Unix-specific implementations for the rm utility

// spell-checker:ignore fstatat unlinkat statx behaviour

use indicatif::ProgressBar;
use std::ffi::OsStr;
use std::fs;
use std::io::{IsTerminal, stdin};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use uucore::display::Quotable;
use uucore::error::{FromIo, strip_errno};
use uucore::prompt_yes;
use uucore::safe_traversal::{DirFd, FileType, SymlinkBehavior};
use uucore::show_error;
use uucore::translate;

use super::super::{
    InteractiveMode, Options, is_dir_empty, is_readable_metadata, prompt_descend, remove_file,
    report_verbose_write_error, show_permission_denied_error, show_removal_error,
    verbose_removed_directory, verbose_removed_file,
};

#[inline]
fn mode_readable(mode: libc::mode_t) -> bool {
    (mode & libc::S_IRUSR) != 0
}

#[inline]
fn mode_writable(mode: libc::mode_t) -> bool {
    (mode & libc::S_IWUSR) != 0
}

/// File prompt that reuses existing stat data to avoid extra statx calls
fn prompt_file_with_stat(path: &Path, stat: &libc::stat, options: &Options) -> bool {
    if options.interactive == InteractiveMode::Never {
        return true;
    }

    let is_symlink = ((stat.st_mode as libc::mode_t) & libc::S_IFMT) == libc::S_IFLNK;
    let writable = mode_writable(stat.st_mode as libc::mode_t);
    let len = stat.st_size as u64;
    let stdin_ok = options.__presume_input_tty.unwrap_or(false) || stdin().is_terminal();

    // Match original behaviour:
    // - Interactive::Always: always prompt; use non-protected wording when writable,
    //   otherwise fall through to protected wording.
    if options.interactive == InteractiveMode::Always {
        if is_symlink {
            return prompt_yes!("remove symbolic link {}?", path.quote());
        }
        if writable {
            return if len == 0 {
                prompt_yes!("remove regular empty file {}?", path.quote())
            } else {
                prompt_yes!("remove file {}?", path.quote())
            };
        }
        // Not writable: use protected wording below
    }

    // Interactive::Once or ::PromptProtected (and non-writable Always) paths
    match (stdin_ok, writable, len == 0) {
        (false, _, _) if options.interactive == InteractiveMode::PromptProtected => true,
        (_, true, _) => true,
        (_, false, true) => prompt_yes!(
            "remove write-protected regular empty file {}?",
            path.quote()
        ),
        _ => prompt_yes!("remove write-protected regular file {}?", path.quote()),
    }
}

/// Directory prompt that reuses existing stat data to avoid extra statx calls
fn prompt_dir_with_mode(path: &Path, mode: libc::mode_t, options: &Options) -> bool {
    if options.interactive == InteractiveMode::Never {
        return true;
    }

    let readable = mode_readable(mode as libc::mode_t);
    let writable = mode_writable(mode as libc::mode_t);
    let stdin_ok = options.__presume_input_tty.unwrap_or(false) || stdin().is_terminal();

    match (stdin_ok, readable, writable, options.interactive) {
        (false, _, _, InteractiveMode::PromptProtected)
        | (false, false, false, InteractiveMode::Never) => true,
        (_, false, false, _) => prompt_yes!(
            "attempt removal of inaccessible directory {}?",
            path.quote()
        ),
        (_, false, true, InteractiveMode::Always) => {
            prompt_yes!(
                "attempt removal of inaccessible directory {}?",
                path.quote()
            )
        }
        (_, true, false, _) => prompt_yes!("remove write-protected directory {}?", path.quote()),
        (_, _, _, InteractiveMode::Always) => prompt_yes!("remove directory {}?", path.quote()),
        (_, _, _, _) => true,
    }
}

/// Whether the given file or directory is readable.
pub fn is_readable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| is_readable_metadata(&metadata))
}

/// Remove a single file using safe traversal
pub fn safe_remove_file(
    path: &Path,
    options: &Options,
    progress_bar: Option<&ProgressBar>,
) -> Option<bool> {
    // If there is no parent (path is directly under cwd), unlinkat relative to "."
    let parent = path.parent().unwrap_or(Path::new("."));
    let file_name = path.file_name()?;

    let dir_fd = DirFd::open(parent, SymlinkBehavior::Follow).ok()?;

    match dir_fd.unlink_at(file_name, false) {
        Ok(_) => {
            // Update progress bar for file removal
            if let Some(pb) = progress_bar {
                pb.inc(1);
            }
            report_verbose_write_error(verbose_removed_file(path, options));
            Some(false)
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                show_error!("cannot remove {}: {}", path.quote(), strip_errno(&e));
            } else {
                let _ = show_removal_error(e, path);
            }
            Some(true)
        }
    }
}

/// Remove an empty directory using safe traversal
pub fn safe_remove_empty_dir(
    path: &Path,
    options: &Options,
    progress_bar: Option<&ProgressBar>,
) -> Option<bool> {
    let parent = path.parent().unwrap_or(Path::new("."));
    let dir_name = path.file_name()?;

    let dir_fd = DirFd::open(parent, SymlinkBehavior::Follow).ok()?;

    match dir_fd.unlink_at(dir_name, true) {
        Ok(_) => {
            // Update progress bar for directory removal
            if let Some(pb) = progress_bar {
                pb.inc(1);
            }
            report_verbose_write_error(verbose_removed_directory(path, options));
            Some(false)
        }
        Err(e) => {
            let e =
                e.map_err_context(|| translate!("rm-error-cannot-remove", "file" => path.quote()));
            show_error!("{e}");
            Some(true)
        }
    }
}

/// Helper to handle errors with force mode consideration
fn handle_error_with_force(e: std::io::Error, path: &Path, options: &Options) -> bool {
    // Permission denied errors should be shown even in force mode
    // This matches GNU rm behavior
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        show_permission_denied_error(path);
        return true;
    }

    if !options.force {
        let e = e.map_err_context(|| translate!("rm-error-cannot-remove", "file" => path.quote()));
        show_error!("{e}");
    }
    !options.force
}

/// Helper to handle permission denied errors
fn handle_permission_denied(
    dir_fd: &DirFd,
    entry_name: &OsStr,
    entry_path: &Path,
    options: &Options,
) -> bool {
    // When we can't open a subdirectory due to permission denied,
    // try to remove it directly (it might be empty).
    // This matches GNU rm behavior with -f flag.
    if let Err(_remove_err) = dir_fd.unlink_at(entry_name, true) {
        // The directory is not empty (or another error) and we can't read it
        // to remove its contents. Report the original permission denied error.
        // This matches GNU rm behavior — the real problem is we lack
        // permission to traverse the directory.
        show_permission_denied_error(entry_path);
        return true;
    }
    // Successfully removed empty directory
    report_verbose_write_error(verbose_removed_directory(entry_path, options));
    false
}

/// Helper to handle unlink operation with error reporting
///
/// `trust_entry_type` says `is_dir` came from the directory read and was not
/// confirmed by a stat, so a failure that shows the type was wrong asks for a
/// recheck instead of reporting a confusing error.
#[cfg(not(target_os = "redox"))]
fn handle_unlink(
    dir_fd: &DirFd,
    entry_name: &OsStr,
    entry_path: &Path,
    is_dir: bool,
    trust_entry_type: bool,
    options: &Options,
) -> EntryOutcome {
    if let Err(e) = dir_fd.unlink_at(entry_name, is_dir) {
        if trust_entry_type && entry_needs_recheck(&e, is_dir) {
            return EntryOutcome::Recheck;
        }
        let e = e
            .map_err_context(|| translate!("rm-error-cannot-remove", "file" => entry_path.quote()));
        show_error!("{e}");
        EntryOutcome::Done(true)
    } else {
        report_verbose_write_error(if is_dir {
            verbose_removed_directory(entry_path, options)
        } else {
            verbose_removed_file(entry_path, options)
        });
        EntryOutcome::Done(false)
    }
}

/// Helper function to remove directory handling special cases
pub fn remove_dir_with_special_cases(path: &Path, options: &Options, error_occurred: bool) -> bool {
    match fs::remove_dir(path) {
        Err(_) if !error_occurred && !is_readable(path) => {
            // For compatibility with GNU test case
            // `tests/rm/unread2.sh`, show "Permission denied" in this
            // case instead of "Directory not empty".
            show_permission_denied_error(path);
            true
        }
        Err(_) if !error_occurred && path.read_dir().is_err() => {
            // For compatibility with GNU test case on Linux
            // Check if directory is readable by attempting to read it
            show_permission_denied_error(path);
            true
        }
        Err(e) if !error_occurred => show_removal_error(e, path),
        Err(_) => {
            // If we already had errors while
            // trying to remove the children, then there is no need to
            // show another error message as we return from each level
            // of the recursion.
            error_occurred
        }
        Ok(_) => {
            report_verbose_write_error(verbose_removed_directory(path, options));
            false
        }
    }
}

/// `None` when `path` has no parent (the filesystem root). A directory whose
/// own device differs from this is a mount point, which `--preserve-root=all`
/// refuses to cross.
fn parent_device(path: &Path) -> Option<u64> {
    let parent = match path.parent()? {
        // A bare name like "b" has an empty parent, meaning the current dir.
        p if p.as_os_str().is_empty() => Path::new("."),
        p => p,
    };
    fs::metadata(parent).ok().map(|m| m.dev())
}

/// GNU prints two lines, not one, when `--preserve-root=all` stops at a device
/// boundary.
fn show_preserve_root_all_skip(path: &Path) {
    show_error!(
        "{}",
        translate!("rm-error-skipping-different-device", "file" => path.quote())
    );
    show_error!("{}", translate!("rm-error-and-preserve-root-all-in-effect"));
}

pub fn safe_remove_dir_recursive(
    path: &Path,
    options: &Options,
    progress_bar: Option<&ProgressBar>,
) -> bool {
    // Base case 1: this is a file or a symbolic link.
    // Use lstat to avoid race condition between check and use
    let (initial_mode, root_dev, root_ino) = match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_dir() => {
            return remove_file(path, options, progress_bar);
        }
        // root_dev is the tree-root device, captured once and compared against
        // every subdirectory for --one-file-system (not recomputed per level).
        Ok(metadata) => (
            metadata.permissions().mode(),
            metadata.dev(),
            metadata.ino(),
        ),
        Err(e) => {
            return show_removal_error(e, path);
        }
    };

    // A directory named directly on the command line is itself a mount point
    // when its device differs from its parent's; the recursion below only ever
    // sees its children, so this boundary has to be caught here.
    if options.preserve_root_all && parent_device(path).is_some_and(|dev| dev != root_dev) {
        show_preserve_root_all_skip(path);
        return true;
    }

    // Open the directory with DirFd for secure traversal. The lstat above
    // already established that the operand is a real directory, so a symlink
    // here can only have been swapped in since, and following it would land on
    // a tree we never named. GNU refuses the same way, opening directories
    // O_NOFOLLOW under FTS_PHYSICAL. The descent was already hardened this way;
    // this is the entry point.
    let dir_fd = match DirFd::open(path, SymlinkBehavior::NoFollow) {
        Ok(fd) => fd,
        Err(e) => {
            // If we can't open the directory for safe traversal,
            // handle the error appropriately and try to remove if possible
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                // Try to remove the directory directly if it's empty
                if fs::remove_dir(path).is_ok() {
                    report_verbose_write_error(verbose_removed_directory(path, options));
                    return false;
                }
                // If we can't read the directory AND can't remove it,
                // show permission denied error for GNU compatibility
                return show_permission_denied_error(path);
            }
            return show_removal_error(e, path);
        }
    };

    // O_NOFOLLOW only rejects a symlink as the *final* component, and a trailing
    // slash ("dir/") makes the link stop being final, so it still resolves. Pin
    // the result down by confirming the fd we hold is the inode we checked.
    match dir_fd.metadata() {
        Ok(m) if m.dev() == root_dev && m.ino() == root_ino => {}
        Ok(_) => {
            // Not necessarily a symlink: a directory swapped for another
            // directory, or an automount that only lstat failed to trigger,
            // lands here too, so don't claim ELOOP.
            show_error!(
                "{}",
                translate!("rm-error-cannot-remove-changed", "file" => path.quote())
            );
            return true;
        }
        Err(e) => {
            return show_removal_error(e, path);
        }
    }

    // Entries of the root directory have the root itself as their parent.
    let error = safe_remove_dir_recursive_impl(path, &dir_fd, options, root_dev, root_dev);

    // After processing all children, remove the directory itself
    if error {
        error
    } else {
        // Ask user permission if needed
        if options.interactive == InteractiveMode::Always
            && !prompt_dir_with_mode(path, initial_mode as libc::mode_t, options)
        {
            return false;
        }

        // Before trying to remove the directory, check if it's actually empty
        // This handles the case where some children weren't removed due to user "no" responses
        if !is_dir_empty(path) {
            // Directory is not empty, so we can't/shouldn't remove it
            // In interactive mode, this might be expected if user said "no" to some children
            // In non-interactive mode, this indicates an error (some children couldn't be removed)
            if options.interactive == InteractiveMode::Always {
                return false;
            }
            // Try to remove the directory anyway and let the system tell us why it failed
            // Use false for error_occurred since this is the main error we want to report
            return remove_dir_with_special_cases(path, options, false);
        }

        // Directory is empty and user approved removal
        if let Some(result) = safe_remove_empty_dir(path, options, progress_bar) {
            result
        } else {
            remove_dir_with_special_cases(path, options, error)
        }
    }
}

#[cfg(not(target_os = "redox"))]
pub fn safe_remove_dir_recursive_impl(
    path: &Path,
    dir_fd: &DirFd,
    options: &Options,
    root_dev: u64,
    parent_dev: u64,
) -> bool {
    // Read directory entries using safe traversal. The kernel already tells us
    // what each entry is (d_type), so take that along.
    let entries = match dir_fd.read_dir_with_types() {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            if !options.force {
                show_permission_denied_error(path);
            }
            return !options.force;
        }
        Err(e) => {
            return handle_error_with_force(e, path, options);
        }
    };

    let mut error = false;

    // An fstatat per entry is only worth it when something below actually reads
    // the result: a prompt needs the mode and the size, and --one-file-system
    // and --preserve-root=all compare devices. Plain `rm -rf` needs none of
    // that, and the directory read already said whether the entry is a
    // directory.
    let stat_needed = options.interactive != InteractiveMode::Never
        || options.one_fs
        || options.preserve_root_all;

    // Process each entry
    for (entry_name, entry_type) in entries {
        let entry_path = path.join(&entry_name);

        let mut outcome = match is_dir_from_entry_type(entry_type, stat_needed) {
            Some(is_dir) => remove_entry(
                dir_fd,
                &entry_name,
                &entry_path,
                None,
                is_dir,
                options,
                root_dev,
                parent_dev,
            ),
            None => EntryOutcome::Recheck,
        };

        // Either there was no usable type, or we trusted one and the entry
        // turned out to be something else. Stat it and decide again.
        if matches!(outcome, EntryOutcome::Recheck) {
            outcome = match dir_fd.stat_at(&entry_name, SymlinkBehavior::NoFollow) {
                Ok(stat) => {
                    let is_dir = is_dir_mode(stat.st_mode as libc::mode_t);
                    remove_entry(
                        dir_fd,
                        &entry_name,
                        &entry_path,
                        Some(&stat),
                        is_dir,
                        options,
                        root_dev,
                        parent_dev,
                    )
                }
                Err(e) => EntryOutcome::Done(handle_error_with_force(e, &entry_path, options)),
            };
        }

        if let EntryOutcome::Done(entry_error) = outcome {
            error |= entry_error;
        }
    }

    error
}

#[inline]
#[cfg(not(target_os = "redox"))]
fn is_dir_mode(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFDIR
}

/// What happened while removing one directory entry.
#[cfg(not(target_os = "redox"))]
enum EntryOutcome {
    /// Handled. `true` when an error was reported.
    Done(bool),
    /// The entry is not the type the directory read claimed, or it is already
    /// gone. Stat it and try again.
    Recheck,
}

/// Whether one entry can be handled from the directory read alone.
///
/// `Some(is_dir)` means no `fstatat` is needed. `None` means stat it, because
/// either something below needs the full metadata, or the filesystem did not
/// report a type at all (`DT_UNKNOWN`, which XFS with `ftype=0`, NFSv3,
/// CIFS/SMB, 9p and several FUSE filesystems return). This is decided per
/// entry, since one directory can mix known and unknown types.
#[cfg(not(target_os = "redox"))]
fn is_dir_from_entry_type(entry_type: Option<FileType>, stat_needed: bool) -> Option<bool> {
    if stat_needed {
        return None;
    }
    entry_type.map(FileType::is_directory)
}

/// Errors that only make sense when the entry is not the type the directory
/// read claimed, or when it is already gone. Errno numbers differ per platform,
/// so compare the raw values.
#[cfg(not(target_os = "redox"))]
fn entry_needs_recheck(e: &std::io::Error, expected_dir: bool) -> bool {
    let Some(code) = e.raw_os_error() else {
        return false;
    };
    if code == libc::ENOENT {
        return true;
    }
    if expected_dir {
        // openat(O_DIRECTORY | O_NOFOLLOW) on a file or on a symlink
        code == libc::ENOTDIR || code == libc::ELOOP
    } else {
        // unlinkat() without AT_REMOVEDIR on a directory
        code == libc::EISDIR || code == libc::EPERM
    }
}

/// Remove one directory entry.
///
/// `entry_stat` is `None` when the type came from the directory read and no
/// stat was done. In that case a type mismatch is still possible - `d_type` is
/// a snapshot, the entry can change before we act on it, and a filesystem is
/// free to report the wrong type - so the failures that reveal one return
/// [`EntryOutcome::Recheck`] instead of a confusing raw error. With a stat in
/// hand the behaviour is exactly what it was before.
#[cfg(not(target_os = "redox"))]
#[allow(clippy::too_many_arguments)]
fn remove_entry(
    dir_fd: &DirFd,
    entry_name: &OsStr,
    entry_path: &Path,
    entry_stat: Option<&libc::stat>,
    is_dir: bool,
    options: &Options,
    root_dev: u64,
    parent_dev: u64,
) -> EntryOutcome {
    let trusting_entry_type = entry_stat.is_none();

    if !is_dir {
        // Remove file - check if user wants to remove it first. Without a stat
        // there is nothing to prompt about, because prompting forces a stat.
        let approved =
            entry_stat.is_none_or(|stat| prompt_file_with_stat(entry_path, stat, options));
        if !approved {
            return EntryOutcome::Done(false);
        }
        return handle_unlink(
            dir_fd,
            entry_name,
            entry_path,
            false,
            trusting_entry_type,
            options,
        );
    }

    // Both options below compare devices and therefore force a stat, so the
    // fallback value here is never the one being compared.
    // st_dev's type varies by platform (i32 on macOS, u64 on Linux).
    #[allow(clippy::unnecessary_cast)]
    let entry_dev = entry_stat.map_or(parent_dev, |s| s.st_dev as u64);

    if options.one_fs && entry_dev != root_dev {
        show_error!(
            "{}",
            translate!("rm-error-skipping-different-device", "file" => entry_path.quote())
        );
        return EntryOutcome::Done(true);
    }

    // --preserve-root=all compares against the immediate parent rather than the
    // tree root, so a mount nested anywhere in the tree is caught even when
    // --one-file-system is not in effect.
    if options.preserve_root_all && entry_dev != parent_dev {
        show_preserve_root_all_skip(entry_path);
        return EntryOutcome::Done(true);
    }

    // Ask user if they want to descend into this directory
    if options.interactive == InteractiveMode::Always
        && !is_dir_empty(entry_path)
        && !prompt_descend(entry_path)
    {
        return EntryOutcome::Done(false);
    }

    // Recursively remove subdirectory using safe traversal. rm never follows
    // symlinks during recursion, so open with NoFollow: if an attacker swaps
    // this entry for a symlink after we learned its type, O_NOFOLLOW makes
    // openat fail instead of descending off-tree and deleting unrelated files.
    // That holds whether the type came from d_type or from a stat, so using
    // d_type does not weaken it.
    let child_dir_fd = match dir_fd.open_subdir(entry_name, SymlinkBehavior::NoFollow) {
        Ok(fd) => fd,
        Err(e) => {
            if trusting_entry_type && entry_needs_recheck(&e, true) {
                return EntryOutcome::Recheck;
            }
            // If we can't open the subdirectory for safe traversal,
            // try to handle it as best we can with safe operations
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                return EntryOutcome::Done(handle_permission_denied(
                    dir_fd, entry_name, entry_path, options,
                ));
            }
            return EntryOutcome::Done(handle_error_with_force(e, entry_path, options));
        }
    };

    let child_error =
        safe_remove_dir_recursive_impl(entry_path, &child_dir_fd, options, root_dev, entry_dev);

    if child_error {
        return EntryOutcome::Done(true);
    }

    // Ask user permission if needed for this subdirectory. Interactive mode
    // forces the stat, so the mode is available whenever this prompt runs.
    if options.interactive == InteractiveMode::Always
        && let Some(stat) = entry_stat
        && !prompt_dir_with_mode(entry_path, stat.st_mode as libc::mode_t, options)
    {
        return EntryOutcome::Done(false);
    }

    // Remove the now-empty subdirectory using safe unlinkat. The type is
    // confirmed by now: openat with O_DIRECTORY succeeded above.
    handle_unlink(dir_fd, entry_name, entry_path, true, false, options)
}

#[cfg(target_os = "redox")]
pub fn safe_remove_dir_recursive_impl(
    _path: &Path,
    _dir_fd: &DirFd,
    _options: &Options,
    _root_dev: u64,
    _parent_dev: u64,
) -> bool {
    // safe_traversal stat_at is not supported on Redox
    // This shouldn't be called on Redox, but provide a stub for compilation
    true // Return error
}

#[cfg(all(test, not(target_os = "redox")))]
mod tests {
    use super::*;

    #[test]
    fn unknown_entry_type_falls_back_to_stat() {
        // A filesystem that does not fill in d_type gives us no type, so the
        // entry must be stat'ed even when nothing else asks for it.
        assert_eq!(is_dir_from_entry_type(None, false), None);
        assert_eq!(is_dir_from_entry_type(None, true), None);
    }

    #[test]
    fn known_entry_type_skips_stat_only_when_nothing_needs_it() {
        assert_eq!(
            is_dir_from_entry_type(Some(FileType::Directory), false),
            Some(true)
        );
        assert_eq!(
            is_dir_from_entry_type(Some(FileType::RegularFile), false),
            Some(false)
        );
        assert_eq!(
            is_dir_from_entry_type(Some(FileType::Symlink), false),
            Some(false)
        );
        // Prompts and the device-comparing options still need the stat.
        assert_eq!(
            is_dir_from_entry_type(Some(FileType::Directory), true),
            None
        );
    }

    #[test]
    fn wrong_entry_type_asks_for_a_recheck() {
        let err = |code| std::io::Error::from_raw_os_error(code);

        // openat(O_DIRECTORY | O_NOFOLLOW) said the entry is not a directory.
        assert!(entry_needs_recheck(&err(libc::ENOTDIR), true));
        assert!(entry_needs_recheck(&err(libc::ELOOP), true));
        // unlinkat() without AT_REMOVEDIR said the entry is a directory.
        assert!(entry_needs_recheck(&err(libc::EISDIR), false));
        // The entry is simply gone.
        assert!(entry_needs_recheck(&err(libc::ENOENT), true));
        assert!(entry_needs_recheck(&err(libc::ENOENT), false));
        // Unrelated failures are reported, not retried.
        assert!(!entry_needs_recheck(&err(libc::EACCES), true));
        assert!(!entry_needs_recheck(&err(libc::EACCES), false));
        assert!(!entry_needs_recheck(&err(libc::EROFS), false));
    }
}
