//! Opening a file whose bytes `hipc` sends, refusing what a caller did not mean to send: a
//! symlink, which could point at the config file and upload its tokens, and anything but a
//! regular file, such as a FIFO, whose read would wait for a writer that never comes.
//!
//! `O_NOFOLLOW` on [`open_regular`] covers only the last component of the path: a symlink
//! earlier in it, such as `/tmp` on macOS or a linked directory, is followed there.
//! [`open_regular_no_symlinks`] additionally walks every ancestor directory component from `/`
//! or `CWD` via held directory descriptors opened with `O_DIRECTORY | O_NOFOLLOW`, so an
//! upload source can never traverse an intermediate symlinked directory either.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use rustix::io::Errno;

/// The flags of every read of a file a caller names: read only, never through a symlink as
/// the last component, and closed on exec. `O_NONBLOCK`: opening a FIFO returns at once
/// instead of waiting for a writer, so the check on the descriptor refuses it. A regular file
/// ignores the flag.
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// The flags of every ancestor directory step in [`open_regular_no_symlinks`]: must be a real
/// directory, never a symlink, and closed on exec.
const DIR_NOFOLLOW_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Why [`open_regular`] or [`open_regular_no_symlinks`] refused a path.
#[derive(Debug)]
pub enum OpenRegularError {
    /// A checked component of the path is a symlink, which is never followed.
    Symlink,
    /// The path names a directory, a FIFO, a device, or a socket.
    NotRegular,
    /// The open or the check on the open descriptor failed.
    Io(io::Error),
}

/// Opens `path` for reading without following a symlink as its last component, and checks
/// on the open descriptor that it is a regular file, so the check and the read are of the
/// same file.
///
/// # Errors
///
/// [`OpenRegularError::Symlink`] for a symlink, [`OpenRegularError::NotRegular`] for
/// anything but a regular file, and [`OpenRegularError::Io`] when the open or the check
/// fails, a missing file included.
pub fn open_regular(path: &Path) -> Result<File, OpenRegularError> {
    open_regular_at(CWD, path)
}

/// Opens `path` for reading without following any symlink in any ancestor directory or in the
/// final file component, walking from `/` (for an absolute path) or `CWD` (for a relative
/// path) through held directory descriptors opened with `O_DIRECTORY | O_NOFOLLOW`.
///
/// # Errors
///
/// [`OpenRegularError::Symlink`] when any ancestor directory or the final component is a
/// symlink, [`OpenRegularError::NotRegular`] for anything other than a regular file, and
/// [`OpenRegularError::Io`] when any open or metadata check fails.
pub fn open_regular_no_symlinks(path: &Path) -> Result<File, OpenRegularError> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() {
        return open_regular_at(CWD, path);
    }
    let start = if raw.starts_with(b"/") { "/" } else { "." };
    let mut dir = open_dir_nofollow(CWD, OsStr::new(start))?;
    let mut segments = raw
        .split(|&b| b == b'/')
        .filter(|seg| !seg.is_empty())
        .map(OsStr::from_bytes)
        .peekable();
    let trailing_slash = raw.ends_with(b"/");
    while let Some(seg) = segments.next() {
        if !trailing_slash && segments.peek().is_none() {
            return open_regular_at(&dir, Path::new(seg));
        }
        dir = open_dir_nofollow(&dir, seg)?;
    }
    Err(OpenRegularError::NotRegular)
}

fn open_dir_nofollow(dir: impl AsFd, name: &OsStr) -> Result<OwnedFd, OpenRegularError> {
    let dir_fd = dir.as_fd();
    match rustix::fs::openat(dir_fd, name, DIR_NOFOLLOW_FLAGS, Mode::empty()) {
        Ok(fd) => Ok(fd),
        // Linux returns `ENOTDIR` when `O_DIRECTORY | O_NOFOLLOW` lands on a symlink inode, while
        // Darwin returns `ELOOP` and BSDs return `EMLINK` / `EFTYPE`; `fstatat(AT_SYMLINK_NOFOLLOW)`
        // on the held parent FD classifies every symlink across platforms.
        Err(e) => {
            let is_link = e == Errno::LOOP
                || rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink);
            if is_link {
                Err(OpenRegularError::Symlink)
            } else {
                Err(OpenRegularError::Io(e.into()))
            }
        }
    }
}

/// [`open_regular`] of `name` in the directory `dir` holds open, so a private file is opened
/// in the directory that was checked, not in whatever its path names by then.
///
/// # Errors
///
/// As [`open_regular`]'s.
pub(crate) fn open_regular_at(dir: impl AsFd, name: &Path) -> Result<File, OpenRegularError> {
    let file = match rustix::fs::openat(dir, name, READ_FLAGS, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::LOOP) => return Err(OpenRegularError::Symlink),
        Err(e) => return Err(OpenRegularError::Io(e.into())),
    };
    let metadata = file.metadata().map_err(OpenRegularError::Io)?;
    if metadata.is_file() {
        Ok(file)
    } else {
        Err(OpenRegularError::NotRegular)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::path::PathBuf;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("system temp_dir exists");
        let dir = base.join(format!("hipc-regular-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn a_regular_file_opens_and_reads() {
        let dir = temp_dir("file");
        let path = dir.join("compose.yaml");
        std::fs::write(&path, b"services: {}\n").unwrap();
        let mut text = String::new();
        open_regular(&path)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "services: {}\n");
        let mut strict_text = String::new();
        open_regular_no_symlinks(&path)
            .unwrap()
            .read_to_string(&mut strict_text)
            .unwrap();
        assert_eq!(strict_text, "services: {}\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_symlink_is_refused_even_to_a_regular_file() {
        let dir = temp_dir("link");
        std::fs::write(dir.join("target"), b"token").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink("target", &link).unwrap();
        assert!(matches!(
            open_regular(&link),
            Err(OpenRegularError::Symlink)
        ));
        assert!(matches!(
            open_regular_no_symlinks(&link),
            Err(OpenRegularError::Symlink)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn intermediate_directory_symlinks_are_refused_by_strict_walk() {
        let dir = temp_dir("parent-link");
        let real_sub = dir.join("real");
        let nested = real_sub.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(real_sub.join("secret.txt"), b"token").unwrap();
        std::fs::write(nested.join("deep.txt"), b"deep-token").unwrap();
        std::fs::write(dir.join("outside.txt"), b"outside").unwrap();

        let linked_dir = dir.join("linked");
        std::os::unix::fs::symlink(&real_sub, &linked_dir).unwrap();

        for via_link in [
            linked_dir.join("secret.txt"),
            linked_dir.join("nested").join("deep.txt"),
            PathBuf::from(format!("{}/../outside.txt", linked_dir.display())),
            PathBuf::from(format!("{}/", linked_dir.display())),
        ] {
            assert!(matches!(
                open_regular_no_symlinks(&via_link),
                Err(OpenRegularError::Symlink)
            ));
        }

        // Valid nested and dot-normalized real paths still open cleanly, and relative paths walk
        // from CWD without traversing symlinks.
        let ok_nested = open_regular_no_symlinks(&nested.join("deep.txt")).unwrap();
        assert_eq!(ok_nested.metadata().unwrap().len(), 10);
        let rel_ok = open_regular_no_symlinks(Path::new("Cargo.toml")).unwrap();
        assert!(rel_ok.metadata().unwrap().is_file());

        // Root, trailing-slash directories, and `.` are NotRegular; empty and missing directories
        // are Io(NotFound).
        assert!(matches!(
            open_regular_no_symlinks(Path::new("/")),
            Err(OpenRegularError::NotRegular)
        ));
        assert!(matches!(
            open_regular_no_symlinks(Path::new(&format!("{}/", real_sub.display()))),
            Err(OpenRegularError::NotRegular)
        ));
        assert!(matches!(
            open_regular_no_symlinks(Path::new(".")),
            Err(OpenRegularError::NotRegular)
        ));
        assert!(matches!(
            open_regular_no_symlinks(Path::new("")),
            Err(OpenRegularError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            open_regular_no_symlinks(&dir.join("missing-dir").join("file.txt")),
            Err(OpenRegularError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            open_regular_no_symlinks(&dir.join("outside.txt").join("child.txt")),
            Err(OpenRegularError::Io(_))
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_directory_and_a_fifo_are_not_regular() {
        let dir = temp_dir("special");
        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(matches!(
            open_regular(&dir),
            Err(OpenRegularError::NotRegular)
        ));
        assert!(matches!(
            open_regular(&fifo),
            Err(OpenRegularError::NotRegular)
        ));
        assert!(matches!(
            open_regular_no_symlinks(&fifo),
            Err(OpenRegularError::NotRegular)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_file_is_the_io_error() {
        let dir = temp_dir("missing");
        let opened = open_regular(&dir.join("missing"));
        assert!(
            matches!(&opened, Err(OpenRegularError::Io(e)) if e.kind() == io::ErrorKind::NotFound)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
