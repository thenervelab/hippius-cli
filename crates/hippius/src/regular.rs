//! Opening a file whose bytes `hippius` sends, refusing what a caller did not mean to send: a
//! symlink, which could point at the config file and upload its tokens, and anything but a
//! regular file, such as a FIFO, whose read would wait for a writer that never comes.
//!
//! `O_NOFOLLOW` on [`open_regular`] covers only the last component of the path: a symlink
//! earlier in it, such as `/tmp` (`-> private/tmp`) or `$TMPDIR` (`/var/folders/...`, where
//! `/var -> private/var`) on macOS or a linked workspace directory, is followed there while a
//! leaf symlink at the file itself is always refused. A caller that sends a whole file away
//! passes its path through [`resolve_system_links`] first, which follows only the links the
//! system itself made.

use std::ffi::OsString;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{CWD, Mode, OFlags};
use rustix::io::Errno;

/// The flags of every read of a file a caller names: read only, never through a symlink as
/// the last component, and closed on exec. `O_NONBLOCK`: opening a FIFO returns at once
/// instead of waiting for a writer, so the check on the descriptor refuses it. A regular file
/// ignores the flag.
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// Why [`open_regular`] refused a path.
#[derive(Debug)]
pub enum OpenRegularError {
    /// The final component of the path is a symlink, which is never followed.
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

/// How many symlinks one path may go through, as Linux counts them (`path_resolution(7)`).
const MAX_LINKS: usize = 40;

/// `path` with each symlink among its parent directories replaced by what it points to, when
/// the system made that link, such as `/tmp` and `/var` on macOS: root owns the link and its
/// directory, and no one else can write that directory. The last component is kept as it is, for
/// [`open_regular`] to judge. A relative path is resolved from the working directory, whatever
/// links led there.
///
/// A component that cannot be looked up is kept, so the open that follows reports why.
///
/// # Errors
///
/// The path of the first symlink that the system did not make.
pub fn resolve_system_links(path: &Path) -> Result<PathBuf, PathBuf> {
    resolve_links(path, &|link, dir| {
        is_system_link(
            link.uid(),
            (dir.uid(), dir.mode()),
            rustix::process::geteuid().is_root(),
            std::fs::metadata("/")
                .is_ok_and(|root| (root.dev(), root.ino()) == (dir.dev(), dir.ino())),
        )
    })
}

/// Whether the system made a symlink: root owns it and its directory, and no one else can write
/// that directory. A process that runs as root (`as_root`) makes links of the same kind itself,
/// so for it only a link directly in `/` (`in_slash`) counts.
fn is_system_link(
    link_owner: u32,
    (dir_owner, dir_mode): (u32, u32),
    as_root: bool,
    in_slash: bool,
) -> bool {
    link_owner == 0 && dir_owner == 0 && dir_mode & 0o022 == 0 && (!as_root || in_slash)
}

/// [`resolve_system_links`], following each link that `follows` accepts, given the link's own
/// metadata and its directory's.
fn resolve_links(
    path: &Path,
    follows: &dyn Fn(&Metadata, &Metadata) -> bool,
) -> Result<PathBuf, PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(path.to_owned());
    };
    let reversed = |path: &Path| -> Vec<OsString> {
        let parts = path.components().rev();
        parts
            .map(Component::as_os_str)
            .map(OsString::from)
            .collect()
    };
    let mut resolved = PathBuf::new();
    let mut pending = reversed(parent);
    let mut links = 0;
    while let Some(part) = pending.pop() {
        let here = resolved.join(part);
        let Ok(target) = std::fs::read_link(&here) else {
            resolved = here;
            continue;
        };
        links += 1;
        let dir = Path::new(".").join(&resolved);
        let followed = links <= MAX_LINKS
            && std::fs::symlink_metadata(&here)
                .and_then(|link| std::fs::metadata(dir).map(|dir| follows(&link, &dir)))
                .unwrap_or(false);
        if !followed {
            return Err(here);
        }
        // An absolute target starts with `/`, and joining it replaces `resolved`.
        pending.extend(reversed(&target));
    }
    if links == 0 {
        return Ok(path.to_owned());
    }
    Ok(resolved.join(name))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::path::PathBuf;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("system temp_dir exists");
        let dir = base.join(format!("hippius-regular-{name}-{}", std::process::id()));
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
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_regular_file_under_a_symlinked_ancestor_directory_opens_while_a_leaf_symlink_is_refused() {
        let dir = temp_dir("parent-link");
        let private_tmp = dir.join("private").join("tmp");
        let private_var_folders = dir.join("private").join("var").join("folders").join("T");
        std::fs::create_dir_all(&private_tmp).unwrap();
        std::fs::create_dir_all(&private_var_folders).unwrap();
        std::fs::write(private_tmp.join("test30m.bin"), b"payload-tmp").unwrap();
        std::fs::write(private_var_folders.join("job.bin"), b"payload-var").unwrap();

        let tmp_link = dir.join("tmp");
        let var_link = dir.join("var");
        std::os::unix::fs::symlink(dir.join("private").join("tmp"), &tmp_link).unwrap();
        std::os::unix::fs::symlink(dir.join("private").join("var"), &var_link).unwrap();
        std::os::unix::fs::symlink("test30m.bin", private_tmp.join("leaf-link.bin")).unwrap();

        let mut tmp_bytes = String::new();
        open_regular(&tmp_link.join("test30m.bin"))
            .unwrap()
            .read_to_string(&mut tmp_bytes)
            .unwrap();
        assert_eq!(tmp_bytes, "payload-tmp");

        let mut var_bytes = String::new();
        open_regular(&var_link.join("folders").join("T").join("job.bin"))
            .unwrap()
            .read_to_string(&mut var_bytes)
            .unwrap();
        assert_eq!(var_bytes, "payload-var");

        assert!(matches!(
            open_regular(&tmp_link.join("leaf-link.bin")),
            Err(OpenRegularError::Symlink)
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

    #[test]
    fn a_path_is_resolved_through_the_links_that_are_followed_and_no_other() {
        let dir = temp_dir("resolve");
        std::fs::create_dir_all(dir.join("real/sub")).unwrap();
        std::fs::write(dir.join("real/sub/f"), b"data").unwrap();
        let link = |target: &Path, name: &str| {
            std::os::unix::fs::symlink(target, dir.join(name)).unwrap();
        };
        link(Path::new("real"), "relative");
        link(&dir.join("relative"), "absolute");
        link(Path::new("loop"), "loop");
        link(Path::new("sub/f"), "real/leaf");
        let all = |path: &str| resolve_links(&dir.join(path), &|_, _| true);
        let none = |path: &str| resolve_links(&dir.join(path), &|_, _| false);

        assert_eq!(all("absolute/sub/f"), Ok(dir.join("real/sub/f")));
        assert_eq!(
            all("relative/sub/../sub/f"),
            Ok(dir.join("real/sub/../sub/f"))
        );
        // The last component is not resolved, so the open still refuses a link there.
        assert_eq!(all("relative/leaf"), Ok(dir.join("real/leaf")));
        assert_eq!(all("loop/f"), Err(dir.join("loop")));
        // What does not exist is kept, and the open says so.
        assert_eq!(all("relative/no/f"), Ok(dir.join("real/no/f")));

        assert_eq!(none("absolute/sub/f"), Err(dir.join("absolute")));
        assert_eq!(none("real/sub/f"), Ok(dir.join("real/sub/f")));
        assert_eq!(none("real/leaf"), Ok(dir.join("real/leaf")));
        for whole in ["/", "", "..", "Cargo.toml", "src/lib.rs"] {
            let whole = Path::new(whole);
            assert_eq!(resolve_links(whole, &|_, _| false), Ok(whole.to_owned()));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_link_the_system_made_is_followed() {
        // A link this test made is not the system's, whoever runs the test.
        let dir = temp_dir("system");
        std::fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink("real", dir.join("link")).unwrap();
        assert_eq!(
            resolve_system_links(&dir.join("link/f")),
            Err(dir.join("link"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
        // `/etc` is a link to `private/etc` on macOS and a directory on Linux.
        let hosts = resolve_system_links(Path::new("/etc/hosts")).unwrap();
        assert_eq!(
            hosts.parent().unwrap(),
            std::fs::canonicalize("/etc").unwrap()
        );

        let user = 1000;
        assert!(is_system_link(0, (0, 0o755), false, false));
        assert!(!is_system_link(user, (0, 0o755), false, true));
        assert!(!is_system_link(0, (user, 0o755), false, false));
        assert!(!is_system_link(0, (0, 0o1777), false, false));
        assert!(!is_system_link(0, (0, 0o775), false, false));
        assert!(is_system_link(0, (0, 0o755), true, true));
        assert!(!is_system_link(0, (0, 0o755), true, false));
    }
}
