//! A private file: the config file, an AWS file, or a file a flag names that holds a
//! secret, read and written through its directory's descriptor so nothing can swap it
//! between the check and the use. The config module's docs say what is checked and why.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::phrase::{io_reason, quote_path};
use crate::regular::{OpenRegularError, open_regular_at};

thread_local! {
    /// What [`on_lock_wait`] set on this thread.
    static LOCK_WAIT: std::cell::RefCell<Option<LockWait>> = const { std::cell::RefCell::new(None) };
}

/// What a lock does before it waits ([`on_lock_wait`]).
type LockWait = Box<dyn Fn(&str)>;

/// Sets what a lock on this thread does before it waits for another process that holds the
/// lock of the config file or an AWS file: `note` is given a sentence that names the file,
/// such as ``waiting for another run of hippius to finish with the config file `/h/c.toml` ``.
/// `hippius s3 configure` holds its lock across its question, so without a word a second run
/// would seem to hang. The library never prints; the binary decides where the sentence goes.
/// Thread-local, so a test sees only its own.
pub fn on_lock_wait(note: impl Fn(&str) + 'static) {
    LOCK_WAIT.with(|hook| *hook.borrow_mut() = Some(Box::new(note)));
}

thread_local! {
    /// The warnings for files [`PrivateFile::write`] on this thread replaced while they had
    /// another hard link, until [`take_split_link_warnings`] takes them.
    static SPLIT_LINKS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn note_split_link(guarded: Guarded, path: &Path) {
    let warning = guarded.split_link_warning(path);
    SPLIT_LINKS.with(|links| links.borrow_mut().push(warning));
}

/// Every warning for a private file this thread replaced while it had another hard link,
/// in the order of the writes, once. A write renames a new file over the old name, so the
/// other link keeps the old contents; the binary warns (tenet 8). A directory sync that
/// fails after the rename still notes it: the link is already split. Empty when no write
/// split a link. Thread-local, so a test sees only its own writes.
pub fn take_split_link_warnings() -> Vec<String> {
    SPLIT_LINKS.with(|links| std::mem::take(&mut *links.borrow_mut()))
}

/// The bytes of the private file at `path`, which the flag `flag` names, held to the config
/// file's checks (tenet 8): a regular file of the current user, not a symlink, with no bits
/// for the group or others, at most 1 MiB, in a directory no one else can write. `what`
/// names the file in a refusal and `holds` says what it holds ("the invite token file ... has
/// permission bits for the group or others, and it holds an invite token"). The bytes are
/// cleared when dropped. Returns `Ok(None)` when nothing is at the path, which the caller
/// refuses in its own words, without quoting the path.
///
/// # Errors
///
/// `usage` when a check refuses the file, with the `chmod` that fixes it where one does.
pub fn read_private_file(
    path: &Path,
    flag: &'static str,
    what: &'static str,
    holds: &'static str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let guarded = Guarded {
        what,
        holds,
        included: None,
        named_by: NamedBy::Flag(flag),
    };
    PrivateFile::load(path, guarded)
}

/// Rewrites the private file at `path` under its lock: reads it as [`read_private_file`]
/// does (empty when it does not exist yet), hands the bytes to `edit`, and writes what
/// `edit` returns through a temporary file, a sync, and a rename, as the config file is
/// written (tenet 8). `variable` is the environment variable whose value names the file's
/// place, such as `HOME`, for the hints; `what` and `holds` name the file and its contents
/// in a refusal, as for [`read_private_file`]. The directory must exist already; nothing is
/// created above the file. An error from `edit` writes nothing. Blocks while another run of
/// `hippius` holds the lock.
///
/// # Errors
///
/// `usage` when a check refuses the file or its directory, or the directory is missing, with
/// the `chmod` that fixes it where one does; the error `edit` returns; `internal` when the
/// write or sync fails for another reason.
pub fn rewrite_private_file(
    path: &Path,
    variable: &'static str,
    what: &'static str,
    holds: &'static str,
    edit: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    let guarded = Guarded {
        what,
        holds,
        included: None,
        named_by: NamedBy::Variable(variable),
    };
    let Some(file) = PrivateFile::existing(path, guarded)? else {
        return Err(Error::usage(
            format!(
                "the directory of {what} {} does not exist",
                quote_path(path)
            ),
            format!("create the directory with `chmod 700`, or set `{variable}` to another one"),
        ));
    };
    let _lock = file.lock()?;
    let old = file.read()?.unwrap_or_default();
    let new = edit(&old)?;
    file.write(&new)
}

/// Creates `dir` and each missing directory above it, each with mode `0700`, and sets that
/// mode again on each one it created, since `mkdir` masks it with the umask: under `0277`
/// the directory would be `0500`, and no file could be created in it. A directory that
/// another process creates first is left as it is. The mode is set through a descriptor
/// opened without following a symlink, so a name swapped for a link after the create is
/// never followed; a umask that also clears the owner's read bit leaves a directory that
/// cannot be opened, and that fails as it did before.
fn create_private_dirs(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() || fs::symlink_metadata(dir).is_ok() {
        return Ok(());
    }
    dir.parent().map_or(Ok(()), create_private_dirs)?;
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        created => created?,
    }
    let fd = rustix::fs::open(dir, DIRECTORY_FLAGS, Mode::empty())?;
    Ok(rustix::fs::fchmod(&fd, Mode::RWXU)?)
}

/// `bytes`, read from a private file, as UTF-8 text, or `None` when they are not: either way
/// no copy of them is left uncleared, the one the failed conversion hands back included.
pub(crate) fn utf8_text(mut bytes: Zeroizing<Vec<u8>>) -> Option<Zeroizing<String>> {
    String::from_utf8(std::mem::take(&mut *bytes))
        .map_err(|refused| drop(Zeroizing::new(refused.into_bytes())))
        .ok()
        .map(Zeroizing::new)
}

/// The directory a config path lives in.
pub(crate) fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// A private file `hippius` reads and writes, as its messages name it: what it is, what it
/// holds, and the variable or flag that names it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Guarded {
    pub(crate) what: &'static str,
    pub(crate) holds: &'static str,
    /// The noun in a split-link warning's ", {noun} included", or `None` when that
    /// warning names no secret. Not [`Self::holds`]: the config file's errors say "API
    /// tokens" and the warning says "tokens", the sentence 0.16 printed. The AWS config
    /// file names none, since it holds an endpoint. A file this process only reads leaves
    /// it unset; nothing rewrites it, so no warning is built.
    pub(crate) included: Option<&'static str>,
    pub(crate) named_by: NamedBy,
}

impl Guarded {
    /// The warning after a write renamed a new file over one that had another hard link
    /// (tenet 8). The clause comes from [`Self::included`].
    fn split_link_warning(self, path: &Path) -> String {
        let clause = self
            .included
            .map_or(String::new(), |noun| format!(", {noun} included"));
        format!(
            "{} {} had another hard link, which still holds its old contents{clause}; \
             only this name was changed",
            self.what,
            quote_path(path)
        )
    }
}

/// What names a private file's path, which a hint tells the person to change.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NamedBy {
    /// An environment variable, such as `HIPPIUS_CONFIG`.
    Variable(&'static str),
    /// A flag, such as `--cluster-key-file`.
    Flag(&'static str),
    /// A flag that names the file's directory, or the one above it, such as `--cache-dir`.
    DirectoryFlag(&'static str),
}

impl NamedBy {
    /// The variable or flag in backticks, as a message names it: `` `--secrets-file` ``.
    pub(crate) fn name(self) -> String {
        match self {
            Self::Variable(name) | Self::Flag(name) | Self::DirectoryFlag(name) => {
                format!("`{name}`")
            }
        }
    }

    /// The start of a hint that names another path, before the path: "set `HIPPIUS_CONFIG`
    /// to", or "pass `--cluster-key-file`".
    fn point_at(self) -> String {
        match self {
            Self::Variable(name) => format!("set `{name}` to"),
            Self::Flag(name) | Self::DirectoryFlag(name) => format!("pass `{name}`"),
        }
    }

    /// A hint that names another directory for the file: "set `HIPPIUS_CONFIG` to a file in
    /// {directory}", or "pass `--cache-dir` {directory}".
    fn point_into(self, directory: &str) -> String {
        let file_in = match self {
            Self::Variable(_) | Self::Flag(_) => "a file in ",
            Self::DirectoryFlag(_) => "",
        };
        format!("{} {file_in}{directory}", self.point_at())
    }
}

/// The flags of every directory open. `O_DIRECTORY` keeps the open from blocking on a FIFO
/// planted at the name, and `O_NOFOLLOW` refuses a symlink as the last component.
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The mode of every file `hippius` creates: read and write for the owner only.
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);

/// The largest private file `hippius` reads, in bytes: 1 MiB. Arbitrary: far above any config
/// or AWS file a person keeps, and small enough that a wrong path fails at once.
pub(crate) const MAX_FILE_BYTES: usize = 1 << 20;

/// The flags that create a file only when the name is free, and never through a symlink
/// planted at the name.
const CREATE_NEW: OFlags = OFlags::CREATE.union(OFlags::EXCL).union(OFlags::NOFOLLOW);

/// A private file: its directory, opened without following a symlink and checked on the
/// open descriptor, and its name in that directory. Every read, lock, create, and rename
/// goes through that descriptor, so nothing can swap the directory between the check and
/// the use, even when an ancestor directory is writable by someone else.
///
/// The directory must be a directory itself, not a symlink to one, owned by the effective
/// user, and writable by no one else: anyone who can write it could replace the file with
/// one that names their own token, API origin, or S3 endpoint. The file is opened without
/// following a symlink, and must be a regular file owned by the effective user with no
/// permission bits for the group or others, as OpenSSH requires of a private key.
///
/// The checks cover the owner and the mode bits only, not an access-control list; the
/// module docs say why.
#[derive(Debug)]
pub(crate) struct PrivateFile {
    dir: fs::File,
    /// The file's name in `dir`.
    name: OsString,
    /// The file's full path, for messages.
    path: PathBuf,
    guarded: Guarded,
}

impl PrivateFile {
    /// Opens and checks the directory of `path`, first creating it, and each missing
    /// directory above it, with mode `0700` when it is missing ([`create_private_dirs`]).
    pub(crate) fn ensure(path: &Path, guarded: Guarded) -> Result<Self> {
        let name = file_name(path, guarded)?;
        let dir = directory(path);
        let opened = match rustix::fs::open(dir, DIRECTORY_FLAGS, Mode::empty()) {
            Err(Errno::NOENT) => {
                create_private_dirs(dir)
                    .map_err(|e| file_error("create", dir, &e, Denied::Moved(guarded.named_by)))?;
                rustix::fs::open(dir, DIRECTORY_FLAGS, Mode::empty())
            }
            opened => opened,
        };
        let file = Self::opened(path, name, guarded, opened)?;
        file.check_directory()?;
        Ok(file)
    }

    /// Opens and checks the directory of `path` as [`PrivateFile::ensure`] does, or `None`
    /// when it is missing. Creates nothing, so a dry run can refuse what a write would.
    pub(crate) fn existing(path: &Path, guarded: Guarded) -> Result<Option<Self>> {
        let name = file_name(path, guarded)?;
        let file = match rustix::fs::open(directory(path), DIRECTORY_FLAGS, Mode::empty()) {
            Err(Errno::NOENT) => return Ok(None),
            opened => Self::opened(path, name, guarded, opened)?,
        };
        file.check_directory()?;
        Ok(Some(file))
    }

    /// Reads the file at `path`, or `None` when it or its directory does not exist. Creates
    /// nothing.
    ///
    /// The file is checked before its directory, so that when both would be refused, the
    /// message names the file. Both are checked before the bytes are returned. A missing
    /// file is not refused for its directory: there is nothing to trust yet, and the write
    /// that would create it goes through [`PrivateFile::ensure`], which checks it.
    pub(crate) fn load(path: &Path, guarded: Guarded) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let name = file_name(path, guarded)?;
        let file = match rustix::fs::open(directory(path), DIRECTORY_FLAGS, Mode::empty()) {
            Err(Errno::NOENT) => return Ok(None),
            opened => Self::opened(path, name, guarded, opened)?,
        };
        let Some(bytes) = file.read()? else {
            return Ok(None);
        };
        file.check_directory()?;
        Ok(Some(bytes))
    }

    /// The file's full path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Takes the exclusive lock for the file: `flock` on `.<name>.lock` in the directory,
    /// created with mode `0600` and opened without following a symlink. Waits while another
    /// process holds it, after telling the hook [`on_lock_wait`] set. The lock ends when the
    /// returned descriptor is dropped, or when the process exits.
    pub(crate) fn lock(&self) -> Result<OwnedFd> {
        let mut locks = Self::lock_all(&[self])?;
        Ok(locks.pop().expect("one file, one lock"))
    }

    /// [`PrivateFile::lock`] of each of `files`, all held together. Every lock file is opened
    /// first, and they are locked in the order of their device and inode, so two runs that
    /// lock the same files never each hold one and wait for the other. Two names whose lock is
    /// one file (the same name, or two spellings a case-insensitive volume or Unicode
    /// normalization makes one) are locked once: a second `flock` of the file through another
    /// descriptor would wait for this process forever.
    pub(crate) fn lock_all(files: &[&Self]) -> Result<Vec<OwnedFd>> {
        // Each lock file's device and inode, its descriptor, and its file.
        let mut opened = Vec::new();
        for &file in files {
            let fd = file.open_lock()?;
            // Without its identity a lock file could be locked twice, or out of order, so a
            // lock file that cannot be inspected is refused.
            let stat = rustix::fs::fstat(&fd).map_err(file.lock_error())?;
            let id = (stat.st_dev, stat.st_ino);
            if opened.iter().all(|(other, _, _)| *other != id) {
                opened.push((id, fd, file));
            }
        }
        opened.sort_by_key(|(id, ..)| *id);
        let mut locks = Vec::with_capacity(opened.len());
        for (_, fd, file) in opened {
            locks.push(file.flock(fd)?);
        }
        for file in files {
            file.remove_stale_temporaries();
        }
        Ok(locks)
    }

    /// Opens the file's lock file, `.<name>.lock`, creating it with mode `0600` (less under a
    /// strict umask, which does no harm: it is opened read-only).
    fn open_lock(&self) -> Result<OwnedFd> {
        let name = self.sibling("lock");
        // Read-only: `flock` needs no write access, so a lock file an older run left `0400`
        // under a strict umask still opens.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        // Created with `O_EXCL`, then opened without `O_CREAT` when it exists. On macOS
        // (Darwin 24, APFS), `openat` with `O_CREAT` and without `O_EXCL` can fail with
        // `ENOENT` when another thread or process creates the same name at the same moment.
        // Nothing removes a lock file, so the open after `EEXIST` finds it.
        let opened = match rustix::fs::openat(&self.dir, &name, flags | CREATE_NEW, PRIVATE) {
            Err(Errno::EXIST) => rustix::fs::openat(&self.dir, &name, flags, Mode::empty()),
            opened => opened,
        };
        opened.map_err(self.lock_error())
    }

    /// Takes the exclusive `flock` of `fd`, the file's lock file. When another process holds
    /// it, the hook [`on_lock_wait`] set is told before the wait, so a run that waits for
    /// another one's question does not seem to hang.
    fn flock(&self, fd: OwnedFd) -> Result<OwnedFd> {
        let locked = match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Err(Errno::WOULDBLOCK) => {
                let Guarded { what, .. } = self.guarded;
                let waiting = format!(
                    "waiting for another run of hippius to finish with {what} {}",
                    quote_path(&self.path)
                );
                LOCK_WAIT.with(|hook| hook.borrow().as_ref().map(|hook| hook(&waiting)));
                rustix::fs::flock(&fd, FlockOperation::LockExclusive)
            }
            locked => locked,
        };
        locked.map(|()| fd).map_err(self.lock_error())
    }

    /// The error of a lock file that cannot be opened, inspected, or locked.
    fn lock_error(&self) -> impl Fn(Errno) -> Error + '_ {
        |error| {
            let dir = directory(&self.path);
            file_error(
                "lock",
                &dir.join(self.sibling("lock")),
                &error.into(),
                Denied::Chmod("700", dir),
            )
        }
    }

    /// Creates the file empty with mode `0600` when it is missing, never through a symlink,
    /// and returns whether it did. The mode is set again once it is created, since `open`
    /// masks it with the umask: under `0277` the file would be `0400`, and every later write,
    /// which keeps the owner bits a file has, would keep it so.
    pub(crate) fn create_if_missing(&self) -> Result<bool> {
        let flags = OFlags::WRONLY | CREATE_NEW;
        match rustix::fs::openat(&self.dir, &self.name, flags | OFlags::CLOEXEC, PRIVATE) {
            // Best effort: the file exists now, and the caller must know it made it.
            Ok(fd) => {
                let _best_effort = rustix::fs::fchmod(&fd, PRIVATE);
                Ok(true)
            }
            // It exists, or it is a symlink, which the read refuses with its own message.
            Err(Errno::EXIST) => Ok(false),
            Err(e) => Err(file_error(
                "create",
                &self.path,
                &e.into(),
                Denied::Chmod("700", directory(&self.path)),
            )),
        }
    }

    /// Removes the file. Best effort: the caller is already reporting another failure.
    pub(crate) fn remove(&self) {
        self.unlink(&self.name);
    }

    /// Writes `bytes` to the file and replaces the old file in one rename. A new file gets
    /// mode `0600`; a file that exists keeps its owner bits, and never gets a bit for the
    /// group or others, because `hippius` does not change a mode behind the user's back (tenet 8).
    /// A file its owner cannot write (`chmod 400`) is refused, not replaced: the rename needs
    /// only the directory's write bit, so it would undo a freeze the user meant.
    ///
    /// The temporary file is created with `O_CREAT | O_EXCL | O_NOFOLLOW` in the same
    /// directory, so the write cannot follow a symlink someone planted at that name, and
    /// the rename stays on one file system. The data and then the directory are synced
    /// before success is reported, so a crash leaves the old file or the new one, never a
    /// mix. When another name still links the file after the temporary name is removed,
    /// that name keeps the old contents and the write is noted for
    /// [`take_split_link_warnings`], including when the directory sync fails after the
    /// rename: the link is already split.
    pub(crate) fn write(&self, bytes: &[u8]) -> Result<()> {
        self.check_owner_can_write()?;
        let temporary = self.temporary();
        // A crashed run can leave this name as the other hard link. Remove it before
        // counting: if it was the only other name, no name keeps the old contents, and a
        // count taken first would warn about a link this write just removed.
        self.unlink(&temporary);
        let linked = self.has_other_links();
        // The outer result is every step up to `renameat`; the inner one is the directory
        // sync after it. Once the rename has run, the link is split, whether or not that
        // sync then succeeds, so the other name keeps the old contents either way.
        let synced = match self.replace(&temporary, bytes, self.owner_mode()) {
            Ok(synced) => {
                if linked {
                    note_split_link(self.guarded, &self.path);
                }
                synced
            }
            Err(error) => {
                self.unlink(&temporary);
                Err(error)
            }
        };
        // A directory sync is the last step, so a failure there leaves the new file in
        // place but not yet durable. "write or sync" covers the earlier steps too.
        let dir = directory(&self.path);
        synced.map_err(|error| {
            file_error(
                "write or sync",
                &self.path,
                &error,
                Denied::Chmod("700", dir),
            )
        })
    }

    /// Creates the file with `bytes` and mode `0600` only when nothing is at the name, and
    /// returns whether it did: `false` when something is there, a symlink included, which is
    /// left as it is. Exclusive even against a file another process creates at the name
    /// meanwhile: the bytes go to a temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW`), which
    /// is synced and then hard-linked to the name (`linkat`, which never replaces a name:
    /// POSIX `link` fails with `EEXIST`,
    /// <https://pubs.opengroup.org/onlinepubs/9799919799/functions/link.html>). The temporary
    /// name is then removed and the directory synced, so the file appears whole or not at
    /// all. A file system without hard links refuses it with the error the system gives.
    ///
    /// # Errors
    ///
    /// `usage`, naming the `chmod` that fixes it, when the system denies creating the file;
    /// `internal` when a write, sync, or link fails for another reason.
    pub(crate) fn write_new(&self, bytes: &[u8]) -> Result<bool> {
        // One name per call, not the pid's `.tmp` name of a write: two threads may create the
        // same file at once, and the lock holder's sweep of stale `.tmp` files (this takes no
        // lock) must not remove it mid-write.
        static CALLS: AtomicU64 = AtomicU64::new(0);
        let call = CALLS.fetch_add(1, Ordering::Relaxed);
        let temporary = self.sibling(&format!("{}.{call}.new", std::process::id()));
        self.write_new_through(&temporary, bytes)
    }

    /// [`PrivateFile::write_new`] through the temporary name `temporary`. A file already at
    /// that name is a crashed run's, since the name holds this process's id and a call number
    /// it never used: it is removed first, so it is not taken for a file at the name.
    fn write_new_through(&self, temporary: &str, bytes: &[u8]) -> Result<bool> {
        self.unlink(temporary);
        let linked = self.link_new(temporary, bytes);
        self.unlink(temporary);
        let dir = directory(&self.path);
        match linked {
            Ok(()) => {
                // Best effort: some file systems refuse `fsync` of a directory (`EINVAL` on
                // some FUSE and network mounts), and the file is whole and synced already.
                drop(self.dir.sync_all());
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(file_error(
                "create",
                &self.path,
                &error,
                Denied::Chmod("700", dir),
            )),
        }
    }

    /// Writes `bytes` to the new file `temporary` with mode `0600`, syncs it, and links it to
    /// the file's name, failing with `AlreadyExists` when the name is taken.
    fn link_new(&self, temporary: &str, bytes: &[u8]) -> std::io::Result<()> {
        let flags = OFlags::WRONLY.union(CREATE_NEW).union(OFlags::CLOEXEC);
        let fd = rustix::fs::openat(&self.dir, temporary, flags, PRIVATE)?;
        // The umask may have cleared owner bits at the open; this puts `0600` back.
        rustix::fs::fchmod(&fd, PRIVATE)?;
        let mut file = fs::File::from(fd);
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(rustix::fs::linkat(
            &self.dir,
            temporary,
            &self.dir,
            &self.name,
            AtFlags::empty(),
        )?)
    }

    /// Proves that [`PrivateFile::write`] could replace the file now, writing nothing: the
    /// file's owner can write it, and the temporary file can be created in the directory and is
    /// removed again. For a run that must not start what it cannot store, such as a sign-in
    /// that mints a token. Call it under [`PrivateFile::lock`], as a write is.
    ///
    /// # Errors
    ///
    /// `usage`, naming the `chmod` that fixes it, when the file is read-only for its owner or
    /// the system denies creating the temporary file; `internal` when the creation fails for
    /// another reason.
    pub(crate) fn check_writable(&self) -> Result<()> {
        self.check_owner_can_write()?;
        let temporary = self.temporary();
        self.unlink(&temporary);
        let flags = OFlags::WRONLY | CREATE_NEW | OFlags::CLOEXEC;
        let created = rustix::fs::openat(&self.dir, &temporary, flags, PRIVATE);
        self.unlink(&temporary);
        created.map(drop).map_err(|error| {
            file_error(
                "write",
                &self.path,
                &error.into(),
                Denied::Chmod("700", directory(&self.path)),
            )
        })
    }

    /// Refuses a file at the name that its owner cannot write: a person who made it read-only
    /// meant it to stay as it is, and the rename that replaces it would not ask.
    pub(crate) fn check_owner_can_write(&self) -> Result<()> {
        if self.owner_mode().contains(Mode::WUSR) {
            return Ok(());
        }
        let Guarded { what, .. } = self.guarded;
        Err(Error::usage(
            format!(
                "{what} {} is read-only for its owner, so hippius does not change it",
                quote_path(&self.path)
            ),
            format!(
                "run `chmod 600 {}` to let hippius change it",
                crate::phrase::shell_word(&self.path.to_string_lossy())
            ),
        ))
    }

    /// The name of this process's temporary file beside the file, `.<name>.<pid>.tmp`.
    fn temporary(&self) -> String {
        self.sibling(&format!("{}.tmp", std::process::id()))
    }

    /// Removes the temporary files that writers killed before their rename left beside the
    /// file, `.<name>.<pid>.tmp`, each a full copy of it: of the config, every token. A later
    /// run has another pid, so [`PrivateFile::write`] would never replace them.
    ///
    /// [`PrivateFile::lock`] runs it once it holds the lock: every writer takes the lock
    /// before it creates its temporary file and keeps it past the rename, so while the lock
    /// is held, no such file is in use. Best effort, as [`PrivateFile::unlink`] is: a
    /// directory that cannot be listed leaves them, and the caller goes on.
    fn remove_stale_temporaries(&self) {
        let prefix = format!(".{}.", self.name.to_string_lossy());
        for entry in rustix::fs::Dir::read_from(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name().to_string_lossy();
            let pid = name
                .strip_prefix(&prefix)
                .and_then(|rest| rest.strip_suffix(".tmp"));
            if pid.is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())) {
                self.unlink(entry.file_name());
            }
        }
    }

    /// Takes the directory that `opened` holds, the directory of `path`, without checking
    /// its owner or mode yet.
    fn opened(
        path: &Path,
        name: &OsStr,
        guarded: Guarded,
        opened: rustix::io::Result<OwnedFd>,
    ) -> Result<Self> {
        let dir = directory(path);
        let fd = match opened {
            Ok(fd) => fd,
            Err(Errno::LOOP | Errno::NOTDIR) => return Err(not_a_directory(dir, guarded)),
            Err(e) => return Err(file_error("open", dir, &e.into(), Denied::Enter(dir))),
        };
        Ok(Self {
            dir: fs::File::from(fd),
            name: name.to_owned(),
            path: path.to_owned(),
            guarded,
        })
    }

    /// Refuses a directory that another user owns, or that someone other than its owner
    /// can write.
    fn check_directory(&self) -> Result<()> {
        let Guarded { what, named_by, .. } = self.guarded;
        let dir = directory(&self.path);
        let metadata = self
            .dir
            .metadata()
            .map_err(|e| file_error("read", dir, &e, Denied::Enter(dir)))?;
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(Error::usage(
                format!(
                    "the directory {} belongs to another user, so {what} in it cannot be trusted",
                    quote_path(dir)
                ),
                named_by.point_into("a directory of the current user"),
            ));
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(Error::usage(
                format!(
                    "the directory {} can be written by other users, so {what} in it cannot be \
                     trusted",
                    quote_path(dir)
                ),
                format!(
                    "run `chmod 700 {}`",
                    crate::phrase::shell_word(&dir.to_string_lossy())
                ),
            ));
        }
        Ok(())
    }

    /// Opens the file without following a symlink, checks it on the open descriptor, and
    /// reads it, or `None` when it does not exist. [`PrivateFile::ensure`] has checked the
    /// directory already; [`PrivateFile::load`] checks it after this.
    pub(crate) fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.read_at_most(MAX_FILE_BYTES)
    }

    /// [`PrivateFile::read`] with its own size limit, `limit` bytes (a whole number of MiB).
    pub(crate) fn read_at_most(&self, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Guarded {
            what,
            holds,
            named_by,
            ..
        } = self.guarded;
        let path = &self.path;
        let file = match open_regular_at(&self.dir, Path::new(&self.name)) {
            Ok(file) => file,
            Err(OpenRegularError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(OpenRegularError::Symlink) => {
                return Err(Error::usage(
                    format!(
                        "{what} {} is a symlink, and a symlink is never followed",
                        quote_path(path)
                    ),
                    format!("{} the file the symlink points to", named_by.point_at()),
                ));
            }
            Err(OpenRegularError::NotRegular) => {
                return Err(Error::usage(
                    format!("{what} {} is not a regular file", quote_path(path)),
                    format!("{} a regular file", named_by.point_at()),
                ));
            }
            Err(OpenRegularError::Io(e)) => {
                // The open is refused before the owner check below can run, so the owner is
                // read from the directory entry here.
                let owner = rustix::fs::statat(&self.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW)
                    .ok()
                    .map(|stat| stat.st_uid);
                let user = rustix::process::geteuid().as_raw();
                return Err(open_error(path, &e, owner, user, self.guarded));
            }
        };
        let metadata = file
            .metadata()
            .map_err(|e| file_error("read", path, &e, Denied::Chmod("600", path)))?;
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(another_users_file(path, self.guarded));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::usage(
                format!(
                    "{what} {} has permission bits for the group or others, and it holds {holds}",
                    quote_path(path)
                ),
                format!(
                    "run `chmod 600 {}`",
                    crate::phrase::shell_word(&path.to_string_lossy())
                ),
            ));
        }
        // Sized from `fstat` with a byte to spare, so `read_to_end` sees the end without
        // growing the buffer: a growth would free a copy of the bytes that nothing clears.
        // That relies on std's `read_to_end` filling spare capacity before it reallocates,
        // which it does today but its docs do not promise, and on the file not growing
        // between the `fstat` and the read. Cleared when dropped, whoever drops them.
        let capacity = usize::try_from(metadata.len()).map_or(limit, |len| len.min(limit)) + 1;
        let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| file_error("read", path, &e, Denied::Chmod("600", path)))?;
        if bytes.len() > limit {
            return Err(Error::usage(
                format!(
                    "{what} {} is larger than {} MiB",
                    quote_path(path),
                    limit >> 20
                ),
                format!(
                    "check that {} is {what}, or {} another file",
                    quote_path(path),
                    named_by.point_at()
                ),
            ));
        }
        Ok(Some(bytes))
    }

    /// Whether the file at the name has another hard link now, never through a symlink:
    /// `false` when there is no file there.
    fn has_other_links(&self) -> bool {
        rustix::fs::statat(&self.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| stat.st_nlink > 1)
    }

    /// The mode a write gives the file: the owner bits of the regular file at the name now,
    /// or `0600` when there is none. The directory is checked, so only its owner can put a
    /// file there between this and the rename.
    fn owner_mode(&self) -> Mode {
        match rustix::fs::statat(&self.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                Mode::from_raw_mode(stat.st_mode) & Mode::RWXU
            }
            _ => PRIVATE,
        }
    }

    /// Creates `temporary` with `mode`, writes and syncs `bytes`, renames it over the file,
    /// and syncs the directory.
    ///
    /// The outer `Err` is a step up to and including `renameat`, so the name still holds the
    /// old file. `Ok` means the rename replaced the name, so another hard link already keeps
    /// the old contents; it holds the result of the directory sync that follows.
    ///
    /// No test makes that sync fail. A directory sync failure after `renameat` cannot be
    /// provoked portably: `fsync` of the directory descriptor, already open, does not consult
    /// the directory's mode (a mode of `0500` still syncs), and a full disk fails at the file
    /// write or its sync, before the rename. The sync result is passed on unchanged, so that
    /// path is the same code as every other write error.
    fn replace(
        &self,
        temporary: &str,
        bytes: &[u8],
        mode: Mode,
    ) -> std::io::Result<std::io::Result<()>> {
        let flags = OFlags::WRONLY | CREATE_NEW;
        let fd = rustix::fs::openat(&self.dir, temporary, flags | OFlags::CLOEXEC, PRIVATE)?;
        // The umask may have removed bits of `mode` at the open; this puts them back.
        // The descriptor was opened for writing, so a mode without the owner's write bit
        // still lets the write below go through.
        rustix::fs::fchmod(&fd, mode)?;
        let mut file = fs::File::from(fd);
        file.write_all(bytes)?;
        file.sync_all()?;
        rustix::fs::renameat(&self.dir, temporary, &self.dir, &self.name)?;
        Ok(self.dir.sync_all())
    }

    /// Removes `name` from the directory, never through a symlink (`unlinkat` removes the
    /// link itself). Every caller removes a file whose absence is the goal or that is
    /// already part of a failure being reported, so a failure here is not reported.
    fn unlink(&self, name: impl rustix::path::Arg) {
        let _best_effort = rustix::fs::unlinkat(&self.dir, name, AtFlags::empty());
    }

    /// The name `.<name>.<suffix>` beside the file, for its temporary file and its lock.
    fn sibling(&self, suffix: &str) -> String {
        format!(".{}.{suffix}", self.name.to_string_lossy())
    }
}

/// The name of the file `path` names, or `usage` for a path that names none (`/`, `.`, or a
/// path ending in `..`).
fn file_name(path: &Path, guarded: Guarded) -> Result<&OsStr> {
    let Guarded { what, named_by, .. } = guarded;
    path.file_name().ok_or_else(|| {
        Error::usage(
            format!("the path {} names no file for {what}", quote_path(path)),
            format!("{} a file path", named_by.point_at()),
        )
    })
}

/// The refusal of a directory that `O_DIRECTORY | O_NOFOLLOW` would not open: a symlink, or
/// not a directory at all.
///
/// Linux reports a symlink as `ENOTDIR` and macOS as `ELOOP`, so the errno cannot tell the
/// two apart, and `lstat` chooses the message. The refusal does not depend on it.
fn not_a_directory(dir: &Path, guarded: Guarded) -> Error {
    let Guarded { what, named_by, .. } = guarded;
    if fs::symlink_metadata(dir).is_ok_and(|m| m.is_symlink()) {
        return Error::usage(
            format!(
                "the directory {} is a symlink, and the directory of {what} is never reached \
                 through one",
                quote_path(dir)
            ),
            named_by.point_into("the directory the symlink points to"),
        );
    }
    Error::usage(
        format!(
            "{} is not a directory, so it cannot hold {what}",
            quote_path(dir)
        ),
        named_by.point_into("a directory"),
    )
}

/// The refusal of a private file that belongs to another user.
fn another_users_file(path: &Path, guarded: Guarded) -> Error {
    let Guarded {
        what,
        holds,
        named_by,
        ..
    } = guarded;
    Error::usage(
        format!(
            "{what} {} belongs to another user, and it holds {holds}",
            quote_path(path)
        ),
        format!("{} a file of the current user", named_by.point_at()),
    )
}

/// The error for a private file that could not be opened for reading: `owner` is its
/// owner's uid, when its directory entry could be read, and `user` the effective uid. A
/// denied open of another user's file is refused for its owner, as one that opens is, since a
/// `chmod` would not fix it; any other failure is [`file_error`]'s.
fn open_error(
    path: &Path,
    error: &std::io::Error,
    owner: Option<u32>,
    user: u32,
    guarded: Guarded,
) -> Error {
    let denied = error.kind() == std::io::ErrorKind::PermissionDenied;
    if denied && owner.is_some_and(|owner| owner != user) {
        return another_users_file(path, guarded);
    }
    file_error("read", path, error, Denied::Chmod("600", path))
}

/// What a person changes when the system denies `hippius` a file operation (see
/// [`file_error`]).
#[derive(Debug, Clone, Copy)]
enum Denied<'a> {
    /// The mode of a file or a directory of the current user: `chmod <mode> <path>`.
    Chmod(&'static str, &'a Path),
    /// A directory the current user may not enter, or one above it.
    Enter(&'a Path),
    /// A directory `hippius` cannot create: the variable or flag that moves the file elsewhere.
    Moved(NamedBy),
}

/// `action` on `path` failed with `error`, said as [`io_reason`] says it. A denied
/// permission is `usage`, with the fix `denied` names: the person changes a mode or a path,
/// and it is not a bug to report (tenet 4). Anything else is `internal`.
fn file_error(action: &str, path: &Path, error: &std::io::Error, denied: Denied<'_>) -> Error {
    let message = format!("cannot {action} {}: {}", quote_path(path), io_reason(error));
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        return Error::internal(message);
    }
    let hint = match denied {
        Denied::Chmod(mode, path) => format!(
            "run `chmod {mode} {}`",
            crate::phrase::shell_word(&path.to_string_lossy())
        ),
        Denied::Enter(dir) => format!(
            "check that the current user can enter {} and each directory above it",
            quote_path(dir)
        ),
        Denied::Moved(named_by) => named_by.point_into("a directory the current user can write"),
    };
    Error::usage(message, hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CONFIG_FILE;

    /// A file the current user cannot open is refused for its owner when another user owns
    /// it, since a `chmod` would not fix it, and gets the `chmod` when the current user owns
    /// it or its owner is unknown. The uids are the test's own, so this holds on every host,
    /// as root too: a test cannot create a file of another user.
    #[test]
    fn a_denied_open_names_the_fix_its_owner_allows() {
        let path = Path::new("/h/config.toml");
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let error = open_error(path, &denied, Some(0), 501, CONFIG_FILE);
        assert_eq!(error.code(), crate::Code::Usage);
        assert_eq!(
            error.to_string(),
            "the config file `/h/config.toml` belongs to another user, and it holds API tokens"
        );
        for owner in [Some(501), None] {
            let error = open_error(path, &denied, owner, 501, CONFIG_FILE);
            assert_eq!(
                error.hint(),
                Some("run `chmod 600 /h/config.toml`"),
                "{owner:?}"
            );
        }
        // Another failure is not about permissions, whoever owns the file.
        let other = std::io::Error::other("disk");
        let error = open_error(path, &other, Some(0), 501, CONFIG_FILE);
        assert_eq!(error.code(), crate::Code::Internal);
    }

    #[test]
    fn a_split_link_warning_names_the_file() {
        let config = Path::new("/h/config.toml");
        assert_eq!(
            CONFIG_FILE.split_link_warning(config),
            "the config file `/h/config.toml` had another hard link, which still holds its \
             old contents, tokens included; only this name was changed"
        );
        let credentials = Guarded {
            what: "the AWS credentials file",
            holds: "S3 keys",
            included: Some("S3 keys"),
            named_by: NamedBy::Variable("AWS_SHARED_CREDENTIALS_FILE"),
        };
        assert_eq!(
            credentials.split_link_warning(Path::new("/h/.aws/credentials")),
            "the AWS credentials file `/h/.aws/credentials` had another hard link, which \
             still holds its old contents, S3 keys included; only this name was changed"
        );
        let endpoint = Guarded {
            what: "the AWS config file",
            holds: "the S3 endpoint",
            included: None,
            named_by: NamedBy::Variable("AWS_CONFIG_FILE"),
        };
        assert_eq!(
            endpoint.split_link_warning(Path::new("/h/.aws/config")),
            "the AWS config file `/h/.aws/config` had another hard link, which still holds \
             its old contents; only this name was changed"
        );
    }

    /// A write that fails before the rename does not warn: the other link still names this
    /// file, not an older copy.
    ///
    /// The directory is mode `0500`, so the `O_CREAT` of the temporary file fails and the
    /// rename is never reached. A directory sync that fails after `renameat` has already
    /// split the link cannot be provoked portably: `fsync` of the directory descriptor,
    /// already open, still succeeds after the mode drops, and a full disk fails at the
    /// file write or its sync, before the rename. [`PrivateFile::replace`] says the same.
    #[test]
    fn a_failed_write_of_a_hard_linked_file_is_not_noted() {
        skip_if_root!();
        let dir =
            std::env::temp_dir().join(format!("hippius-private-link-fail-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&path, dir.join("other")).unwrap();
        let file = PrivateFile::ensure(&path, CONFIG_FILE).unwrap();
        drop(take_split_link_warnings());
        // The directory descriptor is already open. Mode `0500` lets the owner enter the
        // directory but not create the temporary file, so the rename is never reached.
        // The owner can still put the write bit back.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let error = file.write(b"new");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(error.is_err(), "the directory was not writable");
        assert_eq!(
            take_split_link_warnings(),
            Vec::<String>::new(),
            "the temporary file was never created, so the rename did not split the link"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(std::fs::read(dir.join("other")).unwrap(), b"old");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The edit gets the bytes the file holds (none when it does not exist yet), and its
    /// answer replaces them; an edit that fails writes nothing.
    #[test]
    fn a_rewrite_hands_the_old_bytes_to_the_edit_and_writes_its_answer() {
        let dir =
            std::env::temp_dir().join(format!("hippius-private-rewrite-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("known_hosts");
        let (what, holds) = ("the known_hosts file", "host keys");
        rewrite_private_file(&path, "HOME", what, holds, |old| {
            assert_eq!(old, b"");
            Ok(b"a\n".to_vec())
        })
        .unwrap();
        rewrite_private_file(&path, "HOME", what, holds, |old| {
            assert_eq!(old, b"a\n");
            Ok(b"a\nb\n".to_vec())
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"a\nb\n");
        let refused = rewrite_private_file(&path, "HOME", what, holds, |_| {
            Err(Error::usage("refused", "nothing to do"))
        });
        assert_eq!(refused.unwrap_err().to_string(), "refused");
        assert_eq!(std::fs::read(&path).unwrap(), b"a\nb\n");
        let missing = dir.join("gone").join("known_hosts");
        let refused = rewrite_private_file(&missing, "HOME", what, holds, |_| Ok(Vec::new()));
        let refused = refused.unwrap_err();
        assert_eq!(refused.code(), crate::Code::Usage);
        assert!(refused.to_string().ends_with("does not exist"), "{refused}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A rewrite reads and writes under the file's lock: while another descriptor holds it,
    /// the rewrite waits, says so, and has not read the file yet.
    #[test]
    fn a_rewrite_waits_for_the_lock_before_it_reads() {
        let dir =
            std::env::temp_dir().join(format!("hippius-private-rw-lock-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("known_hosts");
        let held = PrivateFile::existing(&path, CONFIG_FILE)
            .unwrap()
            .unwrap()
            .lock()
            .unwrap();
        let (told, waiting) = std::sync::mpsc::channel();
        let (read_tx, read) = std::sync::mpsc::channel();
        let run = {
            let path = path.clone();
            std::thread::spawn(move || {
                on_lock_wait(move |note| told.send(note.to_owned()).unwrap());
                rewrite_private_file(&path, "HOME", "the known_hosts file", "host keys", |old| {
                    read_tx.send(old.to_vec()).unwrap();
                    Ok(b"new\n".to_vec())
                })
            })
        };
        let note = waiting
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        assert!(note.starts_with("waiting for another run"), "{note}");
        // Written while the rewrite waits: it reads this, so it read after the lock.
        std::fs::write(&path, b"old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read.try_recv().is_err(), "read before the lock");
        drop(held);
        run.join().unwrap().unwrap();
        assert_eq!(read.recv().unwrap(), b"old\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"new\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A crashed run's file at the temporary name, left by a run with the same process id, is
    /// removed, not taken for a file at the name: the key is written and nothing is left.
    #[test]
    fn a_stale_temporary_file_is_not_a_taken_name() {
        let dir =
            std::env::temp_dir().join(format!("hippius-private-new-stale-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("key");
        let file = PrivateFile::existing(&path, CONFIG_FILE).unwrap().unwrap();
        std::fs::write(dir.join(".key.1.0.new"), b"crashed").unwrap();
        assert!(file.write_new_through(".key.1.0.new", b"k").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"k");
        assert!(!file.write_new_through(".key.1.1.new", b"again").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"k");
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["key"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Only a name that is taken makes [`PrivateFile::write_new`] answer `false`: a directory
    /// the owner cannot write is an error with the `chmod` that fixes it.
    #[test]
    fn a_new_file_in_a_directory_it_cannot_write_is_usage_not_taken() {
        skip_if_root!();
        let dir =
            std::env::temp_dir().join(format!("hippius-private-new-denied-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("key");
        let file = PrivateFile::existing(&path, CONFIG_FILE).unwrap().unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let denied = file.write_new(b"k");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(denied.unwrap_err().code(), crate::Code::Usage);
        assert!(!path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
