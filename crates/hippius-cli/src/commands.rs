//! One module per command group. Each command returns what it prints, or the error that
//! ends it, and never writes output itself.

pub(crate) mod account;
pub(crate) mod api;
pub(crate) mod auth;
pub(crate) mod billing;
pub(crate) mod cdn;
pub(crate) mod compute;
pub(crate) mod credits;
pub(crate) mod dns;
pub(crate) mod drive;
pub(crate) mod files;
pub(crate) mod gamma;
pub(crate) mod halpha;
pub(crate) mod hermes;
pub(crate) mod hub;
pub(crate) mod list;
pub(crate) mod mcp;
pub(crate) mod network;
pub(crate) mod poll;
pub(crate) mod projects;
pub(crate) mod referrals;
pub(crate) mod replace;
pub(crate) mod s3;
pub(crate) mod sandbox;
pub(crate) mod spend_cap;
pub(crate) mod support;

use std::io::Read;
use std::os::fd::AsFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use hippius::routes::{self, Change, Route, SettingChangeBody};
use hippius::{
    Client, ConfigFile, Error, Overrides, Page, Request, Response, Result, Source, phrase, view_of,
};
use serde_json::{Map, Value};
use zeroize::{Zeroize as _, Zeroizing};

use crate::cli::{Funding, PlanSetting, StorageCap};
use crate::context::{self, Asked, ConfirmedStep, Context, DryRun, Gate, Step, Write, WritePlan};

/// Whether `error` is the API's refusal of a call made before `route` set the account's service up:
/// a 403 whose `detail` is exactly `You must call <route> first.`, the sentence both setup routes
/// (the Hub's and the network's) send. The answer has no code of its own, so the sentence decides,
/// whole: another refusal that only names the route, such as one about who may call it, is not this
/// one, and if the wording changes the error stays as the server gave it. A 403 that carries an
/// account or grant code has that code rather than `permission`, and is left alone.
pub(crate) fn set_up_first(error: &Error, route: &str) -> bool {
    error.code() == hippius::Code::Permission
        && error.http_status() == Some(403)
        && error
            .details()
            .and_then(|body| body.get("detail"))
            .and_then(Value::as_str)
            .is_some_and(|detail| detail == format!("You must call {route} first."))
}

/// A hint that runs `hippius <words>` with the profile, origin, and selectors this run was
/// given, so a copied line acts where this one did, then says `why`. When one of those
/// cannot be written as typed ([`Context::next_command`]), it names the bare command.
pub(crate) fn run_hint(ctx: &Context<'_>, words: &str, why: &str) -> String {
    let command = ctx
        .next_command(words)
        .unwrap_or_else(|| format!("hippius {words}"));
    format!("run `{command}` {why}")
}

/// The error for a read, named by its action, whose answer has a shape `hippius` does not read
/// (`internal`): every command that reads a field it depends on from an answer.
pub(crate) fn unreadable(action: &str) -> Error {
    Error::internal(format!(
        "cannot {action}: the API answered with a shape `hippius` does not read"
    ))
}

/// What a successful command prints.
#[derive(Debug)]
pub(crate) enum Printed {
    /// A JSON document, rendered by the output mode.
    Document(Value),
    /// The list envelope (`TENETS.md` tenet 6) of a command that prints one, or the bare
    /// array `--all` prints: every list command, and `hippius hub subscription get`, which reads
    /// the subscriptions whole as a list. Only such a command returns it, so text mode prints a
    /// table and the `--page-token` hint for this and never for a `get` whose answer happens
    /// to hold `items` and `next_page_token`.
    List(Value),
    /// Bytes hippius wrote that are the output itself, in every mode: a completion script, or
    /// the schema (which exists for programs, so it is JSON even on a terminal).
    Raw(Vec<u8>),
    /// The body `hippius api` received. Byte for byte on a pipe in JSON mode (tenet 7).
    /// Whenever a person may read stdout (text mode, or a terminal in any mode), its
    /// control and invisible characters are escaped, so a value from the server cannot
    /// write the clipboard (OSC 52) or retitle the window.
    Body(Vec<u8>),
}

/// The largest secret file read, in bytes. Tokens and S3 secrets are under 100 characters;
/// the limit is arbitrary, and stops a wrong path (a log, a disk image) from being read
/// whole.
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// A file a flag names, or stdin for `-`, and what it holds. Messages about it name the
/// flag and the file, and never quote what is in it.
#[derive(Debug)]
pub(crate) struct Input<'a> {
    pub(crate) path: &'a Path,
    /// The flag that names the file, such as `--token-file`.
    pub(crate) flag: &'static str,
    /// What the file holds, such as `token`.
    pub(crate) what: &'static str,
}

/// What `-` names to [`Input::open`]: stdin, for every file flag but one whose input needs a
/// file of its own, such as an attachment, which needs a file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dash {
    Stdin,
    File,
}

/// What [`Input::open`] opened: stdin, or a regular file that passed the checks.
#[derive(Debug)]
enum Opened {
    Stdin,
    File(std::fs::File),
}

impl Input<'_> {
    /// Where the input comes from, for a message about what it holds.
    pub(crate) fn source(&self) -> Source {
        Source::File {
            flag: self.flag,
            path: self.path.to_owned(),
        }
    }

    /// The input as a message names it: `stdin` for `-`, else the path in backticks.
    pub(crate) fn name(&self) -> String {
        self.source().to_string()
    }

    /// Reads at most `limit` bytes. A path other than `-` must name a regular file: a
    /// symlink is not followed, since one to the config file would send its token, and a
    /// FIFO or a device is refused, since its read could wait for ever. The hippius config file
    /// and the AWS credentials file are refused whatever path or link names them, and so is
    /// stdin when it is one of them ([`Input::refuse_secret_store_with`]).
    pub(crate) fn read(&self, limit: u64) -> Result<Vec<u8>> {
        self.read_from(self.path, Dash::Stdin, limit)
    }

    /// [`Input::read`] of a flag that takes no stdin: `-` is a path like any other, and a
    /// refusal's hint does not offer stdin.
    pub(crate) fn read_file(&self, limit: u64) -> Result<Vec<u8>> {
        self.read_from(self.path, Dash::File, limit)
    }

    /// [`Input::read_text`], but a symlink is followed, for a file a dotfile manager links,
    /// such as `~/.ssh/id_ed25519.pub`: its target is held to the checks of
    /// [`Input::read`], a regular file and not the config or an AWS file. The path is resolved
    /// before the target is opened, so a directory on it swapped for a symlink in between is
    /// followed; what holds is the check on the opened descriptor, which refuses the config and
    /// AWS files by device and inode whatever path reached them.
    pub(crate) fn read_text_following_links(&self, limit: u64) -> Result<String> {
        let bytes = if self.path == Path::new("-") {
            self.read(limit)?
        } else {
            let target = std::fs::canonicalize(self.path).map_err(|e| self.unreadable(&e))?;
            self.read_from(&target, Dash::Stdin, limit)?
        };
        self.utf8(bytes)
    }

    /// [`Input::read`] of `path`, the input's path or the target it links to.
    fn read_from(&self, path: &Path, dash: Dash, limit: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        match self.open(path, dash)? {
            Opened::Stdin => self.take(std::io::stdin().lock(), limit, &mut bytes)?,
            Opened::File(file) => self.take(file, limit, &mut bytes)?,
        }
        Ok(bytes)
    }

    /// Opens `path` for [`Input::read`], held to its checks, with `-` as `dash` says.
    fn open(&self, path: &Path, dash: Dash) -> Result<Opened> {
        if dash == Dash::Stdin && path == Path::new("-") {
            // A pipe or a terminal is never one of the two files; a redirect from one is.
            let stores = secret_store_paths();
            let pre_inodes = snapshot_store_inodes(&stores);
            let opened = std::io::stdin()
                .as_fd()
                .try_clone_to_owned()
                .ok()
                .map(std::fs::File::from);
            self.refuse_secret_store_with(
                &stores,
                &pre_inodes,
                None,
                opened.and_then(|file| file.metadata().ok()).as_ref(),
            )?;
            return Ok(Opened::Stdin);
        }
        self.open_file(path, dash).map(Opened::File)
    }

    /// Opens a regular local file whose bytes are sent away, without accepting `-` for stdin. A
    /// symlink as the file name is refused, and one earlier in the path too, unless the system made
    /// it, such as `/tmp` and `/var` on macOS ([`hippius::resolve_system_links`]). The hippius config
    /// file, the sandbox owner key files (the default one and `owner_key_file`, which
    /// `--owner-key-file` names), the VM SSH private key, and the AWS CLI files are refused by
    /// path and by inode.
    pub(crate) fn open_upload_source(
        &self,
        owner_key_file: Option<&Path>,
    ) -> Result<std::fs::File> {
        let resolved = hippius::resolve_system_links(&from_working_dir(self.path))
            .map_err(|link| self.through_a_link(&link))?;
        let mut stores = secret_store_paths();
        stores.extend(owner_key_file.map(|path| {
            (
                path.to_owned(),
                "the sandbox owner key file `--owner-key-file` names, which signs sandbox mTLS \
                 sessions",
            )
        }));
        self.open_file_except(&resolved, Dash::File, &stores)
    }

    /// The refusal of a path that goes through the symlink `link`. The hint names the file the path
    /// leads to, so a caller who means that file can pass it.
    fn through_a_link(&self, link: &Path) -> Error {
        let dir = self.path.parent().unwrap_or(link);
        match std::fs::canonicalize(dir) {
            Ok(dir) => Error::usage(
                format!(
                    "{} goes through the symlink {}, and of the links in a path only the \
                     system's own, such as `/tmp` on macOS, are followed",
                    self.name(),
                    phrase::quote(link.display())
                ),
                format!(
                    "to send the file it leads to, pass {} to `{}`",
                    phrase::quote(
                        dir.join(self.path.file_name().unwrap_or_default())
                            .display()
                    ),
                    self.flag
                ),
            ),
            Err(error) => self.unreadable(&error),
        }
    }

    /// Opens a regular file for `--identity-file` and `--ssh-identity-file`, permitting
    /// `~/.config/hippius/vm_ssh/id_ed25519` while still refusing the hippius config file, sandbox
    /// owner key, seal vault/state files, and AWS CLI files.
    pub(crate) fn open_regular_file_for_vm_ssh_identity(&self) -> Result<std::fs::File> {
        let mut stores = secret_store_paths();
        stores.retain(|(_, desc)| *desc != VM_SSH_PRIVATE_KEY_STORE);
        self.open_file_except(self.path, Dash::File, &stores)
    }

    /// Refuses `self.path` when it names or links the `hipc` config file, sandbox/VM private
    /// keys, seal vault, or AWS CLI files, even before the file exists or is written.
    pub(crate) fn check_not_secret_store(&self) -> Result<()> {
        let stores = secret_store_paths();
        let pre_inodes = snapshot_store_inodes(&stores);
        let opened = std::fs::symlink_metadata(self.path).ok();
        self.refuse_secret_store_with(&stores, &pre_inodes, Some(self.path), opened.as_ref())
    }

    fn open_file(&self, path: &Path, dash: Dash) -> Result<std::fs::File> {
        self.open_file_except(path, dash, &secret_store_paths())
    }

    /// Opens the regular file at `path`, refusing each of `stores`.
    fn open_file_except(
        &self,
        path: &Path,
        dash: Dash,
        stores: &[(PathBuf, &'static str)],
    ) -> Result<std::fs::File> {
        let hint = || match dash {
            Dash::Stdin => format!("pass a regular file to `{}`, or `-` for stdin", self.flag),
            Dash::File => format!("pass a regular file to `{}`", self.flag),
        };
        // Snapshot secret-store `(dev, ino)` pairs BEFORE opening `path` so a concurrent atomic
        // config rewrite between `open` and the post-open check cannot let a hard link to the
        // replaced secret-bearing inode slip through.
        let pre_inodes = snapshot_store_inodes(stores);
        let file = hippius::open_regular(path).map_err(|e| match e {
            hippius::OpenRegularError::Symlink => Error::usage(
                format!(
                    "{} is a symlink, and a symlink is never followed",
                    self.name()
                ),
                hint(),
            ),
            hippius::OpenRegularError::NotRegular => {
                Error::usage(format!("{} is not a regular file", self.name()), hint())
            }
            hippius::OpenRegularError::Io(e) => self.unreadable(&e),
        })?;
        self.refuse_secret_store_with(
            stores,
            &pre_inodes,
            Some(path),
            file.metadata().ok().as_ref(),
        )?;
        Ok(file)
    }

    /// Refuses the file at `checked_path` or whose metadata is `opened` when it is the hippius
    /// config file, which holds the token, or the AWS credentials or config file, which can hold S3
    /// keys.
    ///
    /// Matches by:
    /// 1. lexical and parent-canonicalized path equality (catching concurrent multi-rename atomic
    ///    rewrites of the secret store itself),
    /// 2. `(dev, ino)` captured BEFORE opening `checked_path` (catching a hard link to the old
    ///    inode when the store is atomically replaced during `open`), and
    /// 3. `(dev, ino)` inspected AFTER opening `checked_path` (catching a store created or
    ///    hard-linked right before `open`).
    fn refuse_secret_store_with(
        &self,
        stores: &[(PathBuf, &'static str)],
        pre_inodes: &[((u64, u64), &'static str)],
        checked_path: Option<&Path>,
        opened: Option<&std::fs::Metadata>,
    ) -> Result<()> {
        let cwd = std::env::current_dir().unwrap_or_default();
        let checked_ident = checked_path.map(|p| normalized_path_pair(&cwd, p));
        let opened_id = opened.map(|m| (m.dev(), m.ino()));

        for &((dev, ino), store) in pre_inodes {
            if opened_id == Some((dev, ino)) {
                return Err(self.secret_store_error(store));
            }
        }

        for (store_path, store) in stores {
            let path_matches = checked_ident.as_ref().is_some_and(|(lex_in, canon_in)| {
                let (lex_store, canon_store) = normalized_path_pair(&cwd, store_path);
                *lex_in == lex_store || *canon_in == canon_store
            });
            let post_inode_matches = opened_id.is_some_and(|id| {
                std::fs::metadata(store_path).is_ok_and(|m| (m.dev(), m.ino()) == id)
            });
            if path_matches || post_inode_matches {
                return Err(self.secret_store_error(store));
            }
        }
        Ok(())
    }

    fn secret_store_error(&self, store: &str) -> Error {
        Error::usage(
            format!(
                "{} is {store}, and `{}` never reads it",
                self.name(),
                self.flag
            ),
            format!(
                "pass the file that holds the {} to `{}`",
                self.what, self.flag
            ),
        )
    }

    /// At most `limit` bytes of `reader`, read into `bytes`, refusing more.
    fn take(&self, reader: impl Read, limit: u64, bytes: &mut Vec<u8>) -> Result<()> {
        reader
            .take(limit + 1)
            .read_to_end(bytes)
            .map_err(|e| self.unreadable(&e))?;
        if bytes.len() as u64 > limit {
            return Err(self.too_large(limit));
        }
        Ok(())
    }

    pub(crate) fn too_large(&self, limit: u64) -> Error {
        Error::usage(
            format!(
                "{} is larger than {limit} bytes, the most hippius reads for the {}",
                self.name(),
                self.what
            ),
            format!(
                "pass the file that holds the {} to `{}`",
                self.what, self.flag
            ),
        )
    }

    pub(crate) fn unreadable(&self, error: &std::io::Error) -> Error {
        Error::usage(
            format!(
                "cannot read the {} from {}: {}",
                self.what,
                self.name(),
                phrase::io_reason(error)
            ),
            format!("pass a file that can be read to `{}`", self.flag),
        )
    }

    /// Reads a secret, at most [`MAX_SECRET_FILE_BYTES`] of UTF-8 text, from a file held to
    /// the checks of [`Input::read`] or from stdin, into a buffer that is cleared when dropped.
    /// stdin is read from the descriptor itself, not through the standard library's stdin
    /// buffer, which would keep a copy for the life of the process. Every read goes into a
    /// buffer that has its full size before the read, so a read never moves the secret and
    /// leaves a copy behind. A path that cannot be looked up is refused without being quoted
    /// ([`Input::unquoted_if_missing`]).
    pub(crate) fn read_secret(&self) -> Result<Zeroizing<String>> {
        let mut bytes = self.read_cleared(MAX_SECRET_FILE_BYTES)?;
        String::from_utf8(std::mem::take(&mut *bytes))
            .map(Zeroizing::new)
            .map_err(|refused| {
                refused.into_bytes().zeroize();
                self.not_utf8()
            })
    }

    /// [`Input::read_secret`], with a file held to the config file's checks (tenet 8) on top
    /// of [`Input::read`]'s: a regular file of the current user with no bits for the group or
    /// others, in a directory no one else can write. `file` names the file in a refusal and
    /// `holds` says what it holds. stdin (`-`) is read as [`Input::read_secret`] reads it. A
    /// path that names no file is refused without being quoted, as there, and the config file
    /// and the other secret stores are refused by name, as [`Input::read`] refuses them,
    /// before what was read is used: one of them passes the private checks and may hold a
    /// secret of one word.
    pub(crate) fn read_private_secret(
        &self,
        file: &'static str,
        holds: &'static str,
    ) -> Result<Zeroizing<String>> {
        if self.path == Path::new("-") {
            return self.read_secret();
        }
        // First, so a path that names no file (missing, under a file, a symlink loop, a name
        // too long) is refused without being quoted, before a check that quotes the path.
        self.unquoted_if_missing()?;
        // A file removed after that look reads as empty, and is refused as such.
        let mut bytes =
            hippius::read_private_file(self.path, self.flag, file, holds)?.unwrap_or_default();
        drop(self.open_file(self.path, Dash::Stdin)?);
        String::from_utf8(std::mem::take(&mut *bytes))
            .map(Zeroizing::new)
            .map_err(|refused| {
                refused.into_bytes().zeroize();
                self.not_utf8()
            })
    }

    /// Refuses a path that names no file, such as one that does not exist, without quoting
    /// it: a secret passed in place of the file that holds it is no file, and a message that
    /// quoted the path would copy the secret into a log or a transcript. stdin (`-`) passes.
    fn unquoted_if_missing(&self) -> Result<()> {
        if self.path == Path::new("-") {
            return Ok(());
        }
        match std::fs::symlink_metadata(self.path) {
            Ok(_) => Ok(()),
            Err(error) => Err(Error::usage(
                format!(
                    "cannot read the {} from the file `{}` names: {}; the path is not repeated \
                     here, in case it is the {} itself",
                    self.what,
                    self.flag,
                    phrase::io_reason(&error),
                    self.what
                ),
                format!(
                    "pass `{}` the path of a file that holds the {}",
                    self.flag, self.what
                ),
            )),
        }
    }

    /// The permission bits of the file, when the group or others may read it, for a warning
    /// beside a secret that was read. `None` for stdin.
    pub(crate) fn mode_open_to_others(&self) -> Option<u32> {
        if self.path == Path::new("-") {
            return None;
        }
        let mode = std::fs::metadata(self.path).ok()?.mode() & 0o7777;
        (mode & 0o044 != 0).then_some(mode)
    }

    /// [`Input::read_secret`] as bytes, at most `limit`, for a document that holds a secret.
    pub(crate) fn read_cleared(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
        self.unquoted_if_missing()?;
        // The capacity holds the most `take` lets through, so the read never grows the buffer.
        // Cleared when dropped, so a refusal clears what was read.
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            usize::try_from(limit + 1).expect("a secret's limit fits a usize"),
        ));
        match self.open(self.path, Dash::Stdin)? {
            Opened::Stdin => {
                let stdin = std::io::stdin();
                self.take(crate::hidden::Unbuffered(stdin.as_fd()), limit, &mut bytes)?;
            }
            Opened::File(file) => self.take(file, limit, &mut bytes)?,
        }
        Ok(bytes)
    }

    /// Reads at most `limit` bytes of UTF-8 text.
    pub(crate) fn read_text(&self, limit: u64) -> Result<String> {
        let bytes = self.read(limit)?;
        self.utf8(bytes)
    }

    fn utf8(&self, bytes: Vec<u8>) -> Result<String> {
        String::from_utf8(bytes).map_err(|_| self.not_utf8())
    }

    fn not_utf8(&self) -> Error {
        Error::usage(
            format!("the {} from {} is not UTF-8 text", self.what, self.name()),
            format!("pass a file of UTF-8 text to `{}`", self.flag),
        )
    }

    /// Reads at most `limit` bytes of JSON and returns the bytes unchanged, to be sent as they
    /// are, beside the value they parse to, for a command that checks the value first.
    pub(crate) fn read_json(&self, limit: u64) -> Result<(Vec<u8>, Value)> {
        let bytes = self.read(limit)?;
        let value = serde_json::from_slice(&bytes).map_err(|e| self.not_json(&e))?;
        Ok((bytes, value))
    }

    /// Reads at most `limit` bytes of JSON and returns the value, for a command that sends
    /// it inside a body of its own.
    pub(crate) fn read_value(&self, limit: u64) -> Result<Value> {
        let bytes = self.read(limit)?;
        serde_json::from_slice(&bytes).map_err(|e| self.not_json(&e))
    }

    fn not_json(&self, error: &serde_json::Error) -> Error {
        Error::usage(
            format!(
                "the {} from {} is not JSON: {error}",
                self.what,
                self.name()
            ),
            format!("pass a JSON file to `{}`", self.flag),
        )
    }
}

/// `path`, relative to the working directory when it lies in `$PWD` and `$PWD` names that
/// directory: a shell keeps in `$PWD` the symlinks the user changed directory through, and a file
/// named as `$PWD/<file>` is the one `<file>` names.
fn from_working_dir(path: &Path) -> PathBuf {
    let id = |dir: &Path| std::fs::metadata(dir).map(|m| (m.dev(), m.ino())).ok();
    let dot = Path::new(".");
    context::env_os("PWD")
        .map(PathBuf::from)
        .filter(|pwd| id(pwd).is_some_and(|pwd| Some(pwd) == id(dot)))
        .and_then(|pwd| path.strip_prefix(pwd).ok().map(|rest| dot.join(rest)))
        .unwrap_or_else(|| path.to_owned())
}

const VM_SSH_PRIVATE_KEY_STORE: &str =
    "the hippius VM SSH private key file, which authenticates VM SSH sessions";

/// Candidate paths of the hippius config file, the default sandbox Ed25519 owner key file, the
/// default VM SSH private key file, and the AWS credentials/config files (both default and
/// environment-overridden), paired with the refusal phrase for each.
fn secret_store_paths() -> Vec<(PathBuf, &'static str)> {
    let home = context::env_os("HOME").map(PathBuf::from);
    let config = [
        context::config_path().ok(),
        hippius::config_path(None, home.clone()).ok(),
    ];
    let sandbox_owner_key = hippius::sandbox::default_owner_key_path(home.clone()).ok();
    let vm_ssh_key = home
        .as_ref()
        .map(|h| h.join(".config/hippius/vm_ssh/id_ed25519"));
    let seal_vault = hippius::seal::default_vault_path(home.clone()).ok();
    let seal_state = hippius::seal::default_state_path(home.clone()).ok();
    let aws = home.as_ref().map(|home| home.join(".aws"));
    let credentials = [
        context::env_os("AWS_SHARED_CREDENTIALS_FILE").map(PathBuf::from),
        aws.as_ref().map(|aws| aws.join("credentials")),
        context::env_os("AWS_CONFIG_FILE").map(PathBuf::from),
        aws.map(|aws| aws.join("config")),
    ];
    config
        .into_iter()
        .flatten()
        .map(|path| (path, "the hippius config file, which holds the token"))
        .chain(sandbox_owner_key.map(|path| {
            (
                path,
                "the hippius sandbox owner key file, which signs sandbox mTLS sessions",
            )
        }))
        .chain(vm_ssh_key.map(|path| (path, VM_SSH_PRIVATE_KEY_STORE)))
        .chain(seal_vault.map(|path| {
            (
                path,
                "the hippius seal vault file, which holds the encrypted customer disk-key seed",
            )
        }))
        .chain(seal_state.map(|path| {
            (
                path,
                "the hippius seal state file, which tracks anti-rollback volume stamps",
            )
        }))
        .chain(
            credentials
                .into_iter()
                .flatten()
                .map(|path| (path, "an AWS CLI file, which can hold S3 keys")),
        )
        .collect()
}

fn snapshot_store_inodes(stores: &[(PathBuf, &'static str)]) -> Vec<((u64, u64), &'static str)> {
    stores
        .iter()
        .filter_map(|(path, store)| {
            let meta = std::fs::metadata(path).ok()?;
            Some(((meta.dev(), meta.ino()), *store))
        })
        .collect()
}

/// Lexically normalizes `path` against `cwd` (resolving `.`, `..`, and redundant `/` without
/// following symlinks), and also computes the form whose parent directory is canonicalized while
/// preserving the final file name unfollowed.
fn normalized_path_pair(cwd: &Path, path: &Path) -> (PathBuf, PathBuf) {
    let lex = normalize_lexical_path(cwd, path);
    let canon_parent = match (lex.parent(), lex.file_name()) {
        (Some(parent), Some(name)) => match std::fs::canonicalize(parent) {
            Ok(p) => p.join(name),
            Err(_) => lex.clone(),
        },
        _ => lex.clone(),
    };
    (lex, canon_parent)
}

fn normalize_lexical_path(cwd: &Path, path: &Path) -> PathBuf {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt as _;

    let raw = path.as_os_str().as_bytes();
    let mut parts: Vec<OsString> = Vec::new();
    if !raw.starts_with(b"/") {
        for seg in cwd.as_os_str().as_bytes().split(|&b| b == b'/') {
            if !seg.is_empty() && seg != b"." {
                parts.push(OsStr::from_bytes(seg).to_os_string());
            }
        }
    }
    for seg in raw.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            parts.pop();
        } else {
            parts.push(OsStr::from_bytes(seg).to_os_string());
        }
    }
    let mut out = PathBuf::from("/");
    for part in parts {
        out.push(part);
    }
    out
}

/// Refuses a write that may publish a private bucket unless `--public` was given: `exposure`
/// says what would become readable, as the start of the refusal. Under `--dry-run` nothing
/// is sent, so nothing is published and the flag is not needed. It comes before the config
/// file is read, beside `--reveal` (tenet 5).
pub(crate) fn require_public(ctx: &Context<'_>, public: bool, exposure: &str) -> Result<()> {
    if public || ctx.dry_run() {
        return Ok(());
    }
    Err(Error::public_required(
        format!("{exposure}, and `--public` was not passed"),
        ctx.args(),
    ))
}

impl From<DryRun> for Printed {
    fn from(dry_run: DryRun) -> Self {
        Self::Document(dry_run.into())
    }
}

/// The write a command decided on after its reads, and whether it asks about it: what
/// [`read_then_write`] sends.
#[derive(Debug)]
pub(crate) struct Decided {
    write: Request,
    /// The question's action and consequence ([`crate::context::Question`]), or `None` for a
    /// write the command's row does not ask about this time ([`Context::unasked`]).
    question: Option<(String, Option<String>)>,
}

impl Decided {
    /// `write`, asked about with its own action ([`Request::action`]) and `consequence`.
    pub(crate) fn asked(write: Request, consequence: Option<&str>) -> Self {
        let action = write.action();
        Self::asked_as(write, action, consequence)
    }

    /// `write`, asked about as `action`, which names what the reads found, with
    /// `consequence`.
    pub(crate) fn asked_as(write: Request, action: String, consequence: Option<&str>) -> Self {
        Self {
            write,
            question: Some((action, consequence.map(str::to_owned))),
        }
    }

    /// `write`, sent without a question: the command's row asks only when a condition holds,
    /// and the reads showed that it does not ([`Context::unasked`]).
    pub(crate) fn unasked(write: Request) -> Self {
        Self {
            write,
            question: None,
        }
    }
}

/// A write that reads first, in the order of tenet 5: under `--dry-run` the document of
/// `plan`, with nothing sent; otherwise the write's own refusals and the token check, then
/// `decide`, which sends the reads and returns the write and its question, then the question,
/// then the write. What `render` makes of the write's outcome is printed; it maps the write's
/// own error, which no step before it can produce.
///
/// # Errors
///
/// The refusals of [`Context::check_write`] and [`Context::confirm_write`], the error of
/// `decide`, and the error `render` returns.
pub(crate) fn read_then_write(
    ctx: &Context<'_>,
    client: &Client,
    plan: &WritePlan<'_>,
    decide: impl FnOnce() -> Result<Decided>,
    render: impl FnOnce(Result<Response>) -> Result<Value>,
) -> Result<Printed> {
    let checked = match ctx.check_write(client, plan)? {
        Write::DryRun(doc) => return Ok(doc.into()),
        Write::Checked(checked) => checked,
    };
    let Decided { write, question } = decide()?;
    debug_assert!(
        plan.drafts(client, &write),
        "the write `decide` returns reaches the draft's route, which scoped the question"
    );
    let confirmed = match question {
        Some((action, consequence)) => {
            ctx.confirm_write(checked, &action, consequence.as_deref())?
        }
        None => ctx.unasked(checked),
    };
    render(ctx.send_confirmed(client, &write, &confirmed)).map(Printed::Document)
}

/// Sends `request` through the `--dry-run` and confirmation gate, and prints what `render`
/// makes of the answer, or the dry-run document: the helper for a command that sends one
/// request and prints what it makes of the answer.
pub(crate) fn print_with(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    gate: Gate<'_>,
    render: impl FnOnce(Response) -> Result<Value>,
) -> Result<Printed> {
    match ctx.call(client, request, gate)? {
        Step::Sent(response) => render(response).map(Printed::Document),
        Step::DryRun(doc) => Ok(doc.into()),
    }
}

/// A catalog the server owns, and the code a write takes from it (owner decision D5).
#[derive(Debug)]
pub(crate) struct Catalog<'a> {
    pub(crate) read: Request,
    pub(crate) codes: fn(&Value) -> Vec<String>,
    /// What a code names, with its article: `an S3 plan`.
    pub(crate) what: &'a str,
    /// The code the write sends.
    pub(crate) wanted: &'a str,
    /// The command that lists the catalog, for the refusal's hint.
    pub(crate) listed_by: &'a str,
}

impl Catalog<'_> {
    /// Sends the catalog read and refuses (`usage`) a [`Catalog::wanted`] it does not list,
    /// naming what it does list.
    ///
    /// # Errors
    ///
    /// The read's error, an answer that is not JSON, and the refusal.
    pub(crate) fn check(&self, ctx: &Context<'_>, client: &Client) -> Result<()> {
        let codes = (self.codes)(&ctx.send(client, &self.read)?.json()?);
        if codes.iter().any(|code| code == self.wanted) {
            return Ok(());
        }
        let offered = if codes.is_empty() {
            "the server lists none".to_owned()
        } else {
            let quoted: Vec<String> = codes.iter().map(phrase::quote).collect();
            format!("the server offers {}", phrase::join(&quoted, "and"))
        };
        Err(Error::usage(
            format!(
                "{} `{}` is not one the server offers: {offered}",
                self.what, self.wanted
            ),
            format!("run `{}` to see them", self.listed_by),
        ))
    }
}

/// Sends `write`, confirmed with `consequence`, once `catalog`, when given, lists the code it
/// sends, as `hippius hub subscription subscribe` resolves its plan: the question first, then the
/// catalog read, then the write. A code the catalog does not list is refused (`usage`) after
/// the read, and nothing is written ([`Catalog::check`]). A dry run reads nothing and lists
/// the read and the write. Without a catalog this is [`Context::call_confirmed`].
pub(crate) fn send_from_catalog(
    ctx: &Context<'_>,
    client: &Client,
    catalog: Option<&Catalog<'_>>,
    write: &Request,
    consequence: Option<&str>,
) -> Result<ConfirmedStep> {
    let Some(catalog) = catalog else {
        return ctx.call_confirmed(client, write, consequence);
    };
    let plan = WritePlan::new(&[&catalog.read], write);
    let confirmed = match ctx.check_and_confirm(client, &plan, consequence)? {
        Asked::DryRun(doc) => return Ok(ConfirmedStep::DryRun(doc)),
        Asked::Confirmed(confirmed) => confirmed,
    };
    catalog.check(ctx, client)?;
    let response = ctx.send_confirmed(client, write, &confirmed)?;
    Ok(ConfirmedStep::Sent(response, confirmed))
}

/// Sends `request`, a GET of a list, and prints what `render` makes of the answer, the list
/// envelope, as a list ([`Printed::List`]), or the dry-run document.
pub(crate) fn print_list_with(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    render: impl FnOnce(Response) -> Result<Value>,
) -> Result<Printed> {
    match ctx.call(client, request, Gate::Open)? {
        Step::Sent(response) => render(response).map(Printed::List),
        Step::DryRun(doc) => Ok(doc.into()),
    }
}

/// `request` with each query parameter of `query` that has a value, in order.
pub(crate) fn with_query(mut request: Request, query: &[(&str, Option<&str>)]) -> Request {
    for (name, value) in query {
        if let Some(value) = value {
            request = request.query(name, value);
        }
    }
    request
}

/// Prints the server's body as it was sent. An empty 2xx is `internal`, `partial` after a
/// write: a command whose route answers 204 uses [`print_body_or`].
pub(crate) fn print_body(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    gate: Gate<'_>,
) -> Result<Printed> {
    print_with(ctx, client, request, gate, |response| response.document())
}

/// Prints the server's body, or `done` when the server answered with no body (204).
pub(crate) fn print_body_or(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    gate: Gate<'_>,
    done: Value,
) -> Result<Printed> {
    print_with(ctx, client, request, gate, |response| {
        let body = response.json()?;
        Ok(if body.is_null() { done } else { body })
    })
}

/// `request`, a GET whose answer is a list, printed as the list envelope (`TENETS.md`
/// tenet 6).
pub(crate) fn print_envelope(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
) -> Result<Printed> {
    print_list_with(ctx, client, request, |response| {
        hippius::page(response.json()?)?.complete_envelope(request.target())
    })
}

/// Each top-level field `body` sends, with its value, in the order it sends them: what a
/// question names is read from the body, so no field is named and not sent, or sent and not
/// named.
pub(crate) fn sent_fields(body: &impl serde::Serialize) -> Map<String, Value> {
    serde_json::to_value(body)
        .and_then(serde_json::from_value)
        .expect("a request body that names fields is a JSON object")
}

/// `route`, the PATCH of a Drive or S3 subscription, that keeps the plan: `--pay-from` or
/// `--storage-cap`, sent as [`SettingChangeBody`] writes it. The command's `change` group takes
/// one of them when `--plan` is absent. `service` names the plan in the question, as `Drive` or
/// `S3`. Both change what later renewals or storage cost, so both are confirmed, and the action
/// an agent reads in the refusal names the money.
pub(crate) fn plan_setting(
    route: &Route<0>,
    service: &str,
    setting: &PlanSetting,
) -> Result<(Request, Gate<'static>)> {
    let (change, action, consequence) = if let Some(funding) = setting.pay_from {
        let action = match funding {
            Funding::Credits => format!("pay each renewal of the {service} plan from the balance"),
            Funding::Card => {
                format!("charge each renewal of the {service} plan to the card saved at Stripe")
            }
        };
        let change = SettingChangeBody {
            funding: Some(funding.code()),
            ..SettingChangeBody::default()
        };
        (change, action, "it changes how every later renewal is paid")
    } else {
        // The `change` group takes `--plan`, `--pay-from`, or `--storage-cap`, and the
        // caller handled `--plan`; this holds if the group ever changes.
        let cap = setting.storage_cap.ok_or_else(|| {
            Error::usage(
                format!("nothing to change in the {service} plan was given"),
                "pass `--plan`, `--pay-from`, or `--storage-cap`",
            )
        })?;
        let (cap, up_to) = match cap {
            StorageCap::Bytes(bytes) => (Change::Set(bytes), format!("`{bytes}` bytes")),
            StorageCap::Default => (
                Change::Clear,
                "the default cap of twice the plan's storage".to_owned(),
            ),
        };
        let action =
            format!("bill the storage of the {service} plan past its quota, up to {up_to}");
        let change = SettingChangeBody {
            storage_cap_bytes: cap,
            ..SettingChangeBody::default()
        };
        (change, action, "storage past the quota is billed")
    };
    let request = Request::to(route, []).json(&change).about(action);
    Ok((
        request,
        Gate::Confirm {
            consequence: Some(consequence),
        },
    ))
}

/// The top-level field tenet 3 reserves for the `hippius` command that goes on with what a
/// person completes in a browser. Agents are told to run it, so only `hippius` sets it, on
/// three flows: a Drive or S3 card subscribe ([`subscribed`]), `hippius billing auto-reload
/// card-setup`, and `hippius cdn hostnames domain-connect`.
pub(crate) const NEXT_STEP: &str = "next_step";

/// Removes every [`NEXT_STEP`] from `document`, a server's answer, at any depth, a list's
/// items included: a hostile or broken origin could put a command there, `--yes`
/// included, that an agent would run. The run prints every document through this, but for
/// the three flows that set the field, which call it on the answer before they add their
/// own.
pub(crate) fn drop_next_step(document: &mut Value) {
    match document {
        Value::Object(fields) => {
            fields.shift_remove(NEXT_STEP);
            fields.values_mut().for_each(drop_next_step);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_next_step),
        _ => {}
    }
}

/// The document of a Drive or S3 subscribe: the server's body. A 202 is a card checkout
/// (both services answer the same shape), which waits for a person to pay: its document
/// gains `next_step`, the command that reads the checkout's progress, and text mode gets a
/// note that nothing is bought until the checkout is paid.
///
/// `next_step` is the field tenet 3 allows on a document that waits for a person:
/// JSON mode prints no note, so without it an agent would not learn how the flow goes on.
/// It is always a `hippius` command that runs as printed, so it is added only for an
/// `intent_id` the checkout command accepts and that cannot be read as a flag; such an id
/// needs no shell quoting. It repeats the run's profile, origin, and selectors, quoted where
/// a shell needs it, and is left out when one of them is not printable ASCII
/// ([`Context::next_command`]). A field of that name in the answer is dropped first
/// ([`drop_next_step`]).
pub(crate) fn subscribed(ctx: &Context<'_>, response: &Response, service: &str) -> Result<Value> {
    let mut body = response.document()?;
    drop_next_step(&mut body);
    if response.status() != 202 {
        return Ok(body);
    }
    let checkout: routes::billing::Checkout = view_of(&body);
    let next_step = checkout
        .intent_id
        .as_deref()
        .and_then(|id| crate::cli::as_argument(id, crate::cli::intent_id))
        .and_then(|id| ctx.next_command(&format!("{service} subscription checkout {id}")));
    // The URL is not repeated here: it is on stdout, and a quoted URL would have its query
    // values, which can hold the checkout session's secret, redacted (tenet 9).
    let start = if checkout.checkout_url.is_some() {
        "nothing has been bought yet: the plan starts once the checkout at `checkout_url` in \
         the output is paid"
    } else {
        "nothing has been bought yet: the card checkout has started"
    };
    match (next_step, &mut body) {
        (Some(command), Value::Object(fields)) => {
            ctx.note(&format!("{start}; `{command}` shows its progress"));
            fields.insert(NEXT_STEP.to_owned(), Value::from(command));
        }
        _ => ctx.note(start),
    }
    Ok(body)
}

/// The `--dry-run` document of a command that changes a local file and sends nothing:
/// `dry_run` first, then `action`, what it would do, then `fields`, the fields of the document
/// a real run prints, which name the profile it would change. `fields` is an object by its
/// type, so none of them can be dropped.
pub(crate) fn local_dry_run(action: &str, fields: Map<String, Value>) -> Value {
    let mut doc = object([("dry_run", true.into()), ("action", action.into())]);
    doc.extend(fields);
    Value::Object(doc)
}

/// A JSON object of `fields`, in order: a document `hippius` builds whole.
pub(crate) fn object<const N: usize>(fields: [(&str, Value); N]) -> Map<String, Value> {
    fields
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

/// Stores a selection in the profile with `set`, and prints `{"profile", <field>: <value>}`:
/// `hippius account use`, `hippius account projects use`, and
/// `hippius account billing-accounts use`. No request is sent; a dry run writes nothing, and its
/// `action` is `action`. `profile` picks the profile from the file and the overrides, or refuses:
/// [`ConfigFile::profile_name`], or [`ConfigFile::selection_profile`] for a project or billing
/// account.
pub(crate) fn store_selection(
    ctx: &Context<'_>,
    action: &str,
    (field, value): (&str, &str),
    profile: fn(&ConfigFile, &Overrides) -> Result<String>,
    set: impl FnOnce(&mut ConfigFile, &str),
) -> Result<Printed> {
    let path = context::config_path()?;
    let overrides = ctx.overrides()?;
    let document = |profile: String| object([("profile", profile.into()), (field, value.into())]);
    if ctx.dry_run() {
        let profile = profile(&ConfigFile::load(path)?, &overrides)?;
        return Ok(Printed::Document(local_dry_run(action, document(profile))));
    }
    let profile = ConfigFile::edit(path, |config| {
        let profile = profile(config, &overrides)?;
        set(config, &profile);
        Ok(profile)
    })?;
    Ok(Printed::Document(Value::Object(document(profile))))
}

/// One failed part of a partial failure, for `error.details`: the part's name under `key`,
/// then its error's `code`, `http_status`, `message`, and `hint`. Text mode prints each
/// part as `error: <name>: <message>`, reading the name from `service` or `step`, the two
/// keys the callers pass.
pub(crate) fn failed_part(key: &str, name: &str, error: &Error) -> Value {
    let mut part = serde_json::Map::new();
    part.insert(key.to_owned(), name.into());
    part.insert("code".to_owned(), error.code().as_str().into());
    part.insert("http_status".to_owned(), error.http_status().into());
    part.insert("message".to_owned(), error.message().into());
    part.insert("hint".to_owned(), error.hint().into());
    Value::Object(part)
}

/// `request`, a GET whose list the API answers inside an object, under `key`, printed by
/// [`keyed_list`].
pub(crate) fn print_keyed_list(
    ctx: &Context<'_>,
    client: &Client,
    request: &Request,
    key: &str,
) -> Result<Printed> {
    print_list_with(ctx, client, request, |response| {
        keyed_list(response.json()?, request, key)
    })
}

/// `request`'s answer, a list answered as an object that holds the items under `key`, such as
/// `{buckets, count, ...}` or `{zones, beta}`: the envelope, with the object's other
/// fields kept beside `items` ([`hippius::page_beside`]). A bare array is read as the
/// list too, for a route whose swagger documents one. No such route pages, so the list is
/// read whole (tenet 6).
///
/// # Errors
///
/// `internal` when the answer is an object without a `key` list, has a `next` link (a later
/// page this command does not read), or has any other shape.
pub(crate) fn keyed_list(answer: Value, request: &Request, key: &str) -> Result<Value> {
    let Value::Object(body) = answer else {
        return hippius::page(answer)?.complete_envelope(request.target());
    };
    let Some(page) = keyed_page(body, key) else {
        return Err(Error::internal(format!(
            "cannot {}: the API answered without a `{key}` list",
            request.action()
        )));
    };
    page?.complete_envelope(request.target())
}

/// The list an answer `body` holds under `key`, with `body`'s other fields beside it
/// ([`hippius::page_beside`]), or `None` when `key` is not a list: [`keyed_list`], and the
/// accounts answer, which is read the same way and named in its own error.
pub(crate) fn keyed_page(mut body: Map<String, Value>, key: &str) -> Option<Result<Page>> {
    let Some(Value::Array(items)) = body.shift_remove(key) else {
        return None;
    };
    Some(hippius::page_beside(items, body))
}

/// `hippius status`: `GET /api/services/status/` (swagger `services_status_list`), the state of
/// each product, printed as sent. Swagger documents it under the API's bearer security, for
/// the signed-in user, so it needs a token as every account read does; it is not a public
/// status page. The route is in no scoped or personal list, so a membership given for this
/// run (`--account`, `HIPPIUS_ACCOUNT`) is refused rather than answered with the caller's own
/// products (tenet 12). A membership stored by `hippius account use` is skipped instead (the
/// route's row says so, [`hippius::routes::support::SERVICES_STATUS`]), as a stored project is
/// on a read that takes none: the read goes out without the header and reports the signed-in
/// user's own products, as the console's banners do, so checking them does not need the
/// selection cleared first.
pub(crate) fn status(ctx: &Context<'_>) -> Result<Printed> {
    let request =
        Request::to(&routes::support::SERVICES_STATUS, []).about("get the state of each product");
    print_body(ctx, &ctx.load_authed_client()?, &request, Gate::Open)
}

/// Refuses a call that returns a secret unless `--reveal` was given (tenet 9).
/// Under `--dry-run` nothing is sent, so nothing is revealed and the flag is not needed.
pub(crate) fn require_reveal(ctx: &Context<'_>, reveal: bool) -> Result<()> {
    if reveal || ctx.dry_run() {
        Ok(())
    } else {
        Err(Error::reveal_required(ctx.args()))
    }
}

/// [`require_reveal`] for a command that can write the secret to a new mode-0600 file named by
/// `--secret-file <PATH>`: naming the file asks for the secret and keeps it off stdout, so the
/// refusal suggests `--secret-file <PATH>` first and `--reveal` second.
pub(crate) fn require_reveal_or_file(ctx: &Context<'_>, reveal: bool, to_file: bool) -> Result<()> {
    require_reveal_or_flag(ctx, reveal, to_file, "--secret-file", "<PATH>")
}

/// [`require_reveal`] for a command that can write its credentials to `--credentials-dir <DIR>`.
pub(crate) fn require_reveal_or_dir(ctx: &Context<'_>, reveal: bool, to_dir: bool) -> Result<()> {
    require_reveal_or_flag(ctx, reveal, to_dir, "--credentials-dir", "<DIR>")
}

fn require_reveal_or_flag(
    ctx: &Context<'_>,
    reveal: bool,
    has_file_flag: bool,
    file_flag: &str,
    file_value: &str,
) -> Result<()> {
    if reveal || has_file_flag || ctx.dry_run() {
        return Ok(());
    }
    let argv = ctx.args();
    let message = format!(
        "the answer holds a secret, so pass `{file_flag} {file_value}` to save it to a private \
         file or `--reveal` to print it"
    );
    let with_file = command_line_with_placeholder(argv, file_flag, file_value);
    let with_reveal = phrase::command_line(argv, &["--reveal"]);
    let hint = format!(
        "run `{with_file}` to save the secret to a private file, or `{with_reveal}` to print it \
         on stdout"
    );
    Err(Error::reveal_required(argv)
        .with_message(message)
        .with_hint(hint))
}

fn command_line_with_placeholder(argv: &[String], flag: &str, placeholder: &str) -> String {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let mut words = Vec::with_capacity(argv.len() + 3);
    words.push("hippius".to_owned());
    words.extend(argv[..end].iter().map(|a| phrase::shell_word(a)));
    words.push(flag.to_owned());
    words.push(placeholder.to_owned());
    words.extend(argv[end..].iter().map(|a| phrase::shell_word(a)));
    words.join(" ")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use hippius::Code;

    use super::*;

    /// The files under `dir`, at any depth.
    fn rust_files(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("the source tree is readable") {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                rust_files(&path, files);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }

    /// A command builds every request from a route constant (`Request::to`), so only the
    /// table spells a path and the row decides its policy. Two exceptions build one from a
    /// written target: `hippius api`, which sends the route it is given, and the one dry-run
    /// stand-in a route cannot build, the cancel `hippius hub subscription subscribe --replace`
    /// may send first, whose `{subscription_id}` `Route::path` would percent-encode.
    #[test]
    fn only_hippius_api_builds_a_request_from_a_written_target() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let allowed = [("commands/api.rs", None), ("commands/hub.rs", Some(1))];
        // Built here, so this file does not hold what it looks for.
        let written = ["new", "get"].map(|constructor| format!("Request::{constructor}("));
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        let counted: Vec<(String, usize, Option<usize>)> = files
            .iter()
            .map(|file| {
                let text = std::fs::read_to_string(file).expect("a source file is UTF-8");
                let count = written.iter().map(|call| text.matches(call).count()).sum();
                let name = file
                    .strip_prefix(&src)
                    .expect("under src")
                    .to_string_lossy()
                    .replace('\\', "/");
                let limit = allowed
                    .iter()
                    .find(|(allowed, _)| *allowed == name)
                    .map_or(Some(0), |&(_, limit)| limit);
                (name, count, limit)
            })
            .collect();
        let over: Vec<&(String, usize, Option<usize>)> = counted
            .iter()
            .filter(|(_, count, limit)| limit.is_some_and(|limit| *count > limit))
            .collect();
        assert_eq!(over, Vec::<&(String, usize, Option<usize>)>::new());
    }

    /// `dry_run` comes first, then `action`, then every field of the real run's document, in
    /// order: the fields are an object by their type, so none can be dropped.
    #[test]
    fn a_local_dry_run_keeps_every_field_after_its_action() {
        let fields = object([("profile", "default".into()), ("token_stored", true.into())]);
        assert_eq!(
            local_dry_run("store_token", fields).to_string(),
            r#"{"dry_run":true,"action":"store_token","profile":"default","token_stored":true}"#
        );
    }

    /// The `change` group of clap guarantees one setting; without one, the PATCH is refused
    /// as `usage` rather than a panic.
    #[test]
    fn a_plan_setting_with_nothing_to_change_is_usage() {
        let setting = PlanSetting {
            pay_from: None,
            storage_cap: None,
        };
        let error = plan_setting(&routes::s3::SUBSCRIPTION_CHANGE, "S3", &setting).unwrap_err();
        assert_eq!(error.code(), Code::Usage);
        assert_eq!(
            error.message(),
            "nothing to change in the S3 plan was given"
        );
        let card = PlanSetting {
            pay_from: Some(Funding::Card),
            storage_cap: None,
        };
        let (request, _) = plan_setting(&routes::s3::SUBSCRIPTION_CHANGE, "S3", &card).unwrap();
        assert_eq!(
            request.action(),
            "charge each renewal of the S3 plan to the card saved at Stripe"
        );
    }

    #[test]
    fn secret_store_refusal_resists_concurrent_atomic_renames_and_hard_links() {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("system temp_dir exists");
        let dir = base.join(format!("hippius-toctou-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();

        assert_eq!(
            normalize_lexical_path(Path::new("/a/b"), Path::new("c/./../d")),
            PathBuf::from("/a/b/d")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("/a/b"), Path::new("/../../")),
            PathBuf::from("/")
        );
        let (_, root_canon) = normalized_path_pair(Path::new("/"), Path::new("/"));
        assert_eq!(root_canon, PathBuf::from("/"));
        let (_, missing_parent_canon) =
            normalized_path_pair(&dir, Path::new("no_such_subdir/config.toml"));
        assert_eq!(
            missing_parent_canon,
            dir.join("no_such_subdir").join("config.toml")
        );

        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, b"token = \"old_secret\"\n").unwrap();
        let hard_link = dir.join("sneaky.txt");
        std::fs::hard_link(&config_path, &hard_link).unwrap();

        let stores = vec![(
            config_path.clone(),
            "the hippius config file, which holds the token",
        )];
        let pre_inodes = snapshot_store_inodes(&stores);
        let opened_old = std::fs::File::open(&hard_link).unwrap();

        // Simulate a concurrent atomic rewrite (`rename`) replacing `config.toml` with a brand-new
        // inode AFTER `pre_inodes` and AFTER `opened_old` opened the old inode via `hard_link`.
        let tmp_next = dir.join("config.toml.tmp");
        std::fs::write(&tmp_next, b"token = \"new_secret\"\n").unwrap();
        std::fs::rename(&tmp_next, &config_path).unwrap();

        let input_link = Input {
            path: &hard_link,
            flag: "<SRC>",
            what: "file to upload",
        };
        let err = input_link
            .refuse_secret_store_with(
                &stores,
                &pre_inodes,
                Some(&hard_link),
                Some(&opened_old.metadata().unwrap()),
            )
            .unwrap_err();
        assert_eq!(err.code(), Code::Usage);
        assert!(err.message().contains("the hippius config file"));

        // Even if `pre_inodes` were empty and `config.toml` was renamed again (`I_1 -> I_2 -> I_3`)
        // so neither pre-open nor post-open `(dev, ino)` matched `opened_mid`, lexical /
        // parent-canonicalized path matching against `config.toml` still refuses it.
        let mid_file = dir.join("mid.tmp");
        std::fs::write(&mid_file, b"token = \"mid_secret\"\n").unwrap();
        let opened_mid = std::fs::File::open(&mid_file).unwrap();
        std::fs::remove_file(&mid_file).unwrap();
        let dotted_cfg = dir.join("./sub/../config.toml");
        let input_cfg = Input {
            path: &dotted_cfg,
            flag: "<SRC>",
            what: "file to upload",
        };
        let err_lex = input_cfg
            .refuse_secret_store_with(
                &stores,
                &[],
                Some(&dotted_cfg),
                Some(&opened_mid.metadata().unwrap()),
            )
            .unwrap_err();
        assert_eq!(err_lex.code(), Code::Usage);
        assert!(err_lex.message().contains("the hippius config file"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_upload_source_goes_through_no_symlink_of_a_user_and_is_never_an_owner_key_file() {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("system temp_dir exists");
        let dir = base.join(format!("hippius-upload-source-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/data.bin"), b"bytes").unwrap();
        std::fs::write(dir.join("real/owner.key"), b"seed").unwrap();
        std::fs::hard_link(dir.join("real/owner.key"), dir.join("real/copy")).unwrap();
        std::os::unix::fs::symlink("real", dir.join("link")).unwrap();
        std::os::unix::fs::symlink("data.bin", dir.join("real/leaf.bin")).unwrap();
        std::os::unix::fs::symlink("missing", dir.join("dangling")).unwrap();

        let key = dir.join("real/owner.key");
        let open = |name: &str, key: Option<&Path>| {
            let path = dir.join(name);
            let input = Input {
                path: &path,
                flag: "<SRC>",
                what: "file to upload",
            };
            input.open_upload_source(key)
        };
        let mut text = String::new();
        open("real/data.bin", Some(&key))
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "bytes");
        // Without the flag nothing says the file is a key.
        assert!(open("real/owner.key", None).is_ok());

        let linked = open("link/data.bin", None).unwrap_err();
        let hint = linked.hint().unwrap();
        let real = dir.join("real/data.bin");
        assert!(linked.message().contains("goes through the symlink"));
        assert!(hint.contains(&real.display().to_string()), "{hint}");

        for (name, key, why) in [
            ("link/owner.key", None, "goes through the symlink"),
            ("dangling/data.bin", None, "it does not exist"),
            ("real/leaf.bin", None, "is a symlink, and a symlink is"),
            ("real/owner.key", Some(key.as_path()), "`--owner-key-file`"),
            ("real/copy", Some(key.as_path()), "`--owner-key-file`"),
        ] {
            let refused = open(name, key).unwrap_err();
            assert_eq!(refused.code(), Code::Usage, "{name}");
            let message = refused.message();
            assert!(message.contains(why), "{name}: {message}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
