//! Public URL fetching, CSPRNG challenge nonces, pin-file parsing, and local artefact/head
//! caching for App Engine verification.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest as _, Sha256};

use crate::encode::hex;
use crate::private_file::{Guarded, NamedBy, PrivateFile};

/// Pinned Hippius App Engine release public key `v1` (32-byte Ed25519 verifying key in hex).
pub const PINNED_RELEASE_KEY_V1_HEX: &str =
    "06f598500e78f0241737184c7fb12516b38b55d2259d1a02c98371b99e53b128";

/// Default AMD Key Distribution Service origin.
pub const DEFAULT_KDS_BASE_URL: &str = "https://kdsintf.amd.com";

/// Draws a fresh 32-byte non-zero CSPRNG challenge nonce.
///
/// # Errors
///
/// Returns an error if the operating system CSPRNG fails.
pub fn draw_nonce() -> Result<[u8; 32], String> {
    draw_nonce_with(&mut getrandom::getrandom)
}

fn draw_nonce_with(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<[u8; 32], String> {
    for _ in 0..4 {
        let mut nonce = [0_u8; 32];
        fill(&mut nonce).map_err(|e| format!("CSPRNG failed: {e}"))?;
        if nonce != [0_u8; 32] {
            return Ok(nonce);
        }
    }
    Err("CSPRNG returned all-zero nonces".to_owned())
}

/// Returns the current Unix timestamp in seconds.
///
/// # Errors
///
/// Returns an error if the system clock is set before 1970-01-01 UTC.
pub fn unix_now_secs() -> Result<u64, String> {
    unix_secs_at(SystemTime::now())
}

fn unix_secs_at(now: SystemTime) -> Result<u64, String> {
    now.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock is set before 1970-01-01 UTC".to_owned())
}

/// Extracts the `dm-verity.root` 64-hex digest from a measured kernel command line, if unique.
pub fn verity_root_from_cmdline(measured_cmdline: &str) -> Option<&str> {
    super::cmdline::verity_root_of(measured_cmdline)
}

/// Parses a pin file: one 64-character hex SHA-256 per line, `#` comments and blank lines skipped.
///
/// # Errors
///
/// Returns an error if any line is not 64 hex characters or if the file lists no pins.
pub fn parse_pin_file(text: &str) -> Result<Vec<String>, String> {
    let mut pins = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if super::manifest::hex32(&lower).is_none() {
            return Err(format!(
                "line {} is not a 64-character hex SHA-256 digest",
                idx + 1
            ));
        }
        if !pins.contains(&lower) {
            pins.push(lower);
        }
    }
    if pins.is_empty() {
        return Err("pin file lists no manifest SHA-256 digests".to_owned());
    }
    Ok(pins)
}

/// Performs an unauthenticated HTTP(S) `GET` of `url`, never following redirects and reading at
/// most `limit` bytes.
///
/// # Errors
///
/// Returns an error if `url` is not `http(s)://` ([`FetchErrorKind::Protocol`]), the request
/// times out or cannot reach the host, the status is not `200` ([`FetchErrorKind::Status`]),
/// or the body exceeds `limit` bytes ([`FetchErrorKind::TooLarge`]).
pub fn fetch_public_url(url: &str, limit: usize, timeout: Duration) -> Result<Vec<u8>, FetchError> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(FetchError::new(
            FetchErrorKind::Protocol,
            format!("expected an http:// or https:// URL, got {url}"),
        ));
    }
    crate::tls::install_default();
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(concat!("hipc/", env!("CARGO_PKG_VERSION")))
        .build();
    let agent: ureq::Agent = config.into();
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| FetchError::new(ureq_kind(&e), format!("GET {url}: {e}")))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(FetchError::refused(&format!("GET {url}"), status));
    }
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| FetchError::new(io_kind(&e), format!("GET {url}: {e}")))?;
    if bytes.len() > limit {
        return Err(FetchError::new(
            FetchErrorKind::TooLarge,
            format!("GET {url}: response exceeds {limit} bytes"),
        ));
    }
    Ok(bytes)
}

/// What failed in a [`FetchError`]. A caller picks its error code from the kind, never from
/// the message, which also carries host names and text the peer sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchErrorKind {
    /// The deadline passed, or the peer stopped answering before it.
    Timeout,
    /// The host could not be resolved or reached, or the connection broke or was refused
    /// before a whole answer arrived. A public URL whose answer is not HTTP is this kind too:
    /// every `ureq` error other than a timeout maps here.
    Connect,
    /// The peer's certificate or TLS handshake failed a check of the RA-TLS client: a
    /// certificate the verifier refuses, TLS 1.2, a resumed handshake, or a missing ALPN.
    Tls,
    /// The server answered with this HTTP status in place of `200`.
    Status(u16),
    /// The answer is larger than the cap the caller gave, or a request body is larger than the
    /// cap on what the runner accepts.
    TooLarge,
    /// The answer is not the HTTP or JSON the protocol expects, or the request could not be
    /// formed from its parts.
    Protocol,
}

/// A failed HTTP read from an app VM or a public URL, or a failed owner exchange on a
/// [`KeptSession`](super::ratls::KeptSession): what kind of failure it is, and what failed,
/// with the request it failed on.
///
/// The message holds host names, request paths and the peer's own error text, cleaned of
/// terminal escapes where the peer wrote it; it never holds a body the request sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchError {
    kind: FetchErrorKind,
    message: String,
}

impl FetchError {
    pub(crate) fn new(kind: FetchErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn refused(request: &str, status: u16) -> Self {
        Self::new(
            FetchErrorKind::Status(status),
            format!("{request}: HTTP {status}"),
        )
    }

    /// The same failure, with `context` (the request, or the operation) before the message.
    #[must_use]
    pub(crate) fn within(self, context: &str) -> Self {
        Self {
            message: format!("{context}: {}", self.message),
            ..self
        }
    }

    /// What kind of failure this is.
    pub const fn kind(&self) -> FetchErrorKind {
        self.kind
    }

    /// The HTTP status the server answered with in place of `200`, or `None` when the read
    /// failed before an answer, or on an answer it could not read.
    pub const fn status(&self) -> Option<u16> {
        match self.kind {
            FetchErrorKind::Status(status) => Some(status),
            FetchErrorKind::Timeout
            | FetchErrorKind::Connect
            | FetchErrorKind::Tls
            | FetchErrorKind::TooLarge
            | FetchErrorKind::Protocol => None,
        }
    }

    /// What failed, with the request it failed on.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FetchError {}

/// The kind of a failed `ureq` request: a timeout, or else a host that could not be reached
/// or read. The size cap is not ureq's: the body is read through `take`.
fn ureq_kind(err: &ureq::Error) -> FetchErrorKind {
    match err {
        ureq::Error::Timeout(_) => FetchErrorKind::Timeout,
        ureq::Error::Io(io) => io_kind(io),
        _ => FetchErrorKind::Connect,
    }
}

/// The kind of a failed socket read or write: a timeout, or a broken connection.
pub(crate) fn io_kind(err: &std::io::Error) -> FetchErrorKind {
    match err.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => FetchErrorKind::Timeout,
        _ => FetchErrorKind::Connect,
    }
}

/// Why [`check_and_advance_head_floor`] refused a release index head.
#[derive(Debug)]
pub enum HeadFloorError {
    /// The floor file, or a directory on its path, cannot be used: a local file problem the
    /// caller fixes (`usage`, with the `chmod` or the flag or variable that moves it), or an
    /// I/O failure (`internal`). It says nothing about the index.
    Local(crate::Error),
    /// The head is below the floor already recorded: a rolled-back or downgraded index.
    Rollback(String),
}

fn parse_head_floor_bytes(raw: &[u8]) -> Result<(u64, u8), String> {
    let val: serde_json::Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let s = val
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "missing `seq`".to_owned())?;
    let v = val
        .get("head_version")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(|| "missing `head_version`".to_owned())?;
    Ok((s, v))
}

/// The subdirectory of the cache directory that holds one rollback floor per release key.
const HEADS: &str = "heads";

/// `what` in the cache directory that `named_by` moves: the flag `--cache-dir`, which names
/// the directory, or the variable `HIPPIUS_CONFIG`, which names the config file beside it.
fn in_cache(what: &'static str, holds: &'static str, named_by: &'static str) -> Guarded {
    Guarded {
        what,
        holds,
        included: None,
        named_by: if named_by.starts_with("--") {
            NamedBy::DirectoryFlag(named_by)
        } else {
            NamedBy::Variable(named_by)
        },
    }
}

/// Holds `cache_dir` to the config directory's checks: a directory, not a symlink to one, of
/// the current user, that no one else can write. A missing directory passes, since whatever
/// creates it creates it with mode `0700`, and so does a read-only one, which a run that
/// needs no head floor can use. Creates nothing. `named_by` is as in
/// [`check_and_advance_head_floor`].
///
/// # Errors
///
/// `usage`, with the `chmod` or the flag or variable that fixes it.
pub fn check_cache_dir(cache_dir: &Path, named_by: &'static str) -> crate::Result<()> {
    let cache = in_cache("the App Engine cache", "release data", named_by);
    // Only the directory that would hold this name is checked.
    PrivateFile::existing(&cache_dir.join(HEADS), cache)
        .map(drop)
        .map_err(|refused| {
            // The variable moves the config file too, so it is not the way out here.
            let linked = std::fs::symlink_metadata(cache_dir).is_ok_and(|m| m.is_symlink());
            if linked && !named_by.starts_with("--") {
                return refused.with_hint("remove the symlink; `hippius` creates the directory");
            }
            refused
        })
}

/// The floor file of one scope, under its exclusive lock, and the floor it holds.
struct LockedFloor {
    file: PrivateFile,
    seq: u64,
    head_version: u8,
    _lock: std::os::fd::OwnedFd,
}

fn floor_path(cache_dir: &Path, scope: &str) -> PathBuf {
    let key = hex(&Sha256::digest(scope.as_bytes()));
    cache_dir.join(HEADS).join(format!("{key}.json"))
}

fn floor_guarded(named_by: &'static str) -> Guarded {
    in_cache(
        "the App Engine release head floor",
        "sequence numbers",
        named_by,
    )
}

/// The floor in the bytes of the file at `path`, or `(0, 0)` when there is no file.
fn floor_of(path: &Path, raw: Option<&[u8]>, guarded: Guarded) -> Result<(u64, u8), crate::Error> {
    let Some(raw) = raw else {
        return Ok((0, 0));
    };
    parse_head_floor_bytes(raw).map_err(|why| {
        let shown = crate::phrase::quote_path(path);
        crate::Error::usage(
            format!("{} {shown} is not valid: {why}", guarded.what),
            format!("remove {shown} to record the floor again from the next head"),
        )
    })
}

impl LockedFloor {
    fn open(cache_dir: &Path, named_by: &'static str, key_id: &str) -> crate::Result<Self> {
        check_cache_dir(cache_dir, named_by)?;
        let path = floor_path(cache_dir, &format!("release-key:{key_id}"));
        let guarded = floor_guarded(named_by);
        let file = PrivateFile::ensure(&path, guarded)?;
        let lock = file.lock()?;
        let raw = file.read()?;
        let (seq, head_version) = floor_of(&path, raw.as_ref().map(|r| r.as_slice()), guarded)?;
        Ok(Self {
            file,
            seq,
            head_version,
            _lock: lock,
        })
    }

    /// Records `(seq, head_version)`. An unchanged floor is left as it is, so a run that sees
    /// the same head writes nothing.
    fn record(&self, seq: u64, head_version: u8) -> Result<(), HeadFloorError> {
        if (seq, head_version) == (self.seq, self.head_version) {
            return Ok(());
        }
        let json = format!("{{\"seq\":{seq},\"head_version\":{head_version}}}\n");
        self.file
            .write(json.as_bytes())
            .map_err(HeadFloorError::Local)
    }
}

/// Verifies that `(seq, head_version)` does not regress below the persisted floor for release
/// key `key_id` in `cache_dir`, then atomically persists and directory-syncs the updated
/// monotonic floor (`0600`) under an exclusive per-key file lock. A floor that is already
/// `(seq, head_version)` is not rewritten. `named_by` is the flag (`--cache-dir`) or the
/// variable (`HIPPIUS_CONFIG`) that moves `cache_dir`, which a local file error's hint names.
///
/// A floor belongs to one release key: the head format gives no order between the seqs two
/// keys sign, and a new key may start again at 1, so they are never compared.
///
/// # Errors
///
/// Returns [`HeadFloorError::Local`] if the cache directory or its `heads` directory is a
/// symlink or one another user can write, the directory cannot be created, the per-key lock
/// cannot be acquired, an existing floor file is malformed, or the updated floor cannot be
/// persisted; and [`HeadFloorError::Rollback`] if `head_version` or `seq` regresses below the
/// recorded floor.
pub fn check_and_advance_head_floor(
    cache_dir: &Path,
    named_by: &'static str,
    key_id: &str,
    seq: u64,
    head_version: u8,
) -> Result<(), HeadFloorError> {
    let floor = LockedFloor::open(cache_dir, named_by, key_id).map_err(HeadFloorError::Local)?;
    let (prev_seq, prev_ver) = (floor.seq, floor.head_version);
    if head_version < prev_ver {
        return Err(HeadFloorError::Rollback(format!(
            "index head version {head_version} is below version {prev_ver} already seen: a downgrade"
        )));
    }
    if seq < prev_seq {
        return Err(HeadFloorError::Rollback(format!(
            "index head seq {seq} is below {prev_seq} already seen: a rolled-back index"
        )));
    }
    floor.record(seq, head_version)
}

/// The floor `(seq, head_version)` of release key `key_id`, `(0, 0)` when none is recorded,
/// first raised to the one hipc 0.18 kept in the same `cache_dir` for the index at
/// `index_location`, if that is higher. It never lowers a floor and, under the per-key lock,
/// never loses one another run records meanwhile.
///
/// # Errors
///
/// Returns [`HeadFloorError::Local`] as [`check_and_advance_head_floor`] does, for either
/// floor file.
pub fn merge_location_head_floor(
    cache_dir: &Path,
    named_by: &'static str,
    key_id: &str,
    index_location: &str,
) -> Result<(u64, u8), HeadFloorError> {
    let floor = LockedFloor::open(cache_dir, named_by, key_id).map_err(HeadFloorError::Local)?;
    let path = floor_path(cache_dir, index_location);
    let guarded = floor_guarded(named_by);
    let (seq, head_version) = PrivateFile::load(&path, guarded)
        .and_then(|raw| floor_of(&path, raw.as_ref().map(|r| r.as_slice()), guarded))
        .map_err(HeadFloorError::Local)?;
    let merged = (seq.max(floor.seq), head_version.max(floor.head_version));
    floor.record(merged.0, merged.1)?;
    Ok(merged)
}

/// The cached blobs as messages name them. A blob that cannot be read or written is fetched
/// again, so the messages reach no one.
fn blobs() -> Guarded {
    in_cache("the App Engine cache", "release data", "HIPPIUS_CONFIG")
}

/// `<cache_dir>/<subdir>/<name>`, or `None` when `subdir` or `name` is not one plain path
/// component (empty, `.`, `..`, or holding a separator), which could name a file outside the
/// cache. Callers pass hex digests today; this keeps a future caller from leaving the cache.
fn blob_path(cache_dir: &Path, subdir: &str, name: &str) -> Option<PathBuf> {
    let plain = |part: &str| {
        !part.is_empty() && part != "." && part != ".." && !part.contains(['/', '\\', '\0'])
    };
    (plain(subdir) && plain(name)).then(|| cache_dir.join(subdir).join(name))
}

/// Reads a cached blob `<cache_dir>/<subdir>/<name>`, verifying `expected_sha256` when given.
/// `None` when there is none, when `subdir` or `name` is not one plain path component, or
/// when the file or either directory fails the config file's checks: the caller then fetches
/// it again.
pub fn read_cached_blob(
    cache_dir: &Path,
    subdir: &str,
    name: &str,
    expected_sha256: Option<&str>,
) -> Option<Vec<u8>> {
    let path = blob_path(cache_dir, subdir, name)?;
    check_cache_dir(cache_dir, "HIPPIUS_CONFIG").ok()?;
    let file = PrivateFile::existing(&path, blobs()).ok()??;
    // No cached blob is larger than an OVMF image.
    let mut read = file.read_at_most(super::digest::MAX_OVMF_BYTES).ok()??;
    let bytes = std::mem::take(&mut *read);
    if let Some(want) = expected_sha256
        && !hex(&Sha256::digest(&bytes)).eq_ignore_ascii_case(want)
    {
        return None;
    }
    Some(bytes)
}

/// Best-effort write of `<cache_dir>/<subdir>/<name>` with mode `0600`, through a new
/// temporary file and a rename, in directories held to the config directory's checks. A blob
/// that cannot be written, or whose `subdir` or `name` is not one plain path component, is
/// fetched again by the next run.
pub fn write_cached_blob(cache_dir: &Path, subdir: &str, name: &str, bytes: &[u8]) {
    let Some(path) = blob_path(cache_dir, subdir, name) else {
        return;
    };
    let write = || -> crate::Result<()> {
        check_cache_dir(cache_dir, "HIPPIUS_CONFIG")?;
        let file = PrivateFile::ensure(&path, blobs())?;
        let _lock = file.lock()?;
        file.write(bytes)
    };
    drop(write());
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::TcpListener;

    use super::*;

    // A socket error that ureq passes through keeps its timeout: only the kind of the inner
    // `io::Error` tells a deadline from a broken connection.
    #[test]
    fn a_ureq_io_error_keeps_its_timeout() {
        let io = |kind| ureq::Error::Io(std::io::Error::from(kind));
        let timed_out = io(std::io::ErrorKind::TimedOut);
        assert_eq!(ureq_kind(&timed_out), FetchErrorKind::Timeout);
        let reset = io(std::io::ErrorKind::ConnectionReset);
        assert_eq!(ureq_kind(&reset), FetchErrorKind::Connect);
    }

    #[test]
    fn pinned_release_key_v1_parses_and_nonce_and_clock_work() {
        let key = super::super::manifest::ReleaseKey::from_hex(PINNED_RELEASE_KEY_V1_HEX).unwrap();
        assert_eq!(key.id().len(), 64);
        let n1 = draw_nonce().unwrap();
        let n2 = draw_nonce().unwrap();
        assert_ne!(n1, [0_u8; 32]);
        assert_ne!(n1, n2);
        let mut calls = 0_u8;
        let retried = draw_nonce_with(&mut |buf| {
            calls += 1;
            if calls == 2 {
                buf[0] = 7;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(retried[0], 7);
        assert!(draw_nonce_with(&mut |_| Ok(())).is_err());
        let custom_err = getrandom::Error::from(
            std::num::NonZeroU32::new(getrandom::Error::CUSTOM_START).unwrap(),
        );
        assert!(draw_nonce_with(&mut |_| Err(custom_err)).is_err());
        assert!(unix_now_secs().unwrap() > 1_700_000_000);
        assert!(unix_secs_at(UNIX_EPOCH - Duration::from_secs(1)).is_err());
        let root = "ab".repeat(32);
        let cmdline = format!("console=ttyS0 dm-verity.root={root}");
        assert_eq!(verity_root_from_cmdline(&cmdline), Some(root.as_str()));
    }

    #[test]
    fn pin_file_cache_and_public_fetch_enforced() {
        let a = "aa".repeat(32);
        let b = "BB".repeat(32);
        let pins = parse_pin_file(&format!("# comment\n\n  {a} # inline\n{b}\n{a}\n")).unwrap();
        assert_eq!(pins, vec![a, "bb".repeat(32)]);
        assert!(parse_pin_file("# only comments\n\n").is_err());
        assert!(parse_pin_file("not-hex").is_err());
        assert!(fetch_public_url("file:///etc/passwd", 64, Duration::from_secs(1)).is_err());

        let dir = std::env::temp_dir().join(format!("hippius-fetch-cache-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let payload = b"blob-bytes";
        let sha = hex(&Sha256::digest(payload));
        write_cached_blob(&dir, "ovmf", "x.fd", payload);
        assert_eq!(
            read_cached_blob(&dir, "ovmf", "x.fd", Some(&sha)).as_deref(),
            Some(&payload[..])
        );
        assert!(read_cached_blob(&dir, "ovmf", "missing.fd", None).is_none());
        assert!(read_cached_blob(&dir, "ovmf", "x.fd", Some(&"00".repeat(32))).is_none());
        std::fs::create_dir_all(dir.join("ovmf/sub")).unwrap();
        write_cached_blob(&dir, "ovmf", "sub", payload);
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, b"file").unwrap();
        write_cached_blob(&blocker, "ovmf", "x.fd", payload);
        drop(std::fs::remove_dir_all(&dir));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for resp in [
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n",
            ] {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 512];
                assert!(s.read(&mut buf).unwrap() > 0);
                s.write_all(resp.as_bytes()).unwrap();
            }
        });
        let url = format!("http://{addr}/item");
        assert_eq!(
            fetch_public_url(&url, 16, Duration::from_secs(2)).unwrap(),
            b"hello"
        );
        let not_found = fetch_public_url(&url, 16, Duration::from_secs(2)).unwrap_err();
        assert_eq!(not_found.status(), Some(404));
        assert!(fetch_public_url(&url, 5, Duration::from_secs(2)).is_err());
        assert!(fetch_public_url(&url, 16, Duration::from_secs(2)).is_err());
        handle.join().unwrap();
        // Listener is dropped now: connection refused exercises `.call().map_err(...)`.
        let refused = fetch_public_url(&url, 16, Duration::from_millis(200)).unwrap_err();
        assert_eq!(refused.kind(), FetchErrorKind::Connect, "{refused}");

        // A host that accepts and never answers runs out the timeout; one that answers with
        // something other than HTTP is a host that cannot be read.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/item", silent.local_addr().unwrap());
        let timed_out = fetch_public_url(&url, 16, Duration::from_millis(200)).unwrap_err();
        assert_eq!(timed_out.kind(), FetchErrorKind::Timeout, "{timed_out}");
        drop(silent);
        let garbage = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/item", garbage.local_addr().unwrap());
        let answered = std::thread::spawn(move || {
            let (mut s, _) = garbage.accept().unwrap();
            let mut buf = [0_u8; 512];
            assert!(s.read(&mut buf).unwrap() > 0);
            s.write_all(b"NOT-HTTP 9\r\n\r\n").unwrap();
        });
        let unread = fetch_public_url(&url, 16, Duration::from_secs(2)).unwrap_err();
        assert_eq!(unread.kind(), FetchErrorKind::Connect, "{unread}");
        answered.join().unwrap();
    }

    /// An empty directory of the current user, mode 0700.
    fn private_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hippius-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir(&dir).unwrap();
        set_mode(&dir, 0o700);
        dir
    }

    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn the_cache_directory_is_held_to_the_config_directory_checks() {
        let top = private_dir("cache-dir-check");
        let dir = top.join("cache");
        check_cache_dir(&dir, "--cache-dir").unwrap();
        assert!(!dir.exists(), "the check creates nothing");
        std::fs::create_dir(&dir).unwrap();
        for mode in [0o500, 0o700, 0o755] {
            set_mode(&dir, mode);
            check_cache_dir(&dir, "--cache-dir").unwrap();
        }
        for mode in [0o775, 0o777] {
            set_mode(&dir, mode);
            let refused = check_cache_dir(&dir, "--cache-dir").unwrap_err();
            assert_eq!(refused.code(), crate::Code::Usage);
            assert!(refused.hint().unwrap().contains("chmod 700"), "{refused:?}");
        }
        set_mode(&dir, 0o700);
        let link = top.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        for (named_by, hint) in [
            (
                "--cache-dir",
                "pass `--cache-dir` the directory the symlink points to",
            ),
            (
                "HIPPIUS_CONFIG",
                "remove the symlink; `hippius` creates the directory",
            ),
        ] {
            let refused = check_cache_dir(&link, named_by).unwrap_err();
            assert_eq!(refused.code(), crate::Code::Usage);
            assert_eq!(refused.hint(), Some(hint));
        }
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn a_cached_blob_replaces_its_name_and_is_kept_only_in_private_directories() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = private_dir("cache-blobs");
        let other = dir.join("other");
        std::fs::write(&other, b"unchanged").unwrap();
        set_mode(&other, 0o600);
        std::fs::create_dir(dir.join("ovmf")).unwrap();
        set_mode(&dir.join("ovmf"), 0o700);
        let blob = dir.join("ovmf/x.fd");
        std::os::unix::fs::symlink(&other, &blob).unwrap();
        assert_eq!(read_cached_blob(&dir, "ovmf", "x.fd", None), None);
        write_cached_blob(&dir, "ovmf", "x.fd", b"blob");
        assert_eq!(std::fs::read(&other).unwrap(), b"unchanged");

        std::fs::remove_file(&blob).unwrap();
        write_cached_blob(&dir, "ovmf", "x.fd", b"first");
        write_cached_blob(&dir, "ovmf", "x.fd", b"blob");
        let read = || read_cached_blob(&dir, "ovmf", "x.fd", None);
        assert_eq!(read().as_deref(), Some(&b"blob"[..]));
        let mode = std::fs::metadata(&blob).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        for shared in [dir.clone(), dir.join("ovmf")] {
            set_mode(&shared, 0o777);
            assert_eq!(read(), None);
            write_cached_blob(&dir, "ovmf", "y.fd", b"blob");
            assert!(!dir.join("ovmf/y.fd").exists());
            set_mode(&shared, 0o700);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // A name that is not one path component is neither read nor written, so no caller can
    // reach a file outside the cache's subdirectory.
    #[test]
    fn a_cached_blob_name_never_leaves_its_subdirectory() {
        let dir = private_dir("cache-escape");
        std::fs::create_dir(dir.join("ovmf")).unwrap();
        set_mode(&dir.join("ovmf"), 0o700);
        let outside = dir.join("outside");
        std::fs::write(&outside, b"kept").unwrap();
        set_mode(&outside, 0o600);
        for (subdir, name) in [
            ("ovmf", "../outside"),
            ("ovmf", ".."),
            ("ovmf", "."),
            ("ovmf", ""),
            ("ovmf/..", "outside"),
            ("..", "outside"),
            ("ovmf", "a\\b"),
        ] {
            assert_eq!(
                read_cached_blob(&dir, subdir, name, None),
                None,
                "{subdir} {name}"
            );
        }
        write_cached_blob(&dir, "ovmf", "../escaped", b"blob");
        write_cached_blob(&dir, "ovmf/..", "escaped", b"blob");
        assert!(!dir.join("escaped").exists());
        write_cached_blob(&dir, "ovmf", "plain", b"blob");
        let plain = read_cached_blob(&dir, "ovmf", "plain", None);
        assert_eq!(plain.as_deref(), Some(&b"blob"[..]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_floor_kept_by_index_location_only_raises_the_per_key_floor() {
        let dir = private_dir("merge-floor");
        let merge = || merge_location_head_floor(&dir, "--cache-dir", "k1", "idx");
        assert_eq!(merge().unwrap(), (0, 0));
        let old = floor_path(&dir, "idx");
        let keep = |floor: &str| {
            std::fs::write(&old, floor).unwrap();
            set_mode(&old, 0o600);
        };
        keep(r#"{"seq":5,"head_version":1}"#);
        assert_eq!(merge().unwrap(), (5, 1));
        check_and_advance_head_floor(&dir, "--cache-dir", "k1", 9, 2).unwrap();
        assert_eq!(merge().unwrap(), (9, 2));
        assert!(matches!(
            check_and_advance_head_floor(&dir, "--cache-dir", "k1", 8, 2),
            Err(HeadFloorError::Rollback(_))
        ));
        // Another key signs its own sequence.
        check_and_advance_head_floor(&dir, "--cache-dir", "k2", 1, 2).unwrap();

        keep("garbage");
        assert!(matches!(
            merge(),
            Err(HeadFloorError::Local(e)) if e.code() == crate::Code::Usage
                && e.message().contains(&*old.to_string_lossy())
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_and_advance_head_floor_enforces_monotonicity_and_rejects_corruption() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        assert!(parse_head_floor_bytes(b"{").is_err());
        assert!(parse_head_floor_bytes(br#"{"head_version":1}"#).is_err());
        assert!(parse_head_floor_bytes(br#"{"seq":1}"#).is_err());
        assert!(parse_head_floor_bytes(br#"{"seq":1,"head_version":999}"#).is_err());
        assert_eq!(
            parse_head_floor_bytes(br#"{"seq":7,"head_version":2}"#).unwrap(),
            (7, 2)
        );
        let usage = |r: Result<(), HeadFloorError>, has: &str| {
            matches!(r, Err(HeadFloorError::Local(e))
                if e.code() == crate::Code::Usage
                    && format!("{} {}", e.message(), e.hint().unwrap_or_default()).contains(has))
        };
        let rollback = |r: Result<(), HeadFloorError>, has: &str| matches!(r, Err(HeadFloorError::Rollback(why)) if why.contains(has));

        let dir = std::env::temp_dir().join(format!("hippius-head-floor-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let check = |seq, ver| check_and_advance_head_floor(&dir, "--cache-dir", "k1", seq, ver);
        check(4, 2).unwrap();
        let key_k1 = hex(&Sha256::digest(b"release-key:k1"));
        let floor = dir.join("heads").join(format!("{key_k1}.json"));
        let inode = std::fs::metadata(&floor).unwrap().ino();
        // issue 146: the same head again leaves the file alone; a higher one replaces it.
        check(4, 2).unwrap();
        assert_eq!(std::fs::metadata(&floor).unwrap().ino(), inode);
        check(6, 2).unwrap();
        assert_ne!(std::fs::metadata(&floor).unwrap().ino(), inode);
        assert!(rollback(check(5, 2), "rolled-back"));
        assert!(rollback(check(6, 1), "downgrade"));

        // issue 146: a corrupt floor or a floor open to others is the caller's file to fix.
        std::fs::write(&floor, b"garbage").unwrap();
        assert!(usage(check(7, 2), &floor.to_string_lossy()));
        std::fs::write(&floor, br#"{"seq":6,"head_version":2}"#).unwrap();
        std::fs::set_permissions(&floor, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(usage(check(7, 2), "chmod 600"));

        let blocker = dir.join("file-not-dir");
        std::fs::write(&blocker, b"x").unwrap();
        let not_dir = check_and_advance_head_floor(&blocker, "HIPPIUS_CONFIG", "k1", 1, 1);
        assert!(usage(not_dir, "not a directory"));
        drop(std::fs::remove_dir_all(&dir));
    }
}
