//! Public URL fetching, CSPRNG challenge nonces, pin-file parsing, and local artefact/head
//! caching for App Engine verification.

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest as _, Sha256};

use crate::encode::hex;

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
/// Returns an error if `url` is not `http(s)://`, connection fails, status is not `200`, or the
/// body exceeds `limit` bytes.
pub fn fetch_public_url(url: &str, limit: usize, timeout: Duration) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(format!("expected an http:// or https:// URL, got {url}"));
    }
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
        .map_err(|e| format!("GET {url}: {e}"))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("GET {url}: HTTP {status}"));
    }
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("GET {url}: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("GET {url}: response exceeds {limit} bytes"));
    }
    Ok(bytes)
}

fn ensure_heads_dir(cache_dir: &Path) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    let heads_dir = cache_dir.join("heads");
    for dir in [cache_dir, heads_dir.as_path()] {
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "head floor cache path `{}` is not a plain directory",
                    dir.display()
                ));
            }
        } else {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir).map_err(|e| {
                format!(
                    "cannot create head floor cache directory `{}`: {e}",
                    dir.display()
                )
            })?;
        }
        drop(std::fs::set_permissions(
            dir,
            std::fs::Permissions::from_mode(0o700),
        ));
    }
    Ok(heads_dir)
}

fn read_head_floor_file(path: &Path) -> Result<(u64, u8), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "head floor state `{}` is not a regular file",
                    path.display()
                ));
            }
            let raw = std::fs::read(path)
                .map_err(|e| format!("cannot read head floor state `{}`: {e}", path.display()))?;
            let val: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|e| format!("corrupt head floor state `{}`: {e}", path.display()))?;
            let s = val
                .get("seq")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    format!(
                        "corrupt head floor state `{}`: missing `seq`",
                        path.display()
                    )
                })?;
            let v = val
                .get("head_version")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| {
                    format!(
                        "corrupt head floor state `{}`: missing `head_version`",
                        path.display()
                    )
                })?;
            Ok((s, v))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((0, 0)),
        Err(e) => Err(format!(
            "cannot inspect head floor state `{}`: {e}",
            path.display()
        )),
    }
}

fn lock_head_floor_key(
    heads_dir: &Path,
    key: &str,
) -> Result<(rustix::fd::OwnedFd, rustix::fd::OwnedFd), String> {
    use rustix::fs::{CWD, FlockOperation, Mode, OFlags, flock, openat};

    let dir_fd = openat(
        CWD,
        heads_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        format!(
            "cannot open head floor directory `{}`: {e}",
            heads_dir.display()
        )
    })?;
    let lock_name = format!(".{key}.lock");
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let lock_fd = match openat(
        &dir_fd,
        &lock_name,
        flags | OFlags::CREATE | OFlags::EXCL,
        Mode::from_raw_mode(0o600),
    ) {
        Err(rustix::io::Errno::EXIST) => openat(&dir_fd, &lock_name, flags, Mode::empty()),
        other => other,
    }
    .map_err(|e| {
        format!(
            "cannot open head floor lock `{}/{lock_name}`: {e}",
            heads_dir.display()
        )
    })?;
    flock(&lock_fd, FlockOperation::LockExclusive).map_err(|e| {
        format!(
            "cannot lock head floor state `{}/{lock_name}`: {e}",
            heads_dir.display()
        )
    })?;
    Ok((dir_fd, lock_fd))
}

/// Verifies that `(seq, head_version)` does not regress below the persisted floor for release
/// key `key_id` in `cache_dir`, then atomically persists and syncs the updated monotonic floor
/// (`0600`) under an exclusive per-key file lock.
///
/// # Errors
///
/// Returns an error if any path component is a symlink, the per-key lock cannot be acquired, an
/// existing floor file cannot be read or parsed, `head_version` or `seq` regresses below the
/// recorded floor, or the updated floor file and directory cannot be synced atomically.
pub fn check_and_advance_head_floor(
    cache_dir: &Path,
    key_id: &str,
    seq: u64,
    head_version: u8,
) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let heads_dir = ensure_heads_dir(cache_dir)?;
    let scope = format!("release-key:{key_id}");
    let key = hex(&Sha256::digest(scope.as_bytes()));
    let (dir_fd, _lock_fd) = lock_head_floor_key(&heads_dir, &key)?;
    let path = heads_dir.join(format!("{key}.json"));
    let (prev_seq, prev_ver) = read_head_floor_file(&path)?;

    if head_version < prev_ver {
        return Err(format!(
            "index head version {head_version} is below version {prev_ver} already seen: a downgrade"
        ));
    }
    if seq < prev_seq {
        return Err(format!(
            "index head seq {seq} is below {prev_seq} already seen: a rolled-back index"
        ));
    }
    if seq == prev_seq && head_version == prev_ver && path.exists() {
        rustix::fs::fsync(&dir_fd).map_err(|e| {
            format!(
                "cannot sync head floor directory `{}`: {e}",
                heads_dir.display()
            )
        })?;
        return Ok(());
    }

    let json = format!("{{\"seq\":{seq},\"head_version\":{head_version}}}\n");
    let nonce = draw_nonce().unwrap_or([0_u8; 32]);
    let suffix = hex(&nonce[..8]);
    let tmp_path = heads_dir.join(format!("{key}.json.tmp.{}.{suffix}", std::process::id()));
    let mut tmp = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| {
            format!(
                "cannot write head floor state `{}`: {e}",
                tmp_path.display()
            )
        })?;
    if let Err(e) = tmp.write_all(json.as_bytes()).and_then(|()| tmp.sync_all()) {
        drop(tmp);
        drop(std::fs::remove_file(&tmp_path));
        return Err(format!(
            "cannot flush head floor state `{}`: {e}",
            tmp_path.display()
        ));
    }
    drop(tmp);
    if let Err(e) = std::fs::rename(&tmp_path, &path) {
        drop(std::fs::remove_file(&tmp_path));
        return Err(format!(
            "cannot persist head floor state `{}`: {e}",
            path.display()
        ));
    }
    rustix::fs::fsync(&dir_fd).map_err(|e| {
        format!(
            "cannot sync head floor directory `{}`: {e}",
            heads_dir.display()
        )
    })?;
    Ok(())
}

/// Reads the persisted `(min_seq, min_head_version)` anti-rollback floor for `scope` in `cache_dir`.
pub fn load_cached_head_state(cache_dir: &Path, scope: &str) -> (u64, u8) {
    let key = hex(&Sha256::digest(scope.as_bytes()));
    let path = cache_dir.join("heads").join(format!("{key}.json"));
    std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| {
            let seq = v.get("seq")?.as_u64()?;
            let ver = u8::try_from(v.get("head_version")?.as_u64()?).ok()?;
            Some((seq, ver))
        })
        .unwrap_or((0, 0))
}

/// Updates the persisted `(min_seq, min_head_version)` floor for `scope` in `cache_dir`.
pub fn store_cached_head_state(cache_dir: &Path, scope: &str, seq: u64, head_version: u8) {
    let (prev_seq, prev_ver) = load_cached_head_state(cache_dir, scope);
    let json = format!(
        "{{\"seq\":{},\"head_version\":{}}}",
        seq.max(prev_seq),
        head_version.max(prev_ver)
    );
    let key = hex(&Sha256::digest(scope.as_bytes()));
    write_cached_blob(cache_dir, "heads", &format!("{key}.json"), json.as_bytes());
}

/// Reads a cached blob `<cache_dir>/<subdir>/<name>`, verifying `expected_sha256` when given.
pub fn read_cached_blob(
    cache_dir: &Path,
    subdir: &str,
    name: &str,
    expected_sha256: Option<&str>,
) -> Option<Vec<u8>> {
    let bytes = std::fs::read(cache_dir.join(subdir).join(name)).ok()?;
    if let Some(want) = expected_sha256
        && !hex(&Sha256::digest(&bytes)).eq_ignore_ascii_case(want)
    {
        return None;
    }
    Some(bytes)
}

/// Best-effort write of `<cache_dir>/<subdir>/<name>` with private permissions on Unix.
pub fn write_cached_blob(cache_dir: &Path, subdir: &str, name: &str, bytes: &[u8]) {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let dir = cache_dir.join(subdir);
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true).mode(0o700);
    if b.create(&dir).is_err() {
        return;
    }
    let path = dir.join(name);
    if std::fs::write(&path, bytes).is_ok() {
        drop(std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(0o600),
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::TcpListener;

    use super::*;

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

        let dir = std::env::temp_dir().join(format!("hipc-fetch-cache-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        assert_eq!(load_cached_head_state(&dir, "s"), (0, 0));
        store_cached_head_state(&dir, "s", 5, 2);
        store_cached_head_state(&dir, "s", 3, 1);
        assert_eq!(load_cached_head_state(&dir, "s"), (5, 2));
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
        assert!(fetch_public_url(&url, 16, Duration::from_secs(2)).is_err());
        assert!(fetch_public_url(&url, 5, Duration::from_secs(2)).is_err());
        assert!(fetch_public_url(&url, 16, Duration::from_secs(2)).is_err());
        handle.join().unwrap();
        // Listener is dropped now: connection refused exercises `.call().map_err(...)`.
        assert!(fetch_public_url(&url, 16, Duration::from_millis(200)).is_err());
    }
}
