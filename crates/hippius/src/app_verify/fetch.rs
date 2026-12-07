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

const HEAD_FLOOR_GUARDED: crate::private_file::Guarded = crate::private_file::Guarded {
    what: "the App Engine release head floor",
    holds: "sequence numbers",
    included: None,
    named_by: crate::private_file::NamedBy::Variable("HIPPIUS_CONFIG"),
};

fn parse_head_floor_bytes(raw: &[u8]) -> Result<(u64, u8), String> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("corrupt head floor state: {e}"))?;
    let s = val
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "corrupt head floor state: missing `seq`".to_owned())?;
    let v = val
        .get("head_version")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(|| "corrupt head floor state: missing `head_version`".to_owned())?;
    Ok((s, v))
}

fn check_and_advance_head_floor_inner(
    path: &Path,
    seq: u64,
    head_version: u8,
) -> crate::Result<std::result::Result<(), String>> {
    let file = crate::private_file::PrivateFile::ensure(path, HEAD_FLOOR_GUARDED)?;
    let _lock = file.lock()?;
    let (prev_seq, prev_ver) = match file.read()? {
        Some(raw) => match parse_head_floor_bytes(&raw) {
            Ok(pair) => pair,
            Err(msg) => return Ok(Err(msg)),
        },
        None => (0, 0),
    };
    if head_version < prev_ver {
        return Ok(Err(format!(
            "index head version {head_version} is below version {prev_ver} already seen: a downgrade"
        )));
    }
    if seq < prev_seq {
        return Ok(Err(format!(
            "index head seq {seq} is below {prev_seq} already seen: a rolled-back index"
        )));
    }
    let json = format!("{{\"seq\":{seq},\"head_version\":{head_version}}}\n");
    file.write(json.as_bytes())?;
    Ok(Ok(()))
}

/// Verifies that `(seq, head_version)` does not regress below the persisted floor for release
/// key `key_id` in `cache_dir`, then atomically persists and directory-syncs the updated
/// monotonic floor (`0600`) under an exclusive per-key file lock.
///
/// # Errors
///
/// Returns an error if any path component is a symlink or unsafe directory, the per-key lock
/// cannot be acquired, an existing floor file is malformed, `head_version` or `seq` regresses
/// below the recorded floor, or the updated floor file cannot be persisted atomically.
pub fn check_and_advance_head_floor(
    cache_dir: &Path,
    key_id: &str,
    seq: u64,
    head_version: u8,
) -> Result<(), String> {
    let scope = format!("release-key:{key_id}");
    let key = hex(&Sha256::digest(scope.as_bytes()));
    let path = cache_dir.join("heads").join(format!("{key}.json"));
    match check_and_advance_head_floor_inner(&path, seq, head_version) {
        Ok(res) => res,
        Err(e) => Err(e.to_string()),
    }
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

    #[test]
    fn check_and_advance_head_floor_enforces_monotonicity_and_rejects_corruption() {
        assert!(parse_head_floor_bytes(b"{").is_err());
        assert!(parse_head_floor_bytes(br#"{"head_version":1}"#).is_err());
        assert!(parse_head_floor_bytes(br#"{"seq":1}"#).is_err());
        assert!(parse_head_floor_bytes(br#"{"seq":1,"head_version":999}"#).is_err());
        assert_eq!(
            parse_head_floor_bytes(br#"{"seq":7,"head_version":2}"#).unwrap(),
            (7, 2)
        );

        let dir = std::env::temp_dir().join(format!("hipc-head-floor-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        check_and_advance_head_floor(&dir, "k1", 4, 2).unwrap();
        check_and_advance_head_floor(&dir, "k1", 4, 2).unwrap();
        check_and_advance_head_floor(&dir, "k1", 6, 2).unwrap();
        assert!(check_and_advance_head_floor(&dir, "k1", 5, 2).is_err());
        assert!(check_and_advance_head_floor(&dir, "k1", 6, 1).is_err());

        let scope_k1 = "release-key:k1";
        let key_k1 = hex(&Sha256::digest(scope_k1.as_bytes()));
        std::fs::write(dir.join("heads").join(format!("{key_k1}.json")), b"{").unwrap();
        assert!(check_and_advance_head_floor(&dir, "k1", 7, 2).is_err());

        let blocker = dir.join("file-not-dir");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(check_and_advance_head_floor(&blocker, "k1", 1, 1).is_err());
        drop(std::fs::remove_dir_all(&dir));
    }
}
