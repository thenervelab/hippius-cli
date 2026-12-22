//! Offline encrypted VM backup export downloader, SHA-256 verifier, and 100% safe-Rust `qcow2` v3
//! (`64 KiB` cluster, backing-less uncompressed L1 -> L2 -> data/zero) incremental overlay applier
//! onto `.full.raw` LUKS2 images (`#![forbid(unsafe_code)]`).
//!
//! Matches `miner-agent/src/backup/qcow2.rs` in `hippius-compute` byte-for-byte so customer-held
//! M2 LUKS2 images can be reconstructed offline without invoking untrusted C `qemu-img` parsers on
//! miner-produced qcow2 metadata.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::app_verify::amd::ct_eq;
use crate::app_verify::owner::decode_hex32_lower;
use crate::encode::hex;
use crate::error::{Error, Failure, Result};
use crate::url::without_query_values;

/// Expected backup export envelope format identifier (`"hippius-vm-backup/1"`).
pub const BACKUP_EXPORT_FORMAT_V1: &str = "hippius-vm-backup/1";

/// Upper bound on a single exported disk artifact (`512 GiB`).
pub const MAX_EXPORT_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024 * 1024;

const QCOW2_MAGIC: [u8; 4] = [b'Q', b'F', b'I', 0xfb];
const CLUSTER_BITS: u32 = 16;
const CLUSTER_SIZE: u64 = 1 << CLUSTER_BITS; // 65_536 (64 KiB)
const L2_ENTRIES: u64 = CLUSTER_SIZE / 8; // 8_192
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1;
const COPIED: u64 = 1 << 63;

/// One artifact entry returned by `POST /api/compute/vms/<vm_id>/backups/<run_id>/export/`.
///
/// `Debug` redacts query parameters on `url` and `Drop` clears `url` in memory so presigned URL
/// credentials are never printed or retained.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct ExportArtifactSpec {
    /// Monotonic 1-based sequence number (`full.raw` first, then `inc.qcow2` overlays in order).
    pub seq: u32,
    /// Artifact kind (`"full.raw"`, `"inc.qcow2"`, or `"manifest.json"`).
    pub kind: String,
    /// Optional server-suggested filename.
    #[serde(default)]
    pub filename: Option<String>,
    /// Exact byte size of the artifact.
    pub bytes: u64,
    /// 64 lowercase hex SHA-256 digest of the artifact bytes.
    pub sha256_hex: String,
    /// Presigned download URL (never echoed to stdout).
    pub url: String,
    /// Optional ISO-8601 URL expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<String>,
}

impl std::fmt::Debug for ExportArtifactSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportArtifactSpec")
            .field("seq", &self.seq)
            .field("kind", &self.kind)
            .field("filename", &self.filename)
            .field("bytes", &self.bytes)
            .field("sha256_hex", &self.sha256_hex)
            .field("url", &without_query_values(&self.url))
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for ExportArtifactSpec {
    fn drop(&mut self) {
        self.url.zeroize();
    }
}

/// Public, secret-free summary of one downloaded and verified backup artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifiedExportArtifact {
    /// Sequence number from the export manifest.
    pub seq: u32,
    /// Artifact kind (`full.raw`, `inc.qcow2`, `manifest.json`).
    pub kind: String,
    /// Exact verified byte size.
    pub bytes: u64,
    /// Verified 64 lowercase hex SHA-256 digest.
    pub sha256_hex: String,
    /// Local mode-`0600` file path written inside `--out-dir`.
    pub local_path: String,
    /// Always `true` once SHA-256 and byte length match.
    pub verified: bool,
}

fn io_internal<T>(res: std::io::Result<T>, what: &str) -> Result<T> {
    match res {
        Ok(val) => Ok(val),
        Err(e) => Err(Error::internal(format!("{what}: `{e}`"))),
    }
}

fn check_export_dir_owner(meta_uid: u32, euid: u32, is_root: bool, out_dir: &Path) -> Result<()> {
    if !is_root && meta_uid != euid {
        return Err(Error::usage(
            format!(
                "export directory `{}` belongs to another user",
                out_dir.display()
            ),
            "pass `--out-dir <DIR>` a directory owned by the current user with mode `0700`",
        ));
    }
    Ok(())
}

/// Ensures `out_dir` exists as a mode-`0700` private directory owned by the current user, not a
/// symlink, and not writable by group or others.
///
/// # Errors
///
/// Returns a `usage` error if `out_dir` is a symlink, not a directory, owned by another user, or
/// open to group/others.
pub fn ensure_private_export_dir(out_dir: &Path) -> Result<()> {
    if fs::symlink_metadata(out_dir).is_err() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(out_dir).map_err(|e| {
            Error::usage(
                format!(
                    "cannot create export directory `{}`: `{e}`",
                    out_dir.display()
                ),
                "pass `--out-dir <DIR>` a writable path inside a private directory",
            )
        })?;
    }
    let meta = io_internal(fs::symlink_metadata(out_dir), "cannot stat export dir")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Error::usage(
            format!(
                "export path `{}` must be a real directory, not a file or symbolic link",
                out_dir.display()
            ),
            "pass `--out-dir <DIR>` a private directory",
        ));
    }
    let euid = rustix::process::geteuid();
    check_export_dir_owner(meta.uid(), euid.as_raw(), euid.is_root(), out_dir)?;
    if (meta.mode() & 0o022) != 0 {
        return Err(Error::usage(
            format!(
                "export directory `{}` is writable by group or others",
                out_dir.display()
            ),
            format!(
                "run `chmod 0700 {}` or choose a private `--out-dir`",
                out_dir.display()
            ),
        ));
    }
    Ok(())
}

/// Derives a safe plain filename inside `out_dir` for `spec`, refusing any path traversal.
///
/// # Errors
///
/// Returns a `validation` error if `spec.kind` is unknown or `spec.sha256_hex` is malformed.
pub fn safe_artifact_filename(spec: &ExportArtifactSpec) -> Result<String> {
    if decode_hex32_lower(&spec.sha256_hex).is_none() {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "backup export artifact #{}: `sha256_hex` is not 64 lowercase hex",
                spec.seq
            ),
        ));
    }
    if spec.bytes > MAX_EXPORT_ARTIFACT_BYTES {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "backup export artifact #{}: size `{}` exceeds safety limit",
                spec.seq, spec.bytes
            ),
        ));
    }
    let suffix = match spec.kind.as_str() {
        "full.raw" => "full.raw",
        "inc.qcow2" => "inc.qcow2",
        "manifest.json" => "manifest.json",
        other => {
            return Err(Error::new(
                Failure::Validation,
                format!("unsupported backup export artifact kind `{other}`"),
            ));
        }
    };
    if let Some(raw) = spec.filename.as_deref().filter(|s| !s.is_empty())
        && raw.len() <= 128
        && !raw.starts_with('.')
        && !raw.contains("..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Ok(format!("{:04}-{raw}", spec.seq));
    }
    Ok(format!("{:04}-{suffix}", spec.seq))
}

fn is_loopback_host(bare_host: &str) -> bool {
    bare_host == "127.0.0.1" || bare_host == "::1" || bare_host.eq_ignore_ascii_case("localhost")
}

fn valid_opt_port(port_suffix: &str) -> bool {
    if port_suffix.is_empty() {
        return true;
    }
    let Some(digits) = port_suffix.strip_prefix(':') else {
        return false;
    };
    matches!(digits.parse::<u16>(), Ok(p) if p > 0)
}

fn parse_http_origin_host(url: &str) -> Option<(bool, &str)> {
    if url.is_empty()
        || url
            .bytes()
            .any(|b| b <= b' ' || b >= 0x7f || b == b'#' || b == b'\\')
    {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return None;
    };
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6_host, port_rest) = after_open.split_once(']')?;
        if ipv6_host.parse::<std::net::IpAddr>().is_err() || !valid_opt_port(port_rest) {
            return None;
        }
        return Some((is_https, ipv6_host));
    }
    let (host, port_ok) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, matches!(p.parse::<u16>(), Ok(port) if port > 0)),
        None => (authority, true),
    };
    if !port_ok
        || host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some((is_https, host))
}

fn is_allowed_artifact_url(url: &str, api_origin_url: &str) -> bool {
    let Some((url_is_https, url_host)) = parse_http_origin_host(url) else {
        return false;
    };
    let api_parsed = parse_http_origin_host(api_origin_url);
    if url_is_https {
        if is_loopback_host(url_host) {
            return matches!(api_parsed, Some((_, api_host)) if is_loopback_host(api_host));
        }
        return true;
    }
    is_loopback_host(url_host)
        && matches!(api_parsed, Some((false, api_host)) if is_loopback_host(api_host))
}

/// Streams `spec.url` into `out_dir/<safe_filename>` (`0600`) without buffering the artifact in
/// RAM, enforcing `https://` (allowing loopback `http://` only when `api_origin_url` is itself a
/// loopback `http://` origin) and verifying exact byte count and constant-time `SHA-256` before
/// atomic placement.
///
/// # Errors
///
/// Returns an error if the URL is insecure, download fails, size/SHA-256 mismatches, or the target
/// file already exists.
pub fn download_and_verify_artifact(
    spec: &ExportArtifactSpec,
    out_dir: &Path,
    api_origin_url: &str,
    timeout: Duration,
) -> Result<(PathBuf, VerifiedExportArtifact)> {
    ensure_private_export_dir(out_dir)?;
    let fname = safe_artifact_filename(spec)?;
    let final_path = out_dir.join(&fname);
    if fs::symlink_metadata(&final_path).is_ok() {
        return Err(Error::usage(
            format!(
                "artifact file `{}` already exists in `{}`",
                fname,
                out_dir.display()
            ),
            "pass an empty `--out-dir` so no existing backup file is overwritten",
        ));
    }
    let redacted = without_query_values(&spec.url);
    if !is_allowed_artifact_url(&spec.url, api_origin_url) {
        return Err(Error::new(
            Failure::Validation,
            format!("refusing untrusted or non-HTTPS backup export URL `{redacted}`"),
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
    let mut response = agent.get(&spec.url).call().map_err(|e| {
        Error::new(
            Failure::Unavailable,
            format!("cannot download backup artifact `{fname}` from `{redacted}`: `{e}`"),
        )
    })?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(Error::new(
            Failure::Unavailable,
            format!(
                "backup artifact `{fname}` download from `{redacted}` answered HTTP `{status}`"
            ),
        ));
    }

    let tmp_path = out_dir.join(format!(".tmp-{}-{fname}", std::process::id()));
    drop(fs::remove_file(&tmp_path));
    if let Err(err) = stream_verified_body(&mut response, spec, &fname, &tmp_path) {
        drop(fs::remove_file(&tmp_path));
        return Err(err);
    }
    io_internal(fs::rename(&tmp_path, &final_path), "rename failed")?;
    let summary = VerifiedExportArtifact {
        seq: spec.seq,
        kind: spec.kind.clone(),
        bytes: spec.bytes,
        sha256_hex: spec.sha256_hex.clone(),
        local_path: final_path.display().to_string(),
        verified: true,
    };
    Ok((final_path, summary))
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn stream_verified_body(
    response: &mut ureq::http::Response<ureq::Body>,
    spec: &ExportArtifactSpec,
    fname: &str,
    tmp_path: &Path,
) -> Result<()> {
    let mut tmp_file = io_internal(create_private_file(tmp_path), "cannot create temp file")?;
    let cap = spec.bytes.saturating_add(1);
    let mut reader = response.body_mut().as_reader().take(cap);
    let mut hasher = Sha256::new();
    let mut written = 0_u64;
    let mut chunk = vec![0_u8; 65_536];
    loop {
        let n = io_internal(reader.read(&mut chunk), "error reading backup artifact")?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(n as u64);
        if written > spec.bytes {
            return Err(Error::new(
                Failure::Validation,
                format!(
                    "backup artifact `{fname}` exceeded declared length `{}` bytes",
                    spec.bytes
                ),
            ));
        }
        hasher.update(&chunk[..n]);
        io_internal(tmp_file.write_all(&chunk[..n]), "cannot write artifact")?;
    }
    if written != spec.bytes {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "backup artifact `{fname}` truncated: got `{written}` bytes, expected `{}`",
                spec.bytes
            ),
        ));
    }
    let got_sha = hex(&hasher.finalize());
    if !ct_eq(got_sha.as_bytes(), spec.sha256_hex.as_bytes()) {
        return Err(Error::new(
            Failure::Validation,
            format!(
                "backup artifact `{fname}` SHA-256 mismatch: got `{got_sha}`, expected `{}`",
                spec.sha256_hex
            ),
        ));
    }
    io_internal(tmp_file.sync_all(), "cannot fsync backup artifact")
}

// ---------------------------------------------------------------------------
// 100% Safe-Rust qcow2 v3 Incremental Overlay Applier
// ---------------------------------------------------------------------------

/// Parsed `qcow2` v3 header fields used by [`apply_qcow2_incremental`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qcow2Header {
    /// Virtual disk size in bytes.
    pub size: u64,
    /// Number of 8-byte entries in the active L1 table.
    pub l1_size: u64,
    /// Byte offset of the active L1 table within the qcow2 file.
    pub l1_offset: u64,
}

/// Parses and validates the first 104 bytes of a backing-less `qcow2` v3 (`64 KiB` cluster,
/// unencrypted, no incompatible features) header against `expected_size`.
///
/// # Errors
///
/// Returns a [`Failure::Validation`] error if the header is not a valid backing-less v3 `64 KiB`
/// qcow2 matching `expected_size`.
pub fn parse_qcow2_header(header_bytes: &[u8], expected_size: u64) -> Result<Qcow2Header> {
    if header_bytes.len() < 104 {
        return Err(qcow2_err("inc-not-qcow2: header shorter than 104 bytes"));
    }
    let be32 = |off: usize| -> u32 {
        let mut b = [0_u8; 4];
        b.copy_from_slice(&header_bytes[off..off + 4]);
        u32::from_be_bytes(b)
    };
    let be64 = |off: usize| -> u64 {
        let mut b = [0_u8; 8];
        b.copy_from_slice(&header_bytes[off..off + 8]);
        u64::from_be_bytes(b)
    };
    if header_bytes[0..4] != QCOW2_MAGIC || be32(4) != 3 {
        return Err(qcow2_err("inc-not-qcow2: bad magic or version != 3"));
    }
    // backing_file_offset (8..16), crypt_method (32..36), incompatible_features (72..80) must all be 0.
    if be64(8) != 0 || be32(32) != 0 || be64(72) != 0 {
        return Err(qcow2_err(
            "inc-external-ref: backing file, qcow2 crypt, or incompatible feature flags present",
        ));
    }
    if be32(20) != CLUSTER_BITS {
        return Err(qcow2_err(
            "inc-cluster-size: expected 64 KiB clusters (cluster_bits = 16)",
        ));
    }
    let size = be64(24);
    if size != expected_size {
        return Err(qcow2_err(
            "inc-size-mismatch: qcow2 virtual size differs from full.raw length",
        ));
    }
    Ok(Qcow2Header {
        size,
        l1_size: u64::from(be32(36)),
        l1_offset: be64(40),
    })
}

fn qcow2_err(detail: &str) -> Error {
    Error::new(
        Failure::Validation,
        format!("cannot apply incremental qcow2 overlay: `{detail}`"),
    )
}

fn check_in_file(off: u64, len: u64, file_len: u64) -> Result<()> {
    match off.checked_add(len) {
        Some(end) if end <= file_len => Ok(()),
        _ => Err(qcow2_err("inc-out-of-bounds: cluster offset runs past EOF")),
    }
}

/// Applies one backing-less `qcow2` v3 incremental overlay (`inc_path`) onto a raw base image
/// (`base_raw_path`) of length `expected_size` in 100% safe Rust.
///
/// # Errors
///
/// Returns an error on I/O failure or any qcow2 bounds, alignment, aliasing, or compression
/// violation.
pub fn apply_qcow2_incremental(
    inc_path: &Path,
    base_raw_path: &Path,
    expected_size: u64,
) -> Result<()> {
    let inc = io_internal(File::open(inc_path), "cannot open incremental qcow2")?;
    let inc_len = io_internal(inc.metadata(), "cannot stat incremental qcow2")?.len();
    let base = io_internal(
        OpenOptions::new().write(true).open(base_raw_path),
        "cannot open base raw image",
    )?;
    let base_len = io_internal(base.metadata(), "cannot stat base raw image")?.len();
    if base_len != expected_size {
        return Err(qcow2_err(
            "full-size-mismatch: base image size differs from expected",
        ));
    }

    let mut hdr_buf = [0_u8; 104];
    if inc_len < 104 {
        return Err(qcow2_err(
            "inc-not-qcow2: file shorter than 104-byte header",
        ));
    }
    io_internal(inc.read_exact_at(&mut hdr_buf, 0), "read header")?;
    let hdr = parse_qcow2_header(&hdr_buf, expected_size)?;

    let per_l1 = CLUSTER_SIZE * L2_ENTRIES;
    let needed_l1 = hdr.size.div_ceil(per_l1);
    if hdr.l1_size < needed_l1 || hdr.l1_size > needed_l1 + 1 {
        return Err(qcow2_err(
            "inc-l1: L1 table entry count does not match virtual size",
        ));
    }
    let l1_bytes = hdr.l1_size * 8;
    check_in_file(hdr.l1_offset, l1_bytes, inc_len)?;
    if !hdr.l1_offset.is_multiple_of(CLUSTER_SIZE) {
        return Err(qcow2_err(
            "inc-l1: L1 table offset is not 64 KiB cluster-aligned",
        ));
    }
    let l1_len = usize::try_from(l1_bytes).expect("bounded L1 table fits usize");
    let mut l1 = vec![0_u8; l1_len];
    io_internal(inc.read_exact_at(&mut l1, hdr.l1_offset), "read L1 failed")?;

    let mut seen_l2 = BTreeSet::new();
    let mut seen_data = BTreeSet::new();
    let cs_usize = usize::try_from(CLUSTER_SIZE).expect("65536 fits usize");
    let mut l2 = vec![0_u8; cs_usize];
    let mut cluster = vec![0_u8; cs_usize];
    let zeroes = vec![0_u8; cs_usize];

    for (i, raw_l1) in l1.as_chunks::<8>().0.iter().enumerate() {
        let entry = u64::from_be_bytes(*raw_l1);
        if entry & !(OFFSET_MASK | COPIED) != 0 {
            return Err(qcow2_err("inc-l1: unexpected reserved bits in L1 entry"));
        }
        let l2_off = entry & OFFSET_MASK;
        if l2_off == 0 {
            continue;
        }
        if (i as u64) >= needed_l1 || !l2_off.is_multiple_of(CLUSTER_SIZE) {
            return Err(qcow2_err("inc-l1: L2 offset out of range or unaligned"));
        }
        check_in_file(l2_off, CLUSTER_SIZE, inc_len)?;
        if !seen_l2.insert(l2_off) {
            return Err(qcow2_err("inc-aliased: duplicate L2 table reference"));
        }
        io_internal(inc.read_exact_at(&mut l2, l2_off), "cannot read L2 table")?;

        apply_l2_table(
            (&inc, &base),
            (i as u64, hdr.size, inc_len),
            &l2,
            (&mut seen_data, &mut cluster, &zeroes),
        )?;
    }
    io_internal(base.sync_all(), "cannot fsync reconstructed image")
}

fn apply_l2_table(
    (inc, base): (&File, &File),
    (l1_idx, virt_size, inc_len): (u64, u64, u64),
    l2: &[u8],
    (seen_data, cluster, zeroes): (&mut BTreeSet<u64>, &mut [u8], &[u8]),
) -> Result<()> {
    for (j, raw_l2) in l2.as_chunks::<8>().0.iter().enumerate() {
        let l2_entry = u64::from_be_bytes(*raw_l2);
        if l2_entry == 0 {
            continue;
        }
        if l2_entry & L2_COMPRESSED != 0 {
            return Err(qcow2_err("inc-compressed: compressed clusters are refused"));
        }
        if l2_entry & !(OFFSET_MASK | COPIED | L2_ZERO) != 0 {
            return Err(qcow2_err("inc-l2: unexpected reserved bits in L2 entry"));
        }
        let guest_off = (l1_idx * L2_ENTRIES + j as u64) * CLUSTER_SIZE;
        if guest_off >= virt_size {
            return Err(qcow2_err("inc-l2: mapped cluster past virtual disk size"));
        }
        let write_len = usize::try_from(CLUSTER_SIZE.min(virt_size - guest_off)).expect("<= 65536");
        let data_off = l2_entry & OFFSET_MASK;
        let z = &zeroes[..write_len];
        if l2_entry & L2_ZERO != 0 {
            io_internal(base.write_all_at(z, guest_off), "zero cluster failed")?;
            continue;
        }
        if data_off == 0 || !data_off.is_multiple_of(CLUSTER_SIZE) {
            return Err(qcow2_err(
                "inc-l2: data cluster offset is zero or unaligned",
            ));
        }
        check_in_file(data_off, write_len as u64, inc_len)?;
        if !seen_data.insert(data_off) {
            return Err(qcow2_err("inc-aliased: duplicate data cluster reference"));
        }
        let cbuf = &mut cluster[..write_len];
        io_internal(inc.read_exact_at(cbuf, data_off), "read cluster failed")?;
        io_internal(base.write_all_at(cbuf, guest_off), "write cluster failed")?;
    }
    Ok(())
}

/// Reconstructs a complete raw LUKS2 disk image at `out_image_path` (`0600`, newly created) by
/// copying `full_raw_path` and sequentially applying every `inc.qcow2` overlay in `incrementals`.
///
/// Returns the final virtual byte length of `out_image_path`.
///
/// # Errors
///
/// Returns an error if `out_image_path` already exists, copying fails, or any incremental qcow2
/// fails validation.
pub fn reconstruct_luks_image(
    full_raw_path: &Path,
    incrementals: &[PathBuf],
    out_image_path: &Path,
) -> Result<u64> {
    let mut src = io_internal(File::open(full_raw_path), "cannot open full backup")?;
    let expected_size = io_internal(src.metadata(), "cannot stat full backup")?.len();
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out_image_path)
        .map_err(|e| {
            Error::usage(
                format!(
                    "cannot create reconstructed LUKS image `{}`: `{e}`",
                    out_image_path.display()
                ),
                "pass `--reconstruct-luks-image <PATH>` a new path in an existing private directory",
            )
        })?;
    let mut buf = vec![0_u8; 65_536];
    loop {
        let n = io_internal(src.read(&mut buf), "error reading `full.raw`")?;
        if n == 0 {
            break;
        }
        io_internal(dst.write_all(&buf[..n]), "write image failed")?;
    }
    io_internal(dst.sync_all(), "cannot fsync reconstructed image")?;
    drop(dst);

    for inc_path in incrementals {
        if let Err(err) = apply_qcow2_incremental(inc_path, out_image_path, expected_size) {
            drop(fs::remove_file(out_image_path));
            return Err(err);
        }
    }
    Ok(expected_size)
}

/// Builds a minimal valid backing-less `qcow2` v3 (`64 KiB` cluster) image for unit and
/// integration tests, matching QEMU's `blockdev-backup` layout.
#[cfg(any(test, feature = "test-support"))]
pub fn build_synthetic_qcow2_v3(size: u64, clusters: &[(u64, Option<u8>)]) -> Vec<u8> {
    let cs = usize::try_from(CLUSTER_SIZE).expect("65536 fits usize");
    let l1_size = size.div_ceil(CLUSTER_SIZE * L2_ENTRIES);
    let mut img = vec![0_u8; cs];
    img[0..4].copy_from_slice(&QCOW2_MAGIC);
    img[4..8].copy_from_slice(&3_u32.to_be_bytes());
    img[20..24].copy_from_slice(&CLUSTER_BITS.to_be_bytes());
    img[24..32].copy_from_slice(&size.to_be_bytes());
    img[36..40].copy_from_slice(
        &u32::try_from(l1_size)
            .expect("l1_size fits u32")
            .to_be_bytes(),
    );
    img[40..48].copy_from_slice(&CLUSTER_SIZE.to_be_bytes());
    img[100..104].copy_from_slice(&104_u32.to_be_bytes());
    img.resize(2 * cs, 0); // L1 table at cluster 1
    let mut l2_of: std::collections::BTreeMap<u64, usize> = std::collections::BTreeMap::new();
    for &(guest_cluster, _) in clusters {
        let slot = guest_cluster / L2_ENTRIES;
        l2_of.entry(slot).or_insert_with(|| {
            let off = img.len();
            img.resize(off + cs, 0);
            off
        });
    }
    for (&slot, &off) in &l2_of {
        let entry = (off as u64) | COPIED;
        let p = cs + usize::try_from(slot).expect("slot fits usize") * 8;
        img[p..p + 8].copy_from_slice(&entry.to_be_bytes());
    }
    for &(guest_cluster, fill) in clusters {
        let l2 = l2_of[&(guest_cluster / L2_ENTRIES)];
        let p = l2 + usize::try_from(guest_cluster % L2_ENTRIES).expect("fits usize") * 8;
        let entry = match fill {
            Some(byte) => {
                let off = img.len();
                img.resize(off + cs, byte);
                (off as u64) | COPIED
            }
            None => L2_ZERO,
        };
        img[p..p + 8].copy_from_slice(&entry.to_be_bytes());
    }
    img
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn spawn_artifact_srv(responses: Vec<(&'static str, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for (st, body) in responses {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 1024];
                drop(sock.read(&mut buf));
                let head = format!(
                    "HTTP/1.1 {st}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                drop(sock.write_all(head.as_bytes()));
                drop(sock.write_all(&body));
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn download_verification_and_private_dir_guards_enforce_every_rule() {
        let root = std::env::temp_dir().join(format!("hippius-bkp-exp-{}", std::process::id()));
        drop(fs::remove_dir_all(&root));
        let out_dir = root.join("export");
        ensure_private_export_dir(&out_dir).unwrap();

        // Not a dir / world-writable dir refused.
        let regular_file = root.join("not-a-dir");
        fs::write(&regular_file, b"x").unwrap();
        assert!(ensure_private_export_dir(&regular_file).is_err());
        let open_dir = root.join("world-writable");
        fs::create_dir_all(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ensure_private_export_dir(&open_dir).is_err());

        let mut dead_spec = ExportArtifactSpec {
            seq: 9,
            kind: "manifest.json".to_owned(),
            filename: None,
            bytes: 2,
            sha256_hex: hex(&Sha256::digest(b"{}")),
            url: "http://127.0.0.1:9/dead".to_owned(),
            expires_at: None,
        };
        let local_api = "http://127.0.0.1:8000";
        let prod_api = "https://api.hippius.com";
        assert!(
            download_and_verify_artifact(
                &dead_spec,
                &out_dir,
                local_api,
                Duration::from_millis(80)
            )
            .is_err()
        );
        dead_spec.url.clear();

        // Filename validation.
        let good_sha = hex(&Sha256::digest(b"hello"));
        let mut spec = ExportArtifactSpec {
            seq: 1,
            kind: "manifest.json".to_owned(),
            filename: Some("manifest.json".to_owned()),
            bytes: 5,
            sha256_hex: good_sha,
            url: "https://example.com/m.json?sig=topsecret".to_owned(),
            expires_at: None,
        };
        assert!(!format!("{spec:?}").contains("topsecret"));
        assert_eq!(safe_artifact_filename(&spec).unwrap(), "0001-manifest.json");
        spec.filename = Some("../evil".to_owned());
        assert_eq!(safe_artifact_filename(&spec).unwrap(), "0001-manifest.json");
        for mutate in [
            |s: &mut ExportArtifactSpec| s.sha256_hex = "bad".to_owned(),
            |s: &mut ExportArtifactSpec| s.bytes = MAX_EXPORT_ARTIFACT_BYTES + 1,
            |s: &mut ExportArtifactSpec| s.kind = "other".to_owned(),
        ] {
            let mut bad_spec = spec.clone();
            mutate(&mut bad_spec);
            assert!(safe_artifact_filename(&bad_spec).is_err());
        }

        // URL scheme, `@` userinfo bypass, and loopback SSRF checks.
        let mut http_remote = spec.clone();
        http_remote.url = "http://203.0.113.10/a".to_owned();
        assert!(
            download_and_verify_artifact(&http_remote, &out_dir, local_api, Duration::from_secs(1))
                .is_err()
        );
        assert_artifact_url_policy(local_api, prod_api);

        // Download: 1) HTTP 500, 2) oversized body, 3) truncated body, 4) wrong SHA-256, 5) valid!
        let srv = spawn_artifact_srv(vec![
            ("500 Internal Server Error", Vec::new()),
            ("200 OK", b"hello-extra".to_vec()),
            ("200 OK", b"hel".to_vec()),
            ("200 OK", b"world".to_vec()),
            ("200 OK", b"hello".to_vec()),
        ]);
        spec.url = format!("{srv}/manifest.json");
        // Plain `http://127.0.0.1:...` artifact URL MUST be rejected against `https://` API origin!
        assert!(
            download_and_verify_artifact(&spec, &out_dir, prod_api, Duration::from_secs(2))
                .is_err()
        );
        for _ in 0..4 {
            assert!(
                download_and_verify_artifact(&spec, &out_dir, local_api, Duration::from_secs(2))
                    .is_err()
            );
        }
        let (path, summary) =
            download_and_verify_artifact(&spec, &out_dir, local_api, Duration::from_secs(2))
                .unwrap();
        assert!(summary.verified);
        assert_eq!(fs::read(&path).unwrap(), b"hello");
        // Duplicate download into non-empty out_dir refused.
        assert!(
            download_and_verify_artifact(&spec, &out_dir, local_api, Duration::from_secs(2))
                .is_err()
        );

        drop(fs::remove_dir_all(&root));
    }

    fn assert_artifact_url_policy(local_api: &str, prod_api: &str) {
        for (ok_url, ok_api) in [
            ("https://s3.hippius.com/a", prod_api),
            ("https://localhost:8443/a", "https://localhost"),
            ("http://127.0.0.1:8000/a", local_api),
            ("http://localhost:8000/a", "http://localhost:8000"),
            ("http://[::1]:8000/a", "http://[::1]"),
            ("http://[::1]/a", "http://[::1]:8000"),
        ] {
            assert!(
                is_allowed_artifact_url(ok_url, ok_api),
                "url={ok_url}, api={ok_api}"
            );
        }
        for (bad_url, bad_api) in [
            ("", prod_api),
            ("https://s3.hippius.com/a#frag", prod_api),
            ("https://s3.hippius.com/a b", prod_api),
            ("not-a-url", prod_api),
            ("ftp://127.0.0.1/a", local_api),
            ("https:///a", prod_api),
            ("https://user@s3.hippius.com/a", prod_api),
            ("http://127.0.0.1:80@attacker.example/a", local_api),
            ("https://127.0.0.1@attacker.example/a", prod_api),
            ("http://127.0.0.1:8000/a", prod_api),
            ("http://localhost:8000/a", prod_api),
            ("http://[::1]:8000/a", prod_api),
            ("https://127.0.0.1:8443/a", prod_api),
            ("http://203.0.113.10/a", local_api),
            ("http://[::1/a", local_api),
            ("http://[not-ip]/a", local_api),
            ("http://[::1]bad/a", local_api),
            ("http://[::1]:0/a", local_api),
            ("http://127.0.0.1:0/a", local_api),
            ("https://bad_host!/a", prod_api),
        ] {
            assert!(
                !is_allowed_artifact_url(bad_url, bad_api),
                "url={bad_url}, api={bad_api}"
            );
        }
    }

    #[test]
    fn qcow2_v3_applier_reconstructs_overlays_and_rejects_hostile_images() {
        let dir = std::env::temp_dir().join(format!("hippius-qcow2-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();

        // 3 clusters + 1000 tail bytes (non-multiple of 64 KiB exercises tail clamping!).
        let cs = usize::try_from(CLUSTER_SIZE).unwrap();
        let virt_size = (3 * CLUSTER_SIZE) + 1000;
        let mut base_bytes = vec![0x11_u8; usize::try_from(virt_size).unwrap()];
        base_bytes[cs..2 * cs].fill(0x22);
        let full_path = dir.join("full.raw");
        fs::write(&full_path, &base_bytes).unwrap();

        // inc1: cluster 0 -> 0xaa, cluster 1 -> zero cluster; inc2: cluster 3 (partial tail) -> 0xcc.
        let inc1_bytes = build_synthetic_qcow2_v3(virt_size, &[(0, Some(0xaa)), (1, None)]);
        let inc2_bytes = build_synthetic_qcow2_v3(virt_size, &[(3, Some(0xcc))]);
        let inc1_path = dir.join("inc1.qcow2");
        let inc2_path = dir.join("inc2.qcow2");
        fs::write(&inc1_path, &inc1_bytes).unwrap();
        fs::write(&inc2_path, &inc2_bytes).unwrap();

        let out_luks = dir.join("reconstructed.luks.img");
        let out_sz =
            reconstruct_luks_image(&full_path, &[inc1_path, inc2_path], &out_luks).unwrap();
        assert_eq!(out_sz, virt_size);
        let got = fs::read(&out_luks).unwrap();
        assert!(got[..cs].iter().all(|&b| b == 0xaa));
        assert!(got[cs..2 * cs].iter().all(|&b| b == 0x00));
        assert!(got[2 * cs..3 * cs].iter().all(|&b| b == 0x11));
        assert!(got[3 * cs..].iter().all(|&b| b == 0xcc));

        // Refuses overwriting existing output file, missing full_raw_path, foreign dir owner,
        // uncreatable dir, unreachable URL, and zeroed L1 entry.
        assert!(reconstruct_luks_image(&full_path, &[], &out_luks).is_err());
        assert!(reconstruct_luks_image(&dir.join("missing.raw"), &[], &dir.join("o.raw")).is_err());
        assert!(check_export_dir_owner(9999, 1000, false, &dir).is_err());
        assert!(ensure_private_export_dir(Path::new("/proc/hippius-no-create-dir")).is_err());
        let mut unalloc_l1 = build_synthetic_qcow2_v3(virt_size, &[]);
        unalloc_l1[cs..cs + 8].copy_from_slice(&0_u64.to_be_bytes());
        let unalloc_p = dir.join("unalloc-l1.qcow2");
        fs::write(&unalloc_p, &unalloc_l1).unwrap();
        assert!(apply_qcow2_incremental(&unalloc_p, &out_luks, virt_size).is_ok());
        assert!(apply_qcow2_incremental(&unalloc_p, &out_luks, virt_size + 512).is_err());
        let short_p = dir.join("short.qcow2");
        fs::write(&short_p, b"short").unwrap();
        assert!(apply_qcow2_incremental(&short_p, &out_luks, virt_size).is_err());
        assert!(
            apply_qcow2_incremental(&unalloc_p, &dir.join("missing-base.raw"), virt_size).is_err()
        );
        verify_hostile_qcow2_images(&dir, &full_path, virt_size, cs);
        drop(fs::remove_dir_all(&dir));
    }

    fn verify_hostile_qcow2_images(dir: &Path, full_path: &Path, virt_size: u64, cs: usize) {
        assert!(parse_qcow2_header(&[0; 20], virt_size).is_err());
        assert!(parse_qcow2_header(b"not-a-qcow2-header.......................................................................................", virt_size).is_err());

        let valid_inc = build_synthetic_qcow2_v3(virt_size, &[(0, Some(0x55)), (1, Some(0x66))]);
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for patch in [
            (8_usize, 65_536_u64.to_be_bytes().to_vec()),
            (20, 12_u32.to_be_bytes().to_vec()),
            (24, (virt_size + 512).to_be_bytes().to_vec()),
            (36, 99_u32.to_be_bytes().to_vec()),
            (40, 512_u64.to_be_bytes().to_vec()),
            (40, 99_999_999_u64.to_be_bytes().to_vec()),
            (cs, ((2 * CLUSTER_SIZE) | 1).to_be_bytes().to_vec()),
            (cs, ((2 * CLUSTER_SIZE) | 0x200).to_be_bytes().to_vec()),
        ] {
            let mut c = valid_inc.clone();
            c[patch.0..patch.0 + patch.1.len()].copy_from_slice(&patch.1);
            cases.push(c);
        }
        let l2_at = 2 * cs;
        for patch in [
            (l2_at, ((3 * CLUSTER_SIZE) | L2_COMPRESSED).to_be_bytes()),
            (l2_at, ((3 * CLUSTER_SIZE) | 2).to_be_bytes()),
            (l2_at + 10 * 8, ((3 * CLUSTER_SIZE) | COPIED).to_be_bytes()),
            (l2_at, ((3 * CLUSTER_SIZE) | 0x200).to_be_bytes()),
        ] {
            let mut c = valid_inc.clone();
            c[patch.0..patch.0 + 8].copy_from_slice(&patch.1);
            cases.push(c);
        }
        let mut c = valid_inc;
        let first_l2 = c[l2_at..l2_at + 8].to_vec();
        c[l2_at + 8..l2_at + 16].copy_from_slice(&first_l2);
        cases.push(c);

        let big_virt = CLUSTER_SIZE * L2_ENTRIES + CLUSTER_SIZE;
        let mut big_inc =
            build_synthetic_qcow2_v3(big_virt, &[(0, Some(1)), (L2_ENTRIES, Some(2))]);
        let l1_0 = big_inc[cs..cs + 8].to_vec();
        big_inc[cs + 8..cs + 16].copy_from_slice(&l1_0);
        let bad_big_path = dir.join("aliased-l2.qcow2");
        fs::write(&bad_big_path, &big_inc).unwrap();
        let sparse_big_base = dir.join("big.raw");
        File::create(&sparse_big_base)
            .unwrap()
            .set_len(big_virt)
            .unwrap();
        assert!(apply_qcow2_incremental(&bad_big_path, &sparse_big_base, big_virt).is_err());
        assert!(apply_qcow2_incremental(&bad_big_path, full_path, big_virt).is_err());

        for (idx, bad_bytes) in cases.iter().enumerate() {
            let bad_inc_path = dir.join(format!("bad-{idx}.qcow2"));
            fs::write(&bad_inc_path, bad_bytes).unwrap();
            let tmp_out = dir.join(format!("out-{idx}.raw"));
            assert!(
                reconstruct_luks_image(full_path, &[bad_inc_path], &tmp_out).is_err(),
                "case {idx} should fail"
            );
            assert!(
                !tmp_out.exists(),
                "failed reconstruct cleans up partial output"
            );
        }
    }
}
