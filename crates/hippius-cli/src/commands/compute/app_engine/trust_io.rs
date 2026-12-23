//! Helper functions for [`super`] unauthenticated trust loading (index verification, manifest
//! fetching, OVMF caching, and AMD KDS VCEK resolution).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hippius::app_verify::{
    ChainTime, DEFAULT_KDS_BASE_URL, FetchError, HeadFloorError, HeadPolicy, IndexHeadFacts,
    MAX_OVMF_BYTES, MAX_VCEK_BYTES, ReleaseKey, TrustRoots, TrustedManifest, TrustedManifests,
    VerifiedHead, VerifiedIndex, check_and_advance_head_floor, fetch_public_url, hex32,
    is_unset_hint, kds_vcek_candidates, manifest, merge_location_head_floor, parse_report,
    read_cached_blob, unix_now_secs, vcek_validates, verify_index_with_head, write_cached_blob,
};
use hippius::{Error, Failure, Result, phrase, sha256_hex};

use crate::cli::TrustFlags;
use crate::commands::Input;

pub(super) struct ReportCerts<'a> {
    pub(super) report: &'a [u8],
    pub(super) vcek: &'a Option<Vec<u8>>,
    pub(super) ask: &'a Option<Vec<u8>>,
    pub(super) ark: &'a Option<Vec<u8>>,
}

pub(super) fn validation_err(why: impl AsRef<str>) -> Error {
    Error::new(
        Failure::Validation,
        format!(
            "cannot verify trust material: {}",
            phrase::quote(why.as_ref())
        ),
    )
}

/// The error of a refused release head floor: a problem with the local floor file is the
/// caller's to fix and keeps its own code (`usage`, with the fix), while a rolled-back head is
/// a trust failure (`validation`), with `rollback_hint` when the caller can do something else.
pub(super) fn head_floor_error(err: HeadFloorError, rollback_hint: Option<&str>) -> Error {
    match err {
        HeadFloorError::Local(local) => local,
        HeadFloorError::Rollback(why) => match rollback_hint {
            Some(hint) => validation_err(why).with_hint(hint),
            None => validation_err(why),
        },
    }
}

/// The hint of a rolled-back head met while checking recorded evidence or a quote: the
/// floor is shared with live runs, so an older index needs its own cache directory.
const REPLAY_FLOOR_HINT: &str = "pass `--cache-dir` a separate directory to check recorded evidence against an older release index";

pub(super) fn load_release_key(raw: &str) -> Result<ReleaseKey> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return ReleaseKey::from_hex(trimmed).map_err(|why| {
            Error::usage(
                format!("invalid `--release-key`: {why}"),
                "pass `--release-key` a valid 64-character hex Ed25519 public key or file",
            )
        });
    }
    let input = Input {
        path: Path::new(raw),
        flag: "--release-key",
        what: "release key",
    };
    let text = input.read_text(4096)?;
    ReleaseKey::from_hex(&text).map_err(|why| {
        Error::usage(
            format!("invalid release key in {}: {why}", input.name()),
            "pass `--release-key` a file containing a 64-character hex Ed25519 public key",
        )
    })
}

pub(super) fn derive_index_and_head(index_raw: &str) -> (String, String) {
    if is_http(index_raw) {
        let trimmed = index_raw.trim_end_matches('/');
        if let Some(base) = trimmed.strip_suffix("/index.json") {
            (trimmed.to_owned(), format!("{base}/index-head.json"))
        } else if Path::new(trimmed)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            let base = trimmed.rsplit_once('/').map_or(trimmed, |(b, _)| b);
            (trimmed.to_owned(), format!("{base}/index-head.json"))
        } else {
            (
                format!("{trimmed}/index.json"),
                format!("{trimmed}/index-head.json"),
            )
        }
    } else {
        let path = Path::new(index_raw);
        if path.is_dir() {
            (
                path.join("index.json").to_string_lossy().into_owned(),
                path.join("index-head.json").to_string_lossy().into_owned(),
            )
        } else {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            (
                index_raw.to_owned(),
                parent
                    .join("index-head.json")
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }
}

fn is_http(loc: &str) -> bool {
    loc.starts_with("https://") || loc.starts_with("http://")
}

fn read_loc(
    loc: &str,
    flag: &'static str,
    what: &'static str,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if is_http(loc) {
        fetch_public_url(loc, limit, timeout).map_err(|why| fetch_err(what, &why))
    } else {
        Input {
            path: Path::new(loc),
            flag,
            what,
        }
        .read_file(limit as u64)
    }
}

/// The error of a public trust-material fetch that failed, with the code tenet 4 gives its
/// kind ([`super::verify::transport_err`]): a status takes its own code, no answer is
/// `unavailable` (retryable), a deadline `timeout`, an answer over its cap `internal`.
fn fetch_err(what: &str, why: &FetchError) -> Error {
    super::verify::transport_err(&format!("fetch {what}"), why)
}

pub(super) fn fetch_manifest_by_sha(
    base: &str,
    sha: &str,
    cache_dir: Option<&Path>,
    timeout: Duration,
) -> Result<Option<Vec<u8>>> {
    if hex32(sha).is_none() {
        return Ok(None);
    }
    let fname = format!("{sha}.json");
    if let Some(cache) = cache_dir
        && let Some(cached) = read_cached_blob(cache, "manifests", &fname, Some(sha))
    {
        return Ok(Some(cached));
    }
    let bytes = if is_http(base) {
        let url = format!("{}/{fname}", base.trim_end_matches('/'));
        // A 404, or the 403 an object store answers for a missing object, means the manifest
        // is not there; any other failure leaves the search undone, so it is reported rather
        // than read as a missing manifest.
        match fetch_public_url(&url, manifest::MAX_MANIFEST_BYTES, timeout) {
            Ok(b) => b,
            Err(why) if matches!(why.status(), Some(403 | 404)) => return Ok(None),
            Err(why) => return Err(fetch_err(&format!("the manifest `{fname}`"), &why)),
        }
    } else {
        let path = Path::new(base).join(&fname);
        if !path.exists() {
            return Ok(None);
        }
        Input {
            path: &path,
            flag: "--manifests",
            what: "manifest",
        }
        .read_file(manifest::MAX_MANIFEST_BYTES as u64)?
    };
    if !sha256_hex(&bytes).eq_ignore_ascii_case(sha) {
        return Err(validation_err(format!(
            "manifest {fname} does not hash to {sha}"
        )));
    }
    if let Some(cache) = cache_dir {
        write_cached_blob(cache, "manifests", &fname, &bytes);
    }
    Ok(Some(bytes))
}

fn cache_dir_from_config(cfg: &Path) -> PathBuf {
    let parent = match cfg.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    parent.join("app-engine")
}

pub(super) fn effective_cache_dir(flags: &TrustFlags) -> Result<PathBuf> {
    if let Some(explicit) = &flags.cache_dir {
        return Ok(explicit.clone());
    }
    let cfg = crate::context::config_path().map_err(|e| {
        e.with_hint("pass `--cache-dir <dir>`, or set `HIPPIUS_CONFIG` to a file path")
    })?;
    Ok(cache_dir_from_config(&cfg))
}

/// The refusal of an age limit that cannot stand alone when the cache holds no floor.
fn loose_age_without_floor(flags: &TrustFlags) -> Error {
    let given = if flags.no_index_max_age {
        "`--no-index-max-age`".to_owned()
    } else {
        let default = manifest::DEFAULT_MAX_AGE_S;
        format!("`--index-max-age` over {default} seconds")
    };
    Error::usage(
        format!(
            "{given} with an empty rollback cache requires `--index-min-seq` or `--index-tofu`"
        ),
        "pass `--index-min-seq <SEQ>` with the highest head seq you know was published, or `--index-tofu` to trust the first head",
    )
}

pub(super) fn load_indexed_manifests(
    flags: &TrustFlags,
    (index_loc, head_loc, keys, live): (&str, &str, &[ReleaseKey], bool),
    available: &mut Vec<Vec<u8>>,
    hint_sha: Option<&str>,
    timeout: Duration,
) -> Result<TrustedManifests> {
    let cache_dir = effective_cache_dir(flags)?;
    let index_bytes = read_loc(
        index_loc,
        "--trust-index",
        "release index",
        manifest::MAX_INDEX_BYTES,
        timeout,
    )?;
    let head_bytes = read_loc(
        head_loc,
        "--index-head",
        "release index head",
        manifest::MAX_HEAD_BYTES,
        timeout,
    )?;
    let max_age_s = if flags.no_index_max_age {
        None
    } else {
        Some(flags.index_max_age.unwrap_or(manifest::DEFAULT_MAX_AGE_S))
    };
    let now = if max_age_s.is_some() {
        Some(unix_now_secs().map_err(Error::internal)?)
    } else {
        None
    };
    let policy = HeadPolicy {
        min_seq: flags.index_min_seq.unwrap_or(0),
        now,
        max_age_s,
        min_head_version: 0,
    };
    let (verified_idx, verified_head): (VerifiedIndex, VerifiedHead) =
        verify_index_with_head(&index_bytes, &head_bytes, keys, policy).map_err(validation_err)?;
    let rollback_hint = (!live).then_some(REPLAY_FLOOR_HINT);
    let key_id = verified_head.key_id.as_str();
    let (prior_seq, _) = merge_location_head_floor(&cache_dir, "--cache-dir", key_id, index_loc)
        .map_err(|e| head_floor_error(e, rollback_hint))?;
    // An age limit over the default bounds a head the caller has never seen too loosely to
    // stand alone, as no limit does.
    let loose_age = max_age_s.is_none_or(|age| age > manifest::DEFAULT_MAX_AGE_S);
    // Every head has a sequence number of 1 or more, so a minimum of 1 bounds nothing.
    let has_min_seq = flags.index_min_seq.is_some_and(|min| min > 1);
    let first_use = loose_age && prior_seq == 0 && !has_min_seq;
    if first_use && !flags.index_tofu {
        return Err(loose_age_without_floor(flags));
    }
    check_and_advance_head_floor(
        &cache_dir,
        "--cache-dir",
        key_id,
        verified_head.seq,
        verified_head.head_version,
    )
    .map_err(|e| head_floor_error(e, rollback_hint))?;
    let manifest_base = flags.manifests.clone().unwrap_or_else(|| {
        index_loc
            .rsplit_once('/')
            .map_or(".", |(b, _)| b)
            .to_owned()
    });
    if let Some(h) =
        hint_sha.filter(|h| !is_unset_hint(h) && verified_idx.manifests.iter().any(|m| m == *h))
        && !available.iter().any(|b| sha256_hex(b) == h)
        && let Some(b) = fetch_manifest_by_sha(&manifest_base, h, Some(&cache_dir), timeout)?
    {
        available.push(b);
    }
    for sha in verified_idx.manifests.iter().rev() {
        if !available.iter().any(|b| sha256_hex(b) == *sha)
            && let Some(b) = fetch_manifest_by_sha(&manifest_base, sha, Some(&cache_dir), timeout)?
        {
            available.push(b);
        }
    }
    let mut withdrawn = BTreeMap::new();
    for rev in &verified_head.revoked {
        let root = fetch_manifest_by_sha(&manifest_base, rev, Some(&cache_dir), timeout)
            .ok()
            .flatten()
            .and_then(|b| TrustedManifest::parse(&b).ok())
            .map(|m| m.manifest.rootfs.verity_root);
        withdrawn.insert(rev.clone(), root);
    }
    TrustedManifests::from_index_available(&verified_idx, available)
        .map(|tm| {
            tm.with_withdrawn(verified_head.seq, withdrawn)
                .with_index_head(IndexHeadFacts {
                    seq: verified_head.seq,
                    issued_at: verified_head.issued_at,
                    key_id: verified_head.key_id,
                    max_age_s,
                    min_seq: flags.index_min_seq,
                    first_use,
                })
        })
        .map_err(validation_err)
}

/// Adds the OVMF images the manifests name and `ovmf_images` lacks, from the cache or their
/// URL. A failed read is skipped: an image another candidate needs may be unreachable, and
/// only the image the verdict needs decides it, so a missing one fails the measurement step.
pub(super) fn load_missing_ovmfs(
    manifests: &TrustedManifests,
    (verity_root, hint_sha): (Option<&str>, Option<&str>),
    flags: &TrustFlags,
    ovmf_images: &mut Vec<Vec<u8>>,
    timeout: Duration,
) {
    let needed = match (verity_root, hint_sha) {
        (Some(vr), Some(h)) => manifests.ovmf_for(vr, h),
        _ => manifests
            .shas()
            .iter()
            .filter_map(|s| manifests.get(s).map(|m| m.manifest.ovmf.clone()))
            .collect(),
    };
    let cache_dir = effective_cache_dir(flags).ok();
    for ovmf in needed {
        if ovmf_images.iter().any(|b| sha256_hex(b) == ovmf.sha256) {
            continue;
        }
        let fname = format!("{}.fd", ovmf.sha256);
        if let Some(cache) = cache_dir.as_deref()
            && let Some(cached) = read_cached_blob(cache, "ovmf", &fname, Some(&ovmf.sha256))
        {
            ovmf_images.push(cached);
            continue;
        }
        if is_http(&ovmf.url)
            && let Ok(fetched) = fetch_public_url(&ovmf.url, MAX_OVMF_BYTES, timeout)
            && sha256_hex(&fetched) == ovmf.sha256
        {
            if let Some(cache) = cache_dir.as_deref() {
                write_cached_blob(cache, "ovmf", &fname, &fetched);
            }
            ovmf_images.push(fetched);
        }
    }
}

pub(super) fn resolve_public_vceks(
    certs: &ReportCerts<'_>,
    (roots, time): (&TrustRoots, ChainTime),
    cache_dir: Option<&Path>,
    timeout: Duration,
) -> Vec<Vec<u8>> {
    resolve_vceks_from(
        DEFAULT_KDS_BASE_URL,
        certs,
        (roots, time),
        cache_dir,
        timeout,
    )
}

/// The VCEK certificates the AMD KDS at `kds_base_url` gives for the report. Best effort: a
/// failed lookup leaves the list empty and verification stops at `chain`, since the KDS
/// answers 404 or 429 for a chip it does not know as well as for an outage.
pub(super) fn resolve_vceks_from(
    kds_base_url: &str,
    certs: &ReportCerts<'_>,
    (roots, time): (&TrustRoots, ChainTime),
    cache_dir: Option<&Path>,
    timeout: Duration,
) -> Vec<Vec<u8>> {
    let Ok(parsed) = parse_report(certs.report) else {
        return Vec::new();
    };
    let chain = (certs.ask, certs.ark);
    if let Some(der) = certs.vcek
        && roots
            .roots()
            .iter()
            .any(|r| vcek_validates(&parsed, r.product, der, chain, (roots, time)))
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for cand in kds_vcek_candidates(kds_base_url, &parsed) {
        let key = format!("{}.der", sha256_hex(cand.url.as_bytes()));
        if let Some(cache) = cache_dir
            && let Some(cached) = read_cached_blob(cache, "vcek", &key, None)
            && vcek_validates(&parsed, cand.product, &cached, chain, (roots, time))
        {
            out.push(cached);
            return out;
        }
        // One outside its validity period is kept, so the refusal names the dates.
        let at = (roots, ChainTime::Recorded);
        if let Ok(der) = fetch_public_url(&cand.url, MAX_VCEK_BYTES, timeout)
            && vcek_validates(&parsed, cand.product, &der, chain, at)
        {
            if let Some(cache) = cache_dir {
                write_cached_blob(cache, "vcek", &key, &der);
            }
            out.push(der);
            return out;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hippius::Code;

    use super::super::test_support::{
        ApiMock, AttestedEnv, EXPIRED_VCEK_B64, b64_decode, sign_index_docs,
        sign_index_docs_at_seq, tlv,
    };
    use super::*;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture covers every manifest source and how each read fails"
    )]
    fn release_keys_index_derivation_and_manifest_fetching_cover_all_sources() {
        assert_eq!(tlv(0x04, &[0_u8; 130]).len(), 133);
        let fx = AttestedEnv::new("trust-io-1");
        assert!(load_release_key(&fx.release_pub_hex).is_ok());
        assert!(load_release_key(&format!("01{}", "00".repeat(31))).is_err());
        let pub_file = fx.dir.path().join("release.pub");
        assert!(load_release_key(pub_file.to_str().unwrap()).is_ok());
        let bad_pub = fx.dir.write("bad.pub", b"not-hex\n");
        assert!(load_release_key(bad_pub.to_str().unwrap()).is_err());
        assert!(load_release_key(fx.dir.path().join("missing.pub").to_str().unwrap()).is_err());

        assert_eq!(
            derive_index_and_head("https://example.com/a/index.json"),
            (
                "https://example.com/a/index.json".to_owned(),
                "https://example.com/a/index-head.json".to_owned(),
            )
        );
        assert_eq!(
            derive_index_and_head("http://example.com/a/custom.JSON"),
            (
                "http://example.com/a/custom.JSON".to_owned(),
                "http://example.com/a/index-head.json".to_owned(),
            )
        );
        assert_eq!(
            derive_index_and_head("https://example.com/a/"),
            (
                "https://example.com/a/index.json".to_owned(),
                "https://example.com/a/index-head.json".to_owned(),
            )
        );
        let (d_idx, d_hd) = derive_index_and_head(fx.dir.path().to_str().unwrap());
        assert!(d_idx.ends_with("/index.json") && d_hd.ends_with("/index-head.json"));
        let (f_idx, f_hd) = derive_index_and_head(fx.index_path.to_str().unwrap());
        assert_eq!(f_idx, fx.index_path.to_string_lossy());
        assert!(f_hd.ends_with("/index-head.json"));
        assert_eq!(
            derive_index_and_head(""),
            (String::new(), "./index-head.json".to_owned())
        );

        let timeout = Duration::from_secs(3);
        assert!(
            fetch_manifest_by_sha("http://127.0.0.1:9", "bad", None, timeout)
                .unwrap()
                .is_none()
        );
        assert!(
            fetch_manifest_by_sha(
                fx.dir.path().to_str().unwrap(),
                &"ff".repeat(32),
                None,
                timeout
            )
            .unwrap()
            .is_none()
        );
        let wrong_sha = "ee".repeat(32);
        fx.dir.write(&format!("badm/{wrong_sha}.json"), b"{}");
        assert!(
            fetch_manifest_by_sha(
                fx.dir.path().join("badm").to_str().unwrap(),
                &wrong_sha,
                None,
                timeout,
            )
            .is_err()
        );

        let m_bytes = fx.manifest_bytes.clone();
        let m_sha = fx.manifest_sha.clone();
        let broken_sha = "cd".repeat(32);
        let broken = broken_sha.clone();
        let api = ApiMock::start(Arc::new(move |_, target| {
            if target.ends_with(&format!("{m_sha}.json")) {
                (200, "application/json", m_bytes.clone())
            } else if target.ends_with(&format!("{broken}.json")) {
                (503, "text/plain", b"busy".to_vec())
            } else {
                (404, "text/plain", b"missing".to_vec())
            }
        }));
        // issue 147: only a 404 is a missing manifest; a failed fetch keeps its code.
        let busy = fetch_manifest_by_sha(&api.url(), &broken_sha, None, timeout).unwrap_err();
        assert_eq!(
            (busy.code(), busy.http_status()),
            (Code::Unavailable, Some(503))
        );
        let dead = fetch_manifest_by_sha("http://127.0.0.1:9", &broken_sha, None, timeout);
        assert_eq!(dead.unwrap_err().code(), Code::Unavailable);
        let cache = fx.dir.path().join("cache");
        assert!(
            fetch_manifest_by_sha(&api.url(), &"dd".repeat(32), Some(&cache), timeout)
                .unwrap()
                .is_none()
        );
        let got = fetch_manifest_by_sha(&api.url(), &fx.manifest_sha, Some(&cache), timeout)
            .unwrap()
            .unwrap();
        assert_eq!(got, fx.manifest_bytes);
        let cached = fetch_manifest_by_sha(
            "http://127.0.0.1:9",
            &fx.manifest_sha,
            Some(&cache),
            timeout,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cached, fx.manifest_bytes);
    }

    #[test]
    fn indexed_manifests_missing_ovmfs_and_vcek_resolution_cover_all_branches() {
        let fx = AttestedEnv::new("trust-io-2");
        let timeout = Duration::from_secs(3);
        let ovmf_bytes = fx.ovmf.clone();
        let ovmf_srv = ApiMock::start(Arc::new(move |_, _| {
            (200, "application/octet-stream", ovmf_bytes.clone())
        }));
        let mut m_val: serde_json::Value = serde_json::from_slice(&fx.manifest_bytes).unwrap();
        m_val["ovmf"]["url"] = format!("{}/ovmf.fd", ovmf_srv.url()).into();
        let m_http_bytes = serde_json::to_vec(&m_val).unwrap();
        let m_http_sha = sha256_hex(&m_http_bytes);
        let rev_sha = fx.manifest_sha.clone();
        let absent_sha = "ab".repeat(32);
        let (idx_b, hd_b, rel_key, _) = sign_index_docs(
            &fx.dir,
            &[m_http_sha.as_str(), absent_sha.as_str()],
            std::slice::from_ref(&rev_sha),
        );
        let rev_bytes = fx.manifest_bytes.clone();
        let m_srv_bytes = m_http_bytes;
        let m_srv_sha = m_http_sha.clone();
        let idx_srv = ApiMock::start(Arc::new(move |_, target| match target {
            "/index.json" => (200, "application/json", idx_b.clone()),
            "/index-head.json" => (200, "application/json", hd_b.clone()),
            "/err.json" => (500, "text/plain", b"boom".to_vec()),
            t if t.ends_with(&format!("{m_srv_sha}.json")) => {
                (200, "application/json", m_srv_bytes.clone())
            }
            t if t.ends_with(&format!("{rev_sha}.json")) => {
                (200, "application/json", rev_bytes.clone())
            }
            _ => (404, "text/plain", Vec::new()),
        }));
        let cache = fx.dir.path().join("idx-cache");
        let flags = TrustFlags {
            manifest_files: Vec::new(),
            pin_file: None,
            manifests: None,
            ovmf_files: Vec::new(),
            trust_index: None,
            release_keys: Vec::new(),
            index_head: None,
            index_max_age: None,
            no_index_max_age: false,
            index_min_seq: None,
            index_tofu: false,
            cache_dir: Some(cache),
            allow_unknown_kernel: false,
        };
        let keys = [rel_key];
        let u_idx = format!("{}/index.json", idx_srv.url());
        let u_hd = format!("{}/index-head.json", idx_srv.url());
        let u_err = format!("{}/err.json", idx_srv.url());
        let other_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let bad_key = [ReleaseKey::from_bytes(other_sk.verifying_key().as_bytes()).unwrap()];
        for bad in [
            (u_err.as_str(), "x", keys.as_slice()),
            (u_idx.as_str(), u_err.as_str(), keys.as_slice()),
            (u_idx.as_str(), u_hd.as_str(), bad_key.as_slice()),
        ] {
            assert!(
                load_indexed_manifests(
                    &flags,
                    (bad.0, bad.1, bad.2, true),
                    &mut Vec::new(),
                    None,
                    timeout
                )
                .is_err()
            );
        }
        check_index_max_age_and_legacy_floor(&fx, &u_idx, &u_hd, &keys, timeout);
        let tm = load_indexed_manifests(
            &flags,
            (&u_idx, &u_hd, &keys, true),
            &mut vec![b"other".to_vec()],
            Some(&m_http_sha),
            timeout,
        )
        .unwrap();
        assert!(tm.withdrawn_reason(&fx.manifest_sha, "00").is_some());
        check_ovmf_and_vcek_resolution(&fx, &tm, &m_http_sha, &flags, timeout);
    }

    fn check_index_max_age_and_legacy_floor(
        fx: &AttestedEnv,
        u_idx: &str,
        u_hd: &str,
        keys: &[ReleaseKey],
        timeout: Duration,
    ) {
        let empty_cache = fx.dir.path().join("empty-no-max-age");
        let mut no_age_empty = TrustFlags {
            manifest_files: Vec::new(),
            pin_file: None,
            manifests: None,
            ovmf_files: Vec::new(),
            trust_index: None,
            release_keys: Vec::new(),
            index_head: None,
            index_max_age: None,
            no_index_max_age: true,
            index_min_seq: None,
            index_tofu: false,
            cache_dir: Some(empty_cache),
            allow_unknown_kernel: false,
        };
        // issue 146: a flag combination that cannot work is `usage`, not a failed attestation.
        let refused = load_indexed_manifests(
            &no_age_empty,
            (u_idx, u_hd, keys, false),
            &mut Vec::new(),
            None,
            timeout,
        )
        .err()
        .unwrap();
        assert_eq!(refused.code(), hippius::Code::Usage);
        assert!(refused.hint().unwrap().contains("--index-tofu"));
        check_longer_max_age(fx, (u_idx, u_hd), keys, timeout);
        no_age_empty.index_tofu = true;
        drop(
            load_indexed_manifests(
                &no_age_empty,
                (u_idx, u_hd, keys, false),
                &mut Vec::new(),
                None,
                timeout,
            )
            .unwrap(),
        );
        check_legacy_floor_migration(fx, (u_idx, u_hd), keys, no_age_empty, timeout);
    }

    /// An `--index-max-age` over the default needs what `--no-index-max-age` needs, and the
    /// head's facts name the policy that let it through.
    fn check_longer_max_age(
        fx: &AttestedEnv,
        (u_idx, u_hd): (&str, &str),
        keys: &[ReleaseKey],
        timeout: Duration,
    ) {
        let default = manifest::DEFAULT_MAX_AGE_S;
        let seq5 = sign_index_docs_at_seq(&fx.dir, 0x21, 5, &[fx.manifest_sha.as_str()], &[]);
        let seq5_index = fx.dir.write("seq5.json", &seq5.0);
        let seq5_head = fx.dir.write("seq5-head.json", &seq5.1);
        let seq5_index = (
            seq5_index.to_str().unwrap(),
            seq5_head.to_str().unwrap(),
            std::slice::from_ref(&seq5.2),
            false,
        );
        let load_from = |index, name: &str, age, min_seq, tofu| {
            let flags = TrustFlags {
                manifest_files: Vec::new(),
                pin_file: None,
                manifests: None,
                ovmf_files: Vec::new(),
                trust_index: None,
                release_keys: Vec::new(),
                index_head: None,
                index_max_age: Some(age),
                no_index_max_age: false,
                index_min_seq: min_seq,
                index_tofu: tofu,
                cache_dir: Some(fx.dir.path().join(name)),
                allow_unknown_kernel: false,
            };
            load_indexed_manifests(&flags, index, &mut Vec::new(), None, timeout)
        };
        let load = |name: &str, age, min_seq, tofu| {
            load_from((u_idx, u_hd, keys, false), name, age, min_seq, tofu)
        };
        // A minimum of 1 is met by every head, so it is none.
        let refused = load("age-one", default + 1, Some(1), false).err().unwrap();
        assert_eq!(refused.code(), Code::Usage);
        let refused = load("age-none", default + 1, None, false).err().unwrap();
        assert_eq!(refused.code(), Code::Usage);
        let message = refused.message();
        assert!(
            message.starts_with("`--index-max-age` over 604800 seconds with an empty"),
            "{message}"
        );
        let known = load_from(seq5_index, "age-min", default + 1, Some(5), false).unwrap();
        let head = known.index_head().unwrap();
        assert_eq!((head.min_seq, head.first_use), (Some(5), false));
        for (name, age, min_seq, tofu, first_use) in [
            ("age-default", default, None, false, false),
            ("age-tofu", default + 1, None, true, true),
            // The cache now holds the head's seq.
            ("age-tofu", default + 1, None, false, false),
        ] {
            let loaded = load(name, age, min_seq, tofu).unwrap();
            let head = loaded.index_head().unwrap();
            assert_eq!(head.key_id, keys[0].id());
            assert_eq!(
                (head.max_age_s, head.min_seq, head.first_use),
                (Some(age), min_seq, first_use)
            );
        }
    }

    /// The floor file hipc 0.18 kept for the index at `location`.
    fn seed_location_floor(cache: &Path, location: &str, seq: u64, head_version: u8) {
        use std::os::unix::fs::PermissionsExt as _;

        let heads = cache.join("heads");
        std::fs::create_dir_all(&heads).unwrap();
        let file = heads.join(format!("{}.json", sha256_hex(location.as_bytes())));
        let floor = format!("{{\"seq\":{seq},\"head_version\":{head_version}}}\n");
        std::fs::write(&file, floor).unwrap();
        for (path, mode) in [(cache, 0o700), (&heads, 0o700), (&file, 0o600)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    fn check_legacy_floor_migration(
        fx: &AttestedEnv,
        (u_idx, u_hd): (&str, &str),
        keys: &[ReleaseKey],
        base_flags: TrustFlags,
        timeout: Duration,
    ) {
        let migrate_adv_cache = fx.dir.path().join("legacy-advance-cache");
        let mut migrate_flags = base_flags;
        migrate_flags.no_index_max_age = false;
        migrate_flags.index_tofu = false;
        migrate_flags.cache_dir = Some(migrate_adv_cache.clone());
        let (idx5, hd5, rk5, _) = super::super::test_support::sign_index_docs_at_seq(
            &fx.dir,
            0x11,
            5,
            &[fx.manifest_sha.as_str()],
            &[],
        );
        let idx5_path = fx.dir.write("idx5.json", &idx5);
        let hd5_path = fx.dir.write("hd5.json", &hd5);
        let idx5_loc = idx5_path.to_string_lossy().into_owned();
        let hd5_loc = hd5_path.to_string_lossy().into_owned();
        // Seed legacy floor at seq=2, load head at seq=5 (migrates 2 -> advances to 5), then rerun
        // at seq=5 while legacy seq=2 remains on disk (must NOT reject 2 < 5).
        seed_location_floor(&migrate_adv_cache, &idx5_loc, 2, 1);
        let keys5 = [rk5];
        for _ in 0..2 {
            drop(
                load_indexed_manifests(
                    &migrate_flags,
                    (&idx5_loc, &hd5_loc, &keys5, false),
                    &mut Vec::new(),
                    None,
                    timeout,
                )
                .unwrap(),
            );
        }
        let legacy_cache = fx.dir.path().join("legacy-floor-cache");
        seed_location_floor(&legacy_cache, u_idx, 99, 2);
        let legacy_flags = TrustFlags {
            manifest_files: Vec::new(),
            pin_file: None,
            manifests: None,
            ovmf_files: Vec::new(),
            trust_index: None,
            release_keys: Vec::new(),
            index_head: None,
            index_max_age: None,
            no_index_max_age: false,
            index_min_seq: None,
            index_tofu: false,
            cache_dir: Some(legacy_cache),
            allow_unknown_kernel: false,
        };
        // issue 146: recorded evidence of an older index is still refused against the floor
        // live runs keep, and the hint names a separate `--cache-dir`.
        let rolled_back = load_indexed_manifests(
            &legacy_flags,
            (u_idx, u_hd, keys, false),
            &mut Vec::new(),
            None,
            timeout,
        )
        .err()
        .unwrap();
        assert_eq!(rolled_back.code(), hippius::Code::Validation);
        assert!(rolled_back.hint().unwrap().contains("`--cache-dir`"));
        // issue 146: a cache directory that is a file is a local problem, not an attestation.
        let mut file_cache = legacy_flags;
        file_cache.cache_dir = Some(fx.dir.write("cache-is-a-file", b"x"));
        let not_dir = load_indexed_manifests(
            &file_cache,
            (u_idx, u_hd, keys, true),
            &mut Vec::new(),
            None,
            timeout,
        )
        .err()
        .unwrap();
        assert_eq!(not_dir.code(), hippius::Code::Usage);
        let default_cache_flags = TrustFlags {
            manifest_files: Vec::new(),
            pin_file: None,
            manifests: None,
            ovmf_files: Vec::new(),
            trust_index: None,
            release_keys: Vec::new(),
            index_head: None,
            index_max_age: None,
            no_index_max_age: false,
            index_min_seq: None,
            index_tofu: false,
            cache_dir: None,
            allow_unknown_kernel: false,
        };
        assert!(effective_cache_dir(&default_cache_flags).is_ok());
        assert_eq!(
            cache_dir_from_config(Path::new("config.toml")),
            PathBuf::from("./app-engine")
        );
    }

    fn check_ovmf_and_vcek_resolution(
        fx: &AttestedEnv,
        tm: &TrustedManifests,
        m_http_sha: &str,
        flags: &TrustFlags,
        timeout: Duration,
    ) {
        let tm_dead = TrustedManifests::pinned(
            std::slice::from_ref(&fx.manifest_sha),
            std::slice::from_ref(&fx.manifest_bytes),
        )
        .unwrap();
        let no_cache_flags = TrustFlags {
            manifest_files: Vec::new(),
            pin_file: None,
            manifests: None,
            ovmf_files: Vec::new(),
            trust_index: None,
            release_keys: Vec::new(),
            index_head: None,
            index_max_age: None,
            no_index_max_age: false,
            index_min_seq: None,
            index_tofu: false,
            cache_dir: None,
            allow_unknown_kernel: false,
        };
        // An unreachable image is skipped: only the one the verdict needs decides it.
        let mut none_found = Vec::new();
        let dead = (None, None);
        load_missing_ovmfs(&tm_dead, dead, &no_cache_flags, &mut none_found, timeout);
        assert_eq!(none_found, Vec::<Vec<u8>>::new());

        let mut ovmfs = Vec::new();
        load_missing_ovmfs(tm, (None, None), flags, &mut ovmfs, timeout);
        assert_eq!(ovmfs.len(), 1);
        load_missing_ovmfs(tm, (None, None), flags, &mut ovmfs, timeout);
        let mut from_cache = Vec::new();
        load_missing_ovmfs(
            tm,
            (Some(&"88".repeat(32)), Some(m_http_sha)),
            flags,
            &mut from_cache,
            timeout,
        );
        assert_eq!(from_cache.len(), 1);
        check_vcek_resolution(fx, flags.cache_dir.as_deref().unwrap(), timeout);
    }

    fn check_vcek_resolution(fx: &AttestedEnv, cache: &Path, timeout: Duration) {
        let report = fx.sign_report([0xaa; 64]);
        let ask = Some(fx.ask_der.clone());
        let ark = Some(fx.ark_der.clone());
        assert_eq!(
            resolve_public_vceks(
                &ReportCerts {
                    report: &[0_u8; 10],
                    vcek: &None,
                    ask: &ask,
                    ark: &ark
                },
                (&fx.roots, ChainTime::Recorded),
                None,
                timeout,
            )
            .len(),
            0
        );
        let inline = Some(fx.vcek_der.clone());
        assert_eq!(
            resolve_public_vceks(
                &ReportCerts {
                    report: &report,
                    vcek: &inline,
                    ask: &ask,
                    ark: &ark
                },
                (&fx.roots, ChainTime::Recorded),
                None,
                timeout,
            )
            .len(),
            0
        );
        // A fetched certificate outside its validity period is kept, so the verdict names the
        // dates.
        let expired = b64_decode(EXPIRED_VCEK_B64);
        let served = expired.clone();
        let kds = ApiMock::start(Arc::new(move |_, _| {
            (200, "application/octet-stream", served.clone())
        }));
        let missing = ReportCerts {
            report: &report,
            vcek: &None,
            ask: &ask,
            ark: &ark,
        };
        let live = (&fx.roots, ChainTime::live_now().unwrap());
        let fetched = resolve_vceks_from(&kds.url(), &missing, live, None, timeout);
        assert_eq!(fetched, [expired]);
        let dead = ApiMock::start(Arc::new(|_, _| (404, "text/plain", Vec::new())));
        assert_eq!(
            resolve_vceks_from(
                &dead.url(),
                &ReportCerts {
                    report: &report,
                    vcek: &None,
                    ask: &ask,
                    ark: &ark
                },
                (&fx.roots, ChainTime::Recorded),
                None,
                timeout,
            )
            .len(),
            0
        );
        let vcek_der = fx.vcek_der.clone();
        let kds = ApiMock::start(Arc::new(move |_, _| {
            (200, "application/octet-stream", vcek_der.clone())
        }));
        let fetched = resolve_vceks_from(
            &kds.url(),
            &ReportCerts {
                report: &report,
                vcek: &None,
                ask: &ask,
                ark: &ark,
            },
            (&fx.roots, ChainTime::Recorded),
            Some(cache),
            timeout,
        );
        assert_eq!(fetched.len(), 1);

        let parsed = parse_report(&report).unwrap();
        let pub_cand = &kds_vcek_candidates(DEFAULT_KDS_BASE_URL, &parsed)[0];
        let pub_key = format!("{}.der", sha256_hex(pub_cand.url.as_bytes()));
        write_cached_blob(cache, "vcek", &pub_key, &fx.vcek_der);
        let cached = resolve_public_vceks(
            &ReportCerts {
                report: &report,
                vcek: &None,
                ask: &ask,
                ark: &ark,
            },
            (&fx.roots, ChainTime::Recorded),
            Some(cache),
            timeout,
        );
        assert_eq!(cached.len(), 1);
    }
}
