//! Helper functions for [`super`] unauthenticated trust loading (index verification, manifest
//! fetching, OVMF caching, and AMD KDS VCEK resolution).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use hippius::app_verify::{
    DEFAULT_KDS_BASE_URL, HeadPolicy, MAX_OVMF_BYTES, MAX_VCEK_BYTES, ReleaseKey, TrustRoots,
    TrustedManifest, TrustedManifests, VerifiedHead, VerifiedIndex, fetch_public_url, hex32,
    is_unset_hint, kds_vcek_candidates, load_cached_head_state, manifest, parse_report,
    read_cached_blob, store_cached_head_state, unix_now_secs, vcek_validates,
    verify_index_with_head, write_cached_blob,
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

pub(super) fn validation_err(why: &str) -> Error {
    Error::new(
        Failure::Validation,
        format!("cannot verify trust material: {}", phrase::quote(why)),
    )
}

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
        fetch_public_url(loc, limit, timeout).map_err(|why| {
            Error::new(
                Failure::Unavailable,
                format!("cannot fetch {what}: {}", phrase::quote(&why)),
            )
        })
    } else {
        Input {
            path: Path::new(loc),
            flag,
            what,
        }
        .read_file(limit as u64)
    }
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
        let Ok(b) = fetch_public_url(&url, manifest::MAX_MANIFEST_BYTES, timeout) else {
            return Ok(None);
        };
        b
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
        return Err(validation_err(&format!(
            "manifest {fname} does not hash to {sha}"
        )));
    }
    if let Some(cache) = cache_dir {
        write_cached_blob(cache, "manifests", &fname, &bytes);
    }
    Ok(Some(bytes))
}

pub(super) fn load_indexed_manifests(
    flags: &TrustFlags,
    (index_loc, head_loc, keys, live): (&str, &str, &[ReleaseKey], bool),
    available: &mut Vec<Vec<u8>>,
    hint_sha: Option<&str>,
    timeout: Duration,
) -> Result<TrustedManifests> {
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
    let (min_seq, min_head_version) = flags
        .cache_dir
        .as_deref()
        .map_or((0, 0), |c| load_cached_head_state(c, index_loc));
    let max_age_s = flags
        .index_max_age
        .or_else(|| live.then_some(manifest::DEFAULT_MAX_AGE_S));
    let now = if max_age_s.is_some() {
        Some(unix_now_secs().map_err(Error::internal)?)
    } else {
        None
    };
    let policy = HeadPolicy {
        min_seq,
        now,
        max_age_s,
        min_head_version,
    };
    let (verified_idx, verified_head): (VerifiedIndex, VerifiedHead) =
        verify_index_with_head(&index_bytes, &head_bytes, keys, policy)
            .map_err(|e| validation_err(&e))?;
    if let Some(cache) = flags.cache_dir.as_deref() {
        store_cached_head_state(
            cache,
            index_loc,
            verified_head.seq,
            verified_head.head_version,
        );
    }
    let manifest_base = flags.manifests.clone().unwrap_or_else(|| {
        index_loc
            .rsplit_once('/')
            .map_or_else(|| ".".to_owned(), |(b, _)| b.to_owned())
    });
    if let Some(h) =
        hint_sha.filter(|h| !is_unset_hint(h) && verified_idx.manifests.iter().any(|m| m == *h))
        && !available.iter().any(|b| sha256_hex(b) == h)
        && let Some(b) =
            fetch_manifest_by_sha(&manifest_base, h, flags.cache_dir.as_deref(), timeout)?
    {
        available.push(b);
    }
    for sha in verified_idx.manifests.iter().rev() {
        if !available.iter().any(|b| sha256_hex(b) == *sha)
            && let Some(b) =
                fetch_manifest_by_sha(&manifest_base, sha, flags.cache_dir.as_deref(), timeout)?
        {
            available.push(b);
        }
    }
    let mut withdrawn = BTreeMap::new();
    for rev in &verified_head.revoked {
        let root = fetch_manifest_by_sha(&manifest_base, rev, flags.cache_dir.as_deref(), timeout)
            .ok()
            .flatten()
            .and_then(|b| TrustedManifest::parse(&b).ok())
            .map(|m| m.manifest.rootfs.verity_root);
        withdrawn.insert(rev.clone(), root);
    }
    TrustedManifests::from_index_available(&verified_idx, available)
        .map(|tm| tm.with_withdrawn(verified_head.seq, withdrawn))
        .map_err(|e| validation_err(&e))
}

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
    for ovmf in needed {
        if ovmf_images.iter().any(|b| sha256_hex(b) == ovmf.sha256) {
            continue;
        }
        let fname = format!("{}.fd", ovmf.sha256);
        if let Some(cache) = flags.cache_dir.as_deref()
            && let Some(cached) = read_cached_blob(cache, "ovmf", &fname, Some(&ovmf.sha256))
        {
            ovmf_images.push(cached);
            continue;
        }
        if is_http(&ovmf.url)
            && let Ok(fetched) = fetch_public_url(&ovmf.url, MAX_OVMF_BYTES, timeout)
            && sha256_hex(&fetched) == ovmf.sha256
        {
            if let Some(cache) = flags.cache_dir.as_deref() {
                write_cached_blob(cache, "ovmf", &fname, &fetched);
            }
            ovmf_images.push(fetched);
        }
    }
}

pub(super) fn resolve_public_vceks(
    certs: &ReportCerts<'_>,
    roots: &TrustRoots,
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
            .any(|r| vcek_validates(&parsed, r.product, der, chain, roots))
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for cand in kds_vcek_candidates(DEFAULT_KDS_BASE_URL, &parsed) {
        let key = format!("{}.der", sha256_hex(cand.url.as_bytes()));
        if let Some(cache) = cache_dir
            && let Some(cached) = read_cached_blob(cache, "vcek", &key, None)
            && vcek_validates(&parsed, cand.product, &cached, chain, roots)
        {
            out.push(cached);
            return out;
        }
        if let Ok(der) = fetch_public_url(&cand.url, MAX_VCEK_BYTES, timeout)
            && vcek_validates(&parsed, cand.product, &der, chain, roots)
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
