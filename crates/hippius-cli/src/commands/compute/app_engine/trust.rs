//! Unauthenticated trust-source resolution (`--manifest-file`, `--pin-file`, `--trust-index`,
//! `--ovmf-file`, `--cache-dir`, and AMD KDS) for `verify` and `verify-quote`.

use std::time::Duration;

use hippius::app_verify::{
    DEFAULT_KDS_BASE_URL, MAX_OVMF_BYTES, ReleaseKey, TrustRoots, TrustedManifest,
    TrustedManifests, manifest, parse_pin_file,
};
use hippius::{Error, Result, phrase, sha256_hex};
use serde_json::Value;

use super::dry_run::outside;
use super::trust_io::{
    ReportCerts, derive_index_and_head, effective_cache_dir, fetch_manifest_by_sha,
    load_indexed_manifests, load_missing_ovmfs, load_release_key, resolve_public_vceks,
    validation_err,
};
use crate::cli::TrustFlags;
use crate::commands::Input;
use crate::context::Context;

/// Hints extracted from an unverified evidence or quote envelope to pre-warm trust material.
pub(super) struct TrustHint<'a> {
    pub(super) manifest_sha: Option<&'a str>,
    pub(super) verity_root: Option<&'a str>,
    pub(super) certs: Option<ReportCerts<'a>>,
}

/// Validated local trust configuration prepared before `--dry-run` or network calls.
#[derive(Debug)]
pub(super) struct PreparedTrust<'a> {
    flags: &'a TrustFlags,
    local_manifests: Vec<Vec<u8>>,
    ovmf_images: Vec<Vec<u8>>,
    mode: PreparedMode,
}

#[derive(Debug)]
enum PreparedMode {
    Pinned(Vec<String>),
    Index {
        index_loc: String,
        head_loc: String,
        keys: Vec<ReleaseKey>,
        live: bool,
    },
}

/// Loaded manifests, OVMF images, and fetched VCEK certificates ready for `verify`.
pub(super) struct LoadedTrust {
    pub(super) manifests: TrustedManifests,
    pub(super) ovmf_images: Vec<Vec<u8>>,
    pub(super) fetched_vceks: Vec<Vec<u8>>,
}

impl<'a> PreparedTrust<'a> {
    /// Reads and validates local files and trust flags before `--dry-run` or network I/O.
    pub(super) fn prepare(flags: &'a TrustFlags, live: bool) -> Result<Self> {
        let mut local_manifests = Vec::new();
        for path in &flags.manifest_files {
            let input = Input {
                path,
                flag: "--manifest-file",
                what: "manifest",
            };
            let bytes = input.read_file(manifest::MAX_MANIFEST_BYTES as u64)?;
            TrustedManifest::parse(&bytes).map_err(|why| {
                Error::usage(
                    format!("invalid manifest in {}: {why}", input.name()),
                    "pass `--manifest-file` a valid `hippius.app-image-manifest.v1` JSON file",
                )
            })?;
            local_manifests.push(bytes);
        }
        if let Some(base) = &flags.manifests
            && !base.starts_with("https://")
            && !base.starts_with("http://")
            && !std::path::Path::new(base).is_dir()
        {
            return Err(Error::usage(
                format!("`--manifests` {} is not a directory", phrase::quote(base)),
                "pass `--manifests` a directory of `<sha256>.json` manifests, or an http(s) URL",
            ));
        }
        let mut ovmf_images = Vec::new();
        for path in &flags.ovmf_files {
            let input = Input {
                path,
                flag: "--ovmf-file",
                what: "OVMF firmware image",
            };
            ovmf_images.push(input.read_file(MAX_OVMF_BYTES as u64)?);
        }
        let mode = if let Some(index_raw) = &flags.trust_index {
            if flags.release_keys.is_empty() {
                return Err(Error::usage(
                    "`--trust-index` requires at least one `--release-key`",
                    "pass `--release-key <64-hex-pubkey-or-file>` for the trusted release signer",
                ));
            }
            let keys = flags
                .release_keys
                .iter()
                .map(|raw| load_release_key(raw))
                .collect::<Result<Vec<_>>>()?;
            let (index_loc, default_head) = derive_index_and_head(index_raw);
            let head_loc = flags.index_head.clone().unwrap_or(default_head);
            PreparedMode::Index {
                index_loc,
                head_loc,
                keys,
                live,
            }
        } else if let Some(pin_path) = &flags.pin_file {
            let input = Input {
                path: pin_path,
                flag: "--pin-file",
                what: "pin list",
            };
            let text = input.read_text(64 * 1024)?;
            let pins = parse_pin_file(&text).map_err(|why| {
                Error::usage(
                    format!("invalid pin list in {}: {why}", input.name()),
                    "list one 64-character hex manifest SHA-256 digest per line in `--pin-file`",
                )
            })?;
            PreparedMode::Pinned(pins)
        } else if !local_manifests.is_empty() {
            let pins = local_manifests.iter().map(|b| sha256_hex(b)).collect();
            PreparedMode::Pinned(pins)
        } else {
            return Err(Error::usage(
                "no manifest trust source was given",
                "pass `--manifest-file <path>` (or `--pin-file <path>`), or `--trust-index <url|path> --release-key <hex|path>`",
            ));
        };
        Ok(Self {
            flags,
            local_manifests,
            ovmf_images,
            mode,
        })
    }

    /// The public reads [`PreparedTrust::load`] may send, in order, for a dry run: the index
    /// and its head, the manifests, the OVMF images no `--ovmf-file` gives, and the AMD KDS
    /// VCEK. A file path is read, not sent; a blob already in `--cache-dir` is not read again.
    pub(super) fn dry_run_reads(&self, ctx: &Context<'_>) -> Vec<Value> {
        let get = |url: String| outside(ctx, "GET", &url, Value::Null);
        let is_http = |loc: &str| loc.starts_with("https://") || loc.starts_with("http://");
        let mut reads = Vec::new();
        let manifest_base = match &self.mode {
            PreparedMode::Index {
                index_loc,
                head_loc,
                ..
            } => {
                reads.extend(
                    [index_loc, head_loc]
                        .into_iter()
                        .filter(|loc| is_http(loc))
                        .map(|loc| get(loc.clone())),
                );
                let beside_index = index_loc.rsplit_once('/').map_or(".", |(b, _)| b);
                Some(self.flags.manifests.as_deref().unwrap_or(beside_index))
            }
            PreparedMode::Pinned(_) => self.flags.manifests.as_deref(),
        };
        if let Some(base) = manifest_base.filter(|b| is_http(b)) {
            let base = base.trim_end_matches('/');
            reads.push(get(format!(
                "{base}/<each trusted manifest's SHA-256>.json"
            )));
        }
        if self.ovmf_images.is_empty() {
            reads.push(get("<the OVMF `url` of the matching manifest>".to_owned()));
        }
        reads.push(get(format!(
            "{DEFAULT_KDS_BASE_URL}/vcek/v1/<the chip's product, id and TCB, when the evidence carries no VCEK>"
        )));
        reads
    }

    /// Resolves manifests, OVMF images, and VCEK certificates for a specific evidence/quote blob.
    pub(super) fn load(
        self,
        timeout: Duration,
        hint: &TrustHint<'_>,
        roots: &TrustRoots,
    ) -> Result<LoadedTrust> {
        let cache_dir = effective_cache_dir(self.flags).ok();
        let mut available = self.local_manifests;
        let manifests = match &self.mode {
            PreparedMode::Pinned(pins) => {
                for pin in pins {
                    if !available.iter().any(|b| sha256_hex(b) == *pin)
                        && let Some(base) = &self.flags.manifests
                        && let Some(bytes) =
                            fetch_manifest_by_sha(base, pin, cache_dir.as_deref(), timeout)?
                    {
                        available.push(bytes);
                    }
                }
                TrustedManifests::pinned(pins, &available).map_err(validation_err)?
            }
            PreparedMode::Index {
                index_loc,
                head_loc,
                keys,
                live,
            } => load_indexed_manifests(
                self.flags,
                (index_loc, head_loc, keys, *live),
                &mut available,
                hint.manifest_sha,
                timeout,
            )?,
        };
        let mut ovmf_images = self.ovmf_images;
        let wanted = (hint.verity_root, hint.manifest_sha);
        load_missing_ovmfs(&manifests, wanted, self.flags, &mut ovmf_images, timeout);
        let fetched_vceks = match &hint.certs {
            Some(certs) => resolve_public_vceks(certs, roots, cache_dir.as_deref(), timeout),
            None => Vec::new(),
        };
        Ok(LoadedTrust {
            manifests,
            ovmf_images,
            fetched_vceks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::AttestedEnv;
    use super::*;

    fn empty_flags() -> TrustFlags {
        TrustFlags {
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
        }
    }

    #[test]
    fn prepare_and_load_validate_all_trust_modes_and_error_paths() {
        let fx = AttestedEnv::new("trust");
        let timeout = Duration::from_secs(2);
        let hint = TrustHint {
            manifest_sha: None,
            verity_root: None,
            certs: None,
        };

        assert!(PreparedTrust::prepare(&empty_flags(), false).is_err());

        let bad_manifest = fx.dir.write("bad-manifest.json", b"{}");
        let mut f_bad_m = empty_flags();
        f_bad_m.manifest_files = vec![bad_manifest];
        assert!(PreparedTrust::prepare(&f_bad_m, false).is_err());

        let mut f_no_rk = empty_flags();
        f_no_rk.trust_index = Some(fx.index_path.to_string_lossy().into_owned());
        assert!(PreparedTrust::prepare(&f_no_rk, false).is_err());

        let bad_pins = fx.dir.write("bad-pins.txt", b"not-a-sha\n");
        let mut f_bad_p = empty_flags();
        f_bad_p.pin_file = Some(bad_pins);
        assert!(PreparedTrust::prepare(&f_bad_p, false).is_err());

        let wrong_pin = "cc".repeat(32);
        let pins_file = fx
            .dir
            .write("wrong-pins.txt", format!("{wrong_pin}\n").as_bytes());
        fx.dir.write(&format!("tampered/{wrong_pin}.json"), b"{}");
        let mut f_tampered = empty_flags();
        f_tampered.pin_file = Some(pins_file.clone());
        f_tampered.manifests = Some(
            fx.dir
                .path()
                .join("tampered")
                .to_string_lossy()
                .into_owned(),
        );
        assert!(
            PreparedTrust::prepare(&f_tampered, false)
                .unwrap()
                .load(timeout, &hint, &fx.roots)
                .is_err()
        );

        // issue 147: a `--manifests` directory that does not exist is `usage`.
        let mut f_no_dir = empty_flags();
        f_no_dir.manifest_files = vec![fx.manifest_path.clone()];
        f_no_dir.manifests = Some(fx.dir.path().join("nowhere").to_string_lossy().into_owned());
        let no_dir = PreparedTrust::prepare(&f_no_dir, false).unwrap_err();
        assert_eq!(no_dir.code(), hippius::Code::Usage);
        f_no_dir.manifests = Some("https://example.invalid/manifests".to_owned());
        assert!(PreparedTrust::prepare(&f_no_dir, false).is_ok());
        f_no_dir.manifests = Some("http://example.invalid/manifests".to_owned());
        assert!(PreparedTrust::prepare(&f_no_dir, false).is_ok());

        let mut f_missing_pin = empty_flags();
        f_missing_pin.pin_file = Some(pins_file);
        assert!(
            PreparedTrust::prepare(&f_missing_pin, false)
                .unwrap()
                .load(timeout, &hint, &fx.roots)
                .is_err()
        );

        let mut f_missing_idx = empty_flags();
        f_missing_idx.trust_index = Some(
            fx.dir
                .path()
                .join("nope.json")
                .to_string_lossy()
                .into_owned(),
        );
        f_missing_idx.release_keys = vec![fx.release_pub_hex.clone()];
        assert!(
            PreparedTrust::prepare(&f_missing_idx, false)
                .unwrap()
                .load(timeout, &hint, &fx.roots)
                .is_err()
        );

        let mut f_ok = empty_flags();
        f_ok.manifest_files = vec![fx.manifest_path.clone()];
        f_ok.ovmf_files = vec![fx.ovmf_path.clone()];
        let loaded = PreparedTrust::prepare(&f_ok, false)
            .unwrap()
            .load(timeout, &hint, &fx.roots)
            .unwrap();
        assert_eq!(loaded.ovmf_images.len(), 1);
    }
}
