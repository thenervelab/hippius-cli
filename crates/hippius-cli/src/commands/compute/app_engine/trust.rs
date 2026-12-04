//! Unauthenticated trust-source resolution (`--manifest-file`, `--pin-file`, `--trust-index`,
//! `--ovmf-file`, `--cache-dir`, and AMD KDS) for `verify` and `verify-quote`.

use std::time::Duration;

use hippius::app_verify::{
    MAX_OVMF_BYTES, ReleaseKey, TrustRoots, TrustedManifest, TrustedManifests, manifest,
    parse_pin_file,
};
use hippius::{Error, Result, sha256_hex};

use super::trust_io::{
    ReportCerts, derive_index_and_head, fetch_manifest_by_sha, load_indexed_manifests,
    load_missing_ovmfs, load_release_key, resolve_public_vceks, validation_err,
};
use crate::cli::TrustFlags;
use crate::commands::Input;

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

    /// Resolves manifests, OVMF images, and VCEK certificates for a specific evidence/quote blob.
    pub(super) fn load(
        self,
        timeout: Duration,
        hint: &TrustHint<'_>,
        roots: &TrustRoots,
    ) -> Result<LoadedTrust> {
        let mut available = self.local_manifests;
        let manifests = match &self.mode {
            PreparedMode::Pinned(pins) => {
                for pin in pins {
                    if !available.iter().any(|b| sha256_hex(b) == *pin)
                        && let Some(base) = &self.flags.manifests
                        && let Some(bytes) = fetch_manifest_by_sha(
                            base,
                            pin,
                            self.flags.cache_dir.as_deref(),
                            timeout,
                        )?
                    {
                        available.push(bytes);
                    }
                }
                TrustedManifests::pinned(pins, &available).map_err(|e| validation_err(&e))?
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
        load_missing_ovmfs(
            &manifests,
            (hint.verity_root, hint.manifest_sha),
            self.flags,
            &mut ovmf_images,
            timeout,
        );
        let fetched_vceks = match &hint.certs {
            Some(certs) => {
                resolve_public_vceks(certs, roots, self.flags.cache_dir.as_deref(), timeout)
            }
            None => Vec::new(),
        };
        Ok(LoadedTrust {
            manifests,
            ovmf_images,
            fetched_vceks,
        })
    }
}
