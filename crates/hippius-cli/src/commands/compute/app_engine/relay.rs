//! Authenticated console-API relay loader (`APP_ENGINE_MANIFEST`, `APP_ENGINE_MANIFEST_ARTEFACT`,
//! `APP_ENGINE_KDS`) pinned to Hippius release key `v1` and embedded AMD roots.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use hippius::app_verify::{
    CertExtension, ChainTime, Channel, DEFAULT_EVIDENCE_PORT, Evidence, EvidenceBytes,
    ExpectedCompose, HeadPolicy, IndexHeadFacts, MAX_OVMF_BYTES, MAX_VCEK_BYTES, NonceSource,
    PINNED_RELEASE_KEY_V1_HEX, RaTlsChannel, RaTlsEvidenceFetch, ReleaseKey, SpkiSource,
    TrustRoots, TrustedManifest, TrustedManifests, Verdict, VerifiedHead, VerifiedIndex,
    VerifyInput, builtin_kernel_table, check_and_advance_head_floor, is_unset_hint,
    kds_vcek_candidates, manifest, parse_report, ratls, read_cached_blob, unix_now_secs,
    vcek_validates, verify, verify_index_with_head, verity_root_from_cmdline, write_cached_blob,
};
use hippius::routes::compute;
use hippius::{Client, ConfigFile, Error, Request, Result, phrase, sha256_hex};

use super::trust_io::{head_floor_error, validation_err};
use super::unavailable_hint;
use super::verdict::require_channel_bound_app;
use super::verify::transport_err;
use super::{APPS_LIST_COMMAND, Compose};
use crate::context::Context;

/// Pinned trust roots, release keys, and RA-TLS parameters for authenticated App Engine commands.
#[derive(Debug)]
pub(super) struct RelayConfig {
    pub(super) release_keys: Vec<ReleaseKey>,
    pub(super) roots: TrustRoots,
    pub(super) evidence_port: u16,
    pub(super) poll_gap: Duration,
    pub(super) pre_keep_pause: Duration,
    pub(super) config_path: Option<PathBuf>,
}

impl RelayConfig {
    /// Production configuration: pinned release key `v1`, embedded AMD roots, and `:9443`.
    pub(super) fn production() -> Result<Self> {
        let key = ReleaseKey::from_hex(PINNED_RELEASE_KEY_V1_HEX).map_err(Error::internal)?;
        Ok(Self {
            release_keys: vec![key],
            roots: TrustRoots::amd_builtin(),
            evidence_port: DEFAULT_EVIDENCE_PORT,
            poll_gap: ratls::DEFAULT_POLL_GAP,
            pre_keep_pause: ratls::DEFAULT_PRE_KEEP_PAUSE,
            config_path: None,
        })
    }

    pub(super) fn load_client(&self, ctx: &Context<'_>) -> Result<Client> {
        match &self.config_path {
            Some(path) => ctx.authed_client(&ConfigFile::load(path.clone())?),
            None => ctx.load_authed_client(),
        }
    }

    pub(super) fn head_cache_dir(&self) -> Result<PathBuf> {
        let cfg_file = match &self.config_path {
            Some(path) => path.clone(),
            None => crate::context::config_path()?,
        };
        let parent = match cfg_file.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => std::path::Path::new("."),
        };
        Ok(parent.join("app-engine"))
    }
}

pub(super) fn app_request(vm_id: &str) -> Request {
    Request::to(&compute::APP_ENGINE_APP, [&vm_id])
        .about(format!("get the app `{vm_id}`"))
        .listed_by(APPS_LIST_COMMAND)
}

/// The app's public IP address, or `None` before the VM has one.
pub(super) fn public_ip(app: &compute::App) -> Result<Option<IpAddr>> {
    let given = app.public_ip.as_deref().filter(|ip| !ip.is_empty());
    let parse = |ip: &str| {
        ip.parse().map_err(|_| {
            let shown = phrase::quote(ip);
            Error::internal(format!(
                "the app document's `public_ip` {shown} is not an IP address"
            ))
        })
    };
    given.map(parse).transpose()
}

pub(super) fn index_request() -> Request {
    Request::to(&compute::APP_ENGINE_MANIFEST, [&"index.json"])
        .about("get the App Engine release index")
}

pub(super) fn head_request() -> Request {
    Request::to(&compute::APP_ENGINE_MANIFEST, [&"index-head.json"])
        .about("get the App Engine release index head")
}

/// The lowest `guest_release` the relay commands accept: the one `--min-guest-release`
/// gives, or, by default, the newest one the signed index lists for each image, so a release
/// published for another image does not refuse a VM that has no upgrade to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GuestFloor {
    /// `--min-guest-release`.
    pub(super) given: Option<u64>,
    /// The newest release the index lists for each image.
    pub(super) newest: BTreeMap<String, u64>,
    /// With `given`: an indexed manifest could not be read, so `newest` may lack a release.
    pub(super) partial: bool,
}

impl GuestFloor {
    /// The floor for a VM attested to run `image`. An image the index does not list (or
    /// none, when attestation stopped before the manifest) gets the newest release of any.
    pub(super) fn for_image(&self, image: Option<&str>) -> u64 {
        let of_image = || image.and_then(|i| self.newest.get(i)).copied();
        let of_any = || self.newest.values().copied().max().unwrap_or(0);
        self.given.or_else(of_image).unwrap_or_else(of_any)
    }

    /// The warning for a `--min-guest-release` below the newest release the index lists for
    /// the attested `image`, or for one that could not be compared with every listed release.
    pub(super) fn behind_warning(&self, image: Option<&str>) -> Option<String> {
        let (given, image) = (self.given?, image?);
        if let Some(newest) = self.newest.get(image).filter(|newest| **newest > given) {
            return Some(format!(
                "`--min-guest-release {given}` is below `{newest}`, the newest release the signed index lists for `{image}`"
            ));
        }
        self.partial.then(|| {
            format!(
                "`--min-guest-release {given}` was not compared with every release the signed index lists for `{image}`, since a listed manifest could not be read"
            )
        })
    }
}

/// Warmed signed release index and in-memory manifest / OVMF / VCEK caches.
pub(super) struct RelayWarm {
    pub(super) index: VerifiedIndex,
    pub(super) head: VerifiedHead,
    manifests: BTreeMap<String, Vec<u8>>,
    ovmfs: BTreeMap<String, Vec<u8>>,
    vceks: BTreeMap<String, Vec<u8>>,
    /// Where manifests are kept by SHA-256 between runs: the head floor's directory.
    cache_dir: PathBuf,
}

impl RelayWarm {
    /// Fetches and verifies `index.json` and `index-head.json` under `cfg.release_keys`, enforcing
    /// and advancing the persisted per-release-key `(seq, head_version)` floor.
    pub(super) fn fetch_index(
        ctx: &Context<'_>,
        client: &Client,
        cfg: &RelayConfig,
    ) -> Result<Self> {
        let cache_dir = cfg.head_cache_dir()?;
        let idx_bytes = ctx
            .send(client, &index_request())
            .map_err(unavailable_hint)?
            .into_bytes();
        let head_bytes = ctx
            .send(client, &head_request())
            .map_err(unavailable_hint)?
            .into_bytes();
        let now = unix_now_secs().map_err(Error::internal)?;
        let policy = HeadPolicy {
            min_seq: 0,
            now: Some(now),
            max_age_s: Some(manifest::DEFAULT_MAX_AGE_S),
            min_head_version: 0,
        };
        let (index, head) =
            verify_index_with_head(&idx_bytes, &head_bytes, &cfg.release_keys, policy)
                .map_err(validation_err)?;
        check_and_advance_head_floor(
            &cache_dir,
            "HIPPIUS_CONFIG",
            &head.key_id,
            head.seq,
            head.head_version,
        )
        .map_err(|e| head_floor_error(e, None))?;
        Ok(Self {
            index,
            head,
            manifests: BTreeMap::new(),
            ovmfs: BTreeMap::new(),
            vceks: BTreeMap::new(),
            cache_dir,
        })
    }

    /// Resolves the effective minimum `guest_release`: `override_min` when explicitly supplied,
    /// else the highest `guest_release` of each image across every active (non-revoked)
    /// manifest in the verified release index, failing closed if any active manifest is
    /// missing or invalid: a manifest this build cannot parse needs a newer `hippius` first.
    /// With `override_min` the newest releases decide only [`GuestFloor::behind_warning`], so
    /// the first manifest that cannot be read ends the reads, the newest first, and the
    /// warning says so.
    pub(super) fn resolve_min_guest_release(
        &mut self,
        ctx: &Context<'_>,
        client: &Client,
        override_min: Option<u64>,
    ) -> Result<GuestFloor> {
        let shas: Vec<String> = self.index.manifests.clone();
        let mut newest = BTreeMap::new();
        let mut partial = false;
        for sha in shas.iter().rev() {
            match self.indexed_release(ctx, client, sha) {
                Ok((image, listed)) => {
                    let release = newest.entry(image).or_insert(0);
                    *release = listed.max(*release);
                }
                Err(_) if override_min.is_some() => {
                    partial = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(GuestFloor {
            given: override_min,
            newest,
            partial,
        })
    }

    /// The image and `guest_release` of the indexed manifest `sha`.
    fn indexed_release(
        &mut self,
        ctx: &Context<'_>,
        client: &Client,
        sha: &str,
    ) -> Result<(String, u64)> {
        let Some(bytes) = self.ensure_manifest(ctx, client, sha)? else {
            return Err(validation_err(format!(
                "indexed manifest `{sha}` is unavailable on the manifest relay"
            )));
        };
        let parsed = TrustedManifest::parse(&bytes).map_err(|e| {
            validation_err(format!("indexed manifest `{sha}` failed validation: {e}"))
        })?;
        Ok((parsed.manifest.image, parsed.manifest.guest_release))
    }

    /// Pre-warms the newest indexed manifest and its OVMF image before opening `:9443`.
    pub(super) fn warm_latest(&mut self, ctx: &Context<'_>, client: &Client) -> Result<()> {
        if let Some(latest) = self.index.manifests.last().cloned()
            && let Some(bytes) = self.ensure_manifest(ctx, client, &latest)?
            && let Ok(tm) = TrustedManifest::parse(&bytes)
        {
            let _ = self.ensure_ovmf(ctx, client, &tm.manifest.ovmf.sha256)?;
        }
        Ok(())
    }

    pub(super) fn ensure_manifest(
        &mut self,
        ctx: &Context<'_>,
        client: &Client,
        sha: &str,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(existing) = self.manifests.get(sha) {
            return Ok(Some(existing.clone()));
        }
        let name = format!("{sha}.json");
        // A manifest is named by its SHA-256, which the read checks, so one fetched by an
        // earlier run is used as it is.
        if let Some(cached) = read_cached_blob(&self.cache_dir, "manifests", &name, Some(sha)) {
            self.manifests.insert(sha.to_owned(), cached.clone());
            return Ok(Some(cached));
        }
        let req = Request::to(&compute::APP_ENGINE_MANIFEST, [&name])
            .about(format!("get the App Engine manifest `{name}`"));
        let resp = match ctx.send(client, &req) {
            Ok(r) => r,
            Err(e) if e.http_status() == Some(404) => return Ok(None),
            Err(e) => return Err(unavailable_hint(e)),
        };
        let bytes = resp.into_bytes();
        if bytes.len() > manifest::MAX_MANIFEST_BYTES
            || !sha256_hex(&bytes).eq_ignore_ascii_case(sha)
        {
            return Err(validation_err(format!(
                "relayed manifest {name} does not hash to {sha}"
            )));
        }
        write_cached_blob(&self.cache_dir, "manifests", &name, &bytes);
        self.manifests.insert(sha.to_owned(), bytes.clone());
        Ok(Some(bytes))
    }

    pub(super) fn ensure_ovmf(
        &mut self,
        ctx: &Context<'_>,
        client: &Client,
        sha: &str,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(existing) = self.ovmfs.get(sha) {
            return Ok(Some(existing.clone()));
        }
        let req = Request::to(&compute::APP_ENGINE_MANIFEST_ARTEFACT, [&sha])
            .accept("*/*")
            .about(format!("get the OVMF boot artefact `{sha}`"));
        let resp = match ctx.send(client, &req) {
            Ok(r) => r,
            Err(e) if e.http_status() == Some(404) => return Ok(None),
            Err(e) => return Err(unavailable_hint(e)),
        };
        let bytes = resp.into_bytes();
        if bytes.len() > MAX_OVMF_BYTES || !sha256_hex(&bytes).eq_ignore_ascii_case(sha) {
            return Err(validation_err(format!(
                "relayed OVMF artefact does not hash to {sha}"
            )));
        }
        self.ovmfs.insert(sha.to_owned(), bytes.clone());
        Ok(Some(bytes))
    }

    pub(super) fn warm_for_evidence(
        &mut self,
        ctx: &Context<'_>,
        client: &Client,
        cfg: &RelayConfig,
        raw_evidence: &[u8],
    ) -> Result<WarmedEvidence> {
        if let Ok((ev, eb)) = Evidence::parse(raw_evidence) {
            let vroot = verity_root_from_cmdline(&ev.measured_cmdline);
            let mut have_match = false;
            if !is_unset_hint(&ev.manifest_sha256)
                && self
                    .index
                    .manifests
                    .iter()
                    .any(|m| m == &ev.manifest_sha256)
                && let Some(b) = self.ensure_manifest(ctx, client, &ev.manifest_sha256)?
                && let Ok(tm) = TrustedManifest::parse(&b)
            {
                have_match = vroot.is_some_and(|r| tm.manifest.rootfs.verity_root == r);
                let _ = self.ensure_ovmf(ctx, client, &tm.manifest.ovmf.sha256)?;
            }
            if !have_match {
                let all: Vec<String> = self.index.manifests.iter().rev().cloned().collect();
                for sha in all {
                    if let Some(b) = self.ensure_manifest(ctx, client, &sha)?
                        && let Ok(tm) = TrustedManifest::parse(&b)
                        && vroot.is_none_or(|r| tm.manifest.rootfs.verity_root == r)
                    {
                        let _ = self.ensure_ovmf(ctx, client, &tm.manifest.ovmf.sha256)?;
                    }
                }
            }
            let time = ChainTime::live_now().map_err(Error::internal)?;
            let fetched_vceks = self.ensure_vcek(ctx, client, cfg, (&eb, time));
            let manifests = self.trusted_manifests()?;
            let ovmf_images = self.ovmfs.values().cloned().collect();
            return Ok(WarmedEvidence {
                manifests,
                ovmf_images,
                fetched_vceks,
            });
        }
        let manifests = self.trusted_manifests()?;
        Ok(WarmedEvidence {
            manifests,
            ovmf_images: self.ovmfs.values().cloned().collect(),
            fetched_vceks: Vec::new(),
        })
    }

    fn trusted_manifests(&self) -> Result<TrustedManifests> {
        let available: Vec<Vec<u8>> = self.manifests.values().cloned().collect();
        let withdrawn: BTreeMap<String, Option<String>> = self
            .head
            .revoked
            .iter()
            .map(|r| (r.clone(), None))
            .collect();
        TrustedManifests::from_index_available(&self.index, &available)
            .map(|tm| {
                tm.with_withdrawn(self.head.seq, withdrawn)
                    .with_index_head(IndexHeadFacts {
                        seq: self.head.seq,
                        issued_at: self.head.issued_at,
                        key_id: self.head.key_id.clone(),
                        max_age_s: Some(manifest::DEFAULT_MAX_AGE_S),
                        min_seq: None,
                        first_use: false,
                    })
            })
            .map_err(validation_err)
    }

    fn ensure_vcek(
        &mut self,
        ctx: &Context<'_>,
        client: &Client,
        cfg: &RelayConfig,
        (eb, time): (&EvidenceBytes, ChainTime),
    ) -> Vec<Vec<u8>> {
        let Ok(parsed) = parse_report(&eb.report) else {
            return Vec::new();
        };
        let chain = (&eb.ask_der, &eb.ark_der);
        if let Some(der) = &eb.vcek_der
            && cfg
                .roots
                .roots()
                .iter()
                .any(|r| vcek_validates(&parsed, r.product, der, chain, (&cfg.roots, time)))
        {
            return Vec::new();
        }
        for cand in kds_vcek_candidates("", &parsed) {
            if let Some(cached) = self.vceks.get(&cand.url) {
                return vec![cached.clone()];
            }
            let (raw_path, query) = cand.url.split_once('?').unwrap_or((&cand.url, ""));
            let rel = raw_path.trim_start_matches('/');
            let mut req = Request::to(&compute::APP_ENGINE_KDS, [&rel])
                .accept("*/*")
                .about(format!(
                    "get AMD VCEK certificate for `{}`",
                    cand.product.label()
                ));
            for pair in query.split('&').filter(|p| !p.is_empty()) {
                if let Some((k, v)) = pair.split_once('=') {
                    req = req.query(k, v);
                }
            }
            if let Ok(resp) = ctx.send(client, &req) {
                let der = resp.into_bytes();
                // One outside its validity period is kept, so the refusal names the dates.
                let at = (&cfg.roots, ChainTime::Recorded);
                if der.len() <= MAX_VCEK_BYTES
                    && vcek_validates(&parsed, cand.product, &der, chain, at)
                {
                    self.vceks.insert(cand.url, der.clone());
                    return vec![der];
                }
            }
        }
        Vec::new()
    }
}

/// Manifests, OVMF images, and VCEK certificates warmed for a specific evidence blob.
pub(super) struct WarmedEvidence {
    pub(super) manifests: TrustedManifests,
    pub(super) ovmf_images: Vec<Vec<u8>>,
    pub(super) fetched_vceks: Vec<Vec<u8>>,
}

/// A run of a command that talks to the app's runner on a verified RA-TLS session (`apps
/// logs`, `apps push-secrets`): what it reads the trust material with, the material warmed so
/// far, and the guest release floor the app's evidence is held to.
pub(super) struct BoundRelay<'a> {
    pub(super) ctx: &'a Context<'a>,
    pub(super) client: &'a Client,
    pub(super) cfg: &'a RelayConfig,
    pub(super) warm: RelayWarm,
    pub(super) floor: GuestFloor,
}

impl BoundRelay<'_> {
    /// Verifies evidence fetched over RA-TLS with the fresh `nonce`: warms the trust material
    /// it names, checks it against the handshake's SPKI, `compose` and the pinned roots, and
    /// requires a verdict that binds the channel to the app `vm_id` at or above the floor.
    /// Reads the manifests, OVMF images and VCEKs it has not warmed yet.
    pub(super) fn verify_bound(
        &mut self,
        vm_id: &str,
        compose: &Compose,
        fetch: &RaTlsEvidenceFetch,
        nonce: [u8; 32],
    ) -> Result<Verdict> {
        let warmed =
            self.warm
                .warm_for_evidence(self.ctx, self.client, self.cfg, &fetch.evidence)?;
        let (kernel_table, kernel_sha) = builtin_kernel_table().map_err(Error::internal)?;
        let cert_extension = match &fetch.cert_extension {
            Some(ext) => CertExtension::Value(ext),
            None => CertExtension::Absent,
        };
        let verdict = verify(&VerifyInput {
            evidence_json: &fetch.evidence,
            nonce,
            nonce_source: NonceSource::Fresh,
            channel: Channel::RaTls(RaTlsChannel {
                spki_sha256: fetch.spki_sha256,
                spki_source: SpkiSource::Handshake,
                cert_extension,
                app_port_spki_sha256: None,
                evidence_alpn: Some(fetch.evidence_alpn),
            }),
            expected_compose: ExpectedCompose::Bytes(compose.text.as_bytes()),
            manifests: &warmed.manifests,
            ovmf_images: &warmed.ovmf_images,
            fetched_vceks: &warmed.fetched_vceks,
            roots: &self.cfg.roots,
            chain_time: ChainTime::live_now().map_err(Error::internal)?,
            kernel_table: &kernel_table,
            kernel_table_sha256: &kernel_sha,
            allow_unknown_kernel: false,
        });
        require_channel_bound_app(&verdict, vm_id, &compose.sha256, &self.floor)?;
        Ok(verdict)
    }
}

/// Converts a runner [`ratls::OwnerHttpError`] into a Tenet-15 [`Error`]. The runner is not
/// the API, so its statuses take the codes of [`Error::read_failed`]: a 401 or 403 says the
/// owner key or the session nonce was refused, not the API token (`validation`), a 500 or
/// 501 is `internal`, and a 425 or 502 to 504 is `unavailable`. A failure before an answer
/// takes its code from its kind ([`transport_err`]).
pub(super) fn owner_http_error(action: &str, err: ratls::OwnerHttpError) -> Error {
    match err {
        ratls::OwnerHttpError::Refused { status, message } => Error::read_failed(
            Some(status),
            format!(
                "cannot {action}: the VM runner answered `{status}`: {}",
                phrase::quote(&message)
            ),
        ),
        ratls::OwnerHttpError::Failed(why) => transport_err(action, &why),
    }
}

#[cfg(test)]
mod tests {
    use hippius::Code;

    use super::*;

    #[test]
    fn maps_owner_http_errors_to_contract_codes() {
        // The runner is not the API: its 401 and 403 name the owner key, not the token.
        for (status, expected, retryable) in [
            (400, Code::Validation, false),
            (401, Code::Validation, false),
            (403, Code::Validation, false),
            (404, Code::NotFound, false),
            (409, Code::Conflict, false),
            (425, Code::Unavailable, true),
            (429, Code::RateLimited, true),
            (500, Code::Internal, false),
            (501, Code::Internal, false),
            (503, Code::Unavailable, true),
        ] {
            let err = owner_http_error(
                "push secrets",
                ratls::OwnerHttpError::Refused {
                    status,
                    message: "bad".to_owned(),
                },
            );
            assert_eq!(err.code(), expected, "status {status}");
            assert_eq!(err.http_status(), Some(status), "status {status}");
            assert_eq!(err.is_retryable(), retryable, "status {status}");
        }
    }

    #[test]
    fn relay_warm_fetches_caches_and_rejects_tampered_artefacts_and_vceks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::super::test_support::{
            ApiMock, AttestedEnv, parse_cli, sign_index_docs, with_ctx,
        };
        use crate::output::Mode;
        use crate::spec::Asks;

        assert!(RelayConfig::production().is_ok());
        let fx = AttestedEnv::new("relay");
        let cli = parse_cli(&["hippius", "version"]);

        // Error and fallback branches on fetch_index, warm_latest, and warm_for_evidence.
        let rev_other = "ee".repeat(32);
        let (rev_idx, rev_hd, rev_rk, _) = sign_index_docs(
            &fx.dir,
            &[fx.manifest_sha.as_str()],
            std::slice::from_ref(&rev_other),
        );
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_bg = Arc::clone(&phase);
        let err_api = ApiMock::start(Arc::new(move |_, target| {
            let p = phase_bg.load(Ordering::Relaxed);
            match (p, target) {
                (1, t) if t.ends_with("/index.json") => (200, "application/json", rev_idx.clone()),
                (0 | 1, _) => (500, "application/json", br#"{"detail":"err"}"#.to_vec()),
                (2, t) if t.ends_with("/index.json") => (200, "application/json", b"{}".to_vec()),
                (2, _) => (200, "application/json", b"{}".to_vec()),
                (_, t) if t.ends_with("/index.json") => (200, "application/json", rev_idx.clone()),
                (_, t) if t.ends_with("/index-head.json") => {
                    (200, "application/json", rev_hd.clone())
                }
                _ => (404, "application/json", br#"{"detail":"missing"}"#.to_vec()),
            }
        }));
        let mut cfg = fx.relay_cfg(&err_api.url(), 9443);
        cfg.release_keys = vec![rev_rk];
        with_ctx(&cli.global, Mode::Json, Asks::Never, |ctx| {
            let client = cfg.load_client(ctx).unwrap();
            for step in 0..3 {
                phase.store(step, Ordering::Relaxed);
                assert!(RelayWarm::fetch_index(ctx, &client, &cfg).is_err());
            }
            phase.store(3, Ordering::Relaxed);
            let mut warm = RelayWarm::fetch_index(ctx, &client, &cfg).unwrap();
            warm.warm_latest(ctx, &client).unwrap();
            let fb = warm
                .warm_for_evidence(ctx, &client, &cfg, b"not-json")
                .unwrap();
            assert!(fb.manifests.withdrawn_reason(&rev_other, "00").is_some());
        });

        check_relay_artefact_and_vcek_flows(&fx, &cli.global);
    }

    fn check_relay_artefact_and_vcek_flows(
        fx: &super::super::test_support::AttestedEnv,
        global: &crate::cli::Global,
    ) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::super::test_support::{ApiMock, with_ctx};
        use crate::output::Mode;
        use crate::spec::Asks;

        let idx_b = fx.index_bytes.clone();
        let hd_b = fx.head_bytes.clone();
        let m_b = fx.manifest_bytes.clone();
        let m_sha = fx.manifest_sha.clone();
        let o_b = fx.ovmf.clone();
        let o_sha = fx.ovmf_sha.clone();
        let vcek_b = fx.vcek_der.clone();
        let kds_mode = Arc::new(AtomicUsize::new(0));
        let kds_bg = Arc::clone(&kds_mode);
        let bad_sha = "aa".repeat(32);
        let err_sha = "bb".repeat(32);
        let api = ApiMock::start(Arc::new(move |_, target| match target {
            t if t.ends_with("/index.json") => (200, "application/json", idx_b.clone()),
            t if t.ends_with("/index-head.json") => (200, "application/json", hd_b.clone()),
            t if t.ends_with(&format!("/{m_sha}.json")) => (200, "application/json", m_b.clone()),
            t if t.ends_with(&format!("/{bad_sha}.json")) => {
                (200, "application/json", b"{}".to_vec())
            }
            t if t.ends_with(&format!("/{err_sha}.json")) => {
                (500, "application/json", b"{}".to_vec())
            }
            t if t.ends_with(&format!("/artefacts/{o_sha}")) => {
                (200, "application/octet-stream", o_b.clone())
            }
            t if t.ends_with(&format!("/artefacts/{bad_sha}")) => {
                (200, "application/octet-stream", b"bad".to_vec())
            }
            t if t.ends_with(&format!("/artefacts/{err_sha}")) => {
                (500, "application/json", b"{}".to_vec())
            }
            t if t.contains("/app-engine/kds/") => match kds_bg.load(Ordering::Relaxed) {
                0 => (404, "application/json", br#"{"detail":"missing"}"#.to_vec()),
                1 => (200, "application/octet-stream", b"bad-vcek".to_vec()),
                _ => (200, "application/octet-stream", vcek_b.clone()),
            },
            _ => (404, "application/json", br#"{"detail":"missing"}"#.to_vec()),
        }));
        let cfg = fx.relay_cfg(&api.url(), 9443);
        with_ctx(global, Mode::Json, Asks::Never, |ctx| {
            let client = cfg.load_client(ctx).unwrap();
            let bad_accept = Request::to(&compute::APP_ENGINE_MANIFEST_ARTEFACT, [&fx.ovmf_sha])
                .accept("application/octet-stream")
                .about("verify DRF 406 on bare octet-stream Accept");
            assert_eq!(
                ctx.send(&client, &bad_accept).unwrap_err().http_status(),
                Some(406)
            );
            let mut warm = RelayWarm::fetch_index(ctx, &client, &cfg).unwrap();
            assert!(
                warm.ensure_manifest(ctx, &client, &"cc".repeat(32))
                    .unwrap()
                    .is_none()
            );
            assert!(
                warm.ensure_ovmf(ctx, &client, &"cc".repeat(32))
                    .unwrap()
                    .is_none()
            );
            for err_h in ["bb".repeat(32), "aa".repeat(32)] {
                assert!(warm.ensure_manifest(ctx, &client, &err_h).is_err());
                assert!(warm.ensure_ovmf(ctx, &client, &err_h).is_err());
            }
            exercise_vcek_and_vroot_cases(fx, ctx, &client, &cfg, (&mut warm, &kds_mode));
        });
    }

    fn exercise_vcek_and_vroot_cases(
        fx: &super::super::test_support::AttestedEnv,
        ctx: &Context<'_>,
        client: &Client,
        cfg: &RelayConfig,
        (warm, kds_mode): (&mut RelayWarm, &std::sync::atomic::AtomicUsize),
    ) {
        use std::sync::atomic::Ordering;

        use hippius::app_verify::to_b64;
        use serde_json::Value;

        let mut unset_ev: Value =
            serde_json::from_slice(&fx.http_evidence(&[2; 32], "running", false)).unwrap();
        unset_ev["manifest_sha256"] = "00".repeat(32).into();
        let unset_bytes = serde_json::to_vec(&unset_ev).unwrap();
        for km in [0_usize, 1] {
            kds_mode.store(km, Ordering::Relaxed);
            let w = warm
                .warm_for_evidence(ctx, client, cfg, &unset_bytes)
                .unwrap();
            assert_eq!(w.fetched_vceks.len(), 0);
        }

        let mut bad_rep_ev = unset_ev;
        bad_rep_ev["measured_cmdline"] = fx
            .cmdline()
            .replace(&"88".repeat(32), &"77".repeat(32))
            .into();
        let mut bad_rep = vec![0_u8; 0x4a0];
        bad_rep[0] = 99;
        bad_rep_ev["report_b64"] = to_b64(&bad_rep).into();
        let w_bad = warm
            .warm_for_evidence(ctx, client, cfg, &serde_json::to_vec(&bad_rep_ev).unwrap())
            .unwrap();
        assert_eq!(w_bad.fetched_vceks.len(), 0);

        warm.warm_latest(ctx, client).unwrap();
        let inline_ev = fx.http_evidence(&[3; 32], "running", true);
        let w_inline = warm
            .warm_for_evidence(ctx, client, cfg, &inline_ev)
            .unwrap();
        assert_eq!(w_inline.fetched_vceks.len(), 0);

        kds_mode.store(2, Ordering::Relaxed);
        let w_kds1 = warm
            .warm_for_evidence(ctx, client, cfg, &unset_bytes)
            .unwrap();
        assert_eq!(w_kds1.fetched_vceks.len(), 1);
        let w_kds2 = warm
            .warm_for_evidence(ctx, client, cfg, &unset_bytes)
            .unwrap();
        assert_eq!(w_kds2.fetched_vceks.len(), 1);
    }

    #[test]
    fn the_apps_public_ip_must_be_an_ip_address() {
        use serde_json::json;

        let app = |doc: serde_json::Value| hippius::view_of::<compute::App>(&doc);
        for doc in [json!({}), json!({"public_ip": ""})] {
            assert_eq!(public_ip(&app(doc)).unwrap(), None);
        }
        for ip in ["203.0.113.7", "2001:db8::7"] {
            let parsed = public_ip(&app(json!({"public_ip": ip}))).unwrap().unwrap();
            assert_eq!(parsed.to_string(), ip);
        }
        for bad in ["localhost", "203.0.113.7:22", "a b"] {
            let refused = public_ip(&app(json!({"public_ip": bad}))).unwrap_err();
            assert_eq!(refused.code(), Code::Internal);
            assert!(refused.message().contains("is not an IP address"));
        }
    }

    /// Issue 145: a manifest is kept by its SHA-256 between runs, so a second run reads it
    /// from the cache directory and not from the API.
    #[test]
    fn relay_keeps_manifests_between_runs() {
        use std::sync::Arc;

        use super::super::test_support::{AttestedEnv, parse_cli, start_relay_api, with_ctx};
        use crate::output::Mode;
        use crate::spec::Asks;

        let fx = Arc::new(AttestedEnv::new("relay-cache"));
        let api = start_relay_api(&fx, Arc::new(|| b"{}".to_vec()));
        let cfg = fx.relay_cfg(&api.url(), 9443);
        let cli = parse_cli(&["hippius", "version"]);
        with_ctx(&cli.global, Mode::Json, Asks::Never, |ctx| {
            let client = cfg.load_client(ctx).unwrap();
            let sha = fx.manifest_sha.as_str();
            let mut first = RelayWarm::fetch_index(ctx, &client, &cfg).unwrap();
            assert!(first.ensure_manifest(ctx, &client, sha).unwrap().is_some());
            drop(api);
            // The API is gone: the second run's manifest can only come from the cache.
            let mut second = RelayWarm {
                manifests: BTreeMap::new(),
                ..first
            };
            let cached = second.ensure_manifest(ctx, &client, sha).unwrap();
            assert_eq!(cached.as_deref(), Some(fx.manifest_bytes.as_slice()));
        });
    }

    #[test]
    fn relay_persists_head_seq_floor_per_release_key_and_resolves_newest_guest_release() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::super::test_support::{ApiMock, AttestedEnv, parse_cli, sign_index_docs_at_seq};

        let fx = AttestedEnv::new("relay-floor");
        let cli = parse_cli(&["hippius", "version"]);

        // Build a newer manifest (guest_release = 99) alongside fx's manifest (guest_release = 3).
        let mut newer_val: serde_json::Value = serde_json::from_slice(&fx.manifest_bytes).unwrap();
        newer_val["guest_release"] = 99.into();
        newer_val["image"] = "hippius-app-ubuntu-26.04".into();
        let newer_bytes = serde_json::to_vec(&newer_val).unwrap();
        let newer_sha = sha256_hex(&newer_bytes);

        let mut bad_manifest = newer_val.clone();
        bad_manifest["schema"] = "bad".into();
        let bad_bytes = serde_json::to_vec(&bad_manifest).unwrap();
        let bad_sha = sha256_hex(&bad_bytes);
        let missing_sha = "dd".repeat(32);

        let (idx5, hd5, rk1, _) = sign_index_docs_at_seq(
            &fx.dir,
            0x19,
            5,
            &[fx.manifest_sha.as_str(), newer_sha.as_str()],
            &[],
        );
        let (idx4, hd4, _, _) =
            sign_index_docs_at_seq(&fx.dir, 0x19, 4, &[fx.manifest_sha.as_str()], &[]);
        let (idx_k2, hd_k2, rk2, _) =
            sign_index_docs_at_seq(&fx.dir, 0x2a, 1, &[fx.manifest_sha.as_str()], &[]);
        let (idx_miss, hd_miss, _, _) =
            sign_index_docs_at_seq(&fx.dir, 0x2a, 2, &[missing_sha.as_str()], &[]);
        let (idx_bad, hd_bad, _, _) =
            sign_index_docs_at_seq(&fx.dir, 0x2a, 3, &[bad_sha.as_str()], &[]);

        let m_old = fx.manifest_bytes.clone();
        let sha_old = fx.manifest_sha.clone();
        let m_new = newer_bytes;
        let sha_new = newer_sha;
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_bg = Arc::clone(&phase);
        let api = ApiMock::start(Arc::new(move |_, target| {
            let p = phase_bg.load(Ordering::Relaxed);
            match (p, target) {
                (0, t) if t.ends_with("/index.json") => (200, "application/json", idx5.clone()),
                (0, t) if t.ends_with("/index-head.json") => (200, "application/json", hd5.clone()),
                (1, t) if t.ends_with("/index.json") => (200, "application/json", idx4.clone()),
                (1, t) if t.ends_with("/index-head.json") => (200, "application/json", hd4.clone()),
                (2, t) if t.ends_with("/index.json") => (200, "application/json", idx_k2.clone()),
                (2, t) if t.ends_with("/index-head.json") => {
                    (200, "application/json", hd_k2.clone())
                }
                (3, t) if t.ends_with("/index.json") => (200, "application/json", idx_miss.clone()),
                (3, t) if t.ends_with("/index-head.json") => {
                    (200, "application/json", hd_miss.clone())
                }
                (4, t) if t.ends_with("/index.json") => (200, "application/json", idx_bad.clone()),
                (4, t) if t.ends_with("/index-head.json") => {
                    (200, "application/json", hd_bad.clone())
                }
                (_, t) if t.ends_with(&format!("/{sha_old}.json")) => {
                    (200, "application/json", m_old.clone())
                }
                (_, t) if t.ends_with(&format!("/{sha_new}.json")) => {
                    (200, "application/json", m_new.clone())
                }
                (_, t) if t.ends_with(&format!("/{bad_sha}.json")) => {
                    (200, "application/json", bad_bytes.clone())
                }
                _ => (404, "application/json", br#"{"detail":"missing"}"#.to_vec()),
            }
        }));

        let mut bare_cfg = fx.relay_cfg(&api.url(), 9443);
        bare_cfg.config_path = Some(PathBuf::from("config.toml"));
        assert_eq!(
            bare_cfg.head_cache_dir().unwrap(),
            PathBuf::from("./app-engine")
        );

        let mut cfg = fx.relay_cfg(&api.url(), 9443);
        cfg.release_keys = vec![rk1, rk2];
        assert_relay_floor_phases(&cli.global, &cfg, &phase);
    }

    fn assert_relay_floor_phases(
        global: &crate::cli::Global,
        cfg: &RelayConfig,
        phase: &std::sync::atomic::AtomicUsize,
    ) {
        use std::sync::atomic::Ordering;

        use super::super::test_support::with_ctx;
        use crate::output::Mode;
        use crate::spec::Asks;

        with_ctx(global, Mode::Json, Asks::Never, |ctx| {
            let client = cfg.load_client(ctx).unwrap();
            phase.store(0, Ordering::Relaxed);
            let mut warm = RelayWarm::fetch_index(ctx, &client, cfg).unwrap();
            // issue 145: the default floor is the newest release of the VM's own image.
            let floor = warm.resolve_min_guest_release(ctx, &client, None).unwrap();
            assert_eq!(floor.for_image(Some("hippius-app-ubuntu-24.04")), 1);
            assert_eq!(floor.for_image(Some("hippius-app-ubuntu-26.04")), 99);
            assert_eq!(floor.for_image(None), 99);
            assert_eq!(
                warm.resolve_min_guest_release(ctx, &client, None).unwrap(),
                floor
            );
            assert_eq!(floor.behind_warning(Some("hippius-app-ubuntu-26.04")), None);
            // A given minimum decides, and one below the image's newest release is warned of.
            let given = warm
                .resolve_min_guest_release(ctx, &client, Some(98))
                .unwrap();
            assert_eq!(given.for_image(Some("hippius-app-ubuntu-26.04")), 98);
            assert_eq!(
                given
                    .behind_warning(Some("hippius-app-ubuntu-26.04"))
                    .as_deref(),
                Some(
                    "`--min-guest-release 98` is below `99`, the newest release the signed index lists for `hippius-app-ubuntu-26.04`"
                )
            );
            for image in [Some("hippius-app-ubuntu-24.04"), Some("unlisted"), None] {
                assert_eq!(given.behind_warning(image), None);
            }

            phase.store(1, Ordering::Relaxed);
            let err = RelayWarm::fetch_index(ctx, &client, cfg)
                .err()
                .expect("expected seq=4 rollback under rk1 to be rejected");
            assert_eq!(err.code(), Code::Validation);
            assert!(err.message().contains("seq 4 is below 5"));

            phase.store(2, Ordering::Relaxed);
            let mut warm_k2 = RelayWarm::fetch_index(ctx, &client, cfg).unwrap();
            assert_eq!(
                warm_k2
                    .resolve_min_guest_release(ctx, &client, None)
                    .unwrap()
                    .for_image(Some("hippius-app-ubuntu-24.04")),
                1
            );

            for p in [3_usize, 4] {
                phase.store(p, Ordering::Relaxed);
                let mut w_err = RelayWarm::fetch_index(ctx, &client, cfg).unwrap();
                assert!(w_err.resolve_min_guest_release(ctx, &client, None).is_err());
                // With a minimum given, a manifest that cannot be read only gets a warning.
                let given = w_err
                    .resolve_min_guest_release(ctx, &client, Some(2))
                    .unwrap();
                assert_eq!((given.given, given.newest.len()), (Some(2), 0));
                assert_eq!(
                    given.behind_warning(Some("an-image")).as_deref(),
                    Some(
                        "`--min-guest-release 2` was not compared with every release the signed index lists for `an-image`, since a listed manifest could not be read"
                    )
                );
            }
        });
    }
}
