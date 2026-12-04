//! Authenticated console-API relay loader (`APP_ENGINE_MANIFEST`, `APP_ENGINE_MANIFEST_ARTEFACT`,
//! `APP_ENGINE_KDS`) pinned to Hippius release key `v1` and embedded AMD roots.

use std::collections::BTreeMap;
use std::time::Duration;

use hippius::app_verify::{
    DEFAULT_EVIDENCE_PORT, Evidence, EvidenceBytes, HeadPolicy, MAX_OVMF_BYTES, MAX_VCEK_BYTES,
    PINNED_RELEASE_KEY_V1_HEX, ReleaseKey, TrustRoots, TrustedManifest, TrustedManifests,
    VerifiedHead, VerifiedIndex, is_unset_hint, kds_vcek_candidates, manifest, parse_report, ratls,
    unix_now_secs, vcek_validates, verify_index_with_head, verity_root_from_cmdline,
};
use hippius::routes::compute;
use hippius::{Client, Error, Failure, Request, Result, phrase, sha256_hex};

use super::APPS_LIST_COMMAND;
use super::trust_io::validation_err;
use super::unavailable_hint;
use crate::context::Context;

/// Pinned trust roots, release keys, and RA-TLS parameters for authenticated App Engine commands.
#[derive(Debug)]
pub(super) struct RelayConfig {
    pub(super) release_keys: Vec<ReleaseKey>,
    pub(super) roots: TrustRoots,
    pub(super) evidence_port: u16,
    pub(super) poll_gap: Duration,
    pub(super) pre_keep_pause: Duration,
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
        })
    }
}

pub(super) fn app_request(vm_id: &str) -> Request {
    Request::to(&compute::APP_ENGINE_APP, [&vm_id])
        .about(format!("get the app `{vm_id}`"))
        .listed_by(APPS_LIST_COMMAND)
}

pub(super) fn index_request() -> Request {
    Request::to(&compute::APP_ENGINE_MANIFEST, [&"index.json"])
        .about("get the App Engine release index")
}

pub(super) fn head_request() -> Request {
    Request::to(&compute::APP_ENGINE_MANIFEST, [&"index-head.json"])
        .about("get the App Engine release index head")
}

/// Warmed signed release index and in-memory manifest / OVMF / VCEK caches.
pub(super) struct RelayWarm {
    pub(super) index: VerifiedIndex,
    pub(super) head: VerifiedHead,
    manifests: BTreeMap<String, Vec<u8>>,
    ovmfs: BTreeMap<String, Vec<u8>>,
    vceks: BTreeMap<String, Vec<u8>>,
}

impl RelayWarm {
    /// Fetches and verifies `index.json` and `index-head.json` under `cfg.release_keys`.
    pub(super) fn fetch_index(
        ctx: &Context<'_>,
        client: &Client,
        cfg: &RelayConfig,
    ) -> Result<Self> {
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
                .map_err(|e| validation_err(&e))?;
        Ok(Self {
            index,
            head,
            manifests: BTreeMap::new(),
            ovmfs: BTreeMap::new(),
            vceks: BTreeMap::new(),
        })
    }

    /// Pre-warms the newest indexed manifest and its OVMF image before opening `:9443`.
    pub(super) fn warm_latest(&mut self, ctx: &Context<'_>, client: &Client) -> Result<()> {
        let Some(latest) = self.index.manifests.last().cloned() else {
            return Ok(());
        };
        if let Some(bytes) = self.ensure_manifest(ctx, client, &latest)?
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
            return Err(validation_err(&format!(
                "relayed manifest {name} does not hash to {sha}"
            )));
        }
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
            .accept("application/octet-stream")
            .about(format!("get the OVMF boot artefact `{sha}`"));
        let resp = match ctx.send(client, &req) {
            Ok(r) => r,
            Err(e) if e.http_status() == Some(404) => return Ok(None),
            Err(e) => return Err(unavailable_hint(e)),
        };
        let bytes = resp.into_bytes();
        if bytes.len() > MAX_OVMF_BYTES || !sha256_hex(&bytes).eq_ignore_ascii_case(sha) {
            return Err(validation_err(&format!(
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
            let fetched_vceks = self.ensure_vcek(ctx, client, cfg, &eb);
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
            .map(|tm| tm.with_withdrawn(self.head.seq, withdrawn))
            .map_err(|e| validation_err(&e))
    }

    fn ensure_vcek(
        &mut self,
        ctx: &Context<'_>,
        client: &Client,
        cfg: &RelayConfig,
        eb: &EvidenceBytes,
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
                .any(|r| vcek_validates(&parsed, r.product, der, chain, &cfg.roots))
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
                .accept("application/octet-stream")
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
                if der.len() <= MAX_VCEK_BYTES
                    && vcek_validates(&parsed, cand.product, &der, chain, &cfg.roots)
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

/// Converts a runner [`ratls::OwnerHttpError`] into a Tenet-15 [`Error`].
pub(super) fn owner_http_error(action: &str, err: ratls::OwnerHttpError) -> Error {
    match err {
        ratls::OwnerHttpError::Refused { status, message } => {
            let kind = match status {
                401 => Failure::Auth,
                403 => Failure::Permission,
                404 => Failure::NotFound,
                409 => Failure::Conflict,
                429 => Failure::RateLimited,
                502..=504 => Failure::Unavailable,
                _ => Failure::Validation,
            };
            Error::new(
                kind,
                format!(
                    "cannot {action}: the VM runner answered `{status}`: {}",
                    phrase::quote(&message)
                ),
            )
        }
        ratls::OwnerHttpError::Failed(why) => {
            let kind = if why.contains("deadline")
                || why.contains("TimedOut")
                || why.contains("timed out")
            {
                Failure::Timeout
            } else {
                Failure::Unavailable
            };
            Error::new(kind, format!("cannot {action}: {}", phrase::quote(&why)))
        }
    }
}

#[cfg(test)]
mod tests {
    use hippius::Code;

    use super::*;

    #[test]
    fn maps_owner_http_errors_to_contract_codes() {
        for (status, expected) in [
            (401, Code::Auth),
            (403, Code::Permission),
            (404, Code::NotFound),
            (409, Code::Conflict),
            (429, Code::RateLimited),
            (503, Code::Unavailable),
            (400, Code::Validation),
        ] {
            let err = owner_http_error(
                "push secrets",
                ratls::OwnerHttpError::Refused {
                    status,
                    message: "bad".to_owned(),
                },
            );
            assert_eq!(err.code(), expected, "status {status}");
        }
        let timed_out = owner_http_error(
            "fetch logs",
            ratls::OwnerHttpError::Failed("operation timed out".to_owned()),
        );
        assert_eq!(timed_out.code(), Code::Timeout);
        let unavailable = owner_http_error(
            "fetch logs",
            ratls::OwnerHttpError::Failed("connection reset".to_owned()),
        );
        assert_eq!(unavailable.code(), Code::Unavailable);
    }
}
