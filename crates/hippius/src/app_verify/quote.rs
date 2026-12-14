//! App Engine evidence v1 (`hippius.app-evidence.v1`), canonical CBOR runner [`Observation`],
//! workload guest-socket quote v1 (`hippius.app-workload-quote.v1`), `HKDF-SHA256` derive-key info,
//! verdict v1 (`hippius.app-verdict.v1`), and full pure-Rust [`verify`] / [`verify_workload_quote`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use base64ct::{Base64, Encoding as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha384};

use crate::encode::hex;

use super::amd::{
    BUILTIN_FLOOR_RECONCILED, BUILTIN_FLOOR_V, CertInputs, ChainVerified, ParsedReport, Product,
    ReportTcbs, Signer, TcbJson, TrustRoots, builtin_floor, check_tcb, component_max, ct_eq,
    parse_report, same_tcb, verify_chain,
};
use super::cbor::{Cbor, CborError, decode_canonical, encode_canonical};
use super::cmdline::{
    MAX_MEASURED_CMDLINE_LEN, MAX_SNP_REPORT_LEN, MAX_VCPUS, TEMPLATE_V, check as check_cmdline,
    verity_root_of,
};
use super::digest::{DigestInputs, LD_LEN, launch_digest};
use super::grammar::{self, Compose, GuestSocketCap, MAX_SERVICES, is_object_name};
use super::manifest::{
    FoundBy, KERNEL_FLOOR_RECONCILED, KERNEL_FLOOR_V, KernelTable, KernelVerdict, Ovmf, Runner,
    TrustMode, TrustedManifest, TrustedManifests, assess_kernel, hex32, is_unset_hint,
};
use super::ratls::{CERT_NONCE, CERT_OBSERVATION_STATE, decode_cmw_extension};
use super::report_data::{
    MAX_WORKLOAD_USER_DATA_LEN, REPORT_DATA_LEN, VmId, app_evidence, app_ra_tls, app_workload_quote,
};
use super::yaml::{MAX_COMPOSE_BYTES, StrictError, parse_strict};

/// `format` of evidence v1.
pub const EVIDENCE_FORMAT_V1: &str = "hippius.app-evidence.v1";
/// Maximum serialized evidence document size (256 KiB).
pub const MAX_EVIDENCE_BYTES: usize = 256 * 1024;
/// Maximum DER certificate size accepted in `certs` (8 KiB).
pub const MAX_CERT_DER_LEN: usize = 8 * 1024;
/// Maximum canonical CBOR observation size (16 KiB).
pub const MAX_OBSERVATION_LEN: usize = 16 * 1024;
/// Maximum observed service entries (`MAX_SERVICES`).
pub const MAX_OBSERVED_SERVICES: usize = MAX_SERVICES;

/// `format` of workload quote v1.
pub const WORKLOAD_QUOTE_FORMAT_V1: &str = "hippius.app-workload-quote.v1";
/// Maximum serialized workload quote size (256 KiB).
pub const MAX_WORKLOAD_QUOTE_BYTES: usize = 256 * 1024;
/// Domain tag of `POST /v1/derive-key` on `/run/hippius/guest.sock`.
pub const DERIVE_KEY_DOMAIN: &str = "HIPPIUS_APP_DERIVE_KEY_V1";

/// Encodes `bytes` as canonical standard padded base64.
pub fn to_b64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

/// Decodes canonical standard padded base64 into raw bytes.
pub fn decode_b64(s: &str) -> Option<Vec<u8>> {
    let mut buf = vec![0_u8; s.len()];
    let decoded = Base64::decode(s, &mut buf).ok()?;
    let len = decoded.len();
    buf.truncate(len);
    Some(buf)
}

/// Encodes canonical CBOR `["HIPPIUS_APP_DERIVE_KEY_V1", service, path, purpose]` passed as
/// `HKDF-SHA256` `info` on `/run/hippius/guest.sock` (`POST /v1/derive-key`).
///
/// # Errors
///
/// Returns an error if canonical CBOR encoding fails.
#[expect(
    clippy::unnecessary_wraps,
    reason = "public API returns Result for caller compatibility"
)]
pub fn derive_key_info(service: &str, path: &str, purpose: &str) -> Result<Vec<u8>, String> {
    Ok(encode_canonical(&Cbor::Array(vec![
        Cbor::Text(DERIVE_KEY_DOMAIN.to_owned()),
        Cbor::Text(service.to_owned()),
        Cbor::Text(path.to_owned()),
        Cbor::Text(purpose.to_owned()),
    ]))
    .expect("flat CBOR array has no duplicate map keys"))
}

/// Optional DER certificate chain served inside [`Evidence`] or [`WorkloadQuote`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_field_names,
    reason = "wire JSON field names in hippius.app-evidence.v1 and hippius.app-workload-quote.v1"
)]
pub struct Certs {
    /// Optional base64-encoded VCEK DER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcek_der_b64: Option<String>,
    /// Optional base64-encoded ASK DER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_der_b64: Option<String>,
    /// Optional base64-encoded ARK DER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ark_der_b64: Option<String>,
}

/// One observed container service inside [`Observation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedService {
    /// Compose service name.
    pub name: String,
    /// Observed 32-byte container image SHA-256 digest.
    pub image_digest: [u8; 32],
    /// Observed container status (e.g. `"running"`).
    pub status: String,
}

/// Runner-attested container observation (`observation_cbor_b64`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    /// Runner state (`"running"`, `"starting"`, `"awaiting-secrets"`, or a failure code).
    pub state: String,
    /// Runner version string.
    pub runner: String,
    /// Override transform version.
    pub transform_v: u64,
    /// Observed services sorted strictly ascending by `name`.
    pub services: Vec<ObservedService>,
    /// Count of containers running outside the compose project.
    pub foreign: u64,
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl Observation {
    /// Validates structural invariants on this observation.
    ///
    /// # Errors
    ///
    /// Returns `"observation-schema: ..."` if any field violates form, count, or sort order.
    pub fn check(&self) -> Result<(), String> {
        let bad = |why: &str| Err(format!("observation-schema: {why}"));
        if !text_ok(&self.state, 256) || !text_ok(&self.runner, 64) {
            return bad("state or runner out of form");
        }
        if self.services.len() > MAX_OBSERVED_SERVICES {
            return bad("too many services");
        }
        for (i, s) in self.services.iter().enumerate() {
            if !is_object_name(&s.name) || !text_ok(&s.status, 64) {
                return bad("service name or status out of form");
            }
            if i > 0 && self.services[i - 1].name >= s.name {
                return bad("services are sorted by name, without duplicates");
            }
        }
        Ok(())
    }

    /// Encodes this observation as canonical CBOR (`<= MAX_OBSERVATION_LEN`).
    ///
    /// # Errors
    ///
    /// Returns an error if [`Self::check`], canonical CBOR encoding, or the 16 KiB size cap fails.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.check()?;
        let services = self
            .services
            .iter()
            .map(|s| {
                Cbor::Array(vec![
                    Cbor::Text(s.name.clone()),
                    Cbor::Bytes(s.image_digest.to_vec()),
                    Cbor::Text(s.status.clone()),
                ])
            })
            .collect();
        Ok(encode_canonical(&Cbor::Map(vec![
            (
                Cbor::Text("state".to_owned()),
                Cbor::Text(self.state.clone()),
            ),
            (
                Cbor::Text("runner".to_owned()),
                Cbor::Text(self.runner.clone()),
            ),
            (
                Cbor::Text("transform_v".to_owned()),
                Cbor::Uint(self.transform_v),
            ),
            (Cbor::Text("services".to_owned()), Cbor::Array(services)),
            (Cbor::Text("foreign".to_owned()), Cbor::Uint(self.foreign)),
        ]))
        .expect("5 distinct CBOR map keys"))
    }

    /// Decodes and validates canonical CBOR observation bytes.
    ///
    /// # Errors
    ///
    /// Returns `"observation-cbor: ..."`, `"observation-non-canonical: ..."`, or
    /// `"observation-schema: ..."`.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_OBSERVATION_LEN {
            return Err(format!(
                "observation-schema: {} bytes > {MAX_OBSERVATION_LEN}",
                bytes.len()
            ));
        }
        let v = decode_canonical(bytes).map_err(|e| match e {
            CborError::Syntax(why) => format!("observation-cbor: {why}"),
            CborError::NonCanonical(why) => format!("observation-non-canonical: {why}"),
        })?;
        let bad = |why: &str| Err(format!("observation-schema: {why}"));
        let Cbor::Map(entries) = v else {
            return bad("the observation is a map");
        };
        let (mut state, mut runner, mut transform_v, mut services, mut foreign) =
            (None, None, None, None, None);
        for (k, val) in entries {
            let Cbor::Text(k) = k else {
                return bad("keys are text");
            };
            match k.as_str() {
                "state" => match val {
                    Cbor::Text(s) if text_ok(&s, 256) => state = Some(s),
                    _ => return bad("key `state` or its type"),
                },
                "runner" => match val {
                    Cbor::Text(s) if text_ok(&s, 64) => runner = Some(s),
                    _ => return bad("key `runner` or its type"),
                },
                "transform_v" => match val {
                    Cbor::Uint(u) => transform_v = Some(u),
                    _ => return bad("key `transform_v` or its type"),
                },
                "foreign" => match val {
                    Cbor::Uint(u) => foreign = Some(u),
                    _ => return bad("key `foreign` or its type"),
                },
                "services" => match val {
                    Cbor::Array(items) => services = Some(decode_services(items)?),
                    _ => return bad("key `services` or its type"),
                },
                other if text_ok(other, 64) => {}
                other => return bad(&format!("key `{other}` out of form")),
            }
        }
        let (Some(state), Some(runner), Some(transform_v), Some(services), Some(foreign)) =
            (state, runner, transform_v, services, foreign)
        else {
            return bad("state, runner, transform_v, services and foreign are required");
        };
        let obs = Self {
            state,
            runner,
            transform_v,
            services,
            foreign,
        };
        obs.check()?;
        Ok(obs)
    }
}

fn decode_services(items: Vec<Cbor>) -> Result<Vec<ObservedService>, String> {
    let bad = |why: &str| Err(format!("observation-schema: {why}"));
    if items.len() > MAX_OBSERVED_SERVICES {
        return bad("too many services");
    }
    let mut out: Vec<ObservedService> = Vec::with_capacity(items.len());
    for item in items {
        let Cbor::Array(t) = item else {
            return bad("a service is [name, image_digest, status]");
        };
        let [Cbor::Text(name), Cbor::Bytes(d), Cbor::Text(status)] = t.as_slice() else {
            return bad("a service is [name, image_digest, status]");
        };
        let Ok(image_digest) = <[u8; 32]>::try_from(d.as_slice()) else {
            return bad("image_digest is 32 bytes");
        };
        if !is_object_name(name) || !text_ok(status, 64) {
            return bad("service name or status out of form");
        }
        if out.last().is_some_and(|p| p.name.as_str() >= name.as_str()) {
            return bad("services are sorted by name, without duplicates");
        }
        out.push(ObservedService {
            name: name.clone(),
            image_digest,
            status: status.clone(),
        });
    }
    Ok(out)
}

/// Evidence v1 JSON document (`hippius.app-evidence.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Document format (`"hippius.app-evidence.v1"`).
    pub format: String,
    /// 64 lowercase hex challenge nonce.
    pub nonce_hex: String,
    /// Guest VM identifier.
    pub vm_id: String,
    /// 64 lowercase hex SHA-256 of the compose file.
    pub compose_sha256: String,
    /// `/proc/cmdline` minus OVMF's `initrd=initrd ` prefix and trailing newline.
    pub measured_cmdline: String,
    /// Launch vCPU count.
    pub vcpus: u32,
    /// Unmeasured manifest SHA-256 hint (`"0".repeat(64)` when unset).
    pub manifest_sha256: String,
    /// Base64 raw SEV-SNP attestation report.
    pub report_b64: String,
    /// Optional DER certificate chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certs: Option<Certs>,
    /// Optional 64 lowercase hex DER SPKI SHA-256 (RA-TLS only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    /// Optional base64 compose bytes (`publish_compose: true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_b64: Option<String>,
    /// Base64 canonical CBOR [`Observation`].
    pub observation_cbor_b64: String,
}

/// Decoded binary fields of a shape-checked [`Evidence`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBytes {
    /// Decoded 32-byte nonce.
    pub nonce: [u8; 32],
    /// Validated `VmId`.
    pub vm_id: VmId,
    /// Decoded 32-byte compose SHA-256.
    pub compose_sha256: [u8; 32],
    /// Raw report bytes.
    pub report: Vec<u8>,
    /// Optional VCEK DER bytes.
    pub vcek_der: Option<Vec<u8>>,
    /// Optional ASK DER bytes.
    pub ask_der: Option<Vec<u8>>,
    /// Optional ARK DER bytes.
    pub ark_der: Option<Vec<u8>>,
    /// Optional 32-byte SPKI SHA-256.
    pub spki_sha256: Option<[u8; 32]>,
    /// Optional raw compose bytes.
    pub compose: Option<Vec<u8>>,
    /// Exact canonical CBOR observation bytes.
    pub observation_cbor: Vec<u8>,
    /// Decoded observation.
    pub observation: Observation,
}

fn hex32_field(s: &str, rule: &str, what: &str) -> Result<[u8; 32], String> {
    hex32(s).ok_or_else(|| format!("{rule}: `{what}` is 64 lowercase hex"))
}

fn b64_field(s: &str, rule: &str, what: &str, min: usize, max: usize) -> Result<Vec<u8>, String> {
    let v =
        decode_b64(s).ok_or_else(|| format!("{rule}: `{what}` is not canonical padded base64"))?;
    if v.len() < min || v.len() > max {
        return Err(format!("{rule}: `{what}`: {min}..={max} bytes"));
    }
    Ok(v)
}

type DecodedCerts = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);

fn decode_certs(certs: Option<&Certs>, rule: &str) -> Result<DecodedCerts, String> {
    let one = |s: &Option<String>, what: &str| {
        s.as_deref()
            .map(|s| b64_field(s, rule, what, 1, MAX_CERT_DER_LEN))
            .transpose()
    };
    match certs {
        Some(c) => Ok((
            one(&c.vcek_der_b64, "certs.vcek_der_b64")?,
            one(&c.ask_der_b64, "certs.ask_der_b64")?,
            one(&c.ark_der_b64, "certs.ark_der_b64")?,
        )),
        None => Ok((None, None, None)),
    }
}

fn check_cmdline_ascii(cmdline: &str, rule: &str) -> Result<(), String> {
    let c = cmdline.as_bytes();
    if c.is_empty()
        || c.len() > MAX_MEASURED_CMDLINE_LEN
        || !c.iter().all(|b| (0x20..=0x7e).contains(b))
    {
        return Err(format!(
            "{rule}: `measured_cmdline` is printable ASCII, 1..={MAX_MEASURED_CMDLINE_LEN} bytes"
        ));
    }
    Ok(())
}

impl Evidence {
    /// Parses and shape-checks an evidence v1 JSON document.
    ///
    /// # Errors
    ///
    /// Returns `"evidence-schema: ..."`, `"evidence-json: ..."`, `"evidence-format: ..."`,
    /// `"evidence-field: ..."`, or an observation error.
    pub fn parse(bytes: &[u8]) -> Result<(Self, EvidenceBytes), String> {
        if bytes.len() > MAX_EVIDENCE_BYTES {
            return Err(format!(
                "evidence-schema: {} bytes > {MAX_EVIDENCE_BYTES}",
                bytes.len()
            ));
        }
        let v = parse_strict(bytes).map_err(|e| match e {
            StrictError::Syntax(m) => format!("evidence-json: {m}"),
            StrictError::Null(p) => format!("evidence-schema: `null` at {p}"),
        })?;
        if !v.is_object() {
            return Err("evidence-schema: the evidence is a JSON object".to_owned());
        }
        if v.get("format").and_then(serde_json::Value::as_str) != Some(EVIDENCE_FORMAT_V1) {
            return Err(format!(
                "evidence-format: `format` must be {EVIDENCE_FORMAT_V1}"
            ));
        }
        let ev: Self = serde_json::from_value(v).map_err(|e| format!("evidence-schema: {e}"))?;
        let eb = ev.check_fields()?;
        Ok((ev, eb))
    }

    fn check_fields(&self) -> Result<EvidenceBytes, String> {
        const R: &str = "evidence-field";
        let nonce = hex32_field(&self.nonce_hex, R, "nonce_hex")?;
        let compose_sha256 = hex32_field(&self.compose_sha256, R, "compose_sha256")?;
        hex32_field(&self.manifest_sha256, R, "manifest_sha256")?;
        let vm_id =
            VmId::parse(&self.vm_id).ok_or_else(|| format!("{R}: `vm_id` is [a-z0-9-]{{1,64}}"))?;
        if self.vcpus == 0 || self.vcpus > MAX_VCPUS {
            return Err(format!("{R}: `vcpus` is 1..={MAX_VCPUS}"));
        }
        check_cmdline_ascii(&self.measured_cmdline, R)?;
        let report = b64_field(&self.report_b64, R, "report_b64", 1, MAX_SNP_REPORT_LEN)?;
        let (vcek_der, ask_der, ark_der) = decode_certs(self.certs.as_ref(), R)?;
        let spki_sha256 = self
            .spki_sha256
            .as_deref()
            .map(|s| hex32_field(s, R, "spki_sha256"))
            .transpose()?;
        let compose = self
            .compose_b64
            .as_deref()
            .map(|s| b64_field(s, R, "compose_b64", 1, MAX_COMPOSE_BYTES))
            .transpose()?;
        let observation_cbor = b64_field(
            &self.observation_cbor_b64,
            R,
            "observation_cbor_b64",
            1,
            MAX_OBSERVATION_LEN,
        )?;
        let observation = Observation::decode(&observation_cbor)?;
        Ok(EvidenceBytes {
            nonce,
            vm_id,
            compose_sha256,
            report,
            vcek_der,
            ask_der,
            ark_der,
            spki_sha256,
            compose,
            observation_cbor,
            observation,
        })
    }
}

/// Workload quote v1 (`hippius.app-workload-quote.v1`), served over `/run/hippius/guest.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadQuote {
    /// Document format (`"hippius.app-workload-quote.v1"`).
    pub format: String,
    /// Guest VM identifier.
    pub vm_id: String,
    /// 64 lowercase hex compose SHA-256.
    pub compose_sha256: String,
    /// Calling compose service name.
    pub service: String,
    /// Base64 application `user_data` (`0..=64` decoded bytes).
    pub user_data_b64: String,
    /// Measured guest cmdline.
    pub measured_cmdline: String,
    /// Launch vCPU count.
    pub vcpus: u32,
    /// Unmeasured manifest SHA-256 hint.
    pub manifest_sha256: String,
    /// Base64 raw SEV-SNP report.
    pub report_b64: String,
    /// Optional DER certificate chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certs: Option<Certs>,
    /// Optional base64 compose bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_b64: Option<String>,
    /// Base64 canonical CBOR [`Observation`].
    pub observation_cbor_b64: String,
}

/// Decoded binary fields of a shape-checked [`WorkloadQuote`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadQuoteBytes {
    /// Validated `VmId`.
    pub vm_id: VmId,
    /// Decoded 32-byte compose SHA-256.
    pub compose_sha256: [u8; 32],
    /// Decoded `user_data` (`0..=64` bytes).
    pub user_data: Vec<u8>,
    /// Raw report bytes.
    pub report: Vec<u8>,
    /// Optional VCEK DER bytes.
    pub vcek_der: Option<Vec<u8>>,
    /// Optional ASK DER bytes.
    pub ask_der: Option<Vec<u8>>,
    /// Optional ARK DER bytes.
    pub ark_der: Option<Vec<u8>>,
    /// Optional raw compose bytes.
    pub compose: Option<Vec<u8>>,
    /// Exact canonical CBOR observation bytes.
    pub observation_cbor: Vec<u8>,
    /// Decoded observation.
    pub observation: Observation,
}

impl WorkloadQuote {
    /// Parses and shape-checks a workload quote v1 JSON document.
    ///
    /// # Errors
    ///
    /// Returns `"quote-schema: ..."`, `"quote-json: ..."`, `"quote-format: ..."`,
    /// `"quote-field: ..."`, or an observation error.
    pub fn parse(bytes: &[u8]) -> Result<(Self, WorkloadQuoteBytes), String> {
        if bytes.len() > MAX_WORKLOAD_QUOTE_BYTES {
            return Err(format!(
                "quote-schema: {} bytes > {MAX_WORKLOAD_QUOTE_BYTES}",
                bytes.len()
            ));
        }
        let v = parse_strict(bytes).map_err(|e| match e {
            StrictError::Syntax(m) => format!("quote-json: {m}"),
            StrictError::Null(p) => format!("quote-schema: `null` at {p}"),
        })?;
        if !v.is_object() {
            return Err("quote-schema: the workload quote is a JSON object".to_owned());
        }
        if v.get("format").and_then(serde_json::Value::as_str) != Some(WORKLOAD_QUOTE_FORMAT_V1) {
            return Err(format!(
                "quote-format: `format` must be {WORKLOAD_QUOTE_FORMAT_V1}"
            ));
        }
        let q: Self = serde_json::from_value(v).map_err(|e| format!("quote-schema: {e}"))?;
        let decoded = q.check_fields()?;
        Ok((q, decoded))
    }

    /// Serializes this quote to JSON and verifies that [`Self::parse`] accepts the result.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization or round-trip validation fails.
    pub fn to_json_vec(&self) -> Result<Vec<u8>, String> {
        let bytes = serde_json::to_vec(self).expect("WorkloadQuote serializes");
        let _ = Self::parse(&bytes)?;
        Ok(bytes)
    }

    fn check_fields(&self) -> Result<WorkloadQuoteBytes, String> {
        const R: &str = "quote-field";
        let compose_sha256 = hex32_field(&self.compose_sha256, R, "compose_sha256")?;
        hex32_field(&self.manifest_sha256, R, "manifest_sha256")?;
        let vm_id =
            VmId::parse(&self.vm_id).ok_or_else(|| format!("{R}: `vm_id` is [a-z0-9-]{{1,64}}"))?;
        if !is_object_name(&self.service) {
            return Err(format!("{R}: `service` is [a-z0-9][a-z0-9_-]{{0,62}}"));
        }
        let user_data = b64_field(
            &self.user_data_b64,
            R,
            "user_data_b64",
            0,
            MAX_WORKLOAD_USER_DATA_LEN,
        )?;
        if self.vcpus == 0 || self.vcpus > MAX_VCPUS {
            return Err(format!("{R}: `vcpus` is 1..={MAX_VCPUS}"));
        }
        check_cmdline_ascii(&self.measured_cmdline, R)?;
        let report = b64_field(&self.report_b64, R, "report_b64", 1, MAX_SNP_REPORT_LEN)?;
        let (vcek_der, ask_der, ark_der) = decode_certs(self.certs.as_ref(), R)?;
        let compose = self
            .compose_b64
            .as_deref()
            .map(|s| b64_field(s, R, "compose_b64", 1, MAX_COMPOSE_BYTES))
            .transpose()?;
        let observation_cbor = b64_field(
            &self.observation_cbor_b64,
            R,
            "observation_cbor_b64",
            1,
            MAX_OBSERVATION_LEN,
        )?;
        let observation = Observation::decode(&observation_cbor)?;
        Ok(WorkloadQuoteBytes {
            vm_id,
            compose_sha256,
            user_data,
            report,
            vcek_der,
            ask_der,
            ark_der,
            compose,
            observation_cbor,
            observation,
        })
    }
}

/// `format` of verdict v1.
pub const VERDICT_FORMAT_V1: &str = "hippius.app-verdict.v1";
/// Verifier library version recorded in `facts.verifier.version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Guest policy bit enabling a migration agent (`must` be clear).
pub const POLICY_MIGRATE_MA: u64 = 1 << 18;
/// Guest policy bit enabling SEV-SNP guest debug (`must` be clear).
pub const POLICY_DEBUG: u64 = 1 << 19;

/// Provisional TCB floor caveat included while `BUILTIN_FLOOR_RECONCILED` is `false`.
pub const NOTE_TCB_FLOOR_PROVISIONAL: &str = "tcb-floor-provisional: the built-in TCB floor v1 is the fleet's recorded TCB, not yet reconciled component by component with AMD's SEV security bulletins (tee, and bootloader on Turin, are not floored above 0)";
/// Provisional kernel floor caveat included while [`KERNEL_FLOOR_RECONCILED`] is `false`.
pub const NOTE_KERNEL_FLOOR_PROVISIONAL: &str = "kernel-floor-provisional: the kernel floor v1 (Ubuntu 24.04 >= 6.8.0-39, #1855) is not yet reconciled with the Ubuntu security notices for every fix it should require";
/// Bounded lazy index scan caveat.
pub const NOTE_MANIFEST_SEARCH_BOUNDED: &str = "manifest-search-bounded: the index lists more manifests than this verifier scanned (newest first, narrowed by verity root); a refusal at manifest or digest is INCONCLUSIVE, not a negative attestation (verify with the CLI, which reads the whole index, or pin the manifest)";
/// Note emitted when multiple indexed manifests with identical identity match an unset hint.
pub const NOTE_SEVERAL_MANIFESTS_BY_MEASUREMENT: &str = "several-manifests-by-measurement: the evidence names no manifest and several indexed manifests with the same identity (source commit, image, bake, guest release) reproduce its measurement (all in facts.matched_manifests); the one shown is the first by SHA-256";

/// Highest attestation level reached by [`verify`] or [`verify_workload_quote`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// A step before `launched` failed; nothing is proven.
    None,
    /// Launch measurement, chain, policy, TCB, compose hash, and `REPORT_DATA` binding passed.
    Launched,
    /// `Launched` plus the runner's signed observation matches the compose's running services.
    Running,
}

/// Ordered verification steps (`failed_step` in [`Verdict`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Step {
    /// Evidence or quote JSON envelope and observation CBOR decoding.
    Evidence,
    /// Raw SEV-SNP report shape, version, and non-zero `CHIP_ID`.
    Report,
    /// AMD ARK -> ASK -> VCEK certificate chain and ECDSA-P384 signature.
    Chain,
    /// Candidate manifest selection or multi-manifest ambiguity.
    Manifest,
    /// Measured cmdline template v1 and envelope field cross-check.
    Cmdline,
    /// OVMF + kernel + initrd + cmdline + VMSA launch digest match.
    Digest,
    /// Measured kernel hash lookup and security floor.
    Kernel,
    /// Guest policy (`DEBUG == 0`, `MIGRATE_MA == 0`) and `VMPL`.
    Policy,
    /// Per-component TCB floor and rollback checks.
    Tcb,
    /// Compose hash match, grammar v1, and workload `guest_socket` grant.
    Compose,
    /// `REPORT_DATA`, challenge nonce, RA-TLS SPKI/ALPN/cert, or quote service/`user_data` binding.
    Binding,
    /// Runner state, foreign container count, and per-service running image digests.
    Running,
}

/// Residual trust surfaces reported on every verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Residual {
    /// Host-supplied QEMU ACPI AML tables before measured checks.
    HostAcpi,
    /// Host interrupt and `#VC` injection until Restricted Injection ships.
    InterruptInjection,
    /// Measured kernel not in the built-in table (`--allow-unknown-kernel`).
    KernelUnverified,
    /// Network path traverses operator-controlled WireGuard/edge routing.
    NetworkOperatorControlled,
}

/// How the challenge nonce was generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NonceSource {
    /// Freshly drawn CSPRNG nonce for a live request.
    Fresh,
    /// Caller-supplied nonce (recorded evidence).
    Caller,
}

/// How the RA-TLS leaf SPKI digest was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpkiSource {
    /// Extracted directly from the TLS 1.3 handshake carrying the evidence.
    Handshake,
    /// Supplied by the caller (recorded evidence).
    Caller,
}

/// Presence of the RA-TLS X.509 extension (`2.23.133.5.4.9`) on the server leaf certificate.
#[derive(Clone, Copy, Debug)]
pub enum CertExtension<'a> {
    /// Leaf certificate was not provided (recorded evidence without cert).
    NotProvided,
    /// Handshake leaf certificate lacked OID `2.23.133.5.4.9` (rejected at `Binding`).
    Absent,
    /// Raw DER `extnValue` payload of OID `2.23.133.5.4.9`.
    Value(&'a [u8]),
}

/// RA-TLS channel parameters verified by [`verify`].
#[derive(Clone, Copy, Debug)]
pub struct RaTlsChannel<'a> {
    /// SHA-256 of the leaf certificate's DER `SubjectPublicKeyInfo`.
    pub spki_sha256: [u8; 32],
    /// Whether `spki_sha256` came from the live handshake or caller input.
    pub spki_source: SpkiSource,
    /// Leaf certificate's RA-TLS boot extension.
    pub cert_extension: CertExtension<'a>,
    /// Optional SPKI SHA-256 observed on `x-hippius.tls.port` (must match `:9443`).
    pub app_port_spki_sha256: Option<[u8; 32]>,
    /// Whether the `:9443` handshake negotiated ALPN `hippius-evidence/1`.
    pub evidence_alpn: Option<bool>,
}

/// Transport channel over which evidence was fetched (selects `REPORT_DATA` domain).
#[derive(Clone, Copy, Debug)]
pub enum Channel<'a> {
    /// Plain HTTP on `:9080` (`HIPPIUS_APP_EVIDENCE_REPORT_V1`).
    Http,
    /// RA-TLS on `:9443` (`HIPPIUS_APP_RA_TLS_REPORT_V1`).
    RaTls(RaTlsChannel<'a>),
}

/// Expected compose specification supplied by the caller.
#[derive(Clone, Copy, Debug)]
pub enum ExpectedCompose<'a> {
    /// Exact compose YAML bytes.
    Bytes(&'a [u8]),
    /// Expected 32-byte SHA-256 digest only.
    Sha256([u8; 32]),
    /// Accept and parse whatever compose the VM published in `compose_b64`.
    FromEvidence,
}

/// Verifier build and floor metadata recorded in [`Facts`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifierFacts {
    /// Verifier crate version.
    pub version: &'static str,
    /// Built-in TCB floor table version.
    pub builtin_tcb_floor_v: u32,
    /// Whether the built-in TCB floor is reconciled with AMD bulletins.
    pub builtin_tcb_floor_reconciled: bool,
    /// Built-in kernel floor table version.
    pub kernel_floor_v: u32,
    /// Whether the built-in kernel floor is reconciled with distro notices.
    pub kernel_floor_reconciled: bool,
    /// SHA-256 of the kernel table JSON used.
    pub kernel_table_sha256: String,
    /// Measured cmdline template version.
    pub cmdline_template_v: u32,
}

/// Report TCBs, signing-key TCB, and applied floor recorded in [`Facts`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TcbFacts {
    /// Report `reported_tcb`.
    pub reported: TcbJson,
    /// Report `launch_tcb`.
    pub launch: TcbJson,
    /// Report `current_tcb`.
    pub current: TcbJson,
    /// Report `committed_tcb`.
    pub committed: TcbJson,
    /// VCEK extension TCB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<TcbJson>,
    /// Effective TCB floor applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub floor: Option<TcbJson>,
}

/// Measured kernel provenance facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KernelFacts {
    /// Measured kernel SHA-256.
    pub sha256: String,
    /// `"verifier-table"` or `"unverified"`.
    pub source: &'static str,
    /// Distro name if found in the table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    /// Kernel release (`uname -r`) if found in the table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// Binary package version if found in the table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Binary package name if found in the table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Kernel config SHA-256 if found in the table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    /// Display-only `manifest.kernel_meta.version`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_kernel_meta_version: Option<String>,
}

/// Display view of one observed service in [`ObservationFacts`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ObservedServiceFacts {
    /// Service name.
    pub name: String,
    /// `"sha256:<64 lowercase hex>"`.
    pub image_digest: String,
    /// Container status.
    pub status: String,
}

/// Display view of [`Observation`] in [`Facts`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ObservationFacts {
    /// Runner state.
    pub state: String,
    /// Runner version.
    pub runner: String,
    /// Override transform version.
    pub transform_v: u64,
    /// Observed services.
    pub services: Vec<ObservedServiceFacts>,
    /// Foreign container count.
    pub foreign: u64,
}

/// Display view of one compose service in [`ComposeFacts`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComposeServiceFacts {
    /// Service name.
    pub name: String,
    /// Digest-pinned image reference.
    pub image: String,
    /// Published ports (`"<published>:<target>/tcp"`).
    pub ports: Vec<String>,
    /// Optional command (`$$` unescaped to `$`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Optional entrypoint (`$$` unescaped to `$`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    /// Environment map (`$$` unescaped to `$`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
    /// Mounted secret names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
}

/// Display view of the validated compose in [`Facts`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComposeFacts {
    /// `"local"` or `"evidence"`.
    pub source: &'static str,
    /// Validated services.
    pub services: Vec<ComposeServiceFacts>,
    /// Effective logs mode.
    pub logs: String,
    /// Whether `publish_compose: true`.
    pub publish_compose: bool,
    /// Declared secret names.
    pub secret_names: Vec<String>,
    /// Allowed upgrade-from compose hashes.
    pub upgrade_from: Vec<String>,
}

/// Authenticated facts progressively populated as verification steps succeed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Facts {
    /// Verifier version and floor metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifier: Option<VerifierFacts>,
    /// Challenge nonce in lowercase hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce_hex: Option<String>,
    /// Source of the challenge nonce.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce_source: Option<NonceSource>,
    /// RA-TLS leaf SPKI SHA-256 in lowercase hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    /// Source of the RA-TLS leaf SPKI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spki_source: Option<SpkiSource>,
    /// Verified report ABI version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_version: Option<u32>,
    /// Verified EPYC processor family.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<Product>,
    /// Verified endorsement signer (`vcek`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<Signer>,
    /// Verified 64-byte `CHIP_ID` in lowercase hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chip_id: Option<String>,
    /// Report and VCEK TCB versions plus floor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcb: Option<TcbFacts>,
    /// Manifest trust mode (`pinned` or `index`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_trust: Option<TrustMode>,
    /// Chosen manifest SHA-256.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    /// All trusted manifests reproducing the launch measurement.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matched_manifests: Vec<String>,
    /// How the chosen manifest was located (`hint` or `measurement`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_found_by: Option<FoundBy>,
    /// Manifest image family name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Manifest bake identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bake_id: Option<String>,
    /// Manifest guest release number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_release: Option<u64>,
    /// Manifest runner version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_version: Option<String>,
    /// Manifest runner git commit SHA.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_source_commit: Option<String>,
    /// Measured kernel provenance facts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<KernelFacts>,
    /// Verified guest policy (`0x`-hex).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Verified report `VMPL`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmpl: Option<u32>,
    /// Verified measured `hippius.vm_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_id: Option<String>,
    /// Verified measured `hippius.compose_sha256`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_sha256: Option<String>,
    /// Number of VMSAs proven by launch measurement match.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_vmsas: Option<u32>,
    /// Verified 48-byte launch measurement in lowercase hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measurement: Option<String>,
    /// Parsed compose summary when compose YAML bytes are available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose: Option<ComposeFacts>,
    /// Authenticated `observation_cbor_b64`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_cbor_b64: Option<String>,
    /// Authenticated decoded observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation: Option<ObservationFacts>,
    /// Whether `REPORT_DATA` bound `spki_sha256` (RA-TLS only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spki_bound: Option<bool>,
    /// `true` iff RA-TLS `Binding` passed with `SpkiSource::Handshake`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_bound: Option<bool>,
    /// Workload quote calling service name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote_service: Option<String>,
    /// Workload quote `user_data` in canonical base64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote_user_data_b64: Option<String>,
    /// Workload quote `user_data` in lowercase hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote_user_data_hex: Option<String>,
}

/// Complete attestation verdict v1 (`hippius.app-verdict.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Verdict {
    /// Verdict schema identifier (`"hippius.app-verdict.v1"`).
    pub format: &'static str,
    /// Attestation level achieved (`none`, `launched`, or `running`).
    pub level: Level,
    /// First step that did not pass, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<Step>,
    /// Human-readable reason for `failed_step`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Residual trust surfaces.
    pub residuals: Vec<Residual>,
    /// Floor and search notes.
    pub notes: Vec<&'static str>,
    /// Authenticated facts established prior to any failure.
    pub facts: Facts,
}

/// Formats `verdict` as pretty JSON without a trailing newline.
pub fn verdict_json(verdict: &Verdict) -> String {
    serde_json::to_string_pretty(verdict).expect("Verdict serializes")
}

/// Inputs to [`verify`] for HTTP (`:9080`) or RA-TLS (`:9443`) app evidence.
#[derive(Debug)]
pub struct VerifyInput<'a> {
    /// Raw evidence v1 JSON bytes.
    pub evidence_json: &'a [u8],
    /// 32-byte challenge nonce (all-zero is rejected).
    pub nonce: [u8; 32],
    /// Source of `nonce`.
    pub nonce_source: NonceSource,
    /// Transport channel (`Http` or `RaTls`).
    pub channel: Channel<'a>,
    /// Expected compose specification.
    pub expected_compose: ExpectedCompose<'a>,
    /// Trusted manifest set.
    pub manifests: &'a TrustedManifests,
    /// Available OVMF firmware images (matched by SHA-256).
    pub ovmf_images: &'a [Vec<u8>],
    /// VCEK DER certificates fetched from AMD KDS.
    pub fetched_vceks: &'a [Vec<u8>],
    /// Pinned AMD ARK/ASK trust roots.
    pub roots: &'a TrustRoots,
    /// Distro kernel table.
    pub kernel_table: &'a KernelTable,
    /// Lowercase hex SHA-256 of the kernel table JSON.
    pub kernel_table_sha256: &'a str,
    /// Whether an unknown kernel is downgraded to [`Residual::KernelUnverified`].
    pub allow_unknown_kernel: bool,
}

/// Inputs to [`verify_workload_quote`] for `/run/hippius/guest.sock` quotes.
#[derive(Debug)]
pub struct WorkloadQuoteVerifyInput<'a> {
    /// Raw workload quote v1 JSON bytes.
    pub quote_json: &'a [u8],
    /// Optional expected calling compose service name.
    pub expected_service: Option<&'a str>,
    /// Optional expected `user_data` payload.
    pub expected_user_data: Option<&'a [u8]>,
    /// Expected compose specification.
    pub expected_compose: ExpectedCompose<'a>,
    /// Trusted manifest set.
    pub manifests: &'a TrustedManifests,
    /// Available OVMF firmware images.
    pub ovmf_images: &'a [Vec<u8>],
    /// VCEK DER certificates fetched from AMD KDS.
    pub fetched_vceks: &'a [Vec<u8>],
    /// Pinned AMD ARK/ASK trust roots.
    pub roots: &'a TrustRoots,
    /// Distro kernel table.
    pub kernel_table: &'a KernelTable,
    /// Lowercase hex SHA-256 of the kernel table JSON.
    pub kernel_table_sha256: &'a str,
    /// Whether an unknown kernel is downgraded to [`Residual::KernelUnverified`].
    pub allow_unknown_kernel: bool,
}

type StepResult<T> = Result<T, (Step, String)>;

fn fail<T>(step: Step, why: impl Into<String>) -> StepResult<T> {
    Err((step, why.into()))
}

fn hex_policy(p: u64) -> String {
    format!("{p:#x}")
}

/// Checks guest policy (`DEBUG == 0`, `MIGRATE_MA == 0`, exact manifest match) and `VMPL`.
pub(crate) fn check_policy(
    policy: u64,
    vmpl: u32,
    manifest_policy: u64,
    manifest_vmpl: u32,
) -> Result<(), String> {
    if policy & (POLICY_DEBUG | POLICY_MIGRATE_MA) != 0 {
        return Err(format!(
            "policy {} allows debug or a migration agent",
            hex_policy(policy)
        ));
    }
    if policy != manifest_policy {
        return Err(format!(
            "policy {} is not the manifest's {}",
            hex_policy(policy),
            hex_policy(manifest_policy)
        ));
    }
    if vmpl != manifest_vmpl {
        return Err(format!("VMPL {vmpl} is not the manifest's {manifest_vmpl}"));
    }
    Ok(())
}

/// Checks that `image`'s SHA-384 matches `ovmf.sha384`.
pub(crate) fn check_ovmf_sha384(image: &[u8], ovmf: &Ovmf) -> Result<(), &'static str> {
    if hex(&Sha384::digest(image)) != ovmf.sha384 {
        return Err("its OVMF sha384 disagrees with its sha256");
    }
    Ok(())
}

fn as_container_sees(s: &str) -> String {
    s.replace("$$", "$")
}

fn image_digest(image: &str) -> Option<[u8; 32]> {
    image.rsplit_once("@sha256:").and_then(|(_, h)| hex32(h))
}

fn compose_facts(c: &Compose, source: &'static str) -> ComposeFacts {
    let services = c
        .services
        .iter()
        .map(|(name, s)| ComposeServiceFacts {
            name: name.clone(),
            image: s.image.clone(),
            ports: s
                .ports
                .iter()
                .map(|p| format!("{}:{}/tcp", p.published, p.target))
                .collect(),
            command: s
                .command
                .as_ref()
                .map(|v| v.iter().map(|a| as_container_sees(a)).collect()),
            entrypoint: s
                .entrypoint
                .as_ref()
                .map(|v| v.iter().map(|a| as_container_sees(a)).collect()),
            environment: s
                .environment
                .iter()
                .map(|(k, v)| (k.clone(), as_container_sees(v)))
                .collect(),
            secrets: s.secrets.clone(),
        })
        .collect();
    ComposeFacts {
        source,
        services,
        logs: c.x_hippius.logs_mode().to_owned(),
        publish_compose: c.x_hippius.publishes_compose(),
        secret_names: c.x_hippius.secret_names().to_vec(),
        upgrade_from: c.x_hippius.upgrade_from.clone().unwrap_or_default(),
    }
}

fn observation_facts(o: &Observation) -> ObservationFacts {
    ObservationFacts {
        state: o.state.clone(),
        runner: o.runner.clone(),
        transform_v: o.transform_v,
        services: o
            .services
            .iter()
            .map(|s| ObservedServiceFacts {
                name: s.name.clone(),
                image_digest: format!("sha256:{}", hex(&s.image_digest)),
                status: s.status.clone(),
            })
            .collect(),
        foreign: o.foreign,
    }
}

struct Run {
    facts: Facts,
    residuals: Vec<Residual>,
    notes: Vec<&'static str>,
}

impl Run {
    fn new(kernel_table_sha256: &str, mode: TrustMode) -> Self {
        Self {
            facts: Facts {
                verifier: Some(VerifierFacts {
                    version: VERSION,
                    builtin_tcb_floor_v: BUILTIN_FLOOR_V,
                    builtin_tcb_floor_reconciled: BUILTIN_FLOOR_RECONCILED,
                    kernel_floor_v: KERNEL_FLOOR_V,
                    kernel_floor_reconciled: KERNEL_FLOOR_RECONCILED,
                    kernel_table_sha256: kernel_table_sha256.to_owned(),
                    cmdline_template_v: TEMPLATE_V,
                }),
                manifest_trust: Some(mode),
                channel_bound: Some(false),
                ..Facts::default()
            },
            residuals: vec![
                Residual::HostAcpi,
                Residual::InterruptInjection,
                Residual::NetworkOperatorControlled,
            ],
            notes: Vec::new(),
        }
    }

    fn finish(mut self, outcome: StepResult<Option<(Step, String)>>) -> Verdict {
        self.residuals.sort();
        self.residuals.dedup();
        let (level, failed_step, reason) = match outcome {
            Ok(None) => (Level::Running, None, None),
            Ok(Some((step, why))) => (Level::Launched, Some(step), Some(why)),
            Err((step, why)) => (Level::None, Some(step), Some(why)),
        };
        let mut notes = Vec::new();
        if !BUILTIN_FLOOR_RECONCILED {
            notes.push(NOTE_TCB_FLOOR_PROVISIONAL);
        }
        if !KERNEL_FLOOR_RECONCILED {
            notes.push(NOTE_KERNEL_FLOOR_PROVISIONAL);
        }
        notes.append(&mut self.notes);
        Verdict {
            format: VERDICT_FORMAT_V1,
            level,
            failed_step,
            reason,
            residuals: self.residuals,
            notes,
            facts: self.facts,
        }
    }
}

/// Verifies an App Engine evidence v1 document over plain HTTP or RA-TLS. Never panics.
pub fn verify(input: &VerifyInput<'_>) -> Verdict {
    let mut run = Run::new(input.kernel_table_sha256, input.manifests.mode());
    run.facts.nonce_hex = Some(hex(&input.nonce));
    run.facts.nonce_source = Some(input.nonce_source);
    if let Channel::RaTls(c) = input.channel {
        run.facts.spki_sha256 = Some(hex(&c.spki_sha256));
        run.facts.spki_source = Some(c.spki_source);
    }
    let outcome = run.steps(input);
    run.finish(outcome)
}

/// Verifies a workload guest-socket quote v1 document (`HIPPIUS_APP_WORKLOAD_QUOTE_V1`). Never
/// panics.
pub fn verify_workload_quote(input: &WorkloadQuoteVerifyInput<'_>) -> Verdict {
    let mut run = Run::new(input.kernel_table_sha256, input.manifests.mode());
    let outcome = run.quote_steps(input);
    run.finish(outcome)
}

struct VerifiedLaunch<'m> {
    parsed: ParsedReport,
    chosen: &'m TrustedManifest,
    floor: TcbJson,
    token: [u8; 32],
    compose: Option<Compose>,
}

impl Run {
    fn steps(&mut self, input: &VerifyInput<'_>) -> StepResult<Option<(Step, String)>> {
        if input.nonce == [0_u8; 32] {
            return fail(
                Step::Binding,
                "an all-zero nonce is not a challenge (it is the RA-TLS certificate's fixed nonce)",
            );
        }
        let (ev, eb) = Evidence::parse(input.evidence_json).map_err(|e| (Step::Evidence, e))?;
        let launch = self.verify_launch(input, &ev, &eb, "evidence")?;
        if !ct_eq(&eb.nonce, &input.nonce) {
            return fail(Step::Binding, "the evidence answers another nonce");
        }
        let (expected, what) = match input.channel {
            Channel::Http => {
                if eb.spki_sha256.is_some() {
                    return fail(
                        Step::Binding,
                        "RA-TLS evidence (spki_sha256) on a plain-HTTP channel: the layout follows the channel",
                    );
                }
                let rd = app_evidence(&input.nonce, &eb.vm_id, &launch.token, &eb.observation_cbor)
                    .expect("distinct preimage keys");
                (rd, "nonce, vm_id, compose and observation")
            }
            Channel::RaTls(c) => (
                ra_tls_binding(input, &c, &ev, &eb, &launch)?,
                "nonce, TLS key, vm_id, compose and observation",
            ),
        };
        if !ct_eq(&expected, &launch.parsed.report_data) {
            return fail(
                Step::Binding,
                format!("REPORT_DATA does not bind this {what}"),
            );
        }
        if let Channel::RaTls(c) = input.channel {
            self.facts.spki_bound = Some(true);
            self.facts.channel_bound = Some(c.spki_source == SpkiSource::Handshake);
        }
        self.facts.observation_cbor_b64 = Some(ev.observation_cbor_b64);
        self.facts.observation = Some(observation_facts(&eb.observation));
        Ok(Self::running(
            &eb.observation,
            launch.compose.as_ref(),
            &launch.chosen.manifest.runner,
        ))
    }

    fn quote_steps(
        &mut self,
        input: &WorkloadQuoteVerifyInput<'_>,
    ) -> StepResult<Option<(Step, String)>> {
        let (wq, wqb) = WorkloadQuote::parse(input.quote_json).map_err(|e| (Step::Evidence, e))?;
        let as_ev = Evidence {
            format: EVIDENCE_FORMAT_V1.to_owned(),
            nonce_hex: "0".repeat(64),
            vm_id: wq.vm_id.clone(),
            compose_sha256: wq.compose_sha256.clone(),
            measured_cmdline: wq.measured_cmdline.clone(),
            vcpus: wq.vcpus,
            manifest_sha256: wq.manifest_sha256.clone(),
            report_b64: wq.report_b64.clone(),
            certs: wq.certs.clone(),
            spki_sha256: None,
            compose_b64: wq.compose_b64.clone(),
            observation_cbor_b64: wq.observation_cbor_b64.clone(),
        };
        let shim_eb = EvidenceBytes {
            nonce: [0_u8; 32],
            vm_id: wqb.vm_id.clone(),
            compose_sha256: wqb.compose_sha256,
            report: wqb.report.clone(),
            vcek_der: wqb.vcek_der.clone(),
            ask_der: wqb.ask_der.clone(),
            ark_der: wqb.ark_der.clone(),
            spki_sha256: None,
            compose: wqb.compose.clone(),
            observation_cbor: wqb.observation_cbor.clone(),
            observation: wqb.observation.clone(),
        };
        let shim_in = VerifyInput {
            evidence_json: &[],
            nonce: [1_u8; 32],
            nonce_source: NonceSource::Caller,
            channel: Channel::Http,
            expected_compose: input.expected_compose,
            manifests: input.manifests,
            ovmf_images: input.ovmf_images,
            fetched_vceks: input.fetched_vceks,
            roots: input.roots,
            kernel_table: input.kernel_table,
            kernel_table_sha256: input.kernel_table_sha256,
            allow_unknown_kernel: input.allow_unknown_kernel,
        };
        let launch = self.verify_launch(&shim_in, &as_ev, &shim_eb, "quote")?;
        check_quote_binding(input, &wq, &wqb, &launch)?;
        self.facts.quote_service = Some(wq.service);
        self.facts.quote_user_data_b64 = Some(wq.user_data_b64);
        self.facts.quote_user_data_hex = Some(hex(&wqb.user_data));
        self.facts.observation_cbor_b64 = Some(wq.observation_cbor_b64);
        self.facts.observation = Some(observation_facts(&wqb.observation));
        Ok(Self::running(
            &wqb.observation,
            launch.compose.as_ref(),
            &launch.chosen.manifest.runner,
        ))
    }
}

fn check_quote_binding(
    input: &WorkloadQuoteVerifyInput<'_>,
    wq: &WorkloadQuote,
    wqb: &WorkloadQuoteBytes,
    launch: &VerifiedLaunch<'_>,
) -> StepResult<()> {
    if let Some(c) = &launch.compose {
        if !c.services.contains_key(&wq.service) {
            return fail(
                Step::Compose,
                format!("service {:?} is not in the measured compose", wq.service),
            );
        }
        if !c
            .x_hippius
            .guest_socket_for(&wq.service)
            .is_some_and(GuestSocketCap::allows_quote)
        {
            return fail(
                Step::Compose,
                format!(
                    "service {:?} is not granted `quote: true` in `x-hippius.guest_socket`",
                    wq.service
                ),
            );
        }
    }
    if let Some(want_svc) = input.expected_service
        && wq.service != want_svc
    {
        return fail(
            Step::Binding,
            format!(
                "the quote is for service {:?}, expected {want_svc:?}",
                wq.service
            ),
        );
    }
    if let Some(want_ud) = input.expected_user_data
        && !ct_eq(&wqb.user_data, want_ud)
    {
        return fail(
            Step::Binding,
            "the quote's user_data differs from the expected user_data",
        );
    }
    let expected = app_workload_quote(
        &wqb.vm_id,
        &launch.token,
        &wq.service,
        &wqb.user_data,
        &wqb.observation_cbor,
    )
    .expect("validated service and user_data");
    if !ct_eq(&expected, &launch.parsed.report_data) {
        return fail(
            Step::Binding,
            "REPORT_DATA does not bind this vm_id, compose, service, user_data and observation",
        );
    }
    Ok(())
}

impl Run {
    fn verify_launch<'m>(
        &mut self,
        input: &'m VerifyInput<'_>,
        ev: &Evidence,
        eb: &EvidenceBytes,
        doc_kind: &str,
    ) -> StepResult<VerifiedLaunch<'m>> {
        let parsed = parse_report(&eb.report).map_err(|e| (Step::Report, e))?;
        let certs = CertInputs {
            vcek_der: eb.vcek_der.clone(),
            ask_der: eb.ask_der.clone(),
            ark_der: eb.ark_der.clone(),
            fetched_vceks: input.fetched_vceks.to_vec(),
        };
        let chain = verify_chain(&parsed, &certs, input.roots).map_err(|e| (Step::Chain, e))?;
        self.facts.report_version = Some(parsed.version);
        self.facts.product = Some(chain.product);
        self.facts.signer = Some(chain.signer);
        self.facts.chip_id = Some(hex(&parsed.chip_id));
        self.facts.measurement = Some(hex(&parsed.measurement));
        self.facts.tcb = Some(TcbFacts {
            reported: parsed.reported_tcb,
            launch: parsed.launch_tcb,
            current: parsed.current_tcb,
            committed: parsed.committed_tcb,
            signing_key: Some(chain.signing_key_tcb),
            floor: None,
        });
        self.facts.policy = Some(hex_policy(parsed.policy));
        self.facts.vmpl = Some(parsed.vmpl);

        if input.manifests.not_searched() > 0 {
            self.notes.push(NOTE_MANIFEST_SEARCH_BOUNDED);
        }
        let matched = Self::match_manifests(input, ev, &parsed, chain.product)?;
        let chosen = matched[0];
        self.check_multi_manifests(input.manifests.mode(), &ev.manifest_sha256, &matched)?;
        let found_by = if chosen.sha256 == ev.manifest_sha256 {
            FoundBy::Hint
        } else {
            FoundBy::Measurement
        };
        self.facts.matched_manifests = matched.iter().map(|m| m.sha256.clone()).collect();
        self.facts.manifest_found_by = Some(found_by);
        self.facts.manifest_sha256 = Some(chosen.sha256.clone());
        self.facts.image = Some(chosen.manifest.image.clone());
        self.facts.bake_id = Some(chosen.manifest.bake_id.clone());
        self.facts.guest_release = Some(chosen.manifest.guest_release);
        self.facts.runner_version = Some(chosen.manifest.runner.version.clone());
        self.facts.runner_source_commit = Some(chosen.manifest.runner.source_commit.clone());
        self.facts.launch_vmsas = Some(ev.vcpus);

        let app = check_cmdline(
            &ev.measured_cmdline,
            chosen.manifest.cmdline_template_v,
            &chosen.manifest.rootfs.verity_root,
        )
        .expect("match_manifests verified check_cmdline on chosen");
        self.facts.vm_id = Some(app.vm_id.clone());
        self.facts.compose_sha256 = Some(app.compose_sha256.clone());
        if app.vm_id != ev.vm_id || app.compose_sha256 != ev.compose_sha256 {
            return fail(
                Step::Cmdline,
                format!(
                    "the {doc_kind}'s vm_id/compose_sha256 differ from the measured cmdline tokens"
                ),
            );
        }
        self.kernel(input, chosen)?;
        let floor = self.check_matched_policy_and_tcb(&matched, &parsed, chain)?;
        let token = hex32(&app.compose_sha256).expect("check_cmdline validated 64 lowercase hex");
        let compose = self.compose(input, eb, &token)?;
        Ok(VerifiedLaunch {
            parsed,
            chosen,
            floor,
            token,
            compose,
        })
    }

    fn check_multi_manifests(
        &mut self,
        mode: TrustMode,
        hint: &str,
        matched: &[&TrustedManifest],
    ) -> StepResult<()> {
        let chosen = matched[0];
        if matched.len() > 1 {
            fn identity(m: &TrustedManifest) -> (&str, &str, &str, u64) {
                (
                    &m.manifest.runner.source_commit,
                    &m.manifest.image,
                    &m.manifest.bake_id,
                    m.manifest.guest_release,
                )
            }
            match mode {
                TrustMode::Index if is_unset_hint(hint) => {
                    if let Some(m) = matched.iter().find(|m| identity(m) != identity(chosen)) {
                        return fail(
                            Step::Manifest,
                            format!(
                                "the evidence names no manifest and indexed manifests {} and {} both reproduce this measurement but name different identities: pin the one you trust",
                                chosen.sha256, m.sha256
                            ),
                        );
                    }
                    self.notes.push(NOTE_SEVERAL_MANIFESTS_BY_MEASUREMENT);
                }
                // A manifest published again for the same image (a higher `min_tcb`, say)
                // reproduces the same measurement: it is accepted when it names the same
                // identity, and every matched manifest's floor still applies.
                TrustMode::Index | TrustMode::Pinned => {
                    let kind = if mode == TrustMode::Pinned {
                        "pinned"
                    } else {
                        "indexed"
                    };
                    if let Some(m) = matched.iter().find(|m| identity(m) != identity(chosen)) {
                        return fail(
                            Step::Manifest,
                            format!(
                                "{kind} manifests {} and {} reproduce this measurement but name another source commit / image / bake / guest release",
                                chosen.sha256, m.sha256
                            ),
                        );
                    }
                }
            }
        }
        for m in matched {
            if m.manifest.runner.version != chosen.manifest.runner.version
                || m.manifest.runner.transform != chosen.manifest.runner.transform
            {
                return fail(
                    Step::Manifest,
                    format!(
                        "manifests {} and {} share a digest but name different runners/transforms",
                        chosen.sha256, m.sha256
                    ),
                );
            }
        }
        Ok(())
    }

    fn check_matched_policy_and_tcb(
        &mut self,
        matched: &[&TrustedManifest],
        parsed: &ParsedReport,
        chain: ChainVerified,
    ) -> StepResult<TcbJson> {
        let chosen = matched[0];
        for m in matched {
            if m.policy != chosen.policy || m.manifest.vmpl != chosen.manifest.vmpl {
                return fail(
                    Step::Policy,
                    format!(
                        "manifests {} and {} share a digest but not a policy/VMPL",
                        chosen.sha256, m.sha256
                    ),
                );
            }
        }
        check_policy(
            parsed.policy,
            parsed.vmpl,
            chosen.policy,
            chosen.manifest.vmpl,
        )
        .map_err(|e| (Step::Policy, e))?;

        let mut floor = builtin_floor(chain.product);
        for m in matched {
            if let Some(t) = m.manifest.min_tcb.for_product(chain.product) {
                floor = component_max(floor, *t);
            }
        }
        if let Some(t) = self.facts.tcb.as_mut() {
            t.floor = Some(floor);
        }
        check_tcb(
            &ReportTcbs {
                reported: parsed.reported_tcb,
                launch: parsed.launch_tcb,
                current: parsed.current_tcb,
                committed: parsed.committed_tcb,
                signing_key: chain.signing_key_tcb,
            },
            floor,
        )
        .map_err(|e| (Step::Tcb, e))?;
        Ok(floor)
    }

    fn match_manifests<'m>(
        input: &'m VerifyInput<'_>,
        ev: &Evidence,
        parsed: &ParsedReport,
        product: Product,
    ) -> StepResult<Vec<&'m TrustedManifest>> {
        let root = verity_root_of(&ev.measured_cmdline).ok_or_else(|| {
            (
                Step::Cmdline,
                "the measured cmdline does not carry exactly one dm-verity.root".to_owned(),
            )
        })?;
        let by_measurement =
            input.manifests.mode() == TrustMode::Index && is_unset_hint(&ev.manifest_sha256);
        let unscanned = input.manifests.not_searched();
        let inconclusive = |why: String| {
            if unscanned == 0 {
                why
            } else {
                format!(
                    "INCONCLUSIVE (not a negative attestation): {unscanned} indexed manifest(s) were not scanned; {why}"
                )
            }
        };
        let candidates = input.manifests.candidates(root, &ev.manifest_sha256);
        if candidates.is_empty() {
            if let Some(why) = input.manifests.withdrawn_reason(&ev.manifest_sha256, root) {
                return fail(Step::Manifest, why);
            }
            if by_measurement {
                return fail(
                    Step::Manifest,
                    inconclusive(format!(
                        "the evidence names no manifest and no manifest in the index signed by the pinned release key has dm-verity.root {root}"
                    )),
                );
            }
            return fail(
                Step::Manifest,
                format!("no pinned manifest has dm-verity.root {root}"),
            );
        }
        let mut matched = Vec::new();
        let mut cmdline_refusal = None;
        let mut why: Vec<String> = Vec::new();
        for m in candidates {
            if let Err(r) = check_cmdline(
                &ev.measured_cmdline,
                m.manifest.cmdline_template_v,
                &m.manifest.rootfs.verity_root,
            ) {
                cmdline_refusal.get_or_insert(r);
                continue;
            }
            match digest_for(input, m, ev, product) {
                Ok(d) if ct_eq(&d, &parsed.measurement) => matched.push(m),
                Ok(d) => why.push(format!("{}: digest {}", m.sha256, hex(&d))),
                Err(e) => why.push(format!("{}: {e}", m.sha256)),
            }
        }
        if matched.is_empty() {
            if let Some(w) = input.manifests.withdrawn_reason(&ev.manifest_sha256, root) {
                return fail(Step::Manifest, w);
            }
            if why.is_empty()
                && let Some(r) = cmdline_refusal
            {
                return fail(Step::Cmdline, r);
            }
            return fail(
                Step::Digest,
                inconclusive(format!(
                    "no candidate manifest reproduces measurement {} ({})",
                    hex(&parsed.measurement),
                    why.join("; ")
                )),
            );
        }
        Ok(matched)
    }

    fn kernel(&mut self, input: &VerifyInput<'_>, chosen: &TrustedManifest) -> StepResult<()> {
        let sha = chosen.manifest.kernel.sha256.clone();
        let meta = Some(chosen.manifest.kernel_meta.version.clone());
        match assess_kernel(input.kernel_table, &sha) {
            KernelVerdict::Verified(e) => {
                self.facts.kernel = Some(KernelFacts {
                    sha256: sha,
                    source: "verifier-table",
                    distro: Some(e.distro),
                    release: Some(e.release),
                    version: Some(e.version),
                    package: Some(e.package),
                    config_sha256: Some(e.config_sha256),
                    manifest_kernel_meta_version: meta,
                });
                Ok(())
            }
            KernelVerdict::Unknown => {
                self.facts.kernel = Some(KernelFacts {
                    sha256: sha.clone(),
                    source: "unverified",
                    distro: None,
                    release: None,
                    version: None,
                    package: None,
                    config_sha256: None,
                    manifest_kernel_meta_version: meta,
                });
                if input.allow_unknown_kernel {
                    self.residuals.push(Residual::KernelUnverified);
                    Ok(())
                } else {
                    fail(
                        Step::Kernel,
                        format!("kernel {sha} is not in the verifier's kernel table"),
                    )
                }
            }
            KernelVerdict::BelowFloor(why) => fail(Step::Kernel, why),
        }
    }

    fn compose(
        &mut self,
        input: &VerifyInput<'_>,
        eb: &EvidenceBytes,
        token: &[u8; 32],
    ) -> StepResult<Option<Compose>> {
        let hashes_to_token = |b: &[u8]| ct_eq(&Sha256::digest(b), token);
        if let Some(published) = &eb.compose
            && !hashes_to_token(published)
        {
            return fail(
                Step::Compose,
                "the evidence's compose_b64 does not hash to the measured token",
            );
        }
        let (bytes, source) = match input.expected_compose {
            ExpectedCompose::Bytes(b) => {
                if !hashes_to_token(b) {
                    return fail(
                        Step::Compose,
                        format!(
                            "the measured compose is {} but yours is {}",
                            hex(token),
                            hex(&Sha256::digest(b))
                        ),
                    );
                }
                (Some(b.to_vec()), "local")
            }
            ExpectedCompose::Sha256(want) => {
                if !ct_eq(&want, token) {
                    return fail(
                        Step::Compose,
                        format!(
                            "the measured compose is {} but you expect {}",
                            hex(token),
                            hex(&want)
                        ),
                    );
                }
                (eb.compose.clone(), "evidence")
            }
            ExpectedCompose::FromEvidence => match &eb.compose {
                Some(b) => (Some(b.clone()), "evidence"),
                None => {
                    return fail(
                        Step::Compose,
                        "no expected compose given and the VM does not publish its compose",
                    );
                }
            },
        };
        let Some(b) = bytes else {
            return Ok(None);
        };
        let c = grammar::parse(&b).map_err(|r| {
            (
                Step::Compose,
                format!("the measured compose fails grammar v1: {r}"),
            )
        })?;
        self.facts.compose = Some(compose_facts(&c, source));
        Ok(Some(c))
    }

    fn running(
        o: &Observation,
        compose: Option<&Compose>,
        runner: &Runner,
    ) -> Option<(Step, String)> {
        let not = |why: String| Some((Step::Running, why));
        if o.state != "running" {
            return not(format!("the runner reports state {:?}", o.state));
        }
        if o.transform_v != runner.transform || o.runner != runner.version {
            return not(format!(
                "the observation is from runner {} transform v{}, the manifest names runner {} transform v{}",
                o.runner, o.transform_v, runner.version, runner.transform
            ));
        }
        if o.foreign != 0 {
            return not(format!("{} container(s) outside the project", o.foreign));
        }
        let Some(c) = compose else {
            return not(
                "the compose bytes are needed to compare services (pass --compose-file)".to_owned(),
            );
        };
        let want: Vec<(&String, Option<[u8; 32]>)> = c
            .services
            .iter()
            .map(|(n, s)| (n, image_digest(&s.image)))
            .collect();
        if want.len() != o.services.len() {
            return not(format!(
                "{} services observed, the compose has {}",
                o.services.len(),
                want.len()
            ));
        }
        for ((name, digest), seen) in want.iter().zip(&o.services) {
            if *name != &seen.name {
                return not(format!(
                    "observed service {:?}, expected {name:?}",
                    seen.name
                ));
            }
            if *digest != Some(seen.image_digest) {
                return not(format!(
                    "service {name}: the observed image digest is not the compose's"
                ));
            }
            if seen.status != "running" && !completed_one_shot(c, o, name, &seen.status) {
                return not(format!("service {name} is {:?}, not running", seen.status));
            }
        }
        None
    }
}

/// Whether `name`, observed with `status`, is a one-shot service that finished as the compose
/// asks: it has exited, it is never restarted (`restart` unset or `"no"`), and a service the
/// runner observes `running` depends on it with `service_completed_successfully` and
/// `required: true`. The engine starts such a dependent only after the one-shot exits with
/// status 0 (a dependency that is not required starts it anyway), so the dependent running is
/// the proof of success the observation, which carries no exit code, cannot give.
fn completed_one_shot(c: &Compose, o: &Observation, name: &str, status: &str) -> bool {
    let never_restarted = c
        .services
        .get(name)
        .is_some_and(|s| matches!(s.restart.as_deref(), None | Some("no")));
    let awaited_by_running = c.services.iter().any(|(other, s)| {
        s.depends_on
            .get(name)
            .is_some_and(|d| d.required && d.condition == "service_completed_successfully")
            && o.services
                .iter()
                .any(|seen| seen.name == *other && seen.status == "running")
    });
    status == "exited" && never_restarted && awaited_by_running
}

fn bind_ra_tls(
    eb: &EvidenceBytes,
    expected_nonce: &[u8; 32],
    connection_spki_sha256: &[u8; 32],
) -> Result<[u8; REPORT_DATA_LEN], String> {
    if !ct_eq(&eb.nonce, expected_nonce) {
        return Err("ra-tls-nonce: the evidence does not carry the expected nonce".to_owned());
    }
    let Some(spki) = eb.spki_sha256 else {
        return Err("ra-tls-spki: RA-TLS evidence names no `spki_sha256`".to_owned());
    };
    if !ct_eq(&spki, connection_spki_sha256) {
        return Err("ra-tls-spki: `spki_sha256` is not the connection's SPKI".to_owned());
    }
    Ok(app_ra_tls(
        &eb.nonce,
        &spki,
        &eb.vm_id,
        &eb.compose_sha256,
        &eb.observation_cbor,
    )
    .expect("distinct preimage keys"))
}

fn ra_tls_binding(
    input: &VerifyInput<'_>,
    c: &RaTlsChannel<'_>,
    ev: &Evidence,
    eb: &EvidenceBytes,
    launch: &VerifiedLaunch<'_>,
) -> StepResult<[u8; REPORT_DATA_LEN]> {
    if c.spki_source == SpkiSource::Handshake && c.evidence_alpn != Some(true) {
        return fail(
            Step::Binding,
            "the evidence connection did not negotiate ALPN hippius-evidence/1: it may be the app's TLS port, which holds the same key",
        );
    }
    match c.cert_extension {
        CertExtension::NotProvided => {}
        CertExtension::Absent => {
            return fail(
                Step::Binding,
                "the TLS certificate carries no RA-TLS evidence extension (2.23.133.5.4.9)",
            );
        }
        CertExtension::Value(v) => cert_evidence(input, (v, &c.spki_sha256), (ev, eb), launch)?,
    }
    if let Some(app) = c.app_port_spki_sha256
        && !ct_eq(&app, &c.spki_sha256)
    {
        return fail(
            Step::Binding,
            format!(
                "the app port presented TLS key {} but the evidence port {}",
                hex(&app),
                hex(&c.spki_sha256)
            ),
        );
    }
    bind_ra_tls(eb, &input.nonce, &c.spki_sha256).map_err(|e| (Step::Binding, e))
}

fn cert_evidence(
    input: &VerifyInput<'_>,
    (extension, spki_sha256): (&[u8], &[u8; 32]),
    (ev, eb): (&Evidence, &EvidenceBytes),
    launch: &VerifiedLaunch<'_>,
) -> StepResult<()> {
    let fresh = &launch.parsed;
    let floor = launch.floor;
    let bad = |why: String| {
        (
            Step::Binding,
            format!("the TLS certificate's evidence: {why}"),
        )
    };
    let inner_json = decode_cmw_extension(extension).map_err(bad)?;
    let (cert_ev, cert_eb) = Evidence::parse(&inner_json).map_err(bad)?;
    let expected_rd = bind_ra_tls(&cert_eb, &CERT_NONCE, spki_sha256).map_err(bad)?;
    if cert_eb.compose.is_some() {
        return Err(bad(
            "ra-tls-compose: the certificate's evidence carries no `compose_b64`".to_owned(),
        ));
    }
    if cert_eb.observation.state != CERT_OBSERVATION_STATE {
        return Err(bad(format!(
            "ra-tls-observation: the certificate's observation is `{CERT_OBSERVATION_STATE}`"
        )));
    }
    if cert_eb.vm_id != eb.vm_id
        || !ct_eq(&cert_eb.compose_sha256, &eb.compose_sha256)
        || cert_ev.measured_cmdline != ev.measured_cmdline
        || cert_ev.vcpus != ev.vcpus
    {
        return Err(bad(
            "it names another VM, compose or boot than the fresh evidence".to_owned(),
        ));
    }
    let parsed = parse_report(&cert_eb.report).map_err(bad)?;
    let mut vceks: Vec<Vec<u8>> = eb.vcek_der.iter().cloned().collect();
    vceks.extend(input.fetched_vceks.iter().cloned());
    let certs = CertInputs {
        vcek_der: cert_eb.vcek_der,
        ask_der: cert_eb.ask_der,
        ark_der: cert_eb.ark_der,
        fetched_vceks: vceks,
    };
    let chain = verify_chain(&parsed, &certs, input.roots).map_err(bad)?;
    if !ct_eq(&parsed.chip_id, &fresh.chip_id)
        || !ct_eq(&parsed.measurement, &fresh.measurement)
        || parsed.policy != fresh.policy
        || parsed.vmpl != fresh.vmpl
    {
        return Err(bad(
            "its report is from another chip, measurement, policy or VMPL than the fresh one"
                .to_owned(),
        ));
    }
    if !same_tcb(parsed.launch_tcb, fresh.launch_tcb) {
        return Err(bad(
            "its report's launch TCB differs from the fresh report's".to_owned(),
        ));
    }
    check_tcb(
        &ReportTcbs {
            reported: parsed.reported_tcb,
            launch: parsed.launch_tcb,
            current: parsed.current_tcb,
            committed: parsed.committed_tcb,
            signing_key: chain.signing_key_tcb,
        },
        floor,
    )
    .map_err(|e| bad(format!("its report is below the TCB floor: {e}")))?;
    if !ct_eq(&parsed.report_data, &expected_rd) {
        return Err(bad(
            "its REPORT_DATA does not bind the zero nonce, this TLS key, vm_id, compose and observation"
                .to_owned(),
        ));
    }
    Ok(())
}

fn digest_for(
    input: &VerifyInput<'_>,
    m: &TrustedManifest,
    ev: &Evidence,
    product: Product,
) -> Result<[u8; LD_LEN], String> {
    let ovmf = input
        .ovmf_images
        .iter()
        .find(|b| hex(&Sha256::digest(b)) == m.manifest.ovmf.sha256)
        .ok_or("its OVMF is not available")?;
    check_ovmf_sha384(ovmf, &m.manifest.ovmf)?;
    let kernel = hex32(&m.manifest.kernel.sha256).expect("TrustedManifest validated 64 hex");
    let initrd = hex32(&m.manifest.initrd.sha256).expect("TrustedManifest validated 64 hex");
    launch_digest(&DigestInputs {
        ovmf,
        kernel_sha256: kernel,
        initrd_sha256: initrd,
        cmdline: &ev.measured_cmdline,
        vcpus: ev.vcpus,
        vcpu_model: product.vcpu_model(),
        guest_features: m.manifest.guest_features,
    })
}

#[cfg(test)]
mod tests {
    use super::super::amd::tests::SyntheticAmd;
    use super::super::digest::tests::synthetic_ovmf;
    use super::super::manifest::{
        Engine, Initrd, Kernel, KernelMeta, Manifest, MinTcb, Rootfs, builtin_kernel_table,
    };
    use super::super::ratls::encode_cmw_extension;
    use super::*;

    fn sample_obs(state: &str) -> Observation {
        Observation {
            state: state.to_owned(),
            runner: "hippius-app-runner/0.1.0".to_owned(),
            transform_v: 1,
            services: vec![ObservedService {
                name: "gateway".to_owned(),
                image_digest: [0xaa; 32],
                status: "running".to_owned(),
            }],
            foreign: 0,
        }
    }

    #[test]
    fn observation_and_workload_quote_envelopes_enforce_strict_rules() {
        let info = derive_key_info("gateway", "/db/master", "aes-256-gcm").unwrap();
        assert_eq!(info[0], 0x84); // 4-element CBOR array

        let obs = sample_obs("running");
        let obs_cbor = obs.encode().unwrap();
        assert_eq!(Observation::decode(&obs_cbor).unwrap(), obs);

        // Forward tolerance: unknown additive fields (including booleans, null, and negative ints)
        // are ignored while bad key forms still fail closed.
        let mut entries = vec![
            (
                Cbor::Text("state".to_owned()),
                Cbor::Text("running".to_owned()),
            ),
            (
                Cbor::Text("runner".to_owned()),
                Cbor::Text("hippius-app-runner/0.1.0".to_owned()),
            ),
            (Cbor::Text("transform_v".to_owned()), Cbor::Uint(1)),
            (
                Cbor::Text("services".to_owned()),
                Cbor::Array(vec![Cbor::Array(vec![
                    Cbor::Text("gateway".to_owned()),
                    Cbor::Bytes(vec![0xaa; 32]),
                    Cbor::Text("running".to_owned()),
                ])]),
            ),
            (Cbor::Text("foreign".to_owned()), Cbor::Uint(0)),
            (Cbor::Text("sealed_ok".to_owned()), Cbor::Simple(21)),
            (Cbor::Text("soc_note".to_owned()), Cbor::Simple(22)),
            (Cbor::Text("delta".to_owned()), Cbor::NegInt(0)),
        ];
        let ext_cbor = super::super::cbor::encode_canonical(&Cbor::Map(entries.clone())).unwrap();
        assert_eq!(Observation::decode(&ext_cbor).unwrap(), obs);
        entries.push((Cbor::Text(String::new()), Cbor::Uint(1)));
        let bad_key_cbor = super::super::cbor::encode_canonical(&Cbor::Map(entries)).unwrap();
        assert!(Observation::decode(&bad_key_cbor).is_err());

        let mut unsorted = obs;
        unsorted.services.insert(
            0,
            ObservedService {
                name: "zzz".to_owned(),
                image_digest: [0xbb; 32],
                status: "running".to_owned(),
            },
        );
        assert!(
            unsorted
                .encode()
                .unwrap_err()
                .starts_with("observation-schema:")
        );

        let q = WorkloadQuote {
            format: WORKLOAD_QUOTE_FORMAT_V1.to_owned(),
            vm_id: "hipc-app-1".to_owned(),
            compose_sha256: "11".repeat(32),
            service: "gateway".to_owned(),
            user_data_b64: to_b64(&[0x22; 32]),
            measured_cmdline: "console=ttyS0,115200 hippius.app=v1".to_owned(),
            vcpus: 4,
            manifest_sha256: "33".repeat(32),
            report_b64: to_b64(&vec![0_u8; 1184]),
            certs: None,
            compose_b64: None,
            observation_cbor_b64: to_b64(&obs_cbor),
        };
        let (_, decoded) = WorkloadQuote::parse(&q.to_json_vec().unwrap()).unwrap();
        assert_eq!(decoded.user_data, vec![0x22; 32]);

        let mut empty_ud = q.clone();
        empty_ud.user_data_b64 = String::new();
        assert_eq!(
            WorkloadQuote::parse(&empty_ud.to_json_vec().unwrap())
                .unwrap()
                .1
                .user_data,
            [] as [u8; 0]
        );

        let mut long_ud = q;
        long_ud.user_data_b64 = to_b64(&[0x55; 65]);
        assert!(
            WorkloadQuote::parse(&serde_json::to_vec(&long_ud).unwrap())
                .unwrap_err()
                .starts_with("quote-field:")
        );
        assert!(
            WorkloadQuote::parse(br#"{"format":"hippius.app-workload-quote.v1","x":null}"#)
                .unwrap_err()
                .starts_with("quote-schema:")
        );
        assert!(
            WorkloadQuote::parse(br#"{"format":"hippius.app-workload-quote.v1","x":1,"x":2}"#)
                .unwrap_err()
                .starts_with("quote-json:")
        );
    }

    struct PipelineFixture {
        amd: SyntheticAmd,
        ovmf: Vec<u8>,
        kt: KernelTable,
        kt_sha: String,
        compose_yaml: String,
        compose_sha: [u8; 32],
        compose_hex: String,
        cmdline: String,
        m_sha: String,
        manifests: TrustedManifests,
        measurement: [u8; LD_LEN],
        vm: VmId,
        obs_run: Vec<u8>,
        certs: Option<Certs>,
    }

    fn build_pipeline_fixture() -> PipelineFixture {
        let amd = SyntheticAmd::new(Product::Genoa);
        let ovmf = synthetic_ovmf(0xffff_e000, 0x0080_4100, &[]);
        let (kt, kt_sha) = builtin_kernel_table().unwrap();
        let k_sha = kt.kernels[0].kernel_sha256.clone();
        let verity_root = "cc".repeat(32);
        let initrd_hex = "dd".repeat(32);
        let compose_yaml = format!(
            "x-hippius:\n\
             \x20 version: 1\n\
             \x20 guest_socket:\n\
             \x20   gateway:\n\
             \x20     quote: true\n\
             services:\n\
             \x20 gateway:\n\
             \x20   image: \"ghcr.io/org/gw@sha256:{}\"\n",
            "aa".repeat(32)
        );
        let compose_sha: [u8; 32] = Sha256::digest(compose_yaml.as_bytes()).into();
        let compose_hex = hex(&compose_sha);
        let cmdline = format!(
            "console=ttyS0,115200 boot=hippius-golden dm-verity.root={verity_root} \
             systemd.import_credentials=no hippius.app=v1 \
             hippius.lifecycle_key_path=/run/hippius/lifecycle.key ia32_emulation=0 \
             sysctl.kernel.sysrq=0 hippius.compose_sha256={compose_hex} \
             hippius.vm_id=hipc-app-1 hippius.lease_id=lease-1"
        );
        let m_doc = sample_manifest_doc(&ovmf, &k_sha, &initrd_hex, verity_root);
        let m_sha = hex(&Sha256::digest(&m_doc));
        let manifests =
            TrustedManifests::pinned(std::slice::from_ref(&m_sha), std::slice::from_ref(&m_doc))
                .unwrap();
        let measurement = launch_digest(&DigestInputs {
            ovmf: &ovmf,
            kernel_sha256: hex32(&k_sha).unwrap(),
            initrd_sha256: hex32(&initrd_hex).unwrap(),
            cmdline: &cmdline,
            vcpus: 2,
            vcpu_model: Product::Genoa.vcpu_model(),
            guest_features: 1,
        })
        .unwrap();
        let certs = Some(Certs {
            vcek_der_b64: Some(to_b64(&amd.vcek_der)),
            ask_der_b64: Some(to_b64(&amd.ask_der)),
            ark_der_b64: Some(to_b64(&amd.ark_der)),
        });
        PipelineFixture {
            amd,
            ovmf,
            kt,
            kt_sha,
            compose_yaml,
            compose_sha,
            compose_hex,
            cmdline,
            m_sha,
            manifests,
            measurement,
            vm: VmId::parse("hipc-app-1").unwrap(),
            obs_run: sample_obs("running").encode().unwrap(),
            certs,
        }
    }

    fn sample_manifest_doc(
        ovmf: &[u8],
        k_sha: &str,
        initrd_hex: &str,
        verity_root: String,
    ) -> Vec<u8> {
        serde_json::to_vec(&Manifest {
            schema: super::super::manifest::MANIFEST_SCHEMA_V1.to_owned(),
            image: "hippius-app-ubuntu-24.04".to_owned(),
            bake_id: "bake-1".to_owned(),
            guest_release: 1,
            distro: "ubuntu-24.04".to_owned(),
            ovmf: Ovmf {
                url: "https://images.example/ovmf.fd".to_owned(),
                sha256: hex(&Sha256::digest(ovmf)),
                sha384: hex(&Sha384::digest(ovmf)),
            },
            kernel: Kernel {
                url: "https://images.example/vmlinuz".to_owned(),
                sha256: k_sha.to_owned(),
            },
            initrd: Initrd {
                url: "https://images.example/initrd".to_owned(),
                sha256: initrd_hex.to_owned(),
                base_initrd_sha256: "00".repeat(32),
                release_cpio_sha256: "00".repeat(32),
            },
            rootfs: Rootfs {
                img_url: "https://images.example/r.img".to_owned(),
                img_sha256: "00".repeat(32),
                verity_url: "https://images.example/r.verity".to_owned(),
                verity_sha256: "00".repeat(32),
                verity_root,
            },
            cmdline_template_v: 1,
            guest_features: 1,
            policy: "0x30000".to_owned(),
            vmpl: 0,
            min_tcb: MinTcb::default(),
            kernel_meta: KernelMeta {
                version: "6.8.0-147-generic".to_owned(),
                config_sha256: "00".repeat(32),
            },
            runner: Runner {
                version: "hippius-app-runner/0.1.0".to_owned(),
                compose_grammar: 1,
                transform: 1,
                source_commit: "ee".repeat(20),
            },
            engine: Engine {
                docker: "27".to_owned(),
                containerd: "1.7".to_owned(),
                compose: "2.29".to_owned(),
            },
            published_at: "2026-11-01T00:00:00Z".to_owned(),
        })
        .unwrap()
    }

    #[test]
    fn full_verify_ratls_with_cmw_extension() {
        let fx = build_pipeline_fixture();
        let spki = [0x77_u8; 32];
        let obs_boot = Observation {
            state: "starting".to_owned(),
            runner: "hippius-app-runner/0.1.0".to_owned(),
            transform_v: 1,
            services: Vec::new(),
            foreign: 0,
        }
        .encode()
        .unwrap();
        let boot_rd = app_ra_tls(&CERT_NONCE, &spki, &fx.vm, &fx.compose_sha, &obs_boot).unwrap();
        let boot_ev = serde_json::to_vec(&Evidence {
            format: EVIDENCE_FORMAT_V1.to_owned(),
            nonce_hex: "00".repeat(32),
            vm_id: "hipc-app-1".to_owned(),
            compose_sha256: fx.compose_hex.clone(),
            measured_cmdline: fx.cmdline.clone(),
            vcpus: 2,
            manifest_sha256: fx.m_sha.clone(),
            report_b64: to_b64(&fx.amd.sign_report(fx.measurement, boot_rd, 0x30000, 0)),
            certs: fx.certs.clone(),
            spki_sha256: Some(hex(&spki)),
            compose_b64: None,
            observation_cbor_b64: to_b64(&obs_boot),
        })
        .unwrap();
        let cmw = encode_cmw_extension(&boot_ev).unwrap();
        let nonce = [0x42_u8; 32];
        let fresh_rd = app_ra_tls(&nonce, &spki, &fx.vm, &fx.compose_sha, &fx.obs_run).unwrap();
        let fresh_ev = serde_json::to_vec(&Evidence {
            format: EVIDENCE_FORMAT_V1.to_owned(),
            nonce_hex: hex(&nonce),
            vm_id: "hipc-app-1".to_owned(),
            compose_sha256: fx.compose_hex,
            measured_cmdline: fx.cmdline,
            vcpus: 2,
            manifest_sha256: fx.m_sha,
            report_b64: to_b64(&fx.amd.sign_report(fx.measurement, fresh_rd, 0x30000, 0)),
            certs: fx.certs,
            spki_sha256: Some(hex(&spki)),
            compose_b64: None,
            observation_cbor_b64: to_b64(&fx.obs_run),
        })
        .unwrap();
        let v_tls = verify(&VerifyInput {
            evidence_json: &fresh_ev,
            nonce,
            nonce_source: NonceSource::Fresh,
            channel: Channel::RaTls(RaTlsChannel {
                spki_sha256: spki,
                spki_source: SpkiSource::Handshake,
                cert_extension: CertExtension::Value(&cmw),
                app_port_spki_sha256: Some(spki),
                evidence_alpn: Some(true),
            }),
            expected_compose: ExpectedCompose::Bytes(fx.compose_yaml.as_bytes()),
            manifests: &fx.manifests,
            ovmf_images: std::slice::from_ref(&fx.ovmf),
            fetched_vceks: &[],
            roots: &fx.amd.roots,
            kernel_table: &fx.kt,
            kernel_table_sha256: &fx.kt_sha,
            allow_unknown_kernel: false,
        });
        assert_eq!(v_tls.level, Level::Running, "{:?}", v_tls.reason);
        assert_eq!(v_tls.facts.channel_bound, Some(true));
    }

    #[test]
    fn full_verify_workload_quote_pipeline() {
        let fx = build_pipeline_fixture();
        let ud = b"workload-binding-test";
        let wq_rd =
            app_workload_quote(&fx.vm, &fx.compose_sha, "gateway", ud, &fx.obs_run).unwrap();
        let wq_json = WorkloadQuote {
            format: WORKLOAD_QUOTE_FORMAT_V1.to_owned(),
            vm_id: "hipc-app-1".to_owned(),
            compose_sha256: fx.compose_hex,
            service: "gateway".to_owned(),
            user_data_b64: to_b64(ud),
            measured_cmdline: fx.cmdline,
            vcpus: 2,
            manifest_sha256: fx.m_sha,
            report_b64: to_b64(&fx.amd.sign_report(fx.measurement, wq_rd, 0x30000, 0)),
            certs: fx.certs,
            compose_b64: None,
            observation_cbor_b64: to_b64(&fx.obs_run),
        }
        .to_json_vec()
        .unwrap();
        let v_wq = verify_workload_quote(&WorkloadQuoteVerifyInput {
            quote_json: &wq_json,
            expected_service: Some("gateway"),
            expected_user_data: Some(ud),
            expected_compose: ExpectedCompose::Bytes(fx.compose_yaml.as_bytes()),
            manifests: &fx.manifests,
            ovmf_images: std::slice::from_ref(&fx.ovmf),
            fetched_vceks: &[],
            roots: &fx.amd.roots,
            kernel_table: &fx.kt,
            kernel_table_sha256: &fx.kt_sha,
            allow_unknown_kernel: false,
        });
        assert_eq!(v_wq.level, Level::Running, "{:?}", v_wq.reason);
        assert_eq!(v_wq.facts.quote_service.as_deref(), Some("gateway"));
        assert!(verdict_json(&v_wq).contains(VERDICT_FORMAT_V1));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "closed table of Observation, Evidence, and WorkloadQuote schema/field errors"
    )]
    fn observation_evidence_and_quote_parsing_error_branches() {
        // Observation::check, decode, and decode_services errors.
        let mut bad_state = sample_obs("");
        assert!(bad_state.check().is_err());
        bad_state.state = "running".to_owned();
        bad_state.services[0].name = "_bad".to_owned();
        assert!(bad_state.check().is_err());
        let mut too_many = sample_obs("running");
        too_many.services = (0..=MAX_OBSERVED_SERVICES)
            .map(|i| ObservedService {
                name: format!("s{i:03}"),
                image_digest: [1; 32],
                status: "running".to_owned(),
            })
            .collect();
        assert!(too_many.check().is_err());

        assert!(Observation::decode(&vec![0; MAX_OBSERVATION_LEN + 1]).is_err());
        assert!(Observation::decode(&[0xff]).is_err());
        assert!(Observation::decode(&[0x18, 0x01]).is_err());
        assert!(Observation::decode(&[0x01]).is_err());
        let cbor_enc = |c: Cbor| encode_canonical(&c).unwrap();
        assert!(
            Observation::decode(&cbor_enc(Cbor::Map(vec![(Cbor::Uint(1), Cbor::Uint(1))])))
                .is_err()
        );
        assert!(
            Observation::decode(&cbor_enc(Cbor::Map(vec![(
                Cbor::Text("x".to_owned()),
                Cbor::Uint(1)
            )])))
            .is_err()
        );
        assert!(Observation::decode(&cbor_enc(Cbor::Map(vec![]))).is_err());
        for bad_entry in [
            (Cbor::Text("state".to_owned()), Cbor::Uint(1)),
            (Cbor::Text("runner".to_owned()), Cbor::Uint(1)),
            (
                Cbor::Text("transform_v".to_owned()),
                Cbor::Text("1".to_owned()),
            ),
            (Cbor::Text("foreign".to_owned()), Cbor::Text("0".to_owned())),
            (Cbor::Text("services".to_owned()), Cbor::Uint(1)),
            (Cbor::Text(String::new()), Cbor::Uint(1)),
        ] {
            assert!(Observation::decode(&cbor_enc(Cbor::Map(vec![bad_entry]))).is_err());
        }
        // Forward-tolerant decoding accepts additive canonical CBOR keys (e.g. `boot_count`).
        let forward_obs = cbor_enc(Cbor::Map(vec![
            (
                Cbor::Text("state".to_owned()),
                Cbor::Text("running".to_owned()),
            ),
            (Cbor::Text("runner".to_owned()), Cbor::Text("r".to_owned())),
            (Cbor::Text("foreign".to_owned()), Cbor::Uint(0)),
            (Cbor::Text("services".to_owned()), Cbor::Array(vec![])),
            (Cbor::Text("boot_count".to_owned()), Cbor::Uint(7)),
            (Cbor::Text("transform_v".to_owned()), Cbor::Uint(1)),
        ]));
        assert_eq!(Observation::decode(&forward_obs).unwrap().state, "running");

        let mk_obs_map = |svcs: Vec<Cbor>| {
            cbor_enc(Cbor::Map(vec![
                (
                    Cbor::Text("state".to_owned()),
                    Cbor::Text("running".to_owned()),
                ),
                (Cbor::Text("runner".to_owned()), Cbor::Text("r".to_owned())),
                (Cbor::Text("transform_v".to_owned()), Cbor::Uint(1)),
                (Cbor::Text("foreign".to_owned()), Cbor::Uint(0)),
                (Cbor::Text("services".to_owned()), Cbor::Array(svcs)),
            ]))
        };
        let tup = |n: &str, d: Vec<u8>, st: &str| {
            Cbor::Array(vec![
                Cbor::Text(n.to_owned()),
                Cbor::Bytes(d),
                Cbor::Text(st.to_owned()),
            ])
        };
        assert!(
            Observation::decode(&mk_obs_map(vec![Cbor::Uint(1); MAX_OBSERVED_SERVICES + 1]))
                .is_err()
        );
        assert!(Observation::decode(&mk_obs_map(vec![Cbor::Uint(1)])).is_err());
        assert!(Observation::decode(&mk_obs_map(vec![Cbor::Array(vec![Cbor::Uint(1)])])).is_err());
        assert!(Observation::decode(&mk_obs_map(vec![tup("a", vec![0; 31], "ok")])).is_err());
        assert!(Observation::decode(&mk_obs_map(vec![tup("_bad", vec![0; 32], "ok")])).is_err());
        assert!(
            Observation::decode(&mk_obs_map(vec![
                tup("b", vec![0; 32], "ok"),
                tup("a", vec![0; 32], "ok")
            ]))
            .is_err()
        );

        // Evidence::parse + check_fields errors.
        assert!(Evidence::parse(&vec![b' '; MAX_EVIDENCE_BYTES + 1]).is_err());
        for raw in [
            &b"bad"[..],
            br#"{"a":null}"#,
            b"[]",
            br#"{"format":"other"}"#,
            br#"{"format":"hippius.app-evidence.v1"}"#,
        ] {
            assert!(Evidence::parse(raw).is_err());
        }
        let obs_b64 = to_b64(&sample_obs("running").encode().unwrap());
        let base_ev = Evidence {
            format: EVIDENCE_FORMAT_V1.to_owned(),
            nonce_hex: "11".repeat(32),
            vm_id: "vm-1".to_owned(),
            compose_sha256: "22".repeat(32),
            measured_cmdline: "console=ttyS0".to_owned(),
            vcpus: 1,
            manifest_sha256: "33".repeat(32),
            report_b64: to_b64(&[0; 16]),
            certs: None,
            spki_sha256: None,
            compose_b64: Some(to_b64(b"a: 1\n")),
            observation_cbor_b64: obs_b64.clone(),
        };
        assert!(Evidence::parse(&serde_json::to_vec(&base_ev).unwrap()).is_ok());
        let mk_ev_err = |f: fn(&mut Evidence)| {
            let mut e = Evidence {
                format: EVIDENCE_FORMAT_V1.to_owned(),
                nonce_hex: "11".repeat(32),
                vm_id: "vm-1".to_owned(),
                compose_sha256: "22".repeat(32),
                measured_cmdline: "console=ttyS0".to_owned(),
                vcpus: 1,
                manifest_sha256: "33".repeat(32),
                report_b64: to_b64(&[0; 16]),
                certs: None,
                spki_sha256: None,
                compose_b64: None,
                observation_cbor_b64: obs_b64.clone(),
            };
            f(&mut e);
            assert!(Evidence::parse(&serde_json::to_vec(&e).unwrap()).is_err());
        };
        mk_ev_err(|e| e.nonce_hex = "bad".to_owned());
        mk_ev_err(|e| e.vm_id = "BAD".to_owned());
        mk_ev_err(|e| e.vcpus = 0);
        mk_ev_err(|e| e.measured_cmdline = String::new());
        mk_ev_err(|e| e.report_b64 = "%%%".to_owned());
        mk_ev_err(|e| e.compose_b64 = Some("%%%".to_owned()));
        mk_ev_err(|e| e.observation_cbor_b64 = "%%%".to_owned());
        mk_ev_err(|e| e.observation_cbor_b64 = to_b64(&[0xff]));

        // WorkloadQuote::parse + check_fields errors.
        assert!(WorkloadQuote::parse(&vec![b' '; MAX_WORKLOAD_QUOTE_BYTES + 1]).is_err());
        for raw in [
            &b"[]"[..],
            br#"{"format":"other"}"#,
            br#"{"format":"hippius.app-workload-quote.v1"}"#,
        ] {
            assert!(WorkloadQuote::parse(raw).is_err());
        }
        let mk_wq_err = |f: fn(&mut WorkloadQuote)| {
            let mut q = WorkloadQuote {
                format: WORKLOAD_QUOTE_FORMAT_V1.to_owned(),
                vm_id: "vm-1".to_owned(),
                compose_sha256: "22".repeat(32),
                service: "gw".to_owned(),
                user_data_b64: String::new(),
                measured_cmdline: "console=ttyS0".to_owned(),
                vcpus: 1,
                manifest_sha256: "33".repeat(32),
                report_b64: to_b64(&[0; 16]),
                certs: None,
                compose_b64: None,
                observation_cbor_b64: obs_b64.clone(),
            };
            f(&mut q);
            assert!(WorkloadQuote::parse(&serde_json::to_vec(&q).unwrap()).is_err());
        };
        mk_wq_err(|q| q.vm_id = "BAD".to_owned());
        mk_wq_err(|q| q.service = "_bad".to_owned());
        mk_wq_err(|q| q.vcpus = 0);
        mk_wq_err(|q| q.compose_b64 = Some("%%%".to_owned()));
        mk_wq_err(|q| q.observation_cbor_b64 = "%%%".to_owned());
        mk_wq_err(|q| q.observation_cbor_b64 = to_b64(&[0xff]));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "shares pipeline fixture across HTTP channel, compose, running, and quote binding checks"
    )]
    fn http_channel_compose_running_and_quote_binding_branches() {
        let fx = build_pipeline_fixture();
        // Rich compose with ports, $$ command/entrypoint/env, secrets, upgrade_from, and a non-quote service.
        let rich_compose = format!(
            "x-hippius:\n\
             \x20 version: 1\n\
             \x20 secrets:\n\
             \x20   - \"S\"\n\
             \x20 upgrade_from:\n\
             \x20   - \"{}\"\n\
             \x20 guest_socket:\n\
             \x20   gateway:\n\
             \x20     quote: true\n\
             services:\n\
             \x20 gateway:\n\
             \x20   image: \"ghcr.io/org/gw@sha256:{}\"\n\
             \x20   ports:\n\
             \x20     - \"8080:80/tcp\"\n\
             \x20   command:\n\
             \x20     - \"$$CMD\"\n\
             \x20   entrypoint:\n\
             \x20     - \"$$EP\"\n\
             \x20   environment:\n\
             \x20     K: \"$$V\"\n\
             \x20   secrets:\n\
             \x20     - \"S\"\n\
             \x20 worker:\n\
             \x20   image: \"ghcr.io/org/gw@sha256:{}\"\n",
            "bb".repeat(32),
            "aa".repeat(32),
            "aa".repeat(32)
        );
        let rc_sha: [u8; 32] = Sha256::digest(rich_compose.as_bytes()).into();
        let rc_cmdline = fx.cmdline.replace(&fx.compose_hex, &hex(&rc_sha));
        let rc_meas = launch_digest(&DigestInputs {
            ovmf: &fx.ovmf,
            kernel_sha256: hex32(&fx.kt.kernels[0].kernel_sha256).unwrap(),
            initrd_sha256: hex32(&"dd".repeat(32)).unwrap(),
            cmdline: &rc_cmdline,
            vcpus: 2,
            vcpu_model: Product::Genoa.vcpu_model(),
            guest_features: 1,
        })
        .unwrap();
        let nonce = [0x09_u8; 32];
        let mk_http_ev = |obs: &Observation,
                          spki: Option<String>,
                          comp_b64: Option<String>,
                          rd_override: Option<[u8; 64]>| {
            let obs_cbor = obs.encode().unwrap();
            let rd = rd_override
                .unwrap_or_else(|| app_evidence(&nonce, &fx.vm, &rc_sha, &obs_cbor).unwrap());
            serde_json::to_vec(&Evidence {
                format: EVIDENCE_FORMAT_V1.to_owned(),
                nonce_hex: hex(&nonce),
                vm_id: "hipc-app-1".to_owned(),
                compose_sha256: hex(&rc_sha),
                measured_cmdline: rc_cmdline.clone(),
                vcpus: 2,
                manifest_sha256: fx.m_sha.clone(),
                report_b64: to_b64(&fx.amd.sign_report(rc_meas, rd, 0x30000, 0)),
                certs: fx.certs.clone(),
                spki_sha256: spki,
                compose_b64: comp_b64,
                observation_cbor_b64: to_b64(&obs_cbor),
            })
            .unwrap()
        };
        let run_http = |ev_bytes: &[u8], n: [u8; 32], exp: ExpectedCompose<'_>| {
            verify(&VerifyInput {
                evidence_json: ev_bytes,
                nonce: n,
                nonce_source: NonceSource::Caller,
                channel: Channel::Http,
                expected_compose: exp,
                manifests: &fx.manifests,
                ovmf_images: std::slice::from_ref(&fx.ovmf),
                fetched_vceks: &[],
                roots: &fx.amd.roots,
                kernel_table: &fx.kt,
                kernel_table_sha256: &fx.kt_sha,
                allow_unknown_kernel: false,
            })
        };

        // Zero nonce, bad JSON, wrong nonce, HTTP with spki_sha256, HTTP bad REPORT_DATA.
        let good_obs = Observation {
            state: "running".to_owned(),
            runner: "hippius-app-runner/0.1.0".to_owned(),
            transform_v: 1,
            services: vec![
                ObservedService {
                    name: "gateway".to_owned(),
                    image_digest: [0xaa; 32],
                    status: "running".to_owned(),
                },
                ObservedService {
                    name: "worker".to_owned(),
                    image_digest: [0xaa; 32],
                    status: "running".to_owned(),
                },
            ],
            foreign: 0,
        };
        let ev_ok = mk_http_ev(&good_obs, None, Some(to_b64(rich_compose.as_bytes())), None);
        assert_eq!(
            run_http(&ev_ok, [0; 32], ExpectedCompose::FromEvidence).failed_step,
            Some(Step::Binding)
        );
        assert_eq!(
            run_http(b"bad", nonce, ExpectedCompose::FromEvidence).failed_step,
            Some(Step::Evidence)
        );
        assert_eq!(
            run_http(&ev_ok, [0x77; 32], ExpectedCompose::FromEvidence).failed_step,
            Some(Step::Binding)
        );
        let ev_spki = mk_http_ev(&good_obs, Some("11".repeat(32)), None, None);
        assert_eq!(
            run_http(&ev_spki, nonce, ExpectedCompose::Sha256(rc_sha)).failed_step,
            Some(Step::Binding)
        );
        let ev_bad_rd = mk_http_ev(&good_obs, None, None, Some([0xff; 64]));
        assert_eq!(
            run_http(&ev_bad_rd, nonce, ExpectedCompose::Sha256(rc_sha)).failed_step,
            Some(Step::Binding)
        );

        // HTTP Running with FromEvidence + ComposeFacts $$ unescaping.
        let v_ok = run_http(&ev_ok, nonce, ExpectedCompose::FromEvidence);
        assert_eq!(v_ok.level, Level::Running);
        assert_eq!(
            v_ok.facts.compose.as_ref().unwrap().services[0]
                .command
                .as_ref()
                .unwrap()[0],
            "$CMD"
        );

        // Compose mismatch & missing branches + Sha256 without compose_b64 -> Launched.
        let ev_no_comp = mk_http_ev(&good_obs, None, None, None);
        assert_eq!(
            run_http(&ev_no_comp, nonce, ExpectedCompose::FromEvidence).failed_step,
            Some(Step::Compose)
        );
        assert_eq!(
            run_http(&ev_no_comp, nonce, ExpectedCompose::Bytes(b"other")).failed_step,
            Some(Step::Compose)
        );
        assert_eq!(
            run_http(&ev_no_comp, nonce, ExpectedCompose::Sha256([0x99; 32])).failed_step,
            Some(Step::Compose)
        );
        let v_launched = run_http(&ev_no_comp, nonce, ExpectedCompose::Sha256(rc_sha));
        assert_eq!(
            (v_launched.level, v_launched.failed_step),
            (Level::Launched, Some(Step::Running))
        );
        let ev_bad_pub = mk_http_ev(&good_obs, None, Some(to_b64(b"tampered")), None);
        assert_eq!(
            run_http(&ev_bad_pub, nonce, ExpectedCompose::FromEvidence).failed_step,
            Some(Step::Compose)
        );

        // Running step refusal branches: state, runner, foreign, count, name, digest, status.
        let mut o1 = good_obs.clone();
        o1.state = "starting".to_owned();
        let mut o2 = good_obs.clone();
        o2.runner = "other/0.1".to_owned();
        let mut o3 = good_obs.clone();
        o3.foreign = 1;
        let mut o4 = good_obs.clone();
        o4.services.pop();
        let mut o5 = good_obs.clone();
        o5.services[1].name = "zzz".to_owned();
        let mut o6 = good_obs.clone();
        o6.services[0].image_digest = [0xbb; 32];
        let mut o7 = good_obs;
        o7.services[0].status = "exited".to_owned();
        for obs in [o1, o2, o3, o4, o5, o6, o7] {
            let ev_b = mk_http_ev(&obs, None, None, None);
            let v = run_http(
                &ev_b,
                nonce,
                ExpectedCompose::Bytes(rich_compose.as_bytes()),
            );
            assert_eq!(
                (v.level, v.failed_step),
                (Level::Launched, Some(Step::Running))
            );
        }

        // WorkloadQuote failure branches: bad JSON, unknown service, ungranted service, service/ud/rd mismatch.
        let mk_wq = |svc: &str, rd_override: Option<[u8; 64]>| {
            let rd = rd_override.unwrap_or_else(|| {
                app_workload_quote(&fx.vm, &rc_sha, svc, b"ud", &fx.obs_run).unwrap()
            });
            WorkloadQuote {
                format: WORKLOAD_QUOTE_FORMAT_V1.to_owned(),
                vm_id: "hipc-app-1".to_owned(),
                compose_sha256: hex(&rc_sha),
                service: svc.to_owned(),
                user_data_b64: to_b64(b"ud"),
                measured_cmdline: rc_cmdline.clone(),
                vcpus: 2,
                manifest_sha256: fx.m_sha.clone(),
                report_b64: to_b64(&fx.amd.sign_report(rc_meas, rd, 0x30000, 0)),
                certs: fx.certs.clone(),
                compose_b64: None,
                observation_cbor_b64: to_b64(&fx.obs_run),
            }
            .to_json_vec()
            .unwrap()
        };
        let run_wq = |qj: &[u8], es: Option<&str>, eud: Option<&[u8]>| {
            verify_workload_quote(&WorkloadQuoteVerifyInput {
                quote_json: qj,
                expected_service: es,
                expected_user_data: eud,
                expected_compose: ExpectedCompose::Bytes(rich_compose.as_bytes()),
                manifests: &fx.manifests,
                ovmf_images: std::slice::from_ref(&fx.ovmf),
                fetched_vceks: &[],
                roots: &fx.amd.roots,
                kernel_table: &fx.kt,
                kernel_table_sha256: &fx.kt_sha,
                allow_unknown_kernel: false,
            })
        };
        assert_eq!(run_wq(b"bad", None, None).failed_step, Some(Step::Evidence));
        assert_eq!(
            run_wq(&mk_wq("ghost", None), None, None).failed_step,
            Some(Step::Compose)
        );
        assert_eq!(
            run_wq(&mk_wq("worker", None), None, None).failed_step,
            Some(Step::Compose)
        );
        let ok_wq = mk_wq("gateway", None);
        assert_eq!(
            run_wq(&ok_wq, Some("other"), None).failed_step,
            Some(Step::Binding)
        );
        assert_eq!(
            run_wq(&ok_wq, None, Some(b"wrong")).failed_step,
            Some(Step::Binding)
        );
        assert_eq!(
            run_wq(&mk_wq("gateway", Some([0xff; 64])), None, None).failed_step,
            Some(Step::Binding)
        );
        let v_wq_sha = verify_workload_quote(&WorkloadQuoteVerifyInput {
            quote_json: &ok_wq,
            expected_service: None,
            expected_user_data: None,
            expected_compose: ExpectedCompose::Sha256(rc_sha),
            manifests: &fx.manifests,
            ovmf_images: std::slice::from_ref(&fx.ovmf),
            fetched_vceks: &[],
            roots: &fx.amd.roots,
            kernel_table: &fx.kt,
            kernel_table_sha256: &fx.kt_sha,
            allow_unknown_kernel: false,
        });
        assert_eq!(v_wq_sha.level, Level::Launched);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "shares pipeline fixture across launch, multi-manifest, policy, kernel, and RA-TLS cert checks"
    )]
    fn launch_multi_manifest_policy_kernel_and_ratls_cert_branches() {
        let fx = build_pipeline_fixture();
        let nonce = [0x33_u8; 32];
        let spki = [0x77_u8; 32];
        let base_rd = app_evidence(&nonce, &fx.vm, &fx.compose_sha, &fx.obs_run).unwrap();
        let mk_ev = |cmdline: String, hint: String, rep: Vec<u8>, spki_opt: Option<String>| {
            serde_json::to_vec(&Evidence {
                format: EVIDENCE_FORMAT_V1.to_owned(),
                nonce_hex: hex(&nonce),
                vm_id: "hipc-app-1".to_owned(),
                compose_sha256: fx.compose_hex.clone(),
                measured_cmdline: cmdline,
                vcpus: 2,
                manifest_sha256: hint,
                report_b64: to_b64(&rep),
                certs: fx.certs.clone(),
                spki_sha256: spki_opt,
                compose_b64: None,
                observation_cbor_b64: to_b64(&fx.obs_run),
            })
            .unwrap()
        };
        let good_rep = fx.amd.sign_report(fx.measurement, base_rd, 0x30000, 0);
        let run_with = |ev_j: &[u8],
                        ms: &TrustedManifests,
                        ovmfs: &[Vec<u8>],
                        roots: &TrustRoots,
                        kt: &KernelTable,
                        unk_k: bool,
                        exp_c: ExpectedCompose<'_>| {
            verify(&VerifyInput {
                evidence_json: ev_j,
                nonce,
                nonce_source: NonceSource::Caller,
                channel: Channel::Http,
                expected_compose: exp_c,
                manifests: ms,
                ovmf_images: ovmfs,
                fetched_vceks: &[],
                roots,
                kernel_table: kt,
                kernel_table_sha256: &fx.kt_sha,
                allow_unknown_kernel: unk_k,
            })
        };

        // Report, Chain, Cmdline (no verity_root, check_cmdline refusal, vm_id mismatch), Digest, Withdrawn.
        let short_rep_ev = mk_ev(fx.cmdline.clone(), fx.m_sha.clone(), vec![0; 16], None);
        assert_eq!(
            run_with(
                &short_rep_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Report)
        );
        let good_ev = mk_ev(fx.cmdline.clone(), fx.m_sha.clone(), good_rep.clone(), None);
        assert_eq!(
            run_with(
                &good_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &TrustRoots::custom(vec![]),
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Chain)
        );

        let no_root_ev = mk_ev(
            "console=ttyS0".to_owned(),
            fx.m_sha.clone(),
            good_rep.clone(),
            None,
        );
        assert_eq!(
            run_with(
                &no_root_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Cmdline)
        );

        // Unmatched verity_root: pinned, index inconclusive, and withdrawn.
        let other_root_cmd = fx.cmdline.replace(&"cc".repeat(32), &"ee".repeat(32));
        let other_root_ev = mk_ev(other_root_cmd, "00".repeat(32), good_rep.clone(), None);
        assert_eq!(
            run_with(
                &other_root_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Manifest)
        );
        let idx_vi = super::super::manifest::VerifiedIndex {
            manifests: vec![fx.m_sha.clone()],
            skipped_unpinned: 0,
        };
        let m1_doc = sample_manifest_doc(
            &fx.ovmf,
            &fx.kt.kernels[0].kernel_sha256,
            &"dd".repeat(32),
            "cc".repeat(32),
        );
        let idx_ms = TrustedManifests::from_index(&idx_vi, std::slice::from_ref(&m1_doc))
            .unwrap()
            .with_not_searched(2);
        let v_inc = run_with(
            &other_root_ev,
            &idx_ms,
            std::slice::from_ref(&fx.ovmf),
            &fx.amd.roots,
            &fx.kt,
            false,
            ExpectedCompose::Sha256(fx.compose_sha),
        );
        assert!(v_inc.reason.as_deref().unwrap().contains("INCONCLUSIVE"));
        let w_ms = fx.manifests.clone().with_withdrawn(
            1,
            BTreeMap::from([("11".repeat(32), Some("ee".repeat(32)))]),
        );
        assert_eq!(
            run_with(
                &other_root_ev,
                &w_ms,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Manifest)
        );

        // Candidate exists: check_cmdline fails, OVMF missing, OVMF bad sha384, digest mismatch, withdrawn after digest miss, vm_id mismatch, invalid compose YAML.
        let bad_cmd_ev = mk_ev(
            format!("{} quiet", fx.cmdline),
            fx.m_sha.clone(),
            good_rep.clone(),
            None,
        );
        assert_eq!(
            run_with(
                &bad_cmd_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Cmdline)
        );
        assert_eq!(
            run_with(
                &good_ev,
                &fx.manifests,
                &[],
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Digest)
        );
        let wrong_meas_ev = mk_ev(
            fx.cmdline.clone(),
            fx.m_sha.clone(),
            fx.amd.sign_report([0x55; 48], base_rd, 0x30000, 0),
            None,
        );
        assert_eq!(
            run_with(
                &wrong_meas_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Digest)
        );
        let w_cand = fx
            .manifests
            .clone()
            .with_withdrawn(1, BTreeMap::from([(fx.m_sha.clone(), None)]));
        assert_eq!(
            run_with(
                &wrong_meas_ev,
                &w_cand,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Manifest)
        );

        let mut bad_ovmf_m: Manifest = serde_json::from_slice(&m1_doc).unwrap();
        bad_ovmf_m.ovmf.sha384 = "00".repeat(48);
        let bad_ovmf_doc = serde_json::to_vec(&bad_ovmf_m).unwrap();
        let bad_ovmf_sha = hex(&Sha256::digest(&bad_ovmf_doc));
        let bad_ovmf_ms = TrustedManifests::pinned(&[bad_ovmf_sha], &[bad_ovmf_doc]).unwrap();
        assert_eq!(
            run_with(
                &good_ev,
                &bad_ovmf_ms,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Digest)
        );

        // Envelope vm_id differs from cmdline vm_id.
        let mut diff_vm_ev: Evidence = serde_json::from_slice(&good_ev).unwrap();
        diff_vm_ev.vm_id = "other-vm".to_owned();
        assert_eq!(
            run_with(
                &serde_json::to_vec(&diff_vm_ev).unwrap(),
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Cmdline)
        );

        // Measured compose fails grammar v1.
        let bad_yaml = b"not: [valid\n";
        let by_sha: [u8; 32] = Sha256::digest(bad_yaml).into();
        let by_cmd = fx.cmdline.replace(&fx.compose_hex, &hex(&by_sha));
        let by_meas = launch_digest(&DigestInputs {
            ovmf: &fx.ovmf,
            kernel_sha256: hex32(&fx.kt.kernels[0].kernel_sha256).unwrap(),
            initrd_sha256: hex32(&"dd".repeat(32)).unwrap(),
            cmdline: &by_cmd,
            vcpus: 2,
            vcpu_model: Product::Genoa.vcpu_model(),
            guest_features: 1,
        })
        .unwrap();
        let mut by_ev: Evidence = serde_json::from_slice(&good_ev).unwrap();
        by_ev.compose_sha256 = hex(&by_sha);
        by_ev.measured_cmdline = by_cmd;
        by_ev.report_b64 = to_b64(&fx.amd.sign_report(by_meas, base_rd, 0x30000, 0));
        assert_eq!(
            run_with(
                &serde_json::to_vec(&by_ev).unwrap(),
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Bytes(bad_yaml)
            )
            .failed_step,
            Some(Step::Compose)
        );

        // Multi-manifest, Kernel (unknown + below floor), Policy, TCB, and RA-TLS cert_evidence branches.
        let m1: Manifest = serde_json::from_slice(&m1_doc).unwrap();
        let mk_ms = |m2: Manifest, mode_idx: bool| {
            let d2 = serde_json::to_vec(&m2).unwrap();
            let s2 = hex(&Sha256::digest(&d2));
            let docs = vec![m1_doc.clone(), d2];
            if mode_idx {
                let vi = super::super::manifest::VerifiedIndex {
                    manifests: vec![fx.m_sha.clone(), s2],
                    skipped_unpinned: 0,
                };
                TrustedManifests::from_index(&vi, &docs).unwrap()
            } else {
                TrustedManifests::pinned(&[fx.m_sha.clone(), s2], &docs).unwrap()
            }
        };
        let unset_ev = mk_ev(fx.cmdline.clone(), "00".repeat(32), good_rep, None);
        let mut same_id = m1.clone();
        same_id.published_at = "2026-11-02T00:00:00Z".to_owned();
        let v_multi_ok = run_with(
            &unset_ev,
            &mk_ms(same_id.clone(), true),
            std::slice::from_ref(&fx.ovmf),
            &fx.amd.roots,
            &fx.kt,
            false,
            ExpectedCompose::Bytes(fx.compose_yaml.as_bytes()),
        );
        assert!(
            v_multi_ok
                .notes
                .contains(&NOTE_SEVERAL_MANIFESTS_BY_MEASUREMENT)
        );
        // issue 145: a hinted index match accepts a second manifest of the same identity, as
        // a pinned one does, and refuses one that names another.
        let v_hinted = run_with(
            &good_ev,
            &mk_ms(same_id.clone(), true),
            std::slice::from_ref(&fx.ovmf),
            &fx.amd.roots,
            &fx.kt,
            false,
            ExpectedCompose::Sha256(fx.compose_sha),
        );
        assert_ne!(v_hinted.failed_step, Some(Step::Manifest));
        assert_eq!(v_hinted.facts.matched_manifests.len(), 2);

        let mut diff_bake = m1.clone();
        diff_bake.bake_id = "bake-2".to_owned();
        let v_hinted_other = run_with(
            &good_ev,
            &mk_ms(diff_bake.clone(), true),
            std::slice::from_ref(&fx.ovmf),
            &fx.amd.roots,
            &fx.kt,
            false,
            ExpectedCompose::Sha256(fx.compose_sha),
        );
        assert_eq!(v_hinted_other.failed_step, Some(Step::Manifest));
        assert!(
            v_hinted_other
                .reason
                .unwrap()
                .starts_with("indexed manifests")
        );
        assert_eq!(
            run_with(
                &unset_ev,
                &mk_ms(diff_bake.clone(), true),
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Manifest)
        );
        assert_eq!(
            run_with(
                &good_ev,
                &mk_ms(diff_bake, false),
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Manifest)
        );

        let mut diff_runner = same_id.clone();
        diff_runner.runner.version = "other/1".to_owned();
        assert_eq!(
            run_with(
                &good_ev,
                &mk_ms(diff_runner, false),
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Manifest)
        );

        let mut diff_pol = same_id;
        diff_pol.policy = "0x30001".to_owned();
        assert_eq!(
            run_with(
                &good_ev,
                &mk_ms(diff_pol, false),
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Policy)
        );

        // Policy debug/mismatch/vmpl + TCB floor failure.
        for (pol, vmpl) in [(0x30000 | POLICY_DEBUG, 0), (0x30001, 0), (0x30000, 1)] {
            let r = fx.amd.sign_report(fx.measurement, base_rd, pol, vmpl);
            let e = mk_ev(fx.cmdline.clone(), fx.m_sha.clone(), r, None);
            assert_eq!(
                run_with(
                    &e,
                    &fx.manifests,
                    std::slice::from_ref(&fx.ovmf),
                    &fx.amd.roots,
                    &fx.kt,
                    false,
                    ExpectedCompose::Sha256(fx.compose_sha)
                )
                .failed_step,
                Some(Step::Policy)
            );
        }
        let mut high_tcb_m = m1;
        high_tcb_m.min_tcb.genoa = Some(TcbJson {
            fmc: None,
            bootloader: 250,
            tee: 0,
            snp: 250,
            microcode: 250,
        });
        let ht_doc = serde_json::to_vec(&high_tcb_m).unwrap();
        let ht_ms = TrustedManifests::pinned(&[hex(&Sha256::digest(&ht_doc))], &[ht_doc]).unwrap();
        assert_eq!(
            run_with(
                &good_ev,
                &ht_ms,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &fx.kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Tcb)
        );

        // Kernel Unknown (refused vs allowed) and BelowFloor.
        let mut empty_kt = fx.kt.clone();
        empty_kt.kernels.clear();
        assert_eq!(
            run_with(
                &good_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &empty_kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Kernel)
        );
        let v_unk = run_with(
            &good_ev,
            &fx.manifests,
            std::slice::from_ref(&fx.ovmf),
            &fx.amd.roots,
            &empty_kt,
            true,
            ExpectedCompose::Bytes(fx.compose_yaml.as_bytes()),
        );
        assert!(v_unk.residuals.contains(&Residual::KernelUnverified));
        let mut low_kt = fx.kt.clone();
        low_kt.kernels[0].release = "6.8.0-10-generic".to_owned();
        assert_eq!(
            run_with(
                &good_ev,
                &fx.manifests,
                std::slice::from_ref(&fx.ovmf),
                &fx.amd.roots,
                &low_kt,
                false,
                ExpectedCompose::Sha256(fx.compose_sha)
            )
            .failed_step,
            Some(Step::Kernel)
        );

        // RA-TLS binding & cert_evidence branches.
        let fresh_rd = app_ra_tls(&nonce, &spki, &fx.vm, &fx.compose_sha, &fx.obs_run).unwrap();
        let fresh_tls_ev = mk_ev(
            fx.cmdline.clone(),
            fx.m_sha.clone(),
            fx.amd.sign_report(fx.measurement, fresh_rd, 0x30000, 0),
            Some(hex(&spki)),
        );
        let run_tls = |ev_j: &[u8], ch: RaTlsChannel<'_>| {
            verify(&VerifyInput {
                evidence_json: ev_j,
                nonce,
                nonce_source: NonceSource::Fresh,
                channel: Channel::RaTls(ch),
                expected_compose: ExpectedCompose::Bytes(fx.compose_yaml.as_bytes()),
                manifests: &fx.manifests,
                ovmf_images: std::slice::from_ref(&fx.ovmf),
                fetched_vceks: &[],
                roots: &fx.amd.roots,
                kernel_table: &fx.kt,
                kernel_table_sha256: &fx.kt_sha,
                allow_unknown_kernel: false,
            })
        };
        let base_ch = RaTlsChannel {
            spki_sha256: spki,
            spki_source: SpkiSource::Handshake,
            cert_extension: CertExtension::NotProvided,
            app_port_spki_sha256: None,
            evidence_alpn: Some(true),
        };
        assert_eq!(run_tls(&fresh_tls_ev, base_ch).level, Level::Running);
        assert_eq!(
            run_tls(
                &fresh_tls_ev,
                RaTlsChannel {
                    evidence_alpn: Some(false),
                    ..base_ch
                }
            )
            .failed_step,
            Some(Step::Binding)
        );
        assert_eq!(
            run_tls(
                &fresh_tls_ev,
                RaTlsChannel {
                    cert_extension: CertExtension::Absent,
                    ..base_ch
                }
            )
            .failed_step,
            Some(Step::Binding)
        );
        assert_eq!(
            run_tls(
                &fresh_tls_ev,
                RaTlsChannel {
                    app_port_spki_sha256: Some([0x99; 32]),
                    ..base_ch
                }
            )
            .failed_step,
            Some(Step::Binding)
        );
        let no_spki_ev = mk_ev(
            fx.cmdline.clone(),
            fx.m_sha.clone(),
            fx.amd.sign_report(fx.measurement, fresh_rd, 0x30000, 0),
            None,
        );
        assert_eq!(
            run_tls(&no_spki_ev, base_ch).failed_step,
            Some(Step::Binding)
        );
        let wrong_spki_ev = mk_ev(
            fx.cmdline.clone(),
            fx.m_sha.clone(),
            fx.amd.sign_report(fx.measurement, fresh_rd, 0x30000, 0),
            Some("99".repeat(32)),
        );
        assert_eq!(
            run_tls(&wrong_spki_ev, base_ch).failed_step,
            Some(Step::Binding)
        );
        assert_eq!(
            run_tls(
                &fresh_tls_ev,
                RaTlsChannel {
                    cert_extension: CertExtension::Value(b"bad"),
                    ..base_ch
                }
            )
            .failed_step,
            Some(Step::Binding)
        );

        let obs_start = Observation {
            state: "starting".to_owned(),
            runner: "hippius-app-runner/0.1.0".to_owned(),
            transform_v: 1,
            services: vec![],
            foreign: 0,
        }
        .encode()
        .unwrap();
        let boot_rd = app_ra_tls(&CERT_NONCE, &spki, &fx.vm, &fx.compose_sha, &obs_start).unwrap();
        let mk_boot = |f: &dyn Fn(&mut Evidence)| {
            let mut e = Evidence {
                format: EVIDENCE_FORMAT_V1.to_owned(),
                nonce_hex: "00".repeat(32),
                vm_id: "hipc-app-1".to_owned(),
                compose_sha256: fx.compose_hex.clone(),
                measured_cmdline: fx.cmdline.clone(),
                vcpus: 2,
                manifest_sha256: fx.m_sha.clone(),
                report_b64: to_b64(&fx.amd.sign_report(fx.measurement, boot_rd, 0x30000, 0)),
                certs: fx.certs.clone(),
                spki_sha256: Some(hex(&spki)),
                compose_b64: None,
                observation_cbor_b64: to_b64(&obs_start),
            };
            f(&mut e);
            encode_cmw_extension(&serde_json::to_vec(&e).unwrap()).unwrap()
        };
        let mut launch_diff_rep = fx.amd.sign_report(fx.measurement, boot_rd, 0x30000, 0);
        launch_diff_rep[0x1f0] = 99; // launch_tcb.bootloader
        fx.amd.resign(&mut launch_diff_rep);
        let mut tcb_bad_rep = fx.amd.sign_report(fx.measurement, boot_rd, 0x30000, 0);
        tcb_bad_rep[0x1e6] = 250; // committed_tcb.snp > signing_key_tcb.snp
        fx.amd.resign(&mut tcb_bad_rep);

        for bad_cmw in [
            mk_boot(&|e| e.nonce_hex = "11".repeat(32)),
            mk_boot(&|e| e.compose_b64 = Some(to_b64(b"a: 1\n"))),
            mk_boot(&|e| e.observation_cbor_b64 = to_b64(&fx.obs_run)),
            mk_boot(&|e| e.vcpus = 4),
            mk_boot(&|e| {
                e.report_b64 = to_b64(&fx.amd.sign_report(fx.measurement, boot_rd, 0x30000, 1));
            }),
            mk_boot(&|e| e.report_b64 = to_b64(&launch_diff_rep)),
            mk_boot(&|e| e.report_b64 = to_b64(&tcb_bad_rep)),
            mk_boot(&|e| {
                e.report_b64 = to_b64(&fx.amd.sign_report(fx.measurement, [0xaa; 64], 0x30000, 0));
            }),
        ] {
            let v = run_tls(
                &fresh_tls_ev,
                RaTlsChannel {
                    cert_extension: CertExtension::Value(&bad_cmw),
                    ..base_ch
                },
            );
            assert_eq!(v.failed_step, Some(Step::Binding), "{:?}", v.reason);
        }
    }

    /// Issue 148: a one-shot service (`restart: "no"`) that a running service waited for with
    /// `service_completed_successfully` counts once it has exited; any other exited service,
    /// or one whose dependent is not running, still keeps the verdict at `launched`.
    #[test]
    fn issue_148_a_completed_one_shot_service_reaches_running() {
        let digest = "aa".repeat(32);
        let compose = |restart: &str, condition: &str, more: &str| {
            let yaml = format!(
                "x-hippius:\n  version: 1\nservices:\n  migrate:\n    image: \"ghcr.io/o/m@sha256:{digest}\"\n{restart}  web:\n    image: \"ghcr.io/o/w@sha256:{digest}\"\n    depends_on:\n      migrate:\n        condition: \"{condition}\"\n{more}"
            );
            grammar::parse(yaml.as_bytes()).unwrap()
        };
        let runner = Runner {
            version: "hippius-app-runner/0.1.0".to_owned(),
            compose_grammar: 1,
            transform: 1,
            source_commit: "0".repeat(40),
        };
        let observed = |migrate: &str, web: &str| Observation {
            state: "running".to_owned(),
            runner: runner.version.clone(),
            transform_v: 1,
            services: vec![
                ObservedService {
                    name: "migrate".to_owned(),
                    image_digest: [0xaa; 32],
                    status: migrate.to_owned(),
                },
                ObservedService {
                    name: "web".to_owned(),
                    image_digest: [0xaa; 32],
                    status: web.to_owned(),
                },
            ],
            foreign: 0,
        };
        let one_shot = compose(
            "    restart: \"no\"\n",
            "service_completed_successfully",
            "",
        );
        let default_restart = compose("", "service_completed_successfully", "");
        let ok = observed("exited", "running");
        assert_eq!(Run::running(&ok, Some(&one_shot), &runner), None);
        assert_eq!(Run::running(&ok, Some(&default_restart), &runner), None);

        let always = compose(
            "    restart: \"always\"\n",
            "service_completed_successfully",
            "",
        );
        let started_only = compose("    restart: \"no\"\n", "service_started", "");
        // A dependency that is not required starts the dependent even after a failed exit.
        let optional = compose(
            "    restart: \"no\"\n",
            "service_completed_successfully",
            "        required: false\n",
        );
        for (obs, c) in [
            (observed("exited", "running"), &optional),
            (observed("exited", "running"), &always),
            (observed("exited", "running"), &started_only),
            (observed("exited", "restarting"), &one_shot),
            (observed("dead", "running"), &one_shot),
        ] {
            let refused = Run::running(&obs, Some(c), &runner).unwrap();
            assert_eq!(refused.0, Step::Running);
        }
    }
}
