//! `GUARDIAN_WIRE_V = 1` canonical-CBOR wire protocol (`/v1/guardian/{nonce,release,stamp/confirm}`),
//! `REPORT_DATA` binding (`hippius_types::report_data::guardian`), and the 6-gate local AMD SEV-SNP
//! verification engine (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256, Sha384};
use zeroize::Zeroizing;

use crate::app_verify::amd::{
    CertInputs, ChainTime, MAX_VCEK_BYTES, Product, ReportTcbs, TrustRoots, builtin_floor,
    check_tcb, ct_eq, kds_vcek_candidates, parse_report, vcek_validates, verify_chain,
};
use crate::app_verify::cbor::{Cbor, decode_canonical, encode_canonical};
use crate::app_verify::der::take_tlv;
use crate::app_verify::digest::{DigestInputs, MAX_OVMF_BYTES, VcpuModel, launch_digest};
use crate::app_verify::fetch::{
    DEFAULT_KDS_BASE_URL, draw_nonce, fetch_public_url, read_cached_blob, unix_now_secs,
    write_cached_blob,
};
use crate::encode::hex;

use super::grammar::{
    GuardianBinding, KeyMode, MAX_MEASURED_CMDLINE_LEN, ParsedGoldenCmdline,
    parse_closed_cmdline_v2,
};
use super::hpke::{single_shot_open, single_shot_seal};
use super::state::{
    GuardianDenyReason, ObservedBootDigests, ReleaseGrantInput, ReleaseRefusal, SealStateFile,
    StampConfirmError, StateGrant, stamp_token_hash,
};
use super::vault::{MAX_VM_ID_LEN, UnlockedSealVault};

/// Only guardian wire protocol version supported (`1`).
pub const GUARDIAN_WIRE_V: u32 = 1;

/// Ed25519 signing domain of a [`GuardianResponse`]: `sig = Ed25519(GK, RESP_SIG_DOMAIN || body)`.
pub const RESP_SIG_DOMAIN: &[u8] = b"hippius-guardian-resp-v1\0";
/// Ed25519 signing domain of a [`GuardianDenial`]: `sig = Ed25519(GK, DENY_SIG_DOMAIN || body)`.
pub const DENY_SIG_DOMAIN: &[u8] = b"hippius-guardian-deny-v1\0";
/// Ed25519 signing domain of a [`GuardianStampAck`]: `sig = Ed25519(GK, STAMP_ACK_SIG_DOMAIN || body)`.
pub const STAMP_ACK_SIG_DOMAIN: &[u8] = b"hippius-guardian-stamp-ack-v1\0";

/// HPKE `info` label for sealing `share_C`.
pub const SHARE_HPKE_INFO: &[u8] = b"hippius-guardian-share-v1";
/// HPKE `info` label for sealing the M2 single-use volume stamp token.
pub const STAMP_TOKEN_HPKE_INFO: &[u8] = b"hippius-guardian-stamp-token-v1";

/// Domain tag hashed into `REPORT_DATA[0..32]` (`hippius_types::report_data::GUARDIAN_REPORT_DOMAIN`).
pub const GUARDIAN_REPORT_DOMAIN: &[u8] = b"HIPPIUS_GUARDIAN_REPORT_V1";

/// Guardian HTTP/CBOR path for single-use nonce issuance.
pub const GUARDIAN_NONCE_PATH: &str = "/v1/guardian/nonce";
/// Guardian HTTP/CBOR path for attested `share_C` release.
pub const GUARDIAN_RELEASE_PATH: &str = "/v1/guardian/release";
/// Guardian HTTP/CBOR path for M2 volume stamp confirmation.
pub const GUARDIAN_STAMP_CONFIRM_PATH: &str = "/v1/guardian/stamp/confirm";

/// Hard upper bound on a relayed guardian CBOR request body (`64 KiB`).
pub const GUARDIAN_MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Hard upper bound on a relayed guardian CBOR response body (`16 KiB`).
pub const GUARDIAN_MAX_RESPONSE_BYTES: usize = 16 * 1024;

/// Maximum SNP report bytes accepted on the wire before `parse_report` (`4096`).
pub const MAX_SNP_REPORT_LEN: usize = 4096;
/// Maximum concatenated VCEK/ASK/ARK DER chain bytes (`16 KiB`).
pub const MAX_VCEK_CHAIN_LEN: usize = 16 * 1024;
/// Maximum `vcpu_type` string length (`32`).
pub const MAX_VCPU_TYPE_LEN: usize = 32;
/// Maximum `vcpus` count (`512`).
pub const MAX_VCPUS: u32 = 512;

/// Lifetime of an issued single-use guardian nonce (`120` seconds).
pub const NONCE_TTL: Duration = Duration::from_secs(120);
/// Maximum outstanding unconsumed nonces kept in memory (`256`).
pub const MAX_OUTSTANDING_NONCES: usize = 256;

const POLICY_RESERVED_MUST_BE_ONE: u64 = 1 << 17;
const POLICY_MIGRATE_MA_BIT: u64 = 1 << 18;
const POLICY_DEBUG_BIT: u64 = 1 << 19;
const ALLOWED_GUEST_FEATURES: u64 = 0x1;

/// One pinned Hippius SEV-SNP OVMF firmware release entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedOvmfRelease {
    /// Human release identifier.
    pub label: String,
    /// 64 lowercase hex SHA-256 digest.
    pub sha256_hex: String,
    /// 96 lowercase hex SHA-384 digest (`LaunchRecipe.ovmf_sha384`).
    pub sha384_hex: String,
    /// Content-addressed HTTP(S) download URL for caching and `launch_digest` recomputation.
    pub url: String,
}

/// Built-in allowlist of reviewed Hippius SEV-SNP OVMF firmware builds (`known-ovmf.sha256`).
pub fn builtin_pinned_ovmf_releases() -> Vec<PinnedOvmfRelease> {
    vec![
        PinnedOvmfRelease {
            label: "amdsev-edk2-stable202511".to_owned(),
            sha256_hex: "162aa41b6a036ca24676abaf56f10a92ee67aa381a79e19fe2ce4c336692dc3c"
                .to_owned(),
            sha384_hex: "fd5a85a0546726a4197df099cf52416fa295865ca151eaa468b06c8650c70aee043f568eeb20634ba1a437a0c3f97dfe"
                .to_owned(),
            url: "https://s3.hippius.com/hippius-compute-images/firmware/ovmf/162aa41b6a036ca24676abaf56f10a92ee67aa381a79e19fe2ce4c336692dc3c.fd"
                .to_owned(),
        },
        PinnedOvmfRelease {
            label: "amdsev-static-acpi".to_owned(),
            sha256_hex: "426be98503048629081306847f27297ecd18d872d49f1c541eb007595a7abe20"
                .to_owned(),
            sha384_hex: "9c38f21434bc80e9c5c96043d023d4437a0bbfc2e324b857a280aa16f71e81ae4537f4a020c75b55f5a166043506b1e4"
                .to_owned(),
            url: "https://s3.hippius.com/hippius-compute-images/firmware/ovmf-static-acpi/426be98503048629081306847f27297ecd18d872d49f1c541eb007595a7abe20.fd"
                .to_owned(),
        },
    ]
}

/// Computes `SHA-256(guest_pub)` echoed in [`GuardianResponse::guest_pub_hash`] and
/// [`GuardianDenial::guest_pub_hash`].
pub fn guest_pub_hash(guest_pub: &[u8]) -> [u8; 32] {
    Sha256::digest(guest_pub).into()
}

/// Computes `domain || body` covered by an Ed25519 guardian signature.
pub fn signing_input(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + body.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(body);
    out
}

/// Computes the expected 64-byte `REPORT_DATA` for a guardian release request, matching
/// `hippius_types::report_data::guardian` byte-for-byte:
/// `SHA256("HIPPIUS_GUARDIAN_REPORT_V1" || nonce || u16be(len) || vm_id || u32be(ver_or_0)) || guest_pub`.
///
/// # Errors
///
/// Returns an error if `share_c_version == Some(0)` or `vm_id` is empty/over `256` bytes.
pub fn guardian_report_data(
    nonce: &[u8; 32],
    vm_id: &str,
    guest_pub: &[u8; 32],
    share_c_version: Option<u32>,
) -> Result<[u8; 64], String> {
    if share_c_version == Some(0) {
        return Err("share_c_version must be >= 1".to_owned());
    }
    if vm_id.is_empty() || vm_id.len() > MAX_VM_ID_LEN {
        return Err("vm_id length out of bounds".to_owned());
    }
    let len = u16::try_from(vm_id.len()).expect("MAX_VM_ID_LEN (256) fits u16");
    let mut h = Sha256::new();
    h.update(GUARDIAN_REPORT_DOMAIN);
    h.update(nonce);
    h.update(len.to_be_bytes());
    h.update(vm_id.as_bytes());
    h.update(share_c_version.unwrap_or(0).to_be_bytes());
    let mut out = [0_u8; 64];
    out[..32].copy_from_slice(&h.finalize());
    out[32..64].copy_from_slice(guest_pub);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Canonical CBOR Wire Types
// ---------------------------------------------------------------------------

fn check_v(v: u64) -> Result<u32, String> {
    if v != u64::from(GUARDIAN_WIRE_V) {
        return Err(format!("unsupported wire version {v}"));
    }
    Ok(GUARDIAN_WIRE_V)
}

fn check_vm_id(vm_id: &str) -> Result<(), String> {
    if vm_id.is_empty() || vm_id.len() > MAX_VM_ID_LEN {
        return Err("vm_id length out of bounds".to_owned());
    }
    Ok(())
}

fn decode_cbor_map(bytes: &[u8]) -> Result<Vec<(String, Cbor)>, String> {
    let item = match decode_canonical(bytes) {
        Ok(v) => v,
        Err(e) => return Err(format!("CBOR decode: {}", e.as_str())),
    };
    let Cbor::Map(entries) = item else {
        return Err("expected canonical CBOR map".to_owned());
    };
    let mut out = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let Cbor::Text(key) = k else {
            return Err("CBOR map key is not text".to_owned());
        };
        out.push((key, v));
    }
    Ok(out)
}

fn take_field(entries: &mut Vec<(String, Cbor)>, name: &str) -> Option<Cbor> {
    let idx = entries.iter().position(|(k, _)| k == name)?;
    Some(entries.remove(idx).1)
}

fn req_field(entries: &mut Vec<(String, Cbor)>, name: &str) -> Result<Cbor, String> {
    match take_field(entries, name) {
        Some(v) => Ok(v),
        None => Err(format!("missing `{name}`")),
    }
}

fn ensure_no_unknown(entries: &[(String, Cbor)]) -> Result<(), String> {
    if let Some((k, _)) = entries.first() {
        return Err(format!("unknown CBOR field `{k}`"));
    }
    Ok(())
}

fn as_uint(v: &Cbor, field: &str) -> Result<u64, String> {
    match v {
        Cbor::Uint(n) => Ok(*n),
        _ => Err(format!("field `{field}` must be an unsigned integer")),
    }
}

fn as_u32(v: &Cbor, field: &str) -> Result<u32, String> {
    let n = as_uint(v, field)?;
    u32::try_from(n).map_err(|_| format!("field `{field}` overflows u32"))
}

fn as_text(v: Cbor, field: &str) -> Result<String, String> {
    match v {
        Cbor::Text(s) => Ok(s),
        _ => Err(format!("field `{field}` must be a text string")),
    }
}

fn as_bytes(v: Cbor, field: &str) -> Result<Vec<u8>, String> {
    match v {
        Cbor::Bytes(b) => Ok(b),
        _ => Err(format!("field `{field}` must be a byte string")),
    }
}

fn as_fixed_bytes<const N: usize>(v: Cbor, field: &str) -> Result<[u8; N], String> {
    let b = as_bytes(v, field)?;
    match b.try_into() {
        Ok(arr) => Ok(arr),
        Err(_) => Err(format!("field `{field}` must be {N} bytes")),
    }
}

/// `POST /v1/guardian/nonce` CBOR request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianNonceRequest {
    /// Wire version (`1`).
    pub v: u32,
    /// Target VM identifier.
    pub vm_id: String,
}

impl GuardianNonceRequest {
    /// Encodes to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let map = Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(u64::from(self.v))),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(self.vm_id.clone()),
            ),
        ]);
        encode_canonical(&map).expect("GuardianNonceRequest has unique map keys")
    }

    /// Decodes and validates from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error on non-canonical CBOR, unknown fields, bad version, or invalid `vm_id`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let v = check_v(as_uint(&req_field(&mut m, "v")?, "v")?)?;
        let vm_id = as_text(req_field(&mut m, "vm_id")?, "vm_id")?;
        ensure_no_unknown(&m)?;
        check_vm_id(&vm_id)?;
        Ok(Self { v, vm_id })
    }
}

/// `POST /v1/guardian/nonce` CBOR response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianNonceResponse {
    /// Wire version (`1`).
    pub v: u32,
    /// Single-use 32-byte guardian nonce.
    pub nonce: [u8; 32],
}

impl GuardianNonceResponse {
    /// Encodes to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let map = Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(u64::from(self.v))),
            (
                Cbor::Text("nonce".to_owned()),
                Cbor::Bytes(self.nonce.to_vec()),
            ),
        ]);
        encode_canonical(&map).expect("GuardianNonceResponse has unique map keys")
    }

    /// Decodes and validates from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error on non-canonical CBOR, unknown fields, bad version, or wrong nonce size.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let v = check_v(as_uint(&req_field(&mut m, "v")?, "v")?)?;
        let nonce = as_fixed_bytes::<32>(req_field(&mut m, "nonce")?, "nonce")?;
        ensure_no_unknown(&m)?;
        Ok(Self { v, nonce })
    }
}

/// Measured boot inputs carried inside [`GuardianReleaseRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchRecipe {
    /// 48-byte SHA-384 digest of the OVMF firmware image.
    pub ovmf_sha384: [u8; 48],
    /// 32-byte SHA-256 digest of the guest kernel image.
    pub kernel_sha256: [u8; 32],
    /// 32-byte SHA-256 digest of the guest initrd image.
    pub initrd_sha256: [u8; 32],
    /// Exact measured kernel command line (without `initrd=initrd ` or trailing newline).
    pub cmdline: String,
    /// Measured vCPU count (`1..=512`).
    pub vcpus: u32,
    /// Measured QEMU vCPU model string (`EpycGenoa`, `EpycTurin`, `EpycMilan`, ...).
    pub vcpu_type: String,
    /// SEV-SNP guest features bitmap (`0x1` = `SNPActive`).
    pub guest_features: u64,
}

impl LaunchRecipe {
    fn to_cbor_item(&self) -> Cbor {
        Cbor::Map(vec![
            (
                Cbor::Text("ovmf_sha384".to_owned()),
                Cbor::Bytes(self.ovmf_sha384.to_vec()),
            ),
            (
                Cbor::Text("kernel_sha256".to_owned()),
                Cbor::Bytes(self.kernel_sha256.to_vec()),
            ),
            (
                Cbor::Text("initrd_sha256".to_owned()),
                Cbor::Bytes(self.initrd_sha256.to_vec()),
            ),
            (
                Cbor::Text("cmdline".to_owned()),
                Cbor::Text(self.cmdline.clone()),
            ),
            (
                Cbor::Text("vcpus".to_owned()),
                Cbor::Uint(u64::from(self.vcpus)),
            ),
            (
                Cbor::Text("vcpu_type".to_owned()),
                Cbor::Text(self.vcpu_type.clone()),
            ),
            (
                Cbor::Text("guest_features".to_owned()),
                Cbor::Uint(self.guest_features),
            ),
        ])
    }

    fn from_cbor_item(item: Cbor) -> Result<Self, String> {
        let Cbor::Map(raw) = item else {
            return Err("`launch_recipe` must be a CBOR map".to_owned());
        };
        let mut m = Vec::with_capacity(raw.len());
        for (k, v) in raw {
            let Cbor::Text(key) = k else {
                return Err("`launch_recipe` key must be text".to_owned());
            };
            m.push((key, v));
        }
        let ovmf_sha384 = as_fixed_bytes::<48>(req_field(&mut m, "ovmf_sha384")?, "ovmf_sha384")?;
        let kernel_sha256 =
            as_fixed_bytes::<32>(req_field(&mut m, "kernel_sha256")?, "kernel_sha256")?;
        let initrd_sha256 =
            as_fixed_bytes::<32>(req_field(&mut m, "initrd_sha256")?, "initrd_sha256")?;
        let cmdline = as_text(req_field(&mut m, "cmdline")?, "cmdline")?;
        let vcpus = as_u32(&req_field(&mut m, "vcpus")?, "vcpus")?;
        let vcpu_type = as_text(req_field(&mut m, "vcpu_type")?, "vcpu_type")?;
        let guest_features = as_uint(&req_field(&mut m, "guest_features")?, "guest_features")?;
        ensure_no_unknown(&m)?;
        let recipe = Self {
            ovmf_sha384,
            kernel_sha256,
            initrd_sha256,
            cmdline,
            vcpus,
            vcpu_type,
            guest_features,
        };
        recipe.validate()?;
        Ok(recipe)
    }

    /// Validates wire bounds matching `hippius_types::guardian::LaunchRecipe::validate`.
    ///
    /// # Errors
    ///
    /// Returns an error if `cmdline`, `vcpus`, or `vcpu_type` violates schema bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.cmdline.is_empty() || self.cmdline.len() > MAX_MEASURED_CMDLINE_LEN {
            return Err("cmdline length out of bounds".to_owned());
        }
        if !self.cmdline.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err("cmdline must be printable ASCII".to_owned());
        }
        if self.vcpus == 0 || self.vcpus > MAX_VCPUS {
            return Err("vcpus out of bounds".to_owned());
        }
        let vt = self.vcpu_type.as_bytes();
        if vt.is_empty()
            || vt.len() > MAX_VCPU_TYPE_LEN
            || !vt.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err("vcpu_type malformed".to_owned());
        }
        Ok(())
    }

    /// Recomputes the 48-byte AMD SEV-SNP `launch_digest` from `ovmf` and this recipe.
    ///
    /// # Errors
    ///
    /// Returns an error if `vcpu_type` is unsupported or `ovmf` is malformed.
    pub fn compute_launch_digest(&self, ovmf: &[u8]) -> Result<[u8; 48], String> {
        let Some(vcpu_model) = parse_recipe_vcpu_model(&self.vcpu_type) else {
            return Err(format!("unsupported `vcpu_type` `{}`", self.vcpu_type));
        };
        launch_digest(&DigestInputs {
            ovmf,
            kernel_sha256: self.kernel_sha256,
            initrd_sha256: self.initrd_sha256,
            cmdline: &self.cmdline,
            vcpus: self.vcpus,
            vcpu_model,
            guest_features: self.guest_features,
        })
    }
}

/// `POST /v1/guardian/release` CBOR request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianReleaseRequest {
    /// Wire version (`1`).
    pub v: u32,
    /// Target VM identifier.
    pub vm_id: String,
    /// Requested key mode (`split` or `customer`).
    pub key_mode: KeyMode,
    /// 32-byte single-use guardian nonce.
    pub nonce: [u8; 32],
    /// Raw 1184-byte AMD SEV-SNP attestation report.
    pub snp_report: Vec<u8>,
    /// Fresh ephemeral 32-byte X25519 guest public key in SNP RAM.
    pub guest_pub: [u8; 32],
    /// Concatenated DER certificates (`VCEK [+ ASK [+ ARK]]`), or empty to resolve via AMD KDS.
    pub vcek_chain: Vec<u8>,
    /// Untrusted launch recipe used to recompute `launch_digest`.
    pub launch_recipe: LaunchRecipe,
    /// `share_C` version recorded in the volume's LUKS2 token (`None` on blank-volume first boot).
    pub share_c_version: Option<u32>,
}

impl GuardianReleaseRequest {
    /// Encodes to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut entries = vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(u64::from(self.v))),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(self.vm_id.clone()),
            ),
            (
                Cbor::Text("key_mode".to_owned()),
                Cbor::Text(self.key_mode.as_wire().to_owned()),
            ),
            (
                Cbor::Text("nonce".to_owned()),
                Cbor::Bytes(self.nonce.to_vec()),
            ),
            (
                Cbor::Text("snp_report".to_owned()),
                Cbor::Bytes(self.snp_report.clone()),
            ),
            (
                Cbor::Text("guest_pub".to_owned()),
                Cbor::Bytes(self.guest_pub.to_vec()),
            ),
            (
                Cbor::Text("vcek_chain".to_owned()),
                Cbor::Bytes(self.vcek_chain.clone()),
            ),
            (
                Cbor::Text("launch_recipe".to_owned()),
                self.launch_recipe.to_cbor_item(),
            ),
        ];
        if let Some(ver) = self.share_c_version {
            entries.push((
                Cbor::Text("share_c_version".to_owned()),
                Cbor::Uint(u64::from(ver)),
            ));
        }
        encode_canonical(&Cbor::Map(entries)).expect("GuardianReleaseRequest has unique map keys")
    }

    /// Decodes and validates from canonical CBOR, matching
    /// `hippius_types::guardian::GuardianReleaseRequest::validate`.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed/non-canonical CBOR, schema bound failure, or mismatch between
    /// `key_mode` and the measured cmdline's guardian binding.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let v = check_v(as_uint(&req_field(&mut m, "v")?, "v")?)?;
        let vm_id = as_text(req_field(&mut m, "vm_id")?, "vm_id")?;
        let mode_str = as_text(req_field(&mut m, "key_mode")?, "key_mode")?;
        let key_mode = KeyMode::from_wire(&mode_str).ok_or("unknown `key_mode`")?;
        let nonce = as_fixed_bytes::<32>(req_field(&mut m, "nonce")?, "nonce")?;
        let snp_report = as_bytes(req_field(&mut m, "snp_report")?, "snp_report")?;
        let guest_pub = as_fixed_bytes::<32>(req_field(&mut m, "guest_pub")?, "guest_pub")?;
        let vcek_chain = as_bytes(req_field(&mut m, "vcek_chain")?, "vcek_chain")?;
        let launch_recipe = LaunchRecipe::from_cbor_item(req_field(&mut m, "launch_recipe")?)?;
        let share_c_version = match take_field(&mut m, "share_c_version") {
            Some(item) => Some(as_u32(&item, "share_c_version")?),
            None => None,
        };
        ensure_no_unknown(&m)?;

        let req = Self {
            v,
            vm_id,
            key_mode,
            nonce,
            snp_report,
            guest_pub,
            vcek_chain,
            launch_recipe,
            share_c_version,
        };
        req.validate()?;
        Ok(req)
    }

    /// Validates all wire schema invariants.
    ///
    /// # Errors
    ///
    /// Returns an error if any field length, mode, version, or measured cmdline binding is invalid.
    pub fn validate(&self) -> Result<(), String> {
        check_v(u64::from(self.v))?;
        check_vm_id(&self.vm_id)?;
        if self.key_mode == KeyMode::Hippius {
            return Err("key_mode hippius has no guardian".to_owned());
        }
        if self.snp_report.is_empty() || self.snp_report.len() > MAX_SNP_REPORT_LEN {
            return Err("snp_report length out of bounds".to_owned());
        }
        if self.vcek_chain.len() > MAX_VCEK_CHAIN_LEN {
            return Err("vcek_chain too long".to_owned());
        }
        if self.share_c_version == Some(0) {
            return Err("share_c_version must be >= 1".to_owned());
        }
        self.launch_recipe.validate()?;
        let parsed_bind = match GuardianBinding::from_cmdline(&self.launch_recipe.cmdline) {
            Ok(b) => b,
            Err(e) => return Err(format!("launch_recipe cmdline: {e}")),
        };
        let binding = parsed_bind.ok_or("launch_recipe measures no guardian binding")?;
        if binding.mode != self.key_mode {
            return Err("key_mode does not match the measured cmdline".to_owned());
        }
        Ok(())
    }
}

/// HPKE-sealed 32-byte secret: 32-byte X25519 `enc` and 48-byte `ChaCha20-Poly1305` `ct`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianWrapped {
    /// 32-byte X25519 encapsulated public key.
    pub enc: [u8; 32],
    /// 48-byte ciphertext (`32` plaintext + `16` tag).
    pub ct: [u8; 48],
}

impl GuardianWrapped {
    fn to_cbor_item(&self) -> Cbor {
        Cbor::Map(vec![
            (Cbor::Text("enc".to_owned()), Cbor::Bytes(self.enc.to_vec())),
            (Cbor::Text("ct".to_owned()), Cbor::Bytes(self.ct.to_vec())),
        ])
    }

    fn from_cbor_item(item: Cbor, field: &str) -> Result<Self, String> {
        let Cbor::Map(raw) = item else {
            return Err(format!("`{field}` must be a CBOR map"));
        };
        let mut m = Vec::with_capacity(raw.len());
        for (k, v) in raw {
            let Cbor::Text(key) = k else {
                return Err(format!("`{field}` map key must be text"));
            };
            m.push((key, v));
        }
        let enc = as_fixed_bytes::<32>(req_field(&mut m, "enc")?, "enc")?;
        let ct = as_fixed_bytes::<48>(req_field(&mut m, "ct")?, "ct")?;
        ensure_no_unknown(&m)?;
        Ok(Self { enc, ct })
    }
}

/// Unsigned body of a positive guardian release decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianResponse {
    /// Wire version (`1`).
    pub v: u32,
    /// Echoed `vm_id`.
    pub vm_id: String,
    /// Echoed 32-byte single-use `nonce`.
    pub nonce: [u8; 32],
    /// Echoed `SHA-256(guest_pub)`.
    pub guest_pub_hash: [u8; 32],
    /// Echoed `key_mode` (`split` or `customer`).
    pub key_mode: KeyMode,
    /// Version of `share_C` sealed in `wrapped_share` (`>= 1`).
    pub share_c_version: u32,
    /// HPKE-sealed `share_C` under [`SHARE_HPKE_INFO`].
    pub wrapped_share: GuardianWrapped,
    /// M2 (`customer`) only: confirmed volume stamp `E`.
    pub expected_volume_stamp: Option<u64>,
    /// M2 (`customer`) only: HPKE-sealed single-use token for `E + 1` under [`STAMP_TOKEN_HPKE_INFO`].
    pub stamp_token_wrapped: Option<GuardianWrapped>,
}

impl GuardianResponse {
    fn aad_entries(&self) -> Vec<(Cbor, Cbor)> {
        let mut entries = vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(u64::from(self.v))),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(self.vm_id.clone()),
            ),
            (
                Cbor::Text("nonce".to_owned()),
                Cbor::Bytes(self.nonce.to_vec()),
            ),
            (
                Cbor::Text("guest_pub_hash".to_owned()),
                Cbor::Bytes(self.guest_pub_hash.to_vec()),
            ),
            (
                Cbor::Text("key_mode".to_owned()),
                Cbor::Text(self.key_mode.as_wire().to_owned()),
            ),
            (
                Cbor::Text("share_c_version".to_owned()),
                Cbor::Uint(u64::from(self.share_c_version)),
            ),
        ];
        if let Some(stamp) = self.expected_volume_stamp {
            entries.push((
                Cbor::Text("expected_volume_stamp".to_owned()),
                Cbor::Uint(stamp),
            ));
        }
        entries
    }

    /// Computes the 32-byte HPKE `aad` binding both sealed ciphertexts to every unsealed field of
    /// this response (`SHA-256` of canonical CBOR with `wrapped_share` and `stamp_token_wrapped`
    /// omitted, matching `hippius_types::guardian::GuardianResponse::wrap_aad` byte-for-byte).
    pub fn wrap_aad(&self) -> [u8; 32] {
        let bytes = encode_canonical(&Cbor::Map(self.aad_entries()))
            .expect("GuardianResponse AAD entries have unique keys");
        Sha256::digest(&bytes).into()
    }

    /// Encodes to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut entries = self.aad_entries();
        entries.push((
            Cbor::Text("wrapped_share".to_owned()),
            self.wrapped_share.to_cbor_item(),
        ));
        if let Some(tok) = &self.stamp_token_wrapped {
            entries.push((
                Cbor::Text("stamp_token_wrapped".to_owned()),
                tok.to_cbor_item(),
            ));
        }
        encode_canonical(&Cbor::Map(entries)).expect("GuardianResponse has unique map keys")
    }

    /// Decodes and validates from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed CBOR or mode/stamp field mismatch.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let v = check_v(as_uint(&req_field(&mut m, "v")?, "v")?)?;
        let vm_id = as_text(req_field(&mut m, "vm_id")?, "vm_id")?;
        check_vm_id(&vm_id)?;
        let nonce = as_fixed_bytes::<32>(req_field(&mut m, "nonce")?, "nonce")?;
        let gph = as_fixed_bytes::<32>(req_field(&mut m, "guest_pub_hash")?, "guest_pub_hash")?;
        let mode_str = as_text(req_field(&mut m, "key_mode")?, "key_mode")?;
        let key_mode = KeyMode::from_wire(&mode_str).ok_or("unknown `key_mode`")?;
        let share_c_version = as_u32(&req_field(&mut m, "share_c_version")?, "share_c_version")?;
        if share_c_version == 0 {
            return Err("share_c_version must be >= 1".to_owned());
        }
        let wrapped_share =
            GuardianWrapped::from_cbor_item(req_field(&mut m, "wrapped_share")?, "wrapped_share")?;
        let expected_volume_stamp = match take_field(&mut m, "expected_volume_stamp") {
            Some(item) => Some(as_uint(&item, "expected_volume_stamp")?),
            None => None,
        };
        let stamp_token_wrapped = take_field(&mut m, "stamp_token_wrapped")
            .map(|item| GuardianWrapped::from_cbor_item(item, "stamp_token_wrapped"))
            .transpose()?;
        ensure_no_unknown(&m)?;

        match (key_mode, expected_volume_stamp, &stamp_token_wrapped) {
            (KeyMode::Customer, Some(_), Some(_)) | (KeyMode::Split, None, None) => {}
            _ => return Err("stamp fields do not match key_mode".to_owned()),
        }
        Ok(Self {
            v,
            vm_id,
            nonce,
            guest_pub_hash: gph,
            key_mode,
            share_c_version,
            wrapped_share,
            expected_volume_stamp,
            stamp_token_wrapped,
        })
    }
}

/// Unsigned body of a signed guardian refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianDenial {
    /// Wire version (`1`).
    pub v: u32,
    /// Echoed `vm_id`.
    pub vm_id: String,
    /// Echoed 32-byte `nonce`.
    pub nonce: [u8; 32],
    /// Echoed `SHA-256(guest_pub)`.
    pub guest_pub_hash: [u8; 32],
    /// Closed-vocabulary denial reason.
    pub reason: GuardianDenyReason,
}

impl GuardianDenial {
    /// Encodes to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let map = Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(u64::from(self.v))),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(self.vm_id.clone()),
            ),
            (
                Cbor::Text("nonce".to_owned()),
                Cbor::Bytes(self.nonce.to_vec()),
            ),
            (
                Cbor::Text("guest_pub_hash".to_owned()),
                Cbor::Bytes(self.guest_pub_hash.to_vec()),
            ),
            (
                Cbor::Text("reason".to_owned()),
                Cbor::Text(self.reason.as_wire().to_owned()),
            ),
        ]);
        encode_canonical(&map).expect("GuardianDenial has unique map keys")
    }

    /// Decodes and validates from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed CBOR or unknown denial reason.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let v = check_v(as_uint(&req_field(&mut m, "v")?, "v")?)?;
        let vm_id = as_text(req_field(&mut m, "vm_id")?, "vm_id")?;
        check_vm_id(&vm_id)?;
        let nonce = as_fixed_bytes::<32>(req_field(&mut m, "nonce")?, "nonce")?;
        let gph = as_fixed_bytes::<32>(req_field(&mut m, "guest_pub_hash")?, "guest_pub_hash")?;
        let reason_str = as_text(req_field(&mut m, "reason")?, "reason")?;
        let reason = GuardianDenyReason::from_wire(&reason_str).ok_or("unknown denial `reason`")?;
        ensure_no_unknown(&m)?;
        Ok(Self {
            v,
            vm_id,
            nonce,
            guest_pub_hash: gph,
            reason,
        })
    }
}

/// `POST /v1/guardian/stamp/confirm` CBOR request (M2 only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianStampConfirm {
    /// Wire version (`1`).
    pub v: u32,
    /// Target `vm_id`.
    pub vm_id: String,
    /// Stamp value written into the unlocked volume (`E + 1 >= 1`).
    pub target: u64,
    /// Unwrapped 32-byte single-use token from `stamp_token_wrapped`.
    pub token: [u8; 32],
}

impl GuardianStampConfirm {
    /// Encodes to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let map = Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(u64::from(self.v))),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(self.vm_id.clone()),
            ),
            (Cbor::Text("target".to_owned()), Cbor::Uint(self.target)),
            (
                Cbor::Text("token".to_owned()),
                Cbor::Bytes(self.token.to_vec()),
            ),
        ]);
        encode_canonical(&map).expect("GuardianStampConfirm has unique map keys")
    }

    /// Decodes and validates from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed CBOR or `target == 0`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let v = check_v(as_uint(&req_field(&mut m, "v")?, "v")?)?;
        let vm_id = as_text(req_field(&mut m, "vm_id")?, "vm_id")?;
        check_vm_id(&vm_id)?;
        let target = as_uint(&req_field(&mut m, "target")?, "target")?;
        if target == 0 {
            return Err("target must be >= 1".to_owned());
        }
        let token = as_fixed_bytes::<32>(req_field(&mut m, "token")?, "token")?;
        ensure_no_unknown(&m)?;
        Ok(Self {
            v,
            vm_id,
            target,
            token,
        })
    }
}

/// Unsigned body of a `SignedGuardianStampAck` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianStampAck {
    /// Wire version (`1`).
    pub v: u32,
    /// Echoed `vm_id`.
    pub vm_id: String,
    /// Confirmed stamp value (`E + 1 >= 1`).
    pub target: u64,
    /// `SHA-256(token)` of the confirmed [`GuardianStampConfirm::token`].
    pub token_hash: [u8; 32],
}

impl GuardianStampAck {
    /// Encodes to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let map = Cbor::Map(vec![
            (Cbor::Text("v".to_owned()), Cbor::Uint(u64::from(self.v))),
            (
                Cbor::Text("vm_id".to_owned()),
                Cbor::Text(self.vm_id.clone()),
            ),
            (Cbor::Text("target".to_owned()), Cbor::Uint(self.target)),
            (
                Cbor::Text("token_hash".to_owned()),
                Cbor::Bytes(self.token_hash.to_vec()),
            ),
        ]);
        encode_canonical(&map).expect("GuardianStampAck has unique map keys")
    }

    /// Decodes and validates from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed CBOR or `target == 0`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let v = check_v(as_uint(&req_field(&mut m, "v")?, "v")?)?;
        let vm_id = as_text(req_field(&mut m, "vm_id")?, "vm_id")?;
        check_vm_id(&vm_id)?;
        let target = as_uint(&req_field(&mut m, "target")?, "target")?;
        if target == 0 {
            return Err("target must be >= 1".to_owned());
        }
        let token_hash = as_fixed_bytes::<32>(req_field(&mut m, "token_hash")?, "token_hash")?;
        ensure_no_unknown(&m)?;
        Ok(Self {
            v,
            vm_id,
            target,
            token_hash,
        })
    }
}

/// `{body: bstr, sig: bstr(64)}` signed envelope shared by `SignedGuardianResponse`,
/// `SignedGuardianDenial`, and `SignedGuardianStampAck` (distinguished by signature domain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedGuardianEnvelope {
    /// Canonical CBOR bytes of the signed payload.
    pub body: Vec<u8>,
    /// 64-byte Ed25519 signature over `domain || body`.
    pub sig: [u8; 64],
}

/// Type alias matching `hippius_types::guardian::SignedGuardianResponse`.
pub type SignedGuardianResponse = SignedGuardianEnvelope;
/// Type alias matching `hippius_types::guardian::SignedGuardianDenial`.
pub type SignedGuardianDenial = SignedGuardianEnvelope;
/// Type alias matching `hippius_types::guardian::SignedGuardianStampAck`.
pub type SignedGuardianStampAck = SignedGuardianEnvelope;

impl SignedGuardianEnvelope {
    /// Encodes `{body, sig}` to canonical CBOR.
    pub fn to_cbor(&self) -> Vec<u8> {
        let map = Cbor::Map(vec![
            (
                Cbor::Text("body".to_owned()),
                Cbor::Bytes(self.body.clone()),
            ),
            (Cbor::Text("sig".to_owned()), Cbor::Bytes(self.sig.to_vec())),
        ]);
        encode_canonical(&map).expect("SignedGuardianEnvelope has unique map keys")
    }

    /// Decodes `{body, sig}` from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed CBOR or non-64-byte signature.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let mut m = decode_cbor_map(bytes)?;
        let body = as_bytes(req_field(&mut m, "body")?, "body")?;
        let sig = as_fixed_bytes::<64>(req_field(&mut m, "sig")?, "sig")?;
        ensure_no_unknown(&m)?;
        Ok(Self { body, sig })
    }

    /// Verifies `self.sig` under `guardian_pk` over `domain || self.body` using strict Ed25519
    /// verification.
    pub fn verify_domain(&self, guardian_pk: &[u8; 32], domain: &[u8]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(guardian_pk) else {
            return false;
        };
        let sig = Signature::from_bytes(&self.sig);
        vk.verify_strict(&signing_input(domain, &self.body), &sig)
            .is_ok()
    }
}

/// Guest-side opened release parity helper (`hippius_guest::open_guardian_reply`), used to prove
/// end-to-end interoperability with the guest initramfs unwrapper.
pub enum OpenedGuardianReply {
    /// Verified release carrying `share_C`, `share_c_version`, and optional M2 `(expected_E, stamp_token)`.
    Released {
        /// Unwrapped 32-byte `share_C`.
        share_c: Zeroizing<[u8; 32]>,
        /// Share version (`>= 1`).
        share_c_version: u32,
        /// M2 `(expected_volume_stamp, unwrapped_32B_stamp_token)`.
        m2_stamp: Option<(u64, Zeroizing<[u8; 32]>)>,
    },
    /// Verified signed denial echoing this request's `vm_id`, `nonce`, and `SHA-256(guest_pub)`.
    Denied(GuardianDenyReason),
}

impl OpenedGuardianReply {
    /// Returns `(expected_volume_stamp, stamp_token)` when an M2 stamp ticket was issued.
    #[must_use]
    pub fn m2_stamp(&self) -> Option<(u64, [u8; 32])> {
        match self {
            Self::Released {
                m2_stamp: Some((expected, tok)),
                ..
            } => Some((*expected, **tok)),
            Self::Released { m2_stamp: None, .. } | Self::Denied(_) => None,
        }
    }
}

impl fmt::Debug for OpenedGuardianReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Released {
                share_c_version,
                m2_stamp,
                ..
            } => f
                .debug_struct("Released")
                .field("share_c_version", share_c_version)
                .field("expected_stamp", &m2_stamp.as_ref().map(|(e, _)| *e))
                .finish_non_exhaustive(),
            Self::Denied(reason) => f.debug_tuple("Denied").field(reason).finish(),
        }
    }
}

fn hpke_open_32(
    guest_sk: &[u8; 32],
    w: &GuardianWrapped,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let pt = single_shot_open(guest_sk, &w.enc, info, &w.ct, aad)?;
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(&pt);
    Ok(out)
}

/// Guest-side verifier and HPKE unwrapper matching `hippius_guest::open_guardian_reply`.
///
/// # Errors
///
/// Returns an error if the signature is invalid, the echo fields mismatch `request`, or HPKE open
/// fails.
pub fn open_guardian_reply(
    reply_cbor: &[u8],
    binding: &GuardianBinding,
    request: &GuardianReleaseRequest,
    guest_sk: &[u8; 32],
) -> Result<OpenedGuardianReply, String> {
    let env = SignedGuardianEnvelope::from_cbor(reply_cbor)?;
    let want_gph = guest_pub_hash(&request.guest_pub);
    if env.verify_domain(&binding.guardian_pk, RESP_SIG_DOMAIN) {
        let resp = GuardianResponse::from_cbor(&env.body)?;
        if resp.vm_id != request.vm_id
            || !ct_eq(&resp.nonce, &request.nonce)
            || !ct_eq(&resp.guest_pub_hash, &want_gph)
            || resp.key_mode != request.key_mode
            || resp.key_mode != binding.mode
            || request
                .share_c_version
                .is_some_and(|v| v != resp.share_c_version)
        {
            return Err("guardian response echo mismatch".to_owned());
        }
        let aad = resp.wrap_aad();
        let share_c = hpke_open_32(guest_sk, &resp.wrapped_share, SHARE_HPKE_INFO, &aad)?;
        let m2_stamp = if let (Some(expected), Some(wrapped_tok)) =
            (resp.expected_volume_stamp, &resp.stamp_token_wrapped)
        {
            let tok = hpke_open_32(guest_sk, wrapped_tok, STAMP_TOKEN_HPKE_INFO, &aad)?;
            Some((expected, tok))
        } else {
            None
        };
        return Ok(OpenedGuardianReply::Released {
            share_c,
            share_c_version: resp.share_c_version,
            m2_stamp,
        });
    }
    if env.verify_domain(&binding.guardian_pk, DENY_SIG_DOMAIN) {
        let denial = GuardianDenial::from_cbor(&env.body)?;
        if denial.vm_id != request.vm_id
            || !ct_eq(&denial.nonce, &request.nonce)
            || !ct_eq(&denial.guest_pub_hash, &want_gph)
        {
            return Err("guardian denial echo mismatch".to_owned());
        }
        return Ok(OpenedGuardianReply::Denied(denial.reason));
    }
    Err("guardian reply not signed by measured guardian_pk".to_owned())
}

/// Guest-side verifier for `/v1/guardian/stamp/confirm` responses matching
/// `hippius_guest::verify_stamp_ack`.
///
/// # Errors
///
/// Returns an error if the signature or echoed `(vm_id, target, sha256(token))` is invalid.
pub fn verify_stamp_ack(
    reply_cbor: &[u8],
    guardian_pk: &[u8; 32],
    confirm: &GuardianStampConfirm,
) -> Result<GuardianStampAck, String> {
    let env = SignedGuardianEnvelope::from_cbor(reply_cbor)?;
    if !env.verify_domain(guardian_pk, STAMP_ACK_SIG_DOMAIN) {
        return Err("stamp ack not signed by measured guardian_pk".to_owned());
    }
    let ack = GuardianStampAck::from_cbor(&env.body)?;
    if ack.vm_id != confirm.vm_id
        || ack.target != confirm.target
        || !ct_eq(&ack.token_hash, &stamp_token_hash(&confirm.token))
    {
        return Err("stamp ack echo mismatch".to_owned());
    }
    Ok(ack)
}

// ---------------------------------------------------------------------------
// 6-Gate Local Guardian Verification Engine
// ---------------------------------------------------------------------------

/// High-level outcome emitted by [`LocalGuardianEngine::handle_request`] when a release or stamp
/// confirm completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardianEvent {
    /// `share_C` was verified and sealed to the attested guest.
    Released {
        /// Target `vm_id`.
        vm_id: String,
        /// Key custody mode (`customer` or `split`).
        key_mode: KeyMode,
        /// Released `share_c_version`.
        share_c_version: u32,
        /// M2 expected volume stamp `E` (`None` in `split` mode).
        expected_volume_stamp: Option<u64>,
        /// Verified AMD EPYC product (`Milan`, `Genoa`, or `Turin`).
        product: Product,
        /// Lowercase hex chip ID.
        chip_id_hex: String,
        /// 96 lowercase hex launch measurement.
        measurement_hex: String,
    },
    /// Release was denied with a signed `release-not-pinned` because the attested kernel or initrd
    /// differs from the pin; the attested digests wait for
    /// [`SealStateFile::approve_upgrade`](crate::seal::SealStateFile::approve_upgrade).
    UpgradeAwaitingApproval {
        /// Target `vm_id`.
        vm_id: String,
    },
    /// Release was denied with a signed [`GuardianDenyReason`].
    Denied {
        /// Target `vm_id`.
        vm_id: String,
        /// Closed-vocabulary denial reason.
        reason: GuardianDenyReason,
        /// Local diagnostic explanation (never sent over the wire).
        detail: String,
    },
    /// M2 `/v1/guardian/stamp/confirm` succeeded and advanced (or re-acknowledged) `target`.
    StampConfirmed {
        /// Target `vm_id`.
        vm_id: String,
        /// Confirmed volume stamp `E`.
        volume_stamp: u64,
        /// Active `share_c_version` recorded for `vm_id`.
        share_c_version: u32,
        /// Last attested AMD EPYC product label recorded for `vm_id`, if any.
        last_product: Option<String>,
        /// Last attested chip ID recorded for `vm_id`, if any.
        last_chip_id: Option<String>,
        /// Last attested 96-hex SEV-SNP launch measurement recorded for `vm_id`, if any.
        last_measurement: Option<String>,
    },
}

/// Expected measured boot artifact digests supplied by the control-plane unlock ticket
/// (`measurement_artifacts`), enforced in Gate 4 before `launch_digest` recomputation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedBootArtifacts {
    /// Expected kernel SHA-256 (`64` lowercase hex), if supplied.
    pub kernel_sha256: Option<String>,
    /// Expected initrd SHA-256 (`64` lowercase hex), if supplied.
    pub initrd_sha256: Option<String>,
    /// Expected `dm-verity.root` SHA-256 (`64` lowercase hex), if supplied.
    pub verity_root_hash: Option<String>,
}

/// Configuration options for [`LocalGuardianEngine`].
#[derive(Clone, Debug)]
pub struct GuardianEngineConfig {
    /// Path to `seal_state.json` (`0600`).
    pub state_path: PathBuf,
    /// Optional local cache directory for OVMF firmware and AMD KDS VCEK certificates.
    pub cache_dir: Option<PathBuf>,
    /// Optional explicit OVMF firmware bytes (`--ovmf-file`), hashed and compared against
    /// `LaunchRecipe.ovmf_sha384` before `launch_digest` recomputation.
    pub ovmf_override: Option<Vec<u8>>,
    /// Allowlist of pinned OVMF firmware releases (`builtin_pinned_ovmf_releases()` in production).
    pub pinned_ovmfs: Vec<PinnedOvmfRelease>,
    /// Pinned AMD ARK/ASK trust roots (`TrustRoots::amd_builtin()` in production).
    pub roots: TrustRoots,
    /// AMD KDS base URL (`DEFAULT_KDS_BASE_URL` in production).
    pub kds_base_url: String,
    /// Network fetch timeout for KDS / content-addressed OVMF caching.
    pub fetch_timeout: Duration,
}

impl GuardianEngineConfig {
    /// Production configuration anchored to `TrustRoots::amd_builtin()` and `DEFAULT_KDS_BASE_URL`.
    pub fn production(
        state_path: PathBuf,
        cache_dir: Option<PathBuf>,
        ovmf_override: Option<Vec<u8>>,
        fetch_timeout: Duration,
    ) -> Self {
        Self {
            state_path,
            cache_dir,
            ovmf_override,
            pinned_ovmfs: builtin_pinned_ovmf_releases(),
            roots: TrustRoots::amd_builtin(),
            kds_base_url: DEFAULT_KDS_BASE_URL.to_owned(),
            fetch_timeout,
        }
    }
}

/// Stateful local guardian protocol engine handling `/v1/guardian/{nonce,release,stamp/confirm}`
/// over canonical CBOR.
pub struct LocalGuardianEngine<'a> {
    vault: &'a UnlockedSealVault,
    cfg: GuardianEngineConfig,
    expected_userdata_sha256: Option<String>,
    expected_artifacts: ExpectedBootArtifacts,
    nonces: BTreeMap<[u8; 32], (String, Instant)>,
    ovmf_cache_mem: BTreeMap<[u8; 48], Vec<u8>>,
}

impl fmt::Debug for LocalGuardianEngine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalGuardianEngine")
            .field("vault", &self.vault)
            .field("state_path", &self.cfg.state_path)
            .field("outstanding_nonces", &self.nonces.len())
            .finish_non_exhaustive()
    }
}

fn clean_opt_hex(v: Option<String>) -> Option<String> {
    let raw = v?;
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

impl<'a> LocalGuardianEngine<'a> {
    /// Creates a new local guardian engine backed by `vault` and `cfg`.
    pub const fn new(vault: &'a UnlockedSealVault, cfg: GuardianEngineConfig) -> Self {
        Self {
            vault,
            cfg,
            expected_userdata_sha256: None,
            expected_artifacts: ExpectedBootArtifacts {
                kernel_sha256: None,
                initrd_sha256: None,
                verity_root_hash: None,
            },
            nonces: BTreeMap::new(),
            ovmf_cache_mem: BTreeMap::new(),
        }
    }

    /// Sets an expected `userdata_sha256` (`64` lowercase hex) enforced fail-closed against
    /// `hippius.userdata_sha256=<hex>` on the measured cmdline.
    pub fn set_expected_userdata_sha256(&mut self, expected: Option<String>) {
        self.expected_userdata_sha256 = clean_opt_hex(expected);
    }

    /// Sets expected measured boot artifact digests (`kernel_sha256`, `initrd_sha256`,
    /// `verity_root_hash`) supplied by `measurement_artifacts` to enforce in Gate 4.
    pub fn set_expected_boot_artifacts(&mut self, artifacts: ExpectedBootArtifacts) {
        let ExpectedBootArtifacts {
            kernel_sha256,
            initrd_sha256,
            verity_root_hash,
        } = artifacts;
        self.expected_artifacts = ExpectedBootArtifacts {
            kernel_sha256: clean_opt_hex(kernel_sha256),
            initrd_sha256: clean_opt_hex(initrd_sha256),
            verity_root_hash: clean_opt_hex(verity_root_hash),
        };
    }

    /// Updates the download URL of the pinned OVMF entry whose SHA-384 is `sha384_hex` when the
    /// control plane provides an `https://` mirror URL; never admits an unpinned OVMF SHA-384
    /// digest. Without a digest, or with one no entry has, nothing changes: a URL alone does not
    /// say which entry it serves.
    pub fn apply_pinned_ovmf_url_hint(&mut self, sha384_hex: Option<&str>, url: Option<&str>) {
        let (Some(want), Some(u)) = (sha384_hex, url.filter(|s| s.starts_with("https://"))) else {
            return;
        };
        for entry in &mut self.cfg.pinned_ovmfs {
            if ct_eq(entry.sha384_hex.as_bytes(), want.as_bytes()) {
                u.clone_into(&mut entry.url);
            }
        }
    }

    /// Processes one relayed HTTP/1.1 CBOR POST (`path`, `body`), enforcing `expected_vm_id` when
    /// `Some`. Returns `(http_status, cbor_or_ascii_body, optional_event)`.
    pub fn handle_request(
        &mut self,
        expected_vm_id: Option<&str>,
        path: &str,
        body: &[u8],
    ) -> (u16, Vec<u8>, Option<GuardianEvent>) {
        if body.len() > GUARDIAN_MAX_REQUEST_BYTES {
            return (413, b"guardian-request-too-large".to_vec(), None);
        }
        match path {
            GUARDIAN_NONCE_PATH => self.handle_nonce(expected_vm_id, body),
            GUARDIAN_RELEASE_PATH => self.handle_release(expected_vm_id, body),
            GUARDIAN_STAMP_CONFIRM_PATH => self.handle_stamp_confirm(expected_vm_id, body),
            _ => (403, b"guardian-path-forbidden".to_vec(), None),
        }
    }

    fn prune_expired_nonces(&mut self, now: Instant) {
        self.nonces
            .retain(|_, (_, issued_at)| now.saturating_duration_since(*issued_at) < NONCE_TTL);
    }

    fn handle_nonce(
        &mut self,
        expected_vm_id: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>, Option<GuardianEvent>) {
        self.handle_nonce_with(expected_vm_id, body, &mut draw_nonce)
    }

    fn handle_nonce_with(
        &mut self,
        expected_vm_id: Option<&str>,
        body: &[u8],
        mint_nonce: &mut dyn FnMut() -> Result<[u8; 32], String>,
    ) -> (u16, Vec<u8>, Option<GuardianEvent>) {
        let Ok(req) = GuardianNonceRequest::from_cbor(body) else {
            return (400, b"bad-nonce-request".to_vec(), None);
        };
        if expected_vm_id.is_some_and(|want| want != req.vm_id) {
            return (403, b"vm-id-mismatch".to_vec(), None);
        }
        let now = Instant::now();
        self.prune_expired_nonces(now);
        if self.nonces.len() >= MAX_OUTSTANDING_NONCES {
            return (429, b"too-many-nonces".to_vec(), None);
        }
        let Ok(nonce) = mint_nonce() else {
            return (503, b"csprng-unavailable".to_vec(), None);
        };
        self.nonces.insert(nonce, (req.vm_id, now));
        let resp = GuardianNonceResponse {
            v: GUARDIAN_WIRE_V,
            nonce,
        };
        (200, resp.to_cbor(), None)
    }

    fn consume_nonce(&mut self, nonce: &[u8; 32], vm_id: &str, now: Instant) -> bool {
        self.prune_expired_nonces(now);
        let Some((bound_vm, issued_at)) = self.nonces.remove(nonce) else {
            return false;
        };
        bound_vm == vm_id && now.saturating_duration_since(issued_at) < NONCE_TTL
    }

    fn sign_denial_reply(
        &self,
        req: &GuardianReleaseRequest,
        reason: GuardianDenyReason,
        detail: String,
    ) -> (u16, Vec<u8>, Option<GuardianEvent>) {
        let denial = GuardianDenial {
            v: GUARDIAN_WIRE_V,
            vm_id: req.vm_id.clone(),
            nonce: req.nonce,
            guest_pub_hash: guest_pub_hash(&req.guest_pub),
            reason,
        };
        let body = denial.to_cbor();
        let sig = self.vault.sign_with_domain(DENY_SIG_DOMAIN, &body);
        let env = SignedGuardianEnvelope { body, sig };
        (
            403,
            env.to_cbor(),
            Some(GuardianEvent::Denied {
                vm_id: req.vm_id.clone(),
                reason,
                detail,
            }),
        )
    }

    fn handle_release(
        &mut self,
        expected_vm_id: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>, Option<GuardianEvent>) {
        self.handle_release_at(expected_vm_id, body, unix_now_secs().ok())
    }

    /// [`Self::handle_release`] at the wall-clock time `now_unix`, which certificate validity and
    /// the recorded release time are judged by. `None`, a clock that cannot be read, refuses the
    /// release unsigned (`503`), as an unreadable seal state does: it is this machine's fault, not
    /// the guest's.
    fn handle_release_at(
        &mut self,
        expected_vm_id: Option<&str>,
        body: &[u8],
        now_unix: Option<u64>,
    ) -> (u16, Vec<u8>, Option<GuardianEvent>) {
        let Some(now_unix) = now_unix else {
            return (503, b"guardian-clock-unavailable".to_vec(), None);
        };
        let Ok(req) = GuardianReleaseRequest::from_cbor(body) else {
            return (400, b"bad-release-request".to_vec(), None);
        };
        if expected_vm_id.is_some_and(|want| want != req.vm_id) {
            return (403, b"vm-id-mismatch".to_vec(), None);
        }

        // Gate 0: Single-use 120s guardian nonce bound to vm_id.
        if !self.consume_nonce(&req.nonce, &req.vm_id, Instant::now()) {
            return self.sign_denial_reply(
                &req,
                GuardianDenyReason::BadNonce,
                "nonce is unknown, expired, already consumed, or bound to another VM".to_owned(),
            );
        }

        // Gates 1..=5: Stateless cryptographic & attestation verification.
        let (product, chip_id_hex, measurement_hex, parsed_cmd) =
            match self.verify_stateless_gates(&req, now_unix) {
                Ok(verified) => verified,
                Err((reason, detail)) => return self.sign_denial_reply(&req, reason, detail),
            };

        // Gate 6: Anti-rollback state transaction + share_C derivation + HPKE seal + Ed25519 sign.
        let vault = self.vault;
        let state_path = self.cfg.state_path.clone();
        let kernel_hex = hex(&req.launch_recipe.kernel_sha256);
        let initrd_hex = hex(&req.launch_recipe.initrd_sha256);
        let verity_hex = hex(&parsed_cmd.verity_root);
        let tx_res = SealStateFile::transact(&state_path, |state| {
            match state.grant_release(ReleaseGrantInput {
                vm_id: &req.vm_id,
                key_mode: req.key_mode,
                requested_share_version: req.share_c_version,
                product_label: product.label(),
                chip_id_hex: &chip_id_hex,
                measurement_hex: &measurement_hex,
                boot_digests: ObservedBootDigests {
                    kernel_sha256: &kernel_hex,
                    initrd_sha256: &initrd_hex,
                    verity_root_hash: &verity_hex,
                    userdata_sha256: parsed_cmd.userdata_sha256.as_deref(),
                },
                now_unix,
            }) {
                Ok(grant) => Ok(seal_release_envelope(vault, &req, &grant)?
                    .map_err(|(reason, detail)| Gate6Refusal::Sealing(reason, detail))),
                // Returned as `Ok` so the transaction writes a recorded upgrade proposal.
                Err(refusal) => Ok(Err(Gate6Refusal::State(refusal))),
            }
        });

        match tx_res {
            Ok(Ok((cbor_bytes, share_c_version, expected_volume_stamp))) => (
                200,
                cbor_bytes,
                Some(GuardianEvent::Released {
                    vm_id: req.vm_id,
                    key_mode: req.key_mode,
                    share_c_version,
                    expected_volume_stamp,
                    product,
                    chip_id_hex,
                    measurement_hex,
                }),
            ),
            Ok(Err(Gate6Refusal::Sealing(reason, detail))) => {
                self.sign_denial_reply(&req, reason, detail)
            }
            Ok(Err(Gate6Refusal::State(ReleaseRefusal::Denied(reason)))) => self.sign_denial_reply(
                &req,
                reason,
                format!("anti-rollback gate refused `{}`", reason.as_wire()),
            ),
            Ok(Err(Gate6Refusal::State(refusal @ ReleaseRefusal::UpgradeAwaitingApproval))) => {
                let (status, body, _) = self.sign_denial_reply(
                    &req,
                    refusal.reason(),
                    "the attested kernel or initrd differs from the pinned digests".to_owned(),
                );
                (
                    status,
                    body,
                    Some(GuardianEvent::UpgradeAwaitingApproval { vm_id: req.vm_id }),
                )
            }
            Err(_) => (503, b"seal-state-unavailable".to_vec(), None),
        }
    }

    fn verify_stateless_gates(
        &mut self,
        req: &GuardianReleaseRequest,
        now_unix: u64,
    ) -> Result<(Product, String, String, ParsedGoldenCmdline), (GuardianDenyReason, String)> {
        let parsed_cmd = self.verify_cmdline_gate(req)?;
        let (report, product) = self.verify_snp_and_report_data_gates(req, now_unix)?;

        // Gate 4: Artifact digest pinning (`kernel_sha256`, `initrd_sha256`, `dm-verity.root`) +
        // exact SHA-384 `launch_digest` recomputation from pinned/verified OVMF + recipe.
        self.verify_expected_boot_artifacts(
            &hex(&req.launch_recipe.kernel_sha256),
            &hex(&req.launch_recipe.initrd_sha256),
            &hex(&parsed_cmd.verity_root),
        )?;
        let ovmf_bytes = self.resolve_verified_ovmf(&req.launch_recipe.ovmf_sha384)?;
        let recomputed = match req.launch_recipe.compute_launch_digest(&ovmf_bytes) {
            Ok(d) => d,
            Err(e) => return Err((GuardianDenyReason::MeasurementMismatch, e)),
        };
        if !ct_eq(&recomputed, &report.measurement) {
            return Err((
                GuardianDenyReason::MeasurementMismatch,
                format!(
                    "recomputed launch_digest `{}` != report measurement `{}`",
                    hex(&recomputed),
                    hex(&report.measurement)
                ),
            ));
        }

        let chip_id_hex = hex(&report.chip_id[..product.hwid_len()]);
        let measurement_hex = hex(&report.measurement);
        Ok((product, chip_id_hex, measurement_hex, parsed_cmd))
    }

    fn verify_expected_boot_artifacts(
        &self,
        kernel_hex: &str,
        initrd_hex: &str,
        verity_hex: &str,
    ) -> Result<(), (GuardianDenyReason, String)> {
        if let Some(want_k) = self.expected_artifacts.kernel_sha256.as_deref()
            && !ct_eq(kernel_hex.as_bytes(), want_k.as_bytes())
        {
            return Err((
                GuardianDenyReason::ReleaseNotPinned,
                format!("recipe `kernel_sha256` `{kernel_hex}` does not match expected `{want_k}`"),
            ));
        }
        if let Some(want_i) = self.expected_artifacts.initrd_sha256.as_deref()
            && !ct_eq(initrd_hex.as_bytes(), want_i.as_bytes())
        {
            return Err((
                GuardianDenyReason::ReleaseNotPinned,
                format!("recipe `initrd_sha256` `{initrd_hex}` does not match expected `{want_i}`"),
            ));
        }
        if let Some(want_v) = self.expected_artifacts.verity_root_hash.as_deref()
            && !ct_eq(verity_hex.as_bytes(), want_v.as_bytes())
        {
            return Err((
                GuardianDenyReason::ReleaseNotPinned,
                format!(
                    "measured `dm-verity.root` `{verity_hex}` does not match expected `{want_v}`"
                ),
            ));
        }
        Ok(())
    }

    fn verify_cmdline_gate(
        &self,
        req: &GuardianReleaseRequest,
    ) -> Result<ParsedGoldenCmdline, (GuardianDenyReason, String)> {
        let parsed_cmd = parse_closed_cmdline_v2(&req.launch_recipe.cmdline).map_err(|e| {
            let reason = if e.is_policy_violation() {
                GuardianDenyReason::Policy
            } else {
                GuardianDenyReason::MeasurementMismatch
            };
            (reason, format!("measured cmdline rejected: {e}"))
        })?;
        if !ct_eq(
            &parsed_cmd.binding.guardian_pk,
            &self.vault.guardian_pubkey_bytes(),
        ) {
            return Err((
                GuardianDenyReason::MeasurementMismatch,
                "measured `hippius.guardian_pk` does not match this seal vault".to_owned(),
            ));
        }
        if !ct_eq(parsed_cmd.vm_id.as_bytes(), req.vm_id.as_bytes()) {
            return Err((
                GuardianDenyReason::MeasurementMismatch,
                "measured `hippius.vm_id` differs from request `vm_id`".to_owned(),
            ));
        }
        if let Some(want_ud) = self.expected_userdata_sha256.as_deref() {
            let Some(measured_ud) = parsed_cmd.userdata_sha256.as_deref() else {
                return Err((
                    GuardianDenyReason::Policy,
                    "measured cmdline omits required `hippius.userdata_sha256`".to_owned(),
                ));
            };
            if !ct_eq(measured_ud.as_bytes(), want_ud.as_bytes()) {
                return Err((
                    GuardianDenyReason::MeasurementMismatch,
                    "measured `hippius.userdata_sha256` differs from expected `userdata_sha256`"
                        .to_owned(),
                ));
            }
        }
        if req.launch_recipe.guest_features != ALLOWED_GUEST_FEATURES {
            return Err((
                GuardianDenyReason::Policy,
                format!(
                    "disallowed `guest_features` `{:#x}` (expected `{ALLOWED_GUEST_FEATURES:#x}`)",
                    req.launch_recipe.guest_features
                ),
            ));
        }
        Ok(parsed_cmd)
    }

    fn verify_snp_and_report_data_gates(
        &self,
        req: &GuardianReleaseRequest,
        now_unix: u64,
    ) -> Result<(crate::app_verify::amd::ParsedReport, Product), (GuardianDenyReason, String)> {
        let report = parse_report(&req.snp_report)
            .map_err(|e| (GuardianDenyReason::BadReport, format!("SNP report: {e}")))?;
        let chain_pair = split_supplied_vcek_chain(&req.vcek_chain)
            .map_err(|e| (GuardianDenyReason::BadChain, e))?;
        let time = ChainTime::Live { now_unix };
        let fetched_vceks = if chain_pair.vcek.is_none() {
            self.fetch_kds_vceks(&report, chain_pair.ask.as_deref(), time)
        } else {
            Vec::new()
        };
        let certs = CertInputs {
            vcek_der: chain_pair.vcek,
            ask_der: chain_pair.ask,
            ark_der: None,
            fetched_vceks,
        };
        let chain = verify_chain(&report, &certs, &self.cfg.roots, time).map_err(|e| {
            let reason =
                if e.contains("does not sign this report") || e.contains("report signature") {
                    GuardianDenyReason::BadReport
                } else {
                    GuardianDenyReason::BadChain
                };
            (
                reason,
                format!("AMD ARK->ASK->VCEK verification failed: {e}"),
            )
        })?;
        if report.vmpl != 0 {
            return Err((
                GuardianDenyReason::Policy,
                format!("SEV-SNP report VMPL is `{}`, expected `0`", report.vmpl),
            ));
        }
        if (report.policy & POLICY_RESERVED_MUST_BE_ONE) == 0
            || (report.policy & POLICY_DEBUG_BIT) != 0
            || (report.policy & POLICY_MIGRATE_MA_BIT) != 0
        {
            return Err((
                GuardianDenyReason::Policy,
                format!("SEV-SNP guest policy `{:#x}` rejected", report.policy),
            ));
        }
        let tcbs = ReportTcbs {
            reported: report.reported_tcb,
            launch: report.launch_tcb,
            current: report.current_tcb,
            committed: report.committed_tcb,
            signing_key: chain.signing_key_tcb,
        };
        check_tcb(&tcbs, builtin_floor(chain.product))
            .map_err(|e| (GuardianDenyReason::Tcb, format!("TCB check failed: {e}")))?;
        let expected_rd =
            guardian_report_data(&req.nonce, &req.vm_id, &req.guest_pub, req.share_c_version)
                .expect("GuardianReleaseRequest::validate checked vm_id and share_c_version");
        if !ct_eq(&report.report_data, &expected_rd) {
            return Err((
                GuardianDenyReason::BadReport,
                "SEV-SNP `REPORT_DATA` does not bind this nonce, vm_id, share_c_version, and guest_pub"
                    .to_owned(),
            ));
        }
        Ok((report, chain.product))
    }

    fn fetch_kds_vceks(
        &self,
        report: &crate::app_verify::amd::ParsedReport,
        ask_der: Option<&[u8]>,
        time: ChainTime,
    ) -> Vec<Vec<u8>> {
        let ask_owned = ask_der.map(<[u8]>::to_vec);
        let chain_pair = (&ask_owned, &None);
        for cand in kds_vcek_candidates(&self.cfg.kds_base_url, report) {
            let cache_name = format!("{}.der", hex(&Sha256::digest(cand.url.as_bytes())));
            if let Some(cache) = self.cfg.cache_dir.as_deref()
                && let Some(cached) = read_cached_blob(cache, "vcek", &cache_name, None)
                && vcek_validates(
                    report,
                    cand.product,
                    &cached,
                    chain_pair,
                    (&self.cfg.roots, time),
                )
            {
                return vec![cached];
            }
            // One outside its validity period is kept, so the refusal names the dates.
            let at = (&self.cfg.roots, ChainTime::Recorded);
            if let Ok(der) = fetch_public_url(&cand.url, MAX_VCEK_BYTES, self.cfg.fetch_timeout)
                && vcek_validates(report, cand.product, &der, chain_pair, at)
            {
                if let Some(cache) = self.cfg.cache_dir.as_deref() {
                    write_cached_blob(cache, "vcek", &cache_name, &der);
                }
                return vec![der];
            }
        }
        Vec::new()
    }

    fn resolve_verified_ovmf(
        &mut self,
        want_sha384: &[u8; 48],
    ) -> Result<Vec<u8>, (GuardianDenyReason, String)> {
        if let Some(cached) = self.ovmf_cache_mem.get(want_sha384) {
            return Ok(cached.clone());
        }
        if let Some(override_bytes) = &self.cfg.ovmf_override {
            let got: [u8; 48] = Sha384::digest(override_bytes).into();
            if !ct_eq(&got, want_sha384) {
                return Err((
                    GuardianDenyReason::ReleaseNotPinned,
                    format!(
                        "`--ovmf-file` SHA-384 `{}` does not match recipe `ovmf_sha384` `{}`",
                        hex(&got),
                        hex(want_sha384)
                    ),
                ));
            }
            self.ovmf_cache_mem
                .insert(*want_sha384, override_bytes.clone());
            return Ok(override_bytes.clone());
        }

        let want_hex = hex(want_sha384);
        let Some(pinned) = self
            .cfg
            .pinned_ovmfs
            .iter()
            .find(|p| ct_eq(p.sha384_hex.as_bytes(), want_hex.as_bytes()))
            .cloned()
        else {
            return Err((
                GuardianDenyReason::ReleaseNotPinned,
                format!("recipe `ovmf_sha384` `{want_hex}` is not in the pinned OVMF allowlist"),
            ));
        };

        let fname = format!("{}.fd", pinned.sha256_hex);
        if let Some(cache) = self.cfg.cache_dir.as_deref()
            && let Some(cached) = read_cached_blob(cache, "ovmf", &fname, Some(&pinned.sha256_hex))
            && ct_eq(&<[u8; 48]>::from(Sha384::digest(&cached)), want_sha384)
        {
            self.ovmf_cache_mem.insert(*want_sha384, cached.clone());
            return Ok(cached);
        }

        let fetched = fetch_public_url(&pinned.url, MAX_OVMF_BYTES, self.cfg.fetch_timeout)
            .map_err(|e| {
                (
                    GuardianDenyReason::ReleaseNotPinned,
                    format!("cannot fetch pinned OVMF `{}`: {}", pinned.label, e.message),
                )
            })?;
        let got256 = hex(&Sha256::digest(&fetched));
        let got384: [u8; 48] = Sha384::digest(&fetched).into();
        if !ct_eq(got256.as_bytes(), pinned.sha256_hex.as_bytes()) || !ct_eq(&got384, want_sha384) {
            return Err((
                GuardianDenyReason::ReleaseNotPinned,
                format!(
                    "fetched OVMF `{}` failed SHA-256/SHA-384 verification",
                    pinned.label
                ),
            ));
        }
        if let Some(cache) = self.cfg.cache_dir.as_deref() {
            write_cached_blob(cache, "ovmf", &fname, &fetched);
        }
        self.ovmf_cache_mem.insert(*want_sha384, fetched.clone());
        Ok(fetched)
    }

    fn handle_stamp_confirm(
        &self,
        expected_vm_id: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>, Option<GuardianEvent>) {
        let Ok(req) = GuardianStampConfirm::from_cbor(body) else {
            return (400, b"bad-stamp-confirm".to_vec(), None);
        };
        if expected_vm_id.is_some_and(|want| want != req.vm_id) {
            return (403, b"vm-id-mismatch".to_vec(), None);
        }
        let tx = SealStateFile::transact(&self.cfg.state_path, |state| {
            Ok(state.confirm_stamp(&req.vm_id, req.target, &req.token))
        });
        match tx {
            Ok(Ok(outcome)) => {
                let ack = GuardianStampAck {
                    v: GUARDIAN_WIRE_V,
                    vm_id: req.vm_id.clone(),
                    target: outcome.target,
                    token_hash: outcome.token_hash,
                };
                let ack_body = ack.to_cbor();
                let sig = self.vault.sign_with_domain(STAMP_ACK_SIG_DOMAIN, &ack_body);
                let signed = SignedGuardianEnvelope {
                    body: ack_body,
                    sig,
                };
                (
                    200,
                    signed.to_cbor(),
                    Some(GuardianEvent::StampConfirmed {
                        vm_id: req.vm_id,
                        volume_stamp: outcome.target,
                        share_c_version: outcome.share_c_version,
                        last_product: outcome.last_product,
                        last_chip_id: outcome.last_chip_id,
                        last_measurement: outcome.last_measurement,
                    }),
                )
            }
            Ok(Err(StampConfirmError::Forbidden(why))) => (403, why.as_bytes().to_vec(), None),
            Ok(Err(StampConfirmError::Conflict(why))) => (409, why.as_bytes().to_vec(), None),
            Err(_) => (503, b"seal-state-unavailable".to_vec(), None),
        }
    }
}

/// Why gate 6 refused a release.
enum Gate6Refusal {
    /// The anti-rollback state refused it.
    State(ReleaseRefusal),
    /// The share could not be sealed to the guest.
    Sealing(GuardianDenyReason, String),
}

type SealedReleaseTx = Result<(Vec<u8>, u32, Option<u64>), (GuardianDenyReason, String)>;

fn seal_release_envelope(
    vault: &UnlockedSealVault,
    req: &GuardianReleaseRequest,
    grant: &StateGrant,
) -> crate::error::Result<SealedReleaseTx> {
    let share_c = vault.derive_share_c(&req.vm_id, grant.share_c_version)?;
    let placeholder = GuardianWrapped {
        enc: [0_u8; 32],
        ct: [0_u8; 48],
    };
    let mut resp = GuardianResponse {
        v: GUARDIAN_WIRE_V,
        vm_id: req.vm_id.clone(),
        nonce: req.nonce,
        guest_pub_hash: guest_pub_hash(&req.guest_pub),
        key_mode: req.key_mode,
        share_c_version: grant.share_c_version,
        wrapped_share: placeholder.clone(),
        expected_volume_stamp: grant.m2_stamp.as_ref().map(|(e, _)| *e),
        stamp_token_wrapped: grant.m2_stamp.as_ref().map(|_| placeholder),
    };
    let aad = resp.wrap_aad();
    match hpke_wrap_32(&req.guest_pub, SHARE_HPKE_INFO, &share_c, &aad) {
        Ok(wrapped) => resp.wrapped_share = wrapped,
        Err(denied) => return Ok(Err(denied)),
    }
    if let Some((_, stamp_token)) = &grant.m2_stamp {
        let wrapped_tok = hpke_wrap_32(&req.guest_pub, STAMP_TOKEN_HPKE_INFO, stamp_token, &aad)
            .expect("guest_pub already passed X25519 agreement for share_c");
        resp.stamp_token_wrapped = Some(wrapped_tok);
    }
    let resp_body = resp.to_cbor();
    let sig = vault.sign_with_domain(RESP_SIG_DOMAIN, &resp_body);
    let signed = SignedGuardianEnvelope {
        body: resp_body,
        sig,
    };
    Ok(Ok((
        signed.to_cbor(),
        grant.share_c_version,
        resp.expected_volume_stamp,
    )))
}

fn hpke_wrap_32(
    guest_pub: &[u8; 32],
    info: &[u8],
    secret: &[u8; 32],
    aad: &[u8; 32],
) -> Result<GuardianWrapped, (GuardianDenyReason, String)> {
    let Ok((enc, ct_vec)) = single_shot_seal(guest_pub, info, secret, aad) else {
        return Err((
            GuardianDenyReason::BadReport,
            "guest_pub rejected by HPKE X25519 encapsulation".to_owned(),
        ));
    };
    let mut ct = [0_u8; 48];
    ct.copy_from_slice(&ct_vec);
    Ok(GuardianWrapped { enc, ct })
}

struct SuppliedCertChain {
    vcek: Option<Vec<u8>>,
    ask: Option<Vec<u8>>,
}

fn split_supplied_vcek_chain(chain: &[u8]) -> Result<SuppliedCertChain, String> {
    if chain.is_empty() {
        return Ok(SuppliedCertChain {
            vcek: None,
            ask: None,
        });
    }
    let mut rest = chain;
    let mut certs = Vec::new();
    while !rest.is_empty() {
        if certs.len() >= 3 {
            return Err("vcek_chain carries more than 3 certificates".to_owned());
        }
        let start_len = rest.len();
        let (tlv, after) = match take_tlv(rest) {
            Ok(v) => v,
            Err(e) => return Err(format!("vcek_chain DER: {e}")),
        };
        if tlv.tag != 0x30 {
            return Err("vcek_chain element is not a DER SEQUENCE".to_owned());
        }
        let consumed = start_len - after.len();
        certs.push(rest[..consumed].to_vec());
        rest = after;
    }
    Ok(SuppliedCertChain {
        vcek: certs.first().cloned(),
        ask: certs.get(1).cloned(),
    })
}

fn parse_recipe_vcpu_model(vcpu_type: &str) -> Option<VcpuModel> {
    match vcpu_type.to_ascii_lowercase().as_str() {
        "epyc-milan" | "epycmilan" => Some(VcpuModel::Milan),
        "epyc-genoa" | "epycgenoa" | "epyc-genoa-v1" | "epycgenoav1" => Some(VcpuModel::Genoa),
        "epyc-turin" | "epycturin" | "epyc-turin-v1" | "epycturinv1" => Some(VcpuModel::Turin),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
