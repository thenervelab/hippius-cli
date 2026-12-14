//! AMD SEV-SNP report parsing, ARK -> ASK -> VCEK certificate chain verification (`ring`
//! `RSA_PSS_2048_8192_SHA384` + `ECDSA_P384_SHA384_FIXED`), VCEK X.509 TCB/hwID extensions,
//! per-component TCB floor checks, and AMD KDS candidate resolution.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;

use ring::signature::{ECDSA_P384_SHA384_FIXED, RSA_PSS_2048_8192_SHA384, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use super::der::{
    ParsedCert, check_p384_spki_alg, check_rsa_pss_sha384_alg, check_rsa_spki_alg, parse_x509,
    report_le_sig_to_fixed_p384, take_tlv,
};
use super::digest::VcpuModel;

/// Reviewed SEV-SNP attestation report versions (`2..=5`).
pub(crate) const SUPPORTED_REPORT_VERSIONS: &[u32] = &[2, 3, 4, 5];

/// Byte length of the signed region of an SEV-SNP attestation report (`0x000..0x2a0`).
pub(crate) const SIGNED_REPORT_LEN: usize = 0x2a0;

/// Exact firmware ABI length of an SEV-SNP attestation report (`0x4a0` = 1184 bytes).
pub(crate) const REPORT_LEN: usize = 0x4a0;

/// Maximum VCEK DER byte length fetched from AMD KDS.
pub const MAX_VCEK_BYTES: usize = 16 * 1024;

/// Built-in TCB floor table version.
pub(crate) const BUILTIN_FLOOR_V: u32 = 1;

/// Whether the built-in TCB floor table has been reconciled with AMD security bulletins.
pub(crate) const BUILTIN_FLOOR_RECONCILED: bool = false;

const SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;
const AMD_OID_PREFIX: [u8; 8] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01];

const MILAN_ARK: &[u8] = include_bytes!("certs/milan_ark.der");
const MILAN_ASK: &[u8] = include_bytes!("certs/milan_ask.der");
const GENOA_ARK: &[u8] = include_bytes!("certs/genoa_ark.der");
const GENOA_ASK: &[u8] = include_bytes!("certs/genoa_ask.der");
const TURIN_ARK: &[u8] = include_bytes!("certs/turin_ark.der");
const TURIN_ASK: &[u8] = include_bytes!("certs/turin_ask.der");

/// Constant-time equality over byte slices of equal length.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// AMD EPYC SEV-SNP processor family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Product {
    /// EPYC 7003 (Milan).
    Milan,
    /// EPYC 9004 (Genoa / Bergamo / Siena).
    Genoa,
    /// EPYC 9005 (Turin).
    Turin,
}

impl Product {
    /// AMD KDS product path segment and verdict display name.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
        }
    }

    pub(crate) const fn vcpu_model(self) -> VcpuModel {
        match self {
            Self::Milan => VcpuModel::Milan,
            Self::Genoa => VcpuModel::Genoa,
            Self::Turin => VcpuModel::Turin,
        }
    }

    pub(crate) const fn hwid_len(self) -> usize {
        match self {
            Self::Turin => 8,
            Self::Milan | Self::Genoa => 64,
        }
    }
}

/// Which AMD endorsement key signed the SEV-SNP report (only per-chip `Vcek` is accepted).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Signer {
    /// Versioned Chip Endorsement Key (per-chip, per-TCB).
    Vcek,
}

/// One pinned AMD root (`ARK` + default `ASK` DER) for an EPYC product family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmdRoot {
    /// EPYC product family.
    pub product: Product,
    /// DER-encoded AMD Root Key certificate.
    pub ark_der: Vec<u8>,
    /// DER-encoded AMD SEV Signing Key certificate.
    pub ask_der: Vec<u8>,
}

/// Pinned AMD root certificates accepted by the verifier.
#[derive(Clone, Debug)]
pub struct TrustRoots {
    roots: Vec<AmdRoot>,
}

impl TrustRoots {
    /// Returns the embedded Milan, Genoa, and Turin AMD ARK/ASK trust roots.
    pub fn amd_builtin() -> Self {
        Self {
            roots: vec![
                AmdRoot {
                    product: Product::Milan,
                    ark_der: MILAN_ARK.to_vec(),
                    ask_der: MILAN_ASK.to_vec(),
                },
                AmdRoot {
                    product: Product::Genoa,
                    ark_der: GENOA_ARK.to_vec(),
                    ask_der: GENOA_ASK.to_vec(),
                },
                AmdRoot {
                    product: Product::Turin,
                    ark_der: TURIN_ARK.to_vec(),
                    ask_der: TURIN_ASK.to_vec(),
                },
            ],
        }
    }

    /// Builds a [`TrustRoots`] set from explicit root entries.
    pub fn from_roots(roots: Vec<AmdRoot>) -> Self {
        Self { roots }
    }

    #[cfg(test)]
    pub(crate) fn custom(roots: Vec<AmdRoot>) -> Self {
        Self::from_roots(roots)
    }

    /// Embedded or configured root entries.
    pub fn roots(&self) -> &[AmdRoot] {
        &self.roots
    }
}

/// Per-component SEV-SNP TCB Security Version Numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcbJson {
    /// Turin FMC SVN (`None` on Milan and Genoa).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmc: Option<u8>,
    /// PSP bootloader SVN.
    pub bootloader: u8,
    /// PSP OS (TEE) SVN.
    pub tee: u8,
    /// SEV-SNP firmware SVN.
    pub snp: u8,
    /// CPU microcode patch SVN.
    pub microcode: u8,
}

impl TcbJson {
    fn from_legacy_bytes(b: &[u8]) -> Self {
        Self {
            fmc: None,
            bootloader: b[0],
            tee: b[1],
            snp: b[6],
            microcode: b[7],
        }
    }

    fn from_turin_bytes(b: &[u8]) -> Self {
        Self {
            fmc: Some(b[0]),
            bootloader: b[1],
            tee: b[2],
            snp: b[3],
            microcode: b[7],
        }
    }
}

pub(crate) const fn builtin_floor(product: Product) -> TcbJson {
    match product {
        Product::Milan => TcbJson {
            fmc: None,
            bootloader: 4,
            tee: 0,
            snp: 24,
            microcode: 219,
        },
        Product::Genoa => TcbJson {
            fmc: None,
            bootloader: 10,
            tee: 0,
            snp: 23,
            microcode: 84,
        },
        Product::Turin => TcbJson {
            fmc: Some(1),
            bootloader: 0,
            tee: 0,
            snp: 3,
            microcode: 71,
        },
    }
}

pub(crate) fn same_tcb(a: TcbJson, b: TcbJson) -> bool {
    a == b
}

pub(crate) fn component_max(a: TcbJson, b: TcbJson) -> TcbJson {
    TcbJson {
        fmc: match (a.fmc, b.fmc) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, None) => x,
            (None, y) => y,
        },
        bootloader: a.bootloader.max(b.bootloader),
        tee: a.tee.max(b.tee),
        snp: a.snp.max(b.snp),
        microcode: a.microcode.max(b.microcode),
    }
}

pub(crate) fn component_below(have: TcbJson, want: TcbJson) -> Option<(&'static str, u8, u8)> {
    if let Some(w) = want.fmc {
        let h = have.fmc.unwrap_or(0);
        if have.fmc.is_none() || h < w {
            return Some(("fmc", h, w));
        }
    }
    [
        ("bootloader", have.bootloader, want.bootloader),
        ("tee", have.tee, want.tee),
        ("snp", have.snp, want.snp),
        ("microcode", have.microcode, want.microcode),
    ]
    .into_iter()
    .find(|&(_, h, w)| h < w)
}

fn fmt_tcb(t: TcbJson) -> String {
    let fmc = t.fmc.map_or_else(String::new, |f| format!("fmc={f} "));
    format!(
        "{fmc}bl={} tee={} snp={} ucode={}",
        t.bootloader, t.tee, t.snp, t.microcode
    )
}

/// TCB values carried by a report and its verified VCEK.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReportTcbs {
    pub(crate) reported: TcbJson,
    pub(crate) launch: TcbJson,
    pub(crate) current: TcbJson,
    pub(crate) committed: TcbJson,
    pub(crate) signing_key: TcbJson,
}

/// Checks TCB bounds against the VCEK's certified TCB and the per-component floor.
pub(crate) fn check_tcb(t: &ReportTcbs, floor: TcbJson) -> Result<(), String> {
    if !same_tcb(t.signing_key, t.reported) && !same_tcb(t.signing_key, t.current) {
        return Err(format!(
            "the signing key is certified for TCB {} which is neither reported_tcb ({}) nor current_tcb ({})",
            fmt_tcb(t.signing_key),
            fmt_tcb(t.reported),
            fmt_tcb(t.current)
        ));
    }
    for (name, bounded) in [("reported_tcb", t.reported), ("committed_tcb", t.committed)] {
        if let Some((comp, want, have)) = component_below(t.signing_key, bounded) {
            return Err(format!(
                "{name} {} exceeds signing key TCB {} ({comp} {have} > {want})",
                fmt_tcb(bounded),
                fmt_tcb(t.signing_key),
            ));
        }
    }
    if let Some((comp, have, want)) = component_below(t.current, t.launch) {
        return Err(format!(
            "current_tcb {} is below launch_tcb {} ({comp} {have} < {want}): rolled back since launch",
            fmt_tcb(t.current),
            fmt_tcb(t.launch),
        ));
    }
    for (name, tcb) in [
        ("current_tcb", t.current),
        ("launch_tcb", t.launch),
        ("committed_tcb", t.committed),
        ("signing key TCB", t.signing_key),
    ] {
        if let Some((comp, have, want)) = component_below(tcb, floor) {
            return Err(format!(
                "{name} {} is below the floor {} ({comp} {have} < {want})",
                fmt_tcb(tcb),
                fmt_tcb(floor),
            ));
        }
    }
    Ok(())
}

/// Parsed fields of a raw 1184-byte SEV-SNP `AttestationReport`.
#[derive(Clone, Debug)]
pub struct ParsedReport {
    pub(crate) raw: Vec<u8>,
    pub(crate) version: u32,
    pub(crate) policy: u64,
    pub(crate) vmpl: u32,
    pub(crate) sig_algo: u32,
    pub(crate) mask_chip_key: bool,
    pub(crate) signing_key: u32,
    pub(crate) current_tcb: TcbJson,
    pub(crate) reported_tcb: TcbJson,
    pub(crate) committed_tcb: TcbJson,
    pub(crate) launch_tcb: TcbJson,
    pub(crate) report_data: [u8; 64],
    pub(crate) measurement: [u8; 48],
    pub(crate) chip_id: [u8; 64],
    pub(crate) cpuid_fam_id: Option<u8>,
    pub(crate) cpuid_mod_id: Option<u8>,
}

fn identify_cpu(family: u8, model: u8) -> Result<Product, String> {
    match (family, model) {
        (0x19, 0x00..=0x0f) => Ok(Product::Milan),
        (0x19, 0x10..=0x1f | 0xa0..=0xaf) => Ok(Product::Genoa),
        (0x1a, 0x00..=0x11) => Ok(Product::Turin),
        _ => Err(format!(
            "report CPUID family {family:#x} model {model:#x} is no SEV-SNP product"
        )),
    }
}

/// Parses a raw SEV-SNP attestation report (`0x4a0` bytes, versions `2..=5`, non-zero `CHIP_ID`).
///
/// # Errors
///
/// Returns a description if `raw` has the wrong byte length, an unsupported report version, an
/// unmasked zero `CHIP_ID`, or an unreviewed CPUID family/model.
pub fn parse_report(raw: &[u8]) -> Result<ParsedReport, String> {
    if raw.len() != REPORT_LEN {
        return Err(format!(
            "report is {} bytes (expected {REPORT_LEN:#x})",
            raw.len()
        ));
    }
    let version = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if !SUPPORTED_REPORT_VERSIONS.contains(&version) {
        return Err(format!(
            "report version {version} is not reviewed (only {SUPPORTED_REPORT_VERSIONS:?})"
        ));
    }
    let mut chip_id = [0_u8; 64];
    chip_id.copy_from_slice(&raw[0x1a0..0x1e0]);
    if chip_id.iter().all(|&b| b == 0) {
        return Err("CHIP_ID is all zero (masked): no chip binding".to_owned());
    }
    let (cpuid_fam_id, cpuid_mod_id, is_turin) = if version == 2 {
        (None, None, chip_id[8..].iter().all(|&b| b == 0))
    } else {
        let (fam, model) = (raw[0x188], raw[0x189]);
        let prod = identify_cpu(fam, model)?;
        (Some(fam), Some(model), prod == Product::Turin)
    };
    let read_tcb = |at: usize| {
        if is_turin {
            TcbJson::from_turin_bytes(&raw[at..at + 8])
        } else {
            TcbJson::from_legacy_bytes(&raw[at..at + 8])
        }
    };
    let policy = u64::from_le_bytes(raw[0x08..0x10].try_into().expect("8-byte slice"));
    let vmpl = u32::from_le_bytes(raw[0x30..0x34].try_into().expect("4-byte slice"));
    let sig_algo = u32::from_le_bytes(raw[0x34..0x38].try_into().expect("4-byte slice"));
    let key_info = u32::from_le_bytes(raw[0x48..0x4c].try_into().expect("4-byte slice"));
    let mut report_data = [0_u8; 64];
    report_data.copy_from_slice(&raw[0x50..0x90]);
    let mut measurement = [0_u8; 48];
    measurement.copy_from_slice(&raw[0x90..0xc0]);
    Ok(ParsedReport {
        raw: raw.to_vec(),
        version,
        policy,
        vmpl,
        sig_algo,
        mask_chip_key: (key_info & 0b10) != 0,
        signing_key: (key_info >> 2) & 0b111,
        current_tcb: read_tcb(0x38),
        reported_tcb: read_tcb(0x180),
        committed_tcb: read_tcb(0x1e0),
        launch_tcb: read_tcb(0x1f0),
        report_data,
        measurement,
        chip_id,
        cpuid_fam_id,
        cpuid_mod_id,
    })
}

/// Optional certificates carried by evidence or fetched from KDS.
#[derive(Clone, Debug, Default)]
pub(crate) struct CertInputs {
    pub(crate) vcek_der: Option<Vec<u8>>,
    pub(crate) ask_der: Option<Vec<u8>>,
    pub(crate) ark_der: Option<Vec<u8>>,
    pub(crate) fetched_vceks: Vec<Vec<u8>>,
}

/// Verified AMD chain facts for an SEV-SNP report.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChainVerified {
    pub(crate) product: Product,
    pub(crate) signer: Signer,
    pub(crate) signing_key_tcb: TcbJson,
}

fn verify_rsa_cert_link(
    issuer: &ParsedCert<'_>,
    subject: &ParsedCert<'_>,
    label: &str,
) -> Result<(), String> {
    if issuer.subject_raw != subject.issuer_raw {
        return Err(format!("{label}: issuer/subject DN mismatch"));
    }
    check_rsa_spki_alg(issuer.key_alg_body).map_err(|e| format!("{label}: {e}"))?;
    check_rsa_pss_sha384_alg(subject.sig_alg_body).map_err(|e| format!("{label}: {e}"))?;
    UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA384, issuer.public_key_bits)
        .verify(subject.tbs_raw, subject.signature)
        .map_err(|_| format!("{label}: RSA-PSS-SHA384 signature verification failed"))
}

fn verify_vcek_report_sig(vcek: &ParsedCert<'_>, raw: &[u8]) -> Result<(), String> {
    check_p384_spki_alg(vcek.key_alg_body).map_err(|e| format!("VCEK key: {e}"))?;
    let fixed_sig = report_le_sig_to_fixed_p384(&raw[SIGNED_REPORT_LEN..SIGNED_REPORT_LEN + 144])
        .map_err(|e| format!("report signature: {e}"))?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, vcek.public_key_bits)
        .verify(&raw[..SIGNED_REPORT_LEN], &fixed_sig)
        .map_err(|_| "the VCEK does not sign this report".to_owned())
}

fn spl_u8(val: &[u8]) -> Result<u8, String> {
    let (tlv, rest) = take_tlv(val).map_err(|e| format!("VCEK SPL: {e}"))?;
    if tlv.tag != 0x02 || !rest.is_empty() {
        return Err("VCEK SPL extension is not a single DER INTEGER".to_owned());
    }
    match tlv.value {
        [v] if *v < 0x80 => Ok(*v),
        [0x00, v] if *v >= 0x80 => Ok(*v),
        _ => Err("VCEK SPL INTEGER out of u8 range".to_owned()),
    }
}

fn parse_vcek_exts(vcek: &ParsedCert<'_>) -> Result<(TcbJson, Vec<u8>), String> {
    let mut spl: [Option<u8>; 10] = [None; 10];
    let mut hwid: Option<Vec<u8>> = None;
    for ext in &vcek.extensions {
        let Some(arc) = ext.oid.strip_prefix(&AMD_OID_PREFIX[..]) else {
            continue;
        };
        match arc {
            [0x03, n] => {
                if let Some(slot) = spl.get_mut(usize::from(*n)) {
                    *slot = Some(spl_u8(ext.value)?);
                }
            }
            [0x04] => hwid = Some(ext.value.to_vec()),
            _ => {}
        }
    }
    let need = |idx: usize, name: &str| {
        spl[idx].ok_or_else(|| format!("VCEK missing {name} SPL extension (.3.{idx})"))
    };
    let tcb = TcbJson {
        fmc: spl[9],
        bootloader: need(1, "bootloader")?,
        tee: need(2, "tee")?,
        snp: need(3, "snp")?,
        microcode: need(8, "microcode")?,
    };
    let hwid =
        hwid.ok_or_else(|| "VCEK carries no hwID extension (1.3.6.1.4.1.3704.1.4)".to_owned())?;
    Ok((tcb, hwid))
}

fn hwid_bytes(v: &[u8], n: usize) -> Option<&[u8]> {
    if v.len() == n + 2 && v[0] == 0x04 && usize::from(v[1]) == n && n < 0x80 {
        return Some(&v[2..]);
    }
    (v.len() == n).then_some(v)
}

fn finish_vcek_match(
    p: &ParsedReport,
    product: Product,
    vcek: &ParsedCert<'_>,
) -> Result<ChainVerified, String> {
    let (signing_key_tcb, hwid_raw) = parse_vcek_exts(vcek)?;
    let n = product.hwid_len();
    let id = hwid_bytes(&hwid_raw, n).ok_or_else(|| format!("VCEK hwID is not {n} bytes"))?;
    if !ct_eq(id, &p.chip_id[..n]) {
        return Err("the VCEK hwID is not this report's CHIP_ID".to_owned());
    }
    if product == Product::Turin && p.chip_id[8..].iter().any(|&b| b != 0) {
        return Err("Turin CHIP_ID[8..64] is not all zero".to_owned());
    }
    if p.version >= 3 {
        let named = identify_cpu(p.cpuid_fam_id.unwrap_or(0), p.cpuid_mod_id.unwrap_or(0))?;
        if named != product {
            return Err(format!(
                "report CPUID names {} but the chain is {}",
                named.label(),
                product.label()
            ));
        }
    } else if p.chip_id[8..].iter().all(|&b| b == 0) != (product == Product::Turin) {
        return Err(format!(
            "a v2 report whose CHIP_ID shape does not fit a {} chain",
            product.label()
        ));
    }
    if signing_key_tcb.fmc.is_some() != (product == Product::Turin) {
        return Err("the signing key's fmc SPL does not fit its product".to_owned());
    }
    Ok(ChainVerified {
        product,
        signer: Signer::Vcek,
        signing_key_tcb,
    })
}

/// Verifies the ARK -> ASK -> VCEK certificate chain, report ECDSA-P384-SHA384 signature over
/// `raw[..0x2a0]`, VCEK `hwID`, CPUID product cross-check, and VCEK TCB extensions.
pub(crate) fn verify_chain(
    p: &ParsedReport,
    certs: &CertInputs,
    roots: &TrustRoots,
) -> Result<ChainVerified, String> {
    if p.mask_chip_key {
        return Err("MASK_CHIP_KEY is set: the report is unsigned".to_owned());
    }
    if p.signing_key == 1 {
        return Err(
            "the report is VLEK-signed: a VLEK binds no chip; only VCEK reports are accepted"
                .to_owned(),
        );
    }
    if p.signing_key != 0 {
        return Err(format!("SIGNING_KEY {} is not VCEK (0)", p.signing_key));
    }
    if p.sig_algo != SIG_ALGO_ECDSA_P384_SHA384 {
        return Err(format!(
            "SIGNATURE_ALGO {} is not ECDSA P-384 with SHA-384 (1)",
            p.sig_algo
        ));
    }
    let mut candidates: Vec<&AmdRoot> = roots.roots().iter().collect();
    if let Some(ark) = &certs.ark_der {
        candidates.retain(|root| ct_eq(&root.ark_der, ark));
        if candidates.is_empty() {
            return Err("the evidence's ARK is not a pinned AMD root".to_owned());
        }
    }
    let mut vceks: Vec<&[u8]> = Vec::new();
    if let Some(v) = &certs.vcek_der {
        vceks.push(v);
    }
    vceks.extend(certs.fetched_vceks.iter().map(Vec::as_slice));
    if vceks.is_empty() {
        return Err("no VCEK: none in the evidence and none fetched".to_owned());
    }

    let mut reasons: BTreeSet<String> = BTreeSet::new();
    for root in candidates {
        let ark = parse_x509(&root.ark_der).map_err(|e| format!("pinned ARK: {e}"))?;
        if let Err(e) = verify_rsa_cert_link(&ark, &ark, "ARK self-signature") {
            reasons.insert(e);
            continue;
        }
        let mut asks: Vec<&[u8]> = Vec::new();
        if let Some(a) = &certs.ask_der {
            asks.push(a);
        }
        asks.push(&root.ask_der);
        for ask_der in asks {
            let Ok(ask) = parse_x509(ask_der) else {
                reasons.insert("ASK is not a valid DER certificate".to_owned());
                continue;
            };
            if ask.has_unknown_critical_ext || ask.not_before_unix > ask.not_after_unix {
                reasons.insert("ASK fails X.509 critical-extension or validity bounds".to_owned());
                continue;
            }
            if let Err(e) = verify_rsa_cert_link(&ark, &ask, "ARK->ASK") {
                reasons.insert(e);
                continue;
            }
            for vcek_der in &vceks {
                let Ok(vcek) = parse_x509(vcek_der) else {
                    reasons.insert("VCEK is not a valid DER certificate".to_owned());
                    continue;
                };
                if vcek.is_ca
                    || vcek.has_unknown_critical_ext
                    || vcek.not_before_unix > vcek.not_after_unix
                {
                    reasons.insert(
                        "VCEK fails X.509 leaf, critical-extension, or validity bounds".to_owned(),
                    );
                    continue;
                }
                if let Err(e) = verify_rsa_cert_link(&ask, &vcek, "ASK->VCEK")
                    .and_then(|()| verify_vcek_report_sig(&vcek, &p.raw))
                {
                    reasons.insert(e);
                    continue;
                }
                match finish_vcek_match(p, root.product, &vcek) {
                    Ok(ok) => return Ok(ok),
                    Err(e) => {
                        reasons.insert(e);
                    }
                }
            }
        }
    }
    let shown: Vec<&str> = reasons.iter().take(4).map(String::as_str).collect();
    Err(if shown.is_empty() {
        "no chain verified".to_owned()
    } else {
        shown.join("; ")
    })
}

/// One AMD KDS VCEK candidate URL and its product.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VcekCandidate {
    /// AMD EPYC product family for this candidate URL.
    pub product: Product,
    /// Full KDS VCEK request URL.
    pub url: String,
}

fn upper_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02X}").expect("writing to String cannot fail");
    }
    out
}

/// Computes the ordered AMD KDS VCEK candidate URLs for `p` under `base_url`.
pub fn kds_vcek_candidates(base_url: &str, p: &ParsedReport) -> Vec<VcekCandidate> {
    let products: Vec<Product> = if p.version >= 3 {
        identify_cpu(p.cpuid_fam_id.unwrap_or(0), p.cpuid_mod_id.unwrap_or(0))
            .map_or_else(|_| Vec::new(), |prod| vec![prod])
    } else if p.chip_id[8..].iter().all(|&b| b == 0) {
        vec![Product::Turin]
    } else {
        vec![Product::Milan, Product::Genoa]
    };
    let base = base_url.trim_end_matches('/');
    let mut out: Vec<VcekCandidate> = Vec::new();
    for product in products {
        let chip = upper_hex(&p.chip_id[..product.hwid_len()]);
        for t in [&p.reported_tcb, &p.current_tcb] {
            let fmc_query = match (product, t.fmc) {
                (Product::Turin, Some(f)) => format!("&fmcSPL={f:02}"),
                (Product::Turin, None) => continue,
                _ => String::new(),
            };
            let url = format!(
                "{base}/vcek/v1/{}/{chip}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}{fmc_query}",
                product.label(),
                t.bootloader,
                t.tee,
                t.snp,
                t.microcode
            );
            if !out.iter().any(|c| c.url == url) {
                out.push(VcekCandidate { product, url });
            }
        }
    }
    out
}

/// Checks whether a candidate `vcek_der` validates `p` under `product`'s root.
pub fn vcek_validates(
    p: &ParsedReport,
    product: Product,
    vcek_der: &[u8],
    certs: (&Option<Vec<u8>>, &Option<Vec<u8>>),
    roots: &TrustRoots,
) -> bool {
    let only = TrustRoots {
        roots: roots
            .roots()
            .iter()
            .filter(|r| r.product == product)
            .cloned()
            .collect(),
    };
    let inputs = CertInputs {
        vcek_der: None,
        ask_der: certs.0.clone(),
        ark_der: certs.1.clone(),
        fetched_vceks: vec![vcek_der.to_vec()],
    };
    verify_chain(p, &inputs, &only).is_ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PSS_SHA384, RsaKeyPair,
    };

    use super::super::der::encode_tlv;
    use super::*;

    const TEST_ARK_DER: &[u8] = include_bytes!("certs/test_ark_rsa.der");
    const TEST_ASK_DER: &[u8] = include_bytes!("certs/test_ask_rsa.der");

    fn rsa_pss_alg_tlv() -> Vec<u8> {
        let sha384_alg = encode_tlv(
            0x30,
            &[
                encode_tlv(
                    0x06,
                    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
                ),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let mgf1_alg = encode_tlv(
            0x30,
            &[
                encode_tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08],
                ),
                sha384_alg.clone(),
            ]
            .concat(),
        );
        let params = encode_tlv(
            0x30,
            &[
                encode_tlv(0xa0, &sha384_alg),
                encode_tlv(0xa1, &mgf1_alg),
                encode_tlv(0xa2, &encode_tlv(0x02, &[0x30])),
                encode_tlv(0xa3, &encode_tlv(0x02, &[0x01])),
            ]
            .concat(),
        );
        encode_tlv(
            0x30,
            &[
                encode_tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a],
                ),
                params,
            ]
            .concat(),
        )
    }

    fn dn(cn: &[u8]) -> Vec<u8> {
        let attr = encode_tlv(
            0x30,
            &[encode_tlv(0x06, &[0x55, 0x04, 0x03]), encode_tlv(0x0c, cn)].concat(),
        );
        encode_tlv(0x30, &encode_tlv(0x31, &attr))
    }

    fn sign_x509_rsa(
        issuer_key: &RsaKeyPair,
        issuer_cn: &[u8],
        subject_cn: &[u8],
        spki: &[u8],
        exts: &[u8],
    ) -> Vec<u8> {
        let sig_alg = rsa_pss_alg_tlv();
        let validity = encode_tlv(
            0x30,
            &[
                encode_tlv(0x17, b"240101000000Z"),
                encode_tlv(0x17, b"491231235959Z"),
            ]
            .concat(),
        );
        let mut tbs_items = vec![
            encode_tlv(0xa0, &encode_tlv(0x02, &[0x02])),
            encode_tlv(0x02, &[0x01]),
            sig_alg.clone(),
            dn(issuer_cn),
            validity,
            dn(subject_cn),
            spki.to_vec(),
        ];
        if !exts.is_empty() {
            tbs_items.push(encode_tlv(0xa3, &encode_tlv(0x30, exts)));
        }
        let tbs = encode_tlv(0x30, &tbs_items.concat());
        let mut sig = vec![0_u8; issuer_key.public().modulus_len()];
        issuer_key
            .sign(&RSA_PSS_SHA384, &SystemRandom::new(), &tbs, &mut sig)
            .unwrap();
        let mut bit_str = vec![0x00];
        bit_str.extend_from_slice(&sig);
        encode_tlv(0x30, &[tbs, sig_alg, encode_tlv(0x03, &bit_str)].concat())
    }

    fn rsa_spki(key: &RsaKeyPair) -> Vec<u8> {
        let alg = encode_tlv(
            0x30,
            &[
                encode_tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                ),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let mut bits = vec![0x00];
        bits.extend_from_slice(key.public().as_ref());
        encode_tlv(0x30, &[alg, encode_tlv(0x03, &bits)].concat())
    }

    fn vcek_ext(arc: &[u8], val: &[u8]) -> Vec<u8> {
        let mut oid = AMD_OID_PREFIX.to_vec();
        oid.extend_from_slice(arc);
        encode_tlv(
            0x30,
            &[encode_tlv(0x06, &oid), encode_tlv(0x04, val)].concat(),
        )
    }

    fn spl_der_int(v: u8) -> Vec<u8> {
        if v < 0x80 {
            encode_tlv(0x02, &[v])
        } else {
            encode_tlv(0x02, &[0x00, v])
        }
    }

    pub(crate) struct SyntheticAmd {
        pub(crate) product: Product,
        pub(crate) roots: TrustRoots,
        pub(crate) ark_der: Vec<u8>,
        pub(crate) ask_der: Vec<u8>,
        pub(crate) vcek_der: Vec<u8>,
        vcek_key: EcdsaKeyPair,
        pub(crate) chip_id: [u8; 64],
        pub(crate) tcb: TcbJson,
    }

    impl SyntheticAmd {
        pub(crate) fn new(product: Product) -> Self {
            let rng = SystemRandom::new();
            let ark_key = RsaKeyPair::from_der(TEST_ARK_DER).unwrap();
            let ask_key = RsaKeyPair::from_der(TEST_ASK_DER).unwrap();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
            let vcek_key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();

            let ark_der =
                sign_x509_rsa(&ark_key, b"TEST-ARK", b"TEST-ARK", &rsa_spki(&ark_key), &[]);
            let ask_der =
                sign_x509_rsa(&ark_key, b"TEST-ARK", b"TEST-ASK", &rsa_spki(&ask_key), &[]);

            let tcb = builtin_floor(product);
            let mut chip_id = [0_u8; 64];
            for (i, b) in chip_id[..product.hwid_len()].iter_mut().enumerate() {
                *b = u8::try_from(i + 1).unwrap();
            }
            let mut exts = vec![
                vcek_ext(&[0x03, 1], &spl_der_int(tcb.bootloader)),
                vcek_ext(&[0x03, 2], &spl_der_int(tcb.tee)),
                vcek_ext(&[0x03, 3], &spl_der_int(tcb.snp)),
                vcek_ext(&[0x03, 8], &spl_der_int(tcb.microcode)),
                vcek_ext(&[0x04], &encode_tlv(0x04, &chip_id[..product.hwid_len()])),
            ];
            if let Some(fmc) = tcb.fmc {
                exts.push(vcek_ext(&[0x03, 9], &spl_der_int(fmc)));
            }
            let p384_alg = encode_tlv(
                0x30,
                &[
                    encode_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                    encode_tlv(0x06, &[0x2b, 0x81, 0x04, 0x00, 0x22]),
                ]
                .concat(),
            );
            let mut vcek_bits = vec![0x00];
            vcek_bits.extend_from_slice(vcek_key.public_key().as_ref());
            let vcek_spki = encode_tlv(0x30, &[p384_alg, encode_tlv(0x03, &vcek_bits)].concat());
            let vcek_der = sign_x509_rsa(
                &ask_key,
                b"TEST-ASK",
                b"TEST-VCEK",
                &vcek_spki,
                &exts.concat(),
            );

            let roots = TrustRoots::custom(vec![AmdRoot {
                product,
                ark_der: ark_der.clone(),
                ask_der: ask_der.clone(),
            }]);
            Self {
                product,
                roots,
                ark_der,
                ask_der,
                vcek_der,
                vcek_key,
                chip_id,
                tcb,
            }
        }

        pub(crate) fn sign_report(
            &self,
            measurement: [u8; 48],
            report_data: [u8; 64],
            policy: u64,
            vmpl: u32,
        ) -> Vec<u8> {
            let mut raw = vec![0_u8; REPORT_LEN];
            raw[0x00..0x04].copy_from_slice(&3_u32.to_le_bytes());
            raw[0x08..0x10].copy_from_slice(&policy.to_le_bytes());
            raw[0x30..0x34].copy_from_slice(&vmpl.to_le_bytes());
            raw[0x34..0x38].copy_from_slice(&SIG_ALGO_ECDSA_P384_SHA384.to_le_bytes());
            let tcb_bytes = match self.product {
                Product::Turin => [
                    self.tcb.fmc.unwrap_or(0),
                    self.tcb.bootloader,
                    self.tcb.tee,
                    self.tcb.snp,
                    0,
                    0,
                    0,
                    self.tcb.microcode,
                ],
                Product::Milan | Product::Genoa => [
                    self.tcb.bootloader,
                    self.tcb.tee,
                    0,
                    0,
                    0,
                    0,
                    self.tcb.snp,
                    self.tcb.microcode,
                ],
            };
            for off in [0x38_usize, 0x180, 0x1e0, 0x1f0] {
                raw[off..off + 8].copy_from_slice(&tcb_bytes);
            }
            let (fam, model) = match self.product {
                Product::Milan => (0x19_u8, 0x01_u8),
                Product::Genoa => (0x19, 0x11),
                Product::Turin => (0x1a, 0x01),
            };
            raw[0x188] = fam;
            raw[0x189] = model;
            raw[0x50..0x90].copy_from_slice(&report_data);
            raw[0x90..0xc0].copy_from_slice(&measurement);
            raw[0x1a0..0x1e0].copy_from_slice(&self.chip_id);
            self.resign(&mut raw);
            raw
        }

        pub(crate) fn resign(&self, raw: &mut [u8]) {
            let sig = self
                .vcek_key
                .sign(&SystemRandom::new(), &raw[..SIGNED_REPORT_LEN])
                .unwrap();
            let fixed = sig.as_ref();
            raw[SIGNED_REPORT_LEN..].fill(0);
            for i in 0..48 {
                raw[SIGNED_REPORT_LEN + i] = fixed[47 - i];
                raw[SIGNED_REPORT_LEN + 72 + i] = fixed[95 - i];
            }
        }
    }

    #[test]
    fn builtin_amd_roots_verify_and_synthetic_chain_enforces_every_rule() {
        let builtin = TrustRoots::amd_builtin();
        assert_eq!(builtin.roots().len(), 3);
        for root in builtin.roots() {
            let ark = parse_x509(&root.ark_der).unwrap();
            let ask = parse_x509(&root.ask_der).unwrap();
            verify_rsa_cert_link(&ark, &ark, "builtin ARK").unwrap();
            verify_rsa_cert_link(&ark, &ask, "builtin ASK").unwrap();
        }

        for prod in [Product::Milan, Product::Genoa, Product::Turin] {
            let chain = SyntheticAmd::new(prod);
            let rep_bytes = chain.sign_report([0xaa; 48], [0xbb; 64], 0x3_0000, 0);
            let parsed = parse_report(&rep_bytes).unwrap();
            let verified = verify_chain(
                &parsed,
                &CertInputs {
                    vcek_der: Some(chain.vcek_der.clone()),
                    ask_der: Some(chain.ask_der.clone()),
                    ark_der: Some(chain.ark_der.clone()),
                    fetched_vceks: Vec::new(),
                },
                &chain.roots,
            )
            .unwrap();
            assert_eq!(verified.product, prod);
            assert_eq!(verified.signer, Signer::Vcek);
            assert!(vcek_validates(
                &parsed,
                prod,
                &chain.vcek_der,
                (&None, &None),
                &chain.roots
            ));
            let urls = kds_vcek_candidates("https://kdsintf.amd.com/", &parsed);
            assert_eq!(urls.len(), 1);
            assert!(urls[0].url.contains(prod.label()));
            check_tcb(
                &ReportTcbs {
                    reported: parsed.reported_tcb,
                    launch: parsed.launch_tcb,
                    current: parsed.current_tcb,
                    committed: parsed.committed_tcb,
                    signing_key: verified.signing_key_tcb,
                },
                builtin_floor(prod),
            )
            .unwrap();
        }
    }

    #[test]
    fn report_chain_and_tcb_negative_cases() {
        let genoa = SyntheticAmd::new(Product::Genoa);
        let good = genoa.sign_report([0x11; 48], [0x22; 64], 0x3_0000, 0);
        assert!(parse_report(&good[..100]).is_err());
        let mut bad_ver = good.clone();
        bad_ver[0] = 6;
        assert!(parse_report(&bad_ver).is_err());
        let mut zero_chip = good.clone();
        zero_chip[0x1a0..0x1e0].fill(0);
        assert!(parse_report(&zero_chip).is_err());
        let mut bad_cpu = good.clone();
        bad_cpu[0x188] = 0xff;
        assert!(parse_report(&bad_cpu).is_err());

        // Version 2 report path + KDS dual Milan/Genoa candidates.
        let mut v2 = good.clone();
        v2[0] = 2;
        genoa.resign(&mut v2);
        let p_v2 = parse_report(&v2).unwrap();
        assert_eq!(kds_vcek_candidates("https://kds.test", &p_v2).len(), 2);

        // Key info refusals: MASK_CHIP_KEY, VLEK, unknown key, bad sig_algo, unpinned ARK, no VCEK, bad sig.
        let mut mask_key = good.clone();
        mask_key[0x48] = 0b10;
        assert!(
            verify_chain(
                &parse_report(&mask_key).unwrap(),
                &CertInputs::default(),
                &genoa.roots
            )
            .is_err()
        );
        let mut vlek = good.clone();
        vlek[0x48] = 1 << 2;
        assert!(
            verify_chain(
                &parse_report(&vlek).unwrap(),
                &CertInputs::default(),
                &genoa.roots
            )
            .is_err()
        );
        let mut unk_key = good.clone();
        unk_key[0x48] = 2 << 2;
        assert!(
            verify_chain(
                &parse_report(&unk_key).unwrap(),
                &CertInputs::default(),
                &genoa.roots
            )
            .is_err()
        );
        let mut bad_algo = good.clone();
        bad_algo[0x34] = 9;
        assert!(
            verify_chain(
                &parse_report(&bad_algo).unwrap(),
                &CertInputs::default(),
                &genoa.roots
            )
            .is_err()
        );

        let parsed_good = parse_report(&good).unwrap();
        assert!(verify_chain(&parsed_good, &CertInputs::default(), &genoa.roots).is_err());
        assert!(
            verify_chain(
                &parsed_good,
                &CertInputs {
                    ark_der: Some(vec![1, 2, 3]),
                    ..CertInputs::default()
                },
                &genoa.roots
            )
            .is_err()
        );

        // Tampered report byte fails ECDSA signature.
        let mut tampered = good;
        tampered[0x50] ^= 0xff;
        assert!(
            verify_chain(
                &parse_report(&tampered).unwrap(),
                &CertInputs {
                    vcek_der: Some(genoa.vcek_der),
                    ..CertInputs::default()
                },
                &genoa.roots
            )
            .is_err()
        );
    }

    #[test]
    fn tcb_bounds_and_rollback_checks() {
        let floor = builtin_floor(Product::Genoa);
        let base_tcbs = ReportTcbs {
            reported: floor,
            launch: floor,
            current: floor,
            committed: floor,
            signing_key: floor,
        };
        let mut wrong_key = base_tcbs;
        wrong_key.signing_key.snp += 1;
        assert!(check_tcb(&wrong_key, floor).is_err());

        let mut high_comm = base_tcbs;
        high_comm.committed.snp += 1;
        assert!(check_tcb(&high_comm, floor).is_err());

        let mut rolled = base_tcbs;
        rolled.launch.snp += 1;
        assert!(check_tcb(&rolled, floor).is_err());

        let mut low_curr = base_tcbs;
        low_curr.current.snp -= 1;
        low_curr.launch.snp -= 1;
        low_curr.reported.snp -= 1;
        low_curr.committed.snp -= 1;
        low_curr.signing_key.snp -= 1;
        assert!(check_tcb(&low_curr, floor).is_err());

        let turin_floor = builtin_floor(Product::Turin);
        let mut low_turin = ReportTcbs {
            reported: turin_floor,
            launch: turin_floor,
            current: turin_floor,
            committed: turin_floor,
            signing_key: turin_floor,
        };
        low_turin.current.fmc = Some(0);
        low_turin.launch.fmc = Some(0);
        low_turin.reported.fmc = Some(0);
        low_turin.committed.fmc = Some(0);
        low_turin.signing_key.fmc = Some(0);
        assert!(check_tcb(&low_turin, turin_floor).is_err());

        assert_eq!(Product::Milan.vcpu_model(), VcpuModel::Milan);
        assert_eq!(Product::Turin.vcpu_model(), VcpuModel::Turin);
        let m = component_max(floor, turin_floor);
        assert_eq!(m.fmc, Some(1));
        assert_eq!(component_max(turin_floor, floor).fmc, Some(1));
        assert_eq!(component_max(turin_floor, turin_floor).fmc, Some(1));
        assert_eq!(component_below(floor, turin_floor), Some(("fmc", 0, 1)));
        assert!(!ct_eq(b"a", b"ab"));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "shares one RSA-2048/P-384 synthetic chain across all VCEK and chain failure cases"
    )]
    fn cert_links_vcek_exts_and_chain_edge_cases() {
        let genoa = SyntheticAmd::new(Product::Genoa);
        let turin = SyntheticAmd::new(Product::Turin);
        let ark = parse_x509(&genoa.ark_der).unwrap();
        let ask = parse_x509(&genoa.ask_der).unwrap();
        let vcek = parse_x509(&genoa.vcek_der).unwrap();

        // verify_rsa_cert_link + verify_vcek_report_sig error branches.
        assert!(verify_rsa_cert_link(&vcek, &ask, "dn").is_err());
        let mut non_rsa_issuer = ark.clone();
        non_rsa_issuer.key_alg_body = vcek.key_alg_body;
        assert!(verify_rsa_cert_link(&non_rsa_issuer, &ask, "spki").is_err());
        let mut non_pss_subj = ask.clone();
        non_pss_subj.sig_alg_body = ark.key_alg_body;
        assert!(verify_rsa_cert_link(&ark, &non_pss_subj, "alg").is_err());
        let mut bad_sig_ask_der = genoa.ask_der.clone();
        let last = bad_sig_ask_der.len() - 1;
        bad_sig_ask_der[last] ^= 0xff;
        assert!(verify_rsa_cert_link(&ark, &parse_x509(&bad_sig_ask_der).unwrap(), "sig").is_err());

        let rep = genoa.sign_report([0x33; 48], [0x44; 64], 0x3_0000, 0);
        assert!(verify_vcek_report_sig(&ark, &rep).is_err());
        let mut zero_sig_rep = rep.clone();
        zero_sig_rep[SIGNED_REPORT_LEN..].fill(0);
        assert!(verify_vcek_report_sig(&vcek, &zero_sig_rep).is_err());

        // spl_u8 + parse_vcek_exts + hwid_bytes branches.
        assert!(spl_u8(&[0x02]).is_err());
        assert!(spl_u8(&encode_tlv(0x04, &[1])).is_err());
        assert!(spl_u8(&encode_tlv(0x02, &[1, 2])).is_err());
        assert_eq!(spl_u8(&spl_der_int(200)).unwrap(), 200);
        assert_eq!(hwid_bytes(&[0xaa; 8], 8), Some(&[0xaa; 8][..]));
        assert!(hwid_bytes(&[0xaa; 3], 8).is_none());

        let ask_key = RsaKeyPair::from_der(TEST_ASK_DER).unwrap();
        let vcek_spki = encode_tlv(
            0x30,
            &[
                encode_tlv(0x30, vcek.key_alg_body),
                encode_tlv(0x03, &[vec![0x00], vcek.public_key_bits.to_vec()].concat()),
            ]
            .concat(),
        );
        let mk_vcek = |exts: Vec<Vec<u8>>| {
            sign_x509_rsa(
                &ask_key,
                b"TEST-ASK",
                b"TEST-VCEK",
                &vcek_spki,
                &exts.concat(),
            )
        };
        let non_amd_ext = encode_tlv(
            0x30,
            &[encode_tlv(0x06, &[0x55, 0x1d, 0x0f]), encode_tlv(0x04, &[])].concat(),
        );
        // Missing SPL (.3.1).
        let no_spl = mk_vcek(vec![
            non_amd_ext.clone(),
            vcek_ext(&[0x03, 99], &spl_der_int(1)),
            vcek_ext(&[0x99], b""),
        ]);
        assert!(parse_vcek_exts(&parse_x509(&no_spl).unwrap()).is_err());
        // Missing hwID.
        let no_hwid = mk_vcek(vec![
            vcek_ext(&[0x03, 1], &spl_der_int(1)),
            vcek_ext(&[0x03, 2], &spl_der_int(1)),
            vcek_ext(&[0x03, 3], &spl_der_int(1)),
            vcek_ext(&[0x03, 8], &spl_der_int(1)),
        ]);
        assert!(parse_vcek_exts(&parse_x509(&no_hwid).unwrap()).is_err());

        // finish_vcek_match branches.
        let p_genoa = parse_report(&rep).unwrap();
        let short_hwid_vcek = mk_vcek(vec![
            non_amd_ext,
            vcek_ext(&[0x03, 99], &spl_der_int(1)),
            vcek_ext(&[0x99], b""),
            vcek_ext(&[0x03, 1], &spl_der_int(1)),
            vcek_ext(&[0x03, 2], &spl_der_int(1)),
            vcek_ext(&[0x03, 3], &spl_der_int(1)),
            vcek_ext(&[0x03, 8], &spl_der_int(1)),
            vcek_ext(&[0x04], &[0xaa; 3]),
        ]);
        let wrong_hwid_only = mk_vcek(vec![
            vcek_ext(&[0x03, 1], &spl_der_int(1)),
            vcek_ext(&[0x03, 2], &spl_der_int(1)),
            vcek_ext(&[0x03, 3], &spl_der_int(1)),
            vcek_ext(&[0x03, 8], &spl_der_int(1)),
            vcek_ext(&[0x04], &[0xee; 64]),
        ]);
        assert!(
            finish_vcek_match(
                &p_genoa,
                Product::Genoa,
                &parse_x509(&short_hwid_vcek).unwrap()
            )
            .is_err()
        );
        assert!(
            finish_vcek_match(
                &p_genoa,
                Product::Genoa,
                &parse_x509(&wrong_hwid_only).unwrap()
            )
            .is_err()
        );
        assert!(finish_vcek_match(&p_genoa, Product::Milan, &vcek).is_err());
        let mut bad_cpuid = p_genoa.clone();
        bad_cpuid.cpuid_fam_id = Some(0xff);
        assert!(finish_vcek_match(&bad_cpuid, Product::Genoa, &vcek).is_err());
        assert_eq!(kds_vcek_candidates("https://kds.test", &bad_cpuid), []);

        // Genoa VCEK carrying fmc SPL fails product fmc check.
        let genoa_with_fmc = mk_vcek(vec![
            vcek_ext(&[0x03, 1], &spl_der_int(1)),
            vcek_ext(&[0x03, 2], &spl_der_int(1)),
            vcek_ext(&[0x03, 3], &spl_der_int(1)),
            vcek_ext(&[0x03, 8], &spl_der_int(1)),
            vcek_ext(&[0x03, 9], &spl_der_int(1)),
            vcek_ext(&[0x04], &genoa.chip_id),
        ]);
        assert!(
            finish_vcek_match(
                &p_genoa,
                Product::Genoa,
                &parse_x509(&genoa_with_fmc).unwrap()
            )
            .is_err()
        );

        // Turin chip_id[8..] non-zero, v2 Turin KDS, and Turin with fmc=None in KDS.
        let mut p_turin = parse_report(&turin.sign_report([1; 48], [2; 64], 0x3_0000, 0)).unwrap();
        let turin_vcek = parse_x509(&turin.vcek_der).unwrap();
        p_turin.chip_id[8] = 1;
        assert!(finish_vcek_match(&p_turin, Product::Turin, &turin_vcek).is_err());
        p_turin.chip_id[8] = 0;
        p_turin.version = 2;
        assert_eq!(
            kds_vcek_candidates("https://kds.test", &p_turin)[0].product,
            Product::Turin
        );
        assert!(finish_vcek_match(&p_turin, Product::Turin, &turin_vcek).is_ok());
        let genoa_turin_shape_vcek = mk_vcek(vec![
            vcek_ext(&[0x03, 1], &spl_der_int(1)),
            vcek_ext(&[0x03, 2], &spl_der_int(1)),
            vcek_ext(&[0x03, 3], &spl_der_int(1)),
            vcek_ext(&[0x03, 8], &spl_der_int(1)),
            vcek_ext(&[0x04], &p_turin.chip_id),
        ]);
        assert!(
            finish_vcek_match(
                &p_turin,
                Product::Genoa,
                &parse_x509(&genoa_turin_shape_vcek).unwrap()
            )
            .is_err()
        );
        p_turin.version = 3;
        p_turin.reported_tcb.fmc = None;
        assert_eq!(kds_vcek_candidates("https://kds.test", &p_turin).len(), 1);

        // verify_chain loop failure branches.
        let inputs_vcek = CertInputs {
            vcek_der: Some(genoa.vcek_der.clone()),
            ..CertInputs::default()
        };
        assert_eq!(
            verify_chain(&p_genoa, &inputs_vcek, &TrustRoots::custom(vec![])).unwrap_err(),
            "no chain verified"
        );
        let bad_ark_root = TrustRoots::custom(vec![AmdRoot {
            product: Product::Genoa,
            ark_der: b"bad".to_vec(),
            ask_der: genoa.ask_der.clone(),
        }]);
        assert!(verify_chain(&p_genoa, &inputs_vcek, &bad_ark_root).is_err());

        let mut bad_self_ark = genoa.ark_der.clone();
        let ark_last = bad_self_ark.len() - 1;
        bad_self_ark[ark_last] ^= 0xff;
        let bad_self_roots = TrustRoots::custom(vec![AmdRoot {
            product: Product::Genoa,
            ark_der: bad_self_ark,
            ask_der: genoa.ask_der.clone(),
        }]);
        assert!(verify_chain(&p_genoa, &inputs_vcek, &bad_self_roots).is_err());

        let ark_key = RsaKeyPair::from_der(TEST_ARK_DER).unwrap();
        let crit_ext = encode_tlv(
            0x30,
            &[
                encode_tlv(0x06, &[0x2a, 0x03]),
                encode_tlv(0x01, &[0xff]),
                encode_tlv(0x04, &[]),
            ]
            .concat(),
        );
        let crit_ask = sign_x509_rsa(
            &ark_key,
            b"TEST-ARK",
            b"TEST-ASK",
            &rsa_spki(&ask_key),
            &crit_ext,
        );
        let wrong_hwid_vcek = mk_vcek(vec![
            vcek_ext(&[0x03, 1], &spl_der_int(1)),
            vcek_ext(&[0x03, 2], &spl_der_int(1)),
            vcek_ext(&[0x03, 3], &spl_der_int(1)),
            vcek_ext(&[0x03, 8], &spl_der_int(1)),
            vcek_ext(&[0x04], &[0xff; 64]),
        ]);
        let bad_ask_roots = TrustRoots::custom(vec![AmdRoot {
            product: Product::Genoa,
            ark_der: genoa.ark_der.clone(),
            ask_der: bad_sig_ask_der,
        }]);
        assert!(
            verify_chain(
                &p_genoa,
                &CertInputs {
                    vcek_der: Some(b"bad".to_vec()),
                    ask_der: Some(b"bad".to_vec()),
                    ark_der: None,
                    fetched_vceks: vec![genoa.ark_der.clone(), wrong_hwid_vcek.clone()],
                },
                &bad_ask_roots,
            )
            .is_err()
        );
        let crit_ask_roots = TrustRoots::custom(vec![AmdRoot {
            product: Product::Genoa,
            ark_der: genoa.ark_der.clone(),
            ask_der: crit_ask,
        }]);
        assert!(verify_chain(&p_genoa, &inputs_vcek, &crit_ask_roots).is_err());
        assert!(
            verify_chain(
                &p_genoa,
                &CertInputs {
                    vcek_der: Some(b"bad".to_vec()),
                    ask_der: None,
                    ark_der: None,
                    fetched_vceks: vec![
                        include_bytes!("certs/milan_ark.der").to_vec(),
                        wrong_hwid_vcek,
                    ],
                },
                &genoa.roots,
            )
            .is_err()
        );
    }
}
