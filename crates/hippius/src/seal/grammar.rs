//! Measured kernel command-line parser (`GuardianBinding::from_cmdline`, matching
//! `hippius_types::guardian` byte-for-byte) and closed golden-VM cmdline grammar v2 for local
//! customer-held disk-key verification.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::encode::hex;

/// Measured cmdline key selecting the [`KeyMode`].
pub const KEY_MODE_TOKEN: &str = "hippius.key_mode";
/// Measured cmdline key carrying the guardian's Ed25519 public key as 64 lowercase hex digits.
pub const GUARDIAN_PK_TOKEN: &str = "hippius.guardian_pk";
/// Measured cmdline key carrying the lowercase hex encoding of the canonical `host:port` endpoint.
pub const GUARDIAN_EP_TOKEN: &str = "hippius.guardian_ep";

const GRAMMAR_KEYS: [&str; 3] = [KEY_MODE_TOKEN, GUARDIAN_PK_TOKEN, GUARDIAN_EP_TOKEN];

/// Longest `/proc/cmdline` kept by the x86 Linux kernel (`COMMAND_LINE_SIZE - 1`).
pub const MAX_CMDLINE_LEN: usize = 2047;
/// Prefix prepended by OVMF's direct-kernel loader before `/proc/cmdline` when an initrd is used.
pub const OVMF_INITRD_PREFIX: &str = "initrd=initrd ";
/// Upper bound on the measured cmdline in [`super::protocol::LaunchRecipe`] (`2033` bytes).
pub const MAX_MEASURED_CMDLINE_LEN: usize = MAX_CMDLINE_LEN - OVMF_INITRD_PREFIX.len();
/// Upper bound on a canonical `host:port` guardian endpoint (`253 + 1 + 5 = 259` bytes).
pub const MAX_ENDPOINT_LEN: usize = 259;

/// Closed list of `ds=` `NoCloud` datasource tokens permitted on a customer-keys cmdline.
pub const ALLOWED_DS_VALUES: [&str; 4] = [
    "nocloud",
    "nocloud-net",
    "nocloud;s=/run/cloud-init/seed/",
    "nocloud-net;s=/run/cloud-init/seed/",
];

/// Canonical confidential sandbox `hippius.resource_class` values accepted by the measured cmdline
/// grammar (`hippius-key-guardian` parity).
pub const SANDBOX_RESOURCE_CLASSES: [&str; 4] = [
    "sandbox-nano",
    "sandbox-small",
    "sandbox-medium",
    "sandbox-large",
];

/// Disk key custody mode (`hippius`, `split`, or `customer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyMode {
    /// M0: Hippius KBS holds the key.
    Hippius,
    /// M1: Split key (`HKDF(share_H || share_C)`).
    Split,
    /// M2: Customer-only key (`HKDF(share_C)`), zero KEK in Hippius KBS.
    Customer,
}

impl KeyMode {
    /// Wire and cmdline spelling.
    pub const fn as_wire(self) -> &'static str {
        match self {
            Self::Hippius => "hippius",
            Self::Split => "split",
            Self::Customer => "customer",
        }
    }

    /// Exact wire parser.
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "hippius" => Some(Self::Hippius),
            "split" => Some(Self::Split),
            "customer" => Some(Self::Customer),
            _ => None,
        }
    }
}

/// Fixed classifiers returned by [`GuardianBinding::from_cmdline`], matching
/// `hippius_types::guardian::CmdlineError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CmdlineError {
    /// A grammar key appears more than once.
    #[error("guardian-cmdline-duplicate-token")]
    DuplicateToken,
    /// A grammar key has no `=` or an empty value.
    #[error("guardian-cmdline-empty-token")]
    EmptyToken,
    /// A key matches a grammar key up to ASCII case or `-`/`_` equivalence.
    #[error("guardian-cmdline-lookalike-token")]
    LookalikeToken,
    /// A `"` appears in a cmdline carrying a grammar key.
    #[error("guardian-cmdline-quoted")]
    Quoted,
    /// A byte outside printable ASCII (`0x20..=0x7E`) appears in a keyed cmdline.
    #[error("guardian-cmdline-non-printable")]
    NonPrintable,
    /// `hippius.key_mode` has an unknown value.
    #[error("guardian-cmdline-unknown-mode")]
    UnknownMode,
    /// Guardian token present without `split` or `customer` mode.
    #[error("guardian-cmdline-orphan-guardian-token")]
    OrphanGuardianToken,
    /// `split` or `customer` mode without `hippius.guardian_pk`.
    #[error("guardian-cmdline-missing-guardian-pk")]
    MissingGuardianPk,
    /// `split` or `customer` mode without `hippius.guardian_ep`.
    #[error("guardian-cmdline-missing-guardian-ep")]
    MissingGuardianEp,
    /// `hippius.guardian_pk` is not 64 lowercase hex characters.
    #[error("guardian-cmdline-bad-guardian-pk")]
    BadGuardianPk,
    /// `hippius.guardian_ep` is not the lowercase hex of a canonical `host:port`.
    #[error("guardian-cmdline-bad-guardian-ep")]
    BadGuardianEp,
    /// A cloud-init cmdline directive (`cc:`, `end_cc`, `url=`, `ci.*`, bad `ds=`) is present.
    #[error("guardian-cmdline-cloud-init-directive")]
    CloudInitDirective,
}

/// Host component of a canonical [`GuardianEndpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardianHost {
    /// Canonical IPv4 address.
    Ipv4(Ipv4Addr),
    /// Canonical RFC 5952 IPv6 address (written inside `[...]` on the wire).
    Ipv6(Ipv6Addr),
    /// Lowercase LDH DNS hostname whose final label is not all digits.
    Dns(String),
}

/// Canonical `host:port` guardian endpoint (`100.64.0.10:7443`, `[2001:db8::1]:7443`,
/// `guardian.example.com:7443`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardianEndpoint {
    /// Parsed canonical host.
    pub host: GuardianHost,
    /// Non-zero TCP port (`1..=65535`).
    pub port: u16,
}

impl GuardianEndpoint {
    /// Parses a canonical `host:port` string, rejecting any second spelling (uppercase, leading
    /// zeros, port 0, non-RFC-5952 IPv6, or scheme/path).
    ///
    /// # Errors
    ///
    /// Returns [`CmdlineError::BadGuardianEp`] if `s` is not in canonical `host:port` form.
    pub fn parse(s: &str) -> Result<Self, CmdlineError> {
        parse_endpoint(s).ok_or(CmdlineError::BadGuardianEp)
    }

    /// Canonical wire string (`host:port` or `[ipv6]:port`).
    pub fn to_wire(&self) -> String {
        match &self.host {
            GuardianHost::Ipv4(a) => format!("{a}:{}", self.port),
            GuardianHost::Ipv6(a) => format!("[{a}]:{}", self.port),
            GuardianHost::Dns(d) => format!("{d}:{}", self.port),
        }
    }
}

fn parse_endpoint(s: &str) -> Option<GuardianEndpoint> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        if !inner
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':' || b == b'.')
        {
            return None;
        }
        let addr: Ipv6Addr = inner.parse().ok()?;
        if addr.to_string() != inner {
            return None;
        }
        (GuardianHost::Ipv6(addr), port)
    } else {
        let (host, port) = s.rsplit_once(':')?;
        (parse_name_or_ipv4(host)?, port)
    };
    Some(GuardianEndpoint {
        host,
        port: parse_port(port)?,
    })
}

fn parse_name_or_ipv4(host: &str) -> Option<GuardianHost> {
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let addr: Ipv4Addr = host.parse().ok()?;
        return Some(GuardianHost::Ipv4(addr));
    }
    let mut last = "";
    for label in host.split('.') {
        let ok_len = !label.is_empty() && label.len() <= 63;
        let ok_chars = label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok_len || !ok_chars || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        last = label;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(GuardianHost::Dns(host.to_owned()))
}

fn parse_port(p: &str) -> Option<u16> {
    if p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse().ok()
}

/// Encodes `endpoint` as the lowercase hex value carried by `hippius.guardian_ep=`.
pub fn encode_guardian_ep_token(endpoint: &GuardianEndpoint) -> String {
    hex(endpoint.to_wire().as_bytes())
}

fn lower_hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn parse_guardian_ep_token(v: &str) -> Option<GuardianEndpoint> {
    let b = v.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) || b.len() > 2 * MAX_ENDPOINT_LEN {
        return None;
    }
    let mut raw = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        raw.push((lower_hex_nibble(pair[0])? << 4) | lower_hex_nibble(pair[1])?);
    }
    let ep = GuardianEndpoint::parse(std::str::from_utf8(&raw).ok()?).ok()?;
    (encode_guardian_ep_token(&ep) == v).then_some(ep)
}

fn parse_guardian_pk(v: &str) -> Option<[u8; 32]> {
    let b = v.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (lower_hex_nibble(pair[0])? << 4) | lower_hex_nibble(pair[1])?;
    }
    Some(out)
}

fn normalize_key(k: &str) -> String {
    k.bytes()
        .map(|b| match b {
            b'-' => '_',
            other => char::from(other.to_ascii_lowercase()),
        })
        .collect()
}

/// Returns `true` if `cmdline` carries any token or marker that `cloud-init` reads from
/// `/proc/cmdline` (`cc:`, `end_cc`, `url`, `cloud-config-url`, `network-config`, `ci.*`, or a
/// `ds=` value outside [`ALLOWED_DS_VALUES`]).
pub fn carries_cloud_init_directive(cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    if lower.contains("cc:") || lower.contains("end_cc") {
        return true;
    }
    cmdline.split_ascii_whitespace().any(|token| {
        let (key, value) = match token.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (token, None),
        };
        match key {
            "url" | "cloud-config-url" | "network-config" => true,
            "ds" => value.is_none_or(|v| !ALLOWED_DS_VALUES.contains(&v)),
            k => k.starts_with("ci."),
        }
    })
}

/// Parsed guardian tokens from a VM's measured cmdline (`split` or `customer` mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardianBinding {
    /// [`KeyMode::Split`] or [`KeyMode::Customer`].
    pub mode: KeyMode,
    /// Raw 32-byte Ed25519 guardian identity public key `GK`.
    pub guardian_pk: [u8; 32],
    /// Decoded canonical `host:port` relay endpoint.
    pub endpoint: GuardianEndpoint,
}

impl GuardianBinding {
    /// Extracts the guardian binding from `cmdline`, matching
    /// `hippius_types::guardian::GuardianBinding::from_cmdline` byte-for-byte.
    ///
    /// # Errors
    ///
    /// Returns a [`CmdlineError`] if any guardian token is duplicated, empty, lookalike-spelled,
    /// quoted, non-printable, accompanied by a cloud-init directive, or missing/malformed.
    pub fn from_cmdline(cmdline: &str) -> Result<Option<Self>, CmdlineError> {
        let cmdline = cmdline.strip_suffix('\n').unwrap_or(cmdline);
        let norm = normalize_key(cmdline);
        if GRAMMAR_KEYS.iter().any(|k| norm.contains(k)) {
            if !cmdline.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(CmdlineError::NonPrintable);
            }
            if cmdline.contains('"') {
                return Err(CmdlineError::Quoted);
            }
            if carries_cloud_init_directive(cmdline) {
                return Err(CmdlineError::CloudInitDirective);
            }
        }
        let mut found: [Option<&str>; 3] = [None; 3];
        for token in cmdline.split_ascii_whitespace() {
            let (key, value) = match token.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (token, None),
            };
            let norm_key = normalize_key(key);
            let Some(idx) = GRAMMAR_KEYS.iter().position(|k| *k == norm_key) else {
                continue;
            };
            if key != GRAMMAR_KEYS[idx] {
                return Err(CmdlineError::LookalikeToken);
            }
            if found[idx].is_some() {
                return Err(CmdlineError::DuplicateToken);
            }
            match value {
                Some(v) if !v.is_empty() => found[idx] = Some(v),
                _ => return Err(CmdlineError::EmptyToken),
            }
        }
        let [mode, pk, ep] = found;
        let mode = match mode {
            None => KeyMode::Hippius,
            Some(m) => KeyMode::from_wire(m).ok_or(CmdlineError::UnknownMode)?,
        };
        if mode == KeyMode::Hippius {
            if pk.is_some() || ep.is_some() {
                return Err(CmdlineError::OrphanGuardianToken);
            }
            return Ok(None);
        }
        let pk = pk.ok_or(CmdlineError::MissingGuardianPk)?;
        let ep = ep.ok_or(CmdlineError::MissingGuardianEp)?;
        Ok(Some(Self {
            mode,
            guardian_pk: parse_guardian_pk(pk).ok_or(CmdlineError::BadGuardianPk)?,
            endpoint: parse_guardian_ep_token(ep).ok_or(CmdlineError::BadGuardianEp)?,
        }))
    }
}

// ---------------------------------------------------------------------------
// Closed Golden-VM Measured Cmdline Grammar v2
// ---------------------------------------------------------------------------

const FORBIDDEN_KEYS: &[&str] = &[
    "init",
    "rdinit",
    "rd.break",
    "rd.shell",
    "rd.emergency",
    "rd.debug",
    "rd.init",
    "single",
    "emergency",
    "rescue",
    "s",
    "1",
    "debug",
    "earlyprintk",
    "crashkernel",
    "kgdboc",
    "kgdbwait",
    "kgdbdbgp",
    "break",
    "systemd.unit",
    "systemd.debug_shell",
    "systemd.confirm_spawn",
    "mem_encrypt",
    "nokaslr",
    "sysrq_always_enabled",
    "module_blacklist",
    "--",
];

#[derive(Debug, Clone, Copy)]
enum ValueClass {
    Flag,
    Exact(&'static [&'static str]),
    Uint(usize),
    PositiveUint(usize),
    Hex(usize),
    HexUpTo(usize),
    Chars(usize, &'static [u8]),
    Url,
    Binding,
}

const GRAMMAR_V2_KEYS: &[(&str, ValueClass)] = &[
    ("ro", ValueClass::Flag),
    ("quiet", ValueClass::Flag),
    ("systemd.import_credentials", ValueClass::Exact(&["no"])),
    ("console", ValueClass::Chars(32, b",")),
    ("root", ValueClass::Exact(&["/dev/vda", "/dev/vdb"])),
    ("panic", ValueClass::PositiveUint(4)),
    ("panic_on_oops", ValueClass::Exact(&["0", "1"])),
    ("ia32_emulation", ValueClass::Exact(&["0"])),
    ("sysctl.kernel.sysrq", ValueClass::Exact(&["0"])),
    ("accept_memory", ValueClass::Exact(&["eager"])),
    ("ds", ValueClass::Exact(&ALLOWED_DS_VALUES)),
    ("boot", ValueClass::Exact(&["hippius-golden"])),
    ("dm-verity.root", ValueClass::Hex(32)),
    ("hippius.vm_id", ValueClass::Chars(256, b"-_.:")),
    ("hippius.lease_id", ValueClass::Chars(256, b"-_.:")),
    ("hippius.vm_generation", ValueClass::Uint(10)),
    ("hippius.disk_gb", ValueClass::Uint(6)),
    ("hippius.vali_url", ValueClass::Url),
    ("hippius.kbs_url", ValueClass::Url),
    (
        "hippius.lifecycle_key_path",
        ValueClass::Exact(&["/run/hippius/lifecycle.key"]),
    ),
    ("hippius.node_id", ValueClass::Hex(32)),
    ("hippius.resource_class", ValueClass::Chars(32, b"-_.")),
    ("hippius.family_id", ValueClass::HexUpTo(256)),
    ("hippius.validator_id", ValueClass::HexUpTo(128)),
    ("hippius.validator_nonce", ValueClass::Hex(32)),
    ("hippius.telemetry_epoch", ValueClass::Uint(20)),
    ("hippius.eol_nonce", ValueClass::Hex(32)),
    ("hippius.attest_resources", ValueClass::Exact(&["1"])),
    ("hippius.rootfs_sha256", ValueClass::Hex(32)),
    ("hippius.userdata_sha256", ValueClass::Hex(32)),
    ("hippius.sandbox_nonce", ValueClass::Hex(32)),
    ("hippius.sandbox_owner_pk", ValueClass::Hex(32)),
    (KEY_MODE_TOKEN, ValueClass::Binding),
    (GUARDIAN_PK_TOKEN, ValueClass::Binding),
    (GUARDIAN_EP_TOKEN, ValueClass::Binding),
];

const REQUIRED_V2_KEYS: &[&str] = &[
    "boot",
    "dm-verity.root",
    "hippius.vm_id",
    "systemd.import_credentials",
    "hippius.lifecycle_key_path",
];

/// Refusal reason returned by [`parse_closed_cmdline_v2`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrammarV2Error {
    /// Empty or over [`MAX_MEASURED_CMDLINE_LEN`] (`2033` bytes).
    #[error("cmdline length out of bounds (1..={MAX_MEASURED_CMDLINE_LEN})")]
    LengthOutOfBounds,
    /// Contains a non-printable or non-ASCII byte.
    #[error("cmdline contains a byte outside printable ASCII")]
    NotPrintable,
    /// Contains a `"` character.
    #[error("cmdline contains a quote")]
    Quoted,
    /// Contains a cloud-init directive (`cc:`, `end_cc`, `url=`, `ci.*`, or disallowed `ds=`).
    #[error("cmdline contains a cloud-init directive")]
    CloudInitDirective,
    /// Contains an explicitly forbidden kernel/initramfs escape-hatch parameter.
    #[error("forbidden cmdline parameter `{0}`")]
    Forbidden(String),
    /// Contains a parameter outside the closed grammar v2 allowlist (or a lookalike spelling).
    #[error("unknown cmdline parameter `{0}`")]
    Unknown(String),
    /// Contains a duplicate parameter (up to `-`/`_` and ASCII case equivalence).
    #[error("duplicate cmdline parameter `{0}`")]
    Duplicate(String),
    /// A parameter's value fails its strict value pattern.
    #[error("invalid value for cmdline parameter `{0}`")]
    BadValue(&'static str),
    /// Missing one of the mandatory golden customer-key parameters.
    #[error("missing required cmdline parameter `{0}`")]
    Missing(&'static str),
    /// Guardian binding error.
    #[error("guardian binding: {0}")]
    Binding(CmdlineError),
    /// Cmdline carries M0 (`hippius` or no `hippius.key_mode`), not a customer/split binding.
    #[error("cmdline carries no customer-keys guardian binding")]
    NoBinding,
}

impl GrammarV2Error {
    /// Returns `true` when this grammar refusal is a security-policy violation (`Policy` denial
    /// reason rather than `MeasurementMismatch`).
    pub fn is_policy_violation(&self) -> bool {
        matches!(self, Self::CloudInitDirective)
            || matches!(self, Self::Binding(CmdlineError::CloudInitDirective))
            || matches!(self, Self::BadValue("systemd.import_credentials" | "panic"))
            || matches!(self, Self::Missing("systemd.import_credentials"))
    }
}

/// Verified fields extracted from an accepted grammar-v2/v3 customer-key measured cmdline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGoldenCmdline {
    /// `hippius.vm_id` value.
    pub vm_id: String,
    /// 32-byte `dm-verity.root` digest.
    pub verity_root: [u8; 32],
    /// Decoded guardian mode, public key, and endpoint.
    pub binding: GuardianBinding,
    /// Optional 64-hex `hippius.userdata_sha256` measured on grammar v3 launches.
    pub userdata_sha256: Option<String>,
}

/// Validates `cmdline` against closed cmdline grammar v2.
///
/// Enforces:
/// - `1 <= cmdline.len() <= 2033`, printable ASCII `0x20..=0x7E`, no quotes;
/// - no cloud-init directives (`cc:`, `end_cc`, `url=`, `cloud-config-url=`, `network-config=`,
///   `ci.*`, or `ds=` outside [`ALLOWED_DS_VALUES`]);
/// - every key belongs to `GRAMMAR_V2_KEYS` with exact spelling (no `-`/`_` or case lookalikes),
///   appearing at most once;
/// - `boot=hippius-golden`, `dm-verity.root=<64hex>`, `hippius.vm_id=<id>`,
///   `systemd.import_credentials=no`, `hippius.lifecycle_key_path=/run/hippius/lifecycle.key`,
///   `panic>=1` (whenever `panic` is present), and a valid `split` or `customer`
///   [`GuardianBinding`].
///
/// # Errors
///
/// Returns a [`GrammarV2Error`] on any violation.
pub fn parse_closed_cmdline_v2(cmdline: &str) -> Result<ParsedGoldenCmdline, GrammarV2Error> {
    if cmdline.is_empty() || cmdline.len() > MAX_MEASURED_CMDLINE_LEN {
        return Err(GrammarV2Error::LengthOutOfBounds);
    }
    if !cmdline.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(GrammarV2Error::NotPrintable);
    }
    if cmdline.contains('"') {
        return Err(GrammarV2Error::Quoted);
    }
    if carries_cloud_init_directive(cmdline) {
        return Err(GrammarV2Error::CloudInitDirective);
    }

    let mut seen_norm: Vec<String> = Vec::new();
    let mut seen_exact: Vec<&str> = Vec::new();
    let mut vm_id = None;
    let mut verity_hex = None;
    let mut userdata_sha256 = None;

    for token in cmdline.split(' ').filter(|t| !t.is_empty()) {
        let (key, value) = match token.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (token, None),
        };
        let norm = normalize_key(key);
        if FORBIDDEN_KEYS
            .iter()
            .any(|f| normalize_key(f) == norm || *f == key)
        {
            return Err(GrammarV2Error::Forbidden(key.to_owned()));
        }
        let Some((canonical, class)) = GRAMMAR_V2_KEYS
            .iter()
            .find(|(k, _)| normalize_key(k) == norm)
        else {
            return Err(GrammarV2Error::Unknown(key.to_owned()));
        };
        if key != *canonical {
            return Err(GrammarV2Error::Unknown(key.to_owned()));
        }
        if seen_norm.contains(&norm) {
            return Err(GrammarV2Error::Duplicate(key.to_owned()));
        }
        seen_norm.push(norm);
        seen_exact.push(canonical);
        check_v2_value(canonical, *class, value)?;
        if *canonical == "hippius.vm_id" {
            vm_id = value;
        } else if *canonical == "dm-verity.root" {
            verity_hex = value;
        } else if *canonical == "hippius.userdata_sha256" {
            userdata_sha256 = value.map(str::to_owned);
        }
    }

    for &req in REQUIRED_V2_KEYS {
        if !seen_exact.contains(&req) {
            return Err(GrammarV2Error::Missing(req));
        }
    }
    let binding = GuardianBinding::from_cmdline(cmdline)
        .map_err(GrammarV2Error::Binding)?
        .ok_or(GrammarV2Error::NoBinding)?;
    let verity_root =
        parse_guardian_pk(verity_hex.expect("REQUIRED_V2_KEYS checked dm-verity.root"))
            .expect("ValueClass::Hex(32) validated 64 lowercase hex digits");
    Ok(ParsedGoldenCmdline {
        vm_id: vm_id
            .expect("REQUIRED_V2_KEYS checked hippius.vm_id")
            .to_owned(),
        verity_root,
        binding,
        userdata_sha256,
    })
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_v2_value(
    name: &'static str,
    class: ValueClass,
    value: Option<&str>,
) -> Result<(), GrammarV2Error> {
    let err = GrammarV2Error::BadValue(name);
    match (class, value) {
        (ValueClass::Flag, None) | (ValueClass::Binding, Some(_)) => Ok(()),
        (ValueClass::Flag, Some(_)) | (_, None) => Err(err),
        (ValueClass::Exact(allowed), Some(v)) => {
            if allowed.contains(&v) {
                Ok(())
            } else {
                Err(err)
            }
        }
        (ValueClass::Uint(max_digits), Some(v)) => {
            let ok = !v.is_empty()
                && v.len() <= max_digits
                && v.bytes().all(|b| b.is_ascii_digit())
                && (v == "0" || !v.starts_with('0'));
            if ok { Ok(()) } else { Err(err) }
        }
        (ValueClass::PositiveUint(max_digits), Some(v)) => {
            let ok = !v.is_empty()
                && v.len() <= max_digits
                && !v.starts_with('0')
                && v.bytes().all(|b| b.is_ascii_digit());
            if ok { Ok(()) } else { Err(err) }
        }
        (ValueClass::Hex(n), Some(v)) => {
            if v.len() == 2 * n && is_lower_hex(v) {
                Ok(())
            } else {
                Err(err)
            }
        }
        (ValueClass::HexUpTo(n), Some(v)) => {
            let ok =
                !v.is_empty() && v.len().is_multiple_of(2) && v.len() <= 2 * n && is_lower_hex(v);
            if ok { Ok(()) } else { Err(err) }
        }
        (ValueClass::Chars(max_len, extra), Some(v)) => {
            let ok = !v.is_empty()
                && v.len() <= max_len
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b));
            if ok { Ok(()) } else { Err(err) }
        }
        (ValueClass::Url, Some(v)) => {
            if valid_cmdline_url(v) {
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

fn valid_cmdline_url(v: &str) -> bool {
    if v.len() > 256 {
        return false;
    }
    if let Some(rest) = v.strip_prefix("vsock://") {
        let Some((cid, port)) = rest.split_once(':') else {
            return false;
        };
        let digits =
            |s: &str| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit());
        return digits(cid) && digits(port);
    }
    if let Some(rest) = v.strip_prefix("https://") {
        return !rest.is_empty()
            && !rest.starts_with('/')
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:/-_".contains(&b));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c";
    const EP: &str = "3130302e36342e302e31303a37343433"; // 100.64.0.10:7443
    const ROOT: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

    fn valid_v2_cmdline() -> String {
        format!(
            "ro quiet console=ttyS0,115200 panic=1 panic_on_oops=1 ds=nocloud \
             dm-verity.root={ROOT} boot=hippius-golden systemd.import_credentials=no \
             hippius.lifecycle_key_path=/run/hippius/lifecycle.key hippius.disk_gb=40 \
             hippius.vm_id=vm-1 hippius.lease_id=lease-1 hippius.vm_generation=1 \
             hippius.vali_url=vsock://2:19266 hippius.kbs_url=vsock://2:19266 \
             hippius.node_id={ROOT} hippius.resource_class=small hippius.family_id=742d636b \
             hippius.validator_id=686970706975732d76616c692d7631 hippius.validator_nonce={ROOT} \
             hippius.telemetry_epoch=42 hippius.eol_nonce={ROOT} \
             hippius.attest_resources=1 accept_memory=eager hippius.rootfs_sha256={ROOT} \
             hippius.key_mode=customer hippius.guardian_pk={PK} hippius.guardian_ep={EP}"
        )
    }

    #[test]
    fn endpoint_and_guardian_binding_match_wire_spec() {
        for canonical in [
            "100.64.3.7:7443",
            "guardian.example.cc:7443",
            "[2001:db8::7]:7443",
        ] {
            let ep = GuardianEndpoint::parse(canonical).unwrap();
            assert_eq!(ep.to_wire(), canonical);
            let tok = encode_guardian_ep_token(&ep);
            let cmd = format!(
                "hippius.key_mode=customer hippius.guardian_pk={PK} hippius.guardian_ep={tok}"
            );
            let b = GuardianBinding::from_cmdline(&cmd).unwrap().unwrap();
            assert_eq!(b.mode, KeyMode::Customer);
            assert_eq!(b.endpoint, ep);
        }

        // Non-canonical endpoints rejected.
        for bad_ep in [
            "",
            "100.64.3.7",
            "100.64.3.7:0",
            "100.64.3.7:07443",
            "100.64.3.7:+80",
            "100.64.3.7:99999",
            "1.2.3:80",
            "01.2.3.4:80",
            "UPPER.example.com:80",
            "-bad.example.com:80",
            "bad-.example.com:80",
            "host.123:80",
            ":80",
            &format!("{}.com:80", "a".repeat(251)),
            "[2001:0db8::1]:80",
            "[2001:DB8::1]:80",
            "[2001:db8::1]",
            "[2001:db8::1]x:80",
            "[not-ipv6]:80",
        ] {
            assert_eq!(
                GuardianEndpoint::parse(bad_ep),
                Err(CmdlineError::BadGuardianEp),
                "{bad_ep}"
            );
        }

        assert_eq!(GuardianBinding::from_cmdline("ro quiet").unwrap(), None);
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode=hippius\n").unwrap(),
            None
        );
        verify_guardian_binding_error_classifiers();
    }

    fn verify_guardian_binding_error_classifiers() {
        assert_eq!(
            GuardianBinding::from_cmdline(&format!("hippius.guardian_pk={PK}")),
            Err(CmdlineError::OrphanGuardianToken)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode=customer\t"),
            Err(CmdlineError::NonPrintable)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode=customer a=\"b\""),
            Err(CmdlineError::Quoted)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode=customer url=http://evil"),
            Err(CmdlineError::CloudInitDirective)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key-mode=customer"),
            Err(CmdlineError::LookalikeToken)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode=customer hippius.key_mode=customer"),
            Err(CmdlineError::DuplicateToken)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode="),
            Err(CmdlineError::EmptyToken)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode"),
            Err(CmdlineError::EmptyToken)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode=unknown"),
            Err(CmdlineError::UnknownMode)
        );
        assert_eq!(
            GuardianBinding::from_cmdline("hippius.key_mode=split"),
            Err(CmdlineError::MissingGuardianPk)
        );
        assert_eq!(
            GuardianBinding::from_cmdline(&format!(
                "hippius.key_mode=split hippius.guardian_pk={PK}"
            )),
            Err(CmdlineError::MissingGuardianEp)
        );
        assert_eq!(
            GuardianBinding::from_cmdline(&format!(
                "hippius.key_mode=split hippius.guardian_pk=abcd hippius.guardian_ep={EP}"
            )),
            Err(CmdlineError::BadGuardianPk)
        );
        assert_eq!(
            GuardianBinding::from_cmdline(&format!(
                "hippius.key_mode=split hippius.guardian_pk={PK} hippius.guardian_ep=00"
            )),
            Err(CmdlineError::BadGuardianEp)
        );
        assert_eq!(
            GuardianBinding::from_cmdline(&format!(
                "hippius.key_mode=split hippius.guardian_pk={PK} hippius.guardian_ep=123"
            )),
            Err(CmdlineError::BadGuardianEp)
        );
        // Non-canonical hex (valid UTF-8 of "100.64.0.10:07443") rejected by parse_guardian_ep_token.
        let non_canon_hex = hex(b"100.64.0.10:07443");
        assert_eq!(
            GuardianBinding::from_cmdline(&format!(
                "hippius.key_mode=split hippius.guardian_pk={PK} hippius.guardian_ep={non_canon_hex}"
            )),
            Err(CmdlineError::BadGuardianEp)
        );
    }

    #[test]
    fn closed_grammar_v2_accepts_golden_launches_and_rejects_every_attack() {
        let base = valid_v2_cmdline();
        let parsed = parse_closed_cmdline_v2(&base).unwrap();
        assert_eq!(parsed.vm_id, "vm-1");
        assert_eq!(parsed.verity_root, [0xa1; 32]);
        assert_eq!(parsed.binding.mode, KeyMode::Customer);

        // Also accepts https URLs, root=/dev/vdb, ia32_emulation=0, sysctl.kernel.sysrq=0, telemetry_epoch=0.
        let alt = base
            .replace(
                "hippius.kbs_url=vsock://2:19266",
                "hippius.kbs_url=https://kbs.hippius.com:8443/v1",
            )
            .replace("hippius.telemetry_epoch=42", "hippius.telemetry_epoch=0")
            + &format!(
                " root=/dev/vdb ia32_emulation=0 sysctl.kernel.sysrq=0 \
                 hippius.userdata_sha256={0} hippius.sandbox_nonce={1} hippius.sandbox_owner_pk={2}",
                "b2".repeat(32),
                "c3".repeat(32),
                "d4".repeat(32),
            );
        let parsed_v3 = parse_closed_cmdline_v2(&alt).unwrap();
        assert_eq!(
            parsed_v3.userdata_sha256.as_deref(),
            Some("b2".repeat(32).as_str())
        );

        // Every confidential sandbox resource class (`sandbox-nano`..`sandbox-large`) passes grammar v2/v3.
        for sbx_class in SANDBOX_RESOURCE_CLASSES {
            let sbx_cmd = base.replace(
                "hippius.resource_class=small",
                &format!("hippius.resource_class={sbx_class}"),
            );
            assert!(parse_closed_cmdline_v2(&sbx_cmd).is_ok(), "{sbx_class}");
        }

        // Bounds, non-printable, quotes.
        assert_eq!(
            parse_closed_cmdline_v2(""),
            Err(GrammarV2Error::LengthOutOfBounds)
        );
        assert_eq!(
            parse_closed_cmdline_v2(&format!("{base} {}", "a".repeat(2040))),
            Err(GrammarV2Error::LengthOutOfBounds)
        );
        assert_eq!(
            parse_closed_cmdline_v2(&format!("{base}\t")),
            Err(GrammarV2Error::NotPrintable)
        );
        assert_eq!(
            parse_closed_cmdline_v2(&format!("{base} a=\"1\"")),
            Err(GrammarV2Error::Quoted)
        );

        // Cloud-init injections (case-insensitive cc:/end_cc, url=, ds=, ci.*).
        for ci in [
            "cc:runcmd",
            "hippius.lease_id=ACC:x",
            "hippius.lease_id=END_CC",
            "url=http://evil",
            "url",
            "cloud-config-url=http://evil",
            "network-config=e30",
            "ci.ds=Ec2",
            "ds=Ec2",
            "ds",
        ] {
            let err = parse_closed_cmdline_v2(&format!("{base} {ci}")).unwrap_err();
            assert_eq!(err, GrammarV2Error::CloudInitDirective, "{ci}");
            assert!(err.is_policy_violation());
        }

        // Escape hatches, unknown keys, lookalikes, duplicates.
        for esc in [
            "init=/bin/sh",
            "rd.break",
            "single",
            "systemd.debug-shell",
            "--",
        ] {
            let err = parse_closed_cmdline_v2(&format!("{base} {esc}")).unwrap_err();
            assert!(matches!(err, GrammarV2Error::Forbidden(_)), "{esc}");
        }
        assert_eq!(KeyMode::Hippius.as_wire(), "hippius");
        assert_eq!(lower_hex_nibble(b'Z'), None);
        assert!(matches!(
            parse_closed_cmdline_v2(&format!("{base} foo=bar")),
            Err(GrammarV2Error::Unknown(_))
        ));
        assert!(matches!(
            parse_closed_cmdline_v2(&base.replace("hippius.vm_id=vm-1", "hippius.vm-id=vm-1")),
            Err(GrammarV2Error::Unknown(_))
        ));
        assert!(matches!(
            parse_closed_cmdline_v2(&format!("{base} ro")),
            Err(GrammarV2Error::Duplicate(_))
        ));

        // Bad values (panic=0, systemd.import_credentials=yes, bad urls, bad hex, flag=1).
        let panic_zero = parse_closed_cmdline_v2(&base.replace("panic=1", "panic=0")).unwrap_err();
        assert_eq!(panic_zero, GrammarV2Error::BadValue("panic"));
        assert!(panic_zero.is_policy_violation());

        let cred_yes = parse_closed_cmdline_v2(&base.replace(
            "systemd.import_credentials=no",
            "systemd.import_credentials=yes",
        ))
        .unwrap_err();
        assert_eq!(
            cred_yes,
            GrammarV2Error::BadValue("systemd.import_credentials")
        );
        assert!(cred_yes.is_policy_violation());
        verify_closed_grammar_v2_value_and_missing_errors(&base);
    }

    fn verify_closed_grammar_v2_value_and_missing_errors(base: &str) {
        for (from, to) in [
            ("ro ", "ro=1 "),
            ("panic=1", "panic="),
            ("hippius.disk_gb=40", "hippius.disk_gb=040"),
            ("dm-verity.root=", "dm-verity.root=00"),
            ("hippius.family_id=742d636b", "hippius.family_id=742"),
            ("console=ttyS0,115200", "console=tty$0"),
            (
                "hippius.vali_url=vsock://2:19266",
                "hippius.vali_url=http://plain",
            ),
            (
                "hippius.vali_url=vsock://2:19266",
                "hippius.vali_url=vsock://2",
            ),
            (
                "hippius.vali_url=vsock://2:19266",
                "hippius.vali_url=https:///bad",
            ),
            (
                "hippius.vali_url=vsock://2:19266",
                &format!("hippius.vali_url=https://{}", "a".repeat(260)),
            ),
        ] {
            let err = parse_closed_cmdline_v2(&base.replace(from, to)).unwrap_err();
            assert!(matches!(err, GrammarV2Error::BadValue(_)), "{to}");
        }

        // Missing required tokens and M0 / bad binding.
        let no_cred = parse_closed_cmdline_v2(&base.replace(" systemd.import_credentials=no", ""))
            .unwrap_err();
        assert_eq!(
            no_cred,
            GrammarV2Error::Missing("systemd.import_credentials")
        );
        assert!(no_cred.is_policy_violation());

        let no_lc = parse_closed_cmdline_v2(
            &base.replace(" hippius.lifecycle_key_path=/run/hippius/lifecycle.key", ""),
        )
        .unwrap_err();
        assert_eq!(no_lc, GrammarV2Error::Missing("hippius.lifecycle_key_path"));
        assert!(!no_lc.is_policy_violation());

        let m0 = base
            .replace(" hippius.key_mode=customer", " hippius.key_mode=hippius")
            .replace(&format!(" hippius.guardian_pk={PK}"), "")
            .replace(&format!(" hippius.guardian_ep={EP}"), "");
        assert_eq!(parse_closed_cmdline_v2(&m0), Err(GrammarV2Error::NoBinding));

        let bad_bind = base.replace(PK, "00");
        assert!(matches!(
            parse_closed_cmdline_v2(&bad_bind),
            Err(GrammarV2Error::Binding(CmdlineError::BadGuardianPk))
        ));
    }
}
