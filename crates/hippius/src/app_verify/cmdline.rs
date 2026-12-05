//! Verifier-owned measured-cmdline template v1 and customer-keys guardian cmdline grammar.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::grammar::is_hex64;

/// Template version implemented by this verifier.
pub(crate) const TEMPLATE_V: u32 = 1;

/// Maximum measured cmdline length (`2047 - "initrd=initrd ".len()`).
pub(crate) const MAX_MEASURED_CMDLINE_LEN: usize = 2033;

/// Maximum vCPU count accepted in an attestation document.
pub(crate) const MAX_VCPUS: u32 = 512;

/// Maximum SNP attestation report byte length accepted in an evidence/quote envelope.
pub(crate) const MAX_SNP_REPORT_LEN: usize = 4096;

const VERITY_ROOT_KEY: &str = "dm-verity.root";
const COMPOSE_SHA256_KEY: &str = "hippius.compose_sha256";
const APP_KEY: &str = "hippius.app";
const VM_ID_KEY: &str = "hippius.vm_id";

const FIXED: &[(&str, &str)] = &[
    ("console", "ttyS0,115200"),
    ("boot", "hippius-golden"),
    (VERITY_ROOT_KEY, "<manifest>"),
    ("systemd.import_credentials", "no"),
    (APP_KEY, "v1"),
    ("hippius.lifecycle_key_path", "/run/hippius/lifecycle.key"),
    ("ia32_emulation", "0"),
    ("sysctl.kernel.sysrq", "0"),
];

#[derive(Clone, Copy, Debug)]
enum Pattern {
    Hex64,
    HexBytes,
    Decimal,
    VmId,
    LeaseId,
    FlavorSlug,
    HostVsock,
    Dedicated,
    Literal(&'static str),
    CustomerKeys,
}

const PER_VM: &[(&str, Pattern, bool)] = &[
    (COMPOSE_SHA256_KEY, Pattern::Hex64, true),
    (VM_ID_KEY, Pattern::VmId, true),
    ("hippius.lease_id", Pattern::LeaseId, true),
    ("hippius.vm_generation", Pattern::Decimal, false),
    ("hippius.disk_gb", Pattern::Decimal, false),
    ("hippius.telemetry_epoch", Pattern::Decimal, false),
    ("hippius.node_id", Pattern::Hex64, false),
    ("hippius.validator_id", Pattern::HexBytes, false),
    ("hippius.validator_nonce", Pattern::Hex64, false),
    ("hippius.eol_nonce", Pattern::Hex64, false),
    ("hippius.family_id", Pattern::HexBytes, false),
    ("hippius.resource_class", Pattern::FlavorSlug, false),
    ("hippius.vali_url", Pattern::HostVsock, false),
    ("hippius.kbs_url", Pattern::HostVsock, false),
    ("hippius.dedicated", Pattern::Dedicated, false),
    ("hippius.key_mode", Pattern::CustomerKeys, false),
    ("hippius.guardian_pk", Pattern::CustomerKeys, false),
    ("hippius.guardian_ep", Pattern::CustomerKeys, false),
    ("hippius.attest_resources", Pattern::Literal("1"), false),
    ("accept_memory", Pattern::Literal("eager"), false),
    ("hippius.rootfs_sha256", Pattern::Hex64, false),
];

const DENYLIST_KEYS: &[&str] = &[
    "init",
    "rdinit",
    "break",
    "single",
    "emergency",
    "rescue",
    "S",
    "1",
    "debug",
    "earlyprintk",
    "sysrq_always_enabled",
    "module_blacklist",
    "nokaslr",
    "mem_encrypt",
    "acpi",
    "efi",
];

const DENYLIST_PREFIXES: &[&str] = &["rd.", "systemd.", "sysctl.", "modprobe.", "acpi_", "iommu"];
const DENYLIST_EXEMPT: &[&str] = &["systemd.import_credentials", "sysctl.kernel.sysrq"];
const DENYLIST_SUFFIXES: &[&str] = &["_iommu"];

fn normalize_key(key: &str) -> String {
    key.replace('-', "_")
}

fn is_denylisted(key: &str) -> bool {
    let norm = normalize_key(key);
    let k = norm.as_str();
    !DENYLIST_EXEMPT.contains(&k)
        && (DENYLIST_KEYS.contains(&k)
            || DENYLIST_PREFIXES.iter().any(|p| k.starts_with(p))
            || DENYLIST_SUFFIXES.iter().any(|s| k.ends_with(s)))
}

/// Accepted measured app cmdline tokens.
#[derive(Debug)]
pub(crate) struct AppCmdline {
    pub(crate) compose_sha256: String,
    pub(crate) vm_id: String,
}

/// Extracts the single `dm-verity.root` token value from a cmdline.
pub(crate) fn verity_root_of(cmdline: &str) -> Option<&str> {
    let mut roots = cmdline
        .split(' ')
        .filter_map(|t| t.strip_prefix("dm-verity.root="));
    let first = roots.next()?;
    roots.next().is_none().then_some(first)
}

fn matches_pattern(p: Pattern, v: &str) -> bool {
    let b = v.as_bytes();
    let lower_hex = |c: &u8| matches!(c, b'0'..=b'9' | b'a'..=b'f');
    match p {
        Pattern::Hex64 => is_hex64(v),
        Pattern::HexBytes => {
            !b.is_empty() && b.len().is_multiple_of(2) && b.len() <= 256 && b.iter().all(lower_hex)
        }
        Pattern::Decimal => !b.is_empty() && b.len() <= 20 && b.iter().all(u8::is_ascii_digit),
        Pattern::VmId => {
            !b.is_empty()
                && b.len() <= 64
                && b.iter()
                    .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        }
        Pattern::LeaseId => {
            !b.is_empty()
                && b.len() <= 256
                && b.iter()
                    .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        }
        Pattern::FlavorSlug => {
            b.len() <= 32
                && !v.is_empty()
                && v.split('-').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                })
        }
        Pattern::HostVsock => v.strip_prefix("vsock://2:").is_some_and(|port| {
            (1..=5).contains(&port.len())
                && port.bytes().all(|c| c.is_ascii_digit())
                && port.parse::<u32>().is_ok_and(|p| (1..=65_535).contains(&p))
        }),
        Pattern::Dedicated => is_dedicated(v),
        Pattern::Literal(lit) => v == lit,
        Pattern::CustomerKeys => !v.is_empty(),
    }
}

fn is_dedicated(v: &str) -> bool {
    let entries: Vec<&str> = v.split(',').collect();
    if entries.len() > 8 {
        return false;
    }
    let mut slots = Vec::new();
    for entry in entries {
        let parts: Vec<&str> = entry.split(':').collect();
        let (slot, size) = match parts.as_slice() {
            [s, g] | [s, g, "i"] => (*s, *g),
            _ => return false,
        };
        let Some(idx) = slot.strip_prefix('x') else {
            return false;
        };
        let idx_ok = !idx.is_empty()
            && idx.len() <= 2
            && idx.bytes().all(|c| c.is_ascii_digit())
            && (idx.len() == 1 || !idx.starts_with('0'))
            && idx.parse::<u32>().is_ok_and(|n| n < 24);
        let size_ok = !size.is_empty()
            && size.bytes().all(|c| c.is_ascii_digit())
            && !size.starts_with('0')
            && size
                .parse::<u64>()
                .is_ok_and(|g| (1000..=1_048_576).contains(&g));
        if !idx_ok || !size_ok || slots.contains(&slot) {
            return false;
        }
        slots.push(slot);
    }
    true
}

/// Validates the customer-keys guardian tokens (`hippius.key_mode`, `hippius.guardian_pk`,
/// `hippius.guardian_ep`) on an already printable, unquoted, single-space cmdline.
fn check_customer_keys(
    cmdline: &str,
    tokens: &BTreeMap<String, String>,
) -> Result<(), &'static str> {
    let mode = tokens.get("hippius.key_mode").map(String::as_str);
    let pk = tokens.get("hippius.guardian_pk").map(String::as_str);
    let ep = tokens.get("hippius.guardian_ep").map(String::as_str);
    if mode.is_none() && pk.is_none() && ep.is_none() {
        return Ok(());
    }
    if cmdline.contains("cc:") || cmdline.contains("end_cc") {
        return Err("guardian-cmdline-cloud-init-directive");
    }
    match mode.unwrap_or("hippius") {
        "hippius" => {
            if pk.is_some() || ep.is_some() {
                return Err("guardian-cmdline-orphan-guardian-token");
            }
            Ok(())
        }
        "split" | "customer" => {
            let pk = pk.ok_or("guardian-cmdline-missing-guardian-pk")?;
            let ep = ep.ok_or("guardian-cmdline-missing-guardian-ep")?;
            if !is_hex64(pk) {
                return Err("guardian-cmdline-bad-guardian-pk");
            }
            if !valid_guardian_ep_hex(ep) {
                return Err("guardian-cmdline-bad-guardian-ep");
            }
            Ok(())
        }
        _ => Err("guardian-cmdline-unknown-mode"),
    }
}

fn valid_guardian_ep_hex(hex_str: &str) -> bool {
    const MAX_EP_LEN: usize = 259;
    let b = hex_str.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) || b.len() > 2 * MAX_EP_LEN {
        return false;
    }
    let mut raw = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let (Some(hi), Some(lo)) = (nibble(pair[0]), nibble(pair[1])) else {
            return false;
        };
        raw.push((hi << 4) | lo);
    }
    let Ok(ep) = std::str::from_utf8(&raw) else {
        return false;
    };
    is_canonical_endpoint(ep)
}

fn is_canonical_endpoint(s: &str) -> bool {
    let (host_ok, port) = if let Some(rest) = s.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once("]:") else {
            return false;
        };
        let ok = inner
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f' | b':' | b'.'))
            && inner
                .parse::<Ipv6Addr>()
                .is_ok_and(|addr| addr.to_string() == inner);
        (ok, after)
    } else {
        let Some((host, port)) = s.rsplit_once(':') else {
            return false;
        };
        (is_canonical_host_or_ipv4(host), port)
    };
    host_ok
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn is_canonical_host_or_ipv4(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return host
            .parse::<Ipv4Addr>()
            .is_ok_and(|addr| addr.to_string() == host);
    }
    let mut last = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        last = label;
    }
    !last.bytes().all(|b| b.is_ascii_digit())
}

/// Checks `cmdline` against measured-cmdline template `template_v` and `verity_root`.
pub(crate) fn check(
    cmdline: &str,
    template_v: u32,
    verity_root: &str,
) -> Result<AppCmdline, String> {
    if template_v != TEMPLATE_V {
        return Err(format!(
            "cmdline-template-version: template v{template_v} (this table is v{TEMPLATE_V})"
        ));
    }
    if let Some(b) = cmdline.bytes().find(|&b| !(0x20..=0x7e).contains(&b)) {
        return Err(format!("cmdline-non-printable: byte 0x{b:02x}"));
    }
    if cmdline.contains('"') {
        return Err("cmdline-quote: a measured app cmdline carries no quotes".to_owned());
    }
    if cmdline.is_empty()
        || cmdline.starts_with(' ')
        || cmdline.ends_with(' ')
        || cmdline.contains("  ")
    {
        return Err(
            "cmdline-spacing: tokens are separated by exactly one space, none leading or trailing"
                .to_owned(),
        );
    }
    if cmdline.len() > MAX_MEASURED_CMDLINE_LEN {
        return Err(format!(
            "cmdline-too-long: {} bytes > {MAX_MEASURED_CMDLINE_LEN}",
            cmdline.len()
        ));
    }
    let mut tokens = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for tok in cmdline.split(' ') {
        let (key, value) = match tok.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (tok, None),
        };
        let norm = normalize_key(key);
        if !seen.insert(norm.clone()) {
            return Err(format!("cmdline-duplicate-key: `{key}`"));
        }
        if is_denylisted(key) {
            return Err(format!("cmdline-denylisted: `{key}`"));
        }
        if let Some((k, fixed)) = FIXED.iter().find(|(k, _)| normalize_key(k) == norm) {
            if key != *k {
                return Err(format!(
                    "cmdline-fixed-value: `{key}` must be spelled `{k}`"
                ));
            }
            if key == VERITY_ROOT_KEY {
                if value != Some(verity_root) {
                    return Err(
                        "cmdline-verity-root: `dm-verity.root` is not the manifest's verity root"
                            .to_owned(),
                    );
                }
            } else if value != Some(*fixed) {
                return Err(format!(
                    "cmdline-fixed-value: `{key}` must be `{key}={fixed}`"
                ));
            }
        } else if let Some((k, pat, _)) = PER_VM.iter().find(|(k, _, _)| normalize_key(k) == norm) {
            if key != *k {
                return Err(format!("cmdline-value: `{key}` must be spelled `{k}`"));
            }
            if !value.is_some_and(|v| matches_pattern(*pat, v)) {
                return Err(format!("cmdline-value: `{key}` value out of its pattern"));
            }
        } else {
            return Err(format!("cmdline-foreign: `{key}` is not in template v1"));
        }
        tokens.insert(key.to_owned(), value.unwrap_or("").to_owned());
    }
    for (k, _) in FIXED {
        if !tokens.contains_key(*k) {
            return Err(format!("cmdline-fixed-missing: `{k}`"));
        }
    }
    for (k, _, required) in PER_VM {
        if *required && !tokens.contains_key(*k) {
            return Err(format!("cmdline-required-missing: `{k}`"));
        }
    }
    check_customer_keys(cmdline, &tokens).map_err(|why| format!("cmdline-customer-keys: {why}"))?;
    Ok(AppCmdline {
        compose_sha256: tokens.remove(COMPOSE_SHA256_KEY).unwrap_or_default(),
        vm_id: tokens.remove(VM_ID_KEY).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::hex;

    const ROOT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    pub(crate) fn base_cmdline(verity_root: &str, compose_sha256: &str, vm_id: &str) -> String {
        format!(
            "console=ttyS0,115200 boot=hippius-golden dm-verity.root={verity_root} \
             systemd.import_credentials=no hippius.app=v1 \
             hippius.lifecycle_key_path=/run/hippius/lifecycle.key ia32_emulation=0 \
             sysctl.kernel.sysrq=0 hippius.compose_sha256={compose_sha256} \
             hippius.vm_id={vm_id} hippius.lease_id=lease-1"
        )
    }

    #[test]
    fn accepts_valid_tokens_and_rejects_every_template_violation() {
        let base = base_cmdline(ROOT, SHA, "vm-1");
        assert_eq!(verity_root_of(&base), Some(ROOT));
        assert_eq!(verity_root_of("console=ttyS0"), None);
        let parsed = check(&base, 1, ROOT).unwrap();
        assert_eq!(parsed.compose_sha256, SHA);
        assert_eq!(parsed.vm_id, "vm-1");

        // Optional per-VM patterns: HexBytes, Decimal, FlavorSlug, HostVsock, Dedicated, Literal, CustomerKeys.
        let ep_v4 = hex(b"203.0.113.1:443");
        let ep_v6 = hex(b"[2001:db8::1]:8443");
        let ep_dns = hex(b"guardian.example.com:443");
        for extra in [
            format!(
                "{base} hippius.validator_id=0102 hippius.disk_gb=50 hippius.resource_class=small-1 \
                 hippius.vali_url=vsock://2:4000 hippius.dedicated=x0:1000,x2:2000:i \
                 accept_memory=eager hippius.key_mode=hippius"
            ),
            format!(
                "{base} hippius.key_mode=split hippius.guardian_pk={SHA} hippius.guardian_ep={ep_v4}"
            ),
            format!(
                "{base} hippius.key_mode=customer hippius.guardian_pk={SHA} hippius.guardian_ep={ep_v6}"
            ),
            format!(
                "{base} hippius.key_mode=split hippius.guardian_pk={SHA} hippius.guardian_ep={ep_dns}"
            ),
        ] {
            assert!(check(&extra, 1, ROOT).is_ok(), "{extra}");
        }

        // Template version, non-printable, quote, spacing, too long.
        assert!(
            check(&base, 2, ROOT)
                .unwrap_err()
                .starts_with("cmdline-template-version")
        );
        assert!(
            check(&format!("{base}\t"), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-non-printable")
        );
        assert!(
            check(&format!("{base} a=\"b\""), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-quote")
        );
        assert!(
            check(&format!(" {base}"), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-spacing")
        );
        assert!(
            check(
                &format!("{base} hippius.lease_id={}", "a".repeat(2000)),
                1,
                ROOT
            )
            .unwrap_err()
            .starts_with("cmdline-too-long")
        );
    }

    #[test]
    fn rejects_duplicate_denylisted_and_missing_tokens() {
        let base = base_cmdline(ROOT, SHA, "vm-1");
        assert!(
            check(&format!("{base} boot=hippius-golden"), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-duplicate-key")
        );
        assert!(
            check(&format!("{base} init=/bin/sh"), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-denylisted")
        );
        assert!(
            check(&format!("{base} amd_iommu=off"), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-denylisted")
        );
        assert!(
            check(
                &base.replace("ia32_emulation=0", "ia32-emulation=0"),
                1,
                ROOT
            )
            .unwrap_err()
            .starts_with("cmdline-fixed-value")
        );
        assert!(
            check(
                &base.replace("ia32_emulation=0", "ia32_emulation=1"),
                1,
                ROOT
            )
            .unwrap_err()
            .starts_with("cmdline-fixed-value")
        );
        assert!(
            check(&base, 1, SHA)
                .unwrap_err()
                .starts_with("cmdline-verity-root")
        );
        assert!(
            check(
                &base.replace("hippius.vm_id=vm-1", "hippius.vm-id=vm-1"),
                1,
                ROOT
            )
            .unwrap_err()
            .starts_with("cmdline-value")
        );
        assert!(
            check(&base.replace("vm-1", "VM_1"), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-value")
        );
        assert!(
            check(&format!("{base} quiet"), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-foreign")
        );
        assert!(
            check(&base.replace(" ia32_emulation=0", ""), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-fixed-missing")
        );
        assert!(
            check(&base.replace(" hippius.lease_id=lease-1", ""), 1, ROOT)
                .unwrap_err()
                .starts_with("cmdline-required-missing")
        );
    }

    #[test]
    fn dedicated_and_customer_keys_edge_cases() {
        let base = base_cmdline(ROOT, SHA, "vm-1");
        let ep_v4 = hex(b"203.0.113.1:443");
        for bad_ded in ["a,b,c,d,e,f,g,h,i", "x0", "y0:1000", "x01:1000", "x0:500"] {
            assert!(!is_dedicated(bad_ded), "{bad_ded}");
        }
        for bad_ck in [
            format!("{base} hippius.key_mode=cc:"),
            format!("{base} hippius.key_mode=end_cc"),
            format!("{base} hippius.guardian_pk={SHA}"),
            format!("{base} hippius.key_mode=other"),
            format!("{base} hippius.key_mode=split"),
            format!("{base} hippius.key_mode=split hippius.guardian_pk={SHA}"),
            format!(
                "{base} hippius.key_mode=split hippius.guardian_pk=abcd hippius.guardian_ep={ep_v4}"
            ),
            format!(
                "{base} hippius.key_mode=split hippius.guardian_pk={SHA} hippius.guardian_ep=zz"
            ),
            format!(
                "{base} hippius.key_mode=split hippius.guardian_pk={SHA} hippius.guardian_ep=abc"
            ),
            format!(
                "{base} hippius.key_mode=split hippius.guardian_pk={SHA} hippius.guardian_ep=ff"
            ),
        ] {
            assert!(check(&bad_ck, 1, ROOT).is_err(), "{bad_ck}");
        }
        for bad_ep in [
            "[2001:db8::1]",
            "host",
            "",
            ":443",
            "1.2.3:443",
            "-bad.com:443",
            "host.123:443",
            "host.com:0443",
        ] {
            assert!(!is_canonical_endpoint(bad_ep), "{bad_ep}");
        }
    }
}
