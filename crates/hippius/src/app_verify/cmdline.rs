//! Verifier-owned measured-cmdline template v1 for App Engine (`hippius.app=v1`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use super::grammar::is_hex64;

/// Template version implemented by this verifier.
pub(crate) const TEMPLATE_V: u32 = 1;

/// Maximum measured cmdline length (`2047 - "initrd=initrd ".len()`).
pub(crate) const MAX_MEASURED_CMDLINE_LEN: usize = 2033;

/// Maximum vCPU count accepted in an attestation document.
pub(crate) const MAX_VCPUS: u32 = 512;

/// Maximum SNP attestation report byte length accepted in an evidence/quote envelope.
pub(crate) const MAX_SNP_REPORT_LEN: usize = 4096;

/// Canonical host vsock relay endpoint emitted by `vali` for KBS and lifecycle calls.
pub(crate) const CANONICAL_HOST_VSOCK_URL: &str = "vsock://2:19266";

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
    Literal(&'static str),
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
    (
        "hippius.vali_url",
        Pattern::Literal(CANONICAL_HOST_VSOCK_URL),
        false,
    ),
    (
        "hippius.kbs_url",
        Pattern::Literal(CANONICAL_HOST_VSOCK_URL),
        false,
    ),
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
        Pattern::Literal(lit) => v == lit,
    }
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

        // Optional per-VM patterns: HexBytes, Decimal, FlavorSlug, canonical HostVsock, Literal.
        let valid = format!(
            "{base} hippius.validator_id=0102 hippius.disk_gb=50 hippius.resource_class=small-1 \
             hippius.vali_url=vsock://2:19266 hippius.kbs_url=vsock://2:19266 \
             accept_memory=eager hippius.attest_resources=1 hippius.rootfs_sha256={SHA}"
        );
        assert!(check(&valid, 1, ROOT).is_ok());
        for sbx_class in crate::seal::grammar::SANDBOX_RESOURCE_CLASSES {
            let sbx_valid = valid.replace(
                "hippius.resource_class=small-1",
                &format!("hippius.resource_class={sbx_class}"),
            );
            assert!(check(&sbx_valid, 1, ROOT).is_ok(), "{sbx_class}");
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
    fn refuses_customer_keys_dedicated_disks_and_non_canonical_vsock_ports() {
        let base = base_cmdline(ROOT, SHA, "vm-1");
        let ep_v4 = hex(b"203.0.113.1:443");
        for refused in [
            format!("{base} hippius.key_mode=hippius"),
            format!(
                "{base} hippius.key_mode=customer hippius.guardian_pk={SHA} hippius.guardian_ep={ep_v4}"
            ),
            format!(
                "{base} hippius.key_mode=split hippius.guardian_pk={SHA} hippius.guardian_ep={ep_v4}"
            ),
            format!("{base} hippius.guardian_pk={SHA}"),
            format!("{base} hippius.guardian_ep={ep_v4}"),
            format!("{base} hippius.dedicated=x0:1000"),
            format!("{base} hippius.kbs_url=vsock://2:4000"),
            format!("{base} hippius.vali_url=vsock://2:19271"),
            format!("{base} hippius.kbs_url=https://kbs.example"),
        ] {
            assert!(check(&refused, 1, ROOT).is_err());
        }
    }
}
