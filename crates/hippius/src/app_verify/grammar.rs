//! Compose grammar v1 over the restricted-YAML tree: allowlist semantics, `x-hippius`
//! configuration (`logs`, `secrets`, `secrets_source`, `owner_keys`, `tls`, `guest_socket`),
//! service validation, topological `depends_on` cycle/complexity checks, and pinned image rules.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use ed25519_dalek::VerifyingKey;
use sha2::{Digest as _, Sha256};

use crate::encode::hex;

use super::yaml::{MAX_INT, Node, parse_yaml};

/// Grammar version required in `x-hippius.version`.
pub const GRAMMAR_V: u64 = 1;
/// Runner override transform version (`Observation.transform_v`, `Manifest.runner.transform`).
pub const TRANSFORM_V: u64 = 1;
/// Compose project name always used by the runner.
pub const PROJECT_NAME: &str = "app";
/// Host TCP ports reserved for the runner (`:9080`, `:9443`) and `WireGuard` (`:51820`).
pub const RESERVED_PORTS: [u16; 3] = [9080, 9443, 51820];
/// Container platform pulled by the runner.
pub const PLATFORM: &str = "linux/amd64";
/// Maximum service count accepted in a compose file.
pub const MAX_SERVICES: usize = 64;
/// Maximum `depends_on` path count across all services.
pub const MAX_DEPENDS_ON_PATHS: u64 = 10_000;

/// Accepted top-level compose keys.
pub const TOP_LEVEL_KEYS: [&str; 4] = ["services", "volumes", "networks", "x-hippius"];

/// Accepted keys under `services.<name>`.
pub const SERVICE_KEYS: [&str; 28] = [
    "image",
    "command",
    "entrypoint",
    "environment",
    "ports",
    "expose",
    "volumes",
    "tmpfs",
    "depends_on",
    "restart",
    "healthcheck",
    "working_dir",
    "user",
    "read_only",
    "init",
    "cap_drop",
    "ulimits",
    "mem_limit",
    "cpus",
    "pids_limit",
    "shm_size",
    "stop_signal",
    "stop_grace_period",
    "labels",
    "hostname",
    "networks",
    "extra_hosts",
    "secrets",
];

/// Accepted keys under `x-hippius`.
pub const X_HIPPIUS_KEYS: [&str; 10] = [
    "version",
    "secrets",
    "secrets_source",
    "secrets_persistence",
    "logs",
    "owner_keys",
    "publish_compose",
    "upgrade_from",
    "tls",
    "guest_socket",
];

/// Reserved secret name holding the 32-byte master seed for `/v1/derive-key`.
pub const APP_MASTER_SEED: &str = "APP_MASTER_SEED";
/// Container mount target of the per-service workload guest socket.
pub const GUEST_SOCKET_TARGET: &str = "/run/hippius/guest.sock";
/// Runner host directory holding `<service>/guest.sock`.
pub const GUEST_SOCKET_HOST_DIR: &str = "/run/hippius/app/guest-sock";
/// Maximum number of `x-hippius.owner_keys` entries.
pub const MAX_OWNER_KEYS: usize = 16;
/// Required prefix of each entry in `x-hippius.owner_keys`.
pub const OWNER_KEY_PREFIX: &str = "ed25519:";
/// Label prefixes reserved for Docker Compose and the Hippius runner.
pub const RESERVED_LABEL_PREFIXES: [&str; 2] = ["com.docker.", "io.hippius."];
/// Special-use DNS suffixes rejected on container registry hosts.
pub const PRIVATE_REGISTRY_SUFFIXES: [&str; 12] = [
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".localdomain",
    ".svc",
    ".test",
    ".invalid",
    ".onion",
    ".corp",
];

const RESTART_VALUES: [&str; 4] = ["no", "always", "on-failure", "unless-stopped"];
const HEALTHCHECK_TEST_KINDS: [&str; 3] = ["CMD", "CMD-SHELL", "NONE"];
const DEPENDS_ON_CONDITIONS: [&str; 3] = [
    "service_started",
    "service_healthy",
    "service_completed_successfully",
];
const TLS_ALPN_VALUES: [&str; 2] = ["h2", "http/1.1"];

/// A validated grammar-v1 compose document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compose {
    /// Validated services keyed by service name.
    pub services: BTreeMap<String, Service>,
    /// Declared top-level named volumes.
    pub volumes: BTreeSet<String>,
    /// Declared top-level networks.
    pub networks: BTreeSet<String>,
    /// Validated `x-hippius` configuration block.
    pub x_hippius: XHippius,
}

/// Source of secret values (`x-hippius.secrets_source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretsSource {
    /// Delivered in the KBS-released app bundle (default).
    Bundle,
    /// Provisioned directly by an owner over verified RA-TLS (`:9443`).
    Owner,
}

impl SecretsSource {
    /// Wire string representation (`"bundle"` or `"owner"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "bundle",
            Self::Owner => "owner",
        }
    }
}

/// Persistence mode for owner-pushed secrets (`x-hippius.secrets_persistence`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretsPersistence {
    /// Sealed to disk via PSP VCEK-derived key (default for `owner`).
    Sealed,
    /// Held in guest RAM only; re-push required after reboot.
    Memory,
}

impl SecretsPersistence {
    /// Wire string representation (`"sealed"` or `"memory"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Memory => "memory",
        }
    }
}

/// Capabilities granted to a service on `/run/hippius/guest.sock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestSocketCap {
    /// Whether `POST /v1/quote` is permitted.
    pub quote: Option<bool>,
    /// Whether `POST /v1/derive-key` is permitted.
    pub derive_key: Option<bool>,
}

impl GuestSocketCap {
    /// Returns `true` if `quote: true` is set.
    pub fn allows_quote(self) -> bool {
        self.quote.unwrap_or(false)
    }

    /// Returns `true` if `derive_key: true` is set.
    pub fn allows_derive_key(self) -> bool {
        self.derive_key.unwrap_or(false)
    }
}

/// Validated `x-hippius` compose section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XHippius {
    /// Grammar version (`1`).
    pub version: u64,
    /// Declared secret names in source order.
    pub secrets: Option<Vec<String>>,
    /// Secret provisioning source.
    pub secrets_source: Option<SecretsSource>,
    /// Secret persistence mode (when `secrets_source == Some(SecretsSource::Owner)`).
    pub secrets_persistence: Option<SecretsPersistence>,
    /// Logs access mode (`"none"`, `"public"`, or `"owner"`).
    pub logs: Option<String>,
    /// `ed25519:<64 lowercase hex>` owner public keys.
    pub owner_keys: Option<Vec<String>>,
    /// Whether the evidence endpoint publishes `compose_b64`.
    pub publish_compose: Option<bool>,
    /// Prior compose SHA-256 hashes allowed for state migration.
    pub upgrade_from: Option<Vec<String>>,
    /// App-port RA-TLS terminator settings.
    pub tls: Option<Tls>,
    /// Per-service `/run/hippius/guest.sock` capability grants.
    pub guest_socket: Option<BTreeMap<String, GuestSocketCap>>,
}

impl XHippius {
    /// Declared secret names (empty when `secrets` is absent).
    pub fn secret_names(&self) -> &[String] {
        self.secrets.as_deref().unwrap_or(&[])
    }

    /// Effective `secrets_source` (defaults to [`SecretsSource::Bundle`]).
    pub fn effective_secrets_source(&self) -> SecretsSource {
        self.secrets_source.unwrap_or(SecretsSource::Bundle)
    }

    /// Effective `secrets_persistence` (defaults to [`SecretsPersistence::Sealed`]).
    pub fn effective_secrets_persistence(&self) -> SecretsPersistence {
        self.secrets_persistence
            .unwrap_or(SecretsPersistence::Sealed)
    }

    /// Returns `true` if any service enables `derive_key: true`.
    pub fn uses_derive_key(&self) -> bool {
        self.guest_socket
            .as_ref()
            .is_some_and(|m| m.values().copied().any(GuestSocketCap::allows_derive_key))
    }

    /// Returns the guest-socket capability block for `service`, if declared.
    pub fn guest_socket_for(&self, service: &str) -> Option<GuestSocketCap> {
        self.guest_socket
            .as_ref()
            .and_then(|m| m.get(service).copied())
    }

    /// Effective logs mode (defaults to `"none"`).
    pub fn logs_mode(&self) -> &str {
        self.logs.as_deref().unwrap_or("none")
    }

    /// Decoded 32-byte Ed25519 owner public keys.
    pub fn owner_key_bytes(&self) -> Vec<[u8; 32]> {
        self.owner_keys
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter_map(|k| parse_owner_key(k))
            .collect()
    }

    /// Returns `true` when `publish_compose: true`.
    pub fn publishes_compose(&self) -> bool {
        self.publish_compose.unwrap_or(false)
    }
}

/// App-port RA-TLS terminator settings (`x-hippius.tls`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tls {
    /// Publicly terminated TLS port.
    pub port: u16,
    /// Upstream `<service>:<port>`.
    pub upstream: String,
    /// Optional ALPN protocol preference list (`"h2"`, `"http/1.1"`).
    pub alpn: Option<Vec<String>>,
}

/// Published TCP port mapping (`<published>:<target>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    /// Host TCP port.
    pub published: u16,
    /// Container TCP port.
    pub target: u16,
}

/// Volume or `tmpfs` mount source kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountKind {
    /// Named volume declared at top level.
    Volume {
        /// Top-level volume name.
        source: String,
    },
    /// In-memory `tmpfs` mount.
    Tmpfs {
        /// Optional maximum byte size.
        size: Option<u64>,
    },
}

/// Long-syntax service mount entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// Volume or `tmpfs` kind.
    pub kind: MountKind,
    /// Absolute normalized mount target inside the container.
    pub target: String,
    /// Optional read-only flag.
    pub read_only: Option<bool>,
}

/// Service dependency edge (`depends_on`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependsOn {
    /// Dependency readiness condition.
    pub condition: String,
    /// Whether the dependency is required.
    pub required: bool,
}

/// Container healthcheck configuration (`services.<name>.healthcheck`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Healthcheck {
    /// `CMD`, `CMD-SHELL`, or `NONE` test vector.
    pub test: Vec<String>,
    /// Probe interval in nanoseconds.
    pub interval: Option<u64>,
    /// Probe timeout in nanoseconds.
    pub timeout: Option<u64>,
    /// Grace start period in nanoseconds.
    pub start_period: Option<u64>,
    /// Start probe interval in nanoseconds.
    pub start_interval: Option<u64>,
    /// Consecutive failure threshold.
    pub retries: Option<u64>,
    /// Whether healthchecks are disabled.
    pub disable: Option<bool>,
}

/// Resource ulimit value (`services.<name>.ulimits.<limit>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ulimit {
    /// Single soft+hard limit.
    Single(u64),
    /// Distinct soft and hard limits (`soft <= hard`).
    Pair {
        /// Soft limit.
        soft: u64,
        /// Hard limit.
        hard: u64,
    },
}

/// Service CPU quota (`services.<name>.cpus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cpus {
    /// Whole CPU count (`1..1000`).
    Int(u64),
    /// Canonical fractional CPU string (`"<int>.<1-2 digits>"`, no trailing zero).
    Decimal(String),
}

/// A validated compose service (`services.<name>`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    /// Digest-pinned container image (`<ref>@sha256:<64 lowercase hex>`).
    pub image: String,
    /// Optional command override.
    pub command: Option<Vec<String>>,
    /// Optional entrypoint override.
    pub entrypoint: Option<Vec<String>>,
    /// Environment key/value map.
    pub environment: BTreeMap<String, String>,
    /// Published host TCP ports.
    pub ports: Vec<Port>,
    /// Exposed internal container ports.
    pub expose: Vec<u16>,
    /// Volume and `tmpfs` mounts.
    pub volumes: Vec<Mount>,
    /// Shorthand `tmpfs` target paths.
    pub tmpfs: Vec<String>,
    /// Service startup dependencies.
    pub depends_on: BTreeMap<String, DependsOn>,
    /// Restart policy.
    pub restart: Option<String>,
    /// Healthcheck settings.
    pub healthcheck: Option<Healthcheck>,
    /// Absolute container working directory.
    pub working_dir: Option<String>,
    /// Container user (`user` or `user:group`).
    pub user: Option<String>,
    /// Read-only root filesystem flag.
    pub read_only: Option<bool>,
    /// Container init process flag.
    pub init: Option<bool>,
    /// Dropped Linux capabilities.
    pub cap_drop: Vec<String>,
    /// Resource ulimits.
    pub ulimits: BTreeMap<String, Ulimit>,
    /// Memory limit in bytes.
    pub mem_limit: Option<u64>,
    /// CPU limit.
    pub cpus: Option<Cpus>,
    /// Process count limit.
    pub pids_limit: Option<u64>,
    /// `/dev/shm` size in bytes.
    pub shm_size: Option<u64>,
    /// Stop signal (`SIG...`).
    pub stop_signal: Option<String>,
    /// Stop grace period in nanoseconds.
    pub stop_grace_period: Option<u64>,
    /// Container labels.
    pub labels: BTreeMap<String, String>,
    /// Container hostname (single lowercase DNS label).
    pub hostname: Option<String>,
    /// Joined compose networks.
    pub networks: Vec<String>,
    /// Extra `/etc/hosts` entries (`host=ip`).
    pub extra_hosts: Vec<String>,
    /// Mounted secret names from `x-hippius.secrets`.
    pub secrets: Vec<String>,
}

fn refuse<T>(rule: &str, detail: impl fmt::Display) -> Result<T, String> {
    Err(refuse_msg(rule, &detail))
}

fn refuse_msg(rule: &str, detail: &dyn fmt::Display) -> String {
    format!("{rule}: {detail}")
}

/// Runs the restricted-YAML gate and compose grammar v1 on `bytes`.
///
/// # Errors
///
/// Returns `"{rule}: {detail}"` naming the first violated YAML or compose rule.
pub fn parse(bytes: &[u8]) -> Result<Compose, String> {
    let root = parse_yaml(bytes)?;
    Compose::from_node(&root)
}

/// Returns `true` if `s` matches `[a-z0-9][a-z0-9_-]{0,62}` (services, volumes, networks).
pub fn is_object_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// Returns `true` if `s` matches `[A-Z][A-Z0-9_]{0,63}` (secret names).
pub fn is_secret_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_uppercase()
        && b.iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// Returns `true` if `s` is 64 lowercase ASCII hex digits.
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` if `key` decodes to a non-weak Ed25519 public key point.
pub fn is_owner_point(key: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|vk| !vk.is_weak())
}

/// Parses `ed25519:<64 lowercase hex>` into its 32-byte key encoding (without point check).
pub fn parse_owner_key(s: &str) -> Option<[u8; 32]> {
    let hex_part = s.strip_prefix(OWNER_KEY_PREFIX)?;
    if !is_hex64(hex_part) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0_u8; 32];
    for (o, pair) in out.iter_mut().zip(hex_part.as_bytes().as_chunks::<2>().0) {
        *o = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

fn is_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

fn is_label_key(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 255
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
}

fn is_dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
}

fn is_lower_dns_label(s: &str) -> bool {
    is_dns_label(s) && !s.bytes().any(|b| b.is_ascii_uppercase())
}

fn is_hostname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns_label)
}

fn canonical_decimal(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.is_empty()
        || b.len() > 16
        || !b.iter().all(u8::is_ascii_digit)
        || (b.len() > 1 && b[0] == b'0')
    {
        return None;
    }
    s.parse().ok()
}

fn port_number(s: &str) -> Option<u16> {
    canonical_decimal(s)
        .filter(|&v| (1..=65_535).contains(&v))
        .and_then(|v| u16::try_from(v).ok())
}

/// Returns `true` if `s` is an absolute normalized path (`/...`, no `.` or `..`, not `/`).
pub fn is_abs_path(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('/') else {
        return false;
    };
    !rest.is_empty()
        && s.len() <= 4096
        && rest.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-')
                })
        })
}

/// Returns `true` if `s` is a digest-pinned public image reference (`<ref>@sha256:<64 hex>`).
pub fn is_pinned_image(s: &str) -> bool {
    check_image(s).is_ok()
}

/// Checks `s` as `<ref>@sha256:<64 lowercase hex>` and returns the violated rule id on failure.
///
/// # Errors
///
/// Returns `"image-digest"` or `"image-registry"`.
pub fn check_image(s: &str) -> Result<(), &'static str> {
    if s.len() > 512 {
        return Err("image-digest");
    }
    let Some((name, digest)) = s.split_once('@') else {
        return Err("image-digest");
    };
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return Err("image-digest");
    };
    if !is_hex64(hex_part) {
        return Err("image-digest");
    }
    let mut comps: Vec<&str> = name.split('/').collect();
    if comps.len() > 1 {
        let first = comps[0];
        if first.contains('.') || first.contains(':') || first == "localhost" {
            if !is_registry_host(first) {
                return Err("image-digest");
            }
            if !is_public_registry_host(first) {
                return Err("image-registry");
            }
            comps.remove(0);
        }
    }
    if comps.is_empty() || !comps.iter().all(|c| is_path_component(c)) {
        return Err("image-digest");
    }
    Ok(())
}

/// Returns `true` if `s` lexically names a public DNS registry host (with optional `:port`).
pub fn is_public_registry_host(s: &str) -> bool {
    let host = s.split_once(':').map_or(s, |(h, _)| h);
    let labels: Vec<&str> = host.split('.').collect();
    let tld_numeric = labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    labels.len() >= 2
        && !tld_numeric
        && host != "localhost"
        && !PRIVATE_REGISTRY_SUFFIXES
            .iter()
            .any(|suf| host.ends_with(suf))
}

fn is_registry_host(s: &str) -> bool {
    let (host, port) = match s.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    port.is_none_or(|p| port_number(p).is_some())
        && !host.is_empty()
        && host.split('.').all(is_lower_dns_label)
}

fn is_alnum_lower(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn is_path_component(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !is_alnum_lower(b[0]) || !is_alnum_lower(b[b.len() - 1]) {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if is_alnum_lower(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && !is_alnum_lower(b[i]) {
            i += 1;
        }
        let sep = &s[start..i];
        let ok = sep == "." || sep == "_" || sep == "__" || sep.bytes().all(|c| c == b'-');
        if !ok {
            return false;
        }
    }
    true
}

/// Parses a duration (`"<n>ms|s|m|h"`) into nanoseconds (`<= MAX_INT`).
pub fn parse_duration(s: &str) -> Option<u64> {
    let (digits, unit_ns): (&str, u64) = if let Some(d) = s.strip_suffix("ms") {
        (d, 1_000_000)
    } else if let Some(d) = s.strip_suffix('s') {
        (d, 1_000_000_000)
    } else if let Some(d) = s.strip_suffix('m') {
        (d, 60_000_000_000)
    } else {
        let d = s.strip_suffix('h')?;
        (d, 3_600_000_000_000)
    };
    canonical_decimal(digits)
        .filter(|&n| n > 0)
        .and_then(|n| n.checked_mul(unit_ns))
        .filter(|&ns| ns <= MAX_INT)
}

/// Parses a byte size (`> 0` integer or `"<n>[bkmg]"` binary multiple, `<= MAX_INT`).
pub(crate) fn parse_size(node: &Node) -> Option<u64> {
    match node {
        Node::Int(n) if *n > 0 => Some(*n),
        Node::Str(s) => {
            let (digits, mult): (&str, u64) = match s.as_bytes().last() {
                Some(b'b') => (&s[..s.len() - 1], 1),
                Some(b'k') => (&s[..s.len() - 1], 1 << 10),
                Some(b'm') => (&s[..s.len() - 1], 1 << 20),
                Some(b'g') => (&s[..s.len() - 1], 1 << 30),
                _ => (s.as_str(), 1),
            };
            canonical_decimal(digits)
                .filter(|&n| n > 0)
                .and_then(|n| n.checked_mul(mult))
                .filter(|&b| b <= MAX_INT)
        }
        _ => None,
    }
}

fn parse_cpus(node: &Node) -> Option<Cpus> {
    match node {
        Node::Int(n) if (1..1000).contains(n) => Some(Cpus::Int(*n)),
        Node::Str(s) => {
            if let Some(n) = canonical_decimal(s) {
                return (1..1000).contains(&n).then_some(Cpus::Int(n));
            }
            let (int, frac) = s.split_once('.')?;
            let int_ok = int == "0" || canonical_decimal(int).is_some_and(|n| n < 1000);
            let frac_ok = (1..=2).contains(&frac.len())
                && frac.bytes().all(|b| b.is_ascii_digit())
                && !frac.ends_with('0');
            (int_ok && frac_ok).then(|| Cpus::Decimal(s.clone()))
        }
        _ => None,
    }
}

fn is_canonical_ip(s: &str) -> bool {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return v4.to_string() == s;
    }
    if let Ok(v6) = s.parse::<Ipv6Addr>() {
        return v6.to_string() == s;
    }
    false
}

fn as_map<'a>(n: &'a Node, rule: &str, what: &str) -> Result<&'a [(String, Node)], String> {
    match n {
        Node::Map(m) => Ok(m),
        other => refuse(
            rule,
            format!("{what} must be a map, not a {}", other.kind()),
        ),
    }
}

fn as_list<'a>(n: &'a Node, rule: &str, what: &str) -> Result<&'a [Node], String> {
    match n {
        Node::List(l) => Ok(l),
        other => refuse(
            rule,
            format!("{what} must be a list, not a {}", other.kind()),
        ),
    }
}

fn as_str<'a>(n: &'a Node, rule: &str, what: &str) -> Result<&'a str, String> {
    match n {
        Node::Str(s) => Ok(s),
        other => refuse(
            rule,
            format!("{what} must be a quoted string, not a {}", other.kind()),
        ),
    }
}

fn as_bool(n: &Node, rule: &str, what: &str) -> Result<bool, String> {
    match n {
        Node::Bool(b) => Ok(*b),
        other => refuse(
            rule,
            format!("{what} must be true or false, not a {}", other.kind()),
        ),
    }
}

fn str_list(n: &Node, rule: &str, what: &str) -> Result<Vec<String>, String> {
    as_list(n, rule, what)?
        .iter()
        .map(|i| as_str(i, rule, what).map(str::to_owned))
        .collect()
}

fn nonempty_str_list(v: &Node, rule: &str, what: &str) -> Result<Vec<String>, String> {
    let l = str_list(v, rule, what)?;
    if l.is_empty() {
        return refuse(rule, format!("{what} is empty"));
    }
    Ok(l)
}

fn duration(v: &Node, what: &str) -> Result<u64, String> {
    let s = as_str(v, "duration-form", what)?;
    parse_duration(s)
        .ok_or_else(|| format!("duration-form: {what} `{s}` (want \"<n>ms|s|m|h\", n >= 1)"))
}

fn size(v: &Node, what: &str) -> Result<u64, String> {
    parse_size(v)
        .ok_or_else(|| format!("size-form: {what}: a positive byte count, or \"<n>b|k|m|g\""))
}

fn check_extensions(node: &Node, trail: &mut Vec<String>, at_root: bool) -> Result<(), String> {
    match node {
        Node::Map(m) => {
            for (k, v) in m {
                if k.starts_with("x-") && !(at_root && k == "x-hippius") {
                    let mut path = String::new();
                    for t in trail.iter() {
                        path.push_str(t);
                        path.push('.');
                    }
                    return refuse("extension-key", format!("`{path}{k}`"));
                }
                trail.push(k.clone());
                check_extensions(v, trail, false)?;
                trail.pop();
            }
            Ok(())
        }
        Node::List(l) => {
            for (i, v) in l.iter().enumerate() {
                trail.push(i.to_string());
                check_extensions(v, trail, false)?;
                trail.pop();
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

impl Compose {
    /// Validates compose grammar v1 on a restricted-YAML tree.
    pub(crate) fn from_node(root: &Node) -> Result<Self, String> {
        let top = as_map(root, "yaml-root-not-map", "the document")?;
        check_extensions(root, &mut Vec::new(), true)?;
        for (k, _) in top {
            if !TOP_LEVEL_KEYS.contains(&k.as_str()) {
                return refuse("top-level-key", format!("`{k}`"));
            }
        }
        let get = |key: &str| top.iter().find(|(k, _)| k == key).map(|(_, v)| v);

        let Some(x_node) = get("x-hippius") else {
            return refuse("x-hippius-missing", "the compose has no `x-hippius`");
        };
        let x_hippius = parse_x_hippius(x_node)?;
        let volumes = parse_declarations(get("volumes"), "volume-name", "volume-config", "volume")?;
        let networks =
            parse_declarations(get("networks"), "network-name", "network-config", "network")?;
        if networks.contains("default") {
            return refuse(
                "network-name",
                "`default` is the implicit project network and cannot be declared",
            );
        }
        let svc_nodes = match get("services") {
            Some(Node::Map(m)) if !m.is_empty() => m,
            Some(Node::Map(_) | Node::Null) | None => {
                return refuse("services-missing", "the compose has no services");
            }
            Some(other) => {
                return refuse(
                    "services-missing",
                    format!("`services` must be a map, not a {}", other.kind()),
                );
            }
        };
        if svc_nodes.len() > MAX_SERVICES {
            return refuse(
                "service-count",
                format!("{} services > {MAX_SERVICES}", svc_nodes.len()),
            );
        }
        let names: BTreeSet<String> = svc_nodes.iter().map(|(k, _)| k.clone()).collect();
        for name in &names {
            if !is_object_name(name) {
                return refuse(
                    "service-name",
                    format!("`{name}` (want [a-z0-9][a-z0-9_-]{{0,62}})"),
                );
            }
        }
        let declared_secrets: BTreeSet<String> = x_hippius.secret_names().iter().cloned().collect();
        let ctx = Ctx {
            volumes: &volumes,
            networks: &networks,
            services: &names,
            secrets: &declared_secrets,
        };
        let mut services = BTreeMap::new();
        for (name, node) in svc_nodes {
            services.insert(name.clone(), parse_service(name, node, &ctx)?);
        }
        let compose = Self {
            services,
            volumes,
            networks,
            x_hippius,
        };
        compose.cross_checks()?;
        Ok(compose)
    }

    fn cross_checks(&self) -> Result<(), String> {
        let mut published = BTreeSet::new();
        for (name, s) in &self.services {
            for p in &s.ports {
                if !published.insert(p.published) {
                    return refuse(
                        "port-duplicate",
                        format!(
                            "host port {} published twice (service `{name}`)",
                            p.published
                        ),
                    );
                }
            }
        }
        let order = match self.topological_order() {
            Ok(order) => order,
            Err(svc) => {
                return refuse(
                    "depends-on-cycle",
                    format!("`{svc}` is on a depends_on cycle"),
                );
            }
        };
        let paths = self.depends_on_paths(&order);
        if paths > MAX_DEPENDS_ON_PATHS {
            return refuse(
                "depends-on-complexity",
                format!("{paths} depends_on paths > {MAX_DEPENDS_ON_PATHS}"),
            );
        }
        if let Some(tls) = &self.x_hippius.tls {
            if published.contains(&tls.port) {
                return refuse(
                    "tls-port",
                    format!("`x-hippius.tls.port` {} is also a published port", tls.port),
                );
            }
            let (svc, port) = tls
                .upstream
                .split_once(':')
                .ok_or_else(|| "tls-upstream: want `<service>:<port>`".to_owned())?;
            if !self.services.contains_key(svc) || port_number(port).is_none() {
                return refuse(
                    "tls-upstream",
                    format!("`{}` (want `<declared service>:<port>`)", tls.upstream),
                );
            }
        }
        if let Some(gs) = &self.x_hippius.guest_socket {
            self.check_guest_socket_mounts(gs)?;
        }
        self.check_master_seed()
    }

    fn check_guest_socket_mounts(
        &self,
        gs: &BTreeMap<String, GuestSocketCap>,
    ) -> Result<(), String> {
        for svc in gs.keys() {
            let Some(s) = self.services.get(svc) else {
                return refuse(
                    "guest-socket-service",
                    format!("`x-hippius.guest_socket.{svc}` is not a declared service"),
                );
            };
            for t in s
                .volumes
                .iter()
                .map(|m| m.target.as_str())
                .chain(s.tmpfs.iter().map(String::as_str))
            {
                if t == "/run" || t == "/run/hippius" || t.starts_with("/run/hippius/") {
                    return refuse(
                        "mount-target",
                        format!(
                            "service `{svc}` mounts `{t}`, conflicting with `{GUEST_SOCKET_TARGET}`"
                        ),
                    );
                }
            }
        }
        Ok(())
    }

    fn check_master_seed(&self) -> Result<(), String> {
        for (svc, s) in &self.services {
            if s.secrets.iter().any(|sec| sec == APP_MASTER_SEED) {
                return refuse(
                    "guest-socket-master-seed",
                    format!("`services.{svc}.secrets` cannot mount `{APP_MASTER_SEED}` directly"),
                );
            }
        }
        let seed_declared = self
            .x_hippius
            .secret_names()
            .iter()
            .any(|s| s == APP_MASTER_SEED);
        if self.x_hippius.uses_derive_key() {
            if self.x_hippius.effective_secrets_source() != SecretsSource::Owner {
                return refuse(
                    "guest-socket-master-seed",
                    "`derive_key: true` requires `x-hippius.secrets_source: \"owner\"`",
                );
            }
            if !seed_declared {
                return refuse(
                    "guest-socket-master-seed",
                    format!(
                        "`derive_key: true` requires `{APP_MASTER_SEED}` in `x-hippius.secrets`"
                    ),
                );
            }
        } else if seed_declared {
            return refuse(
                "guest-socket-master-seed",
                format!("`{APP_MASTER_SEED}` requires a service with `derive_key: true`"),
            );
        }
        Ok(())
    }

    fn topological_order(&self) -> Result<Vec<&str>, &str> {
        let mut pending: BTreeMap<&str, usize> = self
            .services
            .iter()
            .map(|(name, s)| (name.as_str(), s.depends_on.len()))
            .collect();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (name, s) in &self.services {
            for dep in s.depends_on.keys() {
                dependents
                    .entry(dep.as_str())
                    .or_default()
                    .push(name.as_str());
            }
        }
        let mut ready: Vec<&str> = pending
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(name, _)| *name)
            .collect();
        let mut order = Vec::with_capacity(self.services.len());
        while let Some(done) = ready.pop() {
            pending.remove(done);
            order.push(done);
            for d in dependents.get(done).map_or(&[][..], Vec::as_slice) {
                let n = pending
                    .get_mut(d)
                    .expect("in-degree matches remaining predecessors");
                *n -= 1;
                if *n == 0 {
                    ready.push(d);
                }
            }
        }
        match pending.keys().next() {
            Some(in_cycle) => Err(in_cycle),
            None => Ok(order),
        }
    }

    fn depends_on_paths(&self, order: &[&str]) -> u64 {
        let mut from: BTreeMap<&str, u64> = BTreeMap::new();
        let mut total: u64 = 0;
        for name in order {
            let n = self.services.get(*name).map_or(1, |s| {
                s.depends_on.keys().fold(1_u64, |acc, d| {
                    acc.saturating_add(from.get(d.as_str()).copied().unwrap_or(0))
                })
            });
            from.insert(name, n);
            total = total.saturating_add(n);
        }
        total
    }

    /// Returns the lowercase hex SHA-256 of `bytes` (`hippius.compose_sha256`).
    pub fn sha256_hex(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }
}

fn parse_declarations(
    node: Option<&Node>,
    name_rule: &str,
    config_rule: &str,
    what: &str,
) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let Some(node) = node else {
        return Ok(out);
    };
    let m = as_map(node, config_rule, &format!("top-level `{what}s`"))?;
    for (k, v) in m {
        if !is_object_name(k) {
            return refuse(
                name_rule,
                format!("{what} `{k}` (want [a-z0-9][a-z0-9_-]{{0,62}})"),
            );
        }
        if *v != Node::Null {
            return refuse(
                config_rule,
                format!("{what} `{k}` must be declared with no options"),
            );
        }
        out.insert(k.clone());
    }
    Ok(out)
}

fn parse_x_hippius(node: &Node) -> Result<XHippius, String> {
    let m = as_map(node, "x-hippius-value", "`x-hippius`")?;
    for (k, _) in m {
        if !X_HIPPIUS_KEYS.contains(&k.as_str()) {
            return refuse("x-hippius-key", format!("`x-hippius.{k}`"));
        }
    }
    let get = |key: &str| m.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let version = match get("version") {
        Some(Node::Int(v)) if *v == GRAMMAR_V => *v,
        Some(other) => {
            return refuse(
                "x-hippius-version",
                format!("`x-hippius.version` must be {GRAMMAR_V}, got {other:?}"),
            );
        }
        None => return refuse("x-hippius-version", "`x-hippius.version` is required"),
    };
    let secrets = get("secrets").map(parse_x_hippius_secrets).transpose()?;
    let secrets_source = match get("secrets_source") {
        None => None,
        Some(n) => match as_str(n, "x-hippius-value", "`x-hippius.secrets_source`")? {
            "bundle" => Some(SecretsSource::Bundle),
            "owner" => Some(SecretsSource::Owner),
            v => {
                return refuse(
                    "x-hippius-value",
                    format!("`x-hippius.secrets_source` `{v}` (want \"bundle\" or \"owner\")"),
                );
            }
        },
    };
    let secrets_persistence = match get("secrets_persistence") {
        None => None,
        Some(n) => match as_str(n, "x-hippius-value", "`x-hippius.secrets_persistence`")? {
            "sealed" => Some(SecretsPersistence::Sealed),
            "memory" => Some(SecretsPersistence::Memory),
            v => {
                return refuse(
                    "x-hippius-value",
                    format!(
                        "`x-hippius.secrets_persistence` `{v}` (want \"sealed\" or \"memory\")"
                    ),
                );
            }
        },
    };
    let logs = match get("logs") {
        None => None,
        Some(n) => {
            let v = as_str(n, "x-hippius-value", "`x-hippius.logs`")?;
            if !["none", "public", "owner"].contains(&v) {
                return refuse(
                    "x-hippius-value",
                    format!("`x-hippius.logs` `{v}` (want \"none\", \"public\" or \"owner\")"),
                );
            }
            Some(v.to_owned())
        }
    };
    let publish_compose = get("publish_compose")
        .map(|n| as_bool(n, "x-hippius-value", "`x-hippius.publish_compose`"))
        .transpose()?;
    let upgrade_from = match get("upgrade_from") {
        None => None,
        Some(n) => {
            let shas = str_list(n, "x-hippius-value", "`x-hippius.upgrade_from`")?;
            let mut seen = BTreeSet::new();
            for s in &shas {
                if !is_hex64(s) || !seen.insert(s.as_str()) {
                    return refuse(
                        "x-hippius-value",
                        "`x-hippius.upgrade_from` entries are distinct 64 lowercase hex",
                    );
                }
            }
            Some(shas)
        }
    };
    let tls = get("tls").map(parse_tls).transpose()?;
    let owner_keys = get("owner_keys").map(parse_owner_keys).transpose()?;
    let guest_socket = get("guest_socket").map(parse_guest_socket).transpose()?;
    let xh = XHippius {
        version,
        secrets,
        secrets_source,
        secrets_persistence,
        logs,
        owner_keys,
        publish_compose,
        upgrade_from,
        tls,
        guest_socket,
    };
    check_x_hippius_cross(&xh)?;
    Ok(xh)
}

fn parse_x_hippius_secrets(node: &Node) -> Result<Vec<String>, String> {
    let names = str_list(node, "x-hippius-value", "`x-hippius.secrets`")?;
    let mut seen = BTreeSet::new();
    for s in &names {
        if !is_secret_name(s) {
            return refuse(
                "secret-name",
                format!("`{s}` (want [A-Z][A-Z0-9_]{{0,63}})"),
            );
        }
        if !seen.insert(s.as_str()) {
            return refuse("secret-duplicate", format!("`{s}`"));
        }
    }
    Ok(names)
}

fn parse_owner_keys(node: &Node) -> Result<Vec<String>, String> {
    let keys = str_list(node, "x-hippius-value", "`x-hippius.owner_keys`")?;
    if keys.is_empty() {
        return refuse(
            "x-hippius-value",
            "`x-hippius.owner_keys` needs at least one key",
        );
    }
    if keys.len() > MAX_OWNER_KEYS {
        return refuse(
            "x-hippius-value",
            format!("more than {MAX_OWNER_KEYS} `x-hippius.owner_keys`"),
        );
    }
    let mut seen = BTreeSet::new();
    for k in &keys {
        let Some(raw) = parse_owner_key(k) else {
            return refuse(
                "x-hippius-value",
                "`x-hippius.owner_keys` entries are distinct `ed25519:<64 lowercase hex>`",
            );
        };
        if !seen.insert(k.as_str()) {
            return refuse(
                "x-hippius-value",
                "`x-hippius.owner_keys` entries are distinct `ed25519:<64 lowercase hex>`",
            );
        }
        if !is_owner_point(&raw) {
            return refuse(
                "x-hippius-value",
                format!("`{k}` is not an Ed25519 public key of large order"),
            );
        }
    }
    Ok(keys)
}

fn check_x_hippius_cross(xh: &XHippius) -> Result<(), String> {
    let owner_logs = xh.logs.as_deref() == Some("owner");
    let owner_secrets = xh.secrets_source == Some(SecretsSource::Owner);
    if xh.secrets_persistence.is_some() && !owner_secrets {
        return refuse(
            "x-hippius-value",
            "`x-hippius.secrets_persistence` requires `secrets_source: \"owner\"`",
        );
    }
    if owner_secrets && xh.secrets.as_deref().is_none_or(<[String]>::is_empty) {
        return refuse(
            "x-hippius-value",
            "`secrets_source: \"owner\"` requires at least one secret in `x-hippius.secrets`",
        );
    }
    if (owner_logs || owner_secrets) != xh.owner_keys.is_some() {
        return refuse(
            "x-hippius-value",
            "`x-hippius.owner_keys` is required with `logs: \"owner\"` or `secrets_source: \"owner\"`, and only then",
        );
    }
    if owner_logs && xh.tls.is_none() && !owner_secrets {
        return refuse(
            "x-hippius-value",
            "`logs: \"owner\"` needs `x-hippius.tls` or `secrets_source: \"owner\"`",
        );
    }
    Ok(())
}

fn parse_guest_socket(node: &Node) -> Result<BTreeMap<String, GuestSocketCap>, String> {
    let m = as_map(node, "x-hippius-value", "`x-hippius.guest_socket`")?;
    if m.is_empty() {
        return refuse(
            "x-hippius-value",
            "`x-hippius.guest_socket` needs at least one service",
        );
    }
    let mut out = BTreeMap::new();
    for (svc, cap_node) in m {
        let what = format!("`x-hippius.guest_socket.{svc}`");
        let cm = as_map(cap_node, "x-hippius-value", &what)?;
        let mut quote = None;
        let mut derive_key = None;
        for (k, v) in cm {
            match k.as_str() {
                "quote" => quote = Some(as_bool(v, "x-hippius-value", &format!("{what}.quote"))?),
                "derive_key" => {
                    derive_key = Some(as_bool(
                        v,
                        "x-hippius-value",
                        &format!("{what}.derive_key"),
                    )?);
                }
                other => {
                    return refuse(
                        "x-hippius-key",
                        format!("`x-hippius.guest_socket.{svc}.{other}`"),
                    );
                }
            }
        }
        let cap = GuestSocketCap { quote, derive_key };
        if !cap.allows_quote() && !cap.allows_derive_key() {
            return refuse(
                "x-hippius-value",
                format!("{what} must enable at least one of `quote` or `derive_key`"),
            );
        }
        out.insert(svc.clone(), cap);
    }
    Ok(out)
}

fn parse_tls(node: &Node) -> Result<Tls, String> {
    let m = as_map(node, "x-hippius-value", "`x-hippius.tls`")?;
    for (k, _) in m {
        if k != "port" && k != "upstream" && k != "alpn" {
            return refuse("x-hippius-key", format!("`x-hippius.tls.{k}`"));
        }
    }
    let get = |key: &str| m.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let port = match get("port") {
        Some(Node::Int(p)) if (1..=65_535).contains(p) => {
            u16::try_from(*p).expect("checked 1..=65535")
        }
        _ => return refuse("tls-port", "`x-hippius.tls.port` is a port number"),
    };
    if RESERVED_PORTS.contains(&port) {
        return refuse(
            "tls-port",
            format!("`x-hippius.tls.port` {port} is reserved"),
        );
    }
    let Some(Node::Str(upstream)) = get("upstream") else {
        return refuse("tls-upstream", "`x-hippius.tls.upstream` is required");
    };
    let alpn = match get("alpn") {
        None => None,
        Some(v) => {
            let protos = str_list(v, "x-hippius-value", "`x-hippius.tls.alpn`")?;
            if protos.is_empty() {
                return refuse(
                    "x-hippius-value",
                    "`x-hippius.tls.alpn` needs at least one protocol",
                );
            }
            let mut seen = BTreeSet::new();
            for p in &protos {
                if !TLS_ALPN_VALUES.contains(&p.as_str()) || !seen.insert(p.as_str()) {
                    return refuse(
                        "x-hippius-value",
                        "`x-hippius.tls.alpn` entries are distinct values from `\"h2\"`, `\"http/1.1\"`",
                    );
                }
            }
            Some(protos)
        }
    };
    Ok(Tls {
        port,
        upstream: upstream.clone(),
        alpn,
    })
}

struct Ctx<'a> {
    volumes: &'a BTreeSet<String>,
    networks: &'a BTreeSet<String>,
    services: &'a BTreeSet<String>,
    secrets: &'a BTreeSet<String>,
}

fn parse_service(name: &str, node: &Node, ctx: &Ctx<'_>) -> Result<Service, String> {
    let m = as_map(node, "value-form", &format!("service `{name}`"))?;
    let mut s = Service::default();
    let mut image = None;
    for (key, v) in m {
        let what = format!("`services.{name}.{key}`");
        if key == "image" {
            let img = as_str(v, "image-digest", &what)?;
            match check_image(img) {
                Ok(()) => {}
                Err("image-registry") => {
                    return refuse(
                        "image-registry",
                        format!("{what} `{img}`: the registry is not a public DNS name"),
                    );
                }
                Err(rule) => {
                    return refuse(
                        rule,
                        format!("{what} `{img}` must be `<ref>@sha256:<64 hex>` with no tag"),
                    );
                }
            }
            image = Some(img.to_owned());
        } else if !apply_service_io(&mut s, key, v, &what, ctx)? {
            apply_service_runtime(&mut s, key, v, &what, ctx)?;
        }
    }
    s.image = image.ok_or_else(|| format!("image-digest: service `{name}` has no `image`"))?;
    let mut targets = BTreeSet::new();
    for t in s
        .volumes
        .iter()
        .map(|m| m.target.as_str())
        .chain(s.tmpfs.iter().map(String::as_str))
    {
        if !targets.insert(t) {
            return refuse(
                "mount-target",
                format!("service `{name}`: two mounts on `{t}`"),
            );
        }
    }
    Ok(s)
}

fn apply_service_io(
    s: &mut Service,
    key: &str,
    v: &Node,
    what: &str,
    ctx: &Ctx<'_>,
) -> Result<bool, String> {
    match key {
        "command" => s.command = Some(nonempty_str_list(v, "command-form", what)?),
        "entrypoint" => s.entrypoint = Some(nonempty_str_list(v, "command-form", what)?),
        "environment" => {
            for (k, val) in as_map(v, "environment-form", what)? {
                if !is_env_name(k) {
                    return refuse("environment-form", format!("{what}: name `{k}`"));
                }
                let val = as_str(val, "environment-form", what)?;
                s.environment.insert(k.clone(), val.to_owned());
            }
        }
        "ports" => {
            let mut published = BTreeSet::new();
            for p in as_list(v, "port-form", what)? {
                let p = parse_port(as_str(p, "port-form", what)?)?;
                if !published.insert(p.published) {
                    return refuse(
                        "port-duplicate",
                        format!("{what}: host port {} twice", p.published),
                    );
                }
                s.ports.push(p);
            }
        }
        "expose" => {
            let mut exposed = BTreeSet::new();
            for e in as_list(v, "expose-form", what)? {
                let e = as_str(e, "expose-form", what)?;
                let port = port_number(e)
                    .ok_or_else(|| format!("expose-form: {what}: `{e}` is not a port"))?;
                if !exposed.insert(port) {
                    return refuse("expose-form", format!("{what}: `{e}` twice"));
                }
                s.expose.push(port);
            }
        }
        "volumes" => {
            for item in as_list(v, "mount-form", what)? {
                s.volumes.push(parse_mount(item, what, ctx)?);
            }
        }
        "tmpfs" => {
            for t in as_list(v, "tmpfs-form", what)? {
                let t = as_str(t, "tmpfs-form", what)?;
                if !is_abs_path(t) {
                    return refuse(
                        "tmpfs-form",
                        format!("{what}: `{t}` (an absolute normalised path, no options)"),
                    );
                }
                s.tmpfs.push(t.to_owned());
            }
        }
        "depends_on" => s.depends_on = parse_depends_on(v, what, ctx)?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn apply_service_runtime(
    s: &mut Service,
    key: &str,
    v: &Node,
    what: &str,
    ctx: &Ctx<'_>,
) -> Result<(), String> {
    match key {
        "restart" => {
            let r = as_str(v, "restart-value", what)?;
            if !RESTART_VALUES.contains(&r) {
                return refuse("restart-value", format!("{what} `{r}`"));
            }
            s.restart = Some(r.to_owned());
        }
        "healthcheck" => s.healthcheck = Some(parse_healthcheck(v, what)?),
        "working_dir" => {
            let w = as_str(v, "value-form", what)?;
            if !is_abs_path(w) {
                return refuse("value-form", format!("{what} `{w}` (absolute path)"));
            }
            s.working_dir = Some(w.to_owned());
        }
        "user" => {
            let u = as_str(v, "value-form", what)?;
            let ok = |p: &str| {
                !p.is_empty()
                    && p.len() <= 64
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            };
            let valid = u
                .split_once(':')
                .map_or_else(|| ok(u), |(a, b)| ok(a) && ok(b));
            if !valid {
                return refuse("value-form", format!("{what} `{u}`"));
            }
            s.user = Some(u.to_owned());
        }
        "read_only" => s.read_only = Some(as_bool(v, "value-form", what)?),
        "init" => s.init = Some(as_bool(v, "value-form", what)?),
        "mem_limit" => s.mem_limit = Some(size(v, what)?),
        "shm_size" => s.shm_size = Some(size(v, what)?),
        "cpus" => {
            s.cpus = Some(parse_cpus(v).ok_or_else(|| {
                format!("value-form: {what}: an integer, or a quoted decimal like \"0.5\"")
            })?);
        }
        "pids_limit" => match v {
            Node::Int(n) if *n >= 1 => s.pids_limit = Some(*n),
            _ => return refuse("value-form", format!("{what}: a positive integer")),
        },
        "stop_grace_period" => s.stop_grace_period = Some(duration(v, what)?),
        _ => apply_service_net_sec(s, key, v, what, ctx)?,
    }
    Ok(())
}

fn apply_service_net_sec(
    s: &mut Service,
    key: &str,
    v: &Node,
    what: &str,
    ctx: &Ctx<'_>,
) -> Result<(), String> {
    match key {
        "cap_drop" => {
            let mut dropped = BTreeSet::new();
            for c in str_list(v, "cap-drop-form", what)? {
                let ok = c.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                    && c.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
                if !ok || !dropped.insert(c.clone()) {
                    return refuse("cap-drop-form", format!("{what} `{c}`"));
                }
                s.cap_drop.push(c);
            }
        }
        "ulimits" => {
            for (k, u) in as_map(v, "ulimits-form", what)? {
                if k.is_empty() || !k.bytes().all(|b| b.is_ascii_lowercase()) {
                    return refuse("ulimits-form", format!("{what}: `{k}`"));
                }
                s.ulimits.insert(k.clone(), parse_ulimit(u, what)?);
            }
        }
        "stop_signal" => {
            let sig = as_str(v, "value-form", what)?;
            let ok = sig.len() > 3
                && sig.len() <= 16
                && sig.starts_with("SIG")
                && sig[3..]
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            if !ok {
                return refuse("value-form", format!("{what} `{sig}`"));
            }
            s.stop_signal = Some(sig.to_owned());
        }
        "labels" => {
            for (k, val) in as_map(v, "label-form", what)? {
                if !is_label_key(k) {
                    return refuse("label-form", format!("{what}: key `{k}`"));
                }
                if RESERVED_LABEL_PREFIXES.iter().any(|p| k.starts_with(p)) {
                    return refuse("label-reserved", format!("{what}: `{k}`"));
                }
                let val = as_str(val, "label-form", what)?;
                s.labels.insert(k.clone(), val.to_owned());
            }
        }
        "hostname" => {
            let h = as_str(v, "value-form", what)?;
            if !is_lower_dns_label(h) {
                return refuse("value-form", format!("{what} `{h}` (one DNS label)"));
            }
            s.hostname = Some(h.to_owned());
        }
        "networks" => {
            let mut joined = BTreeSet::new();
            for n in str_list(v, "value-form", what)? {
                if n != "default" && !ctx.networks.contains(&n) {
                    return refuse("service-network-unknown", format!("{what}: `{n}`"));
                }
                if !joined.insert(n.clone()) {
                    return refuse("value-form", format!("{what}: `{n}` twice"));
                }
                s.networks.push(n);
            }
        }
        "extra_hosts" => {
            for h in str_list(v, "extra-hosts-form", what)? {
                let ok = h
                    .split_once('=')
                    .is_some_and(|(host, ip)| is_hostname(host) && is_canonical_ip(ip));
                if !ok {
                    return refuse(
                        "extra-hosts-form",
                        format!("{what}: `{h}` (want \"host=ip\", canonical IP)"),
                    );
                }
                s.extra_hosts.push(h);
            }
        }
        "secrets" => {
            let mut listed = BTreeSet::new();
            for n in str_list(v, "value-form", what)? {
                if !ctx.secrets.contains(&n) {
                    return refuse(
                        "service-secret-undeclared",
                        format!("{what}: `{n}` is not in `x-hippius.secrets`"),
                    );
                }
                if !listed.insert(n.clone()) {
                    return refuse("value-form", format!("{what}: `{n}` twice"));
                }
                s.secrets.push(n);
            }
        }
        _ => return refuse("service-key", what.to_owned()),
    }
    Ok(())
}

fn parse_port(s: &str) -> Result<Port, String> {
    let (spec, proto) = match s.split_once('/') {
        Some((spec, proto)) => (spec, Some(proto)),
        None => (s, None),
    };
    match proto {
        None | Some("tcp") => {}
        Some("udp") => return refuse("port-udp", format!("`{s}`: no UDP in phase 1")),
        Some(_) => return refuse("port-form", format!("`{s}`: protocol")),
    }
    let parts: Vec<&str> = spec.split(':').collect();
    let [host, container] = parts.as_slice() else {
        return refuse(
            "port-form",
            format!("`{s}` (want \"<host>:<container>[/tcp]\", no host IP)"),
        );
    };
    let (Some(published), Some(target)) = (port_number(host), port_number(container)) else {
        return refuse("port-form", format!("`{s}`: ports are 1..65535, no ranges"));
    };
    if RESERVED_PORTS.contains(&published) {
        return refuse(
            "port-reserved",
            format!("`{s}`: host port {published} is reserved"),
        );
    }
    Ok(Port { published, target })
}

fn parse_mount(item: &Node, what: &str, ctx: &Ctx<'_>) -> Result<Mount, String> {
    let m = match item {
        Node::Map(m) => m,
        Node::Str(s) => {
            return refuse(
                "mount-form",
                format!("{what}: short syntax `{s}`; use the long form"),
            );
        }
        other => return refuse("mount-form", format!("{what}: a {}", other.kind())),
    };
    let get = |key: &str| m.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let ty = match get("type") {
        Some(Node::Str(t)) => t.as_str(),
        _ => return refuse("mount-type", format!("{what}: `type` is required")),
    };
    let allowed: &[&str] = match ty {
        "volume" => &["type", "source", "target", "read_only"],
        "tmpfs" => &["type", "target", "read_only", "tmpfs"],
        other => {
            return refuse(
                "mount-type",
                format!("{what}: type `{other}` (only `volume` and `tmpfs`)"),
            );
        }
    };
    for (k, _) in m {
        if !allowed.contains(&k.as_str()) {
            return refuse("mount-key", format!("{what}: `{k}` on a `{ty}` mount"));
        }
    }
    let target = match get("target") {
        Some(Node::Str(t)) if is_abs_path(t) => t.clone(),
        _ => {
            return refuse(
                "mount-target",
                format!("{what}: `target` is an absolute normalised path"),
            );
        }
    };
    let read_only = get("read_only")
        .map(|n| as_bool(n, "value-form", what))
        .transpose()?;
    let kind = if ty == "volume" {
        match get("source") {
            Some(Node::Str(src)) if ctx.volumes.contains(src) => MountKind::Volume {
                source: src.clone(),
            },
            _ => {
                return refuse(
                    "mount-source",
                    format!("{what}: `source` names a declared volume"),
                );
            }
        }
    } else {
        MountKind::Tmpfs {
            size: get("tmpfs")
                .map(|t| parse_tmpfs_opts(t, what))
                .transpose()?,
        }
    };
    Ok(Mount {
        kind,
        target,
        read_only,
    })
}

fn parse_tmpfs_opts(t: &Node, what: &str) -> Result<u64, String> {
    let tm = as_map(t, "tmpfs-form", what)?;
    let mut size_v = None;
    for (k, v) in tm {
        if k != "size" {
            return refuse("mount-key", format!("{what}: `tmpfs.{k}`"));
        }
        size_v = Some(size(v, what)?);
    }
    size_v.ok_or_else(|| format!("tmpfs-form: {what}: empty `tmpfs`"))
}

fn parse_depends_on(
    v: &Node,
    what: &str,
    ctx: &Ctx<'_>,
) -> Result<BTreeMap<String, DependsOn>, String> {
    let mut out = BTreeMap::new();
    let known = |n: &str| -> Result<(), String> {
        if ctx.services.contains(n) {
            Ok(())
        } else {
            refuse("depends-on-unknown", format!("{what}: `{n}`"))
        }
    };
    match v {
        Node::List(l) => {
            for i in l {
                let n = as_str(i, "depends-on-form", what)?;
                known(n)?;
                let dep = DependsOn {
                    condition: "service_started".to_owned(),
                    required: true,
                };
                if out.insert(n.to_owned(), dep).is_some() {
                    return refuse("depends-on-form", format!("{what}: `{n}` twice"));
                }
            }
        }
        Node::Map(m) => {
            for (n, spec) in m {
                known(n)?;
                let sm = as_map(spec, "depends-on-form", what)?;
                let mut condition = None;
                let mut required = true;
                for (k, val) in sm {
                    match k.as_str() {
                        "condition" => {
                            let c = as_str(val, "depends-on-form", what)?;
                            if !DEPENDS_ON_CONDITIONS.contains(&c) {
                                return refuse(
                                    "depends-on-form",
                                    format!("{what}: condition `{c}`"),
                                );
                            }
                            condition = Some(c.to_owned());
                        }
                        "required" => required = as_bool(val, "depends-on-form", what)?,
                        other => {
                            return refuse("depends-on-form", format!("{what}: `{n}.{other}`"));
                        }
                    }
                }
                let condition = condition
                    .ok_or_else(|| format!("depends-on-form: {what}: `{n}` has no condition"))?;
                out.insert(
                    n.clone(),
                    DependsOn {
                        condition,
                        required,
                    },
                );
            }
        }
        other => return refuse("depends-on-form", format!("{what}: a {}", other.kind())),
    }
    if out.is_empty() {
        return refuse("depends-on-form", format!("{what} is empty"));
    }
    Ok(out)
}

fn parse_healthcheck(v: &Node, what: &str) -> Result<Healthcheck, String> {
    let m = as_map(v, "healthcheck-form", what)?;
    let mut test = None;
    let mut h = Healthcheck {
        test: Vec::new(),
        interval: None,
        timeout: None,
        start_period: None,
        start_interval: None,
        retries: None,
        disable: None,
    };
    for (k, val) in m {
        match k.as_str() {
            "test" => {
                let t = nonempty_str_list(val, "healthcheck-form", what)?;
                if !t
                    .first()
                    .is_some_and(|k| HEALTHCHECK_TEST_KINDS.contains(&k.as_str()))
                {
                    return refuse(
                        "healthcheck-form",
                        format!("{what}.test starts with CMD, CMD-SHELL or NONE"),
                    );
                }
                test = Some(t);
            }
            "interval" => h.interval = Some(duration(val, what)?),
            "timeout" => h.timeout = Some(duration(val, what)?),
            "start_period" => h.start_period = Some(duration(val, what)?),
            "start_interval" => h.start_interval = Some(duration(val, what)?),
            "retries" => match val {
                Node::Int(n) if *n >= 1 => h.retries = Some(*n),
                _ => return refuse("healthcheck-form", format!("{what}.retries >= 1")),
            },
            "disable" => h.disable = Some(as_bool(val, "healthcheck-form", what)?),
            other => return refuse("healthcheck-form", format!("{what}.{other}")),
        }
    }
    h.test = test.ok_or_else(|| format!("healthcheck-form: {what} has no `test`"))?;
    Ok(h)
}

fn parse_ulimit(v: &Node, what: &str) -> Result<Ulimit, String> {
    match v {
        Node::Int(n) => Ok(Ulimit::Single(*n)),
        Node::Map(m) => {
            let mut soft = None;
            let mut hard = None;
            for (k, val) in m {
                let Node::Int(n) = val else {
                    return refuse("ulimits-form", format!("{what}: `{k}` is an integer"));
                };
                match k.as_str() {
                    "soft" => soft = Some(*n),
                    "hard" => hard = Some(*n),
                    other => return refuse("ulimits-form", format!("{what}: `{other}`")),
                }
            }
            match (soft, hard) {
                (Some(soft), Some(hard)) if soft <= hard => Ok(Ulimit::Pair { soft, hard }),
                _ => refuse(
                    "ulimits-form",
                    format!("{what}: `soft` and `hard`, soft <= hard"),
                ),
            }
        }
        other => refuse("ulimits-form", format!("{what}: a {}", other.kind())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    const D: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn hex_bytes(h: &str) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn owner_point_images_durations_sizes_and_paths() {
        assert!(is_owner_point(&hex_bytes(
            "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        )));
        assert!(is_owner_point(&hex_bytes(
            "eaffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        )));
        for weak in [
            "0100000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0200000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(!is_owner_point(&hex_bytes(weak)));
        }

        assert!(is_pinned_image(&format!("nginx@sha256:{D}")));
        assert!(is_pinned_image(&format!("ghcr.io/a/b-c@sha256:{D}")));
        for priv_host in [
            "localhost:5000/a",
            "127.0.0.1:5000/a",
            "10.0.0.1/a",
            "registry.local/a",
            "registry.internal/a",
        ] {
            assert_eq!(
                check_image(&format!("{priv_host}@sha256:{D}")),
                Err("image-registry")
            );
        }
        assert!(!is_pinned_image("nginx:1.25"));
        assert!(!is_pinned_image(&format!("nginx:1.25@sha256:{D}")));

        assert_eq!(parse_duration("10s"), Some(10_000_000_000));
        assert_eq!(parse_duration("1500ms"), Some(1_500_000_000));
        assert_eq!(parse_duration("0s"), None);
        assert_eq!(parse_size(&Node::Str("64m".to_owned())), Some(64 << 20));
        assert_eq!(parse_size(&Node::Int(1000)), Some(1000));
        assert!(is_abs_path("/var/lib/x-y_z.1"));
        assert!(!is_abs_path("/"));
        assert!(!is_abs_path("/a/../b"));
    }

    #[test]
    fn parses_valid_compose_and_enforces_cross_checks() {
        let pk = hex(SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .as_bytes());
        let doc = format!(
            "x-hippius:\n\
             \x20 version: 1\n\
             \x20 logs: \"owner\"\n\
             \x20 secrets_source: \"owner\"\n\
             \x20 secrets_persistence: \"memory\"\n\
             \x20 publish_compose: true\n\
             \x20 secrets:\n\
             \x20   - \"API_TOKEN\"\n\
             \x20   - \"APP_MASTER_SEED\"\n\
             \x20 owner_keys:\n\
             \x20   - \"ed25519:{pk}\"\n\
             \x20 tls:\n\
             \x20   port: 8443\n\
             \x20   upstream: \"web:8080\"\n\
             \x20 guest_socket:\n\
             \x20   web:\n\
             \x20     quote: true\n\
             \x20     derive_key: true\n\
             volumes:\n\
             \x20 data:\n\
             services:\n\
             \x20 db:\n\
             \x20   image: \"postgres@sha256:{D}\"\n\
             \x20 web:\n\
             \x20   image: \"ghcr.io/org/web@sha256:{D}\"\n\
             \x20   ports:\n\
             \x20     - \"8080:8080/tcp\"\n\
             \x20   depends_on:\n\
             \x20     - \"db\"\n\
             \x20   secrets:\n\
             \x20     - \"API_TOKEN\"\n\
             \x20   volumes:\n\
             \x20     - type: \"volume\"\n\
             \x20       source: \"data\"\n\
             \x20       target: \"/var/data\"\n"
        );
        let c = parse(doc.as_bytes()).unwrap();
        assert_eq!(c.services.len(), 2);
        assert_eq!(c.x_hippius.effective_secrets_source(), SecretsSource::Owner);
        assert_eq!(
            c.x_hippius.effective_secrets_persistence(),
            SecretsPersistence::Memory
        );
        assert!(c.x_hippius.uses_derive_key());
        assert!(c.x_hippius.publishes_compose());
        assert_eq!(c.x_hippius.owner_key_bytes().len(), 1);
        assert_eq!(Compose::sha256_hex(doc.as_bytes()).len(), 64);

        // Cycle, reserved port, and mounting APP_MASTER_SEED directly are refused.
        let cycle = format!(
            "x-hippius:\n  version: 1\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    depends_on:\n      - \"b\"\n  b:\n    image: \"x@sha256:{D}\"\n    depends_on:\n      - \"a\"\n"
        );
        assert!(
            parse(cycle.as_bytes())
                .unwrap_err()
                .starts_with("depends-on-cycle:")
        );

        let rport = format!(
            "x-hippius:\n  version: 1\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    ports:\n      - \"9443:80\"\n"
        );
        assert!(
            parse(rport.as_bytes())
                .unwrap_err()
                .starts_with("port-reserved:")
        );
    }

    #[test]
    fn lexical_scalar_and_node_helpers_cover_all_forms() {
        assert_eq!(SecretsSource::Bundle.as_str(), "bundle");
        assert_eq!(SecretsSource::Owner.as_str(), "owner");
        assert_eq!(SecretsPersistence::Sealed.as_str(), "sealed");
        assert_eq!(SecretsPersistence::Memory.as_str(), "memory");

        assert!(parse_owner_key("ed25519:bad").is_none());
        assert!(parse_owner_key("rsa:00").is_none());
        assert!(
            is_env_name("_FOO_1") && !is_env_name("") && !is_env_name("1A") && !is_env_name("A-B")
        );
        assert!(
            is_label_key("a.b_c/d-1")
                && !is_label_key("")
                && !is_label_key("_bad")
                && !is_label_key("a$b")
        );
        assert!(is_hostname("a-1.example.com") && !is_hostname("") && !is_hostname("-bad.com"));
        assert_eq!(canonical_decimal("01"), None);
        assert!(!is_abs_path("relative"));

        assert_eq!(
            check_image(&format!("{}@sha256:{D}", "a".repeat(500))),
            Err("image-digest")
        );
        assert_eq!(check_image("nginx@md5:1234"), Err("image-digest"));
        assert_eq!(check_image("nginx@sha256:bad"), Err("image-digest"));
        assert_eq!(
            check_image(&format!("BAD..HOST/a@sha256:{D}")),
            Err("image-digest")
        );
        assert_eq!(
            check_image(&format!("a//b@sha256:{D}")),
            Err("image-digest")
        );
        assert_eq!(
            check_image(&format!("a/b___c@sha256:{D}")),
            Err("image-digest")
        );

        assert_eq!(parse_duration("2m"), Some(120_000_000_000));
        assert_eq!(parse_duration("1h"), Some(3_600_000_000_000));
        assert_eq!(parse_duration("5d"), None);
        assert_eq!(parse_size(&Node::Str("10b".to_owned())), Some(10));
        assert_eq!(parse_size(&Node::Str("2k".to_owned())), Some(2048));
        assert_eq!(parse_size(&Node::Str("1g".to_owned())), Some(1 << 30));
        assert_eq!(parse_size(&Node::Str("42".to_owned())), Some(42));
        assert_eq!(parse_size(&Node::Bool(true)), None);
        assert_eq!(parse_cpus(&Node::Int(4)), Some(Cpus::Int(4)));
        assert_eq!(parse_cpus(&Node::Str("4".to_owned())), Some(Cpus::Int(4)));
        assert_eq!(
            parse_cpus(&Node::Str("0.25".to_owned())),
            Some(Cpus::Decimal("0.25".to_owned()))
        );
        assert_eq!(parse_cpus(&Node::Str("1.50".to_owned())), None);
        assert_eq!(parse_cpus(&Node::Bool(false)), None);
        assert!(
            is_canonical_ip("192.0.2.1")
                && is_canonical_ip("2001:db8::1")
                && !is_canonical_ip("nope")
        );

        assert!(as_map(&Node::Int(1), "r", "w").is_err());
        assert!(as_list(&Node::Int(1), "r", "w").is_err());
        assert!(as_str(&Node::Int(1), "r", "w").is_err());
        assert!(as_bool(&Node::Int(1), "r", "w").is_err());
        assert!(nonempty_str_list(&Node::List(vec![]), "r", "w").is_err());
        assert!(duration(&Node::Str("0s".to_owned()), "w").is_err());
        assert!(size(&Node::Str("0".to_owned()), "w").is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single compose fixture exercising all 28 service keys together"
    )]
    fn full_service_options_and_top_level_x_hippius_rejections() {
        let pk = hex(SigningKey::from_bytes(&[9_u8; 32])
            .verifying_key()
            .as_bytes());
        // Rich valid compose exercising every service option, mount kind, healthcheck, ulimit, etc.
        let rich = format!(
            "x-hippius:\n\
             \x20 version: 1\n\
             \x20 logs: \"public\"\n\
             \x20 secrets_source: \"bundle\"\n\
             \x20 secrets:\n\
             \x20   - \"DB_PASS\"\n\
             \x20 upgrade_from:\n\
             \x20   - \"{D}\"\n\
             volumes:\n\
             \x20 data:\n\
             networks:\n\
             \x20 backend:\n\
             services:\n\
             \x20 db:\n\
             \x20   image: \"postgres@sha256:{D}\"\n\
             \x20 cache:\n\
             \x20   image: \"redis@sha256:{D}\"\n\
             \x20 app:\n\
             \x20   image: \"nginx@sha256:{D}\"\n\
             \x20   command:\n\
             \x20     - \"/bin/app\"\n\
             \x20   entrypoint:\n\
             \x20     - \"/init\"\n\
             \x20   environment:\n\
             \x20     APP_ENV: \"prod\"\n\
             \x20   expose:\n\
             \x20     - \"8080\"\n\
             \x20   volumes:\n\
             \x20     - type: \"volume\"\n\
             \x20       source: \"data\"\n\
             \x20       target: \"/data\"\n\
             \x20       read_only: true\n\
             \x20     - type: \"tmpfs\"\n\
             \x20       target: \"/scratch\"\n\
             \x20       tmpfs:\n\
             \x20         size: \"16m\"\n\
             \x20   tmpfs:\n\
             \x20     - \"/tmp\"\n\
             \x20   depends_on:\n\
             \x20     db:\n\
             \x20       condition: \"service_healthy\"\n\
             \x20       required: false\n\
             \x20     cache:\n\
             \x20       condition: \"service_started\"\n\
             \x20   restart: \"always\"\n\
             \x20   healthcheck:\n\
             \x20     test:\n\
             \x20       - \"CMD\"\n\
             \x20       - \"/ok\"\n\
             \x20     interval: \"5s\"\n\
             \x20     timeout: \"2s\"\n\
             \x20     start_period: \"1s\"\n\
             \x20     start_interval: \"500ms\"\n\
             \x20     retries: 3\n\
             \x20     disable: false\n\
             \x20   working_dir: \"/app\"\n\
             \x20   user: \"1000:1000\"\n\
             \x20   read_only: true\n\
             \x20   init: true\n\
             \x20   mem_limit: \"128m\"\n\
             \x20   shm_size: \"64m\"\n\
             \x20   cpus: \"0.5\"\n\
             \x20   pids_limit: 64\n\
             \x20   stop_grace_period: \"10s\"\n\
             \x20   cap_drop:\n\
             \x20     - \"ALL\"\n\
             \x20   ulimits:\n\
             \x20     nofile: 1024\n\
             \x20     nproc:\n\
             \x20       soft: 10\n\
             \x20       hard: 20\n\
             \x20   stop_signal: \"SIGTERM\"\n\
             \x20   labels:\n\
             \x20     app.tier: \"web\"\n\
             \x20   hostname: \"app\"\n\
             \x20   networks:\n\
             \x20     - \"default\"\n\
             \x20     - \"backend\"\n\
             \x20   extra_hosts:\n\
             \x20     - \"api.example=192.0.2.5\"\n\
             \x20   secrets:\n\
             \x20     - \"DB_PASS\"\n"
        );
        let parsed = parse(rich.as_bytes()).unwrap();
        assert_eq!(parsed.x_hippius.logs_mode(), "public");
        assert_eq!(
            parsed.x_hippius.effective_secrets_persistence(),
            SecretsPersistence::Sealed
        );
        assert!(parsed.x_hippius.guest_socket_for("app").is_none());

        // Sealed persistence when explicitly specified.
        let sealed = format!(
            "x-hippius:\n  version: 1\n  secrets_source: \"owner\"\n  secrets_persistence: \"sealed\"\n  secrets:\n    - \"K\"\n  owner_keys:\n    - \"ed25519:{pk}\"\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    user: \"app\"\n"
        );
        assert_eq!(
            parse(sealed.as_bytes())
                .unwrap()
                .x_hippius
                .effective_secrets_persistence(),
            SecretsPersistence::Sealed
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "closed table of top-level and x-hippius grammar rejection rules"
    )]
    fn compose_and_x_hippius_rejection_rules() {
        let pk = hex(SigningKey::from_bytes(&[9_u8; 32])
            .verifying_key()
            .as_bytes());
        assert!(Compose::from_node(&Node::Int(1)).is_err());
        // Empty guest_socket / tmpfs / depends_on via Node AST (since restricted YAML empty block is Null).
        let xh_empty_gs = Node::Map(vec![
            ("version".to_owned(), Node::Int(1)),
            ("guest_socket".to_owned(), Node::Map(vec![])),
        ]);
        assert!(parse_x_hippius(&xh_empty_gs).is_err());
        assert!(parse_tmpfs_opts(&Node::Map(vec![]), "w").is_err());
        let empty_ctx = Ctx {
            volumes: &BTreeSet::new(),
            networks: &BTreeSet::new(),
            services: &BTreeSet::from(["a".to_owned()]),
            secrets: &BTreeSet::new(),
        };
        assert!(parse_depends_on(&Node::List(vec![]), "w", &empty_ctx).is_err());
        assert!(parse_depends_on(&Node::Int(1), "w", &empty_ctx).is_err());

        // > 64 services and > 10_000 depends_on paths (15 layers of 2 services = 2^14 = 16_384 paths).
        let mut many_svcs = String::from("x-hippius:\n  version: 1\nservices:\n");
        for i in 0..=MAX_SERVICES {
            many_svcs.push_str(&format!("  s{i}:\n    image: \"x@sha256:{D}\"\n"));
        }
        assert!(
            parse(many_svcs.as_bytes())
                .unwrap_err()
                .starts_with("service-count:")
        );

        let mut ladder = String::from("x-hippius:\n  version: 1\nservices:\n");
        for layer in 0..15 {
            for side in ['a', 'b'] {
                ladder.push_str(&format!("  l{layer}{side}:\n    image: \"x@sha256:{D}\"\n"));
                if layer > 0 {
                    let prev = layer - 1;
                    ladder.push_str(&format!(
                        "    depends_on:\n      - \"l{prev}a\"\n      - \"l{prev}b\"\n"
                    ));
                }
            }
        }
        assert!(
            parse(ladder.as_bytes())
                .unwrap_err()
                .starts_with("depends-on-complexity:")
        );

        // > 16 owner_keys.
        let mut many_ok = String::from(
            "x-hippius:\n  version: 1\n  logs: \"owner\"\n  tls:\n    port: 443\n    upstream: \"a:80\"\n  owner_keys:\n",
        );
        for k_idx in 1..=18_u8 {
            let k = hex(SigningKey::from_bytes(&[k_idx; 32])
                .verifying_key()
                .as_bytes());
            many_ok.push_str(&format!("    - \"ed25519:{k}\"\n"));
        }
        many_ok.push_str(&format!("services:\n  a:\n    image: \"x@sha256:{D}\"\n"));
        assert!(parse(many_ok.as_bytes()).is_err());

        let svc = format!("services:\n  a:\n    image: \"x@sha256:{D}\"\n");
        for bad_doc in [
            format!("foo: 1\nx-hippius:\n  version: 1\n{svc}"),
            format!("x-other: 1\nx-hippius:\n  version: 1\n{svc}"),
            format!(
                "x-hippius:\n  version: 1\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    volumes:\n      - x-bad: 1\n"
            ),
            svc.clone(),
            format!("x-hippius:\n  version: 1\nnetworks:\n  default:\n{svc}"),
            "x-hippius:\n  version: 1\n".to_owned(),
            "x-hippius:\n  version: 1\nservices: \"bad\"\n".to_owned(),
            format!("x-hippius:\n  version: 1\nservices:\n  _bad:\n    image: \"x@sha256:{D}\"\n"),
            format!("x-hippius:\n  version: 1\nvolumes:\n  _bad:\n{svc}"),
            format!("x-hippius:\n  version: 1\nvolumes:\n  v: \"opt\"\n{svc}"),
            format!("x-hippius:\n  foo: 1\n{svc}"),
            format!("x-hippius:\n  version: 2\n{svc}"),
            format!("x-hippius:\n  logs: \"none\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  secrets_source: \"bad\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  secrets_persistence: \"bad\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  logs: \"bad\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  upgrade_from:\n    - \"bad\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  secrets:\n    - \"bad\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  secrets:\n    - \"A\"\n    - \"A\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  owner_keys: \"bad\"\n{svc}"),
            format!("x-hippius:\n  version: 1\n  owner_keys:\n    - \"bad\"\n{svc}"),
            format!(
                "x-hippius:\n  version: 1\n  owner_keys:\n    - \"ed25519:{pk}\"\n    - \"ed25519:{pk}\"\n{svc}"
            ),
            format!(
                "x-hippius:\n  version: 1\n  owner_keys:\n    - \"ed25519:01{}\"\n{svc}",
                "00".repeat(31)
            ),
            format!("x-hippius:\n  version: 1\n  secrets_persistence: \"sealed\"\n{svc}"),
            format!(
                "x-hippius:\n  version: 1\n  secrets_source: \"owner\"\n  owner_keys:\n    - \"ed25519:{pk}\"\n{svc}"
            ),
            format!("x-hippius:\n  version: 1\n  owner_keys:\n    - \"ed25519:{pk}\"\n{svc}"),
            format!(
                "x-hippius:\n  version: 1\n  logs: \"owner\"\n  owner_keys:\n    - \"ed25519:{pk}\"\n{svc}"
            ),
            format!("x-hippius:\n  version: 1\n  guest_socket:\n    a:\n      foo: true\n{svc}"),
            format!(
                "x-hippius:\n  version: 1\n  guest_socket:\n    a:\n      derive_key: \"bad\"\n{svc}"
            ),
            format!("x-hippius:\n  version: 1\n  guest_socket:\n    a:\n      quote: false\n{svc}"),
            format!("x-hippius:\n  version: 1\n  tls:\n    foo: 1\n{svc}"),
            format!("x-hippius:\n  version: 1\n  tls:\n    port: 0\n{svc}"),
            format!("x-hippius:\n  version: 1\n  tls:\n    port: 9443\n{svc}"),
            format!("x-hippius:\n  version: 1\n  tls:\n    port: 443\n{svc}"),
        ] {
            assert!(parse(bad_doc.as_bytes()).is_err(), "{bad_doc}");
        }
        // Empty owner_keys list via Node AST.
        let xh_empty_ok = Node::Map(vec![
            ("version".to_owned(), Node::Int(1)),
            ("owner_keys".to_owned(), Node::List(vec![])),
        ]);
        assert!(parse_x_hippius(&xh_empty_ok).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "closed table of cross-service and per-field service rejection rules"
    )]
    fn cross_checks_and_service_field_rejections() {
        let pk = hex(SigningKey::from_bytes(&[9_u8; 32])
            .verifying_key()
            .as_bytes());
        // Cross-check rejections: dup port across services, tls port/upstream, guest_socket, master seed.
        for bad_cross in [
            format!(
                "x-hippius:\n  version: 1\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    ports:\n      - \"8080:80\"\n  b:\n    image: \"x@sha256:{D}\"\n    ports:\n      - \"8080:81\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  tls:\n    port: 8080\n    upstream: \"a:80\"\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    ports:\n      - \"8080:80\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  tls:\n    port: 443\n    upstream: \"nocolon\"\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  tls:\n    port: 443\n    upstream: \"ghost:80\"\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  guest_socket:\n    ghost:\n      quote: true\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  guest_socket:\n    a:\n      quote: true\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    tmpfs:\n      - \"/run/hippius\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  secrets:\n    - \"APP_MASTER_SEED\"\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n    secrets:\n      - \"APP_MASTER_SEED\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  guest_socket:\n    a:\n      derive_key: true\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  secrets_source: \"owner\"\n  secrets:\n    - \"K\"\n  owner_keys:\n    - \"ed25519:{pk}\"\n  guest_socket:\n    a:\n      derive_key: true\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n"
            ),
            format!(
                "x-hippius:\n  version: 1\n  secrets:\n    - \"APP_MASTER_SEED\"\nservices:\n  a:\n    image: \"x@sha256:{D}\"\n"
            ),
        ] {
            assert!(parse(bad_cross.as_bytes()).is_err(), "{bad_cross}");
        }

        // Service-level field rejections.
        let hdr = "x-hippius:\n  version: 1\n  secrets:\n    - \"S\"\nservices:\n  b:\n    image: \"x@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n  a:\n";
        for snippet in [
            format!("    image: \"localhost:5000/a@sha256:{D}\"\n"),
            "    image: \"nginx:latest\"\n".to_owned(),
            "    restart: \"no\"\n".to_owned(),
            format!("    image: \"x@sha256:{D}\"\n    tmpfs:\n      - \"/t\"\n      - \"/t\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    environment:\n      \"1BAD\": \"x\"\n"),
            format!(
                "    image: \"x@sha256:{D}\"\n    ports:\n      - \"8080:80\"\n      - \"8080:81\"\n"
            ),
            format!("    image: \"x@sha256:{D}\"\n    ports:\n      - \"8080:80/udp\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    ports:\n      - \"8080:80/sctp\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    ports:\n      - \"127.0.0.1:8080:80\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    ports:\n      - \"0:80\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    expose:\n      - \"0\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    expose:\n      - \"80\"\n      - \"80\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    tmpfs:\n      - \"rel\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    restart: \"never\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    working_dir: \"rel\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    user: \"\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    cpus: \"0\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    pids_limit: 0\n"),
            format!("    image: \"x@sha256:{D}\"\n    cap_drop:\n      - \"bad\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    ulimits:\n      \"BAD\": 1\n"),
            format!("    image: \"x@sha256:{D}\"\n    ulimits:\n      nofile: \"x\"\n"),
            format!(
                "    image: \"x@sha256:{D}\"\n    ulimits:\n      nofile:\n        soft: \"x\"\n"
            ),
            format!("    image: \"x@sha256:{D}\"\n    ulimits:\n      nofile:\n        other: 1\n"),
            format!(
                "    image: \"x@sha256:{D}\"\n    ulimits:\n      nofile:\n        soft: 5\n        hard: 2\n"
            ),
            format!("    image: \"x@sha256:{D}\"\n    stop_signal: \"TERM\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    labels:\n      \"_bad\": \"v\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    labels:\n      com.docker.x: \"v\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    hostname: \"Bad\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    networks:\n      - \"ghost\"\n"),
            format!(
                "    image: \"x@sha256:{D}\"\n    networks:\n      - \"default\"\n      - \"default\"\n"
            ),
            format!("    image: \"x@sha256:{D}\"\n    extra_hosts:\n      - \"bad\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    secrets:\n      - \"NOPE\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    secrets:\n      - \"S\"\n      - \"S\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    privileged: true\n"),
            format!("    image: \"x@sha256:{D}\"\n    volumes:\n      - \"/a:/b\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    volumes:\n      - 1\n"),
            format!("    image: \"x@sha256:{D}\"\n    volumes:\n      - target: \"/a\"\n"),
            format!(
                "    image: \"x@sha256:{D}\"\n    volumes:\n      - type: \"bind\"\n        target: \"/a\"\n"
            ),
            format!(
                "    image: \"x@sha256:{D}\"\n    volumes:\n      - type: \"tmpfs\"\n        source: \"v\"\n        target: \"/a\"\n"
            ),
            format!(
                "    image: \"x@sha256:{D}\"\n    volumes:\n      - type: \"tmpfs\"\n        target: \"rel\"\n"
            ),
            format!(
                "    image: \"x@sha256:{D}\"\n    volumes:\n      - type: \"volume\"\n        source: \"ghost\"\n        target: \"/a\"\n"
            ),
            format!(
                "    image: \"x@sha256:{D}\"\n    volumes:\n      - type: \"tmpfs\"\n        target: \"/a\"\n        tmpfs:\n          mode: 1\n"
            ),
            format!("    image: \"x@sha256:{D}\"\n    depends_on:\n      - \"ghost\"\n"),
            format!("    image: \"x@sha256:{D}\"\n    depends_on:\n      - \"b\"\n      - \"b\"\n"),
            format!(
                "    image: \"x@sha256:{D}\"\n    depends_on:\n      b:\n        condition: \"bad\"\n"
            ),
            format!(
                "    image: \"x@sha256:{D}\"\n    depends_on:\n      b:\n        other: true\n"
            ),
            format!(
                "    image: \"x@sha256:{D}\"\n    depends_on:\n      b:\n        required: true\n"
            ),
            format!(
                "    image: \"x@sha256:{D}\"\n    healthcheck:\n      test:\n        - \"BAD\"\n"
            ),
            format!("    image: \"x@sha256:{D}\"\n    healthcheck:\n      retries: 0\n"),
            format!("    image: \"x@sha256:{D}\"\n    healthcheck:\n      other: 1\n"),
            format!("    image: \"x@sha256:{D}\"\n    healthcheck:\n      retries: 1\n"),
        ] {
            let full = format!("{hdr}{snippet}");
            assert!(parse(full.as_bytes()).is_err(), "{full}");
        }
    }

    #[test]
    fn parses_and_validates_x_hippius_tls_alpn() {
        let svc = format!("services:\n  web:\n    image: \"x@sha256:{D}\"\n");
        let without_alpn = format!(
            "x-hippius:\n  version: 1\n  tls:\n    port: 443\n    upstream: \"web:8080\"\n{svc}"
        );
        let parsed = parse(without_alpn.as_bytes()).unwrap();
        assert_eq!(
            parsed.x_hippius.tls,
            Some(Tls {
                port: 443,
                upstream: "web:8080".to_owned(),
                alpn: None,
            })
        );

        for protos in [
            vec!["h2", "http/1.1"],
            vec!["http/1.1", "h2"],
            vec!["h2"],
            vec!["http/1.1"],
        ] {
            let mut doc = String::from(
                "x-hippius:\n  version: 1\n  tls:\n    port: 443\n    upstream: \"web:8080\"\n    alpn:\n",
            );
            for p in &protos {
                doc.push_str(&format!("      - \"{p}\"\n"));
            }
            doc.push_str(&svc);
            let c = parse(doc.as_bytes()).unwrap();
            let expected: Vec<String> = protos.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(
                c.x_hippius.tls,
                Some(Tls {
                    port: 443,
                    upstream: "web:8080".to_owned(),
                    alpn: Some(expected),
                })
            );
        }

        // Empty list via Node AST (restricted YAML rejects flow `[]` at tokenization and parses empty block as Null).
        let empty_alpn_node = Node::Map(vec![
            ("port".to_owned(), Node::Int(443)),
            ("upstream".to_owned(), Node::Str("web:8080".to_owned())),
            ("alpn".to_owned(), Node::List(vec![])),
        ]);
        assert_eq!(
            parse_tls(&empty_alpn_node),
            Err("x-hippius-value: `x-hippius.tls.alpn` needs at least one protocol".to_owned())
        );

        for (alpn_yaml, expected_err) in [
            (
                "    alpn:\n",
                "x-hippius-value: `x-hippius.tls.alpn` must be a list, not a null",
            ),
            (
                "    alpn: \"h2\"\n",
                "x-hippius-value: `x-hippius.tls.alpn` must be a list, not a string",
            ),
            (
                "    alpn:\n      - 1\n",
                "x-hippius-value: `x-hippius.tls.alpn` must be a quoted string, not a integer",
            ),
            (
                "    alpn:\n      - \"h2\"\n      - \"h2\"\n",
                "x-hippius-value: `x-hippius.tls.alpn` entries are distinct values from `\"h2\"`, `\"http/1.1\"`",
            ),
            (
                "    alpn:\n      - \"h3\"\n",
                "x-hippius-value: `x-hippius.tls.alpn` entries are distinct values from `\"h2\"`, `\"http/1.1\"`",
            ),
            (
                "    alpn:\n      - \"hippius-evidence/1\"\n",
                "x-hippius-value: `x-hippius.tls.alpn` entries are distinct values from `\"h2\"`, `\"http/1.1\"`",
            ),
        ] {
            let doc = format!(
                "x-hippius:\n  version: 1\n  tls:\n    port: 443\n    upstream: \"web:8080\"\n{alpn_yaml}{svc}"
            );
            assert_eq!(parse(doc.as_bytes()), Err(expected_err.to_owned()), "{doc}");
        }

        let unknown_key = format!(
            "x-hippius:\n  version: 1\n  tls:\n    port: 443\n    upstream: \"web:8080\"\n    foo: \"bar\"\n{svc}"
        );
        assert_eq!(
            parse(unknown_key.as_bytes()),
            Err("x-hippius-key: `x-hippius.tls.foo`".to_owned())
        );
    }
}
