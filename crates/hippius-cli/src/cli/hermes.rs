//! The grammar of `hippius hermes`: confidential All-in-One Hermes agent instances (`/api/hermes/`),
//! `SayGM` model catalog, PAYG inference usage and spending caps, encrypted S3 snapshots and
//! restore, and the local pinned TLS 1.3 loopback tunnel (`127.0.0.1:9119` -> `hermes-gate`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use clap::builder::TypedValueParser as _;
use clap::{Args, Subcommand, ValueEnum};

use crate::cli::compute::{flavor, ssh_login_user};
use crate::cli::seal::guardian_endpoint_arg;
use crate::cli::values::{Charset, Dash, Spaces, label, word};
use crate::cli::{HermesTarget, OneTimeSecret, VmId, examples, region};
use crate::units::Decimal;

/// Default `SayGM` model identifier for `hippius hermes launch` (`claude-sonnet-5-5`, matching the
/// backend and console default).
pub(crate) const DEFAULT_HERMES_MODEL: &str = "claude-sonnet-5-5";

/// Validates `--max-connections <COUNT>` (`>= 1`).
pub(crate) fn parse_max_connections(raw: &str) -> Result<u64, String> {
    raw.trim()
        .parse::<u64>()
        .ok()
        .filter(|&n| n >= 1)
        .ok_or_else(|| "a connection count must be an integer `>= 1`".to_owned())
}
/// Default local bind address for `hippius hermes tunnel` (`127.0.0.1:9119`).
pub(crate) const DEFAULT_HERMES_TUNNEL_BIND: &str = "127.0.0.1:9119";

/// Micro-USD per US dollar (`1 USD = 1_000_000` micro-USD).
pub(crate) const MICROS_PER_USD: u64 = 1_000_000;

/// Maximum integer dollar digits accepted by [`parse_usd_to_micros`] (`12` digits = `$999_999_999_999`).
const MAX_USD_WHOLE_DIGITS: usize = 12;

/// Validates a `SayGM` model identifier (`1..=128` ASCII characters, matching `hermes-gate`'s
/// `is_valid_model_slug`: either `<model>` with `[A-Za-z0-9._:-]+` or `<provider>/<model>` with
/// non-empty `[A-Za-z0-9._-]+` halves, rejecting leading `-`, leading/trailing/double `/`, and
/// `..`).
pub(crate) fn hermes_model_id(raw: &str) -> Result<String, String> {
    let refusal = || {
        "a model id is 1 to 128 ASCII letters, digits, `.`, `_`, `:`, or `-` (or `provider/model` \
         with one `/`), without `..` or a leading `-`, such as `claude-sonnet-5-5` or \
         `anthropic/claude-sonnet-5-5`"
            .to_owned()
    };
    if raw.is_empty() || raw.len() > 128 || raw == "." || raw.starts_with('-') || raw.contains("..")
    {
        return Err(refusal());
    }
    let valid = match raw.split_once('/') {
        Some((provider, model)) => {
            let valid_half = |part: &str| {
                !part.is_empty()
                    && part != "."
                    && !part.starts_with('-')
                    && !part.contains('/')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            };
            valid_half(provider) && valid_half(model)
        }
        None => raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')),
    };
    if !valid {
        return Err(refusal());
    }
    Ok(raw.to_owned())
}

/// Validates a Hermes encrypted S3 snapshot identifier (`1..=128` slug characters).
pub(crate) fn hermes_snapshot_id(raw: &str) -> Result<String, String> {
    word(
        raw,
        1..=128,
        Charset::Slug,
        Dash::Refused,
        "a snapshot id is 1 to 128 letters, digits, `-`, and `_`, and cannot start with `-`",
    )
}

/// Validates a Hermes instance label (`1..=64` visible characters on one line).
fn hermes_name(raw: &str) -> Result<String, String> {
    label(raw, 1..=64, Spaces::Trimmed, "an instance name")
}

/// Validates an optional 64-character hexadecimal Ed25519 guardian public key.
pub(crate) fn guardian_pubkey_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(trimmed.to_ascii_lowercase())
    } else {
        Err(
            "a guardian public key is 64 hexadecimal characters (`0-9`, `a-f`), from \
             `hippius compute seal status`"
                .to_owned(),
        )
    }
}

/// Validates an optional 64-character hexadecimal SHA-256 `SubjectPublicKeyInfo` pin.
pub(crate) fn spki_sha256_arg(raw: &str) -> Result<String, String> {
    hippius::hermes_tunnel::parse_spki_pin_hex(raw, "--pin-spki-sha256")
        .map(|_| raw.trim().to_ascii_lowercase())
        .map_err(|err| err.message().to_owned())
}

/// Parses a non-negative USD string (with up to 7 fractional digits, or more when trailing zeros)
/// into integer micro-USD (`round(usd * 1_000_000)`, half-away-from-zero on the 7th decimal digit,
/// using exact integer arithmetic with zero floating-point drift). Positive sub-micro amounts
/// (`0 < usd < 0.000001`) are refused rather than rounded to `$0`.
pub(crate) fn parse_usd_to_micros(raw: &str) -> Result<u64, String> {
    let refusal = || {
        "a spend cap must be `>= 0` USD (a non-negative USD amount such as `50`, `15.25`, or \
         `0.125`, or `none` on `hermes caps` to reset to the account default)"
            .to_owned()
    };
    let raw_trimmed = raw.trim();
    let trimmed = raw_trimmed.strip_prefix('$').unwrap_or(raw_trimmed);
    let amount = Decimal::parse(trimmed).ok_or_else(refusal)?;
    let (whole_sig, frac_sig) = amount.significant();
    if whole_sig.len() > MAX_USD_WHOLE_DIGITS || frac_sig.len() > 7 {
        return Err(refusal());
    }
    let whole = whole_sig
        .bytes()
        .fold(0_u64, |acc, b| acc * 10 + u64::from(b - b'0'));
    let padded_7 = format!("{frac_sig:0<7}");
    let tenths_of_micro: u64 = padded_7[..7]
        .parse()
        .expect("padded_7[..7] holds 7 ASCII digits");
    if whole == 0 && tenths_of_micro > 0 && tenths_of_micro < 10 {
        return Err(
            "a positive spend cap must be at least `$0.000001` (`1` micro-USD), or `0` to block \
             all spend"
                .to_owned(),
        );
    }
    let micros_frac = (tenths_of_micro + 5) / 10;
    whole
        .checked_mul(MICROS_PER_USD)
        .and_then(|w| w.checked_add(micros_frac))
        .ok_or_else(refusal)
}

/// Formats integer micro-USD (`1_000_000 = $1.00`) into a clean decimal USD string (`"50.00"`,
/// `"0.125000"` trimmed to at least 2 decimal places).
pub(crate) fn format_micros_as_usd(micros: u64) -> String {
    let whole = micros / MICROS_PER_USD;
    let frac = micros % MICROS_PER_USD;
    let frac6 = format!("{frac:06}");
    let trimmed = frac6.trim_end_matches('0');
    if trimmed.len() <= 2 {
        format!("{whole}.{:02}", frac / 10_000)
    } else {
        format!("{whole}.{trimmed}")
    }
}

/// A USD spend cap setting accepted by `hippius hermes caps`: either a concrete micro-USD ceiling
/// or `none` / `default` to clear the override back to the operator default (`null` on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HermesUsdCap {
    Micros(u64),
    Clear,
}

impl HermesUsdCap {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("default") {
            return Ok(Self::Clear);
        }
        parse_usd_to_micros(trimmed).map(Self::Micros)
    }
}

/// Scheduled encrypted S3 backup cadence for `hippius hermes launch --backup-every`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum HermesBackupEvery {
    /// Every hour (3600 seconds)
    #[value(name = "1h")]
    OneHour,
    /// Every 6 hours (21600 seconds)
    #[value(name = "6h")]
    SixHours,
    /// Every 24 hours (86400 seconds)
    #[value(name = "24h")]
    TwentyFourHours,
    /// Manual snapshots only (0 seconds)
    #[value(name = "off")]
    Off,
}

impl HermesBackupEvery {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::OneHour => "1h",
            Self::SixHours => "6h",
            Self::TwentyFourHours => "24h",
            Self::Off => "off",
        }
    }

    pub(crate) const fn seconds(self) -> u32 {
        match self {
            Self::OneHour => 3600,
            Self::SixHours => 21_600,
            Self::TwentyFourHours => 86_400,
            Self::Off => 0,
        }
    }
}

/// Parses `--bind <HOST:PORT>` for `hippius hermes tunnel` (supporting `127.0.0.1:9119`,
/// `[::1]:9119`, `localhost:9119`, or `:0` ephemeral ports).
pub(crate) fn parse_tunnel_bind(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some(port_str) = trimmed
        .strip_prefix("localhost:")
        .or_else(|| trimmed.strip_prefix(':'))
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    Err(
        "a tunnel bind address is `IP:PORT`, `localhost:PORT`, or `:PORT` (such as \
         `127.0.0.1:9119`, `[::1]:9119`, or `:0`)"
            .to_owned(),
    )
}

#[derive(Debug, Subcommand)]
pub(crate) enum Hermes {
    /// List available SayGM inference models, tiers, and USD per million token pricing
    ///
    /// GET /api/hermes/models/: prints the SayGM model catalog available to Hermes confidential
    /// agent instances, including model ids, providers, tiers, and input, output, cache-read, and
    /// cache-write USD pricing per million tokens.
    #[command(after_help = examples(&[
        "hippius hermes models",
    ]))]
    Models,
    /// List the account's Hermes confidential agent instances
    ///
    /// GET /api/hermes/instances/: returns every live Hermes instance in the selected account and
    /// project in the standard list envelope, with its vm_id, name, state, flavor, default_model,
    /// key_mode, and backup_bucket_name.
    #[command(alias = "ls", after_help = examples(&[
        "hippius hermes list",
        "hippius hermes list --json",
    ]))]
    List,
    /// Launch a confidential Hermes agent instance; spends money and returns a dashboard session token shown once by the API: needs --yes and --secret-file or --reveal
    ///
    /// POST /api/hermes/instances/ asks the backend to launch what it describes as a hardened AMD
    /// SEV-SNP confidential VM with zero public IP and no SSH daemon, managed S3 encrypted backup
    /// storage, and SayGM PAYG inference routing; hippius does not verify the attestation. Encrypted
    /// backup storage requires an active S3 master key on the account (create one first with
    /// hippius s3 tokens create --kind master --secret-file s3.secret --yes if needed). When
    /// --monthly-cap or --daily-cap is passed, monthly_cap_micros and routine_daily_cap_micros are
    /// included atomically in the launch request body (--daily-cap cannot exceed --monthly-cap).
    ///
    /// Because the answer carries session_token (or dashboard_password), which the API shows once
    /// and which remains reusable across web, desktop, and mobile sessions until rotated with
    /// hippius hermes rotate-password, pass --secret-file <path> to write it exclusively to a new
    /// mode-0600 file right when the launch answer arrives (before any --wait readiness poll), or
    /// --reveal to print it on stdout instead. With --sealed, the instance boots in customer
    /// key_mode bound to --guardian-pubkey or the local seal vault at
    /// ~/.config/hippius/seal_vault.json; run hippius compute seal agent to release the disk key on
    /// boots and reboots, or pass --passphrase-stdin (or hippius hermes unlock <vm_id>) to unlock
    /// first boot.
    #[command(alias = "create", after_help = examples(&[
        "hippius hermes launch --name research-agent --secret-file hermes-pass.txt --yes",
        "hippius hermes launch --size medium --model claude-sonnet-5-5 --secret-file hermes-pass.txt --yes",
        "hippius hermes launch --size large --region FR --backup-every 1h --monthly-cap 100 --daily-cap 25 --reveal --yes",
        "hippius hermes launch --sealed --passphrase-stdin --secret-file hermes-pass.txt --yes",
    ]))]
    Launch(Box<HermesLaunch>),
    /// Verify a sealed Hermes instance's AMD SEV-SNP boot measurement and release its customer-held disk key
    ///
    /// Reads GET /api/hermes/instances/<vm_id>/ and connects to the zero-secret guardian unlock
    /// relay via a single-use POST /api/hermes/instances/<vm_id>/unlock-ticket/ WebSocket session,
    /// verifies all 6 local AMD SEV-SNP attestation, closed cmdline grammar v2, launch digest,
    /// REPORT_DATA, and anti-rollback volume stamp gates, and wraps share_C directly to the
    /// attested guest's ephemeral X25519 key under RFC 9180 Base-mode HPKE. Run hippius compute
    /// seal agent to watch and unlock sealed Hermes instances automatically across reboots.
    #[command(after_help = examples(&[
        "hippius hermes unlock vm-1a2b --passphrase-stdin",
        "hippius hermes unlock vm-1a2b --timeout 180 --passphrase-stdin --ovmf-file ovmf.fd",
    ]))]
    Unlock(HermesUnlock),
    /// Inspect one Hermes instance, including status, SEV-SNP attestation, model, backup bucket, and secret redaction counts
    ///
    /// GET /api/hermes/instances/<vm_id>/: prints the full instance document, and in text mode
    /// notes a concise summary of its status, SEV-SNP attestation state, default model, encrypted
    /// S3 backup bucket, and secret-redaction count. The attestation state is what the backend
    /// reports; hippius receives no attestation report and verifies nothing itself.
    #[command(alias = "get", after_help = examples(&[
        "hippius hermes info vm-1a2b",
    ]))]
    Info(HermesTarget),
    /// Power a stopped Hermes instance on
    ///
    /// POST /api/hermes/instances/<vm_id>/power/ with action start. An instance that is already
    /// running answers 409 conflict.
    #[command(after_help = examples(&[
        "hippius hermes start vm-1a2b",
    ]))]
    Start(HermesTarget),
    /// Power a running Hermes instance off; needs --yes
    ///
    /// POST /api/hermes/instances/<vm_id>/power/ with action stop. Active tunnel connections end
    /// and the instance remains billed for reserved storage until deleted.
    #[command(after_help = examples(&[
        "hippius hermes stop vm-1a2b --yes",
    ]))]
    Stop(HermesTarget),
    /// Reboot a running Hermes instance; needs --yes
    ///
    /// POST /api/hermes/instances/<vm_id>/power/ with action reboot.
    #[command(after_help = examples(&[
        "hippius hermes reboot vm-1a2b --yes",
    ]))]
    Reboot(HermesTarget),
    /// Delete a Hermes instance while preserving its encrypted S3 snapshots; needs --yes
    ///
    /// DELETE /api/hermes/instances/<vm_id>/: decommissions the VM and revokes its instance S3
    /// sub-token, while preserving all encrypted S3 snapshots for hippius hermes backup list and
    /// hippius hermes launch --restore-from <snapshot_id>. Use hippius hermes backup delete
    /// <snapshot_id> --yes to purge a snapshot and stop its S3 storage billing.
    #[command(after_help = examples(&[
        "hippius hermes delete vm-1a2b --yes",
    ]))]
    Delete(HermesTarget),
    /// Switch a Hermes instance's default SayGM inference model
    ///
    /// PATCH /api/hermes/instances/<vm_id>/ with default_model set to MODEL_ID. See hippius
    /// hermes models for supported model identifiers.
    #[command(after_help = examples(&[
        "hippius hermes model vm-1a2b claude-opus-5-5",
    ]))]
    Model(HermesSetModel),
    /// Rotate a Hermes instance's dashboard session token and return the new credential shown once by the API; needs --yes and --secret-file or --reveal
    ///
    /// PATCH /api/hermes/instances/<vm_id>/ with rotate_dashboard_password true. Invalidates the
    /// previous credential and returns a new session_token shown once by the API and reusable
    /// across sessions until rotated again. Pass --secret-file <path> to write it exclusively to a
    /// new mode-0600 file or --reveal to print it on stdout instead.
    #[command(after_help = examples(&[
        "hippius hermes rotate-password vm-1a2b --secret-file hermes-new-pass.txt --yes",
        "hippius hermes rotate-password vm-1a2b --reveal --yes",
    ]))]
    RotatePassword(HermesRotatePassword),
    /// Read Hermes SayGM inference spend, token totals, caps, and per-model breakdown
    ///
    /// GET /api/hermes/usage/: reports today and month-to-date USD spend, request and token
    /// counters, active micro-USD spend caps, and per-model breakdown across the account's Hermes
    /// instances (optionally filtered to --id and a lookback --window in days).
    #[command(after_help = examples(&[
        "hippius hermes usage",
        "hippius hermes usage --id vm-1a2b --window 30",
    ]))]
    Usage(HermesUsage),
    /// Read or update Hermes monthly and daily SayGM spend caps in USD; needs --yes
    ///
    /// With no cap flags, sends GET /api/hermes/usage/limits/ without prompting and prints the
    /// account's current monthly and daily caps. When --monthly or --daily is passed, converts USD
    /// amounts to integer micro-USD (round(usd * 1000000), or null for none), refuses positive
    /// sub-micro amounts and any daily cap exceeding the monthly cap, reads the current limits
    /// first to check whether either cap may rise, asks for confirmation (or requires --yes) when a
    /// cap is raised or cleared, and sends PUT /api/hermes/usage/limits/.
    #[command(after_help = examples(&[
        "hippius hermes caps",
        "hippius hermes caps --monthly 100 --daily 25 --yes",
        "hippius hermes caps --monthly none --yes",
    ]))]
    Caps(HermesCaps),
    /// List, create, or delete encrypted S3 snapshots for Hermes instances
    #[command(subcommand, alias = "backups")]
    #[command(after_help = examples(&[
        "hippius hermes backup list",
        "hippius hermes backup list vm-1a2b",
        "hippius hermes backup create vm-1a2b --yes",
        "hippius hermes backup delete snap_0123456789abcdef --yes",
    ]))]
    Backup(HermesBackup),
    /// Restore a running Hermes instance in place from an encrypted S3 snapshot; needs --yes
    ///
    /// POST /api/hermes/instances/<vm_id>/restore/ with snapshot_id: overwrites the instance's
    /// workspace state from the selected encrypted S3 snapshot.
    #[command(after_help = examples(&[
        "hippius hermes restore vm-1a2b snap_0123456789abcdef --yes",
    ]))]
    Restore(HermesRestore),
    /// Bind a local loopback listener (127.0.0.1:9119) and splice TLS 1.3 pinned to the hermes-gate key over single-use WebSocket tunnel tickets; needs --pin-spki-sha256 or --trust-backend-pin the first time
    ///
    /// Listens on 127.0.0.1:9119 by default (or an OS-assigned ephemeral port with --bind :0 or
    /// --bind 127.0.0.1:0) so Hermes Desktop App or a local browser can connect to
    /// http://127.0.0.1:9119 with zero local VPN client or SSH port opening. Non-loopback bind
    /// addresses such as 0.0.0.0:9119 are refused unless --allow-lan is explicitly passed.
    ///
    /// For each incoming local TCP connection, hippius mints a fresh 30-second single-use ticket
    /// via POST /api/hermes/instances/<vm_id>/sockets/ with kind tunnel, upgrades the WebSocket,
    /// waits for the ready text control frame, sends ping text keepalives every 30 seconds,
    /// negotiates TLS 1.3 with the server holding the pinned key, and splices HTTP and WebSocket
    /// bytes bidirectionally through the API's relay.
    ///
    /// The relay sees no plaintext only if the pin names hermes-gate's own key. The backend
    /// supplies the certificate and asserts that its key is in hermes-gate inside the SEV-SNP
    /// CVM; hippius cannot verify that, so it never trusts that key alone. The pin is the key
    /// pinned for this vm_id on an earlier run (hermes-gate-pins/<vm_id> beside the config file,
    /// ~/.hippius/hermes-gate-pins/<vm_id> by default), else the key given by --pin-spki-sha256
    /// (64 hex SHA-256 of the key, checked out of band), else, with --trust-backend-pin, the key
    /// the backend names now. Once the port is bound, before any TLS handshake, a new pin is
    /// printed and recorded for later runs. A certificate from the backend was checked to be
    /// valid and to hold the pinned key; a digest with no certificate was compared with the pin,
    /// but nothing shows it belongs to a real key. If the backend names no key (no certificate
    /// and no digest), nothing checks --pin-spki-sha256, so a mistyped one stays pinned until
    /// that file is deleted. Pins are keyed by vm_id only
    /// and are never replaced: to pin another key, delete that file. A backend key other than
    /// the pin or not 64 hex digits, at start or in any ticket, and a --pin-spki-sha256 other
    /// than the recorded pin, exit 1 validation (a ticket's, HTTP 502 to the local client); with
    /// no pin at all it exits 2 usage, naming the backend's key to compare out of band.
    #[command(after_help = examples(&[
        "hippius hermes tunnel vm-1a2b --pin-spki-sha256 \
         0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "hippius hermes tunnel vm-1a2b --trust-backend-pin",
        "hippius hermes tunnel vm-1a2b --bind 127.0.0.1:9119",
        "hippius hermes tunnel vm-1a2b --bind :0 --trust-backend-pin",
    ]))]
    Tunnel(HermesTunnel),
}

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent command-line switch parsed by clap"
)]
pub(crate) struct HermesLaunch {
    /// Optional human-readable instance label
    #[arg(long, value_name = "NAME", value_parser = hermes_name)]
    pub(crate) name: Option<String>,
    /// VM size code (small, medium, or large; also accepted as --flavor)
    #[arg(
        long = "size",
        alias = "flavor",
        value_name = "SIZE",
        default_value = "medium",
        value_parser = flavor
    )]
    pub(crate) size: String,
    /// Two-letter ISO 3166-1 alpha-2 region code, such as FR or DE
    #[arg(long, value_name = "CC", value_parser = region)]
    pub(crate) region: Option<String>,
    /// Default SayGM model identifier from hippius hermes models
    #[arg(
        long,
        value_name = "MODEL_ID",
        default_value = DEFAULT_HERMES_MODEL,
        value_parser = hermes_model_id
    )]
    pub(crate) model: String,
    /// Optional monthly SayGM inference spend cap in USD (sent atomically as monthly_cap_micros)
    #[arg(
        long,
        value_name = "USD",
        allow_negative_numbers = true,
        value_parser = parse_usd_to_micros
    )]
    pub(crate) monthly_cap: Option<u64>,
    /// Optional daily routine SayGM inference spend cap in USD (sent atomically as routine_daily_cap_micros)
    #[arg(
        long,
        value_name = "USD",
        allow_negative_numbers = true,
        value_parser = parse_usd_to_micros
    )]
    pub(crate) daily_cap: Option<u64>,
    /// Scheduled encrypted S3 backup interval
    #[arg(
        long,
        value_name = "INTERVAL",
        value_enum,
        default_value_t = HermesBackupEvery::SixHours
    )]
    pub(crate) backup_every: HermesBackupEvery,
    /// Optional encrypted S3 snapshot identifier to restore state from at launch
    #[arg(long, value_name = "SNAPSHOT_ID", value_parser = hermes_snapshot_id)]
    pub(crate) restore_from: Option<String>,
    /// Dashboard administrator username
    #[arg(long, value_name = "LOGIN", value_parser = ssh_login_user)]
    pub(crate) username: Option<String>,
    /// Launch in customer-held disk-key mode (key_mode customer) bound to --guardian-pubkey or the local seal vault
    #[arg(long)]
    pub(crate) sealed: bool,
    /// Explicit 64-hex Ed25519 guardian public key for --sealed (defaults to ~/.config/hippius/seal_vault.json)
    #[arg(
        long,
        value_name = "HEX64",
        requires = "sealed",
        value_parser = guardian_pubkey_arg
    )]
    pub(crate) guardian_pubkey: Option<String>,
    /// Custom guardian endpoint HOST:PORT for --sealed instead of the default zero-secret relay
    #[arg(
        long,
        value_name = "HOST:PORT",
        requires = "sealed",
        value_parser = guardian_endpoint_arg
    )]
    pub(crate) guardian_endpoint: Option<String>,
    /// Read the local seal vault passphrase from stdin to unlock first boot automatically with --sealed
    #[arg(long, requires = "sealed")]
    pub(crate) passphrase_stdin: bool,
    /// Local OVMF firmware image file used when verifying sealed first-boot SEV-SNP launch digest
    #[arg(long, value_name = "PATH", requires = "sealed")]
    pub(crate) ovmf_file: Option<PathBuf>,
    /// Wait until the launched Hermes instance reaches running (up to --wait-timeout seconds)
    #[arg(long)]
    pub(crate) wait: bool,
    /// Return immediately after saving the launch credential without polling for running
    #[arg(long, conflicts_with_all = ["wait", "wait_timeout"])]
    pub(crate) no_wait: bool,
    /// Maximum seconds to wait for running when waiting, 1 to 3600 (default 300)
    #[arg(
        long,
        value_name = "SECONDS",
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(i64)
            .range(1..=3600)
            .map(|n| u64::try_from(n).expect("1..=3600 fits u64"))
    )]
    pub(crate) wait_timeout: Option<u64>,
    #[command(flatten)]
    pub(crate) secret: OneTimeSecret,
}

#[derive(Debug, Args)]
pub(crate) struct HermesUnlock {
    #[command(flatten)]
    pub(crate) vm: HermesTarget,
    /// Maximum seconds to wait for the guest to complete guardian key release, 5 to 900
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 120,
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(i64)
            .range(5..=900)
            .map(|n| u64::try_from(n).expect("5..=900 fits u64"))
    )]
    pub(crate) timeout: u64,
    /// Read the local seal vault passphrase as a single line from stdin instead of prompting
    #[arg(long)]
    pub(crate) passphrase_stdin: bool,
    /// Local OVMF firmware image file used when recomputing the SEV-SNP launch digest
    #[arg(long, value_name = "PATH")]
    pub(crate) ovmf_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct HermesSetModel {
    #[command(flatten)]
    pub(crate) vm: HermesTarget,
    /// New default SayGM model identifier from hippius hermes models
    #[arg(value_name = "MODEL_ID", value_parser = hermes_model_id)]
    pub(crate) model_id: String,
}

#[derive(Debug, Args)]
pub(crate) struct HermesRotatePassword {
    #[command(flatten)]
    pub(crate) vm: HermesTarget,
    #[command(flatten)]
    pub(crate) secret: OneTimeSecret,
}

#[derive(Debug, Args)]
pub(crate) struct HermesUsage {
    /// Filter inference usage to one Hermes instance VM id
    #[arg(long = "id", alias = "vm-id", value_name = "VM_ID", value_parser = VmId::parse)]
    pub(crate) id: Option<VmId>,
    /// Lookback window in UTC days, 1 to 365
    #[arg(
        long = "window",
        alias = "days",
        value_name = "DAYS",
        default_value_t = 30,
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(i64)
            .range(1..=365)
            .map(|n| u32::try_from(n).expect("1..=365 fits u32"))
    )]
    pub(crate) window: u32,
}

#[derive(Debug, Args)]
pub(crate) struct HermesCaps {
    /// Set the monthly SayGM spend cap in USD (such as 50 or 12.50), or none to reset to default
    #[arg(
        long,
        value_name = "USD",
        allow_negative_numbers = true,
        value_parser = HermesUsdCap::parse
    )]
    pub(crate) monthly: Option<HermesUsdCap>,
    /// Set the daily routine SayGM spend cap in USD (such as 15 or 2.50), or none to reset to default
    #[arg(
        long,
        value_name = "USD",
        allow_negative_numbers = true,
        value_parser = HermesUsdCap::parse
    )]
    pub(crate) daily: Option<HermesUsdCap>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum HermesBackup {
    /// List encrypted S3 snapshots for one Hermes instance, or across all live and deleted instances
    ///
    /// Sends GET /api/hermes/instances/<vm_id>/backups/ when VM_ID is given, or
    /// GET /api/hermes/backups/ across all live and deleted Hermes instances of the account when
    /// omitted.
    #[command(after_help = examples(&[
        "hippius hermes backup list",
        "hippius hermes backup list vm-1a2b",
    ]))]
    List(HermesBackupList),
    /// Trigger an immediate encrypted S3 snapshot of a running Hermes instance; needs --yes
    ///
    /// POST /api/hermes/instances/<vm_id>/backups/: the backend instructs hermes-gate, which it
    /// reports runs inside the CVM, to upload a fresh encrypted snapshot to the instance's S3
    /// backup bucket.
    #[command(after_help = examples(&[
        "hippius hermes backup create vm-1a2b --yes",
    ]))]
    Create(HermesTarget),
    /// Delete an encrypted S3 snapshot and purge its stored S3 backup objects; needs --yes
    ///
    /// DELETE /api/hermes/backups/<snapshot_id>/: permanently deletes the snapshot metadata and
    /// its encrypted S3 objects so it can no longer be restored or accrue S3 storage charges.
    #[command(after_help = examples(&[
        "hippius hermes backup delete snap_0123456789abcdef --yes",
    ]))]
    Delete(HermesBackupDelete),
}

#[derive(Debug, Args)]
pub(crate) struct HermesBackupList {
    /// Optional Hermes instance VM id; omit to list snapshots across all live and deleted instances
    #[arg(value_name = "VM_ID", value_parser = VmId::parse)]
    pub(crate) vm_id: Option<VmId>,
}

#[derive(Debug, Args)]
pub(crate) struct HermesBackupDelete {
    /// Encrypted S3 snapshot identifier from hippius hermes backup list
    #[arg(value_name = "SNAPSHOT_ID", value_parser = hermes_snapshot_id)]
    pub(crate) snapshot_id: String,
}

#[derive(Debug, Args)]
pub(crate) struct HermesRestore {
    #[command(flatten)]
    pub(crate) vm: HermesTarget,
    /// Encrypted S3 snapshot identifier from hippius hermes backup list
    #[arg(value_name = "SNAPSHOT_ID", value_parser = hermes_snapshot_id)]
    pub(crate) snapshot_id: String,
}

#[derive(Debug, Args)]
pub(crate) struct HermesTunnel {
    #[command(flatten)]
    pub(crate) vm: HermesTarget,
    /// Local TCP address and port to listen on (such as 127.0.0.1:9119 or :0; non-loopback addresses require --allow-lan)
    #[arg(
        long,
        value_name = "ADDR",
        default_value = DEFAULT_HERMES_TUNNEL_BIND,
        value_parser = parse_tunnel_bind
    )]
    pub(crate) bind: SocketAddr,
    /// Permit binding the local tunnel listener on a non-loopback LAN or wildcard address
    #[arg(long)]
    pub(crate) allow_lan: bool,
    /// SHA-256 digest (64 hex) of the hermes-gate TLS key (SubjectPublicKeyInfo), checked out of band; recorded for this vm_id when none is (delete hermes-gate-pins/<vm_id> beside the config file to reset), and must match one that is
    #[arg(long, value_name = "HEX64", value_parser = spki_sha256_arg)]
    pub(crate) pin_spki_sha256: Option<String>,
    /// With no pin stored for this vm_id, trust the key the backend names, print it, and pin it for later runs
    #[arg(long, conflicts_with = "pin_spki_sha256")]
    pub(crate) trust_backend_pin: bool,
    /// Stop after serving this many local TCP connections (omit to serve until interrupted)
    #[arg(
        long,
        value_name = "COUNT",
        allow_negative_numbers = true,
        value_parser = parse_max_connections
    )]
    pub(crate) max_connections: Option<u64>,
}

impl fmt::Display for HermesUsdCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Micros(m) => write!(f, "${}", format_micros_as_usd(*m)),
            Self::Clear => f.write_str("default (uncapped override cleared)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usd_to_micros_rounds_exact_integer_arithmetic_and_rejects_bad_inputs() {
        assert_eq!(parse_usd_to_micros("0").unwrap(), 0);
        assert_eq!(parse_usd_to_micros("1").unwrap(), 1_000_000);
        assert_eq!(parse_usd_to_micros("$50").unwrap(), 50_000_000);
        assert_eq!(parse_usd_to_micros("12.5").unwrap(), 12_500_000);
        assert_eq!(parse_usd_to_micros("0.123456").unwrap(), 123_456);
        assert_eq!(parse_usd_to_micros("0.1234565").unwrap(), 123_457);
        assert_eq!(parse_usd_to_micros("0.1234564").unwrap(), 123_456);
        assert_eq!(parse_usd_to_micros("10.500000000").unwrap(), 10_500_000);

        for bad in [
            "",
            "-5",
            "+5",
            "abc",
            ".5",
            "5.",
            "0.12345678",
            "0.0000001",
            "0.0000004",
            "0.0000005",
            "0.0000009",
        ] {
            assert!(parse_usd_to_micros(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_usd_to_micros("0.000001").unwrap(), 1);
        assert_eq!(parse_usd_to_micros("$0.000000").unwrap(), 0);

        assert_eq!(format_micros_as_usd(0), "0.00");
        assert_eq!(format_micros_as_usd(50_000_000), "50.00");
        assert_eq!(format_micros_as_usd(12_500_000), "12.50");
        assert_eq!(format_micros_as_usd(123_450), "0.12345");
    }

    #[test]
    fn hermes_validators_cover_caps_schedules_binds_models_and_snapshots() {
        assert_eq!(HermesUsdCap::parse("none").unwrap(), HermesUsdCap::Clear);
        assert_eq!(HermesUsdCap::parse("DEFAULT").unwrap(), HermesUsdCap::Clear);
        assert_eq!(
            HermesUsdCap::parse("25.5").unwrap(),
            HermesUsdCap::Micros(25_500_000)
        );
        assert_eq!(HermesUsdCap::Micros(25_500_000).to_string(), "$25.50");
        assert_eq!(
            HermesUsdCap::Clear.to_string(),
            "default (uncapped override cleared)"
        );

        assert_eq!(HermesBackupEvery::OneHour.seconds(), 3600);
        assert_eq!(HermesBackupEvery::SixHours.seconds(), 21_600);
        assert_eq!(HermesBackupEvery::TwentyFourHours.seconds(), 86_400);
        assert_eq!(HermesBackupEvery::Off.seconds(), 0);

        assert_eq!(
            parse_tunnel_bind("127.0.0.1:9119").unwrap().to_string(),
            "127.0.0.1:9119"
        );
        assert_eq!(
            parse_tunnel_bind("[::1]:9119").unwrap().to_string(),
            "[::1]:9119"
        );
        assert_eq!(
            parse_tunnel_bind("localhost:9119").unwrap().to_string(),
            "127.0.0.1:9119"
        );
        assert_eq!(parse_tunnel_bind(":0").unwrap().to_string(), "127.0.0.1:0");
        assert_eq!(
            parse_tunnel_bind(":9119").unwrap().to_string(),
            "127.0.0.1:9119"
        );
        assert!(parse_tunnel_bind("bad-bind").is_err());
        assert!(parse_tunnel_bind(":").is_err());
        assert!(parse_tunnel_bind(":70000").is_err());

        assert!(hermes_model_id("claude-sonnet-5-5").is_ok());
        assert!(hermes_model_id("anthropic/claude-sonnet-5-5").is_ok());
        assert!(hermes_model_id("openai/gpt-6.2-sol").is_ok());
        for bad_model in [
            "",
            ".",
            "-bad",
            "/leading",
            "trailing/",
            "double//slash",
            "a/b/c",
            "./model",
            "prov/.",
            "prov/-bad",
            "bad..dots",
            "prov/../model",
            "prov/bad:colon",
        ] {
            assert!(hermes_model_id(bad_model).is_err(), "{bad_model}");
        }

        assert!(hermes_name("my-agent").is_ok());
        assert!(hermes_snapshot_id("snap_0123456789abcdef").is_ok());
        assert!(hermes_snapshot_id("-bad").is_err());
        assert!(hermes_snapshot_id("bad/slash").is_err());
        assert_eq!(HermesBackupEvery::TwentyFourHours.code(), "24h");
        assert_eq!(HermesBackupEvery::Off.code(), "off");

        assert!(
            guardian_pubkey_arg("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef")
                .is_ok()
        );
        assert!(guardian_pubkey_arg("short").is_err());
        assert!(
            spki_sha256_arg("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef")
                .is_ok()
        );
        assert!(spki_sha256_arg("short").is_err());
    }
}
