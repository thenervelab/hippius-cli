//! Flags for `hippius compute app-engine verify`, `verify-quote`, `apps verify`, `apps logs`,
//! and `apps push-secrets`.

use std::path::PathBuf;

use clap::Args;

use super::{ComposeFile, compose_help, compose_long_help, secrets_file};
use crate::cli::AppTarget;

/// Manifest and boot-artefact trust sources shared by `verify` and `verify-quote`.
#[derive(Debug, Args)]
pub(crate) struct TrustFlags {
    /// A local app image manifest JSON file; repeat to give more than one, and without
    /// --pin-file or --trust-index each file given is pinned by its SHA-256
    #[arg(long = "manifest-file", value_name = "PATH")]
    pub(crate) manifest_files: Vec<PathBuf>,
    /// A file listing pinned manifest SHA-256 digests, one 64-hex digest per line
    #[arg(long, value_name = "PATH", conflicts_with = "trust_index")]
    pub(crate) pin_file: Option<PathBuf>,
    /// A directory or base URL holding <sha256>.json manifests
    #[arg(long, value_name = "DIR_OR_URL")]
    pub(crate) manifests: Option<String>,
    /// A local OVMF firmware image matched by SHA-256; repeat to give more than one
    #[arg(long = "ovmf-file", value_name = "PATH")]
    pub(crate) ovmf_files: Vec<PathBuf>,
    /// A path or URL to a signed release index.json
    #[arg(long, value_name = "URL_OR_PATH", conflicts_with = "pin_file")]
    pub(crate) trust_index: Option<String>,
    /// A 64-hex Ed25519 release public key, or a file holding one, trusted to sign --trust-index
    #[arg(long = "release-key", value_name = "HEX_OR_PATH")]
    pub(crate) release_keys: Vec<String>,
    /// A path or URL to a signed index-head.json; defaults to sibling index-head.json beside --trust-index
    #[arg(long, value_name = "URL_OR_PATH")]
    pub(crate) index_head: Option<String>,
    /// Maximum age of index-head.json in seconds, up to 7776000 (90 days); defaults to 604800 (7 days), and a higher value requires a non-empty rollback cache, --index-min-seq, or --index-tofu
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64)
            .range(..=hippius::app_verify::manifest::LONGEST_MAX_AGE_S),
        conflicts_with = "no_index_max_age"
    )]
    pub(crate) index_max_age: Option<u64>,
    /// Disable the 7-day index-head age check; requires a non-empty rollback cache, --index-min-seq, or --index-tofu
    #[arg(long, conflicts_with = "index_max_age")]
    pub(crate) no_index_max_age: bool,
    /// Minimum sequence number required on index-head.json: the highest one you know was published, from a source other than the index itself; 1 sets no minimum
    #[arg(long, value_name = "SEQ", value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) index_min_seq: Option<u64>,
    /// Trust the first index-head.json on an empty rollback cache when --no-index-max-age or an --index-max-age over 604800 is set
    #[arg(long)]
    pub(crate) index_tofu: bool,
    /// A directory of your own that no one else can write, not a symlink, to cache downloaded manifests, OVMF images, VCEK certificates, and the highest head seq seen per release key; created when missing; defaults to ~/.hippius/app-engine
    #[arg(long, value_name = "PATH")]
    pub(crate) cache_dir: Option<PathBuf>,
    /// Downgrade a measured kernel absent from the built-in kernel table to a residual warning
    #[arg(long)]
    pub(crate) allow_unknown_kernel: bool,
}

/// Flags of `hippius compute app-engine verify`.
#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("expected_compose")
        .required(true)
        .args(["compose_file", "compose_sha256", "compose_from_evidence"])
))]
pub(crate) struct AppVerify {
    /// Live VM endpoint to challenge: tls://<host>:<port> or http://<host>:9080
    #[arg(long, value_name = "URL", conflicts_with_all = ["evidence_file", "nonce"])]
    pub(crate) url: Option<String>,
    /// Recorded hippius.app-evidence.v1 JSON file to verify offline; requires --nonce
    #[arg(long, value_name = "PATH", conflicts_with = "url")]
    pub(crate) evidence_file: Option<PathBuf>,
    /// The 64-hex challenge nonce that --evidence-file was requested with
    #[arg(long, value_name = "HEX", value_parser = nonce_hex, conflicts_with = "url")]
    pub(crate) nonce: Option<[u8; 32]>,
    #[arg(
        long = "compose-file",
        value_name = "PATH",
        help = compose_help(),
        long_help = compose_long_help(),
        conflicts_with_all = ["compose_sha256", "compose_from_evidence"]
    )]
    pub(crate) compose_file: Option<PathBuf>,
    /// Expected 64-hex SHA-256 digest of the measured compose; with no compose bytes to compare services against, the verdict stops at launched unless the VM publishes its compose
    #[arg(long, value_name = "HEX", value_parser = sha256_hex_arg, conflicts_with = "compose_from_evidence")]
    pub(crate) compose_sha256: Option<[u8; 32]>,
    /// Accept whatever compose YAML the VM publishes in its evidence instead of verifying an expected compose
    #[arg(long)]
    pub(crate) compose_from_evidence: bool,
    /// Runner RA-TLS evidence port on the VM when --url targets a separate x-hippius.tls.port
    #[arg(
        long,
        value_name = "PORT",
        default_value_t = hippius::app_verify::DEFAULT_EVIDENCE_PORT,
        value_parser = clap::value_parser!(u16).range(1..)
    )]
    pub(crate) evidence_port: u16,
    #[command(flatten)]
    pub(crate) trust: TrustFlags,
}

/// Flags of `hippius compute app-engine verify-quote`.
#[derive(Debug, Args)]
#[command(
    group(
        clap::ArgGroup::new("expected_service")
            .required(true)
            .args(["service", "any_service"])
    ),
    group(
        clap::ArgGroup::new("expected_user_data")
            .required(true)
            .args(["user_data", "any_user_data"])
    )
)]
pub(crate) struct AppVerifyQuote {
    /// Path to a hippius.app-workload-quote.v1 JSON file (- reads stdin)
    #[arg(long, value_name = "PATH")]
    pub(crate) quote_file: PathBuf,
    #[command(flatten)]
    pub(crate) compose: ComposeFile,
    /// Expected compose service name that requested the quote
    #[arg(long, value_name = "NAME", value_parser = compose_service_name, conflicts_with = "any_service")]
    pub(crate) service: Option<String>,
    /// Accept a workload quote emitted by any service in the compose
    #[arg(long)]
    pub(crate) any_service: bool,
    /// Expected user_data bound into the quote, as 0 to 128 hex characters (up to 64 bytes)
    #[arg(long, value_name = "HEX", value_parser = user_data_hex, conflicts_with = "any_user_data")]
    pub(crate) user_data: Option<Box<[u8]>>,
    /// Accept any user_data payload bound into the workload quote
    #[arg(long)]
    pub(crate) any_user_data: bool,
    #[command(flatten)]
    pub(crate) trust: TrustFlags,
}

/// Flags of `hippius compute app-engine apps verify`.
#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("expected_compose")
        .required(true)
        .args(["compose_file", "compose_sha256", "trust_api_compose"])
))]
pub(crate) struct AppLiveVerify {
    #[command(flatten)]
    pub(crate) target: AppTarget,
    #[arg(
        long = "compose-file",
        value_name = "PATH",
        help = compose_help(),
        long_help = compose_long_help(),
        conflicts_with_all = ["compose_sha256", "trust_api_compose"]
    )]
    pub(crate) compose_file: Option<PathBuf>,
    /// Expected 64-hex SHA-256 digest of the measured compose; the API's compose is compared against the services when it has this digest, else the verdict stops at launched
    #[arg(long, value_name = "HEX", value_parser = sha256_hex_arg, conflicts_with = "trust_api_compose")]
    pub(crate) compose_sha256: Option<[u8; 32]>,
    /// Use the compose and TLS port returned by the control-plane API instead of a local --compose-file; the verdict's compose.source is then api
    #[arg(long)]
    pub(crate) trust_api_compose: bool,
    /// Minimum guest components release number accepted; defaults to the newest release the signed index lists for the attested image, and a lower one prints a warning
    #[arg(long, value_name = "RELEASE")]
    pub(crate) min_guest_release: Option<u64>,
}

/// Flags of `hippius compute app-engine apps logs`.
#[derive(Debug, Args)]
pub(crate) struct AppLogs {
    #[command(flatten)]
    pub(crate) target: AppTarget,
    #[command(flatten)]
    pub(crate) compose: ComposeFile,
    /// Mode-0600 Ed25519 private key file (PKCS#8 PEM, unencrypted OpenSSH PEM, or 64 lowercase hex seed)
    #[arg(long, value_name = "PATH", value_parser = owner_key_file)]
    pub(crate) owner_key_file: PathBuf,
    /// Compose service whose container logs to fetch
    #[arg(long, value_name = "NAME", value_parser = compose_service_name)]
    pub(crate) service: String,
    /// Return only log lines at or after this Unix timestamp in seconds
    #[arg(long, value_name = "UNIX_S")]
    pub(crate) since: Option<u64>,
    /// Return at most the last N log lines, 1 to 10000
    #[arg(long, value_name = "LINES", value_parser = clap::value_parser!(u32).range(1..=10_000))]
    pub(crate) tail: Option<u32>,
    /// Minimum guest components release number accepted; defaults to the newest release the signed index lists for the attested image, and a lower one prints a warning
    #[arg(long, value_name = "RELEASE")]
    pub(crate) min_guest_release: Option<u64>,
}

/// Flags of `hippius compute app-engine apps push-secrets`.
#[derive(Debug, Args)]
pub(crate) struct AppPushSecrets {
    #[command(flatten)]
    pub(crate) target: AppTarget,
    #[command(flatten)]
    pub(crate) compose: ComposeFile,
    /// Mode-0600 Ed25519 private key file listed in x-hippius.owner_keys
    #[arg(long, value_name = "PATH", value_parser = owner_key_file)]
    pub(crate) owner_key_file: PathBuf,
    /// Mode-0600 JSON object mapping each secret declared in x-hippius.secrets to its value
    #[arg(long, value_name = "PATH", value_parser = secrets_file)]
    pub(crate) secrets_file: PathBuf,
    /// Return right after POST /secrets succeeds without waiting for the compose to reach running
    #[arg(long)]
    pub(crate) no_wait: bool,
    /// Minimum guest components release number accepted; defaults to the newest release the signed index lists for the attested image, and a lower one prints a warning
    #[arg(long, value_name = "RELEASE")]
    pub(crate) min_guest_release: Option<u64>,
}

fn owner_key_file(text: &str) -> Result<PathBuf, String> {
    if text == "-" {
        return Err(
            "the owner key is read only from a private file, never from stdin: name a file of \
             mode 0600"
                .to_owned(),
        );
    }
    Ok(PathBuf::from(text))
}

fn nonce_hex(text: &str) -> Result<[u8; 32], String> {
    hippius::app_verify::hex32(&text.to_ascii_lowercase())
        .ok_or_else(|| "a nonce is 64 hex characters (32 bytes)".to_owned())
}

fn sha256_hex_arg(text: &str) -> Result<[u8; 32], String> {
    match hippius::app_verify::hex32(&text.to_ascii_lowercase()) {
        Some(digest) => Ok(digest),
        None => Err("a SHA-256 digest is 64 hex characters (32 bytes)".to_owned()),
    }
}

fn compose_service_name(text: &str) -> Result<String, String> {
    if hippius::app_verify::grammar::is_object_name(text) {
        Ok(text.to_owned())
    } else {
        Err(
            "a compose service name is 1 to 63 lowercase letters, digits, `_`, and `-`, starting \
             with a letter or digit"
                .to_owned(),
        )
    }
}

fn user_data_hex(text: &str) -> Result<Box<[u8]>, String> {
    let bad =
        || "user data is an even number of up to 128 hex characters (0 to 64 bytes)".to_owned();
    if text.len() > 128 || !text.len().is_multiple_of(2) {
        return Err(bad());
    }
    let lower = text.to_ascii_lowercase();
    if !lower
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(bad());
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    Ok(lower
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect::<Vec<u8>>()
        .into_boxed_slice())
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::Cli;

    #[test]
    fn value_parsers_reject_stdin_owner_keys_invalid_services_nonces_and_user_data() {
        assert!(owner_key_file("-").is_err());
        assert_eq!(
            owner_key_file("owner.key").unwrap(),
            PathBuf::from("owner.key")
        );

        assert!(nonce_hex("abcd").is_err());
        assert_eq!(nonce_hex(&"AB".repeat(32)).unwrap(), [0xab; 32]);
        assert!(sha256_hex_arg("abcd").is_err());
        assert_eq!(sha256_hex_arg(&"CD".repeat(32)).unwrap(), [0xcd; 32]);

        assert!(compose_service_name("-bad").is_err());
        assert!(compose_service_name("Bad").is_err());
        assert_eq!(compose_service_name("web_1-a").unwrap(), "web_1-a");

        assert!(user_data_hex("abc").is_err());
        assert!(user_data_hex(&"aa".repeat(65)).is_err());
        assert!(user_data_hex("zzzz").is_err());
        assert_eq!(&*user_data_hex("").unwrap(), b"");
        assert_eq!(&*user_data_hex("09aF").unwrap(), &[0x09, 0xaf]);

        assert!(
            Cli::try_parse_from([
                "hippius",
                "compute",
                "app-engine",
                "apps",
                "logs",
                "vm-1",
                "--compose-file",
                "c.yaml",
                "--owner-key-file",
                "-",
                "--service",
                "web",
            ])
            .is_err()
        );
    }
}
