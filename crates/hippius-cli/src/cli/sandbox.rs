//! The grammar of `hipc sandbox`: single-use confidential AMD SEV-SNP agent sandboxes over
//! end-to-end RA-TLS TLS 1.3 mTLS (zero-install L4 byte tunnel by default, or `--direct` over
//! `wt0:8443`).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use crate::cli::values::catalog;
use crate::cli::{SandboxTarget, examples, region};

#[derive(Debug, Subcommand)]
pub(crate) enum Sandbox {
    /// Launch a single-use confidential sandbox VM, and wait until it is ready unless --no-wait is
    /// passed; spends money: needs --yes
    ///
    /// POST /api/compute/sandboxes/ launches one dedicated AMD SEV-SNP confidential VM bound to
    /// this client's Ed25519 public key (auto-generated at ~/.config/hippius/sandbox_owner.key
    /// with mode 0600, or loaded from --owner-key-file). Billing runs per second once attested
    /// ready until destruction or TTL expiry (minimum 60 seconds once ready; 0 if boot or
    /// attestation fails) at the flavor's compute rate. A suspended sandbox remains billed until
    /// its end with no automatic refund or credit; contact support to review a manual credit
    /// request. Eligible accounts must have a settled credit purchase or staff approval.
    ///
    /// Unless --no-wait is passed, hipc polls GET /api/compute/sandboxes/<sandbox_id>/ every 1.5
    /// seconds up to --wait-timeout (default 180 seconds) until status reaches ready. By default,
    /// later commands connect immediately over the zero-install encrypted L4 byte tunnel with no
    /// local network client setup; pass --request-netbird-setup-key or --direct for setup guidance
    /// to enroll this device in the account's isolated private network.
    ///
    /// If --env entries are passed, hipc never sends secret values in plaintext to api.hippius.com;
    /// once the sandbox is ready, hipc verifies the SEV-SNP attestation chain locally and delivers
    /// them end-to-end encrypted to POST /v1/secrets over TLS 1.3 mTLS (through a single-use
    /// POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ L4 byte tunnel by default, or
    /// directly to https://<wt0_ip>:8443 with --direct).
    #[command(after_help = examples(&[
        "hipc sandbox create --yes",
        "hipc sandbox create --template python-3.12 --flavor medium --region DE --ttl 900 --yes",
        "hipc sandbox create --template node-22 --env NODE_ENV=production --yes",
    ]))]
    Create(SandboxCreate),
    /// The account's confidential sandboxes, newest first
    ///
    /// GET /api/compute/sandboxes/: returns the newest sandboxes (1 to 50 with --limit; server
    /// default 50), optionally filtered by --status, in the list envelope with next_page_token
    /// null.
    #[command(after_help = examples(&[
        "hipc sandbox list",
        "hipc sandbox list --status ready --limit 20",
    ]))]
    List(SandboxList),
    /// One confidential sandbox, with its status, private-network endpoint, SEV-SNP attestation, and cost
    ///
    /// GET /api/compute/sandboxes/<sandbox_id>/: prints the sandbox object, including phases,
    /// phase_durations, wt0_ip, agent_endpoint, owner_ed25519_pk, attestation (verified, verdict,
    /// product, measurement, agent_ed25519_pk, ratls_spki_sha256, and the certificate, report, and
    /// measured_cmdline blobs), billed_seconds, and estimated_cost.
    #[command(after_help = examples(&[
        "hipc sandbox get sbx_0123456789abcdef01234567",
    ]))]
    Get(SandboxTarget),
    /// Run a command inside a ready confidential sandbox over end-to-end RA-TLS mTLS
    ///
    /// Fetches GET /api/compute/sandboxes/<sandbox_id>/, locally verifies the AMD SEV-SNP
    /// attestation chain (ARK -> ASK -> VCEK -> report), REPORT_DATA binding to ratls_spki_sha256,
    /// and hippius.sandbox_owner_pk in measured_cmdline, then opens an end-to-end TLS 1.3 mTLS
    /// session to the guest agent (over a single-use L4 byte tunnel minted via
    /// POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ by default, or directly to
    /// https://<wt0_ip>:8443 over the account's enrolled isolated private network with --direct) and
    /// streams NDJSON from POST /v1/exec. Commands, environment variables, and output are
    /// encrypted end-to-end to the attested guest key.
    ///
    /// By default the words after -- are sent as an executable and argv vector without a shell;
    /// with --shell they are joined by spaces and executed under /bin/bash -lc. In JSON mode, a
    /// command that exits 0 prints the exec document (exit_code, stdout, stderr, stdout_b64,
    /// stderr_b64, duration_ms) on stdout and exits 0; a non-zero exit code or timeout exits 1
    /// with the full exec document in error.details on stderr. In text mode, command stdout goes
    /// to stdout, command stderr lines are noted on stderr, and a non-zero exit code or timeout
    /// exits 1.
    #[command(after_help = examples(&[
        "hipc sandbox exec sbx_0123456789abcdef01234567 -- python3 -V",
        "hipc sandbox exec sbx_0123456789abcdef01234567 --cwd /workspace -- pytest -q",
        "hipc sandbox exec sbx_0123456789abcdef01234567 --direct --shell -- uname -a",
    ]))]
    Exec(SandboxExec),
    /// Copy a file between the local machine and a ready confidential sandbox over end-to-end RA-TLS
    ///
    /// Exactly one of SRC or DST must be <sandbox_id>:/abs/path (confined to /workspace,
    /// /home/sandbox, or /tmp) and the other a local file path. hipc fetches
    /// GET /api/compute/sandboxes/<sandbox_id>/, verifies the SEV-SNP attestation locally, and
    /// transfers file bytes end-to-end encrypted over TLS 1.3 mTLS (through the zero-install L4
    /// byte tunnel minted via POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ by default,
    /// or directly to https://<wt0_ip>:8443 over the account's enrolled isolated private network with
    /// --direct).
    ///
    /// Upload (local SRC to sandbox DST): reads a regular local file of at most 512 MiB (never
    /// following a symbolic link, including in parent directories, and refusing the hipc config
    /// file and AWS CLI files) and sends base64 chunks of at most 1 MiB to POST /v1/files/write
    /// (append=false on the first chunk, append=true on subsequent chunks, with optional --mode).
    ///
    /// Download (sandbox SRC to local DST): fetches file bytes from POST /v1/files/read into a new
    /// local file of mode 0600, refusing to overwrite an existing file or follow a symbolic link.
    #[command(after_help = examples(&[
        "hipc sandbox cp message.txt sbx_0123456789abcdef01234567:/workspace/message.txt",
        "hipc sandbox cp message.txt sbx_0123456789abcdef01234567:/workspace/run.sh --mode 0755",
        "hipc sandbox cp sbx_0123456789abcdef01234567:/workspace/out.txt downloaded.txt",
    ]))]
    Cp(SandboxCp),
    /// List a directory inside a ready confidential sandbox over end-to-end RA-TLS mTLS
    ///
    /// Fetches GET /api/compute/sandboxes/<sandbox_id>/, verifies the SEV-SNP attestation locally,
    /// and calls POST /v1/files/list over end-to-end TLS 1.3 mTLS (through the zero-install L4
    /// byte tunnel minted via POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ by default,
    /// or directly to https://<wt0_ip>:8443 over the account's enrolled isolated private network with
    /// --direct; default /workspace, confined to /workspace, /home/sandbox, or /tmp). Prints
    /// directory entries in the list envelope with path beside items and next_page_token null.
    #[command(after_help = examples(&[
        "hipc sandbox ls sbx_0123456789abcdef01234567",
        "hipc sandbox ls sbx_0123456789abcdef01234567 /workspace/src",
    ]))]
    Ls(SandboxLs),
    /// Delete a file inside a ready confidential sandbox over end-to-end RA-TLS mTLS
    ///
    /// Fetches GET /api/compute/sandboxes/<sandbox_id>/, verifies the SEV-SNP attestation locally,
    /// and calls POST /v1/files/delete over end-to-end TLS 1.3 mTLS (through the zero-install L4
    /// byte tunnel minted via POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ by default,
    /// or directly to https://<wt0_ip>:8443 over the account's enrolled isolated private network with
    /// --direct) for PATH (confined to /workspace, /home/sandbox, or /tmp).
    #[command(after_help = examples(&[
        "hipc sandbox rm sbx_0123456789abcdef01234567 /workspace/tmp.txt",
    ]))]
    Rm(SandboxRm),
    /// Extend the lifetime of an active confidential sandbox; spends money: needs --yes
    ///
    /// POST /api/compute/sandboxes/<sandbox_id>/extend/ adds --ttl seconds (at least 60) to the
    /// sandbox's expiration time, up to the account's total sandbox lifetime ceiling (at most
    /// 86400 seconds from launch). Extending the TTL lets the billed VM run longer, so it needs
    /// --yes.
    #[command(after_help = examples(&[
        "hipc sandbox extend sbx_0123456789abcdef01234567 --ttl 600 --yes",
    ]))]
    Extend(SandboxExtend),
    /// Destroy a confidential sandbox at once and erase its disk; needs --yes
    ///
    /// DELETE /api/compute/sandboxes/<sandbox_id>/: terminates the VM immediately, stops
    /// per-second billing, and erases the ephemeral disk key so no data survives.
    #[command(after_help = examples(&[
        "hipc sandbox delete sbx_0123456789abcdef01234567 --yes",
    ]))]
    Delete(SandboxTarget),
}

/// Flags of `hipc sandbox create`.
#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent command-line switch parsed by clap"
)]
pub(crate) struct SandboxCreate {
    /// Base image template, such as ubuntu-24.04, python-3.12, or node-22 (server default
    /// ubuntu-24.04)
    #[arg(
        long,
        value_name = "TEMPLATE",
        value_parser = catalog(
            "a sandbox template",
            &["ubuntu-24.04", "python-3.12", "node-22"]
        )
    )]
    pub(crate) template: Option<String>,
    /// VM size, such as small, medium, or large (server default small)
    #[arg(
        long,
        value_name = "FLAVOR",
        value_parser = catalog("a sandbox flavor", &["small", "medium", "large"])
    )]
    pub(crate) flavor: Option<String>,
    /// Two-letter ISO country code for placement, such as DE; without it the scheduler chooses
    #[arg(long, value_name = "CC", value_parser = region)]
    pub(crate) region: Option<String>,
    /// Sandbox lifetime in seconds, 60 to 86400 (server default 900)
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(60..=86400)
    )]
    pub(crate) ttl: Option<u64>,
    /// Environment variable KEY=VALUE delivered end-to-end encrypted to the attested sandbox via
    /// POST /v1/secrets over mTLS, repeatable up to 64 entries
    #[arg(
        long = "env",
        value_name = "KEY=VALUE",
        value_parser = env_pair,
        conflicts_with = "no_wait"
    )]
    pub(crate) env: Vec<(String, String)>,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key,
    /// auto-generated if missing)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// when delivering --env secrets instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Ask the control plane to mint a short-lived setup key for enrolling this device in the
    /// account's isolated private network for --direct access
    #[arg(long)]
    pub(crate) request_netbird_setup_key: bool,
    /// Wait until status is ready (the default unless --no-wait is passed)
    #[arg(long, conflicts_with = "no_wait")]
    pub(crate) wait: bool,
    /// Return immediately after creation without polling for ready
    #[arg(long, conflicts_with = "wait_timeout")]
    pub(crate) no_wait: bool,
    /// Maximum seconds to poll for ready, 1 to 3600, default 180
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    pub(crate) wait_timeout: Option<u64>,
}

/// Flags of `hipc sandbox list`.
#[derive(Debug, Args)]
pub(crate) struct SandboxList {
    /// Filter by lifecycle status
    #[arg(long, value_name = "STATUS", value_enum)]
    pub(crate) status: Option<SandboxStatusFilter>,
    /// Maximum sandboxes to return, 1 to 50 (server default 50)
    #[arg(
        long,
        value_name = "LIMIT",
        value_parser = clap::value_parser!(u32).range(1..=50)
    )]
    pub(crate) limit: Option<u32>,
}

/// Lifecycle states accepted by `GET /api/compute/sandboxes/?status=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum SandboxStatusFilter {
    Pending,
    Booting,
    Attesting,
    Ready,
    Suspended,
    Stopped,
    Failed,
}

impl SandboxStatusFilter {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Booting => "booting",
            Self::Attesting => "attesting",
            Self::Ready => "ready",
            Self::Suspended => "suspended",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// Arguments and flags of `hipc sandbox exec`.
#[derive(Debug, Args)]
pub(crate) struct SandboxExec {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Working directory inside the sandbox, under /workspace, /home/sandbox, or /tmp (default
    /// /workspace)
    #[arg(long, value_name = "PATH", value_parser = guest_path)]
    pub(crate) cwd: Option<String>,
    /// Extra environment variable KEY=VALUE sent directly to the sandbox over mTLS for this
    /// command, repeatable up to 64 entries
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = env_pair)]
    pub(crate) env: Vec<(String, String)>,
    /// Command timeout in seconds, 1 to 3600 (default 60)
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    pub(crate) timeout: Option<u64>,
    /// Run CMD as a shell string under /bin/bash -lc instead of a direct argv vector
    #[arg(long)]
    pub(crate) shell: bool,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
    /// Command and arguments to run inside the sandbox; place after -- when passing flags
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, value_name = "CMD")]
    pub(crate) cmd: Vec<String>,
}

/// Arguments and flags of `hipc sandbox cp`.
#[derive(Debug, Args)]
pub(crate) struct SandboxCp {
    /// Source: local file path, or <sandbox_id>:/abs/path (under /workspace, /home/sandbox, or
    /// /tmp) to download from the sandbox
    #[arg(value_name = "SRC")]
    pub(crate) src: String,
    /// Destination: <sandbox_id>:/abs/path (under /workspace, /home/sandbox, or /tmp) to upload to
    /// the sandbox, or a new local file path
    #[arg(value_name = "DST")]
    pub(crate) dst: String,
    /// File permissions in octal (0000 to 7777, such as 0644 or 0755) when uploading to a sandbox
    #[arg(long, value_name = "OCTAL", value_parser = octal_mode)]
    pub(crate) mode: Option<String>,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Arguments of `hipc sandbox ls`.
#[derive(Debug, Args)]
pub(crate) struct SandboxLs {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Absolute directory path inside the sandbox, under /workspace, /home/sandbox, or /tmp
    #[arg(default_value = "/workspace", value_name = "PATH", value_parser = guest_path)]
    pub(crate) path: String,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Arguments of `hipc sandbox rm`.
#[derive(Debug, Args)]
pub(crate) struct SandboxRm {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Absolute file path inside the sandbox, under /workspace, /home/sandbox, or /tmp
    #[arg(value_name = "PATH", value_parser = guest_path)]
    pub(crate) path: String,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Arguments and flags of `hipc sandbox extend`.
#[derive(Debug, Args)]
pub(crate) struct SandboxExtend {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Seconds to add to the sandbox's lifetime, 60 to 86400
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(60..=86400)
    )]
    pub(crate) ttl: u64,
}

/// Parses `KEY=VALUE` where `KEY` matches `^[A-Za-z_][A-Za-z0-9_]{0,127}$` and neither `KEY` nor
/// `VALUE` holds a NUL byte. Never repeats `VALUE` in an error message, in case a secret was
/// passed by mistake.
pub(crate) fn env_pair(raw: &str) -> Result<(String, String), String> {
    let Some((key, value)) = raw.split_once('=') else {
        return Err("an environment entry is `KEY=VALUE`, such as `PYTHONUNBUFFERED=1`".to_owned());
    };
    if !is_env_key(key) {
        return Err(
            "an environment variable name is 1 to 128 ASCII letters, digits, and `_`, not \
             starting with a digit"
                .to_owned(),
        );
    }
    if value.contains('\0') {
        return Err("an environment variable value cannot hold a NUL byte".to_owned());
    }
    Ok((key.to_owned(), value.to_owned()))
}

fn is_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    key.len() <= 128
        && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Validates and POSIX-normalizes an absolute path inside a sandbox (`1..=1024` characters,
/// starting with `/`, with no leading or trailing whitespace, no `..` traversal segments, and no
/// NUL or control characters), collapsing `.` and redundant `/` segments and confining the
/// normalized path strictly to `/workspace`, `/home/sandbox`, or `/tmp`.
pub(crate) fn guest_path(raw: &str) -> Result<String, String> {
    if raw != raw.trim() {
        return Err(
            "a sandbox path cannot have leading or trailing whitespace; write an absolute POSIX \
             path under `/workspace`, `/home/sandbox`, or `/tmp`"
                .to_owned(),
        );
    }
    let count = raw.chars().count();
    if !raw.starts_with('/') || !(1..=1024).contains(&count) || raw.chars().any(char::is_control) {
        return Err(
            "a sandbox path is an absolute POSIX path of 1 to 1024 characters starting with `/`, \
             under `/workspace`, `/home/sandbox`, or `/tmp`"
                .to_owned(),
        );
    }
    if raw.split('/').any(|seg| seg == "..") {
        return Err(
            "a sandbox path cannot contain `..` traversal segments; write the normalized absolute \
             path such as `/workspace/file.txt`"
                .to_owned(),
        );
    }
    let segments: Vec<&str> = raw
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    let normalized = if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    };
    if !is_confined_guest_path(&normalized) {
        return Err(
            "a sandbox path must be `/workspace`, `/home/sandbox`, or `/tmp` (or a path inside \
             one of them)"
                .to_owned(),
        );
    }
    Ok(normalized)
}

fn is_confined_guest_path(normalized: &str) -> bool {
    matches!(normalized, "/workspace" | "/home/sandbox" | "/tmp")
        || normalized.starts_with("/workspace/")
        || normalized.starts_with("/home/sandbox/")
        || normalized.starts_with("/tmp/")
}

/// Validates an octal file permission (`0000` to `7777`, with or without a leading `0` or `0o`),
/// returning the canonical 4-digit octal string (`0644`, `0755`).
pub(crate) fn octal_mode(raw: &str) -> Result<String, String> {
    let digits = raw
        .strip_prefix("0o")
        .or_else(|| raw.strip_prefix("0O"))
        .unwrap_or(raw);
    let valid = (1..=4).contains(&digits.len()) && digits.bytes().all(|b| matches!(b, b'0'..=b'7'));
    if !valid {
        return Err(
            "a file mode is an octal permission between `0000` and `7777`, such as `0644` or \
             `0755`"
                .to_owned(),
        );
    }
    let parsed = u16::from_str_radix(digits, 8).expect("1 to 4 octal digits fit u16");
    Ok(format!("{parsed:04o}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_pair_validates_key_grammar_and_withholds_values() {
        assert_eq!(
            env_pair("FOO_1=").unwrap(),
            ("FOO_1".to_owned(), String::new())
        );
        assert_eq!(
            env_pair("_BAR=a=b=c").unwrap(),
            ("_BAR".to_owned(), "a=b=c".to_owned())
        );
        for bad in [
            "NO_EQUALS",
            "=val",
            "1BAD=secret_val",
            "BAD-KEY=secret_val",
            &format!("{}=secret_val", "A".repeat(129)),
            "GOOD=has\0nul",
        ] {
            let err = env_pair(bad).unwrap_err();
            assert!(!err.contains("secret_val"), "{bad}: {err}");
        }
    }

    #[test]
    fn guest_path_and_octal_mode_enforce_sandbox_wire_rules() {
        assert_eq!(guest_path("/workspace").unwrap(), "/workspace");
        assert_eq!(guest_path("/home/sandbox").unwrap(), "/home/sandbox");
        assert_eq!(guest_path("/tmp").unwrap(), "/tmp");
        assert_eq!(
            guest_path("///workspace//app/./main.py/").unwrap(),
            "/workspace/app/main.py"
        );
        for bad in [
            "",
            "/",
            " /workspace",
            "workspace",
            "/workspace/../etc/passwd",
            "/etc/passwd",
            "/bad\npath",
            "/bad\0path",
        ] {
            assert!(guest_path(bad).is_err());
        }

        assert_eq!(octal_mode("644").unwrap(), "0644");
        assert_eq!(octal_mode("0755").unwrap(), "0755");
        assert_eq!(octal_mode("0o700").unwrap(), "0700");
        for bad in ["", "888", "0999", "077777", "-644"] {
            assert!(octal_mode(bad).is_err());
        }

        for variant in SandboxStatusFilter::value_variants() {
            assert_ne!(variant.code(), "");
        }
        assert_eq!(SandboxStatusFilter::Suspended.code(), "suspended");
    }

    #[test]
    fn sandbox_list_bounds_limit_to_50_and_create_env_conflicts_with_no_wait() {
        use clap::Parser as _;

        let parsed = crate::cli::Cli::try_parse_from([
            "hipc",
            "sandbox",
            "list",
            "--status",
            "suspended",
            "--limit",
            "50",
        ])
        .unwrap();
        assert!(matches!(
            &parsed.command,
            crate::cli::Command::Sandbox(Sandbox::List(list))
                if list.status == Some(SandboxStatusFilter::Suspended) && list.limit == Some(50)
        ));

        assert!(
            crate::cli::Cli::try_parse_from(["hipc", "sandbox", "list", "--limit", "51"]).is_err()
        );
        assert!(
            crate::cli::Cli::try_parse_from([
                "hipc",
                "sandbox",
                "create",
                "--env",
                "A=1",
                "--no-wait",
                "--yes",
            ])
            .is_err()
        );
    }
}
