//! The grammar of `hippius sandbox`: single-use confidential AMD SEV-SNP agent sandboxes over
//! end-to-end RA-TLS TLS 1.3 mTLS (zero-install L4 byte tunnel by default, or `--direct` over
//! `wt0:8443`).

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use crate::cli::compute::flavor;
use crate::cli::values::{Charset, Dash, Spaces, catalog, is_word, label, number};
use crate::cli::{SSH_KEY_ID, SandboxTarget, examples, new_file, region};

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
    /// request. Eligible accounts must have a settled credit purchase, an eligible promo-trial
    /// credit balance, or staff approval. Pass --idempotency-key to send Idempotency-Key so a
    /// retried launch replays the original response instead of launching twice.
    ///
    /// Unless --no-wait is passed, hippius polls GET /api/compute/sandboxes/<sandbox_id>/ every 1.5
    /// seconds up to --wait-timeout (default 180 seconds) until status reaches ready. By default,
    /// later commands connect immediately over the zero-install encrypted L4 byte tunnel with no
    /// local network client setup; pass --request-netbird-setup-key or --direct for setup guidance
    /// to enroll this device in the account's isolated private network.
    ///
    /// If --env entries are passed, hippius never sends secret values in plaintext to
    /// api.hippius.com; once the sandbox is ready, hippius verifies the SEV-SNP attestation chain
    /// locally and delivers them end-to-end encrypted to POST /v1/secrets over TLS 1.3 mTLS
    /// (through a single-use POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ L4 byte tunnel
    /// by default, or directly to https://<wt0_ip>:8443 with --direct).
    #[command(after_help = examples(&[
        "hippius sandbox create --yes",
        "hippius sandbox create --template python-3.12 --flavor nano --yes",
        "hippius sandbox create --persistent --template python-3.12 --yes",
        "hippius sandbox create --template python-3.12 --flavor medium --region DE --ttl 900 --yes",
        "hippius sandbox create --template node-22 --env NODE_ENV=production --yes",
        "hippius sandbox create --template node-22 --env-file app-env.json --yes",
    ]))]
    Create(SandboxCreate),
    /// The account's confidential sandboxes, newest first
    ///
    /// GET /api/compute/sandboxes/: returns the newest sandboxes (1 to 50 with --limit; server
    /// default 50), optionally filtered by --status, in the list envelope with next_page_token
    /// null.
    #[command(after_help = examples(&[
        "hippius sandbox list",
        "hippius sandbox list --status ready --limit 20",
    ]))]
    List(SandboxList),
    /// One confidential sandbox, with its status, private-network endpoint, SEV-SNP attestation, and cost
    ///
    /// GET /api/compute/sandboxes/<sandbox_id>/: prints the sandbox object, including phases,
    /// phase_durations, wt0_ip, agent_endpoint, owner_ed25519_pk, attestation (verified, verdict,
    /// product, measurement, agent_ed25519_pk, ratls_spki_sha256, and the certificate, report, and
    /// measured_cmdline blobs), billed_seconds, billed, failed_by, and estimated_cost.
    #[command(after_help = examples(&[
        "hippius sandbox get sbx_0123456789abcdef01234567",
    ]))]
    Get(SandboxTarget),
    /// Run a foreground or detached command inside a ready confidential sandbox over end-to-end RA-TLS mTLS
    ///
    /// Fetches GET /api/compute/sandboxes/<sandbox_id>/, locally verifies the AMD SEV-SNP
    /// attestation chain (ARK -> ASK -> VCEK -> report), REPORT_DATA binding to ratls_spki_sha256,
    /// and hippius.sandbox_owner_pk in measured_cmdline, then opens an end-to-end TLS 1.3 mTLS
    /// session to the guest agent (over a single-use L4 byte tunnel minted via
    /// POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ by default, or directly to
    /// https://<wt0_ip>:8443 over the account's enrolled isolated private network with --direct) and
    /// streams NDJSON from POST /v1/exec. Commands, environment variables, and output are
    /// encrypted end-to-end to the attested guest key. With HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS
    /// set to one or more comma-separated 64-character lowercase hex digests, every command that
    /// verifies a sandbox accepts only one whose measured_cmdline names one of them as its
    /// dm-verity.root; a value that is empty or malformed exits 2 usage.
    ///
    /// By default the words after -- are sent as an executable and argv vector without a shell;
    /// with --shell they are joined by spaces and executed under /bin/bash -lc. With --detach, the
    /// command starts in a detached background process group recorded under /tmp/.hippius-jobs/
    /// inside the guest and returns its job_id and pid at once for hippius sandbox jobs. With
    /// --receipt-out, hippius writes a mode-0600 hippius.sandbox-exec-receipt.v1 JSON receipt
    /// signed by the owner Ed25519 key for offline verification with hippius sandbox
    /// verify-receipt.
    ///
    /// In JSON mode, a foreground command that exits 0 prints the exec document (exit_code,
    /// stdout, stderr, stdout_b64, stderr_b64, duration_ms) on stdout and exits 0; a non-zero exit
    /// code or timeout exits 1 with the full exec document in error.details on stderr. In text
    /// mode, command stdout goes to stdout, command stderr lines are noted on stderr, and a
    /// non-zero exit code or timeout exits 1.
    ///
    /// SIGINT (Ctrl-C) or SIGTERM while a foreground command runs does not stop the command: the
    /// sandbox agent goes on running it until it exits or its --timeout ends it. hippius prints an
    /// unavailable error with side_effects partial that says so, with a hint naming the hippius
    /// sandbox exec commands that find the command (ps) and stop it (kill), sends neither, and
    /// dies by the signal.
    #[command(after_help = examples(&[
        "hippius sandbox exec sbx_0123456789abcdef01234567 -- python3 -V",
        "hippius sandbox exec sbx_0123456789abcdef01234567 --detach --cwd /workspace -- python3 -m http.server 8000",
        "hippius sandbox exec sbx_0123456789abcdef01234567 --env-file app-env.json -- python3 main.py",
        "hippius sandbox exec sbx_0123456789abcdef01234567 --receipt-out exec-receipt.json -- uname -a",
        "hippius sandbox exec sbx_0123456789abcdef01234567 --direct --shell -- uname -a",
    ]))]
    Exec(SandboxExec),
    /// Inspect, tail logs from, or terminate detached background jobs inside a confidential sandbox
    ///
    /// Detached jobs started with hippius sandbox exec --detach record their metadata, pid,
    /// stdout.log, stderr.log, and exit_code under /tmp/.hippius-jobs/<job_id>/ (mode 0700) inside
    /// the attested guest VM. Every subcommand verifies the sandbox SEV-SNP attestation locally
    /// before talking to the guest agent over end-to-end TLS 1.3 mTLS.
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius sandbox jobs list sbx_0123456789abcdef01234567",
        "hippius sandbox jobs get sbx_0123456789abcdef01234567 job_0123456789abcdef01234567",
        "hippius sandbox jobs logs sbx_0123456789abcdef01234567 job_0123456789abcdef01234567 --tail 50",
        "hippius sandbox jobs kill sbx_0123456789abcdef01234567 job_0123456789abcdef01234567 --yes",
    ]))]
    Jobs(SandboxJobs),
    /// Forward local loopback connections to a guest port inside a ready confidential sandbox over RA-TLS mTLS
    ///
    /// Verifies the sandbox AMD SEV-SNP attestation chain and owner Ed25519 key locally, binds a
    /// local loopback listener (default 127.0.0.1) on --local-port (or the LOCAL_PORT:REMOTE_PORT
    /// positional shorthand), and relays each local connection end-to-end encrypted over TLS 1.3
    /// mTLS to 127.0.0.1:<remote_port> inside the guest VM, exposing no public port. Only loopback
    /// --bind addresses (127.0.0.1 or ::1) are accepted.
    ///
    /// Each connection carries one request and one response: one HTTP/1.x request (up to 4 MiB,
    /// sent with Connection: close) or one burst of raw TCP bytes, answered with what the guest
    /// service writes before it closes the connection (up to 16 MiB, within 60 seconds). HTTP
    /// keep-alive, a WebSocket or other Upgrade (answered 501), and protocols where the server
    /// speaks first, such as SSH, MySQL, or SMTP, do not work. A request that cannot be relayed is
    /// answered 502 (504 when it ran out of time) and the forward keeps serving; it ends on an
    /// error every request would meet, such as a refused token or a sandbox that is gone.
    /// Connections are read concurrently and relayed one at a time; each has 60 seconds to send
    /// its request and 60 to take its answer.
    ///
    /// Every program and every user of this machine can connect to the local port, and its
    /// requests reach the sandbox as yours. An HTTP request whose Host is not localhost,
    /// 127.0.0.0/8, or ::1, with any port, is answered 403 unless --allow-host names it; a
    /// request with no Host, and bytes that are not HTTP, are relayed.
    #[command(after_help = examples(&[
        "hippius sandbox forward sbx_0123456789abcdef01234567 8080:8000",
        "hippius sandbox forward sbx_0123456789abcdef01234567 --local-port 8080 --remote-port 8000 --max-connections 1",
        "hippius sandbox forward sbx_0123456789abcdef01234567 8080:8000 --allow-host app.localhost",
    ]))]
    Forward(SandboxForward),
    /// Verify offline that a sandbox execution receipt is the statement of the owner you name
    ///
    /// Reads a hippius.sandbox-exec-receipt.v1 JSON file written by hippius sandbox exec
    /// --receipt-out. The receipt is the sandbox owner's statement: the client that ran the command
    /// signed the command, its exit code, the SHA-256 digests of its input and output, and the time
    /// with the owner's Ed25519 key, and the sandbox itself signs none of it. So
    /// --expected-owner-pk names the owner to believe, and verified says that this owner signed
    /// exactly this receipt.
    ///
    /// It also verifies the attestation evidence the receipt carries: the AMD ARK -> ASK -> VCEK
    /// certificate chain and ECDSA P-384 SEV-SNP report signature (requiring VMPL 0, debug
    /// disabled, migration agent disabled, and the built-in TCB floor), REPORT_DATA binding to
    /// ratls_spki_sha256, and the owner key and vm_id named in measured_cmdline. A receipt with a
    /// field hippius does not know is refused. Touching no network and needing no login, it exits 0
    /// when valid and 1 validation on any tamper or mismatch.
    #[command(after_help = examples(&[
        "hippius sandbox verify-receipt --receipt-file receipt.json --expected-owner-pk 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ]))]
    VerifyReceipt(SandboxVerifyReceipt),
    /// Copy a file between the local machine and a ready confidential sandbox over end-to-end RA-TLS
    ///
    /// Exactly one of SRC or DST must be <sandbox_id>:/abs/path (confined to /workspace,
    /// /home/sandbox, or /tmp) and the other a local file path. hippius fetches
    /// GET /api/compute/sandboxes/<sandbox_id>/ once, verifies the SEV-SNP attestation locally,
    /// caches the verified pinned RA-TLS endpoint across all chunks, and transfers file bytes
    /// end-to-end encrypted over TLS 1.3 mTLS (through the zero-install L4 byte tunnel minted via
    /// POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ by default, or directly to
    /// https://<wt0_ip>:8443 over the account's enrolled isolated private network with --direct).
    ///
    /// Upload (local SRC to sandbox DST): reads a regular local file of at most 512 MiB (never
    /// following a symbolic link at SRC, and earlier in the path only the system's own, such as
    /// /tmp and $TMPDIR on macOS: the refusal of any other names the path it leads to; refusing
    /// the hippius config, the sandbox owner key, the file --owner-key-file names, and the AWS CLI
    /// files under any name) and sends 12 MiB chunks to POST /v1/files/write (append=false on the
    /// first chunk, append=true on subsequent chunks, with optional --mode). A relative SRC starts
    /// at the working directory, whatever links led there. DST names a file: /workspace,
    /// /home/sandbox and /tmp themselves are refused before any request. A file of less than
    /// 12 MiB is one write to DST. A file of 12 MiB or more is written to a temporary file beside
    /// DST (.hippius-cp-<uuid>.part), then renamed over DST with mv -f -T once every chunk is
    /// written, so a failed chunk, or a rename the sandbox refuses, leaves DST as it was and
    /// removes the temporary file, best effort; an interrupted upload can leave it behind. The
    /// rename replaces DST rather than writing into it: an existing DST loses its owner and mode
    /// for those of the new file (--mode, or the agent's default), and a symbolic link at DST is
    /// replaced, not followed. A directory at DST fails the rename.
    ///
    /// Download (sandbox SRC to local DST): first checks, with realpath and stat in the sandbox,
    /// that SRC is a regular file inside /workspace/, /home/sandbox/ or /tmp/, refusing a symbolic
    /// link at any size, and reads its exact byte length. A file of up to 16 MiB is fetched in one
    /// call via POST /v1/files/read; a larger one, up to 512 MiB, in 12 MiB chunked reads. Either
    /// way it lands in a new local file of mode 0600, whatever its mode in the sandbox, refusing
    /// to overwrite an existing file or follow a symbolic link, and refusing a directory every
    /// user can write, such as /tmp (mode 1777), with a usage error before any request. A
    /// file that grows during a chunked download, such as the log of a running job, is copied as
    /// long as it was when the download started.
    ///
    /// Each request, one per chunk, may take --request-timeout plus 135 seconds, enough for a full
    /// chunk at 1 Mbit/s.
    #[command(after_help = examples(&[
        "hippius sandbox cp message.txt sbx_0123456789abcdef01234567:/workspace/message.txt",
        "hippius sandbox cp message.txt sbx_0123456789abcdef01234567:/workspace/run.sh --mode 0755",
        "hippius sandbox cp sbx_0123456789abcdef01234567:/workspace/out.txt downloaded.txt",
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
        "hippius sandbox ls sbx_0123456789abcdef01234567",
        "hippius sandbox ls sbx_0123456789abcdef01234567 /workspace/src",
    ]))]
    Ls(SandboxLs),
    /// Delete a file inside a ready confidential sandbox over end-to-end RA-TLS mTLS; needs --yes
    ///
    /// Fetches GET /api/compute/sandboxes/<sandbox_id>/, verifies the SEV-SNP attestation locally,
    /// and calls POST /v1/files/delete over end-to-end TLS 1.3 mTLS (through the zero-install L4
    /// byte tunnel minted via POST /api/compute/sandboxes/<sandbox_id>/tunnel-ticket/ by default,
    /// or directly to https://<wt0_ip>:8443 over the account's enrolled isolated private network with
    /// --direct) for PATH (inside /workspace, /home/sandbox, or /tmp; the three directories
    /// themselves are refused). The deleted file cannot be restored, so it needs --yes.
    #[command(after_help = examples(&[
        "hippius sandbox rm sbx_0123456789abcdef01234567 /workspace/tmp.txt --yes",
    ]))]
    Rm(SandboxRm),
    /// Extend the lifetime of an active confidential sandbox; spends money: needs --yes
    ///
    /// POST /api/compute/sandboxes/<sandbox_id>/extend/ adds --ttl seconds (at least 60) to the
    /// sandbox's expiration time, up to the account's total sandbox lifetime ceiling (at most
    /// 86400 seconds from launch, or 3600 seconds on a promo-trial sandbox). Extending the TTL
    /// lets the billed VM run longer, so it needs --yes.
    #[command(after_help = examples(&[
        "hippius sandbox extend sbx_0123456789abcdef01234567 --ttl 600 --yes",
    ]))]
    Extend(SandboxExtend),
    /// Pause a persistent confidential sandbox while retaining its encrypted disk; needs --yes
    ///
    /// POST /api/compute/sandboxes/<sandbox_id>/stop/ stops a ready persistent sandbox, closes
    /// its active CPU billing interval, retains its encrypted disk in status paused, and lets
    /// hippius sandbox start resume it later. Needs --yes because stopping halts running processes.
    /// A sandbox created without --persistent has no disk to keep, and its stop is refused.
    #[command(after_help = examples(&[
        "hippius sandbox stop sbx_0123456789abcdef01234567 --yes",
    ]))]
    Stop(SandboxStop),
    /// Resume a paused persistent confidential sandbox, and wait until it is ready unless --no-wait is passed; spends money: needs --yes
    ///
    /// POST /api/compute/sandboxes/<sandbox_id>/start/ powers a paused persistent sandbox back on,
    /// resumes per-second VM billing for a fresh TTL window, and unless --no-wait is passed polls
    /// GET /api/compute/sandboxes/<sandbox_id>/ until status reaches ready.
    #[command(after_help = examples(&[
        "hippius sandbox start sbx_0123456789abcdef01234567 --yes",
        "hippius sandbox start sbx_0123456789abcdef01234567 --no-wait --yes",
    ]))]
    Start(SandboxStart),
    /// Promote a ready or paused confidential sandbox into a full persistent VM; spends money:
    /// needs --yes
    ///
    /// Reads GET /api/compute/sandboxes/<sandbox_id>/ (automatically resuming a paused sandbox via
    /// POST /api/compute/sandboxes/<sandbox_id>/start/ unless --skip-files is passed), exports
    /// /workspace and /home/sandbox inside the guest over hardware-attested RA-TLS mTLS and
    /// verifies the archive SHA-256 locally, launches the target VM via
    /// POST /api/compute/sandboxes/<sandbox_id>/convert-to-vm/ (auto-generating a mode-0600 SSH
    /// keypair under ~/.config/hippius/vm_ssh/id_ed25519 when neither --ssh-key-id nor
    /// --ssh-identity-file is given, and binding customer-held disk-key custody when --sealed is
    /// passed), waits for running (performing 6-gate local SEV-SNP unlock when --sealed is passed),
    /// streams and SHA-256-verifies the archive into the new VM over encrypted OpenSSH without
    /// overwriting ~/.ssh/authorized_keys, and deletes the source sandbox, erasing its disk,
    /// unless --keep-sandbox is passed. With --skip-files the delete still runs once the VM is
    /// running, and the files, never copied, are lost with the sandbox. --no-wait requires
    /// --skip-files and returns right after convert-to-vm without waiting or deleting the source
    /// sandbox. The question names the delete.
    #[command(after_help = examples(&[
        "hippius sandbox convert-to-vm sbx_0123456789abcdef01234567 --yes",
        "hippius sandbox convert-to-vm sbx_0123456789abcdef01234567 --ssh-identity-file id_ed25519 --keep-sandbox --yes",
        "hippius sandbox convert-to-vm sbx_0123456789abcdef01234567 --sealed --skip-files --no-wait --yes",
    ]))]
    ConvertToVm(Box<SandboxConvertToVm>),
    /// Destroy a confidential sandbox at once and erase its disk; needs --yes
    ///
    /// DELETE /api/compute/sandboxes/<sandbox_id>/: terminates the VM immediately, stops
    /// per-second billing, and erases the ephemeral disk key so no data survives. Pass
    /// --idempotency-key to send Idempotency-Key for safe deduplicated retries.
    #[command(after_help = examples(&[
        "hippius sandbox delete sbx_0123456789abcdef01234567 --yes",
    ]))]
    Delete(SandboxDelete),
}

/// Subcommands of `hippius sandbox jobs`.
#[derive(Debug, Subcommand)]
pub(crate) enum SandboxJobs {
    /// Detached background jobs recorded inside a ready confidential sandbox
    ///
    /// Lists every job directory under /tmp/.hippius-jobs/ inside the attested guest VM over
    /// end-to-end TLS 1.3 mTLS, returning items (job_id, sandbox_id, pid, status, exit_code, cmd,
    /// cwd, started_at, stdout_bytes, stderr_bytes) with next_page_token null. status is running,
    /// succeeded, failed, killed, or lost.
    #[command(after_help = examples(&[
        "hippius sandbox jobs list sbx_0123456789abcdef01234567",
    ]))]
    List(SandboxJobsList),
    /// One detached background job inside a ready confidential sandbox, with its live status and exit code
    ///
    /// Inspects /tmp/.hippius-jobs/<job_id>/ inside the attested guest VM over end-to-end TLS 1.3
    /// mTLS and prints the job's metadata, pid, running/succeeded/failed/killed/lost status, exit_code,
    /// and captured log sizes. A lost job is gone with no exit code recorded and no jobs kill.
    #[command(after_help = examples(&[
        "hippius sandbox jobs get sbx_0123456789abcdef01234567 job_0123456789abcdef01234567",
    ]))]
    Get(SandboxJobGet),
    /// Read captured stdout or stderr logs from a detached background job inside a confidential sandbox
    ///
    /// Reads stdout.log (or stderr.log with --stderr, optionally limited to the last --tail lines)
    /// from /tmp/.hippius-jobs/<job_id>/ inside the attested guest VM over end-to-end TLS 1.3 mTLS.
    #[command(after_help = examples(&[
        "hippius sandbox jobs logs sbx_0123456789abcdef01234567 job_0123456789abcdef01234567",
        "hippius sandbox jobs logs sbx_0123456789abcdef01234567 job_0123456789abcdef01234567 --tail 100 --stderr",
    ]))]
    Logs(SandboxJobLogs),
    /// Terminate a detached background job inside a ready confidential sandbox; needs --yes
    ///
    /// Sends SIGTERM to the detached job's process group inside the attested guest VM over
    /// end-to-end TLS 1.3 mTLS, and SIGKILL when a process of the group still runs about 3 seconds
    /// later. Prints status killed once the whole group is gone; a job that had already ended keeps
    /// its own status (succeeded, failed, killed, or lost) with already_exited true, and a group that
    /// outlives SIGKILL fails as unavailable. Needs --yes because terminating a running background
    /// job stops its work immediately.
    #[command(alias = "cancel")]
    #[command(after_help = examples(&[
        "hippius sandbox jobs kill sbx_0123456789abcdef01234567 job_0123456789abcdef01234567 --yes",
    ]))]
    Kill(SandboxJobGet),
}

/// Flags of `hippius sandbox create`.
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
    /// VM size, such as nano (1 vCPU / 2 GiB RAM / 4 GiB encrypted NVMe), small, medium, or large
    /// (server default small)
    #[arg(
        long,
        value_name = "FLAVOR",
        value_parser = catalog("a sandbox flavor", &["nano", "small", "medium", "large"])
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
    /// POST /v1/secrets over mTLS, repeatable up to 64 entries; pass a secret with --env-file
    #[arg(
        long = "env",
        value_name = "KEY=VALUE",
        value_parser = env_pair,
        conflicts_with = "no_wait"
    )]
    pub(crate) env: Vec<(String, String)>,
    /// Mode-0600 JSON object of environment variable names to string values, delivered as --env
    /// entries are without putting a value on the command line; repeatable, and a name given
    /// twice, in --env or in a file, is refused
    #[arg(long, value_name = "PATH", value_parser = env_file, conflicts_with = "no_wait")]
    pub(crate) env_file: Vec<PathBuf>,
    /// Client idempotency key (1 to 128 visible ASCII characters) sent as Idempotency-Key so a
    /// retried create replays the stored response instead of launching twice
    #[arg(long, value_name = "KEY", value_parser = sandbox_idempotency_key)]
    pub(crate) idempotency_key: Option<String>,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key,
    /// auto-generated if missing)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// when delivering --env and --env-file values instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Ask the control plane to mint a short-lived setup key for enrolling this device in the
    /// account's isolated private network for --direct access
    #[arg(long)]
    pub(crate) request_netbird_setup_key: bool,
    /// Create a persistent sandbox that can be paused with hippius sandbox stop and resumed with
    /// hippius sandbox start, auto-pausing instead of deleting on TTL expiry
    #[arg(long)]
    pub(crate) persistent: bool,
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

/// Flags of `hippius sandbox list`.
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
    Provisioning,
    Starting,
    Booting,
    Attesting,
    Ready,
    Paused,
    Suspended,
    Stopped,
    Failed,
}

impl SandboxStatusFilter {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Provisioning => "provisioning",
            Self::Starting => "starting",
            Self::Booting => "booting",
            Self::Attesting => "attesting",
            Self::Ready => "ready",
            Self::Paused => "paused",
            Self::Suspended => "suspended",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// Arguments and flags of `hippius sandbox exec`.
#[derive(Debug, Args)]
pub(crate) struct SandboxExec {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Working directory inside the sandbox, under /workspace, /home/sandbox, or /tmp (default
    /// /workspace)
    #[arg(long, value_name = "PATH", value_parser = guest_path)]
    pub(crate) cwd: Option<String>,
    /// Extra environment variable KEY=VALUE sent directly to the sandbox over mTLS for this
    /// command, repeatable up to 64 entries; pass a secret with --env-file
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = env_pair)]
    pub(crate) env: Vec<(String, String)>,
    /// Mode-0600 JSON object of environment variable names to string values, sent as --env entries
    /// are without putting a value on the command line; repeatable, and a name given twice, in
    /// --env or in a file, is refused
    #[arg(long, value_name = "PATH", value_parser = env_file)]
    pub(crate) env_file: Vec<PathBuf>,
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
    /// Launch CMD in a detached background process group inside /tmp/.hippius-jobs/ and return its
    /// job_id and pid at once
    #[arg(long, conflicts_with_all = ["timeout", "receipt_out"])]
    pub(crate) detach: bool,
    /// Write a mode-0600 execution receipt, signed with the owner key, to this new JSON file
    #[arg(long, alias = "receipt-file", value_name = "PATH", value_parser = receipt_out_file)]
    pub(crate) receipt_out: Option<PathBuf>,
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

/// A detached background job identifier (`job_...`) inside a confidential sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(crate) struct SandboxJobId(String);

impl SandboxJobId {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        if value.starts_with("job_") && is_word(value, 5..=64, Charset::Slug, Dash::Refused) {
            Ok(Self(value.to_owned()))
        } else {
            Err(
                "a sandbox job id starts with `job_` followed by 1 to 60 letters, digits, `-`, or \
                 `_`, from `hippius sandbox jobs list`"
                    .to_owned(),
            )
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SandboxJobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Arguments of `hippius sandbox jobs list`.
#[derive(Debug, Args)]
pub(crate) struct SandboxJobsList {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Arguments of `hippius sandbox jobs get` and `hippius sandbox jobs kill`.
#[derive(Debug, Args)]
pub(crate) struct SandboxJobGet {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// The job_id from hippius sandbox jobs list
    #[arg(value_name = "JOB_ID", value_parser = SandboxJobId::parse)]
    pub(crate) job_id: SandboxJobId,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Arguments and flags of `hippius sandbox jobs logs`.
#[derive(Debug, Args)]
pub(crate) struct SandboxJobLogs {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// The job_id from hippius sandbox jobs list
    #[arg(value_name = "JOB_ID", value_parser = SandboxJobId::parse)]
    pub(crate) job_id: SandboxJobId,
    /// Return only the last N lines of the log, 1 to 100000
    #[arg(
        long,
        value_name = "LINES",
        value_parser = clap::value_parser!(u32).range(1..=100_000)
    )]
    pub(crate) tail: Option<u32>,
    /// Read stderr.log instead of stdout.log
    #[arg(long)]
    pub(crate) stderr: bool,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Arguments and flags of `hippius sandbox forward`.
#[derive(Debug, Args)]
pub(crate) struct SandboxForward {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Optional shorthand port mapping LOCAL_PORT:REMOTE_PORT, such as 8080:8000 (alternative to
    /// --local-port and --remote-port)
    #[arg(
        value_name = "LOCAL_PORT:REMOTE_PORT",
        value_parser = port_mapping,
        conflicts_with_all = ["local_port", "remote_port"]
    )]
    pub(crate) port_map: Option<(u16, u16)>,
    /// Local loopback TCP port to listen on, 0 to 65535 (0 lets the OS assign a free port)
    #[arg(long, value_name = "PORT")]
    pub(crate) local_port: Option<u16>,
    /// Target TCP port on 127.0.0.1 inside the sandbox guest, 1 to 65535
    #[arg(
        long,
        alias = "guest-port",
        value_name = "PORT",
        value_parser = clap::value_parser!(u16).range(1..=65535)
    )]
    pub(crate) remote_port: Option<u16>,
    /// Local loopback IP address to bind (127.0.0.1 or ::1)
    #[arg(
        long,
        default_value = "127.0.0.1",
        value_name = "IP",
        value_parser = loopback_ip
    )]
    pub(crate) bind: IpAddr,
    /// Stop and exit 0 after relaying this many requests (a connection that sends nothing or is
    /// refused does not count)
    #[arg(
        long,
        alias = "max-requests",
        value_name = "COUNT",
        value_parser = clap::value_parser!(u64).range(1..=1_000_000)
    )]
    pub(crate) max_connections: Option<u64>,
    /// Also relay HTTP requests whose Host is this name, with any port, such as app.localhost;
    /// repeatable
    #[arg(long, value_name = "HOST", value_parser = host_name)]
    pub(crate) allow_host: Vec<String>,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Flags of `hippius sandbox verify-receipt`.
#[derive(Debug, Args)]
pub(crate) struct SandboxVerifyReceipt {
    /// Path to the hippius.sandbox-exec-receipt.v1 JSON file to verify offline
    #[arg(long, value_name = "PATH")]
    pub(crate) receipt_file: PathBuf,
    /// Require the SEV-SNP launch measurement in the receipt to match this 96-character lowercase
    /// hex digest
    #[arg(long, value_name = "HEX", value_parser = hex48_lower)]
    pub(crate) expected_measurement: Option<String>,
    /// The Ed25519 public key of the sandbox owner whose receipt this must be, as 64 lowercase hex
    /// characters: get it from that owner (owner_ed25519_pk in hippius sandbox get), not from the
    /// receipt
    #[arg(long, value_name = "HEX", value_parser = hex32_lower)]
    pub(crate) expected_owner_pk: String,
}

/// Arguments and flags of `hippius sandbox cp`.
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

/// Arguments of `hippius sandbox ls`.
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

/// Arguments of `hippius sandbox rm`.
#[derive(Debug, Args)]
pub(crate) struct SandboxRm {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Absolute file path inside /workspace, /home/sandbox, or /tmp (not one of those three
    /// directories itself)
    #[arg(value_name = "PATH", value_parser = guest_path_below_root)]
    pub(crate) path: String,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
    /// Mode-0600 Ed25519 owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
}

/// Arguments and flags of `hippius sandbox extend`.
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

/// Arguments and flags of `hippius sandbox stop`.
#[derive(Debug, Args)]
pub(crate) struct SandboxStop {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Client idempotency key (1 to 128 visible ASCII characters) sent as Idempotency-Key for safe
    /// deduplicated retries
    #[arg(long, value_name = "KEY", value_parser = sandbox_idempotency_key)]
    pub(crate) idempotency_key: Option<String>,
}

/// Arguments and flags of `hippius sandbox start`.
#[derive(Debug, Args)]
pub(crate) struct SandboxStart {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Client idempotency key (1 to 128 visible ASCII characters) sent as Idempotency-Key for safe
    /// deduplicated retries
    #[arg(long, value_name = "KEY", value_parser = sandbox_idempotency_key)]
    pub(crate) idempotency_key: Option<String>,
    /// Wait until status is ready (the default unless --no-wait is passed)
    #[arg(long, conflicts_with = "no_wait")]
    pub(crate) wait: bool,
    /// Return immediately after triggering start without polling for ready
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

/// Arguments and flags of `hippius sandbox delete`.
#[derive(Debug, Args)]
pub(crate) struct SandboxDelete {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Client idempotency key (1 to 128 visible ASCII characters) sent as Idempotency-Key for safe
    /// deduplicated retries
    #[arg(long, value_name = "KEY", value_parser = sandbox_idempotency_key)]
    pub(crate) idempotency_key: Option<String>,
}

/// Arguments and flags of `hippius sandbox convert-to-vm`.
#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent command-line switch parsed by clap"
)]
pub(crate) struct SandboxConvertToVm {
    #[command(flatten)]
    pub(crate) sandbox: SandboxTarget,
    /// Optional label for the new VM, 1 to 64 characters
    #[arg(long, value_name = "NAME", value_parser = converted_vm_name)]
    pub(crate) name: Option<String>,
    /// Optional VM flavor code from hippius compute flavors; without it a nano sandbox promotes to
    /// small and any other size matches the sandbox
    #[arg(long, value_name = "FLAVOR", value_parser = flavor)]
    pub(crate) flavor: Option<String>,
    /// Stored SSH key id from hippius compute ssh-keys list; repeat to install several, up to 20
    #[arg(
        long = "ssh-key-id",
        value_name = "ID",
        value_parser = number(SSH_KEY_ID)
    )]
    pub(crate) ssh_key_ids: Vec<u64>,
    /// Private SSH identity file whose <PATH>.pub is installed on the new VM and used to transfer
    /// sandbox files (defaults to ~/.config/hippius/vm_ssh/id_ed25519 when --ssh-key-id is omitted)
    #[arg(long = "ssh-identity-file", value_name = "PATH")]
    pub(crate) ssh_identity_file: Option<PathBuf>,
    /// Launch the new VM in customer-held disk-key custody (key_mode customer) bound to the local
    /// seal vault and automatically unlock its first boot
    #[arg(long)]
    pub(crate) sealed: bool,
    /// Read the local seal vault passphrase from stdin when unlocking first boot of a --sealed VM
    #[arg(long, requires = "sealed")]
    pub(crate) passphrase_stdin: bool,
    /// Keep the source sandbox instead of deleting it and erasing its disk once the VM runs and
    /// holds its files, or with --skip-files once the VM runs, the files not copied
    #[arg(long)]
    pub(crate) keep_sandbox: bool,
    /// Launch the VM without exporting or transferring /workspace and /home/sandbox from the
    /// sandbox
    #[arg(long)]
    pub(crate) skip_files: bool,
    /// Launch a new VM even if this sandbox was already converted to an active VM
    #[arg(long)]
    pub(crate) force_new: bool,
    /// Return immediately after convert-to-vm without polling for running (requires --skip-files)
    #[arg(long, conflicts_with = "wait_timeout")]
    pub(crate) no_wait: bool,
    /// Maximum seconds to wait for the new VM to reach running, 1 to 3600, default 300; it also
    /// bounds the wait for a paused sandbox to resume, default 180 there
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    pub(crate) wait_timeout: Option<u64>,
    /// Mode-0600 Ed25519 sandbox owner key file (default ~/.config/hippius/sandbox_owner.key)
    #[arg(long, value_name = "PATH")]
    pub(crate) owner_key_file: Option<PathBuf>,
    /// Connect directly over this device's enrolled isolated private network (https://<wt0_ip>:8443)
    /// when exporting sandbox files instead of the default zero-install encrypted L4 byte tunnel
    #[arg(long)]
    pub(crate) direct: bool,
}

pub(crate) fn converted_vm_name(raw: &str) -> Result<String, String> {
    label(raw, 1..=64, Spaces::Kept, "a VM name")
}

fn receipt_out_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "an execution receipt")
}

/// Validates an `Idempotency-Key` header value (`1..=128` printable non-space ASCII `0x21..=0x7e`).
pub(crate) fn sandbox_idempotency_key(raw: &str) -> Result<String, String> {
    if (1..=128).contains(&raw.len()) && raw.bytes().all(|b| matches!(b, 0x21..=0x7e)) {
        Ok(raw.to_owned())
    } else {
        Err(
            "an idempotency key is 1 to 128 visible ASCII characters (`0x21..=0x7e`, with no \
             spaces or control characters)"
                .to_owned(),
        )
    }
}

/// Parses `LOCAL_PORT:REMOTE_PORT` (`0..=65535` local, `1..=65535` remote).
pub(crate) fn port_mapping(raw: &str) -> Result<(u16, u16), String> {
    let Some((local_raw, remote_raw)) = raw.split_once(':') else {
        return Err(
            "a port mapping is `LOCAL_PORT:REMOTE_PORT`, such as `8080:8000` (or pass \
             `--local-port <PORT> --remote-port <PORT>`)"
                .to_owned(),
        );
    };
    let Ok(local) = local_raw.parse::<u16>() else {
        return Err("`LOCAL_PORT` must be a TCP port between `0` and `65535`".to_owned());
    };
    let Ok(remote) = remote_raw.parse::<u16>() else {
        return Err("`REMOTE_PORT` must be a TCP port between `1` and `65535`".to_owned());
    };
    if remote == 0 {
        return Err("`REMOTE_PORT` must be between `1` and `65535`".to_owned());
    }
    Ok((local, remote))
}

/// Parses a loopback IP address (`127.0.0.0/8` or `::1`), refusing non-loopback binds so `hippius
/// sandbox forward` never exposes an unauthenticated local forwarder to the network.
pub(crate) fn loopback_ip(raw: &str) -> Result<IpAddr, String> {
    match raw.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => Ok(ip),
        _ => Err(
            "`--bind` must be a loopback IP address (`127.0.0.1` or `::1`), so no public port is \
             exposed"
                .to_owned(),
        ),
    }
}

fn hex32_lower(raw: &str) -> Result<String, String> {
    if raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(raw.to_owned())
    } else {
        Err("expected 64 lowercase hexadecimal characters".to_owned())
    }
}

fn hex48_lower(raw: &str) -> Result<String, String> {
    if raw.len() == 96 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(raw.to_owned())
    } else {
        Err("expected 96 lowercase hexadecimal characters".to_owned())
    }
}

/// Parses `KEY=VALUE` where `KEY` matches `^[A-Za-z_][A-Za-z0-9_]{0,127}$` and neither `KEY` nor
/// `VALUE` holds a NUL byte. Never repeats `VALUE` in an error message, in case a secret was
/// passed by mistake.
pub(crate) fn env_pair(raw: &str) -> Result<(String, String), String> {
    let Some((key, value)) = raw.split_once('=') else {
        return Err("an environment entry is `KEY=VALUE`, such as `PYTHONUNBUFFERED=1`".to_owned());
    };
    if !hippius::is_env_name(key) {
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

/// The file `--env-file` names. `-` is refused with its own reason: stdin cannot be held to the
/// checks of a private file.
fn env_file(raw: &str) -> Result<PathBuf, String> {
    if raw == "-" {
        return Err(
            "the environment is read only from a private file, never from stdin: name a file of \
             mode 0600"
                .to_owned(),
        );
    }
    Ok(PathBuf::from(raw))
}

/// Parses the host of an HTTP `Host` header without its port: a name, an IPv4 address, or an IPv6
/// address with or without brackets. Returns it lowercase, and an IPv6 address in brackets.
fn host_name(raw: &str) -> Result<String, String> {
    let bare = raw.strip_prefix('[').and_then(|v6| v6.strip_suffix(']'));
    if let Ok(v6) = bare.unwrap_or(raw).parse::<std::net::Ipv6Addr>() {
        return Ok(format!("[{v6}]"));
    }
    let of_a_name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    if (1..=253).contains(&raw.len()) && raw.bytes().all(of_a_name) {
        Ok(raw.to_ascii_lowercase())
    } else {
        Err(
            "a host is a name or an IP address without a scheme or a port, such as \
             `app.localhost`; every port of it is allowed"
                .to_owned(),
        )
    }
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

/// [`guest_path`], refusing the three confinement roots themselves: `hippius sandbox rm` deletes a
/// path inside one of them, never the directory the sandbox is confined to.
pub(crate) fn guest_path_below_root(raw: &str) -> Result<String, String> {
    let normalized = guest_path(raw)?;
    if is_confinement_root(&normalized) {
        return Err(format!(
            "`{normalized}` is a directory the sandbox is confined to, so it is not deleted; name \
             a path inside it, such as `{normalized}/file.txt`"
        ));
    }
    Ok(normalized)
}

/// Whether the normalized guest path is one of the three directories the sandbox is confined to.
pub(crate) fn is_confinement_root(normalized: &str) -> bool {
    matches!(normalized, "/workspace" | "/home/sandbox" | "/tmp")
}

pub(crate) fn is_confined_guest_path(normalized: &str) -> bool {
    is_confinement_root(normalized)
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
    fn env_file_refuses_stdin_and_host_name_takes_a_host_without_a_port() {
        assert_eq!(env_file("env.json").unwrap(), PathBuf::from("env.json"));
        assert!(env_file("-").unwrap_err().contains("never from stdin"));

        for (raw, host) in [
            ("App.LocalHost", "app.localhost"),
            ("192.0.2.7", "192.0.2.7"),
            ("2001:DB8::1", "[2001:db8::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
        ] {
            assert_eq!(host_name(raw).unwrap(), host);
        }
        for bad in ["", "app:8080", "http://app", "*.test", "a b", "[app]"] {
            assert!(
                host_name(bad).unwrap_err().contains("without a scheme"),
                "{bad}"
            );
        }
        assert!(host_name(&"a".repeat(254)).is_err());
    }

    #[test]
    fn guest_path_octal_mode_idempotency_job_id_and_forward_parsers_enforce_wire_rules() {
        assert_eq!(guest_path("/workspace").unwrap(), "/workspace");
        assert_eq!(guest_path("/home/sandbox").unwrap(), "/home/sandbox");
        assert_eq!(guest_path("/tmp").unwrap(), "/tmp");
        // `rm` refuses the three roots, however they are written, and keeps paths inside them.
        for root in ["/workspace", "/home/sandbox/", "//tmp/.", "/workspace/./"] {
            let err = guest_path_below_root(root).unwrap_err();
            assert!(
                err.contains("is a directory the sandbox is confined to"),
                "{err}"
            );
        }
        assert_eq!(guest_path_below_root("/tmp//a.txt").unwrap(), "/tmp/a.txt");
        assert!(guest_path_below_root("/etc/passwd").is_err());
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

        assert_eq!(sandbox_idempotency_key("idem-key_1").unwrap(), "idem-key_1");
        for bad in ["", "has space", "has\nnewline", &"x".repeat(129)] {
            assert!(sandbox_idempotency_key(bad).is_err());
        }

        let jid = SandboxJobId::parse("job_0123456789abcdef").unwrap();
        assert_eq!(jid.as_str(), "job_0123456789abcdef");
        assert_eq!(jid.to_string(), "job_0123456789abcdef");
        for bad in ["", "job_", "other_12345", "job_../bad", "-job_12345"] {
            assert!(SandboxJobId::parse(bad).is_err());
        }

        assert_eq!(port_mapping("8080:8000").unwrap(), (8080, 8000));
        assert_eq!(port_mapping("0:80").unwrap(), (0, 80));
        for bad in ["8080", "bad:8000", "8080:bad", "8080:0", "70000:80"] {
            assert!(port_mapping(bad).is_err());
        }

        assert!(loopback_ip("127.0.0.1").unwrap().is_loopback());
        assert!(loopback_ip("::1").unwrap().is_loopback());
        for bad in ["0.0.0.0", "192.168.1.10", "::", "not-an-ip"] {
            assert!(loopback_ip(bad).is_err());
        }

        assert!(hex32_lower(&"ab".repeat(32)).is_ok());
        assert!(hex32_lower("short").is_err());
        assert!(hex48_lower(&"cd".repeat(48)).is_ok());
        assert!(hex48_lower("short").is_err());
        assert_eq!(converted_vm_name("my-vm-1").unwrap(), "my-vm-1");
        assert!(converted_vm_name("").is_err());

        let tmp = std::env::temp_dir().join(format!("hippius-rcpt-parse-{}", std::process::id()));
        drop(std::fs::remove_file(&tmp));
        assert_eq!(receipt_out_file(tmp.to_str().unwrap()).unwrap(), tmp);
        assert!(receipt_out_file("-").is_err());
    }

    #[test]
    fn sandbox_list_bounds_limit_to_50_and_create_env_conflicts_with_no_wait() {
        use clap::Parser as _;

        let parsed = crate::cli::Cli::try_parse_from([
            "hippius",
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
            crate::cli::Cli::try_parse_from(["hippius", "sandbox", "list", "--limit", "51"])
                .is_err()
        );
        assert!(
            crate::cli::Cli::try_parse_from([
                "hippius",
                "sandbox",
                "create",
                "--env",
                "A=1",
                "--no-wait",
                "--yes",
            ])
            .is_err()
        );
        assert!(
            crate::cli::Cli::try_parse_from([
                "hippius",
                "sandbox",
                "exec",
                "sbx_123",
                "--detach",
                "--timeout",
                "10",
                "--",
                "sleep",
                "1",
            ])
            .is_err()
        );
    }
}
