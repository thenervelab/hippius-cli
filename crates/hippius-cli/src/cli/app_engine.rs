//! The grammar of `hippius compute app-engine`: App Engine, which runs one docker compose file
//! on a VM booted from Hippius's sealed app image. The reads, the compose check and fix, the
//! launch, the compose and secrets update, and the guest components upgrade.
//!
//! The group is `app-engine`, not `apps`: `hippius compute apps` reads the one-click app catalog.
//! An app is a VM, so its id is the `vm_id` the VM, backup, and firewall commands take.

mod verify;

use std::path::PathBuf;

use clap::{Args, Subcommand};

pub(crate) use self::verify::{
    AppLiveVerify, AppLogs, AppPushSecrets, AppVerify, AppVerifyQuote, TrustFlags,
};
use crate::cli::{AppTarget, LaunchFlags, examples, flavor, new_file, region};

#[derive(Debug, Subcommand)]
pub(crate) enum AppEngine {
    /// Whether the account may use App Engine, and its limits: the largest compose, the
    /// published ports, the services, and the smallest flavor
    ///
    /// GET /api/compute/app-engine/info/ answers every member. enabled false, with reason,
    /// means the account may not use App Engine, and every other app-engine command answers
    /// permission; it still exits 0.
    #[command(after_help = examples(&["hippius compute app-engine get"]))]
    Get,
    /// Check a compose file against the App Engine grammar, launching nothing
    ///
    /// The file is sent byte for byte, and the answer holds what the server read from it: its
    /// compose_sha256, the services, the published ports, and the secret names it declares.
    /// hippius checks that compose_sha256 is the SHA-256 of the file it read, and an answer without
    /// it is internal. A refused compose exits 1 validation, with every issue in
    /// error.details.issues; text mode prints each one on an error line with its line and
    /// column. No secret value is sent.
    #[command(after_help = examples(&[
        "hippius compute app-engine validate --compose-file compose.yaml",
        "hippius compute app-engine validate --compose-file -",
    ]))]
    Validate {
        #[command(flatten)]
        compose: ComposeFile,
    },
    /// Rewrite a compose file into the App Engine grammar; saves nothing on the server
    ///
    /// stdout is the server's answer: fixed_compose, every change it made, what it could not
    /// fix (unresolved), and the image digests it looked up. valid false still exits 0. A change
    /// with semantic true alters what runs, and text mode warns about each one. hippius checks that
    /// compose_sha256 is the SHA-256 of fixed_compose; an answer that fails it is internal, and
    /// nothing is written. With --output-file, fixed_compose is also written byte for byte to a
    /// new file of mode 0600; hippius never overwrites a file, the compose file included.
    #[command(after_help = examples(&[
        "hippius compute app-engine fix --compose-file compose.yaml",
        "hippius compute app-engine fix --compose-file compose.yaml --output-file fixed.yaml",
    ]))]
    Fix {
        #[command(flatten)]
        compose: ComposeFile,
        /// The file to create for fixed_compose; it must not exist yet
        #[arg(long, value_name = "PATH", value_parser = new_compose_file)]
        output_file: Option<PathBuf>,
    },
    /// Verify an app VM's SEV-SNP attestation live or from recorded evidence without an API token
    ///
    /// Prints a hippius.app-verdict.v1 document in JSON mode (or a summary in text mode), exits 0
    /// when level is running, exits 1 validation when attestation fails or stops at launched, and
    /// exits 2 usage when flags or trust sources are missing or invalid. Pass --url to challenge a
    /// live VM with a fresh 32-byte nonce, or --evidence-file with --nonce to verify recorded
    /// evidence offline. Trust comes from pinned manifests (--manifest-file or --pin-file) or a
    /// signed release index (--trust-index with --release-key). With --trust-index it keeps
    /// local state: the highest index head seen per release key, in --cache-dir (default
    /// ~/.hippius/app-engine, beside the config file), rewritten only when a higher head
    /// arrives; a lower head is refused, recorded evidence included, so check evidence of an
    /// older index with its own --cache-dir. A cache or floor file it cannot use exits 2 usage.
    #[command(after_help = examples(&[
        "hippius compute app-engine verify --url tls://127.0.0.1:9443 \
         --compose-file owner-compose.yaml --manifest-file manifest.json --ovmf-file ovmf.fd",
        "hippius compute app-engine verify --evidence-file evidence.json \
         --nonce 0101010101010101010101010101010101010101010101010101010101010101 \
         --compose-file owner-compose.yaml --pin-file pins.txt --manifest-file manifest.json \
         --ovmf-file ovmf.fd",
    ]))]
    Verify(Box<AppVerify>),
    /// Verify a hippius.app-workload-quote.v1 document from /run/hippius/guest.sock offline
    ///
    /// Prints a hippius.app-verdict.v1 document in JSON mode (or a summary in text mode), exits 0
    /// when level is running, exits 1 validation when attestation or quote binding fails, and
    /// exits 2 usage when flags or trust sources are missing or invalid. Does not use an API token.
    #[command(after_help = examples(&[
        "hippius compute app-engine verify-quote --quote-file quote.json \
         --compose-file owner-compose.yaml --service web --user-data deadbeef \
         --manifest-file manifest.json --ovmf-file ovmf.fd",
        "hippius compute app-engine verify-quote --quote-file quote.json \
         --compose-file owner-compose.yaml --any-service --any-user-data \
         --manifest-file manifest.json --ovmf-file ovmf.fd",
    ]))]
    VerifyQuote(Box<AppVerifyQuote>),
    /// The account's apps: each is a VM, so delete, power, resize, and backups go through hippius
    /// compute vms and hippius compute backups with its vm_id
    ///
    /// App Engine proves which compose a VM runs; with x-hippius.secrets_source set to owner,
    /// secrets are provisioned directly over verified RA-TLS via hippius compute app-engine apps
    /// push-secrets rather than stored in the control-plane bundle.
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius compute app-engine apps list",
        "hippius compute app-engine apps get vm-1a2b",
        "hippius compute app-engine apps update vm-1a2b --compose-file compose.yaml --yes",
    ]))]
    Apps(AppEngineApps),
    /// The guest components release an app's VM runs, the newest one offered, and the latest
    /// upgrade onto one
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius compute app-engine guest-components get vm-1a2b",
        "hippius compute app-engine guest-components update vm-1a2b",
        "hippius compute app-engine guest-components update-status vm-1a2b",
    ]))]
    GuestComponents(GuestComponents),
}

#[derive(Debug, Subcommand)]
pub(crate) enum AppEngineApps {
    /// Every app in the account
    #[command(after_help = examples(&["hippius compute app-engine apps list"]))]
    List,
    /// One app, with its exact compose and its last 20 revisions, newest first
    ///
    /// evidence.verify_command is a command to check the VM's attestation yourself; hippius prints
    /// it and never runs it. It comes from the API: read it before running it, and never pipe
    /// it to a shell. The answer lists secret_names only: no secret value is ever shown.
    /// The compose is printed whole, inside the JSON document.
    #[command(after_help = examples(&["hippius compute app-engine apps get vm-1a2b"]))]
    Get(AppTarget),
    /// Launch an app: a VM of the flavor with a public IPv4, running the compose file; spends
    /// money: needs --yes
    ///
    /// It is billed per hour from the balance as a VM of its flavor, at its OS disk tier's
    /// price, plus its public IPv4 and any backups; the app is a VM, deleted with hippius compute
    /// vms delete. hippius first checks the compose with POST /api/compute/app-engine/validate/,
    /// which sends no secret, then asks. When x-hippius.secrets_source is bundle (the default),
    /// each secret the compose declares must have a value in --secrets-file, and the file may
    /// give no other; secret values are sent once in the launch body and never shown again.
    /// When x-hippius.secrets_source is owner, --secrets-file is refused as usage, secrets is
    /// sent as {}, and post-launch polling stops cleanly at awaiting-secrets (setting next_step
    /// to hippius compute app-engine apps push-secrets) or running. A dry run shows a placeholder
    /// for each value, --debug prints no body, and every value is redacted from what the server
    /// answers. No public_ip is sent: every app gets one.
    #[command(after_help = examples(&[
        "hippius compute app-engine apps create --flavor small --compose-file compose.yaml --yes",
        "hippius compute app-engine apps create --flavor small --compose-file compose.yaml \
         --secrets-file secrets.json --region FR --yes",
    ]))]
    Create(AppCreate),
    /// Replace an app's compose, its secrets, or both; the VM stops and starts again; needs
    /// --yes
    ///
    /// Sends PUT /api/compute/app-engine/apps/<vm_id>/compose/. Pass --compose-file,
    /// --secrets-file, or both; neither is a usage error, and an empty secrets file sends
    /// no secrets. hippius always reads GET /api/compute/app-engine/apps/<vm_id>/ for the
    /// secret names the app stores. With --compose-file it also sends POST
    /// /api/compute/app-engine/validate/ with the compose alone, and checks that
    /// compose_sha256 is the file's SHA-256. A name the new compose does not declare, or,
    /// with no new compose, a name the app does not declare, is a usage error. So is a
    /// declared name that is neither stored nor in the file. The values given replace the
    /// stored ones; the rest are kept. Then it asks. The VM stops and starts again and its
    /// volumes are kept. When a compose is sent, the launch measurement then holds that
    /// file's SHA-256, so attestation proves this file. With only --secrets-file, the
    /// launch measurement changes, but the compose hash in it stays the one the app runs
    /// now. The new compose must list the current compose's SHA-256 in
    /// x-hippius.upgrade_from, or the server answers 409 app-lineage-missing, and hippius does
    /// not insert that line. When x-hippius.secrets_source is owner, --secrets-file is refused
    /// as usage and secrets is sent as {}: provision secrets after reboot with hippius compute
    /// app-engine apps push-secrets. For bundle secrets, values are write-only and a dry run
    /// shows a placeholder for each value.
    #[command(after_help = examples(&[
        "hippius compute app-engine apps update vm-1a2b --compose-file compose.yaml --yes",
        "hippius compute app-engine apps update vm-1a2b --secrets-file secrets.json --yes",
        "hippius compute app-engine apps update vm-1a2b --compose-file compose.yaml \
         --secrets-file secrets.json --yes",
    ]))]
    Update(AppUpdate),
    /// What the app's runner reports about itself, relayed from its VM and cached for 15
    /// seconds; not verified
    ///
    /// The VM wrote every value, so verified is always false: the answer is never proof of what
    /// runs. compose_sha256_reported is the hash the runner says it runs. The answer is printed
    /// whole, raw_evidence included; an answer larger than 32 MiB is refused as internal. To
    /// verify the VM cryptographically, run hippius compute app-engine apps verify <vm_id>.
    #[command(after_help = examples(&["hippius compute app-engine apps runtime vm-1a2b"]))]
    Runtime(AppTarget),
    /// Verify a running app VM live using the API's manifest, OVMF, and KDS relays under the
    /// pinned Hippius release key
    ///
    /// Reads GET /api/compute/app-engine/apps/<vm_id>/ and the signed release index, manifest,
    /// OVMF, and AMD VCEK certificates from the API relays (verified under the pinned release key
    /// v1 and embedded AMD roots), then challenges tls://<public_ip>:<tls.port> (or :9443 when
    /// secrets_source is owner, else http://<public_ip>:9080) with a fresh 32-byte nonce. Exits 0
    /// when level is running and 1 validation otherwise. Keeps local state: the highest index
    /// head seen, in the app-engine directory beside the config file, rewritten only when a
    /// higher head arrives, and the manifests read, by SHA-256; a lower head is refused, and a
    /// floor file it cannot use exits 2 usage. --dry-run lists each request the first time a
    /// real run sends it, the requests to the VM included: a poll repeats one, and a cached
    /// manifest or a VCEK in the evidence skips one.
    #[command(after_help = examples(&[
        "hippius compute app-engine apps verify vm-1a2b --compose-file owner-compose.yaml",
        "hippius compute app-engine apps verify vm-1a2b --trust-api-compose",
    ]))]
    Verify(AppLiveVerify),
    /// Fetch terminal-sanitized container logs from an app over verified RA-TLS (:9443)
    ///
    /// Verifies SEV-SNP RA-TLS attestation on tls://<public_ip>:9443 (requiring channel_bound
    /// true, exact vm_id, and the local compose SHA-256) before signing HIPPIUS_APP_OWNER_REQ_V1
    /// with --owner-key-file on the same TLS 1.3 session and requesting GET /logs. Control and
    /// invisible characters in container output are escaped. Keeps the highest index head
    /// seen, as apps verify does.
    #[command(after_help = examples(&[
        "hippius compute app-engine apps logs vm-1a2b --compose-file owner-compose.yaml \
         --owner-key-file owner.key --service web",
        "hippius compute app-engine apps logs vm-1a2b --compose-file owner-compose.yaml \
         --owner-key-file owner.key --service web --tail 200",
    ]))]
    Logs(AppLogs),
    /// Provision owner-held secrets directly to an awaiting app VM over verified RA-TLS (:9443);
    /// needs --yes
    ///
    /// Validates the local compose (requiring x-hippius.secrets_source set to owner and the
    /// owner public key in x-hippius.owner_keys) and --secrets-file locally, asks for
    /// confirmation, warms the signed release index, manifest, OVMF, and VCEK, waits for the VM
    /// to reach awaiting-secrets with rate-limit pacing, and verifies a fresh TLS 1.3 session on
    /// tls://<public_ip>:9443 (requiring channel_bound true, exact vm_id, and exact
    /// compose_sha256) before signing HIPPIUS_APP_OWNER_BODY_REQ_V1 and sending POST /secrets on
    /// that bound session. Waits for the compose to reach running unless --no-wait is passed.
    /// The secrets body may be up to 384 KiB. Keeps the highest index head seen, as apps
    /// verify does.
    #[command(after_help = examples(&[
        "hippius compute app-engine apps push-secrets vm-1a2b --compose-file owner-compose.yaml \
         --owner-key-file owner.key --secrets-file secrets.json --yes",
        "hippius compute app-engine apps push-secrets vm-1a2b --compose-file owner-compose.yaml \
         --owner-key-file owner.key --secrets-file secrets.json --no-wait --yes",
    ]))]
    PushSecrets(AppPushSecrets),
}

/// The flags of `apps create`. Those it shares with `hippius compute vms create` take the same
/// values; an app takes no image, SSH key, or dedicated disk (the server refuses them with
/// `app-field-not-allowed`: the sealed image has no SSH), and no `--public-ip`, since every
/// app gets one and the server refuses a launch without (`app-public-ip-required`).
/// The largest compose file `hippius` reads, in bytes. The server's limit is lower
/// (`max_compose_bytes` in `hippius compute app-engine get`) and it refuses a larger one itself;
/// this cap, the config file's, only stops a wrong path (a log, an image) from being read whole.
pub(crate) const MAX_COMPOSE_BYTES: u64 = 1024 * 1024;

/// `--compose-file`, which `validate`, `fix`, `apps create`, and `apps update` read the same
/// way, so its help is written once, with the limit [`MAX_COMPOSE_BYTES`] says.
#[derive(Debug, Args)]
pub(crate) struct ComposeFile {
    #[arg(
        id = "compose_file",
        long = "compose-file",
        value_name = "PATH",
        help = compose_help(),
        long_help = compose_long_help()
    )]
    pub(crate) path: PathBuf,
}

/// The short help of `--compose-file`.
fn compose_help() -> String {
    format!(
        "The compose file, a regular file (not a symlink) of UTF-8 text of at most {} MiB, sent \
         byte for byte; - reads stdin",
        MAX_COMPOSE_BYTES / (1024 * 1024)
    )
}

/// The long help of `--compose-file`.
fn compose_long_help() -> String {
    format!(
        "{}\n\nThe server takes a smaller file: at most max_compose_bytes from hippius compute \
         app-engine get. /dev/stdin and <(...) are refused, as they are not regular files, \
         so pass - for stdin.",
        compose_help()
    )
}

/// The flags of `apps update`. At least one of the files is required; hippius says so, rather
/// than clap, so the message can name both.
#[derive(Debug, Args)]
pub(crate) struct AppUpdate {
    #[command(flatten)]
    pub(crate) target: AppTarget,
    #[arg(
        long = "compose-file",
        value_name = "PATH",
        help = compose_help(),
        long_help = compose_long_help()
    )]
    pub(crate) compose_file: Option<PathBuf>,
    /// A JSON object of each secret's name to its value; the values given
    /// replace the stored ones; the rest are kept
    ///
    /// A name left out keeps the value the app stores. The file must be the current user's,
    /// of mode 0600, not a symlink, at most 1 MiB, in a directory no one else can write;
    /// there is no stdin form. Each value is sent exactly as the file holds it: nothing is
    /// trimmed. Values are write-only, and in this beta Hippius operators can read them. An
    /// empty object sends no secrets.
    #[arg(long, value_name = "PATH", value_parser = secrets_file)]
    pub(crate) secrets_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct AppCreate {
    /// The flavor code from hippius compute flavors; hippius compute app-engine get names the
    /// smallest an app takes (min_flavor)
    #[arg(long, value_parser = flavor)]
    pub(crate) flavor: String,
    #[command(flatten)]
    pub(crate) compose: ComposeFile,
    /// A JSON object of each secret's name to its value, which the compose declares in
    /// x-hippius.secrets
    ///
    /// The file must be the current user's, of mode 0600, not a symlink, at most 1 MiB, in a
    /// directory no one else can write; there is no stdin form. Each value is sent exactly as
    /// the file holds it: nothing is trimmed. Values are write-only, and in this beta Hippius
    /// operators can read them.
    #[arg(long, value_name = "PATH", value_parser = secrets_file)]
    pub(crate) secrets_file: Option<PathBuf>,
    /// A label
    ///
    /// The server defaults it to the VM id.
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// The region: a two-letter country code from hippius compute regions, such as FR
    ///
    /// Without it the scheduler chooses.
    #[arg(long, value_name = "CC", value_parser = region)]
    pub(crate) region: Option<String>,
    #[command(flatten)]
    pub(crate) launch: LaunchFlags,
}

/// The file `--secrets-file` names. `-` is refused with its own reason: stdin cannot be held
/// to the checks of a private file.
fn secrets_file(text: &str) -> Result<PathBuf, String> {
    if text == "-" {
        return Err(
            "the secrets are read only from a private file, never from stdin: name a file of \
             mode 0600"
                .to_owned(),
        );
    }
    Ok(PathBuf::from(text))
}

#[derive(Debug, Subcommand)]
pub(crate) enum GuestComponents {
    /// The guest components release the app's VM runs, the newest one, and whether an upgrade
    /// is available
    ///
    /// release is null on the bare base. needs_operator true means an earlier upgrade failed
    /// and Hippius must recover the VM.
    #[command(after_help = examples(&["hippius compute app-engine guest-components get vm-1a2b"]))]
    Get(AppTarget),
    /// Upgrade an app's guest components to the newest release; needs --yes when one is
    /// offered
    ///
    /// hippius first reads GET /api/compute/app-engine/apps/<vm_id>/guest-components/. When
    /// release equals newest_release, it exits 0, notes that the app is already on the
    /// newest release, and posts nothing. When no newer release is offered, it exits 0,
    /// notes that, and posts nothing. --yes is not required for either. Otherwise it asks,
    /// then sends POST /api/compute/app-engine/apps/<vm_id>/guest-upgrade/ with confirm
    /// true, release set to newest_release, and expected_current_release set to the release
    /// the read showed, or null for the bare base. The VM restarts and its attestation
    /// measurement changes. Volumes and its network identity are kept. A 409
    /// guest-already-current reads the guest components again. When that read still offers
    /// an update, hippius exits 1 conflict with the read in error.details.guest_components,
    /// and prints nothing on stdout. Otherwise it exits 0 with the
    /// note that read supports. An upgrade already in flight, upgrade.in_flight true, is
    /// refused before the question as conflict, and the hint names hippius compute app-engine
    /// guest-components update-status. Poll a scheduled upgrade with that command.
    ///
    /// With --not-before YYYY-MM-DDTHH:MM:SSZ (or an offset such as +02:00 in place of Z),
    /// the post also sends not_before, and the upgrade waits until that time. A time in the
    /// past, or more than 30 days ahead by the local clock, is refused as usage before
    /// anything is sent. The question names the time, and the dry run shows not_before.
    #[command(after_help = examples(&[
        "hippius compute app-engine guest-components update vm-1a2b",
        "hippius compute app-engine guest-components update vm-1a2b --yes",
    ]))]
    Update(GuestUpdate),
    /// The app's latest guest components upgrade: its release, state, and outcome
    ///
    /// job is null when the app was never upgraded.
    #[command(after_help = examples(&[
        "hippius compute app-engine guest-components update-status vm-1a2b",
    ]))]
    UpdateStatus(AppTarget),
}

#[derive(Debug, Args)]
pub(crate) struct GuestUpdate {
    #[command(flatten)]
    pub(crate) app: AppTarget,
    /// The earliest time the upgrade may start, in RFC 3339: YYYY-MM-DDTHH:MM:SSZ
    ///
    /// Z or an offset such as +02:00, from now to at most 30 days ahead. Without it the
    /// upgrade starts now.
    #[arg(long, value_name = "TIME", value_parser = not_before)]
    pub(crate) not_before: Option<NotBefore>,
}

/// A `--not-before` time: the text sent as `not_before`, and the same instant in seconds
/// since 1970, which the command checks against the clock before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotBefore {
    pub(crate) text: String,
    pub(crate) seconds: u64,
}

/// A `--not-before`, read here so that a typo is refused before anything is sent: an RFC 3339
/// time with `Z` or an offset, and a date that exists. A leap second (`:60`) is refused too:
/// the reader in `hippius` takes one, as the API may write one, but the API's parser refuses
/// it in a request, and only after the question was answered. A lowercase `t` or `z` is sent
/// uppercase, as the API writes them. Whether the time is in the window the API takes is a
/// matter of the clock, so the command checks that when it runs.
fn not_before(value: &str) -> Result<NotBefore, String> {
    let text = value.replace('t', "T").replace('z', "Z");
    // A time that parsed is `YYYY-MM-DDTHH:MM:SS...`, so the seconds are 6..8 after the `T`.
    let leap = text
        .split_once('T')
        .is_some_and(|(_, clock)| clock.get(6..8) == Some("60"));
    hippius::rfc3339_seconds(&text)
        .filter(|_| !leap)
        .map(|seconds| NotBefore { text, seconds })
        .ok_or_else(|| "a time is RFC 3339, such as `YYYY-MM-DDTHH:MM:SSZ`".to_owned())
}

/// The file `fix --output-file` writes `fixed_compose` to ([`new_file`]). `-` is refused
/// with its own reason: stdout already holds the whole answer, `fixed_compose` included.
fn new_compose_file(text: &str) -> Result<PathBuf, String> {
    if text == "-" {
        return Err(
            "stdout already holds the answer, `fixed_compose` included: leave the flag out, or \
             name a file"
                .to_owned(),
        );
    }
    new_file(text, "the fixed compose")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `--not-before` is an RFC 3339 time with a zone, read as the instant it names, and
    /// sent as given but for a lowercase `t` or `z`.
    #[test]
    fn not_before_reads_an_rfc_3339_time() {
        for (given, sent, seconds) in [
            (
                "2026-12-01T02:00:00Z",
                "2026-12-01T02:00:00Z",
                1_796_090_400,
            ),
            (
                "2026-12-01t02:00:00z",
                "2026-12-01T02:00:00Z",
                1_796_090_400,
            ),
            (
                "2026-12-01T04:00:00+02:00",
                "2026-12-01T04:00:00+02:00",
                1_796_090_400,
            ),
            (
                "2026-11-30T21:00:00.5-05:00",
                "2026-11-30T21:00:00.5-05:00",
                1_796_090_400,
            ),
        ] {
            assert_eq!(
                not_before(given),
                Ok(NotBefore {
                    text: sent.to_owned(),
                    seconds,
                }),
                "{given}"
            );
        }
        for bad in [
            "tomorrow",
            "2026-12-01",
            "2026-12-01 02:00:00Z",
            "2026-12-01T02:00:00",
            "2026-02-30T02:00:00Z",
            "2026-12-01T02:00:00+24:00",
            "2026-12-31T23:59:60Z",
        ] {
            assert_eq!(
                not_before(bad),
                Err("a time is RFC 3339, such as `YYYY-MM-DDTHH:MM:SSZ`".to_owned()),
                "{bad}"
            );
        }
    }

    /// The long help of `--compose-file` is the short help, then where the server's smaller
    /// limit is read and why `/dev/stdin` is refused.
    #[test]
    fn the_compose_long_help_adds_the_server_limit_and_the_stdin_rule() {
        let long = compose_long_help();
        assert!(
            long.starts_with(&format!("{}\n\n", compose_help())),
            "{long}"
        );
        assert!(
            long.contains("at most max_compose_bytes from hippius compute app-engine get"),
            "{long}"
        );
        assert!(long.contains("so pass - for stdin"), "{long}");
    }
}
