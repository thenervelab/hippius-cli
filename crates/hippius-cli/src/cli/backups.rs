//! The grammar of `hippius compute backups`.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use crate::cli::values::{Charset, Dash, word};
use crate::cli::{VmTarget, examples, new_file};
use crate::units::whole_number;

fn luks_image_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the reconstructed LUKS2 disk image")
}

/// A backup `run_id`. Swagger types it as a string with no pattern. It goes into the
/// request body, not the path, but is held to the same rule as a `vm_id`, wide enough for
/// the UUIDs and slugs seen, so a pasted value with spaces or quotes is refused before the
/// confirmation rather than by the server after it.
fn point_id(value: &str) -> Result<String, String> {
    word(
        value,
        1..=64,
        Charset::Slug,
        Dash::Taken,
        "a backup point is 1 to 64 letters, digits, `-`, and `_`",
    )
}

#[derive(Debug, Subcommand)]
pub(crate) enum Backups {
    /// Whether backups are offered, the intervals, how long old backups are kept, the largest disk
    /// backed up, and the price per GB-month stored
    #[command(after_help = examples(&[
        "hippius compute backups options",
    ]))]
    Options,
    /// Read, set, or turn off a VM's backup policy
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius compute backups policy get vm-1a2b",
        "hippius compute backups policy update vm-1a2b --interval 3600 --yes",
    ]))]
    Policy(BackupPolicy),
    /// Every backup a VM still holds, newest first, with its size, whether a restore can use it
    /// (restorable), and its class
    ///
    /// A reboot makes the earlier backups unrestorable, or class rollback: a restore to a rollback
    /// point needs --accept-rollback.
    #[command(after_help = examples(&[
        "hippius compute backups list vm-1a2b",
    ]))]
    List(VmTarget),
    /// Overwrite a VM's disk with one of its backups; needs --yes
    ///
    /// Everything written after that backup is lost. The backup is downloaded while the VM runs,
    /// then the VM stops for a few minutes while its disk is swapped, and returns to the power
    /// state it had. Before the confirmation, hippius reads the VM's name, which the question
    /// names, and sends it as the server's confirm check, so --yes is the only confirmation to
    /// give;
    /// --dry-run reads nothing, shows a placeholder there, and lists the read in requests. The
    /// command returns once the restore has started; restore-status shows its progress.
    #[command(after_help = examples(&[
        "hippius compute backups restore vm-1a2b --run-id run-20261027 --yes",
    ]))]
    Restore(BackupRestore),
    /// The latest restore of a VM and its progress: pending, staging, stopping, activating,
    /// verifying, or settling, then done, failed, or reverted (the VM is back as it was)
    #[command(after_help = examples(&[
        "hippius compute backups restore-status vm-1a2b",
    ]))]
    RestoreStatus(VmTarget),
    /// Download and SHA-256 verify a VM backup's encrypted artifacts for offline recovery
    ///
    /// Calls POST /api/compute/vms/<vm_id>/backups/<run_id>/export/, creates --out-dir as a
    /// private mode-0700 directory, streams and verifies the exact byte size and SHA-256 of every
    /// artifact into mode-0600 files without exposing presigned URLs on stdout, and with
    /// --reconstruct-luks-image applies incremental qcow2 v3 overlays onto full.raw in safe Rust
    /// so customer-keyed M2 volumes can be opened offline with hippius compute seal derive-luks-key
    /// and cryptsetup open.
    #[command(after_help = examples(&[
        "hippius compute backups export vm-1a2b run-20261214 --out-dir backup-export",
        "hippius compute backups export vm-1a2b run-20261214 --out-dir backup-export --reconstruct-luks-image vm-1a2b.luks.img",
    ]))]
    Export(BackupExport),
}

#[derive(Debug, Subcommand)]
pub(crate) enum BackupPolicy {
    /// A VM's backup policy: enabled, interval_s, state, the latest restore point, the bytes
    /// stored, and the failover mode
    #[command(after_help = examples(&[
        "hippius compute backups policy get vm-1a2b",
    ]))]
    Get(VmTarget),
    /// Turn a VM's backups on, or change their interval; spends money: needs --yes
    ///
    /// Stored bytes are billed per GB-hour from the balance, at the price hippius compute backups
    /// options shows. The first backup is a full copy of the disk; later ones copy what changed. A
    /// reboot makes the earlier backups unrestorable, so a full backup follows each boot. Backups
    /// need a VM launched from a golden image.
    #[command(after_help = examples(&[
        "hippius compute backups policy update vm-1a2b --interval 3600 --yes",
        "hippius compute backups policy update vm-1a2b --interval 900 --failover auto --yes",
    ]))]
    Update(BackupPolicyUpdate),
    /// Turn a VM's backups off; needs --yes
    ///
    /// No new backup is taken. The backups already taken are kept 7 days, billed while kept, then
    /// deleted.
    #[command(after_help = examples(&[
        "hippius compute backups policy delete vm-1a2b --yes",
    ]))]
    Delete(VmTarget),
}

#[derive(Debug, Args)]
pub(crate) struct BackupPolicyUpdate {
    #[command(flatten)]
    pub(crate) vm: VmTarget,
    /// Seconds between backups, the most data a restore could lose: 900, 3600, 21600, or 86400
    ///
    /// The server owns the intervals: these are its own when this hippius was built, and hippius
    /// compute backups options lists them. After the question, the options are read, and an
    /// interval they do not list is refused before anything is sent.
    #[arg(long, value_name = "SECONDS", value_parser = backup_interval)]
    pub(crate) interval: u32,
    /// The failover: auto restarts the VM on another server from its latest backup if its server
    /// dies, losing what was written after that backup; manual leaves that to Hippius support
    ///
    /// Sent only when passed; without it the VM keeps its mode.
    #[arg(long, value_enum)]
    pub(crate) failover: Option<FailoverMode>,
}

/// A backup interval: a whole number of seconds above 0. Which intervals exist is the
/// server's to say (owner decision D5): `hippius compute backups options` lists them.
pub(crate) fn backup_interval(value: &str) -> Result<u32, String> {
    whole_number(value)
        .and_then(|seconds| u32::try_from(seconds).ok())
        .filter(|seconds| *seconds > 0)
        .ok_or_else(|| {
            "a backup interval is a whole number of seconds, such as `900` or `3600`".to_owned()
        })
}

/// The `failover_mode` values `PUT .../backup/` accepts (swagger enum).
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum FailoverMode {
    Auto,
    Manual,
}

impl FailoverMode {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct BackupRestore {
    #[command(flatten)]
    pub(crate) vm: VmTarget,
    /// The backup's run_id from hippius compute backups list, one marked restorable
    #[arg(long, value_name = "RUN_ID", value_parser = point_id)]
    pub(crate) run_id: String,
    /// Allow a point from before the VM's last reboot (class rollback), which the server refuses
    /// without it
    #[arg(long)]
    pub(crate) accept_rollback: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BackupExport {
    #[command(flatten)]
    pub(crate) vm: VmTarget,
    /// The backup's run_id from hippius compute backups list
    #[arg(value_name = "RUN_ID", value_parser = point_id)]
    pub(crate) run_id: String,
    /// Private local directory (created with mode 0700 if absent) to save verified artifacts in
    #[arg(long, value_name = "DIR")]
    pub(crate) out_dir: PathBuf,
    /// Reconstruct a standalone raw LUKS2 disk image by applying incremental qcow2 v3 overlays onto full.raw
    #[arg(long, value_name = "PATH", value_parser = luks_image_file)]
    pub(crate) reconstruct_luks_image: Option<PathBuf>,
}
