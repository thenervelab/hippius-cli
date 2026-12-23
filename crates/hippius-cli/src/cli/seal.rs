//! The grammar of `hippius compute seal`: customer-held disk-key custody ("You Hold the Key"),
//! local AMD SEV-SNP guardian state, offline LUKS2 key derivation, and the 24/7 auto-unlock agent.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use hippius::seal::GuardianEndpoint;

use crate::cli::{VmTarget, examples, new_file};

fn luks_key_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the derived LUKS2 key")
}

fn mnemonic_out_file(text: &str) -> Result<PathBuf, String> {
    new_file(text, "the 24-word recovery phrase")
}

pub(crate) fn guardian_endpoint_arg(value: &str) -> Result<String, String> {
    GuardianEndpoint::parse(value)
        .map(|ep| ep.to_wire())
        .map_err(|e| format!("invalid guardian endpoint: {e}"))
}

#[derive(Debug, Subcommand)]
pub(crate) enum Seal {
    /// Initialize a local encrypted customer-key seal vault from a fresh 24-word BIP-39 phrase
    ///
    /// Generates 256 bits of OS CSPRNG entropy, encodes the 24-word English BIP-39 recovery
    /// phrase, derives the deterministic Ed25519 guardian keypair, and seals the master seed at
    /// ~/.config/hippius/seal_vault.json (mode 0600) under PBKDF2-HMAC-SHA256 (600000 iterations)
    /// and ChaCha20-Poly1305. Refuses to overwrite an existing seal vault.
    ///
    /// At a terminal without --mnemonic-out, the 24-word recovery phrase is shown once on stderr
    /// and never written to stdout. In automation or when stderr is not a terminal, pass
    /// --mnemonic-out to write the phrase exclusively to a new mode-0600 file.
    #[command(after_help = examples(&[
        "hippius compute seal init --passphrase-stdin --mnemonic-out new-recovery-phrase.txt",
    ]))]
    Init(SealInit),
    /// Restore a local encrypted customer-key seal vault from an existing 24-word BIP-39 phrase
    ///
    /// Validates the 24-word BIP-39 English checksum, re-derives the deterministic Ed25519
    /// guardian public key, and seals the master seed at ~/.config/hippius/seal_vault.json (mode
    /// 0600). Refuses to overwrite an existing seal vault.
    #[command(after_help = examples(&[
        "hippius compute seal restore --phrase-file recovery-phrase.txt --passphrase-stdin",
    ]))]
    Restore(SealRestore),
    /// Verify that a 24-word BIP-39 recovery phrase matches the local seal vault public key
    ///
    /// Reads the unencrypted header of ~/.config/hippius/seal_vault.json, derives the Ed25519
    /// guardian public key from the supplied 24-word phrase, and exits 0 when they match or 1
    /// validation on any mismatch. Changes nothing on disk and touches no network.
    #[command(after_help = examples(&[
        "hippius compute seal backup-check --phrase-file recovery-phrase.txt",
    ]))]
    BackupCheck(SealBackupCheck),
    /// Show the local seal vault public key and per-VM anti-rollback volume stamp state
    ///
    /// Reads the unencrypted header of ~/.config/hippius/seal_vault.json and the local
    /// anti-rollback state at ~/.config/hippius/seal_state.json without unlocking the master seed
    /// or touching the network.
    #[command(after_help = examples(&[
        "hippius compute seal status",
    ]))]
    Status,
    /// Derive a sealed VM's 32-byte LUKS2 keyslot KEK into a new mode-0600 file for offline recovery
    ///
    /// Unlocks the local seal vault, derives share_C(vm_id, share_version) and the M2 customer
    /// LUKS2 keyslot KEK for offline cryptsetup open (32-byte raw keyfile), and writes the
    /// raw 32 bytes exclusively to --out (mode 0600), never to stdout.
    #[command(after_help = examples(&[
        "hippius compute seal derive-luks-key vm-1a2b --out vm-1a2b.luks.key --passphrase-stdin",
        "hippius compute seal derive-luks-key vm-1a2b --out vm-1a2b.luks.key --share-version 1 --passphrase-stdin",
    ]))]
    DeriveLuksKey(SealDeriveLuksKey),
    /// Approve a one-time blank-disk LUKS2 format on a sealed VM and reset its anti-rollback stamp; needs --yes
    ///
    /// Resets the local confirmed volume stamp for VM_ID in ~/.config/hippius/seal_state.json to 0,
    /// increments stamp_epoch, and authorizes at most one subsequent first-boot LUKS2 format
    /// (share_c_version absent). If the VM instead boots an existing stamped volume next, the
    /// one-time format authorization is automatically withdrawn.
    #[command(after_help = examples(&[
        "hippius compute seal approve-reinit vm-1a2b --yes",
    ]))]
    ApproveReinit(VmTarget),
    /// Approve a sealed VM's changed kernel and initrd digests and pin them; needs --yes
    ///
    /// --dry-run shows the kernel and initrd SHA-256 pinned for VM_ID in
    /// ~/.config/hippius/seal_state.json and those of the last attested boot that was refused
    /// because they differ. Check the new digests against your provider's announcement, then pass
    /// them as --kernel-sha256 and --initrd-sha256: they are pinned only if they are the ones
    /// waiting, so a boot the host swaps in after you looked is not approved in their place. The
    /// control plane cannot move the pin itself, even when its unlock ticket names the new
    /// digests. Sends nothing.
    #[command(after_help = examples(&[
        "hippius compute seal approve-upgrade vm-1a2b --dry-run",
        "hippius compute seal approve-upgrade vm-1a2b --kernel-sha256 3333333333333333333333333333333333333333333333333333333333333333 --initrd-sha256 4444444444444444444444444444444444444444444444444444444444444444 --yes",
    ]))]
    ApproveUpgrade(SealApproveUpgrade),
    /// Watch the account's sealed VMs and automatically unlock verified boots awaiting key release
    ///
    /// Unlocks the local seal vault once in memory, polls GET /api/compute/vms/ every --interval
    /// seconds (or once with --once), and for each sealed VM bound to this vault's guardian_pubkey
    /// that is waiting in awaiting_guardian, opens an unlock-ticket WebSocket session and releases
    /// share_C only after all 6 local AMD SEV-SNP and anti-rollback gates pass.
    #[command(after_help = examples(&[
        "hippius compute seal agent --once --passphrase-stdin",
        "hippius compute seal agent --interval 10 --passphrase-stdin --ovmf-file ovmf.fd",
    ]))]
    Agent(SealAgent),
}

#[derive(Debug, Args)]
pub(crate) struct SealInit {
    /// Read the vault passphrase as a single line from stdin instead of prompting at the terminal
    #[arg(long)]
    pub(crate) passphrase_stdin: bool,
    /// Write the 24-word BIP-39 recovery phrase to a new mode-0600 file at this path
    #[arg(long, value_name = "PATH", value_parser = mnemonic_out_file)]
    pub(crate) mnemonic_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SealRestore {
    /// Read the new vault passphrase as a single line from stdin instead of prompting at the terminal
    #[arg(long)]
    pub(crate) passphrase_stdin: bool,
    /// Read the 24-word BIP-39 recovery phrase from a private regular file instead of prompting
    #[arg(long, value_name = "PATH")]
    pub(crate) phrase_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SealBackupCheck {
    /// Read the 24-word BIP-39 recovery phrase from a private regular file instead of prompting
    #[arg(long, value_name = "PATH")]
    pub(crate) phrase_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SealApproveUpgrade {
    #[command(flatten)]
    pub(crate) vm: VmTarget,
    /// The new kernel SHA-256 you checked, as --dry-run shows it; needed to approve
    #[arg(long, value_name = "HEX64", value_parser = sha256_hex_arg)]
    pub(crate) kernel_sha256: Option<String>,
    /// The new initrd SHA-256 you checked, as --dry-run shows it; needed to approve
    #[arg(long, value_name = "HEX64", value_parser = sha256_hex_arg)]
    pub(crate) initrd_sha256: Option<String>,
}

/// A SHA-256 digest as 64 hex digits, lowercased as `seal_state.json` stores it.
fn sha256_hex_arg(value: &str) -> Result<String, String> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err("a SHA-256 digest is 64 hex digits".to_owned())
    }
}

#[derive(Debug, Args)]
pub(crate) struct SealDeriveLuksKey {
    #[command(flatten)]
    pub(crate) vm: VmTarget,
    /// New mode-0600 file path to write the 32-byte raw LUKS2 keyslot key to
    #[arg(long, value_name = "PATH", value_parser = luks_key_file)]
    pub(crate) out: PathBuf,
    /// Customer share_C version to derive, 1 or higher
    #[arg(
        long,
        value_name = "VERSION",
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub(crate) share_version: u32,
    /// Read the vault passphrase as a single line from stdin instead of prompting at the terminal
    #[arg(long)]
    pub(crate) passphrase_stdin: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SealAgent {
    /// Poll interval in seconds between VM checks, 2 to 3600
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 15,
        value_parser = clap::value_parser!(u64).range(2..=3600)
    )]
    pub(crate) interval: u64,
    /// Run a single poll-and-unlock sweep and exit instead of looping
    #[arg(long)]
    pub(crate) once: bool,
    /// Read the vault passphrase as a single line from stdin instead of prompting at the terminal
    #[arg(long)]
    pub(crate) passphrase_stdin: bool,
    /// Local OVMF firmware image file used when recomputing the SEV-SNP launch digest
    #[arg(long, value_name = "PATH")]
    pub(crate) ovmf_file: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::Cli;

    #[test]
    fn seal_and_backup_export_arg_validators_reject_invalid_values() {
        assert_eq!(
            guardian_endpoint_arg("100.64.0.10:7443").unwrap(),
            "100.64.0.10:7443"
        );
        assert!(guardian_endpoint_arg("http://bad").is_err());
        assert!(
            Cli::try_parse_from([
                "hippius",
                "compute",
                "backups",
                "export",
                "vm-1",
                "run-1",
                "--out-dir",
                "exp",
                "--reconstruct-luks-image",
                "-",
            ])
            .is_err()
        );
    }
}
