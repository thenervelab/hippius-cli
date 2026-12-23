//! Local anti-rollback volume-stamp and forced-reinit protection state
//! (`~/.config/hippius/seal_state.json`, mode `0600` via `PrivateFile`).
//!
//! Enforces:
//! - Blank-disk re-initialization (`share_c_version == None`) is permitted only on a VM's very
//!   first grant (`!initialized && confirmed_stamp == 0`) or after an explicit one-shot
//!   `hippius compute seal approve-reinit <vm_id> --yes`.
//! - The kernel and initrd digests of a VM's first granted boot are pinned (trust on first use).
//!   A later boot with other digests is refused (`release-not-pinned`) even when the control
//!   plane's unlock ticket names the new digests: the control plane is the party this protects
//!   against. If that boot passed every other gate, its attested digests are kept as
//!   [`VmSealState::proposed_upgrade`] until the customer moves the pin with
//!   `hippius compute seal approve-upgrade <vm_id>`, which shows the old and new digests first.
//! - At most [`MAX_UNCONFIRMED_RELEASES`] (`8`) releases without a confirmed M2 volume stamp, so a
//!   hostile relay dropping `/v1/guardian/stamp/confirm` cannot freeze `confirmed_stamp` forever.
//! - Fresh random 32-byte single-use `stamp_token` per M2 release (storing only its SHA-256 hash),
//!   with constant-time compare-and-swap on `target == confirmed_stamp + 1` and idempotent
//!   re-acknowledgement if a committed ack was lost in transit.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::app_verify::amd::ct_eq;
use crate::app_verify::fetch::draw_nonce;
use crate::app_verify::owner::decode_hex32_lower;
use crate::encode::hex;
use crate::error::{Error, Failure, Result};
use crate::private_file::{Guarded, NamedBy, PrivateFile};

use super::grammar::KeyMode;

/// Current schema version of `seal_state.json`.
pub const SEAL_STATE_VERSION: u32 = 1;

/// Maximum unconfirmed M2 key releases permitted before requiring customer intervention (`8`).
pub const MAX_UNCONFIRMED_RELEASES: u64 = 8;

/// Closed denial reasons matching `hippius_types::guardian::GuardianDenyReason` wire strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardianDenyReason {
    /// Unknown/uninitialized re-init or unconfirmed-stamp limit reached; awaits customer action.
    AwaitingApproval,
    /// An OVMF, kernel, or initrd digest is not in the trusted/pinned set.
    ReleaseNotPinned,
    /// Recomputed launch digest or measured cmdline binding does not match.
    MeasurementMismatch,
    /// SNP guest policy (`DEBUG`, `MIGRATE_MA`, `VMPL != 0`, or cmdline policy) rejected.
    Policy,
    /// Chip or report TCB is below the required floor or rolled back below launch TCB.
    Tcb,
    /// Chip is not approved by chip policy.
    ChipNotApproved,
    /// Request or cmdline `key_mode` differs from the enrolled mode.
    ModeMismatch,
    /// Guardian does not recognize this VM.
    UnknownVm,
    /// VM shares were permanently erased (terminal).
    Erased,
    /// Nonce is unknown, expired, or already spent.
    BadNonce,
    /// Report is malformed, signature invalid, or `REPORT_DATA` mismatched.
    BadReport,
    /// Certificate chain does not verify up to a pinned AMD ARK.
    BadChain,
    /// Rate limited.
    Rate,
    /// Requested `share_c_version` is unavailable.
    ShareVersionUnavailable,
}

impl GuardianDenyReason {
    /// All 14 wire denial reasons.
    pub const ALL: [Self; 14] = [
        Self::AwaitingApproval,
        Self::ReleaseNotPinned,
        Self::MeasurementMismatch,
        Self::Policy,
        Self::Tcb,
        Self::ChipNotApproved,
        Self::ModeMismatch,
        Self::UnknownVm,
        Self::Erased,
        Self::BadNonce,
        Self::BadReport,
        Self::BadChain,
        Self::Rate,
        Self::ShareVersionUnavailable,
    ];

    /// Kebab-case wire string.
    pub const fn as_wire(self) -> &'static str {
        match self {
            Self::AwaitingApproval => "awaiting-approval",
            Self::ReleaseNotPinned => "release-not-pinned",
            Self::MeasurementMismatch => "measurement-mismatch",
            Self::Policy => "policy",
            Self::Tcb => "tcb",
            Self::ChipNotApproved => "chip-not-approved",
            Self::ModeMismatch => "mode-mismatch",
            Self::UnknownVm => "unknown-vm",
            Self::Erased => "erased",
            Self::BadNonce => "bad-nonce",
            Self::BadReport => "bad-report",
            Self::BadChain => "bad-chain",
            Self::Rate => "rate",
            Self::ShareVersionUnavailable => "share-version-unavailable",
        }
    }

    /// Parses a kebab-case wire string.
    pub fn from_wire(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_wire() == s)
    }
}

/// Returns the default path of the local anti-rollback seal state file:
/// `$HOME/.config/hippius/seal_state.json`.
///
/// # Errors
///
/// Returns a `usage` error if `HOME` is unset or empty.
pub fn default_state_path(home: Option<PathBuf>) -> Result<PathBuf> {
    match home.filter(|h| !h.as_os_str().is_empty()) {
        Some(home) => Ok(home.join(".config").join("hippius").join("seal_state.json")),
        None => Err(Error::usage(
            "`HOME` is not set, so the seal anti-rollback state has no default path",
            "set `HOME` to a private home directory before running `hippius compute seal`",
        )),
    }
}

fn state_guarded() -> Guarded {
    Guarded {
        what: "the seal anti-rollback state file",
        holds: "per-VM volume stamp floors",
        included: None,
        named_by: NamedBy::Variable("HOME"),
    }
}

/// Computes `SHA-256(token)` as stored in [`StampTicket`] and echoed in `GuardianStampAck`.
pub fn stamp_token_hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// Recorded hash of an issued or last-acknowledged M2 volume stamp token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StampTicket {
    /// Target stamp value (`E + 1`).
    pub target: u64,
    /// 64 lowercase hex digits of `SHA-256(token)`.
    pub token_hash_hex: String,
}

/// Per-VM anti-rollback and enrollment state persisted in `seal_state.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmSealState {
    /// Enrolled key custody mode (`customer` or `split`).
    pub key_mode: KeyMode,
    /// Active `share_C` version (`>= 1`).
    pub share_c_version: u32,
    /// `true` once at least one key release has been granted.
    pub initialized: bool,
    /// One-shot authorization for a blank-disk format (`share_c_version == None`) on the next boot.
    pub reinit_allowed: bool,
    /// Confirmed M2 volume stamp `E` (`0` before first boot confirm).
    pub confirmed_stamp: u64,
    /// Number of M2 releases issued since the last `stamp/confirm`.
    pub unconfirmed_releases: u64,
    /// Monotonic reset epoch incremented by `approve-reinit`.
    pub stamp_epoch: u64,
    /// Currently outstanding M2 stamp ticket (`E + 1`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_stamp: Option<StampTicket>,
    /// Most recently committed M2 stamp ticket (re-acknowledged idempotently on retry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ack: Option<StampTicket>,
    /// Lowercase hex chip ID observed on the most recent attested release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_chip_id: Option<String>,
    /// Verified AMD EPYC product label (`Milan`, `Genoa`, or `Turin`) observed on the most recent
    /// attested release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_product: Option<String>,
    /// Verified 96-hex SEV-SNP launch measurement observed on the most recent attested release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_measurement: Option<String>,
    /// Pinned 64-hex kernel SHA-256 recorded on Boot 1 (cleared by `approve-reinit`, moved by
    /// `approve-upgrade`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_sha256: Option<String>,
    /// Pinned 64-hex initrd SHA-256 recorded on Boot 1 (cleared by `approve-reinit`, moved by
    /// `approve-upgrade`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_sha256: Option<String>,
    /// Kernel and initrd digests of the last refused boot that differed from the pin and passed
    /// every other gate, waiting for `approve-upgrade`. Absent in files written before 0.34.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_upgrade: Option<ProposedBootUpgrade>,
    /// Pinned 64-hex `dm-verity.root` hash recorded on Boot 1 (cleared by `approve-reinit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_root_hash: Option<String>,
    /// Pinned 64-hex `hippius.userdata_sha256` recorded when measured (cleared by
    /// `approve-reinit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userdata_sha256: Option<String>,
    /// Total releases granted to this VM.
    pub releases_granted: u64,
    /// Unix timestamp of the most recent granted release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_release_unix: Option<u64>,
}

impl VmSealState {
    /// Creates a fresh approved record for `key_mode` at `share_c_version = 1`.
    pub const fn new(key_mode: KeyMode) -> Self {
        Self {
            key_mode,
            share_c_version: 1,
            initialized: false,
            reinit_allowed: false,
            confirmed_stamp: 0,
            unconfirmed_releases: 0,
            stamp_epoch: 0,
            pending_stamp: None,
            last_ack: None,
            last_chip_id: None,
            last_product: None,
            last_measurement: None,
            kernel_sha256: None,
            initrd_sha256: None,
            proposed_upgrade: None,
            verity_root_hash: None,
            userdata_sha256: None,
            releases_granted: 0,
            last_release_unix: None,
        }
    }

    /// Whether a blank-disk release (`share_c_version == None`) is currently allowed.
    pub const fn may_format(&self) -> bool {
        (!self.initialized && self.confirmed_stamp == 0) || self.reinit_allowed
    }
}

/// Kernel and initrd digests of an attested boot that differed from the pinned ones, recorded by
/// [`SealStateFile::grant_release`] and accepted only by [`SealStateFile::approve_upgrade`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedBootUpgrade {
    /// 64 lowercase hex kernel SHA-256 of the refused boot.
    pub kernel_sha256: String,
    /// 64 lowercase hex initrd SHA-256 of the refused boot.
    pub initrd_sha256: String,
    /// Unix time in seconds of the first refused boot of these digests.
    pub observed_unix: u64,
}

impl ProposedBootUpgrade {
    /// Whether this proposal holds exactly the `approved` digests.
    pub fn has_digests(&self, approved: ApprovedBootDigests<'_>) -> bool {
        self.kernel_sha256 == approved.kernel_sha256 && self.initrd_sha256 == approved.initrd_sha256
    }
}

/// The kernel and initrd digests a customer approves with [`SealStateFile::approve_upgrade`]:
/// the ones they checked, never read back from the state file.
#[derive(Clone, Copy, Debug)]
pub struct ApprovedBootDigests<'a> {
    /// 64 lowercase hex kernel SHA-256.
    pub kernel_sha256: &'a str,
    /// 64 lowercase hex initrd SHA-256.
    pub initrd_sha256: &'a str,
}

/// Top-level JSON document stored at `~/.config/hippius/seal_state.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealStateFile {
    /// Schema version (`1`).
    pub version: u32,
    /// Deterministic map of `vm_id` -> [`VmSealState`].
    pub vms: BTreeMap<String, VmSealState>,
}

impl Default for SealStateFile {
    fn default() -> Self {
        Self {
            version: SEAL_STATE_VERSION,
            vms: BTreeMap::new(),
        }
    }
}

/// Attested boot artifact digests observed on a release request, pinned into [`VmSealState`] on
/// Boot 1 and enforced on subsequent boots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedBootDigests<'a> {
    /// 64 lowercase hex `LaunchRecipe.kernel_sha256`.
    pub kernel_sha256: &'a str,
    /// 64 lowercase hex `LaunchRecipe.initrd_sha256`.
    pub initrd_sha256: &'a str,
    /// 64 lowercase hex `dm-verity.root` from measured cmdline.
    pub verity_root_hash: &'a str,
    /// Optional 64 lowercase hex `hippius.userdata_sha256` from measured cmdline.
    pub userdata_sha256: Option<&'a str>,
}

/// Request parameters for [`SealStateFile::grant_release`].
#[derive(Clone, Copy, Debug)]
pub struct ReleaseGrantInput<'a> {
    /// Target VM identifier.
    pub vm_id: &'a str,
    /// Verified key custody mode (`customer` or `split`).
    pub key_mode: KeyMode,
    /// Share version requested by the guest (`None` on blank-disk first boot).
    pub requested_share_version: Option<u32>,
    /// Verified AMD EPYC product label (`Milan`, `Genoa`, or `Turin`).
    pub product_label: &'a str,
    /// Verified lowercase hex chip ID.
    pub chip_id_hex: &'a str,
    /// Verified 96 lowercase hex SEV-SNP launch measurement.
    pub measurement_hex: &'a str,
    /// Attested boot artifact digests to pin on Boot 1 and enforce on subsequent boots.
    pub boot_digests: ObservedBootDigests<'a>,
    /// Current Unix timestamp in seconds.
    pub now_unix: u64,
}
/// Grant decision produced by [`SealStateFile::grant_release`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateGrant {
    /// Share version to derive (`>= 1`).
    pub share_c_version: u32,
    /// M2 (`customer`) stamp fields: `(expected_volume_stamp_E, fresh_32B_stamp_token)`.
    pub m2_stamp: Option<(u64, [u8; 32])>,
}

/// Why [`SealStateFile::grant_release`] refused a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseRefusal {
    /// Refused for this reason; the state is unchanged.
    Denied(GuardianDenyReason),
    /// The boot passed every other check, but its kernel or initrd differs from the pin. Its
    /// digests are now [`VmSealState::proposed_upgrade`], waiting for
    /// [`SealStateFile::approve_upgrade`]. The guest is told `release-not-pinned`.
    UpgradeAwaitingApproval,
}

impl ReleaseRefusal {
    /// The reason sent to the guest in the signed denial.
    pub const fn reason(self) -> GuardianDenyReason {
        match self {
            Self::Denied(reason) => reason,
            Self::UpgradeAwaitingApproval => GuardianDenyReason::ReleaseNotPinned,
        }
    }
}

/// Confirmed M2 stamp ticket returned by [`SealStateFile::confirm_stamp`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampConfirmOutcome {
    /// Confirmed target value (`E`).
    pub target: u64,
    /// 32-byte `SHA-256(token)` echoed in `GuardianStampAck`.
    pub token_hash: [u8; 32],
    /// Active `share_c_version` recorded for the VM.
    pub share_c_version: u32,
    /// Last attested AMD EPYC product label recorded for the VM, if any.
    pub last_product: Option<String>,
    /// Last attested chip ID recorded for the VM, if any.
    pub last_chip_id: Option<String>,
    /// Last attested 96-hex SEV-SNP launch measurement recorded for the VM, if any.
    pub last_measurement: Option<String>,
}

/// Error returned when an M2 `/v1/guardian/stamp/confirm` CAS fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StampConfirmError {
    /// Unknown VM, non-customer mode, or token mismatch (`HTTP 403`).
    Forbidden(&'static str),
    /// Target is not `confirmed_stamp + 1` (`HTTP 409`).
    Conflict(&'static str),
}

impl SealStateFile {
    /// Loads `path` if it exists, returning `SealStateFile::default()` when absent.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `path` has unsafe permissions, is malformed JSON, or carries an
    /// unsupported version.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        let Some(raw) = PrivateFile::load(path, state_guarded())? else {
            return Ok(Self::default());
        };
        Self::parse_bytes(&raw, path)
    }

    fn parse_bytes(raw: &[u8], path: &Path) -> Result<Self> {
        let parsed: Self = match serde_json::from_slice(raw) {
            Ok(v) => v,
            Err(err) => {
                return Err(Error::usage(
                    format!("malformed seal state file `{}`: `{err}`", path.display()),
                    "inspect or restore `~/.config/hippius/seal_state.json`",
                ));
            }
        };
        if parsed.version != SEAL_STATE_VERSION {
            return Err(Error::usage(
                format!(
                    "unsupported seal state version `{}` in `{}`",
                    parsed.version,
                    path.display()
                ),
                "upgrade `hippius` to read this seal state version",
            ));
        }
        Ok(parsed)
    }

    /// Atomically loads, mutates under an exclusive file lock, and persists `seal_state.json`
    /// (`0600`). If `mutate` returns `Err`, nothing is written to disk.
    ///
    /// # Errors
    ///
    /// Returns an error if locking, parsing, `mutate`, or atomic writing fails.
    pub fn transact<T, F>(path: &Path, mutate: F) -> Result<T>
    where
        F: FnOnce(&mut Self) -> Result<T>,
    {
        let file = PrivateFile::ensure(path, state_guarded())?;
        let _lock = file.lock()?;
        let mut state = match file.read()? {
            Some(raw) => Self::parse_bytes(&raw, path)?,
            None => Self::default(),
        };
        let out = mutate(&mut state)?;
        let mut json =
            serde_json::to_string_pretty(&state).expect("SealStateFile always serializes to JSON");
        json.push('\n');
        file.write(json.as_bytes())?;
        Ok(out)
    }

    /// Authorizes one blank-disk format (`share_c_version == None`) on `vm_id`'s next boot and
    /// resets its M2 anti-rollback stamp floor (`confirmed_stamp = 0`, `unconfirmed_releases = 0`,
    /// `stamp_epoch += 1`), invalidating any previously issued stamp token or ack.
    ///
    /// # Errors
    ///
    /// Returns a `not_found` error if `vm_id` is not recorded in `seal_state.json` yet.
    pub fn approve_reinit(&mut self, vm_id: &str) -> Result<&VmSealState> {
        let Some(rec) = self.vms.get_mut(vm_id) else {
            return Err(Error::new(
                Failure::NotFound,
                format!("no seal state is recorded yet for the VM `{vm_id}`"),
            )
            .with_hint("a newly created VM needs no `approve-reinit` before its first unlock"));
        };
        rec.reinit_allowed = true;
        rec.confirmed_stamp = 0;
        rec.unconfirmed_releases = 0;
        rec.stamp_epoch = rec.stamp_epoch.saturating_add(1);
        rec.pending_stamp = None;
        rec.last_ack = None;
        rec.kernel_sha256 = None;
        rec.initrd_sha256 = None;
        rec.proposed_upgrade = None;
        rec.verity_root_hash = None;
        rec.userdata_sha256 = None;
        Ok(rec)
    }

    /// Moves `vm_id`'s kernel and initrd pin to the digests of its
    /// [`VmSealState::proposed_upgrade`], which must equal `approved`: the digests the customer
    /// checked, so a proposal the host replaced after they looked is not accepted in its place.
    /// Clears the proposal. Leaves the `dm-verity.root` and userdata pins and the volume stamp as
    /// they are.
    ///
    /// # Errors
    ///
    /// Returns a `not_found` error if `vm_id` has no record or no proposed upgrade, and a
    /// `conflict` error if the proposal's digests are not `approved`.
    pub fn approve_upgrade(
        &mut self,
        vm_id: &str,
        approved: ApprovedBootDigests<'_>,
    ) -> Result<&VmSealState> {
        let (_, proposed) = self.proposed_upgrade(vm_id)?;
        if !proposed.has_digests(approved) {
            return Err(Error::new(
                Failure::Conflict,
                format!(
                    "the kernel and initrd change waiting for approval on the VM `{vm_id}` is \
                     not the one approved"
                ),
            )
            .with_hint(format!(
                "run `hippius compute seal approve-upgrade {vm_id} --dry-run` to see the digests \
                 waiting, and check them before approving"
            )));
        }
        let rec = self
            .vms
            .get_mut(vm_id)
            .expect("proposed_upgrade found the record above");
        let ProposedBootUpgrade {
            kernel_sha256,
            initrd_sha256,
            ..
        } = rec
            .proposed_upgrade
            .take()
            .expect("proposed_upgrade returned Some above");
        rec.kernel_sha256 = Some(kernel_sha256);
        rec.initrd_sha256 = Some(initrd_sha256);
        Ok(rec)
    }

    /// `vm_id`'s record, whose `kernel_sha256` and `initrd_sha256` are the pinned digests, and the
    /// kernel and initrd change waiting for approval on it.
    ///
    /// # Errors
    ///
    /// Returns a `not_found` error if `vm_id` is not recorded in `seal_state.json` yet, or no
    /// change is waiting for approval on it.
    pub fn proposed_upgrade(&self, vm_id: &str) -> Result<(&VmSealState, &ProposedBootUpgrade)> {
        let Some(rec) = self.vms.get(vm_id) else {
            return Err(Error::new(
                Failure::NotFound,
                format!("no seal state is recorded yet for the VM `{vm_id}`"),
            )
            .with_hint("a newly created VM pins its kernel and initrd on its first unlock"));
        };
        let Some(proposed) = rec.proposed_upgrade.as_ref() else {
            return Err(Error::new(
                Failure::NotFound,
                format!("no kernel or initrd change is waiting for approval on the VM `{vm_id}`"),
            )
            .with_hint(
                "a change is recorded when an unlock refuses a boot whose kernel or initrd \
                 differs from the pinned digests; `hippius compute seal status` shows it",
            ));
        };
        Ok((rec, proposed))
    }

    /// Evaluates anti-rollback and share-version state for an attested release request and mutates
    /// `self` on grant. On [`ReleaseRefusal::Denied`], `self` is left completely unchanged; on
    /// [`ReleaseRefusal::UpgradeAwaitingApproval`], only the VM's
    /// [`VmSealState::proposed_upgrade`] changes.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseRefusal::Denied`] if `key_mode` mismatches, `unconfirmed_releases >= 8`,
    /// blank-disk re-init is unauthorized, the pinned `dm-verity.root` or userdata digest
    /// mismatches, or `requested_share_version` is unavailable, and
    /// [`ReleaseRefusal::UpgradeAwaitingApproval`] if only the kernel or initrd differs from the
    /// pin.
    pub fn grant_release(
        &mut self,
        input: ReleaseGrantInput<'_>,
    ) -> std::result::Result<StateGrant, ReleaseRefusal> {
        self.grant_release_with_rng(input, &mut draw_nonce)
    }

    fn grant_release_with_rng(
        &mut self,
        input: ReleaseGrantInput<'_>,
        mint_token: &mut dyn FnMut() -> std::result::Result<[u8; 32], String>,
    ) -> std::result::Result<StateGrant, ReleaseRefusal> {
        let ReleaseGrantInput {
            vm_id,
            key_mode,
            requested_share_version,
            product_label,
            chip_id_hex,
            measurement_hex,
            boot_digests,
            now_unix,
        } = input;
        if let Some(existing) = self.vms.get(vm_id) {
            if existing.key_mode != key_mode {
                return Err(ReleaseRefusal::Denied(GuardianDenyReason::ModeMismatch));
            }
            if key_mode == KeyMode::Customer
                && existing.unconfirmed_releases >= MAX_UNCONFIRMED_RELEASES
            {
                return Err(ReleaseRefusal::Denied(GuardianDenyReason::AwaitingApproval));
            }
            if requested_share_version.is_none() && !existing.may_format() {
                return Err(ReleaseRefusal::Denied(GuardianDenyReason::AwaitingApproval));
            }
            if requested_share_version.is_some_and(|v| v != existing.share_c_version) {
                return Err(ReleaseRefusal::Denied(
                    GuardianDenyReason::ShareVersionUnavailable,
                ));
            }
            check_pinned_boot_digests(existing, &boot_digests).map_err(ReleaseRefusal::Denied)?;
            if !kernel_and_initrd_match_pin(existing, &boot_digests) {
                self.propose_upgrade(vm_id, &boot_digests, now_unix);
                return Err(ReleaseRefusal::UpgradeAwaitingApproval);
            }
        } else if requested_share_version.is_some_and(|v| v != 1) {
            return Err(ReleaseRefusal::Denied(
                GuardianDenyReason::ShareVersionUnavailable,
            ));
        }

        let expected_stamp = self.vms.get(vm_id).map_or(0, |r| r.confirmed_stamp);
        let m2_stamp = if key_mode == KeyMode::Customer {
            let Some(target) = expected_stamp.checked_add(1) else {
                return Err(ReleaseRefusal::Denied(GuardianDenyReason::UnknownVm));
            };
            let Ok(token) = mint_token() else {
                return Err(ReleaseRefusal::Denied(GuardianDenyReason::Rate));
            };
            Some((expected_stamp, target, token))
        } else {
            None
        };

        let rec = self
            .vms
            .entry(vm_id.to_owned())
            .or_insert_with(|| VmSealState::new(key_mode));
        let out_stamp = if let Some((expected, target, token)) = m2_stamp {
            rec.pending_stamp = Some(StampTicket {
                target,
                token_hash_hex: hex(&stamp_token_hash(&token)),
            });
            rec.unconfirmed_releases = rec.unconfirmed_releases.saturating_add(1);
            Some((expected, token))
        } else {
            None
        };
        // A pending approve-reinit is strictly for the next boot: consumed on blank-disk format,
        // or withdrawn automatically if the existing volume booted with a version instead.
        rec.reinit_allowed = false;
        rec.initialized = true;
        rec.releases_granted = rec.releases_granted.saturating_add(1);
        rec.last_release_unix = Some(now_unix);
        rec.last_chip_id = Some(chip_id_hex.to_owned());
        rec.last_product = Some(product_label.to_owned());
        rec.last_measurement = Some(measurement_hex.to_owned());
        // Trust on first use: a pin is only ever set here when absent. A present pin equals the
        // observed digest, as checked above, and moves only through `approve_upgrade`.
        rec.kernel_sha256
            .get_or_insert_with(|| boot_digests.kernel_sha256.to_owned());
        rec.initrd_sha256
            .get_or_insert_with(|| boot_digests.initrd_sha256.to_owned());
        rec.verity_root_hash
            .get_or_insert_with(|| boot_digests.verity_root_hash.to_owned());
        if let Some(ud) = boot_digests.userdata_sha256 {
            rec.userdata_sha256.get_or_insert_with(|| ud.to_owned());
        }
        // The VM booted its pinned kernel and initrd, so an earlier proposal is stale.
        rec.proposed_upgrade = None;

        Ok(StateGrant {
            share_c_version: rec.share_c_version,
            m2_stamp: out_stamp,
        })
    }

    /// Records the attested kernel and initrd of a boot refused for differing from `vm_id`'s
    /// pin, the one refusal that writes: the customer reviews them with `approve-upgrade`. Other
    /// digests replace an earlier proposal; the same digests keep it, with the time they were
    /// first seen.
    fn propose_upgrade(&mut self, vm_id: &str, d: &ObservedBootDigests<'_>, now_unix: u64) {
        let observed = ApprovedBootDigests {
            kernel_sha256: d.kernel_sha256,
            initrd_sha256: d.initrd_sha256,
        };
        let rec = self
            .vms
            .get_mut(vm_id)
            .expect("grant_release proposes only for a recorded VM");
        if !rec
            .proposed_upgrade
            .as_ref()
            .is_some_and(|p| p.has_digests(observed))
        {
            rec.proposed_upgrade = Some(ProposedBootUpgrade {
                kernel_sha256: observed.kernel_sha256.to_owned(),
                initrd_sha256: observed.initrd_sha256.to_owned(),
                observed_unix: now_unix,
            });
        }
    }

    /// Processes an M2 `/v1/guardian/stamp/confirm` compare-and-swap for `(vm_id, target, token)`.
    ///
    /// # Errors
    ///
    /// Returns [`StampConfirmError::Forbidden`] on unknown VM, non-customer mode, or bad token, or
    /// [`StampConfirmError::Conflict`] if `target != confirmed_stamp + 1`.
    pub fn confirm_stamp(
        &mut self,
        vm_id: &str,
        target: u64,
        token: &[u8],
    ) -> std::result::Result<StampConfirmOutcome, StampConfirmError> {
        let Some(rec) = self.vms.get_mut(vm_id) else {
            return Err(StampConfirmError::Forbidden("unknown VM"));
        };
        if rec.key_mode != KeyMode::Customer {
            return Err(StampConfirmError::Forbidden(
                "VM has no customer volume stamp",
            ));
        }
        let presented_hash = stamp_token_hash(token);
        if let Some(last) = &rec.last_ack
            && last.target == target
            && rec.confirmed_stamp == target
            && let Some(last_bytes) = decode_hex32_lower(&last.token_hash_hex)
            && ct_eq(&last_bytes, &presented_hash)
        {
            return Ok(StampConfirmOutcome {
                target,
                token_hash: presented_hash,
                share_c_version: rec.share_c_version,
                last_product: rec.last_product.clone(),
                last_chip_id: rec.last_chip_id.clone(),
                last_measurement: rec.last_measurement.clone(),
            });
        }
        let Some(pending) = rec.pending_stamp.clone() else {
            return Err(StampConfirmError::Forbidden("no stamp token pending"));
        };
        let Some(pending_bytes) = decode_hex32_lower(&pending.token_hash_hex) else {
            return Err(StampConfirmError::Forbidden("corrupt pending token hash"));
        };
        if !ct_eq(&pending_bytes, &presented_hash) || pending.target != target {
            return Err(StampConfirmError::Forbidden("stamp token mismatch"));
        }
        if Some(target) != rec.confirmed_stamp.checked_add(1) {
            return Err(StampConfirmError::Conflict(
                "stamp target is not stored + 1",
            ));
        }
        rec.confirmed_stamp = target;
        rec.unconfirmed_releases = 0;
        rec.pending_stamp = None;
        rec.last_ack = Some(pending);
        Ok(StampConfirmOutcome {
            target,
            token_hash: presented_hash,
            share_c_version: rec.share_c_version,
            last_product: rec.last_product.clone(),
            last_chip_id: rec.last_chip_id.clone(),
            last_measurement: rec.last_measurement.clone(),
        })
    }
}

fn check_pinned_boot_digests(
    existing: &VmSealState,
    d: &ObservedBootDigests<'_>,
) -> std::result::Result<(), GuardianDenyReason> {
    if let Some(verity) = existing.verity_root_hash.as_deref()
        && !ct_eq(verity.as_bytes(), d.verity_root_hash.as_bytes())
    {
        return Err(GuardianDenyReason::ReleaseNotPinned);
    }
    if let Some(want_ud) = existing.userdata_sha256.as_deref() {
        let Some(got_ud) = d.userdata_sha256 else {
            return Err(GuardianDenyReason::Policy);
        };
        if !ct_eq(want_ud.as_bytes(), got_ud.as_bytes()) {
            return Err(GuardianDenyReason::MeasurementMismatch);
        }
    }
    Ok(())
}

/// Whether the observed kernel and initrd equal the pinned ones. An absent pin matches anything:
/// the grant pins it (trust on first use).
fn kernel_and_initrd_match_pin(existing: &VmSealState, d: &ObservedBootDigests<'_>) -> bool {
    let matches =
        |pin: Option<&str>, seen: &str| pin.is_none_or(|p| ct_eq(p.as_bytes(), seen.as_bytes()));
    matches(existing.kernel_sha256.as_deref(), d.kernel_sha256)
        && matches(existing.initrd_sha256.as_deref(), d.initrd_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_reasons_roundtrip_wire_names() {
        for r in GuardianDenyReason::ALL {
            assert_eq!(GuardianDenyReason::from_wire(r.as_wire()), Some(r));
        }
        assert_eq!(GuardianDenyReason::from_wire("nope"), None);
    }

    const DEFAULT_DIGESTS: ObservedBootDigests<'static> = ObservedBootDigests {
        kernel_sha256: "1111111111111111111111111111111111111111111111111111111111111111",
        initrd_sha256: "2222222222222222222222222222222222222222222222222222222222222222",
        verity_root_hash: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        userdata_sha256: None,
    };

    fn inp(
        vm_id: &str,
        key_mode: KeyMode,
        requested_share_version: Option<u32>,
        now_unix: u64,
    ) -> ReleaseGrantInput<'_> {
        ReleaseGrantInput {
            vm_id,
            key_mode,
            requested_share_version,
            product_label: "Genoa",
            chip_id_hex: "chip1",
            measurement_hex: "aa",
            boot_digests: DEFAULT_DIGESTS,
            now_unix,
        }
    }

    #[test]
    fn pinned_verity_and_userdata_deny_before_any_upgrade_is_proposed() {
        const ALT: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let mut st = SealStateFile::default();
        let ud = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
        let mut first = inp("vm-pin", KeyMode::Customer, None, 100);
        first.boot_digests.userdata_sha256 = Some(ud);
        st.grant_release(first).unwrap();

        for (mut_fn, expected_err) in [
            (
                (|d: &mut ObservedBootDigests<'_>| d.verity_root_hash = ALT)
                    as fn(&mut ObservedBootDigests<'_>),
                GuardianDenyReason::ReleaseNotPinned,
            ),
            (|d| d.userdata_sha256 = None, GuardianDenyReason::Policy),
            (
                |d| d.userdata_sha256 = Some(ALT),
                GuardianDenyReason::MeasurementMismatch,
            ),
        ] {
            let mut next = inp("vm-pin", KeyMode::Customer, Some(1), 101);
            next.boot_digests.userdata_sha256 = Some(ud);
            mut_fn(&mut next.boot_digests);
            // A verity root that differs as well is refused for that, with no upgrade proposed.
            next.boot_digests.kernel_sha256 = ALT;
            let before = st.clone();
            assert_eq!(
                st.grant_release(next),
                Err(ReleaseRefusal::Denied(expected_err))
            );
            assert_eq!(st, before);
        }

        // approve_reinit clears all pinned boot digests for a fresh volume format.
        st.approve_reinit("vm-pin").unwrap();
        assert!(st.vms["vm-pin"].kernel_sha256.is_none());
        assert!(st.vms["vm-pin"].verity_root_hash.is_none());
        assert!(st.vms["vm-pin"].userdata_sha256.is_none());
        let mut fresh = inp("vm-pin", KeyMode::Customer, None, 103);
        fresh.boot_digests.verity_root_hash = ALT;
        fresh.boot_digests.kernel_sha256 = ALT;
        assert!(st.grant_release(fresh).is_ok());
        assert_eq!(st.vms["vm-pin"].verity_root_hash.as_deref(), Some(ALT));
        assert_eq!(st.vms["vm-pin"].kernel_sha256.as_deref(), Some(ALT));
    }

    const NEW_KERNEL: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const NEW_INITRD: &str = "4444444444444444444444444444444444444444444444444444444444444444";

    fn upgraded(now_unix: u64) -> ReleaseGrantInput<'static> {
        let mut next = inp("vm-up", KeyMode::Customer, Some(1), now_unix);
        next.boot_digests.kernel_sha256 = NEW_KERNEL;
        next.boot_digests.initrd_sha256 = NEW_INITRD;
        next
    }

    fn pinned_vm() -> SealStateFile {
        let mut st = SealStateFile::default();
        st.grant_release(inp("vm-up", KeyMode::Customer, None, 100))
            .unwrap();
        st
    }

    #[test]
    fn changed_kernel_or_initrd_is_refused_and_proposed_not_pinned() {
        for (kernel, initrd) in [
            (NEW_KERNEL, DEFAULT_DIGESTS.initrd_sha256),
            (DEFAULT_DIGESTS.kernel_sha256, NEW_INITRD),
            (NEW_KERNEL, NEW_INITRD),
        ] {
            let mut st = pinned_vm();
            let mut next = inp("vm-up", KeyMode::Customer, Some(1), 101);
            next.boot_digests.kernel_sha256 = kernel;
            next.boot_digests.initrd_sha256 = initrd;
            assert_eq!(
                st.grant_release(next),
                Err(ReleaseRefusal::UpgradeAwaitingApproval)
            );
            let rec = &st.vms["vm-up"];
            assert_eq!(
                rec.kernel_sha256.as_deref(),
                Some(DEFAULT_DIGESTS.kernel_sha256)
            );
            assert_eq!(
                rec.initrd_sha256.as_deref(),
                Some(DEFAULT_DIGESTS.initrd_sha256)
            );
            assert_eq!(
                rec.proposed_upgrade,
                Some(ProposedBootUpgrade {
                    kernel_sha256: kernel.to_owned(),
                    initrd_sha256: initrd.to_owned(),
                    observed_unix: 101,
                })
            );
            // Nothing but the proposal changed: no release was counted or stamp issued.
            assert_eq!(rec.releases_granted, 1);
            assert_eq!(rec.unconfirmed_releases, 1);
            assert_eq!(rec.last_release_unix, Some(100));
            // Refused again until approved.
            assert_eq!(
                st.grant_release(next),
                Err(ReleaseRefusal::UpgradeAwaitingApproval)
            );
        }
        assert_eq!(
            ReleaseRefusal::UpgradeAwaitingApproval.reason(),
            GuardianDenyReason::ReleaseNotPinned
        );
        assert_eq!(
            ReleaseRefusal::Denied(GuardianDenyReason::Tcb).reason(),
            GuardianDenyReason::Tcb
        );
    }

    const APPROVED: ApprovedBootDigests<'static> = ApprovedBootDigests {
        kernel_sha256: NEW_KERNEL,
        initrd_sha256: NEW_INITRD,
    };

    #[test]
    fn approve_upgrade_moves_the_pin_to_the_approved_digests_only() {
        let mut st = pinned_vm();
        assert_eq!(
            st.grant_release(upgraded(101)),
            Err(ReleaseRefusal::UpgradeAwaitingApproval)
        );
        // A repeat refusal of the same digests keeps the proposal and its first time.
        assert_eq!(
            st.grant_release(upgraded(102)),
            Err(ReleaseRefusal::UpgradeAwaitingApproval)
        );
        assert_eq!(st.proposed_upgrade("vm-up").unwrap().1.observed_unix, 101);

        // A proposal replaced after the customer checked it is not approved in its place.
        let mut other = upgraded(103);
        other.boot_digests.kernel_sha256 =
            "5555555555555555555555555555555555555555555555555555555555555555";
        assert_eq!(
            st.grant_release(other),
            Err(ReleaseRefusal::UpgradeAwaitingApproval)
        );
        assert_eq!(st.proposed_upgrade("vm-up").unwrap().1.observed_unix, 103);
        let before = st.clone();
        let err = st.approve_upgrade("vm-up", APPROVED).unwrap_err();
        assert_eq!(err.code(), crate::error::Code::Conflict);
        assert_eq!(st, before);
        // Each digest counts on its own.
        let half = ApprovedBootDigests {
            kernel_sha256: NEW_KERNEL,
            initrd_sha256: DEFAULT_DIGESTS.initrd_sha256,
        };
        assert_eq!(
            st.grant_release(upgraded(104)),
            Err(ReleaseRefusal::UpgradeAwaitingApproval)
        );
        let err = st.approve_upgrade("vm-up", half).unwrap_err();
        assert_eq!(err.code(), crate::error::Code::Conflict);

        // The approved digests, proposed again, are pinned.
        let rec = st.approve_upgrade("vm-up", APPROVED).unwrap();
        assert_eq!(rec.kernel_sha256.as_deref(), Some(NEW_KERNEL));
        assert_eq!(rec.initrd_sha256.as_deref(), Some(NEW_INITRD));
        assert_eq!(rec.proposed_upgrade, None);
        assert_eq!(
            rec.verity_root_hash.as_deref(),
            Some(DEFAULT_DIGESTS.verity_root_hash)
        );
        assert_eq!(rec.confirmed_stamp, 0);
        assert_eq!(rec.stamp_epoch, 0);

        assert!(st.grant_release(upgraded(104)).is_ok());
        // The old kernel is now the changed one.
        assert_eq!(
            st.grant_release(inp("vm-up", KeyMode::Customer, Some(1), 105)),
            Err(ReleaseRefusal::UpgradeAwaitingApproval)
        );
        // A boot of the pinned digests withdraws the stale proposal.
        assert!(st.grant_release(upgraded(106)).is_ok());
        assert_eq!(st.vms["vm-up"].proposed_upgrade, None);
    }

    #[test]
    fn every_other_refusal_wins_over_a_changed_kernel_and_proposes_nothing() {
        type Arrange = fn(&mut SealStateFile, &mut ReleaseGrantInput<'_>);
        let cases: [(Arrange, GuardianDenyReason); 4] = [
            (
                |_, next| next.key_mode = KeyMode::Split,
                GuardianDenyReason::ModeMismatch,
            ),
            (
                |st, _| {
                    st.vms.get_mut("vm-up").unwrap().unconfirmed_releases =
                        MAX_UNCONFIRMED_RELEASES;
                },
                GuardianDenyReason::AwaitingApproval,
            ),
            (
                |_, next| next.requested_share_version = None,
                GuardianDenyReason::AwaitingApproval,
            ),
            (
                |_, next| next.requested_share_version = Some(9),
                GuardianDenyReason::ShareVersionUnavailable,
            ),
        ];
        for (arrange, want) in cases {
            let mut st = pinned_vm();
            let mut next = upgraded(101);
            arrange(&mut st, &mut next);
            let before = st.clone();
            assert_eq!(
                st.grant_release(next),
                Err(ReleaseRefusal::Denied(want)),
                "{want:?}"
            );
            assert_eq!(st, before, "{want:?}");
        }
    }

    #[test]
    fn approve_upgrade_without_a_proposal_or_record_is_not_found() {
        let mut st = pinned_vm();
        assert_eq!(
            st.proposed_upgrade("vm-up").unwrap_err().code(),
            crate::error::Code::NotFound
        );
        let err = st.approve_upgrade("vm-up", APPROVED).unwrap_err();
        assert_eq!(err.code(), crate::error::Code::NotFound);
        let err = st.approve_upgrade("vm-missing", APPROVED).unwrap_err();
        assert_eq!(err.code(), crate::error::Code::NotFound);
        assert_eq!(
            st.proposed_upgrade("vm-missing").unwrap_err().code(),
            crate::error::Code::NotFound
        );

        // approve_reinit withdraws a proposal along with the pins.
        assert_eq!(
            st.grant_release(upgraded(101)),
            Err(ReleaseRefusal::UpgradeAwaitingApproval)
        );
        st.approve_reinit("vm-up").unwrap();
        assert_eq!(st.vms["vm-up"].proposed_upgrade, None);
    }

    #[test]
    fn a_state_file_written_before_upgrade_proposals_still_loads() {
        // A `seal_state.json` as 0.33.0 writes it: no `proposed_upgrade`.
        let raw = br#"{
  "version": 1,
  "vms": {
    "vm-old": {
      "key_mode": "customer",
      "share_c_version": 1,
      "initialized": true,
      "reinit_allowed": false,
      "confirmed_stamp": 3,
      "unconfirmed_releases": 0,
      "stamp_epoch": 0,
      "last_ack": {
        "target": 3,
        "token_hash_hex": "abababababababababababababababababababababababababababababababab"
      },
      "last_chip_id": "0102",
      "last_product": "Genoa",
      "kernel_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
      "initrd_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
      "verity_root_hash": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
      "releases_granted": 3,
      "last_release_unix": 1797000000
    }
  }
}
"#;
        let mut st = SealStateFile::parse_bytes(raw, Path::new("seal_state.json")).unwrap();
        let rec = &st.vms["vm-old"];
        assert_eq!(rec.proposed_upgrade, None);
        assert_eq!(rec.confirmed_stamp, 3);
        assert_eq!(
            rec.kernel_sha256.as_deref(),
            Some(DEFAULT_DIGESTS.kernel_sha256)
        );

        // The old pins are enforced, and a change is proposed, not pinned.
        let mut next = inp("vm-old", KeyMode::Customer, Some(1), 1_797_000_100);
        next.boot_digests.kernel_sha256 = NEW_KERNEL;
        assert_eq!(
            st.grant_release(next),
            Err(ReleaseRefusal::UpgradeAwaitingApproval)
        );
        let written = serde_json::to_vec(&st).unwrap();
        let reread = SealStateFile::parse_bytes(&written, Path::new("seal_state.json")).unwrap();
        assert_eq!(reread, st);
        assert!(
            st.grant_release(inp("vm-old", KeyMode::Customer, Some(1), 1_797_000_200))
                .is_ok()
        );
        let written = serde_json::to_string(&st).unwrap();
        assert!(!written.contains("proposed_upgrade"), "{written}");
    }

    #[test]
    fn anti_rollback_reinit_unconfirmed_cap_and_stamp_cas_enforced() {
        assert!(default_state_path(None).is_err());
        let dir = std::env::temp_dir().join(format!("hippius-seal-state-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let state_path = default_state_path(Some(dir.clone())).unwrap();
        assert_eq!(
            SealStateFile::load_or_default(&state_path).unwrap(),
            SealStateFile::default()
        );

        let mut st = SealStateFile::default();
        assert!(st.approve_reinit("vm-missing").is_err());
        assert_eq!(
            st.grant_release(inp("vm-new-v2", KeyMode::Customer, Some(2), 100)),
            Err(ReleaseRefusal::Denied(
                GuardianDenyReason::ShareVersionUnavailable
            ))
        );

        let g1 = st
            .grant_release(inp("vm-1", KeyMode::Customer, None, 100))
            .unwrap();
        assert_eq!(g1.share_c_version, 1);
        let (e1, tok1) = g1.m2_stamp.unwrap();
        assert_eq!(e1, 0);

        assert_eq!(
            st.grant_release(inp("vm-1", KeyMode::Customer, None, 101)),
            Err(ReleaseRefusal::Denied(GuardianDenyReason::AwaitingApproval))
        );
        assert_eq!(
            st.grant_release(inp("vm-1", KeyMode::Split, Some(1), 101)),
            Err(ReleaseRefusal::Denied(GuardianDenyReason::ModeMismatch))
        );
        assert_eq!(
            st.grant_release(inp("vm-1", KeyMode::Customer, Some(9), 101)),
            Err(ReleaseRefusal::Denied(
                GuardianDenyReason::ShareVersionUnavailable
            ))
        );

        assert!(matches!(
            st.confirm_stamp("vm-missing", 1, &tok1),
            Err(StampConfirmError::Forbidden(_))
        ));
        assert!(matches!(
            st.confirm_stamp("vm-1", 1, &[0_u8; 32]),
            Err(StampConfirmError::Forbidden(_))
        ));
        let ack1 = st.confirm_stamp("vm-1", 1, &tok1).unwrap();
        assert_eq!(ack1.target, 1);
        assert_eq!(st.confirm_stamp("vm-1", 1, &tok1).unwrap(), ack1);
        assert!(matches!(
            st.confirm_stamp("vm-1", 2, &tok1),
            Err(StampConfirmError::Forbidden(_))
        ));

        let g2 = st
            .grant_release(inp("vm-1", KeyMode::Customer, Some(1), 102))
            .unwrap();
        let (e2, tok2) = g2.m2_stamp.unwrap();
        assert_eq!(e2, 1);
        st.vms.get_mut("vm-1").unwrap().confirmed_stamp = 5;
        assert!(matches!(
            st.confirm_stamp("vm-1", 2, &tok2),
            Err(StampConfirmError::Conflict(_))
        ));
        st.vms
            .get_mut("vm-1")
            .unwrap()
            .pending_stamp
            .as_mut()
            .unwrap()
            .token_hash_hex = "bad".to_owned();
        assert!(matches!(
            st.confirm_stamp("vm-1", 2, &tok2),
            Err(StampConfirmError::Forbidden(_))
        ));

        verify_reinit_unconfirmed_and_persistence(&mut st, &state_path);
        drop(std::fs::remove_dir_all(&dir));
    }

    fn verify_reinit_unconfirmed_and_persistence(st: &mut SealStateFile, state_path: &Path) {
        st.approve_reinit("vm-1").unwrap();
        assert_eq!(st.vms["vm-1"].confirmed_stamp, 0);
        assert_eq!(st.vms["vm-1"].stamp_epoch, 1);
        st.grant_release(inp("vm-1", KeyMode::Customer, Some(1), 103))
            .unwrap();
        assert!(!st.vms["vm-1"].reinit_allowed);
        assert_eq!(
            st.grant_release(inp("vm-1", KeyMode::Customer, None, 104)),
            Err(ReleaseRefusal::Denied(GuardianDenyReason::AwaitingApproval))
        );
        st.approve_reinit("vm-1").unwrap();
        assert!(
            st.grant_release(inp("vm-1", KeyMode::Customer, None, 105))
                .is_ok()
        );

        for i in 1..MAX_UNCONFIRMED_RELEASES {
            st.grant_release(inp("vm-1", KeyMode::Customer, Some(1), 200 + i))
                .unwrap();
        }
        assert_eq!(
            st.vms["vm-1"].unconfirmed_releases,
            MAX_UNCONFIRMED_RELEASES
        );
        assert_eq!(
            st.grant_release(inp("vm-1", KeyMode::Customer, Some(1), 300)),
            Err(ReleaseRefusal::Denied(GuardianDenyReason::AwaitingApproval))
        );

        st.approve_reinit("vm-1").unwrap();
        assert_eq!(
            st.grant_release_with_rng(inp("vm-1", KeyMode::Customer, Some(1), 301), &mut || Err(
                "rng-err".to_owned()
            ),),
            Err(ReleaseRefusal::Denied(GuardianDenyReason::Rate))
        );
        st.vms.get_mut("vm-1").unwrap().confirmed_stamp = u64::MAX;
        assert_eq!(
            st.grant_release(inp("vm-1", KeyMode::Customer, Some(1), 301)),
            Err(ReleaseRefusal::Denied(GuardianDenyReason::UnknownVm))
        );

        let gs = st
            .grant_release(inp("vm-split", KeyMode::Split, None, 400))
            .unwrap();
        assert!(gs.m2_stamp.is_none());
        assert!(matches!(
            st.confirm_stamp("vm-split", 1, &[0_u8; 32]),
            Err(StampConfirmError::Forbidden(_))
        ));

        SealStateFile::transact(state_path, |disk| {
            disk.grant_release(inp("vm-disk", KeyMode::Customer, None, 500))
                .unwrap();
            Ok(())
        })
        .unwrap();
        let reloaded = SealStateFile::load_or_default(state_path).unwrap();
        assert!(reloaded.vms.contains_key("vm-disk"));

        let f = PrivateFile::ensure(state_path, state_guarded()).unwrap();
        let _l = f.lock().unwrap();
        f.write(b"{\"version\":99,\"vms\":{}}\n").unwrap();
        assert!(SealStateFile::load_or_default(state_path).is_err());
        f.write(b"{corrupt").unwrap();
        assert!(SealStateFile::load_or_default(state_path).is_err());
    }
}
