//! Sealed customer-held disk-key custody ("You Hold the Key" / `--sealed`), RFC 9180 Base-mode
//! HPKE, `GUARDIAN_WIRE_V = 1` local AMD SEV-SNP verification & anti-rollback engine, WebSocket
//! unlock session, and offline encrypted VM backup export + safe-Rust `qcow2` v3 incremental
//! reconstruction.

#![forbid(unsafe_code)]

pub mod backup_export;
pub mod grammar;
pub mod hpke;
pub mod protocol;
pub mod state;
pub mod vault;
pub mod ws_session;

pub use self::backup_export::{
    BACKUP_EXPORT_FORMAT_V1, ExportArtifactSpec, Qcow2Header, VerifiedExportArtifact,
    apply_qcow2_incremental, download_and_verify_artifact, ensure_private_export_dir,
    parse_qcow2_header, reconstruct_luks_image, safe_artifact_filename,
};
pub use self::grammar::{
    ALLOWED_DS_VALUES, CmdlineError, GUARDIAN_EP_TOKEN, GUARDIAN_PK_TOKEN, GrammarV2Error,
    GuardianBinding, GuardianEndpoint, GuardianHost, KEY_MODE_TOKEN, KeyMode, MAX_CMDLINE_LEN,
    MAX_ENDPOINT_LEN, MAX_MEASURED_CMDLINE_LEN, OVMF_INITRD_PREFIX, ParsedGoldenCmdline,
    SANDBOX_RESOURCE_CLASSES, carries_cloud_init_directive, encode_guardian_ep_token,
    parse_closed_cmdline_v2,
};
pub use self::hpke::{
    AEAD_CHACHA20_POLY1305, KDF_HKDF_SHA256, KEM_X25519_HKDF_SHA256, MODE_BASE,
    derive_x25519_keypair, single_shot_open, single_shot_seal, single_shot_seal_deterministic,
    x25519_public_from_secret,
};
pub use self::protocol::{
    DENY_SIG_DOMAIN, ExpectedBootArtifacts, GUARDIAN_MAX_REQUEST_BYTES,
    GUARDIAN_MAX_RESPONSE_BYTES, GUARDIAN_NONCE_PATH, GUARDIAN_RELEASE_PATH,
    GUARDIAN_REPORT_DOMAIN, GUARDIAN_STAMP_CONFIRM_PATH, GUARDIAN_WIRE_V, GuardianDenial,
    GuardianEngineConfig, GuardianEvent, GuardianNonceRequest, GuardianNonceResponse,
    GuardianReleaseRequest, GuardianResponse, GuardianStampAck, GuardianStampConfirm,
    GuardianWrapped, LaunchRecipe, LocalGuardianEngine, OpenedGuardianReply, PinnedOvmfRelease,
    RESP_SIG_DOMAIN, SHARE_HPKE_INFO, STAMP_ACK_SIG_DOMAIN, STAMP_TOKEN_HPKE_INFO,
    SignedGuardianDenial, SignedGuardianEnvelope, SignedGuardianResponse, SignedGuardianStampAck,
    builtin_pinned_ovmf_releases, guardian_report_data, guest_pub_hash, open_guardian_reply,
    signing_input, verify_stamp_ack,
};
pub use self::state::{
    GuardianDenyReason, MAX_UNCONFIRMED_RELEASES, ObservedBootDigests, ReleaseGrantInput,
    SEAL_STATE_VERSION, SealStateFile, StampConfirmError, StampConfirmOutcome, StampTicket,
    StateGrant, VmSealState, default_state_path, stamp_token_hash,
};
pub use self::vault::{
    Argon2Params, GUARDIAN_KEY_INFO, GUARDIAN_KEY_SALT, KEK_CUSTOMER_SALT, KEK_SPLIT_SALT,
    MAX_ARGON2_LANES, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_PASSES, MAX_PBKDF2_ITERATIONS,
    MAX_VM_ID_LEN, MIN_ARGON2_MEMORY_KIB, MIN_PASSPHRASE_CHARS, MIN_PBKDF2_ITERATIONS,
    SEAL_VAULT_KDF, SEAL_VAULT_VERSION, SEAL_VAULT_VERSION_PBKDF2, SHARE_C_SALT, SealVaultFile,
    SealVaultHeader, UnlockedSealVault, VaultKdf, combine_kek, default_vault_path,
    generate_master_seed_and_mnemonic, master_seed_from_mnemonic, mnemonic_from_master_seed,
    validate_passphrase_for_seal,
};
pub use self::ws_session::{UnlockSessionOutcome, WsUnlockTarget, run_unlock_ws_session};

/// Computes the 48-byte SHA-384 digest of `bytes`.
#[must_use]
pub fn sha384_bytes(bytes: &[u8]) -> [u8; 48] {
    use sha2::{Digest as _, Sha384};
    Sha384::digest(bytes).into()
}
