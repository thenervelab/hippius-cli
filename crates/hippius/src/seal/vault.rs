//! Local customer-held disk-key vault (`~/.config/hippius/seal_vault.json`, mode `0600` via
//! `PrivateFile`), 24-word BIP-39 English mnemonic backup/restore, and deterministic
//! `HKDF-SHA256` derivations of `guardian_sk`, `share_C(vm_id, share_c_version)`, and
//! `luks_keyslot_kek(vm_id, share_c_version)`.

#![forbid(unsafe_code)]

use std::fmt;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::app_verify::amd::ct_eq;
use crate::app_verify::owner::{decode_hex32_lower, is_valid_owner_public_key};
use crate::encode::hex;
use crate::error::{Error, Failure, Result};
use crate::private_file::{Guarded, NamedBy, PrivateFile};

use super::grammar::KeyMode;

/// Current schema version of `seal_vault.json`.
pub const SEAL_VAULT_VERSION: u32 = 1;

/// KDF identifier recorded in [`SealVaultHeader::kdf`].
pub const SEAL_VAULT_KDF: &str = "pbkdf2-hmac-sha256";

/// Default PBKDF2-HMAC-SHA256 iteration count for production vault encryption (`600_000`).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

/// Minimum PBKDF2-HMAC-SHA256 iterations accepted on vault open in release builds (`100_000`),
/// lowered to `1_000` in test builds so unit and e2e tests run quickly while still exercising
/// multi-round PBKDF2 and bound checks.
#[cfg(not(test))]
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
/// Minimum PBKDF2-HMAC-SHA256 iterations accepted in unit tests (`1_000`).
#[cfg(test)]
pub const MIN_PBKDF2_ITERATIONS: u32 = 1_000;

/// Upper bound on PBKDF2-HMAC-SHA256 iterations accepted from an unauthenticated vault header
/// (`10_000_000`), preventing a crafted file from triggering unbounded CPU work.
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Minimum passphrase length in bytes (`8`).
pub const MIN_PASSPHRASE_BYTES: usize = 8;

/// HKDF-SHA256 salt for deriving the Ed25519 guardian identity seed `guardian_sk`.
pub const GUARDIAN_KEY_SALT: &[u8] = b"hippius-seal-gk-v1";
/// HKDF-SHA256 info for deriving `guardian_sk`.
pub const GUARDIAN_KEY_INFO: &[u8] = b"guardian-ed25519";

/// HKDF-SHA256 salt for deriving `share_C(vm_id, share_c_version)`.
pub const SHARE_C_SALT: &[u8] = b"hippius-seal-share-c-v1";

/// HKDF-SHA256 salt for M1 (`split`) KEK combination (`hippius_types::guardian::KEK_SPLIT_SALT`).
pub const KEK_SPLIT_SALT: &[u8] = b"hippius-kek-split-v1";
/// HKDF-SHA256 salt for M2 (`customer`) KEK derivation (`hippius_types::guardian::KEK_CUSTOMER_SALT`).
pub const KEK_CUSTOMER_SALT: &[u8] = b"hippius-kek-customer-v1";

/// Maximum `vm_id` byte length accepted by guardian key derivations (`256`).
pub const MAX_VM_ID_LEN: usize = 256;

/// Returns the default path of the encrypted local seal vault:
/// `$HOME/.config/hippius/seal_vault.json`.
///
/// # Errors
///
/// Returns a `usage` error if `HOME` is unset or empty.
pub fn default_vault_path(home: Option<PathBuf>) -> Result<PathBuf> {
    match home.filter(|h| !h.as_os_str().is_empty()) {
        Some(home) => Ok(home.join(".config").join("hippius").join("seal_vault.json")),
        None => Err(Error::usage(
            "`HOME` is not set, so the seal vault has no default path",
            "set `HOME` to a private home directory before running `hippius compute seal`",
        )),
    }
}

fn vault_guarded() -> Guarded {
    Guarded {
        what: "the seal vault file",
        holds: "an encrypted master seed",
        included: Some("the encrypted seal master seed"),
        named_by: NamedBy::Variable("HOME"),
    }
}

/// Unencrypted authenticated header of `seal_vault.json` (bound as ChaCha20-Poly1305 AAD).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealVaultHeader {
    /// Schema version (`1`).
    pub version: u32,
    /// 64 lowercase hex digits of the derived Ed25519 `guardian_pubkey`.
    pub guardian_pubkey: String,
    /// KDF identifier (`"pbkdf2-hmac-sha256"`).
    pub kdf: String,
    /// PBKDF2-HMAC-SHA256 iteration count.
    pub pbkdf2_iterations: u32,
    /// 64 lowercase hex digits of the 32-byte random PBKDF2 salt.
    pub salt_hex: String,
}

/// On-disk JSON structure of `~/.config/hippius/seal_vault.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealVaultFile {
    /// Authenticated cleartext header (inspected without passphrase by `status` and `vms create --sealed`).
    pub header: SealVaultHeader,
    /// 24 lowercase hex digits of the 12-byte ChaCha20-Poly1305 random nonce.
    pub nonce_hex: String,
    /// 96 lowercase hex digits of the 48-byte ciphertext (32-byte master seed + 16-byte tag).
    pub ciphertext_hex: String,
}

fn decode_hex_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0_u8; N];
    for (dst, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

impl SealVaultHeader {
    /// Validates all header fields and returns the decoded 32-byte PBKDF2 salt and expected
    /// 32-byte `guardian_pubkey`.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `version`, `kdf`, `pbkdf2_iterations`, `guardian_pubkey`, or
    /// `salt_hex` is malformed or out of bounds.
    pub fn validate(&self, min_iterations: u32) -> Result<([u8; 32], [u8; 32])> {
        if self.version != SEAL_VAULT_VERSION {
            return Err(Error::usage(
                format!(
                    "unsupported seal vault version `{}` (expected `{SEAL_VAULT_VERSION}`)",
                    self.version
                ),
                "upgrade `hippius` or restore the vault with `hippius compute seal restore`",
            ));
        }
        if self.kdf != SEAL_VAULT_KDF {
            return Err(Error::usage(
                format!(
                    "unsupported seal vault KDF `{}` (expected `{SEAL_VAULT_KDF}`)",
                    self.kdf
                ),
                "restore a valid vault with `hippius compute seal restore`",
            ));
        }
        if self.pbkdf2_iterations < min_iterations || self.pbkdf2_iterations > MAX_PBKDF2_ITERATIONS
        {
            return Err(Error::usage(
                format!(
                    "seal vault `pbkdf2_iterations` `{}` is outside `{min_iterations}..={MAX_PBKDF2_ITERATIONS}`",
                    self.pbkdf2_iterations
                ),
                "restore a valid vault with `hippius compute seal restore`",
            ));
        }
        let Some(pk) = decode_hex32_lower(&self.guardian_pubkey) else {
            return Err(Error::usage(
                "seal vault `guardian_pubkey` is not 64 lowercase hexadecimal characters",
                "restore a valid vault with `hippius compute seal restore`",
            ));
        };
        if !is_valid_owner_public_key(&pk) || VerifyingKey::from_bytes(&pk).is_err() {
            return Err(Error::usage(
                "seal vault `guardian_pubkey` is not a valid Ed25519 public key",
                "restore a valid vault with `hippius compute seal restore`",
            ));
        }
        let Some(salt) = decode_hex32_lower(&self.salt_hex) else {
            return Err(Error::usage(
                "seal vault `salt_hex` is not 64 lowercase hexadecimal characters",
                "restore a valid vault with `hippius compute seal restore`",
            ));
        };
        Ok((salt, pk))
    }

    fn canonical_aad(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("SealVaultHeader always serializes to JSON")
    }
}

impl SealVaultFile {
    /// Reads and validates the cleartext header of `path` (if the file exists) without asking for
    /// the passphrase. Returns `Ok(None)` when `path` does not exist yet.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `path` has unsafe permissions, is malformed JSON, or fails
    /// header validation.
    pub fn read_optional(path: &Path) -> Result<Option<Self>> {
        Self::read_optional_with_min(path, MIN_PBKDF2_ITERATIONS)
    }

    /// Variant of [`Self::read_optional`] with an explicit minimum PBKDF2 iteration floor.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `path` has unsafe permissions, is malformed JSON, or fails
    /// header validation.
    pub fn read_optional_with_min(path: &Path, min_iterations: u32) -> Result<Option<Self>> {
        let Some(raw) = PrivateFile::load(path, vault_guarded())? else {
            return Ok(None);
        };
        let parsed: Self = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(err) => {
                return Err(Error::usage(
                    format!("malformed seal vault `{}`: `{err}`", path.display()),
                    "restore the 24-word recovery phrase into a fresh vault with `hippius compute seal restore`",
                ));
            }
        };
        parsed.header.validate(min_iterations)?;
        if decode_hex_exact::<12>(&parsed.nonce_hex).is_none() {
            return Err(Error::usage(
                "seal vault `nonce_hex` is not 24 lowercase hexadecimal characters",
                "restore a valid vault with `hippius compute seal restore`",
            ));
        }
        if decode_hex_exact::<48>(&parsed.ciphertext_hex).is_none() {
            return Err(Error::usage(
                "seal vault `ciphertext_hex` is not 96 lowercase hexadecimal characters",
                "restore a valid vault with `hippius compute seal restore`",
            ));
        }
        Ok(Some(parsed))
    }

    /// Encrypts `master_seed` under `passphrase` with `iterations` of PBKDF2-HMAC-SHA256 +
    /// ChaCha20-Poly1305 and writes it exclusively to `path` (`0600`), refusing to overwrite an
    /// existing vault.
    ///
    /// # Errors
    ///
    /// Returns a `conflict` error if a vault already exists at `path`, a `usage` error if
    /// `passphrase` is shorter than [`MIN_PASSPHRASE_BYTES`] or `iterations` is out of bounds, or
    /// an `internal` error if randomness or file persistence fails.
    pub fn create_exclusive(
        path: &Path,
        master_seed: &[u8; 32],
        passphrase: &str,
        iterations: u32,
    ) -> Result<Self> {
        validate_passphrase_for_seal(passphrase)?;
        if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
            return Err(Error::usage(
                format!(
                    "`pbkdf2_iterations` `{iterations}` is outside `{MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS}`"
                ),
                "use a PBKDF2 iteration count within the supported bounds",
            ));
        }
        let mut salt = [0_u8; 32];
        let mut nonce = [0_u8; 12];
        fill_random(&mut salt)?;
        fill_random(&mut nonce)?;
        let vault_obj =
            Self::seal_with_salt_and_nonce(master_seed, passphrase, iterations, &salt, &nonce);

        let file = PrivateFile::ensure(path, vault_guarded())?;
        let _lock = file.lock()?;
        if file.read()?.is_some() {
            return Err(Error::new(
                Failure::Conflict,
                format!(
                    "a seal vault already exists at `{}`, and `hippius` never overwrites an existing \
                     vault",
                    path.display()
                ),
            )
            .with_hint(
                "run `hippius compute seal status` to inspect the active vault, or move the file \
                 aside only after verifying the 24-word recovery phrase with `hippius compute seal \
                 backup-check`",
            ));
        }
        let mut json = serde_json::to_string_pretty(&vault_obj)
            .expect("SealVaultFile always serializes to JSON");
        json.push('\n');
        file.write(json.as_bytes())?;
        Ok(vault_obj)
    }

    fn seal_with_salt_and_nonce(
        master_seed: &[u8; 32],
        passphrase: &str,
        iterations: u32,
        salt: &[u8; 32],
        nonce: &[u8; 12],
    ) -> Self {
        let unlocked = UnlockedSealVault::from_master_seed(*master_seed);
        let header = SealVaultHeader {
            version: SEAL_VAULT_VERSION,
            guardian_pubkey: unlocked.guardian_pubkey_hex(),
            kdf: SEAL_VAULT_KDF.to_owned(),
            pbkdf2_iterations: iterations,
            salt_hex: hex(salt),
        };
        let aad = header.canonical_aad();
        let key = derive_vault_aead_key(passphrase, salt, iterations);
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*key)
            .expect("32-byte ChaCha20-Poly1305 key is always valid");
        let aead = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(Vec::with_capacity(48));
        buf.extend_from_slice(master_seed);
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(&aad),
            &mut *buf,
        )
        .expect("ChaCha20-Poly1305 seal of 32-byte master seed cannot fail");
        Self {
            header,
            nonce_hex: hex(nonce),
            ciphertext_hex: hex(&buf),
        }
    }

    /// Opens and authenticates `path` using `passphrase`, returning the unlocked in-memory vault.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `path` does not exist or has unsafe permissions, or a
    /// `validation` / `auth` error if the passphrase is wrong or the file was tampered with.
    pub fn unlock(path: &Path, passphrase: &str) -> Result<UnlockedSealVault> {
        Self::unlock_with_min(path, passphrase, MIN_PBKDF2_ITERATIONS)
    }

    /// Variant of [`Self::unlock`] with an explicit minimum PBKDF2 iteration floor.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `path` does not exist or fails header validation, or an `auth`
    /// error if decryption or `guardian_pubkey` verification fails.
    pub fn unlock_with_min(
        path: &Path,
        passphrase: &str,
        min_iterations: u32,
    ) -> Result<UnlockedSealVault> {
        let Some(stored) = Self::read_optional_with_min(path, min_iterations)? else {
            return Err(Error::usage(
                format!("the seal vault `{}` does not exist", path.display()),
                "run `hippius compute seal init --mnemonic-out <path>` to create a new vault, or `hippius compute seal \
                 restore` to recover from the 24-word phrase",
            ));
        };
        stored.decrypt(passphrase, min_iterations)
    }

    /// Decrypts an already-loaded [`SealVaultFile`] in memory using `passphrase`.
    ///
    /// # Errors
    ///
    /// Returns an `auth` error if the passphrase is wrong or the ciphertext/header was modified.
    pub fn decrypt(&self, passphrase: &str, min_iterations: u32) -> Result<UnlockedSealVault> {
        let (salt, expected_pk) = self.header.validate(min_iterations)?;
        let Some(nonce) = decode_hex_exact::<12>(&self.nonce_hex) else {
            return Err(Error::usage(
                "seal vault `nonce_hex` is not 24 lowercase hexadecimal characters",
                "restore a valid vault with `hippius compute seal restore`",
            ));
        };
        let Some(ct) = decode_hex_exact::<48>(&self.ciphertext_hex) else {
            return Err(Error::usage(
                "seal vault `ciphertext_hex` is not 96 lowercase hexadecimal characters",
                "restore a valid vault with `hippius compute seal restore`",
            ));
        };
        let aad = self.header.canonical_aad();
        let key = derive_vault_aead_key(passphrase, &salt, self.header.pbkdf2_iterations);
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*key)
            .expect("32-byte ChaCha20-Poly1305 key is always valid");
        let aead = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(ct.to_vec());
        let Ok(pt) = aead.open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut buf,
        ) else {
            return Err(Error::new(
                Failure::Auth,
                "cannot unlock the seal vault: wrong passphrase or modified vault file",
            )
            .with_hint(
                "enter the vault passphrase chosen during `hippius compute seal init`, or recover \
                 from the 24-word BIP-39 phrase with `hippius compute seal restore`",
            ));
        };
        let mut seed = Zeroizing::new([0_u8; 32]);
        seed.copy_from_slice(pt);
        let unlocked = UnlockedSealVault::from_master_seed(*seed);
        if !ct_eq(&unlocked.guardian_pubkey_bytes(), &expected_pk) {
            return Err(Error::new(
                Failure::Validation,
                "decrypted seal vault seed does not match the header `guardian_pubkey`",
            ));
        }
        Ok(unlocked)
    }
}

/// Validates a new passphrase before encrypting a seal vault (`>= 8` bytes, non-whitespace, no
/// control characters).
///
/// # Errors
///
/// Returns a `usage` error if `passphrase` is shorter than [`MIN_PASSPHRASE_BYTES`] or holds
/// control characters.
pub fn validate_passphrase_for_seal(passphrase: &str) -> Result<()> {
    if passphrase.len() < MIN_PASSPHRASE_BYTES || passphrase.trim().is_empty() {
        return Err(Error::usage(
            format!(
                "the seal vault passphrase must be at least `{MIN_PASSPHRASE_BYTES}` bytes and \
                 not blank"
            ),
            "choose a strong passphrase of at least 8 characters",
        ));
    }
    if passphrase.chars().any(char::is_control) {
        return Err(Error::usage(
            "the seal vault passphrase cannot contain control characters",
            "pass a single-line passphrase without control characters",
        ));
    }
    Ok(())
}

fn derive_vault_aead_key(
    passphrase: &str,
    salt: &[u8; 32],
    iterations: u32,
) -> Zeroizing<[u8; 32]> {
    let nz = NonZeroU32::new(iterations).expect("validated iterations >= 1");
    let mut key = Zeroizing::new([0_u8; 32]);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        nz,
        salt,
        passphrase.as_bytes(),
        &mut *key,
    );
    key
}

fn fill_random(dest: &mut [u8]) -> Result<()> {
    fill_random_with(dest, &mut getrandom::getrandom)
}

fn fill_random_with(
    dest: &mut [u8],
    rng: &mut dyn FnMut(&mut [u8]) -> std::result::Result<(), getrandom::Error>,
) -> Result<()> {
    match rng(dest) {
        Ok(()) => Ok(()),
        Err(err) => Err(Error::internal(format!("the OS CSPRNG failed: `{err}`"))),
    }
}

/// Generates a fresh random 32-byte master seed and its 24-word English BIP-39 mnemonic.
///
/// # Errors
///
/// Returns an `internal` error if OS CSPRNG fails.
pub fn generate_master_seed_and_mnemonic() -> Result<(Zeroizing<[u8; 32]>, Zeroizing<String>)> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    fill_random(&mut *seed)?;
    let phrase = mnemonic_from_master_seed(&seed);
    Ok((seed, phrase))
}

/// Encodes a 32-byte `master_seed` as its 24-word English BIP-39 mnemonic string.
pub fn mnemonic_from_master_seed(master_seed: &[u8; 32]) -> Zeroizing<String> {
    let mnemonic = Mnemonic::from_entropy(master_seed)
        .expect("32 bytes is always valid 24-word BIP-39 entropy");
    Zeroizing::new(mnemonic.to_string())
}

/// Parses and validates a 24-word English BIP-39 recovery phrase into its 32-byte `master_seed`.
///
/// Never echoes any word of `phrase` in error messages.
///
/// # Errors
///
/// Returns a `usage` error if `phrase` does not consist of 24 valid English BIP-39 words with a
/// valid checksum.
pub fn master_seed_from_mnemonic(phrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    let normalized = Zeroizing::new(phrase.nfkd().collect::<String>());
    let words: Vec<&str> = normalized.split_whitespace().collect();
    if words.len() != 24 {
        return Err(Error::usage(
            format!(
                "a seal recovery phrase has 24 BIP-39 words, and `{}` words were given",
                words.len()
            ),
            "provide the exact 24 English BIP-39 words `hippius compute seal init` wrote to its `--mnemonic-out` file",
        ));
    }
    let joined = Zeroizing::new(words.join(" "));
    let Ok(mnemonic) = Mnemonic::parse_in(Language::English, &*joined) else {
        return Err(Error::usage(
            "the 24-word seal recovery phrase failed BIP-39 English word or checksum validation",
            "check the spelling and order of all 24 words from the `hippius compute seal init` backup",
        ));
    };
    let (mut entropy, len) = mnemonic.to_entropy_array();
    debug_assert_eq!(len, 32);
    let mut seed = Zeroizing::new([0_u8; 32]);
    seed.copy_from_slice(&entropy[..32]);
    entropy.zeroize();
    Ok(seed)
}

fn hkdf_sha256_32(salt_bytes: &[u8], ikm: &[u8], info_parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let prk = salt.extract(ikm);
    let okm = prk
        .expand(info_parts, HkdfLen32)
        .expect("32-byte HKDF-SHA256 expand never exceeds 255 * 32");
    let mut out = Zeroizing::new([0_u8; 32]);
    okm.fill(&mut *out)
        .expect("32-byte HKDF-SHA256 buffer matches HkdfLen32");
    out
}

struct HkdfLen32;

impl ring::hkdf::KeyType for HkdfLen32 {
    fn len(&self) -> usize {
        32
    }
}

fn check_vm_id_bounds(vm_id: &str) -> Result<u16> {
    if vm_id.is_empty() || vm_id.len() > MAX_VM_ID_LEN {
        return Err(Error::usage(
            "`vm_id` must be 1 to 256 bytes",
            "pass a valid VM id from `hippius compute vms list`",
        ));
    }
    Ok(u16::try_from(vm_id.len()).expect("MAX_VM_ID_LEN (256) fits u16"))
}

/// Derives the 32-byte LUKS2 keyslot KEK from `share_h` and/or `share_c`, matching
/// `hippius_types::guardian::combine_kek` byte-for-byte across M0 (`hippius`), M1 (`split`), and
/// M2 (`customer`).
///
/// # Errors
///
/// Returns a `usage` error if `vm_id` is empty/over 256 bytes (in M1/M2) or if the supplied shares
/// do not match `mode`.
pub fn combine_kek(
    mode: KeyMode,
    share_h: Option<&[u8; 32]>,
    share_c: Option<&[u8; 32]>,
    vm_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    match (mode, share_h, share_c) {
        (KeyMode::Hippius, Some(h), None) => Ok(Zeroizing::new(*h)),
        (KeyMode::Split, Some(h), Some(c)) => {
            let len_be = check_vm_id_bounds(vm_id)?.to_be_bytes();
            let mut ikm = Zeroizing::new([0_u8; 64]);
            ikm[..32].copy_from_slice(h);
            ikm[32..].copy_from_slice(c);
            Ok(hkdf_sha256_32(
                KEK_SPLIT_SALT,
                &ikm[..],
                &[&len_be, vm_id.as_bytes()],
            ))
        }
        (KeyMode::Customer, None, Some(c)) => {
            let len_be = check_vm_id_bounds(vm_id)?.to_be_bytes();
            Ok(hkdf_sha256_32(
                KEK_CUSTOMER_SALT,
                c,
                &[&len_be, vm_id.as_bytes()],
            ))
        }
        _ => Err(Error::usage(
            format!(
                "shares provided to `combine_kek` do not match key mode `{}`",
                mode.as_wire()
            ),
            "supply `share_c` alone for `customer` mode, or both `share_h` and `share_c` for `split` mode",
        )),
    }
}

/// Unlocked in-memory customer seal vault holding the zeroized 32-byte `master_seed` and derived
/// Ed25519 guardian identity key `GK`.
///
/// `Debug` prints only the public `guardian_pubkey` hex.
pub struct UnlockedSealVault {
    master_seed: Zeroizing<[u8; 32]>,
    guardian_signing_key: SigningKey,
}

impl fmt::Debug for UnlockedSealVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedSealVault")
            .field("guardian_pubkey", &self.guardian_pubkey_hex())
            .finish_non_exhaustive()
    }
}

impl UnlockedSealVault {
    /// Derives the guardian signing key `GK` from `master_seed`:
    /// `HKDF-SHA256(salt = b"hippius-seal-gk-v1", ikm = master_seed, info = b"guardian-ed25519")`.
    pub fn from_master_seed(master_seed: [u8; 32]) -> Self {
        let seed = Zeroizing::new(master_seed);
        let gk_seed = hkdf_sha256_32(GUARDIAN_KEY_SALT, &*seed, &[GUARDIAN_KEY_INFO]);
        let guardian_signing_key = SigningKey::from_bytes(&gk_seed);
        Self {
            master_seed: seed,
            guardian_signing_key,
        }
    }

    /// Raw 32-byte Ed25519 guardian public key (`GK.public`).
    pub fn guardian_pubkey_bytes(&self) -> [u8; 32] {
        self.guardian_signing_key.verifying_key().to_bytes()
    }

    /// 64 lowercase hex digits of the Ed25519 guardian public key (`hippius.guardian_pk`).
    pub fn guardian_pubkey_hex(&self) -> String {
        hex(&self.guardian_pubkey_bytes())
    }

    /// Signs `domain || body` with the Ed25519 guardian identity key `GK`.
    pub fn sign_with_domain(&self, domain: &[u8], body: &[u8]) -> [u8; 64] {
        let mut input = Vec::with_capacity(domain.len() + body.len());
        input.extend_from_slice(domain);
        input.extend_from_slice(body);
        self.guardian_signing_key.sign(&input).to_bytes()
    }

    /// Deterministically derives `share_C(vm_id, share_c_version)` (32 bytes):
    /// `HKDF-SHA256(salt = b"hippius-seal-share-c-v1", ikm = master_seed, info = u16be(len) || vm_id || u32be(share_c_version))`.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `vm_id` is empty/over 256 bytes or `share_c_version == 0`.
    pub fn derive_share_c(&self, vm_id: &str, share_c_version: u32) -> Result<Zeroizing<[u8; 32]>> {
        if share_c_version == 0 {
            return Err(Error::usage(
                "`share_c_version` must be at least `1`",
                "pass `--share-version 1` (or the version recorded in the volume's LUKS2 token)",
            ));
        }
        let len_be = check_vm_id_bounds(vm_id)?.to_be_bytes();
        let ver_be = share_c_version.to_be_bytes();
        Ok(hkdf_sha256_32(
            SHARE_C_SALT,
            &*self.master_seed,
            &[&len_be, vm_id.as_bytes(), &ver_be],
        ))
    }

    /// Derives the M2 (`customer` mode) 32-byte LUKS2 keyslot KEK for `(vm_id, share_c_version)`:
    /// `HKDF-SHA256(salt = b"hippius-kek-customer-v1", ikm = share_C, info = u16be(len) || vm_id)`.
    ///
    /// # Errors
    ///
    /// Returns a `usage` error if `vm_id` is empty/over 256 bytes or `share_c_version == 0`.
    pub fn derive_luks_keyslot_kek(
        &self,
        vm_id: &str,
        share_c_version: u32,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let share_c = self.derive_share_c(vm_id, share_c_version)?;
        combine_kek(KeyMode::Customer, None, Some(&share_c), vm_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;

    const TEST_ITERS: u32 = 1_000;

    #[test]
    fn combine_kek_matches_hippius_compute_frozen_kat_vectors() {
        let share_h: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let share_c: [u8; 32] = std::array::from_fn(|i| 0xa0 + u8::try_from(i).unwrap());
        let vm_id = "vm-kat-kek-01";

        let m0 = combine_kek(KeyMode::Hippius, Some(&share_h), None, "").unwrap();
        assert_eq!(*m0, share_h);

        let m1 = combine_kek(KeyMode::Split, Some(&share_h), Some(&share_c), vm_id).unwrap();
        assert_eq!(
            hex(&*m1),
            "00f85e62c082cbc12fae9469acef40f60643eac3e40a2719c8d004276a70c9bb"
        );

        let m2 = combine_kek(KeyMode::Customer, None, Some(&share_c), vm_id).unwrap();
        assert_eq!(
            hex(&*m2),
            "da3400f63de565d42a261b34faf1279b9351cb2e31e11ec3df3476bdf74032b7"
        );

        // Wrong share combinations and bad vm_ids fail closed.
        assert!(combine_kek(KeyMode::Customer, Some(&share_h), Some(&share_c), vm_id).is_err());
        assert!(combine_kek(KeyMode::Split, None, Some(&share_c), vm_id).is_err());
        assert!(combine_kek(KeyMode::Customer, None, Some(&share_c), "").is_err());
        let too_long = "v".repeat(MAX_VM_ID_LEN + 1);
        assert!(combine_kek(KeyMode::Customer, None, Some(&share_c), &too_long).is_err());
    }

    #[test]
    fn mnemonic_vault_roundtrip_tamper_and_derivations() {
        let custom_err = getrandom::Error::from(
            std::num::NonZeroU32::new(getrandom::Error::CUSTOM_START).unwrap(),
        );
        let mut dummy = [0_u8; 4];
        assert!(fill_random_with(&mut dummy, &mut |_| Err(custom_err)).is_err());

        assert!(default_vault_path(None).is_err());
        assert!(default_vault_path(Some(PathBuf::new())).is_err());
        let dir = std::env::temp_dir().join(format!("hippius-seal-vault-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let vault_path = default_vault_path(Some(dir.clone())).unwrap();
        assert!(SealVaultFile::read_optional(&vault_path).unwrap().is_none());
        assert!(SealVaultFile::unlock(&vault_path, "correct-horse-battery").is_err());

        let (seed, phrase) = generate_master_seed_and_mnemonic().unwrap();
        let recovered_seed = master_seed_from_mnemonic(&phrase).unwrap();
        assert_eq!(*seed, *recovered_seed);

        // Bad phrases are rejected without echoing secret words.
        assert!(master_seed_from_mnemonic("abandon abandon").is_err());
        let fixed_phrase = mnemonic_from_master_seed(&[0x42; 32]);
        let mut bad_words: Vec<&str> = fixed_phrase.split_whitespace().collect();
        bad_words[23] = "abandon";
        let bad_phrase = bad_words.join(" ");
        let err = master_seed_from_mnemonic(&bad_phrase).unwrap_err();
        assert_eq!(err.code(), Code::Usage);

        // Passphrase & iteration bounds.
        assert!(validate_passphrase_for_seal("short").is_err());
        assert!(validate_passphrase_for_seal("        ").is_err());
        assert!(validate_passphrase_for_seal("bad\npassphrase").is_err());
        assert!(SealVaultFile::create_exclusive(&vault_path, &seed, "correct-horse", 10).is_err());

        let created =
            SealVaultFile::create_exclusive(&vault_path, &seed, "correct-horse", TEST_ITERS)
                .unwrap();
        // Refuses overwrite.
        let dup = SealVaultFile::create_exclusive(&vault_path, &seed, "correct-horse", TEST_ITERS)
            .unwrap_err();
        assert_eq!(dup.code(), Code::Conflict);

        // Header inspection without passphrase.
        let loaded = SealVaultFile::read_optional(&vault_path).unwrap().unwrap();
        assert_eq!(loaded, created);

        // Wrong passphrase fails with Auth.
        let wrong = SealVaultFile::unlock(&vault_path, "wrong-passphrase").unwrap_err();
        assert_eq!(wrong.code(), Code::Auth);

        // Correct passphrase unlocks and derives deterministic keys.
        let unlocked = SealVaultFile::unlock(&vault_path, "correct-horse").unwrap();
        let dbg = format!("{unlocked:?}");
        assert!(dbg.contains(&created.header.guardian_pubkey));
        assert!(!dbg.contains(&hex(&*seed)));

        assert!(unlocked.derive_share_c("vm-1", 0).is_err());
        let s1 = unlocked.derive_share_c("vm-1", 1).unwrap();
        let s2 = unlocked.derive_share_c("vm-1", 2).unwrap();
        let s_other = unlocked.derive_share_c("vm-2", 1).unwrap();
        assert_ne!(*s1, *s2);
        assert_ne!(*s1, *s_other);

        let kek = unlocked.derive_luks_keyslot_kek("vm-1", 1).unwrap();
        let want_kek = combine_kek(KeyMode::Customer, None, Some(&s1), "vm-1").unwrap();
        assert_eq!(*kek, *want_kek);

        // Tampered header AAD and malformed fields are rejected.
        let mut tampered_aad = loaded.clone();
        tampered_aad.header.pbkdf2_iterations = TEST_ITERS + 1;
        assert!(tampered_aad.decrypt("correct-horse", TEST_ITERS).is_err());

        let mut bad_iter = loaded.clone();
        bad_iter.header.pbkdf2_iterations = 1;
        assert!(bad_iter.header.validate(TEST_ITERS).is_err());

        let mut bad_ver = loaded.clone();
        bad_ver.header.version = 2;
        assert!(bad_ver.header.validate(TEST_ITERS).is_err());

        let mut bad_kdf = loaded.clone();
        bad_kdf.header.kdf = "argon2id".to_owned();
        assert!(bad_kdf.header.validate(TEST_ITERS).is_err());

        let mut bad_pk_hex = loaded.clone();
        bad_pk_hex.header.guardian_pubkey = "zz".to_owned();
        assert!(bad_pk_hex.header.validate(TEST_ITERS).is_err());

        verify_vault_corruption_and_forged_pubkey(&vault_path, &created, &seed, loaded);
        drop(std::fs::remove_dir_all(&dir));
    }

    fn verify_vault_corruption_and_forged_pubkey(
        vault_path: &Path,
        created: &SealVaultFile,
        seed: &[u8; 32],
        loaded: SealVaultFile,
    ) {
        // Identity / weak Ed25519 point `[1, 0, ..., 0]` rejected by `is_valid_owner_public_key`.
        let mut weak_point = [0_u8; 32];
        weak_point[0] = 1;
        let mut bad_pk_pt = loaded.clone();
        bad_pk_pt.header.guardian_pubkey = hex(&weak_point);
        assert!(bad_pk_pt.header.validate(TEST_ITERS).is_err());

        let mut bad_salt = loaded.clone();
        bad_salt.header.salt_hex = "00".to_owned();
        assert!(bad_salt.header.validate(TEST_ITERS).is_err());

        let mut bad_nonce = loaded.clone();
        bad_nonce.nonce_hex = "00".to_owned();
        assert!(bad_nonce.decrypt("correct-horse", TEST_ITERS).is_err());

        let mut bad_ct = loaded;
        bad_ct.ciphertext_hex = "00".to_owned();
        assert!(bad_ct.decrypt("correct-horse", TEST_ITERS).is_err());

        for raw in [
            b"{not-json".as_slice(),
            format!(
                r#"{{"header":{},"nonce_hex":"00","ciphertext_hex":"{}"}}"#,
                serde_json::to_string(&created.header).unwrap(),
                created.ciphertext_hex
            )
            .as_bytes(),
            format!(
                r#"{{"header":{},"nonce_hex":"{}","ciphertext_hex":"00"}}"#,
                serde_json::to_string(&created.header).unwrap(),
                created.nonce_hex
            )
            .as_bytes(),
        ] {
            let f = PrivateFile::ensure(vault_path, vault_guarded()).unwrap();
            let _l = f.lock().unwrap();
            f.write(raw).unwrap();
            assert!(SealVaultFile::read_optional(vault_path).is_err());
        }

        let other_unlocked = UnlockedSealVault::from_master_seed([0x99; 32]);
        let mismatched_header = SealVaultHeader {
            version: SEAL_VAULT_VERSION,
            guardian_pubkey: other_unlocked.guardian_pubkey_hex(),
            kdf: SEAL_VAULT_KDF.to_owned(),
            pbkdf2_iterations: TEST_ITERS,
            salt_hex: hex(&[0x11; 32]),
        };
        let aad = mismatched_header.canonical_aad();
        let k = derive_vault_aead_key("correct-horse", &[0x11; 32], TEST_ITERS);
        let aead = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &*k).unwrap());
        let mut ct_buf = seed.to_vec();
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0x22; 12]),
            Aad::from(&aad),
            &mut ct_buf,
        )
        .unwrap();
        let forged = SealVaultFile {
            header: mismatched_header,
            nonce_hex: hex(&[0x22; 12]),
            ciphertext_hex: hex(&ct_buf),
        };
        assert_eq!(
            forged
                .decrypt("correct-horse", TEST_ITERS)
                .unwrap_err()
                .code(),
            Code::Validation
        );
    }
}
