//! The key derivation a seal vault's header names: PBKDF2-HMAC-SHA256 in a version-1 vault,
//! Argon2id (RFC 9106) in a version-2 one. Only version 2 is written.
//!
//! The header is read before anything authenticates it, so every cost it names is checked
//! against a floor and a cap here, before the derivation spends it.

use std::num::NonZeroU32;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use zeroize::Zeroizing;

use super::{
    MAX_PBKDF2_ITERATIONS, SEAL_VAULT_KDF, SEAL_VAULT_VERSION, SEAL_VAULT_VERSION_PBKDF2,
    SealVaultHeader,
};
use crate::error::{Error, Result};

/// Least Argon2id memory accepted, in KiB, in release builds: 19 MiB, the memory of a minimum
/// setting in OWASP's password storage advice (which pairs it with 2 passes).
#[cfg(not(test))]
pub const MIN_ARGON2_MEMORY_KIB: u32 = 19_456;
/// Least Argon2id memory accepted in unit tests, in KiB: 8 KiB for each of the most lanes.
#[cfg(test)]
pub const MIN_ARGON2_MEMORY_KIB: u32 = 64;

/// Most Argon2id memory accepted, in KiB (1 GiB). Arbitrary: far above what is written, and
/// small enough that a crafted header cannot exhaust a usual machine.
pub const MAX_ARGON2_MEMORY_KIB: u32 = 1024 * 1024;
/// Most Argon2id passes accepted. Arbitrary, to bound a crafted header's CPU work.
pub const MAX_ARGON2_PASSES: u32 = 16;
/// Most Argon2id lanes accepted. Arbitrary, as [`MAX_ARGON2_PASSES`] is.
pub const MAX_ARGON2_LANES: u32 = 8;

const RESTORE_HINT: &str = "restore a valid vault with `hippius compute seal restore`";

/// The Argon2id costs of a version-2 seal vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory, in KiB.
    pub memory_kib: u32,
    /// Passes over that memory.
    pub passes: u32,
    /// Lanes. `hippius` computes them one after another.
    pub lanes: u32,
}

impl Argon2Params {
    /// What a new vault is written with: 64 MiB, 3 passes, 1 lane (RFC 9106's second
    /// recommended setting, with 1 lane for its 4, since the lanes are not run in parallel).
    pub const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 1,
    };

    /// The header's `kdf` string, such as `argon2id$v=19$m=65536,t=3,p=1`.
    pub(super) fn kdf_string(self) -> String {
        let Self {
            memory_kib,
            passes,
            lanes,
        } = self;
        format!("argon2id$v=19$m={memory_kib},t={passes},p={lanes}")
    }

    /// The inverse of [`Self::kdf_string`], and only of it: another spelling of the same costs
    /// (a leading zero or `+`, another order) is refused.
    fn parse(kdf: &str) -> Option<Self> {
        let costs = kdf.strip_prefix("argon2id$v=19$m=")?;
        let (memory_kib, costs) = costs.split_once(",t=")?;
        let (passes, lanes) = costs.split_once(",p=")?;
        let params = Self {
            memory_kib: memory_kib.parse().ok()?,
            passes: passes.parse().ok()?,
            lanes: lanes.parse().ok()?,
        };
        (params.kdf_string() == kdf).then_some(params)
    }

    pub(super) fn check_bounds(self) -> Result<()> {
        let costs = [
            (
                "memory KiB",
                self.memory_kib,
                MIN_ARGON2_MEMORY_KIB,
                MAX_ARGON2_MEMORY_KIB,
            ),
            ("passes", self.passes, 1, MAX_ARGON2_PASSES),
            ("lanes", self.lanes, 1, MAX_ARGON2_LANES),
        ];
        for (name, value, min, max) in costs {
            if !(min..=max).contains(&value) {
                return Err(Error::usage(
                    format!("seal vault Argon2id {name} `{value}` is outside `{min}..={max}`"),
                    RESTORE_HINT,
                ));
            }
        }
        Ok(())
    }

    /// The key of `passphrase` under `salt`. The costs have passed [`Self::check_bounds`].
    fn derive(self, passphrase: &str, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32))
            .expect("costs within the vault's bounds are valid Argon2 parameters");
        let mut blocks = block_buffer(params.block_count())?;
        let mut key = Zeroizing::new([0_u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                passphrase.as_bytes(),
                salt,
                &mut *key,
                blocks.as_mut_slice(),
            )
            .expect("a 32-byte salt and key and a full block buffer are valid Argon2 inputs");
        Ok(key)
    }
}

/// `count` Argon2 blocks of 1 KiB, allocated here rather than by `argon2` so that they are
/// cleared after use and a machine without the memory gets an error rather than an abort.
fn block_buffer(count: usize) -> Result<Zeroizing<Vec<Block>>> {
    let mut blocks = Zeroizing::new(Vec::new());
    if blocks.try_reserve_exact(count).is_err() {
        return Err(Error::internal(format!(
            "cannot allocate the `{count}` KiB of memory the seal vault's Argon2id needs"
        )));
    }
    blocks.resize(count, Block::new());
    Ok(blocks)
}

/// The key derivation of one seal vault, as its header names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKdf {
    /// Version 1: PBKDF2-HMAC-SHA256.
    Pbkdf2 {
        /// Iteration count.
        iterations: NonZeroU32,
    },
    /// Version 2: Argon2id.
    Argon2id(Argon2Params),
}

impl VaultKdf {
    /// Reads the version, `kdf` and `pbkdf2_iterations` of `header`, and checks their bounds.
    /// The version is checked first, so a vault from a later `hippius` says to upgrade.
    pub(super) fn from_header(header: &SealVaultHeader, min_iterations: u32) -> Result<Self> {
        let unsupported_kdf = || {
            Error::usage(
                format!(
                    "unsupported seal vault KDF `{}` for version `{}`",
                    header.kdf, header.version
                ),
                RESTORE_HINT,
            )
        };
        let iterations = header.pbkdf2_iterations;
        match header.version {
            SEAL_VAULT_VERSION_PBKDF2 => {
                if header.kdf != SEAL_VAULT_KDF {
                    return Err(unsupported_kdf());
                }
                match NonZeroU32::new(iterations) {
                    Some(n) if (min_iterations..=MAX_PBKDF2_ITERATIONS).contains(&iterations) => {
                        Ok(Self::Pbkdf2 { iterations: n })
                    }
                    _ => Err(Error::usage(
                        format!(
                            "seal vault `pbkdf2_iterations` `{iterations}` is outside \
                             `{min_iterations}..={MAX_PBKDF2_ITERATIONS}`"
                        ),
                        RESTORE_HINT,
                    )),
                }
            }
            SEAL_VAULT_VERSION => {
                let Some(params) = Argon2Params::parse(&header.kdf) else {
                    return Err(unsupported_kdf());
                };
                if iterations != 0 {
                    return Err(Error::usage(
                        format!(
                            "seal vault `pbkdf2_iterations` `{iterations}` is not `0` in an \
                             Argon2id vault"
                        ),
                        RESTORE_HINT,
                    ));
                }
                params.check_bounds()?;
                Ok(Self::Argon2id(params))
            }
            version => Err(Error::usage(
                format!(
                    "unsupported seal vault version `{version}` (expected \
                     `{SEAL_VAULT_VERSION_PBKDF2}` or `{SEAL_VAULT_VERSION}`)"
                ),
                "upgrade `hippius` or restore the vault with `hippius compute seal restore`",
            )),
        }
    }

    /// The 32-byte AEAD key of `passphrase` under `salt`.
    pub(super) fn derive(self, passphrase: &str, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        match self {
            Self::Pbkdf2 { iterations } => {
                let mut key = Zeroizing::new([0_u8; 32]);
                pbkdf2::derive(
                    PBKDF2_HMAC_SHA256,
                    iterations,
                    salt,
                    passphrase.as_bytes(),
                    &mut *key,
                );
                Ok(key)
            }
            Self::Argon2id(params) => params.derive(passphrase, salt),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::hex;

    /// The expected keys come from OpenSSL 3, an independent Argon2id:
    /// `openssl kdf -keylen 32 -kdfopt pass:correct-horse-battery
    /// -kdfopt salt:0123456789abcdef0123456789abcdef -kdfopt iter:3 -kdfopt memcost:65536
    /// -kdfopt lanes:1 ARGON2ID` (and `memcost:19456 -kdfopt iter:1 -kdfopt lanes:8`).
    #[test]
    fn argon2id_known_answers() {
        let salt = *b"0123456789abcdef0123456789abcdef";
        let key =
            |params: Argon2Params| hex(&*params.derive("correct-horse-battery", &salt).unwrap());
        assert_eq!(
            key(Argon2Params::DEFAULT),
            "1675dda609603649ef4cbd2f7051184c99c6c2de3c8b2bd5270b9c2ec3139e90"
        );
        let eight_lanes = Argon2Params {
            memory_kib: 19 * 1024,
            passes: 1,
            lanes: 8,
        };
        assert_eq!(
            key(eight_lanes),
            "8b2e5f4290fd3ffec019902a31068e5a322a81d3d6a269aa07ca61ef73f236d2"
        );
    }

    /// A count no `Vec` can hold fails in the reservation, which allocates nothing.
    #[test]
    fn memory_that_cannot_be_had_is_an_error() {
        let err = block_buffer(usize::MAX).unwrap_err();
        assert_eq!(err.code(), crate::error::Code::Internal);
    }

    #[test]
    fn kdf_string_has_one_spelling() {
        assert_eq!(
            Argon2Params::DEFAULT.kdf_string(),
            "argon2id$v=19$m=65536,t=3,p=1"
        );
        assert_eq!(
            Argon2Params::parse("argon2id$v=19$m=65536,t=3,p=1"),
            Some(Argon2Params::DEFAULT)
        );
        for other in [
            "argon2id",
            "argon2i$v=19$m=65536,t=3,p=1",
            "argon2id$v=16$m=65536,t=3,p=1",
            "argon2id$v=19$m=065536,t=3,p=1",
            "argon2id$v=19$m=+65536,t=3,p=1",
            "argon2id$v=19$m=65536,p=1,t=3",
            "argon2id$v=19$m=65536,t=3",
            "argon2id$v=19$m=65536,t=3,p=1$",
            "argon2id$v=19$m=4294967296,t=3,p=1",
        ] {
            assert_eq!(Argon2Params::parse(other), None, "{other}");
        }
    }

    #[test]
    fn costs_outside_the_bounds_are_refused() {
        let ok = Argon2Params::DEFAULT;
        for bad in [
            Argon2Params {
                memory_kib: MIN_ARGON2_MEMORY_KIB - 1,
                ..ok
            },
            Argon2Params {
                memory_kib: MAX_ARGON2_MEMORY_KIB + 1,
                ..ok
            },
            Argon2Params { passes: 0, ..ok },
            Argon2Params {
                passes: MAX_ARGON2_PASSES + 1,
                ..ok
            },
            Argon2Params { lanes: 0, ..ok },
            Argon2Params {
                lanes: MAX_ARGON2_LANES + 1,
                ..ok
            },
        ] {
            assert!(bad.check_bounds().is_err(), "{bad:?}");
        }
        assert!(ok.check_bounds().is_ok());
    }
}
