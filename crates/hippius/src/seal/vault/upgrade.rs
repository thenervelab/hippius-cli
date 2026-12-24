//! Re-encrypting a version-1 (PBKDF2) seal vault under Argon2id once its passphrase has
//! opened it.
//!
//! The rewrite is best effort: whatever stops it, the vault still unlocks and the file on
//! disk is the old one or the new one. No copy of the old file is kept, since it would hold
//! the master seed under the old key derivation.

use std::path::Path;

use super::{
    Argon2Params, SEAL_VAULT_VERSION_PBKDF2, SealVaultFile, UnlockedSealVault, vault_guarded,
};
use crate::error::Result;
use crate::private_file::PrivateFile;

impl SealVaultFile {
    /// [`Self::decrypt`], then, for a version-1 vault, rewrites the file at `path` as version 2
    /// under the same passphrase. The `bool` says whether this call did so.
    ///
    /// The passphrase is not length-checked: it is the vault's own. The file is left alone when
    /// it no longer holds `self`, since another run or a restore may have replaced it while the
    /// passphrase was typed, and when it cannot be locked or written. Writes to disk, so a dry
    /// run calls [`Self::decrypt`] instead.
    ///
    /// # Errors
    ///
    /// Those of [`Self::decrypt`]. A failed rewrite is not an error.
    pub fn decrypt_and_upgrade(
        &self,
        path: &Path,
        passphrase: &str,
        min_iterations: u32,
    ) -> Result<(UnlockedSealVault, bool)> {
        let unlocked = self.decrypt(passphrase, min_iterations)?;
        let upgraded = self.header.version == SEAL_VAULT_VERSION_PBKDF2
            && self
                .reseal(path, passphrase, &unlocked, min_iterations)
                .unwrap_or(false);
        Ok((unlocked, upgraded))
    }

    fn reseal(
        &self,
        path: &Path,
        passphrase: &str,
        unlocked: &UnlockedSealVault,
        min_iterations: u32,
    ) -> Result<bool> {
        let Some(file) = PrivateFile::existing(path, vault_guarded())? else {
            return Ok(false);
        };
        let _lock = file.lock()?;
        let unchanged = file
            .read()?
            .is_some_and(|raw| serde_json::from_slice::<Self>(&raw).ok().as_ref() == Some(self));
        if !unchanged {
            return Ok(false);
        }
        // Before the two derivations, which a file that cannot be rewritten would repeat on
        // every unlock.
        file.check_writable()?;
        let next = Self::sealed(&unlocked.master_seed, passphrase, Argon2Params::DEFAULT)?;
        let reopened = next.decrypt(passphrase, min_iterations)?;
        let json = next.to_json();
        let same_key = reopened.guardian_pubkey_bytes() == unlocked.guardian_pubkey_bytes();
        // The write can fail after its rename, when the directory sync fails, so what the file
        // holds now says whether it was replaced, not what the write returned.
        let written = same_key.then(|| file.write(json.as_bytes()));
        drop(written);
        Ok(file.read()?.is_some_and(|now| *now == json.as_bytes()))
    }
}

#[cfg(test)]
mod tests;
