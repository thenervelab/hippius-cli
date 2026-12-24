use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::*;
use crate::error::Code;
use crate::seal::vault::{MIN_PBKDF2_ITERATIONS, SEAL_VAULT_KDF, SEAL_VAULT_VERSION};

/// A version-1 vault `hippius` 0.33.0 wrote: `seal restore` of the phrase of 23 times
/// `abandon` and then `art`, under [`V1_PASSPHRASE`]. Nothing writes this version any more.
const V1_FIXTURE: &str = include_str!("../testdata/seal_vault_v1.json");
/// Eight bytes, the old minimum: shorter than a new passphrase may be.
const V1_PASSPHRASE: &str = "pass-v1!";

/// A home holding the fixture, removed on drop, its directory made writable again first.
struct VaultDir(PathBuf);

impl VaultDir {
    fn with_fixture(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hippius-seal-{name}-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let this = Self(dir);
        fs::write(this.path(), V1_FIXTURE).unwrap();
        fs::set_permissions(this.path(), fs::Permissions::from_mode(0o600)).unwrap();
        this
    }

    fn path(&self) -> PathBuf {
        self.0.join("seal_vault.json")
    }

    fn load(&self) -> SealVaultFile {
        SealVaultFile::read_optional(&self.path()).unwrap().unwrap()
    }

    fn text(&self) -> String {
        fs::read_to_string(self.path()).unwrap()
    }

    fn upgrade(&self, stored: &SealVaultFile, passphrase: &str) -> Result<(String, bool)> {
        stored
            .decrypt_and_upgrade(&self.path(), passphrase, MIN_PBKDF2_ITERATIONS)
            .map(|(vault, upgraded)| (vault.guardian_pubkey_hex(), upgraded))
    }
}

impl Drop for VaultDir {
    fn drop(&mut self) {
        drop(fs::set_permissions(
            &self.0,
            fs::Permissions::from_mode(0o700),
        ));
        drop(fs::remove_dir_all(&self.0));
    }
}

#[test]
fn a_version_1_vault_opens_and_is_upgraded_once() {
    let dir = VaultDir::with_fixture("upgrade");
    let v1 = dir.load();
    assert_eq!(v1.header.version, SEAL_VAULT_VERSION_PBKDF2);
    let pubkey = SealVaultFile::unlock(&dir.path(), V1_PASSPHRASE)
        .unwrap()
        .guardian_pubkey_hex();
    assert_eq!(pubkey, v1.header.guardian_pubkey);
    assert_eq!(dir.text(), V1_FIXTURE, "a plain unlock writes nothing");

    assert_eq!(
        dir.upgrade(&v1, V1_PASSPHRASE).unwrap(),
        (pubkey.clone(), true)
    );
    let v2 = dir.load();
    assert_eq!(v2.header.version, SEAL_VAULT_VERSION);
    assert_eq!(v2.header.kdf, "argon2id$v=19$m=65536,t=3,p=1");
    assert_eq!(v2.header.pbkdf2_iterations, 0);
    assert_eq!(v2.header.guardian_pubkey, pubkey);
    assert_ne!(v2.header.salt_hex, v1.header.salt_hex);
    assert_ne!(v2.nonce_hex, v1.nonce_hex);
    let mode = fs::metadata(dir.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let kept: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name != "seal_vault.json" && name != ".seal_vault.json.lock")
        .collect();
    assert!(kept.is_empty(), "no copy of the old vault: {kept:?}");

    // The second unlock sees version 2 and rewrites nothing.
    let text = dir.text();
    assert_eq!(dir.upgrade(&v2, V1_PASSPHRASE).unwrap(), (pubkey, false));
    assert_eq!(dir.text(), text);

    // The header is authenticated, and the passphrase still has to be right.
    let mut tampered = v2.clone();
    tampered.header.kdf = "argon2id$v=19$m=65536,t=2,p=1".to_owned();
    let err = tampered
        .decrypt(V1_PASSPHRASE, MIN_PBKDF2_ITERATIONS)
        .unwrap_err();
    assert_eq!(err.code(), Code::Auth);
    let err = dir.upgrade(&v2, "wrong-passphrase").unwrap_err();
    assert_eq!(err.code(), Code::Auth);

    // A version-2 header is refused for what only version 1 holds, and above the caps, on the
    // read that comes before any derivation.
    let refused: [(u32, &str, u32); 4] = [
        (2, SEAL_VAULT_KDF, 0),
        (2, "argon2id$v=19$m=65536,t=3,p=1", 600_000),
        (2, "argon2id$v=19$m=4294967295,t=3,p=1", 0),
        (1, "argon2id$v=19$m=65536,t=3,p=1", 600_000),
    ];
    for (version, kdf, iterations) in refused {
        let mut bad = v2.clone();
        bad.header.version = version;
        bad.header.kdf = kdf.to_owned();
        bad.header.pbkdf2_iterations = iterations;
        fs::write(dir.path(), bad.to_json()).unwrap();
        let err = SealVaultFile::read_optional(&dir.path()).unwrap_err();
        assert_eq!(err.code(), Code::Usage, "{version} {kdf} {iterations}");
    }
}

#[test]
fn a_vault_that_cannot_be_rewritten_still_unlocks() {
    let dir = VaultDir::with_fixture("frozen");
    let v1 = dir.load();
    let unchanged = (v1.header.guardian_pubkey.clone(), false);

    // A read-only file, then a read-only directory.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(dir.upgrade(&v1, V1_PASSPHRASE).unwrap(), unchanged);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!(dir.upgrade(&v1, V1_PASSPHRASE).unwrap(), unchanged);
    assert_eq!(dir.text(), V1_FIXTURE);
}

#[test]
fn a_vault_replaced_or_removed_since_it_was_read_is_left_alone() {
    let dir = VaultDir::with_fixture("swapped");
    let v1 = dir.load();
    let unchanged = (v1.header.guardian_pubkey.clone(), false);

    let other = SealVaultFile::sealed(&[0x99; 32], "another-passphrase", Argon2Params::DEFAULT)
        .unwrap()
        .to_json();
    fs::write(dir.path(), &other).unwrap();
    assert_eq!(dir.upgrade(&v1, V1_PASSPHRASE).unwrap(), unchanged);
    assert_eq!(dir.text(), other);

    fs::remove_file(dir.path()).unwrap();
    assert_eq!(dir.upgrade(&v1, V1_PASSPHRASE).unwrap(), unchanged);
    assert!(!dir.path().exists());

    fs::remove_dir_all(&dir.0).unwrap();
    assert_eq!(dir.upgrade(&v1, V1_PASSPHRASE).unwrap(), unchanged);
}
