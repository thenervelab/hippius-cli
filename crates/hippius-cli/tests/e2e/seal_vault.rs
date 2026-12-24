//! End-to-end tests of the seal vault's key derivation: a version-1 (PBKDF2) vault is
//! re-encrypted with Argon2id by the first command that unlocks it.

use std::fs;
use std::os::unix::fs::DirBuilderExt as _;

use serde_json::Value;

use crate::common::{Hippius, Home, Server};

/// A vault `hippius` 0.33.0 wrote, under [`PASS`], which is shorter than a new passphrase may be.
const V1_FIXTURE: &str =
    include_str!("../../../hippius/src/seal/vault/testdata/seal_vault_v1.json");
const PASS: &str = "pass-v1!";
const WARNING: &str = "re-encrypted with Argon2id";

fn home_with_v1_vault() -> Home {
    let home = Home::new();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home.path().join(".config/hippius"))
        .expect("create the vault directory");
    home.file(".config/hippius/seal_vault.json", V1_FIXTURE.as_bytes());
    home
}

fn vault_text(home: &Home) -> String {
    fs::read_to_string(home.path().join(".config/hippius/seal_vault.json")).expect("read vault")
}

fn status(home: &Home, srv: &Server) -> Value {
    Hippius::against(home, srv)
        .run(&["compute", "seal", "status"])
        .json()
}

/// `seal derive-luks-key` into the new file `out`, after `global` flags.
fn derive(home: &Home, srv: &Server, global: &[&str], out: &str) -> crate::common::Run {
    let out = home.path().join(out);
    let mut args = global.to_vec();
    args.extend([
        "compute",
        "seal",
        "derive-luks-key",
        "vm-1a2b",
        "--passphrase-stdin",
        "--out",
        out.to_str().expect("utf8 path"),
    ]);
    Hippius::against(home, srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&args)
}

#[test]
fn the_first_unlock_upgrades_a_version_1_vault_and_warns_once() {
    let home = home_with_v1_vault();
    let srv = Server::start(vec![]);

    let before = status(&home, &srv);
    assert_eq!(before["vault_version"], 1);
    assert_eq!(before["kdf"], "pbkdf2-hmac-sha256");
    assert_eq!(before["pbkdf2_iterations"], 600_000);

    derive(&home, &srv, &["--dry-run"], "dry.key").json();
    assert_eq!(vault_text(&home), V1_FIXTURE, "a dry run writes nothing");

    let first = derive(&home, &srv, &[], "first.key").json();
    let warnings = first["warnings"].as_array().expect("warnings");
    assert_eq!(warnings.len(), 1, "{first}");
    let warning = warnings[0].as_str().expect("warning text");
    assert!(warning.contains(WARNING), "{warning}");
    assert!(
        warning.contains("`0.33.0` and older cannot open it"),
        "{warning}"
    );

    let after = status(&home, &srv);
    assert_eq!(after["vault_version"], 2);
    assert_eq!(after["kdf"], "argon2id$v=19$m=65536,t=3,p=1");
    assert!(after["pbkdf2_iterations"].is_null(), "{after}");
    assert_eq!(after["guardian_pubkey"], before["guardian_pubkey"]);

    let text = vault_text(&home);
    let second = derive(&home, &srv, &[], "second.key").json();
    assert!(second["warnings"].is_null(), "{second}");
    assert_eq!(vault_text(&home), text);
    let key = |name: &str| fs::read(home.path().join(name)).expect("read key");
    assert_eq!(key("first.key"), key("second.key"));
}

#[test]
fn text_mode_prints_the_upgrade_warning_once() {
    let home = home_with_v1_vault();
    let srv = Server::start(vec![]);
    let run = derive(&home, &srv, &["--output", "text"], "text.key");
    assert_eq!(run.code(), Some(0), "{}", run.stderr());
    assert_eq!(run.stderr().matches(WARNING).count(), 1, "{}", run.stderr());
}

#[test]
fn a_new_passphrase_of_eleven_characters_is_refused() {
    let home = Home::new();
    let srv = Server::start(vec![]);
    let phrase = home.path().join("phrase.txt");
    Hippius::against(&home, &srv)
        .stdin(b"elevenchars\n")
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            phrase.to_str().expect("utf8 path"),
        ])
        .fails(2, "usage");
    assert_eq!(status(&home, &srv)["initialized"], false);
}
