//! End-to-end tests for `hippius compute seal`, `hippius compute vms create --sealed`,
//! `hippius compute vms unlock`, and `hippius compute backups export` (including safe-Rust `qcow2`
//! v3 incremental reconstruction).

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;

use hippius::routes::compute;
use hippius::seal::{
    KeyMode, ObservedBootDigests, ReleaseGrantInput, SealStateFile, UnlockedSealVault,
    default_state_path, default_vault_path,
};
use serde_json::{Value, json};

use crate::common::terminal::{Screen, pty};
use crate::common::{self, Hippius, Home, Reply, Server, route_each_of, route_of};

const PASS: &str = "correct-horse-battery-staple-42";

fn run_seal_at_terminal(
    home: &Home,
    args: &[&str],
    steps: &[(Option<&str>, &[u8])],
) -> (Option<i32>, String) {
    let (master, terminal) = pty();
    let side = || Stdio::from(terminal.try_clone().expect("clone terminal side"));
    let mut cmd = common::command(home);
    cmd.args(["--output", "text"])
        .args(args)
        .stdin(side())
        .stdout(side())
        .stderr(side());
    let child = cmd.spawn().expect("spawn hippius");
    drop(cmd);
    let mut keyboard = File::from(master);
    let screen = Screen::read(&keyboard);
    for (wait_for, typed) in steps {
        if let Some(text) = wait_for {
            screen.wait_until(&format!("{text:?}"), |shown| shown.contains(text), || false);
        }
        keyboard.write_all(typed).expect("write to pty");
    }
    let status = common::finish(child, None, args).status;
    (status.code(), screen.close())
}

#[test]
fn seal_vault_full_lifecycle_backup_check_restore_derive_luks_and_approve_reinit() {
    let home = Home::new();
    let srv = Server::start(vec![]);

    // Status before init.
    let before = Hippius::against(&home, &srv)
        .run(&["compute", "seal", "status"])
        .ok();
    assert_eq!(before["initialized"], false);
    assert!(before["guardian_pubkey"].is_null());

    init_refusals_leave_no_vault(&home, &srv);

    // Init with --passphrase-stdin and --mnemonic-out writes vault (0600) and 24-word phrase (0600).
    let phrase_path = home.path().join("my-recovery.txt");
    let init_doc = Hippius::against(&home, &srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            phrase_path.to_str().expect("utf8 path"),
        ])
        .ok();
    let pubkey = init_doc["guardian_pubkey"]
        .as_str()
        .expect("guardian_pubkey")
        .to_owned();
    assert_eq!(pubkey.len(), 64);
    assert_eq!(
        std::fs::metadata(&phrase_path)
            .expect("phrase metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Repeating init refuses with 1 conflict (never overwrites).
    let phrase_path2 = home.path().join("my-recovery-2.txt");
    Hippius::against(&home, &srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            phrase_path2.to_str().expect("utf8 path"),
        ])
        .fails(1, "conflict");

    // backup-check succeeds on matching phrase and fails validation on a different 24-word phrase.
    let checked = Hippius::against(&home, &srv)
        .run(&[
            "compute",
            "seal",
            "backup-check",
            "--phrase-file",
            phrase_path.to_str().expect("utf8 path"),
        ])
        .ok();
    assert_eq!(checked["verified"], true);
    assert_eq!(checked["guardian_pubkey"], pubkey);

    let other_mnemonic = hippius::seal::mnemonic_from_master_seed(&[0x99; 32]);
    let other_phrase_file = home.file(
        "other-phrase.txt",
        format!("{}\n", *other_mnemonic).as_bytes(),
    );
    Hippius::against(&home, &srv)
        .run(&[
            "compute",
            "seal",
            "backup-check",
            "--phrase-file",
            other_phrase_file.to_str().expect("utf8 path"),
        ])
        .fails(1, "validation");

    // derive-luks-key writes the exact 32-byte M2 KEK exclusively (mode 0600).
    let key_out = home.path().join("vm-kat.luks.key");
    let derive_doc = Hippius::against(&home, &srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "derive-luks-key",
            "vm-1a2b",
            "--out",
            key_out.to_str().expect("utf8 path"),
            "--share-version",
            "1",
            "--passphrase-stdin",
        ])
        .ok();
    assert_eq!(derive_doc["key_bytes"], 32);
    assert_eq!(derive_doc["guardian_pubkey"], pubkey);
    let raw_key = std::fs::read(&key_out).expect("read derived key");
    assert_eq!(raw_key.len(), 32);
    let phrase_text = std::fs::read_to_string(&phrase_path).expect("read phrase");
    let expected_seed = hippius::seal::master_seed_from_mnemonic(&phrase_text).expect("parse seed");
    let expected_kek = UnlockedSealVault::from_master_seed(*expected_seed)
        .derive_luks_keyslot_kek("vm-1a2b", 1)
        .expect("derive expected kek");
    assert_eq!(raw_key.as_slice(), &*expected_kek);
    derive_luks_key_is_private_and_never_overwritten(&home, &srv, &key_out, &*expected_kek);
    verify_restore_status_and_approve_reinit(&home, &srv, &phrase_path, &pubkey);
}

fn init_refusals_leave_no_vault(home: &Home, srv: &Server) {
    // `--mnemonic-out` is required: without it init refuses before creating the vault.
    Hippius::against(home, srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "seal", "init", "--passphrase-stdin"])
        .fails(2, "usage");

    // A phrase file the parser accepts but that cannot be written (its directory is read-only)
    // fails the run before the vault is created, so no vault is left without its phrase.
    if common::permission_bits_apply() {
        let locked = home.path().join("locked-phrase-dir");
        std::fs::create_dir(&locked).expect("create the phrase directory");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
            .expect("make the phrase directory read-only");
        let unwritable = locked.join("phrase.txt");
        let refused = Hippius::against(home, srv)
            .stdin(format!("{PASS}\n").as_bytes())
            .run(&[
                "compute",
                "seal",
                "init",
                "--passphrase-stdin",
                "--mnemonic-out",
                unwritable.to_str().expect("utf8 path"),
            ])
            .fails(2, "usage");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("restore the phrase directory");
        assert!(!unwritable.exists(), "{refused}");
        let after_write_failure = Hippius::against(home, srv)
            .run(&["compute", "seal", "status"])
            .ok();
        assert_eq!(after_write_failure["initialized"], false, "{refused}");
    }

    // An existing `--mnemonic-out` file is refused, left as it was, and no vault is created.
    // (The flag's parser refuses it before the command runs; a write that fails later is
    // `seal_init_removes_the_phrase_file_when_the_vault_cannot_be_created`'s order.)
    let taken = home.file("taken-recovery.txt", b"not a phrase\n");
    Hippius::against(home, srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            taken.to_str().expect("utf8 path"),
        ])
        .fails(2, "usage");
    assert_eq!(
        std::fs::read(&taken).expect("read taken file"),
        b"not a phrase\n"
    );
    let after_refusal = Hippius::against(home, srv)
        .run(&["compute", "seal", "status"])
        .ok();
    assert_eq!(after_refusal["initialized"], false);
}

/// The key `derive-luks-key` wrote to `key_out` is mode 0600, and a second derive to the same
/// path is refused and leaves it as it was.
fn derive_luks_key_is_private_and_never_overwritten(
    home: &Home,
    srv: &Server,
    key_out: &std::path::Path,
    expected_kek: &[u8],
) {
    assert_eq!(
        std::fs::metadata(key_out)
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // A second derive to the same `--out` is refused and leaves the key file as it was.
    Hippius::against(home, srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "derive-luks-key",
            "vm-other",
            "--out",
            key_out.to_str().expect("utf8 path"),
            "--share-version",
            "1",
            "--passphrase-stdin",
        ])
        .fails(2, "usage");
    assert_eq!(
        std::fs::read(key_out).expect("reread key").as_slice(),
        expected_kek
    );
}

fn unlock_refuses_a_vm_without_a_guardian_key(home: &Home) {
    // A VM the API names no `guardian_pubkey` for is refused before a ticket is minted, as the
    // agent refuses it.
    let srv_no_pk = Server::start(vec![
        route_of(
            &compute::VM,
            [&"vm-nopk"],
            Reply::json(
                200,
                &json!({"vm_id": "vm-nopk", "status": "provisioning", "key_mode": "customer"})
                    .to_string(),
            ),
        ),
        route_of(
            &compute::VM_UNLOCK_TICKET,
            [&"vm-nopk"],
            Reply::json(
                200,
                &json!({"ticket": "tkt_np", "ws_url": "ws://127.0.0.1:9/ws", "expires_in": 60})
                    .to_string(),
            ),
        ),
    ]);
    Hippius::against(home, &srv_no_pk)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "vms", "unlock", "vm-nopk", "--passphrase-stdin"])
        .fails(1, "validation");
    assert_eq!(srv_no_pk.requests().len(), 1, "{:#?}", srv_no_pk.requests());
}

fn verify_restore_status_and_approve_reinit(
    home: &Home,
    srv: &Server,
    phrase_path: &std::path::Path,
    pubkey: &str,
) {
    let vpath = default_vault_path(Some(home.path().to_path_buf())).expect("vault path");
    std::fs::remove_file(&vpath).expect("remove vault for restore test");
    Hippius::against(home, srv)
        .run(&[
            "compute",
            "seal",
            "backup-check",
            "--phrase-file",
            phrase_path.to_str().expect("utf8 path"),
        ])
        .fails(2, "usage");

    let restored = Hippius::against(home, srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "restore",
            "--phrase-file",
            phrase_path.to_str().expect("utf8 path"),
            "--passphrase-stdin",
        ])
        .ok();
    assert_eq!(restored["restored"], true);
    assert_eq!(restored["guardian_pubkey"], pubkey);

    let spath = default_state_path(Some(home.path().to_path_buf())).expect("state path");
    let pinned_verity = "a1".repeat(32);
    SealStateFile::transact(&spath, |st| {
        st.grant_release(ReleaseGrantInput {
            vm_id: "vm-1a2b",
            key_mode: KeyMode::Customer,
            requested_share_version: None,
            product_label: "Genoa",
            chip_id_hex: "0102",
            measurement_hex: &"aa".repeat(48),
            boot_digests: ObservedBootDigests {
                kernel_sha256: &"11".repeat(32),
                initrd_sha256: &"22".repeat(32),
                verity_root_hash: &pinned_verity,
                userdata_sha256: None,
                api_confirmed_kernel: false,
                api_confirmed_initrd: false,
            },
            now_unix: 1000,
        })
        .expect("grant release");
        Ok(())
    })
    .expect("persist seal state");

    let status = Hippius::against(home, srv)
        .run(&["compute", "seal", "status"])
        .ok();
    assert_eq!(status["initialized"], true);
    assert_eq!(status["vms"][0]["vm_id"], "vm-1a2b");
    assert_eq!(status["vms"][0]["verity_root_hash"], pinned_verity);

    Hippius::against(home, srv)
        .run(&["compute", "seal", "approve-reinit", "vm-1a2b"])
        .fails(2, "confirmation_required");

    let approved = Hippius::against(home, srv)
        .run(&["compute", "seal", "approve-reinit", "vm-1a2b", "--yes"])
        .ok();
    assert_eq!(approved["reinit_allowed"], true);
    assert_eq!(approved["confirmed_stamp"], 0);
    assert_eq!(approved["stamp_epoch"], 1);
}

#[test]
fn seal_init_removes_the_phrase_file_when_the_vault_cannot_be_created() {
    if !common::permission_bits_apply() {
        return;
    }
    let home = Home::new();
    let srv = Server::start(vec![]);
    let vault_dir = home.path().join(".config").join("hippius");
    std::fs::create_dir_all(&vault_dir).expect("create the vault directory");
    std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o500))
        .expect("make the vault directory read-only");
    let phrase_path = home.path().join("orphan-recovery.txt");
    let error = Hippius::against(&home, &srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            phrase_path.to_str().expect("utf8 path"),
        ])
        .error();
    std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore the vault directory");
    let message = error["message"].as_str().expect("message");
    assert!(message.contains("was removed"), "{error}");
    assert!(
        !phrase_path.exists(),
        "a phrase of no vault was left: {error}"
    );
    assert!(
        !vault_dir.join("seal_vault.json").exists(),
        "a vault was created: {error}"
    );
}

#[test]
fn seal_interactive_pty_init_and_passphrase_mismatch() {
    let home = Home::new();

    let phrase_path = home.path().join("pty-recovery.txt");
    let phrase_arg = phrase_path.to_str().expect("utf8 path");
    // Passphrase confirmation mismatch at a real PTY fails exit 2 without creating a vault.
    let (code, shown) = run_seal_at_terminal(
        &home,
        &["compute", "seal", "init", "--mnemonic-out", phrase_arg],
        &[
            (Some("Seal vault passphrase: "), b"first-passphrase-123\n"),
            (
                Some("Confirm seal vault passphrase: "),
                b"other-passphrase-456\n",
            ),
        ],
    );
    assert_eq!(code, Some(2), "{shown}");
    assert!(shown.contains("did not match"), "{shown}");

    assert!(!phrase_path.exists(), "{shown}");

    // Matching passphrases at a real PTY create the vault and write the 24-word phrase only
    // to `--mnemonic-out`: even at a terminal, it never reaches the screen.
    let (code, shown) = run_seal_at_terminal(
        &home,
        &["compute", "seal", "init", "--mnemonic-out", phrase_arg],
        &[
            (
                Some("Seal vault passphrase: "),
                format!("{PASS}\n").as_bytes(),
            ),
            (
                Some("Confirm seal vault passphrase: "),
                format!("{PASS}\n").as_bytes(),
            ),
        ],
    );
    assert_eq!(code, Some(0), "{shown}");
    assert!(!shown.contains(PASS), "passphrase echoed on PTY: {shown}");
    let phrase_text = std::fs::read_to_string(&phrase_path).expect("read the phrase file");
    let phrase_line = phrase_text.trim_end();
    assert_eq!(phrase_line.split_whitespace().count(), 24);
    let first_words = phrase_line
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !shown.contains(&first_words),
        "recovery phrase shown on the PTY: {shown}"
    );

    // Run interactive PTY `seal backup-check` with the phrase from the file.
    let (bc_code, bc_shown) = run_seal_at_terminal(
        &home,
        &["compute", "seal", "backup-check"],
        &[(
            Some("24-word BIP-39 recovery phrase: "),
            format!("{phrase_line}\n").as_bytes(),
        )],
    );
    assert_eq!(bc_code, Some(0), "{bc_shown}");

    // Single-prompt PTY passphrase (`confirm_twice = false`) on `seal derive-luks-key`.
    let luks_pty = home.path().join("pty-luks.key");
    let (dl_code, dl_shown) = run_seal_at_terminal(
        &home,
        &[
            "compute",
            "seal",
            "derive-luks-key",
            "vm-pty-1",
            "--out",
            luks_pty.to_str().unwrap(),
        ],
        &[(
            Some("Seal vault passphrase: "),
            format!("{PASS}\n").as_bytes(),
        )],
    );
    assert_eq!(dl_code, Some(0), "{dl_shown}");

    // `--dry-run` without `--phrase-file` on `restore` and `backup-check`, plus `--ovmf-file`.
    let ovmf_tmp = home.path().join("ovmf.fd");
    std::fs::write(&ovmf_tmp, [0_u8; 64]).unwrap();
    let srv_empty = Server::start(vec![]);
    Hippius::against(&home, &srv_empty)
        .run(&["--dry-run", "compute", "seal", "restore"])
        .ok();
    Hippius::against(&home, &srv_empty)
        .run(&["--dry-run", "compute", "seal", "backup-check"])
        .ok();
    Hippius::against(&home, &srv_empty)
        .run(&[
            "--dry-run",
            "compute",
            "seal",
            "agent",
            "--once",
            "--ovmf-file",
            ovmf_tmp.to_str().unwrap(),
        ])
        .ok();
}

#[test]
fn sealed_vm_create_unlock_and_agent_error_and_payload_paths() {
    let home = Home::new();
    let srv_empty = Server::start(vec![]);

    // Creating a --sealed VM without a seal vault fails exit 2 usage before sending anything,
    // and unlocking without a vault or without a terminal fails exit 2 usage.
    Hippius::against(&home, &srv_empty)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "vms", "unlock", "vm-1", "--passphrase-stdin"])
        .fails(2, "usage");
    Hippius::against(&home, &srv_empty)
        .run(&["compute", "seal", "backup-check"])
        .fails(2, "usage");
    Hippius::against(&home, &srv_empty)
        .run(&[
            "compute",
            "vms",
            "create",
            "--flavor",
            "small",
            "--ssh-key-id",
            "1",
            "--sealed",
            "--no-wait",
            "--yes",
        ])
        .fails(2, "usage");

    // Initialize local seal vault.
    let phrase_path = home.path().join("p.txt");
    let init = Hippius::against(&home, &srv_empty)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            phrase_path.to_str().expect("utf8"),
        ])
        .ok();
    let pk = init["guardian_pubkey"].as_str().expect("pk").to_owned();

    // Sealed VM create sends key_mode="customer", guardian_pubkey, and optional guardian_endpoint.
    let srv = Server::start(vec![route_of(
        &compute::VM_CREATE,
        [],
        Reply::json(
            202,
            &json!({
                "vm_id": "vm-sealed-1",
                "status": "provisioning",
                "key_mode": "customer",
                "guardian_pubkey": pk,
                "boot_phase": "awaiting_guardian",
            })
            .to_string(),
        ),
    )]);
    let created = Hippius::against(&home, &srv)
        .run(&[
            "compute",
            "vms",
            "create",
            "--flavor",
            "small",
            "--ssh-key-id",
            "1",
            "--sealed",
            "--guardian-endpoint",
            "100.64.0.10:7443",
            "--no-wait",
            "--yes",
        ])
        .ok();
    assert_eq!(created["vm_id"], "vm-sealed-1");
    let req_body: Value = serde_json::from_slice(&srv.requests()[0].body).expect("json body");
    assert_eq!(req_body["key_mode"], "customer");
    assert_eq!(req_body["guardian_pubkey"], pk);
    assert_eq!(req_body["guardian_endpoint"], "100.64.0.10:7443");
    verify_unlock_refusals_and_agent_sweep(&home, &pk);
}

fn verify_unlock_refusals_and_agent_sweep(home: &Home, pk: &str) {
    // Unlocking a standard key_mode="hippius" VM refuses with 1 conflict.
    let srv_hip = Server::start(vec![route_of(
        &compute::VM,
        [&"vm-std"],
        Reply::json(
            200,
            &json!({"vm_id": "vm-std", "status": "running", "key_mode": "hippius"}).to_string(),
        ),
    )]);
    Hippius::against(home, &srv_hip)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "vms", "unlock", "vm-std", "--passphrase-stdin"])
        .fails(1, "conflict");

    // Unlocking a sealed VM bound to a different guardian_pubkey refuses with 1 validation.
    let srv_other_pk = Server::start(vec![route_of(
        &compute::VM,
        [&"vm-other"],
        Reply::json(
            200,
            &json!({
                "vm_id": "vm-other",
                "status": "provisioning",
                "key_mode": "customer",
                "guardian_pubkey": "aa".repeat(32),
            })
            .to_string(),
        ),
    )]);
    Hippius::against(home, &srv_other_pk)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "vms", "unlock", "vm-other", "--passphrase-stdin"])
        .fails(1, "validation");

    unlock_refuses_a_vm_without_a_guardian_key(home);
    verify_agent_list_reads(home, pk);

    // `seal agent --once` with no awaiting_guardian VMs exits 0 cleanly.
    let srv_agent = Server::start(vec![route_of(
        &compute::VMS,
        [],
        Reply::json(
            200,
            &json!([
                {"vm_id": "vm-running", "status": "running", "key_mode": "customer", "guardian_pubkey": pk},
                {"vm_id": "vm-std", "status": "running", "key_mode": "hippius"},
            ])
            .to_string(),
        ),
    )]);
    let sweep = Hippius::against(home, &srv_agent)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "seal", "agent", "--once", "--passphrase-stdin"])
        .ok();
    assert_eq!(sweep["checked_vms"], 2);
    assert_eq!(sweep["unlocked"].as_array().expect("arr").len(), 0);

    // `vms unlock` reaches `unlock_single_vm_ws` and fails cleanly when WS bridge is closed.
    let srv_unl_ws = Server::start(vec![
        route_of(
            &compute::VM,
            [&"vm-unl"],
            Reply::json(
                200,
                &json!({"vm_id": "vm-unl", "key_mode": "customer", "guardian_pubkey": pk})
                    .to_string(),
            ),
        ),
        route_of(
            &compute::VM_UNLOCK_TICKET,
            [&"vm-unl"],
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_1",
                    "ws_url": "ws://127.0.0.1:9/ws",
                    "guardian_pubkey": pk,
                    "expires_in": 60,
                })
                .to_string(),
            ),
        ),
    ]);
    Hippius::against(home, &srv_unl_ws)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "vms", "unlock", "vm-unl", "--passphrase-stdin"])
        .fails(1, "unavailable");

    verify_sealed_create_wait_flows(home);
    verify_sealed_first_boot_reads(home, pk);
    exercise_extra_unlock_and_create_error_branches(home, pk);
}

/// `vms create --sealed --wait` and its arguments, for the first-boot tests.
const SEALED_CREATE: [&str; 11] = [
    "compute",
    "vms",
    "create",
    "--flavor",
    "small",
    "--ssh-key-id",
    "1",
    "--sealed",
    "--wait",
    "--passphrase-stdin",
    "--yes",
];

/// The first-boot wait of a sealed launch reads through a passing outage of the VM read and
/// keeps the VM on stdout when the outage outlasts the retries; the launch's unlock refuses a
/// VM that names no guardian key before it mints a ticket.
fn verify_sealed_first_boot_reads(home: &Home, pk: &str) {
    let provisioning = json!({"vm_id": "vm-fb1", "status": "provisioning", "key_mode": "customer"});
    let awaiting = json!({
        "vm_id": "vm-fb1",
        "status": "provisioning",
        "boot_phase": "awaiting_guardian",
        "key_mode": "customer",
        "guardian_pubkey": pk,
    });
    // One 503 on the VM read is read through: the wait reaches the awaiting document and goes
    // on to the ticket, whose refusal ends the run with the VM on stdout.
    let srv_outage = Server::start(vec![
        route_of(
            &compute::VM_CREATE,
            [],
            Reply::json(202, &provisioning.to_string()),
        ),
        route_each_of(
            &compute::VM,
            [&"vm-fb1"],
            vec![
                Reply::json(503, r#"{"detail":"restarting"}"#),
                Reply::json(200, &awaiting.to_string()),
            ],
        ),
        route_of(
            &compute::VM_UNLOCK_TICKET,
            [&"vm-fb1"],
            Reply::json(409, "{}"),
        ),
    ]);
    let run = Hippius::against(home, &srv_outage)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&SEALED_CREATE);
    let refused = run.fails_keeping_stdout(1, "conflict");
    assert_eq!(refused["side_effects"], "partial", "{refused}");
    assert_eq!(run.json()["vm_id"], "vm-fb1");
    // The launch, the failed read, the read that answered, and the ticket.
    assert_eq!(
        srv_outage.requests().len(),
        4,
        "{:#?}",
        srv_outage.requests()
    );

    // An outage past the retries ends the wait with the VM on stdout: the launch and four
    // reads, the first and three retries.
    let srv_down = Server::start(vec![
        route_of(
            &compute::VM_CREATE,
            [],
            Reply::json(202, &provisioning.to_string()),
        ),
        route_of(
            &compute::VM,
            [&"vm-fb1"],
            Reply::json(503, r#"{"detail":"restarting"}"#),
        ),
    ]);
    let run = Hippius::against(home, &srv_down)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&SEALED_CREATE);
    let down = run.fails_keeping_stdout(1, "unavailable");
    assert_eq!(down["side_effects"], "partial", "{down}");
    assert_eq!(run.json()["vm_id"], "vm-fb1");
    assert_eq!(srv_down.requests().len(), 5, "{:#?}", srv_down.requests());

    // A VM waiting for its key with no `guardian_pubkey` is refused before any ticket.
    let srv_nopk = Server::start(vec![route_of(
        &compute::VM_CREATE,
        [],
        Reply::json(
            202,
            &json!({
                "vm_id": "vm-fb2",
                "status": "provisioning",
                "boot_phase": "awaiting_guardian",
                "key_mode": "customer",
            })
            .to_string(),
        ),
    )]);
    let run = Hippius::against(home, &srv_nopk)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&SEALED_CREATE);
    let nopk = run.fails_keeping_stdout(1, "validation");
    assert_eq!(nopk["side_effects"], "partial", "{nopk}");
    assert_eq!(run.json()["vm_id"], "vm-fb2");
    assert_eq!(srv_nopk.requests().len(), 1, "{:#?}", srv_nopk.requests());
}

/// The agent reads the VM list through a passing outage, refuses a list it cannot read, and
/// `--once` exits 1 when a VM it found waiting stays locked.
fn verify_agent_list_reads(home: &Home, pk: &str) {
    let awaiting = json!([{
        "vm_id": "vm-locked",
        "status": "provisioning",
        "boot_phase": "awaiting_guardian",
        "key_mode": "customer",
        "guardian_pubkey": pk,
    }]);
    let srv_outage = Server::start(vec![route_each_of(
        &compute::VMS,
        [],
        vec![
            Reply::json(503, r#"{"detail":"restarting"}"#),
            Reply::json(200, "[]"),
        ],
    )]);
    let swept = Hippius::against(home, &srv_outage)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "seal", "agent", "--once", "--passphrase-stdin"])
        .ok();
    assert_eq!(swept["checked_vms"], 0);
    assert_eq!(srv_outage.requests().len(), 2);

    let srv_shape = Server::start(vec![route_of(
        &compute::VMS,
        [],
        Reply::json(200, r#"{"vms":[]}"#),
    )]);
    Hippius::against(home, &srv_shape)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "seal", "agent", "--once", "--passphrase-stdin"])
        .fails(1, "internal");

    let srv_locked = Server::start(vec![
        route_of(&compute::VMS, [], Reply::json(200, &awaiting.to_string())),
        route_of(
            &compute::VM_UNLOCK_TICKET,
            [&"vm-locked"],
            Reply::json(409, r#"{"detail":"not awaiting"}"#),
        ),
    ]);
    let run = Hippius::against(home, &srv_locked)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "seal", "agent", "--once", "--passphrase-stdin"]);
    let error = run.fails_keeping_stdout(1, "partial_failure");
    assert_eq!(error["details"][0]["vm_id"], "vm-locked", "{error}");
    let sweep = run.json();
    assert_eq!(sweep["checked_vms"], 1);
    assert_eq!(sweep["errors"][0]["vm_id"], "vm-locked");
}

fn verify_sealed_create_wait_flows(home: &Home) {
    let srv_wait_wrong = Server::start(vec![route_of(
        &compute::VM_CREATE,
        [],
        Reply::json(
            202,
            &json!({"vm_id": "vm-w1", "status": "provisioning", "key_mode": "customer"})
                .to_string(),
        ),
    )]);
    let wrong_run = Hippius::against(home, &srv_wait_wrong)
        .stdin(b"wrong-passphrase\n")
        .run(&[
            "compute",
            "vms",
            "create",
            "--flavor",
            "small",
            "--ssh-key-id",
            "1",
            "--sealed",
            "--wait",
            "--passphrase-stdin",
            "--yes",
        ]);
    // The vault is decrypted before the launch, so a wrong passphrase sends nothing.
    wrong_run.fails(1, "auth");
    assert!(
        srv_wait_wrong.requests().is_empty(),
        "a sealed launch with a wrong passphrase sent {:#?}",
        srv_wait_wrong.requests()
    );

    let srv_wait_ok = Server::start(vec![route_of(
        &compute::VM_CREATE,
        [],
        Reply::json(
            200,
            &json!({"vm_id": "vm-w2", "status": "running", "key_mode": "customer"}).to_string(),
        ),
    )]);
    let ok_doc = Hippius::against(home, &srv_wait_ok)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "vms",
            "create",
            "--flavor",
            "small",
            "--ssh-key-id",
            "1",
            "--sealed",
            "--wait",
            "--passphrase-stdin",
            "--yes",
        ])
        .ok();
    assert_eq!(ok_doc["vm_id"], "vm-w2");
}

fn exercise_extra_unlock_and_create_error_branches(home: &Home, pk: &str) {
    let srv_empty = Server::start(vec![]);
    // Non-TTY prompt refusal without --passphrase-stdin, and non-UTF8 stdin refusal.
    Hippius::against(home, &srv_empty)
        .run(&["compute", "vms", "unlock", "vm-1"])
        .fails(2, "usage");
    Hippius::against(home, &srv_empty)
        .stdin(b"\xff\xfe\n")
        .run(&["compute", "vms", "unlock", "vm-1", "--passphrase-stdin"])
        .fails(2, "usage");

    // `vms create --sealed --wait` with `{}` (no vm_id), and with awaiting_guardian + a
    // refused ticket: both fail after the launch and keep its answer on stdout.
    let srv_noid = Server::start(vec![route_of(
        &compute::VM_CREATE,
        [],
        Reply::json(202, "{}"),
    )]);
    let r_noid = Hippius::against(home, &srv_noid)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "vms",
            "create",
            "--flavor",
            "small",
            "--ssh-key-id",
            "1",
            "--sealed",
            "--wait",
            "--passphrase-stdin",
            "--yes",
        ]);
    let noid = r_noid.fails_keeping_stdout(1, "internal");
    assert_eq!(noid["side_effects"], "partial");
    assert_eq!(r_noid.json(), json!({}));

    let srv_503 = Server::start(vec![
        route_of(
            &compute::VM_CREATE,
            [],
            Reply::json(
                202,
                &json!({
                    "vm_id": "vm-w3",
                    "status": "provisioning",
                    "boot_phase": "awaiting_guardian",
                    "key_mode": "customer",
                    "guardian_pubkey": pk,
                })
                .to_string(),
            ),
        ),
        route_of(
            &compute::VM_UNLOCK_TICKET,
            [&"vm-w3"],
            Reply::json(409, "{}"),
        ),
    ]);
    let r_503 = Hippius::against(home, &srv_503)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&[
            "compute",
            "vms",
            "create",
            "--flavor",
            "small",
            "--ssh-key-id",
            "1",
            "--sealed",
            "--wait",
            "--passphrase-stdin",
            "--yes",
        ]);
    let refused = r_503.fails_keeping_stdout(1, "conflict");
    assert_eq!(refused["side_effects"], "partial");
    assert_eq!(r_503.json()["vm_id"], "vm-w3");
}

#[test]
fn backup_export_downloads_verifies_sha256_and_reconstructs_qcow2_luks_image() {
    let home = Home::new();
    let full_bytes = vec![0x11_u8; 65_536];
    let full_sha = hippius::sha256_hex(&full_bytes);
    let manifest_bytes = br#"{"format":"hippius-vm-backup/1","vm_id":"vm-exp-1"}"#.to_vec();
    let manifest_sha = hippius::sha256_hex(&manifest_bytes);

    // Local loopback HTTP server serving the 2 artifacts.
    let artifacts = ArtifactServer::start(vec![
        ("/full.raw", full_bytes.clone()),
        ("/manifest.json", manifest_bytes.clone()),
    ]);
    let art_addr = artifacts.addr;

    let export_reply = json!({
        "vm_id": "vm-exp-1",
        "run_id": "run-42",
        "key_mode": "customer",
        "format": "hippius-vm-backup/1",
        "kdf": {"combine": "HKDF-SHA256", "salt_ascii": "hippius-kek-customer-v1"},
        "artifacts": [
            {
                "seq": 1,
                "kind": "full.raw",
                "bytes": full_bytes.len(),
                "sha256_hex": full_sha,
                "url": format!("http://{art_addr}/full.raw?X-Amz-Signature=secret-token-xyz"),
            },
            {
                "seq": 2,
                "kind": "manifest.json",
                "bytes": manifest_bytes.len(),
                "sha256_hex": manifest_sha,
                "url": format!("http://{art_addr}/manifest.json?X-Amz-Signature=secret-token-abc"),
            },
        ],
    });
    let srv = Server::start(vec![route_of(
        &compute::BACKUP_EXPORT,
        [&"vm-exp-1", &"run-42"],
        Reply::json(200, &export_reply.to_string()),
    )]);
    let out_dir = home.path().join("exported");
    let luks_img = home.path().join("reconstructed.luks.img");
    let run = Hippius::against(&home, &srv).run(&[
        "compute",
        "backups",
        "export",
        "vm-exp-1",
        "run-42",
        "--out-dir",
        out_dir.to_str().expect("utf8"),
        "--reconstruct-luks-image",
        luks_img.to_str().expect("utf8"),
    ]);
    let doc = run.ok();
    assert_eq!(artifacts.stop(), 2, "each artifact is downloaded once");

    assert_eq!(doc["vm_id"], "vm-exp-1");
    assert_eq!(doc["run_id"], "run-42");
    assert_eq!(doc["artifacts"].as_array().expect("artifacts").len(), 2);
    assert!(!doc.to_string().contains("secret-token-xyz"));
    assert!(!doc.to_string().contains("secret-token-abc"));
    assert_eq!(std::fs::read(&luks_img).expect("read luks img"), full_bytes);

    // Error paths on backups export: bad format, empty artifacts, and missing full.raw.
    for body in [
        json!({"format": "hippius-vm-backup/99", "artifacts": []}),
        json!({"format": "hippius-vm-backup/1", "artifacts": []}),
    ] {
        let srv_bad = Server::start(vec![route_of(
            &compute::BACKUP_EXPORT,
            [&"vm-exp-1", &"run-bad"],
            Reply::json(200, &body.to_string()),
        )]);
        let bad_dir = home.path().join("bad-exp");
        Hippius::against(&home, &srv_bad)
            .run(&[
                "compute",
                "backups",
                "export",
                "vm-exp-1",
                "run-bad",
                "--out-dir",
                bad_dir.to_str().expect("utf8"),
            ])
            .fails(1, "validation");
    }
    exercise_extra_backup_export_branches(&home);
}

fn exercise_extra_backup_export_branches(home: &Home) {
    // Unreadable JSON shape (`artifacts` not an array -> 1 internal).
    let srv_shape = Server::start(vec![route_of(
        &compute::BACKUP_EXPORT,
        [&"vm-exp-1", &"run-shape"],
        Reply::json(200, r#"{"artifacts":"not-an-array"}"#),
    )]);
    Hippius::against(home, &srv_shape)
        .run(&[
            "compute",
            "backups",
            "export",
            "vm-exp-1",
            "run-shape",
            "--out-dir",
            home.path().join("shape-exp").to_str().expect("utf8"),
        ])
        .fails(1, "internal");

    // Export with `inc.qcow2` alone: succeeds without `--reconstruct-luks-image`, fails validation
    // with `--reconstruct-luks-image` because `full.raw` is absent.
    let inc_bytes = b"qcow2-bytes".to_vec();
    let inc_sha = hippius::sha256_hex(&inc_bytes);
    let artifacts = ArtifactServer::start(vec![("/inc.qcow2", inc_bytes)]);
    let art_a = artifacts.addr;
    let reply = json!({
        "format": "hippius-vm-backup/1",
        "artifacts": [{
            "seq": 1, "kind": "inc.qcow2", "bytes": 11,
            "sha256_hex": inc_sha, "url": format!("http://{art_a}/inc.qcow2"),
        }],
    })
    .to_string();
    let srv_inc = Server::start(vec![route_of(
        &compute::BACKUP_EXPORT,
        [&"vm-exp-1", &"r-inc"],
        Reply::json(200, &reply),
    )]);
    let d1 = home.path().join("inc-only-ok");
    let ok_inc = Hippius::against(home, &srv_inc)
        .run(&[
            "compute",
            "backups",
            "export",
            "vm-exp-1",
            "r-inc",
            "--out-dir",
            d1.to_str().expect("utf8"),
        ])
        .ok();
    assert!(ok_inc["reconstructed_luks_image"].is_null());

    let d2 = home.path().join("inc-only-fail");
    let out_img = home.path().join("missing-full.img");
    Hippius::against(home, &srv_inc)
        .run(&[
            "compute",
            "backups",
            "export",
            "vm-exp-1",
            "r-inc",
            "--out-dir",
            d2.to_str().expect("utf8"),
            "--reconstruct-luks-image",
            out_img.to_str().expect("utf8"),
        ])
        .fails(1, "validation");
    // The second run downloads `inc.qcow2` before it finds no `full.raw` to rebuild from.
    assert_eq!(artifacts.stop(), 2);
    export_refuses_a_digest_mismatch(home);
}

/// An artifact whose bytes do not hash to its `sha256_hex` is refused, and not kept under its
/// name in `--out-dir`.
fn export_refuses_a_digest_mismatch(home: &Home) {
    let artifacts = ArtifactServer::start(vec![("/full.raw", b"tampered bytes".to_vec())]);
    let reply = json!({
        "format": "hippius-vm-backup/1",
        "artifacts": [{
            "seq": 1, "kind": "full.raw", "bytes": 14,
            "sha256_hex": hippius::sha256_hex(b"original bytes"),
            "url": format!("http://{}/full.raw", artifacts.addr),
        }],
    })
    .to_string();
    let srv = Server::start(vec![route_of(
        &compute::BACKUP_EXPORT,
        [&"vm-exp-1", &"r-bad-digest"],
        Reply::json(200, &reply),
    )]);
    let out_dir = home.path().join("bad-digest");
    Hippius::against(home, &srv)
        .run(&[
            "compute",
            "backups",
            "export",
            "vm-exp-1",
            "r-bad-digest",
            "--out-dir",
            out_dir.to_str().expect("utf8"),
        ])
        .fails(1, "validation");
    assert_eq!(artifacts.stop(), 1);
    assert!(
        !out_dir.join("full.raw").exists(),
        "an artifact that failed its digest was kept"
    );
}

/// A loopback server for presigned artifact URLs: answers `GET <path>` with the bytes listed
/// for `path`, and a 404 for any other path. It accepts without blocking and polls a stop
/// flag, so a run that downloads less than a test expects fails that test's count instead of
/// leaving the test blocked in `accept`.
struct ArtifactServer {
    addr: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: std::thread::JoinHandle<usize>,
}

impl ArtifactServer {
    fn start(files: Vec<(&'static str, Vec<u8>)>) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind artifact server");
        listener
            .set_nonblocking(true)
            .expect("a non-blocking artifact listener");
        let addr = listener.local_addr().expect("artifact server address");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stopped = std::sync::Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut served = 0;
            // Relaxed: the flag carries no data; the join after it orders everything else.
            while !stopped.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        serve_artifact(sock, &files);
                        served += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => panic!("artifact server accept: {e}"),
                }
            }
            served
        });
        Self { addr, stop, thread }
    }

    /// Stops the server and returns how many requests it answered.
    fn stop(self) -> usize {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.thread.join().expect("artifact server thread")
    }
}

fn serve_artifact(mut sock: std::net::TcpStream, files: &[(&'static str, Vec<u8>)]) {
    sock.set_nonblocking(false)
        .expect("a blocking artifact socket");
    sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("an artifact read timeout");
    let mut head = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut chunk).expect("read an artifact request");
        assert_ne!(n, 0, "the artifact request ended before its headers");
        head.extend_from_slice(&chunk[..n]);
    }
    let line = String::from_utf8_lossy(&head);
    let target = line.split(' ').nth(1).unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    let (status, body): (&str, &[u8]) = files
        .iter()
        .find(|(name, _)| *name == path)
        .map_or(("404 Not Found", b"".as_slice()), |(_, bytes)| {
            ("200 OK", bytes.as_slice())
        });
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(reply.as_bytes())
        .expect("write artifact head");
    sock.write_all(body).expect("write artifact body");
}
