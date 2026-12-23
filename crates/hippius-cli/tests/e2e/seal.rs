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
    KeyMode, ObservedBootDigests, ReleaseGrantInput, ReleaseRefusal, SealStateFile,
    UnlockedSealVault, default_state_path, default_vault_path,
};
use serde_json::{Value, json};

use crate::common::terminal::{Screen, pty};
use crate::common::{self, Hippius, Home, Reply, Server, route_of};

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
        .json();
    assert_eq!(before["initialized"], false);
    assert!(before["guardian_pubkey"].is_null());

    // Without --mnemonic-out on non-TTY stderr, init refuses before creating the vault.
    Hippius::against(&home, &srv)
        .stdin(format!("{PASS}\n").as_bytes())
        .run(&["compute", "seal", "init", "--passphrase-stdin"])
        .fails(2, "usage");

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
        .json();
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
        .json();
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
        .json();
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
    verify_restore_status_and_approve_reinit(&home, &srv, &phrase_path, &pubkey);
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
        .json();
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
            },
            now_unix: 1000,
        })
        .expect("grant release");
        Ok(())
    })
    .expect("persist seal state");

    let status = Hippius::against(home, srv)
        .run(&["compute", "seal", "status"])
        .json();
    assert_eq!(status["initialized"], true);
    assert_eq!(status["vms"][0]["vm_id"], "vm-1a2b");
    assert_eq!(status["vms"][0]["verity_root_hash"], pinned_verity);

    Hippius::against(home, srv)
        .run(&["compute", "seal", "approve-reinit", "vm-1a2b"])
        .fails(2, "confirmation_required");

    let approved = Hippius::against(home, srv)
        .run(&["compute", "seal", "approve-reinit", "vm-1a2b", "--yes"])
        .json();
    assert_eq!(approved["reinit_allowed"], true);
    assert_eq!(approved["confirmed_stamp"], 0);
    assert_eq!(approved["stamp_epoch"], 1);
}

#[test]
fn seal_interactive_pty_init_and_passphrase_mismatch() {
    let home = Home::new();

    // Passphrase confirmation mismatch at a real PTY fails exit 2 without creating a vault.
    let (code, shown) = run_seal_at_terminal(
        &home,
        &["compute", "seal", "init"],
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

    // Matching passphrases at a real PTY create the vault and display the 24-word phrase once.
    let (code, shown) = run_seal_at_terminal(
        &home,
        &["compute", "seal", "init"],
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
    assert!(shown.contains("24-word BIP-39 recovery phrase"), "{shown}");
    assert!(!shown.contains(PASS), "passphrase echoed on PTY: {shown}");

    // Extract the 24-word phrase from the PTY output and run interactive PTY `seal backup-check`.
    let phrase_line = shown
        .lines()
        .find_map(|l| {
            l.strip_prefix("note: ")
                .filter(|s| s.split_whitespace().count() == 24)
        })
        .expect("24-word phrase line in PTY output");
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
        .json();
    Hippius::against(&home, &srv_empty)
        .run(&["--dry-run", "compute", "seal", "backup-check"])
        .json();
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
        .json();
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
        .json();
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
        .json();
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
        .json();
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
    exercise_extra_unlock_and_create_error_branches(home);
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
    assert_eq!(wrong_run.code(), Some(1));
    assert!(wrong_run.stdout().contains("vm-w1"));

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
        .json();
    assert_eq!(ok_doc["vm_id"], "vm-w2");
}

fn exercise_extra_unlock_and_create_error_branches(home: &Home) {
    let srv_empty = Server::start(vec![]);
    // Non-TTY prompt refusal without --passphrase-stdin, and non-UTF8 stdin refusal.
    Hippius::against(home, &srv_empty)
        .run(&["compute", "vms", "unlock", "vm-1"])
        .fails(2, "usage");
    Hippius::against(home, &srv_empty)
        .stdin(b"\xff\xfe\n")
        .run(&["compute", "vms", "unlock", "vm-1", "--passphrase-stdin"])
        .fails(2, "usage");

    // `vms create --sealed --wait` with `{}` (no vm_id) + wrong passphrase, and with awaiting_guardian + 503 ticket.
    let srv_noid = Server::start(vec![route_of(
        &compute::VM_CREATE,
        [],
        Reply::json(202, "{}"),
    )]);
    let r_noid = Hippius::against(home, &srv_noid).stdin(b"wrong\n").run(&[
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
    assert_eq!(r_noid.code(), Some(1));

    let srv_503 = Server::start(vec![
        route_of(
            &compute::VM_CREATE,
            [],
            Reply::json(
                202,
                &json!({"vm_id":"vm-w3","status":"provisioning","boot_phase":"awaiting_guardian"})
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
    assert_eq!(r_503.code(), Some(1));
    assert!(r_503.stdout().contains("vm-w3"));
}

#[test]
fn backup_export_downloads_verifies_sha256_and_reconstructs_qcow2_luks_image() {
    let home = Home::new();
    let full_bytes = vec![0x11_u8; 65_536];
    let full_sha = hippius::sha256_hex(&full_bytes);
    let manifest_bytes = br#"{"format":"hippius-vm-backup/1","vm_id":"vm-exp-1"}"#.to_vec();
    let manifest_sha = hippius::sha256_hex(&manifest_bytes);

    // Local loopback HTTP server serving the 2 artifacts.
    let art_listener = TcpListener::bind("127.0.0.1:0").expect("bind artifact server");
    let art_addr = art_listener.local_addr().expect("local addr");
    let full_cl = full_bytes.clone();
    let man_cl = manifest_bytes.clone();
    let art_thread = std::thread::spawn(move || {
        for body in [full_cl, man_cl] {
            let (mut sock, _) = art_listener.accept().expect("accept");
            let mut req_buf = [0_u8; 1024];
            drop(sock.read(&mut req_buf));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(head.as_bytes()).expect("write head");
            sock.write_all(&body).expect("write body");
        }
    });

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
    let doc = run.json();
    art_thread.join().expect("artifact server thread");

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
    let art_l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let art_a = art_l.local_addr().expect("addr");
    let art_t = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = art_l.accept().expect("accept");
            let mut b = [0_u8; 512];
            drop(s.read(&mut b));
            let h = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                inc_bytes.len()
            );
            s.write_all(h.as_bytes()).expect("head");
            s.write_all(&inc_bytes).expect("body");
        }
    });
    let reply = json!({
        "format": "hippius-vm-backup/1",
        "artifacts": [{
            "seq": 1, "kind": "inc.qcow2", "bytes": 11,
            "sha256_hex": inc_sha, "url": format!("http://{art_a}/inc.qcow2"),
        }],
    })
    .to_string();
    let srv_inc = Server::start(vec![
        route_of(
            &compute::BACKUP_EXPORT,
            [&"vm-exp-1", &"r-inc"],
            Reply::json(200, &reply),
        ),
        route_of(
            &compute::BACKUP_EXPORT,
            [&"vm-exp-1", &"r-inc"],
            Reply::json(200, &reply),
        ),
    ]);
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
        .json();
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
    art_t.join().expect("join");
}

/// Pins vm-up's first boot, then records a refused boot of another kernel and initrd: the state
/// an unlock leaves when the provider upgraded them.
fn record_proposed_upgrade(home: &Home, kernel: &str, initrd: &str) {
    let spath = default_state_path(Some(home.path().to_path_buf())).expect("state path");
    let verity = "a1".repeat(32);
    let boot = |kernel_sha256, initrd_sha256, share, now_unix| ReleaseGrantInput {
        vm_id: "vm-up",
        key_mode: KeyMode::Customer,
        requested_share_version: share,
        product_label: "Genoa",
        chip_id_hex: "0102",
        measurement_hex: "aa",
        boot_digests: ObservedBootDigests {
            kernel_sha256,
            initrd_sha256,
            verity_root_hash: &verity,
            userdata_sha256: None,
        },
        now_unix,
    };
    let (pinned_kernel, pinned_initrd) = ("11".repeat(32), "22".repeat(32));
    SealStateFile::transact(&spath, |st| {
        st.grant_release(boot(&pinned_kernel, &pinned_initrd, None, 1000))
            .expect("first boot pins its digests");
        let refused = st.grant_release(boot(kernel, initrd, Some(1), 2000));
        assert_eq!(refused, Err(ReleaseRefusal::UpgradeAwaitingApproval));
        Ok(())
    })
    .expect("persist seal state");
}

#[test]
fn approve_upgrade_pins_only_the_digests_the_user_checked_and_confirmed() {
    let home = Home::new();
    let (kernel, initrd) = ("33".repeat(32), "44".repeat(32));
    let seal = |args: &[&str]| {
        let mut all = vec!["compute", "seal"];
        all.extend_from_slice(args);
        Hippius::new(&home).run(&all)
    };
    let approve = |kernel: &str, extra: &[&str]| {
        let mut args = vec![
            "approve-upgrade",
            "vm-up",
            "--kernel-sha256",
            kernel,
            "--initrd-sha256",
            &initrd,
        ];
        args.extend_from_slice(extra);
        seal(&args)
    };

    // Nothing recorded yet for the VM.
    approve(&kernel, &["--yes"]).fails(1, "not_found");
    let dry = seal(&["approve-upgrade", "vm-up", "--dry-run"]).ok();
    assert_eq!(dry["kernel_sha256"], Value::Null);
    assert_eq!(dry["previous_kernel_sha256"], Value::Null);

    record_proposed_upgrade(&home, &kernel, &initrd);
    let status = seal(&["status"]).ok();
    assert_eq!(status["vms"][0]["kernel_sha256"], "11".repeat(32));
    assert_eq!(
        status["vms"][0]["proposed_upgrade"]["kernel_sha256"],
        kernel
    );

    let expected = json!({
        "vm_id": "vm-up",
        "previous_kernel_sha256": "11".repeat(32),
        "previous_initrd_sha256": "22".repeat(32),
        "kernel_sha256": kernel,
        "initrd_sha256": initrd,
        "observed_unix": 2000,
    });
    let dry = seal(&["approve-upgrade", "vm-up", "--dry-run"]).ok();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["action"], "seal_approve_upgrade");
    for (key, value) in expected.as_object().expect("object") {
        assert_eq!(&dry[key], value, "{key}");
    }

    // A real run names the digests it approves; without them, or unconfirmed, or with digests
    // other than those waiting, the pin stays.
    seal(&["approve-upgrade", "vm-up", "--yes"]).fails(2, "usage");
    approve(&kernel, &[]).fails(2, "confirmation_required");
    approve(&"55".repeat(32), &["--yes"]).fails(1, "conflict");
    let status = seal(&["status"]).ok();
    assert_eq!(status["vms"][0]["kernel_sha256"], "11".repeat(32));

    let approved = approve(&kernel.to_ascii_uppercase(), &["--yes"]).ok();
    assert_eq!(approved, expected);
    let status = seal(&["status"]).ok();
    assert_eq!(status["vms"][0]["kernel_sha256"], kernel);
    assert_eq!(status["vms"][0]["initrd_sha256"], initrd);
    assert_eq!(status["vms"][0]["proposed_upgrade"], Value::Null);

    // The proposal is spent; a dry run now shows the new pin and nothing waiting.
    approve(&kernel, &["--yes"]).fails(1, "not_found");
    let dry = seal(&["approve-upgrade", "vm-up", "--dry-run"]).ok();
    assert_eq!(dry["previous_kernel_sha256"], kernel);
    assert_eq!(dry["kernel_sha256"], Value::Null);
}
