//! End-to-end tests for `hippius sandbox`: control-plane lifecycle (`create` with auto-generated
//! Ed25519 owner key, conditional private-network setup guidance, and wait polling; `list`; `get`;
//! `extend`; `delete`), zero-install L4 WebSocket tunnel + `--direct` dry-run planning, and local
//! SEV-SNP RA-TLS mTLS attestation gating (`exec`, `cp`, `ls`, `rm`).

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;

use ed25519_dalek::SigningKey;
use hippius::routes::sandboxes;
use serde_json::{Value, json};

use crate::common::{
    Hippius, Home, Reply, Run, Server, draft, permission_bits_apply, route_each_of, route_of,
};

const SBX: &str = "sbx_0123456789abcdef01234567";

fn hex_of(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            write!(out, "{b:02x}").expect("write hex");
            out
        })
}

fn sandbox_json(id: &str, status: &str, owner_pk: &str, verified: bool, error: &str) -> String {
    json!({
        "id": id,
        "sandbox_id": id,
        "vm_id": "vm-sbx-1",
        "status": status,
        "template": "python-3.12",
        "size": "medium",
        "flavor": "medium",
        "disk_tier": "nvme",
        "region": "DE",
        "ttl_seconds": 900,
        "owner_ed25519_pk": owner_pk,
        "wt0_ip": "100.64.0.10",
        "agent_endpoint": "https://100.64.0.10:8443",
        "metadata": {},
        "created_at": "2026-12-09T18:00:00Z",
        "launched_at": "2026-12-09T18:00:02Z",
        "ready_at": if status == "ready" { Value::from("2026-12-09T18:00:18Z") } else { Value::Null },
        "expires_at": "2026-12-09T18:15:00Z",
        "last_heartbeat_at": if verified { Value::from("2026-12-09T18:00:18Z") } else { Value::Null },
        "teardown_requested_at": null,
        "stopped_at": if status == "stopped" { Value::from("2026-12-09T18:05:00Z") } else { Value::Null },
        "phases": {"placement": "2026-12-09T18:00:01Z", "attested": "2026-12-09T18:00:15Z"},
        "phase_durations": {"launch_to_ready_ms": 16000},
        "attestation": {
            "verified": verified,
            "verdict": if verified { "attested" } else { "pending" },
            "attested_at": if verified { Value::from("2026-12-09T18:00:15Z") } else { Value::Null },
            "product": "Milan",
            "measurement": "ab".repeat(48),
            "agent_ed25519_pk": "cd".repeat(32),
            "ratls_spki_sha256": "ef".repeat(32),
        },
        "billed_seconds": 60,
        "estimated_cost": "0.002500",
        "error": error,
        "refusal": {},
    })
    .to_string()
}

/// A failure that keeps what was done: exit 1, the document on stdout, and one JSON error object
/// with `code` on stderr. Returns the document and the object's `error` field.
fn fails_with_document(run: &Run, code: &str) -> (Value, Value) {
    assert_eq!(run.code(), Some(1), "stderr: {}", run.stderr());
    let document: Value = serde_json::from_str(run.stdout()).expect("stdout is one JSON document");
    let stderr = run.stderr();
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    let error: Value = serde_json::from_str(stderr).expect("stderr is one JSON object");
    assert_eq!(error["error"]["code"], code, "{stderr}");
    (document, error["error"].clone())
}

fn write_owner_key(home: &Home, name: &str, seed: [u8; 32]) -> (std::path::PathBuf, String) {
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex_of(sk.verifying_key().as_bytes());
    let path = home.file(name, format!("{}\n", hex_of(&seed)).as_bytes());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod test owner key");
    (path, pk_hex)
}

#[test]
fn create_confirms_and_dry_runs_tunnel_and_direct_modes() {
    let home = Home::new();
    let empty_srv = Server::start(vec![]);

    Hippius::against(&home, &empty_srv)
        .run(&["sandbox", "create", "--template", "python-3.12"])
        .fails(2, "confirmation_required");

    // Dry-run with --env in default tunnel mode lists POST /api/compute/sandboxes/ followed by
    // POST /api/compute/sandboxes/<the sandbox_id the launch returns>/tunnel-ticket/, NEVER sends
    // --env secret values to api.hippius.com, and does not write sandbox_owner.key.
    let dry = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "create",
            "--template",
            "python-3.12",
            "--flavor",
            "medium",
            "--region",
            "de",
            "--ttl",
            "900",
            "--env",
            "SECRET_KEY=never_sent_to_api",
            "--request-netbird-setup-key",
        ])
        .ok();
    assert_eq!(dry["confirmation"], true);
    assert_eq!(dry["requests"].as_array().unwrap().len(), 2);
    let dry_body = &dry["requests"][0]["body"];
    assert_eq!(dry_body["template"], json!("python-3.12"));
    assert_eq!(dry_body["flavor"], json!("medium"));
    assert_eq!(dry_body["region"], json!("DE"));
    assert_eq!(dry_body["ttl_seconds"], json!(900));
    assert_eq!(dry_body["request_netbird_setup_key"], json!(true));
    assert!(dry_body.get("env").is_none());
    // With no owner key file yet, the dry run cannot know the key a real launch generates, so
    // it names a placeholder rather than a random key.
    assert_eq!(
        dry_body["owner_ed25519_pk"],
        json!("<the public key of the owner key hippius generates>")
    );
    assert!(
        dry["requests"][1]["url"]
            .as_str()
            .unwrap()
            .ends_with("/api/compute/sandboxes/<the sandbox_id the launch returns>/tunnel-ticket/")
    );
    assert_eq!(dry["requests"][1]["body"], json!({}));
    assert!(!dry.to_string().contains("never_sent_to_api"));
    assert!(
        !home
            .path()
            .join(".config/hippius/sandbox_owner.key")
            .exists()
    );

    // Dry-run with --env --direct lists ONLY POST /api/compute/sandboxes/ (no tunnel ticket).
    let dry_direct = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "create",
            "--env",
            "SECRET_KEY=never_sent_to_api",
            "--direct",
        ])
        .ok();
    assert_eq!(dry_direct["requests"].as_array().unwrap().len(), 1);
    // Two dry runs print the same body.
    let again = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "create",
            "--env",
            "SECRET_KEY=never_sent_to_api",
            "--direct",
        ])
        .ok();
    assert_eq!(again, dry_direct);
    assert!(empty_srv.requests().is_empty());

    // With a key file on disk, the dry run names its public key, the one a real run sends.
    let owner_dir = home.path().join(".config/hippius");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (_, pk_hex) = write_owner_key(&home, ".config/hippius/sandbox_owner.key", [0x33_u8; 32]);
    let dry_keyed = Hippius::against(&home, &empty_srv)
        .run(&["--dry-run", "sandbox", "create"])
        .ok();
    assert_eq!(
        dry_keyed["requests"][0]["body"]["owner_ed25519_pk"],
        json!(pk_hex)
    );
}

#[test]
fn create_trial_daily_launch_cap_is_not_retryable() {
    let home = Home::new();
    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(
            429,
            &json!({
                "error": "Promo-trial daily launch limit (3) reached for this account.",
                "code": "trial_daily_account_limit",
                "limit": 3,
            })
            .to_string(),
        ),
    )]);
    let err = Hippius::against(&home, &srv)
        .run(&["sandbox", "create", "--no-wait", "--yes"])
        .fails(1, "rate_limited");
    assert_eq!(err["retryable"], json!(false));
    assert_eq!(err["retry_after_ms"], Value::Null);
    assert_eq!(err["http_status"], json!(429));
    let hint = err["hint"].as_str().unwrap();
    assert!(hint.contains("3 in any 24 hours"), "{hint}");
    assert!(
        hint.contains("`created_at` in `hippius sandbox list`"),
        "{hint}"
    );
    assert!(!hint.contains("midnight"), "{hint}");
    assert!(!hint.contains("wait a minute"), "{hint}");
}

/// Ctrl-C while the launch waits for its answer (#228): the launch may have gone through, so
/// the run says so on stderr, with the idempotency key the API deduplicates on, then dies by the
/// signal as the default action would, so a shell loop stops too; SIGTERM the same.
#[test]
fn create_interrupted_before_the_launch_answer_says_it_may_have_launched() {
    let home = Home::new();
    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::never(),
    )]);
    let args = [
        "sandbox",
        "create",
        "--idempotency-key",
        "idem-int-1",
        "--yes",
    ];
    let run =
        Hippius::against(&home, &srv).run_signalled(&args, &srv, 1, rustix::process::Signal::INT);
    run.assert_ended_by(rustix::process::Signal::INT);
    assert_eq!(run.stdout(), "");
    let err: Value = serde_json::from_str(run.stderr()).expect("one JSON error object");
    let err = &err["error"];
    assert_eq!(err["code"], json!("unavailable"));
    assert_eq!(err["side_effects"], json!("partial"));
    assert_eq!(err["retryable"], json!(false));
    assert_eq!(err["http_status"], Value::Null);
    assert_eq!(err["details"], json!({"idempotency_key": "idem-int-1"}));
    let message = err["message"].as_str().unwrap();
    assert!(
        message.contains("a sandbox may have been launched"),
        "{message}"
    );
    assert_eq!(
        err["hint"],
        json!(
            "run `hippius sandbox list` to see whether it was launched before running the \
             command again with the same `--idempotency-key idem-int-1`, which the API \
             deduplicates on"
        )
    );
    assert_eq!(
        srv.only_request().header("idempotency-key"),
        Some("idem-int-1")
    );

    // Text mode, SIGTERM, and no key: the hint checks before launching again.
    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::never(),
    )]);
    let args = ["--output", "text", "sandbox", "create", "--yes"];
    let run =
        Hippius::against(&home, &srv).run_signalled(&args, &srv, 1, rustix::process::Signal::TERM);
    run.assert_ended_by(rustix::process::Signal::TERM);
    assert_eq!(run.stdout(), "");
    assert_eq!(
        run.stderr(),
        "error: the run was interrupted after the sandbox launch was sent and before its answer \
         came, so a sandbox may have been launched and billed\nhint: run `hippius sandbox list` \
         to see whether it was launched before running the command again\n"
    );
}

/// A SIGINT ignored when `hippius` started, as in a background job, stays ignored after the
/// launch is sent: the handler catches SIGTERM only, which still reports the launch. Linux only:
/// elsewhere `hippius` cannot read the disposition (src/interrupt.rs).
#[cfg(target_os = "linux")]
#[test]
fn create_leaves_a_sigint_ignored_at_start_ignored() {
    let home = Home::new();
    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::never(),
    )]);
    // `sh` sets SIGINT to ignored, and `exec` keeps that for `hippius`.
    let mut command = crate::common::command_at(std::path::Path::new("/bin/sh"), &home);
    command
        .args([
            "-c",
            "trap '' INT; exec \"$0\" \"$@\"",
            env!("CARGO_BIN_EXE_hippius"),
            "sandbox",
            "create",
            "--yes",
        ])
        .env("HIPPIUS_API_URL", srv.url())
        .env("HIPPIUS_TOKEN", crate::common::TOKEN)
        .env("HIPPIUS_TOKEN_ORIGIN", srv.url())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = command.spawn().expect("spawn hippius");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while srv.requests().is_empty() {
        assert!(std::time::Instant::now() < deadline, "no launch was sent");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    // No wait between the two signals: an ignored signal is discarded when it is sent
    // (signal(7)), so with SIGINT ignored the run always ends by SIGTERM. Were SIGINT caught,
    // both would be pending on one thread, and which signal the run then dies by depends on
    // which handler runs last and on what the watcher has read by then: the run usually, not
    // always, ends by SIGINT. So this test never fails on correct code, and catches a caught
    // SIGINT with high probability rather than certainty.
    let pid = rustix::process::Pid::from_child(&child);
    rustix::process::kill_process(pid, rustix::process::Signal::INT).expect("signal hippius");
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("signal hippius");
    let output = crate::common::check_output(crate::common::finish(
        child,
        None,
        &["sandbox", "create", "--yes"],
    ));
    let stderr = String::from_utf8_lossy(&output.stderr);
    crate::common::assert_ended_by(output.status, rustix::process::Signal::TERM, &stderr);
    let err: Value = serde_json::from_str(&stderr).expect("one JSON error object");
    assert_eq!(err["error"]["code"], json!("unavailable"));
}

/// Ctrl-C during the wait for `ready` (#228): the launch answer goes to stdout, so the id is
/// not lost, beside a `partial_failure` that names the sandbox, and the run dies by SIGINT.
#[test]
fn create_interrupted_while_waiting_prints_the_launched_sandbox() {
    let home = Home::new();
    let launched = sandbox_json(SBX, "pending", &"aa".repeat(32), false, "");
    let srv = Server::start(vec![
        route_of(&sandboxes::SANDBOX_CREATE, [], Reply::json(201, &launched)),
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(
                200,
                &sandbox_json(SBX, "booting", &"aa".repeat(32), false, ""),
            ),
        ),
    ]);
    let args = ["sandbox", "create", "--wait", "--yes"];
    let run =
        Hippius::against(&home, &srv).run_signalled(&args, &srv, 2, rustix::process::Signal::INT);
    run.assert_ended_by(rustix::process::Signal::INT);
    assert_eq!(
        run.json(),
        serde_json::from_str::<Value>(&launched).unwrap()
    );
    let err: Value = serde_json::from_str(run.stderr()).expect("one JSON error object");
    let err = &err["error"];
    assert_eq!(err["code"], json!("partial_failure"));
    assert_eq!(err["side_effects"], json!("partial"));
    assert_eq!(
        err["message"],
        json!(format!(
            "the run was interrupted after it launched the sandbox `{SBX}`, which runs and is \
             billed until it expires or is deleted"
        ))
    );
    assert_eq!(
        err["hint"],
        json!(format!(
            "run `hippius sandbox get {SBX}` to see where the sandbox stands"
        ))
    );
}

/// Ctrl-C while the `convert-to-vm` launch waits for its answer (#239): a VM may have been
/// launched and billed, so the run says so, names how to find and delete it, and dies by the
/// signal; SIGTERM in text mode the same.
#[test]
fn convert_interrupted_before_the_launch_answer_says_a_vm_may_have_launched() {
    let home = Home::new();
    let pk_hex = "aa".repeat(32);
    let start = || {
        Server::start(vec![
            route_of(
                &sandboxes::SANDBOX,
                [&SBX],
                Reply::json(200, &sandbox_json(SBX, "ready", &pk_hex, true, "")),
            ),
            route_of(&sandboxes::SANDBOX_CONVERT_TO_VM, [&SBX], Reply::never()),
        ])
    };
    let args = [
        "sandbox",
        "convert-to-vm",
        SBX,
        "--ssh-key-id",
        "1",
        "--skip-files",
        "--yes",
    ];
    let srv = start();
    let run =
        Hippius::against(&home, &srv).run_signalled(&args, &srv, 2, rustix::process::Signal::INT);
    run.assert_ended_by(rustix::process::Signal::INT);
    assert_eq!(run.stdout(), "");
    let err: Value = serde_json::from_str(run.stderr()).expect("one JSON error object");
    let err = &err["error"];
    assert_eq!(err["code"], json!("unavailable"));
    assert_eq!(err["side_effects"], json!("partial"));
    assert_eq!(err["retryable"], json!(false));
    assert_eq!(
        err["hint"],
        json!(
            "run `hippius compute vms list` to see whether it was launched, and `hippius \
             compute vms delete <vm_id> --yes` to delete it"
        )
    );

    let srv = start();
    let mut text = vec!["--output", "text"];
    text.extend(args);
    let run =
        Hippius::against(&home, &srv).run_signalled(&text, &srv, 2, rustix::process::Signal::TERM);
    run.assert_ended_by(rustix::process::Signal::TERM);
    assert_eq!(run.stdout(), "");
    assert_eq!(
        run.stderr(),
        format!(
            "error: the run was interrupted after the launch of a VM from the sandbox `{SBX}` \
             was sent and before its answer came, so a VM may have been launched and billed\n\
             hint: run `hippius compute vms list` to see whether it was launched, and `hippius \
             compute vms delete <vm_id> --yes` to delete it\n"
        )
    );
}

/// Ctrl-C while `convert-to-vm` waits for the new VM to run (#239): the VM's id goes to stdout
/// in the conversion document, beside a `partial_failure` whose hint names how to delete it,
/// and the run dies by SIGINT.
#[test]
fn convert_interrupted_while_waiting_prints_the_new_vm() {
    use hippius::routes::compute;

    let home = Home::new();
    let conv = json!({
        "sandbox_id": SBX,
        "sandbox_template": "python-3.12",
        "converted_at": "2026-12-14T18:00:00Z",
        "vm": {"vm_id": "vm-conv-int", "status": "provisioning", "key_mode": "hippius"},
    })
    .to_string();
    let srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", &"aa".repeat(32), true, "")),
        ),
        route_of(
            &sandboxes::SANDBOX_CONVERT_TO_VM,
            [&SBX],
            Reply::json(202, &conv),
        ),
        route_of(
            &compute::VM,
            [&"vm-conv-int"],
            Reply::json(
                200,
                &json!({"vm_id": "vm-conv-int", "status": "provisioning"}).to_string(),
            ),
        ),
    ]);
    let args = [
        "sandbox",
        "convert-to-vm",
        SBX,
        "--ssh-key-id",
        "1",
        "--skip-files",
        "--keep-sandbox",
        "--yes",
    ];
    let run =
        Hippius::against(&home, &srv).run_signalled(&args, &srv, 3, rustix::process::Signal::INT);
    run.assert_ended_by(rustix::process::Signal::INT);
    assert_eq!(
        run.json(),
        json!({
            "sandbox_id": SBX,
            "vm_id": "vm-conv-int",
            "status": "provisioning",
            "key_mode": "hippius",
            "files_migrated": false,
            "archive_sha256": null,
            "sandbox_deleted": false,
            "ssh_command": "hippius compute vms ssh vm-conv-int",
        })
    );
    let err: Value = serde_json::from_str(run.stderr()).expect("one JSON error object");
    let err = &err["error"];
    assert_eq!(err["code"], json!("partial_failure"));
    assert_eq!(err["side_effects"], json!("partial"));
    assert_eq!(
        err["message"],
        json!(format!(
            "the run was interrupted after it launched the VM `vm-conv-int` from the sandbox \
             `{SBX}`, which runs and is billed until it is deleted"
        ))
    );
    assert_eq!(
        err["hint"],
        json!(
            "run `hippius compute vms list` to see where the VM stands, or `hippius compute vms \
             delete vm-conv-int --yes` to delete it"
        )
    );
}

/// Ctrl-C while `convert-to-vm` deletes the source sandbox (#239): the sandbox may be gone, so
/// the VM may hold the only copy of its files. The report says so, leaves `sandbox_deleted`
/// unknown (`null`), and never suggests deleting the VM.
#[test]
fn convert_interrupted_while_deleting_the_sandbox_never_suggests_deleting_the_vm() {
    use hippius::routes::compute;

    let home = Home::new();
    let conv = json!({
        "sandbox_id": SBX,
        "sandbox_template": "python-3.12",
        "converted_at": "2026-12-14T18:00:00Z",
        "vm": {"vm_id": "vm-conv-del", "status": "provisioning", "key_mode": "hippius"},
    })
    .to_string();
    let srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", &"aa".repeat(32), true, "")),
        ),
        route_of(
            &sandboxes::SANDBOX_CONVERT_TO_VM,
            [&SBX],
            Reply::json(202, &conv),
        ),
        route_of(
            &compute::VM,
            [&"vm-conv-del"],
            Reply::json(
                200,
                &json!({"vm_id": "vm-conv-del", "status": "running"}).to_string(),
            ),
        ),
        route_of(&sandboxes::SANDBOX_DELETE, [&SBX], Reply::never()),
    ]);
    let args = [
        "sandbox",
        "convert-to-vm",
        SBX,
        "--ssh-key-id",
        "1",
        "--skip-files",
        "--yes",
    ];
    let run =
        Hippius::against(&home, &srv).run_signalled(&args, &srv, 4, rustix::process::Signal::INT);
    run.assert_ended_by(rustix::process::Signal::INT);
    let doc = run.json();
    assert_eq!(doc["vm_id"], json!("vm-conv-del"));
    assert_eq!(doc["status"], json!("running"));
    assert_eq!(doc["sandbox_deleted"], Value::Null);
    assert!(!run.stdout().contains("vms delete"), "{}", run.stdout());
    assert!(!run.stderr().contains("vms delete"), "{}", run.stderr());
    let err: Value = serde_json::from_str(run.stderr()).expect("one JSON error object");
    let err = &err["error"];
    assert_eq!(err["code"], json!("partial_failure"));
    assert_eq!(err["side_effects"], json!("partial"));
    assert_eq!(
        err["message"],
        json!(format!(
            "the run was interrupted while it deleted the sandbox `{SBX}`, after it promoted it \
             to the VM `vm-conv-del`; the sandbox may have been deleted, so the VM may hold the \
             only copy of its files"
        ))
    );
    assert_eq!(
        err["hint"],
        json!(
            "run `hippius sandbox list` to see whether the sandbox still exists, and `hippius \
             compute vms get vm-conv-del` to see the VM"
        )
    );
}

/// The question of `convert-to-vm` names the delete of the sandbox and its disk, and with
/// `--skip-files` that its files are not copied first; `--keep-sandbox` and `--no-wait`, which
/// keep it, name no delete (#268). The refusal without `--yes` is the question, and sends nothing.
#[test]
fn convert_question_names_the_sandbox_delete_and_the_files_it_leaves_behind() {
    let home = Home::new();
    let (key_path, _) = write_owner_key(&home, "owner.key", [0x31; 32]);
    let key = key_path.to_str().expect("utf8 key path");
    let srv = Server::start(vec![]);
    let launch = format!("promote the sandbox `{SBX}` to a persistent VM");
    let delete = format!(", then destroy the sandbox `{SBX}` and erase its disk");
    for (flags, question) in [
        (
            vec!["--skip-files", "--ssh-key-id", "1"],
            format!("{launch}{delete} without copying `/workspace` and `/home/sandbox` to the VM"),
        ),
        (
            vec!["--owner-key-file", key, "--ssh-key-id", "1"],
            format!("{launch}{delete} once `/workspace` and `/home/sandbox` are copied to the VM"),
        ),
        (
            vec!["--skip-files", "--keep-sandbox", "--ssh-key-id", "1"],
            format!("{launch} while keeping the source sandbox"),
        ),
        (
            vec!["--skip-files", "--no-wait", "--ssh-key-id", "1"],
            launch,
        ),
    ] {
        let mut argv = vec!["sandbox", "convert-to-vm", SBX];
        argv.extend(&flags);
        let refused = Hippius::against(&home, &srv)
            .run(&argv)
            .fails(2, "confirmation_required");
        assert_eq!(
            refused["message"],
            json!(format!("this would {question}, and `--yes` was not passed")),
            "{flags:?}"
        );
    }
    assert!(srv.requests().is_empty());
}

/// Without `--skip-files`, a dry run names the resume a paused sandbox gets before its files
/// are exported, which only the real run's read can tell is needed (#268).
#[test]
fn convert_dry_run_names_the_resume_of_a_paused_sandbox() {
    let home = Home::new();
    let srv = Server::start(vec![]);
    let dry = Hippius::against(&home, &srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "convert-to-vm",
            SBX,
            "--ssh-key-id",
            "1",
        ])
        .ok();
    let resume = &dry["may_resume_first"];
    assert_eq!(resume["method"], json!("POST"));
    assert!(
        resume["url"]
            .as_str()
            .expect("a url")
            .ends_with(&format!("/api/compute/sandboxes/{SBX}/start/")),
        "{resume}"
    );
    assert_eq!(resume["body"], json!({}));
    let urls: Vec<&Value> = dry["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .map(|request| &request["url"])
        .collect();
    assert!(
        urls.iter()
            .all(|url| !url.as_str().unwrap_or_default().ends_with("/start/")),
        "{urls:?}"
    );

    let skipped = Hippius::against(&home, &srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "convert-to-vm",
            SBX,
            "--skip-files",
            "--ssh-key-id",
            "1",
        ])
        .ok();
    assert!(skipped.get("may_resume_first").is_none(), "{skipped}");
    assert!(srv.requests().is_empty());
}

#[test]
fn create_auto_generates_owner_key_polls_until_ready_and_gates_setup_notes() {
    let home = Home::new();

    // Default zero-install launch does NOT ask for a setup key and emits NO private-network
    // setup warning even if the server includes `netbird_setup`.
    let pending_val = pending_with_netbird_setup();
    let default_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &pending_val.to_string()),
        ),
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", &"aa".repeat(32), true, "")),
        ),
    ]);
    let default_run = Hippius::against(&home, &default_srv).run(&[
        "--output",
        "text",
        "sandbox",
        "create",
        "--template",
        "python-3.12",
        "--yes",
    ]);
    assert_eq!(default_run.code(), Some(0), "{}", default_run.stderr());
    assert!(!default_run.stderr().contains("netbird up"));
    let default_create_body: Value =
        serde_json::from_slice(&default_srv.requests()[0].body).unwrap();
    assert!(
        default_create_body
            .get("request_netbird_setup_key")
            .is_none()
    );

    // Explicit --request-netbird-setup-key prints private-network enrollment guidance and polls
    // until ready.
    let poll_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &pending_val.to_string()),
        ),
        route_each_of(
            &sandboxes::SANDBOX,
            [&SBX],
            vec![
                Reply::json(
                    200,
                    &sandbox_json(SBX, "booting", &"aa".repeat(32), false, ""),
                ),
                Reply::json(200, &sandbox_json(SBX, "ready", &"aa".repeat(32), true, "")),
            ],
        ),
    ]);
    let text_run = Hippius::against(&home, &poll_srv).run(&[
        "--output",
        "text",
        "sandbox",
        "create",
        "--template",
        "python-3.12",
        "--request-netbird-setup-key",
        "--yes",
    ]);
    assert_eq!(text_run.code(), Some(0), "{}", text_run.stderr());
    assert!(
        text_run
            .stderr()
            .contains("enroll this device in the account's isolated private network")
    );
    // The one-time key is printed once, in the result, and never on stderr.
    assert!(!text_run.stderr().contains("NB-ONE-TIME-KEY"));
    assert!(text_run.stdout().contains("NB-ONE-TIME-KEY"));
    assert!(text_run.stderr().contains(&format!(
        "note: launched the sandbox `{SBX}`; waiting until it is ready"
    )));

    let key_path = home.path().join(".config/hippius/sandbox_owner.key");
    assert!(key_path.exists());
    if permission_bits_apply() {
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let reqs = poll_srv.requests();
    assert_eq!(reqs.len(), 3);
    let create_body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(create_body["owner_ed25519_pk"].as_str().unwrap().len(), 64);
    assert!(create_body.get("env").is_none());
}

/// A launch answer that holds a one-time `netbird_setup` block, as the API sends it once.
fn pending_with_netbird_setup() -> Value {
    let mut pending: Value =
        serde_json::from_str(&sandbox_json(SBX, "pending", &"aa".repeat(32), false, ""))
            .expect("sandbox_json is JSON");
    pending["netbird_setup"] = json!({
        "enrolled": false,
        "setup_key": "NB-ONE-TIME-KEY",
        "expires_in": 600,
        "management_url": "https://netbird.hippius.com",
        "command": "netbird up --setup-key NB-ONE-TIME-KEY --management-url https://netbird.hippius.com",
    });
    pending
}

#[test]
fn create_that_waits_prints_the_one_time_netbird_setup_in_every_mode() {
    let home = Home::new();
    let pending_val = pending_with_netbird_setup();
    // In JSON mode, and with `--quiet` in text mode, the launch answer's `netbird_setup` block is
    // carried into the ready document the command prints after its wait.
    let ready_srv = || {
        Server::start(vec![
            route_of(
                &sandboxes::SANDBOX_CREATE,
                [],
                Reply::json(201, &pending_val.to_string()),
            ),
            route_of(
                &sandboxes::SANDBOX,
                [&SBX],
                Reply::json(200, &sandbox_json(SBX, "ready", &"aa".repeat(32), true, "")),
            ),
        ])
    };
    let json_srv = ready_srv();
    let doc = Hippius::against(&home, &json_srv)
        .run(&["sandbox", "create", "--request-netbird-setup-key", "--yes"])
        .ok();
    assert_eq!(doc["status"], json!("ready"));
    assert_eq!(doc["netbird_setup"], pending_val["netbird_setup"]);
    let quiet_srv = ready_srv();
    let quiet = Hippius::against(&home, &quiet_srv).run(&[
        "--output",
        "text",
        "--quiet",
        "sandbox",
        "create",
        "--request-netbird-setup-key",
        "--yes",
    ]);
    assert_eq!(quiet.code(), Some(0), "{}", quiet.stderr());
    assert!(quiet.stdout().contains("NB-ONE-TIME-KEY"));
    assert!(quiet.stderr().is_empty(), "{}", quiet.stderr());

    // A wait that ends before `ready` keeps the block in the document it prints.
    let failed_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &pending_val.to_string()),
        ),
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(
                200,
                &sandbox_json(SBX, "failed", &"aa".repeat(32), false, "oom"),
            ),
        ),
    ]);
    let failed = Hippius::against(&home, &failed_srv).run(&[
        "sandbox",
        "create",
        "--request-netbird-setup-key",
        "--yes",
    ]);
    let (printed, _) = fails_with_document(&failed, "partial_failure");
    assert_eq!(printed["status"], json!("failed"));
    assert_eq!(printed["netbird_setup"], pending_val["netbird_setup"]);
}

#[test]
fn create_no_wait_and_custom_owner_key_file_send_exact_public_key() {
    let home = Home::new();
    let (key_path, pk_hex) = write_owner_key(&home, "custom_owner.key", [0x11_u8; 32]);

    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(201, &sandbox_json(SBX, "pending", &pk_hex, false, "")),
    )]);
    let doc = Hippius::against(&home, &srv)
        .run(&[
            "sandbox",
            "create",
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--no-wait",
            "--yes",
        ])
        .ok();
    assert_eq!(doc["sandbox_id"], json!(SBX));
    let reqs = srv.requests();
    assert_eq!(reqs.len(), 1);
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["owner_ed25519_pk"], json!(pk_hex));
}

#[test]
fn list_get_extend_and_delete_cover_control_plane_routes() {
    let home = Home::new();
    let pk = "aa".repeat(32);

    let list_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOXES,
        [],
        Reply::json(
            200,
            &json!({
                "sandboxes": [serde_json::from_str::<Value>(&sandbox_json(SBX, "ready", &pk, true, "")).unwrap()]
            })
            .to_string(),
        ),
    )]);
    let list_doc = Hippius::against(&home, &list_srv)
        .run(&["sandbox", "list", "--status", "ready", "--limit", "10"])
        .ok();
    assert_eq!(list_doc["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_doc["next_page_token"], Value::Null);

    let get_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk, true, "")),
    )]);
    let get_doc = Hippius::against(&home, &get_srv)
        .run(&["sandbox", "get", SBX])
        .ok();
    assert_eq!(get_doc["wt0_ip"], json!("100.64.0.10"));
    assert_eq!(get_doc["agent_endpoint"], json!("https://100.64.0.10:8443"));

    let extend_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_EXTEND,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk, true, "")),
    )]);
    Hippius::against(&home, &extend_srv)
        .run(&["sandbox", "extend", SBX, "--ttl", "600"])
        .fails(2, "confirmation_required");
    let ext_doc = Hippius::against(&home, &extend_srv)
        .run(&["sandbox", "extend", SBX, "--ttl", "600", "--yes"])
        .ok();
    assert_eq!(ext_doc["sandbox_id"], json!(SBX));

    // Extending a stopped sandbox is a conflict no retry fixes, so the hint says what to do.
    let stopped_extend_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_EXTEND,
        [&SBX],
        Reply::json(
            409,
            r#"{"error":"Sandbox is 'stopped' and cannot be extended"}"#,
        ),
    )]);
    let conflict = Hippius::against(&home, &stopped_extend_srv)
        .run(&["sandbox", "extend", SBX, "--ttl", "600", "--yes"])
        .fails(1, "conflict");
    let hint = conflict["hint"].as_str().unwrap();
    assert!(
        hint.contains(&format!("hippius sandbox get {SBX}")),
        "{hint}"
    );
    assert!(hint.contains("hippius sandbox create"), "{hint}");

    let del_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_DELETE,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "stopped", &pk, true, "")),
    )]);
    Hippius::against(&home, &del_srv)
        .run(&["sandbox", "delete", SBX])
        .fails(2, "confirmation_required");
    let del_doc = Hippius::against(&home, &del_srv)
        .run(&["sandbox", "delete", SBX, "--yes"])
        .ok();
    assert_eq!(del_doc["status"], json!("stopped"));
}

#[test]
fn direct_mtls_commands_dry_run_only_control_plane_get_and_fail_closed_on_bad_attestation() {
    let home = Home::new();
    let (key_path, _pk_hex) = write_owner_key(&home, "owner.key", [0x22_u8; 32]);
    let local_file = home.file("upload.txt", b"hello sandbox");
    let empty_srv = Server::start(vec![]);

    // Default zero-install tunnel dry-run of exec, cp, ls, rm shows GET /api/compute/sandboxes/<id>/
    // followed by POST /api/compute/sandboxes/<id>/tunnel-ticket/ (no plaintext payload).
    for argv in [
        vec![
            "--dry-run",
            "sandbox",
            "exec",
            SBX,
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--",
            "python3",
            "-V",
        ],
        vec![
            "--dry-run",
            "sandbox",
            "cp",
            local_file.to_str().unwrap(),
            &format!("{SBX}:/workspace/upload.txt"),
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
        vec![
            "--dry-run",
            "sandbox",
            "ls",
            SBX,
            "/workspace",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
        vec![
            "--dry-run",
            "sandbox",
            "rm",
            SBX,
            "/workspace/upload.txt",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
    ] {
        let dry = Hippius::against(&home, &empty_srv).run(&argv).ok();
        let reqs = dry["requests"].as_array().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0]["method"], json!("GET"));
        assert!(
            reqs[0]["url"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/api/compute/sandboxes/{SBX}/"))
        );
        assert_eq!(reqs[1]["method"], json!("POST"));
        assert!(
            reqs[1]["url"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/api/compute/sandboxes/{SBX}/tunnel-ticket/"))
        );
        assert_eq!(reqs[1]["body"], json!({}));
    }

    // With --direct, dry-run shows ONLY GET /api/compute/sandboxes/<id>/.
    let direct_dry = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "exec",
            SBX,
            "--direct",
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--",
            "python3",
            "-V",
        ])
        .ok();
    assert_eq!(direct_dry["requests"].as_array().unwrap().len(), 1);
    assert_eq!(draft(&direct_dry)["method"], json!("GET"));

    // Calling tunnel-ticket directly via `hippius api` requires `--reveal` because it returns a
    // secret.
    Hippius::against(&home, &empty_srv)
        .run(&[
            "api",
            "POST",
            &format!("/compute/sandboxes/{SBX}/tunnel-ticket/"),
            "--yes",
        ])
        .fails(2, "reveal_required");

    // Missing owner key fails with usage error before any network call, and the hint never
    // tells an agent to launch a billed sandbox to make one.
    let missing = Hippius::against(&home, &empty_srv)
        .run(&["sandbox", "ls", SBX])
        .fails(2, "usage");
    let hint = missing["hint"].as_str().unwrap();
    assert!(hint.contains("--owner-key-file <path>"), "{hint}");
    assert!(!hint.contains("--yes"), "{hint}");
    assert!(empty_srv.requests().is_empty());
}

#[test]
fn dry_runs_of_in_sandbox_commands_need_no_owner_key_file() {
    let home = Home::new();
    let local_file = home.file("upload.txt", b"hello sandbox");
    let empty_srv = Server::start(vec![]);
    let upload_dst = format!("{SBX}:/workspace/upload.txt");
    let download_src = format!("{SBX}:/workspace/out.txt");
    let download_dst = home.path().join("out.txt");
    let job = "job_0123456789abcdef";
    for (argv, confirmation) in [
        (vec!["sandbox", "exec", SBX, "--", "uname", "-a"], false),
        (
            vec!["sandbox", "exec", SBX, "--detach", "--", "sleep", "60"],
            false,
        ),
        (
            vec!["sandbox", "cp", local_file.to_str().unwrap(), &upload_dst],
            false,
        ),
        (
            vec![
                "sandbox",
                "cp",
                &download_src,
                download_dst.to_str().unwrap(),
            ],
            false,
        ),
        (vec!["sandbox", "ls", SBX], false),
        (vec!["sandbox", "rm", SBX, "/workspace/upload.txt"], true),
        (vec!["sandbox", "forward", SBX, "8080:8000"], false),
        (vec!["sandbox", "jobs", "list", SBX], false),
        (vec!["sandbox", "jobs", "get", SBX, job], false),
        (vec!["sandbox", "jobs", "logs", SBX, job], false),
        (vec!["sandbox", "jobs", "kill", SBX, job], true),
    ] {
        let mut dry_argv = vec!["--dry-run"];
        dry_argv.extend(&argv);
        let dry = Hippius::against(&home, &empty_srv).run(&dry_argv).ok();
        let reqs = dry["requests"].as_array().unwrap();
        assert_eq!(reqs.len(), 2, "{argv:?}");
        assert_eq!(reqs[0]["method"], json!("GET"), "{argv:?}");
        assert!(
            reqs[1]["url"]
                .as_str()
                .unwrap()
                .ends_with("/tunnel-ticket/"),
            "{argv:?}"
        );
        assert_eq!(dry["confirmation"], json!(confirmation), "{argv:?}");
    }
    // `convert-to-vm` reaches into the guest only on a real run, so its dry run needs no key
    // either.
    let convert = Hippius::against(&home, &empty_srv)
        .run(&["--dry-run", "sandbox", "convert-to-vm", SBX, "--yes"])
        .ok();
    assert_eq!(convert["confirmation"], json!(true));
    // Nothing was sent, no key was generated, and no file was written.
    assert!(empty_srv.requests().is_empty());
    assert!(!home.path().join(".config/hippius").exists());
    assert!(!download_dst.exists());

    // `forward` binds its local port before any request, so a port in use fails first.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let port = taken.local_addr().expect("bound address").port();
    let busy = Hippius::against(&home, &empty_srv)
        .run(&["sandbox", "forward", SBX, &format!("{port}:8000")])
        .fails(2, "usage");
    assert!(
        busy["message"]
            .as_str()
            .unwrap()
            .contains("cannot bind local forwarder")
    );
    assert!(empty_srv.requests().is_empty());
}

/// Runs `sandbox create` with no owner key yet, under a `~/.config` with `mode`.
fn create_under_config_mode(mode: u32, dry_run: bool) -> (Home, Server, Run) {
    let home = Home::new();
    let config = home.path().join(".config");
    std::fs::create_dir(&config).expect("the directory is new");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(mode)).expect("it is ours");
    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(201, &sandbox_json(SBX, "starting", "", false, "")),
    )]);
    let mut args = vec!["sandbox", "create", "--no-wait", "--yes"];
    if dry_run {
        args.push("--dry-run");
    }
    let run = Hippius::against(&home, &srv).run(&args);
    (home, srv, run)
}

#[test]
fn create_makes_no_owner_key_under_a_config_directory_others_can_write() {
    for dry_run in [false, true] {
        let (home, srv, run) = create_under_config_mode(0o777, dry_run);
        let err = run.fails(2, "usage");
        assert!(err["message"].as_str().unwrap().contains(".config"));
        assert!(err["hint"].as_str().unwrap().contains("chmod go-w"));
        assert!(srv.requests().is_empty());
        assert!(!home.path().join(".config/hippius").exists());
    }
    let (home, _srv, run) = create_under_config_mode(0o755, false);
    run.ok();
    assert!(
        home.path()
            .join(".config/hippius/sandbox_owner.key")
            .exists()
    );
}

#[test]
fn start_refuses_an_answer_about_another_sandbox_and_keeps_it() {
    let home = Home::new();
    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_START,
        [&SBX],
        Reply::json(200, &sandbox_json("sbx_other", "ready", "", true, "")),
    )]);
    let run = Hippius::against(&home, &srv).run(&["sandbox", "start", SBX, "--yes"]);
    let (kept, error) = fails_with_document(&run, "internal");
    assert!(
        error["message"].as_str().unwrap().contains("sbx_other"),
        "{error}"
    );
    assert!(kept.to_string().contains("sbx_other"), "{kept}");
}

#[test]
fn commands_refuse_a_bad_verity_roots_variable_and_another_sandboxs_document() {
    let home = Home::new();
    let (key_path, pk_hex) = write_owner_key(&home, "owner.key", [0x22_u8; 32]);
    let empty_srv = Server::start(vec![]);

    // A malformed or empty HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS is usage, and nothing is sent.
    for malformed in ["not-hex", "", ","] {
        let bad_verity_env = Hippius::against(&home, &empty_srv)
            .env("HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS", malformed)
            .run(&[
                "sandbox",
                "exec",
                SBX,
                "--owner-key-file",
                key_path.to_str().unwrap(),
                "--",
                "echo",
                "hi",
            ])
            .fails(2, "usage");
        assert!(
            bad_verity_env["message"]
                .as_str()
                .unwrap()
                .contains("HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS")
        );
    }

    // An answer about another sandbox, or about none, is refused before it is used.
    for (answer, names) in [
        (
            sandbox_json("sbx_other", "ready", &pk_hex, true, ""),
            "`sbx_other`",
        ),
        ("{}".to_owned(), "without a `sandbox_id`"),
    ] {
        let other_srv = Server::start(vec![route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &answer),
        )]);
        for command in [
            vec![
                "exec",
                SBX,
                "--owner-key-file",
                key_path.to_str().unwrap(),
                "id",
            ],
            vec!["convert-to-vm", SBX, "--skip-files", "--yes"],
        ] {
            let args: Vec<&str> = [vec!["sandbox"], command].concat();
            let err = Hippius::against(&home, &other_srv)
                .run(&args)
                .fails(1, "internal");
            let message = err["message"].as_str().unwrap();
            assert!(message.contains(names), "{message}");
        }
        assert!(other_srv.requests().iter().all(|r| r.method == "GET"));
    }

    // The answer to the resume of a paused sandbox is held to the same rule: nothing is read from
    // another sandbox's document, and no export is begun.
    let resume_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "paused", &pk_hex, true, "")),
        ),
        route_of(
            &sandboxes::SANDBOX_START,
            [&SBX],
            Reply::json(200, &sandbox_json("sbx_other", "ready", &pk_hex, true, "")),
        ),
    ]);
    // The start was a write, so the answer is printed as it came, and the error is on stderr.
    let run = Hippius::against(&home, &resume_srv).run(&[
        "sandbox",
        "convert-to-vm",
        SBX,
        "--owner-key-file",
        key_path.to_str().unwrap(),
        "--ssh-key-id",
        "1",
        "--yes",
    ]);
    let (answer, error) = fails_with_document(&run, "internal");
    assert_eq!(answer["sandbox_id"], "sbx_other");
    assert!(
        error["message"].as_str().unwrap().contains("`sbx_other`"),
        "{error}"
    );
    assert_eq!(resume_srv.requests().len(), 2);
    assert!(empty_srv.requests().is_empty());
}

#[test]
fn direct_mtls_commands_fail_closed_on_bad_attestation_and_invalid_paths() {
    let home = Home::new();
    let (key_path, pk_hex) = write_owner_key(&home, "owner.key", [0x22_u8; 32]);
    let local_file = home.file("upload.txt", b"hello sandbox");
    let empty_srv = Server::start(vec![]);

    // Unverified attestation / missing SEV-SNP blobs fails closed with validation error BEFORE
    // attempting any connection to wt0:8443.
    let bad_att_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk_hex, true, "")),
    )]);
    let err = Hippius::against(&home, &bad_att_srv)
        .run(&[
            "sandbox",
            "exec",
            SBX,
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--",
            "echo",
            "hi",
        ])
        .fails(1, "validation");
    assert!(
        err["message"]
            .as_str()
            .unwrap()
            .contains("local SEV-SNP attestation verification failed")
    );

    // Owner key mismatch fails closed with validation error.
    let mismatch_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &"ff".repeat(32), true, "")),
    )]);
    let mismatch = Hippius::against(&home, &mismatch_srv)
        .run(&[
            "sandbox",
            "rm",
            SBX,
            "/workspace/a.txt",
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--yes",
        ])
        .fails(1, "validation");
    assert!(
        mismatch["message"]
            .as_str()
            .unwrap()
            .contains("owner_ed25519_pk")
    );

    // Confined path checks on rm and cp; rm also refuses the confinement roots themselves.
    Hippius::against(&home, &empty_srv)
        .run(&["sandbox", "rm", SBX, "/etc/passwd"])
        .fails(2, "usage");
    Hippius::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/out.txt"),
            local_file.to_str().unwrap(),
            "--mode",
            "0644",
        ])
        .fails(2, "usage");
    // An upload to a confinement root is refused before any request: the part file of a large
    // upload would land in the root's parent, outside the roots.
    for root in ["/workspace", "/home/sandbox/", "/tmp"] {
        let dst = format!("{SBX}:{root}");
        let refused = Hippius::against(&home, &empty_srv)
            .run(&["sandbox", "cp", local_file.to_str().unwrap(), &dst])
            .fails(2, "usage");
        let root = root.trim_end_matches('/');
        let message = format!(
            "`<DST>` `{root}` is a directory the sandbox is confined to, and `hippius sandbox cp` writes a file"
        );
        assert_eq!(refused["message"], message.as_str(), "{refused}");
        let hint = format!("name a file inside it, such as `{SBX}:{root}/file.txt`");
        assert_eq!(refused["hint"], hint.as_str(), "{refused}");
    }
    assert!(empty_srv.requests().is_empty());
}

#[test]
fn stopped_sandboxes_get_a_hint_and_rm_asks_and_refuses_the_roots() {
    let home = Home::new();
    let (key_path, pk_hex) = write_owner_key(&home, "owner.key", [0x22_u8; 32]);
    let empty_srv = Server::start(vec![]);

    // A stopped sandbox is refused before any agent call, with a hint that names what to do.
    let stopped_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "stopped", &pk_hex, true, "")),
    )]);
    let stopped = Hippius::against(&home, &stopped_srv)
        .run(&[
            "sandbox",
            "exec",
            SBX,
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--",
            "id",
        ])
        .fails(1, "validation");
    assert!(
        stopped["message"]
            .as_str()
            .unwrap()
            .contains("status `stopped`, not `ready`")
    );
    let hint = stopped["hint"].as_str().unwrap();
    assert!(
        hint.contains("hippius sandbox list --status ready"),
        "{hint}"
    );
    assert!(hint.contains("hippius sandbox create"), "{hint}");

    // `rm` refuses the confinement roots themselves.
    for root in ["/workspace", "/tmp/", "/home/sandbox"] {
        let refused = Hippius::against(&home, &empty_srv)
            .run(&["sandbox", "rm", SBX, root, "--yes", "--dry-run"])
            .fails(2, "usage");
        assert!(
            refused["message"]
                .as_str()
                .unwrap()
                .contains("is a directory the sandbox is confined to"),
            "{refused}"
        );
    }
    // `rm` deletes, so it asks; the refusal sends nothing.
    let unconfirmed = Hippius::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "rm",
            SBX,
            "/workspace/a.txt",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ])
        .fails(2, "confirmation_required");
    assert!(unconfirmed["hint"].as_str().unwrap().contains("--yes"));
    assert!(empty_srv.requests().is_empty());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises --idempotency-key, jobs subcommands, port forward refusals, and offline verify-receipt in one e2e suite"
)]
fn idempotency_key_jobs_forward_and_verify_receipt_cli_contracts_hold() {
    let home = Home::new();
    let (key_path, pk_hex) = write_owner_key(&home, "owner.key", [0x44_u8; 32]);
    let receipt_input = home.file("bad-receipt.json", b"{\"schema\":\"bad\"}");
    let empty_srv = Server::start(vec![]);

    // 1. --idempotency-key on `sandbox create` and `sandbox delete` sends `Idempotency-Key` header
    // and shows `idempotency_key` in `--dry-run`.
    let dry_create = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "create",
            "--idempotency-key",
            "idem-create-e2e-1",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(
        dry_create["requests"][0]["idempotency_key"],
        json!("idem-create-e2e-1")
    );

    let create_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(201, &sandbox_json(SBX, "pending", &pk_hex, false, "")),
    )]);
    Hippius::against(&home, &create_srv)
        .run(&[
            "sandbox",
            "create",
            "--idempotency-key",
            "idem-create-e2e-1",
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--no-wait",
            "--yes",
        ])
        .ok();
    assert_eq!(
        create_srv.requests()[0].header("idempotency-key"),
        Some("idem-create-e2e-1")
    );

    let del_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_DELETE,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "stopped", &pk_hex, true, "")),
    )]);
    Hippius::against(&home, &del_srv)
        .run(&[
            "sandbox",
            "delete",
            SBX,
            "--idempotency-key",
            "idem-del-e2e-1",
            "--yes",
        ])
        .ok();
    assert_eq!(
        del_srv.requests()[0].header("idempotency-key"),
        Some("idem-del-e2e-1")
    );

    // 2. `sandbox jobs` dry-run, `cancel` alias, missing owner key, attestation refusal, and
    // `kill` confirmation_required before sending
    Hippius::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "jobs",
            "kill",
            SBX,
            "job_0123456789abcdef",
            "--yes",
        ])
        .fails(2, "usage");
    let bad_kill_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk_hex, true, "")),
    )]);
    Hippius::against(&home, &bad_kill_srv)
        .run(&[
            "sandbox",
            "jobs",
            "kill",
            SBX,
            "job_0123456789abcdef",
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--yes",
        ])
        .fails(1, "validation");
    Hippius::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "jobs",
            "kill",
            SBX,
            "job_0123456789abcdef",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ])
        .fails(2, "confirmation_required");
    Hippius::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "jobs",
            "cancel",
            SBX,
            "job_0123456789abcdef",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ])
        .fails(2, "confirmation_required");
    for argv in [
        vec![
            "--dry-run",
            "sandbox",
            "jobs",
            "list",
            SBX,
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
        vec![
            "--dry-run",
            "sandbox",
            "jobs",
            "get",
            SBX,
            "job_0123456789abcdef",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
        vec![
            "--dry-run",
            "sandbox",
            "jobs",
            "logs",
            SBX,
            "job_0123456789abcdef",
            "--tail",
            "25",
            "--stderr",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
        vec![
            "--dry-run",
            "sandbox",
            "jobs",
            "kill",
            SBX,
            "job_0123456789abcdef",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
        vec![
            "--dry-run",
            "sandbox",
            "forward",
            SBX,
            "8080:8000",
            "--max-requests",
            "1",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ],
        vec![
            "--dry-run",
            "sandbox",
            "exec",
            SBX,
            "--detach",
            "--owner-key-file",
            key_path.to_str().unwrap(),
            "--",
            "python3",
            "-m",
            "http.server",
        ],
    ] {
        let dry = Hippius::against(&home, &empty_srv).run(&argv).ok();
        assert_eq!(dry["requests"].as_array().unwrap().len(), 2);
    }

    // 3. `sandbox forward` refuses non-loopback `--bind 0.0.0.0` and missing port specification
    Hippius::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "forward",
            SBX,
            "8080:8000",
            "--bind",
            "0.0.0.0",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ])
        .fails(2, "usage");
    Hippius::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "forward",
            SBX,
            "--local-port",
            "8080",
            "--owner-key-file",
            key_path.to_str().unwrap(),
        ])
        .fails(2, "usage");

    // 4. `sandbox verify-receipt` runs completely offline with NO token configured!
    let unauthed_home = Home::new();
    let owner_pk = "ab".repeat(32);
    let dry_verify = Hippius::tokenless(&unauthed_home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "verify-receipt",
            "--receipt-file",
            receipt_input.to_str().unwrap(),
            "--expected-owner-pk",
            &owner_pk,
        ])
        .ok();
    assert_eq!(dry_verify["action"], json!("verify_sandbox_receipt"));

    let invalid_verify = Hippius::tokenless(&unauthed_home, &empty_srv)
        .run(&[
            "sandbox",
            "verify-receipt",
            "--receipt-file",
            receipt_input.to_str().unwrap(),
            "--expected-owner-pk",
            &owner_pk,
        ])
        .fails(1, "validation");
    assert!(
        invalid_verify["message"]
            .as_str()
            .unwrap()
            .contains("sandbox execution receipt verification failed")
    );

    // The owner key to believe is required.
    let unnamed = Hippius::tokenless(&unauthed_home, &empty_srv)
        .run(&[
            "sandbox",
            "verify-receipt",
            "--receipt-file",
            receipt_input.to_str().unwrap(),
        ])
        .fails(2, "usage");
    let message = unnamed["message"].as_str().unwrap();
    assert!(message.contains("--expected-owner-pk <HEX>"), "{message}");
    let hint = unnamed["hint"].as_str().unwrap();
    assert!(hint.contains("verify-receipt --help"), "{hint}");
    assert!(empty_srv.requests().is_empty());
}

#[test]
fn cp_upload_follows_no_symlink_of_a_user_and_never_sends_a_key_file() {
    let home = Home::new();
    for dir in ["keys", "data/sub"] {
        std::fs::create_dir_all(home.path().join(dir)).unwrap();
    }
    let (key, _pk_hex) = write_owner_key(&home, "keys/owner.key", [0x55_u8; 32]);
    home.file("data/sub/f.bin", b"data");
    let at = |name: &str| home.path().join(name);
    let link = |target: &str, name: &str| {
        std::os::unix::fs::symlink(at(target), at(name)).unwrap();
    };
    link("data", "work");
    link("keys", "data/linked");
    std::fs::hard_link(&key, at("data/copy.key")).unwrap();

    let server = Server::start(vec![]);
    let dst = format!("{SBX}:/workspace/f.bin");
    let cp = |src: &str, key: &str, cwd: &str| {
        Hippius::against(&home, &server)
            .env("PWD", at(cwd).to_str().unwrap())
            .current_dir(&at(cwd))
            .run(&[
                "--dry-run",
                "sandbox",
                "cp",
                src,
                &dst,
                "--owner-key-file",
                key,
            ])
    };
    let full = |name: &str| at(name).to_str().unwrap().to_owned();
    let key = key.to_str().unwrap();

    // A path without links, one relative to a working directory reached through a link, and that
    // directory as the shell's `$PWD` names it.
    for src in [
        full("data/sub/f.bin"),
        "sub/f.bin".to_owned(),
        full("work/sub/f.bin"),
    ] {
        let dry = cp(&src, key, "work").ok();
        assert_eq!(dry["requests"].as_array().unwrap().len(), 2, "{src}");
    }

    // The same link from elsewhere is refused, and the hint names the file it leads to.
    let refused = cp(&full("work/sub/f.bin"), key, "keys").fails(2, "usage");
    let resolved = std::fs::canonicalize(at("data/sub/f.bin")).unwrap();
    let hint = refused["hint"].as_str().unwrap();
    assert!(hint.contains(resolved.to_str().unwrap()), "{refused}");

    for (src, why) in [
        ("linked/owner.key", "goes through the symlink"),
        (
            "copy.key",
            "the sandbox owner key file `--owner-key-file` names",
        ),
        (key, "the sandbox owner key file `--owner-key-file` names"),
    ] {
        let refused = cp(src, key, "data").fails(2, "usage");
        assert!(
            refused["message"].as_str().unwrap().contains(why),
            "{refused}"
        );
    }
    assert!(server.requests().is_empty());
}

#[test]
fn env_file_gives_create_and_exec_their_environment() {
    let home = Home::new();
    let env = home.file("env.json", br#"{"API_KEY": "hunter2", "MODE": "x"}"#);
    let env = env.to_str().unwrap();
    let mode = |mode: u32| {
        std::fs::set_permissions(env, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o600);
    let server = Server::start(vec![]);
    let run = |args: &[&str]| {
        let (end, flags) = args.split_at(2);
        let mut words = vec!["--dry-run", "sandbox", end[0]];
        words.extend(flags);
        if end[0] == "exec" {
            words.extend([end[1], "--", "true"]);
        }
        Hippius::against(&home, &server).run(&words)
    };

    // A launch with an environment opens the tunnel that delivers it.
    let created = run(&["create", "", "--env-file", env]).ok();
    assert_eq!(created["requests"].as_array().unwrap().len(), 2);
    assert!(!created.to_string().contains("hunter2"));
    run(&["exec", SBX, "--env-file", env, "--env", "OTHER=1"]).ok();

    for (flags, why) in [
        (
            ["--env-file", env, "--env", "MODE=y"],
            "`MODE` is given more than once",
        ),
        (
            ["--env-file", env, "--env-file", env],
            "`API_KEY` is given more than once",
        ),
        (["--env-file", "-", "--env", "A=1"], "never from stdin"),
        (["--env-file", "hunter2", "--env", "A=1"], "does not exist"),
    ] {
        for command in [["create", ""], ["exec", SBX]] {
            let args: Vec<&str> = command.into_iter().chain(flags).collect();
            let refused = run(&args).fails(2, "usage");
            assert!(
                refused["message"].as_str().unwrap().contains(why),
                "{refused}"
            );
            assert!(!refused.to_string().contains("hunter2"), "{refused}");
        }
    }
    run(&["create", "", "--env-file", env, "--no-wait"]).fails(2, "usage");
    mode(0o640);
    let open = run(&["exec", SBX, "--env-file", env]).fails(2, "usage");
    assert!(open["hint"].as_str().unwrap().starts_with("run `chmod 600"));
    assert!(server.requests().is_empty());
}

#[test]
fn persistent_sandbox_create_stop_and_start_lifecycle() {
    let home = Home::new();
    let (key_path, pk_hex) = write_owner_key(&home, "persist-owner.key", [0x61; 32]);
    let key_str = key_path.to_str().expect("utf8 key path");

    // 1. `create --persistent --no-wait --yes` sends `"persistent": true`.
    let srv_create = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(
            201,
            &json!({
                "id": SBX,
                "sandbox_id": SBX,
                "status": "provisioning",
                "persistent": true,
                "paused_at": null,
                "owner_ed25519_pk": pk_hex,
            })
            .to_string(),
        ),
    )]);
    let created = Hippius::against(&home, &srv_create)
        .run(&[
            "sandbox",
            "create",
            "--persistent",
            "--owner-key-file",
            key_str,
            "--no-wait",
            "--yes",
        ])
        .ok();
    assert_eq!(created["persistent"], true);
    let create_body: Value =
        serde_json::from_slice(&srv_create.requests()[0].body).expect("create json body");
    assert_eq!(create_body["persistent"], true);

    // 2. `stop` requires `--yes`, supports `--dry-run` and `--idempotency-key`, and POSTs `/stop/`.
    let empty_srv = Server::start(vec![]);
    Hippius::against(&home, &empty_srv)
        .run(&["sandbox", "stop", SBX])
        .fails(2, "confirmation_required");

    let srv_stop = Server::start(vec![route_of(
        &sandboxes::SANDBOX_STOP,
        [&SBX],
        Reply::json(
            200,
            &json!({
                "id": SBX,
                "sandbox_id": SBX,
                "status": "paused",
                "persistent": true,
                "paused_at": "2026-12-14T12:00:00Z",
            })
            .to_string(),
        ),
    )]);
    let paused = Hippius::against(&home, &srv_stop)
        .run(&[
            "sandbox",
            "stop",
            SBX,
            "--idempotency-key",
            "stop-1",
            "--yes",
        ])
        .ok();
    assert_eq!(paused["status"], "paused");
    let srv_stop_bare = Server::start(vec![route_of(
        &sandboxes::SANDBOX_STOP,
        [&SBX],
        Reply::json(200, &json!({"id": SBX, "status": "paused"}).to_string()),
    )]);
    assert_eq!(
        Hippius::against(&home, &srv_stop_bare)
            .run(&["sandbox", "stop", SBX, "--yes"])
            .ok()["status"],
        "paused"
    );
    verify_persistent_sandbox_start(&home, &pk_hex);
}

/// hippius-cli#240: the API's `sandbox_not_persistent` refusal of a stop says the sandbox is
/// not persistent and has no disk to keep, whichever slug field and status carry it; any
/// other refusal keeps the API's words.
#[test]
fn stop_of_a_sandbox_that_is_not_persistent_says_it_has_no_disk_to_keep() {
    let home = Home::new();
    for (status, body) in [
        // The live API's answer, 2026-12-17; its `detail` was seen cut short after "pa".
        (
            409,
            json!({
                "error": "sandbox_not_persistent",
                "code": "sandbox_not_persistent",
                "detail": "Only persistent sandboxes can be paused.",
            }),
        ),
        (409, json!({"error": "sandbox_not_persistent"})),
        (400, json!({"code": "sandbox_not_persistent", "error": "x"})),
    ] {
        let server = Server::start(vec![route_of(
            &sandboxes::SANDBOX_STOP,
            [&SBX],
            Reply::json(status, &body.to_string()),
        )]);
        let refused = Hippius::against(&home, &server)
            .run(&["sandbox", "stop", SBX, "--yes"])
            .fails(
                1,
                if status == 409 {
                    "conflict"
                } else {
                    "validation"
                },
            );
        let message = refused["message"].as_str().expect("message");
        assert_eq!(
            message,
            format!(
                "cannot pause the sandbox `{SBX}`: it is not persistent, so it has no disk to \
                 keep while paused"
            ),
            "{body}"
        );
        assert_eq!(
            refused["hint"],
            format!(
                "end it with `hippius sandbox delete {SBX} --yes`, or launch a sandbox that can \
                 be paused and resumed with `hippius sandbox create --persistent`"
            )
        );
    }

    let server = Server::start(vec![route_of(
        &sandboxes::SANDBOX_STOP,
        [&SBX],
        Reply::json(409, &json!({"error": "sandbox_not_ready"}).to_string()),
    )]);
    let refused = Hippius::against(&home, &server)
        .run(&["sandbox", "stop", SBX, "--yes"])
        .fails(1, "conflict");
    let message = refused["message"].as_str().expect("message");
    assert!(
        message.starts_with(&format!("cannot pause the sandbox `{SBX}`: ")),
        "{message}"
    );
    assert!(message.contains("sandbox_not_ready"), "{message}");
}

fn verify_persistent_sandbox_start(home: &Home, pk_hex: &str) {
    let empty_srv = Server::start(vec![]);
    // 3. `start` requires `--yes`, supports `--no-wait`, and polls `starting` -> `ready` by default.
    Hippius::against(home, &empty_srv)
        .run(&["sandbox", "start", SBX])
        .fails(2, "confirmation_required");

    let srv_start = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_START,
            [&SBX],
            Reply::json(
                200,
                &json!({
                    "id": SBX,
                    "sandbox_id": SBX,
                    "status": "starting",
                    "persistent": true,
                    "paused_at": null,
                })
                .to_string(),
            ),
        ),
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", pk_hex, true, "")),
        ),
    ]);
    let resumed = Hippius::against(home, &srv_start)
        .run(&[
            "sandbox",
            "start",
            SBX,
            "--idempotency-key",
            "start-1",
            "--yes",
        ])
        .ok();
    assert_eq!(resumed["status"], "ready");

    let srv_start_nw = Server::start(vec![route_of(
        &sandboxes::SANDBOX_START,
        [&SBX],
        Reply::json(
            200,
            &json!({
                "id": SBX,
                "sandbox_id": SBX,
                "status": "provisioning",
                "persistent": true,
            })
            .to_string(),
        ),
    )]);
    let resumed_nw = Hippius::against(home, &srv_start_nw)
        .run(&["sandbox", "start", SBX, "--no-wait", "--yes"])
        .ok();
    assert_eq!(resumed_nw["status"], "provisioning");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers convert-to-vm validation, dry-runs, auto-keygen, sealed vault, polling, and partial failures"
)]
fn convert_to_vm_validates_flags_dry_runs_generates_keys_polls_and_handles_partial_failures() {
    use hippius::routes::compute;

    let home = Home::new();
    let cfg_dir = home.path().join(".config/hippius");
    std::fs::create_dir_all(&cfg_dir).expect("create .config/hippius");
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod .config/hippius");
    let (_, pk_hex) = write_owner_key(&home, ".config/hippius/sandbox_owner.key", [0x22; 32]);
    let empty_srv = Server::start(vec![]);

    // 1. Flag validation & confirmation gate before any network write.
    Hippius::against(&home, &empty_srv)
        .run(&["sandbox", "convert-to-vm", SBX, "--no-wait", "--yes"])
        .fails(2, "usage");
    let mut too_many = vec!["sandbox", "convert-to-vm", SBX, "--skip-files", "--yes"];
    for _ in 0..21 {
        too_many.extend_from_slice(&["--ssh-key-id", "1"]);
    }
    Hippius::against(&home, &empty_srv)
        .run(&too_many)
        .fails(2, "usage");
    Hippius::against(&home, &empty_srv)
        .run(&["sandbox", "convert-to-vm", SBX, "--skip-files"])
        .fails(2, "confirmation_required");

    // 2. Dry-run shapes: full default (GET + tunnel-ticket + convert-to-vm + ssh-ticket + delete)
    // and `--skip-files --no-wait` (GET + convert-to-vm).
    let dry_full = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "convert-to-vm",
            SBX,
            "--flavor",
            "medium",
            "--keep-sandbox",
        ])
        .ok();
    assert_eq!(dry_full["confirmation"], true);
    assert_eq!(dry_full["requests"].as_array().expect("reqs").len(), 4);
    assert_eq!(
        dry_full["requests"][2]["body"]["ssh_public_key"],
        "<auto-generated ~/.config/hippius/vm_ssh/id_ed25519.pub>"
    );

    let dry_skip = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "convert-to-vm",
            SBX,
            "--ssh-key-id",
            "7",
            "--skip-files",
            "--no-wait",
        ])
        .ok();
    assert_eq!(dry_skip["requests"].as_array().expect("reqs").len(), 2);
    assert_eq!(dry_skip["requests"][1]["body"]["ssh_key_ids"], json!([7]));

    // 3. Auto-generate `~/.config/hippius/vm_ssh/id_ed25519` via `HIPPIUS_SSH_KEYGEN_BIN`,
    // poll VM `provisioning -> running`, and delete source sandbox!
    let mock_keygen = home.file(
        "mock_keygen.sh",
        b"#!/bin/sh\n\
          if [ \"${MOCK_KEYGEN_FAIL:-0}\" = \"1\" ]; then exit 1; fi\n\
          while [ $# -gt 0 ]; do\n\
            if [ \"$1\" = \"-f\" ]; then out=\"$2\"; shift 2; else shift; fi\n\
          done\n\
          printf '-----BEGIN OPENSSH PRIVATE KEY-----\\ntest\\n' > \"$out\"\n\
          chmod 600 \"$out\"\n\
          printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g auto@hippius\\n' > \"$out.pub\"\n",
    );
    std::fs::set_permissions(&mock_keygen, std::fs::Permissions::from_mode(0o700))
        .expect("chmod mock keygen");

    // Failing ssh-keygen stops cleanly before convert-to-vm is called.
    let srv_kg_fail = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk_hex, true, "")),
    )]);
    Hippius::against(&home, &srv_kg_fail)
        .env(
            "HIPPIUS_SSH_KEYGEN_BIN",
            mock_keygen.to_str().expect("utf8"),
        )
        .env("MOCK_KEYGEN_FAIL", "1")
        .run(&["sandbox", "convert-to-vm", SBX, "--skip-files", "--yes"])
        .fails(1, "internal");

    let conv_202 = json!({
        "sandbox_id": SBX,
        "sandbox_template": "python-3.12",
        "converted_at": "2026-12-14T18:00:00Z",
        "vm": {"vm_id": "vm-conv-1", "status": "provisioning", "key_mode": "hippius"},
    })
    .to_string();
    let srv_ok = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", &pk_hex, true, "")),
        ),
        route_of(
            &sandboxes::SANDBOX_CONVERT_TO_VM,
            [&SBX],
            Reply::json(202, &conv_202),
        ),
        route_of(
            &compute::VM,
            [&"vm-conv-1"],
            Reply::json(
                200,
                &json!({"vm_id": "vm-conv-1", "status": "running", "key_mode": "hippius"})
                    .to_string(),
            ),
        ),
        route_of(
            &sandboxes::SANDBOX_DELETE,
            [&SBX],
            Reply::json(
                200,
                &json!({"sandbox_id": SBX, "status": "stopped"}).to_string(),
            ),
        ),
    ]);
    let promoted = Hippius::against(&home, &srv_ok)
        .env(
            "HIPPIUS_SSH_KEYGEN_BIN",
            mock_keygen.to_str().expect("utf8"),
        )
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--name",
            "my-vm",
            "--skip-files",
            "--yes",
        ])
        .ok();
    assert_eq!(promoted["vm_id"], "vm-conv-1");
    assert_eq!(promoted["status"], "running");
    assert_eq!(promoted["key_mode"], "hippius");
    assert_eq!(promoted["files_migrated"], false);
    assert_eq!(promoted["sandbox_deleted"], true);
    assert_eq!(promoted["ssh_command"], "hippius compute vms ssh vm-conv-1");

    // Dry-run now picks up the generated `~/.config/hippius/vm_ssh/id_ed25519.pub` from disk,
    // and a second conversion reuses the existing keypair without calling ssh-keygen again!
    let dry_existing = Hippius::against(&home, &empty_srv)
        .run(&["--dry-run", "sandbox", "convert-to-vm", SBX, "--skip-files"])
        .ok();
    assert_eq!(
        dry_existing["requests"][1]["body"]["ssh_public_key"],
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g auto@hippius"
    );

    // 4. `--no-wait --skip-files`, `409 already_converted` hint, delete `partial_failure`,
    // and `--sealed` customer-key promotion!
    verify_convert_sealed_and_error_branches(&home, &pk_hex, &conv_202);
}

#[expect(
    clippy::too_many_lines,
    reason = "covers no-wait, 409 already_converted, delete partial_failure, and sealed conversion"
)]
fn verify_convert_sealed_and_error_branches(home: &Home, pk_hex: &str, conv_202: &str) {
    use hippius::routes::compute;

    // `--no-wait --skip-files` returns immediately without deleting the sandbox.
    let srv_nw = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", pk_hex, true, "")),
        ),
        route_of(
            &sandboxes::SANDBOX_CONVERT_TO_VM,
            [&SBX],
            Reply::json(202, conv_202),
        ),
    ]);
    let nw_doc = Hippius::against(home, &srv_nw)
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--skip-files",
            "--no-wait",
            "--yes",
        ])
        .ok();
    assert_eq!(nw_doc["vm_id"], "vm-conv-1");
    assert_eq!(nw_doc["sandbox_deleted"], false);

    // `409 already_converted` adds `--force-new` hint; malformed convert body fails closed.
    let srv_409 = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", pk_hex, true, "")),
        ),
        route_each_of(
            &sandboxes::SANDBOX_CONVERT_TO_VM,
            [&SBX],
            vec![
                Reply::json(
                    409,
                    &json!({"code": "already_converted", "error": "already_converted"}).to_string(),
                ),
                Reply::json(202, "\"not-an-object\""),
            ],
        ),
    ]);
    let err_409 = Hippius::against(home, &srv_409)
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--ssh-key-id",
            "1",
            "--skip-files",
            "--yes",
        ])
        .fails(1, "conflict");
    assert!(
        err_409["hint"]
            .as_str()
            .expect("hint")
            .contains("--force-new")
    );
    Hippius::against(home, &srv_409)
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--ssh-key-id",
            "1",
            "--skip-files",
            "--yes",
        ])
        .fails(1, "internal");

    // Failed `DELETE` after VM reaches `running` returns `partial_failure` and preserves stdout.
    let srv_del_fail = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", pk_hex, true, "")),
        ),
        route_of(
            &sandboxes::SANDBOX_CONVERT_TO_VM,
            [&SBX],
            Reply::json(
                202,
                &json!({
                    "sandbox_id": SBX,
                    "sandbox_template": "ubuntu-24.04",
                    "converted_at": "2026-12-14T18:00:00Z",
                    "vm": {"vm_id": "vm-conv-2", "status": "running"},
                })
                .to_string(),
            ),
        ),
        route_of(
            &sandboxes::SANDBOX_DELETE,
            [&SBX],
            Reply::json(500, r#"{"detail":"teardown failed"}"#),
        ),
    ]);
    let del_fail_run = Hippius::against(home, &srv_del_fail).run(&[
        "sandbox",
        "convert-to-vm",
        SBX,
        "--ssh-key-id",
        "1",
        "--skip-files",
        "--yes",
    ]);
    let (preserved, del_err) = fails_with_document(&del_fail_run, "partial_failure");
    assert_eq!(del_err["side_effects"], "partial");
    assert_eq!(
        del_err["hint"],
        json!(format!("run `hippius sandbox delete {SBX} --yes`"))
    );
    assert_eq!(preserved["vm_id"], "vm-conv-2");
    assert_eq!(preserved["sandbox_deleted"], false);

    // `--sealed`: initialize a seal vault, dry-run `--sealed`, and run `--sealed --skip-files`
    // (covering both `HIPPIUS_SEAL_PASSPHRASE` success and auto-unlock ticket failure preserving stdout).
    let vpath = hippius::seal::default_vault_path(Some(home.path().to_path_buf())).expect("vpath");
    let vault = hippius::seal::SealVaultFile::create_exclusive(
        &vpath,
        &[0x51; 32],
        "seal-conv-passphrase-1234",
        hippius::seal::MIN_PBKDF2_ITERATIONS,
    )
    .expect("create vault");
    let gpk = vault.header.guardian_pubkey;
    let empty_srv = Server::start(vec![]);
    let dry_sealed = Hippius::against(home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "convert-to-vm",
            SBX,
            "--sealed",
            "--skip-files",
        ])
        .ok();
    assert_eq!(dry_sealed["requests"][1]["body"]["key_mode"], "customer");
    assert_eq!(dry_sealed["requests"][1]["body"]["guardian_pubkey"], gpk);

    let srv_sealed = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", pk_hex, true, "")),
        ),
        route_each_of(
            &sandboxes::SANDBOX_CONVERT_TO_VM,
            [&SBX],
            vec![
                Reply::json(
                    202,
                    &json!({
                        "sandbox_id": SBX,
                        "sandbox_template": "ubuntu-24.04",
                        "converted_at": "2026-12-14T18:00:00Z",
                        "vm": {
                            "vm_id": "vm-sealed-1",
                            "status": "provisioning",
                            "boot_phase": "awaiting_guardian",
                            "key_mode": "customer",
                            "guardian_pubkey": gpk,
                        },
                    })
                    .to_string(),
                ),
                Reply::json(
                    202,
                    &json!({
                        "sandbox_id": SBX,
                        "sandbox_template": "ubuntu-24.04",
                        "converted_at": "2026-12-14T18:00:00Z",
                        "vm": {"vm_id": "vm-sealed-2", "status": "failed"},
                    })
                    .to_string(),
                ),
                Reply::json(500, r#"{"detail":"upstream error"}"#),
                Reply::json(
                    202,
                    &json!({
                        "sandbox_id": SBX,
                        "sandbox_template": "ubuntu-24.04",
                        "converted_at": "2026-12-14T18:00:00Z",
                        "vm": {
                            "vm_id": "vm-sealed-ok",
                            "status": "running",
                            "key_mode": "customer",
                            "guardian_pubkey": gpk,
                        },
                    })
                    .to_string(),
                ),
            ],
        ),
        route_of(
            &compute::VM_UNLOCK_TICKET,
            [&"vm-sealed-1"],
            Reply::json(503, r#"{"detail":"relay restarting"}"#),
        ),
    ]);
    let sealed_fail = Hippius::against(home, &srv_sealed)
        .env("HIPPIUS_SEAL_PASSPHRASE", "seal-conv-passphrase-1234")
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--ssh-key-id",
            "1",
            "--sealed",
            "--keep-sandbox",
            "--skip-files",
            "--yes",
        ]);
    let (sealed_doc, sealed_err) = fails_with_document(&sealed_fail, "unavailable");
    assert_eq!(sealed_err["side_effects"], "partial");
    assert_eq!(sealed_doc["vm_id"], "vm-sealed-1");

    // VM `status == "failed"` during wait preserves partial stdout too.
    let wait_fail = Hippius::against(home, &srv_sealed).run(&[
        "sandbox",
        "convert-to-vm",
        SBX,
        "--ssh-key-id",
        "1",
        "--keep-sandbox",
        "--skip-files",
        "--wait-timeout",
        "5",
        "--yes",
    ]);
    let (wait_doc, _) = fails_with_document(&wait_fail, "partial_failure");
    assert_eq!(wait_doc["vm_id"], "vm-sealed-2");

    // Non-409 convert-to-vm HTTP error (500) returns cleanly, and `--sealed --keep-sandbox`
    // reaching `running` succeeds with `sandbox_deleted: false`!
    Hippius::against(home, &srv_sealed)
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--ssh-key-id",
            "1",
            "--skip-files",
            "--yes",
        ])
        .fails(1, "internal");
    let sealed_ok = Hippius::against(home, &srv_sealed)
        .env("HIPPIUS_SEAL_PASSPHRASE", "seal-conv-passphrase-1234")
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--ssh-key-id",
            "1",
            "--sealed",
            "--keep-sandbox",
            "--skip-files",
            "--yes",
        ])
        .ok();
    assert_eq!(sealed_ok["vm_id"], "vm-sealed-ok");
    assert_eq!(sealed_ok["key_mode"], "customer");
    assert_eq!(sealed_ok["sandbox_deleted"], false);
}

#[test]
fn nano_sandbox_create_and_convert_to_vm_defaults_to_small() {
    let home = Home::new();
    let (key_path, pk_hex) = write_owner_key(&home, "nano-owner.key", [0x41; 32]);
    let key_str = key_path.to_str().expect("utf8 key path");

    let empty_srv = Server::start(vec![]);
    let dry = Hippius::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "create",
            "--template",
            "python-3.12",
            "--flavor",
            "nano",
        ])
        .ok();
    assert_eq!(dry["requests"][0]["body"]["flavor"], "nano");

    for reported_flavor in ["nano", "sandbox-nano"] {
        let mut sbx_doc: Value =
            serde_json::from_str(&sandbox_json(SBX, "ready", &pk_hex, true, "")).unwrap();
        sbx_doc["flavor"] = json!(reported_flavor);
        sbx_doc["size"] = json!(reported_flavor);
        let srv = Server::start(vec![
            route_of(
                &sandboxes::SANDBOX,
                [&SBX],
                Reply::json(200, &sbx_doc.to_string()),
            ),
            route_of(
                &sandboxes::SANDBOX_CONVERT_TO_VM,
                [&SBX],
                Reply::json(
                    202,
                    &json!({
                        "sandbox_id": SBX,
                        "sandbox_template": "python-3.12",
                        "converted_at": "2026-12-15T10:00:00Z",
                        "vm": {"vm_id": "vm-from-nano", "status": "provisioning", "flavor": "small"},
                    })
                    .to_string(),
                ),
            ),
        ]);
        let conv = Hippius::against(&home, &srv)
            .run(&[
                "sandbox",
                "convert-to-vm",
                SBX,
                "--owner-key-file",
                key_str,
                "--ssh-key-id",
                "1",
                "--skip-files",
                "--no-wait",
                "--yes",
            ])
            .ok();
        assert_eq!(conv["vm_id"], "vm-from-nano");
        let sent_reqs = srv.requests();
        assert_eq!(sent_reqs.len(), 2);
        let conv_body: Value = serde_json::from_slice(&sent_reqs[1].body).unwrap();
        assert_eq!(conv_body["flavor"], "small", "{reported_flavor}");
    }
}
