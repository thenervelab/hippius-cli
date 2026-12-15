//! End-to-end tests for `hipc sandbox`: control-plane lifecycle (`create` with auto-generated
//! Ed25519 owner key, conditional private-network setup guidance, and wait polling; `list`; `get`;
//! `extend`; `delete`), zero-install L4 WebSocket tunnel + `--direct` dry-run planning, and local
//! SEV-SNP RA-TLS mTLS attestation gating (`exec`, `cp`, `ls`, `rm`).

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;

use ed25519_dalek::SigningKey;
use hippius::routes::sandboxes;
use serde_json::{Value, json};

use crate::common::{
    Hipc, Home, Reply, Server, draft, permission_bits_apply, route_each_of, route_of,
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

    Hipc::against(&home, &empty_srv)
        .run(&["sandbox", "create", "--template", "python-3.12"])
        .fails(2, "confirmation_required");

    // Dry-run with --env in default tunnel mode lists POST /api/compute/sandboxes/ followed by
    // POST /api/compute/sandboxes/<the sandbox_id the launch returns>/tunnel-ticket/, NEVER sends
    // --env secret values to api.hippius.com, and does not write sandbox_owner.key.
    let dry = Hipc::against(&home, &empty_srv)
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
        json!("<the public key of the owner key hipc generates>")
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
    let dry_direct = Hipc::against(&home, &empty_srv)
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
    let again = Hipc::against(&home, &empty_srv)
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
    let dry_keyed = Hipc::against(&home, &empty_srv)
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
    let err = Hipc::against(&home, &srv)
        .run(&["sandbox", "create", "--no-wait", "--yes"])
        .fails(1, "rate_limited");
    assert_eq!(err["retryable"], json!(false));
    assert_eq!(err["retry_after_ms"], Value::Null);
    assert_eq!(err["http_status"], json!(429));
    let hint = err["hint"].as_str().unwrap();
    assert!(hint.contains("daily sandbox launch limit"), "{hint}");
    assert!(!hint.contains("wait a minute"), "{hint}");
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
    let default_run = Hipc::against(&home, &default_srv).run(&[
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
    let text_run = Hipc::against(&home, &poll_srv).run(&[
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
    let doc = Hipc::against(&home, &json_srv)
        .run(&["sandbox", "create", "--request-netbird-setup-key", "--yes"])
        .ok();
    assert_eq!(doc["status"], json!("ready"));
    assert_eq!(doc["netbird_setup"], pending_val["netbird_setup"]);
    let quiet_srv = ready_srv();
    let quiet = Hipc::against(&home, &quiet_srv).run(&[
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
    let failed = Hipc::against(&home, &failed_srv).run(&[
        "sandbox",
        "create",
        "--request-netbird-setup-key",
        "--yes",
    ]);
    assert_eq!(failed.code(), Some(1));
    let printed: Value = serde_json::from_str(failed.stdout()).unwrap();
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
    let doc = Hipc::against(&home, &srv)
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
    let list_doc = Hipc::against(&home, &list_srv)
        .run(&["sandbox", "list", "--status", "ready", "--limit", "10"])
        .ok();
    assert_eq!(list_doc["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_doc["next_page_token"], Value::Null);

    let get_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk, true, "")),
    )]);
    let get_doc = Hipc::against(&home, &get_srv)
        .run(&["sandbox", "get", SBX])
        .ok();
    assert_eq!(get_doc["wt0_ip"], json!("100.64.0.10"));
    assert_eq!(get_doc["agent_endpoint"], json!("https://100.64.0.10:8443"));

    let extend_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_EXTEND,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk, true, "")),
    )]);
    Hipc::against(&home, &extend_srv)
        .run(&["sandbox", "extend", SBX, "--ttl", "600"])
        .fails(2, "confirmation_required");
    let ext_doc = Hipc::against(&home, &extend_srv)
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
    let conflict = Hipc::against(&home, &stopped_extend_srv)
        .run(&["sandbox", "extend", SBX, "--ttl", "600", "--yes"])
        .fails(1, "conflict");
    let hint = conflict["hint"].as_str().unwrap();
    assert!(hint.contains(&format!("hipc sandbox get {SBX}")), "{hint}");
    assert!(hint.contains("hipc sandbox create"), "{hint}");

    let del_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_DELETE,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "stopped", &pk, true, "")),
    )]);
    Hipc::against(&home, &del_srv)
        .run(&["sandbox", "delete", SBX])
        .fails(2, "confirmation_required");
    let del_doc = Hipc::against(&home, &del_srv)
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
        let dry = Hipc::against(&home, &empty_srv).run(&argv).ok();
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
    let direct_dry = Hipc::against(&home, &empty_srv)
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

    // Calling tunnel-ticket directly via `hipc api` requires `--reveal` because it returns a secret.
    Hipc::against(&home, &empty_srv)
        .run(&[
            "api",
            "POST",
            &format!("/compute/sandboxes/{SBX}/tunnel-ticket/"),
            "--yes",
        ])
        .fails(2, "reveal_required");

    // Missing owner key fails with usage error before any network call, and the hint never
    // tells an agent to launch a billed sandbox to make one.
    let missing = Hipc::against(&home, &empty_srv)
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
        let dry = Hipc::against(&home, &empty_srv).run(&dry_argv).ok();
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
    let convert = Hipc::against(&home, &empty_srv)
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
    let busy = Hipc::against(&home, &empty_srv)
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
    let err = Hipc::against(&home, &bad_att_srv)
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

    // Invalid HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS fails closed with validation error.
    let bad_verity_env = Hipc::against(&home, &bad_att_srv)
        .env("HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS", "not-hex")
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
        bad_verity_env["message"]
            .as_str()
            .unwrap()
            .contains("HIPPIUS_SANDBOX_ALLOWED_VERITY_ROOTS")
    );

    // Owner key mismatch fails closed with validation error.
    let mismatch_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &"ff".repeat(32), true, "")),
    )]);
    let mismatch = Hipc::against(&home, &mismatch_srv)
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
    Hipc::against(&home, &empty_srv)
        .run(&["sandbox", "rm", SBX, "/etc/passwd"])
        .fails(2, "usage");
    Hipc::against(&home, &empty_srv)
        .run(&[
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/out.txt"),
            local_file.to_str().unwrap(),
            "--mode",
            "0644",
        ])
        .fails(2, "usage");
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
    let stopped = Hipc::against(&home, &stopped_srv)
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
    assert!(hint.contains("hipc sandbox list --status ready"), "{hint}");
    assert!(hint.contains("hipc sandbox create"), "{hint}");

    // `rm` refuses the confinement roots themselves.
    for root in ["/workspace", "/tmp/", "/home/sandbox"] {
        let refused = Hipc::against(&home, &empty_srv)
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
    let unconfirmed = Hipc::against(&home, &empty_srv)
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
    let dry_create = Hipc::against(&home, &empty_srv)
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
    Hipc::against(&home, &create_srv)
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
    Hipc::against(&home, &del_srv)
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
    Hipc::against(&home, &empty_srv)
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
    Hipc::against(&home, &bad_kill_srv)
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
    Hipc::against(&home, &empty_srv)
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
    Hipc::against(&home, &empty_srv)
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
        let dry = Hipc::against(&home, &empty_srv).run(&argv).ok();
        assert_eq!(dry["requests"].as_array().unwrap().len(), 2);
    }

    // 3. `sandbox forward` refuses non-loopback `--bind 0.0.0.0` and missing port specification
    Hipc::against(&home, &empty_srv)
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
    Hipc::against(&home, &empty_srv)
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
    let dry_verify = Hipc::tokenless(&unauthed_home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "verify-receipt",
            "--receipt-file",
            receipt_input.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(dry_verify["action"], json!("verify_sandbox_receipt"));

    let invalid_verify = Hipc::tokenless(&unauthed_home, &empty_srv)
        .run(&[
            "sandbox",
            "verify-receipt",
            "--receipt-file",
            receipt_input.to_str().unwrap(),
        ])
        .fails(1, "validation");
    assert!(
        invalid_verify["message"]
            .as_str()
            .unwrap()
            .contains("sandbox execution receipt verification failed")
    );
    assert!(empty_srv.requests().is_empty());
}

#[test]
fn cp_upload_allows_macos_symlinked_tmp_and_var_ancestors_and_refuses_leaf_symlinks_and_secret_stores()
 {
    let home = Home::new();
    home.write_config("[profiles.default]\ntoken = \"hip_s3cr3t_token\"\n");
    let owner_dir = home.path().join(".config/hippius");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (default_owner_key, _pk_hex) =
        write_owner_key(&home, ".config/hippius/sandbox_owner.key", [0x55_u8; 32]);
    let aws_dir = home.path().join(".aws");
    std::fs::create_dir_all(&aws_dir).unwrap();
    std::fs::write(
        aws_dir.join("credentials"),
        b"[default]\naws_secret_access_key = s3cr3t\n",
    )
    .unwrap();

    // Simulate macOS `/tmp -> private/tmp` and `/var -> private/var` (`$TMPDIR = /var/folders/...`)
    let private_tmp = home.path().join("private/tmp");
    let private_var = home.path().join("private/var/folders/ab/cd/T");
    std::fs::create_dir_all(&private_tmp).unwrap();
    std::fs::create_dir_all(&private_var).unwrap();
    std::fs::write(private_tmp.join("test30m.bin"), b"hello from /tmp").unwrap();
    std::fs::write(private_var.join("tmpdir.bin"), b"hello from $TMPDIR").unwrap();

    let tmp_link = home.path().join("tmp");
    let var_link = home.path().join("var");
    std::os::unix::fs::symlink(home.path().join("private/tmp"), &tmp_link).unwrap();
    std::os::unix::fs::symlink(home.path().join("private/var"), &var_link).unwrap();

    let empty_srv = Server::start(vec![]);

    // 1. Uploading through `/tmp -> private/tmp` and `/var/folders/... -> private/var/folders/...` succeeds
    for ok_src in [
        tmp_link.join("test30m.bin"),
        var_link.join("folders/ab/cd/T/tmpdir.bin"),
    ] {
        let dry = Hipc::against(&home, &empty_srv)
            .run(&[
                "--dry-run",
                "sandbox",
                "cp",
                ok_src.to_str().unwrap(),
                &format!("{SBX}:/workspace/test30m.bin"),
            ])
            .ok();
        assert_eq!(dry["requests"].as_array().unwrap().len(), 2);
    }

    // 2. A leaf symlink inside `/tmp` is still refused with `is a symlink, and a symlink is never followed`
    let leaf_link = tmp_link.join("leaf-link.bin");
    std::os::unix::fs::symlink(private_tmp.join("test30m.bin"), &leaf_link).unwrap();
    let leaf_err = Hipc::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "cp",
            leaf_link.to_str().unwrap(),
            &format!("{SBX}:/workspace/leaf.bin"),
        ])
        .fails(2, "usage");
    assert!(
        leaf_err["message"]
            .as_str()
            .unwrap()
            .contains("is a symlink, and a symlink is never followed"),
        "{leaf_err}"
    );

    // 3. A symlinked parent directory pointing to `~/.hippius/`, `~/.config/hippius/`, or `~/.aws/`
    // is refused by `refuse_secret_store_with` before any network call
    let cfg_dir_link = tmp_link.join("linked-hippius");
    let key_dir_link = tmp_link.join("linked-config-hippius");
    let aws_dir_link = tmp_link.join("linked-aws");
    std::os::unix::fs::symlink(home.config().parent().unwrap(), &cfg_dir_link).unwrap();
    std::os::unix::fs::symlink(default_owner_key.parent().unwrap(), &key_dir_link).unwrap();
    std::os::unix::fs::symlink(&aws_dir, &aws_dir_link).unwrap();

    for (secret_src, expected_phrase) in [
        (cfg_dir_link.join("config.toml"), "the hipc config file"),
        (
            key_dir_link.join("sandbox_owner.key"),
            "the hipc sandbox owner key file",
        ),
        (aws_dir_link.join("credentials"), "an AWS CLI file"),
    ] {
        let err = Hipc::against(&home, &empty_srv)
            .run(&[
                "--dry-run",
                "sandbox",
                "cp",
                secret_src.to_str().unwrap(),
                &format!("{SBX}:/workspace/stolen"),
            ])
            .fails(2, "usage");
        assert!(
            err["message"].as_str().unwrap().contains(expected_phrase),
            "{err}"
        );
    }
    assert!(empty_srv.requests().is_empty());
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
    let created = Hipc::against(&home, &srv_create)
        .run(&[
            "sandbox",
            "create",
            "--persistent",
            "--owner-key-file",
            key_str,
            "--no-wait",
            "--yes",
        ])
        .json();
    assert_eq!(created["persistent"], true);
    let create_body: Value =
        serde_json::from_slice(&srv_create.requests()[0].body).expect("create json body");
    assert_eq!(create_body["persistent"], true);

    // 2. `stop` requires `--yes`, supports `--dry-run` and `--idempotency-key`, and POSTs `/stop/`.
    let empty_srv = Server::start(vec![]);
    Hipc::against(&home, &empty_srv)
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
    let paused = Hipc::against(&home, &srv_stop)
        .run(&[
            "sandbox",
            "stop",
            SBX,
            "--idempotency-key",
            "stop-1",
            "--yes",
        ])
        .json();
    assert_eq!(paused["status"], "paused");
    let srv_stop_bare = Server::start(vec![route_of(
        &sandboxes::SANDBOX_STOP,
        [&SBX],
        Reply::json(200, &json!({"id": SBX, "status": "paused"}).to_string()),
    )]);
    assert_eq!(
        Hipc::against(&home, &srv_stop_bare)
            .run(&["sandbox", "stop", SBX, "--yes"])
            .json()["status"],
        "paused"
    );
    verify_persistent_sandbox_start(&home, &pk_hex);
}

fn verify_persistent_sandbox_start(home: &Home, pk_hex: &str) {
    let empty_srv = Server::start(vec![]);
    // 3. `start` requires `--yes`, supports `--no-wait`, and polls `starting` -> `ready` by default.
    Hipc::against(home, &empty_srv)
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
    let resumed = Hipc::against(home, &srv_start)
        .run(&[
            "sandbox",
            "start",
            SBX,
            "--idempotency-key",
            "start-1",
            "--yes",
        ])
        .json();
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
    let resumed_nw = Hipc::against(home, &srv_start_nw)
        .run(&["sandbox", "start", SBX, "--no-wait", "--yes"])
        .json();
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
    Hipc::against(&home, &empty_srv)
        .run(&["sandbox", "convert-to-vm", SBX, "--no-wait", "--yes"])
        .fails(2, "usage");
    let mut too_many = vec!["sandbox", "convert-to-vm", SBX, "--skip-files", "--yes"];
    for _ in 0..21 {
        too_many.extend_from_slice(&["--ssh-key-id", "1"]);
    }
    Hipc::against(&home, &empty_srv)
        .run(&too_many)
        .fails(2, "usage");
    Hipc::against(&home, &empty_srv)
        .run(&["sandbox", "convert-to-vm", SBX, "--skip-files"])
        .fails(2, "confirmation_required");

    // 2. Dry-run shapes: full default (GET + tunnel-ticket + convert-to-vm + ssh-ticket + delete)
    // and `--skip-files --no-wait` (GET + convert-to-vm).
    let dry_full = Hipc::against(&home, &empty_srv)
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

    let dry_skip = Hipc::against(&home, &empty_srv)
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
          printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g auto@hipc\\n' > \"$out.pub\"\n",
    );
    std::fs::set_permissions(&mock_keygen, std::fs::Permissions::from_mode(0o700))
        .expect("chmod mock keygen");

    // Failing ssh-keygen stops cleanly before convert-to-vm is called.
    let srv_kg_fail = Server::start(vec![route_of(
        &sandboxes::SANDBOX,
        [&SBX],
        Reply::json(200, &sandbox_json(SBX, "ready", &pk_hex, true, "")),
    )]);
    Hipc::against(&home, &srv_kg_fail)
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
    let promoted = Hipc::against(&home, &srv_ok)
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
        .json();
    assert_eq!(promoted["vm_id"], "vm-conv-1");
    assert_eq!(promoted["status"], "running");
    assert_eq!(promoted["key_mode"], "hippius");
    assert_eq!(promoted["files_migrated"], false);
    assert_eq!(promoted["sandbox_deleted"], true);
    assert_eq!(promoted["ssh_command"], "hipc compute vms ssh vm-conv-1");

    // Dry-run now picks up the generated `~/.config/hippius/vm_ssh/id_ed25519.pub` from disk,
    // and a second conversion reuses the existing keypair without calling ssh-keygen again!
    let dry_existing = Hipc::against(&home, &empty_srv)
        .run(&["--dry-run", "sandbox", "convert-to-vm", SBX, "--skip-files"])
        .ok();
    assert_eq!(
        dry_existing["requests"][1]["body"]["ssh_public_key"],
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g auto@hipc"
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
    let nw_doc = Hipc::against(home, &srv_nw)
        .run(&[
            "sandbox",
            "convert-to-vm",
            SBX,
            "--skip-files",
            "--no-wait",
            "--yes",
        ])
        .json();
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
    let err_409 = Hipc::against(home, &srv_409)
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
    Hipc::against(home, &srv_409)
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
    let del_fail_run = Hipc::against(home, &srv_del_fail).run(&[
        "sandbox",
        "convert-to-vm",
        SBX,
        "--ssh-key-id",
        "1",
        "--skip-files",
        "--yes",
    ]);
    assert_eq!(del_fail_run.code(), Some(1));
    let preserved: Value = serde_json::from_str(del_fail_run.stdout()).expect("partial stdout");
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
    let dry_sealed = Hipc::against(home, &empty_srv)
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
    let sealed_fail = Hipc::against(home, &srv_sealed)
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
    assert_eq!(sealed_fail.code(), Some(1));
    assert!(sealed_fail.stdout().contains("vm-sealed-1"));

    // VM `status == "failed"` during wait preserves partial stdout too.
    let wait_fail = Hipc::against(home, &srv_sealed).run(&[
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
    assert_eq!(wait_fail.code(), Some(1));
    assert!(wait_fail.stdout().contains("vm-sealed-2"));

    // Non-409 convert-to-vm HTTP error (500) returns cleanly, and `--sealed --keep-sandbox`
    // reaching `running` succeeds with `sandbox_deleted: false`!
    Hipc::against(home, &srv_sealed)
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
    let sealed_ok = Hipc::against(home, &srv_sealed)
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
        .json();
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
    let dry = Hipc::against(&home, &empty_srv)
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
        let conv = Hipc::against(&home, &srv)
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
            .json();
        assert_eq!(conv["vm_id"], "vm-from-nano");
        let sent_reqs = srv.requests();
        assert_eq!(sent_reqs.len(), 2);
        let conv_body: Value = serde_json::from_slice(&sent_reqs[1].body).unwrap();
        assert_eq!(conv_body["flavor"], "small", "{reported_flavor}");
    }
}
