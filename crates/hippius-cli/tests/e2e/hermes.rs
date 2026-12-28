//! End-to-end tests for `hippius hermes`: `SayGM` model catalog, instance lifecycle (`list`,
//! `launch` / `create`, `info`, `start`, `stop`, `reboot`, `delete`, `model`, `rotate-password`),
//! inference `usage` and USD-to-micro-USD `caps`, encrypted S3 `backup` / `restore`, non-loopback
//! bind refusal on `tunnel`, its pin of the gate key, and TLS 1.3 splicing over single-use `WebSocket` tunnel
//! tickets (`{"type":"ready"}` + `{"type":"ping"}`).

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use hippius::routes::hermes;
use hippius::sandbox::compute_ws_accept;
use hippius::sandbox::test_support::{spawn_mock_hermes_gate, test_hermes_gate_cert};
use serde_json::{Value, json};

use crate::common::{
    Announced, BILLING, Hippius, Home, MEMBER, PROJECT, RUN_DEADLINE, Reply, Run, Server,
    no_server, route_each_of, route_of,
};

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("write hex");
    }
    s
}

const VM_ID: &str = "vm-hermes-1a2b";
const SNAPSHOT_ID: &str = "snap_0123456789abcdef";

fn run_hermes(server: &Server, args: &[&str]) -> Run {
    let mut argv = vec!["hermes"];
    argv.extend(args);
    Hippius::against(&Home::new(), server).run(&argv)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test verifies models, list/ls, info/get, JSON and text modes, and account/project/billing selectors together"
)]
fn models_list_and_info_support_json_text_aliases_and_selectors() {
    let models_body = json!({
        "default_model": "claude-opus-5-5",
        "models": [
            {
                "id": "claude-opus-5-5",
                "name": "Claude Opus 5.5",
                "provider": "anthropic",
                "tier": "frontier",
                "input_usd_per_1m": "5.00",
                "output_usd_per_1m": "25.00",
                "cache_read_usd_per_1m": "0.50",
                "is_default": true,
            }
        ]
    })
    .to_string();
    let public_url = "https://hermes-1a2b3c.edge.hippius.com";
    let inst_body = json!({
        "vm_id": VM_ID,
        "name": "research-agent",
        "state": "running",
        "flavor": "medium",
        "default_model": "claude-opus-5-5",
        "public_url": public_url,
        "key_mode": "hippius",
        "backup_bucket_name": "hippius-hermes-vm-hermes-1a2b-backup",
        "redactions_total": 7,
        "attestation": {
            "verified": true,
            "status": "verified",
            "product": "Genoa",
            "measurement": "abcd"
        }
    })
    .to_string();
    let private_inst_body = json!({
        "vm_id": "vm-hermes-priv",
        "name": "private-agent",
        "state": "running",
        "flavor": "small",
        "default_model": "claude-opus-5-5",
        "public_url": null,
    })
    .to_string();
    let list_body = format!("[{inst_body},{private_inst_body}]");

    let server = Server::start(vec![
        route_of(&hermes::MODELS, [], Reply::json(200, &models_body)),
        route_each_of(
            &hermes::INSTANCES,
            [],
            vec![Reply::json(200, &list_body), Reply::json(200, &list_body)],
        ),
        route_each_of(
            &hermes::INSTANCE,
            [&VM_ID],
            vec![
                Reply::json(200, &inst_body),
                Reply::json(200, &inst_body),
                Reply::json(
                    200,
                    &json!({
                        "vm_id": VM_ID,
                        "status": "starting",
                        "attestation": { "verified": false, "status": "attesting" },
                    })
                    .to_string(),
                ),
                Reply::json(
                    200,
                    &json!({
                        "vm_id": VM_ID,
                        "status": "provisioning",
                    })
                    .to_string(),
                ),
            ],
        ),
    ]);

    let models_doc = Hippius::against(&Home::new(), &server)
        .run(&[
            "--account",
            MEMBER,
            "--project",
            PROJECT,
            "hermes",
            "models",
        ])
        .ok();
    assert_eq!(models_doc["items"][0]["id"], "claude-opus-5-5");

    // Canonical `list` plus `ls` alias dry-run check (`common::routes` watches canonical paths)
    let list_doc = run_hermes(&server, &["list", "--json"]).ok();
    assert_eq!(list_doc["items"][0]["vm_id"], VM_ID);
    assert_eq!(list_doc["items"][0]["public_url"], public_url);
    let ls_dry = Hippius::new(&Home::new())
        .run(&["--dry-run", "hermes", "ls"])
        .ok();
    assert_eq!(
        ls_dry["requests"][0]["url"],
        format!("{}/api/hermes/instances/", crate::common::no_server())
    );

    let list_text =
        Hippius::against(&Home::new(), &server).run(&["--output", "text", "hermes", "list"]);
    assert_eq!(list_text.code(), Some(0), "{}", list_text.stderr());
    assert!(list_text.stdout().contains(VM_ID), "{}", list_text.stdout());
    assert!(
        list_text.stdout().contains(public_url)
            && list_text
                .stderr()
                .contains(&format!("instance `{VM_ID}`: public URL `{public_url}`"))
            && !list_text.stderr().contains("vm-hermes-priv"),
        "stdout={}\nstderr={}",
        list_text.stdout(),
        list_text.stderr()
    );

    let info_doc = run_hermes(&server, &["info", VM_ID]).ok();
    assert_eq!(
        info_doc["backup_bucket_name"],
        "hippius-hermes-vm-hermes-1a2b-backup"
    );
    assert_eq!(info_doc["public_url"], public_url);
    let get_dry = Hippius::new(&Home::new())
        .run(&["--dry-run", "hermes", "get", VM_ID])
        .ok();
    assert_eq!(
        get_dry["requests"][0]["url"],
        format!(
            "{}/api/hermes/instances/{VM_ID}/",
            crate::common::no_server()
        )
    );

    let info_text =
        Hippius::against(&Home::new(), &server).run(&["--output", "text", "hermes", "info", VM_ID]);
    assert_eq!(info_text.code(), Some(0));
    assert!(
        info_text.stdout().contains(public_url)
            && info_text
                .stderr()
                .contains("SEV-SNP `verified (Genoa)` (backend-reported)")
            && info_text.stderr().contains("secrets redacted `7`")
            && info_text
                .stderr()
                .contains(&format!("public URL `{public_url}`")),
        "{}",
        info_text.stderr()
    );
    let info_attesting =
        Hippius::against(&Home::new(), &server).run(&["--output", "text", "hermes", "info", VM_ID]);
    assert!(
        info_attesting
            .stderr()
            .contains("SEV-SNP `attesting` (backend-reported)")
    );
    assert!(!info_attesting.stderr().contains("public URL"));
    let info_no_att =
        Hippius::against(&Home::new(), &server).run(&["--output", "text", "hermes", "info", VM_ID]);
    assert!(
        info_no_att
            .stderr()
            .contains("SEV-SNP `pending` (backend-reported)")
    );

    let reqs = server.requests();
    assert_eq!(reqs[0].header("x-hippius-account"), Some(MEMBER));
    assert_eq!(reqs[0].header("x-hippius-project"), Some(PROJECT));

    // Billing selector is refused on Hermes routes, and project selector is refused on
    // account-only `/api/hermes/usage/limits/` (`hermes caps`)
    Hippius::against(&Home::new(), &server)
        .run(&["--billing", BILLING, "hermes", "list"])
        .fails(2, "billing_scope_unsupported");
    Hippius::against(&Home::new(), &server)
        .run(&["--project", PROJECT, "hermes", "caps"])
        .fails(2, "project_scope_unsupported");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test verifies launch, create alias, sealed flags, caps, mode-0600 secret files, and rotate-password together"
)]
fn launch_and_rotate_password_handle_one_time_secrets_caps_and_sealed_flags() {
    let home = Home::new();
    let launch_public_url = "https://hermes-launch1.edge.hippius.com";
    let created_with_session_tok = json!({
        "vm_id": VM_ID,
        "name": "research-agent",
        "state": "provisioning",
        "flavor": "large",
        "default_model": "claude-opus-5-5",
        "public_url": launch_public_url,
        "session_token": "one-time-launch-pw-xyz",
        "dashboard_password": "one-time-launch-pw-xyz",
    })
    .to_string();
    let created_legacy_pw_only = json!({
        "vm_id": VM_ID,
        "name": "sealed-agent",
        "state": "provisioning",
        "flavor": "medium",
        "dashboard_password": "one-time-launch-pw-xyz",
    })
    .to_string();
    let rotated_session_only = json!({
        "vm_id": VM_ID,
        "state": "running",
        "default_model": "claude-opus-5-5",
        "session_token": "rotated-one-time-pw-abc",
    })
    .to_string();
    let rotated_both = json!({
        "vm_id": VM_ID,
        "state": "running",
        "default_model": "claude-opus-5-5",
        "session_token": "rotated-dual-secret-def",
        "dashboard_password": "rotated-dual-secret-def",
    })
    .to_string();
    let rotated_empty_session_legacy_pw = json!({
        "vm_id": VM_ID,
        "state": "running",
        "session_token": "",
        "dashboard_password": "legacy-secret-empty-tok",
    })
    .to_string();
    let rotated_no_secret = json!({
        "vm_id": VM_ID,
        "state": "running",
    })
    .to_string();

    let server = Server::start(vec![
        route_each_of(
            &hermes::INSTANCE_CREATE,
            [],
            vec![
                Reply::json(201, &created_with_session_tok),
                Reply::json(201, &created_legacy_pw_only),
            ],
        ),
        route_each_of(
            &hermes::INSTANCE_UPDATE,
            [&VM_ID],
            vec![
                Reply::json(200, &rotated_session_only),
                Reply::json(200, &rotated_both),
                Reply::json(200, &rotated_empty_session_legacy_pw),
                Reply::json(200, &rotated_no_secret),
            ],
        ),
    ]);

    // Missing --reveal / --secret-file fails with reveal_required before sending and hints
    // `--secret-file <PATH>` first and `--reveal` second (#292)
    let rev_err = Hippius::against(&home, &server)
        .run(&["hermes", "launch", "--yes"])
        .fails(2, "reveal_required");
    let rev_hint = rev_err["hint"].as_str().unwrap();
    assert!(
        rev_hint.find("--secret-file <PATH>").unwrap() < rev_hint.find("--reveal").unwrap(),
        "{rev_err}"
    );

    // Passing both --reveal and --secret-file is refused as mutually exclusive (#292)
    let conflict_secret = home.path().join("conflict-secret.txt");
    Hippius::against(&home, &server)
        .run(&[
            "hermes",
            "launch",
            "--reveal",
            "--secret-file",
            conflict_secret.to_str().unwrap(),
            "--yes",
        ])
        .fails(2, "usage");

    // Missing --yes fails with confirmation_required before sending
    Hippius::against(&home, &server)
        .run(&["hermes", "launch", "--reveal"])
        .fails(2, "confirmation_required");

    // Launch with --reveal, --monthly-cap, --daily-cap, --backup-every, --restore-from, --username
    let launch_text = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "hermes",
        "launch",
        "--name",
        "research-agent",
        "--flavor",
        "large",
        "--region",
        "fr",
        "--model",
        "claude-opus-5-5",
        "--monthly-cap",
        "100",
        "--daily-cap",
        "25.5",
        "--backup-every",
        "1h",
        "--restore-from",
        SNAPSHOT_ID,
        "--username",
        "ops_admin",
        "--reveal",
        "--yes",
    ]);
    assert_eq!(launch_text.code(), Some(0), "{}", launch_text.stderr());
    assert!(launch_text.stdout().contains("one-time-launch-pw-xyz"));
    assert!(launch_text.stdout().contains(launch_public_url));
    assert!(
        launch_text
            .stderr()
            .contains(&format!("public URL `{launch_public_url}`"))
            && launch_text
                .stderr()
                .contains("save `session_token` from the output now")
            && launch_text
                .stderr()
                .contains(&format!("hermes tunnel {VM_ID}")),
        "{}",
        launch_text.stderr()
    );

    // Sealed launch without `--guardian-pubkey`: dry-run uses placeholder when no vault exists,
    // real run without a vault fails with `usage`, and after `compute seal init` reads the local vault pubkey!
    let sealed_no_vault_dry = Hippius::new(&home)
        .run(&["--dry-run", "hermes", "launch", "--sealed", "--reveal"])
        .ok();
    assert_eq!(
        sealed_no_vault_dry["requests"][0]["body"]["guardian_pubkey"],
        "<the guardian_pubkey of the local seal vault>"
    );
    Hippius::against(&home, &server)
        .run(&["hermes", "launch", "--sealed", "--reveal", "--yes"])
        .fails(2, "usage");
    let mnemonic_out = home.path().join("seal-phrase.txt");
    Hippius::against(&home, &server)
        .stdin(b"correct-horse-battery-staple\n")
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            mnemonic_out.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    let sealed_with_vault_dry = Hippius::new(&home)
        .run(&["--dry-run", "hermes", "launch", "--sealed", "--reveal"])
        .ok();
    assert_eq!(
        sealed_with_vault_dry["requests"][0]["body"]["guardian_pubkey"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    // Sealed launch writing password exclusively to --secret-file (mode 0600); also verify `create`
    // alias parses and default model is `claude-sonnet-5-5` (#287)
    let create_dry = Hippius::new(&home)
        .run(&["--dry-run", "hermes", "create"])
        .ok();
    assert_eq!(
        create_dry["requests"][0]["url"],
        format!("{}/api/hermes/instances/", crate::common::no_server())
    );
    assert_eq!(
        create_dry["requests"][0]["body"]["default_model"],
        "claude-sonnet-5-5"
    );
    let pw_file = home.path().join("hermes-sealed-pw.txt");
    let gk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let sealed_doc = Hippius::against(&home, &server)
        .run(&[
            "hermes",
            "launch",
            "--sealed",
            "--guardian-pubkey",
            gk,
            "--guardian-endpoint",
            "100.64.0.10:7443",
            "--secret-file",
            pw_file.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    assert!(sealed_doc.get("dashboard_password").is_none());
    assert_eq!(
        sealed_doc["dashboard_password_file"],
        pw_file.to_string_lossy().as_ref()
    );
    assert_eq!(
        std::fs::read_to_string(&pw_file).unwrap(),
        "one-time-launch-pw-xyz"
    );
    let mode = std::fs::metadata(&pw_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Rotate password (`session_token` response) into a new mode-0600 secret file
    let rot_file = home.path().join("hermes-rotated-pw.txt");
    let rot_text = Hippius::against(&home, &server).run(&[
        "--output",
        "text",
        "hermes",
        "rotate-password",
        VM_ID,
        "--secret-file",
        rot_file.to_str().unwrap(),
        "--yes",
    ]);
    assert_eq!(rot_text.code(), Some(0), "{}", rot_text.stderr());
    assert!(
        rot_text
            .stdout()
            .contains(&format!("session_token_file  {}", rot_file.display())),
        "{}",
        rot_text.stdout()
    );
    assert!(!rot_text.stdout().contains("rotated-one-time-pw-abc"));
    assert!(
        rot_text.stderr().contains("saved `session_token`")
            && rot_text
                .stderr()
                .contains("reusable across sessions until rotated"),
        "{}",
        rot_text.stderr()
    );
    assert_eq!(
        std::fs::read_to_string(&rot_file).unwrap(),
        "rotated-one-time-pw-abc"
    );

    // Rotate password when response carries both `session_token` and `dashboard_password` aliases
    let rot_both_file = home.path().join("hermes-rotated-both-pw.txt");
    let rot_both_doc = Hippius::against(&home, &server)
        .run(&[
            "hermes",
            "rotate-password",
            VM_ID,
            "--secret-file",
            rot_both_file.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    assert!(rot_both_doc.get("session_token").is_none());
    assert!(rot_both_doc.get("dashboard_password").is_none());
    assert_eq!(
        rot_both_doc["session_token_file"],
        rot_both_file.to_string_lossy().as_ref()
    );
    assert_eq!(
        rot_both_doc["dashboard_password_file"],
        rot_both_file.to_string_lossy().as_ref()
    );
    assert_eq!(
        std::fs::read_to_string(&rot_both_file).unwrap(),
        "rotated-dual-secret-def"
    );

    // Rotate password when response carries empty `session_token: ""` alongside `dashboard_password`
    let rot_empty_tok_file = home.path().join("hermes-rotated-empty-tok-pw.txt");
    let rot_empty_tok_doc = Hippius::against(&home, &server)
        .run(&[
            "hermes",
            "rotate-password",
            VM_ID,
            "--secret-file",
            rot_empty_tok_file.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    assert!(rot_empty_tok_doc.get("session_token").is_none());
    assert!(rot_empty_tok_doc.get("dashboard_password").is_none());
    assert_eq!(
        rot_empty_tok_doc["dashboard_password_file"],
        rot_empty_tok_file.to_string_lossy().as_ref()
    );
    assert_eq!(
        std::fs::read_to_string(&rot_empty_tok_file).unwrap(),
        "legacy-secret-empty-tok"
    );

    // Rotate password when response omits secret fields still succeeds cleanly
    let rot_empty_doc = Hippius::against(&home, &server)
        .run(&["hermes", "rotate-password", VM_ID, "--reveal", "--yes"])
        .ok();
    assert_eq!(rot_empty_doc["vm_id"], VM_ID);

    let reqs = server.requests();
    assert_eq!(reqs.len(), 6);
    let launch_req_1: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(
        launch_req_1,
        json!({
            "name": "research-agent",
            "flavor": "large",
            "region": "FR",
            "default_model": "claude-opus-5-5",
            "monthly_cap_micros": 100_000_000,
            "routine_daily_cap_micros": 25_500_000,
            "backup_schedule_seconds": 3600,
            "restore_from_snapshot_id": SNAPSHOT_ID,
            "dashboard_username": "ops_admin",
        })
    );
    let launch_req_2: Value = serde_json::from_slice(&reqs[1].body).unwrap();
    assert_eq!(launch_req_2["default_model"], "claude-sonnet-5-5");
    assert_eq!(launch_req_2["key_mode"], "customer");
    assert_eq!(launch_req_2["guardian_pubkey"], gk);
    assert_eq!(launch_req_2["guardian_endpoint"], "100.64.0.10:7443");
    assert_eq!(launch_req_2["backup_schedule_seconds"], 21_600);

    let rot_req: Value = serde_json::from_slice(&reqs[2].body).unwrap();
    assert_eq!(rot_req, json!({ "rotate_dashboard_password": true }));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test verifies power transitions, model switch, delete, usage query filters, conditional caps confirmation, and backup/restore wire bodies"
)]
fn power_model_delete_usage_caps_and_backups_send_exact_wire_contracts() {
    let inst_ok =
        json!({ "vm_id": VM_ID, "state": "running", "default_model": "openai/gpt-6.2-sol" })
            .to_string();
    let usage_body = json!({
        "currency": "USD",
        "today_micros": 1_250_000,
        "month_micros": 14_500_000,
        "today_usd": "1.25",
        "month_usd": "14.50",
        "totals": {
            "requests": 42,
            "input_tokens": 120_000,
            "output_tokens": 35_000,
            "cost_micros": 14_500_000
        },
        "limits": {
            "monthly_cap_micros": 50_000_000,
            "routine_daily_cap_micros": 15_000_000
        },
        "by_model": [
            {
                "model": "claude-sonnet-5-5",
                "requests": 42,
                "input_tokens": 120_000,
                "output_tokens": 35_000,
                "cost_micros": 14_500_000,
                "cost_usd": "14.50"
            }
        ]
    })
    .to_string();
    let limits_initial = json!({
        "monthly_cap_micros": 50_000_000,
        "routine_daily_cap_micros": 15_000_000,
    })
    .to_string();
    let limits_lowered = json!({
        "monthly_cap_micros": 30_000_000,
        "routine_daily_cap_micros": 10_000_000,
    })
    .to_string();
    let limits_raised = json!({
        "monthly_cap_micros": 100_000_000,
        "routine_daily_cap_micros": null,
    })
    .to_string();
    let snap_body = json!({
        "snapshot_id": SNAPSHOT_ID,
        "vm_id": VM_ID,
        "status": "ready",
        "s3_bucket": "hippius-hermes-bkt",
        "encrypted": true,
    })
    .to_string();

    let server = Server::start(vec![
        route_each_of(
            &hermes::INSTANCE_POWER,
            [&VM_ID],
            vec![
                Reply::json(200, &inst_ok),
                Reply::json(200, &inst_ok),
                Reply::json(200, &inst_ok),
            ],
        ),
        route_of(
            &hermes::INSTANCE_UPDATE,
            [&VM_ID],
            Reply::json(200, &inst_ok),
        ),
        route_of(
            &hermes::INSTANCE_DELETE,
            [&VM_ID],
            Reply::json(202, &inst_ok),
        ),
        route_each_of(
            &hermes::USAGE,
            [],
            vec![
                Reply::json(200, &usage_body),
                Reply::json(
                    200,
                    &json!({
                        "today_micros": 0,
                        "month_micros": 0,
                        "limits": { "monthly_cap_micros": null, "routine_daily_cap_micros": null },
                    })
                    .to_string(),
                ),
            ],
        ),
        route_each_of(
            &hermes::USAGE_LIMITS,
            [],
            vec![
                Reply::json(200, &limits_initial),
                Reply::json(200, &limits_initial),
                Reply::json(200, &limits_lowered),
                Reply::json(200, &limits_lowered),
            ],
        ),
        route_each_of(
            &hermes::USAGE_LIMITS_UPDATE,
            [],
            vec![
                Reply::json(200, &limits_lowered),
                Reply::json(200, &limits_raised),
            ],
        ),
        route_of(
            &hermes::BACKUPS,
            [],
            Reply::json(200, &format!("[{snap_body}]")),
        ),
        route_of(
            &hermes::INSTANCE_BACKUPS,
            [&VM_ID],
            Reply::json(200, &format!("[{snap_body}]")),
        ),
        route_of(
            &hermes::INSTANCE_BACKUP_CREATE,
            [&VM_ID],
            Reply::json(201, &snap_body),
        ),
        route_of(
            &hermes::INSTANCE_RESTORE,
            [&VM_ID],
            Reply::json(
                202,
                r#"{"status":"restoring","snapshot_id":"snap_0123456789abcdef"}"#,
            ),
        ),
    ]);

    // Power: start is unconfirmed; stop and reboot require --yes
    run_hermes(&server, &["start", VM_ID]).ok();
    run_hermes(&server, &["stop", VM_ID]).fails(2, "confirmation_required");
    run_hermes(&server, &["stop", VM_ID, "--yes"]).ok();
    run_hermes(&server, &["reboot", VM_ID, "--yes"]).ok();

    // Model switch (including provider/model slug and traversal rejection)
    run_hermes(&server, &["model", VM_ID, "openai/../etc"]).fails(2, "usage");
    let updated = run_hermes(&server, &["model", VM_ID, "openai/gpt-6.2-sol"]).ok();
    assert_eq!(updated["default_model"], "openai/gpt-6.2-sol");

    // Delete requires --yes and notes snapshot preservation in text mode
    run_hermes(&server, &["delete", VM_ID]).fails(2, "confirmation_required");
    let del_text = Hippius::against(&Home::new(), &server)
        .run(&["--output", "text", "hermes", "delete", VM_ID, "--yes"]);
    assert_eq!(del_text.code(), Some(0));
    assert!(
        del_text
            .stderr()
            .contains("encrypted S3 snapshots remain available")
    );

    // Usage with --id and --days alias, and with null/default caps
    let usage_text = Hippius::against(&Home::new(), &server).run(&[
        "--output", "text", "hermes", "usage", "--id", VM_ID, "--days", "14",
    ]);
    assert_eq!(usage_text.code(), Some(0), "{}", usage_text.stderr());
    assert!(usage_text.stderr().contains("today `$1.25`"));
    let usage_defaults =
        Hippius::against(&Home::new(), &server).run(&["--output", "text", "hermes", "usage"]);
    assert!(
        usage_defaults
            .stderr()
            .contains("(daily cap `default`), month `$0.00` (monthly cap `default`)"),
        "{}",
        usage_defaults.stderr()
    );

    // Caps GET (no flags)
    let caps_get = run_hermes(&server, &["caps"]).ok();
    assert_eq!(caps_get["monthly_cap_micros"], 50_000_000);

    // Caps cut ($30 monthly, $10 daily from $50/$15) runs without --yes!
    let caps_cut = run_hermes(&server, &["caps", "--monthly", "30", "--daily", "10"]).ok();
    assert_eq!(caps_cut["monthly_cap_micros"], 30_000_000);

    // Caps raise ($100 monthly, clearing daily) requires --yes!
    run_hermes(&server, &["caps", "--monthly", "100", "--daily", "none"])
        .fails(2, "confirmation_required");
    let caps_up = run_hermes(
        &server,
        &["caps", "--monthly", "100", "--daily", "none", "--yes"],
    )
    .ok();
    assert_eq!(caps_up["monthly_cap_micros"], 100_000_000);

    // Backups: account-wide, per-instance, create, restore
    let all_snaps = run_hermes(&server, &["backup", "list"]).ok();
    assert_eq!(all_snaps["items"][0]["snapshot_id"], SNAPSHOT_ID);
    let vm_snaps = run_hermes(&server, &["backup", "list", VM_ID]).ok();
    assert_eq!(vm_snaps["items"][0]["vm_id"], VM_ID);
    let created_snap = run_hermes(&server, &["backup", "create", VM_ID, "--yes"]).ok();
    assert_eq!(created_snap["snapshot_id"], SNAPSHOT_ID);
    let restored = run_hermes(&server, &["restore", VM_ID, SNAPSHOT_ID, "--yes"]).ok();
    assert_eq!(restored["status"], "restoring");

    let reqs = server.requests();
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[0].body).unwrap(),
        json!({"action": "start"})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[1].body).unwrap(),
        json!({"action": "stop"})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[2].body).unwrap(),
        json!({"action": "reboot"})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[3].body).unwrap(),
        json!({"default_model": "openai/gpt-6.2-sol"})
    );
    assert_eq!(
        reqs[5].target,
        format!("/api/hermes/usage/?vm_id={VM_ID}&days=14")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[9].body).unwrap(),
        json!({"monthly_cap_micros": 30_000_000, "routine_daily_cap_micros": 10_000_000})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[12].body).unwrap(),
        json!({"monthly_cap_micros": 100_000_000, "routine_daily_cap_micros": null})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[16].body).unwrap(),
        json!({"snapshot_id": SNAPSHOT_ID})
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test exercises non-loopback bind refusal, dry-run, a backend key that differs from the pin, bind conflicts, a dead relay, and a fatal ticket error"
)]
fn tunnel_refuses_non_loopback_without_allow_lan_and_fails_closed_per_connection() {
    let home = Home::new();
    let empty_server = Server::start(vec![]);

    // Non-loopback bind without --allow-lan is refused locally with exit 2 `usage`
    let refused = Hippius::against(&home, &empty_server).run(&[
        "hermes",
        "tunnel",
        VM_ID,
        "--bind",
        "0.0.0.0:9119",
    ]);
    let err = refused.fails(2, "usage");
    assert!(
        err["message"].as_str().unwrap().contains("--allow-lan"),
        "{err}"
    );

    // Dry-run with --allow-lan and --pin-spki-sha256 succeeds and lists GET instance + POST sockets
    let dry = Hippius::against(&home, &empty_server)
        .run(&[
            "--dry-run",
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            "0.0.0.0:9119",
            "--allow-lan",
            "--pin-spki-sha256",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ])
        .ok();
    assert_eq!(dry["requests"].as_array().unwrap().len(), 2);

    let (gate_cert_pem, spki_sha) = test_hermes_gate_cert(VM_ID);
    let spki_hex = hex_lower(&spki_sha);
    let closed_ws = closed_ws_origin();

    // Already-occupied local port fails cleanly with `usage` via `map_bind_err`
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_bind = occupied.local_addr().unwrap().to_string();
    let bind_conflict_api = Server::start(vec![route_of(
        &hermes::INSTANCE,
        [&VM_ID],
        Reply::json(
            200,
            &json!({ "vm_id": VM_ID, "state": "running" }).to_string(),
        ),
    )]);
    Hippius::against(&home, &bind_conflict_api)
        .run(&[
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            &occupied_bind,
            "--pin-spki-sha256",
            &spki_hex,
        ])
        .fails(2, "usage");
    drop(occupied);

    // A ticket whose certificate is not the pinned key MUST fail closed with HTTP 502 and never
    // connect to the WS bridge, even though the instance answer carried the pinned certificate.
    let (substituted_pem, _) = test_hermes_gate_cert(VM_ID);
    let unpinned_api = Server::start(vec![
        route_of(
            &hermes::INSTANCE,
            [&VM_ID],
            Reply::json(
                200,
                &json!({ "vm_id": VM_ID, "state": "running", "gate_tls_cert_pem": gate_cert_pem })
                    .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE_SOCKETS,
            [&VM_ID],
            Reply::json(
                201,
                &json!({
                    "ticket": "tkt_unpinned_refused",
                    "ws_url": format!("{closed_ws}/ws/hermes/instances/{VM_ID}/tunnel/?ticket=tkt_unpinned_refused"),
                    "expires_in": 30,
                    "gate_tls_cert_pem": substituted_pem,
                })
                .to_string(),
            ),
        ),
    ]);
    let unpinned = Hippius::against(&home, &unpinned_api).run_serving(
        &[
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            "127.0.0.1:0",
            "--max-connections",
            "1",
            "--pin-spki-sha256",
            &spki_hex,
        ],
        Announced::OnStdout,
        |listening| {
            let mut browser = connect_to_tunnel(listening);
            browser
                .write_all(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .unwrap();
            let mut err_resp = String::new();
            browser.read_to_string(&mut err_resp).unwrap();
            assert!(
                err_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
                "{err_resp}"
            );
            assert!(err_resp.contains("does not match"), "{err_resp}");
        },
    );
    assert_eq!(unpinned.code(), Some(0), "{}", unpinned.stderr());
    assert_served(&unpinned, 1);

    // Occupied `--bind` port fails exit 2 `usage` (`map_bind_err`), `--output text` announces on
    // stderr and returns HTTP 502 when the WS tunnel port is unreachable (`run_one_spliced_connection`
    // Err), and fatal `401` on socket ticket minting exits non-zero from `run`.
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let bind_err_api = Server::start(vec![route_of(
        &hermes::INSTANCE,
        [&VM_ID],
        Reply::json(
            200,
            &json!({
                "vm_id": VM_ID,
                "state": "running",
                "gate_tls_cert_pem": gate_cert_pem,
            })
            .to_string(),
        ),
    )]);
    Hippius::against(&home, &bind_err_api)
        .run(&[
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            &occupied_addr.to_string(),
            "--pin-spki-sha256",
            &spki_hex,
        ])
        .fails(2, "usage");
    drop(occupied);

    // Closed WS port -> `--output text` announce + `run_one_spliced_connection` 502 Bad Gateway
    let dead_ws_api = Server::start(vec![
        route_each_of(
            &hermes::INSTANCE,
            [&VM_ID],
            vec![
                Reply::json(
                    200,
                    &json!({ "vm_id": VM_ID, "state": "running", "gate_tls_cert_pem": gate_cert_pem })
                        .to_string(),
                ),
                Reply::json(
                    200,
                    &json!({ "vm_id": VM_ID, "state": "running", "gate_tls_cert_pem": gate_cert_pem })
                        .to_string(),
                ),
            ],
        ),
        route_each_of(
            &hermes::INSTANCE_SOCKETS,
            [&VM_ID],
            vec![
                Reply::json(
                    201,
                    &json!({
                        "ticket": "tkt_dead_ws",
                        "ws_url": format!("{closed_ws}/ws/hermes/instances/{VM_ID}/tunnel/"),
                        "expires_in": 30,
                    })
                    .to_string(),
                ),
                Reply::json(401, r#"{"detail":"Authentication credentials were not provided."}"#),
            ],
        ),
    ]);

    let dead_ws = Hippius::against(&home, &dead_ws_api).run_serving(
        &[
            "--output",
            "text",
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            "127.0.0.1:0",
            "--max-connections",
            "1",
            "--pin-spki-sha256",
            &spki_hex,
        ],
        Announced::OnStderr,
        |listening| {
            let mut ws_502 = String::new();
            connect_to_tunnel(listening)
                .read_to_string(&mut ws_502)
                .unwrap();
            assert!(
                ws_502.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
                "{ws_502}"
            );
        },
    );
    assert_eq!(dead_ws.code(), Some(0), "{}", dead_ws.stderr());
    assert!(
        dead_ws.stderr().contains("forwarding `http://"),
        "{}",
        dead_ws.stderr()
    );

    // A fatal 401 on minting the ticket of a connection ends the run with `auth`: the browser's
    // connection gets no answer, and the tunnel stops.
    let fatal = Hippius::against(&home, &dead_ws_api).run_serving(
        &[
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            "127.0.0.1:0",
            "--pin-spki-sha256",
            &spki_hex,
        ],
        Announced::OnStdout,
        |listening| {
            let mut answer = String::new();
            drop(connect_to_tunnel(listening).read_to_string(&mut answer));
        },
    );
    let error = failure_after_listening(&fatal, 1);
    assert_eq!(error["code"], "auth", "{error}");
    assert_eq!(dead_ws_api.requests().len(), 4);
}

/// The `ws://` origin of a relay that refuses every connection ([`no_server`]).
fn closed_ws_origin() -> String {
    no_server().replacen("http://", "ws://", 1)
}

/// A connection to the tunnel that `listening`, its first line, says it listens on: the JSON
/// `listening` document on stdout, or the text-mode `forwarding` line on stderr. Each read and
/// write on it fails after [`RUN_DEADLINE`], because the run's own deadline does not cover a
/// `serve` closure ([`Hippius::run_serving`]): a tunnel that accepts and then stalls fails the
/// test instead of holding the test binary.
fn connect_to_tunnel(listening: &str) -> TcpStream {
    let port = match serde_json::from_str::<Value>(listening) {
        Ok(document) => document["listening"]["local_port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or_else(|| panic!("no local_port in {listening}")),
        Err(_) => listening
            .split_once("`http://127.0.0.1:")
            .and_then(|(_, rest)| rest.split_once('`'))
            .and_then(|(port, _)| port.parse().ok())
            .unwrap_or_else(|| panic!("no loopback address in {listening}")),
    };
    let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to the tunnel's listener");
    stream
        .set_read_timeout(Some(RUN_DEADLINE))
        .expect("a nonzero read timeout");
    stream
        .set_write_timeout(Some(RUN_DEADLINE))
        .expect("a nonzero write timeout");
    stream
}

/// Asserts that a JSON-mode tunnel run printed its `listening` line, then the final document
/// with `connections_served` equal to `served`.
fn assert_served(run: &Run, served: u64) {
    let lines: Vec<Value> = run
        .stdout()
        .lines()
        .map(|line| serde_json::from_str(line).expect("each stdout line is JSON"))
        .collect();
    let [listening, done] = &lines[..] else {
        panic!("two documents on stdout: {}", run.stdout());
    };
    assert!(listening["listening"]["local_port"].is_u64(), "{listening}");
    assert_eq!(done["connections_served"], served, "{done}");
}

/// The tenet 4 failure of a tunnel run that listened first: exit code `exit`, only the
/// `listening` line on stdout, and one JSON error object on stderr. Returns its `error`.
fn failure_after_listening(run: &Run, exit: i32) -> Value {
    assert_eq!(run.code(), Some(exit), "{}", run.stderr());
    let stdout: Vec<&str> = run.stdout().lines().collect();
    let [listening] = &stdout[..] else {
        panic!("only the listening line on stdout: {}", run.stdout());
    };
    assert!(listening.contains("\"listening\""), "{listening}");
    let stderr = run.stderr();
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    let error: Value = serde_json::from_str(stderr).expect("stderr is one JSON object");
    error["error"].clone()
}

/// A mock API whose instance answer carries `gate_tls_cert_pem` and `gate_tls_spki_sha256` for
/// a gate with key `spki_hex`, and whose tickets point at the relay at `ws_origin`.
fn backend_asserting_gate_key(gate_cert_pem: &str, spki_hex: &str, ws_origin: &str) -> Server {
    Server::start(vec![
        route_of(
            &hermes::INSTANCE,
            [&VM_ID],
            Reply::json(
                200,
                &json!({
                    "vm_id": VM_ID,
                    "state": "running",
                    "gate_tls_cert_pem": gate_cert_pem,
                    "gate_tls_spki_sha256": spki_hex,
                })
                .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE_SOCKETS,
            [&VM_ID],
            Reply::json(
                201,
                &json!({
                    "ticket": "tkt_hermes_cli_e2e",
                    "ws_url": format!("{ws_origin}/ws/hermes/instances/{VM_ID}/tunnel/"),
                    "expires_in": 30,
                })
                .to_string(),
            ),
        ),
    ])
}

/// The tunnel's pin file for [`VM_ID`] under `home`.
fn gate_pin_file(home: &Home) -> std::path::PathBuf {
    home.path()
        .join(".hippius")
        .join("hermes-gate-pins")
        .join(VM_ID)
}

#[test]
fn tunnel_fails_closed_on_a_backend_supplied_gate_key_without_a_local_pin() {
    let home = Home::new();
    let (gate_cert_pem, spki_sha) = test_hermes_gate_cert(VM_ID);
    let spki_hex = hex_lower(&spki_sha);
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let api = backend_asserting_gate_key(
        &gate_cert_pem,
        &spki_hex,
        &format!("ws://{}", relay.local_addr().unwrap()),
    );

    let refused = Hippius::against(&home, &api).run(&[
        "hermes",
        "tunnel",
        VM_ID,
        "--bind",
        "127.0.0.1:0",
        "--max-connections",
        "1",
    ]);
    // A flag must change: exit 2 `usage`. The message names the backend's key to compare out of
    // band; the hint does not pre-fill it, so copying the hint never re-trusts the backend.
    let err = refused.fails(2, "usage");
    let message = err["message"].as_str().unwrap();
    assert!(message.contains(&spki_hex), "{err}");
    let hint = err["hint"].as_str().unwrap();
    assert!(hint.contains("--pin-spki-sha256 <HEX64>"), "{err}");
    assert!(hint.contains("--trust-backend-pin"), "{err}");
    assert!(!hint.contains(&spki_hex), "{err}");

    // Refused before any ticket is minted, so no WebSocket upgrade can reach the relay.
    assert_eq!(api.requests().len(), 1);
    relay.set_nonblocking(true).unwrap();
    assert_eq!(
        relay.accept().map(drop).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!gate_pin_file(&home).exists());
}

#[test]
fn tunnel_splices_end_to_end_tls13_with_pin_spki_sha256_and_records_the_pin() {
    let home = Home::new();
    let (out, _, spki_hex) = tunnel_splices_once(&home, |spki_hex| {
        vec!["--pin-spki-sha256".to_owned(), spki_hex.to_owned()]
    });
    let stderr = out.stderr();
    assert!(stderr.contains("from `--pin-spki-sha256`"), "{stderr}");
    let pin_file = gate_pin_file(&home);
    assert_eq!(std::fs::read_to_string(&pin_file).unwrap().trim(), spki_hex);

    // Another flag pin for the same vm_id is refused while the file holds this one.
    let (other_pem, other_spki) = test_hermes_gate_cert(VM_ID);
    let other_hex = hex_lower(&other_spki);
    let api = backend_asserting_gate_key(&other_pem, &other_hex, &closed_ws_origin());
    let err = Hippius::against(&home, &api)
        .run(&[
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            "127.0.0.1:0",
            "--pin-spki-sha256",
            &other_hex,
        ])
        .fails(1, "validation");
    assert!(
        err["hint"].as_str().unwrap().contains("hermes-gate-pins"),
        "{err}"
    );
    assert_eq!(std::fs::read_to_string(&pin_file).unwrap().trim(), spki_hex);
}

#[test]
fn tunnel_dry_run_needs_no_pin_and_records_none() {
    let home = Home::new();
    let dry = Hippius::against(&home, &Server::start(vec![]))
        .run(&["--dry-run", "hermes", "tunnel", VM_ID])
        .ok();
    assert_eq!(dry["requests"].as_array().unwrap().len(), 2);
    assert!(!gate_pin_file(&home).exists());
}

#[test]
fn tunnel_trusts_the_backend_gate_key_on_first_use_with_trust_backend_pin_then_refuses_a_change() {
    let home = Home::new();
    let (out, gate_cert_pem, spki_hex) =
        tunnel_splices_once(&home, |_| vec!["--trust-backend-pin".to_owned()]);
    let stderr = out.stderr();
    assert!(stderr.contains(&spki_hex), "{stderr}");
    let pin_file = gate_pin_file(&home);
    assert_eq!(std::fs::read_to_string(&pin_file).unwrap().trim(), spki_hex);
    assert_eq!(
        std::fs::metadata(&pin_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // The backend now asserts another key: refused with or without the flag, and the stored
    // pin is kept.
    let (rotated_pem, rotated_spki) = test_hermes_gate_cert(VM_ID);
    let rotated_hex = hex_lower(&rotated_spki);
    let api = backend_asserting_gate_key(&rotated_pem, &rotated_hex, &closed_ws_origin());
    for extra in [&[][..], &["--trust-backend-pin"][..]] {
        let mut args = vec![
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            "127.0.0.1:0",
            "--max-connections",
            "1",
        ];
        args.extend(extra);
        let err = Hippius::against(&home, &api)
            .run(&args)
            .fails(1, "validation");
        let message = err["message"].as_str().unwrap();
        assert!(message.contains(&rotated_hex), "{err}");
        assert!(message.contains(&spki_hex), "{err}");
    }
    assert_eq!(std::fs::read_to_string(&pin_file).unwrap().trim(), spki_hex);

    // With no flag the stored pin holds: the instance's certificate matches it and the tunnel
    // listens, but a ticket that substitutes another certificate gets HTTP 502 and never
    // reaches the relay.
    let closed_ws = closed_ws_origin();
    let substituting = Server::start(vec![
        route_of(
            &hermes::INSTANCE,
            [&VM_ID],
            Reply::json(
                200,
                &json!({ "vm_id": VM_ID, "state": "running", "gate_tls_cert_pem": gate_cert_pem })
                    .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE_SOCKETS,
            [&VM_ID],
            Reply::json(
                201,
                &json!({
                    "ticket": "tkt_substituted",
                    "ws_url": format!("{closed_ws}/ws/hermes/instances/{VM_ID}/tunnel/"),
                    "expires_in": 30,
                    "gate_tls_cert_pem": rotated_pem,
                })
                .to_string(),
            ),
        ),
    ]);
    let out = Hippius::against(&home, &substituting).run_serving(
        &[
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            "127.0.0.1:0",
            "--max-connections",
            "1",
        ],
        Announced::OnStdout,
        |listening| {
            let mut resp = String::new();
            connect_to_tunnel(listening)
                .read_to_string(&mut resp)
                .unwrap();
            assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
            assert!(resp.contains("does not match"), "{resp}");
        },
    );
    assert_eq!(out.code(), Some(0), "{}", out.stderr());
    assert_served(&out, 1);
    assert!(
        !out.stderr().contains("pinned the"),
        "a stored pin is not recorded again"
    );
}

/// Runs `hippius hermes tunnel --max-connections 1` with `pin_args(<gate spki hex>)` against a
/// mock backend that supplies a fresh mock `hermes-gate`'s certificate and SPKI pin, sends one
/// request through it, and asserts it spliced end to end: one `WebSocket` upgrade, the gate's
/// answer, and no plaintext on the relay. Returns the run's output and the gate's certificate PEM
/// and SPKI hex.
#[expect(
    clippy::too_many_lines,
    reason = "one splice needs a mock gate, a mock relay, a mock API, and a local client"
)]
fn tunnel_splices_once(
    home: &Home,
    pin_args: impl Fn(&str) -> Vec<String>,
) -> (Run, String, String) {
    // Build mock inner CVM `hermes-gate` ECDSA P-256 TLS 1.3 server (`CN = vm-hermes-1a2b`,
    // `SAN = vm-hermes-1a2b.hermes.hippius.internal`, `serverAuth` EKU)
    let (gate_addr, gate_cert_pem, spki_sha, gate_thread) = spawn_mock_hermes_gate(
        VM_ID,
        1,
        |first_line, body| {
            assert_eq!(first_line, "POST /api/health HTTP/1.1");
            assert_eq!(body.len(), 5000);
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"hermes\":true}".to_owned()
        },
    );
    let spki_hex = hex_lower(&spki_sha);

    // Build mock backend `ws/hermes/instances/<vm_id>/tunnel/?ticket=...` relay
    let ws_listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock relay");
    let ws_port = ws_listener
        .local_addr()
        .expect("the mock relay's address")
        .port();
    let saw_plaintext = Arc::new(AtomicBool::new(false));
    let ws_upgrades = Arc::new(AtomicUsize::new(0));
    let saw_pt_up = Arc::clone(&saw_plaintext);
    let saw_pt_down = Arc::clone(&saw_plaintext);
    let ws_upgrades_bg = Arc::clone(&ws_upgrades);

    let ws_thread = std::thread::spawn(move || {
        let (mut ws_sock, _) = ws_listener
            .accept()
            .expect("the tunnel connects to the mock relay");
        let mut buf = Vec::new();
        let mut tmp = [0_u8; 1024];
        let end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = ws_sock.read(&mut tmp).expect("read the WebSocket upgrade");
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = std::str::from_utf8(&buf[..end]).expect("the upgrade request is ASCII");
        let first_line = head
            .lines()
            .next()
            .expect("the upgrade request has a request line");
        // Verify ticket appears once even when backend ws_url already had `?ticket=`
        assert_eq!(first_line.matches("ticket=").count(), 1, "{first_line}");
        assert!(first_line.contains("ticket=tkt_hermes_cli_e2e"));
        ws_upgrades_bg.fetch_add(1, Ordering::SeqCst);

        let key = head
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key"))
                    .map(|(_, v)| v.trim().to_owned())
            })
            .expect("the upgrade request carries Sec-WebSocket-Key");
        let accept = compute_ws_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        ws_sock
            .write_all(resp.as_bytes())
            .expect("answer the upgrade");
        // Send `{"type":"ready"}`
        let ready = br#"{"type":"ready"}"#;
        ws_sock
            .write_all(
                &[
                    &[
                        0x81,
                        u8::try_from(ready.len()).expect("the ready frame is under 126 bytes"),
                    ][..],
                    ready,
                ]
                .concat(),
            )
            .expect("send the ready frame");

        let gate_tcp = TcpStream::connect(gate_addr).expect("connect the relay to the mock gate");
        let mut gate_write = gate_tcp.try_clone().expect("clone the gate socket");
        let mut ws_write = ws_sock.try_clone().expect("clone the relay socket");

        let up = std::thread::spawn(move || {
            loop {
                let mut hdr = [0_u8; 2];
                if ws_sock.read_exact(&mut hdr).is_err() {
                    break;
                }
                let op = hdr[0] & 0x0f;
                let len7 = (hdr[1] & 0x7f) as usize;
                let len = if len7 <= 125 {
                    len7
                } else {
                    let mut ext = [0_u8; 2];
                    if ws_sock.read_exact(&mut ext).is_err() {
                        break;
                    }
                    u16::from_be_bytes(ext) as usize
                };
                let mut mask = [0_u8; 4];
                if ws_sock.read_exact(&mut mask).is_err() {
                    break;
                }
                let mut data = vec![0_u8; len];
                if ws_sock.read_exact(&mut data).is_err() {
                    break;
                }
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
                if op == 0x02 {
                    if data.windows(15).any(|w| w == b"POST /api/healt") {
                        saw_pt_up.store(true, Ordering::SeqCst);
                    }
                    drop(gate_write.write_all(&data));
                } else if op == 0x08 {
                    break;
                }
            }
            drop(gate_write.shutdown(Shutdown::Write));
        });

        let mut down = [0_u8; 8192];
        let mut gate_read = gate_tcp;
        while let Ok(n) = gate_read.read(&mut down) {
            if n == 0 {
                break;
            }
            if down[..n].windows(12).any(|w| w == b"{\"hermes\":tr") {
                saw_pt_down.store(true, Ordering::SeqCst);
            }
            let mut frame = Vec::with_capacity(4 + n);
            frame.push(0x82);
            if n <= 125 {
                frame.push(u8::try_from(n).expect("n is at most 125 here"));
            } else {
                frame.push(126);
                frame.extend_from_slice(
                    &u16::try_from(n)
                        .expect("n is at most the 8 KiB buffer")
                        .to_be_bytes(),
                );
            }
            frame.extend_from_slice(&down[..n]);
            drop(ws_write.write_all(&frame));
        }
        let closed = br#"{"type":"closed"}"#;
        drop(
            ws_write.write_all(
                &[
                    &[
                        0x81,
                        u8::try_from(closed.len()).expect("the closed frame is under 126 bytes"),
                    ][..],
                    closed,
                ]
                .concat(),
            ),
        );
        drop(ws_write.shutdown(Shutdown::Both));
        up.join().expect("the uplink thread does not panic");
    });

    let api_server = Server::start(vec![
        route_of(
            &hermes::INSTANCE,
            [&VM_ID],
            Reply::json(
                200,
                &json!({
                    "vm_id": VM_ID,
                    "state": "running",
                    "gate_tls_cert_pem": gate_cert_pem,
                    "gate_tls_spki_sha256": spki_hex,
                })
                .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE_SOCKETS,
            [&VM_ID],
            Reply::json(
                201,
                &json!({
                    "ticket": "tkt_hermes_cli_e2e",
                    "ws_url": format!("ws://127.0.0.1:{ws_port}/ws/hermes/instances/{VM_ID}/tunnel/?ticket=tkt_hermes_cli_e2e"),
                    "expires_in": 30,
                    "gate_tls_cert_pem": gate_cert_pem,
                    "gate_tls_spki_sha256": spki_hex,
                })
                .to_string(),
            ),
        ),
    ]);

    let pins = pin_args(&spki_hex);
    let mut args = vec![
        "hermes",
        "tunnel",
        VM_ID,
        "--bind",
        "127.0.0.1:0",
        "--max-connections",
        "1",
    ];
    args.extend(pins.iter().map(String::as_str));
    // Connect as the local Hermes Desktop App or a browser once the listener is bound.
    let out =
        Hippius::against(home, &api_server).run_serving(&args, Announced::OnStdout, |listening| {
            let mut browser = connect_to_tunnel(listening);
            browser
                .write_all(
                    b"POST /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000\r\n\r\n",
                )
                .expect("send the request head");
            browser
                .write_all(&vec![b'p'; 5000])
                .expect("send the request body");
            let mut http_resp = String::new();
            browser
                .read_to_string(&mut http_resp)
                .expect("read the gate's answer");
            assert!(http_resp.contains("HTTP/1.1 200 OK"), "{http_resp}");
            assert!(http_resp.ends_with("{\"hermes\":true}"), "{http_resp}");
        });
    assert_eq!(out.code(), Some(0), "{}", out.stderr());
    assert_served(&out, 1);
    assert!(!saw_plaintext.load(Ordering::SeqCst));
    assert_eq!(ws_upgrades.load(Ordering::SeqCst), 1);

    gate_thread.join().expect("the mock gate does not panic");
    ws_thread.join().expect("the mock relay does not panic");
    (out, gate_cert_pem, spki_hex)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test verifies #287, #289, #290, #291, #293, R-14, and R-22 together against one mock server"
)]
fn uat_287_289_290_291_293_and_r14_r22_models_s3_hint_caps_negatives_bind_zero_and_backup_delete() {
    let home = Home::new();

    // #291: Negative numbers produce `invalid value` instead of clap's `unexpected argument`
    for argv in [
        &["hermes", "usage", "--window", "-1"][..],
        &[
            "hermes",
            "launch",
            "--monthly-cap",
            "-1",
            "--reveal",
            "--yes",
        ],
        &[
            "hermes",
            "launch",
            "--daily-cap",
            "-0.5",
            "--reveal",
            "--yes",
        ],
        &[
            "hermes",
            "launch",
            "--wait-timeout",
            "-5",
            "--reveal",
            "--yes",
        ],
        &["hermes", "caps", "--daily", "-5"],
        &["hermes", "caps", "--monthly", "-10"],
        &["hermes", "tunnel", VM_ID, "--max-connections", "-2"],
        &["hermes", "unlock", VM_ID, "--timeout", "-5"],
    ] {
        let err = Hippius::new(&home).run(argv).fails(2, "usage");
        let msg = err["message"].as_str().unwrap();
        assert!(msg.contains("invalid value"), "{argv:?}: {msg}");
        assert!(!msg.contains("unexpected argument"), "{argv:?}: {msg}");
    }

    // #290: Sub-micro positive caps are refused locally; 0 and 0.000001 are accepted
    for sub_micro in ["0.0000001", "0.0000004", "0.0000009"] {
        let err = Hippius::new(&home)
            .run(&["hermes", "caps", "--monthly", sub_micro])
            .fails(2, "usage");
        assert!(
            err["message"].as_str().unwrap().contains("$0.000001"),
            "{sub_micro}: {err}"
        );
        Hippius::new(&home)
            .run(&["--dry-run", "hermes", "launch", "--monthly-cap", sub_micro])
            .fails(2, "usage");
    }
    let zero_dry = Hippius::new(&home)
        .run(&[
            "--dry-run",
            "hermes",
            "launch",
            "--monthly-cap",
            "0.000001",
            "--daily-cap",
            "0",
        ])
        .ok();
    assert_eq!(zero_dry["requests"][0]["body"]["monthly_cap_micros"], 1);
    assert_eq!(
        zero_dry["requests"][0]["body"]["routine_daily_cap_micros"],
        0
    );

    // #290: Daily cap > monthly cap is refused locally on both `launch` and `caps`
    let gt_launch = Hippius::new(&home)
        .run(&[
            "hermes",
            "launch",
            "--monthly-cap",
            "1",
            "--daily-cap",
            "5",
            "--reveal",
            "--yes",
        ])
        .fails(2, "usage");
    assert!(
        gt_launch["message"]
            .as_str()
            .unwrap()
            .contains("cannot exceed"),
        "{gt_launch}"
    );
    let gt_caps = Hippius::new(&home)
        .run(&["hermes", "caps", "--monthly", "1", "--daily", "5", "--yes"])
        .fails(2, "usage");
    assert!(
        gt_caps["message"]
            .as_str()
            .unwrap()
            .contains("cannot exceed"),
        "{gt_caps}"
    );

    // R-14 (`cache_write_usd_per_1m` in `hermes models`), #289 (`409 hermes-s3-required` hint),
    // #290 (single-flag `caps` compared against fetched limits), and R-22 (`backup delete` + `backups` alias)
    let models_body = json!({
        "default_model": "claude-sonnet-5-5",
        "models": [
            {
                "id": "claude-sonnet-5-5",
                "name": "Claude Sonnet 5.5",
                "provider": "anthropic",
                "tier": "recommended",
                "input_usd_per_1m": "2.10",
                "output_usd_per_1m": "10.50",
                "cache_read_usd_per_1m": "0.21",
                "cache_write_usd_per_1m": "2.625",
                "is_default": true,
            }
        ]
    })
    .to_string();
    let s3_req_409 = json!({
        "error": "hermes-s3-required",
        "detail": "An active Hippius S3 master key is required for Hermes encrypted backup storage. Enable Object Storage first."
    })
    .to_string();
    let cur_limits = json!({
        "monthly_cap_micros": 10_000_000,
        "routine_daily_cap_micros": 4_000_000,
    })
    .to_string();

    let server = Server::start(vec![
        route_of(&hermes::MODELS, [], Reply::json(200, &models_body)),
        route_of(&hermes::INSTANCE_CREATE, [], Reply::json(409, &s3_req_409)),
        route_each_of(
            &hermes::USAGE_LIMITS,
            [],
            vec![Reply::json(200, &cur_limits), Reply::json(200, &cur_limits)],
        ),
        route_each_of(
            &hermes::BACKUP_DELETE,
            [&SNAPSHOT_ID],
            vec![
                Reply::json(
                    200,
                    &json!({"snapshot_id": SNAPSHOT_ID, "deleted": true}).to_string(),
                ),
                Reply::json(204, ""),
            ],
        ),
    ]);

    let models_text =
        Hippius::against(&home, &server).run(&["--output", "text", "hermes", "models"]);
    assert_eq!(models_text.code(), Some(0), "{}", models_text.stderr());
    assert!(
        models_text.stdout().contains("cache_write_usd_per_1m")
            && models_text.stdout().contains("2.625")
            && models_text
                .stderr()
                .contains("`$2.625` cache write per 1M tokens"),
        "stdout={}\nstderr={}",
        models_text.stdout(),
        models_text.stderr()
    );

    // #289: 409 hermes-s3-required surfaces actionable S3 master key hint
    let s3_err = Hippius::against(&home, &server)
        .run(&["hermes", "launch", "--reveal", "--yes"])
        .fails(1, "conflict");
    assert!(
        s3_err["hint"]
            .as_str()
            .unwrap()
            .contains("hippius s3 tokens create --kind master"),
        "{s3_err}"
    );
    assert!(
        s3_err["message"]
            .as_str()
            .unwrap()
            .contains("An active Hippius S3 master key is required"),
        "{s3_err}"
    );

    // #290: Raising `--daily 20` above current `$10` monthly cap (or lowering `--monthly 2` below current `$4` daily cap) refuses before PUT
    Hippius::against(&home, &server)
        .run(&["hermes", "caps", "--daily", "20", "--yes"])
        .fails(1, "conflict");
    Hippius::against(&home, &server)
        .run(&["hermes", "caps", "--monthly", "2", "--yes"])
        .fails(1, "conflict");

    // R-22: `hermes backup delete` (and `hermes backups delete` alias) requires `--yes` and calls DELETE /api/hermes/backups/<snapshot_id>/
    let backups_alias_dry = Hippius::new(&home)
        .run(&["--dry-run", "hermes", "backups", "delete", SNAPSHOT_ID])
        .ok();
    assert_eq!(backups_alias_dry["requests"][0]["method"], "DELETE");
    assert_eq!(
        backups_alias_dry["requests"][0]["url"],
        format!(
            "{}/api/hermes/backups/{SNAPSHOT_ID}/",
            crate::common::no_server()
        )
    );
    Hippius::against(&home, &server)
        .run(&["hermes", "backup", "delete", SNAPSHOT_ID])
        .fails(2, "confirmation_required");
    let del_200 = Hippius::against(&home, &server)
        .run(&["hermes", "backup", "delete", SNAPSHOT_ID, "--yes"])
        .ok();
    assert_eq!(del_200["deleted"], true);
    let del_204 = Hippius::against(&home, &server)
        .run(&["hermes", "backup", "delete", SNAPSHOT_ID, "--yes"])
        .ok();
    assert_eq!(del_204["snapshot_id"], SNAPSHOT_ID);
    assert_eq!(del_204["deleted"], true);

    // #293: `hermes tunnel <vm_id> --bind :0` binds an OS ephemeral port and prints the actual bound port
    let (gate_cert_pem, spki_sha) = test_hermes_gate_cert(VM_ID);
    let spki_hex = hex_lower(&spki_sha);
    let closed_ws = closed_ws_origin();
    let bind_zero_api = Server::start(vec![
        route_of(
            &hermes::INSTANCE,
            [&VM_ID],
            Reply::json(
                200,
                &json!({ "vm_id": VM_ID, "state": "running", "gate_tls_cert_pem": gate_cert_pem })
                    .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE_SOCKETS,
            [&VM_ID],
            Reply::json(
                201,
                &json!({
                    "ticket": "tkt_bind_zero",
                    "ws_url": format!("{closed_ws}/ws/hermes/instances/{VM_ID}/tunnel/"),
                    "expires_in": 30,
                })
                .to_string(),
            ),
        ),
    ]);
    let bind_zero_run = Hippius::against(&home, &bind_zero_api).run_serving(
        &[
            "hermes",
            "tunnel",
            VM_ID,
            "--bind",
            ":0",
            "--max-connections",
            "1",
            "--pin-spki-sha256",
            &spki_hex,
        ],
        Announced::OnStdout,
        |listening| {
            let doc: Value = serde_json::from_str(listening).unwrap();
            let port = doc["listening"]["local_port"].as_u64().unwrap();
            assert!(port > 0, "{doc}");
            let mut buf = String::new();
            connect_to_tunnel(listening)
                .read_to_string(&mut buf)
                .unwrap();
            assert!(buf.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        },
    );
    assert_eq!(bind_zero_run.code(), Some(0), "{}", bind_zero_run.stderr());
    assert_served(&bind_zero_run, 1);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test exercises SIGINT in flight, SIGINT during --wait, full --wait completion, and rotate-password SIGINT (#288)"
)]
fn uat_288_launch_and_rotate_sigint_preserve_secret_file_and_report_recovery() {
    let home = Home::new();

    // 1. SIGINT while initial `POST /api/hermes/instances/` is in flight (#288)
    let in_flight_srv = Server::start(vec![route_of(&hermes::INSTANCE_CREATE, [], Reply::never())]);
    let secret_in_flight = home.path().join("in-flight.secret");
    let run_post_int = Hippius::against(&home, &in_flight_srv).run_signalled(
        &[
            "hermes",
            "launch",
            "--secret-file",
            secret_in_flight.to_str().unwrap(),
            "--yes",
        ],
        &in_flight_srv,
        1,
        rustix::process::Signal::INT,
    );
    run_post_int.assert_ended_by(rustix::process::Signal::INT);
    let post_err: Value = serde_json::from_str(run_post_int.stderr()).expect("JSON error");
    assert_eq!(post_err["error"]["code"], "unavailable");
    assert_eq!(post_err["error"]["side_effects"], "partial");
    let post_hint = post_err["error"]["hint"].as_str().unwrap();
    assert!(
        post_hint.contains("hermes list")
            && post_hint.contains("rotate-password")
            && post_hint.contains("hermes delete"),
        "{post_err}"
    );

    // 2. SIGINT during `--wait` polling AFTER `201` arrived: `--secret-file` (0600) is ALREADY
    // written on disk BEFORE the wait loop, stdout prints the created instance with `vm_id` and
    // `session_token_file`, and stderr confirms the credential was saved (#288)!
    let created_201 = json!({
        "vm_id": VM_ID,
        "state": "provisioning",
        "default_model": "claude-sonnet-5-5",
        "session_token": "saved-before-wait-secret-777",
    })
    .to_string();
    let wait_int_srv = Server::start(vec![
        route_of(&hermes::INSTANCE_CREATE, [], Reply::json(201, &created_201)),
        route_of(&hermes::INSTANCE, [&VM_ID], Reply::never()),
    ]);
    let saved_secret = home.path().join("saved-before-wait.secret");
    let run_wait_int = Hippius::against(&home, &wait_int_srv)
        .env("HIPPIUS_TEST_POLL_INTERVAL_MS", "5")
        .run_signalled(
            &[
                "hermes",
                "launch",
                "--wait",
                "--secret-file",
                saved_secret.to_str().unwrap(),
                "--yes",
            ],
            &wait_int_srv,
            2,
            rustix::process::Signal::INT,
        );
    run_wait_int.assert_ended_by(rustix::process::Signal::INT);
    assert_eq!(
        std::fs::read_to_string(&saved_secret).unwrap(),
        "saved-before-wait-secret-777"
    );
    assert_eq!(
        std::fs::metadata(&saved_secret)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let stdout_doc: Value = serde_json::from_str(run_wait_int.stdout()).expect("stdout JSON");
    assert_eq!(stdout_doc["vm_id"], VM_ID);
    assert_eq!(
        stdout_doc["session_token_file"],
        saved_secret.to_string_lossy().as_ref()
    );
    assert!(
        !run_wait_int
            .stdout()
            .contains("saved-before-wait-secret-777")
    );
    assert!(
        !run_wait_int
            .stderr()
            .contains("saved-before-wait-secret-777")
    );
    let wait_err: Value = serde_json::from_str(run_wait_int.stderr()).expect("JSON error");
    assert_eq!(wait_err["error"]["code"], "partial_failure");
    assert!(
        wait_err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("was already saved to"),
        "{wait_err}"
    );

    // 3. Normal `--wait` polls `provisioning` -> `running` while preserving `session_token_file`
    let wait_ok_srv = Server::start(vec![
        route_of(&hermes::INSTANCE_CREATE, [], Reply::json(201, &created_201)),
        route_each_of(
            &hermes::INSTANCE,
            [&VM_ID],
            vec![
                Reply::json(
                    200,
                    &json!({"vm_id": VM_ID, "state": "provisioning"}).to_string(),
                ),
                Reply::json(
                    200,
                    &json!({
                        "vm_id": VM_ID,
                        "state": "running",
                        "public_url": "https://hermes-ready.hpcr.io"
                    })
                    .to_string(),
                ),
            ],
        ),
    ]);
    let wait_ok_secret = home.path().join("wait-ok.secret");
    let ready_doc = Hippius::against(&home, &wait_ok_srv)
        .env("HIPPIUS_TEST_POLL_INTERVAL_MS", "5")
        .run(&[
            "hermes",
            "launch",
            "--wait",
            "--wait-timeout",
            "30",
            "--secret-file",
            wait_ok_secret.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    assert_eq!(ready_doc["state"], "running");
    assert_eq!(ready_doc["public_url"], "https://hermes-ready.hpcr.io");
    assert_eq!(
        ready_doc["session_token_file"],
        wait_ok_secret.to_string_lossy().as_ref()
    );
    assert_eq!(
        std::fs::read_to_string(&wait_ok_secret).unwrap(),
        "saved-before-wait-secret-777"
    );

    // 3b. `--wait` when 201 answer has no `vm_id` returns the document without polling
    let no_id_wait_srv = Server::start(vec![route_of(
        &hermes::INSTANCE_CREATE,
        [],
        Reply::json(201, r#"{"session_token":"tok-no-id"}"#),
    )]);
    let no_id_doc = Hippius::against(&home, &no_id_wait_srv)
        .run(&["hermes", "launch", "--wait", "--reveal", "--yes"])
        .ok();
    assert_eq!(no_id_doc["session_token"], "tok-no-id");

    // 4. SIGINT during `hermes rotate-password` while PATCH is in flight
    let rot_int_srv = Server::start(vec![route_of(
        &hermes::INSTANCE_UPDATE,
        [&VM_ID],
        Reply::never(),
    )]);
    let rot_int_secret = home.path().join("rot-int.secret");
    let run_rot_int = Hippius::against(&home, &rot_int_srv).run_signalled(
        &[
            "hermes",
            "rotate-password",
            VM_ID,
            "--secret-file",
            rot_int_secret.to_str().unwrap(),
            "--yes",
        ],
        &rot_int_srv,
        1,
        rustix::process::Signal::INT,
    );
    run_rot_int.assert_ended_by(rustix::process::Signal::INT);
    let rot_err: Value = serde_json::from_str(run_rot_int.stderr()).expect("JSON error");
    assert_eq!(rot_err["error"]["code"], "unavailable");
    assert!(
        rot_err["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("rotate-password"),
        "{rot_err}"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end test exercises hermes unlock, compute seal agent sweep + fallback, and hermes launch --sealed first-boot flows (#294)"
)]
fn uat_294_sealed_hermes_unlock_seal_agent_sweep_and_first_boot_launch() {
    use hippius::routes::compute;

    let home = Home::new();
    let pass = "correct-horse-battery-staple-99";
    let empty_srv = Server::start(vec![]);
    let phrase_path = home.path().join("hermes-seal-phrase.txt");
    let init_doc = Hippius::against(&home, &empty_srv)
        .stdin(format!("{pass}\n").as_bytes())
        .run(&[
            "compute",
            "seal",
            "init",
            "--passphrase-stdin",
            "--mnemonic-out",
            phrase_path.to_str().unwrap(),
        ])
        .ok();
    let pk = init_doc["guardian_pubkey"].as_str().unwrap().to_owned();

    // `hermes unlock --dry-run` lists GET /api/hermes/instances/<vm_id>/ + POST .../unlock-ticket/
    let unl_dry = Hippius::against(&home, &empty_srv)
        .run(&["--dry-run", "hermes", "unlock", VM_ID])
        .ok();
    assert_eq!(unl_dry["requests"].as_array().unwrap().len(), 2);
    assert_eq!(
        unl_dry["requests"][1]["url"],
        format!(
            "{}/api/hermes/instances/{VM_ID}/unlock-ticket/",
            empty_srv.url()
        )
    );

    // `hermes unlock` refuses non-sealed (`key_mode: hippius`) with 1 conflict and wrong pubkey with 1 validation
    let unl_refuse_srv = Server::start(vec![
        route_of(
            &hermes::INSTANCE,
            [&"vm-h-std"],
            Reply::json(
                200,
                &json!({"vm_id": "vm-h-std", "state": "running", "key_mode": "hippius"})
                    .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE,
            [&"vm-h-other"],
            Reply::json(
                200,
                &json!({
                    "vm_id": "vm-h-other",
                    "state": "provisioning",
                    "key_mode": "customer",
                    "guardian_pubkey": "bb".repeat(32),
                })
                .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE,
            [&VM_ID],
            Reply::json(
                200,
                &json!({
                    "vm_id": VM_ID,
                    "state": "provisioning",
                    "key_mode": "customer",
                    "guardian_pubkey": pk,
                })
                .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE_UNLOCK_TICKET,
            [&VM_ID],
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_h_unl",
                    "ws_url": "ws://127.0.0.1:9/ws",
                    "guardian_pubkey": pk,
                    "expires_in": 60,
                })
                .to_string(),
            ),
        ),
    ]);
    Hippius::against(&home, &unl_refuse_srv)
        .stdin(format!("{pass}\n").as_bytes())
        .run(&["hermes", "unlock", "vm-h-std", "--passphrase-stdin"])
        .fails(1, "conflict");
    Hippius::against(&home, &unl_refuse_srv)
        .stdin(format!("{pass}\n").as_bytes())
        .run(&["hermes", "unlock", "vm-h-other", "--passphrase-stdin"])
        .fails(1, "validation");
    Hippius::against(&home, &unl_refuse_srv)
        .stdin(format!("{pass}\n").as_bytes())
        .run(&["hermes", "unlock", VM_ID, "--passphrase-stdin"])
        .fails(1, "unavailable");

    // `compute seal agent --once` sweeps BOTH `/api/compute/vms/` AND `/api/hermes/instances/`,
    // deduplicating overlapping `vm_id`, probing sealed `provisioning` Hermes instances, and
    // falling back to `/api/compute/vms/<vm_id>/unlock-ticket/` if `/api/hermes/.../unlock-ticket/` answers 404!
    let agent_srv = Server::start(vec![
        route_of(
            &compute::VMS,
            [],
            Reply::json(
                200,
                &json!([
                    {"vm_id": "vm-c-run", "status": "running", "key_mode": "customer", "guardian_pubkey": pk}
                ])
                .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCES,
            [],
            Reply::json(
                200,
                &json!({
                    "instances": [
                        {"vm_id": VM_ID, "state": "provisioning", "key_mode": "customer", "guardian_pubkey": pk},
                        {"vm_id": "vm-h-run", "state": "running", "key_mode": "customer", "guardian_pubkey": pk},
                    ]
                })
                .to_string(),
            ),
        ),
        route_of(
            &hermes::INSTANCE_UNLOCK_TICKET,
            [&VM_ID],
            Reply::json(404, r#"{"detail":"Not found."}"#),
        ),
        route_of(
            &compute::VM_UNLOCK_TICKET,
            [&VM_ID],
            Reply::json(
                200,
                &json!({
                    "ticket": "tkt_agent_fb",
                    "ws_url": "ws://127.0.0.1:9/ws",
                    "guardian_pubkey": pk,
                    "expires_in": 60,
                })
                .to_string(),
            ),
        ),
    ]);
    let sweep = Hippius::against(&home, &agent_srv)
        .stdin(format!("{pass}\n").as_bytes())
        .run(&["compute", "seal", "agent", "--once", "--passphrase-stdin"])
        .ok();
    assert_eq!(sweep["checked_vms"], 3);
    assert_eq!(sweep["errors"][0]["vm_id"], VM_ID);

    // `hermes launch --sealed --passphrase-stdin`: saves `--secret-file` (0600) immediately on 201
    // even if vault passphrase is wrong, and prints `printed_doc` on stdout with `hermes unlock` hint!
    let sealed_created = json!({
        "vm_id": VM_ID,
        "state": "provisioning",
        "key_mode": "customer",
        "guardian_pubkey": pk,
        "session_token": "sealed-tok-saved-early",
    })
    .to_string();
    let sealed_running = json!({
        "vm_id": VM_ID,
        "state": "running",
        "key_mode": "customer",
        "guardian_pubkey": pk,
        "session_token": "sealed-tok-ready",
    })
    .to_string();
    let sealed_launch_srv = Server::start(vec![
        route_each_of(
            &hermes::INSTANCE_CREATE,
            [],
            vec![
                Reply::json(201, &sealed_created),
                Reply::json(201, &sealed_running),
                Reply::json(201, &sealed_created),
                Reply::json(201, &sealed_created),
            ],
        ),
        route_of(
            &hermes::INSTANCE_UNLOCK_TICKET,
            [&VM_ID],
            Reply::json(500, r#"{"detail":"relay down"}"#),
        ),
    ]);
    let wrong_pass_secret = home.path().join("sealed-wrong-pass.secret");
    let wrong_pass_run = Hippius::against(&home, &sealed_launch_srv)
        .stdin(b"wrong-passphrase\n")
        .run(&[
            "hermes",
            "launch",
            "--sealed",
            "--passphrase-stdin",
            "--secret-file",
            wrong_pass_secret.to_str().unwrap(),
            "--yes",
        ]);
    assert_eq!(
        wrong_pass_run.code(),
        Some(1),
        "{}",
        wrong_pass_run.stderr()
    );
    assert_eq!(
        std::fs::read_to_string(&wrong_pass_secret).unwrap(),
        "sealed-tok-saved-early"
    );
    let wrong_stdout: Value = serde_json::from_str(wrong_pass_run.stdout()).unwrap();
    assert_eq!(wrong_stdout["vm_id"], VM_ID);
    assert!(
        wrong_pass_run.stderr().contains("hippius hermes unlock"),
        "{}",
        wrong_pass_run.stderr()
    );

    let ok_pass_secret = home.path().join("sealed-ok-pass.secret");
    let ok_sealed_doc = Hippius::against(&home, &sealed_launch_srv)
        .stdin(format!("{pass}\n").as_bytes())
        .run(&[
            "hermes",
            "launch",
            "--sealed",
            "--passphrase-stdin",
            "--secret-file",
            ok_pass_secret.to_str().unwrap(),
            "--yes",
        ])
        .ok();
    assert_eq!(ok_sealed_doc["state"], "running");
    assert_eq!(
        std::fs::read_to_string(&ok_pass_secret).unwrap(),
        "sealed-tok-ready"
    );

    // Non-waiting `--sealed` text launch reminds the user to run `hippius compute seal agent` / `hippius hermes unlock`
    let no_wait_secret = home.path().join("sealed-no-wait.secret");
    let no_wait_text = Hippius::against(&home, &sealed_launch_srv).run(&[
        "--output",
        "text",
        "hermes",
        "launch",
        "--sealed",
        "--no-wait",
        "--secret-file",
        no_wait_secret.to_str().unwrap(),
        "--yes",
    ]);
    assert_eq!(no_wait_text.code(), Some(0), "{}", no_wait_text.stderr());
    assert!(
        no_wait_text.stderr().contains("compute seal agent")
            && no_wait_text.stderr().contains("hermes unlock"),
        "{}",
        no_wait_text.stderr()
    );

    // First-boot auto-unlock failure (500 on unlock-ticket) still keeps `--secret-file` saved on
    // disk and prints `session_token_file` in the partial-failure stdout document!
    let tkt_err_secret = home.path().join("sealed-tkt-err.secret");
    let tkt_err_run = Hippius::against(&home, &sealed_launch_srv)
        .stdin(format!("{pass}\n").as_bytes())
        .run(&[
            "hermes",
            "launch",
            "--sealed",
            "--passphrase-stdin",
            "--secret-file",
            tkt_err_secret.to_str().unwrap(),
            "--yes",
        ]);
    assert_eq!(tkt_err_run.code(), Some(1), "{}", tkt_err_run.stderr());
    assert_eq!(
        std::fs::read_to_string(&tkt_err_secret).unwrap(),
        "sealed-tok-saved-early"
    );
    let tkt_err_stdout: Value = serde_json::from_str(tkt_err_run.stdout()).unwrap();
    assert_eq!(
        tkt_err_stdout["session_token_file"],
        tkt_err_secret.to_string_lossy().as_ref()
    );
}
