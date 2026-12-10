//! End-to-end tests for `hipc sandbox`: `create` (with client-side wait polling), `list`,
//! `get`, `exec` (argv and `--shell`, JSON and text modes), `cp` (single-chunk, zero-byte,
//! exact-boundary, and multi-chunk `append=true` uploads plus raw-byte downloads), `ls`,
//! `extend`, and `kill`.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use hippius::routes::sandboxes;
use serde_json::{Value, json};

use crate::common::{
    Hipc, Home, Reply, Server, draft, permission_bits_apply, route, route_each_of, route_of,
};

const SBX: &str = "sbx_0123456789abcdef01234567";

fn sandbox_json(id: &str, status: &str, verified: bool, error: &str) -> String {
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

fn exec_reply(exit_code: Option<i64>, timed_out: bool, out: &str, err: &str) -> String {
    exec_reply_with_truncated(exit_code, timed_out, false, out, err)
}

fn exec_reply_with_truncated(
    exit_code: Option<i64>,
    timed_out: bool,
    truncated: bool,
    out: &str,
    err: &str,
) -> String {
    json!({
        "exit_code": exit_code,
        "signal": null,
        "timed_out": timed_out,
        "truncated": truncated,
        "stdout": out,
        "stderr": err,
        "stdout_b64": "",
        "stderr_b64": "",
        "duration_ms": 14,
    })
    .to_string()
}

#[test]
fn create_confirms_dry_runs_and_polls_until_ready() {
    let home = Home::new();
    let empty_srv = Server::start(vec![]);

    Hipc::against(&home, &empty_srv)
        .run(&["sandbox", "create", "--template", "python-3.12"])
        .fails(2, "confirmation_required");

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
            "PYTHONUNBUFFERED=1",
        ])
        .ok();
    assert_eq!(dry["confirmation"], true);
    assert_eq!(dry["requests"].as_array().unwrap().len(), 1);
    assert_eq!(
        draft(&dry)["body"],
        json!({
            "template": "python-3.12",
            "flavor": "medium",
            "region": "DE",
            "ttl_seconds": 900,
            "env": {"PYTHONUNBUFFERED": "1"},
        })
    );
    assert!(empty_srv.requests().is_empty());

    let poll_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &sandbox_json(SBX, "pending", false, "")),
        ),
        route_each_of(
            &sandboxes::SANDBOX,
            [&SBX],
            vec![
                Reply::json(200, &sandbox_json(SBX, "booting", false, "")),
                Reply::json(200, &sandbox_json(SBX, "attesting", false, "")),
                Reply::json(200, &sandbox_json(SBX, "ready", true, "")),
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
        "--yes",
    ]);
    assert_eq!(text_run.code(), Some(0), "{}", text_run.stderr());
    assert!(text_run.stderr().contains(&format!(
        "note: launched the sandbox `{SBX}`; waiting until it is ready"
    )));
    assert!(text_run.stdout().contains("ready"));
    assert_eq!(poll_srv.requests().len(), 4);
}

#[test]
fn create_supports_no_wait_and_instant_ready_and_runway_hint() {
    let home = Home::new();

    let nowait_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(201, &sandbox_json(SBX, "pending", false, "")),
    )]);
    let created = Hipc::against(&home, &nowait_srv)
        .run(&["sandbox", "create", "--no-wait", "--yes"])
        .ok();
    assert_eq!(created["sandbox_id"], SBX);
    assert_eq!(created["status"], "pending");
    assert_eq!(nowait_srv.only_request().json(), json!({}));

    let instant_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(201, &sandbox_json(SBX, "ready", true, "")),
    )]);
    let ready = Hipc::against(&home, &instant_srv)
        .run(&["sandbox", "create", "--wait", "--yes"])
        .ok();
    assert_eq!(ready["status"], "ready");
    assert_eq!(instant_srv.requests().len(), 1);

    let runway_srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_CREATE,
        [],
        Reply::json(
            402,
            r#"{"code":"compute_runway","error":"Insufficient runway."}"#,
        ),
    )]);
    let rw_err = Hipc::against(&home, &runway_srv)
        .run(&["sandbox", "create", "--yes"])
        .fails(1, "payment_required");
    assert!(
        rw_err["hint"]
            .as_str()
            .unwrap()
            .contains("hipc billing summary")
    );
}

#[test]
fn create_preserves_sandbox_document_on_wait_failure_and_timeout() {
    let home = Home::new();

    let failed_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &sandbox_json(SBX, "booting", false, "")),
        ),
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(
                200,
                &sandbox_json(SBX, "failed", false, "guest heartbeat lost"),
            ),
        ),
    ]);
    let fail_run = Hipc::against(&home, &failed_srv).run(&["sandbox", "create", "--yes"]);
    assert_eq!(fail_run.code(), Some(1));
    assert_eq!(fail_run.json()["sandbox_id"], SBX);
    let fail_err: Value = serde_json::from_str(fail_run.stderr()).unwrap();
    assert_eq!(fail_err["error"]["code"], "partial_failure");
    assert!(
        fail_err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("`guest heartbeat lost`")
    );
    assert_eq!(
        fail_err["error"]["hint"],
        format!("run `hipc sandbox get {SBX}` to see where the sandbox stands")
    );

    let timeout_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &sandbox_json(SBX, "pending", false, "")),
        ),
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(503, r#"{"detail":"busy"}"#).header("Retry-After", "5"),
        ),
    ]);
    let to_run = Hipc::against(&home, &timeout_srv).run(&[
        "sandbox",
        "create",
        "--wait-timeout",
        "1",
        "--yes",
    ]);
    assert_eq!(to_run.code(), Some(1));
    assert_eq!(to_run.json()["sandbox_id"], SBX);
    let to_err: Value = serde_json::from_str(to_run.stderr()).unwrap();
    assert_eq!(to_err["error"]["code"], "timeout");
}

#[test]
fn create_preserves_sandbox_document_on_poll_500_and_malformed_answers() {
    let home = Home::new();

    let err500_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &sandbox_json("-sbx_dash", "pending", false, "")),
        ),
        route_of(
            &sandboxes::SANDBOX,
            [&"-sbx_dash"],
            Reply::json(500, r#"{"detail":"boom"}"#),
        ),
    ]);
    let poll_500 = Hipc::against(&home, &err500_srv).run(&["sandbox", "create", "--yes"]);
    assert_eq!(poll_500.code(), Some(1));
    assert_eq!(poll_500.json()["sandbox_id"], "-sbx_dash");
    let err_500: Value = serde_json::from_str(poll_500.stderr()).unwrap();
    assert_eq!(
        err_500["error"]["hint"],
        "run `hipc sandbox list` to find the new sandbox"
    );

    for (create_body, poll_reply) in [
        (r#"{"status":"pending"}"#.to_owned(), None),
        (
            r#"{"sandbox_id":"bad/id","status":"pending"}"#.to_owned(),
            None,
        ),
        (
            sandbox_json(SBX, "pending", false, ""),
            Some(Reply::json(
                200,
                &sandbox_json("sbx_other", "ready", true, ""),
            )),
        ),
        (
            sandbox_json(SBX, "pending", false, ""),
            Some(Reply::json(200, r#"{"status":"ready"}"#)),
        ),
    ] {
        let mut routes = vec![route_of(
            &sandboxes::SANDBOX_CREATE,
            [],
            Reply::json(201, &create_body),
        )];
        if let Some(reply) = poll_reply {
            routes.push(route_of(&sandboxes::SANDBOX, [&SBX], reply));
        }
        let srv = Server::start(routes);
        let run = Hipc::against(&home, &srv).run(&["sandbox", "create", "--yes"]);
        assert_eq!(run.code(), Some(1));
        assert_ne!(run.stdout(), "");
        let err: Value = serde_json::from_str(run.stderr()).unwrap();
        assert_eq!(err["error"]["code"], "internal");
    }
}

#[test]
fn list_get_ls_extend_and_kill_follow_rest_contract() {
    let home = Home::new();

    let srv = Server::start(vec![
        route(
            "GET",
            "/api/compute/sandboxes/?status=ready&limit=10",
            Reply::json(
                200,
                &format!(
                    r#"{{"sandboxes":[{}]}}"#,
                    sandbox_json(SBX, "ready", true, "")
                ),
            ),
        ),
        route_of(
            &sandboxes::SANDBOX,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", true, "")),
        ),
        route(
            "GET",
            &format!("/api/compute/sandboxes/{SBX}/files/list/?path=%2Fworkspace%2Fsrc"),
            Reply::json(
                200,
                r#"{"ok":true,"path":"/workspace/src","entries":[{"name":"main.py","type":"file","size":42,"mode":420,"mtime":1796830010}]}"#,
            ),
        ),
        route_of(
            &sandboxes::SANDBOX_EXTEND,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "ready", true, "")),
        ),
        route_of(
            &sandboxes::SANDBOX_DELETE,
            [&SBX],
            Reply::json(200, &sandbox_json(SBX, "stopped", true, "")),
        ),
    ]);

    let listed = Hipc::against(&home, &srv)
        .run(&["sandbox", "list", "--status", "ready", "--limit", "10"])
        .ok();
    assert_eq!(listed["next_page_token"], Value::Null);
    assert_eq!(listed["items"][0]["sandbox_id"], SBX);

    let got = Hipc::against(&home, &srv)
        .run(&["sandbox", "get", SBX])
        .ok();
    assert_eq!(got["attestation"]["verdict"], "attested");
    assert_eq!(got["estimated_cost"], "0.002500");

    let dir_list = Hipc::against(&home, &srv)
        .run(&["sandbox", "ls", SBX, "/workspace/src"])
        .ok();
    assert!(dir_list.get("ok").is_none());
    assert_eq!(dir_list["path"], "/workspace/src");
    assert_eq!(dir_list["next_page_token"], Value::Null);
    assert_eq!(dir_list["items"][0]["name"], "main.py");

    Hipc::against(&home, &srv)
        .run(&["sandbox", "extend", SBX, "--ttl", "600"])
        .fails(2, "confirmation_required");
    let dry_ext = Hipc::against(&home, &srv)
        .run(&["--dry-run", "sandbox", "extend", SBX, "--ttl", "600"])
        .ok();
    assert_eq!(draft(&dry_ext)["body"], json!({"ttl_seconds": 600}));

    let extended = Hipc::against(&home, &srv)
        .run(&["sandbox", "extend", SBX, "--ttl", "600", "--yes"])
        .ok();
    assert_eq!(extended["sandbox_id"], SBX);

    Hipc::against(&home, &srv)
        .run(&["sandbox", "kill", SBX])
        .fails(2, "confirmation_required");
    let dry_kill = Hipc::against(&home, &srv)
        .run(&["--dry-run", "sandbox", "kill", SBX])
        .ok();
    assert_eq!(draft(&dry_kill)["method"], "DELETE");

    let killed = Hipc::against(&home, &srv)
        .run(&["sandbox", "kill", SBX, "--yes"])
        .ok();
    assert_eq!(killed["status"], "stopped");
}

#[test]
fn exec_handles_argv_and_shell_in_json_and_text_modes() {
    let home = Home::new();
    let empty_srv = Server::start(vec![]);
    let dry = Hipc::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "exec",
            SBX,
            "--cwd",
            "/workspace/app",
            "--env",
            "MODE=test",
            "--timeout",
            "45",
            "--shell",
            "--",
            "echo",
            "hello",
        ])
        .ok();
    assert_eq!(
        draft(&dry)["body"],
        json!({
            "cmd": "echo hello",
            "cwd": "/workspace/app",
            "env": {"MODE": "test"},
            "timeout_s": 45,
        })
    );
    assert!(empty_srv.requests().is_empty());

    let srv = Server::start(vec![route_each_of(
        &sandboxes::SANDBOX_EXEC,
        [&SBX],
        vec![
            Reply::json(200, &exec_reply(Some(0), false, "1\n", "")),
            Reply::json(
                200,
                &exec_reply(Some(0), false, "hello text\n", "warn 1\nwarn 2\n"),
            ),
        ],
    )]);

    let ok_json = Hipc::against(&home, &srv)
        .run(&["sandbox", "exec", SBX, "--", "python3", "-c", "print(1)"])
        .ok();
    assert_eq!(ok_json["exit_code"], 0);
    assert_eq!(ok_json["stdout"], "1\n");
    assert_eq!(
        srv.requests()[0].json(),
        json!({"cmd": ["python3", "-c", "print(1)"]})
    );

    let ok_text = Hipc::against(&home, &srv).run(&[
        "--output",
        "text",
        "sandbox",
        "exec",
        SBX,
        "--shell",
        "--",
        "echo hello text",
    ]);
    assert_eq!(ok_text.code(), Some(0), "{}", ok_text.stderr());
    assert_eq!(ok_text.stdout(), "hello text\n");
    assert_eq!(
        ok_text.stderr(),
        "note: stderr: `warn 1`\nnote: stderr: `warn 2`\n"
    );
}

#[test]
fn exec_propagates_nonzero_exit_timeout_and_expired_410() {
    let home = Home::new();
    let srv = Server::start(vec![route_each_of(
        &sandboxes::SANDBOX_EXEC,
        [&SBX],
        vec![
            Reply::json(
                200,
                &exec_reply(Some(3), false, "partial out\n", "Traceback: boom.\n"),
            ),
            Reply::json(
                200,
                &exec_reply(Some(3), false, "partial out\n", "Traceback: boom.\n"),
            ),
            Reply::json(200, &exec_reply(None, true, "", "")),
            Reply::json(
                410,
                r#"{"code":"sandbox_expired","error":"Sandbox TTL has expired."}"#,
            ),
        ],
    )]);

    let fail_json = Hipc::against(&home, &srv)
        .run(&["sandbox", "exec", SBX, "--", "false"])
        .fails(1, "validation");
    assert_eq!(fail_json["side_effects"], "partial");
    assert_eq!(fail_json["details"]["exit_code"], 3);
    assert_eq!(fail_json["details"]["stdout"], "partial out\n");

    let fail_text = Hipc::against(&home, &srv)
        .run(&["--output", "text", "sandbox", "exec", SBX, "--", "false"]);
    assert_eq!(fail_text.code(), Some(1));
    assert_eq!(fail_text.stdout(), "partial out\n");
    assert!(
        fail_text
            .stderr()
            .contains("note: stderr: `Traceback: boom.`\n")
    );
    assert!(fail_text.stderr().contains(&format!(
        "error: the command in the sandbox `{SBX}` exited with code `3`"
    )));

    let timed_out = Hipc::against(&home, &srv)
        .run(&["sandbox", "exec", SBX, "--", "sleep", "999"])
        .fails(1, "timeout");
    assert_eq!(timed_out["details"]["timed_out"], true);

    let expired = Hipc::against(&home, &srv)
        .run(&["sandbox", "exec", SBX, "--", "uname"])
        .fails(1, "validation");
    assert!(
        expired["hint"]
            .as_str()
            .unwrap()
            .contains("sandbox create --yes")
    );
}

#[test]
fn cp_dry_runs_multi_chunk_exact_boundary_and_download() {
    let home = Home::new();
    let large_len = 3_572_736_usize;
    let large_bytes: Vec<u8> = (0..large_len)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let large_src = home.file("large.bin", &large_bytes);
    let exact_src = home.file("exact.bin", &vec![0x5a_u8; 1_572_864]);
    let empty_srv = Server::start(vec![]);

    let dry_up = Hipc::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "cp",
            large_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/large.bin"),
            "--mode",
            "755",
        ])
        .ok();
    let dry_reqs = dry_up["requests"].as_array().unwrap();
    assert_eq!(dry_reqs.len(), 3);
    assert!(
        dry_reqs[0]["url"]
            .as_str()
            .unwrap()
            .ends_with("?path=%2Fworkspace%2Flarge.bin&append=false&mode=0755&mkdirs=true")
    );
    assert_eq!(dry_reqs[0]["content_type"], "application/octet-stream");
    assert_eq!(
        dry_reqs[0]["body"],
        json!({"filename": "large.bin", "offset": 0, "bytes": 1_572_864})
    );
    assert!(
        dry_reqs[1]["url"]
            .as_str()
            .unwrap()
            .ends_with("?path=%2Fworkspace%2Flarge.bin&append=true&mkdirs=true")
    );
    assert_eq!(dry_reqs[2]["body"]["bytes"], 427_008);

    let dry_exact = Hipc::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "cp",
            exact_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/exact.bin"),
        ])
        .ok();
    assert_eq!(dry_exact["requests"].as_array().unwrap().len(), 1);

    let dl_dst = home.path().join("downloaded.bin");
    let dry_dl = Hipc::against(&home, &empty_srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/out.bin"),
            dl_dst.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(dry_dl["requests"].as_array().unwrap().len(), 1);
    assert_eq!(draft(&dry_dl)["method"], "GET");
    assert!(!dl_dst.exists());
    assert!(empty_srv.requests().is_empty());
}

#[test]
fn cp_uploads_multi_chunk_exact_boundary_and_empty_files_with_append() {
    let home = Home::new();
    let large_len = 3_572_736_usize;
    let large_bytes: Vec<u8> = (0..large_len)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let large_src = home.file("large.bin", &large_bytes);
    let empty_src = home.file("empty.bin", b"");
    let exact_bytes = vec![0x5a_u8; 1_572_864];
    let exact_src = home.file("exact.bin", &exact_bytes);

    let stored = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stored_put = Arc::clone(&stored);

    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_FILE_WRITE,
        [&SBX],
        Reply::from_fn(move |req| {
            assert_eq!(req.header("content-type"), Some("application/octet-stream"));
            let mut buf = stored_put.lock().unwrap();
            let is_append = req.target.contains("append=true");
            if !is_append {
                buf.clear();
            }
            buf.extend_from_slice(&req.body);
            let body = json!({
                "ok": true,
                "path": "/workspace/target",
                "size": buf.len(),
                "append": is_append,
            });
            Reply::json(200, &body.to_string())
        }),
    )]);

    let up_doc = Hipc::against(&home, &srv)
        .run(&[
            "sandbox",
            "cp",
            large_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/large.bin"),
            "--mode",
            "0755",
        ])
        .ok();
    assert_eq!(
        (up_doc["bytes"].as_u64(), up_doc["chunks"].as_u64()),
        (Some(3_572_736), Some(3))
    );
    assert_eq!(*stored.lock().unwrap(), large_bytes);

    let exact_doc = Hipc::against(&home, &srv)
        .run(&[
            "sandbox",
            "cp",
            exact_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/exact.bin"),
        ])
        .ok();
    assert_eq!(
        (exact_doc["bytes"].as_u64(), exact_doc["chunks"].as_u64()),
        (Some(1_572_864), Some(1))
    );
    assert_eq!(*stored.lock().unwrap(), exact_bytes);

    let zero_doc = Hipc::against(&home, &srv)
        .run(&[
            "sandbox",
            "cp",
            empty_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/empty.bin"),
        ])
        .ok();
    assert_eq!(
        (zero_doc["bytes"].as_u64(), zero_doc["chunks"].as_u64()),
        (Some(0), Some(1))
    );
}

#[test]
fn cp_downloads_raw_bytes_and_marks_partial_on_mid_upload_failure() {
    let home = Home::new();
    let dl_dst = home.path().join("downloaded.bin");
    let download_payload = b"\x00\xff\xfebinary-from-sandbox\n".to_vec();
    let dl_for_srv = download_payload.clone();

    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_FILES,
        [&SBX],
        Reply::bytes(200, "application/octet-stream", &dl_for_srv)
            .header("X-Hippius-File-Size", &dl_for_srv.len().to_string())
            .header("X-Hippius-File-Mode", "0644"),
    )]);

    let dl_doc = Hipc::against(&home, &srv)
        .run(&[
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/out.bin"),
            dl_dst.to_str().unwrap(),
        ])
        .ok();
    assert_eq!(dl_doc["bytes"], download_payload.len());
    assert_eq!(std::fs::read(&dl_dst).unwrap(), download_payload);
    if permission_bits_apply() {
        let mode = std::fs::metadata(&dl_dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let two_chunk_src = home.file("two.bin", &vec![0x33_u8; 2_000_000]);
    let mid_fail_srv = Server::start(vec![
        route_each_of(
            &sandboxes::SANDBOX_FILE_WRITE,
            [&SBX],
            vec![
                Reply::json(
                    200,
                    r#"{"ok":true,"path":"/workspace/two.bin","size":1572864,"append":false}"#,
                ),
                Reply::json(502, r#"{"error":"Sandbox agent disconnected."}"#),
                Reply::bytes(200, "text/plain", b"not-json"),
            ],
        ),
        route_of(&sandboxes::SANDBOX_FILES, [&SBX], Reply::not_found()),
    ]);
    let mid_err = Hipc::against(&home, &mid_fail_srv)
        .run(&[
            "sandbox",
            "cp",
            two_chunk_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/two.bin"),
        ])
        .fails(1, "unavailable");
    assert_eq!(mid_err["side_effects"], "partial");

    Hipc::against(&home, &mid_fail_srv)
        .run(&[
            "sandbox",
            "cp",
            two_chunk_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/two.bin"),
        ])
        .fails(1, "internal");

    Hipc::against(&home, &mid_fail_srv)
        .current_dir(home.path())
        .run(&[
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/missing.bin"),
            "bare-local-name.bin",
        ])
        .fails(1, "not_found");
}

#[test]
fn cp_refuses_symlinks_secret_stores_invalid_endpoints_and_unsafe_destinations() {
    let home = Home::new();
    home.write_config("[profiles.default]\ntoken = \"tok\"\n");
    let real_file = home.file("real.txt", b"hello");
    let link_path = home.path().join("link.txt");
    std::os::unix::fs::symlink(&real_file, &link_path).unwrap();

    let srv = Server::start(vec![]);

    for bad_src in [
        link_path.to_str().unwrap(),
        home.config().to_str().unwrap(),
        home.path().to_str().unwrap(),
    ] {
        Hipc::against(&home, &srv)
            .run(&["sandbox", "cp", bad_src, &format!("{SBX}:/workspace/x")])
            .fails(2, "usage");
    }

    let existing = home.file("existing.txt", b"taken");
    let missing_parent = home.path().join("no-such-dir").join("out.txt");
    let dir_trailing = format!("{}/", home.path().display());
    for argv in [
        vec!["sandbox", "cp", real_file.to_str().unwrap(), "other.txt"],
        vec![
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/a"),
            &format!("{SBX}:/workspace/b"),
        ],
        vec![
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/a"),
            "fresh.txt",
            "--mode",
            "0644",
        ],
        vec!["sandbox", "cp", &format!("{SBX}:/workspace/a"), "-"],
        vec![
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/a"),
            &dir_trailing,
        ],
        vec![
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/a"),
            existing.to_str().unwrap(),
        ],
        vec![
            "sandbox",
            "cp",
            &format!("{SBX}:/workspace/a"),
            missing_parent.to_str().unwrap(),
        ],
    ] {
        Hipc::against(&home, &srv)
            .current_dir(home.path())
            .run(&argv)
            .fails(2, "usage");
    }

    if permission_bits_apply() {
        let open_dir = home.path().join("world-writable");
        std::fs::create_dir(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let unsafe_dst = open_dir.join("out.txt");
        Hipc::against(&home, &srv)
            .run(&[
                "sandbox",
                "cp",
                &format!("{SBX}:/workspace/a"),
                unsafe_dst.to_str().unwrap(),
            ])
            .fails(2, "usage");
    }

    assert!(srv.requests().is_empty());
}

#[test]
fn exec_warns_on_truncated_output_and_rejects_unexpected_status() {
    let home = Home::new();
    let srv = Server::start(vec![route_each_of(
        &sandboxes::SANDBOX_EXEC,
        [&SBX],
        vec![
            Reply::json(
                200,
                &exec_reply_with_truncated(Some(0), false, true, "cut-out\n", ""),
            ),
            Reply::json(
                200,
                &exec_reply_with_truncated(Some(0), false, true, "cut-text\n", ""),
            ),
            Reply::json(201, r#"{"unexpected":true}"#),
        ],
    )]);

    let json_trunc = Hipc::against(&home, &srv)
        .run(&["sandbox", "exec", SBX, "--", "cat", "big.log"])
        .ok();
    assert_eq!(json_trunc["truncated"], true);
    let warnings = json_trunc["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].as_str().unwrap().contains("truncated"));

    let text_trunc = Hipc::against(&home, &srv).run(&[
        "--output", "text", "sandbox", "exec", SBX, "--", "cat", "big.log",
    ]);
    assert_eq!(text_trunc.code(), Some(0));
    assert_eq!(text_trunc.stdout(), "cut-text\n");
    assert!(
        text_trunc.stderr().contains("warning:") && text_trunc.stderr().contains("truncated"),
        "{}",
        text_trunc.stderr()
    );

    let bad_status = Hipc::against(&home, &srv)
        .run(&["sandbox", "exec", SBX, "--", "uname"])
        .fails(1, "internal");
    assert!(
        bad_status["message"]
            .as_str()
            .unwrap()
            .contains("not `200` or `202`")
    );
}

#[test]
fn exec_polls_202_async_until_completed_and_validates_exec_id() {
    let home = Home::new();
    let exc = "exc_0123456789abcdef01234567";
    let srv = Server::start(vec![
        route_each_of(
            &sandboxes::SANDBOX_EXEC,
            [&SBX],
            vec![
                Reply::json(
                    202,
                    &json!({
                        "exec_id": exc,
                        "sandbox_id": SBX,
                        "status": "running",
                        "poll_url": format!("/api/compute/sandboxes/{SBX}/exec/{exc}/"),
                    })
                    .to_string(),
                ),
                Reply::json(202, r#"{"status":"running"}"#),
            ],
        ),
        route_each_of(
            &sandboxes::SANDBOX_EXEC_POLL,
            [&SBX, &exc],
            vec![
                Reply::json(
                    200,
                    &json!({ "exec_id": exc, "sandbox_id": SBX, "status": "running" }).to_string(),
                ),
                Reply::json(
                    200,
                    &json!({
                        "exec_id": exc,
                        "sandbox_id": SBX,
                        "status": "completed",
                        "exit_code": 0,
                        "signal": null,
                        "timed_out": false,
                        "truncated": false,
                        "stdout": "async done\n",
                        "stderr": "progress\n",
                        "stdout_b64": "YXN5bmMgZG9uZQo=",
                        "stderr_b64": "cHJvZ3Jlc3MK",
                        "duration_ms": 34200,
                    })
                    .to_string(),
                ),
            ],
        ),
    ]);

    let async_text = Hipc::against(&home, &srv).run(&[
        "--output",
        "text",
        "sandbox",
        "exec",
        SBX,
        "--timeout",
        "60",
        "--",
        "pytest",
    ]);
    assert_eq!(async_text.code(), Some(0), "{}", async_text.stderr());
    assert_eq!(async_text.stdout(), "async done\n");
    assert_eq!(async_text.stderr(), "note: stderr: `progress`\n");

    let missing_exec_id = Hipc::against(&home, &srv)
        .run(&["sandbox", "exec", SBX, "--timeout", "60", "--", "pytest"])
        .fails(1, "internal");
    assert_eq!(missing_exec_id["side_effects"], "partial");
    assert!(
        missing_exec_id["message"]
            .as_str()
            .unwrap()
            .contains("no valid `exec_id`")
    );
}

#[test]
fn cp_refuses_ancestor_symlinks_oversized_512mib_files_and_bad_guest_paths() {
    let home = Home::new();
    let real_dir = home.path().join("real-sub");
    std::fs::create_dir(&real_dir).unwrap();
    let inside = real_dir.join("payload.txt");
    std::fs::write(&inside, b"secret-through-dir-link").unwrap();
    let linked_dir = home.path().join("linked-sub");
    std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
    let via_dir_link = linked_dir.join("payload.txt");

    // Sparse 512 MiB + 1 byte regular file: fstat preflight rejects before reading or sending.
    let oversized = home.file("oversized.bin", b"");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&oversized)
        .unwrap()
        .set_len(512 * 1024 * 1024 + 1)
        .unwrap();

    let srv = Server::start(vec![]);

    let link_err = Hipc::against(&home, &srv)
        .run(&[
            "sandbox",
            "cp",
            via_dir_link.to_str().unwrap(),
            &format!("{SBX}:/workspace/payload.txt"),
        ])
        .fails(2, "usage");
    assert_eq!(link_err["side_effects"], "none");
    assert!(
        link_err["message"]
            .as_str()
            .unwrap()
            .contains("is a symlink")
    );

    for prefix in [&[][..], &["--dry-run"][..]] {
        let mut argv: Vec<&str> = prefix.to_vec();
        let dst = format!("{SBX}:/workspace/oversized.bin");
        argv.extend(["sandbox", "cp", oversized.to_str().unwrap(), &dst]);
        let big_err = Hipc::against(&home, &srv).run(&argv).fails(2, "usage");
        assert_eq!(big_err["side_effects"], "none");
        assert!(
            big_err["message"]
                .as_str()
                .unwrap()
                .contains("536870912 bytes")
        );
    }

    let ok_src = home.file("ok.txt", b"ok");
    for bad_dst in [
        format!("{SBX}:/workspace/../etc/passwd"),
        format!("{SBX}: /workspace/ok.txt"),
        format!("{SBX}:/workspace/ok.txt "),
    ] {
        Hipc::against(&home, &srv)
            .run(&["sandbox", "cp", ok_src.to_str().unwrap(), &bad_dst])
            .fails(2, "usage");
    }

    assert!(srv.requests().is_empty());
}

#[test]
fn cp_retries_429_across_chunks_normalizes_guest_paths_and_hints_opt_in_scopes() {
    let home = Home::new();
    let two_chunk_bytes: Vec<u8> = (0..2_000_000)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let two_chunk_src = home.file("rate.bin", &two_chunk_bytes);

    let stored = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stored_put = Arc::clone(&stored);
    let calls = Arc::new(Mutex::new(0_u32));
    let calls_put = Arc::clone(&calls);

    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_FILE_WRITE,
        [&SBX],
        Reply::from_fn(move |req| {
            let mut n = calls_put.lock().unwrap();
            *n += 1;
            let call_no = *n;
            drop(n);
            // Simulate 429 rate-limit hits before chunk 1 (no Retry-After) and before chunk 2
            // (with Retry-After: 1), verifying that `append=true` retries cleanly without
            // duplicating bytes.
            if call_no == 1 {
                return Reply::json(429, r#"{"code":"rate_limited","error":"slow down"}"#);
            }
            if call_no == 3 {
                return Reply::json(429, r#"{"code":"rate_limited","error":"slow down"}"#)
                    .header("Retry-After", "1");
            }
            let mut buf = stored_put.lock().unwrap();
            let is_append = req.target.contains("append=true");
            if !is_append {
                buf.clear();
            }
            buf.extend_from_slice(&req.body);
            Reply::json(
                200,
                &json!({
                    "ok": true,
                    "path": "/workspace/sub/rate.bin",
                    "size": buf.len(),
                    "append": is_append,
                })
                .to_string(),
            )
        }),
    )]);

    let doc = Hipc::against(&home, &srv)
        .run(&[
            "sandbox",
            "cp",
            two_chunk_src.to_str().unwrap(),
            &format!("{SBX}:///workspace//sub/./rate.bin"),
        ])
        .ok();
    assert_eq!(doc["remote_path"], "/workspace/sub/rate.bin");
    assert_eq!(doc["bytes"], 2_000_000);
    assert_eq!(doc["chunks"], 2);
    assert_eq!(*calls.lock().unwrap(), 4);
    assert_eq!(*stored.lock().unwrap(), two_chunk_bytes);
    assert!(
        srv.requests()[0]
            .target
            .contains("?path=%2Fworkspace%2Fsub%2Frate.bin&append=false")
    );

    // A 429 asking for > 65s (including > 86400s, where JSON `retry_after_ms` is null) fails at
    // once without retrying, reporting `partial` when a chunk was already written.
    let long_429_srv = Server::start(vec![route_each_of(
        &sandboxes::SANDBOX_FILE_WRITE,
        [&SBX],
        vec![
            Reply::json(200, r#"{"ok":true,"size":1572864,"append":false}"#),
            Reply::json(429, r#"{"code":"rate_limited","error":"window full"}"#)
                .header("Retry-After", "120"),
            Reply::json(429, r#"{"code":"rate_limited","error":"multi-day limit"}"#)
                .header("Retry-After", "90000"),
        ],
    )]);
    let rl_err = Hipc::against(&home, &long_429_srv)
        .run(&[
            "sandbox",
            "cp",
            two_chunk_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/rate.bin"),
        ])
        .fails(1, "rate_limited");
    assert_eq!(rl_err["side_effects"], "partial");

    let huge_rl_err = Hipc::against(&home, &long_429_srv)
        .run(&[
            "sandbox",
            "cp",
            two_chunk_src.to_str().unwrap(),
            &format!("{SBX}:/workspace/rate.bin"),
        ])
        .fails(1, "rate_limited");
    assert_eq!(huge_rl_err["side_effects"], "none");
    assert_eq!(huge_rl_err["retry_after_ms"], Value::Null);
    assert_eq!(long_429_srv.requests().len(), 3);
}

#[cfg(target_os = "linux")]
#[test]
fn exec_text_mode_full_stdout_on_nonzero_exit_reports_internal_error() {
    let home = Home::new();
    let srv = Server::start(vec![route_of(
        &sandboxes::SANDBOX_EXEC,
        [&SBX],
        Reply::json(200, &exec_reply(Some(3), false, "partial out\n", "")),
    )]);
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let run = Hipc::against(&home, &srv)
        .stdout_to(full)
        .run(&["--output", "text", "sandbox", "exec", SBX, "--", "false"]);
    assert_eq!(run.code(), Some(1));
    assert!(
        run.stderr()
            .contains("error: cannot write to stdout the record of what was done:"),
        "{}",
        run.stderr()
    );
    assert!(
        run.stderr().contains(&format!(
            "the command in the sandbox `{SBX}` exited with code `3`"
        )),
        "{}",
        run.stderr()
    );
}

#[test]
fn sandbox_403_insufficient_scope_hints_opt_in_sandbox_scopes_only() {
    let home = Home::new();
    let scope_srv = Server::start(vec![
        route_of(
            &sandboxes::SANDBOXES,
            [],
            Reply::json(
                403,
                r#"{"error":"insufficient_token_scope","detail":"missing sandbox:read"}"#,
            ),
        ),
        route_of(
            &sandboxes::SANDBOX_FILES_LIST,
            [&SBX],
            Reply::json(
                403,
                r#"{"error":"insufficient_token_scope","detail":"missing sandbox"}"#,
            ),
        ),
    ]);
    let list_403 = Hipc::against(&home, &scope_srv)
        .run(&["sandbox", "list"])
        .fails(1, "permission");
    let list_hint = list_403["hint"].as_str().unwrap();
    assert!(list_hint.contains("sandbox:read"), "{list_hint}");
    assert!(!list_hint.contains("`compute`") && !list_hint.contains("`read`"));

    let ls_403 = Hipc::against(&home, &scope_srv)
        .run(&["sandbox", "ls", SBX])
        .fails(1, "permission");
    let ls_hint = ls_403["hint"].as_str().unwrap();
    assert!(ls_hint.contains(",sandbox`"), "{ls_hint}");
    assert!(!ls_hint.contains("sandbox:read"), "{ls_hint}");
}

#[test]
fn guest_paths_confine_cp_ls_and_exec_cwd_to_workspace_home_sandbox_and_tmp() {
    let home = Home::new();
    let local_src = home.file("local.txt", b"hello\n");
    let local_dst = home.path().join("out.bin");
    let srv = Server::start(vec![]);

    for argv in [
        vec![
            "sandbox",
            "cp",
            local_src.to_str().unwrap(),
            &format!("{SBX}:/etc/cron.d/x"),
        ],
        vec![
            "sandbox",
            "cp",
            local_src.to_str().unwrap(),
            &format!("{SBX}:/etc/ld.so.preload"),
        ],
        vec![
            "sandbox",
            "cp",
            &format!("{SBX}:/dev/sev-guest"),
            local_dst.to_str().unwrap(),
        ],
        vec!["sandbox", "ls", SBX, "/etc"],
        vec!["sandbox", "exec", SBX, "--cwd", "/etc", "--", "true"],
    ] {
        let err = Hipc::against(&home, &srv).run(&argv).fails(2, "usage");
        assert_eq!(err["side_effects"], "none");
        assert!(
            err["message"].as_str().unwrap().contains("`/workspace`")
                && err["message"].as_str().unwrap().contains("`/home/sandbox`")
                && err["message"].as_str().unwrap().contains("`/tmp`")
        );
    }
    assert!(!local_dst.exists());

    // Confined roots `/home/sandbox` and `/tmp` (alongside `/workspace`) pass local parsing.
    let home_ls = Hipc::against(&home, &srv)
        .run(&["--dry-run", "sandbox", "ls", SBX, "/home/sandbox/app"])
        .ok();
    assert!(
        draft(&home_ls)["url"]
            .as_str()
            .unwrap()
            .ends_with("?path=%2Fhome%2Fsandbox%2Fapp")
    );
    let tmp_exec = Hipc::against(&home, &srv)
        .run(&[
            "--dry-run",
            "sandbox",
            "exec",
            SBX,
            "--cwd",
            "/tmp/build",
            "--",
            "true",
        ])
        .ok();
    assert_eq!(draft(&tmp_exec)["body"]["cwd"], "/tmp/build");
    assert!(srv.requests().is_empty());
}
